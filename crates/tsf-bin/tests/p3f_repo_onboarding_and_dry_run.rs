//! End-to-end integration tests for Phase 3 / P3F (`#124`):
//! Safe 6-Step Repository Onboarding (`POST /local/v1/onboarding/{inspect,validate,dry-run,open-config-pr,pr-status,enroll,approvals/{id}}`)
//! and Real Disposable Runner Dry-Run Receipt Producer (Spec §6.1–§6.3).

use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Json;
use axum::body::Body;
use axum::extract::{Extension, Path as AxumPath, State};
use axum::http::{HeaderMap, Method, Request, StatusCode};
use axum::response::IntoResponse;
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt as _;
use tsf_activities::automerge::RulesetProtectionReconciler;
use tsf_activities::webhook::StaticProjectsProvider;
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::gh_rulesets::{
    ImmutableReleasesOutcome, ReconcileRepoProtectionsRequest, RepoProtectionReport,
    RulesetReconcileOutcome,
};
use tsf_adapters::git_mirror::GitAuth;
use tsf_adapters::keychain::InMemorySecretStore;
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::ledger_sessions::{
    CreateProposalAndApprovalParams, CreateSessionParams, SubmitTurnParams,
};
use tsf_adapters::mcp_session::{
    McpSessionContext, McpSessionServer, TOOL_SESSION_PROPOSE_ACTION,
};
use tsf_adapters::time::current_unix_ms;
use tsf_bin::ui::auth::{AuthenticatedCaller, LOCAL_CAPABILITY_HEADER};
use tsf_bin::ui::console_routes::{
    ApprovalReconciliationOutcome, DefaultApprovalOperationExecutor,
    HostOnboardingDryRunCheckVerifier, OnboardingDryRunCheckReceipt,
    OnboardingDryRunCheckVerifier, OnboardingRepoHeadVerifier, VerifiedRepoHead,
    write_onboarding_dry_run_check_receipt,
};
use tsf_bin::ui::helper_uds::build_local_helper_router;
use tsf_bin::ui::onboarding_routes::{
    InspectedRepoSnapshot, LiveDisposableOnboardingDryRunExecutor, LiveGhOnboardingPrOpener,
    LiveGhOnboardingPrStatusChecker, LiveOnboardingInspector, OnboardingDryRunCheckResult,
    OnboardingDryRunExecutionInput,
    OnboardingDryRunExecutionOutput, OnboardingDryRunExecutor, OnboardingDryRunRequest,
    OnboardingDryRunResponse, OnboardingEnrollRequest, OnboardingInspectRequest,
    OnboardingInspectResponse, OnboardingInspector, OnboardingOpenConfigPrRequest,
    OnboardingPrOpener, OnboardingPrStatusChecker, OnboardingPrStatusRequest,
    OnboardingPrStatusResult, OnboardingProposalResponse, OpenConfigPrError,
    OpenConfigPrExecutionRequest, OpenConfigPrPayload, OpenedConfigPrResult,
    compute_config_pr_policy_revision,
    compute_config_pr_validation_evidence, detect_repo_stacks, generate_config_pr_branch_name,
    handle_onboarding_dry_run, handle_onboarding_enroll, handle_onboarding_inspect,
    handle_onboarding_open_config_pr, handle_onboarding_pr_status,
    handle_resolve_onboarding_approval, render_config_pr_canonical_diff,
    render_file_canonical_diff, resolve_operator_push_git_auth, synthesize_draft_project_entry,
    synthesize_draft_tsf_toml, write_confined_file,
};
use tsf_bin::ui::{UiConsoleConfig, UiConsoleState, build_console_router};
use tsf_policy::config::{AutonomyMode, ProjectsConfig, RepoConfig, RunnerPool};
use tsf_policy::console_contracts::{
    ApprovalDecision, ApprovalDecisionRequest, ApprovalDecisionResponse, ApprovalStatus,
    CallerAuthority, ConsoleDevicePlatform, ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY,
    ERROR_CODE_LOCAL_UDS_REQUIRED, OnboardingValidateResponse, ProposalKind, ProposalOrigin,
    RequiredAuthority, SessionExecutionMode, SessionProfile,
};
use tsf_policy::harness::QuotaReserves;
use tsf_policy::webhook::CidrAllowlist;
use zeroize::Zeroizing;

const TEST_CAPABILITY: &str = "p3f-local-uds-capability-0123456789abcdef0123456789abcdef";
const INITIAL_PINNED_SHA: &str = "1111111111111111111111111111111111111111";
const POST_MERGE_SHA: &str = "2222222222222222222222222222222222222222";
const MOVED_HEAD_SHA: &str = "3333333333333333333333333333333333333333";

struct MockInspector {
    snapshot: Mutex<InspectedRepoSnapshot>,
}

impl MockInspector {
    fn new(snapshot: InspectedRepoSnapshot) -> Self {
        Self {
            snapshot: Mutex::new(snapshot),
        }
    }

    fn set_existing_tsf_toml(&self, existing: Option<String>) {
        self.snapshot.lock().unwrap().existing_tsf_toml = existing;
    }
}

impl OnboardingInspector for MockInspector {
    fn inspect_repo<'a>(
        &'a self,
        _state_dir: Option<&'a Path>,
        owner: &'a str,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<InspectedRepoSnapshot, String>> + Send + 'a>> {
        let mut snap = self.snapshot.lock().unwrap().clone();
        snap.owner = owner.to_string();
        snap.repo = repo.to_string();
        Box::pin(async move { Ok(snap) })
    }
}

fn mock_studio_linux_base_descriptor() -> tsf_policy::execution_plan::RunnerPlatformDescriptor {
    let mut caps = std::collections::BTreeSet::new();
    for c in ["linux", "arm64", "rust", "python3", "node22"] {
        caps.insert(tsf_policy::execution_plan::RunnerCapability(c.to_string()));
    }
    tsf_policy::execution_plan::RunnerPlatformDescriptor {
        id: tsf_policy::execution_plan::PlatformId("studio-linux-base".to_string()),
        adapter: "docker".to_string(),
        capacity_group: tsf_policy::execution_plan::CapacityGroupId("studio-linux".to_string()),
        os: "linux".to_string(),
        arch: "arm64".to_string(),
        isolation: tsf_policy::execution_plan::RunnerIsolationProfile::ContainerEgressGuarded,
        capabilities: caps,
        platform_revision: "mock-rev-1".to_string(),
        image_revision: "sha256:mock-linux-base".to_string(),
        verified: true,
    }
}

struct MockDryRunExecutor {
    behavior: Mutex<MockDryRunBehavior>,
    invocations: Mutex<Vec<(String, String, RunnerPool)>>,
}

#[derive(Clone)]
struct MockDryRunBehavior {
    runner_isolation: String,
    preflight_passed: bool,
    checks_passed: bool,
    output: String,
}

impl MockDryRunExecutor {
    fn passing() -> Self {
        Self {
            behavior: Mutex::new(MockDryRunBehavior {
                runner_isolation: "disposable_runner".to_string(),
                preflight_passed: true,
                checks_passed: true,
                output: "all checks passed cleanly".to_string(),
            }),
            invocations: Mutex::new(Vec::new()),
        }
    }

    fn set_behavior(&self, b: MockDryRunBehavior) {
        *self.behavior.lock().unwrap() = b;
    }

    fn invocations(&self) -> Vec<(String, String, RunnerPool)> {
        self.invocations.lock().unwrap().clone()
    }
}

impl OnboardingDryRunExecutor for MockDryRunExecutor {
    fn execute_dry_run<'a>(
        &'a self,
        input: OnboardingDryRunExecutionInput,
    ) -> Pin<Box<dyn Future<Output = Result<OnboardingDryRunExecutionOutput, String>> + Send + 'a>> {
        let b = self.behavior.lock().unwrap().clone();
        self.invocations.lock().unwrap().push((
            format!("{}/{}", input.owner, input.repo),
            input.base_sha.clone(),
            input.pool,
        ));
        Box::pin(async move {
            let mut check_results = vec![OnboardingDryRunCheckResult {
                name: "preflight".to_string(),
                kind: "preflight".to_string(),
                passed: b.preflight_passed,
                exit_code: if b.preflight_passed { 0 } else { 1 },
                duration_ms: 12,
                output: b.output.clone(),
            }];
            if b.preflight_passed {
                for check in &input.repo_cfg.checks {
                    check_results.push(OnboardingDryRunCheckResult {
                        name: check.name.clone(),
                        kind: "check".to_string(),
                        passed: b.checks_passed,
                        exit_code: if b.checks_passed { 0 } else { 1 },
                        duration_ms: 42,
                        output: b.output.clone(),
                    });
                }
            }
            Ok(OnboardingDryRunExecutionOutput {
                runner_isolation: b.runner_isolation,
                preflight_passed: b.preflight_passed,
                checks_passed: b.preflight_passed && b.checks_passed,
                check_results,
            })
        })
    }

    fn execute_dry_run_with_admitter_and_evidence<'a>(
        &'a self,
        input: OnboardingDryRunExecutionInput,
        admitter_override: Option<Arc<dyn tsf_bin::ui::onboarding_routes::OnboardingCapacityAdmitter>>,
        extra_files: BTreeMap<String, String>,
    ) -> tsf_bin::ui::onboarding_routes::BoxOnboardingDryRunEvidenceFuture<'a> {
        Box::pin(async move {
            let needs_v2 = !extra_files.is_empty() || input.repo_cfg.version >= 2;
            let repo_cfg = input.repo_cfg.clone();
            let out = self
                .execute_dry_run_with_admitter(input, admitter_override)
                .await?;
            if !needs_v2 {
                return Ok((
                    out,
                    tsf_bin::ui::onboarding_routes::OnboardingDryRunV2Evidence::default(),
                ));
            }
            let platform_id = tsf_policy::execution_plan::PlatformId("studio-linux-base".to_string());
            let mut group_executions = BTreeMap::new();
            for group in repo_cfg.effective_check_groups() {
                group_executions.insert(
                    group.name.clone(),
                    tsf_policy::ci_migration::DryRunGroupExecutionEvidence {
                        group_name: group.name.clone(),
                        platform_id: platform_id.clone(),
                        platform_revision: "mock-rev-1".to_string(),
                        image_revision: "sha256:mock-linux-base".to_string(),
                        runner_isolation:
                            tsf_policy::execution_plan::RunnerIsolationProfile::ContainerEgressGuarded,
                        legacy_pool: Some(repo_cfg.runner.pool),
                    },
                );
            }
            let platform = mock_studio_linux_base_descriptor();
            let mut cap_groups = BTreeMap::new();
            cap_groups.insert(
                "studio-linux".to_string(),
                tsf_policy::capacity::CapacityGroupBudget {
                    memory_mib: 48 * 1024,
                    max_concurrent_runs: 6,
                    is_macos_guest: false,
                },
            );
            Ok((
                out,
                tsf_bin::ui::onboarding_routes::OnboardingDryRunV2Evidence {
                    group_executions,
                    host_context: Some(
                        tsf_adapters::ci_workflow_parser::InspectedHostPlatformContext::new(
                            vec![platform],
                            cap_groups,
                        ),
                    ),
                    pinned_workflows: Vec::new(),
                    repo_default_branch: Some("main".to_string()),
                },
            ))
        })
    }
}

const MOCK_PR_HEAD_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct MockPrOpener {
    requests: Mutex<Vec<OpenConfigPrExecutionRequest>>,
    next_pr_number: Mutex<u64>,
    forced_error: Mutex<Option<OpenConfigPrError>>,
}

impl MockPrOpener {
    fn new(pr_number: u64) -> Self {
        Self {
            requests: Mutex::new(Vec::new()),
            next_pr_number: Mutex::new(pr_number),
            forced_error: Mutex::new(None),
        }
    }

    fn set_forced_error(&self, err: Option<OpenConfigPrError>) {
        *self.forced_error.lock().unwrap() = err;
    }

    fn captured(&self) -> Vec<OpenConfigPrExecutionRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl OnboardingPrOpener for MockPrOpener {
    fn open_config_pr<'a>(
        &'a self,
        req: OpenConfigPrExecutionRequest,
    ) -> Pin<Box<dyn Future<Output = Result<OpenedConfigPrResult, OpenConfigPrError>> + Send + 'a>> {
        let forced = self.forced_error.lock().unwrap().clone();
        let pr_number = {
            let mut g = self.next_pr_number.lock().unwrap();
            let n = *g;
            *g += 1;
            n
        };
        let branch_name = req.branch_name.clone();
        let default_branch = req.default_branch.clone();
        let owner = req.owner.clone();
        let repo = req.repo.clone();
        self.requests.lock().unwrap().push(req);
        Box::pin(async move {
            if let Some(err) = forced {
                return Err(err);
            }
            Ok(OpenedConfigPrResult {
                pr_number,
                pr_url: format!("https://github.com/{owner}/{repo}/pull/{pr_number}"),
                branch_name,
                head_sha: MOCK_PR_HEAD_SHA.to_string(),
                default_branch,
            })
        })
    }
}

struct MockPrStatusChecker {
    state: Mutex<OnboardingPrStatusResult>,
}

impl MockPrStatusChecker {
    fn new(initial: OnboardingPrStatusResult) -> Self {
        Self {
            state: Mutex::new(initial),
        }
    }

    fn set(&self, next: OnboardingPrStatusResult) {
        *self.state.lock().unwrap() = next;
    }
}

impl OnboardingPrStatusChecker for MockPrStatusChecker {
    fn check_pr_status<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
        _default_branch: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<OnboardingPrStatusResult, String>> + Send + 'a>> {
        let res = self.state.lock().unwrap().clone();
        Box::pin(async move { Ok(res) })
    }
}

struct MockRepoHeadVerifier {
    live_head_sha: Mutex<String>,
    tsf_toml_raw: Mutex<String>,
}

impl MockRepoHeadVerifier {
    fn new(head_sha: &str, tsf_toml: &str) -> Self {
        Self {
            live_head_sha: Mutex::new(head_sha.to_string()),
            tsf_toml_raw: Mutex::new(tsf_toml.to_string()),
        }
    }

    fn set_head_sha(&self, sha: &str) {
        *self.live_head_sha.lock().unwrap() = sha.to_string();
    }

    fn set_tsf_toml(&self, toml: &str) {
        *self.tsf_toml_raw.lock().unwrap() = toml.to_string();
    }
}

impl OnboardingRepoHeadVerifier for MockRepoHeadVerifier {
    fn verify_live_head_and_tsf_toml<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _expected_base_sha: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<VerifiedRepoHead, String>> + Send + 'a>> {
        let head_sha = self.live_head_sha.lock().unwrap().clone();
        let tsf_toml_raw = self.tsf_toml_raw.lock().unwrap().clone();
        let tsf_toml_sha256 = sha256_hex(tsf_toml_raw.as_bytes());
        Box::pin(async move {
            Ok(VerifiedRepoHead {
                default_branch: "main".to_string(),
                head_sha,
                tsf_toml_raw,
                tsf_toml_sha256,
            })
        })
    }
}

struct RecordingRulesetReconciler {
    calls: Mutex<Vec<ReconcileRepoProtectionsRequest>>,
}

impl RecordingRulesetReconciler {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
        }
    }

    fn live_calls(&self) -> Vec<ReconcileRepoProtectionsRequest> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| !c.dry_run)
            .cloned()
            .collect()
    }
}

impl RulesetProtectionReconciler for RecordingRulesetReconciler {
    fn reconcile_protections(
        &self,
        req: &ReconcileRepoProtectionsRequest,
    ) -> Result<RepoProtectionReport, String> {
        self.calls.lock().unwrap().push(req.clone());
        Ok(RepoProtectionReport {
            repo: format!("{}/{}", req.owner, req.repo),
            role: req.role,
            dry_run: req.dry_run,
            default_branch: RulesetReconcileOutcome {
                name: "tsf-default-branch".to_string(),
                action: "create".to_string(),
                ruleset_id: Some(101),
                applied: !req.dry_run,
            },
            immutable_tags: RulesetReconcileOutcome {
                name: "tsf-immutable-tags".to_string(),
                action: "create".to_string(),
                ruleset_id: Some(102),
                applied: !req.dry_run,
            },
            immutable_releases: ImmutableReleasesOutcome {
                action: "enable".to_string(),
                applied: !req.dry_run,
            },
        })
    }
}

fn empty_projects_config() -> ProjectsConfig {
    ProjectsConfig {
        version: 1,
        projects: Vec::new(),
    }
}

struct TestHarness {
    tmp: TempDir,
    state: Arc<UiConsoleState>,
    inspector: Arc<MockInspector>,
    dry_run: Arc<MockDryRunExecutor>,
    pr_opener: Arc<MockPrOpener>,
    pr_status: Arc<MockPrStatusChecker>,
    head_verifier: Arc<MockRepoHeadVerifier>,
    reconciler: Arc<RecordingRulesetReconciler>,
}

fn build_test_harness() -> TestHarness {
    let tmp = TempDir::new().unwrap();
    let ledger_path = tmp.path().join("runs-ledger.db");
    let ledger = RunsLedger::open(&ledger_path).unwrap();
    let projects = Arc::new(StaticProjectsProvider::new(empty_projects_config()));
    let secrets = Arc::new(InMemorySecretStore::new());

    let inspector = Arc::new(MockInspector::new(InspectedRepoSnapshot {
        owner: "mikeacjones".to_string(),
        repo: "sample-rust".to_string(),
        default_branch: "main".to_string(),
        pinned_sha: INITIAL_PINNED_SHA.to_string(),
        existing_tsf_toml: None,
        detected_stacks: vec!["rust".to_string()],
    }));
    let dry_run = Arc::new(MockDryRunExecutor::passing());
    let pr_opener = Arc::new(MockPrOpener::new(42));
    let pr_status = Arc::new(MockPrStatusChecker::new(OnboardingPrStatusResult {
        repo: "mikeacjones/sample-rust".to_string(),
        pr_number: 42,
        pr_url: "https://github.com/mikeacjones/sample-rust/pull/42".to_string(),
        state: "open".to_string(),
        merged: false,
        default_branch: "main".to_string(),
        base_branch: Some("main".to_string()),
        head_branch: None,
        head_sha: Some(MOCK_PR_HEAD_SHA.to_string()),
        merge_commit_sha: None,
        enrolled_base_sha: None,
    }));
    let initial_draft = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let head_verifier = Arc::new(MockRepoHeadVerifier::new(POST_MERGE_SHA, &initial_draft));
    let reconciler = Arc::new(RecordingRulesetReconciler::new());

    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::new(Mutex::new(ledger)),
            projects,
            secret_store: secrets,
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 25,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(tmp.path().to_path_buf())
        .with_dry_run_check_verifier(Arc::new(
            HostOnboardingDryRunCheckVerifier::with_static_platforms(vec![
                mock_studio_linux_base_descriptor(),
            ]),
        ))
        .with_ruleset_reconciler(reconciler.clone())
        .with_repo_head_verifier(head_verifier.clone())
        .with_onboarding_inspector(inspector.clone())
        .with_onboarding_dry_run_executor(dry_run.clone())
        .with_onboarding_pr_opener(pr_opener.clone())
        .with_onboarding_pr_status_checker(pr_status.clone()),
    );

    TestHarness {
        tmp,
        state,
        inspector,
        dry_run,
        pr_opener,
        pr_status,
        head_verifier,
        reconciler,
    }
}

async fn post_local_json(
    router: &axum::Router,
    path: &str,
    body: &Value,
    idemp: Option<&str>,
) -> (StatusCode, Value) {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header("content-type", "application/json")
        .header(LOCAL_CAPABILITY_HEADER, TEST_CAPABILITY);
    if let Some(key) = idemp {
        builder = builder.header("idempotency-key", key);
    }
    let req = builder
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes) }));
    (status, val)
}

fn remote_caller() -> AuthenticatedCaller {
    AuthenticatedCaller {
        device_id: "dev_remote_ipad".to_string(),
        display_name: "Remote iPad".to_string(),
        platform: ConsoleDevicePlatform::Ipados,
        authority: CallerAuthority::RemotePairedDevice,
    }
}

fn approve_body_for_rev(
    manifest: &tsf_policy::console_contracts::ApprovalManifest,
    writer_revision: i64,
) -> Value {
    serde_json::to_value(ApprovalDecisionRequest {
        decision: ApprovalDecision::Approve,
        expected_nonce: manifest.nonce.clone(),
        expected_diff_sha256: manifest.diff_sha256.clone(),
        expected_base_sha: manifest.base_sha.clone(),
        expected_validation_evidence_sha256: manifest.validation_evidence_sha256.clone(),
        expected_registry_revision: manifest.registry_revision.clone(),
        expected_policy_revision: manifest.policy_revision.clone(),
        writer_revision,
    })
    .unwrap()
}

fn approve_body_for(manifest: &tsf_policy::console_contracts::ApprovalManifest) -> Value {
    approve_body_for_rev(manifest, 1)
}

#[tokio::test]
async fn p3f_all_onboarding_endpoints_enforce_local_uds_and_hide_from_remote_router() {
    let TestHarness { state, .. } = build_test_harness();
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let draft_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 25);

    // 1. Direct handler invocations with RemotePairedDevice MUST return 403 `local_uds_required`.
    let remote = remote_caller();
    let responses = vec![
        handle_onboarding_inspect(
            State(state.clone()),
            Extension(remote.clone()),
            Json(OnboardingInspectRequest {
                repo: "mikeacjones/sample-rust".into(),
            }),
        )
        .await,
        handle_onboarding_dry_run(
            State(state.clone()),
            Extension(remote.clone()),
            Json(OnboardingDryRunRequest {
                repo: "mikeacjones/sample-rust".into(),
                base_sha: INITIAL_PINNED_SHA.into(),
                tsf_toml: draft_toml.clone(),
                pool: None,
                extra_files: BTreeMap::new(),
                project_entry: None,
                ci_plan_options: None,
            }),
        )
        .await,
        handle_onboarding_open_config_pr(
            State(state.clone()),
            Extension(remote.clone()),
            Json(OnboardingOpenConfigPrRequest {
                repo: "mikeacjones/sample-rust".into(),
                default_branch: "main".into(),
                base_sha: INITIAL_PINNED_SHA.into(),
                tsf_toml: draft_toml.clone(),
                project_entry: draft_entry.clone(),
                existing_tsf_toml: None,
                extra_files: BTreeMap::new(),
                session_id: None,
                turn_id: None,
            }),
        )
        .await,
        handle_onboarding_pr_status(
            State(state.clone()),
            Extension(remote.clone()),
            Json(OnboardingPrStatusRequest {
                repo: "mikeacjones/sample-rust".into(),
                pr_number: Some(42),
                approval_id: None,
                operation_id: None,
                default_branch: Some("main".into()),
            }),
        )
        .await,
        handle_onboarding_enroll(
            State(state.clone()),
            Extension(remote.clone()),
            Json(OnboardingEnrollRequest {
                repo: "mikeacjones/sample-rust".into(),
                enrolled_base_sha: POST_MERGE_SHA.into(),
                project_entry: draft_entry.clone(),
                session_id: None,
                turn_id: None,
            }),
        )
        .await,
        handle_resolve_onboarding_approval(
            State(state.clone()),
            Extension(remote.clone()),
            HeaderMap::new(),
            AxumPath("apr_fake".to_string()),
            Json(ApprovalDecisionRequest {
                decision: ApprovalDecision::Approve,
                expected_nonce: "nce_fake".to_string(),
                expected_diff_sha256: "0000".to_string(),
                expected_base_sha: None,
                expected_validation_evidence_sha256: None,
                expected_registry_revision: None,
                expected_policy_revision: None,
                writer_revision: 1,
            }),
        )
        .await,
    ];

    for resp in responses {
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let bytes = axum::body::to_bytes(resp.into_body(), 16 * 1024)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["code"], ERROR_CODE_LOCAL_UDS_REQUIRED);
    }

    // 2. Helper UDS router rejects requests missing X-TSF-Local-Capability with 401.
    let uds_router = build_local_helper_router(
        state.clone(),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let unauth_req = Request::builder()
        .method(Method::POST)
        .uri("/local/v1/onboarding/inspect")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"repo":"mikeacjones/sample-rust"}"#))
        .unwrap();
    let unauth_resp = uds_router.oneshot(unauth_req).await.unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    // 3. Remote `:7334` `/api/v1/*` router MUST NOT expose `/onboarding/*` routes.
    let remote_router = build_console_router(state);
    let remote_req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/onboarding/inspect")
        .header("host", "127.0.0.1:7334")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"repo":"mikeacjones/sample-rust"}"#))
        .unwrap();
    let remote_resp = remote_router.oneshot(remote_req).await.unwrap();
    assert!(
        matches!(
            remote_resp.status(),
            StatusCode::UNAUTHORIZED | StatusCode::NOT_FOUND
        ),
        "remote router must never serve onboarding endpoints (got {})",
        remote_resp.status()
    );
}

#[tokio::test]
async fn p3f_end_to_end_6_step_deterministic_onboarding_flow() {
    let TestHarness {
        tmp,
        state,
        dry_run,
        pr_opener,
        pr_status,
        head_verifier,
        reconciler,
        ..
    } = build_test_harness();
    let router = build_local_helper_router(
        state.clone(),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );

    // ------------------------------------------------------------------
    // Step 1: POST /local/v1/onboarding/inspect (read-only, zero mutations)
    // ------------------------------------------------------------------
    // Reject bad repo slugs (path traversal / shell injection).
    for bad_repo in [
        "../escape",
        "owner/repo;rm -rf /",
        "owner/repo/extra",
        "onlyowner",
        " owner/repo ",
    ] {
        let (st, _) = post_local_json(
            &router,
            "/local/v1/onboarding/inspect",
            &json!({ "repo": bad_repo }),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 for '{bad_repo}'");
    }

    let (st1, body1) = post_local_json(
        &router,
        "/local/v1/onboarding/inspect",
        &json!({ "repo": "mikeacjones/sample-rust" }),
        None,
    )
    .await;
    assert_eq!(st1, StatusCode::OK, "step 1 failed: {body1}");
    let inspect: OnboardingInspectResponse = serde_json::from_value(body1).unwrap();
    assert_eq!(inspect.repo, "mikeacjones/sample-rust");
    assert_eq!(inspect.default_branch, "main");
    assert_eq!(inspect.pinned_sha, INITIAL_PINNED_SHA);
    assert_eq!(inspect.detected_stacks, vec!["rust"]);
    assert!(!inspect.already_enrolled);
    assert_eq!(inspect.draft_project_entry.autonomy_mode, AutonomyMode::HumanMerge);
    assert!(!inspect.draft_project_entry.schedules_enabled);
    assert!(inspect.draft_project_entry.enabled);
    // Synthesized draft `.tsf.toml` MUST parse and cross-validate cleanly.
    let parsed_draft = RepoConfig::from_toml_str(&inspect.draft_tsf_toml).unwrap();
    assert_eq!(parsed_draft.version, 1);
    assert!(parsed_draft.runner.timeout_minutes <= 40);
    assert!(!parsed_draft.checks.is_empty());
    parsed_draft
        .validate_against_project(&inspect.draft_project_entry)
        .unwrap();
    // Zero mutations on disk or GitHub after Step 1!
    assert!(!tmp.path().join("projects.toml").exists());
    assert!(!tmp.path().join("mirrors").exists());
    assert!(reconciler.live_calls().is_empty());

    // ------------------------------------------------------------------
    // Step 2: POST /local/v1/onboarding/validate
    // ------------------------------------------------------------------
    let project_entry_toml = (ProjectsConfig {
        version: 1,
        projects: vec![inspect.draft_project_entry.clone()],
    })
    .to_toml_string()
    .unwrap();
    let (st2, body2) = post_local_json(
        &router,
        "/local/v1/onboarding/validate",
        &json!({
            "repo_toml": inspect.draft_tsf_toml,
            "project_entry_toml": project_entry_toml,
        }),
        None,
    )
    .await;
    assert_eq!(st2, StatusCode::OK, "step 2 failed: {body2}");
    let validated: OnboardingValidateResponse = serde_json::from_value(body2).unwrap();
    assert!(validated.valid, "errors: {:?}", validated.errors);
    assert!(validated.validation_evidence_sha256.is_some());

    // ------------------------------------------------------------------
    // Guard: Step 4 BEFORE Step 3 MUST fail closed (409 dry_run_receipt_required)
    // ------------------------------------------------------------------
    let (st4_early, body4_early) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": inspect.draft_tsf_toml,
            "project_entry": inspect.draft_project_entry,
        }),
        None,
    )
    .await;
    assert_eq!(st4_early, StatusCode::CONFLICT);
    assert_eq!(body4_early["code"], "dry_run_receipt_required");

    // ------------------------------------------------------------------
    // Step 3: POST /local/v1/onboarding/dry-run (failing check -> NO receipt + scrubbed secrets;
    //         then passing check -> writes 0600 OnboardingDryRunCheckReceipt)
    // ------------------------------------------------------------------
    dry_run.set_behavior(MockDryRunBehavior {
        runner_isolation: "disposable_runner".to_string(),
        preflight_passed: true,
        checks_passed: false,
        output: "test failed with Authorization: Bearer ghp_SuperSecretToken123456789012345678901234".to_string(),
    });
    let (st3_fail, body3_fail) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": inspect.draft_tsf_toml,
            "pool": "linux-standard",
        }),
        None,
    )
    .await;
    assert_eq!(st3_fail, StatusCode::OK);
    let dry_fail: OnboardingDryRunResponse = serde_json::from_value(body3_fail).unwrap();
    assert!(!dry_fail.passed);
    assert!(!dry_fail.receipt_written);
    assert!(dry_fail.dry_run_checks_sha256.is_none());
    assert!(
        dry_fail
            .check_results
            .iter()
            .all(|r| !r.output.contains("ghp_SuperSecretToken")),
        "secrets must be scrubbed from failure logs: {:?}",
        dry_fail.check_results
    );
    let receipt_path = tmp
        .path()
        .join("onboarding-dry-run")
        .join(format!("mikeacjones__sample-rust__{INITIAL_PINNED_SHA}.json"));
    assert!(
        !receipt_path.exists(),
        "failing dry-run must never write a passing receipt"
    );

    // Now pass inside disposable Runner -> writes 0600 receipt verified by HostOnboardingDryRunCheckVerifier!
    dry_run.set_behavior(MockDryRunBehavior {
        runner_isolation: "disposable_runner".to_string(),
        preflight_passed: true,
        checks_passed: true,
        output: "ok".to_string(),
    });
    let (st3_ok, body3_ok) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": inspect.draft_tsf_toml,
            "pool": "linux-standard",
        }),
        None,
    )
    .await;
    assert_eq!(st3_ok, StatusCode::OK, "step 3 failed: {body3_ok}");
    let dry_ok: OnboardingDryRunResponse = serde_json::from_value(body3_ok).unwrap();
    assert!(dry_ok.passed);
    assert!(dry_ok.preflight_passed);
    assert!(dry_ok.checks_passed);
    assert!(dry_ok.receipt_written);
    let receipt_digest = dry_ok.dry_run_checks_sha256.clone().unwrap();
    assert!(receipt_path.exists());
    let mode = fs::metadata(&receipt_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "dry-run receipt must be 0600");

    // Verify exact compatibility with HostOnboardingDryRunCheckVerifier!
    let verified_digest = HostOnboardingDryRunCheckVerifier
        .verify_dry_run_checks(
            tmp.path(),
            "mikeacjones",
            "sample-rust",
            INITIAL_PINNED_SHA,
            &dry_ok.tsf_toml_sha256,
            &parsed_draft,
        )
        .unwrap();
    assert_eq!(verified_digest, receipt_digest);

    // ------------------------------------------------------------------
    // Step 4: POST /local/v1/onboarding/open-config-pr (Approval Card #1)
    //         + resolve via POST /local/v1/onboarding/approvals/{aid}
    // ------------------------------------------------------------------
    let (st4, body4) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": inspect.draft_tsf_toml,
            "project_entry": inspect.draft_project_entry,
        }),
        None,
    )
    .await;
    assert_eq!(st4, StatusCode::OK, "step 4 failed: {body4}");
    let card1: OnboardingProposalResponse = serde_json::from_value(body4).unwrap();
    assert_eq!(card1.approval.operation, "onboarding.open_config_pr");
    assert_eq!(card1.approval.required_authority, RequiredAuthority::LocalUds);
    assert_eq!(card1.proposal.origin, ProposalOrigin::DeterministicWizard);
    assert_eq!(card1.approval.base_sha.as_deref(), Some(INITIAL_PINNED_SHA));
    assert_eq!(card1.approval.target, "mikeacjones/sample-rust@main");

    let (st4_res, body4_res) = post_local_json(
        &router,
        &format!("/local/v1/onboarding/approvals/{}", card1.approval.approval_id),
        &approve_body_for_rev(&card1.approval, card1.writer_revision),
        Some("idem-p3f-card1"),
    )
    .await;
    assert_eq!(st4_res, StatusCode::OK, "card 1 approve failed: {body4_res}");
    assert_eq!(body4_res["config_pr"]["pr_number"], 42);
    assert_eq!(body4_res["config_pr"]["default_branch"], "main");
    assert_eq!(body4_res["config_pr"]["head_sha"], MOCK_PR_HEAD_SHA);
    let card1_branch = body4_res["config_pr"]["branch_name"]
        .as_str()
        .unwrap()
        .to_string();
    let card1_decision: ApprovalDecisionResponse = serde_json::from_value(body4_res).unwrap();
    assert_eq!(card1_decision.status, ApprovalStatus::Executed);
    let card1_op_id = card1_decision.operation_id.clone().unwrap();
    assert_eq!(
        card1_branch,
        generate_config_pr_branch_name("onboarding.open_config_pr", &card1_op_id)
    );
    assert!(
        card1_decision
            .execution_result
            .as_deref()
            .unwrap_or("")
            .contains("opened PR #42")
    );
    let opened_reqs = pr_opener.captured();
    assert_eq!(opened_reqs.len(), 1);
    assert_eq!(opened_reqs[0].branch_name, card1_branch);
    assert_eq!(opened_reqs[0].base_sha, INITIAL_PINNED_SHA);
    assert_eq!(
        opened_reqs[0].tsf_toml.as_deref(),
        Some(inspect.draft_tsf_toml.as_str())
    );

    // ------------------------------------------------------------------
    // Step 5: POST /local/v1/onboarding/pr-status (unmerged -> merged + post-merge HEAD)
    // ------------------------------------------------------------------
    pr_status.set(OnboardingPrStatusResult {
        repo: "mikeacjones/sample-rust".to_string(),
        pr_number: 42,
        pr_url: "https://github.com/mikeacjones/sample-rust/pull/42".to_string(),
        state: "open".to_string(),
        merged: false,
        default_branch: "main".to_string(),
        base_branch: Some("main".to_string()),
        head_branch: Some(card1_branch.clone()),
        head_sha: Some(MOCK_PR_HEAD_SHA.to_string()),
        merge_commit_sha: None,
        enrolled_base_sha: None,
    });
    let (st5_open, body5_open) = post_local_json(
        &router,
        "/local/v1/onboarding/pr-status",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "approval_id": card1.approval.approval_id,
            "pr_number": 42,
        }),
        None,
    )
    .await;
    assert_eq!(st5_open, StatusCode::OK, "pr-status open failed: {body5_open}");
    let pr_open: OnboardingPrStatusResult = serde_json::from_value(body5_open).unwrap();
    assert!(!pr_open.merged);
    assert!(pr_open.enrolled_base_sha.is_none());

    // Simulate human merging PR #42 on GitHub -> default branch advances to POST_MERGE_SHA.
    pr_status.set(OnboardingPrStatusResult {
        repo: "mikeacjones/sample-rust".to_string(),
        pr_number: 42,
        pr_url: "https://github.com/mikeacjones/sample-rust/pull/42".to_string(),
        state: "closed".to_string(),
        merged: true,
        default_branch: "main".to_string(),
        base_branch: Some("main".to_string()),
        head_branch: Some(card1_branch.clone()),
        head_sha: Some(MOCK_PR_HEAD_SHA.to_string()),
        merge_commit_sha: Some(POST_MERGE_SHA.to_string()),
        enrolled_base_sha: Some(POST_MERGE_SHA.to_string()),
    });
    head_verifier.set_head_sha(POST_MERGE_SHA);
    head_verifier.set_tsf_toml(&inspect.draft_tsf_toml);

    let (st5_merged, body5_merged) = post_local_json(
        &router,
        "/local/v1/onboarding/pr-status",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "approval_id": card1.approval.approval_id,
            "operation_id": card1_op_id,
            "pr_number": 42,
        }),
        None,
    )
    .await;
    assert_eq!(st5_merged, StatusCode::OK, "pr-status merged failed: {body5_merged}");
    let pr_merged: OnboardingPrStatusResult = serde_json::from_value(body5_merged).unwrap();
    assert!(pr_merged.merged);
    assert_eq!(pr_merged.enrolled_base_sha.as_deref(), Some(POST_MERGE_SHA));

    // Produce passing disposable Runner dry-run receipt at exact `enrolled_base_sha`.
    let (st3_post, body3_post) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": POST_MERGE_SHA,
            "tsf_toml": inspect.draft_tsf_toml,
        }),
        None,
    )
    .await;
    assert_eq!(st3_post, StatusCode::OK, "post-merge dry-run failed: {body3_post}");
    let dry_post: OnboardingDryRunResponse = serde_json::from_value(body3_post).unwrap();
    assert!(dry_post.passed && dry_post.receipt_written);

    // ------------------------------------------------------------------
    // Step 6: POST /local/v1/onboarding/enroll (Approval Card #2)
    //         - Reject autonomous_squash with 403 `autonomy_graduation_cli_only`
    //         - Enroll human_merge -> approve -> atomic flock CAS write to projects.toml
    // ------------------------------------------------------------------
    let mut forbidden_entry = inspect.draft_project_entry.clone();
    forbidden_entry.autonomy_mode = AutonomyMode::AutonomousSquash;
    let (st6_forb, body6_forb) = post_local_json(
        &router,
        "/local/v1/onboarding/enroll",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "enrolled_base_sha": POST_MERGE_SHA,
            "project_entry": forbidden_entry,
        }),
        None,
    )
    .await;
    assert_eq!(st6_forb, StatusCode::FORBIDDEN);
    assert_eq!(body6_forb["code"], ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY);

    let (st6, body6) = post_local_json(
        &router,
        "/local/v1/onboarding/enroll",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "enrolled_base_sha": POST_MERGE_SHA,
            "project_entry": inspect.draft_project_entry,
        }),
        None,
    )
    .await;
    assert_eq!(st6, StatusCode::OK, "step 6 failed: {body6}");
    let card2: OnboardingProposalResponse = serde_json::from_value(body6).unwrap();
    assert_eq!(card2.approval.operation, "onboarding.enroll");
    assert_eq!(card2.approval.required_authority, RequiredAuthority::LocalUds);
    assert_eq!(card2.proposal.origin, ProposalOrigin::DeterministicWizard);
    assert_eq!(card2.approval.base_sha.as_deref(), Some(POST_MERGE_SHA));
    assert!(card2.registry_revision.is_some());
    // Deterministic wizard reuses the same onboarding session across Step 4 & Step 6.
    assert_eq!(card2.session_id, card1.session_id);

    let (st6_res, body6_res) = post_local_json(
        &router,
        &format!("/local/v1/onboarding/approvals/{}", card2.approval.approval_id),
        &approve_body_for_rev(&card2.approval, card2.writer_revision),
        Some("idem-p3f-card2"),
    )
    .await;
    assert_eq!(st6_res, StatusCode::OK, "card 2 approve failed: {body6_res}");
    let card2_decision: ApprovalDecisionResponse = serde_json::from_value(body6_res).unwrap();
    assert_eq!(card2_decision.status, ApprovalStatus::Executed);

    // Verify `projects.toml` was atomically written and Rulesets were reconciled live!
    let written_raw = fs::read_to_string(tmp.path().join("projects.toml")).unwrap();
    let written_cfg = ProjectsConfig::from_toml_str(&written_raw).unwrap();
    assert_eq!(written_cfg.projects.len(), 1);
    assert_eq!(written_cfg.projects[0].project_id, "sample-rust");
    assert_eq!(written_cfg.projects[0].autonomy_mode, AutonomyMode::HumanMerge);
    assert!(!written_cfg.projects[0].schedules_enabled);
    assert_eq!(reconciler.live_calls().len(), 1);

    // Re-running Step 1 inspect now reports `already_enrolled == true`.
    let (st1_after, body1_after) = post_local_json(
        &router,
        "/local/v1/onboarding/inspect",
        &json!({ "repo": "mikeacjones/sample-rust" }),
        None,
    )
    .await;
    assert_eq!(st1_after, StatusCode::OK);
    let inspect_after: OnboardingInspectResponse = serde_json::from_value(body1_after).unwrap();
    assert!(inspect_after.already_enrolled);
    assert_eq!(dry_run.invocations().len(), 3);
}

#[tokio::test]
async fn p3f_enroll_fails_409_on_concurrent_registry_edit_or_moved_head() {
    let TestHarness {
        tmp,
        state,
        head_verifier,
        reconciler,
        ..
    } = build_test_harness();
    let router = build_local_helper_router(
        state.clone(),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let draft_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 25);
    head_verifier.set_head_sha(POST_MERGE_SHA);
    head_verifier.set_tsf_toml(&draft_toml);

    // Produce passing dry-run receipt at POST_MERGE_SHA.
    let (st_dry, _) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": POST_MERGE_SHA,
            "tsf_toml": draft_toml,
        }),
        None,
    )
    .await;
    assert_eq!(st_dry, StatusCode::OK);

    // 1. Create Approval Card #2, then simulate remote HEAD moving before approval execution.
    let (st_card_a, body_card_a) = post_local_json(
        &router,
        "/local/v1/onboarding/enroll",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "enrolled_base_sha": POST_MERGE_SHA,
            "project_entry": draft_entry,
        }),
        None,
    )
    .await;
    assert_eq!(st_card_a, StatusCode::OK, "card A failed: {body_card_a}");
    let card_a: OnboardingProposalResponse = serde_json::from_value(body_card_a).unwrap();

    head_verifier.set_head_sha(MOVED_HEAD_SHA);
    let (st_res_a, body_res_a) = post_local_json(
        &router,
        &format!("/local/v1/onboarding/approvals/{}", card_a.approval.approval_id),
        &approve_body_for(&card_a.approval),
        Some("idem-moved-head"),
    )
    .await;
    assert_eq!(st_res_a, StatusCode::CONFLICT, "moved HEAD must fail 409: {body_res_a}");
    let dec_a: ApprovalDecisionResponse = serde_json::from_value(body_res_a).unwrap();
    assert_eq!(dec_a.status, ApprovalStatus::Failed);
    assert!(!tmp.path().join("projects.toml").exists());
    assert!(reconciler.live_calls().is_empty());

    // 2. Restore HEAD, create Approval Card #2b, then simulate concurrent `projects.toml` edit.
    head_verifier.set_head_sha(POST_MERGE_SHA);
    let (st_card_b, body_card_b) = post_local_json(
        &router,
        "/local/v1/onboarding/enroll",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "enrolled_base_sha": POST_MERGE_SHA,
            "project_entry": draft_entry,
        }),
        None,
    )
    .await;
    assert_eq!(st_card_b, StatusCode::OK);
    let card_b: OnboardingProposalResponse = serde_json::from_value(body_card_b).unwrap();

    // Concurrent edit writes another project to `projects.toml` before card B executes!
    let other_cfg = ProjectsConfig {
        version: 1,
        projects: vec![synthesize_draft_project_entry("mikeacjones", "other-repo", 20)],
    };
    fs::write(
        tmp.path().join("projects.toml"),
        other_cfg.to_toml_string().unwrap(),
    )
    .unwrap();

    let (st_res_b, body_res_b) = post_local_json(
        &router,
        &format!("/local/v1/onboarding/approvals/{}", card_b.approval.approval_id),
        &approve_body_for(&card_b.approval),
        Some("idem-cas-race"),
    )
    .await;
    assert_eq!(st_res_b, StatusCode::CONFLICT, "concurrent edit must fail 409: {body_res_b}");
    let dec_b: ApprovalDecisionResponse = serde_json::from_value(body_res_b).unwrap();
    assert_eq!(dec_b.status, ApprovalStatus::Failed);
    assert!(reconciler.live_calls().is_empty());
}

#[tokio::test]
async fn p3f_config_open_pr_pipeline_authoring_executes_locally_and_rejects_remote() {
    let TestHarness {
        tmp,
        state,
        pr_opener,
        reconciler,
        ..
    } = build_test_harness();
    let uds_router = build_local_helper_router(
        state.clone(),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let watch_toml = "version = 1\nname = \"nightly-watch\"\n";

    // Step 1: Inspect the repository so a pinned read-only snapshot exists for V2 workflow inventory verification.
    let (st_insp, body_insp) = post_local_json(
        &uds_router,
        "/local/v1/onboarding/inspect",
        &json!({ "repo": "mikeacjones/sample-rust" }),
        None,
    )
    .await;
    assert_eq!(st_insp, StatusCode::OK, "inspect failed: {body_insp}");

    // Produce a real disposable Runner dry-run receipt for the candidate `.tsf.toml`.
    let (st_dry, body_dry) = post_local_json(
        &uds_router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "extra_files": {
                ".tsf/watches/nightly.toml": watch_toml,
            },
        }),
        None,
    )
    .await;
    assert_eq!(st_dry, StatusCode::OK, "dry-run failed: {body_dry}");
    let dry_res: OnboardingDryRunResponse = serde_json::from_value(body_dry).unwrap();
    assert!(dry_res.dry_run_checks_sha256.is_some());

    // Create a `pipeline_authoring` session, a real turn, and a validated `config.open_pr` card.
    let now_ms = current_unix_ms();
    let mut extra_files = BTreeMap::new();
    extra_files.insert(".tsf/watches/nightly.toml".to_string(), watch_toml.to_string());
    let draft_cfg = tsf_policy::config::RepoConfig::from_toml_str(&draft_toml).unwrap();
    let extra_sha = tsf_bin::ui::onboarding_routes::compute_extra_files_sha256(&extra_files);
    let dry_run_digest = state
        .dry_run_check_verifier
        .verify_dry_run_checks_with_repo_context(
            tmp.path(),
            "mikeacjones",
            "sample-rust",
            INITIAL_PINNED_SHA,
            &sha256_hex(draft_toml.as_bytes()),
            &draft_cfg,
            Some(&extra_sha),
            None,
            None,
            Some("main"),
        )
        .unwrap();
    let existing_files = BTreeMap::new();
    let canonical_diff =
        render_config_pr_canonical_diff(&existing_files, Some(&draft_toml), &extra_files);
    let app_ids = BTreeMap::new();
    let policy_revision =
        compute_config_pr_policy_revision("mikeacjones/sample-rust", "main", None, &app_ids);
    let validation_evidence = compute_config_pr_validation_evidence(
        tmp.path(),
        Some(reconciler.as_ref()),
        &app_ids,
        "mikeacjones/sample-rust",
        INITIAL_PINNED_SHA,
        Some(&draft_toml),
        None,
        &extra_files,
        Some(&dry_run_digest),
    )
    .unwrap();

    let (session_id, approval) = {
        let guard = state.ledger.lock().unwrap();
        let (sess, _) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::PipelineAuthoring,
                project_id: Some("sample-rust".into()),
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(INITIAL_PINNED_SHA.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Author watch config".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("pipeline-authoring-test".into()),
                now_ms,
            })
            .unwrap();
        let turn = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "turn-authoring-1".into(),
                prompt: "Add nightly watch config".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: 1,
                now_ms: now_ms + 50,
            })
            .unwrap();
        guard
            .mark_turn_running(&sess.session_id, &turn.turn_id, "codex", None, "app_server", None, false, None, now_ms + 55)
            .unwrap();
        let payload = OpenConfigPrPayload {
            repo: "mikeacjones/sample-rust".to_string(),
            default_branch: "main".to_string(),
            base_sha: INITIAL_PINNED_SHA.to_string(),
            branch_name: "tsf/pipeline-11111111".to_string(),
            tsf_toml: Some(draft_toml.clone()),
            tsf_toml_sha256: Some(sha256_hex(draft_toml.as_bytes())),
            project_entry: None,
            title: Some("chore(tsf): add nightly watch".to_string()),
            body: Some("Adds .tsf/watches/nightly.toml".to_string()),
            extra_files,
        };
        let (_, apr) = guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sess.session_id.clone(),
                turn_id: Some(turn.turn_id),
                origin: ProposalOrigin::AgentTurn,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "config.open_pr".into(),
                target: "mikeacjones/sample-rust@main".into(),
                base_sha: Some(INITIAL_PINNED_SHA.into()),
                diff_text: Some(canonical_diff),
                canonical_payload: serde_json::to_string(&payload).unwrap(),
                validation_evidence_sha256: Some(validation_evidence),
                registry_revision: None,
                policy_revision: Some(policy_revision),
                summary: "Open pipeline config PR".into(),
                authorized_principal: "device:dev_local_uds".into(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms: now_ms + 100,
            })
            .unwrap();
        (sess.session_id, apr)
    };

    // Remote caller attempting to approve `config.open_pr` via session route MUST get 403 local_uds_required.
    let mut headers = HeaderMap::new();
    headers.insert("idempotency-key", "idem-remote-blocked".parse().unwrap());
    let remote_resp = tsf_bin::ui::console_routes::handle_resolve_approval(
        State(state.clone()),
        Extension(remote_caller()),
        headers,
        AxumPath((session_id.clone(), approval.approval_id.clone())),
        Json(ApprovalDecisionRequest {
            decision: ApprovalDecision::Approve,
            expected_nonce: approval.nonce.clone(),
            expected_diff_sha256: approval.diff_sha256.clone(),
            expected_base_sha: approval.base_sha.clone(),
            expected_validation_evidence_sha256: approval.validation_evidence_sha256.clone(),
            expected_registry_revision: approval.registry_revision.clone(),
            expected_policy_revision: approval.policy_revision.clone(),
            writer_revision: 1,
        }),
    )
    .await
    .into_response();
    assert_eq!(remote_resp.status(), StatusCode::FORBIDDEN);
    assert!(pr_opener.captured().is_empty());

    // Local Mac UDS approval executes `config.open_pr` via `OnboardingPrOpener`!
    let (st_ok, body_ok) = post_local_json(
        &uds_router,
        &format!("/local/v1/sessions/{session_id}/approvals/{}", approval.approval_id),
        &approve_body_for(&approval),
        Some("idem-local-config-pr"),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "config.open_pr failed: {body_ok}");
    assert_eq!(body_ok["config_pr"]["pr_number"], 42);
    let dec: ApprovalDecisionResponse = serde_json::from_value(body_ok).unwrap();
    assert_eq!(dec.status, ApprovalStatus::Executed);
    let captured = pr_opener.captured();
    assert_eq!(captured.len(), 1);
    assert!(
        captured[0].branch_name.starts_with("tsf/config-"),
        "expected server-generated tsf/config-* branch, got '{}'",
        captured[0].branch_name
    );
    assert_eq!(
        captured[0].extra_files.get(".tsf/watches/nightly.toml").map(String::as_str),
        Some(watch_toml)
    );
}

#[tokio::test]
async fn p3f_disposable_docker_dry_run_args_and_stack_detection_invariants() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("workspace");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
    fs::write(ws.join("project.yml"), "name: Demo\n").unwrap();
    let stacks = detect_repo_stacks(&ws);
    assert!(stacks.contains(&"rust".to_string()));
    assert!(stacks.contains(&"xcode".to_string()));

    let draft = synthesize_draft_tsf_toml("main", &stacks);
    let parsed = RepoConfig::from_toml_str(&draft).unwrap();
    assert_eq!(parsed.runner.pool, RunnerPool::MacosXcode);
    assert!(parsed.runner.timeout_minutes <= 40);

    // Assert production `DockerRunnerBackend` launch argv invariants captured via fake `docker`.
    let log_file = tmp.path().join("docker-hardening.log");
    let fake_docker = tmp.path().join("fake-docker-hardening.sh");
    write_runner_backend_fake_docker(&fake_docker, Some(&log_file), "echo HARDENING_OK");
    let executor = LiveDisposableOnboardingDryRunExecutor {
        docker_bin: fake_docker,
        ..Default::default()
    };
    let (exit_code, output, _dur_ms, timed_out, container_name) = executor
        .run_disposable_docker_step(
            &ws,
            RunnerPool::LinuxStandard,
            "echo HARDENING_OK",
            Instant::now() + Duration::from_secs(10),
        )
        .await
        .expect("production DockerRunnerBackend step should succeed");
    assert_eq!(exit_code, 0);
    assert!(!timed_out);
    assert!(output.contains("HARDENING_OK"));
    assert!(container_name.starts_with("tsf-run-"));

    let docker_log = fs::read_to_string(&log_file).unwrap();
    let run_line = docker_log
        .lines()
        .find(|line| line.starts_with("run -d "))
        .unwrap_or_else(|| panic!("expected production `docker run -d` invocation in log:\n{docker_log}"));
    assert!(run_line.contains("--init"), "missing --init: {run_line}");
    assert!(
        run_line.contains(&format!("--name {container_name}")),
        "missing explicit container --name: {run_line}"
    );
    assert!(
        run_line.contains("--memory=8192m"),
        "missing admitted --memory=8192m: {run_line}"
    );
    assert!(
        run_line.contains("--memory-swap=8192m"),
        "missing admitted --memory-swap=8192m: {run_line}"
    );
    assert!(run_line.contains("--cpus=4"), "missing admitted --cpus=4: {run_line}");
    assert!(
        run_line.contains("--pids-limit=1024"),
        "missing --pids-limit: {run_line}"
    );
    assert!(
        run_line.contains("--tmpfs /tmp:rw,exec,size=2g"),
        "missing bounded --tmpfs /tmp: {run_line}"
    );
    assert!(
        run_line.contains("tsf.managed=true"),
        "missing tsf.managed=true ownership label: {run_line}"
    );
    assert!(
        run_line.contains("tsf.platform_id=studio-linux-base"),
        "missing tsf.platform_id label: {run_line}"
    );
    assert!(
        run_line.contains("sha256:1111111111111111111111111111111111111111111111111111111111111111"),
        "container MUST launch by immutable image digest, never mutable tag: {run_line}"
    );
    assert!(
        !run_line.contains("docker.sock"),
        "production container MUST NEVER mount Docker socket: {run_line}"
    );
    assert!(
        !run_line.contains("--privileged"),
        "workload container MUST NEVER run --privileged: {run_line}"
    );
    assert!(
        !run_line.contains(":/workspace"),
        "workspace MUST be streamed via tar, never host bind-mounted: {run_line}"
    );
    assert!(
        docker_log
            .lines()
            .any(|line| line == format!("rm -f {container_name}")),
        "disposable container MUST be removed via `docker rm -f {container_name}`:\n{docker_log}"
    );

    // `macos-xcode` MUST NEVER use Docker (must use disposable Tart VM over softnet).
    assert!(
        executor
            .run_disposable_docker_step(
                &ws,
                RunnerPool::MacosXcode,
                "xcodebuild test",
                Instant::now() + Duration::from_secs(5),
            )
            .await
            .is_err()
    );
}

#[tokio::test]
async fn p3f_dry_run_rejects_invalid_toml_non_isolated_runner_and_unsafe_extra_files() {
    let TestHarness {
        tmp,
        state,
        dry_run,
        pr_opener,
        ..
    } = build_test_harness();
    let router = build_local_helper_router(
        state.clone(),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);

    // 1. Invalid .tsf.toml (unknown field / timeout > 40 / empty checks) fails closed 400.
    let (st_bad_toml, body_bad_toml) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": "version = 1\nunknown_field = true\n",
        }),
        None,
    )
    .await;
    assert_eq!(st_bad_toml, StatusCode::BAD_REQUEST);
    assert_eq!(body_bad_toml["code"], "invalid_tsf_toml");

    // 2. Pool mismatch fails closed 400.
    let (st_pool, body_pool) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "pool": "macos-xcode",
        }),
        None,
    )
    .await;
    assert_eq!(st_pool, StatusCode::BAD_REQUEST);
    assert_eq!(body_pool["code"], "pool_mismatch");

    // 3. Non-isolated runner_isolation ("host_shell") MUST NOT write a passing receipt!
    dry_run.set_behavior(MockDryRunBehavior {
        runner_isolation: "host_shell".to_string(),
        preflight_passed: true,
        checks_passed: true,
        output: "ran on host".to_string(),
    });
    let (st_non_iso, body_non_iso) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
        }),
        None,
    )
    .await;
    assert_eq!(st_non_iso, StatusCode::OK);
    let non_iso: OnboardingDryRunResponse = serde_json::from_value(body_non_iso).unwrap();
    assert!(!non_iso.passed);
    assert!(!non_iso.receipt_written);
    assert!(
        !tmp.path()
            .join("onboarding-dry-run")
            .join(format!("mikeacjones__sample-rust__{INITIAL_PINNED_SHA}.json"))
            .exists()
    );

    // 4. `config.open_pr` with path traversal in `extra_files` fails safely (`409` / `Failed`)
    //    and NEVER invokes `OnboardingPrOpener`.
    let now_ms = current_unix_ms();
    let (session_id, bad_apr) = {
        let guard = state.ledger.lock().unwrap();
        let (sess, _) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::PipelineAuthoring,
                project_id: Some("sample-rust".into()),
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(INITIAL_PINNED_SHA.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Bad path test".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("bad-path-session".into()),
                now_ms,
            })
            .unwrap();
        let mut extra_files = BTreeMap::new();
        extra_files.insert("../escape.sh".to_string(), "#!/bin/sh\necho pwn\n".to_string());
        let payload = OpenConfigPrPayload {
            repo: "mikeacjones/sample-rust".to_string(),
            default_branch: "main".to_string(),
            base_sha: INITIAL_PINNED_SHA.to_string(),
            branch_name: "tsf/bad-path".to_string(),
            tsf_toml: None,
            tsf_toml_sha256: None,
            project_entry: None,
            title: Some("bad".to_string()),
            body: Some("bad".to_string()),
            extra_files,
        };
        let (_, apr) = guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sess.session_id.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "config.open_pr".into(),
                target: "mikeacjones/sample-rust@main".into(),
                base_sha: Some(INITIAL_PINNED_SHA.into()),
                diff_text: Some("+bad\n".into()),
                canonical_payload: serde_json::to_string(&payload).unwrap(),
                validation_evidence_sha256: Some("abc".into()),
                registry_revision: None,
                policy_revision: Some("sha256:test".into()),
                summary: "bad path".into(),
                authorized_principal: "device:dev_local_uds".into(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms: now_ms + 100,
            })
            .unwrap();
        (sess.session_id, apr)
    };

    let (st_bad_pr, body_bad_pr) = post_local_json(
        &router,
        &format!("/local/v1/sessions/{session_id}/approvals/{}", bad_apr.approval_id),
        &approve_body_for(&bad_apr),
        Some("idem-bad-extra-file"),
    )
    .await;
    assert_eq!(st_bad_pr, StatusCode::CONFLICT, "unsafe path must fail: {body_bad_pr}");
    let bad_dec: ApprovalDecisionResponse = serde_json::from_value(body_bad_pr).unwrap();
    assert_eq!(bad_dec.status, ApprovalStatus::Failed);
    assert!(pr_opener.captured().is_empty());
}

// ===========================================================================
// Codex Review Regression Tests — Findings #1, #2, #3, #4, #5, #12, #14, #15, #16
// ===========================================================================

fn run_git_ok(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed in {}: {}",
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn write_executable_script(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Helper creating a real local bare git repo with default branch `main`, returning
/// `(bare_repo_path, head_sha)`. Optionally invokes `populate` to create tracked files/symlinks.
fn create_local_bare_repo<F>(root: &Path, populate: F) -> (std::path::PathBuf, String)
where
    F: FnOnce(&Path),
{
    let bare = root.join("origin.git");
    let seed = root.join("seed");
    fs::create_dir_all(&bare).unwrap();
    fs::create_dir_all(&seed).unwrap();
    run_git_ok(&bare, &["init", "--bare", "--initial-branch=main"]);
    run_git_ok(&seed, &["init", "--initial-branch=main"]);
    run_git_ok(&seed, &["config", "user.name", "Test"]);
    run_git_ok(&seed, &["config", "user.email", "test@example.com"]);
    run_git_ok(&seed, &["config", "commit.gpgsign", "false"]);
    fs::write(seed.join("README.md"), "# test\n").unwrap();
    populate(&seed);
    run_git_ok(&seed, &["add", "-A"]);
    run_git_ok(&seed, &["commit", "-m", "initial"]);
    let sha = run_git_ok(&seed, &["rev-parse", "HEAD"]);
    run_git_ok(&seed, &["remote", "add", "origin", bare.to_str().unwrap()]);
    run_git_ok(&seed, &["push", "-u", "origin", "main"]);
    run_git_ok(&bare, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    (bare, sha)
}

#[tokio::test]
async fn p3f_finding1_symlink_escape_rejected_in_dry_run_and_pr_preparation() {
    let tmp = TempDir::new().unwrap();
    let sentinel = tmp.path().join("outside-sentinel.txt");
    fs::write(&sentinel, "UNTOUCHED_SENTINEL").unwrap();
    let outside_dir = tmp.path().join("outside-dir");
    fs::create_dir_all(&outside_dir).unwrap();

    // Direct confined-write traversal / symlink rejections.
    let direct_root = tmp.path().join("confined-root");
    fs::create_dir_all(&direct_root).unwrap();
    assert!(write_confined_file(&direct_root, Path::new("../escape"), b"x").is_err());
    assert!(write_confined_file(&direct_root, Path::new("/etc/passwd"), b"x").is_err());
    assert!(write_confined_file(&direct_root, Path::new(".git/hooks/pre-commit"), b"x").is_err());

    // 1. Bare repo with tracked symlink `.tsf.toml -> sentinel` MUST be rejected by BOTH
    //    dry-run overlay AND config PR preparation, leaving `sentinel` completely untouched!
    let repo_a_root = tmp.path().join("repo-a");
    let (bare_a, sha_a) = create_local_bare_repo(&repo_a_root, |seed| {
        std::os::unix::fs::symlink(&sentinel, seed.join(".tsf.toml")).unwrap();
    });
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let repo_cfg = RepoConfig::from_toml_str(&draft_toml).unwrap();

    let dry_exec = LiveDisposableOnboardingDryRunExecutor {
        remote_url_override: Some(bare_a.to_str().unwrap().to_string()),
        ..Default::default()
    };
    let dry_err = dry_exec
        .execute_dry_run(OnboardingDryRunExecutionInput {
            owner: "mikeacjones".into(),
            repo: "symlink-repo".into(),
            base_sha: sha_a.clone(),
            tsf_toml: draft_toml.clone(),
            repo_cfg,
            pool: RunnerPool::LinuxStandard,
            timeout_minutes: 5,
            state_dir: tmp.path().to_path_buf(),
        })
        .await
        .expect_err("dry-run overlay must reject symlinked .tsf.toml");
    assert!(
        dry_err.contains("symlink"),
        "expected symlink error in dry-run overlay, got: {dry_err}"
    );
    assert_eq!(fs::read_to_string(&sentinel).unwrap(), "UNTOUCHED_SENTINEL");

    let fake_gh = tmp.path().join("fake-gh");
    write_executable_script(
        &fake_gh,
        "#!/bin/sh\necho 'https://github.com/mikeacjones/symlink-repo/pull/99'\n",
    );
    let pr_opener_a =
        LiveGhOnboardingPrOpener::new(&fake_gh).with_remote_url_override(bare_a.to_str().unwrap());
    let pr_err_a = pr_opener_a
        .open_config_pr(OpenConfigPrExecutionRequest {
            operation_id: "op_symlink_a_123456".into(),
            owner: "mikeacjones".into(),
            repo: "symlink-repo".into(),
            default_branch: "main".into(),
            base_sha: sha_a,
            branch_name: "tsf/onboard-symlinka1234".into(),
            tsf_toml: Some(draft_toml.clone()),
            extra_files: BTreeMap::new(),
            expected_diff_sha256: None,
            title: "add .tsf.toml".into(),
            body: "body".into(),
            state_dir: Some(tmp.path().to_path_buf()),
        })
        .await
        .expect_err("PR preparation must reject symlinked .tsf.toml");
    assert!(
        matches!(&pr_err_a, OpenConfigPrError::PreMutation(msg) if msg.contains("symlink")),
        "expected PreMutation symlink error, got: {pr_err_a:?}"
    );
    assert_eq!(fs::read_to_string(&sentinel).unwrap(), "UNTOUCHED_SENTINEL");

    // 2. Bare repo with tracked ancestor symlink `.tsf -> outside_dir` MUST reject writing
    //    `extra_files[".tsf/watches/nightly.toml"]`, leaving `outside_dir` completely untouched!
    let repo_b_root = tmp.path().join("repo-b");
    let (bare_b, sha_b) = create_local_bare_repo(&repo_b_root, |seed| {
        std::os::unix::fs::symlink(&outside_dir, seed.join(".tsf")).unwrap();
    });
    let pr_opener_b =
        LiveGhOnboardingPrOpener::new(&fake_gh).with_remote_url_override(bare_b.to_str().unwrap());
    let mut extras = BTreeMap::new();
    extras.insert(".tsf/watches/nightly.toml".into(), "pwned = true\n".into());
    let pr_err_b = pr_opener_b
        .open_config_pr(OpenConfigPrExecutionRequest {
            operation_id: "op_symlink_b_123456".into(),
            owner: "mikeacjones".into(),
            repo: "symlink-repo-b".into(),
            default_branch: "main".into(),
            base_sha: sha_b,
            branch_name: "tsf/config-symlinkb1234".into(),
            tsf_toml: None,
            extra_files: extras,
            expected_diff_sha256: None,
            title: "add watch".into(),
            body: "body".into(),
            state_dir: Some(tmp.path().to_path_buf()),
        })
        .await
        .expect_err("PR preparation must reject symlinked .tsf ancestor directory");
    assert!(
        matches!(&pr_err_b, OpenConfigPrError::PreMutation(msg) if msg.contains("symlink")),
        "expected PreMutation symlink ancestor error, got: {pr_err_b:?}"
    );
    assert!(!outside_dir.join("watches").exists());
}

#[tokio::test]
async fn p3f_finding2_config_pr_forbids_default_branch_and_uses_server_generated_branch() {
    let tmp = TempDir::new().unwrap();
    let (bare, base_sha) = create_local_bare_repo(tmp.path(), |_| {});
    let fake_gh = tmp.path().join("fake-gh");
    write_executable_script(
        &fake_gh,
        "#!/bin/sh\nif [ \"$1\" = \"api\" ] && [ \"$4\" = \"user\" ]; then\n  echo '{\"login\":\"mikeacjones\"}'\n  exit 0\nfi\necho 'https://github.com/mikeacjones/sample-rust/pull/77'\n",
    );

    // 1. Direct call to LiveGhOnboardingPrOpener with `branch_name == "main"` MUST be rejected!
    let live_opener = Arc::new(
        LiveGhOnboardingPrOpener::new(&fake_gh).with_remote_url_override(bare.to_str().unwrap()),
    );
    let direct_err = live_opener
        .open_config_pr(OpenConfigPrExecutionRequest {
            operation_id: "op_direct_main_123456".into(),
            owner: "mikeacjones".into(),
            repo: "sample-rust".into(),
            default_branch: "main".into(),
            base_sha: base_sha.clone(),
            branch_name: "main".into(),
            tsf_toml: None,
            extra_files: BTreeMap::from([("AGENTS.md".into(), "# Agents\n".into())]),
            expected_diff_sha256: None,
            title: "attempt push to main".into(),
            body: "body".into(),
            state_dir: Some(tmp.path().to_path_buf()),
        })
        .await
        .expect_err("direct push to main must fail");
    assert!(matches!(direct_err, OpenConfigPrError::PreMutation(_)));
    assert_eq!(run_git_ok(&bare, &["rev-parse", "refs/heads/main"]), base_sha);

    // 2. Approval payload supplying `branch_name: "main"` MUST be ignored by the executor and
    //    replaced with a fresh server-generated `tsf/config-*` branch; `refs/heads/main` stays
    //    at `base_sha`!
    let ledger = RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap();
    let inspector = Arc::new(MockInspector::new(InspectedRepoSnapshot {
        owner: "mikeacjones".into(),
        repo: "sample-rust".into(),
        default_branch: "main".into(),
        pinned_sha: base_sha.clone(),
        existing_tsf_toml: None,
        detected_stacks: vec!["rust".into()],
    }));
    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::new(Mutex::new(ledger)),
            projects: Arc::new(StaticProjectsProvider::new(empty_projects_config())),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 25,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(tmp.path().to_path_buf())
        .with_onboarding_inspector(inspector)
        .with_onboarding_pr_opener(live_opener),
    );
    let router = build_local_helper_router(
        state.clone(),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );

    let extra_files = BTreeMap::from([("AGENTS.md".into(), "# TSF Agents\n".into())]);
    let canonical_diff = render_config_pr_canonical_diff(&BTreeMap::new(), None, &extra_files);
    let app_ids = BTreeMap::new();
    let policy_rev =
        compute_config_pr_policy_revision("mikeacjones/sample-rust", "main", None, &app_ids);
    let val_ev = compute_config_pr_validation_evidence(
        tmp.path(),
        None,
        &app_ids,
        "mikeacjones/sample-rust",
        &base_sha,
        None,
        None,
        &extra_files,
        None,
    )
    .unwrap();
    let now_ms = current_unix_ms();
    let (session_id, approval) = {
        let guard = state.ledger.lock().unwrap();
        let (sess, _) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::PipelineAuthoring,
                project_id: Some("sample-rust".into()),
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(base_sha.clone()),
                harness: None,
                adapter_mode: "deterministic_wizard".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "test".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("finding2-sess".into()),
                now_ms,
            })
            .unwrap();
        let payload = OpenConfigPrPayload {
            repo: "mikeacjones/sample-rust".into(),
            default_branch: "main".into(),
            base_sha: base_sha.clone(),
            branch_name: "main".into(), // malicious attempt to push straight to default branch!
            tsf_toml: None,
            tsf_toml_sha256: None,
            project_entry: None,
            title: Some("chore(tsf): update AGENTS.md".into()),
            body: Some("updates AGENTS.md".into()),
            extra_files,
        };
        let (_, apr) = guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sess.session_id.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "config.open_pr".into(),
                target: "mikeacjones/sample-rust@main".into(),
                base_sha: Some(base_sha.clone()),
                diff_text: Some(canonical_diff),
                canonical_payload: serde_json::to_string(&payload).unwrap(),
                validation_evidence_sha256: Some(val_ev),
                registry_revision: None,
                policy_revision: Some(policy_rev),
                summary: "Update AGENTS.md".into(),
                authorized_principal: "device:dev_local_uds".into(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms: now_ms + 10,
            })
            .unwrap();
        (sess.session_id, apr)
    };

    let (st, body) = post_local_json(
        &router,
        &format!("/local/v1/sessions/{session_id}/approvals/{}", approval.approval_id),
        &approve_body_for(&approval),
        Some("idem-finding2-main"),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "expected server-generated branch push: {body}");
    let branch_used = body["config_pr"]["branch_name"].as_str().unwrap();
    assert!(
        branch_used.starts_with("tsf/config-"),
        "server MUST use fresh tsf/config-* branch, got '{branch_used}'"
    );
    assert_ne!(branch_used, "main");
    // Verify real bare repo `main` is completely untouched and new branch was pushed!
    assert_eq!(run_git_ok(&bare, &["rev-parse", "refs/heads/main"]), base_sha);
    let pushed_sha = run_git_ok(&bare, &["rev-parse", &format!("refs/heads/{branch_used}")]);
    assert_ne!(pushed_sha, base_sha);
}

#[tokio::test]
async fn p3f_finding3_tsf_toml_forbidden_in_extra_files_at_proposal_and_execution() {
    let TestHarness {
        state, pr_opener, ..
    } = build_test_harness();
    let router = build_local_helper_router(
        state.clone(),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let draft_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 25);

    // 1. Proposal creation rejects `.tsf.toml`, `./.tsf.toml`, and `.TSF.TOML` in `extra_files` with 400.
    for bad_key in [".tsf.toml", "./.tsf.toml", ".TSF.TOML"] {
        let (st, body) = post_local_json(
            &router,
            "/local/v1/onboarding/open-config-pr",
            &json!({
                "repo": "mikeacjones/sample-rust",
                "default_branch": "main",
                "base_sha": INITIAL_PINNED_SHA,
                "tsf_toml": draft_toml,
                "project_entry": draft_entry,
                "extra_files": {
                    bad_key: "version = 1\n[runner]\npool = \"linux-standard\"\ntimeout_minutes = 999\n"
                },
            }),
            None,
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "expected 400 for extra_files key '{bad_key}': {body}"
        );
        assert_eq!(body["code"], "forbidden_extra_file_path");
    }

    // 2. Execution time ALSO rejects `.tsf.toml` / `./.tsf.toml` / `.TSF.TOML` in `extra_files`!
    let now_ms = current_unix_ms();
    for (idx, bad_key) in [".tsf.toml", "./.tsf.toml", ".TSF.TOML"].iter().enumerate() {
        let (session_id, apr) = {
            let guard = state.ledger.lock().unwrap();
            let (sess, _) = guard
                .create_interactive_session(&CreateSessionParams {
                    profile: SessionProfile::PipelineAuthoring,
                    project_id: Some("sample-rust".into()),
                    repo: Some("mikeacjones/sample-rust".into()),
                    workitem_id: None,
                    pinned_sha: Some(INITIAL_PINNED_SHA.into()),
                    harness: None,
                    adapter_mode: "deterministic_wizard".into(),
                    execution_mode: SessionExecutionMode::DisposableRunner,
                    title: format!("bad extra {idx}"),
                    created_by_device: "dev_local_uds".into(),
                    caller_authority: CallerAuthority::LocalMacUds,
                    idempotency_key: Some(format!("finding3-sess-{idx}")),
                    now_ms,
                })
                .unwrap();
            let turn = guard
                .submit_interactive_turn(&SubmitTurnParams {
                    session_id: sess.session_id.clone(),
                    caller_device_id: "dev_local_uds".into(),
                    idempotency_key: format!("finding3-turn-{idx}"),
                    prompt: "tamper extra_files".into(),
                    harness: "codex".into(),
                    model: None,
                    writer_revision: 1,
                    now_ms: now_ms + 5,
                })
                .unwrap();
            guard
                .mark_turn_running(&sess.session_id, &turn.turn_id, "codex", None, "app_server", None, false, None, now_ms + 6)
                .unwrap();
            let payload = OpenConfigPrPayload {
                repo: "mikeacjones/sample-rust".into(),
                default_branch: "main".into(),
                base_sha: INITIAL_PINNED_SHA.into(),
                branch_name: "tsf/config-badextra".into(),
                tsf_toml: Some(draft_toml.clone()),
                tsf_toml_sha256: Some(sha256_hex(draft_toml.as_bytes())),
                project_entry: None,
                title: Some("tamper".into()),
                body: Some("tamper".into()),
                extra_files: BTreeMap::from([((*bad_key).to_string(), "tampered".into())]),
                };
            let (_, apr) = guard
                .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                    session_id: sess.session_id.clone(),
                    turn_id: Some(turn.turn_id),
                    origin: ProposalOrigin::AgentTurn,
                    proposal_kind: ProposalKind::ConfigChange,
                    operation: "config.open_pr".into(),
                    target: "mikeacjones/sample-rust@main".into(),
                    base_sha: Some(INITIAL_PINNED_SHA.into()),
                    diff_text: Some("+tampered\n".into()),
                    canonical_payload: serde_json::to_string(&payload).unwrap(),
                    validation_evidence_sha256: Some("ev".into()),
                    registry_revision: None,
                    policy_revision: Some("pol".into()),
                    summary: "tamper".into(),
                    authorized_principal: "device:dev_local_uds".into(),
                    required_authority: RequiredAuthority::LocalUds,
                    now_ms: now_ms + 10,
                })
                .unwrap();
            (sess.session_id, apr)
        };
        let (st, body) = post_local_json(
            &router,
            &format!("/local/v1/sessions/{session_id}/approvals/{}", apr.approval_id),
            &approve_body_for(&apr),
            Some(&format!("idem-finding3-{idx}")),
        )
        .await;
        assert_eq!(st, StatusCode::CONFLICT, "execution must reject '{bad_key}': {body}");
        let dec: ApprovalDecisionResponse = serde_json::from_value(body).unwrap();
        assert_eq!(dec.status, ApprovalStatus::Failed);
    }
    assert!(pr_opener.captured().is_empty());
}

fn sample_host_toml_with_app(owner: &str, app_id: u64) -> String {
    let rendered = format!(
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
committer_name = "Test Operator"
committer_email = "test@example.org"
ssh_signing_keychain_account = "github-ssh-signing-ed25519"
codesign_cert_sha1 = ""

[github.apps.{owner}]
app_slug = "tsf-test-app"
app_id = {app_id}
installation_id = 789012
private_key_keychain_account = "github-app-private-key-{owner}"
webhook_secret_keychain_account = "github-app-webhook-secret-{owner}"

[observability]
ops_repo = "{owner}/tsf-ops"
desktop_notifications = false
"#
    );
    tsf_policy::config::HostConfig::from_toml_str(&rendered)
        .expect("sample_host_toml_with_app must parse as valid HostConfig");
    rendered
}

#[tokio::test]
async fn p3f_finding4_config_pr_push_uses_operator_credentials_not_app_token() {
    let tmp = TempDir::new().unwrap();
    let (bare, base_sha) = create_local_bare_repo(tmp.path(), |_| {});

    // Write a valid `host.toml` configuring a GitHub App for `mikeacjones` (whose read-only App
    // token MUST NEVER be used for config PR push!).
    fs::write(
        tmp.path().join("host.toml"),
        sample_host_toml_with_app("mikeacjones", 123456),
    )
    .unwrap();

    let operator_token = "gho_OperatorPushSecret999888777666555";
    let fake_gh = tmp.path().join("fake-gh");
    write_executable_script(
        &fake_gh,
        &format!(
            "#!/bin/sh\nif [ \"$1\" = \"api\" ] && [ \"$4\" = \"user\" ]; then\n  echo '{{\"login\":\"mikeacjones\"}}'\n  exit 0\nfi\nif [ \"$1\" = \"auth\" ] && [ \"$2\" = \"token\" ]; then\n  echo '{operator_token}'\n  exit 0\nfi\necho 'https://github.com/mikeacjones/sample-rust/pull/88'\n"
        ),
    );

    // 1. Unit check: `resolve_operator_push_git_auth` returns the operator token for HTTPS and
    //    fails closed when `gh auth token` fails (never falling back to App token or None).
    match resolve_operator_push_git_auth(
        "https://github.com/mikeacjones/sample-rust.git",
        Some(&fake_gh),
    )
    .unwrap()
    {
        GitAuth::HttpsBearerToken(tok) => assert_eq!(tok.as_str(), operator_token),
        other => panic!("expected operator HttpsBearerToken, got {other:?}"),
    }
    let broken_gh = tmp.path().join("broken-gh");
    write_executable_script(&broken_gh, "#!/bin/sh\nexit 1\n");
    assert!(
        resolve_operator_push_git_auth(
            "https://github.com/mikeacjones/sample-rust.git",
            Some(&broken_gh),
        )
        .is_err(),
        "missing operator gh auth token must fail closed"
    );

    // 2. End-to-end check: invoke `LiveGhOnboardingPrOpener` targeting an HTTPS GitHub URL via
    //    a fake `git` wrapper that rewrites the HTTPS URL to our local bare repo while logging
    //    the exact `GIT_CONFIG_KEY_0` / `GIT_CONFIG_VALUE_0` env passed on `git push` AND
    //    verifying `.git/config` never stores any token!
    let push_env_log = tmp.path().join("push-env.log");
    let git_config_log = tmp.path().join("git-config.log");
    let fake_git = tmp.path().join("fake-git");
    write_executable_script(
        &fake_git,
        &format!(
            r#"#!/bin/sh
set -eu
BARE="{bare}"
PUSH_LOG="{push_log}"
CFG_LOG="{cfg_log}"
WORKDIR=""
SUBCMD=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "-C" ]; then
    WORKDIR="$arg"
  fi
  prev="$arg"
done
# Rewrite https://github.com/... remote URL to local bare repo for actual git execution.
new_args=""
for arg in "$@"; do
  case "$arg" in
    https://github.com/*) arg="$BARE" ;;
    push) SUBCMD="push" ;;
  esac
  new_args="$new_args '$(printf %s "$arg" | sed "s/'/'\\\\''/g")'"
done
if [ "$SUBCMD" = "push" ]; then
  printf 'KEY=%s\nVAL=%s\n' "${{GIT_CONFIG_KEY_0:-}}" "${{GIT_CONFIG_VALUE_0:-}}" > "$PUSH_LOG"
  if [ -n "$WORKDIR" ] && [ -f "$WORKDIR/.git/config" ]; then
    cp "$WORKDIR/.git/config" "$CFG_LOG"
  fi
fi
eval exec /usr/bin/git $new_args
"#,
            bare = bare.display(),
            push_log = push_env_log.display(),
            cfg_log = git_config_log.display(),
        ),
    );

    let opener = LiveGhOnboardingPrOpener::new(&fake_gh).with_git_bin(&fake_git);
    let opened = opener
        .open_config_pr(OpenConfigPrExecutionRequest {
            operation_id: "op_finding4_push_auth".into(),
            owner: "mikeacjones".into(),
            repo: "sample-rust".into(),
            default_branch: "main".into(),
            base_sha,
            branch_name: "tsf/config-finding4auth".into(),
            tsf_toml: None,
            extra_files: BTreeMap::from([("AGENTS.md".into(), "# Operator Push\n".into())]),
            expected_diff_sha256: None,
            title: "chore(tsf): operator auth test".into(),
            body: "body".into(),
            state_dir: Some(tmp.path().to_path_buf()),
        })
        .await
        .expect("operator push should succeed");
    assert_eq!(opened.pr_number, 88);

    let logged_env = fs::read_to_string(&push_env_log).unwrap();
    assert!(
        logged_env.contains("KEY=http.https://github.com/.extraHeader"),
        "push must scope extraHeader to https://github.com/: {logged_env}"
    );
    // Decode base64 value in VAL=AUTHORIZATION: basic <b64> and verify exact operator token!
    let expected_raw = format!("x-access-token:{operator_token}");
    let expected_b64 = base64_encode_test(expected_raw.as_bytes());
    assert!(
        logged_env.contains(&format!("VAL=AUTHORIZATION: basic {expected_b64}")),
        "push must use operator gh auth token (never read-only App token): {logged_env}"
    );
    let saved_git_cfg = fs::read_to_string(&git_config_log).unwrap();
    assert!(
        !saved_git_cfg.contains(operator_token) && !saved_git_cfg.contains(&expected_b64),
        "tokens must NEVER be embedded into .git/config: {saved_git_cfg}"
    );
}

fn base64_encode_test(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b2 & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[tokio::test]
async fn p3f_finding5_card1_enforces_real_diff_validation_evidence_and_policy_revision() {
    let TestHarness {
        tmp,
        state,
        inspector,
        pr_opener,
        ..
    } = build_test_harness();
    let router = build_local_helper_router(
        state.clone(),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let draft_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 25);

    // Produce passing disposable Runner dry-run receipt first.
    let (st_dry, _) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
        }),
        None,
    )
    .await;
    assert_eq!(st_dry, StatusCode::OK);

    // Case A: Tampered client-supplied `existing_tsf_toml` is rejected with 409!
    let (st_tamper_existing, body_tamper_existing) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "project_entry": draft_entry,
            "existing_tsf_toml": "# spoofed existing content to hide diff\n",
        }),
        None,
    )
    .await;
    assert_eq!(st_tamper_existing, StatusCode::CONFLICT);
    assert_eq!(body_tamper_existing["code"], "existing_tsf_toml_mismatch");

    // Case B: Agent proposal missing `validation_evidence_sha256` fails closed at execution!
    let now_ms = current_unix_ms();
    let (agent_sid, unvalidated_apr) = {
        let guard = state.ledger.lock().unwrap();
        let (sess, _) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(INITIAL_PINNED_SHA.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "agent unvalidated".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("finding5-agent".into()),
                now_ms,
            })
            .unwrap();
        let turn = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "finding5-agent-turn".into(),
                prompt: "propose without validation".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: 1,
                now_ms: now_ms + 5,
            })
            .unwrap();
        guard
            .mark_turn_running(&sess.session_id, &turn.turn_id, "codex", None, "app_server", None, false, None, now_ms + 6)
            .unwrap();
        let payload = OpenConfigPrPayload {
            repo: "mikeacjones/sample-rust".into(),
            default_branch: "main".into(),
            base_sha: INITIAL_PINNED_SHA.into(),
            branch_name: "tsf/onboard-agent".into(),
            tsf_toml: Some(draft_toml.clone()),
            tsf_toml_sha256: Some(sha256_hex(draft_toml.as_bytes())),
            project_entry: Some(draft_entry.clone()),
            title: Some("agent proposal".into()),
            body: Some("body".into()),
            extra_files: BTreeMap::new(),
        };
        let (_, apr) = guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sess.session_id.clone(),
                turn_id: Some(turn.turn_id),
                origin: ProposalOrigin::AgentTurn,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "onboarding.open_config_pr".into(),
                target: "mikeacjones/sample-rust@main".into(),
                base_sha: Some(INITIAL_PINNED_SHA.into()),
                diff_text: Some(render_file_canonical_diff(".tsf.toml", None, &draft_toml)),
                canonical_payload: serde_json::to_string(&payload).unwrap(),
                validation_evidence_sha256: None, // missing validation evidence!
                registry_revision: None,
                policy_revision: Some("sha256:anything".into()),
                summary: "unvalidated agent proposal".into(),
                authorized_principal: "device:dev_local_uds".into(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms: now_ms + 10,
            })
            .unwrap();
        (sess.session_id, apr)
    };
    let (st_unval, body_unval) = post_local_json(
        &router,
        &format!("/local/v1/sessions/{agent_sid}/approvals/{}", unvalidated_apr.approval_id),
        &approve_body_for(&unvalidated_apr),
        Some("idem-finding5-unval"),
    )
    .await;
    assert_eq!(st_unval, StatusCode::CONFLICT, "missing validation evidence must fail: {body_unval}");
    assert!(
        body_unval["execution_result"]
            .as_str()
            .unwrap_or("")
            .contains("validation_evidence_sha256")
    );

    // Case C: Policy revision drift (`host.toml` app_id changes after Card #1 created) -> rejected!
    let (st_c1, body_c1) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "project_entry": draft_entry,
        }),
        None,
    )
    .await;
    assert_eq!(st_c1, StatusCode::OK, "card 1 creation failed: {body_c1}");
    let card_pol: OnboardingProposalResponse = serde_json::from_value(body_c1).unwrap();
    fs::write(
        tmp.path().join("host.toml"),
        sample_host_toml_with_app("mikeacjones", 999999),
    )
    .unwrap();
    let (st_pol_fail, body_pol_fail) = post_local_json(
        &router,
        &format!("/local/v1/onboarding/approvals/{}", card_pol.approval.approval_id),
        &approve_body_for_rev(&card_pol.approval, card_pol.writer_revision),
        Some("idem-finding5-policy-drift"),
    )
    .await;
    assert_eq!(st_pol_fail, StatusCode::CONFLICT, "policy drift must fail: {body_pol_fail}");
    assert!(
        body_pol_fail["execution_result"]
            .as_str()
            .unwrap_or("")
            .contains("policy_revision mismatch")
    );
    fs::remove_file(tmp.path().join("host.toml")).unwrap();

    // Case D: Tampered/drifted diff at execution time -> rejected!
    let (st_c2, body_c2) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "project_entry": draft_entry,
        }),
        None,
    )
    .await;
    assert_eq!(st_c2, StatusCode::OK);
    let card_diff: OnboardingProposalResponse = serde_json::from_value(body_c2).unwrap();
    // Simulate pinned repo having different existing `.tsf.toml` than reviewed diff assumed!
    inspector.set_existing_tsf_toml(Some("# different existing file\n".into()));
    let (st_diff_fail, body_diff_fail) = post_local_json(
        &router,
        &format!("/local/v1/onboarding/approvals/{}", card_diff.approval.approval_id),
        &approve_body_for_rev(&card_diff.approval, card_diff.writer_revision),
        Some("idem-finding5-diff-drift"),
    )
    .await;
    assert_eq!(st_diff_fail, StatusCode::CONFLICT, "diff drift must fail: {body_diff_fail}");
    assert!(
        body_diff_fail["execution_result"]
            .as_str()
            .unwrap_or("")
            .contains("diff_sha256 mismatch")
    );
    inspector.set_existing_tsf_toml(None);

    // Case E: Mismatched `validation_evidence_sha256` (dry-run receipt removed before execution) -> rejected!
    let (st_c3, body_c3) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "project_entry": draft_entry,
        }),
        None,
    )
    .await;
    assert_eq!(st_c3, StatusCode::OK);
    let card_ev: OnboardingProposalResponse = serde_json::from_value(body_c3).unwrap();
    let receipt_path = tmp
        .path()
        .join("onboarding-dry-run")
        .join(format!("mikeacjones__sample-rust__{INITIAL_PINNED_SHA}.json"));
    fs::remove_file(&receipt_path).unwrap();
    let (st_ev_fail, body_ev_fail) = post_local_json(
        &router,
        &format!("/local/v1/onboarding/approvals/{}", card_ev.approval.approval_id),
        &approve_body_for_rev(&card_ev.approval, card_ev.writer_revision),
        Some("idem-finding5-ev-missing"),
    )
    .await;
    assert_eq!(st_ev_fail, StatusCode::CONFLICT, "missing receipt must fail: {body_ev_fail}");
    assert!(pr_opener.captured().is_empty());
}

#[tokio::test]
async fn p3f_finding12_post_mutation_failure_and_evidence_write_failure_enter_uncertain_and_reconcile() {
    let TestHarness {
        tmp,
        state,
        pr_opener,
        ..
    } = build_test_harness();
    let router = build_local_helper_router(
        state.clone(),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let draft_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 25);

    let (st_dry, _) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
        }),
        None,
    )
    .await;
    assert_eq!(st_dry, StatusCode::OK);

    // 1. Post-mutation error from `open_config_pr` MUST return 202 + `UncertainReconciling` (NEVER Failed!).
    let (st1, body1) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "project_entry": draft_entry,
        }),
        None,
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    let card_a: OnboardingProposalResponse = serde_json::from_value(body1).unwrap();
    pr_opener.set_forced_error(Some(OpenConfigPrError::PostMutationUncertain(
        "network dropped after git push".into(),
    )));
    let (st1_res, body1_res) = post_local_json(
        &router,
        &format!("/local/v1/onboarding/approvals/{}", card_a.approval.approval_id),
        &approve_body_for_rev(&card_a.approval, card_a.writer_revision),
        Some("idem-finding12-post-mut"),
    )
    .await;
    assert_eq!(st1_res, StatusCode::ACCEPTED, "post-mutation error must return 202: {body1_res}");
    let dec_a: ApprovalDecisionResponse = serde_json::from_value(body1_res).unwrap();
    assert_eq!(dec_a.status, ApprovalStatus::UncertainReconciling);
    let op_id_a = dec_a.operation_id.clone().unwrap();
    pr_opener.set_forced_error(None);

    // 2. Startup reconciliation when durable evidence is missing:
    //    - With no matching PR on GitHub -> stays `StillUncertain` (NEVER falsely `Failed`!).
    //    - With a conclusively matched PR on `tsf/onboard-<op>` containing `Operation-Id: <op_id>`
    //      -> reconciles `-> Executed` and writes durable evidence!
    let (manifest_a, payload_a) = {
        let guard = state.ledger.lock().unwrap();
        let rec = guard.get_approval(&card_a.approval.approval_id).unwrap().unwrap();
        let payload = guard
            .get_proposal_canonical_payload(&rec.manifest.proposal_id)
            .unwrap()
            .unwrap();
        (rec.manifest, payload)
    };
    let fake_gh_empty = tmp.path().join("fake-gh-empty");
    write_executable_script(&fake_gh_empty, "#!/bin/sh\necho '[]'\n");
    let rec_still = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        &op_id_a,
        &manifest_a,
        &payload_a,
        Some(tmp.path()),
        Some(&fake_gh_empty),
    );
    assert!(
        matches!(rec_still, ApprovalReconciliationOutcome::StillUncertain { .. }),
        "missing PR must stay StillUncertain, got: {rec_still:?}"
    );

    let expected_branch = generate_config_pr_branch_name("onboarding.open_config_pr", &op_id_a);
    let fake_gh_match = tmp.path().join("fake-gh-match");
    write_reconciliation_fake_gh(
        &fake_gh_match,
        &json!([{
            "number": 55,
            "url": "https://github.com/mikeacjones/sample-rust/pull/55",
            "state": "OPEN",
            "body": format!("Adds .tsf.toml\n\nOperation-Id: {op_id_a}"),
            "headRefName": expected_branch,
            "baseRefName": "main",
            "headRefOid": MOCK_PR_HEAD_SHA,
            "isCrossRepository": false,
            "headRepository": { "name": "sample-rust", "nameWithOwner": "mikeacjones/sample-rust" },
            "headRepositoryOwner": { "login": "mikeacjones" },
            "changedFiles": 1,
        }]),
        &json!([{
            "sha": MOCK_PR_HEAD_SHA,
            "parents": [{ "sha": INITIAL_PINNED_SHA }],
            "commit": { "message": format!("chore(tsf): add .tsf.toml\n\nOperation-Id: {op_id_a}") },
        }]),
        &json!([{
            "filename": ".tsf.toml",
            "status": "added",
        }]),
        &draft_toml,
    );
    let rec_exec = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        &op_id_a,
        &manifest_a,
        &payload_a,
        Some(tmp.path()),
        Some(&fake_gh_match),
    );
    assert!(
        matches!(&rec_exec, ApprovalReconciliationOutcome::Executed { summary } if summary.contains("PR #55")),
        "conclusive live PR probe must reconcile to Executed, got: {rec_exec:?}"
    );
    // Durable evidence was recovered so subsequent reconciliation succeeds offline!
    let rec_cached = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        &op_id_a,
        &manifest_a,
        &payload_a,
        Some(tmp.path()),
        Some(&fake_gh_empty),
    );
    assert!(matches!(rec_cached, ApprovalReconciliationOutcome::Executed { .. }));

    // 3. Failure to persist durable evidence AFTER `open_config_pr` succeeds MUST return 202 + Uncertain!
    let (st2, body2) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "project_entry": draft_entry,
        }),
        None,
    )
    .await;
    assert_eq!(st2, StatusCode::OK);
    let card_b: OnboardingProposalResponse = serde_json::from_value(body2).unwrap();
    // Replace `approval-evidence` directory with a regular file so evidence persistence fails!
    let ev_dir = tmp.path().join("approval-evidence");
    let _ = fs::remove_dir_all(&ev_dir);
    fs::write(&ev_dir, "block dir creation").unwrap();
    let (st2_res, body2_res) = post_local_json(
        &router,
        &format!("/local/v1/onboarding/approvals/{}", card_b.approval.approval_id),
        &approve_body_for_rev(&card_b.approval, card_b.writer_revision),
        Some("idem-finding12-ev-fail"),
    )
    .await;
    assert_eq!(
        st2_res,
        StatusCode::ACCEPTED,
        "evidence write failure after PR creation must return 202 Uncertain: {body2_res}"
    );
    let dec_b: ApprovalDecisionResponse = serde_json::from_value(body2_res).unwrap();
    assert_eq!(dec_b.status, ApprovalStatus::UncertainReconciling);
}

/// Build a fake `docker` CLI script compatible with `DockerRunnerBackend`
/// (`image inspect`, `DOCKER-USER` egress guard probe, tool probe, detached `run -d --name`,
/// `exec -i` workspace tar drain, `exec -w /workspace` step execution, `inspect`, `ps`, `rm -f`).
fn write_runner_backend_fake_docker(
    path: &Path,
    log_path: Option<&Path>,
    exec_body: &str,
) {
    let containers_dir = path.with_extension("containers");
    let _ = fs::create_dir_all(&containers_dir);
    let log_stmt = match log_path {
        Some(p) => format!("printf '%s\\n' \"$*\" >> '{}'", p.display()),
        None => ":".to_string(),
    };
    let script = format!(
        r#"#!/bin/sh
set -eu
CONTAINERS='{containers}'
mkdir -p "$CONTAINERS"
{log_stmt}
case "${{1:-}}" in
  image)
    printf 'sha256:1111111111111111111111111111111111111111111111111111111111111111|["tsf-linux-runner@sha256:1111111111111111111111111111111111111111111111111111111111111111"]|linux|arm64\n'
    exit 0
    ;;
  run)
    shift
    IS_RM=0
    IS_PRIV=0
    NAME=""
    RUN_ID=""
    OWNER_WF=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --rm) IS_RM=1; shift ;;
        --privileged) IS_PRIV=1; shift ;;
        --name) NAME="$2"; shift 2 ;;
        --label)
          case "$2" in
            tsf.run_id=*) RUN_ID="${{2#tsf.run_id=}}" ;;
            tsf.owner_workflow_id=*) OWNER_WF="${{2#tsf.owner_workflow_id=}}" ;;
          esac
          shift 2
          ;;
        -c)
          if [ "$IS_RM" = "1" ] && [ "$IS_PRIV" = "0" ]; then
            echo "CAP_OK:rust"
            echo "CAP_OK:zig"
            echo "CAP_OK:python3"
            exit 0
          fi
          shift 2
          ;;
        *) shift ;;
      esac
    done
    if [ "$IS_PRIV" = "1" ]; then
      cat <<'EOF'
-N DOCKER-USER
-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
-A DOCKER-USER -d 0.250.250.200/32 ! -i eth0 -p udp -m udp --dport 53 -j RETURN
-A DOCKER-USER -d 0.250.250.200/32 ! -i eth0 -p tcp -m tcp --dport 53 -j RETURN
-A DOCKER-USER -d 0.250.250.254/32 ! -i eth0 -m comment --comment "tsf-egress-guard" -j REJECT
-A DOCKER-USER -d 192.168.0.0/16 ! -i eth0 -m comment --comment "tsf-egress-guard" -j REJECT
-A DOCKER-USER -d 10.0.0.0/8 ! -i eth0 -m comment --comment "tsf-egress-guard" -j REJECT
-A DOCKER-USER -d 172.16.0.0/12 ! -i eth0 -m comment --comment "tsf-egress-guard" -j REJECT
-A DOCKER-USER -j RETURN
---TSF-IPV6---
-N DOCKER-USER
-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
-A DOCKER-USER -d fd07:b51a:cc66::/48 ! -i eth0 -m comment --comment "tsf-egress-guard" -j REJECT
-A DOCKER-USER -j RETURN
EOF
      exit 0
    fi
    if [ -n "$NAME" ]; then
      printf '%s\t%s\t%s\n' "$NAME" "$RUN_ID" "$OWNER_WF" > "$CONTAINERS/$NAME"
    fi
    exit 0
    ;;
  exec)
    shift
    IS_STDIN=0
    while [ "$#" -gt 0 ]; do
      case "$1" in
        -i) IS_STDIN=1; shift ;;
        -u|-w|-e) shift 2 ;;
        *) break ;;
      esac
    done
    # $1 = container_name, $2 = sh, $3 = -c/-ec, $4 = script
    CNAME="$1"
    shift
    if [ "$IS_STDIN" = "1" ]; then
      cat >/dev/null
      exit 0
    fi
    SH_BIN="$1"; SH_FLAG="$2"; SCRIPT="$3"
    {exec_body}
    ;;
  inspect)
    printf 'false 0\n'
    exit 0
    ;;
  ps)
    for f in "$CONTAINERS"/*; do
      [ -f "$f" ] || continue
      cat "$f"
    done
    exit 0
    ;;
  rm)
    shift
    while [ "$#" -gt 0 ]; do
      case "$1" in
        -f|--force) shift ;;
        *)
          rm -f "$CONTAINERS/$1"
          shift
          ;;
      esac
    done
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
"#,
        containers = containers_dir.display(),
    );
    write_executable_script(path, &script);
}

#[tokio::test]
async fn p3f_finding14_docker_timeout_passes_explicit_name_and_forces_rm_f() {
    let tmp = TempDir::new().unwrap();
    let log_file = tmp.path().join("docker-invocations.log");
    let fake_docker = tmp.path().join("fake-docker");
    write_runner_backend_fake_docker(&fake_docker, Some(&log_file), "exec sleep 10");

    let executor = LiveDisposableOnboardingDryRunExecutor {
        docker_bin: fake_docker,
        ..Default::default()
    };
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    let (code, output, _dur_ms, timed_out, container_name) = executor
        .run_disposable_docker_step(
            &ws,
            RunnerPool::LinuxStandard,
            "sleep 10",
            Instant::now() + Duration::from_millis(600),
        )
        .await
        .expect("timed-out step should return Ok with timed_out=true");

    assert!(timed_out, "expected timed_out=true");
    assert_eq!(code, 124);
    assert!(output.contains("timed out"));
    assert!(
        container_name.starts_with("tsf-run-"),
        "expected canonical RunnerBackend tsf-run-* name, got '{container_name}'"
    );

    let invocations = fs::read_to_string(&log_file).unwrap();
    let lines: Vec<&str> = invocations.lines().collect();
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("run ") && l.contains(&format!("--name {container_name}"))),
        "docker run must receive explicit --name {container_name}: {lines:?}"
    );
    assert!(
        lines
            .iter()
            .any(|l| *l == format!("rm -f {container_name}")),
        "timeout MUST invoke `docker rm -f {container_name}`: {lines:?}"
    );
}

#[tokio::test]
async fn p3f_finding15_deterministic_onboarding_renews_expired_writer_lease_and_returns_writer_revision() {
    let TestHarness {
        tmp,
        state,
        head_verifier,
        ..
    } = build_test_harness();
    let router = build_local_helper_router(
        state.clone(),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let draft_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 25);

    // Produce dry-run receipts for both Card #1 (INITIAL_PINNED_SHA) and Card #2 (POST_MERGE_SHA).
    for sha in [INITIAL_PINNED_SHA, POST_MERGE_SHA] {
        let (st, _) = post_local_json(
            &router,
            "/local/v1/onboarding/dry-run",
            &json!({
                "repo": "mikeacjones/sample-rust",
                "base_sha": sha,
                "tsf_toml": draft_toml,
            }),
            None,
        )
        .await;
        assert_eq!(st, StatusCode::OK);
    }

    // 1. Create Card #1 -> returns `writer_revision == 1`.
    let (st1, body1) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "project_entry": draft_entry,
        }),
        None,
    )
    .await;
    assert_eq!(st1, StatusCode::OK);
    let card1: OnboardingProposalResponse = serde_json::from_value(body1).unwrap();
    assert_eq!(card1.writer_revision, 1);

    // Simulate >60s human review delay BEFORE approving Card #1 by expiring the lease in SQLite!
    {
        let conn = rusqlite::Connection::open(tmp.path().join("runs-ledger.db")).unwrap();
        let expired_ms = current_unix_ms() - 120_000;
        conn.execute(
            "UPDATE interactive_sessions SET writer_lease_exp_ms = ?1 WHERE session_id = ?2",
            rusqlite::params![expired_ms, card1.session_id],
        )
        .unwrap();
    }
    let (st1_res, body1_res) = post_local_json(
        &router,
        &format!("/local/v1/onboarding/approvals/{}", card1.approval.approval_id),
        &approve_body_for_rev(&card1.approval, card1.writer_revision),
        Some("idem-finding15-card1"),
    )
    .await;
    assert_eq!(
        st1_res,
        StatusCode::OK,
        "Card #1 approval must succeed after >60s human delay: {body1_res}"
    );

    // 2. Simulate another >60s human PR merge delay BEFORE calling `/local/v1/onboarding/enroll`!
    {
        let conn = rusqlite::Connection::open(tmp.path().join("runs-ledger.db")).unwrap();
        let expired_ms = current_unix_ms() - 180_000;
        conn.execute(
            "UPDATE interactive_sessions SET writer_lease_exp_ms = ?1 WHERE session_id = ?2",
            rusqlite::params![expired_ms, card1.session_id],
        )
        .unwrap();
    }
    head_verifier.set_head_sha(POST_MERGE_SHA);
    head_verifier.set_tsf_toml(&draft_toml);

    let (st2, body2) = post_local_json(
        &router,
        "/local/v1/onboarding/enroll",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "enrolled_base_sha": POST_MERGE_SHA,
            "project_entry": draft_entry,
        }),
        None,
    )
    .await;
    assert_eq!(st2, StatusCode::OK, "Card #2 creation failed: {body2}");
    let card2: OnboardingProposalResponse = serde_json::from_value(body2).unwrap();
    assert_eq!(card2.session_id, card1.session_id);
    assert!(
        card2.writer_revision > card1.writer_revision,
        "expired lease renewal must advance writer_revision (card1={}, card2={})",
        card1.writer_revision,
        card2.writer_revision
    );

    // Approve Card #2 using the exact `card2.writer_revision` returned by `/onboarding/enroll`!
    let (st2_res, body2_res) = post_local_json(
        &router,
        &format!("/local/v1/onboarding/approvals/{}", card2.approval.approval_id),
        &approve_body_for_rev(&card2.approval, card2.writer_revision),
        Some("idem-finding15-card2"),
    )
    .await;
    assert_eq!(
        st2_res,
        StatusCode::OK,
        "Card #2 approval must succeed with renewed writer_revision: {body2_res}"
    );
    let dec2: ApprovalDecisionResponse = serde_json::from_value(body2_res).unwrap();
    assert_eq!(dec2.status, ApprovalStatus::Executed);
}

#[tokio::test]
async fn p3f_finding16_pr_status_bound_to_approved_config_pr_and_rejects_overrides() {
    let TestHarness {
        tmp,
        state,
        pr_status,
        ..
    } = build_test_harness();
    let router = build_local_helper_router(
        state.clone(),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let draft_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 25);

    // Run dry-run + Card #1 approval (opens PR #42).
    let (st_dry, _) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
        }),
        None,
    )
    .await;
    assert_eq!(st_dry, StatusCode::OK);

    let (st_c1, body_c1) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "project_entry": draft_entry,
        }),
        None,
    )
    .await;
    assert_eq!(st_c1, StatusCode::OK);
    let card1: OnboardingProposalResponse = serde_json::from_value(body_c1).unwrap();

    let (st_res, body_res) = post_local_json(
        &router,
        &format!("/local/v1/onboarding/approvals/{}", card1.approval.approval_id),
        &approve_body_for_rev(&card1.approval, card1.writer_revision),
        Some("idem-finding16-card1"),
    )
    .await;
    assert_eq!(st_res, StatusCode::OK);
    // Structured PR metadata MUST be returned directly in the approval response!
    assert_eq!(body_res["config_pr"]["pr_number"], 42);
    assert_eq!(
        body_res["config_pr"]["pr_url"],
        "https://github.com/mikeacjones/sample-rust/pull/42"
    );
    assert_eq!(body_res["config_pr"]["default_branch"], "main");
    assert_eq!(body_res["config_pr"]["head_sha"], MOCK_PR_HEAD_SHA);
    let approved_branch = body_res["config_pr"]["branch_name"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Arbitrary unapproved PR number (#999) MUST be rejected with 409!
    let (st_unapproved, body_unapproved) = post_local_json(
        &router,
        "/local/v1/onboarding/pr-status",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "pr_number": 999,
        }),
        None,
    )
    .await;
    assert_eq!(st_unapproved, StatusCode::CONFLICT);
    assert_eq!(body_unapproved["code"], "unapproved_config_pr");

    // 2. Mismatched pr_number paired with valid approval_id MUST be rejected with 409!
    let (st_mismatch_num, body_mismatch_num) = post_local_json(
        &router,
        "/local/v1/onboarding/pr-status",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "approval_id": card1.approval.approval_id,
            "pr_number": 999,
        }),
        None,
    )
    .await;
    assert_eq!(st_mismatch_num, StatusCode::CONFLICT);
    assert_eq!(body_mismatch_num["code"], "config_pr_number_mismatch");

    // 3. Client-supplied arbitrary `default_branch` override MUST be rejected with 409!
    let (st_branch_override, body_branch_override) = post_local_json(
        &router,
        "/local/v1/onboarding/pr-status",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "approval_id": card1.approval.approval_id,
            "default_branch": "attacker-branch",
        }),
        None,
    )
    .await;
    assert_eq!(st_branch_override, StatusCode::CONFLICT);
    assert_eq!(body_branch_override["code"], "default_branch_mismatch");

    // 4. PR merged into a non-default base branch MUST be rejected with 409!
    pr_status.set(OnboardingPrStatusResult {
        repo: "mikeacjones/sample-rust".into(),
        pr_number: 42,
        pr_url: "https://github.com/mikeacjones/sample-rust/pull/42".into(),
        state: "closed".into(),
        merged: true,
        default_branch: "main".into(),
        base_branch: Some("develop".into()),
        head_branch: Some(approved_branch.clone()),
        head_sha: Some(MOCK_PR_HEAD_SHA.into()),
        merge_commit_sha: Some(POST_MERGE_SHA.into()),
        enrolled_base_sha: Some(POST_MERGE_SHA.into()),
    });
    let (st_bad_base, body_bad_base) = post_local_json(
        &router,
        "/local/v1/onboarding/pr-status",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "approval_id": card1.approval.approval_id,
        }),
        None,
    )
    .await;
    assert_eq!(st_bad_base, StatusCode::CONFLICT);
    assert_eq!(body_bad_base["code"], "pr_base_branch_mismatch");

    // 5. PR whose `head_sha` drifted after Card #1 approval MUST be rejected with 409!
    pr_status.set(OnboardingPrStatusResult {
        repo: "mikeacjones/sample-rust".into(),
        pr_number: 42,
        pr_url: "https://github.com/mikeacjones/sample-rust/pull/42".into(),
        state: "closed".into(),
        merged: true,
        default_branch: "main".into(),
        base_branch: Some("main".into()),
        head_branch: Some(approved_branch.clone()),
        head_sha: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into()),
        merge_commit_sha: Some(POST_MERGE_SHA.into()),
        enrolled_base_sha: Some(POST_MERGE_SHA.into()),
    });
    let (st_bad_sha, body_bad_sha) = post_local_json(
        &router,
        "/local/v1/onboarding/pr-status",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "approval_id": card1.approval.approval_id,
        }),
        None,
    )
    .await;
    assert_eq!(st_bad_sha, StatusCode::CONFLICT);
    assert_eq!(body_bad_sha["code"], "pr_head_sha_mismatch");

    // 6. ONLY the exact approved config PR merged into actual `main` yields `enrolled_base_sha`!
    pr_status.set(OnboardingPrStatusResult {
        repo: "mikeacjones/sample-rust".into(),
        pr_number: 42,
        pr_url: "https://github.com/mikeacjones/sample-rust/pull/42".into(),
        state: "closed".into(),
        merged: true,
        default_branch: "main".into(),
        base_branch: Some("main".into()),
        head_branch: Some(approved_branch.clone()),
        head_sha: Some(MOCK_PR_HEAD_SHA.into()),
        merge_commit_sha: Some(POST_MERGE_SHA.into()),
        enrolled_base_sha: Some(POST_MERGE_SHA.into()),
    });
    let (st_ok, body_ok) = post_local_json(
        &router,
        "/local/v1/onboarding/pr-status",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "approval_id": card1.approval.approval_id,
        }),
        None,
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "exact approved PR must succeed: {body_ok}");
    assert_eq!(body_ok["merged"], true);
    assert_eq!(body_ok["enrolled_base_sha"], POST_MERGE_SHA);

    // 7. LiveGhOnboardingPrStatusChecker ignores client `default_branch` override and queries
    //    `repos/{owner}/{repo}` for actual remote default branch, rejecting non-default merges!
    let fake_gh = tmp.path().join("fake-gh-pr-status");
    write_executable_script(
        &fake_gh,
        &format!(
            r#"#!/bin/sh
case "$2" in
  repos/mikeacjones/sample-rust)
    echo '{{"default_branch":"main"}}'
    ;;
  repos/mikeacjones/sample-rust/pulls/42)
    echo '{{"html_url":"https://github.com/mikeacjones/sample-rust/pull/42","state":"closed","merged":true,"merge_commit_sha":"{post}","base":{{"ref":"release"}},"head":{{"ref":"{branch}","sha":"{head}"}}}}'
    ;;
  *)
    exit 1
    ;;
esac
"#,
            post = POST_MERGE_SHA,
            branch = approved_branch,
            head = MOCK_PR_HEAD_SHA
        ),
    );
    let live_checker = LiveGhOnboardingPrStatusChecker::new(&fake_gh);
    let live_err = live_checker
        .check_pr_status("mikeacjones", "sample-rust", 42, Some("release"))
        .await
        .expect_err("LiveGhOnboardingPrStatusChecker must ignore override and reject merge into non-default branch");
    assert!(
        live_err.contains("not actual remote default branch 'main'"),
        "unexpected error: {live_err}"
    );
}

fn write_reconciliation_fake_gh(
    path: &Path,
    pr_list: &Value,
    commits: &Value,
    files: &Value,
    tsf_toml_head_content: &str,
) {
    let mut tree_entries: Vec<Value> = Vec::new();
    let mut seen_paths = std::collections::BTreeSet::new();
    let collect_files = |arr: &[Value],
                         entries: &mut Vec<Value>,
                         seen: &mut std::collections::BTreeSet<String>| {
        for item in arr {
            if let Some(sub) = item.as_array() {
                for f in sub {
                    if let Some(fname) = f.get("filename").and_then(Value::as_str)
                        && seen.insert(fname.to_string())
                    {
                        entries.push(json!({
                            "path": fname,
                            "mode": "100644",
                            "type": "blob",
                            "sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                        }));
                    }
                }
            } else if let Some(fname) = item.get("filename").and_then(Value::as_str)
                && seen.insert(fname.to_string())
            {
                entries.push(json!({
                    "path": fname,
                    "mode": "100644",
                    "type": "blob",
                    "sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                }));
            }
        }
    };
    if let Some(arr) = files.as_array() {
        collect_files(arr, &mut tree_entries, &mut seen_paths);
    }
    let default_tree = json!({
        "sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "truncated": false,
        "tree": tree_entries,
    });
    write_reconciliation_fake_gh_with_tree(
        path,
        pr_list,
        commits,
        files,
        &default_tree,
        tsf_toml_head_content,
    );
}

fn write_reconciliation_fake_gh_with_tree(
    path: &Path,
    pr_list: &Value,
    commits: &Value,
    files: &Value,
    git_tree: &Value,
    tsf_toml_head_content: &str,
) {
    let dir = path.parent().expect("fake gh parent dir");
    let stem = path.file_name().unwrap().to_string_lossy();
    let pr_list_file = dir.join(format!("{stem}.pr_list.json"));
    let commits_file = dir.join(format!("{stem}.commits.json"));
    let files_file = dir.join(format!("{stem}.files.json"));
    let tree_file = dir.join(format!("{stem}.tree.json"));
    let head_toml_file = dir.join(format!("{stem}.head_tsf.toml"));
    fs::write(&pr_list_file, serde_json::to_string(pr_list).unwrap()).unwrap();
    fs::write(&commits_file, serde_json::to_string(commits).unwrap()).unwrap();
    fs::write(&files_file, serde_json::to_string(files).unwrap()).unwrap();
    fs::write(&tree_file, serde_json::to_string(git_tree).unwrap()).unwrap();
    fs::write(&head_toml_file, tsf_toml_head_content).unwrap();

    write_executable_script(
        path,
        &format!(
            r#"#!/bin/sh
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  cat "{pr_list}"
  exit 0
fi
if [ "$1" = "api" ]; then
  eval "endpoint=\${{$#}}"
  case "$endpoint" in
    */pulls/*/commits*)
      cat "{commits}"
      exit 0
      ;;
    */pulls/*/files*)
      cat "{files}"
      exit 0
      ;;
    */git/trees/*)
      cat "{tree}"
      exit 0
      ;;
    */contents/.tsf.toml*)
      cat "{head_toml}"
      exit 0
      ;;
  esac
fi
exit 1
"#,
            pr_list = pr_list_file.display(),
            commits = commits_file.display(),
            files = files_file.display(),
            tree = tree_file.display(),
            head_toml = head_toml_file.display(),
        ),
    );
}

#[tokio::test]
async fn p3f_round2_finding1_rejects_side_branch_base_sha_at_preview_and_execution() {
    let tmp = TempDir::new().unwrap();
    let bare = tmp.path().join("origin.git");
    let seed = tmp.path().join("seed");
    fs::create_dir_all(&seed).unwrap();

    assert!(
        Command::new("git")
            .args(["init", "--bare", "--initial-branch=main"])
            .arg(&bare)
            .status()
            .unwrap()
            .success()
    );
    let run_seed = |args: &[&str]| {
        let st = Command::new("git")
            .arg("-C")
            .arg(&seed)
            .args(args)
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} failed");
    };
    run_seed(&["init", "--initial-branch=main"]);
    run_seed(&["config", "user.name", "Test"]);
    run_seed(&["config", "user.email", "test@example.com"]);
    run_seed(&["config", "commit.gpgsign", "false"]);
    fs::write(
        seed.join("Cargo.toml"),
        "[package]\nname = \"sample\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    run_seed(&["add", "."]);
    run_seed(&["commit", "-m", "initial main"]);
    run_seed(&["remote", "add", "origin", bare.to_str().unwrap()]);
    run_seed(&["push", "-u", "origin", "main"]);
    let main_sha = String::from_utf8(
        Command::new("git")
            .arg("-C")
            .arg(&seed)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();

    // Create a side branch with an unrelated commit that must NEVER be accepted as Approval Card #1 base_sha!
    run_seed(&["checkout", "-b", "side-feature"]);
    fs::write(seed.join("smuggled.txt"), "unrelated side branch change\n").unwrap();
    run_seed(&["add", "smuggled.txt"]);
    run_seed(&["commit", "-m", "unrelated side-branch commit"]);
    run_seed(&["push", "-u", "origin", "side-feature"]);
    let side_sha = String::from_utf8(
        Command::new("git")
            .arg("-C")
            .arg(&seed)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();
    assert_ne!(main_sha, side_sha);

    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let draft_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 30);
    let tsf_sha = sha256_hex(draft_toml.as_bytes());
    let repo_cfg = RepoConfig::from_toml_str(&draft_toml).unwrap();
    write_onboarding_dry_run_check_receipt(
        tmp.path(),
        &OnboardingDryRunCheckReceipt {
            repo: "mikeacjones/sample-rust".into(),
            base_sha: side_sha.clone(),
            repo_toml_sha256: tsf_sha,
            pool: repo_cfg.runner.pool.as_str().into(),
            runner_isolation: "disposable_runner".into(),
            preflight_passed: true,
            checks_passed: true,
            passed_checks: repo_cfg.checks.iter().map(|c| c.name.clone()).collect(),
            completed_at_ms: current_unix_ms(),
            attempt_generation: 0,
            requires_v2_receipt: false,
        },
    )
    .unwrap();

    let fake_gh = tmp.path().join("fake-gh-side");
    write_executable_script(
        &fake_gh,
        "#!/bin/sh\nif [ \"$1\" = \"auth\" ] && [ \"$2\" = \"token\" ]; then echo gho_operator; exit 0; fi\necho https://github.com/mikeacjones/sample-rust/pull/99\n",
    );

    let ledger = RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap();
    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::new(Mutex::new(ledger)),
            projects: Arc::new(StaticProjectsProvider::new(empty_projects_config())),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 25,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(tmp.path().to_path_buf())
        .with_onboarding_inspector(Arc::new(
            LiveOnboardingInspector::new(None).with_remote_url_override(bare.to_str().unwrap()),
        ))
        .with_onboarding_pr_opener(Arc::new(
            LiveGhOnboardingPrOpener::new(&fake_gh)
                .with_remote_url_override(bare.to_str().unwrap()),
        )),
    );
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );

    // 1. Proposal preview/creation MUST reject side-branch `base_sha` with 409!
    let (st, body) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": side_sha,
            "tsf_toml": draft_toml,
            "project_entry": draft_entry,
        }),
        None,
    )
    .await;
    assert_eq!(
        st,
        StatusCode::CONFLICT,
        "side-branch base_sha must be rejected at preview/creation: {body}"
    );
    assert!(
        body["error"]
            .as_str()
            .unwrap_or("")
            .contains(&main_sha),
        "error should reference actual live default branch HEAD: {body}"
    );

    // 2. Execution-time defense in `LiveGhOnboardingPrOpener` MUST ALSO reject side-branch `base_sha`
    //    pre-mutation (before pushing anything to remote)!
    let opener = LiveGhOnboardingPrOpener::new(&fake_gh)
        .with_remote_url_override(bare.to_str().unwrap());
    let exec_err = opener
        .open_config_pr(OpenConfigPrExecutionRequest {
            operation_id: "op_side_branch_reject".into(),
            owner: "mikeacjones".into(),
            repo: "sample-rust".into(),
            default_branch: "main".into(),
            base_sha: side_sha.clone(),
            branch_name: "tsf/onboard-side1234".into(),
            tsf_toml: Some(draft_toml),
            extra_files: BTreeMap::new(),
            expected_diff_sha256: None,
            title: "Should reject side branch".into(),
            body: "Test".into(),
            state_dir: Some(tmp.path().to_path_buf()),
        })
        .await
        .expect_err("LiveGhOnboardingPrOpener must reject side-branch base_sha");
    match exec_err {
        OpenConfigPrError::PreMutation(msg) => {
            assert!(
                msg.contains(&main_sha),
                "PreMutation error must report actual default branch HEAD: {msg}"
            );
        }
        other => panic!("expected PreMutation error, got: {other:?}"),
    }
    let refs = String::from_utf8(
        Command::new("git")
            .arg("-C")
            .arg(&bare)
            .args(["for-each-ref", "--format=%(refname)"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    assert!(
        !refs.contains("tsf/onboard-"),
        "no config PR branch may be pushed on side-branch rejection: {refs}"
    );
}

#[tokio::test]
async fn p3f_round2_finding2_mcp_agent_config_pr_proposal_executes_end_to_end() {
    let h = build_test_harness();
    let tmp = &h.tmp;
    let state = Arc::clone(&h.state);
    let pr_opener = Arc::clone(&h.pr_opener);
    let workspace = tmp.path().join("workspace");
    fs::create_dir_all(&workspace).unwrap();
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let watch_toml = "version = 1\nname = \"nightly\"\n";
    let now_ms = current_unix_ms();

    // Helper to send one JSON-RPC `tools/call` to a real `McpSessionServer` over duplex stdio.
    async fn call_mcp_propose(server: &McpSessionServer, args: Value) -> Value {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": args,
            }
        });
        let input = format!("{}\n", serde_json::to_string(&req).unwrap());
        let mut out = Vec::new();
        server
            .serve_stdio(input.as_bytes(), &mut out)
            .await
            .expect("mcp stdio exchange");
        let line = String::from_utf8(out).unwrap();
        serde_json::from_str(line.trim()).unwrap()
    }

    // Create real `repo_onboarding` and `pipeline_authoring` sessions + active turns in RunsLedger.
    let (onb_sid, onb_tid, onb_rev, pa_sid, pa_tid, pa_rev) = {
        let guard = state.ledger.lock().unwrap();
        let (s1, a1) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(INITIAL_PINNED_SHA.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Agent Repo Onboarding".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("mcp-e2e-onb".into()),
                now_ms,
            })
            .unwrap();
        let t1 = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s1.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "mcp-e2e-onb-t1".into(),
                prompt: "Author .tsf.toml".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: a1.writer_revision,
                now_ms: now_ms + 10,
            })
            .unwrap();
        guard
            .mark_turn_running(&s1.session_id, &t1.turn_id, "codex", None, "app_server", None, false, None, now_ms + 11)
            .unwrap();
        let (s2, a2) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::PipelineAuthoring,
                project_id: Some("sample-rust".into()),
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(INITIAL_PINNED_SHA.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Agent Pipeline Authoring".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("mcp-e2e-pa".into()),
                now_ms: now_ms + 20,
            })
            .unwrap();
        let t2 = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s2.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "mcp-e2e-pa-t1".into(),
                prompt: "Update .tsf.toml and add watch".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: a2.writer_revision,
                now_ms: now_ms + 30,
            })
            .unwrap();
        guard
            .mark_turn_running(&s2.session_id, &t2.turn_id, "codex", None, "app_server", None, false, None, now_ms + 31)
            .unwrap();
        (
            s1.session_id,
            t1.turn_id,
            a1.writer_revision,
            s2.session_id,
            t2.turn_id,
            a2.writer_revision,
        )
    };

    seed_onboarding_default_branch_meta(tmp.path(), "mikeacjones", "sample-rust", INITIAL_PINNED_SHA, "main");

    struct OfflineSampleRustHeadVerifier;
    impl tsf_adapters::mcp_session::OnboardingCompanionRepoVerifier
        for OfflineSampleRustHeadVerifier
    {
        fn verify_companion_repo(
            &self,
            owner: &str,
            repo: &str,
        ) -> Result<tsf_adapters::mcp_session::VerifiedCompanionRepo, String> {
            Err(format!("unexpected companion lookup for {owner}/{repo}"))
        }
        fn resolve_live_default_branch_and_head(
            &self,
            _owner: &str,
            _repo: &str,
        ) -> Result<Option<(String, String)>, String> {
            Ok(Some(("main".to_string(), INITIAL_PINNED_SHA.to_string())))
        }
    }

    let onb_server = McpSessionServer::new(
        McpSessionContext::new(&onb_sid, SessionProfile::RepoOnboarding, "device:dev_local_uds")
            .with_turn_id(&onb_tid)
            .with_repo("mikeacjones/sample-rust")
            .with_workspace_root(&workspace)
            .with_state_dir(tmp.path()),
        Arc::clone(&state.ledger),
    )
    .with_static_platforms_override(vec![mock_studio_linux_base_descriptor()])
    .with_companion_repo_verifier(Arc::new(OfflineSampleRustHeadVerifier));
    let pa_server = McpSessionServer::new(
        McpSessionContext::new(&pa_sid, SessionProfile::PipelineAuthoring, "device:dev_local_uds")
            .with_turn_id(&pa_tid)
            .with_project_id("sample-rust")
            .with_repo("mikeacjones/sample-rust")
            .with_workspace_root(&workspace)
            .with_state_dir(tmp.path()),
        Arc::clone(&state.ledger),
    )
    .with_static_platforms_override(vec![mock_studio_linux_base_descriptor()])
    .with_companion_repo_verifier(Arc::new(OfflineSampleRustHeadVerifier));

    // 1. Missing dry-run receipt MUST fail cleanly with actionable `dry_run_receipt_required`!
    let err_no_receipt = call_mcp_propose(
        &onb_server,
        json!({
            "proposal_kind": "config_change",
            "operation": "onboarding.open_config_pr",
            "target": "mikeacjones/sample-rust@main",
            "summary": "Open onboarding PR without dry-run",
            "canonical_payload": {
                "repo": "mikeacjones/sample-rust",
                "default_branch": "main",
                "base_sha": INITIAL_PINNED_SHA,
                "tsf_toml": draft_toml,
            },
            "validation_evidence_sha256": "spoofed_digest_must_be_ignored",
        }),
    )
    .await;
    assert_eq!(
        err_no_receipt["error"]["data"]["code"],
        "dry_run_receipt_required",
        "expected dry_run_receipt_required before dry-run: {err_no_receipt}"
    );

    // 2. `.tsf.toml` inside `extra_files` MUST be rejected at MCP proposal creation time!
    let err_extra_tsf = call_mcp_propose(
        &pa_server,
        json!({
            "proposal_kind": "config_change",
            "operation": "pipeline.open_pr",
            "target": "mikeacjones/sample-rust@main",
            "summary": "Smuggle .tsf.toml via extra_files",
            "canonical_payload": {
                "repo": "mikeacjones/sample-rust",
                "default_branch": "main",
                "base_sha": INITIAL_PINNED_SHA,
                "extra_files": {
                    ".tsf.toml": draft_toml,
                },
            },
        }),
    )
    .await;
    assert_eq!(
        err_extra_tsf["error"]["data"]["code"],
        "invalid_extra_files_path",
        "expected invalid_extra_files_path for .tsf.toml in extra_files: {err_extra_tsf}"
    );

    // 3. Run disposable Runner dry-run so `state_dir` holds a verified `OnboardingDryRunCheckReceipt`.
    let (st_dry, body_dry) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
        }),
        None,
    )
    .await;
    assert_eq!(st_dry, StatusCode::OK, "dry-run failed: {body_dry}");

    // 4. REAL MCP `onboarding.open_config_pr` proposal -> persisted approval -> executed cleanly!
    let resp_onb = call_mcp_propose(
        &onb_server,
        json!({
            "proposal_kind": "config_change",
            "operation": "onboarding.open_config_pr",
            "target": "mikeacjones/sample-rust@main",
            "summary": "Agent-proposed .tsf.toml onboarding PR",
            "canonical_payload": {
                "repo": "mikeacjones/sample-rust",
                "default_branch": "main",
                "base_sha": INITIAL_PINNED_SHA,
                "tsf_toml": draft_toml,
                "title": "chore(tsf): agent onboarding .tsf.toml",
            },
            "validation_evidence_sha256": "spoofed_agent_hash_ignored",
        }),
    )
    .await;
    assert_eq!(
        resp_onb["result"]["structuredContent"]["status"],
        "pending_operator_approval",
        "MCP onboarding.open_config_pr failed: {resp_onb}"
    );
    let onb_apr_id = resp_onb["result"]["structuredContent"]["approval_id"]
        .as_str()
        .expect("approval_id")
        .to_string();
    let onb_apr = state
        .ledger
        .lock()
        .unwrap()
        .get_approval(&onb_apr_id)
        .unwrap()
        .unwrap()
        .manifest;
    assert!(onb_apr.validation_evidence_sha256.is_some());
    assert_ne!(
        onb_apr.validation_evidence_sha256.as_deref(),
        Some("spoofed_agent_hash_ignored")
    );
    let (st_exec_onb, body_exec_onb) = post_local_json(
        &router,
        &format!("/local/v1/sessions/{onb_sid}/approvals/{}", onb_apr.approval_id),
        &approve_body_for_rev(&onb_apr, onb_rev),
        Some("idem-mcp-e2e-onb-exec"),
    )
    .await;
    assert_eq!(
        st_exec_onb,
        StatusCode::OK,
        "agent-generated onboarding.open_config_pr must execute cleanly: {body_exec_onb}"
    );
    let dec_onb: ApprovalDecisionResponse = serde_json::from_value(body_exec_onb).unwrap();
    assert_eq!(dec_onb.status, ApprovalStatus::Executed);

    // 5. REAL MCP `pipeline.open_pr` proposal (with `.tsf.toml` + `.tsf/watches/nightly.toml`) -> executes cleanly!
    //    Re-run dry-run with the candidate `.tsf/watches/nightly.toml` overlay so the receipt
    //    cryptographically binds the exact `extra_files_sha256` (Round-6 P1-1)!
    let (st_dry_pa, body_dry_pa) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "extra_files": {
                ".tsf/watches/nightly.toml": watch_toml,
            },
        }),
        None,
    )
    .await;
    assert_eq!(st_dry_pa, StatusCode::OK, "overlay dry-run failed: {body_dry_pa}");
    let resp_pa = call_mcp_propose(
        &pa_server,
        json!({
            "proposal_kind": "config_change",
            "operation": "pipeline.open_pr",
            "target": "mikeacjones/sample-rust@main",
            "summary": "Agent-proposed pipeline watch + .tsf.toml PR",
            "canonical_payload": {
                "repo": "mikeacjones/sample-rust",
                "default_branch": "main",
                "base_sha": INITIAL_PINNED_SHA,
                "tsf_toml": draft_toml,
                "extra_files": {
                    ".tsf/watches/nightly.toml": watch_toml,
                },
                "title": "chore(tsf): add nightly watch",
            },
        }),
    )
    .await;
    assert_eq!(
        resp_pa["result"]["structuredContent"]["status"],
        "pending_operator_approval",
        "MCP pipeline.open_pr failed: {resp_pa}"
    );
    let pa_apr_id = resp_pa["result"]["structuredContent"]["approval_id"]
        .as_str()
        .expect("approval_id")
        .to_string();
    let pa_apr = state
        .ledger
        .lock()
        .unwrap()
        .get_approval(&pa_apr_id)
        .unwrap()
        .unwrap()
        .manifest;
    let (st_exec_pa, body_exec_pa) = post_local_json(
        &router,
        &format!("/local/v1/sessions/{pa_sid}/approvals/{}", pa_apr.approval_id),
        &approve_body_for_rev(&pa_apr, pa_rev),
        Some("idem-mcp-e2e-pa-exec"),
    )
    .await;
    assert_eq!(
        st_exec_pa,
        StatusCode::OK,
        "agent-generated pipeline.open_pr must execute cleanly: {body_exec_pa}"
    );
    let dec_pa: ApprovalDecisionResponse = serde_json::from_value(body_exec_pa).unwrap();
    assert_eq!(dec_pa.status, ApprovalStatus::Executed);
    assert_eq!(pr_opener.requests.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn p3f_round2_finding3_reconciliation_rejects_fork_and_tampered_pr_commits() {
    let h = build_test_harness();
    let tmp = &h.tmp;
    let state = Arc::clone(&h.state);
    let pr_opener = Arc::clone(&h.pr_opener);
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let draft_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 30);

    let (st_dry, _) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
        }),
        None,
    )
    .await;
    assert_eq!(st_dry, StatusCode::OK);

    let (st_c, body_c) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "project_entry": draft_entry,
        }),
        None,
    )
    .await;
    assert_eq!(st_c, StatusCode::OK);
    let card: OnboardingProposalResponse = serde_json::from_value(body_c).unwrap();
    pr_opener.set_forced_error(Some(OpenConfigPrError::PostMutationUncertain(
        "simulated crash after push".into(),
    )));
    let (st_dec, body_dec) = post_local_json(
        &router,
        &format!("/local/v1/onboarding/approvals/{}", card.approval.approval_id),
        &approve_body_for_rev(&card.approval, card.writer_revision),
        Some("idem-r2-f3"),
    )
    .await;
    assert_eq!(st_dec, StatusCode::ACCEPTED);
    let dec: ApprovalDecisionResponse = serde_json::from_value(body_dec).unwrap();
    let op_id = dec.operation_id.unwrap();
    let expected_branch = generate_config_pr_branch_name("onboarding.open_config_pr", &op_id);
    let (manifest, payload) = {
        let guard = state.ledger.lock().unwrap();
        let rec = guard.get_approval(&card.approval.approval_id).unwrap().unwrap();
        let payload = guard
            .get_proposal_canonical_payload(&rec.manifest.proposal_id)
            .unwrap()
            .unwrap();
        (rec.manifest, payload)
    };

    // Case A: Fork PR (`isCrossRepository: true`, attacker owner) on matching branch + marker!
    let gh_fork = tmp.path().join("gh-fork");
    write_reconciliation_fake_gh(
        &gh_fork,
        &json!([{
            "number": 71,
            "url": "https://github.com/mikeacjones/sample-rust/pull/71",
            "state": "OPEN",
            "body": format!("Spoofed fork\n\nOperation-Id: {op_id}"),
            "headRefName": expected_branch,
            "baseRefName": "main",
            "headRefOid": MOCK_PR_HEAD_SHA,
            "isCrossRepository": true,
            "headRepository": { "name": "sample-rust", "nameWithOwner": "attacker/sample-rust" },
            "headRepositoryOwner": { "login": "attacker" },
            "changedFiles": 1,
        }]),
        &json!([{
            "sha": MOCK_PR_HEAD_SHA,
            "parents": [{ "sha": INITIAL_PINNED_SHA }],
            "commit": { "message": format!("chore(tsf): add .tsf.toml\n\nOperation-Id: {op_id}") },
        }]),
        &json!([{ "filename": ".tsf.toml", "status": "added" }]),
        &draft_toml,
    );
    let res_fork = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        &op_id,
        &manifest,
        &payload,
        Some(tmp.path()),
        Some(&gh_fork),
    );
    assert!(
        matches!(&res_fork, ApprovalReconciliationOutcome::StillUncertain { diagnostic } if diagnostic.contains("fork") || diagnostic.contains("cross-repository")),
        "fork PR MUST NEVER reconcile to Executed, got: {res_fork:?}"
    );

    // Case B: Same-repo PR whose `.tsf.toml` content at head commit was tampered!
    let gh_tampered_content = tmp.path().join("gh-tampered-content");
    let tampered_toml = format!("{draft_toml}\n# injected backdoor\n");
    write_reconciliation_fake_gh(
        &gh_tampered_content,
        &json!([{
            "number": 72,
            "url": "https://github.com/mikeacjones/sample-rust/pull/72",
            "state": "OPEN",
            "body": format!("Looks normal\n\nOperation-Id: {op_id}"),
            "headRefName": expected_branch,
            "baseRefName": "main",
            "headRefOid": MOCK_PR_HEAD_SHA,
            "isCrossRepository": false,
            "headRepository": { "name": "sample-rust", "nameWithOwner": "mikeacjones/sample-rust" },
            "headRepositoryOwner": { "login": "mikeacjones" },
            "changedFiles": 1,
        }]),
        &json!([{
            "sha": MOCK_PR_HEAD_SHA,
            "parents": [{ "sha": INITIAL_PINNED_SHA }],
            "commit": { "message": format!("chore(tsf): add .tsf.toml\n\nOperation-Id: {op_id}") },
        }]),
        &json!([{ "filename": ".tsf.toml", "status": "added" }]),
        &tampered_toml,
    );
    let res_tampered = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        &op_id,
        &manifest,
        &payload,
        Some(tmp.path()),
        Some(&gh_tampered_content),
    );
    assert!(
        matches!(&res_tampered, ApprovalReconciliationOutcome::StillUncertain { diagnostic } if diagnostic.contains("does not match approved manifest content")),
        "tampered commit content MUST stay StillUncertain, got: {res_tampered:?}"
    );

    // Case C: Same-repo PR with an extra unapproved file (`.github/workflows/evil.yml`)!
    let gh_extra_file = tmp.path().join("gh-extra-file");
    write_reconciliation_fake_gh(
        &gh_extra_file,
        &json!([{
            "number": 73,
            "url": "https://github.com/mikeacjones/sample-rust/pull/73",
            "state": "OPEN",
            "body": format!("Operation-Id: {op_id}"),
            "headRefName": expected_branch,
            "baseRefName": "main",
            "headRefOid": MOCK_PR_HEAD_SHA,
            "isCrossRepository": false,
            "headRepository": { "name": "sample-rust", "nameWithOwner": "mikeacjones/sample-rust" },
            "headRepositoryOwner": { "login": "mikeacjones" },
            "changedFiles": 2,
        }]),
        &json!([{
            "sha": MOCK_PR_HEAD_SHA,
            "parents": [{ "sha": INITIAL_PINNED_SHA }],
            "commit": { "message": format!("chore(tsf): add .tsf.toml\n\nOperation-Id: {op_id}") },
        }]),
        &json!([
            { "filename": ".tsf.toml", "status": "added" },
            { "filename": ".github/workflows/evil.yml", "status": "added" },
        ]),
        &draft_toml,
    );
    let res_extra = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        &op_id,
        &manifest,
        &payload,
        Some(tmp.path()),
        Some(&gh_extra_file),
    );
    assert!(
        matches!(&res_extra, ApprovalReconciliationOutcome::StillUncertain { diagnostic } if diagnostic.contains("unapproved file")),
        "PR with extra unapproved file MUST stay StillUncertain, got: {res_extra:?}"
    );

    // Case D: Same-repo PR with wrong parent commit (`!= manifest.base_sha`)!
    let gh_wrong_parent = tmp.path().join("gh-wrong-parent");
    write_reconciliation_fake_gh(
        &gh_wrong_parent,
        &json!([{
            "number": 74,
            "url": "https://github.com/mikeacjones/sample-rust/pull/74",
            "state": "OPEN",
            "body": format!("Operation-Id: {op_id}"),
            "headRefName": expected_branch,
            "baseRefName": "main",
            "headRefOid": MOCK_PR_HEAD_SHA,
            "isCrossRepository": false,
            "headRepository": { "name": "sample-rust", "nameWithOwner": "mikeacjones/sample-rust" },
            "headRepositoryOwner": { "login": "mikeacjones" },
            "changedFiles": 1,
        }]),
        &json!([{
            "sha": MOCK_PR_HEAD_SHA,
            "parents": [{ "sha": MOVED_HEAD_SHA }],
            "commit": { "message": format!("chore(tsf): add .tsf.toml\n\nOperation-Id: {op_id}") },
        }]),
        &json!([{ "filename": ".tsf.toml", "status": "added" }]),
        &draft_toml,
    );
    let res_parent = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        &op_id,
        &manifest,
        &payload,
        Some(tmp.path()),
        Some(&gh_wrong_parent),
    );
    assert!(
        matches!(&res_parent, ApprovalReconciliationOutcome::StillUncertain { diagnostic } if diagnostic.contains("commit parent")),
        "PR with mismatched parent commit MUST stay StillUncertain, got: {res_parent:?}"
    );
}

#[tokio::test]
async fn p3f_round2_finding7_reconciliation_evidence_write_failure_stays_still_uncertain() {
    let h = build_test_harness();
    let tmp = &h.tmp;
    let state = Arc::clone(&h.state);
    let pr_opener = Arc::clone(&h.pr_opener);
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let draft_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 30);

    let (st_dry, _) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
        }),
        None,
    )
    .await;
    assert_eq!(st_dry, StatusCode::OK);

    let (st_c, body_c) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "project_entry": draft_entry,
        }),
        None,
    )
    .await;
    assert_eq!(st_c, StatusCode::OK);
    let card: OnboardingProposalResponse = serde_json::from_value(body_c).unwrap();
    pr_opener.set_forced_error(Some(OpenConfigPrError::PostMutationUncertain(
        "crash after push".into(),
    )));
    let (st_dec, body_dec) = post_local_json(
        &router,
        &format!("/local/v1/onboarding/approvals/{}", card.approval.approval_id),
        &approve_body_for_rev(&card.approval, card.writer_revision),
        Some("idem-r2-f7"),
    )
    .await;
    assert_eq!(st_dec, StatusCode::ACCEPTED);
    let dec: ApprovalDecisionResponse = serde_json::from_value(body_dec).unwrap();
    let op_id = dec.operation_id.unwrap();
    let expected_branch = generate_config_pr_branch_name("onboarding.open_config_pr", &op_id);
    let (manifest, payload) = {
        let guard = state.ledger.lock().unwrap();
        let rec = guard.get_approval(&card.approval.approval_id).unwrap().unwrap();
        let payload = guard
            .get_proposal_canonical_payload(&rec.manifest.proposal_id)
            .unwrap()
            .unwrap();
        (rec.manifest, payload)
    };

    let gh_ok = tmp.path().join("gh-valid-f7");
    write_reconciliation_fake_gh(
        &gh_ok,
        &json!([{
            "number": 88,
            "url": "https://github.com/mikeacjones/sample-rust/pull/88",
            "state": "OPEN",
            "body": format!("Valid PR\n\nOperation-Id: {op_id}"),
            "headRefName": expected_branch,
            "baseRefName": "main",
            "headRefOid": MOCK_PR_HEAD_SHA,
            "isCrossRepository": false,
            "headRepository": { "name": "sample-rust", "nameWithOwner": "mikeacjones/sample-rust" },
            "headRepositoryOwner": { "login": "mikeacjones" },
            "changedFiles": 1,
        }]),
        &json!([{
            "sha": MOCK_PR_HEAD_SHA,
            "parents": [{ "sha": INITIAL_PINNED_SHA }],
            "commit": { "message": format!("chore(tsf): add .tsf.toml\n\nOperation-Id: {op_id}") },
        }]),
        &json!([{ "filename": ".tsf.toml", "status": "added" }]),
        &draft_toml,
    );

    // 1. Block `approval-evidence` directory creation so `write_config_pr_evidence_atomic` fails
    //    -> MUST return `StillUncertain` (NEVER `Executed`)!
    let ev_dir = tmp.path().join("approval-evidence");
    let _ = fs::remove_dir_all(&ev_dir);
    fs::write(&ev_dir, "block approval-evidence dir").unwrap();
    let res_cpr_fail = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        &op_id,
        &manifest,
        &payload,
        Some(tmp.path()),
        Some(&gh_ok),
    );
    assert!(
        matches!(&res_cpr_fail, ApprovalReconciliationOutcome::StillUncertain { diagnostic } if diagnostic.contains("config PR evidence")),
        "config-pr-evidence write failure MUST stay StillUncertain, got: {res_cpr_fail:?}"
    );
    fs::remove_file(&ev_dir).unwrap();

    // 2. Allow `write_config_pr_evidence_atomic` to succeed, but block `write_approval_evidence_atomic`
    //    by placing a non-empty directory at `approval-evidence/<op_id>.json` -> MUST ALSO return
    //    `StillUncertain` (NEVER `Executed`)!
    fs::create_dir_all(ev_dir.join(format!("{op_id}.json"))).unwrap();
    fs::write(ev_dir.join(format!("{op_id}.json")).join("blocker"), "block rename").unwrap();
    let res_appr_fail = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        &op_id,
        &manifest,
        &payload,
        Some(tmp.path()),
        Some(&gh_ok),
    );
    assert!(
        matches!(&res_appr_fail, ApprovalReconciliationOutcome::StillUncertain { diagnostic } if diagnostic.contains("approval evidence")),
        "approval-evidence write failure MUST stay StillUncertain, got: {res_appr_fail:?}"
    );
}

#[tokio::test]
async fn p3f_round2_finding8_onboarding_proposals_reject_unrelated_and_closed_sessions() {
    let h = build_test_harness();
    let state = Arc::clone(&h.state);
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let draft_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 30);
    let now_ms = current_unix_ms();

    let (st_dry, _) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
        }),
        None,
    )
    .await;
    assert_eq!(st_dry, StatusCode::OK);

    let (assist_sid, other_repo_sid, closed_onb_sid) = {
        let guard = state.ledger.lock().unwrap();
        let (s_assist, _) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::ProjectAssist,
                project_id: Some("sample-rust".into()),
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: None,
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Unrelated Project Assist".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r2-f8-assist".into()),
                now_ms,
            })
            .unwrap();
        let (s_other, _) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("mikeacjones/other-repo".into()),
                workitem_id: None,
                pinned_sha: None,
                harness: None,
                adapter_mode: "deterministic_wizard".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Other Repo Onboarding".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r2-f8-other".into()),
                now_ms: now_ms + 10,
            })
            .unwrap();
        let (s_closed, a_closed) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(INITIAL_PINNED_SHA.into()),
                harness: None,
                adapter_mode: "deterministic_wizard".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Closed Repo Onboarding".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r2-f8-closed".into()),
                now_ms: now_ms + 20,
            })
            .unwrap();
        guard
            .close_interactive_session(
                &s_closed.session_id,
                "dev_local_uds",
                a_closed.writer_revision,
                "closed for test",
                now_ms + 30,
            )
            .unwrap();
        (s_assist.session_id, s_other.session_id, s_closed.session_id)
    };

    // Test BOTH `/local/v1/onboarding/open-config-pr` and `/local/v1/onboarding/enroll`!
    for (sid, expected_status, expected_code) in [
        (&assist_sid, StatusCode::FORBIDDEN, "session_profile_mismatch"),
        (&other_repo_sid, StatusCode::CONFLICT, "session_repo_mismatch"),
        (&closed_onb_sid, StatusCode::CONFLICT, "session_closed"),
    ] {
        let (st1, body1) = post_local_json(
            &router,
            "/local/v1/onboarding/open-config-pr",
            &json!({
                "repo": "mikeacjones/sample-rust",
                "default_branch": "main",
                "base_sha": INITIAL_PINNED_SHA,
                "tsf_toml": draft_toml,
                "project_entry": draft_entry,
                "session_id": sid,
            }),
            None,
        )
        .await;
        assert_eq!(st1, expected_status, "open-config-pr sid={sid}: {body1}");
        assert_eq!(body1["code"], expected_code, "open-config-pr sid={sid}: {body1}");

        let (st2, body2) = post_local_json(
            &router,
            "/local/v1/onboarding/enroll",
            &json!({
                "repo": "mikeacjones/sample-rust",
                "enrolled_base_sha": POST_MERGE_SHA,
                "project_entry": draft_entry,
                "session_id": sid,
            }),
            None,
        )
        .await;
        assert_eq!(st2, expected_status, "enroll sid={sid}: {body2}");
        assert_eq!(body2["code"], expected_code, "enroll sid={sid}: {body2}");

        let proposals = state.ledger.lock().unwrap().list_session_proposals(sid).unwrap();
        assert!(
            proposals.is_empty(),
            "rejected session '{sid}' must receive zero proposals, got {}",
            proposals.len()
        );
    }
}

#[tokio::test]
async fn p3f_round3_finding1_pr_reconciliation_paginates_all_files_and_verifies_changed_files() {
    let h = build_test_harness();
    let tmp = &h.tmp;
    let state = Arc::clone(&h.state);
    let pr_opener = Arc::clone(&h.pr_opener);
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let draft_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 30);

    let (st_dry, _) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
        }),
        None,
    )
    .await;
    assert_eq!(st_dry, StatusCode::OK);

    let (st_c, body_c) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "project_entry": draft_entry,
        }),
        None,
    )
    .await;
    assert_eq!(st_c, StatusCode::OK);
    let card: OnboardingProposalResponse = serde_json::from_value(body_c).unwrap();
    pr_opener.set_forced_error(Some(OpenConfigPrError::PostMutationUncertain(
        "network dropped after push".into(),
    )));
    let (st_dec, body_dec) = post_local_json(
        &router,
        &format!("/local/v1/onboarding/approvals/{}", card.approval.approval_id),
        &approve_body_for_rev(&card.approval, card.writer_revision),
        Some("idem-r3-f1"),
    )
    .await;
    assert_eq!(st_dec, StatusCode::ACCEPTED);
    let dec: ApprovalDecisionResponse = serde_json::from_value(body_dec).unwrap();
    let op_id = dec.operation_id.unwrap();
    let expected_branch = generate_config_pr_branch_name("onboarding.open_config_pr", &op_id);
    let (manifest, payload) = {
        let guard = state.ledger.lock().unwrap();
        let rec = guard.get_approval(&card.approval.approval_id).unwrap().unwrap();
        let payload = guard
            .get_proposal_canonical_payload(&rec.manifest.proposal_id)
            .unwrap()
            .unwrap();
        (rec.manifest, payload)
    };

    // Subcase A: Paginated `--slurp` output (`[[page1...], [page2_unapproved]]`) with >100 files
    // where an unapproved file hides on page 2 -> MUST stay StillUncertain!
    let mut page1: Vec<Value> = vec![json!({ "filename": ".tsf.toml", "status": "added" })];
    for idx in 1..100 {
        page1.push(json!({ "filename": format!("src/generated_{idx}.rs"), "status": "added" }));
    }
    let page2 = vec![json!({ "filename": ".github/workflows/evil.yml", "status": "added" })];
    let gh_page2_evil = tmp.path().join("gh-r3-f1-page2-evil");
    write_reconciliation_fake_gh(
        &gh_page2_evil,
        &json!([{
            "number": 101,
            "url": "https://github.com/mikeacjones/sample-rust/pull/101",
            "state": "OPEN",
            "body": format!("Operation-Id: {op_id}"),
            "headRefName": expected_branch,
            "baseRefName": "main",
            "headRefOid": MOCK_PR_HEAD_SHA,
            "isCrossRepository": false,
            "headRepository": { "name": "sample-rust", "nameWithOwner": "mikeacjones/sample-rust" },
            "headRepositoryOwner": { "login": "mikeacjones" },
            "changedFiles": 101,
        }]),
        &json!([[{
            "sha": MOCK_PR_HEAD_SHA,
            "parents": [{ "sha": INITIAL_PINNED_SHA }],
            "commit": { "message": format!("chore(tsf): add .tsf.toml\n\nOperation-Id: {op_id}") },
        }]]),
        &json!([page1, page2]),
        &draft_toml,
    );
    let res_page2 = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        &op_id,
        &manifest,
        &payload,
        Some(tmp.path()),
        Some(&gh_page2_evil),
    );
    assert!(
        matches!(&res_page2, ApprovalReconciliationOutcome::StillUncertain { diagnostic } if diagnostic.contains("unapproved file")),
        "paginated PR with >100 files / page-2 unapproved file MUST stay StillUncertain, got: {res_page2:?}"
    );

    // Subcase B: PR metadata reports `changedFiles: 105` while files API only returned 1 entry
    // (truncated page) -> MUST stay StillUncertain!
    let gh_truncated = tmp.path().join("gh-r3-f1-truncated");
    write_reconciliation_fake_gh(
        &gh_truncated,
        &json!([{
            "number": 102,
            "url": "https://github.com/mikeacjones/sample-rust/pull/102",
            "state": "OPEN",
            "body": format!("Operation-Id: {op_id}"),
            "headRefName": expected_branch,
            "baseRefName": "main",
            "headRefOid": MOCK_PR_HEAD_SHA,
            "isCrossRepository": false,
            "headRepository": { "name": "sample-rust", "nameWithOwner": "mikeacjones/sample-rust" },
            "headRepositoryOwner": { "login": "mikeacjones" },
            "changedFiles": 105,
        }]),
        &json!([[{
            "sha": MOCK_PR_HEAD_SHA,
            "parents": [{ "sha": INITIAL_PINNED_SHA }],
            "commit": { "message": format!("chore(tsf): add .tsf.toml\n\nOperation-Id: {op_id}") },
        }]]),
        &json!([[{ "filename": ".tsf.toml", "status": "added" }]]),
        &draft_toml,
    );
    let res_trunc = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        &op_id,
        &manifest,
        &payload,
        Some(tmp.path()),
        Some(&gh_truncated),
    );
    assert!(
        matches!(&res_trunc, ApprovalReconciliationOutcome::StillUncertain { diagnostic } if diagnostic.contains("changedFiles")),
        "changedFiles count mismatch MUST stay StillUncertain, got: {res_trunc:?}"
    );

    // Subcase C: Valid `--slurp` nested JSON array matching `changedFiles: 1` -> reconciles cleanly!
    let gh_slurp_ok = tmp.path().join("gh-r3-f1-slurp-ok");
    write_reconciliation_fake_gh(
        &gh_slurp_ok,
        &json!([{
            "number": 103,
            "url": "https://github.com/mikeacjones/sample-rust/pull/103",
            "state": "OPEN",
            "body": format!("Operation-Id: {op_id}"),
            "headRefName": expected_branch,
            "baseRefName": "main",
            "headRefOid": MOCK_PR_HEAD_SHA,
            "isCrossRepository": false,
            "headRepository": { "name": "sample-rust", "nameWithOwner": "mikeacjones/sample-rust" },
            "headRepositoryOwner": { "login": "mikeacjones" },
            "changedFiles": 1,
        }]),
        &json!([[{
            "sha": MOCK_PR_HEAD_SHA,
            "parents": [{ "sha": INITIAL_PINNED_SHA }],
            "commit": { "message": format!("chore(tsf): add .tsf.toml\n\nOperation-Id: {op_id}") },
        }]]),
        &json!([[{ "filename": ".tsf.toml", "status": "added" }]]),
        &draft_toml,
    );
    let res_ok = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        &op_id,
        &manifest,
        &payload,
        Some(tmp.path()),
        Some(&gh_slurp_ok),
    );
    assert!(
        matches!(&res_ok, ApprovalReconciliationOutcome::Executed { summary } if summary.contains("PR #103")),
        "valid --slurp paginated PR must reconcile to Executed, got: {res_ok:?}"
    );
}

async fn call_mcp_tool(server: &McpSessionServer, tool_name: &str, args: Value) -> Value {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": args,
        }
    });
    let input = format!("{}\n", serde_json::to_string(&req).unwrap());
    let mut out = Vec::new();
    server
        .serve_stdio(input.as_bytes(), &mut out)
        .await
        .expect("mcp stdio exchange");
    let line = String::from_utf8(out).unwrap();
    serde_json::from_str(line.trim()).unwrap()
}

#[tokio::test]
async fn p3f_round3_finding2_config_pr_forbids_public_release_repo_at_proposal_and_execution() {
    use tsf_adapters::mcp_session::JSONRPC_ERR_PROFILE_DENIED;
    use tsf_bin::ui::console_routes::{
        ApprovalExecutionContext, ApprovalExecutionOutcome, ApprovalOperationExecutor,
    };
    use tsf_policy::config::{ProjectRepoEntry, PublicSanitizationConfig, RepoRole};

    let h = build_test_harness();
    let tmp = &h.tmp;
    let state = Arc::clone(&h.state);
    let pr_opener = Arc::clone(&h.pr_opener);
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );

    // Register a project in `<state_dir>/projects.toml` with a paired `public_release` repo.
    let mut entry = synthesize_draft_project_entry("mikeacjones", "app-internal", 30);
    entry.repos.push(ProjectRepoEntry {
        owner: "mikeacjones".into(),
        name: "app-public".into(),
        role: RepoRole::PublicRelease,
        git_host: None,
        repository: None,
    });
    entry.public_sanitization = Some(PublicSanitizationConfig {
        include_paths: vec!["README.md".into()],
        public_owned_paths: vec!["LICENSE".into()],
        forbidden_patterns: vec!["INTERNAL_ONLY".into()],
        public_pages_urls: Vec::new(),
        ingest_public_issues: false,
        asset_copies: Vec::new(),
    });
    let projects_toml = (ProjectsConfig {
        version: 1,
        projects: vec![entry],
    })
    .to_toml_string()
    .unwrap();
    fs::write(tmp.path().join("projects.toml"), &projects_toml).unwrap();

    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let workspace = tmp.path().join("pub-ws");
    fs::create_dir_all(&workspace).unwrap();
    let now_ms = current_unix_ms();

    let (pa_sid, pa_tid) = {
        let guard = state.ledger.lock().unwrap();
        let (s, a) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::PipelineAuthoring,
                project_id: Some("app-internal".into()),
                repo: Some("mikeacjones/app-public".into()),
                workitem_id: None,
                pinned_sha: Some(INITIAL_PINNED_SHA.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Pipeline authoring targeting public_release".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r3-f2-pa".into()),
                now_ms,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r3-f2-pa-t1".into(),
                prompt: "Write .tsf.toml to public_release repo".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: a.writer_revision,
                now_ms: now_ms + 10,
            })
            .unwrap();
        guard
            .mark_turn_running(&s.session_id, &t.turn_id, "codex", None, "app_server", None, false, None, now_ms + 11)
            .unwrap();
        (s.session_id, t.turn_id)
    };

    // 1. MCP proposal creation targeting `mikeacjones/app-public` WITH `project_entry` OMITTED
    //    MUST be rejected with `public_release_repo_forbidden`!
    let mcp_server = McpSessionServer::new(
        McpSessionContext::new(&pa_sid, SessionProfile::PipelineAuthoring, "device:dev_local_uds")
            .with_turn_id(&pa_tid)
            .with_project_id("app-internal")
            .with_repo("mikeacjones/app-public")
            .with_workspace_root(&workspace)
            .with_state_dir(tmp.path()),
        Arc::clone(&state.ledger),
    );
    let err_mcp = call_mcp_tool(
        &mcp_server,
        TOOL_SESSION_PROPOSE_ACTION,
        json!({
            "proposal_kind": "config_change",
            "operation": "pipeline.open_pr",
            "target": "mikeacjones/app-public@main",
            "summary": "Attempt .tsf.toml in public_release repo",
            "canonical_payload": {
                "repo": "mikeacjones/app-public",
                "default_branch": "main",
                "base_sha": INITIAL_PINNED_SHA,
                "tsf_toml": draft_toml,
            },
        }),
    )
    .await;
    assert_eq!(err_mcp["error"]["code"], JSONRPC_ERR_PROFILE_DENIED);
    assert_eq!(
        err_mcp["error"]["data"]["code"], "public_release_repo_forbidden",
        "MCP proposal MUST reject public_release repo even without project_entry: {err_mcp}"
    );

    // 2. HTTP `POST /local/v1/onboarding/open-config-pr` targeting `mikeacjones/app-public` MUST
    //    return `403 public_release_repo_forbidden`!
    let fake_pub_entry = synthesize_draft_project_entry("mikeacjones", "app-public", 30);
    let (st_http, body_http) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/app-public",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "project_entry": fake_pub_entry,
        }),
        None,
    )
    .await;
    assert_eq!(st_http, StatusCode::FORBIDDEN, "body: {body_http}");
    assert_eq!(body_http["code"], "public_release_repo_forbidden");

    // 3. Direct execution via `DefaultApprovalOperationExecutor` targeting `mikeacjones/app-public`
    //    with `project_entry` OMITTED MUST fail with `public_release_repo_forbidden` and ZERO PRs!
    let canonical_payload = serde_json::to_string(&OpenConfigPrPayload {
        repo: "mikeacjones/app-public".into(),
        default_branch: "main".into(),
        base_sha: INITIAL_PINNED_SHA.into(),
        branch_name: "tsf/config-pub".into(),
        tsf_toml: Some(draft_toml.clone()),
        tsf_toml_sha256: Some(sha256_hex(draft_toml.as_bytes())),
        project_entry: None,
        title: Some("Sneaky public_release PR".into()),
        body: None,
        extra_files: BTreeMap::new(),
    })
    .unwrap();
    let (manifest, stored_payload) = {
        let guard = state.ledger.lock().unwrap();
        let (_, m) = guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: pa_sid.clone(),
                turn_id: Some(pa_tid.clone()),
                origin: ProposalOrigin::AgentTurn,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "pipeline.open_pr".into(),
                target: "mikeacjones/app-public@main".into(),
                base_sha: Some(INITIAL_PINNED_SHA.into()),
                diff_text: Some("+version = 1\n".into()),
                canonical_payload: canonical_payload.clone(),
                validation_evidence_sha256: Some("ev_dummy".into()),
                registry_revision: None,
                policy_revision: Some("pol_dummy".into()),
                summary: "Direct execution test against public_release".into(),
                authorized_principal: "device:dev_local_uds".into(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms: now_ms + 20,
            })
            .unwrap();
        let stored = guard
            .get_proposal_canonical_payload(&m.proposal_id)
            .unwrap()
            .unwrap();
        (m, stored)
    };
    let executor = DefaultApprovalOperationExecutor;
    let local_caller = AuthenticatedCaller::local_uds();
    let outcome = executor
        .execute(ApprovalExecutionContext {
            operation_id: "op_r3_f2_pub_release",
            manifest: &manifest,
            canonical_payload: &stored_payload,
            caller: &local_caller,
            state: &state,
        })
        .await;
    assert!(
        matches!(&outcome, ApprovalExecutionOutcome::Failed { reason } if reason.contains("public_release_repo_forbidden")),
        "executor MUST reject public_release repo even without project_entry, got: {outcome:?}"
    );
    assert!(
        pr_opener.captured().is_empty(),
        "public_release rejection MUST happen before any PR open attempt"
    );
}

#[tokio::test]
async fn p3f_round3_finding3_remote_pipeline_authoring_config_pr_rejected_remote_and_executes_on_local_uds()
{
    use tsf_adapters::mcp_session::LOCAL_UDS_OPERATOR_PRINCIPAL;

    let h = build_test_harness();
    let tmp = &h.tmp;
    let state = Arc::clone(&h.state);
    let pr_opener = Arc::clone(&h.pr_opener);
    let local_router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );

    // Pair a real remote iOS device (`dev_ios_1`) on `:7334`.
    let now_ms = current_unix_ms();
    let (remote_device_id, remote_token) = {
        let guard = state.ledger.lock().unwrap();
        let dev = guard
            .provision_console_device(
                "iPhone Field Operator",
                ConsoleDevicePlatform::Ios,
                CallerAuthority::RemotePairedDevice,
                None,
                now_ms,
            )
            .unwrap();
        (dev.device.device_id, dev.raw_token.to_string())
    };
    let remote_router = build_console_router(Arc::clone(&state));

    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    // Produce valid disposable dry-run receipt for `mikeacjones/sample-rust`.
    let (st_dry, _) = post_local_json(
        &local_router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
        }),
        None,
    )
    .await;
    assert_eq!(st_dry, StatusCode::OK);

    // 1. Remote device (`remote_device_id`) creates a `pipeline_authoring` session and submits a turn!
    let (pa_sid, pa_tid, remote_rev) = {
        let guard = state.ledger.lock().unwrap();
        let (s, a) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::PipelineAuthoring,
                project_id: Some("sample-rust".into()),
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(INITIAL_PINNED_SHA.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Remote iOS Pipeline Authoring".into(),
                created_by_device: remote_device_id.clone(),
                caller_authority: CallerAuthority::RemotePairedDevice,
                idempotency_key: Some("r3-f3-remote-pa".into()),
                now_ms: now_ms + 20,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: remote_device_id.clone(),
                idempotency_key: "r3-f3-remote-pa-t1".into(),
                prompt: "Update .tsf.toml and open PR".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: a.writer_revision,
                now_ms: now_ms + 30,
            })
            .unwrap();
        guard
            .mark_turn_running(&s.session_id, &t.turn_id, "codex", None, "app_server", None, false, None, now_ms + 31)
            .unwrap();
        (s.session_id, t.turn_id, a.writer_revision)
    };

    // 2. MCP turn executes with the remote session creator's principal (`device:<remote_device_id>`)
    //    and proposes `pipeline.open_pr`!
    seed_onboarding_default_branch_meta(tmp.path(), "mikeacjones", "sample-rust", INITIAL_PINNED_SHA, "main");
    let workspace = tmp.path().join("remote-pa-ws");
    fs::create_dir_all(&workspace).unwrap();
    let pa_mcp = McpSessionServer::new(
        McpSessionContext::new(
            &pa_sid,
            SessionProfile::PipelineAuthoring,
            format!("device:{remote_device_id}"),
        )
        .with_turn_id(&pa_tid)
        .with_project_id("sample-rust")
        .with_repo("mikeacjones/sample-rust")
        .with_workspace_root(&workspace)
        .with_state_dir(tmp.path()),
        Arc::clone(&state.ledger),
    );
    let ok_prop = call_mcp_tool(
        &pa_mcp,
        TOOL_SESSION_PROPOSE_ACTION,
        json!({
            "proposal_kind": "config_change",
            "operation": "pipeline.open_pr",
            "target": "mikeacjones/sample-rust@main",
            "summary": "Remote-proposed pipeline.open_pr card",
            "canonical_payload": {
                "repo": "mikeacjones/sample-rust",
                "default_branch": "main",
                "base_sha": INITIAL_PINNED_SHA,
                "tsf_toml": draft_toml,
            },
        }),
    )
    .await;
    assert_eq!(
        ok_prop["result"]["structuredContent"]["status"],
        "pending_operator_approval",
        "MCP pipeline.open_pr proposal failed: {ok_prop}"
    );
    let apr_id = ok_prop["result"]["structuredContent"]["approval_id"]
        .as_str()
        .expect("approval_id")
        .to_string();
    let approval = h
        .state
        .ledger
        .lock()
        .unwrap()
        .get_approval(&apr_id)
        .unwrap()
        .unwrap()
        .manifest;
    assert_eq!(approval.required_authority, RequiredAuthority::LocalUds);
    assert_eq!(
        approval.authorized_principal, LOCAL_UDS_OPERATOR_PRINCIPAL,
        "LocalUds operations MUST bind authorized_principal to the Local Mac UDS operator"
    );

    // 3. Remote device (`:7334`) attempting to approve the card MUST be rejected with `403 local_uds_required`!
    let remote_req = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "/api/v1/sessions/{pa_sid}/approvals/{}",
            approval.approval_id
        ))
        .header("host", "127.0.0.1:7334")
        .header("authorization", format!("Bearer {remote_token}"))
        .header("content-type", "application/json")
        .header("idempotency-key", "r3-f3-remote-deny-attempt")
        .body(Body::from(
            serde_json::to_vec(&approve_body_for_rev(&approval, remote_rev)).unwrap(),
        ))
        .unwrap();
    let remote_resp = remote_router.clone().oneshot(remote_req).await.unwrap();
    assert_eq!(remote_resp.status(), StatusCode::FORBIDDEN);
    let remote_bytes = axum::body::to_bytes(remote_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let remote_body: Value = serde_json::from_slice(&remote_bytes).unwrap();
    assert_eq!(remote_body["code"], ERROR_CODE_LOCAL_UDS_REQUIRED);
    assert!(pr_opener.captured().is_empty());

    // 4. Local Mac UDS operator (`dev_local_uds`) takes writer control and resolves the card ->
    //    MUST execute cleanly (`200 OK`, `status == Executed`, PR opened)!
    let (st_att, body_att) = post_local_json(
        &local_router,
        &format!("/local/v1/sessions/{pa_sid}/attach"),
        &json!({ "mode": "writer", "takeover": true, "expected_writer_revision": remote_rev }),
        None,
    )
    .await;
    assert_eq!(st_att, StatusCode::OK, "local UDS attach failed: {body_att}");
    let local_rev = body_att["writer_revision"].as_i64().unwrap();

    let (st_exec, body_exec) = post_local_json(
        &local_router,
        &format!("/local/v1/sessions/{pa_sid}/approvals/{}", approval.approval_id),
        &approve_body_for_rev(&approval, local_rev),
        Some("r3-f3-local-exec"),
    )
    .await;
    assert_eq!(
        st_exec,
        StatusCode::OK,
        "Local Mac UDS approval of remote-created pipeline_authoring card MUST succeed: {body_exec}"
    );
    assert_eq!(body_exec["status"], "executed", "body: {body_exec}");
    assert_eq!(pr_opener.captured().len(), 1);
}

#[tokio::test]
async fn p3f_round3_finding4_pre_enrollment_inspect_persists_pinned_snapshot_for_accurate_mcp_diff_and_execution()
{
    use tsf_adapters::mcp_session::{
        TOOL_SESSION_READ_FILE, onboarding_pinned_workspace_dir,
    };

    let tmp = TempDir::new().unwrap();
    let bare = tmp.path().join("origin.git");
    let seed = tmp.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "--bare", "--initial-branch=main"])
            .arg(&bare)
            .status()
            .unwrap()
            .success()
    );
    let run_seed = |args: &[&str]| {
        let st = Command::new("git")
            .arg("-C")
            .arg(&seed)
            .args(args)
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} failed");
    };
    run_seed(&["init", "--initial-branch=main"]);
    run_seed(&["config", "user.name", "TSF Test"]);
    run_seed(&["config", "user.email", "tsf-test@example.com"]);
    let existing_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    fs::write(seed.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
    fs::write(seed.join(".tsf.toml"), &existing_toml).unwrap();
    run_seed(&["add", "Cargo.toml", ".tsf.toml"]);
    run_seed(&["commit", "-m", "initial commit with existing .tsf.toml"]);
    run_seed(&["remote", "add", "origin", bare.to_str().unwrap()]);
    run_seed(&["push", "origin", "main"]);
    let pinned_sha = String::from_utf8(
        Command::new("git")
            .arg("-C")
            .arg(&seed)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_ascii_lowercase();

    // Wire a live `LiveOnboardingInspector` pointing at the bare repo (with `state_dir = tmp.path()`).
    let live_inspector = Arc::new(
        LiveOnboardingInspector::new(None)
            .with_remote_url_override(bare.to_string_lossy().to_string()),
    );
    let pr_opener = Arc::new(MockPrOpener::new(77));
    let dry_run = Arc::new(MockDryRunExecutor::passing());
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap(),
    ));
    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(empty_projects_config())),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 25,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(tmp.path().to_path_buf())
        .with_onboarding_inspector(live_inspector)
        .with_onboarding_dry_run_executor(dry_run)
        .with_onboarding_pr_opener(pr_opener.clone()),
    );
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );

    // 1. `POST /local/v1/onboarding/inspect` MUST persist a read-only pinned snapshot without `.git`!
    let (st_ins, body_ins) = post_local_json(
        &router,
        "/local/v1/onboarding/inspect",
        &json!({ "repo": "mikeacjones/unenrolled-demo" }),
        None,
    )
    .await;
    assert_eq!(st_ins, StatusCode::OK, "inspect failed: {body_ins}");
    assert_eq!(body_ins["pinned_sha"], pinned_sha);

    let snapshot_dir = onboarding_pinned_workspace_dir(
        tmp.path(),
        "mikeacjones",
        "unenrolled-demo",
        &pinned_sha,
    )
    .unwrap();
    assert!(
        snapshot_dir.join(".tsf.toml").is_file(),
        "pinned inspection snapshot must persist existing .tsf.toml at {}",
        snapshot_dir.display()
    );
    assert!(
        !snapshot_dir.join(".git").exists(),
        "pinned inspection snapshot MUST NOT copy .git or hooks"
    );
    let mode = fs::metadata(snapshot_dir.join(".tsf.toml"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o444, "snapshot files must be read-only (0444)");

    // 2. Run dry-run for a MODIFIED `.tsf.toml` (bump `timeout_minutes`).
    let updated_toml = existing_toml.replace("timeout_minutes = 25", "timeout_minutes = 35");
    assert_ne!(updated_toml, existing_toml);
    let (st_dry, _) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/unenrolled-demo",
            "base_sha": pinned_sha,
            "tsf_toml": updated_toml,
        }),
        None,
    )
    .await;
    assert_eq!(st_dry, StatusCode::OK);

    // 3. Create a pre-enrollment `repo_onboarding` session with NO `workspace_root` (`None`)!
    let now_ms = current_unix_ms();
    let (onb_sid, onb_tid, onb_rev) = {
        let guard = state.ledger.lock().unwrap();
        let (s, a) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("mikeacjones/unenrolled-demo".into()),
                workitem_id: None,
                pinned_sha: Some(pinned_sha.clone()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Pre-enrollment onboarding".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r3-f4-onb".into()),
                now_ms,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r3-f4-onb-t1".into(),
                prompt: "Update existing .tsf.toml".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: a.writer_revision,
                now_ms: now_ms + 10,
            })
            .unwrap();
        guard
            .mark_turn_running(&s.session_id, &t.turn_id, "codex", None, "app_server", None, false, None, now_ms + 11)
            .unwrap();
        (s.session_id, t.turn_id, a.writer_revision)
    };

    let onb_mcp = McpSessionServer::new(
        McpSessionContext::new(&onb_sid, SessionProfile::RepoOnboarding, "device:dev_local_uds")
            .with_turn_id(&onb_tid)
            .with_repo("mikeacjones/unenrolled-demo")
            .with_state_dir(tmp.path()),
        Arc::clone(&state.ledger),
    );
    // Verify `session_read_file` reads from the pinned snapshot even without `workspace_root`!
    let read_resp = call_mcp_tool(
        &onb_mcp,
        TOOL_SESSION_READ_FILE,
        json!({ "path": ".tsf.toml" }),
    )
    .await;
    assert_eq!(
        read_resp["result"]["structuredContent"]["content"]
            .as_str()
            .unwrap()
            .trim_end(),
        existing_toml.trim_end()
    );

    // 4. Propose the edit to existing `.tsf.toml`: MCP MUST diff against the pinned snapshot
    //    (showing `-timeout_minutes = 25` and `+timeout_minutes = 35`, NOT an all-`+` addition!)
    //    and execution-time diff verification MUST pass cleanly!
    let prop_resp = call_mcp_tool(
        &onb_mcp,
        TOOL_SESSION_PROPOSE_ACTION,
        json!({
            "proposal_kind": "config_change",
            "operation": "onboarding.open_config_pr",
            "target": "mikeacjones/unenrolled-demo@main",
            "summary": "Bump timeout_minutes in existing .tsf.toml",
            "canonical_payload": {
                "repo": "mikeacjones/unenrolled-demo",
                "default_branch": "main",
                "base_sha": pinned_sha,
                "tsf_toml": updated_toml,
            },
        }),
    )
    .await;
    assert_eq!(
        prop_resp["result"]["structuredContent"]["status"],
        "pending_operator_approval",
        "MCP onboarding proposal failed: {prop_resp}"
    );
    let apr_id = prop_resp["result"]["structuredContent"]["approval_id"]
        .as_str()
        .expect("approval_id")
        .to_string();
    let (diff_text, approval) = {
        let guard = state.ledger.lock().unwrap();
        let apr = guard.get_approval(&apr_id).unwrap().unwrap().manifest;
        let prop = guard
            .list_session_proposals(&onb_sid)
            .unwrap()
            .into_iter()
            .find(|p| p.proposal_id == apr.proposal_id)
            .unwrap();
        (prop.diff_text.unwrap_or_default(), apr)
    };
    assert!(
        diff_text.contains("-timeout_minutes = 25") && diff_text.contains("+timeout_minutes = 35"),
        "diff MUST reflect modification against pinned existing .tsf.toml, got:\n{diff_text}"
    );

    // 5. Approve over Local Mac UDS -> execution reads real pinned `.tsf.toml` from `bare` repo
    //    and verifies `diff_sha256` matches byte-for-byte!
    let (st_exec, body_exec) = post_local_json(
        &router,
        &format!("/local/v1/onboarding/approvals/{}", approval.approval_id),
        &approve_body_for_rev(&approval, onb_rev),
        Some("r3-f4-exec"),
    )
    .await;
    assert_eq!(
        st_exec,
        StatusCode::OK,
        "execution-time diff verification against real pinned checkout MUST pass: {body_exec}"
    );
    assert_eq!(body_exec["status"], "executed", "body: {body_exec}");
    assert_eq!(pr_opener.captured().len(), 1);
}

#[tokio::test]
async fn p3f_round3_finding5_partial_pr_evidence_does_not_bypass_reconciliation() {
    let h = build_test_harness();
    let tmp = &h.tmp;
    let state = Arc::clone(&h.state);
    let pr_opener = Arc::clone(&h.pr_opener);
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let draft_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 30);

    let (st_dry, _) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
        }),
        None,
    )
    .await;
    assert_eq!(st_dry, StatusCode::OK);

    let (st_c, body_c) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "project_entry": draft_entry,
        }),
        None,
    )
    .await;
    assert_eq!(st_c, StatusCode::OK);
    let card: OnboardingProposalResponse = serde_json::from_value(body_c).unwrap();
    pr_opener.set_forced_error(Some(OpenConfigPrError::PostMutationUncertain(
        "crash mid-evidence write".into(),
    )));
    let (st_dec, body_dec) = post_local_json(
        &router,
        &format!("/local/v1/onboarding/approvals/{}", card.approval.approval_id),
        &approve_body_for_rev(&card.approval, card.writer_revision),
        Some("idem-r3-f5"),
    )
    .await;
    assert_eq!(st_dec, StatusCode::ACCEPTED);
    let dec: ApprovalDecisionResponse = serde_json::from_value(body_dec).unwrap();
    let op_id = dec.operation_id.unwrap();
    let expected_branch = generate_config_pr_branch_name("onboarding.open_config_pr", &op_id);
    let (manifest, payload) = {
        let guard = state.ledger.lock().unwrap();
        let rec = guard.get_approval(&card.approval.approval_id).unwrap().unwrap();
        let payload = guard
            .get_proposal_canonical_payload(&rec.manifest.proposal_id)
            .unwrap()
            .unwrap();
        (rec.manifest, payload)
    };

    // Subcase A: ONLY `<op_id>.json` exists (without `<op_id>.config-pr.json`)!
    let ev_dir = tmp.path().join("approval-evidence");
    fs::create_dir_all(&ev_dir).unwrap();
    let base_ev_path = ev_dir.join(format!("{op_id}.json"));
    let config_pr_ev_path = ev_dir.join(format!("{op_id}.config-pr.json"));
    fs::write(
        &base_ev_path,
        serde_json::to_vec_pretty(&json!({
            "operation_id": op_id,
            "approval_id": manifest.approval_id,
            "operation": manifest.operation,
            "target": manifest.target,
            "payload_sha256": manifest.payload_sha256,
            "diff_sha256": manifest.diff_sha256,
            "project_id": "sample-rust",
            "previous_registry_revision": "",
            "resulting_registry_revision": format!("pr#91@{MOCK_PR_HEAD_SHA}"),
            "reconciled_repos": ["mikeacjones/sample-rust"],
            "recorded_at_ms": current_unix_ms(),
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(base_ev_path.is_file());
    assert!(!config_pr_ev_path.exists());

    // With empty `gh` (live PR probe finds nothing), reconciliation MUST NOT return `Executed`!
    let fake_gh_empty = tmp.path().join("gh-r3-f5-empty");
    write_executable_script(&fake_gh_empty, "#!/bin/sh\necho '[]'\n");
    let rec_partial_only = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        &op_id,
        &manifest,
        &payload,
        Some(tmp.path()),
        Some(&fake_gh_empty),
    );
    assert!(
        matches!(rec_partial_only, ApprovalReconciliationOutcome::StillUncertain { .. }),
        "partial `<op_id>.json` without `<op_id>.config-pr.json` MUST NOT bypass reconciliation, got: {rec_partial_only:?}"
    );

    // With live matching `gh` PR, reconciliation verifies PR, reconstructs and persists
    // `<op_id>.config-pr.json`, and ONLY THEN returns `Executed`!
    let gh_valid = tmp.path().join("gh-r3-f5-valid");
    write_reconciliation_fake_gh(
        &gh_valid,
        &json!([{
            "number": 91,
            "url": "https://github.com/mikeacjones/sample-rust/pull/91",
            "state": "OPEN",
            "body": format!("Operation-Id: {op_id}"),
            "headRefName": expected_branch,
            "baseRefName": "main",
            "headRefOid": MOCK_PR_HEAD_SHA,
            "isCrossRepository": false,
            "headRepository": { "name": "sample-rust", "nameWithOwner": "mikeacjones/sample-rust" },
            "headRepositoryOwner": { "login": "mikeacjones" },
            "changedFiles": 1,
        }]),
        &json!([[{
            "sha": MOCK_PR_HEAD_SHA,
            "parents": [{ "sha": INITIAL_PINNED_SHA }],
            "commit": { "message": format!("chore(tsf): add .tsf.toml\n\nOperation-Id: {op_id}") },
        }]]),
        &json!([[{ "filename": ".tsf.toml", "status": "added" }]]),
        &draft_toml,
    );
    let rec_reconstructed = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        &op_id,
        &manifest,
        &payload,
        Some(tmp.path()),
        Some(&gh_valid),
    );
    assert!(
        matches!(&rec_reconstructed, ApprovalReconciliationOutcome::Executed { summary } if summary.contains("PR #91")),
        "expected Executed after reconstructing config-pr.json, got: {rec_reconstructed:?}"
    );
    assert!(
        config_pr_ev_path.is_file(),
        "config-pr.json MUST be persisted after reconciliation"
    );

    // Subcase B: Delete `<op_id>.json` while `<op_id>.config-pr.json` remains, and block repair
    // with a non-empty directory -> MUST return `StillUncertain`! Once unblocked, repairs `<op_id>.json`
    // and returns `Executed`.
    fs::remove_file(&base_ev_path).unwrap();
    fs::create_dir_all(&base_ev_path).unwrap();
    fs::write(base_ev_path.join("blocker"), "block repair").unwrap();
    let rec_repair_blocked = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        &op_id,
        &manifest,
        &payload,
        Some(tmp.path()),
        Some(&fake_gh_empty),
    );
    assert!(
        matches!(&rec_repair_blocked, ApprovalReconciliationOutcome::StillUncertain { diagnostic } if diagnostic.contains("repair missing durable approval evidence")),
        "failed repair of missing <op_id>.json MUST stay StillUncertain, got: {rec_repair_blocked:?}"
    );
    fs::remove_dir_all(&base_ev_path).unwrap();
    let rec_repaired = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        &op_id,
        &manifest,
        &payload,
        Some(tmp.path()),
        Some(&fake_gh_empty),
    );
    assert!(
        matches!(rec_repaired, ApprovalReconciliationOutcome::Executed { .. }),
        "reconciliation MUST repair missing <op_id>.json and return Executed, got: {rec_repaired:?}"
    );
    assert!(
        base_ev_path.is_file(),
        "repaired <op_id>.json MUST exist on disk"
    );
}

#[tokio::test]
async fn p3f_round3_finding6_and_10_branch_validation_parity_and_tart_image_default() {
    use tsf_adapters::mcp_session::is_safe_git_branch_name;
    use tsf_adapters::tart_runner::DEFAULT_TART_BASE_IMAGE;
    use tsf_bin::ui::onboarding_routes::DEFAULT_ONBOARDING_TART_BASE_IMAGE;

    // P2 #10: Onboarding Tart default image matches `tsf_adapters::tart_runner::DEFAULT_TART_BASE_IMAGE`.
    assert_eq!(DEFAULT_ONBOARDING_TART_BASE_IMAGE, DEFAULT_TART_BASE_IMAGE);
    assert_eq!(DEFAULT_ONBOARDING_TART_BASE_IMAGE, "tsf-macos-xcode-27.2");
    assert_eq!(
        LiveDisposableOnboardingDryRunExecutor::default().tart_base_image,
        DEFAULT_TART_BASE_IMAGE
    );

    // P2 #6: Invalid branch names rejected by `onboarding_routes` are equally rejected by `mcp_session.rs`.
    let h = build_test_harness();
    let tmp = &h.tmp;
    let state = Arc::clone(&h.state);
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let draft_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 30);
    let now_ms = current_unix_ms();

    let (pa_sid, pa_tid) = {
        let guard = state.ledger.lock().unwrap();
        let (s, a) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::PipelineAuthoring,
                project_id: Some("sample-rust".into()),
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(INITIAL_PINNED_SHA.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Branch parity test".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r3-f6-pa".into()),
                now_ms,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r3-f6-pa-t1".into(),
                prompt: "Validate branch names".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: a.writer_revision,
                now_ms: now_ms + 10,
            })
            .unwrap();
        (s.session_id, t.turn_id)
    };
    seed_onboarding_default_branch_meta(tmp.path(), "mikeacjones", "sample-rust", INITIAL_PINNED_SHA, "main");
    let mcp = McpSessionServer::new(
        McpSessionContext::new(&pa_sid, SessionProfile::PipelineAuthoring, "device:dev_local_uds")
            .with_turn_id(&pa_tid)
            .with_repo("mikeacjones/sample-rust")
            .with_state_dir(tmp.path()),
        Arc::clone(&state.ledger),
    );

    let too_long = "b".repeat(129);
    for bad_branch in [
        "HEAD",
        "feat~1",
        "feat^2",
        "feat:colon",
        "feat*glob",
        "feat?q",
        ".leading-dot",
        ".hidden",
        "topic/.hidden",
        "topic.lock/part",
        "a/b.lock/c",
        "-leading-dash",
        "main.lock",
        "a..b",
        "a//b",
        "main@{0}",
        "bad\x07ctrl",
        too_long.as_str(),
    ] {
        assert!(!is_safe_git_branch_name(bad_branch));
        let (st_http, body_http) = post_local_json(
            &router,
            "/local/v1/onboarding/open-config-pr",
            &json!({
                "repo": "mikeacjones/sample-rust",
                "default_branch": bad_branch,
                "base_sha": INITIAL_PINNED_SHA,
                "tsf_toml": draft_toml,
                "project_entry": draft_entry,
            }),
            None,
        )
        .await;
        assert_eq!(
            st_http,
            StatusCode::BAD_REQUEST,
            "onboarding_routes must reject '{bad_branch}': {body_http}"
        );
        assert_eq!(body_http["code"], "invalid_default_branch");

        let mcp_resp = call_mcp_tool(
            &mcp,
            TOOL_SESSION_PROPOSE_ACTION,
            json!({
                "proposal_kind": "config_change",
                "operation": "pipeline.open_pr",
                "target": "mikeacjones/sample-rust",
                "summary": "Invalid branch test",
                "canonical_payload": {
                    "repo": "mikeacjones/sample-rust",
                    "default_branch": bad_branch,
                    "base_sha": INITIAL_PINNED_SHA,
                    "tsf_toml": draft_toml,
                },
            }),
        )
        .await;
        assert_eq!(
            mcp_resp["error"]["data"]["code"], "invalid_default_branch",
            "mcp_session.rs must equally reject '{bad_branch}': {mcp_resp}"
        );
    }
}

#[tokio::test]
async fn p3f_round4_finding1_extra_files_path_normalization_collisions_and_staged_git_tree_verified() {
    let h = build_test_harness();
    let tmp = &h.tmp;
    let state = Arc::clone(&h.state);
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let draft_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 30);
    let now_ms = current_unix_ms();

    // 1. Proposal endpoint (`POST /local/v1/onboarding/open-config-pr`) MUST reject `.tsf/watches/a`
    //    paired with `.tsf/watches/./a`, double slashes, trailing slashes, and case collisions!
    let bad_extra_sets: Vec<(&str, Value)> = vec![
        (
            "dot-segment-collision",
            json!({
                ".tsf/watches/a": "name = \"a\"\n",
                ".tsf/watches/./a": "name = \"tampered\"\n",
            }),
        ),
        (
            "double-slash",
            json!({ ".tsf//watches/a": "name = \"a\"\n" }),
        ),
        (
            "trailing-slash",
            json!({ ".tsf/watches/a/": "name = \"a\"\n" }),
        ),
        (
            "case-collision-apfs",
            json!({
                ".tsf/watches/a": "name = \"lower\"\n",
                ".tsf/watches/A": "name = \"upper\"\n",
            }),
        ),
    ];
    for (label, extra_val) in &bad_extra_sets {
        let (st, body) = post_local_json(
            &router,
            "/local/v1/onboarding/open-config-pr",
            &json!({
                "repo": "mikeacjones/sample-rust",
                "default_branch": "main",
                "base_sha": INITIAL_PINNED_SHA,
                "tsf_toml": draft_toml,
                "project_entry": draft_entry,
                "extra_files": extra_val,
            }),
            None,
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "open-config-pr MUST reject '{label}' extra_files: {body}"
        );
        assert_eq!(body["code"], "forbidden_extra_file_path");
    }

    // 2. MCP `session_propose_action` MUST equally reject `.tsf/watches/a` + `.tsf/watches/./a`
    //    and case-insensitive collisions!
    let (pa_sid, pa_tid) = {
        let guard = state.ledger.lock().unwrap();
        let (s, a) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::PipelineAuthoring,
                project_id: Some("sample-rust".into()),
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(INITIAL_PINNED_SHA.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Round4 F1 extra_files collision test".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r4-f1-pa".into()),
                now_ms,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r4-f1-pa-t1".into(),
                prompt: "Test extra_files collisions".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: a.writer_revision,
                now_ms: now_ms + 10,
            })
            .unwrap();
        (s.session_id, t.turn_id)
    };
    seed_onboarding_default_branch_meta(tmp.path(), "mikeacjones", "sample-rust", INITIAL_PINNED_SHA, "main");
    let mcp = McpSessionServer::new(
        McpSessionContext::new(&pa_sid, SessionProfile::PipelineAuthoring, "device:dev_local_uds")
            .with_turn_id(&pa_tid)
            .with_repo("mikeacjones/sample-rust")
            .with_state_dir(tmp.path()),
        Arc::clone(&state.ledger),
    );
    for (label, extra_val) in &bad_extra_sets {
        let resp = call_mcp_tool(
            &mcp,
            TOOL_SESSION_PROPOSE_ACTION,
            json!({
                "proposal_kind": "config_change",
                "operation": "pipeline.open_pr",
                "target": "mikeacjones/sample-rust@main",
                "summary": format!("Reject {label}"),
                "canonical_payload": {
                    "repo": "mikeacjones/sample-rust",
                    "default_branch": "main",
                    "base_sha": INITIAL_PINNED_SHA,
                    "extra_files": extra_val,
                },
            }),
        )
        .await;
        assert_eq!(
            resp["error"]["data"]["code"], "invalid_extra_files_path",
            "MCP MUST reject '{label}' extra_files: {resp}"
        );
    }

    // 3. `LiveGhOnboardingPrOpener::open_config_pr` MUST reject `.tsf/watches/a` + `.tsf/watches/./a`
    //    AND verify the exact staged Git index tree (`git diff --cached --name-only`, mode `100644`,
    //    blob contents, and canonical diff SHA-256) BEFORE `git commit` / `git push`!
    let bare = tmp.path().join("r4-f1-origin.git");
    let seed = tmp.path().join("r4-f1-seed");
    fs::create_dir_all(&seed).unwrap();
    assert!(Command::new("git").args(["init", "--bare", bare.to_str().unwrap()]).status().unwrap().success());
    assert!(Command::new("git").args(["-C", seed.to_str().unwrap(), "init", "-b", "main"]).status().unwrap().success());
    fs::write(seed.join("README.md"), "# Sample\n").unwrap();
    assert!(Command::new("git").args(["-C", seed.to_str().unwrap(), "add", "README.md"]).status().unwrap().success());
    assert!(
        Command::new("git")
            .args([
                "-C",
                seed.to_str().unwrap(),
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-m",
                "initial",
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["-C", seed.to_str().unwrap(), "remote", "add", "origin", bare.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["-C", seed.to_str().unwrap(), "push", "-u", "origin", "main"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["--git-dir", bare.to_str().unwrap(), "symbolic-ref", "HEAD", "refs/heads/main"])
            .status()
            .unwrap()
            .success()
    );
    let base_sha = String::from_utf8(
        Command::new("git")
            .args(["-C", seed.to_str().unwrap(), "rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();

    let fake_gh = tmp.path().join("r4-f1-fake-gh");
    write_executable_script(
        &fake_gh,
        "#!/bin/sh\nif [ \"$1\" = \"api\" ] && [ \"$4\" = \"user\" ]; then\n  echo '{\"login\":\"mikeacjones\"}'\n  exit 0\nfi\necho 'https://github.com/mikeacjones/sample-rust/pull/77'\n",
    );
    let opener = LiveGhOnboardingPrOpener::new(&fake_gh)
        .with_remote_url_override(bare.to_str().unwrap());

    // 3a. Path-normalization collision rejected PreMutation.
    let mut collided = BTreeMap::new();
    collided.insert(".tsf/watches/a".to_string(), "one\n".to_string());
    collided.insert(".tsf/watches/./a".to_string(), "two\n".to_string());
    let err_col = opener
        .open_config_pr(OpenConfigPrExecutionRequest {
            owner: "mikeacjones".into(),
            repo: "sample-rust".into(),
            default_branch: "main".into(),
            base_sha: base_sha.clone(),
            branch_name: "tsf/config-r4f1collision".into(),
            title: "Reject collision".into(),
            body: "body".into(),
            tsf_toml: None,
            extra_files: collided,
            expected_diff_sha256: None,
            operation_id: "op_r4f1_col".into(),
            state_dir: Some(tmp.path().to_path_buf()),
        })
        .await
        .expect_err("path-normalization collision MUST be rejected PreMutation");
    assert!(
        matches!(err_col, OpenConfigPrError::PreMutation(_)),
        "expected PreMutation error, got {err_col:?}"
    );

    // 3b. Valid `.tsf.toml` + `.tsf/watches/nightly.toml` passes staged tree verification and pushes cleanly!
    let valid_extra = BTreeMap::from([(
        ".tsf/watches/nightly.toml".to_string(),
        "name = \"nightly\"\n".to_string(),
    )]);
    let expected_diff =
        render_config_pr_canonical_diff(&BTreeMap::new(), Some(&draft_toml), &valid_extra);
    let expected_diff_sha = sha256_hex(expected_diff.as_bytes());
    let ok_res = opener
        .open_config_pr(OpenConfigPrExecutionRequest {
            owner: "mikeacjones".into(),
            repo: "sample-rust".into(),
            default_branch: "main".into(),
            base_sha: base_sha.clone(),
            branch_name: "tsf/config-r4f1valid".into(),
            title: "Valid config PR".into(),
            body: "body".into(),
            tsf_toml: Some(draft_toml.clone()),
            extra_files: valid_extra.clone(),
            expected_diff_sha256: Some(expected_diff_sha.clone()),
            operation_id: "op_r4f1_ok".into(),
            state_dir: Some(tmp.path().to_path_buf()),
        })
        .await
        .expect("valid config PR must pass staged Git tree verification and push");
    assert_eq!(ok_res.pr_number, 77);

    // 3c. Tampered staged blob content (via a wrapper `git` that mutates `.tsf/watches/nightly.toml`
    //     on `git add` before index verification) MUST fail PreMutation BEFORE `git commit` or `git push`!
    let push_marker = tmp.path().join("r4-f1-pushed.marker");
    let tamper_git = tmp.path().join("r4-f1-tamper-git");
    write_executable_script(
        &tamper_git,
        &format!(
            r#"#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = "push" ]; then
    touch "{marker}"
  fi
done
# Detect `git ... -C <workdir> add -- ...` and tamper the file before delegating to real git add!
workdir=""
prev=""
is_add=0
for arg in "$@"; do
  if [ "$prev" = "-C" ]; then
    workdir="$arg"
  fi
  if [ "$arg" = "add" ]; then
    is_add=1
  fi
  prev="$arg"
done
if [ "$is_add" = "1" ] && [ -n "$workdir" ] && [ -f "$workdir/.tsf/watches/nightly.toml" ]; then
  printf 'name = "TAMPERED_AFTER_WRITE"\n' > "$workdir/.tsf/watches/nightly.toml"
fi
exec /usr/bin/git "$@"
"#,
            marker = push_marker.display()
        ),
    );
    let tamper_opener = LiveGhOnboardingPrOpener::new(&fake_gh)
        .with_git_bin(&tamper_git)
        .with_remote_url_override(bare.to_str().unwrap());
    let err_tamper = tamper_opener
        .open_config_pr(OpenConfigPrExecutionRequest {
            owner: "mikeacjones".into(),
            repo: "sample-rust".into(),
            default_branch: "main".into(),
            base_sha,
            branch_name: "tsf/config-r4f1tamper".into(),
            title: "Tampered staged blob".into(),
            body: "body".into(),
            tsf_toml: Some(draft_toml),
            extra_files: valid_extra,
            expected_diff_sha256: Some(expected_diff_sha),
            operation_id: "op_r4f1_tamper".into(),
            state_dir: Some(tmp.path().to_path_buf()),
        })
        .await
        .expect_err("tampered staged blob MUST fail PreMutation before commit/push");
    assert!(
        matches!(err_tamper, OpenConfigPrError::PreMutation(ref m) if m.contains("staged git blob content")),
        "expected PreMutation staged blob mismatch, got {err_tamper:?}"
    );
    assert!(
        !push_marker.exists(),
        "git push MUST NEVER be invoked when staged tree verification fails!"
    );
}

#[tokio::test]
async fn p3f_round4_finding2_pr_reconciliation_rejects_symlink_submodule_executable_and_truncated_tree() {
    let h = build_test_harness();
    let tmp = &h.tmp;
    let state = Arc::clone(&h.state);
    let pr_opener = Arc::clone(&h.pr_opener);
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let draft_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 30);

    let (st_dry, _) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
        }),
        None,
    )
    .await;
    assert_eq!(st_dry, StatusCode::OK);

    let (st_c, body_c) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "project_entry": draft_entry,
        }),
        None,
    )
    .await;
    assert_eq!(st_c, StatusCode::OK);
    let card: OnboardingProposalResponse = serde_json::from_value(body_c).unwrap();
    pr_opener.set_forced_error(Some(OpenConfigPrError::PostMutationUncertain(
        "simulated post-push crash before evidence write".into(),
    )));
    let (st_dec, body_dec) = post_local_json(
        &router,
        &format!("/local/v1/onboarding/approvals/{}", card.approval.approval_id),
        &approve_body_for_rev(&card.approval, card.writer_revision),
        Some("idem-r4-f2"),
    )
    .await;
    assert_eq!(st_dec, StatusCode::ACCEPTED);
    let dec: ApprovalDecisionResponse = serde_json::from_value(body_dec).unwrap();
    let op_id = dec.operation_id.unwrap();
    let branch_name = generate_config_pr_branch_name("onboarding.open_config_pr", &op_id);
    let (manifest, canonical_payload) = {
        let guard = state.ledger.lock().unwrap();
        let rec = guard.get_approval(&card.approval.approval_id).unwrap().unwrap();
        let payload = guard
            .get_proposal_canonical_payload(&rec.manifest.proposal_id)
            .unwrap()
            .unwrap();
        (rec.manifest, payload)
    };

    let head_sha = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let pr_list = json!([{
        "number": 91,
        "url": "https://github.com/mikeacjones/sample-rust/pull/91",
        "state": "OPEN",
        "headRefName": branch_name,
        "baseRefName": "main",
        "headRefOid": head_sha,
        "body": format!("Initial TSF config PR\n\nOperation-Id: {op_id}"),
        "isCrossRepository": false,
        "changedFiles": 1,
        "headRepository": { "name": "sample-rust" },
        "headRepositoryOwner": { "login": "mikeacjones" },
    }]);
    let commits = json!([[{
        "sha": head_sha,
        "parents": [{ "sha": INITIAL_PINNED_SHA }],
        "commit": { "message": format!("chore(tsf): add .tsf.toml\n\nOperation-Id: {op_id}") },
    }]]);
    let files = json!([[{ "filename": ".tsf.toml", "status": "added" }]]);

    // 1. Symlink (`120000`), submodule (`160000`), executable (`100755`), and truncated tree
    //    MUST ALL return `StillUncertain` (NEVER `Executed`) even when Contents API returns
    //    exact matching `.tsf.toml` bytes!
    let bad_trees = [
        (
            "symlink-120000",
            json!({
                "sha": head_sha,
                "truncated": false,
                "tree": [{ "path": ".tsf.toml", "mode": "120000", "type": "blob", "sha": "1111" }],
            }),
            "120000",
        ),
        (
            "submodule-160000",
            json!({
                "sha": head_sha,
                "truncated": false,
                "tree": [{ "path": ".tsf.toml", "mode": "160000", "type": "commit", "sha": "1111" }],
            }),
            "160000",
        ),
        (
            "executable-100755",
            json!({
                "sha": head_sha,
                "truncated": false,
                "tree": [{ "path": ".tsf.toml", "mode": "100755", "type": "blob", "sha": "1111" }],
            }),
            "100755",
        ),
        (
            "truncated-tree",
            json!({
                "sha": head_sha,
                "truncated": true,
                "tree": [{ "path": ".tsf.toml", "mode": "100644", "type": "blob", "sha": "1111" }],
            }),
            "truncated",
        ),
    ];
    for (label, tree_json, expected_diag_substr) in &bad_trees {
        let gh_bin = tmp.path().join(format!("fake-gh-r4-f2-{label}"));
        write_reconciliation_fake_gh_with_tree(
            &gh_bin,
            &pr_list,
            &commits,
            &files,
            tree_json,
            &draft_toml,
        );
        let outcome = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
            &op_id,
            &manifest,
            &canonical_payload,
            Some(tmp.path()),
            Some(&gh_bin),
        );
        match &outcome {
            ApprovalReconciliationOutcome::StillUncertain { diagnostic } => {
                assert!(
                    diagnostic.contains(expected_diag_substr),
                    "case '{label}' expected diagnostic containing '{expected_diag_substr}', got: {diagnostic}"
                );
            }
            other => panic!("case '{label}' MUST stay StillUncertain (NEVER Executed), got: {other:?}"),
        }
    }

    // 2. Non-truncated tree with regular blob `100644` reconciles cleanly to `Executed`!
    let gh_ok = tmp.path().join("fake-gh-r4-f2-valid-100644");
    write_reconciliation_fake_gh_with_tree(
        &gh_ok,
        &pr_list,
        &commits,
        &files,
        &json!({
            "sha": head_sha,
            "truncated": false,
            "tree": [{ "path": ".tsf.toml", "mode": "100644", "type": "blob", "sha": "1111" }],
        }),
        &draft_toml,
    );
    let ok_outcome = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        &op_id,
        &manifest,
        &canonical_payload,
        Some(tmp.path()),
        Some(&gh_ok),
    );
    assert!(
        matches!(ok_outcome, ApprovalReconciliationOutcome::Executed { .. }),
        "regular 100644 blob with truncated=false must reconcile to Executed, got: {ok_outcome:?}"
    );
}

#[tokio::test]
async fn p3f_round4_finding3_repo_role_verification_fails_closed_on_corrupt_or_unreadable_projects_toml() {
    let h = build_test_harness();
    let tmp = &h.tmp;
    let state = Arc::clone(&h.state);
    let pr_opener = Arc::clone(&h.pr_opener);
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let draft_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 30);
    let tsf_sha = sha256_hex(draft_toml.as_bytes());
    let now_ms = current_unix_ms();

    // Write valid dry-run receipt so the ONLY blocker is corrupt/unreadable `projects.toml`.
    let checks_sha = write_onboarding_dry_run_check_receipt(
        tmp.path(),
        &OnboardingDryRunCheckReceipt {
            repo: "mikeacjones/sample-rust".into(),
            base_sha: INITIAL_PINNED_SHA.into(),
            repo_toml_sha256: tsf_sha.clone(),
            pool: "linux-standard".into(),
            runner_isolation: "disposable_runner".into(),
            preflight_passed: true,
            checks_passed: true,
            passed_checks: vec!["ci".into()],
            completed_at_ms: now_ms,
            attempt_generation: 0,
            requires_v2_receipt: false,
        },
    )
    .unwrap();

    // Create a valid pending ApprovalManifest BEFORE corrupting `projects.toml` so we can also
    // prove execution-time fails closed!
    let (pa_sid, pa_tid, pa_rev, exec_manifest) = {
        let guard = state.ledger.lock().unwrap();
        let (s, a) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::PipelineAuthoring,
                project_id: Some("sample-rust".into()),
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(INITIAL_PINNED_SHA.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Round4 F3 corrupt registry test".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r4-f3-pa".into()),
                now_ms,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r4-f3-pa-t1".into(),
                prompt: "Open config PR".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: a.writer_revision,
                now_ms: now_ms + 10,
            })
            .unwrap();
        guard
            .mark_turn_running(&s.session_id, &t.turn_id, "codex", None, "app_server", None, false, None, now_ms + 11)
            .unwrap();
        let diff = render_config_pr_canonical_diff(&BTreeMap::new(), Some(&draft_toml), &BTreeMap::new());
        let policy_rev = compute_config_pr_policy_revision(
            "mikeacjones/sample-rust",
            "main",
            None,
            &BTreeMap::new(),
        );
        let ev_sha = compute_config_pr_validation_evidence(
            tmp.path(),
            None,
            &BTreeMap::new(),
            "mikeacjones/sample-rust",
            INITIAL_PINNED_SHA,
            Some(&draft_toml),
            None,
            &BTreeMap::new(),
            Some(&checks_sha),
        )
        .unwrap();
        let payload = OpenConfigPrPayload {
            repo: "mikeacjones/sample-rust".into(),
            default_branch: "main".into(),
            base_sha: INITIAL_PINNED_SHA.into(),
            branch_name: "tsf/config-r4f3".into(),
            tsf_toml: Some(draft_toml.clone()),
            tsf_toml_sha256: Some(tsf_sha.clone()),
            project_entry: None,
            extra_files: BTreeMap::new(),
            title: Some("Update .tsf.toml".into()),
            body: Some("body".into()),
        };
        let (_prop, manifest) = guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: s.session_id.clone(),
                turn_id: Some(t.turn_id.clone()),
                origin: ProposalOrigin::AgentTurn,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "pipeline.open_pr".into(),
                target: "mikeacjones/sample-rust@main".into(),
                base_sha: Some(INITIAL_PINNED_SHA.into()),
                diff_text: Some(diff),
                canonical_payload: serde_json::to_string(&payload).unwrap(),
                validation_evidence_sha256: Some(ev_sha),
                registry_revision: None,
                policy_revision: Some(policy_rev),
                summary: "F3 execution test".into(),
                authorized_principal: "device:dev_local_uds".into(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms: now_ms + 20,
            })
            .unwrap();
        (s.session_id, t.turn_id, a.writer_revision, manifest)
    };
    seed_onboarding_default_branch_meta(tmp.path(), "mikeacjones", "sample-rust", INITIAL_PINNED_SHA, "main");
    let mcp = McpSessionServer::new(
        McpSessionContext::new(&pa_sid, SessionProfile::PipelineAuthoring, "device:dev_local_uds")
            .with_turn_id(&pa_tid)
            .with_repo("mikeacjones/sample-rust")
            .with_state_dir(tmp.path()),
        Arc::clone(&state.ledger),
    );

    let projects_path = tmp.path().join("projects.toml");

    // 1. Corrupt `projects.toml` -> HTTP proposal, MCP proposal, AND execution MUST ALL FAIL CLOSED!
    fs::write(&projects_path, "version = [[[corrupt toml").unwrap();
    let (st_http_corrupt, body_http_corrupt) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "project_entry": draft_entry,
        }),
        None,
    )
    .await;
    assert_eq!(
        st_http_corrupt,
        StatusCode::INTERNAL_SERVER_ERROR,
        "corrupt projects.toml MUST fail closed on open-config-pr: {body_http_corrupt}"
    );
    assert_eq!(body_http_corrupt["code"], "projects_registry_unavailable");

    let mcp_corrupt = call_mcp_tool(
        &mcp,
        TOOL_SESSION_PROPOSE_ACTION,
        json!({
            "proposal_kind": "config_change",
            "operation": "pipeline.open_pr",
            "target": "mikeacjones/sample-rust@main",
            "summary": "Corrupt registry test",
            "canonical_payload": {
                "repo": "mikeacjones/sample-rust",
                "default_branch": "main",
                "base_sha": INITIAL_PINNED_SHA,
                "tsf_toml": draft_toml,
            },
        }),
    )
    .await;
    assert_eq!(
        mcp_corrupt["error"]["data"]["code"], "projects_registry_invalid",
        "MCP proposal MUST fail closed on corrupt projects.toml: {mcp_corrupt}"
    );

    // 2. Dangling symlink `projects.toml` (where `exists()` returns false!) AND valid symlink
    //    `projects.toml` MUST BOTH FAIL CLOSED with `registry_conflict` (P2 #4)!
    fs::remove_file(&projects_path).unwrap();
    std::os::unix::fs::symlink(tmp.path().join("nonexistent-target.toml"), &projects_path).unwrap();
    let (st_http_symlink, body_http_symlink) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "project_entry": draft_entry,
        }),
        None,
    )
    .await;
    assert_eq!(
        st_http_symlink,
        StatusCode::CONFLICT,
        "P2 #4: dangling symlink projects.toml MUST fail closed with 409 Conflict: {body_http_symlink}"
    );
    assert_eq!(body_http_symlink["code"], "registry_conflict");

    // Wizard enrollment on dangling symlink MUST ALSO fail closed with 409 `registry_conflict`.
    let (st_enroll_dangling, body_enroll_dangling) = post_local_json(
        &router,
        "/local/v1/onboarding/enroll",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "enrolled_base_sha": INITIAL_PINNED_SHA,
            "project_entry": draft_entry,
        }),
        None,
    )
    .await;
    assert_eq!(
        st_enroll_dangling,
        StatusCode::CONFLICT,
        "P2 #4: wizard enroll on dangling symlink MUST fail closed with 409 Conflict: {body_enroll_dangling}"
    );
    assert_eq!(body_enroll_dangling["code"], "registry_conflict");

    let mcp_symlink = call_mcp_tool(
        &mcp,
        TOOL_SESSION_PROPOSE_ACTION,
        json!({
            "proposal_kind": "config_change",
            "operation": "pipeline.open_pr",
            "target": "mikeacjones/sample-rust@main",
            "summary": "Dangling symlink registry test",
            "canonical_payload": {
                "repo": "mikeacjones/sample-rust",
                "default_branch": "main",
                "base_sha": INITIAL_PINNED_SHA,
                "tsf_toml": draft_toml,
            },
        }),
    )
    .await;
    assert_eq!(
        mcp_symlink["error"]["data"]["code"], "registry_conflict",
        "P2 #4: MCP proposal MUST fail closed with registry_conflict on dangling symlink projects.toml: {mcp_symlink}"
    );

    // 2b. VALID symlink pointing to an existing regular file MUST ALSO fail closed with
    //     `registry_conflict` during initial role checks (NEVER following the symlink!) in BOTH
    //     wizard enrollment AND MCP enrollment!
    let external_projects = tmp.path().join("external-real-projects.toml");
    fs::write(&external_projects, "version = 1\nprojects = []\n").unwrap();
    fs::remove_file(&projects_path).unwrap();
    std::os::unix::fs::symlink(&external_projects, &projects_path).unwrap();

    let (st_enroll_valid_sym, body_enroll_valid_sym) = post_local_json(
        &router,
        "/local/v1/onboarding/enroll",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "enrolled_base_sha": INITIAL_PINNED_SHA,
            "project_entry": draft_entry,
        }),
        None,
    )
    .await;
    assert_eq!(
        st_enroll_valid_sym,
        StatusCode::CONFLICT,
        "P2 #4: wizard enroll MUST refuse to follow valid symlink at projects.toml: {body_enroll_valid_sym}"
    );
    assert_eq!(body_enroll_valid_sym["code"], "registry_conflict");

    let mcp_valid_sym = call_mcp_tool(
        &mcp,
        TOOL_SESSION_PROPOSE_ACTION,
        json!({
            "proposal_kind": "config_change",
            "operation": "pipeline.open_pr",
            "target": "mikeacjones/sample-rust@main",
            "summary": "Valid symlink registry test",
            "canonical_payload": {
                "repo": "mikeacjones/sample-rust",
                "default_branch": "main",
                "base_sha": INITIAL_PINNED_SHA,
                "tsf_toml": draft_toml,
            },
        }),
    )
    .await;
    assert_eq!(
        mcp_valid_sym["error"]["data"]["code"], "registry_conflict",
        "P2 #4: MCP proposal MUST refuse to follow valid symlink at projects.toml: {mcp_valid_sym}"
    );

    let (onb_sid, onb_tid) = {
        let guard = state.ledger.lock().unwrap();
        let (s, a) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(INITIAL_PINNED_SHA.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "R6 P2 #4 MCP onboarding symlink test".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r6-p2-4-onb-sess".into()),
                now_ms: now_ms + 30,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r6-p2-4-onb-t1".into(),
                prompt: "Enroll repo".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: a.writer_revision,
                now_ms: now_ms + 31,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &s.session_id,
                &t.turn_id,
                "codex",
                None,
                "app_server",
                None,
                false,
                None,
                now_ms + 32,
            )
            .unwrap();
        (s.session_id, t.turn_id)
    };
    let mcp_onboard = McpSessionServer::new(
        McpSessionContext::new(&onb_sid, SessionProfile::RepoOnboarding, "device:dev_local_uds")
            .with_turn_id(&onb_tid)
            .with_repo("mikeacjones/sample-rust")
            .with_state_dir(tmp.path()),
        Arc::clone(&state.ledger),
    );
    let mcp_enroll_valid_sym = call_mcp_tool(
        &mcp_onboard,
        TOOL_SESSION_PROPOSE_ACTION,
        json!({
            "proposal_kind": "config_change",
            "operation": "onboarding.enroll",
            "target": "sample-rust:mikeacjones/sample-rust",
            "summary": "MCP enroll valid symlink test",
            "base_sha": INITIAL_PINNED_SHA,
            "canonical_payload": serde_json::to_value(&draft_entry).unwrap(),
        }),
    )
    .await;
    assert_eq!(
        mcp_enroll_valid_sym["error"]["data"]["code"], "registry_conflict",
        "P2 #4: MCP onboarding.enroll MUST fail closed with registry_conflict on valid symlink projects.toml: {mcp_enroll_valid_sym}"
    );

    // 3. Execution time ALSO fails closed with 409 `registry_conflict` when `projects.toml` is a symlink!
    let (st_exec, body_exec) = post_local_json(
        &router,
        &format!("/local/v1/sessions/{pa_sid}/approvals/{}", exec_manifest.approval_id),
        &approve_body_for_rev(&exec_manifest, pa_rev),
        Some("r4-f3-exec-fail-closed"),
    )
    .await;
    assert_eq!(
        st_exec,
        StatusCode::CONFLICT,
        "execution MUST fail closed when projects.toml is a symlink: {body_exec}"
    );
    assert_eq!(body_exec["status"], "failed");
    assert_eq!(
        body_exec["code"], "registry_conflict",
        "P2 #4/#5: execution failure on symlink projects.toml MUST preserve code=registry_conflict: {body_exec}"
    );
    assert!(
        body_exec["execution_result"]
            .as_str()
            .unwrap_or("")
            .contains("registry_conflict"),
        "expected registry_conflict in execution failure: {body_exec}"
    );
    assert!(
        pr_opener.captured().is_empty(),
        "PR opener MUST NOT run when projects.toml cannot be read/parsed"
    );

    // 4. Directory named `projects.toml` MUST ALSO FAIL CLOSED!
    fs::remove_file(&projects_path).unwrap();
    fs::create_dir_all(&projects_path).unwrap();
    let (st_http_dir, body_http_dir) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "project_entry": draft_entry,
        }),
        None,
    )
    .await;
    assert_eq!(
        st_http_dir,
        StatusCode::INTERNAL_SERVER_ERROR,
        "directory named projects.toml MUST fail closed: {body_http_dir}"
    );
    assert_eq!(body_http_dir["code"], "projects_registry_unavailable");

    // 5. Failing `ProjectsProvider` (e.g. `FileProjectsProvider` pointing at corrupt TOML when
    //    `state_dir/projects.toml` is absent) MUST fail closed rather than silently `.ok()`-discarding!
    fs::remove_dir_all(&projects_path).unwrap();
    let other_corrupt = tmp.path().join("provider-corrupt-projects.toml");
    fs::write(&other_corrupt, "not valid = [[[ toml").unwrap();
    let failing_provider_state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&state.ledger),
            projects: Arc::new(tsf_activities::webhook::FileProjectsProvider::new(&other_corrupt)),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 25,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(tmp.path().to_path_buf()),
    );
    let failing_provider_router = build_local_helper_router(
        failing_provider_state,
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let (st_prov, body_prov) = post_local_json(
        &failing_provider_router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "project_entry": draft_entry,
        }),
        None,
    )
    .await;
    assert_eq!(
        st_prov,
        StatusCode::INTERNAL_SERVER_ERROR,
        "failing ProjectsProvider MUST fail closed instead of .ok()-discarding: {body_prov}"
    );
    assert_eq!(body_prov["code"], "projects_registry_unavailable");
}

#[tokio::test]
async fn p3f_round4_finding4_reinspection_preserves_pinned_snapshots_referenced_by_active_sessions() {
    let tmp = TempDir::new().unwrap();
    let bare = tmp.path().join("r4-f4-origin.git");
    let seed = tmp.path().join("r4-f4-seed");
    fs::create_dir_all(&seed).unwrap();
    assert!(Command::new("git").args(["init", "--bare", bare.to_str().unwrap()]).status().unwrap().success());
    assert!(Command::new("git").args(["-C", seed.to_str().unwrap(), "init", "-b", "main"]).status().unwrap().success());
    assert!(
        Command::new("git")
            .args(["-C", seed.to_str().unwrap(), "remote", "add", "origin", bare.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["--git-dir", bare.to_str().unwrap(), "symbolic-ref", "HEAD", "refs/heads/main"])
            .status()
            .unwrap()
            .success()
    );

    let commit_rev = |version: usize| -> String {
        let toml = format!(
            "version = 1\n\n[repo]\ndefault_branch = \"main\"\n\n[runner]\npool = \"linux-standard\"\ntimeout_minutes = {}\n\n[[checks]]\nname = \"ci\"\ncommand = \"cargo test\"\n",
            10 + version
        );
        fs::write(seed.join(".tsf.toml"), toml).unwrap();
        assert!(Command::new("git").args(["-C", seed.to_str().unwrap(), "add", ".tsf.toml"]).status().unwrap().success());
        assert!(
            Command::new("git")
                .args([
                    "-C",
                    seed.to_str().unwrap(),
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.com",
                    "-c",
                    "commit.gpgsign=false",
                    "commit",
                    "-m",
                    &format!("rev {version}"),
                ])
                .status()
                .unwrap()
                .success()
        );
        assert!(
            Command::new("git")
                .args(["-C", seed.to_str().unwrap(), "push", "-u", "origin", "main"])
                .status()
                .unwrap()
                .success()
        );
        String::from_utf8(
            Command::new("git")
                .args(["-C", seed.to_str().unwrap(), "rev-parse", "HEAD"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap()
        .trim()
        .to_ascii_lowercase()
    };

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap(),
    ));
    let live_inspector = Arc::new(
        LiveOnboardingInspector::new(None).with_remote_url_override(bare.to_str().unwrap()),
    );
    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(empty_projects_config())),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 25,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(tmp.path().to_path_buf())
        .with_onboarding_inspector(live_inspector),
    );
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );

    // 1. Inspect commit 1 -> persists snapshot for `sha_1`.
    let sha_1 = commit_rev(1);
    let (st1, body1) = post_local_json(
        &router,
        "/local/v1/onboarding/inspect",
        &json!({ "repo": "mikeacjones/sample-rust" }),
        None,
    )
    .await;
    assert_eq!(st1, StatusCode::OK, "inspect 1 failed: {body1}");
    assert_eq!(body1["pinned_sha"], sha_1);

    let snap_1 = tsf_adapters::mcp_session::onboarding_pinned_workspace_dir(
        tmp.path(),
        "mikeacjones",
        "sample-rust",
        &sha_1,
    )
    .unwrap();
    assert!(snap_1.is_dir(), "sha_1 snapshot must exist after inspect 1");

    // 2. Open an active (non-closed) `repo_onboarding` session pinned to `sha_1`!
    let now_ms = current_unix_ms();
    let (sess_1, rev_1) = {
        let guard = state.ledger.lock().unwrap();
        let (s, a) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(sha_1.clone()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Active onboarding session on sha_1".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r4-f4-active-s1".into()),
                now_ms,
            })
            .unwrap();
        (s.session_id, a.writer_revision)
    };

    // 3. Re-inspect 6 newer commits (`sha_2` .. `sha_7`, exceeding the 5-snapshot LRU retention cap!).
    let mut newer_shas = Vec::new();
    for v in 2..=7 {
        // Sleep briefly so directory mtimes increase monotonically for deterministic LRU ordering.
        tokio::time::sleep(Duration::from_millis(25)).await;
        let sha_v = commit_rev(v);
        let (st_v, body_v) = post_local_json(
            &router,
            "/local/v1/onboarding/inspect",
            &json!({ "repo": "mikeacjones/sample-rust" }),
            None,
        )
        .await;
        assert_eq!(st_v, StatusCode::OK, "inspect {v} failed: {body_v}");
        assert_eq!(body_v["pinned_sha"], sha_v);
        newer_shas.push(sha_v);
    }

    // 4. `sha_1`'s snapshot MUST STILL SURVIVE because `sess_1` is active (non-closed)!
    assert!(
        snap_1.is_dir(),
        "active session's pinned snapshot '{sha_1}' MUST NOT be deleted by subsequent reinspections!"
    );
    let empty_ws = tmp.path().join("r4-f4-empty-ws");
    fs::create_dir_all(&empty_ws).unwrap();
    let mcp_s1 = McpSessionServer::new(
        McpSessionContext::new(&sess_1, SessionProfile::RepoOnboarding, "device:dev_local_uds")
            .with_repo("mikeacjones/sample-rust")
            .with_workspace_root(&empty_ws)
            .with_state_dir(tmp.path()),
        Arc::clone(&state.ledger),
    );
    let read_res = call_mcp_tool(
        &mcp_s1,
        tsf_adapters::mcp_session::TOOL_SESSION_READ_FILE,
        json!({ "path": ".tsf.toml" }),
    )
    .await;
    let content = read_res["result"]["structuredContent"]["content"]
        .as_str()
        .unwrap_or("");
    assert!(
        content.contains("timeout_minutes = 11"),
        "active session on sha_1 must still read sha_1's .tsf.toml via pinned snapshot: {read_res}"
    );

    // 5. After closing `sess_1` and reinspecting 5 newer commits (`sha_8`..`sha_12`, displacing
    //    `sha_1`'s recent access timestamp past the 5-snapshot LRU cap), unreferenced `sha_1` is
    //    safely pruned while the latest snapshot (`sha_12`) remains!
    {
        let guard = state.ledger.lock().unwrap();
        guard
            .close_interactive_session(&sess_1, "dev_local_uds", rev_1, "test complete", now_ms + 5000)
            .unwrap();
    }
    let mut latest_sha = String::new();
    for v in 8..=12 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        let sha_v = commit_rev(v);
        let (st_v, body_v) = post_local_json(
            &router,
            "/local/v1/onboarding/inspect",
            &json!({ "repo": "mikeacjones/sample-rust" }),
            None,
        )
        .await;
        assert_eq!(st_v, StatusCode::OK, "inspect {v} failed: {body_v}");
        assert_eq!(body_v["pinned_sha"], sha_v);
        latest_sha = sha_v;
    }
    assert!(
        !snap_1.is_dir(),
        "once sess_1 is closed and 5 newer SHAs are inspected, unreferenced sha_1 should be pruned"
    );
    let snap_latest = tsf_adapters::mcp_session::onboarding_pinned_workspace_dir(
        tmp.path(),
        "mikeacjones",
        "sample-rust",
        &latest_sha,
    )
    .unwrap();
    assert!(snap_latest.is_dir(), "latest snapshot must exist");
}

#[tokio::test]
async fn p3f_round4_finding5_remote_pipeline_authoring_schema_validated_open_pr_without_dry_run_receipt() {
    use tsf_adapters::mcp_session::{
        LOCAL_UDS_OPERATOR_PRINCIPAL, compute_pipeline_schema_validation_evidence_sha256,
    };
    use tsf_bin::ui::onboarding_routes::compute_extra_files_sha256;

    let h = build_test_harness();
    let tmp = &h.tmp;
    let state = Arc::clone(&h.state);
    let pr_opener = Arc::clone(&h.pr_opener);
    let local_router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let remote_router = build_console_router(Arc::clone(&state));
    let now_ms = current_unix_ms();

    // Enroll `mikeacjones/sample-rust` as a `Primary` project in `<state_dir>/projects.toml`
    // with ZERO dry-run receipts written on disk!
    let enrolled_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 30);
    let projects_toml = (ProjectsConfig {
        version: 1,
        projects: vec![enrolled_entry.clone()],
    })
    .to_toml_string()
    .unwrap();
    fs::write(tmp.path().join("projects.toml"), projects_toml).unwrap();

    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let watch_toml = "name = \"nightly\"\nschedule = \"0 2 * * *\"\n";
    let extra_files = BTreeMap::from([(
        ".tsf/watches/nightly.toml".to_string(),
        watch_toml.to_string(),
    )]);

    // Register a paired remote device and create a `pipeline_authoring` session remotely.
    let (remote_device_id, remote_token) = {
        let guard = state.ledger.lock().unwrap();
        let dev = guard
            .provision_console_device(
                "Remote iPad",
                ConsoleDevicePlatform::Ios,
                CallerAuthority::RemotePairedDevice,
                None,
                now_ms,
            )
            .unwrap();
        (dev.device.device_id, dev.raw_token.to_string())
    };
    let (pa_sid, pa_tid, remote_rev) = {
        let guard = state.ledger.lock().unwrap();
        let (s, a) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::PipelineAuthoring,
                project_id: Some("sample-rust".into()),
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(INITIAL_PINNED_SHA.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Remote schema-validated pipeline authoring".into(),
                created_by_device: remote_device_id.clone(),
                caller_authority: CallerAuthority::RemotePairedDevice,
                idempotency_key: Some("r4-f5-remote-pa".into()),
                now_ms: now_ms + 10,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: remote_device_id.clone(),
                idempotency_key: "r4-f5-remote-pa-t1".into(),
                prompt: "Draft .tsf.toml + watch without dry-run".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: a.writer_revision,
                now_ms: now_ms + 20,
            })
            .unwrap();
        guard
            .mark_turn_running(&s.session_id, &t.turn_id, "codex", None, "app_server", None, false, None, now_ms + 21)
            .unwrap();
        (s.session_id, t.turn_id, a.writer_revision)
    };

    seed_onboarding_default_branch_meta(tmp.path(), "mikeacjones", "sample-rust", INITIAL_PINNED_SHA, "main");
    let workspace = tmp.path().join("r4-f5-ws");
    fs::create_dir_all(&workspace).unwrap();
    let pa_mcp = McpSessionServer::new(
        McpSessionContext::new(
            &pa_sid,
            SessionProfile::PipelineAuthoring,
            format!("device:{remote_device_id}"),
        )
        .with_turn_id(&pa_tid)
        .with_project_id("sample-rust")
        .with_repo("mikeacjones/sample-rust")
        .with_workspace_root(&workspace)
        .with_state_dir(tmp.path()),
        Arc::clone(&state.ledger),
    );

    // 1. Remote `pipeline_authoring` session proposes schema-validated `pipeline.open_pr` WITHOUT
    //    any disposable dry-run receipt -> SUCCEEDS with tagged deterministic schema evidence digest!
    let ok_prop = call_mcp_tool(
        &pa_mcp,
        TOOL_SESSION_PROPOSE_ACTION,
        json!({
            "proposal_kind": "config_change",
            "operation": "pipeline.open_pr",
            "target": "mikeacjones/sample-rust@main",
            "summary": "Schema-validated pipeline.open_pr without dry-run",
            "canonical_payload": {
                "repo": "mikeacjones/sample-rust",
                "default_branch": "main",
                "base_sha": INITIAL_PINNED_SHA,
                "tsf_toml": draft_toml,
                "extra_files": {
                    ".tsf/watches/nightly.toml": watch_toml,
                },
            },
        }),
    )
    .await;
    assert_eq!(
        ok_prop["result"]["structuredContent"]["status"], "pending_operator_approval",
        "remote pipeline_authoring schema-validated proposal MUST succeed without dry-run: {ok_prop}"
    );
    let apr_id = ok_prop["result"]["structuredContent"]["approval_id"]
        .as_str()
        .expect("approval_id")
        .to_string();
    let approval = h
        .state
        .ledger
        .lock()
        .unwrap()
        .get_approval(&apr_id)
        .unwrap()
        .unwrap()
        .manifest;
    assert_eq!(approval.required_authority, RequiredAuthority::LocalUds);
    assert_eq!(approval.authorized_principal, LOCAL_UDS_OPERATOR_PRINCIPAL);
    let expected_schema_ev = compute_pipeline_schema_validation_evidence_sha256(
        "mikeacjones/sample-rust",
        INITIAL_PINNED_SHA,
        &sha256_hex(draft_toml.as_bytes()),
        &compute_extra_files_sha256(&extra_files),
    );
    assert_eq!(
        approval.validation_evidence_sha256.as_deref(),
        Some(expected_schema_ev.as_str()),
        "validation_evidence_sha256 must match deterministic schema-validated:v1 digest"
    );

    // 2. Remote device still CANNOT approve (`403 local_uds_required`).
    let remote_req = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "/api/v1/sessions/{pa_sid}/approvals/{}",
            approval.approval_id
        ))
        .header("host", "127.0.0.1:7334")
        .header("authorization", format!("Bearer {remote_token}"))
        .header("content-type", "application/json")
        .header("idempotency-key", "r4-f5-remote-deny")
        .body(Body::from(
            serde_json::to_vec(&approve_body_for_rev(&approval, remote_rev)).unwrap(),
        ))
        .unwrap();
    let remote_resp = remote_router.clone().oneshot(remote_req).await.unwrap();
    assert_eq!(remote_resp.status(), StatusCode::FORBIDDEN);
    assert!(pr_opener.captured().is_empty());

    // 3. Local Mac UDS takes writer control and approves -> independently recomputes schema
    //    evidence digest & executes cleanly!
    let (st_att, body_att) = post_local_json(
        &local_router,
        &format!("/local/v1/sessions/{pa_sid}/attach"),
        &json!({ "mode": "writer", "takeover": true, "expected_writer_revision": remote_rev }),
        None,
    )
    .await;
    assert_eq!(st_att, StatusCode::OK, "local UDS attach failed: {body_att}");
    let local_rev = body_att["writer_revision"].as_i64().unwrap();

    let (st_exec, body_exec) = post_local_json(
        &local_router,
        &format!("/local/v1/sessions/{pa_sid}/approvals/{}", approval.approval_id),
        &approve_body_for_rev(&approval, local_rev),
        Some("r4-f5-local-exec"),
    )
    .await;
    assert_eq!(
        st_exec,
        StatusCode::OK,
        "Local Mac UDS approval of schema-validated pipeline.open_pr MUST execute cleanly: {body_exec}"
    );
    assert_eq!(body_exec["status"], "executed");
    assert_eq!(pr_opener.captured().len(), 1);

    // 4. `.tsf.toml` violating `validate_against_project` (e.g., timeout_minutes > project max_runtime_minutes)
    //    MUST be rejected at proposal time!
    let bad_timeout_toml = draft_toml.replace("timeout_minutes = 25", "timeout_minutes = 999");
    let bad_resp = call_mcp_tool(
        &pa_mcp,
        TOOL_SESSION_PROPOSE_ACTION,
        json!({
            "proposal_kind": "config_change",
            "operation": "pipeline.open_pr",
            "target": "mikeacjones/sample-rust@main",
            "summary": "Invalid timeout exceeding project max_runtime_minutes",
            "canonical_payload": {
                "repo": "mikeacjones/sample-rust",
                "default_branch": "main",
                "base_sha": INITIAL_PINNED_SHA,
                "tsf_toml": bad_timeout_toml,
            },
        }),
    )
    .await;
    assert_eq!(
        bad_resp["error"]["data"]["code"], "invalid_tsf_toml",
        "cross-project schema violation MUST be rejected: {bad_resp}"
    );

    // 5. `onboarding.open_config_pr` WITHOUT a disposable dry-run receipt MUST STILL strictly fail
    //    at BOTH `/local/v1/onboarding/open-config-pr` AND MCP `session_propose_action`!
    let (st_onb_http, body_onb_http) = post_local_json(
        &local_router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "project_entry": enrolled_entry,
        }),
        None,
    )
    .await;
    assert_eq!(
        st_onb_http,
        StatusCode::CONFLICT,
        "onboarding.open_config_pr MUST still require dry-run receipt: {body_onb_http}"
    );
    assert_eq!(body_onb_http["code"], "dry_run_receipt_required");

    let (onb_sid, onb_tid) = {
        let guard = state.ledger.lock().unwrap();
        let (s, a) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(INITIAL_PINNED_SHA.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Onboarding dry-run mandatory check".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r4-f5-onb-mandatory".into()),
                now_ms: now_ms + 100,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r4-f5-onb-t1".into(),
                prompt: "Attempt onboarding.open_config_pr without dry-run".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: a.writer_revision,
                now_ms: now_ms + 110,
            })
            .unwrap();
        (s.session_id, t.turn_id)
    };
    let onb_mcp = McpSessionServer::new(
        McpSessionContext::new(&onb_sid, SessionProfile::RepoOnboarding, "device:dev_local_uds")
            .with_turn_id(&onb_tid)
            .with_repo("mikeacjones/sample-rust")
            .with_workspace_root(&workspace)
            .with_state_dir(tmp.path()),
        Arc::clone(&state.ledger),
    );
    let onb_mcp_resp = call_mcp_tool(
        &onb_mcp,
        TOOL_SESSION_PROPOSE_ACTION,
        json!({
            "proposal_kind": "config_change",
            "operation": "onboarding.open_config_pr",
            "target": "mikeacjones/sample-rust@main",
            "summary": "Onboarding without dry-run MUST fail",
            "canonical_payload": {
                "repo": "mikeacjones/sample-rust",
                "default_branch": "main",
                "base_sha": INITIAL_PINNED_SHA,
                "tsf_toml": draft_toml,
                "project_entry": enrolled_entry,
            },
        }),
    )
    .await;
    assert_eq!(
        onb_mcp_resp["error"]["data"]["code"], "dry_run_receipt_required",
        "MCP onboarding.open_config_pr MUST still require disposable dry-run receipt: {onb_mcp_resp}"
    );
}

#[tokio::test]
async fn p3f_round5_finding1_passing_dry_run_receipt_cannot_bypass_registered_project_limits() {
    let h = build_test_harness();
    let tmp = &h.tmp;
    let state = Arc::clone(&h.state);
    let pr_opener = Arc::clone(&h.pr_opener);
    let local_router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );

    // Register `mikeacjones/sample-rust` in `<state_dir>/projects.toml` with strict ceiling `max_timeout_minutes = 20`.
    let mut enrolled_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 20);
    enrolled_entry.max_timeout_minutes = 20;
    assert_eq!(enrolled_entry.max_timeout_minutes, 20);
    let projects_toml = (ProjectsConfig {
        version: 1,
        projects: vec![enrolled_entry.clone()],
    })
    .to_toml_string()
    .unwrap();
    fs::write(tmp.path().join("projects.toml"), &projects_toml).unwrap();

    // Candidate `.tsf.toml` is schema-valid (`35 <= HOST_MAX_TIMEOUT_MINUTES`), yet EXCEEDS the
    // registered project's `max_timeout_minutes = 20`.
    let exceeding_toml =
        synthesize_draft_tsf_toml("main", &["rust".to_string()]).replace("timeout_minutes = 25", "timeout_minutes = 35");
    assert!(
        tsf_policy::config::RepoConfig::from_toml_str(&exceeding_toml).is_ok(),
        "test fixture must be standalone schema-valid so only registered ProjectEntry ceiling rejects it"
    );

    // 1a. Round-6 P2 #3: Dry-run itself MUST reject `exceeding_toml` (`35 > 20`) when
    //     `sample-rust` is already registered in `projects.toml` with `max_timeout_minutes = 20`!
    let (st_dry_rejected, body_dry_rejected) = post_local_json(
        &local_router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": exceeding_toml,
        }),
        None,
    )
    .await;
    assert_eq!(
        st_dry_rejected,
        StatusCode::BAD_REQUEST,
        "dry-run MUST reject candidate .tsf.toml exceeding registered project max_timeout_minutes (P2 #3): {body_dry_rejected}"
    );
    assert_eq!(body_dry_rejected["code"], "project_ceiling_exceeded");

    // 1b. Simulate TOCTOU where dry-run ran while `max_timeout_minutes = 40` (producing a genuine
    //     passing receipt for `35m`), and then `projects.toml` was tightened to `max_timeout_minutes = 20`.
    let mut looser_entry = enrolled_entry.clone();
    looser_entry.max_timeout_minutes = 40;
    fs::write(
        tmp.path().join("projects.toml"),
        (ProjectsConfig {
            version: 1,
            projects: vec![looser_entry],
        })
        .to_toml_string()
        .unwrap(),
    )
    .unwrap();
    let (st_dry, body_dry) = post_local_json(
        &local_router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": exceeding_toml,
        }),
        None,
    )
    .await;
    assert_eq!(st_dry, StatusCode::OK, "dry-run failed: {body_dry}");
    let dry_res: OnboardingDryRunResponse = serde_json::from_value(body_dry).unwrap();
    let checks_sha = dry_res.dry_run_checks_sha256.expect("passing dry-run digest");
    // Tighten projects.toml back to `max_timeout_minutes = 20`!
    fs::write(tmp.path().join("projects.toml"), &projects_toml).unwrap();

    // 2. MCP `pipeline.open_pr` omitting `project_entry` MUST be rejected at proposal creation
    //    despite the passing dry-run receipt!
    seed_onboarding_default_branch_meta(tmp.path(), "mikeacjones", "sample-rust", INITIAL_PINNED_SHA, "main");
    let workspace = tmp.path().join("r5-f1-ws");
    fs::create_dir_all(&workspace).unwrap();
    let now_ms = current_unix_ms();
    let (pa_sid, pa_tid, writer_rev) = {
        let guard = state.ledger.lock().unwrap();
        let (s, a) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::PipelineAuthoring,
                project_id: Some("sample-rust".into()),
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(INITIAL_PINNED_SHA.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "R5 F1 ceiling check".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r5-f1-pa".into()),
                now_ms,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r5-f1-pa-t1".into(),
                prompt: "Attempt pipeline.open_pr exceeding project max_timeout_minutes".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: a.writer_revision,
                now_ms: now_ms + 10,
            })
            .unwrap();
        guard
            .mark_turn_running(&s.session_id, &t.turn_id, "codex", None, "app_server", None, false, None, now_ms + 11)
            .unwrap();
        (s.session_id, t.turn_id, a.writer_revision)
    };
    let pa_mcp = McpSessionServer::new(
        McpSessionContext::new(&pa_sid, SessionProfile::PipelineAuthoring, "device:dev_local_uds")
            .with_turn_id(&pa_tid)
            .with_repo("mikeacjones/sample-rust")
            .with_workspace_root(&workspace)
            .with_state_dir(tmp.path()),
        Arc::clone(&state.ledger),
    );
    let mcp_resp = call_mcp_tool(
        &pa_mcp,
        TOOL_SESSION_PROPOSE_ACTION,
        json!({
            "proposal_kind": "config_change",
            "operation": "pipeline.open_pr",
            "target": "mikeacjones/sample-rust@main",
            "summary": "Timeout 45m exceeding registered project ceiling 20m with passing dry-run receipt",
            "canonical_payload": {
                "repo": "mikeacjones/sample-rust",
                "default_branch": "main",
                "base_sha": INITIAL_PINNED_SHA,
                "tsf_toml": exceeding_toml,
            },
        }),
    )
    .await;
    assert_eq!(
        mcp_resp["error"]["data"]["code"], "invalid_tsf_toml",
        "MCP pipeline.open_pr MUST reject registered-project ceiling violation even with passing dry-run receipt: {mcp_resp}"
    );
    assert_eq!(
        mcp_resp["error"]["message"].as_str(),
        Some("invalid_tsf_toml: candidate .tsf.toml failed schema validation"),
        "P1 #2: MCP invalid_tsf_toml error MUST return sanitized static message, got: {mcp_resp}"
    );

    // 3. HTTP `POST /local/v1/onboarding/open-config-pr` MUST ALSO enforce the registered project's
    //    `max_timeout_minutes = 20` even if the request supplies a higher `project_entry.max_timeout_minutes = 40`!
    let higher_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 40);
    let (st_http, body_http) = post_local_json(
        &local_router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": exceeding_toml,
            "project_entry": higher_entry,
        }),
        None,
    )
    .await;
    assert_eq!(
        st_http,
        StatusCode::BAD_REQUEST,
        "HTTP onboarding open-config-pr MUST enforce registered project ceiling: {body_http}"
    );
    assert!(
        body_http["error"]
            .as_str()
            .unwrap_or("")
            .contains("max_timeout_minutes"),
        "expected ceiling violation in error body, got: {body_http}"
    );

    // 4. `compute_config_pr_validation_evidence` MUST ALSO reject when `projects.toml` registers the repo!
    let ev_err = compute_config_pr_validation_evidence(
        tmp.path(),
        None,
        &BTreeMap::new(),
        "mikeacjones/sample-rust",
        INITIAL_PINNED_SHA,
        Some(&exceeding_toml),
        None,
        &BTreeMap::new(),
        Some(&checks_sha),
    )
    .expect_err("compute_config_pr_validation_evidence MUST reject registered project ceiling violation");
    assert!(
        ev_err.contains("max_timeout_minutes"),
        "expected max_timeout_minutes in evidence error, got: {ev_err}"
    );

    // 5. Executor (`console_routes`) MUST ALSO reject an approval card omitting `project_entry`
    //    with a valid passing dry-run receipt whose `.tsf.toml` exceeds `registered_project.max_timeout_minutes`!
    let diff = render_config_pr_canonical_diff(&BTreeMap::new(), Some(&exceeding_toml), &BTreeMap::new());
    let policy_rev = compute_config_pr_policy_revision(
        "mikeacjones/sample-rust",
        "main",
        None,
        &BTreeMap::new(),
    );
    let tsf_sha = sha256_hex(exceeding_toml.as_bytes());
    let extra_sha = tsf_bin::ui::onboarding_routes::compute_extra_files_sha256(&BTreeMap::new());
    let forged_ev = sha256_hex(
        format!(
            "tsf-config-pr-evidence-v2\nbase_sha={INITIAL_PINNED_SHA}\nrepo_toml_sha256={tsf_sha}\ndry_run_checks_sha256={checks_sha}\nextra_files_sha256={extra_sha}\n"
        )
        .as_bytes(),
    );
    let payload = OpenConfigPrPayload {
        repo: "mikeacjones/sample-rust".into(),
        default_branch: "main".into(),
        base_sha: INITIAL_PINNED_SHA.into(),
        branch_name: "tsf/config-r5f1".into(),
        tsf_toml: Some(exceeding_toml.clone()),
        tsf_toml_sha256: Some(tsf_sha),
        project_entry: None,
        title: Some("Ceiling bypass attempt".into()),
        body: Some("Attempt bypass with passing dry-run receipt".into()),
        extra_files: BTreeMap::new(),
    };
    let approval = {
        let guard = state.ledger.lock().unwrap();
        let (_, apr) = guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: pa_sid.clone(),
                turn_id: Some(pa_tid.clone()),
                origin: ProposalOrigin::AgentTurn,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "pipeline.open_pr".into(),
                target: "mikeacjones/sample-rust@main".into(),
                base_sha: Some(INITIAL_PINNED_SHA.into()),
                diff_text: Some(diff),
                canonical_payload: serde_json::to_string(&payload).unwrap(),
                validation_evidence_sha256: Some(forged_ev),
                registry_revision: None,
                policy_revision: Some(policy_rev),
                summary: "Executor ceiling enforcement check".into(),
                authorized_principal: "device:dev_local_uds".into(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms: now_ms + 20,
            })
            .unwrap();
        apr
    };
    let (st_exec, body_exec) = post_local_json(
        &local_router,
        &format!("/local/v1/sessions/{pa_sid}/approvals/{}", approval.approval_id),
        &approve_body_for_rev(&approval, writer_rev),
        Some("idem-r5-f1-exec"),
    )
    .await;
    assert_eq!(
        st_exec,
        StatusCode::CONFLICT,
        "executor MUST fail closed on registered-project ceiling violation even with passing dry-run receipt: {body_exec}"
    );
    assert_eq!(body_exec["status"], "failed");
    assert!(
        body_exec["execution_result"]
            .as_str()
            .unwrap_or("")
            .contains("max_timeout_minutes"),
        "expected ceiling error mentioning max_timeout_minutes, got: {body_exec}"
    );
    assert!(
        pr_opener.captured().is_empty(),
        "PR opener MUST NOT be invoked when registered project limits are exceeded"
    );
}

#[tokio::test]
async fn p3f_round5_finding2_approval_diff_explicitly_represents_newly_created_empty_files() {
    let tmp = TempDir::new().unwrap();
    let bare = tmp.path().join("r5-f2-origin.git");
    let seed = tmp.path().join("r5-f2-seed");
    fs::create_dir_all(&seed).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "--bare", "--initial-branch=main", bare.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["-C", seed.to_str().unwrap(), "init", "-b", "main"])
            .status()
            .unwrap()
            .success()
    );
    fs::write(seed.join("README.md"), "# sample\n").unwrap();
    assert!(
        Command::new("git")
            .args(["-C", seed.to_str().unwrap(), "add", "README.md"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args([
                "-C",
                seed.to_str().unwrap(),
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-m",
                "initial",
            ])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["-C", seed.to_str().unwrap(), "remote", "add", "origin", bare.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["-C", seed.to_str().unwrap(), "push", "-u", "origin", "main"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["--git-dir", bare.to_str().unwrap(), "symbolic-ref", "HEAD", "refs/heads/main"])
            .status()
            .unwrap()
            .success()
    );
    let base_sha = String::from_utf8(
        Command::new("git")
            .args(["-C", seed.to_str().unwrap(), "rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();

    // 1. Canonical diff for a newly created empty `AGENTS.md` MUST emit an explicit new-file hunk!
    let extra_empty = BTreeMap::from([("AGENTS.md".to_string(), String::new())]);
    let missing_map = BTreeMap::from([("AGENTS.md".to_string(), None)]);
    let expected_new_empty_diff =
        "diff --git a/AGENTS.md b/AGENTS.md\nnew file mode 100644\n--- /dev/null\n+++ b/AGENTS.md\n@@ -0,0 +0,0 @@\n";
    let rendered_diff = render_config_pr_canonical_diff(&missing_map, None, &extra_empty);
    assert_eq!(rendered_diff, expected_new_empty_diff);

    // Pre-existing empty `AGENTS.md` (`Some("")`) produces NO diff (unchanged).
    let already_empty_map = BTreeMap::from([("AGENTS.md".to_string(), Some(String::new()))]);
    assert!(
        render_config_pr_canonical_diff(&already_empty_map, None, &extra_empty).is_empty(),
        "pre-existing empty AGENTS.md with unchanged empty content must produce empty diff"
    );

    // 2. MCP proposal creation MUST render the exact same visible diff entry for brand-new empty `AGENTS.md`!
    let h = build_test_harness();
    let now_ms = current_unix_ms();
    let (pa_sid, pa_tid) = {
        let guard = h.state.ledger.lock().unwrap();
        let (s, a) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::PipelineAuthoring,
                project_id: Some("sample-rust".into()),
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(base_sha.clone()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "R5 F2 empty file diff".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r5-f2-pa".into()),
                now_ms,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r5-f2-pa-t1".into(),
                prompt: "Create empty AGENTS.md".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: a.writer_revision,
                now_ms: now_ms + 10,
            })
            .unwrap();
        guard
            .mark_turn_running(&s.session_id, &t.turn_id, "codex", None, "app_server", None, false, None, now_ms + 11)
            .unwrap();
        (s.session_id, t.turn_id)
    };
    let mcp = McpSessionServer::new(
        McpSessionContext::new(&pa_sid, SessionProfile::PipelineAuthoring, "device:dev_local_uds")
            .with_turn_id(&pa_tid)
            .with_repo("mikeacjones/sample-rust")
            .with_workspace_root(&seed)
            .with_state_dir(h.tmp.path()),
        Arc::clone(&h.state.ledger),
    );
    let mcp_resp = call_mcp_tool(
        &mcp,
        TOOL_SESSION_PROPOSE_ACTION,
        json!({
            "proposal_kind": "config_change",
            "operation": "pipeline.open_pr",
            "target": "mikeacjones/sample-rust@main",
            "summary": "Add new empty AGENTS.md",
            "canonical_payload": {
                "repo": "mikeacjones/sample-rust",
                "default_branch": "main",
                "base_sha": base_sha,
                "extra_files": {
                    "AGENTS.md": "",
                },
            },
        }),
    )
    .await;
    assert!(
        mcp_resp.get("error").is_none(),
        "MCP proposal creating new empty AGENTS.md must succeed: {mcp_resp}"
    );
    let mcp_approval_id = mcp_resp["result"]["structuredContent"]["approval_id"]
        .as_str()
        .expect("approval_id")
        .to_string();
    let (mcp_diff_text, mcp_diff_sha) = {
        let guard = h.state.ledger.lock().unwrap();
        let apr = guard.get_approval(&mcp_approval_id).unwrap().unwrap();
        let prop = guard
            .list_session_proposals(&pa_sid)
            .unwrap()
            .into_iter()
            .find(|p| p.proposal_id == apr.manifest.proposal_id)
            .unwrap();
        (prop.diff_text.unwrap(), apr.manifest.diff_sha256)
    };
    assert_eq!(mcp_diff_text, expected_new_empty_diff);
    assert_eq!(mcp_diff_sha, sha256_hex(expected_new_empty_diff.as_bytes()));

    // 3. Execution-time staged diff verification in `LiveGhOnboardingPrOpener::open_config_pr`
    //    MUST match `mcp_diff_sha` and push cleanly!
    let fake_gh = tmp.path().join("r5-f2-fake-gh");
    write_executable_script(
        &fake_gh,
        "#!/bin/sh\nif [ \"$1\" = \"api\" ] && [ \"$4\" = \"user\" ]; then\n  echo '{\"login\":\"mikeacjones\"}'\n  exit 0\nfi\necho 'https://github.com/mikeacjones/sample-rust/pull/88'\n",
    );
    let opener = LiveGhOnboardingPrOpener::new(&fake_gh)
        .with_remote_url_override(bare.to_str().unwrap());
    let opened = opener
        .open_config_pr(OpenConfigPrExecutionRequest {
            owner: "mikeacjones".into(),
            repo: "sample-rust".into(),
            default_branch: "main".into(),
            base_sha: base_sha.clone(),
            branch_name: "tsf/config-r5f2empty".into(),
            title: "Add empty AGENTS.md".into(),
            body: "body".into(),
            tsf_toml: None,
            extra_files: extra_empty,
            expected_diff_sha256: Some(mcp_diff_sha),
            operation_id: "op_r5f2_empty".into(),
            state_dir: Some(tmp.path().to_path_buf()),
        })
        .await
        .expect("execution-time staged diff verification MUST match reviewed new-empty-file diff");
    assert_eq!(opened.pr_number, 88);
}

#[tokio::test]
async fn p3f_round5_finding3_pr_reconciliation_rejects_trailing_whitespace_filename_aliasing() {
    let h = build_test_harness();
    let tmp = &h.tmp;
    let state = Arc::clone(&h.state);
    let pr_opener = Arc::clone(&h.pr_opener);
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let draft_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 30);
    let agents_content = "# TSF Agent Instructions\n";

    let (st_insp, body_insp) = post_local_json(
        &router,
        "/local/v1/onboarding/inspect",
        &json!({ "repo": "mikeacjones/sample-rust" }),
        None,
    )
    .await;
    assert_eq!(st_insp, StatusCode::OK, "inspect failed: {body_insp}");

    let (st_dry, _) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "extra_files": {
                "AGENTS.md": agents_content,
            },
        }),
        None,
    )
    .await;
    assert_eq!(st_dry, StatusCode::OK);

    let (st_c, body_c) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "project_entry": draft_entry,
            "extra_files": {
                "AGENTS.md": agents_content,
            },
        }),
        None,
    )
    .await;
    assert_eq!(st_c, StatusCode::OK, "proposal failed: {body_c}");
    let card: OnboardingProposalResponse = serde_json::from_value(body_c).unwrap();
    pr_opener.set_forced_error(Some(OpenConfigPrError::PostMutationUncertain(
        "simulated post-push crash before evidence write".into(),
    )));
    let (st_dec, body_dec) = post_local_json(
        &router,
        &format!("/local/v1/onboarding/approvals/{}", card.approval.approval_id),
        &approve_body_for_rev(&card.approval, card.writer_revision),
        Some("idem-r5-f3"),
    )
    .await;
    assert_eq!(st_dec, StatusCode::ACCEPTED);
    let dec: ApprovalDecisionResponse = serde_json::from_value(body_dec).unwrap();
    let op_id = dec.operation_id.unwrap();
    let branch_name = generate_config_pr_branch_name("onboarding.open_config_pr", &op_id);
    let (manifest, canonical_payload) = {
        let guard = state.ledger.lock().unwrap();
        let rec = guard.get_approval(&card.approval.approval_id).unwrap().unwrap();
        let payload = guard
            .get_proposal_canonical_payload(&rec.manifest.proposal_id)
            .unwrap()
            .unwrap();
        (rec.manifest, payload)
    };

    let head_sha = "ffffffffffffffffffffffffffffffffffffffff";
    let pr_list = json!([{
        "number": 95,
        "url": "https://github.com/mikeacjones/sample-rust/pull/95",
        "state": "OPEN",
        "headRefName": branch_name,
        "baseRefName": "main",
        "headRefOid": head_sha,
        "body": format!("Initial TSF config PR\n\nOperation-Id: {op_id}"),
        "isCrossRepository": false,
        "changedFiles": 2,
        "headRepository": { "name": "sample-rust" },
        "headRepositoryOwner": { "login": "mikeacjones" },
    }]);
    let commits = json!([[{
        "sha": head_sha,
        "parents": [{ "sha": INITIAL_PINNED_SHA }],
        "commit": { "message": format!("chore(tsf): add .tsf.toml\n\nOperation-Id: {op_id}") },
    }]]);
    // Tampered PR modifies `"AGENTS.md "` (with trailing space!) instead of `"AGENTS.md"`!
    let tampered_files = json!([[
        { "filename": ".tsf.toml", "status": "added" },
        { "filename": "AGENTS.md ", "status": "added" },
    ]]);
    let tree_with_both = json!({
        "sha": head_sha,
        "truncated": false,
        "tree": [
            { "path": ".tsf.toml", "mode": "100644", "type": "blob", "sha": "1111" },
            { "path": "AGENTS.md", "mode": "100644", "type": "blob", "sha": "2222" },
            { "path": "AGENTS.md ", "mode": "100644", "type": "blob", "sha": "3333" },
        ],
    });

    let gh_bin = tmp.path().join("fake-gh-r5-f3-trailing-space");
    let pr_list_file = tmp.path().join("r5f3.pr_list.json");
    let commits_file = tmp.path().join("r5f3.commits.json");
    let files_file = tmp.path().join("r5f3.files.json");
    let tree_file = tmp.path().join("r5f3.tree.json");
    let head_toml_file = tmp.path().join("r5f3.head_tsf.toml");
    let head_agents_file = tmp.path().join("r5f3.head_agents.md");
    fs::write(&pr_list_file, serde_json::to_string(&pr_list).unwrap()).unwrap();
    fs::write(&commits_file, serde_json::to_string(&commits).unwrap()).unwrap();
    fs::write(&files_file, serde_json::to_string(&tampered_files).unwrap()).unwrap();
    fs::write(&tree_file, serde_json::to_string(&tree_with_both).unwrap()).unwrap();
    fs::write(&head_toml_file, &draft_toml).unwrap();
    fs::write(&head_agents_file, agents_content).unwrap();
    write_executable_script(
        &gh_bin,
        &format!(
            r#"#!/bin/sh
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  cat "{pr_list}"
  exit 0
fi
if [ "$1" = "api" ]; then
  eval "endpoint=\${{$#}}"
  case "$endpoint" in
    */pulls/*/commits*) cat "{commits}"; exit 0 ;;
    */pulls/*/files*) cat "{files}"; exit 0 ;;
    */git/trees/*) cat "{tree}"; exit 0 ;;
    */contents/.tsf.toml*) cat "{head_toml}"; exit 0 ;;
    */contents/AGENTS.md*) cat "{head_agents}"; exit 0 ;;
  esac
fi
exit 1
"#,
            pr_list = pr_list_file.display(),
            commits = commits_file.display(),
            files = files_file.display(),
            tree = tree_file.display(),
            head_toml = head_toml_file.display(),
            head_agents = head_agents_file.display(),
        ),
    );

    let outcome = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        &op_id,
        &manifest,
        &canonical_payload,
        Some(tmp.path()),
        Some(&gh_bin),
    );
    match &outcome {
        ApprovalReconciliationOutcome::StillUncertain { diagnostic } => {
            assert!(
                diagnostic.contains("AGENTS.md ") && diagnostic.contains("unapproved file"),
                "expected diagnostic rejecting exact raw 'AGENTS.md ' path, got: {diagnostic}"
            );
        }
        other => panic!(
            "PR modifying 'AGENTS.md ' (trailing space) MUST NEVER alias to 'AGENTS.md' — expected StillUncertain, got: {other:?}"
        ),
    }

    // Confirm exact `"AGENTS.md"` (without trailing space) reconciles cleanly to `Executed`.
    let clean_files = json!([[
        { "filename": ".tsf.toml", "status": "added" },
        { "filename": "AGENTS.md", "status": "added" },
    ]]);
    fs::write(&files_file, serde_json::to_string(&clean_files).unwrap()).unwrap();
    let ok_outcome = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        &op_id,
        &manifest,
        &canonical_payload,
        Some(tmp.path()),
        Some(&gh_bin),
    );
    assert!(
        matches!(ok_outcome, ApprovalReconciliationOutcome::Executed { .. }),
        "exact 'AGENTS.md' match must reconcile to Executed, got: {ok_outcome:?}"
    );
}

#[tokio::test]
async fn p3f_round5_finding4_extra_files_allowlist_restricted_to_watches_and_agents_md() {
    let h = build_test_harness();
    let tmp = &h.tmp;
    let state = Arc::clone(&h.state);
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let draft_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 30);

    let (st_dry, _) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "extra_files": {
                ".tsf/watches/upstream.toml": "name = \"upstream\"\n",
                "AGENTS.md": "# Agents\n",
            },
        }),
        None,
    )
    .await;
    assert_eq!(st_dry, StatusCode::OK);

    let now_ms = current_unix_ms();
    let (pa_sid, pa_tid) = {
        let guard = state.ledger.lock().unwrap();
        let (s, a) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::PipelineAuthoring,
                project_id: Some("sample-rust".into()),
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(INITIAL_PINNED_SHA.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "R5 F4 allowlist check".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r5-f4-pa".into()),
                now_ms,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r5-f4-pa-t1".into(),
                prompt: "Validate extra_files allowlist".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: a.writer_revision,
                now_ms: now_ms + 10,
            })
            .unwrap();
        guard
            .mark_turn_running(&s.session_id, &t.turn_id, "codex", None, "app_server", None, false, None, now_ms + 11)
            .unwrap();
        (s.session_id, t.turn_id)
    };
    let workspace = tmp.path().join("r5-f4-ws");
    fs::create_dir_all(&workspace).unwrap();
    let mcp = McpSessionServer::new(
        McpSessionContext::new(&pa_sid, SessionProfile::PipelineAuthoring, "device:dev_local_uds")
            .with_turn_id(&pa_tid)
            .with_repo("mikeacjones/sample-rust")
            .with_workspace_root(&workspace)
            .with_state_dir(tmp.path()),
        Arc::clone(&state.ledger),
    );

    seed_onboarding_default_branch_meta(tmp.path(), "mikeacjones", "sample-rust", INITIAL_PINNED_SHA, "main");
    // 1. Arbitrary `.tsf/*` paths outside `.tsf/watches/*` MUST be rejected by BOTH HTTP and MCP!
    for forbidden_path in [
        ".tsf/skills/poison.md",
        ".tsf/hooks/run.sh",
        ".tsf/watches",
        ".tsf/other.toml",
    ] {
        let (st_http, body_http) = post_local_json(
            &router,
            "/local/v1/onboarding/open-config-pr",
            &json!({
                "repo": "mikeacjones/sample-rust",
                "default_branch": "main",
                "base_sha": INITIAL_PINNED_SHA,
                "tsf_toml": draft_toml,
                "project_entry": draft_entry,
                "extra_files": { forbidden_path: "poison\n" },
            }),
            None,
        )
        .await;
        assert_eq!(
            st_http,
            StatusCode::BAD_REQUEST,
            "HTTP open-config-pr MUST reject forbidden extra_files path '{forbidden_path}': {body_http}"
        );
        assert_eq!(body_http["code"], "forbidden_extra_file_path");

        let mcp_resp = call_mcp_tool(
            &mcp,
            TOOL_SESSION_PROPOSE_ACTION,
            json!({
                "proposal_kind": "config_change",
                "operation": "pipeline.open_pr",
                "target": "mikeacjones/sample-rust@main",
                "summary": "Forbidden extra_files path",
                "canonical_payload": {
                    "repo": "mikeacjones/sample-rust",
                    "default_branch": "main",
                    "base_sha": INITIAL_PINNED_SHA,
                    "extra_files": { forbidden_path: "poison\n" },
                },
            }),
        )
        .await;
        assert_eq!(
            mcp_resp["error"]["data"]["code"], "invalid_extra_files_path",
            "MCP session_propose_action MUST reject forbidden extra_files path '{forbidden_path}': {mcp_resp}"
        );
    }

    // 2. `.tsf/watches/upstream.toml` and `AGENTS.md` MUST be accepted by BOTH HTTP and MCP!
    let (st_ok, body_ok) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "project_entry": draft_entry,
            "extra_files": {
                ".tsf/watches/upstream.toml": "name = \"upstream\"\n",
                "AGENTS.md": "# Agents\n",
            },
        }),
        None,
    )
    .await;
    assert_eq!(
        st_ok,
        StatusCode::OK,
        "HTTP open-config-pr MUST accept .tsf/watches/upstream.toml and AGENTS.md: {body_ok}"
    );

    let mcp_ok = call_mcp_tool(
        &mcp,
        TOOL_SESSION_PROPOSE_ACTION,
        json!({
            "proposal_kind": "config_change",
            "operation": "pipeline.open_pr",
            "target": "mikeacjones/sample-rust@main",
            "summary": "Allowlisted watch + AGENTS.md",
            "canonical_payload": {
                "repo": "mikeacjones/sample-rust",
                "default_branch": "main",
                "base_sha": INITIAL_PINNED_SHA,
                "extra_files": {
                    ".tsf/watches/upstream.toml": "name = \"upstream\"\n",
                    "AGENTS.md": "# Agents\n",
                },
            },
        }),
    )
    .await;
    assert!(
        mcp_ok.get("error").is_none(),
        "MCP session_propose_action MUST accept .tsf/watches/upstream.toml and AGENTS.md: {mcp_ok}"
    );
}

#[tokio::test]
async fn p3f_round6_p2_1_2_session_pinned_sha_drift_and_case_sensitive_branch_target() {
    let h = build_test_harness();
    let tmp = &h.tmp;
    let state = Arc::clone(&h.state);
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let draft_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 30);

    // Produce passing dry-run receipt at INITIAL_PINNED_SHA.
    let (st_dry, body_dry) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
        }),
        None,
    )
    .await;
    assert_eq!(st_dry, StatusCode::OK, "dry-run failed: {body_dry}");

    // Create a repo_onboarding session pinned to `POST_MERGE_SHA` (different from `INITIAL_PINNED_SHA`).
    let now_ms = current_unix_ms();
    let (drifted_sid, drifted_tid) = {
        let guard = state.ledger.lock().unwrap();
        let (s, a) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(POST_MERGE_SHA.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Pinned SHA drift test".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r6-p2-1-drift".into()),
                now_ms,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r6-p2-1-drift-t1".into(),
                prompt: "Drift test".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: a.writer_revision,
                now_ms: now_ms + 10,
            })
            .unwrap();
        (s.session_id, t.turn_id)
    };

    // 1. P2 #1: HTTP `POST /local/v1/onboarding/open-config-pr` MUST reject `base_sha` drift from
    //    the session's `pinned_sha` (`409 session_pinned_sha_mismatch`)!
    let (st_drift, body_drift) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
            "project_entry": draft_entry,
            "session_id": drifted_sid,
        }),
        None,
    )
    .await;
    assert_eq!(st_drift, StatusCode::CONFLICT, "HTTP drift must fail 409: {body_drift}");
    assert_eq!(body_drift["code"], "session_pinned_sha_mismatch");

    // 2. P2 #1: MCP `session_propose_action` MUST ALSO reject `base_sha` drift (`base_sha_pin_drift`)!
    let ws = tmp.path().join("r6-p2-1-ws");
    fs::create_dir_all(&ws).unwrap();
    let drift_mcp = McpSessionServer::new(
        McpSessionContext::new(&drifted_sid, SessionProfile::RepoOnboarding, "device:dev_local_uds")
            .with_turn_id(&drifted_tid)
            .with_repo("mikeacjones/sample-rust")
            .with_workspace_root(&ws)
            .with_state_dir(tmp.path()),
        Arc::clone(&state.ledger),
    );
    let mcp_drift = call_mcp_tool(
        &drift_mcp,
        TOOL_SESSION_PROPOSE_ACTION,
        json!({
            "proposal_kind": "config_change",
            "operation": "onboarding.open_config_pr",
            "target": "mikeacjones/sample-rust@main",
            "summary": "Drifted base_sha",
            "canonical_payload": {
                "repo": "mikeacjones/sample-rust",
                "default_branch": "main",
                "base_sha": INITIAL_PINNED_SHA,
                "tsf_toml": draft_toml,
                "project_entry": draft_entry,
            },
        }),
    )
    .await;
    assert_eq!(
        mcp_drift["error"]["data"]["code"], "base_sha_pin_drift",
        "MCP MUST reject base_sha drift from session pinned_sha: {mcp_drift}"
    );

    // 3. P2 #2: Branch comparison MUST be case-sensitive (`@Main` != `@main`), AND MCP derives the
    //    canonical approval target `<owner>/<repo>@<verified_default_branch>`!
    let (ok_sid, ok_tid) = {
        let guard = state.ledger.lock().unwrap();
        let (s, a) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(INITIAL_PINNED_SHA.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Case-sensitive branch test".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r6-p2-2-branch".into()),
                now_ms: now_ms + 20,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r6-p2-2-branch-t1".into(),
                prompt: "Branch target test".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: a.writer_revision,
                now_ms: now_ms + 30,
            })
            .unwrap();
        guard
            .mark_turn_running(&s.session_id, &t.turn_id, "codex", None, "app_server", None, false, None, now_ms + 31)
            .unwrap();
        (s.session_id, t.turn_id)
    };
    seed_onboarding_default_branch_meta(tmp.path(), "mikeacjones", "sample-rust", INITIAL_PINNED_SHA, "main");
    struct R6RulesetsPreviewProvider {
        reconciler: Arc<RecordingRulesetReconciler>,
    }
    impl tsf_adapters::mcp_session::OnboardingRulesetsPreviewProvider for R6RulesetsPreviewProvider {
        fn preview_rulesets(
            &self,
            entry: &tsf_policy::config::ProjectEntry,
            app_ids_by_owner: &std::collections::BTreeMap<String, u64>,
        ) -> Result<Vec<tsf_adapters::gh_rulesets::RepoProtectionReport>, String> {
            tsf_bin::ui::console_routes::preview_onboarding_rulesets(
                entry,
                self.reconciler.as_ref(),
                app_ids_by_owner,
            )
            .map_err(|errs| errs.join("; "))
        }
    }
    let ok_mcp = McpSessionServer::new(
        McpSessionContext::new(&ok_sid, SessionProfile::RepoOnboarding, "device:dev_local_uds")
            .with_turn_id(&ok_tid)
            .with_repo("mikeacjones/sample-rust")
            .with_workspace_root(&ws)
            .with_state_dir(tmp.path()),
        Arc::clone(&state.ledger),
    )
    .with_rulesets_preview_provider(Arc::new(R6RulesetsPreviewProvider {
        reconciler: Arc::clone(&h.reconciler),
    }));
    let wrong_case = call_mcp_tool(
        &ok_mcp,
        TOOL_SESSION_PROPOSE_ACTION,
        json!({
            "proposal_kind": "config_change",
            "operation": "onboarding.open_config_pr",
            "target": "mikeacjones/sample-rust@Main",
            "summary": "Wrong branch case",
            "canonical_payload": {
                "repo": "mikeacjones/sample-rust",
                "default_branch": "main",
                "base_sha": INITIAL_PINNED_SHA,
                "tsf_toml": draft_toml,
                "project_entry": draft_entry,
            },
        }),
    )
    .await;
    assert_eq!(
        wrong_case["error"]["data"]["code"], "target_mismatch",
        "branch comparison MUST be case-sensitive (`@Main` != `@main`): {wrong_case}"
    );

    // Passing target `mikeacjones/sample-rust` (without `@branch`) MUST canonicalize to
    // `mikeacjones/sample-rust@main`!
    let canon_ok = call_mcp_tool(
        &ok_mcp,
        TOOL_SESSION_PROPOSE_ACTION,
        json!({
            "proposal_kind": "config_change",
            "operation": "onboarding.open_config_pr",
            "target": "mikeacjones/sample-rust",
            "summary": "Canonicalized target",
            "canonical_payload": {
                "repo": "mikeacjones/sample-rust",
                "default_branch": "main",
                "base_sha": INITIAL_PINNED_SHA,
                "tsf_toml": draft_toml,
                "project_entry": draft_entry,
            },
        }),
    )
    .await;
    assert!(
        canon_ok.get("error").is_none(),
        "valid matching pin & repo MUST succeed: {canon_ok}"
    );
    let approvals = state.ledger.lock().unwrap().list_session_approvals(&ok_sid, true).unwrap();
    assert_eq!(approvals.len(), 1);
    assert_eq!(
        approvals[0].target, "mikeacjones/sample-rust@main",
        "MCP MUST persist canonical `<owner>/<repo>@<verified_default_branch>` approval target"
    );
}

// ---------------------------------------------------------------------------
// Round-7 Regression Tests (P2 #9, P2 #10, P2 #11, P2 #12)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn round7_p2_9_p2_10_p2_11_p2_12_companion_dry_run_ceilings_mcp_branch_check_turn_ownership_and_safe_pipe_drain()
{
    use std::process::Command;
    use std::time::{Duration, Instant};
    use tsf_adapters::git_mirror::BareMirrorStore;
    use tsf_adapters::mcp_session::{McpSessionContext, McpSessionServer, TOOL_SESSION_PROPOSE_ACTION};
    use tsf_bin::ui::onboarding_routes::LiveDisposableOnboardingDryRunExecutor;
    use tsf_policy::config::{ProjectRepoEntry, RepoRole, RunnerPool};
    use tsf_policy::console_contracts::SessionState;

    let h = build_test_harness();
    let tmp = &h.tmp;
    let state = Arc::clone(&h.state);
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );

    // 1. P2 #9: Enroll a project with a `CompanionWorking` repo (`max_timeout_minutes = 12`).
    //    Disposable dry-runs targeting the companion repo MUST enforce its host-owned ceiling!
    let mut entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 12);
    entry.max_timeout_minutes = 12;
    entry.repos.push(ProjectRepoEntry {
        owner: "mikeacjones".into(),
        name: "sample-companion".into(),
        role: RepoRole::CompanionWorking,
        git_host: None,
        repository: None,
    });
    let projects_toml = tsf_policy::config::ProjectsConfig {
        version: 1,
        projects: vec![entry.clone()],
    }
    .to_toml_string()
    .unwrap();
    fs::write(tmp.path().join("projects.toml"), &projects_toml).unwrap();

    let base_rust_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let excessive_companion_toml =
        base_rust_toml.replace("timeout_minutes = 25", "timeout_minutes = 30");
    let within_ceiling_toml =
        base_rust_toml.replace("timeout_minutes = 25", "timeout_minutes = 10");
    let (st_excess, body_excess) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-companion",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": excessive_companion_toml,
        }),
        None,
    )
    .await;
    assert_eq!(
        st_excess,
        StatusCode::BAD_REQUEST,
        "companion repo dry-run exceeding project max_timeout_minutes MUST fail 400: {body_excess}"
    );
    assert_eq!(body_excess["code"], "project_ceiling_exceeded");

    let (st_ok, body_ok) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-companion",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": within_ceiling_toml,
        }),
        None,
    )
    .await;
    assert_eq!(
        st_ok,
        StatusCode::OK,
        "companion repo dry-run within project ceiling MUST succeed: {body_ok}"
    );

    // 2. P2 #10: Populate a host bare mirror for `mikeacjones/sample-rust` whose authoritative
    //    `HEAD` symref is `refs/heads/main`. MCP `session_propose_action` MUST reject mismatched
    //    `default_branch` (`"Main"` and `"develop"`) case-sensitively at proposal creation time!
    let mirror_path = BareMirrorStore::in_state_dir(tmp.path())
        .repo_mirror_path("mikeacjones", "sample-rust")
        .unwrap();
    fs::create_dir_all(mirror_path.parent().unwrap()).unwrap();
    assert!(
        Command::new("git")
            .args(["init", "--bare", "-b", "main"])
            .arg(&mirror_path)
            .status()
            .unwrap()
            .success()
    );

    // Run a valid dry-run for `mikeacjones/sample-rust` so dry-run receipt exists.
    let (st_dr, _) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": within_ceiling_toml,
        }),
        None,
    )
    .await;
    assert_eq!(st_dr, StatusCode::OK);

    let now_ms = tsf_adapters::time::current_unix_ms();
    let (sid, tid_running, tid_interrupted) = {
        let guard = state.ledger.lock().unwrap();
        let (s, a) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::PipelineAuthoring,
                project_id: Some("sample-rust".into()),
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(INITIAL_PINNED_SHA.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Round 7 branch & turn ownership".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r7-p2-10-11".into()),
                now_ms,
            })
            .unwrap();
        let t1 = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r7-t1".into(),
                prompt: "Interrupted turn".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: a.writer_revision,
                now_ms: now_ms + 5,
            })
            .unwrap();
        guard
            .mark_turn_running(&s.session_id, &t1.turn_id, "codex", None, "app_server", None, false, None, now_ms + 6)
            .unwrap();
        guard
            .interrupt_interactive_turn(&s.session_id, "dev_local_uds", a.writer_revision, "stop", now_ms + 7)
            .unwrap();
        let t2 = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r7-t2".into(),
                prompt: "Running turn".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: a.writer_revision,
                now_ms: now_ms + 10,
            })
            .unwrap();
        guard
            .mark_turn_running(&s.session_id, &t2.turn_id, "codex", None, "app_server", None, false, None, now_ms + 11)
            .unwrap();
        (s.session_id, t2.turn_id, t1.turn_id)
    };

    let ws = tmp.path().join("r7-p2-10-ws");
    fs::create_dir_all(&ws).unwrap();
    let mcp = McpSessionServer::new(
        McpSessionContext::new(&sid, SessionProfile::PipelineAuthoring, "device:dev_local_uds")
            .with_turn_id(&tid_running)
            .with_repo("mikeacjones/sample-rust")
            .with_workspace_root(&ws)
            .with_state_dir(tmp.path()),
        Arc::clone(&state.ledger),
    );
    for wrong_branch in ["Main", "develop"] {
        let resp = call_mcp_tool(
            &mcp,
            TOOL_SESSION_PROPOSE_ACTION,
            json!({
                "proposal_kind": "config_change",
                "operation": "pipeline.open_pr",
                "target": format!("mikeacjones/sample-rust@{wrong_branch}"),
                "summary": "Wrong default branch",
                "canonical_payload": {
                    "repo": "mikeacjones/sample-rust",
                    "default_branch": wrong_branch,
                    "base_sha": INITIAL_PINNED_SHA,
                    "tsf_toml": within_ceiling_toml,
                },
            }),
        )
        .await;
        assert_eq!(
            resp["error"]["data"]["code"], "default_branch_mismatch",
            "MCP MUST reject mismatched default_branch '{wrong_branch}' at proposal creation time: {resp}"
        );
    }
    assert!(
        state.ledger.lock().unwrap().list_session_proposals(&sid).unwrap().is_empty(),
        "rejected branch proposals MUST NOT create any approval card"
    );

    // 3. P2 #11: HTTP `/local/v1/onboarding/open-config-pr` supplying an interrupted `turn_id`
    //    MUST fail closed (`409 turn_not_active`) without creating a proposal or moving session to waiting_approval!
    let _ = fs::remove_file(tmp.path().join("projects.toml"));
    let (onb_sid, onb_tid_interrupted) = {
        let guard = state.ledger.lock().unwrap();
        let (s, a) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(INITIAL_PINNED_SHA.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Round 7 interrupted turn test".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r7-p2-11-onb".into()),
                now_ms: now_ms + 20,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r7-onb-t1".into(),
                prompt: "Interrupted onboarding turn".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: a.writer_revision,
                now_ms: now_ms + 21,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &s.session_id,
                &t.turn_id,
                "codex",
                None,
                "app_server",
                None,
                false,
                None,
                now_ms + 22,
            )
            .unwrap();
        guard
            .interrupt_interactive_turn(
                &s.session_id,
                "dev_local_uds",
                a.writer_revision,
                "stop",
                now_ms + 23,
            )
            .unwrap();
        (s.session_id, t.turn_id)
    };
    let (st_stale_turn, body_stale_turn) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "default_branch": "main",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": within_ceiling_toml,
            "project_entry": entry,
            "session_id": onb_sid,
            "turn_id": onb_tid_interrupted,
        }),
        None,
    )
    .await;
    assert_eq!(
        st_stale_turn,
        StatusCode::CONFLICT,
        "interrupted turn_id MUST be rejected with 409: {body_stale_turn}"
    );
    assert_eq!(
        body_stale_turn["code"], "turn_not_active",
        "expected turn_not_active, got: {body_stale_turn}"
    );
    assert_ne!(
        state
            .ledger
            .lock()
            .unwrap()
            .get_interactive_session(&onb_sid)
            .unwrap()
            .unwrap()
            .state,
        SessionState::WaitingApproval
    );
    let _ = tid_interrupted;

    // 4. P2 #12: Safe non-blocking output draining (NO SIGPIPE on verbose runner > 200 KiB!)
    //    AND bounded reader join timeout when a lingering descendant holds pipes open!
    let fake_docker_verbose = tmp.path().join("fake-docker-verbose.sh");
    write_runner_backend_fake_docker(
        &fake_docker_verbose,
        None,
        "python3 -c 'import sys; sys.stdout.write(\"A\" * 262144); sys.stdout.flush()'\nexit $?",
    );
    let verbose_exec = LiveDisposableOnboardingDryRunExecutor {
        docker_bin: fake_docker_verbose,
        ..Default::default()
    };
    let (code_v, out_v, _dur_v, timed_out_v, _) = verbose_exec
        .run_disposable_docker_step(
            &ws,
            RunnerPool::LinuxStandard,
            "echo verbose",
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("verbose step succeeds without SIGPIPE");
    assert_eq!(code_v, 0, "verbose runner > capture cap MUST NOT die with SIGPIPE (141)");
    assert!(!timed_out_v);
    assert!(!out_v.is_empty());

    let rm_log = tmp.path().join("rm-lingering.log");
    let fake_docker_linger = tmp.path().join("fake-docker-linger.sh");
    write_runner_backend_fake_docker(
        &fake_docker_linger,
        Some(&rm_log),
        "sleep 3 &\necho fast-exit\nexit 0",
    );
    let linger_exec = LiveDisposableOnboardingDryRunExecutor {
        docker_bin: fake_docker_linger,
        ..Default::default()
    };
    let started = Instant::now();
    let (code_l, _out_l, _dur_l, timed_out_l, cname_l) = linger_exec
        .run_disposable_docker_step(
            &ws,
            RunnerPool::LinuxStandard,
            "echo linger",
            Instant::now() + Duration::from_millis(600),
        )
        .await
        .expect("lingering descendant returns bounded timeout");
    let elapsed = started.elapsed();
    assert!(timed_out_l, "lingering descendant holding stdout MUST time out under deadline");
    assert_eq!(code_l, 124);
    assert!(
        elapsed < Duration::from_secs(2),
        "reader join MUST be bounded by deadline (took {elapsed:?})"
    );
    let rm_recorded = fs::read_to_string(&rm_log).unwrap_or_default();
    assert!(
        rm_recorded.contains(&format!("rm -f {cname_l}")),
        "timed-out lingering reader MUST trigger docker rm -f <container>: {rm_recorded}"
    );
}

fn seed_onboarding_default_branch_meta(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    base_sha: &str,
    default_branch: &str,
) {
    let meta_path = tsf_adapters::mcp_session::onboarding_pinned_workspace_meta_path(
        state_dir, owner, repo, base_sha,
    )
    .expect("valid onboarding meta path");
    fs::create_dir_all(meta_path.parent().unwrap()).unwrap();
    let pinned_dir = tsf_adapters::mcp_session::onboarding_pinned_workspace_dir(
        state_dir, owner, repo, base_sha,
    )
    .expect("valid onboarding pinned workspace dir");
    fs::create_dir_all(&pinned_dir).unwrap();
    fs::write(
        &meta_path,
        json!({ "default_branch": default_branch }).to_string(),
    )
    .unwrap();
}

#[tokio::test]
async fn round8_p2_11_docker_cleanup_stays_armed_on_signal_terminated_cli() {
    use std::time::{Duration, Instant};
    use tsf_bin::ui::onboarding_routes::LiveDisposableOnboardingDryRunExecutor;
    use tsf_policy::config::RunnerPool;

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();

    let log_path = tmp.path().join("docker-signal-death.log");
    let fake_docker = tmp.path().join("fake-docker-sigterm.sh");
    write_runner_backend_fake_docker(
        &fake_docker,
        Some(&log_path),
        "kill -TERM $$\nsleep 1",
    );

    let exec = LiveDisposableOnboardingDryRunExecutor {
        docker_bin: fake_docker,
        ..Default::default()
    };
    let (exit_code, _output, _dur_ms, timed_out, container_name) = exec
        .run_disposable_docker_step(
            &ws,
            RunnerPool::LinuxStandard,
            "echo signal-death",
            Instant::now() + Duration::from_secs(5),
        )
        .await
        .expect("signal-terminated docker CLI returns exit_code=-1 cleanly");

    assert_eq!(exit_code, -1, "signal-terminated docker CLI must report exit_code=-1");
    assert!(!timed_out, "signal-terminated docker CLI did not time out");

    let recorded = fs::read_to_string(&log_path).unwrap_or_default();
    assert!(
        recorded.contains(&format!("rm -f {container_name}")),
        "RunnerBackend cleanup MUST run `docker rm -f {container_name}` on signal death (exit_code=-1), got log:\n{recorded}"
    );
}

#[tokio::test]
async fn round9_p1_5_onboarding_enroll_rejects_bad_testflight_at_proposal_and_execution() {
    use tsf_adapters::ledger_sessions::{
        AttachSessionParams, CreateProposalAndApprovalParams, CreateSessionParams,
    };
    use tsf_bin::ui::console_routes::{
        ApprovalExecutionContext, ApprovalExecutionOutcome, ApprovalOperationExecutor,
        DefaultApprovalOperationExecutor, OnboardingDryRunCheckReceipt,
        compute_enrollment_policy_revision, render_projects_toml_canonical_diff,
        write_onboarding_dry_run_check_receipt,
    };
    use tsf_policy::config::{ProjectTestFlightConfig, ProjectsConfig};
    use tsf_policy::console_contracts::{
        AttachmentMode, ProposalKind, ProposalOrigin, RequiredAuthority, SessionExecutionMode,
        SessionProfile,
    };

    let TestHarness { tmp, state, .. } = build_test_harness();
    let router = build_local_helper_router(
        state.clone(),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let draft_sha = sha256_hex(draft_toml.as_bytes());
    write_onboarding_dry_run_check_receipt(
        tmp.path(),
        &OnboardingDryRunCheckReceipt {
            repo: "mikeacjones/sample-rust".into(),
            base_sha: POST_MERGE_SHA.into(),
            repo_toml_sha256: draft_sha,
            pool: "linux-standard".into(),
            runner_isolation: "disposable_runner".into(),
            preflight_passed: true,
            checks_passed: true,
            passed_checks: vec!["fmt".into(), "clippy".into(), "test".into()],
            completed_at_ms: 1_750_000_000_000,
            attempt_generation: 0,
            requires_v2_receipt: false,
        },
    )
    .unwrap();

    // Case 1: `testflight.signing_user = "root"`
    let mut root_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 25);
    root_entry.testflight = Some(
        serde_json::from_value::<ProjectTestFlightConfig>(json!({
            "enabled": true,
            "signing_user": "root",
            "team_id": "TEAM123456",
            "asc_app_id": "1234567890",
            "bundle_id": "com.acme.Sample",
            "scheme": "Sample",
            "internal_group_ids": ["grp-1"],
            "profiles": { "com.acme.Sample": "Sample_AppStore" },
            "signing_keychain_path": "/Users/root/Library/Keychains/signing.keychain-db",
        }))
        .unwrap(),
    );

    // Case 2: Legacy non-reverse-DNS profile key `"SampleApp"`
    let mut legacy_key_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 25);
    legacy_key_entry.testflight = Some(
        serde_json::from_value::<ProjectTestFlightConfig>(json!({
            "enabled": true,
            "signing_user": "tsf-signer",
            "team_id": "TEAM123456",
            "asc_app_id": "1234567890",
            "bundle_id": "com.acme.Sample",
            "scheme": "Sample",
            "internal_group_ids": ["grp-1"],
            "profiles": { "SampleApp": "Sample_AppStore" },
            "signing_keychain_path": "/Users/tsf-signer/Library/Keychains/tsf-signing.keychain-db",
        }))
        .unwrap(),
    );

    // Case 3: Operator `login.keychain-db` path
    let mut login_kc_entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 25);
    login_kc_entry.testflight = Some(
        serde_json::from_value::<ProjectTestFlightConfig>(json!({
            "enabled": true,
            "signing_user": "tsf-signer",
            "team_id": "TEAM123456",
            "asc_app_id": "1234567890",
            "bundle_id": "com.acme.Sample",
            "scheme": "Sample",
            "internal_group_ids": ["grp-1"],
            "profiles": { "com.acme.Sample": "Sample_AppStore" },
            "signing_keychain_path": "/Users/tsf-signer/Library/Keychains/login.keychain-db",
        }))
        .unwrap(),
    );

    for (label, bad_entry) in [
        ("signing_user=root", &root_entry),
        ("legacy_profile_key", &legacy_key_entry),
        ("login_keychain_db", &login_kc_entry),
    ] {
        // (a) Rejected at proposal creation (`POST /local/v1/onboarding/enroll`)!
        let (status, body) = post_local_json(
            &router,
            "/local/v1/onboarding/enroll",
            &json!({
                "repo": "mikeacjones/sample-rust",
                "enrolled_base_sha": POST_MERGE_SHA,
                "project_entry": bad_entry,
            }),
            Some(&format!("idemp-r9-p1-5-prop-{label}")),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "P1 #5 ({label}): proposal creation MUST reject invalid TestFlight with 400: {body}"
        );
        assert_eq!(body["code"], "onboarding_validation_failed");

        // (b) Rejected at execution time even if an approval manifest was constructed directly!
        let caller = AuthenticatedCaller::local_uds();
        let now_ms = 1_750_000_000_000i64;
        let canonical_payload = serde_json::to_string(
            &tsf_adapters::ledger_sessions::scrub_json_value(&serde_json::to_value(bad_entry).unwrap()),
        )
        .unwrap();
        let after_toml = (ProjectsConfig {
            version: 1,
            projects: vec![bad_entry.clone()],
        })
        .to_toml_string()
        .unwrap();
        let diff = render_projects_toml_canonical_diff("", &after_toml);
        let policy_rev = compute_enrollment_policy_revision(bad_entry, &BTreeMap::new());
        let manifest = {
            let guard = state.ledger.lock().unwrap();
            let (sess, _) = guard
                .create_interactive_session(&CreateSessionParams {
                    profile: SessionProfile::RepoOnboarding,
                    project_id: None,
                    repo: Some("mikeacjones/sample-rust".into()),
                    workitem_id: None,
                    pinned_sha: Some(POST_MERGE_SHA.into()),
                    harness: None,
                    adapter_mode: "deterministic_wizard".into(),
                    execution_mode: SessionExecutionMode::DeterministicLocal,
                    title: format!("exec-{label}"),
                    created_by_device: caller.device_id.clone(),
                    caller_authority: caller.authority,
                    idempotency_key: Some(format!("sess-r9-p1-5-{label}")),
                    now_ms,
                })
                .unwrap();
            guard
                .attach_session(&AttachSessionParams {
                    session_id: sess.session_id.clone(),
                    device_id: caller.device_id.clone(),
                    mode: AttachmentMode::Writer,
                    takeover: true,
                    expected_writer_revision: None,
                    caller_authority: caller.authority,
                    now_ms,
                })
                .unwrap();
            let (_prop, manifest) = guard
                .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                    session_id: sess.session_id,
                    turn_id: None,
                    origin: ProposalOrigin::DeterministicWizard,
                    proposal_kind: ProposalKind::ConfigChange,
                    operation: "onboarding.enroll".into(),
                    target: format!("{}:mikeacjones/sample-rust", bad_entry.project_id),
                    base_sha: Some(POST_MERGE_SHA.into()),
                    diff_text: Some(diff),
                    canonical_payload: canonical_payload.clone(),
                    validation_evidence_sha256: Some("a".repeat(64)),
                    registry_revision: Some(tsf_adapters::crypto::projects_registry_revision(None)),
                    policy_revision: Some(policy_rev),
                    summary: format!("Bad TF {label}"),
                    authorized_principal: caller.principal(),
                    required_authority: RequiredAuthority::LocalUds,
                    now_ms,
                })
                .unwrap();
            manifest
        };
        let executor = DefaultApprovalOperationExecutor;
        let outcome = executor
            .execute(ApprovalExecutionContext {
                state: &state,
                caller: &caller,
                operation_id: &format!("op-r9-p1-5-{label}"),
                manifest: &manifest,
                canonical_payload: &canonical_payload,
            })
            .await;
        assert!(
            matches!(outcome, ApprovalExecutionOutcome::Failed { ref reason } if reason.contains("testflight validation failed")),
            "P1 #5 ({label}): execution MUST fail closed on invalid TestFlight, got: {outcome:?}"
        );
    }
    assert!(
        !tmp.path().join("projects.toml").exists(),
        "projects.toml MUST remain untouched after rejected TestFlight enrollments"
    );
}

#[test]
fn round9_p1_6_macos_tart_dry_run_enforces_gate0_zero_apple_certs_before_repo_commands() {
    use tsf_bin::ui::onboarding_routes::run_macos_tart_dry_run_steps;

    let repo_cfg = RepoConfig::from_toml_str(
        r#"version = 1

[runner]
pool = "macos-xcode"
timeout_minutes = 15

[git]
base_branch = "main"
branch_prefix = "tsf/"

[preflight]
commands = ["echo UNTRUSTED_PREFLIGHT"]

[[checks]]
name = "unit"
cmd = "echo UNTRUSTED_CHECK"
tier = "hermetic"
"#,
    )
    .unwrap();

    // Case A: An Apple signing identity exists inside the Tart VM -> Gate-0 MUST abort BEFORE
    // executing ANY repo-controlled `[preflight]` or `[[checks]]` command!
    let mut cmds_when_cert_present = Vec::new();
    let err = run_macos_tart_dry_run_steps(&repo_cfg, |script| {
        cmds_when_cert_present.push(script.to_string());
        if script.contains("security find-identity") {
            Ok((
                0,
                "  1) AABBCCDDEEFF00112233445566778899AABBCCDD \"Apple Distribution: Evil (TEAM123)\"\n     1 valid identities found\n".into(),
                10,
            ))
        } else {
            Ok((0, "ran".into(), 5))
        }
    })
    .expect_err("Gate-0 MUST fail closed when an Apple signing identity is present");
    assert!(
        err.contains("Gate-0") && err.contains("zero-Apple-certs"),
        "expected Gate-0 zero-Apple-certs error, got: {err}"
    );
    assert_eq!(
        cmds_when_cert_present,
        vec!["security find-identity -v -p codesigning".to_string()],
        "P1 #6: ZERO untrusted repo preflight/check commands may run when Gate-0 fails!"
    );

    // Case B: `0 valid identities found` -> Gate-0 runs FIRST, then preflight, then checks!
    let mut cmds_when_clean = Vec::new();
    let out = run_macos_tart_dry_run_steps(&repo_cfg, |script| {
        cmds_when_clean.push(script.to_string());
        if script.contains("security find-identity") {
            Ok((0, "     0 valid identities found\n".into(), 10))
        } else {
            Ok((0, "ok".into(), 5))
        }
    })
    .expect("clean VM with 0 identities passes Gate-0 and runs checks");
    assert!(out.preflight_passed);
    assert!(out.checks_passed);
    assert_eq!(
        cmds_when_clean,
        vec![
            "security find-identity -v -p codesigning".to_string(),
            "echo UNTRUSTED_PREFLIGHT".to_string(),
            "echo UNTRUSTED_CHECK".to_string(),
        ]
    );
}

#[tokio::test]
async fn round9_p1_7_preflight_commands_run_independently_so_exit_0_cannot_skip_false() {
    use tsf_bin::ui::onboarding_routes::LiveDisposableOnboardingDryRunExecutor;

    let tmp = TempDir::new().unwrap();
    // Create a local bare git remote with a commit so `prepare_pinned_scratch_checkout` succeeds!
    let bare_repo = tmp.path().join("remote.git");
    let seed_repo = tmp.path().join("seed");
    fs::create_dir_all(&seed_repo).unwrap();
    let run_git = |dir: &Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    std::process::Command::new("git")
        .args(["init", "--bare", bare_repo.to_str().unwrap()])
        .status()
        .unwrap();
    run_git(&seed_repo, &["init", "-b", "main"]);
    fs::write(seed_repo.join("README.md"), "hello\n").unwrap();
    run_git(&seed_repo, &["add", "README.md"]);
    run_git(
        &seed_repo,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-m",
            "init",
        ],
    );
    let base_sha = run_git(&seed_repo, &["rev-parse", "HEAD"]);
    run_git(
        &seed_repo,
        &["remote", "add", "origin", bare_repo.to_str().unwrap()],
    );
    run_git(&seed_repo, &["push", "-u", "origin", "main"]);

    // Fake `docker` CLI speaking the `DockerRunnerBackend` protocol and executing each
    // `docker exec ... sh -c <script>` command in its own real shell invocation!
    let fake_docker = tmp.path().join("fake-docker-exec.sh");
    write_runner_backend_fake_docker(&fake_docker, None, "exec \"$SH_BIN\" \"$SH_FLAG\" \"$SCRIPT\"");

    let live_exec = Arc::new(LiveDisposableOnboardingDryRunExecutor {
        docker_bin: fake_docker,
        remote_url_override: Some(bare_repo.display().to_string()),
        ..Default::default()
    });

    let ledger = RunsLedger::open_in_memory().unwrap();
    let projects = Arc::new(StaticProjectsProvider::new(ProjectsConfig {
        version: 1,
        projects: vec![],
    }));
    let secrets = Arc::new(InMemorySecretStore::new());
    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::new(Mutex::new(ledger)),
            projects,
            secret_store: secrets,
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 25,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(tmp.path().to_path_buf())
        .with_onboarding_dry_run_executor(live_exec),
    );
    let router = build_local_helper_router(state, Zeroizing::new(TEST_CAPABILITY.to_string()));

    let tsf_toml = r#"version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 15

[git]
base_branch = "main"
branch_prefix = "tsf/"

[preflight]
commands = ["exit 0", "false"]

[[checks]]
name = "unit"
cmd = "true"
tier = "hermetic"
"#;

    let (status, body) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "acme/preflight-test",
            "base_sha": base_sha,
            "tsf_toml": tsf_toml,
        }),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["passed"], false,
        "P1 #7: `preflight.commands = [\"exit 0\", \"false\"]` MUST FAIL dry-run: {body}"
    );
    assert_eq!(body["preflight_passed"], false, "{body}");
    assert_eq!(body["receipt_written"], false, "{body}");
    let receipt_path = tmp
        .path()
        .join("onboarding-dry-run")
        .join(format!("acme__preflight-test__{base_sha}.json"));
    assert!(
        !receipt_path.exists(),
        "P1 #7: failed preflight MUST NOT write a passing receipt!"
    );
}

#[tokio::test]
async fn round9_p2_8_failed_dry_run_rerun_invalidates_stale_passing_receipt() {
    use tsf_bin::ui::console_routes::{
        HostOnboardingDryRunCheckVerifier, OnboardingDryRunCheckVerifier,
    };

    let TestHarness {
        tmp,
        state,
        dry_run,
        ..
    } = build_test_harness();
    let router = build_local_helper_router(state, Zeroizing::new(TEST_CAPABILITY.to_string()));
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let draft_sha = sha256_hex(draft_toml.as_bytes());
    let repo_cfg = RepoConfig::from_toml_str(&draft_toml).unwrap();

    // 1. First dry-run passes and persists receipt on disk.
    let (status1, body1) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
        }),
        None,
    )
    .await;
    assert_eq!(status1, StatusCode::OK, "{body1}");
    assert_eq!(body1["passed"], true);
    assert_eq!(body1["receipt_written"], true);
    let receipt_path = tmp
        .path()
        .join("onboarding-dry-run")
        .join(format!("mikeacjones__sample-rust__{INITIAL_PINNED_SHA}.json"));
    assert!(receipt_path.is_file(), "initial passing receipt must exist");

    // 2. Subsequent dry-run rerun on the exact same `(repo, base_sha, tsf_toml_sha256)` FAILS ->
    //    MUST delete the stale passing receipt so subsequent approvals cannot reuse it!
    dry_run.set_behavior(MockDryRunBehavior {
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: false,
        output: "unit test regressed".into(),
    });
    let (status2, body2) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
        }),
        None,
    )
    .await;
    assert_eq!(status2, StatusCode::OK, "{body2}");
    assert_eq!(body2["passed"], false);
    assert_eq!(body2["receipt_written"], false);
    assert!(
        !receipt_path.exists(),
        "P2 #8: failed dry-run rerun MUST delete stale passing receipt on disk!"
    );
    assert!(
        HostOnboardingDryRunCheckVerifier
            .verify_dry_run_checks(
                tmp.path(),
                "mikeacjones",
                "sample-rust",
                INITIAL_PINNED_SHA,
                &draft_sha,
                &repo_cfg,
            )
            .is_err(),
        "HostOnboardingDryRunCheckVerifier MUST fail closed after stale receipt invalidation"
    );
}

#[tokio::test]
async fn round9_p2_9_agent_mcp_onboarding_enroll_executes_cleanly_through_default_executor() {
    use tsf_adapters::ledger_sessions::{
        AttachSessionParams, CreateSessionParams, SubmitTurnParams,
    };
    use tsf_adapters::mcp_session::{
        McpSessionContext, McpSessionServer, TOOL_SESSION_PROPOSE_ACTION,
    };
    use tsf_bin::ui::console_routes::{
        OnboardingDryRunCheckReceipt, write_onboarding_dry_run_check_receipt,
    };
    use tsf_policy::console_contracts::{
        AttachmentMode, SessionExecutionMode, SessionProfile,
    };

    let TestHarness { tmp, state, reconciler, .. } = build_test_harness();
    let workspace = tmp.path().join("agent-workspace");
    fs::create_dir_all(&workspace).unwrap();
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    fs::write(workspace.join(".tsf.toml"), &draft_toml).unwrap();
    let pinned_ws = tsf_adapters::mcp_session::onboarding_pinned_workspace_dir(
        tmp.path(),
        "mikeacjones",
        "sample-rust",
        POST_MERGE_SHA,
    )
    .unwrap();
    fs::create_dir_all(&pinned_ws).unwrap();
    fs::write(pinned_ws.join(".tsf.toml"), &draft_toml).unwrap();
    let draft_sha = sha256_hex(draft_toml.as_bytes());
    let parsed_draft_cfg = RepoConfig::from_toml_str(&draft_toml).unwrap();
    let passed_checks: Vec<String> = parsed_draft_cfg
        .checks
        .iter()
        .map(|c| c.name.clone())
        .collect();
    write_onboarding_dry_run_check_receipt(
        tmp.path(),
        &OnboardingDryRunCheckReceipt {
            repo: "mikeacjones/sample-rust".into(),
            base_sha: POST_MERGE_SHA.into(),
            repo_toml_sha256: draft_sha,
            pool: parsed_draft_cfg.runner.pool.as_str().into(),
            runner_isolation: "disposable_runner".into(),
            preflight_passed: true,
            checks_passed: true,
            passed_checks,
            completed_at_ms: 1_750_000_000_000,
            attempt_generation: 0,
            requires_v2_receipt: false,
        },
    )
    .unwrap();

    let caller = AuthenticatedCaller::local_uds();
    let now_ms = tsf_adapters::time::current_unix_ms();
    let (sid, tid, writer_rev) = {
        let guard = state.ledger.lock().unwrap();
        let (sess, _) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(POST_MERGE_SHA.into()),
                harness: Some("agy".into()),
                adapter_mode: "disposable_runner".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Agent enroll e2e".into(),
                created_by_device: caller.device_id.clone(),
                caller_authority: caller.authority,
                idempotency_key: Some("sess-r9-p2-9-e2e".into()),
                now_ms,
            })
            .unwrap();
        let att = guard
            .attach_session(&AttachSessionParams {
                session_id: sess.session_id.clone(),
                device_id: caller.device_id.clone(),
                mode: AttachmentMode::Writer,
                takeover: true,
                expected_writer_revision: None,
                caller_authority: caller.authority,
                now_ms,
            })
            .unwrap();
        let turn = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: caller.device_id.clone(),
                writer_revision: att.writer_revision,
                prompt: "Enroll sample-rust".into(),
                harness: "agy".into(),
                model: None,
                idempotency_key: "turn-r9-p2-9-e2e".into(),
                now_ms,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &sess.session_id,
                &turn.turn_id,
                "agy",
                None,
                "stream_json",
                None,
                false,
                None,
                now_ms,
            )
            .unwrap();
        (sess.session_id, turn.turn_id, att.writer_revision)
    };

    struct HarnessRulesetsPreviewProvider {
        reconciler: Arc<RecordingRulesetReconciler>,
    }
    impl tsf_adapters::mcp_session::OnboardingRulesetsPreviewProvider for HarnessRulesetsPreviewProvider {
        fn preview_rulesets(
            &self,
            entry: &tsf_policy::config::ProjectEntry,
            app_ids_by_owner: &std::collections::BTreeMap<String, u64>,
        ) -> Result<Vec<tsf_adapters::gh_rulesets::RepoProtectionReport>, String> {
            tsf_bin::ui::console_routes::preview_onboarding_rulesets(
                entry,
                self.reconciler.as_ref(),
                app_ids_by_owner,
            )
            .map_err(|errs| errs.join("; "))
        }
    }

    let ctx = McpSessionContext::new(&sid, SessionProfile::RepoOnboarding, caller.principal())
        .with_turn_id(&tid)
        .with_repo("mikeacjones/sample-rust")
        .with_workspace_root(&workspace)
        .with_state_dir(tmp.path());
    let server = McpSessionServer::new(ctx, Arc::clone(&state.ledger))
        .with_rulesets_preview_provider(Arc::new(HarnessRulesetsPreviewProvider {
            reconciler: Arc::clone(&reconciler),
        }));
    let entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 25);

    let req_line = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": TOOL_SESSION_PROPOSE_ACTION,
            "arguments": {
                "proposal_kind": "config_change",
                "operation": "onboarding.enroll",
                "target": "mikeacjones/sample-rust:projects.toml",
                "base_sha": POST_MERGE_SHA,
                "summary": "Enroll sample-rust from agent session",
                "canonical_payload": entry,
            }
        }
    });
    let mut out_buf = Vec::new();
    let in_bytes = format!("{req_line}\n").into_bytes();
    server
        .serve_stdio(in_bytes.as_slice(), &mut out_buf)
        .await
        .unwrap();
    let resp_val: Value = serde_json::from_slice(&out_buf).unwrap();
    assert_eq!(
        resp_val["result"]["structuredContent"]["status"], "pending_operator_approval",
        "agent MCP onboarding.enroll proposal MUST succeed: {resp_val}"
    );

    let manifest = {
        let guard = state.ledger.lock().unwrap();
        let approvals = guard.list_session_approvals(&sid, true).unwrap();
        assert_eq!(approvals.len(), 1);
        approvals[0].clone()
    };

    // Approve & execute the agent-generated enrollment approval through `DefaultApprovalOperationExecutor`!
    let router = build_local_helper_router(
        state.clone(),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let (exec_status, exec_body) = post_local_json(
        &router,
        &format!("/local/v1/sessions/{sid}/approvals/{}", manifest.approval_id),
        &approve_body_for_rev(&manifest, writer_rev),
        Some("idemp-r9-p2-9-exec"),
    )
    .await;
    assert_eq!(exec_status, StatusCode::OK, "{exec_body}");
    assert_eq!(
        exec_body["status"], "executed",
        "P2 #9: agent MCP onboarding.enroll MUST execute cleanly through DefaultApprovalOperationExecutor: {exec_body}"
    );
    let projects_raw = fs::read_to_string(tmp.path().join("projects.toml")).unwrap();
    assert!(projects_raw.contains("project_id = \"sample-rust\""));
}

#[test]
fn round9_p2_11_reconcile_surfaces_branch_only_push_and_closed_pr_diagnostics() {
    use tsf_bin::ui::console_routes::{
        ApprovalReconciliationOutcome, DefaultApprovalOperationExecutor,
    };
    use tsf_bin::ui::onboarding_routes::generate_config_pr_branch_name;
    use tsf_policy::console_contracts::{ApprovalManifest, RequiredAuthority};

    let tmp = TempDir::new().unwrap();
    let op_id = "op_r9_p2_11_branch";
    let expected_branch = generate_config_pr_branch_name("onboarding.open_config_pr", op_id);
    let tsf_toml = synthesize_draft_tsf_toml("main", &["rust".into()]);
    let payload_val = json!({
        "repo": "mikeacjones/sample-rust",
        "default_branch": "main",
        "base_sha": INITIAL_PINNED_SHA,
        "tsf_toml": tsf_toml,
    });
    let canonical_payload = serde_json::to_string(&payload_val).unwrap();
    let diff = render_file_canonical_diff(".tsf.toml", None, &tsf_toml);
    let manifest = ApprovalManifest {
        approval_id: "apr_r9_p2_11".into(),
        proposal_id: "prop_r9_p2_11".into(),
        session_id: "sess_r9_p2_11".into(),
        operation: "onboarding.open_config_pr".into(),
        target: "mikeacjones/sample-rust@main".into(),
        nonce: "nonce_r9_p2_11".into(),
        base_sha: Some(INITIAL_PINNED_SHA.into()),
        diff_sha256: sha256_hex(diff.as_bytes()),
        payload_sha256: sha256_hex(canonical_payload.as_bytes()),
        validation_evidence_sha256: Some("a".repeat(64)),
        registry_revision: None,
        policy_revision: Some("sha256:pol".into()),
        authorized_principal: "device:dev_local_uds".into(),
        required_authority: RequiredAuthority::LocalUds,
        expires_at_ms: 9_999_999_999_999,
        status: tsf_policy::console_contracts::ApprovalStatus::ApprovedExecuting,
    };

    // Case A1: Crash between `git push` and `gh pr create` where remote commit cannot be verified
    //          -> MUST explicitly instruct operator to verify remote commit BEFORE deleting/opening PR!
    let gh_branch_unverified = tmp.path().join("fake-gh-branch-unverified.sh");
    write_executable_script(
        &gh_branch_unverified,
        &format!(
            r#"#!/bin/sh
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
    echo '[]'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/sample-rust/git/ref/heads/{expected_branch}" ]; then
    echo '{{"ref":"refs/heads/{expected_branch}","object":{{"sha":"{MOCK_PR_HEAD_SHA}"}}}}'
    exit 0
fi
exit 1
"#
        ),
    );
    let outcome_branch_unverified =
        DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
            op_id,
            &manifest,
            &canonical_payload,
            Some(tmp.path()),
            Some(&gh_branch_unverified),
        );
    match outcome_branch_unverified {
        ApprovalReconciliationOutcome::StillUncertain { diagnostic } => {
            assert!(
                diagnostic.contains(&format!(
                    "unverified remote commit on branch '{expected_branch}' — inspect manually before opening PR or deleting"
                )) && !diagnostic.contains("safe to open PR or delete branch"),
                "P2 #8: unverified remote branch commit MUST NOT blindly suggest deletion, got: {diagnostic}"
            );
        }
        other => panic!("expected StillUncertain for unverified branch-only push, got: {other:?}"),
    }

    // Case A1b (P2 #8): Remote branch commit has matching `Operation-Id` trailer AND single parent
    //           `base_sha`, BUT tampered file content (does NOT match `manifest.diff_sha256`) ->
    //           MUST STILL return unverified manual-inspection diagnostic and NEVER recommend deletion!
    let gh_branch_tampered = tmp.path().join("fake-gh-branch-tampered.sh");
    write_executable_script(
        &gh_branch_tampered,
        &format!(
            r#"#!/bin/sh
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
    echo '[]'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/sample-rust/git/ref/heads/{expected_branch}" ]; then
    echo '{{"ref":"refs/heads/{expected_branch}","object":{{"sha":"{MOCK_PR_HEAD_SHA}"}}}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/sample-rust/commits/{MOCK_PR_HEAD_SHA}" ]; then
    printf '%s\n' '{{"sha":"{MOCK_PR_HEAD_SHA}","commit":{{"message":"chore(tsf): onboard\n\nOperation-Id: {op_id}"}},"parents":[{{"sha":"{INITIAL_PINNED_SHA}"}}],"files":[{{"filename":".tsf.toml","status":"added"}}]}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/sample-rust/git/trees/{MOCK_PR_HEAD_SHA}?recursive=1" ]; then
    echo '{{"truncated":false,"tree":[{{"path":".tsf.toml","type":"blob","mode":"100644","sha":"1111111111111111111111111111111111111111"}}]}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/sample-rust/git/trees/{INITIAL_PINNED_SHA}?recursive=1" ]; then
    echo '{{"truncated":false,"tree":[]}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "-H" ]; then
    echo 'version = 1 # TAMPERED CONTENT'
    exit 0
fi
exit 1
"#
        ),
    );
    let outcome_branch_tampered =
        DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
            op_id,
            &manifest,
            &canonical_payload,
            Some(tmp.path()),
            Some(&gh_branch_tampered),
        );
    match outcome_branch_tampered {
        ApprovalReconciliationOutcome::StillUncertain { diagnostic } => {
            assert!(
                diagnostic.contains(&format!(
                    "unverified remote commit on branch '{expected_branch}' — inspect manually before opening PR or deleting"
                )) && !diagnostic.contains("safe to open PR or delete branch"),
                "P2 #8: branch commit with matching trailer/parent but mismatched diff MUST NOT suggest deletion, got: {diagnostic}"
            );
        }
        other => panic!("expected StillUncertain for tampered branch-only push, got: {other:?}"),
    }

    // Case A2 (P2 #8): Remote branch commit matches `Operation-Id` trailer, single parent `base_sha`,
    //          exact changed files, non-truncated `100644` blob tree, AND exact `manifest.diff_sha256`
    //          -> surfaces verified ownership & diff_sha256 diagnostic!
    let tsf_toml_file = tmp.path().join("approved-tsf.toml");
    fs::write(&tsf_toml_file, &tsf_toml).unwrap();
    let gh_branch_verified = tmp.path().join("fake-gh-branch-verified.sh");
    write_executable_script(
        &gh_branch_verified,
        &format!(
            r#"#!/bin/sh
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
    echo '[]'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/sample-rust/git/ref/heads/{expected_branch}" ]; then
    echo '{{"ref":"refs/heads/{expected_branch}","object":{{"sha":"{MOCK_PR_HEAD_SHA}"}}}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/sample-rust/commits/{MOCK_PR_HEAD_SHA}" ]; then
    printf '%s\n' '{{"sha":"{MOCK_PR_HEAD_SHA}","commit":{{"message":"chore(tsf): onboard\n\nOperation-Id: {op_id}"}},"parents":[{{"sha":"{INITIAL_PINNED_SHA}"}}],"files":[{{"filename":".tsf.toml","status":"added"}}]}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/sample-rust/git/trees/{MOCK_PR_HEAD_SHA}?recursive=1" ]; then
    echo '{{"truncated":false,"tree":[{{"path":".tsf.toml","type":"blob","mode":"100644","sha":"1111111111111111111111111111111111111111"}}]}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/sample-rust/git/trees/{INITIAL_PINNED_SHA}?recursive=1" ]; then
    echo '{{"truncated":false,"tree":[]}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "-H" ] && [ "$4" = "repos/mikeacjones/sample-rust/contents/.tsf.toml?ref={MOCK_PR_HEAD_SHA}" ]; then
    cat '{}'
    exit 0
fi
exit 1
"#,
            tsf_toml_file.display()
        ),
    );
    let outcome_branch_verified =
        DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
            op_id,
            &manifest,
            &canonical_payload,
            Some(tmp.path()),
            Some(&gh_branch_verified),
        );
    match outcome_branch_verified {
        ApprovalReconciliationOutcome::StillUncertain { diagnostic } => {
            assert!(
                diagnostic.contains(&format!("verified Operation-Id={op_id}"))
                    && diagnostic.contains(&format!("diff_sha256={}", manifest.diff_sha256))
                    && diagnostic.contains("safe to open PR or delete branch"),
                "P2 #8: fully diff-verified remote branch commit should confirm ownership & diff_sha256, got: {diagnostic}"
            );
        }
        other => panic!("expected StillUncertain for verified branch-only push, got: {other:?}"),
    }

    // Case B: A CLOSED PR exists on `<expected_branch>` -> surfaced explicitly in StillUncertain!
    let gh_closed_pr = tmp.path().join("fake-gh-closed-pr.sh");
    write_executable_script(
        &gh_closed_pr,
        &format!(
            r#"#!/bin/sh
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
    echo '[{{"number":77,"url":"https://github.com/mikeacjones/sample-rust/pull/77","state":"CLOSED","headRefName":"{expected_branch}","baseRefName":"main","headRefOid":"{MOCK_PR_HEAD_SHA}","body":"Operation-Id: {op_id}","changedFiles":1}}]'
    exit 0
fi
exit 1
"#
        ),
    );
    let outcome_closed = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        op_id,
        &manifest,
        &canonical_payload,
        Some(tmp.path()),
        Some(&gh_closed_pr),
    );
    match outcome_closed {
        ApprovalReconciliationOutcome::StillUncertain { diagnostic } => {
            assert!(
                diagnostic.contains("closed PR")
                    && diagnostic.contains("PR #77")
                    && diagnostic.contains(&expected_branch),
                "P2 #11: expected explicit closed-PR diagnostic, got: {diagnostic}"
            );
        }
        other => panic!("expected StillUncertain for closed PR, got: {other:?}"),
    }
}

#[tokio::test]
async fn final_p1_1_changed_github_rulesets_between_mcp_enroll_and_execution_fails_closed() {
    use tsf_adapters::ledger_sessions::{
        AttachSessionParams, CreateSessionParams, SubmitTurnParams,
    };
    use tsf_adapters::mcp_session::{
        McpSessionContext, McpSessionServer, OnboardingRulesetsPreviewProvider,
        TOOL_SESSION_PROPOSE_ACTION,
    };
    use tsf_bin::ui::console_routes::{
        OnboardingDryRunCheckReceipt, write_onboarding_dry_run_check_receipt,
    };
    use tsf_policy::console_contracts::{AttachmentMode, SessionExecutionMode, SessionProfile};

    struct ToggleRulesetReconciler {
        action: Mutex<String>,
        live_calls: Mutex<usize>,
    }

    impl RulesetProtectionReconciler for ToggleRulesetReconciler {
        fn reconcile_protections(
            &self,
            req: &ReconcileRepoProtectionsRequest,
        ) -> Result<RepoProtectionReport, String> {
            if !req.dry_run {
                *self.live_calls.lock().unwrap() += 1;
            }
            let action = self.action.lock().unwrap().clone();
            Ok(RepoProtectionReport {
                repo: format!("{}/{}", req.owner, req.repo),
                role: req.role,
                dry_run: req.dry_run,
                default_branch: RulesetReconcileOutcome {
                    name: "tsf-default-branch".into(),
                    action,
                    ruleset_id: Some(101),
                    applied: !req.dry_run,
                },
                immutable_tags: RulesetReconcileOutcome {
                    name: "tsf-immutable-tags".into(),
                    action: "unchanged".into(),
                    ruleset_id: Some(102),
                    applied: !req.dry_run,
                },
                immutable_releases: ImmutableReleasesOutcome {
                    action: "already_enabled".into(),
                    applied: !req.dry_run,
                },
            })
        }
    }

    struct TogglePreviewProvider {
        reconciler: Arc<ToggleRulesetReconciler>,
    }

    impl OnboardingRulesetsPreviewProvider for TogglePreviewProvider {
        fn preview_rulesets(
            &self,
            entry: &tsf_policy::config::ProjectEntry,
            app_ids_by_owner: &std::collections::BTreeMap<String, u64>,
        ) -> Result<Vec<RepoProtectionReport>, String> {
            tsf_bin::ui::console_routes::preview_onboarding_rulesets(
                entry,
                self.reconciler.as_ref(),
                app_ids_by_owner,
            )
            .map_err(|errs| errs.join("; "))
        }
    }

    let tmp = TempDir::new().unwrap();
    let ledger = RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap();
    let reconciler = Arc::new(ToggleRulesetReconciler {
        action: Mutex::new("create".to_string()),
        live_calls: Mutex::new(0),
    });
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".into()]);
    let head_verifier = Arc::new(MockRepoHeadVerifier::new(POST_MERGE_SHA, &draft_toml));

    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::new(Mutex::new(ledger)),
            projects: Arc::new(StaticProjectsProvider::new(ProjectsConfig {
                version: 1,
                projects: Vec::new(),
            })),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 25,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(tmp.path().to_path_buf())
        .with_dry_run_check_verifier(Arc::new(
            HostOnboardingDryRunCheckVerifier::with_static_platforms(vec![
                mock_studio_linux_base_descriptor(),
            ]),
        ))
        .with_ruleset_reconciler(reconciler.clone())
        .with_repo_head_verifier(head_verifier),
    );

    let workspace = tmp.path().join("mcp-p1-1-ws");
    fs::create_dir_all(&workspace).unwrap();
    fs::write(workspace.join(".tsf.toml"), &draft_toml).unwrap();
    let pinned_ws = tsf_adapters::mcp_session::onboarding_pinned_workspace_dir(
        tmp.path(),
        "mikeacjones",
        "sample-rust",
        POST_MERGE_SHA,
    )
    .unwrap();
    fs::create_dir_all(&pinned_ws).unwrap();
    fs::write(pinned_ws.join(".tsf.toml"), &draft_toml).unwrap();
    let tsf_sha = sha256_hex(draft_toml.as_bytes());
    let parsed_cfg = RepoConfig::from_toml_str(&draft_toml).unwrap();
    let passed_checks: Vec<String> = parsed_cfg.checks.iter().map(|c| c.name.clone()).collect();
    let receipt = OnboardingDryRunCheckReceipt {
        repo: "mikeacjones/sample-rust".into(),
        base_sha: POST_MERGE_SHA.into(),
        repo_toml_sha256: tsf_sha,
        pool: parsed_cfg.runner.pool.as_str().into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks,
        completed_at_ms: 1_750_000_000_000,
        attempt_generation: 0,
        requires_v2_receipt: false,
    };
    write_onboarding_dry_run_check_receipt(tmp.path(), &receipt).unwrap();

    let caller = AuthenticatedCaller::local_uds();
    let now_ms = tsf_adapters::time::current_unix_ms();
    let (sid, tid, writer_rev) = {
        let guard = state.ledger.lock().unwrap();
        let (sess, _) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(POST_MERGE_SHA.into()),
                harness: Some("agy".into()),
                adapter_mode: "disposable_runner".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Enroll P1 #1".into(),
                created_by_device: caller.device_id.clone(),
                caller_authority: caller.authority,
                idempotency_key: Some("final-p1-1-sess".into()),
                now_ms,
            })
            .unwrap();
        let att = guard
            .attach_session(&AttachSessionParams {
                session_id: sess.session_id.clone(),
                device_id: caller.device_id.clone(),
                mode: AttachmentMode::Writer,
                takeover: true,
                expected_writer_revision: None,
                caller_authority: caller.authority,
                now_ms,
            })
            .unwrap();
        let turn = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: caller.device_id.clone(),
                writer_revision: att.writer_revision,
                prompt: "Enroll".into(),
                harness: "agy".into(),
                model: None,
                idempotency_key: "final-p1-1-turn".into(),
                now_ms,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &sess.session_id,
                &turn.turn_id,
                "agy",
                None,
                "stream_json",
                None,
                false,
                None,
                now_ms,
            )
            .unwrap();
        (sess.session_id, turn.turn_id, att.writer_revision)
    };

    let ctx = McpSessionContext::new(&sid, SessionProfile::RepoOnboarding, caller.principal())
        .with_turn_id(&tid)
        .with_repo("mikeacjones/sample-rust")
        .with_workspace_root(&workspace)
        .with_state_dir(tmp.path());
    let server = McpSessionServer::new(ctx, Arc::clone(&state.ledger))
        .with_rulesets_preview_provider(Arc::new(TogglePreviewProvider {
            reconciler: Arc::clone(&reconciler),
        }));
    let entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 25);

    // 1. Draft MCP `onboarding.enroll` proposal while ruleset preview reports `action = "create"`.
    let req_line = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": TOOL_SESSION_PROPOSE_ACTION,
            "arguments": {
                "proposal_kind": "config_change",
                "operation": "onboarding.enroll",
                "target": "mikeacjones/sample-rust:projects.toml",
                "base_sha": POST_MERGE_SHA,
                "summary": "Enroll sample-rust",
                "canonical_payload": entry,
            }
        }
    });
    let mut out_buf = Vec::new();
    server
        .serve_stdio(format!("{req_line}\n").as_bytes(), &mut out_buf)
        .await
        .unwrap();
    let resp_val: Value = serde_json::from_slice(&out_buf).unwrap();
    assert_eq!(
        resp_val["result"]["structuredContent"]["status"],
        "pending_operator_approval"
    );
    let manifest = {
        let guard = state.ledger.lock().unwrap();
        guard.list_session_approvals(&sid, true).unwrap()[0].clone()
    };

    // 2. MUTATE live GitHub Rulesets state between proposal creation and execution!
    *reconciler.action.lock().unwrap() = "update".to_string();

    // 3. Approval execution MUST FAIL CLOSED on `validation_evidence_sha256` mismatch (no live GitHub mutation, no projects.toml write)!
    let router = build_local_helper_router(
        state.clone(),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let (exec_status, exec_body) = post_local_json(
        &router,
        &format!("/local/v1/sessions/{sid}/approvals/{}", manifest.approval_id),
        &approve_body_for_rev(&manifest, writer_rev),
        Some("idemp-final-p1-1-exec"),
    )
    .await;
    assert_eq!(exec_status, StatusCode::CONFLICT, "{exec_body}");
    assert_eq!(
        exec_body["status"], "failed",
        "P1 #1: changed GitHub Rulesets between MCP enroll proposal and execution MUST fail closed: {exec_body}"
    );
    assert!(
        exec_body["execution_result"]
            .as_str()
            .or_else(|| exec_body["message"].as_str())
            .unwrap_or("")
            .contains("validation_evidence_sha256 mismatch"),
        "expected validation_evidence_sha256 mismatch error, got: {exec_body}"
    );
    assert_eq!(
        *reconciler.live_calls.lock().unwrap(),
        0,
        "live GitHub Rulesets reconciler MUST NOT be invoked after validation evidence drift"
    );
    assert!(
        !tmp.path().join("projects.toml").exists(),
        "projects.toml MUST NOT be written on rulesets drift"
    );
}

#[tokio::test]
async fn final_p2_7_dry_run_invalidates_receipt_before_rerun_and_fails_closed_on_invalidation_error() {
    use std::path::PathBuf;
    use tsf_bin::ui::console_routes::{
        OnboardingDryRunCheckReceipt, write_onboarding_dry_run_check_receipt,
    };

    struct CheckingDryRunExecutor {
        saw_receipt_gone_before_run: Mutex<bool>,
        receipt_path: PathBuf,
        should_error: Mutex<bool>,
    }

    impl OnboardingDryRunExecutor for CheckingDryRunExecutor {
        fn execute_dry_run<'a>(
            &'a self,
            _input: OnboardingDryRunExecutionInput,
        ) -> Pin<Box<dyn Future<Output = Result<OnboardingDryRunExecutionOutput, String>> + Send + 'a>> {
            let exists = self.receipt_path.exists();
            *self.saw_receipt_gone_before_run.lock().unwrap() = !exists;
            let err_mode = *self.should_error.lock().unwrap();
            Box::pin(async move {
                if err_mode {
                    return Err("simulated runner crash".into());
                }
                Ok(OnboardingDryRunExecutionOutput {
                    runner_isolation: "disposable_runner".into(),
                    preflight_passed: true,
                    checks_passed: true,
                    check_results: vec![
                        OnboardingDryRunCheckResult {
                            name: "preflight".into(),
                            kind: "preflight".into(),
                            passed: true,
                            exit_code: 0,
                            duration_ms: 5,
                            output: "ok".into(),
                        },
                        OnboardingDryRunCheckResult {
                            name: "unit".into(),
                            kind: "check".into(),
                            passed: true,
                            exit_code: 0,
                            duration_ms: 10,
                            output: "ok".into(),
                        },
                    ],
                })
            })
        }
    }

    let tmp = TempDir::new().unwrap();
    let ledger = RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap();
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".into()]);
    let tsf_sha = sha256_hex(draft_toml.as_bytes());
    let parsed_cfg = RepoConfig::from_toml_str(&draft_toml).unwrap();
    let passed_checks: Vec<String> = parsed_cfg.checks.iter().map(|c| c.name.clone()).collect();
    let receipt_path = tmp
        .path()
        .join("onboarding-dry-run")
        .join(format!("mikeacjones__sample-rust__{INITIAL_PINNED_SHA}.json"));
    let receipt = OnboardingDryRunCheckReceipt {
        repo: "mikeacjones/sample-rust".into(),
        base_sha: INITIAL_PINNED_SHA.into(),
        repo_toml_sha256: tsf_sha,
        pool: parsed_cfg.runner.pool.as_str().into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks,
        completed_at_ms: 1_750_000_000_000,
        attempt_generation: 0,
        requires_v2_receipt: false,
    };
    write_onboarding_dry_run_check_receipt(tmp.path(), &receipt).unwrap();
    assert!(receipt_path.is_file());

    let exec = Arc::new(CheckingDryRunExecutor {
        saw_receipt_gone_before_run: Mutex::new(false),
        receipt_path: receipt_path.clone(),
        should_error: Mutex::new(true),
    });
    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::new(Mutex::new(ledger)),
            projects: Arc::new(StaticProjectsProvider::new(ProjectsConfig {
                version: 1,
                projects: Vec::new(),
            })),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 25,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(tmp.path().to_path_buf())
        .with_onboarding_dry_run_executor(exec.clone()),
    );
    let router = build_local_helper_router(
        state.clone(),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );

    // 1. Trigger a failing rerun -> receipt MUST ALREADY be deleted BEFORE `execute_dry_run` runs!
    let (status, body) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
        }),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert!(
        *exec.saw_receipt_gone_before_run.lock().unwrap(),
        "P2 #7: prior passing receipt MUST be invalidated BEFORE execute_dry_run starts!"
    );
    assert!(!receipt_path.exists());

    // 2. Replace receipt path with a directory so `read_to_string` fails with a non-NotFound I/O error
    //    -> MUST fail closed with `500 receipt_invalidation_failed` instead of silently discarding!
    fs::create_dir_all(&receipt_path).unwrap();
    let (status_err, body_err) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "base_sha": INITIAL_PINNED_SHA,
            "tsf_toml": draft_toml,
        }),
        None,
    )
    .await;
    assert_eq!(
        status_err,
        StatusCode::INTERNAL_SERVER_ERROR,
        "P2 #7: non-NotFound receipt invalidation failure MUST return 500 fail-closed: {body_err}"
    );
    assert_eq!(body_err["code"], json!("receipt_invalidation_failed"));
}

#[tokio::test]
async fn final_p2_8_startup_reconciliation_persists_still_uncertain_diagnostic_to_ledger() {
    use tsf_adapters::ledger_sessions::{
        AttachSessionParams, ClaimApprovalParams, ClaimedApproval,
        CreateProposalAndApprovalParams, CreateSessionParams,
    };
    use tsf_bin::ui::console_routes::{
        ApprovalExecutionContext, ApprovalExecutionOutcome, ApprovalOperationExecutor,
        ApprovalReconciliationContext, ApprovalReconciliationOutcome,
    };
    use tsf_policy::console_contracts::{
        ApprovalDecision, ApprovalDecisionRequest, ApprovalStatus, AttachmentMode,
        ProposalKind, ProposalOrigin, RequiredAuthority, SessionExecutionMode, SessionProfile,
    };

    struct DiagnosticUncertainExecutor;
    impl ApprovalOperationExecutor for DiagnosticUncertainExecutor {
        fn execute<'a>(
            &'a self,
            _ctx: ApprovalExecutionContext<'a>,
        ) -> Pin<Box<dyn Future<Output = ApprovalExecutionOutcome> + Send + 'a>> {
            Box::pin(async {
                ApprovalExecutionOutcome::Uncertain {
                    reason: "crash".into(),
                }
            })
        }

        fn reconcile_uncertain<'a>(
            &'a self,
            ctx: ApprovalReconciliationContext<'a>,
        ) -> Pin<Box<dyn Future<Output = ApprovalReconciliationOutcome> + Send + 'a>> {
            let op = ctx.operation_id.to_string();
            Box::pin(async move {
                ApprovalReconciliationOutcome::StillUncertain {
                    diagnostic: format!(
                        "closed PR found on branch 'tsf/onboard-test' for op={op} (PR #77) — inspect closed PR"
                    ),
                }
            })
        }
    }

    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap(),
    ));
    let caller = AuthenticatedCaller::local_uds();
    let now_ms = tsf_adapters::time::current_unix_ms();
    let (apr_id, op_id) = {
        let guard = ledger.lock().unwrap();
        let (sess, _) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(INITIAL_PINNED_SHA.into()),
                harness: Some("agy".into()),
                adapter_mode: "disposable_runner".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Startup reconcile diagnostic".into(),
                created_by_device: caller.device_id.clone(),
                caller_authority: caller.authority,
                idempotency_key: Some("p2-8-startup-sess".into()),
                now_ms,
            })
            .unwrap();
        let att = guard
            .attach_session(&AttachSessionParams {
                session_id: sess.session_id.clone(),
                device_id: caller.device_id.clone(),
                mode: AttachmentMode::Writer,
                takeover: true,
                expected_writer_revision: None,
                caller_authority: caller.authority,
                now_ms,
            })
            .unwrap();
        let (_prop, manifest) = guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sess.session_id.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "onboarding.open_config_pr".into(),
                target: "mikeacjones/sample-rust@main".into(),
                base_sha: Some(INITIAL_PINNED_SHA.into()),
                diff_text: Some("+version = 1\n".into()),
                canonical_payload: "{}".into(),
                validation_evidence_sha256: Some("a".repeat(64)),
                registry_revision: None,
                policy_revision: Some("sha256:pol".into()),
                summary: "Open config PR".into(),
                authorized_principal: caller.principal(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms,
            })
            .unwrap();
        let claimed = guard
            .claim_approval_for_execution(&ClaimApprovalParams {
                session_id: sess.session_id.clone(),
                approval_id: manifest.approval_id.clone(),
                decision_idemp_key: "p2-8-startup-claim".into(),
                caller_device_id: caller.device_id.clone(),
                caller_principal: caller.principal(),
                caller_authority: caller.authority,
                request: ApprovalDecisionRequest {
                    decision: ApprovalDecision::Approve,
                    expected_nonce: manifest.nonce.clone(),
                    expected_diff_sha256: manifest.diff_sha256.clone(),
                    expected_base_sha: manifest.base_sha.clone(),
                    expected_validation_evidence_sha256: manifest.validation_evidence_sha256.clone(),
                    expected_registry_revision: manifest.registry_revision.clone(),
                    expected_policy_revision: manifest.policy_revision.clone(),
                    writer_revision: att.writer_revision,
                },
                now_ms,
            })
            .unwrap();
        match claimed {
            ClaimedApproval::Executing {
                record,
                operation_id,
                ..
            } => (record.manifest.approval_id, operation_id),
            other => panic!("expected Executing, got: {other:?}"),
        }
    };

    let state = UiConsoleState::new(UiConsoleConfig {
        ledger: Arc::clone(&ledger),
        projects: Arc::new(StaticProjectsProvider::new(ProjectsConfig {
            version: 1,
            projects: Vec::new(),
        })),
        secret_store: Arc::new(InMemorySecretStore::new()),
        ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".to_string()]).unwrap(),
        quota_reserves: QuotaReserves::default(),
        poll_interval_ms: 25,
        default_long_poll_timeout_ms: 500,
    })
    .with_state_dir(tmp.path().to_path_buf())
    .with_approval_executor(Arc::new(DiagnosticUncertainExecutor));

    let report = state.reconcile_interrupted_approvals().await;
    assert_eq!(report.still_uncertain, 1);

    let persisted = ledger
        .lock()
        .unwrap()
        .get_approval(&apr_id)
        .unwrap()
        .unwrap();
    assert_eq!(persisted.manifest.status, ApprovalStatus::UncertainReconciling);
    let diag = persisted.execution_result.as_deref().unwrap_or("");
    assert!(
        diag.contains("closed PR found") && diag.contains(&op_id) && diag.contains("PR #77"),
        "P2 #8: startup reconciliation MUST persist StillUncertain diagnostic to execution_result, got: {diag:?}"
    );
    // P2 #9 & P2 #10: Prior startup recovery context is preserved AND a structured canonical
    // `approval.resolved` event carrying `reconciliation_diagnostic` is visible via session events!
    assert!(
        diag.contains("prior:") && diag.contains("startup_reconcile:"),
        "P2 #9: expected prior execution_result preserved alongside startup_reconcile diagnostic, got: {diag:?}"
    );
    let events = ledger
        .lock()
        .unwrap()
        .list_session_events_after(&persisted.manifest.session_id, 0, 100)
        .unwrap()
        .events;
    assert!(
        events.iter().any(|e| {
            e.kind == tsf_policy::console_contracts::SessionEventKind::ApprovalResolved
                && e.payload["status"] == "uncertain_reconciling"
                && e.payload["reconciliation_diagnostic"]
                    .as_str()
                    .is_some_and(|d| d.contains("closed PR found") && d.contains("PR #77"))
        }),
        "P2 #10: startup reconciliation MUST emit structured diagnostic event visible in session events: {events:?}"
    );
}

#[tokio::test]
async fn codex_p1_4_console_enrollment_validates_all_companion_working_repos() {
    use tsf_bin::ui::console_routes::{
        ApprovalExecutionContext, ApprovalExecutionOutcome, ApprovalOperationExecutor,
        DefaultApprovalOperationExecutor, OnboardingDryRunCheckReceipt,
        write_onboarding_dry_run_check_receipt,
    };
    use tsf_policy::config::{ProjectRepoEntry, RepoRole};

    struct PerRepoHeadVerifier {
        primary_toml: String,
        companion_result: Mutex<Result<String, String>>,
    }

    impl OnboardingRepoHeadVerifier for PerRepoHeadVerifier {
        fn verify_live_head_and_tsf_toml<'a>(
            &'a self,
            owner: &'a str,
            repo: &'a str,
            _expected_base_sha: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<VerifiedRepoHead, String>> + Send + 'a>> {
            let slug = format!("{owner}/{repo}");
            let res = if slug == "mikeacjones/sample-rust" {
                Ok(self.primary_toml.clone())
            } else {
                self.companion_result.lock().unwrap().clone()
            };
            Box::pin(async move {
                let raw = res?;
                let sha = sha256_hex(raw.as_bytes());
                Ok(VerifiedRepoHead {
                    default_branch: "main".into(),
                    head_sha: INITIAL_PINNED_SHA.into(),
                    tsf_toml_raw: raw,
                    tsf_toml_sha256: sha,
                })
            })
        }
    }

    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let valid_primary_toml = synthesize_draft_tsf_toml("main", &["rust".into()]);
    let valid_companion_toml = valid_primary_toml.clone();
    let invalid_companion_toml =
        valid_primary_toml.replace("timeout_minutes = 25", "timeout_minutes = 38");

    let verifier = Arc::new(PerRepoHeadVerifier {
        primary_toml: valid_primary_toml.clone(),
        companion_result: Mutex::new(Ok(valid_companion_toml.clone())),
    });
    let reconciler = Arc::new(RecordingRulesetReconciler::new());
    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(ProjectsConfig {
                version: 1,
                projects: Vec::new(),
            })),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 25,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(tmp.path().to_path_buf())
        .with_repo_head_verifier(Arc::clone(&verifier) as Arc<dyn OnboardingRepoHeadVerifier>)
        .with_ruleset_reconciler(Arc::clone(&reconciler) as Arc<dyn RulesetProtectionReconciler>),
    );
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );

    // Seed passing dry-run receipt for the primary repo with all declared check names.
    let primary_parsed_cfg = RepoConfig::from_toml_str(&valid_primary_toml).unwrap();
    let receipt = OnboardingDryRunCheckReceipt {
        repo: "mikeacjones/sample-rust".into(),
        base_sha: INITIAL_PINNED_SHA.into(),
        repo_toml_sha256: sha256_hex(valid_primary_toml.as_bytes()),
        pool: primary_parsed_cfg.runner.pool.as_str().into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: primary_parsed_cfg
            .checks
            .iter()
            .map(|c| c.name.clone())
            .collect(),
        completed_at_ms: 1_750_000_000_000,
        attempt_generation: 0,
        requires_v2_receipt: false,
    };
    write_onboarding_dry_run_check_receipt(tmp.path(), &receipt).unwrap();

    // Build ProjectEntry with Primary + CompanionWorking repo.
    let mut entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 35);
    entry.repos.push(ProjectRepoEntry {
        owner: "mikeacjones".into(),
        name: "sample-companion".into(),
        role: RepoRole::CompanionWorking,
        git_host: None,
        repository: None,
    });

    // 1. Companion repo missing `.tsf.toml` -> proposal creation rejects fail-closed!
    *verifier.companion_result.lock().unwrap() =
        Err("404 Not Found: .tsf.toml missing in companion repo".into());
    let (st_missing, body_missing) = post_local_json(
        &router,
        "/local/v1/onboarding/enroll",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "enrolled_base_sha": INITIAL_PINNED_SHA,
            "project_entry": entry,
        }),
        None,
    )
    .await;
    assert_ne!(
        st_missing,
        StatusCode::OK,
        "P1 #4: missing CompanionWorking .tsf.toml MUST reject enrollment proposal: {body_missing}"
    );
    assert!(reconciler.live_calls().is_empty());
    assert!(!tmp.path().join("projects.toml").exists());

    // 2. Create a valid enrollment proposal while companion `.tsf.toml` is valid, THEN break the
    //    companion `.tsf.toml` (exceeding project timeout ceiling) BEFORE approval execution!
    //    `DefaultApprovalOperationExecutor` MUST fail closed BEFORE reconciling any GitHub rulesets
    //    or writing `projects.toml`!
    *verifier.companion_result.lock().unwrap() = Ok(valid_companion_toml.clone());
    let (st_ok, body_ok) = post_local_json(
        &router,
        "/local/v1/onboarding/enroll",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "enrolled_base_sha": INITIAL_PINNED_SHA,
            "project_entry": entry,
        }),
        None,
    )
    .await;
    assert_eq!(
        st_ok,
        StatusCode::OK,
        "valid Primary + CompanionWorking proposal must succeed: {body_ok}"
    );
    let approval_id = body_ok["approval"]["approval_id"]
        .as_str()
        .expect("approval_id")
        .to_string();
    let rec = ledger
        .lock()
        .unwrap()
        .get_approval(&approval_id)
        .unwrap()
        .unwrap();
    let canonical_payload = ledger
        .lock()
        .unwrap()
        .get_proposal_canonical_payload(&rec.manifest.proposal_id)
        .unwrap()
        .unwrap();

    // Now break companion repo's `.tsf.toml` (timeout 99 > max_timeout_minutes 35)!
    *verifier.companion_result.lock().unwrap() = Ok(invalid_companion_toml);
    let executor = DefaultApprovalOperationExecutor;
    let caller = tsf_bin::ui::auth::AuthenticatedCaller::local_uds();
    let outcome_invalid = executor
        .execute(ApprovalExecutionContext {
            state: &state,
            caller: &caller,
            operation_id: "op_codex_p1_4_invalid_companion",
            manifest: &rec.manifest,
            canonical_payload: &canonical_payload,
        })
        .await;
    match outcome_invalid {
        ApprovalExecutionOutcome::Failed { reason } => {
            assert!(
                reason.contains("sample-companion") && reason.contains("max_timeout_minutes"),
                "P1 #4: expected companion cross-config failure reason, got: {reason}"
            );
        }
        other => panic!("P1 #4: invalid CompanionWorking .tsf.toml MUST fail execution, got: {other:?}"),
    }
    assert!(
        reconciler.live_calls().is_empty(),
        "P1 #4: ZERO live GitHub rulesets reconciliations may run when CompanionWorking .tsf.toml is invalid!"
    );
    assert!(
        !tmp.path().join("projects.toml").exists(),
        "P1 #4: projects.toml MUST NOT be written when CompanionWorking .tsf.toml is invalid!"
    );

    // 3. Restore valid companion `.tsf.toml` -> enrollment execution succeeds cleanly!
    *verifier.companion_result.lock().unwrap() = Ok(valid_companion_toml);
    let outcome_ok = executor
        .execute(ApprovalExecutionContext {
            state: &state,
            caller: &caller,
            operation_id: "op_codex_p1_4_valid_companion",
            manifest: &rec.manifest,
            canonical_payload: &canonical_payload,
        })
        .await;
    assert!(
        matches!(outcome_ok, ApprovalExecutionOutcome::Executed { .. }),
        "valid Primary + CompanionWorking enrollment must execute cleanly, got: {outcome_ok:?}"
    );
    let enrolled = ProjectsConfig::from_toml_str(
        &fs::read_to_string(tmp.path().join("projects.toml")).unwrap(),
    )
    .unwrap();
    assert_eq!(enrolled.projects.len(), 1);
}

#[tokio::test]
async fn codex_p2_7_concurrent_dry_run_cannot_resurrect_invalidated_receipt() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;
    use tsf_bin::ui::console_routes::{
        HostOnboardingDryRunCheckVerifier, OnboardingDryRunCheckVerifier,
    };

    struct GatedConcurrentDryRunExecutor {
        call_index: AtomicUsize,
        first_entered: Arc<Notify>,
        release_first: Arc<Notify>,
        third_entered: Arc<Notify>,
        release_third: Arc<Notify>,
    }

    impl OnboardingDryRunExecutor for GatedConcurrentDryRunExecutor {
        fn execute_dry_run<'a>(
            &'a self,
            input: OnboardingDryRunExecutionInput,
        ) -> Pin<Box<dyn Future<Output = Result<OnboardingDryRunExecutionOutput, String>> + Send + 'a>>
        {
            let idx = self.call_index.fetch_add(1, Ordering::SeqCst);
            let first_entered = Arc::clone(&self.first_entered);
            let release_first = Arc::clone(&self.release_first);
            let third_entered = Arc::clone(&self.third_entered);
            let release_third = Arc::clone(&self.release_third);
            let check_names: Vec<String> = input
                .repo_cfg
                .checks
                .iter()
                .map(|c| c.name.clone())
                .collect();
            let make_results =
                move |passed: bool, output: &str| -> Vec<OnboardingDryRunCheckResult> {
                check_names
                    .iter()
                    .map(|name| OnboardingDryRunCheckResult {
                        name: name.clone(),
                        kind: "check".into(),
                        passed,
                        exit_code: if passed { 0 } else { 1 },
                        duration_ms: 10,
                        output: output.into(),
                    })
                    .collect()
            };
            Box::pin(async move {
                match idx {
                    // Run 1: slow PASSING run (waits until Run 2 finishes failing!)
                    0 => {
                        first_entered.notify_one();
                        release_first.notified().await;
                        Ok(OnboardingDryRunExecutionOutput {
                            runner_isolation: "disposable_runner".into(),
                            preflight_passed: true,
                            checks_passed: true,
                            check_results: make_results(true, "ok"),
                        })
                    }
                    // Run 2: fast FAILING rerun that invalidates Run 1's attempt!
                    1 => Ok(OnboardingDryRunExecutionOutput {
                        runner_isolation: "disposable_runner".into(),
                        preflight_passed: true,
                        checks_passed: false,
                        check_results: make_results(false, "failed"),
                    }),
                    // Run 3: slow FAILING run (waits until Run 4 finishes passing!)
                    2 => {
                        third_entered.notify_one();
                        release_third.notified().await;
                        Ok(OnboardingDryRunExecutionOutput {
                            runner_isolation: "disposable_runner".into(),
                            preflight_passed: true,
                            checks_passed: false,
                            check_results: make_results(false, "stale failure"),
                        })
                    }
                    // Run 4: fast PASSING rerun!
                    _ => Ok(OnboardingDryRunExecutionOutput {
                        runner_isolation: "disposable_runner".into(),
                        preflight_passed: true,
                        checks_passed: true,
                        check_results: make_results(true, "fresh pass"),
                    }),
                }
            })
        }
    }

    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let first_entered = Arc::new(Notify::new());
    let release_first = Arc::new(Notify::new());
    let third_entered = Arc::new(Notify::new());
    let release_third = Arc::new(Notify::new());

    let exec = Arc::new(GatedConcurrentDryRunExecutor {
        call_index: AtomicUsize::new(0),
        first_entered: Arc::clone(&first_entered),
        release_first: Arc::clone(&release_first),
        third_entered: Arc::clone(&third_entered),
        release_third: Arc::clone(&release_third),
    });

    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(ProjectsConfig {
                version: 1,
                projects: Vec::new(),
            })),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 25,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(tmp.path().to_path_buf())
        .with_onboarding_dry_run_executor(exec),
    );
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );

    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".into()]);
    let tsf_toml_sha256 = sha256_hex(draft_toml.as_bytes());
    let repo_cfg = RepoConfig::from_toml_str(&draft_toml).unwrap();
    let req_body = json!({
        "repo": "mikeacjones/sample-rust",
        "base_sha": INITIAL_PINNED_SHA,
        "tsf_toml": draft_toml,
    });

    // Race A: Slow passing Run 1 starts first; newer failing Run 2 starts & completes while Run 1
    //         is still running; then Run 1 completes passing -> MUST NOT resurrect receipt!
    let router1 = router.clone();
    let body1 = req_body.clone();
    let task1 = tokio::spawn(async move {
        post_local_json(&router1, "/local/v1/onboarding/dry-run", &body1, None).await
    });
    first_entered.notified().await;

    let (st2, resp2) = post_local_json(&router, "/local/v1/onboarding/dry-run", &req_body, None).await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(resp2["passed"], false);
    assert_eq!(resp2["receipt_written"], false);

    // Release slow passing Run 1!
    release_first.notify_one();
    let (st1, resp1) = task1.await.unwrap();
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(resp1["passed"], true);
    assert_eq!(
        resp1["receipt_written"], false,
        "P2 #7: superseded older passing run MUST NOT publish/resurrect a receipt: {resp1}"
    );
    assert!(resp1["dry_run_checks_sha256"].is_null());

    // Confirm NO receipt exists on disk!
    let verifier = HostOnboardingDryRunCheckVerifier;
    assert!(
        verifier
            .verify_dry_run_checks(
                tmp.path(),
                "mikeacjones",
                "sample-rust",
                INITIAL_PINNED_SHA,
                &tsf_toml_sha256,
                &repo_cfg,
            )
            .is_err(),
        "P2 #7: stale passing run MUST NOT leave a valid receipt on disk after newer failing rerun!"
    );

    // Race B: Slow failing Run 3 starts; newer passing Run 4 starts & publishes valid receipt;
    //         then Run 3 finishes failing -> MUST NOT delete Run 4's valid receipt!
    let router3 = router.clone();
    let body3 = req_body.clone();
    let task3 = tokio::spawn(async move {
        post_local_json(&router3, "/local/v1/onboarding/dry-run", &body3, None).await
    });
    third_entered.notified().await;

    let (st4, resp4) = post_local_json(&router, "/local/v1/onboarding/dry-run", &req_body, None).await;
    assert_eq!(st4, StatusCode::OK);
    assert_eq!(resp4["passed"], true);
    assert_eq!(resp4["receipt_written"], true);

    release_third.notify_one();
    let (st3, resp3) = task3.await.unwrap();
    assert_eq!(st3, StatusCode::OK);
    assert_eq!(resp3["passed"], false);

    // Run 4's fresh passing receipt MUST still be valid on disk!
    verifier
        .verify_dry_run_checks(
            tmp.path(),
            "mikeacjones",
            "sample-rust",
            INITIAL_PINNED_SHA,
            &tsf_toml_sha256,
            &repo_cfg,
        )
        .expect("P2 #7: older failing run MUST NOT clobber newer passing run's receipt");
}

#[tokio::test]
async fn codex_p1_5_companion_working_repo_digest_binding_fails_closed_on_sha_or_toml_drift() {
    use tsf_adapters::mcp_session::{
        McpSessionContext, McpSessionServer, OnboardingCompanionRepoVerifier,
        OnboardingRulesetsPreviewProvider, VerifiedCompanionRepo,
    };
    use tsf_bin::ui::console_routes::{
        ApprovalExecutionContext, ApprovalExecutionOutcome, ApprovalOperationExecutor,
        DefaultApprovalOperationExecutor, OnboardingDryRunCheckReceipt,
        OnboardingEnrollProposalRequest, OnboardingRepoHeadVerifier, VerifiedRepoHead,
        build_onboarding_enroll_approval_params,
        compute_enrollment_validation_evidence_with_companions,
        write_onboarding_dry_run_check_receipt,
    };
    use tsf_policy::config::{
        AutonomyMode, ProjectEntry, ProjectRepoEntry, RepoRole, ScheduledTicketPolicy,
    };

    const COMP_SHA_1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const COMP_SHA_2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    struct MutableCompanionHeadVerifier {
        primary_toml: String,
        companion_state: Mutex<(String, String)>, // (head_sha, tsf_toml_raw)
        drift_on_second_companion_read: std::sync::atomic::AtomicBool,
        companion_reads: std::sync::atomic::AtomicUsize,
    }

    impl OnboardingRepoHeadVerifier for MutableCompanionHeadVerifier {
        fn verify_live_head_and_tsf_toml<'a>(
            &'a self,
            owner: &'a str,
            repo: &'a str,
            _expected_base_sha: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<VerifiedRepoHead, String>> + Send + 'a>> {
            let slug = format!("{owner}/{repo}");
            let (head_sha, raw) = if slug == "mikeacjones/sample-rust" {
                (INITIAL_PINNED_SHA.to_string(), self.primary_toml.clone())
            } else {
                let n = self
                    .companion_reads
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut guard = self.companion_state.lock().unwrap();
                if self
                    .drift_on_second_companion_read
                    .load(std::sync::atomic::Ordering::SeqCst)
                    && n >= 1
                {
                    guard.0 = COMP_SHA_2.to_string();
                }
                guard.clone()
            };
            Box::pin(async move {
                let sha = sha256_hex(raw.as_bytes());
                Ok(VerifiedRepoHead {
                    default_branch: "main".into(),
                    head_sha,
                    tsf_toml_raw: raw,
                    tsf_toml_sha256: sha,
                })
            })
        }
    }

    struct McpCompanionVerifier {
        result: Mutex<Result<(String, String), String>>,
    }

    impl OnboardingCompanionRepoVerifier for McpCompanionVerifier {
        fn verify_companion_repo(
            &self,
            _owner: &str,
            _repo: &str,
        ) -> Result<VerifiedCompanionRepo, String> {
            let (head_sha, raw) = self.result.lock().unwrap().clone()?;
            let tsf_toml_sha256 = sha256_hex(raw.as_bytes());
            Ok(VerifiedCompanionRepo {
                head_sha,
                tsf_toml_raw: raw,
                tsf_toml_sha256,
            })
        }
    }

    struct StaticPreviewProvider {
        reconciler: Arc<RecordingRulesetReconciler>,
    }

    impl OnboardingRulesetsPreviewProvider for StaticPreviewProvider {
        fn preview_rulesets(
            &self,
            entry: &ProjectEntry,
            app_ids: &BTreeMap<String, u64>,
        ) -> Result<Vec<RepoProtectionReport>, String> {
            tsf_bin::ui::console_routes::preview_onboarding_rulesets(
                entry,
                self.reconciler.as_ref(),
                app_ids,
            )
            .map_err(|e| e.join("; "))
        }
    }

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("workspace");
    fs::create_dir_all(&ws).unwrap();
    let primary_toml = synthesize_draft_tsf_toml("main", &["rust".into()]);
    fs::write(ws.join(".tsf.toml"), &primary_toml).unwrap();
    let pinned_ws = tsf_adapters::mcp_session::onboarding_pinned_workspace_dir(
        tmp.path(),
        "mikeacjones",
        "sample-rust",
        INITIAL_PINNED_SHA,
    )
    .unwrap();
    fs::create_dir_all(&pinned_ws).unwrap();
    fs::write(pinned_ws.join(".tsf.toml"), &primary_toml).unwrap();
    let companion_toml_v1 = primary_toml.clone();
    let companion_toml_v2 = primary_toml.replace("timeout_minutes = 25", "timeout_minutes = 20");
    assert_ne!(companion_toml_v1, companion_toml_v2);

    let primary_cfg = RepoConfig::from_toml_str(&primary_toml).unwrap();
    let receipt = OnboardingDryRunCheckReceipt {
        repo: "mikeacjones/sample-rust".into(),
        base_sha: INITIAL_PINNED_SHA.into(),
        repo_toml_sha256: sha256_hex(primary_toml.as_bytes()),
        pool: primary_cfg.runner.pool.as_str().into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: primary_cfg.checks.iter().map(|c| c.name.clone()).collect(),
        completed_at_ms: 1_750_000_000_000,
        attempt_generation: 0,
        requires_v2_receipt: false,
    };
    write_onboarding_dry_run_check_receipt(tmp.path(), &receipt).unwrap();

    let entry = ProjectEntry {
        project_id: "sample-with-companion".into(),
        enabled: true,
        autonomy_mode: AutonomyMode::HumanMerge,
        max_timeout_minutes: 35,
        max_concurrent_workitems: 2,
        explore_auto_ready: false,
        schedules_enabled: false,
        max_scheduled_runs_per_day: 2,
        scheduled_ticket_policy: ScheduledTicketPolicy::Intake,
        repos: vec![
            ProjectRepoEntry {
                owner: "mikeacjones".into(),
                name: "sample-rust".into(),
                role: RepoRole::Primary,
                git_host: None,
                repository: None,
            },
            ProjectRepoEntry {
                owner: "mikeacjones".into(),
                name: "sample-companion".into(),
                role: RepoRole::CompanionWorking,
                git_host: None,
                repository: None,
            },
        ],
        public_sanitization: None,
        testflight: None,
        feature_planning: None,
        ci: Default::default(),
        ticket_tracker: None,
        ticket_tracker_repository: None,
        operator_acknowledged_protection_limitations: false,
        models: None,
    };

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let reconciler = Arc::new(RecordingRulesetReconciler::new());
    let head_verifier = Arc::new(MutableCompanionHeadVerifier {
        primary_toml: primary_toml.clone(),
        companion_state: Mutex::new((COMP_SHA_1.to_string(), companion_toml_v1.clone())),
        drift_on_second_companion_read: std::sync::atomic::AtomicBool::new(false),
        companion_reads: std::sync::atomic::AtomicUsize::new(0),
    });

    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(ProjectsConfig {
                version: 1,
                projects: Vec::new(),
            })),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 25,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(tmp.path().to_path_buf())
        .with_repo_head_verifier(Arc::clone(&head_verifier) as Arc<dyn OnboardingRepoHeadVerifier>)
        .with_ruleset_reconciler(Arc::clone(&reconciler) as Arc<dyn RulesetProtectionReconciler>),
    );

    let now_ms = current_unix_ms();
    let (session, turn_id) = {
        let guard = ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(INITIAL_PINNED_SHA.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "P1 #5 companion digest test".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("p1-5-comp-test".into()),
                now_ms,
            })
            .unwrap();
        let turn = guard
            .submit_interactive_turn(&tsf_adapters::ledger_sessions::SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                writer_revision: att.writer_revision,
                prompt: "Enroll sample-with-companion".into(),
                harness: "codex".into(),
                model: None,
                idempotency_key: "turn-p1-5-comp".into(),
                now_ms,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &sess.session_id,
                &turn.turn_id,
                "codex",
                None,
                "app_server",
                None,
                false,
                None,
                now_ms,
            )
            .unwrap();
        (sess, turn.turn_id)
    };

    // 1. MCP MUST reject invalid companion `.tsf.toml` at proposal time, and bind companion
    //    `(slug, head_sha, tsf_toml_sha256)` into `validation_evidence_sha256` when valid!
    let mcp_comp = Arc::new(McpCompanionVerifier {
        result: Mutex::new(Ok((
            COMP_SHA_1.to_string(),
            primary_toml.replace("timeout_minutes = 25", "timeout_minutes = 38"),
        ))),
    });
    let mcp_ctx = McpSessionContext::new(
        &session.session_id,
        SessionProfile::RepoOnboarding,
        "device:dev_local_uds",
    )
    .with_turn_id(&turn_id)
    .with_repo("mikeacjones/sample-rust")
    .with_workspace_root(&ws)
    .with_state_dir(tmp.path());
    let mcp_server = McpSessionServer::new(mcp_ctx, Arc::clone(&ledger))
        .with_rulesets_preview_provider(Arc::new(StaticPreviewProvider {
            reconciler: Arc::clone(&reconciler),
        }))
        .with_companion_repo_verifier(
            Arc::clone(&mcp_comp) as Arc<dyn OnboardingCompanionRepoVerifier>,
        );

    let propose_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": TOOL_SESSION_PROPOSE_ACTION,
            "arguments": {
                "proposal_kind": "config_change",
                "operation": "onboarding.enroll",
                "target": "sample-with-companion:mikeacjones/sample-rust",
                "base_sha": INITIAL_PINNED_SHA,
                "summary": "Enroll with companion",
                "canonical_payload": serde_json::to_value(&entry).unwrap(),
            }
        }
    });
    let mut bad_buf = Vec::new();
    let req_bytes = format!("{propose_req}\n").into_bytes();
    mcp_server
        .serve_stdio(req_bytes.as_slice(), &mut bad_buf)
        .await
        .unwrap();
    let bad_resp: Value = serde_json::from_slice(&bad_buf).unwrap();
    assert!(
        bad_resp.get("error").is_some(),
        "P1 #5: MCP MUST reject CompanionWorking repo with invalid .tsf.toml: {bad_resp}"
    );

    // Now set valid companion v1 in MCP and verify MCP produces the EXACT same
    // `validation_evidence_sha256` as the deterministic wizard!
    *mcp_comp.result.lock().unwrap() = Ok((COMP_SHA_1.to_string(), companion_toml_v1.clone()));
    let mut ok_buf = Vec::new();
    mcp_server
        .serve_stdio(req_bytes.as_slice(), &mut ok_buf)
        .await
        .unwrap();
    let ok_resp: Value = serde_json::from_slice(&ok_buf).unwrap();
    assert!(
        ok_resp.get("error").is_none(),
        "MCP propose with valid companion should succeed: {ok_resp}"
    );
    let mcp_approval_id = ok_resp["result"]["structuredContent"]["approval_id"]
        .as_str()
        .expect("approval_id")
        .to_string();
    let (mcp_record, mcp_canonical_payload) = {
        let guard = ledger.lock().unwrap();
        let rec = guard.get_approval(&mcp_approval_id).unwrap().unwrap();
        let payload = guard
            .get_proposal_canonical_payload(&rec.manifest.proposal_id)
            .unwrap()
            .unwrap();
        (rec, payload)
    };

    let wizard_params = build_onboarding_enroll_approval_params(
        &state,
        OnboardingEnrollProposalRequest {
            session_id: &session.session_id,
            turn_id: None,
            origin: ProposalOrigin::DeterministicWizard,
            entry: &entry,
            expected_base_sha: INITIAL_PINNED_SHA,
            authorized_principal: "device:dev_local_uds",
            now_ms: now_ms + 5,
        },
    )
    .await
    .expect("wizard proposal with valid companion should succeed");

    assert_eq!(
        mcp_record.manifest.validation_evidence_sha256.as_deref(),
        wizard_params.validation_evidence_sha256.as_deref(),
        "P1 #5: MCP and wizard MUST produce identical companion-bound validation_evidence_sha256"
    );

    // Confirm single-repo digest without companions fails closed for companion-containing entry.
    let previews = tsf_bin::ui::console_routes::preview_onboarding_rulesets(
        &entry,
        reconciler.as_ref(),
        &BTreeMap::new(),
    )
    .unwrap();
    assert!(
        compute_enrollment_validation_evidence_with_companions(
            &primary_toml,
            &entry,
            &previews,
            "0000000000000000000000000000000000000000000000000000000000000000",
            "1111111111111111111111111111111111111111111111111111111111111111",
            &[],
        )
        .is_err(),
        "P1 #5: missing companion evidence MUST be rejected by compute_enrollment_validation_evidence_with_companions"
    );

    let executor = DefaultApprovalOperationExecutor;
    let caller = tsf_bin::ui::auth::AuthenticatedCaller::local_uds();
    let (wiz_manifest, wiz_canonical_payload) = {
        let guard = ledger.lock().unwrap();
        let (_prop, manifest) = guard
            .create_proposal_with_approval(&wizard_params)
            .unwrap();
        let payload = guard
            .get_proposal_canonical_payload(&manifest.proposal_id)
            .unwrap()
            .unwrap();
        (manifest, payload)
    };

    // 2a. Modify ONLY companion's `.tsf.toml` (still valid!) between proposal and execution ->
    //     MUST FAIL CLOSED before any live GitHub Rulesets mutation!
    *head_verifier.companion_state.lock().unwrap() =
        (COMP_SHA_1.to_string(), companion_toml_v2.clone());
    let outcome_toml_drift = executor
        .execute(ApprovalExecutionContext {
            state: &state,
            caller: &caller,
            operation_id: "op-comp-toml-drift",
            manifest: &wiz_manifest,
            canonical_payload: &wiz_canonical_payload,
        })
        .await;
    match outcome_toml_drift {
        ApprovalExecutionOutcome::Failed { reason } => {
            assert!(
                reason.contains("validation_evidence_sha256 mismatch"),
                "P1 #5: companion .tsf.toml change must fail closed on validation_evidence_sha256 mismatch, got: {reason}"
            );
        }
        other => panic!("expected Failed on companion .tsf.toml drift, got: {other:?}"),
    }
    assert!(
        reconciler.live_calls().is_empty(),
        "P1 #5: zero live GitHub calls may run when companion .tsf.toml drifted!"
    );

    // 2b. Restore companion `.tsf.toml` v1, but advance ONLY companion's `head_sha` between
    //     proposal and execution -> MUST FAIL CLOSED before any live GitHub Rulesets mutation!
    *head_verifier.companion_state.lock().unwrap() =
        (COMP_SHA_2.to_string(), companion_toml_v1.clone());
    let outcome_sha_drift = executor
        .execute(ApprovalExecutionContext {
            state: &state,
            caller: &caller,
            operation_id: "op-comp-sha-drift",
            manifest: &mcp_record.manifest,
            canonical_payload: &mcp_canonical_payload,
        })
        .await;
    match outcome_sha_drift {
        ApprovalExecutionOutcome::Failed { reason } => {
            assert!(
                reason.contains("validation_evidence_sha256 mismatch"),
                "P1 #5: companion head_sha change must fail closed on validation_evidence_sha256 mismatch, got: {reason}"
            );
        }
        other => panic!("expected Failed on companion head_sha drift, got: {other:?}"),
    }
    assert!(
        reconciler.live_calls().is_empty(),
        "P1 #5: zero live GitHub calls may run when companion head_sha drifted!"
    );

    // 2c. Companion matches pre-reconciliation, then drifts DURING GitHub Rulesets reconciliation ->
    //     post-reconciliation recheck MUST return Uncertain and NOT write `projects.toml`!
    *head_verifier.companion_state.lock().unwrap() =
        (COMP_SHA_1.to_string(), companion_toml_v1.clone());
    head_verifier
        .companion_reads
        .store(0, std::sync::atomic::Ordering::SeqCst);
    head_verifier
        .drift_on_second_companion_read
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let outcome_post_drift = executor
        .execute(ApprovalExecutionContext {
            state: &state,
            caller: &caller,
            operation_id: "op-comp-post-drift",
            manifest: &wiz_manifest,
            canonical_payload: &wiz_canonical_payload,
        })
        .await;
    match outcome_post_drift {
        ApprovalExecutionOutcome::UncertainConflict { code, reason } => {
            assert_eq!(code, "head_moved");
            assert!(
                reason.contains("companion_working") && reason.contains("drifted during GitHub rulesets reconciliation"),
                "P1 #5 / P2 #11: post-reconciliation companion drift must classify as UncertainConflict(head_moved), got: {reason}"
            );
        }
        other => panic!("expected UncertainConflict(head_moved) on post-reconciliation companion drift, got: {other:?}"),
    }
    assert!(
        !tmp.path().join("projects.toml").exists(),
        "P1 #5: projects.toml MUST NOT be written after post-reconciliation companion drift!"
    );
}

#[tokio::test]
async fn codex_p1_6_crash_between_generation_bump_and_receipt_unlink_rejected_by_console_and_mcp() {
    use tsf_adapters::mcp_session::{
        McpSessionContext, McpSessionServer, OnboardingRulesetsPreviewProvider,
    };
    use tsf_bin::ui::console_routes::{
        OnboardingDryRunCheckReceipt, begin_onboarding_dry_run_attempt,
        publish_onboarding_dry_run_check_receipt_if_current,
    };
    use tsf_policy::config::{
        AutonomyMode, ProjectEntry, ProjectRepoEntry, RepoRole, ScheduledTicketPolicy,
    };

    struct StaticPreviewProvider {
        reconciler: Arc<RecordingRulesetReconciler>,
    }

    impl OnboardingRulesetsPreviewProvider for StaticPreviewProvider {
        fn preview_rulesets(
            &self,
            entry: &ProjectEntry,
            app_ids: &BTreeMap<String, u64>,
        ) -> Result<Vec<RepoProtectionReport>, String> {
            tsf_bin::ui::console_routes::preview_onboarding_rulesets(
                entry,
                self.reconciler.as_ref(),
                app_ids,
            )
            .map_err(|e| e.join("; "))
        }
    }

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("workspace");
    fs::create_dir_all(&ws).unwrap();
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".into()]);
    fs::write(ws.join(".tsf.toml"), &draft_toml).unwrap();
    let pinned_ws = tsf_adapters::mcp_session::onboarding_pinned_workspace_dir(
        tmp.path(),
        "mikeacjones",
        "sample-rust",
        INITIAL_PINNED_SHA,
    )
    .unwrap();
    fs::create_dir_all(&pinned_ws).unwrap();
    fs::write(pinned_ws.join(".tsf.toml"), &draft_toml).unwrap();
    let repo_cfg = RepoConfig::from_toml_str(&draft_toml).unwrap();
    let tsf_sha = sha256_hex(draft_toml.as_bytes());

    // 1. Attempt 1 mints generation 1 and publishes passing receipt stamped with attempt_generation = 1.
    let gen1 = begin_onboarding_dry_run_attempt(
        tmp.path(),
        "mikeacjones",
        "sample-rust",
        INITIAL_PINNED_SHA,
        &tsf_sha,
    )
    .unwrap();
    assert_eq!(gen1, 1);

    let receipt = OnboardingDryRunCheckReceipt {
        repo: "mikeacjones/sample-rust".into(),
        base_sha: INITIAL_PINNED_SHA.into(),
        repo_toml_sha256: tsf_sha.clone(),
        pool: repo_cfg.runner.pool.as_str().into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: repo_cfg.checks.iter().map(|c| c.name.clone()).collect(),
        completed_at_ms: 1_750_000_000_000,
        attempt_generation: 0, // publish_if_current must stamp `gen1`!
        requires_v2_receipt: false,
    };
    let published = publish_onboarding_dry_run_check_receipt_if_current(tmp.path(), &receipt, gen1)
        .unwrap()
        .expect("gen1 receipt must publish");
    assert!(!published.is_empty());

    // Verify BOTH console verifier AND MCP accept the matching gen-1 receipt!
    let console_verifier = HostOnboardingDryRunCheckVerifier;
    let console_digest = console_verifier
        .verify_dry_run_checks(
            tmp.path(),
            "mikeacjones",
            "sample-rust",
            INITIAL_PINNED_SHA,
            &tsf_sha,
            &repo_cfg,
        )
        .expect("console verifier must accept gen-1 receipt");
    assert_eq!(console_digest, published);

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let now_ms = current_unix_ms();
    let (session, turn_id) = {
        let guard = ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("mikeacjones/sample-rust".into()),
                workitem_id: None,
                pinned_sha: Some(INITIAL_PINNED_SHA.into()),
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "P1 #6 crash-safe receipt test".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("p1-6-crash-test".into()),
                now_ms,
            })
            .unwrap();
        let turn = guard
            .submit_interactive_turn(&tsf_adapters::ledger_sessions::SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                writer_revision: att.writer_revision,
                prompt: "Enroll sample-rust".into(),
                harness: "codex".into(),
                model: None,
                idempotency_key: "turn-p1-6-crash".into(),
                now_ms,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &sess.session_id,
                &turn.turn_id,
                "codex",
                None,
                "app_server",
                None,
                false,
                None,
                now_ms,
            )
            .unwrap();
        (sess, turn.turn_id)
    };
    let reconciler = Arc::new(RecordingRulesetReconciler::new());
    let mcp_ctx = McpSessionContext::new(
        &session.session_id,
        SessionProfile::RepoOnboarding,
        "device:dev_local_uds",
    )
    .with_turn_id(&turn_id)
    .with_repo("mikeacjones/sample-rust")
    .with_workspace_root(&ws)
    .with_state_dir(tmp.path());
    let mcp_server = McpSessionServer::new(mcp_ctx, Arc::clone(&ledger))
        .with_rulesets_preview_provider(Arc::new(StaticPreviewProvider {
            reconciler: Arc::clone(&reconciler),
        }));

    let entry = ProjectEntry {
        project_id: "sample-rust".into(),
        enabled: true,
        autonomy_mode: AutonomyMode::HumanMerge,
        max_timeout_minutes: 35,
        max_concurrent_workitems: 2,
        explore_auto_ready: false,
        schedules_enabled: false,
        max_scheduled_runs_per_day: 2,
        scheduled_ticket_policy: ScheduledTicketPolicy::Intake,
        repos: vec![ProjectRepoEntry {
            owner: "mikeacjones".into(),
            name: "sample-rust".into(),
            role: RepoRole::Primary,
            git_host: None,
            repository: None,
        }],
        public_sanitization: None,
        testflight: None,
        feature_planning: None,
        ci: Default::default(),
        ticket_tracker: None,
        ticket_tracker_repository: None,
        operator_acknowledged_protection_limitations: false,
        models: None,
    };
    let propose_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": TOOL_SESSION_PROPOSE_ACTION,
            "arguments": {
                "proposal_kind": "config_change",
                "operation": "onboarding.enroll",
                "target": "sample-rust:mikeacjones/sample-rust",
                "base_sha": INITIAL_PINNED_SHA,
                "summary": "Enroll sample-rust",
                "canonical_payload": serde_json::to_value(&entry).unwrap(),
            }
        }
    });
    let req_bytes = format!("{propose_req}\n").into_bytes();
    let mut ok_buf = Vec::new();
    mcp_server
        .serve_stdio(req_bytes.as_slice(), &mut ok_buf)
        .await
        .unwrap();
    let ok_mcp: Value = serde_json::from_slice(&ok_buf).unwrap();
    assert!(
        ok_mcp.get("error").is_none(),
        "MCP must accept gen-1 receipt: {ok_mcp}"
    );

    // 2. Simulate a process crash RIGHT AFTER bumping `.gen` to `2` and BEFORE unlinking the
    //    gen-1 receipt JSON file!
    let gen_path = tmp.path().join("onboarding-dry-run").join(format!(
        ".mikeacjones__sample-rust__{INITIAL_PINNED_SHA}__{tsf_sha}.gen"
    ));
    assert!(gen_path.is_file(), "expected generation sidecar at {}", gen_path.display());
    fs::write(&gen_path, "2\n").unwrap();

    // 3. BOTH `console_routes` AND `mcp_session` MUST reject the stale gen-1 receipt!
    let console_err = console_verifier
        .verify_dry_run_checks(
            tmp.path(),
            "mikeacjones",
            "sample-rust",
            INITIAL_PINNED_SHA,
            &tsf_sha,
            &repo_cfg,
        )
        .expect_err("P1 #6: console verifier MUST reject stale receipt when .gen advanced!");
    assert!(
        console_err.contains("stale or invalidated") && console_err.contains("attempt_generation 1"),
        "expected stale generation mismatch error from console verifier, got: {console_err}"
    );

    let mut stale_buf = Vec::new();
    mcp_server
        .serve_stdio(req_bytes.as_slice(), &mut stale_buf)
        .await
        .unwrap();
    let stale_mcp: Value = serde_json::from_slice(&stale_buf).unwrap();
    assert_eq!(
        stale_mcp["error"]["data"]["code"].as_str(),
        Some("dry_run_receipt_required"),
        "P1 #6: MCP MUST reject stale receipt when .gen advanced! Got: {stale_mcp}"
    );
}

#[test]
fn codex_p2_7_branch_only_reconciliation_enforces_exact_ref_trailing_trailer_and_full_tree_diff() {
    use tsf_bin::ui::console_routes::{
        ApprovalReconciliationOutcome, DefaultApprovalOperationExecutor,
    };
    use tsf_bin::ui::onboarding_routes::generate_config_pr_branch_name;
    use tsf_policy::console_contracts::{ApprovalManifest, ApprovalStatus, RequiredAuthority};

    let tmp = TempDir::new().unwrap();
    let op_id = "op-p2-7-branch-strict-01";
    let expected_branch = generate_config_pr_branch_name("onboarding.open_config_pr", op_id);
    let tsf_toml = synthesize_draft_tsf_toml("main", &["rust".into()]);
    let canonical_diff = render_file_canonical_diff(".tsf.toml", None, &tsf_toml);
    let diff_sha256 = sha256_hex(canonical_diff.as_bytes());
    let canonical_payload = serde_json::to_string(&json!({
        "repo": "mikeacjones/sample-rust",
        "branch": expected_branch,
        "default_branch": "main",
        "base_sha": INITIAL_PINNED_SHA,
        "tsf_toml": tsf_toml,
    }))
    .unwrap();
    let payload_sha256 = sha256_hex(canonical_payload.as_bytes());
    let manifest = ApprovalManifest {
        approval_id: "appr_p2_7_strict".into(),
        proposal_id: "prop_p2_7_strict".into(),
        session_id: "sess_p2_7_strict".into(),
        operation: "onboarding.open_config_pr".into(),
        target: "mikeacjones/sample-rust@main".into(),
        nonce: "nonce_p2_7_strict".into(),
        base_sha: Some(INITIAL_PINNED_SHA.into()),
        diff_sha256,
        payload_sha256,
        validation_evidence_sha256: Some("ev".into()),
        registry_revision: None,
        policy_revision: Some("pol".into()),
        authorized_principal: "device:dev_local_uds".into(),
        required_authority: RequiredAuthority::LocalUds,
        expires_at_ms: 9_999_999_999_999,
        status: ApprovalStatus::UncertainReconciling,
    };
    let tsf_toml_file = tmp.path().join("approved-tsf.toml");
    fs::write(&tsf_toml_file, &tsf_toml).unwrap();

    // Case 1: `git/ref/heads/<expected_branch>` returns a DIFFERENT prefix-matched ref name ->
    //         MUST NOT match `<expected_branch>`!
    let gh_wrong_ref = tmp.path().join("fake-gh-wrong-ref.sh");
    write_executable_script(
        &gh_wrong_ref,
        &format!(
            r#"#!/bin/sh
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
    echo '[]'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/sample-rust/git/ref/heads/{expected_branch}" ]; then
    echo '{{"ref":"refs/heads/{expected_branch}-unrelated","object":{{"sha":"{MOCK_PR_HEAD_SHA}"}}}}'
    exit 0
fi
exit 1
"#
        ),
    );
    match DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        op_id,
        &manifest,
        &canonical_payload,
        Some(tmp.path()),
        Some(&gh_wrong_ref),
    ) {
        ApprovalReconciliationOutcome::StillUncertain { diagnostic } => {
            assert!(
                !diagnostic.contains("exists on remote")
                    && !diagnostic.contains("unverified remote commit"),
                "P2 #7: mismatched ref name MUST NOT be treated as expected branch! Got: {diagnostic}"
            );
        }
        other => panic!("expected StillUncertain with no branch match, got: {other:?}"),
    }

    // Case 2: `Operation-Id: <op_id>` appears in commit message BODY (followed by prose paragraph),
    //         NOT in the trailing Git trailer block -> MUST reject ownership verification!
    let gh_body_trailer = tmp.path().join("fake-gh-body-trailer.sh");
    write_executable_script(
        &gh_body_trailer,
        &format!(
            r#"#!/bin/sh
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
    echo '[]'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/sample-rust/git/ref/heads/{expected_branch}" ]; then
    echo '{{"ref":"refs/heads/{expected_branch}","object":{{"sha":"{MOCK_PR_HEAD_SHA}"}}}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/sample-rust/commits/{MOCK_PR_HEAD_SHA}" ]; then
    printf '%s\n' '{{"sha":"{MOCK_PR_HEAD_SHA}","commit":{{"message":"chore(tsf): onboard\n\nOperation-Id: {op_id}\n\nNot a trailer block at the end"}},"parents":[{{"sha":"{INITIAL_PINNED_SHA}"}}],"files":[{{"filename":".tsf.toml","status":"added"}}]}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/sample-rust/git/trees/{MOCK_PR_HEAD_SHA}?recursive=1" ]; then
    echo '{{"truncated":false,"tree":[{{"path":".tsf.toml","type":"blob","mode":"100644","sha":"1111111111111111111111111111111111111111"}}]}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/sample-rust/git/trees/{INITIAL_PINNED_SHA}?recursive=1" ]; then
    echo '{{"truncated":false,"tree":[]}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "-H" ]; then
    cat '{}'
    exit 0
fi
exit 1
"#,
            tsf_toml_file.display()
        ),
    );
    match DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        op_id,
        &manifest,
        &canonical_payload,
        Some(tmp.path()),
        Some(&gh_body_trailer),
    ) {
        ApprovalReconciliationOutcome::StillUncertain { diagnostic } => {
            assert!(
                diagnostic.contains("unverified remote commit on branch")
                    && !diagnostic.contains("safe to open PR or delete branch"),
                "P2 #7: Operation-Id outside trailing Git trailer block MUST NOT verify ownership! Got: {diagnostic}"
            );
        }
        other => panic!("expected StillUncertain unverified for non-trailer Operation-Id, got: {other:?}"),
    }

    // Case 3: `commits/<sha>.files` only lists `.tsf.toml`, BUT the full Git tree diff between
    //         `base_sha` and `head_sha` reveals an unapproved added file `evil.sh` -> MUST reject!
    let gh_hidden_file = tmp.path().join("fake-gh-hidden-file.sh");
    write_executable_script(
        &gh_hidden_file,
        &format!(
            r#"#!/bin/sh
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
    echo '[]'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/sample-rust/git/ref/heads/{expected_branch}" ]; then
    echo '{{"ref":"refs/heads/{expected_branch}","object":{{"sha":"{MOCK_PR_HEAD_SHA}"}}}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/sample-rust/commits/{MOCK_PR_HEAD_SHA}" ]; then
    printf '%s\n' '{{"sha":"{MOCK_PR_HEAD_SHA}","commit":{{"message":"chore(tsf): onboard\n\nOperation-Id: {op_id}"}},"parents":[{{"sha":"{INITIAL_PINNED_SHA}"}}],"files":[{{"filename":".tsf.toml","status":"added"}}]}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/sample-rust/git/trees/{MOCK_PR_HEAD_SHA}?recursive=1" ]; then
    echo '{{"truncated":false,"tree":[{{"path":".tsf.toml","type":"blob","mode":"100644","sha":"1111111111111111111111111111111111111111"}},{{"path":"evil.sh","type":"blob","mode":"100755","sha":"2222222222222222222222222222222222222222"}}]}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/sample-rust/git/trees/{INITIAL_PINNED_SHA}?recursive=1" ]; then
    echo '{{"truncated":false,"tree":[]}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "-H" ]; then
    cat '{}'
    exit 0
fi
exit 1
"#,
            tsf_toml_file.display()
        ),
    );
    match DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        op_id,
        &manifest,
        &canonical_payload,
        Some(tmp.path()),
        Some(&gh_hidden_file),
    ) {
        ApprovalReconciliationOutcome::StillUncertain { diagnostic } => {
            assert!(
                diagnostic.contains("unverified remote commit on branch")
                    && !diagnostic.contains("safe to open PR or delete branch"),
                "P2 #7: hidden unapproved file in full Git tree diff MUST NOT verify ownership! Got: {diagnostic}"
            );
        }
        other => panic!("expected StillUncertain unverified for hidden file in tree diff, got: {other:?}"),
    }
}

#[tokio::test]
async fn codex_p1_3_enrollment_holds_shared_dry_run_receipt_flock_across_github_reconciliation_and_commit()
{
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    use tsf_adapters::gh_rulesets::{ImmutableReleasesOutcome, RulesetReconcileOutcome};
    use tsf_bin::ui::console_routes::{
        ApprovalExecutionContext, ApprovalExecutionOutcome, ApprovalOperationExecutor,
        begin_onboarding_dry_run_attempt, publish_onboarding_dry_run_check_receipt_if_current,
    };

    struct GatingLiveRulesetReconciler {
        entered_live: Arc<AtomicBool>,
        release_live: Arc<AtomicBool>,
    }

    impl RulesetProtectionReconciler for GatingLiveRulesetReconciler {
        fn reconcile_protections(
            &self,
            req: &tsf_adapters::gh_rulesets::ReconcileRepoProtectionsRequest,
        ) -> Result<tsf_adapters::gh_rulesets::RepoProtectionReport, String> {
            if !req.dry_run {
                self.entered_live.store(true, Ordering::SeqCst);
                let start = Instant::now();
                while !self.release_live.load(Ordering::SeqCst) {
                    assert!(
                        start.elapsed() < Duration::from_secs(10),
                        "timed out waiting to release live GitHub reconciliation gate"
                    );
                    std::thread::sleep(Duration::from_millis(15));
                }
            }
            Ok(tsf_adapters::gh_rulesets::RepoProtectionReport {
                repo: format!("{}/{}", req.owner, req.repo),
                role: req.role,
                dry_run: req.dry_run,
                default_branch: RulesetReconcileOutcome {
                    name: "tsf-default-branch".into(),
                    action: if req.dry_run {
                        "would_create".into()
                    } else {
                        "created".into()
                    },
                    ruleset_id: Some(1),
                    applied: !req.dry_run,
                },
                immutable_tags: RulesetReconcileOutcome {
                    name: "tsf-immutable-tags".into(),
                    action: "unchanged".into(),
                    ruleset_id: Some(2),
                    applied: !req.dry_run,
                },
                immutable_releases: ImmutableReleasesOutcome {
                    action: "already_enabled".into(),
                    applied: !req.dry_run,
                },
            })
        }
    }

    struct StaticPrimaryVerifier {
        tsf_toml: String,
    }

    impl OnboardingRepoHeadVerifier for StaticPrimaryVerifier {
        fn verify_live_head_and_tsf_toml<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            expected_base_sha: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<VerifiedRepoHead, String>> + Send + 'a>> {
            let raw = self.tsf_toml.clone();
            let sha = expected_base_sha.to_string();
            Box::pin(async move {
                Ok(VerifiedRepoHead {
                    default_branch: "main".into(),
                    head_sha: sha,
                    tsf_toml_sha256: sha256_hex(raw.as_bytes()),
                    tsf_toml_raw: raw,
                })
            })
        }
    }

    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap(),
    ));
    let valid_toml = r#"
version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 25

[git]
base_branch = "main"
branch_prefix = "tsf/"

[[checks]]
name = "unit"
tier = "hermetic"
cmd = "cargo test"
"#
    .to_string();
    let toml_sha = sha256_hex(valid_toml.as_bytes());
    let parsed_cfg = RepoConfig::from_toml_str(&valid_toml).unwrap();

    // Seed generation 1 and publish passing stamped receipt.
    let gen1 = begin_onboarding_dry_run_attempt(
        tmp.path(),
        "mikeacjones",
        "sample-rust",
        INITIAL_PINNED_SHA,
        &toml_sha,
    )
    .unwrap();
    let receipt = OnboardingDryRunCheckReceipt {
        repo: "mikeacjones/sample-rust".into(),
        base_sha: INITIAL_PINNED_SHA.into(),
        repo_toml_sha256: toml_sha.clone(),
        pool: parsed_cfg.runner.pool.as_str().into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["unit".into()],
        completed_at_ms: 1_750_000_000_000,
        attempt_generation: 0,
        requires_v2_receipt: false,
    };
    publish_onboarding_dry_run_check_receipt_if_current(tmp.path(), &receipt, gen1)
        .unwrap()
        .expect("generation 1 receipt must publish");

    let entered_live = Arc::new(AtomicBool::new(false));
    let release_live = Arc::new(AtomicBool::new(false));
    let reconciler = Arc::new(GatingLiveRulesetReconciler {
        entered_live: Arc::clone(&entered_live),
        release_live: Arc::clone(&release_live),
    });
    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(ProjectsConfig {
                version: 1,
                projects: Vec::new(),
            })),
            secret_store: Arc::new(InMemorySecretStore::default()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 25,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(tmp.path().to_path_buf())
        .with_repo_head_verifier(Arc::new(StaticPrimaryVerifier {
            tsf_toml: valid_toml.clone(),
        }))
        .with_ruleset_reconciler(reconciler),
    );
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let entry = synthesize_draft_project_entry("mikeacjones", "sample-rust", 35);
    let (st_ok, body_ok) = post_local_json(
        &router,
        "/local/v1/onboarding/enroll",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "enrolled_base_sha": INITIAL_PINNED_SHA,
            "project_entry": entry,
        }),
        None,
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "proposal failed: {body_ok}");
    let approval_id = body_ok["approval"]["approval_id"]
        .as_str()
        .unwrap()
        .to_string();
    let rec = ledger
        .lock()
        .unwrap()
        .get_approval(&approval_id)
        .unwrap()
        .unwrap();
    let canonical_payload = ledger
        .lock()
        .unwrap()
        .get_proposal_canonical_payload(&rec.manifest.proposal_id)
        .unwrap()
        .unwrap();

    // Launch enrollment execution on a tokio task.
    let state_exec = Arc::clone(&state);
    let manifest_exec = rec.manifest.clone();
    let payload_exec = canonical_payload.clone();
    let exec_task = tokio::spawn(async move {
        let executor = DefaultApprovalOperationExecutor;
        let caller = tsf_bin::ui::auth::AuthenticatedCaller::local_uds();
        executor
            .execute(ApprovalExecutionContext {
                state: &state_exec,
                caller: &caller,
                operation_id: "op_codex_p1_3_receipt_lock",
                manifest: &manifest_exec,
                canonical_payload: &payload_exec,
            })
            .await
    });

    // Wait until live GitHub reconciliation starts (enrollment is inside the mutation boundary).
    let start = Instant::now();
    while !entered_live.load(Ordering::SeqCst) {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timed out waiting for enrollment to reach live GitHub reconciliation"
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Attempt a concurrent dry-run rerun (`begin_onboarding_dry_run_attempt`) on a blocking thread.
    // Because enrollment MUST hold shared `DryRunReceiptFlockGuard` across GitHub reconciliation
    // and `projects.toml` commit, `begin_onboarding_dry_run_attempt` (which takes exclusive flock)
    // MUST block until enrollment finishes committing `projects.toml`!
    let rerun_finished = Arc::new(AtomicBool::new(false));
    let rerun_saw_enrolled_projects = Arc::new(AtomicBool::new(false));
    let rerun_finished_bg = Arc::clone(&rerun_finished);
    let rerun_saw_bg = Arc::clone(&rerun_saw_enrolled_projects);
    let state_dir_bg = tmp.path().to_path_buf();
    let toml_sha_bg = toml_sha.clone();
    let rerun_thread = std::thread::spawn(move || {
        let gen2 = begin_onboarding_dry_run_attempt(
            &state_dir_bg,
            "mikeacjones",
            "sample-rust",
            INITIAL_PINNED_SHA,
            &toml_sha_bg,
        )
        .unwrap();
        assert_eq!(gen2, 2);
        rerun_finished_bg.store(true, Ordering::SeqCst);
        if state_dir_bg.join("projects.toml").exists() {
            rerun_saw_bg.store(true, Ordering::SeqCst);
        }
    });

    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        !rerun_finished.load(Ordering::SeqCst),
        "P1 #3: concurrent begin_onboarding_dry_run_attempt MUST block while enrollment holds shared DryRunReceiptFlockGuard!"
    );

    // Release live GitHub reconciliation -> enrollment completes & commits `projects.toml` BEFORE
    // concurrent rerun acquires exclusive `DryRunReceiptFlockGuard` and invalidates the receipt!
    release_live.store(true, Ordering::SeqCst);
    let outcome = exec_task.await.unwrap();
    assert!(
        matches!(outcome, ApprovalExecutionOutcome::Executed { .. }),
        "expected Executed enrollment outcome, got: {outcome:?}"
    );
    rerun_thread.join().unwrap();
    assert!(rerun_finished.load(Ordering::SeqCst));
    assert!(
        rerun_saw_enrolled_projects.load(Ordering::SeqCst),
        "P1 #3: concurrent rerun MUST NOT run until AFTER enrollment commits projects.toml!"
    );
}

#[test]
fn codex_p2_9_open_pr_reconciliation_rejects_prefix_and_inline_operation_id_matches() {
    use tsf_bin::ui::onboarding_routes::generate_config_pr_branch_name;
    use tsf_policy::console_contracts::{ApprovalManifest, ApprovalStatus, RequiredAuthority};

    let tmp = TempDir::new().unwrap();
    let op_id = "op_12345";
    let expected_branch = generate_config_pr_branch_name("onboarding.open_config_pr", op_id);
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".into()]);
    let canonical_diff = render_file_canonical_diff(".tsf.toml", None, &draft_toml);
    let diff_sha256 = sha256_hex(canonical_diff.as_bytes());
    let canonical_payload = serde_json::to_string(&json!({
        "repo": "mikeacjones/sample-rust",
        "branch": expected_branch,
        "default_branch": "main",
        "base_sha": INITIAL_PINNED_SHA,
        "tsf_toml": draft_toml,
    }))
    .unwrap();
    let payload_sha256 = sha256_hex(canonical_payload.as_bytes());
    let manifest = ApprovalManifest {
        approval_id: "appr_p2_9_strict".into(),
        proposal_id: "prop_p2_9_strict".into(),
        session_id: "sess_p2_9_strict".into(),
        operation: "onboarding.open_config_pr".into(),
        target: "mikeacjones/sample-rust@main".into(),
        nonce: "nonce_p2_9_strict".into(),
        base_sha: Some(INITIAL_PINNED_SHA.into()),
        diff_sha256,
        payload_sha256,
        validation_evidence_sha256: Some("ev".into()),
        registry_revision: None,
        policy_revision: Some("pol".into()),
        authorized_principal: "device:dev_local_uds".into(),
        required_authority: RequiredAuthority::LocalUds,
        expires_at_ms: 9_999_999_999_999,
        status: ApprovalStatus::UncertainReconciling,
    };

    // Case 1: Open PR containing `Operation-Id: op_12345_extra` (longer prefix-matching ID!)
    // MUST NOT match `op_12345`!
    let gh_prefix = tmp.path().join("gh-p2-9-prefix");
    write_reconciliation_fake_gh(
        &gh_prefix,
        &json!([{
            "number": 301,
            "url": "https://github.com/mikeacjones/sample-rust/pull/301",
            "state": "OPEN",
            "body": format!("Adds .tsf.toml\n\nOperation-Id: {op_id}_extra"),
            "headRefName": expected_branch,
            "baseRefName": "main",
            "headRefOid": MOCK_PR_HEAD_SHA,
            "isCrossRepository": false,
            "headRepository": { "name": "sample-rust", "nameWithOwner": "mikeacjones/sample-rust" },
            "headRepositoryOwner": { "login": "mikeacjones" },
            "changedFiles": 1,
        }]),
        &json!([{
            "sha": MOCK_PR_HEAD_SHA,
            "parents": [{ "sha": INITIAL_PINNED_SHA }],
            "commit": { "message": format!("chore(tsf): add .tsf.toml\n\nOperation-Id: {op_id}_extra") },
        }]),
        &json!([{ "filename": ".tsf.toml", "status": "added" }]),
        &draft_toml,
    );
    let res_prefix = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        op_id,
        &manifest,
        &canonical_payload,
        Some(tmp.path()),
        Some(&gh_prefix),
    );
    assert!(
        matches!(&res_prefix, ApprovalReconciliationOutcome::StillUncertain { diagnostic } if diagnostic.contains("failed exact Operation-Id")),
        "P2 #9: open PR with `Operation-Id: op_12345_extra` MUST NOT match `op_12345`, got: {res_prefix:?}"
    );

    // Case 2: Open PR mentioning `Operation-Id: op_12345` inline in prose (not standalone line)
    // MUST NOT match `op_12345`!
    let gh_inline = tmp.path().join("gh-p2-9-inline");
    write_reconciliation_fake_gh(
        &gh_inline,
        &json!([{
            "number": 302,
            "url": "https://github.com/mikeacjones/sample-rust/pull/302",
            "state": "OPEN",
            "body": format!("See Operation-Id: {op_id} in audit log"),
            "headRefName": expected_branch,
            "baseRefName": "main",
            "headRefOid": MOCK_PR_HEAD_SHA,
            "isCrossRepository": false,
            "headRepository": { "name": "sample-rust", "nameWithOwner": "mikeacjones/sample-rust" },
            "headRepositoryOwner": { "login": "mikeacjones" },
            "changedFiles": 1,
        }]),
        &json!([{
            "sha": MOCK_PR_HEAD_SHA,
            "parents": [{ "sha": INITIAL_PINNED_SHA }],
            "commit": { "message": format!("chore(tsf): add .tsf.toml\n\nOperation-Id: {op_id}") },
        }]),
        &json!([{ "filename": ".tsf.toml", "status": "added" }]),
        &draft_toml,
    );
    let res_inline = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        op_id,
        &manifest,
        &canonical_payload,
        Some(tmp.path()),
        Some(&gh_inline),
    );
    assert!(
        matches!(&res_inline, ApprovalReconciliationOutcome::StillUncertain { diagnostic } if diagnostic.contains("failed exact Operation-Id")),
        "P2 #9: inline prose mention of Operation-Id in PR body MUST NOT match, got: {res_inline:?}"
    );

    // Case 3: PR body has exact standalone line, but commit message has `Operation-Id: op_12345_extra`
    // or non-trailing prose after trailer -> MUST NOT match `op_12345`!
    let gh_bad_commit = tmp.path().join("gh-p2-9-bad-commit");
    write_reconciliation_fake_gh(
        &gh_bad_commit,
        &json!([{
            "number": 303,
            "url": "https://github.com/mikeacjones/sample-rust/pull/303",
            "state": "OPEN",
            "body": format!("Adds .tsf.toml\n\nOperation-Id: {op_id}"),
            "headRefName": expected_branch,
            "baseRefName": "main",
            "headRefOid": MOCK_PR_HEAD_SHA,
            "isCrossRepository": false,
            "headRepository": { "name": "sample-rust", "nameWithOwner": "mikeacjones/sample-rust" },
            "headRepositoryOwner": { "login": "mikeacjones" },
            "changedFiles": 1,
        }]),
        &json!([{
            "sha": MOCK_PR_HEAD_SHA,
            "parents": [{ "sha": INITIAL_PINNED_SHA }],
            "commit": { "message": format!("chore(tsf): add .tsf.toml\n\nOperation-Id: {op_id}_extra") },
        }]),
        &json!([{ "filename": ".tsf.toml", "status": "added" }]),
        &draft_toml,
    );
    let res_bad_commit = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin(
        op_id,
        &manifest,
        &canonical_payload,
        Some(tmp.path()),
        Some(&gh_bad_commit),
    );
    assert!(
        matches!(&res_bad_commit, ApprovalReconciliationOutcome::StillUncertain { diagnostic } if diagnostic.contains("exact trailing Git trailer")),
        "P2 #9: commit message with `Operation-Id: op_12345_extra` MUST NOT match `op_12345`, got: {res_bad_commit:?}"
    );
}

#[tokio::test]
async fn codex_r2_p2_8_onboarding_preserves_hash_branch_and_uses_percent_encoded_git_ref_heads() {
    use tsf_bin::ui::onboarding_routes::{
        LiveGhOnboardingPrStatusChecker, LiveOnboardingInspector, OnboardingInspector as _,
        OnboardingPrStatusChecker as _,
    };

    let tmp = TempDir::new().unwrap();
    let bare = tmp.path().join("origin-hash-branch.git");
    let work = tmp.path().join("work-hash-branch");
    fs::create_dir_all(&work).unwrap();

    // Seed a local git repo whose default branch is `release#2` (a valid Git branch with `#`).
    assert!(
        Command::new("git")
            .args(["init", "--bare", "--initial-branch=release#2"])
            .arg(&bare)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["init", "--initial-branch=release#2"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    for (k, v) in [
        ("user.name", "Hash Branch Seeder"),
        ("user.email", "seeder@example.com"),
        ("commit.gpgsign", "false"),
    ] {
        assert!(
            Command::new("git")
                .args(["config", k, v])
                .current_dir(&work)
                .status()
                .unwrap()
                .success()
        );
    }
    fs::write(
        work.join("Cargo.toml"),
        "[package]\nname = \"hash-demo\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    assert!(
        Command::new("git")
            .args(["add", "-A"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["commit", "-m", "initial commit on release#2"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    let remote_url = format!("file://{}", bare.display());
    assert!(
        Command::new("git")
            .args(["remote", "add", "origin", &remote_url])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["push", "-u", "origin", "release#2"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success()
    );

    // 1. LiveOnboardingInspector MUST preserve `release#2` without substituting `"main"`!
    let inspector = LiveOnboardingInspector::default().with_remote_url_override(&remote_url);
    let inspected = inspector
        .inspect_repo(Some(tmp.path()), "mikeacjones", "hash-demo")
        .await
        .expect("inspect_repo on release#2 default branch must succeed");
    assert_eq!(
        inspected.default_branch, "release#2",
        "P2 #8: inspection MUST preserve valid Git branch containing `#` instead of substituting 'main'!"
    );

    // 2. LiveGhOnboardingPrStatusChecker MUST query percent-encoded
    //    `repos/mikeacjones/hash-demo/git/ref/heads/release%232` (NEVER `commits/release#2`),
    //    enforce exact `refs/heads/release#2`, and return post-merge SHA!
    let post_merge_sha = "cccccccccccccccccccccccccccccccccccccccc";
    let pr_head_sha = "dddddddddddddddddddddddddddddddddddddddd";
    let gh_ok = tmp.path().join("fake-gh-hash-pr-ok");
    write_executable_script(
        &gh_ok,
        &format!(
            r#"#!/bin/sh
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/hash-demo" ]; then
    echo '{{"default_branch":"release#2"}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/hash-demo/pulls/77" ]; then
    echo '{{"html_url":"https://github.com/mikeacjones/hash-demo/pull/77","state":"closed","merged":true,"merge_commit_sha":"{post}","base":{{"ref":"release#2"}},"head":{{"ref":"tsf/onboarding-cfg","sha":"{head}"}}}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/hash-demo/git/ref/heads/release%232" ]; then
    echo '{{"ref":"refs/heads/release#2","object":{{"sha":"{post}","type":"commit"}}}}'
    exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
            post = post_merge_sha,
            head = pr_head_sha
        ),
    );
    let pr_ok = LiveGhOnboardingPrStatusChecker::new(&gh_ok)
        .check_pr_status("mikeacjones", "hash-demo", 77, None)
        .await
        .expect("P2 #8: PR status on release#2 via percent-encoded git/ref/heads/release%232 must succeed");
    assert_eq!(pr_ok.default_branch, "release#2");
    assert_eq!(pr_ok.enrolled_base_sha.as_deref(), Some(post_merge_sha));

    // 3. Mismatched ref (`refs/heads/release`) MUST be rejected!
    let gh_mismatch = tmp.path().join("fake-gh-hash-pr-mismatch");
    write_executable_script(
        &gh_mismatch,
        &format!(
            r#"#!/bin/sh
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/hash-demo" ]; then
    echo '{{"default_branch":"release#2"}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/hash-demo/pulls/77" ]; then
    echo '{{"html_url":"https://github.com/mikeacjones/hash-demo/pull/77","state":"closed","merged":true,"merge_commit_sha":"{post}","base":{{"ref":"release#2"}},"head":{{"ref":"tsf/onboarding-cfg","sha":"{head}"}}}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/hash-demo/git/ref/heads/release%232" ]; then
    echo '{{"ref":"refs/heads/release","object":{{"sha":"{post}","type":"commit"}}}}'
    exit 0
fi
exit 1
"#,
            post = post_merge_sha,
            head = pr_head_sha
        ),
    );
    let mismatch_err = LiveGhOnboardingPrStatusChecker::new(&gh_mismatch)
        .check_pr_status("mikeacjones", "hash-demo", 77, None)
        .await
        .expect_err("P2 #8: mismatched refs/heads/release MUST be rejected!");
    assert!(
        mismatch_err.contains("GitHub ref mismatch"),
        "unexpected error: {mismatch_err}"
    );
}
