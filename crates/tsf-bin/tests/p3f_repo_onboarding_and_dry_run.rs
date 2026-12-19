//! End-to-end integration tests for Phase 3 / P3F (`#124`):
//! Safe 6-Step Repository Onboarding (`POST /local/v1/onboarding/{inspect,validate,dry-run,open-config-pr,pr-status,enroll,approvals/{id}}`)
//! and Real Disposable Runner Dry-Run Receipt Producer (Spec §6.1–§6.3).

use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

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
use tsf_adapters::keychain::InMemorySecretStore;
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::ledger_sessions::{
    CreateProposalAndApprovalParams, CreateSessionParams, SubmitTurnParams,
};
use tsf_adapters::time::current_unix_ms;
use tsf_bin::ui::auth::{AuthenticatedCaller, LOCAL_CAPABILITY_HEADER};
use tsf_bin::ui::console_routes::{
    HostOnboardingDryRunCheckVerifier, OnboardingDryRunCheckVerifier, OnboardingRepoHeadVerifier,
    VerifiedRepoHead,
};
use tsf_bin::ui::helper_uds::build_local_helper_router;
use tsf_bin::ui::onboarding_routes::{
    InspectedRepoSnapshot, OnboardingDryRunCheckResult, OnboardingDryRunExecutionInput,
    OnboardingDryRunExecutionOutput, OnboardingDryRunExecutor, OnboardingDryRunRequest,
    OnboardingDryRunResponse, OnboardingEnrollRequest, OnboardingInspectRequest,
    OnboardingInspectResponse, OnboardingInspector, OnboardingOpenConfigPrRequest,
    OnboardingPrOpener, OnboardingPrStatusChecker, OnboardingPrStatusRequest,
    OnboardingPrStatusResult, OnboardingProposalResponse, OpenConfigPrExecutionRequest,
    OpenConfigPrPayload, OpenedConfigPrResult, build_disposable_docker_dry_run_args,
    detect_repo_stacks, handle_onboarding_dry_run, handle_onboarding_enroll,
    handle_onboarding_inspect, handle_onboarding_open_config_pr, handle_onboarding_pr_status,
    handle_resolve_onboarding_approval, render_file_canonical_diff, synthesize_draft_project_entry,
    synthesize_draft_tsf_toml,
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
    snapshot: InspectedRepoSnapshot,
}

impl OnboardingInspector for MockInspector {
    fn inspect_repo<'a>(
        &'a self,
        _state_dir: Option<&'a Path>,
        owner: &'a str,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<InspectedRepoSnapshot, String>> + Send + 'a>> {
        let mut snap = self.snapshot.clone();
        snap.owner = owner.to_string();
        snap.repo = repo.to_string();
        Box::pin(async move { Ok(snap) })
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
}

struct MockPrOpener {
    requests: Mutex<Vec<OpenConfigPrExecutionRequest>>,
    next_pr_number: Mutex<u64>,
}

impl MockPrOpener {
    fn new(pr_number: u64) -> Self {
        Self {
            requests: Mutex::new(Vec::new()),
            next_pr_number: Mutex::new(pr_number),
        }
    }

    fn captured(&self) -> Vec<OpenConfigPrExecutionRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl OnboardingPrOpener for MockPrOpener {
    fn open_config_pr<'a>(
        &'a self,
        req: OpenConfigPrExecutionRequest,
    ) -> Pin<Box<dyn Future<Output = Result<OpenedConfigPrResult, String>> + Send + 'a>> {
        let pr_number = {
            let mut g = self.next_pr_number.lock().unwrap();
            let n = *g;
            *g += 1;
            n
        };
        let branch_name = req.branch_name.clone();
        let owner = req.owner.clone();
        let repo = req.repo.clone();
        self.requests.lock().unwrap().push(req);
        Box::pin(async move {
            Ok(OpenedConfigPrResult {
                pr_number,
                pr_url: format!("https://github.com/{owner}/{repo}/pull/{pr_number}"),
                branch_name,
                head_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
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

    let inspector = Arc::new(MockInspector {
        snapshot: InspectedRepoSnapshot {
            owner: "mikeacjones".to_string(),
            repo: "sample-rust".to_string(),
            default_branch: "main".to_string(),
            pinned_sha: INITIAL_PINNED_SHA.to_string(),
            existing_tsf_toml: None,
            detected_stacks: vec!["rust".to_string()],
        },
    });
    let dry_run = Arc::new(MockDryRunExecutor::passing());
    let pr_opener = Arc::new(MockPrOpener::new(42));
    let pr_status = Arc::new(MockPrStatusChecker::new(OnboardingPrStatusResult {
        repo: "mikeacjones/sample-rust".to_string(),
        pr_number: 42,
        pr_url: "https://github.com/mikeacjones/sample-rust/pull/42".to_string(),
        state: "open".to_string(),
        merged: false,
        default_branch: "main".to_string(),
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
        .with_ruleset_reconciler(reconciler.clone())
        .with_repo_head_verifier(head_verifier.clone())
        .with_onboarding_inspector(inspector)
        .with_onboarding_dry_run_executor(dry_run.clone())
        .with_onboarding_pr_opener(pr_opener.clone())
        .with_onboarding_pr_status_checker(pr_status.clone()),
    );

    TestHarness {
        tmp,
        state,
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

fn approve_body_for(manifest: &tsf_policy::console_contracts::ApprovalManifest) -> Value {
    serde_json::to_value(ApprovalDecisionRequest {
        decision: ApprovalDecision::Approve,
        expected_nonce: manifest.nonce.clone(),
        expected_diff_sha256: manifest.diff_sha256.clone(),
        expected_base_sha: manifest.base_sha.clone(),
        expected_validation_evidence_sha256: manifest.validation_evidence_sha256.clone(),
        expected_registry_revision: manifest.registry_revision.clone(),
        expected_policy_revision: manifest.policy_revision.clone(),
        writer_revision: 1,
    })
    .unwrap()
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
                pr_number: 42,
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
        &approve_body_for(&card1.approval),
        Some("idem-p3f-card1"),
    )
    .await;
    assert_eq!(st4_res, StatusCode::OK, "card 1 approve failed: {body4_res}");
    let card1_decision: ApprovalDecisionResponse = serde_json::from_value(body4_res).unwrap();
    assert_eq!(card1_decision.status, ApprovalStatus::Executed);
    assert!(
        card1_decision
            .execution_result
            .as_deref()
            .unwrap_or("")
            .contains("opened PR #42")
    );
    let opened_reqs = pr_opener.captured();
    assert_eq!(opened_reqs.len(), 1);
    assert_eq!(opened_reqs[0].branch_name, "tsf/onboard-11111111");
    assert_eq!(opened_reqs[0].base_sha, INITIAL_PINNED_SHA);
    assert_eq!(
        opened_reqs[0].tsf_toml.as_deref(),
        Some(inspect.draft_tsf_toml.as_str())
    );

    // ------------------------------------------------------------------
    // Step 5: POST /local/v1/onboarding/pr-status (unmerged -> merged + post-merge HEAD)
    // ------------------------------------------------------------------
    let (st5_open, body5_open) = post_local_json(
        &router,
        "/local/v1/onboarding/pr-status",
        &json!({
            "repo": "mikeacjones/sample-rust",
            "pr_number": 42,
            "default_branch": "main",
        }),
        None,
    )
    .await;
    assert_eq!(st5_open, StatusCode::OK);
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
            "pr_number": 42,
            "default_branch": "main",
        }),
        None,
    )
    .await;
    assert_eq!(st5_merged, StatusCode::OK);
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
        &approve_body_for(&card2.approval),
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
        state, pr_opener, ..
    } = build_test_harness();
    let uds_router = build_local_helper_router(
        state.clone(),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let watch_toml = "version = 1\nname = \"nightly-watch\"\n";

    // Create a `pipeline_authoring` session, a real turn, and a `config.open_pr` approval card.
    let now_ms = current_unix_ms();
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
        let mut extra_files = BTreeMap::new();
        extra_files.insert(".tsf/watches/nightly.toml".to_string(), watch_toml.to_string());
        let payload = OpenConfigPrPayload {
            repo: "mikeacjones/sample-rust".to_string(),
            default_branch: "main".to_string(),
            base_sha: INITIAL_PINNED_SHA.to_string(),
            branch_name: "tsf/pipeline-11111111".to_string(),
            tsf_toml: Some(draft_toml.clone()),
            tsf_toml_sha256: Some(sha256_hex(draft_toml.as_bytes())),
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
                diff_text: Some(render_file_canonical_diff(".tsf.toml", "", &draft_toml)),
                canonical_payload: serde_json::to_string(&payload).unwrap(),
                validation_evidence_sha256: Some(sha256_hex(draft_toml.as_bytes())),
                registry_revision: None,
                policy_revision: Some("sha256:test".into()),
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
    let dec: ApprovalDecisionResponse = serde_json::from_value(body_ok).unwrap();
    assert_eq!(dec.status, ApprovalStatus::Executed);
    let captured = pr_opener.captured();
    assert_eq!(captured.len(), 1);
    assert_eq!(
        captured[0].extra_files.get(".tsf/watches/nightly.toml").map(String::as_str),
        Some(watch_toml)
    );
}

#[test]
fn p3f_disposable_docker_dry_run_args_and_stack_detection_invariants() {
    let tmp = TempDir::new().unwrap();
    fs::write(tmp.path().join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
    fs::write(tmp.path().join("project.yml"), "name: Demo\n").unwrap();
    let stacks = detect_repo_stacks(tmp.path());
    assert!(stacks.contains(&"rust".to_string()));
    assert!(stacks.contains(&"xcode".to_string()));

    let draft = synthesize_draft_tsf_toml("main", &stacks);
    let parsed = RepoConfig::from_toml_str(&draft).unwrap();
    assert_eq!(parsed.runner.pool, RunnerPool::MacosXcode);
    assert!(parsed.runner.timeout_minutes <= 40);

    // Hardened Docker arguments MUST isolate network, filesystem, and capabilities.
    let args = build_disposable_docker_dry_run_args(
        tmp.path(),
        "tsf-linux-runner:latest",
        RunnerPool::LinuxStandard,
        "cargo test --workspace",
    )
    .unwrap();
    assert!(args.contains(&"--rm".to_string()));
    assert!(args.contains(&"--network=none".to_string()));
    assert!(args.contains(&"--read-only".to_string()));
    assert!(args.contains(&"--cap-drop=ALL".to_string()));
    assert!(args.contains(&"--security-opt=no-new-privileges:true".to_string()));
    assert!(args.contains(&"/tmp:rw,noexec,nosuid,size=1g".to_string()));
    assert!(args.iter().any(|a| a.ends_with(":/workspace")));

    // `macos-xcode` MUST NEVER use Docker (must use disposable Tart VM over softnet).
    assert!(
        build_disposable_docker_dry_run_args(
            tmp.path(),
            "tsf-linux-runner:latest",
            RunnerPool::MacosXcode,
            "xcodebuild test",
        )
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
