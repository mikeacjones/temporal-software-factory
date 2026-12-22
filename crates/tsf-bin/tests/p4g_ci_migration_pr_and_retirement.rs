//! Phase 4G (`#134`) integration test suite:
//! Local-Only Operator CI Retirement (`onboarding.open_ci_migration_pr`),
//! Required-Check Reconciliation (`onboarding.reconcile_required_checks`),
//! `workflow` OAuth Scope Verification & `0600` Reviewed `.patch` Fallback,
//! Crash-Safe Startup Reconciliation (blocking & async) with `github.com` Pinning,
//! MCP `repo_onboarding` Session Parity, and Tart `disk.img` SHA-256 Caching.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::oneshot;
use tower::ServiceExt as _;
use tsf_activities::automerge::RulesetProtectionReconciler;
use tsf_activities::webhook::StaticProjectsProvider;
use tsf_adapters::ci_workflow_editor::generate_ci_migration_pr_branch_name;
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::gh_rulesets::{
    ReconcileRepoProtectionsRequest, ReconcileRequiredChecksOutcome, RepoProtectionReport,
    compute_required_checks_snapshot_sha256, is_forbidden_tsf_context,
};
use tsf_adapters::keychain::InMemorySecretStore;
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::ledger_sessions::{
    ClaimApprovalParams, CreateProposalAndApprovalParams, CreateSessionParams, SubmitTurnParams,
};
use tsf_adapters::mcp_session::{
    McpSessionContext, McpSessionServer, OnboardingRulesetsPreviewProvider,
    TOOL_SESSION_PROPOSE_ACTION,
};
use tsf_adapters::onboarding_receipt::{
    OnboardingDryRunCheckReceipt, begin_onboarding_dry_run_attempt,
    empty_onboarding_extra_files_sha256,
    publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch,
    read_verified_onboarding_receipt_and_plan_v2,
};
use tsf_adapters::runner::RunnerError;
use tsf_adapters::runner_backend::{
    AdmittedExecutionPlan, BoxRunnerBackendFuture, CancellationToken, CleanupOutcome,
    ExecutionOutcome, ResourceOwnership, RunnerBackend, RunnerBackendRegistry, RunnerWorkload,
    hash_tart_disk_image_cached,
};
use tsf_adapters::signing::generate_ed25519_signing_key;
use tsf_bin::ui::auth::LOCAL_CAPABILITY_HEADER;
use tsf_bin::ui::ci_migration_ops::{
    ERROR_CODE_RETIRED_JOB_STILL_REQUIRED, FALLBACK_REASON_MISSING_WORKFLOW_SCOPE,
    LiveGhOnboardingCiMigrationPrOpener, OnboardingCiMigrationPrOpener,
    OpenCiMigrationPrExecutionRequest, OperatorWorkflowScopeStatus,
    write_ci_migration_commit_record_atomic, write_ci_migration_pr_evidence_atomic,
    write_required_checks_snapshot_atomic,
};
use tsf_bin::ui::console_routes::{
    ApprovalReconciliationOutcome, DefaultApprovalOperationExecutor, OnboardingRepoHeadVerifier,
    VerifiedRepoHead,
};
use tsf_bin::ui::helper_uds::{send_http1_over_uds, spawn_console_helper_uds_server};
use tsf_bin::ui::onboarding_routes::{
    InspectedRepoSnapshot, OnboardingInspector, OpenConfigPrError, OpenedConfigPrResult,
    PinnedRepoFilesSnapshot,
};
use tsf_bin::ui::{UiConsoleConfig, UiConsoleState, build_console_router};
use tsf_policy::ci_migration::{
    ArchitectureExecutionMode, ArchitectureParity, CiCoverageEntry, CiDisposition, CiMigrationPlan,
    DryRunGroupExecutionEvidence, OnboardingDryRunCheckReceiptV2, PullRequestActivityScope,
    TriggerSelector, WorkflowInventoryEntry, compute_plan_coverage_matrix_sha256,
};
use tsf_policy::config::ProjectsConfig;
use tsf_policy::console_contracts::{
    ApprovalDecision, ApprovalDecisionRequest, ApprovalManifest, ApprovalStatus, CallerAuthority,
    ConsoleDevicePlatform, ERROR_CODE_LOCAL_UDS_REQUIRED, ProposalKind, ProposalOrigin,
    RequiredAuthority, SessionExecutionMode, SessionProfile,
};
use tsf_policy::console_contracts_v2::{
    OnboardingCiMigrationPrOutcomeV2, OnboardingCiMigrationPrResponseV2,
    OnboardingReconcileRequiredChecksResponseV2, RequiredStatusCheckEntry,
    RequiredStatusCheckSource, RequiredStatusChecksSnapshot, RulesetRequiredChecksSnapshot,
};
use tsf_policy::execution_plan::{
    CapacityGroupId, PlatformId, RunnerCapabilities, RunnerCapability, RunnerIsolationProfile,
    RunnerPlatformDescriptor,
};
use tsf_policy::fault::CheckRunConclusion;
use tsf_policy::harness::QuotaReserves;
use tsf_policy::identity::{GitHostId, RepositoryRef, VerificationTarget};
use tsf_policy::trigger::{
    BrakePublicationIntent, BrakePublicationPolicy, PublicationReceipt,
    deterministic_brake_external_id,
};
use tsf_policy::webhook::CidrAllowlist;
use zeroize::Zeroizing;

const SHELFARR_CI_YML: &str = r#"name: CI

# Preserve top-level comment on triggers
on:
  push:
    branches: [main]
  pull_request:
  workflow_dispatch:

concurrency:
  group: ci-${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true

permissions:
  contents: read

jobs:
  rust-and-openapi:
    name: Rust Tests & OpenAPI Drift
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4
      - name: Run Rust checks
        run: cargo test --workspace --locked

  playwright-e2e:
    name: Playwright E2E
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4
      - name: Run E2E
        working-directory: web
        run: npm run test:e2e
      - name: Upload Playwright failure artifacts
        if: failure()
        uses: actions/upload-artifact@v4
        with:
          name: playwright-failure-artifacts
          path: |
            web/test-results/
            web/playwright-report/
          if-no-files-found: ignore

  # Keep container verification until TartLinuxRunner parity is complete
  container:
    name: Container Build & Verification
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4
      - name: Verify container
        run: ./scripts/verify-container.sh shelfarr:ci
"#;

const SHELFARR_RELEASE_YML: &str = r#"name: Release

on:
  push:
    branches: [main]
    tags: ["v*"]
  workflow_dispatch:

permissions:
  contents: read
  packages: write

jobs:
  publish:
    name: Build & Push Private GHCR Image
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4
  deploy:
    name: Dispatch nas-management media-stack deploy
    needs: publish
    runs-on: ubuntu-latest
    steps:
      - name: Dispatch
        run: echo "deploy"
"#;

const SHELFARR_TSF_TOML: &str = r#"version = 2

[runner]
os = "linux"
resources = "heavy"
requires = ["rust", "node22"]
timeout_minutes = 35
caches = ["cargo", "npm"]

[[check_groups]]
name = "rust-and-web"
os = "linux"
resources = "heavy"
requires = ["rust", "node22"]
checks = [
  { name = "rust-checks", tier = "hermetic", cmd = "cargo test --workspace --locked" }
]

[[check_groups]]
name = "playwright-e2e"
os = "linux"
resources = "heavy"
requires = ["rust", "node22", "playwright-chromium"]
checks = [
  { name = "e2e", tier = "host", cmd = "cd web && npm run test:e2e" }
]
artifacts_on_failure = ["web/test-results/**", "web/playwright-report/**"]

[[check_groups]]
name = "container-verify"
os = "linux"
resources = "heavy"
requires = ["docker-build", "docker-run", "container-verify"]
checks = [
  { name = "docker-verify", tier = "host", cmd = "./scripts/verify-container.sh shelfarr:ci" }
]
"#;

const BASE_SHA: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b";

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
        .insert(ConnectInfo(SocketAddr::new(ip, 54321)));
    req
}

async fn read_json_body(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

// ---------------------------------------------------------------------------
// Deterministic Test Doubles
// ---------------------------------------------------------------------------

struct StubOnboardingInspector {
    default_branch: String,
    base_sha: String,
    files: BTreeMap<String, String>,
    pinned_hosts: Arc<Mutex<Vec<String>>>,
}

impl StubOnboardingInspector {
    fn new(files: BTreeMap<String, String>) -> Self {
        Self {
            default_branch: "main".to_string(),
            base_sha: BASE_SHA.to_string(),
            files,
            pinned_hosts: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

fn approve_req_for(manifest: &ApprovalManifest, writer_revision: i64) -> ApprovalDecisionRequest {
    ApprovalDecisionRequest {
        decision: ApprovalDecision::Approve,
        expected_nonce: manifest.nonce.clone(),
        expected_diff_sha256: manifest.diff_sha256.clone(),
        expected_base_sha: manifest.base_sha.clone(),
        expected_validation_evidence_sha256: manifest.validation_evidence_sha256.clone(),
        expected_registry_revision: manifest.registry_revision.clone(),
        expected_policy_revision: manifest.policy_revision.clone(),
        writer_revision,
    }
}

fn minimal_valid_host_toml(git_hosts_section: &str) -> String {
    format!(
        r#"
version = 1

[temporal]
profile = "tsf"

[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:7334"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.0/8"]

[capacity]
total_ram_gib = 128
host_reserve_gib = 32
linux_pool_gib = 48
macos_slot_gib = 24
macos_slots = 2
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 60
run_archive_ceiling_gib = 40
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 1
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 15
reserve_pct_agy_3p = 15
reserve_pct_codex_chatgpt = 15

[signing]
committer_name = "tsf-factory[bot]"
committer_email = "tsf-factory@example.com"
ssh_signing_keychain_account = "tsf-ssh-sign"
codesign_cert_sha1 = "0123456789abcdef0123456789abcdef01234567"

[github]

[observability]
ops_repo = "mikeacjones/tsf-ops"
desktop_notifications = false

[[capacity_groups]]
id = "studio-linux"
memory_mib = 49152
max_concurrent_runs = 6

[[capacity_groups]]
id = "studio-linux-vm"
memory_mib = 12288
max_concurrent_runs = 3

[[runner_platforms]]
id = "studio-linux-web"
adapter = "docker"
runtime = "orbstack"
image = "tsf-linux-web-runner@sha256:2222222222222222222222222222222222222222222222222222222222222222"
capacity_group = "studio-linux"
os = "linux"
arch = "arm64"
isolation = "container_egress_guarded"
capabilities = ["linux", "arm64", "rust", "zig", "python3", "node22", "playwright-chromium"]

[[runner_platforms]]
id = "studio-linux-container-vm"
adapter = "tart_linux"
base_image = "tsf-linux-docker-arm64@sha256:3333333333333333333333333333333333333333333333333333333333333333"
capacity_group = "studio-linux-vm"
os = "linux"
arch = "arm64"
isolation = "disposable_vm_softnet"
capabilities = ["linux", "arm64", "docker-build", "docker-run", "container-verify"]

{git_hosts_section}
"#
    )
}

impl OnboardingInspector for StubOnboardingInspector {
    fn inspect_repo<'a>(
        &'a self,
        _state_dir: Option<&'a Path>,
        owner: &'a str,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<InspectedRepoSnapshot, String>> + Send + 'a>> {
        let default_branch = self.default_branch.clone();
        let pinned_sha = self.base_sha.clone();
        let existing_tsf_toml = self.files.get(".tsf.toml").cloned();
        let owner_s = owner.to_string();
        let repo_s = repo.to_string();
        Box::pin(async move {
            Ok(InspectedRepoSnapshot {
                owner: owner_s,
                repo: repo_s,
                default_branch,
                pinned_sha,
                existing_tsf_toml,
                detected_stacks: vec!["rust".into()],
            })
        })
    }

    fn read_pinned_files<'a>(
        &'a self,
        _state_dir: Option<&'a Path>,
        _owner: &'a str,
        _repo: &'a str,
        base_sha: &'a str,
        paths: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<PinnedRepoFilesSnapshot, String>> + Send + 'a>> {
        let default_branch = self.default_branch.clone();
        let mut selected: BTreeMap<String, Option<String>> = BTreeMap::new();
        for p in paths {
            selected.insert(p.clone(), self.files.get(p).cloned());
        }
        let sha = base_sha.to_string();
        Box::pin(async move {
            Ok(PinnedRepoFilesSnapshot {
                default_branch,
                base_sha: sha,
                files: selected,
            })
        })
    }

    fn pinned_to_hostname(&self, hostname: &str) -> Option<Arc<dyn OnboardingInspector>> {
        self.pinned_hosts.lock().unwrap().push(hostname.to_string());
        Some(Arc::new(Self {
            default_branch: self.default_branch.clone(),
            base_sha: self.base_sha.clone(),
            files: self.files.clone(),
            pinned_hosts: Arc::clone(&self.pinned_hosts),
        }))
    }
}

struct StubRepoHeadVerifier {
    default_branch: String,
    head_sha: String,
    tsf_toml_raw: String,
    pinned_hosts: Arc<Mutex<Vec<String>>>,
}

impl StubRepoHeadVerifier {
    fn new(head_sha: impl Into<String>, tsf_toml_raw: impl Into<String>) -> Self {
        Self {
            default_branch: "main".to_string(),
            head_sha: head_sha.into(),
            tsf_toml_raw: tsf_toml_raw.into(),
            pinned_hosts: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl OnboardingRepoHeadVerifier for StubRepoHeadVerifier {
    fn verify_live_head_and_tsf_toml<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _expected_base_sha: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<VerifiedRepoHead, String>> + Send + 'a>> {
        let default_branch = self.default_branch.clone();
        let head_sha = self.head_sha.clone();
        let tsf_toml_raw = self.tsf_toml_raw.clone();
        let tsf_toml_sha256 = sha256_hex(tsf_toml_raw.as_bytes());
        Box::pin(async move {
            Ok(VerifiedRepoHead {
                default_branch,
                head_sha,
                tsf_toml_raw,
                tsf_toml_sha256,
            })
        })
    }

    fn pinned_to_hostname(&self, hostname: &str) -> Option<Arc<dyn OnboardingRepoHeadVerifier>> {
        self.pinned_hosts.lock().unwrap().push(hostname.to_string());
        Some(Arc::new(Self {
            default_branch: self.default_branch.clone(),
            head_sha: self.head_sha.clone(),
            tsf_toml_raw: self.tsf_toml_raw.clone(),
            pinned_hosts: Arc::clone(&self.pinned_hosts),
        }))
    }
}

struct MockRulesetReconciler {
    required_contexts: Arc<Mutex<Vec<String>>>,
    pinned_hosts: Arc<Mutex<Vec<String>>>,
    /// Optional drift injected right before `remove_required_status_checks` checks the live
    /// protection state against `expected_pre_snapshot` (P1 #8 regression test).
    drift_before_remove: Arc<Mutex<Option<Vec<String>>>>,
}

impl MockRulesetReconciler {
    fn new(contexts: Vec<&str>) -> Self {
        Self {
            required_contexts: Arc::new(Mutex::new(
                contexts.into_iter().map(str::to_string).collect(),
            )),
            pinned_hosts: Arc::new(Mutex::new(Vec::new())),
            drift_before_remove: Arc::new(Mutex::new(None)),
        }
    }

    fn with_drift_before_remove(self, drifted_contexts: Vec<&str>) -> Self {
        *self.drift_before_remove.lock().unwrap() = Some(
            drifted_contexts
                .into_iter()
                .map(str::to_string)
                .collect(),
        );
        self
    }
}

impl RulesetProtectionReconciler for MockRulesetReconciler {
    fn reconcile_protections(
        &self,
        req: &ReconcileRepoProtectionsRequest,
    ) -> Result<RepoProtectionReport, String> {
        Ok(RepoProtectionReport {
            repo: format!("{}/{}", req.owner, req.repo),
            role: req.role,
            dry_run: req.dry_run,
            default_branch: tsf_adapters::gh_rulesets::RulesetReconcileOutcome {
                name: "tsf-default-branch".into(),
                action: "unchanged".into(),
                ruleset_id: Some(1),
                applied: false,
            },
            immutable_tags: tsf_adapters::gh_rulesets::RulesetReconcileOutcome {
                name: "tsf-immutable-tags".into(),
                action: "unchanged".into(),
                ruleset_id: Some(2),
                applied: false,
            },
            immutable_releases: tsf_adapters::gh_rulesets::ImmutableReleasesOutcome {
                action: "already_enabled".into(),
                applied: false,
            },
        })
    }

    fn pinned_to_hostname(&self, hostname: &str) -> Option<Arc<dyn RulesetProtectionReconciler>> {
        self.pinned_hosts.lock().unwrap().push(hostname.to_string());
        Some(Arc::new(Self {
            required_contexts: Arc::clone(&self.required_contexts),
            pinned_hosts: Arc::clone(&self.pinned_hosts),
            drift_before_remove: Arc::clone(&self.drift_before_remove),
        }))
    }

    fn inspect_required_status_checks(
        &self,
        owner: &str,
        repo: &str,
        default_branch: &str,
    ) -> Result<RequiredStatusChecksSnapshot, String> {
        let contexts = self.required_contexts.lock().unwrap().clone();
        let checks = contexts
            .iter()
            .map(|ctx| RequiredStatusCheckEntry {
                source: RequiredStatusCheckSource::Ruleset,
                ruleset_id: Some(77),
                ruleset_name: Some("tsf-default-branch".into()),
                context: ctx.clone(),
                integration_id: if ctx == "tsf/check" { Some(12345) } else { None },
            })
            .collect();
        Ok(RequiredStatusChecksSnapshot {
            repo: format!("{owner}/{repo}"),
            default_branch: default_branch.to_string(),
            checks,
            raw_branch_protection_contexts: Vec::new(),
            raw_ruleset_snapshots: vec![RulesetRequiredChecksSnapshot {
                ruleset_id: 77,
                ruleset_name: "tsf-default-branch".into(),
                contexts,
                raw_ruleset_json: json!({"id": 77, "name": "tsf-default-branch"}).to_string(),
            }],
        })
    }

    fn remove_required_status_checks(
        &self,
        owner: &str,
        repo: &str,
        default_branch: &str,
        _expected_head_sha: &str,
        contexts_to_remove: &[String],
        expected_pre_snapshot: Option<&RequiredStatusChecksSnapshot>,
    ) -> Result<ReconcileRequiredChecksOutcome, String> {
        if let Some(drifted) = self.drift_before_remove.lock().unwrap().take() {
            *self.required_contexts.lock().unwrap() = drifted;
        }
        let pre = self.inspect_required_status_checks(owner, repo, default_branch)?;
        if let Some(expected) = expected_pre_snapshot {
            let expected_sha =
                compute_required_checks_snapshot_sha256(expected).map_err(|e| e.to_string())?;
            let live_sha =
                compute_required_checks_snapshot_sha256(&pre).map_err(|e| e.to_string())?;
            if expected_sha != live_sha {
                return Err(format!(
                    "required_checks_snapshot_drift: expected={expected_sha} live={live_sha}"
                ));
            }
        }
        let remove_lower: BTreeSet<String> = contexts_to_remove
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .collect();
        if contexts_to_remove
            .iter()
            .any(|c| is_forbidden_tsf_context(c))
        {
            return Err("refusing to remove tsf/* context".into());
        }
        let mut guard = self.required_contexts.lock().unwrap();
        let mut removed = Vec::new();
        guard.retain(|ctx| {
            if remove_lower.contains(&ctx.trim().to_ascii_lowercase()) {
                removed.push(ctx.clone());
                false
            } else {
                true
            }
        });
        drop(guard);
        let post = self.inspect_required_status_checks(owner, repo, default_branch)?;
        let remaining = post.all_context_names();
        Ok(ReconcileRequiredChecksOutcome {
            repo: format!("{owner}/{repo}"),
            default_branch: default_branch.to_string(),
            removed_contexts: removed,
            remaining_required_checks: remaining,
            pre_change_snapshot: pre,
            applied: true,
        })
    }
}

struct MockMcpRulesetsPreviewProvider {
    reconciler: Arc<MockRulesetReconciler>,
}

impl OnboardingRulesetsPreviewProvider for MockMcpRulesetsPreviewProvider {
    fn preview_rulesets(
        &self,
        _entry: &tsf_policy::config::ProjectEntry,
        _app_ids_by_owner: &BTreeMap<String, u64>,
    ) -> Result<Vec<RepoProtectionReport>, String> {
        Ok(Vec::new())
    }

    fn inspect_required_status_checks(
        &self,
        owner: &str,
        repo: &str,
        default_branch: &str,
    ) -> Result<RequiredStatusChecksSnapshot, String> {
        self.reconciler
            .inspect_required_status_checks(owner, repo, default_branch)
    }
}

struct RecordingCiMigrationPrOpener {
    has_workflow_scope: bool,
    pinned_hostname: Option<String>,
    open_calls: Arc<AtomicUsize>,
    recorded_requests: Arc<Mutex<Vec<OpenCiMigrationPrExecutionRequest>>>,
    pinned_hosts: Arc<Mutex<Vec<String>>>,
}

impl RecordingCiMigrationPrOpener {
    fn new(has_workflow_scope: bool) -> Self {
        Self {
            has_workflow_scope,
            pinned_hostname: None,
            open_calls: Arc::new(AtomicUsize::new(0)),
            recorded_requests: Arc::new(Mutex::new(Vec::new())),
            pinned_hosts: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl OnboardingCiMigrationPrOpener for RecordingCiMigrationPrOpener {
    fn check_operator_workflow_scope<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = OperatorWorkflowScopeStatus> + Send + 'a>> {
        let ok = self.has_workflow_scope;
        Box::pin(async move {
            if ok {
                OperatorWorkflowScopeStatus::Verified {
                    scopes: BTreeSet::from(["repo".into(), "workflow".into()]),
                }
            } else {
                OperatorWorkflowScopeStatus::Missing {
                    observed_scopes: BTreeSet::from(["repo".into()]),
                    reason: "operator token only has 'repo' scope, missing 'workflow'".into(),
                }
            }
        })
    }

    fn open_ci_migration_pr<'a>(
        &'a self,
        req: OpenCiMigrationPrExecutionRequest,
    ) -> Pin<Box<dyn Future<Output = Result<OpenedConfigPrResult, OpenConfigPrError>> + Send + 'a>>
    {
        let open_calls = Arc::clone(&self.open_calls);
        let recorded = Arc::clone(&self.recorded_requests);
        let pinned_host = self.pinned_hostname.clone();
        Box::pin(async move {
            assert_eq!(
                pinned_host.as_deref(),
                Some("github.com"),
                "CI migration PR opener MUST be pinned to github.com"
            );
            open_calls.fetch_add(1, Ordering::SeqCst);
            recorded.lock().unwrap().push(req.clone());
            Ok(OpenedConfigPrResult {
                pr_number: 43,
                pr_url: format!("https://github.com/{}/{}/pull/43", req.owner, req.repo),
                branch_name: req.branch_name,
                head_sha: "5c338888e5ee2fd72d7f995f59752e13c5e232e4".to_string(),
                default_branch: req.default_branch,
            })
        })
    }

    fn pinned_to_hostname(
        &self,
        hostname: &str,
    ) -> Option<Arc<dyn OnboardingCiMigrationPrOpener>> {
        self.pinned_hosts.lock().unwrap().push(hostname.to_string());
        Some(Arc::new(Self {
            has_workflow_scope: self.has_workflow_scope,
            pinned_hostname: Some(hostname.to_string()),
            open_calls: Arc::clone(&self.open_calls),
            recorded_requests: Arc::clone(&self.recorded_requests),
            pinned_hosts: Arc::clone(&self.pinned_hosts),
        }))
    }
}

// ---------------------------------------------------------------------------
// Fixture Builder Helpers
// ---------------------------------------------------------------------------

struct ShelfarrFixture {
    _tmp: TempDir,
    state_dir: PathBuf,
    ledger: Arc<Mutex<RunsLedger>>,
    projects_cfg: ProjectsConfig,
    ci_sha: String,
    release_sha: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BrakeFixtureMode {
    Both,
    BaseBranchOnly,
    PullRequestOnly,
    StalePreReceipt,
    /// Pre-receipt execution (`created_at_ms < verified_at_ms`) retried and published AFTER
    /// `verified_at_ms` (`published_at_ms >= verified_at_ms`) -> MUST fail closed (Round 4 P1-5)!
    RetriedPreReceipt,
    None,
}

fn publish_live_brake_pair(ledger: &RunsLedger, head_sha: &str, published_at_ms: i64, suffix: &str) {
    let ext_id = deterministic_brake_external_id(
        "shelfarr",
        &format!("workitem/mikeacjones/shelfarr/base/main/{suffix}"),
        &format!("01JP4GBASE{suffix}"),
    );
    let intent = BrakePublicationIntent {
        external_id: ext_id.clone(),
        project_id: "shelfarr".into(),
        workitem_id: format!("workitem/mikeacjones/shelfarr/base/main/{suffix}"),
        run_id: format!("01JP4GBASE{suffix}"),
        repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None).unwrap(),
        head_sha: head_sha.into(),
        policy: BrakePublicationPolicy::BaseBranch,
        conclusion: CheckRunConclusion::Success,
        summary_title: "tsf/check passed on main".into(),
        summary_markdown: "All check groups green".into(),
        context_name: Some("tsf/check".into()),
        created_at_ms: published_at_ms - 500,
        pr_number: None,
        verification_target: Some(VerificationTarget::BaseBranch),
    };
    ledger.upsert_brake_publication_intent(&intent).unwrap();
    ledger
        .record_brake_publication_attempt_result(
            &ext_id,
            Ok(&PublicationReceipt {
                external_id: ext_id.clone(),
                external_check_id: Some(format!("9991{suffix}")),
                published_sha: head_sha.into(),
                context_name: "tsf/check".into(),
                published_at_ms,
            }),
            published_at_ms,
            false,
        )
        .unwrap();
    let base_tsf_sha = sha256_hex(SHELFARR_TSF_TOML.as_bytes());
    ledger
        .record_brake_publication_coverage(
            &ext_id,
            Some(&base_tsf_sha),
            &[
                "rust-and-web".into(),
                "playwright-e2e".into(),
                "container-verify".into(),
            ],
        )
        .unwrap();

    let ext_id_pr = deterministic_brake_external_id(
        "shelfarr",
        &format!("workitem/mikeacjones/shelfarr/pr/42/{suffix}"),
        &format!("01JP4GPR42{suffix}"),
    );
    let intent_pr = BrakePublicationIntent {
        external_id: ext_id_pr.clone(),
        project_id: "shelfarr".into(),
        workitem_id: format!("workitem/mikeacjones/shelfarr/pr/42/{suffix}"),
        run_id: format!("01JP4GPR42{suffix}"),
        repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None).unwrap(),
        head_sha: head_sha.into(),
        policy: BrakePublicationPolicy::PullRequest,
        conclusion: CheckRunConclusion::Success,
        summary_title: "tsf/check passed on PR #42".into(),
        summary_markdown: "All check groups green on PR".into(),
        context_name: Some("tsf/check".into()),
        created_at_ms: published_at_ms - 250,
        pr_number: Some(42),
        verification_target: Some(VerificationTarget::PullRequestHead),
    };
    ledger.upsert_brake_publication_intent(&intent_pr).unwrap();
    ledger
        .record_brake_publication_attempt_result(
            &ext_id_pr,
            Ok(&PublicationReceipt {
                external_id: ext_id_pr.clone(),
                external_check_id: Some(format!("9992{suffix}")),
                published_sha: head_sha.into(),
                context_name: "tsf/check".into(),
                published_at_ms: published_at_ms + 100,
            }),
            published_at_ms + 100,
            false,
        )
        .unwrap();
    let tsf_sha = sha256_hex(SHELFARR_TSF_TOML.as_bytes());
    ledger
        .record_brake_publication_coverage(
            &ext_id_pr,
            Some(&tsf_sha),
            &[
                "rust-and-web".into(),
                "playwright-e2e".into(),
                "container-verify".into(),
            ],
        )
        .unwrap();
}

fn setup_shelfarr_fixture_with_options(
    container_migrated: bool,
    brake_mode: BrakeFixtureMode,
    publish_base_checks: bool,
    host_toml_override: Option<&str>,
) -> ShelfarrFixture {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().to_path_buf();

    let host_toml = minimal_valid_host_toml(host_toml_override.unwrap_or(
        r#"
[git_hosts.github]
adapter = "github"

[ticket_trackers.github]
adapter = "github"
"#,
    ));
    fs::write(state_dir.join("host.toml"), host_toml).unwrap();

    let projects_toml = format!(
        r#"
version = 1

[[projects]]
project_id = "shelfarr"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "github"

[projects.ci]
publish_base_checks = {publish_base_checks}

[[projects.repos]]
git_host = "github"
repository = "mikeacjones/shelfarr"
role = "primary"
"#
    );
    fs::write(state_dir.join("projects.toml"), &projects_toml).unwrap();
    let projects_cfg = ProjectsConfig::from_toml_str(&projects_toml).unwrap();

    let ledger = RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap();

    // Receipt v2 `verified_at_ms` is `1_766_000_002_000`; post-receipt live publications have BOTH
    // `created_at_ms >= 1_766_000_002_000` AND `published_at_ms >= 1_766_000_002_000`.
    let (created_ts, pub_ts) = match brake_mode {
        BrakeFixtureMode::StalePreReceipt => (1_766_000_000_500, 1_766_000_001_000),
        BrakeFixtureMode::RetriedPreReceipt => (1_766_000_001_000, 1_766_000_003_000),
        _ => (1_766_000_002_500, 1_766_000_003_000),
    };

    if matches!(
        brake_mode,
        BrakeFixtureMode::Both
            | BrakeFixtureMode::BaseBranchOnly
            | BrakeFixtureMode::StalePreReceipt
            | BrakeFixtureMode::RetriedPreReceipt
    ) {
        let ext_id = deterministic_brake_external_id(
            "shelfarr",
            "workitem/mikeacjones/shelfarr/base/main",
            "01JP4G00000000000000000001",
        );
        let intent = BrakePublicationIntent {
            external_id: ext_id.clone(),
            project_id: "shelfarr".into(),
            workitem_id: "workitem/mikeacjones/shelfarr/base/main".into(),
            run_id: "01JP4G00000000000000000001".into(),
            repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                .unwrap(),
            head_sha: BASE_SHA.into(),
            policy: BrakePublicationPolicy::BaseBranch,
            conclusion: CheckRunConclusion::Success,
            summary_title: "tsf/check passed on main".into(),
            summary_markdown: "All check groups green".into(),
            context_name: Some("tsf/check".into()),
            created_at_ms: created_ts,
            pr_number: None,
            verification_target: Some(VerificationTarget::BaseBranch),
        };
        ledger.upsert_brake_publication_intent(&intent).unwrap();
        ledger
            .record_brake_publication_attempt_result(
                &ext_id,
                Ok(&PublicationReceipt {
                    external_id: ext_id.clone(),
                    external_check_id: Some("999001".into()),
                    published_sha: BASE_SHA.into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: pub_ts,
                }),
                pub_ts,
                false,
            )
            .unwrap();
        let base_tsf_sha = sha256_hex(SHELFARR_TSF_TOML.as_bytes());
        ledger
            .record_brake_publication_coverage(
                &ext_id,
                Some(&base_tsf_sha),
                &[
                    "rust-and-web".into(),
                    "playwright-e2e".into(),
                    "container-verify".into(),
                ],
            )
            .unwrap();
    }
    if matches!(
        brake_mode,
        BrakeFixtureMode::Both
            | BrakeFixtureMode::PullRequestOnly
            | BrakeFixtureMode::StalePreReceipt
            | BrakeFixtureMode::RetriedPreReceipt
    ) {
        let ext_id_pr = deterministic_brake_external_id(
            "shelfarr",
            "workitem/mikeacjones/shelfarr/pr/42",
            "01JP4G00000000000000000002",
        );
        let intent_pr = BrakePublicationIntent {
            external_id: ext_id_pr.clone(),
            project_id: "shelfarr".into(),
            workitem_id: "workitem/mikeacjones/shelfarr/pr/42".into(),
            run_id: "01JP4G00000000000000000002".into(),
            repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                .unwrap(),
            head_sha: BASE_SHA.into(),
            policy: BrakePublicationPolicy::PullRequest,
            conclusion: CheckRunConclusion::Success,
            summary_title: "tsf/check passed on PR #42".into(),
            summary_markdown: "All check groups green on PR".into(),
            context_name: Some("tsf/check".into()),
            created_at_ms: created_ts + 100,
            pr_number: Some(42),
            verification_target: Some(VerificationTarget::PullRequestHead),
        };
        ledger.upsert_brake_publication_intent(&intent_pr).unwrap();
        ledger
            .record_brake_publication_attempt_result(
                &ext_id_pr,
                Ok(&PublicationReceipt {
                    external_id: ext_id_pr.clone(),
                    external_check_id: Some("999002".into()),
                    published_sha: BASE_SHA.into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: pub_ts + 100,
                }),
                pub_ts + 100,
                false,
            )
            .unwrap();
        let pr_tsf_sha = sha256_hex(SHELFARR_TSF_TOML.as_bytes());
        ledger
            .record_brake_publication_coverage(
                &ext_id_pr,
                Some(&pr_tsf_sha),
                &[
                    "rust-and-web".into(),
                    "playwright-e2e".into(),
                    "container-verify".into(),
                ],
            )
            .unwrap();
    }

    // Publish verified v1 + v2 dry-run receipt & CiMigrationPlan atomically!
    let ci_sha = sha256_hex(SHELFARR_CI_YML.as_bytes());
    let release_sha = sha256_hex(SHELFARR_RELEASE_YML.as_bytes());
    let tsf_toml_sha = sha256_hex(SHELFARR_TSF_TOML.as_bytes());

    let pr_trig = TriggerSelector::PullRequest {
        branches: BTreeSet::new(),
        branches_ignore: BTreeSet::new(),
        paths: BTreeSet::new(),
        paths_ignore: BTreeSet::new(),
        types: BTreeSet::new(),
        activity_scope: PullRequestActivityScope::HeadUpdatesOnly,
    };
    let push_main = TriggerSelector::Push {
        branches: BTreeSet::from(["main".into()]),
        branches_ignore: BTreeSet::new(),
        tags: BTreeSet::new(),
        tags_ignore: BTreeSet::new(),
        paths: BTreeSet::new(),
        paths_ignore: BTreeSet::new(),
    };
    let inventory = vec![
        WorkflowInventoryEntry {
            path: ".github/workflows/ci.yml".into(),
            blob_sha256: ci_sha.clone(),
            workflow_name: Some("CI".into()),
            upstream_workflow_dependencies: Vec::new(),
            triggers: vec![
                push_main.clone(),
                pr_trig.clone(),
                TriggerSelector::WorkflowDispatch,
            ],
            jobs: vec![
                "rust-and-openapi".into(),
                "playwright-e2e".into(),
                "container".into(),
            ],
            needs_edges: BTreeMap::new(),
            runs_on_arch: BTreeMap::from([
                ("rust-and-openapi".into(), "x86_64".into()),
                ("playwright-e2e".into(), "x86_64".into()),
                ("container".into(), "x86_64".into()),
            ]),
            checkout_target: BTreeMap::from([
                ("rust-and-openapi".into(), VerificationTarget::PullRequestHead),
                ("playwright-e2e".into(), VerificationTarget::PullRequestHead),
                ("container".into(), VerificationTarget::PullRequestHead),
            ]),
            artifact_steps: BTreeMap::from([(
                "playwright-e2e".into(),
                vec!["web/playwright-report/**".into()],
            )]),
            permissions: BTreeSet::from(["contents:read".into()]),
            secrets_referenced: BTreeSet::new(),
            is_release_workflow: false,
            opaque_jobs: BTreeSet::new(),
        },
        WorkflowInventoryEntry {
            path: ".github/workflows/release.yml".into(),
            blob_sha256: release_sha.clone(),
            workflow_name: Some("Release".into()),
            upstream_workflow_dependencies: Vec::new(),
            triggers: vec![
                TriggerSelector::Push {
                    branches: BTreeSet::from(["main".into()]),
                    branches_ignore: BTreeSet::new(),
                    tags: BTreeSet::from(["v*".into()]),
                    tags_ignore: BTreeSet::new(),
                    paths: BTreeSet::new(),
                    paths_ignore: BTreeSet::new(),
                },
                TriggerSelector::WorkflowDispatch,
            ],
            jobs: vec!["publish".into(), "deploy".into()],
            needs_edges: BTreeMap::from([("deploy".into(), BTreeSet::from(["publish".into()]))]),
            runs_on_arch: BTreeMap::from([
                ("publish".into(), "x86_64".into()),
                ("deploy".into(), "x86_64".into()),
            ]),
            checkout_target: BTreeMap::from([
                ("publish".into(), VerificationTarget::BaseBranch),
                ("deploy".into(), VerificationTarget::BaseBranch),
            ]),
            artifact_steps: BTreeMap::new(),
            permissions: BTreeSet::from(["contents:read".into(), "packages:write".into()]),
            secrets_referenced: BTreeSet::new(),
            is_release_workflow: true,
            opaque_jobs: BTreeSet::new(),
        },
    ];

    let arch = ArchitectureParity {
        source_arch: "x86_64".into(),
        target_arch: "arm64".into(),
        execution_mode: ArchitectureExecutionMode::Native,
        operator_acknowledged: true,
    };
    let covered_trigs = BTreeSet::from([pr_trig, push_main]);
    let web_plat = PlatformId::new("studio-linux-web").unwrap();
    let vm_plat = PlatformId::new("studio-linux-container-vm").unwrap();

    let coverage_entries = vec![
        CiCoverageEntry {
            workflow_path: ".github/workflows/ci.yml".into(),
            job_id: "rust-and-openapi".into(),
            disposition: CiDisposition::Migrated,
            target_check_group: Some("rust-and-web".into()),
            target_platform_id: Some(web_plat.clone()),
            target_image_revision: Some("sha256:web".into()),
            architecture_parity: arch.clone(),
            verification_target: VerificationTarget::PullRequestHead,
            verification_target_operator_acknowledged: true,
            covered_triggers: covered_trigs.clone(),
            trigger_parity_notes: vec!["PR and push:main Brakes verified".into()],
            covered_artifacts: BTreeSet::new(),
            artifact_parity_notes: Vec::new(),
            blocking_reason: None,
        },
        CiCoverageEntry {
            workflow_path: ".github/workflows/ci.yml".into(),
            job_id: "playwright-e2e".into(),
            disposition: CiDisposition::Migrated,
            target_check_group: Some("playwright-e2e".into()),
            target_platform_id: Some(web_plat.clone()),
            target_image_revision: Some("sha256:web".into()),
            architecture_parity: arch.clone(),
            verification_target: VerificationTarget::PullRequestHead,
            verification_target_operator_acknowledged: true,
            covered_triggers: covered_trigs.clone(),
            trigger_parity_notes: vec!["PR and push:main Brakes verified".into()],
            covered_artifacts: BTreeSet::from(["web/playwright-report/**".into()]),
            artifact_parity_notes: vec!["Playwright artifacts captured on failure".into()],
            blocking_reason: None,
        },
        CiCoverageEntry {
            workflow_path: ".github/workflows/ci.yml".into(),
            job_id: "container".into(),
            disposition: if container_migrated {
                CiDisposition::Migrated
            } else {
                CiDisposition::Blocked
            },
            target_check_group: if container_migrated {
                Some("container-verify".into())
            } else {
                None
            },
            target_platform_id: if container_migrated {
                Some(vm_plat.clone())
            } else {
                None
            },
            target_image_revision: if container_migrated {
                Some("sha256:vm".into())
            } else {
                None
            },
            architecture_parity: arch.clone(),
            verification_target: VerificationTarget::PullRequestHead,
            verification_target_operator_acknowledged: true,
            covered_triggers: if container_migrated {
                covered_trigs
            } else {
                BTreeSet::new()
            },
            trigger_parity_notes: if container_migrated {
                vec!["PR and push:main Brakes verified".into()]
            } else {
                Vec::new()
            },
            covered_artifacts: BTreeSet::new(),
            artifact_parity_notes: Vec::new(),
            blocking_reason: if container_migrated {
                None
            } else {
                Some("awaiting TartLinuxRunner".into())
            },
        },
        CiCoverageEntry {
            workflow_path: ".github/workflows/release.yml".into(),
            job_id: "publish".into(),
            disposition: CiDisposition::Retained,
            target_check_group: None,
            target_platform_id: None,
            target_image_revision: None,
            architecture_parity: arch.clone(),
            verification_target: VerificationTarget::BaseBranch,
            verification_target_operator_acknowledged: true,
            covered_triggers: BTreeSet::new(),
            trigger_parity_notes: Vec::new(),
            covered_artifacts: BTreeSet::new(),
            artifact_parity_notes: Vec::new(),
            blocking_reason: None,
        },
        CiCoverageEntry {
            workflow_path: ".github/workflows/release.yml".into(),
            job_id: "deploy".into(),
            disposition: CiDisposition::Retained,
            target_check_group: None,
            target_platform_id: None,
            target_image_revision: None,
            architecture_parity: arch,
            verification_target: VerificationTarget::BaseBranch,
            verification_target_operator_acknowledged: true,
            covered_triggers: BTreeSet::new(),
            trigger_parity_notes: Vec::new(),
            covered_artifacts: BTreeSet::new(),
            artifact_parity_notes: Vec::new(),
            blocking_reason: None,
        },
    ];

    let coverage_matrix_sha256 =
        compute_plan_coverage_matrix_sha256(&inventory, &coverage_entries).unwrap();
    let plan = CiMigrationPlan {
        inventory,
        coverage_entries,
        proposed_edits: Vec::new(),
        advisories: Vec::new(),
        coverage_matrix_sha256: coverage_matrix_sha256.clone(),
    };

    let attempt_gen = begin_onboarding_dry_run_attempt(
        &state_dir,
        "mikeacjones",
        "shelfarr",
        BASE_SHA,
        &tsf_toml_sha,
    )
    .unwrap();

    let mut passed_checks = vec!["rust-checks".into(), "e2e".into(), "docker-verify".into()];
    let group_executions = BTreeMap::from([
        (
            "rust-and-web".into(),
            DryRunGroupExecutionEvidence {
                group_name: "rust-and-web".into(),
                platform_id: web_plat.clone(),
                platform_revision: "rev-web".into(),
                image_revision: "sha256:web".into(),
                runner_isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                legacy_pool: None,
            },
        ),
        (
            "playwright-e2e".into(),
            DryRunGroupExecutionEvidence {
                group_name: "playwright-e2e".into(),
                platform_id: web_plat.clone(),
                platform_revision: "rev-web".into(),
                image_revision: "sha256:web".into(),
                runner_isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                legacy_pool: None,
            },
        ),
        (
            "container-verify".into(),
            DryRunGroupExecutionEvidence {
                group_name: "container-verify".into(),
                platform_id: vm_plat.clone(),
                platform_revision: "rev-vm".into(),
                image_revision: "sha256:vm".into(),
                runner_isolation: RunnerIsolationProfile::DisposableVmSoftnet,
                legacy_pool: None,
            },
        ),
    ]);
    let platform_revisions = BTreeMap::from([
        (web_plat.clone(), "rev-web".into()),
        (vm_plat.clone(), "rev-vm".into()),
    ]);
    let image_revisions = BTreeMap::from([
        (web_plat, "sha256:web".into()),
        (vm_plat, "sha256:vm".into()),
    ]);
    if !container_migrated {
        passed_checks.retain(|c| c != "docker-verify");
    }

    let v1_receipt = OnboardingDryRunCheckReceipt {
        repo: "mikeacjones/shelfarr".into(),
        base_sha: BASE_SHA.into(),
        repo_toml_sha256: tsf_toml_sha.clone(),
        pool: "linux-heavy".into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: passed_checks.clone(),
        completed_at_ms: 1_766_000_002_000,
        attempt_generation: attempt_gen,
        requires_v2_receipt: true,
    };
    let v1_digest = v1_receipt.canonical_sha256().unwrap();
    let v2_receipt = OnboardingDryRunCheckReceiptV2 {
        repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None).unwrap(),
        attempt_generation: attempt_gen,
        base_sha: BASE_SHA.into(),
        tsf_toml_sha256: tsf_toml_sha,
        extra_files_sha256: empty_onboarding_extra_files_sha256(),
        dry_run_checks_sha256: v1_digest,
        verified_at_ms: 1_766_000_002_000,
        preflight_passed: true,
        checks_passed: true,
        passed_checks,
        platform_revisions,
        image_revisions,
        group_executions,
        coverage_matrix_sha256,
    };

    publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch(
        &state_dir,
        &v1_receipt,
        Some((&v2_receipt, &plan, true)),
        Some("main"),
        attempt_gen,
    )
    .unwrap();

    ShelfarrFixture {
        _tmp: tmp,
        state_dir,
        ledger: Arc::new(Mutex::new(ledger)),
        projects_cfg,
        ci_sha,
        release_sha,
    }
}

fn setup_shelfarr_fixture_with_brake_mode(
    container_migrated: bool,
    brake_mode: BrakeFixtureMode,
    host_toml_override: Option<&str>,
) -> ShelfarrFixture {
    setup_shelfarr_fixture_with_options(container_migrated, brake_mode, true, host_toml_override)
}

fn setup_shelfarr_fixture(
    container_migrated: bool,
    publish_live_brake: bool,
    host_toml_override: Option<&str>,
) -> ShelfarrFixture {
    setup_shelfarr_fixture_with_brake_mode(
        container_migrated,
        if publish_live_brake {
            BrakeFixtureMode::Both
        } else {
            BrakeFixtureMode::None
        },
        host_toml_override,
    )
}

struct StubP4gRunnerBackend {
    cfg: tsf_policy::config::RunnerPlatformConfig,
    caps: RunnerCapabilities,
}

impl RunnerBackend for StubP4gRunnerBackend {
    fn platform_id(&self) -> &PlatformId {
        &self.cfg.id
    }

    fn platform_config(&self) -> &tsf_policy::config::RunnerPlatformConfig {
        &self.cfg
    }

    fn inspect(&self) -> BoxRunnerBackendFuture<'_, RunnerCapabilities> {
        let caps = self.caps.clone();
        Box::pin(async move { Ok(caps) })
    }

    fn execute(
        &self,
        _plan: &AdmittedExecutionPlan,
        _workload: RunnerWorkload,
        _cancel: CancellationToken,
    ) -> BoxRunnerBackendFuture<'_, ExecutionOutcome> {
        Box::pin(async {
            Err(RunnerError::TartCommandFailed {
                args: "execute".into(),
                stderr: "stub backend does not execute".into(),
            })
        })
    }

    fn reconcile(
        &self,
        _ownership: &ResourceOwnership,
    ) -> BoxRunnerBackendFuture<'_, CleanupOutcome> {
        Box::pin(async {
            Ok(CleanupOutcome {
                removed_resources: Vec::new(),
                skipped_active_resources: Vec::new(),
                errors: Vec::new(),
            })
        })
    }
}

fn build_shelfarr_runner_registry_with_overrides(
    state_dir: &Path,
    web_image_rev: &str,
    drop_web_capability: Option<&str>,
) -> Arc<RunnerBackendRegistry> {
    let raw = fs::read_to_string(state_dir.join("host.toml")).unwrap();
    let host_cfg = tsf_policy::config::HostConfig::from_toml_str(&raw).unwrap();
    let mut reg = RunnerBackendRegistry::new();
    for cfg in host_cfg.effective_runner_platforms() {
        let (plat_rev, img_rev) = match cfg.id.as_str() {
            "studio-linux-web" => ("rev-web".to_string(), web_image_rev.to_string()),
            "studio-linux-container-vm" => ("rev-vm".to_string(), "sha256:vm".to_string()),
            _ => ("rev-default".to_string(), "sha256:default".to_string()),
        };
        let mut caps_set: BTreeSet<RunnerCapability> = cfg
            .capabilities
            .iter()
            .filter_map(|c| RunnerCapability::new(c).ok())
            .collect();
        if cfg.id.as_str() == "studio-linux-web"
            && let Some(drop_cap) = drop_web_capability
            && let Ok(cap) = RunnerCapability::new(drop_cap)
        {
            caps_set.remove(&cap);
        }
        let caps = RunnerCapabilities {
            platform_id: cfg.id.clone(),
            platform_revision: plat_rev,
            image_revision: img_rev,
            os: cfg.os.as_str().to_string(),
            arch: cfg.arch.as_str().to_string(),
            isolation: cfg.isolation,
            capabilities: caps_set,
            verified: true,
            diagnostics: Vec::new(),
        };
        reg.register(Arc::new(StubP4gRunnerBackend { cfg, caps }));
    }
    Arc::new(reg)
}

fn shelfarr_static_platform_descriptors(
    state_dir: &Path,
    web_image_rev: &str,
    drop_web_capability: Option<&str>,
) -> Vec<RunnerPlatformDescriptor> {
    let raw = fs::read_to_string(state_dir.join("host.toml")).unwrap();
    let host_cfg = tsf_policy::config::HostConfig::from_toml_str(&raw).unwrap();
    host_cfg
        .effective_runner_platforms()
        .into_iter()
        .map(|cfg| {
            let (plat_rev, img_rev) = match cfg.id.as_str() {
                "studio-linux-web" => ("rev-web".to_string(), web_image_rev.to_string()),
                "studio-linux-container-vm" => ("rev-vm".to_string(), "sha256:vm".to_string()),
                _ => ("rev-default".to_string(), "sha256:default".to_string()),
            };
            let mut caps_set: BTreeSet<RunnerCapability> = cfg
                .capabilities
                .iter()
                .filter_map(|c| RunnerCapability::new(c).ok())
                .collect();
            if cfg.id.as_str() == "studio-linux-web"
                && let Some(drop_cap) = drop_web_capability
                && let Ok(cap) = RunnerCapability::new(drop_cap)
            {
                caps_set.remove(&cap);
            }
            RunnerPlatformDescriptor {
                id: cfg.id,
                adapter: cfg.adapter.as_str().to_string(),
                capacity_group: CapacityGroupId(cfg.capacity_group),
                os: cfg.os.as_str().to_string(),
                arch: cfg.arch.as_str().to_string(),
                isolation: cfg.isolation,
                capabilities: caps_set,
                platform_revision: plat_rev,
                image_revision: img_rev,
                verified: true,
            }
        })
        .collect()
}

fn build_state_with_head(
    fx: &ShelfarrFixture,
    mut files: BTreeMap<String, String>,
    reconciler: Arc<MockRulesetReconciler>,
    ci_opener: Arc<RecordingCiMigrationPrOpener>,
    head_verifier: Arc<dyn OnboardingRepoHeadVerifier>,
) -> Arc<UiConsoleState> {
    files
        .entry(".tsf.toml".to_string())
        .or_insert_with(|| SHELFARR_TSF_TOML.to_string());
    let runner_registry =
        build_shelfarr_runner_registry_with_overrides(&fx.state_dir, "sha256:web", None);
    let state = UiConsoleState::new(UiConsoleConfig {
        ledger: Arc::clone(&fx.ledger),
        projects: Arc::new(StaticProjectsProvider::new(fx.projects_cfg.clone())),
        secret_store: Arc::new(InMemorySecretStore::new()),
        ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".into()]).unwrap(),
        quota_reserves: QuotaReserves::default(),
        poll_interval_ms: 50,
        default_long_poll_timeout_ms: 200,
    })
    .with_state_dir(fx.state_dir.clone())
    .with_runner_registry(runner_registry)
    .with_onboarding_inspector(Arc::new(StubOnboardingInspector::new(files)))
    .with_repo_head_verifier(head_verifier)
    .with_ruleset_reconciler(reconciler)
    .with_onboarding_ci_migration_pr_opener(ci_opener);
    Arc::new(state)
}

fn build_state(
    fx: &ShelfarrFixture,
    files: BTreeMap<String, String>,
    reconciler: Arc<MockRulesetReconciler>,
    ci_opener: Arc<RecordingCiMigrationPrOpener>,
) -> Arc<UiConsoleState> {
    build_state_with_head(
        fx,
        files,
        reconciler,
        ci_opener,
        Arc::new(StubRepoHeadVerifier::new(BASE_SHA, SHELFARR_TSF_TOML)),
    )
}

fn start_test_uds(
    state: Arc<UiConsoleState>,
    cap: &str,
) -> (TempDir, PathBuf, oneshot::Sender<()>, tokio::task::JoinHandle<Result<(), tsf_bin::ui::helper_uds::HelperUdsError>>) {
    let dir = TempDir::new().unwrap();
    let sock = dir.path().join("console-local.sock");
    let lock = dir.path().join("console-local.lock");
    let (tx, rx) = oneshot::channel::<()>();
    let bound = spawn_console_helper_uds_server(
        sock.clone(),
        lock,
        state,
        Zeroizing::new(cap.to_string()),
        rx,
    )
    .unwrap();
    (dir, sock, tx, bound.server_task)
}

async fn post_uds_json(
    socket_path: &Path,
    cap: &str,
    path: &str,
    body: &Value,
    extra_headers: &[(&str, &str)],
) -> (u16, Value) {
    let body_bytes = serde_json::to_vec(body).unwrap();
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    headers.insert(LOCAL_CAPABILITY_HEADER.to_string(), cap.to_string());
    headers.insert("Content-Type".to_string(), "application/json".to_string());
    for (k, v) in extra_headers {
        headers.insert((*k).to_string(), (*v).to_string());
    }
    let (status, resp_bytes) =
        send_http1_over_uds(socket_path, "POST", path, &headers, Some(&body_bytes))
            .await
            .expect("UDS HTTP request");
    let json_val: Value = serde_json::from_slice(&resp_bytes)
        .unwrap_or_else(|e| panic!("non-JSON UDS response ({status}): {e}: {}", String::from_utf8_lossy(&resp_bytes)));
    (status, json_val)
}

// ---------------------------------------------------------------------------
// 1. Authentic `shelfarr` Partial Retirement & Full `RetireWorkflow` End-to-End
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p4g_shelfarr_partial_and_full_retirement_end_to_end_via_local_uds_github_pinned() {
    // 1A: Partial retirement (`RetireJob` on `rust-and-openapi` + `playwright-e2e`, preserving
    //     `container` byte-for-byte with comments).
    let fx = setup_shelfarr_fixture(false, true, None);
    let files = BTreeMap::from([
        (".github/workflows/ci.yml".into(), SHELFARR_CI_YML.into()),
        (".github/workflows/release.yml".into(), SHELFARR_RELEASE_YML.into()),
    ]);
    let reconciler = Arc::new(MockRulesetReconciler::new(vec!["tsf/check"]));
    let ci_opener = Arc::new(RecordingCiMigrationPrOpener::new(true));
    let state = build_state(&fx, files, Arc::clone(&reconciler), Arc::clone(&ci_opener));

    let cap = "test-local-cap-p4g-1";
    let (_uds_tmp, sock, tx, srv) = start_test_uds(Arc::clone(&state), cap);

    let (status, body) = post_uds_json(
        &sock,
        cap,
        "/local/v2/onboarding/open-ci-migration-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": [
                {
                    "edit": "retire_job",
                    "path": ".github/workflows/ci.yml",
                    "expected_blob_sha256": fx.ci_sha,
                    "job_id": "rust-and-openapi",
                    "workflow_dispatch_disposition": "explicitly_retired_by_operator"
                },
                {
                    "edit": "retire_job",
                    "path": ".github/workflows/ci.yml",
                    "expected_blob_sha256": fx.ci_sha,
                    "job_id": "playwright-e2e",
                    "workflow_dispatch_disposition": "explicitly_retired_by_operator"
                }
            ]
        }),
        &[],
    )
    .await;
    assert_eq!(status, 200, "body={body}");
    let resp: OnboardingCiMigrationPrResponseV2 = serde_json::from_value(body).unwrap();
    assert!(resp.workflow_scope_verified);
    assert_eq!(resp.approval.operation, "onboarding.open_ci_migration_pr");
    assert_eq!(resp.approval.required_authority, RequiredAuthority::LocalUds);

    // Verify server-controlled `execution_github_hostname = Some("github.com")` stamped on creation!
    {
        let guard = fx.ledger.lock().unwrap();
        let rec = guard
            .get_approval(&resp.approval.approval_id)
            .unwrap()
            .unwrap();
        assert_eq!(rec.execution_github_hostname.as_deref(), Some("github.com"));
    }

    // Approve via `/local/v2/onboarding/approvals/{approval_id}` -> executes PR opener pinned to github.com!
    let (approve_status, approve_body) = post_uds_json(
        &sock,
        cap,
        &format!("/local/v2/onboarding/approvals/{}", resp.approval.approval_id),
        &serde_json::to_value(approve_req_for(&resp.approval, resp.writer_revision)).unwrap(),
        &[("Idempotency-Key", "idemp-p4g-partial-1")],
    )
    .await;
    assert_eq!(approve_status, 200, "approve_body={approve_body}");
    assert_eq!(approve_body["status"], "executed");
    assert_eq!(approve_body["ci_migration_pr"]["pr_number"], 43);
    assert_eq!(approve_body["ci_migration_pr"]["workflow_scope_verified"], true);
    assert_eq!(ci_opener.open_calls.load(Ordering::SeqCst), 1);

    {
        let recorded = ci_opener.recorded_requests.lock().unwrap();
        let req = &recorded[0];
        assert!(req.branch_name.starts_with("tsf/ci-migration-"));
        let updated_ci = req
            .workflow_updates
            .get(".github/workflows/ci.yml")
            .unwrap()
            .as_deref()
            .unwrap();
        assert!(!updated_ci.contains("rust-and-openapi:"));
        assert!(!updated_ci.contains("playwright-e2e:"));
        assert!(
            updated_ci
                .contains("# Keep container verification until TartLinuxRunner parity is complete")
        );
        assert!(updated_ci.contains("  container:\n    name: Container Build & Verification"));
    }

    let _ = tx.send(());
    let _ = srv.await;

    // 1B: Full retirement (`RetireWorkflow` on `ci.yml` once `container` is also Migrated).
    let fx_full = setup_shelfarr_fixture(true, true, None);
    let files_full = BTreeMap::from([
        (".github/workflows/ci.yml".into(), SHELFARR_CI_YML.into()),
        (".github/workflows/release.yml".into(), SHELFARR_RELEASE_YML.into()),
    ]);
    let reconciler_full = Arc::new(MockRulesetReconciler::new(vec!["tsf/check"]));
    let ci_opener_full = Arc::new(RecordingCiMigrationPrOpener::new(true));
    let state_full = build_state(
        &fx_full,
        files_full,
        Arc::clone(&reconciler_full),
        Arc::clone(&ci_opener_full),
    );

    let (_uds_tmp2, sock2, tx2, srv2) = start_test_uds(Arc::clone(&state_full), cap);

    let (st2, body2) = post_uds_json(
        &sock2,
        cap,
        "/local/v2/onboarding/open-ci-migration-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": [
                {
                    "edit": "retire_workflow",
                    "path": ".github/workflows/ci.yml",
                    "expected_blob_sha256": fx_full.ci_sha,
                    "workflow_dispatch_disposition": "explicitly_retired_by_operator"
                }
            ]
        }),
        &[],
    )
    .await;
    assert_eq!(st2, 200, "body2={body2}");
    let resp2: OnboardingCiMigrationPrResponseV2 = serde_json::from_value(body2).unwrap();

    let (ast2, abody2) = post_uds_json(
        &sock2,
        cap,
        &format!("/local/v2/onboarding/approvals/{}", resp2.approval.approval_id),
        &serde_json::to_value(approve_req_for(&resp2.approval, resp2.writer_revision)).unwrap(),
        &[("Idempotency-Key", "idemp-p4g-full-1")],
    )
    .await;
    assert_eq!(ast2, 200, "abody2={abody2}");
    assert_eq!(abody2["status"], "executed");
    {
        let rec2 = ci_opener_full.recorded_requests.lock().unwrap();
        assert_eq!(
            rec2[0].workflow_updates.get(".github/workflows/ci.yml"),
            Some(&None),
            "RetireWorkflow MUST delete ci.yml (None)"
        );
    }

    let _ = tx2.send(());
    let _ = srv2.await;
}

// ---------------------------------------------------------------------------
// 2. Operator Missing `workflow` Scope -> Fail Closed + `0600` `.patch` Fallback
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p4g_missing_operator_workflow_scope_fails_closed_and_writes_0600_reviewed_patch() {
    let fx = setup_shelfarr_fixture(false, true, None);
    let files = BTreeMap::from([
        (".github/workflows/ci.yml".into(), SHELFARR_CI_YML.into()),
        (".github/workflows/release.yml".into(), SHELFARR_RELEASE_YML.into()),
    ]);
    let reconciler = Arc::new(MockRulesetReconciler::new(vec!["tsf/check"]));
    let ci_opener = Arc::new(RecordingCiMigrationPrOpener::new(false));
    let state = build_state(&fx, files, reconciler, Arc::clone(&ci_opener));

    let cap = "test-local-cap-p4g-patch";
    let (_uds_tmp, sock, tx, srv) = start_test_uds(Arc::clone(&state), cap);

    let (st, body) = post_uds_json(
        &sock,
        cap,
        "/local/v2/onboarding/open-ci-migration-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": [
                {
                    "edit": "retire_job",
                    "path": ".github/workflows/ci.yml",
                    "expected_blob_sha256": fx.ci_sha,
                    "job_id": "rust-and-openapi",
                    "workflow_dispatch_disposition": "explicitly_retired_by_operator"
                }
            ]
        }),
        &[],
    )
    .await;
    assert_eq!(st, 200, "body={body}");
    let resp: OnboardingCiMigrationPrResponseV2 = serde_json::from_value(body).unwrap();
    assert!(!resp.workflow_scope_verified);
    assert_eq!(
        resp.fallback_reason.as_deref(),
        Some(FALLBACK_REASON_MISSING_WORKFLOW_SCOPE)
    );

    let (ast, abody) = post_uds_json(
        &sock,
        cap,
        &format!("/local/v2/onboarding/approvals/{}", resp.approval.approval_id),
        &serde_json::to_value(approve_req_for(&resp.approval, resp.writer_revision)).unwrap(),
        &[("Idempotency-Key", "idemp-p4g-patch-1")],
    )
    .await;
    assert_eq!(ast, 200, "abody={abody}");
    assert_eq!(abody["status"], "executed");
    // ZERO GitHub push/PR calls!
    assert_eq!(ci_opener.open_calls.load(Ordering::SeqCst), 0);

    let outcome: OnboardingCiMigrationPrOutcomeV2 =
        serde_json::from_value(abody["ci_migration_pr"].clone()).unwrap();
    assert!(!outcome.workflow_scope_verified);
    assert!(outcome.pr_number.is_none());
    assert_eq!(
        outcome.fallback_reason.as_deref(),
        Some(FALLBACK_REASON_MISSING_WORKFLOW_SCOPE)
    );
    let patch_path = PathBuf::from(outcome.fallback_patch_path.as_deref().unwrap());
    let patch_sha = outcome.fallback_patch_sha256.as_deref().unwrap();
    assert!(patch_path.starts_with(fx.state_dir.join("onboarding/ci-migration-patches")));
    let meta = fs::metadata(&patch_path).unwrap();
    assert_eq!(
        meta.permissions().mode() & 0o777,
        0o600,
        "fallback .patch file MUST have strict 0600 permissions"
    );
    let patch_bytes = fs::read(&patch_path).unwrap();
    assert_eq!(sha256_hex(&patch_bytes), patch_sha);

    // Verify `git apply --check` accepts the generated unified `.patch` cleanly!
    let repo_tmp = TempDir::new().unwrap();
    fs::create_dir_all(repo_tmp.path().join(".github/workflows")).unwrap();
    fs::write(repo_tmp.path().join(".github/workflows/ci.yml"), SHELFARR_CI_YML).unwrap();
    assert!(
        Command::new("git")
            .current_dir(repo_tmp.path())
            .args(["init", "--quiet"])
            .status()
            .unwrap()
            .success()
    );
    let apply_out = Command::new("git")
        .current_dir(repo_tmp.path())
        .args(["apply", "--check", patch_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        apply_out.status.success(),
        "git apply --check failed: {}",
        String::from_utf8_lossy(&apply_out.stderr)
    );

    let _ = tx.send(());
    let _ = srv.await;
}

// ---------------------------------------------------------------------------
// 3. Required-Check Reconciliation Unblocks `onboarding.open_ci_migration_pr`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p4g_required_check_reconciliation_unblocks_ci_retirement_and_captures_0600_snapshot() {
    let fx = setup_shelfarr_fixture(false, true, None);
    let files = BTreeMap::from([
        (".github/workflows/ci.yml".into(), SHELFARR_CI_YML.into()),
        (".github/workflows/release.yml".into(), SHELFARR_RELEASE_YML.into()),
    ]);
    // Live default branch still requires BOTH `tsf/check` AND `Rust Tests & OpenAPI Drift`!
    let reconciler = Arc::new(MockRulesetReconciler::new(vec![
        "tsf/check",
        "Rust Tests & OpenAPI Drift",
    ]));
    let ci_opener = Arc::new(RecordingCiMigrationPrOpener::new(true));
    let state = build_state(&fx, files, Arc::clone(&reconciler), Arc::clone(&ci_opener));

    let cap = "test-local-cap-p4g-req";
    let (_uds_tmp, sock, tx, srv) = start_test_uds(Arc::clone(&state), cap);

    // 1. Attempting `open-ci-migration-pr` while `Rust Tests & OpenAPI Drift` is required MUST fail closed!
    let (st_blocked, body_blocked) = post_uds_json(
        &sock,
        cap,
        "/local/v2/onboarding/open-ci-migration-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": [
                {
                    "edit": "retire_job",
                    "path": ".github/workflows/ci.yml",
                    "expected_blob_sha256": fx.ci_sha,
                    "job_id": "rust-and-openapi",
                    "workflow_dispatch_disposition": "explicitly_retired_by_operator"
                }
            ]
        }),
        &[],
    )
    .await;
    assert_eq!(st_blocked, 409, "body_blocked={body_blocked}");
    assert_eq!(body_blocked["code"], ERROR_CODE_RETIRED_JOB_STILL_REQUIRED);

    let planned_retire_edit = json!([
        {
            "edit": "retire_job",
            "path": ".github/workflows/ci.yml",
            "expected_blob_sha256": fx.ci_sha,
            "job_id": "rust-and-openapi",
            "workflow_dispatch_disposition": "explicitly_retired_by_operator"
        }
    ]);

    // 2. Attempting to remove ANY `tsf/*` context (`tsf/check` OR `tsf/automated-review`) MUST fail closed!
    for forbidden_tsf_ctx in ["tsf/check", "tsf/automated-review"] {
        let (st_tsf, body_tsf) = post_uds_json(
            &sock,
            cap,
            "/local/v2/onboarding/reconcile-required-checks",
            &json!({
                "repo": "mikeacjones/shelfarr",
                "default_branch": "main",
                "base_sha": BASE_SHA,
                "edits": planned_retire_edit,
                "contexts_to_remove": [forbidden_tsf_ctx]
            }),
            &[],
        )
        .await;
        assert_eq!(st_tsf, 400, "ctx={forbidden_tsf_ctx} body_tsf={body_tsf}");
        assert_eq!(body_tsf["code"], "cannot_remove_tsf_check");
    }

    // 2b. P1 #2 + Round 2 P1 #1: Removing an arbitrary non-retiring context, a surviving job from
    //     `ci.yml`, OR a cross-workflow prefix (`Release / rust-and-openapi`) MUST fail closed!
    for non_retiring_ctx in [
        "unrelated-security-scan",
        "Container Build & Verification",
        "Release / rust-and-openapi",
        "Release / Rust Tests & OpenAPI Drift",
    ] {
        let (st_nr, body_nr) = post_uds_json(
            &sock,
            cap,
            "/local/v2/onboarding/reconcile-required-checks",
            &json!({
                "repo": "mikeacjones/shelfarr",
                "default_branch": "main",
                "base_sha": BASE_SHA,
                "edits": planned_retire_edit,
                "contexts_to_remove": [non_retiring_ctx]
            }),
            &[],
        )
        .await;
        assert_eq!(st_nr, 400, "ctx={non_retiring_ctx} body_nr={body_nr}");
        assert_eq!(body_nr["code"], "context_not_proven_retiring_ci_job");
    }

    // 3. Reconcile `Rust Tests & OpenAPI Drift` via separate approval card!
    let (st_rec, body_rec) = post_uds_json(
        &sock,
        cap,
        "/local/v2/onboarding/reconcile-required-checks",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": planned_retire_edit,
            "contexts_to_remove": ["Rust Tests & OpenAPI Drift"]
        }),
        &[],
    )
    .await;
    assert_eq!(st_rec, 200, "body_rec={body_rec}");
    let rec_resp: OnboardingReconcileRequiredChecksResponseV2 =
        serde_json::from_value(body_rec).unwrap();
    assert_eq!(
        rec_resp.approval.operation,
        "onboarding.reconcile_required_checks"
    );
    assert_eq!(rec_resp.remaining_required_checks, vec!["tsf/check"]);

    let (st_app, body_app) = post_uds_json(
        &sock,
        cap,
        &format!("/local/v2/onboarding/approvals/{}", rec_resp.approval.approval_id),
        &serde_json::to_value(approve_req_for(&rec_resp.approval, rec_resp.writer_revision)).unwrap(),
        &[("Idempotency-Key", "idemp-p4g-rec-1")],
    )
    .await;
    assert_eq!(st_app, 200, "body_app={body_app}");
    assert_eq!(body_app["status"], "executed");
    let snap_path = PathBuf::from(
        body_app["required_checks_reconciliation"]["snapshot_path"]
            .as_str()
            .unwrap(),
    );
    assert!(snap_path.exists());
    assert_eq!(fs::metadata(&snap_path).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(
        sha256_hex(&fs::read(&snap_path).unwrap()),
        body_app["required_checks_reconciliation"]["snapshot_sha256"]
            .as_str()
            .unwrap()
    );

    // 4. Now `open-ci-migration-pr` succeeds cleanly!
    let (st_unblocked, body_unblocked) = post_uds_json(
        &sock,
        cap,
        "/local/v2/onboarding/open-ci-migration-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": [
                {
                    "edit": "retire_job",
                    "path": ".github/workflows/ci.yml",
                    "expected_blob_sha256": fx.ci_sha,
                    "job_id": "rust-and-openapi",
                    "workflow_dispatch_disposition": "explicitly_retired_by_operator"
                }
            ]
        }),
        &[],
    )
    .await;
    assert_eq!(st_unblocked, 200, "body_unblocked={body_unblocked}");

    let _ = tx.send(());
    let _ = srv.await;
}

// ---------------------------------------------------------------------------
// 4. Exhaustive Fail-Closed Security Rejections (Remote :7334, extra_files,
//    RetireJob emptying workflow, needs:, release.yml, Blocked job, no Brake
//    parity, blob drift, duplicate YAML/anchors, Forgejo-only & GHE host.toml)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p4g_fail_closed_rejections_remote_extra_files_yaml_safety_and_host_bindings() {
    let fx = setup_shelfarr_fixture(false, true, None);
    let files = BTreeMap::from([
        (".github/workflows/ci.yml".into(), SHELFARR_CI_YML.into()),
        (".github/workflows/release.yml".into(), SHELFARR_RELEASE_YML.into()),
    ]);
    let reconciler = Arc::new(MockRulesetReconciler::new(vec!["tsf/check"]));
    let ci_opener = Arc::new(RecordingCiMigrationPrOpener::new(true));
    let state = build_state(&fx, files, reconciler, ci_opener);

    // 4A: Remote `:7334` calling `/api/v2/onboarding/open-ci-migration-pr` & `reconcile-required-checks` -> 403!
    let remote_token = {
        let guard = fx.ledger.lock().unwrap();
        let provisioned = guard
            .provision_console_device(
                "iPhone",
                ConsoleDevicePlatform::Ios,
                CallerAuthority::RemotePairedDevice,
                Some("spkipin-p4g"),
                1_766_000_000_000,
            )
            .unwrap();
        provisioned.raw_token.as_str().to_string()
    };
    let router = build_console_router(Arc::clone(&state));
    for uri in [
        "/api/v2/onboarding/open-ci-migration-pr",
        "/api/v2/onboarding/reconcile-required-checks",
    ] {
        let resp = router
            .clone()
            .oneshot(req_with_peer(
                Method::POST,
                uri,
                "127.0.0.1",
                &[
                    ("Host", "127.0.0.1:7334"),
                    ("Authorization", &format!("Bearer {remote_token}")),
                    ("Content-Type", "application/json"),
                ],
                b"{}".to_vec(),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "uri={uri}");
        let j = read_json_body(resp).await;
        assert_eq!(j["code"], ERROR_CODE_LOCAL_UDS_REQUIRED);
    }

    // Mount UDS for local rejection checks.
    let cap = "test-local-cap-p4g-rej";
    let (_uds_tmp, sock, tx, srv) = start_test_uds(Arc::clone(&state), cap);

    // 4B: `extra_files` attempting to touch `.github/workflows/ci.yml` on `open-config-pr` -> rejected!
    let dummy_project = fx.projects_cfg.projects[0].clone();
    let (st_ef, body_ef) = post_uds_json(
        &sock,
        cap,
        "/local/v2/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "tsf_toml": SHELFARR_TSF_TOML,
            "project_entry": dummy_project,
            "extra_files": {
                ".github/workflows/ci.yml": "name: tampered\n"
            }
        }),
        &[],
    )
    .await;
    assert_eq!(st_ef, 400, "extra_files MUST reject .github/workflows/ci.yml: {body_ef}");
    assert_eq!(body_ef["code"], "forbidden_extra_file_path");

    // 4C: `RetireJob` on all 3 jobs of `ci.yml` -> fails closed (no auto-conversion to RetireWorkflow!)
    let (st_emp, body_emp) = post_uds_json(
        &sock,
        cap,
        "/local/v2/onboarding/open-ci-migration-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": [
                { "edit": "retire_job", "path": ".github/workflows/ci.yml", "expected_blob_sha256": fx.ci_sha, "job_id": "rust-and-openapi" },
                { "edit": "retire_job", "path": ".github/workflows/ci.yml", "expected_blob_sha256": fx.ci_sha, "job_id": "playwright-e2e" },
                { "edit": "retire_job", "path": ".github/workflows/ci.yml", "expected_blob_sha256": fx.ci_sha, "job_id": "container" }
            ]
        }),
        &[],
    )
    .await;
    assert_eq!(st_emp, 400, "body_emp={body_emp}");

    // 4D: `release.yml` (`Retained`) targeted -> rejected!
    let (st_rel, body_rel) = post_uds_json(
        &sock,
        cap,
        "/local/v2/onboarding/open-ci-migration-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": [
                { "edit": "retire_workflow", "path": ".github/workflows/release.yml", "expected_blob_sha256": fx.release_sha, "workflow_dispatch_disposition": "explicitly_retired_by_operator" }
            ]
        }),
        &[],
    )
    .await;
    assert_eq!(st_rel, 400, "body_rel={body_rel}");
    assert_eq!(body_rel["code"], "release_workflow_retirement_forbidden");

    // 4E: Blocked job (`container`) targeted -> rejected!
    let (st_blk, body_blk) = post_uds_json(
        &sock,
        cap,
        "/local/v2/onboarding/open-ci-migration-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": [
                { "edit": "retire_job", "path": ".github/workflows/ci.yml", "expected_blob_sha256": fx.ci_sha, "job_id": "container" }
            ]
        }),
        &[],
    )
    .await;
    assert_eq!(st_blk, 400, "body_blk={body_blk}");
    assert_eq!(body_blk["code"], "unproven_ci_migration_target");

    // 4F: Blob SHA drifted -> rejected!
    let (st_sha, body_sha) = post_uds_json(
        &sock,
        cap,
        "/local/v2/onboarding/open-ci-migration-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": [
                { "edit": "retire_job", "path": ".github/workflows/ci.yml", "expected_blob_sha256": "0".repeat(64), "job_id": "rust-and-openapi" }
            ]
        }),
        &[],
    )
    .await;
    assert_eq!(st_sha, 400, "body_sha={body_sha}");
    assert_eq!(body_sha["code"], "workflow_blob_sha_mismatch");

    let _ = tx.send(());
    let _ = srv.await;

    // 4G: Round 1 P1 #4 + Round 3 P1-4 + Round 4 P1-5: Missing, stale pre-receipt, OR retried
    //     pre-receipt (`created_at_ms < verified_at_ms` even with fresh `published_at_ms`) live
    //     `tsf/check` Brake parity -> rejected on BOTH endpoints!
    for incomplete_brake_mode in [
        BrakeFixtureMode::None,
        BrakeFixtureMode::BaseBranchOnly,
        BrakeFixtureMode::PullRequestOnly,
        BrakeFixtureMode::StalePreReceipt,
        BrakeFixtureMode::RetriedPreReceipt,
    ] {
        let fx_nobrake = setup_shelfarr_fixture_with_brake_mode(false, incomplete_brake_mode, None);
        let state_nb = build_state(
            &fx_nobrake,
            BTreeMap::from([(".github/workflows/ci.yml".into(), SHELFARR_CI_YML.into())]),
            Arc::new(MockRulesetReconciler::new(vec!["tsf/check"])),
            Arc::new(RecordingCiMigrationPrOpener::new(true)),
        );
        let (_uds_nb, sock_nb, tx_nb, srv_nb) = start_test_uds(state_nb, cap);
        let (st_nb, body_nb) = post_uds_json(
            &sock_nb,
            cap,
            "/local/v2/onboarding/open-ci-migration-pr",
            &json!({
                "repo": "mikeacjones/shelfarr",
                "default_branch": "main",
                "base_sha": BASE_SHA,
                "edits": [
                    { "edit": "retire_job", "path": ".github/workflows/ci.yml", "expected_blob_sha256": fx_nobrake.ci_sha, "job_id": "rust-and-openapi" }
                ]
            }),
            &[],
        )
        .await;
        assert_eq!(
            st_nb, 409,
            "mode={incomplete_brake_mode:?} must fail closed: {body_nb}"
        );
        assert_eq!(body_nb["code"], "missing_live_tsf_check_brake_parity");

        // Round 2 P1 #3: `reconcile-required-checks` MUST ALSO fail closed with 409 when live
        // PR + BaseBranch `tsf/check` Brake parity is absent!
        let (st_rc_nb, body_rc_nb) = post_uds_json(
            &sock_nb,
            cap,
            "/local/v2/onboarding/reconcile-required-checks",
            &json!({
                "repo": "mikeacjones/shelfarr",
                "default_branch": "main",
                "base_sha": BASE_SHA,
                "edits": [{
                    "edit": "retire_job",
                    "path": ".github/workflows/ci.yml",
                    "expected_blob_sha256": fx_nobrake.ci_sha,
                    "job_id": "rust-and-openapi",
                    "workflow_dispatch_disposition": "explicitly_retired_by_operator"
                }],
                "contexts_to_remove": ["Rust Tests & OpenAPI Drift"]
            }),
            &[],
        )
        .await;
        assert_eq!(
            st_rc_nb, 409,
            "reconcile-required-checks mode={incomplete_brake_mode:?} must fail closed: {body_rc_nb}"
        );
        assert_eq!(body_rc_nb["code"], "missing_live_tsf_check_brake_parity");

        let _ = tx_nb.send(());
        let _ = srv_nb.await;
    }

    // 4G-2: Round 3 P1-4: `[projects.ci].publish_base_checks = false` MUST fail closed with 409
    //       `publish_base_checks_disabled` on BOTH `open-ci-migration-pr` AND `reconcile-required-checks`!
    {
        let fx_disabled =
            setup_shelfarr_fixture_with_options(false, BrakeFixtureMode::Both, false, None);
        let state_dis = build_state(
            &fx_disabled,
            BTreeMap::from([(".github/workflows/ci.yml".into(), SHELFARR_CI_YML.into())]),
            Arc::new(MockRulesetReconciler::new(vec!["tsf/check"])),
            Arc::new(RecordingCiMigrationPrOpener::new(true)),
        );
        let (_uds_d, sock_d, tx_d, srv_d) = start_test_uds(state_dis, cap);
        let (st_d1, body_d1) = post_uds_json(
            &sock_d,
            cap,
            "/local/v2/onboarding/open-ci-migration-pr",
            &json!({
                "repo": "mikeacjones/shelfarr",
                "default_branch": "main",
                "base_sha": BASE_SHA,
                "edits": [{
                    "edit": "retire_job",
                    "path": ".github/workflows/ci.yml",
                    "expected_blob_sha256": fx_disabled.ci_sha,
                    "job_id": "rust-and-openapi"
                }]
            }),
            &[],
        )
        .await;
        assert_eq!(st_d1, 409, "publish_base_checks=false MUST fail closed: {body_d1}");
        assert_eq!(body_d1["code"], "publish_base_checks_disabled");

        let (st_d2, body_d2) = post_uds_json(
            &sock_d,
            cap,
            "/local/v2/onboarding/reconcile-required-checks",
            &json!({
                "repo": "mikeacjones/shelfarr",
                "default_branch": "main",
                "base_sha": BASE_SHA,
                "edits": [{
                    "edit": "retire_job",
                    "path": ".github/workflows/ci.yml",
                    "expected_blob_sha256": fx_disabled.ci_sha,
                    "job_id": "rust-and-openapi"
                }],
                "contexts_to_remove": ["Rust Tests & OpenAPI Drift"]
            }),
            &[],
        )
        .await;
        assert_eq!(st_d2, 409, "publish_base_checks=false MUST fail closed: {body_d2}");
        assert_eq!(body_d2["code"], "publish_base_checks_disabled");

        let _ = tx_d.send(());
        let _ = srv_d.await;
    }

    // 4H: Forgejo-only `host.toml` AND GHE `host.toml` -> rejected fail-closed!
    for bad_host_toml in [
        r#"
[git_hosts.forgejo_local]
adapter = "forgejo"
base_url = "https://forgejo.local"
credential_account = "tsf-forgejo"
"#,
        r#"
[git_hosts.github]
adapter = "github"
base_url = "https://ghe.example.test"
"#,
    ] {
        let fx_bad = setup_shelfarr_fixture(false, true, Some(bad_host_toml));
        let state_bad = build_state(
            &fx_bad,
            BTreeMap::from([(".github/workflows/ci.yml".into(), SHELFARR_CI_YML.into())]),
            Arc::new(MockRulesetReconciler::new(vec!["tsf/check"])),
            Arc::new(RecordingCiMigrationPrOpener::new(true)),
        );
        let (_uds_bad, sock_bad, tx_b, srv_b) = start_test_uds(state_bad, cap);
        let (st_b, body_b) = post_uds_json(
            &sock_bad,
            cap,
            "/local/v2/onboarding/open-ci-migration-pr",
            &json!({
                "repo": "mikeacjones/shelfarr",
                "default_branch": "main",
                "base_sha": BASE_SHA,
                "edits": [
                    { "edit": "retire_job", "path": ".github/workflows/ci.yml", "expected_blob_sha256": fx_bad.ci_sha, "job_id": "rust-and-openapi" }
                ]
            }),
            &[],
        )
        .await;
        assert_eq!(st_b, 400, "bad host.toml MUST fail closed: {body_b}");
        assert_eq!(body_b["code"], "github_com_binding_required");
        let _ = tx_b.send(());
        let _ = srv_b.await;
    }
}

// ---------------------------------------------------------------------------
// 5. Crash-Safe Startup Reconciliation (Blocking & Async) under GH_HOST=ghe.example.test
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p4g_crash_safe_startup_reconciliation_blocking_and_async_with_github_com_pinning() {
    let fx = setup_shelfarr_fixture(false, true, None);
    let now_ms = tsf_adapters::time::current_unix_ms();

    // Create two interrupted `approved_executing` approvals in `RunsLedger`:
    // - Approval A: durable `.ci-migration.json` evidence exists -> reconciled by blocking startup pass.
    // - Approval B: no durable evidence, live `gh` stub matches PR on `tsf/ci-migration-<op>` ->
    //   verifies `execution_github_hostname = Some("github.com")` overrides ambient `GH_HOST=ghe.example.test`!
    let (apr_a, op_a, apr_b, op_b, payload_b) = {
        let guard = fx.ledger.lock().unwrap();
        let (sess, _att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: Some("shelfarr".into()),
                repo: Some("mikeacjones/shelfarr".into()),
                workitem_id: None,
                pinned_sha: Some(BASE_SHA.into()),
                harness: None,
                adapter_mode: "deterministic_wizard".into(),
                execution_mode: SessionExecutionMode::DeterministicLocal,
                title: "CI retirement recovery".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("ses-p4g-rec-1".into()),
                now_ms,
            })
            .unwrap();
        let payload_json = json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": [{
                "edit": "retire_job",
                "path": ".github/workflows/ci.yml",
                "expected_blob_sha256": fx.ci_sha,
                "job_id": "rust-and-openapi"
            }]
        })
        .to_string();
        let (_, manifest_a) = guard
            .create_proposal_with_approval_and_hostname(
                &CreateProposalAndApprovalParams {
                    session_id: sess.session_id.clone(),
                    turn_id: None,
                    origin: ProposalOrigin::DeterministicWizard,
                    proposal_kind: ProposalKind::ConfigChange,
                    operation: "onboarding.open_ci_migration_pr".into(),
                    target: "ci-migration:mikeacjones/shelfarr@main".into(),
                    base_sha: Some(BASE_SHA.into()),
                    diff_text: Some("-rust-and-openapi\n".into()),
                    canonical_payload: payload_json.clone(),
                    validation_evidence_sha256: Some(sha256_hex(b"ev-a")),
                    registry_revision: None,
                    policy_revision: Some("rev-a".into()),
                    summary: "Approval A".into(),
                    authorized_principal: "device:dev_local_uds".into(),
                    required_authority: RequiredAuthority::LocalUds,
                    now_ms,
                },
                Some("github.com"),
            )
            .unwrap();
        let claimed_a = guard
            .claim_approval_for_execution_live_with_hostname(
                &ClaimApprovalParams {
                    session_id: sess.session_id.clone(),
                    approval_id: manifest_a.approval_id.clone(),
                    decision_idemp_key: "idemp-rec-a".into(),
                    caller_device_id: "dev_local_uds".into(),
                    caller_principal: "device:dev_local_uds".into(),
                    caller_authority: CallerAuthority::LocalMacUds,
                    request: approve_req_for(&manifest_a, sess.writer_revision),
                    now_ms: now_ms + 1000,
                },
                Some("github.com"),
            )
            .unwrap();
        let op_a = match claimed_a {
            tsf_adapters::ledger_sessions::ClaimedApproval::Executing { operation_id, .. } => {
                operation_id
            }
            _ => panic!("expected Executing for A"),
        };

        // Write durable `.ci-migration.json` for A (leaving `<op_a>.json` absent to also test repair!).
        write_ci_migration_pr_evidence_atomic(
            &fx.state_dir,
            &tsf_bin::ui::ci_migration_ops::CiMigrationPrApprovalEvidence {
                operation_id: op_a.clone(),
                approval_id: manifest_a.approval_id.clone(),
                operation: manifest_a.operation.clone(),
                target: manifest_a.target.clone(),
                payload_sha256: manifest_a.payload_sha256.clone(),
                diff_sha256: manifest_a.diff_sha256.clone(),
                outcome: OnboardingCiMigrationPrOutcomeV2 {
                    operation_id: op_a.clone(),
                    repo: "mikeacjones/shelfarr".into(),
                    default_branch: "main".into(),
                    base_sha: BASE_SHA.into(),
                    workflow_scope_verified: true,
                    pr_number: Some(43),
                    pr_url: Some("https://github.com/mikeacjones/shelfarr/pull/43".into()),
                    branch_name: Some(generate_ci_migration_pr_branch_name(&op_a)),
                    head_sha: Some("5c338888e5ee2fd72d7f995f59752e13c5e232e4".into()),
                    fallback_patch_path: None,
                    fallback_patch_sha256: None,
                    fallback_reason: None,
                    retired_jobs: vec![".github/workflows/ci.yml:rust-and-openapi".into()],
                    remaining_required_checks: vec!["tsf/check".into()],
                },
                recorded_at_ms: now_ms + 1500,
            },
        )
        .unwrap();

        let (_, manifest_b) = guard
            .create_proposal_with_approval_and_hostname(
                &CreateProposalAndApprovalParams {
                    session_id: sess.session_id.clone(),
                    turn_id: None,
                    origin: ProposalOrigin::DeterministicWizard,
                    proposal_kind: ProposalKind::ConfigChange,
                    operation: "onboarding.open_ci_migration_pr".into(),
                    target: "ci-migration:mikeacjones/shelfarr@main".into(),
                    base_sha: Some(BASE_SHA.into()),
                    diff_text: Some("-playwright-e2e\n".into()),
                    canonical_payload: payload_json.clone(),
                    validation_evidence_sha256: Some(sha256_hex(b"ev-b")),
                    registry_revision: None,
                    policy_revision: Some("rev-b".into()),
                    summary: "Approval B".into(),
                    authorized_principal: "device:dev_local_uds".into(),
                    required_authority: RequiredAuthority::LocalUds,
                    now_ms: now_ms + 2000,
                },
                Some("github.com"),
            )
            .unwrap();
        let claimed_b = guard
            .claim_approval_for_execution_live_with_hostname(
                &ClaimApprovalParams {
                    session_id: sess.session_id.clone(),
                    approval_id: manifest_b.approval_id.clone(),
                    decision_idemp_key: "idemp-rec-b".into(),
                    caller_device_id: "dev_local_uds".into(),
                    caller_principal: "device:dev_local_uds".into(),
                    caller_authority: CallerAuthority::LocalMacUds,
                    request: approve_req_for(&manifest_b, sess.writer_revision),
                    now_ms: now_ms + 3000,
                },
                Some("github.com"),
            )
            .unwrap();
        let op_b = match claimed_b {
            tsf_adapters::ledger_sessions::ClaimedApproval::Executing { operation_id, .. } => {
                operation_id
            }
            _ => panic!("expected Executing for B"),
        };

        (manifest_a, op_a, manifest_b, op_b, payload_json)
    };

    // 5A: Blocking startup reconciliation via `with_state_dir` reconciles A -> Executed!
    let state = build_state(
        &fx,
        BTreeMap::new(),
        Arc::new(MockRulesetReconciler::new(vec!["tsf/check"])),
        Arc::new(RecordingCiMigrationPrOpener::new(true)),
    );
    {
        let guard = fx.ledger.lock().unwrap();
        let rec_a = guard.get_approval(&apr_a.approval_id).unwrap().unwrap();
        assert_eq!(rec_a.manifest.status, ApprovalStatus::Executed);
        assert_eq!(rec_a.execution_github_hostname.as_deref(), Some("github.com"));
        // Base evidence repaired cleanly alongside `.ci-migration.json`!
        assert!(fx.state_dir.join(format!("approval-evidence/{op_a}.json")).exists());
    }

    // 5B: Live `gh` probe recovery for B verifies `GH_HOST=github.com` overrides ambient `GH_HOST=ghe.example.test`!
    let gh_tmp = TempDir::new().unwrap();
    let fake_gh = gh_tmp.path().join("gh");
    let branch_b = generate_ci_migration_pr_branch_name(&op_b);
    let expected_head_b = "6d449999f6ff30e83e80aa6060863f24d6f343f5";
    let pr_json = json!([{
        "number": 44,
        "url": "https://github.com/mikeacjones/shelfarr/pull/44",
        "state": "OPEN",
        "body": format!("Retires migrated CI\n\nOperation-Id: {op_b}"),
        "baseRefName": "main",
        "headRefName": branch_b,
        "headRefOid": expected_head_b,
        "isCrossRepository": false
    }]);
    let script = format!(
        "#!/bin/sh\nif [ \"$GH_HOST\" != \"github.com\" ]; then echo \"WRONG_GH_HOST=$GH_HOST\" >&2; exit 9; fi\ncat <<'EOF'\n{}\nEOF\n",
        pr_json
    );
    fs::write(&fake_gh, script).unwrap();
    fs::set_permissions(&fake_gh, fs::Permissions::from_mode(0o755)).unwrap();

    // Round 4 P1-2: Without persisted pre-push signed commit record (or with mismatched headRefOid),
    // PR crash recovery MUST stay `StillUncertain`!
    let rec_missing_commit =
        DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin_and_host(
            &op_b,
            &apr_b,
            &payload_b,
            Some(&fx.state_dir),
            Some(&fake_gh),
            Some("github.com"),
        );
    assert!(
        matches!(rec_missing_commit, ApprovalReconciliationOutcome::StillUncertain { .. }),
        "missing persisted commit record MUST keep approval StillUncertain: {rec_missing_commit:?}"
    );

    // Mismatched persisted commit SHA -> MUST stay `StillUncertain`!
    write_ci_migration_commit_record_atomic(
        &fx.state_dir,
        &op_b,
        &branch_b,
        "1111111111111111111111111111111111111111",
    )
    .unwrap();
    let rec_wrong_sha =
        DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin_and_host(
            &op_b,
            &apr_b,
            &payload_b,
            Some(&fx.state_dir),
            Some(&fake_gh),
            Some("github.com"),
        );
    assert!(
        matches!(rec_wrong_sha, ApprovalReconciliationOutcome::StillUncertain { .. }),
        "mismatched headRefOid MUST keep approval StillUncertain: {rec_wrong_sha:?}"
    );

    // Exact persisted signed commit SHA -> reconciles to `Executed`!
    write_ci_migration_commit_record_atomic(&fx.state_dir, &op_b, &branch_b, expected_head_b)
        .unwrap();
    let rec_outcome = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin_and_host(
        &op_b,
        &apr_b,
        &payload_b,
        Some(&fx.state_dir),
        Some(&fake_gh),
        Some("github.com"),
    );
    assert!(
        matches!(rec_outcome, ApprovalReconciliationOutcome::Executed { .. }),
        "expected Executed via github.com-pinned live PR probe with exact headRefOid, got {rec_outcome:?}"
    );

    // 5C: Async startup reconciliation pass reconciles B cleanly in RunsLedger as well!
    let async_report = state.reconcile_interrupted_approvals().await;
    assert_eq!(async_report.reconciled_executed, 1);
    let rec_b = fx
        .ledger
        .lock()
        .unwrap()
        .get_approval(&apr_b.approval_id)
        .unwrap()
        .unwrap();
    assert_eq!(rec_b.manifest.status, ApprovalStatus::Executed);

    // 5D: Round 1 P2-2 + Round 4 P1-1: Live `gh` probe crash recovery for
    //     `onboarding.reconcile_required_checks` verifies reviewed snapshot SHA AND complete
    //     post-write surviving bindings (rejecting lost/rebound `tsf/check` before marking Executed)!
    let pre_snap_c = RequiredStatusChecksSnapshot {
        repo: "mikeacjones/shelfarr".into(),
        default_branch: "main".into(),
        checks: vec![
            RequiredStatusCheckEntry {
                source: RequiredStatusCheckSource::Ruleset,
                ruleset_id: Some(77),
                ruleset_name: Some("tsf-default-branch".into()),
                context: "tsf/check".into(),
                integration_id: Some(12345),
            },
            RequiredStatusCheckEntry {
                source: RequiredStatusCheckSource::Ruleset,
                ruleset_id: Some(77),
                ruleset_name: Some("tsf-default-branch".into()),
                context: "Rust Tests & OpenAPI Drift".into(),
                integration_id: None,
            },
        ],
        raw_branch_protection_contexts: Vec::new(),
        raw_ruleset_snapshots: Vec::new(),
    };
    let pre_snap_c_sha = compute_required_checks_snapshot_sha256(&pre_snap_c).unwrap();
    let (apr_c, op_c, payload_c) = {
        let guard = fx.ledger.lock().unwrap();
        let (sess_c, _att_c) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: Some("shelfarr".into()),
                repo: Some("mikeacjones/shelfarr".into()),
                workitem_id: None,
                pinned_sha: Some(BASE_SHA.into()),
                harness: None,
                adapter_mode: "deterministic_wizard".into(),
                execution_mode: SessionExecutionMode::DeterministicLocal,
                title: "Required checks crash recovery".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("ses-p4g-rec-c".into()),
                now_ms: now_ms + 4000,
            })
            .unwrap();
        let payload_rc_json = json!({
            "project_id": "shelfarr",
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": [{
                "edit": "retire_job",
                "path": ".github/workflows/ci.yml",
                "expected_blob_sha256": fx.ci_sha,
                "job_id": "rust-and-openapi",
                "workflow_dispatch_disposition": "explicitly_retired_by_operator"
            }],
            "contexts_to_remove": ["Rust Tests & OpenAPI Drift"],
            "reviewed_protection_snapshot_sha256": pre_snap_c_sha
        })
        .to_string();
        let (_, manifest_c) = guard
            .create_proposal_with_approval_and_hostname(
                &CreateProposalAndApprovalParams {
                    session_id: sess_c.session_id.clone(),
                    turn_id: None,
                    origin: ProposalOrigin::DeterministicWizard,
                    proposal_kind: ProposalKind::ConfigChange,
                    operation: "onboarding.reconcile_required_checks".into(),
                    target: "required-checks:mikeacjones/shelfarr@main".into(),
                    base_sha: Some(BASE_SHA.into()),
                    diff_text: Some("- Rust Tests & OpenAPI Drift\n".into()),
                    canonical_payload: payload_rc_json.clone(),
                    validation_evidence_sha256: Some(sha256_hex(b"ev-c")),
                    registry_revision: None,
                    policy_revision: Some("rev-c".into()),
                    summary: "Approval C".into(),
                    authorized_principal: "device:dev_local_uds".into(),
                    required_authority: RequiredAuthority::LocalUds,
                    now_ms: now_ms + 4100,
                },
                Some("github.com"),
            )
            .unwrap();
        let claimed_c = guard
            .claim_approval_for_execution_live_with_hostname(
                &ClaimApprovalParams {
                    session_id: sess_c.session_id.clone(),
                    approval_id: manifest_c.approval_id.clone(),
                    decision_idemp_key: "idemp-rec-c".into(),
                    caller_device_id: "dev_local_uds".into(),
                    caller_principal: "device:dev_local_uds".into(),
                    caller_authority: CallerAuthority::LocalMacUds,
                    request: approve_req_for(&manifest_c, sess_c.writer_revision),
                    now_ms: now_ms + 4200,
                },
                Some("github.com"),
            )
            .unwrap();
        let op_c = match claimed_c {
            tsf_adapters::ledger_sessions::ClaimedApproval::Executing { operation_id, .. } => {
                operation_id
            }
            _ => panic!("expected Executing for C"),
        };
        (manifest_c, op_c, payload_rc_json)
    };
    write_required_checks_snapshot_atomic(&fx.state_dir, &op_c, &pre_snap_c).unwrap();

    // First test lost `tsf/check` binding on live GitHub -> MUST fail closed (`StillUncertain`)!
    let gh_rc_tmp = TempDir::new().unwrap();
    let fake_gh_rc_lost = gh_rc_tmp.path().join("gh-lost");
    let rc_lost_script = format!(
        r#"#!/bin/sh
if [ "$GH_HOST" != "github.com" ]; then echo "WRONG_GH_HOST=$GH_HOST" >&2; exit 9; fi
case "$*" in
  *"repos/mikeacjones/shelfarr/git/ref/heads/main"*)
    echo '{{"ref":"refs/heads/main","object":{{"sha":"{base_sha}"}}}}'
    ;;
  *"repos/mikeacjones/shelfarr/branches/main/protection/required_status_checks"*)
    echo '{{"checks":[]}}'
    ;;
  *"repos/mikeacjones/shelfarr/rulesets?per_page=100&page=1"*)
    echo '[{{"id":77,"name":"tsf-default-branch","target":"branch","enforcement":"active"}}]'
    ;;
  *"repos/mikeacjones/shelfarr/rulesets/77"*)
    echo '{{"id":77,"name":"tsf-default-branch","target":"branch","enforcement":"active","conditions":{{"ref_name":{{"include":["~DEFAULT_BRANCH"],"exclude":[]}}}},"rules":[{{"type":"required_status_checks","parameters":{{"required_status_checks":[]}}}}]}}'
    ;;
  *"repos/mikeacjones/shelfarr"*)
    echo '{{"default_branch":"main"}}'
    ;;
  *)
    echo "unexpected args: $*" >&2
    exit 2
    ;;
esac
"#,
        base_sha = BASE_SHA
    );
    fs::write(&fake_gh_rc_lost, rc_lost_script).unwrap();
    fs::set_permissions(&fake_gh_rc_lost, fs::Permissions::from_mode(0o755)).unwrap();
    let rec_c_lost =
        DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin_and_host(
            &op_c,
            &apr_c,
            &payload_c,
            Some(&fx.state_dir),
            Some(&fake_gh_rc_lost),
            Some("github.com"),
        );
    assert!(
        matches!(rec_c_lost, ApprovalReconciliationOutcome::StillUncertain { .. }),
        "Round 4 P1-1: lost tsf/check binding MUST NOT resolve to Executed: {rec_c_lost:?}"
    );

    // Round 13 P1-3: Drifted authoritative `default_branch` OR drifted `HEAD` SHA MUST keep
    // recovery in `StillUncertain` even when surviving protection bindings match!
    let fake_gh_rc_branch_drift = gh_rc_tmp.path().join("gh-branch-drift");
    let rc_branch_drift_script = format!(
        r#"#!/bin/sh
if [ "$GH_HOST" != "github.com" ]; then echo "WRONG_GH_HOST=$GH_HOST" >&2; exit 9; fi
case "$*" in
  *"repos/mikeacjones/shelfarr/git/ref/heads/main"*)
    echo '{{"ref":"refs/heads/main","object":{{"sha":"{base_sha}"}}}}'
    ;;
  *"repos/mikeacjones/shelfarr/branches/main/protection/required_status_checks"*)
    echo '{{"checks":[{{"context":"tsf/check","app_id":12345}}]}}'
    ;;
  *"repos/mikeacjones/shelfarr/rulesets?per_page=100&page=1"*)
    echo '[{{"id":77,"name":"tsf-default-branch","target":"branch","enforcement":"active"}}]'
    ;;
  *"repos/mikeacjones/shelfarr/rulesets/77"*)
    echo '{{"id":77,"name":"tsf-default-branch","target":"branch","enforcement":"active","conditions":{{"ref_name":{{"include":["~DEFAULT_BRANCH"],"exclude":[]}}}},"rules":[{{"type":"required_status_checks","parameters":{{"required_status_checks":[{{"context":"tsf/check","integration_id":12345}}]}}}}]}}'
    ;;
  *"repos/mikeacjones/shelfarr"*)
    echo '{{"default_branch":"trunk"}}'
    ;;
  *)
    echo "unexpected args: $*" >&2
    exit 2
    ;;
esac
"#,
        base_sha = BASE_SHA
    );
    fs::write(&fake_gh_rc_branch_drift, rc_branch_drift_script).unwrap();
    fs::set_permissions(&fake_gh_rc_branch_drift, fs::Permissions::from_mode(0o755)).unwrap();
    let rec_c_branch_drift =
        DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin_and_host(
            &op_c,
            &apr_c,
            &payload_c,
            Some(&fx.state_dir),
            Some(&fake_gh_rc_branch_drift),
            Some("github.com"),
        );
    assert!(
        matches!(
            rec_c_branch_drift,
            ApprovalReconciliationOutcome::StillUncertain { .. }
        ),
        "Round 13 P1-3: drifted authoritative default_branch MUST stay StillUncertain: {rec_c_branch_drift:?}"
    );

    let fake_gh_rc_head_drift = gh_rc_tmp.path().join("gh-head-drift");
    let rc_head_drift_script = r#"#!/bin/sh
if [ "$GH_HOST" != "github.com" ]; then echo "WRONG_GH_HOST=$GH_HOST" >&2; exit 9; fi
case "$*" in
  *"repos/mikeacjones/shelfarr/git/ref/heads/main"*)
    echo '{"ref":"refs/heads/main","object":{"sha":"9999999999999999999999999999999999999999"}}'
    ;;
  *"repos/mikeacjones/shelfarr/branches/main/protection/required_status_checks"*)
    echo '{"checks":[{"context":"tsf/check","app_id":12345}]}'
    ;;
  *"repos/mikeacjones/shelfarr/rulesets?per_page=100&page=1"*)
    echo '[{"id":77,"name":"tsf-default-branch","target":"branch","enforcement":"active"}]'
    ;;
  *"repos/mikeacjones/shelfarr/rulesets/77"*)
    echo '{"id":77,"name":"tsf-default-branch","target":"branch","enforcement":"active","conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},"rules":[{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"tsf/check","integration_id":12345}]}}]}'
    ;;
  *"repos/mikeacjones/shelfarr"*)
    echo '{"default_branch":"main"}'
    ;;
  *)
    echo "unexpected args: $*" >&2
    exit 2
    ;;
esac
"#;
    fs::write(&fake_gh_rc_head_drift, rc_head_drift_script).unwrap();
    fs::set_permissions(&fake_gh_rc_head_drift, fs::Permissions::from_mode(0o755)).unwrap();
    let rec_c_head_drift =
        DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin_and_host(
            &op_c,
            &apr_c,
            &payload_c,
            Some(&fx.state_dir),
            Some(&fake_gh_rc_head_drift),
            Some("github.com"),
        );
    assert!(
        matches!(
            rec_c_head_drift,
            ApprovalReconciliationOutcome::StillUncertain { .. }
        ),
        "Round 13 P1-3: drifted default-branch HEAD SHA MUST stay StillUncertain: {rec_c_head_drift:?}"
    );

    // Now test preserved `tsf/check` (`integration_id: 12345`) with matching authoritative
    // `default_branch` + `HEAD` and retired check removed -> `Executed`!
    let fake_gh_rc = gh_rc_tmp.path().join("gh");
    let rc_script = format!(
        r#"#!/bin/sh
if [ "$GH_HOST" != "github.com" ]; then echo "WRONG_GH_HOST=$GH_HOST" >&2; exit 9; fi
case "$*" in
  *"repos/mikeacjones/shelfarr/git/ref/heads/main"*)
    echo '{{"ref":"refs/heads/main","object":{{"sha":"{base_sha}"}}}}'
    ;;
  *"repos/mikeacjones/shelfarr/branches/main/protection/required_status_checks"*)
    echo '{{"checks":[{{"context":"tsf/check","app_id":12345}}]}}'
    ;;
  *"repos/mikeacjones/shelfarr/rulesets?per_page=100&page=1"*)
    echo '[{{"id":77,"name":"tsf-default-branch","target":"branch","enforcement":"active"}}]'
    ;;
  *"repos/mikeacjones/shelfarr/rulesets/77"*)
    echo '{{"id":77,"name":"tsf-default-branch","target":"branch","enforcement":"active","conditions":{{"ref_name":{{"include":["~DEFAULT_BRANCH"],"exclude":[]}}}},"rules":[{{"type":"required_status_checks","parameters":{{"required_status_checks":[{{"context":"tsf/check","integration_id":12345}}]}}}}]}}'
    ;;
  *"repos/mikeacjones/shelfarr"*)
    echo '{{"default_branch":"main"}}'
    ;;
  *)
    echo "unexpected args: $*" >&2
    exit 2
    ;;
esac
"#,
        base_sha = BASE_SHA
    );
    fs::write(&fake_gh_rc, rc_script).unwrap();
    fs::set_permissions(&fake_gh_rc, fs::Permissions::from_mode(0o755)).unwrap();

    let rec_c_outcome = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin_and_host(
        &op_c,
        &apr_c,
        &payload_c,
        Some(&fx.state_dir),
        Some(&fake_gh_rc),
        Some("github.com"),
    );
    assert!(
        matches!(rec_c_outcome, ApprovalReconciliationOutcome::Executed { .. }),
        "P2-2: expected Executed via live github.com-pinned required-checks probe, got {rec_c_outcome:?}"
    );
    assert!(
        fx.state_dir
            .join(format!("approval-evidence/{op_c}.required-checks.json"))
            .exists()
    );
}

// ---------------------------------------------------------------------------
// 6. MCP `repo_onboarding` Session Parity & Untrusted `github_hostname` Rejection
// ---------------------------------------------------------------------------

#[test]
fn p4g_mcp_repo_onboarding_proposes_ci_migration_and_rejects_untrusted_github_hostname() {
    let fx = setup_shelfarr_fixture(false, true, None);

    // Create a real pinned git repository at commit SHA containing `.tsf.toml` + workflows.
    let repo_tmp = TempDir::new().unwrap();
    let repo_dir = repo_tmp.path();
    fs::create_dir_all(repo_dir.join(".github/workflows")).unwrap();
    fs::write(repo_dir.join(".tsf.toml"), SHELFARR_TSF_TOML).unwrap();
    fs::write(repo_dir.join(".github/workflows/ci.yml"), SHELFARR_CI_YML).unwrap();
    fs::write(repo_dir.join(".github/workflows/release.yml"), SHELFARR_RELEASE_YML).unwrap();
    assert!(Command::new("git").current_dir(repo_dir).args(["init", "-q"]).status().unwrap().success());
    assert!(Command::new("git").current_dir(repo_dir).args(["add", "."]).status().unwrap().success());
    assert!(
        Command::new("git")
            .current_dir(repo_dir)
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "--no-gpg-sign",
                "-q",
                "-m",
                "init",
            ])
            .status()
            .unwrap()
            .success()
    );
    let real_sha = String::from_utf8(
        Command::new("git")
            .current_dir(repo_dir)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();

    // Publish receipt v2 for `real_sha`.
    let tsf_toml_sha = sha256_hex(SHELFARR_TSF_TOML.as_bytes());
    let attempt_gen = begin_onboarding_dry_run_attempt(
        &fx.state_dir,
        "mikeacjones",
        "shelfarr",
        &real_sha,
        &tsf_toml_sha,
    )
    .unwrap();
    let (orig_plan, orig_plan_receipt) =
        tsf_adapters::onboarding_receipt::read_verified_onboarding_receipt_and_plan_v2(
            &fx.state_dir,
            &GitHostId::github(),
            "mikeacjones",
            "shelfarr",
            BASE_SHA,
        )
        .unwrap()
        .unwrap();
    let v1_real = OnboardingDryRunCheckReceipt {
        repo: "mikeacjones/shelfarr".into(),
        base_sha: real_sha.clone(),
        repo_toml_sha256: tsf_toml_sha.clone(),
        pool: "linux-heavy".into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: orig_plan_receipt.passed_checks.clone(),
        completed_at_ms: 1_766_000_005_000,
        attempt_generation: attempt_gen,
        requires_v2_receipt: true,
    };
    let mut v2_real = orig_plan_receipt;
    v2_real.attempt_generation = attempt_gen;
    v2_real.base_sha = real_sha.clone();
    v2_real.dry_run_checks_sha256 = v1_real.canonical_sha256().unwrap();
    publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch(
        &fx.state_dir,
        &v1_real,
        Some((&v2_real, &orig_plan.plan, true)),
        Some("main"),
        attempt_gen,
    )
    .unwrap();
    {
        let guard = fx.ledger.lock().unwrap();
        publish_live_brake_pair(&guard, &real_sha, 1_766_000_010_000, "MCPREAL1");
    }

    // Start an active turn in a `repo_onboarding` interactive session.
    let now_ms = 1_766_000_020_000i64;
    let (session_id, turn_id) = {
        let guard = fx.ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: Some("shelfarr".into()),
                repo: Some("mikeacjones/shelfarr".into()),
                workitem_id: None,
                pinned_sha: Some(real_sha.clone()),
                harness: Some("agy".into()),
                adapter_mode: "stream_json".into(),
                execution_mode: SessionExecutionMode::DeterministicLocal,
                title: "Repo onboarding CI retirement".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("ses-p4g-mcp-1".into()),
                now_ms,
            })
            .unwrap();
        let turn = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "idemp-turn-1".into(),
                prompt: "Propose CI retirement".into(),
                harness: "agy".into(),
                model: Some("gemini-4-neon-high".into()),
                writer_revision: att.writer_revision,
                now_ms: now_ms + 100,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &sess.session_id,
                &turn.turn_id,
                "agy",
                Some("gemini-4-neon-high"),
                "stream_json",
                None,
                false,
                None,
                now_ms + 200,
            )
            .unwrap();
        (sess.session_id, turn.turn_id)
    };

    let ctx = McpSessionContext::new(&session_id, SessionProfile::RepoOnboarding, "device:dev_local_uds")
        .with_turn_id(&turn_id)
        .with_repo("mikeacjones/shelfarr")
        .with_workspace_root(repo_dir.to_path_buf())
        .with_state_dir(fx.state_dir.clone());
    let mcp_reconciler = Arc::new(MockRulesetReconciler::new(vec![
        "tsf/check",
        "Rust Tests & OpenAPI Drift",
    ]));
    let server = McpSessionServer::new(ctx, Arc::clone(&fx.ledger))
        .with_static_platforms_override(shelfarr_static_platform_descriptors(
            &fx.state_dir,
            "sha256:web",
            None,
        ))
        .with_rulesets_preview_provider(Arc::new(MockMcpRulesetsPreviewProvider {
            reconciler: mcp_reconciler,
        }));

    // 6A: Untrusted `github_hostname` in canonical_payload MUST fail closed!
    let bad_resp = server
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.open_ci_migration_pr",
                    "target": "ci-migration:mikeacjones/shelfarr@main",
                    "summary": "Spoofed host",
                    "canonical_payload": {
                        "github_hostname": "ghe.example.test",
                        "repo": "mikeacjones/shelfarr",
                        "default_branch": "main",
                        "base_sha": real_sha,
                        "edits": [{
                            "edit": "retire_job",
                            "path": ".github/workflows/ci.yml",
                            "expected_blob_sha256": fx.ci_sha,
                            "job_id": "rust-and-openapi"
                        }]
                    }
                }
            }
        }))
        .unwrap();
    assert!(
        bad_resp.get("error").is_some(),
        "untrusted github_hostname MUST be rejected: {bad_resp}"
    );

    // 6B: Valid `onboarding.open_ci_migration_pr` proposal succeeds and stamps `execution_github_hostname = Some("github.com")`!
    let ok_resp = server
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.open_ci_migration_pr",
                    "target": "ci-migration:mikeacjones/shelfarr@main",
                    "summary": "Retire rust-and-openapi job",
                    "canonical_payload": {
                        "repo": "mikeacjones/shelfarr",
                        "default_branch": "main",
                        "base_sha": real_sha,
                        "edits": [{
                            "edit": "retire_job",
                            "path": ".github/workflows/ci.yml",
                            "expected_blob_sha256": fx.ci_sha,
                            "job_id": "rust-and-openapi",
                            "workflow_dispatch_disposition": "explicitly_retired_by_operator"
                        }]
                    }
                }
            }
        }))
        .unwrap();
    assert!(ok_resp.get("error").is_none(), "ok_resp={ok_resp}");
    let text = ok_resp["result"]["content"][0]["text"].as_str().unwrap();
    let parsed: Value = serde_json::from_str(text).unwrap();
    let approval_id = parsed["approval_id"].as_str().unwrap();
    let rec = fx
        .ledger
        .lock()
        .unwrap()
        .get_approval(approval_id)
        .unwrap()
        .unwrap();
    assert_eq!(rec.manifest.operation, "onboarding.open_ci_migration_pr");
    assert_eq!(rec.manifest.required_authority, RequiredAuthority::LocalUds);
    assert_eq!(rec.execution_github_hostname.as_deref(), Some("github.com"));

    // 6C: Valid `onboarding.reconcile_required_checks` proposal also stamps `execution_github_hostname = Some("github.com")`!
    let rc_resp = server
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.reconcile_required_checks",
                    "target": "required-checks:mikeacjones/shelfarr@main",
                    "summary": "Remove retired required check",
                    "canonical_payload": {
                        "repo": "mikeacjones/shelfarr",
                        "default_branch": "main",
                        "base_sha": real_sha,
                        "edits": [{
                            "edit": "retire_job",
                            "path": ".github/workflows/ci.yml",
                            "expected_blob_sha256": fx.ci_sha,
                            "job_id": "rust-and-openapi",
                            "workflow_dispatch_disposition": "explicitly_retired_by_operator"
                        }],
                        "contexts_to_remove": ["Rust Tests & OpenAPI Drift"]
                    }
                }
            }
        }))
        .unwrap();
    assert!(rc_resp.get("error").is_none(), "rc_resp={rc_resp}");
    let rc_text = rc_resp["result"]["content"][0]["text"].as_str().unwrap();
    let rc_parsed: Value = serde_json::from_str(rc_text).unwrap();
    let rc_rec = fx
        .ledger
        .lock()
        .unwrap()
        .get_approval(rc_parsed["approval_id"].as_str().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(rc_rec.manifest.operation, "onboarding.reconcile_required_checks");
    assert_eq!(rc_rec.execution_github_hostname.as_deref(), Some("github.com"));
}

// ---------------------------------------------------------------------------
// 7. Tart VM `disk.img` SHA-256 Cache Hit & Immediate Invalidation on Mutation
// ---------------------------------------------------------------------------

#[test]
fn p4g_tart_disk_img_sha256_cache_hits_and_invalidates_on_change() {
    let tmp = TempDir::new().unwrap();
    let disk = tmp.path().join("disk.img");
    fs::write(&disk, b"tart-linux-vm-disk-v1-initial-contents").unwrap();

    let (len1, h1) = hash_tart_disk_image_cached(&disk).unwrap();
    let (len2, h2) = hash_tart_disk_image_cached(&disk).unwrap();
    assert_eq!(len1, len2);
    assert_eq!(h1, h2);
    assert_eq!(h1, sha256_hex(b"tart-linux-vm-disk-v1-initial-contents"));

    // Mutate disk.img -> cache MUST invalidate immediately (changed len/mtime/ctime)!
    fs::write(&disk, b"tart-linux-vm-disk-v2-mutated-contents-extra").unwrap();
    let (len3, h3) = hash_tart_disk_image_cached(&disk).unwrap();
    assert_ne!(len1, len3);
    assert_ne!(h1, h3);
    assert_eq!(
        h3,
        sha256_hex(b"tart-linux-vm-disk-v2-mutated-contents-extra")
    );
}

// ---------------------------------------------------------------------------
// 8. P1 #3: Wizard & MCP Produce Byte-Identical Canonical Payloads & Commitments
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p4g_wizard_and_mcp_produce_byte_identical_approval_commitments() {
    let fx = setup_shelfarr_fixture(false, true, None);

    // Create a real pinned git repository containing `.tsf.toml` + workflows.
    let repo_tmp = TempDir::new().unwrap();
    let repo_dir = repo_tmp.path();
    fs::create_dir_all(repo_dir.join(".github/workflows")).unwrap();
    fs::write(repo_dir.join(".tsf.toml"), SHELFARR_TSF_TOML).unwrap();
    fs::write(repo_dir.join(".github/workflows/ci.yml"), SHELFARR_CI_YML).unwrap();
    fs::write(repo_dir.join(".github/workflows/release.yml"), SHELFARR_RELEASE_YML).unwrap();
    assert!(Command::new("git").current_dir(repo_dir).args(["init", "-q"]).status().unwrap().success());
    assert!(Command::new("git").current_dir(repo_dir).args(["add", "."]).status().unwrap().success());
    assert!(
        Command::new("git")
            .current_dir(repo_dir)
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.com",
                "commit",
                "--no-gpg-sign",
                "-q",
                "-m",
                "init",
            ])
            .status()
            .unwrap()
            .success()
    );
    let real_sha = String::from_utf8(
        Command::new("git")
            .current_dir(repo_dir)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();

    // Publish verified receipt v2 at `real_sha`.
    let tsf_toml_sha = sha256_hex(SHELFARR_TSF_TOML.as_bytes());
    let attempt_gen = begin_onboarding_dry_run_attempt(
        &fx.state_dir,
        "mikeacjones",
        "shelfarr",
        &real_sha,
        &tsf_toml_sha,
    )
    .unwrap();
    let (orig_plan, orig_receipt) =
        tsf_adapters::onboarding_receipt::read_verified_onboarding_receipt_and_plan_v2(
            &fx.state_dir,
            &GitHostId::github(),
            "mikeacjones",
            "shelfarr",
            BASE_SHA,
        )
        .unwrap()
        .unwrap();
    let v1_real = OnboardingDryRunCheckReceipt {
        repo: "mikeacjones/shelfarr".into(),
        base_sha: real_sha.clone(),
        repo_toml_sha256: tsf_toml_sha.clone(),
        pool: "linux-heavy".into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: orig_receipt.passed_checks.clone(),
        completed_at_ms: 1_766_000_005_000,
        attempt_generation: attempt_gen,
        requires_v2_receipt: true,
    };
    let mut v2_real = orig_receipt;
    v2_real.attempt_generation = attempt_gen;
    v2_real.base_sha = real_sha.clone();
    v2_real.dry_run_checks_sha256 = v1_real.canonical_sha256().unwrap();
    publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch(
        &fx.state_dir,
        &v1_real,
        Some((&v2_real, &orig_plan.plan, true)),
        Some("main"),
        attempt_gen,
    )
    .unwrap();
    {
        let guard = fx.ledger.lock().unwrap();
        publish_live_brake_pair(&guard, &real_sha, 1_766_000_010_000, "PARITY1");
    }

    // Start local UDS server pointing at `real_sha` as live HEAD.
    let files = BTreeMap::from([
        (".tsf.toml".into(), SHELFARR_TSF_TOML.into()),
        (".github/workflows/ci.yml".into(), SHELFARR_CI_YML.into()),
        (".github/workflows/release.yml".into(), SHELFARR_RELEASE_YML.into()),
    ]);
    let reconciler = Arc::new(MockRulesetReconciler::new(vec!["tsf/check"]));
    let ci_opener = Arc::new(RecordingCiMigrationPrOpener::new(true));
    let state = build_state_with_head(
        &fx,
        files,
        Arc::clone(&reconciler),
        ci_opener,
        Arc::new(StubRepoHeadVerifier::new(&real_sha, SHELFARR_TSF_TOML)),
    );
    let cap = "test-local-cap-p4g-parity";
    let (_uds_tmp, sock, tx, srv) = start_test_uds(Arc::clone(&state), cap);

    // Intentionally pass edits in different orders between wizard and MCP to verify canonicalization!
    let edits_order_a = json!([
        {
            "edit": "retire_job",
            "path": ".github/workflows/ci.yml",
            "expected_blob_sha256": fx.ci_sha,
            "job_id": "playwright-e2e",
            "workflow_dispatch_disposition": "explicitly_retired_by_operator"
        },
        {
            "edit": "retire_job",
            "path": ".github/workflows/ci.yml",
            "expected_blob_sha256": fx.ci_sha,
            "job_id": "rust-and-openapi",
            "workflow_dispatch_disposition": "explicitly_retired_by_operator"
        }
    ]);
    let edits_order_b = json!([
        {
            "edit": "retire_job",
            "path": ".github/workflows/ci.yml",
            "expected_blob_sha256": fx.ci_sha,
            "job_id": "rust-and-openapi",
            "workflow_dispatch_disposition": "explicitly_retired_by_operator"
        },
        {
            "edit": "retire_job",
            "path": ".github/workflows/ci.yml",
            "expected_blob_sha256": fx.ci_sha,
            "job_id": "playwright-e2e",
            "workflow_dispatch_disposition": "explicitly_retired_by_operator"
        }
    ]);

    // Wizard `open-ci-migration-pr`
    let (st_w_pr, body_w_pr) = post_uds_json(
        &sock,
        cap,
        "/local/v2/onboarding/open-ci-migration-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": real_sha,
            "edits": edits_order_a
        }),
        &[],
    )
    .await;
    assert_eq!(st_w_pr, 200, "body_w_pr={body_w_pr}");
    let wiz_pr: OnboardingCiMigrationPrResponseV2 = serde_json::from_value(body_w_pr).unwrap();

    // Wizard `reconcile-required-checks`
    let (st_w_rc, body_w_rc) = post_uds_json(
        &sock,
        cap,
        "/local/v2/onboarding/reconcile-required-checks",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": real_sha,
            "edits": edits_order_a,
            "contexts_to_remove": ["Playwright E2E", "Rust Tests & OpenAPI Drift"]
        }),
        &[],
    )
    .await;
    assert_eq!(st_w_rc, 200, "body_w_rc={body_w_rc}");
    let wiz_rc: OnboardingReconcileRequiredChecksResponseV2 =
        serde_json::from_value(body_w_rc).unwrap();

    // MCP `repo_onboarding` session with reversed edit & context ordering!
    let now_ms = 1_766_000_030_000i64;
    let (session_id, turn_id) = {
        let guard = fx.ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: Some("shelfarr".into()),
                repo: Some("mikeacjones/shelfarr".into()),
                workitem_id: None,
                pinned_sha: Some(real_sha.clone()),
                harness: Some("agy".into()),
                adapter_mode: "stream_json".into(),
                execution_mode: SessionExecutionMode::DeterministicLocal,
                title: "Parity session".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("ses-p4g-parity-mcp".into()),
                now_ms,
            })
            .unwrap();
        let turn = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "idemp-parity-turn".into(),
                prompt: "Compare parity".into(),
                harness: "agy".into(),
                model: Some("gemini-4-neon-high".into()),
                writer_revision: att.writer_revision,
                now_ms: now_ms + 100,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &sess.session_id,
                &turn.turn_id,
                "agy",
                Some("gemini-4-neon-high"),
                "stream_json",
                None,
                false,
                None,
                now_ms + 200,
            )
            .unwrap();
        (sess.session_id, turn.turn_id)
    };
    let mcp_ctx =
        McpSessionContext::new(&session_id, SessionProfile::RepoOnboarding, "device:dev_local_uds")
            .with_turn_id(&turn_id)
            .with_repo("mikeacjones/shelfarr")
            .with_workspace_root(repo_dir.to_path_buf())
            .with_state_dir(fx.state_dir.clone());
    let server = McpSessionServer::new(mcp_ctx, Arc::clone(&fx.ledger))
        .with_static_platforms_override(shelfarr_static_platform_descriptors(
            &fx.state_dir,
            "sha256:web",
            None,
        ))
        .with_rulesets_preview_provider(Arc::new(MockMcpRulesetsPreviewProvider {
            reconciler: Arc::clone(&reconciler),
        }));

    let mcp_pr_resp = server
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.open_ci_migration_pr",
                    "target": "ci-migration:mikeacjones/shelfarr@main",
                    "summary": "Retire jobs",
                    "canonical_payload": {
                        "repo": "mikeacjones/shelfarr",
                        "default_branch": "main",
                        "base_sha": real_sha,
                        "edits": edits_order_b
                    }
                }
            }
        }))
        .unwrap();
    assert!(mcp_pr_resp.get("error").is_none(), "mcp_pr_resp={mcp_pr_resp}");
    let mcp_pr_parsed: Value =
        serde_json::from_str(mcp_pr_resp["result"]["content"][0]["text"].as_str().unwrap())
            .unwrap();
    let mcp_pr_rec = fx
        .ledger
        .lock()
        .unwrap()
        .get_approval(mcp_pr_parsed["approval_id"].as_str().unwrap())
        .unwrap()
        .unwrap();

    // Assert byte-for-byte identical commitments for `onboarding.open_ci_migration_pr`!
    assert_eq!(wiz_pr.approval.payload_sha256, mcp_pr_rec.manifest.payload_sha256);
    assert_eq!(wiz_pr.approval.diff_sha256, mcp_pr_rec.manifest.diff_sha256);
    assert_eq!(
        wiz_pr.approval.validation_evidence_sha256,
        mcp_pr_rec.manifest.validation_evidence_sha256
    );
    assert_eq!(
        wiz_pr.approval.policy_revision,
        mcp_pr_rec.manifest.policy_revision
    );
    assert_eq!(wiz_pr.approval.target, mcp_pr_rec.manifest.target);
    assert_eq!(wiz_pr.approval.base_sha, mcp_pr_rec.manifest.base_sha);

    let mcp_rc_resp = server
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.reconcile_required_checks",
                    "target": "required-checks:mikeacjones/shelfarr@main",
                    "summary": "Reconcile checks",
                    "canonical_payload": {
                        "repo": "mikeacjones/shelfarr",
                        "default_branch": "main",
                        "base_sha": real_sha,
                        "edits": edits_order_b,
                        "contexts_to_remove": ["Rust Tests & OpenAPI Drift", "Playwright E2E"]
                    }
                }
            }
        }))
        .unwrap();
    assert!(mcp_rc_resp.get("error").is_none(), "mcp_rc_resp={mcp_rc_resp}");
    let mcp_rc_parsed: Value =
        serde_json::from_str(mcp_rc_resp["result"]["content"][0]["text"].as_str().unwrap())
            .unwrap();
    let mcp_rc_rec = fx
        .ledger
        .lock()
        .unwrap()
        .get_approval(mcp_rc_parsed["approval_id"].as_str().unwrap())
        .unwrap()
        .unwrap();

    // Assert byte-for-byte identical commitments for `onboarding.reconcile_required_checks`!
    assert_eq!(wiz_rc.approval.payload_sha256, mcp_rc_rec.manifest.payload_sha256);
    assert_eq!(wiz_rc.approval.diff_sha256, mcp_rc_rec.manifest.diff_sha256);
    assert_eq!(
        wiz_rc.approval.validation_evidence_sha256,
        mcp_rc_rec.manifest.validation_evidence_sha256
    );
    assert_eq!(
        wiz_rc.approval.policy_revision,
        mcp_rc_rec.manifest.policy_revision
    );
    assert_eq!(wiz_rc.approval.target, mcp_rc_rec.manifest.target);
    assert_eq!(wiz_rc.approval.base_sha, mcp_rc_rec.manifest.base_sha);

    let _ = tx.send(());
    let _ = srv.await;
}

// ---------------------------------------------------------------------------
// 9. P1 #5: Committed `.tsf.toml` Mismatch & Stale Non-HEAD `base_sha` Fail Closed
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p4g_committed_tsf_toml_drift_and_stale_head_fail_closed() {
    let fx = setup_shelfarr_fixture(false, true, None);
    let cap = "test-local-cap-p4g-p1-5";

    // 9A: Live `main` HEAD has a DIFFERENT committed `.tsf.toml` than the dry-run receipt!
    let drifted_tsf = format!("{SHELFARR_TSF_TOML}\n# drifted on main\n");
    let state_drift = build_state_with_head(
        &fx,
        BTreeMap::from([
            (".tsf.toml".into(), drifted_tsf.clone()),
            (".github/workflows/ci.yml".into(), SHELFARR_CI_YML.into()),
        ]),
        Arc::new(MockRulesetReconciler::new(vec!["tsf/check"])),
        Arc::new(RecordingCiMigrationPrOpener::new(true)),
        Arc::new(StubRepoHeadVerifier::new(BASE_SHA, drifted_tsf)),
    );
    let (_uds_d, sock_d, tx_d, srv_d) = start_test_uds(state_drift, cap);
    let (st_d, body_d) = post_uds_json(
        &sock_d,
        cap,
        "/local/v2/onboarding/open-ci-migration-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": [{
                "edit": "retire_job",
                "path": ".github/workflows/ci.yml",
                "expected_blob_sha256": fx.ci_sha,
                "job_id": "rust-and-openapi"
            }]
        }),
        &[],
    )
    .await;
    assert_eq!(st_d, 409, "drifted committed .tsf.toml MUST fail closed: {body_d}");
    assert_eq!(body_d["code"], "committed_tsf_toml_mismatch");
    let _ = tx_d.send(());
    let _ = srv_d.await;

    // 9B: Live `main` HEAD moved past `BASE_SHA` -> fails closed with `base_sha_not_live_default_head`!
    let newer_head = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let state_stale = build_state_with_head(
        &fx,
        BTreeMap::from([
            (".tsf.toml".into(), SHELFARR_TSF_TOML.into()),
            (".github/workflows/ci.yml".into(), SHELFARR_CI_YML.into()),
        ]),
        Arc::new(MockRulesetReconciler::new(vec!["tsf/check"])),
        Arc::new(RecordingCiMigrationPrOpener::new(true)),
        Arc::new(StubRepoHeadVerifier::new(newer_head, SHELFARR_TSF_TOML)),
    );
    let (_uds_s, sock_s, tx_s, srv_s) = start_test_uds(state_stale, cap);
    let (st_s, body_s) = post_uds_json(
        &sock_s,
        cap,
        "/local/v2/onboarding/open-ci-migration-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": [{
                "edit": "retire_job",
                "path": ".github/workflows/ci.yml",
                "expected_blob_sha256": fx.ci_sha,
                "job_id": "rust-and-openapi"
            }]
        }),
        &[],
    )
    .await;
    assert_eq!(st_s, 409, "stale base_sha MUST fail closed: {body_s}");
    assert_eq!(body_s["code"], "base_sha_not_live_default_head");
    let _ = tx_s.send(());
    let _ = srv_s.await;
}

// ---------------------------------------------------------------------------
// 10. P1 #6: `RemoveTrigger(PullRequest)` Fails Closed When Surviving Job Still Required
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p4g_remove_trigger_pull_request_fails_closed_when_surviving_job_is_still_required() {
    let fx = setup_shelfarr_fixture(true, true, None);
    let files = BTreeMap::from([
        (".github/workflows/ci.yml".into(), SHELFARR_CI_YML.into()),
        (".github/workflows/release.yml".into(), SHELFARR_RELEASE_YML.into()),
    ]);
    // `Container Build & Verification` is a SURVIVING job in `ci.yml`, still required on `main`!
    let reconciler = Arc::new(MockRulesetReconciler::new(vec![
        "tsf/check",
        "Container Build & Verification",
    ]));
    let ci_opener = Arc::new(RecordingCiMigrationPrOpener::new(true));
    let state = build_state(&fx, files, reconciler, ci_opener);

    let cap = "test-local-cap-p4g-p1-6";
    let (_uds_tmp, sock, tx, srv) = start_test_uds(state, cap);

    let (st, body) = post_uds_json(
        &sock,
        cap,
        "/local/v2/onboarding/open-ci-migration-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": [{
                "edit": "remove_trigger",
                "path": ".github/workflows/ci.yml",
                "expected_blob_sha256": fx.ci_sha,
                "trigger": {
                    "kind": "pull_request",
                    "branches": [],
                    "branches_ignore": [],
                    "paths": [],
                    "paths_ignore": [],
                    "types": [],
                    "activity_scope": "head_updates_only"
                }
            }]
        }),
        &[],
    )
    .await;
    assert_eq!(st, 409, "RemoveTrigger(PullRequest) MUST fail closed when surviving job is required: {body}");
    assert_eq!(body["code"], ERROR_CODE_RETIRED_JOB_STILL_REQUIRED);

    let _ = tx.send(());
    let _ = srv.await;
}

// ---------------------------------------------------------------------------
// 11. Round 1 P1 #8 + Round 2 P1 #2: Required-Check Reconciliation Rejects
//     Protection Drift Between Approval Card Review and Approval Execution
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p4g_reconcile_required_checks_rejects_concurrent_snapshot_drift() {
    let fx = setup_shelfarr_fixture(false, true, None);
    let files = BTreeMap::from([
        (".github/workflows/ci.yml".into(), SHELFARR_CI_YML.into()),
        (".github/workflows/release.yml".into(), SHELFARR_RELEASE_YML.into()),
    ]);
    let reconciler = Arc::new(MockRulesetReconciler::new(vec![
        "tsf/check",
        "Rust Tests & OpenAPI Drift",
    ]));
    let ci_opener = Arc::new(RecordingCiMigrationPrOpener::new(true));
    let state = build_state(&fx, files, Arc::clone(&reconciler), ci_opener);

    let cap = "test-local-cap-p4g-p1-8";
    let (_uds_tmp, sock, tx, srv) = start_test_uds(state, cap);

    let (st_rec, body_rec) = post_uds_json(
        &sock,
        cap,
        "/local/v2/onboarding/reconcile-required-checks",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": [{
                "edit": "retire_job",
                "path": ".github/workflows/ci.yml",
                "expected_blob_sha256": fx.ci_sha,
                "job_id": "rust-and-openapi",
                "workflow_dispatch_disposition": "explicitly_retired_by_operator"
            }],
            "contexts_to_remove": ["Rust Tests & OpenAPI Drift"]
        }),
        &[],
    )
    .await;
    assert_eq!(st_rec, 200, "body_rec={body_rec}");
    let rec_resp: OnboardingReconcileRequiredChecksResponseV2 =
        serde_json::from_value(body_rec).unwrap();
    assert_eq!(rec_resp.reviewed_protection_snapshot_sha256.len(), 64);

    // Simulate an admin adding a new required check AFTER Approval card creation and BEFORE execution!
    *reconciler.required_contexts.lock().unwrap() = vec![
        "tsf/check".into(),
        "Rust Tests & OpenAPI Drift".into(),
        "concurrent-admin-check".into(),
    ];

    // Approving compares fresh live protection snapshot against the Approval card's committed
    // `reviewed_protection_snapshot_sha256` -> FAILS CLOSED with 409 `required_checks_snapshot_drift`!
    let (st_app, body_app) = post_uds_json(
        &sock,
        cap,
        &format!("/local/v2/onboarding/approvals/{}", rec_resp.approval.approval_id),
        &serde_json::to_value(approve_req_for(&rec_resp.approval, rec_resp.writer_revision)).unwrap(),
        &[("Idempotency-Key", "idemp-p4g-drift-1")],
    )
    .await;
    assert_eq!(st_app, 409, "drift between review and execution MUST fail closed with 409: {body_app}");
    assert_eq!(body_app["code"], "required_checks_snapshot_drift");
    // Verify the drifted required checks were NOT mutated!
    let current = reconciler.required_contexts.lock().unwrap().clone();
    assert!(
        current.contains(&"Rust Tests & OpenAPI Drift".to_string()),
        "drift rejection MUST leave required checks untouched: {current:?}"
    );
    assert!(current.contains(&"concurrent-admin-check".to_string()));

    // Also verify write-window drift right inside `remove_required_status_checks` still fails closed!
    let reconciler_win = Arc::new(
        MockRulesetReconciler::new(vec!["tsf/check", "Rust Tests & OpenAPI Drift"])
            .with_drift_before_remove(vec![
                "tsf/check",
                "Rust Tests & OpenAPI Drift",
                "write-window-check",
            ]),
    );
    let state_win = build_state(
        &fx,
        BTreeMap::from([
            (".github/workflows/ci.yml".into(), SHELFARR_CI_YML.into()),
            (".github/workflows/release.yml".into(), SHELFARR_RELEASE_YML.into()),
        ]),
        Arc::clone(&reconciler_win),
        Arc::new(RecordingCiMigrationPrOpener::new(true)),
    );
    let (_uds_w, sock_w, tx_w, srv_w) = start_test_uds(state_win, cap);
    let (st_w, body_w) = post_uds_json(
        &sock_w,
        cap,
        "/local/v2/onboarding/reconcile-required-checks",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": [{
                "edit": "retire_job",
                "path": ".github/workflows/ci.yml",
                "expected_blob_sha256": fx.ci_sha,
                "job_id": "rust-and-openapi",
                "workflow_dispatch_disposition": "explicitly_retired_by_operator"
            }],
            "contexts_to_remove": ["Rust Tests & OpenAPI Drift"]
        }),
        &[],
    )
    .await;
    assert_eq!(st_w, 200, "body_w={body_w}");
    let rec_w: OnboardingReconcileRequiredChecksResponseV2 = serde_json::from_value(body_w).unwrap();
    let (st_aw, body_aw) = post_uds_json(
        &sock_w,
        cap,
        &format!("/local/v2/onboarding/approvals/{}", rec_w.approval.approval_id),
        &serde_json::to_value(approve_req_for(&rec_w.approval, rec_w.writer_revision)).unwrap(),
        &[("Idempotency-Key", "idemp-p4g-drift-win-1")],
    )
    .await;
    assert_eq!(st_aw, 409, "write-window drift MUST fail closed with 409: {body_aw}");
    assert_eq!(body_aw["code"], "required_checks_snapshot_drift");

    let _ = tx_w.send(());
    let _ = srv_w.await;
    let _ = tx.send(());
    let _ = srv.await;
}

// ---------------------------------------------------------------------------
// 12. Round 3 P1-1: `LiveGhOnboardingCiMigrationPrOpener` Host-Side SSH Signing
//     (ADR-0004: Zero `--no-gpg-sign`, Verifies with `git verify-commit`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p4g_live_ci_migration_pr_opener_ssh_signs_commit_and_fails_closed_without_key() {
    let tmp = TempDir::new().unwrap();
    let bare_origin = tmp.path().join("origin.git");
    let seed = tmp.path().join("seed");
    fs::create_dir_all(seed.join(".github/workflows")).unwrap();
    fs::write(seed.join(".github/workflows/ci.yml"), SHELFARR_CI_YML).unwrap();

    assert!(
        Command::new("git")
            .args(["init", "--bare", "--initial-branch=main"])
            .arg(&bare_origin)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&seed)
            .args(["init", "--initial-branch=main", "-q"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&seed)
            .args(["add", "."])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&seed)
            .args([
                "-c",
                "user.name=Seed",
                "-c",
                "user.email=seed@example.com",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "-m",
                "seed",
            ])
            .status()
            .unwrap()
            .success()
    );
    let seed_sha = String::from_utf8(
        Command::new("git")
            .current_dir(&seed)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();
    assert!(
        Command::new("git")
            .current_dir(&seed)
            .args(["remote", "add", "origin"])
            .arg(&bare_origin)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&seed)
            .args(["push", "-q", "origin", "main"])
            .status()
            .unwrap()
            .success()
    );

    // Fake `gh` CLI handling `gh api user`, `gh pr create`, and stateful `gh pr list`
    // (returning the created PR with exact live `headRefOid` from `bare_origin` for post-create
    // identity verification!).
    let fake_gh = tmp.path().join("gh");
    let created_flag = tmp.path().join("pr_created.flag");
    let gh_script = format!(
        r#"#!/bin/sh
if [ "$GH_HOST" != "github.com" ]; then echo "WRONG_GH_HOST=$GH_HOST" >&2; exit 9; fi
FLAG="{flag}"
ORIGIN="{origin}"
case "$*" in
  *"api"*"user"*)
    echo '{{"login":"mikeacjones"}}'
    ;;
  *"pr list"*)
    if [ -f "$FLAG" ]; then
      SHA=$(git -C "$ORIGIN" rev-parse refs/heads/tsf/ci-migration-op_ssh_sign_1)
      printf '[{{"number":99,"url":"https://github.com/mikeacjones/shelfarr/pull/99","state":"OPEN","body":"Retires migrated CI\\n\\nOperation-Id: op_ssh_sign_1","baseRefName":"main","headRefName":"tsf/ci-migration-op_ssh_sign_1","headRefOid":"%s","isCrossRepository":false}}]\n' "$SHA"
    else
      echo '[]'
    fi
    ;;
  *"pr create"*)
    echo "1" > "$FLAG"
    echo 'https://github.com/mikeacjones/shelfarr/pull/99'
    ;;
  *)
    echo "unexpected gh args: $*" >&2
    exit 2
    ;;
esac
"#,
        flag = created_flag.display(),
        origin = bare_origin.display()
    );
    fs::write(&fake_gh, gh_script).unwrap();
    fs::set_permissions(&fake_gh, fs::Permissions::from_mode(0o755)).unwrap();

    let opener = LiveGhOnboardingCiMigrationPrOpener::for_github_com(&fake_gh)
        .with_remote_url_override(bare_origin.to_str().unwrap());

    let updated_ci = SHELFARR_CI_YML.replace("  rust-and-openapi:", "  # removed\n  rust-and-openapi:");
    let base_req = OpenCiMigrationPrExecutionRequest {
        operation_id: "op_ssh_sign_1".into(),
        owner: "mikeacjones".into(),
        repo: "shelfarr".into(),
        default_branch: "main".into(),
        base_sha: seed_sha.clone(),
        branch_name: "tsf/ci-migration-op_ssh_sign_1".into(),
        workflow_updates: BTreeMap::from([(
            ".github/workflows/ci.yml".into(),
            Some(updated_ci),
        )]),
        expected_diff_sha256: "0".repeat(64),
        combined_unified_diff: String::new(),
        title: "chore(ci): retire migrated jobs".into(),
        body: "Retires migrated CI".into(),
        state_dir: tmp.path().to_path_buf(),
        ssh_signing_key_pem: None,
    };

    // 1. Missing SSH signing key MUST fail closed (`PreMutation("missing_ssh_signing_key: ...")`)!
    let err_no_key = opener
        .open_ci_migration_pr(base_req.clone())
        .await
        .expect_err("missing SSH signing key MUST fail closed");
    match err_no_key {
        OpenConfigPrError::PreMutation(msg) => {
            assert!(
                msg.contains("missing_ssh_signing_key"),
                "unexpected error message: {msg}"
            );
        }
        other => panic!("expected PreMutation missing_ssh_signing_key, got {other:?}"),
    }

    // 2. With a real Ed25519 SSH signing key, commit is signed in memory and passes `git verify-commit`!
    let generated = generate_ed25519_signing_key("mikeacjones@tsf-test").unwrap();
    let mut signed_req = base_req;
    signed_req.ssh_signing_key_pem = Some(generated.private_key_openssh_pem);

    let opened = opener
        .open_ci_migration_pr(signed_req)
        .await
        .expect("SSH-signed CI migration PR must succeed");
    assert_eq!(opened.pr_number, 99);
    assert_eq!(opened.branch_name, "tsf/ci-migration-op_ssh_sign_1");

    // Verify the pushed commit in `bare_origin` cryptographically via `git verify-commit`!
    let allowed_signers = tmp.path().join("allowed_signers");
    fs::write(
        &allowed_signers,
        format!(
            "mikeacjones@users.noreply.github.com namespaces=\"git\" {}\n",
            generated.public_key_openssh
        ),
    )
    .unwrap();
    let verify_out = Command::new("git")
        .arg("-C")
        .arg(&bare_origin)
        .args([
            "-c",
            "gpg.format=ssh",
            "-c",
            &format!("gpg.ssh.allowedSignersFile={}", allowed_signers.display()),
            "verify-commit",
            &opened.head_sha,
        ])
        .output()
        .unwrap();
    assert!(
        verify_out.status.success(),
        "pushed CI retirement commit MUST pass git verify-commit: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );

    // Verify pre-push signed commit record was persisted with 0600 permissions (Round 4 P1-2)!
    let commit_rec_path = tmp
        .path()
        .join("onboarding/ci-migration-commits/op_ssh_sign_1.json");
    assert!(commit_rec_path.exists());
    assert_eq!(
        fs::metadata(&commit_rec_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // 3. Round 4 P1-3: `.gitattributes` CRLF/LF normalization mismatch MUST fail closed BEFORE signing!
    let attr_tmp = TempDir::new().unwrap();
    let attr_origin = attr_tmp.path().join("origin-attr.git");
    let attr_seed = attr_tmp.path().join("seed-attr");
    fs::create_dir_all(attr_seed.join(".github/workflows")).unwrap();
    fs::write(attr_seed.join(".gitattributes"), "*.yml text eol=lf\n").unwrap();
    fs::write(attr_seed.join(".github/workflows/ci.yml"), SHELFARR_CI_YML).unwrap();
    assert!(Command::new("git").args(["init", "--bare", "--initial-branch=main"]).arg(&attr_origin).status().unwrap().success());
    assert!(Command::new("git").current_dir(&attr_seed).args(["init", "--initial-branch=main", "-q"]).status().unwrap().success());
    assert!(Command::new("git").current_dir(&attr_seed).args(["add", "."]).status().unwrap().success());
    assert!(
        Command::new("git")
            .current_dir(&attr_seed)
            .args([
                "-c", "user.name=Seed",
                "-c", "user.email=seed@example.com",
                "-c", "commit.gpgsign=false",
                "commit", "-q", "-m", "seed with gitattributes",
            ])
            .status()
            .unwrap()
            .success()
    );
    let attr_seed_sha = String::from_utf8(
        Command::new("git")
            .current_dir(&attr_seed)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();
    assert!(Command::new("git").current_dir(&attr_seed).args(["remote", "add", "origin"]).arg(&attr_origin).status().unwrap().success());
    assert!(Command::new("git").current_dir(&attr_seed).args(["push", "-q", "origin", "main"]).status().unwrap().success());

    let attr_opener = LiveGhOnboardingCiMigrationPrOpener::for_github_com(&fake_gh)
        .with_remote_url_override(attr_origin.to_str().unwrap());
    let crlf_expected = SHELFARR_CI_YML
        .replace("  rust-and-openapi:", "  # crlf\n  rust-and-openapi:")
        .replace('\n', "\r\n");
    let generated2 = generate_ed25519_signing_key("mikeacjones@tsf-attr-test").unwrap();
    let attr_err = attr_opener
        .open_ci_migration_pr(OpenCiMigrationPrExecutionRequest {
            operation_id: "op_gitattributes_drift".into(),
            owner: "mikeacjones".into(),
            repo: "shelfarr".into(),
            default_branch: "main".into(),
            base_sha: attr_seed_sha,
            branch_name: "tsf/ci-migration-op_gitattributes_drift".into(),
            workflow_updates: BTreeMap::from([(
                ".github/workflows/ci.yml".into(),
                Some(crlf_expected),
            )]),
            expected_diff_sha256: "0".repeat(64),
            combined_unified_diff: String::new(),
            title: "chore(ci): test gitattributes drift".into(),
            body: "body".into(),
            state_dir: attr_tmp.path().to_path_buf(),
            ssh_signing_key_pem: Some(generated2.private_key_openssh_pem),
        })
        .await
        .expect_err(".gitattributes EOL normalization drift MUST fail closed before signing");
    match attr_err {
        OpenConfigPrError::PreMutation(msg) => {
            assert!(
                msg.contains("staged_blob_mismatch"),
                "expected staged_blob_mismatch, got: {msg}"
            );
        }
        other => panic!("expected PreMutation staged_blob_mismatch, got {other:?}"),
    }

    // 4. Round 5 P1-1: Existing open PR on the branch with wrong `baseRefName`, missing
    //    `Operation-Id` marker, OR mismatched `headRefOid` MUST return `PostMutationUncertain`!
    for (case_name, bad_pr_json) in [
        (
            "wrong_base_ref",
            format!(
                r#"[{{"number":101,"url":"https://github.com/mikeacjones/shelfarr/pull/101","state":"OPEN","body":"Retires\n\nOperation-Id: op_bad_pr","baseRefName":"develop","headRefName":"tsf/ci-migration-op_bad_pr","headRefOid":"{}","isCrossRepository":false}}]"#,
                opened.head_sha
            ),
        ),
        (
            "missing_operation_id_marker",
            format!(
                r#"[{{"number":102,"url":"https://github.com/mikeacjones/shelfarr/pull/102","state":"OPEN","body":"No marker here","baseRefName":"main","headRefName":"tsf/ci-migration-op_bad_pr","headRefOid":"{}","isCrossRepository":false}}]"#,
                opened.head_sha
            ),
        ),
        (
            "mismatched_head_ref_oid",
            r#"[{"number":103,"url":"https://github.com/mikeacjones/shelfarr/pull/103","state":"OPEN","body":"Retires\n\nOperation-Id: op_bad_pr","baseRefName":"main","headRefName":"tsf/ci-migration-op_bad_pr","headRefOid":"2222222222222222222222222222222222222222","isCrossRepository":false}]"#
                .to_string(),
        ),
    ] {
        let bad_gh = tmp.path().join(format!("gh-bad-{case_name}"));
        let bad_script = format!(
            "#!/bin/sh\ncase \"$*\" in\n  *\"api\"*\"user\"*) echo '{{\"login\":\"mikeacjones\"}}' ;;\n  *\"pr list\"*) cat <<'EOF'\n{bad_pr_json}\nEOF\n ;;\n  *) exit 2 ;;\nesac\n"
        );
        fs::write(&bad_gh, bad_script).unwrap();
        fs::set_permissions(&bad_gh, fs::Permissions::from_mode(0o755)).unwrap();

        let bad_opener = LiveGhOnboardingCiMigrationPrOpener::for_github_com(&bad_gh)
            .with_remote_url_override(bare_origin.to_str().unwrap());
        let gen_bad = generate_ed25519_signing_key("mikeacjones@bad-pr").unwrap();
        let err = bad_opener
            .open_ci_migration_pr(OpenCiMigrationPrExecutionRequest {
                operation_id: "op_bad_pr".into(),
                owner: "mikeacjones".into(),
                repo: "shelfarr".into(),
                default_branch: "main".into(),
                base_sha: seed_sha.clone(),
                branch_name: "tsf/ci-migration-op_bad_pr".into(),
                workflow_updates: BTreeMap::from([(
                    ".github/workflows/ci.yml".into(),
                    Some(SHELFARR_CI_YML.replace("  rust-and-openapi:", "  # bad\n  rust-and-openapi:")),
                )]),
                expected_diff_sha256: "0".repeat(64),
                combined_unified_diff: String::new(),
                title: "chore(ci): bad pr identity".into(),
                body: "body".into(),
                state_dir: tmp.path().to_path_buf(),
                ssh_signing_key_pem: Some(gen_bad.private_key_openssh_pem),
            })
            .await
            .expect_err("mismatched existing PR MUST fail closed with PostMutationUncertain");
        assert!(
            matches!(err, OpenConfigPrError::PostMutationUncertain(_)),
            "case={case_name}: expected PostMutationUncertain, got {err:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// 13. Round 4 P2: Chained Follow-Up Retirement:
//     PR #2 Partially Retires `rust-and-openapi` + `playwright-e2e` (Preserving `container`),
//     Then Post-Merge PR #3 Cleanly Retires Remaining 1-Job `ci.yml` via `RetireWorkflow`!
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p4g_chained_followup_retirement_partial_pr2_then_retire_workflow_pr3() {
    let fx = setup_shelfarr_fixture(false, true, None);
    let files_pr2 = BTreeMap::from([
        (".github/workflows/ci.yml".into(), SHELFARR_CI_YML.into()),
        (".github/workflows/release.yml".into(), SHELFARR_RELEASE_YML.into()),
    ]);
    let reconciler = Arc::new(MockRulesetReconciler::new(vec!["tsf/check"]));
    let ci_opener_pr2 = Arc::new(RecordingCiMigrationPrOpener::new(true));
    let state_pr2 = build_state(&fx, files_pr2, Arc::clone(&reconciler), Arc::clone(&ci_opener_pr2));

    let cap = "test-local-cap-p4g-chain";
    let (_uds2, sock2, tx2, srv2) = start_test_uds(state_pr2, cap);

    // Step 1 (PR #2): Partially retire `rust-and-openapi` + `playwright-e2e`, preserving `container`.
    let (st_p2, body_p2) = post_uds_json(
        &sock2,
        cap,
        "/local/v2/onboarding/open-ci-migration-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": [
                {
                    "edit": "retire_job",
                    "path": ".github/workflows/ci.yml",
                    "expected_blob_sha256": fx.ci_sha,
                    "job_id": "rust-and-openapi",
                    "workflow_dispatch_disposition": "explicitly_retired_by_operator"
                },
                {
                    "edit": "retire_job",
                    "path": ".github/workflows/ci.yml",
                    "expected_blob_sha256": fx.ci_sha,
                    "job_id": "playwright-e2e",
                    "workflow_dispatch_disposition": "explicitly_retired_by_operator"
                }
            ]
        }),
        &[],
    )
    .await;
    assert_eq!(st_p2, 200, "PR #2 create failed: {body_p2}");
    let resp_p2: OnboardingCiMigrationPrResponseV2 = serde_json::from_value(body_p2).unwrap();
    let (st_app2, body_app2) = post_uds_json(
        &sock2,
        cap,
        &format!("/local/v2/onboarding/approvals/{}", resp_p2.approval.approval_id),
        &serde_json::to_value(approve_req_for(&resp_p2.approval, resp_p2.writer_revision)).unwrap(),
        &[("Idempotency-Key", "idemp-p4g-chain-pr2")],
    )
    .await;
    assert_eq!(st_app2, 200, "PR #2 approve failed: {body_app2}");
    assert_eq!(body_app2["status"], "executed");

    // Capture the EXACT surviving 1-job `ci.yml` produced by PR #2!
    let surviving_ci_yml = ci_opener_pr2
        .recorded_requests
        .lock()
        .unwrap()[0]
        .workflow_updates
        .get(".github/workflows/ci.yml")
        .unwrap()
        .clone()
        .expect("PR #2 must preserve 1-job ci.yml");
    assert!(surviving_ci_yml.contains("container:"));
    assert!(!surviving_ci_yml.contains("rust-and-openapi:"));
    assert!(!surviving_ci_yml.contains("playwright-e2e:"));
    let _ = tx2.send(());
    let _ = srv2.await;

    // Step 2 (Post-PR #2 Merge -> PR #3): `main` advances to `pr2_merged_sha` with the surviving
    // 1-job `ci.yml`; TartLinuxRunner finishes verifying `container-verify` -> publish new v2
    // receipt & plan over the 1-job `ci.yml` + post-receipt live PR & BaseBranch Brakes!
    let pr2_merged_sha = "7e55aaaa070041f94f91bb7171974035e7045406";
    let surviving_ci_sha = sha256_hex(surviving_ci_yml.as_bytes());
    let tsf_toml_sha = sha256_hex(SHELFARR_TSF_TOML.as_bytes());

    let pr_trig = TriggerSelector::PullRequest {
        branches: BTreeSet::new(),
        branches_ignore: BTreeSet::new(),
        paths: BTreeSet::new(),
        paths_ignore: BTreeSet::new(),
        types: BTreeSet::new(),
        activity_scope: PullRequestActivityScope::HeadUpdatesOnly,
    };
    let push_main = TriggerSelector::Push {
        branches: BTreeSet::from(["main".into()]),
        branches_ignore: BTreeSet::new(),
        tags: BTreeSet::new(),
        tags_ignore: BTreeSet::new(),
        paths: BTreeSet::new(),
        paths_ignore: BTreeSet::new(),
    };
    let vm_plat = PlatformId::new("studio-linux-container-vm").unwrap();
    let arch = ArchitectureParity {
        source_arch: "x86_64".into(),
        target_arch: "arm64".into(),
        execution_mode: ArchitectureExecutionMode::Native,
        operator_acknowledged: true,
    };
    let inv_pr3 = vec![
        WorkflowInventoryEntry {
            path: ".github/workflows/ci.yml".into(),
            blob_sha256: surviving_ci_sha.clone(),
            workflow_name: Some("CI".into()),
            upstream_workflow_dependencies: Vec::new(),
            triggers: vec![
                push_main.clone(),
                pr_trig.clone(),
                TriggerSelector::WorkflowDispatch,
            ],
            jobs: vec!["container".into()],
            needs_edges: BTreeMap::new(),
            runs_on_arch: BTreeMap::from([("container".into(), "x86_64".into())]),
            checkout_target: BTreeMap::from([(
                "container".into(),
                VerificationTarget::PullRequestHead,
            )]),
            artifact_steps: BTreeMap::new(),
            permissions: BTreeSet::from(["contents:read".into()]),
            secrets_referenced: BTreeSet::new(),
            is_release_workflow: false,
            opaque_jobs: BTreeSet::new(),
        },
        WorkflowInventoryEntry {
            path: ".github/workflows/release.yml".into(),
            blob_sha256: fx.release_sha.clone(),
            workflow_name: Some("Release".into()),
            upstream_workflow_dependencies: Vec::new(),
            triggers: vec![
                TriggerSelector::Push {
                    branches: BTreeSet::from(["main".into()]),
                    branches_ignore: BTreeSet::new(),
                    tags: BTreeSet::from(["v*".into()]),
                    tags_ignore: BTreeSet::new(),
                    paths: BTreeSet::new(),
                    paths_ignore: BTreeSet::new(),
                },
                TriggerSelector::WorkflowDispatch,
            ],
            jobs: vec!["publish".into(), "deploy".into()],
            needs_edges: BTreeMap::from([("deploy".into(), BTreeSet::from(["publish".into()]))]),
            runs_on_arch: BTreeMap::from([
                ("publish".into(), "x86_64".into()),
                ("deploy".into(), "x86_64".into()),
            ]),
            checkout_target: BTreeMap::from([
                ("publish".into(), VerificationTarget::BaseBranch),
                ("deploy".into(), VerificationTarget::BaseBranch),
            ]),
            artifact_steps: BTreeMap::new(),
            permissions: BTreeSet::from(["contents:read".into(), "packages:write".into()]),
            secrets_referenced: BTreeSet::new(),
            is_release_workflow: true,
            opaque_jobs: BTreeSet::new(),
        },
    ];
    let cov_pr3 = vec![
        CiCoverageEntry {
            workflow_path: ".github/workflows/ci.yml".into(),
            job_id: "container".into(),
            disposition: CiDisposition::Migrated,
            target_check_group: Some("container-verify".into()),
            target_platform_id: Some(vm_plat.clone()),
            target_image_revision: Some("sha256:vm".into()),
            architecture_parity: arch.clone(),
            verification_target: VerificationTarget::PullRequestHead,
            verification_target_operator_acknowledged: true,
            covered_triggers: BTreeSet::from([pr_trig, push_main]),
            trigger_parity_notes: vec!["TartLinuxRunner container parity verified".into()],
            covered_artifacts: BTreeSet::new(),
            artifact_parity_notes: Vec::new(),
            blocking_reason: None,
        },
        CiCoverageEntry {
            workflow_path: ".github/workflows/release.yml".into(),
            job_id: "publish".into(),
            disposition: CiDisposition::Retained,
            target_check_group: None,
            target_platform_id: None,
            target_image_revision: None,
            architecture_parity: arch.clone(),
            verification_target: VerificationTarget::BaseBranch,
            verification_target_operator_acknowledged: true,
            covered_triggers: BTreeSet::new(),
            trigger_parity_notes: Vec::new(),
            covered_artifacts: BTreeSet::new(),
            artifact_parity_notes: Vec::new(),
            blocking_reason: None,
        },
        CiCoverageEntry {
            workflow_path: ".github/workflows/release.yml".into(),
            job_id: "deploy".into(),
            disposition: CiDisposition::Retained,
            target_check_group: None,
            target_platform_id: None,
            target_image_revision: None,
            architecture_parity: arch,
            verification_target: VerificationTarget::BaseBranch,
            verification_target_operator_acknowledged: true,
            covered_triggers: BTreeSet::new(),
            trigger_parity_notes: Vec::new(),
            covered_artifacts: BTreeSet::new(),
            artifact_parity_notes: Vec::new(),
            blocking_reason: None,
        },
    ];
    let cov_sha_pr3 = compute_plan_coverage_matrix_sha256(&inv_pr3, &cov_pr3).unwrap();
    let plan_pr3 = CiMigrationPlan {
        inventory: inv_pr3,
        coverage_entries: cov_pr3,
        proposed_edits: Vec::new(),
        advisories: Vec::new(),
        coverage_matrix_sha256: cov_sha_pr3.clone(),
    };
    let gen_pr3 = begin_onboarding_dry_run_attempt(
        &fx.state_dir,
        "mikeacjones",
        "shelfarr",
        pr2_merged_sha,
        &tsf_toml_sha,
    )
    .unwrap();
    let v1_pr3 = OnboardingDryRunCheckReceipt {
        repo: "mikeacjones/shelfarr".into(),
        base_sha: pr2_merged_sha.into(),
        repo_toml_sha256: tsf_toml_sha.clone(),
        pool: "linux-heavy".into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["rust-checks".into(), "e2e".into(), "docker-verify".into()],
        completed_at_ms: 1_766_000_020_000,
        attempt_generation: gen_pr3,
        requires_v2_receipt: true,
    };
    let web_plat_pr3 = PlatformId::new("studio-linux-web").unwrap();
    let v2_pr3 = OnboardingDryRunCheckReceiptV2 {
        repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None).unwrap(),
        attempt_generation: gen_pr3,
        base_sha: pr2_merged_sha.into(),
        tsf_toml_sha256: tsf_toml_sha,
        extra_files_sha256: empty_onboarding_extra_files_sha256(),
        dry_run_checks_sha256: v1_pr3.canonical_sha256().unwrap(),
        verified_at_ms: 1_766_000_020_000,
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["rust-checks".into(), "e2e".into(), "docker-verify".into()],
        platform_revisions: BTreeMap::from([
            (web_plat_pr3.clone(), "rev-web".into()),
            (vm_plat.clone(), "rev-vm".into()),
        ]),
        image_revisions: BTreeMap::from([
            (web_plat_pr3.clone(), "sha256:web".into()),
            (vm_plat.clone(), "sha256:vm".into()),
        ]),
        group_executions: BTreeMap::from([
            (
                "rust-and-web".into(),
                DryRunGroupExecutionEvidence {
                    group_name: "rust-and-web".into(),
                    platform_id: web_plat_pr3.clone(),
                    platform_revision: "rev-web".into(),
                    image_revision: "sha256:web".into(),
                    runner_isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                    legacy_pool: None,
                },
            ),
            (
                "playwright-e2e".into(),
                DryRunGroupExecutionEvidence {
                    group_name: "playwright-e2e".into(),
                    platform_id: web_plat_pr3,
                    platform_revision: "rev-web".into(),
                    image_revision: "sha256:web".into(),
                    runner_isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                    legacy_pool: None,
                },
            ),
            (
                "container-verify".into(),
                DryRunGroupExecutionEvidence {
                    group_name: "container-verify".into(),
                    platform_id: vm_plat,
                    platform_revision: "rev-vm".into(),
                    image_revision: "sha256:vm".into(),
                    runner_isolation: RunnerIsolationProfile::DisposableVmSoftnet,
                    legacy_pool: None,
                },
            ),
        ]),
        coverage_matrix_sha256: cov_sha_pr3,
    };
    publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch(
        &fx.state_dir,
        &v1_pr3,
        Some((&v2_pr3, &plan_pr3, true)),
        Some("main"),
        gen_pr3,
    )
    .unwrap();
    {
        let guard = fx.ledger.lock().unwrap();
        publish_live_brake_pair(&guard, pr2_merged_sha, 1_766_000_025_000, "CHAINPR3");
    }

    let ci_opener_pr3 = Arc::new(RecordingCiMigrationPrOpener::new(true));
    let state_pr3 = build_state_with_head(
        &fx,
        BTreeMap::from([
            (".tsf.toml".into(), SHELFARR_TSF_TOML.into()),
            (".github/workflows/ci.yml".into(), surviving_ci_yml),
            (".github/workflows/release.yml".into(), SHELFARR_RELEASE_YML.into()),
        ]),
        Arc::clone(&reconciler),
        Arc::clone(&ci_opener_pr3),
        Arc::new(StubRepoHeadVerifier::new(pr2_merged_sha, SHELFARR_TSF_TOML)),
    );
    let (_uds3, sock3, tx3, srv3) = start_test_uds(state_pr3, cap);

    // Proposing `RetireJob(container)` on the 1-job workflow MUST still fail closed (no auto-conversion)!
    let (st_emp3, body_emp3) = post_uds_json(
        &sock3,
        cap,
        "/local/v2/onboarding/open-ci-migration-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": pr2_merged_sha,
            "edits": [{
                "edit": "retire_job",
                "path": ".github/workflows/ci.yml",
                "expected_blob_sha256": surviving_ci_sha,
                "job_id": "container",
                "workflow_dispatch_disposition": "explicitly_retired_by_operator"
            }]
        }),
        &[],
    )
    .await;
    assert_eq!(st_emp3, 400, "RetireJob on 1-job workflow MUST fail closed: {body_emp3}");
    assert_eq!(body_emp3["code"], "retire_job_empties_workflow_use_retire_workflow");

    // Proposing explicit `RetireWorkflow` on the surviving 1-job `ci.yml` opens PR #3 cleanly!
    let (st_p3, body_p3) = post_uds_json(
        &sock3,
        cap,
        "/local/v2/onboarding/open-ci-migration-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": pr2_merged_sha,
            "edits": [{
                "edit": "retire_workflow",
                "path": ".github/workflows/ci.yml",
                "expected_blob_sha256": surviving_ci_sha,
                "workflow_dispatch_disposition": "explicitly_retired_by_operator"
            }]
        }),
        &[],
    )
    .await;
    assert_eq!(st_p3, 200, "PR #3 RetireWorkflow create failed: {body_p3}");
    let resp_p3: OnboardingCiMigrationPrResponseV2 = serde_json::from_value(body_p3).unwrap();
    let (st_app3, body_app3) = post_uds_json(
        &sock3,
        cap,
        &format!("/local/v2/onboarding/approvals/{}", resp_p3.approval.approval_id),
        &serde_json::to_value(approve_req_for(&resp_p3.approval, resp_p3.writer_revision)).unwrap(),
        &[("Idempotency-Key", "idemp-p4g-chain-pr3")],
    )
    .await;
    assert_eq!(st_app3, 200, "PR #3 approve failed: {body_app3}");
    assert_eq!(body_app3["status"], "executed");
    assert_eq!(
        ci_opener_pr3.recorded_requests.lock().unwrap()[0]
            .workflow_updates
            .get(".github/workflows/ci.yml"),
        Some(&None),
        "PR #3 MUST cleanly delete the final surviving 1-job ci.yml"
    );

    let _ = tx3.send(());
    let _ = srv3.await;
}

// ---------------------------------------------------------------------------
// 14. Round 5 P1-4: `reconcile_required_checks` Fails Closed When an Untouched
//     Pinned Workflow Shares the Same Surviving Job Check Name (`build`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p4g_reconcile_required_checks_rejects_ambiguous_surviving_workflow_check_ownership() {
    let push_ci = r#"name: Push CI
on:
  push:
    branches: [main]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: cargo build
  lint:
    runs-on: ubuntu-latest
    steps:
      - run: cargo clippy
"#;
    let pr_ci = r#"name: PR CI
on:
  pull_request:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: cargo build --all-targets
"#;
    let fx = setup_shelfarr_fixture(false, true, None);
    let amb_sha = "8f66bbbb181152fa5f02cc8282085146f8156517";
    let push_sha = sha256_hex(push_ci.as_bytes());
    let pr_sha = sha256_hex(pr_ci.as_bytes());
    let tsf_toml_sha = sha256_hex(SHELFARR_TSF_TOML.as_bytes());

    let push_main = TriggerSelector::Push {
        branches: BTreeSet::from(["main".into()]),
        branches_ignore: BTreeSet::new(),
        tags: BTreeSet::new(),
        tags_ignore: BTreeSet::new(),
        paths: BTreeSet::new(),
        paths_ignore: BTreeSet::new(),
    };
    let web_plat = PlatformId::new("studio-linux-web").unwrap();
    let arch = ArchitectureParity {
        source_arch: "x86_64".into(),
        target_arch: "arm64".into(),
        execution_mode: ArchitectureExecutionMode::Native,
        operator_acknowledged: true,
    };
    let inv = vec![
        WorkflowInventoryEntry {
            path: ".github/workflows/push-ci.yml".into(),
            blob_sha256: push_sha.clone(),
            workflow_name: Some("Push CI".into()),
            upstream_workflow_dependencies: Vec::new(),
            triggers: vec![push_main.clone()],
            jobs: vec!["build".into(), "lint".into()],
            needs_edges: BTreeMap::new(),
            runs_on_arch: BTreeMap::from([
                ("build".into(), "x86_64".into()),
                ("lint".into(), "x86_64".into()),
            ]),
            checkout_target: BTreeMap::from([
                ("build".into(), VerificationTarget::BaseBranch),
                ("lint".into(), VerificationTarget::BaseBranch),
            ]),
            artifact_steps: BTreeMap::new(),
            permissions: BTreeSet::new(),
            secrets_referenced: BTreeSet::new(),
            is_release_workflow: false,
            opaque_jobs: BTreeSet::new(),
        },
        WorkflowInventoryEntry {
            path: ".github/workflows/pr-ci.yml".into(),
            blob_sha256: pr_sha,
            workflow_name: Some("PR CI".into()),
            upstream_workflow_dependencies: Vec::new(),
            triggers: vec![TriggerSelector::PullRequest {
                branches: BTreeSet::new(),
                branches_ignore: BTreeSet::new(),
                paths: BTreeSet::new(),
                paths_ignore: BTreeSet::new(),
                types: BTreeSet::new(),
                activity_scope: PullRequestActivityScope::HeadUpdatesOnly,
            }],
            jobs: vec!["build".into()],
            needs_edges: BTreeMap::new(),
            runs_on_arch: BTreeMap::from([("build".into(), "x86_64".into())]),
            checkout_target: BTreeMap::from([(
                "build".into(),
                VerificationTarget::PullRequestHead,
            )]),
            artifact_steps: BTreeMap::new(),
            permissions: BTreeSet::new(),
            secrets_referenced: BTreeSet::new(),
            is_release_workflow: false,
            opaque_jobs: BTreeSet::new(),
        },
    ];
    let cov = vec![
        CiCoverageEntry {
            workflow_path: ".github/workflows/push-ci.yml".into(),
            job_id: "build".into(),
            disposition: CiDisposition::Migrated,
            target_check_group: Some("rust-and-web".into()),
            target_platform_id: Some(web_plat.clone()),
            target_image_revision: Some("sha256:web".into()),
            architecture_parity: arch.clone(),
            verification_target: VerificationTarget::BaseBranch,
            verification_target_operator_acknowledged: true,
            covered_triggers: BTreeSet::from([push_main]),
            trigger_parity_notes: vec!["verified".into()],
            covered_artifacts: BTreeSet::new(),
            artifact_parity_notes: Vec::new(),
            blocking_reason: None,
        },
        CiCoverageEntry {
            workflow_path: ".github/workflows/push-ci.yml".into(),
            job_id: "lint".into(),
            disposition: CiDisposition::Blocked,
            target_check_group: None,
            target_platform_id: None,
            target_image_revision: None,
            architecture_parity: arch.clone(),
            verification_target: VerificationTarget::BaseBranch,
            verification_target_operator_acknowledged: true,
            covered_triggers: BTreeSet::new(),
            trigger_parity_notes: Vec::new(),
            covered_artifacts: BTreeSet::new(),
            artifact_parity_notes: Vec::new(),
            blocking_reason: Some("pending".into()),
        },
        CiCoverageEntry {
            workflow_path: ".github/workflows/pr-ci.yml".into(),
            job_id: "build".into(),
            disposition: CiDisposition::Retained,
            target_check_group: None,
            target_platform_id: None,
            target_image_revision: None,
            architecture_parity: arch,
            verification_target: VerificationTarget::PullRequestHead,
            verification_target_operator_acknowledged: true,
            covered_triggers: BTreeSet::new(),
            trigger_parity_notes: Vec::new(),
            covered_artifacts: BTreeSet::new(),
            artifact_parity_notes: Vec::new(),
            blocking_reason: None,
        },
    ];
    let cov_sha = compute_plan_coverage_matrix_sha256(&inv, &cov).unwrap();
    let plan = CiMigrationPlan {
        inventory: inv,
        coverage_entries: cov,
        proposed_edits: Vec::new(),
        advisories: Vec::new(),
        coverage_matrix_sha256: cov_sha.clone(),
    };
    let attempt_gen = begin_onboarding_dry_run_attempt(
        &fx.state_dir,
        "mikeacjones",
        "shelfarr",
        amb_sha,
        &tsf_toml_sha,
    )
    .unwrap();
    let v1 = OnboardingDryRunCheckReceipt {
        repo: "mikeacjones/shelfarr".into(),
        base_sha: amb_sha.into(),
        repo_toml_sha256: tsf_toml_sha.clone(),
        pool: "linux-heavy".into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["rust-checks".into()],
        completed_at_ms: 1_766_000_030_000,
        attempt_generation: attempt_gen,
        requires_v2_receipt: true,
    };
    let vm_plat_amb = PlatformId::new("studio-linux-container-vm").unwrap();
    let v2 = OnboardingDryRunCheckReceiptV2 {
        repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None).unwrap(),
        attempt_generation: attempt_gen,
        base_sha: amb_sha.into(),
        tsf_toml_sha256: tsf_toml_sha,
        extra_files_sha256: empty_onboarding_extra_files_sha256(),
        dry_run_checks_sha256: v1.canonical_sha256().unwrap(),
        verified_at_ms: 1_766_000_030_000,
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["rust-checks".into()],
        platform_revisions: BTreeMap::from([
            (web_plat.clone(), "rev-web".into()),
            (vm_plat_amb.clone(), "rev-vm".into()),
        ]),
        image_revisions: BTreeMap::from([
            (web_plat.clone(), "sha256:web".into()),
            (vm_plat_amb.clone(), "sha256:vm".into()),
        ]),
        group_executions: BTreeMap::from([
            (
                "rust-and-web".into(),
                DryRunGroupExecutionEvidence {
                    group_name: "rust-and-web".into(),
                    platform_id: web_plat.clone(),
                    platform_revision: "rev-web".into(),
                    image_revision: "sha256:web".into(),
                    runner_isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                    legacy_pool: None,
                },
            ),
            (
                "playwright-e2e".into(),
                DryRunGroupExecutionEvidence {
                    group_name: "playwright-e2e".into(),
                    platform_id: web_plat,
                    platform_revision: "rev-web".into(),
                    image_revision: "sha256:web".into(),
                    runner_isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                    legacy_pool: None,
                },
            ),
            (
                "container-verify".into(),
                DryRunGroupExecutionEvidence {
                    group_name: "container-verify".into(),
                    platform_id: vm_plat_amb,
                    platform_revision: "rev-vm".into(),
                    image_revision: "sha256:vm".into(),
                    runner_isolation: RunnerIsolationProfile::DisposableVmSoftnet,
                    legacy_pool: None,
                },
            ),
        ]),
        coverage_matrix_sha256: cov_sha,
    };
    publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch(
        &fx.state_dir,
        &v1,
        Some((&v2, &plan, true)),
        Some("main"),
        attempt_gen,
    )
    .unwrap();
    {
        let guard = fx.ledger.lock().unwrap();
        publish_live_brake_pair(&guard, amb_sha, 1_766_000_035_000, "AMBIG1");
    }

    let state = build_state_with_head(
        &fx,
        BTreeMap::from([
            (".tsf.toml".into(), SHELFARR_TSF_TOML.into()),
            (".github/workflows/push-ci.yml".into(), push_ci.into()),
            (".github/workflows/pr-ci.yml".into(), pr_ci.into()),
        ]),
        Arc::new(MockRulesetReconciler::new(vec!["tsf/check", "build"])),
        Arc::new(RecordingCiMigrationPrOpener::new(true)),
        Arc::new(StubRepoHeadVerifier::new(amb_sha, SHELFARR_TSF_TOML)),
    );
    let cap = "test-local-cap-p4g-ambig";
    let (_uds, sock, tx, srv) = start_test_uds(state, cap);

    let (st, body) = post_uds_json(
        &sock,
        cap,
        "/local/v2/onboarding/reconcile-required-checks",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": amb_sha,
            "edits": [{
                "edit": "retire_job",
                "path": ".github/workflows/push-ci.yml",
                "expected_blob_sha256": push_sha,
                "job_id": "build"
            }],
            "contexts_to_remove": ["build"]
        }),
        &[],
    )
    .await;
    assert_eq!(
        st, 400,
        "ambiguous check ownership with untouched pr-ci.yml MUST fail closed: {body}"
    );
    assert_eq!(body["code"], "ambiguous_surviving_job_check_ownership");

    let _ = tx.send(());
    let _ = srv.await;
}

/// Round 7 P1-1: Pausing/disabling a project (`enabled = false`) MUST fail closed with
/// `409 project_disabled_or_paused` BOTH at proposal/approval creation time AND if paused
/// between Approval card creation and Approval execution (for both `reconcile_required_checks`
/// and `open_ci_migration_pr`).
#[tokio::test]
async fn p4g_paused_or_disabled_project_fails_closed_on_propose_and_execution() {
    let fx = setup_shelfarr_fixture(false, true, None);
    let reconciler = Arc::new(MockRulesetReconciler::new(vec![
        "tsf/check",
        "Rust Tests & OpenAPI Drift",
    ]));
    let opener = Arc::new(RecordingCiMigrationPrOpener::new(true));
    let state = build_state(
        &fx,
        BTreeMap::from([
            (".tsf.toml".into(), SHELFARR_TSF_TOML.into()),
            (".github/workflows/ci.yml".into(), SHELFARR_CI_YML.into()),
            (
                ".github/workflows/release.yml".into(),
                SHELFARR_RELEASE_YML.into(),
            ),
        ]),
        Arc::clone(&reconciler),
        Arc::clone(&opener),
    );
    let cap = "test-local-cap-p4g-paused";
    let (_uds, sock, tx, srv) = start_test_uds(state, cap);

    let edits = json!([{
        "edit": "retire_job",
        "path": ".github/workflows/ci.yml",
        "expected_blob_sha256": fx.ci_sha,
        "job_id": "rust-and-openapi",
        "workflow_dispatch_disposition": "explicitly_retired_by_operator"
    }]);

    // Step 1: Create a valid `onboarding.reconcile_required_checks` Approval card while enabled=true.
    let (st_rec, body_rec) = post_uds_json(
        &sock,
        cap,
        "/local/v2/onboarding/reconcile-required-checks",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": edits,
            "contexts_to_remove": ["Rust Tests & OpenAPI Drift"]
        }),
        &[],
    )
    .await;
    assert_eq!(st_rec, 200, "create reconcile approval failed: {body_rec}");
    let rec_resp: OnboardingReconcileRequiredChecksResponseV2 =
        serde_json::from_value(body_rec).unwrap();

    // Pause the project in `projects.toml` (`enabled = false`) BEFORE executing or proposing again!
    let projects_path = fx.state_dir.join("projects.toml");
    let enabled_toml = fs::read_to_string(&projects_path).unwrap();
    let paused_toml = enabled_toml.replacen("enabled = true", "enabled = false", 1);
    assert_ne!(enabled_toml, paused_toml);
    fs::write(&projects_path, &paused_toml).unwrap();

    // Step 2: Proposing `reconcile-required-checks` on paused project -> 409 project_disabled_or_paused.
    let (st_p1, body_p1) = post_uds_json(
        &sock,
        cap,
        "/local/v2/onboarding/reconcile-required-checks",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": edits,
            "contexts_to_remove": ["Rust Tests & OpenAPI Drift"]
        }),
        &[],
    )
    .await;
    assert_eq!(st_p1, 409, "paused reconcile propose MUST fail closed: {body_p1}");
    assert_eq!(body_p1["code"], "project_disabled_or_paused");

    // Step 3: Proposing `open-ci-migration-pr` on paused project -> 409 project_disabled_or_paused.
    let (st_p2, body_p2) = post_uds_json(
        &sock,
        cap,
        "/local/v2/onboarding/open-ci-migration-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": edits
        }),
        &[],
    )
    .await;
    assert_eq!(st_p2, 409, "paused open-ci-migration-pr propose MUST fail closed: {body_p2}");
    assert_eq!(body_p2["code"], "project_disabled_or_paused");

    // Step 4: Executing previously-created `reconcile_required_checks` Approval while paused ->
    // 409 project_disabled_or_paused AND required checks remain untouched!
    let (st_exec_rec, body_exec_rec) = post_uds_json(
        &sock,
        cap,
        &format!("/local/v2/onboarding/approvals/{}", rec_resp.approval.approval_id),
        &serde_json::to_value(approve_req_for(&rec_resp.approval, rec_resp.writer_revision))
            .unwrap(),
        &[("Idempotency-Key", "idemp-paused-exec-rec")],
    )
    .await;
    assert_eq!(
        st_exec_rec, 409,
        "executing reconcile approval while paused MUST fail closed: {body_exec_rec}"
    );
    assert_eq!(body_exec_rec["code"], "project_disabled_or_paused");
    assert!(
        reconciler
            .required_contexts
            .lock()
            .unwrap()
            .contains(&"Rust Tests & OpenAPI Drift".to_string()),
        "required checks MUST NOT be mutated when project is paused"
    );

    // Step 5: Re-enable, clear required check, create `open_ci_migration_pr` Approval, then pause
    // again BEFORE execution -> 409 project_disabled_or_paused AND zero PRs opened!
    fs::write(&projects_path, &enabled_toml).unwrap();
    *reconciler.required_contexts.lock().unwrap() = vec!["tsf/check".into()];
    let (st_pr, body_pr) = post_uds_json(
        &sock,
        cap,
        "/local/v2/onboarding/open-ci-migration-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": edits
        }),
        &[],
    )
    .await;
    assert_eq!(st_pr, 200, "create open-ci-migration-pr approval failed: {body_pr}");
    let pr_resp: OnboardingCiMigrationPrResponseV2 = serde_json::from_value(body_pr).unwrap();

    fs::write(&projects_path, &paused_toml).unwrap();
    let (st_exec_pr, body_exec_pr) = post_uds_json(
        &sock,
        cap,
        &format!("/local/v2/onboarding/approvals/{}", pr_resp.approval.approval_id),
        &serde_json::to_value(approve_req_for(&pr_resp.approval, pr_resp.writer_revision)).unwrap(),
        &[("Idempotency-Key", "idemp-paused-exec-pr")],
    )
    .await;
    assert_eq!(
        st_exec_pr, 409,
        "executing open-ci-migration-pr approval while paused MUST fail closed: {body_exec_pr}"
    );
    assert_eq!(body_exec_pr["code"], "project_disabled_or_paused");
    assert!(
        opener.recorded_requests.lock().unwrap().is_empty(),
        "PR opener MUST NOT execute when project is paused"
    );

    let _ = tx.send(());
    let _ = srv.await;
}

/// Round 9 P1-1: Removing a required runner platform (`studio-linux-web`) from `host.toml`
/// AFTER dry-run MUST cause BOTH `/local/v2/onboarding/reconcile-required-checks` AND
/// `/local/v2/onboarding/open-ci-migration-pr` to fail closed with
/// `409 runner_platform_missing_or_drifted`!
#[tokio::test]
async fn p4g_removed_or_drifted_runner_platform_fails_closed() {
    let fx = setup_shelfarr_fixture(false, true, None);
    let reconciler = Arc::new(MockRulesetReconciler::new(vec![
        "tsf/check",
        "Rust Tests & OpenAPI Drift",
    ]));
    let opener = Arc::new(RecordingCiMigrationPrOpener::new(true));
    let state = build_state(
        &fx,
        BTreeMap::from([
            (".tsf.toml".into(), SHELFARR_TSF_TOML.into()),
            (".github/workflows/ci.yml".into(), SHELFARR_CI_YML.into()),
            (
                ".github/workflows/release.yml".into(),
                SHELFARR_RELEASE_YML.into(),
            ),
        ]),
        Arc::clone(&reconciler),
        Arc::clone(&opener),
    );
    let cap = "test-local-cap-p4g-plat-drift";
    let (_uds, sock, tx, srv) = start_test_uds(state, cap);

    // Overwrite host.toml AFTER dry-run, removing `studio-linux-web` (leaving only container VM).
    let host_without_web = r#"
version = 1

[temporal]
profile = "tsf"

[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:7334"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.0/8"]

[capacity]
total_ram_gib = 128
host_reserve_gib = 32
linux_pool_gib = 48
macos_slot_gib = 24
macos_slots = 2
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 60
run_archive_ceiling_gib = 40
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 1
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 15
reserve_pct_agy_3p = 15
reserve_pct_codex_chatgpt = 15

[signing]
committer_name = "tsf-factory[bot]"
committer_email = "tsf-factory@example.com"
ssh_signing_keychain_account = "tsf-ssh-sign"
codesign_cert_sha1 = "0123456789abcdef0123456789abcdef01234567"

[github]

[observability]
ops_repo = "mikeacjones/tsf-ops"
desktop_notifications = false

[[capacity_groups]]
id = "studio-linux-vm"
memory_mib = 12288
max_concurrent_runs = 3

[[runner_platforms]]
id = "studio-linux-container-vm"
adapter = "tart_linux"
base_image = "tsf-linux-docker-arm64@sha256:3333333333333333333333333333333333333333333333333333333333333333"
capacity_group = "studio-linux-vm"
os = "linux"
arch = "arm64"
isolation = "disposable_vm_softnet"
capabilities = ["linux", "arm64", "docker-build", "docker-run", "container-verify"]

[git_hosts.github]
adapter = "github"

[ticket_trackers.github]
adapter = "github"
"#;
    fs::write(fx.state_dir.join("host.toml"), host_without_web).unwrap();

    let edits = json!([{
        "edit": "retire_job",
        "path": ".github/workflows/ci.yml",
        "expected_blob_sha256": fx.ci_sha,
        "job_id": "rust-and-openapi",
        "workflow_dispatch_disposition": "explicitly_retired_by_operator"
    }]);

    // 1. reconcile-required-checks MUST fail closed with 409 runner_platform_missing_or_drifted!
    let (st_rec, body_rec) = post_uds_json(
        &sock,
        cap,
        "/local/v2/onboarding/reconcile-required-checks",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": edits,
            "contexts_to_remove": ["Rust Tests & OpenAPI Drift"]
        }),
        &[],
    )
    .await;
    assert_eq!(
        st_rec, 409,
        "missing runner platform MUST fail closed on reconcile-required-checks: {body_rec}"
    );
    assert_eq!(body_rec["code"], "runner_platform_missing_or_drifted");

    // 2. open-ci-migration-pr MUST ALSO fail closed with 409 runner_platform_missing_or_drifted!
    *reconciler.required_contexts.lock().unwrap() = vec!["tsf/check".into()];
    let (st_pr, body_pr) = post_uds_json(
        &sock,
        cap,
        "/local/v2/onboarding/open-ci-migration-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": edits
        }),
        &[],
    )
    .await;
    assert_eq!(
        st_pr, 409,
        "missing runner platform MUST fail closed on open-ci-migration-pr: {body_pr}"
    );
    assert_eq!(body_pr["code"], "runner_platform_missing_or_drifted");

    let _ = tx.send(());
    let _ = srv.await;

    // 3. Round 10 P1-1: Same-ID image-digest drift AND capability drift MUST fail closed on
    //    BOTH HTTP/wizard AND MCP paths!
    let fx2 = setup_shelfarr_fixture(false, true, None);
    let drifted_registry = build_shelfarr_runner_registry_with_overrides(
        &fx2.state_dir,
        "sha256:web-drifted",
        None,
    );
    let state_drifted = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&fx2.ledger),
            projects: Arc::new(StaticProjectsProvider::new(fx2.projects_cfg.clone())),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 200,
        })
        .with_state_dir(fx2.state_dir.clone())
        .with_runner_registry(drifted_registry)
        .with_onboarding_inspector(Arc::new(StubOnboardingInspector::new(BTreeMap::from([
            (".tsf.toml".into(), SHELFARR_TSF_TOML.into()),
            (".github/workflows/ci.yml".into(), SHELFARR_CI_YML.into()),
            (".github/workflows/release.yml".into(), SHELFARR_RELEASE_YML.into()),
        ]))))
        .with_repo_head_verifier(Arc::new(StubRepoHeadVerifier::new(BASE_SHA, SHELFARR_TSF_TOML)))
        .with_ruleset_reconciler(Arc::new(MockRulesetReconciler::new(vec!["tsf/check"])))
        .with_onboarding_ci_migration_pr_opener(Arc::new(RecordingCiMigrationPrOpener::new(true))),
    );
    let cap2 = "test-local-cap-p4g-img-drift";
    let (_uds2, sock2, tx2, srv2) = start_test_uds(state_drifted, cap2);
    let edits2 = json!([{
        "edit": "retire_job",
        "path": ".github/workflows/ci.yml",
        "expected_blob_sha256": fx2.ci_sha,
        "job_id": "rust-and-openapi",
        "workflow_dispatch_disposition": "explicitly_retired_by_operator"
    }]);
    let (st_img, body_img) = post_uds_json(
        &sock2,
        cap2,
        "/local/v2/onboarding/open-ci-migration-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": edits2
        }),
        &[],
    )
    .await;
    assert_eq!(
        st_img, 409,
        "same-ID image digest drift MUST fail closed: {body_img}"
    );
    assert_eq!(body_img["code"], "runner_platform_missing_or_drifted");
    let _ = tx2.send(());
    let _ = srv2.await;

    // 4. Round 10 P1-1: Production-like state with `runner_registry: None` MUST STILL run live
    //    revision verification from locked `host.toml` (failing closed rather than skipping!).
    let state_no_reg = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&fx2.ledger),
            projects: Arc::new(StaticProjectsProvider::new(fx2.projects_cfg.clone())),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 200,
        })
        .with_state_dir(fx2.state_dir.clone())
        .with_onboarding_inspector(Arc::new(StubOnboardingInspector::new(BTreeMap::from([
            (".tsf.toml".into(), SHELFARR_TSF_TOML.into()),
            (".github/workflows/ci.yml".into(), SHELFARR_CI_YML.into()),
            (".github/workflows/release.yml".into(), SHELFARR_RELEASE_YML.into()),
        ]))))
        .with_repo_head_verifier(Arc::new(StubRepoHeadVerifier::new(BASE_SHA, SHELFARR_TSF_TOML)))
        .with_ruleset_reconciler(Arc::new(MockRulesetReconciler::new(vec!["tsf/check"])))
        .with_onboarding_ci_migration_pr_opener(Arc::new(RecordingCiMigrationPrOpener::new(true))),
    );
    let cap3 = "test-local-cap-p4g-no-reg";
    let (_uds3, sock3, tx3, srv3) = start_test_uds(state_no_reg, cap3);
    let (st_noreg, body_noreg) = post_uds_json(
        &sock3,
        cap3,
        "/local/v2/onboarding/open-ci-migration-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": edits2
        }),
        &[],
    )
    .await;
    assert_eq!(
        st_noreg, 409,
        "runner_registry: None MUST NOT skip live revision verification: {body_noreg}"
    );
    assert_eq!(body_noreg["code"], "runner_platform_missing_or_drifted");
    let _ = tx3.send(());
    let _ = srv3.await;

    // 5. Round 10 P1-1: Capability drift on MCP path fails closed with `runner_platform_missing_or_drifted`!
    let ws_tmp = TempDir::new().unwrap();
    let ws_dir = ws_tmp.path();
    assert!(Command::new("git").args(["init", "-b", "main"]).current_dir(ws_dir).status().unwrap().success());
    assert!(Command::new("git").args(["config", "user.email", "test@example.com"]).current_dir(ws_dir).status().unwrap().success());
    assert!(Command::new("git").args(["config", "user.name", "Test"]).current_dir(ws_dir).status().unwrap().success());
    fs::create_dir_all(ws_dir.join(".github/workflows")).unwrap();
    fs::write(ws_dir.join(".tsf.toml"), SHELFARR_TSF_TOML).unwrap();
    fs::write(ws_dir.join(".github/workflows/ci.yml"), SHELFARR_CI_YML).unwrap();
    fs::write(ws_dir.join(".github/workflows/release.yml"), SHELFARR_RELEASE_YML).unwrap();
    assert!(Command::new("git").args(["add", "."]).current_dir(ws_dir).status().unwrap().success());
    assert!(Command::new("git").args(["commit", "--no-gpg-sign", "-m", "init"]).current_dir(ws_dir).status().unwrap().success());
    let mcp_real_sha = String::from_utf8(
        Command::new("git").args(["rev-parse", "HEAD"]).current_dir(ws_dir).output().unwrap().stdout,
    )
    .unwrap()
    .trim()
    .to_string();
    let (orig_plan_mcp, orig_v2_mcp) = read_verified_onboarding_receipt_and_plan_v2(
        &fx2.state_dir,
        &GitHostId::github(),
        "mikeacjones",
        "shelfarr",
        BASE_SHA,
    )
    .unwrap()
    .unwrap();
    let tsf_toml_sha_mcp = sha256_hex(SHELFARR_TSF_TOML.as_bytes());
    let gen_mcp = begin_onboarding_dry_run_attempt(
        &fx2.state_dir,
        "mikeacjones",
        "shelfarr",
        &mcp_real_sha,
        &tsf_toml_sha_mcp,
    )
    .unwrap();
    let v1_mcp = OnboardingDryRunCheckReceipt {
        repo: "mikeacjones/shelfarr".into(),
        base_sha: mcp_real_sha.clone(),
        repo_toml_sha256: tsf_toml_sha_mcp,
        pool: "linux-heavy".into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: orig_v2_mcp.passed_checks.clone(),
        completed_at_ms: 1_766_000_002_000,
        attempt_generation: gen_mcp,
        requires_v2_receipt: true,
    };
    let mut v2_mcp = orig_v2_mcp;
    v2_mcp.attempt_generation = gen_mcp;
    v2_mcp.base_sha = mcp_real_sha.clone();
    v2_mcp.dry_run_checks_sha256 = v1_mcp.canonical_sha256().unwrap();
    publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch(
        &fx2.state_dir,
        &v1_mcp,
        Some((&v2_mcp, &orig_plan_mcp.plan, true)),
        Some("main"),
        gen_mcp,
    )
    .unwrap();
    let now_ms = 1_766_000_050_000i64;
    let (mcp_sid, mcp_tid) = {
        let guard = fx2.ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: Some("shelfarr".into()),
                repo: Some("mikeacjones/shelfarr".into()),
                workitem_id: None,
                pinned_sha: Some(mcp_real_sha.clone()),
                harness: Some("agy".into()),
                adapter_mode: "stream_json".into(),
                execution_mode: SessionExecutionMode::DeterministicLocal,
                title: "Cap drift MCP".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("ses-p4g-cap-drift".into()),
                now_ms,
            })
            .unwrap();
        let turn = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "idemp-cap-drift-turn".into(),
                prompt: "drift".into(),
                harness: "agy".into(),
                model: Some("gemini-4-neon-high".into()),
                writer_revision: att.writer_revision,
                now_ms: now_ms + 100,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &sess.session_id,
                &turn.turn_id,
                "agy",
                Some("gemini-4-neon-high"),
                "stream_json",
                None,
                false,
                None,
                now_ms + 200,
            )
            .unwrap();
        (sess.session_id, turn.turn_id)
    };
    let mcp_ctx = McpSessionContext::new(&mcp_sid, SessionProfile::RepoOnboarding, "device:dev_local_uds")
        .with_turn_id(&mcp_tid)
        .with_repo("mikeacjones/shelfarr")
        .with_workspace_root(ws_dir.to_path_buf())
        .with_state_dir(fx2.state_dir.clone());
    let mcp_server_cap_drift = McpSessionServer::new(mcp_ctx, Arc::clone(&fx2.ledger))
        .with_static_platforms_override(shelfarr_static_platform_descriptors(
            &fx2.state_dir,
            "sha256:web",
            Some("playwright-chromium"),
        ))
        .with_rulesets_preview_provider(Arc::new(MockMcpRulesetsPreviewProvider {
            reconciler: Arc::new(MockRulesetReconciler::new(vec!["tsf/check"])),
        }));
    let mcp_drift_resp = mcp_server_cap_drift
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.open_ci_migration_pr",
                    "target": "ci-migration:mikeacjones/shelfarr@main",
                    "summary": "MCP capability drift check",
                    "canonical_payload": {
                        "repo": "mikeacjones/shelfarr",
                        "default_branch": "main",
                        "base_sha": mcp_real_sha,
                        "edits": edits2
                    }
                }
            }
        }))
        .unwrap();
    let mcp_err_text = mcp_drift_resp.to_string();
    assert!(
        mcp_err_text.contains("runner_platform_missing_or_drifted"),
        "MCP path MUST fail closed on capability drift: {mcp_err_text}"
    );

    // 7. Round 11 P1-4: Shrinking a capacity group (`studio-linux-vm` memory_mib from 12288 -> 4096)
    //    while keeping platform & image revisions identical MUST fail closed via
    //    `resolve_execution_plan` capacity-budget validation!
    let fx_cap = setup_shelfarr_fixture(true, true, None);
    let state_cap = build_state(
        &fx_cap,
        BTreeMap::from([
            (".tsf.toml".into(), SHELFARR_TSF_TOML.into()),
            (".github/workflows/ci.yml".into(), SHELFARR_CI_YML.into()),
            (".github/workflows/release.yml".into(), SHELFARR_RELEASE_YML.into()),
        ]),
        Arc::new(MockRulesetReconciler::new(vec!["tsf/check"])),
        Arc::new(RecordingCiMigrationPrOpener::new(true)),
    );
    // Shrink `studio-linux-vm` memory_mib below Heavy (12288 -> 4096) AFTER dry-run!
    let host_before = fs::read_to_string(fx_cap.state_dir.join("host.toml")).unwrap();
    let host_shrunk = host_before.replacen("memory_mib = 12288", "memory_mib = 4096", 1);
    assert_ne!(host_before, host_shrunk);
    fs::write(fx_cap.state_dir.join("host.toml"), host_shrunk).unwrap();
    let cap5 = "test-local-cap-p4g-cap-shrink";
    let (_uds5, sock5, tx5, srv5) = start_test_uds(state_cap, cap5);
    let (st_cap, body_cap) = post_uds_json(
        &sock5,
        cap5,
        "/local/v2/onboarding/open-ci-migration-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": [{
                "edit": "retire_workflow",
                "path": ".github/workflows/ci.yml",
                "expected_blob_sha256": fx_cap.ci_sha,
                "workflow_dispatch_disposition": "explicitly_retired_by_operator"
            }]
        }),
        &[],
    )
    .await;
    assert_eq!(
        st_cap, 409,
        "capacity group memory shrinkage below Heavy group requirement MUST fail closed: {body_cap}"
    );
    assert_eq!(body_cap["code"], "runner_platform_missing_or_drifted");
    let _ = tx5.send(());
    let _ = srv5.await;

    // 8. Round 11 P1-6: A fresh green PR Brake covering ONLY `[rust-and-web, playwright-e2e]`
    //    MUST NOT authorize retiring `container` (`container-verify`), while a fresh green PR
    //    Brake covering all 3 groups (matching `tsf_toml_sha256`) DOES succeed!
    let fx_prcov = setup_shelfarr_fixture_with_options(true, BrakeFixtureMode::BaseBranchOnly, true, None);
    let tsf_sha_prcov = sha256_hex(SHELFARR_TSF_TOML.as_bytes());
    {
        let guard = fx_prcov.ledger.lock().unwrap();
        let partial_pr = deterministic_brake_external_id("shelfarr", "wi/pr/partial", "run-pr-partial");
        guard
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: partial_pr.clone(),
                project_id: "shelfarr".into(),
                workitem_id: "wi/pr/partial".into(),
                run_id: "run-pr-partial".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None).unwrap(),
                head_sha: BASE_SHA.into(),
                policy: BrakePublicationPolicy::PullRequest,
                conclusion: CheckRunConclusion::Success,
                summary_title: "partial PR ok".into(),
                summary_markdown: "only 2 groups".into(),
                context_name: Some("tsf/check".into()),
                created_at_ms: 1_766_000_005_000,
                pr_number: Some(88),
                verification_target: Some(VerificationTarget::PullRequestHead),
            })
            .unwrap();
        guard
            .record_brake_publication_attempt_result(
                &partial_pr,
                Ok(&PublicationReceipt {
                    external_id: partial_pr.clone(),
                    external_check_id: Some("pr-partial".into()),
                    published_sha: BASE_SHA.into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: 1_766_000_005_500,
                }),
                1_766_000_005_500,
                false,
            )
            .unwrap();
        guard
            .record_brake_publication_coverage(
                &partial_pr,
                Some(&tsf_sha_prcov),
                &["rust-and-web".into(), "playwright-e2e".into()],
            )
            .unwrap();
    }
    let state_prcov = build_state(
        &fx_prcov,
        BTreeMap::from([
            (".tsf.toml".into(), SHELFARR_TSF_TOML.into()),
            (".github/workflows/ci.yml".into(), SHELFARR_CI_YML.into()),
            (".github/workflows/release.yml".into(), SHELFARR_RELEASE_YML.into()),
        ]),
        Arc::new(MockRulesetReconciler::new(vec!["tsf/check"])),
        Arc::new(RecordingCiMigrationPrOpener::new(true)),
    );
    let cap6 = "test-local-cap-p4g-prcov";
    let (_uds6, sock6, tx6, srv6) = start_test_uds(state_prcov, cap6);
    let retire_full_req = json!({
        "repo": "mikeacjones/shelfarr",
        "default_branch": "main",
        "base_sha": BASE_SHA,
        "edits": [{
            "edit": "retire_workflow",
            "path": ".github/workflows/ci.yml",
            "expected_blob_sha256": fx_prcov.ci_sha,
            "workflow_dispatch_disposition": "explicitly_retired_by_operator"
        }]
    });
    let (st_part, body_part) = post_uds_json(
        &sock6,
        cap6,
        "/local/v2/onboarding/open-ci-migration-pr",
        &retire_full_req,
        &[],
    )
    .await;
    assert_eq!(
        st_part, 409,
        "2-group PR Brake MUST NOT authorize retiring container-verify workflow: {body_part}"
    );
    assert_eq!(body_part["code"], "missing_live_tsf_check_brake_parity");

    // Now add a fresh green PR Brake covering all 3 groups including `container-verify` -> 200 OK!
    {
        let guard = fx_prcov.ledger.lock().unwrap();
        let full_pr = deterministic_brake_external_id("shelfarr", "wi/pr/full", "run-pr-full");
        guard
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: full_pr.clone(),
                project_id: "shelfarr".into(),
                workitem_id: "wi/pr/full".into(),
                run_id: "run-pr-full".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None).unwrap(),
                head_sha: BASE_SHA.into(),
                policy: BrakePublicationPolicy::PullRequest,
                conclusion: CheckRunConclusion::Success,
                summary_title: "full PR ok".into(),
                summary_markdown: "all 3 groups".into(),
                context_name: Some("tsf/check".into()),
                created_at_ms: 1_766_000_006_000,
                pr_number: Some(89),
                verification_target: Some(VerificationTarget::PullRequestHead),
            })
            .unwrap();
        guard
            .record_brake_publication_attempt_result(
                &full_pr,
                Ok(&PublicationReceipt {
                    external_id: full_pr.clone(),
                    external_check_id: Some("pr-full".into()),
                    published_sha: BASE_SHA.into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: 1_766_000_006_500,
                }),
                1_766_000_006_500,
                false,
            )
            .unwrap();
        guard
            .record_brake_publication_coverage(
                &full_pr,
                Some(&tsf_sha_prcov),
                &[
                    "rust-and-web".into(),
                    "playwright-e2e".into(),
                    "container-verify".into(),
                ],
            )
            .unwrap();
    }
    let (st_full, body_full) = post_uds_json(
        &sock6,
        cap6,
        "/local/v2/onboarding/open-ci-migration-pr",
        &retire_full_req,
        &[],
    )
    .await;
    assert_eq!(
        st_full, 200,
        "3-group PR Brake matching tsf_toml_sha256 MUST satisfy parity: {body_full}"
    );
    let _ = tx6.send(());
    let _ = srv6.await;

    // 5c. Round 12 P1-4: Lowering the enrolled project's `max_timeout_minutes` in `projects.toml`
    //     below committed `.tsf.toml`'s timeout (15m -> 1m) MUST fail closed with
    //     `409 project_ceiling_exceeded` across BOTH `open-ci-migration-pr` AND
    //     `reconcile-required-checks`!
    let projects_toml_path = fx_prcov.state_dir.join("projects.toml");
    let orig_projects_toml = std::fs::read_to_string(&projects_toml_path).unwrap();
    let tightened_projects_toml = orig_projects_toml.replace(
        "max_timeout_minutes = 35",
        "max_timeout_minutes = 1",
    );
    assert_ne!(
        tightened_projects_toml, orig_projects_toml,
        "test fixture projects.toml should contain max_timeout_minutes = 35"
    );
    std::fs::write(&projects_toml_path, &tightened_projects_toml).unwrap();

    let state_timeout = build_state(
        &fx_prcov,
        BTreeMap::from([
            (".tsf.toml".into(), SHELFARR_TSF_TOML.into()),
            (".github/workflows/ci.yml".into(), SHELFARR_CI_YML.into()),
            (".github/workflows/release.yml".into(), SHELFARR_RELEASE_YML.into()),
        ]),
        Arc::new(MockRulesetReconciler::new(vec![
            "tsf/check",
            "Rust Tests & OpenAPI Drift",
        ])),
        Arc::new(RecordingCiMigrationPrOpener::new(true)),
    );
    let cap_to = "test-local-cap-p4g-project-timeout-ceiling";
    let (_uds_to, sock_to, tx_to, srv_to) = start_test_uds(state_timeout, cap_to);
    let (st_to_pr, body_to_pr) = post_uds_json(
        &sock_to,
        cap_to,
        "/local/v2/onboarding/open-ci-migration-pr",
        &retire_full_req,
        &[],
    )
    .await;
    assert_eq!(
        st_to_pr, 409,
        "lowered project max_timeout_minutes MUST fail closed on open-ci-migration-pr: {body_to_pr}"
    );
    assert_eq!(body_to_pr["code"], "project_ceiling_exceeded");

    let (st_to_rc, body_to_rc) = post_uds_json(
        &sock_to,
        cap_to,
        "/local/v2/onboarding/reconcile-required-checks",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "contexts_to_remove": ["Rust Tests & OpenAPI Drift"],
            "edits": edits2
        }),
        &[],
    )
    .await;
    assert_eq!(
        st_to_rc, 409,
        "lowered project max_timeout_minutes MUST fail closed on reconcile-required-checks: {body_to_rc}"
    );
    assert_eq!(body_to_rc["code"], "project_ceiling_exceeded");
    let _ = tx_to.send(());
    let _ = srv_to.await;
    std::fs::write(&projects_toml_path, &orig_projects_toml).unwrap();

    // 6. Round 10 P1-1: Missing `repo_default_branch` binding (`None`) MUST fail closed with
    //    `409 plan_default_branch_mismatch`!
    let (orig_plan, orig_v2) = read_verified_onboarding_receipt_and_plan_v2(
        &fx2.state_dir,
        &GitHostId::github(),
        "mikeacjones",
        "shelfarr",
        BASE_SHA,
    )
    .unwrap()
    .unwrap();
    let tsf_toml_sha = sha256_hex(SHELFARR_TSF_TOML.as_bytes());
    let gen_nob = begin_onboarding_dry_run_attempt(
        &fx2.state_dir,
        "mikeacjones",
        "shelfarr",
        BASE_SHA,
        &tsf_toml_sha,
    )
    .unwrap();
    let v1_nob = OnboardingDryRunCheckReceipt {
        repo: "mikeacjones/shelfarr".into(),
        base_sha: BASE_SHA.into(),
        repo_toml_sha256: tsf_toml_sha,
        pool: "linux-heavy".into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: orig_v2.passed_checks.clone(),
        completed_at_ms: 1_766_000_002_000,
        attempt_generation: gen_nob,
        requires_v2_receipt: true,
    };
    let mut v2_nob = orig_v2;
    v2_nob.attempt_generation = gen_nob;
    v2_nob.dry_run_checks_sha256 = v1_nob.canonical_sha256().unwrap();
    publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch(
        &fx2.state_dir,
        &v1_nob,
        Some((&v2_nob, &orig_plan.plan, true)),
        None,
        gen_nob,
    )
    .unwrap();
    let state_nob = build_state(
        &fx2,
        BTreeMap::from([
            (".tsf.toml".into(), SHELFARR_TSF_TOML.into()),
            (".github/workflows/ci.yml".into(), SHELFARR_CI_YML.into()),
            (".github/workflows/release.yml".into(), SHELFARR_RELEASE_YML.into()),
        ]),
        Arc::new(MockRulesetReconciler::new(vec!["tsf/check"])),
        Arc::new(RecordingCiMigrationPrOpener::new(true)),
    );
    let cap4 = "test-local-cap-p4g-no-branch";
    let (_uds4, sock4, tx4, srv4) = start_test_uds(state_nob, cap4);
    let (st_nob, body_nob) = post_uds_json(
        &sock4,
        cap4,
        "/local/v2/onboarding/open-ci-migration-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": BASE_SHA,
            "edits": edits2
        }),
        &[],
    )
    .await;
    assert_eq!(
        st_nob, 409,
        "missing repo_default_branch binding MUST fail closed: {body_nob}"
    );
    assert_eq!(body_nob["code"], "plan_default_branch_mismatch");
    let _ = tx4.send(());
    let _ = srv4.await;
}
