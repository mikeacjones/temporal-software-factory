//! Phase 4 / P4E (`#132`) — Shared Onboarding Verification Parity & `OnboardingDryRunCheckReceiptV2`
//! End-to-End Integration Suite (Spec §4.1–§4.3, ADR-0022).
//!
//! Proves:
//! 1. **Agent vs Wizard Byte-for-Byte Parity**: Invoking the CI migration planner from the
//!    `repo_onboarding` Interactive Agent Session (`McpSessionServer` `session_run_validation`
//!    with `target_kind = "ci_migration_plan"`) vs the deterministic Operator console onboarding
//!    wizard (`compute_wizard_onboarding_ci_migration_plan`) produces BYTE-FOR-BYTE IDENTICAL
//!    `CiMigrationPlan` JSON and `coverage_matrix_sha256`.
//! 2. **Live Dry-Run `OnboardingDryRunCheckReceiptV2` Persistence**: `POST /local/v1/onboarding/inspect`
//!    persists `.github/workflows/*.yml` into the pinned onboarding workspace snapshot, and
//!    `POST /local/v1/onboarding/dry-run` through `LiveDisposableOnboardingDryRunExecutor`
//!    atomically persists BOTH v1 `OnboardingDryRunCheckReceipt` AND `0600`
//!    `OnboardingDryRunCheckReceiptV2` bound to `attempt_generation`, `platform_revisions`,
//!    `image_revisions`, `group_executions`, and the exact shared `coverage_matrix_sha256`.
//! 3. **Fail-Closed Enrollment Verification & Invalidation**:
//!    - `verify_wizard_onboarding_enrollment_v2` (invoking `validate_for_enrollment`) PASSES when
//!      all migrated Check groups executed with matching revisions & `coverage_matrix_sha256`.
//!    - FAILS CLOSED when a migrated Check group is missing, when `coverage_matrix_sha256` drifts,
//!      when `.v2.json` is tampered, or when a subsequent dry-run fails (invalidating BOTH v1 & v2).

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt as _;
use tsf_activities::automerge::RulesetProtectionReconciler;
use tsf_activities::webhook::StaticProjectsProvider;
use tsf_adapters::ci_workflow_parser::{
    SharedOnboardingCiPlanOptions, inspect_host_platforms_for_onboarding,
};
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::gh_rulesets::{
    ImmutableReleasesOutcome, ReconcileRepoProtectionsRequest, RepoProtectionReport,
    RulesetReconcileOutcome,
};
use tsf_adapters::keychain::InMemorySecretStore;
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::ledger_sessions::{CreateSessionParams, SubmitTurnParams};
use tsf_adapters::mcp_session::{
    McpSessionContext, McpSessionServer, OnboardingRulesetsPreviewProvider,
    TOOL_SESSION_PROPOSE_ACTION, TOOL_SESSION_RUN_VALIDATION, onboarding_pinned_workspace_dir,
};
use tsf_bin::ui::auth::LOCAL_CAPABILITY_HEADER;
use tsf_bin::ui::console_routes::{
    HostOnboardingDryRunCheckVerifier, OnboardingDryRunCheckVerifier as _,
    begin_onboarding_dry_run_attempt, compute_v2_dry_run_evidence_commitment,
    publish_onboarding_dry_run_check_receipt_if_current, read_onboarding_dry_run_check_receipt_v2,
    read_onboarding_dry_run_plan_v2,
};
use tsf_bin::ui::helper_uds::build_local_helper_router;
use tsf_bin::ui::onboarding_routes::{
    LiveDisposableOnboardingDryRunExecutor, LiveOnboardingInspector, OnboardingDryRunResponse,
    OnboardingInspectResponse, compute_extra_files_sha256,
    compute_wizard_onboarding_ci_migration_plan, synthesize_draft_project_entry,
    verify_wizard_onboarding_enrollment_v2,
};
use tsf_bin::ui::{UiConsoleConfig, UiConsoleState};
use tsf_policy::ci_migration::{
    CiDisposition, CiMigrationOperatorAcknowledgments, CiMigrationPlan,
    OnboardingDryRunCheckReceiptV2,
};
use tsf_policy::config::ProjectsConfig;
use tsf_policy::console_contracts::{CallerAuthority, SessionExecutionMode, SessionProfile};
use tsf_policy::harness::QuotaReserves;
use tsf_policy::webhook::CidrAllowlist;
use zeroize::Zeroizing;

const TEST_CAPABILITY: &str = "p4e-shared-onboarding-test-capability-token-0123456789";

const SHELFARR_CI_YML: &str = r#"name: CI
on:
  push:
    branches: [main]
  pull_request:
  workflow_dispatch:
permissions:
  contents: read
jobs:
  rust-and-openapi:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - uses: dtolnay/rust-toolchain@stable
      - working-directory: web
        run: npm ci && npm run typecheck && npm run build
      - run: node --test web/tests/downloads.test.ts
      - run: python3 -m unittest discover -s scripts/abs_audible_match -v
      - run: cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --locked
      - run: ./scripts/check-openapi-drift.sh
  playwright-e2e:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - uses: dtolnay/rust-toolchain@stable
      - working-directory: web
        run: npm ci && npm run build
      - run: cargo build --locked --bin shelfarr
      - working-directory: web
        run: npx playwright install --with-deps chromium && npm run test:e2e
      - uses: actions/upload-artifact@v4
        if: failure()
        with:
          name: playwright-failure-artifacts
          path: |
            web/test-results/
            web/playwright-report/
  container:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: docker/setup-buildx-action@v3
      - uses: docker/build-push-action@v6
        with:
          context: .
          load: true
          tags: shelfarr:ci
      - run: ./scripts/verify-container.sh shelfarr:ci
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
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: docker/setup-qemu-action@v3
      - uses: docker/build-push-action@v6
        with:
          platforms: linux/amd64,linux/arm64
          push: true
  deploy:
    needs: publish
    runs-on: ubuntu-latest
    steps:
      - env:
          DISPATCH_TOKEN: ${{ secrets.NAS_MANAGEMENT_DISPATCH_TOKEN }}
          NAS_MANAGEMENT_REPO: ${{ vars.NAS_MANAGEMENT_REPO || format('{0}/nas-management', github.repository_owner) }}
        run: curl -X POST "https://api.github.com/repos/${NAS_MANAGEMENT_REPO}/actions/workflows/deploy.yml/dispatches"
"#;

const SHELFARR_TSF_TOML: &str = r#"version = 2

[runner]
os = "linux"
resources = "heavy"
requires = ["rust", "python3", "node22"]
timeout_minutes = 35
caches = ["cargo", "npm"]

[[check_groups]]
name = "rust-and-web"
os = "linux"
resources = "heavy"
requires = ["rust", "python3", "node22"]
checks = [
  { name = "web-build", tier = "hermetic", cmd = "cd web && npm ci && npm run typecheck && npm run build" },
  { name = "web-unit", tier = "hermetic", cmd = "node --test web/tests/downloads.test.ts" },
  { name = "py-unit", tier = "hermetic", cmd = "python3 -m unittest discover -s scripts/abs_audible_match -v" },
  { name = "rust-checks", tier = "hermetic", cmd = "cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --locked" },
  { name = "openapi-drift", tier = "hermetic", cmd = "./scripts/check-openapi-drift.sh" },
  { name = "agents-overlay", tier = "hermetic", cmd = "test -f AGENTS.md" },
]

[[check_groups]]
name = "playwright-e2e"
os = "linux"
resources = "heavy"
requires = ["rust", "node22", "playwright-chromium"]
checks = [
  { name = "e2e", tier = "host", cmd = "cd web && npm ci && npm run build && cd .. && cargo build --locked --bin shelfarr && cd web && npm run test:e2e" },
]
artifacts_on_failure = ["web/test-results/**", "web/playwright-report/**"]
"#;

const HOST_TOML_WITHOUT_TART_LINUX: &str = r#"version = 1

[temporal]
profile = "local-dev"

[ingress]
webhook_bind = "127.0.0.1:8080"
ui_bind = "127.0.0.1:8081"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.1/32"]

[capacity]
total_ram_gib = 128
host_reserve_gib = 32
linux_pool_gib = 48
macos_slot_gib = 24
macos_slots = 2
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 40
run_archive_ceiling_gib = 10
free_ssd_floor_gib = 100
max_concurrent_agy = 2
max_concurrent_claude = 2
reserve_pct_agy_gemini = 10
reserve_pct_claude_max = 10
reserve_pct_agy_3p = 10

[[capacity_groups]]
id = "studio-linux"
memory_mib = 49152
max_concurrent_runs = 6

[[runner_platforms]]
id = "studio-linux-base"
adapter = "docker"
runtime = "orbstack"
image = "tsf-linux-runner@sha256:1111111111111111111111111111111111111111111111111111111111111111"
capacity_group = "studio-linux"
os = "linux"
arch = "arm64"
isolation = "container_egress_guarded"
capabilities = ["linux", "arm64", "rust", "zig", "python3"]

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

[signing]
committer_name = "TSF Test"
committer_email = "tsf-test@example.com"
ssh_signing_keychain_account = "tsf-ssh-key"
codesign_cert_sha1 = ""

[github]

[observability]
ops_repo = "mikeacjones/tsf-ops"
desktop_notifications = false
"#;

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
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
}

fn create_bare_shelfarr_repo(root: &Path) -> (PathBuf, String) {
    let bare = root.join("shelfarr.git");
    let seed = root.join("seed");
    fs::create_dir_all(&bare).unwrap();
    fs::create_dir_all(seed.join(".github/workflows")).unwrap();
    fs::create_dir_all(seed.join("web/tests")).unwrap();
    fs::create_dir_all(seed.join("scripts/abs_audible_match")).unwrap();
    run_git(&bare, &["init", "--bare", "--initial-branch=main"]);
    run_git(&seed, &["init", "--initial-branch=main"]);
    run_git(&seed, &["config", "user.name", "TSF Test"]);
    run_git(&seed, &["config", "user.email", "tsf-test@example.com"]);
    run_git(&seed, &["config", "commit.gpgsign", "false"]);
    fs::write(seed.join("Cargo.toml"), "[package]\nname = \"shelfarr\"\nversion = \"0.1.0\"\n").unwrap();
    fs::write(seed.join("web/package.json"), "{\"name\":\"shelfarr-web\"}\n").unwrap();
    fs::write(seed.join("web/tests/downloads.test.ts"), "// stub test\n").unwrap();
    let openapi_script = seed.join("scripts/check-openapi-drift.sh");
    fs::write(&openapi_script, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&openapi_script, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(seed.join(".github/workflows/ci.yml"), SHELFARR_CI_YML).unwrap();
    fs::write(seed.join(".github/workflows/release.yml"), SHELFARR_RELEASE_YML).unwrap();
    run_git(&seed, &["add", "-A"]);
    run_git(&seed, &["commit", "-m", "initial shelfarr workflows"]);
    let sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(&seed, &["remote", "add", "origin", bare.to_str().unwrap()]);
    run_git(&seed, &["push", "-u", "origin", "main"]);
    run_git(&bare, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    (bare, sha)
}

fn write_fake_docker_script(root: &Path) -> PathBuf {
    let containers_dir = root.join("containers");
    let workspaces_dir = root.join("workspaces");
    let stub_bin_dir = root.join("stub-bin");
    fs::create_dir_all(&containers_dir).unwrap();
    fs::create_dir_all(&workspaces_dir).unwrap();
    fs::create_dir_all(&stub_bin_dir).unwrap();
    for tool in ["cargo", "npm", "node", "python3"] {
        let p = stub_bin_dir.join(tool);
        fs::write(&p, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let script = root.join("fake-docker.sh");
    let body = format!(
        r#"#!/bin/sh
set -eu
CONTAINERS='{containers}'
WORKSPACES='{workspaces}'
STUB_BIN='{stub_bin}'
mkdir -p "$CONTAINERS" "$WORKSPACES"

case "${{1:-}}" in
  image)
    IMG=""
    for a in "$@"; do IMG="$a"; done
    case "$IMG" in
      *web*)
        printf 'sha256:2222222222222222222222222222222222222222222222222222222222222222|["tsf-linux-web-runner@sha256:2222222222222222222222222222222222222222222222222222222222222222"]|linux|arm64\n'
        ;;
      *)
        printf 'sha256:1111111111111111111111111111111111111111111111111111111111111111|["tsf-linux-runner@sha256:1111111111111111111111111111111111111111111111111111111111111111"]|linux|arm64\n'
        ;;
    esac
    exit 0
    ;;
  run)
    shift
    IS_RM=0
    IS_PRIV=0
    NAME=""
    RUN_ID=""
    OWNER_WF=""
    IMG=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --rm) IS_RM=1; shift ;;
        --privileged) IS_PRIV=1; shift ;;
        -d|--init) shift ;;
        --name) NAME="$2"; shift 2 ;;
        --label)
          case "$2" in
            tsf.run_id=*) RUN_ID="${{2#tsf.run_id=}}" ;;
            tsf.owner_workflow_id=*) OWNER_WF="${{2#tsf.owner_workflow_id=}}" ;;
          esac
          shift 2
          ;;
        --entrypoint|-u|-v|-e|--tmpfs) shift 2 ;;
        --pid=*|--net=*|--memory=*|--memory-swap=*|--cpus=*|--pids-limit=*) shift ;;
        -c)
          if [ "$IS_RM" = "1" ] && [ "$IS_PRIV" = "0" ]; then
            echo "CAP_OK:rust"
            echo "OPT_CAP_OK:rust-stable"
            echo "CAP_OK:zig"
            echo "CAP_OK:python3"
            case "$IMG" in
              *web*|sha256:2222*)
                echo "CAP_OK:node22"
                echo "CAP_OK:playwright-chromium"
                ;;
            esac
            exit 0
          fi
          shift 2
          ;;
        *)
          if [ -z "$IMG" ]; then IMG="$1"; fi
          shift
          ;;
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
      mkdir -p "$WORKSPACES/$NAME"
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
    CNAME="$1"
    shift
    SH_BIN="$1"; SH_FLAG="$2"; SCRIPT="$3"
    WS="$WORKSPACES/$CNAME"
    mkdir -p "$WS"
    if [ "$IS_STDIN" = "1" ]; then
      tar -xf - -C "$WS"
      exit 0
    fi
    cd "$WS"
    PATH="$STUB_BIN:$PATH" exec "$SH_BIN" "$SH_FLAG" "$SCRIPT"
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
          rm -rf "$WORKSPACES/$1"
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
        workspaces = workspaces_dir.display(),
        stub_bin = stub_bin_dir.display(),
    );
    fs::write(&script, body).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    script
}

async fn post_local_json(router: &axum::Router, uri: &str, payload: &Value) -> (StatusCode, Value) {
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .header(LOCAL_CAPABILITY_HEADER, TEST_CAPABILITY)
        .body(Body::from(serde_json::to_vec(payload).unwrap()))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        panic!(
            "invalid JSON ({status}): {e}: {}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, body)
}

#[derive(Clone)]
struct MockRulesetsPreview(Arc<Mutex<String>>);

impl MockRulesetsPreview {
    fn new(ruleset_name: &str) -> Self {
        Self(Arc::new(Mutex::new(ruleset_name.to_string())))
    }

    fn set_ruleset_name(&self, name: &str) {
        *self.0.lock().unwrap() = name.to_string();
    }

    fn report_for(
        &self,
        owner: &str,
        repo: &str,
        role: tsf_policy::config::RepoRole,
        dry_run: bool,
    ) -> RepoProtectionReport {
        RepoProtectionReport {
            repo: format!("{owner}/{repo}"),
            role,
            dry_run,
            default_branch: RulesetReconcileOutcome {
                name: self.0.lock().unwrap().clone(),
                action: "unchanged".into(),
                ruleset_id: Some(101),
                applied: false,
            },
            immutable_tags: RulesetReconcileOutcome {
                name: "tsf-immutable-tags".into(),
                action: "unchanged".into(),
                ruleset_id: Some(102),
                applied: false,
            },
            immutable_releases: ImmutableReleasesOutcome {
                action: "already_enabled".into(),
                applied: false,
            },
        }
    }
}

impl RulesetProtectionReconciler for MockRulesetsPreview {
    fn reconcile_protections(
        &self,
        req: &ReconcileRepoProtectionsRequest,
    ) -> Result<RepoProtectionReport, String> {
        Ok(self.report_for(&req.owner, &req.repo, req.role, req.dry_run))
    }
}

impl OnboardingRulesetsPreviewProvider for MockRulesetsPreview {
    fn preview_rulesets(
        &self,
        entry: &tsf_policy::config::ProjectEntry,
        _app_ids_by_owner: &BTreeMap<String, u64>,
    ) -> Result<Vec<RepoProtectionReport>, String> {
        let mut out: Vec<RepoProtectionReport> = entry
            .repos
            .iter()
            .map(|r| {
                let (owner, name) = r
                    .effective_owner_and_name()
                    .expect("valid owner/name for MockRulesetsPreview");
                self.report_for(owner, name, r.role, true)
            })
            .collect();
        out.sort_by(|a, b| a.repo.cmp(&b.repo));
        Ok(out)
    }
}

#[tokio::test]
async fn agent_turn_and_deterministic_wizard_produce_identical_plan_and_verified_v2_receipt() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("host.toml"), HOST_TOML_WITHOUT_TART_LINUX).unwrap();

    let (bare_repo, head_sha) = create_bare_shelfarr_repo(tmp.path());
    let fake_docker = write_fake_docker_script(tmp.path());

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let inspector = Arc::new(LiveOnboardingInspector::default().with_remote_url_override(
        bare_repo.to_string_lossy().to_string(),
    ));
    let executor = Arc::new(LiveDisposableOnboardingDryRunExecutor {
        docker_bin: fake_docker.clone(),
        remote_url_override: Some(bare_repo.display().to_string()),
        ..Default::default()
    });

    let mock_rulesets = Arc::new(MockRulesetsPreview::new("tsf-main-protection-v1"));
    let live_verifier = HostOnboardingDryRunCheckVerifier::with_docker_bin_override(
        fake_docker.clone(),
    );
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
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1000,
        })
        .with_state_dir(state_dir.clone())
        .with_dry_run_check_verifier(Arc::new(
            HostOnboardingDryRunCheckVerifier::with_docker_bin_override(fake_docker.clone()),
        ))
        .with_onboarding_inspector(inspector)
        .with_onboarding_dry_run_executor(executor)
        .with_onboarding_capacity_admitter(Arc::new(
            tsf_bin::ui::LocalCapacityAdmissionGuard::new(
                tsf_policy::capacity::CapacityBudget::default(),
            ),
        ))
        .with_repo_head_verifier(Arc::new(ShelfarrStaticHeadVerifier {
            sha: head_sha.clone(),
            toml: SHELFARR_TSF_TOML.to_string(),
        }))
        .with_ruleset_reconciler(Arc::clone(&mock_rulesets) as Arc<dyn RulesetProtectionReconciler>),
    );
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );

    // Step 1: `POST /local/v1/onboarding/inspect` creates the pinned workspace snapshot
    // (including `.github/workflows/ci.yml` and `.github/workflows/release.yml`!).
    let (status1, body1) = post_local_json(
        &router,
        "/local/v1/onboarding/inspect",
        &json!({ "repo": "mikeacjones/shelfarr" }),
    )
    .await;
    assert_eq!(status1, StatusCode::OK, "inspect failed: {body1}");
    let inspect: OnboardingInspectResponse = serde_json::from_value(body1).unwrap();
    assert_eq!(inspect.pinned_sha, head_sha);

    let pinned_ws = onboarding_pinned_workspace_dir(
        &state_dir,
        "mikeacjones",
        "shelfarr",
        &head_sha,
    )
    .expect("pinned workspace path");
    assert!(pinned_ws.join(".github/workflows/ci.yml").is_file());
    assert!(pinned_ws.join(".github/workflows/release.yml").is_file());

    // Step 2: PARITY PROOF — invoke the CI migration planner from:
    //   (A) `repo_onboarding` Interactive Agent Session MCP `session_run_validation`
    //   (B) Deterministic Operator console wizard `compute_wizard_onboarding_ci_migration_plan`
    // and assert BYTE-FOR-BYTE IDENTICAL `CiMigrationPlan` JSON and `coverage_matrix_sha256`!
    let (session, turn) = {
        let guard = ledger.lock().unwrap();
        let (session, attachment) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("mikeacjones/shelfarr".into()),
                workitem_id: None,
                pinned_sha: Some(head_sha.clone()),
                harness: Some("agy".into()),
                adapter_mode: "agent_turn".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Onboard shelfarr".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: None,
                now_ms: 1_766_000_000_000,
            })
            .unwrap();
        let turn = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: session.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "p4e-turn-1".into(),
                prompt: "Onboard shelfarr".into(),
                harness: "agy".into(),
                model: Some("test-model".into()),
                writer_revision: attachment.writer_revision,
                now_ms: 1_766_000_000_001,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &session.session_id,
                &turn.turn_id,
                "agy",
                None,
                "stream_json",
                None,
                false,
                None,
                1_766_000_000_002,
            )
            .unwrap();
        (session, turn)
    };

    let mcp_ctx = McpSessionContext::new(
        session.session_id.clone(),
        SessionProfile::RepoOnboarding,
        "device:dev_local_uds",
    )
    .with_turn_id(turn.turn_id.clone())
    .with_repo("mikeacjones/shelfarr")
    .with_state_dir(state_dir.clone());
    let mcp_server = McpSessionServer::new(mcp_ctx, Arc::clone(&ledger))
        .with_docker_bin_override(fake_docker.clone())
        .with_rulesets_preview_provider(
            Arc::clone(&mock_rulesets) as Arc<dyn OnboardingRulesetsPreviewProvider>,
        )
        .with_companion_repo_verifier(Arc::new(StaticLiveDefaultBranchVerifier {
            default_branch: "main".to_string(),
            head_sha: Some(head_sha.clone()),
        }));

    // P2-5: Verify `tools/list` advertises `"ci_migration_plan"` and matches the exact DTO schema!
    let list_resp = mcp_server
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 0,
            "method": "tools/list",
            "params": {}
        }))
        .expect("tools/list response");
    let validation_tool = list_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == TOOL_SESSION_RUN_VALIDATION)
        .expect("session_run_validation tool listed");
    let target_enum = validation_tool["inputSchema"]["properties"]["target_kind"]["enum"]
        .as_array()
        .expect("target_kind enum");
    assert!(
        target_enum.iter().any(|v| v == "ci_migration_plan"),
        "P2-5: tools/list MUST advertise 'ci_migration_plan' in session_run_validation schema"
    );
    let ack_props = &validation_tool["inputSchema"]["properties"]["options"]["properties"]["acknowledgments"]["properties"];
    assert!(ack_props.get("workflow_dispatch_dispositions").is_some());
    assert!(ack_props.get("acknowledged_architecture_jobs").is_some());
    assert!(ack_props.get("acknowledge_pr_base_branch_scope").is_some());
    assert!(
        ack_props.get("acknowledge_workflow_dispatch_disposition").is_none(),
        "P2-5: nonexistent acknowledge_workflow_dispatch_disposition MUST NOT be advertised"
    );
    let pr_target_enum =
        validation_tool["inputSchema"]["properties"]["options"]["properties"]["pr_verification_target"]
            ["enum"]
            .as_array()
            .expect("pr_verification_target enum");
    assert_eq!(
        pr_target_enum,
        &vec![json!("pull_request_head")],
        "Round-4 P1-1: MCP schema MUST advertise only live-supported pull_request_head"
    );

    // Round-4 P1-1: Caller attempting to override `pr_verification_target = "proposed_merge"`
    // MUST fail closed in BOTH MCP `session_run_validation` AND wizard `/onboarding/dry-run`!
    let bad_target_rpc = mcp_server
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_RUN_VALIDATION,
                "arguments": {
                    "target_kind": "ci_migration_plan",
                    "content": SHELFARR_TSF_TOML,
                    "options": {
                        "pr_verification_target": "proposed_merge",
                        "publish_base_checks": true
                    }
                }
            }
        }))
        .expect("MCP bad target response");
    assert!(
        bad_target_rpc.to_string().contains("PullRequestHead"),
        "Round-4 P1-1: MCP ci_migration_plan MUST reject proposed_merge override: {bad_target_rpc}"
    );
    let (bad_target_status, bad_target_body) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "base_sha": head_sha,
            "tsf_toml": SHELFARR_TSF_TOML,
            "ci_plan_options": {
                "pr_verification_target": "proposed_merge"
            }
        }),
    )
    .await;
    assert_eq!(bad_target_status, StatusCode::BAD_REQUEST);
    assert_eq!(
        bad_target_body["code"],
        json!("unsupported_pr_verification_target")
    );

    let plan_options = SharedOnboardingCiPlanOptions {
        publish_base_checks: Some(true),
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_verification_target_change: true,
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        ..SharedOnboardingCiPlanOptions::default()
    };
    assert_eq!(
        plan_options.pr_verification_target,
        tsf_policy::identity::VerificationTarget::PullRequestHead,
        "P1-6: default onboarding PR verification target MUST match real PullRequestHead execution"
    );

    let rpc_resp = mcp_server
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_RUN_VALIDATION,
                "arguments": {
                    "target_kind": "ci_migration_plan",
                    "content": SHELFARR_TSF_TOML,
                    "options": plan_options,
                }
            }
        }))
        .expect("JSON-RPC response");
    let mcp_result_text = rpc_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("MCP tool text content");
    let mcp_payload: Value = serde_json::from_str(mcp_result_text).unwrap();
    assert_eq!(mcp_payload["valid"], json!(true), "MCP planner failed: {mcp_payload}");
    let agent_plan: CiMigrationPlan =
        serde_json::from_value(mcp_payload["ci_migration_plan"].clone()).unwrap();

    // P1-1: Probe live host platforms through `RunnerBackendRegistry` for the wizard path too!
    let host_context = inspect_host_platforms_for_onboarding(
        Some(&state_dir),
        Some(fake_docker.clone()),
        None,
        None,
    )
    .await
    .expect("live host platform inspection");
    assert!(
        host_context.platforms.iter().all(|p| p.verified),
        "live probed platforms should be verified via fake docker backend"
    );

    let wizard_plan = compute_wizard_onboarding_ci_migration_plan(
        &pinned_ws,
        SHELFARR_TSF_TOML,
        &host_context,
        &plan_options,
    )
    .expect("wizard planner");

    // Byte-for-byte identical serialized `CiMigrationPlan` AND `coverage_matrix_sha256`!
    assert_eq!(
        serde_json::to_vec(&agent_plan).unwrap(),
        serde_json::to_vec(&wizard_plan).unwrap(),
        "agent turn and deterministic wizard MUST produce byte-for-byte identical CiMigrationPlan"
    );
    assert_eq!(
        agent_plan.coverage_matrix_sha256,
        wizard_plan.coverage_matrix_sha256
    );
    assert_eq!(agent_plan.advisories.len(), 1);
    assert_eq!(agent_plan.advisories[0].downstream_references, vec!["nas-management"]);
    assert_eq!(
        agent_plan
            .coverage_entries
            .iter()
            .filter(|c| c.disposition == CiDisposition::Migrated)
            .count(),
        2
    );

    // Step 3: P1-3 negative check — dry-run MUST reject `publish_base_checks=true` when the
    // reviewed `project_entry` has `[projects.ci] publish_base_checks = false`!
    let mut draft_project_no_base = synthesize_draft_project_entry("mikeacjones", "shelfarr", 35);
    assert!(!draft_project_no_base.ci.publish_base_checks);
    let (status_mismatch, body_mismatch) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "base_sha": head_sha,
            "tsf_toml": SHELFARR_TSF_TOML,
            "project_entry": draft_project_no_base,
            "ci_plan_options": plan_options,
        }),
    )
    .await;
    assert_eq!(status_mismatch, StatusCode::BAD_REQUEST);
    assert_eq!(body_mismatch["code"], json!("publish_base_checks_mismatch"));

    // Now enable `[projects.ci] publish_base_checks = true` on the reviewed project entry and run
    // `POST /local/v1/onboarding/dry-run` with reviewed `extra_files` (`AGENTS.md` — verified INSIDE
    // the disposable container via `test -f AGENTS.md`!, P1-1!) and `ci_plan_options`!
    draft_project_no_base.ci.publish_base_checks = true;
    let mut extra_files = BTreeMap::new();
    extra_files.insert("AGENTS.md".to_string(), "# Shelfarr Agent Guide\n".to_string());
    let expected_extra_sha = compute_extra_files_sha256(&extra_files);

    let (status3, body3) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "base_sha": head_sha,
            "tsf_toml": SHELFARR_TSF_TOML,
            "extra_files": extra_files,
            "project_entry": draft_project_no_base,
            "ci_plan_options": plan_options,
        }),
    )
    .await;
    assert_eq!(status3, StatusCode::OK, "dry-run failed: {body3}");
    let dry_run: OnboardingDryRunResponse = serde_json::from_value(body3).unwrap();
    assert!(dry_run.passed);
    assert!(dry_run.receipt_written);
    let v1_digest = dry_run.dry_run_checks_sha256.clone().expect("v1 digest");

    // Verify `.v2.json` AND `.v2.plan.json` exist with `0600` mode and match all bindings.
    let v2_path = state_dir
        .join("onboarding-dry-run")
        .join(format!("mikeacjones__shelfarr__{head_sha}.v2.json"));
    let plan_path = state_dir
        .join("onboarding-dry-run")
        .join(format!("mikeacjones__shelfarr__{head_sha}.v2.plan.json"));
    assert!(v2_path.is_file(), "expected v2 receipt at {}", v2_path.display());
    assert!(plan_path.is_file(), "expected persisted plan at {}", plan_path.display());
    let mode = fs::metadata(&v2_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "v2 receipt MUST be written with 0600 permissions");
    let plan_mode = fs::metadata(&plan_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(plan_mode, 0o600, "v2 plan artifact MUST be written with 0600 permissions");

    let receipt_v2: OnboardingDryRunCheckReceiptV2 =
        read_onboarding_dry_run_check_receipt_v2(&state_dir, "mikeacjones", "shelfarr", &head_sha)
            .unwrap()
            .expect("v2 receipt persisted");
    assert_eq!(receipt_v2.attempt_generation, 1);
    assert_eq!(receipt_v2.base_sha, head_sha);
    assert_eq!(receipt_v2.tsf_toml_sha256, sha256_hex(SHELFARR_TSF_TOML.as_bytes()));
    assert_eq!(receipt_v2.extra_files_sha256, expected_extra_sha);
    assert_eq!(receipt_v2.dry_run_checks_sha256, v1_digest);
    assert!(receipt_v2.group_executions.contains_key("rust-and-web"));
    assert!(receipt_v2.group_executions.contains_key("playwright-e2e"));
    assert_eq!(
        receipt_v2.group_executions["rust-and-web"].platform_id.as_str(),
        "studio-linux-web"
    );
    assert_eq!(
        receipt_v2.group_executions["playwright-e2e"].platform_id.as_str(),
        "studio-linux-web"
    );
    assert_eq!(
        receipt_v2.coverage_matrix_sha256,
        wizard_plan.coverage_matrix_sha256,
        "P2-4: v2 receipt coverage_matrix_sha256 MUST match the reviewed acknowledged plan"
    );
    let persisted_plan =
        read_onboarding_dry_run_plan_v2(&state_dir, "mikeacjones", "shelfarr", &head_sha)
            .unwrap()
            .expect("persisted plan artifact");
    assert_eq!(persisted_plan.plan.coverage_matrix_sha256, wizard_plan.coverage_matrix_sha256);

    // Step 4: Enrollment gate verification (`validate_for_enrollment`) SUCCEEDS cleanly with
    // exact reviewed `extra_files_sha256`, live `repo_default_branch`, and `plan_options`!
    let enroll_plan_options = SharedOnboardingCiPlanOptions {
        repo_default_branch: Some("main".to_string()),
        ..plan_options.clone()
    };
    let (verified_plan, verified_receipt) = verify_wizard_onboarding_enrollment_v2(
        &state_dir,
        &pinned_ws,
        "mikeacjones",
        "shelfarr",
        &head_sha,
        SHELFARR_TSF_TOML,
        Some(&expected_extra_sha),
        &host_context,
        &enroll_plan_options,
    )
    .expect("v2 enrollment verification passes");
    assert_eq!(verified_receipt, receipt_v2);
    assert_eq!(
        verified_plan
            .coverage_entries
            .iter()
            .filter(|c| c.disposition == CiDisposition::Migrated)
            .count(),
        2
    );

    // Step 5: `HostOnboardingDryRunCheckVerifier` (live enrollment & wizard verifier!) returns
    // the canonical versioned v2 evidence commitment (P1-2), enforces `extra_files_sha256` (P1-1),
    // and enforces `publish_base_checks` policy reconciliation (P1-3)!
    let repo_cfg = tsf_policy::config::RepoConfig::from_toml_str(SHELFARR_TSF_TOML).unwrap();
    let tsf_toml_sha = sha256_hex(SHELFARR_TSF_TOML.as_bytes());
    let expected_commitment =
        compute_v2_dry_run_evidence_commitment(&v1_digest, &receipt_v2, &wizard_plan).unwrap();
    let v2_commitment = live_verifier
        .verify_dry_run_checks_with_repo_context(
            &state_dir,
            "mikeacjones",
            "shelfarr",
            &head_sha,
            &tsf_toml_sha,
            &repo_cfg,
            Some(&expected_extra_sha),
            Some(true),
            Some(&tsf_policy::identity::GitHostId::github()),
            Some("main"),
        )
        .expect("shared live v1+v2 enrollment verifier passes");
    assert_eq!(v2_commitment, expected_commitment);
    assert_ne!(
        v2_commitment, v1_digest,
        "P1-2: Phase 4 v2 verification MUST return canonical versioned v2 commitment, not bare v1 digest"
    );

    // P1-1: Wizard/verifier MUST fail closed if `extra_files_sha256` drifts!
    let wrong_extra_err = live_verifier
        .verify_dry_run_checks_with_repo_context(
            &state_dir,
            "mikeacjones",
            "shelfarr",
            &head_sha,
            &tsf_toml_sha,
            &repo_cfg,
            Some(&compute_extra_files_sha256(&BTreeMap::new())),
            Some(true),
            Some(&tsf_policy::identity::GitHostId::github()),
            Some("main"),
        )
        .unwrap_err();
    assert!(
        wrong_extra_err.contains("extra_files_sha256"),
        "P1-1: expected extra_files_sha256 mismatch, got: {wrong_extra_err}"
    );

    // P1-1 (Round-3): BOTH wizard validation/enrollment (`POST /local/v1/onboarding/validate`) AND
    // MCP agent enrollment (`session_propose_action` for `onboarding.enroll`) MUST enforce the
    // canonical empty extra-file overlay digest and REJECT this overlaid dry-run receipt (which
    // passed only with unmerged draft `AGENTS.md`)!
    let entry_toml_for_validate = (tsf_policy::config::ProjectsConfig {
        version: 1,
        projects: vec![draft_project_no_base.clone()],
    })
    .to_toml_string()
    .unwrap();
    let (val_status, val_body) = post_local_json(
        &router,
        "/local/v1/onboarding/validate",
        &json!({
            "repo_toml": SHELFARR_TSF_TOML,
            "project_entry_toml": entry_toml_for_validate,
            "base_sha": head_sha,
        }),
    )
    .await;
    assert_eq!(val_status, StatusCode::OK);
    assert_eq!(
        val_body["valid"],
        json!(false),
        "P1-1: wizard post-merge onboarding/validate MUST reject receipt backed by unmerged extra_files overlay: {val_body}"
    );
    assert!(
        val_body["errors"]
            .to_string()
            .contains("extra_files_sha256"),
        "P1-1: expected extra_files_sha256 error from wizard validate, got: {val_body}"
    );

    // P2-1: Live end-to-end Approval-card commitment parity — BOTH wizard
    // (`POST /local/v1/onboarding/open-config-pr`) AND MCP agent (`session_propose_action` for
    // `onboarding.open_config_pr`) MUST create ApprovalManifests with the EXACT SAME byte-for-byte
    // `validation_evidence_sha256`!
    let (wiz_pr_status, wiz_pr_body) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "default_branch": "main",
            "base_sha": head_sha,
            "tsf_toml": SHELFARR_TSF_TOML,
            "project_entry": draft_project_no_base,
            "extra_files": extra_files,
        }),
    )
    .await;
    assert_eq!(wiz_pr_status, StatusCode::OK, "wizard open-config-pr failed: {wiz_pr_body}");
    let wiz_approval_id = wiz_pr_body["approval"]["approval_id"]
        .as_str()
        .unwrap_or_else(|| panic!("expected approval.approval_id, got: {wiz_pr_body}"))
        .to_string();

    let mcp_pr_resp = mcp_server
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.open_config_pr",
                    "target": "mikeacjones/shelfarr@main",
                    "base_sha": head_sha,
                    "summary": "Open shelfarr onboarding config PR",
                    "canonical_payload": {
                        "repo": "mikeacjones/shelfarr",
                        "default_branch": "main",
                        "base_sha": head_sha,
                        "branch_name": "tsf/onboard-shelfarr",
                        "tsf_toml": SHELFARR_TSF_TOML,
                        "project_entry": draft_project_no_base,
                        "extra_files": extra_files,
                    }
                }
            }
        }))
        .expect("MCP open_config_pr JSON-RPC response");
    let mcp_pr_text = mcp_pr_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("expected MCP open_config_pr text, got: {mcp_pr_resp}"));
    let mcp_pr_val: Value = serde_json::from_str(mcp_pr_text).unwrap();
    let mcp_approval_id = mcp_pr_val["approval_id"]
        .as_str()
        .unwrap_or_else(|| panic!("expected approval_id from MCP open_config_pr, got: {mcp_pr_resp}"))
        .to_string();

    let (wiz_ev, mcp_ev) = {
        let guard = ledger.lock().unwrap();
        let w = guard
            .get_approval(&wiz_approval_id)
            .unwrap()
            .expect("wizard approval manifest");
        let m = guard
            .get_approval(&mcp_approval_id)
            .unwrap()
            .expect("mcp approval manifest");
        (
            w.manifest.validation_evidence_sha256,
            m.manifest.validation_evidence_sha256,
        )
    };
    assert_eq!(
        wiz_ev, mcp_ev,
        "P2-1 & Round-4 P2-4: wizard and MCP agent Approval-card validation_evidence_sha256 (including rulesets preview + dry-run registry merge!) MUST be byte-for-byte identical"
    );

    // Round-4 P2-4: Mutating the ruleset preview MUST change/invalidate the Approval-card commitment!
    mock_rulesets.set_ruleset_name("tsf-main-protection-v2-changed");
    let mutated_ev = tsf_bin::ui::onboarding_routes::compute_config_pr_validation_evidence(
        &state_dir,
        Some(mock_rulesets.as_ref() as &dyn RulesetProtectionReconciler),
        &BTreeMap::new(),
        "mikeacjones/shelfarr",
        &head_sha,
        Some(SHELFARR_TSF_TOML),
        Some(&draft_project_no_base),
        &extra_files,
        Some(&v2_commitment),
    )
    .expect("mutated ruleset evidence");
    assert_ne!(
        Some(mutated_ev),
        wiz_ev,
        "Round-4 P2-4: changing ruleset preview MUST invalidate Approval-card commitment"
    );
    mock_rulesets.set_ruleset_name("tsf-main-protection-v1");

    // Round-4 P2-2: Upgrade migration from pre-P4E/P3F receipt (generation=7, NO `.slot.gen` file)
    // MUST seed `.slot.gen` strictly above 7 (== 8) and remove legacy un-fenced receipt occupants!
    let legacy_sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let legacy_toml_sha = sha256_hex(b"legacy-v1-toml");
    let legacy_receipt = tsf_bin::ui::console_routes::OnboardingDryRunCheckReceipt {
        repo: "mikeacjones/legacy-upgrade".into(),
        base_sha: legacy_sha.into(),
        repo_toml_sha256: legacy_toml_sha.clone(),
        pool: "linux-standard".into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["unit".into()],
        completed_at_ms: 1_766_000_000_000,
        attempt_generation: 7,
        requires_v2_receipt: false,
    };
    tsf_bin::ui::console_routes::write_onboarding_dry_run_check_receipt(
        &state_dir,
        &legacy_receipt,
    )
    .unwrap();
    let legacy_v1_path = state_dir
        .join("onboarding-dry-run")
        .join(format!("mikeacjones__legacy-upgrade__{legacy_sha}.json"));
    assert!(legacy_v1_path.is_file());
    let upgraded_gen = begin_onboarding_dry_run_attempt(
        &state_dir,
        "mikeacjones",
        "legacy-upgrade",
        legacy_sha,
        &sha256_hex(b"new-candidate-toml"),
    )
    .unwrap();
    assert_eq!(
        upgraded_gen, 8,
        "Round-4 P2-2: first slot generation after P3F upgrade MUST seed strictly above existing receipt generation 7"
    );
    assert!(
        !legacy_v1_path.exists(),
        "Round-4 P2-2: legacy un-fenced receipt MUST be invalidated when initializing .slot.gen"
    );

    // P1-1 (MCP path): MCP `session_propose_action("onboarding.enroll")` MUST ALSO enforce the
    // canonical empty extra-file overlay digest and REJECT the overlaid dry-run receipt!
    fs::write(pinned_ws.join(".tsf.toml"), SHELFARR_TSF_TOML).unwrap();
    let mcp_enroll_resp = mcp_server
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.enroll",
                    "target": "shelfarr:mikeacjones/shelfarr",
                    "base_sha": head_sha,
                    "summary": "Enroll shelfarr with unmerged overlay receipt (must fail)",
                    "canonical_payload": draft_project_no_base,
                }
            }
        }))
        .expect("MCP enroll JSON-RPC response");
    assert_eq!(
        mcp_enroll_resp["error"]["data"]["code"],
        json!("dry_run_receipt_required"),
        "P1-1: MCP onboarding.enroll MUST reject receipt backed by unmerged extra_files overlay, got: {mcp_enroll_resp}"
    );
    fs::remove_file(pinned_ws.join(".tsf.toml")).unwrap();

    // P2-4: Passing a substituted `expected_plan` (same coverage_matrix_sha256, different
    // `include_proposed_edits` / `advisories`) MUST fail closed against the generation-bound
    // persisted `.v2.plan.json`!
    let mut altered_plan = wizard_plan.clone();
    altered_plan.advisories.clear();
    assert_eq!(
        altered_plan.coverage_matrix_sha256,
        wizard_plan.coverage_matrix_sha256
    );
    let substituted_plan_err =
        tsf_bin::ui::console_routes::verify_onboarding_dry_run_check_receipt_v2_for_enrollment_with_platforms(
            &state_dir,
            "mikeacjones",
            "shelfarr",
            &head_sha,
            &tsf_toml_sha,
            &repo_cfg,
            Some(&expected_extra_sha),
            Some(true),
            &altered_plan,
            &host_context.platforms,
            Some(&host_context.capacity_groups),
            Some(&tsf_policy::identity::GitHostId::github()),
            Some("main"),
        )
        .unwrap_err();
    assert!(
        substituted_plan_err.contains("generation-bound persisted plan"),
        "P2-4: expected persisted plan digest mismatch, got: {substituted_plan_err}"
    );

    // P1-3: Verifier MUST fail closed if enrollment project has `publish_base_checks = false`
    // while persisted plan credited `publish_base_checks = true`!
    let wrong_pbc_err = live_verifier
        .verify_dry_run_checks_with_repo_context(
            &state_dir,
            "mikeacjones",
            "shelfarr",
            &head_sha,
            &tsf_toml_sha,
            &repo_cfg,
            Some(&expected_extra_sha),
            Some(false),
            Some(&tsf_policy::identity::GitHostId::github()),
            Some("main"),
        )
        .unwrap_err();
    assert!(
        wrong_pbc_err.contains("publish_base_checks"),
        "P1-3: expected publish_base_checks policy mismatch, got: {wrong_pbc_err}"
    );

    // P2-1: Concurrent dry-run of a DIFFERENT candidate config on the same `(repo, base_sha)`
    // advances the slot generation so an older attempt_id can NEVER overwrite the newer receipt!
    let other_toml_sha = sha256_hex(b"other-candidate-tsf-toml");
    let gen_a = begin_onboarding_dry_run_attempt(
        &state_dir,
        "mikeacjones",
        "slotrace",
        &head_sha,
        &tsf_toml_sha,
    )
    .unwrap();
    let gen_b = begin_onboarding_dry_run_attempt(
        &state_dir,
        "mikeacjones",
        "slotrace",
        &head_sha,
        &other_toml_sha,
    )
    .unwrap();
    assert!(gen_b > gen_a, "P2-1: slot generation MUST advance monotonically across candidate configs");
    let stale_a_receipt = tsf_bin::ui::console_routes::OnboardingDryRunCheckReceipt {
        repo: "mikeacjones/slotrace".into(),
        base_sha: head_sha.clone(),
        repo_toml_sha256: tsf_toml_sha.clone(),
        pool: "linux-heavy".into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["unit".into()],
        completed_at_ms: 1_766_000_000_000,
        attempt_generation: gen_a,
        requires_v2_receipt: false,
    };
    let pub_a =
        publish_onboarding_dry_run_check_receipt_if_current(&state_dir, &stale_a_receipt, gen_a)
            .unwrap();
    assert!(
        pub_a.is_none(),
        "P2-1: stale candidate config A MUST NOT publish over newer candidate config B's slot"
    );

    // Fail-closed: if `expected_plan` differs (unacknowledged vs acknowledged), enrollment fails!
    let drifted_err = verify_wizard_onboarding_enrollment_v2(
        &state_dir,
        &pinned_ws,
        "mikeacjones",
        "shelfarr",
        &head_sha,
        SHELFARR_TSF_TOML,
        Some(&expected_extra_sha),
        &host_context,
        &SharedOnboardingCiPlanOptions::default(),
    )
    .unwrap_err();
    assert!(
        drifted_err.contains("generation-bound persisted plan")
            || drifted_err.contains("coverage_matrix_sha256"),
        "expected fail-closed persisted plan / coverage_matrix_sha256 mismatch, got: {drifted_err}"
    );

    // Fail-closed: tampering `.v2.json` to drop a migrated Check group causes BOTH
    // `HostOnboardingDryRunCheckVerifier` (live enrollment path, P1-7!) AND v2 wizard verifier to reject!
    let mut tampered = receipt_v2.clone();
    tampered.group_executions.remove("playwright-e2e");
    fs::write(&v2_path, serde_json::to_vec_pretty(&tampered).unwrap()).unwrap();
    let live_missing_group_err = live_verifier
        .verify_dry_run_checks_with_repo_context(
            &state_dir,
            "mikeacjones",
            "shelfarr",
            &head_sha,
            &sha256_hex(SHELFARR_TSF_TOML.as_bytes()),
            &repo_cfg,
            Some(&expected_extra_sha),
            Some(true),
            Some(&tsf_policy::identity::GitHostId::github()),
            Some("main"),
        )
        .unwrap_err();
    assert!(
        live_missing_group_err.contains("playwright-e2e"),
        "P1-7: live enrollment verifier MUST fail closed on missing migrated check group, got: {live_missing_group_err}"
    );
    let missing_group_err = verify_wizard_onboarding_enrollment_v2(
        &state_dir,
        &pinned_ws,
        "mikeacjones",
        "shelfarr",
        &head_sha,
        SHELFARR_TSF_TOML,
        Some(&expected_extra_sha),
        &host_context,
        &enroll_plan_options,
    )
    .unwrap_err();
    assert!(
        missing_group_err.contains("playwright-e2e"),
        "expected missing migrated check group rejection, got: {missing_group_err}"
    );

    // Step 6: A subsequent FAILING dry-run rerun MUST NOT write v2, and invalidation MUST remove
    // v1, v2, AND `.v2.plan.json`!
    let failing_toml = SHELFARR_TSF_TOML.replace(
        "cd web && npm ci && npm run build && cd .. && cargo build --locked --bin shelfarr && cd web && npm run test:e2e",
        "exit 1",
    );
    let (status_fail, body_fail) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "base_sha": head_sha,
            "tsf_toml": failing_toml,
        }),
    )
    .await;
    assert_eq!(status_fail, StatusCode::OK);
    let fail_resp: OnboardingDryRunResponse = serde_json::from_value(body_fail).unwrap();
    assert!(!fail_resp.passed);
    assert!(!fail_resp.receipt_written);

    // Invalidate the passing receipt tuple and verify v1, v2, AND `.v2.plan.json` are all removed.
    let removed = tsf_bin::ui::console_routes::invalidate_onboarding_dry_run_check_receipt(
        &state_dir,
        "mikeacjones",
        "shelfarr",
        &head_sha,
        &sha256_hex(SHELFARR_TSF_TOML.as_bytes()),
    )
    .unwrap();
    assert!(removed);
    assert!(!v2_path.exists(), "v2 receipt MUST be removed on invalidation");
    assert!(!plan_path.exists(), "v2 plan artifact MUST be removed on invalidation");
}

#[tokio::test]
async fn host_onboarding_profile_denied_ci_migration_plan_and_symlinked_workflow_snapshot_fails_closed() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let workspace = tmp.path().join("repo");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(workspace.join(".github/workflows")).unwrap();
    fs::write(state_dir.join("host.toml"), HOST_TOML_WITHOUT_TART_LINUX).unwrap();
    let fake_docker = write_fake_docker_script(tmp.path());

    // 1. HostOnboarding profile MUST be denied `target_kind = "ci_migration_plan"`.
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let (host_sess, _) = {
        let guard = ledger.lock().unwrap();
        guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::HostOnboarding,
                project_id: None,
                repo: None,
                workitem_id: None,
                pinned_sha: None,
                harness: Some("agy".into()),
                adapter_mode: "agent_turn".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Host bootstrap".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: None,
                now_ms: 1_766_000_000_000,
            })
            .unwrap()
    };
    let host_mcp = McpSessionServer::new(
        McpSessionContext::new(
            host_sess.session_id,
            SessionProfile::HostOnboarding,
            "device:dev_local_uds",
        )
        .with_state_dir(state_dir.clone()),
        Arc::clone(&ledger),
    )
    .with_docker_bin_override(fake_docker.clone())
    .with_companion_repo_verifier(Arc::new(StaticLiveDefaultBranchVerifier {
        default_branch: "main".to_string(),
        head_sha: None,
    }));
    let denied = host_mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_RUN_VALIDATION,
                "arguments": {
                    "target_kind": "ci_migration_plan",
                    "content": SHELFARR_TSF_TOML,
                }
            }
        }))
        .unwrap();
    assert!(
        denied.get("error").is_some(),
        "HostOnboarding MUST be denied ci_migration_plan: {denied}"
    );

    // 2. Malformed workflow YAML (duplicate key) in workspace MUST fail closed identically in
    //    BOTH agent turn and wizard!
    let host_context = inspect_host_platforms_for_onboarding(
        Some(&state_dir),
        Some(fake_docker.clone()),
        None,
        None,
    )
    .await
    .unwrap();
    fs::write(
        workspace.join(".github/workflows/ci.yml"),
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    env:\n      K: 1\n      K: 2\n",
    )
    .unwrap();
    let wizard_err = compute_wizard_onboarding_ci_migration_plan(
        &workspace,
        SHELFARR_TSF_TOML,
        &host_context,
        &SharedOnboardingCiPlanOptions::default(),
    )
    .unwrap_err();
    assert!(
        wizard_err.contains("duplicate YAML mapping key"),
        "expected fail-closed duplicate key error, got: {wizard_err}"
    );

    let bad_yaml_sha = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let bad_yaml_pinned = tsf_adapters::mcp_session::onboarding_pinned_workspace_dir(
        &state_dir,
        "mikeacjones",
        "shelfarr",
        bad_yaml_sha,
    )
    .unwrap();
    fs::create_dir_all(bad_yaml_pinned.join(".github/workflows")).unwrap();
    fs::write(
        bad_yaml_pinned.join(".github/workflows/ci.yml"),
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    env:\n      K: 1\n      K: 2\n",
    )
    .unwrap();
    let (repo_sess, _) = {
        let guard = ledger.lock().unwrap();
        guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("mikeacjones/shelfarr".into()),
                workitem_id: None,
                pinned_sha: Some(bad_yaml_sha.into()),
                harness: Some("agy".into()),
                adapter_mode: "agent_turn".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Repo onboarding bad yaml".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: None,
                now_ms: 1_766_000_000_000,
            })
            .unwrap()
    };
    let repo_mcp = McpSessionServer::new(
        McpSessionContext::new(
            repo_sess.session_id,
            SessionProfile::RepoOnboarding,
            "device:dev_local_uds",
        )
        .with_repo("mikeacjones/shelfarr")
        .with_workspace_root(workspace)
        .with_state_dir(state_dir.clone()),
        Arc::clone(&ledger),
    )
    .with_docker_bin_override(fake_docker);
    let agent_resp = repo_mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_RUN_VALIDATION,
                "arguments": {
                    "target_kind": "ci_migration_plan",
                    "content": SHELFARR_TSF_TOML,
                }
            }
        }))
        .unwrap();
    let payload: Value =
        serde_json::from_str(agent_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload["valid"], json!(false));
    assert!(
        payload["errors"][0]
            .as_str()
            .unwrap_or("")
            .contains("duplicate YAML mapping key")
    );

    // 3. P2-3: A symlinked `.github/workflows/*.yml` file in the repository MUST cause
    //    `POST /local/v1/onboarding/inspect` to fail closed (NEVER silently drop the workflow)!
    let bad_bare = tmp.path().join("bad-wf.git");
    let bad_seed = tmp.path().join("bad-seed");
    fs::create_dir_all(&bad_bare).unwrap();
    fs::create_dir_all(bad_seed.join(".github/workflows")).unwrap();
    run_git(&bad_bare, &["init", "--bare", "--initial-branch=main"]);
    run_git(&bad_seed, &["init", "--initial-branch=main"]);
    run_git(&bad_seed, &["config", "user.name", "TSF Test"]);
    run_git(&bad_seed, &["config", "user.email", "tsf-test@example.com"]);
    run_git(&bad_seed, &["config", "commit.gpgsign", "false"]);
    fs::write(bad_seed.join("real.yml"), "on: push\n").unwrap();
    symlink("../../real.yml", bad_seed.join(".github/workflows/ci.yml")).unwrap();
    run_git(&bad_seed, &["add", "-A"]);
    run_git(&bad_seed, &["commit", "-m", "symlink workflow"]);
    run_git(&bad_seed, &["remote", "add", "origin", bad_bare.to_str().unwrap()]);
    run_git(&bad_seed, &["push", "-u", "origin", "main"]);
    run_git(&bad_bare, &["symbolic-ref", "HEAD", "refs/heads/main"]);

    let inspector = Arc::new(
        LiveOnboardingInspector::default()
            .with_remote_url_override(bad_bare.to_string_lossy().to_string()),
    );
    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger,
            projects: Arc::new(StaticProjectsProvider::new(ProjectsConfig {
                version: 1,
                projects: Vec::new(),
            })),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1000,
        })
        .with_state_dir(state_dir)
        .with_onboarding_inspector(inspector),
    );
    let router = build_local_helper_router(
        state,
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let (status_bad, body_bad) = post_local_json(
        &router,
        "/local/v1/onboarding/inspect",
        &json!({ "repo": "mikeacjones/bad-wf" }),
    )
    .await;
    assert_ne!(
        status_bad,
        StatusCode::OK,
        "P2-3: inspect MUST fail closed when a CI workflow file is a symlink, got: {body_bad}"
    );
    assert!(
        body_bad["error"]
            .as_str()
            .unwrap_or("")
            .contains("symlinked CI workflow"),
        "expected symlinked CI workflow error, got: {body_bad}"
    );
}

#[tokio::test]
async fn codex_r5_p1_1_production_mcp_constructor_and_p2_1_p2_2_policy_enforcement() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state-r5");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("host.toml"), HOST_TOML_WITHOUT_TART_LINUX).unwrap();

    let (bare_repo, head_sha) = create_bare_shelfarr_repo(tmp.path());
    let fake_docker = write_fake_docker_script(tmp.path());

    // Register `tsf-offline-r5-nonexistent/shelfarr-r5` in `projects.toml` with `publish_base_checks = false`.
    // Using a guaranteed nonexistent owner/repo ensures the offline live-preview test NEVER touches
    // a real GitHub repository even on authenticated developer machines.
    let r5_owner = "tsf-offline-r5-nonexistent";
    let r5_repo = "shelfarr-r5";
    let r5_slug = format!("{r5_owner}/{r5_repo}");
    let projects_cfg = ProjectsConfig::from_toml_str(&format!(
        r#"version = 1
[[projects]]
project_id = "shelfarr-r5"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 1
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 1
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "{r5_owner}"
name = "{r5_repo}"
role = "primary"
[projects.ci]
publish_base_checks = false
"#
    ))
    .unwrap();
    let registered_project_entry = projects_cfg.projects[0].clone();
    fs::write(
        state_dir.join("projects.toml"),
        projects_cfg.to_toml_string().unwrap(),
    )
    .unwrap();

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let inspector = Arc::new(
        LiveOnboardingInspector::default()
            .with_remote_url_override(bare_repo.to_string_lossy().to_string()),
    );
    let executor = Arc::new(LiveDisposableOnboardingDryRunExecutor {
        docker_bin: fake_docker.clone(),
        remote_url_override: Some(bare_repo.display().to_string()),
        ..Default::default()
    });
    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(projects_cfg)),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1000,
        })
        .with_state_dir(state_dir.clone())
        .with_dry_run_check_verifier(Arc::new(
            HostOnboardingDryRunCheckVerifier::with_docker_bin_override(fake_docker.clone()),
        ))
        .with_onboarding_inspector(inspector)
        .with_onboarding_dry_run_executor(executor),
    );
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );

    // Inspect pinned checkout.
    let (inspect_status, _) = post_local_json(
        &router,
        "/local/v1/onboarding/inspect",
        &json!({ "repo": r5_slug }),
    )
    .await;
    assert_eq!(inspect_status, StatusCode::OK);
    let pinned_ws =
        onboarding_pinned_workspace_dir(&state_dir, r5_owner, r5_repo, &head_sha).unwrap();

    // 1. Round-5 P2-1: A draft `project_entry` attempting to set `publish_base_checks = true`
    //    while registered `projects.toml` has `publish_base_checks = false` MUST fail closed on
    //    dry-run!
    let mut conflicting_draft = registered_project_entry.clone();
    conflicting_draft.ci.publish_base_checks = true;
    let (dry_conflict_status, dry_conflict_body) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": r5_slug,
            "base_sha": head_sha,
            "tsf_toml": SHELFARR_TSF_TOML,
            "project_entry": conflicting_draft,
        }),
    )
    .await;
    assert_eq!(
        dry_conflict_status,
        StatusCode::BAD_REQUEST,
        "Round-5 P2-1: dry-run MUST reject draft publish_base_checks conflicting with registered policy: {dry_conflict_body}"
    );
    assert_eq!(
        dry_conflict_body["code"],
        json!("publish_base_checks_mismatch")
    );

    // Run passing dry-run matching the registered `publish_base_checks = false` policy
    // (including `AGENTS.md` required by `SHELFARR_TSF_TOML`'s check command).
    let mut r5_extra = BTreeMap::new();
    r5_extra.insert("AGENTS.md".to_string(), "# Shelfarr R5\n".to_string());
    let (dry_ok_status, dry_ok_body) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": r5_slug,
            "base_sha": head_sha,
            "tsf_toml": SHELFARR_TSF_TOML,
            "project_entry": registered_project_entry,
            "extra_files": r5_extra,
        }),
    )
    .await;
    assert_eq!(dry_ok_status, StatusCode::OK, "dry-run failed: {dry_ok_body}");
    assert_eq!(dry_ok_body["passed"], json!(true), "dry-run checks failed: {dry_ok_body}");

    // Round-5 P2-1: `POST /local/v1/onboarding/open-config-pr` MUST ALSO reject a conflicting draft!
    let (pr_conflict_status, pr_conflict_body) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": r5_slug,
            "default_branch": "main",
            "base_sha": head_sha,
            "tsf_toml": SHELFARR_TSF_TOML,
            "project_entry": conflicting_draft,
        }),
    )
    .await;
    assert_eq!(
        pr_conflict_status,
        StatusCode::BAD_REQUEST,
        "Round-5 P2-1: open-config-pr MUST reject draft conflicting with registered policy: {pr_conflict_body}"
    );
    assert_eq!(
        pr_conflict_body["code"],
        json!("publish_base_checks_mismatch")
    );

    // 2. Round-5 P1-1: Production `McpSessionServer::new(ctx, ledger)` (WITHOUT calling
    //    `.with_rulesets_preview_provider(...)`!) MUST actively invoke live rulesets preview when
    //    `project_entry` is supplied (NEVER silently omitting ruleset & registry-merge evidence
    //    that the production console includes!).
    let (sess, att) = {
        let guard = ledger.lock().unwrap();
        guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: Some("shelfarr-r5".into()),
                repo: Some(r5_slug.clone()),
                workitem_id: None,
                pinned_sha: Some(head_sha.clone()),
                harness: Some("codex".into()),
                adapter_mode: "agent_turn".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Production MCP constructor test".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r5-p1-1-prod-mcp".into()),
                now_ms: 1_766_000_000_000,
            })
            .unwrap()
    };
    let turn = {
        let guard = ledger.lock().unwrap();
        let t = guard
            .submit_interactive_turn(&tsf_adapters::ledger_sessions::SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r5-p1-1-turn-1".into(),
                prompt: "Open config PR".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: 1_766_000_000_100,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &sess.session_id,
                &t.turn_id,
                "codex",
                None,
                "agent_turn",
                None,
                false,
                None,
                1_766_000_000_101,
            )
            .unwrap();
        t
    };

    // Production constructor (no `.with_rulesets_preview_provider(...)`!).
    let prod_mcp = McpSessionServer::new(
        McpSessionContext::new(
            sess.session_id.clone(),
            SessionProfile::RepoOnboarding,
            "device:dev_local_uds",
        )
        .with_turn_id(&turn.turn_id)
        .with_repo(&r5_slug)
        .with_workspace_root(pinned_ws.clone())
        .with_state_dir(state_dir.clone()),
        Arc::clone(&ledger),
    )
    .with_docker_bin_override(fake_docker.clone())
    .with_companion_repo_verifier(Arc::new(StaticLiveDefaultBranchVerifier {
        default_branch: "main".to_string(),
        head_sha: Some(head_sha.clone()),
    }));

    // First verify MCP also enforces P2-1 draft-vs-registered conflict BEFORE previewing.
    let mcp_conflict = prod_mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.open_config_pr",
                    "target": format!("{r5_slug}@main"),
                    "base_sha": head_sha,
                    "summary": "Conflicting draft",
                    "canonical_payload": {
                        "repo": r5_slug,
                        "default_branch": "main",
                        "base_sha": head_sha,
                        "tsf_toml": SHELFARR_TSF_TOML,
                        "project_entry": conflicting_draft,
                    }
                }
            }
        }))
        .unwrap();
    assert_eq!(
        mcp_conflict["error"]["data"]["code"],
        json!("publish_base_checks_mismatch"),
        "Round-5 P2-1: MCP open_config_pr MUST reject draft conflicting with registered policy: {mcp_conflict}"
    );

    // Next verify production `McpSessionServer::new(...)` attempts live rulesets preview (rather
    // than silently succeeding with an evidence digest missing ruleset preview + registry merge!).
    let mcp_live_preview = prod_mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.open_config_pr",
                    "target": format!("{r5_slug}@main"),
                    "base_sha": head_sha,
                    "summary": "Production MCP live preview",
                    "canonical_payload": {
                        "repo": r5_slug,
                        "default_branch": "main",
                        "base_sha": head_sha,
                        "tsf_toml": SHELFARR_TSF_TOML,
                        "project_entry": registered_project_entry,
                        "extra_files": r5_extra,
                    }
                }
            }
        }))
        .unwrap();
    assert_eq!(
        mcp_live_preview["error"]["data"]["code"],
        json!("rulesets_preview_failed"),
        "Round-5 P1-1: production McpSessionServer::new MUST invoke live rulesets preview instead of silently skipping ruleset/registry evidence: {mcp_live_preview}"
    );

    // 3. Round-5 P2-2: Corrupt `<state_dir>/projects.toml` MUST fail closed in BOTH wizard AND
    //    MCP `ci_migration_plan` (NEVER silently returning `None`)!
    fs::write(state_dir.join("projects.toml"), "invalid = [toml").unwrap();
    let host_context = inspect_host_platforms_for_onboarding(
        Some(&state_dir),
        Some(fake_docker.clone()),
        None,
        None,
    )
    .await
    .unwrap();
    let wizard_corrupt =
        tsf_bin::ui::onboarding_routes::compute_wizard_onboarding_ci_migration_plan_with_state(
            Some(&state_dir),
            Some(&r5_slug),
            &pinned_ws,
            SHELFARR_TSF_TOML,
            &host_context,
            &SharedOnboardingCiPlanOptions::default(),
        )
        .unwrap_err();
    assert!(
        wizard_corrupt.contains("projects.toml"),
        "Round-5 P2-2: wizard MUST fail closed on corrupt projects.toml, got: {wizard_corrupt}"
    );
    let mcp_corrupt = prod_mcp
        .with_docker_bin_override(fake_docker)
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_RUN_VALIDATION,
                "arguments": {
                    "target_kind": "ci_migration_plan",
                    "content": SHELFARR_TSF_TOML,
                }
            }
        }))
        .unwrap();
    let mcp_corrupt_payload: Value =
        serde_json::from_str(mcp_corrupt["result"]["content"][0]["text"].as_str().unwrap())
            .unwrap();
    assert_eq!(
        mcp_corrupt_payload["valid"],
        json!(false),
        "Round-5 P2-2: MCP ci_migration_plan MUST fail closed on corrupt projects.toml: {mcp_corrupt}"
    );
    assert!(
        mcp_corrupt_payload["errors"][0]
            .as_str()
            .unwrap_or("")
            .contains("failed to parse projects.toml"),
        "Round-5 P2-2: expected projects.toml parse error, got: {mcp_corrupt_payload}"
    );
}

#[tokio::test]
async fn codex_r6_p1_1_p2_1_p2_2_legacy_overlay_project_policy_and_gitattributes_blob_hash() {
    use tsf_adapters::onboarding_receipt::{
        OnboardingDryRunCheckReceipt, VerifyOnboardingDryRunReceiptParams,
        empty_onboarding_extra_files_sha256, verify_onboarding_dry_run_receipt_shared,
        write_onboarding_dry_run_check_receipt,
    };

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state-r6");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("host.toml"), HOST_TOML_WITHOUT_TART_LINUX).unwrap();

    // 1. Round-6 P1-1: A legacy v1-only dry-run receipt (NO `.v2.json`) MUST:
    //    - SUCCEED when `expected_extra_files_sha256` is empty/absent and no v2 plan exists,
    //    - FAIL CLOSED when a non-empty `expected_extra_files_sha256` overlay (e.g. `AGENTS.md`)
    //      is supplied (cannot authorize an untested overlay!),
    //    - FAIL CLOSED when an incomplete v2 bundle exists (`.v2.plan.json` without `.v2.json`)!
    let legacy_v1_toml = r#"version = 1
[git]
base_branch = "main"
branch_prefix = "tsf/"
[runner]
pool = "linux-standard"
timeout_minutes = 15
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "cargo test"
"#;
    let legacy_v1_cfg = tsf_policy::config::RepoConfig::from_toml_str(legacy_v1_toml).unwrap();
    let legacy_v1_toml_sha = sha256_hex(legacy_v1_toml.as_bytes());
    let legacy_sha = "cccccccccccccccccccccccccccccccccccccccc";
    let v1_receipt = OnboardingDryRunCheckReceipt {
        repo: "acme/legacy-r6".to_string(),
        base_sha: legacy_sha.to_string(),
        repo_toml_sha256: legacy_v1_toml_sha.clone(),
        pool: "linux-standard".to_string(),
        runner_isolation: "disposable_runner".to_string(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["unit".to_string()],
        completed_at_ms: tsf_adapters::time::current_unix_ms(),
        attempt_generation: 0,
        requires_v2_receipt: false,
    };
    write_onboarding_dry_run_check_receipt(&state_dir, &v1_receipt).unwrap();

    let empty_overlay = empty_onboarding_extra_files_sha256();
    assert!(
        verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
            state_dir: &state_dir,
            owner: "acme",
            repo: "legacy-r6",
            expected_base_sha: legacy_sha,
            expected_tsf_toml_sha256: &legacy_v1_toml_sha,
            repo_cfg: &legacy_v1_cfg,
            expected_extra_files_sha256: Some(&empty_overlay),
            expected_publish_base_checks: Some(false),
            expected_plan: None,
            pinned_workspace_root: None,
            live_host_platforms: None,
            live_capacity_groups: None,
            live_host_probe: None,
            expected_git_host: None,
            expected_repo_default_branch: None,
            live_default_branch_probe: None,
        })
        .is_ok(),
        "genuinely unoverlaid legacy v1 receipt MUST remain compatible"
    );

    let mut untested_overlay = BTreeMap::new();
    untested_overlay.insert("AGENTS.md".to_string(), "# Untested overlay\n".to_string());
    let untested_overlay_sha = compute_extra_files_sha256(&untested_overlay);
    let overlay_err =
        verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
            state_dir: &state_dir,
            owner: "acme",
            repo: "legacy-r6",
            expected_base_sha: legacy_sha,
            expected_tsf_toml_sha256: &legacy_v1_toml_sha,
            repo_cfg: &legacy_v1_cfg,
            expected_extra_files_sha256: Some(&untested_overlay_sha),
            expected_publish_base_checks: Some(false),
            expected_plan: None,
            pinned_workspace_root: None,
            live_host_platforms: None,
            live_capacity_groups: None,
            live_host_probe: None,
            expected_git_host: None,
            expected_repo_default_branch: None,
            live_default_branch_probe: None,
        })
        .unwrap_err();
    assert!(
        overlay_err.contains("v2 receipt"),
        "Round-6 P1-1: non-empty overlay on legacy v1-only receipt MUST fail closed, got: {overlay_err}"
    );

    // Stray `.v2.plan.json` without `.v2.json` (incomplete v2 bundle) MUST fail closed!
    let stray_plan_path = state_dir
        .join("onboarding-dry-run")
        .join(format!("acme__legacy-r6__{legacy_sha}.v2.plan.json"));
    fs::write(&stray_plan_path, "{}").unwrap();
    let incomplete_err =
        verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
            state_dir: &state_dir,
            owner: "acme",
            repo: "legacy-r6",
            expected_base_sha: legacy_sha,
            expected_tsf_toml_sha256: &legacy_v1_toml_sha,
            repo_cfg: &legacy_v1_cfg,
            expected_extra_files_sha256: Some(&empty_overlay),
            expected_publish_base_checks: Some(false),
            expected_plan: None,
            pinned_workspace_root: None,
            live_host_platforms: None,
            live_capacity_groups: None,
            live_host_probe: None,
            expected_git_host: None,
            expected_repo_default_branch: None,
            live_default_branch_probe: None,
        })
        .unwrap_err();
    assert!(
        incomplete_err.contains("v2 receipt"),
        "Round-6 P1-1: incomplete v2 bundle (.v2.plan.json without .v2.json) MUST fail closed, got: {incomplete_err}"
    );

    // 2. Round-6 P2-2 (end-to-end) & P2-1: Seed a real bare repo with `.gitattributes` (`* text eol=crlf`)
    //    and LF-committed `.github/workflows/ci.yml`, run `/onboarding/inspect` + `/onboarding/dry-run`,
    //    and verify BOTH the pinned workspace snapshot AND the v2 receipt record the EXACT committed
    //    LF blob SHA-256 (immune to CRLF checkout transforms!), AND verify MCP `onboarding.open_config_pr`
    //    with `.tsf.toml version = 2` and NO `project_entry` fails closed with `missing_project_entry`!
    let (bare, _initial_head) = create_bare_shelfarr_repo(tmp.path());
    let crlf_work = tmp.path().join("crlf-work");
    run_git(tmp.path(), &["clone", bare.to_str().unwrap(), crlf_work.to_str().unwrap()]);
    run_git(&crlf_work, &["config", "user.name", "TSF Test"]);
    run_git(&crlf_work, &["config", "user.email", "tsf-test@example.com"]);
    run_git(&crlf_work, &["config", "commit.gpgsign", "false"]);
    fs::write(crlf_work.join(".gitattributes"), "*.yml text eol=crlf\n").unwrap();
    run_git(&crlf_work, &["add", ".gitattributes"]);
    run_git(&crlf_work, &["commit", "-m", "enable eol=crlf via .gitattributes"]);
    run_git(&crlf_work, &["push", "origin", "main"]);
    let crlf_head = run_git(&crlf_work, &["rev-parse", "HEAD"]);
    let expected_ci_blob_sha = sha256_hex(SHELFARR_CI_YML.as_bytes());

    let fake_docker = write_fake_docker_script(tmp.path());
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let inspector = Arc::new(
        LiveOnboardingInspector::default()
            .with_remote_url_override(bare.to_string_lossy().to_string()),
    );
    let executor = Arc::new(LiveDisposableOnboardingDryRunExecutor {
        docker_bin: fake_docker.clone(),
        remote_url_override: Some(bare.display().to_string()),
        ..Default::default()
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
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1000,
        })
        .with_state_dir(state_dir.clone())
        .with_dry_run_check_verifier(Arc::new(
            HostOnboardingDryRunCheckVerifier::with_docker_bin_override(fake_docker.clone()),
        ))
        .with_onboarding_inspector(inspector)
        .with_onboarding_dry_run_executor(executor),
    );
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );

    let (ins_status, _) = post_local_json(
        &router,
        "/local/v1/onboarding/inspect",
        &json!({ "repo": "acme/crlf-e2e" }),
    )
    .await;
    assert_eq!(ins_status, StatusCode::OK);
    let pinned_ws =
        onboarding_pinned_workspace_dir(&state_dir, "acme", "crlf-e2e", &crlf_head).unwrap();
    let pinned_ci_bytes = fs::read(pinned_ws.join(".github/workflows/ci.yml")).unwrap();
    assert_eq!(
        sha256_hex(&pinned_ci_bytes),
        expected_ci_blob_sha,
        "Round-6 P2-2: pinned onboarding snapshot MUST preserve exact committed LF blob bytes despite .gitattributes eol=crlf"
    );

    let mut extra_r6 = BTreeMap::new();
    extra_r6.insert("AGENTS.md".to_string(), "# R6\n".to_string());
    let (dry_status, dry_body) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "acme/crlf-e2e",
            "base_sha": crlf_head,
            "tsf_toml": SHELFARR_TSF_TOML,
            "extra_files": extra_r6,
        }),
    )
    .await;
    assert_eq!(dry_status, StatusCode::OK, "dry-run failed: {dry_body}");
    assert_eq!(dry_body["passed"], json!(true));
    let persisted_plan =
        tsf_bin::ui::console_routes::read_onboarding_dry_run_plan_v2(&state_dir, "acme", "crlf-e2e", &crlf_head)
            .unwrap()
            .expect("persisted v2 plan");
    let inv_ci = persisted_plan
        .plan
        .inventory
        .iter()
        .find(|i| i.path == ".github/workflows/ci.yml")
        .expect("ci.yml inventory entry");
    assert_eq!(
        inv_ci.blob_sha256, expected_ci_blob_sha,
        "Round-6 P2-2: persisted v2 plan MUST record exact committed Git blob SHA-256"
    );

    // Round-6 P2-1: MCP `onboarding.open_config_pr` with `.tsf.toml version = 2` and NO
    // `project_entry` MUST fail closed with `missing_project_entry`!
    let (sess, att) = {
        let guard = ledger.lock().unwrap();
        guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("acme/crlf-e2e".into()),
                workitem_id: None,
                pinned_sha: Some(crlf_head.clone()),
                harness: Some("codex".into()),
                adapter_mode: "agent_turn".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Missing project_entry test".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r6-p2-1-missing-proj".into()),
                now_ms: 1_766_000_000_000,
            })
            .unwrap()
    };
    let turn = {
        let guard = ledger.lock().unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r6-p2-1-t1".into(),
                prompt: "Open config PR without project_entry".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: 1_766_000_000_100,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &sess.session_id,
                &t.turn_id,
                "codex",
                None,
                "agent_turn",
                None,
                false,
                None,
                1_766_000_000_101,
            )
            .unwrap();
        t
    };
    let mcp_r6 = McpSessionServer::new(
        McpSessionContext::new(
            sess.session_id,
            SessionProfile::RepoOnboarding,
            "device:dev_local_uds",
        )
        .with_turn_id(&turn.turn_id)
        .with_repo("acme/crlf-e2e")
        .with_workspace_root(pinned_ws)
        .with_state_dir(state_dir),
        Arc::clone(&ledger),
    );
    let missing_proj_resp = mcp_r6
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.open_config_pr",
                    "target": "acme/crlf-e2e@main",
                    "base_sha": crlf_head,
                    "summary": "Missing project_entry must fail closed",
                    "canonical_payload": {
                        "repo": "acme/crlf-e2e",
                        "default_branch": "main",
                        "base_sha": crlf_head,
                        "tsf_toml": SHELFARR_TSF_TOML,
                        "extra_files": extra_r6,
                    }
                }
            }
        }))
        .unwrap();
    assert_eq!(
        missing_proj_resp["error"]["data"]["code"],
        json!("missing_project_entry"),
        "Round-6 P2-1: MCP onboarding.open_config_pr with v2 .tsf.toml and no project_entry MUST fail closed: {missing_proj_resp}"
    );
}

#[tokio::test]
async fn codex_r7_p2_1_p2_2_p2_6_mcp_git_blob_preview_live_platform_revalidation_and_multi_group_preflight() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state-r7");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("host.toml"), HOST_TOML_WITHOUT_TART_LINUX).unwrap();

    // Build a Git-backed repository with `.gitattributes` forcing `*.yml text eol=crlf`
    // AND a `[preflight]` section across TWO Check groups!
    let (bare_repo, _) = create_bare_shelfarr_repo(tmp.path());
    let work_git = tmp.path().join("r7-work");
    run_git(
        tmp.path(),
        &[
            "clone",
            &bare_repo.to_string_lossy(),
            &work_git.to_string_lossy(),
        ],
    );
    run_git(&work_git, &["config", "user.email", "tsf-test@example.com"]);
    run_git(&work_git, &["config", "user.name", "TSF Test"]);
    fs::write(work_git.join(".gitattributes"), "*.yml text eol=crlf\n").unwrap();
    run_git(&work_git, &["add", ".gitattributes"]);
    run_git(&work_git, &["commit", "-m", "enable eol=crlf on yml"]);
    run_git(&work_git, &["push", "origin", "main"]);
    let head_sha = run_git(&work_git, &["rev-parse", "HEAD"]);
    // Re-checkout worktree so `.github/workflows/ci.yml` on disk actually has CRLF bytes!
    run_git(&work_git, &["rm", "--cached", "-r", "."]);
    run_git(&work_git, &["reset", "--hard", "HEAD"]);
    let disk_ci_bytes = fs::read(work_git.join(".github/workflows/ci.yml")).unwrap();
    assert!(
        disk_ci_bytes.windows(2).any(|w| w == b"\r\n"),
        "precondition: checked-out worktree ci.yml MUST contain CRLF bytes under .gitattributes"
    );
    let expected_committed_blob_sha = sha256_hex(SHELFARR_CI_YML.as_bytes());
    assert_ne!(
        sha256_hex(&disk_ci_bytes),
        expected_committed_blob_sha,
        "precondition: worktree CRLF sha256 MUST differ from committed LF Git blob sha256"
    );

    let fake_docker = write_fake_docker_script(tmp.path());
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let inspector = Arc::new(
        LiveOnboardingInspector::default()
            .with_remote_url_override(bare_repo.to_string_lossy().to_string()),
    );
    let executor = Arc::new(LiveDisposableOnboardingDryRunExecutor {
        docker_bin: fake_docker.clone(),
        remote_url_override: Some(bare_repo.display().to_string()),
        ..Default::default()
    });
    let mock_rulesets = Arc::new(MockRulesetsPreview::new("tsf-main-r7"));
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
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1000,
        })
        .with_state_dir(state_dir.clone())
        .with_dry_run_check_verifier(Arc::new(
            HostOnboardingDryRunCheckVerifier::with_docker_bin_override(fake_docker.clone()),
        ))
        .with_onboarding_inspector(inspector)
        .with_onboarding_dry_run_executor(executor)
        .with_onboarding_capacity_admitter(Arc::new(
            tsf_bin::ui::LocalCapacityAdmissionGuard::new(
                tsf_policy::capacity::CapacityBudget::default(),
            ),
        ))
        .with_repo_head_verifier(Arc::new(ShelfarrStaticHeadVerifier {
            sha: head_sha.clone(),
            toml: SHELFARR_TSF_TOML.to_string(),
        }))
        .with_ruleset_reconciler(Arc::clone(&mock_rulesets) as Arc<dyn RulesetProtectionReconciler>),
    );
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );

    // Inspect pinned workspace snapshot.
    let (ins_status, _) = post_local_json(
        &router,
        "/local/v1/onboarding/inspect",
        &json!({ "repo": "acme/r7-suite" }),
    )
    .await;
    assert_eq!(ins_status, StatusCode::OK);

    // Candidate `.tsf.toml` with `[preflight]` AND TWO Check groups (`rust-and-web`, `playwright-e2e`)!
    let tsf_toml_with_preflight = format!(
        "{SHELFARR_TSF_TOML}\n[preflight]\ncommands = [\"test -f Cargo.toml\"]\n"
    );

    // 1. Round-7 P2-1: MCP `ci_migration_plan` against the Git-backed worktree (`work_git`,
    //    which has CRLF bytes on disk!) MUST read committed Git workflow blobs at `pinned_sha`
    //    and report the EXACT committed LF blob SHA-256!
    let (sess, att) = {
        let guard = ledger.lock().unwrap();
        guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("acme/r7-suite".into()),
                workitem_id: None,
                pinned_sha: Some(head_sha.clone()),
                harness: Some("codex".into()),
                adapter_mode: "agent_turn".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Round 7 test".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r7-suite-sess".into()),
                now_ms: 1_766_000_000_000,
            })
            .unwrap()
    };
    let turn = {
        let guard = ledger.lock().unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r7-t1".into(),
                prompt: "Plan and verify".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: 1_766_000_000_100,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &sess.session_id,
                &t.turn_id,
                "codex",
                None,
                "agent_turn",
                None,
                false,
                None,
                1_766_000_000_101,
            )
            .unwrap();
        t
    };
    let mcp_server = McpSessionServer::new(
        McpSessionContext::new(
            sess.session_id,
            SessionProfile::RepoOnboarding,
            "device:dev_local_uds",
        )
        .with_turn_id(&turn.turn_id)
        .with_repo("acme/r7-suite")
        .with_workspace_root(work_git.clone())
        .with_state_dir(state_dir.clone()),
        Arc::clone(&ledger),
    )
    .with_docker_bin_override(fake_docker.clone())
    .with_rulesets_preview_provider(
        Arc::clone(&mock_rulesets) as Arc<dyn OnboardingRulesetsPreviewProvider>,
    )
    .with_companion_repo_verifier(Arc::new(StaticLiveDefaultBranchVerifier {
        default_branch: "main".to_string(),
        head_sha: Some(head_sha.clone()),
    }));

    let plan_options = SharedOnboardingCiPlanOptions {
        publish_base_checks: Some(true),
        repo_default_branch: Some("main".to_string()),
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_verification_target_change: true,
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        ..SharedOnboardingCiPlanOptions::default()
    };
    let mcp_plan_resp = mcp_server
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 71,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_RUN_VALIDATION,
                "arguments": {
                    "target_kind": "ci_migration_plan",
                    "content": tsf_toml_with_preflight,
                    "options": plan_options,
                }
            }
        }))
        .unwrap();
    let mcp_plan_text = mcp_plan_resp["result"]["content"][0]["text"].as_str().unwrap();
    let mcp_plan_val: Value = serde_json::from_str(mcp_plan_text).unwrap();
    assert_eq!(mcp_plan_val["valid"], json!(true), "MCP plan failed: {mcp_plan_val}");
    let mcp_plan: CiMigrationPlan =
        serde_json::from_value(mcp_plan_val["ci_migration_plan"].clone()).unwrap();
    let mcp_ci_inv = mcp_plan
        .inventory
        .iter()
        .find(|i| i.path == ".github/workflows/ci.yml")
        .expect("ci.yml inventory");
    assert_eq!(
        mcp_ci_inv.blob_sha256, expected_committed_blob_sha,
        "Round-7 P2-1: MCP preview on Git-backed CRLF worktree MUST hash exact committed LF Git blob"
    );

    // 2. Round-7 P2-6: Multi-group dry-run with `[preflight]` MUST execute `[preflight]`
    //    independently inside BOTH `rust-and-web` AND `playwright-e2e`!
    let mut draft_proj = synthesize_draft_project_entry("acme", "r7-suite", 35);
    draft_proj.ci.publish_base_checks = true;
    let mut extra_r7 = BTreeMap::new();
    extra_r7.insert("AGENTS.md".to_string(), "# R7\n".to_string());
    let (dry_status, dry_body) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "acme/r7-suite",
            "base_sha": head_sha,
            "tsf_toml": tsf_toml_with_preflight,
            "extra_files": extra_r7,
            "project_entry": draft_proj,
            "ci_plan_options": plan_options,
        }),
    )
    .await;
    assert_eq!(dry_status, StatusCode::OK, "dry-run failed: {dry_body}");
    let dry_resp: OnboardingDryRunResponse = serde_json::from_value(dry_body).unwrap();
    assert!(dry_resp.passed);
    let preflight_names: Vec<&str> = dry_resp
        .check_results
        .iter()
        .filter(|r| r.kind == "preflight" && r.passed)
        .map(|r| r.name.as_str())
        .collect();
    assert!(
        preflight_names.iter().any(|n| n.starts_with("rust-and-web/")),
        "Round-7 P2-6: expected preflight result for group 1 ('rust-and-web'), got: {preflight_names:?}"
    );
    assert!(
        preflight_names.iter().any(|n| n.starts_with("playwright-e2e/")),
        "Round-7 P2-6: expected independent preflight result for group 2 ('playwright-e2e'), got: {preflight_names:?}"
    );

    // 3a. Round-7 P2-2 (unverified platform): Mutating `fake_docker` digest without updating
    //     `host.toml` makes `studio-linux-web` fail live verification -> verifier rejects fail-closed!
    let original_docker_script = fs::read_to_string(&fake_docker).unwrap();
    let drifted_docker_script = original_docker_script.replace(
        "sha256:2222222222222222222222222222222222222222222222222222222222222222",
        "sha256:9999999999999999999999999999999999999999999999999999999999999999",
    );
    fs::write(&fake_docker, drifted_docker_script).unwrap();

    let repo_cfg_r7 = tsf_policy::config::RepoConfig::from_toml_str(&tsf_toml_with_preflight).unwrap();
    let tsf_sha_r7 = sha256_hex(tsf_toml_with_preflight.as_bytes());
    let extra_sha_r7 = compute_extra_files_sha256(&extra_r7);
    let unverified_err = HostOnboardingDryRunCheckVerifier::with_docker_bin_override(
        fake_docker.clone(),
    )
    .verify_dry_run_checks_with_repo_context(
        &state_dir,
        "acme",
        "r7-suite",
        &head_sha,
        &tsf_sha_r7,
        &repo_cfg_r7,
        Some(&extra_sha_r7),
        Some(true),
        Some(&tsf_policy::identity::GitHostId::github()),
        Some("main"),
    )
    .expect_err("Round-7 P2-2: console verifier MUST reject unverified platform after dry-run");
    assert!(
        unverified_err.contains("no longer verified"),
        "Round-7 P2-2: expected unverified live platform error, got: {unverified_err}"
    );

    // 3b. Round-7 P2-2 (verified `image_revision` drift): Update `fake_docker`'s capability probe
    //     branch so `studio-linux-web` stays `verified = true` with identical `platform_revision`,
    //     but returns a drifted `image_revision` (`sha256:9999...`) -> BOTH console/wizard verifier
    //     AND MCP `onboarding.open_config_pr` MUST fail closed citing `image_revision` drift!
    let verified_drifted_docker_script = original_docker_script
        .replace(
            "sha256:2222222222222222222222222222222222222222222222222222222222222222",
            "sha256:9999999999999999999999999999999999999999999999999999999999999999",
        )
        .replace("*web*|sha256:2222*)", "*web*|sha256:9999*)");
    fs::write(&fake_docker, verified_drifted_docker_script).unwrap();

    let console_drift_err = HostOnboardingDryRunCheckVerifier::with_docker_bin_override(
        fake_docker.clone(),
    )
    .verify_dry_run_checks_with_repo_context(
        &state_dir,
        "acme",
        "r7-suite",
        &head_sha,
        &tsf_sha_r7,
        &repo_cfg_r7,
        Some(&extra_sha_r7),
        Some(true),
        Some(&tsf_policy::identity::GitHostId::github()),
        Some("main"),
    )
    .expect_err("Round-7 P2-2: console verifier MUST reject image_revision drift after dry-run");
    assert!(
        console_drift_err.contains("image_revision"),
        "Round-7 P2-2: expected image_revision drift error from console verifier, got: {console_drift_err}"
    );

    let mcp_drift_resp = mcp_server
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 72,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.open_config_pr",
                    "target": "acme/r7-suite@main",
                    "base_sha": head_sha,
                    "summary": "Must fail on live image_revision drift",
                    "canonical_payload": {
                        "repo": "acme/r7-suite",
                        "default_branch": "main",
                        "base_sha": head_sha,
                        "tsf_toml": tsf_toml_with_preflight,
                        "project_entry": draft_proj,
                        "extra_files": extra_r7,
                    }
                }
            }
        }))
        .unwrap();
    assert_eq!(
        mcp_drift_resp["error"]["data"]["code"],
        json!("dry_run_receipt_required"),
        "Round-7 P2-2: MCP onboarding.open_config_pr MUST fail closed on image_revision drift: {mcp_drift_resp}"
    );

    // Restoring `fake_docker` to the exact dry-run image_revision allows the identical MCP
    // `onboarding.open_config_pr` request to succeed cleanly!
    fs::write(&fake_docker, original_docker_script).unwrap();
    let mcp_restored_resp = mcp_server
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 73,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.open_config_pr",
                    "target": "acme/r7-suite@main",
                    "base_sha": head_sha,
                    "summary": "Succeeds once live image_revision matches dry-run receipt",
                    "canonical_payload": {
                        "repo": "acme/r7-suite",
                        "default_branch": "main",
                        "base_sha": head_sha,
                        "tsf_toml": tsf_toml_with_preflight,
                        "project_entry": draft_proj,
                        "extra_files": extra_r7,
                    }
                }
            }
        }))
        .unwrap();
    assert!(
        mcp_restored_resp.get("error").is_none()
            && mcp_restored_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap_or("")
                .contains("approval_id"),
        "Round-7 P2-2: restoring live image_revision MUST allow identical MCP open_config_pr to succeed: {mcp_restored_resp}"
    );

    // 4. Round-8 P2-2: MCP `ci_migration_plan` on a Git-backed workspace WITHOUT a ledger-pinned
    //    `pinned_sha` MUST fail closed (NEVER silently falling back to mutable `HEAD`)!
    let (unpinned_sess, unpinned_att) = {
        let guard = ledger.lock().unwrap();
        guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("acme/r7-suite".into()),
                workitem_id: None,
                pinned_sha: None,
                harness: Some("codex".into()),
                adapter_mode: "agent_turn".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Unpinned Git workspace test".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r8-p2-2-unpinned".into()),
                now_ms: 1_766_000_000_500,
            })
            .unwrap()
    };
    let unpinned_turn = {
        let guard = ledger.lock().unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: unpinned_sess.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r8-p2-2-t1".into(),
                prompt: "Plan without pinned_sha".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: unpinned_att.writer_revision,
                now_ms: 1_766_000_000_600,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &unpinned_sess.session_id,
                &t.turn_id,
                "codex",
                None,
                "agent_turn",
                None,
                false,
                None,
                1_766_000_000_601,
            )
            .unwrap();
        t
    };
    let unpinned_mcp = McpSessionServer::new(
        McpSessionContext::new(
            unpinned_sess.session_id,
            SessionProfile::RepoOnboarding,
            "device:dev_local_uds",
        )
        .with_turn_id(&unpinned_turn.turn_id)
        .with_repo("acme/r7-suite")
        .with_workspace_root(work_git.clone())
        .with_state_dir(state_dir.clone()),
        Arc::clone(&ledger),
    )
    .with_docker_bin_override(fake_docker.clone())
    .with_companion_repo_verifier(Arc::new(StaticLiveDefaultBranchVerifier {
        default_branch: "main".to_string(),
        head_sha: Some(head_sha.clone()),
    }));
    let unpinned_plan_resp = unpinned_mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 81,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_RUN_VALIDATION,
                "arguments": {
                    "target_kind": "ci_migration_plan",
                    "content": tsf_toml_with_preflight,
                    "options": plan_options,
                }
            }
        }))
        .unwrap();
    assert!(
        unpinned_plan_resp.to_string().contains("pinned_sha")
            || unpinned_plan_resp.to_string().contains("pinned_commit"),
        "Round-8 P2-2: Git-backed MCP ci_migration_plan without pinned_sha MUST fail closed, got: {unpinned_plan_resp}"
    );

    // 5. Round-8 P2-5: Provider-qualified `git_host` binding — a GitHub-issued v2 receipt MUST
    //    NOT authorize a reviewed Project whose primary repo binds `git_host = "forgejo-local"`!
    let forgejo_host = tsf_policy::identity::GitHostId::new("forgejo-local").unwrap();
    let wrong_host_err = HostOnboardingDryRunCheckVerifier::with_docker_bin_override(
        fake_docker.clone(),
    )
    .verify_dry_run_checks_with_repo_context(
        &state_dir,
        "acme",
        "r7-suite",
        &head_sha,
        &tsf_sha_r7,
        &repo_cfg_r7,
        Some(&extra_sha_r7),
        Some(true),
        Some(&forgejo_host),
        Some("main"),
    )
    .expect_err("Round-8 P2-5: GitHub receipt MUST fail closed against forgejo-local git_host");
    assert!(
        wrong_host_err.contains("git_host"),
        "Round-8 P2-5: expected git_host mismatch error, got: {wrong_host_err}"
    );
    let mut forgejo_proj = draft_proj.clone();
    forgejo_proj.repos[0].git_host = Some("forgejo-local".to_string());
    let mcp_wrong_host = mcp_server
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 82,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.open_config_pr",
                    "target": "acme/r7-suite@main",
                    "base_sha": head_sha,
                    "summary": "Cross-git-host receipt must fail",
                    "canonical_payload": {
                        "repo": "acme/r7-suite",
                        "default_branch": "main",
                        "base_sha": head_sha,
                        "tsf_toml": tsf_toml_with_preflight,
                        "project_entry": forgejo_proj,
                        "extra_files": extra_r7,
                    }
                }
            }
        }))
        .unwrap();
    assert_eq!(
        mcp_wrong_host["error"]["data"]["code"],
        json!("invalid_project_entry"),
        "Round-8 P2-5 & Round-24 Standards P1-1: MCP open_config_pr MUST reject non-GitHub git_host immediately before receipt/schema selection: {mcp_wrong_host}"
    );

    // 6. Round-8 P2-4: Dropping `studio-linux` capacity budget below required `heavy` memory
    //    (16384 MiB -> 1024 MiB) in `host.toml` AFTER dry-run MUST fail closed in BOTH console
    //    verifier AND MCP `onboarding.open_config_pr` via full `resolve_execution_plan`!
    let shrunk_host_toml = HOST_TOML_WITHOUT_TART_LINUX.replace("memory_mib = 49152", "memory_mib = 1024");
    fs::write(state_dir.join("host.toml"), shrunk_host_toml).unwrap();
    let cap_err = HostOnboardingDryRunCheckVerifier::with_docker_bin_override(fake_docker.clone())
        .verify_dry_run_checks_with_repo_context(
            &state_dir,
            "acme",
            "r7-suite",
            &head_sha,
            &tsf_sha_r7,
            &repo_cfg_r7,
            Some(&extra_sha_r7),
            Some(true),
            Some(&tsf_policy::identity::GitHostId::github()),
            Some("main"),
        )
        .expect_err("Round-8 P2-4: shrunk capacity budget MUST fail closed via resolve_execution_plan");
    assert!(
        cap_err.contains("execution plan resolution failed"),
        "Round-8 P2-4: expected resolve_execution_plan failure on shrunk capacity, got: {cap_err}"
    );
    let mcp_shrunk_cap = mcp_server
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 83,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.open_config_pr",
                    "target": "acme/r7-suite@main",
                    "base_sha": head_sha,
                    "summary": "Shrunk capacity budget must fail",
                    "canonical_payload": {
                        "repo": "acme/r7-suite",
                        "default_branch": "main",
                        "base_sha": head_sha,
                        "tsf_toml": tsf_toml_with_preflight,
                        "project_entry": draft_proj,
                        "extra_files": extra_r7,
                    }
                }
            }
        }))
        .unwrap();
    assert_eq!(
        mcp_shrunk_cap["error"]["data"]["code"],
        json!("dry_run_receipt_required"),
        "Round-8 P2-4: MCP open_config_pr MUST fail closed when live capacity budget drops below required memory: {mcp_shrunk_cap}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn codex_r9_p1_1_p2_1_p2_2_p2_3_shared_onboarding_regressions() {
    use tsf_adapters::onboarding_receipt::{
        VerifyOnboardingDryRunReceiptParams, empty_onboarding_extra_files_sha256,
        verify_onboarding_dry_run_receipt_shared,
    };
    use tsf_bin::ui::console_routes::{
        OnboardingDryRunCheckReceipt, write_onboarding_dry_run_check_receipt,
    };
    use tsf_bin::ui::{
        compute_wizard_onboarding_ci_migration_plan_with_commit,
        verify_wizard_onboarding_enrollment_v2,
    };
    use tsf_policy::ci_migration::CiMigrationOperatorAcknowledgments;
    use tsf_policy::config::RepoConfig;
    use tsf_policy::identity::GitHostId;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    // 1. Round-9 P1-1: Legacy v1 receipt (no v2 sidecar, empty overlay, publish_base_checks=false)
    //    MUST fail closed when `expected_git_host` is non-GitHub (e.g. `forgejo-local`), while
    //    remaining valid for `GitHostId::github()`!
    let legacy_sha = "cccccccccccccccccccccccccccccccccccccccc";
    let legacy_v1_toml = r#"version = 1
[git]
base_branch = "main"
branch_prefix = "tsf/"
[runner]
pool = "linux-standard"
timeout_minutes = 15
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "cargo test"
"#;
    let legacy_v1_cfg = RepoConfig::from_toml_str(legacy_v1_toml).unwrap();
    let legacy_v1_sha = sha256_hex(legacy_v1_toml.as_bytes());
    let empty_overlay = empty_onboarding_extra_files_sha256();
    write_onboarding_dry_run_check_receipt(
        &state_dir,
        &OnboardingDryRunCheckReceipt {
            repo: "acme/legacy-r9".to_string(),
            base_sha: legacy_sha.to_string(),
            repo_toml_sha256: legacy_v1_sha.clone(),
            pool: "linux-standard".to_string(),
            runner_isolation: "disposable_runner".to_string(),
            preflight_passed: true,
            checks_passed: true,
            passed_checks: vec!["unit".to_string()],
            completed_at_ms: tsf_adapters::time::current_unix_ms(),
            attempt_generation: 0,
            requires_v2_receipt: false,
        },
    )
    .unwrap();
    let forgejo_host = GitHostId::new("forgejo-local").unwrap();
    let github_host = GitHostId::github();
    let cross_host_err =
        verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
            state_dir: &state_dir,
            owner: "acme",
            repo: "legacy-r9",
            expected_base_sha: legacy_sha,
            expected_tsf_toml_sha256: &legacy_v1_sha,
            repo_cfg: &legacy_v1_cfg,
            expected_extra_files_sha256: Some(&empty_overlay),
            expected_publish_base_checks: Some(false),
            expected_plan: None,
            pinned_workspace_root: None,
            live_host_platforms: None,
            live_capacity_groups: None,
            live_host_probe: None,
            expected_git_host: Some(&forgejo_host),
            expected_repo_default_branch: None,
            live_default_branch_probe: None,
        })
        .expect_err("Round-9 P1-1: legacy v1 receipt MUST fail closed for non-GitHub git_host");
    assert!(
        cross_host_err.contains("GitHub-only") || cross_host_err.contains("git_host"),
        "Round-9 P1-1: expected GitHub-only/git_host rejection, got: {cross_host_err}"
    );
    assert!(
        verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
            state_dir: &state_dir,
            owner: "acme",
            repo: "legacy-r9",
            expected_base_sha: legacy_sha,
            expected_tsf_toml_sha256: &legacy_v1_sha,
            repo_cfg: &legacy_v1_cfg,
            expected_extra_files_sha256: Some(&empty_overlay),
            expected_publish_base_checks: Some(false),
            expected_plan: None,
            pinned_workspace_root: None,
            live_host_platforms: None,
            live_capacity_groups: None,
            live_host_probe: None,
            expected_git_host: Some(&github_host),
            expected_repo_default_branch: None,
            live_default_branch_probe: None,
        })
        .is_ok(),
        "Round-9 P1-1: legacy v1 receipt MUST remain valid for GitHostId::github()"
    );

    // 2. Round-9 P2-1 + P2-2 + P2-3: Seed a real bare + working Git repo with `.gitattributes`
    //    (`*.yml text eol=crlf`), inspect it into `<state_dir>/onboarding-workspaces/...`, run
    //    dry-run, and verify:
    //    - P2-1: Git-backed wizard planning (`compute_wizard_onboarding_ci_migration_plan_with_commit`)
    //      AND `verify_wizard_onboarding_enrollment_v2` BOTH succeed against the Git checkout!
    //    - P2-2: Non-Git `workspace_root` with stale workflows NEVER shadows the session's pinned
    //      inspection snapshot, and when pinned snapshot is absent for a pinned session it fails closed!
    //    - P2-3: Verifying a persisted v2 receipt with `live_host_platforms: None` AND
    //      `live_host_probe: None` FAILS CLOSED (and with `live_host_probe: Some(...)` invokes the probe)!
    fs::write(state_dir.join("host.toml"), HOST_TOML_WITHOUT_TART_LINUX).unwrap();
    let fake_docker = write_fake_docker_script(tmp.path());
    let bare_repo = tmp.path().join("r9-repo.git");
    let work_git = tmp.path().join("r9-work");
    let run_git = |cwd: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(cwd)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run_git(tmp.path(), &["init", "--bare", bare_repo.to_str().unwrap()]);
    run_git(
        tmp.path(),
        &["clone", bare_repo.to_str().unwrap(), work_git.to_str().unwrap()],
    );
    run_git(&work_git, &["checkout", "-b", "main"]);
    run_git(&work_git, &["config", "user.email", "tsf-test@example.com"]);
    run_git(&work_git, &["config", "user.name", "TSF Test"]);
    fs::write(work_git.join(".gitattributes"), "*.yml text eol=crlf\n").unwrap();
    fs::create_dir_all(work_git.join(".github/workflows")).unwrap();
    let wf_lf = "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n";
    fs::write(work_git.join(".github/workflows/ci.yml"), wf_lf).unwrap();
    run_git(&work_git, &["add", "."]);
    run_git(&work_git, &["commit", "-m", "initial commit"]);
    run_git(&work_git, &["push", "-u", "origin", "main"]);
    let head_sha = run_git(&work_git, &["rev-parse", "HEAD"]);
    // Re-checkout so working tree has CRLF while committed blob has LF.
    run_git(&work_git, &["rm", "--cached", "-r", "."]);
    run_git(&work_git, &["reset", "--hard", "HEAD"]);

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let inspector = Arc::new(
        LiveOnboardingInspector::default()
            .with_remote_url_override(bare_repo.display().to_string()),
    );
    let executor = Arc::new(LiveDisposableOnboardingDryRunExecutor {
        docker_bin: fake_docker.clone(),
        remote_url_override: Some(bare_repo.display().to_string()),
        ..Default::default()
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
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1000,
        })
        .with_state_dir(state_dir.clone())
        .with_dry_run_check_verifier(Arc::new(
            HostOnboardingDryRunCheckVerifier::with_docker_bin_override(fake_docker.clone()),
        ))
        .with_onboarding_inspector(inspector)
        .with_onboarding_dry_run_executor(executor)
        .with_onboarding_capacity_admitter(Arc::new(
            tsf_bin::ui::LocalCapacityAdmissionGuard::new(
                tsf_policy::capacity::CapacityBudget::default(),
            ),
        )),
    );
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let (ins_status, ins_body) = post_local_json(
        &router,
        "/local/v1/onboarding/inspect",
        &json!({ "repo": "acme/r9-git" }),
    )
    .await;
    assert_eq!(ins_status, StatusCode::OK, "inspect failed: {ins_body}");
    assert_eq!(ins_body["pinned_sha"], json!(head_sha));

    let r9_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 20
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [
  { name = "test", tier = "hermetic", cmd = "cargo test" },
]
"#;
    let r9_cfg = RepoConfig::from_toml_str(r9_toml).unwrap();
    let r9_toml_sha = sha256_hex(r9_toml.as_bytes());
    let plan_opts = SharedOnboardingCiPlanOptions {
        publish_base_checks: Some(false),
        repo_default_branch: Some("main".to_string()),
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_verification_target_change: true,
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let host_ctx = inspect_host_platforms_for_onboarding(
        Some(&state_dir),
        Some(fake_docker.clone()),
        None,
        None,
    )
    .await
    .unwrap();

    // Run real dry-run via local helper so atomic v1+v2+plan bundle is published.
    let (dry_status, dry_body) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "acme/r9-git",
            "base_sha": head_sha,
            "tsf_toml": r9_toml,
            "extra_files": {},
            "ci_plan_options": {
                "publish_base_checks": false,
                "acknowledgments": {
                    "acknowledge_architecture_change": true,
                    "acknowledge_verification_target_change": true,
                    "acknowledge_pr_base_branch_scope": true,
                }
            }
        }),
    )
    .await;
    assert_eq!(dry_status, StatusCode::OK, "dry-run failed: {dry_body}");

    // P2-1: Git-backed wizard planning & verification BOTH succeed with explicit pinned commit!
    let git_wizard_plan = compute_wizard_onboarding_ci_migration_plan_with_commit(
        Some(&state_dir),
        Some("acme/r9-git"),
        &work_git,
        Some(&head_sha),
        r9_toml,
        &host_ctx,
        &plan_opts,
    )
    .expect("Round-9 P2-1: Git-backed wizard planner MUST succeed with explicit pinned commit");
    assert_eq!(
        git_wizard_plan.inventory[0].blob_sha256,
        sha256_hex(wf_lf.as_bytes()),
        "Round-9 P2-1: Git-backed wizard planner MUST hash committed LF blob bytes"
    );
    let (verified_plan, verified_receipt) = verify_wizard_onboarding_enrollment_v2(
        &state_dir,
        &work_git,
        "acme",
        "r9-git",
        &head_sha,
        r9_toml,
        Some(&empty_overlay),
        &host_ctx,
        &plan_opts,
    )
    .expect("Round-9 P2-1: Git-backed verify_wizard_onboarding_enrollment_v2 MUST succeed");
    assert_eq!(verified_plan, git_wizard_plan);
    assert_eq!(verified_receipt.base_sha, head_sha);

    // P2-3: Calling `verify_onboarding_dry_run_receipt_shared` directly on a persisted v2 receipt
    // with `live_host_platforms: None` AND `live_host_probe: None` MUST fail closed!
    let no_live_err =
        verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
            state_dir: &state_dir,
            owner: "acme",
            repo: "r9-git",
            expected_base_sha: &head_sha,
            expected_tsf_toml_sha256: &r9_toml_sha,
            repo_cfg: &r9_cfg,
            expected_extra_files_sha256: Some(&empty_overlay),
            expected_publish_base_checks: Some(false),
            expected_plan: Some(&git_wizard_plan),
            pinned_workspace_root: Some(&work_git),
            live_host_platforms: None,
            live_capacity_groups: None,
            live_host_probe: None,
            expected_git_host: Some(&github_host),
            expected_repo_default_branch: Some("main"),
            live_default_branch_probe: None,
        })
        .expect_err("Round-9 P2-3: v2 verification without live platforms or probe MUST fail closed");
    assert!(
        no_live_err.contains("live host Execution platform revalidation"),
        "Round-9 P2-3: expected live platform revalidation error, got: {no_live_err}"
    );
    let probe_called = std::sync::atomic::AtomicBool::new(false);
    let probe_fn = || -> Result<tsf_adapters::onboarding_receipt::LiveHostPlatformsAndBudgets, String> {
        probe_called.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok((host_ctx.platforms.clone(), Some(host_ctx.capacity_groups.clone())))
    };
    verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
        state_dir: &state_dir,
        owner: "acme",
        repo: "r9-git",
        expected_base_sha: &head_sha,
        expected_tsf_toml_sha256: &r9_toml_sha,
        repo_cfg: &r9_cfg,
        expected_extra_files_sha256: Some(&empty_overlay),
        expected_publish_base_checks: Some(false),
        expected_plan: Some(&git_wizard_plan),
        pinned_workspace_root: Some(&work_git),
        live_host_platforms: None,
        live_capacity_groups: None,
        live_host_probe: Some(&probe_fn),
        expected_git_host: Some(&github_host),
        expected_repo_default_branch: Some("main"),
        live_default_branch_probe: None,
    })
    .expect("Round-9 P2-3: deferred live_host_probe invoked under receipt lock MUST succeed");
    assert!(
        probe_called.load(std::sync::atomic::Ordering::SeqCst),
        "Round-9 P2-3: deferred live_host_probe MUST be invoked when verifying a v2 receipt"
    );

    // P2-2: Non-Git `workspace_root` containing unrelated workflows MUST NEVER shadow the session's
    // pinned inspection snapshot, and when pinned snapshot is absent MUST fail closed!
    let decoy_dir = tmp.path().join("decoy-non-git");
    fs::create_dir_all(decoy_dir.join(".github/workflows")).unwrap();
    fs::write(
        decoy_dir.join(".github/workflows/ci.yml"),
        "name: Decoy\non: push\njobs:\n  decoy:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo decoy\n",
    )
    .unwrap();

    let ledger = Arc::new(std::sync::Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let (sess_pinned, turn_pinned) = {
        let guard = ledger.lock().unwrap();
        let (s, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("acme/r9-git".into()),
                workitem_id: None,
                pinned_sha: Some(head_sha.clone()),
                harness: Some("codex".into()),
                adapter_mode: "agent_turn".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Pinned non-git workspace test".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r9-p2-2-pinned".into()),
                now_ms: 1_766_000_000_000,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r9-p2-2-turn-1".into(),
                prompt: "Plan".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: 1_766_000_000_100,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &s.session_id,
                &t.turn_id,
                "codex",
                None,
                "agent_turn",
                None,
                false,
                None,
                1_766_000_000_101,
            )
            .unwrap();
        (s, t)
    };
    let mcp_with_decoy = McpSessionServer::new(
        McpSessionContext::new(
            sess_pinned.session_id.clone(),
            SessionProfile::RepoOnboarding,
            "device:dev_local_uds",
        )
        .with_turn_id(&turn_pinned.turn_id)
        .with_repo("acme/r9-git")
        .with_workspace_root(decoy_dir.clone())
        .with_state_dir(state_dir.clone()),
        Arc::clone(&ledger),
    )
    .with_docker_bin_override(fake_docker.clone())
    .with_companion_repo_verifier(Arc::new(StaticLiveDefaultBranchVerifier {
        default_branch: "main".to_string(),
        head_sha: Some(head_sha.clone()),
    }));
    let mcp_plan_resp = mcp_with_decoy
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 91,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_RUN_VALIDATION,
                "arguments": {
                    "target_kind": "ci_migration_plan",
                    "content": r9_toml,
                    "options": plan_opts,
                }
            }
        }))
        .unwrap();
    let mcp_plan_text = mcp_plan_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("Round-9 P2-2: expected MCP plan JSON using pinned snapshot, not decoy dir");
    let mcp_plan_val: serde_json::Value = serde_json::from_str(mcp_plan_text).unwrap();
    assert_eq!(mcp_plan_val["valid"], json!(true), "MCP plan failed: {mcp_plan_val}");
    let mcp_plan: tsf_policy::ci_migration::CiMigrationPlan =
        serde_json::from_value(mcp_plan_val["ci_migration_plan"].clone()).unwrap();
    assert_eq!(
        mcp_plan.inventory[0].jobs,
        vec!["unit".to_string()],
        "Round-9 P2-2: MCP MUST ignore unrelated non-Git workspace_root and use pinned snapshot"
    );
    assert_eq!(
        mcp_plan.coverage_matrix_sha256, git_wizard_plan.coverage_matrix_sha256,
        "Round-9 P2-2: MCP pinned snapshot plan MUST match Git-backed wizard plan byte-for-byte"
    );

    // Now test a pinned session whose pinned snapshot does NOT exist on disk, pointing at `decoy_dir`:
    // MUST fail closed (`workspace_not_pinned`) instead of inspecting `decoy_dir`!
    let (sess_missing_snap, turn_missing_snap) = {
        let guard = ledger.lock().unwrap();
        let (s, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("acme/r9-git".into()),
                workitem_id: None,
                pinned_sha: Some("dddddddddddddddddddddddddddddddddddddddd".into()),
                harness: Some("codex".into()),
                adapter_mode: "agent_turn".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Missing snapshot non-git workspace test".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r9-p2-2-missing-snap".into()),
                now_ms: 1_766_000_000_200,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r9-p2-2-turn-2".into(),
                prompt: "Plan missing snap".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: 1_766_000_000_300,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &s.session_id,
                &t.turn_id,
                "codex",
                None,
                "agent_turn",
                None,
                false,
                None,
                1_766_000_000_301,
            )
            .unwrap();
        (s, t)
    };
    let mcp_missing_snap = McpSessionServer::new(
        McpSessionContext::new(
            sess_missing_snap.session_id.clone(),
            SessionProfile::RepoOnboarding,
            "device:dev_local_uds",
        )
        .with_turn_id(&turn_missing_snap.turn_id)
        .with_repo("acme/r9-git")
        .with_workspace_root(decoy_dir)
        .with_state_dir(state_dir),
        Arc::clone(&ledger),
    )
    .with_docker_bin_override(fake_docker);
    let missing_snap_resp = mcp_missing_snap
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 92,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_RUN_VALIDATION,
                "arguments": {
                    "target_kind": "ci_migration_plan",
                    "content": r9_toml,
                }
            }
        }))
        .unwrap();
    let missing_snap_text = missing_snap_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("expected validation response text");
    let missing_snap_val: serde_json::Value = serde_json::from_str(missing_snap_text).unwrap();
    assert_eq!(
        missing_snap_val["valid"],
        json!(false),
        "Round-9 P2-2: pinned session with missing snapshot and non-Git workspace MUST fail closed: {missing_snap_val}"
    );
    assert!(
        missing_snap_val["errors"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|e| e
                .as_str()
                .is_some_and(|s| s.contains("pinned inspection snapshot"))),
        "Round-9 P2-2: expected pinned inspection snapshot error, got: {missing_snap_val}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn codex_r10_p2_1_to_p2_4_shared_onboarding_regressions() {
    use tsf_bin::ui::compute_wizard_onboarding_ci_migration_plan_with_commit;
    use tsf_bin::ui::console_routes::{
        OnboardingRepoHeadVerifier, VerifiedRepoHead,
    };

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("host.toml"), HOST_TOML_WITHOUT_TART_LINUX).unwrap();
    let fake_docker = write_fake_docker_script(tmp.path());

    // Seed a real Git repo with `.github/workflows/ci.yml` AND `.tsf.toml` at `head_sha`.
    let bare_repo = tmp.path().join("r10-repo.git");
    let work_git = tmp.path().join("r10-work");
    let run_git = |cwd: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(cwd)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run_git(tmp.path(), &["init", "--bare", bare_repo.to_str().unwrap()]);
    run_git(
        tmp.path(),
        &["clone", bare_repo.to_str().unwrap(), work_git.to_str().unwrap()],
    );
    run_git(&work_git, &["checkout", "-b", "main"]);
    run_git(&work_git, &["config", "user.email", "tsf-test@example.com"]);
    run_git(&work_git, &["config", "user.name", "TSF Test"]);
    let r10_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 20
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [
  { name = "test", tier = "hermetic", cmd = "cargo test" },
]
"#;
    fs::write(work_git.join(".tsf.toml"), r10_toml).unwrap();
    fs::create_dir_all(work_git.join(".github/workflows")).unwrap();
    fs::write(
        work_git.join(".github/workflows/ci.yml"),
        "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    run_git(&work_git, &["add", "."]);
    run_git(&work_git, &["commit", "-m", "initial commit"]);
    run_git(&work_git, &["push", "-u", "origin", "main"]);
    let head_sha = run_git(&work_git, &["rev-parse", "HEAD"]);

    let host_ctx = inspect_host_platforms_for_onboarding(
        Some(&state_dir),
        Some(fake_docker.clone()),
        None,
        None,
    )
    .await
    .unwrap();

    // 1. Round-10 P2-1: Wizard planner MUST reject mutable Git refs like `"HEAD"` or `"main"`!
    for bad_ref in ["HEAD", "main"] {
        let err = compute_wizard_onboarding_ci_migration_plan_with_commit(
            Some(&state_dir),
            Some("acme/r10-canon"),
            &work_git,
            Some(bad_ref),
            r10_toml,
            &host_ctx,
            &SharedOnboardingCiPlanOptions::default(),
        )
        .expect_err("Round-10 P2-1: mutable git ref MUST fail closed in wizard planner");
        assert!(
            err.contains("40-hex"),
            "Round-10 P2-1: expected 40-hex SHA rejection for '{bad_ref}', got: {err}"
        );
    }

    // 2. Round-10 P2-2: Unpinned `repo_onboarding` MCP session (`pinned_sha: None`) pointing at a
    //    non-Git directory MUST fail closed on `ci_migration_plan`!
    let unpinned_dir = tmp.path().join("unpinned-non-git");
    fs::create_dir_all(unpinned_dir.join(".github/workflows")).unwrap();
    fs::write(
        unpinned_dir.join(".github/workflows/ci.yml"),
        "name: Unpinned\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo test\n",
    )
    .unwrap();
    fs::write(unpinned_dir.join(".tsf.toml"), r10_toml).unwrap();

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let (unpinned_sess, unpinned_turn) = {
        let guard = ledger.lock().unwrap();
        let (s, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("acme/r10-canon".into()),
                workitem_id: None,
                pinned_sha: None,
                harness: Some("codex".into()),
                adapter_mode: "agent_turn".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Unpinned non-git session".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r10-p2-2-unpinned".into()),
                now_ms: 1_766_000_000_000,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r10-p2-2-turn".into(),
                prompt: "Plan unpinned".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: 1_766_000_000_100,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &s.session_id,
                &t.turn_id,
                "codex",
                None,
                "agent_turn",
                None,
                false,
                None,
                1_766_000_000_101,
            )
            .unwrap();
        (s, t)
    };
    let unpinned_mcp = McpSessionServer::new(
        McpSessionContext::new(
            unpinned_sess.session_id,
            SessionProfile::RepoOnboarding,
            "device:dev_local_uds",
        )
        .with_turn_id(&unpinned_turn.turn_id)
        .with_repo("acme/r10-canon")
        .with_workspace_root(unpinned_dir.clone())
        .with_state_dir(state_dir.clone()),
        Arc::clone(&ledger),
    )
    .with_docker_bin_override(fake_docker.clone())
    .with_companion_repo_verifier(Arc::new(StaticLiveDefaultBranchVerifier {
        default_branch: "main".to_string(),
        head_sha: Some(head_sha.clone()),
    }));
    let unpinned_plan_resp = unpinned_mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_RUN_VALIDATION,
                "arguments": {
                    "target_kind": "ci_migration_plan",
                    "content": r10_toml,
                }
            }
        }))
        .unwrap();
    let unpinned_text = unpinned_plan_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("expected validation response");
    let unpinned_val: Value = serde_json::from_str(unpinned_text).unwrap();
    assert_eq!(
        unpinned_val["valid"],
        json!(false),
        "Round-10 P2-2: unpinned non-Git repo_onboarding preview MUST fail closed: {unpinned_val}"
    );
    assert!(
        unpinned_val["errors"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|e| e.as_str().is_some_and(|s| s.contains("pinned_sha"))),
        "Round-10 P2-2: expected pinned_sha error, got: {unpinned_val}"
    );

    // 3. Round-10 P2-3 & P2-4: Canonical Phase 4 `ProjectEntry` using `repository = "acme/r10-canon"`
    //    (with empty legacy `owner` and `name` fields!) MUST succeed in BOTH console wizard
    //    validation/enrollment AND MCP `onboarding.enroll`, AND MCP `onboarding.enroll` MUST reject
    //    an unpinned non-Git `workspace_root` when no pinned snapshot exists!
    struct StaticHeadVerifier {
        sha: String,
        toml: String,
    }
    impl OnboardingRepoHeadVerifier for StaticHeadVerifier {
        fn verify_live_head_and_tsf_toml<'a>(
            &'a self,
            owner: &'a str,
            repo: &'a str,
            expected_base_sha: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<VerifiedRepoHead, String>> + Send + 'a>,
        > {
            let sha = self.sha.clone();
            let toml = self.toml.clone();
            let owner = owner.to_string();
            let repo = repo.to_string();
            let expected = expected_base_sha.to_string();
            Box::pin(async move {
                assert_eq!(
                    (owner.as_str(), repo.as_str()),
                    ("acme", "r10-canon"),
                    "Round-10 P2-3: MUST resolve canonical repository='acme/r10-canon' into ('acme','r10-canon')"
                );
                assert_eq!(expected, sha);
                Ok(VerifiedRepoHead {
                    default_branch: "main".into(),
                    head_sha: sha,
                    tsf_toml_sha256: sha256_hex(toml.as_bytes()),
                    tsf_toml_raw: toml,
                })
            })
        }
    }

    let inspector = Arc::new(
        LiveOnboardingInspector::default()
            .with_remote_url_override(bare_repo.display().to_string()),
    );
    let executor = Arc::new(LiveDisposableOnboardingDryRunExecutor {
        docker_bin: fake_docker.clone(),
        remote_url_override: Some(bare_repo.display().to_string()),
        ..Default::default()
    });
    let mock_rulesets = Arc::new(MockRulesetsPreview::new("tsf-main-r10"));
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
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1000,
        })
        .with_state_dir(state_dir.clone())
        .with_dry_run_check_verifier(Arc::new(
            HostOnboardingDryRunCheckVerifier::with_docker_bin_override(fake_docker.clone()),
        ))
        .with_onboarding_inspector(inspector)
        .with_onboarding_dry_run_executor(executor)
        .with_onboarding_capacity_admitter(Arc::new(
            tsf_bin::ui::LocalCapacityAdmissionGuard::new(
                tsf_policy::capacity::CapacityBudget::default(),
            ),
        ))
        .with_repo_head_verifier(Arc::new(StaticHeadVerifier {
            sha: head_sha.clone(),
            toml: r10_toml.to_string(),
        }))
        .with_ruleset_reconciler(Arc::clone(&mock_rulesets) as Arc<dyn RulesetProtectionReconciler>),
    );
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );

    // Run dry-run WITHOUT inspecting first so no pinned snapshot exists yet -> test P2-4 first!
    let (dry_status, dry_body) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "acme/r10-canon",
            "base_sha": head_sha,
            "tsf_toml": r10_toml,
            "extra_files": {},
            "ci_plan_options": {
                "publish_base_checks": false,
                "acknowledgments": {
                    "acknowledge_architecture_change": true,
                    "acknowledge_verification_target_change": true,
                    "acknowledge_pr_base_branch_scope": true,
                }
            }
        }),
    )
    .await;
    assert_eq!(dry_status, StatusCode::OK, "dry-run failed: {dry_body}");

    // Canonical Phase 4 ProjectEntry using `repository = "acme/r10-canon"` (empty legacy `owner`/`name`!).
    let canonical_project_entry: tsf_policy::config::ProjectEntry = toml::from_str(
        r#"
project_id = "r10-canon"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[repos]]
git_host = "github"
repository = "acme/r10-canon"
role = "primary"
"#,
    )
    .unwrap();
    assert!(canonical_project_entry.repos[0].owner.is_empty());
    assert!(canonical_project_entry.repos[0].name.is_empty());
    assert_eq!(
        canonical_project_entry.repos[0].effective_owner_and_name(),
        Some(("acme", "r10-canon"))
    );

    // P2-4: Before pinned snapshot exists, MCP `onboarding.enroll` pointing at non-Git `unpinned_dir`
    // (even though `unpinned_dir/.tsf.toml` exists!) MUST fail closed (`missing_tsf_toml`) instead
    // of falling back to an unpinned non-Git directory!
    let (enroll_sess, enroll_turn) = {
        let guard = ledger.lock().unwrap();
        let (s, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("acme/r10-canon".into()),
                workitem_id: None,
                pinned_sha: Some(head_sha.clone()),
                harness: Some("codex".into()),
                adapter_mode: "agent_turn".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Canonical Phase 4 enroll".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r10-p2-3-enroll".into()),
                now_ms: 1_766_000_000_200,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r10-p2-3-turn".into(),
                prompt: "Enroll canonical".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: 1_766_000_000_300,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &s.session_id,
                &t.turn_id,
                "codex",
                None,
                "agent_turn",
                None,
                false,
                None,
                1_766_000_000_301,
            )
            .unwrap();
        (s, t)
    };
    let enroll_mcp = McpSessionServer::new(
        McpSessionContext::new(
            enroll_sess.session_id.clone(),
            SessionProfile::RepoOnboarding,
            "device:dev_local_uds",
        )
        .with_turn_id(&enroll_turn.turn_id)
        .with_repo("acme/r10-canon")
        .with_workspace_root(unpinned_dir)
        .with_state_dir(state_dir.clone()),
        Arc::clone(&ledger),
    )
    .with_docker_bin_override(fake_docker.clone())
    .with_rulesets_preview_provider(
        Arc::clone(&mock_rulesets) as Arc<dyn OnboardingRulesetsPreviewProvider>,
    )
    .with_companion_repo_verifier(Arc::new(StaticLiveDefaultBranchVerifier {
        default_branch: "main".to_string(),
        head_sha: Some(head_sha.clone()),
    }));
    let unpinned_enroll_resp = enroll_mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.enroll",
                    "target": "r10-canon:acme/r10-canon",
                    "base_sha": head_sha,
                    "summary": "Unpinned non-git enroll must fail",
                    "canonical_payload": canonical_project_entry,
                }
            }
        }))
        .unwrap();
    assert_eq!(
        unpinned_enroll_resp["error"]["data"]["code"],
        json!("workspace_not_pinned"),
        "Round-10 P2-4 & Round-11 P2-1: onboarding.enroll MUST propagate workspace_not_pinned instead of falling back to an unpinned non-Git workspace: {unpinned_enroll_resp}"
    );

    // Now inspect to create the pinned snapshot at `head_sha`!
    let (ins_status, ins_body) = post_local_json(
        &router,
        "/local/v1/onboarding/inspect",
        &json!({ "repo": "acme/r10-canon" }),
    )
    .await;
    assert_eq!(ins_status, StatusCode::OK, "inspect failed: {ins_body}");

    // P2-3: BOTH MCP `onboarding.enroll` AND console wizard `POST /local/v1/onboarding/enroll`
    // MUST succeed with canonical Phase 4 `repository = "acme/r10-canon"`!
    let mcp_enroll_ok = enroll_mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.enroll",
                    "target": "r10-canon:acme/r10-canon",
                    "base_sha": head_sha,
                    "summary": "Canonical Phase 4 enroll via MCP",
                    "canonical_payload": canonical_project_entry,
                }
            }
        }))
        .unwrap();
    assert!(
        mcp_enroll_ok["error"].is_null(),
        "Round-10 P2-3: MCP onboarding.enroll MUST succeed with canonical repository='acme/r10-canon': {mcp_enroll_ok}"
    );

    let (wiz_enroll_status, wiz_enroll_body) = post_local_json(
        &router,
        "/local/v1/onboarding/enroll",
        &json!({
            "repo": "acme/r10-canon",
            "project_entry": canonical_project_entry,
            "enrolled_base_sha": head_sha,
        }),
    )
    .await;
    assert_eq!(
        wiz_enroll_status,
        StatusCode::OK,
        "Round-10 P2-3: console wizard onboarding/enroll MUST succeed with canonical repository='acme/r10-canon': {wiz_enroll_body}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn codex_r11_p1_1_p2_1_p2_2_shared_onboarding_regressions() {
    use tsf_adapters::mcp_session::DefaultOnboardingRulesetsPreviewProvider;
    use tsf_bin::ui::console_routes::{
        OnboardingRepoHeadVerifier, VerifiedRepoHead, preview_onboarding_rulesets,
    };

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("host.toml"), HOST_TOML_WITHOUT_TART_LINUX).unwrap();
    let fake_docker = write_fake_docker_script(tmp.path());

    // Seed a real Git repo with 2 commits:
    // - Commit 1 (`sha_v1`): `.tsf.toml` (v2) + `.github/workflows/ci.yml`
    // - Commit 2 (`sha_v2`): mutated `.tsf.toml` (`timeout_minutes = 30`)
    // Plus dirty working-tree modification (`timeout_minutes = 99`)!
    let bare_repo = tmp.path().join("r11-repo.git");
    let work_git = tmp.path().join("r11-work");
    let run_git = |cwd: &Path, args: &[&str]| {
        let out = Command::new("git")
            .current_dir(cwd)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run_git(tmp.path(), &["init", "--bare", bare_repo.to_str().unwrap()]);
    run_git(
        tmp.path(),
        &["clone", bare_repo.to_str().unwrap(), work_git.to_str().unwrap()],
    );
    run_git(&work_git, &["checkout", "-b", "main"]);
    run_git(&work_git, &["config", "user.email", "tsf-test@example.com"]);
    run_git(&work_git, &["config", "user.name", "TSF Test"]);
    let tsf_v1 = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 20
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [
  { name = "test", tier = "hermetic", cmd = "cargo test" },
]
"#;
    fs::write(work_git.join(".tsf.toml"), tsf_v1).unwrap();
    fs::create_dir_all(work_git.join(".github/workflows")).unwrap();
    fs::write(
        work_git.join(".github/workflows/ci.yml"),
        "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    run_git(&work_git, &["add", "."]);
    run_git(&work_git, &["commit", "-m", "v1"]);
    let sha_v1 = run_git(&work_git, &["rev-parse", "HEAD"]);
    run_git(&work_git, &["push", "-u", "origin", "main"]);

    let tsf_v2 = tsf_v1.replace("timeout_minutes = 20", "timeout_minutes = 30");
    fs::write(work_git.join(".tsf.toml"), &tsf_v2).unwrap();
    run_git(&work_git, &["add", ".tsf.toml"]);
    run_git(&work_git, &["commit", "-m", "v2"]);
    // Dirty working-tree mutation on top of `sha_v2`!
    fs::write(
        work_git.join(".tsf.toml"),
        tsf_v1.replace("timeout_minutes = 20", "timeout_minutes = 99"),
    )
    .unwrap();

    // 1. Round-11 P1-1: Non-GitHub companion repository MUST be rejected fail-closed in BOTH
    //    preview AND enrollment/reconciliation paths — NEVER silently routed to GitHub APIs!
    let mixed_host_entry: tsf_policy::config::ProjectEntry = toml::from_str(
        r#"
project_id = "r11-mixed"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[repos]]
git_host = "github"
repository = "acme/r11-app"
role = "primary"

[[repos]]
git_host = "forgejo-local"
repository = "acme/r11-companion"
role = "companion_working"
"#,
    )
    .unwrap();

    let mock_rulesets = Arc::new(MockRulesetsPreview::new("tsf-main-r11"));
    let preview_errs = preview_onboarding_rulesets(
        &mixed_host_entry,
        mock_rulesets.as_ref(),
        &BTreeMap::new(),
    )
    .expect_err("Round-11 P1-1: console preview_onboarding_rulesets MUST reject non-GitHub companion");
    assert!(
        preview_errs.iter().any(|e| e.contains("forgejo-local")),
        "Round-11 P1-1: expected forgejo-local rejection, got: {preview_errs:?}"
    );
    let mcp_preview_err = DefaultOnboardingRulesetsPreviewProvider::new()
        .preview_rulesets(&mixed_host_entry, &BTreeMap::new())
        .expect_err("Round-11 P1-1: MCP DefaultOnboardingRulesetsPreviewProvider MUST reject non-GitHub companion");
    assert!(
        mcp_preview_err.contains("forgejo-local"),
        "Round-11 P1-1: expected forgejo-local rejection, got: {mcp_preview_err}"
    );

    // Verify console `POST /local/v1/onboarding/enroll` AND MCP `onboarding.enroll` both fail
    // closed BEFORE touching GitHub companion verifiers!
    struct PanicOnCompanionHeadVerifier {
        sha: String,
        toml: String,
    }
    impl OnboardingRepoHeadVerifier for PanicOnCompanionHeadVerifier {
        fn verify_live_head_and_tsf_toml<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            _expected_base_sha: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<VerifiedRepoHead, String>> + Send + 'a>,
        > {
            let sha = self.sha.clone();
            let toml = self.toml.clone();
            Box::pin(async move {
                Ok(VerifiedRepoHead {
                    default_branch: "main".into(),
                    head_sha: sha,
                    tsf_toml_sha256: sha256_hex(toml.as_bytes()),
                    tsf_toml_raw: toml,
                })
            })
        }

        fn verify_companion_repo_tsf_toml<'a>(
            &'a self,
            owner: &'a str,
            repo: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<VerifiedRepoHead, String>> + Send + 'a>,
        > {
            let slug = format!("{owner}/{repo}");
            Box::pin(async move {
                panic!(
                    "Round-11 P1-1 violation: GitHub companion verifier MUST NOT be invoked for non-GitHub companion '{slug}'"
                );
            })
        }
    }

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let inspector = Arc::new(
        LiveOnboardingInspector::default()
            .with_remote_url_override(bare_repo.display().to_string()),
    );
    let executor = Arc::new(LiveDisposableOnboardingDryRunExecutor {
        docker_bin: fake_docker.clone(),
        remote_url_override: Some(bare_repo.display().to_string()),
        ..Default::default()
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
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1000,
        })
        .with_state_dir(state_dir.clone())
        .with_dry_run_check_verifier(Arc::new(
            HostOnboardingDryRunCheckVerifier::with_docker_bin_override(fake_docker.clone()),
        ))
        .with_onboarding_inspector(inspector)
        .with_onboarding_dry_run_executor(executor)
        .with_onboarding_capacity_admitter(Arc::new(
            tsf_bin::ui::LocalCapacityAdmissionGuard::new(
                tsf_policy::capacity::CapacityBudget::default(),
            ),
        ))
        .with_repo_head_verifier(Arc::new(PanicOnCompanionHeadVerifier {
            sha: sha_v1.clone(),
            toml: tsf_v1.to_string(),
        }))
        .with_ruleset_reconciler(Arc::clone(&mock_rulesets) as Arc<dyn RulesetProtectionReconciler>),
    );
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );

    // Dry-run at `sha_v1` so a valid v2 receipt exists at `sha_v1`.
    let (dry_status, dry_body) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "acme/r11-app",
            "base_sha": sha_v1,
            "tsf_toml": tsf_v1,
            "extra_files": {},
            "ci_plan_options": {
                "publish_base_checks": false,
                "acknowledgments": {
                    "acknowledge_architecture_change": true,
                    "acknowledge_verification_target_change": true,
                    "acknowledge_pr_base_branch_scope": true,
                }
            }
        }),
    )
    .await;
    assert_eq!(dry_status, StatusCode::OK, "dry-run failed: {dry_body}");

    // Console wizard enroll with Forgejo companion MUST fail closed (4xx, never invoking GitHub companion verifier!).
    let (wiz_mixed_status, wiz_mixed_body) = post_local_json(
        &router,
        "/local/v1/onboarding/enroll",
        &json!({
            "repo": "acme/r11-app",
            "project_entry": mixed_host_entry,
            "enrolled_base_sha": sha_v1,
        }),
    )
    .await;
    assert!(
        wiz_mixed_status.is_client_error(),
        "Round-11 P1-1: wizard enroll MUST reject Forgejo companion, got {wiz_mixed_status}: {wiz_mixed_body}"
    );
    assert!(
        wiz_mixed_body.to_string().contains("forgejo-local"),
        "Round-11 P1-1: expected forgejo-local error in wizard enroll, got: {wiz_mixed_body}"
    );

    // Create a session bound to `acme/r11-app@sha_v1`, pointing MCP at dirty `work_git` (whose HEAD is `sha_v2`
    // and working tree has `timeout_minutes = 99`, while `sha_v1` has `timeout_minutes = 20`!).
    let (sess, turn) = {
        let guard = ledger.lock().unwrap();
        let (s, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("acme/r11-app".into()),
                workitem_id: None,
                pinned_sha: Some(sha_v1.clone()),
                harness: Some("codex".into()),
                adapter_mode: "agent_turn".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Round 11 verification".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r11-sess".into()),
                now_ms: 1_766_000_000_000,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r11-turn-1".into(),
                prompt: "Verify".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: 1_766_000_000_100,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &s.session_id,
                &t.turn_id,
                "codex",
                None,
                "agent_turn",
                None,
                false,
                None,
                1_766_000_000_101,
            )
            .unwrap();
        (s, t)
    };

    // MCP with `.with_repo("acme/r11-app")` on dirty `work_git`:
    let mcp_dirty_git = McpSessionServer::new(
        McpSessionContext::new(
            sess.session_id.clone(),
            SessionProfile::RepoOnboarding,
            "device:dev_local_uds",
        )
        .with_turn_id(&turn.turn_id)
        .with_repo("acme/r11-app")
        .with_workspace_root(work_git.clone())
        .with_state_dir(state_dir.clone()),
        Arc::clone(&ledger),
    )
    .with_docker_bin_override(fake_docker.clone())
    .with_rulesets_preview_provider(
        Arc::clone(&mock_rulesets) as Arc<dyn OnboardingRulesetsPreviewProvider>,
    )
    .with_companion_repo_verifier(Arc::new(StaticLiveDefaultBranchVerifier {
        default_branch: "main".to_string(),
        head_sha: Some(sha_v1.clone()),
    }));

    // MCP `onboarding.enroll` with Forgejo companion MUST also fail closed (`invalid_project_entry`)!
    let mcp_mixed = mcp_dirty_git
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 111,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.enroll",
                    "target": "r11-mixed:acme/r11-app",
                    "base_sha": sha_v1,
                    "summary": "Mixed git_host must fail",
                    "canonical_payload": mixed_host_entry,
                }
            }
        }))
        .unwrap();
    assert_eq!(
        mcp_mixed["error"]["data"]["code"],
        json!("invalid_project_entry"),
        "Round-11 P1-1: MCP onboarding.enroll MUST reject non-GitHub companion: {mcp_mixed}"
    );

    // 2. Round-11 P2-1: On dirty `work_git` (HEAD = `sha_v2`, working tree = `timeout_minutes = 99`),
    //    MCP `onboarding.enroll` pinned at `sha_v1` MUST read the EXACT committed `.tsf.toml` at
    //    `sha_v1` (`timeout_minutes = 20`, matching the dry-run receipt!) and SUCCEED!
    let github_only_entry: tsf_policy::config::ProjectEntry = toml::from_str(
        r#"
project_id = "r11-app"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[repos]]
git_host = "github"
repository = "acme/r11-app"
role = "primary"
"#,
    )
    .unwrap();
    let mcp_pinned_commit_ok = mcp_dirty_git
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 112,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.enroll",
                    "target": "r11-app:acme/r11-app",
                    "base_sha": sha_v1,
                    "summary": "Read exact committed blob at sha_v1 despite dirty worktree",
                    "canonical_payload": github_only_entry,
                }
            }
        }))
        .unwrap();
    assert!(
        mcp_pinned_commit_ok["error"].is_null(),
        "Round-11 P2-1: onboarding.enroll MUST read committed .tsf.toml at sha_v1 (ignoring dirty worktree/HEAD): {mcp_pinned_commit_ok}"
    );

    // And when a session is pinned at `unknown_sha` (which does NOT exist in `work_git` and has
    // no pinned snapshot), `onboarding.enroll` MUST propagate `workspace_not_pinned` fail-closed!
    let unknown_sha = "ffffffffffffffffffffffffffffffffffffffff";
    let (sess_missing_sha, turn_missing_sha) = {
        let guard = ledger.lock().unwrap();
        let (s, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("acme/r11-app".into()),
                workitem_id: None,
                pinned_sha: Some(unknown_sha.into()),
                harness: Some("codex".into()),
                adapter_mode: "agent_turn".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Round 11 missing commit SHA".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r11-sess-missing-sha".into()),
                now_ms: 1_766_000_000_200,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r11-turn-missing-sha".into(),
                prompt: "Verify missing commit".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: 1_766_000_000_300,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &s.session_id,
                &t.turn_id,
                "codex",
                None,
                "agent_turn",
                None,
                false,
                None,
                1_766_000_000_301,
            )
            .unwrap();
        (s, t)
    };
    let mcp_missing_sha = McpSessionServer::new(
        McpSessionContext::new(
            sess_missing_sha.session_id,
            SessionProfile::RepoOnboarding,
            "device:dev_local_uds",
        )
        .with_turn_id(&turn_missing_sha.turn_id)
        .with_repo("acme/r11-app")
        .with_workspace_root(work_git.clone())
        .with_state_dir(state_dir.clone()),
        Arc::clone(&ledger),
    )
    .with_docker_bin_override(fake_docker.clone())
    .with_rulesets_preview_provider(
        Arc::clone(&mock_rulesets) as Arc<dyn OnboardingRulesetsPreviewProvider>,
    )
    .with_companion_repo_verifier(Arc::new(StaticLiveDefaultBranchVerifier {
        default_branch: "main".to_string(),
        head_sha: Some(unknown_sha.to_string()),
    }));
    let mcp_missing_commit = mcp_missing_sha
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 113,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.enroll",
                    "target": "r11-app:acme/r11-app",
                    "base_sha": unknown_sha,
                    "summary": "Unknown commit SHA must fail closed",
                    "canonical_payload": github_only_entry,
                }
            }
        }))
        .unwrap();
    assert_eq!(
        mcp_missing_commit["error"]["data"]["code"],
        json!("workspace_not_pinned"),
        "Round-11 P2-1: Git checkout missing requested base_sha MUST fail closed with workspace_not_pinned: {mcp_missing_commit}"
    );

    // 3. Round-11 P2-2: Standalone MCP server WITHOUT `.with_repo(...)` on `McpSessionContext`
    //    (relying on `session.repo` in ledger) MUST STILL look up the registered Project in
    //    `<state_dir>/projects.toml` and enforce its `[projects.ci] publish_base_checks = true`!
    fs::write(
        state_dir.join("projects.toml"),
        r#"version = 1

[[projects]]
project_id = "r11-app"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[projects.ci]
publish_base_checks = true

[[projects.repos]]
git_host = "github"
repository = "acme/r11-app"
role = "primary"
"#,
    )
    .unwrap();
    let standalone_mcp = McpSessionServer::new(
        McpSessionContext::new(
            sess.session_id,
            SessionProfile::RepoOnboarding,
            "device:dev_local_uds",
        )
        .with_turn_id(&turn.turn_id)
        // Deliberately NO `.with_repo(...)` — must resolve `session.repo` from ledger!
        .with_workspace_root(work_git)
        .with_state_dir(state_dir),
        Arc::clone(&ledger),
    )
    .with_docker_bin_override(fake_docker);
    let conflict_resp = standalone_mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 114,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_RUN_VALIDATION,
                "arguments": {
                    "target_kind": "ci_migration_plan",
                    "content": tsf_v1,
                    "options": {
                        "publish_base_checks": false,
                    }
                }
            }
        }))
        .unwrap();
    let conflict_text = conflict_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("expected validation response");
    let conflict_val: Value = serde_json::from_str(conflict_text).unwrap();
    assert_eq!(
        conflict_val["valid"],
        json!(false),
        "Round-11 P2-2: standalone MCP without ctx.repo MUST still load registered Project policy and reject conflicting publish_base_checks=false: {conflict_val}"
    );
    assert!(
        conflict_val["errors"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|e| e
                .as_str()
                .is_some_and(|s| s.contains("publish_base_checks"))),
        "Round-11 P2-2: expected publish_base_checks conflict error, got: {conflict_val}"
    );
}

#[tokio::test]
async fn codex_r12_p1_1_p2_1_p2_2_shared_onboarding_regressions() {
    use std::process::Command;
    use tsf_adapters::ci_workflow_parser::{
        SharedOnboardingCiPlanOptions,
        plan_onboarding_ci_migration_for_workspace_with_project_and_commit,
        read_committed_git_text_at_commit,
    };
    use tsf_adapters::onboarding_receipt::{
        OnboardingDryRunCheckReceipt, VerifyOnboardingDryRunReceiptParams,
        begin_onboarding_dry_run_attempt, compute_onboarding_extra_files_sha256,
        empty_onboarding_extra_files_sha256, onboarding_dry_run_plan_v2_path,
        onboarding_dry_run_receipt_path, onboarding_dry_run_receipt_v2_path,
        publish_onboarding_dry_run_receipts_atomic_if_current,
        verify_onboarding_dry_run_receipt_shared,
    };
    use tsf_policy::ci_migration::{
        CiMigrationOperatorAcknowledgments, DryRunGroupExecutionEvidence,
        OnboardingDryRunCheckReceiptV2,
    };
    use tsf_policy::config::{
        AutonomyMode, ProjectEntry, ProjectRepoEntry, RepoConfig, RepoRole, RunnerPool,
        ScheduledTicketPolicy,
    };
    use tsf_policy::identity::{GitHostId, RepositoryRef};

    let tmp = tempfile::TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("host.toml"), HOST_TOML_WITHOUT_TART_LINUX).unwrap();
    let fake_docker = write_fake_docker_script(tmp.path());
    let host_ctx = inspect_host_platforms_for_onboarding(
        Some(&state_dir),
        Some(fake_docker.clone()),
        None,
        None,
    )
    .await
    .unwrap();

    // 1. Round-12 P1-1: Deleting `.v2.json` and `.v2.plan.json` after an overlaid v1 dry-run MUST
    //    NEVER downgrade verification to legacy v1 (even with empty overlay + publish_base_checks=false),
    //    because `receipt_v1.requires_v2_receipt == true` is persisted directly inside the v1 receipt!
    let ws_p1 = tmp.path().join("ws-r12-p1");
    fs::create_dir_all(ws_p1.join(".github/workflows")).unwrap();
    fs::write(
        ws_p1.join(".github/workflows/ci.yml"),
        "name: CI\non:\n  pull_request:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let tsf_v1 = "version = 1\n[git]\nbase_branch = \"main\"\nbranch_prefix = \"tsf/\"\n[runner]\npool = \"linux-standard\"\ntimeout_minutes = 15\n[preflight]\ncommands = [\"true\"]\n[[checks]]\nname = \"unit\"\ntier = \"hermetic\"\ncmd = \"cargo test\"\n";
    let tsf_v1_cfg = RepoConfig::from_toml_str(tsf_v1).unwrap();
    let tsf_v1_sha = sha256_hex(tsf_v1.as_bytes());
    let base_sha = "1212121212121212121212121212121212121212";
    let mut overlay = BTreeMap::new();
    overlay.insert("AGENTS.md".to_string(), "# unmerged overlay\n".to_string());
    let overlay_sha = compute_onboarding_extra_files_sha256(&overlay);
    let empty_overlay = empty_onboarding_extra_files_sha256();

    let acks = CiMigrationOperatorAcknowledgments {
        acknowledge_architecture_change: true,
        acknowledge_verification_target_change: true,
        ..Default::default()
    };
    let plan = plan_onboarding_ci_migration_for_workspace_with_project_and_commit(
        &ws_p1,
        None,
        &tsf_v1_cfg,
        &host_ctx,
        &SharedOnboardingCiPlanOptions {
            publish_base_checks: Some(false),
            acknowledgments: acks,
            ..SharedOnboardingCiPlanOptions::default()
        },
        None,
    )
    .unwrap();
    let attempt_gen =
        begin_onboarding_dry_run_attempt(&state_dir, "acme", "r12-downgrade", base_sha, &tsf_v1_sha)
            .unwrap();
    let v1_receipt = OnboardingDryRunCheckReceipt {
        repo: "acme/r12-downgrade".into(),
        base_sha: base_sha.into(),
        repo_toml_sha256: tsf_v1_sha.clone(),
        pool: "linux-standard".into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["unit".into()],
        completed_at_ms: tsf_adapters::time::current_unix_ms(),
        attempt_generation: attempt_gen,
        requires_v2_receipt: false, // publisher MUST stamp true automatically when v2 bundle is present
    };
    let plat = host_ctx.platforms[0].clone();
    let mut plat_revs = BTreeMap::new();
    plat_revs.insert(plat.id.clone(), plat.platform_revision.clone());
    let mut img_revs = BTreeMap::new();
    img_revs.insert(plat.id.clone(), plat.image_revision.clone());
    let mut group_execs = BTreeMap::new();
    group_execs.insert(
        "default".to_string(),
        DryRunGroupExecutionEvidence {
            group_name: "default".to_string(),
            platform_id: plat.id.clone(),
            platform_revision: plat.platform_revision.clone(),
            image_revision: plat.image_revision.clone(),
            runner_isolation: plat.isolation,
            legacy_pool: Some(RunnerPool::LinuxStandard),
        },
    );
    let v2_receipt = OnboardingDryRunCheckReceiptV2 {
        repository: RepositoryRef::new(GitHostId::github(), "acme/r12-downgrade", None).unwrap(),
        attempt_generation: attempt_gen,
        base_sha: base_sha.into(),
        tsf_toml_sha256: tsf_v1_sha.clone(),
        extra_files_sha256: overlay_sha,
        dry_run_checks_sha256: "placeholder".into(),
        verified_at_ms: tsf_adapters::time::current_unix_ms(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["unit".into()],
        platform_revisions: plat_revs,
        image_revisions: img_revs,
        group_executions: group_execs,
        coverage_matrix_sha256: plan.coverage_matrix_sha256.clone(),
    };
    publish_onboarding_dry_run_receipts_atomic_if_current(
        &state_dir,
        &v1_receipt,
        Some((&v2_receipt, &plan, false)),
        attempt_gen,
    )
    .unwrap()
    .expect("atomic v1+v2 publish must succeed");

    // Verify `requires_v2_receipt: true` was persisted inside the v1 receipt on disk.
    let v1_path =
        onboarding_dry_run_receipt_path(&state_dir, "acme", "r12-downgrade", base_sha).unwrap();
    let persisted_v1: OnboardingDryRunCheckReceipt =
        serde_json::from_str(&fs::read_to_string(&v1_path).unwrap()).unwrap();
    assert!(
        persisted_v1.requires_v2_receipt,
        "Round-12 P1-1: published v1 receipt MUST persist requires_v2_receipt=true"
    );

    // Delete BOTH v2 sidecars and attempt post-merge enrollment with empty overlay + publish_base_checks=false:
    let v2_path =
        onboarding_dry_run_receipt_v2_path(&state_dir, "acme", "r12-downgrade", base_sha).unwrap();
    let plan_path =
        onboarding_dry_run_plan_v2_path(&state_dir, "acme", "r12-downgrade", base_sha).unwrap();
    fs::remove_file(&v2_path).unwrap();
    fs::remove_file(&plan_path).unwrap();

    let downgrade_err =
        verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
            state_dir: &state_dir,
            owner: "acme",
            repo: "r12-downgrade",
            expected_base_sha: base_sha,
            expected_tsf_toml_sha256: &tsf_v1_sha,
            repo_cfg: &tsf_v1_cfg,
            expected_extra_files_sha256: Some(&empty_overlay),
            expected_publish_base_checks: Some(false),
            expected_plan: None,
            pinned_workspace_root: Some(&ws_p1),
            live_host_platforms: Some(&host_ctx.platforms),
            live_capacity_groups: Some(&host_ctx.capacity_groups),
            live_host_probe: None,
            expected_git_host: Some(&GitHostId::github()),
            expected_repo_default_branch: None,
            live_default_branch_probe: None,
        })
        .expect_err("Round-12 P1-1: deleting v2 sidecars MUST NOT downgrade verification to legacy v1");
    assert!(
        downgrade_err.contains("missing disposable Runner dry-run v2 receipt"),
        "Round-12 P1-1: expected missing v2 receipt error, got: {downgrade_err}"
    );

    // 2. Round-12 P2-1: Git repo with `.gitattributes` (`*.toml text eol=crlf`, `*.yml text eol=crlf`)
    //    MUST yield byte-identical committed LF `.tsf.toml` and workflow digests across inspect,
    //    persisted pinned snapshot, and `read_committed_git_text_at_commit`!
    let origin_bare = tmp.path().join("r12-crlf-origin.git");
    let seed_repo = tmp.path().join("r12-crlf-seed");
    assert!(
        Command::new("git")
            .args(["init", "--bare"])
            .arg(&origin_bare)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&seed_repo)
            .status()
            .unwrap()
            .success()
    );
    fs::write(
        seed_repo.join(".gitattributes"),
        "*.toml text eol=crlf\n*.yml text eol=crlf\n",
    )
    .unwrap();
    fs::write(seed_repo.join(".tsf.toml"), tsf_v1).unwrap();
    fs::create_dir_all(seed_repo.join(".github/workflows")).unwrap();
    let ci_yml_lf = "name: CI\non:\n  pull_request:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n";
    fs::write(seed_repo.join(".github/workflows/ci.yml"), ci_yml_lf).unwrap();
    for args in [
        vec!["config", "user.email", "test@example.com"],
        vec!["config", "user.name", "Test"],
        vec!["add", "."],
        vec!["commit", "-m", "init with crlf attributes"],
    ] {
        assert!(
            Command::new("git")
                .current_dir(&seed_repo)
                .args(&args)
                .status()
                .unwrap()
                .success()
        );
    }
    assert!(
        Command::new("git")
            .current_dir(&seed_repo)
            .args(["remote", "add", "origin"])
            .arg(&origin_bare)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&seed_repo)
            .args(["push", "origin", "main"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&origin_bare)
            .args(["symbolic-ref", "HEAD", "refs/heads/main"])
            .status()
            .unwrap()
            .success()
    );
    let crlf_sha = String::from_utf8(
        Command::new("git")
            .current_dir(&seed_repo)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_ascii_lowercase();

    // Clone into a fresh checkout so Git applies `.gitattributes` `eol=crlf` to the working tree!
    let crlf_clone = tmp.path().join("r12-crlf-clone");
    assert!(
        Command::new("git")
            .args(["clone"])
            .arg(&origin_bare)
            .arg(&crlf_clone)
            .status()
            .unwrap()
            .success()
    );
    let worktree_bytes = fs::read(crlf_clone.join(".tsf.toml")).unwrap();
    assert!(
        worktree_bytes.windows(2).any(|w| w == b"\r\n"),
        "sanity check: Git checkout must have applied .gitattributes eol=crlf to working tree"
    );

    // Committed blob read MUST bypass CRLF and match exact LF SHA-256!
    let committed_toml =
        read_committed_git_text_at_commit(&crlf_clone, &crlf_sha, ".tsf.toml")
            .unwrap()
            .expect("committed .tsf.toml must exist");
    assert_eq!(
        sha256_hex(committed_toml.as_bytes()),
        tsf_v1_sha,
        "Round-12 P2-1: read_committed_git_text_at_commit MUST bypass .gitattributes eol=crlf"
    );

    // Live `LiveOnboardingInspector::inspect_repo` + `read_pinned_files` + persisted snapshot
    // MUST ALL yield the exact committed LF `.tsf.toml` SHA-256 (zero CRLF divergence)!
    let inspector = LiveOnboardingInspector::default()
        .with_remote_url_override(origin_bare.to_string_lossy().into_owned());
    let inspected =
        tsf_bin::ui::onboarding_routes::OnboardingInspector::inspect_repo(
            &inspector,
            Some(&state_dir),
            "acme",
            "r12-crlf",
        )
        .await
        .unwrap();
    assert_eq!(inspected.pinned_sha, crlf_sha);
    assert_eq!(
        sha256_hex(inspected.existing_tsf_toml.as_deref().unwrap().as_bytes()),
        tsf_v1_sha,
        "Round-12 P2-1: inspect_repo existing_tsf_toml MUST match committed LF blob hash"
    );
    let pinned_snap_dir = tsf_adapters::mcp_session::onboarding_pinned_workspace_dir(
        &state_dir,
        "acme",
        "r12-crlf",
        &crlf_sha,
    )
    .unwrap();
    let snap_toml_bytes = fs::read(pinned_snap_dir.join(".tsf.toml")).unwrap();
    assert_eq!(
        sha256_hex(&snap_toml_bytes),
        tsf_v1_sha,
        "Round-12 P2-1: persisted onboarding snapshot .tsf.toml MUST match committed LF blob hash"
    );
    let read_pinned = tsf_bin::ui::onboarding_routes::OnboardingInspector::read_pinned_files(
        &inspector,
        Some(&state_dir),
        "acme",
        "r12-crlf",
        &crlf_sha,
        &[".tsf.toml".to_string()],
    )
    .await
    .unwrap();
    assert_eq!(
        sha256_hex(
            read_pinned
                .files
                .get(".tsf.toml")
                .and_then(|o| o.as_deref())
                .unwrap()
                .as_bytes()
        ),
        tsf_v1_sha,
        "Round-12 P2-1: read_pinned_files .tsf.toml MUST match committed LF blob hash"
    );

    // 3. Round-12 P2-2: `POST /local/v1/onboarding/dry-run` MUST reject draft `req.project_entry`
    //    with a non-GitHub `git_host` (`400 unsupported_git_host`) OR a mismatched primary repo
    //    (`400 project_entry_repo_mismatch`) fail-closed BEFORE running any runner!
    let ledger = Arc::new(std::sync::Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let ui_state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(ProjectsConfig {
                version: 1,
                projects: vec![],
            })),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1000,
        })
        .with_state_dir(state_dir.clone()),
    );
    let router = build_local_helper_router(
        Arc::clone(&ui_state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );

    let forgejo_draft = ProjectEntry {
        project_id: "r12-draft".into(),
        enabled: true,
        autonomy_mode: AutonomyMode::HumanMerge,
        max_timeout_minutes: 30,
        max_concurrent_workitems: 2,
        explore_auto_ready: false,
        schedules_enabled: false,
        max_scheduled_runs_per_day: 2,
        scheduled_ticket_policy: ScheduledTicketPolicy::Intake,
        ci: Default::default(),
        ticket_tracker: None,
        ticket_tracker_repository: None,
        operator_acknowledged_protection_limitations: false,
        models: None,
        testflight: None,
        feature_planning: Default::default(),
        public_sanitization: Default::default(),
        repos: vec![ProjectRepoEntry {
            git_host: Some("forgejo-local".into()),
            repository: Some("acme/r12-draft".into()),
            owner: String::new(),
            name: String::new(),
            role: RepoRole::Primary,
        }],
    };
    let (forgejo_status, forgejo_body) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "acme/r12-draft",
            "base_sha": base_sha,
            "tsf_toml": tsf_v1,
            "project_entry": forgejo_draft,
        }),
    )
    .await;
    assert_eq!(
        forgejo_status,
        StatusCode::BAD_REQUEST,
        "Round-12 P2-2: dry-run with non-GitHub draft project_entry MUST return 400: {forgejo_body}"
    );
    assert_eq!(
        forgejo_body["code"],
        json!("unsupported_git_host"),
        "Round-12 P2-2: expected unsupported_git_host, got: {forgejo_body}"
    );

    let wrong_repo_draft = ProjectEntry {
        repos: vec![ProjectRepoEntry {
            git_host: Some("github".into()),
            repository: Some("other/wrong-repo".into()),
            owner: String::new(),
            name: String::new(),
            role: RepoRole::Primary,
        }],
        ..forgejo_draft
    };
    let (mismatch_status, mismatch_body) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "acme/r12-draft",
            "base_sha": base_sha,
            "tsf_toml": tsf_v1,
            "project_entry": wrong_repo_draft,
        }),
    )
    .await;
    assert_eq!(
        mismatch_status,
        StatusCode::BAD_REQUEST,
        "Round-12 P2-2: dry-run with mismatched draft project_entry primary repo MUST return 400: {mismatch_body}"
    );
    assert_eq!(
        mismatch_body["code"],
        json!("project_entry_repo_mismatch"),
        "Round-12 P2-2: expected project_entry_repo_mismatch, got: {mismatch_body}"
    );
}

#[tokio::test]
async fn codex_r13_standards_p1_1_p2_1_p2_2_regressions() {
    use std::process::Command;
    use tsf_adapters::ci_workflow_parser::{
        SharedOnboardingCiPlanOptions,
        plan_onboarding_ci_migration_for_workspace_with_project_and_commit,
        read_committed_git_tree_blobs_at_commit,
    };
    use tsf_adapters::onboarding_receipt::{
        OnboardingDryRunCheckReceipt, VerifyOnboardingDryRunReceiptParams,
        begin_onboarding_dry_run_attempt, empty_onboarding_extra_files_sha256,
        onboarding_dry_run_receipt_path, publish_onboarding_dry_run_receipts_atomic_if_current,
        verify_onboarding_dry_run_receipt_shared,
    };
    use tsf_policy::ci_migration::{
        CiMigrationOperatorAcknowledgments, DryRunGroupExecutionEvidence,
        OnboardingDryRunCheckReceiptV2,
    };
    use tsf_policy::config::{RepoConfig, RunnerPool};
    use tsf_policy::identity::{GitHostId, RepositoryRef};

    let tmp = tempfile::TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("host.toml"), HOST_TOML_WITHOUT_TART_LINUX).unwrap();
    let fake_docker = write_fake_docker_script(tmp.path());
    let host_ctx = inspect_host_platforms_for_onboarding(
        Some(&state_dir),
        Some(fake_docker.clone()),
        None,
        None,
    )
    .await
    .unwrap();

    // 1. Round-13 Standards P1-1: Missing `.slot.gen` MUST fail closed on v2 verification AND
    //    v2 publication (e.g. after config B starts and `.slot.gen` is deleted, config A MUST fail)!
    let ws = tmp.path().join("ws-r13");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(
        ws.join(".github/workflows/ci.yml"),
        "name: CI\non:\n  pull_request:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let cfg_a_raw = "version = 1\n[git]\nbase_branch = \"main\"\nbranch_prefix = \"tsf/\"\n[runner]\npool = \"linux-standard\"\ntimeout_minutes = 15\n[preflight]\ncommands = [\"true\"]\n[[checks]]\nname = \"unit\"\ntier = \"hermetic\"\ncmd = \"cargo test\"\n";
    let cfg_b_raw = "version = 1\n[git]\nbase_branch = \"main\"\nbranch_prefix = \"tsf/\"\n[runner]\npool = \"linux-standard\"\ntimeout_minutes = 20\n[preflight]\ncommands = [\"true\"]\n[[checks]]\nname = \"unit\"\ntier = \"hermetic\"\ncmd = \"cargo test\"\n";
    let cfg_a = RepoConfig::from_toml_str(cfg_a_raw).unwrap();
    let sha_a = sha256_hex(cfg_a_raw.as_bytes());
    let sha_b = sha256_hex(cfg_b_raw.as_bytes());
    let base_sha = "1313131313131313131313131313131313131313";
    let empty_overlay = empty_onboarding_extra_files_sha256();

    let acks = CiMigrationOperatorAcknowledgments {
        acknowledge_architecture_change: true,
        acknowledge_verification_target_change: true,
        ..Default::default()
    };
    let plan_a = plan_onboarding_ci_migration_for_workspace_with_project_and_commit(
        &ws,
        None,
        &cfg_a,
        &host_ctx,
        &SharedOnboardingCiPlanOptions {
            publish_base_checks: Some(false),
            acknowledgments: acks,
            ..Default::default()
        },
        None,
    )
    .unwrap();

    let gen_a =
        begin_onboarding_dry_run_attempt(&state_dir, "acme", "r13-slot", base_sha, &sha_a).unwrap();
    let plat = host_ctx.platforms[0].clone();
    let mut plat_revs = BTreeMap::new();
    plat_revs.insert(plat.id.clone(), plat.platform_revision.clone());
    let mut img_revs = BTreeMap::new();
    img_revs.insert(plat.id.clone(), plat.image_revision.clone());
    let mut group_execs = BTreeMap::new();
    group_execs.insert(
        "default".to_string(),
        DryRunGroupExecutionEvidence {
            group_name: "default".to_string(),
            platform_id: plat.id.clone(),
            platform_revision: plat.platform_revision.clone(),
            image_revision: plat.image_revision.clone(),
            runner_isolation: plat.isolation,
            legacy_pool: Some(RunnerPool::LinuxStandard),
        },
    );
    let v1_a = OnboardingDryRunCheckReceipt {
        repo: "acme/r13-slot".into(),
        base_sha: base_sha.into(),
        repo_toml_sha256: sha_a.clone(),
        pool: "linux-standard".into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["unit".into()],
        completed_at_ms: tsf_adapters::time::current_unix_ms(),
        attempt_generation: gen_a,
        requires_v2_receipt: true,
    };
    let v2_a = OnboardingDryRunCheckReceiptV2 {
        repository: RepositoryRef::new(GitHostId::github(), "acme/r13-slot", None).unwrap(),
        attempt_generation: gen_a,
        base_sha: base_sha.into(),
        tsf_toml_sha256: sha_a.clone(),
        extra_files_sha256: empty_overlay.clone(),
        dry_run_checks_sha256: "placeholder".into(),
        verified_at_ms: tsf_adapters::time::current_unix_ms(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["unit".into()],
        platform_revisions: plat_revs,
        image_revisions: img_revs,
        group_executions: group_execs,
        coverage_matrix_sha256: plan_a.coverage_matrix_sha256.clone(),
    };
    publish_onboarding_dry_run_receipts_atomic_if_current(
        &state_dir,
        &v1_a,
        Some((&v2_a, &plan_a, false)),
        gen_a,
    )
    .unwrap()
    .expect("config A v1+v2 publish must succeed");

    // Start config B (bumping `.slot.gen`), then delete `.slot.gen`: config A MUST STILL FAIL CLOSED!
    let _gen_b =
        begin_onboarding_dry_run_attempt(&state_dir, "acme", "r13-slot", base_sha, &sha_b).unwrap();
    let v1_path =
        onboarding_dry_run_receipt_path(&state_dir, "acme", "r13-slot", base_sha).unwrap();
    let stem = v1_path.file_stem().unwrap().to_str().unwrap();
    let slot_gen_path = v1_path.parent().unwrap().join(format!(".{stem}.slot.gen"));
    fs::remove_file(&slot_gen_path).unwrap();

    let missing_slot_err =
        verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
            state_dir: &state_dir,
            owner: "acme",
            repo: "r13-slot",
            expected_base_sha: base_sha,
            expected_tsf_toml_sha256: &sha_a,
            repo_cfg: &cfg_a,
            expected_extra_files_sha256: Some(&empty_overlay),
            expected_publish_base_checks: Some(false),
            expected_plan: Some(&plan_a),
            pinned_workspace_root: Some(&ws),
            live_host_platforms: Some(&host_ctx.platforms),
            live_capacity_groups: Some(&host_ctx.capacity_groups),
            live_host_probe: None,
            expected_git_host: Some(&GitHostId::github()),
            expected_repo_default_branch: None,
            live_default_branch_probe: None,
        })
        .expect_err("Round-13 Standards P1-1: deleting .slot.gen MUST fail closed on v2 verification");
    assert!(
        missing_slot_err.contains("slot generation token"),
        "Round-13 Standards P1-1: expected missing slot generation error, got: {missing_slot_err}"
    );

    // Publishing with missing `.slot.gen` MUST also fail closed!
    let pub_missing_slot_err = publish_onboarding_dry_run_receipts_atomic_if_current(
        &state_dir,
        &v1_a,
        Some((&v2_a, &plan_a, false)),
        gen_a,
    )
    .expect_err("Round-13 Standards P1-1: publishing v2 without .slot.gen MUST fail closed");
    assert!(
        pub_missing_slot_err.contains("slot generation token"),
        "expected missing slot generation publish error, got: {pub_missing_slot_err}"
    );

    // 2. Round-13 Standards P2-1: Mixed-case `Acme/MixedCase` and `acme/mixedcase` MUST canonicalize
    //    to the exact same receipt/lock/slot-generation paths and share one monotonic fence!
    let p_upper =
        onboarding_dry_run_receipt_path(&state_dir, "Acme", "MixedCase", base_sha).unwrap();
    let p_lower =
        onboarding_dry_run_receipt_path(&state_dir, "acme", "mixedcase", base_sha).unwrap();
    assert_eq!(
        p_upper, p_lower,
        "Round-13 Standards P2-1: receipt paths MUST canonicalize owner/repo to lowercase"
    );
    let g1 = begin_onboarding_dry_run_attempt(&state_dir, "Acme", "MixedCase", base_sha, &sha_a)
        .unwrap();
    let g2 = begin_onboarding_dry_run_attempt(&state_dir, "acme", "mixedcase", base_sha, &sha_b)
        .unwrap();
    assert!(
        g2 > g1,
        "Round-13 Standards P2-1: mixed-case repo attempts MUST share one monotonic slot generation ({g2} > {g1})"
    );

    // 3. Round-13 Standards P2-2: Oversized committed config files (`AGENTS.md` > 1 MiB or `.tsf/*`
    //    exceeding file/aggregate budget) MUST fail closed instead of being silently omitted!
    let origin_big = tmp.path().join("r13-big-origin.git");
    let seed_big = tmp.path().join("r13-big-seed");
    assert!(
        Command::new("git")
            .args(["init", "--bare"])
            .arg(&origin_big)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&seed_big)
            .status()
            .unwrap()
            .success()
    );
    fs::write(seed_big.join(".tsf.toml"), cfg_a_raw).unwrap();
    // Write a 1.1 MiB `AGENTS.md` exceeding ONBOARDING_SNAPSHOT_MAX_CONFIG_FILE_BYTES (1 MiB).
    fs::write(seed_big.join("AGENTS.md"), vec![b'x'; 1_100_000]).unwrap();
    fs::create_dir_all(seed_big.join(".tsf")).unwrap();
    fs::write(seed_big.join(".tsf/a.txt"), vec![b'a'; 512]).unwrap();
    fs::write(seed_big.join(".tsf/b.txt"), vec![b'b'; 512]).unwrap();
    for args in [
        vec!["config", "user.email", "test@example.com"],
        vec!["config", "user.name", "Test"],
        vec!["add", "."],
        vec!["commit", "-m", "oversized agents"],
    ] {
        assert!(
            Command::new("git")
                .current_dir(&seed_big)
                .args(&args)
                .status()
                .unwrap()
                .success()
        );
    }
    assert!(
        Command::new("git")
            .current_dir(&seed_big)
            .args(["remote", "add", "origin"])
            .arg(&origin_big)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&seed_big)
            .args(["push", "origin", "main"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&origin_big)
            .args(["symbolic-ref", "HEAD", "refs/heads/main"])
            .status()
            .unwrap()
            .success()
    );
    let big_sha = String::from_utf8(
        Command::new("git")
            .current_dir(&seed_big)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_ascii_lowercase();

    // `read_committed_git_tree_blobs_at_commit` MUST enforce aggregate byte budget during traversal
    // before materializing bytes (2 x 512 = 1024 > 700)!
    let tree_budget_err = read_committed_git_tree_blobs_at_commit(
        &seed_big, &big_sha, ".tsf", 1024, 10, 700,
    )
    .expect_err("Round-13 Standards P2-2: aggregate byte budget overflow MUST fail closed");
    assert!(
        tree_budget_err.contains("byte budget"),
        "expected byte budget error, got: {tree_budget_err}"
    );

    // `LiveOnboardingInspector::inspect_repo` MUST fail closed on oversized `AGENTS.md` instead
    // of silently omitting it from the pinned snapshot!
    let inspector_big = LiveOnboardingInspector::default()
        .with_remote_url_override(origin_big.to_string_lossy().into_owned());
    let inspect_err = tsf_bin::ui::onboarding_routes::OnboardingInspector::inspect_repo(
        &inspector_big,
        Some(&state_dir),
        "acme",
        "r13-big",
    )
    .await
    .expect_err("Round-13 Standards P2-2: oversized AGENTS.md MUST fail closed on inspect");
    assert!(
        inspect_err.contains("AGENTS.md") && inspect_err.contains("exceeds maximum allowed size"),
        "Round-13 Standards P2-2: expected oversized AGENTS.md error, got: {inspect_err}"
    );
}

#[tokio::test]
async fn codex_r14_standards_p1_1_p2_1_p2_2_regressions() {
    use std::process::Command;
    use tsf_adapters::ci_workflow_parser::{
        SharedOnboardingCiPlanOptions, inspect_ci_workflows_from_dir_for_base_branch,
        plan_onboarding_ci_migration_for_workspace_with_project_and_commit,
        read_committed_ci_workflow_blobs_from_git_bounded,
    };
    use tsf_adapters::onboarding_receipt::{
        OnboardingDryRunCheckReceipt, begin_onboarding_dry_run_attempt,
        empty_onboarding_extra_files_sha256, onboarding_dry_run_receipt_path,
        publish_onboarding_dry_run_receipts_atomic_if_current,
    };
    use tsf_policy::ci_migration::{
        CiMigrationOperatorAcknowledgments, DryRunGroupExecutionEvidence,
        OnboardingDryRunCheckReceiptV2,
    };
    use tsf_policy::config::{RepoConfig, RunnerPool};
    use tsf_policy::identity::{GitHostId, RepositoryRef};

    let tmp = tempfile::TempDir::new().unwrap();
    let state_dir = tmp.path().join("state-r14");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("host.toml"), HOST_TOML_WITHOUT_TART_LINUX).unwrap();
    let fake_docker = write_fake_docker_script(tmp.path());
    let host_ctx = inspect_host_platforms_for_onboarding(
        Some(&state_dir),
        Some(fake_docker.clone()),
        None,
        None,
    )
    .await
    .unwrap();

    // 1. Round-14 Standards P1-1: Monotonic slot-generation recovery across ALL sibling `.gen`
    //    files when `.slot.gen` is missing!
    //    Start Config A (gen_a = 1), delete `.slot.gen`, start Config B -> Config B MUST receive
    //    gen_b >= 2 (> gen_a) so Config A's delayed completion at gen_a = 1 returns Ok(None) and
    //    CANNOT overwrite Config B!
    let ws = tmp.path().join("ws-r14-p1-1");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(
        ws.join(".github/workflows/ci.yml"),
        "name: CI\non:\n  pull_request:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let cfg_a_raw = "version = 1\n[git]\nbase_branch = \"main\"\nbranch_prefix = \"tsf/\"\n[runner]\npool = \"linux-standard\"\ntimeout_minutes = 15\n[preflight]\ncommands = [\"true\"]\n[[checks]]\nname = \"unit\"\ntier = \"hermetic\"\ncmd = \"cargo test\"\n";
    let cfg_b_raw = "version = 1\n[git]\nbase_branch = \"main\"\nbranch_prefix = \"tsf/\"\n[runner]\npool = \"linux-standard\"\ntimeout_minutes = 25\n[preflight]\ncommands = [\"true\"]\n[[checks]]\nname = \"unit\"\ntier = \"hermetic\"\ncmd = \"cargo test\"\n";
    let cfg_a = RepoConfig::from_toml_str(cfg_a_raw).unwrap();
    let sha_a = sha256_hex(cfg_a_raw.as_bytes());
    let sha_b = sha256_hex(cfg_b_raw.as_bytes());
    let base_sha = "1414141414141414141414141414141414141414";
    let empty_overlay = empty_onboarding_extra_files_sha256();

    let plan_a = plan_onboarding_ci_migration_for_workspace_with_project_and_commit(
        &ws,
        None,
        &cfg_a,
        &host_ctx,
        &SharedOnboardingCiPlanOptions {
            publish_base_checks: Some(false),
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                ..Default::default()
            },
            ..Default::default()
        },
        None,
    )
    .unwrap();

    let gen_a =
        begin_onboarding_dry_run_attempt(&state_dir, "acme", "r14-slot", base_sha, &sha_a).unwrap();
    let v1_path =
        onboarding_dry_run_receipt_path(&state_dir, "acme", "r14-slot", base_sha).unwrap();
    let stem = v1_path.file_stem().unwrap().to_str().unwrap();
    let slot_gen_path = v1_path.parent().unwrap().join(format!(".{stem}.slot.gen"));
    // Simulate `.slot.gen` loss BEFORE Config B starts!
    fs::remove_file(&slot_gen_path).unwrap();
    let gen_b =
        begin_onboarding_dry_run_attempt(&state_dir, "acme", "r14-slot", base_sha, &sha_b).unwrap();
    assert!(
        gen_b > gen_a,
        "Round-14 Standards P1-1: Config B generation ({gen_b}) MUST exceed Config A ({gen_a}) even after .slot.gen loss"
    );

    let plat = host_ctx.platforms[0].clone();
    let mut plat_revs = BTreeMap::new();
    plat_revs.insert(plat.id.clone(), plat.platform_revision.clone());
    let mut img_revs = BTreeMap::new();
    img_revs.insert(plat.id.clone(), plat.image_revision.clone());
    let mut group_execs = BTreeMap::new();
    group_execs.insert(
        "default".to_string(),
        DryRunGroupExecutionEvidence {
            group_name: "default".to_string(),
            platform_id: plat.id.clone(),
            platform_revision: plat.platform_revision.clone(),
            image_revision: plat.image_revision.clone(),
            runner_isolation: plat.isolation,
            legacy_pool: Some(RunnerPool::LinuxStandard),
        },
    );
    let v1_a = OnboardingDryRunCheckReceipt {
        repo: "acme/r14-slot".into(),
        base_sha: base_sha.into(),
        repo_toml_sha256: sha_a.clone(),
        pool: "linux-standard".into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["unit".into()],
        completed_at_ms: tsf_adapters::time::current_unix_ms(),
        attempt_generation: gen_a,
        requires_v2_receipt: true,
    };
    let v2_a = OnboardingDryRunCheckReceiptV2 {
        repository: RepositoryRef::new(GitHostId::github(), "acme/r14-slot", None).unwrap(),
        attempt_generation: gen_a,
        base_sha: base_sha.into(),
        tsf_toml_sha256: sha_a.clone(),
        extra_files_sha256: empty_overlay.clone(),
        dry_run_checks_sha256: "placeholder".into(),
        verified_at_ms: tsf_adapters::time::current_unix_ms(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["unit".into()],
        platform_revisions: plat_revs,
        image_revisions: img_revs,
        group_executions: group_execs,
        coverage_matrix_sha256: plan_a.coverage_matrix_sha256.clone(),
    };
    let delayed_a_publish = publish_onboarding_dry_run_receipts_atomic_if_current(
        &state_dir,
        &v1_a,
        Some((&v2_a, &plan_a, false)),
        gen_a,
    )
    .unwrap();
    assert!(
        delayed_a_publish.is_none(),
        "Round-14 Standards P1-1: delayed Config A publish at gen_a={gen_a} MUST be fenced out by Config B gen_b={gen_b}"
    );

    // 2. Round-14 Standards P2-1: Exact component-case verification on case-insensitive APFS!
    //    Commit `.GitHub/workflows/ci.yml` and lowercase `agents.md` into a Git repo;
    //    `LiveOnboardingInspector::inspect_repo` MUST NOT let `.GitHub/workflows/ci.yml`
    //    masquerade as `.github/workflows/ci.yml` or `agents.md` masquerade as `AGENTS.md`!
    let origin_case = tmp.path().join("r14-case-origin.git");
    let seed_case = tmp.path().join("r14-case-seed");
    assert!(
        Command::new("git")
            .args(["init", "--bare"])
            .arg(&origin_case)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&seed_case)
            .status()
            .unwrap()
            .success()
    );
    fs::create_dir_all(seed_case.join(".GitHub/workflows")).unwrap();
    fs::write(
        seed_case.join(".GitHub/workflows/ci.yml"),
        "name: WrongCase\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    fs::write(seed_case.join("agents.md"), "# wrong case agents\n").unwrap();
    for args in [
        vec!["config", "user.email", "test@example.com"],
        vec!["config", "user.name", "Test"],
        vec!["add", "."],
        vec!["commit", "-m", "wrong case .GitHub and agents.md"],
    ] {
        assert!(
            Command::new("git")
                .current_dir(&seed_case)
                .args(&args)
                .status()
                .unwrap()
                .success()
        );
    }
    assert!(
        Command::new("git")
            .current_dir(&seed_case)
            .args(["remote", "add", "origin"])
            .arg(&origin_case)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&seed_case)
            .args(["push", "origin", "main"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&origin_case)
            .args(["symbolic-ref", "HEAD", "refs/heads/main"])
            .status()
            .unwrap()
            .success()
    );
    let inspector_case = LiveOnboardingInspector::default()
        .with_remote_url_override(origin_case.to_string_lossy().into_owned());
    let snap_case = tsf_bin::ui::onboarding_routes::OnboardingInspector::inspect_repo(
        &inspector_case,
        Some(&state_dir),
        "acme",
        "r14-case",
    )
    .await
    .unwrap();
    let pinned_case_dir = onboarding_pinned_workspace_dir(
        &state_dir,
        "acme",
        "r14-case",
        &snap_case.pinned_sha,
    )
    .unwrap();
    let discovered_wfs =
        inspect_ci_workflows_from_dir_for_base_branch(&pinned_case_dir, Some("main")).unwrap();
    assert!(
        discovered_wfs.is_empty(),
        "Round-14 Standards P2-1: `.GitHub/workflows/ci.yml` MUST NOT masquerade as `.github/workflows/ci.yml` (got {discovered_wfs:?})"
    );
    // Also verify a synthetic non-Git directory with lowercase `agents.md` and `.GitHub/workflows/ci.yml`
    // is rejected by exact-case checks on APFS!
    let synthetic_case_dir = tmp.path().join("r14-synth-case");
    fs::create_dir_all(synthetic_case_dir.join(".GitHub/workflows")).unwrap();
    fs::write(
        synthetic_case_dir.join(".GitHub/workflows/ci.yml"),
        "name: Synth\non: push\njobs:\n  u:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo test\n",
    )
    .unwrap();
    fs::write(synthetic_case_dir.join("agents.md"), "# lowercase\n").unwrap();
    assert!(
        inspect_ci_workflows_from_dir_for_base_branch(&synthetic_case_dir, Some("main"))
            .unwrap()
            .is_empty(),
        "Round-14 Standards P2-1: exact-case dir scan MUST ignore `.GitHub/workflows/ci.yml`"
    );
    assert!(
        !tsf_adapters::ci_workflow_parser::dir_has_exact_case_entry(
            &synthetic_case_dir,
            "AGENTS.md"
        )
        .unwrap(),
        "Round-14 Standards P2-1: exact-case lookup MUST NOT match lowercase `agents.md` as `AGENTS.md`"
    );

    // 3. Round-14 Standards P2-2: Oversized `.tsf.toml` (> 1 MiB) fails closed during initial
    //    `inspect_repo` read, AND `read_committed_ci_workflow_blobs_from_git_bounded` enforces
    //    aggregate byte budget via `git cat-file -s` BEFORE materializing workflow blobs!
    let origin_big_toml = tmp.path().join("r14-big-toml-origin.git");
    let seed_big_toml = tmp.path().join("r14-big-toml-seed");
    assert!(
        Command::new("git")
            .args(["init", "--bare"])
            .arg(&origin_big_toml)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&seed_big_toml)
            .status()
            .unwrap()
            .success()
    );
    fs::write(seed_big_toml.join(".tsf.toml"), vec![b'#'; 1_100_000]).unwrap();
    fs::create_dir_all(seed_big_toml.join(".github/workflows")).unwrap();
    fs::write(
        seed_big_toml.join(".github/workflows/a.yml"),
        vec![b' '; 600],
    )
    .unwrap();
    fs::write(
        seed_big_toml.join(".github/workflows/b.yml"),
        vec![b' '; 600],
    )
    .unwrap();
    for args in [
        vec!["config", "user.email", "test@example.com"],
        vec!["config", "user.name", "Test"],
        vec!["add", "."],
        vec!["commit", "-m", "oversized tsf.toml and workflows"],
    ] {
        assert!(
            Command::new("git")
                .current_dir(&seed_big_toml)
                .args(&args)
                .status()
                .unwrap()
                .success()
        );
    }
    assert!(
        Command::new("git")
            .current_dir(&seed_big_toml)
            .args(["remote", "add", "origin"])
            .arg(&origin_big_toml)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&seed_big_toml)
            .args(["push", "origin", "main"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&origin_big_toml)
            .args(["symbolic-ref", "HEAD", "refs/heads/main"])
            .status()
            .unwrap()
            .success()
    );
    let big_toml_sha = String::from_utf8(
        Command::new("git")
            .current_dir(&seed_big_toml)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_ascii_lowercase();

    let wf_budget_err = read_committed_ci_workflow_blobs_from_git_bounded(
        &seed_big_toml,
        &big_toml_sha,
        1024,
        Some(10),
        Some(1000),
    )
    .expect_err("Round-14 Standards P2-2: streaming workflow aggregate byte budget MUST fail closed");
    assert!(
        wf_budget_err.to_string().contains("byte budget"),
        "expected workflow byte budget error, got: {wf_budget_err}"
    );

    let inspector_big_toml = LiveOnboardingInspector::default()
        .with_remote_url_override(origin_big_toml.to_string_lossy().into_owned());
    let big_toml_err = tsf_bin::ui::onboarding_routes::OnboardingInspector::inspect_repo(
        &inspector_big_toml,
        Some(&state_dir),
        "acme",
        "r14-big-toml",
    )
    .await
    .expect_err("Round-14 Standards P2-2: oversized .tsf.toml MUST fail closed on initial inspect_repo read");
    assert!(
        big_toml_err.contains(".tsf.toml") && big_toml_err.contains("exceeds maximum allowed size"),
        "Round-14 Standards P2-2: expected oversized .tsf.toml error, got: {big_toml_err}"
    );

    // 4. Round-14 Spec P1-5 end-to-end DockerRunnerBackend capability probe verification:
    //    Unprobed capability (`custom-magic`) MUST NEVER be auto-verified, and a versioned probe
    //    (`python-3-13`) MUST only verify when the image reports CAP_OK:python-3-13!
    let fake_probe_docker = tmp.path().join("fake-probe-docker.sh");
    fs::write(
        &fake_probe_docker,
        r#"#!/bin/sh
if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then
  echo 'sha256:1414141414141414141414141414141414141414141414141414141414141414|["tsf-runner@sha256:1414141414141414141414141414141414141414141414141414141414141414"]|linux|arm64'
  exit 0
fi
if [ "$1" = "run" ]; then
  # Succeed for rust + python-3-13; fail for rust-nightly!
  echo "CAP_OK:rust"
  echo "CAP_OK:python-3-13"
  echo "CAP_FAIL:rust-nightly"
  exit 0
fi
exit 0
"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&fake_probe_docker, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let state_probe = tmp.path().join("state-r14-probe");
    fs::create_dir_all(&state_probe).unwrap();
    let probe_host_toml = HOST_TOML_WITHOUT_TART_LINUX.replace(
        r#"capabilities = ["linux", "arm64", "rust", "zig", "python3"]"#,
        r#"capabilities = ["linux", "arm64", "rust", "python-3-13", "rust-nightly", "custom-magic"]"#,
    );
    fs::write(state_probe.join("host.toml"), probe_host_toml).unwrap();
    let probe_ctx = inspect_host_platforms_for_onboarding(
        Some(&state_probe),
        Some(fake_probe_docker),
        None,
        None,
    )
    .await
    .unwrap();
    let probed_caps = &probe_ctx.platforms[0].capabilities;
    assert!(
        probed_caps.contains(&tsf_policy::execution_plan::RunnerCapability::new("python-3-13").unwrap()),
        "Round-14 Spec P1-5: verified `python-3-13` MUST be present in inspected capabilities: {probed_caps:?}"
    );
    assert!(
        !probed_caps.contains(&tsf_policy::execution_plan::RunnerCapability::new("rust-nightly").unwrap()),
        "Round-14 Spec P1-5: failed `rust-nightly` probe MUST NOT be present: {probed_caps:?}"
    );
    assert!(
        !probed_caps.contains(&tsf_policy::execution_plan::RunnerCapability::new("custom-magic").unwrap()),
        "Round-14 Spec P1-5: unprobed `custom-magic` capability MUST NOT be auto-verified: {probed_caps:?}"
    );
}

#[tokio::test]
async fn codex_r15_standards_p2_1_p2_2_p2_3_and_docker_arch_mismatch_regressions() {
    use std::process::Command;
    use tsf_adapters::ci_workflow_parser::{
        MAX_ONBOARDING_WORKFLOW_TOTAL_BYTES, inspect_ci_workflows_from_git_commit_for_base_branch,
    };

    let tmp = tempfile::TempDir::new().unwrap();
    let state_dir = tmp.path().join("state-r15");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("host.toml"), HOST_TOML_WITHOUT_TART_LINUX).unwrap();

    // 1. Round-15 Standards P2-1: Overlaying `AGENTS.md` onto a checkout containing lowercase
    //    `agents.md` on case-insensitive APFS MUST fail closed in `write_confined_file` instead
    //    of modifying lowercase `agents.md`!
    let origin_case_ov = tmp.path().join("r15-case-overlay-origin.git");
    let seed_case_ov = tmp.path().join("r15-case-overlay-seed");
    assert!(
        Command::new("git")
            .args(["init", "--bare"])
            .arg(&origin_case_ov)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&seed_case_ov)
            .status()
            .unwrap()
            .success()
    );
    fs::write(seed_case_ov.join("agents.md"), "# original lowercase\n").unwrap();
    for args in [
        vec!["config", "user.email", "test@example.com"],
        vec!["config", "user.name", "Test"],
        vec!["add", "."],
        vec!["commit", "-m", "commit lowercase agents.md"],
    ] {
        assert!(
            Command::new("git")
                .current_dir(&seed_case_ov)
                .args(&args)
                .status()
                .unwrap()
                .success()
        );
    }
    assert!(
        Command::new("git")
            .current_dir(&seed_case_ov)
            .args(["remote", "add", "origin"])
            .arg(&origin_case_ov)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&seed_case_ov)
            .args(["push", "origin", "main"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&origin_case_ov)
            .args(["symbolic-ref", "HEAD", "refs/heads/main"])
            .status()
            .unwrap()
            .success()
    );
    let case_ov_sha = run_git(&seed_case_ov, &["rev-parse", "HEAD"]);
    let fake_docker = write_fake_docker_script(tmp.path());
    let executor = LiveDisposableOnboardingDryRunExecutor {
        docker_bin: fake_docker.clone(),
        remote_url_override: Some(origin_case_ov.to_string_lossy().into_owned()),
        ..Default::default()
    };
    let simple_v1_toml = "version = 1\n[git]\nbase_branch = \"main\"\nbranch_prefix = \"tsf/\"\n[runner]\npool = \"linux-standard\"\ntimeout_minutes = 15\n[preflight]\ncommands = [\"true\"]\n[[checks]]\nname = \"unit\"\ntier = \"hermetic\"\ncmd = \"true\"\n";
    let mut overlay = BTreeMap::new();
    overlay.insert("AGENTS.md".to_string(), "# uppercase overlay\n".to_string());
    let dry_res = tsf_bin::ui::onboarding_routes::OnboardingDryRunExecutor::execute_dry_run_with_admitter_and_evidence(
        &executor,
        tsf_bin::ui::onboarding_routes::OnboardingDryRunExecutionInput {
            state_dir: state_dir.clone(),
            owner: "acme".into(),
            repo: "r15-case-ov".into(),
            base_sha: case_ov_sha.clone(),
            tsf_toml: simple_v1_toml.into(),
            pool: tsf_policy::config::RunnerPool::LinuxStandard,
            repo_cfg: tsf_policy::config::RepoConfig::from_toml_str(simple_v1_toml).unwrap(),
            timeout_minutes: 5,
        },
        None,
        overlay,
    )
    .await;
    // On case-insensitive APFS, overlaying `AGENTS.md` onto `agents.md` MUST fail closed with a
    // case-mismatch error; on case-sensitive Linux filesystems they are distinct files.
    let apfs_case_insensitive = seed_case_ov.join("AGENTS.md").exists();
    if apfs_case_insensitive {
        let err = dry_res.expect_err(
            "Round-15 Standards P2-1: overlaying AGENTS.md onto lowercase agents.md on APFS MUST fail closed",
        );
        assert!(
            err.contains("case-mismatched"),
            "Round-15 Standards P2-1: expected case-mismatched error, got: {err}"
        );
    }

    // 2. Round-15 Standards P2-2: MCP committed-blob reads MUST enforce the shared 1 MiB
    //    configuration file limit identically to the wizard!
    let big_cfg_repo = tmp.path().join("r15-mcp-big-cfg");
    fs::create_dir_all(&big_cfg_repo).unwrap();
    run_git(&big_cfg_repo, &["init", "-b", "main"]);
    run_git(&big_cfg_repo, &["config", "user.email", "test@example.com"]);
    run_git(&big_cfg_repo, &["config", "user.name", "Test"]);
    fs::write(big_cfg_repo.join(".tsf.toml"), vec![b'#'; 1_100_000]).unwrap();
    run_git(&big_cfg_repo, &["add", "."]);
    run_git(&big_cfg_repo, &["commit", "-m", "oversized tsf.toml for mcp"]);
    let big_cfg_sha = run_git(&big_cfg_repo, &["rev-parse", "HEAD"]);

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let (sess, att) = {
        let guard = ledger.lock().unwrap();
        guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("acme/r15-big-cfg".into()),
                workitem_id: None,
                pinned_sha: Some(big_cfg_sha.clone()),
                harness: Some("codex".into()),
                adapter_mode: "agent_turn".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "R15 P2-2 oversized MCP config read".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r15-p2-2-big-cfg".into()),
                now_ms: 1_766_000_000_000,
            })
            .unwrap()
    };
    let turn = {
        let guard = ledger.lock().unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r15-p2-2-t1".into(),
                prompt: "Open config PR on oversized existing .tsf.toml".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: 1_766_000_000_100,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &sess.session_id,
                &t.turn_id,
                "codex",
                None,
                "agent_turn",
                None,
                false,
                None,
                1_766_000_000_101,
            )
            .unwrap();
        t
    };
    // Seed a valid legacy v1 dry-run receipt so proposal synthesis reaches the committed `.tsf.toml`
    // diff read (where the 1 MiB bound MUST reject the oversized committed `.tsf.toml`!).
    let simple_v1_sha = sha256_hex(simple_v1_toml.as_bytes());
    tsf_adapters::onboarding_receipt::write_onboarding_dry_run_check_receipt(
        &state_dir,
        &tsf_adapters::onboarding_receipt::OnboardingDryRunCheckReceipt {
            repo: "acme/r15-big-cfg".into(),
            base_sha: big_cfg_sha.clone(),
            repo_toml_sha256: simple_v1_sha,
            pool: "linux-standard".into(),
            runner_isolation: "disposable_runner".into(),
            preflight_passed: true,
            checks_passed: true,
            passed_checks: vec!["unit".into()],
            completed_at_ms: tsf_adapters::time::current_unix_ms(),
            attempt_generation: 0,
            requires_v2_receipt: false,
        },
    )
    .unwrap();
    let mcp_big = McpSessionServer::new(
        McpSessionContext::new(
            sess.session_id,
            SessionProfile::RepoOnboarding,
            "device:dev_local_uds",
        )
        .with_turn_id(&turn.turn_id)
        .with_repo("acme/r15-big-cfg")
        .with_workspace_root(big_cfg_repo)
        .with_state_dir(state_dir.clone()),
        Arc::clone(&ledger),
    )
    .with_docker_bin_override(fake_docker);
    let mcp_big_resp = mcp_big
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 151,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.open_config_pr",
                    "target": "acme/r15-big-cfg@main",
                    "base_sha": big_cfg_sha,
                    "summary": "Oversized committed .tsf.toml must fail closed in MCP",
                    "canonical_payload": {
                        "repo": "acme/r15-big-cfg",
                        "default_branch": "main",
                        "base_sha": big_cfg_sha,
                        "tsf_toml": simple_v1_toml,
                    }
                }
            }
        }))
        .unwrap();
    assert_eq!(
        mcp_big_resp["error"]["data"]["code"],
        json!("config_file_too_large"),
        "Round-15 Standards P2-2: MCP committed .tsf.toml read MUST enforce 1 MiB cap, got: {mcp_big_resp}"
    );
    let err_msg = mcp_big_resp["error"]["message"]
        .as_str()
        .unwrap_or_default();
    assert!(
        err_msg.contains("exceeds maximum allowed size"),
        "Round-15 Standards P2-2: expected size limit message, got: {mcp_big_resp}"
    );

    // 3. Round-15 Standards P2-3: Direct-Git workflow inspection entry point
    //    `inspect_ci_workflows_from_git_commit_for_base_branch` MUST enforce the centralized
    //    aggregate workflow byte budget (`MAX_ONBOARDING_WORKFLOW_TOTAL_BYTES` = 8 MiB) via
    //    `git cat-file -s` BEFORE materializing blobs!
    let big_wf_repo = tmp.path().join("r15-wf-budget");
    fs::create_dir_all(big_wf_repo.join(".github/workflows")).unwrap();
    run_git(&big_wf_repo, &["init", "-b", "main"]);
    run_git(&big_wf_repo, &["config", "user.email", "test@example.com"]);
    run_git(&big_wf_repo, &["config", "user.name", "Test"]);
    // 10 workflows x 950 KiB = ~9.5 MiB > 8 MiB aggregate cap (each individually < 1 MiB)!
    let wf_blob = vec![b' '; 950 * 1024];
    for idx in 0..10 {
        fs::write(
            big_wf_repo.join(format!(".github/workflows/wf-{idx:02}.yml")),
            &wf_blob,
        )
        .unwrap();
    }
    run_git(&big_wf_repo, &["add", "."]);
    run_git(&big_wf_repo, &["commit", "-m", "10 workflows exceeding 8 MiB total"]);
    let big_wf_sha = run_git(&big_wf_repo, &["rev-parse", "HEAD"]);
    assert_eq!(MAX_ONBOARDING_WORKFLOW_TOTAL_BYTES, 8 * 1024 * 1024);
    let direct_wf_err = inspect_ci_workflows_from_git_commit_for_base_branch(
        &big_wf_repo,
        &big_wf_sha,
        Some("main"),
    )
    .expect_err("Round-15 Standards P2-3: direct-Git workflow inspection MUST fail closed on aggregate 8 MiB budget");
    assert!(
        direct_wf_err.to_string().contains("byte budget"),
        "Round-15 Standards P2-3: expected aggregate byte budget error, got: {direct_wf_err}"
    );

    // 4. Round-15 Spec P1-2 end-to-end DockerRunnerBackend image OS/arch mismatch rejection:
    //    An ARM64 Docker image declared under an `x86_64` platform MUST fail closed with
    //    `verified = false` and ZERO verified capabilities!
    let fake_arch_mismatch_docker = tmp.path().join("fake-arch-mismatch-docker.sh");
    fs::write(
        &fake_arch_mismatch_docker,
        r#"#!/bin/sh
if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then
  echo 'sha256:1515151515151515151515151515151515151515151515151515151515151515|["tsf-runner@sha256:1515151515151515151515151515151515151515151515151515151515151515"]|linux|arm64'
  exit 0
fi
exit 0
"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&fake_arch_mismatch_docker, fs::Permissions::from_mode(0o755))
            .unwrap();
    }
    let state_arch = tmp.path().join("state-r15-arch-mismatch");
    fs::create_dir_all(&state_arch).unwrap();
    let x64_host_toml = HOST_TOML_WITHOUT_TART_LINUX.replace(
        "arch = \"arm64\"",
        "arch = \"x86_64\"",
    );
    fs::write(state_arch.join("host.toml"), x64_host_toml).unwrap();
    let arch_ctx = inspect_host_platforms_for_onboarding(
        Some(&state_arch),
        Some(fake_arch_mismatch_docker),
        None,
        None,
    )
    .await
    .unwrap();
    assert!(
        arch_ctx.platforms.iter().all(|p| !p.verified && p.capabilities.is_empty()),
        "Round-15 Spec P1-2: ARM64 image under declared x86_64 platform MUST fail closed with verified=false and zero capabilities: {:?}",
        arch_ctx.platforms
    );
}

#[tokio::test]
async fn codex_r16_standards_p2_2_p2_3_and_static_only_docker_uname_regressions() {
    use tsf_adapters::ci_workflow_parser::{
        SharedOnboardingCiPlanOptions,
        plan_onboarding_ci_migration_for_workspace_with_project_and_commit,
    };
    use tsf_adapters::onboarding_receipt::{
        OnboardingDryRunCheckReceipt, VerifyOnboardingDryRunReceiptParams,
        begin_onboarding_dry_run_attempt, empty_onboarding_extra_files_sha256,
        publish_onboarding_dry_run_receipts_atomic_if_current,
        verify_onboarding_dry_run_receipt_shared,
    };
    use tsf_policy::ci_migration::{
        CiMigrationOperatorAcknowledgments, DryRunGroupExecutionEvidence,
        OnboardingDryRunCheckReceiptV2,
    };
    use tsf_policy::config::{
        AutonomyMode, ProjectEntry, ProjectRepoEntry, RepoConfig, RepoRole, RunnerPool,
        ScheduledTicketPolicy,
    };
    use tsf_policy::identity::{GitHostId, RepositoryRef};

    let tmp = tempfile::TempDir::new().unwrap();
    let state_dir = tmp.path().join("state-r16");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("host.toml"), HOST_TOML_WITHOUT_TART_LINUX).unwrap();

    // 1. Round-16 Standards P2-2: Proposed `.tsf.toml` > 1 MiB AND proposed `extra_files` > 1 MiB
    //    MUST fail closed with `config_file_too_large` in wizard `dry-run`, wizard `open-config-pr`,
    //    AND MCP `onboarding.open_config_pr`!
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let ui_state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(ProjectsConfig {
                version: 1,
                projects: vec![],
            })),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1000,
        })
        .with_state_dir(state_dir.clone()),
    );
    let router = build_local_helper_router(
        Arc::clone(&ui_state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let base_sha = "1616161616161616161616161616161616161616";
    let huge_tsf_toml = format!(
        "version = 1\n[git]\nbase_branch = \"main\"\nbranch_prefix = \"tsf/\"\n[runner]\npool = \"linux-standard\"\ntimeout_minutes = 15\n[[checks]]\nname = \"u\"\ntier = \"hermetic\"\ncmd = \"true\"\n# {}\n",
        "x".repeat(1_100_000)
    );
    let small_v1_toml = "version = 1\n[git]\nbase_branch = \"main\"\nbranch_prefix = \"tsf/\"\n[runner]\npool = \"linux-standard\"\ntimeout_minutes = 15\n[preflight]\ncommands = [\"true\"]\n[[checks]]\nname = \"lint\"\ntier = \"hermetic\"\ncmd = \"cargo clippy\"\n[[checks]]\nname = \"test\"\ntier = \"hermetic\"\ncmd = \"cargo test\"\n";
    let mut huge_extra = BTreeMap::new();
    huge_extra.insert("AGENTS.md".to_string(), "a".repeat(1_100_000));

    let (dry_huge_toml_status, dry_huge_toml_body) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "acme/r16-big",
            "base_sha": base_sha,
            "tsf_toml": huge_tsf_toml,
        }),
    )
    .await;
    assert_eq!(dry_huge_toml_status, StatusCode::BAD_REQUEST);
    assert_eq!(
        dry_huge_toml_body["code"],
        json!("config_file_too_large"),
        "Round-16 Standards P2-2: dry-run >1 MiB proposed .tsf.toml MUST return config_file_too_large: {dry_huge_toml_body}"
    );

    let (dry_huge_extra_status, dry_huge_extra_body) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "acme/r16-big",
            "base_sha": base_sha,
            "tsf_toml": small_v1_toml,
            "extra_files": huge_extra,
        }),
    )
    .await;
    assert_eq!(dry_huge_extra_status, StatusCode::BAD_REQUEST);
    assert!(
        dry_huge_extra_body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("exceeds maximum allowed size"),
        "Round-16 Standards P2-2: dry-run >1 MiB proposed AGENTS.md MUST fail closed: {dry_huge_extra_body}"
    );

    let draft_proj = ProjectEntry {
        project_id: "r16-big".into(),
        enabled: true,
        autonomy_mode: AutonomyMode::HumanMerge,
        max_timeout_minutes: 30,
        max_concurrent_workitems: 2,
        explore_auto_ready: false,
        schedules_enabled: false,
        max_scheduled_runs_per_day: 2,
        scheduled_ticket_policy: ScheduledTicketPolicy::Intake,
        ci: Default::default(),
        ticket_tracker: None,
        ticket_tracker_repository: None,
        operator_acknowledged_protection_limitations: false,
        models: None,
        testflight: None,
        feature_planning: Default::default(),
        public_sanitization: Default::default(),
        repos: vec![ProjectRepoEntry {
            git_host: Some("github".into()),
            repository: Some("acme/r16-big".into()),
            owner: String::new(),
            name: String::new(),
            role: RepoRole::Primary,
        }],
    };
    let (pr_huge_extra_status, pr_huge_extra_body) = post_local_json(
        &router,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "acme/r16-big",
            "default_branch": "main",
            "base_sha": base_sha,
            "tsf_toml": small_v1_toml,
            "extra_files": huge_extra,
            "project_entry": draft_proj,
        }),
    )
    .await;
    assert_eq!(pr_huge_extra_status, StatusCode::BAD_REQUEST);
    assert_eq!(
        pr_huge_extra_body["code"],
        json!("config_file_too_large"),
        "Round-16 Standards P2-2: wizard open-config-pr >1 MiB AGENTS.md MUST return config_file_too_large: {pr_huge_extra_body}"
    );

    // MCP `onboarding.open_config_pr` with >1 MiB proposed AGENTS.md MUST ALSO return `config_file_too_large`!
    let mcp_ws = tmp.path().join("r16-mcp-ws");
    fs::create_dir_all(&mcp_ws).unwrap();
    run_git(&mcp_ws, &["init", "-b", "main"]);
    run_git(&mcp_ws, &["config", "user.email", "test@example.com"]);
    run_git(&mcp_ws, &["config", "user.name", "Test"]);
    fs::write(mcp_ws.join("README.md"), "# r16\n").unwrap();
    run_git(&mcp_ws, &["add", "."]);
    run_git(&mcp_ws, &["commit", "-m", "init"]);
    let mcp_sha = run_git(&mcp_ws, &["rev-parse", "HEAD"]);
    let (sess, att) = {
        let guard = ledger.lock().unwrap();
        guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("acme/r16-big".into()),
                workitem_id: None,
                pinned_sha: Some(mcp_sha.clone()),
                harness: Some("codex".into()),
                adapter_mode: "agent_turn".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "R16 P2-2 oversized proposed AGENTS.md".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r16-p2-2-mcp".into()),
                now_ms: 1_766_000_000_000,
            })
            .unwrap()
    };
    let turn = {
        let guard = ledger.lock().unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r16-p2-2-t1".into(),
                prompt: "Open config PR with huge AGENTS.md".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: 1_766_000_000_100,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &sess.session_id,
                &t.turn_id,
                "codex",
                None,
                "agent_turn",
                None,
                false,
                None,
                1_766_000_000_101,
            )
            .unwrap();
        t
    };
    let mcp_srv = McpSessionServer::new(
        McpSessionContext::new(
            sess.session_id,
            SessionProfile::RepoOnboarding,
            "device:dev_local_uds",
        )
        .with_turn_id(&turn.turn_id)
        .with_repo("acme/r16-big")
        .with_workspace_root(mcp_ws)
        .with_state_dir(state_dir.clone()),
        Arc::clone(&ledger),
    );
    let mcp_huge_resp = mcp_srv
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 161,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.open_config_pr",
                    "target": "acme/r16-big@main",
                    "base_sha": mcp_sha,
                    "summary": "Huge proposed AGENTS.md must fail closed",
                    "canonical_payload": {
                        "repo": "acme/r16-big",
                        "default_branch": "main",
                        "base_sha": mcp_sha,
                        "tsf_toml": small_v1_toml,
                        "extra_files": huge_extra,
                        "project_entry": draft_proj,
                    }
                }
            }
        }))
        .unwrap();
    assert_eq!(
        mcp_huge_resp["error"]["data"]["code"],
        json!("config_file_too_large"),
        "Round-16 Standards P2-2: MCP onboarding.open_config_pr >1 MiB AGENTS.md MUST return config_file_too_large: {mcp_huge_resp}"
    );

    // 2. Round-16 Standards P2-3: Mismatched V1 `passed_checks` (["lint", "test"]) vs V2
    //    `passed_checks` (["lint"]) MUST fail closed during receipt verification!
    let fake_docker = write_fake_docker_script(tmp.path());
    let host_ctx = inspect_host_platforms_for_onboarding(
        Some(&state_dir),
        Some(fake_docker),
        None,
        None,
    )
    .await
    .unwrap();
    let ws_r16 = tmp.path().join("ws-r16-p2-3");
    fs::create_dir_all(ws_r16.join(".github/workflows")).unwrap();
    fs::write(
        ws_r16.join(".github/workflows/ci.yml"),
        "name: CI\non:\n  pull_request:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo clippy && cargo test\n",
    )
    .unwrap();
    let cfg_r16 = RepoConfig::from_toml_str(small_v1_toml).unwrap();
    let toml_sha = sha256_hex(small_v1_toml.as_bytes());
    let empty_overlay = empty_onboarding_extra_files_sha256();
    let plan_r16 = plan_onboarding_ci_migration_for_workspace_with_project_and_commit(
        &ws_r16,
        None,
        &cfg_r16,
        &host_ctx,
        &SharedOnboardingCiPlanOptions {
            publish_base_checks: Some(false),
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                ..Default::default()
            },
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let attempt_gen =
        begin_onboarding_dry_run_attempt(&state_dir, "acme", "r16-checks", base_sha, &toml_sha)
            .unwrap();
    let plat = host_ctx.platforms[0].clone();
    let mut plat_revs = BTreeMap::new();
    plat_revs.insert(plat.id.clone(), plat.platform_revision.clone());
    let mut img_revs = BTreeMap::new();
    img_revs.insert(plat.id.clone(), plat.image_revision.clone());
    let mut group_execs = BTreeMap::new();
    group_execs.insert(
        "default".to_string(),
        DryRunGroupExecutionEvidence {
            group_name: "default".to_string(),
            platform_id: plat.id.clone(),
            platform_revision: plat.platform_revision.clone(),
            image_revision: plat.image_revision.clone(),
            runner_isolation: plat.isolation,
            legacy_pool: Some(RunnerPool::LinuxStandard),
        },
    );
    let v1_rec = OnboardingDryRunCheckReceipt {
        repo: "acme/r16-checks".into(),
        base_sha: base_sha.into(),
        repo_toml_sha256: toml_sha.clone(),
        pool: "linux-standard".into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["lint".into(), "test".into()],
        completed_at_ms: tsf_adapters::time::current_unix_ms(),
        attempt_generation: attempt_gen,
        requires_v2_receipt: true,
    };
    let v2_rec_mismatch = OnboardingDryRunCheckReceiptV2 {
        repository: RepositoryRef::new(GitHostId::github(), "acme/r16-checks", None).unwrap(),
        attempt_generation: attempt_gen,
        base_sha: base_sha.into(),
        tsf_toml_sha256: toml_sha.clone(),
        extra_files_sha256: empty_overlay.clone(),
        dry_run_checks_sha256: "placeholder".into(),
        verified_at_ms: tsf_adapters::time::current_unix_ms(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["lint".into()], // Missing "test"!
        platform_revisions: plat_revs,
        image_revisions: img_revs,
        group_executions: group_execs,
        coverage_matrix_sha256: plan_r16.coverage_matrix_sha256.clone(),
    };
    publish_onboarding_dry_run_receipts_atomic_if_current(
        &state_dir,
        &v1_rec,
        Some((&v2_rec_mismatch, &plan_r16, false)),
        attempt_gen,
    )
    .unwrap()
    .expect("publish v1+v2");
    let checks_err = verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
        state_dir: &state_dir,
        owner: "acme",
        repo: "r16-checks",
        expected_base_sha: base_sha,
        expected_tsf_toml_sha256: &toml_sha,
        repo_cfg: &cfg_r16,
        expected_extra_files_sha256: Some(&empty_overlay),
        expected_publish_base_checks: Some(false),
        expected_plan: Some(&plan_r16),
        pinned_workspace_root: Some(&ws_r16),
        live_host_platforms: Some(&host_ctx.platforms),
        live_capacity_groups: Some(&host_ctx.capacity_groups),
        live_host_probe: None,
        expected_git_host: Some(&GitHostId::github()),
        expected_repo_default_branch: None,
        live_default_branch_probe: None,
    })
    .expect_err("Round-16 Standards P2-3: V1 vs V2 passed_checks mismatch MUST fail closed");
    assert!(
        checks_err.contains("passed_checks"),
        "Round-16 Standards P2-3: expected passed_checks mismatch error, got: {checks_err}"
    );

    // 3. Round-16 Spec P1-7: Static-only Docker platform (`capabilities = ["linux", "arm64"]`,
    //    ZERO tool probes!) MUST STILL execute the container runtime `uname -s`/`uname -m` check
    //    and fail closed when runtime reports `PLATFORM_MISMATCH:linux:x86_64`!
    let fake_static_mismatch = tmp.path().join("fake-static-uname-mismatch.sh");
    fs::write(
        &fake_static_mismatch,
        r#"#!/bin/sh
if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then
  echo 'sha256:1616161616161616161616161616161616161616161616161616161616161616|["tsf-runner@sha256:1616161616161616161616161616161616161616161616161616161616161616"]|linux|arm64'
  exit 0
fi
if [ "$1" = "run" ]; then
  case "$*" in
    *DOCKER-USER*)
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
      ;;
    *)
      echo "PLATFORM_MISMATCH:linux:x86_64"
      exit 0
      ;;
  esac
fi
exit 0
"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&fake_static_mismatch, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let state_static = tmp.path().join("state-r16-static");
    fs::create_dir_all(&state_static).unwrap();
    let static_only_host_toml = HOST_TOML_WITHOUT_TART_LINUX
        .replace(
            r#"capabilities = ["linux", "arm64", "rust", "zig", "python3"]"#,
            r#"capabilities = ["linux", "arm64"]"#,
        )
        .replace(
            r#"capabilities = ["linux", "arm64", "rust", "zig", "python3", "node22", "playwright-chromium"]"#,
            r#"capabilities = ["linux", "arm64"]"#,
        );
    fs::write(state_static.join("host.toml"), static_only_host_toml).unwrap();
    let static_ctx = inspect_host_platforms_for_onboarding(
        Some(&state_static),
        Some(fake_static_mismatch),
        None,
        None,
    )
    .await
    .unwrap();
    assert!(
        static_ctx
            .platforms
            .iter()
            .all(|p| !p.verified && p.capabilities.is_empty()),
        "Round-16 Spec P1-7: static-only Docker platform MUST still execute runtime uname check and fail closed on mismatch: {:?}",
        static_ctx.platforms
    );

    // 4. Round-16 Spec P2-4: End-to-end DockerRunnerBackend inspection on a nightly Rust image
    //    declaring `["linux", "arm64", "rust", "rust-nightly"]` MUST succeed with `verified = true`,
    //    producing `["linux", "arm64", "rust", "rust-nightly"]` (and NOT `rust-stable`)!
    let fake_nightly_docker = tmp.path().join("fake-nightly-rust-docker.sh");
    fs::write(
        &fake_nightly_docker,
        r#"#!/bin/sh
if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then
  echo 'sha256:1717171717171717171717171717171717171717171717171717171717171717|["tsf-runner@sha256:1717171717171717171717171717171717171717171717171717171717171717"]|linux|arm64'
  exit 0
fi
if [ "$1" = "run" ]; then
  case "$*" in
    *DOCKER-USER*)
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
      ;;
    *)
      echo "CAP_OK:rust"
      echo "CAP_OK:rust-nightly"
      exit 0
      ;;
  esac
fi
exit 0
"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&fake_nightly_docker, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let state_nightly = tmp.path().join("state-r16-nightly");
    fs::create_dir_all(&state_nightly).unwrap();
    let nightly_host_toml = HOST_TOML_WITHOUT_TART_LINUX.replace(
        r#"capabilities = ["linux", "arm64", "rust", "zig", "python3"]"#,
        r#"capabilities = ["linux", "arm64", "rust", "rust-nightly"]"#,
    );
    fs::write(state_nightly.join("host.toml"), nightly_host_toml).unwrap();
    let nightly_ctx = inspect_host_platforms_for_onboarding(
        Some(&state_nightly),
        Some(fake_nightly_docker),
        None,
        None,
    )
    .await
    .unwrap();
    let base_plat = nightly_ctx
        .platforms
        .iter()
        .find(|p| p.id.0 == "studio-linux-base")
        .expect("studio-linux-base");
    assert!(
        base_plat.verified,
        "Round-16 Spec P2-4: nightly platform declaring [rust, rust-nightly] MUST verify cleanly: {base_plat:?}"
    );
    assert!(
        base_plat
            .capabilities
            .contains(&tsf_policy::execution_plan::RunnerCapability::new("rust").unwrap())
            && base_plat
                .capabilities
                .contains(&tsf_policy::execution_plan::RunnerCapability::new("rust-nightly").unwrap())
            && !base_plat
                .capabilities
                .contains(&tsf_policy::execution_plan::RunnerCapability::new("rust-stable").unwrap()),
        "Round-16 Spec P2-4: nightly platform MUST have [rust, rust-nightly] and NOT rust-stable: {:?}",
        base_plat.capabilities
    );
}

#[tokio::test]
async fn codex_r17_standards_p2_1_to_p2_4_regressions() {
    use tsf_adapters::ci_workflow_parser::{
        SharedOnboardingCiPlanOptions,
        plan_onboarding_ci_migration_for_workspace_with_project_and_commit,
    };
    use tsf_adapters::mcp_session::{
        McpSessionContext, McpSessionServer, onboarding_pinned_workspace_meta_path,
    };
    use tsf_adapters::onboarding_receipt::{
        OnboardingDryRunCheckReceipt, VerifyOnboardingDryRunReceiptParams,
        begin_onboarding_dry_run_attempt, empty_onboarding_extra_files_sha256,
        publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch,
        verify_onboarding_dry_run_receipt_shared,
    };
    use tsf_bin::ui::onboarding_routes::compute_wizard_onboarding_ci_migration_plan_with_commit;
    use tsf_policy::ci_migration::{
        CiMigrationOperatorAcknowledgments, DryRunGroupExecutionEvidence,
        OnboardingDryRunCheckReceiptV2,
    };
    use tsf_policy::config::{ProjectsConfig, RepoConfig, RunnerPool};
    use tsf_policy::execution_plan::{PlatformId, RunnerIsolationProfile};
    use tsf_policy::identity::{GitHostId, RepositoryRef};

    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("host.toml"), HOST_TOML_WITHOUT_TART_LINUX).unwrap();
    let fake_docker = write_fake_docker_script(tmp.path());
    let host_ctx = inspect_host_platforms_for_onboarding(
        Some(&state_dir),
        Some(fake_docker.clone()),
        None,
        None,
    )
    .await
    .unwrap();
    // 1. Round-17 Standards P2-1: Caller-supplied `options.repo_default_branch` MUST NEVER
    //    override the host-inspected repository default branch in EITHER MCP or wizard flows!
    let ws_p21 = tmp.path().join("ws-p21");
    fs::create_dir_all(ws_p21.join(".github/workflows")).unwrap();
    fs::write(
        ws_p21.join(".github/workflows/ci.yml"),
        "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    run_git(&ws_p21, &["init", "-b", "main"]);
    run_git(&ws_p21, &["config", "user.email", "test@example.com"]);
    run_git(&ws_p21, &["config", "user.name", "Test"]);
    run_git(&ws_p21, &["add", "."]);
    run_git(&ws_p21, &["commit", "-m", "init"]);
    let base_sha = run_git(&ws_p21, &["rev-parse", "HEAD"]);
    let base_sha = base_sha.as_str();
    let meta_path =
        onboarding_pinned_workspace_meta_path(&state_dir, "acme", "p21-repo", base_sha).unwrap();
    fs::create_dir_all(meta_path.parent().unwrap()).unwrap();
    fs::write(
        &meta_path,
        serde_json::json!({ "default_branch": "main", "base_sha": base_sha }).to_string(),
    )
    .unwrap();
    let simple_toml = r#"version = 2
[git]
base_branch = "develop"
branch_prefix = "tsf/"
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [{ name = "t", tier = "hermetic", cmd = "cargo test" }]
"#;
    let spoofed_opts = SharedOnboardingCiPlanOptions {
        repo_default_branch: Some("develop".to_string()),
        ..Default::default()
    };
    let wizard_err = compute_wizard_onboarding_ci_migration_plan_with_commit(
        Some(&state_dir),
        Some("acme/p21-repo"),
        &ws_p21,
        Some(base_sha),
        simple_toml,
        &host_ctx,
        &spoofed_opts,
    )
    .expect_err("Round-17 Standards P2-1: wizard planner MUST reject caller repo_default_branch override");
    assert!(
        wizard_err.contains("disagrees with host-inspected repository default branch"),
        "unexpected wizard error: {wizard_err}"
    );

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open_in_memory().expect("open in-memory ledger"),
    ));
    let (sess, _att) = {
        let guard = ledger.lock().unwrap();
        guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("acme/p21-repo".into()),
                workitem_id: None,
                pinned_sha: Some(base_sha.into()),
                harness: Some("codex".into()),
                adapter_mode: "agent_turn".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "R17 P2-1 default branch override".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r17-p2-1-mcp".into()),
                now_ms: 1_766_000_000_000,
            })
            .unwrap()
    };
    let mcp_server = McpSessionServer::new(
        McpSessionContext::new(
            sess.session_id,
            SessionProfile::RepoOnboarding,
            "device:dev_local_uds",
        )
        .with_repo("acme/p21-repo")
        .with_workspace_root(ws_p21.clone())
        .with_state_dir(state_dir.clone()),
        Arc::clone(&ledger),
    )
    .with_docker_bin_override(fake_docker.clone())
    .with_companion_repo_verifier(Arc::new(StaticLiveDefaultBranchVerifier {
        default_branch: "main".to_string(),
        head_sha: Some(base_sha.to_string()),
    }));
    let mcp_resp = mcp_server
        .handle_jsonrpc_request(&serde_json::json!({
            "jsonrpc": "2.0",
            "id": 171,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_RUN_VALIDATION,
                "arguments": {
                    "target_kind": "ci_migration_plan",
                    "content": simple_toml,
                    "options": {
                        "repo_default_branch": "develop"
                    }
                }
            }
        }))
        .unwrap();
    let mcp_sc = &mcp_resp["result"]["structuredContent"];
    assert_eq!(
        mcp_sc["valid"],
        json!(false),
        "Round-17 Standards P2-1: MCP ci_migration_plan MUST fail validation on caller repo_default_branch override: {mcp_resp}"
    );
    let mcp_errors_str = mcp_sc["errors"].to_string();
    assert!(
        mcp_errors_str.contains("disagrees with host-inspected repository default branch"),
        "Round-17 Standards P2-1: MCP ci_migration_plan error MUST cite host-inspected default branch mismatch: {mcp_resp}"
    );

    // 2. Round-17 Standards P2-2: Shared / MCP preview planning MUST enforce registered
    //    `ProjectEntry` ceiling validation (`validate_against_project`) and timeout cap!
    let strict_projects = ProjectsConfig::from_toml_str(
        r#"version = 1
[[projects]]
project_id = "acme-strict"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 10
max_concurrent_workitems = 1
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 1
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "acme"
name = "p21-repo"
role = "primary"
"#,
    )
    .unwrap();
    let strict_project = &strict_projects.projects[0];
    let cfg_exceeding_ceiling = RepoConfig::from_toml_str(simple_toml).unwrap(); // timeout_minutes = 15 > 10
    let ceiling_err = plan_onboarding_ci_migration_for_workspace_with_project_and_commit(
        &ws_p21,
        Some(base_sha),
        &cfg_exceeding_ceiling,
        &host_ctx,
        &SharedOnboardingCiPlanOptions::default(),
        Some(strict_project),
    )
    .expect_err("Round-17 Standards P2-2: shared/MCP preview MUST reject candidate exceeding project max_timeout_minutes");
    assert!(
        ceiling_err.to_string().contains("ceiling") || ceiling_err.to_string().contains("timeout"),
        "unexpected project ceiling error: {ceiling_err}"
    );

    // 3. Round-17 Standards P2-3 & P2-4: Shared V2 receipt verification MUST reject BOTH
    //    `runner_isolation` drift AND missing Check group execution records!
    let two_group_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "group-a"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [{ name = "a", tier = "hermetic", cmd = "cargo test" }]
[[check_groups]]
name = "group-b"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [{ name = "b", tier = "hermetic", cmd = "cargo clippy" }]
"#;
    let two_group_cfg = RepoConfig::from_toml_str(two_group_toml).unwrap();
    let two_group_sha = sha256_hex(two_group_toml.as_bytes());
    let empty_overlay = empty_onboarding_extra_files_sha256();
    let plan_two = plan_onboarding_ci_migration_for_workspace_with_project_and_commit(
        &ws_p21,
        Some(base_sha),
        &two_group_cfg,
        &host_ctx,
        &SharedOnboardingCiPlanOptions {
            publish_base_checks: Some(true),
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                ..Default::default()
            },
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let plat = host_ctx.platforms[0].clone();
    let mut plat_revs = BTreeMap::new();
    plat_revs.insert(plat.id.clone(), plat.platform_revision.clone());
    let mut img_revs = BTreeMap::new();
    img_revs.insert(plat.id.clone(), plat.image_revision.clone());

    // Case P2-3: `runner_isolation` mismatch (`DisposableVmSoftnet` vs live `ContainerEgressGuarded`)!
    let gen_iso = begin_onboarding_dry_run_attempt(
        &state_dir,
        "acme",
        "r17-iso",
        base_sha,
        &two_group_sha,
    )
    .unwrap();
    let mut iso_execs = BTreeMap::new();
    for g in ["group-a", "group-b"] {
        iso_execs.insert(
            g.to_string(),
            DryRunGroupExecutionEvidence {
                group_name: g.to_string(),
                platform_id: plat.id.clone(),
                platform_revision: plat.platform_revision.clone(),
                image_revision: plat.image_revision.clone(),
                runner_isolation: RunnerIsolationProfile::DisposableVmSoftnet, // DRIFTED from live!
                legacy_pool: Some(RunnerPool::LinuxStandard),
            },
        );
    }
    let v1_iso = OnboardingDryRunCheckReceipt {
        repo: "acme/r17-iso".into(),
        base_sha: base_sha.into(),
        repo_toml_sha256: two_group_sha.clone(),
        pool: "linux-standard".into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["group-a/a".into(), "group-b/b".into()],
        completed_at_ms: tsf_adapters::time::current_unix_ms(),
        attempt_generation: gen_iso,
        requires_v2_receipt: true,
    };
    let v2_iso = OnboardingDryRunCheckReceiptV2 {
        repository: RepositoryRef::new(GitHostId::github(), "acme/r17-iso", None).unwrap(),
        attempt_generation: gen_iso,
        base_sha: base_sha.into(),
        tsf_toml_sha256: two_group_sha.clone(),
        extra_files_sha256: empty_overlay.clone(),
        dry_run_checks_sha256: "placeholder".into(),
        verified_at_ms: tsf_adapters::time::current_unix_ms(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["group-a/a".into(), "group-b/b".into()],
        platform_revisions: plat_revs.clone(),
        image_revisions: img_revs.clone(),
        group_executions: iso_execs,
        coverage_matrix_sha256: plan_two.coverage_matrix_sha256.clone(),
    };
    publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch(
        &state_dir,
        &v1_iso,
        Some((&v2_iso, &plan_two, true)),
        Some("main"),
        gen_iso,
    )
    .unwrap()
    .expect("publish iso");
    let iso_err = verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
        state_dir: &state_dir,
        owner: "acme",
        repo: "r17-iso",
        expected_base_sha: base_sha,
        expected_tsf_toml_sha256: &two_group_sha,
        repo_cfg: &two_group_cfg,
        expected_extra_files_sha256: Some(&empty_overlay),
        expected_publish_base_checks: Some(true),
        expected_plan: Some(&plan_two),
        pinned_workspace_root: Some(&ws_p21),
        live_host_platforms: Some(&host_ctx.platforms),
        live_capacity_groups: Some(&host_ctx.capacity_groups),
        live_host_probe: None,
        expected_git_host: Some(&GitHostId::github()),
        expected_repo_default_branch: Some("main"),
        live_default_branch_probe: None,
    })
    .expect_err("Round-17 Standards P2-3: V2 runner_isolation drift MUST fail closed");
    assert!(
        iso_err.contains("runner_isolation"),
        "expected runner_isolation drift error, got: {iso_err}"
    );

    // Case P2-4: Missing `group-b` execution record (even though only `group-a` backs a migrated job)!
    let gen_missing = begin_onboarding_dry_run_attempt(
        &state_dir,
        "acme",
        "r17-missing-group",
        base_sha,
        &two_group_sha,
    )
    .unwrap();
    let mut partial_execs = BTreeMap::new();
    partial_execs.insert(
        "group-a".to_string(),
        DryRunGroupExecutionEvidence {
            group_name: "group-a".to_string(),
            platform_id: PlatformId::new(&plat.id.0).unwrap(),
            platform_revision: plat.platform_revision.clone(),
            image_revision: plat.image_revision.clone(),
            runner_isolation: plat.isolation,
            legacy_pool: Some(RunnerPool::LinuxStandard),
        },
    );
    let v1_missing = OnboardingDryRunCheckReceipt {
        repo: "acme/r17-missing-group".into(),
        base_sha: base_sha.into(),
        repo_toml_sha256: two_group_sha.clone(),
        pool: "linux-standard".into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["group-a/a".into(), "group-b/b".into()],
        completed_at_ms: tsf_adapters::time::current_unix_ms(),
        attempt_generation: gen_missing,
        requires_v2_receipt: true,
    };
    let v2_missing = OnboardingDryRunCheckReceiptV2 {
        repository: RepositoryRef::new(GitHostId::github(), "acme/r17-missing-group", None)
            .unwrap(),
        attempt_generation: gen_missing,
        base_sha: base_sha.into(),
        tsf_toml_sha256: two_group_sha.clone(),
        extra_files_sha256: empty_overlay.clone(),
        dry_run_checks_sha256: "placeholder".into(),
        verified_at_ms: tsf_adapters::time::current_unix_ms(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["group-a/a".into(), "group-b/b".into()],
        platform_revisions: plat_revs,
        image_revisions: img_revs,
        group_executions: partial_execs, // Missing `group-b`!
        coverage_matrix_sha256: plan_two.coverage_matrix_sha256.clone(),
    };
    publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch(
        &state_dir,
        &v1_missing,
        Some((&v2_missing, &plan_two, true)),
        Some("main"),
        gen_missing,
    )
    .unwrap()
    .expect("publish missing-group");
    let missing_err =
        verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
            state_dir: &state_dir,
            owner: "acme",
            repo: "r17-missing-group",
            expected_base_sha: base_sha,
            expected_tsf_toml_sha256: &two_group_sha,
            repo_cfg: &two_group_cfg,
            expected_extra_files_sha256: Some(&empty_overlay),
            expected_publish_base_checks: Some(true),
            expected_plan: Some(&plan_two),
            pinned_workspace_root: Some(&ws_p21),
            live_host_platforms: Some(&host_ctx.platforms),
            live_capacity_groups: Some(&host_ctx.capacity_groups),
            live_host_probe: None,
            expected_git_host: Some(&GitHostId::github()),
            expected_repo_default_branch: Some("main"),
            live_default_branch_probe: None,
        })
        .expect_err("Round-17 Standards P2-4: V2 receipt omitting a configured Check group MUST fail closed");
    assert!(
        missing_err.contains("group_executions keys"),
        "expected missing Check group error, got: {missing_err}"
    );
}

#[tokio::test]
async fn codex_r18_standards_p2_1_p2_2_p2_3_regressions() {
    use tsf_adapters::onboarding_receipt::verify_all_declared_checks_in_receipt;
    use tsf_bin::ui::onboarding_routes::{
        LiveDisposableOnboardingDryRunExecutor, OnboardingDryRunExecutionInput,
        OnboardingDryRunExecutor,
    };
    use tsf_policy::config::{ProjectsConfig, RepoConfig, RunnerPool};

    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("host.toml"), HOST_TOML_WITHOUT_TART_LINUX).unwrap();
    let fake_docker = write_fake_docker_script(tmp.path());

    // 1. Round-18 Standards P2-2: Unambiguous 1-to-1 check evidence matching for grouped configs —
    //    a single `"a/b"` entry MUST NOT satisfy both `(group="a", check="b")` and
    //    `(group="c", check="a/b")`, and unqualified names MUST be rejected on grouped configs!
    let ambiguous_grouped_cfg = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "a"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [{ name = "b", tier = "hermetic", cmd = "cargo test" }]
[[check_groups]]
name = "c"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [{ name = "a/b", tier = "hermetic", cmd = "cargo clippy" }]
"#,
    )
    .unwrap();
    assert!(
        verify_all_declared_checks_in_receipt(&ambiguous_grouped_cfg, &["a/b".to_string()])
            .is_err(),
        "Round-18 Standards P2-2: single `a/b` MUST NOT satisfy both (a, b) and (c, a/b)"
    );
    assert!(
        verify_all_declared_checks_in_receipt(
            &ambiguous_grouped_cfg,
            &["b".to_string(), "a/b".to_string()],
        )
        .is_err(),
        "Round-18 Standards P2-2: unqualified check names MUST be rejected on grouped configs"
    );
    assert!(
        verify_all_declared_checks_in_receipt(
            &ambiguous_grouped_cfg,
            &["a/b".to_string(), "c/a/b".to_string()],
        )
        .is_ok(),
        "Round-18 Standards P2-2: exact qualified `a/b` + `c/a/b` MUST pass 1-to-1"
    );

    // 2. Round-18 Standards P2-1: Direct wizard dry-run (WITHOUT prior `/onboarding/inspect`
    //    snapshot metadata or bare mirror) MUST resolve authoritative `repo_default_branch`
    //    (`main`) from the remote/scratch checkout even when `.tsf.toml` sets `base_branch = "develop"`!
    let origin_bare = tmp.path().join("r18-direct-origin.git");
    let seed_repo = tmp.path().join("r18-direct-seed");
    fs::create_dir_all(&origin_bare).unwrap();
    fs::create_dir_all(seed_repo.join(".github/workflows")).unwrap();
    run_git(&origin_bare, &["init", "--bare", "-b", "main"]);
    run_git(&seed_repo, &["init", "-b", "main"]);
    run_git(&seed_repo, &["config", "user.email", "test@example.com"]);
    run_git(&seed_repo, &["config", "user.name", "Test"]);
    fs::write(
        seed_repo.join(".github/workflows/ci.yml"),
        "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    run_git(&seed_repo, &["add", "."]);
    run_git(&seed_repo, &["commit", "-m", "init"]);
    run_git(&seed_repo, &["remote", "add", "origin", origin_bare.to_str().unwrap()]);
    run_git(&seed_repo, &["push", "-u", "origin", "main"]);
    let direct_sha = run_git(&seed_repo, &["rev-parse", "HEAD"]);

    let develop_toml = r#"version = 2
[git]
base_branch = "develop"
branch_prefix = "tsf/"
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [{ name = "t", tier = "hermetic", cmd = "cargo test" }]
"#;
    let develop_cfg = RepoConfig::from_toml_str(develop_toml).unwrap();
    let executor = LiveDisposableOnboardingDryRunExecutor {
        docker_bin: fake_docker.clone(),
        remote_url_override: Some(origin_bare.to_string_lossy().into_owned()),
        ..Default::default()
    };
    let (exec_out, v2_ev) = executor
        .execute_dry_run_with_admitter_and_evidence(
            OnboardingDryRunExecutionInput {
                owner: "acme".into(),
                repo: "r18-direct".into(),
                base_sha: direct_sha.clone(),
                tsf_toml: develop_toml.into(),
                repo_cfg: develop_cfg,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: 15,
                state_dir: state_dir.clone(),
            },
            None,
            BTreeMap::new(),
        )
        .await
        .unwrap();
    assert!(exec_out.checks_passed);
    assert_eq!(
        v2_ev.repo_default_branch.as_deref(),
        Some("main"),
        "Round-18 Standards P2-1: direct wizard dry-run MUST resolve authoritative remote default_branch='main' without prior inspect metadata"
    );

    // 3. Round-18 Standards P2-3: `POST /local/v1/onboarding/dry-run` MUST enforce draft
    //    `req.project_entry` ceiling (`max_timeout_minutes = 10` rejects `timeout_minutes = 15`)!
    let draft_strict_projects = ProjectsConfig::from_toml_str(
        r#"version = 1
[[projects]]
project_id = "acme-draft-strict"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 10
max_concurrent_workitems = 1
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 1
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "acme"
name = "r18-direct"
role = "primary"
"#,
    )
    .unwrap();
    let draft_entry = &draft_strict_projects.projects[0];
    let ledger = Arc::new(std::sync::Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let ui_state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(ProjectsConfig {
                version: 1,
                projects: vec![],
            })),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1000,
        })
        .with_state_dir(state_dir.clone())
        .with_onboarding_dry_run_executor(Arc::new(executor)),
    );
    let router = build_local_helper_router(
        Arc::clone(&ui_state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let (status, body_json) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "acme/r18-direct",
            "base_sha": direct_sha,
            "tsf_toml": develop_toml,
            "project_entry": draft_entry,
        }),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "Round-18 Standards P2-3: dry-run MUST reject candidate exceeding draft project_entry max_timeout_minutes: {body_json}"
    );
    assert_eq!(
        body_json["code"],
        json!("project_ceiling_exceeded"),
        "expected project_ceiling_exceeded, got: {body_json}"
    );
}

#[tokio::test]
async fn codex_r19_standards_p1_1_and_p1_2_regressions() {
    use tsf_adapters::ci_workflow_parser::{
        SharedOnboardingCiPlanOptions,
        plan_onboarding_ci_migration_for_workspace_with_project_and_commit,
    };
    use tsf_adapters::mcp_session::onboarding_pinned_workspace_meta_path;
    use tsf_adapters::onboarding_receipt::{
        OnboardingDryRunCheckReceipt, VerifyOnboardingDryRunReceiptParams,
        begin_onboarding_dry_run_attempt, empty_onboarding_extra_files_sha256,
        publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch,
        verify_onboarding_dry_run_receipt_shared,
    };
    use tsf_bin::ui::onboarding_routes::{
        LiveDisposableOnboardingDryRunExecutor, OnboardingDryRunExecutionInput,
        OnboardingDryRunExecutor,
    };
    use tsf_policy::ci_migration::{
        CiMigrationOperatorAcknowledgments, DryRunGroupExecutionEvidence,
        OnboardingDryRunCheckReceiptV2,
    };
    use tsf_policy::config::{RepoConfig, RunnerPool};
    use tsf_policy::identity::{GitHostId, RepositoryRef};

    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("host.toml"), HOST_TOML_WITHOUT_TART_LINUX).unwrap();
    let fake_docker = write_fake_docker_script(tmp.path());

    // 1. Round-19 Standards P1-1: Stale cached inspection metadata (`default_branch: "legacy"`)
    //    disagreeing with freshly queried remote default branch (`main`) MUST fail closed!
    let origin_bare = tmp.path().join("r19-origin.git");
    let seed_repo = tmp.path().join("r19-seed");
    fs::create_dir_all(&origin_bare).unwrap();
    fs::create_dir_all(seed_repo.join(".github/workflows")).unwrap();
    run_git(&origin_bare, &["init", "--bare", "-b", "main"]);
    run_git(&seed_repo, &["init", "-b", "main"]);
    run_git(&seed_repo, &["config", "user.email", "test@example.com"]);
    run_git(&seed_repo, &["config", "user.name", "Test"]);
    fs::write(
        seed_repo.join(".github/workflows/ci.yml"),
        "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    run_git(&seed_repo, &["add", "."]);
    run_git(&seed_repo, &["commit", "-m", "init"]);
    run_git(&seed_repo, &["remote", "add", "origin", origin_bare.to_str().unwrap()]);
    run_git(&seed_repo, &["push", "-u", "origin", "main"]);
    let sha = run_git(&seed_repo, &["rev-parse", "HEAD"]);

    let meta_path = onboarding_pinned_workspace_meta_path(&state_dir, "acme", "r19-repo", &sha).unwrap();
    fs::create_dir_all(meta_path.parent().unwrap()).unwrap();
    fs::write(
        &meta_path,
        serde_json::json!({ "default_branch": "legacy", "base_sha": sha }).to_string(),
    )
    .unwrap();

    let simple_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [{ name = "t", tier = "hermetic", cmd = "cargo test" }]
"#;
    let simple_cfg = RepoConfig::from_toml_str(simple_toml).unwrap();
    let executor = LiveDisposableOnboardingDryRunExecutor {
        docker_bin: fake_docker.clone(),
        remote_url_override: Some(origin_bare.to_string_lossy().into_owned()),
        ..Default::default()
    };
    let stale_err = executor
        .execute_dry_run_with_admitter_and_evidence(
            OnboardingDryRunExecutionInput {
                owner: "acme".into(),
                repo: "r19-repo".into(),
                base_sha: sha.clone(),
                tsf_toml: simple_toml.into(),
                repo_cfg: simple_cfg.clone(),
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: 15,
                state_dir: state_dir.clone(),
            },
            None,
            BTreeMap::new(),
        )
        .await
        .expect_err("Round-19 Standards P1-1: stale cached default_branch MUST fail closed against fresh remote default_branch");
    assert!(
        stale_err.contains("disagrees with freshly queried remote default branch"),
        "unexpected stale default_branch error: {stale_err}"
    );

    // 2. Round-19 Standards P1-2: Persisted V2 plan artifact binds `repo_default_branch`; if the
    //    authoritative repository default branch drifts from `main` to `develop` after dry-run,
    //    shared receipt verification MUST fail closed!
    fs::write(
        &meta_path,
        serde_json::json!({ "default_branch": "main", "base_sha": sha }).to_string(),
    )
    .unwrap();
    let host_ctx = inspect_host_platforms_for_onboarding(
        Some(&state_dir),
        Some(fake_docker),
        None,
        None,
    )
    .await
    .unwrap();
    let plan = plan_onboarding_ci_migration_for_workspace_with_project_and_commit(
        &seed_repo,
        Some(&sha),
        &simple_cfg,
        &host_ctx,
        &SharedOnboardingCiPlanOptions {
            publish_base_checks: Some(true),
            repo_default_branch: Some("main".to_string()),
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                ..Default::default()
            },
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let toml_sha = sha256_hex(simple_toml.as_bytes());
    let empty_overlay = empty_onboarding_extra_files_sha256();
    let attempt_gen =
        begin_onboarding_dry_run_attempt(&state_dir, "acme", "r19-repo", &sha, &toml_sha).unwrap();
    let plat = host_ctx.platforms[0].clone();
    let mut plat_revs = BTreeMap::new();
    plat_revs.insert(plat.id.clone(), plat.platform_revision.clone());
    let mut img_revs = BTreeMap::new();
    img_revs.insert(plat.id.clone(), plat.image_revision.clone());
    let mut execs = BTreeMap::new();
    execs.insert(
        "unit".to_string(),
        DryRunGroupExecutionEvidence {
            group_name: "unit".to_string(),
            platform_id: plat.id.clone(),
            platform_revision: plat.platform_revision.clone(),
            image_revision: plat.image_revision.clone(),
            runner_isolation: plat.isolation,
            legacy_pool: Some(RunnerPool::LinuxStandard),
        },
    );
    let v1 = OnboardingDryRunCheckReceipt {
        repo: "acme/r19-repo".into(),
        base_sha: sha.clone(),
        repo_toml_sha256: toml_sha.clone(),
        pool: "linux-standard".into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["unit/t".into()],
        completed_at_ms: tsf_adapters::time::current_unix_ms(),
        attempt_generation: attempt_gen,
        requires_v2_receipt: true,
    };
    let v2 = OnboardingDryRunCheckReceiptV2 {
        repository: RepositoryRef::new(GitHostId::github(), "acme/r19-repo", None).unwrap(),
        attempt_generation: attempt_gen,
        base_sha: sha.clone(),
        tsf_toml_sha256: toml_sha.clone(),
        extra_files_sha256: empty_overlay.clone(),
        dry_run_checks_sha256: "placeholder".into(),
        verified_at_ms: tsf_adapters::time::current_unix_ms(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["unit/t".into()],
        platform_revisions: plat_revs,
        image_revisions: img_revs,
        group_executions: execs,
        coverage_matrix_sha256: plan.coverage_matrix_sha256.clone(),
    };
    publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch(
        &state_dir,
        &v1,
        Some((&v2, &plan, true)),
        Some("main"),
        attempt_gen,
    )
    .unwrap()
    .expect("publish r19 v2 bundle");

    // Verifies cleanly while authoritative default branch is still `main`!
    verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
        state_dir: &state_dir,
        owner: "acme",
        repo: "r19-repo",
        expected_base_sha: &sha,
        expected_tsf_toml_sha256: &toml_sha,
        repo_cfg: &simple_cfg,
        expected_extra_files_sha256: Some(&empty_overlay),
        expected_publish_base_checks: Some(true),
        expected_plan: Some(&plan),
        pinned_workspace_root: Some(&seed_repo),
        live_host_platforms: Some(&host_ctx.platforms),
        live_capacity_groups: Some(&host_ctx.capacity_groups),
        live_host_probe: None,
        expected_git_host: Some(&GitHostId::github()),
        expected_repo_default_branch: Some("main"),
        live_default_branch_probe: None,
    })
    .expect("Round-19 Standards P1-2: matching repo_default_branch MUST verify cleanly");

    // Now simulate authoritative default branch changing to `develop` after dry-run!
    fs::write(
        &meta_path,
        serde_json::json!({ "default_branch": "develop", "base_sha": sha }).to_string(),
    )
    .unwrap();
    let drift_err = verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
        state_dir: &state_dir,
        owner: "acme",
        repo: "r19-repo",
        expected_base_sha: &sha,
        expected_tsf_toml_sha256: &toml_sha,
        repo_cfg: &simple_cfg,
        expected_extra_files_sha256: Some(&empty_overlay),
        expected_publish_base_checks: Some(true),
        expected_plan: Some(&plan),
        pinned_workspace_root: Some(&seed_repo),
        live_host_platforms: Some(&host_ctx.platforms),
        live_capacity_groups: Some(&host_ctx.capacity_groups),
        live_host_probe: None,
        expected_git_host: Some(&GitHostId::github()),
        expected_repo_default_branch: Some("develop"),
        live_default_branch_probe: None,
    })
    .expect_err("Round-19 Standards P1-2: drifted authoritative repo_default_branch MUST fail closed");
    assert!(
        drift_err.contains("drifted from authoritative repo_default_branch"),
        "expected default_branch drift error, got: {drift_err}"
    );
}

struct ShelfarrStaticHeadVerifier {
    sha: String,
    toml: String,
}

impl tsf_bin::ui::console_routes::OnboardingRepoHeadVerifier for ShelfarrStaticHeadVerifier {
    fn verify_live_head_and_tsf_toml<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _expected_base_sha: &'a str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<
                    Output = Result<tsf_bin::ui::console_routes::VerifiedRepoHead, String>,
                > + Send
                + 'a,
        >,
    > {
        let sha = self.sha.clone();
        let toml = self.toml.clone();
        Box::pin(async move {
            Ok(tsf_bin::ui::console_routes::VerifiedRepoHead {
                default_branch: "main".into(),
                head_sha: sha,
                tsf_toml_sha256: sha256_hex(toml.as_bytes()),
                tsf_toml_raw: toml,
            })
        })
    }
}

struct StaticLiveDefaultBranchVerifier {
    default_branch: String,
    head_sha: Option<String>,
}

impl tsf_adapters::mcp_session::OnboardingCompanionRepoVerifier for StaticLiveDefaultBranchVerifier {
    fn verify_companion_repo(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<tsf_adapters::mcp_session::VerifiedCompanionRepo, String> {
        Err(format!("unexpected companion lookup for {owner}/{repo}"))
    }

    fn resolve_live_default_branch(
        &self,
        _owner: &str,
        _repo: &str,
    ) -> Result<Option<String>, String> {
        Ok(Some(self.default_branch.clone()))
    }

    fn resolve_live_default_branch_and_head(
        &self,
        _owner: &str,
        _repo: &str,
    ) -> Result<Option<(String, String)>, String> {
        Ok(self
            .head_sha
            .as_ref()
            .map(|sha| (self.default_branch.clone(), sha.clone())))
    }
}

#[tokio::test]
async fn codex_r20_standards_p1_1_and_p2_1_regressions() {
    use tsf_adapters::ci_workflow_parser::{
        SharedOnboardingCiPlanOptions,
        plan_onboarding_ci_migration_for_workspace_with_project_and_commit,
    };
    use tsf_adapters::mcp_session::{
        McpSessionContext, McpSessionServer, OnboardingCompanionRepoVerifier,
        OnboardingRulesetsPreviewProvider, TOOL_SESSION_PROPOSE_ACTION,
        onboarding_pinned_workspace_dir,
    };
    use tsf_adapters::onboarding_receipt::{
        OnboardingDryRunCheckReceipt, VerifyOnboardingDryRunReceiptParams,
        begin_onboarding_dry_run_attempt, empty_onboarding_extra_files_sha256,
        publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch,
        verify_onboarding_dry_run_receipt_shared,
    };
    use tsf_bin::ui::onboarding_routes::{
        LiveDisposableOnboardingDryRunExecutor, OnboardingDryRunExecutionInput,
        OnboardingDryRunExecutor,
    };
    use tsf_policy::ci_migration::{
        CiMigrationOperatorAcknowledgments, DryRunGroupExecutionEvidence,
        OnboardingDryRunCheckReceiptV2,
    };
    use tsf_policy::config::{RepoConfig, RunnerPool};
    use tsf_policy::identity::{GitHostId, RepositoryRef};

    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("host.toml"), HOST_TOML_WITHOUT_TART_LINUX).unwrap();
    let fake_docker = write_fake_docker_script(tmp.path());

    // 1. Seed a real Git bare origin with default branch `main`, publish a V2 receipt + plan bound
    //    to `repo_default_branch = "main"`, AND write stale `.meta.json` also saying `"main"`.
    let origin = tmp.path().join("r20-origin.git");
    let seed = tmp.path().join("r20-seed");
    fs::create_dir_all(&origin).unwrap();
    fs::create_dir_all(seed.join(".github/workflows")).unwrap();
    run_git(&origin, &["init", "--bare", "-b", "main"]);
    run_git(&seed, &["init", "-b", "main"]);
    run_git(&seed, &["config", "user.email", "test@example.com"]);
    run_git(&seed, &["config", "user.name", "Test"]);
    let simple_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [{ name = "test", tier = "hermetic", cmd = "cargo test" }]
"#;
    fs::write(
        seed.join(".github/workflows/ci.yml"),
        "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    fs::write(seed.join(".tsf.toml"), simple_toml).unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "init"]);
    run_git(&seed, &["remote", "add", "origin", origin.to_str().unwrap()]);
    run_git(&seed, &["push", "-u", "origin", "main"]);
    let sha = run_git(&seed, &["rev-parse", "HEAD"]);

    let simple_cfg = RepoConfig::from_toml_str(simple_toml).unwrap();
    let toml_sha = sha256_hex(simple_toml.as_bytes());
    let empty_overlay = empty_onboarding_extra_files_sha256();
    let host_ctx = inspect_host_platforms_for_onboarding(
        Some(&state_dir),
        Some(fake_docker.clone()),
        None,
        None,
    )
    .await
    .unwrap();
    let plan = plan_onboarding_ci_migration_for_workspace_with_project_and_commit(
        &seed,
        Some(&sha),
        &simple_cfg,
        &host_ctx,
        &SharedOnboardingCiPlanOptions {
            publish_base_checks: Some(true),
            repo_default_branch: Some("main".to_string()),
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                ..Default::default()
            },
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let attempt_gen =
        begin_onboarding_dry_run_attempt(&state_dir, "acme", "r20-repo", &sha, &toml_sha).unwrap();
    let plat = host_ctx.platforms[0].clone();
    let mut plat_revs = BTreeMap::new();
    plat_revs.insert(plat.id.clone(), plat.platform_revision.clone());
    let mut img_revs = BTreeMap::new();
    img_revs.insert(plat.id.clone(), plat.image_revision.clone());
    let mut execs = BTreeMap::new();
    execs.insert(
        "unit".to_string(),
        DryRunGroupExecutionEvidence {
            group_name: "unit".to_string(),
            platform_id: plat.id.clone(),
            platform_revision: plat.platform_revision.clone(),
            image_revision: plat.image_revision.clone(),
            runner_isolation: plat.isolation,
            legacy_pool: Some(RunnerPool::LinuxStandard),
        },
    );
    let v1 = OnboardingDryRunCheckReceipt {
        repo: "acme/r20-repo".to_string(),
        base_sha: sha.clone(),
        repo_toml_sha256: toml_sha.clone(),
        runner_isolation: "disposable_runner".to_string(),
        pool: "linux-standard".to_string(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["unit/test".to_string()],
        completed_at_ms: tsf_adapters::time::current_unix_ms(),
        attempt_generation: attempt_gen,
        requires_v2_receipt: true,
    };
    let receipt_v2 = OnboardingDryRunCheckReceiptV2 {
        repository: RepositoryRef::new(GitHostId::github(), "acme/r20-repo", None).unwrap(),
        attempt_generation: attempt_gen,
        base_sha: sha.clone(),
        tsf_toml_sha256: toml_sha.clone(),
        extra_files_sha256: empty_overlay.clone(),
        dry_run_checks_sha256: "placeholder".into(),
        verified_at_ms: tsf_adapters::time::current_unix_ms(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["unit/test".to_string()],
        platform_revisions: plat_revs,
        image_revisions: img_revs,
        group_executions: execs,
        coverage_matrix_sha256: plan.coverage_matrix_sha256.clone(),
    };
    publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch(
        &state_dir,
        &v1,
        Some((&receipt_v2, &plan, true)),
        Some("main"),
        attempt_gen,
    )
    .unwrap()
    .expect("publish r20 v2 bundle");

    // Write stale `.meta.json` still saying `"main"`.
    let snap_dir =
        onboarding_pinned_workspace_dir(&state_dir, "acme", "r20-repo", &sha).unwrap();
    fs::create_dir_all(snap_dir.join(".github/workflows")).unwrap();
    fs::write(snap_dir.join(".tsf.toml"), simple_toml).unwrap();
    fs::write(
        snap_dir.join(".github/workflows/ci.yml"),
        "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let meta_path = snap_dir.parent().unwrap().join(format!("{sha}.meta.json"));
    fs::write(
        &meta_path,
        serde_json::json!({ "default_branch": "main", "base_sha": sha }).to_string(),
    )
    .unwrap();

    // Standards P1-1 (a): Even while stale `.meta.json` says `"main"`, freshly verified live
    // remote `expected_repo_default_branch: Some("develop")` MUST reject verification fail-closed!
    let live_drift_err = verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
        state_dir: &state_dir,
        owner: "acme",
        repo: "r20-repo",
        expected_base_sha: &sha,
        expected_tsf_toml_sha256: &toml_sha,
        repo_cfg: &simple_cfg,
        expected_extra_files_sha256: Some(&empty_overlay),
        expected_publish_base_checks: Some(true),
        expected_plan: Some(&plan),
        pinned_workspace_root: Some(&snap_dir),
        live_host_platforms: Some(&host_ctx.platforms),
        live_capacity_groups: Some(&host_ctx.capacity_groups),
        live_host_probe: None,
        expected_git_host: Some(&GitHostId::github()),
        expected_repo_default_branch: Some("develop"),
        live_default_branch_probe: None,
    })
    .expect_err("Round-20 Standards P1-1: live remote default_branch='develop' MUST override stale .meta.json='main' and fail closed");
    assert!(
        live_drift_err.contains("drifted from authoritative repo_default_branch 'develop'"),
        "expected live default_branch drift error, got: {live_drift_err}"
    );

    // Standards P1-1 (b): MCP `onboarding.enroll` with stale `.meta.json` = "main" and live
    // remote default branch = "develop" MUST fail closed!
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let (sess, turn) = {
        let guard = ledger.lock().unwrap();
        let (s, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("acme/r20-repo".to_string()),
                workitem_id: None,
                pinned_sha: Some(sha.clone()),
                harness: Some("codex".into()),
                adapter_mode: "agent_turn".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Round 20 verification".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r20-sess".into()),
                now_ms: 1_766_000_000_000,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r20-turn-1".into(),
                prompt: "Enroll".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: 1_766_000_000_010,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &s.session_id,
                &t.turn_id,
                "codex",
                None,
                "agent_turn",
                None,
                false,
                None,
                1_766_000_000_011,
            )
            .unwrap();
        (s, t)
    };
    let mock_rulesets: Arc<dyn OnboardingRulesetsPreviewProvider> =
        Arc::new(MockRulesetsPreview(Arc::new(Mutex::new("rev-1".to_string()))));
    let drifted_companion: Arc<dyn OnboardingCompanionRepoVerifier> =
        Arc::new(StaticLiveDefaultBranchVerifier {
            default_branch: "develop".to_string(),
            head_sha: Some(sha.clone()),
        });
    let mcp_drifted = McpSessionServer::new(
        McpSessionContext::new(
            sess.session_id.clone(),
            SessionProfile::RepoOnboarding,
            "device:dev_local_uds",
        )
        .with_turn_id(&turn.turn_id)
        .with_repo("acme/r20-repo")
        .with_workspace_root(snap_dir.clone())
        .with_state_dir(state_dir.clone()),
        Arc::clone(&ledger),
    )
    .with_docker_bin_override(fake_docker.clone())
    .with_rulesets_preview_provider(mock_rulesets)
    .with_companion_repo_verifier(drifted_companion);
    let enroll_entry: tsf_policy::config::ProjectEntry = toml::from_str(
        r#"
project_id = "r20-repo"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[ci]
publish_base_checks = true

[[repos]]
git_host = "github"
repository = "acme/r20-repo"
role = "primary"
"#,
    )
    .unwrap();
    let mcp_err_resp = mcp_drifted
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 201,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.enroll",
                    "target": "r20-repo:acme/r20-repo",
                    "base_sha": sha,
                    "summary": "Drifted live default branch must fail",
                    "canonical_payload": enroll_entry,
                }
            }
        }))
        .unwrap();
    assert!(
        !mcp_err_resp["error"].is_null(),
        "Round-20 Standards P1-1: MCP onboarding.enroll MUST fail closed when live remote default_branch='develop' drifts from persisted 'main': {mcp_err_resp}"
    );

    // Standards P1-1 (c): Removing local `.meta.json` AND providing `expected_repo_default_branch: None`
    // MUST fail closed because persisted `repo_default_branch = "main"` cannot be verified!
    fs::remove_file(&meta_path).unwrap();
    let missing_auth_err = verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
        state_dir: &state_dir,
        owner: "acme",
        repo: "r20-repo",
        expected_base_sha: &sha,
        expected_tsf_toml_sha256: &toml_sha,
        repo_cfg: &simple_cfg,
        expected_extra_files_sha256: Some(&empty_overlay),
        expected_publish_base_checks: Some(true),
        expected_plan: Some(&plan),
        pinned_workspace_root: Some(&snap_dir),
        live_host_platforms: Some(&host_ctx.platforms),
        live_capacity_groups: Some(&host_ctx.capacity_groups),
        live_host_probe: None,
        expected_git_host: Some(&GitHostId::github()),
        expected_repo_default_branch: None,
        live_default_branch_probe: None,
    })
    .expect_err("Round-20 Standards P1-1: missing authoritative live default branch MUST fail closed");
    assert!(
        missing_auth_err.contains("authoritative live repository default branch is unavailable"),
        "expected unavailable authoritative default_branch error, got: {missing_auth_err}"
    );

    // Standards P2-1: Detach `origin/HEAD` so `git fetch <sha>` succeeds while
    // `git ls-remote --symref HEAD` yields NO symref; direct wizard dry-run MUST fail closed
    // instead of silently swallowing the probe error and falling back to candidate `base_branch`!
    fs::write(origin.join("HEAD"), format!("{sha}\n")).unwrap();
    let detached_exec = LiveDisposableOnboardingDryRunExecutor {
        docker_bin: fake_docker.clone(),
        remote_url_override: Some(origin.to_string_lossy().into_owned()),
        ..Default::default()
    };
    let detached_err = detached_exec
        .execute_dry_run_with_admitter_and_evidence(
            OnboardingDryRunExecutionInput {
                state_dir: state_dir.clone(),
                owner: "acme".to_string(),
                repo: "r20-repo".to_string(),
                base_sha: sha.clone(),
                tsf_toml: simple_toml.to_string(),
                repo_cfg: simple_cfg.clone(),
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: 5,
            },
            None,
            BTreeMap::new(),
        )
        .await
        .expect_err("Round-20 Standards P2-1: failed/missing remote HEAD symref probe MUST fail closed instead of falling back to candidate base_branch");
    assert!(
        detached_err.contains("authoritative remote repository default branch")
            || detached_err.contains("HEAD symref"),
        "expected explicit remote default-branch probe error, got: {detached_err}"
    );
}

struct StaticLiveBranchAndHeadVerifier {
    default_branch: String,
    head_sha: Option<String>,
}

impl tsf_adapters::mcp_session::OnboardingCompanionRepoVerifier
    for StaticLiveBranchAndHeadVerifier
{
    fn verify_companion_repo(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<tsf_adapters::mcp_session::VerifiedCompanionRepo, String> {
        Err(format!("unexpected companion lookup for {owner}/{repo}"))
    }

    fn resolve_live_default_branch(
        &self,
        _owner: &str,
        _repo: &str,
    ) -> Result<Option<String>, String> {
        Ok(Some(self.default_branch.clone()))
    }

    fn resolve_live_default_branch_and_head(
        &self,
        _owner: &str,
        _repo: &str,
    ) -> Result<Option<(String, String)>, String> {
        Ok(self
            .head_sha
            .as_ref()
            .map(|sha| (self.default_branch.clone(), sha.clone())))
    }
}

#[tokio::test]
async fn codex_r21_standards_p2_1_to_p2_3_regressions() {
    use tsf_adapters::ci_workflow_parser::{
        SharedOnboardingCiPlanOptions,
        plan_onboarding_ci_migration_for_workspace_with_project_and_commit,
    };
    use tsf_adapters::mcp_session::{
        McpSessionContext, McpSessionServer, OnboardingCompanionRepoVerifier,
        OnboardingRulesetsPreviewProvider, TOOL_SESSION_PROPOSE_ACTION,
        onboarding_pinned_workspace_dir,
    };
    use tsf_adapters::onboarding_receipt::{
        OnboardingDryRunCheckReceipt, VerifyOnboardingDryRunReceiptParams,
        begin_onboarding_dry_run_attempt, empty_onboarding_extra_files_sha256,
        publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch,
        verify_onboarding_dry_run_receipt_shared,
    };
    use tsf_policy::ci_migration::{
        CiMigrationOperatorAcknowledgments, DryRunGroupExecutionEvidence,
        OnboardingDryRunCheckReceiptV2,
    };
    use tsf_policy::config::{RepoConfig, RunnerPool};
    use tsf_policy::identity::{GitHostId, RepositoryRef};

    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("host.toml"), HOST_TOML_WITHOUT_TART_LINUX).unwrap();
    let fake_docker = write_fake_docker_script(tmp.path());

    let origin = tmp.path().join("r21-origin.git");
    let seed = tmp.path().join("r21-seed");
    fs::create_dir_all(&origin).unwrap();
    fs::create_dir_all(seed.join(".github/workflows")).unwrap();
    run_git(&origin, &["init", "--bare", "-b", "main"]);
    run_git(&seed, &["init", "-b", "main"]);
    run_git(&seed, &["config", "user.email", "test@example.com"]);
    run_git(&seed, &["config", "user.name", "Test"]);
    let simple_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [{ name = "test", tier = "hermetic", cmd = "cargo test" }]
"#;
    fs::write(
        seed.join(".github/workflows/ci.yml"),
        "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    fs::write(seed.join(".tsf.toml"), simple_toml).unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "init"]);
    let sha = run_git(&seed, &["rev-parse", "HEAD"]);
    let newer_sha = "dddddddddddddddddddddddddddddddddddddddd";

    let simple_cfg = RepoConfig::from_toml_str(simple_toml).unwrap();
    let toml_sha = sha256_hex(simple_toml.as_bytes());
    let empty_overlay = empty_onboarding_extra_files_sha256();
    let host_ctx = inspect_host_platforms_for_onboarding(
        Some(&state_dir),
        Some(fake_docker.clone()),
        None,
        None,
    )
    .await
    .unwrap();
    let plan = plan_onboarding_ci_migration_for_workspace_with_project_and_commit(
        &seed,
        Some(&sha),
        &simple_cfg,
        &host_ctx,
        &SharedOnboardingCiPlanOptions {
            publish_base_checks: Some(true),
            repo_default_branch: Some("main".to_string()),
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                ..Default::default()
            },
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let attempt_gen =
        begin_onboarding_dry_run_attempt(&state_dir, "acme", "r21-repo", &sha, &toml_sha).unwrap();
    let plat = host_ctx.platforms[0].clone();
    let mut plat_revs = BTreeMap::new();
    plat_revs.insert(plat.id.clone(), plat.platform_revision.clone());
    let mut img_revs = BTreeMap::new();
    img_revs.insert(plat.id.clone(), plat.image_revision.clone());
    let mut execs = BTreeMap::new();
    execs.insert(
        "unit".to_string(),
        DryRunGroupExecutionEvidence {
            group_name: "unit".to_string(),
            platform_id: plat.id.clone(),
            platform_revision: plat.platform_revision.clone(),
            image_revision: plat.image_revision.clone(),
            runner_isolation: plat.isolation,
            legacy_pool: Some(RunnerPool::LinuxStandard),
        },
    );
    let v1 = OnboardingDryRunCheckReceipt {
        repo: "acme/r21-repo".to_string(),
        base_sha: sha.clone(),
        repo_toml_sha256: toml_sha.clone(),
        runner_isolation: "disposable_runner".to_string(),
        pool: "linux-standard".to_string(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["unit/test".to_string()],
        completed_at_ms: tsf_adapters::time::current_unix_ms(),
        attempt_generation: attempt_gen,
        requires_v2_receipt: true,
    };
    let receipt_v2 = OnboardingDryRunCheckReceiptV2 {
        repository: RepositoryRef::new(GitHostId::github(), "acme/r21-repo", None).unwrap(),
        attempt_generation: attempt_gen,
        base_sha: sha.clone(),
        tsf_toml_sha256: toml_sha.clone(),
        extra_files_sha256: empty_overlay.clone(),
        dry_run_checks_sha256: "placeholder".into(),
        verified_at_ms: tsf_adapters::time::current_unix_ms(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["unit/test".to_string()],
        platform_revisions: plat_revs,
        image_revisions: img_revs,
        group_executions: execs,
        coverage_matrix_sha256: plan.coverage_matrix_sha256.clone(),
    };
    publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch(
        &state_dir,
        &v1,
        Some((&receipt_v2, &plan, true)),
        Some("main"),
        attempt_gen,
    )
    .unwrap()
    .expect("publish r21 v2 bundle");

    let snap_dir =
        onboarding_pinned_workspace_dir(&state_dir, "acme", "r21-repo", &sha).unwrap();
    fs::create_dir_all(snap_dir.join(".github/workflows")).unwrap();
    fs::write(snap_dir.join(".tsf.toml"), simple_toml).unwrap();
    fs::write(
        snap_dir.join(".github/workflows/ci.yml"),
        "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let meta_path = snap_dir.parent().unwrap().join(format!("{sha}.meta.json"));
    fs::write(
        &meta_path,
        serde_json::json!({ "default_branch": "main", "base_sha": sha }).to_string(),
    )
    .unwrap();

    // Standards P2-3: Even with local `.meta.json` present saying `"main"`, calling
    // `verify_onboarding_dry_run_receipt_shared` with NEITHER `expected_repo_default_branch` NOR
    // `live_default_branch_probe` MUST fail closed (no silent fallback to stale local metadata)!
    let no_live_branch_err =
        verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
            state_dir: &state_dir,
            owner: "acme",
            repo: "r21-repo",
            expected_base_sha: &sha,
            expected_tsf_toml_sha256: &toml_sha,
            repo_cfg: &simple_cfg,
            expected_extra_files_sha256: Some(&empty_overlay),
            expected_publish_base_checks: Some(true),
            expected_plan: Some(&plan),
            pinned_workspace_root: Some(&snap_dir),
            live_host_platforms: Some(&host_ctx.platforms),
            live_capacity_groups: Some(&host_ctx.capacity_groups),
            live_host_probe: None,
            expected_git_host: Some(&GitHostId::github()),
            expected_repo_default_branch: None,
            live_default_branch_probe: None,
        })
        .expect_err("Round-21 Standards P2-3: V2 receipt verification MUST NOT fall back to local .meta.json when live branch context is omitted");
    assert!(
        no_live_branch_err.contains("authoritative live repository default branch is unavailable"),
        "expected missing live branch error, got: {no_live_branch_err}"
    );

    // Standards P2-1 & P2-2: BOTH MCP `onboarding.open_config_pr` AND MCP `onboarding.enroll` MUST
    // reject a drifted live remote `default_branch` OR a superseded live remote `HEAD` SHA BEFORE
    // creating an Approval card!
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let (sess, turn) = {
        let guard = ledger.lock().unwrap();
        let (s, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("acme/r21-repo".to_string()),
                workitem_id: None,
                pinned_sha: Some(sha.clone()),
                harness: Some("codex".into()),
                adapter_mode: "agent_turn".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Round 21 verification".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r21-sess".into()),
                now_ms: 1_766_000_000_000,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r21-turn-1".into(),
                prompt: "Propose".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: 1_766_000_000_010,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &s.session_id,
                &t.turn_id,
                "codex",
                None,
                "agent_turn",
                None,
                false,
                None,
                1_766_000_000_011,
            )
            .unwrap();
        (s, t)
    };
    let mock_rulesets: Arc<dyn OnboardingRulesetsPreviewProvider> =
        Arc::new(MockRulesetsPreview(Arc::new(Mutex::new("rev-1".to_string()))));
    let enroll_entry: tsf_policy::config::ProjectEntry = toml::from_str(
        r#"
project_id = "r21-repo"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[ci]
publish_base_checks = true

[[repos]]
git_host = "github"
repository = "acme/r21-repo"
role = "primary"
"#,
    )
    .unwrap();

    for (label, live_branch, live_head) in [
        ("drifted default_branch", "develop", Some(sha.clone())),
        ("superseded HEAD sha", "main", Some(newer_sha.to_string())),
    ] {
        let live_verifier: Arc<dyn OnboardingCompanionRepoVerifier> =
            Arc::new(StaticLiveBranchAndHeadVerifier {
                default_branch: live_branch.to_string(),
                head_sha: live_head,
            });
        let mcp = McpSessionServer::new(
            McpSessionContext::new(
                sess.session_id.clone(),
                SessionProfile::RepoOnboarding,
                "device:dev_local_uds",
            )
            .with_turn_id(&turn.turn_id)
            .with_repo("acme/r21-repo")
            .with_workspace_root(snap_dir.clone())
            .with_state_dir(state_dir.clone()),
            Arc::clone(&ledger),
        )
        .with_docker_bin_override(fake_docker.clone())
        .with_rulesets_preview_provider(Arc::clone(&mock_rulesets))
        .with_companion_repo_verifier(live_verifier);

        let open_pr_err = mcp
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 210,
                "method": "tools/call",
                "params": {
                    "name": TOOL_SESSION_PROPOSE_ACTION,
                    "arguments": {
                        "proposal_kind": "config_change",
                        "operation": "onboarding.open_config_pr",
                        "target": "acme/r21-repo@main",
                        "base_sha": sha,
                        "summary": "Open config PR must fail on drift",
                        "canonical_payload": {
                            "repo": "acme/r21-repo",
                            "default_branch": "main",
                            "base_sha": sha,
                            "tsf_toml": simple_toml,
                            "project_entry": enroll_entry,
                            "extra_files": {},
                        }
                    }
                }
            }))
            .unwrap();
        assert!(
            !open_pr_err["error"].is_null(),
            "Round-21 Standards P2-1/P2-2 ({label}): MCP onboarding.open_config_pr MUST fail closed: {open_pr_err}"
        );

        let enroll_err = mcp
            .handle_jsonrpc_request(&json!({
                "jsonrpc": "2.0",
                "id": 211,
                "method": "tools/call",
                "params": {
                    "name": TOOL_SESSION_PROPOSE_ACTION,
                    "arguments": {
                        "proposal_kind": "config_change",
                        "operation": "onboarding.enroll",
                        "target": "r21-repo:acme/r21-repo",
                        "base_sha": sha,
                        "summary": "Enroll must fail on drift",
                        "canonical_payload": enroll_entry,
                    }
                }
            }))
            .unwrap();
        assert!(
            !enroll_err["error"].is_null(),
            "Round-21 Standards P2-1/P2-2 ({label}): MCP onboarding.enroll MUST fail closed: {enroll_err}"
        );
    }
}

#[tokio::test]
async fn codex_r22_standards_p2_1_to_p2_4_regressions() {
    use tsf_adapters::ci_workflow_parser::{
        SharedOnboardingCiPlanOptions,
        plan_onboarding_ci_migration_for_workspace_with_project_and_commit,
    };
    use tsf_adapters::mcp_session::{
        McpSessionContext, McpSessionServer, OnboardingCompanionRepoVerifier,
        OnboardingRulesetsPreviewProvider, TOOL_SESSION_PROPOSE_ACTION,
        onboarding_pinned_workspace_dir,
    };
    use tsf_adapters::onboarding_receipt::{
        OnboardingDryRunCheckReceipt, VerifyOnboardingDryRunReceiptParams,
        begin_onboarding_dry_run_attempt, empty_onboarding_extra_files_sha256,
        publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch,
        verify_onboarding_dry_run_receipt_shared,
    };
    use tsf_bin::ui::console_routes::{
        OnboardingRepoHeadVerifier, VerifiedRepoHead,
        verify_onboarding_dry_run_check_receipt_v2_for_enrollment_with_platforms,
    };
    use tsf_policy::ci_migration::{
        CiMigrationOperatorAcknowledgments, DryRunGroupExecutionEvidence,
        OnboardingDryRunCheckReceiptV2,
    };
    use tsf_policy::config::{RepoConfig, RunnerPool};
    use tsf_policy::identity::{GitHostId, RepositoryRef};

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("host.toml"), HOST_TOML_WITHOUT_TART_LINUX).unwrap();
    let fake_docker = write_fake_docker_script(tmp.path());

    let committed_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15

[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [{ name = "test", tier = "hermetic", cmd = "cargo test" }]
"#;
    let unmerged_overlay_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 10

[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [{ name = "test", tier = "hermetic", cmd = "cargo test" }]
"#;
    let sha = "2222222222222222222222222222222222222222".to_string();
    let snap_dir =
        onboarding_pinned_workspace_dir(&state_dir, "acme", "r22-repo", &sha).unwrap();
    fs::create_dir_all(snap_dir.join(".github/workflows")).unwrap();
    fs::write(snap_dir.join(".tsf.toml"), committed_toml).unwrap();
    fs::write(
        snap_dir.join(".github/workflows/ci.yml"),
        "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    // Stale/local `.meta.json` on disk MUST NOT be promoted as live default-branch proof.
    let meta_path = snap_dir.parent().unwrap().join(format!("{sha}.meta.json"));
    fs::write(
        &meta_path,
        serde_json::json!({ "default_branch": "main", "base_sha": sha }).to_string(),
    )
    .unwrap();

    let host_ctx = inspect_host_platforms_for_onboarding(
        Some(&state_dir),
        Some(fake_docker.clone()),
        None,
        None,
    )
    .await
    .unwrap();
    let plan_opts = SharedOnboardingCiPlanOptions {
        publish_base_checks: Some(true),
        repo_default_branch: Some("main".to_string()),
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            ..Default::default()
        },
        ..Default::default()
    };

    // Publish valid V2 receipt for `unmerged_overlay_toml` (simulating a dry-run on an unmerged
    // `.tsf.toml` candidate where HEAD still has `committed_toml`).
    let overlay_cfg = RepoConfig::from_toml_str(unmerged_overlay_toml).unwrap();
    let overlay_sha = sha256_hex(unmerged_overlay_toml.as_bytes());
    let empty_overlay = empty_onboarding_extra_files_sha256();
    let overlay_plan = plan_onboarding_ci_migration_for_workspace_with_project_and_commit(
        &snap_dir,
        None,
        &overlay_cfg,
        &host_ctx,
        &plan_opts,
        None,
    )
    .expect("plan overlay");
    let platform = host_ctx
        .platforms
        .iter()
        .find(|p| p.id.as_str() == "studio-linux-base")
        .unwrap();
    let mut group_exec = BTreeMap::new();
    group_exec.insert(
        "unit".to_string(),
        DryRunGroupExecutionEvidence {
            group_name: "unit".into(),
            platform_id: platform.id.clone(),
            platform_revision: platform.platform_revision.clone(),
            image_revision: platform.image_revision.clone(),
            runner_isolation: platform.isolation,
            legacy_pool: Some(RunnerPool::LinuxStandard),
        },
    );
    let mut plat_revs = BTreeMap::new();
    plat_revs.insert(platform.id.clone(), platform.platform_revision.clone());
    let mut img_revs = BTreeMap::new();
    img_revs.insert(platform.id.clone(), platform.image_revision.clone());
    let attempt_gen =
        begin_onboarding_dry_run_attempt(&state_dir, "acme", "r22-repo", &sha, &overlay_sha)
            .unwrap();
    let v1 = OnboardingDryRunCheckReceipt {
        repo: "acme/r22-repo".into(),
        base_sha: sha.clone(),
        repo_toml_sha256: overlay_sha.clone(),
        runner_isolation: "disposable_runner".into(),
        pool: "linux-standard".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["unit/test".into()],
        completed_at_ms: tsf_adapters::time::current_unix_ms(),
        attempt_generation: attempt_gen,
        requires_v2_receipt: true,
    };
    let v2 = OnboardingDryRunCheckReceiptV2 {
        repository: RepositoryRef::new(GitHostId::github(), "acme/r22-repo", None).unwrap(),
        attempt_generation: attempt_gen,
        base_sha: sha.clone(),
        tsf_toml_sha256: overlay_sha.clone(),
        extra_files_sha256: empty_overlay.clone(),
        dry_run_checks_sha256: "v1-digest-r22".into(),
        verified_at_ms: tsf_adapters::time::current_unix_ms(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["unit/test".into()],
        platform_revisions: plat_revs,
        image_revisions: img_revs,
        group_executions: group_exec,
        coverage_matrix_sha256: overlay_plan.coverage_matrix_sha256.clone(),
    };
    publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch(
        &state_dir,
        &v1,
        Some((&v2, &overlay_plan, true)),
        Some("main"),
        attempt_gen,
    )
    .unwrap()
    .expect("publish r22 v2 bundle");

    // Standards P2-1: Wizard `/local/v1/onboarding/validate` MUST reject an unmerged `.tsf.toml`
    // overlay when live HEAD has `committed_toml` (different digest from `req.repo_toml`), AND
    // MUST propagate live HEAD verification errors!
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let mock_rulesets = Arc::new(MockRulesetsPreview::new("tsf-r22-v1"));
    let state_p21 = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(ProjectsConfig {
                version: 1,
                projects: Vec::new(),
            })),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1000,
        })
        .with_state_dir(state_dir.clone())
        .with_dry_run_check_verifier(Arc::new(
            HostOnboardingDryRunCheckVerifier::with_docker_bin_override(fake_docker.clone()),
        ))
        .with_repo_head_verifier(Arc::new(ShelfarrStaticHeadVerifier {
            sha: sha.clone(),
            toml: committed_toml.to_string(),
        }))
        .with_ruleset_reconciler(Arc::clone(&mock_rulesets) as Arc<dyn RulesetProtectionReconciler>),
    );
    let router_p21 = build_local_helper_router(
        Arc::clone(&state_p21),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let github_entry_toml = r#"version = 1

[[projects]]
project_id = "r22-repo"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[projects.ci]
publish_base_checks = true

[[projects.repos]]
git_host = "github"
repository = "acme/r22-repo"
role = "primary"
"#;
    let (st_overlay, body_overlay) = post_local_json(
        &router_p21,
        "/local/v1/onboarding/validate",
        &json!({
            "repo_toml": unmerged_overlay_toml,
            "project_entry_toml": github_entry_toml,
            "base_sha": sha,
        }),
    )
    .await;
    assert_eq!(st_overlay, StatusCode::OK);
    assert_eq!(
        body_overlay["valid"],
        json!(false),
        "Round-22 Standards P2-1: /onboarding/validate MUST reject unmerged .tsf.toml overlay: {body_overlay}"
    );
    assert!(
        body_overlay["errors"]
            .to_string()
            .contains("does not match committed '.tsf.toml'"),
        "Round-22 Standards P2-1: expected committed .tsf.toml mismatch error, got: {body_overlay}"
    );

    // Standards P2-2: Wizard `/local/v1/onboarding/validate` MUST reject non-GitHub `git_host`
    // BEFORE invoking GitHub ruleset preview or GitHub HEAD lookup!
    struct PanicReconciler;
    impl RulesetProtectionReconciler for PanicReconciler {
        fn reconcile_protections(
            &self,
            _req: &tsf_adapters::gh_rulesets::ReconcileRepoProtectionsRequest,
        ) -> Result<RepoProtectionReport, String> {
            panic!("Round-22 Standards P2-2: GitHub rulesets reconciler MUST NOT be called for non-GitHub git_host");
        }
    }
    struct PanicHeadVerifier;
    impl OnboardingRepoHeadVerifier for PanicHeadVerifier {
        fn verify_live_head_and_tsf_toml<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            _expected_base_sha: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<VerifiedRepoHead, String>> + Send + 'a>,
        > {
            panic!("Round-22 Standards P2-2: GitHub HEAD verifier MUST NOT be called for non-GitHub git_host");
        }
    }
    let state_p22 = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(ProjectsConfig {
                version: 1,
                projects: Vec::new(),
            })),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1000,
        })
        .with_state_dir(state_dir.clone())
        .with_repo_head_verifier(Arc::new(PanicHeadVerifier))
        .with_ruleset_reconciler(Arc::new(PanicReconciler)),
    );
    let router_p22 = build_local_helper_router(
        Arc::clone(&state_p22),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let forgejo_entry_toml = r#"version = 1

[[projects]]
project_id = "r22-forgejo"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[projects.repos]]
git_host = "forgejo"
repository = "acme/r22-repo"
role = "primary"
"#;
    let (st_fg, body_fg) = post_local_json(
        &router_p22,
        "/local/v1/onboarding/validate",
        &json!({
            "repo_toml": committed_toml,
            "project_entry_toml": forgejo_entry_toml,
            "base_sha": sha,
        }),
    )
    .await;
    assert_eq!(st_fg, StatusCode::OK);
    assert_eq!(
        body_fg["valid"],
        json!(false),
        "Round-22 Standards P2-2: /onboarding/validate MUST fail closed on forgejo git_host: {body_fg}"
    );
    assert!(
        body_fg["errors"].to_string().contains("forgejo"),
        "Round-22 Standards P2-2: expected forgejo provider error, got: {body_fg}"
    );

    // Standards P2-3: `verify_wizard_onboarding_enrollment_v2` MUST NOT promote local `.meta.json`
    // as live default-branch proof when `options.repo_default_branch` is `None`, AND
    // `verify_onboarding_dry_run_check_receipt_v2_for_enrollment` MUST fail closed when
    // `expected_repo_default_branch` is `None`!
    let opts_missing_live_branch = SharedOnboardingCiPlanOptions {
        publish_base_checks: Some(true),
        repo_default_branch: None,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let wizard_no_live_branch_err = verify_wizard_onboarding_enrollment_v2(
        &state_dir,
        &snap_dir,
        "acme",
        "r22-repo",
        &sha,
        unmerged_overlay_toml,
        Some(&empty_overlay),
        &host_ctx,
        &opts_missing_live_branch,
    )
    .expect_err("Round-22 Standards P2-3: verify_wizard_onboarding_enrollment_v2 MUST fail closed without explicit live repo_default_branch");
    assert!(
        wizard_no_live_branch_err.contains("authoritative live repository default branch is unavailable"),
        "Round-22 Standards P2-3: unexpected wizard enrollment error: {wizard_no_live_branch_err}"
    );
    let direct_no_live_branch_err =
        verify_onboarding_dry_run_check_receipt_v2_for_enrollment_with_platforms(
            &state_dir,
            "acme",
            "r22-repo",
            &sha,
            &overlay_sha,
            &overlay_cfg,
            Some(&empty_overlay),
            Some(true),
            &overlay_plan,
            &host_ctx.platforms,
            Some(&host_ctx.capacity_groups),
            Some(&GitHostId::github()),
            None,
        )
        .expect_err("Round-22 Standards P2-3: direct enrollment helper MUST fail closed when expected_repo_default_branch is None");
    assert!(
        direct_no_live_branch_err.contains("authoritative live repository default branch is unavailable"),
        "Round-22 Standards P2-3: unexpected direct helper error: {direct_no_live_branch_err}"
    );

    // Standards P2-4: (a) `verify_onboarding_dry_run_receipt_shared` MUST fail closed when
    // `live_default_branch_probe` returns `Ok(None)` even if caller passed `"main"`;
    // (b) MCP `onboarding.open_config_pr` AND `onboarding.enroll` MUST fail closed when
    // `resolve_live_default_branch_and_head` returns `Ok(None)`!
    let unavailable_probe = || -> Result<Option<String>, String> { Ok(None) };
    let probe_none_err = verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
        state_dir: &state_dir,
        owner: "acme",
        repo: "r22-repo",
        expected_base_sha: &sha,
        expected_tsf_toml_sha256: &overlay_sha,
        repo_cfg: &overlay_cfg,
        expected_extra_files_sha256: Some(&empty_overlay),
        expected_publish_base_checks: Some(true),
        expected_plan: Some(&overlay_plan),
        pinned_workspace_root: Some(&snap_dir),
        live_host_platforms: Some(&host_ctx.platforms),
        live_capacity_groups: Some(&host_ctx.capacity_groups),
        live_host_probe: None,
        expected_git_host: Some(&GitHostId::github()),
        expected_repo_default_branch: Some("main"),
        live_default_branch_probe: Some(&unavailable_probe),
    })
    .expect_err("Round-22 Standards P2-4: Ok(None) from live_default_branch_probe MUST fail closed");
    assert!(
        probe_none_err.contains("returned unavailable"),
        "Round-22 Standards P2-4: unexpected probe error: {probe_none_err}"
    );

    let (sess, turn) = {
        let guard = ledger.lock().unwrap();
        let (s, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("acme/r22-repo".into()),
                workitem_id: None,
                pinned_sha: Some(sha.clone()),
                harness: Some("codex".into()),
                adapter_mode: "agent_turn".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "R22 P2-4 unavailable live head".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r22-p2-4".into()),
                now_ms: 1_766_000_000_000,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r22-p2-4-turn".into(),
                prompt: "propose".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: 1_766_000_000_010,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &s.session_id,
                &t.turn_id,
                "codex",
                None,
                "agent_turn",
                None,
                false,
                None,
                1_766_000_000_011,
            )
            .unwrap();
        (s, t)
    };
    let enroll_entry: tsf_policy::config::ProjectEntry = toml::from_str(
        r#"
project_id = "r22-repo"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[ci]
publish_base_checks = true

[[repos]]
git_host = "github"
repository = "acme/r22-repo"
role = "primary"
"#,
    )
    .unwrap();
    let unavailable_verifier: Arc<dyn OnboardingCompanionRepoVerifier> =
        Arc::new(StaticLiveBranchAndHeadVerifier {
            default_branch: "main".to_string(),
            head_sha: None,
        });
    let mcp_unavail = McpSessionServer::new(
        McpSessionContext::new(
            sess.session_id.clone(),
            SessionProfile::RepoOnboarding,
            "device:dev_local_uds",
        )
        .with_turn_id(&turn.turn_id)
        .with_repo("acme/r22-repo")
        .with_workspace_root(snap_dir.clone())
        .with_state_dir(state_dir.clone()),
        Arc::clone(&ledger),
    )
    .with_docker_bin_override(fake_docker.clone())
    .with_rulesets_preview_provider(Arc::clone(&mock_rulesets) as Arc<dyn OnboardingRulesetsPreviewProvider>)
    .with_companion_repo_verifier(unavailable_verifier);

    let open_pr_unavail = mcp_unavail
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 220,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.open_config_pr",
                    "target": "acme/r22-repo@main",
                    "base_sha": sha,
                    "summary": "Unavailable live head must fail closed",
                    "canonical_payload": {
                        "repo": "acme/r22-repo",
                        "default_branch": "main",
                        "base_sha": sha,
                        "tsf_toml": unmerged_overlay_toml,
                        "project_entry": enroll_entry,
                        "extra_files": {},
                    }
                }
            }
        }))
        .unwrap();
    assert!(
        !open_pr_unavail["error"].is_null(),
        "Round-22 Standards P2-4: MCP onboarding.open_config_pr MUST fail closed when live branch/HEAD probe returns Ok(None): {open_pr_unavail}"
    );

    let enroll_unavail = mcp_unavail
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 221,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.enroll",
                    "target": "r22-repo:acme/r22-repo",
                    "base_sha": sha,
                    "summary": "Unavailable live head must fail closed on enroll",
                    "canonical_payload": enroll_entry,
                }
            }
        }))
        .unwrap();
    assert!(
        !enroll_unavail["error"].is_null(),
        "Round-22 Standards P2-4: MCP onboarding.enroll MUST fail closed when live branch/HEAD probe returns Ok(None): {enroll_unavail}"
    );
}

#[tokio::test]
async fn codex_r23_standards_p2_1_and_p2_2_regressions() {
    use tsf_adapters::ci_workflow_parser::{
        SharedOnboardingCiPlanOptions,
        plan_onboarding_ci_migration_for_workspace_with_project_and_commit,
    };
    use tsf_adapters::mcp_session::onboarding_pinned_workspace_dir;
    use tsf_adapters::onboarding_receipt::{
        OnboardingDryRunCheckReceipt, begin_onboarding_dry_run_attempt,
        empty_onboarding_extra_files_sha256, invalidate_onboarding_dry_run_check_receipt,
        publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch,
    };
    use tsf_bin::ui::auth::AuthenticatedCaller;
    use tsf_bin::ui::console_routes::{
        ApprovalExecutionContext, ApprovalExecutionOutcome, ApprovalOperationExecutor,
        DefaultApprovalOperationExecutor,
    };
    use tsf_bin::ui::onboarding_routes::{
        InspectedRepoSnapshot, OnboardingInspector, OnboardingPrOpener, OpenConfigPrError,
        OpenConfigPrExecutionRequest, OpenedConfigPrResult, PinnedRepoFilesSnapshot,
    };
    use tsf_policy::ci_migration::{
        CiMigrationOperatorAcknowledgments, DryRunGroupExecutionEvidence,
        OnboardingDryRunCheckReceiptV2,
    };
    use tsf_policy::config::{RepoConfig, RunnerPool};
    use tsf_policy::identity::{GitHostId, RepositoryRef};

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("host.toml"), HOST_TOML_WITHOUT_TART_LINUX).unwrap();
    let fake_docker = write_fake_docker_script(tmp.path());

    let simple_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15

[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [{ name = "test", tier = "hermetic", cmd = "cargo test" }]
"#;
    let sha = "3333333333333333333333333333333333333333".to_string();

    // Standards P2-1: `POST /local/v1/onboarding/open-config-pr` MUST validate
    // `validate_project_repos_github_only(&req.project_entry)` BEFORE calling
    // `onboarding_inspector.read_pinned_files`!
    struct PanicInspector;
    impl OnboardingInspector for PanicInspector {
        fn inspect_repo<'a>(
            &'a self,
            _state_dir: Option<&'a Path>,
            _owner: &'a str,
            _repo: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<InspectedRepoSnapshot, String>> + Send + 'a>,
        > {
            panic!("Round-23 Standards P2-1: OnboardingInspector::inspect_repo MUST NOT be called for non-GitHub git_host");
        }

        fn read_pinned_files<'a>(
            &'a self,
            _state_dir: Option<&'a Path>,
            _owner: &'a str,
            _repo: &'a str,
            _base_sha: &'a str,
            _rel_paths: &'a [String],
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<PinnedRepoFilesSnapshot, String>>
                    + Send
                    + 'a,
            >,
        > {
            panic!("Round-23 Standards P2-1: OnboardingInspector::read_pinned_files MUST NOT be called for non-GitHub git_host");
        }
    }

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let state_p21 = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(ProjectsConfig {
                version: 1,
                projects: Vec::new(),
            })),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1000,
        })
        .with_state_dir(state_dir.clone())
        .with_onboarding_inspector(Arc::new(PanicInspector)),
    );
    let router_p21 = build_local_helper_router(
        Arc::clone(&state_p21),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let forgejo_entry: tsf_policy::config::ProjectEntry = toml::from_str(
        r#"
project_id = "r23-forgejo"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[repos]]
git_host = "forgejo"
repository = "acme/r23-repo"
role = "primary"
"#,
    )
    .unwrap();
    let (st_fg, body_fg) = post_local_json(
        &router_p21,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "acme/r23-repo",
            "default_branch": "main",
            "base_sha": sha,
            "tsf_toml": simple_toml,
            "project_entry": forgejo_entry,
            "extra_files": {},
        }),
    )
    .await;
    assert_eq!(
        st_fg,
        StatusCode::BAD_REQUEST,
        "Round-23 Standards P2-1: non-GitHub open-config-pr MUST return 400 before read_pinned_files: {body_fg}"
    );
    assert_eq!(body_fg["code"], json!("invalid_project_entry"));

    // Standards P2-2: Concurrent dry-run invalidation occurring AFTER initial receipt verification
    // and DURING `read_pinned_files` MUST be caught by the pre-publication `DryRunReceiptFlockGuard`
    // re-verification BEFORE calling `onboarding_pr_opener.open_config_pr`!
    let snap_dir =
        onboarding_pinned_workspace_dir(&state_dir, "acme", "r23-repo", &sha).unwrap();
    fs::create_dir_all(snap_dir.join(".github/workflows")).unwrap();
    fs::write(
        snap_dir.join(".github/workflows/ci.yml"),
        "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let host_ctx = inspect_host_platforms_for_onboarding(
        Some(&state_dir),
        Some(fake_docker.clone()),
        None,
        None,
    )
    .await
    .unwrap();
    let simple_cfg = RepoConfig::from_toml_str(simple_toml).unwrap();
    let simple_sha = sha256_hex(simple_toml.as_bytes());
    let empty_overlay = empty_onboarding_extra_files_sha256();
    let plan = plan_onboarding_ci_migration_for_workspace_with_project_and_commit(
        &snap_dir,
        None,
        &simple_cfg,
        &host_ctx,
        &SharedOnboardingCiPlanOptions {
            publish_base_checks: Some(true),
            repo_default_branch: Some("main".to_string()),
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                ..Default::default()
            },
            ..Default::default()
        },
        None,
    )
    .expect("plan r23");
    let platform = host_ctx
        .platforms
        .iter()
        .find(|p| p.id.as_str() == "studio-linux-base")
        .unwrap();
    let mut group_exec = BTreeMap::new();
    group_exec.insert(
        "unit".to_string(),
        DryRunGroupExecutionEvidence {
            group_name: "unit".into(),
            platform_id: platform.id.clone(),
            platform_revision: platform.platform_revision.clone(),
            image_revision: platform.image_revision.clone(),
            runner_isolation: platform.isolation,
            legacy_pool: Some(RunnerPool::LinuxStandard),
        },
    );
    let mut plat_revs = BTreeMap::new();
    plat_revs.insert(platform.id.clone(), platform.platform_revision.clone());
    let mut img_revs = BTreeMap::new();
    img_revs.insert(platform.id.clone(), platform.image_revision.clone());
    let attempt_gen =
        begin_onboarding_dry_run_attempt(&state_dir, "acme", "r23-repo", &sha, &simple_sha)
            .unwrap();
    let v1 = OnboardingDryRunCheckReceipt {
        repo: "acme/r23-repo".into(),
        base_sha: sha.clone(),
        repo_toml_sha256: simple_sha.clone(),
        runner_isolation: "disposable_runner".into(),
        pool: "linux-standard".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["unit/test".into()],
        completed_at_ms: tsf_adapters::time::current_unix_ms(),
        attempt_generation: attempt_gen,
        requires_v2_receipt: true,
    };
    let v2 = OnboardingDryRunCheckReceiptV2 {
        repository: RepositoryRef::new(GitHostId::github(), "acme/r23-repo", None).unwrap(),
        attempt_generation: attempt_gen,
        base_sha: sha.clone(),
        tsf_toml_sha256: simple_sha.clone(),
        extra_files_sha256: empty_overlay.clone(),
        dry_run_checks_sha256: "v1-digest-r23".into(),
        verified_at_ms: tsf_adapters::time::current_unix_ms(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["unit/test".into()],
        platform_revisions: plat_revs,
        image_revisions: img_revs,
        group_executions: group_exec,
        coverage_matrix_sha256: plan.coverage_matrix_sha256.clone(),
    };
    publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch(
        &state_dir,
        &v1,
        Some((&v2, &plan, true)),
        Some("main"),
        attempt_gen,
    )
    .unwrap()
    .expect("publish r23 v2 bundle");

    let github_entry: tsf_policy::config::ProjectEntry = toml::from_str(
        r#"
project_id = "r23-repo"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[ci]
publish_base_checks = true

[[repos]]
git_host = "github"
repository = "acme/r23-repo"
role = "primary"
"#,
    )
    .unwrap();

    // First create the real ApprovalManifest via `/local/v1/onboarding/open-config-pr` using a
    // clean static inspector.
    struct StaticEmptyInspector {
        base_sha: String,
    }
    impl OnboardingInspector for StaticEmptyInspector {
        fn inspect_repo<'a>(
            &'a self,
            _state_dir: Option<&'a Path>,
            _owner: &'a str,
            _repo: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<InspectedRepoSnapshot, String>> + Send + 'a>,
        > {
            Box::pin(async { Err("unexpected inspect_repo".into()) })
        }

        fn read_pinned_files<'a>(
            &'a self,
            _state_dir: Option<&'a Path>,
            _owner: &'a str,
            _repo: &'a str,
            _base_sha: &'a str,
            rel_paths: &'a [String],
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<PinnedRepoFilesSnapshot, String>>
                    + Send
                    + 'a,
            >,
        > {
            let mut files = BTreeMap::new();
            for p in rel_paths {
                files.insert(p.clone(), None);
            }
            let sha = self.base_sha.clone();
            Box::pin(async move {
                Ok(PinnedRepoFilesSnapshot {
                    default_branch: "main".into(),
                    base_sha: sha,
                    files,
                })
            })
        }
    }

    let mock_rulesets = Arc::new(MockRulesetsPreview::new("tsf-r23-v1"));
    let state_create = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(ProjectsConfig {
                version: 1,
                projects: Vec::new(),
            })),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1000,
        })
        .with_state_dir(state_dir.clone())
        .with_dry_run_check_verifier(Arc::new(
            HostOnboardingDryRunCheckVerifier::with_docker_bin_override(fake_docker.clone()),
        ))
        .with_onboarding_inspector(Arc::new(StaticEmptyInspector {
            base_sha: sha.clone(),
        }))
        .with_ruleset_reconciler(Arc::clone(&mock_rulesets) as Arc<dyn RulesetProtectionReconciler>),
    );
    let router_create = build_local_helper_router(
        Arc::clone(&state_create),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );
    let (st_pr, body_pr) = post_local_json(
        &router_create,
        "/local/v1/onboarding/open-config-pr",
        &json!({
            "repo": "acme/r23-repo",
            "default_branch": "main",
            "base_sha": sha,
            "tsf_toml": simple_toml,
            "project_entry": github_entry,
            "extra_files": {},
        }),
    )
    .await;
    assert_eq!(st_pr, StatusCode::OK, "open-config-pr proposal failed: {body_pr}");
    let approval_id = body_pr["approval"]["approval_id"]
        .as_str()
        .expect("approval_id")
        .to_string();
    let (manifest, canonical_payload) = {
        let guard = ledger.lock().unwrap();
        let rec = guard
            .get_approval(&approval_id)
            .unwrap()
            .expect("approval exists");
        let payload = guard
            .get_proposal_canonical_payload(&rec.manifest.proposal_id)
            .unwrap()
            .expect("proposal canonical_payload exists");
        (rec.manifest, payload)
    };

    // Now execute the approval with an inspector that invalidates the dry-run receipt DURING
    // `read_pinned_files` (after initial verification!) AND a panicking `OnboardingPrOpener`!
    struct InvalidatingInspector {
        state_dir: PathBuf,
        base_sha: String,
        toml_sha: String,
    }
    impl OnboardingInspector for InvalidatingInspector {
        fn inspect_repo<'a>(
            &'a self,
            _state_dir: Option<&'a Path>,
            _owner: &'a str,
            _repo: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<InspectedRepoSnapshot, String>> + Send + 'a>,
        > {
            Box::pin(async { Err("unexpected inspect_repo".into()) })
        }

        fn read_pinned_files<'a>(
            &'a self,
            _state_dir: Option<&'a Path>,
            _owner: &'a str,
            _repo: &'a str,
            _base_sha: &'a str,
            rel_paths: &'a [String],
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<PinnedRepoFilesSnapshot, String>>
                    + Send
                    + 'a,
            >,
        > {
            // Simulate concurrent dry-run failure invalidating receipts after initial check!
            invalidate_onboarding_dry_run_check_receipt(
                &self.state_dir,
                "acme",
                "r23-repo",
                &self.base_sha,
                &self.toml_sha,
            )
            .expect("invalidate receipt mid-execution");
            let mut files = BTreeMap::new();
            for p in rel_paths {
                files.insert(p.clone(), None);
            }
            let sha = self.base_sha.clone();
            Box::pin(async move {
                Ok(PinnedRepoFilesSnapshot {
                    default_branch: "main".into(),
                    base_sha: sha,
                    files,
                })
            })
        }
    }
    struct PanicPrOpener;
    impl OnboardingPrOpener for PanicPrOpener {
        fn open_config_pr<'a>(
            &'a self,
            _req: OpenConfigPrExecutionRequest,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<OpenedConfigPrResult, OpenConfigPrError>>
                    + Send
                    + 'a,
            >,
        > {
            panic!("Round-23 Standards P2-2: open_config_pr MUST NOT be called after concurrent receipt invalidation!");
        }
    }

    let state_exec = UiConsoleState::new(UiConsoleConfig {
        ledger: Arc::clone(&ledger),
        projects: Arc::new(StaticProjectsProvider::new(ProjectsConfig {
            version: 1,
            projects: Vec::new(),
        })),
        secret_store: Arc::new(InMemorySecretStore::new()),
        ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".to_string()]).unwrap(),
        quota_reserves: QuotaReserves::default(),
        poll_interval_ms: 50,
        default_long_poll_timeout_ms: 1000,
    })
    .with_state_dir(state_dir.clone())
    .with_dry_run_check_verifier(Arc::new(
        HostOnboardingDryRunCheckVerifier::with_docker_bin_override(fake_docker.clone()),
    ))
    .with_onboarding_inspector(Arc::new(InvalidatingInspector {
        state_dir: state_dir.clone(),
        base_sha: sha.clone(),
        toml_sha: simple_sha.clone(),
    }))
    .with_onboarding_pr_opener(Arc::new(PanicPrOpener))
    .with_ruleset_reconciler(Arc::clone(&mock_rulesets) as Arc<dyn RulesetProtectionReconciler>);

    let caller = AuthenticatedCaller {
        device_id: "dev_local_uds".into(),
        display_name: "Local Mac".into(),
        platform: tsf_policy::console_contracts::ConsoleDevicePlatform::MacosLocal,
        authority: CallerAuthority::LocalMacUds,
    };
    let executor = DefaultApprovalOperationExecutor;
    let outcome = executor
        .execute(ApprovalExecutionContext {
            operation_id: "op_r23_p2_2",
            manifest: &manifest,
            canonical_payload: &canonical_payload,
            caller: &caller,
            state: &state_exec,
        })
        .await;
    match outcome {
        ApprovalExecutionOutcome::Failed { reason } => {
            assert!(
                reason.contains("re-verification under flock failed"),
                "Round-23 Standards P2-2: expected flock re-verification failure, got: {reason}"
            );
        }
        other => panic!(
            "Round-23 Standards P2-2: expected Failed outcome before open_config_pr, got: {other:?}"
        ),
    }
}

#[tokio::test]
async fn codex_r24_standards_p1_1_pipeline_open_pr_non_github_rejected_before_schema_fallback() {
    use tsf_adapters::mcp_session::{
        McpSessionContext, McpSessionServer, TOOL_SESSION_PROPOSE_ACTION,
        compute_pipeline_schema_validation_evidence_sha256, onboarding_pinned_workspace_dir,
    };
    use tsf_bin::ui::auth::AuthenticatedCaller;
    use tsf_bin::ui::console_routes::{
        ApprovalExecutionContext, ApprovalExecutionOutcome, ApprovalOperationExecutor,
        DefaultApprovalOperationExecutor,
    };
    use tsf_bin::ui::onboarding_routes::{
        InspectedRepoSnapshot, OnboardingInspector, OnboardingPrOpener, OpenConfigPrError,
        OpenConfigPrExecutionRequest, OpenedConfigPrResult, PinnedRepoFilesSnapshot,
        compute_config_pr_policy_revision, compute_extra_files_sha256,
        render_config_pr_canonical_diff,
    };
    use tsf_policy::console_contracts::{
        ApprovalManifest, ApprovalStatus, ConsoleDevicePlatform,
    };

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("host.toml"), HOST_TOML_WITHOUT_TART_LINUX).unwrap();
    let fake_docker = write_fake_docker_script(tmp.path());

    // Register a GitHub primary project `acme/r24-pipe` in `projects.toml` so `pipeline.open_pr`
    // qualifies for schema-only fallback when no dry-run receipt exists.
    let registered_projects_toml = r#"version = 1

[[projects]]
project_id = "r24-pipe"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[projects.repos]]
git_host = "github"
repository = "acme/r24-pipe"
role = "primary"
"#;
    fs::write(state_dir.join("projects.toml"), registered_projects_toml).unwrap();

    // Craft a same-slug non-GitHub (`forgejo`) `project_entry`!
    let forgejo_same_slug_entry: tsf_policy::config::ProjectEntry = toml::from_str(
        r#"
project_id = "r24-pipe"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[repos]]
git_host = "forgejo"
repository = "acme/r24-pipe"
role = "primary"
"#,
    )
    .unwrap();

    let simple_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15

[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [{ name = "test", tier = "hermetic", cmd = "cargo test" }]
"#;
    let sha = "4444444444444444444444444444444444444444".to_string();
    let snap_dir =
        onboarding_pinned_workspace_dir(&state_dir, "acme", "r24-pipe", &sha).unwrap();
    fs::create_dir_all(&snap_dir).unwrap();
    fs::write(
        snap_dir.parent().unwrap().join(format!("{sha}.meta.json")),
        serde_json::json!({ "default_branch": "main", "base_sha": sha }).to_string(),
    )
    .unwrap();

    // 1. MCP `pipeline.open_pr` in a `pipeline_authoring` session MUST reject the same-slug
    //    Forgejo `project_entry` BEFORE falling back to schema-only evidence!
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let (sess, turn) = {
        let guard = ledger.lock().unwrap();
        let (s, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::PipelineAuthoring,
                project_id: Some("r24-pipe".into()),
                repo: Some("acme/r24-pipe".into()),
                workitem_id: None,
                pinned_sha: Some(sha.clone()),
                harness: Some("codex".into()),
                adapter_mode: "agent_turn".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "R24 P1-1 pipeline authoring".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r24-p1-1".into()),
                now_ms: 1_766_000_000_000,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r24-p1-1-turn".into(),
                prompt: "open pipeline pr".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: 1_766_000_000_010,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &s.session_id,
                &t.turn_id,
                "codex",
                None,
                "agent_turn",
                None,
                false,
                None,
                1_766_000_000_011,
            )
            .unwrap();
        (s, t)
    };
    let mcp = McpSessionServer::new(
        McpSessionContext::new(
            sess.session_id.clone(),
            SessionProfile::PipelineAuthoring,
            "device:dev_local_uds",
        )
        .with_turn_id(&turn.turn_id)
        .with_project_id("r24-pipe")
        .with_repo("acme/r24-pipe")
        .with_workspace_root(snap_dir.clone())
        .with_state_dir(state_dir.clone()),
        Arc::clone(&ledger),
    )
    .with_docker_bin_override(fake_docker.clone())
    .with_companion_repo_verifier(Arc::new(StaticLiveDefaultBranchVerifier {
        default_branch: "main".to_string(),
        head_sha: Some(sha.clone()),
    }));

    let mcp_resp = mcp
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 240,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "pipeline.open_pr",
                    "target": "acme/r24-pipe@main",
                    "base_sha": sha,
                    "summary": "Non-GitHub project_entry must not slip past pipeline.open_pr schema-only fallback",
                    "canonical_payload": {
                        "repo": "acme/r24-pipe",
                        "default_branch": "main",
                        "base_sha": sha,
                        "tsf_toml": simple_toml,
                        "project_entry": forgejo_same_slug_entry,
                        "extra_files": {},
                    }
                }
            }
        }))
        .unwrap();
    assert!(
        !mcp_resp["error"].is_null(),
        "Round-24 Standards P1-1: MCP pipeline.open_pr MUST reject non-GitHub project_entry before schema-only fallback: {mcp_resp}"
    );
    assert_eq!(
        mcp_resp["error"]["data"]["code"],
        json!("invalid_project_entry"),
        "Round-24 Standards P1-1: expected invalid_project_entry from MCP, got: {mcp_resp}"
    );

    // 2. Console approval execution (`DefaultApprovalOperationExecutor`) for `pipeline.open_pr`
    //    MUST ALSO reject a same-slug non-GitHub `project_entry` BEFORE schema-only fallback or
    //    calling `onboarding_pr_opener.open_config_pr`!
    struct PanicInspector;
    impl OnboardingInspector for PanicInspector {
        fn inspect_repo<'a>(
            &'a self,
            _state_dir: Option<&'a Path>,
            _owner: &'a str,
            _repo: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<InspectedRepoSnapshot, String>> + Send + 'a>,
        > {
            panic!("Round-24 Standards P1-1: inspect_repo MUST NOT be called for non-GitHub project_entry");
        }

        fn read_pinned_files<'a>(
            &'a self,
            _state_dir: Option<&'a Path>,
            _owner: &'a str,
            _repo: &'a str,
            _base_sha: &'a str,
            _rel_paths: &'a [String],
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<PinnedRepoFilesSnapshot, String>>
                    + Send
                    + 'a,
            >,
        > {
            panic!("Round-24 Standards P1-1: read_pinned_files MUST NOT be called for non-GitHub project_entry");
        }
    }
    struct PanicPrOpener;
    impl OnboardingPrOpener for PanicPrOpener {
        fn open_config_pr<'a>(
            &'a self,
            _req: OpenConfigPrExecutionRequest,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<OpenedConfigPrResult, OpenConfigPrError>>
                    + Send
                    + 'a,
            >,
        > {
            panic!("Round-24 Standards P1-1: open_config_pr MUST NOT be called for non-GitHub project_entry");
        }
    }

    let payload_val = json!({
        "repo": "acme/r24-pipe",
        "default_branch": "main",
        "base_sha": sha,
        "tsf_toml": simple_toml,
        "project_entry": forgejo_same_slug_entry,
        "extra_files": {},
    });
    let canonical_payload = serde_json::to_string(&payload_val).unwrap();
    let payload_sha256 = sha256_hex(canonical_payload.as_bytes());
    let mut existing = BTreeMap::new();
    existing.insert(".tsf.toml".to_string(), None);
    let diff = render_config_pr_canonical_diff(&existing, Some(simple_toml), &BTreeMap::new());
    let diff_sha256 = sha256_hex(diff.as_bytes());
    let schema_ev = compute_pipeline_schema_validation_evidence_sha256(
        "acme/r24-pipe",
        &sha,
        &sha256_hex(simple_toml.as_bytes()),
        &compute_extra_files_sha256(&BTreeMap::new()),
    );
    let policy_rev = compute_config_pr_policy_revision(
        "acme/r24-pipe",
        "main",
        Some(&forgejo_same_slug_entry),
        &BTreeMap::new(),
    );
    let manifest = ApprovalManifest {
        approval_id: "apr_r24_p1_1".into(),
        proposal_id: "prp_r24_p1_1".into(),
        session_id: sess.session_id.clone(),
        operation: "pipeline.open_pr".into(),
        target: "acme/r24-pipe@main".into(),
        base_sha: Some(sha.clone()),
        diff_sha256,
        payload_sha256,
        validation_evidence_sha256: Some(schema_ev),
        registry_revision: None,
        policy_revision: Some(policy_rev),
        required_authority: tsf_policy::console_contracts::RequiredAuthority::LocalUds,
        authorized_principal: "device:dev_local_uds".into(),
        expires_at_ms: 9_999_999_999_999,
        nonce: "nce_r24_p1_1".into(),
        status: ApprovalStatus::Pending,
    };

    let projects_cfg = ProjectsConfig::from_toml_str(registered_projects_toml).unwrap();
    let state_exec = UiConsoleState::new(UiConsoleConfig {
        ledger: Arc::clone(&ledger),
        projects: Arc::new(StaticProjectsProvider::new(projects_cfg)),
        secret_store: Arc::new(InMemorySecretStore::new()),
        ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".to_string()]).unwrap(),
        quota_reserves: QuotaReserves::default(),
        poll_interval_ms: 50,
        default_long_poll_timeout_ms: 1000,
    })
    .with_state_dir(state_dir.clone())
    .with_dry_run_check_verifier(Arc::new(
        HostOnboardingDryRunCheckVerifier::with_docker_bin_override(fake_docker.clone()),
    ))
    .with_onboarding_inspector(Arc::new(PanicInspector))
    .with_onboarding_pr_opener(Arc::new(PanicPrOpener));

    let caller = AuthenticatedCaller {
        device_id: "dev_local_uds".into(),
        display_name: "Local Mac".into(),
        platform: ConsoleDevicePlatform::MacosLocal,
        authority: CallerAuthority::LocalMacUds,
    };
    let executor = DefaultApprovalOperationExecutor;
    let outcome = executor
        .execute(ApprovalExecutionContext {
            operation_id: "op_r24_p1_1",
            manifest: &manifest,
            canonical_payload: &canonical_payload,
            caller: &caller,
            state: &state_exec,
        })
        .await;
    match outcome {
        ApprovalExecutionOutcome::Failed { reason } => {
            assert!(
                reason.contains("invalid_project_git_host") || reason.contains("forgejo"),
                "Round-24 Standards P1-1: expected non-GitHub provider rejection, got: {reason}"
            );
        }
        other => panic!(
            "Round-24 Standards P1-1: expected Failed outcome before schema-only fallback, got: {other:?}"
        ),
    }

    // Round-25 Standards P2-1: Blank (`" "`) and padded (`" github "`) explicit `git_host` values
    // MUST fail closed in BOTH `resolve_project_primary_git_host` AND
    // `validate_project_repos_github_only` (NEVER trimmed or silently defaulted to GitHub)!
    for bad_host in ["", " ", " github ", "github "] {
        let mut entry = forgejo_same_slug_entry.clone();
        entry.repos[0].git_host = Some(bad_host.to_string());
        assert!(
            tsf_adapters::onboarding_receipt::resolve_project_primary_git_host(&entry).is_err(),
            "Round-25 Standards P2-1: resolve_project_primary_git_host MUST reject explicit git_host={bad_host:?}"
        );
        assert!(
            tsf_adapters::onboarding_receipt::validate_project_repos_github_only(&entry).is_err(),
            "Round-25 Standards P2-1: validate_project_repos_github_only MUST reject explicit git_host={bad_host:?}"
        );
    }
}

#[tokio::test]
async fn codex_r29_standards_p1_4_receipt_verification_compares_full_workflow_inventory() {
    use tsf_adapters::ci_workflow_parser::{
        SharedOnboardingCiPlanOptions, inspect_host_platforms_for_onboarding,
        plan_onboarding_ci_migration_for_workspace_with_project_and_commit,
    };
    use tsf_adapters::onboarding_receipt::{
        OnboardingDryRunCheckReceipt, VerifyOnboardingDryRunReceiptParams,
        begin_onboarding_dry_run_attempt, empty_onboarding_extra_files_sha256,
        publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch,
        verify_onboarding_dry_run_receipt_shared,
    };
    use tsf_policy::ci_migration::{
        CiMigrationOperatorAcknowledgments, DryRunGroupExecutionEvidence,
        OnboardingDryRunCheckReceiptV2, compute_plan_coverage_matrix_sha256,
    };
    use tsf_policy::config::RepoConfig;
    use tsf_policy::identity::{GitHostId, RepositoryRef};

    let tmp = tempfile::TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let ws_dir = tmp.path().join("workspace");
    std::fs::create_dir_all(ws_dir.join(".github/workflows")).unwrap();
    std::fs::write(
        ws_dir.join(".github/workflows/ci.yml"),
        "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  b:\n    needs: [a]\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo clippy\n",
    )
    .unwrap();
    let tsf_toml = r#"version = 2
[runner]
os = "linux"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = ["rust"]
checks = [
  { name = "test", tier = "hermetic", cmd = "cargo test" },
]
"#;
    let repo_cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
    let base_sha = "1111111111111111111111111111111111111111";
    let tsf_sha = sha256_hex(tsf_toml.as_bytes());
    let empty_overlay = empty_onboarding_extra_files_sha256();

    let fake_docker = write_fake_docker_script(tmp.path());
    let host_ctx = inspect_host_platforms_for_onboarding(
        Some(&state_dir),
        Some(fake_docker),
        None,
        None,
    )
    .await
    .unwrap();
    let mut plan = plan_onboarding_ci_migration_for_workspace_with_project_and_commit(
        &ws_dir,
        None,
        &repo_cfg,
        &host_ctx,
        &SharedOnboardingCiPlanOptions {
            publish_base_checks: Some(true),
            repo_default_branch: Some("main".into()),
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            ..Default::default()
        },
        None,
    )
    .unwrap();

    // Tamper with `needs_edges` on the persisted plan AND recompute `coverage_matrix_sha256` so
    // `validate_ci_migration_plan` itself passes, keeping `(path, blob_sha256)` unchanged!
    assert!(!plan.inventory[0].needs_edges.is_empty());
    plan.inventory[0].needs_edges.clear();
    plan.coverage_matrix_sha256 =
        compute_plan_coverage_matrix_sha256(&plan.inventory, &plan.coverage_entries).unwrap();

    let attempt =
        begin_onboarding_dry_run_attempt(&state_dir, "acme", "r29-repo", base_sha, &tsf_sha)
            .unwrap();
    let plat = host_ctx.platforms[0].clone();
    let mut plat_revs = BTreeMap::new();
    plat_revs.insert(plat.id.clone(), plat.platform_revision.clone());
    let mut img_revs = BTreeMap::new();
    img_revs.insert(plat.id.clone(), plat.image_revision.clone());
    let mut group_execs = BTreeMap::new();
    group_execs.insert(
        "verify".to_string(),
        DryRunGroupExecutionEvidence {
            group_name: "verify".to_string(),
            platform_id: plat.id.clone(),
            platform_revision: plat.platform_revision.clone(),
            image_revision: plat.image_revision.clone(),
            runner_isolation: plat.isolation,
            legacy_pool: None,
        },
    );
    let receipt_v1 = OnboardingDryRunCheckReceipt {
        repo: "acme/r29-repo".into(),
        base_sha: base_sha.into(),
        repo_toml_sha256: tsf_sha.clone(),
        pool: "linux-standard".into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["verify/test".into()],
        completed_at_ms: tsf_adapters::time::current_unix_ms(),
        attempt_generation: attempt,
        requires_v2_receipt: true,
    };
    let receipt_v2 = OnboardingDryRunCheckReceiptV2 {
        repository: RepositoryRef::new(GitHostId::github(), "acme/r29-repo", None).unwrap(),
        attempt_generation: attempt,
        base_sha: base_sha.into(),
        tsf_toml_sha256: tsf_sha.clone(),
        extra_files_sha256: empty_overlay.clone(),
        dry_run_checks_sha256: "placeholder".into(),
        verified_at_ms: tsf_adapters::time::current_unix_ms(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["verify/test".into()],
        platform_revisions: plat_revs,
        image_revisions: img_revs,
        group_executions: group_execs,
        coverage_matrix_sha256: plan.coverage_matrix_sha256.clone(),
    };
    publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch(
        &state_dir,
        &receipt_v1,
        Some((&receipt_v2, &plan, true)),
        Some("main"),
        attempt,
    )
    .unwrap()
    .expect("publish v1+v2");

    let err = verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
        state_dir: &state_dir,
        owner: "acme",
        repo: "r29-repo",
        expected_base_sha: base_sha,
        expected_tsf_toml_sha256: &tsf_sha,
        repo_cfg: &repo_cfg,
        expected_extra_files_sha256: Some(&empty_overlay),
        expected_publish_base_checks: Some(true),
        expected_plan: Some(&plan),
        pinned_workspace_root: Some(&ws_dir),
        live_host_platforms: Some(&host_ctx.platforms),
        live_capacity_groups: Some(&host_ctx.capacity_groups),
        live_host_probe: None,
        expected_git_host: Some(&GitHostId::github()),
        expected_repo_default_branch: Some("main"),
        live_default_branch_probe: None,
    })
    .unwrap_err();
    assert!(
        err.contains("workflow inventory drifted from freshly inspected pinned workspace"),
        "Round-29 Standards P1-4: tampered inventory.needs_edges MUST be rejected against freshly inspected workspace, got: {err}"
    );

    // Round-30 Standards P1-1: Tampering ONLY `inventory[0].checkout_target` (from `BaseBranch`
    // to `PullRequestHead`, with recomputed digest) MUST ALSO be rejected by shared receipt
    // verification against freshly inspected + branch-resolved live workflow inventory!
    let mut plan_checkout_tamper = plan_onboarding_ci_migration_for_workspace_with_project_and_commit(
        &ws_dir,
        None,
        &repo_cfg,
        &host_ctx,
        &SharedOnboardingCiPlanOptions {
            publish_base_checks: Some(true),
            repo_default_branch: Some("main".into()),
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            ..Default::default()
        },
        None,
    )
    .unwrap();
    plan_checkout_tamper.inventory[0]
        .checkout_target
        .insert("a".to_string(), tsf_policy::identity::VerificationTarget::PullRequestHead);
    plan_checkout_tamper.coverage_matrix_sha256 = compute_plan_coverage_matrix_sha256(
        &plan_checkout_tamper.inventory,
        &plan_checkout_tamper.coverage_entries,
    )
    .unwrap();
    let attempt2 =
        begin_onboarding_dry_run_attempt(&state_dir, "acme", "r29-repo", base_sha, &tsf_sha)
            .unwrap();
    let mut receipt_v1_b = receipt_v1.clone();
    receipt_v1_b.attempt_generation = attempt2;
    let mut receipt_v2_b = receipt_v2.clone();
    receipt_v2_b.attempt_generation = attempt2;
    receipt_v2_b.coverage_matrix_sha256 = plan_checkout_tamper.coverage_matrix_sha256.clone();
    publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch(
        &state_dir,
        &receipt_v1_b,
        Some((&receipt_v2_b, &plan_checkout_tamper, true)),
        Some("main"),
        attempt2,
    )
    .unwrap()
    .expect("publish v1+v2 attempt2");
    let err_checkout = verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
        state_dir: &state_dir,
        owner: "acme",
        repo: "r29-repo",
        expected_base_sha: base_sha,
        expected_tsf_toml_sha256: &tsf_sha,
        repo_cfg: &repo_cfg,
        expected_extra_files_sha256: Some(&empty_overlay),
        expected_publish_base_checks: Some(true),
        expected_plan: Some(&plan_checkout_tamper),
        pinned_workspace_root: Some(&ws_dir),
        live_host_platforms: Some(&host_ctx.platforms),
        live_capacity_groups: Some(&host_ctx.capacity_groups),
        live_host_probe: None,
        expected_git_host: Some(&GitHostId::github()),
        expected_repo_default_branch: Some("main"),
        live_default_branch_probe: None,
    })
    .unwrap_err();
    assert!(
        err_checkout.contains("workflow inventory drifted from freshly inspected pinned workspace"),
        "Round-30 Standards P1-1: tampered inventory.checkout_target MUST be rejected, got: {err_checkout}"
    );

    // Round-30 Standards P1-2: V2 receipt verification with `pinned_workspace_root: None` MUST fail closed!
    let err_no_ws = verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
        state_dir: &state_dir,
        owner: "acme",
        repo: "r29-repo",
        expected_base_sha: base_sha,
        expected_tsf_toml_sha256: &tsf_sha,
        repo_cfg: &repo_cfg,
        expected_extra_files_sha256: Some(&empty_overlay),
        expected_publish_base_checks: Some(true),
        expected_plan: Some(&plan_checkout_tamper),
        pinned_workspace_root: None,
        live_host_platforms: Some(&host_ctx.platforms),
        live_capacity_groups: Some(&host_ctx.capacity_groups),
        live_host_probe: None,
        expected_git_host: Some(&GitHostId::github()),
        expected_repo_default_branch: Some("main"),
        live_default_branch_probe: None,
    })
    .unwrap_err();
    assert!(
        err_no_ws.contains("requires a pinned workspace or snapshot"),
        "Round-30 Standards P1-2: V2 verification with pinned_workspace_root=None MUST fail closed, got: {err_no_ws}"
    );
}

#[tokio::test]
async fn codex_r31_standards_p2_1_wizard_workspace_and_bare_mirror_verification() {
    use std::process::Command;
    use tsf_adapters::ci_workflow_parser::{
        inspect_host_platforms_for_onboarding,
        plan_onboarding_ci_migration_for_workspace_with_project_and_commit,
    };
    use tsf_adapters::git_mirror::BareMirrorStore;
    use tsf_adapters::onboarding_receipt::{
        OnboardingDryRunCheckReceipt, begin_onboarding_dry_run_attempt,
        empty_onboarding_extra_files_sha256,
        publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch,
    };
    use tsf_bin::ui::console_routes::{
        HostOnboardingDryRunCheckVerifier, OnboardingDryRunCheckVerifier,
    };
    use tsf_bin::ui::onboarding_routes::verify_wizard_onboarding_enrollment_v2;
    use tsf_policy::ci_migration::{
        CiMigrationOperatorAcknowledgments, DryRunGroupExecutionEvidence,
        OnboardingDryRunCheckReceiptV2,
    };
    use tsf_policy::config::RepoConfig;
    use tsf_policy::identity::{GitHostId, RepositoryRef};

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let ws_dir = tmp.path().join("checkout");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(ws_dir.join(".github/workflows")).unwrap();

    let ci_yml = r#"name: CI
on:
  push:
    branches: [main]
jobs:
  unit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo test
"#;
    let tsf_toml = r#"version = 2
[runner]
os = "linux"
arch = "arm64"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "ci"
os = "linux"
arch = "arm64"
requires = ["rust"]
checks = [{ name = "unit", tier = "hermetic", cmd = "cargo test" }]
"#;
    std::fs::write(ws_dir.join(".github/workflows/ci.yml"), ci_yml).unwrap();
    std::fs::write(ws_dir.join(".tsf.toml"), tsf_toml).unwrap();

    for args in [
        &["init", "-b", "main"][..],
        &["config", "user.email", "test@example.com"],
        &["config", "user.name", "Test User"],
        &["add", "."],
        &["commit", "-m", "init"],
    ] {
        let out = Command::new("git")
            .args(args)
            .current_dir(&ws_dir)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?} failed");
    }
    let head_out = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&ws_dir)
        .output()
        .unwrap();
    assert!(head_out.status.success());
    let base_sha = String::from_utf8(head_out.stdout).unwrap().trim().to_string();

    let fake_docker = write_fake_docker_script(tmp.path());
    let host_ctx = inspect_host_platforms_for_onboarding(
        Some(&state_dir),
        Some(fake_docker),
        None,
        None,
    )
    .await
    .unwrap();
    let opts = SharedOnboardingCiPlanOptions {
        publish_base_checks: Some(true),
        repo_default_branch: Some("main".to_string()),
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let repo_cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
    let plan = plan_onboarding_ci_migration_for_workspace_with_project_and_commit(
        &ws_dir,
        Some(&base_sha),
        &repo_cfg,
        &host_ctx,
        &opts,
        None,
    )
    .unwrap();
    let tsf_sha = sha256_hex(tsf_toml.as_bytes());
    let empty_overlay = empty_onboarding_extra_files_sha256();
    let attempt =
        begin_onboarding_dry_run_attempt(&state_dir, "acme", "r31-repo", &base_sha, &tsf_sha)
            .unwrap();
    let plat = host_ctx.platforms[0].clone();
    let mut plat_revs = BTreeMap::new();
    plat_revs.insert(plat.id.clone(), plat.platform_revision.clone());
    let mut img_revs = BTreeMap::new();
    img_revs.insert(plat.id.clone(), plat.image_revision.clone());
    let mut group_exec = BTreeMap::new();
    group_exec.insert(
        "ci".to_string(),
        DryRunGroupExecutionEvidence {
            group_name: "ci".to_string(),
            platform_id: plat.id.clone(),
            platform_revision: plat.platform_revision.clone(),
            image_revision: plat.image_revision.clone(),
            runner_isolation: plat.isolation,
            legacy_pool: None,
        },
    );
    let receipt_v1 = OnboardingDryRunCheckReceipt {
        repo: "acme/r31-repo".into(),
        base_sha: base_sha.clone(),
        repo_toml_sha256: tsf_sha.clone(),
        pool: "linux-standard".into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["ci/unit".into()],
        completed_at_ms: tsf_adapters::time::current_unix_ms(),
        attempt_generation: attempt,
        requires_v2_receipt: true,
    };
    let receipt_v2 = OnboardingDryRunCheckReceiptV2 {
        repository: RepositoryRef::new(GitHostId::github(), "acme/r31-repo", None).unwrap(),
        attempt_generation: attempt,
        base_sha: base_sha.clone(),
        tsf_toml_sha256: tsf_sha.clone(),
        extra_files_sha256: empty_overlay.clone(),
        dry_run_checks_sha256: "placeholder".into(),
        verified_at_ms: tsf_adapters::time::current_unix_ms(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["ci/unit".into()],
        platform_revisions: plat_revs,
        image_revisions: img_revs,
        group_executions: group_exec,
        coverage_matrix_sha256: plan.coverage_matrix_sha256.clone(),
    };
    publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch(
        &state_dir,
        &receipt_v1,
        Some((&receipt_v2, &plan, true)),
        Some("main"),
        attempt,
    )
    .unwrap()
    .expect("publish v1+v2");

    // 1. Snapshot cache directory does NOT exist under `<state_dir>/onboarding-workspaces/...`,
    //    yet `verify_wizard_onboarding_enrollment_v2` MUST succeed by forwarding `workspace_root`!
    let (_verified_plan, verified_v2) = verify_wizard_onboarding_enrollment_v2(
        &state_dir,
        &ws_dir,
        "acme",
        "r31-repo",
        &base_sha,
        tsf_toml,
        Some(&empty_overlay),
        &host_ctx,
        &opts,
    )
    .expect("Round-31 Standards P2-1: wizard enrollment MUST succeed using caller workspace_root even without snapshot cache");
    assert_eq!(verified_v2.base_sha, base_sha);

    // 2. Clone a bare mirror into `<state_dir>/mirrors/...` (still with ZERO snapshot cache!),
    //    and verify `HostOnboardingDryRunCheckVerifier` succeeds via the host bare mirror!
    let mirror_path = BareMirrorStore::in_state_dir(&state_dir)
        .repo_mirror_path("acme", "r31-repo")
        .unwrap();
    std::fs::create_dir_all(mirror_path.parent().unwrap()).unwrap();
    let clone_out = Command::new("git")
        .args([
            "clone",
            "--bare",
            ws_dir.to_str().unwrap(),
            mirror_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(clone_out.status.success(), "git clone --bare failed");

    let verifier =
        HostOnboardingDryRunCheckVerifier::with_static_platforms(host_ctx.platforms.clone());
    let digest = verifier
        .verify_dry_run_checks_with_repo_context(
            &state_dir,
            "acme",
            "r31-repo",
            &base_sha,
            &tsf_sha,
            &repo_cfg,
            Some(&empty_overlay),
            Some(true),
            Some(&GitHostId::github()),
            Some("main"),
        )
        .expect("Round-31 Standards P2-1: HostOnboardingDryRunCheckVerifier MUST succeed via bare mirror fallback when snapshot cache is absent");
    assert!(!digest.is_empty());

    // 3. Round-32 Standards P2-1: Wizard planning + enrollment verification MUST ALSO work
    //    directly against the bare Git mirror (`&mirror_path`) via shared `is_git_repo_or_bare_mirror`!
    let (mirror_plan, mirror_v2) = verify_wizard_onboarding_enrollment_v2(
        &state_dir,
        &mirror_path,
        "acme",
        "r31-repo",
        &base_sha,
        tsf_toml,
        Some(&empty_overlay),
        &host_ctx,
        &opts,
    )
    .expect("Round-32 Standards P2-1: wizard planning + verification MUST succeed directly against a bare Git mirror");
    assert_eq!(mirror_v2.base_sha, base_sha);

    // 4. Round-34 Standards P2-2: MCP `session_run_validation` (`ci_migration_plan`) pointing at
    //    the bare Git mirror (`&mirror_path`, with ZERO `.git` subdir and ZERO snapshot cache!)
    //    MUST ALSO resolve the bare mirror and produce a byte-identical `CiMigrationPlan`!
    let fake_docker_mcp = write_fake_docker_script(tmp.path());
    let ledger_mcp = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let (sess_m, turn_m) = {
        let guard = ledger_mcp.lock().unwrap();
        let (s, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("acme/r31-repo".into()),
                workitem_id: None,
                pinned_sha: Some(base_sha.clone()),
                harness: Some("codex".into()),
                adapter_mode: "agent_turn".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "R34 P2-2 bare mirror MCP".into(),
                created_by_device: "dev_local_uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r34-p2-2-bare-mirror".into()),
                now_ms: 1_766_000_000_000,
            })
            .unwrap();
        let t = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: s.session_id.clone(),
                caller_device_id: "dev_local_uds".into(),
                idempotency_key: "r34-p2-2-bare-mirror-turn".into(),
                prompt: "plan".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: 1_766_000_000_010,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &s.session_id,
                &t.turn_id,
                "codex",
                None,
                "agent_turn",
                None,
                false,
                None,
                1_766_000_000_011,
            )
            .unwrap();
        (s, t)
    };
    let mcp_bare = McpSessionServer::new(
        McpSessionContext::new(
            sess_m.session_id.clone(),
            SessionProfile::RepoOnboarding,
            "device:dev_local_uds",
        )
        .with_turn_id(&turn_m.turn_id)
        .with_repo("acme/r31-repo")
        .with_workspace_root(mirror_path.clone())
        .with_state_dir(state_dir.clone()),
        Arc::clone(&ledger_mcp),
    )
    .with_docker_bin_override(fake_docker_mcp)
    .with_rulesets_preview_provider(Arc::new(MockRulesetsPreview::new("r34-bare-mirror")))
    .with_companion_repo_verifier(Arc::new(StaticLiveDefaultBranchVerifier {
        default_branch: "main".to_string(),
        head_sha: Some(base_sha.clone()),
    }));
    let mcp_plan_resp = mcp_bare
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 340,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_RUN_VALIDATION,
                "arguments": {
                    "target_kind": "ci_migration_plan",
                    "content": tsf_toml,
                    "options": {
                        "publish_base_checks": true,
                        "repo_default_branch": "main",
                        "acknowledgments": {
                            "acknowledge_architecture_change": true
                        }
                    }
                }
            }
        }))
        .expect("MCP bare-mirror validation response");
    assert_eq!(
        mcp_plan_resp["result"]["isError"],
        json!(false),
        "Round-34 Standards P2-2: MCP ci_migration_plan on bare mirror MUST succeed: {mcp_plan_resp}"
    );
    let mcp_plan: CiMigrationPlan = serde_json::from_value(
        mcp_plan_resp["result"]["structuredContent"]["ci_migration_plan"].clone(),
    )
    .expect("deserialize MCP bare-mirror plan");
    assert_eq!(
        mcp_plan.coverage_matrix_sha256, mirror_plan.coverage_matrix_sha256,
        "Round-34 Standards P2-2: MCP and wizard bare-mirror plans MUST produce identical coverage_matrix_sha256"
    );

    // Also exercise `onboarding.enroll` against the bare mirror so `read_pinned_workspace_file`
    // reads `.tsf.toml` directly from committed Git blob at `base_sha` on a bare mirror!
    let mut bare_project_entry = synthesize_draft_project_entry("acme", "r31-repo", 30);
    bare_project_entry.ci.publish_base_checks = true;
    let mcp_enroll_resp = mcp_bare
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 341,
            "method": "tools/call",
            "params": {
                "name": TOOL_SESSION_PROPOSE_ACTION,
                "arguments": {
                    "proposal_kind": "config_change",
                    "operation": "onboarding.enroll",
                    "target": "r31-repo:acme/r31-repo",
                    "base_sha": base_sha,
                    "summary": "Enroll bare-mirror repo",
                    "canonical_payload": bare_project_entry,
                }
            }
        }))
        .expect("MCP bare-mirror enroll response");
    assert_eq!(
        mcp_enroll_resp["result"]["isError"],
        json!(false),
        "Round-34 Standards P2-2: MCP onboarding.enroll on bare mirror MUST read .tsf.toml via Git blob and succeed: {mcp_enroll_resp}"
    );
}

#[tokio::test]
async fn codex_r32_standards_p2_2_first_time_dry_run_persists_pinned_workflows_for_enrollment() {
    use tsf_bin::ui::console_routes::{
        HostOnboardingDryRunCheckVerifier, OnboardingDryRunCheckVerifier,
    };
    use tsf_policy::config::RepoConfig;
    use tsf_policy::identity::GitHostId;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("fresh-state");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::write(state_dir.join("host.toml"), HOST_TOML_WITHOUT_TART_LINUX).unwrap();

    // Bare origin remote containing `.github/workflows/ci.yml` + `.github/workflows/release.yml`,
    // with ZERO prior `/local/v1/onboarding/inspect` call and ZERO host bare mirror in `state_dir`!
    let (bare_repo, head_sha) = create_bare_shelfarr_repo(tmp.path());
    let fake_docker = write_fake_docker_script(tmp.path());

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let executor = Arc::new(LiveDisposableOnboardingDryRunExecutor {
        docker_bin: fake_docker.clone(),
        remote_url_override: Some(bare_repo.display().to_string()),
        ..Default::default()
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
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1000,
        })
        .with_state_dir(state_dir.clone())
        .with_dry_run_check_verifier(Arc::new(
            HostOnboardingDryRunCheckVerifier::with_docker_bin_override(fake_docker.clone()),
        ))
        .with_onboarding_dry_run_executor(executor)
        .with_onboarding_capacity_admitter(Arc::new(
            tsf_bin::ui::LocalCapacityAdmissionGuard::new(
                tsf_policy::capacity::CapacityBudget::default(),
            ),
        )),
    );
    let router = build_local_helper_router(
        Arc::clone(&state),
        Zeroizing::new(TEST_CAPABILITY.to_string()),
    );

    // Confirm neither snapshot cache nor bare mirror exists before first-time dry-run!
    let pinned_ws =
        onboarding_pinned_workspace_dir(&state_dir, "mikeacjones", "shelfarr", &head_sha)
            .expect("pinned workspace path");
    assert!(!pinned_ws.exists(), "snapshot must not exist before dry-run");

    // Run `/local/v1/onboarding/dry-run` directly (NO prior `/inspect`, NO host bare mirror!).
    let mut extra_files = BTreeMap::new();
    extra_files.insert("AGENTS.md".to_string(), "# Shelfarr Agent Guide\n".to_string());
    let expected_extra_sha = compute_extra_files_sha256(&extra_files);
    let mut draft_project = synthesize_draft_project_entry("mikeacjones", "shelfarr", 35);
    draft_project.ci.publish_base_checks = true;
    let (dry_status, dry_body) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "base_sha": head_sha,
            "tsf_toml": SHELFARR_TSF_TOML,
            "extra_files": extra_files,
            "project_entry": draft_project,
            "ci_plan_options": {
                "publish_base_checks": true,
                "acknowledgments": {
                    "acknowledge_architecture_change": true,
                    "acknowledge_verification_target_change": true,
                    "acknowledge_pr_base_branch_scope": true,
                }
            }
        }),
    )
    .await;
    assert_eq!(dry_status, StatusCode::OK, "first-time dry-run failed: {dry_body}");
    let dry_resp: OnboardingDryRunResponse = serde_json::from_value(dry_body).unwrap();
    assert!(dry_resp.checks_passed, "dry-run checks must pass: {dry_resp:?}");

    // Dry-run MUST NOT masquerade as a full `/inspect` snapshot under `onboarding-workspaces/`...
    assert!(
        !pinned_ws.exists(),
        "dry-run must keep onboarding-workspaces/ exclusive to /inspect"
    );
    // ...yet MUST persist committed CI workflows into the dedicated dry-run cache so first-time
    // enrollment / config-PR verification succeeds WITHOUT prior `/inspect` or host bare mirror!
    let repo_cfg = RepoConfig::from_toml_str(SHELFARR_TSF_TOML).unwrap();
    let tsf_sha = sha256_hex(SHELFARR_TSF_TOML.as_bytes());
    let verifier = HostOnboardingDryRunCheckVerifier::with_docker_bin_override(fake_docker.clone());
    let commitment = verifier
        .verify_dry_run_checks_with_repo_context(
            &state_dir,
            "mikeacjones",
            "shelfarr",
            &head_sha,
            &tsf_sha,
            &repo_cfg,
            Some(&expected_extra_sha),
            Some(true),
            Some(&GitHostId::github()),
            Some("main"),
        )
        .expect("Round-32 Standards P2-2: first-time enrollment verification MUST succeed right after dry-run without prior /inspect or bare mirror");
    assert!(!commitment.is_empty());

    // Round-39 Standards P2-1: Exercise the wizard enrollment helper DIRECTLY when ONLY the
    // SHA-specific dry-run workflow cache + its persisted `<sha>.meta.json` exist (no `/inspect`
    // snapshot, no bare mirror, and an arbitrary non-Git `workspace_root`!):
    // - Supplying the matching live verified default branch (`Some("main")`) MUST succeed!
    // - Omitting `repo_default_branch` (`None`) MUST still fail closed (live default branch is
    //   independently required for enrollment)!
    // - Supplying a conflicting live default branch (`Some("develop")`) MUST fail closed!
    let wizard_host_ctx =
        inspect_host_platforms_for_onboarding(Some(&state_dir), Some(fake_docker), None, None)
            .await
            .unwrap();
    let empty_non_git_ws = tmp.path().join("wizard-empty-non-git-ws");
    std::fs::create_dir_all(&empty_non_git_ws).unwrap();
    let wizard_base_opts = tsf_adapters::ci_workflow_parser::SharedOnboardingCiPlanOptions {
        publish_base_checks: Some(true),
        acknowledgments: tsf_policy::ci_migration::CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_verification_target_change: true,
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        repo_default_branch: Some("main".to_string()),
        ..Default::default()
    };
    let (_wizard_plan, _wizard_receipt) = tsf_bin::ui::verify_wizard_onboarding_enrollment_v2(
        &state_dir,
        &empty_non_git_ws,
        "mikeacjones",
        "shelfarr",
        &head_sha,
        SHELFARR_TSF_TOML,
        Some(&expected_extra_sha),
        &wizard_host_ctx,
        &wizard_base_opts,
    )
    .expect("Round-39 Standards P2-1: wizard enrollment verification MUST succeed from dry-run cache + persisted default_branch meta when matching live branch is provided");
    let mut wizard_no_live_branch = wizard_base_opts.clone();
    wizard_no_live_branch.repo_default_branch = None;
    tsf_bin::ui::verify_wizard_onboarding_enrollment_v2(
        &state_dir,
        &empty_non_git_ws,
        "mikeacjones",
        "shelfarr",
        &head_sha,
        SHELFARR_TSF_TOML,
        Some(&expected_extra_sha),
        &wizard_host_ctx,
        &wizard_no_live_branch,
    )
    .expect_err("Round-39 Standards P2-1: omitting live repo_default_branch MUST still fail closed during enrollment");
    let mut wizard_wrong_branch = wizard_base_opts;
    wizard_wrong_branch.repo_default_branch = Some("develop".to_string());
    tsf_bin::ui::verify_wizard_onboarding_enrollment_v2(
        &state_dir,
        &empty_non_git_ws,
        "mikeacjones",
        "shelfarr",
        &head_sha,
        SHELFARR_TSF_TOML,
        Some(&expected_extra_sha),
        &wizard_host_ctx,
        &wizard_wrong_branch,
    )
    .expect_err("Round-39 Standards P2-1: conflicting live repo_default_branch MUST fail closed");

    // Round-33 Standards P2-1: Even if a STALE bare mirror (empty repo lacking `head_sha`) exists
    // under `<state_dir>/mirrors/...`, `resolve_console_pinned_workspace` MUST prefer the
    // SHA-specific dry-run workflow cache BEFORE falling back to `BareMirrorStore`!
    let stale_mirror = tsf_adapters::git_mirror::BareMirrorStore::in_state_dir(&state_dir)
        .repo_mirror_path("mikeacjones", "shelfarr")
        .unwrap();
    std::fs::create_dir_all(&stale_mirror).unwrap();
    let init_bare = std::process::Command::new("git")
        .args(["init", "--bare"])
        .current_dir(&stale_mirror)
        .output()
        .unwrap();
    assert!(init_bare.status.success(), "git init --bare failed");
    let commitment_with_stale_mirror = verifier
        .verify_dry_run_checks_with_repo_context(
            &state_dir,
            "mikeacjones",
            "shelfarr",
            &head_sha,
            &tsf_sha,
            &repo_cfg,
            Some(&expected_extra_sha),
            Some(true),
            Some(&GitHostId::github()),
            Some("main"),
        )
        .expect("Round-33 Standards P2-1: SHA-specific dry-run workflow cache MUST take precedence over a stale bare mirror lacking head_sha");
    assert_eq!(commitment_with_stale_mirror, commitment);
}

#[tokio::test]
async fn codex_r35_standards_p2_2_wizard_commit_pinned_rejects_unpinned_non_git_dir() {
    use tsf_adapters::ci_workflow_parser::SharedOnboardingCiPlanOptions;
    use tsf_bin::ui::compute_wizard_onboarding_ci_migration_plan_with_commit;
    use tsf_policy::ci_migration::CiDisposition;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("host.toml"), HOST_TOML_WITHOUT_TART_LINUX).unwrap();
    let fake_docker = write_fake_docker_script(tmp.path());
    let unpinned_dir = tmp.path().join("arbitrary-non-git-dir");
    fs::create_dir_all(unpinned_dir.join(".github/workflows")).unwrap();
    fs::write(
        unpinned_dir.join(".github/workflows/ci.yml"),
        "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();

    let host_ctx =
        inspect_host_platforms_for_onboarding(Some(&state_dir), Some(fake_docker), None, None)
            .await
            .unwrap();
    let repo_toml = r#"version = 2
[git]
base_branch = "main"
branch_prefix = "tsf/"
[runner]
os = "linux"
arch = "arm64"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "rust"
os = "linux"
arch = "arm64"
requires = ["rust"]
checks = [{ name = "test", tier = "hermetic", cmd = "cargo test" }]
"#;
    let fake_sha = "1111111111111111111111111111111111111111";

    // 1. With `pinned_commit = Some(sha)` and NO pinned snapshot / mirror in `state_dir`, an
    //    arbitrary unpinned non-Git directory MUST fail closed instead of inspecting local files!
    let err = compute_wizard_onboarding_ci_migration_plan_with_commit(
        Some(&state_dir),
        Some("acme/widget"),
        &unpinned_dir,
        Some(fake_sha),
        repo_toml,
        &host_ctx,
        &SharedOnboardingCiPlanOptions::default(),
    )
    .expect_err("Round-35 Standards P2-2: commit-pinned wizard planner MUST reject arbitrary unpinned non-Git directory when no snapshot/mirror exists");
    assert!(
        err.contains("no authoritative pinned workspace snapshot or bare mirror"),
        "unexpected error message: {err}"
    );

    // 2. When an authoritative pinned snapshot exists under `<state_dir>/onboarding-workspaces/...`,
    //    commit-pinned wizard planning MUST resolve that pinned snapshot (NOT `unpinned_dir`!) —
    //    proven by placing a different workflow in the pinned snapshot vs `unpinned_dir`!
    let pinned_dir = tsf_adapters::mcp_session::onboarding_pinned_workspace_dir(
        &state_dir,
        "acme",
        "widget",
        fake_sha,
    )
    .expect("valid pinned workspace path");
    fs::create_dir_all(pinned_dir.join(".github/workflows")).unwrap();
    fs::write(
        pinned_dir.join(".github/workflows/ci.yml"),
        "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo clippy\n",
    )
    .unwrap();
    let plan = compute_wizard_onboarding_ci_migration_plan_with_commit(
        Some(&state_dir),
        Some("acme/widget"),
        &unpinned_dir,
        Some(fake_sha),
        repo_toml,
        &host_ctx,
        &SharedOnboardingCiPlanOptions::default(),
    )
    .expect("Round-35 Standards P2-2: commit-pinned wizard planner MUST resolve authoritative pinned snapshot");
    // Pinned snapshot runs `cargo clippy` while candidate runs `cargo test` -> MUST be Blocked
    // (proving it inspected `pinned_dir`, NOT `unpinned_dir` which had `cargo test`!).
    assert_eq!(
        plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-35 Standards P2-2: wizard planner MUST inspect authoritative pinned snapshot, never arbitrary non-Git workspace_root"
    );

    // 3. Round-36 Standards P2-1: A shallow/stale Git checkout that is MISSING `fake_sha` MUST NOT
    //    be accepted directly — it MUST fall back to `resolve_console_pinned_workspace` (the
    //    authoritative pinned snapshot for `fake_sha`) and fail closed if no snapshot exists!
    let shallow_git_dir = tmp.path().join("shallow-git-missing-sha");
    fs::create_dir_all(&shallow_git_dir).unwrap();
    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(&shallow_git_dir)
            .env("GIT_AUTHOR_NAME", "TSF")
            .env("GIT_AUTHOR_EMAIL", "tsf@example.com")
            .env("GIT_COMMITTER_NAME", "TSF")
            .env("GIT_COMMITTER_EMAIL", "tsf@example.com")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-b", "main"]);
    fs::create_dir_all(shallow_git_dir.join(".github/workflows")).unwrap();
    fs::write(
        shallow_git_dir.join(".github/workflows/ci.yml"),
        "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "initial"]);

    // With pinned snapshot present for `fake_sha`, the shallow Git checkout missing `fake_sha`
    // MUST fall back cleanly to the pinned snapshot (`cargo clippy` -> Blocked).
    let plan_from_shallow_fallback = compute_wizard_onboarding_ci_migration_plan_with_commit(
        Some(&state_dir),
        Some("acme/widget"),
        &shallow_git_dir,
        Some(fake_sha),
        repo_toml,
        &host_ctx,
        &SharedOnboardingCiPlanOptions::default(),
    )
    .expect("Round-36 Standards P2-1: shallow Git checkout missing pinned_commit MUST fall back to authoritative pinned snapshot");
    assert_eq!(
        plan_from_shallow_fallback.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-36 Standards P2-1: fallback MUST inspect pinned snapshot for fake_sha"
    );

    // Without any snapshot for a different missing SHA, shallow Git checkout MUST fail closed!
    let other_missing_sha = "2222222222222222222222222222222222222222";
    let err_missing = compute_wizard_onboarding_ci_migration_plan_with_commit(
        Some(&state_dir),
        Some("acme/widget"),
        &shallow_git_dir,
        Some(other_missing_sha),
        repo_toml,
        &host_ctx,
        &SharedOnboardingCiPlanOptions::default(),
    )
    .expect_err("Round-36 Standards P2-1: shallow Git checkout missing commit without snapshot/mirror MUST fail closed");
    assert!(
        err_missing.contains("no authoritative pinned workspace snapshot or bare mirror"),
        "unexpected error: {err_missing}"
    );
}

#[tokio::test]
async fn codex_r37_standards_p2_2_mcp_bare_mirror_and_dry_run_workflow_cache_fallback() {
    use tsf_adapters::ci_workflow_parser::SharedOnboardingCiPlanOptions;
    use tsf_adapters::git_mirror::BareMirrorStore;
    use tsf_adapters::mcp_session::{
        McpSessionContext, McpSessionServer, onboarding_dry_run_workflows_dir,
    };
    use tsf_policy::ci_migration::CiDisposition;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("host.toml"), HOST_TOML_WITHOUT_TART_LINUX).unwrap();
    let fake_docker = write_fake_docker_script(tmp.path());

    // Seed a real Git repo and push it into `<state_dir>/mirrors/...` (`BareMirrorStore`).
    let seed_repo = tmp.path().join("seed");
    fs::create_dir_all(&seed_repo).unwrap();
    let run_git = |dir: &Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "TSF")
            .env("GIT_AUTHOR_EMAIL", "tsf@example.com")
            .env("GIT_COMMITTER_NAME", "TSF")
            .env("GIT_COMMITTER_EMAIL", "tsf@example.com")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run_git(&seed_repo, &["init", "-b", "main"]);
    fs::create_dir_all(seed_repo.join(".github/workflows")).unwrap();
    fs::write(
        seed_repo.join(".github/workflows/ci.yml"),
        "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let repo_toml = r#"version = 2
[git]
base_branch = "main"
branch_prefix = "tsf/"
[runner]
os = "linux"
arch = "arm64"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "rust"
os = "linux"
arch = "arm64"
requires = ["rust"]
checks = [{ name = "test", tier = "hermetic", cmd = "cargo test" }]
"#;
    fs::write(seed_repo.join(".tsf.toml"), repo_toml).unwrap();
    run_git(&seed_repo, &["add", "."]);
    run_git(&seed_repo, &["commit", "-m", "initial"]);
    let head_sha = run_git(&seed_repo, &["rev-parse", "HEAD"]);

    let ledger = Arc::new(std::sync::Mutex::new(
        RunsLedger::open_in_memory().expect("open in-memory ledger"),
    ));
    let session = {
        let guard = ledger.lock().unwrap();
        let (session, _) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("acme/mirror-fallback".to_string()),
                workitem_id: None,
                pinned_sha: Some(head_sha.clone()),
                harness: Some("agy".to_string()),
                adapter_mode: "agent_turn".to_string(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Onboard mirror-fallback".to_string(),
                created_by_device: "dev_local_uds".to_string(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: None,
                now_ms: 1_766_000_000_000,
            })
            .unwrap();
        session
    };

    // No `workspace_root` and no `onboarding-workspaces/<sha>` snapshot!
    let mcp_ctx = McpSessionContext::new(
        session.session_id.clone(),
        SessionProfile::RepoOnboarding,
        "device:dev_local_uds",
    )
    .with_repo("acme/mirror-fallback")
    .with_state_dir(state_dir.clone());
    let mcp_server =
        McpSessionServer::new(mcp_ctx, Arc::clone(&ledger)).with_docker_bin_override(fake_docker);

    // 1. Place ONLY `<state_dir>/onboarding-dry-run-workflows/.../<head_sha>/.github/workflows/ci.yml`
    //    (with `cargo clippy` so it differs from the bare mirror later). MCP CI migration planning
    //    MUST succeed via the SHA-specific dry-run workflow cache fallback!
    let wf_cache_dir =
        onboarding_dry_run_workflows_dir(&state_dir, "acme", "mirror-fallback", &head_sha)
            .expect("valid dry-run workflow cache path");
    fs::create_dir_all(wf_cache_dir.join(".github/workflows")).unwrap();
    fs::write(
        wf_cache_dir.join(".github/workflows/ci.yml"),
        "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo clippy\n",
    )
    .unwrap();
    let plan_from_wf_cache = mcp_server
        .plan_onboarding_ci_migration(repo_toml, &SharedOnboardingCiPlanOptions::default())
        .expect("Round-37 Standards P2-2: MCP CI planning MUST fall back to SHA-specific dry-run workflow cache");
    assert_eq!(
        plan_from_wf_cache.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "expected dry-run workflow cache (`cargo clippy`) vs candidate (`cargo test`) -> Blocked"
    );

    // 2. Remove the dry-run workflow cache and seed the host `BareMirrorStore` containing
    //    `head_sha` (whose committed `ci.yml` runs `cargo test`). MCP CI planning MUST now
    //    resolve `BareMirrorStore` directly and migrate cleanly!
    fs::remove_dir_all(&wf_cache_dir).unwrap();
    let mirror_path = BareMirrorStore::in_state_dir(&state_dir)
        .repo_mirror_path("acme", "mirror-fallback")
        .unwrap();
    fs::create_dir_all(mirror_path.parent().unwrap()).unwrap();
    let clone_out = std::process::Command::new("git")
        .args([
            "clone",
            "--bare",
            seed_repo.to_str().unwrap(),
            mirror_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        clone_out.status.success(),
        "git clone --bare failed: {}",
        String::from_utf8_lossy(&clone_out.stderr)
    );
    let plan_from_mirror = mcp_server
        .plan_onboarding_ci_migration(
            repo_toml,
            &SharedOnboardingCiPlanOptions {
                publish_base_checks: Some(true),
                acknowledgments: tsf_policy::ci_migration::CiMigrationOperatorAcknowledgments {
                    acknowledge_architecture_change: true,
                    acknowledge_verification_target_change: true,
                    acknowledge_pr_base_branch_scope: true,
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .expect("Round-37 Standards P2-2: MCP CI planning MUST fall back to BareMirrorStore containing pinned_sha");
    assert_eq!(
        plan_from_mirror.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-37 Standards P2-2: BareMirrorStore committed workflow (`cargo test`) MUST migrate cleanly, got: {:?}",
        plan_from_mirror.coverage_entries[0]
    );

    // 3. Round-38 Standards P2-1: Simultaneous-source parity! When BOTH a valid `BareMirrorStore`
    //    containing `head_sha` (`cargo test`) AND a SHA-specific dry-run workflow cache
    //    (`cargo clippy`) exist AT THE SAME TIME, BOTH MCP AND Wizard MUST pick the exact same
    //    authoritative source (`BareMirrorStore` -> `Migrated`, identical `coverage_matrix_sha256`)!
    fs::create_dir_all(wf_cache_dir.join(".github/workflows")).unwrap();
    fs::write(
        wf_cache_dir.join(".github/workflows/ci.yml"),
        "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo clippy\n",
    )
    .unwrap();
    let shared_opts = SharedOnboardingCiPlanOptions {
        publish_base_checks: Some(true),
        acknowledgments: tsf_policy::ci_migration::CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_verification_target_change: true,
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let mcp_both = mcp_server
        .plan_onboarding_ci_migration(repo_toml, &shared_opts)
        .expect("Round-38 Standards P2-1: MCP simultaneous-source plan");
    let fake_docker_w = write_fake_docker_script(tmp.path());
    let host_ctx =
        inspect_host_platforms_for_onboarding(Some(&state_dir), Some(fake_docker_w), None, None)
            .await
            .unwrap();
    let unpinned_dummy = tmp.path().join("unpinned-dummy");
    fs::create_dir_all(&unpinned_dummy).unwrap();
    let wizard_both = tsf_bin::ui::compute_wizard_onboarding_ci_migration_plan_with_commit(
        Some(&state_dir),
        Some("acme/mirror-fallback"),
        &unpinned_dummy,
        Some(&head_sha),
        repo_toml,
        &host_ctx,
        &shared_opts,
    )
    .expect("Round-38 Standards P2-1: Wizard simultaneous-source plan");
    assert_eq!(
        mcp_both.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-38 Standards P2-1: MCP MUST prefer BareMirrorStore containing head_sha over dry-run cache"
    );
    assert_eq!(
        wizard_both.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-38 Standards P2-1: Wizard MUST prefer BareMirrorStore containing head_sha over dry-run cache"
    );
    assert_eq!(
        mcp_both.coverage_matrix_sha256, wizard_both.coverage_matrix_sha256,
        "Round-38 Standards P2-1: MCP and Wizard MUST produce identical coverage_matrix_sha256 under simultaneous sources"
    );
}

#[test]
fn codex_r40_standards_p2_1_stale_overlapping_attempt_cannot_clobber_default_branch_meta() {
    use tsf_adapters::mcp_session::{
        onboarding_dry_run_workflows_meta_path, resolve_authoritative_default_branch,
    };
    use tsf_adapters::onboarding_receipt::{
        OnboardingDryRunCheckReceipt,
        publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch,
    };

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let owner = "acme";
    let repo = "meta-race";
    let base_sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let repo_toml_sha = sha256_hex(b"version = 2\n");

    let gen1 = begin_onboarding_dry_run_attempt(&state_dir, owner, repo, base_sha, &repo_toml_sha)
        .expect("begin gen 1");
    let gen2 = begin_onboarding_dry_run_attempt(&state_dir, owner, repo, base_sha, &repo_toml_sha)
        .expect("begin gen 2");
    assert!(gen2 > gen1, "gen2 ({gen2}) must exceed gen1 ({gen1})");

    let receipt = OnboardingDryRunCheckReceipt {
        repo: format!("{owner}/{repo}"),
        base_sha: base_sha.to_string(),
        repo_toml_sha256: repo_toml_sha.clone(),
        pool: "linux_heavy".to_string(),
        runner_isolation: "container_egress_guarded".to_string(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["test".to_string()],
        completed_at_ms: 1_766_000_000_000,
        attempt_generation: gen2,
        requires_v2_receipt: false,
    };

    // Gen 2 wins and commits `default_branch = "main"` under the generation fence.
    let published_gen2 = publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch(
        &state_dir,
        &receipt,
        None,
        Some("main"),
        gen2,
    )
    .expect("publish gen 2");
    assert!(published_gen2.is_some(), "gen 2 must win publication");

    // Overlapping stale Gen 1 finishes late with an outdated `default_branch = "legacy-main"`:
    // MUST return Ok(None) AND MUST NOT clobber Gen 2's `<sha>.meta.json`!
    let published_gen1 = publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch(
        &state_dir,
        &receipt,
        None,
        Some("legacy-main"),
        gen1,
    )
    .expect("stale gen 1 returns Ok(None)");
    assert!(published_gen1.is_none(), "stale gen 1 must lose publication");

    assert_eq!(
        resolve_authoritative_default_branch(Some(&state_dir), None, owner, repo, base_sha)
            .as_deref(),
        Some("main"),
        "Round-40 Standards P2-1: stale overlapping attempt MUST NOT overwrite newer attempt's default_branch metadata"
    );
    let meta_path =
        onboarding_dry_run_workflows_meta_path(&state_dir, owner, repo, base_sha).unwrap();
    let meta_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&meta_path).unwrap()).unwrap();
    assert_eq!(
        meta_json["attempt_generation"].as_u64(),
        Some(gen2),
        "Round-40 Standards P2-1: <sha>.meta.json must record winning attempt_generation"
    );
}

#[test]
fn codex_r41_standards_p2_1_meta_dir_collision_fails_before_committing_receipts() {
    use tsf_adapters::mcp_session::onboarding_dry_run_workflows_meta_path;
    use tsf_adapters::onboarding_receipt::{
        OnboardingDryRunCheckReceipt, onboarding_dry_run_plan_v2_path,
        onboarding_dry_run_receipt_path, onboarding_dry_run_receipt_v2_path,
        publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch,
    };

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let owner = "acme";
    let repo = "meta-dir-collision";
    let base_sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let repo_toml_sha = sha256_hex(b"version = 2\n");

    let gen1 = begin_onboarding_dry_run_attempt(&state_dir, owner, repo, base_sha, &repo_toml_sha)
        .expect("begin gen 1");

    // Pre-create a directory at `<sha>.meta.json` so atomic metadata rename MUST fail!
    let meta_path =
        onboarding_dry_run_workflows_meta_path(&state_dir, owner, repo, base_sha).unwrap();
    fs::create_dir_all(&meta_path).unwrap();

    let receipt = OnboardingDryRunCheckReceipt {
        repo: format!("{owner}/{repo}"),
        base_sha: base_sha.to_string(),
        repo_toml_sha256: repo_toml_sha.clone(),
        pool: "linux_heavy".to_string(),
        runner_isolation: "container_egress_guarded".to_string(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["test".to_string()],
        completed_at_ms: 1_766_000_000_000,
        attempt_generation: gen1,
        requires_v2_receipt: false,
    };

    let err = publish_onboarding_dry_run_receipts_atomic_if_current_with_default_branch(
        &state_dir,
        &receipt,
        None,
        Some("main"),
        gen1,
    )
    .expect_err("Round-41 Standards P2-1: directory at <sha>.meta.json MUST fail publication");
    assert!(
        err.contains("metadata"),
        "expected metadata promotion error, got: {err}"
    );

    // ZERO verifiable receipt files may remain on disk after the failed publication!
    let v1_path = onboarding_dry_run_receipt_path(&state_dir, owner, repo, base_sha).unwrap();
    let v2_path = onboarding_dry_run_receipt_v2_path(&state_dir, owner, repo, base_sha).unwrap();
    let plan_path = onboarding_dry_run_plan_v2_path(&state_dir, owner, repo, base_sha).unwrap();
    assert!(
        !v1_path.exists() && !v2_path.exists() && !plan_path.exists(),
        "Round-41 Standards P2-1: failed metadata promotion MUST leave ZERO verifiable receipt files on disk (v1={}, v2={}, plan={})",
        v1_path.exists(),
        v2_path.exists(),
        plan_path.exists()
    );
}
