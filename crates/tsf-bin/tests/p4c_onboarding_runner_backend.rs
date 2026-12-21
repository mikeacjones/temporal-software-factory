//! Phase 4 / P4C (`#130`) Wave 3.2B — Onboarding Dry-Run Unification onto `RunnerBackend`
//! (Spec §3.2, §3.3, ADR-0021).
//!
//! Verifies:
//! 1. `.tsf.toml` `version = 2` multi-group dry-run (`[[check_groups]]` + credential-free
//!    `prep_commands` + hermetic/host checks) resolves each Check group through
//!    `RunnerBackendRegistry` (`studio-linux-base` vs `studio-linux-web`), streams the pinned
//!    workspace tar, executes inside disposable Runners, and persists the passing receipt.
//! 2. Live image/platform digest drift between plan resolution and launch fails closed with
//!    `StaleExecutionPlan` (`409 stale_execution_plan`), NEVER launches a Runner on the drifted
//!    environment, and invalidates any stale prior passing receipt.
//! 3. Cancellation / error / drop triggers `RunnerBackend::reconcile(&ownership)` cleanup.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt as _;
use tsf_activities::webhook::StaticProjectsProvider;
use tsf_adapters::keychain::InMemorySecretStore;
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::runner::RunnerError;
use tsf_adapters::runner_backend::{
    AdmittedExecutionPlan, BoxRunnerBackendFuture, CancellationToken, CleanupOutcome,
    ExecutionOutcome, ResourceOwnership, RunnerBackend, RunnerBackendRegistry, RunnerWorkload,
};
use tsf_bin::ui::auth::LOCAL_CAPABILITY_HEADER;
use tsf_bin::ui::helper_uds::build_local_helper_router;
use tsf_bin::ui::onboarding_routes::{
    LiveDisposableOnboardingDryRunExecutor, OnboardingDryRunResponse,
};
use tsf_bin::ui::{UiConsoleConfig, UiConsoleState};
use tsf_policy::capacity::CapacityGroupBudget;
use tsf_policy::config::{
    ProjectsConfig, RunnerAdapterKind, RunnerArch, RunnerOs, RunnerPlatformConfig,
};
use tsf_policy::execution_plan::{
    PlatformId, RunnerCapabilities, RunnerCapability, RunnerIsolationProfile,
};
use tsf_policy::harness::QuotaReserves;
use tsf_policy::webhook::CidrAllowlist;
use zeroize::Zeroizing;

const TEST_CAPABILITY: &str = "p4c-onboarding-test-capability-token-0123456789abcdef";

fn run_git(dir: &Path, args: &[&str]) -> String {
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

fn create_bare_repo_with_commit(root: &Path) -> (PathBuf, String) {
    let bare = root.join("origin.git");
    let seed = root.join("seed");
    fs::create_dir_all(&bare).unwrap();
    fs::create_dir_all(&seed).unwrap();
    run_git(&bare, &["init", "--bare", "--initial-branch=main"]);
    run_git(&seed, &["init", "--initial-branch=main"]);
    run_git(&seed, &["config", "user.name", "TSF Test"]);
    run_git(&seed, &["config", "user.email", "tsf-test@example.com"]);
    run_git(&seed, &["config", "commit.gpgsign", "false"]);
    fs::write(seed.join("README.md"), "# P4C v2 repo\n").unwrap();
    fs::write(seed.join("pinned-marker.txt"), "PINNED_CONTENT_OK\n").unwrap();
    run_git(&seed, &["add", "-A"]);
    run_git(&seed, &["commit", "-m", "initial commit"]);
    let sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(&seed, &["remote", "add", "origin", bare.to_str().unwrap()]);
    run_git(&seed, &["push", "-u", "origin", "main"]);
    run_git(&bare, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    (bare, sha)
}

fn write_executable(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

async fn post_local_json(
    router: &axum::Router,
    uri: &str,
    payload: &Value,
) -> (StatusCode, Value) {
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
            "invalid JSON response ({status}): {e}: {}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, body)
}

fn create_multi_platform_fake_docker(root: &Path, drift_file: Option<&Path>) -> PathBuf {
    let containers_dir = root.join("containers");
    let workspaces_dir = root.join("workspaces");
    let log_file = root.join("docker.log");
    fs::create_dir_all(&containers_dir).unwrap();
    fs::create_dir_all(&workspaces_dir).unwrap();

    let drift_check = match drift_file {
        Some(df) => format!(
            r#"
    if [ -f '{df}' ]; then
      COUNT=$(cat '{df}')
      COUNT=$((COUNT + 1))
      printf '%s' "$COUNT" > '{df}'
      if [ "$COUNT" -gt 1 ]; then
        printf 'sha256:9999999999999999999999999999999999999999999999999999999999999999|["tsf-linux-runner@sha256:9999999999999999999999999999999999999999999999999999999999999999"]\n'
        exit 0
      fi
    fi
"#,
            df = df.display()
        ),
        None => String::new(),
    };

    let script_path = root.join("fake-docker-multi.sh");
    let script = format!(
        r#"#!/bin/sh
set -eu
CONTAINERS='{containers}'
WORKSPACES='{workspaces}'
LOG='{log}'
mkdir -p "$CONTAINERS" "$WORKSPACES"
printf '%s\n' "$*" >> "$LOG"

case "${{1:-}}" in
  image)
    IMG=""
    for a in "$@"; do IMG="$a"; done
    {drift_check}
    case "$IMG" in
      *web*)
        printf 'sha256:2222222222222222222222222222222222222222222222222222222222222222|["tsf-linux-web-runner@sha256:2222222222222222222222222222222222222222222222222222222222222222"]\n'
        ;;
      *)
        printf 'sha256:1111111111111111111111111111111111111111111111111111111111111111|["tsf-linux-runner@sha256:1111111111111111111111111111111111111111111111111111111111111111"]\n'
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
            echo "CAP_OK:zig"
            echo "CAP_OK:python3"
            case "$IMG" in
              *web*)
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
    exec "$SH_BIN" "$SH_FLAG" "$SCRIPT"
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
        log = log_file.display(),
        drift_check = drift_check,
    );
    write_executable(&script_path, &script);
    script_path
}

fn write_multi_platform_host_toml(state_dir: &Path) {
    let host_toml = r#"version = 1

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
image = "tsf-linux-runner:local"
capacity_group = "studio-linux"
os = "linux"
arch = "arm64"
isolation = "container_egress_guarded"
capabilities = ["linux", "arm64", "rust", "zig", "python3"]

[[runner_platforms]]
id = "studio-linux-web"
adapter = "docker"
runtime = "orbstack"
image = "tsf-linux-web-runner:local"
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
    fs::write(state_dir.join("host.toml"), host_toml).unwrap();
}

#[tokio::test]
async fn p4c_v2_multi_group_dry_run_executes_prep_commands_and_checks_via_runner_backend_registry() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    write_multi_platform_host_toml(&state_dir);

    let (bare_repo, base_sha) = create_bare_repo_with_commit(tmp.path());
    let fake_docker = create_multi_platform_fake_docker(tmp.path(), None);

    let executor = Arc::new(LiveDisposableOnboardingDryRunExecutor {
        docker_bin: fake_docker,
        remote_url_override: Some(bare_repo.display().to_string()),
        ..Default::default()
    });

    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap())),
            projects: Arc::new(StaticProjectsProvider::new(ProjectsConfig {
                version: 1,
                projects: vec![],
            })),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 25,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(state_dir.clone())
        .with_onboarding_dry_run_executor(executor),
    );
    let router = build_local_helper_router(state, Zeroizing::new(TEST_CAPABILITY.to_string()));

    let v2_toml = r#"version = 2

[runner]
os = "linux"
resources = "heavy"
requires = ["rust", "python3", "node22"]
timeout_minutes = 30
caches = ["cargo", "npm"]

[[check_groups]]
name = "rust-core"
os = "linux"
resources = "standard"
requires = ["rust", "python3"]
prep_commands = ["echo PREP_RUST_OK > .prep-rust"]
checks = [
  { name = "rust-unit", tier = "hermetic", cmd = "cat pinned-marker.txt && cat .prep-rust && echo RUST_CHECK_OK" }
]

[[check_groups]]
name = "playwright-e2e"
os = "linux"
resources = "heavy"
requires = ["rust", "node22", "playwright-chromium"]
prep_commands = ["echo PREP_WEB_OK > .prep-web"]
checks = [
  { name = "e2e", tier = "host", cmd = "cat .prep-web && test -f .tsf.toml && echo WEB_E2E_OK" }
]
artifacts_on_failure = ["web/playwright-report/**"]
"#;

    let (status, body) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/shelfarr",
            "base_sha": base_sha,
            "tsf_toml": v2_toml,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "v2 dry-run response: {body}");

    let resp: OnboardingDryRunResponse = serde_json::from_value(body).unwrap();
    assert!(resp.passed, "expected v2 multi-group dry-run to pass: {resp:?}");
    assert!(resp.preflight_passed);
    assert!(resp.checks_passed);
    assert!(resp.receipt_written);
    assert!(resp.dry_run_checks_sha256.is_some());
    assert_eq!(resp.pool, "linux-heavy");

    // Verify both prep steps and both grouped checks ran with workspace tar + prep markers.
    let names: Vec<(&str, &str)> = resp
        .check_results
        .iter()
        .map(|r| (r.kind.as_str(), r.name.as_str()))
        .collect();
    assert_eq!(
        names,
        vec![
            ("prep", "prep:rust-core:1"),
            ("check", "rust-core/rust-unit"),
            ("prep", "prep:playwright-e2e:1"),
            ("check", "playwright-e2e/e2e"),
        ]
    );
    assert!(resp.check_results[1].output.contains("PINNED_CONTENT_OK"));
    assert!(resp.check_results[1].output.contains("PREP_RUST_OK"));
    assert!(resp.check_results[1].output.contains("RUST_CHECK_OK"));
    assert!(resp.check_results[3].output.contains("PREP_WEB_OK"));
    assert!(resp.check_results[3].output.contains("WEB_E2E_OK"));

    // Verify narrower `studio-linux-base` was selected for `rust-core` and `studio-linux-web` for `playwright-e2e`.
    let docker_log = fs::read_to_string(tmp.path().join("docker.log")).unwrap();
    assert!(
        docker_log.contains("tsf-platform_id=studio-linux-base")
            || docker_log.contains("tsf.platform_id=studio-linux-base"),
        "expected studio-linux-base selection in docker log:\n{docker_log}"
    );
    assert!(
        docker_log.contains("tsf.platform_id=studio-linux-web"),
        "expected studio-linux-web selection in docker log:\n{docker_log}"
    );

    // Verify zero leftover disposable containers remain after execution.
    let leftovers: Vec<_> = fs::read_dir(tmp.path().join("containers"))
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert!(
        leftovers.is_empty(),
        "expected zero leftover containers after dry-run, found: {leftovers:?}"
    );
}

#[tokio::test]
async fn p4c_onboarding_dry_run_fails_closed_on_live_image_drift_stale_execution_plan() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let (bare_repo, base_sha) = create_bare_repo_with_commit(tmp.path());
    // Drift counter file: first `docker image inspect` (during `resolve_plan`) returns digest
    // `sha256:1111...`, second `docker image inspect` (live check inside `backend.execute`)
    // returns drifted digest `sha256:9999...` -> MUST fail closed with `StaleExecutionPlan`!
    let drift_counter = tmp.path().join("image-inspect-count.txt");
    fs::write(&drift_counter, "0").unwrap();
    let fake_docker = create_multi_platform_fake_docker(tmp.path(), Some(&drift_counter));

    let executor = Arc::new(LiveDisposableOnboardingDryRunExecutor {
        docker_bin: fake_docker,
        remote_url_override: Some(bare_repo.display().to_string()),
        ..Default::default()
    });

    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap())),
            projects: Arc::new(StaticProjectsProvider::new(ProjectsConfig {
                version: 1,
                projects: vec![],
            })),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 25,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(state_dir.clone())
        .with_onboarding_dry_run_executor(executor),
    );
    let router = build_local_helper_router(state, Zeroizing::new(TEST_CAPABILITY.to_string()));

    let v2_toml = r#"version = 2

[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15

[[check_groups]]
name = "rust-checks"
checks = [
  { name = "unit", tier = "hermetic", cmd = "echo SHOULD_NEVER_RUN" }
]
"#;

    let (status, body) = post_local_json(
        &router,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/drift-repo",
            "base_sha": base_sha,
            "tsf_toml": v2_toml,
        }),
    )
    .await;

    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "live image drift MUST fail closed with 409 Conflict: {body}"
    );
    assert_eq!(
        body["code"], "stale_execution_plan",
        "expected stale_execution_plan error code: {body}"
    );
    let err_msg = body["error"].as_str().unwrap_or("");
    assert!(
        err_msg.contains("StaleExecutionPlan") && err_msg.contains("stale execution plan"),
        "expected StaleExecutionPlan detail in error: {err_msg}"
    );

    // CRITICAL: Zero containers may be launched (`docker run -d`) or exec'd on drift!
    let docker_log = fs::read_to_string(tmp.path().join("docker.log")).unwrap();
    assert!(
        !docker_log.contains("run -d "),
        "StaleExecutionPlan MUST abort BEFORE launching any container:\n{docker_log}"
    );
    assert!(
        !docker_log.contains("exec "),
        "StaleExecutionPlan MUST abort BEFORE executing any repo command:\n{docker_log}"
    );

    // Zero passing receipt written on disk.
    let receipt_path = state_dir
        .join("onboarding-dry-run")
        .join(format!("mikeacjones__drift-repo__{base_sha}.json"));
    assert!(
        !receipt_path.exists(),
        "drifted dry-run MUST NOT write any passing receipt"
    );
}

/// Custom mock `RunnerBackend` that hangs in `execute` until dropped or returns an error,
/// recording every `reconcile(&ownership)` call so we can assert cleanup on drop and error.
struct ReconcileRecordingBackend {
    platform: RunnerPlatformConfig,
    fail_with_error: bool,
    reconcile_calls: Arc<AtomicUsize>,
    cancel_observed: Arc<AtomicBool>,
}

impl RunnerBackend for ReconcileRecordingBackend {
    fn platform_id(&self) -> &PlatformId {
        &self.platform.id
    }

    fn platform_config(&self) -> &RunnerPlatformConfig {
        &self.platform
    }

    fn inspect(&self) -> BoxRunnerBackendFuture<'_, RunnerCapabilities> {
        Box::pin(async move {
            Ok(RunnerCapabilities {
                platform_id: self.platform.id.clone(),
                platform_revision: "sha256:mock-platform-rev".to_string(),
                image_revision: "sha256:mock-image-rev".to_string(),
                os: "linux".to_string(),
                arch: "arm64".to_string(),
                isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                capabilities: BTreeSet::from([
                    RunnerCapability::new("linux").unwrap(),
                    RunnerCapability::new("rust").unwrap(),
                ]),
                verified: true,
                diagnostics: Vec::new(),
            })
        })
    }

    fn execute(
        &self,
        _plan: &AdmittedExecutionPlan,
        _workload: RunnerWorkload,
        cancel: CancellationToken,
    ) -> BoxRunnerBackendFuture<'_, ExecutionOutcome> {
        let fail_with_error = self.fail_with_error;
        let cancel_observed = Arc::clone(&self.cancel_observed);
        Box::pin(async move {
            if fail_with_error {
                return Err(RunnerError::DockerCommandFailed {
                    args: "exec mock".into(),
                    stderr: "simulated runtime failure".into(),
                });
            }
            cancel.cancelled().await;
            cancel_observed.store(true, Ordering::SeqCst);
            Err(RunnerError::Cancelled {
                reason: "cancelled".into(),
            })
        })
    }

    fn reconcile(
        &self,
        ownership: &ResourceOwnership,
    ) -> BoxRunnerBackendFuture<'_, CleanupOutcome> {
        let calls = Arc::clone(&self.reconcile_calls);
        let run_id_present = ownership.run_id.is_some();
        Box::pin(async move {
            assert!(
                run_id_present,
                "reconcile ownership must specify the dry-run RunId"
            );
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(CleanupOutcome::default())
        })
    }
}

#[tokio::test]
async fn p4c_onboarding_dry_run_invokes_backend_reconcile_on_error_and_drop() {
    use tsf_bin::ui::onboarding_routes::{
        OnboardingDryRunExecutionInput, OnboardingDryRunExecutor,
    };
    use tsf_policy::config::{RepoConfig, RunnerPool};

    let tmp = TempDir::new().unwrap();
    let (bare_repo, base_sha) = create_bare_repo_with_commit(tmp.path());
    let platform = RunnerPlatformConfig {
        id: PlatformId::new("studio-linux-mock").unwrap(),
        adapter: RunnerAdapterKind::Docker,
        runtime: Some("orbstack".into()),
        image: Some("tsf-linux-runner:mock".into()),
        base_image: None,
        capacity_group: "studio-linux".into(),
        os: RunnerOs::Linux,
        arch: RunnerArch::Arm64,
        isolation: RunnerIsolationProfile::ContainerEgressGuarded,
        capabilities: BTreeSet::from(["linux".into(), "rust".into()]),
    };
    let v2_toml = r#"version = 2

[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15

[[check_groups]]
name = "unit"
checks = [{ name = "test", tier = "hermetic", cmd = "true" }]
"#;
    let repo_cfg = RepoConfig::from_toml_str(v2_toml).unwrap();
    let groups = BTreeMap::from([(
        "studio-linux".to_string(),
        CapacityGroupBudget {
            memory_mib: 48 * 1024,
            max_concurrent_runs: 6,
            is_macos_guest: false,
        },
    )]);

    // 1. Error path calls `backend.reconcile(&ownership)`.
    let err_reconcile_calls = Arc::new(AtomicUsize::new(0));
    let mut err_reg = RunnerBackendRegistry::new();
    err_reg.register(Arc::new(ReconcileRecordingBackend {
        platform: platform.clone(),
        fail_with_error: true,
        reconcile_calls: Arc::clone(&err_reconcile_calls),
        cancel_observed: Arc::new(AtomicBool::new(false)),
    }));
    let err_exec = LiveDisposableOnboardingDryRunExecutor {
        remote_url_override: Some(bare_repo.display().to_string()),
        registry_override: Some(Arc::new(err_reg)),
        capacity_groups_override: Some(groups.clone()),
        ..Default::default()
    };
    let err = err_exec
        .execute_dry_run(OnboardingDryRunExecutionInput {
            owner: "mikeacjones".into(),
            repo: "reconcile-test".into(),
            base_sha: base_sha.clone(),
            tsf_toml: v2_toml.into(),
            repo_cfg: repo_cfg.clone(),
            pool: RunnerPool::LinuxStandard,
            timeout_minutes: 5,
            state_dir: tmp.path().to_path_buf(),
        })
        .await
        .expect_err("simulated backend failure returns Err");
    assert!(err.contains("simulated runtime failure"), "unexpected err: {err}");
    assert_eq!(
        err_reconcile_calls.load(Ordering::SeqCst),
        1,
        "backend.reconcile(&ownership) MUST run on execution error"
    );

    // 2. Dropped future mid-flight triggers drop guard -> cancels + calls `backend.reconcile(&ownership)`.
    let drop_reconcile_calls = Arc::new(AtomicUsize::new(0));
    let mut drop_reg = RunnerBackendRegistry::new();
    drop_reg.register(Arc::new(ReconcileRecordingBackend {
        platform,
        fail_with_error: false,
        reconcile_calls: Arc::clone(&drop_reconcile_calls),
        cancel_observed: Arc::new(AtomicBool::new(false)),
    }));
    let drop_exec = LiveDisposableOnboardingDryRunExecutor {
        remote_url_override: Some(bare_repo.display().to_string()),
        registry_override: Some(Arc::new(drop_reg)),
        capacity_groups_override: Some(groups),
        ..Default::default()
    };
    let handle = tokio::spawn(async move {
        let _ = drop_exec
            .execute_dry_run(OnboardingDryRunExecutionInput {
                owner: "mikeacjones".into(),
                repo: "reconcile-drop-test".into(),
                base_sha,
                tsf_toml: v2_toml.into(),
                repo_cfg,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: 5,
                state_dir: tmp.path().to_path_buf(),
            })
            .await;
    });
    tokio::time::sleep(Duration::from_millis(250)).await;
    handle.abort();
    let _ = handle.await;
    // Wait briefly for the drop guard's spawned reconcile task to complete.
    for _ in 0..40 {
        if drop_reconcile_calls.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        drop_reconcile_calls.load(Ordering::SeqCst) >= 1,
        "dropping dry-run future mid-flight MUST trigger backend.reconcile(&ownership)"
    );
}
