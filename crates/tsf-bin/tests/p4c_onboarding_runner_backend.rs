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
        printf 'sha256:9999999999999999999999999999999999999999999999999999999999999999|["tsf-linux-runner@sha256:9999999999999999999999999999999999999999999999999999999999999999"]|linux|arm64\n'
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
        allow_mutable_tag: true,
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

// ---------------------------------------------------------------------------
// P1 #3 — Onboarding Dry-Run Capacity Admission Regression Tests
// ---------------------------------------------------------------------------

/// Test admitter wrapping [`LocalCapacityAdmissionGuard`] and recording an ordered event log
/// (`acquire`, `release`) + captured `LeaseRequest`s for strict lifecycle & ordering assertions.
struct RecordingCapacityAdmitter {
    inner: Arc<tsf_bin::ui::LocalCapacityAdmissionGuard>,
    events: Arc<Mutex<Vec<String>>>,
    requests: Arc<Mutex<Vec<tsf_bin::ui::OnboardingCapacityLeaseRequest>>>,
}

impl RecordingCapacityAdmitter {
    fn new(
        budget: tsf_policy::capacity::CapacityBudget,
        events: Arc<Mutex<Vec<String>>>,
    ) -> Self {
        Self {
            inner: Arc::new(tsf_bin::ui::LocalCapacityAdmissionGuard::new(budget)),
            events,
            requests: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl tsf_bin::ui::OnboardingCapacityAdmitter for RecordingCapacityAdmitter {
    fn acquire_lease<'a>(
        &'a self,
        request: tsf_bin::ui::OnboardingCapacityLeaseRequest,
        deadline: std::time::Instant,
    ) -> tsf_bin::ui::onboarding_routes::BoxOnboardingCapacityFuture<
        'a,
        Result<
            tsf_bin::ui::GrantedOnboardingCapacityLease,
            tsf_bin::ui::OnboardingCapacityError,
        >,
    > {
        let inner = Arc::clone(&self.inner);
        let events = Arc::clone(&self.events);
        let requests = Arc::clone(&self.requests);
        Box::pin(async move {
            requests.lock().unwrap().push(request.clone());
            let res = inner.acquire_lease(request, deadline).await;
            if res.is_ok() {
                events.lock().unwrap().push("acquire".to_string());
            } else {
                events.lock().unwrap().push("acquire_denied".to_string());
            }
            res
        })
    }

    fn release_lease<'a>(
        &'a self,
        lease: tsf_bin::ui::GrantedOnboardingCapacityLease,
    ) -> tsf_bin::ui::onboarding_routes::BoxOnboardingCapacityFuture<'a, ()> {
        let inner = Arc::clone(&self.inner);
        let events = Arc::clone(&self.events);
        Box::pin(async move {
            inner.release_lease(lease).await;
            events.lock().unwrap().push("release".to_string());
        })
    }
}

/// Configurable mock `RunnerBackend` supporting barrier synchronization, event-timeline logging,
/// launch counting, macOS/Linux capabilities, and simulated success/failure.
struct ControlledRunnerBackend {
    platform: RunnerPlatformConfig,
    capabilities: BTreeSet<RunnerCapability>,
    fail_with_error: bool,
    launch_count: Arc<AtomicUsize>,
    events: Option<Arc<Mutex<Vec<String>>>>,
    admitter_check: Option<Arc<tsf_bin::ui::LocalCapacityAdmissionGuard>>,
    observed_lease_held_during_execute: Arc<AtomicBool>,
    observed_run_id: Arc<Mutex<Option<tsf_policy::id::RunId>>>,
    entered_notify: Option<Arc<tokio::sync::Notify>>,
    release_notify: Option<Arc<tokio::sync::Notify>>,
}

impl RunnerBackend for ControlledRunnerBackend {
    fn platform_id(&self) -> &PlatformId {
        &self.platform.id
    }

    fn platform_config(&self) -> &RunnerPlatformConfig {
        &self.platform
    }

    fn inspect(&self) -> BoxRunnerBackendFuture<'_, RunnerCapabilities> {
        let platform = self.platform.clone();
        let capabilities = self.capabilities.clone();
        Box::pin(async move {
            Ok(RunnerCapabilities {
                platform_id: platform.id.clone(),
                platform_revision: format!("sha256:rev-{}", platform.id.0),
                image_revision: format!("sha256:img-{}", platform.id.0),
                os: platform.os.as_str().to_string(),
                arch: platform.arch.as_str().to_string(),
                isolation: platform.isolation,
                capabilities,
                verified: true,
                diagnostics: Vec::new(),
            })
        })
    }

    fn execute(
        &self,
        plan: &AdmittedExecutionPlan,
        workload: RunnerWorkload,
        _cancel: CancellationToken,
    ) -> BoxRunnerBackendFuture<'_, ExecutionOutcome> {
        let plan = plan.clone();
        let fail_with_error = self.fail_with_error;
        let launch_count = Arc::clone(&self.launch_count);
        let events = self.events.clone();
        let admitter_check = self.admitter_check.clone();
        let held_flag = Arc::clone(&self.observed_lease_held_during_execute);
        let observed_run_id = Arc::clone(&self.observed_run_id);
        let entered_notify = self.entered_notify.clone();
        let release_notify = self.release_notify.clone();
        Box::pin(async move {
            launch_count.fetch_add(1, Ordering::SeqCst);
            *observed_run_id.lock().unwrap() = Some(plan.run_id);
            if let Some(guard) = &admitter_check
                && guard.has_active_lease(plan.run_id)
            {
                held_flag.store(true, Ordering::SeqCst);
            }
            if let Some(ev) = &events {
                ev.lock().unwrap().push(if fail_with_error {
                    "execute_err".to_string()
                } else {
                    "execute_ok".to_string()
                });
            }
            if let Some(notify) = entered_notify {
                notify.notify_waiters();
            }
            if let Some(wait) = release_notify {
                wait.notified().await;
            }
            if fail_with_error {
                return Err(RunnerError::DockerCommandFailed {
                    args: "exec controlled-fail".into(),
                    stderr: "simulated controlled error".into(),
                });
            }

            let mut steps = Vec::new();
            if let RunnerWorkload::OnboardingDryRun(w) = workload {
                for (i, _prep) in w.prep_commands.iter().enumerate() {
                    let output = if i == 0 && plan.plan.isolation == RunnerIsolationProfile::DisposableVmSoftnet {
                        "0 valid identities found\n".to_string()
                    } else {
                        "prep ok\n".to_string()
                    };
                    steps.push(tsf_adapters::runner_backend::StepExecutionRecord {
                        name: format!("prep_{i}"),
                        phase: "prep".to_string(),
                        exit_code: Some(0),
                        passed: true,
                        output,
                    });
                }
                for chk in w.checks {
                    steps.push(tsf_adapters::runner_backend::StepExecutionRecord {
                        name: chk.name,
                        phase: "check".to_string(),
                        exit_code: Some(0),
                        passed: true,
                        output: "ok\n".to_string(),
                    });
                }
            }
            Ok(ExecutionOutcome {
                platform_id: plan.plan.platform_id.clone(),
                platform_revision: plan.plan.platform_revision.clone(),
                image_revision: plan.plan.image_revision.clone(),
                run_id: plan.run_id,
                passed: true,
                exit_code: Some(0),
                oom_killed: false,
                combined_output: "ok\n".to_string(),
                steps,
                failure_artifacts: Vec::new(),
                extracted_files: Vec::new(),
                duration_ms: 5,
            })
        })
    }

    fn reconcile(
        &self,
        _ownership: &ResourceOwnership,
    ) -> BoxRunnerBackendFuture<'_, CleanupOutcome> {
        let events = self.events.clone();
        Box::pin(async move {
            if let Some(ev) = &events {
                ev.lock().unwrap().push("reconcile".to_string());
            }
            Ok(CleanupOutcome::default())
        })
    }
}

fn mock_linux_platform() -> RunnerPlatformConfig {
    RunnerPlatformConfig {
        id: PlatformId::new("studio-linux-mock").unwrap(),
        adapter: RunnerAdapterKind::Docker,
        runtime: Some("orbstack".into()),
        image: Some("tsf-linux-runner:mock".into()),
        allow_mutable_tag: true,
        base_image: None,
        capacity_group: "studio-linux".into(),
        os: RunnerOs::Linux,
        arch: RunnerArch::Arm64,
        isolation: RunnerIsolationProfile::ContainerEgressGuarded,
        capabilities: BTreeSet::from(["linux".into(), "arm64".into(), "rust".into()]),
    }
}

fn mock_macos_platform() -> RunnerPlatformConfig {
    RunnerPlatformConfig {
        id: PlatformId::new("studio-macos-mock").unwrap(),
        adapter: RunnerAdapterKind::TartMacos,
        runtime: None,
        image: None,
        allow_mutable_tag: false,
        base_image: Some("tsf-macos-xcode-mock".into()),
        capacity_group: "studio-macos".into(),
        os: RunnerOs::Macos,
        arch: RunnerArch::Arm64,
        isolation: RunnerIsolationProfile::DisposableVmSoftnet,
        capabilities: BTreeSet::from(["macos".into(), "arm64".into(), "xcode".into()]),
    }
}

#[tokio::test]
async fn p4c_onboarding_dry_run_acquires_and_releases_capacity_lease_on_success_and_error() {
    use tsf_bin::ui::onboarding_routes::{
        OnboardingDryRunExecutionInput, OnboardingDryRunExecutor,
    };
    use tsf_policy::capacity::{CapacityBudget, LeasePriority};
    use tsf_policy::config::{RepoConfig, RunnerPool};

    let tmp = TempDir::new().unwrap();
    let (bare_repo, base_sha) = create_bare_repo_with_commit(tmp.path());
    let platform = mock_linux_platform();
    let caps = BTreeSet::from([
        RunnerCapability::new("linux").unwrap(),
        RunnerCapability::new("arm64").unwrap(),
        RunnerCapability::new("rust").unwrap(),
    ]);
    let groups = BTreeMap::from([(
        "studio-linux".to_string(),
        CapacityGroupBudget {
            memory_mib: 48 * 1024,
            max_concurrent_runs: 6,
            is_macos_guest: false,
        },
    )]);
    let budget = CapacityBudget {
        capacity_groups: groups.clone(),
        ..CapacityBudget::default()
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

    // 1. Success path: lease MUST be held during `RunnerBackend::execute` and released afterward.
    let ok_events = Arc::new(Mutex::new(Vec::new()));
    let ok_admitter = Arc::new(RecordingCapacityAdmitter::new(
        budget.clone(),
        Arc::clone(&ok_events),
    ));
    let ok_held = Arc::new(AtomicBool::new(false));
    let mut ok_reg = RunnerBackendRegistry::new();
    ok_reg.register(Arc::new(ControlledRunnerBackend {
        platform: platform.clone(),
        capabilities: caps.clone(),
        fail_with_error: false,
        launch_count: Arc::new(AtomicUsize::new(0)),
        events: Some(Arc::clone(&ok_events)),
        admitter_check: Some(Arc::clone(&ok_admitter.inner)),
        observed_lease_held_during_execute: Arc::clone(&ok_held),
        observed_run_id: Arc::new(Mutex::new(None)),
        entered_notify: None,
        release_notify: None,
    }));
    let ok_exec = LiveDisposableOnboardingDryRunExecutor {
        remote_url_override: Some(bare_repo.display().to_string()),
        registry_override: Some(Arc::new(ok_reg)),
        capacity_groups_override: Some(groups.clone()),
        capacity_admitter: Some(ok_admitter.clone()),
        ..Default::default()
    };
    let out = ok_exec
        .execute_dry_run(OnboardingDryRunExecutionInput {
            owner: "mikeacjones".into(),
            repo: "lease-lifecycle".into(),
            base_sha: base_sha.clone(),
            tsf_toml: v2_toml.into(),
            repo_cfg: repo_cfg.clone(),
            pool: RunnerPool::LinuxStandard,
            timeout_minutes: 5,
            state_dir: tmp.path().to_path_buf(),
        })
        .await
        .expect("success path should pass");
    assert!(out.checks_passed);
    assert!(
        ok_held.load(Ordering::SeqCst),
        "capacity lease MUST be actively held during RunnerBackend::execute"
    );
    assert_eq!(
        ok_admitter.inner.active_lease_count(),
        0,
        "capacity lease MUST be released after successful execution"
    );
    assert_eq!(
        *ok_events.lock().unwrap(),
        vec!["acquire", "execute_ok", "release"]
    );
    {
        let captured_reqs = ok_admitter.requests.lock().unwrap();
        assert_eq!(captured_reqs.len(), 1);
        assert_eq!(
            captured_reqs[0].lease.capacity_group.as_deref(),
            Some("studio-linux")
        );
        assert_eq!(captured_reqs[0].lease.memory_mib, Some(8 * 1024));
        assert_eq!(captured_reqs[0].lease.priority, LeasePriority::P2);
        assert_eq!(
            captured_reqs[0].lease.workitem_id.as_deref(),
            Some("onboarding/dry-run/mikeacjones/lease-lifecycle/unit")
        );
    }

    // 2. Error path: `RunnerBackend::reconcile` MUST finish strictly BEFORE `release_lease`!
    let err_events = Arc::new(Mutex::new(Vec::new()));
    let err_admitter = Arc::new(RecordingCapacityAdmitter::new(
        budget,
        Arc::clone(&err_events),
    ));
    let err_held = Arc::new(AtomicBool::new(false));
    let mut err_reg = RunnerBackendRegistry::new();
    err_reg.register(Arc::new(ControlledRunnerBackend {
        platform,
        capabilities: caps,
        fail_with_error: true,
        launch_count: Arc::new(AtomicUsize::new(0)),
        events: Some(Arc::clone(&err_events)),
        admitter_check: Some(Arc::clone(&err_admitter.inner)),
        observed_lease_held_during_execute: Arc::clone(&err_held),
        observed_run_id: Arc::new(Mutex::new(None)),
        entered_notify: None,
        release_notify: None,
    }));
    let err_exec = LiveDisposableOnboardingDryRunExecutor {
        remote_url_override: Some(bare_repo.display().to_string()),
        registry_override: Some(Arc::new(err_reg)),
        capacity_groups_override: Some(groups),
        capacity_admitter: Some(err_admitter.clone()),
        ..Default::default()
    };
    let err = err_exec
        .execute_dry_run(OnboardingDryRunExecutionInput {
            owner: "mikeacjones".into(),
            repo: "lease-lifecycle".into(),
            base_sha,
            tsf_toml: v2_toml.into(),
            repo_cfg,
            pool: RunnerPool::LinuxStandard,
            timeout_minutes: 5,
            state_dir: tmp.path().to_path_buf(),
        })
        .await
        .expect_err("simulated backend failure must return Err");
    assert!(err.contains("simulated controlled error"));
    assert!(
        err_held.load(Ordering::SeqCst),
        "capacity lease MUST be actively held during failing RunnerBackend::execute"
    );
    assert_eq!(
        err_admitter.inner.active_lease_count(),
        0,
        "capacity lease MUST be released after execution error"
    );
    assert_eq!(
        *err_events.lock().unwrap(),
        vec!["acquire", "execute_err", "reconcile", "release"],
        "reconcile cleanup MUST finish strictly BEFORE capacity lease release!"
    );
}

#[tokio::test]
async fn p4c_onboarding_concurrent_dry_runs_enforce_group_unified_ram_and_macos_eula_caps() {
    use tsf_bin::ui::LocalCapacityAdmissionGuard;
    use tsf_policy::capacity::{CapacityBudget, LeasePriority, LeaseRequest};
    use tsf_policy::config::RunnerPool;
    use tsf_policy::id::RunId;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let (bare_repo, base_sha) = create_bare_repo_with_commit(tmp.path());

    let linux_v2_std = r#"version = 2

[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15

[[check_groups]]
name = "unit"
checks = [{ name = "test", tier = "hermetic", cmd = "true" }]
"#;
    let linux_v2_heavy = r#"version = 2

[runner]
os = "linux"
resources = "heavy"
requires = ["rust"]
timeout_minutes = 15

[[check_groups]]
name = "heavy-unit"
checks = [{ name = "test", tier = "hermetic", cmd = "true" }]
"#;
    let macos_v2 = r#"version = 2

[runner]
os = "macos"
resources = "standard"
requires = ["xcode"]
timeout_minutes = 15

[[check_groups]]
name = "ios-unit"
checks = [{ name = "test", tier = "hermetic", cmd = "true" }]
"#;

    // --- Part A: Per-capacity_group concurrency ceiling (max_concurrent_runs = 1) ---
    let groups_1slot = BTreeMap::from([(
        "studio-linux".to_string(),
        CapacityGroupBudget {
            memory_mib: 48 * 1024,
            max_concurrent_runs: 1,
            is_macos_guest: false,
        },
    )]);
    let guard_1slot = Arc::new(LocalCapacityAdmissionGuard::new(CapacityBudget {
        capacity_groups: groups_1slot.clone(),
        ..CapacityBudget::default()
    }));
    let launches_a = Arc::new(AtomicUsize::new(0));
    let entered_a = Arc::new(tokio::sync::Notify::new());
    let release_a = Arc::new(tokio::sync::Notify::new());
    let mut reg_a = RunnerBackendRegistry::new();
    reg_a.register(Arc::new(ControlledRunnerBackend {
        platform: mock_linux_platform(),
        capabilities: BTreeSet::from([
            RunnerCapability::new("linux").unwrap(),
            RunnerCapability::new("arm64").unwrap(),
            RunnerCapability::new("rust").unwrap(),
        ]),
        fail_with_error: false,
        launch_count: Arc::clone(&launches_a),
        events: None,
        admitter_check: None,
        observed_lease_held_during_execute: Arc::new(AtomicBool::new(false)),
        observed_run_id: Arc::new(Mutex::new(None)),
        entered_notify: Some(Arc::clone(&entered_a)),
        release_notify: Some(Arc::clone(&release_a)),
    }));
    let exec_a = Arc::new(LiveDisposableOnboardingDryRunExecutor {
        remote_url_override: Some(bare_repo.display().to_string()),
        registry_override: Some(Arc::new(reg_a)),
        capacity_groups_override: Some(groups_1slot),
        ..Default::default()
    });
    let state_a = Arc::new(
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
        .with_onboarding_dry_run_executor(exec_a)
        .with_onboarding_capacity_admitter(guard_1slot.clone()),
    );
    let router_a = build_local_helper_router(state_a, Zeroizing::new(TEST_CAPABILITY.to_string()));

    let router_first = router_a.clone();
    let sha_first = base_sha.clone();
    let first_task = tokio::spawn(async move {
        post_local_json(
            &router_first,
            "/local/v1/onboarding/dry-run",
            &json!({
                "repo": "mikeacjones/cap-first",
                "base_sha": sha_first,
                "tsf_toml": linux_v2_std,
            }),
        )
        .await
    });
    tokio::time::timeout(Duration::from_secs(5), entered_a.notified())
        .await
        .expect("first dry-run must enter RunnerBackend::execute");
    assert_eq!(guard_1slot.active_lease_count(), 1);

    // Concurrent 2nd dry-run MUST fail closed with 503 capacity_unavailable WITHOUT launching!
    let (st_second, body_second) = post_local_json(
        &router_a,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/cap-second",
            "base_sha": base_sha,
            "tsf_toml": linux_v2_std,
        }),
    )
    .await;
    assert_eq!(
        st_second,
        StatusCode::SERVICE_UNAVAILABLE,
        "excess concurrent dry-run must fail closed with 503: {body_second}"
    );
    assert_eq!(body_second["code"], "capacity_unavailable");
    assert_eq!(
        launches_a.load(Ordering::SeqCst),
        1,
        "rejected concurrent dry-run MUST NOT launch a Runner!"
    );

    release_a.notify_waiters();
    let (st_first, body_first) = first_task.await.unwrap();
    assert_eq!(st_first, StatusCode::OK, "first dry-run failed: {body_first}");
    assert_eq!(guard_1slot.active_lease_count(), 0);

    // --- Part B: Unified 96 GiB memory ceiling (128 GiB - 32 GiB host reserve) ---
    let groups_96g = BTreeMap::from([
        (
            "studio-linux".to_string(),
            CapacityGroupBudget {
                memory_mib: 48 * 1024,
                max_concurrent_runs: 6,
                is_macos_guest: false,
            },
        ),
        (
            "studio-macos".to_string(),
            CapacityGroupBudget {
                memory_mib: 48 * 1024,
                max_concurrent_runs: 2,
                is_macos_guest: true,
            },
        ),
    ]);
    let budget_96g = CapacityBudget {
        total_ram_gib: 128,
        host_reserve_gib: 32,
        macos_slots: 2,
        capacity_groups: groups_96g.clone(),
        ..CapacityBudget::default()
    };
    let guard_96g = Arc::new(LocalCapacityAdmissionGuard::new(budget_96g.clone()));
    // Pre-allocate 88 GiB (2 × 24 GiB macOS + 40 GiB Linux), leaving exactly 8 GiB under 96 GiB!
    use tsf_bin::ui::{OnboardingCapacityAdmitter, OnboardingCapacityLeaseRequest};
    let pre_leases = vec![
        (RunId::from_parts(1_000, 1), RunnerPool::MacosXcode, "studio-macos", 24 * 1024),
        (RunId::from_parts(1_000, 2), RunnerPool::MacosXcode, "studio-macos", 24 * 1024),
        (RunId::from_parts(1_000, 3), RunnerPool::LinuxHeavy, "studio-linux", 16 * 1024),
        (RunId::from_parts(1_000, 4), RunnerPool::LinuxHeavy, "studio-linux", 16 * 1024),
        (RunId::from_parts(1_000, 5), RunnerPool::LinuxStandard, "studio-linux", 8 * 1024),
    ];
    let mut held_pre = Vec::new();
    for (rid, pool, grp, mib) in pre_leases {
        let g = guard_96g
            .acquire_lease(
                OnboardingCapacityLeaseRequest {
                    lease: LeaseRequest {
                        run_id: rid,
                        pool,
                        cli_slot: None,
                        fallback_cli_slot: None,
                        workitem_id: Some(format!("pre/{rid}")),
                        project_id: "pre/test".into(),
                        max_project_workitems: u32::MAX,
                        priority: LeasePriority::P2,
                        maintenance_barrier: false,
                        trusted_macos_release: false,
                        capacity_group: Some(grp.to_string()),
                        memory_mib: Some(mib),
                    },
                    owner_workflow_id: format!("pre/{rid}"),
                    budget: budget_96g.clone(),
                },
                std::time::Instant::now() + Duration::from_secs(5),
            )
            .await
            .expect("pre-lease fits within 96 GiB");
        held_pre.push(g);
    }
    assert_eq!(guard_96g.used_total_ram_mib(), 88 * 1024);

    let launches_b = Arc::new(AtomicUsize::new(0));
    let mut reg_b = RunnerBackendRegistry::new();
    reg_b.register(Arc::new(ControlledRunnerBackend {
        platform: mock_linux_platform(),
        capabilities: BTreeSet::from([
            RunnerCapability::new("linux").unwrap(),
            RunnerCapability::new("arm64").unwrap(),
            RunnerCapability::new("rust").unwrap(),
        ]),
        fail_with_error: false,
        launch_count: Arc::clone(&launches_b),
        events: None,
        admitter_check: None,
        observed_lease_held_during_execute: Arc::new(AtomicBool::new(false)),
        observed_run_id: Arc::new(Mutex::new(None)),
        entered_notify: None,
        release_notify: None,
    }));
    let exec_b = Arc::new(LiveDisposableOnboardingDryRunExecutor {
        remote_url_override: Some(bare_repo.display().to_string()),
        registry_override: Some(Arc::new(reg_b)),
        capacity_groups_override: Some(groups_96g.clone()),
        capacity_admitter: Some(guard_96g.clone()),
        ..Default::default()
    });
    let state_b = Arc::new(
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
        .with_onboarding_dry_run_executor(exec_b),
    );
    let router_b = build_local_helper_router(state_b, Zeroizing::new(TEST_CAPABILITY.to_string()));

    // 16 GiB heavy dry-run MUST fail closed (88 + 16 = 104 GiB > 96 GiB) with ZERO launches!
    let (st_heavy, body_heavy) = post_local_json(
        &router_b,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/ram-overcommit",
            "base_sha": base_sha,
            "tsf_toml": linux_v2_heavy,
        }),
    )
    .await;
    assert_eq!(st_heavy, StatusCode::SERVICE_UNAVAILABLE, "body: {body_heavy}");
    assert_eq!(body_heavy["code"], "capacity_unavailable");
    assert_eq!(
        launches_b.load(Ordering::SeqCst),
        0,
        "16 GiB dry-run exceeding unified 96 GiB ceiling MUST NOT launch a Runner!"
    );

    // 8 GiB standard dry-run fits (88 + 8 = 96 GiB <= 96 GiB) and succeeds!
    let (st_std, body_std) = post_local_json(
        &router_b,
        "/local/v1/onboarding/dry-run",
        &json!({
            "repo": "mikeacjones/ram-fits",
            "base_sha": base_sha,
            "tsf_toml": linux_v2_std,
        }),
    )
    .await;
    assert_eq!(st_std, StatusCode::OK, "8 GiB dry-run should fit within 96 GiB: {body_std}");
    assert_eq!(launches_b.load(Ordering::SeqCst), 1);

    for lease in held_pre {
        guard_96g.release_lease(lease).await;
    }
    assert_eq!(guard_96g.active_lease_count(), 0);

    // --- Part C: Apple 2-VM macOS guest EULA hard cap ---
    // Even if a group attempts `max_concurrent_runs = 4`, Apple's MAX_MACOS_SLOTS = 2 MUST hold!
    let groups_macos = BTreeMap::from([(
        "studio-macos".to_string(),
        CapacityGroupBudget {
            memory_mib: 96 * 1024,
            max_concurrent_runs: 4,
            is_macos_guest: true,
        },
    )]);
    let guard_macos = Arc::new(LocalCapacityAdmissionGuard::new(CapacityBudget {
        total_ram_gib: 128,
        host_reserve_gib: 32,
        macos_slots: 2,
        capacity_groups: groups_macos.clone(),
        ..CapacityBudget::default()
    }));
    let launches_mac = Arc::new(AtomicUsize::new(0));
    let entered_mac = Arc::new(tokio::sync::Notify::new());
    let release_mac = Arc::new(tokio::sync::Notify::new());
    let mut reg_mac = RunnerBackendRegistry::new();
    reg_mac.register(Arc::new(ControlledRunnerBackend {
        platform: mock_macos_platform(),
        capabilities: BTreeSet::from([
            RunnerCapability::new("macos").unwrap(),
            RunnerCapability::new("arm64").unwrap(),
            RunnerCapability::new("xcode").unwrap(),
        ]),
        fail_with_error: false,
        launch_count: Arc::clone(&launches_mac),
        events: None,
        admitter_check: None,
        observed_lease_held_during_execute: Arc::new(AtomicBool::new(false)),
        observed_run_id: Arc::new(Mutex::new(None)),
        entered_notify: Some(Arc::clone(&entered_mac)),
        release_notify: Some(Arc::clone(&release_mac)),
    }));
    let exec_mac = Arc::new(LiveDisposableOnboardingDryRunExecutor {
        remote_url_override: Some(bare_repo.display().to_string()),
        registry_override: Some(Arc::new(reg_mac)),
        capacity_groups_override: Some(groups_macos),
        capacity_admitter: Some(guard_macos.clone()),
        ..Default::default()
    });
    let state_mac = Arc::new(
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
        .with_state_dir(state_dir)
        .with_onboarding_dry_run_executor(exec_mac),
    );
    let router_mac = build_local_helper_router(state_mac, Zeroizing::new(TEST_CAPABILITY.to_string()));

    let r1 = router_mac.clone();
    let s1 = base_sha.clone();
    let t1 = tokio::spawn(async move {
        post_local_json(
            &r1,
            "/local/v1/onboarding/dry-run",
            &json!({ "repo": "mikeacjones/mac-1", "base_sha": s1, "tsf_toml": macos_v2 }),
        )
        .await
    });
    let r2 = router_mac.clone();
    let s2 = base_sha.clone();
    let t2 = tokio::spawn(async move {
        post_local_json(
            &r2,
            "/local/v1/onboarding/dry-run",
            &json!({ "repo": "mikeacjones/mac-2", "base_sha": s2, "tsf_toml": macos_v2 }),
        )
        .await
    });

    // Wait until both macOS VMs have entered `RunnerBackend::execute`.
    for _ in 0..80 {
        if launches_mac.load(Ordering::SeqCst) == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(launches_mac.load(Ordering::SeqCst), 2);
    assert_eq!(guard_macos.active_macos_guest_count(), 2);

    // 3rd concurrent macOS VM dry-run MUST fail closed (Apple 2-VM EULA hard ceiling)!
    let (st_mac3, body_mac3) = post_local_json(
        &router_mac,
        "/local/v1/onboarding/dry-run",
        &json!({ "repo": "mikeacjones/mac-3", "base_sha": base_sha, "tsf_toml": macos_v2 }),
    )
    .await;
    assert_eq!(
        st_mac3,
        StatusCode::SERVICE_UNAVAILABLE,
        "3rd concurrent macOS guest MUST fail closed: {body_mac3}"
    );
    assert_eq!(body_mac3["code"], "capacity_unavailable");
    assert_eq!(
        launches_mac.load(Ordering::SeqCst),
        2,
        "3rd concurrent macOS guest MUST NEVER launch a Tart VM!"
    );

    release_mac.notify_waiters();
    let (st1, _) = t1.await.unwrap();
    let (st2, _) = t2.await.unwrap();
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(guard_macos.active_macos_guest_count(), 0);
}

#[tokio::test]
async fn p4c_onboarding_dry_run_acquires_and_releases_real_temporal_coordinator_lease() {
    use std::net::TcpListener;
    use temporalio_client::{
        ClientOptions, WorkflowQueryOptions, WorkflowSignalOptions, WorkflowStartOptions,
    };
    use temporalio_sdk::testing::{
        EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
    };
    use temporalio_sdk::{Runtime, Worker, WorkerOptions};
    use tokio::task::LocalSet;
    use tsf_bin::ui::TemporalOnboardingCapacityAdmitter;
    use tsf_policy::capacity::{CapacityBudget, LeasePriority};
    use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
    use tsf_workflows::{COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, WorkflowTimingConfig};

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let (bare_repo, base_sha) = create_bare_repo_with_commit(tmp.path());

    let temporal_port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .port(temporal_port)
            .build(),
    )
    .await
    .expect("start local Temporal server");
    let client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();

    let worker_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .detect_nondeterministic_futures(true)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .build();
    let mut worker = Worker::new(&runtime, client.clone(), worker_opts).unwrap();
    let worker_shutdown = worker.shutdown_handle();

    let groups_1slot = BTreeMap::from([(
        "studio-linux".to_string(),
        CapacityGroupBudget {
            memory_mib: 48 * 1024,
            max_concurrent_runs: 1,
            is_macos_guest: false,
        },
    )]);
    let coord_budget = CapacityBudget {
        capacity_groups: groups_1slot.clone(),
        ..CapacityBudget::default()
    };

    let local = LocalSet::new();
    local
        .run_until(async move {
            let worker_handle = tokio::task::spawn_local(async move { worker.run().await });

            client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        budget: coord_budget,
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .expect("start CapacityCoordinatorWorkflow");
            let coord =
                client.get_workflow_handle::<CapacityCoordinatorWorkflow>(COORDINATOR_WORKFLOW_ID);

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

            let launches = Arc::new(AtomicUsize::new(0));
            let entered = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            let observed_run_id = Arc::new(Mutex::new(None));
            let mut reg = RunnerBackendRegistry::new();
            reg.register(Arc::new(ControlledRunnerBackend {
                platform: mock_linux_platform(),
                capabilities: BTreeSet::from([
                    RunnerCapability::new("linux").unwrap(),
                    RunnerCapability::new("arm64").unwrap(),
                    RunnerCapability::new("rust").unwrap(),
                ]),
                fail_with_error: false,
                launch_count: Arc::clone(&launches),
                events: None,
                admitter_check: None,
                observed_lease_held_during_execute: Arc::new(AtomicBool::new(false)),
                observed_run_id: Arc::clone(&observed_run_id),
                entered_notify: Some(Arc::clone(&entered)),
                release_notify: Some(Arc::clone(&release)),
            }));
            let executor = Arc::new(LiveDisposableOnboardingDryRunExecutor {
                remote_url_override: Some(bare_repo.display().to_string()),
                registry_override: Some(Arc::new(reg)),
                capacity_groups_override: Some(groups_1slot.clone()),
                ..Default::default()
            });
            let temporal_admitter = Arc::new(
                TemporalOnboardingCapacityAdmitter::new(client.clone())
                    .with_admission_wait_timeout(Duration::from_millis(250))
                    .with_poll_interval(Duration::from_millis(25)),
            );
            let state = Arc::new(
                UiConsoleState::new(UiConsoleConfig {
                    ledger: Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap())),
                    projects: Arc::new(StaticProjectsProvider::new(ProjectsConfig {
                        version: 1,
                        projects: vec![],
                    })),
                    secret_store: Arc::new(InMemorySecretStore::new()),
                    ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()])
                        .unwrap(),
                    quota_reserves: QuotaReserves::default(),
                    poll_interval_ms: 25,
                    default_long_poll_timeout_ms: 500,
                })
                .with_state_dir(state_dir.clone())
                .with_onboarding_dry_run_executor(executor)
                .with_onboarding_capacity_admitter(temporal_admitter.clone()),
            );
            let router =
                build_local_helper_router(state, Zeroizing::new(TEST_CAPABILITY.to_string()));

            // Launch first dry-run and pause it inside `RunnerBackend::execute`.
            let router_1 = router.clone();
            let sha_1 = base_sha.clone();
            let first_task = tokio::spawn(async move {
                post_local_json(
                    &router_1,
                    "/local/v1/onboarding/dry-run",
                    &json!({
                        "repo": "mikeacjones/temporal-lease-repo",
                        "base_sha": sha_1,
                        "tsf_toml": v2_toml,
                    }),
                )
                .await
            });
            tokio::time::timeout(Duration::from_secs(10), entered.notified())
                .await
                .expect("first dry-run must enter RunnerBackend::execute");

            // Query LIVE `CapacityCoordinatorWorkflow::status` while execution is in flight!
            let active_run_id = observed_run_id
                .lock()
                .unwrap()
                .expect("observed RunId in execute");
            let mid_status = coord
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .expect("query coordinator status mid-flight");
            assert_eq!(mid_status.active_leases.len(), 1);
            let active_lease = mid_status
                .active_leases
                .get(&active_run_id)
                .expect("coordinator must hold active lease for onboarding RunId");
            assert_eq!(
                active_lease.capacity_group.as_deref(),
                Some("studio-linux")
            );
            assert_eq!(active_lease.memory_mib, Some(8 * 1024));
            assert_eq!(active_lease.priority, LeasePriority::P2);
            let expected_owner_wf = format!(
                "{}{active_run_id}",
                tsf_adapters::reaper::ONBOARDING_WORKFLOW_ID_PREFIX
            );
            assert_eq!(
                active_lease.owner_workflow_id.as_deref(),
                Some(expected_owner_wf.as_str())
            );

            // Second concurrent dry-run MUST see the coordinator's active lease and fail closed!
            let (st_sat, body_sat) = post_local_json(
                &router,
                "/local/v1/onboarding/dry-run",
                &json!({
                    "repo": "mikeacjones/temporal-lease-second",
                    "base_sha": base_sha,
                    "tsf_toml": v2_toml,
                }),
            )
            .await;
            assert_eq!(
                st_sat,
                StatusCode::SERVICE_UNAVAILABLE,
                "saturated coordinator must reject excess onboarding dry-run with 503: {body_sat}"
            );
            assert_eq!(body_sat["code"], "capacity_unavailable");
            assert_eq!(
                launches.load(Ordering::SeqCst),
                1,
                "rejected dry-run must NOT launch a Runner"
            );

            // Unblock first dry-run and confirm coordinator lease is released cleanly!
            release.notify_waiters();
            let (st_ok, body_ok) = first_task.await.unwrap();
            assert_eq!(st_ok, StatusCode::OK, "first dry-run response: {body_ok}");

            let mut released_after_ok = false;
            for _ in 0..40 {
                let st = coord
                    .query(
                        CapacityCoordinatorWorkflow::status,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if st.active_leases.is_empty() && st.total_released >= 1 {
                    released_after_ok = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(
                released_after_ok,
                "CapacityCoordinatorWorkflow lease MUST be released after dry-run completes"
            );

            // Also confirm a failing dry-run releases its real coordinator lease!
            let mut fail_reg = RunnerBackendRegistry::new();
            fail_reg.register(Arc::new(ControlledRunnerBackend {
                platform: mock_linux_platform(),
                capabilities: BTreeSet::from([
                    RunnerCapability::new("linux").unwrap(),
                    RunnerCapability::new("arm64").unwrap(),
                    RunnerCapability::new("rust").unwrap(),
                ]),
                fail_with_error: true,
                launch_count: Arc::new(AtomicUsize::new(0)),
                events: None,
                admitter_check: None,
                observed_lease_held_during_execute: Arc::new(AtomicBool::new(false)),
                observed_run_id: Arc::new(Mutex::new(None)),
                entered_notify: None,
                release_notify: None,
            }));
            let fail_exec = Arc::new(LiveDisposableOnboardingDryRunExecutor {
                remote_url_override: Some(bare_repo.display().to_string()),
                registry_override: Some(Arc::new(fail_reg)),
                capacity_groups_override: Some(groups_1slot),
                ..Default::default()
            });
            let fail_state = Arc::new(
                UiConsoleState::new(UiConsoleConfig {
                    ledger: Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap())),
                    projects: Arc::new(StaticProjectsProvider::new(ProjectsConfig {
                        version: 1,
                        projects: vec![],
                    })),
                    secret_store: Arc::new(InMemorySecretStore::new()),
                    ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()])
                        .unwrap(),
                    quota_reserves: QuotaReserves::default(),
                    poll_interval_ms: 25,
                    default_long_poll_timeout_ms: 500,
                })
                .with_state_dir(state_dir)
                .with_onboarding_dry_run_executor(fail_exec)
                .with_onboarding_capacity_admitter(temporal_admitter),
            );
            let fail_router =
                build_local_helper_router(fail_state, Zeroizing::new(TEST_CAPABILITY.to_string()));
            let (st_fail, _body_fail) = post_local_json(
                &fail_router,
                "/local/v1/onboarding/dry-run",
                &json!({
                    "repo": "mikeacjones/temporal-lease-fail",
                    "base_sha": base_sha,
                    "tsf_toml": v2_toml,
                }),
            )
            .await;
            assert_eq!(st_fail, StatusCode::BAD_GATEWAY);

            let mut released_after_err = false;
            for _ in 0..40 {
                let st = coord
                    .query(
                        CapacityCoordinatorWorkflow::status,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if st.active_leases.is_empty() && st.total_released == st.total_acquired {
                    released_after_err = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(
                released_after_err,
                "CapacityCoordinatorWorkflow lease MUST be released after dry-run failure"
            );

            let _ = coord
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await;
            worker_shutdown();
            let _ = worker_handle.await;
        })
        .await;
}

// ---------------------------------------------------------------------------
// Round-2 Codex Remediation Tests — Standards #3a, #3b & Spec #3
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p4c_onboarding_temporal_enqueue_lease_respects_p1_priority_and_cancels_on_timeout() {
    use std::net::TcpListener;
    use temporalio_client::{
        ClientOptions, WorkflowQueryOptions, WorkflowSignalOptions, WorkflowStartOptions,
    };
    use temporalio_sdk::testing::{
        EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
    };
    use temporalio_sdk::{Runtime, Worker, WorkerOptions};
    use tokio::task::LocalSet;
    use tsf_adapters::reaper::ONBOARDING_WORKFLOW_ID_PREFIX;
    use tsf_bin::ui::{
        OnboardingCapacityAdmitter, OnboardingCapacityError, OnboardingCapacityLeaseRequest,
        TemporalOnboardingCapacityAdmitter,
    };
    use tsf_policy::capacity::{CapacityBudget, LeasePriority, LeaseRequest};
    use tsf_policy::config::RunnerPool;
    use tsf_policy::id::RunId;
    use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
    use tsf_workflows::{COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, WorkflowTimingConfig};

    let temporal_port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .port(temporal_port)
            .build(),
    )
    .await
    .expect("start local Temporal server");
    let client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();

    let worker_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .detect_nondeterministic_futures(true)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .build();
    let mut worker = Worker::new(&runtime, client.clone(), worker_opts).unwrap();
    let worker_shutdown = worker.shutdown_handle();

    let groups_1slot = BTreeMap::from([(
        "studio-linux".to_string(),
        CapacityGroupBudget {
            memory_mib: 48 * 1024,
            max_concurrent_runs: 1,
            is_macos_guest: false,
        },
    )]);
    let coord_budget = CapacityBudget {
        capacity_groups: groups_1slot,
        ..CapacityBudget::default()
    };

    let local = LocalSet::new();
    local
        .run_until(async move {
            let worker_handle = tokio::task::spawn_local(async move { worker.run().await });

            client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        budget: coord_budget.clone(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .expect("start CapacityCoordinatorWorkflow");
            let coord =
                client.get_workflow_handle::<CapacityCoordinatorWorkflow>(COORDINATOR_WORKFLOW_ID);

            let holder_run = RunId::from_parts(1_765_400_000_000, 101);
            let p1_run = RunId::from_parts(1_765_400_000_001, 102);
            let p2_onboard_run = RunId::from_parts(1_765_400_000_002, 103);

            // 1. Occupy the single `studio-linux` slot with `holder_run`.
            coord
                .signal(
                    CapacityCoordinatorWorkflow::enqueue_lease,
                    LeaseRequest {
                        run_id: holder_run,
                        pool: RunnerPool::LinuxStandard,
                        cli_slot: None,
                        fallback_cli_slot: None,
                        workitem_id: Some(format!("{ONBOARDING_WORKFLOW_ID_PREFIX}{holder_run}")),
                        project_id: "test/holder".into(),
                        max_project_workitems: u32::MAX,
                        priority: LeasePriority::P2,
                        maintenance_barrier: false,
                        trusted_macos_release: false,
                        capacity_group: Some("studio-linux".into()),
                        memory_mib: Some(8 * 1024),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            // Wait until holder_run is active.
            for _ in 0..40 {
                let st = coord
                    .query(
                        CapacityCoordinatorWorkflow::status,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if st.active_leases.contains_key(&holder_run) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }

            // 2. Enqueue a higher-priority P1 request behind `holder_run`.
            coord
                .signal(
                    CapacityCoordinatorWorkflow::enqueue_lease,
                    LeaseRequest {
                        run_id: p1_run,
                        pool: RunnerPool::LinuxStandard,
                        cli_slot: None,
                        fallback_cli_slot: None,
                        workitem_id: Some(format!("workitem/urgent/{p1_run}")),
                        project_id: "test/urgent".into(),
                        max_project_workitems: u32::MAX,
                        priority: LeasePriority::P1,
                        maintenance_barrier: false,
                        trusted_macos_release: false,
                        capacity_group: Some("studio-linux".into()),
                        memory_mib: Some(8 * 1024),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            // 3. Concurrently request a P2 onboarding lease via `TemporalOnboardingCapacityAdmitter`.
            //    It MUST enqueue behind P1 and NEVER jump ahead when `holder_run` releases!
            let admitter = TemporalOnboardingCapacityAdmitter::new(client.clone())
                .with_admission_wait_timeout(Duration::from_millis(500))
                .with_poll_interval(Duration::from_millis(20));
            let p2_budget = coord_budget.clone();
            let p2_task = tokio::spawn(async move {
                admitter
                    .acquire_lease(
                        OnboardingCapacityLeaseRequest {
                            lease: LeaseRequest {
                                run_id: p2_onboard_run,
                                pool: RunnerPool::LinuxStandard,
                                cli_slot: None,
                                fallback_cli_slot: None,
                                workitem_id: Some("onboarding/dry-run/test/repo/unit".into()),
                                project_id: "onboarding/test/repo".into(),
                                max_project_workitems: u32::MAX,
                                priority: LeasePriority::P2,
                                maintenance_barrier: false,
                                trusted_macos_release: false,
                                capacity_group: Some("studio-linux".into()),
                                memory_mib: Some(8 * 1024),
                            },
                            owner_workflow_id: format!(
                                "{ONBOARDING_WORKFLOW_ID_PREFIX}{p2_onboard_run}"
                            ),
                            budget: p2_budget,
                        },
                        std::time::Instant::now() + Duration::from_secs(5),
                    )
                    .await
            });

            // Wait until BOTH P1 and P2 onboarding are visible in `queued_run_ids`.
            let mut both_queued = false;
            for _ in 0..40 {
                let st = coord
                    .query(
                        CapacityCoordinatorWorkflow::status,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if st.queued_run_ids.contains(&p1_run) && st.queued_run_ids.contains(&p2_onboard_run)
                {
                    both_queued = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            assert!(
                both_queued,
                "both P1 and P2 onboarding requests must enter coordinator wait queue"
            );

            // 4. Release `holder_run`: P1 MUST win the freed slot, NEVER P2 onboarding!
            coord
                .signal(
                    CapacityCoordinatorWorkflow::release_lease,
                    holder_run,
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();

            let mut p1_admitted = false;
            for _ in 0..40 {
                let st = coord
                    .query(
                        CapacityCoordinatorWorkflow::status,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if st.active_leases.contains_key(&p1_run) {
                    assert!(
                        !st.active_leases.contains_key(&p2_onboard_run),
                        "P2 onboarding dry-run MUST NOT jump ahead of queued P1 request"
                    );
                    p1_admitted = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            assert!(p1_admitted, "queued P1 request must beat P2 onboarding dry-run");

            // 5. Wait for P2 onboarding poll to time out -> MUST fail closed with
            //    `CapacityUnavailable` AND cancel its queued reservation via `release_lease`!
            let p2_res = p2_task.await.unwrap();
            assert!(
                matches!(p2_res, Err(OnboardingCapacityError::CapacityUnavailable(_))),
                "expected CapacityUnavailable on P2 timeout while P1 holds slot, got: {p2_res:?}"
            );

            let mut p2_cancelled_cleanly = false;
            for _ in 0..40 {
                let st = coord
                    .query(
                        CapacityCoordinatorWorkflow::status,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if !st.active_leases.contains_key(&p2_onboard_run)
                    && !st.queued_run_ids.contains(&p2_onboard_run)
                {
                    p2_cancelled_cleanly = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            assert!(
                p2_cancelled_cleanly,
                "timed-out onboarding lease poll MUST cancel its reservation via release_lease"
            );

            // Clean up P1 and verify zero leaked leases or waiters.
            coord
                .signal(
                    CapacityCoordinatorWorkflow::release_lease,
                    p1_run,
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            for _ in 0..40 {
                let st = coord
                    .query(
                        CapacityCoordinatorWorkflow::status,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                if st.active_leases.is_empty() && st.queued_run_ids.is_empty() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            let final_st = coord
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .unwrap();
            assert!(final_st.active_leases.is_empty());
            assert!(final_st.queued_run_ids.is_empty());

            let _ = coord
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await;
            worker_shutdown();
            let _ = worker_handle.await;
        })
        .await;
}

#[tokio::test]
async fn p4c_onboarding_dry_run_heartbeat_lifecycle_and_orphan_reaper_fencing() {
    use std::fs::FileTimes;
    use std::future::Future;
    use std::pin::Pin;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tsf_adapters::reaper::{
        ActiveRunDirEntry, CoordinatorLeaseEntry, FenceError, InceptionReservationEntry,
        ManagedContainer, ONBOARDING_HEARTBEAT_TTL_MS, ONBOARDING_WORKFLOW_ID_PREFIX,
        OrphanReaper, OrphanResourceBackend, RunWorkflowFenceStatus, StagingRefEntry,
        WorkflowStatusFence, is_onboarding_heartbeat_fresh, onboarding_heartbeat_path,
        touch_onboarding_heartbeat,
    };
    use tsf_bin::ui::onboarding_routes::{
        OnboardingDryRunExecutionInput, OnboardingDryRunExecutor,
    };
    use tsf_policy::config::{RepoConfig, RunnerPool};
    use tsf_policy::id::RunId;

    // --- Part A: Live dry-run creates heartbeat before `execute` and removes it after cleanup ---
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let (bare_repo, base_sha) = create_bare_repo_with_commit(tmp.path());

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

    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let observed_run_id = Arc::new(Mutex::new(None));
    let mut reg = RunnerBackendRegistry::new();
    reg.register(Arc::new(ControlledRunnerBackend {
        platform: mock_linux_platform(),
        capabilities: BTreeSet::from([
            RunnerCapability::new("linux").unwrap(),
            RunnerCapability::new("arm64").unwrap(),
            RunnerCapability::new("rust").unwrap(),
        ]),
        fail_with_error: false,
        launch_count: Arc::new(AtomicUsize::new(0)),
        events: None,
        admitter_check: None,
        observed_lease_held_during_execute: Arc::new(AtomicBool::new(false)),
        observed_run_id: Arc::clone(&observed_run_id),
        entered_notify: Some(Arc::clone(&entered)),
        release_notify: Some(Arc::clone(&release)),
    }));
    let exec = Arc::new(LiveDisposableOnboardingDryRunExecutor {
        remote_url_override: Some(bare_repo.display().to_string()),
        registry_override: Some(Arc::new(reg)),
        capacity_groups_override: Some(groups),
        ..Default::default()
    });
    let exec_state_dir = state_dir.clone();
    let run_task = tokio::spawn(async move {
        exec.execute_dry_run(OnboardingDryRunExecutionInput {
            owner: "mikeacjones".into(),
            repo: "heartbeat-repo".into(),
            base_sha,
            tsf_toml: v2_toml.into(),
            repo_cfg,
            pool: RunnerPool::LinuxStandard,
            timeout_minutes: 5,
            state_dir: exec_state_dir,
        })
        .await
    });

    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("dry-run must enter RunnerBackend::execute");
    let run_id = observed_run_id
        .lock()
        .unwrap()
        .expect("observed RunId in execute");
    let hb_path = onboarding_heartbeat_path(&state_dir, run_id);
    assert!(
        hb_path.exists(),
        "heartbeat marker {} MUST exist while RunnerBackend::execute is running",
        hb_path.display()
    );
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    assert!(
        is_onboarding_heartbeat_fresh(&state_dir, run_id, now_ms, ONBOARDING_HEARTBEAT_TTL_MS)
            .expect("heartbeat metadata lookup must succeed"),
        "live dry-run heartbeat marker must be fresh"
    );

    release.notify_waiters();
    let out = run_task.await.unwrap().expect("dry-run should pass");
    assert!(out.checks_passed);
    assert!(
        !hb_path.exists(),
        "heartbeat marker {} MUST be removed strictly after cleanup succeeds",
        hb_path.display()
    );

    // --- Part B: OrphanReaper preserves fresh onboarding heartbeat and reaps stale heartbeat ---
    struct AlwaysNotFoundFence;
    impl WorkflowStatusFence for AlwaysNotFoundFence {
        fn describe_run_workflow<'a>(
            &'a self,
            _workflow_id: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<RunWorkflowFenceStatus, FenceError>> + Send + 'a>>
        {
            Box::pin(async { Ok(RunWorkflowFenceStatus::NotFound) })
        }
    }

    struct OnboardingReaperMockBackend {
        containers: Vec<ManagedContainer>,
        leases: Vec<CoordinatorLeaseEntry>,
    }

    impl OrphanResourceBackend for OnboardingReaperMockBackend {
        fn current_boot_session_uuid(&self) -> Result<String, String> {
            Ok("BOOT-TEST".into())
        }
        fn process_start_time_secs(&self, _pid: i32) -> Result<Option<u64>, String> {
            Ok(None)
        }
        fn kill_process_group(&self, _pgid: i32) -> Result<(), String> {
            Ok(())
        }
        fn list_managed_docker_containers<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<ManagedContainer>, String>> + Send + 'a>>
        {
            let containers = self.containers.clone();
            Box::pin(async move { Ok(containers) })
        }
        fn remove_docker_container<'a>(
            &'a self,
            _name: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_tart_vms<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + 'a>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn remove_tart_vm<'a>(
            &'a self,
            _name: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_staging_refs<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<StagingRefEntry>, String>> + Send + 'a>>
        {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn delete_staging_ref<'a>(
            &'a self,
            _entry: &'a StagingRefEntry,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_active_run_dirs<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<ActiveRunDirEntry>, String>> + Send + 'a>>
        {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn remove_active_run_dir<'a>(
            &'a self,
            _path: &'a Path,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_coordinator_leases<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<CoordinatorLeaseEntry>, String>> + Send + 'a>>
        {
            let leases = self.leases.clone();
            Box::pin(async move { Ok(leases) })
        }
        fn release_coordinator_lease<'a>(
            &'a self,
            _run_id: RunId,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_inception_reservations<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<InceptionReservationEntry>, String>> + Send + 'a>>
        {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    let now_sys = SystemTime::now();
    let now_reap_ms = now_sys.duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;
    let old_run_ts = now_reap_ms.saturating_sub(10 * 60 * 1000);
    let live_run = RunId::from_parts(old_run_ts, 201);
    let stale_run = RunId::from_parts(old_run_ts, 202);

    let live_hb = touch_onboarding_heartbeat(&state_dir, live_run).unwrap();
    let stale_hb = touch_onboarding_heartbeat(&state_dir, stale_run).unwrap();
    // Backdate stale_run's heartbeat mtime past the 120s TTL.
    let stale_mtime = now_sys - Duration::from_secs(600);
    fs::OpenOptions::new()
        .write(true)
        .open(&stale_hb)
        .unwrap()
        .set_times(FileTimes::new().set_modified(stale_mtime))
        .unwrap();

    let live_owner = format!("{ONBOARDING_WORKFLOW_ID_PREFIX}{live_run}");
    let stale_owner = format!("{ONBOARDING_WORKFLOW_ID_PREFIX}{stale_run}");
    let backend = Arc::new(OnboardingReaperMockBackend {
        containers: vec![
            ManagedContainer {
                name: live_run.runner_name(),
                run_id: live_run,
                owner_workflow_id: Some(live_owner.clone()),
                run_kind: None,
            },
            ManagedContainer {
                name: stale_run.runner_name(),
                run_id: stale_run,
                owner_workflow_id: Some(stale_owner.clone()),
                run_kind: None,
            },
        ],
        leases: vec![
            CoordinatorLeaseEntry::new(live_run, Some(live_owner)),
            CoordinatorLeaseEntry::new(stale_run, Some(stale_owner)),
        ],
    });

    let reaper = OrphanReaper::new(Arc::new(AlwaysNotFoundFence), backend)
        .with_state_dir_onboarding_fence(&state_dir);
    let report = reaper.reconcile_at(now_reap_ms).await.unwrap();

    assert_eq!(
        report.reaped_containers,
        vec![stale_run.runner_name()],
        "OrphanReaper must reap stale onboarding container and preserve fresh heartbeat"
    );
    assert_eq!(
        report.released_leases,
        vec![stale_run],
        "OrphanReaper must release stale onboarding lease and preserve live lease"
    );
    assert!(report.skipped_running >= 1);
    assert!(live_hb.exists(), "fresh onboarding heartbeat must remain");
    assert!(
        !stale_hb.exists(),
        "stale onboarding heartbeat must be removed after reaping"
    );
}

/// Mock `RunnerBackend` whose `execute` either fails with `CleanupFailed` or blocks until
/// cancelled, AND whose `reconcile` ALWAYS fails with an error (simulating a hung Docker/Tart
/// daemon leaving a live container/VM consuming host RAM).
struct FailingCleanupAndReconcileBackend {
    platform: RunnerPlatformConfig,
    block_until_cancel: bool,
    events: Arc<Mutex<Vec<String>>>,
    entered_notify: Option<Arc<tokio::sync::Notify>>,
    reconcile_done_notify: Option<Arc<tokio::sync::Notify>>,
}

impl RunnerBackend for FailingCleanupAndReconcileBackend {
    fn platform_id(&self) -> &PlatformId {
        &self.platform.id
    }

    fn platform_config(&self) -> &RunnerPlatformConfig {
        &self.platform
    }

    fn inspect(&self) -> BoxRunnerBackendFuture<'_, RunnerCapabilities> {
        let platform = self.platform.clone();
        Box::pin(async move {
            Ok(RunnerCapabilities {
                platform_id: platform.id.clone(),
                platform_revision: "sha256:rev-fail-cleanup".into(),
                image_revision: "sha256:img-fail-cleanup".into(),
                os: "linux".into(),
                arch: "arm64".into(),
                isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                capabilities: BTreeSet::from([
                    RunnerCapability::new("linux").unwrap(),
                    RunnerCapability::new("arm64").unwrap(),
                    RunnerCapability::new("rust").unwrap(),
                ]),
                verified: true,
                diagnostics: Vec::new(),
            })
        })
    }

    fn execute(
        &self,
        plan: &AdmittedExecutionPlan,
        _workload: RunnerWorkload,
        cancel: CancellationToken,
    ) -> BoxRunnerBackendFuture<'_, ExecutionOutcome> {
        let runner_name = plan.run_id.runner_name();
        let block_until_cancel = self.block_until_cancel;
        let events = Arc::clone(&self.events);
        let entered_notify = self.entered_notify.clone();
        Box::pin(async move {
            if block_until_cancel {
                events.lock().unwrap().push("execute_blocked".into());
                if let Some(notify) = entered_notify {
                    notify.notify_one();
                }
                cancel.cancelled().await;
                return Err(RunnerError::Cancelled {
                    reason: "cancelled mid-flight".into(),
                });
            }
            if let Some(notify) = entered_notify {
                notify.notify_one();
            }
            events.lock().unwrap().push("execute_cleanup_failed".into());
            Err(RunnerError::CleanupFailed {
                runner_name,
                reason: "docker rm -f failed: daemon unresponsive".into(),
            })
        })
    }

    fn reconcile(
        &self,
        ownership: &ResourceOwnership,
    ) -> BoxRunnerBackendFuture<'_, CleanupOutcome> {
        let events = Arc::clone(&self.events);
        let runner_name = ownership
            .run_id
            .map(|r| r.runner_name())
            .unwrap_or_else(|| "unknown".into());
        let reconcile_done_notify = self.reconcile_done_notify.clone();
        Box::pin(async move {
            events.lock().unwrap().push("reconcile_err".into());
            if let Some(notify) = reconcile_done_notify {
                notify.notify_one();
            }
            Err(RunnerError::DockerCommandFailed {
                args: format!("rm -f {runner_name}"),
                stderr: "daemon still unresponsive during reconcile".into(),
            })
        })
    }
}

#[tokio::test]
async fn p4c_onboarding_dry_run_retains_capacity_lease_when_cleanup_and_reconcile_fail() {
    use tsf_bin::ui::onboarding_routes::{
        OnboardingDryRunExecutionInput, OnboardingDryRunExecutor,
    };
    use tsf_policy::capacity::CapacityBudget;
    use tsf_policy::config::{RepoConfig, RunnerPool};

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let (bare_repo, base_sha) = create_bare_repo_with_commit(tmp.path());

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
    let budget = CapacityBudget {
        capacity_groups: groups.clone(),
        ..CapacityBudget::default()
    };

    // 1. Direct execution error (`RunnerError::CleanupFailed`) + failing `backend.reconcile`:
    //    `admitter.release_lease` MUST NOT be called so capacity is NOT freed while live Runner remains!
    let events = Arc::new(Mutex::new(Vec::new()));
    let admitter = Arc::new(RecordingCapacityAdmitter::new(
        budget.clone(),
        Arc::clone(&events),
    ));
    let mut reg = RunnerBackendRegistry::new();
    reg.register(Arc::new(FailingCleanupAndReconcileBackend {
        platform: mock_linux_platform(),
        block_until_cancel: false,
        events: Arc::clone(&events),
        entered_notify: None,
        reconcile_done_notify: None,
    }));
    let exec = LiveDisposableOnboardingDryRunExecutor {
        remote_url_override: Some(bare_repo.display().to_string()),
        registry_override: Some(Arc::new(reg)),
        capacity_groups_override: Some(groups.clone()),
        capacity_admitter: Some(admitter.clone()),
        ..Default::default()
    };

    let err = exec
        .execute_dry_run(OnboardingDryRunExecutionInput {
            owner: "mikeacjones".into(),
            repo: "cleanup-fail-repo".into(),
            base_sha: base_sha.clone(),
            tsf_toml: v2_toml.into(),
            repo_cfg: repo_cfg.clone(),
            pool: RunnerPool::LinuxStandard,
            timeout_minutes: 5,
            state_dir: state_dir.clone(),
        })
        .await
        .expect_err("failed cleanup + failed reconcile MUST return Err");
    assert!(
        err.contains("cleanup failed") && err.contains("reconcile failed"),
        "expected explicit cleanup-failed error, got: {err}"
    );
    assert_eq!(
        *events.lock().unwrap(),
        vec!["acquire", "execute_cleanup_failed", "reconcile_err"],
        "admitter.release_lease MUST NOT be called when cleanup & reconcile fail!"
    );
    assert_eq!(
        admitter.inner.active_lease_count(),
        1,
        "capacity lease MUST stay held for OrphanReaper when container/VM removal fails!"
    );

    // 2. Drop guard path: dropped future mid-flight + failing `backend.reconcile`:
    //    drop guard MUST ALSO retain capacity lease rather than releasing prematurely!
    let drop_events = Arc::new(Mutex::new(Vec::new()));
    let drop_admitter = Arc::new(RecordingCapacityAdmitter::new(
        budget,
        Arc::clone(&drop_events),
    ));
    let drop_entered = Arc::new(tokio::sync::Notify::new());
    let drop_reconcile_done = Arc::new(tokio::sync::Notify::new());
    let mut drop_reg = RunnerBackendRegistry::new();
    drop_reg.register(Arc::new(FailingCleanupAndReconcileBackend {
        platform: mock_linux_platform(),
        block_until_cancel: true,
        events: Arc::clone(&drop_events),
        entered_notify: Some(Arc::clone(&drop_entered)),
        reconcile_done_notify: Some(Arc::clone(&drop_reconcile_done)),
    }));
    let drop_exec = LiveDisposableOnboardingDryRunExecutor {
        remote_url_override: Some(bare_repo.display().to_string()),
        registry_override: Some(Arc::new(drop_reg)),
        capacity_groups_override: Some(groups),
        capacity_admitter: Some(drop_admitter.clone()),
        ..Default::default()
    };
    let handle = tokio::spawn(async move {
        let _ = drop_exec
            .execute_dry_run(OnboardingDryRunExecutionInput {
                owner: "mikeacjones".into(),
                repo: "cleanup-fail-drop".into(),
                base_sha,
                tsf_toml: v2_toml.into(),
                repo_cfg,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: 5,
                state_dir,
            })
            .await;
    });
    tokio::time::timeout(Duration::from_secs(5), drop_entered.notified())
        .await
        .expect("drop test must enter execute");
    handle.abort();
    let _ = handle.await;
    tokio::time::timeout(Duration::from_secs(5), drop_reconcile_done.notified())
        .await
        .expect("drop guard must attempt backend.reconcile");
    // Give any erroneous release_lease a chance to run before asserting it never ran.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        *drop_events.lock().unwrap(),
        vec!["acquire", "execute_blocked", "reconcile_err"],
        "drop guard MUST NOT call release_lease when reconcile fails!"
    );
    assert_eq!(
        drop_admitter.inner.active_lease_count(),
        1,
        "drop guard MUST retain capacity lease when reconcile fails!"
    );
}

#[tokio::test]
async fn p4c_r3_p1_1_and_p1_2_reconcile_outcome_errors_reaper_removal_failure_and_heartbeat_fail_closed()
{
    use std::future::Future;
    use std::pin::Pin;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tsf_adapters::reaper::{
        ActiveRunDirEntry, CoordinatorLeaseEntry, FenceError, InceptionReservationEntry,
        ManagedContainer, ONBOARDING_HEARTBEAT_TTL_MS, ONBOARDING_WORKFLOW_ID_PREFIX,
        OrphanReaper, OrphanResourceBackend, RunWorkflowFenceStatus, StagingRefEntry,
        WorkflowStatusFence, is_onboarding_heartbeat_fresh, onboarding_heartbeat_path,
    };
    use tsf_adapters::runner_backend::CleanupOutcome;
    use tsf_bin::ui::onboarding_routes::{
        OnboardingDryRunExecutionInput, OnboardingDryRunExecutor,
    };
    use tsf_policy::capacity::CapacityBudget;
    use tsf_policy::config::{RepoConfig, RunnerPool};
    use tsf_policy::id::RunId;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let (bare_repo, base_sha) = create_bare_repo_with_commit(tmp.path());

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
    let budget = CapacityBudget {
        capacity_groups: groups.clone(),
        ..CapacityBudget::default()
    };

    // --- P1-1a: `reconcile` returning `Ok(CleanupOutcome { errors: vec!["rm failed"], .. })`
    //     MUST be treated as FAILED and MUST NOT release the onboarding capacity lease! ---
    struct ReconcileOutcomeErrorsBackend {
        platform: RunnerPlatformConfig,
        events: Arc<Mutex<Vec<String>>>,
        launch_count: Arc<AtomicUsize>,
    }

    impl RunnerBackend for ReconcileOutcomeErrorsBackend {
        fn platform_id(&self) -> &PlatformId {
            &self.platform.id
        }
        fn platform_config(&self) -> &RunnerPlatformConfig {
            &self.platform
        }
        fn inspect(&self) -> BoxRunnerBackendFuture<'_, RunnerCapabilities> {
            let platform = self.platform.clone();
            Box::pin(async move {
                Ok(RunnerCapabilities {
                    platform_id: platform.id,
                    platform_revision: "rev-outcome-err".into(),
                    image_revision: "sha256:outcome-err".into(),
                    os: "linux".into(),
                    arch: "arm64".into(),
                    isolation: platform.isolation,
                    capabilities: BTreeSet::from([
                        RunnerCapability::new("linux").unwrap(),
                        RunnerCapability::new("arm64").unwrap(),
                        RunnerCapability::new("rust").unwrap(),
                    ]),
                    verified: true,
                    diagnostics: Vec::new(),
                })
            })
        }
        fn execute(
            &self,
            plan: &AdmittedExecutionPlan,
            _workload: RunnerWorkload,
            _cancel: CancellationToken,
        ) -> BoxRunnerBackendFuture<'_, ExecutionOutcome> {
            self.launch_count.fetch_add(1, Ordering::SeqCst);
            self.events
                .lock()
                .unwrap()
                .push("execute_cleanup_failed".into());
            let runner_name = plan.run_id.runner_name();
            Box::pin(async move {
                Err(RunnerError::CleanupFailed {
                    runner_name,
                    reason: "docker rm exited 1".into(),
                })
            })
        }
        fn reconcile(
            &self,
            ownership: &ResourceOwnership,
        ) -> BoxRunnerBackendFuture<'_, CleanupOutcome> {
            self.events
                .lock()
                .unwrap()
                .push("reconcile_ok_with_errors".into());
            let runner_name = ownership
                .run_id
                .map(|r| r.runner_name())
                .unwrap_or_else(|| "tsf-run-unknown".into());
            Box::pin(async move {
                Ok(CleanupOutcome {
                    removed_resources: Vec::new(),
                    skipped_active_resources: Vec::new(),
                    errors: vec![format!("{runner_name}: rm failed (device busy)")],
                })
            })
        }
    }

    let events = Arc::new(Mutex::new(Vec::new()));
    let admitter = Arc::new(RecordingCapacityAdmitter::new(
        budget.clone(),
        Arc::clone(&events),
    ));
    let launch_count = Arc::new(AtomicUsize::new(0));
    let mut reg = RunnerBackendRegistry::new();
    reg.register(Arc::new(ReconcileOutcomeErrorsBackend {
        platform: mock_linux_platform(),
        events: Arc::clone(&events),
        launch_count: Arc::clone(&launch_count),
    }));
    let exec = LiveDisposableOnboardingDryRunExecutor {
        remote_url_override: Some(bare_repo.display().to_string()),
        registry_override: Some(Arc::new(reg)),
        capacity_groups_override: Some(groups.clone()),
        capacity_admitter: Some(admitter.clone()),
        ..Default::default()
    };

    let err = exec
        .execute_dry_run(OnboardingDryRunExecutionInput {
            owner: "mikeacjones".into(),
            repo: "reconcile-outcome-err".into(),
            base_sha: base_sha.clone(),
            tsf_toml: v2_toml.into(),
            repo_cfg: repo_cfg.clone(),
            pool: RunnerPool::LinuxStandard,
            timeout_minutes: 5,
            state_dir: state_dir.clone(),
        })
        .await
        .expect_err("Ok(CleanupOutcome { errors: non-empty }) MUST fail closed");
    assert!(
        err.contains("cleanup errors") || err.contains("rm failed"),
        "expected cleanup error detail, got: {err}"
    );
    assert_eq!(
        *events.lock().unwrap(),
        vec![
            "acquire",
            "execute_cleanup_failed",
            "reconcile_ok_with_errors"
        ],
        "release_lease MUST NOT be called when CleanupOutcome.errors is non-empty!"
    );
    assert_eq!(
        admitter.inner.active_lease_count(),
        1,
        "capacity lease MUST stay held when reconcile returns CleanupOutcome with errors!"
    );

    // --- P1-2b: Initial heartbeat creation failure MUST fail closed BEFORE launching Runner
    //     and MUST release the unused capacity lease! ---
    let bad_state_dir = tmp.path().join("bad-state");
    fs::create_dir_all(&bad_state_dir).unwrap();
    // Create a regular file at `<bad_state_dir>/active-runs` so `touch_onboarding_heartbeat` fails!
    fs::write(bad_state_dir.join("active-runs"), b"not-a-directory").unwrap();
    let hb_fail_events = Arc::new(Mutex::new(Vec::new()));
    let hb_fail_admitter = Arc::new(RecordingCapacityAdmitter::new(
        budget,
        Arc::clone(&hb_fail_events),
    ));
    let hb_fail_launches = Arc::new(AtomicUsize::new(0));
    let mut hb_reg = RunnerBackendRegistry::new();
    hb_reg.register(Arc::new(ReconcileOutcomeErrorsBackend {
        platform: mock_linux_platform(),
        events: Arc::clone(&hb_fail_events),
        launch_count: Arc::clone(&hb_fail_launches),
    }));
    let hb_exec = LiveDisposableOnboardingDryRunExecutor {
        remote_url_override: Some(bare_repo.display().to_string()),
        registry_override: Some(Arc::new(hb_reg)),
        capacity_groups_override: Some(groups),
        capacity_admitter: Some(hb_fail_admitter.clone()),
        ..Default::default()
    };
    let hb_err = hb_exec
        .execute_dry_run(OnboardingDryRunExecutionInput {
            owner: "mikeacjones".into(),
            repo: "hb-create-fail".into(),
            base_sha,
            tsf_toml: v2_toml.into(),
            repo_cfg,
            pool: RunnerPool::LinuxStandard,
            timeout_minutes: 5,
            state_dir: bad_state_dir,
        })
        .await
        .expect_err("initial heartbeat write failure MUST fail closed");
    assert!(
        hb_err.contains("heartbeat"),
        "expected heartbeat error detail, got: {hb_err}"
    );
    assert_eq!(
        hb_fail_launches.load(Ordering::SeqCst),
        0,
        "RunnerBackend::execute MUST NOT launch when initial heartbeat creation fails!"
    );
    assert_eq!(
        hb_fail_admitter.inner.active_lease_count(),
        0,
        "unused capacity lease MUST be released when initial heartbeat creation fails!"
    );

    // --- P1-1b & P1-2a: OrphanReaper MUST NOT release coordinator lease when container/VM removal
    //     fails AND MUST treat non-NotFound heartbeat filesystem errors fail-closed as ALIVE! ---
    struct AlwaysNotFoundFence;
    impl WorkflowStatusFence for AlwaysNotFoundFence {
        fn describe_run_workflow<'a>(
            &'a self,
            _workflow_id: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<RunWorkflowFenceStatus, FenceError>> + Send + 'a>>
        {
            Box::pin(async { Ok(RunWorkflowFenceStatus::NotFound) })
        }
    }

    struct FailingRemovalReaperBackend {
        containers: Vec<ManagedContainer>,
        tart_vms: Vec<String>,
        leases: Vec<CoordinatorLeaseEntry>,
        fail_docker_name: String,
        fail_tart_name: String,
    }

    impl OrphanResourceBackend for FailingRemovalReaperBackend {
        fn current_boot_session_uuid(&self) -> Result<String, String> {
            Ok("BOOT-TEST".into())
        }
        fn process_start_time_secs(&self, _pid: i32) -> Result<Option<u64>, String> {
            Ok(None)
        }
        fn kill_process_group(&self, _pgid: i32) -> Result<(), String> {
            Ok(())
        }
        fn list_managed_docker_containers<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<ManagedContainer>, String>> + Send + 'a>>
        {
            let c = self.containers.clone();
            Box::pin(async move { Ok(c) })
        }
        fn remove_docker_container<'a>(
            &'a self,
            name: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            let should_fail = name == self.fail_docker_name;
            Box::pin(async move {
                if should_fail {
                    Err("docker rm failed: busy".into())
                } else {
                    Ok(())
                }
            })
        }
        fn list_tart_vms<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + 'a>> {
            let vms = self.tart_vms.clone();
            Box::pin(async move { Ok(vms) })
        }
        fn remove_tart_vm<'a>(
            &'a self,
            name: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            let should_fail = name == self.fail_tart_name;
            Box::pin(async move {
                if should_fail {
                    Err("tart delete failed: locked".into())
                } else {
                    Ok(())
                }
            })
        }
        fn list_staging_refs<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<StagingRefEntry>, String>> + Send + 'a>>
        {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn delete_staging_ref<'a>(
            &'a self,
            _entry: &'a StagingRefEntry,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_active_run_dirs<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<ActiveRunDirEntry>, String>> + Send + 'a>>
        {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn remove_active_run_dir<'a>(
            &'a self,
            _path: &'a Path,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_coordinator_leases<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<CoordinatorLeaseEntry>, String>> + Send + 'a>>
        {
            let l = self.leases.clone();
            Box::pin(async move { Ok(l) })
        }
        fn release_coordinator_lease<'a>(
            &'a self,
            _run_id: RunId,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_inception_reservations<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<InceptionReservationEntry>, String>> + Send + 'a>>
        {
            Box::pin(async { Ok(Vec::new()) })
        }
    }

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let old_ts = now_ms.saturating_sub(10 * 60 * 1000);
    let docker_fail_run = RunId::from_parts(old_ts, 401);
    let tart_fail_run = RunId::from_parts(old_ts, 402);
    let hb_io_err_run = RunId::from_parts(old_ts, 403);
    let ok_reap_run = RunId::from_parts(old_ts, 404);

    // Create a directory at `hb_io_err_run`'s heartbeat path -> non-NotFound filesystem error!
    let corrupt_hb_path = onboarding_heartbeat_path(&state_dir, hb_io_err_run);
    fs::create_dir_all(&corrupt_hb_path).unwrap();
    assert!(
        is_onboarding_heartbeat_fresh(&state_dir, hb_io_err_run, now_ms, ONBOARDING_HEARTBEAT_TTL_MS)
            .is_err(),
        "non-regular-file heartbeat path MUST return Err from is_onboarding_heartbeat_fresh"
    );
    assert!(
        !is_onboarding_heartbeat_fresh(&state_dir, ok_reap_run, now_ms, ONBOARDING_HEARTBEAT_TTL_MS)
            .unwrap(),
        "genuinely missing heartbeat (NotFound) MUST return Ok(false)"
    );

    let hb_err_owner = format!("{ONBOARDING_WORKFLOW_ID_PREFIX}{hb_io_err_run}");
    let reaper_backend = Arc::new(FailingRemovalReaperBackend {
        containers: vec![
            ManagedContainer {
                name: docker_fail_run.runner_name(),
                run_id: docker_fail_run,
                owner_workflow_id: None,
                run_kind: None,
            },
            ManagedContainer {
                name: hb_io_err_run.runner_name(),
                run_id: hb_io_err_run,
                owner_workflow_id: Some(hb_err_owner.clone()),
                run_kind: None,
            },
            ManagedContainer {
                name: ok_reap_run.runner_name(),
                run_id: ok_reap_run,
                owner_workflow_id: None,
                run_kind: None,
            },
        ],
        tart_vms: vec![tart_fail_run.runner_name()],
        leases: vec![
            CoordinatorLeaseEntry::new(docker_fail_run, None),
            CoordinatorLeaseEntry::new(tart_fail_run, None),
            CoordinatorLeaseEntry::new(hb_io_err_run, Some(hb_err_owner)),
            CoordinatorLeaseEntry::new(ok_reap_run, None),
        ],
        fail_docker_name: docker_fail_run.runner_name(),
        fail_tart_name: tart_fail_run.runner_name(),
    });

    let reaper = OrphanReaper::new(Arc::new(AlwaysNotFoundFence), reaper_backend)
        .with_state_dir_onboarding_fence(&state_dir);
    let report = reaper.reconcile_at(now_ms).await.unwrap();

    assert_eq!(
        report.reaped_containers,
        vec![ok_reap_run.runner_name()],
        "only clean orphan container should be reaped; hb_io_err_run must fail closed as alive"
    );
    assert!(
        report.reaped_tart_vms.is_empty(),
        "failed Tart VM removal must not appear in reaped_tart_vms"
    );
    assert_eq!(
        report.released_leases,
        vec![ok_reap_run],
        "coordinator leases for failed Docker/Tart removals and heartbeat I/O errors MUST NOT be released!"
    );
    assert!(
        report.skipped_running >= 1,
        "non-NotFound heartbeat I/O error MUST be treated fail-closed as alive (skipped_running)"
    );
}

/// R4 P1-2 & P2-1 regression:
/// 1. When periodic onboarding dry-run heartbeat renewal fails (`touch_onboarding_heartbeat`
///    returns `Err` mid-flight), `execute_admitted_with_deadline_and_reconcile` MUST immediately
///    cancel the running `RunnerBackend::execute`, invoke `backend.reconcile(&ownership)`,
///    release the capacity lease after confirmed cleanup, and return a clear failure BEFORE the
///    120s heartbeat TTL can expire!
#[tokio::test]
async fn p4c_r4_p1_2_heartbeat_renewal_failure_triggers_immediate_cancel_and_reconcile() {
    use tsf_adapters::runner_backend::{
        BoxRunnerBackendFuture, CleanupOutcome, StepExecutionRecord,
    };
    use tsf_policy::execution_plan::RunnerCapabilities;
    use tsf_bin::ui::onboarding_routes::{
        LocalCapacityAdmissionGuard, OnboardingCapacityAdmitter, OnboardingDryRunExecutionInput,
        OnboardingDryRunExecutor,
    };
    use tsf_policy::capacity::CapacityBudget;
    use tsf_policy::config::{RepoConfig, RunnerPool};

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let (bare_repo, base_sha) = create_bare_repo_with_commit(tmp.path());

    let tsf_toml = r#"version = 2

[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15

[[check_groups]]
name = "unit"
checks = [{ name = "long-check", tier = "hermetic", cmd = "sleep 30" }]
"#;
    let repo_cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();

    struct CorruptHeartbeatMidRunBackend {
        platform: RunnerPlatformConfig,
        state_dir: PathBuf,
        cancelled_seen: Arc<AtomicBool>,
        reconcile_calls: Arc<AtomicUsize>,
    }

    impl RunnerBackend for CorruptHeartbeatMidRunBackend {
        fn platform_id(&self) -> &PlatformId {
            &self.platform.id
        }

        fn platform_config(&self) -> &RunnerPlatformConfig {
            &self.platform
        }

        fn inspect(&self) -> BoxRunnerBackendFuture<'_, RunnerCapabilities> {
            let platform = self.platform.clone();
            Box::pin(async move {
                Ok(RunnerCapabilities {
                    platform_id: platform.id,
                    platform_revision: "rev-hb-fail-1".into(),
                    image_revision: "sha256:hb-fail-1".into(),
                    os: "linux".into(),
                    arch: "arm64".into(),
                    isolation: platform.isolation,
                    capabilities: BTreeSet::from([
                        RunnerCapability::new("linux").unwrap(),
                        RunnerCapability::new("arm64").unwrap(),
                        RunnerCapability::new("rust").unwrap(),
                    ]),
                    verified: true,
                    diagnostics: Vec::new(),
                })
            })
        }

        fn execute(
            &self,
            admitted: &AdmittedExecutionPlan,
            _workload: RunnerWorkload,
            cancel: CancellationToken,
        ) -> BoxRunnerBackendFuture<'_, ExecutionOutcome> {
            let run_id = admitted.run_id;
            let platform_id = self.platform.id.clone();
            Box::pin(async move {
                // Replace the active run's heartbeat file with a directory so the very next
                // periodic `touch_onboarding_heartbeat` call fails with EISDIR!
                let hb_path =
                    tsf_adapters::reaper::onboarding_heartbeat_path(&self.state_dir, run_id);
                assert!(
                    hb_path.is_file(),
                    "initial onboarding heartbeat file must exist before RunnerBackend::execute starts"
                );
                fs::remove_file(&hb_path).unwrap();
                fs::create_dir_all(&hb_path).unwrap();

                tokio::select! {
                    _ = cancel.cancelled() => {
                        self.cancelled_seen.store(true, Ordering::SeqCst);
                        Err(RunnerError::Cancelled {
                            reason: "cancelled by heartbeat renewal failure".into(),
                        })
                    }
                    _ = tokio::time::sleep(Duration::from_secs(30)) => {
                        Ok(ExecutionOutcome {
                            platform_id,
                            platform_revision: "rev-hb-fail-1".into(),
                            image_revision: "sha256:hb-fail-1".into(),
                            run_id,
                            passed: true,
                            exit_code: Some(0),
                            oom_killed: false,
                            combined_output: "unexpectedly ran to completion".into(),
                            steps: vec![StepExecutionRecord {
                                name: "long-check".into(),
                                phase: "check".into(),
                                exit_code: Some(0),
                                passed: true,
                                output: "ok".into(),
                            }],
                            failure_artifacts: Vec::new(),
                            extracted_files: Vec::new(),
                            duration_ms: 30_000,
                        })
                    }
                }
            })
        }

        fn reconcile(
            &self,
            _ownership: &ResourceOwnership,
        ) -> BoxRunnerBackendFuture<'_, CleanupOutcome> {
            Box::pin(async move {
                self.reconcile_calls.fetch_add(1, Ordering::SeqCst);
                Ok(CleanupOutcome::default())
            })
        }
    }

    let cancelled_seen = Arc::new(AtomicBool::new(false));
    let reconcile_calls = Arc::new(AtomicUsize::new(0));
    let backend = Arc::new(CorruptHeartbeatMidRunBackend {
        platform: mock_linux_platform(),
        state_dir: state_dir.clone(),
        cancelled_seen: Arc::clone(&cancelled_seen),
        reconcile_calls: Arc::clone(&reconcile_calls),
    });

    let mut reg = RunnerBackendRegistry::new();
    reg.register(backend);
    let mut cap_groups = BTreeMap::new();
    cap_groups.insert(
        "studio-linux".to_string(),
        CapacityGroupBudget {
            memory_mib: 32_768,
            max_concurrent_runs: 4,
            is_macos_guest: false,
        },
    );
    let admitter = Arc::new(LocalCapacityAdmissionGuard::new(CapacityBudget {
        capacity_groups: cap_groups.clone(),
        ..CapacityBudget::default()
    }));

    let exec = LiveDisposableOnboardingDryRunExecutor {
        remote_url_override: Some(bare_repo.display().to_string()),
        registry_override: Some(Arc::new(reg)),
        capacity_groups_override: Some(cap_groups),
        capacity_admitter: Some(Arc::clone(&admitter) as Arc<dyn OnboardingCapacityAdmitter>),
        heartbeat_refresh_interval: Some(Duration::from_millis(25)),
        ..Default::default()
    };

    let started = std::time::Instant::now();
    let err = exec
        .execute_dry_run(OnboardingDryRunExecutionInput {
            state_dir: state_dir.clone(),
            owner: "mikeacjones".into(),
            repo: "hb-renew-fail".into(),
            base_sha,
            tsf_toml: tsf_toml.into(),
            repo_cfg,
            pool: RunnerPool::LinuxStandard,
            timeout_minutes: 5,
        })
        .await
        .expect_err("periodic heartbeat renewal failure MUST abort dry-run with error");

    assert!(
        started.elapsed() < Duration::from_secs(5),
        "Runner MUST be cancelled immediately upon heartbeat renewal failure, took {:?}",
        started.elapsed()
    );
    assert!(
        cancelled_seen.load(Ordering::SeqCst),
        "heartbeat renewal failure MUST cancel the running RunnerBackend::execute token"
    );
    assert_eq!(
        reconcile_calls.load(Ordering::SeqCst),
        1,
        "heartbeat renewal failure MUST trigger RunnerBackend::reconcile cleanup"
    );
    assert!(
        err.contains("refresh onboarding dry-run heartbeat"),
        "error must explain heartbeat renewal failure, got: {err}"
    );
    assert_eq!(
        admitter.active_lease_count(),
        0,
        "capacity lease MUST be released cleanly after confirmed reconcile"
    );
}
