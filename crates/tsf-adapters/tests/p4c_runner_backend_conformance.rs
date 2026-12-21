//! Phase 4 / P4C (`#130`) Shared `RunnerBackend` Conformance Suite & Live OrbStack Web Runner
//! Cold-Cache Verification (`Rust` + `Node 22` + offline headless `Playwright Chromium`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use tempfile::TempDir;
use tsf_adapters::host_checks::{CheckStatus, DEFAULT_SOFTNET_PATH, check_softnet_suid};
use tsf_adapters::runner::RunnerError;
use tsf_adapters::runner_backend::{
    AdmittedExecutionPlan, CancellationToken, CheckGroupWorkload, ContainerMount,
    DockerRunnerBackend, GuestFileExtractRequest, GuestFileInjection, HookExecutionResult,
    OnboardingDryRunWorkload, ResourceOwnership, RunnerBackend, RunnerBackendRegistry,
    RunnerExecutionHook, RunnerWorkload, TartMacosRunnerBackend, WorkloadExecutionOptions,
};
use tsf_adapters::tart_runner::{TartRunner, TartRunnerConfig};
use tsf_policy::capacity::CapacityGroupBudget;
use tsf_policy::config::{
    CheckStepConfig, CheckTier, ResourceTier, RunnerAdapterKind, RunnerArch, RunnerOs,
    RunnerPlatformConfig,
};
use tsf_policy::execution_plan::{
    CapacityGroupId, PlatformId, RunnerCapability, RunnerIsolationProfile,
    RunnerPlatformDescriptor, RunnerRequirements, resolve_execution_plan,
};
use tsf_policy::id::RunId;

fn write_executable(path: &Path, script: &str) {
    fs::write(path, script).expect("write executable script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
}

fn make_run_id(seq: u128) -> RunId {
    RunId::from_parts(1_767_000_000_000 + seq as u64, seq)
}

/// Shared conformance suite exercised identically against BOTH `DockerRunnerBackend` AND
/// `TartMacosRunnerBackend` (Spec §3.3, ADR-0021).
async fn run_runner_backend_conformance_suite<FSeed, FExists>(
    backend: &dyn RunnerBackend,
    groups: &BTreeMap<String, CapacityGroupBudget>,
    req: &RunnerRequirements,
    seed_orphan_and_active: FSeed,
    resource_exists: FExists,
) where
    FSeed: Fn(RunId, RunId),
    FExists: Fn(RunId) -> bool,
{
    let cfg = backend.platform_config();

    // 1. `inspect()` returns verified capabilities with deterministic revisions.
    let caps1 = backend.inspect().await.expect("inspect #1 succeeds");
    let caps2 = backend.inspect().await.expect("inspect #2 succeeds");
    assert!(
        caps1.verified,
        "expected verified platform '{}', diagnostics={:?}",
        cfg.id, caps1.diagnostics
    );
    assert_eq!(caps1.platform_id, cfg.id);
    assert_eq!(caps1.platform_revision, caps2.platform_revision);
    assert_eq!(caps1.image_revision, caps2.image_revision);
    assert!(!caps1.platform_revision.is_empty());
    assert!(!caps1.image_revision.is_empty());
    assert_eq!(caps1.os, cfg.os.as_str());
    assert_eq!(caps1.arch, cfg.arch.as_str());
    assert_eq!(caps1.isolation, cfg.isolation);
    for needed in &req.requires {
        assert!(
            caps1.capabilities.contains(needed),
            "inspected platform '{}' missing capability '{needed}'",
            cfg.id
        );
    }

    // 2. Pure `resolve_execution_plan` + `execute()` runs prep_commands + checks & destroys Runner.
    let descriptor = RunnerPlatformDescriptor {
        id: caps1.platform_id.clone(),
        adapter: cfg.adapter.as_str().to_string(),
        capacity_group: CapacityGroupId(cfg.capacity_group.clone()),
        os: caps1.os.clone(),
        arch: caps1.arch.clone(),
        isolation: caps1.isolation,
        capabilities: caps1.capabilities.clone(),
        platform_revision: caps1.platform_revision.clone(),
        image_revision: caps1.image_revision.clone(),
        verified: caps1.verified,
    };
    let resolved = resolve_execution_plan(req, &[descriptor], groups, 35, None)
        .expect("resolve_execution_plan succeeds");
    assert_eq!(resolved.platform_id, cfg.id);

    let pass_run_id = make_run_id(101);
    let admitted = AdmittedExecutionPlan {
        run_id: pass_run_id,
        workitem_id: Some("workitem/demo/repo/pr/1".into()),
        owner_workflow_id: Some(format!("run/{pass_run_id}")),
        plan: resolved.clone(),
    };
    let mut workload = CheckGroupWorkload::new(
        "conformance-group",
        vec![CheckStepConfig {
            name: "verify-prep".into(),
            tier: CheckTier::Hermetic,
            cmd: "cat prep-marker.txt && echo check-ok".into(),
        }],
    );
    workload.prep_commands = vec!["echo prep-ready > prep-marker.txt".into()];

    let outcome = backend
        .execute(&admitted, RunnerWorkload::CheckGroup(workload), CancellationToken::new())
        .await
        .expect("conformance execute succeeds");
    assert!(outcome.passed, "expected pass, output={}", outcome.combined_output);
    assert_eq!(outcome.exit_code, Some(0));
    assert_eq!(outcome.steps.len(), 2);
    assert_eq!(outcome.steps[0].phase, "prep");
    assert_eq!(outcome.steps[1].phase, "check");
    assert!(outcome.combined_output.contains("prep-ready"));
    assert!(outcome.combined_output.contains("check-ok"));
    assert_eq!(outcome.platform_revision, resolved.platform_revision);
    assert_eq!(outcome.image_revision, resolved.image_revision);
    assert!(
        !resource_exists(pass_run_id),
        "disposable runner for {pass_run_id} must be destroyed after execute()"
    );

    // 3. Stale `platform_revision` fails closed BEFORE launching any Runner.
    let stale_plat_run = make_run_id(102);
    let mut stale_plat_admitted = admitted.clone();
    stale_plat_admitted.run_id = stale_plat_run;
    stale_plat_admitted.plan.platform_revision = "sha256:stale-platform-revision".into();
    let err = backend
        .execute(
            &stale_plat_admitted,
            RunnerWorkload::CheckGroup(CheckGroupWorkload::new(
                "stale-plat",
                vec![CheckStepConfig {
                    name: "never-runs".into(),
                    tier: CheckTier::Hermetic,
                    cmd: "echo should-not-run".into(),
                }],
            )),
            CancellationToken::new(),
        )
        .await
        .expect_err("stale platform_revision must fail closed");
    match err {
        RunnerError::StaleExecutionPlan {
            expected_platform_rev,
            live_platform_rev,
            ..
        } => {
            assert_eq!(expected_platform_rev, "sha256:stale-platform-revision");
            assert_eq!(live_platform_rev, resolved.platform_revision);
        }
        other => panic!("expected RunnerError::StaleExecutionPlan, got {other:?}"),
    }
    assert!(
        !resource_exists(stale_plat_run),
        "stale platform plan must never launch a Runner"
    );

    // 4. Stale `image_revision` fails closed BEFORE launching any Runner.
    let stale_img_run = make_run_id(103);
    let mut stale_img_admitted = admitted.clone();
    stale_img_admitted.run_id = stale_img_run;
    stale_img_admitted.plan.image_revision = "sha256:stale-image-digest".into();
    let err = backend
        .execute(
            &stale_img_admitted,
            RunnerWorkload::CheckGroup(CheckGroupWorkload::new(
                "stale-img",
                vec![CheckStepConfig {
                    name: "never-runs".into(),
                    tier: CheckTier::Hermetic,
                    cmd: "echo should-not-run".into(),
                }],
            )),
            CancellationToken::new(),
        )
        .await
        .expect_err("stale image_revision must fail closed");
    match err {
        RunnerError::StaleExecutionPlan {
            expected_image_rev,
            live_image_rev,
            ..
        } => {
            assert_eq!(expected_image_rev, "sha256:stale-image-digest");
            assert_eq!(live_image_rev, resolved.image_revision);
        }
        other => panic!("expected RunnerError::StaleExecutionPlan, got {other:?}"),
    }
    assert!(
        !resource_exists(stale_img_run),
        "stale image plan must never launch a Runner"
    );

    // 5. Cancellation mid-flight returns `RunnerError::Cancelled` and destroys disposable Runner.
    let cancel_run_id = make_run_id(104);
    let mut cancel_admitted = admitted.clone();
    cancel_admitted.run_id = cancel_run_id;
    let cancel = CancellationToken::new();
    let cancel_trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        cancel_trigger.cancel();
    });
    let cancel_err = backend
        .execute(
            &cancel_admitted,
            RunnerWorkload::CheckGroup(CheckGroupWorkload::new(
                "cancel-test",
                vec![CheckStepConfig {
                    name: "slow-step".into(),
                    tier: CheckTier::Hermetic,
                    cmd: "sleep 15".into(),
                }],
            )),
            cancel,
        )
        .await
        .expect_err("cancelled execution must return Err");
    assert!(
        matches!(cancel_err, RunnerError::Cancelled { .. }),
        "expected RunnerError::Cancelled, got {cancel_err:?}"
    );
    assert!(
        !resource_exists(cancel_run_id),
        "cancelled Runner {cancel_run_id} must be destroyed"
    );

    // 6. `reconcile()` reaps orphaned Runners while preserving active runs in `active_run_ids`.
    let orphan_run = make_run_id(201);
    let active_run = make_run_id(202);
    seed_orphan_and_active(orphan_run, active_run);
    assert!(resource_exists(orphan_run));
    assert!(resource_exists(active_run));

    let cleanup = backend
        .reconcile(&ResourceOwnership {
            run_id: None,
            workitem_id: None,
            owner_workflow_id: None,
            active_run_ids: BTreeSet::from([active_run]),
        })
        .await
        .expect("reconcile succeeds");
    assert!(
        cleanup.errors.is_empty(),
        "reconcile errors: {:?}",
        cleanup.errors
    );
    assert!(
        cleanup.removed_resources.contains(&orphan_run.runner_name()),
        "expected orphan {} removed, got {:?}",
        orphan_run.runner_name(),
        cleanup.removed_resources
    );
    assert!(
        cleanup
            .skipped_active_resources
            .contains(&active_run.runner_name()),
        "expected active {} preserved, got {:?}",
        active_run.runner_name(),
        cleanup.skipped_active_resources
    );
    assert!(!resource_exists(orphan_run));
    assert!(resource_exists(active_run));
}

fn create_fake_docker_script(state_dir: &Path) -> PathBuf {
    let containers_dir = state_dir.join("containers");
    let workspaces_dir = state_dir.join("workspaces");
    fs::create_dir_all(&containers_dir).unwrap();
    fs::create_dir_all(&workspaces_dir).unwrap();

    let script_path = state_dir.join("fake-docker.sh");
    let script = format!(
        r#"#!/bin/sh
set -eu
STATE_DIR='{state}'
CONTAINERS="$STATE_DIR/containers"
WORKSPACES="$STATE_DIR/workspaces"
mkdir -p "$CONTAINERS" "$WORKSPACES"

case "${{1:-}}" in
  image)
    # docker image inspect --format ... <image>
    IMG=""
    for a in "$@"; do IMG="$a"; done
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
    MEM_FLAG=""
    SWAP_FLAG=""
    CPUS_FLAG=""
    MOUNTS=""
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
        -v) MOUNTS="$MOUNTS $2"; shift 2 ;;
        --entrypoint|-u|-e|--tmpfs|--network) shift 2 ;;
        --memory=*) MEM_FLAG="$1"; shift ;;
        --memory-swap=*) SWAP_FLAG="$1"; shift ;;
        --cpus=*) CPUS_FLAG="$1"; shift ;;
        --pid=*|--net=*|--pids-limit=*) shift ;;
        -c)
          # Tool probe: docker run --rm --entrypoint sh <image> -c <script>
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
      # Egress guard inspect output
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
      printf 'name=%s img=%s mem=%s swap=%s cpus=%s mounts=%s\n' "$NAME" "$IMG" "$MEM_FLAG" "$SWAP_FLAG" "$CPUS_FLAG" "$MOUNTS" >> "$STATE_DIR/docker-run-args.log"
      mkdir -p "$WORKSPACES/$NAME"
    fi
    exit 0
    ;;
  exec)
    shift
    while [ "$#" -gt 0 ]; do
      case "$1" in
        -i) shift ;;
        -u|-w|-e) shift 2 ;;
        *) break ;;
      esac
    done
    CNAME="$1"
    shift
    # Remaining args: sh -c <script> or sh -ec <script>
    SH_BIN="$1"; SH_FLAG="$2"; SCRIPT="$3"
    WS="$WORKSPACES/$CNAME"
    mkdir -p "$WS"
    # Rewrite /workspace references for artifact reads
    SCRIPT_ADJ=$(printf '%s' "$SCRIPT" | sed "s|/workspace|$WS|g")
    cd "$WS"
    exec "$SH_BIN" "$SH_FLAG" "$SCRIPT_ADJ"
    ;;
  inspect)
    printf 'false 0\n'
    exit 0
    ;;
  ps)
    for f in "$CONTAINERS"/*; do
      [ -f "$f" ] && cat "$f"
    done
    exit 0
    ;;
  rm)
    shift
    while [ "$#" -gt 0 ]; do
      case "$1" in
        -f) shift ;;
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
    echo "unexpected fake docker command: $*" >&2
    exit 1
    ;;
esac
"#,
        state = state_dir.display()
    );
    write_executable(&script_path, &script);
    script_path
}

fn create_fake_tart_script(state_dir: &Path, base_image: &str) -> PathBuf {
    let vms_dir = state_dir.join("vms");
    let workspaces_dir = state_dir.join("workspaces");
    fs::create_dir_all(&vms_dir).unwrap();
    fs::create_dir_all(&workspaces_dir).unwrap();
    fs::write(vms_dir.join(base_image), "sha256:9999999999999999999999999999999999999999999999999999999999999999\n").unwrap();

    let script_path = state_dir.join("fake-tart.sh");
    let script = format!(
        r#"#!/bin/sh
set -eu
STATE_DIR='{state}'
VMS="$STATE_DIR/vms"
WORKSPACES="$STATE_DIR/workspaces"
mkdir -p "$VMS" "$WORKSPACES"

case "${{1:-}}" in
  get)
    VM="$2"
    if [ -f "$VMS/$VM.json" ]; then
      cat "$VMS/$VM.json"
      exit 0
    fi
    if [ -f "$VMS/$VM" ]; then
      printf '{{"OS":"darwin","Arch":"arm64","CPU":6,"Memory":24576,"Disk":100,"DiskFormat":"asif","State":"stopped","Running":false}}\n'
      exit 0
    fi
    echo "VM $VM does not exist" >&2
    exit 1
    ;;
  list)
    printf 'Source Name Disk Size State\n'
    for f in "$VMS"/*; do
      [ -f "$f" ] || continue
      case "$f" in *.json) continue ;; esac
      NAME=$(basename "$f")
      DIGEST=$(cat "$f")
      printf 'local %s 50 48 stopped %s\n' "$NAME" "$DIGEST"
    done
    exit 0
    ;;
  clone)
    SRC="$2"
    DST="$3"
    [ -f "$VMS/$SRC" ] || {{ echo "base image $SRC not found" >&2; exit 1; }}
    cp "$VMS/$SRC" "$VMS/$DST"
    mkdir -p "$WORKSPACES/$DST"
    exit 0
    ;;
  set)
    shift
    printf '%s\n' "$*" >> "$STATE_DIR/tart-set-args.log"
    exit 0
    ;;
  run)
    # Keep VM process alive briefly until stopped/killed
    sleep 60
    exit 0
    ;;
  exec)
    shift
    if [ "${{1:-}}" = "-i" ]; then shift; fi
    VM="$1"
    shift
    WS="$WORKSPACES/$VM"
    mkdir -p "$WS"
    if [ "${{1:-}}" = "true" ]; then
      exit 0
    fi
    # bash -c <wrapped> or sh -ec <script>
    SH_BIN="$1"; SH_FLAG="$2"; SCRIPT="$3"
    SCRIPT_ADJ=$(printf '%s' "$SCRIPT" | sed "s|/Users/admin/workspace|$WS|g")
    cd "$WS"
    exec "$SH_BIN" "$SH_FLAG" "$SCRIPT_ADJ"
    ;;
  stop)
    exit 0
    ;;
  delete)
    VM="$2"
    rm -f "$VMS/$VM"
    rm -rf "$WORKSPACES/$VM"
    exit 0
    ;;
  *)
    echo "unexpected fake tart command: $*" >&2
    exit 1
    ;;
esac
"#,
        state = state_dir.display()
    );
    write_executable(&script_path, &script);
    script_path
}

#[tokio::test]
async fn docker_runner_backend_passes_shared_conformance_suite_registry_and_failure_artifacts() {
    let tmp = TempDir::new().unwrap();
    let fake_docker = create_fake_docker_script(tmp.path());

    let base_platform = RunnerPlatformConfig {
        id: PlatformId::new("studio-linux-base").unwrap(),
        adapter: RunnerAdapterKind::Docker,
        runtime: Some("orbstack".into()),
        image: Some("tsf-linux-runner:local".into()),
        allow_mutable_tag: true,
        base_image: None,
        capacity_group: "studio-linux".into(),
        os: RunnerOs::Linux,
        arch: RunnerArch::Arm64,
        isolation: RunnerIsolationProfile::ContainerEgressGuarded,
        capabilities: BTreeSet::from([
            "linux".into(),
            "arm64".into(),
            "rust".into(),
            "zig".into(),
            "python3".into(),
        ]),
    };
    let web_platform = RunnerPlatformConfig {
        id: PlatformId::new("studio-linux-web").unwrap(),
        adapter: RunnerAdapterKind::Docker,
        runtime: Some("orbstack".into()),
        image: Some("tsf-linux-web-runner:local".into()),
        allow_mutable_tag: true,
        base_image: None,
        capacity_group: "studio-linux".into(),
        os: RunnerOs::Linux,
        arch: RunnerArch::Arm64,
        isolation: RunnerIsolationProfile::ContainerEgressGuarded,
        capabilities: BTreeSet::from([
            "linux".into(),
            "arm64".into(),
            "rust".into(),
            "zig".into(),
            "python3".into(),
            "node22".into(),
            "playwright-chromium".into(),
        ]),
    };

    let base_backend = Arc::new(DockerRunnerBackend::new(
        base_platform,
        Some(fake_docker.clone()),
    ));
    let web_backend = Arc::new(DockerRunnerBackend::new(
        web_platform,
        Some(fake_docker.clone()),
    ));

    let groups = BTreeMap::from([(
        "studio-linux".to_string(),
        CapacityGroupBudget {
            memory_mib: 48 * 1024,
            max_concurrent_runs: 6,
            is_macos_guest: false,
        },
    )]);
    let web_req = RunnerRequirements {
        os: "linux".into(),
        arch: Some("arm64".into()),
        resources: ResourceTier::Heavy,
        requires: BTreeSet::from([
            RunnerCapability::new("rust").unwrap(),
            RunnerCapability::new("node22").unwrap(),
            RunnerCapability::new("playwright-chromium").unwrap(),
        ]),
        timeout_minutes: 30,
        caches: BTreeSet::new(),
    };

    let containers_dir = tmp.path().join("containers");
    run_runner_backend_conformance_suite(
        web_backend.as_ref(),
        &groups,
        &web_req,
        |orphan, active| {
            fs::write(
                containers_dir.join(orphan.runner_name()),
                format!("{}\t{}\t\n", orphan.runner_name(), orphan),
            )
            .unwrap();
            fs::write(
                containers_dir.join(active.runner_name()),
                format!("{}\t{}\t\n", active.runner_name(), active),
            )
            .unwrap();
        },
        |run_id| containers_dir.join(run_id.runner_name()).exists(),
    )
    .await;

    // Registry resolution prefers narrower `studio-linux-base` for Rust-only and `studio-linux-web` for Playwright.
    let mut registry = RunnerBackendRegistry::new();
    registry.register(base_backend);
    registry.register(web_backend.clone());
    assert_eq!(registry.len(), 2);

    let inspected = registry.inspect_all().await;
    assert!(inspected[&PlatformId::new("studio-linux-base").unwrap()].as_ref().unwrap().verified);
    assert!(inspected[&PlatformId::new("studio-linux-web").unwrap()].as_ref().unwrap().verified);

    let rust_only = RunnerRequirements {
        os: "linux".into(),
        arch: None,
        resources: ResourceTier::Standard,
        requires: BTreeSet::from([RunnerCapability::new("rust").unwrap()]),
        timeout_minutes: 20,
        caches: BTreeSet::new(),
    };
    let resolved_base = registry
        .resolve_plan(&rust_only, &groups, 35, None)
        .await
        .expect("registry resolves base");
    assert_eq!(resolved_base.platform_id.as_str(), "studio-linux-base");

    let resolved_web = registry
        .resolve_plan(&web_req, &groups, 35, None)
        .await
        .expect("registry resolves web");
    assert_eq!(resolved_web.platform_id.as_str(), "studio-linux-web");

    // Failure artifact capture collects bounded matching files on check failure.
    let fail_run_id = make_run_id(301);
    let fail_admitted = AdmittedExecutionPlan {
        run_id: fail_run_id,
        workitem_id: None,
        owner_workflow_id: None,
        plan: resolved_web,
    };
    let mut fail_wl = CheckGroupWorkload::new(
        "e2e-fail",
        vec![CheckStepConfig {
            name: "failing-e2e".into(),
            tier: CheckTier::Host,
            cmd: "mkdir -p web/playwright-report && echo 'trace-payload' > web/playwright-report/trace.txt && exit 1".into(),
        }],
    );
    fail_wl.artifacts_on_failure = vec!["web/playwright-report/**".into()];
    let fail_out = web_backend
        .execute(&fail_admitted, RunnerWorkload::CheckGroup(fail_wl), CancellationToken::new())
        .await
        .expect("failing check returns ExecutionOutcome");
    assert!(!fail_out.passed);
    assert_eq!(fail_out.exit_code, Some(1));
    assert_eq!(fail_out.failure_artifacts.len(), 1);
    assert_eq!(fail_out.failure_artifacts[0].path, "web/playwright-report/trace.txt");
    assert_eq!(fail_out.failure_artifacts[0].bytes, b"trace-payload\n");
    assert!(!containers_dir.join(fail_run_id.runner_name()).exists());

    // P1 #10: Verify DockerRunnerBackend::execute ALWAYS launches by immutable plan.image_revision
    // (NOT the mutable tag string!) AND pins exact --memory / --memory-swap / --cpus from plan.allocation!
    let docker_run_log = fs::read_to_string(tmp.path().join("docker-run-args.log"))
        .expect("docker-run-args.log recorded");
    assert!(
        docker_run_log.contains("img=sha256:2222222222222222222222222222222222222222222222222222222222222222"),
        "docker run must use immutable image_revision digest, got:\n{docker_run_log}"
    );
    assert!(
        !docker_run_log.contains("img=tsf-linux-web-runner:local"),
        "docker run must NEVER pass mutable tag string, got:\n{docker_run_log}"
    );
    assert!(
        docker_run_log.contains("mem=--memory=16384m")
            && docker_run_log.contains("swap=--memory-swap=16384m")
            && docker_run_log.contains("cpus=--cpus=8"),
        "docker run must enforce exact plan.allocation memory_mib/vcpus, got:\n{docker_run_log}"
    );

    // Pass 2 primitives: verify real-time output_tx streaming, extra_mounts, injected_files,
    // post_exec_extract_files, and custom_hook all work cleanly through RunnerBackend::execute!
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let stream_run_id = make_run_id(302);
    let mut stream_wl = CheckGroupWorkload::new(
        "stream-and-extract",
        vec![CheckStepConfig {
            name: "emit-and-write".into(),
            tier: CheckTier::Hermetic,
            cmd: "cat /workspace/injected.txt && echo 'STREAM_CHUNK_OK' && echo 'extracted-data' > /workspace/out.txt".into(),
        }],
    );
    stream_wl.options = WorkloadExecutionOptions {
        extra_mounts: vec![ContainerMount {
            host_path: tmp.path().to_path_buf(),
            guest_path: "/run/tsf-mcp".into(),
            read_only: true,
        }],
        injected_files: vec![GuestFileInjection {
            guest_path: "/workspace/injected.txt".into(),
            bytes: b"INJECTED_OK\n".to_vec(),
            mode: "0644".into(),
            owner: None,
        }],
        post_exec_extract_files: vec![GuestFileExtractRequest {
            guest_path: "/workspace/out.txt".into(),
            max_bytes: 4096,
        }],
        output_tx: Some(tx),
        ..Default::default()
    };
    let stream_admitted = AdmittedExecutionPlan {
        run_id: stream_run_id,
        workitem_id: None,
        owner_workflow_id: None,
        plan: fail_admitted.plan.clone(),
    };
    let stream_out = web_backend
        .execute(&stream_admitted, RunnerWorkload::CheckGroup(stream_wl), CancellationToken::new())
        .await
        .expect("streaming + extraction execute succeeds");
    assert!(stream_out.passed);
    assert!(stream_out.combined_output.contains("INJECTED_OK"));
    assert!(stream_out.combined_output.contains("STREAM_CHUNK_OK"));
    assert_eq!(stream_out.extracted_files.len(), 1);
    assert_eq!(stream_out.extracted_files[0].path, "/workspace/out.txt");
    assert_eq!(stream_out.extracted_files[0].bytes, b"extracted-data\n");
    let mut streamed = String::new();
    while let Ok(chunk) = rx.try_recv() {
        streamed.push_str(&chunk);
    }
    assert!(
        streamed.contains("STREAM_CHUNK_OK"),
        "expected real-time output_tx chunk, got '{streamed}'"
    );
    let updated_run_log = fs::read_to_string(tmp.path().join("docker-run-args.log")).unwrap();
    assert!(
        updated_run_log.contains(":/run/tsf-mcp:ro"),
        "expected extra_mounts passed to docker run, got:\n{updated_run_log}"
    );
    assert!(!containers_dir.join(stream_run_id.runner_name()).exists());

    // Custom hook execution inside admitted Runner container with guaranteed teardown.
    let hook_run_id = make_run_id(303);
    let mut hook_wl = CheckGroupWorkload::new("custom-hook", Vec::new());
    hook_wl.options.custom_hook = Some(RunnerExecutionHook::new(|ctx, _cancel| {
        Box::pin(async move {
            let out = ctx
                .runner
                .exec_shell(&ctx.container_name, Some(&ctx.workspace_root), "echo HOOK_OK")
                .await?;
            Ok(HookExecutionResult {
                passed: out.exit_code == Some(0),
                exit_code: out.exit_code,
                combined_output: out.combined_output,
                ..Default::default()
            })
        })
    }));
    let hook_admitted = AdmittedExecutionPlan {
        run_id: hook_run_id,
        workitem_id: None,
        owner_workflow_id: None,
        plan: fail_admitted.plan,
    };
    let hook_out = web_backend
        .execute(&hook_admitted, RunnerWorkload::CheckGroup(hook_wl), CancellationToken::new())
        .await
        .expect("custom hook execute succeeds");
    assert!(hook_out.passed);
    assert!(hook_out.combined_output.contains("HOOK_OK"));
    assert!(!containers_dir.join(hook_run_id.runner_name()).exists());
}

#[tokio::test]
async fn tart_macos_runner_backend_passes_shared_conformance_suite_and_rejects_non_suid_softnet() {
    let tmp = TempDir::new().unwrap();
    let base_image = "tsf-macos-xcode-27.2";
    let fake_tart = create_fake_tart_script(tmp.path(), base_image);

    let mac_platform = RunnerPlatformConfig {
        id: PlatformId::new("studio-macos-xcode").unwrap(),
        adapter: RunnerAdapterKind::TartMacos,
        runtime: None,
        image: None,
        allow_mutable_tag: false,
        base_image: Some(base_image.into()),
        capacity_group: "studio-macos".into(),
        os: RunnerOs::Macos,
        arch: RunnerArch::Arm64,
        isolation: RunnerIsolationProfile::DisposableVmSoftnet,
        capabilities: BTreeSet::from([
            "macos".into(),
            "arm64".into(),
            "xcode".into(),
            "ios-simulator".into(),
        ]),
    };

    // 1. Non-SUID softnet MUST cause inspect() to return verified = false (fail closed).
    let bad_softnet = tmp.path().join("softnet-unpriv");
    write_executable(&bad_softnet, "#!/bin/sh\nexit 0\n");
    let bad_backend = TartMacosRunnerBackend::new(
        mac_platform.clone(),
        Some(fake_tart.clone()),
        Some(bad_softnet),
    );
    let bad_caps = bad_backend.inspect().await.expect("inspect returns caps");
    assert!(
        !bad_caps.verified,
        "non-SUID softnet must mark TartMacosRunnerBackend unverified"
    );

    // 1b. P1 #10: Tart VM with non-darwin OS or missing Xcode metadata MUST fail capability verification!
    let linux_vm_name = "plain-linux-vm";
    fs::write(
        tmp.path().join("vms").join(format!("{linux_vm_name}.json")),
        r#"{"OS":"linux","Arch":"arm64","CPU":4,"Memory":8192,"Disk":50,"State":"stopped","Running":false}"#,
    )
    .unwrap();
    let mut wrong_os_platform = mac_platform.clone();
    wrong_os_platform.base_image = Some(linux_vm_name.into());
    let wrong_os_backend = TartMacosRunnerBackend::new(
        wrong_os_platform,
        Some(fake_tart.clone()),
        Some(PathBuf::from(DEFAULT_SOFTNET_PATH)),
    );
    let wrong_os_caps = wrong_os_backend.inspect().await.expect("inspect wrong-os VM");
    assert!(!wrong_os_caps.verified);
    assert!(
        !wrong_os_caps
            .capabilities
            .contains(&RunnerCapability::new("macos").unwrap()),
        "linux Tart VM must NEVER advertise 'macos' capability"
    );
    assert!(
        !wrong_os_caps
            .capabilities
            .contains(&RunnerCapability::new("xcode").unwrap()),
        "linux Tart VM must NEVER advertise 'xcode' capability"
    );

    // 1c. P1 #10: `tart get --format json` revision must be invariant across volatile State/Running changes!
    let stable_vm = "tsf-macos-xcode-stable";
    let stable_json_path = tmp.path().join("vms").join(format!("{stable_vm}.json"));
    fs::write(
        &stable_json_path,
        r#"{"OS":"darwin","Arch":"arm64","CPU":6,"Memory":24576,"Disk":100,"DiskFormat":"asif","State":"stopped","Running":false}"#,
    )
    .unwrap();
    let mut stable_platform = mac_platform.clone();
    stable_platform.base_image = Some(stable_vm.into());
    let stable_backend = TartMacosRunnerBackend::new(
        stable_platform,
        Some(fake_tart.clone()),
        Some(PathBuf::from(DEFAULT_SOFTNET_PATH)),
    );
    let rev_stopped = stable_backend.inspect().await.unwrap().image_revision;
    fs::write(
        &stable_json_path,
        r#"{"Running":true,"State":"running","DiskFormat":"asif","Disk":100,"Memory":24576,"CPU":6,"Arch":"arm64","OS":"darwin"}"#,
    )
    .unwrap();
    let rev_running = stable_backend.inspect().await.unwrap().image_revision;
    assert_eq!(
        rev_stopped, rev_running,
        "canonical JSON image_revision must be deterministic across key order and State/Running"
    );

    // 2. With verified host 04755 root:wheel softnet, run the FULL shared conformance suite!
    let host_softnet = PathBuf::from(DEFAULT_SOFTNET_PATH);
    if check_softnet_suid(&host_softnet).status != CheckStatus::Pass {
        eprintln!(
            "skipping TartMacosRunnerBackend SUID conformance run: {} is not 04755 root:wheel",
            host_softnet.display()
        );
        return;
    }

    let tart_runner = TartRunner::new(TartRunnerConfig {
        tart_bin: fake_tart,
        base_image: base_image.into(),
        softnet_bin: host_softnet,
        exec_ready_timeout: Duration::from_secs(5),
        exec_ready_poll_interval: Duration::from_millis(50),
        ..TartRunnerConfig::default()
    });
    let mac_backend = TartMacosRunnerBackend::with_runner(mac_platform, tart_runner);

    let groups = BTreeMap::from([(
        "studio-macos".to_string(),
        CapacityGroupBudget {
            memory_mib: 48 * 1024,
            max_concurrent_runs: 2,
            is_macos_guest: true,
        },
    )]);
    let mac_req = RunnerRequirements {
        os: "macos".into(),
        arch: Some("arm64".into()),
        resources: ResourceTier::MacosSlot,
        requires: BTreeSet::from([
            RunnerCapability::new("macos").unwrap(),
            RunnerCapability::new("xcode").unwrap(),
        ]),
        timeout_minutes: 30,
        caches: BTreeSet::new(),
    };

    let vms_dir = tmp.path().join("vms");
    run_runner_backend_conformance_suite(
        &mac_backend,
        &groups,
        &mac_req,
        |orphan, active| {
            fs::write(vms_dir.join(orphan.runner_name()), "sha256:orphan\n").unwrap();
            fs::write(vms_dir.join(active.runner_name()), "sha256:active\n").unwrap();
        },
        |run_id| vms_dir.join(run_id.runner_name()).exists(),
    )
    .await;

    // Verify TartMacosRunnerBackend::execute pins exact vcpus/memory_mib from plan.allocation!
    let tart_set_log = fs::read_to_string(tmp.path().join("tart-set-args.log"))
        .expect("tart-set-args.log recorded");
    assert!(
        tart_set_log.contains("--cpu 6 --memory 24576"),
        "tart set must match admitted plan.allocation, got:\n{tart_set_log}"
    );
}

fn live_web_image_available() -> bool {
    Command::new("docker")
        .args(["image", "inspect", "tsf-linux-web-runner:local"])
        .output()
        .is_ok_and(|o| o.status.success())
}

#[tokio::test]
async fn live_orbstack_web_runner_backend_cold_cache_rust_node22_and_offline_playwright_chromium() {
    if !live_web_image_available() {
        eprintln!(
            "skipping live OrbStack web runner test: docker image `tsf-linux-web-runner:local` not found"
        );
        return;
    }

    let web_platform = RunnerPlatformConfig {
        id: PlatformId::new("studio-linux-web").unwrap(),
        adapter: RunnerAdapterKind::Docker,
        runtime: Some("orbstack".into()),
        image: Some("tsf-linux-web-runner:local".into()),
        allow_mutable_tag: true,
        base_image: None,
        capacity_group: "studio-linux".into(),
        os: RunnerOs::Linux,
        arch: RunnerArch::Arm64,
        isolation: RunnerIsolationProfile::ContainerEgressGuarded,
        capabilities: BTreeSet::from([
            "linux".into(),
            "arm64".into(),
            "rust".into(),
            "zig".into(),
            "python3".into(),
            "node22".into(),
            "playwright-chromium".into(),
        ]),
    };

    let backend = Arc::new(DockerRunnerBackend::new(web_platform, None));

    // 1. Live inspect probes image digest, DOCKER-USER tsf-egress-guard, and all tool capabilities!
    let live_caps = backend.inspect().await.expect("live inspect succeeds");
    assert!(
        live_caps.verified,
        "live studio-linux-web platform failed verification: {:?}",
        live_caps.diagnostics
    );
    assert!(
        live_caps.image_revision.starts_with("sha256:"),
        "expected immutable sha256 image digest, got {}",
        live_caps.image_revision
    );
    for cap in ["rust", "zig", "python3", "node22", "playwright-chromium"] {
        assert!(
            live_caps
                .capabilities
                .contains(&RunnerCapability::new(cap).unwrap()),
            "missing live verified capability '{cap}'"
        );
    }

    // 2. Resolve immutable execution plan through RunnerBackendRegistry.
    let mut registry = RunnerBackendRegistry::new();
    registry.register(backend.clone());
    let groups = BTreeMap::from([(
        "studio-linux".to_string(),
        CapacityGroupBudget {
            memory_mib: 48 * 1024,
            max_concurrent_runs: 6,
            is_macos_guest: false,
        },
    )]);
    let req = RunnerRequirements {
        os: "linux".into(),
        arch: Some("arm64".into()),
        resources: ResourceTier::Standard,
        requires: BTreeSet::from([
            RunnerCapability::new("rust").unwrap(),
            RunnerCapability::new("node22").unwrap(),
            RunnerCapability::new("playwright-chromium").unwrap(),
        ]),
        timeout_minutes: 15,
        caches: BTreeSet::new(),
    };
    let resolved = registry
        .resolve_plan(&req, &groups, 30, None)
        .await
        .expect("resolve live studio-linux-web plan");
    assert_eq!(resolved.platform_id.as_str(), "studio-linux-web");
    assert_eq!(resolved.image_revision, live_caps.image_revision);

    // 3. Stale image revision fails closed BEFORE launching any live container!
    let stale_run = make_run_id(901);
    let mut stale_plan = resolved.clone();
    stale_plan.image_revision = "sha256:0000000000000000000000000000000000000000000000000000000000000000".into();
    let stale_err = backend
        .execute(
            &AdmittedExecutionPlan {
                run_id: stale_run,
                workitem_id: None,
                owner_workflow_id: None,
                plan: stale_plan,
            },
            RunnerWorkload::CheckGroup(CheckGroupWorkload::new(
                "stale-live",
                vec![CheckStepConfig {
                    name: "noop".into(),
                    tier: CheckTier::Hermetic,
                    cmd: "true".into(),
                }],
            )),
            CancellationToken::new(),
        )
        .await
        .expect_err("stale image_revision must fail closed on live backend");
    assert!(matches!(stale_err, RunnerError::StaleExecutionPlan { .. }));

    // 4. Execute live cold-cache OnboardingDryRunWorkload running Rust + Node 22 + offline Playwright Chromium!
    let live_run_id = RunId::from_parts(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64,
        std::process::id() as u128,
    );
    let admitted = AdmittedExecutionPlan {
        run_id: live_run_id,
        workitem_id: Some("onboarding/live-p4c-web-check".into()),
        owner_workflow_id: Some(format!("run/{live_run_id}")),
        plan: resolved,
    };

    let playwright_cmd = r#"node -e '
const { chromium } = require("playwright");
(async () => {
  const browser = await chromium.launch({ headless: true });
  const page = await browser.newPage();
  await page.setContent("<html><body><h1>TSF P4C Playwright OK</h1></body></html>");
  const text = await page.textContent("h1");
  if (text !== "TSF P4C Playwright OK") {
    throw new Error("unexpected h1: " + text);
  }
  await browser.close();
  console.log("PLAYWRIGHT_HEADLESS_OK");
})().catch((err) => { console.error(err); process.exit(1); });
'"#;

    let workload = RunnerWorkload::OnboardingDryRun(OnboardingDryRunWorkload {
        group_name: "p4c-live-web-verify".into(),
        workspace_tar: None,
        caches: Vec::new(),
        env: vec![("CI".into(), "true".into())],
        prep_commands: vec![
            r#"printf 'fn main() { println!("RUST_LIVE_OK"); }\n' > /workspace/main.rs"#.into(),
        ],
        checks: vec![
            CheckStepConfig {
                name: "rust-compile-and-run".into(),
                tier: CheckTier::Hermetic,
                cmd: "rustc --version && cargo --version && rustc -o /tmp/tsf_p4c_hello /workspace/main.rs && /tmp/tsf_p4c_hello".into(),
            },
            CheckStepConfig {
                name: "node22-version".into(),
                tier: CheckTier::Hermetic,
                cmd: "node -v | tee /tmp/node_v.txt && grep -q '^v22\\.' /tmp/node_v.txt".into(),
            },
            CheckStepConfig {
                name: "playwright-headless-chromium".into(),
                tier: CheckTier::Host,
                cmd: playwright_cmd.into(),
            },
        ],
        artifacts_on_failure: Vec::new(),
        max_output_bytes: 512 * 1024,
        max_artifact_bytes: 256 * 1024,
        options: Default::default(),
    });

    let outcome = backend
        .execute(&admitted, workload, CancellationToken::new())
        .await
        .expect("live studio-linux-web execute succeeds");
    assert!(
        outcome.passed,
        "live web runner verification failed:\n{}",
        outcome.combined_output
    );
    assert_eq!(outcome.exit_code, Some(0));
    assert!(!outcome.oom_killed);
    assert_eq!(outcome.steps.len(), 4); // 1 prep + 3 checks
    assert!(outcome.combined_output.contains("RUST_LIVE_OK"));
    assert!(outcome.combined_output.contains("v22."));
    assert!(outcome.combined_output.contains("PLAYWRIGHT_HEADLESS_OK"));

    // Verify disposable container was cleaned up immediately.
    let ps_out = Command::new("docker")
        .args([
            "ps",
            "-a",
            "--filter",
            &format!("name=^{}$", live_run_id.runner_name()),
            "--format",
            "{{.Names}}",
        ])
        .output()
        .expect("docker ps");
    let leftover = String::from_utf8_lossy(&ps_out.stdout).trim().to_string();
    assert!(
        leftover.is_empty(),
        "expected live container {} removed, found '{leftover}'",
        live_run_id.runner_name()
    );
}
