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
    CapacityGroupId, PlatformId, ResolvedExecutionPlan, RunnerCapability, RunnerIsolationProfile,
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
    let stable_bundles_dir = tmp.path().join("stable-vm-bundles");
    let stable_bundle = stable_bundles_dir.join(stable_vm);
    fs::create_dir_all(&stable_bundle).unwrap();
    fs::write(stable_bundle.join("config.json"), r#"{"os":"darwin","arch":"arm64"}"#).unwrap();
    fs::write(stable_bundle.join("disk.img"), vec![0x55u8; 4096]).unwrap();
    let mut stable_platform = mac_platform.clone();
    stable_platform.base_image = Some(stable_vm.into());
    let stable_backend = TartMacosRunnerBackend::new(
        stable_platform,
        Some(fake_tart.clone()),
        Some(PathBuf::from(DEFAULT_SOFTNET_PATH)),
    )
    .with_vms_dir(&stable_bundles_dir);
    let rev_stopped = stable_backend.inspect().await.unwrap().image_revision;
    assert!(
        rev_stopped.starts_with("sha256:"),
        "expected full-bundle sha256 image_revision, got '{rev_stopped}'"
    );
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

    let vm_bundles_dir = tmp.path().join("vm-bundles");
    let base_bundle = vm_bundles_dir.join(base_image);
    fs::create_dir_all(&base_bundle).unwrap();
    fs::write(base_bundle.join("config.json"), r#"{"os":"darwin","arch":"arm64"}"#).unwrap();
    fs::write(base_bundle.join("disk.img"), b"tart-base-disk-image-v1").unwrap();
    fs::write(
        base_bundle.join("tsf-capabilities.json"),
        r#"{"capabilities":["xcode","ios-simulator"]}"#,
    )
    .unwrap();

    let tart_runner = TartRunner::new(TartRunnerConfig {
        tart_bin: fake_tart,
        base_image: base_image.into(),
        softnet_bin: host_softnet,
        exec_ready_timeout: Duration::from_secs(5),
        exec_ready_poll_interval: Duration::from_millis(50),
        ..TartRunnerConfig::default()
    });
    let mac_backend = TartMacosRunnerBackend::with_runner(mac_platform, tart_runner)
        .with_vms_dir(&vm_bundles_dir);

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

#[tokio::test]
async fn tart_disk_replacement_with_identical_json_changes_image_revision_and_triggers_stale_plan() {
    use std::io::{Seek as _, SeekFrom, Write as _};

    let tmp = TempDir::new().unwrap();
    let base_image = "tsf-macos-xcode-disktest";
    let fake_tart = create_fake_tart_script(tmp.path(), base_image);

    // P1-7: Create a > 256 KiB disk.img (384 KiB, strictly larger than 2 × 64 KiB!) so mutating
    // bytes ONLY in the middle (offset = 128 KiB) proves full-file streaming SHA-256 hashing!
    let vm_bundles_dir = tmp.path().join("vm-bundles");
    let base_bundle = vm_bundles_dir.join(base_image);
    fs::create_dir_all(&base_bundle).unwrap();
    fs::write(base_bundle.join("config.json"), r#"{"os":"darwin","arch":"arm64"}"#).unwrap();
    let disk_path = base_bundle.join("disk.img");
    let original_disk = vec![0x41u8; 384 * 1024];
    fs::write(&disk_path, &original_disk).unwrap();
    let orig_mtime = fs::metadata(&disk_path).unwrap().modified().unwrap();
    fs::write(
        base_bundle.join("tsf-capabilities.json"),
        r#"{"capabilities":["xcode","ios-simulator"]}"#,
    )
    .unwrap();

    let mac_platform = RunnerPlatformConfig {
        id: PlatformId::new("studio-macos-disk").unwrap(),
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

    let backend = TartMacosRunnerBackend::new(
        mac_platform.clone(),
        Some(fake_tart.clone()),
        Some(PathBuf::from(DEFAULT_SOFTNET_PATH)),
    )
    .with_vms_dir(&vm_bundles_dir);

    let caps_before = backend.inspect().await.expect("inspect before disk swap");
    assert!(
        caps_before.image_revision.starts_with("sha256:"),
        "expected sha256 image_revision, got {}",
        caps_before.image_revision
    );

    // Mutate bytes strictly in the MIDDLE (`offset = 128 KiB`), leaving first 64 KiB, last 64 KiB,
    // exact file length, `tart get --format json`, AND even `mtime` identical!
    {
        let mut f = fs::OpenOptions::new().write(true).open(&disk_path).unwrap();
        f.seek(SeekFrom::Start(128 * 1024)).unwrap();
        f.write_all(b"MIDDLE-BYTE-MUTATION-P1-7").unwrap();
        f.sync_all().unwrap();
        let _ = f.set_times(fs::FileTimes::new().set_modified(orig_mtime));
    }

    let caps_after = backend.inspect().await.expect("inspect after middle-byte mutation");
    assert_ne!(
        caps_before.image_revision, caps_after.image_revision,
        "mutating bytes strictly at offset 128 KiB of a 384 KiB disk.img MUST change image_revision"
    );
    assert_ne!(
        caps_before.platform_revision, caps_after.platform_revision,
        "platform_revision MUST reflect full-file disk.img SHA-256 change"
    );

    // Missing bundle directory / missing config.json / missing disk.img MUST fail closed (NO
    // metadata-only fallback!).
    let missing_vms_dir = tmp.path().join("missing-bundles");
    fs::create_dir_all(&missing_vms_dir).unwrap();
    let missing_backend = TartMacosRunnerBackend::new(
        mac_platform,
        Some(fake_tart),
        Some(PathBuf::from(DEFAULT_SOFTNET_PATH)),
    )
    .with_vms_dir(&missing_vms_dir);
    let missing_caps = missing_backend
        .inspect()
        .await
        .expect("inspect missing bundle returns unverified caps");
    assert!(
        !missing_caps.verified,
        "missing Tart VM bundle directory MUST fail closed (verified=false)"
    );
    assert!(
        missing_caps.image_revision.is_empty(),
        "missing Tart VM bundle directory MUST NOT fall back to metadata-only image_revision, got '{}'",
        missing_caps.image_revision
    );

    // Admitted plan pinned to `caps_before` MUST fail closed with StaleExecutionPlan!
    let stale_plan = ResolvedExecutionPlan {
        platform_id: PlatformId::new("studio-macos-disk").unwrap(),
        platform_revision: caps_before.platform_revision.clone(),
        image_revision: caps_before.image_revision.clone(),
        capabilities: caps_before.capabilities.clone(),
        allocation: ResourceTier::MacosSlot.default_allocation(),
        capacity_group: tsf_policy::execution_plan::CapacityGroupId::new("studio-macos").unwrap(),
        task_queue: "runner-macos".into(),
        isolation: RunnerIsolationProfile::DisposableVmSoftnet,
        timeout_minutes: Some(10),
    };
    let admitted = AdmittedExecutionPlan {
        run_id: RunId::from_parts(1_766_500_000_701, 701),
        workitem_id: Some("workitem/test/1".into()),
        owner_workflow_id: Some(RunId::from_parts(1_766_500_000_701, 701).workflow_id()),
        plan: stale_plan,
    };
    let err = backend
        .execute(
            &admitted,
            RunnerWorkload::CheckGroup(CheckGroupWorkload {
                group_name: "ios".into(),
                workspace_tar: None,
                caches: Vec::new(),
                env: Vec::new(),
                prep_commands: Vec::new(),
                checks: vec![CheckStepConfig {
                    name: "noop".into(),
                    tier: CheckTier::Hermetic,
                    cmd: "true".into(),
                }],
                artifacts_on_failure: Vec::new(),
                max_output_bytes: 64 * 1024,
                max_artifact_bytes: 64 * 1024,
                options: Default::default(),
            }),
            CancellationToken::new(),
        )
        .await
        .expect_err("stale plan after disk swap MUST fail closed");
    assert!(
        matches!(err, RunnerError::StaleExecutionPlan { .. }),
        "expected RunnerError::StaleExecutionPlan, got {err:?}"
    );
}

#[tokio::test]
async fn tart_capabilities_fail_closed_without_verified_evidence_never_inferring_from_image_name() {
    let tmp = TempDir::new().unwrap();
    // Name deliberately contains "xcode", but VM bundle has NO `tsf-capabilities.json` and
    // `tart get --format json` emits NO `Capabilities` / `Xcode` fields!
    let base_image = "tsf-macos-xcode-unverified";
    let fake_tart = create_fake_tart_script(tmp.path(), base_image);
    let empty_vms_dir = tmp.path().join("empty-vm-bundles");
    fs::create_dir_all(&empty_vms_dir).unwrap();

    let platform = RunnerPlatformConfig {
        id: PlatformId::new("studio-macos-unverified").unwrap(),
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
            "mystery-unverified-tool".into(),
        ]),
    };

    let backend = TartMacosRunnerBackend::new(
        platform,
        Some(fake_tart),
        Some(PathBuf::from(DEFAULT_SOFTNET_PATH)),
    )
    .with_vms_dir(&empty_vms_dir);

    let caps = backend.inspect().await.expect("inspect returns caps");
    assert!(
        !caps.verified,
        "VM without verified capability evidence MUST fail closed (verified=false)"
    );
    assert!(
        !caps.capabilities.contains(&RunnerCapability::new("xcode").unwrap()),
        "xcode MUST NOT be inferred solely from image name"
    );
    assert!(
        !caps
            .capabilities
            .contains(&RunnerCapability::new("ios-simulator").unwrap()),
        "ios-simulator MUST NOT be advertised without verified evidence"
    );
    assert!(
        !caps
            .capabilities
            .contains(&RunnerCapability::new("mystery-unverified-tool").unwrap()),
        "unknown declared capability MUST fail closed when unverified"
    );
}

#[tokio::test]
async fn docker_runner_backend_propagates_container_removal_failure() {
    let tmp = TempDir::new().unwrap();
    let base_docker = create_fake_docker_script(tmp.path());
    // Wrap fake docker so `rm` always fails with exit 1!
    let failing_rm_docker = tmp.path().join("fake-docker-rm-fail.sh");
    write_executable(
        &failing_rm_docker,
        &format!(
            "#!/bin/sh\nif [ \"${{1:-}}\" = \"rm\" ]; then\n  echo \"permission denied removing container\" >&2\n  exit 1\nfi\nexec '{}' \"$@\"\n",
            base_docker.display()
        ),
    );

    let platform = RunnerPlatformConfig {
        id: PlatformId::new("studio-linux-rmfail").unwrap(),
        adapter: RunnerAdapterKind::Docker,
        runtime: Some("orbstack".into()),
        image: Some("tsf-linux-base@sha256:1111111111111111111111111111111111111111111111111111111111111111".into()),
        allow_mutable_tag: false,
        base_image: None,
        capacity_group: "studio-linux".into(),
        os: RunnerOs::Linux,
        arch: RunnerArch::Arm64,
        isolation: RunnerIsolationProfile::ContainerEgressGuarded,
        capabilities: BTreeSet::from(["linux".into(), "arm64".into(), "rust".into()]),
    };

    let backend = DockerRunnerBackend::new(platform, Some(failing_rm_docker));
    let caps = backend.inspect().await.expect("inspect succeeds");
    assert!(caps.verified);

    let run_id = RunId::from_parts(1_766_500_000_702, 702);
    let admitted = AdmittedExecutionPlan {
        run_id,
        workitem_id: None,
        owner_workflow_id: Some(run_id.workflow_id()),
        plan: ResolvedExecutionPlan {
            platform_id: caps.platform_id,
            platform_revision: caps.platform_revision,
            image_revision: caps.image_revision,
            capabilities: caps.capabilities,
            allocation: ResourceTier::Standard.default_allocation(),
            capacity_group: tsf_policy::execution_plan::CapacityGroupId::new("studio-linux")
                .unwrap(),
            task_queue: "runner-linux".into(),
            isolation: RunnerIsolationProfile::ContainerEgressGuarded,
            timeout_minutes: Some(10),
        },
    };
    let err = backend
        .execute(
            &admitted,
            RunnerWorkload::CheckGroup(CheckGroupWorkload {
                group_name: "unit".into(),
                workspace_tar: None,
                caches: Vec::new(),
                env: Vec::new(),
                prep_commands: Vec::new(),
                checks: vec![CheckStepConfig {
                    name: "ok".into(),
                    tier: CheckTier::Hermetic,
                    cmd: "echo ok".into(),
                }],
                artifacts_on_failure: Vec::new(),
                max_output_bytes: 64 * 1024,
                max_artifact_bytes: 64 * 1024,
                options: Default::default(),
            }),
            CancellationToken::new(),
        )
        .await
        .expect_err("container removal failure MUST NOT be discarded");
    assert!(
        matches!(err, RunnerError::CleanupFailed { .. }),
        "expected RunnerError::CleanupFailed, got {err:?}"
    );
}

#[tokio::test]
async fn onboarding_reaper_preserves_fresh_heartbeat_and_reaps_stale_or_missing_heartbeat() {
    use std::sync::{Arc, Mutex};
    use tsf_adapters::reaper::{
        CoordinatorLeaseEntry, ManagedContainer, ORPHAN_GRACE_WINDOW_MS, OrphanReaper,
        OrphanResourceBackend, RunWorkflowFenceStatus, WorkflowStatusFence,
        onboarding_heartbeat_path, touch_onboarding_heartbeat,
    };

    struct AlwaysNotFoundFence;
    impl WorkflowStatusFence for AlwaysNotFoundFence {
        fn describe_run_workflow<'a>(
            &'a self,
            _workflow_id: &'a str,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<RunWorkflowFenceStatus, tsf_adapters::reaper::FenceError>,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async { Ok(RunWorkflowFenceStatus::NotFound) })
        }
    }

    struct MemBackend {
        containers: Mutex<Vec<ManagedContainer>>,
        leases: Mutex<Vec<CoordinatorLeaseEntry>>,
        removed_containers: Mutex<Vec<String>>,
        released_leases: Mutex<Vec<RunId>>,
    }
    impl OrphanResourceBackend for MemBackend {
        fn current_boot_session_uuid(&self) -> Result<String, String> {
            Ok("boot-1".into())
        }
        fn process_start_time_secs(&self, _pid: i32) -> Result<Option<u64>, String> {
            Ok(None)
        }
        fn kill_process_group(&self, _pgid: i32) -> Result<(), String> {
            Ok(())
        }
        fn list_managed_docker_containers<'a>(
            &'a self,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Vec<ManagedContainer>, String>> + Send + 'a>,
        > {
            let list = self.containers.lock().unwrap().clone();
            Box::pin(async move { Ok(list) })
        }
        fn remove_docker_container<'a>(
            &'a self,
            name: &'a str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>>
        {
            self.removed_containers.lock().unwrap().push(name.to_string());
            Box::pin(async { Ok(()) })
        }
        fn list_tart_vms<'a>(
            &'a self,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<Vec<String>, String>> + Send + 'a>,
        > {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn remove_tart_vm<'a>(
            &'a self,
            _name: &'a str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>>
        {
            Box::pin(async { Ok(()) })
        }
        fn list_staging_refs<'a>(
            &'a self,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<Vec<tsf_adapters::reaper::StagingRefEntry>, String>>
                    + Send
                    + 'a,
            >,
        > {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn delete_staging_ref<'a>(
            &'a self,
            _entry: &'a tsf_adapters::reaper::StagingRefEntry,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>>
        {
            Box::pin(async { Ok(()) })
        }
        fn list_active_run_dirs<'a>(
            &'a self,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<Vec<tsf_adapters::reaper::ActiveRunDirEntry>, String>,
                    > + Send
                    + 'a,
            >,
        > {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn remove_active_run_dir<'a>(
            &'a self,
            _path: &'a Path,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>>
        {
            Box::pin(async { Ok(()) })
        }
        fn list_coordinator_leases<'a>(
            &'a self,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<Vec<CoordinatorLeaseEntry>, String>>
                    + Send
                    + 'a,
            >,
        > {
            let list = self.leases.lock().unwrap().clone();
            Box::pin(async move { Ok(list) })
        }
        fn release_coordinator_lease<'a>(
            &'a self,
            run_id: RunId,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>>
        {
            self.released_leases.lock().unwrap().push(run_id);
            Box::pin(async { Ok(()) })
        }
    }

    let tmp = TempDir::new().unwrap();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    // Both runs started 25 minutes ago (well past 2m grace window!).
    let started_25m_ago = now_ms.saturating_sub(25 * 60 * 1000);
    let live_run = RunId::from_parts(started_25m_ago, 11);
    let dead_run = RunId::from_parts(started_25m_ago, 22);

    // Touch fresh heartbeat ONLY for `live_run` (simulating active 40-minute onboarding dry-run).
    touch_onboarding_heartbeat(tmp.path(), live_run).expect("touch live heartbeat");

    let backend = Arc::new(MemBackend {
        containers: Mutex::new(vec![
            ManagedContainer {
                name: live_run.runner_name(),
                run_id: live_run,
                owner_workflow_id: Some(format!("onboarding-dry-run/{live_run}")),
                run_kind: Some("onboarding".into()),
            },
            ManagedContainer {
                name: dead_run.runner_name(),
                run_id: dead_run,
                owner_workflow_id: Some(format!("onboarding-dry-run/{dead_run}")),
                run_kind: Some("onboarding".into()),
            },
        ]),
        leases: Mutex::new(vec![
            CoordinatorLeaseEntry::new(live_run, Some(format!("onboarding-dry-run/{live_run}"))),
            CoordinatorLeaseEntry::new(dead_run, Some(format!("onboarding-dry-run/{dead_run}"))),
        ]),
        removed_containers: Mutex::new(Vec::new()),
        released_leases: Mutex::new(Vec::new()),
    });

    let reaper = OrphanReaper::new(Arc::new(AlwaysNotFoundFence), Arc::clone(&backend) as _)
        .with_state_dir_onboarding_fence(tmp.path());

    // 1. At `now_ms`, `live_run` has fresh heartbeat (< 120s) -> preserved; `dead_run` has no heartbeat -> reaped!
    let report1 = reaper.reconcile_at(now_ms).await.expect("sweep 1");
    assert_eq!(report1.reaped_containers, vec![dead_run.runner_name()]);
    assert_eq!(report1.released_leases, vec![dead_run]);
    assert!(
        onboarding_heartbeat_path(tmp.path(), live_run).is_file(),
        "live heartbeat must remain intact"
    );

    // 2. Advance clock by > 120s without refreshing heartbeat (simulating crashed onboarding dry-run) -> reaped!
    let report2 = reaper
        .reconcile_at(now_ms + ORPHAN_GRACE_WINDOW_MS + 10_000)
        .await
        .expect("sweep 2");
    assert!(
        report2.reaped_containers.contains(&live_run.runner_name()),
        "stale onboarding dry-run container MUST be reaped: {report2:?}"
    );
    assert!(
        report2.released_leases.contains(&live_run),
        "stale onboarding dry-run lease MUST be released: {report2:?}"
    );
    assert!(
        !onboarding_heartbeat_path(tmp.path(), live_run).exists(),
        "stale heartbeat file should be cleaned up on reap"
    );
}

#[tokio::test]
async fn interactive_turn_tart_staging_uses_tars_and_task_abort_triggers_backend_reconcile() {
    use std::sync::{Arc, Mutex};
    use tokio::sync::{Notify, mpsc};
    use tsf_adapters::ledger::RunsLedger;
    use tsf_adapters::ledger_sessions::{CreateSessionParams, SubmitTurnParams};
    use tsf_adapters::runner::{DockerRunner, DockerRunnerConfig};
    use tsf_adapters::runner_backend::{
        CleanupOutcome, ExecutionOutcome, RunnerBackend, RunnerBackendRegistry,
    };
    use tsf_adapters::session_runtime::{
        DockerSessionContainerConfig, ExecuteTurnAttemptRequest, InteractiveCliAdapterKind,
        InteractiveSessionRuntime, RunInteractiveTurnRequest, RunnerSessionTurnExecutor,
        SessionTurnExecutor, TurnCancellationToken,
    };
    use tsf_policy::console_contracts::{CallerAuthority, SessionExecutionMode, SessionProfile};
    use tsf_policy::execution_plan::{CapacityGroupId, RunnerCapabilities};

    #[derive(Default)]
    struct RecordedTartBackend {
        platform: Option<RunnerPlatformConfig>,
        captured_mounts: Mutex<usize>,
        captured_has_workspace_tar: Mutex<bool>,
        captured_extra_tars: Mutex<Vec<String>>,
        captured_injected_files: Mutex<Vec<String>>,
        reconcile_calls: Mutex<Vec<ResourceOwnership>>,
        block_on_execute: bool,
        execute_started: Arc<Notify>,
        reconcile_notified: Arc<Notify>,
    }

    impl RunnerBackend for RecordedTartBackend {
        fn platform_id(&self) -> &PlatformId {
            &self.platform.as_ref().unwrap().id
        }
        fn platform_config(&self) -> &RunnerPlatformConfig {
            self.platform.as_ref().unwrap()
        }
        fn inspect(&self) -> tsf_adapters::runner_backend::BoxRunnerBackendFuture<'_, RunnerCapabilities> {
            let p = self.platform.as_ref().unwrap().clone();
            Box::pin(async move {
                Ok(RunnerCapabilities {
                    platform_id: p.id,
                    platform_revision: "sha256:tart-rev-1".into(),
                    image_revision: "sha256:tart-img-1".into(),
                    os: "macos".into(),
                    arch: "arm64".into(),
                    isolation: RunnerIsolationProfile::DisposableVmSoftnet,
                    capabilities: BTreeSet::from([
                        RunnerCapability::new("macos").unwrap(),
                        RunnerCapability::new("arm64").unwrap(),
                        RunnerCapability::new("xcode").unwrap(),
                    ]),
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
        ) -> tsf_adapters::runner_backend::BoxRunnerBackendFuture<'_, ExecutionOutcome> {
            let plan = plan.clone();
            if let RunnerWorkload::InteractiveTurn(w) = workload {
                *self.captured_mounts.lock().unwrap() = w.options.extra_mounts.len();
                *self.captured_has_workspace_tar.lock().unwrap() = w.workspace_tar.is_some();
                *self.captured_extra_tars.lock().unwrap() = w
                    .options
                    .extra_tars
                    .iter()
                    .map(|t| t.guest_path.clone())
                    .collect();
                *self.captured_injected_files.lock().unwrap() = w
                    .options
                    .injected_files
                    .iter()
                    .map(|f| f.guest_path.clone())
                    .collect();
            }
            let block = self.block_on_execute;
            let started = Arc::clone(&self.execute_started);
            Box::pin(async move {
                started.notify_one();
                if block {
                    std::future::pending::<()>().await;
                }
                Ok(ExecutionOutcome {
                    platform_id: plan.plan.platform_id,
                    platform_revision: plan.plan.platform_revision,
                    image_revision: plan.plan.image_revision,
                    run_id: plan.run_id,
                    passed: true,
                    exit_code: Some(0),
                    combined_output: String::new(),
                    steps: Vec::new(),
                    failure_artifacts: Vec::new(),
                    extracted_files: Vec::new(),
                    duration_ms: 1,
                    oom_killed: false,
                })
            })
        }
        fn reconcile(
            &self,
            ownership: &ResourceOwnership,
        ) -> tsf_adapters::runner_backend::BoxRunnerBackendFuture<'_, CleanupOutcome> {
            self.reconcile_calls.lock().unwrap().push(ownership.clone());
            self.reconcile_notified.notify_one();
            Box::pin(async { Ok(CleanupOutcome::default()) })
        }
    }

    let tmp = TempDir::new().unwrap();
    let workspace_dir = tmp.path().join("checkout");
    fs::create_dir_all(&workspace_dir).unwrap();
    fs::write(workspace_dir.join("README.md"), "hello tart\n").unwrap();

    let platform = RunnerPlatformConfig {
        id: PlatformId::new("studio-macos-interactive").unwrap(),
        adapter: RunnerAdapterKind::TartMacos,
        runtime: None,
        image: None,
        allow_mutable_tag: false,
        base_image: Some("tsf-macos-xcode".into()),
        capacity_group: "studio-macos".into(),
        os: RunnerOs::Macos,
        arch: RunnerArch::Arm64,
        isolation: RunnerIsolationProfile::DisposableVmSoftnet,
        capabilities: BTreeSet::from(["macos".into(), "arm64".into(), "xcode".into()]),
    };

    // Part A: Tart VM interactive staging populates workspace_tar, extra_tars, injected_files, and 0 extra_mounts!
    let tart_backend = Arc::new(RecordedTartBackend {
        platform: Some(platform.clone()),
        block_on_execute: false,
        ..Default::default()
    });
    let mut reg = RunnerBackendRegistry::new();
    reg.register(Arc::clone(&tart_backend) as Arc<dyn RunnerBackend>);
    let registry = Arc::new(reg);

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap(),
    ));
    let (sess, _) = {
        let g = ledger.lock().unwrap();
        g.create_interactive_session(&CreateSessionParams {
            profile: SessionProfile::ProjectAssist,
            project_id: Some("ios-app".into()),
            repo: None,
            pinned_sha: None,
            workitem_id: None,
            harness: Some("codex".into()),
            adapter_mode: "codex_app_server".into(),
            execution_mode: SessionExecutionMode::DisposableRunner,
            title: "Tart interactive test".into(),
            created_by_device: "dev-local".into(),
            caller_authority: CallerAuthority::LocalMacUds,
            idempotency_key: None,
            now_ms: 1_766_500_000_000,
        })
        .unwrap()
    };
    let turn = {
        let g = ledger.lock().unwrap();
        g.submit_interactive_turn(&SubmitTurnParams {
            session_id: sess.session_id.clone(),
            caller_device_id: "dev-local".into(),
            idempotency_key: "tart-stage-1".into(),
            prompt: "check swift build".into(),
            harness: "codex".into(),
            model: None,
            writer_revision: 1,
            now_ms: 1_766_500_000_001,
        })
        .unwrap()
    };

    let docker_cfg = DockerSessionContainerConfig {
        state_dir: Some(tmp.path().to_path_buf()),
        scratch_root: Some(tmp.path().join("scratch")),
        workspace_checkout_dir: Some(workspace_dir.clone()),
        ledger: Some(Arc::clone(&ledger)),
        ..Default::default()
    };
    let executor =
        RunnerSessionTurnExecutor::new(DockerRunner::new(DockerRunnerConfig::default()).into())
            .with_docker_config(docker_cfg.clone())
            .with_runner_backend_registry(Arc::clone(&registry));

    let plan = ResolvedExecutionPlan {
        platform_id: platform.id.clone(),
        platform_revision: "sha256:tart-rev-1".into(),
        image_revision: "sha256:tart-img-1".into(),
        capabilities: BTreeSet::from([
            RunnerCapability::new("macos").unwrap(),
            RunnerCapability::new("arm64").unwrap(),
            RunnerCapability::new("xcode").unwrap(),
        ]),
        allocation: ResourceTier::MacosSlot.default_allocation(),
        capacity_group: CapacityGroupId::new("studio-macos").unwrap(),
        task_queue: "runner-macos".into(),
        isolation: RunnerIsolationProfile::DisposableVmSoftnet,
        timeout_minutes: Some(15),
    };

    let run_id = RunId::from_parts(1_766_500_000_801, 801);
    let (line_tx, _line_rx) = mpsc::unbounded_channel();
    let _ = executor
        .execute_attempt_streaming_with_plan(
            ExecuteTurnAttemptRequest {
                session_id: sess.session_id.clone(),
                turn_id: turn.turn_id.clone(),
                profile: SessionProfile::ProjectAssist,
                execution_mode: SessionExecutionMode::DisposableRunner,
                adapter_kind: InteractiveCliAdapterKind::CodexAppServer,
                prompt: "check swift build".into(),
                model: None,
                project_id: Some("ios-app".into()),
                repo: None,
                pinned_sha: None,
                authorized_principal: Some("local-op".into()),
                cli_session_ref: None,
                restored_continuation: None,
                owner_workflow_id: format!("session-turn/{}/{}", sess.session_id, turn.turn_id),
                container_name: format!("tsf-session-{run_id}"),
                resumed_from_summary: false,
                fallback_reason: None,
                timeout_secs: Some(60),
                remaining_timeout: Some(Duration::from_secs(30)),
            },
            TurnCancellationToken::new(),
            line_tx,
            Some(plan.clone()),
        )
        .await
        .expect("tart turn execution completes");

    assert_eq!(
        *tart_backend.captured_mounts.lock().unwrap(),
        0,
        "Tart macOS interactive turn MUST NOT use Docker host bind mounts"
    );
    assert!(
        *tart_backend.captured_has_workspace_tar.lock().unwrap(),
        "Tart macOS interactive turn MUST stage checkout via workspace_tar"
    );
    let extra_tars = tart_backend.captured_extra_tars.lock().unwrap().clone();
    assert!(
        extra_tars.iter().any(|p| p == "/Users/admin"),
        "Tart macOS interactive turn MUST stage provider home via extra_tars: {extra_tars:?}"
    );
    assert!(
        extra_tars.iter().any(|p| p.contains("continuation") || p.contains(".codex")),
        "Tart macOS interactive turn MUST stage continuation dir via extra_tars: {extra_tars:?}"
    );
    let injected = tart_backend.captured_injected_files.lock().unwrap().clone();
    assert!(
        injected
            .iter()
            .any(|p| p == "/Users/admin/.tsf-run/tsf-mcp/tsf-mcp-session.json"),
        "Tart macOS interactive turn MUST inject MCP config file under guest run dir: {injected:?}"
    );
    assert!(
        injected
            .iter()
            .any(|p| p == "/Users/admin/.tsf-run/tsf-mcp-relay"),
        "Tart macOS interactive turn MUST inject native tsf-mcp-relay when MCP broker is enabled: {injected:?}"
    );
    assert!(
        injected.iter().any(|p| p.ends_with("prompt.txt")),
        "Tart macOS interactive turn MUST inject prompt file: {injected:?}"
    );

    // Part B: Aborting (`handle.abort()`) an in-flight interactive turn triggers `backend.reconcile(&ownership)` via drop guard!
    let blocking_backend = Arc::new(RecordedTartBackend {
        platform: Some(platform.clone()),
        block_on_execute: true,
        ..Default::default()
    });
    let mut abort_reg = RunnerBackendRegistry::new();
    abort_reg.register(Arc::clone(&blocking_backend) as Arc<dyn RunnerBackend>);
    let abort_registry = Arc::new(abort_reg);

    let turn2 = {
        let g = ledger.lock().unwrap();
        g.mark_turn_failed(
            &sess.session_id,
            &turn.turn_id,
            "done",
            None,
            "done",
            true,
            1_766_500_000_002,
        )
        .unwrap();
        g.submit_interactive_turn(&SubmitTurnParams {
            session_id: sess.session_id.clone(),
            caller_device_id: "dev-local".into(),
            idempotency_key: "tart-abort-1".into(),
            prompt: "hang forever until aborted".into(),
            harness: "codex".into(),
            model: None,
            writer_revision: 1,
            now_ms: 1_766_500_000_003,
        })
        .unwrap()
    };

    let abort_executor = Arc::new(
        RunnerSessionTurnExecutor::new(DockerRunner::new(DockerRunnerConfig::default()).into())
            .with_docker_config(docker_cfg)
            .with_runner_backend_registry(Arc::clone(&abort_registry)),
    );
    let runtime = Arc::new(
        InteractiveSessionRuntime::new(Arc::clone(&ledger), tmp.path(), abort_executor)
            .with_runner_backend_registry(Arc::clone(&abort_registry)),
    );

    let abort_run_id = RunId::from_parts(1_766_500_000_802, 802);
    let expected_owner_wf = format!("session-turn/{}/{}", sess.session_id, turn2.turn_id);
    let runtime_c = Arc::clone(&runtime);
    let sess_id = sess.session_id.clone();
    let turn2_id = turn2.turn_id.clone();
    let plan_c = plan.clone();

    let handle = tokio::spawn(async move {
        let _ = runtime_c
            .execute_turn_with_plan(
                RunInteractiveTurnRequest {
                    session_id: sess_id,
                    turn_id: turn2_id,
                    profile: SessionProfile::ProjectAssist,
                    execution_mode: SessionExecutionMode::DisposableRunner,
                    harness: "codex".into(),
                    adapter_mode: None,
                    model: None,
                    prompt: "hang forever until aborted".into(),
                    run_id: Some(abort_run_id),
                    timeout_secs: Some(60),
                },
                Some(plan_c),
            )
            .await;
    });

    tokio::time::timeout(
        Duration::from_secs(5),
        blocking_backend.execute_started.notified(),
    )
    .await
    .expect("blocking turn entered backend.execute");

    // Abruptly abort the enclosing Tokio task!
    handle.abort();
    let _ = handle.await;

    // Drop guard MUST spawn detached `backend.reconcile(&ownership)`!
    tokio::time::timeout(
        Duration::from_secs(5),
        blocking_backend.reconcile_notified.notified(),
    )
    .await
    .expect("aborting interactive turn MUST trigger backend.reconcile via drop guard");

    let reconciled = blocking_backend.reconcile_calls.lock().unwrap().clone();
    assert!(
        !reconciled.is_empty(),
        "expected at least one reconcile call after task abort"
    );
    assert!(
        reconciled
            .iter()
            .any(|o| o.run_id == Some(abort_run_id)
                && o.owner_workflow_id.as_deref() == Some(expected_owner_wf.as_str())),
        "reconcile ownership must identify aborted run_id and session-turn workflow: {reconciled:?}"
    );
}

#[tokio::test]
async fn p4c_r3_p1_6_tart_macos_interactive_turn_workspace_env_and_guest_continuation_retrieval() {
    use tsf_adapters::runner::{DockerRunner, DockerRunnerConfig};
    use tsf_adapters::session_runtime::{
        DockerSessionContainerConfig, ExecuteTurnAttemptRequest, InteractiveCliAdapterKind,
        RunnerSessionTurnExecutor, SessionTurnExecutor, TurnCancellationToken,
    };
    use tsf_policy::console_contracts::{SessionExecutionMode, SessionProfile};

    let host_softnet = PathBuf::from(DEFAULT_SOFTNET_PATH);
    if check_softnet_suid(&host_softnet).status != CheckStatus::Pass {
        eprintln!(
            "skipping Tart interactive parity test: {} is not 04755 root:wheel",
            host_softnet.display()
        );
        return;
    }

    let tmp = TempDir::new().unwrap();
    let base_image = "tsf-macos-xcode-interactive";

    // Create a local workspace checkout with a marker file that the guest CLI must observe in CWD.
    let host_workspace = tmp.path().join("host-workspace");
    fs::create_dir_all(&host_workspace).unwrap();
    fs::write(host_workspace.join("WORKSPACE_MARKER.txt"), "TART_WS_OK\n").unwrap();

    // Fake guest `codex` binary installed on PATH inside the fake Tart VM:
    // 1. Verifies it runs inside `/Users/admin/workspace` (translated to fake guest root).
    // 2. Verifies translated env (`HOME`, `CODEX_HOME`, `TSF_CONTINUATION_DIR`) are exported!
    // 3. Writes updated continuation state into `$TSF_CONTINUATION_DIR/session-state.json`!
    // 4. Emits valid Codex exec JSONL completion output!
    let fake_guest_bin = tmp.path().join("guest-bin");
    fs::create_dir_all(&fake_guest_bin).unwrap();
    let fake_codex = fake_guest_bin.join("codex");
    write_executable(
        &fake_codex,
        r#"#!/bin/sh
set -eu
test -f ./WORKSPACE_MARKER.txt || { echo "missing WORKSPACE_MARKER.txt in pwd=$(pwd)" >&2; exit 2; }
case "$HOME" in
  */Users/admin) ;;
  *) echo "unexpected HOME=$HOME" >&2; exit 3 ;;
esac
case "$CODEX_HOME" in
  */Users/admin/.codex) ;;
  *) echo "unexpected CODEX_HOME=$CODEX_HOME" >&2; exit 4 ;;
esac
test -n "${TSF_CONTINUATION_DIR:-}" || { echo "missing TSF_CONTINUATION_DIR" >&2; exit 5; }
mkdir -p "$TSF_CONTINUATION_DIR"
printf '{"thread":"tart-guest-cont-v1","ws":"%s"}\n' "$(cat ./WORKSPACE_MARKER.txt)" > "$TSF_CONTINUATION_DIR/thread.json"
printf '{"type":"item.completed","item":{"type":"agent_message","text":"TART_INTERACTIVE_OK"}}\n'
"#,
    );

    // Fake `tart` binary that emulates a VM root filesystem under `$STATE/guest/<vm>` so
    // `/Users/admin/...` maps cleanly to `$STATE/guest/<vm>/Users/admin/...` for tar staging,
    // `sh -c` interactive execution, continuation `find`, and `read_file_from_guest`!
    let tart_state = tmp.path().join("tart-interactive-state");
    fs::create_dir_all(tart_state.join("vms")).unwrap();
    fs::write(
        tart_state.join("vms").join(format!("{base_image}.json")),
        r#"{"OS":"darwin","Arch":"arm64","CPU":6,"Memory":24576,"Disk":100,"State":"stopped","Running":false}"#,
    )
    .unwrap();
    let fake_tart = tmp.path().join("fake-tart-interactive.sh");
    write_executable(
        &fake_tart,
        &format!(
            r#"#!/bin/sh
set -eu
STATE="{state}"
VMS="$STATE/vms"
GUESTS="$STATE/guests"
mkdir -p "$VMS" "$GUESTS"
CMD="${{1:-}}"
case "$CMD" in
  get)
    IMG="$2"
    cat "$VMS/$IMG.json"
    exit 0
    ;;
  list)
    echo "Source Name Disk Size State"
    for f in "$VMS"/tsf-*; do
      [ -e "$f" ] || continue
      echo "local $(basename "$f") 100 10 running"
    done
    exit 0
    ;;
  clone)
    SRC="$2"; DST="$3"
    cp "$VMS/$SRC.json" "$VMS/$DST.json"
    touch "$VMS/$DST"
    mkdir -p "$GUESTS/$DST/Users/admin/workspace" "$GUESTS/$DST/Users/admin/.tsf-run"
    exit 0
    ;;
  set|run|stop)
    exit 0
    ;;
  delete)
    VM="$2"
    rm -f "$VMS/$VM" "$VMS/$VM.json"
    rm -rf "$GUESTS/$VM"
    exit 0
    ;;
  exec)
    shift
    if [ "${{1:-}}" = "-i" ]; then shift; fi
    VM="$1"; shift
    ROOT="$GUESTS/$VM"
    mkdir -p "$ROOT/Users/admin/workspace" "$ROOT/Users/admin/.tsf-run"
    if [ "${{1:-}}" = "true" ]; then
      exit 0
    fi
    # Handle `sh -ec <script>` or `/bin/sh -c <script>` or `bash -c <script>`
    SH_BIN="$1"; SH_FLAG="$2"; SCRIPT="$3"
    SCRIPT_ADJ=$(printf '%s' "$SCRIPT" | sed "s|/Users/admin|$ROOT/Users/admin|g" | sed "s|exec 'codex'|exec '{guest_bin}/codex'|g")
    export PATH="{guest_bin}:$PATH"
    exec "$SH_BIN" "$SH_FLAG" "$SCRIPT_ADJ"
    ;;
  *)
    echo "unexpected fake tart command: $*" >&2
    exit 1
    ;;
esac
"#,
            state = tart_state.display(),
            guest_bin = fake_guest_bin.display(),
        ),
    );

    // Create a valid on-disk VM bundle with config.json + disk.img + sidecar capabilities.
    let vm_bundles_dir = tmp.path().join("vm-bundles");
    let base_bundle = vm_bundles_dir.join(base_image);
    fs::create_dir_all(&base_bundle).unwrap();
    fs::write(base_bundle.join("config.json"), r#"{"os":"darwin","arch":"arm64"}"#).unwrap();
    fs::write(base_bundle.join("disk.img"), vec![0x77u8; 4096]).unwrap();
    fs::write(
        base_bundle.join("tsf-capabilities.json"),
        r#"{"capabilities":["xcode","ios-simulator"]}"#,
    )
    .unwrap();

    let platform = RunnerPlatformConfig {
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

    let tart_runner = TartRunner::new(TartRunnerConfig {
        tart_bin: fake_tart,
        base_image: base_image.into(),
        softnet_bin: host_softnet,
        exec_ready_timeout: Duration::from_secs(5),
        exec_ready_poll_interval: Duration::from_millis(25),
        ..TartRunnerConfig::default()
    });
    let mac_backend = Arc::new(
        TartMacosRunnerBackend::with_runner(platform, tart_runner).with_vms_dir(&vm_bundles_dir),
    );
    let live_caps = mac_backend.inspect().await.expect("inspect mac backend");
    assert!(
        live_caps.verified,
        "mac backend inspect must be verified: {:?}",
        live_caps.diagnostics
    );

    let mut reg = RunnerBackendRegistry::new();
    reg.register(Arc::clone(&mac_backend) as Arc<dyn RunnerBackend>);
    let registry = Arc::new(reg);

    let plan = ResolvedExecutionPlan {
        platform_id: live_caps.platform_id.clone(),
        platform_revision: live_caps.platform_revision.clone(),
        image_revision: live_caps.image_revision.clone(),
        capabilities: live_caps.capabilities.clone(),
        allocation: ResourceTier::MacosSlot.default_allocation(),
        capacity_group: tsf_policy::execution_plan::CapacityGroupId::new("studio-macos").unwrap(),
        task_queue: "runner-macos".into(),
        isolation: RunnerIsolationProfile::DisposableVmSoftnet,
        timeout_minutes: Some(15),
    };

    let docker_cfg = DockerSessionContainerConfig {
        workspace_checkout_dir: Some(host_workspace),
        scratch_root: Some(tmp.path().join("scratch")),
        ..Default::default()
    };
    let executor = RunnerSessionTurnExecutor::new(DockerRunner::new(DockerRunnerConfig::default()).into())
        .with_docker_config(docker_cfg)
        .with_runner_backend_registry(registry);

    let run_id = make_run_id(991);
    let (line_tx, _line_rx) = tokio::sync::mpsc::unbounded_channel();
    let out = executor
        .execute_attempt_streaming_with_plan(
            ExecuteTurnAttemptRequest {
                session_id: "sess-tart-p1-6".into(),
                turn_id: "turn-tart-p1-6".into(),
                profile: SessionProfile::ProjectAssist,
                execution_mode: SessionExecutionMode::DisposableRunner,
                adapter_kind: InteractiveCliAdapterKind::CodexExecFallback,
                prompt: "verify workspace, env, and continuation on Tart".into(),
                model: None,
                cli_session_ref: None,
                restored_continuation: None,
                container_name: run_id.runner_name(),
                owner_workflow_id: "session-turn/sess-tart-p1-6/turn-tart-p1-6".into(),
                resumed_from_summary: false,
                fallback_reason: None,
                timeout_secs: Some(30),
                remaining_timeout: Some(Duration::from_secs(30)),
                project_id: Some("demo".into()),
                repo: None,
                pinned_sha: None,
                authorized_principal: None,
            },
            TurnCancellationToken::new(),
            line_tx,
            Some(plan),
        )
        .await
        .expect("Tart interactive turn must succeed end-to-end");

    assert_eq!(
        out.exit_code,
        Some(0),
        "expected exit_code 0, stderr={:?}",
        out.stderr_tail
    );
    assert!(
        out.stdout_lines
            .iter()
            .any(|l| l.contains("TART_INTERACTIVE_OK")),
        "expected guest CLI output line, got: {:?}",
        out.stdout_lines
    );
    assert!(
        out.extracted_continuation_files
            .get("thread.json")
            .is_some_and(|v| v.contains("tart-guest-cont-v1") && v.contains("TART_WS_OK")),
        "Tart guest continuation files MUST be extracted back before VM teardown, got: {:?}",
        out.extracted_continuation_files
    );
}

/// R4 P1-1 regression: Whenever Docker container inventory OR Tart VM inventory returns `Err`,
/// `OrphanReaper::reconcile_at` MUST preserve coordinator leases belonging to the failed runtime
/// (and leases with unknown runtime metadata) and record diagnostic errors instead of treating a
/// failed inventory as an empty container/VM list!
#[tokio::test]
async fn p4c_r4_p1_1_orphan_reaper_preserves_coordinator_leases_when_docker_or_tart_inventory_fails()
{
    use std::pin::Pin;
    use tsf_adapters::reaper::{
        ActiveRunDirEntry, CoordinatorLeaseEntry, FenceError, ManagedContainer,
        ORPHAN_GRACE_WINDOW_MS, OrphanReaper, OrphanResourceBackend, RunWorkflowFenceStatus,
        StagingRefEntry, WorkflowStatusFence,
    };

    struct AlwaysNotFoundFence;
    impl WorkflowStatusFence for AlwaysNotFoundFence {
        fn describe_run_workflow<'a>(
            &'a self,
            _workflow_id: &'a str,
        ) -> Pin<
            Box<dyn std::future::Future<Output = Result<RunWorkflowFenceStatus, FenceError>> + Send + 'a>,
        > {
            Box::pin(async { Ok(RunWorkflowFenceStatus::NotFound) })
        }
    }

    struct FailingInventoryBackend {
        fail_docker: bool,
        fail_tart: bool,
        leases: Vec<CoordinatorLeaseEntry>,
    }

    impl OrphanResourceBackend for FailingInventoryBackend {
        fn current_boot_session_uuid(&self) -> Result<String, String> {
            Ok("BOOT-R4-P1-1".into())
        }
        fn process_start_time_secs(&self, _pid: i32) -> Result<Option<u64>, String> {
            Ok(None)
        }
        fn kill_process_group(&self, _pgid: i32) -> Result<(), String> {
            Ok(())
        }
        fn list_managed_docker_containers<'a>(
            &'a self,
        ) -> Pin<Box<dyn std::future::Future<Output = Result<Vec<ManagedContainer>, String>> + Send + 'a>>
        {
            let fail = self.fail_docker;
            Box::pin(async move {
                if fail {
                    Err("docker daemon unreachable".into())
                } else {
                    Ok(Vec::new())
                }
            })
        }
        fn remove_docker_container<'a>(
            &'a self,
            _name: &'a str,
        ) -> Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_tart_vms<'a>(
            &'a self,
        ) -> Pin<Box<dyn std::future::Future<Output = Result<Vec<String>, String>> + Send + 'a>> {
            let fail = self.fail_tart;
            Box::pin(async move {
                if fail {
                    Err("tart list -q exited with status 1".into())
                } else {
                    Ok(Vec::new())
                }
            })
        }
        fn remove_tart_vm<'a>(
            &'a self,
            _name: &'a str,
        ) -> Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_staging_refs<'a>(
            &'a self,
        ) -> Pin<Box<dyn std::future::Future<Output = Result<Vec<StagingRefEntry>, String>> + Send + 'a>>
        {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn delete_staging_ref<'a>(
            &'a self,
            _entry: &'a StagingRefEntry,
        ) -> Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_active_run_dirs<'a>(
            &'a self,
        ) -> Pin<
            Box<dyn std::future::Future<Output = Result<Vec<ActiveRunDirEntry>, String>> + Send + 'a>,
        > {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn remove_active_run_dir<'a>(
            &'a self,
            _path: &'a Path,
        ) -> Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_coordinator_leases<'a>(
            &'a self,
        ) -> Pin<
            Box<
                dyn std::future::Future<Output = Result<Vec<CoordinatorLeaseEntry>, String>>
                    + Send
                    + 'a,
            >,
        > {
            let leases = self.leases.clone();
            Box::pin(async move { Ok(leases) })
        }
        fn release_coordinator_lease<'a>(
            &'a self,
            _run_id: RunId,
        ) -> Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
    }

    let now_ms = 1_766_800_500_000_u64;
    let old_ts = now_ms - ORPHAN_GRACE_WINDOW_MS - 60_000;
    let linux_run = RunId::from_parts(old_ts, 11);
    let macos_run = RunId::from_parts(old_ts, 12);
    let unknown_run = RunId::from_parts(old_ts, 13);

    let leases = vec![
        CoordinatorLeaseEntry::new(linux_run, None)
            .with_pool("linux-standard")
            .with_capacity_group("studio-linux"),
        CoordinatorLeaseEntry::new(macos_run, None)
            .with_pool("macos-xcode")
            .with_capacity_group("studio-macos"),
        CoordinatorLeaseEntry::new(unknown_run, None),
    ];

    // Case A: Docker inventory fails -> Linux & unknown leases preserved; macOS lease released.
    let docker_err_reaper = OrphanReaper::new(
        Arc::new(AlwaysNotFoundFence),
        Arc::new(FailingInventoryBackend {
            fail_docker: true,
            fail_tart: false,
            leases: leases.clone(),
        }),
    );
    let docker_report = docker_err_reaper
        .reconcile_at(now_ms)
        .await
        .expect("reconcile_at must complete with diagnostic errors");
    assert_eq!(
        docker_report.released_leases,
        vec![macos_run],
        "Docker inventory failure MUST preserve Linux and unknown leases while allowing macOS lease release"
    );
    assert!(
        docker_report
            .inventory_errors
            .iter()
            .any(|e| e.contains("docker inventory failed")),
        "expected diagnostic docker inventory error, got: {:?}",
        docker_report.inventory_errors
    );

    // Case B: Tart inventory fails -> macOS & unknown leases preserved; Linux lease released.
    let tart_err_reaper = OrphanReaper::new(
        Arc::new(AlwaysNotFoundFence),
        Arc::new(FailingInventoryBackend {
            fail_docker: false,
            fail_tart: true,
            leases,
        }),
    );
    let tart_report = tart_err_reaper
        .reconcile_at(now_ms)
        .await
        .expect("reconcile_at must complete with diagnostic errors");
    assert_eq!(
        tart_report.released_leases,
        vec![linux_run],
        "Tart inventory failure MUST preserve macOS and unknown leases while allowing Linux lease release"
    );
    assert!(
        tart_report
            .inventory_errors
            .iter()
            .any(|e| e.contains("tart inventory failed")),
        "expected diagnostic tart inventory error, got: {:?}",
        tart_report.inventory_errors
    );

    // Case C (R5 P1): Conflicting legacy pool vs admitted capacity_group AND non-substring custom
    // groups (`apple-silicon`, `starter` which contains "tart"!) MUST use authoritative host-owned
    // mapping and fail closed requiring BOTH inventories when unmapped.
    let conflicting_docker_run = RunId::from_parts(old_ts, 21);
    let unmapped_apple_run = RunId::from_parts(old_ts, 22);
    let mapped_starter_docker_run = RunId::from_parts(old_ts, 23);
    let r5_leases = vec![
        // Project default pool = macos-xcode, but actually admitted on studio-linux (Docker)!
        CoordinatorLeaseEntry::new(conflicting_docker_run, None)
            .with_pool("macos-xcode")
            .with_capacity_group("studio-linux"),
        // Project default pool = linux-standard, admitted on unmapped custom "apple-silicon"!
        CoordinatorLeaseEntry::new(unmapped_apple_run, None)
            .with_pool("linux-standard")
            .with_capacity_group("apple-silicon"),
        // Custom Docker group named "starter" (contains substring "tart"!) explicitly mapped to Docker!
        CoordinatorLeaseEntry::new(mapped_starter_docker_run, None)
            .with_pool("linux-standard")
            .with_capacity_group("starter"),
    ];
    let mut custom_map = BTreeMap::new();
    custom_map.insert(
        "studio-linux".to_string(),
        BTreeSet::from([tsf_policy::config::RunnerAdapterKind::Docker]),
    );
    custom_map.insert(
        "starter".to_string(),
        BTreeSet::from([tsf_policy::config::RunnerAdapterKind::Docker]),
    );

    // Docker fails -> conflicting `studio-linux`, unmapped `apple-silicon`, AND `starter` MUST ALL be preserved!
    let r5_docker_fail = OrphanReaper::new(
        Arc::new(AlwaysNotFoundFence),
        Arc::new(FailingInventoryBackend {
            fail_docker: true,
            fail_tart: false,
            leases: r5_leases.clone(),
        }),
    )
    .with_capacity_group_adapters(custom_map.clone());
    let r5_docker_report = r5_docker_fail.reconcile_at(now_ms).await.unwrap();
    assert!(
        r5_docker_report.released_leases.is_empty(),
        "R5 P1: Docker inventory failure MUST preserve studio-linux (even with macos-xcode default pool), unmapped apple-silicon, and starter; got {:?}",
        r5_docker_report.released_leases
    );

    // Tart fails -> unmapped `apple-silicon` MUST be preserved (even with linux-standard default pool),
    // while explicitly Docker-mapped `studio-linux` and `starter` MAY be released!
    let r5_tart_fail = OrphanReaper::new(
        Arc::new(AlwaysNotFoundFence),
        Arc::new(FailingInventoryBackend {
            fail_docker: false,
            fail_tart: true,
            leases: r5_leases,
        }),
    )
    .with_capacity_group_adapters(custom_map);
    let r5_tart_report = r5_tart_fail.reconcile_at(now_ms).await.unwrap();
    assert_eq!(
        r5_tart_report.released_leases,
        vec![conflicting_docker_run, mapped_starter_docker_run],
        "R5 P1: Tart inventory failure MUST preserve unmapped apple-silicon while releasing authoritative Docker-only groups"
    );
}

/// R4 P1-6 regression: Native macOS Mach-O validation for Tart interactive turn MCP client
/// selection MUST reject Linux ELF binaries (like `state_dir/bin/tsf-linux`) and non-Mach-O
/// files while accepting native Mach-O binaries — and NEVER reuse `docker_cfg.tsf_bin_host_mount`
/// when staging a macOS Tart guest!
#[test]
fn p4c_r4_p1_6_tart_mcp_client_rejects_elf_and_accepts_macho() {
    use tsf_adapters::session_runtime::{is_macos_macho_magic, read_validated_macos_macho_binary};

    let tmp = TempDir::new().unwrap();

    // 1. Linux ELF binary (`\x7fELF...`) -> MUST be rejected!
    let elf_path = tmp.path().join("tsf-linux");
    fs::write(&elf_path, b"\x7fELF\x02\x01\x01\x00linux-binary-body").unwrap();
    assert!(!is_macos_macho_magic(b"\x7fELF\x02\x01\x01\x00"));
    let elf_err = read_validated_macos_macho_binary(&elf_path)
        .expect_err("ELF binary MUST be rejected for macOS Tart MCP client staging");
    assert!(
        elf_err.to_string().contains("ELF"),
        "expected explicit ELF rejection error, got: {elf_err}"
    );

    // 2. Shell script / non-Mach-O -> MUST be rejected!
    let script_path = tmp.path().join("tsf.sh");
    fs::write(&script_path, b"#!/bin/sh\necho hi\n").unwrap();
    let script_err = read_validated_macos_macho_binary(&script_path)
        .expect_err("non-Mach-O script MUST be rejected");
    assert!(
        script_err.to_string().contains("non-Mach-O"),
        "expected non-Mach-O rejection error, got: {script_err}"
    );

    // 3. Valid 64-bit little-endian Mach-O (`MH_MAGIC_64`: 0xCFFAEDFE) -> accepted!
    let macho64_path = tmp.path().join("tsf-macos-arm64");
    let macho64_bytes = vec![0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01];
    fs::write(&macho64_path, &macho64_bytes).unwrap();
    let loaded = read_validated_macos_macho_binary(&macho64_path)
        .expect("native 64-bit Mach-O binary must be accepted");
    assert_eq!(loaded, macho64_bytes);

    // 4. Valid Universal Fat Mach-O (`FAT_MAGIC`: 0xCAFEBABE) -> accepted!
    let fat_path = tmp.path().join("tsf-macos-universal");
    let fat_bytes = vec![0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x02];
    fs::write(&fat_path, &fat_bytes).unwrap();
    let loaded_fat = read_validated_macos_macho_binary(&fat_path)
        .expect("universal Fat Mach-O binary must be accepted");
    assert_eq!(loaded_fat, fat_bytes);
}

/// R4 P1-7 regression: Cooperative yield on a Tart macOS interactive turn MUST stop the guest CLI,
/// extract guest continuation files BEFORE VM teardown (`tart delete`), and surface any extraction
/// failure explicitly rather than swallowing it or cancelling `backend_cancel` prematurely!
#[tokio::test]
async fn p4c_r4_p1_7_tart_cooperative_yield_extracts_guest_continuation_before_vm_teardown_and_surfaces_errors()
{
    use tsf_adapters::mcp_session::{TurnYieldReason, TurnYieldSignal};
    use tsf_adapters::runner::{DockerRunner, DockerRunnerConfig};
    use tsf_adapters::session_runtime::{
        DockerSessionContainerConfig, ExecuteTurnAttemptRequest, InteractiveCliAdapterKind,
        RunnerSessionTurnExecutor, SessionTurnExecutor, TurnCancellationToken,
    };
    use tsf_policy::console_contracts::{SessionExecutionMode, SessionProfile};

    let host_softnet = PathBuf::from(DEFAULT_SOFTNET_PATH);
    if check_softnet_suid(&host_softnet).status != CheckStatus::Pass {
        eprintln!(
            "skipping Tart cooperative yield test: {} is not 04755 root:wheel",
            host_softnet.display()
        );
        return;
    }

    let tmp = TempDir::new().unwrap();
    let base_image = "tsf-macos-xcode-yield";

    let host_workspace = tmp.path().join("host-workspace");
    fs::create_dir_all(&host_workspace).unwrap();
    fs::write(host_workspace.join("MARKER.txt"), "YIELD_WS\n").unwrap();

    // Fake guest `codex` writes continuation state, emits a readiness line on stdout, and then
    // blocks waiting for cooperative yield cancellation!
    let fake_guest_bin = tmp.path().join("guest-bin");
    fs::create_dir_all(&fake_guest_bin).unwrap();
    let fake_codex = fake_guest_bin.join("codex");
    write_executable(
        &fake_codex,
        r#"#!/bin/sh
set -eu
mkdir -p "$TSF_CONTINUATION_DIR"
printf '{"yield_saved":true,"marker":"before-teardown"}\n' > "$TSF_CONTINUATION_DIR/thread.json"
printf '{"type":"item.completed","item":{"type":"agent_message","text":"READY_TO_YIELD"}}\n'
sleep 30
"#,
    );

    let tart_state = tmp.path().join("tart-yield-state");
    let tart_log = tmp.path().join("tart-yield.log");
    let fail_extract_flag = tmp.path().join("fail-extract.flag");
    fs::create_dir_all(tart_state.join("vms")).unwrap();
    fs::write(
        tart_state.join("vms").join(format!("{base_image}.json")),
        r#"{"OS":"darwin","Arch":"arm64","CPU":6,"Memory":24576,"Disk":100,"State":"stopped","Running":false}"#,
    )
    .unwrap();
    let fake_tart = tmp.path().join("fake-tart-yield.sh");
    write_executable(
        &fake_tart,
        &format!(
            r#"#!/bin/sh
set -eu
STATE="{state}"
LOG="{log}"
FAIL_FLAG="{fail_flag}"
VMS="$STATE/vms"
GUESTS="$STATE/guests"
mkdir -p "$VMS" "$GUESTS"
CMD="${{1:-}}"
case "$CMD" in
  get)
    cat "$VMS/$2.json"
    exit 0
    ;;
  list)
    echo "Source Name Disk Size State"
    for f in "$VMS"/tsf-*; do
      [ -e "$f" ] || continue
      echo "local $(basename "$f") 100 10 running"
    done
    exit 0
    ;;
  clone)
    SRC="$2"; DST="$3"
    printf 'clone %s\n' "$DST" >> "$LOG"
    cp "$VMS/$SRC.json" "$VMS/$DST.json"
    touch "$VMS/$DST"
    mkdir -p "$GUESTS/$DST/Users/admin/workspace" "$GUESTS/$DST/Users/admin/.tsf-run"
    exit 0
    ;;
  set|run|stop)
    exit 0
    ;;
  delete)
    VM="$2"
    printf 'delete %s\n' "$VM" >> "$LOG"
    rm -f "$VMS/$VM" "$VMS/$VM.json"
    rm -rf "$GUESTS/$VM"
    exit 0
    ;;
  exec)
    shift
    if [ "${{1:-}}" = "-i" ]; then shift; fi
    VM="$1"; shift
    ROOT="$GUESTS/$VM"
    if [ "${{1:-}}" = "true" ]; then
      exit 0
    fi
    SH_BIN="$1"; SH_FLAG="$2"; SCRIPT="$3"
    case "$SCRIPT" in
      *"find . -maxdepth 5"*)
        printf 'extract_list %s\n' "$VM" >> "$LOG"
        if [ -f "$FAIL_FLAG" ]; then
          echo "simulated guest continuation read error" >&2
          exit 42
        fi
        ;;
    esac
    if [ ! -d "$ROOT" ]; then
      echo "VM $VM already deleted before exec!" >&2
      exit 99
    fi
    SCRIPT_ADJ=$(printf '%s' "$SCRIPT" | sed "s|/Users/admin|$ROOT/Users/admin|g" | sed "s|exec 'codex'|exec '{guest_bin}/codex'|g")
    export PATH="{guest_bin}:$PATH"
    exec "$SH_BIN" "$SH_FLAG" "$SCRIPT_ADJ"
    ;;
  *)
    echo "unexpected fake tart command: $*" >&2
    exit 1
    ;;
esac
"#,
            state = tart_state.display(),
            log = tart_log.display(),
            fail_flag = fail_extract_flag.display(),
            guest_bin = fake_guest_bin.display(),
        ),
    );

    let vm_bundles_dir = tmp.path().join("vm-bundles");
    let base_bundle = vm_bundles_dir.join(base_image);
    fs::create_dir_all(&base_bundle).unwrap();
    fs::write(
        base_bundle.join("config.json"),
        r#"{"os":"darwin","arch":"arm64"}"#,
    )
    .unwrap();
    fs::write(base_bundle.join("disk.img"), vec![0x77u8; 4096]).unwrap();
    fs::write(
        base_bundle.join("tsf-capabilities.json"),
        r#"{"capabilities":["xcode","ios-simulator"]}"#,
    )
    .unwrap();

    let platform = RunnerPlatformConfig {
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

    let tart_runner = TartRunner::new(TartRunnerConfig {
        tart_bin: fake_tart,
        base_image: base_image.into(),
        softnet_bin: host_softnet,
        exec_ready_timeout: Duration::from_secs(5),
        exec_ready_poll_interval: Duration::from_millis(25),
        ..TartRunnerConfig::default()
    });
    let mac_backend = Arc::new(
        TartMacosRunnerBackend::with_runner(platform, tart_runner).with_vms_dir(&vm_bundles_dir),
    );
    let live_caps = mac_backend.inspect().await.expect("inspect mac backend");
    let mut reg = RunnerBackendRegistry::new();
    reg.register(Arc::clone(&mac_backend) as Arc<dyn RunnerBackend>);
    let registry = Arc::new(reg);

    let plan = ResolvedExecutionPlan {
        platform_id: live_caps.platform_id.clone(),
        platform_revision: live_caps.platform_revision.clone(),
        image_revision: live_caps.image_revision.clone(),
        capabilities: live_caps.capabilities.clone(),
        allocation: ResourceTier::MacosSlot.default_allocation(),
        capacity_group: tsf_policy::execution_plan::CapacityGroupId::new("studio-macos").unwrap(),
        task_queue: "runner-macos".into(),
        isolation: RunnerIsolationProfile::DisposableVmSoftnet,
        timeout_minutes: Some(15),
    };

    // Part 1: Cooperative yield extracts guest continuation BEFORE `tart delete`!
    // Also attach a Linux ELF `tsf_bin_host_mount` to `docker_cfg` to verify Tart ignores it!
    let dummy_linux_elf = tmp.path().join("tsf-linux");
    fs::write(&dummy_linux_elf, b"\x7fELF\x02\x01\x01\x00linux-only").unwrap();
    let yield_sig_1 = TurnYieldSignal::new();
    let docker_cfg_1 = DockerSessionContainerConfig {
        workspace_checkout_dir: Some(host_workspace.clone()),
        scratch_root: Some(tmp.path().join("scratch-1")),
        tsf_bin_host_mount: Some(dummy_linux_elf.clone()),
        ..Default::default()
    };
    let executor_1 =
        RunnerSessionTurnExecutor::new(DockerRunner::new(DockerRunnerConfig::default()).into())
            .with_docker_config(docker_cfg_1)
            .with_runner_backend_registry(Arc::clone(&registry))
            .with_yield_signal(yield_sig_1.clone());

    let (line_tx_1, mut line_rx_1) = tokio::sync::mpsc::unbounded_channel::<String>();
    let yield_trigger_1 = yield_sig_1.clone();
    let trigger_task_1 = tokio::spawn(async move {
        while let Some(line) = line_rx_1.recv().await {
            if line.contains("READY_TO_YIELD") {
                yield_trigger_1.trigger(TurnYieldReason::QuestionRequested);
                break;
            }
        }
    });

    let run_id_1 = make_run_id(992);
    let out_1 = executor_1
        .execute_attempt_streaming_with_plan(
            ExecuteTurnAttemptRequest {
                session_id: "sess-tart-yield-1".into(),
                turn_id: "turn-tart-yield-1".into(),
                profile: SessionProfile::ProjectAssist,
                execution_mode: SessionExecutionMode::DisposableRunner,
                adapter_kind: InteractiveCliAdapterKind::CodexExecFallback,
                prompt: "yield and preserve continuation".into(),
                model: None,
                cli_session_ref: None,
                restored_continuation: None,
                container_name: run_id_1.runner_name(),
                owner_workflow_id: "session-turn/sess-tart-yield-1/turn-tart-yield-1".into(),
                resumed_from_summary: false,
                fallback_reason: None,
                timeout_secs: Some(30),
                remaining_timeout: Some(Duration::from_secs(30)),
                project_id: Some("demo".into()),
                repo: None,
                pinned_sha: None,
                authorized_principal: None,
            },
            TurnCancellationToken::new(),
            line_tx_1,
            Some(plan.clone()),
        )
        .await
        .expect("cooperative yield on Tart must succeed after extracting continuation");
    let _ = trigger_task_1.await;

    assert_eq!(
        out_1.yielded_reason,
        Some(TurnYieldReason::QuestionRequested),
        "expected cooperative yield reason"
    );
    assert!(
        out_1
            .extracted_continuation_files
            .get("thread.json")
            .is_some_and(|v| v.contains("before-teardown")),
        "Tart guest continuation MUST be extracted BEFORE VM teardown on yield, got: {:?}",
        out_1.extracted_continuation_files
    );

    let log_text = fs::read_to_string(&tart_log).expect("read tart log");
    let extract_pos = log_text
        .find(&format!("extract_list {}", run_id_1.runner_name()))
        .unwrap_or_else(|| panic!("expected extract_list in tart log:\n{log_text}"));
    let delete_pos = log_text
        .find(&format!("delete {}", run_id_1.runner_name()))
        .unwrap_or_else(|| panic!("expected delete in tart log:\n{log_text}"));
    assert!(
        extract_pos < delete_pos,
        "continuation extraction MUST occur strictly BEFORE VM delete!\n{log_text}"
    );

    // Part 2: When continuation extraction fails during cooperative yield, the error MUST be
    // surfaced explicitly (NEVER silently swallowed!).
    fs::write(&fail_extract_flag, b"1").unwrap();
    let yield_sig_2 = TurnYieldSignal::new();
    let docker_cfg_2 = DockerSessionContainerConfig {
        workspace_checkout_dir: Some(host_workspace),
        scratch_root: Some(tmp.path().join("scratch-2")),
        ..Default::default()
    };
    let executor_2 =
        RunnerSessionTurnExecutor::new(DockerRunner::new(DockerRunnerConfig::default()).into())
            .with_docker_config(docker_cfg_2)
            .with_runner_backend_registry(registry)
            .with_yield_signal(yield_sig_2.clone());

    let (line_tx_2, mut line_rx_2) = tokio::sync::mpsc::unbounded_channel::<String>();
    let yield_trigger_2 = yield_sig_2.clone();
    let trigger_task_2 = tokio::spawn(async move {
        while let Some(line) = line_rx_2.recv().await {
            if line.contains("READY_TO_YIELD") {
                yield_trigger_2.trigger(TurnYieldReason::ApprovalRequested);
                break;
            }
        }
    });

    let run_id_2 = make_run_id(993);
    let err_2 = executor_2
        .execute_attempt_streaming_with_plan(
            ExecuteTurnAttemptRequest {
                session_id: "sess-tart-yield-2".into(),
                turn_id: "turn-tart-yield-2".into(),
                profile: SessionProfile::ProjectAssist,
                execution_mode: SessionExecutionMode::DisposableRunner,
                adapter_kind: InteractiveCliAdapterKind::CodexExecFallback,
                prompt: "yield with failing extraction".into(),
                model: None,
                cli_session_ref: None,
                restored_continuation: None,
                container_name: run_id_2.runner_name(),
                owner_workflow_id: "session-turn/sess-tart-yield-2/turn-tart-yield-2".into(),
                resumed_from_summary: false,
                fallback_reason: None,
                timeout_secs: Some(30),
                remaining_timeout: Some(Duration::from_secs(30)),
                project_id: Some("demo".into()),
                repo: None,
                pinned_sha: None,
                authorized_principal: None,
            },
            TurnCancellationToken::new(),
            line_tx_2,
            Some(plan),
        )
        .await
        .expect_err("Tart guest continuation extraction failure on yield MUST be surfaced as Err!");
    let _ = trigger_task_2.await;
    assert!(
        err_2.to_string().contains("Tart guest continuation"),
        "expected explicit Tart guest continuation error, got: {err_2}"
    );
}
