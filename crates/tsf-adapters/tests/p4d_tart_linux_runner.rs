//! Phase 4 / P4D (`#131`) Disposable ARM64 Tart Linux VM Container-Build & Verification Runner
//! conformance suite, durable `RunsLedger` VM ownership & worker-restart recovery, delayed-clone
//! cancellation, 4-workload conformance, unified 128 GiB capacity-admission & `OrphanReaper`,
//! live negative Softnet isolation probes, and live `shelfarr` `docker buildx` + unmodified
//! `./scripts/verify-container.sh` end-to-end acceptance test.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tempfile::TempDir;
use tsf_adapters::host_checks::{CheckStatus, DEFAULT_SOFTNET_PATH, check_softnet_suid};
use tsf_adapters::ledger::{RunnerVmOwnershipRow, RunsLedger};
use tsf_adapters::reaper::{
    ActiveRunDirEntry, CoordinatorLeaseEntry, FenceError, ManagedContainer, OrphanReaper,
    OrphanResourceBackend, RunWorkflowFenceStatus, StagingRefEntry, WorkflowStatusFence,
};
use tsf_adapters::runner::RunnerError;
use tsf_adapters::runner_backend::{
    AdmittedExecutionPlan, AgentWorkload, CancellationToken, CheckGroupWorkload,
    HookExecutionResult, InteractiveTurnWorkload, OnboardingDryRunWorkload, ResourceOwnership,
    RunnerBackend, RunnerBackendRegistry, RunnerExecutionHook, RunnerWorkload,
    TartLinuxRunnerBackend, WorkloadExecutionOptions,
};
use tsf_adapters::tart_linux_runner::{
    DEFAULT_TART_LINUX_BASE_IMAGE, SoftnetIsolationProbeOptions,
    TART_LINUX_SOFTNET_BLOCK_EGRESS_GUARDED, TART_LINUX_SOFTNET_BLOCK_HERMETIC,
    TartLinuxNetworkPolicy, TartLinuxRunner, TartLinuxRunnerConfig, build_tart_linux_run_args,
    parse_tart_base_image_ref, select_tart_linux_network_policy, validate_tart_linux_allocation,
};
use tsf_policy::capacity::{
    CapacityAdmissionState, CapacityBudget, CapacityGroupBudget, LeasePriority, LeaseRequest,
};
use tsf_policy::config::{
    CheckStepConfig, CheckTier, HostConfig, ResourceTier, RunnerAdapterKind, RunnerArch, RunnerOs,
    RunnerPlatformConfig, RunnerPool,
};
use tsf_policy::execution_plan::{
    CapacityGroupId, PlatformId, RunnerCapability, RunnerIsolationProfile,
    RunnerPlatformDescriptor, RunnerRequirements, resolve_execution_plan,
};
use tsf_policy::id::RunId;

/// Pinned full-file `disk.img` SHA-256 of the local `tsf-linux-docker-arm64` base VM image.
const PINNED_LIVE_TART_LINUX_DISK_SHA256: &str =
    "44a0f079440a7d575a1e213f432fc14fc326559c9197dd6fcf5c5ff6584d6330";

/// Process-wide async lock serializing live Tart Linux VM tests so concurrent `cargo test`
/// runs never contend on VM capacity or host resources.
static LIVE_TART_VM_TEST_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();

fn live_vm_lock() -> &'static tokio::sync::Mutex<()> {
    LIVE_TART_VM_TEST_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn write_executable(path: &Path, script: &str) {
    fs::write(path, script).expect("write executable script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
}

fn make_run_id(seq: u128) -> RunId {
    RunId::from_parts(1_767_100_000_000 + seq as u64, seq)
}

fn fresh_live_run_id(salt: u128) -> RunId {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1_767_100_000_000);
    let pid = u128::from(std::process::id());
    RunId::from_parts(now_ms, (pid << 16) ^ salt)
}

fn platform_config_for_tart_linux(base_image: &str, allow_mutable_tag: bool) -> RunnerPlatformConfig {
    RunnerPlatformConfig {
        id: PlatformId::new("studio-linux-container-vm").unwrap(),
        adapter: RunnerAdapterKind::TartLinux,
        runtime: None,
        image: None,
        allow_mutable_tag,
        base_image: Some(base_image.to_string()),
        capacity_group: "studio-linux-vm".into(),
        os: RunnerOs::Linux,
        arch: RunnerArch::Arm64,
        isolation: RunnerIsolationProfile::DisposableVmSoftnet,
        capabilities: BTreeSet::from([
            "linux".into(),
            "arm64".into(),
            "docker-build".into(),
            "docker-run".into(),
            "container-verify".into(),
        ]),
    }
}

fn build_minimal_tar(files: &[(&str, &[u8])]) -> Vec<u8> {
    let dir = TempDir::new().unwrap();
    for (rel, bytes) in files {
        let p = dir.path().join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, bytes).unwrap();
    }
    let out = Command::new("tar")
        .args(["-cf", "-", "-C"])
        .arg(dir.path())
        .arg(".")
        .output()
        .expect("run tar");
    assert!(out.status.success(), "tar failed");
    out.stdout
}

fn seed_fake_tart_linux_bundle(vms_dir: &Path, vm_name: &str, with_sidecar: bool) -> (PathBuf, String) {
    let vm_dir = vms_dir.join(vm_name);
    fs::create_dir_all(&vm_dir).unwrap();
    fs::write(
        vm_dir.join("config.json"),
        r#"{"os":"linux","arch":"arm64","cpuCount":6,"memorySize":12884901888,"diskFormat":"raw","version":1}"#,
    )
    .unwrap();
    let disk_path = vm_dir.join("disk.img");
    let mut disk_bytes = vec![0x42u8; 256 * 1024];
    disk_bytes[0] = 0x55;
    disk_bytes[128 * 1024] = 0xAA;
    fs::write(&disk_path, &disk_bytes).unwrap();
    let disk_sha256 = tsf_adapters::crypto::sha256_hex(&disk_bytes);

    if with_sidecar {
        fs::write(
            vm_dir.join("tsf-capabilities.json"),
            r#"{"schema_version":1,"capabilities":["linux","arm64","docker-build","docker-run","container-verify"]}"#,
        )
        .unwrap();
    }
    (disk_path, disk_sha256)
}

fn create_fake_tart_linux_script(state_dir: &Path, base_image: &str) -> PathBuf {
    let vms_dir = state_dir.join("vms");
    let workspaces_dir = state_dir.join("workspaces");
    fs::create_dir_all(&vms_dir).unwrap();
    fs::create_dir_all(&workspaces_dir).unwrap();
    fs::write(vms_dir.join(base_image), "linux\n").unwrap();

    let script_path = state_dir.join("fake-tart-linux.sh");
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
      OS_KIND=$(cat "$VMS/$VM")
      case "$OS_KIND" in
        darwin)
          printf '{{"OS":"darwin","Arch":"arm64","CPU":6,"Memory":24576,"Disk":100,"DiskFormat":"asif","State":"stopped","Running":false}}\n'
          ;;
        corrupt)
          echo "corrupt metadata for $VM" >&2
          exit 1
          ;;
        no_os)
          printf '{{"Arch":"arm64","CPU":6,"Memory":12288,"Disk":35,"State":"stopped","Running":false}}\n'
          ;;
        x86_64)
          printf '{{"OS":"linux","Arch":"x86_64","CPU":6,"Memory":12288,"Disk":35,"DiskFormat":"raw","State":"stopped","Running":false}}\n'
          ;;
        *)
          printf '{{"OS":"linux","Arch":"arm64","CPU":6,"Memory":12288,"Disk":35,"DiskFormat":"raw","State":"stopped","Running":false}}\n'
          ;;
      esac
      exit 0
    fi
    echo "VM $VM does not exist" >&2
    exit 1
    ;;
  list)
    if [ "${{2:-}}" = "--format" ] && [ "${{3:-}}" = "json" ]; then
      printf '['
      FIRST=1
      for f in "$VMS"/*; do
        [ -f "$f" ] || continue
        case "$f" in *.json) continue ;; esac
        NAME=$(basename "$f")
        if [ "$FIRST" -eq 0 ]; then printf ','; fi
        FIRST=0
        printf '{{"Name":"%s","Source":"local","State":"stopped","Running":false}}' "$NAME"
      done
      printf ']\n'
    else
      printf 'Source Name Disk Size State\n'
      for f in "$VMS"/*; do
        [ -f "$f" ] || continue
        case "$f" in *.json) continue ;; esac
        NAME=$(basename "$f")
        printf 'local %s 35 4 stopped\n' "$NAME"
      done
    fi
    exit 0
    ;;
  clone)
    SRC="$2"
    DST="$3"
    if [ -f "$STATE_DIR/delay-clone-$DST" ]; then
      touch "$STATE_DIR/clone-started-$DST"
      sleep 1
    fi
    [ -f "$VMS/$SRC" ] || {{ echo "base image $SRC not found" >&2; exit 1; }}
    cp "$VMS/$SRC" "$VMS/$DST"
    mkdir -p "$WORKSPACES/$DST"
    printf 'clone %s -> %s (TART_NO_AUTO_PRUNE=%s)\n' "$SRC" "$DST" "${{TART_NO_AUTO_PRUNE:-}}" >> "$STATE_DIR/tart-clone-args.log"
    exit 0
    ;;
  set)
    shift
    printf '%s\n' "$*" >> "$STATE_DIR/tart-set-args.log"
    exit 0
    ;;
  run)
    shift
    printf '%s\n' "$*" >> "$STATE_DIR/tart-run-args.log"
    RUN_VM=""
    for arg in "$@"; do
      case "$arg" in
        --*) ;;
        *) RUN_VM="$arg" ;;
      esac
    done
    if [ -n "$RUN_VM" ]; then
      printf '%s\n' "$$" > "$STATE_DIR/run-pid-$RUN_VM"
    fi
    sleep 60 &
    SLEEP_PID=$!
    trap 'kill "$SLEEP_PID" 2>/dev/null || true; exit 0' TERM INT
    wait "$SLEEP_PID" 2>/dev/null || true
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
    SH_BIN="$1"; SH_FLAG="$2"; SCRIPT="$3"
    case "$SCRIPT" in
      *"SOFTNET_PREFLIGHT_OK"*)
        if [ -f "$STATE_DIR/fail-softnet-preflight-$VM" ]; then
          echo "SOFTNET_PREFLIGHT_FAIL: unexpectedly reachable: gw_tcp:192.168.64.1:7334" >&2
          exit 32
        fi
        echo "SOFTNET_PREFLIGHT_OK:gw=192.168.64.1"
        exit 0
        ;;
      *"tar -xf -"*)
        touch "$STATE_DIR/tar-staged-$VM"
        ;;
    esac
    if [ -f "$STATE_DIR/delay-find-$VM" ]; then
      case "$SCRIPT" in
        *"find . -maxdepth 6"*)
          touch "$STATE_DIR/find-started-$VM"
          sleep 3
          ;;
      esac
    fi
    SCRIPT_ADJ=$(printf '%s' "$SCRIPT" | sed "s|/workspace|$WS|g" | sed "s|/home/admin|$WS/home|g")
    mkdir -p "$WS/home"
    cd "$WS"
    exec "$SH_BIN" "$SH_FLAG" "$SCRIPT_ADJ"
    ;;
  stop)
    VM=""
    for arg in "$@"; do
      case "$arg" in
        stop|--timeout|1) ;;
        *) VM="$arg" ;;
      esac
    done
    if [ -n "$VM" ] && [ -f "$STATE_DIR/run-pid-$VM" ]; then
      RPID=$(cat "$STATE_DIR/run-pid-$VM" 2>/dev/null || true)
      if [ -n "$RPID" ]; then
        kill "$RPID" 2>/dev/null || true
      fi
      rm -f "$STATE_DIR/run-pid-$VM"
    fi
    exit 0
    ;;
  delete)
    VM="$2"
    if [ -f "$STATE_DIR/hang-delete-$VM" ]; then
      sleep 10
    fi
    if [ -f "$STATE_DIR/fake-not-found-but-present-$VM" ]; then
      echo "Error: helper binary not found while deleting $VM" >&2
      exit 1
    fi
    if [ -f "$STATE_DIR/fail-delete-$VM" ]; then
      echo "simulated tart delete failure for $VM" >&2
      exit 1
    fi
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

#[test]
fn tart_linux_run_args_digest_parsing_and_allocation_validation() {
    let public_args =
        build_tart_linux_run_args("tsf-run-test", TartLinuxNetworkPolicy::PublicEgressOnly);
    assert!(public_args.contains(&"--no-graphics".to_string()));
    assert!(public_args.contains(&"--no-audio".to_string()));
    assert!(public_args.contains(&"--no-clipboard".to_string()));
    assert!(public_args.contains(&"--net-softnet".to_string()));
    assert!(
        public_args.contains(&format!(
            "--net-softnet-block={TART_LINUX_SOFTNET_BLOCK_EGRESS_GUARDED}"
        )),
        "must enforce explicit --net-softnet-block rules, got {public_args:?}"
    );
    assert!(
        !public_args.iter().any(|a| a.starts_with("--dir")
            || a.starts_with("--disk")
            || a.contains("softnet-allow")
            || a.contains("softnet-expose")),
        "must NEVER attach VirtioFS mounts, host disks, or softnet-allow/expose: {public_args:?}"
    );

    let hermetic_args =
        build_tart_linux_run_args("tsf-run-hermetic", TartLinuxNetworkPolicy::HermeticOffline);
    assert!(hermetic_args.contains(&format!(
        "--net-softnet-block={TART_LINUX_SOFTNET_BLOCK_HERMETIC}"
    )));

    // Policy selection: purely hermetic checks -> HermeticOffline; host check / prep -> PublicEgressOnly.
    let hermetic_wl = RunnerWorkload::CheckGroup(CheckGroupWorkload::new(
        "hermetic-only",
        vec![CheckStepConfig {
            name: "unit".into(),
            tier: CheckTier::Hermetic,
            cmd: "echo ok".into(),
        }],
    ));
    assert_eq!(
        select_tart_linux_network_policy(&hermetic_wl),
        TartLinuxNetworkPolicy::HermeticOffline
    );

    let container_wl = RunnerWorkload::CheckGroup(CheckGroupWorkload::new(
        "container-verify",
        vec![CheckStepConfig {
            name: "docker-verify".into(),
            tier: CheckTier::Host,
            cmd: "docker buildx build --load -t shelfarr:ci . && ./scripts/verify-container.sh shelfarr:ci".into(),
        }],
    ));
    assert_eq!(
        select_tart_linux_network_policy(&container_wl),
        TartLinuxNetworkPolicy::PublicEgressOnly
    );

    // Digest parsing rejects malformed digests (P2-1).
    assert_eq!(
        parse_tart_base_image_ref("tsf-linux-docker-arm64"),
        ("tsf-linux-docker-arm64", None)
    );
    assert_eq!(
        parse_tart_base_image_ref("tsf-linux-docker-arm64@sha256:not-a-valid-sha256"),
        ("tsf-linux-docker-arm64", None)
    );
    assert_eq!(
        parse_tart_base_image_ref(
            "tsf-linux-docker-arm64@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        ),
        (
            "tsf-linux-docker-arm64",
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        )
    );

    // Invalid / unrepresentable allocations fail closed instead of clamping (P2-2).
    assert_eq!(validate_tart_linux_allocation(6, 12_288).unwrap(), (6, 12_288));
    assert!(validate_tart_linux_allocation(0, 12_288).is_err());
    assert!(validate_tart_linux_allocation(128, 12_288).is_err());
    assert!(validate_tart_linux_allocation(6, 512).is_err());
    assert!(validate_tart_linux_allocation(6, u64::from(u32::MAX) + 1).is_err());
}

#[tokio::test]
async fn tart_linux_runner_backend_conformance_all_workloads_delayed_cancel_durable_ownership_and_p2_guards() {
    let softnet_path = PathBuf::from(DEFAULT_SOFTNET_PATH);
    if check_softnet_suid(&softnet_path).status != CheckStatus::Pass {
        panic!("expected host softnet SUID 04755 root:wheel at {DEFAULT_SOFTNET_PATH}");
    }

    let tmp = TempDir::new().unwrap();
    let fake_tart = create_fake_tart_linux_script(tmp.path(), DEFAULT_TART_LINUX_BASE_IMAGE);
    let bundles_dir = tmp.path().join("bundles");
    let (disk_path, disk_sha256) =
        seed_fake_tart_linux_bundle(&bundles_dir, DEFAULT_TART_LINUX_BASE_IMAGE, true);

    let ledger_path = tmp.path().join("runs-ledger.db");
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(&ledger_path).expect("open runs-ledger.db"),
    ));

    let pinned_base_ref = format!("{DEFAULT_TART_LINUX_BASE_IMAGE}@sha256:{disk_sha256}");
    let platform = platform_config_for_tart_linux(&pinned_base_ref, false);
    let backend = Arc::new(
        TartLinuxRunnerBackend::new(
            platform.clone(),
            Some(fake_tart.clone()),
            Some(softnet_path.clone()),
        )
        .with_vms_dir(&bundles_dir)
        .with_guest_health_verification(false)
        .with_ledger(Arc::clone(&ledger)),
    );

    // 1. Inspect returns deterministic verified capabilities matching pinned disk.img SHA-256.
    let caps1 = backend.inspect().await.expect("inspect #1");
    let caps2 = backend.inspect().await.expect("inspect #2");
    assert!(caps1.verified, "diagnostics={:?}", caps1.diagnostics);
    assert_eq!(caps1.platform_id.as_str(), "studio-linux-container-vm");
    assert_eq!(caps1.platform_revision, caps2.platform_revision);
    assert_eq!(caps1.image_revision, caps2.image_revision);
    assert_eq!(caps1.os, "linux");
    assert_eq!(caps1.arch, "arm64");
    assert_eq!(caps1.isolation, RunnerIsolationProfile::DisposableVmSoftnet);

    // 1a (R5 P2-6): Unpinned TartLinux base_image fails closed UNCONDITIONALLY per Spec §3.4
    //    (even when allow_mutable_tag = true, which applies to Docker tags only)!
    for allow_mut in [false, true] {
        let unpinned_strict = TartLinuxRunnerBackend::new(
            platform_config_for_tart_linux(DEFAULT_TART_LINUX_BASE_IMAGE, allow_mut),
            Some(fake_tart.clone()),
            Some(softnet_path.clone()),
        )
        .with_vms_dir(&bundles_dir);
        let unpinned_caps = unpinned_strict.inspect().await.expect("inspect unpinned");
        assert!(
            !unpinned_caps.verified,
            "unpinned TartLinux base_image MUST fail closed unconditionally (allow_mutable_tag={allow_mut})"
        );
        assert!(
            unpinned_caps
                .diagnostics
                .iter()
                .any(|d| d.contains("digest-pinned")),
            "expected digest-pinned diagnostic, got {:?}",
            unpinned_caps.diagnostics
        );
    }

    // 1b: Never fabricate capabilities from image name when tsf-capabilities.json is absent!
    let no_sidecar_dir = tmp.path().join("bundles-no-sidecar");
    seed_fake_tart_linux_bundle(&no_sidecar_dir, DEFAULT_TART_LINUX_BASE_IMAGE, false);
    let no_sidecar_backend = TartLinuxRunnerBackend::new(
        platform_config_for_tart_linux(&pinned_base_ref, false),
        Some(fake_tart.clone()),
        Some(softnet_path.clone()),
    )
    .with_vms_dir(&no_sidecar_dir);
    let unverified_caps = no_sidecar_backend.inspect().await.expect("inspect without sidecar");
    assert!(!unverified_caps.verified);
    assert!(
        !unverified_caps
            .capabilities
            .contains(&RunnerCapability::new("docker-build").unwrap())
    );

    // 1c (P2-4): OS & arch are verified unconditionally even when platform.capabilities omits "linux"/"arm64"!
    let wrong_arch_vm = "tsf-linux-x86-test";
    fs::write(tmp.path().join("vms").join(wrong_arch_vm), "x86_64\n").unwrap();
    let (_, x86_sha) = seed_fake_tart_linux_bundle(&bundles_dir, wrong_arch_vm, true);
    let mut no_os_cap_platform =
        platform_config_for_tart_linux(&format!("{wrong_arch_vm}@sha256:{x86_sha}"), false);
    no_os_cap_platform.capabilities = BTreeSet::from(["docker-build".into()]);
    let wrong_arch_backend = TartLinuxRunnerBackend::new(
        no_os_cap_platform,
        Some(fake_tart.clone()),
        Some(softnet_path.clone()),
    )
    .with_vms_dir(&bundles_dir);
    let wrong_arch_caps = wrong_arch_backend.inspect().await.expect("inspect wrong arch");
    assert!(
        !wrong_arch_caps.verified,
        "arch mismatch MUST fail closed even when 'arm64' is omitted from capabilities"
    );
    assert!(
        wrong_arch_caps
            .diagnostics
            .iter()
            .any(|d| d.contains("arch verification failed")),
        "expected unconditional arch verification failure, got {:?}",
        wrong_arch_caps.diagnostics
    );

    // 1d (R6 P2-6): Non-Linux `platform.os` for `TartLinuxRunnerBackend` fails closed and never
    //    reports a contradictory OS against the inspected Linux guest!
    let mut wrong_os_platform = platform.clone();
    wrong_os_platform.os = RunnerOs::Macos;
    let wrong_os_backend = TartLinuxRunnerBackend::new(
        wrong_os_platform,
        Some(fake_tart.clone()),
        Some(softnet_path.clone()),
    )
    .with_vms_dir(&bundles_dir);
    let wrong_os_caps = wrong_os_backend.inspect().await.expect("inspect wrong os");
    assert!(
        !wrong_os_caps.verified,
        "TartLinuxRunnerBackend with os=macos MUST fail closed (R6 P2-6)"
    );
    assert_eq!(
        wrong_os_caps.os, "linux",
        "inspect() must report the actual inspected guest OS rather than contradicting it"
    );
    assert!(
        wrong_os_caps
            .diagnostics
            .iter()
            .any(|d| d.contains("requires configured os = 'linux'")),
        "expected OS mismatch diagnostic, got {:?}",
        wrong_os_caps.diagnostics
    );

    // 1e (R7 P2-5): Non-ARM64 `platform.arch` for `TartLinuxRunnerBackend` fails closed per Spec §3.4!
    let mut wrong_cfg_arch_platform = platform.clone();
    wrong_cfg_arch_platform.arch = RunnerArch::X86_64;
    let wrong_cfg_arch_backend = TartLinuxRunnerBackend::new(
        wrong_cfg_arch_platform,
        Some(fake_tart.clone()),
        Some(softnet_path.clone()),
    )
    .with_vms_dir(&bundles_dir);
    let wrong_cfg_arch_caps = wrong_cfg_arch_backend
        .inspect()
        .await
        .expect("inspect wrong configured arch");
    assert!(
        !wrong_cfg_arch_caps.verified,
        "TartLinuxRunnerBackend with arch=x86_64 MUST fail closed per Spec §3.4 (R7 P2-5)"
    );
    assert!(
        wrong_cfg_arch_caps
            .diagnostics
            .iter()
            .any(|d| d.contains("requires configured arch = 'arm64'")),
        "expected configured arch diagnostic, got {:?}",
        wrong_cfg_arch_caps.diagnostics
    );

    // 2. Resolve execution plan & execute CheckGroup + Agent + OnboardingDryRun + reject InteractiveTurn (P1-5).
    let groups = BTreeMap::from([(
        "studio-linux-vm".to_string(),
        CapacityGroupBudget {
            memory_mib: 12_288,
            max_concurrent_runs: 1,
            is_macos_guest: false,
        },
    )]);
    let req = RunnerRequirements {
        os: "linux".into(),
        arch: Some("arm64".into()),
        resources: ResourceTier::Heavy,
        requires: BTreeSet::from([
            RunnerCapability::new("docker-build").unwrap(),
            RunnerCapability::new("docker-run").unwrap(),
            RunnerCapability::new("container-verify").unwrap(),
        ]),
        timeout_minutes: 30,
        caches: BTreeSet::new(),
    };
    let descriptor = RunnerPlatformDescriptor {
        id: caps1.platform_id.clone(),
        adapter: "tart_linux".into(),
        capacity_group: CapacityGroupId("studio-linux-vm".into()),
        os: caps1.os.clone(),
        arch: caps1.arch.clone(),
        isolation: caps1.isolation,
        capabilities: caps1.capabilities.clone(),
        platform_revision: caps1.platform_revision.clone(),
        image_revision: caps1.image_revision.clone(),
        verified: caps1.verified,
    };
    let resolved = resolve_execution_plan(&req, &[descriptor], &groups, 35, None)
        .expect("resolve_execution_plan for studio-linux-container-vm");
    assert_eq!(resolved.allocation.memory_mib, 12_288);
    assert_eq!(resolved.allocation.vcpus, 6);

    // 2a. CheckGroup workload + durable ownership registered during exec and cleared after teardown (P1-1).
    let pass_run_id = make_run_id(1);
    let admitted = AdmittedExecutionPlan {
        run_id: pass_run_id,
        workitem_id: Some("workitem/shelfarr/pr/1".into()),
        owner_workflow_id: Some(format!("run/{pass_run_id}")),
        plan: resolved.clone(),
    };
    let ledger_observer = Arc::clone(&ledger);
    let observed_persisted = Arc::new(Mutex::new(false));
    let observed_flag = Arc::clone(&observed_persisted);
    let mut hook_wl = CheckGroupWorkload::new("ownership-check", Vec::new());
    hook_wl.options.custom_hook = Some(RunnerExecutionHook::new(move |ctx, _cancel| {
        let ledger_c = Arc::clone(&ledger_observer);
        let flag_c = Arc::clone(&observed_flag);
        Box::pin(async move {
            let row = ledger_c
                .lock()
                .unwrap()
                .get_runner_vm_ownership(&ctx.container_name)
                .unwrap();
            *flag_c.lock().unwrap() = row.is_some();
            Ok(HookExecutionResult {
                passed: row.is_some(),
                exit_code: Some(0),
                combined_output: "OWNERSHIP_OBSERVED".into(),
                ..Default::default()
            })
        })
    }));
    let hook_out = backend
        .execute(&admitted, RunnerWorkload::CheckGroup(hook_wl), CancellationToken::new())
        .await
        .expect("CheckGroup execute succeeds");
    assert!(hook_out.passed);
    assert!(
        *observed_persisted.lock().unwrap(),
        "durable VM ownership row MUST be present in RunsLedger during execution"
    );
    assert!(
        ledger
            .lock()
            .unwrap()
            .get_runner_vm_ownership(&pass_run_id.runner_name())
            .unwrap()
            .is_none(),
        "durable VM ownership row MUST be cleared after confirmed teardown"
    );

    // 2b. Agent workload & OnboardingDryRun workload both execute cleanly (P1-5).
    let agent_run = make_run_id(2);
    let mut agent_admitted = admitted.clone();
    agent_admitted.run_id = agent_run;
    let agent_out = backend
        .execute(
            &agent_admitted,
            RunnerWorkload::Agent(AgentWorkload::new("echo AGENT_WORKLOAD_OK")),
            CancellationToken::new(),
        )
        .await
        .expect("Agent workload succeeds");
    assert!(agent_out.passed && agent_out.combined_output.contains("AGENT_WORKLOAD_OK"));
    assert!(!tmp.path().join("vms").join(agent_run.runner_name()).exists());

    let dryrun_id = make_run_id(3);
    let mut dryrun_admitted = admitted.clone();
    dryrun_admitted.run_id = dryrun_id;
    let dryrun_out = backend
        .execute(
            &dryrun_admitted,
            RunnerWorkload::OnboardingDryRun(OnboardingDryRunWorkload {
                group_name: "dry-run-group".into(),
                workspace_tar: None,
                caches: Vec::new(),
                env: Vec::new(),
                prep_commands: vec!["echo DRY_PREP".into()],
                checks: vec![CheckStepConfig {
                    name: "dry-check".into(),
                    tier: CheckTier::Host,
                    cmd: "echo DRY_CHECK_OK".into(),
                }],
                artifacts_on_failure: Vec::new(),
                max_output_bytes: 65_536,
                max_artifact_bytes: 65_536,
                options: WorkloadExecutionOptions::default(),
            }),
            CancellationToken::new(),
        )
        .await
        .expect("OnboardingDryRun workload succeeds");
    assert!(dryrun_out.passed && dryrun_out.combined_output.contains("DRY_CHECK_OK"));
    assert!(!tmp.path().join("vms").join(dryrun_id.runner_name()).exists());

    // 2c (P1-5): InteractiveTurn workload fails closed BEFORE cloning any VM!
    let turn_run = make_run_id(4);
    let mut turn_admitted = admitted.clone();
    turn_admitted.run_id = turn_run;
    let turn_err = backend
        .execute(
            &turn_admitted,
            RunnerWorkload::InteractiveTurn(InteractiveTurnWorkload {
                session_id: "ses_1".into(),
                turn_id: "trn_1".into(),
                workspace_tar: None,
                caches: Vec::new(),
                env: Vec::new(),
                command: "echo should-not-run".into(),
                max_output_bytes: 65_536,
                options: WorkloadExecutionOptions::default(),
            }),
            CancellationToken::new(),
        )
        .await
        .expect_err("InteractiveTurn MUST fail closed on TartLinuxRunnerBackend");
    assert!(
        matches!(turn_err, RunnerError::VerificationFailed { ref reason } if reason.contains("InteractiveTurn")),
        "expected VerificationFailed mentioning InteractiveTurn, got {turn_err:?}"
    );
    assert!(!tmp.path().join("vms").join(turn_run.runner_name()).exists());

    // 2d (P2-2): Invalid allocation (vcpus = 0 or memory > u32::MAX) fails closed BEFORE launching!
    let bad_alloc_run = make_run_id(5);
    let mut bad_alloc_admitted = admitted.clone();
    bad_alloc_admitted.run_id = bad_alloc_run;
    bad_alloc_admitted.plan.allocation.vcpus = 0;
    let bad_alloc_err = backend
        .execute(
            &bad_alloc_admitted,
            RunnerWorkload::CheckGroup(CheckGroupWorkload::new(
                "bad-alloc",
                vec![CheckStepConfig {
                    name: "never".into(),
                    tier: CheckTier::Hermetic,
                    cmd: "echo no".into(),
                }],
            )),
            CancellationToken::new(),
        )
        .await
        .expect_err("invalid vcpus=0 must fail closed");
    assert!(matches!(bad_alloc_err, RunnerError::VerificationFailed { .. }));
    assert!(!tmp.path().join("vms").join(bad_alloc_run.runner_name()).exists());

    // 2e (P2-5, R2 P2-4 & R3 P2-4): Bounded pipe draining caps BOTH in-memory output AND
    //     `output_tx` channel across MULTIPLE verbose commands (`pre_exec` + check steps) under ONE
    //     shared workload-wide byte budget!
    let big_out_run = make_run_id(6);
    let mut big_out_admitted = admitted.clone();
    big_out_admitted.run_id = big_out_run;
    let (stream_tx, mut stream_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut big_wl = CheckGroupWorkload::new(
        "bounded-pipe",
        vec![
            CheckStepConfig {
                name: "flood-stdout-1".into(),
                tier: CheckTier::Hermetic,
                cmd: "python3 -c \"import sys; sys.stdout.write('A' * 131072)\"".into(),
            },
            CheckStepConfig {
                name: "flood-stdout-2".into(),
                tier: CheckTier::Hermetic,
                cmd: "python3 -c \"import sys; sys.stdout.write('B' * 131072)\"".into(),
            },
        ],
    );
    big_wl.max_output_bytes = 2048;
    big_wl.options.pre_exec_commands =
        vec!["python3 -c \"import sys; sys.stdout.write('P' * 16384)\"".into()];
    big_wl.options.output_tx = Some(stream_tx);
    let big_out = backend
        .execute(
            &big_out_admitted,
            RunnerWorkload::CheckGroup(big_wl),
            CancellationToken::new(),
        )
        .await
        .expect("large multi-step stdout must drain cleanly to EOF without SIGPIPE");
    assert!(big_out.passed);
    assert!(big_out.combined_output.contains("...[truncated]"));
    assert!(
        big_out.combined_output.len() <= 2048 + 128,
        "output must stay strictly bounded, got {} bytes",
        big_out.combined_output.len()
    );
    let mut streamed_total = String::new();
    while let Ok(chunk) = stream_rx.try_recv() {
        streamed_total.push_str(&chunk);
    }
    assert!(
        streamed_total.contains("[output truncated]"),
        "bounded output_tx must emit truncation marker"
    );
    assert_eq!(
        streamed_total.matches("[output truncated]").count(),
        1,
        "workload-wide shared budget must emit truncation marker exactly once across pre_exec + steps"
    );
    assert!(
        streamed_total.len() <= 2048 + 64,
        "output_tx forwarded bytes across ALL commands must be strictly bounded to 1x workload budget, got {} bytes",
        streamed_total.len()
    );
    let total_step_output_bytes: usize = big_out.steps.iter().map(|s| s.output.len()).sum();
    assert!(
        total_step_output_bytes <= 2048 + 64,
        "aggregate StepExecutionRecord.output bytes across all pre_exec + check steps must stay bounded to 1x max_output_bytes (R4 P2-4), got {total_step_output_bytes} bytes"
    );

    // 2e-utf8 (R6 P2-3): Invalid UTF-8 bytes (each expanding 3x to U+FFFD) MUST NOT exceed
    //     `output_tx` UTF-8 byte cap!
    let utf8_run = make_run_id(601);
    let mut utf8_admitted = admitted.clone();
    utf8_admitted.run_id = utf8_run;
    let (utf8_tx, mut utf8_rx) = tokio::sync::mpsc::unbounded_channel();
    let mut utf8_wl = CheckGroupWorkload::new(
        "invalid-utf8-stream",
        vec![CheckStepConfig {
            name: "bad-bytes".into(),
            tier: CheckTier::Hermetic,
            cmd: "python3 -c \"import sys; sys.stdout.buffer.write(b'\\xff' * 4096)\"".into(),
        }],
    );
    utf8_wl.max_output_bytes = 2048;
    utf8_wl.options.output_tx = Some(utf8_tx);
    let utf8_out = backend
        .execute(
            &utf8_admitted,
            RunnerWorkload::CheckGroup(utf8_wl),
            CancellationToken::new(),
        )
        .await
        .expect("invalid UTF-8 stream drains cleanly");
    assert!(utf8_out.passed);
    let mut utf8_streamed = String::new();
    while let Ok(chunk) = utf8_rx.try_recv() {
        utf8_streamed.push_str(&chunk);
    }
    assert!(
        utf8_streamed.len() <= 2048 + 64,
        "lossy UTF-8 streaming must charge actual UTF-8 bytes forwarded (R6 P2-3), got {} bytes",
        utf8_streamed.len()
    );

    // 2e-art (R6 P2-5): Streaming artifact enumeration glob-matches on the fly so >4,096 unrelated
    //     dependency files NEVER crowd out a configured failure report!
    let many_files_run = make_run_id(602);
    let mut many_files_admitted = admitted.clone();
    many_files_admitted.run_id = many_files_run;
    let mut many_files_wl = CheckGroupWorkload::new(
        "many-deps-artifact",
        vec![CheckStepConfig {
            name: "create-4500-deps-and-fail".into(),
            tier: CheckTier::Hermetic,
            cmd: "python3 -c \"import os; os.makedirs('aaa_deps', exist_ok=True); [open(f'aaa_deps/f_{i:04d}.txt','w').close() for i in range(4500)]; os.makedirs('zzz', exist_ok=True); open('zzz/report.json','w').write('{\\\"ok\\\":false}')\" && exit 1".into(),
        }],
    );
    many_files_wl.artifacts_on_failure = vec!["zzz/*.json".into()];
    let many_files_out = backend
        .execute(
            &many_files_admitted,
            RunnerWorkload::CheckGroup(many_files_wl),
            CancellationToken::new(),
        )
        .await
        .expect("check with 4500 unrelated files collects matching artifact");
    assert!(!many_files_out.passed);
    assert!(
        many_files_out
            .failure_artifacts
            .iter()
            .any(|a| a.path == "zzz/report.json" && a.bytes == br#"{"ok":false}"#),
        "streaming glob match MUST capture zzz/report.json despite 4,500 unrelated files (R6 P2-5), got {:?}",
        many_files_out.failure_artifacts
    );

    // 2g (R4 P1-2): Required Softnet isolation preflight runs in production startup sequence
    //     STRICTLY BEFORE checkout staging, failing closed and tearing down VM if breached!
    let preflight_backend = TartLinuxRunnerBackend::new(
        platform.clone(),
        Some(fake_tart.clone()),
        Some(softnet_path.clone()),
    )
    .with_vms_dir(&bundles_dir)
    .with_guest_health_verification(false)
    .with_softnet_preflight_verification(true)
    .with_ledger(Arc::clone(&ledger));
    let preflight_fail_run = make_run_id(61);
    let mut pf_fail_admitted = admitted.clone();
    pf_fail_admitted.run_id = preflight_fail_run;
    let pf_fail_vm = preflight_fail_run.runner_name();
    fs::write(
        tmp.path().join(format!("fail-softnet-preflight-{pf_fail_vm}")),
        "1",
    )
    .unwrap();
    let mut pf_wl = CheckGroupWorkload::new(
        "softnet-preflight-fail",
        vec![CheckStepConfig {
            name: "never-reached".into(),
            tier: CheckTier::Hermetic,
            cmd: "echo MUST_NOT_RUN".into(),
        }],
    );
    pf_wl.workspace_tar = Some(build_minimal_tar(&[("README.md", b"hello")]));
    let pf_err = preflight_backend
        .execute(&pf_fail_admitted, RunnerWorkload::CheckGroup(pf_wl), CancellationToken::new())
        .await
        .expect_err("failing Softnet preflight MUST fail closed before checkout staging");
    assert!(
        matches!(pf_err, RunnerError::VerificationFailed { ref reason } if reason.contains("Softnet isolation preflight failed")),
        "expected VerificationFailed from Softnet preflight, got {pf_err:?}"
    );
    assert!(
        !tmp.path().join(format!("tar-staged-{pf_fail_vm}")).exists(),
        "checkout tar MUST NOT be staged when Softnet isolation preflight fails!"
    );
    assert!(
        !tmp.path().join("vms").join(&pf_fail_vm).exists(),
        "VM MUST be unconditionally deleted when Softnet preflight fails"
    );
    assert!(
        ledger
            .lock()
            .unwrap()
            .get_runner_vm_ownership(&pf_fail_vm)
            .unwrap()
            .is_none()
    );
    // And when Softnet preflight succeeds, checkout staging proceeds normally!
    let preflight_ok_run = make_run_id(62);
    let mut pf_ok_admitted = admitted.clone();
    pf_ok_admitted.run_id = preflight_ok_run;
    let pf_ok_vm = preflight_ok_run.runner_name();
    let mut pf_ok_wl = CheckGroupWorkload::new(
        "softnet-preflight-ok",
        vec![CheckStepConfig {
            name: "after-preflight".into(),
            tier: CheckTier::Hermetic,
            cmd: "test -f README.md && echo PREFLIGHT_THEN_STAGE_OK".into(),
        }],
    );
    pf_ok_wl.workspace_tar = Some(build_minimal_tar(&[("README.md", b"hello")]));
    let pf_ok_out = preflight_backend
        .execute(&pf_ok_admitted, RunnerWorkload::CheckGroup(pf_ok_wl), CancellationToken::new())
        .await
        .expect("passing Softnet preflight allows checkout staging and execution");
    assert!(pf_ok_out.passed && pf_ok_out.combined_output.contains("PREFLIGHT_THEN_STAGE_OK"));
    assert!(tmp.path().join(format!("tar-staged-{pf_ok_vm}")).exists());

    // 2f (R2 P2-1): Production TartLinuxRunnerBackend without durable ledger fails closed BEFORE launch!
    let no_ledger_backend = TartLinuxRunnerBackend::new(
        platform.clone(),
        Some(fake_tart.clone()),
        Some(softnet_path.clone()),
    )
    .with_vms_dir(&bundles_dir)
    .with_guest_health_verification(false);
    let no_ledger_run = make_run_id(60);
    let mut no_ledger_admitted = admitted.clone();
    no_ledger_admitted.run_id = no_ledger_run;
    let no_ledger_err = no_ledger_backend
        .execute(
            &no_ledger_admitted,
            RunnerWorkload::CheckGroup(CheckGroupWorkload::new(
                "no-ledger",
                vec![CheckStepConfig {
                    name: "never".into(),
                    tier: CheckTier::Hermetic,
                    cmd: "echo no".into(),
                }],
            )),
            CancellationToken::new(),
        )
        .await
        .expect_err("TartLinuxRunnerBackend without RunsLedger MUST fail closed");
    assert!(
        matches!(no_ledger_err, RunnerError::VerificationFailed { ref reason } if reason.contains("RunsLedger")),
        "expected VerificationFailed mentioning RunsLedger, got {no_ledger_err:?}"
    );
    assert!(!tmp.path().join("vms").join(no_ledger_run.runner_name()).exists());

    // 3 (P1-4): Delayed-clone cancellation kills `tart clone` subprocess BEFORE teardown -> ZERO orphans!
    let delayed_cancel_run = make_run_id(7);
    let mut delayed_admitted = admitted.clone();
    delayed_admitted.run_id = delayed_cancel_run;
    fs::write(
        tmp.path()
            .join(format!("delay-clone-{}", delayed_cancel_run.runner_name())),
        "1",
    )
    .unwrap();
    let cancel_clone = CancellationToken::new();
    let cancel_trigger = cancel_clone.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(150)).await;
        cancel_trigger.cancel();
    });
    let delayed_err = backend
        .execute(
            &delayed_admitted,
            RunnerWorkload::CheckGroup(CheckGroupWorkload::new(
                "delayed-clone",
                vec![CheckStepConfig {
                    name: "never".into(),
                    tier: CheckTier::Hermetic,
                    cmd: "echo never".into(),
                }],
            )),
            cancel_clone,
        )
        .await
        .expect_err("delayed clone cancel must return Cancelled");
    assert!(
        matches!(delayed_err, RunnerError::Cancelled { .. }),
        "expected Cancelled, got {delayed_err:?}"
    );
    // Wait past the original 1s clone delay to prove the killed clone process NEVER creates a late orphan!
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(
        !tmp.path()
            .join("vms")
            .join(delayed_cancel_run.runner_name())
            .exists(),
        "delayed `tart clone` MUST be killed and reaped before teardown so zero orphan VM appears later"
    );
    assert!(
        ledger
            .lock()
            .unwrap()
            .get_runner_vm_ownership(&delayed_cancel_run.runner_name())
            .unwrap()
            .is_none()
    );

    // 3b (R3 P1-2): Concurrent delayed-clone + heartbeat-timeout reconciliation fencing!
    //     While `tart clone` is actively in flight (VM not yet in `tart list`), concurrent
    //     `reconcile()` MUST detect the exclusive launch flock, write the fence, return an error
    //     so capacity is RETAINED, and the delayed clone MUST abort BEFORE `tart run`, clean up
    //     its clone, and NEVER boot a live VM!
    let fenced_run = make_run_id(71);
    let mut fenced_admitted = admitted.clone();
    fenced_admitted.run_id = fenced_run;
    let fenced_vm_name = fenced_run.runner_name();
    fs::write(tmp.path().join(format!("delay-clone-{fenced_vm_name}")), "1").unwrap();
    let clone_started_marker = tmp.path().join(format!("clone-started-{fenced_vm_name}"));
    let backend_for_exec = Arc::clone(&backend);
    let exec_handle = tokio::spawn(async move {
        backend_for_exec
            .execute(
                &fenced_admitted,
                RunnerWorkload::CheckGroup(CheckGroupWorkload::new(
                    "fenced-clone",
                    vec![CheckStepConfig {
                        name: "must-never-boot".into(),
                        tier: CheckTier::Hermetic,
                        cmd: "echo MUST_NEVER_BOOT".into(),
                    }],
                )),
                CancellationToken::new(),
            )
            .await
    });
    // Wait deterministically until `tart clone` is in flight!
    let wait_start = std::time::Instant::now();
    while !clone_started_marker.exists() {
        assert!(
            wait_start.elapsed() < Duration::from_secs(5),
            "timed out waiting for delayed tart clone to start"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Concurrent targeted reconciliation during in-flight clone MUST fence AND retain capacity!
    let mid_reconcile = backend
        .reconcile(&ResourceOwnership {
            run_id: Some(fenced_run),
            workitem_id: None,
            owner_workflow_id: None,
            active_run_ids: BTreeSet::new(),
        })
        .await
        .expect("mid-clone reconcile returns structured CleanupOutcome");
    assert!(
        !mid_reconcile.errors.is_empty(),
        "reconcile during in-flight clone MUST report an error so coordinator retains capacity!"
    );
    assert!(
        mid_reconcile
            .errors
            .iter()
            .any(|e| e.contains("still in flight (fenced)")),
        "expected in-flight fence diagnostic, got {:?}",
        mid_reconcile.errors
    );
    // Durable ownership row MUST remain while clone is still in flight.
    assert!(
        ledger
            .lock()
            .unwrap()
            .get_runner_vm_ownership(&fenced_vm_name)
            .unwrap()
            .is_some()
    );
    // Once the delayed clone completes, `execute()` MUST observe the fence, abort BEFORE `tart run`,
    // and delete the clone!
    let fenced_exec_err = exec_handle
        .await
        .expect("exec task joins")
        .expect_err("fenced launch MUST abort instead of booting");
    assert!(
        matches!(fenced_exec_err, RunnerError::VerificationFailed { ref reason } if reason.contains("fenced")),
        "expected fenced VerificationFailed, got {fenced_exec_err:?}"
    );
    let run_log = fs::read_to_string(tmp.path().join("tart-run-args.log")).unwrap_or_default();
    assert!(
        !run_log.contains(&fenced_vm_name),
        "fenced delayed clone MUST NEVER invoke `tart run`! log:\n{run_log}"
    );
    assert!(
        !tmp.path().join("vms").join(&fenced_vm_name).exists(),
        "fenced clone must be deleted cleanly"
    );
    // Follow-up reconcile after launch exits confirms VM absent cleanly with zero errors!
    let post_reconcile = backend
        .reconcile(&ResourceOwnership {
            run_id: Some(fenced_run),
            workitem_id: None,
            owner_workflow_id: None,
            active_run_ids: BTreeSet::new(),
        })
        .await
        .expect("post-fence reconcile succeeds");
    assert!(
        post_reconcile.errors.is_empty(),
        "post-fence reconcile should succeed with zero errors, got {:?}",
        post_reconcile.errors
    );
    assert!(
        ledger
            .lock()
            .unwrap()
            .get_runner_vm_ownership(&fenced_vm_name)
            .unwrap()
            .is_none()
    );

    // 3c (R3 P2-3): `tart delete` failing with stderr `"not found"` while VM is STILL present in
    //     `tart list --format json` MUST fail closed (`errors` non-empty), NEVER returning false `Ok(())`!
    let false_not_found_run = make_run_id(72);
    let false_not_found_vm = false_not_found_run.runner_name();
    fs::write(tmp.path().join("vms").join(&false_not_found_vm), "linux\n").unwrap();
    fs::write(
        tmp.path()
            .join(format!("fake-not-found-but-present-{false_not_found_vm}")),
        "1",
    )
    .unwrap();
    let false_nf_res = backend
        .reconcile(&ResourceOwnership {
            run_id: Some(false_not_found_run),
            workitem_id: None,
            owner_workflow_id: None,
            active_run_ids: BTreeSet::new(),
        })
        .await
        .expect("reconcile returns structured CleanupOutcome");
    assert!(
        !false_nf_res.errors.is_empty(),
        "stderr 'not found' MUST NOT bypass strict tart list --format json verification"
    );
    assert!(
        false_nf_res
            .errors
            .iter()
            .any(|e| e.contains("not found") || e.contains("delete")),
        "expected delete error, got {:?}",
        false_nf_res.errors
    );
    assert!(tmp.path().join("vms").join(&false_not_found_vm).exists());
    let _ = fs::remove_file(
        tmp.path()
            .join(format!("fake-not-found-but-present-{false_not_found_vm}")),
    );
    let _ = fs::remove_file(tmp.path().join("vms").join(&false_not_found_vm));

    // 3d (R3 P2-1): Bounded teardown deadline turns a hung `tart delete` into `CleanupFailed` promptly
    //     within ADR-0008's drain budget (without hanging indefinitely), retaining durable ownership!
    let short_teardown_backend = TartLinuxRunnerBackend::new(
        platform.clone(),
        Some(fake_tart.clone()),
        Some(softnet_path.clone()),
    )
    .with_vms_dir(&bundles_dir)
    .with_guest_health_verification(false)
    .with_teardown_command_timeout(Duration::from_millis(250))
    .with_ledger(Arc::clone(&ledger));
    let hung_del_run = make_run_id(73);
    let mut hung_del_admitted = admitted.clone();
    hung_del_admitted.run_id = hung_del_run;
    fs::write(
        tmp.path()
            .join(format!("hang-delete-{}", hung_del_run.runner_name())),
        "1",
    )
    .unwrap();
    let teardown_started = std::time::Instant::now();
    let hung_del_err = short_teardown_backend
        .execute(
            &hung_del_admitted,
            RunnerWorkload::CheckGroup(CheckGroupWorkload::new(
                "hung-teardown",
                vec![CheckStepConfig {
                    name: "pass".into(),
                    tier: CheckTier::Hermetic,
                    cmd: "echo ok".into(),
                }],
            )),
            CancellationToken::new(),
        )
        .await
        .expect_err("hung tart delete MUST fail closed with CleanupFailed");
    assert!(
        teardown_started.elapsed() < Duration::from_secs(4),
        "teardown timeout must abort hung tart delete promptly, took {:?}",
        teardown_started.elapsed()
    );
    assert!(
        matches!(hung_del_err, RunnerError::CleanupFailed { ref reason, .. } if reason.contains("timed out")),
        "expected CleanupFailed mentioning timeout, got {hung_del_err:?}"
    );
    assert!(
        ledger
            .lock()
            .unwrap()
            .get_runner_vm_ownership(&hung_del_run.runner_name())
            .unwrap()
            .is_some(),
        "durable ownership MUST be retained when teardown times out"
    );
    let _ = fs::remove_file(
        tmp.path()
            .join(format!("hang-delete-{}", hung_del_run.runner_name())),
    );
    let _ = backend
        .reconcile(&ResourceOwnership {
            run_id: Some(hung_del_run),
            workitem_id: None,
            owner_workflow_id: None,
            active_run_ids: BTreeSet::new(),
        })
        .await;

    // 3e (R3 P2-1): Artifact collection observes cancellation promptly instead of hanging!
    let art_cancel_run = make_run_id(74);
    let mut art_cancel_admitted = admitted.clone();
    art_cancel_admitted.run_id = art_cancel_run;
    let art_vm_name = art_cancel_run.runner_name();
    fs::write(tmp.path().join(format!("delay-find-{art_vm_name}")), "1").unwrap();
    let find_started_marker = tmp.path().join(format!("find-started-{art_vm_name}"));
    let art_cancel = CancellationToken::new();
    let art_cancel_trigger = art_cancel.clone();
    tokio::spawn(async move {
        let start = std::time::Instant::now();
        while !find_started_marker.exists() && start.elapsed() < Duration::from_secs(5) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        art_cancel_trigger.cancel();
    });
    let mut art_wl = CheckGroupWorkload::new(
        "cancel-artifacts",
        vec![CheckStepConfig {
            name: "fail-fast".into(),
            tier: CheckTier::Hermetic,
            cmd: "mkdir -p out && echo hi > out/a.log && exit 1".into(),
        }],
    );
    art_wl.artifacts_on_failure = vec!["out/**".into()];
    let art_started = std::time::Instant::now();
    let art_err = backend
        .execute(
            &art_cancel_admitted,
            RunnerWorkload::CheckGroup(art_wl),
            art_cancel,
        )
        .await
        .expect_err("cancellation during artifact collection must return Cancelled promptly");
    assert!(
        art_started.elapsed() < Duration::from_secs(2),
        "cancellation during artifact collection must abort promptly, took {:?}",
        art_started.elapsed()
    );
    assert!(
        matches!(art_err, RunnerError::Cancelled { .. }),
        "expected Cancelled during artifact collection, got {art_err:?}"
    );
    assert!(!tmp.path().join("vms").join(&art_vm_name).exists());

    // 4 (P1-1 + CleanupFailed): Simulate failed delete -> durable ownership persists across worker
    //    restart (`RunsLedger::open`) and `OrphanReaper` reaps leaked VM & clears ledger row!
    let leaked_run = RunId::from_parts(1_767_000_000_000, 777);
    let mut leaked_admitted = admitted.clone();
    leaked_admitted.run_id = leaked_run;
    leaked_admitted.owner_workflow_id = Some(format!("run/{leaked_run}"));
    fs::write(
        tmp.path()
            .join(format!("fail-delete-{}", leaked_run.runner_name())),
        "1",
    )
    .unwrap();
    let cleanup_err = backend
        .execute(
            &leaked_admitted,
            RunnerWorkload::CheckGroup(CheckGroupWorkload::new(
                "leak-test",
                vec![CheckStepConfig {
                    name: "ok".into(),
                    tier: CheckTier::Hermetic,
                    cmd: "echo ok".into(),
                }],
            )),
            CancellationToken::new(),
        )
        .await
        .expect_err("failed tart delete must propagate CleanupFailed");
    assert!(matches!(cleanup_err, RunnerError::CleanupFailed { .. }));

    // Clear the simulated delete failure (host recovers after worker restart), open a BRAND-NEW
    // `RunsLedger` handle, and confirm the durable VM ownership row survived the restart!
    fs::remove_file(
        tmp.path()
            .join(format!("fail-delete-{}", leaked_run.runner_name())),
    )
    .unwrap();
    let restarted_ledger = Arc::new(Mutex::new(
        RunsLedger::open(&ledger_path).expect("reopen runs-ledger.db after restart"),
    ));
    let persisted_row = restarted_ledger
        .lock()
        .unwrap()
        .get_runner_vm_ownership(&leaked_run.runner_name())
        .unwrap()
        .expect("leaked VM ownership MUST survive worker restart in RunsLedger");
    assert_eq!(persisted_row.platform_id, "studio-linux-container-vm");
    assert_eq!(persisted_row.adapter_kind, "tart_linux");

    struct TerminalFence;
    impl WorkflowStatusFence for TerminalFence {
        fn describe_run_workflow<'a>(
            &'a self,
            _workflow_id: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<RunWorkflowFenceStatus, FenceError>> + Send + 'a>,
        > {
            Box::pin(async { Ok(RunWorkflowFenceStatus::Terminal) })
        }
    }
    struct RestartRecoveryBackend {
        tart_bin: PathBuf,
    }
    impl OrphanResourceBackend for RestartRecoveryBackend {
        fn current_boot_session_uuid(&self) -> Result<String, String> {
            Ok("boot-restart".into())
        }
        fn process_start_time_secs(&self, _pid: i32) -> Result<Option<u64>, String> {
            Ok(None)
        }
        fn kill_process_group(&self, _pgid: i32) -> Result<(), String> {
            Ok(())
        }
        fn list_managed_docker_containers<'a>(
            &'a self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<ManagedContainer>, String>> + Send + 'a>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn remove_docker_container<'a>(
            &'a self,
            _name: &'a str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_tart_vms<'a>(
            &'a self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<String>, String>> + Send + 'a>> {
            // Even if tart list returns empty, persisted RunsLedger ownership forces recovery!
            Box::pin(async { Ok(Vec::new()) })
        }
        fn remove_tart_vm<'a>(
            &'a self,
            name: &'a str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            let bin = self.tart_bin.clone();
            let vm = name.to_string();
            Box::pin(async move {
                let out = Command::new(bin)
                    .args(["delete", &vm])
                    .output()
                    .map_err(|e| e.to_string())?;
                if out.status.success() {
                    Ok(())
                } else {
                    Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
                }
            })
        }
        fn list_staging_refs<'a>(
            &'a self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<StagingRefEntry>, String>> + Send + 'a>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn delete_staging_ref<'a>(
            &'a self,
            _entry: &'a StagingRefEntry,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_active_run_dirs<'a>(
            &'a self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<ActiveRunDirEntry>, String>> + Send + 'a>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn remove_active_run_dir<'a>(
            &'a self,
            _path: &'a Path,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_coordinator_leases<'a>(
            &'a self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<CoordinatorLeaseEntry>, String>> + Send + 'a>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn release_coordinator_lease<'a>(
            &'a self,
            _run_id: RunId,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
    }
    let restart_reaper = OrphanReaper::new(
        Arc::new(TerminalFence),
        Arc::new(RestartRecoveryBackend {
            tart_bin: fake_tart.clone(),
        }),
    )
    .with_vm_ownership_ledger(Arc::clone(&restarted_ledger));
    let now_after_grace = (persisted_row.created_at_ms.max(0) as u64).saturating_add(300_000);
    let reap_report = restart_reaper
        .reconcile_at(now_after_grace)
        .await
        .expect("post-restart OrphanReaper sweep succeeds");
    assert_eq!(reap_report.reaped_tart_vms, vec![leaked_run.runner_name()]);
    assert!(!tmp.path().join("vms").join(leaked_run.runner_name()).exists());
    assert!(
        restarted_ledger
            .lock()
            .unwrap()
            .get_runner_vm_ownership(&leaked_run.runner_name())
            .unwrap()
            .is_none(),
        "persisted VM ownership row MUST be cleared after OrphanReaper confirms deletion"
    );

    // 4b (R2 P1-1 & P1-3): Grace-window lease retention AND ledger-only crash windows!
    //     - Old RunId (> 2m old) + fresh RunnerVmOwnershipRow (created_at_ms within grace window)
    //       MUST retain the coordinator lease while the VM is grace-protected!
    //     - Crash Window #1 (ledger-only ownership persisted before `tart clone` completed, VM
    //       does not exist on disk) & Crash Window #2 (`tart delete` completed before ledger clear)
    //       MUST clear persisted ownership and release the coordinator lease once past grace!
    let grace_run = RunId::from_parts(1_767_000_000_000, 881);
    let crash_win1_run = RunId::from_parts(1_767_000_000_000, 882);
    let crash_win2_run = RunId::from_parts(1_767_000_000_000, 883);
    let sweep_now_ms: u64 = 1_767_000_500_000; // 500s after RunId timestamp (> 120s grace)
    {
        let guard = restarted_ledger.lock().unwrap();
        // Fresh ownership row: only 30s old at `sweep_now_ms` (< 120s grace)!
        guard
            .register_runner_vm_ownership(&RunnerVmOwnershipRow {
                vm_name: grace_run.runner_name(),
                run_ulid: grace_run.to_string(),
                platform_id: "studio-linux-container-vm".into(),
                adapter_kind: "tart_linux".into(),
                owner_workflow_id: Some(grace_run.workflow_id()),
                workitem_id: None,
                created_at_ms: (sweep_now_ms - 30_000) as i64,
            })
            .unwrap();
        // Crash window #1: old ownership row (> grace), VM NEVER created on disk!
        guard
            .register_runner_vm_ownership(&RunnerVmOwnershipRow {
                vm_name: crash_win1_run.runner_name(),
                run_ulid: crash_win1_run.to_string(),
                platform_id: "studio-linux-container-vm".into(),
                adapter_kind: "tart_linux".into(),
                owner_workflow_id: Some(crash_win1_run.workflow_id()),
                workitem_id: None,
                created_at_ms: (sweep_now_ms - 300_000) as i64,
            })
            .unwrap();
        // Crash window #2: old ownership row (> grace), VM already deleted before ledger clear!
        guard
            .register_runner_vm_ownership(&RunnerVmOwnershipRow {
                vm_name: crash_win2_run.runner_name(),
                run_ulid: crash_win2_run.to_string(),
                platform_id: "studio-linux-container-vm".into(),
                adapter_kind: "tart_linux".into(),
                owner_workflow_id: Some(crash_win2_run.workflow_id()),
                workitem_id: None,
                created_at_ms: (sweep_now_ms - 300_000) as i64,
            })
            .unwrap();
    }
    // Targeted reconcile clears Crash Window #2 idempotently even when VM is absent from `tart list`!
    let cw2_cleanup = backend
        .reconcile(&ResourceOwnership {
            run_id: Some(crash_win2_run),
            workitem_id: None,
            owner_workflow_id: None,
            active_run_ids: BTreeSet::new(),
        })
        .await
        .expect("targeted reconcile for absent VM succeeds idempotently");
    assert!(cw2_cleanup.errors.is_empty());
    assert!(
        restarted_ledger
            .lock()
            .unwrap()
            .get_runner_vm_ownership(&crash_win2_run.runner_name())
            .unwrap()
            .is_none(),
        "targeted reconcile MUST clear lingering ledger-only ownership row (crash window #2)"
    );

    // Now run OrphanReaper with coordinator leases for BOTH `grace_run` and `crash_win1_run`!
    struct GraceAndCrashBackend {
        leases: Vec<CoordinatorLeaseEntry>,
        released: Mutex<Vec<RunId>>,
    }
    impl OrphanResourceBackend for GraceAndCrashBackend {
        fn current_boot_session_uuid(&self) -> Result<String, String> {
            Ok("boot-grace".into())
        }
        fn process_start_time_secs(&self, _pid: i32) -> Result<Option<u64>, String> {
            Ok(None)
        }
        fn kill_process_group(&self, _pgid: i32) -> Result<(), String> {
            Ok(())
        }
        fn list_managed_docker_containers<'a>(
            &'a self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<ManagedContainer>, String>> + Send + 'a>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn remove_docker_container<'a>(
            &'a self,
            _name: &'a str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_tart_vms<'a>(
            &'a self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<String>, String>> + Send + 'a>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn remove_tart_vm<'a>(
            &'a self,
            _name: &'a str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            // Simulates `remove_host_tart_vm` treating absent VM ("does not exist") as idempotent Ok!
            Box::pin(async { Ok(()) })
        }
        fn list_staging_refs<'a>(
            &'a self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<StagingRefEntry>, String>> + Send + 'a>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn delete_staging_ref<'a>(
            &'a self,
            _entry: &'a StagingRefEntry,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_active_run_dirs<'a>(
            &'a self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<ActiveRunDirEntry>, String>> + Send + 'a>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn remove_active_run_dir<'a>(
            &'a self,
            _path: &'a Path,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_coordinator_leases<'a>(
            &'a self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<CoordinatorLeaseEntry>, String>> + Send + 'a>> {
            let l = self.leases.clone();
            Box::pin(async move { Ok(l) })
        }
        fn release_coordinator_lease<'a>(
            &'a self,
            run_id: RunId,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            self.released.lock().unwrap().push(run_id);
            Box::pin(async { Ok(()) })
        }
    }

    let gc_backend = Arc::new(GraceAndCrashBackend {
        leases: vec![
            CoordinatorLeaseEntry::new(grace_run, Some(grace_run.workflow_id()))
                .with_capacity_group("studio-linux-vm"),
            CoordinatorLeaseEntry::new(crash_win1_run, Some(crash_win1_run.workflow_id()))
                .with_capacity_group("studio-linux-vm"),
        ],
        released: Mutex::new(Vec::new()),
    });
    let gc_reaper = OrphanReaper::new(Arc::new(TerminalFence), gc_backend.clone())
        .with_vm_ownership_ledger(Arc::clone(&restarted_ledger));
    let gc_report = gc_reaper
        .reconcile_at(sweep_now_ms)
        .await
        .expect("grace + crash-window sweep succeeds");

    // `grace_run` had an old RunId (> 2m) but a FRESH VM ownership row (30s) -> BOTH VM AND lease RETAINED!
    assert!(
        !gc_report.reaped_tart_vms.contains(&grace_run.runner_name()),
        "grace-protected VM must NOT be reaped"
    );
    assert!(
        !gc_report.released_leases.contains(&grace_run),
        "coordinator lease MUST be retained while its VM is still within the grace window (R2 P1-1)"
    );
    assert!(
        restarted_ledger
            .lock()
            .unwrap()
            .get_runner_vm_ownership(&grace_run.runner_name())
            .unwrap()
            .is_some()
    );

    // `crash_win1_run` (ledger-only past grace) -> ownership cleared AND coordinator lease RELEASED!
    assert!(
        gc_report.released_leases.contains(&crash_win1_run),
        "ledger-only crash window #1 must release coordinator lease instead of stranding capacity (R2 P1-3)"
    );
    assert!(
        restarted_ledger
            .lock()
            .unwrap()
            .get_runner_vm_ownership(&crash_win1_run.runner_name())
            .unwrap()
            .is_none()
    );

    // 4c (R3 P1-1): If `list_persisted_vm_ownership()` fails during OrphanReaper sweep, fail closed:
    //     retain BOTH Tart VMs AND coordinator leases!
    struct FailingOwnershipBackend {
        vm_name: String,
        leases: Vec<CoordinatorLeaseEntry>,
    }
    impl OrphanResourceBackend for FailingOwnershipBackend {
        fn current_boot_session_uuid(&self) -> Result<String, String> {
            Ok("boot-fail-own".into())
        }
        fn process_start_time_secs(&self, _pid: i32) -> Result<Option<u64>, String> {
            Ok(None)
        }
        fn kill_process_group(&self, _pgid: i32) -> Result<(), String> {
            Ok(())
        }
        fn list_managed_docker_containers<'a>(
            &'a self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<ManagedContainer>, String>> + Send + 'a>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn remove_docker_container<'a>(
            &'a self,
            _name: &'a str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_tart_vms<'a>(
            &'a self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<String>, String>> + Send + 'a>> {
            let v = vec![self.vm_name.clone()];
            Box::pin(async move { Ok(v) })
        }
        fn remove_tart_vm<'a>(
            &'a self,
            _name: &'a str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Err("remove_tart_vm MUST NOT be called when ownership inventory failed".into()) })
        }
        fn list_persisted_vm_ownership<'a>(
            &'a self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<RunnerVmOwnershipRow>, String>> + Send + 'a>> {
            Box::pin(async { Err("sqlite busy reading runner_vm_ownership".into()) })
        }
        fn list_staging_refs<'a>(
            &'a self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<StagingRefEntry>, String>> + Send + 'a>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn delete_staging_ref<'a>(
            &'a self,
            _entry: &'a StagingRefEntry,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_active_run_dirs<'a>(
            &'a self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<ActiveRunDirEntry>, String>> + Send + 'a>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn remove_active_run_dir<'a>(
            &'a self,
            _path: &'a Path,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_coordinator_leases<'a>(
            &'a self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<CoordinatorLeaseEntry>, String>> + Send + 'a>> {
            let l = self.leases.clone();
            Box::pin(async move { Ok(l) })
        }
        fn release_coordinator_lease<'a>(
            &'a self,
            _run_id: RunId,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Err("release_coordinator_lease MUST NOT be called when ownership inventory failed".into()) })
        }
    }
    let fail_own_reaper = OrphanReaper::new(
        Arc::new(TerminalFence),
        Arc::new(FailingOwnershipBackend {
            vm_name: grace_run.runner_name(),
            leases: vec![
                CoordinatorLeaseEntry::new(grace_run, Some(grace_run.workflow_id()))
                    .with_capacity_group("studio-linux-vm"),
            ],
        }),
    );
    let fail_own_report = fail_own_reaper
        .reconcile_at(sweep_now_ms)
        .await
        .expect("reaper fails closed cleanly on ownership inventory error");
    assert!(
        fail_own_report.reaped_tart_vms.is_empty(),
        "OrphanReaper MUST NOT reap Tart VMs when persisted ownership inventory failed"
    );
    assert!(
        fail_own_report.released_leases.is_empty(),
        "OrphanReaper MUST NOT release coordinator leases when persisted ownership inventory failed"
    );
    assert!(
        fail_own_report
            .inventory_errors
            .iter()
            .any(|e| e.contains("vm ownership")),
        "expected vm ownership inventory error, got {:?}",
        fail_own_report.inventory_errors
    );

    // 4d (R4 P1-1): Scheduled / startup `OrphanReaper::reconcile_at` sweep AFTER grace window
    //     expiry while a delayed `tart clone` holds the exclusive launch flock MUST fence the Run,
    //     retain durable ownership AND retain the coordinator lease (including lease-only recovery!),
    //     cause the delayed clone to abort BEFORE `tart run`, and release capacity only on a
    //     subsequent sweep after the launch exits cleanly!
    let reaper_fenced_run = RunId::from_parts(1_767_000_000_000, 991);
    let reaper_fenced_vm = reaper_fenced_run.runner_name();
    let mut reaper_fenced_admitted = admitted.clone();
    reaper_fenced_admitted.run_id = reaper_fenced_run;
    fs::write(
        tmp.path().join(format!("delay-clone-{reaper_fenced_vm}")),
        "1",
    )
    .unwrap();
    let reaper_clone_started = tmp
        .path()
        .join(format!("clone-started-{reaper_fenced_vm}"));
    let backend_for_reaper_exec = Arc::clone(&backend);
    let reaper_exec_handle = tokio::spawn(async move {
        backend_for_reaper_exec
            .execute(
                &reaper_fenced_admitted,
                RunnerWorkload::CheckGroup(CheckGroupWorkload::new(
                    "reaper-fenced-clone",
                    vec![CheckStepConfig {
                        name: "must-never-boot".into(),
                        tier: CheckTier::Hermetic,
                        cmd: "echo MUST_NEVER_BOOT".into(),
                    }],
                )),
                CancellationToken::new(),
            )
            .await
    });
    let r_wait = std::time::Instant::now();
    while !reaper_clone_started.exists() {
        assert!(
            r_wait.elapsed() < Duration::from_secs(5),
            "timed out waiting for delayed tart clone (R4 P1-1)"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Run `OrphanReaper` at a timestamp far past grace window (`+10m` past both RunId and `created_at_ms`)
    // with an empty `tart list` (simulating lease-only / pre-clone recovery)!
    let far_future_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
        + 600_000;
    let lease_only_backend = Arc::new(GraceAndCrashBackend {
        leases: vec![
            CoordinatorLeaseEntry::new(reaper_fenced_run, Some(reaper_fenced_run.workflow_id()))
                .with_capacity_group("studio-linux-vm"),
        ],
        released: Mutex::new(Vec::new()),
    });
    let fence_aware_reaper = OrphanReaper::new(Arc::new(TerminalFence), lease_only_backend.clone())
        .with_vm_ownership_ledger(Arc::clone(&ledger))
        .with_tart_vms_dir(&bundles_dir);
    let mid_sweep = fence_aware_reaper
        .reconcile_at(far_future_ms)
        .await
        .expect("OrphanReaper sweep while clone in flight succeeds fail-closed");
    assert!(
        mid_sweep.released_leases.is_empty(),
        "OrphanReaper MUST retain coordinator lease while delayed clone holds launch flock (R4 P1-1)"
    );
    assert!(
        mid_sweep
            .inventory_errors
            .iter()
            .any(|e| e.contains("still in flight (fenced)")),
        "expected launch-flock fence error in OrphanReaper report, got {:?}",
        mid_sweep.inventory_errors
    );
    assert!(
        ledger
            .lock()
            .unwrap()
            .get_runner_vm_ownership(&reaper_fenced_vm)
            .unwrap()
            .is_some(),
        "durable ownership MUST remain while delayed clone holds launch flock"
    );
    // Delayed clone observes `.fenced` written by `OrphanReaper`, aborts BEFORE `tart run`, and deletes clone!
    let reaper_exec_err = reaper_exec_handle
        .await
        .expect("reaper exec task joins")
        .expect_err("clone fenced by OrphanReaper MUST abort before tart run");
    assert!(
        matches!(reaper_exec_err, RunnerError::VerificationFailed { ref reason } if reason.contains("fenced")),
        "expected VerificationFailed(fenced), got {reaper_exec_err:?}"
    );
    let run_log_after = fs::read_to_string(tmp.path().join("tart-run-args.log")).unwrap_or_default();
    assert!(
        !run_log_after.contains(&reaper_fenced_vm),
        "clone fenced by OrphanReaper MUST NEVER spawn `tart run`"
    );
    assert!(!tmp.path().join("vms").join(&reaper_fenced_vm).exists());
    // Subsequent `OrphanReaper` sweep AFTER launch exits acquires the flock and releases coordinator lease cleanly!
    let post_sweep = fence_aware_reaper
        .reconcile_at(far_future_ms)
        .await
        .expect("post-exit OrphanReaper sweep succeeds");
    assert!(
        post_sweep.released_leases.contains(&reaper_fenced_run),
        "subsequent OrphanReaper sweep after launch exit MUST release coordinator lease cleanly"
    );

    // 4e (R5 P1): Lease-only recovery MUST refresh BOTH live Tart inventory AND durable persisted
    //     ownership under the acquired launch lock!
    //     Race simulated deterministically:
    //       1. Initial sweep inventory sees NO live VM and NO ownership row for older Run IDs.
    //       2. Between initial inventory and lease recovery (during Temporal `describe_run_workflow`),
    //          a delayed worker registers ownership, finishes boot, and releases the launch lock.
    //       3. Under the now-free launch lock, `OrphanReaper` refreshes live Tart VM inventory +
    //          durable ownership and MUST retain coordinator capacity for:
    //          - `raced_booted_run` (live VM appeared after boot released launch lock),
    //          - `raced_fresh_own_run` (fresh persisted ownership within 2m grace appeared), AND
    //          - `raced_err_run` (recheck under lock returned an inventory/ledger read error).
    let raced_booted_run = RunId::from_parts(1_767_000_000_000, 992);
    let raced_fresh_own_run = RunId::from_parts(1_767_000_000_000, 993);
    let raced_err_run = RunId::from_parts(1_767_000_000_000, 994);
    let race_sweep_now_ms: u64 = 1_767_000_600_000; // 10m past RunId (> 2m grace)

    struct MidSweepRaceState {
        raced_booted_live: bool,
        raced_fresh_row: Option<RunnerVmOwnershipRow>,
        fail_ownership_recheck: bool,
    }
    struct MidSweepRaceFence {
        state: Arc<Mutex<MidSweepRaceState>>,
        booted_vm: String,
        fresh_run: RunId,
        sweep_now_ms: u64,
    }
    impl WorkflowStatusFence for MidSweepRaceFence {
        fn describe_run_workflow<'a>(
            &'a self,
            _workflow_id: &'a str,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<RunWorkflowFenceStatus, FenceError>,
                    > + Send
                    + 'a,
            >,
        > {
            // Simulate delayed worker registering ownership, finishing boot, and releasing its
            // launch lock right BEFORE lease recovery runs!
            let mut st = self.state.lock().unwrap();
            st.raced_booted_live = true;
            st.raced_fresh_row = Some(RunnerVmOwnershipRow {
                vm_name: self.fresh_run.runner_name(),
                run_ulid: self.fresh_run.to_string(),
                platform_id: "studio-linux-container-vm".into(),
                adapter_kind: "tart_linux".into(),
                owner_workflow_id: Some(self.fresh_run.workflow_id()),
                workitem_id: None,
                created_at_ms: (self.sweep_now_ms - 15_000) as i64, // 15s old (< 2m grace)
            });
            let _ = &self.booted_vm;
            Box::pin(async { Ok(RunWorkflowFenceStatus::Terminal) })
        }
    }
    struct MidSweepRaceBackend {
        state: Arc<Mutex<MidSweepRaceState>>,
        booted_vm: String,
        leases: Vec<CoordinatorLeaseEntry>,
        released: Mutex<Vec<RunId>>,
    }
    impl OrphanResourceBackend for MidSweepRaceBackend {
        fn current_boot_session_uuid(&self) -> Result<String, String> {
            Ok("boot-r5-race".into())
        }
        fn process_start_time_secs(&self, _pid: i32) -> Result<Option<u64>, String> {
            Ok(None)
        }
        fn kill_process_group(&self, _pgid: i32) -> Result<(), String> {
            Ok(())
        }
        fn list_managed_docker_containers<'a>(
            &'a self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<ManagedContainer>, String>> + Send + 'a>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn remove_docker_container<'a>(
            &'a self,
            _name: &'a str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_tart_vms<'a>(
            &'a self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<String>, String>> + Send + 'a>> {
            let vms = if self.state.lock().unwrap().raced_booted_live {
                vec![self.booted_vm.clone()]
            } else {
                Vec::new()
            };
            Box::pin(async move { Ok(vms) })
        }
        fn remove_tart_vm<'a>(
            &'a self,
            _name: &'a str,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_persisted_vm_ownership<'a>(
            &'a self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<RunnerVmOwnershipRow>, String>> + Send + 'a>> {
            let st = self.state.lock().unwrap();
            if st.fail_ownership_recheck && st.raced_booted_live {
                return Box::pin(async { Err("sqlite busy during recheck".into()) });
            }
            let rows = st.raced_fresh_row.clone().into_iter().collect();
            Box::pin(async move { Ok(rows) })
        }
        fn list_staging_refs<'a>(
            &'a self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<StagingRefEntry>, String>> + Send + 'a>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn delete_staging_ref<'a>(
            &'a self,
            _entry: &'a StagingRefEntry,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_active_run_dirs<'a>(
            &'a self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<ActiveRunDirEntry>, String>> + Send + 'a>> {
            Box::pin(async { Ok(Vec::new()) })
        }
        fn remove_active_run_dir<'a>(
            &'a self,
            _path: &'a Path,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_coordinator_leases<'a>(
            &'a self,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<CoordinatorLeaseEntry>, String>> + Send + 'a>> {
            let l = self.leases.clone();
            Box::pin(async move { Ok(l) })
        }
        fn release_coordinator_lease<'a>(
            &'a self,
            run_id: RunId,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            self.released.lock().unwrap().push(run_id);
            Box::pin(async { Ok(()) })
        }
    }

    let race_state = Arc::new(Mutex::new(MidSweepRaceState {
        raced_booted_live: false,
        raced_fresh_row: None,
        fail_ownership_recheck: false,
    }));
    let race_backend = Arc::new(MidSweepRaceBackend {
        state: Arc::clone(&race_state),
        booted_vm: raced_booted_run.runner_name(),
        leases: vec![
            CoordinatorLeaseEntry::new(raced_booted_run, Some(raced_booted_run.workflow_id()))
                .with_capacity_group("studio-linux-vm"),
            CoordinatorLeaseEntry::new(raced_fresh_own_run, Some(raced_fresh_own_run.workflow_id()))
                .with_capacity_group("studio-linux-vm"),
        ],
        released: Mutex::new(Vec::new()),
    });
    let race_reaper = OrphanReaper::new(
        Arc::new(MidSweepRaceFence {
            state: Arc::clone(&race_state),
            booted_vm: raced_booted_run.runner_name(),
            fresh_run: raced_fresh_own_run,
            sweep_now_ms: race_sweep_now_ms,
        }),
        race_backend.clone(),
    )
    .with_tart_vms_dir(&bundles_dir);
    let race_report = race_reaper
        .reconcile_at(race_sweep_now_ms)
        .await
        .expect("mid-sweep race reconcile succeeds fail-closed");
    assert!(
        race_report.released_leases.is_empty() && race_backend.released.lock().unwrap().is_empty(),
        "OrphanReaper MUST retain capacity when VM boot or fresh ownership occurs between initial inventory and lease recovery (R5 P1), released={:?}",
        race_report.released_leases
    );
    assert!(
        race_report.skipped_grace_window >= 1,
        "fresh ownership appearing under lease lock must honor 2-minute grace window"
    );
    assert!(
        race_report
            .inventory_errors
            .iter()
            .any(|e| e.contains("appeared before lease recovery")),
        "expected live VM recheck error, got {:?}",
        race_report.inventory_errors
    );

    // Uncertainty case: ownership recheck error under launch lock ALSO retains capacity!
    let err_race_state = Arc::new(Mutex::new(MidSweepRaceState {
        raced_booted_live: false,
        raced_fresh_row: None,
        fail_ownership_recheck: true,
    }));
    let err_race_backend = Arc::new(MidSweepRaceBackend {
        state: Arc::clone(&err_race_state),
        booted_vm: "other-vm".into(),
        leases: vec![
            CoordinatorLeaseEntry::new(raced_err_run, Some(raced_err_run.workflow_id()))
                .with_capacity_group("studio-linux-vm"),
        ],
        released: Mutex::new(Vec::new()),
    });
    let err_race_reaper = OrphanReaper::new(
        Arc::new(MidSweepRaceFence {
            state: Arc::clone(&err_race_state),
            booted_vm: "other-vm".into(),
            fresh_run: raced_fresh_own_run,
            sweep_now_ms: race_sweep_now_ms,
        }),
        err_race_backend.clone(),
    )
    .with_tart_vms_dir(&bundles_dir);
    let err_race_report = err_race_reaper
        .reconcile_at(race_sweep_now_ms)
        .await
        .expect("recheck error sweep fails closed cleanly");
    assert!(
        err_race_report.released_leases.is_empty(),
        "ownership recheck failure under launch lock MUST retain coordinator capacity"
    );
    assert!(
        err_race_report
            .inventory_errors
            .iter()
            .any(|e| e.contains("ownership recheck failed under launch lock")),
        "expected ownership recheck error, got {:?}",
        err_race_report.inventory_errors
    );

    // 5 (P2-3): Broad `reconcile()` requires positive `OS=linux` confirmation; inconclusive OS
    //    metadata refuses deletion and records an error while reaping confirmed Linux orphans.
    let orphan_linux = make_run_id(10);
    let active_linux = make_run_id(11);
    let orphan_macos = make_run_id(12);
    let unknown_corrupt = make_run_id(13);
    let unknown_no_os = make_run_id(14);
    fs::write(tmp.path().join("vms").join(orphan_linux.runner_name()), "linux\n").unwrap();
    fs::write(tmp.path().join("vms").join(active_linux.runner_name()), "linux\n").unwrap();
    fs::write(tmp.path().join("vms").join(orphan_macos.runner_name()), "darwin\n").unwrap();
    fs::write(tmp.path().join("vms").join(unknown_corrupt.runner_name()), "corrupt\n").unwrap();
    fs::write(tmp.path().join("vms").join(unknown_no_os.runner_name()), "no_os\n").unwrap();

    let cleanup = backend
        .reconcile(&ResourceOwnership {
            run_id: None,
            workitem_id: None,
            owner_workflow_id: None,
            active_run_ids: BTreeSet::from([active_linux]),
        })
        .await
        .expect("broad reconcile succeeds");
    assert!(cleanup.removed_resources.contains(&orphan_linux.runner_name()));
    assert!(cleanup.skipped_active_resources.contains(&active_linux.runner_name()));
    assert!(!cleanup.removed_resources.contains(&orphan_macos.runner_name()));
    assert!(!cleanup.removed_resources.contains(&unknown_corrupt.runner_name()));
    assert!(!cleanup.removed_resources.contains(&unknown_no_os.runner_name()));
    assert!(
        cleanup.errors.len() == 2
            && cleanup
                .errors
                .iter()
                .any(|e| e.contains(&unknown_corrupt.runner_name()) && e.contains("inconclusive"))
            && cleanup
                .errors
                .iter()
                .any(|e| e.contains(&unknown_no_os.runner_name()) && e.contains("inconclusive")),
        "expected inconclusive OS errors, got {:?}",
        cleanup.errors
    );
    assert!(!tmp.path().join("vms").join(orphan_linux.runner_name()).exists());
    assert!(tmp.path().join("vms").join(active_linux.runner_name()).exists());
    assert!(tmp.path().join("vms").join(orphan_macos.runner_name()).exists());
    assert!(tmp.path().join("vms").join(unknown_corrupt.runner_name()).exists());
    assert!(tmp.path().join("vms").join(unknown_no_os.runner_name()).exists());

    // 6. Mid-file byte mutation in `disk.img` changes `image_revision` & triggers StaleExecutionPlan!
    let mut mutated = fs::read(&disk_path).unwrap();
    mutated[128 * 1024] ^= 0xFF;
    fs::write(&disk_path, &mutated).unwrap();
    let drift_err = backend
        .execute(
            &admitted,
            RunnerWorkload::CheckGroup(CheckGroupWorkload::new(
                "drift",
                vec![CheckStepConfig {
                    name: "never".into(),
                    tier: CheckTier::Hermetic,
                    cmd: "echo no".into(),
                }],
            )),
            CancellationToken::new(),
        )
        .await
        .expect_err("mutated disk.img must fail closed with StaleExecutionPlan");
    assert!(matches!(drift_err, RunnerError::StaleExecutionPlan { .. }));

    // 7. `HostConfig::from_toml_str` enforces digest pinning (P2-1) and `RunnerBackendRegistry::from_host_config_with_ledger` wires `TartLinux`!
    let unpinned_host_toml = format!(
        r#"
version = 1
[temporal]
profile = "local"
[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:7334"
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
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 2
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 15
reserve_pct_agy_3p = 15
[[capacity_groups]]
id = "studio-linux-vm"
memory_mib = 12288
max_concurrent_runs = 1
[[runner_platforms]]
id = "studio-linux-container-vm"
adapter = "tart_linux"
base_image = "{DEFAULT_TART_LINUX_BASE_IMAGE}"
capacity_group = "studio-linux-vm"
os = "linux"
arch = "arm64"
isolation = "disposable_vm_softnet"
capabilities = ["linux", "arm64", "docker-build", "docker-run", "container-verify"]
[signing]
committer_name = "TSF"
committer_email = "tsf@local"
ssh_signing_keychain_account = "tsf-ssh"
codesign_cert_sha1 = ""
[github]
[observability]
ops_repo = "mikeacjones/tsf-ops"
desktop_notifications = false
"#
    );
    assert!(
        HostConfig::from_toml_str(&unpinned_host_toml).is_err(),
        "HostConfig MUST reject unpinned tart_linux base_image per Spec §3.4"
    );
    let unpinned_mutable_toml = unpinned_host_toml.replace(
        &format!("base_image = \"{DEFAULT_TART_LINUX_BASE_IMAGE}\""),
        &format!("base_image = \"{DEFAULT_TART_LINUX_BASE_IMAGE}\"\nallow_mutable_tag = true"),
    );
    assert!(
        HostConfig::from_toml_str(&unpinned_mutable_toml).is_err(),
        "HostConfig MUST reject unpinned tart_linux base_image even when allow_mutable_tag = true (Spec §3.4)"
    );

    let pinned_host_toml = unpinned_host_toml.replace(
        &format!("base_image = \"{DEFAULT_TART_LINUX_BASE_IMAGE}\""),
        &format!("base_image = \"{pinned_base_ref}\""),
    );
    let wrong_os_host_toml = pinned_host_toml.replace("os = \"linux\"", "os = \"macos\"");
    assert!(
        HostConfig::from_toml_str(&wrong_os_host_toml).is_err(),
        "HostConfig MUST reject adapter = 'tart_linux' with os = 'macos' (R6 P2-6)"
    );
    let wrong_arch_host_toml = pinned_host_toml.replace("arch = \"arm64\"", "arch = \"x86_64\"");
    assert!(
        HostConfig::from_toml_str(&wrong_arch_host_toml).is_err(),
        "HostConfig MUST reject adapter = 'tart_linux' with arch = 'x86_64' (R7 P2-5)"
    );
    let host_cfg = HostConfig::from_toml_str(&pinned_host_toml).expect("valid pinned host.toml");
    let registry = RunnerBackendRegistry::from_host_config_with_ledger(
        &host_cfg,
        None,
        Some(fake_tart),
        Some(softnet_path),
        Some(ledger),
    );
    assert!(
        registry
            .get(&PlatformId::new("studio-linux-container-vm").unwrap())
            .is_some()
    );
}

#[tokio::test]
async fn unified_128gib_capacity_admission_and_orphan_reaper_handle_studio_linux_vm() {
    let host_toml = format!(
        r#"
version = 1
[temporal]
profile = "local"
[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:7334"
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
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 2
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 15
reserve_pct_agy_3p = 15

[[capacity_groups]]
id = "studio-linux"
memory_mib = 49152
max_concurrent_runs = 6

[[capacity_groups]]
id = "studio-linux-vm"
memory_mib = 12288
max_concurrent_runs = 1

[[capacity_groups]]
id = "studio-macos"
memory_mib = 49152
max_concurrent_runs = 2

[[runner_platforms]]
id = "studio-linux-container-vm"
adapter = "tart_linux"
base_image = "{DEFAULT_TART_LINUX_BASE_IMAGE}@sha256:{PINNED_LIVE_TART_LINUX_DISK_SHA256}"
capacity_group = "studio-linux-vm"
os = "linux"
arch = "arm64"
isolation = "disposable_vm_softnet"
capabilities = ["linux", "arm64", "docker-build", "docker-run", "container-verify"]

[[runner_platforms]]
id = "studio-macos-xcode"
adapter = "tart_macos"
base_image = "tsf-macos-xcode-27.2"
capacity_group = "studio-macos"
os = "macos"
arch = "arm64"
isolation = "disposable_vm_softnet"
capabilities = ["macos", "arm64", "xcode", "ios-simulator"]

[signing]
committer_name = "TSF"
committer_email = "tsf@local"
ssh_signing_keychain_account = "tsf-ssh"
codesign_cert_sha1 = ""
[github]
[observability]
ops_repo = "mikeacjones/tsf-ops"
desktop_notifications = false
"#
    );
    let host_cfg = HostConfig::from_toml_str(&host_toml).expect("parse host.toml");
    let budget = CapacityBudget::from(&host_cfg);
    assert_eq!(budget.capacity_groups["studio-linux-vm"].memory_mib, 12_288);
    assert_eq!(budget.capacity_groups["studio-linux-vm"].max_concurrent_runs, 1);
    assert!(!budget.capacity_groups["studio-linux-vm"].is_macos_guest);
    assert!(budget.capacity_groups["studio-macos"].is_macos_guest);

    let mut state = CapacityAdmissionState::new(budget);
    assert_eq!(state.usable_ram_mib(), 96 * 1024);

    let make_req = |seq: u128, group: &str, mem_mib: u32, pool: RunnerPool, proj: &str| LeaseRequest {
        run_id: make_run_id(seq),
        pool,
        cli_slot: None,
        fallback_cli_slot: None,
        workitem_id: Some(format!("workitem/{proj}/pr/{seq}")),
        project_id: proj.into(),
        max_project_workitems: 4,
        priority: LeasePriority::P1,
        maintenance_barrier: false,
        trusted_macos_release: false,
        capacity_group: Some(group.into()),
        memory_mib: Some(mem_mib),
    };

    // Admit 2x studio-macos (48 GiB, hitting Apple's 2-VM cap) + 1x studio-linux-vm (12 GiB)
    // + 2x studio-linux heavy (32 GiB) = 92 GiB <= 96 GiB ceiling!
    let mac1 = make_req(201, "studio-macos", 24_576, RunnerPool::MacosXcode, "ios");
    let mac2 = make_req(202, "studio-macos", 24_576, RunnerPool::MacosXcode, "ios");
    let lvm1 = make_req(203, "studio-linux-vm", 12_288, RunnerPool::LinuxHeavy, "shelfarr");
    let lvm2 = make_req(204, "studio-linux-vm", 12_288, RunnerPool::LinuxHeavy, "shelfarr");
    let lin1 = make_req(205, "studio-linux", 16_384, RunnerPool::LinuxHeavy, "shelfarr");
    let lin2 = make_req(206, "studio-linux", 16_384, RunnerPool::LinuxHeavy, "web");
    let lin3_over = make_req(207, "studio-linux", 8_192, RunnerPool::LinuxStandard, "web");

    for r in [&mac1, &mac2, &lvm1, &lvm2, &lin1, &lin2, &lin3_over] {
        state.enqueue(r.clone());
    }
    let granted = state.admit_ready(false);
    let granted_ids: BTreeSet<RunId> = granted.iter().map(|g| g.run_id).collect();
    assert!(granted_ids.contains(&mac1.run_id));
    assert!(granted_ids.contains(&mac2.run_id));
    assert!(granted_ids.contains(&lvm1.run_id));
    assert!(!granted_ids.contains(&lvm2.run_id));
    assert!(granted_ids.contains(&lin1.run_id));
    assert!(granted_ids.contains(&lin2.run_id));
    assert!(!granted_ids.contains(&lin3_over.run_id));
    assert_eq!(state.active_macos_guest_count(), 2);
    assert_eq!(state.active_group_count("studio-linux-vm"), 1);
    assert_eq!(state.used_total_ram_mib(), 94_208);

    assert!(state.release(mac1.run_id));
    let next_granted = state.admit_ready(false);
    let next_ids: BTreeSet<RunId> = next_granted.iter().map(|g| g.run_id).collect();
    assert!(next_ids.contains(&lin3_over.run_id));
    assert!(!next_ids.contains(&lvm2.run_id));

    assert!(state.release(lvm1.run_id));
    let lvm_granted = state.admit_ready(false);
    assert!(lvm_granted.iter().any(|g| g.run_id == lvm2.run_id));
}

fn live_tart_linux_base_vm_available() -> bool {
    let Ok(out) = Command::new("tart").args(["list", "-q"]).output() else {
        return false;
    };
    out.status.success()
        && String::from_utf8_lossy(&out.stdout)
            .lines()
            .any(|l| l.trim() == DEFAULT_TART_LINUX_BASE_IMAGE)
}

fn assert_tart_vm_absent(vm_name: &str) {
    let out = Command::new("tart")
        .args(["list", "-q"])
        .output()
        .expect("tart list -q");
    assert!(out.status.success());
    let exists = String::from_utf8_lossy(&out.stdout)
        .lines()
        .any(|line| line.trim() == vm_name);
    assert!(
        !exists,
        "expected disposable Tart VM '{vm_name}' to be destroyed, but it is still present in `tart list`"
    );
}

fn detect_host_lan_ip() -> Option<String> {
    for iface in ["en0", "en1"] {
        if let Ok(out) = Command::new("ipconfig").args(["getifaddr", iface]).output()
            && out.status.success()
        {
            let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !ip.is_empty() {
                return Some(ip);
            }
        }
    }
    None
}

fn live_pinned_base_image_ref() -> String {
    format!("{DEFAULT_TART_LINUX_BASE_IMAGE}@sha256:{PINNED_LIVE_TART_LINUX_DISK_SHA256}")
}

#[tokio::test]
async fn live_tart_linux_runner_negative_softnet_isolation_and_hermetic_probes() {
    let _guard = live_vm_lock().lock().await;
    if !live_tart_linux_base_vm_available() {
        eprintln!("SKIP: local Tart base VM '{DEFAULT_TART_LINUX_BASE_IMAGE}' not present");
        return;
    }

    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(tmp.path().join("runs-ledger.db")).expect("open temp ledger"),
    ));
    let backend = Arc::new(
        TartLinuxRunnerBackend::new(
            platform_config_for_tart_linux(&live_pinned_base_image_ref(), false),
            None,
            None,
        )
        .with_ledger(Arc::clone(&ledger)),
    );

    // 1. Live `inspect()` verifies softnet SUID 04755 root:wheel + pinned full disk.img SHA-256 + capabilities.
    let caps = backend.inspect().await.expect("live inspect succeeds");
    assert!(
        caps.verified,
        "live TartLinuxRunnerBackend inspect must pass with pinned digest, diagnostics={:?}",
        caps.diagnostics
    );

    let groups = BTreeMap::from([(
        "studio-linux-vm".to_string(),
        CapacityGroupBudget {
            memory_mib: 12_288,
            max_concurrent_runs: 1,
            is_macos_guest: false,
        },
    )]);
    let mut reg = RunnerBackendRegistry::new();
    reg.register(backend.clone());
    let req = RunnerRequirements {
        os: "linux".into(),
        arch: Some("arm64".into()),
        resources: ResourceTier::Heavy,
        requires: BTreeSet::from([
            RunnerCapability::new("docker-build").unwrap(),
            RunnerCapability::new("docker-run").unwrap(),
            RunnerCapability::new("container-verify").unwrap(),
        ]),
        timeout_minutes: 30,
        caches: BTreeSet::new(),
    };
    let resolved = reg
        .resolve_plan(&req, &groups, 35, None)
        .await
        .expect("live resolve_plan succeeds");
    assert_eq!(resolved.platform_id.as_str(), "studio-linux-container-vm");

    // 2. Bind an active TCP listener on the Mac host (`0.0.0.0:<ephemeral>`) so negative probes
    //    prove even a genuinely open host port is blocked via gateway AND host LAN IP!
    let host_listener = TcpListener::bind("0.0.0.0:0").expect("bind host probe listener");
    let host_probe_port = host_listener.local_addr().unwrap().port();
    let host_lan_ip = detect_host_lan_ip();

    let runner_for_probe = backend.tart_linux_runner().clone();
    let opts = SoftnetIsolationProbeOptions {
        host_lan_ip: host_lan_ip.clone(),
        host_probe_port: Some(host_probe_port),
        guest_ingress_probe_port: 18_991,
        expect_public_egress: true,
    };
    let probe_report_slot = Arc::new(Mutex::new(None));
    let probe_report_writer = Arc::clone(&probe_report_slot);

    let mut wl = CheckGroupWorkload::new("live-isolation-probe", Vec::new());
    wl.options.custom_hook = Some(RunnerExecutionHook::new(move |ctx, _cancel| {
        let runner = runner_for_probe.clone();
        let opts = opts.clone();
        let slot = Arc::clone(&probe_report_writer);
        Box::pin(async move {
            let report = runner
                .probe_softnet_isolation(&ctx.container_name, &opts)
                .await?;
            let ok = report.is_fully_isolated();
            let summary = format!("{report:?}");
            *slot.lock().unwrap() = Some(report);
            Ok(HookExecutionResult {
                passed: ok,
                exit_code: Some(if ok { 0 } else { 1 }),
                combined_output: summary,
                ..Default::default()
            })
        })
    }));

    let run_id = fresh_live_run_id(0x1501);
    let admitted = AdmittedExecutionPlan {
        run_id,
        workitem_id: Some("test/p4d/isolation".into()),
        owner_workflow_id: Some(run_id.workflow_id()),
        plan: resolved.clone(),
    };
    let outcome = backend
        .execute(&admitted, RunnerWorkload::CheckGroup(wl), CancellationToken::new())
        .await
        .expect("live isolation probe execute succeeds");
    drop(host_listener);

    let report = probe_report_slot
        .lock()
        .unwrap()
        .clone()
        .expect("probe report recorded");
    assert!(
        outcome.passed && report.is_fully_isolated(),
        "LIVE negative Softnet isolation failed: {report:#?}"
    );
    assert!(report.ingress_blocked, "host->VM ingress MUST be blocked");
    assert!(report.zero_virtiofs_mounts, "MUST have zero VirtioFS mounts");
    assert!(report.public_egress_reachable);
    assert!(report.unexpected_reachable.is_empty());
    assert!(
        report.blocked_targets.iter().any(|t| t.starts_with("gw_icmp:"))
            && report
                .blocked_targets
                .iter()
                .any(|t| t.ends_with(&format!(":{host_probe_port}")))
            && report.blocked_targets.iter().any(|t| t.contains(":7333"))
            && report.blocked_targets.iter().any(|t| t.contains(":7334"))
            && report.blocked_targets.iter().any(|t| t.contains(":7335"))
            && report.blocked_targets.iter().any(|t| t.contains("10.0.0.1:80"))
            && report.blocked_targets.iter().any(|t| t.contains("172.16.0.1:80"))
            && report.blocked_targets.iter().any(|t| t.contains("192.168.1.1:80"))
            && report.blocked_targets.iter().any(|t| t.contains("169.254.169.254:80"))
    );
    assert_tart_vm_absent(&run_id.runner_name());

    // 3. HermeticOffline mode blocks public internet while vsock + dockerd remain healthy!
    let hermetic_run_id = fresh_live_run_id(0x1502);
    let hermetic_admitted = AdmittedExecutionPlan {
        run_id: hermetic_run_id,
        workitem_id: Some("test/p4d/hermetic".into()),
        owner_workflow_id: Some(hermetic_run_id.workflow_id()),
        plan: resolved,
    };
    let hermetic_wl = CheckGroupWorkload::new(
        "live-hermetic-probe",
        vec![CheckStepConfig {
            name: "offline-check".into(),
            tier: CheckTier::Hermetic,
            cmd: "! curl -sS --max-time 3 https://registry-1.docker.io/v2/ >/dev/null 2>&1 && ! curl -sS --max-time 3 https://1.1.1.1/ >/dev/null 2>&1 && docker info --format '{{.ServerVersion}}' && echo HERMETIC_ISOLATED_OK".into(),
        }],
    );
    let hermetic_outcome = backend
        .execute(
            &hermetic_admitted,
            RunnerWorkload::CheckGroup(hermetic_wl),
            CancellationToken::new(),
        )
        .await
        .expect("live hermetic execute succeeds");
    assert!(
        hermetic_outcome.passed && hermetic_outcome.combined_output.contains("HERMETIC_ISOLATED_OK"),
        "live hermetic check failed: {}",
        hermetic_outcome.combined_output
    );
    assert_tart_vm_absent(&hermetic_run_id.runner_name());
    assert!(ledger.lock().unwrap().list_runner_vm_ownership().unwrap().is_empty());
}

#[tokio::test]
async fn live_shelfarr_docker_buildx_and_unmodified_verify_container_inside_tart_linux_runner() {
    let _guard = live_vm_lock().lock().await;
    if !live_tart_linux_base_vm_available() {
        eprintln!("SKIP: local Tart base VM '{DEFAULT_TART_LINUX_BASE_IMAGE}' not present");
        return;
    }
    let shelfarr_repo = Path::new("/Users/operator/Source/shelfarr");
    if !shelfarr_repo.join("scripts/verify-container.sh").is_file() {
        eprintln!("SKIP: /Users/operator/Source/shelfarr not present");
        return;
    }

    let archive = Command::new("git")
        .args(["-C", "/Users/operator/Source/shelfarr", "archive", "--format=tar", "HEAD"])
        .output()
        .expect("git archive shelfarr HEAD");
    assert!(
        archive.status.success() && !archive.stdout.is_empty(),
        "git archive shelfarr HEAD failed: {}",
        String::from_utf8_lossy(&archive.stderr)
    );

    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(tmp.path().join("runs-ledger.db")).expect("open temp ledger"),
    ));
    let backend = Arc::new(
        TartLinuxRunnerBackend::new(
            platform_config_for_tart_linux(&live_pinned_base_image_ref(), false),
            None,
            None,
        )
        .with_ledger(Arc::clone(&ledger)),
    );
    let mut reg = RunnerBackendRegistry::new();
    reg.register(backend.clone());

    let groups = BTreeMap::from([(
        "studio-linux-vm".to_string(),
        CapacityGroupBudget {
            memory_mib: 12_288,
            max_concurrent_runs: 1,
            is_macos_guest: false,
        },
    )]);
    let req = RunnerRequirements {
        os: "linux".into(),
        arch: Some("arm64".into()),
        resources: ResourceTier::Heavy,
        requires: BTreeSet::from([
            RunnerCapability::new("docker-build").unwrap(),
            RunnerCapability::new("docker-run").unwrap(),
            RunnerCapability::new("container-verify").unwrap(),
        ]),
        timeout_minutes: 35,
        caches: BTreeSet::new(),
    };
    let resolved = reg
        .resolve_plan(&req, &groups, 35, None)
        .await
        .expect("resolve shelfarr container-verify plan");
    assert_eq!(resolved.platform_id.as_str(), "studio-linux-container-vm");

    let run_id = fresh_live_run_id(0x54EF);
    let admitted = AdmittedExecutionPlan {
        run_id,
        workitem_id: Some("workitem/shelfarr/p4d-e2e".into()),
        owner_workflow_id: Some(run_id.workflow_id()),
        plan: resolved,
    };

    let mut workload = CheckGroupWorkload::new(
        "container-verify",
        vec![CheckStepConfig {
            name: "docker-verify".into(),
            tier: CheckTier::Host,
            cmd: "docker buildx build --load -t shelfarr:ci . && ./scripts/verify-container.sh shelfarr:ci".into(),
        }],
    );
    workload.workspace_tar = Some(archive.stdout);

    let outcome = backend
        .execute(
            &admitted,
            RunnerWorkload::CheckGroup(workload),
            CancellationToken::new(),
        )
        .await
        .expect("live shelfarr container-verify execution succeeds");

    println!(
        "=== LIVE SHELFARR VERIFY-CONTAINER SUMMARY (duration={}ms, exit={:?}) ===\n{}",
        outcome.duration_ms,
        outcome.exit_code,
        outcome
            .combined_output
            .lines()
            .filter(|l| l.starts_with("==> ") || l.starts_with("OK:") || l.starts_with("FAIL:"))
            .collect::<Vec<_>>()
            .join("\n")
    );

    assert!(
        outcome.passed,
        "shelfarr container-verify failed (exit={:?}):\n{}",
        outcome.exit_code, outcome.combined_output
    );
    assert_eq!(outcome.exit_code, Some(0));
    assert!(
        outcome
            .combined_output
            .contains("OK: All Phase 2 container verification checks passed for shelfarr:ci."),
        "missing verify-container.sh success banner:\n{}",
        outcome.combined_output
    );

    assert_tart_vm_absent(&run_id.runner_name());
    assert!(ledger.lock().unwrap().list_runner_vm_ownership().unwrap().is_empty());
}

#[test]
fn tart_linux_runner_config_defaults_and_path_translation() {
    let cfg = TartLinuxRunnerConfig::default();
    assert_eq!(cfg.cpus, 6);
    assert_eq!(cfg.memory_mib, 12_288);
    assert!(cfg.verify_guest_health);

    let runner = TartLinuxRunner::new(cfg);
    assert_eq!(runner.translate_guest_path("/workspace"), "/workspace");
    assert_eq!(
        runner.translate_guest_path("/workspace/scripts/verify-container.sh"),
        "/workspace/scripts/verify-container.sh"
    );
    assert_eq!(runner.translate_guest_path("/home/runner"), "/home/admin");
    assert_eq!(
        runner.translate_guest_path("/home/runner/.cargo"),
        "/home/admin/.cargo"
    );
    assert_eq!(runner.translate_guest_path("/run"), "/home/admin/.tsf-run");
}
