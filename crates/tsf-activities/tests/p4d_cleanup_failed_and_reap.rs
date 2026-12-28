//! P4D Round-1 & Round-2 P1-2, P1-3, P1-4, P2-2, P2-3 tests:
//! - `RunnerReapOrphanExecutor` with `RunnerBackendRegistry` + `RunsLedger` verifies adapter
//!   agreement, dispatches targeted single-run cleanup to `TartLinuxRunnerBackend` (NEVER Docker),
//!   and fails closed (`container_removed = false`) on adapter disagreement or missing registry.
//! - `LiveExecutionPlanResolver` excludes `TartLinux` when resolving `InteractiveTurn` plans.
//! - Real Temporal `RunWorkflow` + `CapacityCoordinatorWorkflow` workflow-level tests proving:
//!   1. `CleanupFailed` with `container_removed = false` retains coordinator lease (`lease_released == false`).
//!   2. `CleanupFailed` with `container_removed = true` releases coordinator lease (`lease_released == true`).
//!   3. Workflow cancellation mid-activity invokes detached `ReapAndClassifyOrphanRun` with `platform_id`
//!      and retains coordinator lease when `container_removed = false`, releasing only when confirmed!

#![allow(dead_code, clippy::disallowed_types, clippy::disallowed_methods)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tempfile::TempDir;
use temporalio_client::{ClientOptions, WorkflowQueryOptions, WorkflowStartOptions};
use temporalio_macros::activities;
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::testing::{
    EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::task::LocalSet;
use tsf_activities::check::{ReapOrphanRunExecutor, RunnerReapOrphanExecutor};
use tsf_activities::execution_plan::LiveExecutionPlanResolver;
use tsf_adapters::host_checks::{CheckStatus, DEFAULT_SOFTNET_PATH, check_softnet_suid};
use tsf_adapters::ledger::{RunnerVmOwnershipRow, RunsLedger};
use tsf_adapters::runner::{DockerRunner, DockerRunnerConfig};
use tsf_adapters::runner_backend::{
    DockerRunnerBackend, RunnerBackendRegistry, TartLinuxRunnerBackend,
};
use tsf_policy::capacity::{CapacityBudget, CapacityGroupBudget, LeasePriority};
use tsf_policy::config::{
    AutonomyMode, RunnerAdapterKind, RunnerArch, RunnerOs, RunnerPlatformConfig, RunnerPool,
};
use tsf_policy::execution_plan::{
    CapacityGroupId, PlatformId, ResolvedExecutionPlan, ResourceAllocation, RunnerCapability,
    RunnerIsolationProfile,
};
use tsf_policy::fault::FaultCode;
use tsf_policy::id::RunId;
use tsf_policy::triage::{
    CheckFailureTriageInput, RunnerFailureKind, TriageDecision, evaluate_six_gate_triage,
};
use tsf_workflows::activities::{
    ExecuteCheckRunInput, ExecuteCheckRunOutput, ExecutionPlanTaskKind, ReapOrphanRunInput,
    ReapOrphanRunOutput, ResolveExecutionPlanInput, ResolveExecutionPlanOutput,
};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::{RunCheckTaskInput, RunTaskKind, RunWorkflow, RunWorkflowInput};
use tsf_workflows::{ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE, WorkflowTimingConfig};

fn write_executable(path: &Path, script: &str) {
    fs::write(path, script).expect("write executable");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
}

#[tokio::test]
async fn runner_reap_orphan_executor_enforces_adapter_agreement_and_fails_closed() {
    let tmp = TempDir::new().unwrap();
    let vms_dir = tmp.path().join("vms");
    fs::create_dir_all(&vms_dir).unwrap();

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(tmp.path().join("runs-ledger.db")).expect("open ledger"),
    ));

    // Fake docker script that FAILS if ever called (proving TartLinux runs do NOT hit Docker!).
    let fake_docker = tmp.path().join("fake-docker-must-not-run.sh");
    write_executable(
        &fake_docker,
        "#!/bin/sh\necho 'ERROR: Docker must not be called for TartLinux platform reap' >&2\nexit 99\n",
    );

    let fake_tart = tmp.path().join("fake-tart.sh");
    write_executable(
        &fake_tart,
        &format!(
            r#"#!/bin/sh
set -eu
STATE='{state}'
VMS="$STATE/vms"
case "${{1:-}}" in
  list)
    if [ "${{2:-}}" = "--format" ] && [ "${{3:-}}" = "json" ]; then
      printf '['
      FIRST=1
      for f in "$VMS"/*; do
        [ -f "$f" ] || continue
        if [ "$FIRST" -eq 0 ]; then printf ','; fi
        FIRST=0
        printf '{{"Name":"%s","Source":"local","State":"stopped","Running":false}}' "$(basename "$f")"
      done
      printf ']\n'
    else
      printf 'Source Name Disk Size State\n'
      for f in "$VMS"/*; do
        [ -f "$f" ] || continue
        printf 'local %s 35 4 stopped\n' "$(basename "$f")"
      done
    fi
    ;;
  stop)
    exit 0
    ;;
  delete)
    VM="$2"
    if [ -f "$STATE/fail-delete-$VM" ]; then
      echo "simulated delete error for $VM" >&2
      exit 1
    fi
    rm -f "$VMS/$VM"
    ;;
  *)
    exit 1
    ;;
esac
"#,
            state = tmp.path().display()
        ),
    );

    let tart_platform = RunnerPlatformConfig {
        id: PlatformId::new("studio-linux-container-vm").unwrap(),
        adapter: RunnerAdapterKind::TartLinux,
        runtime: None,
        image: None,
        allow_mutable_tag: false,
        base_image: Some(
            "tsf-linux-docker-arm64@sha256:0000000000000000000000000000000000000000000000000000000000000000"
                .into(),
        ),
        capacity_group: "studio-linux-vm".into(),
        os: RunnerOs::Linux,
        arch: RunnerArch::Arm64,
        isolation: RunnerIsolationProfile::DisposableVmSoftnet,
        capabilities: BTreeSet::from(["linux".into(), "arm64".into(), "docker-build".into()]),
    };

    let mut registry = RunnerBackendRegistry::new();
    registry.register(Arc::new(
        TartLinuxRunnerBackend::new(tart_platform, Some(fake_tart), None)
            .with_ledger(Arc::clone(&ledger)),
    ));

    let docker_fallback = DockerRunner::new(DockerRunnerConfig {
        docker_bin: fake_docker.clone(),
        image: "unused".into(),
    });
    let reap_exec = RunnerReapOrphanExecutor::new(docker_fallback.clone(), tmp.path().join("cache"))
        .with_runner_backend_registry(Arc::new(registry))
        .with_ledger(Arc::clone(&ledger));

    // 1. Successful targeted Tart Linux reap (zero calls to Docker!) clears persisted ownership.
    let ok_run = RunId::from_parts(1_767_200_000_000, 1);
    fs::write(vms_dir.join(ok_run.runner_name()), "linux").unwrap();
    ledger
        .lock()
        .unwrap()
        .register_runner_vm_ownership(&RunnerVmOwnershipRow {
            vm_name: ok_run.runner_name(),
            run_ulid: ok_run.to_string(),
            platform_id: "studio-linux-container-vm".into(),
            adapter_kind: "tart_linux".into(),
            owner_workflow_id: Some(ok_run.workflow_id()),
            workitem_id: None,
            created_at_ms: 1_767_200_000_000,
        })
        .unwrap();
    let ok_out = reap_exec
        .reap_and_classify(ReapOrphanRunInput {
            run_id: ok_run,
            pool: Some(RunnerPool::LinuxHeavy),
            error_detail: "activity heartbeat timeout".into(),
            platform_id: Some("studio-linux-container-vm".into()),
        })
        .await
        .expect("reap succeeds");
    assert!(ok_out.container_removed, "expected Tart Linux VM removed");
    assert_eq!(ok_out.failure_kind, RunnerFailureKind::RunnerReaped);
    assert!(!vms_dir.join(ok_run.runner_name()).exists());
    assert!(
        ledger
            .lock()
            .unwrap()
            .get_runner_vm_ownership(&ok_run.runner_name())
            .unwrap()
            .is_none()
    );

    // 2. Failed Tart Linux delete returns `container_removed = false` + `RunnerFailureKind::CleanupFailed`.
    let stuck_run = RunId::from_parts(1_767_200_000_000, 2);
    fs::write(vms_dir.join(stuck_run.runner_name()), "linux").unwrap();
    fs::write(
        tmp.path()
            .join(format!("fail-delete-{}", stuck_run.runner_name())),
        "1",
    )
    .unwrap();
    let stuck_out = reap_exec
        .reap_and_classify(ReapOrphanRunInput {
            run_id: stuck_run,
            pool: Some(RunnerPool::LinuxHeavy),
            error_detail: "cleanup failed".into(),
            platform_id: Some("studio-linux-container-vm".into()),
        })
        .await
        .expect("reap returns structured failure output");
    assert!(!stuck_out.container_removed);
    assert_eq!(stuck_out.failure_kind, RunnerFailureKind::CleanupFailed);

    // 3 (R2 P1-4): Adapter disagreement! Persisted ownership says `tart_linux`, but registry
    //    maps `studio-linux-container-vm` to a `docker` backend -> MUST fail closed (`container_removed = false`)!
    let mismatch_run = RunId::from_parts(1_767_200_000_000, 3);
    ledger
        .lock()
        .unwrap()
        .register_runner_vm_ownership(&RunnerVmOwnershipRow {
            vm_name: mismatch_run.runner_name(),
            run_ulid: mismatch_run.to_string(),
            platform_id: "studio-linux-container-vm".into(),
            adapter_kind: "tart_linux".into(),
            owner_workflow_id: Some(mismatch_run.workflow_id()),
            workitem_id: None,
            created_at_ms: 1_767_200_000_000,
        })
        .unwrap();
    let wrong_docker_platform = RunnerPlatformConfig {
        id: PlatformId::new("studio-linux-container-vm").unwrap(),
        adapter: RunnerAdapterKind::Docker,
        runtime: Some("orbstack".into()),
        image: Some("tsf-linux-runner:local".into()),
        allow_mutable_tag: true,
        base_image: None,
        capacity_group: "studio-linux".into(),
        os: RunnerOs::Linux,
        arch: RunnerArch::Arm64,
        isolation: RunnerIsolationProfile::ContainerEgressGuarded,
        capabilities: BTreeSet::from(["linux".into(), "arm64".into()]),
    };
    let mut wrong_registry = RunnerBackendRegistry::new();
    wrong_registry.register(Arc::new(DockerRunnerBackend::new(
        wrong_docker_platform,
        Some(fake_docker.clone()),
    )));
    let mismatch_reap =
        RunnerReapOrphanExecutor::new(docker_fallback.clone(), tmp.path().join("cache"))
            .with_runner_backend_registry(Arc::new(wrong_registry))
            .with_ledger(Arc::clone(&ledger));
    let mismatch_out = mismatch_reap
        .reap_and_classify(ReapOrphanRunInput {
            run_id: mismatch_run,
            pool: Some(RunnerPool::LinuxHeavy),
            error_detail: "timeout".into(),
            platform_id: Some("studio-linux-container-vm".into()),
        })
        .await
        .expect("adapter mismatch fails closed cleanly");
    assert!(
        !mismatch_out.container_removed,
        "adapter disagreement MUST fail closed with container_removed = false"
    );
    assert_eq!(mismatch_out.failure_kind, RunnerFailureKind::CleanupFailed);
    assert!(mismatch_out.detail.contains("adapter mismatch"));

    // 4 (R2 P1-4): No-registry fallback with explicit `platform_id` MUST fail closed (`container_removed = false`)
    //    instead of letting Docker report empty success!
    let no_reg_reap = RunnerReapOrphanExecutor::new(docker_fallback.clone(), tmp.path().join("cache"))
        .with_ledger(Arc::clone(&ledger));
    let no_reg_out = no_reg_reap
        .reap_and_classify(ReapOrphanRunInput {
            run_id: mismatch_run,
            pool: Some(RunnerPool::LinuxHeavy),
            error_detail: "timeout".into(),
            platform_id: Some("studio-linux-container-vm".into()),
        })
        .await
        .expect("no-registry fallback fails closed");
    assert!(!no_reg_out.container_removed);
    assert_eq!(no_reg_out.failure_kind, RunnerFailureKind::CleanupFailed);

    // 5 (R3 P1-1): Missing durable RunsLedger when registry/platform_id is configured MUST fail closed!
    let mut reg_no_ledger_inner = RunnerBackendRegistry::new();
    reg_no_ledger_inner.register(Arc::new(
        TartLinuxRunnerBackend::new(
            RunnerPlatformConfig {
                id: PlatformId::new("studio-linux-container-vm").unwrap(),
                adapter: RunnerAdapterKind::TartLinux,
                runtime: None,
                image: None,
                allow_mutable_tag: false,
                base_image: Some(
                    "tsf-linux-docker-arm64@sha256:0000000000000000000000000000000000000000000000000000000000000000"
                        .into(),
                ),
                capacity_group: "studio-linux-vm".into(),
                os: RunnerOs::Linux,
                arch: RunnerArch::Arm64,
                isolation: RunnerIsolationProfile::DisposableVmSoftnet,
                capabilities: BTreeSet::from(["linux".into(), "arm64".into(), "docker-build".into()]),
            },
            Some(tmp.path().join("fake-tart.sh")),
            None,
        ),
    ));
    let no_ledger_reap = RunnerReapOrphanExecutor::new(docker_fallback.clone(), tmp.path().join("cache"))
        .with_runner_backend_registry(Arc::new(reg_no_ledger_inner));
    let no_ledger_out = no_ledger_reap
        .reap_and_classify(ReapOrphanRunInput {
            run_id: mismatch_run,
            pool: Some(RunnerPool::LinuxHeavy),
            error_detail: "timeout".into(),
            platform_id: Some("studio-linux-container-vm".into()),
        })
        .await
        .expect("missing ledger fails closed cleanly");
    assert!(
        !no_ledger_out.container_removed,
        "missing RunsLedger MUST fail closed with container_removed = false"
    );
    assert_eq!(no_ledger_out.failure_kind, RunnerFailureKind::CleanupFailed);
    assert!(no_ledger_out.detail.contains("runs-ledger unavailable"));

    // 6 (R3 P1-1): SQLite query error reading `runner_vm_ownership` MUST fail closed (never treated as Ok(None))!
    let broken_db_path = tmp.path().join("broken-runs-ledger.db");
    let broken_ledger = Arc::new(Mutex::new(
        RunsLedger::open(&broken_db_path).expect("open broken ledger"),
    ));
    // Drop `runner_vm_ownership` via a separate sqlite3 connection to simulate a real query failure.
    let drop_status = std::process::Command::new("sqlite3")
        .arg(&broken_db_path)
        .arg("DROP TABLE runner_vm_ownership;")
        .status()
        .expect("run sqlite3 DROP TABLE");
    assert!(drop_status.success(), "sqlite3 DROP TABLE failed");
    let broken_reap = RunnerReapOrphanExecutor::new(docker_fallback, tmp.path().join("cache"))
        .with_ledger(broken_ledger);
    let broken_out = broken_reap
        .reap_and_classify(ReapOrphanRunInput {
            run_id: mismatch_run,
            pool: Some(RunnerPool::LinuxHeavy),
            error_detail: "timeout".into(),
            platform_id: None,
        })
        .await
        .expect("ledger query error fails closed cleanly");
    assert!(
        !broken_out.container_removed,
        "ledger query error MUST fail closed with container_removed = false"
    );
    assert_eq!(broken_out.failure_kind, RunnerFailureKind::CleanupFailed);
    assert!(broken_out.detail.contains("failed querying runner_vm_ownership"));
}

#[tokio::test]
async fn execution_plan_resolver_excludes_tart_linux_for_interactive_turn_before_admission() {
    let softnet_path = std::path::PathBuf::from(DEFAULT_SOFTNET_PATH);
    if check_softnet_suid(&softnet_path).status != CheckStatus::Pass {
        return;
    }

    let tmp = TempDir::new().unwrap();
    let vms_dir = tmp.path().join("vms");
    let vm_dir = vms_dir.join("tsf-linux-docker-arm64");
    fs::create_dir_all(&vm_dir).unwrap();
    fs::write(
        vm_dir.join("config.json"),
        r#"{"os":"linux","arch":"arm64","cpuCount":6,"memorySize":12884901888,"diskFormat":"raw","version":1}"#,
    )
    .unwrap();
    let disk_bytes = vec![0x11u8; 4096];
    fs::write(vm_dir.join("disk.img"), &disk_bytes).unwrap();
    let disk_sha = tsf_adapters::crypto::sha256_hex(&disk_bytes);
    fs::write(
        vm_dir.join("tsf-capabilities.json"),
        r#"{"schema_version":1,"capabilities":["linux","arm64","docker-build","docker-run","container-verify"]}"#,
    )
    .unwrap();

    let fake_tart = tmp.path().join("fake-tart-get.sh");
    write_executable(
        &fake_tart,
        r#"#!/bin/sh
printf '{"OS":"linux","Arch":"arm64","CPU":6,"Memory":12288,"Disk":35,"State":"stopped","Running":false}\n'
"#,
    );

    let tart_platform = RunnerPlatformConfig {
        id: PlatformId::new("studio-linux-container-vm").unwrap(),
        adapter: RunnerAdapterKind::TartLinux,
        runtime: None,
        image: None,
        allow_mutable_tag: false,
        base_image: Some(format!("tsf-linux-docker-arm64@sha256:{disk_sha}")),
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
    };

    let mut reg = RunnerBackendRegistry::new();
    reg.register(Arc::new(
        TartLinuxRunnerBackend::new(tart_platform, Some(fake_tart), Some(softnet_path))
            .with_vms_dir(&vms_dir),
    ));

    let groups = BTreeMap::from([(
        "studio-linux-vm".to_string(),
        CapacityGroupBudget {
            memory_mib: 12_288,
            max_concurrent_runs: 1,
            is_macos_guest: false,
        },
    )]);
    let resolver =
        LiveExecutionPlanResolver::with_capacity_groups(tmp.path().to_path_buf(), Arc::new(reg), groups);

    // Check task resolves cleanly to `studio-linux-container-vm`.
    let check_plan = resolver
        .resolve_direct(ResolveExecutionPlanInput {
            run_id: RunId::from_parts(1_767_300_000_000, 77),
            workitem_id: None,
            project_id: "shelfarr".into(),
            owner: None,
            repo: None,
            git_host: None,
            commit_sha: None,
            base_sha: None,
            fallback_pool: RunnerPool::LinuxHeavy,
            task_kind: ExecutionPlanTaskKind::Check,
            task_name: None,
            check_group_name: None,
            explicit_requirements: None,
            requested_timeout_minutes: None,
        })
        .await
        .expect("Check task resolves to TartLinux");
    assert_eq!(check_plan.plan.platform_id.as_str(), "studio-linux-container-vm");

    // InteractiveTurn task MUST exclude TartLinux BEFORE capacity admission!
    let turn_err = resolver
        .resolve_direct(ResolveExecutionPlanInput {
            run_id: RunId::from_parts(1_767_300_000_000, 78),
            workitem_id: None,
            project_id: "shelfarr".into(),
            owner: None,
            repo: None,
            git_host: None,
            commit_sha: None,
            base_sha: None,
            fallback_pool: RunnerPool::LinuxHeavy,
            task_kind: ExecutionPlanTaskKind::InteractiveTurn,
            task_name: None,
            check_group_name: None,
            explicit_requirements: None,
            requested_timeout_minutes: None,
        })
        .await
        .expect_err("InteractiveTurn MUST reject TartLinux during plan resolution");
    let turn_err_dbg = format!("{turn_err:?}");
    assert!(
        turn_err_dbg.contains("no matching execution platform"),
        "expected NoMatchingPlatform for InteractiveTurn on TartLinux-only registry, got: {turn_err_dbg}"
    );
}

#[derive(Clone, Copy)]
enum CheckMode {
    CleanupFailed,
    HangUntilCancelled,
}

struct WorkflowRecoveryState {
    mode: CheckMode,
    reap_container_removed: bool,
    reap_inputs: Vec<ReapOrphanRunInput>,
    check_started_tx: Option<tokio::sync::oneshot::Sender<()>>,
}

#[derive(Clone)]
struct WorkflowRecoveryActivities {
    state: Arc<Mutex<WorkflowRecoveryState>>,
}

#[activities]
impl WorkflowRecoveryActivities {
    #[activity(definition = tsf_workflows::activities::ResolveExecutionPlan)]
    async fn resolve_execution_plan(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: ResolveExecutionPlanInput,
    ) -> Result<ResolveExecutionPlanOutput, ActivityError> {
        Ok(ResolveExecutionPlanOutput {
            plan: ResolvedExecutionPlan {
                platform_id: PlatformId("studio-linux-container-vm".into()),
                platform_revision: "sha256:plat-rev-1".into(),
                image_revision: "sha256:img-rev-1".into(),
                capabilities: BTreeSet::from([
                    RunnerCapability("linux".into()),
                    RunnerCapability("docker-build".into()),
                ]),
                allocation: ResourceAllocation {
                    memory_mib: 12_288,
                    vcpus: 6,
                    ephemeral_disk_gib: None,
                },
                capacity_group: CapacityGroupId("studio-linux-vm".into()),
                task_queue: RUNNER_LINUX_TASK_QUEUE.to_string(),
                isolation: RunnerIsolationProfile::DisposableVmSoftnet,
                timeout_minutes: Some(30),
                model_candidates: Vec::new(),
            },
            check_groups: Vec::new(),
        })
    }

    #[activity(definition = tsf_workflows::activities::ExecuteCheckRun)]
    async fn execute_check_run(
        self: Arc<Self>,
        ctx: ActivityContext,
        input: ExecuteCheckRunInput,
    ) -> Result<ExecuteCheckRunOutput, ActivityError> {
        let mode = {
            let mut st = self.state.lock().unwrap();
            if let Some(tx) = st.check_started_tx.take() {
                let _ = tx.send(());
            }
            st.mode
        };
        match mode {
            CheckMode::CleanupFailed => Ok(ExecuteCheckRunOutput {
                run_id: input.run_id,
                passed: false,
                check_config_sha: String::new(),
                flaky_reruns_allowed: 0,
                failing_step: None,
                exit_code: None,
                raw_excerpt: "RunnerBackend::execute failed: disposable Tart Linux VM removal failed".into(),
                preflight_failure: None,
                runner_failure: Some(RunnerFailureKind::CleanupFailed),
                disk_floor_refused: None,
                duration_ms: 50,
                step_results: Vec::new(),
                archive_path: None,
                started_at_ms: 0,
                finished_at_ms: 50,
                adversarial_enabled: false,
                force_human_merge: false,
                policy_floor_relaxations: Vec::new(),
                forbidden_path_failure: None,
                climb_measurement: None,
                executed_tests: None,
                perf_guard_results: Vec::new(),
                perf_evidence: None,
                verified_companions: Vec::new(),
                check_group_name: None,
                failure_artifact_paths: Vec::new(),
            }),
            CheckMode::HangUntilCancelled => {
                loop {
                    let _ = ctx.record_heartbeat(()).await;
                    if ctx.is_cancelled() {
                        return Err(ActivityError::Cancelled { details: None });
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    #[activity(definition = tsf_workflows::activities::ReapAndClassifyOrphanRun)]
    async fn reap_and_classify_orphan_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ReapOrphanRunInput,
    ) -> Result<ReapOrphanRunOutput, ActivityError> {
        let mut st = self.state.lock().unwrap();
        st.reap_inputs.push(input.clone());
        let removed = st.reap_container_removed;
        Ok(ReapOrphanRunOutput {
            run_id: input.run_id,
            failure_kind: if removed {
                RunnerFailureKind::RunnerReaped
            } else {
                RunnerFailureKind::CleanupFailed
            },
            container_removed: removed,
            detail: input.error_detail,
        })
    }
}

#[tokio::test]
async fn run_workflow_retains_or_releases_capacity_based_on_reap_confirmation_including_cancellation() {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local temporal test server");

    let client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).expect("temporal runtime");

    let state = Arc::new(Mutex::new(WorkflowRecoveryState {
        mode: CheckMode::CleanupFailed,
        reap_container_removed: false,
        reap_inputs: Vec::new(),
        check_started_tx: None,
    }));
    let activities = WorkflowRecoveryActivities {
        state: Arc::clone(&state),
    };

    let mut orch_worker = Worker::new(
        &runtime,
        client.clone(),
        WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .register_workflow::<RunWorkflow>()
            .unwrap()
            .register_activities(activities.clone())
            .build(),
    )
    .expect("orch worker");
    let mut runner_worker = Worker::new(
        &runtime,
        client.clone(),
        WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
            .register_activities(activities)
            .build(),
    )
    .expect("runner worker");

    let orch_shutdown = orch_worker.shutdown_handle();
    let runner_shutdown = runner_worker.shutdown_handle();
    let local = LocalSet::new();
    local
        .run_until(async {
            let orch_handle = tokio::task::spawn_local(async move {
                let _ = orch_worker.run().await;
            });
            let runner_handle = tokio::task::spawn_local(async move {
                let _ = runner_worker.run().await;
            });

            // Start CapacityCoordinatorWorkflow with `studio-linux-vm` capacity group.
            let coord_id = "coordinator/p4d-test".to_string();
            let mut budget = CapacityBudget::default();
            budget.capacity_groups.insert(
                "studio-linux-vm".into(),
                CapacityGroupBudget {
                    memory_mib: 12_288,
                    max_concurrent_runs: 1,
                    is_macos_guest: false,
                },
            );
            let coord_wf = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        budget,
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, coord_id.clone()).build(),
                )
                .await
                .expect("start coordinator");

            let make_run_input = |run_id: RunId| RunWorkflowInput {
                run_id,
                workitem_id: Some(format!("workitem/shelfarr/p4d/{run_id}")),
                project_id: "shelfarr".into(),
                coordinator_workflow_id: Some(coord_id.clone()),
                timing: WorkflowTimingConfig::fast_test(),
                task_kind: RunTaskKind::Check(RunCheckTaskInput {
                    owner: "mikeacjones".into(),
                    repo: "shelfarr".into(),
                    git_host: None,
                    base_sha: Some("base".into()),
                    head_sha: "head".into(),
                    pr_number: Some(1),
                    is_base_check: false,
                    pool: RunnerPool::LinuxHeavy,
                    timeout_minutes: Some(30),
                    extra_refspecs: Vec::new(),
                    checkout_target: None,
                    priority: LeasePriority::P1,
                    max_project_workitems: 4,
                    verification_contract: None,
                    autonomy_mode: AutonomyMode::HumanMerge,
                    climb_name: None,
                    resolved_plan: None,
                    check_group_name: None,
                    config_source_ref: None,
                }),
            };

            // Scenario 1: CleanupFailed + reap returns container_removed=false -> lease RETAINED!
            let run_1 = RunId::from_parts(1_767_300_000_000, 1);
            let wf_1 = client
                .start_workflow(
                    RunWorkflow::run,
                    make_run_input(run_1),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, run_1.workflow_id()).build(),
                )
                .await
                .expect("start run 1");
            let out_1 = wf_1.get_result(Default::default()).await.expect("run 1 completes");
            assert!(!out_1.succeeded);
            assert!(
                !out_1.lease_released,
                "RunWorkflow MUST NOT release coordinator lease when CleanupFailed reconcile fails"
            );
            let status_1 = coord_wf
                .query(CapacityCoordinatorWorkflow::status, (), WorkflowQueryOptions::default())
                .await
                .expect("query coordinator #1");
            assert!(
                status_1.active_leases.contains_key(&run_1),
                "CapacityCoordinatorWorkflow MUST retain lease for {run_1} while VM removal is unconfirmed"
            );
            {
                let st = state.lock().unwrap();
                assert_eq!(st.reap_inputs.len(), 1);
                assert_eq!(
                    st.reap_inputs[0].platform_id.as_deref(),
                    Some("studio-linux-container-vm")
                );
            }
            // Manually release run_1 lease so subsequent scenarios can admit on studio-linux-vm (max=1).
            coord_wf
                .signal(CapacityCoordinatorWorkflow::release_lease, run_1, Default::default())
                .await
                .expect("manual release run 1");

            // Scenario 2: CleanupFailed + reap returns container_removed=true -> lease RELEASED!
            {
                let mut st = state.lock().unwrap();
                st.mode = CheckMode::CleanupFailed;
                st.reap_container_removed = true;
            }
            let run_2 = RunId::from_parts(1_767_300_000_000, 2);
            let wf_2 = client
                .start_workflow(
                    RunWorkflow::run,
                    make_run_input(run_2),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, run_2.workflow_id()).build(),
                )
                .await
                .expect("start run 2");
            let out_2 = wf_2.get_result(Default::default()).await.expect("run 2 completes");
            assert!(!out_2.succeeded);
            assert!(
                out_2.lease_released,
                "RunWorkflow MUST release lease once reap confirms container_removed=true"
            );
            let status_2 = coord_wf
                .query(CapacityCoordinatorWorkflow::status, (), WorkflowQueryOptions::default())
                .await
                .expect("query coordinator #2");
            assert!(!status_2.active_leases.contains_key(&run_2));

            // Scenario 3 (R2 P1-2): Workflow cancelled mid-activity + reap returns container_removed=false
            // -> detached reap STILL runs with platform_id AND coordinator lease is RETAINED!
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            {
                let mut st = state.lock().unwrap();
                st.mode = CheckMode::HangUntilCancelled;
                st.reap_container_removed = false;
                st.check_started_tx = Some(started_tx);
            }
            let run_3 = RunId::from_parts(1_767_300_000_000, 3);
            let wf_3 = client
                .start_workflow(
                    RunWorkflow::run,
                    make_run_input(run_3),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, run_3.workflow_id()).build(),
                )
                .await
                .expect("start run 3");
            tokio::time::timeout(Duration::from_secs(10), started_rx)
                .await
                .expect("activity started")
                .expect("started signal");
            wf_3.cancel(Default::default()).await.expect("cancel run 3");
            let out_3 = wf_3.get_result(Default::default()).await.expect("run 3 completes");
            assert!(out_3.cancelled);
            assert!(
                !out_3.lease_released,
                "cancelled RunWorkflow MUST NOT release lease when detached reap fails (container_removed=false)"
            );
            let status_3 = coord_wf
                .query(CapacityCoordinatorWorkflow::status, (), WorkflowQueryOptions::default())
                .await
                .expect("query coordinator #3");
            assert!(
                status_3.active_leases.contains_key(&run_3),
                "coordinator MUST retain lease for cancelled run when detached reap fails"
            );
            {
                let st = state.lock().unwrap();
                assert_eq!(st.reap_inputs.len(), 3);
                assert_eq!(st.reap_inputs[2].run_id, run_3);
                assert_eq!(
                    st.reap_inputs[2].platform_id.as_deref(),
                    Some("studio-linux-container-vm")
                );
            }
            coord_wf
                .signal(CapacityCoordinatorWorkflow::release_lease, run_3, Default::default())
                .await
                .expect("manual release run 3");

            // Scenario 4 (R2 P1-2): Workflow cancelled mid-activity + detached reap confirms container_removed=true
            // -> lease RELEASED cleanly!
            let (started_tx4, started_rx4) = tokio::sync::oneshot::channel();
            {
                let mut st = state.lock().unwrap();
                st.mode = CheckMode::HangUntilCancelled;
                st.reap_container_removed = true;
                st.check_started_tx = Some(started_tx4);
            }
            let run_4 = RunId::from_parts(1_767_300_000_000, 4);
            let wf_4 = client
                .start_workflow(
                    RunWorkflow::run,
                    make_run_input(run_4),
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, run_4.workflow_id()).build(),
                )
                .await
                .expect("start run 4");
            tokio::time::timeout(Duration::from_secs(10), started_rx4)
                .await
                .expect("activity 4 started")
                .expect("started signal 4");
            wf_4.cancel(Default::default()).await.expect("cancel run 4");
            let out_4 = wf_4.get_result(Default::default()).await.expect("run 4 completes");
            assert!(out_4.cancelled);
            assert!(
                out_4.lease_released,
                "cancelled RunWorkflow MUST release lease when detached reap confirms container_removed=true"
            );
            let status_4 = coord_wf
                .query(CapacityCoordinatorWorkflow::status, (), WorkflowQueryOptions::default())
                .await
                .expect("query coordinator #4");
            assert!(!status_4.active_leases.contains_key(&run_4));

            orch_shutdown();
            runner_shutdown();
            let _ = orch_handle.await;
            let _ = runner_handle.await;
        })
        .await;
    env.shutdown().await.expect("shutdown local temporal");
}

#[test]
fn triage_halts_immediately_on_cleanup_failed() {
    let decision = evaluate_six_gate_triage(&CheckFailureTriageInput {
        check_step: "docker-verify".into(),
        base_sha: "abc".into(),
        exit_code: None,
        raw_output: "cleanup failed".into(),
        failing_identifiers: Vec::new(),
        preflight_failure: None,
        runner_failure: Some(RunnerFailureKind::CleanupFailed),
        consecutive_runner_faults: 0,
        seen_signatures_in_epoch: BTreeSet::new(),
        flaky_reruns_allowed: 1,
        flaky_rerun_outcome: None,
        base_check_cache: None,
        autonomy_mode: AutonomyMode::HumanMerge,
    });
    match decision {
        TriageDecision::Halt { gate, fault, .. } => {
            assert_eq!(gate, 1);
            assert_eq!(fault, FaultCode::RunnerReaped);
        }
        other => panic!("expected Gate 1 Halt on CleanupFailed, got {other:?}"),
    }
}
