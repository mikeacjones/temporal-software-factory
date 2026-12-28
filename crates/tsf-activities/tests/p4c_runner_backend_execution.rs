use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tempfile::TempDir;
use tokio::sync::mpsc;
use tsf_activities::agent::{RunnerAgentRunConfig, RunnerAgentRunExecutor};
use tsf_activities::check::{RunnerCheckRunConfig, RunnerCheckRunExecutor};
use tsf_activities::execution_plan::LiveExecutionPlanResolver;
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::ledger_sessions::{CreateSessionParams, SubmitTurnParams};
use tsf_adapters::mcp_broker::{HostMcpBroker, McpRelaySession, RelayError};
use tsf_adapters::process::{DeadlineYieldOutcome, OnSpawnCallback};
use tsf_adapters::runner::{
    ContainerExecOutput, DockerOomInspect, DockerRunner, DockerRunnerConfig, EgressGuardStatus,
    Runner, RunnerCliExecRequest, RunnerContainerSpec, RunnerError,
};
use tsf_adapters::runner_backend::{
    AdmittedExecutionPlan, BoxRunnerBackendFuture, CancellationToken, CapturedArtifact,
    CleanupOutcome, DockerRunnerBackend, ExecutionOutcome, ResourceOwnership, RunnerBackend,
    RunnerBackendRegistry, RunnerWorkload, StepExecutionRecord,
};
use tsf_adapters::session_runtime::{
    ContinuationBundle, DockerSessionContainerConfig, ExecuteTurnAttemptRequest,
    InteractiveCliAdapterKind, InteractiveSessionRuntime, RunInteractiveTurnRequest,
    RunnerSessionTurnExecutor, SessionRuntimeError, SessionTurnExecutor, TurnCancellationToken,
};
use tsf_adapters::stage_home::AgyUsageRunner;
use tsf_policy::capacity::{CapacityBudget, CapacityGroupBudget};
use tsf_policy::config::{
    AutonomyMode, HostConfig, RunnerAdapterKind, RunnerPlatformConfig, RunnerPool,
};
use tsf_policy::console_contracts::{CallerAuthority, SessionExecutionMode, SessionProfile};
use tsf_policy::execution_plan::{
    CapacityGroupId, PlatformId, ResolvedExecutionPlan, ResourceAllocation, RunnerArch,
    RunnerCapabilities, RunnerCapability, RunnerIsolationProfile, RunnerOs,
};
use tsf_policy::harness::RoutingTier;
use tsf_policy::id::RunId;
use tsf_policy::mcp::AgentTaskRole;
use tsf_workflows::activities::{
    BrokerContextSnapshot, ExecuteAgentRunInput, ExecuteCheckRunInput, ExecutionPlanTaskKind,
    ResolveExecutionPlanInput,
};
use tsf_workflows::run::STALE_EXECUTION_PLAN_ERROR_TYPE;

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "TSF Test")
        .env("GIT_AUTHOR_EMAIL", "test@local")
        .env("GIT_COMMITTER_NAME", "TSF Test")
        .env("GIT_COMMITTER_EMAIL", "test@local")
        .output()
        .expect("git command");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn seed_repo_mirror(state_dir: &Path, owner: &str, repo: &str, tsf_toml: &str) -> String {
    let work = state_dir.join(format!("seed-{owner}-{repo}"));
    fs::create_dir_all(&work).unwrap();
    git(&work, &["init", "-b", "main"]);
    fs::write(work.join(".tsf.toml"), tsf_toml).unwrap();
    fs::write(work.join("README.md"), "# test\n").unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-m", "seed"]);
    let sha = git(&work, &["rev-parse", "HEAD"]);

    let mirrors = BareMirrorStore::in_state_dir(state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: owner.to_string(),
            repo: repo.to_string(),
            remote_url: work.display().to_string(),
            auth: GitAuth::None,
            extra_refspecs: vec![],
            target_rev: Some(sha.clone()),
        })
        .expect("sync bare mirror");
    sha
}

fn sample_platform_cfg(id: &str, image: &str, caps: &[&str]) -> RunnerPlatformConfig {
    RunnerPlatformConfig {
        id: PlatformId(id.to_string()),
        adapter: RunnerAdapterKind::Docker,
        runtime: Some("orbstack".to_string()),
        image: Some(image.to_string()),
        allow_mutable_tag: true,
        base_image: None,
        capacity_group: "studio-linux".to_string(),
        os: RunnerOs::Linux,
        arch: RunnerArch::Arm64,
        isolation: RunnerIsolationProfile::ContainerEgressGuarded,
        capabilities: caps.iter().map(|s| (*s).to_string()).collect(),
    }
}

fn default_linux_groups() -> BTreeMap<String, CapacityGroupBudget> {
    BTreeMap::from([(
        "studio-linux".to_string(),
        CapacityGroupBudget {
            memory_mib: 49_152,
            max_concurrent_runs: 6,
            is_macos_guest: false,
        },
    )])
}

/// Configurable fake [`RunnerBackend`] that tracks `inspect()` and `execute()` invocations and
/// can flip live `image_revision` / `platform_revision` to simulate post-admission drift.
struct MockRunnerBackend {
    cfg: RunnerPlatformConfig,
    live_platform_rev: Mutex<String>,
    live_image_rev: Mutex<String>,
    verified: AtomicBool,
    execute_calls: AtomicUsize,
    recorded_plans: Mutex<Vec<AdmittedExecutionPlan>>,
    recorded_workloads: Mutex<Vec<RunnerWorkload>>,
    fail_check_with_artifact: AtomicBool,
}

impl MockRunnerBackend {
    fn new(cfg: RunnerPlatformConfig, platform_rev: &str, image_rev: &str) -> Self {
        Self {
            cfg,
            live_platform_rev: Mutex::new(platform_rev.to_string()),
            live_image_rev: Mutex::new(image_rev.to_string()),
            verified: AtomicBool::new(true),
            execute_calls: AtomicUsize::new(0),
            recorded_plans: Mutex::new(Vec::new()),
            recorded_workloads: Mutex::new(Vec::new()),
            fail_check_with_artifact: AtomicBool::new(false),
        }
    }

    fn drift_image_revision(&self, new_image_rev: &str) {
        *self.live_image_rev.lock().unwrap() = new_image_rev.to_string();
    }

    fn execute_count(&self) -> usize {
        self.execute_calls.load(Ordering::SeqCst)
    }
}

impl RunnerBackend for MockRunnerBackend {
    fn platform_id(&self) -> &PlatformId {
        &self.cfg.id
    }

    fn platform_config(&self) -> &RunnerPlatformConfig {
        &self.cfg
    }

    fn inspect(&self) -> BoxRunnerBackendFuture<'_, RunnerCapabilities> {
        Box::pin(async move {
            Ok(RunnerCapabilities {
                platform_id: self.cfg.id.clone(),
                platform_revision: self.live_platform_rev.lock().unwrap().clone(),
                image_revision: self.live_image_rev.lock().unwrap().clone(),
                os: self.cfg.os.as_str().to_string(),
                arch: self.cfg.arch.as_str().to_string(),
                isolation: self.cfg.isolation,
                capabilities: self
                    .cfg
                    .capabilities
                    .iter()
                    .map(|c| RunnerCapability(c.clone()))
                    .collect(),
                verified: self.verified.load(Ordering::SeqCst),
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
        Box::pin(async move {
            self.execute_calls.fetch_add(1, Ordering::SeqCst);
            let live = self.inspect().await?;
            plan.plan.verify_matches_live(&live).map_err(|_| {
                RunnerError::StaleExecutionPlan {
                    expected_platform_rev: plan.plan.platform_revision.clone(),
                    live_platform_rev: live.platform_revision.clone(),
                    expected_image_rev: plan.plan.image_revision.clone(),
                    live_image_rev: live.image_revision.clone(),
                }
            })?;
            self.recorded_plans.lock().unwrap().push(plan.clone());
            self.recorded_workloads.lock().unwrap().push(workload.clone());
            let fail_art = self.fail_check_with_artifact.load(Ordering::SeqCst);
            match workload {
                RunnerWorkload::CheckGroup(cg) => {
                    let mut steps = Vec::new();
                    for prep in &cg.prep_commands {
                        steps.push(StepExecutionRecord {
                            name: "prep".into(),
                            phase: "prep".into(),
                            exit_code: Some(0),
                            passed: true,
                            output: format!("prep ok: {prep}"),
                        });
                    }
                    for chk in &cg.checks {
                        steps.push(StepExecutionRecord {
                            name: chk.name.clone(),
                            phase: "check".into(),
                            exit_code: Some(if fail_art { 1 } else { 0 }),
                            passed: !fail_art,
                            output: if fail_art {
                                "e2e failed".into()
                            } else {
                                "test result: ok. 5 passed; 0 failed".into()
                            },
                        });
                    }
                    Ok(ExecutionOutcome {
                        platform_id: plan.plan.platform_id.clone(),
                        platform_revision: plan.plan.platform_revision.clone(),
                        image_revision: plan.plan.image_revision.clone(),
                        run_id: plan.run_id,
                        passed: !fail_art,
                        exit_code: Some(if fail_art { 1 } else { 0 }),
                        oom_killed: false,
                        combined_output: if fail_art {
                            "e2e failed".into()
                        } else {
                            "all green".into()
                        },
                        steps,
                        failure_artifacts: if fail_art {
                            vec![CapturedArtifact {
                                path: "web/test-results/trace.zip".into(),
                                bytes: b"PK-trace-bytes".to_vec(),
                            }]
                        } else {
                            Vec::new()
                        },
                        extracted_files: Vec::new(),
                        duration_ms: 25,
                    })
                }
                RunnerWorkload::InteractiveTurn(_) => Ok(ExecutionOutcome {
                    platform_id: plan.plan.platform_id.clone(),
                    platform_revision: plan.plan.platform_revision.clone(),
                    image_revision: plan.plan.image_revision.clone(),
                    run_id: plan.run_id,
                    passed: true,
                    exit_code: Some(0),
                    oom_killed: false,
                    combined_output: "{\"type\":\"message\",\"role\":\"assistant\",\"content\":\"done\"}\n"
                        .into(),
                    steps: vec![StepExecutionRecord {
                        name: "turn".into(),
                        phase: "interactive_turn".into(),
                        exit_code: Some(0),
                        passed: true,
                        output: "{\"type\":\"message\",\"role\":\"assistant\",\"content\":\"done\"}\n"
                            .into(),
                    }],
                    failure_artifacts: Vec::new(),
                    extracted_files: Vec::new(),
                    duration_ms: 10,
                }),
                _ => Ok(ExecutionOutcome {
                    platform_id: plan.plan.platform_id.clone(),
                    platform_revision: plan.plan.platform_revision.clone(),
                    image_revision: plan.plan.image_revision.clone(),
                    run_id: plan.run_id,
                    passed: true,
                    exit_code: Some(0),
                    oom_killed: false,
                    combined_output: "ok".into(),
                    steps: Vec::new(),
                    failure_artifacts: Vec::new(),
                    extracted_files: Vec::new(),
                    duration_ms: 10,
                }),
            }
        })
    }

    fn reconcile(
        &self,
        _ownership: &ResourceOwnership,
    ) -> BoxRunnerBackendFuture<'_, CleanupOutcome> {
        Box::pin(async { Ok(CleanupOutcome::default()) })
    }
}

/// Counting dummy [`Runner`] that asserts ZERO legacy `start_container` launches occur on drift!
#[derive(Default)]
struct CountingDummyRunner {
    start_calls: AtomicUsize,
}

impl Runner for CountingDummyRunner {
    fn image(&self) -> &str {
        "tsf-linux-runner:test"
    }

    fn reconcile_egress_guard<'a>(
        &'a self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RunnerError>> + Send + 'a>>
    {
        Box::pin(async { Ok(()) })
    }

    fn verify_egress_guard<'a>(
        &'a self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<EgressGuardStatus, RunnerError>> + Send + 'a>,
    > {
        Box::pin(async { Ok(EgressGuardStatus::Verified) })
    }

    fn start_container<'a>(
        &'a self,
        spec: &'a RunnerContainerSpec,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String, RunnerError>> + Send + 'a>>
    {
        self.start_calls.fetch_add(1, Ordering::SeqCst);
        let name = spec.run_id.runner_name();
        Box::pin(async move { Ok(name) })
    }

    fn stream_tar_to_workspace<'a>(
        &'a self,
        _container_name: &'a str,
        _tar_bytes: &'a [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RunnerError>> + Send + 'a>>
    {
        Box::pin(async { Ok(()) })
    }

    fn stream_file_to_guest<'a>(
        &'a self,
        _container_name: &'a str,
        _guest_path: &'a str,
        _bytes: &'a [u8],
        _mode: &'a str,
        _owner: Option<&'a str>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RunnerError>> + Send + 'a>>
    {
        Box::pin(async { Ok(()) })
    }

    fn stream_tar_to_path<'a>(
        &'a self,
        _container_name: &'a str,
        _guest_dest: &'a str,
        _tar_bytes: &'a [u8],
        _owner: Option<&'a str>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RunnerError>> + Send + 'a>>
    {
        Box::pin(async { Ok(()) })
    }

    fn read_file_from_guest<'a>(
        &'a self,
        _container_name: &'a str,
        _guest_path: &'a str,
        _max_bytes: usize,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Vec<u8>, RunnerError>> + Send + 'a>,
    > {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn exec_shell<'a>(
        &'a self,
        _container_name: &'a str,
        _workdir: Option<&'a str>,
        _script: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>,
    > {
        Box::pin(async {
            Ok(ContainerExecOutput {
                exit_code: Some(0),
                combined_output: String::new(),
            })
        })
    }

    fn exec_shell_isolated<'a>(
        &'a self,
        _container_name: &'a str,
        _workdir: Option<&'a str>,
        _script: &'a str,
        _on_spawn: Option<OnSpawnCallback>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>,
    > {
        Box::pin(async {
            Ok(ContainerExecOutput {
                exit_code: Some(0),
                combined_output: String::new(),
            })
        })
    }

    fn exec_cli_with_deadline<'a>(
        &'a self,
        _req: RunnerCliExecRequest<'a>,
        _on_spawn: Option<OnSpawnCallback>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<DeadlineYieldOutcome, RunnerError>> + Send + 'a,
        >,
    > {
        Box::pin(async {
            Err(RunnerError::DockerCommandFailed {
                args: "dummy".into(),
                stderr: "should not be invoked".into(),
            })
        })
    }

    fn spawn_mcp_relay<'a>(
        &'a self,
        _container_name: &'a str,
        _user: Option<&'a str>,
        _relay_guest_path: &'a str,
        _sock_path: &'a str,
        _broker: HostMcpBroker,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<McpRelaySession, RelayError>> + Send + 'a>,
    > {
        Box::pin(async { Err(RelayError::Protocol("should not be invoked".into())) })
    }

    fn inspect_oom<'a>(
        &'a self,
        _container_name: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<DockerOomInspect, RunnerError>> + Send + 'a>,
    > {
        Box::pin(async {
            Ok(DockerOomInspect {
                oom_killed: false,
                exit_code: Some(0),
            })
        })
    }

    fn remove_container<'a>(
        &'a self,
        _container_name: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), RunnerError>> + Send + 'a>>
    {
        Box::pin(async { Ok(()) })
    }
}

/// Deliverable 3(a) for `tsf-activities`: `ResolveExecutionPlan` resolves `.tsf.toml` v1 AND
/// `.tsf.toml` v2 (multiple `[[check_groups]]`) against `RunnerBackendRegistry`.
#[tokio::test]
async fn resolve_execution_plan_resolves_v1_and_v2_against_registry() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let base_backend = Arc::new(MockRunnerBackend::new(
        sample_platform_cfg(
            "studio-linux-base",
            "tsf-linux-runner@sha256:base111",
            &["linux", "arm64", "rust", "python3"],
        ),
        "sha256:plat-base",
        "sha256:base111",
    ));
    let web_backend = Arc::new(MockRunnerBackend::new(
        sample_platform_cfg(
            "studio-linux-web",
            "tsf-linux-web-runner@sha256:web222",
            &["linux", "arm64", "rust", "python3", "node22", "playwright-chromium"],
        ),
        "sha256:plat-web",
        "sha256:web222",
    ));

    let mut registry = RunnerBackendRegistry::new();
    registry.register(base_backend);
    registry.register(web_backend);
    let registry = Arc::new(registry);

    let resolver = LiveExecutionPlanResolver::with_capacity_groups(
        state_dir.clone(),
        registry,
        default_linux_groups(),
    );

    // 1. `.tsf.toml` v1 repository -> picks narrowest matching platform (`studio-linux-base`) and
    //    returns empty `check_groups` to preserve single-Run v1 semantics.
    let v1_toml = r#"
version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 20

[git]
base_branch = "main"
branch_prefix = "tsf/"

[[checks]]
name = "unit"
tier = "hermetic"
cmd = "cargo test"
"#;
    let v1_sha = seed_repo_mirror(&state_dir, "mikeacjones", "legacy-v1", v1_toml);
    let v1_out = resolver
        .resolve_direct(ResolveExecutionPlanInput {
            run_id: RunId::from_parts(1_766_500_000_001, 1),
            workitem_id: None,
            project_id: "legacy-v1".into(),
            owner: Some("mikeacjones".into()),
            repo: Some("legacy-v1".into()),
            git_host: None,
            commit_sha: Some(v1_sha),
            base_sha: None,
            task_kind: ExecutionPlanTaskKind::Check,
            task_name: None,
            check_group_name: None,
            fallback_pool: RunnerPool::LinuxStandard,
            requested_timeout_minutes: None,
            explicit_requirements: None,
        })
        .await
        .expect("resolve v1 plan");
    assert_eq!(v1_out.plan.platform_id.as_str(), "studio-linux-base");
    assert_eq!(v1_out.plan.capacity_group.as_str(), "studio-linux");
    assert_eq!(v1_out.plan.allocation.memory_mib, 8192);
    assert!(
        v1_out.check_groups.is_empty(),
        "v1 repo preserves single-Run behavior"
    );

    // 2. `.tsf.toml` v2 repository with 2 ordered `[[check_groups]]` -> resolves each group onto
    //    its narrowest verified platform in declared order!
    let v2_toml = r#"
version = 2

[runner]
os = "linux"
resources = "heavy"
requires = ["rust", "python3"]
timeout_minutes = 35
caches = ["cargo", "npm"]

[[check_groups]]
name = "rust-core"
os = "linux"
resources = "standard"
requires = ["rust", "python3"]
checks = [
  { name = "rust-test", tier = "hermetic", cmd = "cargo test" }
]

[[check_groups]]
name = "playwright-e2e"
os = "linux"
resources = "heavy"
requires = ["rust", "node22", "playwright-chromium"]
prep_commands = ["cd web && npm ci"]
checks = [
  { name = "e2e", tier = "host", cmd = "cd web && npm run test:e2e" }
]
artifacts_on_failure = ["web/test-results/**", "web/playwright-report/**"]
"#;
    let v2_sha = seed_repo_mirror(&state_dir, "mikeacjones", "shelfarr", v2_toml);
    let v2_out = resolver
        .resolve_direct(ResolveExecutionPlanInput {
            run_id: RunId::from_parts(1_766_500_000_002, 2),
            workitem_id: None,
            project_id: "shelfarr".into(),
            owner: Some("mikeacjones".into()),
            repo: Some("shelfarr".into()),
            git_host: None,
            commit_sha: Some(v2_sha),
            base_sha: None,
            task_kind: ExecutionPlanTaskKind::Check,
            task_name: None,
            check_group_name: None,
            fallback_pool: RunnerPool::LinuxHeavy,
            requested_timeout_minutes: None,
            explicit_requirements: None,
        })
        .await
        .expect("resolve v2 plan");
    assert_eq!(v2_out.check_groups.len(), 2);
    assert_eq!(v2_out.check_groups[0].name, "rust-core");
    assert_eq!(
        v2_out.check_groups[0].plan.platform_id.as_str(),
        "studio-linux-base",
        "rust-core picks narrower studio-linux-base"
    );
    assert_eq!(v2_out.check_groups[0].plan.allocation.memory_mib, 8192);
    assert_eq!(v2_out.check_groups[1].name, "playwright-e2e");
    assert_eq!(
        v2_out.check_groups[1].plan.platform_id.as_str(),
        "studio-linux-web",
        "playwright-e2e picks studio-linux-web"
    );
    assert_eq!(v2_out.check_groups[1].plan.allocation.memory_mib, 16384);
    assert_eq!(
        v2_out.check_groups[1].artifacts_on_failure,
        vec![
            "web/test-results/**".to_string(),
            "web/playwright-report/**".to_string()
        ]
    );
}

/// Deliverable 3(b) for `tsf-activities`: `ExecuteCheckRun`, `ExecuteAgentRun`, and
/// `InteractiveSessionRuntime` ALL fail closed with `StaleExecutionPlan` when live image/platform
/// revision drifts from the admitted plan, with ZERO container launches!
#[tokio::test]
async fn execute_check_agent_and_interactive_fail_closed_on_revision_drift_with_zero_launches() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let host_home = tmp.path().join("home");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&host_home).unwrap();

    let web_backend = Arc::new(MockRunnerBackend::new(
        sample_platform_cfg(
            "studio-linux-web",
            "tsf-linux-web-runner@sha256:old-img",
            &["linux", "arm64", "rust", "node22", "playwright-chromium"],
        ),
        "sha256:plat-rev-1",
        "sha256:old-img",
    ));
    let mut reg = RunnerBackendRegistry::new();
    reg.register(Arc::clone(&web_backend) as Arc<dyn RunnerBackend>);
    let registry = Arc::new(reg);

    let v2_toml = r#"
version = 2

[runner]
os = "linux"
resources = "heavy"
requires = ["rust", "node22"]
timeout_minutes = 20

[[check_groups]]
name = "web"
checks = [{ name = "ok", tier = "hermetic", cmd = "echo ok" }]
"#;
    let head_sha = seed_repo_mirror(&state_dir, "mikeacjones", "shelfarr", v2_toml);

    let resolver = LiveExecutionPlanResolver::with_capacity_groups(
        state_dir.clone(),
        Arc::clone(&registry),
        default_linux_groups(),
    );
    let admitted = resolver
        .resolve_direct(ResolveExecutionPlanInput {
            run_id: RunId::from_parts(1_766_500_000_010, 10),
            workitem_id: None,
            project_id: "shelfarr".into(),
            owner: Some("mikeacjones".into()),
            repo: Some("shelfarr".into()),
            git_host: None,
            commit_sha: Some(head_sha.clone()),
            base_sha: None,
            task_kind: ExecutionPlanTaskKind::Check,
            task_name: None,
            check_group_name: None,
            fallback_pool: RunnerPool::LinuxHeavy,
            requested_timeout_minutes: None,
            explicit_requirements: None,
        })
        .await
        .expect("resolve plan before drift");

    // Simulate live image revision drift AFTER capacity admission and BEFORE Runner launch!
    web_backend.drift_image_revision("sha256:new-drifted-img");

    let dummy_runner = Arc::new(CountingDummyRunner::default());

    // 1. ExecuteCheckRun MUST fail closed with typed `StaleExecutionPlan` and 0 container launches!
    let mut check_cfg = RunnerCheckRunConfig::new(
        state_dir.clone(),
        cache_dir.clone(),
        Arc::clone(&dummy_runner) as Arc<dyn Runner>,
    )
    .with_runner_backend_registry(Arc::clone(&registry));
    check_cfg.free_ssd_floor_gib = 0;
    check_cfg.sync_mirror_before_checkout = false;
    let check_exec = RunnerCheckRunExecutor::new(check_cfg);

    let check_err = check_exec
        .run_without_temporal_ctx(
            ExecuteCheckRunInput {
                run_id: RunId::from_parts(1_766_500_000_011, 11),
                workitem_id: None,
                project_id: "shelfarr".into(),
                owner: "mikeacjones".into(),
                repo: "shelfarr".into(),
                git_host: None,
                head_sha: head_sha.clone(),
                base_sha: None,
                pr_number: None,
                is_base_check: false,
                pool: RunnerPool::LinuxHeavy,
                timeout_minutes: Some(20),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                autonomy_mode: AutonomyMode::HumanMerge,
                climb_name: None,
                resolved_plan: Some(admitted.plan.clone()),
                check_group_name: Some("web".into()),
            },
            None,
        )
        .await
        .expect_err("ExecuteCheckRun MUST fail closed on image drift");
    let check_err_str = format!("{check_err:?}");
    assert!(
        check_err_str.contains("image_revision drifted")
            || check_err_str.contains(STALE_EXECUTION_PLAN_ERROR_TYPE),
        "expected typed StaleExecutionPlan error, got: {check_err:?}"
    );
    assert_eq!(web_backend.execute_count(), 0, "ZERO RunnerBackend launches on drift");
    assert_eq!(
        dummy_runner.start_calls.load(Ordering::SeqCst),
        0,
        "ZERO legacy container launches on drift"
    );

    // 2. ExecuteAgentRun MUST fail closed with typed `StaleExecutionPlan` and 0 container launches!
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).expect("open ledger"),
    ));
    let mut agent_cfg = RunnerAgentRunConfig::new(
        state_dir.clone(),
        cache_dir.clone(),
        host_home,
        Arc::clone(&dummy_runner) as Arc<dyn Runner>,
        Arc::clone(&ledger),
    )
    .with_runner_backend_registry(Arc::clone(&registry));
    agent_cfg.free_ssd_floor_gib = 0;
    agent_cfg.sync_mirror_before_checkout = false;
    let agent_exec = RunnerAgentRunExecutor::new(agent_cfg);

    let agent_err = agent_exec
        .run_without_temporal_ctx(
            ExecuteAgentRunInput {
                run_id: RunId::from_parts(1_766_500_000_012, 12),
                workitem_id: None,
                project_id: "shelfarr".into(),
                owner: "mikeacjones".into(),
                repo: "shelfarr".into(),
                git_host: None,
                role: AgentTaskRole::Implement,
                tier: RoutingTier::Standard,
                base_sha: head_sha.clone(),
                head_sha: Some(head_sha),
                system_prompt: "sys".into(),
                prompt: "prompt".into(),
                context_markdown: None,
                pool: RunnerPool::LinuxHeavy,
                timeout_minutes: Some(20),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                immutable_globs: Vec::new(),
                max_screenshots: None,
                agy_in_flight: 0,
                claude_in_flight: 0,
                codex_in_flight: 0,
                granted_cli_slot: None,
                routing_policy_version: tsf_policy::harness::RoutingPolicyVersion::NeonAstraHighV2,
                broker_context: BrokerContextSnapshot::default(),
                verification_contract: None,
                contract_sha256: None,
                autonomy_mode: AutonomyMode::HumanMerge,
                resolved_plan: Some(admitted.plan.clone()),
            },
            None,
        )
        .await
        .expect_err("ExecuteAgentRun MUST fail closed on image drift");
    assert!(
        format!("{agent_err:?}").contains(STALE_EXECUTION_PLAN_ERROR_TYPE),
        "expected StaleExecutionPlan error, got: {agent_err:?}"
    );
    assert_eq!(web_backend.execute_count(), 0);
    assert_eq!(dummy_runner.start_calls.load(Ordering::SeqCst), 0);

    // 3. InteractiveSessionRuntime MUST fail closed with `SessionRuntimeError::StaleExecutionPlan`
    //    and 0 launches on drift!
    let turn_exec = Arc::new(
        RunnerSessionTurnExecutor::new(Arc::clone(&dummy_runner) as Arc<dyn Runner>)
            .with_runner_backend_registry(Arc::clone(&registry)),
    );
    let runtime = InteractiveSessionRuntime::new(Arc::clone(&ledger), &state_dir, turn_exec)
        .with_runner_backend_registry(Arc::clone(&registry));
    let session_err = runtime
        .execute_turn_with_plan(
            RunInteractiveTurnRequest {
                session_id: "ses_drift".into(),
                turn_id: "trn_drift".into(),
                run_id: Some(RunId::from_parts(1_766_500_000_013, 13)),
                profile: SessionProfile::RepoOnboarding,
                execution_mode: SessionExecutionMode::DisposableRunner,
                harness: "agy".into(),
                adapter_mode: None,
                model: None,
                prompt: "hello".into(),
                timeout_secs: Some(60),
            },
            Some(admitted.plan),
        )
        .await
        .expect_err("InteractiveSessionRuntime MUST fail closed on image drift");
    assert!(
        matches!(session_err, SessionRuntimeError::StaleExecutionPlan { .. }),
        "expected SessionRuntimeError::StaleExecutionPlan, got: {session_err:?}"
    );
    assert_eq!(web_backend.execute_count(), 0);
    assert_eq!(dummy_runner.start_calls.load(Ordering::SeqCst), 0);
}

/// Deliverable 3(c) for `tsf-activities`: Cold-cache `prep_commands` + hermetic verification +
/// `artifacts_on_failure` capture execute cleanly through `DockerRunnerBackend` under verified
/// `DOCKER-USER` `tsf-egress-guard`!
#[tokio::test]
async fn cold_cache_prep_and_hermetic_checks_execute_through_docker_runner_backend_with_egress_guard()
{
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let log_file = tmp.path().join("docker-invocations.log");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();

    // Create a deterministic fake `docker` executable that:
    // 1. Returns a pinned sha256 image digest for `image inspect`
    // 2. Returns verified `DOCKER-USER` `tsf-egress-guard` iptables rules for egress guard check
    // 3. Records all `docker run` / `docker exec` / `docker rm` calls into `log_file`
    // 4. Succeeds on prep + check commands (verifying order!) and cleans up container on `rm -f`
    let fake_docker = tmp.path().join("fake-docker.sh");
    let script = format!(
        r#"#!/bin/sh
LOG="{}"
printf '%s\n' "$*" >> "$LOG"
cmd="$1"
shift
case "$cmd" in
  image)
    if [ "$1" = "inspect" ]; then
      echo 'sha256:curated-web-digest|["tsf-linux-web@sha256:curated-web-digest"]|linux|arm64'
      exit 0
    fi
    ;;
  run)
    # Egress guard probe container runs iptables -S DOCKER-USER
    case "$*" in
      *"DOCKER-USER"*)
        echo '-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN'
        echo '-A DOCKER-USER ! -i eth0 -d 0.250.250.200/32 -p udp -m udp --dport 53 -j RETURN'
        echo '-A DOCKER-USER ! -i eth0 -d 0.250.250.200/32 -p tcp -m tcp --dport 53 -j RETURN'
        echo '-A DOCKER-USER ! -i eth0 -d 0.250.250.254/32 -m comment --comment "tsf-egress-guard" -j REJECT'
        echo '-A DOCKER-USER ! -i eth0 -d 192.168.0.0/16 -m comment --comment "tsf-egress-guard" -j REJECT'
        echo '-A DOCKER-USER ! -i eth0 -d 10.0.0.0/8 -m comment --comment "tsf-egress-guard" -j REJECT'
        echo '-A DOCKER-USER ! -i eth0 -d 172.16.0.0/12 -m comment --comment "tsf-egress-guard" -j REJECT'
        echo '---TSF-IPV6---'
        echo '-A DOCKER-USER ! -i eth0 -d fd07:b51a:cc66::/48 -m comment --comment "tsf-egress-guard" -j REJECT'
        exit 0
        ;;
      *"CAP_OK"*)
        echo "CAP_OK:rust"
        echo "CAP_OK:node22"
        echo "CAP_OK:playwright-chromium"
        exit 0
        ;;
      *)
        echo "container-id-123"
        exit 0
        ;;
    esac
    ;;
  exec)
    case "$*" in
      *"tar -xf -"*)
        cat >/dev/null
        exit 0
        ;;
      *"npm ci"*)
        echo "cold-cache npm ci prepared"
        exit 0
        ;;
      *"cargo test"*)
        echo "test result: ok. 7 passed; 0 failed"
        exit 0
        ;;
      *)
        echo "exec ok"
        exit 0
        ;;
    esac
    ;;
  inspect)
    echo "false|0"
    exit 0
    ;;
  rm)
    exit 0
    ;;
esac
exit 0
"#,
        log_file.display()
    );
    fs::write(&fake_docker, script).unwrap();
    fs::set_permissions(&fake_docker, fs::Permissions::from_mode(0o755)).unwrap();

    let platform_cfg = sample_platform_cfg(
        "studio-linux-web",
        "tsf-linux-web@sha256:curated-web-digest",
        &["linux", "arm64", "rust", "node22", "playwright-chromium"],
    );
    let docker_backend = Arc::new(DockerRunnerBackend::new(
        platform_cfg,
        Some(fake_docker.clone()),
    ));
    let mut reg = RunnerBackendRegistry::new();
    reg.register(docker_backend);
    let registry = Arc::new(reg);

    let v2_toml = r#"
version = 2

[runner]
os = "linux"
resources = "heavy"
requires = ["rust", "node22"]
timeout_minutes = 25
caches = ["cargo", "npm"]

[[check_groups]]
name = "rust-and-web"
os = "linux"
resources = "heavy"
requires = ["rust", "node22", "playwright-chromium"]
prep_commands = ["cd web && npm ci --no-audit"]
checks = [
  { name = "rust-checks", tier = "hermetic", cmd = "cargo test --workspace --locked" }
]
artifacts_on_failure = ["web/test-results/**"]
"#;
    let head_sha = seed_repo_mirror(&state_dir, "mikeacjones", "shelfarr", v2_toml);

    let resolver = LiveExecutionPlanResolver::with_capacity_groups(
        state_dir.clone(),
        Arc::clone(&registry),
        default_linux_groups(),
    );
    let resolved = resolver
        .resolve_direct(ResolveExecutionPlanInput {
            run_id: RunId::from_parts(1_766_500_000_020, 20),
            workitem_id: None,
            project_id: "shelfarr".into(),
            owner: Some("mikeacjones".into()),
            repo: Some("shelfarr".into()),
            git_host: None,
            commit_sha: Some(head_sha.clone()),
            base_sha: None,
            task_kind: ExecutionPlanTaskKind::Check,
            task_name: None,
            check_group_name: Some("rust-and-web".into()),
            fallback_pool: RunnerPool::LinuxHeavy,
            requested_timeout_minutes: None,
            explicit_requirements: None,
        })
        .await
        .expect("resolve plan against DockerRunnerBackend");
    assert_eq!(resolved.plan.image_revision, "sha256:curated-web-digest");

    let mut check_cfg = RunnerCheckRunConfig::new(
        state_dir.clone(),
        cache_dir.clone(),
        DockerRunner::new(DockerRunnerConfig {
            docker_bin: fake_docker,
            image: "tsf-linux-web@sha256:curated-web-digest".into(),
        }),
    )
    .with_runner_backend_registry(Arc::clone(&registry));
    check_cfg.free_ssd_floor_gib = 0;
    check_cfg.sync_mirror_before_checkout = false;
    let check_exec = RunnerCheckRunExecutor::new(check_cfg);

    let out = check_exec
        .run_without_temporal_ctx(
            ExecuteCheckRunInput {
                run_id: RunId::from_parts(1_766_500_000_021, 21),
                workitem_id: Some("workitem/mikeacjones/shelfarr/pr/5".into()),
                project_id: "shelfarr".into(),
                owner: "mikeacjones".into(),
                repo: "shelfarr".into(),
                git_host: None,
                head_sha,
                base_sha: None,
                pr_number: Some(5),
                is_base_check: false,
                pool: RunnerPool::LinuxHeavy,
                timeout_minutes: Some(25),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                autonomy_mode: AutonomyMode::HumanMerge,
                climb_name: None,
                resolved_plan: Some(resolved.plan),
                check_group_name: Some("rust-and-web".into()),
            },
            None,
        )
        .await
        .expect("execute check run through DockerRunnerBackend");

    assert!(out.passed, "check group must pass: {}", out.raw_excerpt);
    assert_eq!(out.check_group_name.as_deref(), Some("rust-and-web"));
    assert_eq!(out.executed_tests, Some(7));
    assert_eq!(out.step_results.len(), 1);
    assert_eq!(out.step_results[0].name, "rust-checks");

    // Verify fake-docker log proves:
    // 1. DOCKER-USER egress guard verified BEFORE launch
    // 2. Container launched with exact curated image & admitted 16384m memory
    // 3. Cold-cache `prep_commands` (`npm ci`) executed BEFORE hermetic `cargo test`
    // 4. Container removed (`rm -f`) on exit!
    let log = fs::read_to_string(&log_file).expect("read docker log");
    let egress_pos = log
        .find("DOCKER-USER")
        .expect("DOCKER-USER egress guard must be verified");
    let run_pos = log
        .find("--memory=16384m")
        .expect("admitted 16384m memory must be enforced on docker run");
    let prep_pos = log
        .find("npm ci --no-audit")
        .expect("cold-cache prep_commands must execute");
    let check_pos = log
        .find("cargo test --workspace --locked")
        .expect("hermetic check must execute");
    let rm_pos = log
        .rfind("rm -f")
        .expect("disposable container must be removed");
    assert!(egress_pos < run_pos, "egress guard verified before launch");
    assert!(
        run_pos < prep_pos && prep_pos < check_pos && check_pos < rm_pos,
        "strict order: launch -> prep -> check -> cleanup\nLOG:\n{log}"
    );

    // Also verify `RunnerCheckRunExecutor` captures and persists `artifacts_on_failure` on failure!
    let failing_backend = Arc::new(MockRunnerBackend::new(
        sample_platform_cfg(
            "studio-linux-web",
            "tsf-linux-web@sha256:curated-web-digest",
            &["linux", "arm64", "rust", "node22", "playwright-chromium"],
        ),
        "sha256:plat-fail",
        "sha256:curated-web-digest",
    ));
    failing_backend
        .fail_check_with_artifact
        .store(true, Ordering::SeqCst);
    let mut fail_reg = RunnerBackendRegistry::new();
    fail_reg.register(Arc::clone(&failing_backend) as Arc<dyn RunnerBackend>);
    let fail_reg = Arc::new(fail_reg);

    let fail_plan = ResolvedExecutionPlan {
        platform_id: PlatformId("studio-linux-web".into()),
        platform_revision: "sha256:plat-fail".into(),
        image_revision: "sha256:curated-web-digest".into(),
        capabilities: BTreeSet::from([RunnerCapability("linux".into())]),
        allocation: tsf_policy::execution_plan::ResourceAllocation {
            memory_mib: 16_384,
            vcpus: 8,
            ephemeral_disk_gib: None,
        },
        capacity_group: CapacityGroupId("studio-linux".into()),
        task_queue: "runner-linux".into(),
        isolation: RunnerIsolationProfile::ContainerEgressGuarded,
        timeout_minutes: Some(25),
        model_candidates: Vec::new(),
    };

    let mut fail_cfg = RunnerCheckRunConfig::new(
        state_dir.clone(),
        cache_dir,
        Arc::new(CountingDummyRunner::default()) as Arc<dyn Runner>,
    )
    .with_runner_backend_registry(fail_reg);
    fail_cfg.free_ssd_floor_gib = 0;
    fail_cfg.sync_mirror_before_checkout = false;
    let fail_exec = RunnerCheckRunExecutor::new(fail_cfg);

    let fail_run_id = RunId::from_parts(1_766_500_000_022, 22);
    let fail_out = fail_exec
        .run_without_temporal_ctx(
            ExecuteCheckRunInput {
                run_id: fail_run_id,
                workitem_id: None,
                project_id: "shelfarr".into(),
                owner: "mikeacjones".into(),
                repo: "shelfarr".into(),
                git_host: None,
                head_sha: git(&state_dir.join("seed-mikeacjones-shelfarr"), &["rev-parse", "HEAD"]),
                base_sha: None,
                pr_number: None,
                is_base_check: false,
                pool: RunnerPool::LinuxHeavy,
                timeout_minutes: Some(25),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                autonomy_mode: AutonomyMode::HumanMerge,
                climb_name: None,
                resolved_plan: Some(fail_plan),
                check_group_name: Some("rust-and-web".into()),
            },
            None,
        )
        .await
        .expect("execute failing check");

    assert!(!fail_out.passed);
    assert_eq!(
        fail_out.failure_artifact_paths,
        vec!["web/test-results/trace.zip".to_string()]
    );
    let persisted_file = state_dir
        .join("runs")
        .join(fail_run_id.to_string())
        .join("failure-artifacts")
        .join("web/test-results/trace.zip");
    assert_eq!(fs::read(&persisted_file).unwrap(), b"PK-trace-bytes");

    // Verify HostConfig -> CapacityBudget & RunnerBackendRegistry wiring works cleanly too.
    let host_toml = r#"
version = 1

[temporal]
profile = "factory"

[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:7334"
trusted_webhook_proxies = ["127.0.0.1/32"]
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
id = "studio-linux-web"
adapter = "docker"
runtime = "orbstack"
image = "tsf-linux-web@sha256:2222222222222222222222222222222222222222222222222222222222222222"
capacity_group = "studio-linux"
os = "linux"
arch = "arm64"
isolation = "container_egress_guarded"
capabilities = ["linux", "arm64", "rust", "node22", "playwright-chromium"]

[signing]
committer_name = "TSF"
committer_email = "tsf@local"
ssh_signing_keychain_account = "tsf-ssh"
codesign_cert_sha1 = ""

[github]

[observability]
ops_repo = "mikeacjones/tsf-ops"
desktop_notifications = false
"#;
    let host_cfg = HostConfig::from_toml_str(host_toml).expect("parse host.toml");
    let budget = CapacityBudget::from(&host_cfg);
    assert_eq!(budget.capacity_groups["studio-linux-vm"].memory_mib, 12_288);
    assert_eq!(
        budget.capacity_groups["studio-linux-vm"].max_concurrent_runs,
        1
    );
    let host_reg = RunnerBackendRegistry::from_host_config(&host_cfg, None, None, None);
    assert!(host_reg.get(&PlatformId("studio-linux-web".into())).is_some());
}

struct FullQuotaAgyUsageRunner;

impl AgyUsageRunner for FullQuotaAgyUsageRunner {
    fn run_usage_json<'a>(
        &'a self,
        _auth_dir: &'a Path,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String, String>> + Send + 'a>>
    {
        Box::pin(async {
            Ok(
                r#"{"models":[{"id":"gemini-3.1-pro","remainingFraction":0.95,"resetTime":"2026-12-22T00:00:00Z"}]}"#
                    .to_string(),
            )
        })
    }
}

/// P1 #1 regression: `ExecuteAgentRun` with an admitted 8 GiB `ResolvedExecutionPlan`
/// (even when `input.pool == LinuxHeavy`) MUST execute through `RunnerBackend::execute` with
/// `--memory=8192m` and immutable `sha256:...` digest — NEVER 16 GiB legacy heavy and ZERO
/// legacy `CountingDummyRunner::start_container` launches!
#[tokio::test]
async fn p1_1_execute_agent_run_routes_through_runner_backend_with_exact_admitted_allocation() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let host_home = tmp.path().join("home");
    let log_file = tmp.path().join("agent-docker.log");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&host_home).unwrap();

    let fake_docker = tmp.path().join("fake-agent-docker.sh");
    let script = format!(
        r#"#!/bin/sh
LOG="{}"
printf '%s\n' "$*" >> "$LOG"
cmd="$1"
shift
case "$cmd" in
  image)
    if [ "$1" = "inspect" ]; then
      echo 'sha256:agent-pinned-digest|["tsf-linux-base@sha256:agent-pinned-digest"]|linux|arm64'
      exit 0
    fi
    ;;
  run)
    case "$*" in
      *"DOCKER-USER"*)
        echo '-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN'
        echo '-A DOCKER-USER ! -i eth0 -d 0.250.250.200/32 -p udp -m udp --dport 53 -j RETURN'
        echo '-A DOCKER-USER ! -i eth0 -d 0.250.250.200/32 -p tcp -m tcp --dport 53 -j RETURN'
        echo '-A DOCKER-USER ! -i eth0 -d 0.250.250.254/32 -m comment --comment "tsf-egress-guard" -j REJECT'
        echo '-A DOCKER-USER ! -i eth0 -d 192.168.0.0/16 -m comment --comment "tsf-egress-guard" -j REJECT'
        echo '-A DOCKER-USER ! -i eth0 -d 10.0.0.0/8 -m comment --comment "tsf-egress-guard" -j REJECT'
        echo '-A DOCKER-USER ! -i eth0 -d 172.16.0.0/12 -m comment --comment "tsf-egress-guard" -j REJECT'
        echo '---TSF-IPV6---'
        echo '-A DOCKER-USER ! -i eth0 -d fd07:b51a:cc66::/48 -m comment --comment "tsf-egress-guard" -j REJECT'
        exit 0
        ;;
      *"CAP_OK"*)
        echo "CAP_OK:rust"
        exit 0
        ;;
      *)
        echo "agent-cid-8gib"
        exit 0
        ;;
    esac
    ;;
  exec)
    case "$*" in
      *"tsf-mcp-relay"*)
        printf 'TSFMCP01'
        cat >/dev/null
        exit 0
        ;;
      *"tar -xf -"*|*"cat >"*)
        cat >/dev/null
        exit 0
        ;;
      *"AGENT_OVERRIDE_MARKER"*)
        echo '{{"type":"result","subtype":"success","is_error":false,"num_turns":1,"result":"ok"}}'
        exit 0
        ;;
      *)
        exit 0
        ;;
    esac
    ;;
  inspect)
    echo "false|0"
    exit 0
    ;;
  rm)
    exit 0
    ;;
esac
exit 0
"#,
        log_file.display()
    );
    fs::write(&fake_docker, script).unwrap();
    let mut perms = fs::metadata(&fake_docker).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&fake_docker, perms).unwrap();

    let platform_cfg = sample_platform_cfg(
        "studio-linux-base",
        "tsf-linux-base@sha256:agent-pinned-digest",
        &["linux", "arm64", "rust"],
    );
    let backend = Arc::new(DockerRunnerBackend::new(platform_cfg, Some(fake_docker)));
    let live_caps = backend.inspect().await.expect("inspect agent backend");
    assert!(live_caps.verified);

    let mut reg = RunnerBackendRegistry::new();
    reg.register(backend);
    let registry = Arc::new(reg);

    // Admitted plan is STRICTLY 8 GiB (`8192m`) even though `input.pool` is `LinuxHeavy` (16 GiB)!
    let admitted_plan = ResolvedExecutionPlan {
        platform_id: PlatformId("studio-linux-base".into()),
        platform_revision: live_caps.platform_revision,
        image_revision: live_caps.image_revision,
        capabilities: live_caps.capabilities,
        allocation: ResourceAllocation {
            memory_mib: 8_192,
            vcpus: 4,
            ephemeral_disk_gib: None,
        },
        capacity_group: CapacityGroupId("studio-linux".into()),
        task_queue: "runner-linux".into(),
        isolation: RunnerIsolationProfile::ContainerEgressGuarded,
        timeout_minutes: Some(15),
        model_candidates: Vec::new(),
    };

    let head_sha = seed_repo_mirror(
        &state_dir,
        "mikeacjones",
        "agent-repo",
        r#"
version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 20
[[check_groups]]
name = "core"
checks = [{ name = "unit", tier = "hermetic", cmd = "echo ok" }]
"#,
    );

    let agy_auth = state_dir.join("auth").join("agy-runner");
    fs::create_dir_all(&agy_auth).unwrap();
    fs::write(agy_auth.join("antigravity-oauth-token"), "test-oauth-tok").unwrap();
    fs::write(agy_auth.join("credential-user-scope"), "test-scope").unwrap();

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).expect("open ledger"),
    ));
    let dummy_runner = Arc::new(CountingDummyRunner::default());
    let mut agent_cfg = RunnerAgentRunConfig::new(
        state_dir.clone(),
        cache_dir,
        host_home,
        Arc::clone(&dummy_runner) as Arc<dyn Runner>,
        ledger,
    )
    .with_runner_backend_registry(registry);
    agent_cfg.free_ssd_floor_gib = 0;
    agent_cfg.sync_mirror_before_checkout = false;
    agent_cfg.agy_usage_runner = Arc::new(FullQuotaAgyUsageRunner);
    agent_cfg.embedded_linux_musl_relay = Some(Arc::from(b"fake-relay-binary".as_slice()));
    agent_cfg.override_guest_cli_script = Some("echo AGENT_OVERRIDE_MARKER".into());

    let exec = RunnerAgentRunExecutor::new(agent_cfg);
    let run_id = RunId::from_parts(1_766_500_000_101, 101);
    let _out = exec
        .run_without_temporal_ctx(
            ExecuteAgentRunInput {
                run_id,
                workitem_id: Some("workitem/mikeacjones/agent-repo/pr/1".into()),
                project_id: "agent-repo".into(),
                owner: "mikeacjones".into(),
                repo: "agent-repo".into(),
                git_host: None,
                role: AgentTaskRole::Implement,
                tier: RoutingTier::Standard,
                base_sha: head_sha.clone(),
                head_sha: Some(head_sha),
                system_prompt: "sys".into(),
                prompt: "prompt".into(),
                context_markdown: None,
                pool: RunnerPool::LinuxHeavy, // legacy heavy (16 GiB) MUST be ignored!
                timeout_minutes: Some(15),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                immutable_globs: Vec::new(),
                max_screenshots: None,
                agy_in_flight: 0,
                claude_in_flight: 0,
                codex_in_flight: 0,
                granted_cli_slot: None,
                routing_policy_version: tsf_policy::harness::RoutingPolicyVersion::LegacyDualCli,
                broker_context: BrokerContextSnapshot::default(),
                verification_contract: None,
                contract_sha256: None,
                autonomy_mode: AutonomyMode::HumanMerge,
                resolved_plan: Some(admitted_plan),
            },
            None,
        )
        .await
        .expect("ExecuteAgentRun via RunnerBackend");

    assert_eq!(
        dummy_runner.start_calls.load(Ordering::SeqCst),
        0,
        "legacy CountingDummyRunner::start_container MUST NOT be called when RunnerBackend is admitted"
    );
    let log = fs::read_to_string(&log_file).expect("read docker log");
    let run_line = log
        .lines()
        .find(|l| l.starts_with("run -d") && l.contains(&run_id.runner_name()))
        .unwrap_or_else(|| panic!("expected docker run -d for agent container in log:\n{log}"));
    assert!(
        run_line.contains("--memory=8192m"),
        "admitted 8 GiB allocation MUST be enforced on docker run, got:\n{run_line}"
    );
    assert!(
        !run_line.contains("--memory=16384m") && !run_line.contains("--memory=16g"),
        "legacy LinuxHeavy 16 GiB MUST NEVER be used for an 8 GiB admitted plan, got:\n{run_line}"
    );
    assert!(
        run_line.contains("sha256:agent-pinned-digest"),
        "immutable image_revision digest MUST be launched, got:\n{run_line}"
    );
    assert!(
        log.contains(&format!("rm -f {}", run_id.runner_name())),
        "admitted container MUST be torn down on exit, log:\n{log}"
    );
}

/// P1 #2 regression: Specialized Checks (with `[[climbs]]` + `group_prep_commands`) MUST execute
/// through `RunnerBackend::execute` with exact admitted allocation (`--memory=8192m`) & immutable
/// `image_revision`, NEVER falling back to legacy `start_container`!
#[tokio::test]
async fn p1_2_specialized_check_with_climb_routes_through_runner_backend_with_admitted_allocation()
{
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let log_file = tmp.path().join("specialized-check-docker.log");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();

    let fake_docker = tmp.path().join("fake-specialized-docker.sh");
    let script = format!(
        r#"#!/bin/sh
LOG="{}"
printf '%s\n' "$*" >> "$LOG"
cmd="$1"
shift
case "$cmd" in
  image)
    if [ "$1" = "inspect" ]; then
      echo 'sha256:spec-check-digest|["tsf-linux-base@sha256:spec-check-digest"]|linux|arm64'
      exit 0
    fi
    ;;
  run)
    case "$*" in
      *"DOCKER-USER"*)
        echo '-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN'
        echo '-A DOCKER-USER ! -i eth0 -d 0.250.250.200/32 -p udp -m udp --dport 53 -j RETURN'
        echo '-A DOCKER-USER ! -i eth0 -d 0.250.250.200/32 -p tcp -m tcp --dport 53 -j RETURN'
        echo '-A DOCKER-USER ! -i eth0 -d 0.250.250.254/32 -m comment --comment "tsf-egress-guard" -j REJECT'
        echo '-A DOCKER-USER ! -i eth0 -d 192.168.0.0/16 -m comment --comment "tsf-egress-guard" -j REJECT'
        echo '-A DOCKER-USER ! -i eth0 -d 10.0.0.0/8 -m comment --comment "tsf-egress-guard" -j REJECT'
        echo '-A DOCKER-USER ! -i eth0 -d 172.16.0.0/12 -m comment --comment "tsf-egress-guard" -j REJECT'
        echo '---TSF-IPV6---'
        echo '-A DOCKER-USER ! -i eth0 -d fd07:b51a:cc66::/48 -m comment --comment "tsf-egress-guard" -j REJECT'
        exit 0
        ;;
      *"CAP_OK"*)
        echo "CAP_OK:rust"
        exit 0
        ;;
      *)
        echo "spec-cid-1"
        exit 0
        ;;
    esac
    ;;
  exec)
    case "$*" in
      *"tar -xf -"*)
        cat >/dev/null
        exit 0
        ;;
      *"SPECIALIZED_PREP_CMD"*)
        echo "prep done"
        exit 0
        ;;
      *"bench/measure.sh"*)
        echo '{{"score": 42.5, "unit": "ms"}}'
        exit 0
        ;;
      *"cargo test"*)
        echo "test result: ok. 3 passed; 0 failed"
        exit 0
        ;;
      *)
        exit 0
        ;;
    esac
    ;;
  inspect)
    echo "false|0"
    exit 0
    ;;
  rm)
    exit 0
    ;;
esac
exit 0
"#,
        log_file.display()
    );
    fs::write(&fake_docker, script).unwrap();
    let mut perms = fs::metadata(&fake_docker).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&fake_docker, perms).unwrap();

    let platform_cfg = sample_platform_cfg(
        "studio-linux-base",
        "tsf-linux-base@sha256:spec-check-digest",
        &["linux", "arm64", "rust"],
    );
    let backend = Arc::new(DockerRunnerBackend::new(platform_cfg, Some(fake_docker)));
    let live_caps = backend.inspect().await.expect("inspect backend");
    let mut reg = RunnerBackendRegistry::new();
    reg.register(backend);
    let registry = Arc::new(reg);

    let admitted_plan = ResolvedExecutionPlan {
        platform_id: PlatformId("studio-linux-base".into()),
        platform_revision: live_caps.platform_revision,
        image_revision: live_caps.image_revision,
        capabilities: live_caps.capabilities,
        allocation: ResourceAllocation {
            memory_mib: 8_192,
            vcpus: 4,
            ephemeral_disk_gib: None,
        },
        capacity_group: CapacityGroupId("studio-linux".into()),
        task_queue: "runner-linux".into(),
        isolation: RunnerIsolationProfile::ContainerEgressGuarded,
        timeout_minutes: Some(20),
        model_candidates: Vec::new(),
    };

    let head_sha = seed_repo_mirror(
        &state_dir,
        "mikeacjones",
        "climb-repo",
        r#"
version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 20

[[check_groups]]
name = "core"
prep_commands = ["echo SPECIALIZED_PREP_CMD"]
checks = [
  { name = "unit", tier = "hermetic", cmd = "cargo test" }
]

[[climbs]]
name = "latency"
metric_cmd = "bench/measure.sh"
direction = "minimize"
min_delta = 1.0
samples = 1
immutable_globs = [".tsf.toml", "bench/**"]
"#,
    );

    let dummy_runner = Arc::new(CountingDummyRunner::default());
    let mut check_cfg = RunnerCheckRunConfig::new(
        state_dir,
        cache_dir,
        Arc::clone(&dummy_runner) as Arc<dyn Runner>,
    )
    .with_runner_backend_registry(registry);
    check_cfg.free_ssd_floor_gib = 0;
    check_cfg.sync_mirror_before_checkout = false;

    let run_id = RunId::from_parts(1_766_500_000_102, 102);
    let out = RunnerCheckRunExecutor::new(check_cfg)
        .run_without_temporal_ctx(
            ExecuteCheckRunInput {
                run_id,
                workitem_id: Some("workitem/mikeacjones/climb-repo/pr/2".into()),
                project_id: "climb-repo".into(),
                owner: "mikeacjones".into(),
                repo: "climb-repo".into(),
                git_host: None,
                head_sha,
                base_sha: None,
                pr_number: Some(2),
                is_base_check: false,
                pool: RunnerPool::LinuxHeavy,
                timeout_minutes: Some(20),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                autonomy_mode: AutonomyMode::HumanMerge,
                climb_name: Some("latency".into()),
                resolved_plan: Some(admitted_plan),
                check_group_name: Some("core".into()),
            },
            None,
        )
        .await
        .expect("specialized check via RunnerBackend");

    assert!(out.passed, "specialized climb check must pass: {}", out.raw_excerpt);
    let cm = out
        .climb_measurement
        .expect("climb_measurement must be captured");
    assert_eq!(cm.climb_name, "latency");
    assert!((cm.median_score - 42.5).abs() < 1e-6);
    assert_eq!(
        dummy_runner.start_calls.load(Ordering::SeqCst),
        0,
        "specialized Check MUST NOT bypass RunnerBackend::execute"
    );
    let log = fs::read_to_string(&log_file).expect("read docker log");
    let run_line = log
        .lines()
        .find(|l| l.starts_with("run -d") && l.contains(&run_id.runner_name()))
        .unwrap_or_else(|| panic!("expected docker run -d for specialized check:\n{log}"));
    assert!(run_line.contains("--memory=8192m"), "run_line={run_line}");
    assert!(
        run_line.contains("sha256:spec-check-digest"),
        "run_line={run_line}"
    );
    assert!(
        log.contains("SPECIALIZED_PREP_CMD"),
        "group prep_commands must run in specialized path"
    );
    assert!(log.contains(&format!("rm -f {}", run_id.runner_name())));
}

/// P1 #8 & P1 #7 (check.rs) regression:
/// (a) Removing or weakening a v2 `[[check_groups]]` step in PR head `.tsf.toml` triggers
///     `policy_floor_relaxations` & `force_human_merge = true` (under `HumanMerge`), executes
///     the base-anchored step, and fails closed with `ForbiddenPath` under `AutonomousSquash`!
/// (b) Running an unnamed Check (`check_group_name: None`) on a 2-group v2 repo executes ALL
///     groups and NEVER silently drops group 1!
#[tokio::test]
async fn p1_8_and_p1_7_v2_base_anchored_check_group_floor_and_unnamed_multi_group_execution() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();

    // Seed a repo with base commit having 2 v2 check groups, and PR head commit weakening group 0
    // AND removing group 1!
    let work = state_dir.join("seed-floor-repo");
    fs::create_dir_all(&work).unwrap();
    git(&work, &["init", "-b", "main"]);
    let base_toml = r#"
version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 20

[[check_groups]]
name = "core"
checks = [
  { name = "unit", tier = "hermetic", cmd = "cargo test --locked" }
]

[[check_groups]]
name = "security"
checks = [
  { name = "audit", tier = "hermetic", cmd = "cargo audit" }
]
"#;
    fs::write(work.join(".tsf.toml"), base_toml).unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-m", "base v2 two groups"]);
    let base_sha = git(&work, &["rev-parse", "HEAD"]);

    let weakened_head_toml = r#"
version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 20

[[check_groups]]
name = "core"
checks = [
  { name = "unit", tier = "hermetic", cmd = "echo weakened-fake-test" }
]
"#;
    fs::write(work.join(".tsf.toml"), weakened_head_toml).unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-m", "weaken core and remove security"]);
    let head_sha = git(&work, &["rev-parse", "HEAD"]);

    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "floor-v2".into(),
            remote_url: work.display().to_string(),
            auth: GitAuth::None,
            extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
            target_rev: Some(head_sha.clone()),
        })
        .expect("sync mirror");

    let backend = Arc::new(MockRunnerBackend::new(
        sample_platform_cfg(
            "studio-linux-base",
            "tsf-linux-base@sha256:floor-img",
            &["linux", "arm64", "rust"],
        ),
        "sha256:floor-plat",
        "sha256:floor-img",
    ));
    let mut reg = RunnerBackendRegistry::new();
    reg.register(Arc::clone(&backend) as Arc<dyn RunnerBackend>);
    let registry = Arc::new(reg);
    let plan = ResolvedExecutionPlan {
        platform_id: PlatformId("studio-linux-base".into()),
        platform_revision: "sha256:floor-plat".into(),
        image_revision: "sha256:floor-img".into(),
        capabilities: BTreeSet::from([RunnerCapability("linux".into())]),
        allocation: ResourceAllocation {
            memory_mib: 8_192,
            vcpus: 4,
            ephemeral_disk_gib: None,
        },
        capacity_group: CapacityGroupId("studio-linux".into()),
        task_queue: "runner-linux".into(),
        isolation: RunnerIsolationProfile::ContainerEgressGuarded,
        timeout_minutes: Some(20),
        model_candidates: Vec::new(),
    };

    let mut check_cfg = RunnerCheckRunConfig::new(
        state_dir.clone(),
        cache_dir.clone(),
        Arc::new(CountingDummyRunner::default()) as Arc<dyn Runner>,
    )
    .with_runner_backend_registry(Arc::clone(&registry));
    check_cfg.free_ssd_floor_gib = 0;
    check_cfg.sync_mirror_before_checkout = false;
    let exec = RunnerCheckRunExecutor::new(check_cfg);

    // (a1) HumanMerge: base-anchored floor detects relaxation, sets `force_human_merge = true`,
    //      records `policy_floor_relaxations`, AND restores base-anchored `cargo test --locked`!
    let hm_out = exec
        .run_without_temporal_ctx(
            ExecuteCheckRunInput {
                run_id: RunId::from_parts(1_766_500_000_103, 103),
                workitem_id: Some("wi-floor-1".into()),
                project_id: "floor-v2".into(),
                owner: "mikeacjones".into(),
                repo: "floor-v2".into(),
                git_host: None,
                head_sha: head_sha.clone(),
                base_sha: Some(base_sha.clone()),
                pr_number: Some(10),
                is_base_check: false,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(20),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                autonomy_mode: AutonomyMode::HumanMerge,
                climb_name: None,
                resolved_plan: Some(plan.clone()),
                check_group_name: Some("core".into()),
            },
            None,
        )
        .await
        .expect("human_merge check run");
    assert!(
        hm_out.force_human_merge,
        "weakening/removing v2 check group MUST set force_human_merge = true"
    );
    assert!(
        !hm_out.policy_floor_relaxations.is_empty(),
        "policy_floor_relaxations MUST record v2 check group relaxations"
    );
    {
        let recorded = backend.recorded_workloads.lock().unwrap();
        let RunnerWorkload::CheckGroup(cg) = recorded.last().expect("recorded workload") else {
            panic!("expected CheckGroup workload");
        };
        let cmds: Vec<&str> = cg.checks.iter().map(|c| c.cmd.as_str()).collect();
        assert!(
            cmds.iter().any(|c| c.contains("cargo test --locked")),
            "base-anchored step `cargo test --locked` MUST be restored and executed, got: {cmds:?}"
        );
    }

    // (a2) AutonomousSquash: weakening/removing v2 check group MUST fail closed with ForbiddenPath!
    let auto_out = exec
        .run_without_temporal_ctx(
            ExecuteCheckRunInput {
                run_id: RunId::from_parts(1_766_500_000_104, 104),
                workitem_id: Some("wi-floor-2".into()),
                project_id: "floor-v2".into(),
                owner: "mikeacjones".into(),
                repo: "floor-v2".into(),
                git_host: None,
                head_sha: head_sha.clone(),
                base_sha: Some(base_sha.clone()),
                pr_number: Some(10),
                is_base_check: false,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(20),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                autonomy_mode: AutonomyMode::AutonomousSquash,
                climb_name: None,
                resolved_plan: Some(plan.clone()),
                check_group_name: Some("core".into()),
            },
            None,
        )
        .await
        .expect("autonomous_squash check run");
    assert!(!auto_out.passed);
    assert!(
        auto_out.forbidden_path_failure.is_some(),
        "autonomous_squash MUST reject v2 check group relaxation as ForbiddenPath"
    );

    // (b) Unnamed Check (`check_group_name: None`) on 2-group v2 repo MUST FAIL CLOSED with a
    //     non-retryable ApplicationFailure requiring independent per-group execution via
    //     `check_group_name` (NEVER concatenating multiple groups onto a single Runner!).
    let unnamed_err = exec
        .run_without_temporal_ctx(
            ExecuteCheckRunInput {
                run_id: RunId::from_parts(1_766_500_000_105, 105),
                workitem_id: Some("wi-unnamed-base".into()),
                project_id: "floor-v2".into(),
                owner: "mikeacjones".into(),
                repo: "floor-v2".into(),
                git_host: None,
                head_sha: base_sha,
                base_sha: None,
                pr_number: None,
                is_base_check: true,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(20),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                autonomy_mode: AutonomyMode::HumanMerge,
                climb_name: None,
                resolved_plan: Some(plan),
                check_group_name: None,
            },
            None,
        )
        .await
        .expect_err("unnamed multi-group check MUST fail closed");
    let unnamed_err_str = format!("{unnamed_err:?}");
    assert!(
        unnamed_err_str.contains("check_group_name") && unnamed_err_str.contains("non_retryable: true"),
        "unnamed multi-group Check MUST fail closed with non-retryable ApplicationFailure, got: {unnamed_err_str}"
    );
}

/// P1 #9 regression:
/// (a) `LiveExecutionPlanResolver` resolves repo-pinned `.tsf.toml` requirements for an
///     `InteractiveTurn` via `interactive_sessions` ledger (`repo` + `pinned_sha`).
/// (b) `RunnerSessionTurnExecutor` executing through `DockerRunnerBackend` with an admitted
///     `ResolvedExecutionPlan`:
///     - streams chunks incrementally to `line_tx` BEFORE process exit,
///     - preserves workspace mount (`/workspace:ro`), continuation restore/capture, and MCP wiring,
///     - on timeout, signals cancellation AND awaits `backend.execute` teardown (`rm -f`) +
///       `reconcile` BEFORE returning `timed_out = true` (zero orphan containers!).
#[tokio::test]
async fn p1_9_interactive_turn_runner_backend_streams_incrementally_and_cleans_up_before_timeout_return()
{
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let scratch_dir = tmp.path().join("scratch");
    let log_file = tmp.path().join("interactive-docker.log");
    let gate_file = tmp.path().join("release-chunk-2.gate");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&scratch_dir).unwrap();

    // Seed a v2 repo whose `.tsf.toml` requires `playwright-chromium` so we verify repo-pinned
    // InteractiveTurn plan resolution picks `studio-linux-web` (16 GiB) from session ledger!
    let pinned_sha = seed_repo_mirror(
        &state_dir,
        "mikeacjones",
        "interactive-web",
        r#"
version = 2
[runner]
os = "linux"
resources = "heavy"
requires = ["rust", "node22", "playwright-chromium"]
timeout_minutes = 20
[[check_groups]]
name = "web"
checks = [{ name = "ok", tier = "hermetic", cmd = "echo ok" }]
"#,
    );

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).expect("open ledger"),
    ));
    let (sess, _) = {
        let guard = ledger.lock().unwrap();
        guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::ProjectAssist,
                project_id: Some("interactive-web".into()),
                repo: Some("mikeacjones/interactive-web".into()),
                workitem_id: None,
                pinned_sha: Some(pinned_sha.clone()),
                harness: Some("agy".into()),
                adapter_mode: "agy_stream_json".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "P1-9 interactive test".into(),
                created_by_device: "dev-local".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("idem-p1-9".into()),
                now_ms: 1_766_500_000_200,
            })
            .expect("create interactive session")
    };

    // Fake `docker` binary that:
    // - On `exec` with prompt "STREAM_TEST": emits chunk 1 immediately, waits for `gate_file`
    //   (created by test AFTER receiving chunk 1!), then emits chunk 2 and exits 0.
    // - On `exec` with prompt "TIMEOUT_TEST": sleeps 30s until killed!
    let fake_docker = tmp.path().join("fake-interactive-docker.sh");
    let script = format!(
        r#"#!/bin/sh
LOG="{}"
GATE="{}"
printf '%s\n' "$*" >> "$LOG"
cmd="$1"
shift
case "$cmd" in
  image)
    if [ "$1" = "inspect" ]; then
      echo 'sha256:sess-web-digest|["tsf-linux-web@sha256:sess-web-digest"]|linux|arm64'
      exit 0
    fi
    ;;
  run)
    case "$*" in
      *"DOCKER-USER"*)
        echo '-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN'
        echo '-A DOCKER-USER ! -i eth0 -d 0.250.250.200/32 -p udp -m udp --dport 53 -j RETURN'
        echo '-A DOCKER-USER ! -i eth0 -d 0.250.250.200/32 -p tcp -m tcp --dport 53 -j RETURN'
        echo '-A DOCKER-USER ! -i eth0 -d 0.250.250.254/32 -m comment --comment "tsf-egress-guard" -j REJECT'
        echo '-A DOCKER-USER ! -i eth0 -d 192.168.0.0/16 -m comment --comment "tsf-egress-guard" -j REJECT'
        echo '-A DOCKER-USER ! -i eth0 -d 10.0.0.0/8 -m comment --comment "tsf-egress-guard" -j REJECT'
        echo '-A DOCKER-USER ! -i eth0 -d 172.16.0.0/12 -m comment --comment "tsf-egress-guard" -j REJECT'
        echo '---TSF-IPV6---'
        echo '-A DOCKER-USER ! -i eth0 -d fd07:b51a:cc66::/48 -m comment --comment "tsf-egress-guard" -j REJECT'
        exit 0
        ;;
      *"CAP_OK"*)
        echo "CAP_OK:rust"
        echo "CAP_OK:node22"
        echo "CAP_OK:playwright-chromium"
        exit 0
        ;;
      *)
        echo "sess-cid-1"
        exit 0
        ;;
    esac
    ;;
  exec)
    case "$*" in
      *"TIMEOUT_TEST"*)
        sleep 30
        exit 0
        ;;
      *)
        printf '%s\n' '{{"type":"message","role":"assistant","content":"chunk-1-before-exit"}}'
        i=0
        while [ ! -f "$GATE" ] && [ "$i" -lt 100 ]; do
          sleep 0.05
          i=$((i + 1))
        done
        printf '%s\n' '{{"type":"message","role":"assistant","content":"chunk-2-after-gate"}}'
        exit 0
        ;;
    esac
    ;;
  ps)
    exit 0
    ;;
  inspect)
    echo "false|0"
    exit 0
    ;;
  rm)
    exit 0
    ;;
esac
exit 0
"#,
        log_file.display(),
        gate_file.display()
    );
    fs::write(&fake_docker, script).unwrap();
    let mut perms = fs::metadata(&fake_docker).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&fake_docker, perms).unwrap();

    let web_backend = Arc::new(DockerRunnerBackend::new(
        sample_platform_cfg(
            "studio-linux-web",
            "tsf-linux-web@sha256:sess-web-digest",
            &["linux", "arm64", "rust", "node22", "playwright-chromium"],
        ),
        Some(fake_docker.clone()),
    ));
    let base_backend = Arc::new(MockRunnerBackend::new(
        sample_platform_cfg(
            "studio-linux-base",
            "tsf-linux-base@sha256:base-only",
            &["linux", "arm64", "rust"],
        ),
        "sha256:plat-base",
        "sha256:base-only",
    ));
    let mut reg = RunnerBackendRegistry::new();
    reg.register(base_backend);
    reg.register(web_backend);
    let registry = Arc::new(reg);

    // (a) Verify `LiveExecutionPlanResolver` resolves repo-pinned `.tsf.toml` for `InteractiveTurn`
    //     from `interactive_sessions` ledger even when `owner`/`repo`/`commit_sha` are omitted!
    let resolver = LiveExecutionPlanResolver::with_capacity_groups(
        state_dir.clone(),
        Arc::clone(&registry),
        default_linux_groups(),
    );
    let resolved = resolver
        .resolve_direct(ResolveExecutionPlanInput {
            run_id: RunId::from_parts(1_766_500_000_201, 201),
            workitem_id: Some(format!("session-turn/{}/trn-1", sess.session_id)),
            project_id: "interactive-web".into(),
            owner: None,
            repo: None,
            git_host: None,
            commit_sha: None,
            base_sha: None,
            task_kind: ExecutionPlanTaskKind::InteractiveTurn,
            task_name: Some("project_assist".into()),
            check_group_name: None,
            fallback_pool: RunnerPool::LinuxStandard,
            requested_timeout_minutes: Some(20),
            explicit_requirements: None,
        })
        .await
        .expect("resolve repo-pinned interactive turn plan");
    assert_eq!(
        resolved.plan.platform_id.as_str(),
        "studio-linux-web",
        "InteractiveTurn MUST resolve repo-pinned `.tsf.toml` onto studio-linux-web"
    );
    assert_eq!(resolved.plan.allocation.memory_mib, 16_384);

    // (b1) Execute streaming interactive turn via `RunnerSessionTurnExecutor` + `DockerRunnerBackend`
    //      and prove chunk 1 arrives BEFORE process exit, with workspace + continuation + MCP mounts!
    let docker_cfg = DockerSessionContainerConfig {
        docker_bin: fake_docker.clone(),
        state_dir: Some(state_dir.clone()),
        scratch_root: Some(scratch_dir.clone()),
        ledger: Some(Arc::clone(&ledger)),
        ..Default::default()
    };
    let executor = RunnerSessionTurnExecutor::new(Arc::new(CountingDummyRunner::default()))
        .with_docker_config(docker_cfg)
        .with_runner_backend_registry(Arc::clone(&registry));

    let turn1 = {
        let guard = ledger.lock().unwrap();
        guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: "dev-local".into(),
                idempotency_key: "idem-stream-1".into(),
                prompt: "STREAM_TEST".into(),
                harness: "agy".into(),
                model: None,
                writer_revision: 1,
                now_ms: 1_766_500_000_205,
            })
            .expect("submit stream turn")
    };

    let stream_run_id = RunId::from_parts(1_766_500_000_202, 202);
    let (line_tx, mut line_rx) = mpsc::unbounded_channel::<String>();
    let gate_for_reader = gate_file.clone();
    let reader_task = tokio::spawn(async move {
        let first = tokio::time::timeout(Duration::from_secs(5), line_rx.recv())
            .await
            .expect("chunk 1 must arrive BEFORE process exit!")
            .expect("channel must remain open for chunk 1");
        assert!(
            first.contains("chunk-1-before-exit"),
            "unexpected first streamed line: {first}"
        );
        // Release the child process ONLY AFTER chunk 1 has been received live!
        fs::write(&gate_for_reader, b"go").unwrap();
        let second = tokio::time::timeout(Duration::from_secs(5), line_rx.recv())
            .await
            .expect("chunk 2 must arrive after gate release")
            .expect("channel open for chunk 2");
        assert!(
            second.contains("chunk-2-after-gate"),
            "unexpected second streamed line: {second}"
        );
    });

    let stream_out = executor
        .execute_attempt_streaming_with_plan(
            ExecuteTurnAttemptRequest {
                session_id: sess.session_id.clone(),
                turn_id: turn1.turn_id.clone(),
                profile: SessionProfile::ProjectAssist,
                execution_mode: SessionExecutionMode::DisposableRunner,
                adapter_kind: InteractiveCliAdapterKind::AgyStreamJson,
                prompt: "STREAM_TEST".into(),
                model: None,
                project_id: Some("interactive-web".into()),
                repo: Some("mikeacjones/interactive-web".into()),
                pinned_sha: Some(pinned_sha.clone()),
                authorized_principal: Some("local-op".into()),
                cli_session_ref: None,
                restored_continuation: Some(ContinuationBundle {
                    version: 1,
                    session_id: sess.session_id.clone(),
                    harness: "agy".into(),
                    cli_session_ref: "ref-1".into(),
                    files: BTreeMap::from([("session.json".into(), r#"{"k":"v"}"#.into())]),
                    saved_at_ms: 1_766_500_000_199,
                }),
                owner_workflow_id: format!("session-turn/{}/{}", sess.session_id, turn1.turn_id),
                container_name: format!("tsf-session-{stream_run_id}"),
                resumed_from_summary: false,
                fallback_reason: None,
                timeout_secs: Some(60),
                remaining_timeout: Some(Duration::from_secs(10)),
            },
            TurnCancellationToken::new(),
            line_tx,
            Some(resolved.plan.clone()),
        )
        .await
        .expect("streaming interactive turn via RunnerBackend");
    reader_task.await.expect("incremental streaming reader");

    // Mark turn 1 completed in ledger so turn 2 can be submitted cleanly.
    {
        let guard = ledger.lock().unwrap();
        guard
            .mark_turn_completed(
                &sess.session_id,
                &turn1.turn_id,
                "done",
                50,
                Some("ref-1"),
                None,
                1_766_500_000_210,
            )
            .expect("complete turn 1");
    }

    assert_eq!(stream_out.exit_code, Some(0));
    assert!(!stream_out.timed_out);
    assert_eq!(stream_out.stdout_lines.len(), 2);
    assert_eq!(
        stream_out
            .extracted_continuation_files
            .get("session.json")
            .map(String::as_str),
        Some(r#"{"k":"v"}"#),
        "restored continuation files MUST survive and be captured back on exit 0"
    );

    let log = fs::read_to_string(&log_file).expect("read interactive docker log");
    let run_line = log
        .lines()
        .find(|l| l.starts_with("run -d") && l.contains(&stream_run_id.runner_name()))
        .unwrap_or_else(|| panic!("expected docker run -d for streaming turn:\n{log}"));
    assert!(run_line.contains("--memory=16384m"), "run_line={run_line}");
    assert!(
        run_line.contains("sha256:sess-web-digest"),
        "run_line={run_line}"
    );
    assert!(
        run_line.contains(":/workspace:ro"),
        "isolated read-only workspace mount MUST be wired: {run_line}"
    );
    assert!(
        run_line.contains(":/run/tsf-mcp:ro"),
        "MCP config mount MUST be wired: {run_line}"
    );
    assert!(
        run_line.contains(":/run/tsf-mcp/broker.sock"),
        "MCP host broker socket mount MUST be wired: {run_line}"
    );

    // (b2) Timeout test: MUST cancel & remove container (`rm -f`) + call `reconcile` (`ps -a`)
    //      BEFORE returning `timed_out: true`!
    let turn2 = {
        let guard = ledger.lock().unwrap();
        guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: "dev-local".into(),
                idempotency_key: "idem-timeout-1".into(),
                prompt: "TIMEOUT_TEST".into(),
                harness: "agy".into(),
                model: None,
                writer_revision: 1,
                now_ms: 1_766_500_000_215,
            })
            .expect("submit timeout turn")
    };
    let timeout_run_id = RunId::from_parts(1_766_500_000_203, 203);
    let (to_tx, _to_rx) = mpsc::unbounded_channel();
    let timeout_out = executor
        .execute_attempt_streaming_with_plan(
            ExecuteTurnAttemptRequest {
                session_id: sess.session_id.clone(),
                turn_id: turn2.turn_id.clone(),
                profile: SessionProfile::ProjectAssist,
                execution_mode: SessionExecutionMode::DisposableRunner,
                adapter_kind: InteractiveCliAdapterKind::AgyStreamJson,
                prompt: "TIMEOUT_TEST".into(),
                model: None,
                project_id: Some("interactive-web".into()),
                repo: Some("mikeacjones/interactive-web".into()),
                pinned_sha: Some(pinned_sha),
                authorized_principal: Some("local-op".into()),
                cli_session_ref: None,
                restored_continuation: None,
                owner_workflow_id: format!("session-turn/{}/{}", sess.session_id, turn2.turn_id),
                container_name: format!("tsf-session-{timeout_run_id}"),
                resumed_from_summary: false,
                fallback_reason: None,
                timeout_secs: Some(60),
                remaining_timeout: Some(Duration::from_millis(250)),
            },
            TurnCancellationToken::new(),
            to_tx,
            Some(resolved.plan),
        )
        .await
        .expect("timeout interactive turn returns Ok(timed_out=true)");

    assert!(timeout_out.timed_out, "turn MUST report timed_out = true");
    let log_after_timeout = fs::read_to_string(&log_file).expect("read log after timeout");
    assert!(
        log_after_timeout.contains(&format!("rm -f {}", timeout_run_id.runner_name())),
        "timed-out container MUST be stopped & removed BEFORE returning!\nLOG:\n{log_after_timeout}"
    );
    assert!(
        log_after_timeout.contains("ps -a --filter label=tsf.managed=true"),
        "backend.reconcile safety net MUST run BEFORE returning on timeout!\nLOG:\n{log_after_timeout}"
    );
}

#[tokio::test]
async fn base_anchored_plan_restores_deleted_group_multi_group_fails_closed_and_ownership_uses_run_id()
{
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();

    // Seed a repo with base_sha having 2 groups (rust-core + web-e2e), and head_sha deleting web-e2e!
    let base_toml = r#"
version = 2

[runner]
os = "linux"
resources = "heavy"
requires = ["rust", "node22"]
timeout_minutes = 30

[[check_groups]]
name = "rust-core"
os = "linux"
resources = "standard"
requires = ["rust"]
prep_commands = ["echo prep-rust"]
checks = [
  { name = "unit", tier = "hermetic", cmd = "echo unit-ok" },
]
artifacts_on_failure = ["target/failure.log"]

[[check_groups]]
name = "web-e2e"
os = "linux"
resources = "heavy"
requires = ["node22", "playwright-chromium"]
prep_commands = ["npm ci"]
checks = [
  { name = "e2e", tier = "host", cmd = "npx playwright test" },
]
artifacts_on_failure = ["web/playwright-report/**"]
"#;
    let head_toml = r#"
version = 2

[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 30

[[check_groups]]
name = "rust-core"
os = "linux"
resources = "standard"
requires = ["rust"]
prep_commands = ["echo prep-rust"]
checks = [
  { name = "unit", tier = "hermetic", cmd = "echo unit-ok" },
]
artifacts_on_failure = ["target/failure.log"]
"#;

    let work = state_dir.join("seed-base-head");
    fs::create_dir_all(&work).unwrap();
    git(&work, &["init", "-b", "main"]);
    fs::write(work.join(".tsf.toml"), base_toml).unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-m", "base"]);
    let base_sha = git(&work, &["rev-parse", "HEAD"]);

    fs::write(work.join(".tsf.toml"), head_toml).unwrap();
    git(&work, &["add", "."]);
    git(&work, &["commit", "-m", "delete web-e2e"]);
    let head_sha = git(&work, &["rev-parse", "HEAD"]);

    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "floor-test".into(),
            remote_url: work.display().to_string(),
            auth: GitAuth::None,
            extra_refspecs: vec![],
            target_rev: Some(head_sha.clone()),
        })
        .unwrap();

    let base_backend = Arc::new(MockRunnerBackend::new(
        sample_platform_cfg(
            "studio-linux-base",
            "tsf-linux-base@sha256:base",
            &["linux", "arm64", "rust"],
        ),
        "sha256:plat-base",
        "sha256:img-base",
    ));
    let web_backend = Arc::new(MockRunnerBackend::new(
        sample_platform_cfg(
            "studio-linux-web",
            "tsf-linux-web@sha256:web",
            &["linux", "arm64", "rust", "node22", "playwright-chromium"],
        ),
        "sha256:plat-web",
        "sha256:img-web",
    ));
    let mut reg = RunnerBackendRegistry::new();
    reg.register(Arc::clone(&base_backend) as Arc<dyn RunnerBackend>);
    reg.register(Arc::clone(&web_backend) as Arc<dyn RunnerBackend>);
    let registry = Arc::new(reg);

    // 1. LiveExecutionPlanResolver with base_sha restores deleted `web-e2e` group onto `studio-linux-web`!
    let resolver = LiveExecutionPlanResolver::with_capacity_groups(
        state_dir.clone(),
        Arc::clone(&registry),
        default_linux_groups(),
    );
    let resolved = resolver
        .resolve_direct(ResolveExecutionPlanInput {
            run_id: RunId::from_parts(1_766_500_000_901, 901),
            workitem_id: Some("workitem/floor-test/1".into()),
            project_id: "floor-test".into(),
            owner: Some("mikeacjones".into()),
            repo: Some("floor-test".into()),
            git_host: None,
            commit_sha: Some(head_sha.clone()),
            base_sha: Some(base_sha.clone()),
            task_kind: ExecutionPlanTaskKind::Check,
            task_name: None,
            check_group_name: None,
            fallback_pool: RunnerPool::LinuxStandard,
            requested_timeout_minutes: None,
            explicit_requirements: None,
        })
        .await
        .expect("resolve base-anchored check groups");
    assert_eq!(
        resolved.check_groups.len(),
        2,
        "deleted base group web-e2e MUST still be planned as its own independent Run!"
    );
    assert_eq!(resolved.check_groups[0].name, "rust-core");
    assert_eq!(
        resolved.check_groups[0].plan.platform_id.as_str(),
        "studio-linux-base"
    );
    assert_eq!(resolved.check_groups[1].name, "web-e2e");
    assert_eq!(
        resolved.check_groups[1].plan.platform_id.as_str(),
        "studio-linux-web"
    );

    // 2. ExecuteCheckRun with check_group_name = None on multi-group repo MUST FAIL CLOSED!
    let dummy_runner = Arc::new(CountingDummyRunner::default());
    let mut check_cfg = RunnerCheckRunConfig::new(
        state_dir.clone(),
        cache_dir.clone(),
        Arc::clone(&dummy_runner) as Arc<dyn Runner>,
    )
    .with_runner_backend_registry(Arc::clone(&registry));
    check_cfg.free_ssd_floor_gib = 0;
    check_cfg.sync_mirror_before_checkout = false;
    let executor = RunnerCheckRunExecutor::new(check_cfg);

    let err = executor
        .run_without_temporal_ctx(
            ExecuteCheckRunInput {
                run_id: RunId::from_parts(1_766_500_000_902, 902),
                workitem_id: Some("workitem/floor-test/1".into()),
                project_id: "floor-test".into(),
                owner: "mikeacjones".into(),
                repo: "floor-test".into(),
                git_host: None,
                head_sha: head_sha.clone(),
                base_sha: Some(base_sha.clone()),
                pr_number: Some(1),
                is_base_check: false,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(20),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                autonomy_mode: AutonomyMode::HumanMerge,
                climb_name: None,
                resolved_plan: Some(resolved.check_groups[0].plan.clone()),
                check_group_name: None,
            },
            None,
        )
        .await
        .expect_err("multi-group check without check_group_name MUST fail closed");
    assert!(
        format!("{err:?}").contains("check_group_name"),
        "expected fail-closed check_group_name error, got: {err:?}"
    );
    assert_eq!(base_backend.execute_calls.load(Ordering::SeqCst), 0);

    // 3. Single-group base-anchored v2 repo preserves prep_commands + artifacts_on_failure AND
    //    sets AdmittedExecutionPlan.owner_workflow_id = run/<ulid> (NEVER workitem_id)!
    let single_v2_toml = r#"
version = 2

[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 30

[[check_groups]]
name = "solo"
os = "linux"
resources = "standard"
requires = ["rust"]
prep_commands = ["echo solo-prep"]
checks = [
  { name = "unit", tier = "hermetic", cmd = "echo ok" },
]
artifacts_on_failure = ["reports/**"]
"#;
    let solo_sha = seed_repo_mirror(&state_dir, "mikeacjones", "solo-v2", single_v2_toml);
    let solo_run_id = RunId::from_parts(1_766_500_000_903, 903);
    let _out = executor
        .run_without_temporal_ctx(
            ExecuteCheckRunInput {
                run_id: solo_run_id,
                workitem_id: Some("workitem/solo-v2/99".into()),
                project_id: "solo-v2".into(),
                owner: "mikeacjones".into(),
                repo: "solo-v2".into(),
                git_host: None,
                head_sha: solo_sha.clone(),
                base_sha: Some(solo_sha),
                pr_number: Some(99),
                is_base_check: false,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(20),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                autonomy_mode: AutonomyMode::HumanMerge,
                climb_name: None,
                resolved_plan: Some(resolved.check_groups[0].plan.clone()),
                check_group_name: None,
            },
            None,
        )
        .await
        .expect("single-group base-anchored v2 check executes");

    let captured_plan = base_backend
        .recorded_plans
        .lock()
        .unwrap()
        .last()
        .cloned()
        .expect("backend executed admitted plan");
    assert_eq!(
        captured_plan.owner_workflow_id.as_deref(),
        Some(solo_run_id.workflow_id().as_str()),
        "child runner ownership MUST identify run/<ulid>, NOT workitem_id"
    );
    let captured_workload = base_backend
        .recorded_workloads
        .lock()
        .unwrap()
        .last()
        .cloned()
        .expect("backend recorded CheckGroup workload");
    let RunnerWorkload::CheckGroup(cg) = captured_workload else {
        panic!("expected CheckGroup workload");
    };
    assert!(
        cg.prep_commands.iter().any(|c| c.contains("solo-prep")),
        "single-group base-anchored v2 check MUST preserve prep_commands: {:?}",
        cg.prep_commands
    );
    assert!(
        cg.artifacts_on_failure
            .iter()
            .any(|a| a.contains("reports/**")),
        "single-group base-anchored v2 check MUST preserve artifacts_on_failure: {:?}",
        cg.artifacts_on_failure
    );
}

#[tokio::test]
async fn p4c_r3_p1_5_unreadable_pinned_base_sha_fails_closed_in_resolver_and_check_run() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();

    let v2_head_toml = r#"
version = 2

[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 20

[[check_groups]]
name = "core"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [
  { name = "unit", tier = "hermetic", cmd = "echo ok" },
]
"#;
    // Seed a real repo where commit 1 has NO `.tsf.toml`, and commit 2 adds v2 `.tsf.toml`.
    let work = tmp.path().join("work-p1-5");
    fs::create_dir_all(&work).unwrap();
    git(&work, &["init", "-b", "main"]);
    fs::write(work.join("README.md"), "# no tsf toml yet\n").unwrap();
    git(&work, &["add", "README.md"]);
    git(&work, &["commit", "-m", "initial without tsf toml"]);
    let valid_absent_base_sha = git(&work, &["rev-parse", "HEAD"]);

    fs::write(work.join(".tsf.toml"), v2_head_toml).unwrap();
    git(&work, &["add", ".tsf.toml"]);
    git(&work, &["commit", "-m", "add v2 tsf toml"]);
    let head_sha = git(&work, &["rev-parse", "HEAD"]);

    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "base-fail-closed".into(),
            remote_url: work.display().to_string(),
            auth: GitAuth::None,
            extra_refspecs: vec![],
            target_rev: Some(head_sha.clone()),
        })
        .expect("sync bare mirror");

    let base_backend = Arc::new(MockRunnerBackend::new(
        sample_platform_cfg(
            "studio-linux-base",
            "tsf-linux-base@sha256:base-p1-5",
            &["linux", "arm64", "rust"],
        ),
        "sha256:plat-p1-5",
        "sha256:base-p1-5",
    ));
    let mut registry = RunnerBackendRegistry::new();
    registry.register(Arc::clone(&base_backend) as Arc<dyn RunnerBackend>);
    let registry = Arc::new(registry);

    let resolver = LiveExecutionPlanResolver::with_capacity_groups(
        state_dir.clone(),
        Arc::clone(&registry),
        default_linux_groups(),
    );

    let missing_base_sha = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_string();

    // 1. LiveExecutionPlanResolver MUST FAIL CLOSED when `base_sha` commit does not exist!
    let resolver_err = resolver
        .resolve_direct(ResolveExecutionPlanInput {
            run_id: RunId::from_parts(1_766_500_000_951, 951),
            workitem_id: Some("workitem/p1-5/1".into()),
            project_id: "p1-5".into(),
            owner: Some("mikeacjones".into()),
            repo: Some("base-fail-closed".into()),
            git_host: None,
            commit_sha: Some(head_sha.clone()),
            base_sha: Some(missing_base_sha.clone()),
            task_kind: ExecutionPlanTaskKind::Check,
            task_name: None,
            check_group_name: None,
            fallback_pool: RunnerPool::LinuxStandard,
            requested_timeout_minutes: None,
            explicit_requirements: None,
        })
        .await
        .expect_err("unreadable/missing base_sha MUST fail closed in LiveExecutionPlanResolver");
    assert!(
        format!("{resolver_err:?}").contains(&missing_base_sha)
            || format!("{resolver_err:?}").contains("cannot read pinned"),
        "expected fail-closed pinned base error, got: {resolver_err:?}"
    );

    // 2. Existing `base_sha` commit with genuinely absent `.tsf.toml` MUST succeed cleanly!
    let valid_plan = resolver
        .resolve_direct(ResolveExecutionPlanInput {
            run_id: RunId::from_parts(1_766_500_000_952, 952),
            workitem_id: Some("workitem/p1-5/2".into()),
            project_id: "p1-5".into(),
            owner: Some("mikeacjones".into()),
            repo: Some("base-fail-closed".into()),
            git_host: None,
            commit_sha: Some(head_sha.clone()),
            base_sha: Some(valid_absent_base_sha.clone()),
            task_kind: ExecutionPlanTaskKind::Check,
            task_name: None,
            check_group_name: None,
            fallback_pool: RunnerPool::LinuxStandard,
            requested_timeout_minutes: None,
            explicit_requirements: None,
        })
        .await
        .expect("verified existing base_sha without .tsf.toml must resolve cleanly");

    // 3. ExecuteCheckRun MUST FAIL CLOSED when `base_sha` commit is unreadable/missing!
    let dummy_runner = Arc::new(CountingDummyRunner::default());
    let mut check_cfg = RunnerCheckRunConfig::new(
        state_dir.clone(),
        cache_dir.clone(),
        Arc::clone(&dummy_runner) as Arc<dyn Runner>,
    )
    .with_runner_backend_registry(Arc::clone(&registry));
    check_cfg.free_ssd_floor_gib = 0;
    check_cfg.sync_mirror_before_checkout = false;
    let executor = RunnerCheckRunExecutor::new(check_cfg);

    let check_err = executor
        .run_without_temporal_ctx(
            ExecuteCheckRunInput {
                run_id: RunId::from_parts(1_766_500_000_953, 953),
                workitem_id: Some("workitem/p1-5/3".into()),
                project_id: "p1-5".into(),
                owner: "mikeacjones".into(),
                repo: "base-fail-closed".into(),
                git_host: None,
                head_sha: head_sha.clone(),
                base_sha: Some(missing_base_sha.clone()),
                pr_number: Some(1),
                is_base_check: false,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(20),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                autonomy_mode: AutonomyMode::AutonomousSquash,
                climb_name: None,
                resolved_plan: Some(valid_plan.plan.clone()),
                check_group_name: Some("core".into()),
            },
            None,
        )
        .await
        .expect_err("unreadable/missing base_sha MUST fail closed in ExecuteCheckRun");
    assert!(
        format!("{check_err:?}").contains(&missing_base_sha)
            || format!("{check_err:?}").contains("base_sha"),
        "expected fail-closed base_sha error in ExecuteCheckRun, got: {check_err:?}"
    );
    assert_eq!(
        base_backend.execute_calls.load(Ordering::SeqCst),
        0,
        "ExecuteCheckRun MUST NOT launch a Runner when base_sha is unreadable!"
    );

    // 4. Verified existing `base_sha` with genuinely absent `.tsf.toml` executes normally!
    let ok_out = executor
        .run_without_temporal_ctx(
            ExecuteCheckRunInput {
                run_id: RunId::from_parts(1_766_500_000_954, 954),
                workitem_id: Some("workitem/p1-5/4".into()),
                project_id: "p1-5".into(),
                owner: "mikeacjones".into(),
                repo: "base-fail-closed".into(),
                git_host: None,
                head_sha,
                base_sha: Some(valid_absent_base_sha),
                pr_number: Some(1),
                is_base_check: false,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(20),
                extra_refspecs: Vec::new(),
                checkout_target: None,
                verification_contract: None,
                autonomy_mode: AutonomyMode::AutonomousSquash,
                climb_name: None,
                resolved_plan: Some(valid_plan.plan),
                check_group_name: Some("core".into()),
            },
            None,
        )
        .await
        .expect("verified existing base_sha without .tsf.toml should execute cleanly");
    assert!(ok_out.passed);
    assert_eq!(base_backend.execute_calls.load(Ordering::SeqCst), 1);
}

/// R4 P1-3 regression: `LiveExecutionPlanResolver` MUST preserve `tsf-primary-config:<tag_sha>`
/// resolution when `task_name` carries the primary config ref AND MUST FAIL CLOSED whenever a
/// specific `check_group_name` is requested and either no `.tsf.toml` was resolved or the named
/// group is absent (NEVER silently falling back to `fallback_pool`!).
#[tokio::test]
async fn p4c_r4_p1_3_resolver_preserves_primary_config_ref_and_fails_closed_on_missing_named_group()
{
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    // Seed primary repo mirror WITH v2 `.tsf.toml` containing `rust-unit` and `web-e2e`.
    let primary_tsf_toml = r#"
version = 2
[runner]
os = "linux"
arch = "arm64"
timeout_minutes = 20

[[check_groups]]
name = "rust-unit"
requires = ["rust"]
[[check_groups.checks]]
name = "unit"
tier = "hermetic"
cmd = "cargo test"

[[check_groups]]
name = "web-e2e"
requires = ["playwright"]
[[check_groups.checks]]
name = "e2e"
tier = "hermetic"
cmd = "pnpm test:e2e"
"#;
    tsf_policy::config::RepoConfig::from_toml_str(primary_tsf_toml)
        .expect("primary test .tsf.toml must parse cleanly");
    let primary_tag_sha = seed_repo_mirror(
        &state_dir,
        "mikeacjones",
        "primary-private",
        primary_tsf_toml,
    );

    // Seed public clean-room repo mirror WITHOUT `.tsf.toml`!
    let public_work = tmp.path().join("public-work");
    fs::create_dir_all(&public_work).unwrap();
    git(&public_work, &["init", "-b", "main"]);
    git(&public_work, &["config", "user.email", "tsf@test.local"]);
    git(&public_work, &["config", "user.name", "TSF Test"]);
    fs::write(public_work.join("README.md"), "public release\n").unwrap();
    git(&public_work, &["add", "."]);
    git(&public_work, &["commit", "-m", "public release tree"]);
    let public_sha = git(&public_work, &["rev-parse", "HEAD"]);
    let public_mirror = state_dir
        .join("mirrors")
        .join("mikeacjones")
        .join("public-clean.git");
    fs::create_dir_all(public_mirror.parent().unwrap()).unwrap();
    git(
        tmp.path(),
        &[
            "clone",
            "--bare",
            public_work.to_str().unwrap(),
            public_mirror.to_str().unwrap(),
        ],
    );

    // Register primary project in `projects.toml` so `resolve_primary_repo_coordinates` finds it.
    let projects_toml = r#"
version = 1

[[projects]]
project_id = "demo-public"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 40
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "primary-private"
role = "primary"
"#;
    tsf_policy::config::ProjectsConfig::from_toml_str(projects_toml)
        .expect("test projects.toml must parse cleanly");
    fs::write(state_dir.join("projects.toml"), projects_toml).unwrap();

    let base_backend = Arc::new(MockRunnerBackend::new(
        sample_platform_cfg(
            "studio-linux-base",
            "tsf-linux-base@sha256:base-rev",
            &["linux", "arm64", "rust"],
        ),
        "sha256:plat-base-rev",
        "sha256:base-rev",
    ));
    let web_backend = Arc::new(MockRunnerBackend::new(
        sample_platform_cfg(
            "studio-linux-web",
            "tsf-linux-web@sha256:web-rev",
            &["linux", "arm64", "playwright"],
        ),
        "sha256:plat-web-rev",
        "sha256:web-rev",
    ));
    let mut reg = RunnerBackendRegistry::new();
    reg.register(base_backend);
    reg.register(web_backend);
    let registry = Arc::new(reg);
    let resolver = LiveExecutionPlanResolver::with_capacity_groups(
        state_dir,
        registry,
        default_linux_groups(),
    );

    // 1. With `tsf-primary-config:<tag_sha>` preserved, resolving named group `web-e2e` selects
    //    `studio-linux-web` (NOT generic fallback!).
    let resolved = resolver
        .resolve_direct(ResolveExecutionPlanInput {
            run_id: RunId::from_parts(1_766_500_000_981, 981),
            workitem_id: Some("workitem/demo-public/release/1".into()),
            project_id: "demo-public".into(),
            owner: Some("mikeacjones".into()),
            repo: Some("public-clean".into()),
            git_host: None,
            commit_sha: Some(public_sha.clone()),
            base_sha: None,
            task_kind: ExecutionPlanTaskKind::Check,
            task_name: Some(format!("tsf-primary-config:{primary_tag_sha}")),
            check_group_name: Some("web-e2e".into()),
            fallback_pool: RunnerPool::LinuxStandard,
            requested_timeout_minutes: Some(20),
            explicit_requirements: None,
        })
        .await
        .expect("tsf-primary-config ref must resolve named group web-e2e");
    assert_eq!(resolved.plan.platform_id.0, "studio-linux-web");
    assert_eq!(resolved.check_groups.len(), 1);
    assert_eq!(resolved.check_groups[0].name, "web-e2e");

    // 2. Without `tsf-primary-config:<tag_sha>` (no `.tsf.toml` resolved), requesting named group
    //    `web-e2e` MUST FAIL CLOSED (NEVER silently fall back to `fallback_pool`!).
    let missing_cfg_err = resolver
        .resolve_direct(ResolveExecutionPlanInput {
            run_id: RunId::from_parts(1_766_500_000_982, 982),
            workitem_id: Some("workitem/demo-public/release/2".into()),
            project_id: "demo-public".into(),
            owner: Some("mikeacjones".into()),
            repo: Some("public-clean".into()),
            git_host: None,
            commit_sha: Some(public_sha.clone()),
            base_sha: None,
            task_kind: ExecutionPlanTaskKind::Check,
            task_name: None,
            check_group_name: Some("web-e2e".into()),
            fallback_pool: RunnerPool::LinuxStandard,
            requested_timeout_minutes: Some(20),
            explicit_requirements: None,
        })
        .await
        .expect_err("named check_group_name without any resolved .tsf.toml MUST fail closed");
    assert!(
        format!("{missing_cfg_err:?}").contains("web-e2e"),
        "expected error naming missing group 'web-e2e', got: {missing_cfg_err:?}"
    );

    // 3. Even WITH `tsf-primary-config:<tag_sha>`, requesting a nonexistent group MUST FAIL CLOSED!
    let missing_group_err = resolver
        .resolve_direct(ResolveExecutionPlanInput {
            run_id: RunId::from_parts(1_766_500_000_983, 983),
            workitem_id: Some("workitem/demo-public/release/3".into()),
            project_id: "demo-public".into(),
            owner: Some("mikeacjones".into()),
            repo: Some("public-clean".into()),
            git_host: None,
            commit_sha: Some(public_sha),
            base_sha: None,
            task_kind: ExecutionPlanTaskKind::Check,
            task_name: Some(format!("tsf-primary-config:{primary_tag_sha}")),
            check_group_name: Some("does-not-exist".into()),
            fallback_pool: RunnerPool::LinuxStandard,
            requested_timeout_minutes: Some(20),
            explicit_requirements: None,
        })
        .await
        .expect_err("unknown named check_group_name MUST fail closed");
    assert!(
        format!("{missing_group_err:?}").contains("does-not-exist"),
        "expected error naming 'does-not-exist', got: {missing_group_err:?}"
    );
}
