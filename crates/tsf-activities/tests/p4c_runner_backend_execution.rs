use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tempfile::TempDir;
use tsf_activities::agent::{RunnerAgentRunConfig, RunnerAgentRunExecutor};
use tsf_activities::check::{RunnerCheckRunConfig, RunnerCheckRunExecutor};
use tsf_activities::execution_plan::LiveExecutionPlanResolver;
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::ledger::RunsLedger;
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
    InteractiveSessionRuntime, RunInteractiveTurnRequest, RunnerSessionTurnExecutor,
    SessionRuntimeError,
};
use tsf_policy::capacity::{CapacityBudget, CapacityGroupBudget};
use tsf_policy::config::{
    AutonomyMode, HostConfig, RunnerAdapterKind, RunnerPlatformConfig, RunnerPool,
};
use tsf_policy::console_contracts::{SessionExecutionMode, SessionProfile};
use tsf_policy::execution_plan::{
    CapacityGroupId, PlatformId, ResolvedExecutionPlan, RunnerArch, RunnerCapabilities,
    RunnerCapability, RunnerIsolationProfile, RunnerOs,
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
            commit_sha: Some(v1_sha),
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
            commit_sha: Some(v2_sha),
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
            commit_sha: Some(head_sha.clone()),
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
      echo 'sha256:curated-web-digest|["tsf-linux-web@sha256:curated-web-digest"]'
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
            commit_sha: Some(head_sha.clone()),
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
image = "tsf-linux-web@sha256:curated-web-digest"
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
