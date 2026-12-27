use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use tempfile::TempDir;
use tsf_activities::check::{RunnerCheckRunConfig, RunnerCheckRunExecutor};
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::mcp_broker::{HostMcpBroker, McpRelaySession, RelayError};
use tsf_adapters::process::{DeadlineYieldOutcome, OnSpawnCallback};
use tsf_adapters::runner::{
    ContainerExecOutput, DockerOomInspect, EgressGuardStatus, Runner, RunnerCliExecRequest,
    RunnerContainerSpec, RunnerError,
};
use tsf_policy::config::{AutonomyMode, PerfDirection, PerfGuardMode, RunnerPool};
use tsf_policy::id::RunId;
use tsf_policy::perf_guard::PerfGuardVerdict;
use tsf_workflows::activities::ExecuteCheckRunInput;

#[derive(Debug, Clone)]
struct RecordedExec {
    workdir: Option<String>,
    script: String,
}

struct LocalPerfTestRunner {
    guest_root: PathBuf,
    container_env: Mutex<Vec<(String, String)>>,
    executed: Mutex<Vec<RecordedExec>>,
}

impl LocalPerfTestRunner {
    fn new(guest_root: PathBuf) -> Self {
        Self {
            guest_root,
            container_env: Mutex::new(Vec::new()),
            executed: Mutex::new(Vec::new()),
        }
    }

    fn executed_commands(&self) -> Vec<RecordedExec> {
        self.executed.lock().unwrap().clone()
    }
}

impl Runner for LocalPerfTestRunner {
    fn image(&self) -> &str {
        "tsf-local-perf-test-runner"
    }

    fn reconcile_egress_guard<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn verify_egress_guard<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<EgressGuardStatus, RunnerError>> + Send + 'a>> {
        Box::pin(async { Ok(EgressGuardStatus::Verified) })
    }

    fn start_container<'a>(
        &'a self,
        spec: &'a RunnerContainerSpec,
    ) -> Pin<Box<dyn Future<Output = Result<String, RunnerError>> + Send + 'a>> {
        *self.container_env.lock().unwrap() = spec.env.clone();
        let name = spec.run_id.runner_name();
        Box::pin(async move { Ok(name) })
    }

    fn stream_tar_to_workspace<'a>(
        &'a self,
        _container_name: &'a str,
        tar_bytes: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        let ws = self.guest_root.join("workspace");
        let bytes = tar_bytes.to_vec();
        Box::pin(async move {
            std::fs::create_dir_all(&ws).map_err(RunnerError::Io)?;
            let mut child = Command::new("tar")
                .args(["-xf", "-", "-C"])
                .arg(&ws)
                .stdin(Stdio::piped())
                .spawn()
                .map_err(RunnerError::Io)?;
            std::io::Write::write_all(child.stdin.as_mut().unwrap(), &bytes)
                .map_err(RunnerError::Io)?;
            drop(child.stdin.take());
            let status = child.wait().map_err(RunnerError::Io)?;
            assert!(status.success(), "tar extract into workspace failed");
            Ok(())
        })
    }

    fn stream_file_to_guest<'a>(
        &'a self,
        _container_name: &'a str,
        guest_path: &'a str,
        bytes: &'a [u8],
        _mode: &'a str,
        _owner: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        let mapped = self.guest_root.join(guest_path.trim_start_matches('/'));
        let content = bytes.to_vec();
        Box::pin(async move {
            if let Some(parent) = mapped.parent() {
                std::fs::create_dir_all(parent).map_err(RunnerError::Io)?;
            }
            std::fs::write(&mapped, &content).map_err(RunnerError::Io)?;
            Ok(())
        })
    }

    fn stream_tar_to_path<'a>(
        &'a self,
        _container_name: &'a str,
        _target_dir: &'a str,
        _tar_bytes: &'a [u8],
        _owner: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn read_file_from_guest<'a>(
        &'a self,
        _container_name: &'a str,
        guest_path: &'a str,
        _max_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, RunnerError>> + Send + 'a>> {
        let mapped = self.guest_root.join(guest_path.trim_start_matches('/'));
        Box::pin(async move { std::fs::read(&mapped).map_err(RunnerError::Io) })
    }

    fn exec_shell<'a>(
        &'a self,
        _container_name: &'a str,
        workdir: Option<&'a str>,
        script: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>> {
        self.executed.lock().unwrap().push(RecordedExec {
            workdir: workdir.map(str::to_string),
            script: script.to_string(),
        });
        let cwd = workdir
            .map(|w| self.guest_root.join(w.trim_start_matches('/')))
            .unwrap_or_else(|| self.guest_root.clone());
        let env = self.container_env.lock().unwrap().clone();
        let script = script.to_string();
        Box::pin(async move {
            std::fs::create_dir_all(&cwd).map_err(RunnerError::Io)?;
            let mut cmd = Command::new("sh");
            cmd.args(["-c", &script]).current_dir(&cwd);
            for (k, v) in env {
                cmd.env(k, v);
            }
            let out = cmd.output().map_err(RunnerError::Io)?;
            let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
            combined.push_str(&String::from_utf8_lossy(&out.stderr));
            Ok(ContainerExecOutput {
                exit_code: out.status.code(),
                combined_output: combined,
            })
        })
    }

    fn exec_shell_isolated<'a>(
        &'a self,
        container_name: &'a str,
        workdir: Option<&'a str>,
        script: &'a str,
        _on_spawn: Option<OnSpawnCallback>,
    ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>> {
        self.exec_shell(container_name, workdir, script)
    }

    fn exec_cli_with_deadline<'a>(
        &'a self,
        _req: RunnerCliExecRequest<'a>,
        _on_spawn: Option<OnSpawnCallback>,
    ) -> Pin<Box<dyn Future<Output = Result<DeadlineYieldOutcome, RunnerError>> + Send + 'a>> {
        Box::pin(async {
            Ok(DeadlineYieldOutcome {
                exit_code: Some(0),
                stdout: String::new(),
                stderr: String::new(),
                deadline_exceeded: false,
                sent_sigint: false,
                sent_sigterm: false,
                spawned_pgid: None,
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
    ) -> Pin<Box<dyn Future<Output = Result<McpRelaySession, RelayError>> + Send + 'a>> {
        Box::pin(async {
            Err(RelayError::Protocol(
                "MCP relay not used in perf_guard_check tests".into(),
            ))
        })
    }

    fn inspect_oom<'a>(
        &'a self,
        _container_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<DockerOomInspect, RunnerError>> + Send + 'a>> {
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
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Tester")
        .env("GIT_AUTHOR_EMAIL", "tester@example.com")
        .env("GIT_COMMITTER_NAME", "Tester")
        .env("GIT_COMMITTER_EMAIL", "tester@example.com")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn sync_origin_into_mirror(state_dir: &Path, origin_dir: &Path, target_rev: &str) {
    let mirrors = BareMirrorStore::in_state_dir(state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "perf-demo".into(),
            remote_url: origin_dir.to_string_lossy().into_owned(),
            auth: GitAuth::None,
            extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
            target_rev: Some(target_rev.into()),
        })
        .expect("sync bare mirror");
}

fn build_check_executor(
    state_dir: &Path,
    cache_dir: &Path,
    runner: Arc<LocalPerfTestRunner>,
) -> RunnerCheckRunExecutor {
    let runner_dyn: Arc<dyn Runner> = runner;
    let mut cfg =
        RunnerCheckRunConfig::new(state_dir.to_path_buf(), cache_dir.to_path_buf(), runner_dyn);
    cfg.free_ssd_floor_gib = 0;
    cfg.verify_egress_guard = false;
    cfg.sync_mirror_before_checkout = false;
    RunnerCheckRunExecutor::new(cfg)
}

fn check_input(
    run_seq: u128,
    base_sha: &str,
    head_sha: &str,
    autonomy_mode: AutonomyMode,
) -> ExecuteCheckRunInput {
    ExecuteCheckRunInput {
        run_id: RunId::from_parts(1_765_800_000_000, run_seq),
        workitem_id: Some(format!("workitem/mikeacjones/perf-demo/pr/{run_seq}")),
        project_id: "perf-demo".into(),
        owner: "mikeacjones".into(),
        repo: "perf-demo".into(),
        git_host: None,
        head_sha: head_sha.into(),
        base_sha: Some(base_sha.into()),
        pr_number: Some(run_seq as u64),
        is_base_check: false,
        pool: RunnerPool::LinuxStandard,
        timeout_minutes: Some(5),
        extra_refspecs: Vec::new(),
        checkout_target: None,
        verification_contract: None,
        autonomy_mode,
        climb_name: None,
        resolved_plan: None,
        check_group_name: None,
    }
}

#[tokio::test]
async fn blocking_perf_guard_runs_paired_interleaved_before_simulator_and_fails_fast() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let origin_dir = tmp.path().join("origin");
    let guest_root = tmp.path().join("guest");
    std::fs::create_dir_all(&origin_dir).unwrap();

    run_git(&origin_dir, &["init", "--initial-branch=main"]);
    std::fs::create_dir_all(origin_dir.join("src")).unwrap();
    std::fs::create_dir_all(origin_dir.join("benches")).unwrap();

    // Benchmark script reads `src/score.txt` and emits JSON metric
    std::fs::write(
        origin_dir.join("benches/bench.sh"),
        "#!/bin/sh\nval=$(cat src/score.txt)\nprintf '{\"score\": %s, \"unit\": \"ms\"}\\n' \"$val\"\n",
    )
    .unwrap();
    std::fs::write(origin_dir.join("src/score.txt"), "100.0\n").unwrap();
    std::fs::write(
        origin_dir.join(".tsf.toml"),
        r#"version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 5

[git]
base_branch = "main"
branch_prefix = "tsf/"

[[checks]]
name = "fast-unit"
tier = "hermetic"
cmd = "echo 'unit ok'"

[[checks]]
name = "slow-simulator"
tier = "simulator"
cmd = "echo 'SIMULATOR_RAN'"

[[perf_guards]]
name = "search-latency"
tier = "host"
cmd = "sh benches/bench.sh"
direction = "lower_is_better"
mode = "blocking"
max_regression_abs = 2.0
max_regression_rel = 0.05
samples = 3
warmup_samples = 1
paired = true
trigger_globs = ["src/**"]
immutable_globs = ["benches/**"]
harness_globs = ["benches/**"]
"#,
    )
    .unwrap();
    run_git(&origin_dir, &["add", "."]);
    run_git(&origin_dir, &["commit", "-m", "base commit"]);
    let base_sha = run_git(&origin_dir, &["rev-parse", "HEAD"]);

    // Candidate PR regresses latency from 100.0 -> 125.0 ms (tol = max(2.0, 5.0) = 5.0)
    run_git(&origin_dir, &["checkout", "-b", "feat/regress"]);
    std::fs::write(origin_dir.join("src/score.txt"), "125.0\n").unwrap();
    run_git(&origin_dir, &["add", "src/score.txt"]);
    run_git(&origin_dir, &["commit", "-m", "regress search latency"]);
    let head_sha = run_git(&origin_dir, &["rev-parse", "HEAD"]);

    sync_origin_into_mirror(&state_dir, &origin_dir, &head_sha);

    let runner = Arc::new(LocalPerfTestRunner::new(guest_root));
    let exec = build_check_executor(&state_dir, &cache_dir, Arc::clone(&runner));
    let out = exec
        .run_without_temporal_ctx(
            check_input(1, &base_sha, &head_sha, AutonomyMode::HumanMerge),
            None,
        )
        .await
        .expect("check activity returns structured output");

    // Hard blocking regression fails Check with PerfGuardResult + PerfEvidenceSnapshot
    assert!(!out.passed, "blocking perf regression must fail Check");
    assert_eq!(out.failing_step.as_deref(), Some("perf-guard:search-latency"));
    let failed_step = out
        .step_results
        .iter()
        .find(|s| !s.passed)
        .expect("blocking perf regression must record a failed CheckStepResult");
    assert_eq!(
        Some(failed_step.name.as_str()),
        out.failing_step.as_deref(),
        "failing_step must match the recorded failed CheckStepResult.name"
    );
    assert_eq!(out.perf_guard_results.len(), 1);
    let res = &out.perf_guard_results[0];
    assert_eq!(res.name, "search-latency");
    assert_eq!(res.direction, PerfDirection::LowerIsBetter);
    assert_eq!(res.mode, PerfGuardMode::Blocking);
    assert_eq!(res.verdict, PerfGuardVerdict::BlockingRegression);
    assert!(res.paired);
    assert!((res.baseline_median - 100.0).abs() < 1e-9);
    assert!((res.candidate_median - 125.0).abs() < 1e-9);
    assert!((res.delta - 25.0).abs() < 1e-9);
    assert_eq!(res.unit, "ms");
    // 1 warmup sample discarded -> 3 measured samples retained on each side
    assert_eq!(res.baseline_samples.len(), 3);
    assert_eq!(res.candidate_samples.len(), 3);
    assert!(!res.optimize_eligible);

    let ev = out
        .perf_evidence
        .as_ref()
        .expect("PerfEvidenceSnapshot must be populated");
    assert_eq!(ev.base_sha, base_sha);
    assert_eq!(ev.head_sha, head_sha);
    assert!(!ev.perf_config_sha.is_empty());
    assert!(!ev.harness_tree_sha.is_empty());
    assert!(ev.perf_fingerprint.is_some());
    assert_eq!(ev.results.len(), 1);

    // Verify slow simulator step NEVER ran (fail-fast before simulator!)
    let cmds = runner.executed_commands();
    assert!(
        cmds.iter().any(|c| c.script.contains("unit ok")),
        "fast hermetic check should run"
    );
    assert!(
        !cmds.iter().any(|c| c.script.contains("SIMULATOR_RAN")),
        "slow simulator check must NOT run after blocking perf regression"
    );

    // Verify paired interleaved execution: B1, H1, B2, H2, B3, H3, B4, H4
    let bench_workdirs: Vec<bool> = cmds
        .iter()
        .filter(|c| c.script == "sh benches/bench.sh")
        .map(|c| {
            c.workdir
                .as_deref()
                .is_some_and(|w| w.ends_with("perf-demo-tsf-perf-base"))
        })
        .collect();
    assert_eq!(
        bench_workdirs,
        vec![true, false, true, false, true, false, true, false],
        "paired samples must alternate base and head on the same Runner"
    );
}

#[tokio::test]
async fn advisory_perf_guard_records_evidence_without_failing_check_and_runs_simulator() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let origin_dir = tmp.path().join("origin");
    let guest_root = tmp.path().join("guest");
    std::fs::create_dir_all(&origin_dir).unwrap();

    run_git(&origin_dir, &["init", "--initial-branch=main"]);
    std::fs::create_dir_all(origin_dir.join("src")).unwrap();
    std::fs::create_dir_all(origin_dir.join("benches")).unwrap();

    // Emits TSF_METRIC:<value> <unit> format
    std::fs::write(
        origin_dir.join("benches/throughput.sh"),
        "#!/bin/sh\nval=$(cat src/ops.txt)\necho \"log noise\"\necho \"TSF_METRIC:$val ops/s\"\n",
    )
    .unwrap();
    std::fs::write(origin_dir.join("src/ops.txt"), "500.0\n").unwrap();
    std::fs::write(
        origin_dir.join(".tsf.toml"),
        r#"version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 5

[git]
base_branch = "main"
branch_prefix = "tsf/"

[[checks]]
name = "slow-simulator"
tier = "simulator"
cmd = "echo 'SIMULATOR_RAN'"

[[perf_guards]]
name = "throughput"
tier = "host"
cmd = "sh benches/throughput.sh"
direction = "higher_is_better"
mode = "advisory"
max_regression_abs = 5.0
max_regression_rel = 0.05
samples = 1
paired = false
trigger_globs = ["src/**"]
immutable_globs = ["benches/**"]
harness_globs = ["benches/**"]

[perf_optimize]
enabled = true
guards = ["throughput"]
min_gain_rel = 0.10
max_diff_lines = 200
"#,
    )
    .unwrap();
    run_git(&origin_dir, &["add", "."]);
    run_git(&origin_dir, &["commit", "-m", "base throughput"]);
    let base_sha = run_git(&origin_dir, &["rev-parse", "HEAD"]);

    // Candidate PR regresses throughput from 500 -> 400 ops/s (advisory only)
    run_git(&origin_dir, &["checkout", "-b", "feat/advisory-drop"]);
    std::fs::write(origin_dir.join("src/ops.txt"), "400.0\n").unwrap();
    run_git(&origin_dir, &["add", "src/ops.txt"]);
    run_git(&origin_dir, &["commit", "-m", "drop throughput"]);
    let head_sha = run_git(&origin_dir, &["rev-parse", "HEAD"]);

    sync_origin_into_mirror(&state_dir, &origin_dir, &head_sha);

    let runner = Arc::new(LocalPerfTestRunner::new(guest_root));
    let exec = build_check_executor(&state_dir, &cache_dir, Arc::clone(&runner));
    let out = exec
        .run_without_temporal_ctx(
            check_input(2, &base_sha, &head_sha, AutonomyMode::HumanMerge),
            None,
        )
        .await
        .expect("check activity returns output");

    // Advisory regression MUST pass Check while recording full PerfEvidenceSnapshot
    assert!(out.passed, "advisory regression must not fail Check");
    assert_eq!(out.failing_step, None);
    assert_eq!(out.perf_guard_results.len(), 1);
    let res = &out.perf_guard_results[0];
    assert_eq!(res.verdict, PerfGuardVerdict::AdvisoryRegression);
    assert_eq!(res.direction, PerfDirection::HigherIsBetter);
    assert_eq!(res.mode, PerfGuardMode::Advisory);
    assert_eq!(res.unit, "ops/s");
    assert!((res.baseline_median - 500.0).abs() < 1e-9);
    assert!((res.candidate_median - 400.0).abs() < 1e-9);
    assert!(res.optimize_eligible);

    let ev = out.perf_evidence.as_ref().expect("perf evidence present");
    assert!(ev.optimize_enabled);
    assert_eq!(ev.eligible_optimize_guards, vec!["throughput".to_string()]);

    // Verify perf guard ran BEFORE simulator check, and simulator check ran afterward
    let cmds = runner.executed_commands();
    let perf_pos = cmds
        .iter()
        .position(|c| c.script == "sh benches/throughput.sh")
        .expect("perf guard executed");
    let sim_pos = cmds
        .iter()
        .position(|c| c.script.contains("SIMULATOR_RAN"))
        .expect("simulator check executed after passing advisory perf guard");
    assert!(perf_pos < sim_pos, "perf guard must execute before simulator step");
}

#[tokio::test]
async fn base_anchored_immutable_and_harness_globs_reject_candidate_branch_tampering() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let origin_dir = tmp.path().join("origin");
    let guest_root = tmp.path().join("guest");
    std::fs::create_dir_all(&origin_dir).unwrap();

    run_git(&origin_dir, &["init", "--initial-branch=main"]);
    std::fs::create_dir_all(origin_dir.join("src")).unwrap();
    std::fs::create_dir_all(origin_dir.join("benches")).unwrap();
    std::fs::create_dir_all(origin_dir.join("fixtures")).unwrap();

    std::fs::write(
        origin_dir.join("benches/bench.sh"),
        "#!/bin/sh\ncat src/score.txt\n",
    )
    .unwrap();
    std::fs::write(origin_dir.join("fixtures/data.json"), "{\"items\":100}\n").unwrap();
    std::fs::write(origin_dir.join("src/score.txt"), "50.0\n").unwrap();

    let base_toml = r#"version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 5

[git]
base_branch = "main"
branch_prefix = "tsf/"

[[checks]]
name = "unit"
tier = "hermetic"
cmd = "echo ok"

[[perf_guards]]
name = "query-budget"
tier = "host"
cmd = "sh benches/bench.sh"
direction = "lower_is_better"
mode = "blocking"
max_regression_abs = 0.0
max_regression_rel = 0.0
samples = 1
paired = false
immutable_globs = ["benches/**"]
harness_globs = ["fixtures/**"]
"#;
    std::fs::write(origin_dir.join(".tsf.toml"), base_toml).unwrap();
    run_git(&origin_dir, &["add", "."]);
    run_git(&origin_dir, &["commit", "-m", "base"]);
    let base_sha = run_git(&origin_dir, &["rev-parse", "HEAD"]);

    // Case 1: Candidate tampers with `immutable_globs` (`benches/bench.sh`) AND attempts to strip
    // `immutable_globs` from `.tsf.toml` -> base_sha anchoring MUST still reject with ForbiddenPath!
    run_git(&origin_dir, &["checkout", "-b", "feat/tamper-imm", &base_sha]);
    std::fs::write(origin_dir.join("benches/bench.sh"), "#!/bin/sh\necho 1.0\n").unwrap();
    std::fs::write(
        origin_dir.join(".tsf.toml"),
        base_toml.replace(r#"immutable_globs = ["benches/**"]"#, "immutable_globs = []"),
    )
    .unwrap();
    run_git(&origin_dir, &["add", "."]);
    run_git(&origin_dir, &["commit", "-m", "tamper bench script"]);
    let tamper_imm_sha = run_git(&origin_dir, &["rev-parse", "HEAD"]);

    // Case 2: Candidate tampers with `harness_globs` (`fixtures/data.json`)
    run_git(&origin_dir, &["checkout", "-b", "feat/tamper-har", &base_sha]);
    std::fs::write(origin_dir.join("fixtures/data.json"), "{\"items\":1}\n").unwrap();
    run_git(&origin_dir, &["add", "."]);
    run_git(&origin_dir, &["commit", "-m", "tamper fixture"]);
    let tamper_har_sha = run_git(&origin_dir, &["rev-parse", "HEAD"]);

    // Case 3: Candidate weakens `.tsf.toml` (`blocking` -> `advisory`, widens rel_tol to 0.99)
    // and regresses perf from 50 -> 80.
    // - Under HumanMerge: base_sha guard still enforces blocking -> fails Check + sets force_human_merge!
    // - Under AutonomousSquash: rejected immediately at policy-floor with ForbiddenPath!
    run_git(&origin_dir, &["checkout", "-b", "feat/weaken-cfg", &base_sha]);
    std::fs::write(origin_dir.join("src/score.txt"), "80.0\n").unwrap();
    std::fs::write(
        origin_dir.join(".tsf.toml"),
        base_toml
            .replace(r#"mode = "blocking""#, r#"mode = "advisory""#)
            .replace("max_regression_rel = 0.0", "max_regression_rel = 0.99"),
    )
    .unwrap();
    run_git(&origin_dir, &["add", "."]);
    run_git(&origin_dir, &["commit", "-m", "weaken guard config"]);
    let weaken_cfg_sha = run_git(&origin_dir, &["rev-parse", "HEAD"]);

    sync_origin_into_mirror(&state_dir, &origin_dir, &tamper_imm_sha);
    sync_origin_into_mirror(&state_dir, &origin_dir, &tamper_har_sha);
    sync_origin_into_mirror(&state_dir, &origin_dir, &weaken_cfg_sha);

    // Assert Case 1 fails closed BEFORE launching any Runner command
    let r1 = Arc::new(LocalPerfTestRunner::new(guest_root.join("r1")));
    let out1 = build_check_executor(&state_dir, &cache_dir, Arc::clone(&r1))
        .run_without_temporal_ctx(
            check_input(10, &base_sha, &tamper_imm_sha, AutonomyMode::HumanMerge),
            None,
        )
        .await
        .unwrap();
    assert!(!out1.passed);
    assert_eq!(out1.failing_step.as_deref(), Some("perf-guard-immutable"));
    assert!(
        out1.forbidden_path_failure
            .as_deref()
            .is_some_and(|m| m.contains("ForbiddenPath") && m.contains("benches/bench.sh"))
    );
    assert!(r1.executed_commands().is_empty());

    // Assert Case 2 (`harness_globs`) fails closed BEFORE launching any Runner command
    let r2 = Arc::new(LocalPerfTestRunner::new(guest_root.join("r2")));
    let out2 = build_check_executor(&state_dir, &cache_dir, Arc::clone(&r2))
        .run_without_temporal_ctx(
            check_input(11, &base_sha, &tamper_har_sha, AutonomyMode::HumanMerge),
            None,
        )
        .await
        .unwrap();
    assert!(!out2.passed);
    assert_eq!(out2.failing_step.as_deref(), Some("perf-guard-immutable"));
    assert!(
        out2.forbidden_path_failure
            .as_deref()
            .is_some_and(|m| m.contains("ForbiddenPath") && m.contains("fixtures/data.json"))
    );
    assert!(r2.executed_commands().is_empty());

    // Assert Case 3a (HumanMerge): base_sha blocking guard STILL runs and fails regression
    let r3a = Arc::new(LocalPerfTestRunner::new(guest_root.join("r3a")));
    let out3a = build_check_executor(&state_dir, &cache_dir, Arc::clone(&r3a))
        .run_without_temporal_ctx(
            check_input(12, &base_sha, &weaken_cfg_sha, AutonomyMode::HumanMerge),
            None,
        )
        .await
        .unwrap();
    assert!(!out3a.passed, "base_sha blocking guard must still fail PR");
    assert!(out3a.force_human_merge);
    assert!(!out3a.policy_floor_relaxations.is_empty());
    assert_eq!(out3a.perf_guard_results.len(), 1);
    assert_eq!(
        out3a.perf_guard_results[0].verdict,
        PerfGuardVerdict::BlockingRegression
    );

    // Assert Case 3b (AutonomousSquash): immediate policy-floor ForbiddenPath rejection
    let r3b = Arc::new(LocalPerfTestRunner::new(guest_root.join("r3b")));
    let out3b = build_check_executor(&state_dir, &cache_dir, Arc::clone(&r3b))
        .run_without_temporal_ctx(
            check_input(
                13,
                &base_sha,
                &weaken_cfg_sha,
                AutonomyMode::AutonomousSquash,
            ),
            None,
        )
        .await
        .unwrap();
    assert!(!out3b.passed);
    assert_eq!(out3b.failing_step.as_deref(), Some("policy-floor"));
    assert!(out3b.forbidden_path_failure.is_some());
    assert!(r3b.executed_commands().is_empty());
}

#[tokio::test]
async fn trigger_globs_warn_band_and_non_finite_nan_rejection_behave_cleanly() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let origin_dir = tmp.path().join("origin");
    let guest_root = tmp.path().join("guest");
    std::fs::create_dir_all(&origin_dir).unwrap();

    run_git(&origin_dir, &["init", "--initial-branch=main"]);
    std::fs::create_dir_all(origin_dir.join("src")).unwrap();
    std::fs::create_dir_all(origin_dir.join("docs")).unwrap();
    std::fs::write(origin_dir.join("src/val.txt"), "100.0\n").unwrap();
    std::fs::write(origin_dir.join("docs/README.md"), "hello\n").unwrap();
    std::fs::write(
        origin_dir.join(".tsf.toml"),
        r#"version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 5

[git]
base_branch = "main"
branch_prefix = "tsf/"

[[checks]]
name = "sim-step"
tier = "simulator"
cmd = "echo SIM_OK"

[[perf_guards]]
name = "latency-warn"
tier = "host"
cmd = "cat src/val.txt"
direction = "lower_is_better"
mode = "blocking"
max_regression_abs = 10.0
max_regression_rel = 0.0
warn_ratio = 0.5
samples = 1
paired = false
trigger_globs = ["src/**"]

[perf_optimize]
enabled = true
guards = ["latency-warn"]
min_gain_rel = 0.10
max_diff_lines = 250
"#,
    )
    .unwrap();
    run_git(&origin_dir, &["add", "."]);
    run_git(&origin_dir, &["commit", "-m", "base"]);
    let base_sha = run_git(&origin_dir, &["rev-parse", "HEAD"]);

    // 1. Unrelated doc edit -> perf guard skipped, perf_fingerprint still populated
    run_git(&origin_dir, &["checkout", "-b", "feat/docs-only", &base_sha]);
    std::fs::write(origin_dir.join("docs/README.md"), "updated docs\n").unwrap();
    run_git(&origin_dir, &["add", "."]);
    run_git(&origin_dir, &["commit", "-m", "docs only"]);
    let docs_sha = run_git(&origin_dir, &["rev-parse", "HEAD"]);

    // 2. Warn band: +7.0 > 0.5 * 10.0 while <= 10.0 -> Pass + optimize_eligible = true
    run_git(&origin_dir, &["checkout", "-b", "feat/warn-band", &base_sha]);
    std::fs::write(origin_dir.join("src/val.txt"), "107.0\n").unwrap();
    run_git(&origin_dir, &["add", "."]);
    run_git(&origin_dir, &["commit", "-m", "slight degradation in warn band"]);
    let warn_sha = run_git(&origin_dir, &["rev-parse", "HEAD"]);

    // 3. Non-finite NaN output -> hard failure before simulator step
    run_git(&origin_dir, &["checkout", "-b", "feat/nan-metric", &base_sha]);
    std::fs::write(origin_dir.join("src/val.txt"), "NaN\n").unwrap();
    run_git(&origin_dir, &["add", "."]);
    run_git(&origin_dir, &["commit", "-m", "emit NaN"]);
    let nan_sha = run_git(&origin_dir, &["rev-parse", "HEAD"]);

    sync_origin_into_mirror(&state_dir, &origin_dir, &docs_sha);
    sync_origin_into_mirror(&state_dir, &origin_dir, &warn_sha);
    sync_origin_into_mirror(&state_dir, &origin_dir, &nan_sha);

    // 1. Docs-only skipped
    let r_docs = Arc::new(LocalPerfTestRunner::new(guest_root.join("docs")));
    let out_docs = build_check_executor(&state_dir, &cache_dir, Arc::clone(&r_docs))
        .run_without_temporal_ctx(
            check_input(20, &base_sha, &docs_sha, AutonomyMode::HumanMerge),
            None,
        )
        .await
        .unwrap();
    assert!(out_docs.passed);
    assert!(out_docs.perf_guard_results.is_empty());
    let ev_docs = out_docs.perf_evidence.as_ref().expect("evidence present");
    assert!(ev_docs.perf_fingerprint.is_some());
    assert!(
        !r_docs
            .executed_commands()
            .iter()
            .any(|c| c.script == "cat src/val.txt")
    );

    // 2. Warn band passes and signals optimize_eligible
    let r_warn = Arc::new(LocalPerfTestRunner::new(guest_root.join("warn")));
    let out_warn = build_check_executor(&state_dir, &cache_dir, Arc::clone(&r_warn))
        .run_without_temporal_ctx(
            check_input(21, &base_sha, &warn_sha, AutonomyMode::HumanMerge),
            None,
        )
        .await
        .unwrap();
    assert!(out_warn.passed);
    assert_eq!(out_warn.perf_guard_results.len(), 1);
    assert_eq!(out_warn.perf_guard_results[0].verdict, PerfGuardVerdict::Pass);
    assert!(out_warn.perf_guard_results[0].optimize_eligible);
    let ev_warn = out_warn.perf_evidence.as_ref().expect("evidence present");
    assert_eq!(
        ev_warn.eligible_optimize_guards,
        vec!["latency-warn".to_string()]
    );
    // Fingerprint matches docs run since base_sha, perf_config_sha, harness_tree_sha are identical
    assert_eq!(ev_docs.perf_fingerprint, ev_warn.perf_fingerprint);

    // 3. NaN rejected as hard measurement failure before simulator step
    let r_nan = Arc::new(LocalPerfTestRunner::new(guest_root.join("nan")));
    let out_nan = build_check_executor(&state_dir, &cache_dir, Arc::clone(&r_nan))
        .run_without_temporal_ctx(
            check_input(22, &base_sha, &nan_sha, AutonomyMode::HumanMerge),
            None,
        )
        .await
        .unwrap();
    assert!(!out_nan.passed);
    assert_eq!(
        out_nan.failing_step.as_deref(),
        Some("perf-guard:latency-warn")
    );
    assert!(
        !r_nan
            .executed_commands()
            .iter()
            .any(|c| c.script.contains("SIM_OK")),
        "simulator check must not run after NaN measurement failure"
    );
}

#[tokio::test]
async fn perf_guard_diff_catches_renames_special_chars_and_fails_closed_on_git_diff_error() {
    use tsf_activities::check::list_mirror_changed_paths;

    let tmp = TempDir::new().unwrap();
    let origin_dir = tmp.path().join("origin");
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let guest_root = tmp.path().join("guest");
    std::fs::create_dir_all(origin_dir.join("Benchmarks")).unwrap();
    std::fs::create_dir_all(origin_dir.join("src")).unwrap();

    run_git(&origin_dir, &["init", "-b", "main"]);
    run_git(&origin_dir, &["config", "user.email", "tsf@example.com"]);
    run_git(&origin_dir, &["config", "user.name", "TSF Test"]);
    std::fs::write(origin_dir.join("src/val.txt"), "100.0\n").unwrap();
    std::fs::write(
        origin_dir.join("Benchmarks/harness.sh"),
        "#!/bin/sh\necho '{\"value\": 100.0}'\n",
    )
    .unwrap();
    std::fs::write(
        origin_dir.join("Benchmarks/café \"quoted\".txt"),
        "baseline fixture\n",
    )
    .unwrap();
    std::fs::write(
        origin_dir.join(".tsf.toml"),
        r#"version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 5

[git]
base_branch = "main"
branch_prefix = "tsf/"

[[checks]]
name = "unit"
tier = "host"
cmd = "echo OK"

[[perf_guards]]
name = "bench-guard"
tier = "host"
cmd = "cat src/val.txt"
direction = "lower_is_better"
mode = "blocking"
max_regression_abs = 5.0
max_regression_rel = 0.05
samples = 1
paired = false
harness_globs = ["Benchmarks/**"]
immutable_globs = ["Benchmarks/**"]
"#,
    )
    .unwrap();
    run_git(&origin_dir, &["add", "."]);
    run_git(&origin_dir, &["commit", "-m", "base"]);
    let base_sha = run_git(&origin_dir, &["rev-parse", "HEAD"]);

    // 1. Rename a protected benchmark harness OUT of `Benchmarks/**` into `tmp/moved.sh`.
    //    Without `--no-renames`, `git diff --name-only` only reports `tmp/moved.sh`!
    run_git(&origin_dir, &["checkout", "-b", "feat/rename-bypass", &base_sha]);
    std::fs::create_dir_all(origin_dir.join("tmp")).unwrap();
    run_git(&origin_dir, &["mv", "Benchmarks/harness.sh", "tmp/moved.sh"]);
    run_git(&origin_dir, &["commit", "-m", "rename harness out of Benchmarks"]);
    let rename_sha = run_git(&origin_dir, &["rev-parse", "HEAD"]);

    // 2. Edit a filename containing non-ASCII UTF-8 + embedded double quotes inside `Benchmarks/**`.
    //    Without `-z`, git C-quotes the path (`"Benchmarks/caf\303\251 \"quoted\".txt"`), bypassing globs!
    run_git(&origin_dir, &["checkout", "-b", "feat/special-char-bypass", &base_sha]);
    std::fs::write(
        origin_dir.join("Benchmarks/café \"quoted\".txt"),
        "tampered fixture\n",
    )
    .unwrap();
    run_git(&origin_dir, &["add", "."]);
    run_git(&origin_dir, &["commit", "-m", "modify special-char fixture"]);
    let special_sha = run_git(&origin_dir, &["rev-parse", "HEAD"]);

    sync_origin_into_mirror(&state_dir, &origin_dir, &rename_sha);
    sync_origin_into_mirror(&state_dir, &origin_dir, &special_sha);

    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    let mirror_dir = mirrors.repo_mirror_path("mikeacjones", "perf-demo").unwrap();

    // Direct helper checks:
    let rename_paths = list_mirror_changed_paths(&mirror_dir, &base_sha, &rename_sha)
        .expect("diff for rename commit must succeed");
    assert!(
        rename_paths.iter().any(|p| p == "Benchmarks/harness.sh"),
        "expected Benchmarks/harness.sh to be reported with --no-renames, got: {rename_paths:?}"
    );
    assert!(
        rename_paths.iter().any(|p| p == "tmp/moved.sh"),
        "expected tmp/moved.sh to be reported, got: {rename_paths:?}"
    );

    let special_paths = list_mirror_changed_paths(&mirror_dir, &base_sha, &special_sha)
        .expect("diff for special-char commit must succeed");
    assert_eq!(
        special_paths,
        vec!["Benchmarks/café \"quoted\".txt".to_string()],
        "expected raw NUL-parsed unquoted filename"
    );

    // Git diff error fails closed (returns Err instead of empty Vec):
    let err_bad_sha = list_mirror_changed_paths(
        &mirror_dir,
        "0000000000000000000000000000000000000000",
        &rename_sha,
    )
    .expect_err("invalid base_sha must return Err (fail closed)");
    assert!(err_bad_sha.contains("git diff --no-renames --name-only -z"));

    let err_missing_mirror = list_mirror_changed_paths(
        &tmp.path().join("nonexistent-mirror.git"),
        &base_sha,
        &rename_sha,
    )
    .expect_err("missing mirror must return Err (fail closed)");
    assert!(err_missing_mirror.contains("does not exist"));

    // End-to-end check execution catches BOTH rename-out and special-char tampering as ForbiddenPath:
    let r_rename = Arc::new(LocalPerfTestRunner::new(guest_root.join("rename")));
    let out_rename = build_check_executor(&state_dir, &cache_dir, Arc::clone(&r_rename))
        .run_without_temporal_ctx(
            check_input(30, &base_sha, &rename_sha, AutonomyMode::HumanMerge),
            None,
        )
        .await
        .unwrap();
    assert!(!out_rename.passed);
    assert_eq!(
        out_rename.failing_step.as_deref(),
        Some("perf-guard-immutable")
    );
    assert!(
        out_rename
            .forbidden_path_failure
            .as_deref()
            .unwrap_or("")
            .contains("Benchmarks/harness.sh"),
        "expected ForbiddenPath for renamed Benchmarks/harness.sh, got: {:?}",
        out_rename.forbidden_path_failure
    );
    assert!(r_rename.executed_commands().is_empty());

    let r_special = Arc::new(LocalPerfTestRunner::new(guest_root.join("special")));
    let out_special = build_check_executor(&state_dir, &cache_dir, Arc::clone(&r_special))
        .run_without_temporal_ctx(
            check_input(31, &base_sha, &special_sha, AutonomyMode::HumanMerge),
            None,
        )
        .await
        .unwrap();
    assert!(!out_special.passed);
    assert_eq!(
        out_special.failing_step.as_deref(),
        Some("perf-guard-immutable")
    );
    assert!(
        out_special
            .forbidden_path_failure
            .as_deref()
            .unwrap_or("")
            .contains("Benchmarks/café \"quoted\".txt"),
        "expected ForbiddenPath for special-char filename, got: {:?}",
        out_special.forbidden_path_failure
    );
    assert!(r_special.executed_commands().is_empty());

    // End-to-end check execution ALSO fails closed when git diff fails (unresolvable base_sha):
    let r_diff_err = Arc::new(LocalPerfTestRunner::new(guest_root.join("diff-err")));
    let out_diff_err = build_check_executor(&state_dir, &cache_dir, Arc::clone(&r_diff_err))
        .run_without_temporal_ctx(
            check_input(
                32,
                "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                &rename_sha,
                AutonomyMode::HumanMerge,
            ),
            None,
        )
        .await
        .unwrap();
    assert!(!out_diff_err.passed);
    assert_eq!(
        out_diff_err.failing_step.as_deref(),
        Some("perf-guard-immutable")
    );
    assert!(
        out_diff_err
            .forbidden_path_failure
            .as_deref()
            .unwrap_or("")
            .contains("failed to compute changed paths"),
        "expected fail-closed ForbiddenPath on git diff failure, got: {:?}",
        out_diff_err.forbidden_path_failure
    );
    assert!(r_diff_err.executed_commands().is_empty());
}

#[test]
fn list_mirror_changed_paths_uses_merge_base_when_base_branch_advances() {
    use tsf_activities::check::list_mirror_changed_paths;

    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    run_git(&repo, &["init", "--initial-branch=main"]);
    std::fs::write(repo.join("src.zig"), "const x = 1;\n").unwrap();
    std::fs::write(repo.join("harness.sh"), "#!/bin/sh\necho base\n").unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "base"]);

    run_git(&repo, &["checkout", "-b", "feature"]);
    std::fs::write(repo.join("src.zig"), "const x = 2;\n").unwrap();
    run_git(&repo, &["add", "src.zig"]);
    run_git(&repo, &["commit", "-m", "feature edit"]);
    let head_sha = run_git(&repo, &["rev-parse", "HEAD"]);

    run_git(&repo, &["checkout", "main"]);
    std::fs::write(repo.join("harness.sh"), "#!/bin/sh\necho updated\n").unwrap();
    run_git(&repo, &["add", "harness.sh"]);
    run_git(&repo, &["commit", "-m", "main advances"]);
    let advanced_main_sha = run_git(&repo, &["rev-parse", "HEAD"]);

    let paths = list_mirror_changed_paths(&repo.join(".git"), &advanced_main_sha, &head_sha)
        .expect("merge-base diff must succeed across diverged main");
    assert_eq!(
        paths,
        vec!["src.zig".to_string()],
        "unrelated commit on advanced main must not appear as changed by the PR"
    );
}
