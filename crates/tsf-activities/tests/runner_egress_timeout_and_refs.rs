use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tempfile::TempDir;
use tsf_activities::adversarial::{
    RunnerAdversarialStage1Config, RunnerAdversarialStage1Executor,
};
use tsf_activities::agent::{RunnerAgentRunConfig, RunnerAgentRunExecutor};
use tsf_activities::check::{
    RunnerCheckRunConfig, RunnerCheckRunExecutor, build_stage_base_refs_script,
};
use tsf_activities::runner_common::{EgressGuardPreflightError, ensure_egress_guard};
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::mcp_broker::{
    HostMcpBroker, McpRelaySession, RelayError, locate_or_build_native_relay_binary,
};
use tsf_adapters::process::{DeadlineYieldOutcome, OnSpawnCallback};
use tsf_adapters::runner::{
    ContainerExecOutput, DockerOomInspect, EgressGuardStatus, Runner, RunnerCliExecRequest,
    RunnerContainerSpec, RunnerError,
};
use tsf_adapters::stage_home::{AgyUsageRunner, CLAUDE_OAUTH_KEYCHAIN_ACCOUNT};
use tsf_policy::config::{AutonomyMode, CheckTier, RunnerPool};
use tsf_policy::contract::{ContractCheck, VerificationContract};
use tsf_policy::fault::{FailureBucket, FaultCode};
use tsf_policy::harness::{ModelFamily, RoutingTier};
use tsf_policy::id::RunId;
use tsf_policy::mcp::{AgentTaskRole, ChangeKind};
use tsf_policy::triage::PreflightFailure;
use tsf_workflows::activities::{
    BrokerContextSnapshot, ExecuteAdversarialStage1Input, ExecuteAgentRunInput,
    ExecuteCheckRunInput,
};

struct HealthyAgyUsageRunner;
impl AgyUsageRunner for HealthyAgyUsageRunner {
    fn run_usage_json<'a>(
        &'a self,
        _home_dir: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
        Box::pin(async {
            Ok(r#"{"pools":[{"pool":"agy:gemini","remaining_fraction":0.9}]}"#.to_string())
        })
    }
}

#[derive(Clone, Copy)]
enum EgressMode {
    Verified,
    MissingUntilReconcile,
    MissingAlways,
    MissingReconcileFails,
    SoftnetInvalid,
}

struct LocalTestRunner {
    guest_root: PathBuf,
    cache_dir: PathBuf,
    egress_mode: EgressMode,
    egress_reconciled: AtomicBool,
    verify_calls: AtomicUsize,
    reconcile_calls: AtomicUsize,
    container_env: Mutex<Vec<(String, String)>>,
    cli_outcome: Option<DeadlineYieldOutcome>,
}

impl LocalTestRunner {
    fn new(guest_root: PathBuf, cache_dir: PathBuf, egress_mode: EgressMode) -> Self {
        Self {
            guest_root,
            cache_dir,
            egress_mode,
            egress_reconciled: AtomicBool::new(false),
            verify_calls: AtomicUsize::new(0),
            reconcile_calls: AtomicUsize::new(0),
            container_env: Mutex::new(Vec::new()),
            cli_outcome: None,
        }
    }

    fn with_cli_outcome(mut self, outcome: DeadlineYieldOutcome) -> Self {
        self.cli_outcome = Some(outcome);
        self
    }
}

impl Runner for LocalTestRunner {
    fn image(&self) -> &str {
        "tsf-local-test-runner"
    }

    fn reconcile_egress_guard<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        self.reconcile_calls.fetch_add(1, Ordering::SeqCst);
        match self.egress_mode {
            EgressMode::MissingReconcileFails => Box::pin(async {
                Err(RunnerError::DockerCommandFailed {
                    args: "reconcile DOCKER-USER tsf-egress-guard".into(),
                    stderr: "iptables failed".into(),
                })
            }),
            EgressMode::MissingUntilReconcile => {
                self.egress_reconciled.store(true, Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            }
            _ => Box::pin(async { Ok(()) }),
        }
    }

    fn verify_egress_guard<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<EgressGuardStatus, RunnerError>> + Send + 'a>> {
        self.verify_calls.fetch_add(1, Ordering::SeqCst);
        let status = match self.egress_mode {
            EgressMode::Verified => EgressGuardStatus::Verified,
            EgressMode::MissingUntilReconcile => {
                if self.egress_reconciled.load(Ordering::SeqCst) {
                    EgressGuardStatus::Verified
                } else {
                    EgressGuardStatus::Missing {
                        missing_rules: vec!["ipv4 0.250.250.254/32".into()],
                    }
                }
            }
            EgressMode::MissingAlways | EgressMode::MissingReconcileFails => {
                EgressGuardStatus::Missing {
                    missing_rules: vec!["ipv4 0.250.250.254/32".into()],
                }
            }
            EgressMode::SoftnetInvalid => EgressGuardStatus::SoftnetPermissionsInvalid {
                detail: "softnet not 04755".into(),
            },
        };
        Box::pin(async move { Ok(status) })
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
        let out = self.cli_outcome.clone().unwrap_or(DeadlineYieldOutcome {
            exit_code: Some(0),
            stdout: String::new(),
            stderr: String::new(),
            deadline_exceeded: false,
            sent_sigint: false,
            sent_sigterm: false,
            spawned_pgid: None,
        });
        Box::pin(async move { Ok(out) })
    }

    fn spawn_mcp_relay<'a>(
        &'a self,
        _container_name: &'a str,
        _user: Option<&'a str>,
        _relay_guest_path: &'a str,
        _sock_path: &'a str,
        broker: HostMcpBroker,
    ) -> Pin<Box<dyn Future<Output = Result<McpRelaySession, RelayError>> + Send + 'a>> {
        let sock = self.cache_dir.join("track-a-relay.sock");
        Box::pin(async move {
            let relay_bin = locate_or_build_native_relay_binary()?;
            let mut cmd = tokio::process::Command::new(relay_bin);
            cmd.arg("serve").arg(&sock);
            McpRelaySession::spawn_command(cmd, broker).await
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
        "git -C {} {:?} failed: {}",
        dir.display(),
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// Create a bare mirror with `base_sha` (`main`) and `head_sha` (branch touching `src/app.rs`,
/// leaving `deps/sdk-core/lib.rs` untouched).
fn seed_repo_mirror(tmp: &Path, state_dir: &Path, owner: &str, repo: &str) -> (String, String) {
    let origin_dir = tmp.join(format!("origin-{repo}.git"));
    let work_dir = tmp.join(format!("work-{repo}"));
    std::fs::create_dir_all(&work_dir).unwrap();
    std::fs::create_dir_all(&origin_dir).unwrap();
    run_git(&origin_dir, &["init", "--bare"]);

    run_git(&work_dir, &["init", "--initial-branch=main"]);
    let tsf_toml = r#"version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 15

[git]
base_branch = "main"
branch_prefix = "tsf/"

[[checks]]
name = "smoke"
tier = "hermetic"
cmd = "test -f src/app.rs"
"#;
    std::fs::write(work_dir.join(".tsf.toml"), tsf_toml).unwrap();
    std::fs::create_dir_all(work_dir.join("src")).unwrap();
    std::fs::create_dir_all(work_dir.join("deps/sdk-core")).unwrap();
    std::fs::write(work_dir.join("src/app.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();
    std::fs::write(work_dir.join("deps/sdk-core/lib.rs"), "// untouched\n").unwrap();
    run_git(&work_dir, &["add", "."]);
    run_git(&work_dir, &["commit", "-m", "base commit"]);
    let base_sha = run_git(&work_dir, &["rev-parse", "HEAD"]);
    run_git(&work_dir, &["push", origin_dir.to_str().unwrap(), "main"]);

    run_git(&work_dir, &["checkout", "-b", "tsf/issue-71-fix"]);
    std::fs::write(work_dir.join("src/app.rs"), "pub fn v() -> u32 { 2 }\n").unwrap();
    run_git(&work_dir, &["add", "src/app.rs"]);
    run_git(&work_dir, &["commit", "-m", "head commit"]);
    let head_sha = run_git(&work_dir, &["rev-parse", "HEAD"]);
    run_git(
        &work_dir,
        &["push", origin_dir.to_str().unwrap(), "tsf/issue-71-fix"],
    );

    let mirrors = BareMirrorStore::in_state_dir(state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: owner.into(),
            repo: repo.into(),
            remote_url: origin_dir.to_str().unwrap().into(),
            auth: GitAuth::None,
            extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
            target_rev: Some(head_sha.clone()),
        })
        .unwrap();

    (base_sha, head_sha)
}

#[tokio::test]
async fn ensure_egress_guard_reconciles_once_on_missing_and_fails_if_still_missing() {
    let tmp = TempDir::new().unwrap();

    // 1. Missing initially -> reconcile succeeds -> re-verify succeeds.
    let recovering = LocalTestRunner::new(
        tmp.path().join("g1"),
        tmp.path().join("c1"),
        EgressMode::MissingUntilReconcile,
    );
    assert_eq!(ensure_egress_guard(&recovering).await, Ok(()));
    assert_eq!(recovering.verify_calls.load(Ordering::SeqCst), 2);
    assert_eq!(recovering.reconcile_calls.load(Ordering::SeqCst), 1);

    // 2. Missing -> reconcile succeeds -> still Missing -> fails with Missing.
    let persistent_missing = LocalTestRunner::new(
        tmp.path().join("g2"),
        tmp.path().join("c2"),
        EgressMode::MissingAlways,
    );
    let err = ensure_egress_guard(&persistent_missing).await.unwrap_err();
    assert!(
        matches!(err, EgressGuardPreflightError::Missing(ref msg) if msg.contains("after reconcile")),
        "unexpected error: {err:?}"
    );
    assert_eq!(persistent_missing.verify_calls.load(Ordering::SeqCst), 2);
    assert_eq!(persistent_missing.reconcile_calls.load(Ordering::SeqCst), 1);

    // 3. Missing -> reconcile itself errors -> fails with Missing without second verify.
    let reconcile_err = LocalTestRunner::new(
        tmp.path().join("g3"),
        tmp.path().join("c3"),
        EgressMode::MissingReconcileFails,
    );
    let err2 = ensure_egress_guard(&reconcile_err).await.unwrap_err();
    assert!(
        matches!(err2, EgressGuardPreflightError::Missing(ref msg) if msg.contains("reconciliation failed")),
        "unexpected error: {err2:?}"
    );
    assert_eq!(reconcile_err.verify_calls.load(Ordering::SeqCst), 1);
    assert_eq!(reconcile_err.reconcile_calls.load(Ordering::SeqCst), 1);

    // 4. SoftnetPermissionsInvalid fails immediately without calling reconcile.
    let softnet_bad = LocalTestRunner::new(
        tmp.path().join("g4"),
        tmp.path().join("c4"),
        EgressMode::SoftnetInvalid,
    );
    let err3 = ensure_egress_guard(&softnet_bad).await.unwrap_err();
    assert!(matches!(
        err3,
        EgressGuardPreflightError::SoftnetPermissionsInvalid(_)
    ));
    assert_eq!(softnet_bad.reconcile_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn check_and_adversarial_gate0_reconcile_missing_egress_guard_automatically() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&cache_dir).unwrap();

    let (base_sha, head_sha) = seed_repo_mirror(tmp.path(), &state_dir, "mikeacjones", "demo");

    // 1. Check Run with initially missing egress guard reconciles and passes (#77).
    let recovering_runner = Arc::new(LocalTestRunner::new(
        tmp.path().join("guest-check-ok"),
        cache_dir.clone(),
        EgressMode::MissingUntilReconcile,
    ));
    let mut cfg = RunnerCheckRunConfig::new(
        state_dir.clone(),
        cache_dir.clone(),
        Arc::clone(&recovering_runner) as Arc<dyn Runner>,
    );
    cfg.free_ssd_floor_gib = 0;
    cfg.verify_egress_guard = true;
    cfg.sync_mirror_before_checkout = false;

    let check_exec = RunnerCheckRunExecutor::new(cfg);
    let check_out = check_exec
        .run_without_temporal_ctx(
            ExecuteCheckRunInput {
                run_id: RunId::from_parts(1_765_500_000_000, 1),
                workitem_id: Some("workitem/mikeacjones/demo/pr/77".into()),
                project_id: "demo".into(),
                owner: "mikeacjones".into(),
                repo: "demo".into(),
                git_host: None,
                head_sha: head_sha.clone(),
                base_sha: Some(base_sha.clone()),
                pr_number: Some(77),
                is_base_check: false,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(15),
                extra_refspecs: vec![],
                checkout_target: None,
                verification_contract: None,
                autonomy_mode: AutonomyMode::HumanMerge,
                climb_name: None,
                resolved_plan: None,
                check_group_name: None,
            },
            None,
        )
        .await
        .expect("check run finishes");
    assert!(
        check_out.passed,
        "expected Check to reconcile egress guard and pass, got: {check_out:?}"
    );
    assert_eq!(recovering_runner.reconcile_calls.load(Ordering::SeqCst), 1);
    assert_eq!(recovering_runner.verify_calls.load(Ordering::SeqCst), 2);

    // 2. Check Run still halts with EgressGuardMissing when reconcile fails to restore rules.
    let failing_runner = Arc::new(LocalTestRunner::new(
        tmp.path().join("guest-check-fail"),
        cache_dir.clone(),
        EgressMode::MissingAlways,
    ));
    let mut fail_cfg = RunnerCheckRunConfig::new(
        state_dir.clone(),
        cache_dir.clone(),
        Arc::clone(&failing_runner) as Arc<dyn Runner>,
    );
    fail_cfg.free_ssd_floor_gib = 0;
    fail_cfg.verify_egress_guard = true;
    fail_cfg.sync_mirror_before_checkout = false;

    let fail_out = RunnerCheckRunExecutor::new(fail_cfg)
        .run_without_temporal_ctx(
            ExecuteCheckRunInput {
                run_id: RunId::from_parts(1_765_500_000_000, 2),
                workitem_id: Some("workitem/mikeacjones/demo/pr/77".into()),
                project_id: "demo".into(),
                owner: "mikeacjones".into(),
                repo: "demo".into(),
                git_host: None,
                head_sha: head_sha.clone(),
                base_sha: Some(base_sha.clone()),
                pr_number: Some(77),
                is_base_check: false,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(15),
                extra_refspecs: vec![],
                checkout_target: None,
                verification_contract: None,
                autonomy_mode: AutonomyMode::HumanMerge,
                climb_name: None,
                resolved_plan: None,
                check_group_name: None,
            },
            None,
        )
        .await
        .expect("check run returns preflight failure");
    assert!(!fail_out.passed);
    assert_eq!(
        fail_out.preflight_failure,
        Some(PreflightFailure::EgressGuardMissing)
    );
    assert_eq!(failing_runner.reconcile_calls.load(Ordering::SeqCst), 1);

    // 3. Adversarial Stage-1 Run with initially missing egress guard reconciles and passes Gate 0 (#77).
    let adv_runner = Arc::new(LocalTestRunner::new(
        tmp.path().join("guest-adv-ok"),
        cache_dir.clone(),
        EgressMode::MissingUntilReconcile,
    ));
    let mut adv_cfg = RunnerAdversarialStage1Config::new(
        state_dir.clone(),
        cache_dir,
        Arc::clone(&adv_runner) as Arc<dyn Runner>,
    );
    adv_cfg.free_ssd_floor_gib = 0;
    adv_cfg.verify_egress_guard = true;
    adv_cfg.sync_mirror_before_checkout = false;

    let adv_out = RunnerAdversarialStage1Executor::new(adv_cfg)
        .run_without_temporal_ctx(
            ExecuteAdversarialStage1Input {
                run_id: RunId::from_parts(1_765_500_000_000, 3),
                workitem_id: "workitem/mikeacjones/demo/pr/77".into(),
                project_id: "demo".into(),
                owner: "mikeacjones".into(),
                repo: "demo".into(),
                git_host: None,
                base_sha,
                head_sha,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(15),
                extra_refspecs: vec![],
                checkout_target: None,
                verification_contract: None,
                contract_sha256: None,
                change_kind_hint: Some(ChangeKind::Chore),
                autonomy_mode: AutonomyMode::HumanMerge,
                resolved_plan: None,
            },
            None,
        )
        .await
        .expect("adversarial run finishes");
    assert_eq!(
        adv_out.preflight_failure, None,
        "expected Gate-0 preflight to succeed after reconcile, got: {adv_out:?}"
    );
    assert_eq!(adv_runner.reconcile_calls.load(Ordering::SeqCst), 1);
    assert_eq!(adv_runner.verify_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn check_container_stages_base_branch_and_origin_refs_for_git_diff_contract_checks() {
    // Pure helper unit assertions (#71)
    assert_eq!(build_stage_base_refs_script("", "abc123"), None);
    assert_eq!(build_stage_base_refs_script("main", "  "), None);
    let script = build_stage_base_refs_script("refs/heads/main", "deadbeef").unwrap();
    assert!(script.contains("refs/heads/main"));
    assert!(script.contains("refs/remotes/origin/main"));

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&cache_dir).unwrap();

    let (base_sha, head_sha) = seed_repo_mirror(tmp.path(), &state_dir, "mikeacjones", "zig-sdk");

    // 1. Contract check comparing untouched path against `origin/main`, `main`, and `$TSF_BASE_SHA` passes!
    let runner_pass = Arc::new(LocalTestRunner::new(
        tmp.path().join("guest-refs-pass"),
        cache_dir.clone(),
        EgressMode::Verified,
    ));
    let mut cfg = RunnerCheckRunConfig::new(
        state_dir.clone(),
        cache_dir.clone(),
        Arc::clone(&runner_pass) as Arc<dyn Runner>,
    );
    cfg.free_ssd_floor_gib = 0;
    cfg.verify_egress_guard = false;
    cfg.sync_mirror_before_checkout = false;

    let untouched_contract = VerificationContract {
        expected_change_kind: ChangeKind::Bugfix,
        verifications: vec![ContractCheck {
            name: "sdk-core-untouched".into(),
            cmd: format!(
                "git diff --quiet origin/main -- deps/sdk-core && git diff --quiet main -- deps/sdk-core && test \"$TSF_BASE_SHA\" = '{base_sha}'"
            ),
            tier: CheckTier::Hermetic,
            expect_fail_on_base: false,
        }],
        must_touch_globs: vec!["src/app.rs".into()],
        must_not_modify_globs: vec!["deps/sdk-core/**".into()],
        behavioral_criteria: vec!["deps/sdk-core remains untouched".into()],
    };

    let out_pass = RunnerCheckRunExecutor::new(cfg)
        .run_without_temporal_ctx(
            ExecuteCheckRunInput {
                run_id: RunId::from_parts(1_765_500_000_000, 10),
                workitem_id: Some("workitem/mikeacjones/zig-sdk/pr/731".into()),
                project_id: "zig-sdk".into(),
                owner: "mikeacjones".into(),
                repo: "zig-sdk".into(),
                git_host: None,
                head_sha: head_sha.clone(),
                base_sha: Some(base_sha.clone()),
                pr_number: Some(731),
                is_base_check: false,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(15),
                extra_refspecs: vec![],
                checkout_target: None,
                verification_contract: Some(untouched_contract),
                autonomy_mode: AutonomyMode::HumanMerge,
                climb_name: None,
                resolved_plan: None,
                check_group_name: None,
            },
            None,
        )
        .await
        .expect("check run completes");
    assert!(
        out_pass.passed,
        "expected git diff origin/main & main contract check to pass, got: {out_pass:?}"
    );
    assert!(
        out_pass
            .step_results
            .iter()
            .any(|s| s.name == "contract:sdk-core-untouched" && s.passed),
        "missing passing contract step: {:?}",
        out_pass.step_results
    );

    // 2. Contract check diffing a MODIFIED path against `origin/main` exits 1 (diff detected), NOT 128!
    let runner_diff = Arc::new(LocalTestRunner::new(
        tmp.path().join("guest-refs-diff"),
        cache_dir.clone(),
        EgressMode::Verified,
    ));
    let mut cfg2 = RunnerCheckRunConfig::new(
        state_dir,
        cache_dir,
        Arc::clone(&runner_diff) as Arc<dyn Runner>,
    );
    cfg2.free_ssd_floor_gib = 0;
    cfg2.verify_egress_guard = false;
    cfg2.sync_mirror_before_checkout = false;

    let diff_contract = VerificationContract {
        expected_change_kind: ChangeKind::Bugfix,
        verifications: vec![ContractCheck {
            name: "app-diff-check".into(),
            cmd: "git diff --quiet origin/main -- src/app.rs".into(),
            tier: CheckTier::Hermetic,
            expect_fail_on_base: false,
        }],
        must_touch_globs: vec![],
        must_not_modify_globs: vec![],
        behavioral_criteria: vec![],
    };

    let out_diff = RunnerCheckRunExecutor::new(cfg2)
        .run_without_temporal_ctx(
            ExecuteCheckRunInput {
                run_id: RunId::from_parts(1_765_500_000_000, 11),
                workitem_id: Some("workitem/mikeacjones/zig-sdk/pr/731".into()),
                project_id: "zig-sdk".into(),
                owner: "mikeacjones".into(),
                repo: "zig-sdk".into(),
                git_host: None,
                head_sha,
                base_sha: Some(base_sha),
                pr_number: Some(731),
                is_base_check: false,
                pool: RunnerPool::LinuxStandard,
                timeout_minutes: Some(15),
                extra_refspecs: vec![],
                checkout_target: None,
                verification_contract: Some(diff_contract),
                autonomy_mode: AutonomyMode::HumanMerge,
                climb_name: None,
                resolved_plan: None,
                check_group_name: None,
            },
            None,
        )
        .await
        .expect("check run completes");
    assert!(!out_diff.passed);
    assert_eq!(out_diff.failing_step.as_deref(), Some("contract:app-diff-check"));
    assert_eq!(
        out_diff.exit_code,
        Some(1),
        "expected exit 1 (actual diff against origin/main), NOT exit 128 bad revision: {}",
        out_diff.raw_excerpt
    );
}

#[tokio::test]
async fn agent_run_reconciles_egress_guard_and_maps_trapped_sigterm_timeout_to_timeout_exceeded() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    let host_home = tmp.path().join("home");
    let guest_root = tmp.path().join("guest-agent");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&cache_dir).unwrap();
    std::fs::create_dir_all(&host_home).unwrap();
    std::fs::create_dir_all(&guest_root).unwrap();

    let (base_sha, head_sha) = seed_repo_mirror(tmp.path(), &state_dir, "mikeacjones", "agent-repo");

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let secret_store = Arc::new(InMemorySecretStore::new());
    secret_store
        .set_secret(CLAUDE_OAUTH_KEYCHAIN_ACCOUNT, b"sk-ant-oat01-test-token")
        .unwrap();

    // Simulate #75: `claude -p` traps SIGTERM after wall-clock deadline and emits a graceful
    // `subtype: "success"` summary WITHOUT `structured_output`, exiting 0.
    // Simultaneously test #77: `verify_egress_guard` starts Missing and recovers via reconcile!
    let interrupted_claude_stdout = concat!(
        r#"{"type":"system","subtype":"init","session_id":"s-75","model":"claude-opus-4-6","tools":[]}"#,
        "\n",
        r#"{"type":"user","message":{"role":"user","content":[{"type":"text","text":"[Request interrupted by user]"}]}}"#,
        "\n",
        r#"{"type":"result","subtype":"success","is_error":false,"duration_ms":1505677,"num_turns":9,"stop_reason":"end_turn","result":"","session_id":"s-75"}"#,
        "\n"
    );

    let runner = Arc::new(
        LocalTestRunner::new(
            guest_root,
            cache_dir.clone(),
            EgressMode::MissingUntilReconcile,
        )
        .with_cli_outcome(DeadlineYieldOutcome {
            exit_code: Some(0),
            stdout: interrupted_claude_stdout.into(),
            stderr: String::new(),
            deadline_exceeded: true,
            sent_sigint: true,
            sent_sigterm: true,
            spawned_pgid: None,
        }),
    );

    let mut cfg = RunnerAgentRunConfig::new(
        state_dir,
        cache_dir,
        host_home,
        Arc::clone(&runner) as Arc<dyn Runner>,
        ledger,
    );
    cfg.free_ssd_floor_gib = 0;
    cfg.verify_egress_guard = true;
    cfg.sync_mirror_before_checkout = false;
    cfg.embedded_linux_musl_relay = Some(Arc::from(&b"\x7fELFmock"[..]));
    cfg.secret_store = Some(secret_store);
    cfg.agy_usage_runner = Arc::new(HealthyAgyUsageRunner);

    let input = ExecuteAgentRunInput {
        run_id: RunId::from_parts(1_765_500_000_000, 75),
        workitem_id: Some("workitem/mikeacjones/agent-repo/issue/489".into()),
        project_id: "agent-repo".into(),
        owner: "mikeacjones".into(),
        repo: "agent-repo".into(),
        git_host: None,
        role: AgentTaskRole::AutomatedReview,
        tier: RoutingTier::CrossFamilyBrake {
            coded_by: ModelFamily::Gemini,
            heavy_origin: false,
        },
        base_sha,
        head_sha: Some(head_sha),
        system_prompt: "test".into(),
        prompt: "test".into(),
        context_markdown: None,
        pool: RunnerPool::LinuxStandard,
        timeout_minutes: Some(5),
        extra_refspecs: vec![],
        checkout_target: None,
        immutable_globs: vec![],
        max_screenshots: None,
        agy_in_flight: 0,
        claude_in_flight: 0,
        granted_cli_slot: None,
        codex_in_flight: 0,
        routing_policy_version: tsf_policy::harness::RoutingPolicyVersion::LegacyDualCli,
        broker_context: BrokerContextSnapshot {
            check_logs: BTreeMap::new(),
            ..Default::default()
        },
        verification_contract: None,
        contract_sha256: None,
        autonomy_mode: AutonomyMode::HumanMerge,
        resolved_plan: None,
    };

    let out = RunnerAgentRunExecutor::new(cfg)
        .run_without_temporal_ctx(input, None)
        .await
        .expect("agent run returns structured timeout output");

    // #77: Gate-0 preflight reconciled missing egress guard automatically instead of CIRefused.
    assert_eq!(runner.reconcile_calls.load(Ordering::SeqCst), 1);
    assert_eq!(runner.verify_calls.load(Ordering::SeqCst), 2);

    // #75: Wall-clock timeout classified as TaskFailure:TimeoutExceeded (NEVER SchemaProposalInvalid).
    assert!(!out.succeeded);
    assert_eq!(out.failure_bucket, Some(FailureBucket::TaskFailure));
    assert_eq!(
        out.fault_code,
        Some(FaultCode::TimeoutExceeded),
        "expected TimeoutExceeded, got: {out:?}"
    );
}
