use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;

use tempfile::TempDir;
use temporalio_client::{ClientOptions, WorkflowStartOptions};
use temporalio_sdk::testing::{
    EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::task::LocalSet;
use tsf_activities::RunnerActivitiesImpl;
use tsf_adapters::launchd::{INGRESS_AGENT_LABEL, WORKER_AGENT_LABEL};
use tsf_bin::auth::default_host_config;
use tsf_bin::ctl_deploy::{
    CommandOutput, CommandRunner, DeployError, DeployOptions, DeployServiceTarget, DrainOptions,
    SystemCommandRunner, deploy_service_targets, derive_ingress_label, execute_deploy,
    execute_drain,
};
use tsf_workflows::UpgradeWorkflow;

const SAMPLE_SHA1: &str = "0123456789abcdef0123456789abcdef01234567";

fn write_test_host_toml(state_dir: &Path) {
    fs::create_dir_all(state_dir).unwrap();
    let mut cfg = default_host_config();
    cfg.signing.codesign_cert_sha1 = SAMPLE_SHA1.to_string();
    let rendered = toml::to_string_pretty(&cfg).unwrap();
    fs::write(state_dir.join("host.toml"), rendered).unwrap();
}

struct MockCommandRunner {
    calls: Mutex<Vec<(String, Vec<String>)>>,
    fail_replay_with_tmprl1100: bool,
    passthrough_verify_replay: bool,
    ingress_loaded: bool,
    fail_ingress_kickstart: bool,
}

impl Default for MockCommandRunner {
    fn default() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            fail_replay_with_tmprl1100: false,
            passthrough_verify_replay: false,
            ingress_loaded: true,
            fail_ingress_kickstart: false,
        }
    }
}

impl CommandRunner for MockCommandRunner {
    fn run(
        &self,
        program: &str,
        args: &[String],
        cwd: Option<&Path>,
    ) -> Result<CommandOutput, std::io::Error> {
        self.calls
            .lock()
            .unwrap()
            .push((program.to_string(), args.to_vec()));

        if program == "/bin/launchctl" {
            let subcmd = args.first().map(String::as_str);
            let target = args.last().map(String::as_str).unwrap_or("");
            if subcmd == Some("print") && target.ends_with(".ingress") && !self.ingress_loaded {
                return Ok(CommandOutput {
                    success: false,
                    exit_code: Some(113),
                    stdout: String::new(),
                    stderr: format!("Could not find service \"{target}\" in domain"),
                });
            }
            if subcmd == Some("kickstart")
                && target.ends_with(".ingress")
                && self.fail_ingress_kickstart
            {
                return Ok(CommandOutput {
                    success: false,
                    exit_code: Some(113),
                    stdout: String::new(),
                    stderr: format!("failed to kickstart \"{target}\""),
                });
            }
        }

        if args.first().map(String::as_str) == Some("worker")
            && args.iter().any(|a| a == "--verify-replay")
        {
            if self.fail_replay_with_tmprl1100 {
                return Ok(CommandOutput {
                    success: false,
                    exit_code: Some(1),
                    stdout: String::new(),
                    stderr: "error: replay failed: [TMPRL1100] NondeterminismError".into(),
                });
            }
            if self.passthrough_verify_replay {
                return SystemCommandRunner.run(program, args, cwd);
            }
            return Ok(CommandOutput {
                success: true,
                exit_code: Some(0),
                stdout: "replay verified: 2 workflow history(ies) passed\n".into(),
                stderr: String::new(),
            });
        }

        Ok(CommandOutput {
            success: true,
            exit_code: Some(0),
            stdout: String::new(),
            stderr: String::new(),
        })
    }
}

#[test]
fn deploy_signs_fresh_inode_runs_replay_gate_atomically_renames_and_kickstarts() {
    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    write_test_host_toml(&state_dir);

    let bin_dir = dir.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let target_bin = bin_dir.join("tsf");
    fs::write(&target_bin, b"old-tsf-v1").unwrap();
    let old_ino = fs::metadata(&target_bin).unwrap().ino();

    let prebuilt = dir.path().join("release-tsf-v2");
    fs::write(&prebuilt, b"new-tsf-v2").unwrap();

    let histories_dir = dir.path().join("histories");
    fs::create_dir_all(&histories_dir).unwrap();

    let runner = MockCommandRunner::default();
    let opts = DeployOptions {
        workspace_root: dir.path().to_path_buf(),
        prebuilt_bin: Some(prebuilt),
        target_bin: target_bin.clone(),
        state_dir: state_dir.clone(),
        histories_dir: histories_dir.clone(),
        profile: "factory".into(),
        address: Some("http://127.0.0.1:7333".into()),
        namespace: Some("factory".into()),
        skip_live_replay: false,
        skip_codesign: false,
        uid: 501,
        worker_label: WORKER_AGENT_LABEL.into(),
        ingress_label: Some(INGRESS_AGENT_LABEL.into()),
    };

    let report = execute_deploy(&opts, &runner).expect("deploy should succeed");
    assert_eq!(report.target_bin, target_bin);
    assert!(report.codesigned);
    assert!(report.kickstarted);
    assert!(report.ingress_kickstarted);
    assert_eq!(
        report.ingress_service_target.as_deref(),
        Some("gui/501/com.mikeacjones.tsf.ingress")
    );
    assert_eq!(
        report.kickstarted_services,
        vec![
            format!("gui/501/{WORKER_AGENT_LABEL}"),
            format!("gui/501/{INGRESS_AGENT_LABEL}"),
        ]
    );

    // Binary was atomically replaced onto a FRESH Mach-O inode!
    let new_ino = fs::metadata(&target_bin).unwrap().ino();
    assert_ne!(old_ino, new_ino, "deploy MUST replace target on a fresh inode");
    assert_eq!(fs::read(&target_bin).unwrap(), b"new-tsf-v2");
    assert!(
        !report.temp_bin.exists(),
        "temp inode must be renamed away cleanly"
    );

    let calls = runner.calls.lock().unwrap();
    assert_eq!(
        calls.len(),
        7,
        "expected codesign -> verify-replay -> worker kickstart/print -> ingress print/kickstart/print"
    );

    // 1. codesign against tsf.keychain-db on temp inode
    assert_eq!(calls[0].0, "/usr/bin/codesign");
    assert!(calls[0].1.contains(&"-f".to_string()));
    assert!(calls[0].1.contains(&"--keychain".to_string()));
    assert!(calls[0].1.contains(&SAMPLE_SHA1.to_string()));
    assert!(calls[0].1.contains(&"com.mikeacjones.tsf".to_string()));
    assert_eq!(
        calls[0].1.last().unwrap(),
        &report.temp_bin.display().to_string()
    );

    // 2. <tmp-bin> worker --verify-replay --histories-dir ... --live ...
    assert_eq!(calls[1].0, report.temp_bin.display().to_string());
    assert!(calls[1].1.contains(&"worker".to_string()));
    assert!(calls[1].1.contains(&"--verify-replay".to_string()));
    assert!(calls[1].1.contains(&"--live".to_string()));

    // 3-4. launchctl kickstart -k + health print for worker
    assert_eq!(calls[2].0, "/bin/launchctl");
    assert_eq!(
        calls[2].1,
        vec![
            "kickstart".to_string(),
            "-k".to_string(),
            format!("gui/501/{WORKER_AGENT_LABEL}"),
        ]
    );
    assert_eq!(calls[3].0, "/bin/launchctl");
    assert_eq!(
        calls[3].1,
        vec!["print".to_string(), format!("gui/501/{WORKER_AGENT_LABEL}")]
    );

    // 5-7. launchctl print (loaded check) -> kickstart -k -> health print for ingress
    assert_eq!(calls[4].0, "/bin/launchctl");
    assert_eq!(
        calls[4].1,
        vec![
            "print".to_string(),
            format!("gui/501/{INGRESS_AGENT_LABEL}")
        ]
    );
    assert_eq!(calls[5].0, "/bin/launchctl");
    assert_eq!(
        calls[5].1,
        vec![
            "kickstart".to_string(),
            "-k".to_string(),
            format!("gui/501/{INGRESS_AGENT_LABEL}"),
        ]
    );
    assert_eq!(calls[6].0, "/bin/launchctl");
    assert_eq!(
        calls[6].1,
        vec![
            "print".to_string(),
            format!("gui/501/{INGRESS_AGENT_LABEL}")
        ]
    );
}

#[test]
fn deploy_aborts_on_tmprl1100_without_touching_target_bin_or_launchctl() {
    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    write_test_host_toml(&state_dir);

    let bin_dir = dir.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let target_bin = bin_dir.join("tsf");
    fs::write(&target_bin, b"old-tsf-v1").unwrap();
    let old_ino = fs::metadata(&target_bin).unwrap().ino();

    let prebuilt = dir.path().join("broken-v2");
    fs::write(&prebuilt, b"broken-v2").unwrap();

    let runner = MockCommandRunner {
        fail_replay_with_tmprl1100: true,
        ..Default::default()
    };
    let opts = DeployOptions {
        workspace_root: dir.path().to_path_buf(),
        prebuilt_bin: Some(prebuilt),
        target_bin: target_bin.clone(),
        state_dir,
        histories_dir: dir.path().join("histories"),
        profile: "factory".into(),
        address: Some("http://127.0.0.1:7333".into()),
        namespace: Some("factory".into()),
        skip_live_replay: false,
        skip_codesign: false,
        uid: 501,
        worker_label: WORKER_AGENT_LABEL.into(),
        ingress_label: Some(INGRESS_AGENT_LABEL.into()),
    };

    let err = execute_deploy(&opts, &runner).expect_err("deploy MUST abort on [TMPRL1100]");
    assert!(
        matches!(err, DeployError::ReplayGateFailed { .. }),
        "expected ReplayGateFailed, got: {err:?}"
    );
    assert!(err.to_string().contains("[TMPRL1100]"));

    // Original binary inode & contents completely untouched
    assert_eq!(fs::metadata(&target_bin).unwrap().ino(), old_ino);
    assert_eq!(fs::read(&target_bin).unwrap(), b"old-tsf-v1");

    // Temp file cleaned up & launchctl NEVER invoked
    let calls = runner.calls.lock().unwrap();
    assert_eq!(calls.len(), 2, "must stop after codesign + failed verify-replay");
    assert!(
        calls.iter().all(|(prog, _)| prog != "/bin/launchctl"),
        "launchctl MUST NOT be called when replay verification fails"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deploy_runs_real_tsf_verify_replay_against_golden_and_live_running_workflow() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .port(port)
            .build(),
    )
    .await
    .expect("start local Temporal");

    let client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();

    let orch_opts = WorkerOptions::new("orchestrator")
        .detect_nondeterministic_futures(true)
        .register_workflow::<UpgradeWorkflow>()
        .unwrap()
        .build();
    let runner_opts = WorkerOptions::new("runner-linux")
        .register_activities(RunnerActivitiesImpl::default())
        .build();

    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
    let orch_shutdown = orch_worker.shutdown_handle();
    let runner_shutdown = runner_worker.shutdown_handle();

    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    write_test_host_toml(&state_dir);
    let bin_dir = dir.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let target_bin = bin_dir.join("tsf");
    fs::write(&target_bin, b"placeholder").unwrap();

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let histories_dir = repo_root.join("testdata/histories");
    let real_tsf_bin = PathBuf::from(env!("CARGO_BIN_EXE_tsf"));

    let local = LocalSet::new();
    local
        .run_until(async {
            let orch_task = tokio::task::spawn_local(async move { orch_worker.run().await });
            let runner_task = tokio::task::spawn_local(async move { runner_worker.run().await });

            // Start an UpgradeWorkflow and leave it RUNNING (paused on wait_condition after step-1)
            let wf_handle = client
                .start_workflow(
                    UpgradeWorkflow::run,
                    "live-deploy-gate".to_string(),
                    WorkflowStartOptions::new("orchestrator", "workitem/deploy-gate/1").build(),
                )
                .await
                .unwrap();

            // Wait briefly for step-1 activity to finish so workflow has real history events while Running
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;

            // Execute deploy with real `<tmp-bin> worker --verify-replay --live` against our local server
            let addr = format!("http://127.0.0.1:{port}");
            let golden_count = tsf_bin::replay::collect_history_files(&histories_dir)
                .expect("collect golden histories")
                .len();
            let opts = DeployOptions {
                workspace_root: repo_root.clone(),
                prebuilt_bin: Some(real_tsf_bin.clone()),
                target_bin: target_bin.clone(),
                state_dir: state_dir.clone(),
                histories_dir: histories_dir.clone(),
                profile: "factory".into(),
                address: Some(addr),
                namespace: Some("factory".into()),
                skip_live_replay: false,
                skip_codesign: false,
                uid: 501,
                worker_label: WORKER_AGENT_LABEL.into(),
                ingress_label: Some(INGRESS_AGENT_LABEL.into()),
            };

            let deploy_report = tokio::task::spawn_blocking(move || {
                let runner = MockCommandRunner {
                    passthrough_verify_replay: true,
                    ..Default::default()
                };
                execute_deploy(&opts, &runner)
            })
            .await
            .unwrap()
            .expect("deploy with real golden + live Running replay gate must succeed");

            let expected_total = golden_count + 1;
            assert!(
                deploy_report
                    .replay_stdout
                    .contains(&format!("replay verified: {expected_total} workflow history(ies) passed")),
                "expected {golden_count} golden + 1 live Running workflow verified, got: {}",
                deploy_report.replay_stdout
            );

            // Clean up running workflow
            wf_handle
                .signal(UpgradeWorkflow::proceed, (), Default::default())
                .await
                .unwrap();
            let _ = wf_handle.get_result(Default::default()).await.unwrap();

            runner_shutdown();
            orch_shutdown();
            let _ = runner_task.await;
            let _ = orch_task.await;
        })
        .await;

    env.shutdown().await.unwrap();
}

#[test]
fn drain_invokes_launchctl_bootout_on_worker_agent() {
    let runner = MockCommandRunner::default();
    let report = execute_drain(
        &DrainOptions {
            uid: 501,
            worker_label: WORKER_AGENT_LABEL.into(),
        },
        &runner,
    )
    .expect("drain should succeed");

    assert_eq!(report.service_target, format!("gui/501/{WORKER_AGENT_LABEL}"));
    let calls = runner.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "/bin/launchctl");
    assert_eq!(
        calls[0].1,
        vec![
            "bootout".to_string(),
            format!("gui/501/{WORKER_AGENT_LABEL}"),
        ]
    );
}

#[test]
fn cli_exposes_ctl_deploy_and_ctl_drain_help() {
    let deploy_help = Command::new(env!("CARGO_BIN_EXE_tsf"))
        .args(["ctl", "deploy", "--help"])
        .output()
        .unwrap();
    assert!(deploy_help.status.success());

    let drain_help = Command::new(env!("CARGO_BIN_EXE_tsf"))
        .args(["ctl", "drain", "--help"])
        .output()
        .unwrap();
    assert!(drain_help.status.success());
}

#[test]
fn deploy_service_targets_derives_ingress_label_and_orders_worker_before_ingress() {
    assert_eq!(
        derive_ingress_label(WORKER_AGENT_LABEL),
        INGRESS_AGENT_LABEL
    );
    assert_eq!(
        derive_ingress_label("com.example.tsf.worker"),
        "com.example.tsf.ingress"
    );
    assert_eq!(derive_ingress_label("custom.agent"), INGRESS_AGENT_LABEL);

    let derived = deploy_service_targets(501, "com.example.tsf.worker", None);
    assert_eq!(
        derived,
        vec![
            DeployServiceTarget {
                label: "com.example.tsf.worker".into(),
                service_target: "gui/501/com.example.tsf.worker".into(),
                required: true,
            },
            DeployServiceTarget {
                label: "com.example.tsf.ingress".into(),
                service_target: "gui/501/com.example.tsf.ingress".into(),
                required: false,
            },
        ]
    );

    // Explicit override takes precedence over derivation.
    let explicit = deploy_service_targets(501, WORKER_AGENT_LABEL, Some("com.custom.ingress"));
    assert_eq!(explicit.len(), 2);
    assert_eq!(explicit[1].label, "com.custom.ingress");
    assert_eq!(explicit[1].service_target, "gui/501/com.custom.ingress");
    assert!(!explicit[1].required);
}

#[test]
fn deploy_skips_ingress_kickstart_without_failing_when_ingress_not_loaded() {
    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    write_test_host_toml(&state_dir);

    let bin_dir = dir.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let target_bin = bin_dir.join("tsf");
    fs::write(&target_bin, b"old-tsf-v1").unwrap();

    let prebuilt = dir.path().join("release-tsf-v2");
    fs::write(&prebuilt, b"new-tsf-v2").unwrap();

    let runner = MockCommandRunner {
        ingress_loaded: false,
        ..Default::default()
    };
    let opts = DeployOptions {
        workspace_root: dir.path().to_path_buf(),
        prebuilt_bin: Some(prebuilt),
        target_bin: target_bin.clone(),
        state_dir,
        histories_dir: dir.path().join("histories"),
        profile: "factory".into(),
        address: Some("http://127.0.0.1:7333".into()),
        namespace: Some("factory".into()),
        skip_live_replay: false,
        skip_codesign: false,
        uid: 501,
        worker_label: WORKER_AGENT_LABEL.into(),
        ingress_label: None, // exercise derivation from worker_label
    };

    let report =
        execute_deploy(&opts, &runner).expect("non-ingress host deploy must succeed cleanly");
    assert!(report.kickstarted);
    assert!(!report.ingress_kickstarted);
    assert_eq!(report.ingress_service_target, None);
    assert_eq!(
        report.kickstarted_services,
        vec![format!("gui/501/{WORKER_AGENT_LABEL}")]
    );

    let calls = runner.calls.lock().unwrap();
    // codesign -> verify-replay -> worker kickstart -> worker print -> ingress print (not loaded)
    assert_eq!(calls.len(), 5);
    assert_eq!(
        calls[4],
        (
            "/bin/launchctl".to_string(),
            vec![
                "print".to_string(),
                format!("gui/501/{INGRESS_AGENT_LABEL}"),
            ]
        )
    );
    assert!(
        !calls.iter().any(|(prog, args)| {
            prog == "/bin/launchctl"
                && args.first().map(String::as_str) == Some("kickstart")
                && args
                    .last()
                    .is_some_and(|t| t.contains(INGRESS_AGENT_LABEL))
        }),
        "must NOT invoke launchctl kickstart on unloaded ingress agent"
    );
}

#[test]
fn deploy_fails_closed_when_loaded_ingress_kickstart_fails() {
    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    write_test_host_toml(&state_dir);

    let bin_dir = dir.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let target_bin = bin_dir.join("tsf");
    fs::write(&target_bin, b"old-tsf-v1").unwrap();

    let prebuilt = dir.path().join("release-tsf-v2");
    fs::write(&prebuilt, b"new-tsf-v2").unwrap();

    let runner = MockCommandRunner {
        ingress_loaded: true,
        fail_ingress_kickstart: true,
        ..Default::default()
    };
    let opts = DeployOptions {
        workspace_root: dir.path().to_path_buf(),
        prebuilt_bin: Some(prebuilt),
        target_bin,
        state_dir,
        histories_dir: dir.path().join("histories"),
        profile: "factory".into(),
        address: Some("http://127.0.0.1:7333".into()),
        namespace: Some("factory".into()),
        skip_live_replay: false,
        skip_codesign: false,
        uid: 501,
        worker_label: WORKER_AGENT_LABEL.into(),
        ingress_label: Some(INGRESS_AGENT_LABEL.into()),
    };

    let err = execute_deploy(&opts, &runner)
        .expect_err("deploy MUST fail closed if a loaded ingress agent fails to kickstart");
    assert!(
        matches!(err, DeployError::LaunchctlFailed { ref target, .. } if target == &format!("gui/501/{INGRESS_AGENT_LABEL}")),
        "expected LaunchctlFailed for ingress target, got: {err:?}"
    );
}
