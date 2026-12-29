use std::path::Path;
use std::process::Command;

use tempfile::TempDir;
use tsf_adapters::git_mirror::{BareMirrorStore, CheckoutStreamRequest, GitAuth, MirrorSyncRequest};
use tsf_adapters::runner::{
    DEFAULT_LINUX_RUNNER_IMAGE, RunnerContainerSpec, DockerRunner, DockerRunnerConfig,
    EgressGuardStatus, RunArchiveManifest, build_docker_run_args, parse_docker_oom_inspect,
    verify_egress_guard_rules, write_check_archive_zst,
};
use tsf_policy::config::{RunnerCache, RunnerPool};
use tsf_policy::id::RunId;

#[test]
fn docker_run_args_enforce_ulid_labels_cgroup_caps_tmpfs_and_safe_named_caches() {
    let run_id = RunId::from_parts(1_765_300_000_000, 42);
    let std_spec = RunnerContainerSpec {
        run_id,
        workitem_id: Some("workitem/mikeacjones/demo/pr/7".into()),
        pool: RunnerPool::LinuxStandard,
        image: DEFAULT_LINUX_RUNNER_IMAGE.into(),
        caches: vec![RunnerCache::Cargo, RunnerCache::Zig, RunnerCache::Swiftpm],
        env: vec![("CI".into(), "true".into())],
    };

    let args = build_docker_run_args(&std_spec).expect("valid linux-standard spec");
    assert!(args.windows(2).any(|w| w == ["--name", &run_id.runner_name()]));
    assert!(args.windows(2).any(|w| w == ["--label", "tsf.managed=true"]));
    assert!(
        args.windows(2)
            .any(|w| w == ["--label", &format!("tsf.run_id={run_id}")])
    );
    assert!(
        args.windows(2)
            .any(|w| w == ["--label", "tsf.workitem=workitem/mikeacjones/demo/pr/7"])
    );
    assert!(args.contains(&"--memory=8g".to_string()));
    assert!(args.contains(&"--memory-swap=8g".to_string()));
    assert!(args.contains(&"--cpus=4".to_string()));
    assert!(args.contains(&"--pids-limit=1024".to_string()));
    assert!(args.windows(2).any(|w| w == ["--tmpfs", "/tmp:rw,exec,size=2g"]));

    // Concurrency-safe named package caches mounted, never mutable target/ or DerivedData
    assert!(
        args.windows(2)
            .any(|w| w == ["-v", "tsf-cache-cargo:/home/runner/.cargo/registry"])
    );
    assert!(
        args.windows(2)
            .any(|w| w == ["-v", "tsf-cache-zig:/home/runner/.cache/zig"])
    );
    assert!(
        !args.iter().any(|a| a.contains("target") || a.contains("DerivedData") || a.contains("swiftpm")),
        "must never mount mutable target/, DerivedData, or macOS-only swiftpm on Linux"
    );

    // ADR-0028: HOST_TOOLCHAINS_MOUNT_ENV_KEY translates into strictly read-only
    // `/opt/tsf-toolchains:ro` mount and never leaks as a guest `-e` env var.
    let tc_dir = TempDir::new().unwrap();
    let tc_spec = RunnerContainerSpec {
        env: vec![
            ("CI".into(), "true".into()),
            (
                tsf_adapters::runner::HOST_TOOLCHAINS_MOUNT_ENV_KEY.into(),
                tc_dir.path().to_string_lossy().into_owned(),
            ),
            (
                "PATH".into(),
                "/opt/tsf-toolchains/blood/v0.0.26:/usr/local/bin:/usr/bin:/bin".into(),
            ),
        ],
        ..std_spec.clone()
    };
    let tc_args = build_docker_run_args(&tc_spec).expect("valid toolchain mount spec");
    assert!(tc_args.windows(2).any(|w| {
        w[0] == "-v" && w[1] == format!("{}:/opt/tsf-toolchains:ro", tc_dir.path().display())
    }));
    assert!(
        !tc_args
            .iter()
            .any(|a| a.contains(tsf_adapters::runner::HOST_TOOLCHAINS_MOUNT_ENV_KEY)),
        "internal host mount env key must never leak into guest -e flags"
    );

    // Heavy pool uses 16g / 8 vCPU
    let heavy_spec = RunnerContainerSpec {
        pool: RunnerPool::LinuxHeavy,
        caches: vec![],
        ..std_spec
    };
    let heavy_args = build_docker_run_args(&heavy_spec).expect("valid linux-heavy spec");
    assert!(heavy_args.contains(&"--memory=16g".to_string()));
    assert!(heavy_args.contains(&"--memory-swap=16g".to_string()));
    assert!(heavy_args.contains(&"--cpus=8".to_string()));
    assert!(heavy_args.contains(&"--pids-limit=1024".to_string()));
}

#[test]
fn verify_egress_guard_rules_accepts_complete_ruleset_and_rejects_wiped_chain() {
    let valid_v4 = r#"
-N DOCKER-USER
-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
-A DOCKER-USER -d 0.250.250.200/32 ! -i eth0 -p udp -m udp --dport 53 -j RETURN
-A DOCKER-USER -d 0.250.250.200/32 ! -i eth0 -p tcp -m tcp --dport 53 -j RETURN
-A DOCKER-USER -d 0.250.250.254/32 ! -i eth0 -m comment --comment "tsf-egress-guard" -j REJECT --reject-with icmp-port-unreachable
-A DOCKER-USER -d 192.168.0.0/16 ! -i eth0 -m comment --comment "tsf-egress-guard" -j REJECT --reject-with icmp-port-unreachable
-A DOCKER-USER -d 10.0.0.0/8 ! -i eth0 -m comment --comment "tsf-egress-guard" -j REJECT --reject-with icmp-port-unreachable
-A DOCKER-USER -d 172.16.0.0/12 ! -i eth0 -m comment --comment "tsf-egress-guard" -j REJECT --reject-with icmp-port-unreachable
-A DOCKER-USER -j RETURN
"#;
    let valid_v6 = r#"
-N DOCKER-USER
-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
-A DOCKER-USER -d fd07:b51a:cc66::/48 ! -i eth0 -m comment --comment "tsf-egress-guard" -j REJECT --reject-with icmp6-port-unreachable
-A DOCKER-USER -j RETURN
"#;
    assert_eq!(
        verify_egress_guard_rules(valid_v4, valid_v6),
        EgressGuardStatus::Verified
    );

    // Default wiped OrbStack chain after `orbctl stop && orbctl start`
    let wiped = "-N DOCKER-USER\n-A DOCKER-USER -j ACCEPT\n";
    assert!(matches!(
        verify_egress_guard_rules(wiped, wiped),
        EgressGuardStatus::Missing { .. }
    ));

    // Missing IPv6 rule fails closed
    assert!(matches!(
        verify_egress_guard_rules(valid_v4, wiped),
        EgressGuardStatus::Missing { .. }
    ));
}

#[test]
fn parse_docker_oom_inspect_and_write_zstd_check_archive_roundtrip() {
    assert!(parse_docker_oom_inspect("true 137").is_oom());
    assert!(parse_docker_oom_inspect("false 137").is_oom());
    assert!(!parse_docker_oom_inspect("false 1").is_oom());
    assert!(!parse_docker_oom_inspect("false 0").is_oom());

    let dir = TempDir::new().unwrap();
    let run_id = RunId::from_parts(1_765_300_000_000, 99);
    let log_text = "step[unit]: running 42 tests\nall passed!\n";
    let manifest = RunArchiveManifest {
        run_id: run_id.to_string(),
        workitem_id: Some("workitem/mikeacjones/demo/pr/1".into()),
        project_id: "demo".into(),
        task: "check".into(),
        head_sha: Some("deadbeef".into()),
        base_sha: Some("cafebabe".into()),
        passed: true,
        fault_code: None,
        duration_ms: 420,
        started_at_ms: 1_765_300_000_000,
        finished_at_ms: 1_765_300_000_420,
    };

    let paths = write_check_archive_zst(dir.path(), run_id, log_text.as_bytes(), &manifest)
        .expect("write zstd check archive");
    assert!(paths.check_log_zst.exists());
    assert!(paths.manifest_json.exists());

    let compressed = std::fs::read(&paths.check_log_zst).unwrap();
    let decompressed = zstd::decode_all(compressed.as_slice()).expect("valid zstd stream");
    assert_eq!(String::from_utf8(decompressed).unwrap(), log_text);

    let parsed_manifest: RunArchiveManifest =
        serde_json::from_slice(&std::fs::read(&paths.manifest_json).unwrap()).unwrap();
    assert_eq!(parsed_manifest, manifest);
}

fn docker_available() -> bool {
    Command::new("docker")
        .arg("info")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn init_local_origin_repo(dir: &Path) -> String {
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    run_git(&["init", "--initial-branch=main"]);
    std::fs::write(
        dir.join(".tsf.toml"),
        r#"version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 5
caches = []
[git]
base_branch = "main"
branch_prefix = "tsf/"
[preflight]
require_bins = ["sh", "git"]
commands = ["git --version"]
[[checks]]
name = "smoke"
tier = "hermetic"
cmd = "test -f hello.txt && grep -q 'hello orbstack' hello.txt"
"#,
    )
    .unwrap();
    std::fs::write(dir.join("hello.txt"), "hello orbstack\n").unwrap();
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "initial"]);
    run_git(&["rev-parse", "HEAD"])
}

#[tokio::test]
async fn orbstack_live_egress_guard_cgroup_caps_and_bare_mirror_streaming() {
    if !docker_available() {
        eprintln!("skipping live OrbStack test: docker daemon not available");
        return;
    }

    let runner = DockerRunner::new(DockerRunnerConfig::default());

    // 1. Reconcile and verify DOCKER-USER tsf-egress-guard inside OrbStack Linux VM
    runner
        .reconcile_egress_guard()
        .await
        .expect("reconcile DOCKER-USER tsf-egress-guard");
    assert_eq!(
        runner
            .verify_egress_guard()
            .await
            .expect("verify egress guard"),
        EgressGuardStatus::Verified
    );

    // 2. Prepare a local bare mirror in an isolated temp dir (zero mutation of host state dir)
    let tmp = TempDir::new().unwrap();
    let origin_dir = tmp.path().join("origin");
    std::fs::create_dir_all(&origin_dir).unwrap();
    let head_sha = init_local_origin_repo(&origin_dir);

    let mirrors = BareMirrorStore::in_state_dir(tmp.path());
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "orb-smoke".into(),
            remote_url: origin_dir.display().to_string(),
            auth: GitAuth::None,
            extra_refspecs: vec![],
            target_rev: Some(head_sha.clone()),
        })
        .expect("sync local mirror");

    let mut tar_bytes = Vec::new();
    mirrors
        .stream_checkout_tar(
            &CheckoutStreamRequest {
                owner: "mikeacjones".into(),
                repo: "orb-smoke".into(),
                commit_sha: head_sha.clone(),
                extra_shas: vec![],
                extra_refs: Vec::new(),
                workspace_dir_name: Some("orb-smoke".into()),
                remote_url: Some(origin_dir.display().to_string()),
            },
            &mut tar_bytes,
        )
        .expect("stream checkout tar");

    // 3. Start labeled disposable container, assert cgroup v2 limits + egress block + tar exec-i
    let run_id = RunId::from_parts(1_765_300_123_456, 777);
    let container_name = run_id.runner_name();
    let spec = RunnerContainerSpec {
        run_id,
        workitem_id: Some("workitem/mikeacjones/orb-smoke/pr/1".into()),
        pool: RunnerPool::LinuxStandard,
        image: runner.config().image.clone(),
        caches: vec![],
        env: vec![],
    };

    let started = runner.start_container(&spec).await.expect("start container");
    assert_eq!(started, container_name);

    // Ensure cleanup even on assertion failure
    let test_result = async {
        // Verify cgroup v2 8 GiB memory cap (8589934592) and 1024 pids limit
        let cgroup_out = runner
            .exec_shell(
                &container_name,
                None,
                "cat /sys/fs/cgroup/memory.max && cat /sys/fs/cgroup/pids.max",
            )
            .await
            .expect("inspect cgroup v2 limits");
        assert_eq!(cgroup_out.exit_code, Some(0));
        assert!(
            cgroup_out.combined_output.contains("8589934592"),
            "expected 8 GiB memory.max, got: {}",
            cgroup_out.combined_output
        );
        assert!(
            cgroup_out.combined_output.contains("1024"),
            "expected 1024 pids.max, got: {}",
            cgroup_out.combined_output
        );

        // Verify host.docker.internal (0.250.250.254) egress is actively REJECTED
        let egress_probe = runner
            .exec_shell(
                &container_name,
                None,
                "bash -c 'exec 3<>/dev/tcp/0.250.250.254/7333' 2>&1; echo EXIT=$?",
            )
            .await
            .expect("probe host egress rejection");
        assert!(
            !egress_probe.combined_output.contains("EXIT=0"),
            "host loopback 0.250.250.254 MUST be rejected by tsf-egress-guard, got: {}",
            egress_probe.combined_output
        );

        // Stream bare mirror tar via `docker exec -i` into /workspace and run check
        runner
            .stream_tar_to_workspace(&container_name, &tar_bytes)
            .await
            .expect("stream tar into /workspace");

        let check_out = runner
            .exec_shell(
                &container_name,
                Some("/workspace/orb-smoke"),
                "git rev-parse HEAD && test -f hello.txt && grep -q 'hello orbstack' hello.txt",
            )
            .await
            .expect("run check inside container");
        assert_eq!(
            check_out.exit_code,
            Some(0),
            "check output: {}",
            check_out.combined_output
        );
        assert!(check_out.combined_output.contains(&head_sha));
    }
    .await;

    runner
        .remove_container(&container_name)
        .await
        .expect("cleanup disposable test container");
    test_result
}

#[tokio::test]
async fn isolated_process_group_spawn_assigns_distinct_pgid_and_graceful_deadline_yield() {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tsf_adapters::process::{
        DeadlineYieldOptions, SpawnedProcessInfo, current_process_group_id,
        run_child_with_deadline_yield_opts,
    };
    use tsf_adapters::runner::Runner;

    // Verify DockerRunner is object-safe behind `Arc<dyn Runner>` (ADR-0005).
    let runner_trait_obj: Arc<dyn Runner> = DockerRunner::new(DockerRunnerConfig::default()).into();
    assert!(!runner_trait_obj.image().is_empty());

    let own_pid = std::process::id() as i32;
    let own_pgid = current_process_group_id();
    let captured: Arc<Mutex<Option<SpawnedProcessInfo>>> = Arc::new(Mutex::new(None));
    let captured_cb = Arc::clone(&captured);

    let mut cmd = tokio::process::Command::new("sh");
    cmd.args(["-c", "trap 'echo CAUGHT_INT; exit 0' INT; echo READY; sleep 30"]);

    let outcome = run_child_with_deadline_yield_opts(
        cmd,
        DeadlineYieldOptions {
            deadline_budget: Duration::from_millis(200),
            sigint_grace: Duration::from_secs(2),
            on_spawn: Some(Box::new(move |info| {
                *captured_cb.lock().unwrap() = Some(info);
            })),
            on_sigint: None,
            on_sigterm: None,
        },
    )
    .await
    .expect("run child with isolated pgid");

    let info = captured
        .lock()
        .unwrap()
        .expect("on_spawn must report child pgid");
    assert_eq!(info.pid, info.pgid);
    assert_ne!(info.pgid, own_pid);
    assert_ne!(info.pgid, own_pgid);
    assert_eq!(outcome.spawned_pgid, Some(info.pgid));
    assert!(outcome.deadline_exceeded);
    assert!(outcome.sent_sigint);
    assert!(!outcome.sent_sigterm);
    assert!(
        outcome.stdout.contains("CAUGHT_INT"),
        "expected child to trap SIGINT cleanly, got: {}",
        outcome.stdout
    );
}

#[tokio::test]
async fn docker_stream_file_to_guest_empty_bytes_omits_dash_i_and_enforces_io_timeout() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::time::{Duration, Instant};
    use tsf_adapters::runner::RunnerError;

    let tmp = TempDir::new().unwrap();
    let log_path = tmp.path().join("docker-args.log");
    let fake_docker = tmp.path().join("fake-docker");
    let script = format!(
        r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> '{log}'
case "$*" in
  *hang-target*)
    sleep 30
    ;;
esac
exit 0
"#,
        log = log_path.display()
    );
    std::fs::write(&fake_docker, script).unwrap();
    std::fs::set_permissions(&fake_docker, std::fs::Permissions::from_mode(0o755)).unwrap();

    let runner = DockerRunner::new(DockerRunnerConfig {
        docker_bin: fake_docker,
        image: DEFAULT_LINUX_RUNNER_IMAGE.into(),
    })
    .with_io_timeouts(Duration::from_millis(150), Duration::from_millis(150));

    // 1. Empty bytes fast path must NEVER pass `-i` or `cat >`, and must preserve chmod + chown.
    runner
        .stream_file_to_guest(
            "tsf-run-empty-test",
            "/run/agy-cli.log",
            &[],
            "0666",
            Some("runner:runner"),
        )
        .await
        .expect("empty stream_file_to_guest succeeds");

    // 2. Non-empty bytes still streams via `-i` and `cat >`.
    runner
        .stream_file_to_guest(
            "tsf-run-empty-test",
            "/run/settings.json",
            b"{}",
            "0644",
            Some("runner:runner"),
        )
        .await
        .expect("non-empty stream_file_to_guest succeeds");

    let logged = std::fs::read_to_string(&log_path).unwrap();
    let lines: Vec<&str> = logged.lines().collect();
    assert_eq!(lines.len(), 2, "expected 2 docker invocations:\n{logged}");

    let empty_line = lines[0];
    assert!(
        !empty_line.contains(" -i "),
        "empty stream_file_to_guest must NOT pass -i: {empty_line}"
    );
    assert!(
        !empty_line.contains("cat >"),
        "empty stream_file_to_guest must NOT invoke `cat >`: {empty_line}"
    );
    assert!(
        empty_line.contains(": > '/run/agy-cli.log'"),
        "empty stream_file_to_guest must truncate via `: >`: {empty_line}"
    );
    assert!(
        empty_line.contains("chmod 0666 '/run/agy-cli.log'")
            && empty_line.contains("chown runner:runner '/run/agy-cli.log'"),
        "empty stream_file_to_guest must preserve chmod & chown: {empty_line}"
    );

    let nonempty_line = lines[1];
    assert!(
        nonempty_line.contains(" -i ") && nonempty_line.contains("cat > '/run/settings.json'"),
        "non-empty stream_file_to_guest must still use `-i` and `cat >`: {nonempty_line}"
    );

    // 3. Hung setup command must time out promptly with RunnerError::SetupIoTimeout.
    let started = Instant::now();
    let err = runner
        .stream_file_to_guest(
            "tsf-run-empty-test",
            "/run/hang-target.log",
            &[],
            "0666",
            None,
        )
        .await
        .expect_err("hung setup command must time out");
    assert!(
        matches!(err, RunnerError::SetupIoTimeout { .. }),
        "expected RunnerError::SetupIoTimeout, got: {err:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "setup I/O timeout took too long: {:?}",
        started.elapsed()
    );
}

#[test]
fn blood_cache_mounts_only_downloaded_packages_never_mutable_workspace_store() {
    let mounts = tsf_adapters::runner::linux_cache_volume_mounts(RunnerCache::Blood);
    assert_eq!(mounts, &[("tsf-cache-blood-pkg", "/home/runner/.cache/blood/v1/pkgs")]);
    assert!(
        mounts.iter().all(|(_, guest)| {
            !guest.ends_with(".cache/blood")
                && !guest.ends_with(".cache/blood/v1")
                && !guest.contains(".cache/blood/v1/ws")
        }),
        "Fix #45/#62a: ~/.cache/blood root and mutable v1/ws stores must never be shared across containers (only v1/pkgs)"
    );
}

