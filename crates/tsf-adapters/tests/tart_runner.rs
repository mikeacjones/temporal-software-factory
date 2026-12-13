//! Hermetic integration tests for `TartRunner` (`macos-xcode`), Gate-0 `softnet` SUID
//! preflight, `tart exec` readiness timeout & two-step teardown, `vsock` `McpRelaySession::spawn_tart_exec`,
//! Gate-0 `[[simulator.devices]]` provisioning/boot (`90s` bound) + zero-Apple-Developer-cert guard,
//! and `StageRunnerHome` `MobileBuildMCP` Sentry-disabled MCP configuration (`#34` AC 1).

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command as TokioCommand;
use tsf_adapters::host_checks::DEFAULT_SOFTNET_PATH;
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::mcp_broker::{
    BrokerContextData, ContextItem, GuestFileReader, HostMcpBroker, HostMcpBrokerConfig,
    McpRelaySession, NoopGuestProposalValidator, locate_or_build_native_relay_binary,
};
use tsf_adapters::runner::{RunnerContainerSpec, EgressGuardStatus, Runner, RunnerError};
use tsf_adapters::stage_home::{
    StageRunnerHomeRequest, build_agy_workspace_hooks_json_for_hooks_path,
    build_agy_workspace_mcp_json_for_pool, build_claude_mcp_json_for_pool,
    build_claude_settings_json_for_hooks_path, stage_runner_home,
};
use tsf_adapters::tart_runner::{
    DEFAULT_TART_BASE_IMAGE, TART_GUEST_HOME, TART_GUEST_RUN_DIR, TART_GUEST_WORKSPACE_ROOT,
    TartRunner, TartRunnerConfig, provision_and_boot_simulators, verify_macos_zero_apple_certs,
};
use tsf_policy::config::{RunnerCache, RunnerPool, SimulatorDeviceConfig};
use tsf_policy::harness::HarnessKind;
use tsf_policy::id::RunId;
use tsf_policy::mcp::AgentTaskRole;
use tsf_policy::triage::PreflightFailure;

const TEST_RUN_ULID: &str = "01JQXK7G2M8V9N3P4R5S6T7W8Y";

struct EmptyGuestFiles;

impl GuestFileReader for EmptyGuestFiles {
    fn read_guest_file<'a>(
        &'a self,
        _guest_path: &'a str,
        _max_bytes: usize,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, String>> + Send + 'a>>
    {
        Box::pin(async { Err("unused".into()) })
    }
}

fn write_executable(path: &std::path::Path, script: &str) {
    fs::write(path, script).expect("write script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod 0755");
}

#[tokio::test]
async fn gate0_softnet_suid_verification_rejects_non_suid_binary_and_accepts_host_softnet() {
    let tmp = TempDir::new().expect("tempdir");
    let fake_softnet = tmp.path().join("softnet-unprivileged");
    write_executable(&fake_softnet, "#!/bin/sh\nexit 0\n");

    let bad_runner = TartRunner::new(TartRunnerConfig {
        softnet_bin: fake_softnet,
        ..TartRunnerConfig::default()
    });
    let status = bad_runner
        .verify_egress_guard()
        .await
        .expect("verify_egress_guard should return status");
    match status {
        EgressGuardStatus::SoftnetPermissionsInvalid { detail } => {
            assert!(detail.contains("04755"), "unexpected detail: {detail}");
        }
        other => panic!("expected SoftnetPermissionsInvalid, got {other:?}"),
    }

    let host_softnet = PathBuf::from(DEFAULT_SOFTNET_PATH);
    if host_softnet.exists() {
        let host_runner = TartRunner::new(TartRunnerConfig {
            softnet_bin: host_softnet,
            ..TartRunnerConfig::default()
        });
        assert_eq!(
            host_runner.verify_egress_guard().await.unwrap(),
            EgressGuardStatus::Verified
        );
    }
}

#[tokio::test]
async fn tart_runner_lifecycle_clones_sets_cpu_ram_runs_softnet_injects_signing_env_and_tears_down_in_two_steps()
 {
    let tmp = TempDir::new().expect("tempdir");
    let log_file = tmp.path().join("tart-calls.log");
    let guest_fs = tmp.path().join("guest-root");
    fs::create_dir_all(&guest_fs).expect("guest root");

    let fake_tart = tmp.path().join("fake-tart.sh");
    let script = format!(
        r#"#!/bin/bash
set -euo pipefail
LOG="{log}"
GUEST="{guest}"
echo "$*" >> "$LOG"

sub="${{1:-}}"
shift || true
case "$sub" in
  clone|set|delete)
    exit 0
    ;;
  stop)
    exit 0
    ;;
  run)
    # Stay alive until killed or stopped
    sleep 30
    exit 0
    ;;
  exec)
    interactive=0
    if [ "${{1:-}}" = "-i" ]; then
      interactive=1
      shift
    fi
    vm="$1"
    shift
    if [ "$1" = "true" ]; then
      exit 0
    fi
    # Map /Users/admin and /usr/local inside $GUEST for file-streaming assertions
    export TSF_FAKE_GUEST_ROOT="$GUEST"
    if [ "$1" = "sudo" ]; then
      shift
    fi
    exec "$@"
    ;;
  *)
    echo "unknown fake tart subcommand: $sub" >&2
    exit 2
    ;;
esac
"#,
        log = log_file.display(),
        guest = guest_fs.display(),
    );
    write_executable(&fake_tart, &script);

    let runner = TartRunner::new(TartRunnerConfig {
        tart_bin: fake_tart,
        base_image: DEFAULT_TART_BASE_IMAGE.to_string(),
        exec_ready_timeout: Duration::from_secs(5),
        exec_ready_poll_interval: Duration::from_millis(20),
        ..TartRunnerConfig::default()
    });

    assert_eq!(runner.runner_kind(), "tart");
    assert_eq!(runner.guest_home(), TART_GUEST_HOME);
    assert_eq!(runner.guest_workspace_root(), TART_GUEST_WORKSPACE_ROOT);
    assert_eq!(runner.guest_run_dir(), TART_GUEST_RUN_DIR);
    assert_eq!(runner.guest_user(), None);
    assert_eq!(runner.guest_chown(), None);

    let run_id: RunId = TEST_RUN_ULID.parse().unwrap();

    // Linux pools must be rejected on TartRunner.
    let linux_spec = RunnerContainerSpec {
        run_id,
        workitem_id: None,
        pool: RunnerPool::LinuxStandard,
        image: DEFAULT_TART_BASE_IMAGE.into(),
        caches: vec![],
        env: vec![],
    };
    assert!(matches!(
        runner.start_container(&linux_spec).await,
        Err(RunnerError::UnsupportedPool(RunnerPool::LinuxStandard))
    ));

    let macos_spec = RunnerContainerSpec {
        run_id,
        workitem_id: Some("mikeacjones/IronPath#1".into()),
        pool: RunnerPool::MacosXcode,
        image: DEFAULT_TART_BASE_IMAGE.into(),
        caches: vec![RunnerCache::Swiftpm],
        env: vec![("CUSTOM_VAR".into(), "ironpath".into())],
    };
    let vm_name = runner
        .start_container(&macos_spec)
        .await
        .expect("start_container should succeed");
    assert_eq!(vm_name, run_id.runner_name());
    assert_eq!(
        vm_name,
        format!("tsf-run-{}", TEST_RUN_ULID.to_ascii_lowercase())
    );

    // Verify default Simulator ad-hoc signing + Sentry-disabled env + custom env + PATH injection.
    let env_out = runner
        .exec_shell(
            &vm_name,
            None,
            "printf 'SIGN=%s|AD_HOC=%s|IDENTITY=%s|SENTRY=%s|CUSTOM=%s|PATH=%s' \"$CODE_SIGNING_ALLOWED\" \"$AD_HOC_CODE_SIGNING_ALLOWED\" \"$CODE_SIGN_IDENTITY\" \"$SENTRY_DISABLED\" \"$CUSTOM_VAR\" \"$PATH\"",
        )
        .await
        .expect("exec_shell");
    assert_eq!(env_out.exit_code, Some(0));
    assert!(env_out.combined_output.contains("SIGN=YES"));
    assert!(env_out.combined_output.contains("AD_HOC=YES"));
    assert!(env_out.combined_output.contains("IDENTITY=-"));
    assert!(env_out.combined_output.contains("SENTRY=true"));
    assert!(env_out.combined_output.contains("CUSTOM=ironpath"));
    assert!(
        env_out
            .combined_output
            .contains("/Users/admin/.local/bin:/opt/homebrew/bin")
    );

    // Verify path translation helper maps read-only `/` paths onto writable APFS Data paths.
    assert_eq!(
        runner.translate_guest_path("/workspace/IronPath"),
        "/Users/admin/workspace/IronPath"
    );
    assert_eq!(
        runner.translate_guest_path("/run/mcp.json"),
        "/Users/admin/.tsf-run/mcp.json"
    );

    runner
        .remove_container(&vm_name)
        .await
        .expect("remove_container");

    let log = fs::read_to_string(&log_file).expect("read tart log");
    let lines: Vec<&str> = log.lines().collect();
    assert!(
        lines
            .iter()
            .any(|l| *l == format!("clone tsf-macos-xcode-27.2 {vm_name}")),
        "missing tart clone in log:\n{log}"
    );
    assert!(
        lines
            .iter()
            .any(|l| *l == format!("set {vm_name} --cpu 6 --memory 24576")),
        "missing singular --cpu 6 --memory 24576 in log:\n{log}"
    );
    assert!(
        lines.iter().any(|l| {
            *l == format!(
                "run --no-graphics --net-softnet --root-disk-opts=caching=cached,sync=none {vm_name}"
            )
        }),
        "missing tart run --no-graphics --net-softnet in log:\n{log}"
    );

    let stop_idx = lines
        .iter()
        .position(|l| *l == format!("stop --timeout 1 {vm_name}"))
        .expect("missing tart stop --timeout 1");
    let delete_idx = lines
        .iter()
        .position(|l| *l == format!("delete {vm_name}"))
        .expect("missing tart delete");
    assert!(
        stop_idx < delete_idx,
        "tart stop --timeout 1 must execute strictly before tart delete:\n{log}"
    );
}

#[tokio::test]
async fn tart_runner_exec_readiness_timeout_cleans_up_vm_in_two_steps() {
    let tmp = TempDir::new().expect("tempdir");
    let log_file = tmp.path().join("tart-timeout.log");
    let fake_tart = tmp.path().join("fake-tart-unready.sh");
    let script = format!(
        r#"#!/bin/bash
echo "$*" >> "{log}"
sub="${{1:-}}"
case "$sub" in
  clone|set|stop|delete) exit 0 ;;
  run) sleep 30; exit 0 ;;
  exec) exit 1 ;;
esac
"#,
        log = log_file.display()
    );
    write_executable(&fake_tart, &script);

    let runner = TartRunner::new(TartRunnerConfig {
        tart_bin: fake_tart,
        exec_ready_timeout: Duration::from_millis(160),
        exec_ready_poll_interval: Duration::from_millis(30),
        ..TartRunnerConfig::default()
    });

    let run_id: RunId = TEST_RUN_ULID.parse().unwrap();
    let spec = RunnerContainerSpec {
        run_id,
        workitem_id: None,
        pool: RunnerPool::MacosXcode,
        image: DEFAULT_TART_BASE_IMAGE.into(),
        caches: vec![],
        env: vec![],
    };

    let err = runner
        .start_container(&spec)
        .await
        .expect_err("unready tart exec must time out");
    assert!(
        matches!(err, RunnerError::ExecReadinessTimeout { .. }),
        "expected ExecReadinessTimeout, got {err:?}"
    );

    let vm_name = run_id.runner_name();
    let log = fs::read_to_string(&log_file).expect("read timeout log");
    let lines: Vec<&str> = log.lines().collect();
    let stop_idx = lines
        .iter()
        .position(|l| *l == format!("stop --timeout 1 {vm_name}"))
        .expect("timeout must trigger tart stop --timeout 1");
    let delete_idx = lines
        .iter()
        .position(|l| *l == format!("delete {vm_name}"))
        .expect("timeout must trigger tart delete");
    assert!(stop_idx < delete_idx);
}

#[tokio::test]
async fn mcp_relay_session_spawn_tart_exec_bridges_vsock_stdio_with_zero_tcp_ports() {
    let relay_bin = locate_or_build_native_relay_binary().expect("native darwin relay binary");
    let tmp = TempDir::new().expect("tempdir");
    let sock_path = tmp.path().join("tsf-mcp-tart.sock");
    let fake_tart = tmp.path().join("fake-tart-relay.sh");
    let script = format!(
        r#"#!/bin/bash
set -euo pipefail
# Expect: exec -i <vm_name> <guest_relay_path> serve <sock_path>
if [ "$1" != "exec" ] || [ "$2" != "-i" ]; then
  echo "expected tart exec -i, got: $*" >&2
  exit 2
fi
shift 3 # exec -i <vm_name>
shift 1 # <guest_relay_path> -> substitute real native host relay binary
exec "{relay}" "$@"
"#,
        relay = relay_bin.display()
    );
    write_executable(&fake_tart, &script);

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(tmp.path().join("runs-ledger.db")).expect("open ledger"),
    ));
    let broker = HostMcpBroker::new(HostMcpBrokerConfig {
        run_id: TEST_RUN_ULID.parse().unwrap(),
        project_id: "ironpath".into(),
        role: AgentTaskRole::Implement,
        state_dir: tmp.path().to_path_buf(),
        max_screenshots: 5,
        immutable_globs: vec![],
        ledger,
        context_data: BrokerContextData {
            issue_comments: vec![ContextItem {
                id: "c1".into(),
                summary: "Render workout chart in SwiftUI".into(),
                unresolved: false,
            }],
            ..Default::default()
        },
        guest_files: Arc::new(EmptyGuestFiles),
        proposal_validator: Arc::new(NoopGuestProposalValidator),
        on_heartbeat: None,
    });

    let session = McpRelaySession::spawn_tart_exec(
        &fake_tart,
        "tsf-run-test",
        "/usr/local/bin/tsf-mcp-relay",
        sock_path.to_str().unwrap(),
        broker.clone(),
    )
    .await
    .expect("spawn_tart_exec handshake");

    // Connect a real `tsf-mcp-relay connect <sock>` client and perform an MCP initialize + tools/call roundtrip.
    let mut client = TokioCommand::new(&relay_bin)
        .arg("connect")
        .arg(&sock_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn relay connect");

    let mut c_in = client.stdin.take().unwrap();
    let mut c_out = BufReader::new(client.stdout.take().unwrap()).lines();

    c_in.write_all(
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"test\",\"version\":\"0.1\"}}}\n",
    )
    .await
    .unwrap();
    c_in.flush().await.unwrap();
    let init_line = c_out.next_line().await.unwrap().expect("init response");
    assert!(init_line.contains("tsf-host-mcp-broker"), "{init_line}");

    c_in.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await
        .unwrap();
    c_in.write_all(
        b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"get_context\",\"arguments\":{\"kind\":\"issue_comments\"}}}\n",
    )
    .await
    .unwrap();
    c_in.flush().await.unwrap();

    let call_line = c_out
        .next_line()
        .await
        .unwrap()
        .expect("tools/call response");
    assert!(
        call_line.contains("Render workout chart in SwiftUI"),
        "{call_line}"
    );
    assert_eq!(broker.mcp_call_count(), 1);

    drop(c_in);
    let _ = client.kill().await;
    session.shutdown().await;
}

#[tokio::test]
async fn gate0_simulator_provisioning_boots_unpaired_ios_and_watchos_enforces_90s_bound_and_checks_zero_certs()
 {
    let tmp = TempDir::new().expect("tempdir");
    let sim_log = tmp.path().join("simctl.log");
    let fake_tart = tmp.path().join("fake-tart-sim.sh");
    let script = format!(
        r#"#!/bin/bash
set -euo pipefail
sub="${{1:-}}"
shift || true
case "$sub" in
  exec)
    if [ "${{1:-}}" = "-i" ]; then shift; fi
    shift # vm
    # Intercept bash -c command
    if [ "${{1:-}}" = "bash" ] && [ "${{2:-}}" = "-c" ]; then
      cmd="$3"
      export TSF_SIM_LOG="{sim_log}"
      # Prepend a bin shim dir with fake xcrun and security
      export PATH="{shim_dir}:$PATH"
      exec bash -c "$cmd"
    fi
    exec "$@"
    ;;
  *) exit 0 ;;
esac
"#,
        sim_log = sim_log.display(),
        shim_dir = tmp.path().display(),
    );
    write_executable(&fake_tart, &script);

    let fake_security = tmp.path().join("security");
    write_executable(
        &fake_security,
        r#"#!/bin/bash
if [ "${TSF_FAKE_CERT_LEAK:-0}" = "1" ]; then
  echo '  1) ABCDEF123456 "Apple Development: Leak (TEAMID)"'
  echo '     1 valid identities found'
else
  echo '     0 valid identities found'
fi
"#,
    );

    let fake_xcrun = tmp.path().join("xcrun");
    write_executable(
        &fake_xcrun,
        r#"#!/bin/bash
echo "$*" >> "$TSF_SIM_LOG"
# Expect: simctl <op> ...
shift # simctl
op="$1"
shift
case "$op" in
  list)
    cat <<'JSON'
{
  "devices": {
    "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
      {
        "udid": "7D804C64-F218-4B6F-B3D1-5DFEC4ED968A",
        "name": "iPhone 18 Pro",
        "state": "Shutdown",
        "isAvailable": true
      }
    ],
    "com.apple.CoreSimulator.SimRuntime.watchOS-27-2": []
  }
}
JSON
    ;;
  create)
    echo "WATCH-UDID-1111-2222"
    ;;
  boot)
    exit 0
    ;;
  bootstatus)
    if [ "${TSF_FAKE_SIM_HANG:-0}" = "1" ]; then
      sleep 5
    fi
    exit 0
    ;;
  pair)
    exit 0
    ;;
  *)
    exit 1
    ;;
esac
"#,
    );

    let runner = TartRunner::new(TartRunnerConfig {
        tart_bin: fake_tart,
        ..TartRunnerConfig::default()
    });

    // 1. Zero-Apple-Developer-certificate verification passes on 0 identities.
    verify_macos_zero_apple_certs(&runner, "tsf-run-sim")
        .await
        .expect("0 identities must pass");

    // 2. Provision & boot iPhone 18 Pro (existing) + unpaired Apple Watch Series 12 (created).
    let devices = vec![
        SimulatorDeviceConfig {
            name: "iPhone 18 Pro".into(),
            device_type: "com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro".into(),
            runtime: "com.apple.CoreSimulator.SimRuntime.iOS-27-2".into(),
            paired: false,
            boot: true,
        },
        SimulatorDeviceConfig {
            name: "Apple Watch Series 12 (46mm)".into(),
            device_type: "com.apple.CoreSimulator.SimDeviceType.Apple-Watch-Series-12-46mm".into(),
            runtime: "com.apple.CoreSimulator.SimRuntime.watchOS-27-2".into(),
            paired: false,
            boot: true,
        },
    ];

    let provisioned =
        provision_and_boot_simulators(&runner, "tsf-run-sim", &devices, Duration::from_secs(5))
            .await
            .expect("provision_and_boot_simulators");
    assert_eq!(provisioned.len(), 2);
    assert_eq!(provisioned[0].udid, "7D804C64-F218-4B6F-B3D1-5DFEC4ED968A");
    assert!(!provisioned[0].created);
    assert!(provisioned[0].booted);
    assert_eq!(provisioned[1].udid, "WATCH-UDID-1111-2222");
    assert!(provisioned[1].created);
    assert!(provisioned[1].booted);

    let log = fs::read_to_string(&sim_log).expect("simctl log");
    assert!(log.contains("simctl create Apple Watch Series 12 (46mm)"));
    assert!(log.contains("simctl boot 7D804C64-F218-4B6F-B3D1-5DFEC4ED968A"));
    assert!(log.contains("simctl bootstatus 7D804C64-F218-4B6F-B3D1-5DFEC4ED968A -b"));
    assert!(log.contains("simctl boot WATCH-UDID-1111-2222"));
    assert!(log.contains("simctl bootstatus WATCH-UDID-1111-2222 -b"));
    assert!(
        !log.contains("simctl pair"),
        "unpaired watchOS + iOS devices must NOT invoke simctl pair:\n{log}"
    );

    // 3. Enforce bootstatus timeout -> PreflightFailure::SimulatorBootFailed.
    write_executable(
        &fake_xcrun,
        r#"#!/bin/bash
shift # simctl
op="$1"
case "$op" in
  list)
    echo '{"devices":{"com.apple.CoreSimulator.SimRuntime.iOS-27-2":[{"udid":"UDID-1","name":"iPhone 18 Pro","state":"Shutdown","isAvailable":true}]}}'
    ;;
  boot) exit 0 ;;
  bootstatus) sleep 5; exit 0 ;;
esac
"#,
    );
    let boot_err = provision_and_boot_simulators(
        &runner,
        "tsf-run-sim",
        &devices[..1],
        Duration::from_millis(120),
    )
    .await
    .expect_err("hanging simctl bootstatus -b must fail closed");
    assert!(
        matches!(boot_err, PreflightFailure::SimulatorBootFailed(_)),
        "expected SimulatorBootFailed, got {boot_err:?}"
    );

    // 4. Reject leaked Apple Developer signing certificate in disposable Runner.
    write_executable(
        &fake_security,
        "#!/bin/bash\necho '  1) ABCDEF \"Apple Development: Leaked\"'\necho '     1 valid identities found'\n",
    );
    let cert_err = verify_macos_zero_apple_certs(&runner, "tsf-run-sim")
        .await
        .expect_err("leaked Apple Developer certificate must fail Gate 0");
    assert!(matches!(
        cert_err,
        PreflightFailure::PreflightCommandFailed { .. }
    ));
}

#[test]
fn stage_runner_home_macos_xcode_includes_sentry_disabled_mobilebuildmcp_and_apfs_data_paths() {
    let claude_linux: serde_json::Value =
        serde_json::from_str(&build_claude_mcp_json_for_pool(RunnerPool::LinuxStandard)).unwrap();
    assert!(claude_linux["mcpServers"]["tsf"].is_object());
    assert!(claude_linux["mcpServers"].get("mobilebuildmcp").is_none());

    let claude_macos: serde_json::Value =
        serde_json::from_str(&build_claude_mcp_json_for_pool(RunnerPool::MacosXcode)).unwrap();
    assert!(claude_macos["mcpServers"]["tsf"].is_object());
    let mb_claude = &claude_macos["mcpServers"]["mobilebuildmcp"];
    assert_eq!(mb_claude["command"], "mobilebuildmcp");
    assert_eq!(mb_claude["args"], serde_json::json!(["mcp"]));
    assert_eq!(mb_claude["env"]["SENTRY_DSN"], "");
    assert_eq!(mb_claude["env"]["SENTRY_DISABLED"], "true");
    assert_eq!(mb_claude["env"]["MOBILEBUILDMCP_DISABLE_TELEMETRY"], "1");
    assert_eq!(mb_claude["env"]["DO_NOT_TRACK"], "1");

    let agy_macos: serde_json::Value =
        serde_json::from_str(&build_agy_workspace_mcp_json_for_pool(RunnerPool::MacosXcode))
            .unwrap();
    assert!(agy_macos["mcpServers"]["tsf"].is_object());
    let mb_agy = &agy_macos["mcpServers"]["mobilebuildmcp"];
    assert_eq!(mb_agy["command"], "mobilebuildmcp");
    assert_eq!(mb_agy["args"], serde_json::json!(["mcp"]));
    assert_eq!(mb_agy["env"]["SENTRY_DSN"], "");
    assert_eq!(mb_agy["env"]["SENTRY_DISABLED"], "true");

    let macos_hooks_path = "/Users/admin/.tsf-run/hooks.ndjson";
    let claude_settings = build_claude_settings_json_for_hooks_path(macos_hooks_path);
    assert!(claude_settings.contains(macos_hooks_path));
    assert!(!claude_settings.contains("/run/hooks.ndjson"));

    let agy_hooks = build_agy_workspace_hooks_json_for_hooks_path("macOS prompt", macos_hooks_path);
    assert!(agy_hooks.contains(macos_hooks_path));
    assert!(!agy_hooks.contains("/run/hooks.ndjson"));

    // Verify plugin dir remapping from /home/runner -> /Users/admin.
    let tmp = TempDir::new().unwrap();
    let host_home = tmp.path().join("host-home");
    let plugin_leaf = host_home
        .join(".claude/plugins/cache/tsf-local/swift-helper/1.0.0/.claude-plugin");
    fs::create_dir_all(&plugin_leaf).unwrap();
    fs::write(plugin_leaf.join("plugin.json"), br#"{"name":"swift-helper"}"#).unwrap();

    let staged = stage_runner_home(&StageRunnerHomeRequest {
        run_id: TEST_RUN_ULID.parse().unwrap(),
        harness: HarnessKind::Claude,
        host_home_dir: host_home,
        state_dir: tmp.path().join("state"),
        cache_dir: tmp.path().join("cache"),
        secret_store: None,
        system_prompt: "test".into(),
    })
    .unwrap();
    assert_eq!(
        staged.claude_plugin_dirs_for_home(TART_GUEST_HOME),
        vec!["/Users/admin/.claude/plugins/cache/tsf-local/swift-helper/1.0.0".to_string()]
    );
}

#[tokio::test]
async fn tart_runner_hydrates_and_persists_macos_runner_caches_across_runs() {
    use tsf_adapters::prune::{FilesystemRunnerCacheBackend, RunnerCacheBackend};
    use tsf_adapters::tart_runner::macos_cache_guest_paths;

    for cache in [
        RunnerCache::Cargo,
        RunnerCache::Sccache,
        RunnerCache::Zig,
        RunnerCache::Gomod,
        RunnerCache::Pnpm,
        RunnerCache::Npm,
        RunnerCache::Uv,
        RunnerCache::Swiftpm,
        RunnerCache::Bundler,
    ] {
        let paths = macos_cache_guest_paths(cache);
        assert!(
            !paths.is_empty(),
            "every RunnerCache variant must map to >= 1 macOS guest cache path: {cache:?}"
        );
        for &(_, gp) in paths {
            assert!(
                !gp.contains("DerivedData") && !gp.ends_with("/target"),
                "macOS cache path must never share mutable DerivedData or Cargo target/: {gp}"
            );
        }
    }

    let tmp = TempDir::new().unwrap();
    let cache_root = tmp.path().join("runner-caches");
    let guest_run1 = tmp.path().join("guest-run1");
    let guest_run2 = tmp.path().join("guest-run2");
    fs::create_dir_all(&guest_run1).unwrap();
    fs::create_dir_all(&guest_run2).unwrap();
    let active_guest_ptr = tmp.path().join("active-guest-path");
    fs::write(&active_guest_ptr, guest_run1.display().to_string()).unwrap();

    let fake_tart = tmp.path().join("fake-tart-caches.sh");
    let script = format!(
        r#"#!/bin/bash
set -euo pipefail
sub="${{1:-}}"
shift || true
case "$sub" in
  clone|set|stop|delete) exit 0 ;;
  run) sleep 30; exit 0 ;;
  exec)
    if [ "${{1:-}}" = "-i" ]; then shift; fi
    vm="$1"
    shift
    if [ "$1" = "true" ]; then exit 0; fi
    export TSF_FAKE_GUEST_ROOT="$(cat "{ptr}")"
    exec "$@"
    ;;
  *) exit 2 ;;
esac
"#,
        ptr = active_guest_ptr.display()
    );
    write_executable(&fake_tart, &script);

    let runner = TartRunner::new(TartRunnerConfig {
        tart_bin: fake_tart,
        runner_caches_dir: Some(cache_root.clone()),
        exec_ready_timeout: Duration::from_secs(5),
        exec_ready_poll_interval: Duration::from_millis(20),
        ..TartRunnerConfig::default()
    });

    // Run 1 (cold cache): write SwiftPM and Cargo package files inside guest1, then tear down.
    let run1 = RunId::from_parts(1_765_400_100_000, 1);
    let spec1 = RunnerContainerSpec {
        run_id: run1,
        workitem_id: None,
        pool: RunnerPool::MacosXcode,
        image: DEFAULT_TART_BASE_IMAGE.into(),
        caches: vec![RunnerCache::Swiftpm, RunnerCache::Cargo],
        env: vec![],
    };
    let vm1 = runner.start_container(&spec1).await.unwrap();
    let populate = runner
        .exec_shell(
            &vm1,
            None,
            r#"mkdir -p "$TSF_FAKE_GUEST_ROOT/Users/admin/Library/Caches/org.swift.swiftpm/repositories" \
               "$TSF_FAKE_GUEST_ROOT/Users/admin/.cargo/registry" && \
               printf 'swiftpm-pkg-v1' > "$TSF_FAKE_GUEST_ROOT/Users/admin/Library/Caches/org.swift.swiftpm/repositories/pkg.txt" && \
               printf 'cargo-crate-v1' > "$TSF_FAKE_GUEST_ROOT/Users/admin/.cargo/registry/index.txt""#,
        )
        .await
        .unwrap();
    assert_eq!(populate.exit_code, Some(0));
    runner.remove_container(&vm1).await.unwrap();

    // Verify HostRunnerCacheBackend / FilesystemRunnerCacheBackend discovers `cargo` and `swiftpm`!
    let fs_backend = FilesystemRunnerCacheBackend::new(&cache_root);
    let listed = fs_backend.list_caches().unwrap();
    let names: Vec<&str> = listed.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"swiftpm"), "expected swiftpm cache dir, got {names:?}");
    assert!(names.contains(&"cargo"), "expected cargo cache dir, got {names:?}");

    // Run 2 (fresh cold-cloned VM guest_run2): start_container must hydrate both caches into guest2!
    fs::write(&active_guest_ptr, guest_run2.display().to_string()).unwrap();
    let run2 = RunId::from_parts(1_765_400_200_000, 2);
    let spec2 = RunnerContainerSpec {
        run_id: run2,
        workitem_id: None,
        pool: RunnerPool::MacosXcode,
        image: DEFAULT_TART_BASE_IMAGE.into(),
        caches: vec![RunnerCache::Swiftpm, RunnerCache::Cargo],
        env: vec![],
    };
    let vm2 = runner.start_container(&spec2).await.unwrap();
    let verify = runner
        .exec_shell(
            &vm2,
            None,
            r#"printf '%s|%s' \
               "$(cat "$TSF_FAKE_GUEST_ROOT/Users/admin/Library/Caches/org.swift.swiftpm/repositories/pkg.txt")" \
               "$(cat "$TSF_FAKE_GUEST_ROOT/Users/admin/.cargo/registry/index.txt")""#,
        )
        .await
        .unwrap();
    assert_eq!(verify.exit_code, Some(0));
    assert_eq!(verify.combined_output.trim(), "swiftpm-pkg-v1|cargo-crate-v1");
    runner.remove_container(&vm2).await.unwrap();
}

#[tokio::test]
async fn tart_stream_file_to_guest_empty_bytes_omits_dash_i_and_enforces_io_timeout() {
    use std::time::Instant;

    let tmp = TempDir::new().unwrap();
    let log_path = tmp.path().join("tart-args.log");
    let fake_tart = tmp.path().join("fake-tart-io");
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
    write_executable(&fake_tart, &script);

    let runner = TartRunner::new(TartRunnerConfig {
        tart_bin: fake_tart,
        ..TartRunnerConfig::default()
    })
    .with_io_timeouts(Duration::from_millis(150), Duration::from_millis(150));

    // 1. Empty bytes fast path must omit `-i` and `cat >` and use `: >` while preserving chmod/chown.
    runner
        .stream_file_to_guest("tsf-run-tart-empty", "/run/agy-cli.log", &[], "0666", None)
        .await
        .expect("empty tart stream_file_to_guest succeeds");

    // 2. Non-empty bytes still passes `-i` and `cat >`.
    runner
        .stream_file_to_guest(
            "tsf-run-tart-empty",
            "/usr/local/bin/tsf-mcp-relay",
            b"elf",
            "0755",
            Some("root:wheel"),
        )
        .await
        .expect("non-empty tart stream_file_to_guest succeeds");

    let logged = fs::read_to_string(&log_path).unwrap();
    let lines: Vec<&str> = logged.lines().collect();
    assert_eq!(lines.len(), 2, "expected 2 tart invocations:\n{logged}");

    let empty_line = lines[0];
    assert!(
        !empty_line.contains(" -i "),
        "empty tart stream_file_to_guest must NOT pass -i: {empty_line}"
    );
    assert!(
        !empty_line.contains("cat >"),
        "empty tart stream_file_to_guest must NOT invoke `cat >`: {empty_line}"
    );
    assert!(
        empty_line.contains(": > '/Users/admin/.tsf-run/agy-cli.log'")
            && empty_line.contains("chmod 0666 '/Users/admin/.tsf-run/agy-cli.log'"),
        "empty tart stream_file_to_guest must truncate via `: >` with chmod: {empty_line}"
    );

    let nonempty_line = lines[1];
    assert!(
        nonempty_line.contains(" -i ")
            && nonempty_line.contains("cat > '/usr/local/bin/tsf-mcp-relay'")
            && nonempty_line.contains("chown root:wheel '/usr/local/bin/tsf-mcp-relay'"),
        "non-empty tart stream_file_to_guest must use `-i`, `cat >`, and sudo chown: {nonempty_line}"
    );

    // 3. Hung tart setup I/O must time out promptly with RunnerError::SetupIoTimeout.
    let started = Instant::now();
    let err = runner
        .stream_file_to_guest("tsf-run-tart-empty", "/run/hang-target.log", &[], "0666", None)
        .await
        .expect_err("hung tart setup command must time out");
    assert!(
        matches!(err, RunnerError::SetupIoTimeout { .. }),
        "expected RunnerError::SetupIoTimeout, got: {err:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "tart setup I/O timeout took too long: {:?}",
        started.elapsed()
    );
}

