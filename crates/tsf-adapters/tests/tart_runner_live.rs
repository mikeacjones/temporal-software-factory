//! Live host verification of `TartRunner` against `tsf-macos-xcode-27.2` (`#34` AC 1 & AC 2):
//! - Gate-0 `04755` `root:wheel` SUID `softnet` verification,
//! - Cold APFS `tart clone` -> `tart set --cpu 6 --memory 24576` -> `tart run --no-graphics --net-softnet` -> `tart exec` (`< 60s`),
//! - Zero Apple Developer signing certificates (`0 valid identities found`) + Simulator ad-hoc `codesign -s -` verification,
//! - Gate-0 `iPhone 18 Pro` (`iOS 27.2`) `simctl bootstatus -b` (`< 90s`), `AXe` / `MobileBuildMCP` presence,
//!   and real `xcrun simctl io <udid> screenshot --type=png` capture,
//! - Real `aarch64-apple-darwin` `tsf-mcp-relay` over `tart exec -i` `vsock` (`McpRelaySession`) streaming
//!   the live Simulator PNG screenshot out via `HostMcpBroker::stage_artifact` to host `runs/<ulid>/artifacts/<sha256>.png`,
//! - Panic-safe two-step teardown (`tart stop --timeout 1` -> `tart delete`) leaving zero `tsf-run-*` VMs.

use std::fs;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tempfile::TempDir;
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::mcp_broker::{
    BrokerContextData, DockerGuestFileReader, GUEST_RELAY_BIN_PATH, GUEST_RELAY_SOCK_PATH,
    HostMcpBroker, HostMcpBrokerConfig, NoopGuestProposalValidator,
    locate_or_build_native_relay_binary,
};
use tsf_adapters::reaper::list_host_tart_vms;
use tsf_adapters::runner::{DockerContainerSpec, EgressGuardStatus, Runner};
use tsf_adapters::tart_runner::{
    DEFAULT_TART_BASE_IMAGE, TartRunner, TartRunnerConfig, provision_and_boot_simulators,
    verify_macos_zero_apple_certs,
};
use tsf_policy::config::{RunnerCache, RunnerPool, SimulatorDeviceConfig};
use tsf_policy::id::RunId;
use tsf_policy::mcp::{AgentTaskRole, ArtifactFormat, detect_artifact_format};

struct TartVmCleanupGuard {
    vm_name: String,
    cleaned: bool,
}

impl Drop for TartVmCleanupGuard {
    fn drop(&mut self) {
        if !self.cleaned {
            let _ = Command::new("tart")
                .args(["stop", "--timeout", "1", &self.vm_name])
                .output();
            let _ = Command::new("tart")
                .args(["delete", &self.vm_name])
                .output();
        }
    }
}

#[tokio::test]
#[ignore = "requires local Tart tsf-macos-xcode-27.2 VM image and 04755 root:wheel softnet"]
async fn live_tart_runner_vsock_relay_simulator_adhoc_signing_and_screenshot_stage_artifact() {
    let runner = TartRunner::new(TartRunnerConfig::default());

    // 1. Gate-0 host `softnet` root SUID verification (`04755`).
    assert_eq!(
        runner
            .verify_egress_guard()
            .await
            .expect("verify_egress_guard"),
        EgressGuardStatus::Verified
    );

    let run_id = RunId::from_parts(1_765_400_999_000, 34);
    let expected_vm = run_id.runner_name();
    let mut guard = TartVmCleanupGuard {
        vm_name: expected_vm.clone(),
        cleaned: false,
    };

    // 2. Cold APFS clone + 6 vCPU / 24 GiB RAM + `--no-graphics --net-softnet` + `< 60s` `tart exec` ready.
    let spec = DockerContainerSpec {
        run_id,
        workitem_id: Some("mikeacjones/IronPath#34".into()),
        pool: RunnerPool::MacosXcode,
        image: DEFAULT_TART_BASE_IMAGE.into(),
        caches: vec![RunnerCache::Swiftpm],
        env: vec![],
    };
    let vm_name = runner
        .start_container(&spec)
        .await
        .expect("start live Tart VM");
    assert_eq!(vm_name, expected_vm);

    // 3. Verify zero Apple Developer certificates + ad-hoc signing (`codesign -s -`) + AXe / MobileBuildMCP inside guest.
    verify_macos_zero_apple_certs(&runner, &vm_name)
        .await
        .expect("disposable Tart VM must contain zero Apple Developer signing identities");

    let tools_check = runner
        .exec_shell(
            &vm_name,
            None,
            r#"set -euo pipefail
test "$CODE_SIGNING_ALLOWED" = "YES"
test "$CODE_SIGN_IDENTITY" = "-"
test "$AD_HOC_CODE_SIGNING_ALLOWED" = "YES"
test "$SENTRY_DISABLED" = "true"
command -v axe >/dev/null
command -v mobilebuildmcp >/dev/null
command -v claude >/dev/null
command -v agy >/dev/null
# Build and ad-hoc sign a tiny Mach-O binary inside the headless guest without any Apple Developer cert
mkdir -p /Users/admin/.tsf-run/signcheck
cat > /Users/admin/.tsf-run/signcheck/main.swift <<'SWIFT'
import Foundation
print("ADHOC_SIGNED_OK")
SWIFT
swiftc /Users/admin/.tsf-run/signcheck/main.swift -o /Users/admin/.tsf-run/signcheck/probe
codesign --force --sign - /Users/admin/.tsf-run/signcheck/probe
/Users/admin/.tsf-run/signcheck/probe
"#,
        )
        .await
        .expect("guest tools & ad-hoc signing check");
    assert_eq!(
        tools_check.exit_code,
        Some(0),
        "guest tools/ad-hoc signing failed:\n{}",
        tools_check.combined_output
    );
    assert!(tools_check.combined_output.contains("ADHOC_SIGNED_OK"));

    // 4. Gate-0 Simulator provisioning & `< 90s` `simctl bootstatus -b` + real PNG screenshot capture.
    let sim_devices = vec![SimulatorDeviceConfig {
        name: "iPhone 18 Pro".into(),
        device_type: "com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro".into(),
        runtime: "com.apple.CoreSimulator.SimRuntime.iOS-27-2".into(),
        paired: false,
        boot: true,
    }];
    let provisioned =
        provision_and_boot_simulators(&runner, &vm_name, &sim_devices, Duration::from_secs(90))
            .await
            .expect("boot iPhone 18 Pro Simulator within 90s");
    assert_eq!(provisioned.len(), 1);
    let sim_udid = &provisioned[0].udid;

    let guest_png_path = "/Users/admin/.tsf-run/live-iphone18-pro.png";
    let shot_out = runner
        .exec_shell(
            &vm_name,
            None,
            &format!(
                "mkdir -p /Users/admin/.tsf-run && xcrun simctl io '{sim_udid}' screenshot --type=png '{guest_png_path}'"
            ),
        )
        .await
        .expect("capture Simulator PNG screenshot");
    assert_eq!(
        shot_out.exit_code,
        Some(0),
        "simctl io screenshot failed:\n{}",
        shot_out.combined_output
    );

    // 5. Stream native `aarch64-apple-darwin` `tsf-mcp-relay` into `/usr/local/bin/tsf-mcp-relay`,
    //    bridge `McpRelaySession` over `tart exec -i` `vsock`, and stream the real Simulator PNG
    //    screenshot out to host `runs/<ulid>/artifacts/<sha256>.png` via `stage_artifact`!
    let relay_path = locate_or_build_native_relay_binary().expect("native darwin relay");
    let relay_bytes = fs::read(&relay_path).expect("read darwin relay");
    runner
        .stream_file_to_guest(&vm_name, GUEST_RELAY_BIN_PATH, &relay_bytes, "0755", None)
        .await
        .expect("stream darwin relay to /usr/local/bin/tsf-mcp-relay");

    let tmp_state = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let broker = HostMcpBroker::new(HostMcpBrokerConfig {
        run_id,
        project_id: "ironpath".into(),
        role: AgentTaskRole::Implement,
        state_dir: tmp_state.path().to_path_buf(),
        max_screenshots: 5,
        immutable_globs: vec![],
        ledger,
        context_data: BrokerContextData::default(),
        guest_files: Arc::new(DockerGuestFileReader::new(runner.clone(), &vm_name)),
        proposal_validator: Arc::new(NoopGuestProposalValidator),
        on_heartbeat: None,
    });

    let relay_session = runner
        .spawn_mcp_relay(
            &vm_name,
            None,
            GUEST_RELAY_BIN_PATH,
            GUEST_RELAY_SOCK_PATH,
            broker.clone(),
        )
        .await
        .expect("spawn_mcp_relay over live tart exec -i vsock");

    let mcp_call = runner
        .exec_shell(
            &vm_name,
            None,
            &format!(
                r#"python3 - <<'PY'
import json, subprocess
p = subprocess.Popen(["{relay}", "connect", "{sock}"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
def rpc(msg):
    p.stdin.write(json.dumps(msg) + "\n")
    p.stdin.flush()
    return json.loads(p.stdout.readline())
rpc({{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-11-25","capabilities":{{}},"clientInfo":{{"name":"live-tart","version":"1.0"}}}}}})
p.stdin.write(json.dumps({{"jsonrpc":"2.0","method":"notifications/initialized"}}) + "\n")
p.stdin.flush()
res = rpc({{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"stage_artifact","arguments":{{
    "guest_path":"{png}",
    "alt":"Live iPhone 18 Pro Simulator Screenshot"
}}}}}})
p.stdin.close()
p.wait()
assert not res["result"].get("isError"), f"stage_artifact failed: {{res}}"
print(res["result"]["content"][0]["text"])
PY"#,
                relay = GUEST_RELAY_BIN_PATH,
                sock = GUEST_RELAY_SOCK_PATH,
                png = guest_png_path,
            ),
        )
        .await
        .expect("call stage_artifact from inside live Tart VM");
    assert_eq!(
        mcp_call.exit_code,
        Some(0),
        "live vsock stage_artifact call failed:\n{}",
        mcp_call.combined_output
    );
    assert!(
        mcp_call
            .combined_output
            .contains("![Live iPhone 18 Pro Simulator Screenshot](tsf-artifact://")
    );

    let staged = broker.staged_artifacts();
    assert_eq!(staged.len(), 1);
    let host_png_bytes = fs::read(&staged[0].host_path).expect("read staged host PNG");
    assert!(
        host_png_bytes.len() > 1024,
        "expected real Simulator PNG (> 1 KiB), got {} bytes",
        host_png_bytes.len()
    );
    assert_eq!(
        detect_artifact_format(&host_png_bytes),
        Some(ArtifactFormat::Png)
    );

    relay_session.shutdown().await;

    // 6. Clean two-step teardown (`tart stop --timeout 1` -> `tart delete`) + assert zero leftover `tsf-run-*` VMs!
    runner
        .remove_container(&vm_name)
        .await
        .expect("clean two-step Tart VM teardown");
    guard.cleaned = true;

    let remaining_vms = list_host_tart_vms().await.expect("list_host_tart_vms");
    assert!(
        !remaining_vms.contains(&vm_name),
        "disposable Tart VM {vm_name} must be deleted cleanly, remaining: {remaining_vms:?}"
    );
}
