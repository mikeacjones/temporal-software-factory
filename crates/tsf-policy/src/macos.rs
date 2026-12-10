//! Pure, zero-I/O macOS Tart Runner, Xcode Simulator provisioning, default ad-hoc
//! code-signing, zero-Apple-Developer-certificate guard, and Sentry-disabled
//! `MobileBuildMCP`/`AXe` environment policies (`#34`, Spec §1.4, §1.5, §2.1, ADR-0005).
//!
//! Strictly deterministic (`BTreeMap`/`BTreeSet` only, ADR-0010).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::config::SimulatorDeviceConfig;

/// Readiness bound (`60s`) for `tart exec <vm> true` over `VZVirtioSocketDevice` `vsock` (ADR-0005).
pub const TART_EXEC_READY_TIMEOUT_SECS: u64 = 60;

/// Readiness bound (`90s`) for `xcrun simctl bootstatus <udid> -b` (ADR-0005).
pub const SIMCTL_BOOTSTATUS_TIMEOUT_SECS: u64 = 90;

/// Fixed vCPU allocation per `macos-xcode` Tart VM clone (`6 vCPU`, ADR-0005).
pub const TART_MACOS_CPUS: u32 = 6;

/// Fixed RAM allocation per `macos-xcode` Tart VM clone (`24 GiB = 24576 MiB`, ADR-0005).
pub const TART_MACOS_MEMORY_MIB: u32 = 24_576;

/// Default Simulator ad-hoc signing environment variables injected into `macos-xcode`
/// `Check` and Agent Runners so Keychain/entitlement XCTests never fail with `-34018`
/// (`errSecMissingEntitlement`) while keeping zero Apple Developer certificates inside Runners.
pub fn simulator_adhoc_signing_env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("CODE_SIGNING_ALLOWED", "YES"),
        ("CODE_SIGN_IDENTITY", "-"),
        ("AD_HOC_CODE_SIGNING_ALLOWED", "YES"),
        ("CODE_SIGNING_REQUIRED", "NO"),
        (
            "TSF_XCODEBUILD_SIMULATOR_FLAGS",
            "CODE_SIGNING_ALLOWED=YES CODE_SIGN_IDENTITY=- AD_HOC_CODE_SIGNING_ALLOWED=YES CODE_SIGNING_REQUIRED=NO",
        ),
    ]
}

/// Environment variables disabling Sentry & telemetry for `MobileBuildMCP` (`v2.7.1+`)
/// and `AXe` (`v2.2.0+`) inside `macos-xcode` Runners (`#34` AC 1, Spike #16).
pub fn mobilebuildmcp_telemetry_disabled_env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("SENTRY_DSN", ""),
        ("SENTRY_DISABLED", "true"),
        ("MOBILEBUILDMCP_DISABLE_TELEMETRY", "1"),
        ("MOBILEBUILDMCP_SENTRY_DISABLED", "1"),
        ("AXE_DISABLE_TELEMETRY", "1"),
        ("DO_NOT_TRACK", "1"),
    ]
}

/// Verify `security find-identity -v -p codesigning` output confirms zero Apple Developer
/// or Apple Distribution signing certificates exist inside a disposable `macos-xcode` Runner.
pub fn verify_zero_codesign_identities(security_output: &str) -> Result<(), String> {
    if security_output.contains("0 valid identities found") {
        return Ok(());
    }
    Err(format!(
        "disposable Runner must contain zero Apple Developer signing identities, but `security find-identity` reported: {}",
        security_output.trim()
    ))
}

/// One existing Simulator device parsed from `xcrun simctl list devices -j`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimctlExistingDevice {
    pub udid: String,
    pub name: String,
    pub runtime: String,
    pub state: String,
    pub is_available: bool,
}

#[derive(Deserialize)]
struct RawSimctlDeviceList {
    #[serde(default)]
    devices: BTreeMap<String, Vec<RawSimctlDevice>>,
}

#[derive(Deserialize)]
struct RawSimctlDevice {
    udid: String,
    name: String,
    #[serde(default)]
    state: String,
    #[serde(rename = "isAvailable", default = "default_true")]
    is_available: bool,
}

const fn default_true() -> bool {
    true
}

/// Parse `xcrun simctl list devices -j` output into deterministic [`SimctlExistingDevice`] records.
pub fn parse_simctl_devices_json(raw_json: &str) -> Result<Vec<SimctlExistingDevice>, String> {
    let parsed: RawSimctlDeviceList = serde_json::from_str(raw_json)
        .map_err(|e| format!("failed to parse `xcrun simctl list devices -j` JSON: {e}"))?;
    let mut out = Vec::new();
    for (runtime, list) in parsed.devices {
        for dev in list {
            out.push(SimctlExistingDevice {
                udid: dev.udid,
                name: dev.name,
                runtime: runtime.clone(),
                state: dev.state,
                is_available: dev.is_available,
            });
        }
    }
    Ok(out)
}

/// Source action for provisioning a requested `.tsf.toml` `[[simulator.devices]]` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SimulatorDeviceSource {
    Existing {
        udid: String,
        already_booted: bool,
    },
    Create {
        name: String,
        device_type: String,
        runtime: String,
    },
}

/// Planned Gate-0 action for one `.tsf.toml` `[[simulator.devices]]` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulatorProvisionStep {
    pub name: String,
    pub runtime: String,
    pub device_type: String,
    pub source: SimulatorDeviceSource,
    pub paired: bool,
    pub boot: bool,
}

/// Build a deterministic Simulator provisioning & boot plan for `.tsf.toml` `[[simulator.devices]]`
/// (reusing pre-migrated `(runtime, name)` UDIDs when available and creating missing unpaired or
/// paired watchOS + iOS devices via `xcrun simctl create`).
pub fn plan_simulator_provisioning(
    existing_devices_json: &str,
    requested: &[SimulatorDeviceConfig],
) -> Result<Vec<SimulatorProvisionStep>, String> {
    if requested.is_empty() {
        return Ok(Vec::new());
    }
    let existing = parse_simctl_devices_json(existing_devices_json)?;
    let mut claimed_udids = BTreeSet::new();
    let mut steps = Vec::with_capacity(requested.len());

    for req in requested {
        let matched = existing.iter().find(|d| {
            d.is_available
                && d.runtime == req.runtime
                && d.name == req.name
                && !claimed_udids.contains(&d.udid)
        });

        let source = if let Some(found) = matched {
            claimed_udids.insert(found.udid.clone());
            SimulatorDeviceSource::Existing {
                udid: found.udid.clone(),
                already_booted: found.state.eq_ignore_ascii_case("Booted"),
            }
        } else {
            SimulatorDeviceSource::Create {
                name: req.name.clone(),
                device_type: req.device_type.clone(),
                runtime: req.runtime.clone(),
            }
        };

        steps.push(SimulatorProvisionStep {
            name: req.name.clone(),
            runtime: req.runtime.clone(),
            device_type: req.device_type.clone(),
            source,
            paired: req.paired,
            boot: req.boot,
        });
    }

    Ok(steps)
}
