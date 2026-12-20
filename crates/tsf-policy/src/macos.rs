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

/// Returns `true` when `line` matches a `security find-identity` certificate line:
/// `^\s*\d+\)\s+[0-9A-Fa-f]{40}\s+`.
fn is_codesign_identity_line(line: &str) -> bool {
    let trimmed = line.trim_start();
    let Some((digits, after_paren)) = trimmed.split_once(')') else {
        return false;
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if !after_paren.starts_with(|c: char| c.is_ascii_whitespace()) {
        return false;
    }
    let after_ws = after_paren.trim_start();
    let bytes = after_ws.as_bytes();
    bytes.len() > 40
        && bytes[..40].iter().all(|b| b.is_ascii_hexdigit())
        && bytes[40].is_ascii_whitespace()
}

/// Verify `security find-identity -v -p codesigning` output confirms zero Apple Developer
/// or Apple Distribution signing certificates exist inside a disposable `macos-xcode` Runner.
///
/// Strictly parses every line:
/// - Rejects any certificate identity line (`^\s*\d+\)\s+[0-9A-Fa-f]{40}\s+`).
/// - Parses the complete integer count immediately preceding `" valid identities found"` on
///   summary lines and rejects any non-zero count (including `"10 valid identities found"`,
///   `"20 valid identities found"`, `"100 valid identities found"`, etc.).
/// - Requires at least one exact `"0 valid identities found"` summary line.
pub fn verify_zero_codesign_identities(security_output: &str) -> Result<(), String> {
    let mut found_zero_summary = false;

    for line in security_output.lines() {
        if is_codesign_identity_line(line) {
            return Err(format!(
                "disposable Runner must contain zero Apple Developer signing identities, but `security find-identity` listed an identity: {}",
                line.trim()
            ));
        }
        let trimmed = line.trim();
        if let Some(count_str) = trimmed.strip_suffix(" valid identities found") {
            let count = count_str.parse::<u64>().map_err(|_| {
                format!(
                    "disposable Runner `security find-identity` summary line had unparseable identity count: {}",
                    trimmed
                )
            })?;
            if count != 0 {
                return Err(format!(
                    "disposable Runner must contain zero Apple Developer signing identities, but `security find-identity` reported {count} valid identities: {}",
                    security_output.trim()
                ));
            }
            found_zero_summary = true;
        }
    }

    if found_zero_summary {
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

#[cfg(test)]
mod tests {
    use super::verify_zero_codesign_identities;

    #[test]
    fn verify_zero_codesign_identities_accepts_exact_zero_summary() {
        assert!(verify_zero_codesign_identities("     0 valid identities found\n").is_ok());
        assert!(verify_zero_codesign_identities("0 valid identities found").is_ok());
    }

    #[test]
    fn verify_zero_codesign_identities_rejects_multi_digit_zero_suffix_counts() {
        for count in [10, 20, 100, 1000] {
            let out = format!("    {count} valid identities found\n");
            let err = verify_zero_codesign_identities(&out)
                .expect_err(&format!("must reject '{count} valid identities found'"));
            assert!(
                err.contains(&format!("{count} valid identities")),
                "unexpected error for count={count}: {err}"
            );
        }
    }

    #[test]
    fn verify_zero_codesign_identities_rejects_any_listed_identity_even_with_zero_summary() {
        let spoofed = "\
  1) 0123456789ABCDEF0123456789ABCDEF01234567 \"Apple Development: Test (TEAMID)\"\n\
     0 valid identities found\n";
        let err = verify_zero_codesign_identities(spoofed)
            .expect_err("must reject output containing any SHA-1 identity line");
        assert!(err.contains("listed an identity"), "unexpected error: {err}");
    }

    #[test]
    fn verify_zero_codesign_identities_rejects_mixed_zero_and_nonzero_summary_lines() {
        let mixed = "     0 valid identities found\n    10 valid identities found\n";
        assert!(verify_zero_codesign_identities(mixed).is_err());
    }

    #[test]
    fn verify_zero_codesign_identities_rejects_empty_or_garbage_output() {
        assert!(verify_zero_codesign_identities("").is_err());
        assert!(verify_zero_codesign_identities("error: keychain not found\n").is_err());
        assert!(verify_zero_codesign_identities("foo 0 valid identities found\n").is_err());
    }
}
