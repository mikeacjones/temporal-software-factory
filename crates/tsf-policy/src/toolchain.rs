//! Pure, deterministic policy for host-managed multi-version compiler toolchains
//! (ADR-0028, Fix #72).
//!
//! Strictly zero-I/O and deterministic (`BTreeMap`/`BTreeSet` only, ADR-0010).

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::execution_plan::RunnerArch;

/// Read-only mount path inside Linux disposable runner containers exposing the trusted host's
/// verified multi-version toolchain store (`<state_dir>/toolchains`).
pub const GUEST_TOOLCHAINS_MOUNT_PATH: &str = "/opt/tsf-toolchains";

/// Supported compiler toolchains managed in the host multi-version toolchain store.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum ManagedToolchainKind {
    Blood,
    Zig,
}

impl ManagedToolchainKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blood => "blood",
            Self::Zig => "zig",
        }
    }

    pub const fn binary_name(self) -> &'static str {
        match self {
            Self::Blood => "blood",
            Self::Zig => "zig",
        }
    }

    pub const fn version_file_name(self) -> &'static str {
        match self {
            Self::Blood => ".blood-version",
            Self::Zig => ".zig-version",
        }
    }

    /// Infer a managed toolchain from an upstream GitHub repository slug (e.g. `"anomalyco/blood"`).
    pub fn from_upstream_github_repo(repo: &str) -> Option<Self> {
        match repo.trim().to_ascii_lowercase().as_str() {
            "anomalyco/blood" => Some(Self::Blood),
            _ => None,
        }
    }
}

impl fmt::Display for ManagedToolchainKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ManagedToolchainKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "blood" => Ok(Self::Blood),
            "zig" => Ok(Self::Zig),
            other => Err(format!(
                "unsupported managed toolchain '{other}'; expected 'blood' or 'zig'"
            )),
        }
    }
}

/// Where a resolved toolchain version pin originated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolchainPinSource {
    RepoVersionFile,
    RepoConfig,
    CiWorkflow,
}

/// Resolved, validated toolchain version pin for one repository checkout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolchainPinSpec {
    pub kind: ManagedToolchainKind,
    /// Normalized SemVer string without leading `'v'` (e.g. `"0.0.26"`).
    pub version: String,
    pub source: ToolchainPinSource,
}

/// Official upstream release download descriptor used by the trusted host to fetch and
/// SHA-256-verify a managed compiler archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolchainDownloadSpec {
    pub kind: ManagedToolchainKind,
    pub version: String,
    pub archive_filename: String,
    pub tarball_url: String,
    pub checksums_url: String,
    /// Relative directory name inside `<state_dir>/toolchains/<kind>/v<version>/` containing
    /// the executable binary (empty string when binary lives at archive root).
    pub binary_rel_dir: String,
}

/// Normalize and strictly validate a compiler version string (rejecting path traversal,
/// whitespace, shell metacharacters, or malformed versions).
pub fn normalize_toolchain_version(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_prefix('v').unwrap_or(trimmed).trim();
    if stripped.is_empty() || stripped.len() > 64 {
        return None;
    }
    if stripped.contains("..") || stripped.contains('/') || stripped.contains('\\') {
        return None;
    }
    // Must start with `<major>.<minor>.<patch>` numeric core, optionally followed by `-<pre>`.
    let (core, pre) = match stripped.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (stripped, None),
    };
    let mut parts = core.split('.');
    let major = parts.next()?;
    let minor = parts.next()?;
    let patch = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if [major, minor, patch]
        .iter()
        .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    if let Some(pre_str) = pre
        && (pre_str.is_empty()
            || !pre_str
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+')))
    {
        return None;
    }
    Some(stripped.to_string())
}

/// Parse a `.blood-version` or `.zig-version` file (ignoring blank lines and `#` comments).
pub fn parse_version_pin_file(contents: &str) -> Option<String> {
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let token = trimmed.split_whitespace().next()?;
        return normalize_toolchain_version(token);
    }
    None
}

/// Extract a pinned `BLOOD_VERSION` from a GitHub Actions workflow YAML file
/// (matching `BLOOD_VERSION: "0.0.26"`, `BLOOD_VERSION: 0.0.26`, or `BLOOD_VERSION=0.0.26`).
pub fn parse_blood_version_from_ci_yaml(yaml: &str) -> Option<String> {
    for line in yaml.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        let candidate = trimmed
            .strip_prefix("BLOOD_VERSION:")
            .or_else(|| trimmed.strip_prefix("BLOOD_VERSION="));
        if let Some(rest) = candidate {
            let value = rest
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            if let Some(norm) = normalize_toolchain_version(value) {
                return Some(norm);
            }
        }
    }
    None
}

/// Resolve all managed toolchain pins for a repository checkout with strict precedence:
/// 1. Commit version file (`.blood-version`, `.zig-version`) — lets upgrade PRs switch versions per branch,
/// 2. Declarative `[runner.toolchains]` map in `tsf.toml`,
/// 3. `.github/workflows/ci.yml` compiler version pin (`BLOOD_VERSION`).
pub fn resolve_repo_toolchain_pins(
    config_toolchains: &BTreeMap<String, String>,
    blood_version_file: Option<&str>,
    zig_version_file: Option<&str>,
    ci_yaml: Option<&str>,
) -> Vec<ToolchainPinSpec> {
    let mut resolved: BTreeMap<ManagedToolchainKind, ToolchainPinSpec> = BTreeMap::new();

    // 3. Lowest precedence: CI workflow pin (keeps runner in lockstep when a PR bumps CI YAML).
    if let Some(yaml) = ci_yaml
        && let Some(ver) = parse_blood_version_from_ci_yaml(yaml)
    {
        resolved.insert(
            ManagedToolchainKind::Blood,
            ToolchainPinSpec {
                kind: ManagedToolchainKind::Blood,
                version: ver,
                source: ToolchainPinSource::CiWorkflow,
            },
        );
    }

    // 2. Medium precedence: `[runner.toolchains]` in `tsf.toml`.
    for (raw_k, raw_v) in config_toolchains {
        if let Ok(kind) = ManagedToolchainKind::from_str(raw_k)
            && let Some(ver) = normalize_toolchain_version(raw_v)
        {
            resolved.insert(
                kind,
                ToolchainPinSpec {
                    kind,
                    version: ver,
                    source: ToolchainPinSource::RepoConfig,
                },
            );
        }
    }

    // 1. Highest precedence: explicit version pin file in the checked-out commit.
    if let Some(contents) = blood_version_file
        && let Some(ver) = parse_version_pin_file(contents)
    {
        resolved.insert(
            ManagedToolchainKind::Blood,
            ToolchainPinSpec {
                kind: ManagedToolchainKind::Blood,
                version: ver,
                source: ToolchainPinSource::RepoVersionFile,
            },
        );
    }
    if let Some(contents) = zig_version_file
        && let Some(ver) = parse_version_pin_file(contents)
    {
        resolved.insert(
            ManagedToolchainKind::Zig,
            ToolchainPinSpec {
                kind: ManagedToolchainKind::Zig,
                version: ver,
                source: ToolchainPinSource::RepoVersionFile,
            },
        );
    }

    resolved.into_values().collect()
}

/// Guest container directory containing the pinned toolchain's executable binary.
pub fn guest_toolchain_bin_dir(kind: ManagedToolchainKind, version: &str) -> String {
    let norm = normalize_toolchain_version(version).unwrap_or_else(|| version.trim().to_string());
    format!("{GUEST_TOOLCHAINS_MOUNT_PATH}/{}/v{norm}", kind.as_str())
}

/// Build the container `PATH` with resolved guest toolchain directories prepended ahead of
/// `/usr/local/bin` (so pinned versions cleanly shadow baked-in defaults while preserving all
/// standard runner binaries).
pub fn build_container_path_with_toolchains(pins: &[ToolchainPinSpec]) -> Option<String> {
    if pins.is_empty() {
        return None;
    }
    let mut parts: Vec<String> = pins
        .iter()
        .map(|p| guest_toolchain_bin_dir(p.kind, &p.version))
        .collect();
    parts.push("/home/runner/.local/bin".into());
    parts.push("/home/runner/.cargo/bin".into());
    parts.push("/usr/local/sbin".into());
    parts.push("/usr/local/bin".into());
    parts.push("/usr/sbin".into());
    parts.push("/usr/bin".into());
    parts.push("/sbin".into());
    parts.push("/bin".into());
    Some(parts.join(":"))
}

/// Build the official upstream release download descriptor for a Linux runner architecture.
pub fn official_linux_toolchain_download_spec(
    kind: ManagedToolchainKind,
    version: &str,
    arch: RunnerArch,
) -> Option<ToolchainDownloadSpec> {
    let norm = normalize_toolchain_version(version)?;
    match kind {
        ManagedToolchainKind::Blood => {
            let host = match arch {
                RunnerArch::Arm64 => "linux-arm64",
                RunnerArch::X86_64 => "linux-x86_64",
            };
            let archive_filename = format!("blood-{norm}-{host}.tar.gz");
            let base = format!("https://github.com/anomalyco/blood/releases/download/v{norm}");
            Some(ToolchainDownloadSpec {
                kind,
                version: norm,
                tarball_url: format!("{base}/{archive_filename}"),
                checksums_url: format!("{base}/SHA256SUMS.txt"),
                archive_filename,
                binary_rel_dir: String::new(),
            })
        }
        ManagedToolchainKind::Zig => None,
    }
}

/// Extract the lowercase 64-character hex SHA-256 digest for `target_filename` from a standard
/// `SHA256SUMS.txt` file (`<hex>  <filename>` or `<hex> *<filename>`).
pub fn parse_sha256sums_for_file(sums_txt: &str, target_filename: &str) -> Option<String> {
    for line in sums_txt.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let digest = parts.next()?.trim();
        let rest = parts.next()?.trim().trim_start_matches('*').trim_start_matches("./");
        if rest == target_filename
            && digest.len() == 64
            && digest.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(digest.to_ascii_lowercase());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_and_rejects_malformed_toolchain_versions() {
        assert_eq!(normalize_toolchain_version("v0.0.26").as_deref(), Some("0.0.26"));
        assert_eq!(normalize_toolchain_version(" 0.0.25\n").as_deref(), Some("0.0.25"));
        assert_eq!(
            normalize_toolchain_version("0.17.1-rc.1").as_deref(),
            Some("0.17.1-rc.1")
        );
        assert!(normalize_toolchain_version("../0.0.26").is_none());
        assert!(normalize_toolchain_version("0.0.26; rm -rf /").is_none());
        assert!(normalize_toolchain_version("latest").is_none());
        assert!(normalize_toolchain_version("").is_none());
    }

    #[test]
    fn parses_blood_version_from_ci_yaml_and_applies_pin_precedence() {
        let ci_yaml = r#"
name: CI
env:
  BLOOD_VERSION: "0.0.26"
jobs:
  test:
    runs-on: ubuntu-latest
"#;
        assert_eq!(
            parse_blood_version_from_ci_yaml(ci_yaml).as_deref(),
            Some("0.0.26")
        );

        let empty_cfg = BTreeMap::new();
        let from_ci = resolve_repo_toolchain_pins(&empty_cfg, None, None, Some(ci_yaml));
        assert_eq!(from_ci.len(), 1);
        assert_eq!(from_ci[0].version, "0.0.26");
        assert_eq!(from_ci[0].source, ToolchainPinSource::CiWorkflow);

        let mut cfg = BTreeMap::new();
        cfg.insert("blood".into(), "0.0.25".into());
        let from_cfg = resolve_repo_toolchain_pins(&cfg, None, None, Some(ci_yaml));
        assert_eq!(from_cfg[0].version, "0.0.25");
        assert_eq!(from_cfg[0].source, ToolchainPinSource::RepoConfig);

        let from_file =
            resolve_repo_toolchain_pins(&cfg, Some("# pinned\nv0.0.26\n"), None, Some(ci_yaml));
        assert_eq!(from_file[0].version, "0.0.26");
        assert_eq!(from_file[0].source, ToolchainPinSource::RepoVersionFile);

        let path = build_container_path_with_toolchains(&from_file).expect("PATH built");
        assert!(path.starts_with(
            "/opt/tsf-toolchains/blood/v0.0.26:/home/runner/.local/bin:/home/runner/.cargo/bin:"
        ));
    }

    #[test]
    fn parses_sha256sums_and_builds_blood_download_spec() {
        let spec = official_linux_toolchain_download_spec(
            ManagedToolchainKind::Blood,
            "v0.0.26",
            RunnerArch::Arm64,
        )
        .expect("blood download spec");
        assert_eq!(spec.archive_filename, "blood-0.0.26-linux-arm64.tar.gz");
        assert_eq!(
            spec.tarball_url,
            "https://github.com/anomalyco/blood/releases/download/v0.0.26/blood-0.0.26-linux-arm64.tar.gz"
        );
        assert_eq!(
            spec.checksums_url,
            "https://github.com/anomalyco/blood/releases/download/v0.0.26/SHA256SUMS.txt"
        );

        let sums = "\
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  blood-0.0.26-linux-x86_64.tar.gz\n\
BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB  blood-0.0.26-linux-arm64.tar.gz\n";
        assert_eq!(
            parse_sha256sums_for_file(sums, &spec.archive_filename).as_deref(),
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
        );
        assert!(parse_sha256sums_for_file(sums, "other.tar.gz").is_none());
    }
}
