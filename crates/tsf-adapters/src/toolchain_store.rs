//! Trusted-host, SHA-256-verified multi-version compiler toolchain store (ADR-0028, Fix #72).
//!
//! Downloads official release tarballs strictly on the trusted host (never inside
//! egress-blocked disposable containers), verifies SHA-256 digests against official
//! `SHA256SUMS.txt` manifests, extracts atomically into `<state_dir>/toolchains/<tool>/v<ver>/`,
//! and exposes the store read-only at `/opt/tsf-toolchains:ro` inside Linux containers.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};

use thiserror::Error;
use tsf_policy::execution_plan::RunnerArch;
use tsf_policy::toolchain::{
    ManagedToolchainKind, guest_toolchain_bin_dir, normalize_toolchain_version,
    official_linux_toolchain_download_spec, parse_sha256sums_for_file,
};
use tsf_policy::triage::sha256_hex;

const VERIFIED_MARKER_FILENAME: &str = ".verified.sha256";

#[derive(Debug, Error)]
pub enum ToolchainStoreError {
    #[error("invalid toolchain version '{0}'")]
    InvalidVersion(String),
    #[error("automatic host download is not configured for toolchain '{kind}' v{version}")]
    UnsupportedDownload {
        kind: ManagedToolchainKind,
        version: String,
    },
    #[error("HTTP download failed for '{url}': {detail}")]
    Http { url: String, detail: String },
    #[error("SHA-256 digest missing for '{filename}' in '{checksums_url}'")]
    ChecksumMissing {
        filename: String,
        checksums_url: String,
    },
    #[error("SHA-256 digest mismatch for '{filename}': expected {expected}, got {actual}")]
    ChecksumMismatch {
        filename: String,
        expected: String,
        actual: String,
    },
    #[error("tarball extraction failed: {0}")]
    ExtractFailed(String),
    #[error("expected binary '{0}' not found after extracting toolchain")]
    BinaryMissing(String),
    #[error("filesystem I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Verified toolchain entry present in the host toolchain store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionedToolchain {
    pub kind: ManagedToolchainKind,
    pub version: String,
    pub host_dir: PathBuf,
    pub guest_bin_dir: String,
    pub sha256: String,
    pub newly_downloaded: bool,
}

/// Per-`(root, kind, version)` async serialization table preventing concurrent downloads or
/// extractions of the same toolchain version on the host.
fn per_key_lock(key: &str) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: OnceLock<Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>>> = OnceLock::new();
    let map = LOCKS.get_or_init(|| Mutex::new(BTreeMap::new()));
    let mut guard = map.lock().expect("poisoned toolchain lock map");
    Arc::clone(
        guard
            .entry(key.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
    )
}

/// Host-side multi-version toolchain store rooted at `<state_dir>/toolchains`.
#[derive(Debug, Clone)]
pub struct HostToolchainStore {
    root_dir: PathBuf,
}

impl HostToolchainStore {
    pub fn in_state_dir(state_dir: &Path) -> Self {
        Self {
            root_dir: state_dir.join("toolchains"),
        }
    }

    pub fn in_dir(root_dir: PathBuf) -> Self {
        Self { root_dir }
    }

    /// Host directory mounted read-only into Linux disposable runner containers at
    /// `/opt/tsf-toolchains:ro`.
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Host directory for one `(kind, version)` installation.
    pub fn install_dir(&self, kind: ManagedToolchainKind, version: &str) -> Result<PathBuf, ToolchainStoreError> {
        let norm = normalize_toolchain_version(version)
            .ok_or_else(|| ToolchainStoreError::InvalidVersion(version.to_string()))?;
        Ok(self.root_dir.join(kind.as_str()).join(format!("v{norm}")))
    }

    /// Check whether `(kind, version)` is already SHA-256-verified on disk.
    pub fn get_installed(
        &self,
        kind: ManagedToolchainKind,
        version: &str,
    ) -> Result<Option<ProvisionedToolchain>, ToolchainStoreError> {
        let norm = normalize_toolchain_version(version)
            .ok_or_else(|| ToolchainStoreError::InvalidVersion(version.to_string()))?;
        let dir = self.install_dir(kind, &norm)?;
        let marker = dir.join(VERIFIED_MARKER_FILENAME);
        let bin = dir.join(kind.binary_name());
        if marker.is_file() && bin.is_file() {
            let sha256 = fs::read_to_string(&marker)?.trim().to_string();
            return Ok(Some(ProvisionedToolchain {
                kind,
                version: norm.clone(),
                host_dir: dir,
                guest_bin_dir: guest_toolchain_bin_dir(kind, &norm),
                sha256,
                newly_downloaded: false,
            }));
        }
        Ok(None)
    }

    /// List all verified toolchains currently installed in the host store.
    pub fn list_installed(&self) -> Vec<ProvisionedToolchain> {
        let mut out = Vec::new();
        for kind in [ManagedToolchainKind::Blood, ManagedToolchainKind::Zig] {
            let kind_dir = self.root_dir.join(kind.as_str());
            let Ok(entries) = fs::read_dir(&kind_dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(s) = name.to_str() else { continue };
                if let Some(ver) = s.strip_prefix('v')
                    && let Ok(Some(inst)) = self.get_installed(kind, ver)
                {
                    out.push(inst);
                }
            }
        }
        out.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.version.cmp(&b.version)));
        out
    }

    /// Ensure `(kind, version)` for `arch` is downloaded, SHA-256 verified against official
    /// `SHA256SUMS.txt`, and atomically extracted in the host store.
    pub async fn ensure_provisioned(
        &self,
        kind: ManagedToolchainKind,
        version: &str,
        arch: RunnerArch,
    ) -> Result<ProvisionedToolchain, ToolchainStoreError> {
        let norm = normalize_toolchain_version(version)
            .ok_or_else(|| ToolchainStoreError::InvalidVersion(version.to_string()))?;

        // Fast path: already verified on disk.
        if let Some(existing) = self.get_installed(kind, &norm)? {
            return Ok(existing);
        }

        let lock_key = format!("{}::{}:{}", self.root_dir.display(), kind.as_str(), norm);
        let lock = per_key_lock(&lock_key);
        let _guard = lock.lock().await;

        // Re-check after acquiring lock in case a sibling task just finished installing it.
        if let Some(existing) = self.get_installed(kind, &norm)? {
            return Ok(existing);
        }

        let spec = official_linux_toolchain_download_spec(kind, &norm, arch).ok_or(
            ToolchainStoreError::UnsupportedDownload {
                kind,
                version: norm.clone(),
            },
        )?;

        let client = reqwest::Client::builder()
            .user_agent("temporal-software-factory/0.1 (ADR-0028)")
            .build()
            .map_err(|e| ToolchainStoreError::Http {
                url: spec.checksums_url.clone(),
                detail: e.to_string(),
            })?;

        // 1. Fetch official SHA256SUMS.txt first.
        let sums_resp = client
            .get(&spec.checksums_url)
            .send()
            .await
            .map_err(|e| ToolchainStoreError::Http {
                url: spec.checksums_url.clone(),
                detail: e.to_string(),
            })?;
        if !sums_resp.status().is_success() {
            return Err(ToolchainStoreError::Http {
                url: spec.checksums_url.clone(),
                detail: format!("HTTP {}", sums_resp.status()),
            });
        }
        let sums_txt = sums_resp
            .text()
            .await
            .map_err(|e| ToolchainStoreError::Http {
                url: spec.checksums_url.clone(),
                detail: e.to_string(),
            })?;
        let expected_sha = parse_sha256sums_for_file(&sums_txt, &spec.archive_filename)
            .ok_or_else(|| ToolchainStoreError::ChecksumMissing {
                filename: spec.archive_filename.clone(),
                checksums_url: spec.checksums_url.clone(),
            })?;

        // 2. Fetch release archive bytes and verify SHA-256 strictly before extraction.
        let tar_resp = client
            .get(&spec.tarball_url)
            .send()
            .await
            .map_err(|e| ToolchainStoreError::Http {
                url: spec.tarball_url.clone(),
                detail: e.to_string(),
            })?;
        if !tar_resp.status().is_success() {
            return Err(ToolchainStoreError::Http {
                url: spec.tarball_url.clone(),
                detail: format!("HTTP {}", tar_resp.status()),
            });
        }
        let tar_bytes = tar_resp
            .bytes()
            .await
            .map_err(|e| ToolchainStoreError::Http {
                url: spec.tarball_url.clone(),
                detail: e.to_string(),
            })?;

        self.install_verified_tarball_bytes(
            kind,
            &norm,
            &spec.archive_filename,
            &tar_bytes,
            &expected_sha,
        )
    }

    /// Verify `tar_bytes` against `expected_sha` and atomically extract into
    /// `<root_dir>/<kind>/v<version>/`. Exposed directly for hermetic tests and offline mirrors.
    pub fn install_verified_tarball_bytes(
        &self,
        kind: ManagedToolchainKind,
        version: &str,
        archive_filename: &str,
        tar_bytes: &[u8],
        expected_sha: &str,
    ) -> Result<ProvisionedToolchain, ToolchainStoreError> {
        let norm = normalize_toolchain_version(version)
            .ok_or_else(|| ToolchainStoreError::InvalidVersion(version.to_string()))?;
        let actual_sha = sha256_hex(tar_bytes);
        if !actual_sha.eq_ignore_ascii_case(expected_sha.trim()) {
            return Err(ToolchainStoreError::ChecksumMismatch {
                filename: archive_filename.to_string(),
                expected: expected_sha.trim().to_ascii_lowercase(),
                actual: actual_sha,
            });
        }

        let target_dir = self.install_dir(kind, &norm)?;
        let parent = target_dir.parent().expect("install_dir has parent");
        fs::create_dir_all(parent)?;

        let staging_name = format!(
            ".staging-v{norm}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let staging_dir = parent.join(&staging_name);
        let archive_path = parent.join(format!("{staging_name}.tar.gz"));
        fs::create_dir_all(&staging_dir)?;
        fs::write(&archive_path, tar_bytes)?;

        let extract_out = Command::new("tar")
            .args([
                "-xzf",
                archive_path.to_str().unwrap_or_default(),
                "-C",
                staging_dir.to_str().unwrap_or_default(),
            ])
            .output();
        let _ = fs::remove_file(&archive_path);

        let extract_out = match extract_out {
            Ok(o) => o,
            Err(err) => {
                let _ = fs::remove_dir_all(&staging_dir);
                return Err(ToolchainStoreError::ExtractFailed(err.to_string()));
            }
        };
        if !extract_out.status.success() {
            let stderr = String::from_utf8_lossy(&extract_out.stderr).trim().to_string();
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(ToolchainStoreError::ExtractFailed(stderr));
        }

        let bin_path = staging_dir.join(kind.binary_name());
        if !bin_path.is_file() {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(ToolchainStoreError::BinaryMissing(
                kind.binary_name().to_string(),
            ));
        }

        // Ensure world-readable/executable permissions so non-root UID 1000 `runner` inside
        // Linux containers can execute the read-only mounted binary cleanly.
        let _ = Command::new("chmod")
            .args(["-R", "a+rX", staging_dir.to_str().unwrap_or_default()])
            .status();

        fs::write(
            staging_dir.join(VERIFIED_MARKER_FILENAME),
            format!("{actual_sha}\n"),
        )?;

        if target_dir.exists() {
            let _ = fs::remove_dir_all(&staging_dir);
        } else if let Err(err) = fs::rename(&staging_dir, &target_dir) {
            let _ = fs::remove_dir_all(&staging_dir);
            if !target_dir.join(VERIFIED_MARKER_FILENAME).is_file() {
                return Err(ToolchainStoreError::Io(err));
            }
        }

        Ok(ProvisionedToolchain {
            kind,
            version: norm.clone(),
            host_dir: target_dir,
            guest_bin_dir: guest_toolchain_bin_dir(kind, &norm),
            sha256: actual_sha,
            newly_downloaded: true,
        })
    }
}

/// Detect the target Linux container architecture matching this host machine.
pub fn host_linux_runner_arch() -> RunnerArch {
    match std::env::consts::ARCH {
        "x86_64" => RunnerArch::X86_64,
        _ => RunnerArch::Arm64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn make_fake_blood_tarball(dir: &Path) -> Vec<u8> {
        let src = dir.join("tar-src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("blood"), "#!/bin/sh\necho blood 0.0.26\n").unwrap();
        let tar_path = dir.join("blood-0.0.26-linux-arm64.tar.gz");
        let status = Command::new("tar")
            .args([
                "-czf",
                tar_path.to_str().unwrap(),
                "-C",
                src.to_str().unwrap(),
                "blood",
            ])
            .status()
            .unwrap();
        assert!(status.success());
        fs::read(&tar_path).unwrap()
    }

    #[test]
    fn install_verified_tarball_rejects_bad_sha_and_atomically_installs_good_sha() {
        let tmp = TempDir::new().unwrap();
        let store = HostToolchainStore::in_state_dir(tmp.path());
        let bytes = make_fake_blood_tarball(tmp.path());
        let good_sha = sha256_hex(&bytes);
        let bad_sha = "0".repeat(64);

        let err = store
            .install_verified_tarball_bytes(
                ManagedToolchainKind::Blood,
                "0.0.26",
                "blood-0.0.26-linux-arm64.tar.gz",
                &bytes,
                &bad_sha,
            )
            .expect_err("checksum mismatch must fail closed");
        assert!(matches!(err, ToolchainStoreError::ChecksumMismatch { .. }));
        assert!(store.get_installed(ManagedToolchainKind::Blood, "0.0.26").unwrap().is_none());

        let inst = store
            .install_verified_tarball_bytes(
                ManagedToolchainKind::Blood,
                "0.0.26",
                "blood-0.0.26-linux-arm64.tar.gz",
                &bytes,
                &good_sha,
            )
            .expect("valid sha installs atomically");
        assert!(inst.newly_downloaded);
        assert_eq!(inst.guest_bin_dir, "/opt/tsf-toolchains/blood/v0.0.26");
        assert!(inst.host_dir.join("blood").is_file());

        let cached = store
            .get_installed(ManagedToolchainKind::Blood, "0.0.26")
            .unwrap()
            .expect("cached on disk");
        assert!(!cached.newly_downloaded);
        assert_eq!(cached.sha256, good_sha);
        assert_eq!(store.list_installed().len(), 1);
    }
}
