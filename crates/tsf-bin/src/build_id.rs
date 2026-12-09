//! Deterministic `BuildID` stamping (`<ver>+<git12>[.dirty.<exe_sha8>]`, ADR-0008).

use std::io;

use tsf_adapters::crypto::sha256_hex;

/// Build-time package version from `Cargo.toml`.
pub const PKG_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Build-time 12-character Git commit prefix emitted by `build.rs`.
pub const GIT_SHA12: &str = env!("TSF_GIT_SHA12");

/// Whether the build came from a dirty worktree (`build.rs`).
pub const GIT_DIRTY: bool = matches!(env!("TSF_GIT_DIRTY").as_bytes(), b"1");

/// Format a deterministic `BuildID` (`<ver>+<git12>[.dirty.<exe_sha8>]`).
///
/// When `dirty` is true, `exe_bytes` is hashed via `aws-lc-rs` SHA-256 and the
/// first 8 lowercase hex characters are appended so dirty rebuilds always get
/// distinct worker deployment Build IDs.
pub fn format_build_id(
    version: &str,
    git12: &str,
    dirty: bool,
    exe_bytes: Option<&[u8]>,
) -> String {
    if !dirty {
        return format!("{version}+{git12}");
    }
    let digest = sha256_hex(exe_bytes.unwrap_or(&[]));
    let sha8 = &digest[..8];
    format!("{version}+{git12}.dirty.{sha8}")
}

/// Compute the deterministic `BuildID` for the currently executing `tsf` binary.
pub fn current_build_id() -> io::Result<String> {
    if !GIT_DIRTY {
        return Ok(format_build_id(PKG_VERSION, GIT_SHA12, false, None));
    }
    let exe_path = std::env::current_exe()?;
    let bytes = std::fs::read(&exe_path)?;
    Ok(format_build_id(PKG_VERSION, GIT_SHA12, true, Some(&bytes)))
}
