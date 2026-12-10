use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

fn resolve_git_dir(repo_root: &Path) -> Option<PathBuf> {
    let dot_git = repo_root.join(".git");
    if dot_git.is_dir() {
        return Some(dot_git);
    }
    let contents = std::fs::read_to_string(&dot_git).ok()?;
    let rel = contents.trim().strip_prefix("gitdir:")?.trim();
    let candidate = PathBuf::from(rel);
    if candidate.is_absolute() {
        Some(candidate)
    } else {
        Some(repo_root.join(candidate))
    }
}

/// Compile the pure-`std` single-file `crates/tsf-mcp-relay/src/main.rs` directly with `rustc`
/// and `zig cc -target aarch64-linux-musl` into `OUT_DIR/tsf-mcp-relay-linux-musl` so `tsf` embeds
/// a self-contained static Linux musl relay binary (works under `launchd` with `CWD=/`, zero cargo
/// lock contention, `< 1s` compile time — Spec §1.3, §1.5).
fn build_embedded_linux_musl_relay(repo_root: &Path, out_dir: &Path) {
    let relay_src = repo_root
        .join("crates")
        .join("tsf-mcp-relay")
        .join("src")
        .join("main.rs");
    println!("cargo:rerun-if-changed={}", relay_src.display());
    println!("cargo:rerun-if-env-changed=TSF_MCP_RELAY_LINUX_BIN");

    let dest = out_dir.join("tsf-mcp-relay-linux-musl");

    // Allow explicit pre-built override if provided in environment.
    if let Ok(override_path) = std::env::var("TSF_MCP_RELAY_LINUX_BIN") {
        let p = PathBuf::from(override_path.trim());
        if p.is_file() {
            std::fs::copy(&p, &dest).expect("failed to copy TSF_MCP_RELAY_LINUX_BIN into OUT_DIR");
            return;
        }
    }

    let zig_wrapper = out_dir.join("tsf-zig-cc-aarch64-musl.sh");
    // Filter out `-Wl,--fix-cortex-a53-843419` emitted by rustc for aarch64-linux-musl which
    // zig 0.17's ld wrapper does not recognize, and ensure Homebrew zig is on PATH.
    let bash_script = r#"#!/bin/bash
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
filtered=()
for arg in "$@"; do
    case "$arg" in
        -Wl,--fix-cortex-a53-843419) continue ;;
        *) filtered+=("$arg") ;;
    esac
done
exec zig cc -target aarch64-linux-musl "${filtered[@]}"
"#;
    std::fs::write(&zig_wrapper, bash_script).expect("write zig cc wrapper script");
    std::fs::set_permissions(&zig_wrapper, std::fs::Permissions::from_mode(0o755))
        .expect("chmod zig cc wrapper script");

    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let output = Command::new(&rustc)
        .args([
            "--edition",
            "2024",
            "--crate-name",
            "tsf_mcp_relay",
            "--crate-type",
            "bin",
            "--target",
            "aarch64-unknown-linux-musl",
            "-C",
            "opt-level=2",
            "-C",
            "link-self-contained=no",
        ])
        .arg("-C")
        .arg(format!("linker={}", zig_wrapper.display()))
        .arg("-o")
        .arg(&dest)
        .arg(&relay_src)
        .output()
        .expect("failed to invoke rustc for embedded tsf-mcp-relay-linux-musl");

    if !output.status.success() {
        panic!(
            "failed to compile embedded aarch64-unknown-linux-musl tsf-mcp-relay via rustc + zig cc:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

/// Compile the pure-`std` single-file `crates/tsf-mcp-relay/src/main.rs` directly with `rustc`
/// for `aarch64-apple-darwin` into `OUT_DIR/tsf-mcp-relay-macos-darwin` so `tsf` embeds a
/// self-contained native macOS relay binary for `TartRunner` `vsock` (`tart exec -i`, Spec §1.3, §1.5).
fn build_embedded_macos_darwin_relay(repo_root: &Path, out_dir: &Path) {
    let relay_src = repo_root
        .join("crates")
        .join("tsf-mcp-relay")
        .join("src")
        .join("main.rs");
    println!("cargo:rerun-if-changed={}", relay_src.display());
    println!("cargo:rerun-if-env-changed=TSF_MCP_RELAY_MACOS_BIN");

    let dest = out_dir.join("tsf-mcp-relay-macos-darwin");

    if let Ok(override_path) = std::env::var("TSF_MCP_RELAY_MACOS_BIN") {
        let p = PathBuf::from(override_path.trim());
        if p.is_file() {
            std::fs::copy(&p, &dest).expect("failed to copy TSF_MCP_RELAY_MACOS_BIN into OUT_DIR");
            return;
        }
    }

    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let output = Command::new(&rustc)
        .args([
            "--edition",
            "2024",
            "--crate-name",
            "tsf_mcp_relay",
            "--crate-type",
            "bin",
            "--target",
            "aarch64-apple-darwin",
            "-C",
            "opt-level=2",
            "-C",
            "strip=symbols",
        ])
        .arg("-o")
        .arg(&dest)
        .arg(&relay_src)
        .output()
        .expect("failed to invoke rustc for embedded tsf-mcp-relay-macos-darwin");

    if !output.status.success() {
        panic!(
            "failed to compile embedded aarch64-apple-darwin tsf-mcp-relay via rustc:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR not set"));
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .unwrap_or(&manifest_dir);

    build_embedded_linux_musl_relay(repo_root, &out_dir);
    build_embedded_macos_darwin_relay(repo_root, &out_dir);

    if let Some(git_dir) = resolve_git_dir(repo_root) {
        let head = git_dir.join("HEAD");
        if head.exists() {
            println!("cargo:rerun-if-changed={}", head.display());
            if let Ok(head_contents) = std::fs::read_to_string(&head)
                && let Some(ref_path) = head_contents.trim().strip_prefix("ref:")
            {
                let full_ref = git_dir.join(ref_path.trim());
                if full_ref.exists() {
                    println!("cargo:rerun-if-changed={}", full_ref.display());
                }
            }
        }
        let index = git_dir.join("index");
        if index.exists() {
            println!("cargo:rerun-if-changed={}", index.display());
        }
    }

    let git_sha12 = Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .current_dir(repo_root)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "000000000000".to_string());

    let git_dirty = Command::new("git")
        .args(["status", "--porcelain"])
        .current_dir(repo_root)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| !o.stdout.is_empty())
        .unwrap_or(false);

    println!("cargo:rustc-env=TSF_GIT_SHA12={git_sha12}");
    println!(
        "cargo:rustc-env=TSF_GIT_DIRTY={}",
        if git_dirty { "1" } else { "0" }
    );
}
