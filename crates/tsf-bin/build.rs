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

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .unwrap_or(&manifest_dir);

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
