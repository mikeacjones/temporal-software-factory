//! Fail-closed, source-preserving CI workflow YAML inspector and shared onboarding
//! CI migration planner bridge (Phase 4 / P4E, Spec §4.1–§4.3, ADR-0022).
//!
//! Security & fail-closed invariants:
//! - Strictly rejects duplicate mapping keys at ANY nesting level.
//! - Strictly rejects YAML anchors (`&anchor`), aliases (`*alias`), merge keys (`<<:`),
//!   and arbitrary YAML tags (`!!...`, `!<...>`).
//! - Strictly rejects tabs in indentation, unclosed quotes/brackets/braces, multiple YAML
//!   documents, non-mapping root documents, malformed indentation, unknown `needs:` targets,
//!   `needs:` cycles, and path traversal / non-workflow paths.
//! - Pluggable parser seam (`CiWorkflowParser` + `CiWorkflowParserRegistry`) supporting both
//!   `.github/workflows/*.{yml,yaml}` and `.forgejo/workflows/*.{yml,yaml}`.
//! - Provides the single shared workspace inspection & planning entry point
//!   ([`plan_onboarding_ci_migration_for_workspace`]) invoked identically by both
//!   `repo_onboarding` Interactive Agent Session turns and the deterministic Operator console
//!   onboarding wizard / dry-run flow.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tsf_policy::capacity::{CapacityBudget, CapacityGroupBudget};
use tsf_policy::ci_migration::{
    CheckoutRefSpec, CiArtifactUploadCondition, CiArtifactUploadInspection, CiJobInspection,
    CiMigrationOperatorAcknowledgments, CiMigrationPlan, CiMigrationPlanError,
    CiMigrationPlanInput, CiStepInspection, CiWorkflowProviderKind, ParsedCiWorkflow,
    PullRequestActivityScope, PushBranchFilterInspection, TriggerSelector, WorkflowInventoryEntry,
    inspect_shell_script_capabilities_and_release_with_env_and_preceding_browsers,
    is_effective_unconditional_step, plan_ci_migration,
    resolve_checkout_ref_spec_for_base_branch,
};
use tsf_policy::config::{
    HOST_MAX_TIMEOUT_MINUTES, HostConfig, MAX_MACOS_SLOTS, ProjectEntry, ProjectsConfig,
    RepoConfig, RunnerAdapterKind, RunnerArch, RunnerOs, RunnerPlatformConfig,
};
use tsf_policy::execution_plan::{
    PlatformId, RunnerIsolationProfile, RunnerPlatformDescriptor,
};
use tsf_policy::identity::{GitHostId, VerificationTarget};

use crate::crypto::sha256_hex;
use crate::github_inception::read_projects_registry_raw_and_revision;
use crate::runner_backend::{DockerRunnerBackend, RunnerBackendRegistry, TartMacosRunnerBackend};

/// Maximum bytes read for a single workflow YAML file (1 MiB).
pub const MAX_CI_WORKFLOW_BYTES: usize = 1024 * 1024;
/// Maximum bytes read for a single onboarding configuration file (`.tsf.toml`, `AGENTS.md`,
/// `.tsf/*`, etc.) enforced uniformly across wizard, snapshot, and MCP committed reads
/// (Round-15 Standards P2-2).
pub const MAX_ONBOARDING_CONFIG_FILE_BYTES: u64 = 1024 * 1024;
/// Maximum number of CI workflow files read during a single direct-Git workflow inspection
/// (Round-15 Standards P2-3).
pub const MAX_ONBOARDING_WORKFLOW_FILES: usize = 256;
/// Maximum aggregate bytes across all CI workflow files read during a single direct-Git
/// inspection, enforced via `git cat-file -s` before materializing blob bytes
/// (Round-15 Standards P2-3).
pub const MAX_ONBOARDING_WORKFLOW_TOTAL_BYTES: u64 = 8 * 1024 * 1024;

/// Fail-closed errors returned when inspecting or parsing CI workflow definitions.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CiWorkflowParseError {
    #[error("invalid or unsafe CI workflow path '{path}': {reason}")]
    InvalidWorkflowPath { path: String, reason: String },

    #[error("no registered CI workflow parser handles path '{path}'")]
    UnsupportedWorkflowPath { path: String },

    #[error("duplicate CI workflow path '{path}'")]
    DuplicateWorkflowPath { path: String },

    #[error("workflow '{path}' is not valid UTF-8: {reason}")]
    InvalidUtf8 { path: String, reason: String },

    #[error("workflow '{path}' exceeds maximum allowed size ({actual} > {max} bytes)")]
    WorkflowTooLarge {
        path: String,
        actual: usize,
        max: usize,
    },

    #[error("workflow '{path}' line {line}: tab character forbidden in YAML indentation")]
    TabInIndentation { path: String, line: usize },

    #[error("workflow '{path}' line {line}: duplicate YAML mapping key '{key}'")]
    DuplicateMappingKey {
        path: String,
        line: usize,
        key: String,
    },

    #[error("workflow '{path}' line {line}: YAML anchors and aliases are forbidden ('{token}')")]
    AnchorOrAliasForbidden {
        path: String,
        line: usize,
        token: String,
    },

    #[error("workflow '{path}' line {line}: YAML merge key '<<' is forbidden")]
    MergeKeyForbidden { path: String, line: usize },

    #[error("workflow '{path}' line {line}: unsupported YAML tag '{token}'")]
    UnsupportedYamlTag {
        path: String,
        line: usize,
        token: String,
    },

    #[error("workflow '{path}' line {line}: malformed or ambiguous YAML: {reason}")]
    MalformedYaml {
        path: String,
        line: usize,
        reason: String,
    },

    #[error("workflow '{path}': invalid workflow structure: {reason}")]
    InvalidWorkflowStructure { path: String, reason: String },

    #[error("workflow '{path}' job '{job_id}' declares needs on unknown job '{missing_job}'")]
    UnknownNeedsJob {
        path: String,
        job_id: String,
        missing_job: String,
    },

    #[error("workflow '{path}' contains a cycle in job `needs:` dependencies: {cycle}")]
    NeedsCycle { path: String, cycle: String },

    #[error("failed to inspect CI workflows in '{path}': {reason}")]
    Io { path: String, reason: String },
}

/// Pluggable provider-agnostic CI workflow parser seam (Spec §4.1).
pub trait CiWorkflowParser: Send + Sync {
    fn provider_kind(&self) -> CiWorkflowProviderKind;
    fn matches_path(&self, rel_path: &str) -> bool;
    fn parse_workflow(
        &self,
        rel_path: &str,
        raw_bytes: &[u8],
    ) -> Result<ParsedCiWorkflow, CiWorkflowParseError>;
}

/// Actions YAML workflow parser for `.github/workflows/*.{yml,yaml}`.
#[derive(Debug, Default, Clone, Copy)]
pub struct GitHubActionsWorkflowParser;

impl CiWorkflowParser for GitHubActionsWorkflowParser {
    fn provider_kind(&self) -> CiWorkflowProviderKind {
        CiWorkflowProviderKind::GitHubActions
    }

    fn matches_path(&self, rel_path: &str) -> bool {
        is_valid_actions_workflow_path(rel_path, ".github/workflows/")
    }

    fn parse_workflow(
        &self,
        rel_path: &str,
        raw_bytes: &[u8],
    ) -> Result<ParsedCiWorkflow, CiWorkflowParseError> {
        validate_workflow_rel_path(rel_path)?;
        if !self.matches_path(rel_path) {
            return Err(CiWorkflowParseError::InvalidWorkflowPath {
                path: rel_path.to_string(),
                reason: "expected '.github/workflows/<name>.{yml,yaml}'".into(),
            });
        }
        parse_actions_workflow_blob(
            CiWorkflowProviderKind::GitHubActions,
            rel_path,
            raw_bytes,
            None,
        )
    }
}

/// Actions YAML workflow parser for `.forgejo/workflows/*.{yml,yaml}`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ForgejoActionsWorkflowParser;

impl CiWorkflowParser for ForgejoActionsWorkflowParser {
    fn provider_kind(&self) -> CiWorkflowProviderKind {
        CiWorkflowProviderKind::ForgejoActions
    }

    fn matches_path(&self, rel_path: &str) -> bool {
        is_valid_actions_workflow_path(rel_path, ".forgejo/workflows/")
    }

    fn parse_workflow(
        &self,
        rel_path: &str,
        raw_bytes: &[u8],
    ) -> Result<ParsedCiWorkflow, CiWorkflowParseError> {
        validate_workflow_rel_path(rel_path)?;
        if !self.matches_path(rel_path) {
            return Err(CiWorkflowParseError::InvalidWorkflowPath {
                path: rel_path.to_string(),
                reason: "expected '.forgejo/workflows/<name>.{yml,yaml}'".into(),
            });
        }
        parse_actions_workflow_blob(
            CiWorkflowProviderKind::ForgejoActions,
            rel_path,
            raw_bytes,
            None,
        )
    }
}

/// Registry dispatching pinned CI workflow blobs to registered [`CiWorkflowParser`] implementations.
#[derive(Clone)]
pub struct CiWorkflowParserRegistry {
    parsers: Vec<Arc<dyn CiWorkflowParser>>,
}

impl Default for CiWorkflowParserRegistry {
    fn default() -> Self {
        Self {
            parsers: vec![
                Arc::new(GitHubActionsWorkflowParser),
                Arc::new(ForgejoActionsWorkflowParser),
            ],
        }
    }
}

impl CiWorkflowParserRegistry {
    pub fn new(parsers: Vec<Arc<dyn CiWorkflowParser>>) -> Self {
        Self { parsers }
    }

    /// Parse a single pinned workflow blob `(rel_path, raw_bytes)`.
    pub fn parse_blob(
        &self,
        rel_path: &str,
        raw_bytes: &[u8],
    ) -> Result<ParsedCiWorkflow, CiWorkflowParseError> {
        validate_workflow_rel_path(rel_path)?;
        for parser in &self.parsers {
            if parser.matches_path(rel_path) {
                return parser.parse_workflow(rel_path, raw_bytes);
            }
        }
        Err(CiWorkflowParseError::UnsupportedWorkflowPath {
            path: rel_path.to_string(),
        })
    }

    /// Parse a batch of pinned workflow blobs deterministically sorted by path, rejecting duplicates.
    pub fn parse_blobs(
        &self,
        blobs: &[(String, Vec<u8>)],
    ) -> Result<Vec<ParsedCiWorkflow>, CiWorkflowParseError> {
        let mut by_path: BTreeMap<&str, &[u8]> = BTreeMap::new();
        for (path, bytes) in blobs {
            validate_workflow_rel_path(path)?;
            if by_path.insert(path.as_str(), bytes.as_slice()).is_some() {
                return Err(CiWorkflowParseError::DuplicateWorkflowPath { path: path.clone() });
            }
        }
        let mut out = Vec::with_capacity(by_path.len());
        for (path, bytes) in by_path {
            out.push(self.parse_blob(path, bytes)?);
        }
        Ok(out)
    }
}

/// Parse a single pinned CI workflow blob using the default parser registry (`.github/workflows/`
/// and `.forgejo/workflows/`).
pub fn parse_ci_workflow_blob(
    rel_path: &str,
    raw_bytes: &[u8],
) -> Result<ParsedCiWorkflow, CiWorkflowParseError> {
    CiWorkflowParserRegistry::default().parse_blob(rel_path, raw_bytes)
}

/// Parse a single pinned CI workflow blob with an explicit repository `base_branch` so
/// `actions/checkout` `with.ref:` is classified strictly against the repo's configured
/// `base_branch` (never hardcoded `main`/`master`) (P1-6).
pub fn parse_ci_workflow_blob_for_base_branch(
    rel_path: &str,
    raw_bytes: &[u8],
    base_branch: Option<&str>,
) -> Result<ParsedCiWorkflow, CiWorkflowParseError> {
    validate_workflow_rel_path(rel_path)?;
    if is_valid_actions_workflow_path(rel_path, ".github/workflows/") {
        parse_actions_workflow_blob(
            CiWorkflowProviderKind::GitHubActions,
            rel_path,
            raw_bytes,
            base_branch,
        )
    } else if is_valid_actions_workflow_path(rel_path, ".forgejo/workflows/") {
        parse_actions_workflow_blob(
            CiWorkflowProviderKind::ForgejoActions,
            rel_path,
            raw_bytes,
            base_branch,
        )
    } else {
        Err(CiWorkflowParseError::UnsupportedWorkflowPath {
            path: rel_path.to_string(),
        })
    }
}

/// Parse a batch of pinned CI workflow blobs deterministically sorted by path.
pub fn inspect_ci_workflow_blobs(
    blobs: &[(String, Vec<u8>)],
) -> Result<Vec<ParsedCiWorkflow>, CiWorkflowParseError> {
    CiWorkflowParserRegistry::default().parse_blobs(blobs)
}

/// Parse a batch of pinned CI workflow blobs deterministically sorted by path using an explicit
/// repository `base_branch` for `actions/checkout` `with.ref:` classification (P1-6).
pub fn inspect_ci_workflow_blobs_for_base_branch(
    blobs: &[(String, Vec<u8>)],
    base_branch: Option<&str>,
) -> Result<Vec<ParsedCiWorkflow>, CiWorkflowParseError> {
    let mut by_path: BTreeMap<&str, &[u8]> = BTreeMap::new();
    for (path, bytes) in blobs {
        validate_workflow_rel_path(path)?;
        if by_path.insert(path.as_str(), bytes.as_slice()).is_some() {
            return Err(CiWorkflowParseError::DuplicateWorkflowPath { path: path.clone() });
        }
    }
    let mut out = Vec::with_capacity(by_path.len());
    for (path, bytes) in by_path {
        out.push(parse_ci_workflow_blob_for_base_branch(
            path,
            bytes,
            base_branch,
        )?);
    }
    Ok(out)
}

/// Confined, symlink-rejecting CI workflow discovery & fail-closed parsing from a pinned
/// repository checkout directory (`repo_root`), scanning `.github/workflows/` and
/// `.forgejo/workflows/` in deterministic sorted order.
pub fn inspect_ci_workflows_from_dir(
    repo_root: &Path,
) -> Result<Vec<ParsedCiWorkflow>, CiWorkflowParseError> {
    inspect_ci_workflows_from_dir_for_base_branch(repo_root, None)
}

/// Verify that `parent` directly contains an entry whose exact on-disk filename matches
/// `expected_name` byte-for-byte via `fs::read_dir` (Round-14 Standards P2-1).
///
/// Prevents case-insensitive macOS APFS lookups from allowing `.GitHub/workflows/ci.yml` to
/// masquerade as `.github/workflows/ci.yml` or `agents.md` to masquerade as `AGENTS.md`!
pub fn dir_has_exact_case_entry(parent: &Path, expected_name: &str) -> Result<bool, String> {
    let expected = OsStr::new(expected_name);
    let entries = match fs::read_dir(parent) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(format!(
                "failed to list directory '{}' for exact-case verification: {e}",
                parent.display()
            ));
        }
    };
    for entry_res in entries {
        let entry = entry_res.map_err(|e| {
            format!(
                "failed to read directory entry in '{}': {e}",
                parent.display()
            )
        })?;
        if entry.file_name() == expected {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Confined, symlink-rejecting, exact-case CI workflow discovery & fail-closed parsing from
/// `repo_root` classifying `actions/checkout` `with.ref:` against `base_branch` (P1-6, Round-14 P2-1).
pub fn inspect_ci_workflows_from_dir_for_base_branch(
    repo_root: &Path,
    base_branch: Option<&str>,
) -> Result<Vec<ParsedCiWorkflow>, CiWorkflowParseError> {
    let canonical_root = fs::canonicalize(repo_root).map_err(|e| CiWorkflowParseError::Io {
        path: repo_root.display().to_string(),
        reason: format!("failed to canonicalize workspace root: {e}"),
    })?;
    if !canonical_root.is_dir() {
        return Err(CiWorkflowParseError::Io {
            path: canonical_root.display().to_string(),
            reason: "workspace root is not a directory".into(),
        });
    }

    let mut blobs: Vec<(String, Vec<u8>)> = Vec::new();
    for dir_parts in [[".github", "workflows"], [".forgejo", "workflows"]] {
        let mut cur = canonical_root.clone();
        let mut exists = true;
        for seg in dir_parts {
            // Round-14 Standards P2-1: Enforce exact component casing on case-insensitive APFS so
            // `.GitHub/workflows` NEVER masquerades as `.github/workflows`!
            let exact_present = dir_has_exact_case_entry(&cur, seg).map_err(|e| {
                CiWorkflowParseError::Io {
                    path: cur.display().to_string(),
                    reason: e,
                }
            })?;
            if !exact_present {
                exists = false;
                break;
            }
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    exists = false;
                    break;
                }
                Err(e) => {
                    return Err(CiWorkflowParseError::Io {
                        path: cur.display().to_string(),
                        reason: format!("failed to stat workflow directory: {e}"),
                    });
                }
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(CiWorkflowParseError::InvalidWorkflowPath {
                            path: format!("{}/{}", dir_parts[0], dir_parts[1]),
                            reason: "refusing to traverse symlinked workflow directory".into(),
                        });
                    }
                    if !meta.file_type().is_dir() {
                        return Err(CiWorkflowParseError::InvalidWorkflowPath {
                            path: format!("{}/{}", dir_parts[0], dir_parts[1]),
                            reason: "workflow directory path is not a directory".into(),
                        });
                    }
                }
            }
        }
        if !exists {
            continue;
        }
        let canon_dir = fs::canonicalize(&cur).map_err(|e| CiWorkflowParseError::Io {
            path: cur.display().to_string(),
            reason: format!("failed to canonicalize workflow directory: {e}"),
        })?;
        if !canon_dir.starts_with(&canonical_root) {
            return Err(CiWorkflowParseError::InvalidWorkflowPath {
                path: format!("{}/{}", dir_parts[0], dir_parts[1]),
                reason: "workflow directory escaped repository root".into(),
            });
        }

        let entries = fs::read_dir(&canon_dir).map_err(|e| CiWorkflowParseError::Io {
            path: canon_dir.display().to_string(),
            reason: format!("failed to list workflow directory: {e}"),
        })?;
        let mut file_names: Vec<String> = Vec::new();
        for entry_res in entries {
            let entry = entry_res.map_err(|e| CiWorkflowParseError::Io {
                path: canon_dir.display().to_string(),
                reason: format!("failed to read workflow directory entry: {e}"),
            })?;
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if !(name.ends_with(".yml") || name.ends_with(".yaml")) {
                continue;
            }
            file_names.push(name);
        }
        file_names.sort();

        for name in file_names {
            let rel_path = format!("{}/{}/{name}", dir_parts[0], dir_parts[1]);
            let target = canon_dir.join(&name);
            let meta = fs::symlink_metadata(&target).map_err(|e| CiWorkflowParseError::Io {
                path: rel_path.clone(),
                reason: format!("failed to stat workflow file: {e}"),
            })?;
            if meta.file_type().is_symlink() {
                return Err(CiWorkflowParseError::InvalidWorkflowPath {
                    path: rel_path,
                    reason: "refusing to read symlinked CI workflow file".into(),
                });
            }
            if !meta.file_type().is_file() {
                return Err(CiWorkflowParseError::InvalidWorkflowPath {
                    path: rel_path,
                    reason: "CI workflow entry is not a regular file".into(),
                });
            }
            if meta.len() as usize > MAX_CI_WORKFLOW_BYTES {
                return Err(CiWorkflowParseError::WorkflowTooLarge {
                    path: rel_path,
                    actual: meta.len() as usize,
                    max: MAX_CI_WORKFLOW_BYTES,
                });
            }
            let mut file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&target)
                .map_err(|e| CiWorkflowParseError::Io {
                    path: rel_path.clone(),
                    reason: format!("O_NOFOLLOW open failed: {e}"),
                })?;
            let mut raw = Vec::new();
            file.read_to_end(&mut raw)
                .map_err(|e| CiWorkflowParseError::Io {
                    path: rel_path.clone(),
                    reason: format!("failed to read workflow bytes: {e}"),
                })?;
            blobs.push((rel_path, raw));
        }
    }

    inspect_ci_workflow_blobs_for_base_branch(&blobs, base_branch)
}

fn is_valid_40_hex_sha(sha: &str) -> bool {
    sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_git_rel_path(rel_path: &str) -> Result<(), String> {
    let trimmed = rel_path.trim();
    if trimmed.is_empty()
        || trimmed != rel_path
        || trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(format!("unsafe relative path '{rel_path}'"));
    }
    for comp in Path::new(rel_path).components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(format!("unsafe relative path '{rel_path}'"));
        }
    }
    Ok(())
}

/// Inspect the exact byte size of a committed Git object (`git cat-file -s <oid>`) BEFORE
/// materializing its contents (Round-13 Standards P2-2).
fn read_committed_git_object_size(repo_root: &Path, oid: &str, label: &str) -> Result<u64, String> {
    let size_out = std::process::Command::new("git")
        .current_dir(repo_root)
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["-c", "core.hooksPath=/dev/null", "cat-file", "-s", oid])
        .output()
        .map_err(|e| format!("failed to inspect git blob size for '{label}': {e}"))?;
    if !size_out.status.success() {
        return Err(format!(
            "git cat-file -s failed for '{label}': {}",
            String::from_utf8_lossy(&size_out.stderr).trim()
        ));
    }
    let raw = String::from_utf8_lossy(&size_out.stdout);
    raw.trim()
        .parse::<u64>()
        .map_err(|e| format!("invalid git blob size '{raw}' for '{label}': {e}"))
}

/// Read the exact committed Git blob bytes at `<commit_sha>:<rel_path>` with an optional maximum
/// byte budget checked via `git cat-file -s` BEFORE materializing bytes (Round-13 Standards P2-2).
pub fn read_committed_git_blob_bounded_at_commit(
    repo_root: &Path,
    commit_sha: &str,
    rel_path: &str,
    max_file_bytes: Option<u64>,
) -> Result<Option<Vec<u8>>, String> {
    validate_git_rel_path(rel_path)?;
    let sha = commit_sha.trim();
    if !is_valid_40_hex_sha(sha) {
        return Err(format!(
            "committed git blob read requires a full 40-hex commit SHA (got '{commit_sha}')"
        ));
    }

    // Walk every ancestor prefix so a committed symlink directory (e.g. `.tsf -> /etc`) is
    // rejected fail-closed before reading the leaf entry!
    let mut prefix = String::new();
    let segments: Vec<&str> = rel_path.split('/').collect();
    for seg in &segments[..segments.len().saturating_sub(1)] {
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        let dir_out = std::process::Command::new("git")
            .current_dir(repo_root)
            .env("GIT_TERMINAL_PROMPT", "0")
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "ls-tree",
                "-z",
                sha,
                "--",
                &prefix,
            ])
            .output()
            .map_err(|e| format!("failed to inspect committed parent '{prefix}' at '{sha}': {e}"))?;
        if !dir_out.status.success() {
            return Err(format!(
                "git ls-tree failed for '{sha}:{prefix}': {}",
                String::from_utf8_lossy(&dir_out.stderr).trim()
            ));
        }
        for entry in dir_out.stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
            let Some(tab_pos) = entry.iter().position(|&b| b == b'\t') else {
                continue;
            };
            let entry_path = std::str::from_utf8(&entry[tab_pos + 1..]).unwrap_or("");
            if entry_path != prefix {
                continue;
            }
            let header = std::str::from_utf8(&entry[..tab_pos]).unwrap_or("");
            let mut parts = header.split_whitespace();
            let mode = parts.next().unwrap_or("");
            let obj_type = parts.next().unwrap_or("");
            if mode == "120000" {
                return Err(format!(
                    "refusing committed symlink directory '{prefix}' at '{sha}'"
                ));
            }
            if obj_type != "tree" {
                return Err(format!(
                    "committed parent '{prefix}' at '{sha}' is not a directory (type='{obj_type}')"
                ));
            }
        }
    }

    let ls_out = std::process::Command::new("git")
        .current_dir(repo_root)
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "ls-tree",
            "-z",
            sha,
            "--",
            rel_path,
        ])
        .output()
        .map_err(|e| format!("failed to inspect committed path '{rel_path}' at '{sha}': {e}"))?;
    if !ls_out.status.success() {
        return Err(format!(
            "git ls-tree failed for '{sha}:{rel_path}': {}",
            String::from_utf8_lossy(&ls_out.stderr).trim()
        ));
    }
    let mut matched_oid: Option<String> = None;
    for entry in ls_out.stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let Some(tab_pos) = entry.iter().position(|&b| b == b'\t') else {
            return Err(format!("malformed git ls-tree output for '{sha}:{rel_path}'"));
        };
        let entry_path = std::str::from_utf8(&entry[tab_pos + 1..])
            .map_err(|_| format!("non-UTF-8 git ls-tree path for '{sha}:{rel_path}'"))?;
        if entry_path != rel_path {
            continue;
        }
        let header = std::str::from_utf8(&entry[..tab_pos])
            .map_err(|_| format!("non-UTF-8 git ls-tree header for '{sha}:{rel_path}'"))?;
        let mut parts = header.split_whitespace();
        let mode = parts.next().unwrap_or("");
        let obj_type = parts.next().unwrap_or("");
        let obj_oid = parts.next().unwrap_or("");
        if mode == "120000" {
            return Err(format!("refusing committed symlink '{rel_path}' at '{sha}'"));
        }
        if obj_type != "blob" || obj_oid.is_empty() {
            return Err(format!(
                "refusing non-blob git entry '{rel_path}' (type='{obj_type}') at '{sha}'"
            ));
        }
        matched_oid = Some(obj_oid.to_string());
        break;
    }
    let Some(oid) = matched_oid else {
        return Ok(None);
    };
    if let Some(limit) = max_file_bytes {
        let size = read_committed_git_object_size(repo_root, &oid, &format!("{sha}:{rel_path}"))?;
        if size > limit {
            return Err(format!(
                "committed configuration file '{rel_path}' ({size} bytes) exceeds maximum allowed size ({limit} bytes); refusing incomplete onboarding snapshot"
            ));
        }
    }
    let blob_out = std::process::Command::new("git")
        .current_dir(repo_root)
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["-c", "core.hooksPath=/dev/null", "cat-file", "blob", &oid])
        .output()
        .map_err(|e| format!("failed to read git blob '{sha}:{rel_path}': {e}"))?;
    if !blob_out.status.success() {
        return Err(format!(
            "git cat-file blob failed for '{sha}:{rel_path}': {}",
            String::from_utf8_lossy(&blob_out.stderr).trim()
        ));
    }
    Ok(Some(blob_out.stdout))
}

/// Read the exact committed Git blob bytes at `<commit_sha>:<rel_path>` via `git ls-tree` +
/// `git cat-file blob`, bypassing working-tree `.gitattributes` filters (`eol=crlf`, `ident`)
/// and rejecting symlinks (`120000`) and non-blob entries fail-closed (Round-12 P2-1).
pub fn read_committed_git_blob_at_commit(
    repo_root: &Path,
    commit_sha: &str,
    rel_path: &str,
) -> Result<Option<Vec<u8>>, String> {
    read_committed_git_blob_bounded_at_commit(repo_root, commit_sha, rel_path, None)
}

/// UTF-8 wrapper over [`read_committed_git_blob_bounded_at_commit`] enforcing an optional byte
/// limit via `git cat-file -s` BEFORE materializing blob bytes (Round-14 Standards P2-2).
pub fn read_committed_git_text_bounded_at_commit(
    repo_root: &Path,
    commit_sha: &str,
    rel_path: &str,
    max_file_bytes: Option<u64>,
) -> Result<Option<String>, String> {
    let Some(bytes) =
        read_committed_git_blob_bounded_at_commit(repo_root, commit_sha, rel_path, max_file_bytes)?
    else {
        return Ok(None);
    };
    let raw = String::from_utf8(bytes)
        .map_err(|e| format!("committed file '{rel_path}' at '{commit_sha}' is not valid UTF-8: {e}"))?;
    Ok(Some(raw))
}

/// UTF-8 wrapper over [`read_committed_git_blob_at_commit`] (Round-12 P2-1).
pub fn read_committed_git_text_at_commit(
    repo_root: &Path,
    commit_sha: &str,
    rel_path: &str,
) -> Result<Option<String>, String> {
    read_committed_git_text_bounded_at_commit(repo_root, commit_sha, rel_path, None)
}

/// Recursively read all committed Git blob entries under `dir_rel_path` at `commit_sha` via
/// `git ls-tree -r -z` + `git cat-file -s` + `git cat-file blob`, enforcing per-file, file-count,
/// and aggregate byte budgets **during traversal before materializing bytes** and failing closed
/// instead of silently omitting oversized or budget-exceeding files (Round-12 P2-1, Round-13 P2-2).
pub fn read_committed_git_tree_blobs_at_commit(
    repo_root: &Path,
    commit_sha: &str,
    dir_rel_path: &str,
    max_file_bytes: u64,
    max_files: usize,
    max_total_bytes: u64,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    validate_git_rel_path(dir_rel_path)?;
    let sha = commit_sha.trim();
    if !is_valid_40_hex_sha(sha) {
        return Err(format!(
            "committed git tree read requires a full 40-hex commit SHA (got '{commit_sha}')"
        ));
    }
    let dir_out = std::process::Command::new("git")
        .current_dir(repo_root)
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "ls-tree",
            "-z",
            sha,
            "--",
            dir_rel_path,
        ])
        .output()
        .map_err(|e| format!("failed to inspect committed directory '{dir_rel_path}' at '{sha}': {e}"))?;
    if !dir_out.status.success() {
        return Err(format!(
            "git ls-tree failed for '{sha}:{dir_rel_path}': {}",
            String::from_utf8_lossy(&dir_out.stderr).trim()
        ));
    }
    let mut dir_exists = false;
    for entry in dir_out.stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let Some(tab_pos) = entry.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let entry_path = std::str::from_utf8(&entry[tab_pos + 1..]).unwrap_or("");
        if entry_path != dir_rel_path {
            continue;
        }
        let header = std::str::from_utf8(&entry[..tab_pos]).unwrap_or("");
        let mut parts = header.split_whitespace();
        let mode = parts.next().unwrap_or("");
        let obj_type = parts.next().unwrap_or("");
        if mode == "120000" {
            return Err(format!(
                "refusing committed symlink directory '{dir_rel_path}' at '{sha}'"
            ));
        }
        if obj_type == "tree" {
            dir_exists = true;
        }
    }
    if !dir_exists {
        return Ok(Vec::new());
    }
    let prefix_slash = format!("{dir_rel_path}/");
    let ls_out = std::process::Command::new("git")
        .current_dir(repo_root)
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "ls-tree",
            "-r",
            "-z",
            sha,
            "--",
            &prefix_slash,
        ])
        .output()
        .map_err(|e| format!("failed to list committed tree '{dir_rel_path}' at '{sha}': {e}"))?;
    if !ls_out.status.success() {
        return Err(format!(
            "git ls-tree -r failed for '{sha}:{dir_rel_path}': {}",
            String::from_utf8_lossy(&ls_out.stderr).trim()
        ));
    }
    let mut entries: Vec<(String, String)> = Vec::new();
    for entry in ls_out.stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let Some(tab_pos) = entry.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let header = std::str::from_utf8(&entry[..tab_pos]).unwrap_or("");
        let Ok(entry_path) = std::str::from_utf8(&entry[tab_pos + 1..]) else {
            return Err(format!(
                "non-UTF-8 path in committed tree '{dir_rel_path}' at '{sha}'"
            ));
        };
        let mut parts = header.split_whitespace();
        let mode = parts.next().unwrap_or("");
        let obj_type = parts.next().unwrap_or("");
        let obj_oid = parts.next().unwrap_or("");
        if mode == "120000" {
            return Err(format!(
                "refusing committed symlink '{entry_path}' inside '{dir_rel_path}' at '{sha}'"
            ));
        }
        if obj_type != "blob" || obj_oid.is_empty() {
            continue;
        }
        validate_git_rel_path(entry_path)?;
        entries.push((entry_path.to_string(), obj_oid.to_string()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut results = Vec::new();
    let mut running_total_bytes: u64 = 0;
    for (entry_path, obj_oid) in entries {
        // Round-13 Standards P2-2: Inspect blob size via `git cat-file -s` and enforce file-count,
        // per-file, and aggregate byte budgets BEFORE materializing blob bytes; fail closed
        // instead of silently truncating or omitting priority configuration files!
        let blob_size =
            read_committed_git_object_size(repo_root, &obj_oid, &format!("{sha}:{entry_path}"))?;
        if blob_size > max_file_bytes {
            return Err(format!(
                "committed configuration file '{entry_path}' ({blob_size} bytes) exceeds maximum allowed size ({max_file_bytes} bytes); refusing incomplete onboarding snapshot"
            ));
        }
        if results.len() >= max_files {
            return Err(format!(
                "committed tree '{dir_rel_path}' exceeds maximum onboarding snapshot file budget ({max_files} files) at '{entry_path}'; refusing incomplete snapshot"
            ));
        }
        if running_total_bytes.saturating_add(blob_size) > max_total_bytes {
            return Err(format!(
                "committed tree '{dir_rel_path}' exceeds onboarding snapshot byte budget ({max_total_bytes} bytes) at '{entry_path}'; refusing incomplete snapshot"
            ));
        }
        let blob_out = std::process::Command::new("git")
            .current_dir(repo_root)
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(["-c", "core.hooksPath=/dev/null", "cat-file", "blob", &obj_oid])
            .output()
            .map_err(|e| format!("failed to read git blob '{sha}:{entry_path}': {e}"))?;
        if !blob_out.status.success() {
            return Err(format!(
                "git cat-file blob failed for '{sha}:{entry_path}': {}",
                String::from_utf8_lossy(&blob_out.stderr).trim()
            ));
        }
        running_total_bytes = running_total_bytes.saturating_add(blob_out.stdout.len() as u64);
        results.push((entry_path, blob_out.stdout));
    }
    Ok(results)
}

/// Read exact committed CI workflow blob bytes (`.github/workflows/*.{yml,yaml}` and
/// `.forgejo/workflows/*.{yml,yaml}`) directly from Git's object database at `commit_sha`
/// (`git ls-tree` + `git cat-file blob`), bypassing `.gitattributes` EOL/smudge transforms
/// so `blob_sha256` ALWAYS matches the committed Git blob hash (Round-6 P2-2).
///
/// Fails closed on non-40-hex commit refs (`HEAD`, branch names, short SHAs — Round-10 P2-1),
/// symlinks (`mode 120000`), non-blob entries, non-UTF-8 paths, oversized blobs
/// (`> MAX_CI_WORKFLOW_BYTES`), or any Git command failure.
pub fn read_committed_ci_workflow_blobs_from_git(
    repo_root: &Path,
    commit_sha: &str,
) -> Result<Vec<(String, Vec<u8>)>, CiWorkflowParseError> {
    // Round-15 Standards P2-3: Enforce centralized file-count and aggregate byte budgets via
    // `git cat-file -s` BEFORE materializing blob bytes on EVERY production direct-Git workflow
    // inspection path (preview, dry-run, MCP, wizard, and snapshot).
    read_committed_ci_workflow_blobs_from_git_bounded(
        repo_root,
        commit_sha,
        MAX_CI_WORKFLOW_BYTES,
        Some(MAX_ONBOARDING_WORKFLOW_FILES),
        Some(MAX_ONBOARDING_WORKFLOW_TOTAL_BYTES),
    )
}

/// Streaming-budget variant of [`read_committed_ci_workflow_blobs_from_git`] checking per-file,
/// file-count, and aggregate byte budgets via `git cat-file -s` **before** materializing each
/// workflow blob's bytes (Round-14 Standards P2-2).
pub fn read_committed_ci_workflow_blobs_from_git_bounded(
    repo_root: &Path,
    commit_sha: &str,
    max_file_bytes: usize,
    max_files: Option<usize>,
    max_total_bytes: Option<u64>,
) -> Result<Vec<(String, Vec<u8>)>, CiWorkflowParseError> {
    let sha = commit_sha.trim();
    if !is_valid_40_hex_sha(sha) {
        return Err(CiWorkflowParseError::Io {
            path: repo_root.display().to_string(),
            reason: format!(
                "commit_sha must be a full 40-hex Git commit SHA (refusing mutable/ambiguous ref '{commit_sha}')"
            ),
        });
    }

    // Round-8 P2-6: Validate `.github` / `.forgejo` AND `<parent>/workflows` WITHOUT `-d`
    // (because `git ls-tree -d` hides committed `120000` symlink blobs!). Query root-level
    // `.github` / `.forgejo` first, then `<parent>/workflows` for each verified tree, checking
    // ONLY exact paths so ordinary sibling files (e.g. `.github/CODEOWNERS`, `.github/dependabot.yml`)
    // are completely ignored while committed symlinks at `.github` or `.github/workflows` fail closed!
    let check_exact_tree_entries = |targets: &[&str]| -> Result<Vec<String>, CiWorkflowParseError> {
        let mut cmd = std::process::Command::new("git");
        cmd.current_dir(repo_root)
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(["-c", "core.hooksPath=/dev/null", "ls-tree", "-z", sha, "--"]);
        for t in targets {
            cmd.arg(t);
        }
        let out = cmd.output().map_err(|e| CiWorkflowParseError::Io {
            path: repo_root.display().to_string(),
            reason: format!("failed to run git ls-tree for workflow directories: {e}"),
        })?;
        if !out.status.success() {
            return Err(CiWorkflowParseError::Io {
                path: repo_root.display().to_string(),
                reason: format!(
                    "git ls-tree failed for commit '{sha}': {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            });
        }
        let mut verified_trees = Vec::new();
        for entry in out.stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
            let Some(tab_pos) = entry.iter().position(|&b| b == b'\t') else {
                continue;
            };
            let header = std::str::from_utf8(&entry[..tab_pos]).unwrap_or("");
            let entry_path = std::str::from_utf8(&entry[tab_pos + 1..]).unwrap_or("");
            if !targets.contains(&entry_path) {
                continue;
            }
            let mut parts = header.split_whitespace();
            let mode = parts.next().unwrap_or("");
            let obj_type = parts.next().unwrap_or("");
            if mode == "120000" {
                return Err(CiWorkflowParseError::InvalidWorkflowPath {
                    path: entry_path.to_string(),
                    reason: "refusing to traverse symlinked workflow directory".into(),
                });
            }
            if obj_type != "tree" {
                return Err(CiWorkflowParseError::InvalidWorkflowPath {
                    path: entry_path.to_string(),
                    reason: "workflow directory path is not a directory".into(),
                });
            }
            verified_trees.push(entry_path.to_string());
        }
        Ok(verified_trees)
    };

    let parent_trees = check_exact_tree_entries(&[".github", ".forgejo"])?;
    let mut workflow_dir_targets: Vec<String> = Vec::new();
    for parent in &parent_trees {
        workflow_dir_targets.push(format!("{parent}/workflows"));
    }
    if !workflow_dir_targets.is_empty() {
        let target_refs: Vec<&str> = workflow_dir_targets.iter().map(String::as_str).collect();
        let _ = check_exact_tree_entries(&target_refs)?;
    }

    let ls_out = std::process::Command::new("git")
        .current_dir(repo_root)
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "ls-tree",
            "-z",
            sha,
            "--",
            ".github/workflows/",
            ".forgejo/workflows/",
        ])
        .output()
        .map_err(|e| CiWorkflowParseError::Io {
            path: repo_root.display().to_string(),
            reason: format!("failed to run git ls-tree for workflow files: {e}"),
        })?;
    if !ls_out.status.success() {
        return Err(CiWorkflowParseError::Io {
            path: repo_root.display().to_string(),
            reason: format!(
                "git ls-tree failed for workflow files at '{sha}': {}",
                String::from_utf8_lossy(&ls_out.stderr).trim()
            ),
        });
    }

    let mut entries: Vec<(String, String)> = Vec::new();
    for entry in ls_out.stdout.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        let Some(tab_pos) = entry.iter().position(|&b| b == b'\t') else {
            return Err(CiWorkflowParseError::Io {
                path: repo_root.display().to_string(),
                reason: "malformed git ls-tree output entry".into(),
            });
        };
        let header = std::str::from_utf8(&entry[..tab_pos]).map_err(|e| CiWorkflowParseError::Io {
            path: repo_root.display().to_string(),
            reason: format!("invalid UTF-8 in git ls-tree header: {e}"),
        })?;
        let rel_path =
            std::str::from_utf8(&entry[tab_pos + 1..]).map_err(|e| CiWorkflowParseError::Io {
                path: repo_root.display().to_string(),
                reason: format!("invalid UTF-8 in workflow path: {e}"),
            })?;
        if !(rel_path.ends_with(".yml") || rel_path.ends_with(".yaml")) {
            continue;
        }
        let mut parts = header.split_whitespace();
        let mode = parts.next().unwrap_or("");
        let obj_type = parts.next().unwrap_or("");
        let oid = parts.next().unwrap_or("");
        if mode == "120000" {
            return Err(CiWorkflowParseError::InvalidWorkflowPath {
                path: rel_path.to_string(),
                reason: "refusing to read symlinked CI workflow file".into(),
            });
        }
        if obj_type != "blob" || oid.is_empty() {
            return Err(CiWorkflowParseError::InvalidWorkflowPath {
                path: rel_path.to_string(),
                reason: "CI workflow entry is not a regular file".into(),
            });
        }
        entries.push((rel_path.to_string(), oid.to_string()));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut blobs = Vec::with_capacity(entries.len());
    let mut running_total_bytes: u64 = 0;
    for (rel_path, oid) in entries {
        let size_out = std::process::Command::new("git")
            .current_dir(repo_root)
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(["-c", "core.hooksPath=/dev/null", "cat-file", "-s", &oid])
            .output()
            .map_err(|e| CiWorkflowParseError::Io {
                path: rel_path.clone(),
                reason: format!("failed to stat committed git blob '{oid}': {e}"),
            })?;
        if !size_out.status.success() {
            return Err(CiWorkflowParseError::Io {
                path: rel_path.clone(),
                reason: format!(
                    "git cat-file -s failed for '{oid}': {}",
                    String::from_utf8_lossy(&size_out.stderr).trim()
                ),
            });
        }
        let size: usize = String::from_utf8_lossy(&size_out.stdout)
            .trim()
            .parse()
            .map_err(|e| CiWorkflowParseError::Io {
                path: rel_path.clone(),
                reason: format!("invalid blob size for '{oid}': {e}"),
            })?;
        if size > max_file_bytes {
            return Err(CiWorkflowParseError::WorkflowTooLarge {
                path: rel_path,
                actual: size,
                max: max_file_bytes,
            });
        }
        if let Some(limit_files) = max_files
            && blobs.len() >= limit_files
        {
            return Err(CiWorkflowParseError::Io {
                path: rel_path,
                reason: format!(
                    "CI workflow count exceeds onboarding snapshot file budget ({limit_files} files); refusing incomplete snapshot"
                ),
            });
        }
        if let Some(limit_bytes) = max_total_bytes
            && running_total_bytes.saturating_add(size as u64) > limit_bytes
        {
            return Err(CiWorkflowParseError::Io {
                path: rel_path,
                reason: format!(
                    "CI workflow bytes exceed onboarding snapshot aggregate byte budget ({limit_bytes} bytes); refusing incomplete snapshot"
                ),
            });
        }
        let blob_out = std::process::Command::new("git")
            .current_dir(repo_root)
            .env("GIT_TERMINAL_PROMPT", "0")
            .args(["-c", "core.hooksPath=/dev/null", "cat-file", "blob", &oid])
            .output()
            .map_err(|e| CiWorkflowParseError::Io {
                path: rel_path.clone(),
                reason: format!("failed to read committed git blob '{oid}': {e}"),
            })?;
        if !blob_out.status.success() {
            return Err(CiWorkflowParseError::Io {
                path: rel_path.clone(),
                reason: format!(
                    "git cat-file blob failed for '{oid}': {}",
                    String::from_utf8_lossy(&blob_out.stderr).trim()
                ),
            });
        }
        running_total_bytes = running_total_bytes.saturating_add(blob_out.stdout.len() as u64);
        blobs.push((rel_path, blob_out.stdout));
    }
    Ok(blobs)
}

/// Fail-closed CI workflow inspection reading exact committed Git blob bytes at `commit_sha`
/// (immune to `.gitattributes` EOL transforms, Round-6 P2-2).
pub fn inspect_ci_workflows_from_git_commit_for_base_branch(
    repo_root: &Path,
    commit_sha: &str,
    base_branch: Option<&str>,
) -> Result<Vec<ParsedCiWorkflow>, CiWorkflowParseError> {
    let blobs = read_committed_ci_workflow_blobs_from_git(repo_root, commit_sha)?;
    inspect_ci_workflow_blobs_for_base_branch(&blobs, base_branch)
}

// ============================================================================
// Shared Onboarding CI Planning Bridge (Agent Turns + Deterministic Wizard)
// ============================================================================

/// Options passed to the single shared workspace onboarding CI planner
/// ([`plan_onboarding_ci_migration_for_workspace`]).
///
/// P1-3: Both `Default::default()` and JSON deserialization of `{}` yield
/// `publish_base_checks = None` (resolving to `false` unless explicitly enabled or derived
/// from a reviewed `ProjectEntry` with `[projects.ci] publish_base_checks = true`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedOnboardingCiPlanOptions {
    #[serde(default = "default_pr_verification_target")]
    pub pr_verification_target: VerificationTarget,
    /// Optional explicit override for `[projects.ci] publish_base_checks`. When `None`, defaults
    /// to `false` (or the reviewed `ProjectEntry`'s `ci.publish_base_checks` when reconciled via
    /// [`resolve_effective_publish_base_checks`]).
    #[serde(default)]
    pub publish_base_checks: Option<bool>,
    #[serde(default)]
    pub acknowledgments: CiMigrationOperatorAcknowledgments,
    #[serde(default = "default_true_opt")]
    pub include_proposed_edits: bool,
    /// Optional observed hosted CI duration (minutes/run) per workflow path (P2-6).
    #[serde(default)]
    pub observed_release_minutes: BTreeMap<String, u32>,
    /// Independently inspected repository default branch used to evaluate release cost advisories
    /// regardless of candidate `[git] base_branch` (Round-16 Standards P2-1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_default_branch: Option<String>,
}

/// Live PR verification target executed by `tsf-workflows/src/workitem/check.rs` (P1-1).
pub const LIVE_PR_VERIFICATION_TARGET: VerificationTarget = VerificationTarget::PullRequestHead;

/// Fail-closed validation ensuring callers cannot override `pr_verification_target` away from
/// actual live TSF PR Brakes execution (`PullRequestHead`) to bypass revision-target parity
/// acknowledgment (P1-1).
pub fn validate_live_pr_verification_target(
    target: VerificationTarget,
) -> Result<VerificationTarget, String> {
    if target != LIVE_PR_VERIFICATION_TARGET {
        return Err(format!(
            "unsupported pr_verification_target {:?}: live TSF PR execution always verifies {:?}; acknowledge the revision target change instead of overriding execution semantics",
            target, LIVE_PR_VERIFICATION_TARGET
        ));
    }
    Ok(LIVE_PR_VERIFICATION_TARGET)
}

/// Default PR verification target aligned with live TSF PR Brakes execution
/// (`tsf-workflows/src/workitem/check.rs` checks out `PullRequestHead`) (P1-6).
fn default_pr_verification_target() -> VerificationTarget {
    LIVE_PR_VERIFICATION_TARGET
}

fn default_true_opt() -> bool {
    true
}

impl Default for SharedOnboardingCiPlanOptions {
    fn default() -> Self {
        Self {
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: None,
            acknowledgments: CiMigrationOperatorAcknowledgments::default(),
            include_proposed_edits: true,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: None,
        }
    }
}

/// Reconcile effective `publish_base_checks` against the reviewed host-owned `ProjectEntry` (P1-3, P2-5).
///
/// Fails closed on BOTH conflict directions (`requested=Some(true)` vs `project=false` AND
/// `requested=Some(false)` vs `project=true`) so preview planning, dry-run execution, and
/// receipt verification always agree on the exact reviewed `[projects.ci] publish_base_checks` policy!
pub fn resolve_effective_publish_base_checks(
    requested: Option<bool>,
    project_entry: Option<&ProjectEntry>,
) -> Result<bool, String> {
    match (requested, project_entry) {
        (Some(req_val), Some(entry)) if req_val != entry.ci.publish_base_checks => Err(format!(
            "CI migration options requested publish_base_checks={req_val}, but reviewed project '{}' has [projects.ci] publish_base_checks={}",
            entry.project_id, entry.ci.publish_base_checks
        )),
        (Some(val), _) => Ok(val),
        (None, Some(entry)) => Ok(entry.ci.publish_base_checks),
        (None, None) => Ok(false),
    }
}

/// Reconcile effective `publish_base_checks` across requested planner options, an optional
/// candidate/draft `ProjectEntry`, AND any registered host-owned `ProjectEntry` (Round-5 P2-1).
///
/// Fails closed whenever a draft `ProjectEntry` disagrees with a registered `ProjectEntry`'s
/// `[projects.ci] publish_base_checks`, OR whenever requested planner options conflict with
/// either reviewed entry!
pub fn resolve_effective_publish_base_checks_with_registered(
    requested: Option<bool>,
    draft_entry: Option<&ProjectEntry>,
    registered_entry: Option<&ProjectEntry>,
) -> Result<bool, String> {
    if let (Some(draft), Some(registered)) = (draft_entry, registered_entry)
        && draft.ci.publish_base_checks != registered.ci.publish_base_checks
    {
        return Err(format!(
            "draft project_entry '{}' sets [projects.ci] publish_base_checks={}, which conflicts with registered project '{}' publish_base_checks={}",
            draft.project_id,
            draft.ci.publish_base_checks,
            registered.project_id,
            registered.ci.publish_base_checks
        ));
    }
    resolve_effective_publish_base_checks(requested, registered_entry.or(draft_entry))
}

/// Provider-qualified, fail-closed lookup of a registered [`ProjectEntry`] from
/// `<state_dir>/projects.toml` (Round-5 P2-2).
///
/// - Distinguishes absent `projects.toml` / unregistered repository (`Ok(None)`) from unreadable,
///   symlinked, invalid UTF-8, or corrupt `projects.toml` (`Err(...)` fail-closed).
/// - Requires BOTH matching [`GitHostId`] (`effective_git_host_id()`) AND matching `<owner>/<repo>`
///   slug so a repository on another Git host (e.g. Forgejo vs GitHub) can NEVER spoof policy!
pub fn lookup_registered_project_fail_closed(
    state_dir: &Path,
    git_host: &GitHostId,
    repo_slug: &str,
) -> Result<Option<ProjectEntry>, String> {
    let snap = read_projects_registry_raw_and_revision(state_dir)
        .map_err(|err| format!("failed to read projects.toml: {err}"))?;
    let Some(bytes) = snap.bytes.as_deref() else {
        return Ok(None);
    };
    let raw = std::str::from_utf8(bytes)
        .map_err(|err| format!("projects.toml is not valid UTF-8: {err}"))?;
    let cfg = ProjectsConfig::from_toml_str(raw)
        .map_err(|err| format!("failed to parse projects.toml: {err}"))?;
    Ok(cfg.projects.into_iter().find(|p| {
        p.repos.iter().any(|r| {
            r.effective_git_host_id() == *git_host && r.full_name().eq_ignore_ascii_case(repo_slug)
        })
    }))
}

/// Errors returned by [`plan_onboarding_ci_migration_for_workspace`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SharedOnboardingCiPlanError {
    #[error("CI workflow inspection failed: {0}")]
    WorkflowParse(#[from] CiWorkflowParseError),

    #[error("CI migration planning failed: {0}")]
    Plan(#[from] CiMigrationPlanError),

    #[error("failed to resolve host execution platforms: {0}")]
    HostPlatforms(String),

    #[error("CI migration options conflict with reviewed project policy: {0}")]
    PolicyConflict(String),
}

/// Live-probed host Execution platform context returned by [`RunnerBackendRegistry`]
/// inspection and passed into the pure deterministic CI migration planner (P1-1, P1-2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InspectedHostPlatformContext {
    pub platforms: Vec<RunnerPlatformDescriptor>,
    pub capacity_groups: BTreeMap<String, CapacityGroupBudget>,
    #[serde(default = "default_project_max_timeout")]
    pub project_max_timeout_minutes: u32,
}

fn default_project_max_timeout() -> u32 {
    HOST_MAX_TIMEOUT_MINUTES
}

impl InspectedHostPlatformContext {
    pub fn new(
        platforms: Vec<RunnerPlatformDescriptor>,
        capacity_groups: BTreeMap<String, CapacityGroupBudget>,
    ) -> Self {
        Self {
            platforms,
            capacity_groups,
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        }
    }
}

/// Probe all live Execution platforms registered in `registry` through `RunnerBackend::inspect()`
/// (NEVER fabricating `verified: true` from static configuration!) and pair them with the
/// host's configured `capacity_groups` (P1-1, P1-2).
pub async fn inspect_host_platforms_from_registry(
    registry: &RunnerBackendRegistry,
    capacity_groups: BTreeMap<String, CapacityGroupBudget>,
) -> InspectedHostPlatformContext {
    let mut platforms = registry.inspect_descriptors().await;
    platforms.sort_by(|a, b| a.id.cmp(&b.id));
    InspectedHostPlatformContext::new(platforms, capacity_groups)
}

/// Build the host [`RunnerBackendRegistry`] and capacity groups from `<state_dir>/host.toml`
/// (failing closed on symlink/parse errors, or constructing the unprobed default Docker + Tart
/// registry when `host.toml` does not exist yet), then probe every platform live via
/// [`RunnerBackendRegistry::inspect_descriptors`] (P1-1).
pub async fn inspect_host_platforms_for_onboarding(
    state_dir: Option<&Path>,
    docker_bin: Option<PathBuf>,
    tart_bin: Option<PathBuf>,
    softnet_bin: Option<PathBuf>,
) -> Result<InspectedHostPlatformContext, String> {
    let (registry, capacity_groups) =
        build_onboarding_runner_registry(state_dir, docker_bin, tart_bin, softnet_bin)?;
    Ok(inspect_host_platforms_from_registry(&registry, capacity_groups).await)
}

/// Synchronous wrapper driving [`inspect_host_platforms_for_onboarding`] for blocking callers
/// (such as sync MCP tool dispatch). Safe on both multi-threaded and current-thread Tokio runtimes.
pub fn inspect_host_platforms_for_onboarding_blocking(
    state_dir: Option<&Path>,
    docker_bin: Option<PathBuf>,
    tart_bin: Option<PathBuf>,
    softnet_bin: Option<PathBuf>,
) -> Result<InspectedHostPlatformContext, String> {
    let state_owned = state_dir.map(Path::to_path_buf);
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
            return tokio::task::block_in_place(|| {
                handle.block_on(inspect_host_platforms_for_onboarding(
                    state_owned.as_deref(),
                    docker_bin,
                    tart_bin,
                    softnet_bin,
                ))
            });
        }
        return std::thread::scope(|s| {
            s.spawn(|| {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| {
                        format!("failed to build tokio runtime for platform inspection: {e}")
                    })?;
                rt.block_on(inspect_host_platforms_for_onboarding(
                    state_owned.as_deref(),
                    docker_bin,
                    tart_bin,
                    softnet_bin,
                ))
            })
            .join()
            .map_err(|_| "platform inspection worker thread panicked".to_string())?
        });
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build tokio runtime for platform inspection: {e}"))?;
    rt.block_on(inspect_host_platforms_for_onboarding(
        state_owned.as_deref(),
        docker_bin,
        tart_bin,
        softnet_bin,
    ))
}

/// Synchronous wrapper driving [`inspect_host_platforms_from_registry`] for an already-constructed
/// [`RunnerBackendRegistry`]. Safe on both multi-threaded and current-thread Tokio runtimes.
pub fn inspect_host_platforms_from_registry_blocking(
    registry: &RunnerBackendRegistry,
    capacity_groups: BTreeMap<String, CapacityGroupBudget>,
) -> Result<InspectedHostPlatformContext, String> {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread {
            return Ok(tokio::task::block_in_place(|| {
                handle.block_on(inspect_host_platforms_from_registry(
                    registry,
                    capacity_groups,
                ))
            }));
        }
        return std::thread::scope(|s| {
            s.spawn(|| {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| {
                        format!("failed to build tokio runtime for platform inspection: {e}")
                    })?;
                Ok(rt.block_on(inspect_host_platforms_from_registry(
                    registry,
                    capacity_groups,
                )))
            })
            .join()
            .map_err(|_| "platform inspection worker thread panicked".to_string())?
        });
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("failed to build tokio runtime for platform inspection: {e}"))?;
    Ok(rt.block_on(inspect_host_platforms_from_registry(
        registry,
        capacity_groups,
    )))
}

fn build_onboarding_runner_registry(
    state_dir: Option<&Path>,
    docker_bin: Option<PathBuf>,
    tart_bin: Option<PathBuf>,
    softnet_bin: Option<PathBuf>,
) -> Result<(RunnerBackendRegistry, BTreeMap<String, CapacityGroupBudget>), String> {
    if let Some(dir) = state_dir {
        let host_path = dir.join("host.toml");
        match fs::symlink_metadata(&host_path) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!("failed to stat {}: {e}", host_path.display()));
            }
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing to read symlinked host config at {}",
                        host_path.display()
                    ));
                }
                let raw = fs::read_to_string(&host_path)
                    .map_err(|e| format!("failed to read {}: {e}", host_path.display()))?;
                let host_cfg = HostConfig::from_toml_str(&raw)
                    .map_err(|e| format!("failed to parse {}: {e}", host_path.display()))?;
                let budget = CapacityBudget::from(&host_cfg);
                let registry = RunnerBackendRegistry::from_host_config(
                    &host_cfg,
                    docker_bin,
                    tart_bin,
                    softnet_bin,
                );
                return Ok((registry, budget.capacity_groups));
            }
        }
    }

    // Default unprobed registry matching host bootstrap defaults; live `inspect_descriptors()`
    // will verify each platform and mark missing/unhealthy platforms `verified: false`.
    let mut reg = RunnerBackendRegistry::new();
    reg.register(Arc::new(DockerRunnerBackend::new(
        RunnerPlatformConfig {
            id: PlatformId("studio-linux-base".to_string()),
            adapter: RunnerAdapterKind::Docker,
            runtime: Some("orbstack".to_string()),
            image: Some(crate::runner::DEFAULT_LINUX_RUNNER_IMAGE.to_string()),
            allow_mutable_tag: false,
            base_image: None,
            capacity_group: "studio-linux".to_string(),
            os: RunnerOs::Linux,
            arch: RunnerArch::Arm64,
            isolation: RunnerIsolationProfile::ContainerEgressGuarded,
            capabilities: ["linux", "arm64", "rust", "zig", "python3"]
                .into_iter()
                .map(str::to_string)
                .collect(),
        },
        docker_bin,
    )));
    reg.register(Arc::new(TartMacosRunnerBackend::new(
        RunnerPlatformConfig {
            id: PlatformId("studio-macos-xcode".to_string()),
            adapter: RunnerAdapterKind::TartMacos,
            runtime: None,
            image: None,
            allow_mutable_tag: false,
            base_image: Some(crate::tart_runner::DEFAULT_TART_BASE_IMAGE.to_string()),
            capacity_group: "studio-macos".to_string(),
            os: RunnerOs::Macos,
            arch: RunnerArch::Arm64,
            isolation: RunnerIsolationProfile::DisposableVmSoftnet,
            capabilities: ["macos", "arm64", "xcode", "ios-simulator"]
                .into_iter()
                .map(str::to_string)
                .collect(),
        },
        tart_bin,
        softnet_bin,
    )));
    let groups = BTreeMap::from([
        (
            "studio-linux".to_string(),
            CapacityGroupBudget {
                memory_mib: 48 * 1024,
                max_concurrent_runs: 6,
                is_macos_guest: false,
            },
        ),
        (
            "studio-macos".to_string(),
            CapacityGroupBudget {
                memory_mib: 48 * 1024,
                max_concurrent_runs: MAX_MACOS_SLOTS,
                is_macos_guest: true,
            },
        ),
    ]);
    Ok((reg, groups))
}

/// Single shared deterministic workspace CI inspection & migration planning function invoked
/// identically by BOTH:
/// - `repo_onboarding` Interactive Agent Session turns (`tsf-adapters::mcp_session`), AND
/// - the deterministic Operator console onboarding wizard & dry-run verification
///   (`tsf-bin::ui::onboarding_routes` / `console_routes`).
pub fn plan_onboarding_ci_migration_for_workspace(
    workspace_root: &Path,
    repo_config: &RepoConfig,
    host_context: &InspectedHostPlatformContext,
    options: &SharedOnboardingCiPlanOptions,
) -> Result<CiMigrationPlan, SharedOnboardingCiPlanError> {
    plan_onboarding_ci_migration_for_workspace_with_project(
        workspace_root,
        repo_config,
        host_context,
        options,
        None,
    )
}

/// Shared workspace CI inspection & migration planner reconciling `options.publish_base_checks`
/// against an optional reviewed [`ProjectEntry`] via [`resolve_effective_publish_base_checks`]
/// (P1-3, P1-6, P2-5).
pub fn plan_onboarding_ci_migration_for_workspace_with_project(
    workspace_root: &Path,
    repo_config: &RepoConfig,
    host_context: &InspectedHostPlatformContext,
    options: &SharedOnboardingCiPlanOptions,
    project_entry: Option<&tsf_policy::config::ProjectEntry>,
) -> Result<CiMigrationPlan, SharedOnboardingCiPlanError> {
    plan_onboarding_ci_migration_for_workspace_with_project_and_commit(
        workspace_root,
        None,
        repo_config,
        host_context,
        options,
        project_entry,
    )
}

/// Reconcile the host-inspected repository default branch with any caller-supplied
/// `options.repo_default_branch` fail-closed (Round-17 Standards P2-1).
///
/// The repository default branch is host-owned metadata used to evaluate release-cost advisories;
/// a caller MUST NEVER override `"main"` with `"develop"` (or inject an uninspected default branch)
/// in either MCP or wizard flows.
pub fn reconcile_authoritative_repo_default_branch(
    inspected: Option<&str>,
    caller_override: Option<&str>,
) -> Result<Option<String>, String> {
    let auth = inspected.map(str::trim).filter(|s| !s.is_empty());
    let caller = caller_override.map(str::trim).filter(|s| !s.is_empty());
    match (auth, caller) {
        (Some(a), Some(c)) if a != c => Err(format!(
            "caller-supplied repo_default_branch '{c}' disagrees with host-inspected repository default branch '{a}'"
        )),
        (Some(a), _) => Ok(Some(a.to_string())),
        (None, Some(c)) => Err(format!(
            "caller-supplied repo_default_branch '{c}' cannot be accepted without a host-inspected repository default branch"
        )),
        (None, None) => Ok(None),
    }
}

/// Shared workspace CI inspection & migration planner reading committed Git workflow blobs at
/// `pinned_commit` (or `HEAD`) whenever `workspace_root` is a Git repository so `.gitattributes`
/// EOL transforms (`text eol=crlf`) cannot cause MCP preview hashes to diverge from dry-run
/// hashes (Round-7 P2-1).
pub fn plan_onboarding_ci_migration_for_workspace_with_project_and_commit(
    workspace_root: &Path,
    pinned_commit: Option<&str>,
    repo_config: &RepoConfig,
    host_context: &InspectedHostPlatformContext,
    options: &SharedOnboardingCiPlanOptions,
    project_entry: Option<&tsf_policy::config::ProjectEntry>,
) -> Result<CiMigrationPlan, SharedOnboardingCiPlanError> {
    let live_pr_target = validate_live_pr_verification_target(options.pr_verification_target)
        .map_err(SharedOnboardingCiPlanError::PolicyConflict)?;
    let effective_publish_base_checks =
        resolve_effective_publish_base_checks(options.publish_base_checks, project_entry)
            .map_err(SharedOnboardingCiPlanError::PolicyConflict)?;
    // Round-17 Standards P2-2: Enforce registered `ProjectEntry` ceiling validation and effective
    // timeout ceiling identically in shared/MCP preview planning and wizard dry-run execution!
    let effective_project_max_timeout = if let Some(entry) = project_entry {
        repo_config.validate_against_project(entry).map_err(|err| {
            SharedOnboardingCiPlanError::PolicyConflict(format!(
                "candidate .tsf.toml exceeds registered project '{}' ceiling: {err}",
                entry.project_id
            ))
        })?;
        host_context
            .project_max_timeout_minutes
            .min(entry.max_timeout_minutes)
    } else {
        host_context.project_max_timeout_minutes
    };
    // Round-7 P2-1, Round-8 P2-2, & Round-10 P2-1: For Git-backed workspaces, REQUIRE an explicit
    // full 40-hex `pinned_commit` SHA (NEVER accepting `"HEAD"`, branch names, or mutable refs!)
    // so MCP and wizard previews always inspect the exact ledger-pinned commit!
    let workflows = if is_git_repo_or_bare_mirror(workspace_root) {
        let target_commit = pinned_commit
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                SharedOnboardingCiPlanError::PolicyConflict(
                    "Git-backed onboarding workspace requires an explicit 40-hex pinned_commit SHA (refusing implicit HEAD fallback)".to_string(),
                )
            })?;
        if !is_valid_40_hex_sha(target_commit) {
            return Err(SharedOnboardingCiPlanError::PolicyConflict(format!(
                "pinned_commit must be a full 40-hex Git commit SHA (refusing mutable/ambiguous ref '{target_commit}')"
            )));
        }
        inspect_ci_workflows_from_git_commit_for_base_branch(
            workspace_root,
            target_commit,
            Some(&repo_config.git.base_branch),
        )?
    } else {
        inspect_ci_workflows_from_dir_for_base_branch(
            workspace_root,
            Some(&repo_config.git.base_branch),
        )?
    };
    let plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows,
        repo_config: repo_config.clone(),
        host_platforms: host_context.platforms.clone(),
        capacity_groups: host_context.capacity_groups.clone(),
        project_max_timeout_minutes: effective_project_max_timeout,
        pr_verification_target: live_pr_target,
        publish_base_checks: effective_publish_base_checks,
        acknowledgments: options.acknowledgments.clone(),
        include_proposed_edits: options.include_proposed_edits,
        observed_release_minutes: options.observed_release_minutes.clone(),
        repo_default_branch: options.repo_default_branch.clone(),
    })?;
    Ok(plan)
}

/// Returns `true` when `path` is either a standard Git checkout (containing `.git`) OR a bare Git
/// mirror (containing a `HEAD` file and `objects/` directory) (Round-32 Standards P2-1).
pub fn is_git_repo_or_bare_mirror(path: &Path) -> bool {
    path.join(".git").exists()
        || (path.join("HEAD").is_file() && path.join("objects").is_dir())
}

fn validate_workflow_rel_path(rel_path: &str) -> Result<(), CiWorkflowParseError> {
    let trimmed = rel_path.trim();
    if trimmed.is_empty()
        || trimmed != rel_path
        || trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(CiWorkflowParseError::InvalidWorkflowPath {
            path: rel_path.to_string(),
            reason: "workflow path must be a canonical relative POSIX path".into(),
        });
    }
    let segments: Vec<&str> = trimmed.split('/').collect();
    for seg in &segments {
        if seg.is_empty() || *seg == "." || *seg == ".." {
            return Err(CiWorkflowParseError::InvalidWorkflowPath {
                path: rel_path.to_string(),
                reason: format!("forbidden or non-normalized path segment '{seg}'"),
            });
        }
    }
    for comp in Path::new(trimmed).components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(CiWorkflowParseError::InvalidWorkflowPath {
                path: rel_path.to_string(),
                reason: "workflow path must contain only normal relative path components".into(),
            });
        }
    }
    Ok(())
}

fn is_valid_actions_workflow_path(rel_path: &str, prefix: &str) -> bool {
    let Some(file_name) = rel_path.strip_prefix(prefix) else {
        return false;
    };
    !file_name.is_empty()
        && !file_name.contains('/')
        && !file_name.starts_with('.')
        && (file_name.ends_with(".yml") || file_name.ends_with(".yaml"))
}

// ============================================================================
// Actions YAML workflow semantic extraction
// ============================================================================

fn parse_actions_workflow_blob(
    provider: CiWorkflowProviderKind,
    rel_path: &str,
    raw_bytes: &[u8],
    base_branch: Option<&str>,
) -> Result<ParsedCiWorkflow, CiWorkflowParseError> {
    if raw_bytes.len() > MAX_CI_WORKFLOW_BYTES {
        return Err(CiWorkflowParseError::WorkflowTooLarge {
            path: rel_path.to_string(),
            actual: raw_bytes.len(),
            max: MAX_CI_WORKFLOW_BYTES,
        });
    }
    let text = std::str::from_utf8(raw_bytes).map_err(|e| CiWorkflowParseError::InvalidUtf8 {
        path: rel_path.to_string(),
        reason: e.to_string(),
    })?;
    let blob_sha256 = sha256_hex(raw_bytes);

    let root = parse_strict_yaml_document(rel_path, text)?;
    let Some(root_map) = root.as_map() else {
        return Err(CiWorkflowParseError::InvalidWorkflowStructure {
            path: rel_path.to_string(),
            reason: "workflow root document must be a YAML mapping".into(),
        });
    };

    let workflow_name = map_get(root_map, "name").and_then(YamlValue::as_str).map(str::to_string);
    let workflow_default_wd = extract_defaults_working_directory(root_map);
    let workflow_default_shell = extract_defaults_shell(root_map);
    let workflow_env = extract_env_map(rel_path, root_map, "workflow")?;

    let on_val = map_get(root_map, "on").ok_or_else(|| {
        CiWorkflowParseError::InvalidWorkflowStructure {
            path: rel_path.to_string(),
            reason: "workflow is missing required top-level 'on:' trigger definition".into(),
        }
    })?;
    let (triggers, push_branch_filters, upstream_workflow_dependencies) =
        parse_triggers(rel_path, on_val)?;

    let mut permissions: BTreeSet<String> = BTreeSet::new();
    if let Some(perm_val) = map_get(root_map, "permissions") {
        collect_permissions(perm_val, &mut permissions);
    }

    let jobs_val = map_get(root_map, "jobs").ok_or_else(|| {
        CiWorkflowParseError::InvalidWorkflowStructure {
            path: rel_path.to_string(),
            reason: "workflow is missing required top-level 'jobs:' mapping".into(),
        }
    })?;
    let Some(jobs_map) = jobs_val.as_map() else {
        return Err(CiWorkflowParseError::InvalidWorkflowStructure {
            path: rel_path.to_string(),
            reason: "'jobs:' must be a YAML mapping of job_id -> job definition".into(),
        });
    };
    if jobs_map.is_empty() {
        return Err(CiWorkflowParseError::InvalidWorkflowStructure {
            path: rel_path.to_string(),
            reason: "'jobs:' mapping must contain at least one job".into(),
        });
    }

    let has_pr_trigger = triggers
        .iter()
        .any(|t| matches!(t, TriggerSelector::PullRequest { .. }));
    let has_tag_push_trigger = triggers
        .iter()
        .any(|t| matches!(t, TriggerSelector::Push { tags, .. } if !tags.is_empty()));
    let has_release_trigger = triggers
        .iter()
        .any(|t| matches!(t, TriggerSelector::Other { event } if event.eq_ignore_ascii_case("release")));

    let mut jobs: Vec<String> = Vec::with_capacity(jobs_map.len());
    let mut needs_edges: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut runs_on_arch: BTreeMap<String, String> = BTreeMap::new();
    let mut checkout_target: BTreeMap<String, VerificationTarget> = BTreeMap::new();
    let mut artifact_steps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut secrets_referenced: BTreeSet<String> = BTreeSet::new();
    let mut job_inspections: BTreeMap<String, CiJobInspection> = BTreeMap::new();

    // Scan top-level values for any secrets referenced outside jobs, and capture workflow-level
    // `env:` secrets so they propagate into every job's retention classification (Round-11 P2-3).
    collect_secrets_from_yaml(&root, &mut secrets_referenced);
    let mut workflow_env_secrets: BTreeSet<String> = BTreeSet::new();
    if let Some(wf_env_val) = map_get(root_map, "env") {
        collect_secrets_from_yaml(wf_env_val, &mut workflow_env_secrets);
    }

    for (job_id, job_val) in jobs_map {
        if job_id.trim().is_empty() || job_id.contains(char::is_whitespace) {
            return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                path: rel_path.to_string(),
                reason: format!("invalid job identifier '{job_id}'"),
            });
        }
        let Some(job_map) = job_val.as_map() else {
            return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                path: rel_path.to_string(),
                reason: format!("job '{job_id}' must be a YAML mapping"),
            });
        };
        jobs.push(job_id.clone());

        if let Some(job_perms) = map_get(job_map, "permissions") {
            collect_permissions(job_perms, &mut permissions);
        }

        if let Some(needs_val) = map_get(job_map, "needs") {
            let deps = parse_needs(rel_path, job_id, needs_val)?;
            if !deps.is_empty() {
                needs_edges.insert(job_id.clone(), deps);
            }
        }

        let (inspection, job_checkout) = inspect_job(
            rel_path,
            job_id,
            job_map,
            has_pr_trigger,
            workflow_default_wd.as_deref(),
            workflow_default_shell.as_deref(),
            &workflow_env,
            &workflow_env_secrets,
            base_branch,
        )?;
        runs_on_arch.insert(job_id.clone(), inspection.target_arch.clone());
        if let Some(target) = job_checkout {
            checkout_target.insert(job_id.clone(), target);
        }
        if !inspection.artifact_paths.is_empty() {
            artifact_steps.insert(job_id.clone(), inspection.artifact_paths.clone());
        }
        for secret in &inspection.secrets_referenced {
            secrets_referenced.insert(secret.clone());
        }
        job_inspections.insert(job_id.clone(), inspection);
    }

    // Fail closed on unknown `needs:` targets and `needs:` cycles.
    validate_needs_graph(rel_path, &jobs, &needs_edges)?;

    let file_stem = Path::new(rel_path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let wf_name_lower = workflow_name
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let any_job_release_or_deploy = job_inspections.values().any(|j| j.is_release_or_deploy);
    let any_job_environment = job_inspections.values().any(|j| j.environment.is_some());
    // Round-25 Spec P1-3 & Round-26 Spec P2-2: Treat `write-all`, `packages:write`,
    // `id-token:write`, `pages:write`, and `deployments:write` as publish permissions!
    let has_publish_permission = permissions_grant_publish(&permissions);

    let is_release_workflow = file_stem.contains("release")
        || file_stem.contains("deploy")
        || file_stem.contains("publish")
        || wf_name_lower.contains("release")
        || wf_name_lower.contains("deploy")
        || wf_name_lower.contains("publish")
        || wf_name_lower.contains("app store")
        || has_tag_push_trigger
        || has_release_trigger
        || has_publish_permission
        || any_job_release_or_deploy
        || any_job_environment;

    let inventory = WorkflowInventoryEntry {
        path: rel_path.to_string(),
        blob_sha256,
        workflow_name: workflow_name.clone(),
        upstream_workflow_dependencies: upstream_workflow_dependencies.clone(),
        triggers,
        jobs,
        needs_edges,
        runs_on_arch,
        checkout_target,
        artifact_steps,
        permissions,
        secrets_referenced,
        is_release_workflow,
        opaque_jobs: BTreeSet::new(),
    };

    Ok(ParsedCiWorkflow {
        provider,
        workflow_name,
        inventory,
        job_inspections,
        push_branch_filters,
        upstream_workflow_dependencies,
    })
}

type ParsedWorkflowTriggers = (
    Vec<TriggerSelector>,
    Vec<PushBranchFilterInspection>,
    Vec<String>,
);
type ParsedTriggerEvent = (
    TriggerSelector,
    Option<PushBranchFilterInspection>,
    Vec<String>,
);

fn parse_triggers(
    path: &str,
    on_val: &YamlValue,
) -> Result<ParsedWorkflowTriggers, CiWorkflowParseError> {
    let mut triggers = Vec::new();
    let mut push_branch_filters = Vec::new();
    let mut upstream_workflows = Vec::new();
    match on_val {
        YamlValue::Str(event) => {
            let (t, pf, upstreams) = trigger_from_event(path, event, &YamlValue::Null)?;
            triggers.push(t);
            if let Some(f) = pf {
                push_branch_filters.push(f);
            }
            for u in upstreams {
                if !upstream_workflows.contains(&u) {
                    upstream_workflows.push(u);
                }
            }
        }
        YamlValue::Seq(items) => {
            if items.is_empty() {
                return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                    path: path.to_string(),
                    reason: "'on:' sequence must not be empty".into(),
                });
            }
            for item in items {
                let Some(event) = item.as_str() else {
                    return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                        path: path.to_string(),
                        reason: "'on:' sequence items must be event name strings".into(),
                    });
                };
                let (t, pf, upstreams) = trigger_from_event(path, event, &YamlValue::Null)?;
                triggers.push(t);
                if let Some(f) = pf {
                    push_branch_filters.push(f);
                }
                for u in upstreams {
                    if !upstream_workflows.contains(&u) {
                        upstream_workflows.push(u);
                    }
                }
            }
        }
        YamlValue::Map(entries) => {
            if entries.is_empty() {
                return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                    path: path.to_string(),
                    reason: "'on:' mapping must not be empty".into(),
                });
            }
            for (event, cfg) in entries {
                if event == "schedule" {
                    // P2-6: Fail closed on malformed `on.schedule` structures instead of silently skipping!
                    let Some(items) = cfg.as_seq() else {
                        return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                            path: path.to_string(),
                            reason: "'on.schedule' must be a non-empty YAML sequence of { cron: ... } mappings".into(),
                        });
                    };
                    if items.is_empty() {
                        return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                            path: path.to_string(),
                            reason: "'on.schedule' sequence must not be empty".into(),
                        });
                    }
                    for item in items {
                        let Some(item_map) = item.as_map() else {
                            return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                                path: path.to_string(),
                                reason: "'on.schedule' entry must be a YAML mapping with a 'cron' string".into(),
                            });
                        };
                        let Some(cron) = map_get(item_map, "cron")
                            .and_then(YamlValue::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        else {
                            return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                                path: path.to_string(),
                                reason: "'on.schedule' entry is missing a non-empty string 'cron' field".into(),
                            });
                        };
                        triggers.push(TriggerSelector::Schedule {
                            cron: cron.to_string(),
                        });
                    }
                } else {
                    let (t, pf, upstreams) = trigger_from_event(path, event, cfg)?;
                    triggers.push(t);
                    if let Some(f) = pf {
                        push_branch_filters.push(f);
                    }
                    for u in upstreams {
                        if !upstream_workflows.contains(&u) {
                            upstream_workflows.push(u);
                        }
                    }
                }
            }
        }
        _ => {
            return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                path: path.to_string(),
                reason: "'on:' must be an event string, sequence, or mapping".into(),
            });
        }
    }
    Ok((triggers, push_branch_filters, upstream_workflows))
}

fn trigger_from_event(
    path: &str,
    event: &str,
    cfg: &YamlValue,
) -> Result<ParsedTriggerEvent, CiWorkflowParseError> {
    match event {
        // P1-4, P1-5, P2-6: Preserve distinct event semantics AND all selector constraints,
        // rejecting unsupported/malformed selector value shapes fail-closed!
        "pull_request" => {
            if !matches!(cfg, YamlValue::Null | YamlValue::Map(_)) {
                return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                    path: path.to_string(),
                    reason: "'on.pull_request' must be empty or a YAML mapping".into(),
                });
            }
            let branches = extract_string_set_field(path, event, cfg, "branches")?;
            let branches_ignore = extract_string_set_field(path, event, cfg, "branches-ignore")?;
            let paths = extract_string_set_field(path, event, cfg, "paths")?;
            let paths_ignore = extract_string_set_field(path, event, cfg, "paths-ignore")?;
            let types = extract_string_set_field(path, event, cfg, "types")?;
            // Round-25 Standards P2-2: Normalize provider-specific Actions PR `types:` into
            // provider-agnostic `PullRequestActivityScope` inside `tsf-adapters`!
            let activity_scope = if types.is_empty()
                || types
                    .iter()
                    .all(|t| matches!(t.as_str(), "opened" | "reopened" | "synchronize"))
            {
                PullRequestActivityScope::HeadUpdatesOnly
            } else {
                PullRequestActivityScope::IncludesOtherActivities
            };
            Ok((
                TriggerSelector::PullRequest {
                    branches,
                    branches_ignore,
                    paths,
                    paths_ignore,
                    types,
                    activity_scope,
                },
                None,
                Vec::new(),
            ))
        }
        "push" => {
            if !matches!(cfg, YamlValue::Null | YamlValue::Map(_)) {
                return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                    path: path.to_string(),
                    reason: "'on.push' must be empty or a YAML mapping".into(),
                });
            }
            let branches_vec = extract_string_vec_field(path, event, cfg, "branches")?;
            let branches_ignore_vec = extract_string_vec_field(path, event, cfg, "branches-ignore")?;
            let tags_vec = extract_string_vec_field(path, event, cfg, "tags")?;
            let tags_ignore_vec = extract_string_vec_field(path, event, cfg, "tags-ignore")?;
            let paths = extract_string_set_field(path, event, cfg, "paths")?;
            let paths_ignore = extract_string_set_field(path, event, cfg, "paths-ignore")?;
            let branches: BTreeSet<String> = branches_vec.iter().cloned().collect();
            let branches_ignore: BTreeSet<String> = branches_ignore_vec.iter().cloned().collect();
            let tags: BTreeSet<String> = tags_vec.iter().cloned().collect();
            let tags_ignore: BTreeSet<String> = tags_ignore_vec.iter().cloned().collect();
            Ok((
                TriggerSelector::Push {
                    branches,
                    branches_ignore,
                    tags,
                    tags_ignore,
                    paths,
                    paths_ignore,
                },
                Some(PushBranchFilterInspection {
                    branches: branches_vec,
                    branches_ignore: branches_ignore_vec,
                    tags: tags_vec,
                    tags_ignore: tags_ignore_vec,
                }),
                Vec::new(),
            ))
        }
        "workflow_dispatch" => Ok((TriggerSelector::WorkflowDispatch, None, Vec::new())),
        "workflow_run" => {
            if !matches!(cfg, YamlValue::Null | YamlValue::Map(_)) {
                return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                    path: path.to_string(),
                    reason: "'on.workflow_run' must be empty or a YAML mapping".into(),
                });
            }
            // Round-26 Spec P1-3: Capture `on.workflow_run.workflows` so any upstream workflow
            // referenced by this downstream workflow is protected from automatic retirement!
            let upstreams = extract_string_vec_field(path, event, cfg, "workflows")?;
            Ok((
                TriggerSelector::Other {
                    event: "workflow_run".to_string(),
                },
                None,
                upstreams,
            ))
        }
        other => Ok((
            TriggerSelector::Other {
                event: other.to_string(),
            },
            None,
            Vec::new(),
        )),
    }
}

fn extract_string_vec_field(
    path: &str,
    event: &str,
    val: &YamlValue,
    field: &str,
) -> Result<Vec<String>, CiWorkflowParseError> {
    let mut out = Vec::new();
    let Some(map) = val.as_map() else {
        return Ok(out);
    };
    let Some(field_val) = map_get(map, field) else {
        return Ok(out);
    };
    match field_val {
        YamlValue::Str(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                    path: path.to_string(),
                    reason: format!("'on.{event}.{field}' must not be an empty string"),
                });
            }
            out.push(trimmed.to_string());
        }
        YamlValue::Seq(items) => {
            if items.is_empty() {
                return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                    path: path.to_string(),
                    reason: format!("'on.{event}.{field}' sequence must not be empty"),
                });
            }
            for item in items {
                let Some(s) = item.as_scalar_string() else {
                    return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                        path: path.to_string(),
                        reason: format!("'on.{event}.{field}' entries must be non-empty scalars"),
                    });
                };
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                        path: path.to_string(),
                        reason: format!("'on.{event}.{field}' entries must not be empty"),
                    });
                }
                out.push(trimmed.to_string());
            }
        }
        _ => {
            return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                path: path.to_string(),
                reason: format!(
                    "'on.{event}.{field}' must be a non-empty string or sequence of scalars"
                ),
            });
        }
    }
    Ok(out)
}

fn extract_string_set_field(
    path: &str,
    event: &str,
    val: &YamlValue,
    field: &str,
) -> Result<BTreeSet<String>, CiWorkflowParseError> {
    Ok(extract_string_vec_field(path, event, val, field)?
        .into_iter()
        .collect())
}

fn collect_permissions(val: &YamlValue, out: &mut BTreeSet<String>) {
    match val {
        YamlValue::Str(s) if !s.trim().is_empty() => {
            out.insert(s.trim().to_string());
        }
        YamlValue::Map(entries) => {
            for (scope, level) in entries {
                if let Some(lvl) = level.as_scalar_string() {
                    out.insert(format!("{scope}:{lvl}"));
                }
            }
        }
        _ => {}
    }
}

/// Returns `true` if a workflow-level or job-level `permissions:` set grants publish/deploy
/// privileges (`write-all`, `packages:write`, `id-token:write`, `pages:write`, `deployments:write`)
/// (Round-25 Spec P1-3, Round-26 Spec P2-2).
fn permissions_grant_publish(perms: &BTreeSet<String>) -> bool {
    perms.iter().any(|p| {
        let lower = p.trim().to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "write-all"
                | "packages:write"
                | "id-token:write"
                | "pages:write"
                | "deployments:write"
        )
    })
}

fn parse_needs(
    path: &str,
    job_id: &str,
    val: &YamlValue,
) -> Result<BTreeSet<String>, CiWorkflowParseError> {
    let mut deps = BTreeSet::new();
    match val {
        YamlValue::Str(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                    path: path.to_string(),
                    reason: format!("job '{job_id}' declares empty 'needs:' string"),
                });
            }
            deps.insert(trimmed.to_string());
        }
        YamlValue::Seq(items) => {
            for item in items {
                let Some(s) = item.as_str() else {
                    return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                        path: path.to_string(),
                        reason: format!("job '{job_id}' 'needs:' entries must be job ID strings"),
                    });
                };
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                        path: path.to_string(),
                        reason: format!("job '{job_id}' declares empty entry in 'needs:'"),
                    });
                }
                deps.insert(trimmed.to_string());
            }
        }
        _ => {
            return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                path: path.to_string(),
                reason: format!("job '{job_id}' 'needs:' must be a string or sequence of strings"),
            });
        }
    }
    Ok(deps)
}

fn validate_needs_graph(
    path: &str,
    jobs: &[String],
    needs_edges: &BTreeMap<String, BTreeSet<String>>,
) -> Result<(), CiWorkflowParseError> {
    let known: BTreeSet<&str> = jobs.iter().map(String::as_str).collect();
    for (job_id, deps) in needs_edges {
        for dep in deps {
            if !known.contains(dep.as_str()) {
                return Err(CiWorkflowParseError::UnknownNeedsJob {
                    path: path.to_string(),
                    job_id: job_id.clone(),
                    missing_job: dep.clone(),
                });
            }
        }
    }

    // Standard 3-color DFS cycle detection (0 = unvisited, 1 = visiting, 2 = done).
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    let mut stack: Vec<&str> = Vec::new();

    fn dfs<'a>(
        node: &'a str,
        path: &str,
        needs_edges: &'a BTreeMap<String, BTreeSet<String>>,
        state: &mut BTreeMap<&'a str, u8>,
        stack: &mut Vec<&'a str>,
    ) -> Result<(), CiWorkflowParseError> {
        state.insert(node, 1);
        stack.push(node);
        if let Some(deps) = needs_edges.get(node) {
            for dep in deps {
                let dep_str = dep.as_str();
                match state.get(dep_str).copied().unwrap_or(0) {
                    1 => {
                        let start = stack.iter().position(|&n| n == dep_str).unwrap_or(0);
                        let mut cycle_nodes: Vec<&str> = stack[start..].to_vec();
                        cycle_nodes.push(dep_str);
                        return Err(CiWorkflowParseError::NeedsCycle {
                            path: path.to_string(),
                            cycle: cycle_nodes.join(" -> "),
                        });
                    }
                    0 => dfs(dep_str, path, needs_edges, state, stack)?,
                    _ => {}
                }
            }
        }
        stack.pop();
        state.insert(node, 2);
        Ok(())
    }

    for job_id in jobs {
        if state.get(job_id.as_str()).copied().unwrap_or(0) == 0 {
            dfs(job_id.as_str(), path, needs_edges, &mut state, &mut stack)?;
        }
    }
    Ok(())
}

fn extract_defaults_working_directory(map: &[(String, YamlValue)]) -> Option<String> {
    // Round-25 Spec P1-5: Preserve raw YAML `working-directory` without `.trim()` so padded
    // paths like `working-directory: 'web '` flow verbatim into `normalize_rel_dir` and fail closed!
    map_get(map, "defaults")
        .and_then(YamlValue::as_map)
        .and_then(|d| map_get(d, "run"))
        .and_then(YamlValue::as_map)
        .and_then(|r| map_get(r, "working-directory"))
        .and_then(YamlValue::as_scalar_string)
        .filter(|s| !s.is_empty())
}

fn extract_defaults_shell(map: &[(String, YamlValue)]) -> Option<String> {
    map_get(map, "defaults")
        .and_then(YamlValue::as_map)
        .and_then(|d| map_get(d, "run"))
        .and_then(YamlValue::as_map)
        .and_then(|r| map_get(r, "shell"))
        .and_then(YamlValue::as_scalar_string)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn is_supported_standard_shell(shell: &str) -> bool {
    matches!(shell.trim(), "bash" | "sh")
}

fn classify_artifact_upload_condition(step_if: Option<&str>) -> CiArtifactUploadCondition {
    let Some(raw) = step_if.map(str::trim).filter(|s| !s.is_empty()) else {
        return CiArtifactUploadCondition::SuccessOnly;
    };
    let unwrapped = raw
        .strip_prefix("${{")
        .and_then(|s| s.strip_suffix("}}"))
        .unwrap_or(raw)
        .trim();
    let lower = unwrapped
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    if lower == "failure()" || lower == "job.status == 'failure'" {
        CiArtifactUploadCondition::FailureOnly
    } else if lower == "success()" || lower == "job.status == 'success'" {
        CiArtifactUploadCondition::SuccessOnly
    } else if lower == "always()" {
        CiArtifactUploadCondition::Always
    } else {
        CiArtifactUploadCondition::Custom(unwrapped.to_string())
    }
}

fn extract_env_map(
    path: &str,
    map: &[(String, YamlValue)],
    scope: &str,
) -> Result<BTreeMap<String, String>, CiWorkflowParseError> {
    let mut env = BTreeMap::new();
    let Some(env_val) = map_get(map, "env") else {
        return Ok(env);
    };
    if matches!(env_val, YamlValue::Null) {
        return Ok(env);
    }
    let Some(entries) = env_val.as_map() else {
        return Err(CiWorkflowParseError::InvalidWorkflowStructure {
            path: path.to_string(),
            reason: format!("{scope} 'env:' must be a YAML mapping of string keys to scalar values"),
        });
    };
    for (k, v) in entries {
        if matches!(v, YamlValue::Null) {
            env.insert(k.clone(), String::new());
            continue;
        }
        let Some(val_str) = v.as_scalar_string() else {
            return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                path: path.to_string(),
                reason: format!("{scope} 'env.{k}' value must be a YAML scalar"),
            });
        };
        env.insert(k.clone(), val_str);
    }
    Ok(env)
}

fn extract_optional_scalar_string_field(
    path: &str,
    map: &[(String, YamlValue)],
    field: &str,
    context: &str,
) -> Result<Option<String>, CiWorkflowParseError> {
    let Some(val) = map_get(map, field) else {
        return Ok(None);
    };
    if matches!(val, YamlValue::Null) {
        return Ok(None);
    }
    val.as_scalar_string()
        .map(Some)
        .ok_or_else(|| CiWorkflowParseError::InvalidWorkflowStructure {
            path: path.to_string(),
            reason: format!("{context} '{field}:' must be a YAML scalar string"),
        })
}

/// Parse a matrix dimension reference inside `${{ ... }}`, supporting BOTH dot syntax
/// (`matrix.os`) AND bracket-property syntax (`matrix['image']` / `matrix["image"]`) (Round-6 P1-6).
fn extract_matrix_dim_name(expr: &str) -> Option<&str> {
    let trimmed = expr.trim();
    if let Some(rest) = trimmed.strip_prefix("matrix.") {
        if !rest.is_empty()
            && rest
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Some(rest);
        }
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("matrix[")
        && let Some(inner) = rest.strip_suffix(']')
    {
        let inner = inner.trim();
        let unquoted = inner
            .strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
            .or_else(|| inner.strip_prefix('"').and_then(|s| s.strip_suffix('"')))?;
        if !unquoted.is_empty() {
            return Some(unquoted);
        }
    }
    None
}

fn label_references_matrix_dim(label: &str, dim: &str) -> bool {
    let mut rest = label;
    while let Some(open) = rest.find("${{") {
        let after_open = &rest[open + 3..];
        let Some(close) = after_open.find("}}") else {
            break;
        };
        if extract_matrix_dim_name(&after_open[..close]) == Some(dim) {
            return true;
        }
        rest = &after_open[close + 2..];
    }
    false
}

fn substitute_matrix_dim_in_label(label: &str, dim: &str, replacement: &str) -> String {
    let mut out = String::with_capacity(label.len());
    let mut rest = label;
    while let Some(open) = rest.find("${{") {
        let after_open = &rest[open + 3..];
        let Some(close) = after_open.find("}}") else {
            break;
        };
        let expr = &after_open[..close];
        if extract_matrix_dim_name(expr) == Some(dim) {
            out.push_str(&rest[..open]);
            out.push_str(replacement);
            rest = &after_open[close + 2..];
        } else {
            out.push_str(&rest[..open + 3 + close + 2]);
            rest = &after_open[close + 2..];
        }
    }
    out.push_str(rest);
    out
}

/// Expand `${{ matrix.<dim> }}` and `${{ matrix['<dim>'] }}` placeholders IN PLACE across
/// `runs-on` labels while preserving ALL fixed labels (Round-5 P1-6, Round-6 P1-6).
fn expand_runs_on_label_variants(
    runs_on_labels: &[String],
    matrix_dim_values: &BTreeMap<String, Vec<String>>,
) -> Vec<Vec<String>> {
    const MAX_VARIANTS: usize = 64;
    let mut variants: Vec<Vec<String>> = vec![Vec::with_capacity(runs_on_labels.len())];

    for raw_label in runs_on_labels {
        let mut expanded_for_label: Vec<String> = vec![raw_label.clone()];
        for (dim, values) in matrix_dim_values {
            if values.is_empty() {
                continue;
            }
            if !expanded_for_label
                .iter()
                .any(|s| label_references_matrix_dim(s, dim))
            {
                continue;
            }
            let mut next_for_label: Vec<String> = Vec::new();
            for cur in &expanded_for_label {
                if label_references_matrix_dim(cur, dim) {
                    for val in values {
                        let replaced = substitute_matrix_dim_in_label(cur, dim, val);
                        if !next_for_label.contains(&replaced) {
                            next_for_label.push(replaced);
                        }
                        if next_for_label.len() >= MAX_VARIANTS {
                            break;
                        }
                    }
                } else if !next_for_label.contains(cur) {
                    next_for_label.push(cur.clone());
                }
                if next_for_label.len() >= MAX_VARIANTS {
                    break;
                }
            }
            expanded_for_label = next_for_label;
        }

        let mut next_variants: Vec<Vec<String>> = Vec::new();
        for existing in &variants {
            for label_choice in &expanded_for_label {
                let mut combined = existing.clone();
                combined.push(label_choice.clone());
                next_variants.push(combined);
                if next_variants.len() >= MAX_VARIANTS {
                    break;
                }
            }
            if next_variants.len() >= MAX_VARIANTS {
                break;
            }
        }
        variants = next_variants;
    }

    variants
}

#[allow(clippy::too_many_arguments)]
fn inspect_job(
    path: &str,
    job_id: &str,
    job_map: &[(String, YamlValue)],
    has_pr_trigger: bool,
    workflow_default_wd: Option<&str>,
    workflow_default_shell: Option<&str>,
    workflow_env: &BTreeMap<String, String>,
    workflow_env_secrets: &BTreeSet<String>,
    base_branch: Option<&str>,
) -> Result<(CiJobInspection, Option<VerificationTarget>), CiWorkflowParseError> {
    let display_name = map_get(job_map, "name")
        .and_then(YamlValue::as_scalar_string);
    let job_default_wd = extract_defaults_working_directory(job_map)
        .or_else(|| workflow_default_wd.map(str::to_string));
    let job_default_shell = extract_defaults_shell(job_map)
        .or_else(|| workflow_default_shell.map(str::to_string));
    let mut job_env = workflow_env.clone();
    for (k, v) in extract_env_map(path, job_map, &format!("job '{job_id}'"))? {
        job_env.insert(k, v);
    }

    let timeout_minutes = map_get(job_map, "timeout-minutes")
        .and_then(|v| match v {
            YamlValue::Int(n) if *n > 0 => u32::try_from(*n).ok(),
            YamlValue::Str(s) => s.trim().parse::<u32>().ok(),
            _ => None,
        });

    let environment = map_get(job_map, "environment").and_then(|v| match v {
        YamlValue::Str(s) => Some(s.clone()),
        YamlValue::Map(m) => map_get(m, "name").and_then(YamlValue::as_scalar_string),
        _ => None,
    });

    // Round-12 P1-6: Parse & validate job-level `container:` and `services:` execution
    // environments fail-closed on malformed YAML shapes so jobs requiring container/sidecar
    // services can NEVER silently migrate without equivalent capabilities!
    let container_image = match map_get(job_map, "container") {
        None | Some(YamlValue::Null) => None,
        Some(YamlValue::Str(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                    path: path.to_string(),
                    reason: format!("job '{job_id}' 'container:' must not be empty"),
                });
            }
            Some(trimmed.to_string())
        }
        Some(YamlValue::Map(m)) => {
            let Some(img) = map_get(m, "image")
                .and_then(YamlValue::as_scalar_string)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            else {
                return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                    path: path.to_string(),
                    reason: format!(
                        "job '{job_id}' 'container:' mapping must declare a non-empty scalar 'image'"
                    ),
                });
            };
            Some(img)
        }
        Some(_) => {
            return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                path: path.to_string(),
                reason: format!(
                    "job '{job_id}' 'container:' must be an image string or a YAML mapping with 'image:'"
                ),
            });
        }
    };

    let mut services: BTreeMap<String, String> = BTreeMap::new();
    if let Some(svc_val) = map_get(job_map, "services")
        && !matches!(svc_val, YamlValue::Null)
    {
        let Some(svc_map) = svc_val.as_map() else {
            return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                path: path.to_string(),
                reason: format!("job '{job_id}' 'services:' must be a YAML mapping"),
            });
        };
        for (svc_name, svc_cfg) in svc_map {
            let Some(cfg_map) = svc_cfg.as_map() else {
                return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                    path: path.to_string(),
                    reason: format!(
                        "job '{job_id}' service '{svc_name}' must be a YAML mapping with 'image:'"
                    ),
                });
            };
            let Some(img) = map_get(cfg_map, "image")
                .and_then(YamlValue::as_scalar_string)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
            else {
                return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                    path: path.to_string(),
                    reason: format!(
                        "job '{job_id}' service '{svc_name}' must declare a non-empty scalar 'image'"
                    ),
                });
            };
            services.insert(svc_name.clone(), img);
        }
    }

    let mut runs_on_labels: Vec<String> = Vec::new();
    if let Some(runs_on) = map_get(job_map, "runs-on") {
        match runs_on {
            YamlValue::Str(s) => runs_on_labels.push(s.clone()),
            YamlValue::Seq(items) => {
                for item in items {
                    if let Some(s) = item.as_scalar_string() {
                        runs_on_labels.push(s);
                    }
                }
            }
            YamlValue::Map(m) => {
                if let Some(labels) = map_get(m, "labels") {
                    match labels {
                        YamlValue::Str(s) => runs_on_labels.push(s.clone()),
                        YamlValue::Seq(items) => {
                            for item in items {
                                if let Some(s) = item.as_scalar_string() {
                                    runs_on_labels.push(s);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    // Matrix inspection (including multi-OS matrices with custom dimension names like
    // `${{ matrix.runner }}`, single-OS multi-variant matrices, and in-place matrix expansion
    // that preserves fixed labels like `[self-hosted, "${{ matrix.os }}", ARM64]`, P1-5, P2-5, Round-5 P1-6).
    let mut has_matrix = false;
    let mut has_multi_variant_matrix = false;
    let mut matrix_dim_values: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut runs_on_matrix_dims: BTreeSet<String> = extract_matrix_dims_from_runs_on(&runs_on_labels);
    if runs_on_matrix_dims.is_empty() {
        runs_on_matrix_dims.insert("os".to_string());
    }
    if let Some(strategy_map) = map_get(job_map, "strategy").and_then(YamlValue::as_map)
        && let Some(matrix_val) = map_get(strategy_map, "matrix")
    {
        has_matrix = true;
        if let Some(matrix_map) = matrix_val.as_map() {
            let mut static_product: usize = 1;
            let mut saw_dimension = false;
            for (k, v) in matrix_map {
                if k == "include" || k == "exclude" {
                    continue;
                }
                saw_dimension = true;
                if let Some(items) = v.as_seq() {
                    if items.len() > 1 {
                        has_multi_variant_matrix = true;
                    }
                    static_product = static_product.saturating_mul(items.len().max(1));
                    if runs_on_matrix_dims.contains(k.as_str()) {
                        let entry = matrix_dim_values.entry(k.clone()).or_default();
                        for item in items {
                            if let Some(s) = item.as_scalar_string()
                                && !entry.contains(&s)
                            {
                                entry.push(s);
                            }
                        }
                    }
                } else {
                    // Dynamic expression (e.g. `${{ fromJson(...) }}`) -> fail closed as multi-variant!
                    has_multi_variant_matrix = true;
                }
            }
            if static_product > 1 {
                has_multi_variant_matrix = true;
            }
            if let Some(include_val) = map_get(matrix_map, "include") {
                if let Some(include_items) = include_val.as_seq() {
                    if include_items.len() > 1 || (saw_dimension && !include_items.is_empty()) {
                        has_multi_variant_matrix = true;
                    }
                    for inc in include_items {
                        if let Some(inc_map) = inc.as_map() {
                            for dim in &runs_on_matrix_dims {
                                if let Some(os_s) =
                                    map_get(inc_map, dim).and_then(YamlValue::as_scalar_string)
                                {
                                    let entry = matrix_dim_values.entry(dim.clone()).or_default();
                                    if !entry.contains(&os_s) {
                                        entry.push(os_s);
                                    }
                                }
                            }
                        }
                    }
                } else {
                    has_multi_variant_matrix = true;
                }
            }
        } else {
            // Dynamic `strategy.matrix: ${{ ... }}` -> fail closed as multi-variant!
            has_multi_variant_matrix = true;
        }
    }

    let mut effective_os_set: BTreeSet<String> = BTreeSet::new();
    let mut effective_arch_set: BTreeSet<String> = BTreeSet::new();
    let expanded_label_variants =
        expand_runs_on_label_variants(&runs_on_labels, &matrix_dim_values);
    for variant_labels in &expanded_label_variants {
        let mut variant_os_set: BTreeSet<String> = BTreeSet::new();
        let mut variant_arch_set: BTreeSet<String> = BTreeSet::new();
        classify_runs_on_labels(variant_labels, &mut variant_os_set, &mut variant_arch_set);
        effective_os_set.extend(variant_os_set);
        effective_arch_set.extend(variant_arch_set);
    }
    let is_multi_os_matrix = effective_os_set.len() > 1;
    let target_os = if effective_os_set.len() > 1 {
        "multi".to_string()
    } else {
        effective_os_set
            .into_iter()
            .next()
            .unwrap_or_else(|| "unknown".to_string())
    };
    let target_arch = if effective_arch_set.len() > 1 {
        "multi".to_string()
    } else {
        effective_arch_set
            .into_iter()
            .next()
            .unwrap_or_else(|| "unknown".to_string())
    };

    let mut inferred_capabilities: BTreeSet<String> = BTreeSet::new();
    let mut job_playwright_browsers_installed: BTreeSet<String> = BTreeSet::new();
    if target_os == "linux" || target_os == "macos" {
        inferred_capabilities.insert(target_os.clone());
    }
    if runs_on_labels
        .iter()
        .any(|l| l.to_ascii_lowercase().contains("xcode"))
    {
        inferred_capabilities.insert("xcode".to_string());
    }

    let mut steps: Vec<CiStepInspection> = Vec::new();
    let mut checkout_targets: Vec<Option<VerificationTarget>> = Vec::new();
    let mut uses_actions: Vec<String> = Vec::new();
    let mut run_commands: Vec<String> = Vec::new();
    let mut artifact_paths: Vec<String> = Vec::new();
    let mut artifact_uploads: Vec<CiArtifactUploadInspection> = Vec::new();
    // Round-26 Standards P1-1 & Round-31 Spec P1-5: Any job calling a reusable workflow
    // (`jobs.<id>.uses:`) OR explicitly named as a deployment/release/publish job (`jobs.deploy`,
    // `name: Deploy`, `jobs.release`, `jobs.publish`) MUST retain the entire workflow
    // (`is_release_or_deploy = true`)!
    let is_reusable_workflow_call = map_get(job_map, "uses").is_some();
    let job_identity_is_release_or_deploy = name_indicates_release_or_deploy(job_id)
        || display_name
            .as_deref()
            .is_some_and(name_indicates_release_or_deploy);
    let mut is_release_or_deploy =
        environment.is_some() || is_reusable_workflow_call || job_identity_is_release_or_deploy;
    let mut has_opaque_command = false;
    let mut uses_qemu_multi_arch = false;
    let mut has_artifact_download = false;
    let mut has_artifact_exclusions = false;
    let mut unproven_toolchain_pins: Vec<String> = Vec::new();
    let mut unsupported_checkout_options: Vec<String> = Vec::new();
    let mut unsupported_shells: Vec<String> = Vec::new();
    let mut unsupported_action_inputs: Vec<String> = Vec::new();
    let mut build_platforms: BTreeSet<String> = BTreeSet::new();
    let mut downstream_refs: BTreeSet<String> = BTreeSet::new();

    if let Some(job_perms) = map_get(job_map, "permissions") {
        let mut jp = BTreeSet::new();
        collect_permissions(job_perms, &mut jp);
        if permissions_grant_publish(&jp) {
            is_release_or_deploy = true;
        }
    }

    if let Some(steps_val) = map_get(job_map, "steps") {
        let Some(steps_seq) = steps_val.as_seq() else {
            return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                path: path.to_string(),
                reason: format!("job '{job_id}' 'steps:' must be a YAML sequence"),
            });
        };
        for (step_idx, step) in steps_seq.iter().enumerate() {
            // P2-6 & Round-5 P2-4: Reject non-mapping step entries AND malformed step field types
            // (e.g. `- run: [cargo, clippy]`, non-map `with:`, non-map `env:`, or steps declaring
            // neither `run:` nor `uses:`) fail-closed instead of silently dropping responsibilities!
            let step_ctx = format!("job '{job_id}' step #{}", step_idx + 1);
            let Some(step_map) = step.as_map() else {
                return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                    path: path.to_string(),
                    reason: format!("{step_ctx} must be a YAML mapping"),
                });
            };
            // Round-8 P2-3: Check raw YAML key presence for `run:` and `uses:` BEFORE filtering
            // null/empty values so `{ uses: actions/checkout@v4, run: "" }` or `run: null` fails
            // closed as mutually exclusive executable step forms!
            if map_get(step_map, "uses").is_some() && map_get(step_map, "run").is_some() {
                return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                    path: path.to_string(),
                    reason: format!(
                        "{step_ctx} cannot declare both 'run:' and 'uses:' in the same step"
                    ),
                });
            }
            let step_name = extract_optional_scalar_string_field(path, step_map, "name", &step_ctx)?;
            let step_uses = extract_optional_scalar_string_field(path, step_map, "uses", &step_ctx)?;
            let step_run = extract_optional_scalar_string_field(path, step_map, "run", &step_ctx)?;
            // Round-25 Spec P1-5: Preserve raw YAML `working-directory` without `.trim()`!
            let step_wd =
                extract_optional_scalar_string_field(path, step_map, "working-directory", &step_ctx)?
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        // P1-4: Inherit job-level / workflow-level `defaults.run.working-directory`
                        // onto every `run:` step that omits its own `working-directory`!
                        step_run.as_ref().and_then(|_| job_default_wd.clone())
                    });
            // Round-15 Spec P1-7: Capture workflow/job/step `shell:` overrides on `run:` steps;
            // allow only standard `bash` / `sh` (or absent default) and fail closed (`Blocked`)
            // on any custom shell template or non-POSIX shell (e.g. `./scripts/verify-wrapper.sh {0}`,
            // `pwsh`, `python`, `cmd`)!
            let step_shell =
                extract_optional_scalar_string_field(path, step_map, "shell", &step_ctx)?
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .or_else(|| step_run.as_ref().and_then(|_| job_default_shell.clone()));
            if step_run.is_some()
                && let Some(ref sh) = step_shell
                && !is_supported_standard_shell(sh)
                && !unsupported_shells.contains(sh)
            {
                unsupported_shells.push(sh.clone());
            }
            let step_if = extract_optional_scalar_string_field(path, step_map, "if", &step_ctx)?;
            // Round-61 Spec P1-6: Parse step-level `continue-on-error` and `background` (treating
            // literal `true` OR any non-empty dynamic expression other than `false` as `true`
            // fail-closed!).
            let parse_step_bool_or_expr = |field: &str| -> Result<bool, CiWorkflowParseError> {
                match map_get(step_map, field) {
                    None | Some(YamlValue::Null) => Ok(false),
                    Some(YamlValue::Bool(b)) => Ok(*b),
                    Some(v) => {
                        if let Some(s) = v.as_scalar_string() {
                            let trimmed = s.trim();
                            Ok(!trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("false"))
                        } else {
                            Err(CiWorkflowParseError::InvalidWorkflowStructure {
                                path: path.to_string(),
                                reason: format!(
                                    "{step_ctx} '{field}:' must be a boolean or scalar expression"
                                ),
                            })
                        }
                    }
                }
            };
            let step_continue_on_error = parse_step_bool_or_expr("continue-on-error")?;
            let step_background = parse_step_bool_or_expr("background")?;
            let step_is_effective_unconditional = is_effective_unconditional_step(
                step_if.as_deref(),
                step_continue_on_error,
                step_background,
            );
            // Round-19 Spec P1-3 & P1-4: Normalize EVERY step `with:` mapping into canonical
            // lowercase keys right on entry, rejecting case-colliding duplicates (`push` + `PUSH`)
            // fail-closed so all downstream action inspectors are 100% case-insensitive!
            let normalized_with_vec: Option<Vec<(String, YamlValue)>> = match map_get(step_map, "with")
            {
                None | Some(YamlValue::Null) => None,
                Some(YamlValue::Map(m)) => {
                    let mut seen_lower = BTreeSet::new();
                    let mut norm = Vec::with_capacity(m.len());
                    for (k, v) in m {
                        let lower_k = k.trim().to_ascii_lowercase();
                        if !seen_lower.insert(lower_k.clone()) {
                            return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                                path: path.to_string(),
                                reason: format!(
                                    "{step_ctx} duplicate case-colliding 'with.{lower_k}' input key"
                                ),
                            });
                        }
                        norm.push((lower_k, v.clone()));
                    }
                    Some(norm)
                }
                Some(_) => {
                    return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                        path: path.to_string(),
                        reason: format!("{step_ctx} 'with:' must be a YAML mapping"),
                    });
                }
            };
            let with_map = normalized_with_vec.as_deref();
            // Round-7 P2-5: A GitHub Actions step MUST declare either `run:` OR `uses:` — NEVER
            // both in the same step and NEVER neither!
            let has_uses = step_uses.as_deref().is_some_and(|s| !s.trim().is_empty());
            let has_run = step_run.as_deref().is_some_and(|s| !s.trim().is_empty());
            if has_uses && has_run {
                return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                    path: path.to_string(),
                    reason: format!(
                        "{step_ctx} cannot declare both 'run:' and 'uses:' in the same step"
                    ),
                });
            }
            if !has_uses && !has_run {
                return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                    path: path.to_string(),
                    reason: format!(
                        "{step_ctx} must declare a non-empty 'run:' or 'uses:' field"
                    ),
                });
            }
            let mut effective_step_env = job_env.clone();
            for (k, v) in extract_env_map(path, step_map, &step_ctx)? {
                effective_step_env.insert(k, v);
            }
            // Round-6 P2-5, Round-7 P2-5, & Round-19 Spec P1-3/P1-4/P2-2: Strictly validate ALL
            // coverage-relevant and toolchain-variant `with:` inputs as YAML scalar strings
            // (rejecting sequence/mapping shapes like `architecture: [x86, x64]`, `path: [a, b]`,
            // `pull: [true]`, `outputs: [type=registry]` fail-closed!) and forward `pull` &
            // `no-cache` for `docker/build-push-action` into `with_inputs`!
            let mut with_inputs = BTreeMap::new();
            if let Some(w) = with_map {
                for key in [
                    "context",
                    "file",
                    "target",
                    "push",
                    "load",
                    "pull",
                    "no-cache",
                    "no-cache-filters",
                    "tags",
                    "platforms",
                    "build-args",
                    "build-contexts",
                    "ref",
                    "repository",
                    "path",
                    "submodules",
                    "sparse-checkout",
                    "sparse-checkout-cone-mode",
                    "lfs",
                    "fetch-depth",
                    "fetch-tags",
                    "name",
                    "retention-days",
                    "if-no-files-found",
                    "fail-on-cache-miss",
                    "lookup-only",
                    "node-version",
                    "node-version-file",
                    "python-version",
                    "python-version-file",
                    "toolchain",
                    "targets",
                    "components",
                    "profile",
                    "go-version",
                    "go-version-file",
                    "java-version",
                    "java-version-file",
                    "ruby-version",
                    "outputs",
                    "cache-from",
                    "cache-to",
                    "labels",
                    "github-token",
                    "architecture",
                    "freethreaded",
                    "allow-prereleases",
                    "check-latest",
                    "mirror",
                    "stable",
                    "distribution",
                    "java-package",
                    "jdkfile",
                    "bundler",
                    "bundler-cache",
                    "rubygems",
                ] {
                    if let Some(raw_val) = map_get(w, key)
                        && !matches!(raw_val, YamlValue::Null)
                    {
                        let Some(val) = raw_val.as_scalar_string() else {
                            return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                                path: path.to_string(),
                                reason: format!(
                                    "{step_ctx} 'with.{key}' must be a YAML scalar string"
                                ),
                            });
                        };
                        if matches!(
                            key,
                            "context"
                                | "file"
                                | "target"
                                | "push"
                                | "load"
                                | "pull"
                                | "no-cache"
                                | "no-cache-filters"
                                | "tags"
                                | "platforms"
                                | "build-args"
                                | "build-contexts"
                                | "ref"
                                | "repository"
                                | "path"
                                | "outputs"
                                | "cache-to"
                                | "labels"
                        ) {
                            with_inputs.insert(key.to_string(), val);
                        }
                    }
                }
            }

            // Round-13 Standards P2-3 & Round-14 Spec P1-6: Normalize provider-specific
            // `actions/checkout` `with.ref` and `with.repository`, AND capture unsupported
            // checkout options (`submodules`, custom `path`, `sparse-checkout`, `lfs`) fail-closed!
            let is_checkout_step = step_uses
                .as_deref()
                .is_some_and(|u| u.to_ascii_lowercase().contains("actions/checkout"));
            let (step_checkout_ref, step_checkout_foreign_repo) = if is_checkout_step {
                let ref_val = with_map
                    .and_then(|w| map_get(w, "ref"))
                    .and_then(YamlValue::as_scalar_string);
                let spec = if !step_is_effective_unconditional {
                    // Round-22 Spec P1-7 & Round-62 Spec P1-7/P2-1: Non-unconditional
                    // `actions/checkout` (`if:` other than normalized `success()`,
                    // `continue-on-error: true`, or `background: true`) MUST NOT grant
                    // unconditional revision-target parity — fail closed!
                    unsupported_action_inputs.push("actions/checkout:conditional_if".to_string());
                    CheckoutRefSpec::UnsupportedExpression
                } else {
                    parse_github_checkout_ref_spec(ref_val.as_deref(), has_pr_trigger)
                };
                let foreign = with_map
                    .and_then(|w| map_get(w, "repository"))
                    .and_then(YamlValue::as_scalar_string)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .is_some_and(|repo_val| {
                        let unwrapped = repo_val
                            .strip_prefix("${{")
                            .and_then(|s| s.strip_suffix("}}"))
                            .unwrap_or(&repo_val)
                            .trim();
                        !unwrapped.eq_ignore_ascii_case("github.repository")
                    });
                if let Some(w) = with_map {
                    if let Some(sub) = map_get(w, "submodules")
                        .and_then(YamlValue::as_scalar_string)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("false"))
                    {
                        unsupported_checkout_options.push(format!("submodules={sub}"));
                    }
                    if let Some(cp) = map_get(w, "path")
                        .and_then(YamlValue::as_scalar_string)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty() && s != "." && s != "./")
                    {
                        unsupported_checkout_options.push(format!("path={cp}"));
                    }
                    if let Some(sc) = map_get(w, "sparse-checkout")
                        .and_then(YamlValue::as_scalar_string)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                    {
                        unsupported_checkout_options.push(format!("sparse-checkout={sc}"));
                    }
                    if let Some(lfs) = map_get(w, "lfs")
                        .and_then(YamlValue::as_scalar_string)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("false"))
                    {
                        unsupported_checkout_options.push(format!("lfs={lfs}"));
                    }
                    // Round-15 Spec P1-11: Block history/tag-sensitive `actions/checkout` options
                    // (`fetch-depth` != 1, `fetch-tags` truthy) since TSF's shallow single-commit
                    // checkout does not replicate full Git history or tags!
                    if let Some(fd) = map_get(w, "fetch-depth")
                        .and_then(YamlValue::as_scalar_string)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty() && s != "1")
                    {
                        unsupported_checkout_options.push(format!("fetch-depth={fd}"));
                    }
                    if let Some(ft) = map_get(w, "fetch-tags")
                        .and_then(YamlValue::as_scalar_string)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("false"))
                    {
                        unsupported_checkout_options.push(format!("fetch-tags={ft}"));
                    }
                }
                (Some(spec), foreign)
            } else {
                (None, false)
            };

            steps.push(CiStepInspection {
                name: step_name,
                uses: step_uses.clone(),
                run: step_run.clone(),
                working_directory: step_wd,
                if_condition: step_if.clone(),
                env: effective_step_env.clone(),
                with_inputs,
                checkout_ref: step_checkout_ref.clone(),
                checkout_is_foreign_repo: step_checkout_foreign_repo,
                continue_on_error: step_continue_on_error,
                background: step_background,
            });

            if let Some(uses) = step_uses {
                let uses_lower = uses.to_ascii_lowercase();
                let uses_action_base = uses_lower
                    .split('@')
                    .next()
                    .unwrap_or(uses_lower.as_str())
                    .trim();
                let uses_action_ref = uses_lower
                    .split_once('@')
                    .map(|(_, r)| r.trim())
                    .unwrap_or("");
                uses_actions.push(uses.clone());

                // Round-20 Spec P1-5 & P1-6, Round-22 Spec P1-7/P2-5, Round-23 Spec P2-3, &
                // Round-61 Spec P1-6/P2-3: Enforce strict fail-closed `with:` allowlists & YAML
                // shapes on ALL recognized GitHub Actions, block non-unconditional (`if:`,
                // `continue-on-error`, `background`) on ALL skipped setup/cache/qemu/metadata
                // actions, AND block execution-affecting cache/artifact/ruby options!
                if !step_is_effective_unconditional
                    && matches!(
                        uses_action_base,
                        "actions/setup-node"
                            | "actions/setup-python"
                            | "actions/setup-go"
                            | "actions/setup-java"
                            | "dtolnay/rust-toolchain"
                            | "actions-rs/toolchain"
                            | "ruby/setup-ruby"
                            | "docker/setup-buildx-action"
                            | "docker/setup-qemu-action"
                            | "docker/metadata-action"
                            | "actions/cache"
                            | "actions/cache/restore"
                            | "actions/cache/save"
                            | "swatinem/rust-cache"
                    )
                {
                    let entry = format!("{uses_action_base}:conditional_if");
                    if !unsupported_action_inputs.contains(&entry) {
                        unsupported_action_inputs.push(entry);
                    }
                }
                validate_recognized_action_with_inputs(
                    uses_action_base,
                    with_map,
                    &mut unsupported_action_inputs,
                );

                // P1-6, P1-7, & Round-13 P2-3: Preserve EVERY actions/checkout target resolved via
                // the provider-agnostic `CheckoutRefSpec` against configured `base_branch`.
                if let Some(ref spec) = step_checkout_ref {
                    let target = resolve_checkout_ref_spec_for_base_branch(
                        spec,
                        has_pr_trigger,
                        base_branch,
                    );
                    checkout_targets.push(target);
                }

                // Round-13 Spec P1-4: NEVER ignore `actions/download-artifact` — cross-job
                // artifact transfer cannot be proven satisfied by standalone Check groups!
                if uses_action_base == "actions/download-artifact" {
                    has_artifact_download = true;
                }

                // Round-13 Spec P1-5 & Round-14 Spec P2-1: Bind explicit toolchain selections to
                // valid `RunnerCapability` slugs (`[a-z0-9_-]`, ZERO periods — e.g. `python-3-13`,
                // `rust-1-80-0`, `rust-nightly`, `node22`, `node-22-14-0`) and record unproven
                // `*-version-file` / dynamic `${{ ... }}` pins!
                if uses_action_base == "actions/setup-node" {
                    let node_ver_file = with_map
                        .and_then(|w| map_get(w, "node-version-file"))
                        .and_then(YamlValue::as_scalar_string)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    let node_ver = with_map
                        .and_then(|w| map_get(w, "node-version"))
                        .and_then(YamlValue::as_scalar_string)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    if let Some(vf) = node_ver_file {
                        unproven_toolchain_pins.push(format!("node-version-file={vf}"));
                    }
                    // Round-18 Spec P1-8: Detect unmodeled runtime variants (`architecture`,
                    // `mirror`) on `actions/setup-node` so architecture-overridden or custom-mirror
                    // runtimes fail closed as `unproven_toolchain_pins`!
                    record_unmodeled_toolchain_variant_inputs(
                        "setup-node",
                        with_map,
                        &["architecture", "mirror"],
                        &["check-latest"],
                        &mut unproven_toolchain_pins,
                    );
                    if let Some(nv) = node_ver {
                        if nv.contains("${{") {
                            unproven_toolchain_pins.push(format!("node-version={nv}"));
                            inferred_capabilities.insert("node".to_string());
                        } else if let Some(segs) =
                            parse_strict_numeric_toolchain_version(&nv, true)
                        {
                            // Round-15 Spec P1-3 & Round-17 Spec P1-5: Only strict numeric Node
                            // selectors (`22`, `22.x`, `22.14`, `22.14.0`, `v22.14.0`) map to
                            // verifiable capabilities; symbolic or range selectors (`lts/iron`,
                            // `lts/*`, `current`, `node`, `>=18`, `<22`) fail closed as
                            // `unproven_toolchain_pins`!
                            if segs.len() == 1 {
                                inferred_capabilities.insert(format!("node{}", segs[0]));
                            } else {
                                inferred_capabilities.insert(format!("node-{}", segs.join("-")));
                            }
                        } else {
                            unproven_toolchain_pins.push(format!("node-version={nv}"));
                            inferred_capabilities.insert("node".to_string());
                        }
                    } else {
                        inferred_capabilities.insert("node".to_string());
                    }
                }

                // Rust toolchain inference (Round-16 Spec P2-4 & Round-17 Spec P1-5: `rust` is
                // generic `rustc+cargo`, `stable`/`nightly`/`beta` and strict numeric semver pins
                // map to `rust-<channel|version>`, while ranges/operators/custom channels fail
                // closed into `unproven_toolchain_pins`!)
                if matches!(
                    uses_action_base,
                    "dtolnay/rust-toolchain" | "actions-rs/toolchain"
                ) || uses_lower.contains("rust-cache")
                {
                    inferred_capabilities.insert("rust".to_string());
                    if matches!(
                        uses_action_base,
                        "dtolnay/rust-toolchain" | "actions-rs/toolchain"
                    ) {
                        let explicit_tc = with_map
                            .and_then(|w| map_get(w, "toolchain"))
                            .and_then(YamlValue::as_scalar_string)
                            .map(|s| s.trim().to_ascii_lowercase())
                            .filter(|s| !s.is_empty());
                        let effective_tc = explicit_tc.or_else(|| {
                            if uses_action_base == "dtolnay/rust-toolchain"
                                && !uses_action_ref.is_empty()
                                && !matches!(uses_action_ref, "master" | "main")
                                && !is_valid_40_hex_sha(uses_action_ref)
                            {
                                Some(uses_action_ref.to_string())
                            } else {
                                None
                            }
                        });
                        if let Some(tc) = effective_tc {
                            if tc.contains("${{") {
                                unproven_toolchain_pins.push(format!("rust-toolchain={tc}"));
                            } else if matches!(tc.as_str(), "stable" | "nightly" | "beta") {
                                inferred_capabilities.insert(format!("rust-{tc}"));
                            } else if let Some(segs) =
                                parse_strict_numeric_toolchain_version(&tc, false)
                            {
                                inferred_capabilities.insert(format!("rust-{}", segs.join("-")));
                            } else {
                                unproven_toolchain_pins.push(format!("rust-toolchain={tc}"));
                            }
                        }
                        if let Some(targets_raw) = with_map
                            .and_then(|w| map_get(w, "targets"))
                            .and_then(YamlValue::as_scalar_string)
                        {
                            for t in targets_raw.split([',', '\n']).map(str::trim).filter(|s| !s.is_empty()) {
                                if t.contains("${{")
                                    || !t.bytes().all(|b| {
                                        b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
                                    })
                                {
                                    unproven_toolchain_pins.push(format!("rust-target={t}"));
                                } else {
                                    let slug = normalize_capability_version_slug(t);
                                    if !slug.is_empty() {
                                        inferred_capabilities.insert(format!("rust-target-{slug}"));
                                    }
                                }
                            }
                        }
                        if let Some(target_single) = with_map
                            .and_then(|w| map_get(w, "target"))
                            .and_then(YamlValue::as_scalar_string)
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                        {
                            if target_single.contains("${{")
                                || !target_single.bytes().all(|b| {
                                    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
                                })
                            {
                                unproven_toolchain_pins.push(format!("rust-target={target_single}"));
                            } else {
                                let slug = normalize_capability_version_slug(&target_single);
                                if !slug.is_empty() {
                                    inferred_capabilities.insert(format!("rust-target-{slug}"));
                                }
                            }
                        }
                        // Round-18 Spec P1-8: Preserve standard `components: rustfmt, clippy`
                        // (e.g. `shelfarr`), while flagging non-standard profiles (`minimal`,
                        // `complete`) or non-standard components/architectures as unproven!
                        if let Some(prof) = with_map
                            .and_then(|w| map_get(w, "profile"))
                            .and_then(YamlValue::as_scalar_string)
                            .map(|s| s.trim().to_ascii_lowercase())
                            .filter(|s| !s.is_empty() && s != "default")
                        {
                            unproven_toolchain_pins.push(format!("rust-profile={prof}"));
                        }
                        if let Some(comps) = with_map
                            .and_then(|w| map_get(w, "components"))
                            .and_then(YamlValue::as_scalar_string)
                        {
                            for c in comps
                                .split([',', '\n'])
                                .map(|s| s.trim().to_ascii_lowercase())
                                .filter(|s| !s.is_empty())
                            {
                                if !matches!(
                                    c.as_str(),
                                    "rustfmt" | "clippy" | "cargo" | "rustc" | "rust-std"
                                ) {
                                    unproven_toolchain_pins.push(format!("rust-component={c}"));
                                }
                            }
                        }
                        record_unmodeled_toolchain_variant_inputs(
                            "rust-toolchain",
                            with_map,
                            &["architecture"],
                            &[],
                            &mut unproven_toolchain_pins,
                        );
                    }
                }

                // Python setup inference (Round-17 Spec P1-5 & Round-18 Spec P1-8: strict allowlist
                // version parsing BEFORE slug normalization + unmodeled runtime variant detection
                // for `freethreaded`, `architecture`, `allow-prereleases`, `check-latest`!)
                if uses_action_base == "actions/setup-python" {
                    inferred_capabilities.insert("python3".to_string());
                    let py_ver_file = with_map
                        .and_then(|w| map_get(w, "python-version-file"))
                        .and_then(YamlValue::as_scalar_string)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    if let Some(vf) = py_ver_file {
                        unproven_toolchain_pins.push(format!("python-version-file={vf}"));
                    }
                    record_unmodeled_toolchain_variant_inputs(
                        "setup-python",
                        with_map,
                        &["architecture"],
                        &["freethreaded", "allow-prereleases", "check-latest"],
                        &mut unproven_toolchain_pins,
                    );
                    if let Some(py_ver) = with_map
                        .and_then(|w| map_get(w, "python-version"))
                        .and_then(YamlValue::as_scalar_string)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                    {
                        if py_ver.contains("${{") {
                            unproven_toolchain_pins.push(format!("python-version={py_ver}"));
                        } else if let Some(segs) =
                            parse_strict_numeric_toolchain_version(&py_ver, false)
                        {
                            if segs.as_slice() != ["3"] {
                                inferred_capabilities.insert(format!("python-{}", segs.join("-")));
                            }
                        } else {
                            unproven_toolchain_pins.push(format!("python-version={py_ver}"));
                        }
                    }
                }

                if uses_action_base == "actions/setup-go" {
                    inferred_capabilities.insert("go".to_string());
                    if let Some(vf) = with_map
                        .and_then(|w| map_get(w, "go-version-file"))
                        .and_then(YamlValue::as_scalar_string)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                    {
                        unproven_toolchain_pins.push(format!("go-version-file={vf}"));
                    }
                    record_unmodeled_toolchain_variant_inputs(
                        "setup-go",
                        with_map,
                        &["architecture"],
                        &["check-latest"],
                        &mut unproven_toolchain_pins,
                    );
                    if let Some(stable_v) = with_map
                        .and_then(|w| map_get(w, "stable"))
                        .and_then(YamlValue::as_scalar_string)
                        .map(|s| s.trim().to_ascii_lowercase())
                        .filter(|s| !s.is_empty() && s != "true")
                    {
                        unproven_toolchain_pins.push(format!("setup-go:stable={stable_v}"));
                    }
                    if let Some(gv) = with_map
                        .and_then(|w| map_get(w, "go-version"))
                        .and_then(YamlValue::as_scalar_string)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                    {
                        if gv.contains("${{") {
                            unproven_toolchain_pins.push(format!("go-version={gv}"));
                        } else if let Some(segs) =
                            parse_strict_numeric_toolchain_version(&gv, true)
                        {
                            inferred_capabilities.insert(format!("go-{}", segs.join("-")));
                        } else {
                            unproven_toolchain_pins.push(format!("go-version={gv}"));
                        }
                    }
                }

                if uses_action_base == "actions/setup-java" {
                    inferred_capabilities.insert("java".to_string());
                    if let Some(vf) = with_map
                        .and_then(|w| map_get(w, "java-version-file"))
                        .and_then(YamlValue::as_scalar_string)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                    {
                        unproven_toolchain_pins.push(format!("java-version-file={vf}"));
                    }
                    record_unmodeled_toolchain_variant_inputs(
                        "setup-java",
                        with_map,
                        &["architecture", "distribution", "java-package", "jdkfile"],
                        &["check-latest"],
                        &mut unproven_toolchain_pins,
                    );
                    if let Some(jv) = with_map
                        .and_then(|w| map_get(w, "java-version"))
                        .and_then(YamlValue::as_scalar_string)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                    {
                        if jv.contains("${{") {
                            unproven_toolchain_pins.push(format!("java-version={jv}"));
                        } else if let Some(segs) =
                            parse_strict_numeric_toolchain_version(&jv, false)
                        {
                            inferred_capabilities.insert(format!("java-{}", segs.join("-")));
                        } else {
                            unproven_toolchain_pins.push(format!("java-version={jv}"));
                        }
                    }
                }

                if uses_action_base == "ruby/setup-ruby" {
                    inferred_capabilities.insert("ruby".to_string());
                    record_unmodeled_toolchain_variant_inputs(
                        "setup-ruby",
                        with_map,
                        &["architecture", "bundler", "rubygems"],
                        &[],
                        &mut unproven_toolchain_pins,
                    );
                    if let Some(rv) = with_map
                        .and_then(|w| map_get(w, "ruby-version"))
                        .and_then(YamlValue::as_scalar_string)
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                    {
                        if rv.contains("${{") {
                            unproven_toolchain_pins.push(format!("ruby-version={rv}"));
                        } else if let Some(segs) =
                            parse_strict_numeric_toolchain_version(&rv, false)
                        {
                            inferred_capabilities.insert(format!("ruby-{}", segs.join("-")));
                        } else {
                            unproven_toolchain_pins.push(format!("ruby-version={rv}"));
                        }
                    }
                }

                // QEMU / multi-arch & Docker build/push inference (Round-26 Spec P2-3: require
                // explicit `qemu-multi-arch` host capability whenever `docker/setup-qemu-action`
                // is present so QEMU emulation requirements are never silently dropped!)
                if uses_lower.contains("docker/setup-qemu-action") {
                    uses_qemu_multi_arch = true;
                    inferred_capabilities.insert("qemu-multi-arch".to_string());
                }
                if uses_lower.contains("docker/login-action") {
                    is_release_or_deploy = true;
                }
                if uses_lower.contains("docker/setup-buildx-action") {
                    inferred_capabilities.insert("docker-build".to_string());
                }
                if uses_lower.contains("docker/build-push-action") {
                    inferred_capabilities.insert("docker-build".to_string());
                    if let Some(w) = with_map {
                        // P1-9 & Round-4 P1-4: Treat ANY non-literally-false `push:` expression
                        // OR `outputs:` containing `type=registry` / `push=true` as potential
                        // publishing/delivery responsibility so mixed CI workflows are NEVER
                        // automatically retired!
                        if let Some(push_v) = map_get(w, "push")
                            && is_potentially_publishing_yaml(push_v)
                        {
                            is_release_or_deploy = true;
                        }
                        if let Some(outputs_v) = map_get(w, "outputs")
                            && yaml_value_contains_registry_output(outputs_v)
                        {
                            is_release_or_deploy = true;
                        }
                        // Round-21 Spec P1-7 & Round-38 Spec P1-4: Any `cache-to` spec other than
                        // explicit `type=local` or `type=inline` (including bare registry shorthand
                        // `org/app:cache`, `type=registry`, `type=gha`, `type=s3`, `type=azblob`,
                        // or dynamic `${{ ... }}`) exports externally and MUST retain the workflow!
                        if let Some(cache_to_v) = map_get(w, "cache-to")
                            && yaml_value_contains_external_cache_to(cache_to_v)
                        {
                            is_release_or_deploy = true;
                        }
                        if let Some(plats) =
                            map_get(w, "platforms").and_then(YamlValue::as_scalar_string)
                        {
                            for plat in plats.split([',', '\n']) {
                                let p = plat.trim();
                                if !p.is_empty() {
                                    build_platforms.insert(p.to_string());
                                }
                            }
                        }
                    }
                }

                // Release/publish/Pages/deploy/external-dispatch/opaque-scripting/Docker-container
                // actions (Round-6 P2-4, Round-25 Spec P1-3, Round-27 Standards P1-1,
                // Round-28 Standards P1-1/P1-2, & Round-29 Standards P1-1)
                let is_docker_container_action = uses_lower.starts_with("docker://");
                // Round-29 Standards P1-1: Never split local `./...` action paths at `@` (e.g.
                // `./.github/actions/@team/deploy`), and use `rsplit_once('@')` for remote actions
                // so `@` in org/path segments never truncates!
                let action_ref = if uses_lower.starts_with("./") {
                    uses_lower.as_str()
                } else {
                    uses_lower
                        .rsplit_once('@')
                        .map(|(left, _)| left)
                        .unwrap_or(uses_lower.as_str())
                };
                let action_segments_have_delivery_keyword = action_ref
                    .split('/')
                    .filter(|seg| !seg.is_empty() && *seg != "." && *seg != "..")
                    .any(|seg| {
                        seg.contains("gh-pages")
                            || seg.contains("upload-pages")
                            || seg.contains("deploy-pages")
                            || seg.contains("deploy")
                            || seg.contains("publish")
                            || seg.contains("release")
                            || seg.contains("dispatch")
                    });
                let is_dispatch_action = action_ref.ends_with("/repository-dispatch")
                    || action_ref.ends_with("/workflow-dispatch")
                    || action_ref.contains("repository-dispatch")
                    || action_ref.contains("workflow-dispatch")
                    || matches!(
                        action_ref,
                        "benc-uk/workflow-dispatch"
                            | "aurelien-baudet/workflow-dispatch"
                            | "convictional/trigger-workflow-and-wait"
                    );
                let has_opaque_script_input = with_map.is_some_and(|w| {
                    map_get(w, "script").is_some_and(|v| !matches!(v, YamlValue::Null))
                });
                let is_opaque_script_or_delivery_action = is_docker_container_action
                    || matches!(
                        action_ref,
                        "actions/github-script"
                            | "octokit/request-action"
                            | "peter-evans/create-pull-request"
                            | "peaceiris/actions-gh-pages"
                            | "jamesives/github-pages-deploy-action"
                            | "actions/deploy-pages"
                            | "actions/upload-pages-artifact"
                            | "softprops/action-gh-release"
                            | "ncipollo/release-action"
                            | "firebaseextended/action-hosting-deploy"
                            | "cloudflare/wrangler-action"
                            | "amondnet/vercel-action"
                            | "nwtgck/actions-netlify"
                    )
                    || has_opaque_script_input
                    || action_segments_have_delivery_keyword;
                if is_dispatch_action
                    || is_opaque_script_or_delivery_action
                    || uses_lower.contains("action-gh-release")
                    || uses_lower.contains("upload-release-asset")
                    || uses_lower.contains("create-release")
                {
                    is_release_or_deploy = true;
                    if is_dispatch_action
                        && let Some(w) = with_map
                        && let Some(repo_ref) =
                            map_get(w, "repository").and_then(YamlValue::as_scalar_string)
                    {
                        let trimmed_repo = repo_ref.trim();
                        if let Some((_, name)) = trimmed_repo.split_once('/') {
                            if !name.is_empty() && !name.contains('$') {
                                downstream_refs.insert(name.to_string());
                            }
                        } else if !trimmed_repo.is_empty() && !trimmed_repo.contains('$') {
                            downstream_refs.insert(trimmed_repo.to_string());
                        }
                    }
                }

                // Artifact upload parity extraction (preserving step `if:` condition, P1-7,
                // and failing closed when `upload-artifact` omits a provable `with.path`, Round-6 P2-5).
                if uses_lower.contains("upload-artifact") {
                    let upload_cond = classify_artifact_upload_condition(step_if.as_deref());
                    let mut extracted = false;
                    if let Some(w) = with_map
                        && let Some(raw_paths) =
                            map_get(w, "path").and_then(YamlValue::as_scalar_string)
                    {
                        for line in raw_paths.lines() {
                            let trimmed = line.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            // Round-13 Spec P2-1: NEVER silently discard `!`-prefixed artifact
                            // exclusion lines — record them so the job fails closed (`Blocked`)!
                            if trimmed.starts_with('!') {
                                has_artifact_exclusions = true;
                                continue;
                            }
                            let normalized = normalize_uploaded_artifact_path(trimmed);
                            if !artifact_paths.contains(&normalized) {
                                artifact_paths.push(normalized.clone());
                            }
                            artifact_uploads.push(CiArtifactUploadInspection {
                                path: normalized,
                                condition: upload_cond.clone(),
                            });
                            extracted = true;
                        }
                    }
                    if !extracted {
                        return Err(CiWorkflowParseError::InvalidWorkflowStructure {
                            path: path.to_string(),
                            reason: format!(
                                "{step_ctx} 'upload-artifact' step must declare a non-empty scalar 'with.path'"
                            ),
                        });
                    }
                }
            }

            if let Some(run_cmd) = step_run {
                run_commands.push(run_cmd.clone());
                let sigs =
                    inspect_shell_script_capabilities_and_release_with_env_and_preceding_browsers(
                        &run_cmd,
                        &effective_step_env,
                        &job_playwright_browsers_installed,
                        is_provider_delivery_api_shell_command,
                    );
                inferred_capabilities.extend(sigs.inferred_capabilities);
                // Round-60 Spec P1-1 & Round-61 Spec P1-6/P2-3: Only effectively unconditional,
                // synchronous, fatal-on-error steps (`normalized_if.is_none() &&
                // !continue_on_error && !background`, including normalized `if: success()`) may
                // contribute preceding Playwright browser-install evidence to later steps!
                if step_is_effective_unconditional {
                    job_playwright_browsers_installed.extend(sigs.playwright_browsers_installed);
                }
                if sigs.is_release_or_deploy {
                    is_release_or_deploy = true;
                }
                if sigs.has_opaque_command {
                    has_opaque_command = true;
                }
                if sigs.uses_qemu_multi_arch {
                    uses_qemu_multi_arch = true;
                }
                extract_downstream_refs_from_str(&run_cmd, &mut downstream_refs);
            }

            // Also scan step env values for downstream repository dispatch targets (e.g. `nas-management`).
            if let Some(env_val) = map_get(step_map, "env") {
                extract_downstream_refs_from_yaml(env_val, &mut downstream_refs);
            }
        }
    }

    let mut secrets_referenced: BTreeSet<String> = workflow_env_secrets.clone();
    collect_secrets_from_yaml(&YamlValue::Map(job_map.to_vec()), &mut secrets_referenced);
    // Round-11 P2-3: Detect reusable-workflow `secrets: inherit` AND `secrets:` mapping entries!
    if let Some(job_secrets_val) = map_get(job_map, "secrets") {
        match job_secrets_val {
            YamlValue::Str(s) if s.trim().eq_ignore_ascii_case("inherit") => {
                secrets_referenced.insert("<inherited_secrets>".to_string());
            }
            YamlValue::Map(entries) => {
                for (k, _) in entries {
                    let trimmed = k.trim();
                    if !trimmed.is_empty() {
                        secrets_referenced.insert(trimmed.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    let external_secrets_referenced: BTreeSet<String> = secrets_referenced
        .iter()
        .filter(|s| s.as_str() != "GITHUB_TOKEN")
        .cloned()
        .collect();

    // P1-7: Only populate singular `inventory.checkout_target` when EVERY `actions/checkout` step
    // resolves to the exact same known `VerificationTarget`. If any checkout has an unrecognized
    // explicit `ref:` (`None`) or multiple checkouts disagree, leave `checkout_target` as `None`
    // so downstream parity checks fail closed!
    let checkout_target = if checkout_targets.is_empty()
        || checkout_targets.iter().any(Option::is_none)
    {
        None
    } else {
        let distinct: BTreeSet<VerificationTarget> =
            checkout_targets.iter().flatten().copied().collect();
        if distinct.len() == 1 {
            distinct.into_iter().next()
        } else {
            None
        }
    };

    let inspection = CiJobInspection {
        job_id: job_id.to_string(),
        display_name,
        runs_on_labels,
        target_os,
        target_arch,
        inferred_capabilities,
        steps,
        checkout_targets,
        uses_actions,
        run_commands,
        artifact_paths,
        artifact_uploads,
        environment,
        secrets_referenced,
        external_secrets_referenced,
        has_matrix,
        has_multi_variant_matrix,
        is_multi_os_matrix,
        is_release_or_deploy,
        has_opaque_command,
        uses_qemu_multi_arch,
        build_platforms: build_platforms.into_iter().collect(),
        downstream_references: downstream_refs.into_iter().collect(),
        timeout_minutes,
        container_image,
        services,
        has_artifact_download,
        has_artifact_exclusions,
        unproven_toolchain_pins,
        unsupported_checkout_options,
        unsupported_shells,
        unsupported_action_inputs,
    };

    Ok((inspection, checkout_target))
}

/// Enforce strict fail-closed `with:` input allowlists on ALL recognized GitHub Actions so any
/// unrecognized/unmodeled execution-affecting `with:` input (e.g. `docker/build-push-action`
/// `secrets:` / `ssh:` / `network:`, `actions/setup-node` `registry-url:`, etc.) AND mandatory
/// cache/upload failure checks (`actions/cache` `fail-on-cache-miss: true` or `lookup-only: true`,
/// `actions/upload-artifact` `if-no-files-found: error`) fail closed to `CiDisposition::Blocked`
/// (Round-20 Spec P1-5 & P1-6).
fn validate_recognized_action_with_inputs(
    uses_action_base: &str,
    with_map: Option<&[(String, YamlValue)]>,
    out: &mut Vec<String>,
) {
    let Some(entries) = with_map else {
        return;
    };
    let allowed: Option<&[&str]> = match uses_action_base {
        // Round-21 Spec P1-3: Exclude `github-server-url`, `ssh-*`, `clean`,
        // `sparse-checkout-cone-mode`, `set-safe-directory`, etc. so alternate hosts or unmodeled
        // checkout behaviors ALWAYS fail closed into `unsupported_action_inputs`!
        "actions/checkout" => Some(&[
            "ref",
            "repository",
            "path",
            "submodules",
            "sparse-checkout",
            "lfs",
            "fetch-depth",
            "fetch-tags",
            "token",
            "persist-credentials",
            "show-progress",
        ]),
        "docker/build-push-action" => Some(&[
            "context",
            "file",
            "target",
            "push",
            "load",
            "pull",
            "no-cache",
            "no-cache-filters",
            "tags",
            "platforms",
            "build-args",
            "build-contexts",
            "outputs",
            "cache-from",
            "cache-to",
            "labels",
            "github-token",
        ]),
        "actions/cache" | "actions/cache/restore" | "actions/cache/save" => Some(&[
            "path",
            "key",
            "restore-keys",
            "upload-chunk-size",
            "enablecrossosarchive",
            "save-always",
            "fail-on-cache-miss",
            "lookup-only",
        ]),
        "swatinem/rust-cache" => Some(&[
            "workspaces",
            "prefix-key",
            "shared-key",
            "key",
            "cache-on-failure",
            "cache-all-crates",
            "cache-directories",
            "cache-targets",
            "cache-provider",
            "save-if",
            "lookup-only",
        ]),
        "actions/upload-artifact" => Some(&[
            "name",
            "path",
            "if-no-files-found",
            "retention-days",
            "compression-level",
            "overwrite",
            "include-hidden-files",
        ]),
        "actions/setup-node" => Some(&[
            "node-version",
            "node-version-file",
            "cache",
            "cache-dependency-path",
            "token",
            "check-latest",
            "architecture",
            "mirror",
        ]),
        "actions/setup-python" => Some(&[
            "python-version",
            "python-version-file",
            "cache",
            "cache-dependency-path",
            "token",
            "architecture",
            "freethreaded",
            "allow-prereleases",
            "check-latest",
        ]),
        "dtolnay/rust-toolchain" | "actions-rs/toolchain" => Some(&[
            "toolchain",
            "targets",
            "target",
            "components",
            "profile",
            "architecture",
        ]),
        "actions/setup-go" => Some(&[
            "go-version",
            "go-version-file",
            "cache",
            "cache-dependency-path",
            "token",
            "architecture",
            "check-latest",
            "stable",
        ]),
        "actions/setup-java" => Some(&[
            "java-version",
            "java-version-file",
            "distribution",
            "java-package",
            "jdkfile",
            "architecture",
            "cache",
            "cache-dependency-path",
            "check-latest",
            "token",
        ]),
        // Round-21 Spec P1-4: Block `bundler-cache: true` (executes `bundle install`!) and remove
        // `working-directory` (non-root Gemfile/.ruby-version resolution)!
        "ruby/setup-ruby" => Some(&[
            "ruby-version",
            "bundler",
            "bundler-cache",
            "rubygems",
            "cache-version",
            "architecture",
        ]),
        // Round-26 Spec P2-3: Block non-default `docker/setup-buildx-action` and
        // `docker/setup-qemu-action` inputs (`version`, `driver`, `driver-opts`, `buildkitd-flags`,
        // `endpoint`, `config`, `config-inline`, `platforms`, `image`) fail-closed via
        // `unsupported_action_inputs` (bare `docker/setup-buildx-action@v3` without `with:` passes).
        "docker/setup-buildx-action" => Some(&[]),
        "docker/setup-qemu-action" => Some(&[]),
        "docker/metadata-action" => Some(&[
            "context",
            "images",
            "tags",
            "flavor",
            "labels",
            "annotations",
            "sep-tags",
            "sep-labels",
            "sep-annotations",
            "github-token",
        ]),
        _ => None,
    };

    let Some(allowlist) = allowed else {
        return;
    };

    for (raw_key, raw_val) in entries {
        if matches!(raw_val, YamlValue::Null) {
            continue;
        }
        let key = raw_key.as_str();
        if !allowlist.contains(&key) {
            let entry = format!("{uses_action_base}:with.{key}");
            if !out.contains(&entry) {
                out.push(entry);
            }
            continue;
        }
        // Round-22 Spec P2-5 & Round-41 Spec P2-2: Reject ANY non-scalar YAML shape (both
        // mappings and sequences such as `cache-from: [type=gha]`) on ANY recognized action input!
        if matches!(raw_val, YamlValue::Map(_) | YamlValue::Seq(_)) {
            let shape = if matches!(raw_val, YamlValue::Map(_)) {
                "<mapping>"
            } else {
                "<sequence>"
            };
            let entry = format!("{uses_action_base}:with.{key}={shape}");
            if !out.contains(&entry) {
                out.push(entry);
            }
            continue;
        }
        // Round-20 Spec P1-6: Block execution-affecting cache failure/lookup-only semantics!
        if matches!(
            uses_action_base,
            "actions/cache" | "actions/cache/restore" | "actions/cache/save" | "swatinem/rust-cache"
        ) && matches!(key, "fail-on-cache-miss" | "lookup-only")
            && let Some(val) = raw_val
                .as_scalar_string()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("false"))
        {
            let entry = format!("{uses_action_base}:with.{key}={val}");
            if !out.contains(&entry) {
                out.push(entry);
            }
        }
        // Round-21 Spec P1-4: Block `ruby/setup-ruby` `bundler-cache` whenever non-literally-false
        // (since `bundler-cache: true` executes `bundle install` as an implicit side effect!).
        if uses_action_base == "ruby/setup-ruby" && key == "bundler-cache" {
            let is_explicit_false = raw_val
                .as_scalar_string()
                .is_some_and(|s| s.trim().is_empty() || s.trim().eq_ignore_ascii_case("false"));
            if !is_explicit_false {
                let val_label = raw_val
                    .as_scalar_string()
                    .map(|s| s.trim().to_string())
                    .unwrap_or_else(|| "<non-scalar>".to_string());
                let entry = format!("ruby/setup-ruby:with.bundler-cache={val_label}");
                if !out.contains(&entry) {
                    out.push(entry);
                }
            }
        }
        // Block `actions/upload-artifact` `if-no-files-found: error` (which turns missing artifacts
        // into a failing job check that TSF's best-effort `artifacts_on_failure` does not enforce!).
        if uses_action_base == "actions/upload-artifact"
            && key == "if-no-files-found"
            && let Some(val) = raw_val
                .as_scalar_string()
                .map(|s| s.trim().to_string())
                .filter(|s| s.eq_ignore_ascii_case("error") || s.contains("${{"))
        {
            let entry = format!("{uses_action_base}:with.if-no-files-found={val}");
            if !out.contains(&entry) {
                out.push(entry);
            }
        }
    }
}

/// Detect unmodeled runtime-variant `with:` inputs on toolchain setup actions
/// (e.g. `freethreaded: true`, `architecture: x86`, `allow-prereleases: true`, `distribution`,
/// `mirror`, `check-latest: true`) and route them to `unproven_toolchain_pins` (`Blocked`)
/// (Round-18 Spec P1-8).
fn record_unmodeled_toolchain_variant_inputs(
    action_label: &str,
    with_map: Option<&[(String, YamlValue)]>,
    non_empty_variant_keys: &[&str],
    non_false_bool_variant_keys: &[&str],
    out: &mut Vec<String>,
) {
    let Some(map) = with_map else {
        return;
    };
    for (k, v) in map {
        let key_lower = k.trim().to_ascii_lowercase();
        let Some(val_str) = v.as_scalar_string() else {
            continue;
        };
        let trimmed = val_str.trim();
        if trimmed.is_empty() {
            continue;
        }
        if non_empty_variant_keys.contains(&key_lower.as_str())
            || (non_false_bool_variant_keys.contains(&key_lower.as_str())
                && !trimmed.eq_ignore_ascii_case("false"))
        {
            out.push(format!("{action_label}:{key_lower}={trimmed}"));
        }
    }
}

/// Strict allowlist numeric version parser (`^\d+(\.\d+){0,2}(\.x|\.\*)?$`, with optional leading
/// `v` when `allow_leading_v` is `true`) executed BEFORE any capability slug normalization
/// (Round-17 Spec P1-5).
///
/// Rejects comparison/range/symbolic selectors (`<3.13`, `>=3.10`, `~3.11`, `^3.11`,
/// `3.10 - 3.12`, `pypy-3.10`, `lts/iron`) so they ALWAYS classify into `unproven_toolchain_pins`
/// (`Blocked`) instead of stripping operators into fake pinned capabilities!
fn parse_strict_numeric_toolchain_version(raw: &str, allow_leading_v: bool) -> Option<Vec<&str>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_v = if allow_leading_v {
        trimmed.strip_prefix('v').unwrap_or(trimmed)
    } else {
        trimmed
    };
    let (without_wildcard, had_wildcard) = if let Some(s) = without_v.strip_suffix(".x") {
        (s, true)
    } else if let Some(s) = without_v.strip_suffix(".*") {
        (s, true)
    } else {
        (without_v, false)
    };
    if without_wildcard.is_empty() {
        return None;
    }
    let segs: Vec<&str> = without_wildcard.split('.').collect();
    let max_segs = if had_wildcard { 2 } else { 3 };
    if segs.is_empty() || segs.len() > max_segs {
        return None;
    }
    if segs
        .iter()
        .all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
    {
        Some(segs)
    } else {
        None
    }
}

/// Normalize a toolchain version or target identifier into a valid `RunnerCapability` slug
/// (`[a-z0-9_-]`, ZERO periods — e.g. `"3.13"` -> `"3-13"`, `"1.80.0"` -> `"1-80-0"`) so every
/// generated capability parses cleanly via `RunnerCapability::new` and `HostConfig` TOML
/// (Round-14 Spec P2-1).
fn normalize_capability_version_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.trim().chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() || lower == '_' {
            out.push(lower);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

fn classify_runs_on_labels(
    labels: &[String],
    os_set: &mut BTreeSet<String>,
    arch_set: &mut BTreeSet<String>,
) {
    // Round-6 P1-6: If ANY label STILL contains an unresolved GitHub Actions expression
    // (`${{` / `}}`) after matrix expansion (e.g. `ubuntu-${{ matrix['image'] }}` with dynamic or
    // missing matrix dimension), NEVER guess OS or default x86_64 architecture — fail closed!
    if labels
        .iter()
        .any(|raw| raw.contains("${{") || raw.contains("}}"))
    {
        os_set.insert("unknown".to_string());
        arch_set.insert("unknown".to_string());
        return;
    }

    // P1-7 & Round-23 Spec P1-7: Scan ALL labels for explicit architecture markers and an explicit
    // GitHub-hosted macOS runner arch map FIRST so `[self-hosted, linux, ARM64]` resolves cleanly,
    // GitHub Intel macOS labels (`macos-15-large`, `macos-latest-large`, `macos-15-intel`,
    // `macos-13*`, `macos-12*`) resolve to `x86_64`, and unfamiliar `macos-*` labels remain
    // `unknown` rather than blindly defaulting to `arm64`!
    let mut saw_arm = false;
    let mut saw_x64 = false;
    let mut saw_self_hosted = false;
    let mut saw_hosted_intel_macos = false;
    let mut saw_hosted_arm64_macos = false;

    for raw in labels {
        let lower = raw.trim().to_ascii_lowercase();
        if lower == "self-hosted" {
            saw_self_hosted = true;
            continue;
        }
        if lower == "arm64"
            || lower == "aarch64"
            || lower.contains("arm64")
            || lower.contains("aarch64")
            || lower.ends_with("-arm")
            || lower.contains("-m1")
            || lower.contains("-m2")
            || lower.contains("-m3")
            || lower.contains("-m4")
        {
            saw_arm = true;
        }
        if lower == "x86_64"
            || lower == "amd64"
            || lower == "x64"
            || lower.contains("x86_64")
            || lower.contains("amd64")
            || lower.contains("-x64")
            || lower.contains("intel")
        {
            saw_x64 = true;
        }

        if lower.starts_with("ubuntu") || lower.contains("linux") {
            os_set.insert("linux".to_string());
        } else if lower.starts_with("macos") || lower.contains("xcode") || lower.contains("darwin")
        {
            os_set.insert("macos".to_string());
            // Round-23 Spec P1-7 & Round-24 Spec P1-8: Explicit GitHub-hosted macOS runner arch
            // map (`macos-13-xlarge` is Apple Silicon `arm64`; `macos-14-large` and `macos-15-large`
            // are Intel `x86_64`).
            if matches!(
                lower.as_str(),
                "macos-12"
                    | "macos-12-large"
                    | "macos-13"
                    | "macos-13-large"
                    | "macos-14-large"
                    | "macos-15-intel"
                    | "macos-15-large"
                    | "macos-latest-large"
            ) {
                saw_hosted_intel_macos = true;
            } else if matches!(
                lower.as_str(),
                "macos-13-xlarge"
                    | "macos-14"
                    | "macos-14-xlarge"
                    | "macos-15"
                    | "macos-15-xlarge"
                    | "macos-26"
                    | "macos-26-xlarge"
                    | "macos-latest"
                    | "macos-latest-xlarge"
            ) {
                saw_hosted_arm64_macos = true;
            }
        } else if lower.starts_with("windows") {
            os_set.insert("windows".to_string());
        }
    }

    if saw_arm {
        arch_set.insert("arm64".to_string());
    }
    if saw_x64 {
        arch_set.insert("x86_64".to_string());
    }

    // Apply GitHub-hosted OS/runner defaults ONLY when not `self-hosted` (Round-7 P2-3 & Round-23
    // Spec P1-7: unfamiliar `macos-*` labels and `[self-hosted, macOS]` without explicit arch stay
    // `unknown`!).
    if !saw_self_hosted {
        if saw_hosted_arm64_macos {
            arch_set.insert("arm64".to_string());
        }
        if saw_hosted_intel_macos {
            arch_set.insert("x86_64".to_string());
        }
        if arch_set.is_empty() && (os_set.contains("linux") || os_set.contains("windows")) {
            arch_set.insert("x86_64".to_string());
        }
    }
}

/// Normalize a GitHub/Forgejo Actions `actions/checkout` `with.ref` expression into the
/// provider-agnostic [`CheckoutRefSpec`] enum (Round-13 Standards P2-3, Round-24 Spec P1-5).
///
/// Recognizes ONLY exact immutable GitHub/Forgejo Actions expressions:
/// `${{ github.event.pull_request.head.sha }}` -> `PullRequestHead` (branch-name expressions like
/// `github.head_ref` / `github.event.pull_request.head.ref` fail closed as `UnsupportedExpression`
/// because fork PR branch names do not unambiguously resolve on the base repo),
/// `${{ github.base_ref }}`, `${{ github.event.pull_request.base.ref }}`,
/// `${{ github.event.pull_request.base.sha }}`, `${{ github.event.repository.default_branch }}`,
/// and on non-PR workflows `${{ github.ref }}`, `${{ github.ref_name }}`, `${{ github.sha }}`.
fn parse_github_checkout_ref_spec(ref_val: Option<&str>, has_pr_trigger: bool) -> CheckoutRefSpec {
    let Some(raw_ref) = ref_val.map(str::trim).filter(|s| !s.is_empty()) else {
        return CheckoutRefSpec::Default;
    };
    if let Some(inner) = raw_ref
        .strip_prefix("${{")
        .and_then(|s| s.strip_suffix("}}"))
    {
        let expr = inner
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase();
        return match expr.as_str() {
            "github.event.pull_request.head.sha" => CheckoutRefSpec::PullRequestHead,
            "github.base_ref"
            | "github.event.pull_request.base.ref"
            | "github.event.pull_request.base.sha" => CheckoutRefSpec::BaseBranch,
            // Round-18 Standards P1-1: Keep `github.event.repository.default_branch` distinct from
            // `BaseBranch` so `tsf-policy` checks it against the independently inspected
            // `repo_default_branch` instead of blindly crediting `[git] base_branch = "develop"`!
            "github.event.repository.default_branch" => CheckoutRefSpec::RepositoryDefaultBranch,
            "github.ref" | "github.ref_name" | "github.sha" if !has_pr_trigger => {
                CheckoutRefSpec::BaseBranch
            }
            _ => CheckoutRefSpec::UnsupportedExpression,
        };
    }
    if raw_ref.contains("${{") {
        return CheckoutRefSpec::UnsupportedExpression;
    }
    CheckoutRefSpec::ExplicitRef {
        reference: raw_ref.to_string(),
    }
}

fn normalize_uploaded_artifact_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_start_matches("./");
    if let Some(stripped) = trimmed.strip_suffix('/') {
        format!("{stripped}/**")
    } else {
        trimmed.to_string()
    }
}

fn extract_downstream_refs_from_yaml(val: &YamlValue, out: &mut BTreeSet<String>) {
    match val {
        YamlValue::Str(s) => extract_downstream_refs_from_str(s, out),
        YamlValue::Seq(items) => {
            for item in items {
                extract_downstream_refs_from_yaml(item, out);
            }
        }
        YamlValue::Map(entries) => {
            for (_, v) in entries {
                extract_downstream_refs_from_yaml(v, out);
            }
        }
        _ => {}
    }
}

fn extract_downstream_refs_from_str(text: &str, out: &mut BTreeSet<String>) {
    // Pattern 1: GitHub Actions expression `format('{0}/<repo-name>', ...)`
    let mut rest = text;
    while let Some(idx) = rest.find("{0}/") {
        let after = &rest[idx + 4..];
        let repo_name: String = after
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect();
        if !repo_name.is_empty() {
            out.insert(repo_name);
        }
        rest = after;
    }

    // Pattern 2: `api.github.com/repos/<owner>/<repo>/actions/workflows/`
    let mut rest2 = text;
    while let Some(idx) = rest2.find("api.github.com/repos/") {
        let after = &rest2[idx + "api.github.com/repos/".len()..];
        let segs: Vec<&str> = after.split('/').take(2).collect();
        if segs.len() == 2
            && !segs[0].contains('$')
            && !segs[1].contains('$')
            && !segs[1].is_empty()
        {
            out.insert(segs[1].to_string());
        }
        rest2 = after;
    }
}

fn collect_secrets_from_yaml(val: &YamlValue, out: &mut BTreeSet<String>) {
    match val {
        YamlValue::Str(s) => {
            // Case-insensitive search for GitHub Actions `secrets.` and `secrets[...]` contexts
            // (preserving original secret name case for ASCII slices, Round-10 P2-5).
            let bytes = s.as_bytes();
            let prefix_len = b"secrets".len();
            let mut pos = 0usize;
            while pos + prefix_len < bytes.len() {
                if bytes[pos..pos + prefix_len].eq_ignore_ascii_case(b"secrets") {
                    // Avoid matching inside a longer identifier like `my_secrets.foo`.
                    let prev_is_ident = pos > 0
                        && (bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
                    if !prev_is_ident {
                        let sep = bytes[pos + prefix_len];
                        if sep == b'.' {
                            let after = &s[pos + prefix_len + 1..];
                            let name: String = after
                                .chars()
                                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                                .collect();
                            if !name.is_empty() {
                                out.insert(name);
                            }
                        } else if sep == b'[' {
                            let after = &s[pos + prefix_len + 1..];
                            if let Some(close_idx) = after.find(']') {
                                let inner = after[..close_idx].trim();
                                let quoted_name = inner
                                    .strip_prefix('\'')
                                    .and_then(|v| v.strip_suffix('\''))
                                    .or_else(|| {
                                        inner.strip_prefix('"').and_then(|v| v.strip_suffix('"'))
                                    })
                                    .map(str::trim)
                                    .filter(|v| {
                                        !v.is_empty()
                                            && v.chars()
                                                .all(|c| c.is_ascii_alphanumeric() || c == '_')
                                    });
                                if let Some(name) = quoted_name {
                                    out.insert(name.to_string());
                                } else {
                                    out.insert("<dynamic_secret_reference>".to_string());
                                }
                            } else {
                                out.insert("<dynamic_secret_reference>".to_string());
                            }
                        }
                    }
                }
                pos += 1;
            }
            // 3. Round-11 P2-3: Detect whole-context bare `secrets` identifier inside `${{ ... }}`
            //    expressions (e.g. `${{ toJSON(secrets) }}`, `${{ secrets }}`) so passing the
            //    entire secrets object ALWAYS triggers external-secret retention!
            let mut expr_rest = s.as_str();
            while let Some(open) = expr_rest.find("${{") {
                let after_open = &expr_rest[open + 3..];
                let Some(close) = after_open.find("}}") else {
                    break;
                };
                let expr = &after_open[..close];
                if expr_contains_bare_secrets_context(expr) {
                    out.insert("<whole_secrets_context>".to_string());
                }
                expr_rest = &after_open[close + 2..];
            }
        }
        YamlValue::Seq(items) => {
            for item in items {
                collect_secrets_from_yaml(item, out);
            }
        }
        YamlValue::Map(entries) => {
            for (_, v) in entries {
                collect_secrets_from_yaml(v, out);
            }
        }
        _ => {}
    }
}

fn expr_contains_bare_secrets_context(expr: &str) -> bool {
    let bytes = expr.as_bytes();
    let needle_len = b"secrets".len();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if b == b'\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
            i += 1;
            continue;
        }
        if i + needle_len <= bytes.len()
            && bytes[i..i + needle_len].eq_ignore_ascii_case(b"secrets")
        {
            let prev_is_ident = i > 0
                && (bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'.');
            let next_byte = bytes.get(i + needle_len).copied();
            let next_is_ident_or_access = next_byte.is_some_and(|nb| {
                nb.is_ascii_alphanumeric() || nb == b'_' || nb == b'.' || nb == b'['
            });
            if !prev_is_ident && !next_is_ident_or_access {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Returns `true` for ANY non-literally-false `push:` value on `docker/build-push-action`
/// (including conditional expressions like `${{ github.event_name != 'pull_request' }}`) (P1-9).
fn is_potentially_publishing_yaml(val: &YamlValue) -> bool {
    match val {
        YamlValue::Bool(false) | YamlValue::Null => false,
        YamlValue::Int(0) => false,
        YamlValue::Str(s) => {
            let trimmed = s.trim();
            !(trimmed.is_empty()
                || trimmed.eq_ignore_ascii_case("false")
                || trimmed == "0"
                || trimmed.eq_ignore_ascii_case("no")
                || trimmed.eq_ignore_ascii_case("off"))
        }
        _ => true,
    }
}

/// Inspect `docker/build-push-action` `with.outputs` / `with.cache-to` (scalar or sequence) for
/// registry export (`type=registry` or `push=true`), unresolved dynamic expressions (`${{ ... }}`),
/// OR unexpected non-scalar/mapping YAML shapes (`YamlValue::Map` fails closed conservatively!)
/// so dynamic/malformed publishing specs ALWAYS retain the workflow (Round-4 P1-4, Round-21 Spec
/// P1-7, Round-22 Spec P2-5).
fn yaml_value_contains_registry_output(val: &YamlValue) -> bool {
    match val {
        YamlValue::Str(s) => tsf_policy::ci_migration::docker_exporter_spec_may_push(s),
        YamlValue::Seq(items) => items.iter().any(yaml_value_contains_registry_output),
        YamlValue::Map(_) => true,
        _ => false,
    }
}

/// Round-38 Spec P1-4: Inspect `docker/build-push-action` `with.cache-to` via the shared
/// fail-closed `docker_cache_to_spec_may_push` classifier (retaining bare registry shorthand
/// `org/app:cache`, `type=registry`, `type=gha`, `type=s3`, `type=azblob`, `${{ ... }}`, or maps).
fn yaml_value_contains_external_cache_to(val: &YamlValue) -> bool {
    match val {
        YamlValue::Str(s) => tsf_policy::ci_migration::docker_cache_to_spec_may_push(s),
        YamlValue::Seq(items) => items.iter().any(yaml_value_contains_external_cache_to),
        YamlValue::Map(_) => true,
        _ => false,
    }
}

/// Extract custom matrix dimension names referenced via `${{ matrix.<dim> }}` OR bracket syntax
/// `${{ matrix['<dim>'] }}` / `${{ matrix["<dim>"] }}` inside `runs-on` labels (Round-4 P2-5, Round-6 P1-6).
fn extract_matrix_dims_from_runs_on(labels: &[String]) -> BTreeSet<String> {
    let mut dims = BTreeSet::new();
    for label in labels {
        let mut rest = label.as_str();
        while let Some(open) = rest.find("${{") {
            let after_open = &rest[open + 3..];
            let Some(close) = after_open.find("}}") else {
                break;
            };
            if let Some(dim) = extract_matrix_dim_name(&after_open[..close]) {
                dims.insert(dim.to_string());
            }
            rest = &after_open[close + 2..];
        }
        // Fallback scan for any nested `matrix.<dim>` references inside compound expressions.
        let mut rest2 = label.as_str();
        while let Some(idx) = rest2.find("matrix.") {
            let after = &rest2[idx + "matrix.".len()..];
            let dim: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .collect();
            if !dim.is_empty() {
                dims.insert(dim);
            }
            rest2 = after;
        }
    }
    dims
}

fn map_get<'a>(entries: &'a [(String, YamlValue)], key: &str) -> Option<&'a YamlValue> {
    entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

// ============================================================================
// Strict Fail-Closed YAML 1.2 Parser (Zero External Dependencies)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum YamlValue {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Seq(Vec<YamlValue>),
    Map(Vec<(String, YamlValue)>),
}

impl YamlValue {
    fn as_map(&self) -> Option<&[(String, YamlValue)]> {
        match self {
            Self::Map(m) => Some(m),
            _ => None,
        }
    }

    fn as_seq(&self) -> Option<&[YamlValue]> {
        match self {
            Self::Seq(s) => Some(s),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_scalar_string(&self) -> Option<String> {
        match self {
            Self::Str(s) => Some(s.clone()),
            Self::Int(n) => Some(n.to_string()),
            Self::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }
}

struct RawLine<'a> {
    line_no: usize,
    raw: &'a str,
}

struct StrictYamlParser<'a> {
    path: &'a str,
    lines: Vec<RawLine<'a>>,
    pos: usize,
}

fn parse_strict_yaml_document(path: &str, text: &str) -> Result<YamlValue, CiWorkflowParseError> {
    let normalized = text.replace("\r\n", "\n");
    let lines: Vec<RawLine<'_>> = normalized
        .split('\n')
        .enumerate()
        .map(|(idx, raw)| RawLine {
            line_no: idx + 1,
            raw,
        })
        .collect();

    let mut parser = StrictYamlParser {
        path,
        lines,
        pos: 0,
    };

    parser.skip_blank_and_comments()?;
    if parser.pos < parser.lines.len() {
        let first = parser.lines[parser.pos].raw.trim();
        if first == "---" {
            parser.pos += 1;
            parser.skip_blank_and_comments()?;
        }
    }
    if parser.pos >= parser.lines.len() {
        return Err(CiWorkflowParseError::MalformedYaml {
            path: path.to_string(),
            line: 1,
            reason: "empty YAML document".into(),
        });
    }

    let (indent, _) = parser.peek_indent_and_content()?;
    let value = parser.parse_block_node(indent)?;
    parser.skip_blank_and_comments()?;
    if parser.pos < parser.lines.len() {
        let remaining = parser.lines[parser.pos].raw.trim();
        if remaining == "..." {
            parser.pos += 1;
            parser.skip_blank_and_comments()?;
        }
    }
    if parser.pos < parser.lines.len() {
        let line_no = parser.lines[parser.pos].line_no;
        return Err(CiWorkflowParseError::MalformedYaml {
            path: path.to_string(),
            line: line_no,
            reason: "unexpected trailing content or multiple YAML documents".into(),
        });
    }
    Ok(value)
}

impl<'a> StrictYamlParser<'a> {
    fn skip_blank_and_comments(&mut self) -> Result<(), CiWorkflowParseError> {
        while self.pos < self.lines.len() {
            let line = &self.lines[self.pos];
            let trimmed = line.raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                // Still reject leading tabs on comment lines with mixed indentation? No, only
                // reject tabs when used for YAML indentation before tokens.
                self.pos += 1;
            } else {
                break;
            }
        }
        Ok(())
    }

    fn count_indent(&self, raw: &str, line_no: usize) -> Result<usize, CiWorkflowParseError> {
        let mut count = 0usize;
        for ch in raw.chars() {
            match ch {
                ' ' => count += 1,
                '\t' => {
                    return Err(CiWorkflowParseError::TabInIndentation {
                        path: self.path.to_string(),
                        line: line_no,
                    });
                }
                _ => break,
            }
        }
        Ok(count)
    }

    fn peek_indent_and_content(&self) -> Result<(usize, &'a str), CiWorkflowParseError> {
        let line = &self.lines[self.pos];
        let indent = self.count_indent(line.raw, line.line_no)?;
        let content = &line.raw[indent..];
        Ok((indent, content))
    }

    fn parse_block_node(&mut self, min_indent: usize) -> Result<YamlValue, CiWorkflowParseError> {
        self.skip_blank_and_comments()?;
        if self.pos >= self.lines.len() {
            return Ok(YamlValue::Null);
        }
        let line_no = self.lines[self.pos].line_no;
        let (indent, content) = self.peek_indent_and_content()?;
        if indent < min_indent {
            return Ok(YamlValue::Null);
        }
        if content == "---" || content.starts_with("--- ") {
            return Err(CiWorkflowParseError::MalformedYaml {
                path: self.path.to_string(),
                line: line_no,
                reason: "multiple YAML documents are not supported".into(),
            });
        }
        if is_seq_item_prefix(content) {
            self.parse_block_sequence(indent)
        } else if content.starts_with('[') || content.starts_with('{') {
            self.parse_flow_from_current_line(indent)
        } else if find_mapping_colon(content, self.path, line_no)?.is_some() {
            self.parse_block_mapping(indent, None)
        } else {
            let trimmed = strip_inline_comment(content, self.path, line_no)?;
            self.pos += 1;
            parse_scalar_token(trimmed, self.path, line_no)
        }
    }

    fn parse_block_sequence(&mut self, seq_indent: usize) -> Result<YamlValue, CiWorkflowParseError> {
        let mut items: Vec<YamlValue> = Vec::new();
        loop {
            self.skip_blank_and_comments()?;
            if self.pos >= self.lines.len() {
                break;
            }
            let line_no = self.lines[self.pos].line_no;
            let (indent, content) = self.peek_indent_and_content()?;
            if indent < seq_indent {
                break;
            }
            if indent > seq_indent {
                return Err(CiWorkflowParseError::MalformedYaml {
                    path: self.path.to_string(),
                    line: line_no,
                    reason: format!(
                        "unexpected indentation {indent} inside sequence at column {seq_indent}"
                    ),
                });
            }
            if !is_seq_item_prefix(content) {
                break;
            }

            let after_dash = &content[1..];
            let spaces_after = after_dash.chars().take_while(|&c| c == ' ').count();
            if after_dash.starts_with('\t') {
                return Err(CiWorkflowParseError::TabInIndentation {
                    path: self.path.to_string(),
                    line: line_no,
                });
            }
            let rest = &after_dash[spaces_after..];
            let rest_no_comment = strip_inline_comment(rest, self.path, line_no)?;

            if rest_no_comment.is_empty() {
                self.pos += 1;
                self.skip_blank_and_comments()?;
                if self.pos >= self.lines.len() {
                    items.push(YamlValue::Null);
                } else {
                    let (next_indent, _) = self.peek_indent_and_content()?;
                    if next_indent <= seq_indent {
                        items.push(YamlValue::Null);
                    } else {
                        items.push(self.parse_block_node(next_indent)?);
                    }
                }
            } else {
                let item_col = seq_indent + 1 + spaces_after;
                check_forbidden_prefix(rest_no_comment, self.path, line_no)?;
                if is_block_scalar_header(rest_no_comment) {
                    let scalar = self.parse_block_scalar(seq_indent, rest_no_comment, line_no)?;
                    items.push(YamlValue::Str(scalar));
                } else if rest_no_comment.starts_with('[') || rest_no_comment.starts_with('{') {
                    let val = self.parse_flow_inline_starting_at(rest, line_no)?;
                    items.push(val);
                } else if is_seq_item_prefix(rest_no_comment) {
                    return Err(CiWorkflowParseError::MalformedYaml {
                        path: self.path.to_string(),
                        line: line_no,
                        reason: "compact nested inline sequence '- -' is not supported".into(),
                    });
                } else if let Some(colon_idx) = find_mapping_colon(rest, self.path, line_no)? {
                    let first_key_raw = rest[..colon_idx].trim();
                    let first_val_raw = rest[colon_idx + 1..].trim();
                    self.pos += 1;
                    let map = self.parse_block_mapping(
                        item_col,
                        Some((first_key_raw, first_val_raw, line_no)),
                    )?;
                    items.push(map);
                } else {
                    self.pos += 1;
                    items.push(parse_scalar_token(rest_no_comment, self.path, line_no)?);
                }
            }
        }
        Ok(YamlValue::Seq(items))
    }

    fn parse_block_mapping(
        &mut self,
        map_indent: usize,
        initial_entry: Option<(&'a str, &'a str, usize)>,
    ) -> Result<YamlValue, CiWorkflowParseError> {
        let mut entries: Vec<(String, YamlValue)> = Vec::new();
        let mut seen_keys: BTreeSet<String> = BTreeSet::new();

        if let Some((key_raw, val_raw, line_no)) = initial_entry {
            let key = parse_mapping_key(key_raw, self.path, line_no)?;
            if !seen_keys.insert(key.clone()) {
                return Err(CiWorkflowParseError::DuplicateMappingKey {
                    path: self.path.to_string(),
                    line: line_no,
                    key,
                });
            }
            let val = self.parse_mapping_value(map_indent, val_raw, line_no)?;
            entries.push((key, val));
        }

        loop {
            self.skip_blank_and_comments()?;
            if self.pos >= self.lines.len() {
                break;
            }
            let line_no = self.lines[self.pos].line_no;
            let (indent, content) = self.peek_indent_and_content()?;
            if indent < map_indent {
                break;
            }
            if indent > map_indent {
                return Err(CiWorkflowParseError::MalformedYaml {
                    path: self.path.to_string(),
                    line: line_no,
                    reason: format!(
                        "unexpected indentation {indent} inside mapping at column {map_indent}"
                    ),
                });
            }
            if content == "---" || content == "..." {
                break;
            }
            if is_seq_item_prefix(content) {
                break;
            }
            let Some(colon_idx) = find_mapping_colon(content, self.path, line_no)? else {
                return Err(CiWorkflowParseError::MalformedYaml {
                    path: self.path.to_string(),
                    line: line_no,
                    reason: format!("expected 'key: value' mapping entry at indent {map_indent}"),
                });
            };
            let key_raw = content[..colon_idx].trim();
            let val_raw = content[colon_idx + 1..].trim();
            self.pos += 1;

            let key = parse_mapping_key(key_raw, self.path, line_no)?;
            if !seen_keys.insert(key.clone()) {
                return Err(CiWorkflowParseError::DuplicateMappingKey {
                    path: self.path.to_string(),
                    line: line_no,
                    key,
                });
            }
            let val = self.parse_mapping_value(map_indent, val_raw, line_no)?;
            entries.push((key, val));
        }

        Ok(YamlValue::Map(entries))
    }

    fn parse_mapping_value(
        &mut self,
        parent_indent: usize,
        val_raw: &'a str,
        line_no: usize,
    ) -> Result<YamlValue, CiWorkflowParseError> {
        let stripped = strip_inline_comment(val_raw, self.path, line_no)?;
        if stripped.is_empty() {
            self.skip_blank_and_comments()?;
            if self.pos >= self.lines.len() {
                return Ok(YamlValue::Null);
            }
            let (next_indent, next_content) = self.peek_indent_and_content()?;
            if next_indent > parent_indent {
                return self.parse_block_node(next_indent);
            }
            // YAML allows a block sequence directly under a mapping key at the SAME indent.
            if next_indent == parent_indent && is_seq_item_prefix(next_content) {
                return self.parse_block_sequence(next_indent);
            }
            return Ok(YamlValue::Null);
        }

        check_forbidden_prefix(stripped, self.path, line_no)?;

        if is_block_scalar_header(stripped) {
            // Note: `self.pos` is already past the header line; rewind 1 for `parse_block_scalar`
            // or pass already-advanced position directly.
            let scalar = self.parse_block_scalar_after_header(parent_indent, stripped, line_no)?;
            return Ok(YamlValue::Str(scalar));
        }

        if stripped.starts_with('[') || stripped.starts_with('{') {
            return self.parse_flow_after_header_consumed(val_raw, line_no);
        }

        parse_scalar_token(stripped, self.path, line_no)
    }

    fn parse_block_scalar(
        &mut self,
        parent_indent: usize,
        header: &str,
        header_line_no: usize,
    ) -> Result<String, CiWorkflowParseError> {
        self.pos += 1;
        self.parse_block_scalar_after_header(parent_indent, header, header_line_no)
    }

    fn parse_block_scalar_after_header(
        &mut self,
        parent_indent: usize,
        header: &str,
        header_line_no: usize,
    ) -> Result<String, CiWorkflowParseError> {
        let mut chars = header.chars();
        let style = chars.next().ok_or_else(|| CiWorkflowParseError::MalformedYaml {
            path: self.path.to_string(),
            line: header_line_no,
            reason: "empty block scalar header".into(),
        })?;
        let mut chomp = ' '; // default clip
        let mut explicit_indent: Option<usize> = None;
        for ch in chars {
            match ch {
                '-' | '+' if chomp == ' ' => chomp = ch,
                '1'..='9' if explicit_indent.is_none() => {
                    explicit_indent = Some((ch as u8 - b'0') as usize);
                }
                _ => {
                    return Err(CiWorkflowParseError::MalformedYaml {
                        path: self.path.to_string(),
                        line: header_line_no,
                        reason: format!("invalid block scalar header '{header}'"),
                    });
                }
            }
        }

        let mut block_indent: Option<usize> = explicit_indent.map(|d| parent_indent + d);
        let mut collected: Vec<String> = Vec::new();

        while self.pos < self.lines.len() {
            let raw = self.lines[self.pos].raw;
            if raw.trim().is_empty() {
                collected.push(String::new());
                self.pos += 1;
                continue;
            }
            let leading_spaces = raw.chars().take_while(|&c| c == ' ').count();
            if let Some(bi) = block_indent {
                if leading_spaces < bi {
                    break;
                }
                collected.push(raw[bi..].to_string());
                self.pos += 1;
            } else {
                if leading_spaces <= parent_indent {
                    break;
                }
                block_indent = Some(leading_spaces);
                collected.push(raw[leading_spaces..].to_string());
                self.pos += 1;
            }
        }

        // Trim trailing blank lines unless chomp == '+'
        let mut trailing_empty = 0usize;
        while collected.last().is_some_and(|l| l.is_empty()) {
            collected.pop();
            trailing_empty += 1;
        }

        let mut body = if style == '>' {
            // YAML 1.2 §8.1.3 folded scalar: preserve newlines around blank lines AND
            // around more-indented lines (lines beginning with leading spaces/tabs).
            let mut out = String::new();
            let mut prev_was_more_indented = false;
            let mut pending_empty = 0usize;
            for (idx, line) in collected.iter().enumerate() {
                if line.is_empty() {
                    pending_empty += 1;
                    continue;
                }
                let is_more_indented = line.starts_with(' ') || line.starts_with('\t');
                if idx > 0 && !out.is_empty() {
                    if pending_empty > 0 {
                        if prev_was_more_indented || is_more_indented {
                            for _ in 0..=pending_empty {
                                out.push('\n');
                            }
                        } else {
                            for _ in 0..pending_empty {
                                out.push('\n');
                            }
                        }
                    } else if prev_was_more_indented || is_more_indented {
                        out.push('\n');
                    } else {
                        out.push(' ');
                    }
                } else if pending_empty > 0 {
                    for _ in 0..pending_empty {
                        out.push('\n');
                    }
                }
                pending_empty = 0;
                out.push_str(line);
                prev_was_more_indented = is_more_indented;
            }
            out
        } else {
            collected.join("\n")
        };

        match chomp {
            '-' => {}
            '+' => {
                if !body.is_empty() || trailing_empty > 0 {
                    body.push('\n');
                    for _ in 0..trailing_empty {
                        body.push('\n');
                    }
                }
            }
            _ => {
                if !body.is_empty() {
                    body.push('\n');
                }
            }
        }
        Ok(body)
    }

    fn parse_flow_from_current_line(
        &mut self,
        indent: usize,
    ) -> Result<YamlValue, CiWorkflowParseError> {
        let line_no = self.lines[self.pos].line_no;
        let first_slice = &self.lines[self.pos].raw[indent..];
        self.pos += 1;
        self.parse_flow_after_header_consumed(first_slice, line_no)
    }

    fn parse_flow_inline_starting_at(
        &mut self,
        slice: &'a str,
        line_no: usize,
    ) -> Result<YamlValue, CiWorkflowParseError> {
        self.pos += 1;
        self.parse_flow_after_header_consumed(slice, line_no)
    }

    fn parse_flow_after_header_consumed(
        &mut self,
        first_line_slice: &'a str,
        start_line: usize,
    ) -> Result<YamlValue, CiWorkflowParseError> {
        let mut buf = first_line_slice.to_string();
        // If flow collection spans multiple lines, accumulate lines until bracket/brace depth balances.
        loop {
            match try_check_flow_balance(&buf) {
                FlowBalance::Balanced => break,
                FlowBalance::UnbalancedOpen => {
                    if self.pos >= self.lines.len() {
                        return Err(CiWorkflowParseError::MalformedYaml {
                            path: self.path.to_string(),
                            line: start_line,
                            reason: "unclosed YAML flow collection ('[' or '{')".into(),
                        });
                    }
                    let next_line = &self.lines[self.pos];
                    let _ = self.count_indent(next_line.raw, next_line.line_no)?;
                    buf.push('\n');
                    buf.push_str(next_line.raw);
                    self.pos += 1;
                }
                FlowBalance::Mismatch(msg) => {
                    return Err(CiWorkflowParseError::MalformedYaml {
                        path: self.path.to_string(),
                        line: start_line,
                        reason: msg.into(),
                    });
                }
            }
        }
        let mut cursor = FlowCursor {
            path: self.path,
            line_no: start_line,
            src: &buf,
            idx: 0,
        };
        let val = cursor.parse_value()?;
        cursor.skip_ws_and_comments();
        if !cursor.is_eof() {
            return Err(CiWorkflowParseError::MalformedYaml {
                path: self.path.to_string(),
                line: start_line,
                reason: format!(
                    "unexpected trailing tokens after flow collection: '{}'",
                    &buf[cursor.idx..]
                ),
            });
        }
        Ok(val)
    }
}

enum FlowBalance {
    Balanced,
    UnbalancedOpen,
    Mismatch(&'static str),
}

fn try_check_flow_balance(src: &str) -> FlowBalance {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut stack: Vec<u8> = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'#' if i == 0 || bytes[i - 1].is_ascii_whitespace() => {
                // Skip to end of line
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'[' | b'{' => stack.push(b),
            b']' => {
                if stack.pop() != Some(b'[') {
                    return FlowBalance::Mismatch("mismatched ']' in flow collection");
                }
                if stack.is_empty() {
                    return FlowBalance::Balanced;
                }
            }
            b'}' => {
                if stack.pop() != Some(b'{') {
                    return FlowBalance::Mismatch("mismatched '}' in flow collection");
                }
                if stack.is_empty() {
                    return FlowBalance::Balanced;
                }
            }
            _ => {}
        }
        i += 1;
    }
    if in_single || in_double {
        return FlowBalance::Mismatch("unclosed quoted string in flow collection");
    }
    if stack.is_empty() {
        FlowBalance::Balanced
    } else {
        FlowBalance::UnbalancedOpen
    }
}

struct FlowCursor<'a> {
    path: &'a str,
    line_no: usize,
    src: &'a str,
    idx: usize,
}

impl<'a> FlowCursor<'a> {
    fn is_eof(&self) -> bool {
        self.idx >= self.src.len()
    }

    fn peek(&self) -> Option<u8> {
        self.src.as_bytes().get(self.idx).copied()
    }

    fn skip_ws_and_comments(&mut self) {
        let bytes = self.src.as_bytes();
        while self.idx < bytes.len() {
            let b = bytes[self.idx];
            if b.is_ascii_whitespace() {
                self.idx += 1;
            } else if b == b'#' {
                while self.idx < bytes.len() && bytes[self.idx] != b'\n' {
                    self.idx += 1;
                }
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self) -> Result<YamlValue, CiWorkflowParseError> {
        self.skip_ws_and_comments();
        let Some(b) = self.peek() else {
            return Err(CiWorkflowParseError::MalformedYaml {
                path: self.path.to_string(),
                line: self.line_no,
                reason: "unexpected end of flow value".into(),
            });
        };
        match b {
            b'[' => self.parse_seq(),
            b'{' => self.parse_map(),
            b'"' => {
                let s = self.parse_double_quoted()?;
                self.skip_ws_and_comments();
                if let Some(next) = self.peek()
                    && !matches!(next, b',' | b']' | b'}')
                {
                    return Err(CiWorkflowParseError::MalformedYaml {
                        path: self.path.to_string(),
                        line: self.line_no,
                        reason: "unexpected trailing characters after double-quoted flow scalar"
                            .into(),
                    });
                }
                Ok(YamlValue::Str(s))
            }
            b'\'' => {
                let s = self.parse_single_quoted()?;
                self.skip_ws_and_comments();
                if let Some(next) = self.peek()
                    && !matches!(next, b',' | b']' | b'}')
                {
                    return Err(CiWorkflowParseError::MalformedYaml {
                        path: self.path.to_string(),
                        line: self.line_no,
                        reason: "unexpected trailing characters after single-quoted flow scalar"
                            .into(),
                    });
                }
                Ok(YamlValue::Str(s))
            }
            _ => {
                let start = self.idx;
                let bytes = self.src.as_bytes();
                let mut expr_depth = 0usize;
                while self.idx < bytes.len() {
                    if self.idx + 2 < bytes.len() && &bytes[self.idx..self.idx + 3] == b"${{" {
                        expr_depth += 1;
                        self.idx += 3;
                        continue;
                    }
                    if expr_depth > 0 && self.idx + 1 < bytes.len() && &bytes[self.idx..self.idx + 2] == b"}}" {
                        expr_depth -= 1;
                        self.idx += 2;
                        continue;
                    }
                    if expr_depth == 0 && matches!(bytes[self.idx], b',' | b']' | b'}') {
                        break;
                    }
                    // P2-4: Stop at inline YAML comment (`#` preceded by whitespace) in flow plain scalar!
                    if expr_depth == 0
                        && bytes[self.idx] == b'#'
                        && self.idx > start
                        && matches!(bytes[self.idx - 1], b' ' | b'\t')
                    {
                        let raw = self.src[start..self.idx].trim();
                        // Advance past comment to end of line
                        while self.idx < bytes.len() && bytes[self.idx] != b'\n' {
                            self.idx += 1;
                        }
                        return parse_scalar_token(raw, self.path, self.line_no);
                    }
                    self.idx += 1;
                }
                let raw = self.src[start..self.idx].trim();
                parse_scalar_token(raw, self.path, self.line_no)
            }
        }
    }

    fn parse_seq(&mut self) -> Result<YamlValue, CiWorkflowParseError> {
        self.idx += 1; // '['
        let mut items = Vec::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b']') {
                self.idx += 1;
                break;
            }
            items.push(self.parse_value()?);
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => {
                    self.idx += 1;
                    self.skip_ws_and_comments();
                    if self.peek() == Some(b']') {
                        self.idx += 1;
                        break;
                    }
                }
                Some(b']') => {
                    self.idx += 1;
                    break;
                }
                _ => {
                    return Err(CiWorkflowParseError::MalformedYaml {
                        path: self.path.to_string(),
                        line: self.line_no,
                        reason: "expected ',' or ']' in flow sequence".into(),
                    });
                }
            }
        }
        Ok(YamlValue::Seq(items))
    }

    fn parse_map(&mut self) -> Result<YamlValue, CiWorkflowParseError> {
        self.idx += 1; // '{'
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        loop {
            self.skip_ws_and_comments();
            if self.peek() == Some(b'}') {
                self.idx += 1;
                break;
            }
            let key = match self.peek() {
                Some(b'"') => self.parse_double_quoted()?,
                Some(b'\'') => self.parse_single_quoted()?,
                _ => {
                    let start = self.idx;
                    let bytes = self.src.as_bytes();
                    while self.idx < bytes.len()
                        && !matches!(bytes[self.idx], b':' | b',' | b'}' | b'\n')
                    {
                        self.idx += 1;
                    }
                    let raw = self.src[start..self.idx].trim();
                    parse_mapping_key(raw, self.path, self.line_no)?
                }
            };
            if key == "<<" {
                return Err(CiWorkflowParseError::MergeKeyForbidden {
                    path: self.path.to_string(),
                    line: self.line_no,
                });
            }
            if !seen.insert(key.clone()) {
                return Err(CiWorkflowParseError::DuplicateMappingKey {
                    path: self.path.to_string(),
                    line: self.line_no,
                    key,
                });
            }
            self.skip_ws_and_comments();
            if self.peek() != Some(b':') {
                return Err(CiWorkflowParseError::MalformedYaml {
                    path: self.path.to_string(),
                    line: self.line_no,
                    reason: format!("expected ':' after flow mapping key '{key}'"),
                });
            }
            self.idx += 1;
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws_and_comments();
            match self.peek() {
                Some(b',') => {
                    self.idx += 1;
                    self.skip_ws_and_comments();
                    if self.peek() == Some(b'}') {
                        self.idx += 1;
                        break;
                    }
                }
                Some(b'}') => {
                    self.idx += 1;
                    break;
                }
                _ => {
                    return Err(CiWorkflowParseError::MalformedYaml {
                        path: self.path.to_string(),
                        line: self.line_no,
                        reason: "expected ',' or '}' in flow mapping".into(),
                    });
                }
            }
        }
        Ok(YamlValue::Map(entries))
    }

    fn parse_double_quoted(&mut self) -> Result<String, CiWorkflowParseError> {
        let start = self.idx;
        let bytes = self.src.as_bytes();
        self.idx += 1;
        while self.idx < bytes.len() {
            if bytes[self.idx] == b'\\' {
                self.idx += 2;
                continue;
            }
            if bytes[self.idx] == b'"' {
                self.idx += 1;
                return unquote_double(&self.src[start..self.idx], self.path, self.line_no);
            }
            self.idx += 1;
        }
        Err(CiWorkflowParseError::MalformedYaml {
            path: self.path.to_string(),
            line: self.line_no,
            reason: "unclosed double-quoted string".into(),
        })
    }

    fn parse_single_quoted(&mut self) -> Result<String, CiWorkflowParseError> {
        let start = self.idx;
        let bytes = self.src.as_bytes();
        self.idx += 1;
        while self.idx < bytes.len() {
            if bytes[self.idx] == b'\'' {
                if self.idx + 1 < bytes.len() && bytes[self.idx + 1] == b'\'' {
                    self.idx += 2;
                    continue;
                }
                self.idx += 1;
                return unquote_single(&self.src[start..self.idx], self.path, self.line_no);
            }
            self.idx += 1;
        }
        Err(CiWorkflowParseError::MalformedYaml {
            path: self.path.to_string(),
            line: self.line_no,
            reason: "unclosed single-quoted string".into(),
        })
    }
}

fn is_seq_item_prefix(content: &str) -> bool {
    content == "-" || content.starts_with("- ") || content.starts_with("-\t")
}

fn is_block_scalar_header(s: &str) -> bool {
    s.starts_with('|') || s.starts_with('>')
}

fn check_forbidden_prefix(
    token: &str,
    path: &str,
    line: usize,
) -> Result<(), CiWorkflowParseError> {
    if token.starts_with('&') || token.starts_with('*') {
        return Err(CiWorkflowParseError::AnchorOrAliasForbidden {
            path: path.to_string(),
            line,
            token: token.to_string(),
        });
    }
    // P2-2: Reject ALL YAML tags (both standard `!!`/`!<` and local `!tag`).
    if token.starts_with('!') {
        return Err(CiWorkflowParseError::UnsupportedYamlTag {
            path: path.to_string(),
            line,
            token: token.to_string(),
        });
    }
    Ok(())
}

fn find_mapping_colon(
    content: &str,
    path: &str,
    line: usize,
) -> Result<Option<usize>, CiWorkflowParseError> {
    let bytes = content.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    if bytes.first() == Some(&b'\'') {
        in_single = true;
        i = 1;
    } else if bytes.first() == Some(&b'"') {
        in_double = true;
        i = 1;
    }
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'#' if i == 0 || bytes[i - 1].is_ascii_whitespace() => break,
            b':' => {
                let next = bytes.get(i + 1).copied();
                if next.is_none() || next == Some(b' ') || next == Some(b'\t') {
                    return Ok(Some(i));
                }
            }
            _ => {}
        }
        i += 1;
    }
    if in_single || in_double {
        return Err(CiWorkflowParseError::MalformedYaml {
            path: path.to_string(),
            line,
            reason: "unclosed quoted string".into(),
        });
    }
    Ok(None)
}

fn strip_inline_comment<'a>(
    raw: &'a str,
    path: &str,
    line: usize,
) -> Result<&'a str, CiWorkflowParseError> {
    let trimmed = raw.trim_start();
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    if bytes.first() == Some(&b'\'') {
        in_single = true;
        i = 1;
    } else if bytes.first() == Some(&b'"') {
        in_double = true;
        i = 1;
    }
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            return Ok(trimmed[..i].trim());
        }
        i += 1;
    }
    if in_single || in_double {
        return Err(CiWorkflowParseError::MalformedYaml {
            path: path.to_string(),
            line,
            reason: "unclosed quoted string".into(),
        });
    }
    Ok(trimmed.trim())
}

fn parse_mapping_key(raw: &str, path: &str, line: usize) -> Result<String, CiWorkflowParseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CiWorkflowParseError::MalformedYaml {
            path: path.to_string(),
            line,
            reason: "empty YAML mapping key".into(),
        });
    }
    if trimmed == "<<" {
        return Err(CiWorkflowParseError::MergeKeyForbidden {
            path: path.to_string(),
            line,
        });
    }
    check_forbidden_prefix(trimmed, path, line)?;
    if trimmed.starts_with('"') {
        unquote_double(trimmed, path, line)
    } else if trimmed.starts_with('\'') {
        unquote_single(trimmed, path, line)
    } else {
        Ok(trimmed.to_string())
    }
}

fn parse_scalar_token(raw: &str, path: &str, line: usize) -> Result<YamlValue, CiWorkflowParseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "null" || trimmed == "~" {
        return Ok(YamlValue::Null);
    }
    check_forbidden_prefix(trimmed, path, line)?;
    if trimmed.starts_with('"') {
        return Ok(YamlValue::Str(unquote_double(trimmed, path, line)?));
    }
    if trimmed.starts_with('\'') {
        return Ok(YamlValue::Str(unquote_single(trimmed, path, line)?));
    }
    if trimmed == "true" {
        return Ok(YamlValue::Bool(true));
    }
    if trimmed == "false" {
        return Ok(YamlValue::Bool(false));
    }
    if let Ok(n) = trimmed.parse::<i64>() {
        return Ok(YamlValue::Int(n));
    }
    Ok(YamlValue::Str(trimmed.to_string()))
}

fn unquote_double(raw: &str, path: &str, line: usize) -> Result<String, CiWorkflowParseError> {
    if raw.len() < 2 || !raw.starts_with('"') || !raw.ends_with('"') {
        return Err(CiWorkflowParseError::MalformedYaml {
            path: path.to_string(),
            line,
            reason: "unclosed or malformed double-quoted string".into(),
        });
    }
    let inner = &raw[1..raw.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('/') => out.push('/'),
                Some('0') => out.push('\0'),
                Some('b') => out.push('\u{0008}'),
                Some('f') => out.push('\u{000C}'),
                Some(' ') => out.push(' '),
                Some('x') => {
                    let h: String = chars.by_ref().take(2).collect();
                    if h.len() != 2 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(CiWorkflowParseError::MalformedYaml {
                            path: path.to_string(),
                            line,
                            reason: format!("invalid \\x escape '\\x{h}' in double-quoted string (expected 2 hex digits)"),
                        });
                    }
                    let code = u8::from_str_radix(&h, 16).map_err(|_| {
                        CiWorkflowParseError::MalformedYaml {
                            path: path.to_string(),
                            line,
                            reason: format!("invalid \\x escape '\\x{h}' in double-quoted string"),
                        }
                    })?;
                    out.push(code as char);
                }
                Some('u') => {
                    let h: String = chars.by_ref().take(4).collect();
                    if h.len() != 4 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(CiWorkflowParseError::MalformedYaml {
                            path: path.to_string(),
                            line,
                            reason: format!("invalid \\u escape '\\u{h}' in double-quoted string (expected 4 hex digits)"),
                        });
                    }
                    let code = u32::from_str_radix(&h, 16)
                        .ok()
                        .and_then(char::from_u32)
                        .ok_or_else(|| CiWorkflowParseError::MalformedYaml {
                            path: path.to_string(),
                            line,
                            reason: format!("invalid \\u escape '\\u{h}' in double-quoted string"),
                        })?;
                    out.push(code);
                }
                Some('U') => {
                    let h: String = chars.by_ref().take(8).collect();
                    if h.len() != 8 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(CiWorkflowParseError::MalformedYaml {
                            path: path.to_string(),
                            line,
                            reason: format!("invalid \\U escape '\\U{h}' in double-quoted string (expected 8 hex digits)"),
                        });
                    }
                    let code = u32::from_str_radix(&h, 16)
                        .ok()
                        .and_then(char::from_u32)
                        .ok_or_else(|| CiWorkflowParseError::MalformedYaml {
                            path: path.to_string(),
                            line,
                            reason: format!("invalid \\U escape '\\U{h}' in double-quoted string"),
                        })?;
                    out.push(code);
                }
                Some(other) => {
                    return Err(CiWorkflowParseError::MalformedYaml {
                        path: path.to_string(),
                        line,
                        reason: format!("unsupported escape sequence '\\{other}' in double-quoted string"),
                    });
                }
                None => {
                    return Err(CiWorkflowParseError::MalformedYaml {
                        path: path.to_string(),
                        line,
                        reason: "trailing escape in double-quoted string".into(),
                    });
                }
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn unquote_single(raw: &str, path: &str, line: usize) -> Result<String, CiWorkflowParseError> {
    if raw.len() < 2 || !raw.starts_with('\'') || !raw.ends_with('\'') {
        return Err(CiWorkflowParseError::MalformedYaml {
            path: path.to_string(),
            line,
            reason: "unclosed or malformed single-quoted string".into(),
        });
    }
    let inner = &raw[1..raw.len() - 1];
    Ok(inner.replace("''", "'"))
}

/// Provider-specific shell command hook for GitHub/Forgejo CLI (`gh`) and direct HTTP delivery API
/// calls (`curl`, `wget`, `http`, `xh`), keeping ALL Git-host CLI/API strings out of `tsf-policy`
/// (Round-26 Standards P1-2 & P2-1).
///
/// Parses endpoint/URL arguments accurately (skipping output-file flags such as `curl -o /tmp/dispatches.log`)
/// and classifies mutating calls targeting `/releases`, `/deployments`, `/dispatches`, `/pages`,
/// or `/packages` as release/delivery commands.
fn is_provider_delivery_api_shell_command(
    exe_base: &str,
    _args: &[String],
    args_raw: &[String],
    has_stdin_input: bool,
) -> bool {
    match exe_base {
        "gh" => is_gh_delivery_command(args_raw),
        "curl" => is_curl_delivery_api_call(args_raw),
        "wget" => is_wget_delivery_api_call(args_raw),
        "http" | "https" | "xh" | "xhs" | "xhttps" => {
            is_httpie_delivery_api_call(args_raw, has_stdin_input)
        }
        _ => false,
    }
}

fn name_indicates_release_or_deploy(name: &str) -> bool {
    name.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|seg| matches!(seg, "deploy" | "release" | "publish"))
}

fn is_mutating_http_method(method: &str) -> bool {
    let m = method.trim().to_ascii_uppercase();
    if m.is_empty() {
        return false;
    }
    if m.contains('$') || m.contains("{{") {
        return true;
    }
    !matches!(m.as_str(), "GET" | "HEAD" | "OPTIONS")
}

/// Round-32 Standards P1-2, Round-33 Standards P1-2, Round-39 Standards P1-1, & Round-40
/// Standards P1-2: Returns `true` for ANY non-loopback HTTP/HTTPS/external target URL (including
/// dynamic `$` / `` ` `` / `{{` targets, HTTPie's `://host/path` paste shortcut, and empty
/// authorities such as `https:///hooks.example.com/trigger`!).
///
/// Requires **affirmative** loopback identification: returns `false` ONLY for provable local
/// loopback targets (`localhost`, `*.localhost`, `127.0.0.0/8`, `[::1]`, `0.0.0.0`, `::`, or
/// HTTPie `:port/...` / `:/...` localhost shorthand where the char after `:` is `/` or digits and
/// NOT `://`).
fn url_targets_external_http_endpoint(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.contains('$') || trimmed.contains("{{") || trimmed.contains('`') {
        return true;
    }
    let before_qf = trimmed.split(['?', '#']).next().unwrap_or("");
    // Round-39 Standards P1-1 & Round-40 Standards P1-2: HTTPie `://host/path` paste shortcut
    // targets the external `host`, NOT localhost! Only `:port...` (digits) or `:/...` (NOT `://`)
    // is HTTPie's localhost shorthand.
    let after_scheme = if let Some(rest) = before_qf.strip_prefix("://") {
        rest
    } else if let Some(after_colon) = before_qf.strip_prefix(':') {
        let port_or_path = after_colon.split('/').next().unwrap_or("");
        let is_valid_local_shorthand = (after_colon.starts_with('/') && !after_colon.starts_with("//"))
            || (!port_or_path.is_empty() && port_or_path.bytes().all(|b| b.is_ascii_digit()));
        return !is_valid_local_shorthand;
    } else if let Some((scheme, rest)) = before_qf.split_once("://")
        && !scheme.contains('/')
    {
        rest
    } else {
        before_qf
    };
    let authority = after_scheme.split('/').next().unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let host_raw = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    let host = host_raw.trim().to_ascii_lowercase();
    // Round-40 Standards P1-2: Empty authority (`https:///hooks.example.com/trigger` or `/tmp/ci`)
    // is NEVER a provable loopback host — fail closed (`true`)!
    if host.is_empty() {
        return true;
    }
    // Round-33 Standards P1-2: Parse IP literals strictly via `std::net::IpAddr` so DNS names like
    // `127.ops.example.com` are NEVER misclassified as loopback!
    let is_loopback = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        ip.is_loopback() || ip.is_unspecified()
    } else {
        host == "localhost" || host.ends_with(".localhost")
    };
    !is_loopback
}

fn endpoint_targets_delivery_api(raw: &str) -> bool {
    let stripped = raw
        .trim()
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    if stripped.is_empty() {
        return false;
    }
    let path_only = if let Some(idx) = stripped.find("://") {
        let after_scheme = &stripped[idx + 3..];
        match after_scheme.find('/') {
            Some(slash) => &after_scheme[slash..],
            None => "",
        }
    } else {
        stripped.as_str()
    };
    path_only.split('/').any(|seg| {
        matches!(
            seg,
            "releases" | "deployments" | "dispatches" | "pages" | "packages"
        )
    })
}

fn is_gh_delivery_command(args: &[String]) -> bool {
    let mut i = 0usize;
    while i < args.len() && args[i].starts_with('-') {
        let f = args[i].as_str();
        if f == "--" {
            i += 1;
            break;
        }
        if matches!(f, "-R" | "--repo" | "--hostname") && i + 1 < args.len() {
            i += 2;
        } else {
            i += 1;
        }
    }
    let gargs = &args[i..];
    let sub = gargs
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    // Skip any subcommand-leading flags (e.g. `gh release -R org/repo delete-asset ...`) to locate
    // the actual `workflow` / `release` subcommand cleanly.
    let mut sub2_idx = 1usize;
    while sub2_idx < gargs.len() && gargs[sub2_idx].starts_with('-') {
        let f = gargs[sub2_idx].as_str();
        if f == "--" {
            sub2_idx += 1;
            break;
        }
        if matches!(f, "-R" | "--repo" | "--hostname") && sub2_idx + 1 < gargs.len() {
            sub2_idx += 2;
        } else {
            sub2_idx += 1;
        }
    }
    let sub2 = gargs
        .get(sub2_idx)
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    // Round-27 Standards P1-3: For `gh release`, treat ONLY explicitly read-only subcommands
    // (`list`, `view`, `download`, `verify`, `verify-asset`) as non-release; retain EVERY other
    // `gh release` subcommand (including `create`, `upload`, `edit`, `delete`, `delete-asset`).
    if (sub == "workflow" && sub2 == "run")
        || (sub == "release"
            && !sub2.is_empty()
            && !matches!(
                sub2.as_str(),
                "list" | "view" | "download" | "verify" | "verify-asset"
            ))
    {
        return true;
    }
    if sub != "api" {
        return false;
    }
    let mut explicit_method: Option<&str> = None;
    let mut has_body_flag = false;
    let mut endpoints: Vec<&str> = Vec::new();
    let mut ai = 1usize;
    while ai < gargs.len() {
        let a = gargs[ai].as_str();
        if a == "--" {
            for rest in &gargs[ai + 1..] {
                endpoints.push(rest.as_str());
            }
            break;
        }
        if a == "--method" && ai + 1 < gargs.len() {
            explicit_method = Some(gargs[ai + 1].as_str());
            ai += 2;
        } else if let Some(val) = a.strip_prefix("--method=") {
            explicit_method = Some(val);
            ai += 1;
        } else if matches!(a, "--raw-field" | "--field" | "--input") && ai + 1 < gargs.len() {
            has_body_flag = true;
            ai += 2;
        } else if a.starts_with("--raw-field=")
            || a.starts_with("--field=")
            || a.starts_with("--input=")
        {
            has_body_flag = true;
            ai += 1;
        } else if matches!(
            a,
            "--header" | "--jq" | "--template" | "--cache" | "--hostname" | "--preview"
        ) && ai + 1 < gargs.len()
        {
            ai += 2;
        } else if a.starts_with("--") {
            ai += 1;
        } else if a.starts_with('-') && a.len() > 1 {
            // Round-28 Standards P1-3: Parse clustered short `gh api` flags character-by-character
            // (`-if`, `-iX DELETE`, `-iXGET`, `-iH ...`) just like `curl`!
            let cluster = &a[1..];
            let mut consumed_next = false;
            for (byte_idx, ch) in cluster.char_indices() {
                let rest = &cluster[byte_idx + ch.len_utf8()..];
                match ch {
                    'X' => {
                        if !rest.is_empty() {
                            explicit_method = Some(rest.strip_prefix('=').unwrap_or(rest));
                        } else if ai + 1 < gargs.len() {
                            explicit_method = Some(gargs[ai + 1].as_str());
                            consumed_next = true;
                        }
                        break;
                    }
                    'f' | 'F' => {
                        has_body_flag = true;
                        if rest.is_empty() && ai + 1 < gargs.len() {
                            consumed_next = true;
                        }
                        break;
                    }
                    'H' | 'q' | 't' | 'p' => {
                        if rest.is_empty() && ai + 1 < gargs.len() {
                            consumed_next = true;
                        }
                        break;
                    }
                    _ => {}
                }
            }
            ai += if consumed_next { 2 } else { 1 };
        } else {
            endpoints.push(a);
            ai += 1;
        }
    }
    // Round-27 Standards P2-1 & Round-29 Standards P1-2: Always respect explicit `-X GET` /
    // `--method GET`; for mutating calls, retain both static delivery endpoints AND dynamic
    // variable-expanded endpoints containing `$` (`gh api --method POST "$ENDPOINT"`).
    let is_mutating = match explicit_method {
        Some(m) => is_mutating_http_method(m),
        None => has_body_flag,
    };
    is_mutating
        && endpoints
            .iter()
            .any(|ep| endpoint_targets_delivery_api(ep) || ep.contains('$'))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CurlHttpMethod<'a> {
    None,
    ImplicitHead,
    Explicit(&'a str),
}

/// Round-41 Standards P1-1, P1-2, & P1-3: Strict fail-closed allowlist classifier for `curl`.
///
/// - Rejects ANY argument containing dynamic shell variable/command expansion (`$` or `` ` ``)
///   immediately as `true` BEFORE inspecting URLs or loopback exemptions (so `opt=--data; curl
///   "$opt" event=ship https://...` and `curl "$opt"` always fail closed!).
/// - Rejects ANY unknown, connection-overriding, config, or proxy option (`--connect-to`,
///   `--resolve`, `--config`, `-K`, `--expand-config`, `--proxy`, `-x`, `--unix-socket`,
///   `--interface`, etc.) immediately as `true` BEFORE checking loopback!
/// - Admits ONLY explicitly modeled exact-arity options; mutating transfers are permitted to
///   return `false` ONLY when every URL in that transfer is affirmatively proven loopback and
///   zero connection-override/unknown options were present.
fn is_curl_delivery_api_call(args: &[String]) -> bool {
    if args.is_empty() {
        return false;
    }
    if args.iter().any(|a| a.contains('$') || a.contains('`')) {
        return true;
    }
    if args
        .iter()
        .all(|a| matches!(a.as_str(), "--version" | "-V" | "--help" | "-h"))
    {
        return false;
    }

    let mut method = CurlHttpMethod::None;
    let mut has_data_flag = false;
    let mut has_force_post_flag = false;
    let mut force_get = false;
    let mut follows_redirects = false;
    let mut urls: Vec<&str> = Vec::new();
    let eval_transfer = |method: CurlHttpMethod<'_>,
                         has_data_flag: bool,
                         has_force_post_flag: bool,
                         force_get: bool,
                         follows_redirects: bool,
                         urls: &[&str]|
     -> bool {
        if urls.is_empty() {
            return true;
        }
        let is_mutating = match method {
            CurlHttpMethod::Explicit(m) => is_mutating_http_method(m),
            CurlHttpMethod::ImplicitHead => false,
            CurlHttpMethod::None => has_force_post_flag || (has_data_flag && !force_get),
        };
        // Round-42 Standards P1-1: NEVER grant the loopback exemption to a mutating `curl`
        // transfer when `-L` / `--location` is set (a 307/308 redirect from localhost can forward
        // the POST/body directly to an external hook!).
        is_mutating
            && (follows_redirects || urls.iter().any(|u| url_targets_external_http_endpoint(u)))
    };

    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            for rest in &args[i + 1..] {
                urls.push(rest.as_str());
            }
            break;
        }
        // `--next` / `-:` resets per-transfer options (`-I`, `-G`, `-X`, `-d`, `-L`, URLs).
        if a == "--next" || a == "-:" {
            if eval_transfer(
                method,
                has_data_flag,
                has_force_post_flag,
                force_get,
                follows_redirects,
                &urls,
            ) {
                return true;
            }
            method = CurlHttpMethod::None;
            has_data_flag = false;
            has_force_post_flag = false;
            force_get = false;
            follows_redirects = false;
            urls.clear();
            i += 1;
            continue;
        }
        if matches!(a, "--request" | "--expand-request") {
            let Some(val) = args.get(i + 1).map(String::as_str) else {
                return true;
            };
            method = CurlHttpMethod::Explicit(val);
            i += 2;
        } else if let Some(val) = a
            .strip_prefix("--request=")
            .or_else(|| a.strip_prefix("--expand-request="))
        {
            method = CurlHttpMethod::Explicit(val);
            i += 1;
        } else if a == "--get" {
            force_get = true;
            i += 1;
        } else if a == "--no-get" {
            force_get = false;
            i += 1;
        } else if a == "--head" {
            if matches!(method, CurlHttpMethod::None) {
                method = CurlHttpMethod::ImplicitHead;
            }
            i += 1;
        } else if a == "--no-head" {
            if matches!(method, CurlHttpMethod::ImplicitHead) {
                method = CurlHttpMethod::None;
            }
            i += 1;
        } else if matches!(a, "--url" | "--expand-url") {
            let Some(val) = args.get(i + 1).map(String::as_str) else {
                return true;
            };
            urls.push(val);
            i += 2;
        } else if let Some(val) = a
            .strip_prefix("--url=")
            .or_else(|| a.strip_prefix("--expand-url="))
        {
            urls.push(val);
            i += 1;
        } else if matches!(
            a,
            "--data"
                | "--data-raw"
                | "--data-binary"
                | "--data-urlencode"
                | "--data-ascii"
                | "--expand-data"
                | "--expand-data-raw"
                | "--expand-data-binary"
                | "--expand-data-urlencode"
                | "--expand-data-ascii"
        ) {
            if i + 1 >= args.len() {
                return true;
            }
            has_data_flag = true;
            i += 2;
        } else if a.starts_with("--data=")
            || a.starts_with("--data-raw=")
            || a.starts_with("--data-binary=")
            || a.starts_with("--data-urlencode=")
            || a.starts_with("--data-ascii=")
            || a.starts_with("--expand-data=")
            || a.starts_with("--expand-data-raw=")
            || a.starts_with("--expand-data-binary=")
            || a.starts_with("--expand-data-urlencode=")
            || a.starts_with("--expand-data-ascii=")
        {
            has_data_flag = true;
            i += 1;
        } else if matches!(
            a,
            "--json"
                | "--expand-json"
                | "--form"
                | "--form-string"
                | "--expand-form"
                | "--expand-form-string"
                | "--upload-file"
                | "--expand-upload-file"
        ) {
            if i + 1 >= args.len() {
                return true;
            }
            has_force_post_flag = true;
            i += 2;
        } else if a.starts_with("--json=")
            || a.starts_with("--expand-json=")
            || a.starts_with("--form=")
            || a.starts_with("--form-string=")
            || a.starts_with("--expand-form=")
            || a.starts_with("--expand-form-string=")
            || a.starts_with("--upload-file=")
            || a.starts_with("--expand-upload-file=")
        {
            has_force_post_flag = true;
            i += 1;
        } else if a == "--location" {
            follows_redirects = true;
            i += 1;
        } else if matches!(
            a,
            "--silent"
                | "--show-error"
                | "--fail"
                | "--fail-with-body"
                | "--include"
                | "--verbose"
                | "--insecure"
                | "--compressed"
                | "--http1.1"
                | "--http2"
                | "--ipv4"
                | "--ipv6"
                | "--no-progress-meter"
                | "--no-buffer"
                | "--globoff"
                | "--remote-name"
                | "--remote-header-name"
                | "--create-dirs"
                | "--retry-connrefused"
                | "--retry-all-errors"
        ) {
            i += 1;
        } else if matches!(
            a,
            "--output"
                | "--output-dir"
                | "--header"
                | "--user-agent"
                | "--referer"
                | "--cookie"
                | "--cookie-jar"
                | "--write-out"
                | "--max-time"
                | "--connect-timeout"
                | "--retry"
                | "--retry-delay"
                | "--retry-max-time"
                | "--cacert"
                | "--dump-header"
                | "--variable"
        ) {
            if i + 1 >= args.len() {
                return true;
            }
            i += 2;
        } else if let Some((flag_name, _)) = a.split_once('=')
            && matches!(
                flag_name,
                "--output"
                    | "--output-dir"
                    | "--header"
                    | "--user-agent"
                    | "--referer"
                    | "--cookie"
                    | "--cookie-jar"
                    | "--write-out"
                    | "--max-time"
                    | "--connect-timeout"
                    | "--retry"
                    | "--retry-delay"
                    | "--retry-max-time"
                    | "--cacert"
                    | "--dump-header"
                    | "--variable"
            )
        {
            i += 1;
        } else if a.starts_with("--") {
            // Round-41 Standards P1-2 & P1-3: ANY unknown, connection-overriding (`--connect-to`,
            // `--resolve`, `--proxy`, `--unix-socket`), or config (`--config`, `--expand-config`)
            // long flag fails closed immediately BEFORE checking loopback!
            return true;
        } else if a.starts_with('-') && a.len() > 1 {
            // Parse clustered short `curl` options strictly against the allowlist!
            let cluster = &a[1..];
            let mut consumed_next = false;
            for (byte_idx, ch) in cluster.char_indices() {
                let rest = &cluster[byte_idx + ch.len_utf8()..];
                match ch {
                    ':' => {
                        if eval_transfer(
                            method,
                            has_data_flag,
                            has_force_post_flag,
                            force_get,
                            follows_redirects,
                            &urls,
                        ) {
                            return true;
                        }
                        method = CurlHttpMethod::None;
                        has_data_flag = false;
                        has_force_post_flag = false;
                        force_get = false;
                        follows_redirects = false;
                        urls.clear();
                    }
                    'L' => {
                        follows_redirects = true;
                    }
                    's' | 'S' | 'f' | 'i' | 'v' | 'k' | 'g' | 'O' | 'J' | 'N' | '4' | '6' => {}
                    'G' => {
                        force_get = true;
                    }
                    'I' => {
                        if matches!(method, CurlHttpMethod::None) {
                            method = CurlHttpMethod::ImplicitHead;
                        }
                    }
                    'X' => {
                        if !rest.is_empty() {
                            method =
                                CurlHttpMethod::Explicit(rest.strip_prefix('=').unwrap_or(rest));
                        } else if let Some(next_val) = args.get(i + 1).map(String::as_str) {
                            method = CurlHttpMethod::Explicit(next_val);
                            consumed_next = true;
                        } else {
                            return true;
                        }
                        break;
                    }
                    'd' => {
                        has_data_flag = true;
                        if rest.is_empty() {
                            if i + 1 >= args.len() {
                                return true;
                            }
                            consumed_next = true;
                        }
                        break;
                    }
                    'F' | 'T' => {
                        has_force_post_flag = true;
                        if rest.is_empty() {
                            if i + 1 >= args.len() {
                                return true;
                            }
                            consumed_next = true;
                        }
                        break;
                    }
                    'o' | 'H' | 'A' | 'e' | 'w' | 'b' | 'c' | 'm' | 'D' => {
                        if rest.is_empty() {
                            if i + 1 >= args.len() {
                                return true;
                            }
                            consumed_next = true;
                        }
                        break;
                    }
                    _ => {
                        // Any unknown/config/proxy short flag (`-K`, `-x`, `-u`, etc.) fails
                        // closed immediately BEFORE checking loopback!
                        return true;
                    }
                }
            }
            i += if consumed_next { 2 } else { 1 };
        } else {
            urls.push(a);
            i += 1;
        }
    }
    eval_transfer(
        method,
        has_data_flag,
        has_force_post_flag,
        force_get,
        follows_redirects,
        &urls,
    )
}

/// Round-41 Standards P1-1 & P1-3: Strict fail-closed allowlist classifier for `wget`.
///
/// - Rejects ANY argument containing dynamic shell expansion (`$` or `` ` ``) immediately (`true`).
/// - Rejects ANY unknown, config, input-file, proxy, or execute option (`-e`, `--execute`,
///   `--config`, `-i`, `--input-file`, etc.) immediately as `true` BEFORE checking loopback!
fn is_wget_delivery_api_call(args: &[String]) -> bool {
    if args.is_empty() {
        return false;
    }
    if args.iter().any(|a| a.contains('$') || a.contains('`')) {
        return true;
    }
    if args
        .iter()
        .all(|a| matches!(a.as_str(), "--version" | "-V" | "--help" | "-h"))
    {
        return false;
    }

    let mut explicit_method: Option<&str> = None;
    let mut has_body_flag = false;
    let mut urls: Vec<&str> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            for rest in &args[i + 1..] {
                urls.push(rest.as_str());
            }
            break;
        }
        if a == "--method" {
            let Some(val) = args.get(i + 1).map(String::as_str) else {
                return true;
            };
            explicit_method = Some(val);
            i += 2;
        } else if let Some(val) = a.strip_prefix("--method=") {
            explicit_method = Some(val);
            i += 1;
        } else if matches!(
            a,
            "--post-data" | "--post-file" | "--body-data" | "--body-file"
        ) {
            if i + 1 >= args.len() {
                return true;
            }
            has_body_flag = true;
            i += 2;
        } else if a.starts_with("--post-data=")
            || a.starts_with("--post-file=")
            || a.starts_with("--body-data=")
            || a.starts_with("--body-file=")
        {
            has_body_flag = true;
            i += 1;
        } else if matches!(
            a,
            "--quiet"
                | "--server-response"
                | "--spider"
                | "--no-check-certificate"
                | "--verbose"
                | "--no-verbose"
                | "-nv"
                | "--continue"
                | "--timestamping"
                | "--no-clobber"
                | "--content-disposition"
                | "--trust-server-names"
                | "--retry-connrefused"
                | "--inet4-only"
                | "--inet6-only"
        ) {
            i += 1;
        } else if matches!(
            a,
            "-T" | "--timeout"
                | "-t"
                | "--tries"
                | "-O"
                | "--output-document"
                | "-o"
                | "--output-file"
                | "-P"
                | "--directory-prefix"
                | "--header"
                | "-U"
                | "--user-agent"
                | "--waitretry"
                | "-w"
                | "--wait"
                | "--read-timeout"
                | "--dns-timeout"
                | "--connect-timeout"
                | "--ca-certificate"
        ) {
            if i + 1 >= args.len() {
                return true;
            }
            i += 2;
        } else if let Some((flag_name, _)) = a.split_once('=')
            && matches!(
                flag_name,
                "--timeout"
                    | "--tries"
                    | "--output-document"
                    | "--output-file"
                    | "--directory-prefix"
                    | "--header"
                    | "--user-agent"
                    | "--waitretry"
                    | "--wait"
                    | "--read-timeout"
                    | "--dns-timeout"
                    | "--connect-timeout"
                    | "--ca-certificate"
            )
        {
            i += 1;
        } else if a.starts_with("--") {
            // ANY unknown, execute (`--execute`), config (`--config`), or input-file
            // (`--input-file`) option fails closed immediately BEFORE checking loopback!
            return true;
        } else if let Some(short_cluster) = a.strip_prefix('-').filter(|s| !s.is_empty()) {
            let mut consumed_next = false;
            for (byte_idx, ch) in short_cluster.char_indices() {
                let rest = &short_cluster[byte_idx + ch.len_utf8()..];
                match ch {
                    'q' | 'S' | 'v' | 'c' | 'N' | '4' | '6' => {}
                    'T' | 't' | 'O' | 'o' | 'P' | 'U' | 'w' => {
                        if rest.is_empty() {
                            if i + 1 >= args.len() {
                                return true;
                            }
                            consumed_next = true;
                        }
                        break;
                    }
                    _ => {
                        // Any unknown/execute/input short flag (`-e`, `-i`, etc.) fails closed!
                        return true;
                    }
                }
            }
            i += if consumed_next { 2 } else { 1 };
        } else {
            urls.push(a);
            i += 1;
        }
    }
    if urls.is_empty() {
        return true;
    }
    let is_mutating = match explicit_method {
        Some(m) => is_mutating_http_method(m),
        None => has_body_flag,
    };
    // Round-42 Standards P1-1: `wget` follows redirects by default, so NEVER grant a loopback
    // exemption to a mutating `wget` transfer (a 307/308 redirect from localhost can forward the
    // request body to an external hook!).
    is_mutating
}

/// Round-35 Standards P1-1..P1-3 & P2-1: Returns `true` ONLY for valid RFC 7230 HTTPie header
/// items (`Header:Value` or `Header;`), supporting all RFC 7230 token chars (including `.` such as
/// `X.Trace:abc`) while strictly excluding URL schemes (`://`), `host:port` URLs, `:=` JSON body
/// items, and dynamic header names (`$` / `{{`).
fn is_httpie_rfc7230_header_item(item: &str, allow_numeric_value: bool) -> bool {
    let is_rfc7230_token_byte = |b: u8| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            )
    };
    if let Some(name) = item.strip_suffix(';') {
        return !name.is_empty() && name.bytes().all(is_rfc7230_token_byte);
    }
    let Some((name, rest)) = item.split_once(':') else {
        return false;
    };
    if rest.starts_with("//") || rest.starts_with('=') || rest.starts_with('@') {
        return false;
    }
    if !allow_numeric_value {
        // Exclude `host:port` (e.g. `webhook:8443` or `localhost:8080/api`) when the URL has NOT
        // yet been unambiguously confirmed (e.g. `https --ignore-stdin "$METHOD" webhook:8443`).
        let port_digits = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if port_digits > 0
            && rest[port_digits..]
                .chars()
                .next()
                .is_none_or(|c| matches!(c, '/' | '?' | '#'))
        {
            return false;
        }
    }
    !name.is_empty() && name.bytes().all(is_rfc7230_token_byte)
}

/// Round-35 Standards P1-1..P1-3 & P2-1: Returns `true` ONLY for provably read-only HTTPie query
/// parameter items (`key==val`) where `==` is the FIRST unescaped separator (before any single `=`,
/// `:`, or `@`), with NO unescaped `@` (form file upload like `manifest@bundle.json`), and a key
/// containing no URL delimiters (`/`, `?`). Never matches URLs containing `==` such as
/// `'https://hooks.example.com/trigger?ref=YQ=='`!
fn is_httpie_read_only_query_item(item: &str) -> bool {
    if item.is_empty() || item.starts_with('@') {
        return false;
    }
    let bytes = item.as_bytes();
    let mut i = 0usize;
    let mut found_double_eq = false;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if bytes[i] == b'@' {
            return false;
        }
        if !found_double_eq {
            if matches!(bytes[i], b':' | b'/' | b'?') {
                return false;
            }
            if bytes[i] == b'=' {
                if i == 0 || bytes.get(i + 1) != Some(&b'=') {
                    return false;
                }
                found_double_eq = true;
                i += 2;
                continue;
            }
        }
        i += 1;
    }
    found_double_eq
}

/// Round-35/39 Standards P1-1..P1-3 & P2-1: Strict fail-closed read-only allowlist valid under
/// BOTH HTTPie (`http`/`https`) AND `xh` (`xh`/`xhs`/`xhttps`, which can also be invoked via the
/// `http`/`https` symlink). Returns `false` (non-release) ONLY when:
/// 1. ZERO arguments contain shell variable/command expansion (`$` or `` ` ``), AND
/// 2. Either:
///    - The target URL is provably local loopback (with no external URL targets), OR
///    - EVERY flag is in the strict shared HTTPie+`xh` read-only allowlist (explicitly rejecting
///      `--no-ignore-stdin`, `--raw`, `-f`/`--form`, `--multipart`, `-j`/`--json`, `--session`,
///      and ANY unknown/ambiguous flag!), AND
///    - Either explicit `GET`/`HEAD`/`OPTIONS` method OR `--ignore-stdin` (`-I`), AND
///    - EVERY positional argument after the single URL is strictly an RFC 7230 header
///      (`Name:Value` / `Name;`) or a pure `key==val` query parameter!
///
/// Everything else fails closed to `true` (`is_release_or_deploy = true`)!
fn is_httpie_delivery_api_call(args: &[String], _has_stdin_input: bool) -> bool {
    // Round-39 Standards P1-2: Fail closed whenever ANY positional or flag argument contains
    // shell variable/command expansion (`$` or `` ` ``) because an unexpanded variable can be a
    // mutating HTTP method, dynamic host/port (`hooks.example.com:$PORT/trigger`), or body item!
    if args.iter().any(|a| a.contains('$') || a.contains('`')) {
        return true;
    }

    let mut positionals: Vec<&str> = Vec::new();
    let mut has_mutating_flag = false;
    let mut follows_redirects = false;
    let mut has_unsupported_flag = false;
    let mut ignore_stdin = false;
    let mut saw_help_or_version = false;
    let mut i = 0usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            for rest in &args[i + 1..] {
                positionals.push(rest.as_str());
            }
            break;
        }
        // Round-39 Standards P1-3, Round-40 Standards P1-1, & Round-43 Standards P1-4: Strict
        // shared HTTPie + `xh` flag validation. Known mutating flags (`--raw`, `--form`,
        // `--multipart`, `--json`) have exact arity and only permit provable non-redirecting
        // literal loopback; redirect flags (`-F`, `--follow`, `--all`, non-zero `--max-redirects`)
        // disable the loopback exemption on mutating transfers; ANY disallowed/unknown flag
        // (`--session`, `--session-read-only`, `--no-ignore-stdin`, or unknown options) fails
        // closed BEFORE any loopback check!
        if a == "--raw" && i + 1 < args.len() {
            has_mutating_flag = true;
            i += 2;
        } else if a.starts_with("--raw=")
            || matches!(a, "-f" | "--form" | "--multipart" | "-j" | "--json")
        {
            has_mutating_flag = true;
            i += 1;
        } else if a == "-I" || a == "--ignore-stdin" {
            ignore_stdin = true;
            i += 1;
        } else if matches!(a, "-h" | "--help" | "-V" | "--version") {
            saw_help_or_version = true;
            i += 1;
        } else if matches!(a, "-F" | "--follow" | "--all") {
            follows_redirects = true;
            i += 1;
        } else if a == "--max-redirects" {
            if let Some(val) = args.get(i + 1) {
                if val.trim() != "0" {
                    follows_redirects = true;
                }
                i += 2;
            } else {
                has_unsupported_flag = true;
                i += 1;
            }
        } else if let Some(val) = a.strip_prefix("--max-redirects=") {
            if val.trim() != "0" {
                follows_redirects = true;
            }
            i += 1;
        } else if matches!(
            a,
            "-v" | "--verbose"
                | "-q"
                | "--quiet"
                | "-b"
                | "--body"
                | "--headers"
                | "--check-status"
                | "--offline"
                | "--sorted"
                | "--unsorted"
                | "--stream"
                | "-S"
        ) {
            i += 1;
        } else if matches!(
            a,
            "-A" | "--auth-type"
                | "-a"
                | "--auth"
                | "-s"
                | "--style"
                | "--format-options"
                | "--pretty"
                | "-p"
                | "--print"
                | "-o"
                | "--output"
                | "--timeout"
                | "--verify"
                | "--cert"
                | "--cert-key"
                | "--ssl"
                | "--default-scheme"
        ) {
            if i + 1 < args.len() {
                i += 2;
            } else {
                has_unsupported_flag = true;
                i += 1;
            }
        } else if a.starts_with("--") {
            if let Some((flag_name, _)) = a.split_once('=')
                && matches!(
                    flag_name,
                    "--auth-type"
                        | "--auth"
                        | "--style"
                        | "--format-options"
                        | "--pretty"
                        | "--print"
                        | "--output"
                        | "--timeout"
                        | "--verify"
                        | "--cert"
                        | "--cert-key"
                        | "--ssl"
                        | "--default-scheme"
                )
            {
                i += 1;
            } else {
                // Round-40 Standards P1-1 & Round-44 Standards P1-3: Immediately reject `--proxy`,
                // `--session`, `--session-read-only`, `--no-ignore-stdin`, and ANY unknown long
                // flag BEFORE positional/loopback logic!
                return true;
            }
        } else if let Some(short_cluster) = a.strip_prefix('-') {
            if short_cluster.is_empty() {
                return true;
            }
            let chars: Vec<char> = short_cluster.chars().collect();
            for (idx, ch) in chars.iter().enumerate() {
                if matches!(ch, 'o' | 'a' | 'A' | 'p' | 's') {
                    if idx + 1 == chars.len() {
                        if i + 1 < args.len() {
                            i += 1;
                        } else {
                            return true;
                        }
                    }
                    break;
                }
                match ch {
                    'I' => ignore_stdin = true,
                    'f' | 'j' => has_mutating_flag = true,
                    'F' => follows_redirects = true,
                    'h' | 'V' => saw_help_or_version = true,
                    'v' | 'q' | 'b' | 'S' => {}
                    _ => return true,
                }
            }
            i += 1;
        } else {
            positionals.push(a);
            i += 1;
        }
    }
    if has_unsupported_flag {
        return true;
    }
    let Some(first) = positionals.first().copied() else {
        // Round-37 Standards P1-1: Fail closed when no destination URL positional remains (e.g.
        // consumed by an option), admitting ONLY pure `--version`/`--help` invocations!
        return !(saw_help_or_version && !has_mutating_flag);
    };
    let first_lower = first.to_ascii_lowercase();
    let (explicit_read_only_method, explicit_mutating_method, url_idx) =
        if matches!(first_lower.as_str(), "get" | "head" | "options") {
            (true, false, 1usize)
        } else if matches!(first_lower.as_str(), "post" | "put" | "patch" | "delete") {
            (false, true, 1usize)
        } else {
            (false, false, 0usize)
        };
    let Some(url) = positionals.get(url_idx).copied() else {
        return !(saw_help_or_version && !has_mutating_flag);
    };
    let rest_items = &positionals[url_idx + 1..];
    // Round-36/37/38 Standards: Once the URL has been unambiguously parsed (explicit read-only
    // method, `://`, `/`, literal dotted hostname `api.example.com`, OR literal dotted `host:port`
    // `api.example.com:8443`), trailing `Name:Value` items such as `X-Retry:3` are strictly RFC
    // 7230 headers!
    let is_literal_dotted_host = url.contains('.')
        && !url.contains('$')
        && !url.contains("{{")
        && !url.contains(':')
        && !url.contains('=');
    let is_literal_dotted_host_port = url.split_once(':').is_some_and(|(host, port)| {
        host.contains('.')
            && !host.contains('$')
            && !host.contains("{{")
            && !host.contains('=')
            && !port.is_empty()
            && port.bytes().all(|b| b.is_ascii_digit())
    });
    let url_confirmed = explicit_read_only_method
        || url.contains("://")
        || url.contains('/')
        || is_literal_dotted_host
        || is_literal_dotted_host_port;

    // Strict fail-closed read-only check:
    let provably_read_only = !has_mutating_flag
        && !explicit_mutating_method
        && (explicit_read_only_method || ignore_stdin)
        && rest_items.iter().all(|item| {
            is_httpie_rfc7230_header_item(item, url_confirmed)
                || is_httpie_read_only_query_item(item)
        });
    if provably_read_only {
        return false;
    }

    // Round-43 Standards P1-4: NEVER grant the loopback exemption to a mutating HTTPie/`xh`
    // request when redirect-following (`-F` / `--follow` / `--all` / non-zero `--max-redirects`)
    // is active (a 307/308 redirect from localhost can forward POST/body to an external hook!).
    if follows_redirects {
        return true;
    }

    // If the target URL is provably local loopback (and no subsequent token embeds an external
    // `http://`/`https://` URL), this is a non-redirecting local test call -> non-release.
    let target_is_loopback = !url_targets_external_http_endpoint(url)
        && rest_items.iter().all(|item| {
            is_httpie_rfc7230_header_item(item, true)
                || is_httpie_read_only_query_item(item)
                || !(item.contains("://") && url_targets_external_http_endpoint(item))
        });
    !target_is_loopback
}
