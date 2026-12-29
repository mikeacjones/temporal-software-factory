//! Five-tool `rmcp 3.12+` Host-Brokered MCP server (`HostMcpBroker`), zero-port
//! multiplexed `{docker,tart} exec -i` reverse-pipe demuxer (`McpRelaySession`),
//! and `tsf-mcp-relay` binary locator/cross-compiler (Spec §1.5, ADR-0006, ADR-0011).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::future::Future;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command as StdCommand, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig};
use rmcp::{ErrorData as McpError, ServerHandler, ServiceExt, tool, tool_handler, tool_router};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::process::{Child, Command as TokioCommand};
use tokio::sync::Mutex as AsyncMutex;
use tokio::task::JoinHandle;
use tsf_policy::ci_workflow_policy::{is_workflow_path, validate_ci_workflow_policy_diff};
use tsf_policy::config::{AutonomyMode, CiAutomationConfig, RepoConfig};
use tsf_policy::contract::{
    VerificationContract, evaluate_base_anchored_repo_config, validate_code_change_against_contract,
};
use tsf_policy::evidence::{
    DISCOVERY_TTL_MS, compute_discovery_anchor_hash, discovery_id_from_anchor_hash,
    normalize_discovery_paths,
};
use tsf_policy::fault::FaultCode;
use tsf_policy::id::RunId;
use tsf_policy::mcp::{
    AgentTaskRole, ContextFilter, ContextStreamKind, GetCheckLogParams, GetContextParams,
    MAX_ARTIFACT_FILE_BYTES, MAX_ARTIFACT_RUN_BYTES, MAX_DISCOVERY_SUMMARY_BYTES, McpToolKind,
    RecordDiscoveryParams, RunProposal, StageArtifactParams, SubmitProposalParams,
    allowed_context_streams_for_role, can_call_tool, can_read_context_stream,
    detect_artifact_format, format_role_mcp_instructions, validate_changed_paths,
    validate_changed_paths_with_ci_policy,
    validate_proposal_must_touch_globs_against_immutable, validate_proposal_structure_with_ci_config,
    validate_required_screenshots, validate_tsf_toml_update,
};

use crate::crypto::sha256_hex;
use crate::ledger::{DiscoveryRow, RunsLedger};
use crate::process::configure_isolated_process_group;
use crate::runner::Runner;

/// Exact 8-byte readiness magic emitted by `tsf-mcp-relay serve` once the guest socket is listening.
pub const RELAY_READY_MAGIC: &[u8; 8] = b"TSFMCP01";

/// Maximum payload per multiplexed reverse-pipe frame (`8 MiB`, matching `tsf-mcp-relay`).
pub const RELAY_MAX_FRAME_LEN: usize = 8 * 1024 * 1024;

/// Default guest path where `tsf-mcp-relay` is streamed via `exec -i`.
pub const GUEST_RELAY_BIN_PATH: &str = "/usr/local/bin/tsf-mcp-relay";

/// Default guest Unix socket path inside `--tmpfs /tmp`.
pub const GUEST_RELAY_SOCK_PATH: &str = "/tmp/tsf-mcp.sock";

/// Environment variable overriding the static `aarch64-unknown-linux-musl` relay binary path.
pub const RELAY_LINUX_BIN_ENV: &str = "TSF_MCP_RELAY_LINUX_BIN";

/// Environment variable overriding the native macOS relay binary path.
pub const RELAY_MACOS_BIN_ENV: &str = "TSF_MCP_RELAY_MACOS_BIN";

/// Frame kinds matching `crates/tsf-mcp-relay/src/main.rs`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelayFrameKind {
    Open = 1,
    Data = 2,
    Close = 3,
}

impl RelayFrameKind {
    fn from_u8(byte: u8) -> Result<Self, RelayError> {
        match byte {
            1 => Ok(Self::Open),
            2 => Ok(Self::Data),
            3 => Ok(Self::Close),
            other => Err(RelayError::Protocol(format!(
                "unknown relay frame kind: {other}"
            ))),
        }
    }
}

#[derive(Debug, Error)]
pub enum RelayError {
    #[error("relay I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("relay readiness handshake timed out waiting for TSFMCP01 magic")]
    ReadyTimeout,

    #[error("relay protocol error: {0}")]
    Protocol(String),

    #[error("failed to build or locate tsf-mcp-relay binary: {0}")]
    BuildFailed(String),
}

/// One paginated context entry returned by `get_context`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextItem {
    pub id: String,
    pub summary: String,
    #[serde(default)]
    pub unresolved: bool,
}

/// Pre-loaded prompt-supplemental context slices served via `get_context` & `get_check_log`.
#[derive(Debug, Clone, Default)]
pub struct BrokerContextData {
    pub issue_comments: Vec<ContextItem>,
    pub pr_threads: Vec<ContextItem>,
    pub commits: Vec<ContextItem>,
    pub pr_prose: Vec<ContextItem>,
    pub prior_attempts: Vec<ContextItem>,
    /// Bounded failing `tsf/check` logs keyed by step name.
    pub check_logs: BTreeMap<String, String>,
    /// Expected open bot `**[Judgement call]**` GraphQL thread IDs for
    /// `AgentTaskRole::JudgementCallArbiter` in-turn validation (`#83`).
    pub expected_judgement_thread_ids: Vec<String>,
}

/// Pluggable reader fetching raw artifact file bytes from inside the disposable Runner.
pub trait GuestFileReader: Send + Sync {
    fn read_guest_file<'a>(
        &'a self,
        guest_path: &'a str,
        max_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + 'a>>;
}

/// Result of inspecting guest `/workspace/<repo>` git state during `submit_proposal`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuestGitValidation {
    pub working_tree_clean: bool,
    pub dirty_files: Vec<String>,
    pub has_commits_ahead_of_base: bool,
    pub changed_paths: Vec<String>,
    pub modified_tsf_toml: Option<String>,
}

/// Incremental diff line-count statistics relative to a `Simplify` pass's starting commit
/// (`head_sha`, falling back to `base_sha`) used to enforce strictly net-less-code (`#86`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SimplifyDiffStats {
    pub base_ref: String,
    pub commits_since: u64,
    pub additions: u64,
    pub deletions: u64,
}

/// Companion working checkout (`companion_working`) staged alongside `primary` inside a Runner (`#34` AC 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompanionCheckoutSpec {
    pub owner: String,
    pub repo: String,
    pub workdir: String,
    pub base_sha: String,
    pub head_sha: Option<String>,
}

/// Git validation state for one staged `companion_working` checkout.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepoGitValidation {
    pub owner: String,
    pub repo: String,
    pub git: GuestGitValidation,
}

/// Per-companion-repo path boundary and screenshot evidence policy enforced by [`HostMcpBroker`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompanionRepoBrokerPolicy {
    pub immutable_globs: Vec<String>,
    pub require_pr_screenshots_on_globs: Vec<String>,
}

/// Optional `(base_yaml, head_yaml)` pair returned by [`GuestProposalValidator::read_workflow_diff`].
pub type WorkflowDiffBlobs = Option<(Option<String>, Option<String>)>;

/// Pluggable live in-guest validator invoked synchronously by `submit_proposal`.
pub trait GuestProposalValidator: Send + Sync {
    fn validate_git_state<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<GuestGitValidation, String>> + Send + 'a>>;

    fn validate_companion_git_states<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<RepoGitValidation>, String>> + Send + 'a>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn validate_review_anchor<'a>(
        &'a self,
        repo: &'a str,
        path: &'a str,
        start_line: i64,
        end_line: i64,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

    fn validate_inception_slug<'a>(
        &'a self,
        _slug: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn inspect_simplify_diff<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<SimplifyDiffStats, String>> + Send + 'a>> {
        Box::pin(async { Ok(SimplifyDiffStats::default()) })
    }

    /// Read `(base_yaml_opt, head_yaml_opt)` for a modified `.github/workflows/**` file inside the
    /// Runner checkout for in-turn ADR-0023 CI workflow policy validation. Returns `Ok(None)` when
    /// the validator is a mock/noop that does not inspect file blobs.
    fn read_workflow_diff<'a>(
        &'a self,
        _path: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<WorkflowDiffBlobs, String>> + Send + 'a>> {
        Box::pin(async { Ok(None) })
    }
}

/// No-op validator for read-only/non-git tasks or unit tests.
#[derive(Debug, Default)]
pub struct NoopGuestProposalValidator;

impl GuestProposalValidator for NoopGuestProposalValidator {
    fn validate_git_state<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<GuestGitValidation, String>> + Send + 'a>> {
        Box::pin(async {
            Ok(GuestGitValidation {
                working_tree_clean: true,
                dirty_files: Vec::new(),
                has_commits_ahead_of_base: true,
                changed_paths: Vec::new(),
                modified_tsf_toml: None,
            })
        })
    }

    fn validate_review_anchor<'a>(
        &'a self,
        _repo: &'a str,
        _path: &'a str,
        _start_line: i64,
        _end_line: i64,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

/// Live Runner `GuestFileReader` reading artifacts over the [`Runner`] trait seam.
pub struct RunnerGuestFileReader {
    runner: Arc<dyn Runner>,
    container_name: String,
    allowed_prefixes: Vec<String>,
}

impl RunnerGuestFileReader {
    pub fn new(runner: impl Into<Arc<dyn Runner>>, container_name: impl Into<String>) -> Self {
        Self {
            runner: runner.into(),
            container_name: container_name.into(),
            allowed_prefixes: vec![
                "/workspace/".into(),
                "/tmp/".into(),
                "/run/".into(),
                "/home/runner/".into(),
                "/Users/admin/".into(),
                "/private/tmp/".into(),
                "/var/folders/".into(),
                "/private/var/folders/".into(),
            ],
        }
    }
}

impl GuestFileReader for RunnerGuestFileReader {
    fn read_guest_file<'a>(
        &'a self,
        guest_path: &'a str,
        max_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + 'a>> {
        Box::pin(async move {
            validate_guest_artifact_path(guest_path, &self.allowed_prefixes)?;
            self.runner
                .read_file_from_guest(&self.container_name, guest_path, max_bytes)
                .await
                .map_err(|e| e.to_string())
        })
    }
}

/// Live Runner `GuestProposalValidator` inspecting `/workspace/<repo>` (plus any staged
/// `companion_working` sibling checkouts) via the [`Runner`] trait seam.
pub struct RunnerGuestProposalValidator {
    runner: Arc<dyn Runner>,
    container_name: String,
    repo_workdir: String,
    base_sha: String,
    head_sha: Option<String>,
    expected_owner: Option<String>,
    expected_repo: Option<String>,
    companions: Vec<CompanionCheckoutSpec>,
}

impl RunnerGuestProposalValidator {
    pub fn new(
        runner: impl Into<Arc<dyn Runner>>,
        container_name: impl Into<String>,
        repo_workdir: impl Into<String>,
        base_sha: impl Into<String>,
    ) -> Self {
        Self {
            runner: runner.into(),
            container_name: container_name.into(),
            repo_workdir: repo_workdir.into(),
            base_sha: base_sha.into(),
            head_sha: None,
            expected_owner: None,
            expected_repo: None,
            companions: Vec::new(),
        }
    }

    /// Pin `validate_review_anchor` diff checks to `head_sha` rather than mutable guest `HEAD`,
    /// preventing stray guest commits from spoofing review line anchors.
    pub fn with_head_sha(mut self, head_sha: impl Into<String>) -> Self {
        self.head_sha = Some(head_sha.into());
        self
    }

    /// Enforce that `finding.repo` matches the staged working checkout (`<repo>` or `<owner>/<repo>`).
    pub fn with_expected_repo(
        mut self,
        owner: impl Into<String>,
        repo: impl Into<String>,
    ) -> Self {
        self.expected_owner = Some(owner.into());
        self.expected_repo = Some(repo.into());
        self
    }

    /// Register sibling `companion_working` checkouts staged inside the Runner (`#34` AC 3).
    pub fn with_companion_checkouts(mut self, companions: Vec<CompanionCheckoutSpec>) -> Self {
        self.companions = companions;
        self
    }
}

async fn inspect_single_checkout_git_state(
    runner: &dyn Runner,
    container_name: &str,
    repo_workdir: &str,
    base_sha: &str,
    head_sha: Option<&str>,
) -> Result<GuestGitValidation, String> {
    // 1. Check working tree cleanliness (ignoring only TSF's ephemeral `.agents/{mcp_config.json,hooks.json}`).
    let status_out = runner
        .exec_shell(
            container_name,
            Some(repo_workdir),
            "git status --porcelain --untracked-files=all -- . ':!.agents/mcp_config.json' ':!.agents/hooks.json'",
        )
        .await
        .map_err(|e| format!("failed to check git status inside Runner ({repo_workdir}): {e}"))?;
    if status_out.exit_code != Some(0) {
        return Err(format!(
            "git status failed inside Runner ({repo_workdir}): {}",
            status_out.combined_output.trim()
        ));
    }
    let dirty_files: Vec<String> = status_out
        .combined_output
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.is_empty())
        .map(ToString::to_string)
        .collect();
    let working_tree_clean = dirty_files.is_empty();

    // 2. Check committed diff against starting checkout SHA (for Rework) and effective base SHA.
    //    Inspect both the incremental delta relative to `count_base` (`---TSF-DELTA---`,
    //    matching host `inspect_bundle_changed_paths` so empty/net-zero Rework commits are
    //    rejected in-turn rather than failing host publication, `#79`) AND the cumulative
    //    `eff_base..HEAD` file list (`---TSF-FILES---`, used for VerificationContract & policy checks).
    //    When Rework merges or rebases onto a newer `refs/remotes/origin/<base_branch>` (`#85`, `#90`),
    //    advance `eff_base` to `merge-base(origin/<branch>, HEAD)` so files modified only on the base
    //    branch by sibling PRs do not trip `ForbiddenPath` or `must_not_modify_globs`.
    let count_base = match head_sha {
        Some(h) if !h.is_empty() && h != base_sha => h,
        _ => base_sha,
    };
    let diff_script = format!(
        "eff_base={base}; \
         for r in $(git for-each-ref --format='%(refname)' refs/remotes/origin/ 2>/dev/null); do \
           mb=$(git merge-base \"$r\" HEAD 2>/dev/null) || continue; \
           if [ -n \"$mb\" ] && git merge-base --is-ancestor \"$eff_base\" \"$mb\" 2>/dev/null; then \
             eff_base=\"$mb\"; \
           fi; \
         done; \
         if git merge-base --is-ancestor {cb} HEAD 2>/dev/null; then \
            git rev-list --count {cb}..HEAD && echo '---TSF-DELTA---' && git diff --name-only {cb}..HEAD; \
         elif [ \"$(git rev-parse HEAD)\" != {cb} ]; then \
            git rev-list --count \"$eff_base\"..HEAD && echo '---TSF-DELTA---' && git diff --name-only \"$eff_base\"..HEAD; \
         else echo 0 && echo '---TSF-DELTA---'; fi && echo '---TSF-EFF-BASE---' && echo \"$eff_base\" && echo '---TSF-FILES---' && git diff --name-only \"$eff_base\"..HEAD",
        cb = shell_single_quote(count_base),
        base = shell_single_quote(base_sha),
    );
    let diff_out = runner
        .exec_shell(container_name, Some(repo_workdir), &diff_script)
        .await
        .map_err(|e| {
            format!("failed to inspect git commits inside Runner ({repo_workdir}): {e}")
        })?;
    if diff_out.exit_code != Some(0) {
        return Err(format!(
            "git diff against base_sha failed ({repo_workdir}): {}",
            diff_out.combined_output.trim()
        ));
    }
    let (pre_files_part, files_part) = diff_out
        .combined_output
        .split_once("---TSF-FILES---")
        .unwrap_or((diff_out.combined_output.as_str(), ""));
    let (head_part, eff_base_part) = match pre_files_part.split_once("---TSF-EFF-BASE---") {
        Some((h, eb)) => (h, Some(eb.trim())),
        None => (pre_files_part, None),
    };
    let (count_part, delta_part) = match head_part.split_once("---TSF-DELTA---") {
        Some((c, d)) => (c, Some(d)),
        None => (head_part, None),
    };
    let commit_count = count_part.trim().parse::<u64>().unwrap_or(0);
    let changed_paths: Vec<String> = files_part
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToString::to_string)
        .collect();
    let merged_newer_base = eff_base_part.is_some_and(|eb| !eb.is_empty() && eb != base_sha);
    let delta_non_empty = merged_newer_base
        || match delta_part {
            Some(d) => d.lines().any(|l| !l.trim().is_empty()),
            None => !changed_paths.is_empty(),
        };

    // 3. If `.tsf.toml` was modified, read HEAD:.tsf.toml for schema/non-empty checks validation.
    let modified_tsf_toml = if changed_paths.iter().any(|p| p == ".tsf.toml") {
        let show = runner
            .exec_shell(container_name, Some(repo_workdir), "git show HEAD:.tsf.toml")
            .await
            .map_err(|e| format!("failed to read HEAD:.tsf.toml ({repo_workdir}): {e}"))?;
        if show.exit_code == Some(0) {
            Some(show.combined_output)
        } else {
            Some(String::new())
        }
    } else {
        None
    };

    Ok(GuestGitValidation {
        working_tree_clean,
        dirty_files,
        has_commits_ahead_of_base: commit_count > 0 && delta_non_empty,
        changed_paths,
        modified_tsf_toml,
    })
}

fn repo_matches_slug(trimmed_repo: &str, owner: Option<&str>, repo: &str) -> bool {
    if trimmed_repo.eq_ignore_ascii_case(repo) {
        return true;
    }
    if let Some(o) = owner
        && !o.is_empty()
    {
        let full = format!("{o}/{repo}");
        if trimmed_repo.eq_ignore_ascii_case(&full) {
            return true;
        }
    }
    false
}

impl GuestProposalValidator for RunnerGuestProposalValidator {
    fn validate_git_state<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<GuestGitValidation, String>> + Send + 'a>> {
        Box::pin(async move {
            inspect_single_checkout_git_state(
                self.runner.as_ref(),
                &self.container_name,
                &self.repo_workdir,
                &self.base_sha,
                self.head_sha.as_deref(),
            )
            .await
        })
    }

    fn validate_companion_git_states<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<RepoGitValidation>, String>> + Send + 'a>> {
        Box::pin(async move {
            let mut out = Vec::with_capacity(self.companions.len());
            for comp in &self.companions {
                let git = inspect_single_checkout_git_state(
                    self.runner.as_ref(),
                    &self.container_name,
                    &comp.workdir,
                    &comp.base_sha,
                    comp.head_sha.as_deref(),
                )
                .await?;
                out.push(RepoGitValidation {
                    owner: comp.owner.clone(),
                    repo: comp.repo.clone(),
                    git,
                });
            }
            Ok(out)
        })
    }

    fn validate_review_anchor<'a>(
        &'a self,
        repo: &'a str,
        path: &'a str,
        start_line: i64,
        end_line: i64,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let trimmed_repo = repo.trim();
            let (target_workdir, target_base, target_ref) =
                if let Some(expected_repo) = &self.expected_repo {
                    if repo_matches_slug(
                        trimmed_repo,
                        self.expected_owner.as_deref(),
                        expected_repo,
                    ) {
                        (
                            self.repo_workdir.as_str(),
                            self.base_sha.as_str(),
                            self.head_sha.as_deref().unwrap_or("HEAD"),
                        )
                    } else if let Some(comp) = self.companions.iter().find(|c| {
                        repo_matches_slug(trimmed_repo, Some(c.owner.as_str()), &c.repo)
                    }) {
                        (
                            comp.workdir.as_str(),
                            comp.base_sha.as_str(),
                            comp.head_sha.as_deref().unwrap_or("HEAD"),
                        )
                    } else {
                        let mut allowed = vec![match &self.expected_owner {
                            Some(owner) if !owner.is_empty() => format!("{owner}/{expected_repo}"),
                            _ => expected_repo.clone(),
                        }];
                        for c in &self.companions {
                            allowed.push(format!("{}/{}", c.owner, c.repo));
                        }
                        return Err(format!(
                            "unknown repository '{trimmed_repo}' in review finding (expected one of working repos: {})",
                            allowed.join(", ")
                        ));
                    }
                } else {
                    (
                        self.repo_workdir.as_str(),
                        self.base_sha.as_str(),
                        self.head_sha.as_deref().unwrap_or("HEAD"),
                    )
                };

            let script = format!(
                "git diff --merge-base --unified=0 {} {} -- {}",
                shell_single_quote(target_base),
                shell_single_quote(target_ref),
                shell_single_quote(path),
            );
            let out = self
                .runner
                .exec_shell(&self.container_name, Some(target_workdir), &script)
                .await
                .map_err(|e| format!("failed to inspect git diff for '{path}': {e}"))?;
            if out.exit_code != Some(0) || out.combined_output.trim().is_empty() {
                return Err(format!(
                    "review anchor '{path}:{start_line}-{end_line}' is not present in git diff"
                ));
            }
            if diff_contains_line_range(&out.combined_output, start_line, end_line) {
                Ok(())
            } else {
                Err(format!(
                    "review anchor '{path}:{start_line}-{end_line}' does not overlap any changed diff hunk"
                ))
            }
        })
    }

    fn inspect_simplify_diff<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<SimplifyDiffStats, String>> + Send + 'a>> {
        Box::pin(async move {
            let count_base = match self.head_sha.as_deref() {
                Some(h) if !h.is_empty() && h != self.base_sha => h,
                _ => self.base_sha.as_str(),
            };
            let script = format!(
                "if ! git merge-base --is-ancestor {cb} HEAD 2>/dev/null; then \
                    echo 'ERR:non-ancestor'; exit 0; \
                 fi; \
                 git rev-list --count {cb}..HEAD && echo '---TSF-NUMSTAT---' && git diff --numstat {cb}..HEAD",
                cb = shell_single_quote(count_base),
            );
            let out = self
                .runner
                .exec_shell(&self.container_name, Some(&self.repo_workdir), &script)
                .await
                .map_err(|e| {
                    format!(
                        "failed to inspect simplify git diff inside Runner ({}): {e}",
                        self.repo_workdir
                    )
                })?;
            if out.exit_code != Some(0) {
                return Err(format!(
                    "simplify git diff inspection failed ({}): {}",
                    self.repo_workdir,
                    out.combined_output.trim()
                ));
            }
            let trimmed = out.combined_output.trim();
            if trimmed == "ERR:non-ancestor" {
                return Err(format!(
                    "Simplify commits must be append-only on top of {count_base} (HEAD is not a descendant of {count_base})"
                ));
            }
            let (count_part, numstat_part) = out
                .combined_output
                .split_once("---TSF-NUMSTAT---")
                .unwrap_or((out.combined_output.as_str(), ""));
            let commits_since = count_part.trim().parse::<u64>().unwrap_or(0);
            let (additions, deletions) = parse_git_numstat_totals(numstat_part);
            Ok(SimplifyDiffStats {
                base_ref: count_base.to_string(),
                commits_since,
                additions,
                deletions,
            })
        })
    }

    fn read_workflow_diff<'a>(
        &'a self,
        path: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<WorkflowDiffBlobs, String>> + Send + 'a>> {
        Box::pin(async move {
            let eff_base_script = format!(
                "eff_base={base}; \
                 for r in $(git for-each-ref --format='%(refname)' refs/remotes/origin/ 2>/dev/null); do \
                   mb=$(git merge-base \"$r\" HEAD 2>/dev/null) || continue; \
                   if [ -n \"$mb\" ] && git merge-base --is-ancestor \"$eff_base\" \"$mb\" 2>/dev/null; then \
                     eff_base=\"$mb\"; \
                   fi; \
                 done; \
                 echo \"$eff_base\"",
                base = shell_single_quote(&self.base_sha),
            );
            let eff_out = self
                .runner
                .exec_shell(&self.container_name, Some(&self.repo_workdir), &eff_base_script)
                .await
                .map_err(|e| format!("failed to resolve eff_base for workflow diff '{path}': {e}"))?;
            let eff_base = if eff_out.exit_code == Some(0) && !eff_out.combined_output.trim().is_empty() {
                eff_out.combined_output.trim().to_string()
            } else {
                self.base_sha.clone()
            };

            let base_spec = format!("{eff_base}:{path}");
            let base_out = self
                .runner
                .exec_shell(
                    &self.container_name,
                    Some(&self.repo_workdir),
                    &format!("git show {}", shell_single_quote(&base_spec)),
                )
                .await
                .map_err(|e| format!("failed to read base workflow '{path}': {e}"))?;
            let base_yaml = (base_out.exit_code == Some(0)).then_some(base_out.combined_output);

            let head_spec = format!("HEAD:{path}");
            let head_out = self
                .runner
                .exec_shell(
                    &self.container_name,
                    Some(&self.repo_workdir),
                    &format!("git show {}", shell_single_quote(&head_spec)),
                )
                .await
                .map_err(|e| format!("failed to read HEAD workflow '{path}': {e}"))?;
            let head_yaml = (head_out.exit_code == Some(0)).then_some(head_out.combined_output);

            Ok(Some((base_yaml, head_yaml)))
        })
    }
}

/// Callback invoked synchronously when `record_discovery` succeeds so `ExecuteAgentRun`
/// triggers an immediate Temporal heartbeat.
pub type BrokerHeartbeatCallback = Arc<dyn Fn(&str) + Send + Sync>;

/// Configuration for [`HostMcpBroker`].
pub struct HostMcpBrokerConfig {
    pub run_id: RunId,
    pub project_id: String,
    pub role: AgentTaskRole,
    pub state_dir: PathBuf,
    pub max_screenshots: usize,
    pub immutable_globs: Vec<String>,
    pub ledger: Arc<Mutex<RunsLedger>>,
    pub context_data: BrokerContextData,
    pub guest_files: Arc<dyn GuestFileReader>,
    pub proposal_validator: Arc<dyn GuestProposalValidator>,
    pub on_heartbeat: Option<BrokerHeartbeatCallback>,
}

/// Metadata recorded for one artifact staged via `stage_artifact`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedArtifactRecord {
    pub artifact_id: String,
    pub alt: String,
    pub host_path: PathBuf,
    pub bytes: usize,
}

#[derive(Default)]
struct BrokerMutableState {
    staged_artifacts: BTreeMap<String, StagedArtifactRecord>,
    total_artifact_bytes: usize,
    accepted_proposal: Option<RunProposal>,
    discoveries_recorded: usize,
    mcp_calls: usize,
}

struct BrokerInner {
    run_id: RunId,
    project_id: String,
    workitem_id: Mutex<Option<String>>,
    role: AgentTaskRole,
    state_dir: PathBuf,
    max_screenshots: usize,
    immutable_globs: Vec<String>,
    allowed_write_globs: Mutex<Vec<String>>,
    require_pr_screenshots_on_globs: Mutex<Vec<String>>,
    companion_policies: Mutex<BTreeMap<String, CompanionRepoBrokerPolicy>>,
    verification_contract: Mutex<Option<VerificationContract>>,
    base_repo_policy: Mutex<(Option<RepoConfig>, AutonomyMode)>,
    wayfinder_mode: Mutex<Option<tsf_policy::wayfinder::WayfinderTicketMode>>,
    ledger: Arc<Mutex<RunsLedger>>,
    context_data: BrokerContextData,
    guest_files: Arc<dyn GuestFileReader>,
    proposal_validator: Arc<dyn GuestProposalValidator>,
    on_heartbeat: Option<BrokerHeartbeatCallback>,
    state: Mutex<BrokerMutableState>,
}

/// Five-tool `rmcp` Host-Brokered MCP server enforcing the Role Read/Write Grant Matrix
/// and synchronous in-turn proposal validation (Spec §1.5, ADR-0011).
#[derive(Clone)]
pub struct HostMcpBroker {
    inner: Arc<BrokerInner>,
    tool_router: ToolRouter<Self>,
}

impl HostMcpBroker {
    pub fn new(cfg: HostMcpBrokerConfig) -> Self {
        Self {
            inner: Arc::new(BrokerInner {
                run_id: cfg.run_id,
                project_id: cfg.project_id,
                workitem_id: Mutex::new(None),
                role: cfg.role,
                state_dir: cfg.state_dir,
                max_screenshots: cfg.max_screenshots,
                immutable_globs: cfg.immutable_globs,
                allowed_write_globs: Mutex::new(Vec::new()),
                require_pr_screenshots_on_globs: Mutex::new(Vec::new()),
                companion_policies: Mutex::new(BTreeMap::new()),
                verification_contract: Mutex::new(None),
                base_repo_policy: Mutex::new((None, AutonomyMode::HumanMerge)),
                wayfinder_mode: Mutex::new(None),
                ledger: cfg.ledger,
                context_data: cfg.context_data,
                guest_files: cfg.guest_files,
                proposal_validator: cfg.proposal_validator,
                on_heartbeat: cfg.on_heartbeat,
                state: Mutex::new(BrokerMutableState::default()),
            }),
            tool_router: Self::tool_router(),
        }
    }

    /// Attach the owning `workitem_id` so `discovery@1` ledger events link back to the Work item (`#42`).
    pub fn with_workitem_id(self, workitem_id: Option<String>) -> Self {
        *self
            .inner
            .workitem_id
            .lock()
            .expect("poisoned workitem_id lock") = workitem_id;
        self
    }

    /// Restrict `submit_proposal` git commits strictly to `globs` (used by
    /// `AgentTaskRole::PublicRelease` to confine doc updates to `public_owned_paths`, `#45` AC 2).
    pub fn with_allowed_write_globs(self, globs: Vec<String>) -> Self {
        *self
            .inner
            .allowed_write_globs
            .lock()
            .expect("poisoned allowed write globs lock") = globs;
        self
    }

    /// Enforce `.tsf.toml` `[evidence].require_pr_screenshots_on_globs` synchronously inside
    /// `submit_proposal(CodeChange)` (`#34` AC 2).
    pub fn with_require_pr_screenshots_on_globs(self, globs: Vec<String>) -> Self {
        *self
            .inner
            .require_pr_screenshots_on_globs
            .lock()
            .expect("poisoned screenshot globs lock") = globs;
        self
    }

    /// Configure per-repo `immutable_globs` and `require_pr_screenshots_on_globs` for staged
    /// `companion_working` checkouts (`#34` AC 3).
    pub fn with_companion_repo_policies(
        self,
        policies: BTreeMap<String, CompanionRepoBrokerPolicy>,
    ) -> Self {
        *self
            .inner
            .companion_policies
            .lock()
            .expect("poisoned companion policies lock") = policies;
        self
    }

    /// Bind an immutable per-Work-item [`VerificationContract`] so `submit_proposal(CodeChange)`
    /// synchronously enforces `expected_change_kind`, `must_touch_globs`, and `must_not_modify_globs`
    /// in-turn (`#46` AC 1).
    pub fn with_verification_contract(self, contract: Option<VerificationContract>) -> Self {
        *self
            .inner
            .verification_contract
            .lock()
            .expect("poisoned verification contract lock") = contract;
        self
    }

    /// Bind `base_sha`'s `.tsf.toml` policy floor and Project [`AutonomyMode`] so gate relaxations
    /// under `autonomous_squash` are rejected synchronously with `ForbiddenPath` (`#46` AC 2).
    pub fn with_base_repo_policy(
        self,
        base_repo_cfg: Option<RepoConfig>,
        autonomy_mode: AutonomyMode,
    ) -> Self {
        *self
            .inner
            .base_repo_policy
            .lock()
            .expect("poisoned base repo policy lock") = (base_repo_cfg, autonomy_mode);
        self
    }

    /// Bind the active [`WayfinderTicketMode`] (`wayfinder:{map,grilling,research}`) so
    /// `submit_proposal(WayfinderTurn)` synchronously enforces AFK research constraints and
    /// domain-doc / ADR / research commit path boundaries in-turn (`#48` AC 2 & AC 3).
    pub fn with_wayfinder_mode(
        self,
        mode: Option<tsf_policy::wayfinder::WayfinderTicketMode>,
    ) -> Self {
        *self
            .inner
            .wayfinder_mode
            .lock()
            .expect("poisoned wayfinder mode lock") = mode;
        self
    }

    /// Return the validated `RunProposal` accepted by `submit_proposal`, if any.
    pub fn accepted_proposal(&self) -> Option<RunProposal> {
        self.inner
            .state
            .lock()
            .expect("poisoned broker state")
            .accepted_proposal
            .clone()
    }

    /// Return all artifacts staged via `stage_artifact` during this Run.
    pub fn staged_artifacts(&self) -> Vec<StagedArtifactRecord> {
        self.inner
            .state
            .lock()
            .expect("poisoned broker state")
            .staged_artifacts
            .values()
            .cloned()
            .collect()
    }

    /// Return total MCP tool invocations observed on this broker (verifies MCP liveness on `agy`, Invariant 6).
    pub fn mcp_call_count(&self) -> usize {
        self.inner
            .state
            .lock()
            .expect("poisoned broker state")
            .mcp_calls
    }

    /// Return count of discoveries persisted via `record_discovery` during this Run.
    pub fn discoveries_recorded(&self) -> usize {
        self.inner
            .state
            .lock()
            .expect("poisoned broker state")
            .discoveries_recorded
    }

    fn note_call(&self) {
        self.inner
            .state
            .lock()
            .expect("poisoned broker state")
            .mcp_calls += 1;
    }
}

#[tool_router]
impl HostMcpBroker {
    #[tool(
        name = "get_context",
        description = "Read paginated Work item context slices (issue_comments, pr_threads, commits, discoveries, ci_health) subject to the Task role grant matrix.",
        annotations(read_only_hint = true)
    )]
    async fn get_context(
        &self,
        Parameters(params): Parameters<GetContextParams>,
    ) -> Result<CallToolResult, McpError> {
        self.note_call();
        if !can_read_context_stream(self.inner.role, params.kind) {
            return Err(McpError::invalid_params(
                format!(
                    "PermissionDenied: role '{}' is not permitted to read context stream '{}'",
                    self.inner.role.as_str(),
                    params.kind.as_str()
                ),
                None,
            ));
        }

        let cursor = params.cursor.unwrap_or(0).max(0) as usize;
        let limit = params.limit.unwrap_or(20).clamp(1, 50) as usize;

        let items: Vec<ContextItem> = match params.kind {
            ContextStreamKind::IssueComments => self.inner.context_data.issue_comments.clone(),
            ContextStreamKind::PrThreads => match params.filter {
                Some(ContextFilter::Unresolved) => self
                    .inner
                    .context_data
                    .pr_threads
                    .iter()
                    .filter(|i| i.unresolved)
                    .cloned()
                    .collect(),
                _ => self.inner.context_data.pr_threads.clone(),
            },
            ContextStreamKind::Commits => self.inner.context_data.commits.clone(),
            ContextStreamKind::Discoveries => {
                let now_ms = now_unix_ms();
                let guard = self.inner.ledger.lock().expect("poisoned ledger lock");
                let rows = guard
                    .list_active_discoveries(&self.inner.project_id, now_ms, 500)
                    .map_err(|e| McpError::internal_error(e.to_string(), None))?;
                rows.into_iter()
                    .map(|r| ContextItem {
                        id: r.discovery_id,
                        summary: format!("[{}:{}] {}", r.kind, r.repo, r.summary),
                        unresolved: false,
                    })
                    .collect()
            }
            ContextStreamKind::CiHealth => {
                let now_ms = now_unix_ms();
                let guard = self.inner.ledger.lock().expect("poisoned ledger lock");
                let rows = guard
                    .list_rolling_ci_health(&self.inner.project_id, None, now_ms, 500)
                    .map_err(|e| McpError::internal_error(e.to_string(), None))?;
                rows.into_iter()
                    .map(|r| ContextItem {
                        id: format!("ci-{}", r.sighting_id),
                        summary: format!(
                            "[{}] {} step={} duration={}ms fault={:?}",
                            r.event_kind, r.repo, r.step_name, r.duration_ms, r.fault_code
                        ),
                        unresolved: false,
                    })
                    .collect()
            }
        };

        let total = items.len();
        let page: Vec<ContextItem> = items.into_iter().skip(cursor).take(limit).collect();
        let next_cursor = if cursor + page.len() < total {
            Some((cursor + page.len()) as i64)
        } else {
            None
        };

        let payload = serde_json::json!({
            "kind": params.kind.as_str(),
            "total": total as i64,
            "cursor": cursor as i64,
            "next_cursor": next_cursor,
            "items": page,
        });
        Ok(CallToolResult::success(vec![ContentBlock::text(
            payload.to_string(),
        )]))
    }

    #[tool(
        name = "get_check_log",
        description = "Read bounded slices of failing tsf/check logs filtered by step, regex/substring, start_line, and max_lines.",
        annotations(read_only_hint = true)
    )]
    async fn get_check_log(
        &self,
        Parameters(params): Parameters<GetCheckLogParams>,
    ) -> Result<CallToolResult, McpError> {
        self.note_call();
        if !can_call_tool(self.inner.role, McpToolKind::GetCheckLog) {
            return Err(McpError::invalid_params(
                format!(
                    "PermissionDenied: role '{}' is not permitted to call get_check_log",
                    self.inner.role.as_str()
                ),
                None,
            ));
        }

        let start_line = params.start_line.unwrap_or(1).max(1) as usize;
        let max_lines = params.max_lines.unwrap_or(80).clamp(1, 200) as usize;

        let raw_log: String = if let Some(step) = &params.step {
            match self.inner.context_data.check_logs.get(step) {
                Some(log) => log.clone(),
                None => {
                    return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                        "check log for step '{step}' not found (available: {:?})",
                        self.inner
                            .context_data
                            .check_logs
                            .keys()
                            .collect::<Vec<_>>()
                    ))]));
                }
            }
        } else {
            self.inner
                .context_data
                .check_logs
                .iter()
                .map(|(k, v)| format!("=== step: {k} ===\n{v}"))
                .collect::<Vec<_>>()
                .join("\n")
        };

        let filter_pat = params
            .regex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let mut matched = Vec::new();
        for (idx, line) in raw_log.lines().enumerate() {
            let line_no = idx + 1;
            if line_no < start_line {
                continue;
            }
            if let Some(pat) = filter_pat
                && !matches_log_filter(line, pat)
            {
                continue;
            }
            matched.push(format!("{line_no}: {line}"));
            if matched.len() >= max_lines {
                break;
            }
        }

        Ok(CallToolResult::success(vec![ContentBlock::text(
            matched.join("\n"),
        )]))
    }

    #[tool(
        name = "record_discovery",
        description = "Persist a bounded (<= 1 KiB) Evidence blackboard discovery to runs-ledger.db and trigger a Temporal heartbeat so insights survive timeouts."
    )]
    async fn record_discovery(
        &self,
        Parameters(params): Parameters<RecordDiscoveryParams>,
    ) -> Result<CallToolResult, McpError> {
        self.note_call();
        if !can_call_tool(self.inner.role, McpToolKind::RecordDiscovery) {
            return Err(McpError::invalid_params(
                format!(
                    "PermissionDenied: role '{}' is not permitted to call record_discovery",
                    self.inner.role.as_str()
                ),
                None,
            ));
        }

        if params.repo.trim().is_empty() {
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                "record_discovery.repo must not be empty",
            )]));
        }
        let summary = params.summary.trim();
        if summary.is_empty() {
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                "record_discovery.summary must not be empty",
            )]));
        }
        if summary.len() > MAX_DISCOVERY_SUMMARY_BYTES {
            return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                "record_discovery.summary length {} bytes exceeds 1 KiB ({MAX_DISCOVERY_SUMMARY_BYTES} bytes) cap",
                summary.len()
            ))]));
        }

        let normalized_paths = normalize_discovery_paths(&params.paths);
        if normalized_paths.is_empty() {
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                "record_discovery.paths must contain at least one repository-relative path",
            )]));
        }

        let now_ms = now_unix_ms();
        let clean_symbol = params
            .symbol
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let paths_json = serde_json::to_string(&normalized_paths).unwrap_or_else(|_| "[]".into());
        let anchor_hash = compute_discovery_anchor_hash(
            &self.inner.project_id,
            params.repo.trim(),
            params.kind,
            &normalized_paths,
            clean_symbol.as_deref(),
        );
        let discovery_id = discovery_id_from_anchor_hash(&anchor_hash);

        let row = DiscoveryRow {
            discovery_id: discovery_id.clone(),
            project_id: self.inner.project_id.clone(),
            repo: params.repo.trim().to_string(),
            kind: params.kind.as_str().to_string(),
            anchor_hash,
            paths_json,
            symbol: clean_symbol,
            summary: summary.to_string(),
            status: "active".into(),
            source_run_ulid: self.inner.run_id.to_string(),
            created_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(DISCOVERY_TTL_MS),
        };

        let workitem_id = self
            .inner
            .workitem_id
            .lock()
            .expect("poisoned workitem_id lock")
            .clone();
        {
            let guard = self.inner.ledger.lock().expect("poisoned ledger lock");
            guard
                .record_discovery_with_event(&row, workitem_id.as_deref())
                .map_err(|e| McpError::internal_error(format!("ledger write failed: {e}"), None))?;
        }
        {
            let mut st = self.inner.state.lock().expect("poisoned broker state");
            st.discoveries_recorded += 1;
        }
        if let Some(cb) = &self.inner.on_heartbeat {
            cb(&format!("discovery:{discovery_id}"));
        }

        Ok(CallToolResult::success(vec![ContentBlock::text(
            serde_json::json!({
                "status": "recorded",
                "discovery_id": discovery_id,
            })
            .to_string(),
        )]))
    }

    #[tool(
        name = "stage_artifact",
        description = "Stage a PNG, WebP, or SVG artifact from the Runner to the host Run archive (<= 4 MiB/file, <= 16 MiB/Run) and return a Markdown tsf-artifact:// reference."
    )]
    async fn stage_artifact(
        &self,
        Parameters(params): Parameters<StageArtifactParams>,
    ) -> Result<CallToolResult, McpError> {
        self.note_call();
        if !can_call_tool(self.inner.role, McpToolKind::StageArtifact) {
            return Err(McpError::invalid_params(
                format!(
                    "PermissionDenied: role '{}' is not permitted to call stage_artifact",
                    self.inner.role.as_str()
                ),
                None,
            ));
        }

        let alt = params.alt.trim();
        if alt.is_empty() {
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                "stage_artifact.alt must not be empty",
            )]));
        }

        let bytes = match self
            .inner
            .guest_files
            .read_guest_file(&params.guest_path, MAX_ARTIFACT_FILE_BYTES)
            .await
        {
            Ok(b) => b,
            Err(msg) => {
                return Ok(CallToolResult::error(vec![ContentBlock::text(msg)]));
            }
        };

        if bytes.len() > MAX_ARTIFACT_FILE_BYTES {
            return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                "artifact exceeds per-file 4 MiB cap ({} bytes)",
                bytes.len()
            ))]));
        }

        let Some(format) = detect_artifact_format(&bytes) else {
            return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                "unsupported artifact format for '{}': magic bytes must be PNG, WebP, or SVG",
                params.guest_path
            ))]));
        };

        let digest = sha256_hex(&bytes);
        let artifact_id = format!("{digest}.{}", format.extension());

        {
            let st = self.inner.state.lock().expect("poisoned broker state");
            if !st.staged_artifacts.contains_key(&artifact_id) {
                if st.staged_artifacts.len() >= self.inner.max_screenshots {
                    return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                        "artifact count limit reached (max_screenshots = {})",
                        self.inner.max_screenshots
                    ))]));
                }
                if st.total_artifact_bytes.saturating_add(bytes.len()) > MAX_ARTIFACT_RUN_BYTES {
                    return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                        "aggregate artifact size would exceed 16 MiB per-Run cap (current {} + {} bytes)",
                        st.total_artifact_bytes,
                        bytes.len()
                    ))]));
                }
            }
        }

        let artifacts_dir = self
            .inner
            .state_dir
            .join("runs")
            .join(self.inner.run_id.to_string())
            .join("artifacts");
        fs::create_dir_all(&artifacts_dir)
            .map_err(|e| McpError::internal_error(format!("mkdir artifacts failed: {e}"), None))?;
        let _ = fs::set_permissions(&artifacts_dir, fs::Permissions::from_mode(0o700));
        let dest_path = artifacts_dir.join(&artifact_id);
        atomic_write_0600(&dest_path, &bytes)
            .map_err(|e| McpError::internal_error(format!("write artifact failed: {e}"), None))?;

        {
            let mut st = self.inner.state.lock().expect("poisoned broker state");
            if !st.staged_artifacts.contains_key(&artifact_id) {
                st.total_artifact_bytes = st.total_artifact_bytes.saturating_add(bytes.len());
                st.staged_artifacts.insert(
                    artifact_id.clone(),
                    StagedArtifactRecord {
                        artifact_id: artifact_id.clone(),
                        alt: alt.to_string(),
                        host_path: dest_path,
                        bytes: bytes.len(),
                    },
                );
            }
        }

        Ok(CallToolResult::success(vec![ContentBlock::text(format!(
            "![{alt}](tsf-artifact://{artifact_id})"
        ))]))
    }

    #[tool(
        name = "submit_proposal",
        description = "Synchronously validate and submit the final role-locked RunProposal before exiting the Run. Returns actionable errors if git state, path boundaries, .tsf.toml, artifacts, or schema constraints fail."
    )]
    async fn submit_proposal(
        &self,
        Parameters(params): Parameters<SubmitProposalParams>,
    ) -> Result<CallToolResult, McpError> {
        self.note_call();
        let proposal = params.proposal;

        let staged_ids: BTreeSet<String> = {
            let st = self.inner.state.lock().expect("poisoned broker state");
            st.staged_artifacts.keys().cloned().collect()
        };
        let (ci_automation_cfg, governance_cfg): (
            Option<CiAutomationConfig>,
            Option<tsf_policy::config::GovernanceConfig>,
        ) = {
            let guard = self
                .inner
                .base_repo_policy
                .lock()
                .expect("poisoned base repo policy lock");
            (
                guard.0.as_ref().map(|c| c.ci_automation.clone()),
                guard.0.as_ref().map(|c| c.governance.clone()),
            )
        };
        let contract_must_touch_globs: Vec<String> = self
            .inner
            .verification_contract
            .lock()
            .expect("poisoned verification contract lock")
            .as_ref()
            .map(|c| c.must_touch_globs.clone())
            .unwrap_or_default();

        if let Err(errs) = validate_proposal_structure_with_ci_config(
            self.inner.role,
            &proposal,
            &staged_ids,
            ci_automation_cfg.as_ref(),
        ) {
            let joined = errs.join("; ");
            if joined.contains("PermissionDenied") {
                return Err(McpError::invalid_params(joined, None));
            }
            return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                "proposal validation failed — fix and call submit_proposal again: {joined}"
            ))]));
        }

        if let Err(errs) = validate_proposal_must_touch_globs_against_immutable(
            &proposal,
            &self.inner.immutable_globs,
        ) {
            let joined = errs.join("; ");
            return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                "proposal validation failed — fix and call submit_proposal again: {joined}"
            ))]));
        }

        if proposal.requires_git_commits() {
            let git_state = match self.inner.proposal_validator.validate_git_state().await {
                Ok(g) => g,
                Err(err) => {
                    return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                        "git validation error: {err}"
                    ))]));
                }
            };
            let companion_states = match self
                .inner
                .proposal_validator
                .validate_companion_git_states()
                .await
            {
                Ok(c) => c,
                Err(err) => {
                    return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                        "companion git validation error: {err}"
                    ))]));
                }
            };

            let mut git_errors = Vec::new();
            if !git_state.working_tree_clean {
                git_errors.push(format!(
                    "working tree is not clean (commit or discard changes before submit_proposal): {}",
                    git_state.dirty_files.join(", ")
                ));
            }
            for comp in &companion_states {
                if !comp.git.working_tree_clean {
                    git_errors.push(format!(
                        "[{}] working tree is not clean (commit or discard changes before submit_proposal): {}",
                        comp.repo,
                        comp.git.dirty_files.join(", ")
                    ));
                }
            }

            let any_commits = git_state.has_commits_ahead_of_base
                || companion_states
                    .iter()
                    .any(|c| c.git.has_commits_ahead_of_base);
            if !any_commits {
                git_errors.push(
                    "no committed changes found ahead of base_sha/tip commit (zero commits or empty diff); stage and commit your changes before calling submit_proposal"
                        .into(),
                );
            }

            let code_change_opt = match &proposal {
                RunProposal::CodeChange(cc) => Some(cc),
                RunProposal::ClimbOutcome(climb) => climb.code_change.as_ref(),
                _ => None,
            };

            if !git_state.changed_paths.is_empty() {
                if let Err(path_errs) = validate_changed_paths_with_ci_policy(
                    &git_state.changed_paths,
                    &self.inner.immutable_globs,
                    ci_automation_cfg.as_ref(),
                    &contract_must_touch_globs,
                ) {
                    git_errors.extend(path_errs);
                } else if let Some(ci_cfg) = ci_automation_cfg.as_ref().filter(|c| c.enabled) {
                    for path in &git_state.changed_paths {
                        if !is_workflow_path(path) {
                            continue;
                        }
                        match self.inner.proposal_validator.read_workflow_diff(path).await {
                            Ok(Some((base_yaml, Some(head_yaml)))) => {
                                if let Err(wf_errs) = validate_ci_workflow_policy_diff(
                                    path,
                                    base_yaml.as_deref(),
                                    &head_yaml,
                                    ci_cfg,
                                ) {
                                    git_errors.extend(wf_errs);
                                }
                            }
                            Ok(Some((_, None))) => {
                                git_errors.push(format!(
                                    "ForbiddenPath: deleting workflow file '{path}' is forbidden by [ci_automation] policy"
                                ));
                            }
                            Ok(None) => {}
                            Err(err) => {
                                git_errors.push(format!(
                                    "ForbiddenPath: failed to inspect workflow '{path}': {err}"
                                ));
                            }
                        }
                    }
                }
                if let Some(ref gov_cfg) = governance_cfg
                    && let Err(lic_errs) = tsf_policy::governance::validate_protected_license_paths(
                        &git_state.changed_paths,
                        gov_cfg,
                    )
                {
                    git_errors.extend(lic_errs);
                }
                let allowed_globs = self
                    .inner
                    .allowed_write_globs
                    .lock()
                    .expect("poisoned allowed write globs lock")
                    .clone();
                if !allowed_globs.is_empty()
                    && let Err(write_errs) = tsf_policy::public_release::validate_allowed_write_paths(
                        &git_state.changed_paths,
                        &allowed_globs,
                    )
                {
                    git_errors.extend(write_errs);
                }
                if let Some(raw_toml) = &git_state.modified_tsf_toml {
                    if let Err(toml_err) = validate_tsf_toml_update(raw_toml) {
                        git_errors.push(format!("invalid .tsf.toml update: {toml_err}"));
                    } else if let Ok(head_cfg) = RepoConfig::from_toml_str(raw_toml) {
                        let (base_cfg_opt, autonomy_mode) = self
                            .inner
                            .base_repo_policy
                            .lock()
                            .expect("poisoned base repo policy lock")
                            .clone();
                        let floor = evaluate_base_anchored_repo_config(
                            base_cfg_opt.as_ref(),
                            &head_cfg,
                            autonomy_mode,
                        );
                        if floor.rejected_fault == Some(FaultCode::ForbiddenPath) {
                            git_errors.push(format!(
                                "ForbiddenPath: .tsf.toml relaxes base_sha policy floor under autonomous_squash: {}",
                                floor.relaxations.join("; ")
                            ));
                        }
                    }
                }
                if let Some(cc) = code_change_opt {
                    let primary_screen_globs = self
                        .inner
                        .require_pr_screenshots_on_globs
                        .lock()
                        .expect("poisoned screenshot globs lock")
                        .clone();
                    if let Err(screen_errs) = validate_required_screenshots(
                        &git_state.changed_paths,
                        &primary_screen_globs,
                        cc,
                        &staged_ids,
                    ) {
                        git_errors.extend(screen_errs);
                    }
                }
            }

            let comp_policies = self
                .inner
                .companion_policies
                .lock()
                .expect("poisoned companion policies lock")
                .clone();
            for comp in &companion_states {
                if comp.git.changed_paths.is_empty() {
                    continue;
                }
                let full_slug = format!("{}/{}", comp.owner, comp.repo);
                let pol = comp_policies
                    .get(&comp.repo)
                    .or_else(|| comp_policies.get(&full_slug))
                    .cloned()
                    .unwrap_or_default();
                if let Err(path_errs) =
                    validate_changed_paths(&comp.git.changed_paths, &pol.immutable_globs)
                {
                    git_errors.extend(
                        path_errs
                            .into_iter()
                            .map(|e| format!("[{}] {e}", comp.repo)),
                    );
                }
                if let Some(raw_toml) = &comp.git.modified_tsf_toml
                    && let Err(toml_err) = validate_tsf_toml_update(raw_toml)
                {
                    git_errors.push(format!(
                        "[{}] invalid .tsf.toml update: {toml_err}",
                        comp.repo
                    ));
                }
                if let Some(cc) = code_change_opt
                    && let Err(screen_errs) = validate_required_screenshots(
                        &comp.git.changed_paths,
                        &pol.require_pr_screenshots_on_globs,
                        cc,
                        &staged_ids,
                    )
                {
                    git_errors.extend(
                        screen_errs
                            .into_iter()
                            .map(|e| format!("[{}] {e}", comp.repo)),
                    );
                }
            }

            if let Some(cc) = code_change_opt {
                let contract_opt = self
                    .inner
                    .verification_contract
                    .lock()
                    .expect("poisoned verification contract lock")
                    .clone();
                if let Some(contract) = &contract_opt {
                    let mut all_changed_paths = git_state.changed_paths.clone();
                    for comp in &companion_states {
                        for p in &comp.git.changed_paths {
                            all_changed_paths.push(p.clone());
                            all_changed_paths.push(format!("{}/{p}", comp.repo));
                        }
                    }
                    if let Err(failure) =
                        validate_code_change_against_contract(cc, &all_changed_paths, contract)
                    {
                        git_errors.extend(failure.errors);
                    }
                }
            }

            if !git_errors.is_empty() {
                return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                    "proposal validation failed — fix and call submit_proposal again: {}",
                    git_errors.join("; ")
                ))]));
            }
        }

        if let RunProposal::ReviewVerdict(rv) = &proposal {
            let mut anchor_errors = Vec::new();
            for finding in rv.blocking.iter().chain(rv.judgement_calls.iter()) {
                if let Err(err) = self
                    .inner
                    .proposal_validator
                    .validate_review_anchor(
                        &finding.repo,
                        &finding.path,
                        finding.start_line,
                        finding.end_line,
                    )
                    .await
                {
                    anchor_errors.push(err);
                }
            }
            if !anchor_errors.is_empty() {
                return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                    "review verdict anchor validation failed: {}",
                    anchor_errors.join("; ")
                ))]));
            }
        }

        if let RunProposal::JudgementCallDispositions(prop) = &proposal
            && !self.inner.context_data.expected_judgement_thread_ids.is_empty()
            && let Err(thread_errs) = tsf_policy::review::validate_expected_judgement_thread_ids(
                &self.inner.context_data.expected_judgement_thread_ids,
                prop,
            )
        {
            return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                "judgement call disposition thread coverage failed — fix and call submit_proposal again: {}",
                thread_errs.join("; ")
            ))]));
        }

        if let RunProposal::InceptionSlugs(slugs) = &proposal {
            let mut slug_errors = Vec::new();
            for opt in &slugs.candidates {
                if let Err(err) = self
                    .inner
                    .proposal_validator
                    .validate_inception_slug(&opt.slug)
                    .await
                {
                    slug_errors.push(err);
                }
            }
            if !slug_errors.is_empty() {
                return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                    "inception slug availability check failed — replace colliding slugs and call submit_proposal again: {}",
                    slug_errors.join("; ")
                ))]));
            }
        }

        if let RunProposal::WayfinderTurn(turn) = &proposal {
            let mut wf_errors = Vec::new();
            let active_mode = *self
                .inner
                .wayfinder_mode
                .lock()
                .expect("poisoned wayfinder mode lock");
            if let Some(mode) = active_mode
                && let Err(mode_errs) =
                    tsf_policy::wayfinder::validate_wayfinder_turn_for_mode(mode, turn)
            {
                wf_errors.extend(mode_errs);
            }

            if let Ok(git_state) = self.inner.proposal_validator.validate_git_state().await {
                if !git_state.working_tree_clean {
                    wf_errors.push(format!(
                        "working tree is not clean (commit or discard changes before submit_proposal): {}",
                        git_state.dirty_files.join(", ")
                    ));
                }
                if turn.action == tsf_policy::mcp::WayfinderAction::AskRound {
                    if git_state.has_commits_ahead_of_base {
                        wf_errors.push(
                            "Wayfinder ask_round turns must not create git commits; reset to base_sha or submit action=resolve_ticket"
                                .into(),
                        );
                    }
                } else if git_state.has_commits_ahead_of_base
                    && !git_state.changed_paths.is_empty()
                {
                    let mode_for_paths =
                        active_mode.unwrap_or(tsf_policy::wayfinder::WayfinderTicketMode::Map);
                    if let Err(path_errs) =
                        tsf_policy::wayfinder::validate_wayfinder_committed_paths(
                            mode_for_paths,
                            &git_state.changed_paths,
                            &self.inner.immutable_globs,
                        )
                    {
                        wf_errors.extend(path_errs);
                    }
                }
            }

            if !wf_errors.is_empty() {
                return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                    "wayfinder proposal validation failed — fix and call submit_proposal again: {}",
                    wf_errors.join("; ")
                ))]));
            }
        }

        if let RunProposal::SimplifyOutcome(prop) = &proposal {
            let git_state = match self.inner.proposal_validator.validate_git_state().await {
                Ok(g) => g,
                Err(err) => {
                    return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                        "simplify git validation error: {err}"
                    ))]));
                }
            };
            let diff_stats = match self.inner.proposal_validator.inspect_simplify_diff().await {
                Ok(s) => s,
                Err(err) => {
                    return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                        "simplify diff validation error: {err}"
                    ))]));
                }
            };
            let base_ref = if diff_stats.base_ref.is_empty() {
                "base commit"
            } else {
                diff_stats.base_ref.as_str()
            };

            let mut simplify_errors = Vec::new();
            if !git_state.working_tree_clean {
                if prop.changed {
                    simplify_errors.push(format!(
                        "working tree is not clean (commit or discard changes before submit_proposal): {}",
                        git_state.dirty_files.join(", ")
                    ));
                } else {
                    simplify_errors.push(format!(
                        "SimplifyOutcome(changed=false) rejected: working tree is not clean ({}). Either discard uncommitted changes (`git reset --hard {base_ref}`) or commit and submit changed=true.",
                        git_state.dirty_files.join(", ")
                    ));
                }
            }

            if !prop.changed {
                if diff_stats.commits_since > 0 {
                    simplify_errors.push(format!(
                        "SimplifyOutcome(changed=false) rejected: found {} commit(s) ahead of {base_ref}. Either revert to {base_ref} (`git reset --hard {base_ref}`) or submit changed=true.",
                        diff_stats.commits_since
                    ));
                }
            } else {
                if diff_stats.commits_since == 0 {
                    simplify_errors.push(format!(
                        "SimplifyOutcome(changed=true) rejected: found 0 commits ahead of {base_ref}. Commit your simplification changes cleanly or submit changed=false."
                    ));
                } else if diff_stats.deletions <= diff_stats.additions {
                    simplify_errors.push(format!(
                        "SimplifyOutcome(changed=true) rejected: diff must result in net less code (got +{} / -{} across {base_ref}..HEAD). Either simplify further so deletions strictly exceed additions, or reset to {base_ref} and submit changed=false.",
                        diff_stats.additions, diff_stats.deletions
                    ));
                }

                if !git_state.changed_paths.is_empty() {
                    if let Err(path_errs) = validate_changed_paths_with_ci_policy(
                        &git_state.changed_paths,
                        &self.inner.immutable_globs,
                        ci_automation_cfg.as_ref(),
                        &contract_must_touch_globs,
                    ) {
                        simplify_errors.extend(path_errs);
                    } else if let Some(ci_cfg) = ci_automation_cfg.as_ref().filter(|c| c.enabled) {
                        for path in &git_state.changed_paths {
                            if !is_workflow_path(path) {
                                continue;
                            }
                            match self.inner.proposal_validator.read_workflow_diff(path).await {
                                Ok(Some((base_yaml, Some(head_yaml)))) => {
                                    if let Err(wf_errs) = validate_ci_workflow_policy_diff(
                                        path,
                                        base_yaml.as_deref(),
                                        &head_yaml,
                                        ci_cfg,
                                    ) {
                                        simplify_errors.extend(wf_errs);
                                    }
                                }
                                Ok(Some((_, None))) => {
                                    simplify_errors.push(format!(
                                        "ForbiddenPath: deleting workflow file '{path}' is forbidden by [ci_automation] policy"
                                    ));
                                }
                                Ok(None) => {}
                                Err(err) => {
                                    simplify_errors.push(format!(
                                        "ForbiddenPath: failed to inspect workflow '{path}': {err}"
                                    ));
                                }
                            }
                        }
                    }
                    if let Some(raw_toml) = &git_state.modified_tsf_toml {
                        if let Err(toml_err) = validate_tsf_toml_update(raw_toml) {
                            simplify_errors.push(format!("invalid .tsf.toml update: {toml_err}"));
                        } else if let Ok(head_cfg) = RepoConfig::from_toml_str(raw_toml) {
                            let (base_cfg_opt, autonomy_mode) = self
                                .inner
                                .base_repo_policy
                                .lock()
                                .expect("poisoned base repo policy lock")
                                .clone();
                            let floor = evaluate_base_anchored_repo_config(
                                base_cfg_opt.as_ref(),
                                &head_cfg,
                                autonomy_mode,
                            );
                            if floor.rejected_fault == Some(FaultCode::ForbiddenPath) {
                                simplify_errors.push(format!(
                                    "ForbiddenPath: .tsf.toml relaxes base_sha policy floor under autonomous_squash: {}",
                                    floor.relaxations.join("; ")
                                ));
                            }
                        }
                    }
                }
            }

            if !simplify_errors.is_empty() {
                return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                    "simplify proposal validation failed — fix and call submit_proposal again: {}",
                    simplify_errors.join("; ")
                ))]));
            }
        }

        if let RunProposal::OptimizeOutcome(prop) = &proposal {
            let git_state = match self.inner.proposal_validator.validate_git_state().await {
                Ok(g) => g,
                Err(err) => {
                    return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                        "optimize git validation error: {err}"
                    ))]));
                }
            };
            let diff_stats = match self.inner.proposal_validator.inspect_simplify_diff().await {
                Ok(s) => s,
                Err(err) => {
                    return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                        "optimize diff validation error: {err}"
                    ))]));
                }
            };
            let base_ref = if diff_stats.base_ref.is_empty() {
                "base commit"
            } else {
                diff_stats.base_ref.as_str()
            };

            let mut opt_errors = Vec::new();
            if !git_state.working_tree_clean {
                opt_errors.push(format!(
                    "working tree is not clean (commit or discard changes before submit_proposal): {}",
                    git_state.dirty_files.join(", ")
                ));
            }
            match prop.status {
                tsf_policy::mcp::OptimizeStatus::Noop => {
                    if diff_stats.commits_since > 0 {
                        opt_errors.push(format!(
                            "OptimizeOutcome(status=noop) rejected: found {} commit(s) ahead of {base_ref}. Either revert to {base_ref} or submit status=optimized.",
                            diff_stats.commits_since
                        ));
                    }
                }
                tsf_policy::mcp::OptimizeStatus::Optimized => {
                    if diff_stats.commits_since == 0 {
                        opt_errors.push(format!(
                            "OptimizeOutcome(status=optimized) rejected: found 0 commits ahead of {base_ref}. Commit your optimization changes or submit status=noop."
                        ));
                    }
                    if !git_state.changed_paths.is_empty() {
                        if let Err(path_errs) = validate_changed_paths_with_ci_policy(
                            &git_state.changed_paths,
                            &self.inner.immutable_globs,
                            ci_automation_cfg.as_ref(),
                            &contract_must_touch_globs,
                        ) {
                            opt_errors.extend(path_errs);
                        } else if let Some(ci_cfg) =
                            ci_automation_cfg.as_ref().filter(|c| c.enabled)
                        {
                            for path in &git_state.changed_paths {
                                if !is_workflow_path(path) {
                                    continue;
                                }
                                match self.inner.proposal_validator.read_workflow_diff(path).await {
                                    Ok(Some((base_yaml, Some(head_yaml)))) => {
                                        if let Err(wf_errs) = validate_ci_workflow_policy_diff(
                                            path,
                                            base_yaml.as_deref(),
                                            &head_yaml,
                                            ci_cfg,
                                        ) {
                                            opt_errors.extend(wf_errs);
                                        }
                                    }
                                    Ok(Some((_, None))) => {
                                        opt_errors.push(format!(
                                            "ForbiddenPath: deleting workflow file '{path}' is forbidden by [ci_automation] policy"
                                        ));
                                    }
                                    Ok(None) => {}
                                    Err(err) => {
                                        opt_errors.push(format!(
                                            "ForbiddenPath: failed to inspect workflow '{path}': {err}"
                                        ));
                                    }
                                }
                            }
                        }
                        if let Some(raw_toml) = &git_state.modified_tsf_toml {
                            if let Err(toml_err) = validate_tsf_toml_update(raw_toml) {
                                opt_errors.push(format!("invalid .tsf.toml update: {toml_err}"));
                            } else if let Ok(head_cfg) = RepoConfig::from_toml_str(raw_toml) {
                                let (base_cfg_opt, autonomy_mode) = self
                                    .inner
                                    .base_repo_policy
                                    .lock()
                                    .expect("poisoned base repo policy lock")
                                    .clone();
                                let floor = evaluate_base_anchored_repo_config(
                                    base_cfg_opt.as_ref(),
                                    &head_cfg,
                                    autonomy_mode,
                                );
                                if floor.rejected_fault == Some(FaultCode::ForbiddenPath) {
                                    opt_errors.push(format!(
                                        "ForbiddenPath: .tsf.toml relaxes base_sha policy floor under autonomous_squash: {}",
                                        floor.relaxations.join("; ")
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            if !opt_errors.is_empty() {
                return Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                    "optimize proposal validation failed — fix and call submit_proposal again: {}",
                    opt_errors.join("; ")
                ))]));
            }
        }

        let variant = proposal.variant_name();
        {
            let mut st = self.inner.state.lock().expect("poisoned broker state");
            st.accepted_proposal = Some(proposal);
        }
        if let Some(cb) = &self.inner.on_heartbeat {
            cb(&format!("proposal:{variant}"));
        }

        Ok(CallToolResult::success(vec![ContentBlock::text(
            serde_json::json!({
                "status": "accepted",
                "variant": variant,
            })
            .to_string(),
        )]))
    }
}

impl HostMcpBroker {
    /// Return the subset of MCP tools visible to `self.inner.role` in `tools/list` and `get_tool`,
    /// with `get_context`'s description and `kind` JSON Schema enum narrowed strictly to the
    /// streams permitted for this role. Direct `tools/call` still routes through `self.tool_router`
    /// so any unauthorized invocation fails closed with `PermissionDenied`.
    fn visible_tools_for_role(&self) -> Vec<rmcp::model::Tool> {
        let role = self.inner.role;
        let allowed_streams: Vec<&'static str> = allowed_context_streams_for_role(role)
            .into_iter()
            .map(ContextStreamKind::as_str)
            .collect();
        self.tool_router
            .list_all()
            .into_iter()
            .filter(|tool| {
                McpToolKind::parse(tool.name.as_ref())
                    .is_none_or(|kind| can_call_tool(role, kind))
            })
            .map(|mut tool| {
                if tool.name.as_ref() == McpToolKind::GetContext.as_str() {
                    let stream_list = allowed_streams.join(", ");
                    tool.description = Some(
                        format!(
                            "Read paginated Work item context slices. Permitted streams for role '{}': {stream_list}.",
                            role.as_str()
                        )
                        .into(),
                    );
                    let mut schema = (*tool.input_schema).clone();
                    narrow_get_context_kind_enum(&mut schema, &allowed_streams);
                    tool.input_schema = Arc::new(schema);
                }
                tool
            })
            .collect()
    }
}

fn narrow_get_context_kind_enum(
    schema: &mut serde_json::Map<String, serde_json::Value>,
    allowed_streams: &[&str],
) {
    let enum_values: Vec<serde_json::Value> = allowed_streams
        .iter()
        .map(|s| serde_json::Value::String((*s).to_string()))
        .collect();
    for defs_key in ["$defs", "definitions"] {
        if let Some(defs) = schema.get_mut(defs_key).and_then(|v| v.as_object_mut())
            && let Some(kind_def) = defs
                .get_mut("ContextStreamKind")
                .and_then(|v| v.as_object_mut())
            && kind_def.contains_key("enum")
        {
            kind_def.insert("enum".into(), serde_json::Value::Array(enum_values.clone()));
        }
    }
    if let Some(props) = schema.get_mut("properties").and_then(|v| v.as_object_mut())
        && let Some(kind_prop) = props.get_mut("kind").and_then(|v| v.as_object_mut())
        && kind_prop.contains_key("enum")
    {
        kind_prop.insert("enum".into(), serde_json::Value::Array(enum_values));
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for HostMcpBroker {
    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::new(ServerCapabilities::builder().enable_tools().build());
        info.server_info = Implementation::new("tsf-host-mcp-broker", env!("CARGO_PKG_VERSION"));
        info.instructions = Some(format_role_mcp_instructions(self.inner.role, false));
        info
    }

    async fn list_tools(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ListToolsResult, McpError> {
        let supports_cache_hints = context
            .protocol_version()
            .is_some_and(|version| version >= rmcp::model::ProtocolVersion::V_2026_07_28);
        Ok(rmcp::model::ListToolsResult {
            result_type: Some(rmcp::model::ResultType::COMPLETE),
            tools: self.visible_tools_for_role(),
            meta: None,
            next_cursor: None,
            ttl_ms: supports_cache_hints.then_some(0),
            cache_scope: supports_cache_hints.then_some(rmcp::model::CacheScope::Public),
        })
    }

    fn get_tool(&self, name: &str) -> Option<rmcp::model::Tool> {
        self.visible_tools_for_role()
            .into_iter()
            .find(|tool| tool.name.as_ref() == name)
    }
}

/// Active host-side multiplexed reverse-pipe session bridging `{docker,tart} exec -i`
/// `tsf-mcp-relay serve` into concurrent in-memory `rmcp` `HostMcpBroker` `DuplexStream`s
/// with zero open TCP ports (Spec §1.5, ADR-0011).
pub struct McpRelaySession {
    child: Child,
    pump_task: JoinHandle<()>,
}

impl McpRelaySession {
    /// Spawn a `docker exec -i [-u <user>] <container> <relay_path> serve <sock_path>` bridge
    /// and wait for the exact `TSFMCP01` readiness magic.
    pub async fn spawn_docker_exec(
        docker_bin: &Path,
        container_name: &str,
        user: Option<&str>,
        relay_guest_path: &str,
        sock_path: &str,
        broker: HostMcpBroker,
    ) -> Result<Self, RelayError> {
        let mut cmd = TokioCommand::new(docker_bin);
        cmd.args(["exec", "-i"]);
        if let Some(u) = user {
            cmd.args(["-u", u]);
        }
        cmd.arg(container_name)
            .arg(relay_guest_path)
            .arg("serve")
            .arg(sock_path);
        Self::spawn_command(cmd, broker).await
    }

    /// Spawn a `tart exec -i <vm_name> <relay_path> serve <sock_path>` `vsock` bridge
    /// and wait for the exact `TSFMCP01` readiness magic (`#34` AC 1, ADR-0005, ADR-0011).
    pub async fn spawn_tart_exec(
        tart_bin: &Path,
        vm_name: &str,
        relay_guest_path: &str,
        sock_path: &str,
        broker: HostMcpBroker,
    ) -> Result<Self, RelayError> {
        let mut cmd = TokioCommand::new(tart_bin);
        cmd.args(["exec", "-i"])
            .arg(vm_name)
            .arg(relay_guest_path)
            .arg("serve")
            .arg(sock_path);
        Self::spawn_command(cmd, broker).await
    }

    /// Spawn any command running `tsf-mcp-relay serve <sock>` (used both in production
    /// `{docker,tart} exec -i` and hermetic host tests) and verify `TSFMCP01`.
    pub async fn spawn_command(
        mut cmd: TokioCommand,
        broker: HostMcpBroker,
    ) -> Result<Self, RelayError> {
        configure_isolated_process_group(&mut cmd);
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| RelayError::Protocol("relay child stdin unavailable".into()))?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| RelayError::Protocol("relay child stdout unavailable".into()))?;
        let stderr = child.stderr.take();

        // Wait for exact 8-byte `TSFMCP01` readiness magic before allowing CLI launch.
        let mut magic = [0u8; 8];
        match tokio::time::timeout(Duration::from_secs(10), stdout.read_exact(&mut magic)).await {
            Ok(Ok(_)) => {
                if &magic != RELAY_READY_MAGIC {
                    let _ = child.kill().await;
                    return Err(RelayError::Protocol(format!(
                        "unexpected relay magic {:?} (expected {:?})",
                        magic, RELAY_READY_MAGIC
                    )));
                }
            }
            Ok(Err(err)) => {
                let mut err_text = String::new();
                if let Some(mut se) = stderr {
                    let _ = se.read_to_string(&mut err_text).await;
                }
                let _ = child.kill().await;
                return Err(RelayError::Protocol(format!(
                    "relay exited before TSFMCP01 magic ({err}): {}",
                    err_text.trim()
                )));
            }
            Err(_) => {
                let _ = child.kill().await;
                return Err(RelayError::ReadyTimeout);
            }
        }

        // Drain stderr in background so pipe never fills.
        if let Some(mut se) = stderr {
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let _ = se.read_to_end(&mut buf).await;
            });
        }

        let shared_stdin = Arc::new(AsyncMutex::new(stdin));
        let pump_task = tokio::spawn(async move {
            let mut active_writers: HashMap<u32, tokio::io::WriteHalf<DuplexStream>> =
                HashMap::new();
            let mut header = [0u8; 9];

            loop {
                if stdout.read_exact(&mut header).await.is_err() {
                    break;
                }
                let stream_id = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
                let Ok(kind) = RelayFrameKind::from_u8(header[4]) else {
                    break;
                };
                let len = u32::from_be_bytes([header[5], header[6], header[7], header[8]]) as usize;
                if len > RELAY_MAX_FRAME_LEN {
                    break;
                }
                let mut payload = vec![0u8; len];
                if len > 0 && stdout.read_exact(&mut payload).await.is_err() {
                    break;
                }

                match kind {
                    RelayFrameKind::Open => {
                        let (bridge_side, mcp_side) = tokio::io::duplex(64 * 1024);
                        let (mut bridge_read, bridge_write) = tokio::io::split(bridge_side);
                        active_writers.insert(stream_id, bridge_write);

                        // Pump MCP server responses -> guest relay stdin frames.
                        let stdin_ref = Arc::clone(&shared_stdin);
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 16 * 1024];
                            loop {
                                match bridge_read.read(&mut buf).await {
                                    Ok(0) | Err(_) => {
                                        let _ = write_relay_frame(
                                            &stdin_ref,
                                            stream_id,
                                            RelayFrameKind::Close,
                                            &[],
                                        )
                                        .await;
                                        break;
                                    }
                                    Ok(n) => {
                                        if write_relay_frame(
                                            &stdin_ref,
                                            stream_id,
                                            RelayFrameKind::Data,
                                            &buf[..n],
                                        )
                                        .await
                                        .is_err()
                                        {
                                            break;
                                        }
                                    }
                                }
                            }
                        });

                        // Serve this logical stream with `HostMcpBroker` via `rmcp`.
                        let broker_clone = broker.clone();
                        tokio::spawn(async move {
                            if let Ok(running) = broker_clone.serve(mcp_side).await {
                                let _ = running.waiting().await;
                            }
                        });
                    }
                    RelayFrameKind::Data => {
                        if let Some(writer) = active_writers.get_mut(&stream_id)
                            && writer.write_all(&payload).await.is_err()
                        {
                            active_writers.remove(&stream_id);
                        }
                    }
                    RelayFrameKind::Close => {
                        if let Some(mut writer) = active_writers.remove(&stream_id) {
                            let _ = writer.shutdown().await;
                        }
                    }
                }
            }
        });

        Ok(Self { child, pump_task })
    }

    /// Cleanly terminate the reverse-pipe relay process and abort background tasks.
    pub async fn shutdown(mut self) {
        self.pump_task.abort();
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
    }
}

async fn write_relay_frame(
    stdin: &Arc<AsyncMutex<tokio::process::ChildStdin>>,
    stream_id: u32,
    kind: RelayFrameKind,
    payload: &[u8],
) -> Result<(), std::io::Error> {
    let mut header = [0u8; 9];
    header[0..4].copy_from_slice(&stream_id.to_be_bytes());
    header[4] = kind as u8;
    header[5..9].copy_from_slice(&(payload.len() as u32).to_be_bytes());

    let mut guard = stdin.lock().await;
    guard.write_all(&header).await?;
    if !payload.is_empty() {
        guard.write_all(payload).await?;
    }
    guard.flush().await
}

static RELAY_BUILD_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

/// Locate or build the native host `tsf-mcp-relay` binary (`aarch64-apple-darwin` on Apple Silicon).
pub fn locate_or_build_native_relay_binary() -> Result<PathBuf, RelayError> {
    if let Ok(override_path) = std::env::var(RELAY_MACOS_BIN_ENV) {
        let p = PathBuf::from(override_path);
        if p.is_file() {
            return Ok(p);
        }
    }

    let _guard = RELAY_BUILD_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .expect("poisoned relay build lock");

    let target_dir = resolve_cargo_target_dir();
    let candidate = target_dir.join("release").join("tsf-mcp-relay");
    let workspace_root = resolve_workspace_root()?;
    if is_relay_binary_fresh(&candidate, &workspace_root) {
        return Ok(candidate);
    }

    let mut cmd = StdCommand::new("cargo");
    cmd.args(["build", "--release", "-p", "tsf-mcp-relay"])
        .current_dir(&workspace_root)
        .env("CARGO_TARGET_DIR", &target_dir);
    let out = cmd.output()?;
    if !out.status.success() {
        return Err(RelayError::BuildFailed(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ));
    }
    if candidate.is_file() {
        Ok(candidate)
    } else {
        Err(RelayError::BuildFailed(format!(
            "expected built relay binary at {}",
            candidate.display()
        )))
    }
}

/// Locate or cross-compile the static `aarch64-unknown-linux-musl` `tsf-mcp-relay` binary
/// via `zig cc -target aarch64-linux-musl` + `-C link-self-contained=no` (Spec §1.3, §1.5).
pub fn locate_or_build_linux_musl_relay_binary() -> Result<PathBuf, RelayError> {
    if let Ok(override_path) = std::env::var(RELAY_LINUX_BIN_ENV) {
        let p = PathBuf::from(override_path);
        if p.is_file() {
            return Ok(p);
        }
    }

    let _guard = RELAY_BUILD_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .expect("poisoned relay build lock");

    let target_dir = resolve_cargo_target_dir();
    let candidate = target_dir
        .join("aarch64-unknown-linux-musl")
        .join("release")
        .join("tsf-mcp-relay");
    let workspace_root = resolve_workspace_root()?;
    if is_relay_binary_fresh(&candidate, &workspace_root) {
        return Ok(candidate);
    }

    let zig_wrapper = ensure_zig_musl_linker_wrapper(&target_dir)?;

    let mut cmd = StdCommand::new("cargo");
    cmd.args([
        "build",
        "--release",
        "-p",
        "tsf-mcp-relay",
        "--target",
        "aarch64-unknown-linux-musl",
    ])
    .current_dir(&workspace_root)
    .env("CARGO_TARGET_DIR", &target_dir)
    .env(
        "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER",
        &zig_wrapper,
    )
    .env("RUSTFLAGS", "-C link-self-contained=no");

    let out = cmd.output()?;
    if !out.status.success() {
        return Err(RelayError::BuildFailed(
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ));
    }
    if candidate.is_file() {
        Ok(candidate)
    } else {
        Err(RelayError::BuildFailed(format!(
            "expected cross-compiled musl relay binary at {}",
            candidate.display()
        )))
    }
}

fn is_relay_binary_fresh(candidate: &Path, workspace_root: &Path) -> bool {
    let Ok(bin_meta) = fs::metadata(candidate) else {
        return false;
    };
    if !bin_meta.is_file() {
        return false;
    }
    let Ok(bin_mtime) = bin_meta.modified() else {
        return false;
    };
    let src_main = workspace_root
        .join("crates")
        .join("tsf-mcp-relay")
        .join("src")
        .join("main.rs");
    match fs::metadata(src_main).and_then(|m| m.modified()) {
        Ok(src_mtime) => bin_mtime >= src_mtime,
        Err(_) => true,
    }
}

fn ensure_zig_musl_linker_wrapper(target_dir: &Path) -> Result<PathBuf, RelayError> {
    fs::create_dir_all(target_dir)?;
    let wrapper = target_dir.join("tsf-zig-cc-aarch64-musl.sh");
    // Filter out `-Wl,--fix-cortex-a53-843419` emitted by rustc for aarch64-linux-musl which
    // zig 0.17's ld wrapper does not recognize.
    let bash_script = r#"#!/bin/bash
filtered=()
for arg in "$@"; do
    case "$arg" in
        -Wl,--fix-cortex-a53-843419) continue ;;
        *) filtered+=("$arg") ;;
    esac
done
exec zig cc -target aarch64-linux-musl "${filtered[@]}"
"#;
    fs::write(&wrapper, bash_script)?;
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755))?;
    Ok(wrapper)
}

fn resolve_cargo_target_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("CARGO_TARGET_DIR")
        && !dir.trim().is_empty()
    {
        return PathBuf::from(dir);
    }
    if let Ok(root) = resolve_workspace_root() {
        return root.join("target");
    }
    std::env::temp_dir().join("tsf-relay-target")
}

fn resolve_workspace_root() -> Result<PathBuf, RelayError> {
    if let Ok(manifest_dir) = std::env::var("CARGO_MANIFEST_DIR") {
        let p = PathBuf::from(manifest_dir);
        for ancestor in p.ancestors() {
            if ancestor.join("crates").join("tsf-mcp-relay").is_dir() {
                return Ok(ancestor.to_path_buf());
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        for ancestor in cwd.ancestors() {
            if ancestor.join("crates").join("tsf-mcp-relay").is_dir() {
                return Ok(ancestor.to_path_buf());
            }
        }
    }
    Err(RelayError::BuildFailed(
        "could not locate workspace root containing crates/tsf-mcp-relay".into(),
    ))
}

fn validate_guest_artifact_path(guest_path: &str, allowed_prefixes: &[String]) -> Result<(), String> {
    if !guest_path.starts_with('/') {
        return Err(format!(
            "stage_artifact.guest_path '{guest_path}' must be an absolute path"
        ));
    }
    if guest_path.split('/').any(|seg| seg == "..") {
        return Err(format!(
            "stage_artifact.guest_path '{guest_path}' must not contain '..'"
        ));
    }
    if !allowed_prefixes.iter().any(|p| guest_path.starts_with(p)) {
        return Err(format!(
            "PermissionDenied: stage_artifact path '{guest_path}' is outside allowed guest directories"
        ));
    }
    Ok(())
}

fn matches_log_filter(line: &str, pattern: &str) -> bool {
    // Support basic regex-like alternation (`a|b`) and case-insensitive substring matching without extra crate deps.
    pattern.split('|').any(|part| {
        let p = part.trim();
        !p.is_empty() && line.contains(p)
    })
}

/// Parse `git diff --numstat` stdout into `(total_additions, total_deletions)`,
/// ignoring binary file rows (`-\t-\t<path>`).
pub fn parse_git_numstat_totals(numstat_output: &str) -> (u64, u64) {
    let mut additions = 0u64;
    let mut deletions = 0u64;
    for raw_line in numstat_output.lines() {
        let line = raw_line.trim_end();
        if line.is_empty() {
            continue;
        }
        let mut cols = line.split('\t');
        let Some(add_str) = cols.next() else {
            continue;
        };
        let Some(del_str) = cols.next() else {
            continue;
        };
        if add_str == "-" || del_str == "-" {
            continue;
        }
        if let (Ok(a), Ok(d)) = (add_str.parse::<u64>(), del_str.parse::<u64>()) {
            additions = additions.saturating_add(a);
            deletions = deletions.saturating_add(d);
        }
    }
    (additions, deletions)
}

fn diff_contains_line_range(unified_diff: &str, start_line: i64, end_line: i64) -> bool {
    if start_line < 1 || end_line < start_line {
        return false;
    }
    // Parse unified diff hunk headers (`@@ -a,b +c,d @@`):
    // - Pure deletion hunks (`+c,0`, `hunk_count <= 0`) have zero RIGHT-side lines and trigger GitHub 422.
    // - Both `start_line` and `end_line` must lie completely inside a single RIGHT-side diff hunk.
    for line in unified_diff.lines() {
        if let Some(rest) = line.strip_prefix("@@ ")
            && let Some(plus_idx) = rest.find('+')
        {
            let after_plus = &rest[plus_idx + 1..];
            let range_str = after_plus
                .split(|c: char| c.is_whitespace() || c == '@')
                .next()
                .unwrap_or("");
            let (hunk_start, hunk_count) = match range_str.split_once(',') {
                Some((s, c)) => (
                    s.parse::<i64>().unwrap_or(0),
                    c.parse::<i64>().unwrap_or(-1),
                ),
                None => (range_str.parse::<i64>().unwrap_or(0), 1),
            };
            if hunk_start > 0 && hunk_count > 0 {
                let hunk_end = hunk_start + hunk_count - 1;
                if start_line >= hunk_start && end_line <= hunk_end {
                    return true;
                }
            }
        }
    }
    false
}

fn atomic_write_0600(dest: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let tmp = dest.with_extension("tmp");
    {
        let mut f = fs::File::create(&tmp)?;
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, dest)?;
    Ok(())
}

fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
