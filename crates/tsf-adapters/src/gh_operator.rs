//! Host `gh` CLI operator write-through adapter (`mikeacjones` identity) for `:7334` **`tsf ui`**
//! HITL mutations (`#44`, Spec §1.1, §1.2, §2.1, ADR-0004, ADR-0012).
//!
//! Executes human approvals, PR merges, clarification replies, `tsf:intake` -> `tsf:ready`
//! promotions, and `/tsf` slash commands strictly via the operator's authenticated host `gh`
//! session—never `tsf-factory[bot]`—and verifies `gh api user` before mutating GitHub.

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tsf_policy::implement::{compute_issue_body_sha256, parse_clarification_marker};
use tsf_policy::webhook::extract_factory_issue_number;
use tsf_policy::workitem::DEFAULT_OPERATOR_LOGIN;

use crate::host_checks::DEFAULT_GH_BIN;

#[derive(Debug, Error)]
pub enum GhOperatorError {
    #[error("failed to execute gh CLI '{bin}': {source}")]
    Spawn {
        bin: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("gh api {method} {endpoint} failed (exit {code}): {stderr}")]
    CommandFailed {
        method: String,
        endpoint: String,
        code: i32,
        stderr: String,
    },

    #[error("failed to parse JSON from gh api {endpoint}: {source}")]
    JsonParse {
        endpoint: String,
        #[source]
        source: serde_json::Error,
    },

    #[error("failed to serialize gh api payload: {0}")]
    JsonSerialize(#[from] serde_json::Error),

    #[error(
        "unauthorized host gh identity '{actual}': tsf ui write-through actions must execute strictly as '{expected}' (never a [bot] identity)"
    )]
    UnauthorizedIdentity { expected: String, actual: String },

    #[error("invalid operator mutation request: {0}")]
    Validation(String),

    #[error("GitHub concurrency or mergeability conflict: {0}")]
    Conflict(String),
}

/// Live GitHub issue summary returned by operator issue list/create/update helpers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorIssueSummary {
    pub id: u64,
    pub number: u64,
    pub title: String,
    pub body: String,
    pub state: String,
}

/// Live GitHub issue state fetched via host `gh` CLI prior to HITL optimistic concurrency verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorIssueSnapshot {
    pub number: u64,
    pub state: String,
    pub title: String,
    pub body: String,
    pub body_sha256: String,
    pub labels: Vec<String>,
    /// Latest `(prompt_rev, issue_body_sha256)` parsed from `<!-- tsf-clarification: ... -->` comments.
    pub latest_clarification_marker: Option<(u32, String)>,
}

/// Live GitHub Pull Request state fetched via host `gh` CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorPullRequestSnapshot {
    pub number: u64,
    pub state: String,
    pub is_draft: bool,
    pub merged: bool,
    pub head_sha: String,
    pub base_sha: String,
    pub head_branch: String,
    pub body: String,
    pub linked_issue: Option<u64>,
}

/// Receipt returned after posting an issue or PR comment as `mikeacjones`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorCommentReceipt {
    pub comment_id: u64,
    pub html_url: String,
    pub author: String,
    pub body: String,
}

/// Receipt returned after promoting an issue from `tsf:intake` to `tsf:ready` as `mikeacjones`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorLabelPromotionReceipt {
    pub issue_number: u64,
    pub added_label: String,
    pub removed_intake: bool,
    pub actor: String,
}

pub use tsf_policy::console_contracts_v2::{OperatorPrMergeMethod, OperatorPrReviewDecision};

/// GitHub-specific CLI / webhook conversions for [`OperatorPrReviewDecision`] (kept strictly
/// inside `tsf-adapters` so `tsf-policy` remains provider-neutral, Standards P2).
pub trait OperatorPrReviewDecisionGitHubExt {
    fn github_event(self) -> &'static str;
    fn webhook_state(self) -> &'static str;
}

impl OperatorPrReviewDecisionGitHubExt for OperatorPrReviewDecision {
    fn github_event(self) -> &'static str {
        match self {
            Self::Approve => "APPROVE",
            Self::RequestChanges => "REQUEST_CHANGES",
            Self::Comment => "COMMENT",
        }
    }

    fn webhook_state(self) -> &'static str {
        match self {
            Self::Approve => "approved",
            Self::RequestChanges => "changes_requested",
            Self::Comment => "commented",
        }
    }
}

/// CLI flag string conversion for [`OperatorPrMergeMethod`].
pub trait OperatorPrMergeMethodExt {
    fn as_str(&self) -> &'static str;
}

impl OperatorPrMergeMethodExt for OperatorPrMergeMethod {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Squash => "squash",
            Self::Merge => "merge",
            Self::Rebase => "rebase",
        }
    }
}

/// Request to submit a Pull Request review as `mikeacjones`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorPrReviewRequest {
    pub owner: String,
    pub repo: String,
    pub pr_number: u64,
    pub decision: OperatorPrReviewDecision,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub expected_head_sha: Option<String>,
}

/// Receipt returned after submitting a Pull Request review via host `gh` CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorPrReviewReceipt {
    pub review_id: u64,
    pub state: String,
    pub html_url: String,
    pub author: String,
}

/// Request to merge a Pull Request as `mikeacjones` via host `gh` CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorPrMergeRequest {
    pub owner: String,
    pub repo: String,
    pub pr_number: u64,
    #[serde(default)]
    pub merge_method: OperatorPrMergeMethod,
    #[serde(default)]
    pub expected_head_sha: Option<String>,
    #[serde(default)]
    pub commit_title: Option<String>,
    #[serde(default)]
    pub commit_message: Option<String>,
}

/// Receipt returned after merging a Pull Request via host `gh` CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperatorPrMergeReceipt {
    pub pr_number: u64,
    pub merge_commit_sha: String,
    pub merged: bool,
    pub message: String,
    pub actor: String,
}

/// SDK-style boundary trait for operator-attributed GitHub write-through mutations (`#44`).
pub trait OperatorGitHubClient: Send + Sync {
    /// Verify that the underlying operator session resolves strictly to the authorized
    /// human operator (`mikeacjones`) and never a `[bot]` token.
    fn verify_operator_identity(&self) -> Result<String, GhOperatorError>;

    /// Fetch live issue body SHA-256, labels, and latest clarification marker from GitHub.
    fn fetch_issue_state(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u64,
    ) -> Result<OperatorIssueSnapshot, GhOperatorError>;

    /// Fetch live Pull Request head/base SHAs, draft state, and linked issue number from GitHub.
    fn fetch_pull_request_state(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
    ) -> Result<OperatorPullRequestSnapshot, GhOperatorError>;

    /// Post an issue or PR top-level conversation comment as `mikeacjones`.
    fn post_issue_comment(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u64,
        body: &str,
    ) -> Result<OperatorCommentReceipt, GhOperatorError>;

    /// Promote an issue from `tsf:intake` to `tsf:ready` as `mikeacjones`.
    fn promote_intake_to_ready(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u64,
    ) -> Result<OperatorLabelPromotionReceipt, GhOperatorError>;

    /// Approve, request changes on, or comment-review a Pull Request as `mikeacjones`.
    fn submit_pull_request_review(
        &self,
        req: &OperatorPrReviewRequest,
    ) -> Result<OperatorPrReviewReceipt, GhOperatorError>;

    /// Merge a Pull Request (`squash` by default) as `mikeacjones`, enforcing `expected_head_sha`
    /// when supplied.
    fn merge_pull_request(
        &self,
        req: &OperatorPrMergeRequest,
    ) -> Result<OperatorPrMergeReceipt, GhOperatorError>;

    /// Return a handle pinned to a specific GitHub hostname (e.g. `"github.com"`) when
    /// supported by the underlying CLI client so ambient `GH_HOST` cannot redirect requests.
    fn pinned_to_hostname(
        &self,
        _hostname: &str,
    ) -> Option<std::sync::Arc<dyn OperatorGitHubClient>> {
        None
    }

    /// Inspect OAuth scopes granted to the operator's GitHub session via `gh api -i /user`
    /// (`X-OAuth-Scopes` header). Fail-closed default returns an error unless implemented.
    fn fetch_operator_oauth_scopes(&self) -> Result<BTreeSet<String>, GhOperatorError> {
        Err(GhOperatorError::Validation(
            "operator OAuth scope inspection not supported by this client".into(),
        ))
    }
}

/// Production host `gh` CLI wrapper authenticated strictly as `mikeacjones`.
pub struct GhCliOperatorClient {
    gh_bin: PathBuf,
    expected_operator_login: String,
    hostname: Option<String>,
}

impl GhCliOperatorClient {
    /// Construct a client targeting `gh_bin` and enforcing `expected_operator_login`.
    pub fn new(gh_bin: impl Into<PathBuf>, expected_operator_login: impl Into<String>) -> Self {
        Self {
            gh_bin: gh_bin.into(),
            expected_operator_login: expected_operator_login.into(),
            hostname: None,
        }
    }

    /// Pin all `gh` CLI invocations to an explicit GitHub hostname (passes `--hostname <host>`
    /// to `gh api` / `gh auth` and sets `GH_HOST=<host>` to override any ambient `GH_HOST`).
    pub fn with_hostname(mut self, hostname: impl Into<String>) -> Self {
        let host = hostname.into();
        let trimmed = host.trim();
        self.hostname = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
        self
    }

    /// Construct a client pinned strictly to `github.com`.
    pub fn for_github_com(
        gh_bin: impl Into<PathBuf>,
        expected_operator_login: impl Into<String>,
    ) -> Self {
        Self::new(gh_bin, expected_operator_login).with_hostname("github.com")
    }

    /// Resolve `/opt/homebrew/bin/gh` (falling back to `gh`) for `DEFAULT_OPERATOR_LOGIN` (`mikeacjones`).
    pub fn resolve_default() -> Self {
        let homebrew = PathBuf::from(DEFAULT_GH_BIN);
        let bin = if homebrew.exists() {
            homebrew
        } else {
            PathBuf::from("gh")
        };
        Self::new(bin, DEFAULT_OPERATOR_LOGIN)
    }

    /// Resolve the default host `gh` CLI binary pinned strictly to `github.com`.
    pub fn resolve_default_for_github_com() -> Self {
        Self::resolve_default().with_hostname("github.com")
    }

    pub fn gh_bin(&self) -> &Path {
        &self.gh_bin
    }

    pub fn expected_operator_login(&self) -> &str {
        &self.expected_operator_login
    }

    pub fn hostname(&self) -> Option<&str> {
        self.hostname.as_deref()
    }

    fn apply_operator_env(&self, cmd: &mut Command) {
        cmd.env("GH_PROMPT_DISABLED", "1");
        // Strip ambient bot token env vars so host `gh` strictly uses the operator's `~/.config/gh` session.
        cmd.env_remove("GITHUB_TOKEN");
        cmd.env_remove("GH_TOKEN");
        if let Some(host) = self.hostname.as_deref() {
            cmd.env("GH_HOST", host);
        }
    }

    fn build_gh_auth_command(&self, subcommand: &str) -> Command {
        let mut cmd = Command::new(&self.gh_bin);
        cmd.args(["auth", subcommand]);
        if let Some(host) = self.hostname.as_deref() {
            cmd.args(["--hostname", host]);
        }
        self.apply_operator_env(&mut cmd);
        cmd
    }

    fn build_gh_api_command(
        &self,
        method: &str,
        endpoint: &str,
        has_json_body: bool,
    ) -> Command {
        let mut cmd = Command::new(&self.gh_bin);
        cmd.arg("api");
        if let Some(host) = self.hostname.as_deref() {
            cmd.args(["--hostname", host]);
        }
        cmd.args(["--method", method, endpoint]);
        self.apply_operator_env(&mut cmd);
        if has_json_body {
            cmd.args(["--input", "-"]);
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd
    }

    /// Probe `gh auth status` to verify the host operator CLI session is authenticated
    /// (replaces scattered `host_checks.rs` `gh auth status` invocations).
    pub fn probe_auth_status(&self) -> Result<(bool, String), GhOperatorError> {
        let mut cmd = self.build_gh_auth_command("status");
        let output = cmd.output().map_err(|source| GhOperatorError::Spawn {
            bin: self.gh_bin.clone(),
            source,
        })?;
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .trim()
        .to_string();
        Ok((output.status.success(), combined))
    }

    /// Fetch the authenticated operator's git token via `gh auth token` (strictly stripping
    /// ambient bot env vars and verifying expected operator identity before returning any token
    /// so operator credentials are never confused with factory App tokens or an unintended account).
    pub fn operator_auth_token(&self) -> Result<Option<String>, GhOperatorError> {
        let mut cmd = self.build_gh_auth_command("token");
        let output = cmd.output().map_err(|source| GhOperatorError::Spawn {
            bin: self.gh_bin.clone(),
            source,
        })?;
        if !output.status.success() {
            return Err(GhOperatorError::CommandFailed {
                method: "AUTH".into(),
                endpoint: "auth token".into(),
                code: output.status.code().unwrap_or(-1),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        let tok = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if tok.is_empty() {
            return Ok(None);
        }
        let _ = self.ensure_verified_operator()?;
        Ok(Some(tok))
    }

    /// Create a GitHub repository as the verified operator (`gh repo create <owner>/<repo> <visibility_flag>`).
    pub fn create_repository(
        &self,
        owner: &str,
        repo: &str,
        visibility_flag: &str,
    ) -> Result<String, GhOperatorError> {
        let _ = self.ensure_verified_operator()?;
        let full_repo = format!("{owner}/{repo}");
        let mut cmd = Command::new(&self.gh_bin);
        cmd.args(["repo", "create", &full_repo, visibility_flag]);
        self.apply_operator_env(&mut cmd);
        let output = cmd.output().map_err(|source| GhOperatorError::Spawn {
            bin: self.gh_bin.clone(),
            source,
        })?;
        if !output.status.success() {
            return Err(GhOperatorError::CommandFailed {
                method: "POST".into(),
                endpoint: format!("repo create {full_repo}"),
                code: output.status.code().unwrap_or(-1),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }

    /// Idempotently find an open operator PR for `head_branch` or open a new one via
    /// `gh pr list` / `gh pr create` (used for bot-free `public_release` PRs and operator config PRs).
    #[allow(clippy::too_many_arguments)]
    pub fn open_or_find_pull_request(
        &self,
        owner: &str,
        repo: &str,
        base_branch: &str,
        head_branch: &str,
        title: &str,
        body: &str,
        draft: bool,
    ) -> Result<(u64, String), GhOperatorError> {
        let _ = self.ensure_verified_operator()?;
        let full_repo = format!("{owner}/{repo}");
        let mut list_cmd = Command::new(&self.gh_bin);
        list_cmd.args([
            "pr",
            "list",
            "--repo",
            &full_repo,
            "--head",
            head_branch,
            "--state",
            "open",
            "--json",
            "number,url",
        ]);
        self.apply_operator_env(&mut list_cmd);
        if let Ok(list_out) = list_cmd.output()
            && list_out.status.success()
            && let Ok(arr) = serde_json::from_slice::<Vec<Value>>(&list_out.stdout)
            && let Some(first) = arr.first()
            && let Some(num) = first.get("number").and_then(Value::as_u64)
        {
            let url = first
                .get("url")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("https://github.com/{full_repo}/pull/{num}"));
            return Ok((num, url));
        }

        let mut args = vec![
            "pr",
            "create",
            "--repo",
            &full_repo,
            "--base",
            base_branch,
            "--head",
            head_branch,
            "--title",
            title,
            "--body",
            body,
        ];
        if draft {
            args.push("--draft");
        }
        let _ = self.ensure_verified_operator()?;
        let mut create_cmd = Command::new(&self.gh_bin);
        create_cmd.args(&args);
        self.apply_operator_env(&mut create_cmd);
        let create_out = create_cmd.output().map_err(|source| GhOperatorError::Spawn {
            bin: self.gh_bin.clone(),
            source,
        })?;
        if !create_out.status.success() {
            return Err(GhOperatorError::CommandFailed {
                method: "POST".into(),
                endpoint: format!("pr create {full_repo}"),
                code: create_out.status.code().unwrap_or(-1),
                stderr: String::from_utf8_lossy(&create_out.stderr).trim().to_string(),
            });
        }
        let stdout = String::from_utf8_lossy(&create_out.stdout);
        let url = stdout
            .lines()
            .rev()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("")
            .to_string();
        let pr_num = parse_pr_number_from_url(&url).unwrap_or(1);
        Ok((
            pr_num,
            if url.is_empty() {
                format!("https://github.com/{full_repo}/pull/{pr_num}")
            } else {
                url
            },
        ))
    }

    /// Idempotently view or create a GitHub Release with `--verify-tag` under verified operator authority.
    pub fn ensure_release(
        &self,
        owner: &str,
        repo: &str,
        tag: &str,
        notes: &str,
    ) -> Result<String, GhOperatorError> {
        let _ = self.ensure_verified_operator()?;
        let full_repo = format!("{owner}/{repo}");
        let mut view_cmd = Command::new(&self.gh_bin);
        view_cmd.args(["release", "view", tag, "--repo", &full_repo, "--json", "url"]);
        self.apply_operator_env(&mut view_cmd);
        if let Ok(view_out) = view_cmd.output()
            && view_out.status.success()
        {
            if let Ok(v) = serde_json::from_slice::<Value>(&view_out.stdout)
                && let Some(u) = v.get("url").and_then(Value::as_str)
            {
                return Ok(u.to_string());
            }
            return Ok(format!("https://github.com/{full_repo}/releases/tag/{tag}"));
        }

        let _ = self.ensure_verified_operator()?;
        let mut create_cmd = Command::new(&self.gh_bin);
        create_cmd.args([
            "release",
            "create",
            tag,
            "--repo",
            &full_repo,
            "--verify-tag",
            "--title",
            tag,
            "--notes",
            notes,
        ]);
        self.apply_operator_env(&mut create_cmd);
        let create_out = create_cmd.output().map_err(|source| GhOperatorError::Spawn {
            bin: self.gh_bin.clone(),
            source,
        })?;
        if !create_out.status.success() {
            return Err(GhOperatorError::CommandFailed {
                method: "POST".into(),
                endpoint: format!("release create {full_repo} {tag}"),
                code: create_out.status.code().unwrap_or(-1),
                stderr: String::from_utf8_lossy(&create_out.stderr).trim().to_string(),
            });
        }
        let url = String::from_utf8_lossy(&create_out.stdout)
            .lines()
            .rev()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("https://github.com/{full_repo}/releases/tag/{tag}"));
        Ok(url)
    }

    /// Read-only `GET /repos/{owner}/{repo}` JSON metadata via host `gh api`.
    pub fn fetch_repo_metadata_json(&self, owner: &str, repo: &str) -> Result<Value, GhOperatorError> {
        let ep = format!("repos/{owner}/{repo}");
        self.api_get_json(&ep)
    }

    /// Read-only `GET /user/ssh_signing_keys` JSON array via host `gh api` under operator authority.
    pub fn list_ssh_signing_keys_json(&self) -> Result<Vec<Value>, GhOperatorError> {
        let ep = "user/ssh_signing_keys";
        let raw = self.run_gh_api_raw(&["api", ep], "GET", ep)?;
        serde_json::from_str(&raw).map_err(|source| GhOperatorError::JsonParse {
            endpoint: ep.to_string(),
            source,
        })
    }

    /// Read-only `GET <endpoint>` returning parsed JSON via host `gh api` under operator authority.
    pub fn api_get_json(&self, endpoint: &str) -> Result<Value, GhOperatorError> {
        let raw = self.run_gh_api_raw(&["api", endpoint], "GET", endpoint)?;
        serde_json::from_str(&raw).map_err(|source| GhOperatorError::JsonParse {
            endpoint: endpoint.to_string(),
            source,
        })
    }

    /// Read-only paginated `GET <endpoint>` via `gh api --paginate --slurp` under operator
    /// authority, flattening multi-page arrays while rejecting mixed array/non-array responses.
    pub fn api_get_paginated_json_array(
        &self,
        endpoint: &str,
    ) -> Result<Vec<Value>, GhOperatorError> {
        let raw = self.run_gh_api_raw(
            &[
                "api",
                "--paginate",
                "--slurp",
                "-H",
                "Accept: application/vnd.github+json",
                "-H",
                "X-GitHub-Api-Version: 2022-11-28",
                endpoint,
            ],
            "GET",
            endpoint,
        )?;
        let val: Value = serde_json::from_str(&raw).map_err(|source| GhOperatorError::JsonParse {
            endpoint: endpoint.to_string(),
            source,
        })?;
        let top = val.as_array().ok_or_else(|| {
            GhOperatorError::Validation(format!(
                "paginated gh api '{endpoint}' response is not a JSON array"
            ))
        })?;
        if top.is_empty() {
            return Ok(Vec::new());
        }
        if top.iter().all(Value::is_array) {
            let mut flattened = Vec::new();
            for page in top {
                if let Some(items) = page.as_array() {
                    flattened.extend(items.iter().cloned());
                }
            }
            Ok(flattened)
        } else if top.iter().any(Value::is_array) {
            Err(GhOperatorError::Validation(format!(
                "paginated gh api '{endpoint}' response contains mixed array/non-array elements"
            )))
        } else {
            Ok(top.clone())
        }
    }

    /// Read-only `gh pr list --repo <owner>/<repo> --head <head_branch> --state <state> --json <json_fields>`
    /// under operator authority.
    pub fn list_pull_requests_json(
        &self,
        owner: &str,
        repo: &str,
        head_branch: &str,
        state: &str,
        json_fields: &str,
    ) -> Result<Vec<Value>, GhOperatorError> {
        let full_repo = format!("{owner}/{repo}");
        let endpoint = format!("pr list {full_repo}");
        let raw = self.run_gh_api_raw(
            &[
                "pr",
                "list",
                "--repo",
                &full_repo,
                "--head",
                head_branch,
                "--state",
                state,
                "--json",
                json_fields,
            ],
            "GET",
            &endpoint,
        )?;
        serde_json::from_str(&raw).map_err(|source| GhOperatorError::JsonParse { endpoint, source })
    }

    /// Directly execute `gh pr create` under operator authority and return the final non-empty
    /// stdout line (the created PR URL). Callers that need cryptographic idempotency probing on
    /// error can inspect `Err(GhOperatorError::CommandFailed { .. })`.
    pub fn create_pull_request_url(
        &self,
        owner: &str,
        repo: &str,
        base_branch: &str,
        head_branch: &str,
        title: &str,
        body: &str,
    ) -> Result<String, GhOperatorError> {
        let _ = self.ensure_verified_operator()?;
        let full_repo = format!("{owner}/{repo}");
        let endpoint = format!("pr create {full_repo}");
        let raw = self.run_gh_api_raw(
            &[
                "pr",
                "create",
                "--repo",
                &full_repo,
                "--base",
                base_branch,
                "--head",
                head_branch,
                "--title",
                title,
                "--body",
                body,
            ],
            "POST",
            &endpoint,
        )?;
        Ok(raw
            .lines()
            .last()
            .unwrap_or("")
            .trim()
            .to_string())
    }

    /// Read-only `GET /repos/{owner}/{repo}/git/ref/heads/{encoded_branch}` JSON via host `gh api`.
    pub fn fetch_git_ref_head_json(
        &self,
        owner: &str,
        repo: &str,
        encoded_ref_endpoint: &str,
    ) -> Result<Value, GhOperatorError> {
        let _ = (owner, repo);
        let raw = self.run_gh_api_raw(&["api", encoded_ref_endpoint], "GET", encoded_ref_endpoint)?;
        serde_json::from_str(&raw).map_err(|source| GhOperatorError::JsonParse {
            endpoint: encoded_ref_endpoint.to_string(),
            source,
        })
    }

    /// Read-only raw file fetch (`Accept: application/vnd.github.raw+json`) at an exact `git_ref`.
    pub fn fetch_file_raw_at_ref(
        &self,
        owner: &str,
        repo: &str,
        file_path: &str,
        git_ref: &str,
    ) -> Result<String, GhOperatorError> {
        let ep = format!("repos/{owner}/{repo}/contents/{file_path}?ref={git_ref}");
        self.run_gh_api_raw(
            &[
                "api",
                "-H",
                "Accept: application/vnd.github.raw+json",
                &ep,
            ],
            "GET",
            &ep,
        )
    }

    /// Read-only PR merge-status probe via `gh api repos/{owner}/{repo}/pulls/{pr_number}`.
    pub fn fetch_pr_merge_probe(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
    ) -> Result<OperatorPullRequestSnapshot, GhOperatorError> {
        let ep = format!("repos/{owner}/{repo}/pulls/{pr_number}");
        let raw = self.run_gh_api_raw(
            &[
                "api",
                "-H",
                "Accept: application/vnd.github+json",
                "-H",
                "X-GitHub-Api-Version: 2022-11-28",
                &ep,
            ],
            "GET",
            &ep,
        )?;
        let pr: GhPrResp =
            serde_json::from_str(&raw).map_err(|source| GhOperatorError::JsonParse {
                endpoint: ep,
                source,
            })?;
        let body_text = pr.body.unwrap_or_default();
        let linked_issue =
            extract_factory_issue_number(Some(&pr.head.branch_ref), Some(&body_text));
        Ok(OperatorPullRequestSnapshot {
            number: pr.number,
            state: pr.state,
            is_draft: pr.draft,
            merged: pr.merged,
            head_sha: pr.head.sha,
            base_sha: pr.base.sha,
            head_branch: pr.head.branch_ref,
            body: body_text,
            linked_issue,
        })
    }

    /// List repository issues (excluding pull requests) under verified operator authority.
    pub fn list_repo_issues_detailed(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<Vec<OperatorIssueSummary>, GhOperatorError> {
        let _ = self.ensure_verified_operator()?;
        let ep = format!("repos/{owner}/{repo}/issues?state=all&per_page=100");
        let items = self.api_get_paginated_json_array(&ep)?;
        let mut out = Vec::new();
        for item in items {
            if item.get("pull_request").is_some() {
                continue;
            }
            let Some(id) = item.get("id").and_then(Value::as_u64) else {
                continue;
            };
            let Some(number) = item.get("number").and_then(Value::as_u64) else {
                continue;
            };
            out.push(OperatorIssueSummary {
                id,
                number,
                title: item
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                body: item
                    .get("body")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                state: item
                    .get("state")
                    .and_then(Value::as_str)
                    .unwrap_or("open")
                    .to_string(),
            });
        }
        Ok(out)
    }

    /// Create an issue (returning database `id` + `number`) as the verified operator.
    pub fn create_sub_issue_ticket(
        &self,
        owner: &str,
        repo: &str,
        title: &str,
        body: &str,
        labels: &[String],
    ) -> Result<OperatorIssueSummary, GhOperatorError> {
        let _ = self.ensure_verified_operator()?;
        let ep = format!("repos/{owner}/{repo}/issues");
        let payload = serde_json::to_string(&json!({
            "title": title,
            "body": body,
            "labels": labels,
        }))?;
        let raw = self.run_gh_api("POST", &ep, Some(&payload))?;
        parse_operator_issue_summary(&raw, &ep)
    }

    /// Update an issue's title and body (returning database `id` + `number`) as the verified operator.
    pub fn update_issue_ticket(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u64,
        title: &str,
        body: &str,
    ) -> Result<OperatorIssueSummary, GhOperatorError> {
        let _ = self.ensure_verified_operator()?;
        let ep = format!("repos/{owner}/{repo}/issues/{issue_number}");
        let payload = serde_json::to_string(&json!({
            "title": title,
            "body": body,
        }))?;
        let raw = self.run_gh_api("PATCH", &ep, Some(&payload))?;
        parse_operator_issue_summary(&raw, &ep)
    }

    /// Create an issue as the verified operator.
    pub fn create_issue(
        &self,
        owner: &str,
        repo: &str,
        title: &str,
        body: &str,
        labels: &[String],
    ) -> Result<u64, GhOperatorError> {
        let _ = self.ensure_verified_operator()?;
        let ep = format!("repos/{owner}/{repo}/issues");
        let payload = serde_json::to_string(&json!({
            "title": title,
            "body": body,
            "labels": labels,
        }))?;
        let raw = self.run_gh_api("POST", &ep, Some(&payload))?;
        let parsed: Value =
            serde_json::from_str(&raw).map_err(|source| GhOperatorError::JsonParse {
                endpoint: ep,
                source,
            })?;
        parsed
            .get("number")
            .and_then(Value::as_u64)
            .ok_or_else(|| GhOperatorError::Validation("created issue response missing number".into()))
    }

    /// Add labels to an issue or PR as the verified operator.
    pub fn add_labels(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u64,
        labels: &[String],
    ) -> Result<(), GhOperatorError> {
        if labels.is_empty() {
            return Ok(());
        }
        let _ = self.ensure_verified_operator()?;
        let ep = format!("repos/{owner}/{repo}/issues/{issue_number}/labels");
        let payload = serde_json::to_string(&json!({ "labels": labels }))?;
        let _ = self.run_gh_api("POST", &ep, Some(&payload))?;
        Ok(())
    }

    /// Remove a label from an issue or PR as the verified operator (idempotent on 404).
    pub fn remove_label(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u64,
        label: &str,
    ) -> Result<(), GhOperatorError> {
        let _ = self.ensure_verified_operator()?;
        let encoded = percent_encode_label_segment(label);
        let ep = format!("repos/{owner}/{repo}/issues/{issue_number}/labels/{encoded}");
        match self.run_gh_api("DELETE", &ep, None) {
            Ok(_) => Ok(()),
            Err(GhOperatorError::CommandFailed { stderr, .. })
                if stderr.contains("404") || stderr.contains("Not Found") =>
            {
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    /// Close an issue as the verified operator.
    pub fn close_issue(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u64,
        state_reason: Option<&str>,
    ) -> Result<(), GhOperatorError> {
        let _ = self.ensure_verified_operator()?;
        let ep = format!("repos/{owner}/{repo}/issues/{issue_number}");
        let mut body = json!({ "state": "closed" });
        if let Some(reason) = state_reason.map(str::trim).filter(|s| !s.is_empty()) {
            body["state_reason"] = Value::String(reason.to_string());
        }
        let payload = serde_json::to_string(&body)?;
        let _ = self.run_gh_api("PATCH", &ep, Some(&payload))?;
        Ok(())
    }

    /// Link a sub-issue to a parent issue as the verified operator.
    pub fn add_sub_issue_link(
        &self,
        owner: &str,
        repo: &str,
        parent_issue_number: u64,
        sub_issue_id: u64,
    ) -> Result<(), GhOperatorError> {
        let _ = self.ensure_verified_operator()?;
        let ep = format!("repos/{owner}/{repo}/issues/{parent_issue_number}/sub_issues");
        let payload = serde_json::to_string(&json!({ "sub_issue_id": sub_issue_id }))?;
        let _ = self.run_gh_api("POST", &ep, Some(&payload))?;
        Ok(())
    }

    /// Add a native `blocked_by` dependency edge as the verified operator.
    pub fn add_blocked_by_dependency(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u64,
        blocking_issue_id: u64,
    ) -> Result<(), GhOperatorError> {
        let _ = self.ensure_verified_operator()?;
        let ep = format!("repos/{owner}/{repo}/issues/{issue_number}/dependencies/blocked_by");
        let payload = serde_json::to_string(&json!({ "issue_id": blocking_issue_id }))?;
        let _ = self.run_gh_api("POST", &ep, Some(&payload))?;
        Ok(())
    }

    fn run_gh_api_raw(
        &self,
        args: &[&str],
        method: &str,
        endpoint: &str,
    ) -> Result<String, GhOperatorError> {
        let mut cmd = Command::new(&self.gh_bin);
        if let Some(host) = self.hostname.as_deref()
            && args.first().copied() == Some("api")
        {
            cmd.args(["api", "--hostname", host]);
            cmd.args(&args[1..]);
        } else {
            cmd.args(args);
        }
        self.apply_operator_env(&mut cmd);
        let out = cmd.output().map_err(|source| GhOperatorError::Spawn {
            bin: self.gh_bin.clone(),
            source,
        })?;
        if !out.status.success() {
            return Err(GhOperatorError::CommandFailed {
                method: method.into(),
                endpoint: endpoint.into(),
                code: out.status.code().unwrap_or(-1),
                stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            });
        }
        String::from_utf8(out.stdout).map_err(|e| {
            GhOperatorError::Validation(format!("non-UTF-8 output from gh {endpoint}: {e}"))
        })
    }

    fn check_login(&self, actual: &str) -> Result<String, GhOperatorError> {
        let expected = self.expected_operator_login.trim();
        let clean = actual.trim();
        if expected.is_empty()
            || expected.ends_with("[bot]")
            || clean.is_empty()
            || clean.ends_with("[bot]")
            || !clean.eq_ignore_ascii_case(expected)
        {
            return Err(GhOperatorError::UnauthorizedIdentity {
                expected: self.expected_operator_login.clone(),
                actual: clean.to_string(),
            });
        }
        Ok(clean.to_string())
    }

    fn ensure_verified_operator(&self) -> Result<String, GhOperatorError> {
        // Always perform a live `gh api user` check (with `GH_TOKEN`/`GITHUB_TOKEN` stripped)
        // immediately before each operation so switching the active `gh` account between calls
        // is caught immediately (never stale-cached across subprocesses).
        self.verify_operator_identity()
    }

    fn run_gh_api(
        &self,
        method: &str,
        endpoint: &str,
        json_body: Option<&str>,
    ) -> Result<String, GhOperatorError> {
        let mut cmd = self.build_gh_api_command(method, endpoint, json_body.is_some());

        let mut child = cmd.spawn().map_err(|source| GhOperatorError::Spawn {
            bin: self.gh_bin.clone(),
            source,
        })?;

        if let Some(body) = json_body {
            let mut stdin = child.stdin.take().expect("piped stdin");
            stdin
                .write_all(body.as_bytes())
                .map_err(|source| GhOperatorError::Spawn {
                    bin: self.gh_bin.clone(),
                    source,
                })?;
        }

        let output = child
            .wait_with_output()
            .map_err(|source| GhOperatorError::Spawn {
                bin: self.gh_bin.clone(),
                source,
            })?;

        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).to_string())
        } else {
            Err(GhOperatorError::CommandFailed {
                method: method.into(),
                endpoint: endpoint.into(),
                code: output.status.code().unwrap_or(-1),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            })
        }
    }
}

#[derive(Debug, Deserialize)]
struct GhUserResp {
    login: String,
}

#[derive(Debug, Deserialize)]
struct GhLabelObj {
    name: String,
}

#[derive(Debug, Deserialize)]
struct GhIssueResp {
    number: u64,
    state: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    labels: Vec<GhLabelObj>,
}

#[derive(Debug, Deserialize)]
struct GhCommentItem {
    #[serde(default)]
    body: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GhPrBranchRef {
    sha: String,
    #[serde(rename = "ref", default)]
    branch_ref: String,
}

#[derive(Debug, Deserialize)]
struct GhPrResp {
    number: u64,
    state: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    merged: bool,
    #[serde(default)]
    body: Option<String>,
    head: GhPrBranchRef,
    base: GhPrBranchRef,
}

#[derive(Debug, Deserialize)]
struct GhCreatedCommentResp {
    id: u64,
    #[serde(default)]
    html_url: String,
    user: GhUserResp,
}

#[derive(Debug, Deserialize)]
struct GhCreatedReviewResp {
    id: u64,
    #[serde(default)]
    state: String,
    #[serde(default)]
    html_url: String,
    user: GhUserResp,
}

#[derive(Debug, Deserialize)]
struct GhMergeResp {
    #[serde(default)]
    sha: String,
    #[serde(default)]
    merged: bool,
    #[serde(default)]
    message: String,
}

impl OperatorGitHubClient for GhCliOperatorClient {
    fn verify_operator_identity(&self) -> Result<String, GhOperatorError> {
        let expected = self.expected_operator_login.trim();
        if expected.is_empty() || expected.ends_with("[bot]") {
            return Err(GhOperatorError::UnauthorizedIdentity {
                expected: self.expected_operator_login.clone(),
                actual: String::new(),
            });
        }
        let raw = self.run_gh_api("GET", "user", None)?;
        let parsed: GhUserResp =
            serde_json::from_str(&raw).map_err(|source| GhOperatorError::JsonParse {
                endpoint: "user".into(),
                source,
            })?;
        self.check_login(&parsed.login)
    }

    fn fetch_issue_state(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u64,
    ) -> Result<OperatorIssueSnapshot, GhOperatorError> {
        let _ = self.ensure_verified_operator()?;
        let issue_ep = format!("repos/{owner}/{repo}/issues/{issue_number}");
        let raw_issue = self.run_gh_api("GET", &issue_ep, None)?;
        let issue: GhIssueResp =
            serde_json::from_str(&raw_issue).map_err(|source| GhOperatorError::JsonParse {
                endpoint: issue_ep,
                source,
            })?;

        let comments_ep = format!("repos/{owner}/{repo}/issues/{issue_number}/comments?per_page=100");
        let raw_comments = self.run_gh_api("GET", &comments_ep, None)?;
        let comments: Vec<GhCommentItem> =
            serde_json::from_str(&raw_comments).map_err(|source| GhOperatorError::JsonParse {
                endpoint: comments_ep,
                source,
            })?;

        let mut latest_marker: Option<(u32, String)> = None;
        for c in &comments {
            if let Some(body) = &c.body
                && let Some(marker) = parse_clarification_marker(body)
            {
                latest_marker = Some(marker);
            }
        }

        let body_text = issue.body.unwrap_or_default();
        let body_sha256 = compute_issue_body_sha256(&body_text);
        let labels = issue.labels.into_iter().map(|l| l.name).collect();

        Ok(OperatorIssueSnapshot {
            number: issue.number,
            state: issue.state,
            title: issue.title,
            body: body_text,
            body_sha256,
            labels,
            latest_clarification_marker: latest_marker,
        })
    }

    fn fetch_pull_request_state(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
    ) -> Result<OperatorPullRequestSnapshot, GhOperatorError> {
        let _ = self.ensure_verified_operator()?;
        let ep = format!("repos/{owner}/{repo}/pulls/{pr_number}");
        let raw = self.run_gh_api("GET", &ep, None)?;
        let pr: GhPrResp =
            serde_json::from_str(&raw).map_err(|source| GhOperatorError::JsonParse {
                endpoint: ep,
                source,
            })?;
        let body_text = pr.body.unwrap_or_default();
        let linked_issue =
            extract_factory_issue_number(Some(&pr.head.branch_ref), Some(&body_text));

        Ok(OperatorPullRequestSnapshot {
            number: pr.number,
            state: pr.state,
            is_draft: pr.draft,
            merged: pr.merged,
            head_sha: pr.head.sha,
            base_sha: pr.base.sha,
            head_branch: pr.head.branch_ref,
            body: body_text,
            linked_issue,
        })
    }

    fn post_issue_comment(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u64,
        body: &str,
    ) -> Result<OperatorCommentReceipt, GhOperatorError> {
        let trimmed = body.trim();
        if trimmed.is_empty() {
            return Err(GhOperatorError::Validation(
                "comment body must not be empty".into(),
            ));
        }
        let _ = self.ensure_verified_operator()?;

        let ep = format!("repos/{owner}/{repo}/issues/{issue_number}/comments");
        let payload = serde_json::to_string(&json!({ "body": trimmed }))?;
        let raw = self.run_gh_api("POST", &ep, Some(&payload))?;
        let parsed: GhCreatedCommentResp =
            serde_json::from_str(&raw).map_err(|source| GhOperatorError::JsonParse {
                endpoint: ep,
                source,
            })?;
        let author = self.check_login(&parsed.user.login)?;

        Ok(OperatorCommentReceipt {
            comment_id: parsed.id,
            html_url: parsed.html_url,
            author,
            body: trimmed.to_string(),
        })
    }

    fn promote_intake_to_ready(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u64,
    ) -> Result<OperatorLabelPromotionReceipt, GhOperatorError> {
        let actor = self.ensure_verified_operator()?;

        let add_ep = format!("repos/{owner}/{repo}/issues/{issue_number}/labels");
        let add_payload = serde_json::to_string(&json!({ "labels": ["tsf:ready"] }))?;
        self.run_gh_api("POST", &add_ep, Some(&add_payload))?;

        let _ = self.ensure_verified_operator()?;
        let del_ep = format!("repos/{owner}/{repo}/issues/{issue_number}/labels/tsf%3Aintake");
        let removed_intake = match self.run_gh_api("DELETE", &del_ep, None) {
            Ok(_) => true,
            Err(GhOperatorError::CommandFailed { stderr, .. })
                if stderr.contains("404")
                    || stderr.contains("Not Found")
                    || stderr.contains("Label does not exist") =>
            {
                false
            }
            Err(err) => return Err(err),
        };

        Ok(OperatorLabelPromotionReceipt {
            issue_number,
            added_label: "tsf:ready".into(),
            removed_intake,
            actor,
        })
    }

    fn submit_pull_request_review(
        &self,
        req: &OperatorPrReviewRequest,
    ) -> Result<OperatorPrReviewReceipt, GhOperatorError> {
        let clean_body = req
            .body
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        if matches!(
            req.decision,
            OperatorPrReviewDecision::RequestChanges | OperatorPrReviewDecision::Comment
        ) && clean_body.is_none()
        {
            return Err(GhOperatorError::Validation(format!(
                "PR review decision {:?} requires a non-empty review body",
                req.decision
            )));
        }

        let _ = self.ensure_verified_operator()?;

        let mut payload_obj = serde_json::Map::new();
        payload_obj.insert(
            "event".into(),
            Value::String(req.decision.github_event().into()),
        );
        if let Some(b) = clean_body {
            payload_obj.insert("body".into(), Value::String(b));
        }
        if let Some(sha) = req
            .expected_head_sha
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            payload_obj.insert("commit_id".into(), Value::String(sha.into()));
        }

        let ep = format!("repos/{}/{}/pulls/{}/reviews", req.owner, req.repo, req.pr_number);
        let payload = serde_json::to_string(&Value::Object(payload_obj))?;
        let raw = match self.run_gh_api("POST", &ep, Some(&payload)) {
            Ok(out) => out,
            Err(GhOperatorError::CommandFailed { stderr, .. })
                if stderr.contains("409") || stderr.contains("422") && stderr.contains("commit") =>
            {
                return Err(GhOperatorError::Conflict(stderr));
            }
            Err(err) => return Err(err),
        };

        let parsed: GhCreatedReviewResp =
            serde_json::from_str(&raw).map_err(|source| GhOperatorError::JsonParse {
                endpoint: ep,
                source,
            })?;
        let author = self.check_login(&parsed.user.login)?;

        Ok(OperatorPrReviewReceipt {
            review_id: parsed.id,
            state: parsed.state,
            html_url: parsed.html_url,
            author,
        })
    }

    fn merge_pull_request(
        &self,
        req: &OperatorPrMergeRequest,
    ) -> Result<OperatorPrMergeReceipt, GhOperatorError> {
        let actor = self.ensure_verified_operator()?;

        let mut payload_obj = serde_json::Map::new();
        payload_obj.insert(
            "merge_method".into(),
            Value::String(req.merge_method.as_str().into()),
        );
        if let Some(sha) = req
            .expected_head_sha
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            payload_obj.insert("sha".into(), Value::String(sha.into()));
        }
        if let Some(title) = req
            .commit_title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            payload_obj.insert("commit_title".into(), Value::String(title.into()));
        }
        if let Some(msg) = req
            .commit_message
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            payload_obj.insert("commit_message".into(), Value::String(msg.into()));
        }

        let ep = format!("repos/{}/{}/pulls/{}/merge", req.owner, req.repo, req.pr_number);
        let payload = serde_json::to_string(&Value::Object(payload_obj))?;
        let raw = match self.run_gh_api("PUT", &ep, Some(&payload)) {
            Ok(out) => out,
            Err(GhOperatorError::CommandFailed { stderr, .. })
                if stderr.contains("409")
                    || stderr.contains("405")
                    || stderr.contains("Head branch was modified")
                    || stderr.contains("not mergeable") =>
            {
                return Err(GhOperatorError::Conflict(stderr));
            }
            Err(err) => return Err(err),
        };

        let parsed: GhMergeResp =
            serde_json::from_str(&raw).map_err(|source| GhOperatorError::JsonParse {
                endpoint: ep,
                source,
            })?;
        if !parsed.merged {
            return Err(GhOperatorError::Conflict(if parsed.message.is_empty() {
                format!("PR #{} was not merged", req.pr_number)
            } else {
                parsed.message
            }));
        }

        Ok(OperatorPrMergeReceipt {
            pr_number: req.pr_number,
            merge_commit_sha: parsed.sha,
            merged: parsed.merged,
            message: parsed.message,
            actor,
        })
    }

    fn pinned_to_hostname(
        &self,
        hostname: &str,
    ) -> Option<std::sync::Arc<dyn OperatorGitHubClient>> {
        Some(std::sync::Arc::new(
            GhCliOperatorClient::new(&self.gh_bin, &self.expected_operator_login)
                .with_hostname(hostname),
        ))
    }

    fn fetch_operator_oauth_scopes(&self) -> Result<BTreeSet<String>, GhOperatorError> {
        let _ = self.ensure_verified_operator()?;
        let raw = self.run_gh_api_raw(&["api", "-i", "/user"], "GET", "/user")?;
        Ok(parse_x_oauth_scopes_header(&raw))
    }
}

/// Parse `X-OAuth-Scopes` header values from raw HTTP response headers (`gh api -i /user`).
///
/// Only inspects the HTTP header block (before the first blank line) so body fields can never
/// spoof OAuth scopes. Returns normalized lowercase scope tokens (empty if header is absent).
pub fn parse_x_oauth_scopes_header(raw_http_response: &str) -> BTreeSet<String> {
    let mut scopes = BTreeSet::new();
    let normalized = raw_http_response.replace("\r\n", "\n");
    let header_block = normalized.split("\n\n").next().unwrap_or(&normalized);
    for line in header_block.lines() {
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("x-oauth-scopes")
        {
            for token in value.split(',') {
                let clean = token.trim().to_ascii_lowercase();
                if !clean.is_empty() {
                    scopes.insert(clean);
                }
            }
        }
    }
    scopes
}

fn parse_operator_issue_summary(
    raw: &str,
    endpoint: &str,
) -> Result<OperatorIssueSummary, GhOperatorError> {
    let parsed: Value =
        serde_json::from_str(raw).map_err(|source| GhOperatorError::JsonParse {
            endpoint: endpoint.to_string(),
            source,
        })?;
    let id = parsed
        .get("id")
        .and_then(Value::as_u64)
        .ok_or_else(|| GhOperatorError::Validation("issue response missing id".into()))?;
    let number = parsed
        .get("number")
        .and_then(Value::as_u64)
        .ok_or_else(|| GhOperatorError::Validation("issue response missing number".into()))?;
    Ok(OperatorIssueSummary {
        id,
        number,
        title: parsed
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        body: parsed
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        state: parsed
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("open")
            .to_string(),
    })
}

fn parse_pr_number_from_url(url: &str) -> Option<u64> {
    url.trim_end_matches('/')
        .rsplit('/')
        .next()
        .and_then(|s| s.parse::<u64>().ok())
}

fn percent_encode_label_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod hostname_pinning_tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn gh_operator_for_github_com_pins_hostname_arg_and_env_override() {
        let pinned = GhCliOperatorClient::for_github_com("/usr/bin/gh", "mikeacjones");
        assert_eq!(pinned.hostname(), Some("github.com"));

        // Verify `gh api` (used by `ensure_verified_operator`, reads, and mutations) pins
        // BOTH `--hostname github.com` AND `GH_HOST=github.com` (overriding any ambient `GH_HOST`).
        let api_cmd = pinned.build_gh_api_command("GET", "user", false);
        let api_args: Vec<&str> = api_cmd
            .get_args()
            .map(|a| a.to_str().expect("utf8 arg"))
            .collect();
        assert_eq!(
            api_args,
            vec!["api", "--hostname", "github.com", "--method", "GET", "user"]
        );
        let api_envs: Vec<(&OsStr, Option<&OsStr>)> = api_cmd.get_envs().collect();
        assert!(
            api_envs.contains(&(OsStr::new("GH_HOST"), Some(OsStr::new("github.com")))),
            "gh api command must set GH_HOST=github.com to override ambient GH_HOST"
        );
        assert!(
            api_envs.contains(&(OsStr::new("GH_TOKEN"), None))
                && api_envs.contains(&(OsStr::new("GITHUB_TOKEN"), None)),
            "gh api command must strip ambient GH_TOKEN / GITHUB_TOKEN"
        );

        // Verify `gh auth` commands also pin `--hostname github.com` and `GH_HOST=github.com`.
        let auth_cmd = pinned.build_gh_auth_command("status");
        let auth_args: Vec<&str> = auth_cmd
            .get_args()
            .map(|a| a.to_str().expect("utf8 arg"))
            .collect();
        assert_eq!(auth_args, vec!["auth", "status", "--hostname", "github.com"]);
        assert!(
            auth_cmd
                .get_envs()
                .any(|(k, v)| k == OsStr::new("GH_HOST") && v == Some(OsStr::new("github.com")))
        );

        // Verify unpinned default (`GhCliOperatorClient::new`) leaves frozen v1 args untouched,
        // and `pinned_to_hostname("github.com")` upgrades cleanly.
        let unpinned = GhCliOperatorClient::new("/usr/bin/gh", "mikeacjones");
        assert_eq!(unpinned.hostname(), None);
        let unpinned_cmd = unpinned.build_gh_api_command("GET", "user", false);
        let unpinned_args: Vec<&str> = unpinned_cmd
            .get_args()
            .map(|a| a.to_str().expect("utf8 arg"))
            .collect();
        assert_eq!(unpinned_args, vec!["api", "--method", "GET", "user"]);
        assert!(unpinned.pinned_to_hostname("github.com").is_some());
    }
}
