//! Host `gh` CLI operator write-through adapter (`mikeacjones` identity) for `:7334` **`tsf ui`**
//! HITL mutations (`#44`, Spec §1.1, §1.2, §2.1, ADR-0004, ADR-0012).
//!
//! Executes human approvals, PR merges, clarification replies, `tsf:intake` -> `tsf:ready`
//! promotions, and `/tsf` slash commands strictly via the operator's authenticated host `gh`
//! session—never `tsf-factory[bot]`—and verifies `gh api user` before mutating GitHub.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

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

/// PR review decision submitted by the operator via `tsf ui`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatorPrReviewDecision {
    Approve,
    RequestChanges,
    Comment,
}

impl OperatorPrReviewDecision {
    pub const fn github_event(self) -> &'static str {
        match self {
            Self::Approve => "APPROVE",
            Self::RequestChanges => "REQUEST_CHANGES",
            Self::Comment => "COMMENT",
        }
    }

    pub const fn webhook_state(self) -> &'static str {
        match self {
            Self::Approve => "approved",
            Self::RequestChanges => "changes_requested",
            Self::Comment => "commented",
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

/// Merge method used by `POST /ui/api/actions/pr/merge`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatorPrMergeMethod {
    #[default]
    Squash,
    Merge,
    Rebase,
}

impl OperatorPrMergeMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Squash => "squash",
            Self::Merge => "merge",
            Self::Rebase => "rebase",
        }
    }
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
}

/// Production host `gh` CLI wrapper authenticated strictly as `mikeacjones`.
pub struct GhCliOperatorClient {
    gh_bin: PathBuf,
    expected_operator_login: String,
    verified_login: Mutex<Option<String>>,
}

impl GhCliOperatorClient {
    /// Construct a client targeting `gh_bin` and enforcing `expected_operator_login`.
    pub fn new(gh_bin: impl Into<PathBuf>, expected_operator_login: impl Into<String>) -> Self {
        Self {
            gh_bin: gh_bin.into(),
            expected_operator_login: expected_operator_login.into(),
            verified_login: Mutex::new(None),
        }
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

    pub fn gh_bin(&self) -> &Path {
        &self.gh_bin
    }

    pub fn expected_operator_login(&self) -> &str {
        &self.expected_operator_login
    }

    fn check_login(&self, actual: &str) -> Result<String, GhOperatorError> {
        let clean = actual.trim();
        if clean.is_empty()
            || clean.ends_with("[bot]")
            || !clean.eq_ignore_ascii_case(self.expected_operator_login.trim())
        {
            return Err(GhOperatorError::UnauthorizedIdentity {
                expected: self.expected_operator_login.clone(),
                actual: clean.to_string(),
            });
        }
        Ok(clean.to_string())
    }

    fn ensure_verified_operator(&self) -> Result<String, GhOperatorError> {
        if let Some(cached) = self
            .verified_login
            .lock()
            .expect("verified_login mutex")
            .clone()
        {
            return Ok(cached);
        }
        self.verify_operator_identity()
    }

    fn run_gh_api(
        &self,
        method: &str,
        endpoint: &str,
        json_body: Option<&str>,
    ) -> Result<String, GhOperatorError> {
        let mut cmd = Command::new(&self.gh_bin);
        cmd.args(["api", "--method", method, endpoint]);
        cmd.env("GH_PROMPT_DISABLED", "1");
        // Strip ambient bot token env vars so host `gh` strictly uses the operator's `~/.config/gh` session.
        cmd.env_remove("GITHUB_TOKEN");
        cmd.env_remove("GH_TOKEN");

        if json_body.is_some() {
            cmd.args(["--input", "-"]);
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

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
        let raw = self.run_gh_api("GET", "user", None)?;
        let parsed: GhUserResp =
            serde_json::from_str(&raw).map_err(|source| GhOperatorError::JsonParse {
                endpoint: "user".into(),
                source,
            })?;
        let verified = self.check_login(&parsed.login)?;
        *self.verified_login.lock().expect("verified_login mutex") = Some(verified.clone());
        Ok(verified)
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
}
