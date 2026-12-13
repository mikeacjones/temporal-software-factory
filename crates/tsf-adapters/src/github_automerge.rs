//! GitHub REST adapter surface for Rung-3 `autonomous_squash` pull request merging (`#52`):
//! - `PUT /repos/{owner}/{repo}/pulls/{pr_number}/merge` (`merge_method: "squash"`, `sha: head_sha`)
//!   with downscoped `pull_requests: write` + `contents: write` installation tokens and
//!   explicit classification of `Merged` (`200`), `HeadShaMismatch` (`409` head branch modified),
//!   and `NotMergeable` (`405` / `409` merge conflict or branch protection) (Spec §2.1 #3, §2.3).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tsf_policy::config::MergeMethod;

use crate::github::{
    GITHUB_API_VERSION, GitHubAppClient, GitHubError, TokenScope, check_github_response,
    compute_retry_delay,
};
use crate::time::current_unix_secs;

/// Request payload for `PUT /repos/{owner}/{repo}/pulls/{pr_number}/merge` (`#52` AC 3, `#76`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SquashMergePullRequestRequest {
    /// Mandatory expected head commit SHA; GitHub rejects the merge with HTTP `409` if the PR
    /// head branch advanced concurrently.
    pub sha: String,
    #[serde(default)]
    pub commit_title: Option<String>,
    #[serde(default)]
    pub commit_message: Option<String>,
    /// Pull request merge method (`"rebase"`, `"merge"`, or `"squash"`).
    /// When `None`, defaults to `"squash"` for backwards compatibility with low-level callers;
    /// `LiveAutonomousMergeExecutor` resolves `[git].merge_method` from `.tsf.toml` (default
    /// `"rebase"`) and passes `Some(...)` explicitly (`#76`).
    #[serde(default)]
    pub merge_method: Option<MergeMethod>,
}

/// Classified outcome of `PUT /repos/{owner}/{repo}/pulls/{pr_number}/merge` (`#52` AC 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum SquashMergePullRequestOutcome {
    /// Pull request was squash-merged onto `base_branch` (`200 OK`, `"merged": true`).
    Merged { sha: String, message: String },
    /// Pull request could not be merged due to merge conflicts or unsatisfied status checks
    /// (`405 Method Not Allowed` or non-SHA-mismatch `409 Conflict`).
    NotMergeable { status: u16, message: String },
    /// Pull request head branch moved past `req.sha` (`409 Conflict` `"Head branch was modified..."`).
    HeadShaMismatch { status: u16, message: String },
}

#[derive(Debug, Deserialize)]
struct SquashMergeResponseApi {
    #[serde(default)]
    sha: String,
    #[serde(default)]
    merged: bool,
    #[serde(default)]
    message: String,
}

fn extract_error_message(raw_body: &str) -> String {
    if let Ok(val) = serde_json::from_str::<Value>(raw_body)
        && let Some(msg) = val.get("message").and_then(Value::as_str)
        && !msg.trim().is_empty()
    {
        return msg.trim().to_string();
    }
    raw_body.trim().to_string()
}

fn is_head_sha_mismatch_message(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("head branch was modified")
        || (lower.contains("head") && lower.contains("modified"))
        || (lower.contains("sha") && lower.contains("does not match"))
        || (lower.contains("expected") && lower.contains("head"))
}

impl GitHubAppClient {
    /// Execute `PUT /repos/{owner}/{repo}/pulls/{pr_number}/merge` with the configured
    /// `merge_method` (`"rebase"`, `"merge"`, or `"squash"`) and `sha: req.sha` (`#52` AC 3, `#76`).
    pub async fn put_pull_request_squash_merge(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
        req: &SquashMergePullRequestRequest,
    ) -> Result<SquashMergePullRequestOutcome, GitHubError> {
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo)
            .with_permission("pull_requests", "write")
            .with_permission("contents", "write");
        let token = self.installation_token(owner, &scope, now_secs).await?;

        let effective_method = req.merge_method.unwrap_or(MergeMethod::Squash);
        let mut payload = serde_json::json!({
            "merge_method": effective_method.as_str(),
            "sha": req.sha,
        });
        if effective_method != MergeMethod::Rebase {
            if let Some(title) = req
                .commit_title
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                payload["commit_title"] = Value::String(title.to_string());
            }
            if let Some(msg) = req
                .commit_message
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                payload["commit_message"] = Value::String(msg.to_string());
            }
        }

        let resp = self
            .http
            .put(format!(
                "{}/repos/{owner}/{repo}/pulls/{pr_number}/merge",
                self.api_base_url
            ))
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .json(&payload)
            .send()
            .await?;

        let status = resp.status().as_u16();
        if status == 200 {
            let parsed: SquashMergeResponseApi = resp.json().await?;
            if parsed.merged {
                return Ok(SquashMergePullRequestOutcome::Merged {
                    sha: parsed.sha,
                    message: parsed.message,
                });
            }
            return Ok(SquashMergePullRequestOutcome::NotMergeable {
                status,
                message: parsed.message,
            });
        }

        if status == 405 || status == 409 {
            let headers = resp.headers().clone();
            let raw_body = resp.text().await.unwrap_or_default();
            if let Some(retry_after) = compute_retry_delay(status, &headers, now_secs) {
                return Err(GitHubError::RateLimited {
                    status,
                    retry_after,
                    message: raw_body,
                });
            }
            let message = extract_error_message(&raw_body);
            if status == 409 && is_head_sha_mismatch_message(&message) {
                return Ok(SquashMergePullRequestOutcome::HeadShaMismatch { status, message });
            }
            return Ok(SquashMergePullRequestOutcome::NotMergeable { status, message });
        }

        let _ = check_github_response(resp, now_secs).await?;
        unreachable!("non-200 response handled by check_github_response")
    }
}
