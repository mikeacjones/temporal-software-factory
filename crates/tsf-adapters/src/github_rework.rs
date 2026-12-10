//! GitHub REST adapter surface for `#33` epoch-bounded `Rework`, reverse-dependency
//! `issues.closed` wakeups (`GET /repos/{owner}/{repo}/issues/{B}/dependencies/blocking`),
//! coalesced human `pull_request_review` threads (`GET .../reviews/{id}` & `/comments`),
//! inline thread replies (`POST .../pulls/{pr}/comments/{cid}/replies`), and closed-PR
//! `_tsf-artifacts/pr-<m>` branch pruning (`GET /git/matching-refs/...` & `DELETE /git/refs/...`).

use serde::{Deserialize, Serialize};

use crate::github::{
    GITHUB_API_VERSION, GitHubAppClient, GitHubError, TokenScope, check_github_response,
};
use crate::time::current_unix_secs;

/// One dependent issue returned by `GET /repos/{owner}/{repo}/issues/{blocker}/dependencies/blocking`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedDependentIssue {
    pub number: u64,
    pub title: String,
    pub body: String,
    pub state: String,
    pub labels: Vec<String>,
}

/// Summary of a single pull request review (`GET /repos/{owner}/{repo}/pulls/{pr}/reviews/{review_id}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullRequestReviewDetail {
    pub id: u64,
    pub state: String,
    pub body: String,
    pub author_login: String,
    pub author_is_bot: bool,
}

/// One inline diff-anchored comment belonging to a specific pull request review
/// (`GET /repos/{owner}/{repo}/pulls/{pr}/reviews/{review_id}/comments`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullRequestReviewInlineComment {
    pub id: u64,
    pub path: String,
    pub line: Option<i64>,
    pub diff_hunk: String,
    pub body: String,
    pub author_login: String,
}

#[derive(Debug, Deserialize)]
struct LabelApi {
    #[serde(default)]
    name: String,
}

#[derive(Debug, Deserialize)]
struct DependentIssueApi {
    number: u64,
    #[serde(default)]
    title: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    state: String,
    #[serde(default)]
    labels: Vec<LabelApi>,
}

#[derive(Debug, Deserialize)]
struct UserApi {
    #[serde(default)]
    login: String,
    #[serde(rename = "type", default)]
    user_type: String,
}

#[derive(Debug, Deserialize)]
struct ReviewDetailApi {
    id: u64,
    #[serde(default)]
    state: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    user: Option<UserApi>,
}

#[derive(Debug, Deserialize)]
struct ReviewCommentApi {
    id: u64,
    #[serde(default)]
    path: String,
    #[serde(default)]
    line: Option<i64>,
    #[serde(default)]
    original_line: Option<i64>,
    #[serde(default)]
    diff_hunk: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    user: Option<UserApi>,
}

#[derive(Debug, Deserialize)]
struct CreatedReplyApi {
    id: u64,
}

#[derive(Debug, Deserialize)]
struct MatchingRefApi {
    #[serde(rename = "ref", default)]
    git_ref: String,
}

/// Parse `_tsf-artifacts/pr-<m>` (or `refs/heads/_tsf-artifacts/pr-<m>`) into `(pr_number, "_tsf-artifacts/pr-<m>")`.
pub fn parse_artifact_branch_pr_number(raw_ref: &str) -> Option<(u64, String)> {
    let trimmed = raw_ref.trim();
    let branch = trimmed.strip_prefix("refs/heads/").unwrap_or(trimmed);
    let num_str = branch.strip_prefix("_tsf-artifacts/pr-")?;
    let pr_num = num_str.parse::<u64>().ok().filter(|n| *n > 0)?;
    Some((pr_num, branch.to_string()))
}

impl GitHubAppClient {
    pub(crate) async fn fetch_issues_blocked_by(
        &self,
        owner: &str,
        repo: &str,
        blocker_issue_number: u64,
    ) -> Result<Vec<BlockedDependentIssue>, GitHubError> {
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission("issues", "read");
        let token = self.installation_token(owner, &scope, now_secs).await?;

        let resp = self
            .http
            .get(format!(
                "{}/repos/{owner}/{repo}/issues/{blocker_issue_number}/dependencies/blocking",
                self.api_base_url
            ))
            .query(&[("per_page", "100")])
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .send()
            .await?;
        if resp.status().as_u16() == 404 {
            return Ok(Vec::new());
        }
        let resp = check_github_response(resp, now_secs).await?;
        let parsed: Vec<DependentIssueApi> = resp.json().await?;
        Ok(parsed
            .into_iter()
            .map(|i| BlockedDependentIssue {
                number: i.number,
                title: i.title,
                body: i.body.unwrap_or_default(),
                state: i.state,
                labels: i.labels.into_iter().map(|l| l.name).collect(),
            })
            .collect())
    }

    pub(crate) async fn fetch_pull_request_review_detail(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
        review_id: u64,
    ) -> Result<PullRequestReviewDetail, GitHubError> {
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission("pull_requests", "read");
        let token = self.installation_token(owner, &scope, now_secs).await?;

        let resp = self
            .http
            .get(format!(
                "{}/repos/{owner}/{repo}/pulls/{pr_number}/reviews/{review_id}",
                self.api_base_url
            ))
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .send()
            .await?;
        let resp = check_github_response(resp, now_secs).await?;
        let parsed: ReviewDetailApi = resp.json().await?;
        let (author_login, author_is_bot) = match parsed.user {
            Some(u) => {
                let is_bot =
                    u.user_type.eq_ignore_ascii_case("Bot") || u.login.ends_with("[bot]");
                (u.login, is_bot)
            }
            None => (String::new(), false),
        };
        Ok(PullRequestReviewDetail {
            id: parsed.id,
            state: parsed.state,
            body: parsed.body.unwrap_or_default(),
            author_login,
            author_is_bot,
        })
    }

    pub(crate) async fn fetch_pull_request_review_comments(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
        review_id: u64,
    ) -> Result<Vec<PullRequestReviewInlineComment>, GitHubError> {
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission("pull_requests", "read");
        let token = self.installation_token(owner, &scope, now_secs).await?;

        let resp = self
            .http
            .get(format!(
                "{}/repos/{owner}/{repo}/pulls/{pr_number}/reviews/{review_id}/comments",
                self.api_base_url
            ))
            .query(&[("per_page", "100")])
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .send()
            .await?;
        let resp = check_github_response(resp, now_secs).await?;
        let parsed: Vec<ReviewCommentApi> = resp.json().await?;
        Ok(parsed
            .into_iter()
            .map(|c| PullRequestReviewInlineComment {
                id: c.id,
                path: c.path,
                line: c.line.or(c.original_line),
                diff_hunk: c.diff_hunk.unwrap_or_default(),
                body: c.body.unwrap_or_default(),
                author_login: c.user.map(|u| u.login).unwrap_or_default(),
            })
            .collect())
    }

    pub(crate) async fn post_reply_to_review_comment(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
        comment_id: u64,
        body: &str,
    ) -> Result<u64, GitHubError> {
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission("pull_requests", "write");
        let token = self.installation_token(owner, &scope, now_secs).await?;

        let resp = self
            .http
            .post(format!(
                "{}/repos/{owner}/{repo}/pulls/{pr_number}/comments/{comment_id}/replies",
                self.api_base_url
            ))
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .json(&serde_json::json!({ "body": body }))
            .send()
            .await?;
        let resp = check_github_response(resp, now_secs).await?;
        let created: CreatedReplyApi = resp.json().await?;
        Ok(created.id)
    }

    pub(crate) async fn fetch_artifact_branches(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<Vec<(u64, String)>, GitHubError> {
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission("contents", "read");
        let token = self.installation_token(owner, &scope, now_secs).await?;

        let resp = self
            .http
            .get(format!(
                "{}/repos/{owner}/{repo}/git/matching-refs/heads/_tsf-artifacts/pr-",
                self.api_base_url
            ))
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .send()
            .await?;
        if resp.status().as_u16() == 404 {
            return Ok(Vec::new());
        }
        let resp = check_github_response(resp, now_secs).await?;
        let parsed: Vec<MatchingRefApi> = resp.json().await?;
        Ok(parsed
            .into_iter()
            .filter_map(|r| parse_artifact_branch_pr_number(&r.git_ref))
            .collect())
    }

    pub(crate) async fn delete_git_branch_ref(
        &self,
        owner: &str,
        repo: &str,
        branch_name: &str,
    ) -> Result<bool, GitHubError> {
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission("contents", "write");
        let token = self.installation_token(owner, &scope, now_secs).await?;

        let trimmed = branch_name.trim_start_matches("refs/heads/");
        let resp = self
            .http
            .delete(format!(
                "{}/repos/{owner}/{repo}/git/refs/heads/{trimmed}",
                self.api_base_url
            ))
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .send()
            .await?;
        if matches!(resp.status().as_u16(), 404 | 422) {
            return Ok(false);
        }
        let _ = check_github_response(resp, now_secs).await?;
        Ok(true)
    }
}
