//! Native GitHub Sub-issues (`GET`/`POST /repos/{owner}/{repo}/issues/{parent}/sub_issues`)
//! and native `blocked_by` dependency edges (`GET`/`POST /repos/{owner}/{repo}/issues/{child}/dependencies/blocked_by`)
//! for `#49` `Decompose` and `/tsf approve-plan` (Spec §2.1 #9, §2.2 #4, ADR-0012).
//!
//! CRITICAL: Both GitHub's `/sub_issues` (`sub_issue_id`) and `/dependencies/blocked_by` (`issue_id`)
//! REST endpoints require the numeric global database ID (`issue.id`), NEVER the repository-scoped
//! issue number (`issue.number`).

use serde::{Deserialize, Serialize};

use crate::github::{
    GITHUB_API_VERSION, GitHubAppClient, GitHubError, TokenScope, check_github_response,
};
use crate::time::current_unix_secs;

/// Issue summary preserving both the numeric global GitHub database `id` (`issue.id`)
/// and the repository-scoped `number` (`issue.number`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubIssueSummary {
    /// Numeric GitHub database ID (`issue.id`) required by `/sub_issues` and `/dependencies/blocked_by`.
    pub id: u64,
    /// Repository-scoped issue number (`issue.number`, e.g., `#101`).
    pub number: u64,
    pub title: String,
    pub body: String,
    pub state: String,
    #[serde(default)]
    pub labels: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct LabelApi {
    #[serde(default)]
    name: String,
}

#[derive(Debug, Deserialize)]
struct SubIssueApi {
    id: u64,
    number: u64,
    #[serde(default)]
    title: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    state: String,
    #[serde(default)]
    labels: Vec<LabelApi>,
    #[serde(default)]
    pull_request: Option<serde_json::Value>,
}

impl From<SubIssueApi> for SubIssueSummary {
    fn from(api: SubIssueApi) -> Self {
        Self {
            id: api.id,
            number: api.number,
            title: api.title,
            body: api.body.unwrap_or_default(),
            state: api.state,
            labels: api.labels.into_iter().map(|l| l.name).collect(),
        }
    }
}

fn is_already_exists_422(body_text: &str) -> bool {
    let lower = body_text.to_ascii_lowercase();
    lower.contains("already") || lower.contains("duplicate") || lower.contains("exists")
}

impl GitHubAppClient {
    pub(crate) async fn fetch_sub_issues(
        &self,
        owner: &str,
        repo: &str,
        parent_issue_number: u64,
    ) -> Result<Vec<SubIssueSummary>, GitHubError> {
        const PER_PAGE: usize = 100;
        const MAX_PAGES: u32 = 50;

        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission("issues", "read");
        let token = self.installation_token(owner, &scope, now_secs).await?;
        let url = format!(
            "{}/repos/{owner}/{repo}/issues/{parent_issue_number}/sub_issues",
            self.api_base_url
        );

        let mut out = Vec::new();
        for page in 1..=MAX_PAGES {
            let page_str = page.to_string();
            let resp = self
                .http
                .get(&url)
                .query(&[("per_page", "100"), ("page", page_str.as_str())])
                .bearer_auth(token.as_str())
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .send()
                .await?;
            if resp.status().as_u16() == 404 {
                return Ok(out);
            }
            let resp = check_github_response(resp, now_secs).await?;
            let parsed: Vec<SubIssueApi> = resp.json().await?;
            let count = parsed.len();
            out.extend(parsed.into_iter().map(SubIssueSummary::from));
            if count < PER_PAGE {
                return Ok(out);
            }
        }
        Err(GitHubError::Api {
            status: 0,
            message: format!(
                "sub_issues pagination limit ({MAX_PAGES} pages) exceeded for {owner}/{repo}#{parent_issue_number}"
            ),
        })
    }

    pub(crate) async fn fetch_repo_issues_with_ids(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<Vec<SubIssueSummary>, GitHubError> {
        const PER_PAGE: usize = 100;
        const MAX_PAGES: u32 = 50;

        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission("issues", "read");
        let token = self.installation_token(owner, &scope, now_secs).await?;
        let url = format!("{}/repos/{owner}/{repo}/issues", self.api_base_url);

        let mut out = Vec::new();
        for page in 1..=MAX_PAGES {
            let page_str = page.to_string();
            let resp = self
                .http
                .get(&url)
                .query(&[
                    ("state", "all"),
                    ("per_page", "100"),
                    ("page", page_str.as_str()),
                ])
                .bearer_auth(token.as_str())
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .send()
                .await?;
            let resp = check_github_response(resp, now_secs).await?;
            let parsed: Vec<SubIssueApi> = resp.json().await?;
            let raw_count = parsed.len();
            out.extend(
                parsed
                    .into_iter()
                    .filter(|item| item.pull_request.is_none())
                    .map(SubIssueSummary::from),
            );
            if raw_count < PER_PAGE {
                return Ok(out);
            }
        }
        Err(GitHubError::Api {
            status: 0,
            message: format!(
                "repository issues pagination limit ({MAX_PAGES} pages) exceeded for {owner}/{repo}"
            ),
        })
    }

    pub(crate) async fn post_sub_issue_ticket(
        &self,
        owner: &str,
        repo: &str,
        title: &str,
        body: &str,
        labels: &[String],
    ) -> Result<SubIssueSummary, GitHubError> {
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission("issues", "write");
        let token = self.installation_token(owner, &scope, now_secs).await?;

        let payload = serde_json::json!({
            "title": title,
            "body": body,
            "labels": labels,
        });
        let resp = self
            .http
            .post(format!("{}/repos/{owner}/{repo}/issues", self.api_base_url))
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .json(&payload)
            .send()
            .await?;
        let resp = check_github_response(resp, now_secs).await?;
        let created: SubIssueApi = resp.json().await?;
        Ok(SubIssueSummary::from(created))
    }

    pub(crate) async fn patch_issue_ticket(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u64,
        title: &str,
        body: &str,
    ) -> Result<SubIssueSummary, GitHubError> {
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission("issues", "write");
        let token = self.installation_token(owner, &scope, now_secs).await?;

        let payload = serde_json::json!({
            "title": title,
            "body": body,
        });
        let resp = self
            .http
            .patch(format!(
                "{}/repos/{owner}/{repo}/issues/{issue_number}",
                self.api_base_url
            ))
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .json(&payload)
            .send()
            .await?;
        let resp = check_github_response(resp, now_secs).await?;
        let updated: SubIssueApi = resp.json().await?;
        Ok(SubIssueSummary::from(updated))
    }

    pub(crate) async fn post_sub_issue_link(
        &self,
        owner: &str,
        repo: &str,
        parent_issue_number: u64,
        sub_issue_id: u64,
    ) -> Result<(), GitHubError> {
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission("issues", "write");
        let token = self.installation_token(owner, &scope, now_secs).await?;

        let resp = self
            .http
            .post(format!(
                "{}/repos/{owner}/{repo}/issues/{parent_issue_number}/sub_issues",
                self.api_base_url
            ))
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .json(&serde_json::json!({
                "sub_issue_id": sub_issue_id,
            }))
            .send()
            .await?;
        if resp.status().as_u16() == 422 {
            let text = resp.text().await.unwrap_or_default();
            if is_already_exists_422(&text) {
                return Ok(());
            }
            return Err(GitHubError::Api {
                status: 422,
                message: text,
            });
        }
        let _ = check_github_response(resp, now_secs).await?;
        Ok(())
    }

    pub(crate) async fn fetch_blocked_by_dependencies(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u64,
    ) -> Result<Vec<SubIssueSummary>, GitHubError> {
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission("issues", "read");
        let token = self.installation_token(owner, &scope, now_secs).await?;

        let resp = self
            .http
            .get(format!(
                "{}/repos/{owner}/{repo}/issues/{issue_number}/dependencies/blocked_by",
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
        let parsed: Vec<SubIssueApi> = resp.json().await?;
        Ok(parsed.into_iter().map(SubIssueSummary::from).collect())
    }

    pub(crate) async fn post_blocked_by_dependency(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u64,
        blocking_issue_id: u64,
    ) -> Result<(), GitHubError> {
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission("issues", "write");
        let token = self.installation_token(owner, &scope, now_secs).await?;

        let resp = self
            .http
            .post(format!(
                "{}/repos/{owner}/{repo}/issues/{issue_number}/dependencies/blocked_by",
                self.api_base_url
            ))
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .json(&serde_json::json!({
                "issue_id": blocking_issue_id,
            }))
            .send()
            .await?;
        if resp.status().as_u16() == 422 {
            let text = resp.text().await.unwrap_or_default();
            if is_already_exists_422(&text) {
                return Ok(());
            }
            return Err(GitHubError::Api {
                status: 422,
                message: text,
            });
        }
        let _ = check_github_response(resp, now_secs).await?;
        Ok(())
    }

    pub(crate) async fn patch_close_issue(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u64,
    ) -> Result<(), GitHubError> {
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission("issues", "write");
        let token = self.installation_token(owner, &scope, now_secs).await?;

        let resp = self
            .http
            .patch(format!(
                "{}/repos/{owner}/{repo}/issues/{issue_number}",
                self.api_base_url
            ))
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .json(&serde_json::json!({
                "state": "closed",
                "state_reason": "completed",
            }))
            .send()
            .await?;
        let _ = check_github_response(resp, now_secs).await?;
        Ok(())
    }
}
