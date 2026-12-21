//! Production async Forgejo REST API v1 client (ADR-0020, Phase 4 Spec §2.7).
//!
//! Strictly separates [`AuthorityContext::Factory`] and [`AuthorityContext::Operator`] token
//! sources — never collapsing factory and operator credentials and failing closed whenever the
//! requested authority token is absent.

use std::time::Duration;

use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tsf_policy::trigger::AuthorityContext;
use zeroize::Zeroizing;

/// Default page size for paginated Forgejo REST API v1 queries.
const DEFAULT_PAGE_LIMIT: usize = 50;
/// Defensive upper bound on pagination iterations to guarantee termination.
const MAX_PAGES: usize = 100;

/// Errors returned by [`ForgejoClient`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ForgejoError {
    #[error(
        "missing Forgejo token for authority {authority:?} during '{operation}' (refusing to fall back to another authority)"
    )]
    MissingAuthorityToken {
        operation: &'static str,
        authority: AuthorityContext,
    },

    #[error("Forgejo rate limited (retry after {retry_after_secs}s): {message}")]
    RateLimited {
        retry_after_secs: u64,
        message: String,
    },

    #[error("Forgejo API error (HTTP {status}): {message}")]
    Api { status: u16, message: String },

    #[error("Forgejo transport error: {0}")]
    Transport(String),

    #[error("Forgejo invalid response: {0}")]
    InvalidResponse(String),

    #[error("Forgejo pagination limit exceeded during '{operation}' (reached max {max_pages} full pages)")]
    PaginationLimitExceeded {
        operation: &'static str,
        max_pages: usize,
    },
}

/// Repository metadata returned by `GET /api/v1/repos/{owner}/{repo}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgejoRepository {
    pub id: u64,
    #[serde(default)]
    pub full_name: String,
    #[serde(default)]
    pub default_branch: String,
    #[serde(default)]
    pub private: bool,
    #[serde(default)]
    pub html_url: String,
    #[serde(default)]
    pub clone_url: String,
}

/// Branch metadata returned by `GET /api/v1/repos/{owner}/{repo}/branches/{branch}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgejoBranch {
    pub name: String,
    pub commit: ForgejoBranchCommit,
}

/// Commit summary nested inside [`ForgejoBranch`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgejoBranchCommit {
    pub id: String,
}

/// Branch protection rule returned by `GET/POST/PATCH /api/v1/repos/{owner}/{repo}/branch_protections`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgejoBranchProtection {
    #[serde(default)]
    pub branch_name: String,
    #[serde(default)]
    pub rule_name: String,
    #[serde(default)]
    pub enable_push: bool,
    #[serde(default)]
    pub enable_status_check: bool,
    #[serde(default)]
    pub status_check_contexts: Vec<String>,
    #[serde(default)]
    pub required_approvals: u32,
    #[serde(default)]
    pub dismiss_stale_approvals: bool,
    #[serde(default)]
    pub block_on_rejected_reviews: bool,
    #[serde(default)]
    pub block_on_official_review_requests: bool,
    #[serde(default)]
    pub block_on_outdated_branch: bool,
    #[serde(default)]
    pub require_signed_commits: bool,
}

impl ForgejoBranchProtection {
    /// Effective rule identifier used for `PATCH /branch_protections/{name}`.
    pub fn effective_rule_name(&self) -> &str {
        if !self.rule_name.is_empty() {
            &self.rule_name
        } else {
            &self.branch_name
        }
    }
}

/// Payload for `POST/PATCH /api/v1/repos/{owner}/{repo}/branch_protections`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgejoBranchProtectionPayload {
    pub branch_name: String,
    pub rule_name: String,
    pub enable_push: bool,
    pub enable_status_check: bool,
    pub status_check_contexts: Vec<String>,
    pub required_approvals: u32,
    pub dismiss_stale_approvals: bool,
    pub block_on_rejected_reviews: bool,
    pub block_on_official_review_requests: bool,
    pub block_on_outdated_branch: bool,
    pub require_signed_commits: bool,
}

/// User summary nested in Forgejo issues, comments, and PRs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgejoUser {
    #[serde(default)]
    pub id: u64,
    #[serde(default)]
    pub login: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub is_admin: bool,
}

impl ForgejoUser {
    /// Canonical login name reported by Forgejo (`login` or fallback `username`).
    pub fn effective_login(&self) -> &str {
        if !self.login.is_empty() {
            &self.login
        } else {
            &self.username
        }
    }
}

/// Repository identity nested inside a pull request head/base branch (`head.repo`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgejoPrBranchRepo {
    #[serde(default)]
    pub full_name: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub owner: Option<ForgejoUser>,
}

/// Branch ref summary nested in [`ForgejoPullRequest`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgejoPrBranchInfo {
    #[serde(default, rename = "ref")]
    pub git_ref: String,
    #[serde(default)]
    pub sha: String,
    #[serde(default)]
    pub repo: Option<ForgejoPrBranchRepo>,
}

impl ForgejoPrBranchInfo {
    /// Returns `true` strictly when `head.repo` is present and matches `{owner}/{repo}`
    /// case-insensitively (failing closed on forks or omitted head repositories).
    pub fn is_same_repo(&self, owner: &str, repo: &str) -> bool {
        let Some(head_repo) = &self.repo else {
            return false;
        };
        let expected = format!("{owner}/{repo}");
        if !head_repo.full_name.trim().is_empty() {
            return head_repo.full_name.trim().eq_ignore_ascii_case(&expected);
        }
        if let Some(head_owner) = head_repo.owner.as_ref().map(ForgejoUser::effective_login)
            && !head_owner.trim().is_empty()
            && !head_repo.name.trim().is_empty()
        {
            return head_owner.trim().eq_ignore_ascii_case(owner)
                && head_repo.name.trim().eq_ignore_ascii_case(repo);
        }
        false
    }
}

/// Pull request object returned by Forgejo `/pulls` endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgejoPullRequest {
    pub id: u64,
    pub number: u64,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub merged: bool,
    #[serde(default)]
    pub mergeable: Option<bool>,
    #[serde(default)]
    pub html_url: String,
    #[serde(default)]
    pub merged_commit_sha: Option<String>,
    #[serde(default)]
    pub merge_commit_sha: Option<String>,
    #[serde(default)]
    pub head: ForgejoPrBranchInfo,
    #[serde(default)]
    pub base: ForgejoPrBranchInfo,
    #[serde(default)]
    pub user: Option<ForgejoUser>,
    #[serde(default)]
    pub labels: Vec<ForgejoLabel>,
    #[serde(default)]
    pub requested_reviewers: Vec<ForgejoUser>,
}

/// Request body for `POST /api/v1/repos/{owner}/{repo}/pulls`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgejoCreatePullRequest {
    pub title: String,
    pub body: String,
    pub head: String,
    pub base: String,
}

/// Request body for `PATCH /api/v1/repos/{owner}/{repo}/pulls/{index}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgejoUpdatePullRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

/// Request body for `POST /api/v1/repos/{owner}/{repo}/pulls/{index}/merge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgejoMergePullRequest {
    #[serde(rename = "Do")]
    pub method: String,
    pub head_commit_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merge_title_field: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub merge_message_field: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub force_merge: Option<bool>,
}

/// Outcome of `POST /api/v1/repos/{owner}/{repo}/pulls/{index}/merge`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForgejoMergeOutcome {
    Merged {
        message: String,
    },
    HeadShaMismatch {
        message: String,
    },
    NotMergeable {
        message: String,
    },
}

/// Commit status returned by `GET/POST /api/v1/repos/{owner}/{repo}/statuses/{sha}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgejoCommitStatus {
    pub id: u64,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub context: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub target_url: String,
}

/// Request body for `POST /api/v1/repos/{owner}/{repo}/statuses/{sha}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgejoCreateCommitStatus {
    pub state: String,
    pub context: String,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_url: Option<String>,
}

/// Label object returned by Forgejo `/labels` endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgejoLabel {
    pub id: u64,
    pub name: String,
    #[serde(default)]
    pub color: String,
}

/// Issue object returned by Forgejo `/issues` and `/dependencies` endpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgejoIssue {
    pub id: u64,
    pub number: u64,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub html_url: String,
    #[serde(default)]
    pub labels: Vec<ForgejoLabel>,
    #[serde(default)]
    pub user: Option<ForgejoUser>,
    #[serde(default)]
    pub pull_request: Option<serde_json::Value>,
}

/// Request body for `POST /api/v1/repos/{owner}/{repo}/issues`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgejoCreateIssue {
    pub title: String,
    pub body: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<u64>,
}

/// Request body for `PATCH /api/v1/repos/{owner}/{repo}/issues/{index}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgejoUpdateIssue {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

/// Comment object returned by Forgejo `/issues/{index}/comments`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForgejoComment {
    pub id: u64,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub html_url: String,
    #[serde(default)]
    pub user: Option<ForgejoUser>,
}

/// Target blocking issue coordinates passed to [`ForgejoClient::add_issue_dependency`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ForgejoIssueDependencyRef<'a> {
    pub owner: &'a str,
    pub repo: &'a str,
    pub index: u64,
}

#[derive(Debug, Deserialize)]
struct ForgejoErrorEnvelope {
    #[serde(default)]
    message: String,
}

/// Async Forgejo REST API v1 client enforcing strict Factory vs Operator credential separation.
pub struct ForgejoClient {
    base_url: String,
    http: reqwest::Client,
    factory_token: Option<Zeroizing<String>>,
    operator_token: Option<Zeroizing<String>>,
}

impl ForgejoClient {
    /// Construct a new [`ForgejoClient`] targeting `base_url` (e.g. `"http://127.0.0.1:3000"`).
    ///
    /// Configure separate credentials via [`Self::with_factory_token`] and
    /// [`Self::with_operator_token`]. Calling an endpoint with an unconfigured authority fails
    /// closed with [`ForgejoError::MissingAuthorityToken`].
    pub fn new(base_url: impl Into<String>) -> Result<Self, ForgejoError> {
        let http = reqwest::Client::builder()
            .user_agent("tsf-forgejo-adapter/1.0")
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| ForgejoError::Transport(format!("failed to build HTTP client: {e}")))?;
        Ok(Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            http,
            factory_token: None,
            operator_token: None,
        })
    }

    /// Attach the [`AuthorityContext::Factory`] API token (zeroized on drop).
    pub fn with_factory_token(mut self, token: impl Into<String>) -> Self {
        let trimmed = token.into().trim().to_string();
        if !trimmed.is_empty() {
            self.factory_token = Some(Zeroizing::new(trimmed));
        }
        self
    }

    /// Attach the [`AuthorityContext::Operator`] API token (zeroized on drop).
    pub fn with_operator_token(mut self, token: impl Into<String>) -> Self {
        let trimmed = token.into().trim().to_string();
        if !trimmed.is_empty() {
            self.operator_token = Some(Zeroizing::new(trimmed));
        }
        self
    }

    /// Override the underlying `reqwest::Client`.
    pub fn with_http_client(mut self, http: reqwest::Client) -> Self {
        self.http = http;
        self
    }

    /// Canonical normalized base URL (no trailing slash).
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Resolve the exact token for `authority`, failing closed when absent.
    pub fn token_for(
        &self,
        authority: AuthorityContext,
        operation: &'static str,
    ) -> Result<&str, ForgejoError> {
        let slot = match authority {
            AuthorityContext::Factory => self.factory_token.as_ref(),
            AuthorityContext::Operator => self.operator_token.as_ref(),
        };
        slot.map(|z| z.as_str())
            .ok_or(ForgejoError::MissingAuthorityToken {
                operation,
                authority,
            })
    }

    fn api_url(&self, path: &str) -> String {
        format!("{}/api/v1/{}", self.base_url, path.trim_start_matches('/'))
    }

    async fn send_raw(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&impl Serialize>,
        authority: AuthorityContext,
        operation: &'static str,
    ) -> Result<(StatusCode, HeaderMap, String), ForgejoError> {
        let token = self.token_for(authority, operation)?;
        let url = self.api_url(path);
        let auth_val = HeaderValue::from_str(&format!("token {token}")).map_err(|e| {
            ForgejoError::Transport(format!("invalid Forgejo authorization header: {e}"))
        })?;

        let mut req = self
            .http
            .request(method, &url)
            .header(AUTHORIZATION, auth_val)
            .header(ACCEPT, "application/json");
        if !query.is_empty() {
            req = req.query(query);
        }
        if let Some(payload) = body {
            req = req.header(CONTENT_TYPE, "application/json").json(payload);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| ForgejoError::Transport(format!("{operation} ({url}): {e}")))?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let text = resp
            .text()
            .await
            .map_err(|e| ForgejoError::Transport(format!("{operation} body read ({url}): {e}")))?;
        Ok((status, headers, text))
    }

    async fn request_json<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<&impl Serialize>,
        authority: AuthorityContext,
        operation: &'static str,
    ) -> Result<T, ForgejoError> {
        let (status, headers, text) = self
            .send_raw(method, path, query, body, authority, operation)
            .await?;
        if !status.is_success() {
            return Err(map_error_status(status, &headers, &text));
        }
        serde_json::from_str(&text).map_err(|e| {
            ForgejoError::InvalidResponse(format!(
                "{operation}: failed to parse JSON response: {e}; body={}",
                truncate_for_log(&text, 300)
            ))
        })
    }

    async fn request_paginated<T: DeserializeOwned>(
        &self,
        path: &str,
        base_query: &[(&str, String)],
        authority: AuthorityContext,
        operation: &'static str,
    ) -> Result<Vec<T>, ForgejoError> {
        self.request_paginated_bounded(
            path,
            base_query,
            authority,
            operation,
            DEFAULT_PAGE_LIMIT,
            MAX_PAGES,
        )
        .await
    }

    async fn request_paginated_bounded<T: DeserializeOwned>(
        &self,
        path: &str,
        base_query: &[(&str, String)],
        authority: AuthorityContext,
        operation: &'static str,
        page_limit: usize,
        max_pages: usize,
    ) -> Result<Vec<T>, ForgejoError> {
        let mut all = Vec::new();
        for page in 1..=max_pages {
            let mut query = base_query.to_vec();
            query.push(("page", page.to_string()));
            query.push(("limit", page_limit.to_string()));
            let batch: Vec<T> = self
                .request_json(
                    Method::GET,
                    path,
                    &query,
                    Option::<&()>::None,
                    authority,
                    operation,
                )
                .await?;
            let count = batch.len();
            all.extend(batch);
            if count < page_limit {
                return Ok(all);
            }
        }
        Err(ForgejoError::PaginationLimitExceeded {
            operation,
            max_pages,
        })
    }

    // -------------------------------------------------------------------------
    // Repository & Branch metadata
    // -------------------------------------------------------------------------

    pub async fn get_repository(
        &self,
        owner: &str,
        repo: &str,
        authority: AuthorityContext,
    ) -> Result<ForgejoRepository, ForgejoError> {
        let path = format!(
            "repos/{}/{}",
            encode_path_segment(owner),
            encode_path_segment(repo)
        );
        self.request_json(
            Method::GET,
            &path,
            &[],
            Option::<&()>::None,
            authority,
            "get_repository",
        )
        .await
    }

    pub async fn get_branch(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
        authority: AuthorityContext,
    ) -> Result<ForgejoBranch, ForgejoError> {
        let path = format!(
            "repos/{}/{}/branches/{}",
            encode_path_segment(owner),
            encode_path_segment(repo),
            encode_path_segment(branch)
        );
        self.request_json(
            Method::GET,
            &path,
            &[],
            Option::<&()>::None,
            authority,
            "get_branch",
        )
        .await
    }

    // -------------------------------------------------------------------------
    // Branch protections
    // -------------------------------------------------------------------------

    pub async fn list_branch_protections(
        &self,
        owner: &str,
        repo: &str,
        authority: AuthorityContext,
    ) -> Result<Vec<ForgejoBranchProtection>, ForgejoError> {
        let path = format!(
            "repos/{}/{}/branch_protections",
            encode_path_segment(owner),
            encode_path_segment(repo)
        );
        self.request_json(
            Method::GET,
            &path,
            &[],
            Option::<&()>::None,
            authority,
            "list_branch_protections",
        )
        .await
    }

    pub async fn create_branch_protection(
        &self,
        owner: &str,
        repo: &str,
        payload: &ForgejoBranchProtectionPayload,
        authority: AuthorityContext,
    ) -> Result<ForgejoBranchProtection, ForgejoError> {
        let path = format!(
            "repos/{}/{}/branch_protections",
            encode_path_segment(owner),
            encode_path_segment(repo)
        );
        self.request_json(
            Method::POST,
            &path,
            &[],
            Some(payload),
            authority,
            "create_branch_protection",
        )
        .await
    }

    pub async fn update_branch_protection(
        &self,
        owner: &str,
        repo: &str,
        rule_name: &str,
        payload: &ForgejoBranchProtectionPayload,
        authority: AuthorityContext,
    ) -> Result<ForgejoBranchProtection, ForgejoError> {
        let path = format!(
            "repos/{}/{}/branch_protections/{}",
            encode_path_segment(owner),
            encode_path_segment(repo),
            encode_path_segment(rule_name)
        );
        self.request_json(
            Method::PATCH,
            &path,
            &[],
            Some(payload),
            authority,
            "update_branch_protection",
        )
        .await
    }

    // -------------------------------------------------------------------------
    // Pull requests & conditional expected-SHA merge
    // -------------------------------------------------------------------------

    pub async fn list_pull_requests(
        &self,
        owner: &str,
        repo: &str,
        state: &str,
        authority: AuthorityContext,
    ) -> Result<Vec<ForgejoPullRequest>, ForgejoError> {
        let path = format!(
            "repos/{}/{}/pulls",
            encode_path_segment(owner),
            encode_path_segment(repo)
        );
        self.request_paginated(
            &path,
            &[("state", state.to_string())],
            authority,
            "list_pull_requests",
        )
        .await
    }

    pub async fn get_pull_request(
        &self,
        owner: &str,
        repo: &str,
        index: u64,
        authority: AuthorityContext,
    ) -> Result<ForgejoPullRequest, ForgejoError> {
        let path = format!(
            "repos/{}/{}/pulls/{index}",
            encode_path_segment(owner),
            encode_path_segment(repo)
        );
        self.request_json(
            Method::GET,
            &path,
            &[],
            Option::<&()>::None,
            authority,
            "get_pull_request",
        )
        .await
    }

    pub async fn create_pull_request(
        &self,
        owner: &str,
        repo: &str,
        req: &ForgejoCreatePullRequest,
        authority: AuthorityContext,
    ) -> Result<ForgejoPullRequest, ForgejoError> {
        let path = format!(
            "repos/{}/{}/pulls",
            encode_path_segment(owner),
            encode_path_segment(repo)
        );
        self.request_json(
            Method::POST,
            &path,
            &[],
            Some(req),
            authority,
            "create_pull_request",
        )
        .await
    }

    pub async fn update_pull_request(
        &self,
        owner: &str,
        repo: &str,
        index: u64,
        req: &ForgejoUpdatePullRequest,
        authority: AuthorityContext,
    ) -> Result<ForgejoPullRequest, ForgejoError> {
        let path = format!(
            "repos/{}/{}/pulls/{index}",
            encode_path_segment(owner),
            encode_path_segment(repo)
        );
        self.request_json(
            Method::PATCH,
            &path,
            &[],
            Some(req),
            authority,
            "update_pull_request",
        )
        .await
    }

    pub async fn request_pull_request_reviewers(
        &self,
        owner: &str,
        repo: &str,
        index: u64,
        reviewers: &[String],
        authority: AuthorityContext,
    ) -> Result<(), ForgejoError> {
        #[derive(Serialize)]
        struct Body<'a> {
            reviewers: &'a [String],
        }
        let path = format!(
            "repos/{}/{}/pulls/{index}/requested_reviewers",
            encode_path_segment(owner),
            encode_path_segment(repo)
        );
        let (status, headers, text) = self
            .send_raw(
                Method::POST,
                &path,
                &[],
                Some(&Body { reviewers }),
                authority,
                "request_pull_request_reviewers",
            )
            .await?;
        if status.is_success() {
            Ok(())
        } else {
            Err(map_error_status(status, &headers, &text))
        }
    }

    pub async fn merge_pull_request(
        &self,
        owner: &str,
        repo: &str,
        index: u64,
        req: &ForgejoMergePullRequest,
        authority: AuthorityContext,
    ) -> Result<ForgejoMergeOutcome, ForgejoError> {
        let path = format!(
            "repos/{}/{}/pulls/{index}/merge",
            encode_path_segment(owner),
            encode_path_segment(repo)
        );
        let (status, headers, text) = self
            .send_raw(
                Method::POST,
                &path,
                &[],
                Some(req),
                authority,
                "merge_pull_request",
            )
            .await?;

        if status.is_success() {
            let msg = extract_error_message(&text);
            return Ok(ForgejoMergeOutcome::Merged {
                message: if msg.is_empty() {
                    "pull request merged".to_string()
                } else {
                    msg
                },
            });
        }

        let message = extract_error_message(&text);
        let lower = message.to_ascii_lowercase();
        if status == StatusCode::CONFLICT
            && (lower.contains("head out of date")
                || lower.contains("head_commit_id")
                || lower.contains("head branch")
                || lower.contains("modified"))
        {
            return Ok(ForgejoMergeOutcome::HeadShaMismatch { message });
        }

        if matches!(
            status,
            StatusCode::METHOD_NOT_ALLOWED | StatusCode::CONFLICT | StatusCode::UNPROCESSABLE_ENTITY
        ) {
            return Ok(ForgejoMergeOutcome::NotMergeable { message });
        }

        Err(map_error_status(status, &headers, &text))
    }

    // -------------------------------------------------------------------------
    // Commit statuses
    // -------------------------------------------------------------------------

    pub async fn list_commit_statuses(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
        authority: AuthorityContext,
    ) -> Result<Vec<ForgejoCommitStatus>, ForgejoError> {
        let path = format!(
            "repos/{}/{}/statuses/{}",
            encode_path_segment(owner),
            encode_path_segment(repo),
            encode_path_segment(sha)
        );
        self.request_paginated(&path, &[], authority, "list_commit_statuses")
            .await
    }

    pub async fn create_commit_status(
        &self,
        owner: &str,
        repo: &str,
        sha: &str,
        req: &ForgejoCreateCommitStatus,
        authority: AuthorityContext,
    ) -> Result<ForgejoCommitStatus, ForgejoError> {
        let path = format!(
            "repos/{}/{}/statuses/{}",
            encode_path_segment(owner),
            encode_path_segment(repo),
            encode_path_segment(sha)
        );
        self.request_json(
            Method::POST,
            &path,
            &[],
            Some(req),
            authority,
            "create_commit_status",
        )
        .await
    }

    // -------------------------------------------------------------------------
    // Issues & Comments
    // -------------------------------------------------------------------------

    pub async fn list_issues(
        &self,
        owner: &str,
        repo: &str,
        state: &str,
        authority: AuthorityContext,
    ) -> Result<Vec<ForgejoIssue>, ForgejoError> {
        let path = format!(
            "repos/{}/{}/issues",
            encode_path_segment(owner),
            encode_path_segment(repo)
        );
        self.request_paginated(
            &path,
            &[
                ("state", state.to_string()),
                ("type", "issues".to_string()),
            ],
            authority,
            "list_issues",
        )
        .await
    }

    pub async fn get_issue(
        &self,
        owner: &str,
        repo: &str,
        index: u64,
        authority: AuthorityContext,
    ) -> Result<ForgejoIssue, ForgejoError> {
        let path = format!(
            "repos/{}/{}/issues/{index}",
            encode_path_segment(owner),
            encode_path_segment(repo)
        );
        self.request_json(
            Method::GET,
            &path,
            &[],
            Option::<&()>::None,
            authority,
            "get_issue",
        )
        .await
    }

    pub async fn create_issue(
        &self,
        owner: &str,
        repo: &str,
        req: &ForgejoCreateIssue,
        authority: AuthorityContext,
    ) -> Result<ForgejoIssue, ForgejoError> {
        let path = format!(
            "repos/{}/{}/issues",
            encode_path_segment(owner),
            encode_path_segment(repo)
        );
        self.request_json(
            Method::POST,
            &path,
            &[],
            Some(req),
            authority,
            "create_issue",
        )
        .await
    }

    pub async fn update_issue(
        &self,
        owner: &str,
        repo: &str,
        index: u64,
        req: &ForgejoUpdateIssue,
        authority: AuthorityContext,
    ) -> Result<ForgejoIssue, ForgejoError> {
        let path = format!(
            "repos/{}/{}/issues/{index}",
            encode_path_segment(owner),
            encode_path_segment(repo)
        );
        self.request_json(
            Method::PATCH,
            &path,
            &[],
            Some(req),
            authority,
            "update_issue",
        )
        .await
    }

    pub async fn list_issue_comments(
        &self,
        owner: &str,
        repo: &str,
        index: u64,
        authority: AuthorityContext,
    ) -> Result<Vec<ForgejoComment>, ForgejoError> {
        let path = format!(
            "repos/{}/{}/issues/{index}/comments",
            encode_path_segment(owner),
            encode_path_segment(repo)
        );
        self.request_paginated(&path, &[], authority, "list_issue_comments")
            .await
    }

    pub async fn create_issue_comment(
        &self,
        owner: &str,
        repo: &str,
        index: u64,
        body: &str,
        authority: AuthorityContext,
    ) -> Result<ForgejoComment, ForgejoError> {
        #[derive(Serialize)]
        struct Body<'a> {
            body: &'a str,
        }
        let path = format!(
            "repos/{}/{}/issues/{index}/comments",
            encode_path_segment(owner),
            encode_path_segment(repo)
        );
        self.request_json(
            Method::POST,
            &path,
            &[],
            Some(&Body { body }),
            authority,
            "create_issue_comment",
        )
        .await
    }

    pub async fn update_issue_comment(
        &self,
        owner: &str,
        repo: &str,
        comment_id: u64,
        body: &str,
        authority: AuthorityContext,
    ) -> Result<ForgejoComment, ForgejoError> {
        #[derive(Serialize)]
        struct Body<'a> {
            body: &'a str,
        }
        let path = format!(
            "repos/{}/{}/issues/comments/{comment_id}",
            encode_path_segment(owner),
            encode_path_segment(repo)
        );
        self.request_json(
            Method::PATCH,
            &path,
            &[],
            Some(&Body { body }),
            authority,
            "update_issue_comment",
        )
        .await
    }

    // -------------------------------------------------------------------------
    // Labels
    // -------------------------------------------------------------------------

    pub async fn list_repo_labels(
        &self,
        owner: &str,
        repo: &str,
        authority: AuthorityContext,
    ) -> Result<Vec<ForgejoLabel>, ForgejoError> {
        let path = format!(
            "repos/{}/{}/labels",
            encode_path_segment(owner),
            encode_path_segment(repo)
        );
        self.request_paginated(&path, &[], authority, "list_repo_labels")
            .await
    }

    pub async fn create_repo_label(
        &self,
        owner: &str,
        repo: &str,
        name: &str,
        color: &str,
        authority: AuthorityContext,
    ) -> Result<ForgejoLabel, ForgejoError> {
        #[derive(Serialize)]
        struct Body<'a> {
            name: &'a str,
            color: &'a str,
        }
        let path = format!(
            "repos/{}/{}/labels",
            encode_path_segment(owner),
            encode_path_segment(repo)
        );
        self.request_json(
            Method::POST,
            &path,
            &[],
            Some(&Body { name, color }),
            authority,
            "create_repo_label",
        )
        .await
    }

    /// Resolve label names to repository label IDs, creating missing labels deterministically.
    pub async fn ensure_label_ids(
        &self,
        owner: &str,
        repo: &str,
        names: &[String],
        authority: AuthorityContext,
    ) -> Result<Vec<u64>, ForgejoError> {
        if names.is_empty() {
            return Ok(Vec::new());
        }
        let mut existing = self.list_repo_labels(owner, repo, authority).await?;
        let mut ids = Vec::with_capacity(names.len());
        for raw in names {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(found) = existing
                .iter()
                .find(|l| l.name.eq_ignore_ascii_case(trimmed))
            {
                if !ids.contains(&found.id) {
                    ids.push(found.id);
                }
            } else {
                let created = self
                    .create_repo_label(owner, repo, trimmed, default_label_color(trimmed), authority)
                    .await?;
                ids.push(created.id);
                existing.push(created);
            }
        }
        Ok(ids)
    }

    pub async fn add_issue_labels(
        &self,
        owner: &str,
        repo: &str,
        index: u64,
        label_ids: &[u64],
        authority: AuthorityContext,
    ) -> Result<Vec<ForgejoLabel>, ForgejoError> {
        #[derive(Serialize)]
        struct Body<'a> {
            labels: &'a [u64],
        }
        let path = format!(
            "repos/{}/{}/issues/{index}/labels",
            encode_path_segment(owner),
            encode_path_segment(repo)
        );
        self.request_json(
            Method::POST,
            &path,
            &[],
            Some(&Body { labels: label_ids }),
            authority,
            "add_issue_labels",
        )
        .await
    }

    pub async fn replace_issue_labels(
        &self,
        owner: &str,
        repo: &str,
        index: u64,
        label_ids: &[u64],
        authority: AuthorityContext,
    ) -> Result<Vec<ForgejoLabel>, ForgejoError> {
        #[derive(Serialize)]
        struct Body<'a> {
            labels: &'a [u64],
        }
        let path = format!(
            "repos/{}/{}/issues/{index}/labels",
            encode_path_segment(owner),
            encode_path_segment(repo)
        );
        self.request_json(
            Method::PUT,
            &path,
            &[],
            Some(&Body { labels: label_ids }),
            authority,
            "replace_issue_labels",
        )
        .await
    }

    pub async fn remove_issue_label(
        &self,
        owner: &str,
        repo: &str,
        index: u64,
        label_id: u64,
        authority: AuthorityContext,
    ) -> Result<(), ForgejoError> {
        let path = format!(
            "repos/{}/{}/issues/{index}/labels/{label_id}",
            encode_path_segment(owner),
            encode_path_segment(repo)
        );
        let (status, headers, text) = self
            .send_raw(
                Method::DELETE,
                &path,
                &[],
                Option::<&()>::None,
                authority,
                "remove_issue_label",
            )
            .await?;
        if status.is_success() || status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        Err(map_error_status(status, &headers, &text))
    }

    // -------------------------------------------------------------------------
    // Native issue dependencies
    // -------------------------------------------------------------------------

    pub async fn list_issue_dependencies(
        &self,
        owner: &str,
        repo: &str,
        index: u64,
        authority: AuthorityContext,
    ) -> Result<Vec<ForgejoIssue>, ForgejoError> {
        let path = format!(
            "repos/{}/{}/issues/{index}/dependencies",
            encode_path_segment(owner),
            encode_path_segment(repo)
        );
        self.request_paginated(&path, &[], authority, "list_issue_dependencies")
            .await
    }

    /// List issues in `{owner}/{repo}` that are blocked by issue `{index}` (reverse dependencies).
    pub async fn list_issue_blocks(
        &self,
        owner: &str,
        repo: &str,
        index: u64,
        authority: AuthorityContext,
    ) -> Result<Vec<ForgejoIssue>, ForgejoError> {
        let path = format!(
            "repos/{}/{}/issues/{index}/blocks",
            encode_path_segment(owner),
            encode_path_segment(repo)
        );
        self.request_paginated(&path, &[], authority, "list_issue_blocks")
            .await
    }

    /// Idempotently add a native Forgejo dependency (`index` is blocked by `blocker`).
    pub async fn add_issue_dependency(
        &self,
        owner: &str,
        repo: &str,
        index: u64,
        blocker: ForgejoIssueDependencyRef<'_>,
        authority: AuthorityContext,
    ) -> Result<(), ForgejoError> {
        let path = format!(
            "repos/{}/{}/issues/{index}/dependencies",
            encode_path_segment(owner),
            encode_path_segment(repo)
        );
        let (status, headers, text) = self
            .send_raw(
                Method::POST,
                &path,
                &[],
                Some(&blocker),
                authority,
                "add_issue_dependency",
            )
            .await?;
        if status.is_success() {
            return Ok(());
        }
        let msg = extract_error_message(&text);
        if msg.to_ascii_lowercase().contains("already exist") {
            return Ok(());
        }
        Err(map_error_status(status, &headers, &text))
    }
}

fn default_label_color(name: &str) -> &'static str {
    if name.starts_with("tsf:ready") {
        "#0e8a16"
    } else if name.starts_with("tsf:") {
        "#1d76db"
    } else if name.contains("needs-human") {
        "#d93f0b"
    } else {
        "#5319e7"
    }
}

fn map_error_status(status: StatusCode, headers: &HeaderMap, text: &str) -> ForgejoError {
    let message = extract_error_message(text);
    if status == StatusCode::TOO_MANY_REQUESTS {
        let retry_after_secs = headers
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(5)
            .max(1);
        return ForgejoError::RateLimited {
            retry_after_secs,
            message,
        };
    }
    ForgejoError::Api {
        status: status.as_u16(),
        message,
    }
}

fn extract_error_message(text: &str) -> String {
    if let Ok(env) = serde_json::from_str::<ForgejoErrorEnvelope>(text)
        && !env.message.trim().is_empty()
    {
        return env.message;
    }
    truncate_for_log(text.trim(), 300)
}

fn truncate_for_log(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

/// RFC 3986 percent-encoding for a single URL path segment (e.g. branch names with `/`).
pub(crate) fn encode_path_segment(raw: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if matches!(
            b,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~'
        ) {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_strictly_separates_factory_and_operator_tokens() {
        let factory_only = ForgejoClient::new("http://127.0.0.1:3000/")
            .unwrap()
            .with_factory_token("fac_secret");
        assert_eq!(factory_only.base_url(), "http://127.0.0.1:3000");
        assert_eq!(
            factory_only
                .token_for(AuthorityContext::Factory, "test")
                .unwrap(),
            "fac_secret"
        );
        let err = factory_only
            .token_for(AuthorityContext::Operator, "reconcile_protections")
            .unwrap_err();
        assert_eq!(
            err,
            ForgejoError::MissingAuthorityToken {
                operation: "reconcile_protections",
                authority: AuthorityContext::Operator,
            }
        );

        let op_only = ForgejoClient::new("http://127.0.0.1:3000")
            .unwrap()
            .with_operator_token("op_secret");
        assert_eq!(
            op_only
                .token_for(AuthorityContext::Operator, "test")
                .unwrap(),
            "op_secret"
        );
        assert!(matches!(
            op_only.token_for(AuthorityContext::Factory, "publish_brake"),
            Err(ForgejoError::MissingAuthorityToken {
                authority: AuthorityContext::Factory,
                ..
            })
        ));
    }

    #[test]
    fn path_segment_encoding_preserves_unreserved_and_escapes_slashes() {
        assert_eq!(encode_path_segment("main"), "main");
        assert_eq!(encode_path_segment("tsf/issue-42"), "tsf%2Fissue-42");
    }

    #[tokio::test]
    async fn pagination_cap_fails_closed_instead_of_silently_truncating() {
        use axum::routing::get;
        use axum::{Json, Router};
        use tokio::net::TcpListener;

        let app = Router::new().route(
            "/api/v1/repos/o/r/issues",
            get(|| async {
                Json(serde_json::json!([
                    { "id": 1, "number": 1, "title": "A", "body": "", "state": "open" },
                    { "id": 2, "number": 2, "title": "B", "body": "", "state": "open" }
                ]))
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = ForgejoClient::new(format!("http://{addr}"))
            .unwrap()
            .with_factory_token("tok");
        let err = client
            .request_paginated_bounded::<ForgejoIssue>(
                "repos/o/r/issues",
                &[],
                AuthorityContext::Factory,
                "list_issues",
                2,
                3,
            )
            .await
            .unwrap_err();
        assert_eq!(
            err,
            ForgejoError::PaginationLimitExceeded {
                operation: "list_issues",
                max_pages: 3,
            }
        );
    }
}
