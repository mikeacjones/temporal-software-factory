//! GitHub REST + GraphQL adapter surface for the cold `Automated review` Brake (`#32`):
//! - `GET /repos/{owner}/{repo}/pulls/{pr_number}` (`node_id`, `draft`, `labels`, `requested_reviewers`),
//! - `GET` & `POST /repos/{owner}/{repo}/pulls/{pr_number}/reviews` (strictly `event: "COMMENT"`
//!   with single-line & multi-line `RIGHT`-side diff anchors — never sticky bot `REQUEST_CHANGES`),
//! - GraphQL `markPullRequestReadyForReview` (`POST /graphql`), and
//! - `POST /repos/{owner}/{repo}/pulls/{pr_number}/requested_reviewers` (Spec §2.1 #3, ADR-0004).

use serde::{Deserialize, Serialize};

use crate::github::{
    GITHUB_API_VERSION, GitHubAppClient, GitHubError, TokenScope, check_github_response,
};
use crate::time::current_unix_secs;

/// Detailed pull request metadata fetched for cold `Automated review` & Draft-to-Ready handoff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewPullRequestDetail {
    pub number: u64,
    pub node_id: String,
    pub title: String,
    pub body: String,
    pub state: String,
    pub draft: bool,
    #[serde(default)]
    pub mergeable: Option<bool>,
    pub html_url: Option<String>,
    pub author_login: String,
    pub author_is_bot: bool,
    pub labels: Vec<String>,
    pub requested_reviewers: Vec<String>,
    pub head_ref: String,
    pub head_sha: String,
    pub base_ref: String,
    pub base_sha: String,
}

/// Summary of an existing pull request review used for retry deduplication (`<!-- tsf-review-run: ... -->`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExistingPullRequestReview {
    pub id: u64,
    pub state: String,
    pub body: String,
    pub commit_id: Option<String>,
}

/// One inline pull request review thread fetched via GitHub GraphQL (`reviewThreads`, `#83`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullRequestReviewThread {
    pub thread_id: String,
    pub path: String,
    #[serde(default)]
    pub line: Option<i64>,
    pub author_login: String,
    pub body: String,
    pub is_resolved: bool,
    /// Follow-up bot reply starting with `**[Cross-model arbiter — accepted]**` when an
    /// earlier `JudgementCallArbiter` pass already accepted and resolved this thread.
    #[serde(default)]
    pub arbiter_accept_reply: Option<String>,
}

/// One inline diff-anchored comment inside [`SubmitPullRequestReviewRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InlinePullRequestReviewComment {
    pub path: String,
    /// Present strictly when `start_line < line` (multi-line anchor); `None` for single-line anchors.
    pub start_line: Option<i64>,
    pub line: i64,
    pub body: String,
}

/// Request payload for `POST /repos/{owner}/{repo}/pulls/{pr_number}/reviews`.
///
/// Notice `event` is intentionally not configurable: `submit_pull_request_review` unconditionally
/// sends `"event": "COMMENT"` so the bot can never leave sticky `REQUEST_CHANGES` reviews.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitPullRequestReviewRequest {
    pub commit_id: String,
    pub body: String,
    pub comments: Vec<InlinePullRequestReviewComment>,
}

#[derive(Debug, Deserialize)]
struct ReviewPrBranchRefApi {
    #[serde(rename = "ref", default)]
    branch_ref: String,
    #[serde(default)]
    sha: String,
}

#[derive(Debug, Deserialize)]
struct ReviewPrUserApi {
    #[serde(default)]
    login: String,
    #[serde(rename = "type", default)]
    user_type: String,
}

#[derive(Debug, Deserialize)]
struct ReviewPrLabelApi {
    #[serde(default)]
    name: String,
}

#[derive(Debug, Deserialize)]
struct ReviewPullRequestApi {
    number: u64,
    #[serde(default)]
    node_id: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    state: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    mergeable: Option<bool>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    user: Option<ReviewPrUserApi>,
    #[serde(default)]
    labels: Vec<ReviewPrLabelApi>,
    #[serde(default)]
    requested_reviewers: Vec<ReviewPrUserApi>,
    head: ReviewPrBranchRefApi,
    base: ReviewPrBranchRefApi,
}

#[derive(Debug, Deserialize)]
struct ExistingReviewApi {
    id: u64,
    #[serde(default)]
    state: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    commit_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CreatedReviewApi {
    id: u64,
}

const MARK_PR_READY_MUTATION: &str = "mutation($pullRequestId: ID!) { \
    markPullRequestReadyForReview(input: { pullRequestId: $pullRequestId }) { \
        pullRequest { isDraft } \
    } \
}";

const FETCH_PR_REVIEW_THREADS_QUERY: &str = "query($owner: String!, $repo: String!, $prNumber: Int!, $cursor: String) { \
    repository(owner: $owner, name: $repo) { \
        pullRequest(number: $prNumber) { \
            reviewThreads(first: 100, after: $cursor) { \
                pageInfo { hasNextPage endCursor } \
                nodes { \
                    id \
                    isResolved \
                    path \
                    line \
                    comments(first: 10) { \
                        nodes { \
                            author { login } \
                            body \
                        } \
                    } \
                } \
            } \
        } \
    } \
}";

const REPLY_PR_REVIEW_THREAD_MUTATION: &str = "mutation($threadId: ID!, $body: String!) { \
    addPullRequestReviewThreadReply(input: { pullRequestReviewThreadId: $threadId, body: $body }) { \
        comment { id } \
    } \
}";

const RESOLVE_PR_REVIEW_THREAD_MUTATION: &str = "mutation($threadId: ID!) { \
    resolveReviewThread(input: { threadId: $threadId }) { \
        thread { id isResolved } \
    } \
}";

#[derive(Debug, Deserialize)]
struct GraphQlReviewThreadAuthorApi {
    #[serde(default)]
    login: String,
}

#[derive(Debug, Deserialize)]
struct GraphQlReviewThreadCommentApi {
    #[serde(default)]
    author: Option<GraphQlReviewThreadAuthorApi>,
    #[serde(default)]
    body: String,
}

#[derive(Debug, Default, Deserialize)]
struct GraphQlReviewThreadCommentsConnectionApi {
    #[serde(default)]
    nodes: Vec<GraphQlReviewThreadCommentApi>,
}

#[derive(Debug, Deserialize)]
struct GraphQlReviewThreadNodeApi {
    #[serde(default)]
    id: String,
    #[serde(rename = "isResolved", default)]
    is_resolved: bool,
    #[serde(default)]
    path: String,
    #[serde(default)]
    line: Option<i64>,
    #[serde(default)]
    comments: GraphQlReviewThreadCommentsConnectionApi,
}

#[derive(Debug, Default, Deserialize)]
struct GraphQlPageInfoApi {
    #[serde(rename = "hasNextPage", default)]
    has_next_page: bool,
    #[serde(rename = "endCursor", default)]
    end_cursor: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct GraphQlReviewThreadsConnectionApi {
    #[serde(rename = "pageInfo", default)]
    page_info: GraphQlPageInfoApi,
    #[serde(default)]
    nodes: Vec<GraphQlReviewThreadNodeApi>,
}

#[derive(Debug, Default, Deserialize)]
struct GraphQlPullRequestThreadsApi {
    #[serde(rename = "reviewThreads", default)]
    review_threads: GraphQlReviewThreadsConnectionApi,
}

#[derive(Debug, Default, Deserialize)]
struct GraphQlRepoThreadsApi {
    #[serde(rename = "pullRequest", default)]
    pull_request: Option<GraphQlPullRequestThreadsApi>,
}

#[derive(Debug, Default, Deserialize)]
struct GraphQlReviewThreadsDataApi {
    #[serde(default)]
    repository: Option<GraphQlRepoThreadsApi>,
}

impl GitHubAppClient {
    pub(crate) async fn fetch_pull_request_detail(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
    ) -> Result<ReviewPullRequestDetail, GitHubError> {
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission("pull_requests", "read");
        let token = self.installation_token(owner, &scope, now_secs).await?;

        let resp = self
            .http
            .get(format!(
                "{}/repos/{owner}/{repo}/pulls/{pr_number}",
                self.api_base_url
            ))
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .send()
            .await?;
        let resp = check_github_response(resp, now_secs).await?;
        let parsed: ReviewPullRequestApi = resp.json().await?;
        let (author_login, author_is_bot) = match parsed.user {
            Some(u) => {
                let is_bot = u.user_type.eq_ignore_ascii_case("Bot") || u.login.ends_with("[bot]");
                (u.login, is_bot)
            }
            None => (String::new(), false),
        };
        Ok(ReviewPullRequestDetail {
            number: parsed.number,
            node_id: parsed.node_id,
            title: parsed.title,
            body: parsed.body.unwrap_or_default(),
            state: parsed.state,
            draft: parsed.draft,
            mergeable: parsed.mergeable,
            html_url: parsed.html_url,
            author_login,
            author_is_bot,
            labels: parsed.labels.into_iter().map(|l| l.name).collect(),
            requested_reviewers: parsed
                .requested_reviewers
                .into_iter()
                .map(|u| u.login)
                .filter(|l| !l.is_empty())
                .collect(),
            head_ref: parsed.head.branch_ref,
            head_sha: parsed.head.sha,
            base_ref: parsed.base.branch_ref,
            base_sha: parsed.base.sha,
        })
    }

    pub(crate) async fn fetch_pull_request_reviews(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
    ) -> Result<Vec<ExistingPullRequestReview>, GitHubError> {
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission("pull_requests", "read");
        let token = self.installation_token(owner, &scope, now_secs).await?;

        let resp = self
            .http
            .get(format!(
                "{}/repos/{owner}/{repo}/pulls/{pr_number}/reviews",
                self.api_base_url
            ))
            .query(&[("per_page", "100")])
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .send()
            .await?;
        let resp = check_github_response(resp, now_secs).await?;
        let items: Vec<ExistingReviewApi> = resp.json().await?;
        Ok(items
            .into_iter()
            .map(|r| ExistingPullRequestReview {
                id: r.id,
                state: r.state,
                body: r.body.unwrap_or_default(),
                commit_id: r.commit_id,
            })
            .collect())
    }

    pub(crate) async fn post_pull_request_comment_review(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
        req: &SubmitPullRequestReviewRequest,
    ) -> Result<u64, GitHubError> {
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo)
            .with_permission("pull_requests", "write")
            .with_permission("contents", "read");
        let token = self.installation_token(owner, &scope, now_secs).await?;

        let comments_json: Vec<serde_json::Value> = req
            .comments
            .iter()
            .map(|c| match c.start_line {
                Some(start) if start < c.line => serde_json::json!({
                    "path": c.path,
                    "start_line": start,
                    "start_side": "RIGHT",
                    "line": c.line,
                    "side": "RIGHT",
                    "body": c.body,
                }),
                _ => serde_json::json!({
                    "path": c.path,
                    "line": c.line,
                    "side": "RIGHT",
                    "body": c.body,
                }),
            })
            .collect();

        let payload = serde_json::json!({
            "commit_id": req.commit_id,
            "event": "COMMENT",
            "body": req.body,
            "comments": comments_json,
        });

        let resp = self
            .http
            .post(format!(
                "{}/repos/{owner}/{repo}/pulls/{pr_number}/reviews",
                self.api_base_url
            ))
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .json(&payload)
            .send()
            .await?;
        let resp = check_github_response(resp, now_secs).await?;
        let created: CreatedReviewApi = resp.json().await?;
        Ok(created.id)
    }

    async fn graphql_post(
        &self,
        owner: &str,
        repo: &str,
        permission_level: &str,
        query: &str,
        variables: serde_json::Value,
    ) -> Result<serde_json::Value, GitHubError> {
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission("pull_requests", permission_level);
        let token = self.installation_token(owner, &scope, now_secs).await?;

        let payload = serde_json::json!({
            "query": query,
            "variables": variables,
        });

        let resp = self
            .http
            .post(format!("{}/graphql", self.api_base_url))
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .json(&payload)
            .send()
            .await?;
        let resp = check_github_response(resp, now_secs).await?;
        let json_body: serde_json::Value = resp.json().await?;
        if let Some(errs) = json_body.get("errors").and_then(serde_json::Value::as_array)
            && !errs.is_empty()
        {
            let msg = errs
                .iter()
                .filter_map(|e| e.get("message").and_then(serde_json::Value::as_str))
                .collect::<Vec<_>>()
                .join("; ");
            return Err(GitHubError::Api {
                status: 422,
                message: if msg.is_empty() {
                    json_body.to_string()
                } else {
                    msg
                },
            });
        }
        Ok(json_body)
    }

    pub(crate) async fn graphql_mark_pull_request_ready(
        &self,
        owner: &str,
        repo: &str,
        pr_node_id: &str,
    ) -> Result<(), GitHubError> {
        let _ = self
            .graphql_post(
                owner,
                repo,
                "write",
                MARK_PR_READY_MUTATION,
                serde_json::json!({
                    "pullRequestId": pr_node_id,
                }),
            )
            .await?;
        Ok(())
    }

    /// Fetch pull request inline review threads via GitHub GraphQL (`reviewThreads`, `#83`).
    pub async fn fetch_pull_request_review_threads(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
    ) -> Result<Vec<PullRequestReviewThread>, GitHubError> {
        let mut threads = Vec::new();
        let mut cursor: Option<String> = None;

        for _page in 0..10 {
            let body = self
                .graphql_post(
                    owner,
                    repo,
                    "read",
                    FETCH_PR_REVIEW_THREADS_QUERY,
                    serde_json::json!({
                        "owner": owner,
                        "repo": repo,
                        "prNumber": pr_number as i64,
                        "cursor": cursor,
                    }),
                )
                .await?;
            let Some(data_val) = body.get("data").cloned() else {
                break;
            };
            let parsed: GraphQlReviewThreadsDataApi = serde_json::from_value(data_val)
                .map_err(|e| GitHubError::Api {
                    status: 500,
                    message: format!("failed to parse GraphQL reviewThreads response: {e}"),
                })?;
            let Some(conn) = parsed
                .repository
                .and_then(|r| r.pull_request)
                .map(|pr| pr.review_threads)
            else {
                break;
            };

            for node in conn.nodes {
                let mut comments_iter = node.comments.nodes.into_iter();
                let first_comment = comments_iter.next();
                let (author_login, comment_body) = match first_comment {
                    Some(c) => (c.author.map(|a| a.login).unwrap_or_default(), c.body),
                    None => (String::new(), String::new()),
                };
                let arbiter_accept_reply = comments_iter.find_map(|c| {
                    let login = c
                        .author
                        .map(|a| a.login)
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    let is_bot = login.ends_with("[bot]")
                        || login == "tsf-factory"
                        || login.starts_with("tsf-factory-")
                        || login.ends_with("-bot");
                    let trimmed = c.body.trim();
                    (is_bot && trimmed.starts_with("**[Cross-model arbiter — accepted]**"))
                        .then(|| trimmed.to_string())
                });
                if !node.id.is_empty() {
                    threads.push(PullRequestReviewThread {
                        thread_id: node.id,
                        path: node.path,
                        line: node.line,
                        author_login,
                        body: comment_body,
                        is_resolved: node.is_resolved,
                        arbiter_accept_reply,
                    });
                }
            }

            if conn.page_info.has_next_page && conn.page_info.end_cursor.is_some() {
                cursor = conn.page_info.end_cursor;
            } else {
                break;
            }
        }

        Ok(threads)
    }

    /// Post a reply comment on a pull request review thread via GraphQL
    /// `addPullRequestReviewThreadReply` (`#83`).
    pub async fn reply_pull_request_review_thread(
        &self,
        owner: &str,
        repo: &str,
        thread_id: &str,
        body: &str,
    ) -> Result<(), GitHubError> {
        let _ = self
            .graphql_post(
                owner,
                repo,
                "write",
                REPLY_PR_REVIEW_THREAD_MUTATION,
                serde_json::json!({
                    "threadId": thread_id,
                    "body": body,
                }),
            )
            .await?;
        Ok(())
    }

    /// Resolve a pull request review thread via GraphQL `resolveReviewThread` (`#83`).
    pub async fn resolve_pull_request_review_thread(
        &self,
        owner: &str,
        repo: &str,
        thread_id: &str,
    ) -> Result<(), GitHubError> {
        let _ = self
            .graphql_post(
                owner,
                repo,
                "write",
                RESOLVE_PR_REVIEW_THREAD_MUTATION,
                serde_json::json!({
                    "threadId": thread_id,
                }),
            )
            .await?;
        Ok(())
    }

    pub(crate) async fn post_pull_request_reviewers(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
        reviewers: &[String],
    ) -> Result<(), GitHubError> {
        if reviewers.is_empty() {
            return Ok(());
        }
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo)
            .with_permission("pull_requests", "write")
            .with_permission("contents", "read");
        let token = self.installation_token(owner, &scope, now_secs).await?;

        let resp = self
            .http
            .post(format!(
                "{}/repos/{owner}/{repo}/pulls/{pr_number}/requested_reviewers",
                self.api_base_url
            ))
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .json(&serde_json::json!({ "reviewers": reviewers }))
            .send()
            .await?;
        let _ = check_github_response(resp, now_secs).await?;
        Ok(())
    }
}
