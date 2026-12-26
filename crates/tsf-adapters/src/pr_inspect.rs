//! Self-contained PR inspection and authenticated image artifact loading (`#57`).
//!
//! Combines PR metadata, check runs, reviews, inline review comments, local
//! `BareMirrorStore` unified diffs (with GitHub API fallback and a 512 KiB cap),
//! and `tsf-artifact://` / `_tsf-artifacts/pr-<n>` image loading for the **Operator console**.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::future::Future;
use std::io::Read;
use std::path::Path;
use std::pin::Pin;
use std::process::{Command, Stdio};

use serde::Deserialize;
use thiserror::Error;
use tsf_policy::external_ci::{
    ExternalCiCheckItem, ExternalCiSource, is_tsf_internal_check_name,
};
use tsf_policy::mcp::extract_tsf_artifact_refs;

use crate::archive_inspect::{ArchiveInspectError, validate_run_ulid};
use crate::git_mirror::{BareMirrorStore, GitMirrorError, git_commit_exists};
use crate::github::{
    GITHUB_API_VERSION, GitHubAppClient, GitHubError, TokenScope, check_github_response,
};
use crate::github_review::ReviewPullRequestDetail;
use crate::time::current_unix_secs;

/// Hard cap on total unified diff bytes returned across all files in `PrInspectionDetail` (512 KiB).
pub const MAX_PR_DIFF_BYTES: usize = 512 * 1024;

/// Hard cap on any loaded artifact image payload (8 MiB).
pub const MAX_ARTIFACT_IMAGE_BYTES: usize = 8 * 1024 * 1024;

/// Maximum length of a validated artifact filename.
pub const MAX_ARTIFACT_FILENAME_LEN: usize = 128;

/// Errors returned by PR inspection and authenticated artifact loading.
#[derive(Debug, Error)]
pub enum PrInspectError {
    #[error("invalid artifact filename '{0}': must be a single safe ASCII filename (<= 128 chars)")]
    InvalidArtifactFilename(String),

    #[error("invalid run ULID: {0}")]
    InvalidRunUlid(#[from] ArchiveInspectError),

    #[error("artifact not found: {0}")]
    ArtifactNotFound(String),

    #[error("artifact '{name}' exceeds max allowed size of {max_bytes} bytes")]
    ArtifactTooLarge { name: String, max_bytes: usize },

    #[error("unsupported or unsafe image payload for '{name}': must be PNG, WebP, JPEG, or script-free SVG")]
    UnsupportedImageFormat { name: String },

    #[error("GitHub API error: {0}")]
    GitHub(#[from] GitHubError),

    #[error("git mirror error: {0}")]
    GitMirror(#[from] GitMirrorError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub use tsf_policy::console_contracts_v2::{
    PrArtifactLink, PrCheckRunSummary, PrDiffFile, PrDiffFileEntry, PrDiffSource,
    PrInspectionDetail, PrReviewCommentSummary, PrReviewSummary,
};

/// Verified image artifact bytes + MIME content type ready to stream to the **Operator console**.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedArtifactImage {
    pub filename: String,
    pub content_type: &'static str,
    pub bytes: Vec<u8>,
}

/// Where [`load_authenticated_artifact`] should load an image artifact from.
pub enum ArtifactLoadSource<'a> {
    Run {
        state_dir: &'a Path,
        run_ulid: &'a str,
    },
    PullRequest {
        mirror_store: Option<&'a BareMirrorStore>,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
    },
}

/// Boxed object-safe future returned by [`PrInspectionGitHubSource`].
pub type BoxGitHubFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, GitHubError>> + Send + 'a>>;

/// Object-safe read-only GitHub source trait for PR inspection and artifact fallback.
pub trait PrInspectionGitHubSource: Send + Sync {
    fn get_pull_request<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
    ) -> BoxGitHubFuture<'a, ReviewPullRequestDetail>;

    fn list_check_runs_for_ref<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        git_ref: &'a str,
    ) -> BoxGitHubFuture<'a, Vec<PrCheckRunSummary>>;

    fn list_pull_request_reviews<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
    ) -> BoxGitHubFuture<'a, Vec<PrReviewSummary>>;

    fn list_pull_request_review_comments<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
    ) -> BoxGitHubFuture<'a, Vec<PrReviewCommentSummary>>;

    fn list_pull_request_files<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
    ) -> BoxGitHubFuture<'a, Vec<PrDiffFileEntry>>;

    fn fetch_repo_file_bytes_at_ref<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        path: &'a str,
        git_ref: &'a str,
    ) -> BoxGitHubFuture<'a, Option<Vec<u8>>>;
}

#[derive(Debug, Deserialize)]
struct CheckRunOutputApi {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    text: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CheckRunAnnotationApi {
    #[serde(default)]
    path: String,
    #[serde(default)]
    start_line: u64,
    #[serde(default)]
    annotation_level: String,
    #[serde(default)]
    message: String,
}

#[derive(Debug, Deserialize)]
struct CombinedStatusApi {
    #[serde(default)]
    statuses: Vec<CommitStatusItemApi>,
}

#[derive(Debug, Deserialize)]
struct CommitStatusItemApi {
    #[serde(default)]
    id: Option<u64>,
    #[serde(default)]
    context: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    target_url: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CheckRunItemApi {
    id: u64,
    #[serde(default)]
    name: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    conclusion: Option<String>,
    #[serde(default)]
    details_url: Option<String>,
    #[serde(default)]
    output: Option<CheckRunOutputApi>,
}

#[derive(Debug, Deserialize)]
struct CheckRunsListApi {
    #[serde(default)]
    check_runs: Vec<CheckRunItemApi>,
}

#[derive(Debug, Deserialize)]
struct PrFileApi {
    filename: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    additions: u64,
    #[serde(default)]
    deletions: u64,
    #[serde(default)]
    patch: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PrUserApi {
    #[serde(default)]
    login: String,
    #[serde(rename = "type", default)]
    user_type: String,
}

#[derive(Debug, Deserialize)]
struct PrReviewItemApi {
    id: u64,
    #[serde(default)]
    state: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    commit_id: Option<String>,
    #[serde(default)]
    user: Option<PrUserApi>,
    #[serde(default)]
    submitted_at: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PrReviewCommentApi {
    id: u64,
    #[serde(default)]
    pull_request_review_id: Option<u64>,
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
    user: Option<PrUserApi>,
    #[serde(default)]
    in_reply_to_id: Option<u64>,
    #[serde(default)]
    created_at: Option<String>,
}

impl GitHubAppClient {
    async fn github_get_json<T: serde::de::DeserializeOwned>(
        &self,
        owner: &str,
        repo: &str,
        permission: (&str, &str),
        url: String,
        query: &[(&str, &str)],
    ) -> Result<T, GitHubError> {
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission(permission.0, permission.1);
        let token = self.installation_token(owner, &scope, now_secs).await?;
        let mut req = self
            .http
            .get(url)
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION);
        if !query.is_empty() {
            req = req.query(query);
        }
        let resp = req.send().await?;
        let resp = check_github_response(resp, now_secs).await?;
        Ok(resp.json().await?)
    }

    /// List GitHub Check Runs recorded on `git_ref` (`GET /repos/{owner}/{repo}/commits/{ref}/check-runs`).
    pub async fn list_check_runs_for_ref(
        &self,
        owner: &str,
        repo: &str,
        git_ref: &str,
    ) -> Result<Vec<PrCheckRunSummary>, GitHubError> {
        let url = format!(
            "{}/repos/{owner}/{repo}/commits/{git_ref}/check-runs",
            self.api_base_url
        );
        let parsed: CheckRunsListApi = self
            .github_get_json(owner, repo, ("checks", "read"), url, &[("per_page", "100")])
            .await?;
        Ok(parsed
            .check_runs
            .into_iter()
            .map(|c| {
                let (output_title, output_summary) = match c.output {
                    Some(o) => (o.title, o.summary),
                    None => (None, None),
                };
                PrCheckRunSummary {
                    id: c.id,
                    name: c.name,
                    status: c.status,
                    conclusion: c.conclusion,
                    details_url: c.details_url,
                    output_title,
                    output_summary,
                }
            })
            .collect())
    }

    /// List all external CI check runs (paginated) and legacy commit statuses recorded on
    /// `git_ref`, enriching failing non-`tsf/*` check runs with bounded annotation excerpts.
    pub async fn list_external_ci_checks_for_ref(
        &self,
        owner: &str,
        repo: &str,
        git_ref: &str,
    ) -> Result<Vec<ExternalCiCheckItem>, GitHubError> {
        const MAX_PAGES: usize = 10;
        const MAX_FAILED_ANNOTATIONS_FETCH: usize = 6;

        let mut all_check_runs: Vec<CheckRunItemApi> = Vec::new();
        for page in 1..=MAX_PAGES {
            let page_str = page.to_string();
            let url = format!(
                "{}/repos/{owner}/{repo}/commits/{git_ref}/check-runs",
                self.api_base_url
            );
            let parsed: CheckRunsListApi = self
                .github_get_json(
                    owner,
                    repo,
                    ("checks", "read"),
                    url,
                    &[("per_page", "100"), ("page", page_str.as_str())],
                )
                .await?;
            let count = parsed.check_runs.len();
            all_check_runs.extend(parsed.check_runs);
            if count < 100 {
                break;
            }
        }

        // Identify the latest check run ID per non-TSF check name so we only fetch annotations
        // for currently failing checks (never stale superseded failures).
        let mut latest_id_by_name: BTreeMap<String, u64> = BTreeMap::new();
        for c in &all_check_runs {
            let name = c.name.trim();
            if name.is_empty() || is_tsf_internal_check_name(name) {
                continue;
            }
            let entry = latest_id_by_name.entry(name.to_string()).or_insert(c.id);
            if c.id > *entry {
                *entry = c.id;
            }
        }

        let mut items: Vec<ExternalCiCheckItem> = Vec::new();
        let mut annotations_fetched = 0usize;

        for c in all_check_runs {
            let mut summary_parts: Vec<String> = Vec::new();
            if let Some(out) = &c.output {
                if let Some(title) = out.title.as_deref().map(str::trim).filter(|s| !s.is_empty())
                {
                    summary_parts.push(title.to_string());
                }
                if let Some(summary) = out
                    .summary
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    summary_parts.push(summary.to_string());
                }
                if let Some(text) = out.text.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    summary_parts.push(text.to_string());
                }
            }

            let is_latest = latest_id_by_name.get(c.name.trim()).copied() == Some(c.id);
            let is_failed = matches!(
                c.conclusion
                    .as_deref()
                    .map(|s| s.trim().to_ascii_lowercase())
                    .as_deref(),
                Some("failure" | "timed_out" | "action_required")
            );
            if is_latest && is_failed && annotations_fetched < MAX_FAILED_ANNOTATIONS_FETCH {
                annotations_fetched += 1;
                let ann_url = format!(
                    "{}/repos/{owner}/{repo}/check-runs/{}/annotations",
                    self.api_base_url, c.id
                );
                if let Ok(annotations) = self
                    .github_get_json::<Vec<CheckRunAnnotationApi>>(
                        owner,
                        repo,
                        ("checks", "read"),
                        ann_url,
                        &[("per_page", "20")],
                    )
                    .await
                {
                    for ann in annotations.into_iter().take(12) {
                        let msg = ann.message.trim();
                        if msg.is_empty() {
                            continue;
                        }
                        if ann.path.is_empty() {
                            summary_parts.push(format!("[{}] {}", ann.annotation_level, msg));
                        } else {
                            summary_parts.push(format!(
                                "{}:{} [{}]: {}",
                                ann.path, ann.start_line, ann.annotation_level, msg
                            ));
                        }
                    }
                }
            }

            let summary = if summary_parts.is_empty() {
                None
            } else {
                Some(summary_parts.join("\n"))
            };
            items.push(ExternalCiCheckItem {
                name: c.name,
                source: ExternalCiSource::CheckRun,
                id: Some(c.id),
                status: c.status,
                conclusion: c.conclusion,
                details_url: c.details_url,
                summary,
            });
        }

        // Also inspect legacy GitHub Commit Statuses (best-effort: repos without `statuses: read`
        // or without legacy statuses degrade cleanly to empty).
        let status_url = format!(
            "{}/repos/{owner}/{repo}/commits/{git_ref}/status",
            self.api_base_url
        );
        if let Ok(combined) = self
            .github_get_json::<CombinedStatusApi>(
                owner,
                repo,
                ("statuses", "read"),
                status_url,
                &[],
            )
            .await
        {
            for st in combined.statuses {
                let state = st.state.trim().to_ascii_lowercase();
                let (status, conclusion) = if state == "pending" {
                    ("pending".to_string(), None)
                } else {
                    ("completed".to_string(), Some(state))
                };
                items.push(ExternalCiCheckItem {
                    name: st.context,
                    source: ExternalCiSource::CommitStatus,
                    id: st.id,
                    status,
                    conclusion,
                    details_url: st.target_url,
                    summary: st.description,
                });
            }
        }

        Ok(items)
    }

    /// List changed files and patches for a PR (`GET /repos/{owner}/{repo}/pulls/{pr_number}/files`).
    pub async fn list_pull_request_files(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
    ) -> Result<Vec<PrDiffFileEntry>, GitHubError> {
        let url = format!(
            "{}/repos/{owner}/{repo}/pulls/{pr_number}/files",
            self.api_base_url
        );
        let items: Vec<PrFileApi> = self
            .github_get_json(
                owner,
                repo,
                ("pull_requests", "read"),
                url,
                &[("per_page", "100")],
            )
            .await?;
        Ok(items
            .into_iter()
            .map(|f| PrDiffFileEntry {
                filename: f.filename,
                status: f.status,
                additions: f.additions,
                deletions: f.deletions,
                patch: f.patch,
            })
            .collect())
    }

    /// List PR reviews with author metadata (`GET /repos/{owner}/{repo}/pulls/{pr_number}/reviews`).
    pub async fn list_pull_request_review_summaries(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
    ) -> Result<Vec<PrReviewSummary>, GitHubError> {
        let url = format!(
            "{}/repos/{owner}/{repo}/pulls/{pr_number}/reviews",
            self.api_base_url
        );
        let items: Vec<PrReviewItemApi> = self
            .github_get_json(
                owner,
                repo,
                ("pull_requests", "read"),
                url,
                &[("per_page", "100")],
            )
            .await?;
        Ok(items
            .into_iter()
            .map(|r| {
                let (author_login, author_is_bot) = extract_user_login(r.user);
                PrReviewSummary {
                    id: r.id,
                    state: r.state,
                    body: r.body.unwrap_or_default(),
                    commit_id: r.commit_id,
                    author_login,
                    author_is_bot,
                    submitted_at: r.submitted_at,
                }
            })
            .collect())
    }

    /// List all inline review comments on a PR (`GET /repos/{owner}/{repo}/pulls/{pr_number}/comments`).
    pub async fn list_pull_request_inline_comments(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
    ) -> Result<Vec<PrReviewCommentSummary>, GitHubError> {
        let url = format!(
            "{}/repos/{owner}/{repo}/pulls/{pr_number}/comments",
            self.api_base_url
        );
        let items: Vec<PrReviewCommentApi> = self
            .github_get_json(
                owner,
                repo,
                ("pull_requests", "read"),
                url,
                &[("per_page", "100")],
            )
            .await?;
        Ok(items
            .into_iter()
            .map(|c| PrReviewCommentSummary {
                id: c.id,
                review_id: c.pull_request_review_id,
                path: c.path,
                line: c.line.or(c.original_line),
                diff_hunk: c.diff_hunk.unwrap_or_default(),
                body: c.body.unwrap_or_default(),
                author_login: c.user.map(|u| u.login).unwrap_or_default(),
                in_reply_to_id: c.in_reply_to_id,
                created_at: c.created_at,
            })
            .collect())
    }

    /// Fetch raw file bytes from `GET /repos/{owner}/{repo}/contents/{path}?ref={git_ref}`,
    /// returning `Ok(None)` when GitHub responds with `404 Not Found`.
    pub async fn fetch_repo_file_bytes_at_ref(
        &self,
        owner: &str,
        repo: &str,
        path: &str,
        git_ref: &str,
    ) -> Result<Option<Vec<u8>>, GitHubError> {
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission("contents", "read");
        let token = self.installation_token(owner, &scope, now_secs).await?;

        let trimmed_path = path.trim_start_matches('/');
        let resp = self
            .http
            .get(format!(
                "{}/repos/{owner}/{repo}/contents/{trimmed_path}",
                self.api_base_url
            ))
            .query(&[("ref", git_ref)])
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github.raw+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .send()
            .await?;
        if resp.status().as_u16() == 404 {
            return Ok(None);
        }
        let mut resp = check_github_response(resp, now_secs).await?;
        if let Some(len) = resp.content_length()
            && len > MAX_ARTIFACT_IMAGE_BYTES as u64
        {
            return Err(GitHubError::Api {
                status: 413,
                message: format!(
                    "repository file '{trimmed_path}' exceeds max allowed size of {MAX_ARTIFACT_IMAGE_BYTES} bytes ({len} bytes)"
                ),
            });
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if bytes.len().saturating_add(chunk.len()) > MAX_ARTIFACT_IMAGE_BYTES {
                return Err(GitHubError::Api {
                    status: 413,
                    message: format!(
                        "repository file '{trimmed_path}' exceeds max allowed size of {MAX_ARTIFACT_IMAGE_BYTES} bytes"
                    ),
                });
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(Some(bytes))
    }
}

impl PrInspectionGitHubSource for GitHubAppClient {
    fn get_pull_request<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
    ) -> BoxGitHubFuture<'a, ReviewPullRequestDetail> {
        Box::pin(self.fetch_pull_request_detail(owner, repo, pr_number))
    }

    fn list_check_runs_for_ref<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        git_ref: &'a str,
    ) -> BoxGitHubFuture<'a, Vec<PrCheckRunSummary>> {
        Box::pin(self.list_check_runs_for_ref(owner, repo, git_ref))
    }

    fn list_pull_request_reviews<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
    ) -> BoxGitHubFuture<'a, Vec<PrReviewSummary>> {
        Box::pin(self.list_pull_request_review_summaries(owner, repo, pr_number))
    }

    fn list_pull_request_review_comments<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
    ) -> BoxGitHubFuture<'a, Vec<PrReviewCommentSummary>> {
        Box::pin(self.list_pull_request_inline_comments(owner, repo, pr_number))
    }

    fn list_pull_request_files<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
    ) -> BoxGitHubFuture<'a, Vec<PrDiffFileEntry>> {
        Box::pin(self.list_pull_request_files(owner, repo, pr_number))
    }

    fn fetch_repo_file_bytes_at_ref<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        path: &'a str,
        git_ref: &'a str,
    ) -> BoxGitHubFuture<'a, Option<Vec<u8>>> {
        Box::pin(self.fetch_repo_file_bytes_at_ref(owner, repo, path, git_ref))
    }
}

fn extract_user_login(user: Option<PrUserApi>) -> (String, bool) {
    match user {
        Some(u) => {
            let is_bot = u.user_type.eq_ignore_ascii_case("Bot") || u.login.ends_with("[bot]");
            (u.login, is_bot)
        }
        None => (String::new(), false),
    }
}

/// Validate that `filename` is a single safe ASCII path component (`[A-Za-z0-9._-]`, no `..`, no leading `.`).
pub fn validate_artifact_filename(filename: &str) -> Result<(), PrInspectError> {
    if filename.is_empty()
        || filename.len() > MAX_ARTIFACT_FILENAME_LEN
        || filename.starts_with('.')
        || filename.contains("..")
        || !filename
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(PrInspectError::InvalidArtifactFilename(filename.to_string()));
    }
    Ok(())
}

/// Verify artifact magic bytes and return the safe MIME content type (`image/png`,
/// `image/webp`, `image/jpeg`, or script-free `image/svg+xml`).
pub fn verify_artifact_image_bytes(
    name: &str,
    bytes: &[u8],
) -> Result<&'static str, PrInspectError> {
    if bytes.len() > MAX_ARTIFACT_IMAGE_BYTES {
        return Err(PrInspectError::ArtifactTooLarge {
            name: name.to_string(),
            max_bytes: MAX_ARTIFACT_IMAGE_BYTES,
        });
    }
    if bytes.len() >= 8 && &bytes[..8] == b"\x89PNG\r\n\x1a\n" {
        return Ok("image/png");
    }
    if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Ok("image/webp");
    }
    if bytes.len() >= 3 && &bytes[..3] == b"\xFF\xD8\xFF" {
        return Ok("image/jpeg");
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        let trimmed = text.trim_start_matches('\u{feff}').trim_start();
        let lower = trimmed.to_ascii_lowercase();
        let looks_like_svg =
            lower.starts_with("<svg") || (lower.starts_with("<?xml") && lower.contains("<svg"));
        if looks_like_svg && is_safe_svg_lower(&lower) {
            return Ok("image/svg+xml");
        }
    }
    Err(PrInspectError::UnsupportedImageFormat {
        name: name.to_string(),
    })
}

/// Extract `tsf-artifact://<filename>` and `_tsf-artifacts/pr-<n>/<filename>` references from
/// a PR description and map each to `/api/v1/artifacts/repo/{owner}/{repo}/pr/{n}/{filename}`.
pub fn extract_pr_artifact_links(
    owner: &str,
    repo: &str,
    pr_number: u64,
    body: &str,
) -> Vec<PrArtifactLink> {
    let mut links = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();

    for filename in extract_tsf_artifact_refs(body) {
        if validate_artifact_filename(&filename).is_err() {
            continue;
        }
        let source_url = format!("tsf-artifact://{filename}");
        let api_path = format!("/api/v1/artifacts/repo/{owner}/{repo}/pr/{pr_number}/{filename}");
        if seen.insert((filename.clone(), api_path.clone())) {
            links.push(PrArtifactLink {
                filename,
                source_url,
                api_path,
            });
        }
    }

    const MARKER: &str = "_tsf-artifacts/pr-";
    let mut search_from = 0usize;
    while let Some(rel_idx) = body[search_from..].find(MARKER) {
        let marker_idx = search_from + rel_idx;
        let after_marker = &body[marker_idx + MARKER.len()..];
        if let Some(slash_idx) = after_marker.find('/') {
            let num_str = &after_marker[..slash_idx];
            if let Ok(branch_pr_num) = num_str.parse::<u64>()
                && branch_pr_num > 0
            {
                let after_slash = &after_marker[slash_idx + 1..];
                let name_end = after_slash
                    .find(|c: char| {
                        c.is_whitespace()
                            || matches!(c, ')' | ']' | '"' | '\'' | '<' | '>' | ',' | ';' | '?' | '#')
                    })
                    .unwrap_or(after_slash.len());
                let filename = after_slash[..name_end].trim_end_matches('.');
                if validate_artifact_filename(filename).is_ok() {
                    let url_start = body[..marker_idx]
                        .rfind(|c: char| {
                            c.is_whitespace() || matches!(c, '(' | '[' | '"' | '\'' | '<')
                        })
                        .map(|i| i + 1)
                        .unwrap_or(0);
                    let url_end = marker_idx + MARKER.len() + slash_idx + 1 + name_end;
                    let source_url = body[url_start..url_end].to_string();
                    let api_path = format!(
                        "/api/v1/artifacts/repo/{owner}/{repo}/pr/{branch_pr_num}/{filename}"
                    );
                    if seen.insert((filename.to_string(), api_path.clone())) {
                        links.push(PrArtifactLink {
                            filename: filename.to_string(),
                            source_url,
                            api_path,
                        });
                    }
                }
                search_from = marker_idx + MARKER.len() + slash_idx + 1 + name_end;
                continue;
            }
        }
        search_from = marker_idx + MARKER.len();
    }

    links
}

/// Inspect a PR's metadata, check runs, reviews, inline comments, diffs (preferring local
/// `BareMirrorStore` over GitHub API, capped at 512 KiB), and extracted artifact links.
pub async fn inspect_pull_request<G: PrInspectionGitHubSource + ?Sized>(
    github: &G,
    mirror_store: Option<&BareMirrorStore>,
    owner: &str,
    repo: &str,
    pr_number: u64,
) -> Result<PrInspectionDetail, PrInspectError> {
    let pr = github.get_pull_request(owner, repo, pr_number).await?;

    let (check_runs, reviews, review_comments) = tokio::try_join!(
        github.list_check_runs_for_ref(owner, repo, &pr.head_sha),
        github.list_pull_request_reviews(owner, repo, pr_number),
        github.list_pull_request_review_comments(owner, repo, pr_number),
    )?;

    let (raw_files, diff_source) = match try_local_mirror_diff(
        mirror_store,
        owner,
        repo,
        &pr.base_sha,
        &pr.head_sha,
    ) {
        Some(local_files) => (local_files, PrDiffSource::LocalMirror),
        None => (
            github
                .list_pull_request_files(owner, repo, pr_number)
                .await?
                .into_iter()
                .map(|entry| (entry, false))
                .collect(),
            PrDiffSource::GitHubApi,
        ),
    };

    let (files, diff_truncated) = cap_diff_payload(raw_files, MAX_PR_DIFF_BYTES);
    let artifacts = extract_pr_artifact_links(owner, repo, pr_number, &pr.body);

    Ok(PrInspectionDetail {
        number: pr.number,
        title: pr.title,
        body: pr.body,
        state: pr.state,
        is_draft: pr.draft,
        mergeable: pr.mergeable,
        head_sha: pr.head_sha,
        base_sha: pr.base_sha,
        head_ref: pr.head_ref,
        base_ref: pr.base_ref,
        author_login: pr.author_login,
        html_url: pr.html_url,
        check_runs,
        reviews,
        review_comments,
        files,
        diff_source,
        diff_truncated,
        artifacts,
    })
}

/// Hard cap on stdout bytes read from local `git diff` before terminating child and
/// marking remaining files `patch_truncated: true` (2 MiB).
const MAX_LOCAL_DIFF_READ_BYTES: usize = 4 * MAX_PR_DIFF_BYTES;

fn is_safe_svg_lower(lower: &str) -> bool {
    if lower.contains("<script")
        || lower.contains("<foreignobject")
        || lower.contains("javascript:")
        || lower.contains("data:text/html")
    {
        return false;
    }

    // Reject any inline event handler attribute matching `on[a-z]+\s*=` preceded by
    // whitespace, `/`, `'`, or `"`.
    let bytes = lower.as_bytes();
    for i in 1..bytes.len() {
        if bytes[i..].starts_with(b"on")
            && (bytes[i - 1].is_ascii_whitespace() || matches!(bytes[i - 1], b'/' | b'\'' | b'"'))
        {
            let mut j = i + 2;
            while j < bytes.len() && bytes[j].is_ascii_lowercase() {
                j += 1;
            }
            if j > i + 2 {
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'=' {
                    return false;
                }
            }
        }
    }

    true
}

fn is_safe_git_rev(rev: &str) -> bool {
    !rev.is_empty() && !rev.starts_with('-') && !rev.contains("..") && !rev.contains('\0')
}

fn run_bounded_git_diff_cmd(
    mirror_path: &Path,
    args: &[&str],
    max_bytes: usize,
) -> Option<(Vec<u8>, bool)> {
    let mut child = Command::new("git")
        .arg("-c")
        .arg("core.quotePath=false")
        .arg("--git-dir")
        .arg(mirror_path)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let mut bytes = Vec::new();
    if let Some(stdout) = child.stdout.take()
        && stdout
            .take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut bytes)
            .is_err()
    {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    }

    if bytes.len() > max_bytes {
        let _ = child.kill();
        let _ = child.wait();
        bytes.truncate(max_bytes);
        return Some((bytes, true));
    }

    let status = child.wait().ok()?;
    if !status.success() {
        return None;
    }
    Some((bytes, false))
}

fn parse_name_status_z(raw: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut parts = raw.split(|&b| b == 0);
    while let Some(code_bytes) = parts.next() {
        if code_bytes.is_empty() {
            continue;
        }
        let Some(path_bytes) = parts.next() else {
            break;
        };
        let code = String::from_utf8_lossy(code_bytes);
        let status = match code.chars().next() {
            Some('A') => "added",
            Some('D') => "removed",
            _ => "modified",
        };
        let filename = String::from_utf8_lossy(path_bytes).into_owned();
        if !filename.is_empty() {
            out.push((filename, status.to_string()));
        }
    }
    out
}

fn parse_numstat_z(raw: &[u8]) -> BTreeMap<String, (u64, u64)> {
    let mut map = BTreeMap::new();
    for rec in raw.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let line = String::from_utf8_lossy(rec);
        let mut cols = line.splitn(3, '\t');
        let Some(add_str) = cols.next() else {
            continue;
        };
        let Some(del_str) = cols.next() else {
            continue;
        };
        let Some(path) = cols.next() else {
            continue;
        };
        let additions = add_str.trim().parse::<u64>().unwrap_or(0);
        let deletions = del_str.trim().parse::<u64>().unwrap_or(0);
        map.insert(path.to_string(), (additions, deletions));
    }
    map
}

fn try_local_mirror_diff(
    mirror_store: Option<&BareMirrorStore>,
    owner: &str,
    repo: &str,
    base_sha: &str,
    head_sha: &str,
) -> Option<Vec<(PrDiffFileEntry, bool)>> {
    let store = mirror_store?;
    if !is_safe_git_rev(base_sha) || !is_safe_git_rev(head_sha) {
        return None;
    }
    let mirror_path = store.repo_mirror_path(owner, repo).ok()?;
    if !mirror_path.exists()
        || !git_commit_exists(&mirror_path, base_sha)
        || !git_commit_exists(&mirror_path, head_sha)
    {
        return None;
    }

    // Use `--merge-base` so advancing `base_ref` (`main`) after the PR forked never shows
    // unrelated `main` commits as inverted deletions.
    let (name_status_bytes, ns_truncated) = run_bounded_git_diff_cmd(
        &mirror_path,
        &[
            "diff",
            "--merge-base",
            "--name-status",
            "--no-renames",
            "-z",
            base_sha,
            head_sha,
        ],
        MAX_LOCAL_DIFF_READ_BYTES,
    )?;
    if ns_truncated {
        return None;
    }
    let name_statuses = parse_name_status_z(&name_status_bytes);

    let (numstat_bytes, numstat_truncated) = run_bounded_git_diff_cmd(
        &mirror_path,
        &[
            "diff",
            "--merge-base",
            "--numstat",
            "--no-renames",
            "-z",
            base_sha,
            head_sha,
        ],
        MAX_LOCAL_DIFF_READ_BYTES,
    )?;
    if numstat_truncated {
        return None;
    }
    let numstats = parse_numstat_z(&numstat_bytes);

    if name_statuses.is_empty() {
        return Some(Vec::new());
    }

    let (patch_bytes, stdout_truncated) = run_bounded_git_diff_cmd(
        &mirror_path,
        &[
            "diff",
            "--merge-base",
            "--unified=3",
            "--no-renames",
            base_sha,
            head_sha,
        ],
        MAX_LOCAL_DIFF_READ_BYTES,
    )?;

    let mut diff_text = String::from_utf8_lossy(&patch_bytes).into_owned();
    if stdout_truncated
        && let Some(last_nl) = diff_text.rfind('\n')
    {
        diff_text.truncate(last_nl);
    }
    let parsed_patches = parse_unified_git_diff(&diff_text);
    let last_parsed_idx = parsed_patches.len().checked_sub(1);

    let mut patch_by_file: BTreeMap<String, (PrDiffFileEntry, bool)> = BTreeMap::new();
    for (idx, parsed) in parsed_patches.into_iter().enumerate() {
        let cut_mid_stream = stdout_truncated && last_parsed_idx == Some(idx);
        patch_by_file.insert(parsed.filename.clone(), (parsed, cut_mid_stream));
    }

    let mut results = Vec::with_capacity(name_statuses.len());
    for (filename, status) in name_statuses {
        let (additions, deletions) = numstats.get(&filename).copied().unwrap_or((0, 0));
        if let Some((parsed, cut_mid_stream)) = patch_by_file.remove(&filename) {
            results.push((
                PrDiffFileEntry {
                    filename,
                    status,
                    additions: additions.max(parsed.additions),
                    deletions: deletions.max(parsed.deletions),
                    patch: parsed.patch,
                },
                cut_mid_stream,
            ));
        } else {
            results.push((
                PrDiffFileEntry {
                    filename,
                    status,
                    additions,
                    deletions,
                    patch: None,
                },
                stdout_truncated,
            ));
        }
    }

    Some(results)
}

fn parse_unified_git_diff(diff_text: &str) -> Vec<PrDiffFileEntry> {
    let mut files = Vec::new();
    let mut current: Option<DiffFileBuilder> = None;

    for line in diff_text.lines() {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            if let Some(prev) = current.take() {
                files.push(prev.finish());
            }
            let filename = parse_diff_git_header_filename(rest);
            current = Some(DiffFileBuilder::new(filename));
            continue;
        }
        let Some(cur) = current.as_mut() else {
            continue;
        };

        if !cur.in_hunks {
            if line.starts_with("new file mode ") {
                cur.status = "added".to_string();
            } else if line.starts_with("deleted file mode ") {
                cur.status = "removed".to_string();
            } else if line.starts_with("@@ ") {
                cur.in_hunks = true;
                cur.push_hunk_line(line);
            }
        } else {
            if line.starts_with('+') && !line.starts_with("+++ ") {
                cur.additions += 1;
            } else if line.starts_with('-') && !line.starts_with("--- ") {
                cur.deletions += 1;
            }
            cur.push_hunk_line(line);
        }
    }

    if let Some(last) = current.take() {
        files.push(last.finish());
    }
    files
}

struct DiffFileBuilder {
    filename: String,
    status: String,
    additions: u64,
    deletions: u64,
    patch: String,
    in_hunks: bool,
}

impl DiffFileBuilder {
    fn new(filename: String) -> Self {
        Self {
            filename,
            status: "modified".to_string(),
            additions: 0,
            deletions: 0,
            patch: String::new(),
            in_hunks: false,
        }
    }

    fn push_hunk_line(&mut self, line: &str) {
        if !self.patch.is_empty() {
            self.patch.push('\n');
        }
        self.patch.push_str(line);
    }

    fn finish(self) -> PrDiffFileEntry {
        PrDiffFileEntry {
            filename: self.filename,
            status: self.status,
            additions: self.additions,
            deletions: self.deletions,
            patch: if self.patch.is_empty() {
                None
            } else {
                Some(self.patch)
            },
        }
    }
}

fn parse_diff_git_header_filename(rest: &str) -> String {
    // Format: `a/<path> b/<path>` (possibly quoted). Extract the `b/` side when present.
    if let Some((_, b_part)) = rest.rsplit_once(" b/") {
        return b_part.trim_matches('"').to_string();
    }
    if let Some(a_part) = rest.strip_prefix("a/") {
        return a_part
            .split_whitespace()
            .next()
            .unwrap_or(a_part)
            .trim_matches('"')
            .to_string();
    }
    rest.trim().to_string()
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn cap_diff_payload(
    entries: Vec<(PrDiffFileEntry, bool)>,
    max_bytes: usize,
) -> (Vec<PrDiffFile>, bool) {
    let mut remaining = max_bytes;
    let mut any_truncated = false;
    let mut files = Vec::with_capacity(entries.len());

    for (entry, force_truncated) in entries {
        let (patch, patch_truncated) = match entry.patch {
            None => (None, force_truncated),
            Some(p) if p.len() <= remaining => {
                remaining -= p.len();
                (Some(p), force_truncated)
            }
            Some(_) if remaining == 0 => {
                any_truncated = true;
                (None, true)
            }
            Some(p) => {
                let clipped = truncate_utf8_bytes(&p, remaining);
                remaining = 0;
                any_truncated = true;
                (Some(clipped), true)
            }
        };
        if patch_truncated {
            any_truncated = true;
        }

        files.push(PrDiffFile {
            filename: entry.filename,
            status: entry.status,
            additions: entry.additions,
            deletions: entry.deletions,
            patch,
            patch_truncated,
        });
    }

    (files, any_truncated)
}

/// Load and magic-byte-verify an authenticated Run archive image from `<state_dir>/runs/<ulid>/artifacts/<filename>`.
pub fn load_run_artifact_image(
    state_dir: &Path,
    run_ulid: &str,
    filename: &str,
) -> Result<LoadedArtifactImage, PrInspectError> {
    validate_run_ulid(run_ulid)?;
    validate_artifact_filename(filename)?;

    let path = state_dir
        .join("runs")
        .join(run_ulid)
        .join("artifacts")
        .join(filename);
    let file = match fs::File::open(&path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(PrInspectError::ArtifactNotFound(path.display().to_string()));
        }
        Err(err) => return Err(PrInspectError::Io(err)),
    };

    let mut limited = file.take((MAX_ARTIFACT_IMAGE_BYTES as u64).saturating_add(1));
    let mut bytes = Vec::new();
    limited.read_to_end(&mut bytes)?;
    let content_type = verify_artifact_image_bytes(filename, &bytes)?;

    Ok(LoadedArtifactImage {
        filename: filename.to_string(),
        content_type,
        bytes,
    })
}

/// Load and magic-byte-verify a PR artifact image from local `BareMirrorStore`
/// (`_tsf-artifacts/pr-<n>:<filename>`) first, falling back to the GitHub Contents API.
pub async fn load_pr_artifact_image<G: PrInspectionGitHubSource + ?Sized>(
    mirror_store: Option<&BareMirrorStore>,
    github_source: &G,
    owner: &str,
    repo: &str,
    pr_number: u64,
    filename: &str,
) -> Result<LoadedArtifactImage, PrInspectError> {
    validate_artifact_filename(filename)?;

    let branch = format!("_tsf-artifacts/pr-{pr_number}");
    if let Some(store) = mirror_store {
        let mirror_path = store.repo_mirror_path(owner, repo)?;
        if mirror_path.exists() {
            for rev in [
                format!("refs/remotes/origin/{branch}"),
                format!("refs/heads/{branch}"),
            ] {
                if let Some(bytes) = try_read_local_artifact_blob(&mirror_path, &rev, filename)? {
                    let content_type = verify_artifact_image_bytes(filename, &bytes)?;
                    return Ok(LoadedArtifactImage {
                        filename: filename.to_string(),
                        content_type,
                        bytes,
                    });
                }
            }
        }
    }

    let Some(bytes) = github_source
        .fetch_repo_file_bytes_at_ref(owner, repo, filename, &branch)
        .await
        .map_err(|err| match err {
            GitHubError::Api { status: 413, .. } => PrInspectError::ArtifactTooLarge {
                name: filename.to_string(),
                max_bytes: MAX_ARTIFACT_IMAGE_BYTES,
            },
            other => PrInspectError::GitHub(other),
        })?
    else {
        return Err(PrInspectError::ArtifactNotFound(format!(
            "{owner}/{repo}@{branch}:{filename}"
        )));
    };

    let content_type = verify_artifact_image_bytes(filename, &bytes)?;
    Ok(LoadedArtifactImage {
        filename: filename.to_string(),
        content_type,
        bytes,
    })
}

fn try_read_local_artifact_blob(
    mirror_path: &Path,
    rev: &str,
    filename: &str,
) -> Result<Option<Vec<u8>>, PrInspectError> {
    let spec = format!("{rev}:{filename}");
    let size_out = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_path)
        .args(["cat-file", "-s", &spec])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()?;
    if !size_out.status.success() {
        return Ok(None);
    }
    let size_str = String::from_utf8_lossy(&size_out.stdout);
    if let Ok(size) = size_str.trim().parse::<u64>()
        && size > MAX_ARTIFACT_IMAGE_BYTES as u64
    {
        return Err(PrInspectError::ArtifactTooLarge {
            name: filename.to_string(),
            max_bytes: MAX_ARTIFACT_IMAGE_BYTES,
        });
    }

    let mut child = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_path)
        .args(["show", &spec])
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut bytes = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        stdout
            .take((MAX_ARTIFACT_IMAGE_BYTES as u64).saturating_add(1))
            .read_to_end(&mut bytes)?;
    }
    if bytes.len() > MAX_ARTIFACT_IMAGE_BYTES {
        let _ = child.kill();
        let _ = child.wait();
        return Err(PrInspectError::ArtifactTooLarge {
            name: filename.to_string(),
            max_bytes: MAX_ARTIFACT_IMAGE_BYTES,
        });
    }
    let status = child.wait()?;
    if !status.success() {
        return Ok(None);
    }
    Ok(Some(bytes))
}

/// Unified entrypoint to load and verify an authenticated image artifact from either a
/// local Run archive or a PR `_tsf-artifacts/pr-<n>` branch.
pub async fn load_authenticated_artifact<G: PrInspectionGitHubSource + ?Sized>(
    source: ArtifactLoadSource<'_>,
    filename: &str,
    github_source: Option<&G>,
) -> Result<LoadedArtifactImage, PrInspectError> {
    match source {
        ArtifactLoadSource::Run {
            state_dir,
            run_ulid,
        } => load_run_artifact_image(state_dir, run_ulid, filename),
        ArtifactLoadSource::PullRequest {
            mirror_store,
            owner,
            repo,
            pr_number,
        } => {
            if let Some(gh) = github_source {
                load_pr_artifact_image(mirror_store, gh, owner, repo, pr_number, filename).await
            } else {
                load_pr_artifact_image(
                    mirror_store,
                    &NoopGitHubSource,
                    owner,
                    repo,
                    pr_number,
                    filename,
                )
                .await
            }
        }
    }
}

struct NoopGitHubSource;

impl PrInspectionGitHubSource for NoopGitHubSource {
    fn get_pull_request<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
    ) -> BoxGitHubFuture<'a, ReviewPullRequestDetail> {
        Box::pin(async {
            Err(GitHubError::Api {
                status: 503,
                message: "GitHub source unavailable".to_string(),
            })
        })
    }

    fn list_check_runs_for_ref<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _git_ref: &'a str,
    ) -> BoxGitHubFuture<'a, Vec<PrCheckRunSummary>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn list_pull_request_reviews<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
    ) -> BoxGitHubFuture<'a, Vec<PrReviewSummary>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn list_pull_request_review_comments<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
    ) -> BoxGitHubFuture<'a, Vec<PrReviewCommentSummary>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn list_pull_request_files<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
    ) -> BoxGitHubFuture<'a, Vec<PrDiffFileEntry>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn fetch_repo_file_bytes_at_ref<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _path: &'a str,
        _git_ref: &'a str,
    ) -> BoxGitHubFuture<'a, Option<Vec<u8>>> {
        Box::pin(async { Ok(None) })
    }
}
