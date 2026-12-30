//! Per-owner GitHub App client (`jsonwebtoken 12` `aws_lc_rs` RS256 + `reqwest 0.13` `rustls`),
//! cached downscoped installation tokens, HTTP `403`/`429` `Retry-After` / `x-ratelimit-reset`
//! delay mapping, `HumanSurface`/`Notifier` trait seams, and deduplicated `OpsFaultReporter`
//! (`tsf:ops` issues + optional `terminal-notifier` desktop alerts) (ADR-0004, ADR-0007).

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

use http::HeaderMap;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::RwLock;
use tsf_policy::config::GitHubAppConfig;
use tsf_policy::fault::{CheckRunConclusion, FaultCode, FaultContext, classify_fault};
use zeroize::Zeroizing;

use crate::github_automerge::{SquashMergePullRequestOutcome, SquashMergePullRequestRequest};
use crate::github_inception::InceptionIssueSummary;
use crate::github_review::{
    ExistingPullRequestReview, PullRequestReviewThread, ReviewPullRequestDetail,
    SubmitPullRequestReviewRequest,
};
use crate::github_rework::{
    BlockedDependentIssue, PullRequestReviewDetail, PullRequestReviewInlineComment,
};
use crate::github_subissues::SubIssueSummary;
use crate::keychain::{KeychainError, SecretStore};
use crate::time::current_unix_secs;

pub const DEFAULT_GITHUB_API_BASE_URL: &str = "https://api.github.com";
pub const DEFAULT_TERMINAL_NOTIFIER_BIN: &str = "/opt/homebrew/bin/terminal-notifier";
pub const OPS_ISSUE_LABEL: &str = "tsf:ops";
pub const GITHUB_API_VERSION: &str = "2022-11-28";
pub const TOKEN_REFRESH_MARGIN_SECS: u64 = 120;
pub const DEFAULT_RATE_LIMIT_FALLBACK_SECS: u64 = 60;

#[derive(Debug, Error)]
pub enum GitHubError {
    #[error("unknown GitHub App owner '{0}'")]
    UnknownOwner(String),

    #[error("keychain error: {0}")]
    SecretStore(#[from] KeychainError),

    #[error("JWT signing error: {0}")]
    Jwt(#[from] jsonwebtoken::errors::Error),

    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("GitHub rate limited (HTTP {status}), retry after {retry_after:?}: {message}")]
    RateLimited {
        status: u16,
        retry_after: Duration,
        message: String,
    },

    #[error("GitHub API error (HTTP {status}): {message}")]
    Api { status: u16, message: String },

    #[error("invalid RFC 3339 timestamp '{0}'")]
    InvalidTimestamp(String),

    #[error("invalid repository slug '{0}' (expected '<owner>/<repo>')")]
    InvalidRepoSlug(String),
}

#[derive(Debug, Error)]
pub enum NotifyError {
    #[error("failed to execute notifier binary '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("notifier '{path}' exited with status {code}: {stderr}")]
    NonZeroExit {
        path: PathBuf,
        code: i32,
        stderr: String,
    },
}

/// Downscoping specification for a GitHub App installation access token.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TokenScope {
    pub repositories: Vec<String>,
    pub permissions: BTreeMap<String, String>,
}

impl TokenScope {
    pub fn installation_wide() -> Self {
        Self {
            repositories: Vec::new(),
            permissions: BTreeMap::new(),
        }
    }

    pub fn for_repo(repo: impl Into<String>) -> Self {
        Self {
            repositories: vec![repo.into()],
            permissions: BTreeMap::new(),
        }
    }

    pub fn with_permission(
        mut self,
        permission: impl Into<String>,
        access: impl Into<String>,
    ) -> Self {
        self.permissions.insert(permission.into(), access.into());
        self
    }
}

/// Result of verifying a configured per-owner GitHub App's JWT and installation health.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppHealthInfo {
    pub owner: String,
    pub app_id: u64,
    pub app_slug: String,
    pub installation_id: u64,
    pub token_expires_at_secs: u64,
}

/// Summary row returned by `GET /app/hook/deliveries` (ADR-0004 missed-delivery replay).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HookDeliverySummary {
    pub id: u64,
    pub guid: String,
    pub delivered_at: String,
    #[serde(default)]
    pub redelivery: bool,
    #[serde(default)]
    pub duration: f64,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub status_code: u16,
    pub event: String,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub installation_id: Option<u64>,
    #[serde(default)]
    pub repository_id: Option<u64>,
}

/// Captured webhook request envelope returned inside `GET /app/hook/deliveries/{delivery_id}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HookDeliveryRequest {
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub payload: serde_json::Value,
}

/// Full delivery details returned by `GET /app/hook/deliveries/{delivery_id}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HookDeliveryDetail {
    pub id: u64,
    pub guid: String,
    pub delivered_at: String,
    pub event: String,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub status_code: u16,
    pub request: HookDeliveryRequest,
}

/// Object-safe seam for polling GitHub App webhook delivery logs (`GET /app/hook/deliveries`).
pub trait WebhookDeliverySource: Send + Sync {
    fn configured_owners(&self) -> Vec<String>;

    fn list_hook_deliveries<'a>(
        &'a self,
        owner: &'a str,
        per_page: u32,
        now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<HookDeliverySummary>, GitHubError>> + Send + 'a>>;

    fn get_hook_delivery<'a>(
        &'a self,
        owner: &'a str,
        delivery_id: u64,
        now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<HookDeliveryDetail, GitHubError>> + Send + 'a>>;
}

#[derive(Debug, Serialize)]
struct GitHubAppJwtClaims {
    iat: u64,
    exp: u64,
    iss: String,
}

#[derive(Debug, Serialize)]
struct AccessTokenRequestBody<'a> {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    repositories: &'a Vec<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    permissions: &'a BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct AccessTokenResponse {
    token: String,
    expires_at: String,
}

#[derive(Debug, Deserialize)]
struct AppResponse {
    id: u64,
    #[serde(default)]
    slug: String,
}

#[derive(Debug, Default, Deserialize)]
struct InstallationAccountApi {
    #[serde(default)]
    login: String,
}

#[derive(Debug, Deserialize)]
struct InstallationResponse {
    id: u64,
    #[serde(default)]
    account: Option<InstallationAccountApi>,
}

#[derive(Debug, Deserialize)]
struct IssueListItem {
    number: u64,
    title: String,
    #[serde(default)]
    body: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CreatedIssueResponse {
    number: u64,
}

#[derive(Debug, Deserialize)]
struct IssueCommentItem {
    id: u64,
    #[serde(default)]
    body: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CreatedCommentResponse {
    id: u64,
}

#[derive(Debug, Deserialize)]
struct LabelNameItem {
    name: String,
}

#[derive(Debug, Deserialize)]
struct IssueDependenciesSummaryApi {
    #[serde(default)]
    blocked_by: u32,
}

#[derive(Debug, Deserialize)]
struct IssueDetailApi {
    #[serde(default)]
    id: u64,
    number: u64,
    title: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    state: String,
    #[serde(default)]
    labels: Vec<LabelNameItem>,
    #[serde(default)]
    issue_dependencies_summary: Option<IssueDependenciesSummaryApi>,
}

#[derive(Debug, Deserialize)]
struct BlockerIssueApi {
    #[serde(default)]
    state: String,
}

#[derive(Debug, Deserialize)]
struct CommentUserApi {
    #[serde(default)]
    login: String,
    #[serde(rename = "type", default)]
    user_type: String,
}

#[derive(Debug, Deserialize)]
struct DetailedIssueCommentApi {
    id: u64,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    user: Option<CommentUserApi>,
}

#[derive(Debug, Deserialize)]
struct GitRefObjectApi {
    sha: String,
}

#[derive(Debug, Deserialize)]
struct GitRefResponseApi {
    object: GitRefObjectApi,
}

#[derive(Debug, Deserialize)]
struct PrBranchRefApi {
    #[serde(rename = "ref", default)]
    branch_ref: String,
    #[serde(default)]
    sha: String,
}

#[derive(Debug, Deserialize)]
struct PullRequestResponseApi {
    number: u64,
    #[serde(default)]
    title: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    html_url: Option<String>,
    head: PrBranchRefApi,
    base: PrBranchRefApi,
}

/// Issue details fetched from GitHub REST (`GET /repos/{owner}/{repo}/issues/{number}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubIssueDetail {
    pub number: u64,
    pub title: String,
    pub body: String,
    pub state: String,
    pub labels: Vec<String>,
    pub summary_blocked_by: Option<u32>,
}

/// One comment fetched from `GET /repos/{owner}/{repo}/issues/{number}/comments`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubIssueComment {
    pub id: u64,
    pub author: String,
    pub is_bot: bool,
    pub body: String,
}

/// Request payload for `POST /repos/{owner}/{repo}/pulls` (Spec §2.1 #1 silent Draft PR).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatePullRequestRequest {
    pub title: String,
    pub head: String,
    pub base: String,
    pub body: String,
    pub draft: bool,
}

/// Pull request metadata returned by GitHub REST API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullRequestInfo {
    pub number: u64,
    pub title: String,
    pub body: String,
    pub draft: bool,
    pub html_url: Option<String>,
    pub head_ref: String,
    pub head_sha: String,
    pub base_ref: String,
    pub base_sha: String,
}

/// Request payload for `POST /repos/{owner}/{repo}/check-runs` (Spec §2.1 #2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateCheckRunRequest {
    pub name: String,
    pub head_sha: String,
    pub status: String,
    pub conclusion: Option<CheckRunConclusion>,
    pub external_id: Option<String>,
    pub output_title: String,
    pub output_summary: String,
    pub output_text: Option<String>,
}

/// Response returned after creating a GitHub Check Run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckRunResponse {
    pub id: u64,
    #[serde(default)]
    pub html_url: Option<String>,
}

/// Detailed response returned by `POST /repos/{owner}/{repo}/check-runs`, including GitHub's
/// authoritative RFC-3339 `started_at` / `completed_at` timestamps (Round 8 P1-1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedCheckRunDetails {
    pub id: u64,
    #[serde(default)]
    pub html_url: Option<String>,
    #[serde(default)]
    pub started_at: Option<String>,
    #[serde(default)]
    pub completed_at: Option<String>,
}

/// GitHub App summary attached to an existing Check Run returned by GitHub's REST API
/// (Round 9 P1-2: used to verify factory ownership during idempotent Check Run rediscovery).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExistingCheckRunAppSummary {
    pub id: u64,
    #[serde(default)]
    pub slug: Option<String>,
}

/// Summary of an existing GitHub Check Run queried for deterministic `external_id` reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExistingCheckRunSummary {
    pub id: u64,
    pub name: String,
    #[serde(default)]
    pub external_id: Option<String>,
    #[serde(default)]
    pub head_sha: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub conclusion: Option<String>,
    #[serde(default)]
    pub started_at: Option<String>,
    #[serde(default)]
    pub completed_at: Option<String>,
    #[serde(default)]
    pub app: Option<ExistingCheckRunAppSummary>,
}

/// Live GitHub repository metadata returned by `GET /repos/{owner}/{repo}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubRepositoryMetadata {
    pub default_branch: String,
    #[serde(default)]
    pub private: bool,
    #[serde(default)]
    pub html_url: Option<String>,
    #[serde(default)]
    pub clone_url: Option<String>,
}

/// Live Pull Request verification metadata returned by `GET /repos/{owner}/{repo}/pulls/{pr}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubPullRequestVerificationInfo {
    pub number: u64,
    pub title: String,
    pub body: String,
    pub state: String,
    pub draft: bool,
    pub merged: bool,
    pub head_ref: String,
    pub head_sha: String,
    pub base_ref: String,
    pub base_sha: String,
    pub merge_commit_sha: Option<String>,
    pub mergeable: Option<bool>,
    pub html_url: Option<String>,
}

/// Hidden HTML marker identifying the single quiet pinned status comment on an issue/PR (Spec §2.1).
pub fn pinned_status_comment_marker(workitem_id: &str) -> String {
    format!("<!-- tsf-status-comment: workitem={workitem_id} -->")
}

/// Object-safe seam for publishing live GitHub Check Runs, quiet pinned status comments,
/// loud escalation comments, and Work item labels (Spec §2.1 #2, §2.4).
pub trait CheckPublishSurface: Send + Sync {
    fn create_check_run<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        req: &'a CreateCheckRunRequest,
    ) -> Pin<Box<dyn Future<Output = Result<CheckRunResponse, GitHubError>> + Send + 'a>>;

    fn upsert_pinned_status_comment<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        issue_number: u64,
        workitem_id: &'a str,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>>;

    fn create_escalation_comment<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        issue_number: u64,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>>;

    fn add_labels<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        issue_number: u64,
        labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>>;

    fn find_open_pr_for_branch<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _branch_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<PullRequestInfo>, GitHubError>> + Send + 'a>>
    {
        Box::pin(async { Ok(None) })
    }

    fn get_pull_request_head_ref<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Option<String>, GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(None) })
    }
}

struct CachedInstallationToken {
    token: Zeroizing<String>,
    expires_at_secs: u64,
}

/// Per-owner GitHub App REST client using direct `reqwest 0.13` (`rustls`) + `jsonwebtoken 12` (`aws_lc_rs`).
pub struct GitHubAppClient {
    pub(crate) api_base_url: String,
    apps: HashMap<String, GitHubAppConfig>,
    secret_store: Arc<dyn SecretStore>,
    pub(crate) http: reqwest::Client,
    token_cache: RwLock<HashMap<(String, TokenScope), CachedInstallationToken>>,
}

impl GitHubAppClient {
    pub fn new(
        apps: BTreeMap<String, GitHubAppConfig>,
        secret_store: Arc<dyn SecretStore>,
    ) -> Result<Self, GitHubError> {
        let http = reqwest::Client::builder()
            .user_agent("tsf-factory/0.1")
            .timeout(Duration::from_secs(30))
            .build()?;

        let normalized_apps = apps
            .into_iter()
            .map(|(owner, cfg)| (owner.to_ascii_lowercase(), cfg))
            .collect();

        Ok(Self {
            api_base_url: DEFAULT_GITHUB_API_BASE_URL.to_string(),
            apps: normalized_apps,
            secret_store,
            http,
            token_cache: RwLock::new(HashMap::new()),
        })
    }

    pub fn with_api_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.api_base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    /// Return the configured GitHub App numeric `app_id` for `owner` (case-insensitive)
    /// so rediscovered Check Runs can be proven to belong to the Factory GitHub App (Round 9 P1-2).
    pub fn app_id_for_owner(&self, owner: &str) -> Option<u64> {
        self.apps
            .get(&owner.to_ascii_lowercase())
            .map(|cfg| cfg.app_id)
    }

    /// Return a cached or freshly minted downscoped installation token for `owner`.
    pub async fn installation_token(
        &self,
        owner: &str,
        scope: &TokenScope,
        now_secs: u64,
    ) -> Result<Zeroizing<String>, GitHubError> {
        let (token, _) = self
            .installation_token_with_expiry(owner, scope, now_secs)
            .await?;
        Ok(token)
    }

    async fn installation_token_with_expiry(
        &self,
        owner: &str,
        scope: &TokenScope,
        now_secs: u64,
    ) -> Result<(Zeroizing<String>, u64), GitHubError> {
        let owner_key = owner.to_ascii_lowercase();
        let app_cfg = self
            .apps
            .get(&owner_key)
            .ok_or_else(|| GitHubError::UnknownOwner(owner.to_string()))?;

        let cache_key = (owner_key.clone(), scope.clone());
        {
            let guard = self.token_cache.read().await;
            if let Some(entry) = guard.get(&cache_key)
                && now_secs.saturating_add(TOKEN_REFRESH_MARGIN_SECS) < entry.expires_at_secs
            {
                return Ok((entry.token.clone(), entry.expires_at_secs));
            }
        }

        let pem = self
            .secret_store
            .read_secret(&app_cfg.private_key_keychain_account)?;
        let jwt = mint_app_jwt(app_cfg.app_id, pem.as_slice(), now_secs)?;

        let url = format!(
            "{}/app/installations/{}/access_tokens",
            self.api_base_url, app_cfg.installation_id
        );
        let body = AccessTokenRequestBody {
            repositories: &scope.repositories,
            permissions: &scope.permissions,
        };

        let resp = self
            .http
            .post(&url)
            .bearer_auth(&jwt)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .json(&body)
            .send()
            .await?;

        let resp = check_github_response(resp, now_secs).await?;
        let parsed: AccessTokenResponse = resp.json().await?;
        let expires_at_secs = parse_rfc3339_utc_secs(&parsed.expires_at)?;
        let token = Zeroizing::new(parsed.token);

        {
            let mut guard = self.token_cache.write().await;
            guard.insert(
                cache_key,
                CachedInstallationToken {
                    token: token.clone(),
                    expires_at_secs,
                },
            );
        }

        Ok((token, expires_at_secs))
    }

    /// Verify JWT authentication (`GET /app`), installation lookup
    /// (`GET /app/installations/{id}`), and installation token minting for `owner`.
    pub async fn verify_app_health(
        &self,
        owner: &str,
        now_secs: u64,
    ) -> Result<AppHealthInfo, GitHubError> {
        let owner_key = owner.to_ascii_lowercase();
        let app_cfg = self
            .apps
            .get(&owner_key)
            .ok_or_else(|| GitHubError::UnknownOwner(owner.to_string()))?;

        let pem = self
            .secret_store
            .read_secret(&app_cfg.private_key_keychain_account)?;
        let jwt = mint_app_jwt(app_cfg.app_id, pem.as_slice(), now_secs)?;

        let app_resp = self
            .http
            .get(format!("{}/app", self.api_base_url))
            .bearer_auth(&jwt)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .send()
            .await?;
        let app_resp = check_github_response(app_resp, now_secs).await?;
        let app_info: AppResponse = app_resp.json().await?;
        if app_info.id != app_cfg.app_id {
            return Err(GitHubError::Api {
                status: 422,
                message: format!(
                    "JWT authenticated GitHub App id={} (slug='{}'), expected configured app_id={} for owner '{owner}'",
                    app_info.id, app_info.slug, app_cfg.app_id
                ),
            });
        }

        let inst_resp = self
            .http
            .get(format!(
                "{}/app/installations/{}",
                self.api_base_url, app_cfg.installation_id
            ))
            .bearer_auth(&jwt)
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .send()
            .await?;
        let inst_resp = check_github_response(inst_resp, now_secs).await?;
        let inst_info: InstallationResponse = inst_resp.json().await?;
        if inst_info.id != app_cfg.installation_id {
            return Err(GitHubError::Api {
                status: 422,
                message: format!(
                    "GitHub returned installation id={}, expected configured installation_id={} for owner '{owner}'",
                    inst_info.id, app_cfg.installation_id
                ),
            });
        }
        if let Some(acct) = &inst_info.account {
            let acct_login = acct.login.trim();
            if !acct_login.is_empty() && !acct_login.eq_ignore_ascii_case(owner.trim()) {
                return Err(GitHubError::Api {
                    status: 422,
                    message: format!(
                        "installation {} belongs to GitHub account '{acct_login}', expected configured owner '{owner}'",
                        inst_info.id
                    ),
                });
            }
        }

        let (_tok, expires_at_secs) = self
            .installation_token_with_expiry(owner, &TokenScope::installation_wide(), now_secs)
            .await?;

        Ok(AppHealthInfo {
            owner: owner.to_string(),
            app_id: app_info.id,
            app_slug: if app_info.slug.is_empty() {
                app_cfg.app_slug.clone()
            } else {
                app_info.slug
            },
            installation_id: inst_info.id,
            token_expires_at_secs: expires_at_secs,
        })
    }

    /// Return configured owner keys sorted deterministically.
    pub fn owners(&self) -> Vec<String> {
        let mut owners: Vec<String> = self.apps.keys().cloned().collect();
        owners.sort();
        owners
    }

    /// Fetch repository metadata (`GET /repos/{owner}/{repo}`) using a read-only installation token.
    pub async fn fetch_repository_metadata(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<GitHubRepositoryMetadata, GitHubError> {
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission("metadata", "read");
        let token = self.installation_token(owner, &scope, now_secs).await?;
        let resp = self
            .http
            .get(format!("{}/repos/{owner}/{repo}", self.api_base_url))
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .send()
            .await?;
        let resp = check_github_response(resp, now_secs).await?;
        let parsed: GitHubRepositoryMetadata = resp.json().await?;
        Ok(parsed)
    }

    /// Fetch pull request verification details (`GET /repos/{owner}/{repo}/pulls/{pr_number}`),
    /// including `head.sha`, `base.sha`, `merge_commit_sha`, and `mergeable`.
    pub async fn fetch_pull_request_verification_info(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
    ) -> Result<GitHubPullRequestVerificationInfo, GitHubError> {
        #[derive(Debug, Deserialize)]
        struct PrVerifApi {
            number: u64,
            #[serde(default)]
            title: String,
            #[serde(default)]
            body: Option<String>,
            #[serde(default)]
            state: String,
            #[serde(default)]
            draft: bool,
            #[serde(default)]
            merged: bool,
            #[serde(default)]
            html_url: Option<String>,
            #[serde(default)]
            merge_commit_sha: Option<String>,
            #[serde(default)]
            mergeable: Option<bool>,
            head: PrBranchRefApi,
            base: PrBranchRefApi,
        }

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
        let parsed: PrVerifApi = resp.json().await?;
        Ok(GitHubPullRequestVerificationInfo {
            number: parsed.number,
            title: parsed.title,
            body: parsed.body.unwrap_or_default(),
            state: parsed.state,
            draft: parsed.draft,
            merged: parsed.merged,
            head_ref: parsed.head.branch_ref,
            head_sha: parsed.head.sha,
            base_ref: parsed.base.branch_ref,
            base_sha: parsed.base.sha,
            merge_commit_sha: parsed.merge_commit_sha,
            mergeable: parsed.mergeable,
            html_url: parsed.html_url,
        })
    }

    /// Look up an existing GitHub Check Run on `head_sha` matching `(check_name, external_id)`
    /// across all runs (`filter=all`) and pages so durable Brake publication retries reconcile
    /// idempotently before posting a new check.
    pub async fn find_check_run_by_external_id(
        &self,
        owner: &str,
        repo: &str,
        head_sha: &str,
        check_name: &str,
        external_id: &str,
    ) -> Result<Option<ExistingCheckRunSummary>, GitHubError> {
        #[derive(Debug, Deserialize)]
        struct CheckRunsListApi {
            #[serde(default)]
            check_runs: Vec<ExistingCheckRunSummary>,
        }

        const PER_PAGE: usize = 100;
        const MAX_PAGES: u32 = 20;

        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission("checks", "read");
        let token = self.installation_token(owner, &scope, now_secs).await?;
        let url = format!(
            "{}/repos/{owner}/{repo}/commits/{head_sha}/check-runs",
            self.api_base_url
        );

        for page in 1..=MAX_PAGES {
            let page_str = page.to_string();
            let resp = self
                .http
                .get(&url)
                .query(&[
                    ("check_name", check_name),
                    ("filter", "all"),
                    ("per_page", "100"),
                    ("page", page_str.as_str()),
                ])
                .bearer_auth(token.as_str())
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .send()
                .await?;
            if resp.status().as_u16() == 404 {
                return Ok(None);
            }
            let resp = check_github_response(resp, now_secs).await?;
            let list: CheckRunsListApi = resp.json().await?;
            let count = list.check_runs.len();
            if let Some(found) = list
                .check_runs
                .into_iter()
                .find(|cr| cr.external_id.as_deref() == Some(external_id))
            {
                return Ok(Some(found));
            }
            if count < PER_PAGE {
                return Ok(None);
            }
        }
        Err(GitHubError::Api {
            status: 0,
            message: format!(
                "check-runs pagination limit ({MAX_PAGES} pages) exceeded while searching for external_id '{external_id}' on {owner}/{repo}@{head_sha}"
            ),
        })
    }

    async fn mint_jwt_for_owner(&self, owner: &str, now_secs: u64) -> Result<String, GitHubError> {
        let owner_key = owner.to_ascii_lowercase();
        let app_cfg = self
            .apps
            .get(&owner_key)
            .ok_or_else(|| GitHubError::UnknownOwner(owner.to_string()))?;
        let pem = self
            .secret_store
            .read_secret(&app_cfg.private_key_keychain_account)?;
        mint_app_jwt(app_cfg.app_id, pem.as_slice(), now_secs)
    }
}

impl WebhookDeliverySource for GitHubAppClient {
    fn configured_owners(&self) -> Vec<String> {
        self.owners()
    }

    fn list_hook_deliveries<'a>(
        &'a self,
        owner: &'a str,
        per_page: u32,
        now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<HookDeliverySummary>, GitHubError>> + Send + 'a>>
    {
        Box::pin(async move {
            let jwt = self.mint_jwt_for_owner(owner, now_secs).await?;
            let per_page_str = per_page.clamp(1, 100).to_string();
            let resp = self
                .http
                .get(format!("{}/app/hook/deliveries", self.api_base_url))
                .query(&[("per_page", per_page_str.as_str())])
                .bearer_auth(&jwt)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .send()
                .await?;
            let resp = check_github_response(resp, now_secs).await?;
            let summaries: Vec<HookDeliverySummary> = resp.json().await?;
            Ok(summaries)
        })
    }

    fn get_hook_delivery<'a>(
        &'a self,
        owner: &'a str,
        delivery_id: u64,
        now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<HookDeliveryDetail, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let jwt = self.mint_jwt_for_owner(owner, now_secs).await?;
            let resp = self
                .http
                .get(format!(
                    "{}/app/hook/deliveries/{delivery_id}",
                    self.api_base_url
                ))
                .bearer_auth(&jwt)
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .send()
                .await?;
            let resp = check_github_response(resp, now_secs).await?;
            let detail: HookDeliveryDetail = resp.json().await?;
            Ok(detail)
        })
    }
}

/// Mint a GitHub App RS256 JWT (`iat = now - 60`, `exp = now + 540`, `iss = app_id`) via `aws_lc_rs`.
pub fn mint_app_jwt(
    app_id: u64,
    private_key_pem: &[u8],
    now_secs: u64,
) -> Result<String, GitHubError> {
    let claims = GitHubAppJwtClaims {
        iat: now_secs.saturating_sub(60),
        exp: now_secs.saturating_add(540),
        iss: app_id.to_string(),
    };
    let key = EncodingKey::from_rsa_pem(private_key_pem)?;
    let header = Header::new(Algorithm::RS256);
    Ok(encode(&header, &claims, &key)?)
}

/// Map GitHub HTTP `403`/`429` `Retry-After` and `x-ratelimit-reset` headers into a deterministic
/// retry delay suitable for Temporal `ApplicationFailure::next_retry_delay`.
pub fn compute_retry_delay(status: u16, headers: &HeaderMap, now_secs: u64) -> Option<Duration> {
    if status != 403 && status != 429 {
        return None;
    }

    if let Some(retry_after_raw) = headers
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
    {
        if let Ok(secs) = retry_after_raw.parse::<u64>() {
            return Some(Duration::from_secs(secs.max(1)));
        }
        if let Ok(target_time) = httpdate::parse_http_date(retry_after_raw) {
            let target_secs = target_time
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(now_secs);
            return Some(Duration::from_secs(
                target_secs.saturating_sub(now_secs).max(1),
            ));
        }
    }

    let remaining_zero = headers
        .get("x-ratelimit-remaining")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        == Some("0");

    if remaining_zero || status == 429 {
        if let Some(reset_secs) = headers
            .get("x-ratelimit-reset")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
        {
            return Some(Duration::from_secs(
                reset_secs.saturating_sub(now_secs).max(1),
            ));
        }
        if status == 429 {
            return Some(Duration::from_secs(DEFAULT_RATE_LIMIT_FALLBACK_SECS));
        }
    }

    None
}

/// Parse an ISO-8601 / RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.frac]Z`) into Unix epoch seconds
/// using the shared zero-`chrono` parser in [`crate::time`].
pub fn parse_rfc3339_utc_secs(input: &str) -> Result<u64, GitHubError> {
    crate::time::parse_rfc3339_utc_secs(input)
        .ok_or_else(|| GitHubError::InvalidTimestamp(input.to_string()))
}

/// Hidden HTML marker stamped in `tsf:ops` issue bodies for deterministic per-fault deduplication.
pub fn ops_fault_dedupe_marker(code: FaultCode) -> String {
    format!("<!-- tsf-ops-fault:{} -->", code.as_str())
}

/// Whether `code` triggers a `terminal-notifier` desktop alert according to `tsf-policy`
/// (`Spec §2.4`, `ADR-0007`, `ADR-0010`).
pub fn ops_fault_requires_desktop_alert(code: FaultCode) -> bool {
    classify_fault(code, &FaultContext::default())
        .global_ops
        .send_terminal_notifier
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpsIssueSummary {
    pub number: u64,
    pub title: String,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpsFaultReport {
    pub fault_code: FaultCode,
    pub summary: String,
    pub detail: String,
    pub occurred_at_utc: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpsFaultOutcome {
    Created {
        issue_number: u64,
        desktop_notified: bool,
    },
    UpdatedExisting {
        issue_number: u64,
        desktop_notified: bool,
    },
}

fn unimplemented_surface_future<'a, T: Send + 'a>(
    op: &'static str,
) -> Pin<Box<dyn Future<Output = Result<T, GitHubError>> + Send + 'a>> {
    Box::pin(async move {
        Err(GitHubError::Api {
            status: 501,
            message: format!("HumanSurface::{op} not implemented on test stub"),
        })
    })
}

/// Boxed `Send` future returned by object-safe [`HumanSurface`] methods.
pub type BoxGitHubFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, GitHubError>> + Send + 'a>>;

/// Unified Ticket tracker & Git host seam (ADR-0004).
pub trait HumanSurface: Send + Sync {
    fn list_open_ops_issues<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        label: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<OpsIssueSummary>, GitHubError>> + Send + 'a>>;

    fn create_issue<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        title: &'a str,
        body: &'a str,
        labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>>;

    fn create_issue_comment<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        issue_number: u64,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>>;

    fn get_issue<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<GitHubIssueDetail, GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("get_issue")
    }

    /// Resolve a GitHub issue's numeric database `id` (required by `add_blocked_by_dependency`
    /// when wiring cross-epic `external_blocked_by` issue numbers, Fix #60).
    fn get_issue_database_id<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Option<u64>, GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(None) })
    }

    fn list_issue_comments<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<GitHubIssueComment>, GitHubError>> + Send + 'a>>
    {
        unimplemented_surface_future("list_issue_comments")
    }

    fn count_open_blockers<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<u32, GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("count_open_blockers")
    }

    fn list_issues_blocked_by<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _blocker_issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<BlockedDependentIssue>, GitHubError>> + Send + 'a>>
    {
        unimplemented_surface_future("list_issues_blocked_by")
    }

    fn get_branch_sha<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _branch: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<String>, GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("get_branch_sha")
    }

    fn find_open_pr_for_branch<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _head_branch: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<PullRequestInfo>, GitHubError>> + Send + 'a>>
    {
        Box::pin(async { Ok(None) })
    }

    fn create_draft_pull_request<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _req: &'a CreatePullRequestRequest,
    ) -> Pin<Box<dyn Future<Output = Result<PullRequestInfo, GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("create_draft_pull_request")
    }

    fn update_pull_request_body<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
        _title: Option<&'a str>,
        _body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<PullRequestInfo, GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("update_pull_request_body")
    }

    fn close_pull_request<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
        _comment: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn get_pull_request<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<ReviewPullRequestDetail, GitHubError>> + Send + 'a>>
    {
        unimplemented_surface_future("get_pull_request")
    }

    fn list_pull_request_reviews<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
    ) -> Pin<
        Box<dyn Future<Output = Result<Vec<ExistingPullRequestReview>, GitHubError>> + Send + 'a>,
    > {
        unimplemented_surface_future("list_pull_request_reviews")
    }

    fn submit_pull_request_review<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
        _req: &'a SubmitPullRequestReviewRequest,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("submit_pull_request_review")
    }

    fn get_pull_request_review<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
        _review_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<PullRequestReviewDetail, GitHubError>> + Send + 'a>>
    {
        unimplemented_surface_future("get_pull_request_review")
    }

    fn list_pull_request_review_comments<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
        _review_id: u64,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<Vec<PullRequestReviewInlineComment>, GitHubError>>
                + Send
                + 'a,
        >,
    > {
        unimplemented_surface_future("list_pull_request_review_comments")
    }

    fn reply_to_review_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
        _comment_id: u64,
        _body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(0) })
    }

    fn mark_pull_request_ready_for_review<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_node_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("mark_pull_request_ready_for_review")
    }

    fn fetch_pull_request_review_threads<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<Vec<PullRequestReviewThread>, GitHubError>> + Send + 'a,
        >,
    > {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn reply_pull_request_review_thread<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _thread_id: &'a str,
        _body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn resolve_pull_request_review_thread<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _thread_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn request_pull_request_reviewers<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
        _reviewers: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("request_pull_request_reviewers")
    }

    fn create_check_run<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _req: &'a CreateCheckRunRequest,
    ) -> Pin<Box<dyn Future<Output = Result<CheckRunResponse, GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("create_check_run")
    }

    fn list_external_ci_checks_for_ref<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _git_ref: &'a str,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<Vec<tsf_policy::external_ci::ExternalCiCheckItem>, GitHubError>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn upsert_pinned_status_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_or_pr_number: u64,
        _workitem_id: &'a str,
        _body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("upsert_pinned_status_comment")
    }

    fn create_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_or_pr_number: u64,
        _body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("create_comment")
    }

    fn add_labels<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_or_pr_number: u64,
        _labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("add_labels")
    }

    fn remove_label<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_or_pr_number: u64,
        _label: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("remove_label")
    }

    fn ensure_label<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _name: &'a str,
        _color_hex: &'a str,
        _description: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("ensure_label")
    }

    fn list_repo_issues<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _per_page: u32,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<InceptionIssueSummary>, GitHubError>> + Send + 'a>>
    {
        unimplemented_surface_future("list_repo_issues")
    }

    fn create_seeded_issue<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _title: &'a str,
        _body: &'a str,
        _labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<InceptionIssueSummary, GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("create_seeded_issue")
    }

    fn repo_exists<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool, GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("repo_exists")
    }

    fn list_artifact_branches<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
    ) -> BoxGitHubFuture<'a, Vec<(u64, String)>> {
        unimplemented_surface_future("list_artifact_branches")
    }

    fn delete_branch_ref<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _branch_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool, GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("delete_branch_ref")
    }

    fn mint_contents_write_token<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Zeroizing<String>, GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("mint_contents_write_token")
    }

    /// Mint a downscoped repo token with both `contents: write` and `workflows: write`, used
    /// strictly when a policy-verified commit diff touches `.github/workflows/**` (ADR-0023).
    fn mint_contents_and_workflows_write_token<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Zeroizing<String>, GitHubError>> + Send + 'a>> {
        self.mint_contents_write_token(owner, repo)
    }

    fn mint_git_write_token<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Zeroizing<String>, GitHubError>> + Send + 'a>> {
        self.mint_contents_write_token(owner, repo)
    }

    fn list_open_prs_matching_branch_prefix<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _branch_prefix: &'a str,
    ) -> BoxGitHubFuture<'a, Vec<PullRequestInfo>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    // --- #49: Native GitHub Sub-issues & `blocked_by` dependency DAG ---

    fn list_sub_issues<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _parent_issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SubIssueSummary>, GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("list_sub_issues")
    }

    fn list_repo_issues_detailed<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SubIssueSummary>, GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn create_sub_issue_ticket<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _title: &'a str,
        _body: &'a str,
        _labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<SubIssueSummary, GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("create_sub_issue_ticket")
    }

    fn update_issue_ticket<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
        _title: &'a str,
        _body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<SubIssueSummary, GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("update_issue_ticket")
    }

    fn add_sub_issue_link<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _parent_issue_number: u64,
        _sub_issue_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("add_sub_issue_link")
    }

    fn list_blocked_by_dependencies<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SubIssueSummary>, GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("list_blocked_by_dependencies")
    }

    fn add_blocked_by_dependency<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
        _blocking_issue_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("add_blocked_by_dependency")
    }

    // --- #52: Rung-3 `autonomous_squash` pull request merge ---

    fn merge_pull_request_squash<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
        _req: &'a SquashMergePullRequestRequest,
    ) -> BoxGitHubFuture<'a, SquashMergePullRequestOutcome> {
        unimplemented_surface_future("merge_pull_request_squash")
    }

    fn close_issue<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        unimplemented_surface_future("close_issue")
    }
}

impl HumanSurface for GitHubAppClient {
    fn list_open_ops_issues<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        label: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<OpsIssueSummary>, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let now_secs = current_unix_secs();
            let scope = TokenScope::for_repo(repo).with_permission("issues", "write");
            let token = self.installation_token(owner, &scope, now_secs).await?;

            let resp = self
                .http
                .get(format!("{}/repos/{owner}/{repo}/issues", self.api_base_url))
                .query(&[("state", "open"), ("labels", label), ("per_page", "100")])
                .bearer_auth(token.as_str())
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .send()
                .await?;
            let resp = check_github_response(resp, now_secs).await?;
            let items: Vec<IssueListItem> = resp.json().await?;
            Ok(items
                .into_iter()
                .map(|i| OpsIssueSummary {
                    number: i.number,
                    title: i.title,
                    body: i.body.unwrap_or_default(),
                })
                .collect())
        })
    }

    fn create_issue<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        title: &'a str,
        body: &'a str,
        labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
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
            let created: CreatedIssueResponse = resp.json().await?;
            Ok(created.number)
        })
    }

    fn create_issue_comment<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        issue_number: u64,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let _ = HumanSurface::create_comment(self, owner, repo, issue_number, body).await?;
            Ok(())
        })
    }

    fn get_issue<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<GitHubIssueDetail, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let now_secs = current_unix_secs();
            let scope = TokenScope::for_repo(repo)
                .with_permission("issues", "read")
                .with_permission("pull_requests", "read");
            let token = self.installation_token(owner, &scope, now_secs).await?;

            let resp = self
                .http
                .get(format!(
                    "{}/repos/{owner}/{repo}/issues/{issue_number}",
                    self.api_base_url
                ))
                .bearer_auth(token.as_str())
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .send()
                .await?;
            let resp = check_github_response(resp, now_secs).await?;
            let parsed: IssueDetailApi = resp.json().await?;
            Ok(GitHubIssueDetail {
                number: parsed.number,
                title: parsed.title,
                body: parsed.body.unwrap_or_default(),
                state: parsed.state,
                labels: parsed.labels.into_iter().map(|l| l.name).collect(),
                summary_blocked_by: parsed.issue_dependencies_summary.map(|s| s.blocked_by),
            })
        })
    }

    fn get_issue_database_id<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Option<u64>, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let now_secs = current_unix_secs();
            let scope = TokenScope::for_repo(repo)
                .with_permission("issues", "read")
                .with_permission("pull_requests", "read");
            let token = self.installation_token(owner, &scope, now_secs).await?;
            let resp = self
                .http
                .get(format!(
                    "{}/repos/{owner}/{repo}/issues/{issue_number}",
                    self.api_base_url
                ))
                .bearer_auth(token.as_str())
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .send()
                .await?;
            if resp.status().as_u16() == 404 {
                return Ok(None);
            }
            let resp = check_github_response(resp, now_secs).await?;
            let parsed: IssueDetailApi = resp.json().await?;
            Ok((parsed.id > 0).then_some(parsed.id))
        })
    }

    fn list_issue_comments<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<GitHubIssueComment>, GitHubError>> + Send + 'a>>
    {
        Box::pin(async move {
            let now_secs = current_unix_secs();
            let scope = TokenScope::for_repo(repo)
                .with_permission("issues", "read")
                .with_permission("pull_requests", "read");
            let token = self.installation_token(owner, &scope, now_secs).await?;

            let resp = self
                .http
                .get(format!(
                    "{}/repos/{owner}/{repo}/issues/{issue_number}/comments",
                    self.api_base_url
                ))
                .query(&[("per_page", "100")])
                .bearer_auth(token.as_str())
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .send()
                .await?;
            let resp = check_github_response(resp, now_secs).await?;
            let items: Vec<DetailedIssueCommentApi> = resp.json().await?;
            Ok(items
                .into_iter()
                .map(|c| {
                    let (author, is_bot) = match c.user {
                        Some(u) => {
                            let bot = u.user_type.eq_ignore_ascii_case("Bot")
                                || u.login.ends_with("[bot]");
                            (u.login, bot)
                        }
                        None => (String::new(), false),
                    };
                    GitHubIssueComment {
                        id: c.id,
                        author,
                        is_bot,
                        body: c.body.unwrap_or_default(),
                    }
                })
                .collect())
        })
    }

    fn count_open_blockers<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<u32, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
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
                let issue = HumanSurface::get_issue(self, owner, repo, issue_number).await?;
                return Ok(issue.summary_blocked_by.unwrap_or(0));
            }

            let resp = check_github_response(resp, now_secs).await?;
            let blockers: Vec<BlockerIssueApi> = resp.json().await?;
            let open_count = blockers
                .into_iter()
                .filter(|b| b.state.is_empty() || b.state.eq_ignore_ascii_case("open"))
                .count() as u32;
            Ok(open_count)
        })
    }

    fn list_issues_blocked_by<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        blocker_issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<BlockedDependentIssue>, GitHubError>> + Send + 'a>>
    {
        Box::pin(self.fetch_issues_blocked_by(owner, repo, blocker_issue_number))
    }

    fn get_branch_sha<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        branch: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<String>, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let now_secs = current_unix_secs();
            let scope = TokenScope::for_repo(repo).with_permission("contents", "read");
            let token = match self.installation_token(owner, &scope, now_secs).await {
                Ok(tok) => tok,
                Err(GitHubError::Api { status: 422, .. }) => {
                    return self
                        .probe_branch_sha_installation_wide(owner, repo, branch)
                        .await;
                }
                Err(err) => return Err(err),
            };

            let resp = self
                .http
                .get(format!(
                    "{}/repos/{owner}/{repo}/git/ref/heads/{branch}",
                    self.api_base_url
                ))
                .bearer_auth(token.as_str())
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .send()
                .await?;

            if matches!(resp.status().as_u16(), 404 | 409) {
                return Ok(None);
            }
            let resp = check_github_response(resp, now_secs).await?;
            let parsed: GitRefResponseApi = resp.json().await?;
            Ok(Some(parsed.object.sha))
        })
    }

    fn find_open_pr_for_branch<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        head_branch: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<PullRequestInfo>, GitHubError>> + Send + 'a>>
    {
        Box::pin(async move {
            let now_secs = current_unix_secs();
            let scope = TokenScope::for_repo(repo).with_permission("pull_requests", "read");
            let token = self.installation_token(owner, &scope, now_secs).await?;

            let head_query = format!("{owner}:{head_branch}");
            let resp = self
                .http
                .get(format!("{}/repos/{owner}/{repo}/pulls", self.api_base_url))
                .query(&[("state", "open"), ("head", head_query.as_str())])
                .bearer_auth(token.as_str())
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .send()
                .await?;
            let resp = check_github_response(resp, now_secs).await?;
            let prs: Vec<PullRequestResponseApi> = resp.json().await?;
            Ok(prs.into_iter().next().map(pr_api_to_info))
        })
    }

    fn create_draft_pull_request<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        req: &'a CreatePullRequestRequest,
    ) -> Pin<Box<dyn Future<Output = Result<PullRequestInfo, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let now_secs = current_unix_secs();
            let scope = TokenScope::for_repo(repo)
                .with_permission("pull_requests", "write")
                .with_permission("contents", "read");
            let token = self.installation_token(owner, &scope, now_secs).await?;

            let payload = serde_json::json!({
                "title": req.title,
                "head": req.head,
                "base": req.base,
                "body": req.body,
                "draft": req.draft,
            });
            let resp = self
                .http
                .post(format!("{}/repos/{owner}/{repo}/pulls", self.api_base_url))
                .bearer_auth(token.as_str())
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .json(&payload)
                .send()
                .await?;
            let resp = check_github_response(resp, now_secs).await?;
            let parsed: PullRequestResponseApi = resp.json().await?;
            Ok(pr_api_to_info(parsed))
        })
    }

    fn list_external_ci_checks_for_ref<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        git_ref: &'a str,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<Vec<tsf_policy::external_ci::ExternalCiCheckItem>, GitHubError>,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            GitHubAppClient::list_external_ci_checks_for_ref(self, owner, repo, git_ref).await
        })
    }

    fn update_pull_request_body<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
        title: Option<&'a str>,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<PullRequestInfo, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let now_secs = current_unix_secs();
            let scope = TokenScope::for_repo(repo)
                .with_permission("pull_requests", "write")
                .with_permission("contents", "read");
            let token = self.installation_token(owner, &scope, now_secs).await?;

            let mut payload = serde_json::json!({ "body": body });
            if let Some(t) = title {
                payload["title"] = serde_json::Value::String(t.to_string());
            }
            let resp = self
                .http
                .patch(format!(
                    "{}/repos/{owner}/{repo}/pulls/{pr_number}",
                    self.api_base_url
                ))
                .bearer_auth(token.as_str())
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .json(&payload)
                .send()
                .await?;
            let resp = check_github_response(resp, now_secs).await?;
            let parsed: PullRequestResponseApi = resp.json().await?;
            Ok(pr_api_to_info(parsed))
        })
    }

    fn close_pull_request<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
        comment: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            if let Some(body) = comment.map(str::trim).filter(|s| !s.is_empty()) {
                let _ = HumanSurface::create_comment(self, owner, repo, pr_number, body).await?;
            }
            let now_secs = current_unix_secs();
            let scope = TokenScope::for_repo(repo)
                .with_permission("pull_requests", "write")
                .with_permission("contents", "read");
            let token = self.installation_token(owner, &scope, now_secs).await?;
            let resp = self
                .http
                .patch(format!(
                    "{}/repos/{owner}/{repo}/pulls/{pr_number}",
                    self.api_base_url
                ))
                .bearer_auth(token.as_str())
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .json(&serde_json::json!({ "state": "closed" }))
                .send()
                .await?;
            let _ = check_github_response(resp, now_secs).await?;
            Ok(())
        })
    }

    fn get_pull_request<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<ReviewPullRequestDetail, GitHubError>> + Send + 'a>>
    {
        Box::pin(self.fetch_pull_request_detail(owner, repo, pr_number))
    }

    fn list_pull_request_reviews<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
    ) -> Pin<
        Box<dyn Future<Output = Result<Vec<ExistingPullRequestReview>, GitHubError>> + Send + 'a>,
    > {
        Box::pin(self.fetch_pull_request_reviews(owner, repo, pr_number))
    }

    fn submit_pull_request_review<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
        req: &'a SubmitPullRequestReviewRequest,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        Box::pin(self.post_pull_request_comment_review(owner, repo, pr_number, req))
    }

    fn get_pull_request_review<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
        review_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<PullRequestReviewDetail, GitHubError>> + Send + 'a>>
    {
        Box::pin(self.fetch_pull_request_review_detail(owner, repo, pr_number, review_id))
    }

    fn list_pull_request_review_comments<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
        review_id: u64,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<Vec<PullRequestReviewInlineComment>, GitHubError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(self.fetch_pull_request_review_comments(owner, repo, pr_number, review_id))
    }

    fn reply_to_review_comment<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
        comment_id: u64,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        Box::pin(self.post_reply_to_review_comment(owner, repo, pr_number, comment_id, body))
    }

    fn mark_pull_request_ready_for_review<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_node_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(self.graphql_mark_pull_request_ready(owner, repo, pr_node_id))
    }

    fn fetch_pull_request_review_threads<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<Vec<PullRequestReviewThread>, GitHubError>> + Send + 'a,
        >,
    > {
        Box::pin(GitHubAppClient::fetch_pull_request_review_threads(
            self, owner, repo, pr_number,
        ))
    }

    fn reply_pull_request_review_thread<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        thread_id: &'a str,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(GitHubAppClient::reply_pull_request_review_thread(
            self, owner, repo, thread_id, body,
        ))
    }

    fn resolve_pull_request_review_thread<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        thread_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(GitHubAppClient::resolve_pull_request_review_thread(
            self, owner, repo, thread_id,
        ))
    }

    fn request_pull_request_reviewers<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
        reviewers: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(self.post_pull_request_reviewers(owner, repo, pr_number, reviewers))
    }

    fn create_check_run<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        req: &'a CreateCheckRunRequest,
    ) -> Pin<Box<dyn Future<Output = Result<CheckRunResponse, GitHubError>> + Send + 'a>> {
        CheckPublishSurface::create_check_run(self, owner, repo, req)
    }

    fn upsert_pinned_status_comment<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        issue_number: u64,
        workitem_id: &'a str,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        CheckPublishSurface::upsert_pinned_status_comment(
            self,
            owner,
            repo,
            issue_number,
            workitem_id,
            body,
        )
    }

    fn create_comment<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        issue_number: u64,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let now_secs = current_unix_secs();
            let scope = TokenScope::for_repo(repo)
                .with_permission("issues", "write")
                .with_permission("pull_requests", "write");
            let token = self.installation_token(owner, &scope, now_secs).await?;

            let resp = self
                .http
                .post(format!(
                    "{}/repos/{owner}/{repo}/issues/{issue_number}/comments",
                    self.api_base_url
                ))
                .bearer_auth(token.as_str())
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .json(&serde_json::json!({ "body": body }))
                .send()
                .await?;
            let resp = check_github_response(resp, now_secs).await?;
            let created: CreatedCommentResponse = resp.json().await?;
            Ok(created.id)
        })
    }

    fn add_labels<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        issue_number: u64,
        labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        CheckPublishSurface::add_labels(self, owner, repo, issue_number, labels)
    }

    fn remove_label<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        issue_number: u64,
        label: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let now_secs = current_unix_secs();
            let scope = TokenScope::for_repo(repo)
                .with_permission("issues", "write")
                .with_permission("pull_requests", "write");
            let token = self.installation_token(owner, &scope, now_secs).await?;

            let encoded_label = percent_encode_path_segment(label);
            let resp = self
                .http
                .delete(format!(
                    "{}/repos/{owner}/{repo}/issues/{issue_number}/labels/{encoded_label}",
                    self.api_base_url
                ))
                .bearer_auth(token.as_str())
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .send()
                .await?;
            if resp.status().as_u16() == 404 {
                return Ok(());
            }
            let _ = check_github_response(resp, now_secs).await?;
            Ok(())
        })
    }

    fn ensure_label<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        name: &'a str,
        color_hex: &'a str,
        description: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(self.post_ensure_label(owner, repo, name, color_hex, description))
    }

    fn list_repo_issues<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        per_page: u32,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<InceptionIssueSummary>, GitHubError>> + Send + 'a>>
    {
        Box::pin(self.fetch_repo_issues_all_states(owner, repo, per_page))
    }

    fn create_seeded_issue<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        title: &'a str,
        body: &'a str,
        labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<InceptionIssueSummary, GitHubError>> + Send + 'a>> {
        Box::pin(self.post_seeded_issue(owner, repo, title, body, labels))
    }

    fn repo_exists<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool, GitHubError>> + Send + 'a>> {
        Box::pin(self.probe_repo_exists(owner, repo))
    }

    fn list_artifact_branches<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
    ) -> BoxGitHubFuture<'a, Vec<(u64, String)>> {
        Box::pin(self.fetch_artifact_branches(owner, repo))
    }

    fn delete_branch_ref<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        branch_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool, GitHubError>> + Send + 'a>> {
        Box::pin(self.delete_git_branch_ref(owner, repo, branch_name))
    }

    fn mint_contents_write_token<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Zeroizing<String>, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let now_secs = current_unix_secs();
            let scope = TokenScope::for_repo(repo).with_permission("contents", "write");
            self.installation_token(owner, &scope, now_secs).await
        })
    }

    fn mint_contents_and_workflows_write_token<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Zeroizing<String>, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let now_secs = current_unix_secs();
            let scope = TokenScope::for_repo(repo)
                .with_permission("contents", "write")
                .with_permission("workflows", "write");
            self.installation_token(owner, &scope, now_secs).await
        })
    }

    fn mint_git_write_token<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Zeroizing<String>, GitHubError>> + Send + 'a>> {
        Box::pin(self.mint_git_write_token_wide_fallback(owner, repo))
    }

    fn list_open_prs_matching_branch_prefix<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        branch_prefix: &'a str,
    ) -> BoxGitHubFuture<'a, Vec<PullRequestInfo>> {
        Box::pin(async move {
            let now_secs = current_unix_secs();
            let scope = TokenScope::for_repo(repo).with_permission("pull_requests", "read");
            let token = self.installation_token(owner, &scope, now_secs).await?;
            let resp = self
                .http
                .get(format!("{}/repos/{owner}/{repo}/pulls", self.api_base_url))
                .query(&[("state", "open"), ("per_page", "100")])
                .bearer_auth(token.as_str())
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .send()
                .await?;
            let resp = check_github_response(resp, now_secs).await?;
            let items: Vec<PullRequestResponseApi> = resp.json().await?;
            let prefix = branch_prefix
                .trim()
                .strip_prefix("refs/heads/")
                .unwrap_or(branch_prefix.trim());
            Ok(items
                .into_iter()
                .map(pr_api_to_info)
                .filter(|pr| pr.head_ref.starts_with(prefix))
                .collect())
        })
    }

    fn list_sub_issues<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        parent_issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SubIssueSummary>, GitHubError>> + Send + 'a>> {
        Box::pin(self.fetch_sub_issues(owner, repo, parent_issue_number))
    }

    fn list_repo_issues_detailed<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SubIssueSummary>, GitHubError>> + Send + 'a>> {
        Box::pin(self.fetch_repo_issues_with_ids(owner, repo))
    }

    fn create_sub_issue_ticket<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        title: &'a str,
        body: &'a str,
        labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<SubIssueSummary, GitHubError>> + Send + 'a>> {
        Box::pin(self.post_sub_issue_ticket(owner, repo, title, body, labels))
    }

    fn update_issue_ticket<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        issue_number: u64,
        title: &'a str,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<SubIssueSummary, GitHubError>> + Send + 'a>> {
        Box::pin(self.patch_issue_ticket(owner, repo, issue_number, title, body))
    }

    fn add_sub_issue_link<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        parent_issue_number: u64,
        sub_issue_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(self.post_sub_issue_link(owner, repo, parent_issue_number, sub_issue_id))
    }

    fn list_blocked_by_dependencies<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<SubIssueSummary>, GitHubError>> + Send + 'a>> {
        Box::pin(self.fetch_blocked_by_dependencies(owner, repo, issue_number))
    }

    fn add_blocked_by_dependency<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        issue_number: u64,
        blocking_issue_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(self.post_blocked_by_dependency(owner, repo, issue_number, blocking_issue_id))
    }

    fn merge_pull_request_squash<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
        req: &'a SquashMergePullRequestRequest,
    ) -> BoxGitHubFuture<'a, SquashMergePullRequestOutcome> {
        Box::pin(self.put_pull_request_squash_merge(owner, repo, pr_number, req))
    }

    fn close_issue<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(self.patch_close_issue(owner, repo, issue_number))
    }
}

impl GitHubAppClient {
    /// Create a GitHub Check Run via `POST /repos/{owner}/{repo}/check-runs` and return
    /// full provider response details including GitHub's authoritative `started_at` /
    /// `completed_at` RFC-3339 timestamps (Round 8 P1-1).
    pub async fn create_check_run_with_timestamps(
        &self,
        owner: &str,
        repo: &str,
        req: &CreateCheckRunRequest,
    ) -> Result<CreatedCheckRunDetails, GitHubError> {
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission("checks", "write");
        let token = self.installation_token(owner, &scope, now_secs).await?;

        let mut output_obj = serde_json::json!({
            "title": req.output_title,
            "summary": req.output_summary,
        });
        if let Some(text) = &req.output_text {
            output_obj["text"] = serde_json::Value::String(text.clone());
        }

        let mut payload = serde_json::json!({
            "name": req.name,
            "head_sha": req.head_sha,
            "status": req.status,
            "output": output_obj,
        });
        if let Some(conclusion) = req.conclusion {
            payload["conclusion"] = serde_json::Value::String(conclusion.as_str().to_string());
        }
        if let Some(ext_id) = &req.external_id {
            payload["external_id"] = serde_json::Value::String(ext_id.clone());
        }

        let resp = self
            .http
            .post(format!(
                "{}/repos/{owner}/{repo}/check-runs",
                self.api_base_url
            ))
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .json(&payload)
            .send()
            .await?;
        let resp = check_github_response(resp, now_secs).await?;
        let created: CreatedCheckRunDetails = resp.json().await?;
        Ok(created)
    }

    /// Create (or idempotently fetch existing) GitHub Release for `req.tag_name` using a
    /// downscoped `contents: write` installation token (ADR-0026, Fix #67).
    pub async fn create_or_get_github_release(
        &self,
        owner: &str,
        repo: &str,
        req: &CreateGitHubReleaseRequest,
    ) -> Result<GitHubReleaseInfo, GitHubError> {
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission("contents", "write");
        let token = self.installation_token(owner, &scope, now_secs).await?;

        // Idempotency check: reuse existing release if this tag already has one.
        let get_resp = self
            .http
            .get(format!(
                "{}/repos/{owner}/{repo}/releases/tags/{}",
                self.api_base_url, req.tag_name
            ))
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .send()
            .await?;
        if get_resp.status().is_success() {
            let existing: GitHubReleaseApi = get_resp.json().await?;
            return Ok(existing.into());
        }

        // Also check recent draft releases (GitHub's `/releases/tags/{tag}` returns 404 for drafts),
        // keeping 2-phase draft -> asset upload -> publish idempotent across retries (Fix #82).
        if req.draft {
            let list_resp = self
                .http
                .get(format!(
                    "{}/repos/{owner}/{repo}/releases?per_page=20",
                    self.api_base_url
                ))
                .bearer_auth(token.as_str())
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .send()
                .await?;
            if list_resp.status().is_success()
                && let Ok(releases) = list_resp.json::<Vec<GitHubReleaseApi>>().await
                && let Some(existing_draft) = releases
                    .into_iter()
                    .find(|r| r.draft && r.tag_name == req.tag_name)
            {
                return Ok(existing_draft.into());
            }
        }

        let payload = serde_json::json!({
            "tag_name": req.tag_name,
            "target_commitish": req.target_commitish,
            "name": req.name,
            "body": req.body,
            "draft": req.draft,
            "prerelease": req.prerelease,
            "generate_release_notes": req.generate_release_notes,
        });
        let resp = self
            .http
            .post(format!("{}/repos/{owner}/{repo}/releases", self.api_base_url))
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .json(&payload)
            .send()
            .await?;
        let resp = check_github_response(resp, now_secs).await?;
        let created: GitHubReleaseApi = resp.json().await?;
        Ok(created.into())
    }

    /// Transition a draft GitHub Release to published (`PATCH /repos/{owner}/{repo}/releases/{release_id}`
    /// with `{"draft": false}`) after all prebuilt assets and checksums have been uploaded.
    /// Required for repositories with GitHub Immutable Releases enabled (Fix #82).
    pub async fn publish_github_release(
        &self,
        owner: &str,
        repo: &str,
        release_id: u64,
    ) -> Result<GitHubReleaseInfo, GitHubError> {
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission("contents", "write");
        let token = self.installation_token(owner, &scope, now_secs).await?;

        let resp = self
            .http
            .patch(format!(
                "{}/repos/{owner}/{repo}/releases/{release_id}",
                self.api_base_url
            ))
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .json(&serde_json::json!({ "draft": false }))
            .send()
            .await?;
        let resp = check_github_response(resp, now_secs).await?;
        let published: GitHubReleaseApi = resp.json().await?;
        Ok(published.into())
    }

    /// Upload a binary/archive/checksums asset onto an existing GitHub Release (idempotent on
    /// HTTP 422 `already_exists`, ADR-0026, Fix #67).
    pub async fn upload_github_release_asset(
        &self,
        owner: &str,
        repo: &str,
        upload_url_template: &str,
        asset_name: &str,
        content_type: &str,
        bytes: Vec<u8>,
    ) -> Result<UploadedGitHubReleaseAsset, GitHubError> {
        let now_secs = current_unix_secs();
        let scope = TokenScope::for_repo(repo).with_permission("contents", "write");
        let token = self.installation_token(owner, &scope, now_secs).await?;

        let base_upload = upload_url_template
            .split('{')
            .next()
            .unwrap_or(upload_url_template);
        let resp = self
            .http
            .post(base_upload)
            .query(&[("name", asset_name)])
            .bearer_auth(token.as_str())
            .header("Accept", "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .header("Content-Type", content_type)
            .body(bytes)
            .send()
            .await?;
        if resp.status().as_u16() == 422 {
            let raw = resp.text().await.unwrap_or_default();
            if raw.to_ascii_lowercase().contains("already_exists") {
                return Ok(UploadedGitHubReleaseAsset {
                    name: asset_name.to_string(),
                    browser_download_url: String::new(),
                    already_existed: true,
                });
            }
            return Err(GitHubError::Api {
                status: 422,
                message: raw,
            });
        }
        let resp = check_github_response(resp, now_secs).await?;
        let parsed: GitHubReleaseAssetApi = resp.json().await?;
        Ok(UploadedGitHubReleaseAsset {
            name: parsed.name,
            browser_download_url: parsed.browser_download_url,
            already_existed: false,
        })
    }
}

/// Request payload for `POST /repos/{owner}/{repo}/releases` (ADR-0026).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateGitHubReleaseRequest {
    pub tag_name: String,
    pub target_commitish: String,
    pub name: String,
    pub body: String,
    pub draft: bool,
    pub prerelease: bool,
    pub generate_release_notes: bool,
}

/// Published GitHub Release metadata (ADR-0026).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubReleaseInfo {
    pub id: u64,
    pub tag_name: String,
    pub html_url: String,
    pub upload_url: String,
    pub draft: bool,
    pub prerelease: bool,
}

/// Receipt for one uploaded GitHub Release asset (ADR-0026).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadedGitHubReleaseAsset {
    pub name: String,
    pub browser_download_url: String,
    pub already_existed: bool,
}

#[derive(Debug, Deserialize)]
struct GitHubReleaseApi {
    id: u64,
    tag_name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    upload_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

impl From<GitHubReleaseApi> for GitHubReleaseInfo {
    fn from(v: GitHubReleaseApi) -> Self {
        Self {
            id: v.id,
            tag_name: v.tag_name,
            html_url: v.html_url,
            upload_url: v.upload_url,
            draft: v.draft,
            prerelease: v.prerelease,
        }
    }
}

#[derive(Debug, Deserialize)]
struct GitHubReleaseAssetApi {
    #[serde(default)]
    name: String,
    #[serde(default)]
    browser_download_url: String,
}

impl CheckPublishSurface for GitHubAppClient {
    fn create_check_run<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        req: &'a CreateCheckRunRequest,
    ) -> Pin<Box<dyn Future<Output = Result<CheckRunResponse, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let created = self
                .create_check_run_with_timestamps(owner, repo, req)
                .await?;
            Ok(CheckRunResponse {
                id: created.id,
                html_url: created.html_url,
            })
        })
    }

    fn upsert_pinned_status_comment<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        issue_number: u64,
        workitem_id: &'a str,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let now_secs = current_unix_secs();
            let scope = TokenScope::for_repo(repo)
                .with_permission("issues", "write")
                .with_permission("pull_requests", "write");
            let token = self.installation_token(owner, &scope, now_secs).await?;

            let marker = pinned_status_comment_marker(workitem_id);
            let full_body = if body.contains(&marker) {
                body.to_string()
            } else {
                format!("{marker}\n\n{body}")
            };

            let list_resp = self
                .http
                .get(format!(
                    "{}/repos/{owner}/{repo}/issues/{issue_number}/comments",
                    self.api_base_url
                ))
                .query(&[("per_page", "100")])
                .bearer_auth(token.as_str())
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .send()
                .await?;
            let list_resp = check_github_response(list_resp, now_secs).await?;
            let comments: Vec<IssueCommentItem> = list_resp.json().await?;

            if let Some(existing) = comments
                .into_iter()
                .find(|c| c.body.as_deref().is_some_and(|b| b.contains(&marker)))
            {
                let patch_resp = self
                    .http
                    .patch(format!(
                        "{}/repos/{owner}/{repo}/issues/comments/{}",
                        self.api_base_url, existing.id
                    ))
                    .bearer_auth(token.as_str())
                    .header("Accept", "application/vnd.github+json")
                    .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                    .json(&serde_json::json!({ "body": full_body }))
                    .send()
                    .await?;
                let _ = check_github_response(patch_resp, now_secs).await?;
                return Ok(existing.id);
            }

            let post_resp = self
                .http
                .post(format!(
                    "{}/repos/{owner}/{repo}/issues/{issue_number}/comments",
                    self.api_base_url
                ))
                .bearer_auth(token.as_str())
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .json(&serde_json::json!({ "body": full_body }))
                .send()
                .await?;
            let post_resp = check_github_response(post_resp, now_secs).await?;
            let created: CreatedCommentResponse = post_resp.json().await?;
            Ok(created.id)
        })
    }

    fn create_escalation_comment<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        issue_number: u64,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        self.create_issue_comment(owner, repo, issue_number, body)
    }

    fn add_labels<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        issue_number: u64,
        labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            if labels.is_empty() {
                return Ok(());
            }
            let now_secs = current_unix_secs();
            let scope = TokenScope::for_repo(repo)
                .with_permission("issues", "write")
                .with_permission("pull_requests", "write");
            let token = self.installation_token(owner, &scope, now_secs).await?;

            let resp = self
                .http
                .post(format!(
                    "{}/repos/{owner}/{repo}/issues/{issue_number}/labels",
                    self.api_base_url
                ))
                .bearer_auth(token.as_str())
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .json(&serde_json::json!({ "labels": labels }))
                .send()
                .await?;
            let _ = check_github_response(resp, now_secs).await?;
            Ok(())
        })
    }

    fn find_open_pr_for_branch<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        branch_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<PullRequestInfo>, GitHubError>> + Send + 'a>>
    {
        HumanSurface::find_open_pr_for_branch(self, owner, repo, branch_name)
    }

    fn get_pull_request_head_ref<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Option<String>, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let pr = HumanSurface::get_pull_request(self, owner, repo, pr_number).await?;
            Ok((!pr.head_ref.is_empty()).then_some(pr.head_ref))
        })
    }
}

fn pr_api_to_info(p: PullRequestResponseApi) -> PullRequestInfo {
    PullRequestInfo {
        number: p.number,
        title: p.title,
        body: p.body.unwrap_or_default(),
        draft: p.draft,
        html_url: p.html_url,
        head_ref: p.head.branch_ref,
        head_sha: p.head.sha,
        base_ref: p.base.branch_ref,
        base_sha: p.base.sha,
    }
}

fn percent_encode_path_segment(raw: &str) -> String {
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

/// Thin desktop notification seam (`terminal-notifier` on macOS).
pub trait Notifier: Send + Sync {
    fn notify(&self, title: &str, subtitle: &str, message: &str) -> Result<(), NotifyError>;
}

/// macOS `terminal-notifier` adapter.
#[derive(Debug, Clone)]
pub struct TerminalNotifier {
    binary_path: PathBuf,
}

impl Default for TerminalNotifier {
    fn default() -> Self {
        Self {
            binary_path: PathBuf::from(DEFAULT_TERMINAL_NOTIFIER_BIN),
        }
    }
}

impl TerminalNotifier {
    pub fn with_binary(path: impl AsRef<Path>) -> Self {
        Self {
            binary_path: path.as_ref().to_path_buf(),
        }
    }
}

impl Notifier for TerminalNotifier {
    fn notify(&self, title: &str, subtitle: &str, message: &str) -> Result<(), NotifyError> {
        let output = Command::new(&self.binary_path)
            .args([
                "-title",
                title,
                "-subtitle",
                subtitle,
                "-message",
                message,
                "-group",
                "com.mikeacjones.tsf.ops",
            ])
            .output()
            .map_err(|source| NotifyError::Io {
                path: self.binary_path.clone(),
                source,
            })?;

        if !output.status.success() {
            return Err(NotifyError::NonZeroExit {
                path: self.binary_path.clone(),
                code: output.status.code().unwrap_or(-1),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(())
    }
}

/// No-op notifier when desktop notifications are disabled.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopNotifier;

impl Notifier for NoopNotifier {
    fn notify(&self, _title: &str, _subtitle: &str, _message: &str) -> Result<(), NotifyError> {
        Ok(())
    }
}

/// Deduplicated global operational fault reporter (`tsf:ops` + optional `terminal-notifier`).
pub struct OpsFaultReporter<H, N> {
    ops_repo: String,
    desktop_notifications: bool,
    surface: H,
    notifier: N,
}

impl<H: HumanSurface, N: Notifier> OpsFaultReporter<H, N> {
    pub fn new(ops_repo: String, desktop_notifications: bool, surface: H, notifier: N) -> Self {
        Self {
            ops_repo,
            desktop_notifications,
            surface,
            notifier,
        }
    }

    pub async fn report_fault(
        &self,
        report: &OpsFaultReport,
    ) -> Result<OpsFaultOutcome, GitHubError> {
        let (owner, repo) = split_repo_slug(&self.ops_repo)?;
        let code = report.fault_code.as_str();
        let marker = ops_fault_dedupe_marker(report.fault_code);
        let open_issues = self
            .surface
            .list_open_ops_issues(owner, repo, OPS_ISSUE_LABEL)
            .await?;

        let existing = open_issues
            .iter()
            .find(|issue| issue.body.contains(&marker));

        let desktop_notified =
            if self.desktop_notifications && ops_fault_requires_desktop_alert(report.fault_code) {
                match self
                    .notifier
                    .notify("Temporal Software Factory", code, &report.summary)
                {
                    Ok(()) => true,
                    Err(err) => {
                        tracing::warn!("desktop notification failed for {code}: {err}");
                        false
                    }
                }
            } else {
                false
            };

        if let Some(issue) = existing {
            let comment = format!(
                "### Operational Fault Recurrence (`{code}`)\n\n- **Occurred at**: `{}`\n- **Summary**: {}\n\n```\n{}\n```\n",
                report.occurred_at_utc, report.summary, report.detail
            );
            self.surface
                .create_issue_comment(owner, repo, issue.number, &comment)
                .await?;
            Ok(OpsFaultOutcome::UpdatedExisting {
                issue_number: issue.number,
                desktop_notified,
            })
        } else {
            let title = format!("[tsf:ops] {code}: {}", report.summary);
            let body = format!(
                "{marker}\n\n## Operational Fault: `{code}`\n\n- **Occurred at**: `{}`\n- **Summary**: {}\n\n### Details\n\n```\n{}\n```\n",
                report.occurred_at_utc, report.summary, report.detail
            );
            let labels = vec![OPS_ISSUE_LABEL.to_string()];
            let issue_number = self
                .surface
                .create_issue(owner, repo, &title, &body, &labels)
                .await?;
            Ok(OpsFaultOutcome::Created {
                issue_number,
                desktop_notified,
            })
        }
    }
}

fn split_repo_slug(slug: &str) -> Result<(&str, &str), GitHubError> {
    let mut parts = slug.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(owner), Some(repo), None) if !owner.trim().is_empty() && !repo.trim().is_empty() => {
            Ok((owner, repo))
        }
        _ => Err(GitHubError::InvalidRepoSlug(slug.to_string())),
    }
}

pub(crate) async fn check_github_response(
    resp: reqwest::Response,
    now_secs: u64,
) -> Result<reqwest::Response, GitHubError> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    let status_u16 = status.as_u16();
    let headers = resp.headers().clone();
    let body_text = resp.text().await.unwrap_or_default();

    if let Some(retry_after) = compute_retry_delay(status_u16, &headers, now_secs) {
        return Err(GitHubError::RateLimited {
            status: status_u16,
            retry_after,
            message: body_text,
        });
    }

    Err(GitHubError::Api {
        status: status_u16,
        message: body_text,
    })
}
