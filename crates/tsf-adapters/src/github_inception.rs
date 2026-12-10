//! GitHub REST surface and live in-turn `HostMcpBroker` slug collision validator
//! for two-stage greenfield Project inception (`workitem/inception/<ulid>`, `#35`).

use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tsf_policy::config::ProjectsConfig;
use tsf_policy::inception::InceptionOwner;
use zeroize::Zeroizing;

use crate::github::{
    GITHUB_API_VERSION, GitHubAppClient, GitHubError, TokenScope, check_github_response,
};
use crate::mcp_broker::{GuestGitValidation, GuestProposalValidator};
use crate::time::current_unix_secs;

/// Issue metadata returned when listing or creating Issue `#1` (`wayfinder:map`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InceptionIssueSummary {
    pub number: u64,
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub html_url: Option<String>,
    #[serde(default)]
    pub labels: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct LabelApi {
    name: String,
}

#[derive(Debug, Deserialize)]
struct InceptionIssueApi {
    number: u64,
    #[serde(default)]
    title: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    labels: Vec<LabelApi>,
    #[serde(default)]
    pull_request: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct GitRefObjApi {
    sha: String,
}

#[derive(Debug, Deserialize)]
struct GitRefApi {
    object: GitRefObjApi,
}

/// Object-safe GitHub seam for Stage 1 live slug collision checks (`GET /repos/{owner}/{slug}`)
/// and Stage 2 retryable `ProvisionRepository` operations (`#35`).
pub trait InceptionGitHubSurface: Send + Sync {
    /// Probe `GET /repos/{owner}/{repo}` using an installation-wide token so non-existent
    /// candidate slugs return `Ok(false)` (`404`) rather than a `422` downscoping failure.
    fn repo_exists<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool, GitHubError>> + Send + 'a>>;

    /// Probe `GET /repos/{owner}/{repo}/git/ref/heads/{branch}`, returning `Ok(None)` on
    /// `404 Not Found` or `409 Git Repository is empty`.
    fn get_branch_sha<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        branch: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<String>, GitHubError>> + Send + 'a>>;

    /// Ensure a repository label exists (`POST /repos/{owner}/{repo}/labels`, tolerating `422` already-exists).
    fn ensure_label<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        name: &'a str,
        color_hex: &'a str,
        description: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>>;

    /// List repository issues across all states (`GET /repos/{owner}/{repo}/issues?state=all`),
    /// excluding pull requests, for idempotent Issue `#1` deduplication.
    fn list_repo_issues<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        per_page: u32,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<InceptionIssueSummary>, GitHubError>> + Send + 'a>>;

    /// Create Issue `#1` (`wayfinder:map`) seeded with the operator's idea.
    fn create_seeded_issue<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        title: &'a str,
        body: &'a str,
        labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<InceptionIssueSummary, GitHubError>> + Send + 'a>>;

    /// Mint a `contents: write` installation token for pushing the signed seed commit & syncing the bare mirror.
    fn mint_git_write_token<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Zeroizing<String>, GitHubError>> + Send + 'a>>;
}

impl InceptionGitHubSurface for GitHubAppClient {
    fn repo_exists<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let now_secs = current_unix_secs();
            let token = self
                .installation_token(owner, &TokenScope::installation_wide(), now_secs)
                .await?;
            let resp = self
                .http
                .get(format!("{}/repos/{owner}/{repo}", self.api_base_url))
                .bearer_auth(token.as_str())
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .send()
                .await?;

            if resp.status().as_u16() == 404 {
                return Ok(false);
            }
            let _ = check_github_response(resp, now_secs).await?;
            Ok(true)
        })
    }

    fn get_branch_sha<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        branch: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<String>, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let now_secs = current_unix_secs();
            let token = self
                .installation_token(owner, &TokenScope::installation_wide(), now_secs)
                .await?;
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

            let code = resp.status().as_u16();
            if code == 404 || code == 409 {
                return Ok(None);
            }
            let resp = check_github_response(resp, now_secs).await?;
            let parsed: GitRefApi = resp.json().await?;
            Ok(Some(parsed.object.sha))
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
        Box::pin(async move {
            let now_secs = current_unix_secs();
            let token = self
                .mint_repo_or_wide_token(owner, repo, "issues", "write", now_secs)
                .await?;
            let payload = serde_json::json!({
                "name": name,
                "color": color_hex.trim_start_matches('#'),
                "description": description,
            });
            let resp = self
                .http
                .post(format!("{}/repos/{owner}/{repo}/labels", self.api_base_url))
                .bearer_auth(token.as_str())
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .json(&payload)
                .send()
                .await?;

            if resp.status().as_u16() == 422 {
                return Ok(());
            }
            let _ = check_github_response(resp, now_secs).await?;
            Ok(())
        })
    }

    fn list_repo_issues<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        per_page: u32,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<InceptionIssueSummary>, GitHubError>> + Send + 'a>>
    {
        Box::pin(async move {
            let now_secs = current_unix_secs();
            let token = self
                .mint_repo_or_wide_token(owner, repo, "issues", "read", now_secs)
                .await?;
            let per_page_str = per_page.clamp(1, 100).to_string();
            let resp = self
                .http
                .get(format!("{}/repos/{owner}/{repo}/issues", self.api_base_url))
                .query(&[
                    ("state", "all"),
                    ("direction", "asc"),
                    ("per_page", per_page_str.as_str()),
                ])
                .bearer_auth(token.as_str())
                .header("Accept", "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .send()
                .await?;
            let resp = check_github_response(resp, now_secs).await?;
            let items: Vec<InceptionIssueApi> = resp.json().await?;
            Ok(items
                .into_iter()
                .filter(|item| item.pull_request.is_none())
                .map(into_issue_summary)
                .collect())
        })
    }

    fn create_seeded_issue<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        title: &'a str,
        body: &'a str,
        labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<InceptionIssueSummary, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let now_secs = current_unix_secs();
            let token = self
                .mint_repo_or_wide_token(owner, repo, "issues", "write", now_secs)
                .await?;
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
            let item: InceptionIssueApi = resp.json().await?;
            Ok(into_issue_summary(item))
        })
    }

    fn mint_git_write_token<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Zeroizing<String>, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let now_secs = current_unix_secs();
            self.mint_repo_or_wide_token(owner, repo, "contents", "write", now_secs)
                .await
        })
    }
}

impl GitHubAppClient {
    async fn mint_repo_or_wide_token(
        &self,
        owner: &str,
        repo: &str,
        permission: &str,
        access: &str,
        now_secs: u64,
    ) -> Result<Zeroizing<String>, GitHubError> {
        let scoped = TokenScope::for_repo(repo).with_permission(permission, access);
        match self.installation_token(owner, &scoped, now_secs).await {
            Ok(tok) => Ok(tok),
            Err(GitHubError::Api { status: 422, .. }) => {
                // Immediately after `gh repo create`, `"All repositories"` attachment on GitHub
                // can briefly lag per-repo token downscoping; fall back to installation-wide with same permission.
                let wide = TokenScope::installation_wide().with_permission(permission, access);
                self.installation_token(owner, &wide, now_secs).await
            }
            Err(err) => Err(err),
        }
    }
}

fn into_issue_summary(item: InceptionIssueApi) -> InceptionIssueSummary {
    InceptionIssueSummary {
        number: item.number,
        title: item.title,
        body: item.body.unwrap_or_default(),
        html_url: item.html_url,
        labels: item.labels.into_iter().map(|l| l.name).collect(),
    }
}

/// Deterministic on-disk reservation file path for an active `(owner, slug)` inception lock.
pub fn inception_reservation_path(state_dir: &Path, owner: &str, slug: &str) -> PathBuf {
    state_dir
        .join("inception-reservations")
        .join(format!(
            "{}__{}.json",
            owner.to_ascii_lowercase(),
            slug.to_ascii_lowercase()
        ))
}

/// Check local `projects.toml` and active `inception-reservations/` for any `(owner, slug)` or `project_id` collision.
pub fn check_local_registry_collision(
    state_dir: &Path,
    owner: &str,
    slug: &str,
    allow_inception_id: Option<&str>,
) -> Result<(), String> {
    let projects_path = state_dir.join("projects.toml");
    if projects_path.exists() {
        let raw = fs::read_to_string(&projects_path)
            .map_err(|e| format!("failed to read {}: {e}", projects_path.display()))?;
        let cfg = ProjectsConfig::from_toml_str(&raw)
            .map_err(|e| format!("invalid {}: {e}", projects_path.display()))?;
        for proj in &cfg.projects {
            if proj.project_id.eq_ignore_ascii_case(slug) {
                return Err(format!(
                    "project_id '{slug}' is already enrolled in local projects.toml; propose a different slug"
                ));
            }
            for repo in &proj.repos {
                if repo.owner.eq_ignore_ascii_case(owner) && repo.name.eq_ignore_ascii_case(slug) {
                    return Err(format!(
                        "repository '{owner}/{slug}' is already enrolled in local projects.toml; propose a different slug"
                    ));
                }
            }
        }
    }

    let res_path = inception_reservation_path(state_dir, owner, slug);
    if res_path.exists() {
        if let Some(allowed) = allow_inception_id
            && let Ok(raw) = fs::read_to_string(&res_path)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
            && val.get("inception_id").and_then(|v| v.as_str()) == Some(allowed)
        {
            return Ok(());
        }
        return Err(format!(
            "repository '{owner}/{slug}' is currently reserved by another in-flight inception; propose a different slug"
        ));
    }

    Ok(())
}

/// Live `GuestProposalValidator` for Stage 1 `AgentTaskRole::Inception` Runs, probing
/// both local `projects.toml` / active reservations and live GitHub `GET /repos/{owner}/{slug}`.
pub struct LiveInceptionProposalValidator {
    owner: InceptionOwner,
    state_dir: PathBuf,
    github: Arc<dyn InceptionGitHubSurface>,
}

impl LiveInceptionProposalValidator {
    pub fn new(
        owner: InceptionOwner,
        state_dir: PathBuf,
        github: Arc<dyn InceptionGitHubSurface>,
    ) -> Self {
        Self {
            owner,
            state_dir,
            github,
        }
    }
}

impl GuestProposalValidator for LiveInceptionProposalValidator {
    fn validate_git_state<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<GuestGitValidation, String>> + Send + 'a>> {
        Box::pin(async {
            Ok(GuestGitValidation {
                working_tree_clean: true,
                dirty_files: Vec::new(),
                has_commits_ahead_of_base: false,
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

    fn validate_inception_slug<'a>(
        &'a self,
        slug: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let owner_str = self.owner.as_str();
            check_local_registry_collision(&self.state_dir, owner_str, slug, None)?;
            match self.github.repo_exists(owner_str, slug).await {
                Ok(true) => Err(format!(
                    "repository '{owner_str}/{slug}' already exists on GitHub; propose a different slug"
                )),
                Ok(false) => Ok(()),
                Err(err) => Err(format!(
                    "unable to verify GitHub availability for '{owner_str}/{slug}': {err}"
                )),
            }
        })
    }
}

/// Persisted on-disk reservation record guarding `(owner, slug)` across concurrent
/// `ProvisionRepository` executions and mid-flight Temporal activity retries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InceptionReservationRecord {
    pub inception_id: String,
    pub owner: String,
    pub slug: String,
    pub reserved_at_secs: u64,
    #[serde(default)]
    pub completed: bool,
}

struct RegistryFlockGuard {
    file: fs::File,
}

impl RegistryFlockGuard {
    fn acquire(state_dir: &Path) -> Result<Self, String> {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

        fs::create_dir_all(state_dir)
            .map_err(|e| format!("failed to create state_dir {}: {e}", state_dir.display()))?;
        let _ = fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700));
        let lock_path = state_dir.join(".projects.toml.lock");
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|e| format!("failed to open registry lock {}: {e}", lock_path.display()))?;

        // SAFETY: `file` owns a valid open file descriptor for the lifetime of `RegistryFlockGuard`.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(format!(
                "flock(LOCK_EX) failed on {}: {}",
                lock_path.display(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self { file })
    }
}

impl Drop for RegistryFlockGuard {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd as _;
        // SAFETY: `self.file` is an open file descriptor locked by `RegistryFlockGuard::acquire`.
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Atomically acquire the host Project registry lock (`<state_dir>/.projects.toml.lock`)
/// and reserve `(owner, slug)` for `inception_id` BEFORE invoking `gh repo create`.
///
/// - Fails if `(owner, slug)` (or `project_id == slug`) is already enrolled in `projects.toml`
///   by a different project/inception, or reserved by a competing `inception_id`.
/// - Succeeds idempotently when retried by the *same* `inception_id` (even after `projects.toml`
///   was already written during an earlier partial attempt).
pub fn reserve_inception_slug_atomic(
    state_dir: &Path,
    inception_id: &str,
    owner: &str,
    slug: &str,
) -> Result<InceptionReservationRecord, String> {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    let _lock = RegistryFlockGuard::acquire(state_dir)?;
    let res_path = inception_reservation_path(state_dir, owner, slug);
    if res_path.exists() {
        let raw = fs::read_to_string(&res_path)
            .map_err(|e| format!("failed to read reservation {}: {e}", res_path.display()))?;
        let existing: InceptionReservationRecord = serde_json::from_str(&raw)
            .map_err(|e| format!("corrupt reservation {}: {e}", res_path.display()))?;
        if existing.inception_id == inception_id {
            return Ok(existing);
        }
        return Err(format!(
            "repository '{owner}/{slug}' is already reserved by concurrent inception '{}'",
            existing.inception_id
        ));
    }

    // No reservation file owned by `inception_id` exists yet: verify `projects.toml` has zero collision.
    check_local_registry_collision(state_dir, owner, slug, Some(inception_id))?;

    let res_dir = res_path
        .parent()
        .ok_or_else(|| "invalid reservation parent directory".to_string())?;
    fs::create_dir_all(res_dir)
        .map_err(|e| format!("failed to create {}: {e}", res_dir.display()))?;
    let _ = fs::set_permissions(res_dir, fs::Permissions::from_mode(0o700));

    let record = InceptionReservationRecord {
        inception_id: inception_id.to_string(),
        owner: owner.to_string(),
        slug: slug.to_string(),
        reserved_at_secs: current_unix_secs(),
        completed: false,
    };
    let payload = serde_json::to_vec_pretty(&record)
        .map_err(|e| format!("failed to serialize reservation: {e}"))?;
    let tmp_path = res_dir.join(format!(
        ".res-{}__{}.tmp.{}",
        owner.to_ascii_lowercase(),
        slug.to_ascii_lowercase(),
        std::process::id()
    ));
    let mut f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| format!("failed to create {}: {e}", tmp_path.display()))?;
    f.write_all(&payload)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("failed to write {}: {e}", tmp_path.display()))?;
    drop(f);
    fs::rename(&tmp_path, &res_path)
        .map_err(|e| format!("failed to commit reservation {}: {e}", res_path.display()))?;

    Ok(record)
}

/// Atomically upsert a newly provisioned greenfield [`tsf_policy::config::ProjectEntry`] into
/// `<state_dir>/projects.toml` under the exclusive `.projects.toml.lock` `flock`.
pub fn upsert_inception_project_atomic(
    state_dir: &Path,
    inception_id: &str,
    owner: InceptionOwner,
    slug: &str,
) -> Result<PathBuf, String> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let _lock = RegistryFlockGuard::acquire(state_dir)?;
    let res_path = inception_reservation_path(state_dir, owner.as_str(), slug);
    if res_path.exists() {
        let raw = fs::read_to_string(&res_path)
            .map_err(|e| format!("failed to read reservation {}: {e}", res_path.display()))?;
        let existing: InceptionReservationRecord = serde_json::from_str(&raw)
            .map_err(|e| format!("corrupt reservation {}: {e}", res_path.display()))?;
        if existing.inception_id != inception_id {
            return Err(format!(
                "reservation ownership mismatch for '{}/{slug}': owned by '{}', not '{inception_id}'",
                owner.as_str(),
                existing.inception_id
            ));
        }
    }

    let projects_path = state_dir.join("projects.toml");
    let mut cfg = if projects_path.exists() {
        let raw = fs::read_to_string(&projects_path)
            .map_err(|e| format!("failed to read {}: {e}", projects_path.display()))?;
        ProjectsConfig::from_toml_str(&raw)
            .map_err(|e| format!("invalid {}: {e}", projects_path.display()))?
    } else {
        ProjectsConfig {
            version: 1,
            projects: Vec::new(),
        }
    };

    let entry = tsf_policy::inception::build_inception_project_entry(owner, slug);
    cfg.upsert_project(entry)
        .map_err(|e| format!("projects.toml validation failed for '{slug}': {e}"))?;
    let rendered = cfg
        .to_toml_string()
        .map_err(|e| format!("projects.toml serialization failed: {e}"))?;

    let tmp_path = state_dir.join(format!(
        ".projects.toml.tmp.{}.{}",
        std::process::id(),
        inception_id
    ));
    let mut f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| format!("failed to open {}: {e}", tmp_path.display()))?;
    f.write_all(rendered.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("failed to write {}: {e}", tmp_path.display()))?;
    drop(f);
    fs::rename(&tmp_path, &projects_path)
        .map_err(|e| format!("failed to rename {}: {e}", projects_path.display()))?;

    Ok(projects_path)
}

/// Mark an `(owner, slug)` reservation record `completed = true` after Issue `#1` succeeds.
pub fn mark_inception_reservation_completed(
    state_dir: &Path,
    inception_id: &str,
    owner: &str,
    slug: &str,
) -> Result<(), String> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let _lock = RegistryFlockGuard::acquire(state_dir)?;
    let res_path = inception_reservation_path(state_dir, owner, slug);
    if !res_path.exists() {
        return Ok(());
    }
    let raw = fs::read_to_string(&res_path)
        .map_err(|e| format!("failed to read reservation {}: {e}", res_path.display()))?;
    let mut record: InceptionReservationRecord = serde_json::from_str(&raw)
        .map_err(|e| format!("corrupt reservation {}: {e}", res_path.display()))?;
    if record.inception_id != inception_id {
        return Ok(());
    }
    record.completed = true;
    let payload = serde_json::to_vec_pretty(&record)
        .map_err(|e| format!("failed to serialize reservation: {e}"))?;
    let mut f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&res_path)
        .map_err(|e| format!("failed to update {}: {e}", res_path.display()))?;
    f.write_all(&payload)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("failed to flush {}: {e}", res_path.display()))?;
    Ok(())
}
