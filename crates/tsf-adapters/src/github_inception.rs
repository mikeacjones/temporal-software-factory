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
    GITHUB_API_VERSION, GitHubAppClient, GitHubError, HumanSurface, TokenScope,
    check_github_response,
};
use crate::mcp_broker::{GuestGitValidation, GuestProposalValidator};
use crate::reaper::InceptionReservationEntry;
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

impl GitHubAppClient {
    pub(crate) async fn probe_repo_exists(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<bool, GitHubError> {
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
    }

    pub(crate) async fn probe_branch_sha_installation_wide(
        &self,
        owner: &str,
        repo: &str,
        branch: &str,
    ) -> Result<Option<String>, GitHubError> {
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
    }

    pub(crate) async fn post_ensure_label(
        &self,
        owner: &str,
        repo: &str,
        name: &str,
        color_hex: &str,
        description: &str,
    ) -> Result<(), GitHubError> {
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
    }

    pub(crate) async fn fetch_repo_issues_all_states(
        &self,
        owner: &str,
        repo: &str,
        per_page: u32,
    ) -> Result<Vec<InceptionIssueSummary>, GitHubError> {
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
    }

    pub(crate) async fn post_seeded_issue(
        &self,
        owner: &str,
        repo: &str,
        title: &str,
        body: &str,
        labels: &[String],
    ) -> Result<InceptionIssueSummary, GitHubError> {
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
    }

    pub(crate) async fn mint_git_write_token_wide_fallback(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<Zeroizing<String>, GitHubError> {
        let now_secs = current_unix_secs();
        self.mint_repo_or_wide_token(owner, repo, "contents", "write", now_secs)
            .await
    }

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
    github: Arc<dyn HumanSurface>,
}

impl LiveInceptionProposalValidator {
    pub fn new(
        owner: InceptionOwner,
        state_dir: PathBuf,
        github: Arc<dyn HumanSurface>,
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

/// Exclusive `.projects.toml.lock` `flock` guard serializing all reads-modify-writes and
/// atomic `0600` updates to `<state_dir>/projects.toml` across CLI and daemon processes.
pub struct RegistryFlockGuard {
    file: fs::File,
}

impl RegistryFlockGuard {
    /// Acquire an exclusive `LOCK_EX` `flock` on `<state_dir>/.projects.toml.lock` (creating
    /// `state_dir` with `0700` permissions if absent).
    pub fn acquire(state_dir: &Path) -> Result<Self, String> {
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

/// Error returned by [`read_projects_registry_raw_and_revision`].
#[derive(Debug)]
pub enum ProjectsRegistryReadError {
    /// `<state_dir>/projects.toml` is a symlink (valid or dangling); refused fail-closed (P2 #4).
    Symlink { path: PathBuf },
    /// Underlying filesystem I/O error.
    Io { path: PathBuf, source: std::io::Error },
}

impl std::fmt::Display for ProjectsRegistryReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Symlink { path } => write!(
                f,
                "refusing to follow or overwrite symlink at '{}'",
                path.display()
            ),
            Self::Io { path, source } => {
                write!(f, "failed to read '{}': {source}", path.display())
            }
        }
    }
}

impl std::error::Error for ProjectsRegistryReadError {}

/// Raw bytes + canonical CAS revision snapshot of `<state_dir>/projects.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectsRegistrySnapshot {
    /// Raw on-disk bytes (`None` ONLY when `symlink_metadata` reported `NotFound`).
    pub bytes: Option<Vec<u8>>,
    /// Canonical `sha256:<64-hex>` CAS revision (`projects_registry_revision(bytes.as_deref())`).
    pub revision: String,
}

/// Canonical fail-closed reader for `<state_dir>/projects.toml` raw bytes + CAS revision (P2 #4).
///
/// Inspects `std::fs::symlink_metadata` FIRST:
/// - `NotFound` -> genuinely absent (`bytes: None`, `revision: projects_registry_revision(None)`).
/// - Any symlink (valid OR dangling!) -> `Err(ProjectsRegistryReadError::Symlink)` so callers
///   NEVER misclassify a dangling symlink as absent and NEVER overwrite it!
/// - Regular file -> reads raw bytes with `O_NOFOLLOW` on Unix so a concurrent symlink swap also
///   fails closed as `Symlink`.
pub fn read_projects_registry_raw_and_revision(
    state_dir: &Path,
) -> Result<ProjectsRegistrySnapshot, ProjectsRegistryReadError> {
    let path = state_dir.join("projects.toml");
    let meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ProjectsRegistrySnapshot {
                bytes: None,
                revision: crate::crypto::projects_registry_revision(None),
            });
        }
        Err(source) => return Err(ProjectsRegistryReadError::Io { path, source }),
    };
    if meta.file_type().is_symlink() {
        return Err(ProjectsRegistryReadError::Symlink { path });
    }
    if !meta.file_type().is_file() {
        return Err(ProjectsRegistryReadError::Io {
            path,
            source: std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "projects.toml is not a regular file",
            ),
        });
    }
    #[cfg(unix)]
    let bytes = {
        use std::io::Read as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|source| {
                if source.raw_os_error() == Some(libc::ELOOP) {
                    ProjectsRegistryReadError::Symlink { path: path.clone() }
                } else {
                    ProjectsRegistryReadError::Io {
                        path: path.clone(),
                        source,
                    }
                }
            })?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)
            .map_err(|source| ProjectsRegistryReadError::Io {
                path: path.clone(),
                source,
            })?;
        buf
    };
    #[cfg(not(unix))]
    let bytes = fs::read(&path).map_err(|source| ProjectsRegistryReadError::Io {
        path: path.clone(),
        source,
    })?;
    let revision = crate::crypto::projects_registry_revision(Some(&bytes));
    Ok(ProjectsRegistrySnapshot {
        bytes: Some(bytes),
        revision,
    })
}

/// Error returned by [`write_projects_toml_rendered_cas_unlocked`].
#[derive(Debug)]
pub enum ProjectsRegistryWriteError {
    /// Target `projects.toml` is a symlink or already existed when `expected_absent == true`
    /// (`link(2)` returned `AlreadyExists`) — fail closed with `409 Conflict` (`registry_conflict`)
    /// without ever overwriting the concurrent file or symlink.
    Conflict(String),
    /// Underlying filesystem I/O error.
    Io(String),
}

impl std::fmt::Display for ProjectsRegistryWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Conflict(msg) | Self::Io(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for ProjectsRegistryWriteError {}

fn reject_symlink_at_projects_path(projects_path: &Path) -> Result<(), ProjectsRegistryWriteError> {
    match fs::symlink_metadata(projects_path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(ProjectsRegistryWriteError::Conflict(
            format!(
                "projects.toml registry_conflict: refusing to overwrite symlink at {}",
                projects_path.display()
            ),
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ProjectsRegistryWriteError::Io(format!(
            "failed to inspect {}: {e}",
            projects_path.display()
        ))),
    }
}

/// Atomically persist pre-validated, pre-serialized `projects.toml` bytes (`0600`) while the caller
/// already holds an active [`RegistryFlockGuard`] on `<state_dir>/.projects.toml.lock`.
///
/// When `expected_absent` is `true` (first enrollment into an absent `projects.toml`), publication
/// uses POSIX atomic no-replace creation (`std::fs::hard_link(&tmp_path, &projects_path)` followed
/// by unlinking `tmp_path`) so any concurrently created regular file or symlink fails atomically
/// with `ErrorKind::AlreadyExists` -> [`ProjectsRegistryWriteError::Conflict`] without EVER
/// overwriting it!
pub fn write_projects_toml_rendered_cas_unlocked(
    state_dir: &Path,
    rendered: &str,
    expected_absent: bool,
    lock: &RegistryFlockGuard,
) -> Result<PathBuf, ProjectsRegistryWriteError> {
    write_projects_toml_rendered_cas_unlocked_with_hook(
        state_dir,
        rendered,
        expected_absent,
        lock,
        || {},
    )
}

fn write_projects_toml_rendered_cas_unlocked_with_hook(
    state_dir: &Path,
    rendered: &str,
    expected_absent: bool,
    _lock: &RegistryFlockGuard,
    before_publish: impl FnOnce(),
) -> Result<PathBuf, ProjectsRegistryWriteError> {
    use std::io::Write as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    fs::create_dir_all(state_dir).map_err(|e| {
        ProjectsRegistryWriteError::Io(format!(
            "failed to create state_dir {}: {e}",
            state_dir.display()
        ))
    })?;
    let _ = fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700));

    let projects_path = state_dir.join("projects.toml");
    // P2 #4: Refuse fail-closed to overwrite any symlink (valid or dangling) at `projects.toml`.
    reject_symlink_at_projects_path(&projects_path)?;

    let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = state_dir.join(format!(".projects.toml.tmp.{}.{seq}", std::process::id()));
    let mut f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| {
            ProjectsRegistryWriteError::Io(format!("failed to open {}: {e}", tmp_path.display()))
        })?;
    f.write_all(rendered.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            ProjectsRegistryWriteError::Io(format!("failed to write {}: {e}", tmp_path.display()))
        })?;
    drop(f);

    before_publish();

    if expected_absent {
        // P2 #6: Atomic POSIX `link(2)` no-replace publication fails atomically with
        // `ErrorKind::AlreadyExists` if ANY regular file or symlink appeared concurrently,
        // NEVER overwriting an existing file or symlink!
        match fs::hard_link(&tmp_path, &projects_path) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp_path);
                Ok(projects_path)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp_path);
                Err(ProjectsRegistryWriteError::Conflict(format!(
                    "projects.toml registry_conflict: concurrent file or symlink appeared at '{}' before first-enrollment publication (AlreadyExists)",
                    projects_path.display()
                )))
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                Err(ProjectsRegistryWriteError::Io(format!(
                    "failed to atomically create {}: {e}",
                    projects_path.display()
                )))
            }
        }
    } else {
        if let Err(err) = reject_symlink_at_projects_path(&projects_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }
        fs::rename(&tmp_path, &projects_path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            ProjectsRegistryWriteError::Io(format!(
                "failed to rename {}: {e}",
                projects_path.display()
            ))
        })?;

        Ok(projects_path)
    }
}

/// Atomically persist pre-validated, pre-serialized `projects.toml` bytes (`0600`) while the caller
/// already holds an active [`RegistryFlockGuard`] on `<state_dir>/.projects.toml.lock`.
pub fn write_projects_toml_rendered_unlocked(
    state_dir: &Path,
    rendered: &str,
    lock: &RegistryFlockGuard,
) -> Result<PathBuf, String> {
    write_projects_toml_rendered_cas_unlocked(state_dir, rendered, false, lock)
        .map_err(|e| e.to_string())
}

/// Atomically validate and persist `<state_dir>/projects.toml` (`0600`) while the caller already
/// holds an active [`RegistryFlockGuard`] on `<state_dir>/.projects.toml.lock`.
pub fn write_projects_toml_unlocked(
    state_dir: &Path,
    cfg: &ProjectsConfig,
    lock: &RegistryFlockGuard,
) -> Result<PathBuf, String> {
    cfg.validate()
        .map_err(|e| format!("projects.toml validation failed: {e}"))?;
    let rendered = cfg
        .to_toml_string()
        .map_err(|e| format!("projects.toml serialization failed: {e}"))?;
    write_projects_toml_rendered_unlocked(state_dir, &rendered, lock)
}

/// Atomically validate and write `<state_dir>/projects.toml` (`0600`) under the exclusive
/// `<state_dir>/.projects.toml.lock` `flock`.
pub fn write_projects_toml_atomic(
    state_dir: &Path,
    cfg: &ProjectsConfig,
) -> Result<PathBuf, String> {
    let lock = RegistryFlockGuard::acquire(state_dir)?;
    write_projects_toml_unlocked(state_dir, cfg, &lock)
}

/// Atomically upsert a newly provisioned greenfield [`tsf_policy::config::ProjectEntry`] into
/// `<state_dir>/projects.toml` under the exclusive `.projects.toml.lock` `flock`.
pub fn upsert_inception_project_atomic(
    state_dir: &Path,
    inception_id: &str,
    owner: InceptionOwner,
    slug: &str,
) -> Result<PathBuf, String> {
    let lock = RegistryFlockGuard::acquire(state_dir)?;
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
    let snap = read_projects_registry_raw_and_revision(state_dir)
        .map_err(|e| e.to_string())?;
    let expected_absent = snap.bytes.is_none();
    let mut cfg = match snap.bytes {
        Some(bytes) => {
            let raw = String::from_utf8(bytes)
                .map_err(|e| format!("invalid UTF-8 in {}: {e}", projects_path.display()))?;
            ProjectsConfig::from_toml_str(&raw)
                .map_err(|e| format!("invalid {}: {e}", projects_path.display()))?
        }
        None => ProjectsConfig {
            version: 1,
            projects: Vec::new(),
        },
    };

    let entry = tsf_policy::inception::build_inception_project_entry(owner, slug);
    cfg.upsert_project(entry)
        .map_err(|e| format!("projects.toml validation failed for '{slug}': {e}"))?;
    cfg.validate()
        .map_err(|e| format!("projects.toml validation failed: {e}"))?;
    let rendered = cfg
        .to_toml_string()
        .map_err(|e| format!("projects.toml serialization failed: {e}"))?;
    write_projects_toml_rendered_cas_unlocked(state_dir, &rendered, expected_absent, &lock)
        .map_err(|e| e.to_string())
}

/// Atomically release an `(owner, slug)` reservation owned by `inception_id`, deleting the
/// local reservation lock file so zero shadow state lingers after enrollment, failure, or reap.
pub fn release_inception_reservation_atomic(
    state_dir: &Path,
    inception_id: &str,
    owner: &str,
    slug: &str,
) -> Result<(), String> {
    let _lock = RegistryFlockGuard::acquire(state_dir)?;
    let res_path = inception_reservation_path(state_dir, owner, slug);
    if !res_path.exists() {
        return Ok(());
    }
    if let Ok(raw) = fs::read_to_string(&res_path)
        && let Ok(record) = serde_json::from_str::<InceptionReservationRecord>(&raw)
        && record.inception_id != inception_id
    {
        return Ok(());
    }
    fs::remove_file(&res_path)
        .map_err(|e| format!("failed to remove reservation {}: {e}", res_path.display()))?;
    Ok(())
}

/// Complete an `(owner, slug)` reservation after `projects.toml` enrollment and Issue `#1` succeed,
/// removing the transient lock file so `projects.toml` remains the single authoritative registry.
pub fn mark_inception_reservation_completed(
    state_dir: &Path,
    inception_id: &str,
    owner: &str,
    slug: &str,
) -> Result<(), String> {
    release_inception_reservation_atomic(state_dir, inception_id, owner, slug)
}

/// Discover all active `<state_dir>/inception-reservations/*.json` records for `OrphanReaper`
/// `DescribeWorkflowExecution("workitem/inception/<id>")`-fenced reconciliation (ADR-0008).
pub fn list_inception_reservations_in_state_dir(
    state_dir: &Path,
) -> Result<Vec<InceptionReservationEntry>, String> {
    let dir = state_dir.join("inception-reservations");
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let rd = fs::read_dir(&dir)
        .map_err(|e| format!("failed to read {}: {e}", dir.display()))?;
    let mut entries = Vec::new();
    for item in rd {
        let item = item.map_err(|e| format!("read_dir entry failed: {e}"))?;
        let path = item.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(record) = serde_json::from_str::<InceptionReservationRecord>(&raw) else {
            continue;
        };
        entries.push(InceptionReservationEntry {
            path,
            inception_id: record.inception_id,
            owner: record.owner,
            slug: record.slug,
            reserved_at_ms: record.reserved_at_secs.saturating_mul(1_000),
        });
    }
    entries.sort_by(|a, b| {
        a.owner
            .cmp(&b.owner)
            .then_with(|| a.slug.cmp(&b.slug))
            .then_with(|| a.inception_id.cmp(&b.inception_id))
    });
    Ok(entries)
}

#[cfg(test)]
mod registry_cas_tests {
    use super::*;

    #[test]
    fn codex_r6_p2_6_first_enrollment_no_replace_fails_atomically_on_concurrent_file_and_symlink() {
        // 1. Concurrent regular file appearing right before publication -> AlreadyExists -> Conflict
        //    WITHOUT overwriting the concurrent file and leaving zero temp files behind!
        let tmp = tempfile::TempDir::new().unwrap();
        let lock = RegistryFlockGuard::acquire(tmp.path()).unwrap();
        let projects_path = tmp.path().join("projects.toml");
        let concurrent_content = "version = 1\n# concurrent external writer\n";

        let err = write_projects_toml_rendered_cas_unlocked_with_hook(
            tmp.path(),
            "version = 1\n# first-enrollment payload\n",
            true,
            &lock,
            || {
                fs::write(&projects_path, concurrent_content).unwrap();
            },
        )
        .expect_err("P2 #6: concurrent regular file before first-enrollment publish MUST fail with Conflict");
        match err {
            ProjectsRegistryWriteError::Conflict(msg) => {
                assert!(
                    msg.contains("registry_conflict") && msg.contains("AlreadyExists"),
                    "unexpected conflict error: {msg}"
                );
            }
            other => panic!("expected ProjectsRegistryWriteError::Conflict, got: {other:?}"),
        }
        assert_eq!(
            fs::read_to_string(&projects_path).unwrap(),
            concurrent_content,
            "P2 #6: concurrent file MUST NOT be overwritten!"
        );
        let leftover_tmps: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".projects.toml.tmp."))
            .collect();
        assert!(
            leftover_tmps.is_empty(),
            "P2 #6: temp staging file must be unlinked on conflict: {leftover_tmps:?}"
        );

        // 2. Concurrent dangling symlink appearing right before publication -> AlreadyExists -> Conflict
        //    WITHOUT overwriting or following the symlink!
        fs::remove_file(&projects_path).unwrap();
        let target = tmp.path().join("nonexistent-target.toml");
        let err_sym = write_projects_toml_rendered_cas_unlocked_with_hook(
            tmp.path(),
            "version = 1\n# first-enrollment payload\n",
            true,
            &lock,
            || {
                std::os::unix::fs::symlink(&target, &projects_path).unwrap();
            },
        )
        .expect_err("P2 #6: concurrent dangling symlink before first-enrollment publish MUST fail with Conflict");
        assert!(
            matches!(err_sym, ProjectsRegistryWriteError::Conflict(_)),
            "expected Conflict on dangling symlink, got: {err_sym:?}"
        );
        assert!(
            fs::symlink_metadata(&projects_path)
                .unwrap()
                .file_type()
                .is_symlink(),
            "P2 #6: concurrent dangling symlink MUST remain intact!"
        );
        assert!(!target.exists(), "P2 #6: symlink target MUST NOT be created!");

        // 3. Clean absent state succeeds atomically via `hard_link` + unlink of temp file!
        fs::remove_file(&projects_path).unwrap();
        let published = write_projects_toml_rendered_cas_unlocked(
            tmp.path(),
            "version = 1\n# clean first enrollment\n",
            true,
            &lock,
        )
        .expect("P2 #6: clean first enrollment when absent must succeed");
        assert_eq!(published, projects_path);
        assert_eq!(
            fs::read_to_string(&projects_path).unwrap(),
            "version = 1\n# clean first enrollment\n"
        );
        let leftover_tmps2: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".projects.toml.tmp."))
            .collect();
        assert!(
            leftover_tmps2.is_empty(),
            "P2 #6: temp staging file must be unlinked after successful hard_link publish"
        );
    }
}
