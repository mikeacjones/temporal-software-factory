//! Shared Runner activity helpers for bare-mirror syncing, multi-repo working checkout
//! discovery (`primary` + `companion_working`, strictly excluding `public_release`),
//! companion bundle metadata persistence, and fenced `active-runs/<ulid>/lease.json`
//! lifecycle management (deduplicated across `ExecuteCheckRun`, `ExecuteAgentRun`,
//! `PublishImplementEffects`, `PublishCheckEffects`, and `Review`, `#34` AC 3, ADR-0008).

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use std::time::Duration;

use serde_json::{Value, json};
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::error::ApplicationFailure;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tsf_adapters::forgejo_git_host::ForgejoGitHost;
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest, git_commit_exists};
use tsf_adapters::github::{GitHubAppClient, TokenScope};
use tsf_adapters::github_git_host::GitHubGitHost;
use tsf_adapters::github_webhook::DEFAULT_GITHUB_WEB_BASE_URL;
use tsf_adapters::keychain::{FactoryKeychain, SecretStore};
use tsf_adapters::process::{OnSpawnCallback, SpawnedProcessInfo};
use tsf_adapters::reaper::{ActiveRunLease, current_boot_session_uuid, write_active_run_lease};
use tsf_adapters::runner::{
    ContainerExecOutput, EgressGuardStatus, HOST_TOOLCHAINS_MOUNT_ENV_KEY, Runner,
};
use tsf_adapters::time::current_unix_secs;
use tsf_adapters::toolchain_store::{
    HostToolchainStore, ToolchainStoreError, host_linux_runner_arch,
};
use tsf_policy::config::{
    GitHostAdapterKind, HostConfig, ProjectRepoEntry, ProjectsConfig, RepoConfig, RepoRole,
};
use tsf_policy::fault::FaultCode;
use tsf_policy::id::RunId;
use tsf_policy::identity::{GitHostId, PullRequestRef, RepositoryRef};
use tsf_policy::trigger::CheckoutTarget;

/// Filename under `<state_dir>/runs/<run_id>/` storing modified `companion_working` bundle metadata.
pub const COMPANION_BUNDLES_META_FILENAME: &str = "companion-bundles.json";

/// Metadata for one modified `companion_working` git bundle persisted in `runs/<run_id>/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedCompanionBundleMeta {
    pub owner: String,
    pub repo: String,
    pub git_host: Option<String>,
    pub base_branch: String,
    pub base_sha: String,
    pub expected_remote_tip: Option<String>,
    pub bundle_filename: String,
    pub immutable_globs: Vec<String>,
    pub require_pr_screenshots_on_globs: Vec<String>,
}

impl PersistedCompanionBundleMeta {
    fn to_json_value(&self) -> Value {
        json!({
            "owner": self.owner,
            "repo": self.repo,
            "git_host": self.git_host,
            "base_branch": self.base_branch,
            "base_sha": self.base_sha,
            "expected_remote_tip": self.expected_remote_tip,
            "bundle_filename": self.bundle_filename,
            "immutable_globs": self.immutable_globs,
            "require_pr_screenshots_on_globs": self.require_pr_screenshots_on_globs,
        })
    }

    fn from_json_value(v: &Value) -> Option<Self> {
        let str_vec = |key: &str| -> Vec<String> {
            v.get(key)
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        };
        Some(Self {
            owner: v.get("owner")?.as_str()?.to_string(),
            repo: v.get("repo")?.as_str()?.to_string(),
            git_host: v
                .get("git_host")
                .and_then(Value::as_str)
                .map(str::to_string),
            base_branch: v.get("base_branch")?.as_str()?.to_string(),
            base_sha: v.get("base_sha")?.as_str()?.to_string(),
            expected_remote_tip: v
                .get("expected_remote_tip")
                .and_then(Value::as_str)
                .map(str::to_string),
            bundle_filename: v.get("bundle_filename")?.as_str()?.to_string(),
            immutable_globs: str_vec("immutable_globs"),
            require_pr_screenshots_on_globs: str_vec("require_pr_screenshots_on_globs"),
        })
    }
}

/// Canonical provider-qualified key identifying a working repository (case-insensitive on owner/repo).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkingRepoKey {
    pub git_host: String,
    pub owner_lower: String,
    pub repo_lower: String,
}

impl WorkingRepoKey {
    pub fn new(git_host: &GitHostId, owner: &str, repo: &str) -> Self {
        Self {
            git_host: git_host.as_str().to_string(),
            owner_lower: owner.to_ascii_lowercase(),
            repo_lower: repo.to_ascii_lowercase(),
        }
    }
}

/// Allocate deterministic, provably collision-free guest workspace directory names for all
/// `companion_working` repositories in a Project across ALL original and generated names
/// (`P4H` Round-18 P1-3).
///
/// Guarantees:
/// - Reserves `primary_repo` (case-insensitively) first so no companion ever collides with the primary checkout.
/// - Assigns bare `<repo>` names only when uncontested across all working repos.
/// - Disambiguates colliding companions as `{git_host}-{owner}-{repo}` and, if even that collides
///   with an existing repository name (e.g., primary literally named `github-org-lib` alongside
///   companions `github:org/lib` and `github:other/lib`), appends a deterministic 8-hex SHA-256
///   suffix of `{git_host}\0{owner_lower}\0{repo_lower}` (and `-2`, `-3`, ... if ever needed).
/// - Verifies strict case-insensitive uniqueness across primary + every allocated companion path.
pub fn allocate_companion_workspace_dirs(
    all_working_repos: &[ProjectRepoEntry],
    primary_git_host: &GitHostId,
    primary_owner: &str,
    primary_repo: &str,
) -> Result<std::collections::BTreeMap<WorkingRepoKey, String>, String> {
    use std::collections::{BTreeMap, BTreeSet};

    let primary_key = WorkingRepoKey::new(primary_git_host, primary_owner, primary_repo);
    let mut normalized_repos: Vec<(WorkingRepoKey, String, String, String)> = Vec::new();
    let mut seen_keys: BTreeSet<WorkingRepoKey> = BTreeSet::new();
    for entry in all_working_repos {
        let host = entry.effective_git_host_id();
        let (owner, name) = entry
            .effective_owner_and_name()
            .map(|(o, n)| (o.to_string(), n.to_string()))
            .unwrap_or_else(|| (entry.owner.clone(), entry.name.clone()));
        let key = WorkingRepoKey::new(&host, &owner, &name);
        if seen_keys.insert(key.clone()) {
            normalized_repos.push((key, host.as_str().to_string(), owner, name));
        }
    }
    if !seen_keys.contains(&primary_key) {
        normalized_repos.push((
            primary_key.clone(),
            primary_git_host.as_str().to_string(),
            primary_owner.to_string(),
            primary_repo.to_string(),
        ));
    }

    let mut bare_name_counts: BTreeMap<String, usize> = BTreeMap::new();
    for (_, _, _, name) in &normalized_repos {
        *bare_name_counts
            .entry(name.to_ascii_lowercase())
            .or_insert(0) += 1;
    }

    let mut used_lower: BTreeSet<String> = BTreeSet::new();
    used_lower.insert(primary_repo.to_ascii_lowercase());

    let mut companions: Vec<(WorkingRepoKey, String, String, String)> = normalized_repos
        .into_iter()
        .filter(|(k, _, _, _)| *k != primary_key)
        .collect();
    companions.sort_by(|a, b| a.0.cmp(&b.0));

    let mut allocated: BTreeMap<WorkingRepoKey, String> = BTreeMap::new();
    let mut needs_disambiguation: Vec<(WorkingRepoKey, String, String, String)> = Vec::new();

    // Pass 1: Reserve uncontested bare companion names.
    for item in companions {
        let bare_lower = item.3.to_ascii_lowercase();
        if bare_name_counts.get(&bare_lower).copied().unwrap_or(0) == 1
            && !used_lower.contains(&bare_lower)
        {
            used_lower.insert(bare_lower);
            allocated.insert(item.0, item.3);
        } else {
            needs_disambiguation.push(item);
        }
    }

    // Pass 2: Allocate disambiguated names without colliding against primary, bare names, or
    // other generated names.
    for (key, host, owner, name) in needs_disambiguation {
        let base = format!("{host}-{owner}-{name}");
        let chosen = if !used_lower.contains(&base.to_ascii_lowercase()) {
            base
        } else {
            let full_hex = tsf_policy::triage::sha256_hex(
                format!("{host}\0{}\0{}", key.owner_lower, key.repo_lower).as_bytes(),
            );
            let short_hex = &full_hex[..8];
            let mut candidate = format!("{base}-{short_hex}");
            let mut suffix = 2usize;
            while used_lower.contains(&candidate.to_ascii_lowercase()) {
                candidate = format!("{base}-{short_hex}-{suffix}");
                suffix += 1;
            }
            candidate
        };
        used_lower.insert(chosen.to_ascii_lowercase());
        allocated.insert(key, chosen);
    }

    // Postcondition: verify strict case-insensitive uniqueness across primary + all companions.
    let mut verify_set: BTreeSet<String> = BTreeSet::new();
    verify_set.insert(primary_repo.to_ascii_lowercase());
    for (k, dir) in &allocated {
        if dir.trim().is_empty() || !verify_set.insert(dir.to_ascii_lowercase()) {
            return Err(format!(
                "workspace directory allocation collision for {}:{}/{} -> '{}'",
                k.git_host, k.owner_lower, k.repo_lower, dir
            ));
        }
    }

    Ok(allocated)
}

/// Allocate a collision-free guest workspace directory name for a `companion_working` repository
/// across the COMPLETE Project working repository set (`P4H` Round-16/17/18).
pub fn companion_workspace_dir_name(
    all_working_repos: &[ProjectRepoEntry],
    primary_repo: &str,
    comp_git_host: &GitHostId,
    comp_owner: &str,
    comp_repo: &str,
) -> String {
    let primary_entry = all_working_repos.iter().find(|r| {
        r.role == RepoRole::Primary
            && r.effective_owner_and_name()
                .map(|(_, n)| n)
                .unwrap_or(r.name.as_str())
                .eq_ignore_ascii_case(primary_repo)
    });
    let (primary_host, primary_owner) = primary_entry
        .map(|p| {
            let owner = p
                .effective_owner_and_name()
                .map(|(o, _)| o.to_string())
                .unwrap_or_else(|| p.owner.clone());
            (p.effective_git_host_id(), owner)
        })
        .unwrap_or_else(|| (GitHostId::github(), String::new()));

    let mut repos_with_comp = all_working_repos.to_vec();
    let comp_key = WorkingRepoKey::new(comp_git_host, comp_owner, comp_repo);
    if !repos_with_comp.iter().any(|r| {
        let (o, n) = r
            .effective_owner_and_name()
            .map(|(o, n)| (o.to_string(), n.to_string()))
            .unwrap_or_else(|| (r.owner.clone(), r.name.clone()));
        WorkingRepoKey::new(&r.effective_git_host_id(), &o, &n) == comp_key
    }) {
        repos_with_comp.push(ProjectRepoEntry {
            owner: comp_owner.to_string(),
            name: comp_repo.to_string(),
            role: RepoRole::CompanionWorking,
            git_host: Some(comp_git_host.as_str().to_string()),
            repository: None,
        });
    }

    allocate_companion_workspace_dirs(
        &repos_with_comp,
        &primary_host,
        &primary_owner,
        primary_repo,
    )
    .ok()
    .and_then(|mut map| map.remove(&comp_key))
    .unwrap_or_else(|| format!("{}-{comp_owner}-{comp_repo}", comp_git_host.as_str()))
}

/// Allocate a collision-free bundle filename for a `companion_working` repository across the
/// COMPLETE Project working repository set (`P4H` Round-16/17/18).
pub fn companion_bundle_filename(
    all_working_repos: &[ProjectRepoEntry],
    primary_repo: &str,
    comp_git_host: &GitHostId,
    comp_owner: &str,
    comp_repo: &str,
) -> String {
    let dir_name = companion_workspace_dir_name(
        all_working_repos,
        primary_repo,
        comp_git_host,
        comp_owner,
        comp_repo,
    );
    format!("workspace-{dir_name}.bundle")
}

/// Normalize a [`ProjectRepoEntry`] so `owner` and `name` are always populated from
/// `effective_owner_and_name()` even when configured via Phase 4 §2.3 `repository = "<owner>/<repo>"`.
fn normalize_project_repo_entry(mut entry: ProjectRepoEntry) -> ProjectRepoEntry {
    if (entry.owner.trim().is_empty() || entry.name.trim().is_empty())
        && let Some((o, n)) = entry
            .effective_owner_and_name()
            .map(|(o, n)| (o.to_string(), n.to_string()))
    {
        entry.owner = o;
        entry.name = n;
    }
    entry
}

/// Resolve all working repositories (`primary` + `companion_working`, physically excluding
/// `RepoRole::PublicRelease`) for `(project_id, primary_owner, primary_repo)` from `<state_dir>/projects.toml`.
pub fn load_project_working_repos(
    state_dir: &Path,
    project_id: &str,
    primary_owner: &str,
    primary_repo: &str,
) -> Vec<ProjectRepoEntry> {
    let projects_path = state_dir.join("projects.toml");
    if let Ok(raw) = fs::read_to_string(&projects_path)
        && let Ok(cfg) = ProjectsConfig::from_toml_str(&raw)
    {
        let matched = cfg
            .projects
            .iter()
            .find(|p| p.project_id == project_id)
            .or_else(|| {
                cfg.projects.iter().find(|p| {
                    p.repos.iter().any(|r| {
                        r.role != RepoRole::PublicRelease
                            && r.effective_owner_and_name()
                                .map(|(o, n)| {
                                    o.eq_ignore_ascii_case(primary_owner)
                                        && n.eq_ignore_ascii_case(primary_repo)
                                })
                                .unwrap_or_else(|| {
                                    r.owner.eq_ignore_ascii_case(primary_owner)
                                        && r.name.eq_ignore_ascii_case(primary_repo)
                                })
                    })
                })
            });
        if let Some(proj) = matched {
            let working: Vec<ProjectRepoEntry> = proj
                .working_repos()
                .into_iter()
                .cloned()
                .map(normalize_project_repo_entry)
                .collect();
            if !working.is_empty() {
                return working;
            }
        }
    }

    vec![ProjectRepoEntry {
        owner: primary_owner.to_string(),
        name: primary_repo.to_string(),
        role: RepoRole::Primary,
        git_host: None,
        repository: None,
    }]
}

/// Resolve strictly `RepoRole::CompanionWorking` repositories for `(project_id, current_owner, current_repo)`
/// excluding the exact provider-qualified `(current_git_host, current_owner, current_repo)` identity
/// so standalone companion PRs NEVER discover themselves as their own companion, while same-slug
/// companions on a distinct Git host ARE discovered for coordinated primary verification (`P4H` Round-16 P1-3).
pub fn load_companion_working_repos_excluding_host(
    state_dir: &Path,
    project_id: &str,
    current_git_host: &GitHostId,
    current_owner: &str,
    current_repo: &str,
) -> Vec<ProjectRepoEntry> {
    let working = load_project_working_repos(state_dir, project_id, current_owner, current_repo);
    working
        .into_iter()
        .filter(|r| {
            r.role == RepoRole::CompanionWorking
                && !(r.effective_git_host_id() == *current_git_host
                    && r.owner.eq_ignore_ascii_case(current_owner)
                    && r.name.eq_ignore_ascii_case(current_repo))
        })
        .collect()
}

/// Resolve strictly `RepoRole::CompanionWorking` repositories for `(project_id, primary_owner, primary_repo)`.
///
/// Compares complete provider-qualified repository identities (`effective_git_host_id()`, `owner`,
/// `name`) so a same-slug `companion_working` repo on a distinct Git host (e.g. `github:org/app`
/// primary + `forgejo_local:org/app` companion) is NEVER excluded (`P4H` Round-15 P1-5).
pub fn load_companion_working_repos(
    state_dir: &Path,
    project_id: &str,
    primary_owner: &str,
    primary_repo: &str,
) -> Vec<ProjectRepoEntry> {
    let working = load_project_working_repos(state_dir, project_id, primary_owner, primary_repo);
    let primary_host = working
        .iter()
        .find(|r| r.role == RepoRole::Primary)
        .map(|r| r.effective_git_host_id())
        .unwrap_or_else(GitHostId::github);
    load_companion_working_repos_excluding_host(
        state_dir,
        project_id,
        &primary_host,
        primary_owner,
        primary_repo,
    )
}

/// Resolve the configured [`GitHostId`] for `(owner, repo)` from `<state_dir>/projects.toml`
/// (`P4H` P1-1, P1-6). Fails closed (`Err`) if `projects.toml` is corrupt or if `project_id` is
/// omitted and `(owner, repo)` matches multiple distinct enabled Git hosts. Defaults to
/// [`GitHostId::github()`] when `projects.toml` is absent or the repo is not enrolled.
pub fn resolve_repo_git_host_for_slug(
    state_dir: &Path,
    project_id: Option<&str>,
    owner: &str,
    repo: &str,
) -> Result<GitHostId, String> {
    let projects_path = state_dir.join("projects.toml");
    if !projects_path.exists() {
        return Ok(GitHostId::github());
    }
    let raw = fs::read_to_string(&projects_path)
        .map_err(|e| format!("failed to read '{}': {e}", projects_path.display()))?;
    let cfg = ProjectsConfig::from_toml_str(&raw)
        .map_err(|e| format!("invalid projects.toml '{}': {e}", projects_path.display()))?;

    let matches_slug = |entry: &ProjectRepoEntry| -> bool {
        entry
            .effective_owner_and_name()
            .map(|(o, n)| o.eq_ignore_ascii_case(owner) && n.eq_ignore_ascii_case(repo))
            .unwrap_or_else(|| {
                entry.owner.eq_ignore_ascii_case(owner) && entry.name.eq_ignore_ascii_case(repo)
            })
    };

    if let Some(pid) = project_id
        && !pid.trim().is_empty()
        && let Some(proj) = cfg.projects.iter().find(|p| p.project_id == pid)
    {
        let mut proj_hosts: Vec<GitHostId> = Vec::new();
        for entry in &proj.repos {
            if matches_slug(entry) {
                let h = entry.effective_git_host_id();
                if !proj_hosts.contains(&h) {
                    proj_hosts.push(h);
                }
            }
        }
        if proj_hosts.len() > 1 {
            let hosts: Vec<&str> = proj_hosts.iter().map(|h| h.as_str()).collect();
            return Err(format!(
                "ambiguous git_host bindings for {owner}/{repo} in project '{pid}': {}",
                hosts.join(", ")
            ));
        }
        if let Some(h) = proj_hosts.into_iter().next() {
            return Ok(h);
        }
        if let Some(primary) = proj.primary_repo() {
            return Ok(primary.effective_git_host_id());
        }
    }

    let mut matched_hosts: Vec<GitHostId> = Vec::new();
    for proj in &cfg.projects {
        if !proj.enabled {
            continue;
        }
        for entry in &proj.repos {
            if matches_slug(entry) {
                let h = entry.effective_git_host_id();
                if !matched_hosts.contains(&h) {
                    matched_hosts.push(h);
                }
            }
        }
    }
    if matched_hosts.len() > 1 {
        let hosts: Vec<&str> = matched_hosts.iter().map(|h| h.as_str()).collect();
        return Err(format!(
            "ambiguous git_host bindings for {owner}/{repo} in projects.toml: {}",
            hosts.join(", ")
        ));
    }
    Ok(matched_hosts
        .into_iter()
        .next()
        .unwrap_or_else(GitHostId::github))
}

/// Extract an explicit provider [`GitHostId`] and canonical `<owner>/<repo>` slug embedded in any
/// provider-qualified `workitem/v2/...` workflow ID (`workitem/v2/pr/...` OR `workitem/v2/ticket/...`)
/// using [`tsf_policy::identity::WorkItemIdentity::from_workflow_id`] (`P4H` Round-11/14 P1-3).
///
/// Legacy `workitem/<owner>/<repo>/{issue,pr}/<n>` IDs return `None` so same-slug ambiguity
/// continues to fail closed for unqualified legacy identities.
pub fn extract_git_host_and_repo_from_workitem_id(workitem_id: &str) -> Option<(GitHostId, String)> {
    // P2-3 (Round 16): Validate the COMPLETE 6-segment v2 PR shape or 7-segment v2 ticket shape
    // so 5-segment legacy GitHub IDs owned by `"v2"` (`workitem/v2/pr/issue/7` or
    // `workitem/v2/ticket/pr/7`) are never misclassified as explicitly provider-qualified.
    let segs: Vec<&str> = workitem_id.split('/').collect();
    let is_v2_qualified = matches!(
        segs.as_slice(),
        ["workitem", "v2", "pr", _, _, _] | ["workitem", "v2", "ticket", _, _, _, _]
    );
    if !is_v2_qualified {
        return None;
    }
    let identity = tsf_policy::identity::WorkItemIdentity::from_workflow_id(workitem_id).ok()?;
    let repo_ref = identity.repository();
    Some((repo_ref.git_host.clone(), repo_ref.repository.clone()))
}

/// Extract an explicit provider [`GitHostId`] embedded in a provider-qualified `workitem/v2/...`
/// workflow ID (`P4H` Round-11/14 P1-3).
pub fn extract_git_host_from_workitem_id(workitem_id: &str) -> Option<GitHostId> {
    extract_git_host_and_repo_from_workitem_id(workitem_id).map(|(host, _)| host)
}

/// Resolve the owning [`GitHostId`] for `(workitem_id, project_id, owner, repo)`, preferring
/// provider-qualified `workitem/v2/pr/<git_host>/<encoded_repo>/...` identity when the encoded
/// repository matches `(owner, repo)`, and failing closed on same-slug ambiguity (`P4H` P1-3).
pub fn resolve_workitem_repo_git_host_opt(
    state_dir: &Path,
    workitem_id: Option<&str>,
    project_id: Option<&str>,
    owner: &str,
    repo: &str,
) -> Result<GitHostId, String> {
    let target_slug = format!("{owner}/{repo}");
    if let Some(wid) = workitem_id
        && let Some((explicit_host, wid_repo)) = extract_git_host_and_repo_from_workitem_id(wid)
        && wid_repo.eq_ignore_ascii_case(&target_slug)
    {
        return Ok(explicit_host);
    }
    resolve_repo_git_host_for_slug(state_dir, project_id, owner, repo)
}

/// Resolve the owning [`GitHostId`] for `(workitem_id, project_id, owner, repo)`, preferring
/// provider-qualified `workitem/v2/pr/<git_host>/...` identity and failing closed on same-slug
/// ambiguity for legacy workitem IDs (`P4H` Round-11 P1-3).
pub fn resolve_workitem_repo_git_host(
    state_dir: &Path,
    workitem_id: &str,
    project_id: &str,
    owner: &str,
    repo: &str,
) -> Result<GitHostId, String> {
    resolve_workitem_repo_git_host_opt(state_dir, Some(workitem_id), Some(project_id), owner, repo)
}

fn companion_snapshot_path(
    state_dir: &Path,
    scope: &str,
    workitem_id: &str,
    primary_head_sha: &str,
) -> PathBuf {
    let digest = tsf_adapters::crypto::sha256_hex(
        format!("{scope}\0{workitem_id}\0{primary_head_sha}").as_bytes(),
    );
    state_dir
        .join("runs")
        .join("companion-snapshots")
        .join(format!("{scope}-{digest}.json"))
}

/// Atomically persist the exact companion repository head SHAs inspected during a Review or
/// Adversarial context fetch (`P4H` Round-11 P1-1), immune to later bare-mirror refreshes.
pub fn write_reviewed_companion_shas_atomic(
    state_dir: &Path,
    scope: &str,
    workitem_id: &str,
    primary_head_sha: &str,
    companion_shas: &std::collections::BTreeMap<String, String>,
) -> Result<(), std::io::Error> {
    let dest = companion_snapshot_path(state_dir, scope, workitem_id, primary_head_sha);
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let bytes = serde_json::to_vec_pretty(companion_shas)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    atomic_write_0600(&dest, &bytes)
}

/// Read the exact companion repository head SHAs persisted for `(scope, workitem_id, primary_head_sha)`.
pub fn read_reviewed_companion_shas(
    state_dir: &Path,
    scope: &str,
    workitem_id: &str,
    primary_head_sha: &str,
) -> Option<std::collections::BTreeMap<String, String>> {
    let path = companion_snapshot_path(state_dir, scope, workitem_id, primary_head_sha);
    let raw = fs::read(path).ok()?;
    serde_json::from_slice(&raw).ok()
}

/// Discover a non-default delivery branch name in `(owner, repo)`'s bare mirror pointing at `head_sha`.
pub fn find_delivery_branch_at_sha(
    mirrors: &BareMirrorStore,
    owner: &str,
    repo: &str,
    head_sha: &str,
    base_branch: &str,
) -> Option<String> {
    find_delivery_branch_at_sha_for_host(
        mirrors,
        &GitHostId::github(),
        owner,
        repo,
        head_sha,
        base_branch,
    )
}

/// Provider-qualified [`find_delivery_branch_at_sha`] (`P4H` P1-1).
pub fn find_delivery_branch_at_sha_for_host(
    mirrors: &BareMirrorStore,
    git_host: &GitHostId,
    owner: &str,
    repo: &str,
    head_sha: &str,
    base_branch: &str,
) -> Option<String> {
    let mirror_path = mirrors
        .repo_mirror_path_for_host(git_host, owner, repo)
        .ok()?;
    if !mirror_path.exists() {
        return None;
    }
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(&mirror_path)
        .args([
            "for-each-ref",
            "--points-at",
            head_sha,
            "--format=%(refname:short)",
            "refs/heads/",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .find(|b| !b.is_empty() && *b != base_branch && !b.starts_with("_tsf-artifacts/"))
        .map(str::to_string)
}

/// Resolved checkout and base-branch state for a `companion_working` bare mirror.
#[derive(Debug, Clone)]
pub struct CompanionMirrorState {
    pub checkout_sha: String,
    pub base_sha: String,
    pub existing_delivery_tip: Option<String>,
    pub base_branch: String,
    pub repo_cfg: Option<RepoConfig>,
}

/// Resolve [`CompanionMirrorState`] for a `companion_working` bare mirror given an optional
/// `delivery_branch`.
pub fn resolve_companion_mirror_state(
    mirrors: &BareMirrorStore,
    owner: &str,
    repo: &str,
    delivery_branch: Option<&str>,
) -> Result<CompanionMirrorState, String> {
    resolve_companion_mirror_state_for_host(
        mirrors,
        &GitHostId::github(),
        owner,
        repo,
        delivery_branch,
    )
}

/// Provider-qualified [`resolve_companion_mirror_state`] (`P4H` P1-1).
pub fn resolve_companion_mirror_state_for_host(
    mirrors: &BareMirrorStore,
    git_host: &GitHostId,
    owner: &str,
    repo: &str,
    delivery_branch: Option<&str>,
) -> Result<CompanionMirrorState, String> {
    let head_cfg = mirrors
        .read_blob_for_host(git_host, owner, repo, "HEAD", ".tsf.toml")
        .ok()
        .flatten()
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| RepoConfig::from_toml_str(&s).ok());
    let base_branch = head_cfg
        .as_ref()
        .map(|c| c.git.base_branch.clone())
        .unwrap_or_else(|| "main".to_string());

    let base_sha = mirrors
        .resolve_commit_sha_for_host(git_host, owner, repo, &format!("refs/heads/{base_branch}"))
        .or_else(|_| mirrors.resolve_commit_sha_for_host(git_host, owner, repo, &base_branch))
        .or_else(|_| mirrors.resolve_commit_sha_for_host(git_host, owner, repo, "HEAD"))
        .map_err(|e| format!("unable to resolve base branch '{base_branch}' for {owner}/{repo}: {e}"))?;

    let existing_tip = delivery_branch.and_then(|br| {
        mirrors
            .resolve_commit_sha_for_host(git_host, owner, repo, &format!("refs/heads/{br}"))
            .or_else(|_| mirrors.resolve_commit_sha_for_host(git_host, owner, repo, br))
            .ok()
    });

    let checkout_sha = existing_tip.clone().unwrap_or_else(|| base_sha.clone());
    let checkout_cfg = mirrors
        .read_blob_for_host(git_host, owner, repo, &checkout_sha, ".tsf.toml")
        .ok()
        .flatten()
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| RepoConfig::from_toml_str(&s).ok())
        .or(head_cfg);

    Ok(CompanionMirrorState {
        checkout_sha,
        base_sha,
        existing_delivery_tip: existing_tip,
        base_branch,
        repo_cfg: checkout_cfg,
    })
}

/// Atomically persist modified `companion_working` `.bundle` files and `companion-bundles.json`
/// inside `<state_dir>/runs/<run_id>/`.
pub fn write_companion_bundles_atomic(
    state_dir: &Path,
    run_id: RunId,
    bundles: &[(PersistedCompanionBundleMeta, Vec<u8>)],
) -> Result<(), std::io::Error> {
    if bundles.is_empty() {
        return Ok(());
    }
    let run_dir = state_dir.join("runs").join(run_id.to_string());
    fs::create_dir_all(&run_dir)?;
    let _ = fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700));

    let mut metas = Vec::with_capacity(bundles.len());
    for (meta, bytes) in bundles {
        let dest = run_dir.join(&meta.bundle_filename);
        atomic_write_0600(&dest, bytes)?;
        metas.push(meta.to_json_value());
    }
    let json_bytes = serde_json::to_vec_pretty(&Value::Array(metas))
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    atomic_write_0600(&run_dir.join(COMPANION_BUNDLES_META_FILENAME), &json_bytes)?;
    Ok(())
}

/// Read persisted `companion-bundles.json` from `<state_dir>/runs/<run_id>/`.
///
/// Returns `Ok(Vec::new())` ONLY when the metadata file does not exist (`ErrorKind::NotFound`).
/// Any I/O error or malformed JSON / invalid entry fails closed (`Err`) so partial publication
/// can never silently drop staged companion changes (`P4H` Round-18 P2-2).
pub fn read_companion_bundles_meta(
    state_dir: &Path,
    run_id: RunId,
) -> Result<Vec<PersistedCompanionBundleMeta>, String> {
    let path = state_dir
        .join("runs")
        .join(run_id.to_string())
        .join(COMPANION_BUNDLES_META_FILENAME);
    let bytes = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(format!(
                "failed to read companion bundle metadata '{}': {e}",
                path.display()
            ));
        }
    };
    let parsed: Value = serde_json::from_slice(&bytes).map_err(|e| {
        format!(
            "malformed JSON in companion bundle metadata '{}': {e}",
            path.display()
        )
    })?;
    let arr = parsed.as_array().ok_or_else(|| {
        format!(
            "companion bundle metadata '{}' must be a JSON array",
            path.display()
        )
    })?;
    let mut metas = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let meta = PersistedCompanionBundleMeta::from_json_value(item).ok_or_else(|| {
            format!(
                "malformed entry #{idx} in companion bundle metadata '{}'",
                path.display()
            )
        })?;
        metas.push(meta);
    }
    Ok(metas)
}

fn atomic_write_0600(dest: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let tmp = dest.with_extension("tmp");
    {
        let mut f = fs::File::create(&tmp)?;
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, dest)?;
    Ok(())
}

/// Mint a short-lived `contents: read` GitHub App installation token for mirror fetch when configured.
pub async fn resolve_git_read_auth(
    github_client: Option<&Arc<GitHubAppClient>>,
    owner: &str,
    repo: &str,
) -> GitAuth {
    let Some(gh) = github_client else {
        return GitAuth::None;
    };
    let scope = TokenScope::for_repo(repo).with_permission("contents", "read");
    match gh
        .installation_token(owner, &scope, current_unix_secs())
        .await
    {
        Ok(tok) => GitAuth::HttpsBearerToken(tok),
        Err(err) => {
            tracing::warn!(
                owner,
                repo,
                error = %err,
                "failed to mint contents:read token for mirror sync; attempting unauthenticated fetch"
            );
            GitAuth::None
        }
    }
}

/// Translate an optional provider-agnostic [`CheckoutTarget`] into provider-resolved fetch
/// refspecs via [`GitHubGitHost::checkout_refspec_for_target`] or
/// [`ForgejoGitHost::checkout_refspec_for_target`], merged with any additional non-vendor refspecs.
pub(crate) fn resolve_checkout_refspecs(
    checkout_target: Option<&CheckoutTarget>,
    extra_refspecs: &[String],
    git_remote_base_url: Option<&str>,
) -> Vec<String> {
    let mut refspecs = Vec::new();
    if let Some(target) = checkout_target {
        let host_id = &target.repository().git_host;
        if *host_id == GitHostId::github() {
            let base_url = git_remote_base_url.unwrap_or(DEFAULT_GITHUB_WEB_BASE_URL);
            if let Ok(source) = GitHubGitHost::checkout_refspec_for_target(base_url, target) {
                refspecs.extend(source.fetch_refspecs);
            }
        } else {
            let derived_base = git_remote_base_url
                .map(str::to_string)
                .or_else(|| {
                    target.repository().web_url.as_deref().and_then(|u| {
                        let suffix = format!("/{}", target.repository().repository);
                        u.trim_end_matches('/')
                            .strip_suffix(&suffix)
                            .map(str::to_string)
                    })
                })
                .unwrap_or_else(|| "https://forgejo.invalid".to_string());
            if let Ok(source) = ForgejoGitHost::checkout_refspec_for_target(&derived_base, target) {
                refspecs.extend(source.fetch_refspecs);
            }
        }
    }
    for spec in extra_refspecs {
        if !refspecs.iter().any(|existing| existing == spec) {
            refspecs.push(spec.clone());
        }
    }
    refspecs
}

/// Resolve a repository's configured non-GitHub `GitHost` clone base URL and scoped HTTP token
/// from `<state_dir>/projects.toml`, `<state_dir>/host.toml`, and `FactoryKeychain::in_dir(state_dir)`.
///
/// Accepts an optional provider-qualified `git_host_hint` (`P4H` P1-2):
/// - If `projects.toml` exists on disk and cannot be read/parsed, fails closed (`Err`) instead of
///   silently falling back to GitHub.
/// - When `git_host_hint` is `Some(host)` and `*host != GitHostId::github()`, verifies the repo is
///   enrolled under `*host` and resolves strictly from `host.toml` for `*host` (eliminating
///   cross-provider slug ambiguity).
pub(crate) fn resolve_non_github_repo_remote_and_auth_for_host(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    git_host_hint: Option<&GitHostId>,
) -> Result<Option<(GitHostId, String, GitAuth)>, String> {
    let projects_path = state_dir.join("projects.toml");
    let projects_cfg = if projects_path.exists() {
        let projects_raw = fs::read_to_string(&projects_path).map_err(|e| {
            format!("failed to read '{}': {e}", projects_path.display())
        })?;
        Some(ProjectsConfig::from_toml_str(&projects_raw).map_err(|e| {
            format!("invalid projects.toml '{}': {e}", projects_path.display())
        })?)
    } else {
        None
    };

    let host_id = if let Some(hint) = git_host_hint {
        if *hint == GitHostId::github() {
            return Ok(None);
        }
        if let Some(cfg) = &projects_cfg {
            let enrolled = cfg.projects.iter().any(|p| {
                p.enabled
                    && p.resolve_repo_for_host(Some(hint), owner, repo)
                        .ok()
                        .flatten()
                        .is_some()
            });
            if !enrolled {
                return Err(format!(
                    "repository {owner}/{repo} on git_host '{hint}' is not enrolled or enabled in projects.toml"
                ));
            }
        }
        hint.clone()
    } else {
        let Some(cfg) = projects_cfg else {
            return Ok(None);
        };
        let mut matched_hosts: Vec<GitHostId> = Vec::new();
        for proj in &cfg.projects {
            if !proj.enabled {
                continue;
            }
            for entry in &proj.repos {
                let slug_matches = entry
                    .effective_owner_and_name()
                    .map(|(o, n)| o.eq_ignore_ascii_case(owner) && n.eq_ignore_ascii_case(repo))
                    .unwrap_or_else(|| {
                        entry.owner.eq_ignore_ascii_case(owner)
                            && entry.name.eq_ignore_ascii_case(repo)
                    });
                if slug_matches {
                    let h = entry.effective_git_host_id();
                    if !matched_hosts.contains(&h) {
                        matched_hosts.push(h);
                    }
                }
            }
        }
        if matched_hosts.is_empty() {
            return Ok(None);
        }
        if matched_hosts.len() > 1 {
            let hosts: Vec<&str> = matched_hosts.iter().map(|h| h.as_str()).collect();
            return Err(format!(
                "ambiguous git_host bindings for {owner}/{repo} in projects.toml: {}",
                hosts.join(", ")
            ));
        }
        let h = matched_hosts.into_iter().next().unwrap();
        if h == GitHostId::github() {
            return Ok(None);
        }
        h
    };

    let host_path = state_dir.join("host.toml");
    let host_raw = fs::read_to_string(&host_path).map_err(|e| {
        format!(
            "failed to read '{}' for non-GitHub git_host '{host_id}': {e}",
            host_path.display()
        )
    })?;
    let host_cfg = HostConfig::from_toml_str(&host_raw).map_err(|e| {
        format!(
            "invalid host.toml '{}' for non-GitHub git_host '{host_id}': {e}",
            host_path.display()
        )
    })?;
    let gh_cfg = host_cfg.git_hosts.get(host_id.as_str()).ok_or_else(|| {
        format!(
            "non-GitHub git_host '{host_id}' is not configured in '{}'",
            host_path.display()
        )
    })?;
    if gh_cfg.adapter != GitHostAdapterKind::Forgejo {
        return Err(format!(
            "unsupported non-GitHub git_host adapter {:?} for '{host_id}'",
            gh_cfg.adapter
        ));
    }
    let base_url = gh_cfg
        .base_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("Forgejo git_host '{host_id}' is missing base_url in host.toml"))?
        .trim_end_matches('/')
        .to_string();

    let kc = FactoryKeychain::in_dir(state_dir);
    let token_acct = gh_cfg
        .credential_account
        .clone()
        .unwrap_or_else(|| format!("forgejo-factory-token-{}", host_id.as_str()));
    let auth = kc
        .read_secret(&token_acct)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes.to_vec()).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(|tok| GitAuth::http_scoped_token(&base_url, "tsf-factory", tok))
        .unwrap_or(GitAuth::None);

    Ok(Some((host_id, base_url, auth)))
}

/// Resolve GitHub PR-head fetch refspecs exclusively through [`GitHubGitHost::checkout_refspec_for_target`].
pub(crate) fn resolve_pr_head_refspecs(
    owner: &str,
    repo: &str,
    pr_number: u64,
    expected_sha: Option<String>,
    git_remote_base_url: Option<&str>,
) -> Vec<String> {
    let target = CheckoutTarget::PullRequestHead {
        pull_request: PullRequestRef {
            repository: RepositoryRef {
                git_host: GitHostId::github(),
                repository: format!("{owner}/{repo}"),
                web_url: None,
            },
            pull_request_id: pr_number.to_string(),
            display_key: format!("#{pr_number}"),
            web_url: None,
        },
        expected_sha,
    };
    resolve_checkout_refspecs(Some(&target), &[], git_remote_base_url)
}

/// Parameters for syncing a repository's host bare mirror before streaming a clean checkout tar.
pub struct MirrorRunSyncParams<'a> {
    pub state_dir: &'a Path,
    pub github_client: Option<&'a Arc<GitHubAppClient>>,
    pub git_remote_base_url: Option<&'a str>,
    pub owner: &'a str,
    pub repo: &'a str,
    pub target_sha: &'a str,
    pub extra_refspecs: &'a [String],
}

/// Sync the host bare mirror for `(owner, repo)` on a blocking thread, returning `Ok(Err(msg))`
/// on git/network mirror failures so Runner activities classify `StartFailed` via `Ok(...)`.
pub async fn sync_bare_mirror_for_run(
    params: MirrorRunSyncParams<'_>,
) -> Result<Result<(), String>, ActivityError> {
    sync_bare_mirror_for_run_with_host(params, None).await
}

/// Provider-qualified variant of [`sync_bare_mirror_for_run`] using provider-namespaced bare
/// mirrors (`mirrors/_hosts/<git_host>/<owner>__<repo>.git` for non-GitHub hosts, `P4H` P1-2).
pub async fn sync_bare_mirror_for_run_with_host(
    params: MirrorRunSyncParams<'_>,
    git_host_hint: Option<&GitHostId>,
) -> Result<Result<(), String>, ActivityError> {
    let mirrors = BareMirrorStore::in_state_dir(params.state_dir);
    let non_github_remote = match resolve_non_github_repo_remote_and_auth_for_host(
        params.state_dir,
        params.owner,
        params.repo,
        git_host_hint,
    ) {
        Ok(v) => v,
        Err(msg) => {
            if params.git_remote_base_url.is_none() {
                return Ok(Err(msg));
            }
            None
        }
    };
    let effective_git_host = non_github_remote
        .as_ref()
        .map(|(h, _, _)| h.clone())
        .or_else(|| git_host_hint.cloned())
        .unwrap_or_else(GitHostId::github);
    let (remote_url, auth) = match (params.git_remote_base_url, non_github_remote) {
        (Some(base), Some((_, _, non_gh_auth))) => {
            let trimmed = base.trim_end_matches('/');
            let is_local = trimmed.starts_with('/')
                || trimmed.starts_with("./")
                || trimmed.starts_with("../")
                || trimmed.starts_with("file://");
            (
                format!("{trimmed}/{}/{}.git", params.owner, params.repo),
                if is_local { GitAuth::None } else { non_gh_auth },
            )
        }
        (Some(base), None) => {
            let trimmed = base.trim_end_matches('/');
            let is_local = trimmed.starts_with('/')
                || trimmed.starts_with("./")
                || trimmed.starts_with("../")
                || trimmed.starts_with("file://");
            let auth = if is_local {
                GitAuth::None
            } else {
                resolve_git_read_auth(params.github_client, params.owner, params.repo).await
            };
            (
                format!("{trimmed}/{}/{}.git", params.owner, params.repo),
                auth,
            )
        }
        (None, Some((_, base_url, non_gh_auth))) => (
            format!("{}/{}/{}.git", base_url.trim_end_matches('/'), params.owner, params.repo),
            non_gh_auth,
        ),
        (None, None) => (
            format!("https://github.com/{}/{}.git", params.owner, params.repo),
            resolve_git_read_auth(params.github_client, params.owner, params.repo).await,
        ),
    };
    let mut refspecs = params.extra_refspecs.to_vec();
    if !params.target_sha.is_empty()
        && params.target_sha != "HEAD"
        && !refspecs.iter().any(|r| r.contains(params.target_sha))
    {
        refspecs.push(params.target_sha.to_string());
    }
    let target_rev = (!params.target_sha.is_empty() && params.target_sha != "HEAD")
        .then(|| params.target_sha.to_string());
    let sync_req = MirrorSyncRequest {
        owner: params.owner.to_string(),
        repo: params.repo.to_string(),
        remote_url,
        auth,
        extra_refspecs: refspecs,
        target_rev,
    };

    let mirror_path_for_fallback = mirrors
        .repo_mirror_path_for_host(&effective_git_host, params.owner, params.repo)
        .ok();
    let target_sha_owned = params.target_sha.to_string();
    let owner_owned = params.owner.to_string();
    let repo_owned = params.repo.to_string();

    let sync_res = tokio::task::spawn_blocking(move || {
        mirrors.sync_repo_for_host(&effective_git_host, &sync_req)
    })
    .await
    .map_err(|e| {
        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
            "mirror sync task panicked: {e}"
        ))))
    })?;

    match sync_res {
        Ok(_) => Ok(Ok(())),
        Err(err) => {
            if is_full_commit_sha(&target_sha_owned)
                && let Some(ref mirror_dir) = mirror_path_for_fallback
                && git_commit_exists(mirror_dir, &target_sha_owned)
            {
                tracing::warn!(
                    owner = %owner_owned,
                    repo = %repo_owned,
                    target_sha = %target_sha_owned,
                    error = %err,
                    "bare mirror remote fetch failed, proceeding with locally cached immutable commit SHA"
                );
                return Ok(Ok(()));
            }
            Ok(Err(err.to_string()))
        }
    }
}

fn is_full_commit_sha(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// RAII Temporal activity heartbeat guard spawned at `t = 0` on entry to Runner activities
/// (`ExecuteCheckRun`, `ExecuteAdversarialStage1Run`, `ExecuteAgentRun`) so pre-container
/// setup (`agy` quota preflight, bare-mirror git fetch, tar streaming, and cold APFS Tart
/// macOS VM clone/boot) heartbeats continuously and never triggers false `TIMEOUT_TYPE_HEARTBEAT`
/// -> `RunnerFault:RunnerReaped` kills. Automatically aborts the background task on `Drop`.
pub struct ActivityHeartbeatGuard(Option<JoinHandle<()>>);

impl ActivityHeartbeatGuard {
    pub fn spawn(
        ctx_and_drain: Option<&(ActivityContext, Arc<AtomicBool>)>,
        interval: Duration,
        label: &'static str,
    ) -> Self {
        let handle = ctx_and_drain.map(|(ctx, _)| {
            let hb_ctx = ctx.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(interval);
                loop {
                    tick.tick().await;
                    let _ = hb_ctx.record_heartbeat(label).await;
                }
            })
        });
        Self(handle)
    }

    pub fn spawn_with_channel(
        ctx_and_drain: Option<&(ActivityContext, Arc<AtomicBool>)>,
        interval: Duration,
        label: &'static str,
    ) -> (Self, mpsc::UnboundedSender<String>) {
        let (hb_tx, mut hb_rx) = mpsc::unbounded_channel::<String>();
        let handle = ctx_and_drain.map(|(ctx, _)| {
            let hb_ctx = ctx.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(interval);
                loop {
                    tokio::select! {
                        _ = tick.tick() => {
                            let _ = hb_ctx.record_heartbeat(label).await;
                        }
                        msg = hb_rx.recv() => {
                            if let Some(detail) = msg {
                                let _ = hb_ctx.record_heartbeat(detail).await;
                            } else {
                                break;
                            }
                        }
                    }
                }
            })
        });
        (Self(handle), hb_tx)
    }

    pub fn stop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

impl Drop for ActivityHeartbeatGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Create and persist the initial `active-runs/<ulid>/lease.json` BEFORE spawning any host child
/// subprocess, recording `pgid: 0` (NEVER the `tsf worker` daemon's own PID, ADR-0008).
pub fn write_initial_active_run_lease(
    cache_dir: &Path,
    run_id: RunId,
    runner_kind: &str,
    runner_id: &str,
    started_at_ms: i64,
) -> ActiveRunLease {
    let lease = ActiveRunLease {
        run_id,
        pgid: 0,
        boot_session_uuid: current_boot_session_uuid().unwrap_or_default(),
        pbi_start_tvsec: 0,
        runner_kind: runner_kind.to_string(),
        runner_id: runner_id.to_string(),
        created_at_ms: started_at_ms.max(0) as u64,
        owner_workflow_id: None,
        run_kind: None,
    };
    let _ = write_active_run_lease(cache_dir, &lease);
    lease
}

/// Build an [`OnSpawnCallback`] that atomically updates `active-runs/<ulid>/lease.json` with the
/// isolated child process's real `pgid` and `pbi_start_tvsec` (`CommandExt::process_group(0)`).
pub fn make_lease_pgid_updater(
    cache_dir: PathBuf,
    base_lease: ActiveRunLease,
) -> OnSpawnCallback {
    Box::new(move |info: SpawnedProcessInfo| {
        let mut updated = base_lease;
        updated.pgid = info.pgid;
        updated.pbi_start_tvsec = info.pbi_start_tvsec;
        let _ = write_active_run_lease(&cache_dir, &updated);
    })
}

/// When `(owner, repo)` is enrolled as `RepoRole::PublicRelease` in `<state_dir>/projects.toml`,
/// return its paired `(primary_repo, public_owned_paths)` so Runner activities never mount
/// working companions into a `public_release` container and can enforce `public_owned_paths`
/// and `primary`'s `.tsf.toml` clean-room `[[checks]]` (`#45` AC 2 & AC 4).
pub fn resolve_public_release_project_context(
    state_dir: &Path,
    project_id: &str,
    owner: &str,
    repo: &str,
) -> Option<(ProjectRepoEntry, Vec<String>)> {
    let raw = fs::read_to_string(state_dir.join("projects.toml")).ok()?;
    let cfg = ProjectsConfig::from_toml_str(&raw).ok()?;
    let proj = cfg
        .projects
        .iter()
        .find(|p| p.project_id == project_id)
        .or_else(|| {
            cfg.projects.iter().find(|p| {
                p.repos.iter().any(|r| {
                    r.role == RepoRole::PublicRelease
                        && r.owner.eq_ignore_ascii_case(owner)
                        && r.name.eq_ignore_ascii_case(repo)
                })
            })
        })?;
    let is_public = proj.repos.iter().any(|r| {
        r.role == RepoRole::PublicRelease
            && r.owner.eq_ignore_ascii_case(owner)
            && r.name.eq_ignore_ascii_case(repo)
    });
    if !is_public {
        return None;
    }
    let primary = proj.primary_repo()?.clone();
    let owned = proj
        .public_sanitization
        .as_ref()
        .map(|s| s.public_owned_paths.clone())
        .unwrap_or_default();
    Some((primary, owned))
}

/// Error returned by [`ensure_egress_guard`] when Gate-0 Runner egress isolation remains invalid
/// after one automatic reconciliation attempt (`#77`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressGuardPreflightError {
    SoftnetPermissionsInvalid(String),
    Missing(String),
}

/// Gate-0 Runner egress guard check used across `Agent`, `Check`, `Adversarial`, and `Retro`
/// Runs (`#77`).
///
/// When `verify_egress_guard()` reports missing rules (e.g., volatile `DOCKER-USER` iptables
/// rules cleared by an OrbStack VM restart), reconciles once via `runner.reconcile_egress_guard()`
/// and re-verifies before failing Gate 0.
pub async fn ensure_egress_guard(runner: &dyn Runner) -> Result<(), EgressGuardPreflightError> {
    match runner.verify_egress_guard().await {
        Ok(EgressGuardStatus::Verified) => Ok(()),
        Ok(EgressGuardStatus::SoftnetPermissionsInvalid { detail }) => {
            Err(EgressGuardPreflightError::SoftnetPermissionsInvalid(detail))
        }
        Ok(EgressGuardStatus::Missing { missing_rules }) => {
            tracing::warn!(
                missing_rules = %missing_rules.join("; "),
                "Gate-0 egress guard rules missing; attempting automatic reconciliation"
            );
            if let Err(reconcile_err) = runner.reconcile_egress_guard().await {
                return Err(EgressGuardPreflightError::Missing(format!(
                    "DOCKER-USER tsf-egress-guard missing ({}); automatic reconciliation failed: {reconcile_err}",
                    missing_rules.join("; ")
                )));
            }
            match runner.verify_egress_guard().await {
                Ok(EgressGuardStatus::Verified) => Ok(()),
                Ok(EgressGuardStatus::SoftnetPermissionsInvalid { detail }) => {
                    Err(EgressGuardPreflightError::SoftnetPermissionsInvalid(detail))
                }
                Ok(EgressGuardStatus::Missing {
                    missing_rules: still_missing,
                }) => Err(EgressGuardPreflightError::Missing(format!(
                    "DOCKER-USER tsf-egress-guard missing after reconcile: {}",
                    still_missing.join("; ")
                ))),
                Err(err) => Err(EgressGuardPreflightError::Missing(format!(
                    "failed to re-verify Runner egress guard after reconcile: {err}"
                ))),
            }
        }
        Err(err) => Err(EgressGuardPreflightError::Missing(format!(
            "failed to verify Runner egress guard: {err}"
        ))),
    }
}

/// Parameters for executing an isolated shell command inside a disposable [`Runner`] while
/// updating `active-runs/<ulid>/lease.json` PGID and honoring Temporal cancellation / Stage-A
/// `DrainStalled` disambiguation (`ADR-0008`).
pub struct CancellableExecParams<'a> {
    pub runner: &'a Arc<dyn Runner>,
    pub container_name: &'a str,
    pub workdir: Option<&'a str>,
    pub script: &'a str,
    pub cache_dir: &'a Path,
    pub active_lease: &'a ActiveRunLease,
    pub ctx_and_drain: Option<&'a (ActivityContext, Arc<AtomicBool>)>,
}

/// Execute `p.script` via [`Runner::exec_shell_isolated`], racing against `ActivityContext::cancelled()`
/// and disambiguating Stage-A `DrainStalled` expiry from normal superseded-SHA cancellation.
pub async fn exec_cancellable_params(
    p: CancellableExecParams<'_>,
) -> Result<ContainerExecOutput, ActivityError> {
    let on_spawn = make_lease_pgid_updater(p.cache_dir.to_path_buf(), p.active_lease.clone());
    let run_fut = async {
        p.runner
            .exec_shell_isolated(p.container_name, p.workdir, p.script, Some(on_spawn))
            .await
            .map_err(|err| {
                ActivityError::Application(Box::new(
                    ApplicationFailure::builder(format!("runner exec failed: {err}"))
                        .type_name(FaultCode::RunnerReaped.as_str().to_string())
                        .non_retryable(true)
                        .build(),
                ))
            })
    };
    if let Some((ctx, drain_deadline_expired)) = p.ctx_and_drain {
        tokio::select! {
            res = run_fut => res,
            _ = ctx.cancelled() => {
                if drain_deadline_expired.load(Ordering::SeqCst) {
                    Err(ActivityError::Application(Box::new(
                        ApplicationFailure::builder(
                            "DrainStalled: RunnerFault:RunnerReaped after Stage-A drain deadline expired",
                        )
                        .type_name(FaultCode::RunnerReaped.as_str().to_string())
                        .non_retryable(true)
                        .build(),
                    )))
                } else {
                    Err(ActivityError::Cancelled { details: None })
                }
            }
        }
    } else {
        run_fut.await
    }
}

/// Resolve and host-provision any compiler toolchains pinned by `commit_sha` (`.blood-version`,
/// `.zig-version`, `[runner.toolchains]`, or `.github/workflows/ci.yml`), returning the read-only
/// mount + `PATH` env entries for Linux runner containers (ADR-0028, Fix #72).
pub async fn prepare_branch_toolchain_env(
    state_dir: &Path,
    mirror_dir: &Path,
    commit_sha: &str,
    config_toolchains: &std::collections::BTreeMap<String, String>,
) -> Vec<(String, String)> {
    if commit_sha.trim().is_empty() || !mirror_dir.exists() {
        return Vec::new();
    }
    let read_blob = |rel_path: &str| -> Option<String> {
        let out = Command::new("git")
            .arg("--git-dir")
            .arg(mirror_dir)
            .args(["show", &format!("{commit_sha}:{rel_path}")])
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    };

    let blood_file = read_blob(".blood-version");
    let zig_file = read_blob(".zig-version");
    let ci_yaml = read_blob(".github/workflows/ci.yml")
        .or_else(|| read_blob(".github/workflows/ci.yaml"));

    let pins = tsf_policy::toolchain::resolve_repo_toolchain_pins(
        config_toolchains,
        blood_file.as_deref(),
        zig_file.as_deref(),
        ci_yaml.as_deref(),
    );
    if pins.is_empty() {
        return Vec::new();
    }

    let store = HostToolchainStore::in_state_dir(state_dir);
    let arch = host_linux_runner_arch();
    let mut ready_pins = Vec::new();
    for pin in pins {
        match store.ensure_provisioned(pin.kind, &pin.version, arch).await {
            Ok(_) => ready_pins.push(pin),
            Err(ToolchainStoreError::UnsupportedDownload { .. }) => {
                if store
                    .get_installed(pin.kind, &pin.version)
                    .ok()
                    .flatten()
                    .is_some()
                {
                    ready_pins.push(pin);
                }
            }
            Err(err) => {
                tracing::warn!(
                    toolchain = %pin.kind,
                    version = %pin.version,
                    error = %err,
                    "failed to provision pinned toolchain on host; falling back to container image default"
                );
            }
        }
    }

    let Some(path_val) = tsf_policy::toolchain::build_container_path_with_toolchains(&ready_pins)
    else {
        return Vec::new();
    };

    vec![
        (
            HOST_TOOLCHAINS_MOUNT_ENV_KEY.to_string(),
            store.root_dir().to_string_lossy().into_owned(),
        ),
        ("PATH".to_string(), path_val),
    ]
}

#[cfg(test)]
mod round18_tests {
    use super::*;
    use std::collections::BTreeSet;
    use tempfile::TempDir;

    #[test]
    fn allocate_companion_workspace_dirs_prevents_primary_generated_name_collision() {
        // Codex Round-18 P1-3 exact counterexample:
        // Primary: `github:team/github-org-lib` -> bare dir `github-org-lib`
        // Companion 1: `github:org/lib` -> duplicate bare name `lib`, generated `github-org-lib`
        //              MUST NOT collide with primary!
        // Companion 2: `github:other/lib` -> duplicate bare name `lib`, generated `github-other-lib`
        let repos = vec![
            ProjectRepoEntry {
                owner: "team".into(),
                name: "github-org-lib".into(),
                role: RepoRole::Primary,
                git_host: Some("github".into()),
                repository: None,
            },
            ProjectRepoEntry {
                owner: "org".into(),
                name: "lib".into(),
                role: RepoRole::CompanionWorking,
                git_host: Some("github".into()),
                repository: None,
            },
            ProjectRepoEntry {
                owner: "other".into(),
                name: "lib".into(),
                role: RepoRole::CompanionWorking,
                git_host: Some("github".into()),
                repository: None,
            },
        ];

        let dirs = allocate_companion_workspace_dirs(
            &repos,
            &GitHostId::github(),
            "team",
            "github-org-lib",
        )
        .expect("allocation must succeed without collisions");
        assert_eq!(dirs.len(), 2);

        let dir_org_lib = &dirs[&WorkingRepoKey::new(&GitHostId::github(), "org", "lib")];
        let dir_other_lib = &dirs[&WorkingRepoKey::new(&GitHostId::github(), "other", "lib")];
        assert_ne!(
            dir_org_lib.to_ascii_lowercase(),
            "github-org-lib",
            "companion github:org/lib MUST NOT collide with primary dir 'github-org-lib'"
        );
        assert!(
            dir_org_lib.starts_with("github-org-lib-"),
            "expected deterministic hashed disambiguation, got '{dir_org_lib}'"
        );
        assert_eq!(dir_other_lib, "github-other-lib");

        let mut all_dirs: BTreeSet<String> = BTreeSet::new();
        assert!(all_dirs.insert("github-org-lib".to_string()));
        assert!(all_dirs.insert(dir_org_lib.to_ascii_lowercase()));
        assert!(all_dirs.insert(dir_other_lib.to_ascii_lowercase()));

        // Verify companion_workspace_dir_name & companion_bundle_filename agree identically.
        assert_eq!(
            companion_workspace_dir_name(&repos, "github-org-lib", &GitHostId::github(), "org", "lib"),
            *dir_org_lib
        );
        assert_eq!(
            companion_bundle_filename(&repos, "github-org-lib", &GitHostId::github(), "org", "lib"),
            format!("workspace-{dir_org_lib}.bundle")
        );
    }

    #[test]
    fn read_companion_bundles_meta_fails_closed_on_malformed_json() {
        let tmp = TempDir::new().unwrap();
        let run_id = RunId::from_parts(1_700_000_000_999, 18);
        // Absent metadata file is valid for single-repo runs.
        assert!(
            read_companion_bundles_meta(tmp.path(), run_id)
                .unwrap()
                .is_empty()
        );
        let run_dir = tmp.path().join("runs").join(run_id.to_string());
        fs::create_dir_all(&run_dir).unwrap();
        fs::write(run_dir.join(COMPANION_BUNDLES_META_FILENAME), b"{corrupt json").unwrap();
        let err = read_companion_bundles_meta(tmp.path(), run_id)
            .expect_err("corrupt companion-bundles.json must fail closed");
        assert!(err.contains("malformed JSON"), "unexpected err: {err}");

        // Valid JSON array with malformed element also fails closed.
        fs::write(
            run_dir.join(COMPANION_BUNDLES_META_FILENAME),
            br#"[{"owner":"org"}]"#,
        )
        .unwrap();
        let err = read_companion_bundles_meta(tmp.path(), run_id)
            .expect_err("incomplete entry in companion-bundles.json must fail closed");
        assert!(err.contains("malformed entry #0"), "unexpected err: {err}");
    }
}
