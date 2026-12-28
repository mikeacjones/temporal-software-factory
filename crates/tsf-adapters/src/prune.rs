//! Daily P4 maintenance pruner (`PruneCachesAndArchives`, `#33`, Spec §1.3, §1.6, ADR-0005, ADR-0007):
//! 1. **Runner package caches** (`<= 40 GiB` ceiling): executed strictly under the
//!    `active_linux_leases == 0` coordinator barrier so unmounted Runner caches can be evicted
//!    oldest-first below ceiling.
//! 2. **Tiered Run archives** (`<state_dir>/runs/<ulid>/`, `<= 10 GiB` ceiling):
//!    - `>= 7d` post-landed: Stage 1 removes heavy `*.bundle`, `*.patch`, and `artifacts/*`
//!      (`runs.archive_pruned_stage = 1`) while retaining `transcript.ndjson.zst`, `check.log.zst`,
//!      `hooks.ndjson`, `proposal.json`, and `manifest.json`.
//!    - `>= 30d` post-landed AND `>= 30d` unlanded: Stage 2 removes the `runs/<ulid>/` directory
//!      (`runs.archive_pruned_stage = 2`) while permanently retaining `runs-ledger.db` SQL/FTS5 rows.
//!    - Size-ceiling backstop (`<= 10 GiB`): evicts oldest Stage-0 heavy files (to Stage 1) and
//!      then oldest remaining archive dirs (to Stage 2) until total bytes `<= ceiling`.
//! 3. **Closed/merged PR `_tsf-artifacts/pr-<m>` branches**: deletes orphan screenshot branches
//!    for closed/merged PRs from GitHub and local `BareMirrorStore`, leaving open PRs untouched.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;

use thiserror::Error;
use tsf_policy::config::{ProjectsConfig, RepoRole};

use crate::git_mirror::BareMirrorStore;
use crate::github::HumanSurface;
use crate::github_rework::parse_artifact_branch_pr_number;
use crate::ledger::{LedgerError, RunArchivePruneCandidate, RunsLedger};
use crate::ledger_sessions::SessionLedgerError;
use crate::runner::RunArchiveManifest;

pub const GIB_BYTES: u64 = 1024 * 1024 * 1024;
pub const DEFAULT_RUNNER_CACHE_CEILING_BYTES: u64 = 40 * GIB_BYTES;
pub const DEFAULT_RUN_ARCHIVE_CEILING_BYTES: u64 = 10 * GIB_BYTES;
pub const DAY_MS: i64 = 24 * 60 * 60 * 1_000;
pub const STAGE1_LANDED_TTL_MS: i64 = 7 * DAY_MS;
pub const STAGE2_ARCHIVE_TTL_MS: i64 = 30 * DAY_MS;
pub const SESSION_DELTA_COMPACT_TTL_MS: i64 = 14 * DAY_MS;
pub const SESSION_CLOSED_PRUNE_TTL_MS: i64 = 30 * DAY_MS;
pub const APPROVAL_AUDIT_RETENTION_TTL_MS: i64 = 365 * DAY_MS;

#[derive(Debug, Error)]
pub enum PruneError {
    #[error("I/O error during cache/archive pruning: {0}")]
    Io(#[from] std::io::Error),

    #[error("RunsLedger error during archive pruning: {0}")]
    Ledger(#[from] LedgerError),

    #[error("interactive session retention error during pruning: {0}")]
    SessionLedger(#[from] SessionLedgerError),

    #[error("cache backend error: {0}")]
    CacheBackend(String),
}

/// One measured Runner package cache directory or Docker cache volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerCacheEntry {
    pub name: String,
    pub size_bytes: u64,
    pub last_modified_ms: i64,
}

/// Object-safe seam for inspecting and evicting Runner package caches under the
/// `active_linux_leases == 0` maintenance barrier.
pub trait RunnerCacheBackend: Send + Sync {
    fn list_caches(&self) -> Result<Vec<RunnerCacheEntry>, PruneError>;
    fn evict_cache(&self, name: &str) -> Result<(), PruneError>;
}

/// Filesystem-backed Runner cache store (`<cache_dir>/runner-caches/<name>`).
#[derive(Debug, Clone)]
pub struct FilesystemRunnerCacheBackend {
    root_dir: PathBuf,
}

impl FilesystemRunnerCacheBackend {
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
        }
    }
}

impl RunnerCacheBackend for FilesystemRunnerCacheBackend {
    fn list_caches(&self) -> Result<Vec<RunnerCacheEntry>, PruneError> {
        if !self.root_dir.exists() {
            return Ok(Vec::new());
        }
        let mut entries = Vec::new();
        for dir_entry in fs::read_dir(&self.root_dir)? {
            let dir_entry = dir_entry?;
            let path = dir_entry.path();
            let name = dir_entry.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let (size_bytes, latest_ms) = measure_path_bytes_and_mtime(&path);
            entries.push(RunnerCacheEntry {
                name,
                size_bytes,
                last_modified_ms: latest_ms,
            });
        }
        entries.sort_by(|a, b| {
            a.last_modified_ms
                .cmp(&b.last_modified_ms)
                .then_with(|| a.name.cmp(&b.name))
        });
        Ok(entries)
    }

    fn evict_cache(&self, name: &str) -> Result<(), PruneError> {
        if name.is_empty() || name.contains('/') || name.contains("..") {
            return Err(PruneError::CacheBackend(format!(
                "unsafe cache entry name '{name}'"
            )));
        }
        let target = self.root_dir.join(name);
        if target.is_dir() {
            fs::remove_dir_all(&target)?;
        } else if target.exists() {
            fs::remove_file(&target)?;
        }
        Ok(())
    }
}

/// Production host Runner cache backend inspecting both `<cache_dir>/runner-caches/*`
/// and OrbStack Docker named cache volumes (`tsf-cache-*`).
#[derive(Debug, Clone)]
pub struct HostRunnerCacheBackend {
    fs_backend: FilesystemRunnerCacheBackend,
    docker_bin: String,
}

impl HostRunnerCacheBackend {
    pub fn new(cache_dir: &Path) -> Self {
        Self {
            fs_backend: FilesystemRunnerCacheBackend::new(cache_dir.join("runner-caches")),
            docker_bin: crate::host_checks::resolve_docker_bin()
                .display()
                .to_string(),
        }
    }

    pub fn with_docker_bin(mut self, docker_bin: impl Into<String>) -> Self {
        self.docker_bin = docker_bin.into();
        self
    }
}

impl RunnerCacheBackend for HostRunnerCacheBackend {
    fn list_caches(&self) -> Result<Vec<RunnerCacheEntry>, PruneError> {
        let mut entries = self.fs_backend.list_caches()?;
        let mut seen: BTreeSet<String> = entries.iter().map(|e| e.name.clone()).collect();

        if let Ok(out) = Command::new(&self.docker_bin)
            .args(["system", "df", "-v", "--format", "{{json .Volumes}}"])
            .output()
            && out.status.success()
            && let Ok(vols) = serde_json::from_slice::<Vec<serde_json::Value>>(&out.stdout)
        {
            for v in vols {
                let Some(name) = v.get("Name").and_then(|n| n.as_str()) else {
                    continue;
                };
                if !name.starts_with("tsf-cache-") || !seen.insert(name.to_string()) {
                    continue;
                }
                let size_bytes = v
                    .get("Size")
                    .and_then(|s| {
                        s.as_u64()
                            .or_else(|| s.as_str().and_then(parse_human_size_bytes))
                    })
                    .unwrap_or(0);
                entries.push(RunnerCacheEntry {
                    name: format!("docker-vol:{name}"),
                    size_bytes,
                    last_modified_ms: 0,
                });
            }
        }

        entries.sort_by(|a, b| {
            a.last_modified_ms
                .cmp(&b.last_modified_ms)
                .then_with(|| a.name.cmp(&b.name))
        });
        Ok(entries)
    }

    fn evict_cache(&self, name: &str) -> Result<(), PruneError> {
        if let Some(vol_name) = name.strip_prefix("docker-vol:") {
            if !vol_name.starts_with("tsf-cache-") {
                return Err(PruneError::CacheBackend(format!(
                    "refusing to delete non-tsf Docker volume '{vol_name}'"
                )));
            }
            let out = Command::new(&self.docker_bin)
                .args(["volume", "rm", "-f", vol_name])
                .output()?;
            if !out.status.success() {
                return Err(PruneError::CacheBackend(format!(
                    "docker volume rm {vol_name} failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )));
            }
            return Ok(());
        }
        self.fs_backend.evict_cache(name)
    }
}

/// Configuration for [`prune_caches_and_archives`].
#[derive(Debug, Clone)]
pub struct PruneCachesConfig {
    pub state_dir: PathBuf,
    pub now_ms: i64,
    pub runner_cache_ceiling_bytes: u64,
    pub run_archive_ceiling_bytes: u64,
    pub git_remote_base_url: Option<String>,
}

/// Summary report returned by [`prune_caches_and_archives`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PruneCachesReport {
    pub runner_cache_bytes_before: u64,
    pub runner_cache_bytes_after: u64,
    pub evicted_runner_caches: Vec<String>,
    pub run_archive_bytes_before: u64,
    pub run_archive_bytes_after: u64,
    pub stage1_pruned_runs: u64,
    pub stage2_pruned_runs: u64,
    pub ceiling_evicted_runs: u64,
    pub deleted_artifact_branches: Vec<String>,
    pub compacted_session_deltas: u64,
    pub pruned_closed_sessions: u64,
    pub pruned_unreferenced_proposals: u64,
    pub pruned_expired_approvals: u64,
}

/// Execute the daily P4 maintenance prune across Runner package caches, tiered Run archives,
/// and closed/merged PR `_tsf-artifacts/pr-<m>` branches.
pub async fn prune_caches_and_archives(
    cfg: &PruneCachesConfig,
    ledger: &Arc<Mutex<RunsLedger>>,
    cache_backend: &dyn RunnerCacheBackend,
    github: Option<&dyn HumanSurface>,
) -> Result<PruneCachesReport, PruneError> {
    let mut report = PruneCachesReport::default();

    // ── 1. Runner package caches (`<= 40 GiB` ceiling) ─────────────────────────
    let caches = cache_backend.list_caches()?;
    let mut current_cache_bytes: u64 = caches.iter().map(|c| c.size_bytes).sum();
    report.runner_cache_bytes_before = current_cache_bytes;
    for cache in caches {
        if current_cache_bytes <= cfg.runner_cache_ceiling_bytes {
            break;
        }
        cache_backend.evict_cache(&cache.name)?;
        current_cache_bytes = current_cache_bytes.saturating_sub(cache.size_bytes);
        report.evicted_runner_caches.push(cache.name);
    }
    report.runner_cache_bytes_after = current_cache_bytes;

    // ── 2. Tiered Run archives (`7d` post-landed / `30d` full + `<= 10 GiB` cap) ─
    let runs_root = cfg.state_dir.join("runs");
    report.run_archive_bytes_before = measure_path_bytes_and_mtime(&runs_root).0;

    let mut candidates = {
        let guard = ledger.lock().expect("poisoned RunsLedger mutex");
        guard.list_runs_for_archive_pruning()?
    };

    // Include any untracked archive directories on disk (e.g., partial/crashed runs) as unlanded.
    let tracked_ulids: BTreeSet<String> = candidates.iter().map(|c| c.run_ulid.clone()).collect();
    if runs_root.is_dir() {
        for entry in fs::read_dir(&runs_root)? {
            let entry = entry?;
            let ulid = entry.file_name().to_string_lossy().to_string();
            if ulid.starts_with('.') || tracked_ulids.contains(&ulid) || !entry.path().is_dir() {
                continue;
            }
            let finished_ms = read_manifest_finished_ms(&entry.path())
                .unwrap_or_else(|| measure_path_bytes_and_mtime(&entry.path()).1);
            candidates.push(RunArchivePruneCandidate {
                run_ulid: ulid,
                landed_at_ms: None,
                started_at_ms: finished_ms,
                finished_at_ms: Some(finished_ms),
                archive_pruned_stage: 0,
            });
        }
    }

    candidates.sort_by_key(|c| {
        (
            c.landed_at_ms
                .or(c.finished_at_ms)
                .unwrap_or(c.started_at_ms),
            c.run_ulid.clone(),
        )
    });

    // Pass 2a: Age-based TTL sweep (`7d` post-landed Stage 1; `30d` landed & unlanded Stage 2).
    let mut stages_by_ulid: BTreeMap<String, i64> = BTreeMap::new();
    for cand in &candidates {
        let run_dir = runs_root.join(&cand.run_ulid);
        let mut new_stage = cand.archive_pruned_stage;

        if let Some(landed_ms) = cand.landed_at_ms {
            let age_ms = cfg.now_ms.saturating_sub(landed_ms);
            if age_ms >= STAGE2_ARCHIVE_TTL_MS {
                remove_run_dir_stage2(&run_dir)?;
                new_stage = 2;
                report.stage2_pruned_runs += 1;
            } else if age_ms >= STAGE1_LANDED_TTL_MS && new_stage < 1 {
                prune_heavy_artifacts_stage1(&run_dir)?;
                new_stage = 1;
                report.stage1_pruned_runs += 1;
            }
        } else {
            let anchor_ms = cand.finished_at_ms.unwrap_or(cand.started_at_ms);
            let age_ms = cfg.now_ms.saturating_sub(anchor_ms);
            if age_ms >= STAGE2_ARCHIVE_TTL_MS {
                remove_run_dir_stage2(&run_dir)?;
                new_stage = 2;
                report.stage2_pruned_runs += 1;
            }
        }

        if new_stage > cand.archive_pruned_stage && tracked_ulids.contains(&cand.run_ulid) {
            let guard = ledger.lock().expect("poisoned RunsLedger mutex");
            guard.set_archive_pruned_stage(&cand.run_ulid, new_stage)?;
        }
        stages_by_ulid.insert(cand.run_ulid.clone(), new_stage);
    }

    // Pass 2b: Size-ceiling backstop (`<= 10 GiB` default).
    let mut current_archive_bytes = measure_path_bytes_and_mtime(&runs_root).0;
    if current_archive_bytes > cfg.run_archive_ceiling_bytes {
        // First evict heavy Stage-1 artifacts oldest-first across remaining Stage-0 archives.
        for cand in &candidates {
            if current_archive_bytes <= cfg.run_archive_ceiling_bytes {
                break;
            }
            let stage = stages_by_ulid
                .get(&cand.run_ulid)
                .copied()
                .unwrap_or(cand.archive_pruned_stage);
            if stage >= 1 {
                continue;
            }
            let run_dir = runs_root.join(&cand.run_ulid);
            if run_dir.exists() {
                prune_heavy_artifacts_stage1(&run_dir)?;
                stages_by_ulid.insert(cand.run_ulid.clone(), 1);
                if tracked_ulids.contains(&cand.run_ulid) {
                    let guard = ledger.lock().expect("poisoned RunsLedger mutex");
                    guard.set_archive_pruned_stage(&cand.run_ulid, 1)?;
                }
                report.stage1_pruned_runs += 1;
                report.ceiling_evicted_runs += 1;
                current_archive_bytes = measure_path_bytes_and_mtime(&runs_root).0;
            }
        }

        // If still over ceiling, evict oldest remaining archive dirs completely (Stage 2).
        for cand in &candidates {
            if current_archive_bytes <= cfg.run_archive_ceiling_bytes {
                break;
            }
            let stage = stages_by_ulid
                .get(&cand.run_ulid)
                .copied()
                .unwrap_or(cand.archive_pruned_stage);
            if stage >= 2 {
                continue;
            }
            let run_dir = runs_root.join(&cand.run_ulid);
            if run_dir.exists() {
                remove_run_dir_stage2(&run_dir)?;
                stages_by_ulid.insert(cand.run_ulid.clone(), 2);
                if tracked_ulids.contains(&cand.run_ulid) {
                    let guard = ledger.lock().expect("poisoned RunsLedger mutex");
                    guard.set_archive_pruned_stage(&cand.run_ulid, 2)?;
                }
                report.stage2_pruned_runs += 1;
                report.ceiling_evicted_runs += 1;
                current_archive_bytes = measure_path_bytes_and_mtime(&runs_root).0;
            }
        }
    }
    report.run_archive_bytes_after = current_archive_bytes;

    // ── 3. Closed/merged PR `_tsf-artifacts/pr-<m>` branches ───────────────────
    if let Some(gh) = github {
        let projects_path = cfg.state_dir.join("projects.toml");
        if projects_path.exists()
            && let Ok(raw) = fs::read_to_string(&projects_path)
            && let Ok(projects) = ProjectsConfig::from_toml_str(&raw)
        {
            let mirrors = BareMirrorStore::in_state_dir(&cfg.state_dir);
            for project in &projects.projects {
                if !project.enabled {
                    continue;
                }
                for repo in &project.repos {
                    if repo.role == RepoRole::PublicRelease {
                        continue;
                    }
                    let mut artifact_branches: BTreeMap<u64, String> = BTreeMap::new();
                    if let Ok(remote_list) =
                        gh.list_artifact_branches(&repo.owner, &repo.name).await
                    {
                        for (pr_num, branch) in remote_list {
                            artifact_branches.insert(pr_num, branch);
                        }
                    }
                    if let Ok(mirror_path) = mirrors.repo_mirror_path(&repo.owner, &repo.name)
                        && mirror_path.exists()
                    {
                        for (pr_num, branch) in list_mirror_artifact_branches(&mirror_path) {
                            artifact_branches.entry(pr_num).or_insert(branch);
                        }
                    }

                    for (pr_num, branch) in artifact_branches {
                        let Ok(pr) = gh.get_pull_request(&repo.owner, &repo.name, pr_num).await
                        else {
                            continue;
                        };
                        if !pr.state.eq_ignore_ascii_case("closed") {
                            continue;
                        }

                        let _ = gh.delete_branch_ref(&repo.owner, &repo.name, &branch).await;

                        if let Some(base_url) = &cfg.git_remote_base_url {
                            let local_remote = PathBuf::from(base_url.trim_end_matches('/'))
                                .join(&repo.owner)
                                .join(format!("{}.git", repo.name));
                            if local_remote.exists() {
                                let _ = Command::new("git")
                                    .arg("--git-dir")
                                    .arg(&local_remote)
                                    .args(["update-ref", "-d", &format!("refs/heads/{branch}")])
                                    .env("GIT_TERMINAL_PROMPT", "0")
                                    .output();
                            }
                        }

                        if let Ok(mirror_path) = mirrors.repo_mirror_path(&repo.owner, &repo.name)
                            && mirror_path.exists()
                        {
                            let _sync_lock =
                                crate::git_mirror::MirrorSyncLockGuard::acquire(&mirror_path).ok();
                            let _ = Command::new("git")
                                .arg("--git-dir")
                                .arg(&mirror_path)
                                .args(["update-ref", "-d", &format!("refs/heads/{branch}")])
                                .env("GIT_TERMINAL_PROMPT", "0")
                                .output();
                        }

                        report
                            .deleted_artifact_branches
                            .push(format!("{}/{}:{branch}", repo.owner, repo.name));
                    }
                }
            }
        }
    }

    // ── 4. Interactive session retention (14d delta compaction, 30d closed sessions, 365d approvals) ─
    {
        let guard = ledger.lock().expect("poisoned RunsLedger mutex");
        let delta_cutoff_ms = cfg.now_ms.saturating_sub(SESSION_DELTA_COMPACT_TTL_MS);
        let session_cutoff_ms = cfg.now_ms.saturating_sub(SESSION_CLOSED_PRUNE_TTL_MS);
        let approval_cutoff_ms = cfg.now_ms.saturating_sub(APPROVAL_AUDIT_RETENTION_TTL_MS);

        report.compacted_session_deltas =
            guard.compact_closed_session_deltas(delta_cutoff_ms)? as u64;
        let session_report = guard.prune_closed_sessions(session_cutoff_ms, approval_cutoff_ms)?;
        report.pruned_closed_sessions = session_report.pruned_sessions as u64;
        report.pruned_unreferenced_proposals = session_report.pruned_unreferenced_proposals as u64;
        report.pruned_expired_approvals = session_report.pruned_expired_approvals as u64;
    }

    Ok(report)
}

fn prune_heavy_artifacts_stage1(run_dir: &Path) -> Result<(), std::io::Error> {
    if !run_dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(run_dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if name == "artifacts" && path.is_dir() {
            fs::remove_dir_all(&path)?;
        } else if (name.ends_with(".bundle") || name.ends_with(".patch")) && path.is_file() {
            fs::remove_file(&path)?;
        }
    }
    Ok(())
}

fn remove_run_dir_stage2(run_dir: &Path) -> Result<(), std::io::Error> {
    if run_dir.is_dir() {
        fs::remove_dir_all(run_dir)?;
    }
    Ok(())
}

fn read_manifest_finished_ms(run_dir: &Path) -> Option<i64> {
    let bytes = fs::read(run_dir.join("manifest.json")).ok()?;
    let manifest = serde_json::from_slice::<RunArchiveManifest>(&bytes).ok()?;
    Some(manifest.finished_at_ms)
}

fn measure_path_bytes_and_mtime(path: &Path) -> (u64, i64) {
    if !path.exists() {
        return (0, 0);
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return (0, 0);
    };
    let mtime_ms = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);

    if meta.is_file() {
        return (meta.len(), mtime_ms);
    }
    if !meta.is_dir() {
        return (0, mtime_ms);
    }

    let mut total_bytes = 0u64;
    let mut latest_ms = mtime_ms;
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            let (child_bytes, child_ms) = measure_path_bytes_and_mtime(&entry.path());
            total_bytes = total_bytes.saturating_add(child_bytes);
            if child_ms > latest_ms {
                latest_ms = child_ms;
            }
        }
    }
    (total_bytes, latest_ms)
}

fn list_mirror_artifact_branches(mirror_path: &Path) -> Vec<(u64, String)> {
    let Ok(out) = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_path)
        .args([
            "for-each-ref",
            "--format=%(refname)",
            "refs/heads/_tsf-artifacts/pr-*",
        ])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(parse_artifact_branch_pr_number)
        .collect()
}

fn parse_human_size_bytes(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    let idx = trimmed
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(trimmed.len());
    let num: f64 = trimmed[..idx].trim().parse().ok()?;
    let unit = trimmed[idx..].trim().to_ascii_uppercase();
    let mult: f64 = match unit.as_str() {
        "" | "B" => 1.0,
        "KB" | "KIB" => 1024.0,
        "MB" | "MIB" => 1024.0 * 1024.0,
        "GB" | "GIB" => 1024.0 * 1024.0 * 1024.0,
        "TB" | "TIB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    Some((num * mult) as u64)
}
