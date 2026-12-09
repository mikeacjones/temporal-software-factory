//! Shared Runner activity helpers for bare-mirror syncing and fenced `active-runs/<ulid>/lease.json`
//! lifecycle management (deduplicated across `ExecuteCheckRun` and `ExecuteAgentRun`, ADR-0008).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use temporalio_sdk::activities::ActivityError;
use temporalio_sdk::error::ApplicationFailure;
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::github::{GitHubAppClient, TokenScope};
use tsf_adapters::process::{OnSpawnCallback, SpawnedProcessInfo};
use tsf_adapters::reaper::{ActiveRunLease, current_boot_session_uuid, write_active_run_lease};
use tsf_adapters::time::current_unix_secs;
use tsf_policy::id::RunId;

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
    let mirrors = BareMirrorStore::in_state_dir(params.state_dir);
    let remote_url = match params.git_remote_base_url {
        Some(base) => format!(
            "{}/{}/{}.git",
            base.trim_end_matches('/'),
            params.owner,
            params.repo
        ),
        None => format!("https://github.com/{}/{}.git", params.owner, params.repo),
    };
    let auth = resolve_git_read_auth(params.github_client, params.owner, params.repo).await;
    let mut refspecs = params.extra_refspecs.to_vec();
    if !refspecs.iter().any(|r| r.contains(params.target_sha)) {
        refspecs.push(params.target_sha.to_string());
    }
    let sync_req = MirrorSyncRequest {
        owner: params.owner.to_string(),
        repo: params.repo.to_string(),
        remote_url,
        auth,
        extra_refspecs: refspecs,
        target_rev: Some(params.target_sha.to_string()),
    };

    let sync_res = tokio::task::spawn_blocking(move || mirrors.sync_repo(&sync_req))
        .await
        .map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "mirror sync task panicked: {e}"
            ))))
        })?;

    Ok(sync_res.map(|_| ()).map_err(|err| err.to_string()))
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
