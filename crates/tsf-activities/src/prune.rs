//! `MaintenanceActivities::prune_caches_and_archives` executor (`sched/_factory/prune-caches`, `#33`).

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use temporalio_sdk::activities::ActivityError;
use temporalio_sdk::error::ApplicationFailure;
use tsf_adapters::github_rework::ReworkGitHubSurface;
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::prune::{
    DEFAULT_RUN_ARCHIVE_CEILING_BYTES, DEFAULT_RUNNER_CACHE_CEILING_BYTES, HostRunnerCacheBackend,
    PruneCachesConfig, RunnerCacheBackend, prune_caches_and_archives,
};
use tsf_workflows::activities::{PruneCachesAndArchivesInput, PruneCachesAndArchivesOutput};

/// Injectable execution seam for `MaintenanceActivities::prune_caches_and_archives`.
pub trait CacheArchivePruneExecutor: Send + Sync {
    fn prune<'a>(
        &'a self,
        input: PruneCachesAndArchivesInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PruneCachesAndArchivesOutput, ActivityError>> + Send + 'a>,
    >;
}

/// Production daily P4 cache, archive, and closed-PR `_tsf-artifacts/pr-<m>` pruner.
pub struct LiveCacheArchivePruneExecutor {
    state_dir: PathBuf,
    ledger: Arc<Mutex<RunsLedger>>,
    cache_backend: Arc<dyn RunnerCacheBackend>,
    github: Option<Arc<dyn ReworkGitHubSurface>>,
    git_remote_base_url: Option<String>,
}

impl LiveCacheArchivePruneExecutor {
    pub fn new(
        state_dir: PathBuf,
        ledger: Arc<Mutex<RunsLedger>>,
        cache_backend: Arc<dyn RunnerCacheBackend>,
        github: Option<Arc<dyn ReworkGitHubSurface>>,
    ) -> Self {
        Self {
            state_dir,
            ledger,
            cache_backend,
            github,
            git_remote_base_url: None,
        }
    }

    pub fn for_host(
        state_dir: PathBuf,
        cache_dir: PathBuf,
        ledger: Arc<Mutex<RunsLedger>>,
        github: Option<Arc<dyn ReworkGitHubSurface>>,
    ) -> Self {
        Self::new(
            state_dir,
            ledger,
            Arc::new(HostRunnerCacheBackend::new(&cache_dir)),
            github,
        )
    }

    pub fn with_git_remote_base_url(mut self, url: impl Into<String>) -> Self {
        self.git_remote_base_url = Some(url.into());
        self
    }
}

impl CacheArchivePruneExecutor for LiveCacheArchivePruneExecutor {
    fn prune<'a>(
        &'a self,
        input: PruneCachesAndArchivesInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PruneCachesAndArchivesOutput, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            let state_dir = input
                .state_dir
                .map(PathBuf::from)
                .unwrap_or_else(|| self.state_dir.clone());
            let now_ms = input.now_ms.unwrap_or_else(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis() as i64)
                    .unwrap_or(0)
            });
            let cfg = PruneCachesConfig {
                state_dir,
                now_ms,
                runner_cache_ceiling_bytes: input
                    .runner_cache_ceiling_bytes
                    .unwrap_or(DEFAULT_RUNNER_CACHE_CEILING_BYTES),
                run_archive_ceiling_bytes: input
                    .run_archive_ceiling_bytes
                    .unwrap_or(DEFAULT_RUN_ARCHIVE_CEILING_BYTES),
                git_remote_base_url: self.git_remote_base_url.clone(),
            };

            let report = prune_caches_and_archives(
                &cfg,
                &self.ledger,
                self.cache_backend.as_ref(),
                self.github.as_deref(),
            )
            .await
            .map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "prune_caches_and_archives failed: {e}"
                ))))
            })?;

            Ok(PruneCachesAndArchivesOutput {
                runner_cache_bytes_before: report.runner_cache_bytes_before,
                runner_cache_bytes_after: report.runner_cache_bytes_after,
                evicted_runner_caches: report.evicted_runner_caches,
                run_archive_bytes_before: report.run_archive_bytes_before,
                run_archive_bytes_after: report.run_archive_bytes_after,
                stage1_pruned_runs: report.stage1_pruned_runs,
                stage2_pruned_runs: report.stage2_pruned_runs,
                ceiling_evicted_runs: report.ceiling_evicted_runs,
                deleted_artifact_branches: report.deleted_artifact_branches,
            })
        })
    }
}
