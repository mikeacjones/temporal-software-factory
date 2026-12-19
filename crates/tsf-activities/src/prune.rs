//! `MaintenanceActivities::prune_caches_and_archives` executor (`sched/_factory/prune-caches`, `#33`).

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use temporalio_sdk::activities::ActivityError;
use temporalio_sdk::error::ApplicationFailure;
use tsf_adapters::github::HumanSurface;
use tsf_adapters::host_checks::GIB_BYTES;
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::prune::{
    DEFAULT_RUN_ARCHIVE_CEILING_BYTES, DEFAULT_RUNNER_CACHE_CEILING_BYTES, HostRunnerCacheBackend,
    PruneCachesConfig, RunnerCacheBackend, prune_caches_and_archives,
};
use tsf_adapters::time::current_unix_ms;
use tsf_policy::config::HostConfig;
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
    github: Option<Arc<dyn HumanSurface>>,
    git_remote_base_url: Option<String>,
    default_runner_cache_ceiling_bytes: Option<u64>,
    default_run_archive_ceiling_bytes: Option<u64>,
}

impl LiveCacheArchivePruneExecutor {
    pub fn new(
        state_dir: PathBuf,
        ledger: Arc<Mutex<RunsLedger>>,
        cache_backend: Arc<dyn RunnerCacheBackend>,
        github: Option<Arc<dyn HumanSurface>>,
    ) -> Self {
        Self {
            state_dir,
            ledger,
            cache_backend,
            github,
            git_remote_base_url: None,
            default_runner_cache_ceiling_bytes: None,
            default_run_archive_ceiling_bytes: None,
        }
    }

    pub fn for_host(
        state_dir: PathBuf,
        cache_dir: PathBuf,
        ledger: Arc<Mutex<RunsLedger>>,
        github: Option<Arc<dyn HumanSurface>>,
    ) -> Self {
        Self::new(
            state_dir,
            ledger,
            Arc::new(HostRunnerCacheBackend::new(&cache_dir)),
            github,
        )
    }

    pub fn with_default_ceilings(
        mut self,
        runner_cache_ceiling_bytes: u64,
        run_archive_ceiling_bytes: u64,
    ) -> Self {
        self.default_runner_cache_ceiling_bytes = Some(runner_cache_ceiling_bytes);
        self.default_run_archive_ceiling_bytes = Some(run_archive_ceiling_bytes);
        self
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
            let now_ms = input.now_ms.unwrap_or_else(current_unix_ms);
            let host_ceilings = std::fs::read_to_string(state_dir.join("host.toml"))
                .ok()
                .and_then(|raw| HostConfig::from_toml_str(&raw).ok())
                .map(|hc| {
                    (
                        u64::from(hc.capacity.runner_cache_ceiling_gib).saturating_mul(GIB_BYTES),
                        u64::from(hc.capacity.run_archive_ceiling_gib).saturating_mul(GIB_BYTES),
                    )
                });
            let cfg = PruneCachesConfig {
                state_dir,
                now_ms,
                runner_cache_ceiling_bytes: input
                    .runner_cache_ceiling_bytes
                    .or(self.default_runner_cache_ceiling_bytes)
                    .or_else(|| host_ceilings.map(|(c, _)| c))
                    .unwrap_or(DEFAULT_RUNNER_CACHE_CEILING_BYTES),
                run_archive_ceiling_bytes: input
                    .run_archive_ceiling_bytes
                    .or(self.default_run_archive_ceiling_bytes)
                    .or_else(|| host_ceilings.map(|(_, a)| a))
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
                compacted_session_deltas: report.compacted_session_deltas,
                pruned_closed_sessions: report.pruned_closed_sessions,
                pruned_unreferenced_proposals: report.pruned_unreferenced_proposals,
                pruned_expired_approvals: report.pruned_expired_approvals,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tsf_adapters::ledger_sessions::{
        ClaimApprovalParams, ClaimedApproval, CreateProposalAndApprovalParams, CreateSessionParams,
    };
    use tsf_adapters::prune::{DAY_MS, FilesystemRunnerCacheBackend};
    use tsf_policy::console_contracts::{
        ApprovalDecision, ApprovalDecisionRequest, CallerAuthority, ProposalKind, ProposalOrigin,
        RequiredAuthority, SessionEventKind, SessionExecutionMode, SessionProfile,
    };

    #[tokio::test]
    async fn live_prune_executor_runs_interactive_session_retention_and_preserves_365d_approvals() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let cache_dir = tmp.path().join("cache");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();

        let ledger = Arc::new(Mutex::new(
            RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
        ));
        let now_ms = 1_850_000_000_000_i64;

        // 1. Closed session 20d old: should have assistant.delta compacted (14d), session retained (< 30d).
        let (s20_id, s35_id, apr35_id, apr400_id) = {
            let guard = ledger.lock().unwrap();
            let t20 = now_ms - 20 * DAY_MS;
            let (s20, _) = guard
                .create_interactive_session(&CreateSessionParams {
                    profile: SessionProfile::ProjectAssist,
                    project_id: Some("demo".into()),
                    repo: None,
                    workitem_id: None,
                    pinned_sha: None,
                    harness: Some("agy".into()),
                    adapter_mode: "app_server".into(),
                    execution_mode: SessionExecutionMode::DisposableRunner,
                    title: "20d closed".into(),
                    created_by_device: "dev_local_uds".into(),
                    caller_authority: CallerAuthority::LocalMacUds,
                    idempotency_key: None,
                    now_ms: t20,
                })
                .unwrap();
            guard
                .append_session_event(
                    &s20.session_id,
                    None,
                    SessionEventKind::AssistantDelta,
                    &json!({ "delta": "streaming chunk" }),
                    t20 + 10,
                )
                .unwrap();
            guard
                .close_interactive_session(&s20.session_id, "dev_local_uds", 1, "done", t20 + 20)
                .unwrap();

            // 2. Closed session 35d old with executed approval: session pruned (> 30d), approval kept (< 365d).
            let t35 = now_ms - 35 * DAY_MS;
            let (s35, _) = guard
                .create_interactive_session(&CreateSessionParams {
                    profile: SessionProfile::ProjectAssist,
                    project_id: Some("demo".into()),
                    repo: None,
                    workitem_id: None,
                    pinned_sha: None,
                    harness: Some("agy".into()),
                    adapter_mode: "app_server".into(),
                    execution_mode: SessionExecutionMode::DisposableRunner,
                    title: "35d closed".into(),
                    created_by_device: "dev_local_uds".into(),
                    caller_authority: CallerAuthority::LocalMacUds,
                    idempotency_key: None,
                    now_ms: t35,
                })
                .unwrap();
            let (_, apr35) = guard
                .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                    session_id: s35.session_id.clone(),
                    turn_id: None,
                    origin: ProposalOrigin::DeterministicWizard,
                    proposal_kind: ProposalKind::ConfigChange,
                    operation: "projects.settings.patch".into(),
                    target: "project:demo".into(),
                    base_sha: None,
                    diff_text: None,
                    canonical_payload: r#"{"project_id":"demo"}"#.into(),
                    validation_evidence_sha256: None,
                    registry_revision: Some("sha256:abc".into()),
                    policy_revision: None,
                    summary: "35d approval".into(),
                    authorized_principal: "device:dev_local_uds".into(),
                    required_authority: RequiredAuthority::LocalUds,
                    now_ms: t35 + 10,
                })
                .unwrap();
            let claimed35 = guard
                .claim_approval_for_execution(&ClaimApprovalParams {
                    session_id: s35.session_id.clone(),
                    approval_id: apr35.approval_id.clone(),
                    decision_idemp_key: "idemp-35".into(),
                    caller_device_id: "dev_local_uds".into(),
                    caller_principal: "device:dev_local_uds".into(),
                    caller_authority: CallerAuthority::LocalMacUds,
                    request: ApprovalDecisionRequest {
                        decision: ApprovalDecision::Approve,
                        expected_nonce: apr35.nonce.clone(),
                        expected_diff_sha256: apr35.diff_sha256.clone(),
                        expected_base_sha: None,
                        expected_validation_evidence_sha256: None,
                        expected_registry_revision: Some("sha256:abc".into()),
                        expected_policy_revision: None,
                        writer_revision: 1,
                    },
                    now_ms: t35 + 20,
                })
                .unwrap();
            let ClaimedApproval::Executing { operation_id, .. } = claimed35 else {
                panic!("expected executing");
            };
            guard
                .complete_approval_execution(&apr35.approval_id, &operation_id, true, "ok", t35 + 30)
                .unwrap();
            guard
                .close_interactive_session(&s35.session_id, "dev_local_uds", 1, "done", t35 + 40)
                .unwrap();

            // 3. Closed session 400d old with terminal approval: both session and approval pruned (> 365d).
            let t400 = now_ms - 400 * DAY_MS;
            let (s400, _) = guard
                .create_interactive_session(&CreateSessionParams {
                    profile: SessionProfile::ProjectAssist,
                    project_id: Some("demo".into()),
                    repo: None,
                    workitem_id: None,
                    pinned_sha: None,
                    harness: Some("agy".into()),
                    adapter_mode: "app_server".into(),
                    execution_mode: SessionExecutionMode::DisposableRunner,
                    title: "400d closed".into(),
                    created_by_device: "dev_local_uds".into(),
                    caller_authority: CallerAuthority::LocalMacUds,
                    idempotency_key: None,
                    now_ms: t400,
                })
                .unwrap();
            let (_, apr400) = guard
                .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                    session_id: s400.session_id.clone(),
                    turn_id: None,
                    origin: ProposalOrigin::DeterministicWizard,
                    proposal_kind: ProposalKind::ConfigChange,
                    operation: "projects.settings.patch".into(),
                    target: "project:demo".into(),
                    base_sha: None,
                    diff_text: None,
                    canonical_payload: r#"{"project_id":"demo"}"#.into(),
                    validation_evidence_sha256: None,
                    registry_revision: Some("sha256:old".into()),
                    policy_revision: None,
                    summary: "400d approval".into(),
                    authorized_principal: "device:dev_local_uds".into(),
                    required_authority: RequiredAuthority::LocalUds,
                    now_ms: t400 + 10,
                })
                .unwrap();
            guard
                .close_interactive_session(&s400.session_id, "dev_local_uds", 1, "done", t400 + 20)
                .unwrap();

            (s20.session_id, s35.session_id, apr35.approval_id, apr400.approval_id)
        };

        let executor = LiveCacheArchivePruneExecutor::new(
            state_dir.clone(),
            Arc::clone(&ledger),
            Arc::new(FilesystemRunnerCacheBackend::new(cache_dir)),
            None,
        );
        let out = executor
            .prune(PruneCachesAndArchivesInput {
                state_dir: Some(state_dir.display().to_string()),
                now_ms: Some(now_ms),
                runner_cache_ceiling_bytes: None,
                run_archive_ceiling_bytes: None,
            })
            .await
            .unwrap();

        assert_eq!(out.compacted_session_deltas, 1);
        assert_eq!(out.pruned_closed_sessions, 2);
        assert_eq!(out.pruned_expired_approvals, 1);
        assert_eq!(out.pruned_unreferenced_proposals, 1);

        let guard = ledger.lock().unwrap();
        assert!(guard.get_interactive_session(&s20_id).unwrap().is_some());
        // Verify delta compaction materialized an `assistant.completed` transcript before deleting the delta!
        let s20_events = guard.list_session_events_after(&s20_id, 0, 50).unwrap();
        assert!(
            s20_events.events.iter().any(|e| {
                e.kind == SessionEventKind::AssistantCompleted
                    && e.payload["message_redacted"] == "streaming chunk"
                    && e.payload["compacted_from_deltas"] == true
            }),
            "delta compaction must materialize assistant.completed before deleting deltas: {:?}",
            s20_events.events
        );
        assert!(guard.get_interactive_session(&s35_id).unwrap().is_none());
        assert!(
            guard.get_approval(&apr35_id).unwrap().is_some(),
            "35d approval MUST survive 30d closed-session pruning under 365d retention"
        );
        assert!(
            guard.get_approval(&apr400_id).unwrap().is_none(),
            "400d terminal approval MUST be pruned independently"
        );
    }
}
