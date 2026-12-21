//! Thin `ScheduledTriggerWorkflow` (`sched/_factory/*`, `sched/<project>/*`)
//! allocating a deterministic chronological ULID and launching child `run/<ulid>`
//! so Temporal-fenced ULID orphan invariants hold uniformly (ADR-0003, ADR-0012, Spec §1.2).

use std::time::Duration;

use serde::{Deserialize, Serialize};
use temporalio_macros::{workflow, workflow_methods};
use temporalio_workflow::{ActivityOptions, ChildWorkflowOptions, WorkflowContext, WorkflowResult};
use tsf_policy::capacity::LeasePriority;
use tsf_policy::config::{AutonomyMode, RunnerPool, ScheduledTicketPolicy, UpstreamWatchConfig};
use tsf_policy::fault::{CheckRunConclusion, FaultCode};
use tsf_policy::id::RunId;
use tsf_policy::trigger::BrakePublicationPolicy;

use crate::activities::{
    CiHealthKind, OrchestratorActivities, PersistBrakeOutcomeInput, PruneCachesAndArchivesInput,
    PublishBrakeInput, PublishCheckEffectsInput, ReconcileOrphanResourcesInput,
    RecordBrakePublicationExhaustedInput, ReplayMissedWebhooksInput, RunHotBackupsInput,
};
use crate::run::{RunCheckTaskInput, RunTaskKind, RunWorkflow, RunWorkflowInput};
use crate::workitem::{
    check::{
        P4B_DURABLE_BRAKE_PUBLICATION_PATCH, exhaust_brake_alert_retry_policy,
        publish_brake_retry_policy,
    },
    climb::execute_scheduled_ratchet, explore::execute_scheduled_explore,
    retro::execute_scheduled_retro, scout::execute_scheduled_scout,
    upstream_watch::execute_scheduled_upstream_watch,
};
use crate::{COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, WorkflowTimingConfig};

const fn default_linux_standard() -> RunnerPool {
    RunnerPool::LinuxStandard
}

/// Payload for a scheduled or manually-triggered `Scout` Run (`tsf-sched/<project>/<repo>/<name>`, `#50` AC 2 & AC 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledScoutInput {
    pub owner: String,
    pub repo: String,
    pub prompt_file: String,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub ticket_policy: Option<ScheduledTicketPolicy>,
    #[serde(default)]
    pub manual_trigger: bool,
}

/// Payload for a `1-in-10` watermark or scheduled `Retro` Run (`#50` AC 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledRetroInput {
    pub owner: String,
    pub repo: String,
    pub trigger_label: String,
    #[serde(default)]
    pub prompt_file: Option<String>,
    #[serde(default)]
    pub pool: Option<RunnerPool>,
    #[serde(default)]
    pub is_scheduled_tick: bool,
    #[serde(default)]
    pub manual_trigger: bool,
}

/// Payload for a scheduled or manually-triggered `Ratchet` (`[[climbs]]`) Run (`#51` AC 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledRatchetInput {
    pub owner: String,
    pub repo: String,
    pub climb_name: String,
    #[serde(default)]
    pub prompt_file: Option<String>,
    #[serde(default)]
    pub pool: Option<RunnerPool>,
    #[serde(default)]
    pub manual_trigger: bool,
}

/// Payload for a scheduled or manually-triggered `Explore` Run (`tsf-sched/<project>/<repo>/<name>`, Spec §1.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledExploreInput {
    pub owner: String,
    pub repo: String,
    #[serde(default)]
    pub prompt_file: String,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub ticket_policy: Option<ScheduledTicketPolicy>,
    #[serde(default)]
    pub manual_trigger: bool,
}

const fn default_human_merge() -> AutonomyMode {
    AutonomyMode::HumanMerge
}

/// Payload for a post-merge `base_branch` `Check` Run verifying `base_branch` health under
/// both `human_merge` and `autonomous_squash` (tripping Circuit-Breaker #1 when `autonomous_squash`, Spec §2.1 #2, §2.3, §3.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledPostMergeBaseCheckInput {
    pub owner: String,
    pub repo: String,
    pub base_sha: String,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default = "default_human_merge")]
    pub autonomy_mode: AutonomyMode,
    /// Mirrors host-owned `[projects.ci] publish_base_checks` from `projects.toml` (Spec §2.6).
    /// When `None`, resolved from `projects.toml` on the orchestrator worker (default `false`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publish_base_checks: Option<bool>,
}

/// Payload for a scheduled or manually-triggered `UpstreamWatch` Run (`task = "upstream_watch"`,
/// Spec §2, ADR-0016).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledUpstreamWatchInput {
    pub owner: String,
    pub repo: String,
    pub prompt_file: String,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub ticket_policy: Option<ScheduledTicketPolicy>,
    pub watch: UpstreamWatchConfig,
    #[serde(default)]
    pub manual_trigger: bool,
    #[serde(default)]
    pub force_reassess: bool,
    #[serde(default)]
    pub target_version: Option<String>,
    #[serde(default)]
    pub retry_only: bool,
}

/// Maintenance or project task triggered by a Temporal Schedule (or `1-in-10` `Retro` watermark).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScheduledTaskKind {
    HotBackups(RunHotBackupsInput),
    WebhookReplay(ReplayMissedWebhooksInput),
    ReconcileOrphans(ReconcileOrphanResourcesInput),
    PruneCachesAndArchives(PruneCachesAndArchivesInput),
    Scout(ScheduledScoutInput),
    Explore(ScheduledExploreInput),
    Retro(ScheduledRetroInput),
    Ratchet(ScheduledRatchetInput),
    PostMergeBaseCheck(ScheduledPostMergeBaseCheckInput),
    UpstreamWatch(ScheduledUpstreamWatchInput),
}

/// Input payload configured on Temporal Schedule actions targeting `ScheduledTriggerWorkflow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledTriggerInput {
    pub schedule_name: String,
    pub project_id: String,
    pub task_kind: ScheduledTaskKind,
    #[serde(default)]
    pub timing: WorkflowTimingConfig,
}

/// Result of a scheduled trigger run, surfacing the allocated child `run/<ulid>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledTriggerOutput {
    pub run_id: RunId,
    pub child_workflow_id: String,
    pub succeeded: bool,
    pub detail: Option<String>,
    #[serde(default)]
    pub skipped: bool,
    #[serde(default)]
    pub opened_pr_number: Option<u64>,
    #[serde(default)]
    pub created_issue_numbers: Vec<u64>,
    #[serde(default)]
    pub force_human_merge: bool,
    #[serde(default)]
    pub fault_code: Option<FaultCode>,
}

/// Thin scheduled-trigger workflow that allocates a deterministic ULID and invokes `RunWorkflow`.
#[workflow]
#[derive(Default)]
pub struct ScheduledTriggerWorkflow;

#[allow(clippy::disallowed_types)]
fn deterministic_workflow_time_ms(ctx: &WorkflowContext<ScheduledTriggerWorkflow>) -> u64 {
    ctx.workflow_time()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[workflow_methods]
impl ScheduledTriggerWorkflow {
    #[run]
    pub async fn run(
        ctx: &mut WorkflowContext<Self>,
        input: ScheduledTriggerInput,
    ) -> WorkflowResult<ScheduledTriggerOutput> {
        let now_ms = deterministic_workflow_time_ms(ctx);
        let entropy_hi = u128::from(ctx.random::<u64>());
        let entropy_lo = u128::from(ctx.random::<u64>());
        let random_80 = ((entropy_hi << 16) | (entropy_lo & 0xFFFF)) & ((1u128 << 80) - 1);
        let run_id = RunId::from_parts(now_ms, random_80);
        let child_workflow_id = run_id.workflow_id();

        let (task_kind, coordinator_workflow_id) = match input.task_kind.clone() {
            ScheduledTaskKind::HotBackups(req) => (RunTaskKind::HotBackups(req), None),
            ScheduledTaskKind::WebhookReplay(req) => (RunTaskKind::WebhookReplay(req), None),
            ScheduledTaskKind::ReconcileOrphans(req) => (RunTaskKind::ReconcileOrphans(req), None),
            ScheduledTaskKind::PruneCachesAndArchives(req) => (
                RunTaskKind::PruneCachesAndArchives(req),
                Some(COORDINATOR_WORKFLOW_ID.to_string()),
            ),
            ScheduledTaskKind::Scout(scout) => {
                return execute_scheduled_scout(ctx, run_id, now_ms, &input, scout).await;
            }
            ScheduledTaskKind::Explore(explore) => {
                return execute_scheduled_explore(ctx, run_id, now_ms, &input, explore).await;
            }
            ScheduledTaskKind::Retro(retro) => {
                return execute_scheduled_retro(ctx, run_id, now_ms, &input, retro).await;
            }
            ScheduledTaskKind::Ratchet(ratchet) => {
                return execute_scheduled_ratchet(ctx, run_id, now_ms, &input, ratchet).await;
            }
            ScheduledTaskKind::PostMergeBaseCheck(base_chk) => {
                return execute_post_merge_base_check(ctx, run_id, now_ms, &input, base_chk).await;
            }
            ScheduledTaskKind::UpstreamWatch(watch) => {
                return execute_scheduled_upstream_watch(ctx, run_id, now_ms, &input, watch).await;
            }
        };

        let child_input = RunWorkflowInput {
            run_id,
            workitem_id: None,
            project_id: input.project_id,
            task_kind,
            coordinator_workflow_id,
            timing: input.timing,
        };

        let started = ctx
            .start_child_workflow(
                RunWorkflow::run,
                child_input,
                ChildWorkflowOptions::builder()
                    .workflow_id(child_workflow_id.clone())
                    .task_queue(ORCHESTRATOR_TASK_QUEUE.to_string())
                    .build(),
            )
            .await?;

        let outcome = started.result().await?;

        Ok(ScheduledTriggerOutput {
            run_id,
            child_workflow_id,
            succeeded: outcome.succeeded,
            detail: outcome.runner_output.or(outcome.error_summary),
            skipped: false,
            opened_pr_number: None,
            created_issue_numbers: Vec::new(),
            force_human_merge: false,
            fault_code: None,
        })
    }
}

async fn execute_post_merge_base_check(
    ctx: &mut WorkflowContext<ScheduledTriggerWorkflow>,
    run_id: RunId,
    now_ms: u64,
    trigger_input: &ScheduledTriggerInput,
    base_chk: ScheduledPostMergeBaseCheckInput,
) -> WorkflowResult<ScheduledTriggerOutput> {
    let child_workflow_id = run_id.workflow_id();
    // Canonical maintenance workitem ID recognized by `CapacityAdmissionState`:
    // exempt from the per-Project `max_concurrent_workitems` delivery cap and serialized to
    // at most 1 concurrent `post-merge-base-check` per `project_id` (`#65`).
    let workitem_id = format!(
        "sched/{}/post-merge-base-check/{}",
        trigger_input.project_id,
        &base_chk.base_sha[..base_chk.base_sha.len().min(12)]
    );
    let child_input = RunWorkflowInput {
        run_id,
        workitem_id: Some(workitem_id.clone()),
        project_id: trigger_input.project_id.clone(),
        task_kind: RunTaskKind::Check(RunCheckTaskInput {
            owner: base_chk.owner.clone(),
            repo: base_chk.repo.clone(),
            head_sha: base_chk.base_sha.clone(),
            base_sha: None,
            pr_number: None,
            is_base_check: true,
            pool: base_chk.pool,
            timeout_minutes: None,
            extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
            checkout_target: None,
            priority: LeasePriority::P1,
            max_project_workitems: 2,
            verification_contract: None,
            autonomy_mode: base_chk.autonomy_mode,
            climb_name: None,
            resolved_plan: None,
            check_group_name: None,
        }),
        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.to_string()),
        timing: trigger_input.timing,
    };

    let started = ctx
        .start_child_workflow(
            RunWorkflow::run,
            child_input,
            ChildWorkflowOptions::builder()
                .workflow_id(child_workflow_id.clone())
                .task_queue(ORCHESTRATOR_TASK_QUEUE.to_string())
                .build(),
        )
        .await?;
    let outcome = started.result().await?;

    let check_out = outcome.check_outcome;
    let passed = outcome.succeeded && check_out.as_ref().is_some_and(|c| c.passed);
    let conclusion = if passed {
        CheckRunConclusion::Success
    } else {
        CheckRunConclusion::Failure
    };
    let summary = if passed {
        format!(
            "Post-merge base_branch Check green on `{}`",
            base_chk.base_sha
        )
    } else {
        format!(
            "Post-merge base_branch Check FAILED on `{}`: {}",
            base_chk.base_sha,
            outcome
                .error_summary
                .as_deref()
                .unwrap_or("check step failed")
        )
    };

    let effects = PublishCheckEffectsInput {
        run_id,
        workitem_id,
        project_id: trigger_input.project_id.clone(),
        owner: base_chk.owner,
        repo: base_chk.repo,
        head_sha: base_chk.base_sha,
        base_sha: None,
        pr_number: None,
        issue_number: None,
        epoch_id: 1,
        is_base_check: true,
        publish_github_check: false,
        conclusion,
        title: if passed {
            "Post-merge base_branch Check passed".into()
        } else {
            "Post-merge base_branch Check FAILED".into()
        },
        summary: summary.clone(),
        excerpt: check_out
            .as_ref()
            .map(|c| c.raw_excerpt.clone())
            .unwrap_or_default(),
        check_config_sha: check_out
            .as_ref()
            .map(|c| c.check_config_sha.clone())
            .unwrap_or_default(),
        failing_step: check_out.as_ref().and_then(|c| c.failing_step.clone()),
        failure_sig_hash: None,
        fault_code: (!passed).then_some(FaultCode::BaseBranchBroken),
        ci_health_kind: if passed {
            CiHealthKind::Pass
        } else {
            CiHealthKind::Fail
        },
        step_results: check_out
            .as_ref()
            .map(|c| c.step_results.clone())
            .unwrap_or_default(),
        duration_ms: check_out.as_ref().map(|c| c.duration_ms).unwrap_or(0),
        started_at_ms: check_out
            .as_ref()
            .map(|c| c.started_at_ms)
            .unwrap_or(now_ms as i64),
        finished_at_ms: check_out
            .as_ref()
            .map(|c| c.finished_at_ms)
            .unwrap_or(now_ms as i64),
        pool: base_chk.pool,
        pinned_status_message: None,
        loud_escalation_message: None,
        add_labels: Vec::new(),
        trigger_global_ops: false,
        verified_companions: Vec::new(),
    };

    let orch_opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(120))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    if !ctx.patched(P4B_DURABLE_BRAKE_PUBLICATION_PATCH) {
        let _ = ctx
            .execute_activity(
                OrchestratorActivities::publish_check_effects,
                effects,
                orch_opts,
            )
            .await;
    } else {
        let persisted = ctx
            .execute_activity(
                OrchestratorActivities::persist_brake_outcome,
                PersistBrakeOutcomeInput {
                    effects: effects.clone(),
                    is_base_comparison: false,
                    repo_role: None,
                    publish_base_checks_override: base_chk.publish_base_checks,
                },
                orch_opts,
            )
            .await?;

        if persisted.policy != BrakePublicationPolicy::LedgerOnly && !persisted.already_published {
            let pub_opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
                .task_queue(ORCHESTRATOR_TASK_QUEUE)
                .retry_policy(publish_brake_retry_policy(trigger_input.timing))
                .build();
            let publish_req = PublishBrakeInput {
                run_id: effects.run_id,
                workitem_id: effects.workitem_id.clone(),
                project_id: effects.project_id.clone(),
                owner: effects.owner.clone(),
                repo: effects.repo.clone(),
                git_host: None,
                head_sha: effects.head_sha.clone(),
                external_id: persisted.external_id.clone(),
                policy: persisted.policy,
                conclusion: effects.conclusion,
                title: effects.title.clone(),
                summary: effects.summary.clone(),
                excerpt: effects.excerpt.clone(),
                is_base_check: true,
                pr_number: None,
                issue_number: None,
                pinned_status_message: None,
                loud_escalation_message: None,
                add_labels: Vec::new(),
                verified_companions: Vec::new(),
            };
            if let Err(err) = ctx
                .execute_activity(OrchestratorActivities::publish_brake, publish_req, pub_opts)
                .await
            {
                let exhaust_opts =
                    ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
                        .task_queue(ORCHESTRATOR_TASK_QUEUE)
                        .retry_policy(exhaust_brake_alert_retry_policy(trigger_input.timing))
                        .build();
                ctx.execute_activity(
                    OrchestratorActivities::record_brake_publication_exhausted,
                    RecordBrakePublicationExhaustedInput {
                        run_id: effects.run_id,
                        workitem_id: effects.workitem_id,
                        project_id: effects.project_id,
                        owner: effects.owner,
                        repo: effects.repo,
                        head_sha: effects.head_sha,
                        external_id: persisted.external_id,
                        policy: persisted.policy,
                        conclusion: effects.conclusion,
                        error_message: err.to_string(),
                    },
                    exhaust_opts,
                )
                .await?;
            }
        }
    }

    Ok(ScheduledTriggerOutput {
        run_id,
        child_workflow_id,
        succeeded: passed,
        detail: Some(summary),
        skipped: false,
        opened_pr_number: None,
        created_issue_numbers: Vec::new(),
        force_human_merge: false,
        fault_code: (!passed).then_some(FaultCode::BaseBranchBroken),
    })
}
