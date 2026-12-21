//! Pure deterministic CI migration planner contracts, coverage evidence,
//! workflow edit validation, and v2 onboarding dry-run receipts
//! (ADR-0022, Phase 4 Spec §4.1–§4.3).
//!
//! Pure, deterministic, zero I/O, zero `HashMap`/`HashSet`.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::capacity::{CapacityBudget, CapacityGroupBudget};
use crate::config::{CheckGroupConfig, HOST_MAX_TIMEOUT_MINUTES, RepoConfig, RunnerPool};
use crate::execution_plan::{
    DEFAULT_V1_RUNNER_TIMEOUT_MINUTES, PlatformId, PortableRunnerRequirements, RunnerCapability,
    RunnerIsolationProfile, RunnerPlatformDescriptor, RunnerResourceTier, resolve_execution_plan,
};
use crate::identity::{RepositoryRef, VerificationTarget};
use crate::triage::sha256_hex;

/// Provider-normalized pull request activity scope parsed in the adapter layer so `tsf-policy`
/// never hardcodes provider-specific PR event strings (Spec §8 exit criterion #1, Round-25 Standards P2-2).
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
    Default,
)]
#[serde(rename_all = "snake_case")]
pub enum PullRequestActivityScope {
    /// Default / head-update lifecycle only (equivalent to TSF PR Brake triggers).
    #[default]
    HeadUpdatesOnly,
    /// Includes additional activity types (e.g., labels, reviews, draft changes, closing)
    /// that TSF PR Brakes do not trigger on.
    IncludesOtherActivities,
}

impl PullRequestActivityScope {
    const fn is_default(&self) -> bool {
        matches!(self, Self::HeadUpdatesOnly)
    }
}

/// Selector identifying a workflow trigger targeted by [`CiWorkflowEdit::RemoveTrigger`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TriggerSelector {
    PullRequest {
        #[serde(default)]
        branches: BTreeSet<String>,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        branches_ignore: BTreeSet<String>,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        paths: BTreeSet<String>,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        paths_ignore: BTreeSet<String>,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        types: BTreeSet<String>,
        #[serde(default, skip_serializing_if = "PullRequestActivityScope::is_default")]
        activity_scope: PullRequestActivityScope,
    },
    Push {
        #[serde(default)]
        branches: BTreeSet<String>,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        branches_ignore: BTreeSet<String>,
        #[serde(default)]
        tags: BTreeSet<String>,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        tags_ignore: BTreeSet<String>,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        paths: BTreeSet<String>,
        #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
        paths_ignore: BTreeSet<String>,
    },
    WorkflowDispatch,
    Schedule {
        cron: String,
    },
    Other {
        event: String,
    },
}

/// Pinned inventory entry describing one discovered CI workflow file at `base_sha` (Spec §4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WorkflowInventoryEntry {
    pub path: String,
    pub blob_sha256: String,
    /// Optional declared display name of the workflow (used to match cross-workflow trigger
    /// dependencies during both planning and standalone plan validation, Round-27 Spec P2-2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_name: Option<String>,
    /// Upstream workflow names/paths referenced by cross-workflow triggers in this workflow
    /// (persisted on inventory so `validate_ci_migration_plan` enforces upstream retirement
    /// protection without needing re-parsed adapter state, Round-27 Spec P2-2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstream_workflow_dependencies: Vec<String>,
    #[serde(default)]
    pub triggers: Vec<TriggerSelector>,
    #[serde(default)]
    pub jobs: Vec<String>,
    #[serde(default)]
    pub needs_edges: BTreeMap<String, BTreeSet<String>>,
    #[serde(default)]
    pub runs_on_arch: BTreeMap<String, String>,
    #[serde(default)]
    pub checkout_target: BTreeMap<String, VerificationTarget>,
    #[serde(default)]
    pub artifact_steps: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub permissions: BTreeSet<String>,
    #[serde(default)]
    pub secrets_referenced: BTreeSet<String>,
    #[serde(default)]
    pub is_release_workflow: bool,
    /// Round-45 P2-2: Jobs in this workflow that contain unmodeled/opaque steps (`has_opaque_command`,
    /// `UnsupportedBarrier`, `UnrecognizedExternalCommand`, unsupported shells, or unsupported
    /// action inputs). Persisted in canonical inventory & committed in `coverage_matrix_sha256` so
    /// standalone `validate_ci_migration_plan` rejects any retirement edit targeting this workflow!
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub opaque_jobs: BTreeSet<String>,
}

/// Disposition assigned to an existing CI job during onboarding (Spec §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CiDisposition {
    Migrated,
    Retained,
    Blocked,
}

/// How execution architecture parity is achieved on the target Runner platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureExecutionMode {
    Native,
    CrossCompiled,
    Emulated,
}

/// Architecture parity record comparing existing CI runner architecture vs. TSF platform (Spec §4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ArchitectureParity {
    pub source_arch: String,
    pub target_arch: String,
    pub execution_mode: ArchitectureExecutionMode,
    pub operator_acknowledged: bool,
}

/// One row of the deterministic CI coverage matrix (Spec §4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CiCoverageEntry {
    pub workflow_path: String,
    pub job_id: String,
    pub disposition: CiDisposition,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_check_group: Option<String>,
    /// Verified host Execution platform ID bound to this migrated coverage entry (P1-8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_platform_id: Option<PlatformId>,
    /// Verified host image/VM digest bound to this migrated coverage entry (P1-8).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_image_revision: Option<String>,
    pub architecture_parity: ArchitectureParity,
    pub verification_target: VerificationTarget,
    #[serde(default)]
    pub verification_target_operator_acknowledged: bool,
    /// Structured workflow triggers proven covered by the target TSF Check group.
    #[serde(default)]
    pub covered_triggers: BTreeSet<TriggerSelector>,
    #[serde(default)]
    pub trigger_parity_notes: Vec<String>,
    /// Structured diagnostic artifact paths/steps proven covered by `artifacts_on_failure`
    /// or TSF evidence capture.
    #[serde(default)]
    pub covered_artifacts: BTreeSet<String>,
    #[serde(default)]
    pub artifact_parity_notes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking_reason: Option<String>,
}

/// Explicit operator disposition for `workflow_dispatch` when proposing
/// [`CiWorkflowEdit::RetireWorkflow`] (Spec §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowDispatchDisposition {
    NotPresent,
    RetainSeparateEntryPoint,
    ExplicitlyRetiredByOperator,
}

/// Narrowly-typed source-preserving CI retirement edit over a pinned workflow blob (Spec §4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "edit", rename_all = "snake_case")]
pub enum CiWorkflowEdit {
    RemoveTrigger {
        path: String,
        expected_blob_sha256: String,
        trigger: TriggerSelector,
    },
    RetireJob {
        path: String,
        expected_blob_sha256: String,
        job_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workflow_dispatch_disposition: Option<WorkflowDispatchDisposition>,
    },
    RetireWorkflow {
        path: String,
        expected_blob_sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        workflow_dispatch_disposition: Option<WorkflowDispatchDisposition>,
    },
}

impl CiWorkflowEdit {
    /// Return the repository-relative workflow path targeted by this edit.
    pub fn path(&self) -> &str {
        match self {
            Self::RemoveTrigger { path, .. }
            | Self::RetireJob { path, .. }
            | Self::RetireWorkflow { path, .. } => path,
        }
    }

    /// Return the pinned `expected_blob_sha256` bound to this edit.
    pub fn expected_blob_sha256(&self) -> &str {
        match self {
            Self::RemoveTrigger {
                expected_blob_sha256,
                ..
            }
            | Self::RetireJob {
                expected_blob_sha256,
                ..
            }
            | Self::RetireWorkflow {
                expected_blob_sha256,
                ..
            } => expected_blob_sha256,
        }
    }
}

/// Advisory-only cost/delivery observation for high-cost release workflows (Spec §4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReleaseCostAdvisory {
    pub workflow_path: String,
    pub trigger_summary: String,
    #[serde(default)]
    pub build_targets: Vec<String>,
    pub estimated_minutes_per_run: u32,
    /// `true` when `estimated_minutes_per_run` came from observed workflow run history;
    /// `false` when it is a fallback heuristic estimate (P2-6).
    #[serde(default)]
    pub is_observed_cost: bool,
    #[serde(default)]
    pub downstream_references: Vec<String>,
    pub recommendation: String,
}

/// Deterministic CI migration plan shared identically by `repo_onboarding` agent turns
/// and the Operator console onboarding wizard (Spec §4.1–§4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CiMigrationPlan {
    #[serde(default)]
    pub inventory: Vec<WorkflowInventoryEntry>,
    #[serde(default)]
    pub coverage_entries: Vec<CiCoverageEntry>,
    #[serde(default)]
    pub proposed_edits: Vec<CiWorkflowEdit>,
    #[serde(default)]
    pub advisories: Vec<ReleaseCostAdvisory>,
    pub coverage_matrix_sha256: String,
}

/// Fail-closed validation errors for [`validate_ci_migration_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CiMigrationValidationError {
    #[error("coverage_matrix_sha256 mismatch: expected '{expected}', got '{actual}'")]
    CoverageDigestMismatch { expected: String, actual: String },

    #[error("duplicate inventory entry for workflow '{path}'")]
    DuplicateInventoryEntry { path: String },

    #[error("duplicate coverage entry for job '{job_id}' in workflow '{path}'")]
    DuplicateCoverageEntry { path: String, job_id: String },

    #[error("edit targets unknown workflow '{path}' not present in pinned inventory")]
    UnknownWorkflow { path: String },

    #[error("blob_sha256 mismatch for '{path}': expected '{expected}', inventory has '{actual}'")]
    BlobShaMismatch {
        path: String,
        expected: String,
        actual: String,
    },

    #[error("release workflow '{path}' cannot be targeted by automatic CI migration edits")]
    ReleaseWorkflowTargeted { path: String },

    #[error(
        "workflow '{path}' cannot be targeted by automatic CI migration edits because downstream workflow(s) {dependent_workflows:?} depend on it via cross-workflow trigger"
    )]
    UpstreamWorkflowDependencyProtected {
        path: String,
        dependent_workflows: Vec<String>,
    },

    #[error("job '{job_id}' in '{path}' is unknown to pinned workflow inventory")]
    UnknownJob { path: String, job_id: String },

    #[error("trigger {trigger:?} in '{path}' is not present in pinned workflow inventory")]
    UnknownTrigger {
        path: String,
        trigger: Box<TriggerSelector>,
    },

    #[error("cannot retire job '{job_id}' in '{path}': {reason}")]
    UnprovenOrNonMigratedJob {
        path: String,
        job_id: String,
        reason: String,
    },

    #[error(
        "cannot apply workflow-wide edit to '{path}' because job '{job_id}' has disposition {disposition:?}"
    )]
    WorkflowContainsNonMigratedJob {
        path: String,
        job_id: String,
        disposition: CiDisposition,
    },

    #[error(
        "edits for '{path}' would remove all jobs or all triggers; use an explicit RetireWorkflow edit instead"
    )]
    ImplicitWorkflowRetirement { path: String },

    #[error(
        "cannot retire workflow '{path}' declaring workflow_dispatch without an explicit approved workflow_dispatch_disposition"
    )]
    WorkflowDispatchDispositionRequired { path: String },

    #[error(
        "cannot retire job '{retired_job}' in '{path}': surviving job '{surviving_job}' depends on it via `needs:`"
    )]
    SurvivingJobDependsOnRetiredJob {
        path: String,
        surviving_job: String,
        retired_job: String,
    },

    #[error(
        "cannot apply CI workflow retirement edit to '{path}' because it contains opaque/unmodeled job(s) {opaque_jobs:?}"
    )]
    OpaqueWorkflowTargeted {
        path: String,
        opaque_jobs: Vec<String>,
    },

    #[error("conflicting or duplicate CI workflow edits for '{path}': {reason}")]
    ConflictingEdits { path: String, reason: String },
}

/// Compute the deterministic canonical SHA-256 digest over a sorted CI coverage matrix.
pub fn compute_coverage_matrix_sha256(entries: &[CiCoverageEntry]) -> Result<String, serde_json::Error> {
    let mut normalized = entries.to_vec();
    normalized.sort_by(|a, b| {
        a.workflow_path
            .cmp(&b.workflow_path)
            .then_with(|| a.job_id.cmp(&b.job_id))
    });
    let bytes = serde_json::to_vec(&normalized)?;
    Ok(sha256_hex(&bytes))
}

/// Compute the deterministic canonical SHA-256 digest over BOTH the sorted CI coverage matrix AND
/// the COMPLETE sorted workflow inventory (`WorkflowInventoryEntry` including `path`, `blob_sha256`,
/// `workflow_name`, `upstream_workflow_dependencies`, `triggers`, `jobs`, `needs_edges`,
/// `runs_on_arch`, `checkout_target`, `artifact_steps`, `permissions`, `secrets_referenced`, and
/// `is_release_workflow`) so tampering with ANY inventory field on a serialized [`CiMigrationPlan`]
/// ALWAYS fails [`validate_ci_migration_plan`] with `CoverageDigestMismatch`
/// (Round-28 Spec P2-1 & Round-29 Spec P1-5).
pub fn compute_plan_coverage_matrix_sha256(
    inventory: &[WorkflowInventoryEntry],
    entries: &[CiCoverageEntry],
) -> Result<String, serde_json::Error> {
    #[derive(Serialize)]
    struct PlanCoverageCommitment {
        inventory: Vec<WorkflowInventoryEntry>,
        coverage_entries: Vec<CiCoverageEntry>,
    }

    let mut inv_sorted: Vec<WorkflowInventoryEntry> = inventory.to_vec();
    for inv in &mut inv_sorted {
        inv.upstream_workflow_dependencies.sort();
        inv.upstream_workflow_dependencies.dedup();
    }
    inv_sorted.sort_by(|a, b| a.path.cmp(&b.path));

    let mut cov_sorted = entries.to_vec();
    cov_sorted.sort_by(|a, b| {
        a.workflow_path
            .cmp(&b.workflow_path)
            .then_with(|| a.job_id.cmp(&b.job_id))
    });

    let bytes = serde_json::to_vec(&PlanCoverageCommitment {
        inventory: inv_sorted,
        coverage_entries: cov_sorted,
    })?;
    Ok(sha256_hex(&bytes))
}

/// Pure fail-closed validation of a [`CiMigrationPlan`] (Spec §4.1–§4.2).
///
/// Enforces:
/// 1. `coverage_matrix_sha256` matches [`compute_plan_coverage_matrix_sha256`].
/// 2. Every edit targets a discovered workflow with matching `expected_blob_sha256`.
/// 3. **NEVER** allows targeting a release workflow (`is_release_workflow` or in `advisories`)
///    or an upstream workflow referenced by a cross-workflow trigger.
/// 4. **NEVER** allows retiring an unproven, `Blocked`, or `Retained` job (nor one with
///    unacknowledged architecture change or missing `target_check_group` / `target_platform_id` /
///    `target_image_revision`).
/// 5. **NEVER** allows retiring a job referenced in `needs:` by any surviving job.
pub fn validate_ci_migration_plan(plan: &CiMigrationPlan) -> Result<(), CiMigrationValidationError> {
    let computed_sha =
        compute_plan_coverage_matrix_sha256(&plan.inventory, &plan.coverage_entries)
            .unwrap_or_default();
    if !plan
        .coverage_matrix_sha256
        .eq_ignore_ascii_case(&computed_sha)
    {
        return Err(CiMigrationValidationError::CoverageDigestMismatch {
            expected: computed_sha,
            actual: plan.coverage_matrix_sha256.clone(),
        });
    }

    let mut inventory_by_path: BTreeMap<&str, &WorkflowInventoryEntry> = BTreeMap::new();
    for entry in &plan.inventory {
        if inventory_by_path.insert(entry.path.as_str(), entry).is_some() {
            return Err(CiMigrationValidationError::DuplicateInventoryEntry {
                path: entry.path.clone(),
            });
        }
    }

    let advisory_paths: BTreeSet<&str> = plan
        .advisories
        .iter()
        .map(|a| a.workflow_path.as_str())
        .collect();
    let protected_upstream_workflows = collect_protected_upstream_workflow_paths(&plan.inventory);

    let mut coverage_by_key: BTreeMap<(&str, &str), &CiCoverageEntry> = BTreeMap::new();
    for cov in &plan.coverage_entries {
        if coverage_by_key
            .insert((cov.workflow_path.as_str(), cov.job_id.as_str()), cov)
            .is_some()
        {
            return Err(CiMigrationValidationError::DuplicateCoverageEntry {
                path: cov.workflow_path.clone(),
                job_id: cov.job_id.clone(),
            });
        }
    }

    // Round-29 Spec P1-5: Reconcile EVERY inventoried `(path, job_id)` with `coverage_entries`
    // (and reject any coverage entry referencing an unknown workflow or unknown job) so an
    // inventoried job can never be silently omitted from coverage evidence!
    for cov in &plan.coverage_entries {
        let Some(inv) = inventory_by_path.get(cov.workflow_path.as_str()).copied() else {
            return Err(CiMigrationValidationError::UnknownWorkflow {
                path: cov.workflow_path.clone(),
            });
        };
        if !inv.jobs.iter().any(|j| j == &cov.job_id) {
            return Err(CiMigrationValidationError::UnknownJob {
                path: cov.workflow_path.clone(),
                job_id: cov.job_id.clone(),
            });
        }
    }
    for inv in &plan.inventory {
        for job_id in &inv.jobs {
            if !coverage_by_key.contains_key(&(inv.path.as_str(), job_id.as_str())) {
                return Err(CiMigrationValidationError::UnprovenOrNonMigratedJob {
                    path: inv.path.clone(),
                    job_id: job_id.clone(),
                    reason: "missing CI coverage entry for inventoried job".into(),
                });
            }
        }
    }

    let mut retired_jobs_by_path: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut removed_triggers_by_path: BTreeMap<&str, BTreeSet<&TriggerSelector>> = BTreeMap::new();
    let mut retired_workflows: BTreeSet<&str> = BTreeSet::new();
    let mut edits_by_path: BTreeMap<&str, usize> = BTreeMap::new();

    for edit in &plan.proposed_edits {
        let path = edit.path();
        *edits_by_path.entry(path).or_default() += 1;

        let Some(inv) = inventory_by_path.get(path).copied() else {
            return Err(CiMigrationValidationError::UnknownWorkflow {
                path: path.to_string(),
            });
        };

        if !inv
            .blob_sha256
            .eq_ignore_ascii_case(edit.expected_blob_sha256())
        {
            return Err(CiMigrationValidationError::BlobShaMismatch {
                path: path.to_string(),
                expected: edit.expected_blob_sha256().to_string(),
                actual: inv.blob_sha256.clone(),
            });
        }

        if inv.is_release_workflow || advisory_paths.contains(path) {
            return Err(CiMigrationValidationError::ReleaseWorkflowTargeted {
                path: path.to_string(),
            });
        }

        if let Some(dependents) = protected_upstream_workflows.get(path) {
            return Err(
                CiMigrationValidationError::UpstreamWorkflowDependencyProtected {
                    path: path.to_string(),
                    dependent_workflows: dependents.iter().cloned().collect(),
                },
            );
        }

        if !inv.opaque_jobs.is_empty() {
            return Err(CiMigrationValidationError::OpaqueWorkflowTargeted {
                path: path.to_string(),
                opaque_jobs: inv.opaque_jobs.iter().cloned().collect(),
            });
        }

        match edit {
            CiWorkflowEdit::RetireJob {
                job_id,
                workflow_dispatch_disposition,
                ..
            } => {
                if !inv.jobs.iter().any(|j| j == job_id) {
                    return Err(CiMigrationValidationError::UnknownJob {
                        path: path.to_string(),
                        job_id: job_id.clone(),
                    });
                }
                let Some(cov) = coverage_by_key.get(&(path, job_id.as_str())).copied() else {
                    return Err(CiMigrationValidationError::UnprovenOrNonMigratedJob {
                        path: path.to_string(),
                        job_id: job_id.clone(),
                        reason: "missing CI coverage entry".into(),
                    });
                };
                // P1-5: Partial `RetireJob` on a workflow declaring `workflow_dispatch` also
                // removes that job from manual dispatches; require explicit disposition (or
                // explicit `workflow_dispatch` coverage) before allowing retirement!
                if inv.triggers.contains(&TriggerSelector::WorkflowDispatch)
                    && !cov.covered_triggers.contains(&TriggerSelector::WorkflowDispatch)
                    && !matches!(
                        workflow_dispatch_disposition,
                        Some(
                            WorkflowDispatchDisposition::RetainSeparateEntryPoint
                                | WorkflowDispatchDisposition::ExplicitlyRetiredByOperator
                        )
                    )
                {
                    return Err(
                        CiMigrationValidationError::WorkflowDispatchDispositionRequired {
                            path: path.to_string(),
                        },
                    );
                }
                let required_triggers: Vec<&TriggerSelector> = inv
                    .triggers
                    .iter()
                    .filter(|t| !matches!(t, TriggerSelector::WorkflowDispatch))
                    .collect();
                validate_migrated_coverage(inv, cov, &required_triggers)?;
                let inserted = retired_jobs_by_path
                    .entry(path)
                    .or_default()
                    .insert(job_id.as_str());
                if !inserted {
                    return Err(CiMigrationValidationError::ConflictingEdits {
                        path: path.to_string(),
                        reason: format!("duplicate RetireJob edit for '{job_id}'"),
                    });
                }
            }
            CiWorkflowEdit::RetireWorkflow {
                workflow_dispatch_disposition,
                ..
            } => {
                if inv.triggers.contains(&TriggerSelector::WorkflowDispatch)
                    && !matches!(
                        workflow_dispatch_disposition,
                        Some(
                            WorkflowDispatchDisposition::RetainSeparateEntryPoint
                                | WorkflowDispatchDisposition::ExplicitlyRetiredByOperator
                        )
                    )
                {
                    return Err(
                        CiMigrationValidationError::WorkflowDispatchDispositionRequired {
                            path: path.to_string(),
                        },
                    );
                }
                let required_triggers: Vec<&TriggerSelector> = inv
                    .triggers
                    .iter()
                    .filter(|t| !matches!(t, TriggerSelector::WorkflowDispatch))
                    .collect();
                validate_all_workflow_jobs_migrated(
                    path,
                    inv,
                    &coverage_by_key,
                    &required_triggers,
                )?;
                if !retired_workflows.insert(path) {
                    return Err(CiMigrationValidationError::ConflictingEdits {
                        path: path.to_string(),
                        reason: "duplicate RetireWorkflow edit".into(),
                    });
                }
            }
            CiWorkflowEdit::RemoveTrigger { trigger, .. } => {
                if !inv.triggers.contains(trigger) {
                    return Err(CiMigrationValidationError::UnknownTrigger {
                        path: path.to_string(),
                        trigger: Box::new(trigger.clone()),
                    });
                }
                if !removed_triggers_by_path
                    .entry(path)
                    .or_default()
                    .insert(trigger)
                {
                    return Err(CiMigrationValidationError::ConflictingEdits {
                        path: path.to_string(),
                        reason: format!("duplicate RemoveTrigger edit for {trigger:?}"),
                    });
                }
                validate_all_workflow_jobs_migrated(path, inv, &coverage_by_key, &[trigger])?;
            }
        }
    }

    for path in &retired_workflows {
        if retired_jobs_by_path.contains_key(path) {
            return Err(CiMigrationValidationError::ConflictingEdits {
                path: (*path).to_string(),
                reason: "cannot combine RetireWorkflow with RetireJob on the same workflow".into(),
            });
        }
        if removed_triggers_by_path.contains_key(path) {
            return Err(CiMigrationValidationError::ConflictingEdits {
                path: (*path).to_string(),
                reason: "cannot combine RetireWorkflow with RemoveTrigger on the same workflow"
                    .into(),
            });
        }
    }

    // Removing every trigger from a workflow is an implicit full-workflow retirement
    // and MUST use explicit RetireWorkflow authorization instead (Spec §4.2).
    for (path, removed_triggers) in &removed_triggers_by_path {
        let inv = inventory_by_path[path];
        let all_inv_triggers: BTreeSet<&TriggerSelector> = inv.triggers.iter().collect();
        if !all_inv_triggers.is_empty() && all_inv_triggers.is_subset(removed_triggers) {
            return Err(CiMigrationValidationError::ImplicitWorkflowRetirement {
                path: (*path).to_string(),
            });
        }
    }

    // Fail closed on implicit full-workflow retirement and `needs:` dependency chains:
    // - A set of RetireJob edits must never remove all jobs in a workflow (require RetireWorkflow).
    // - A surviving job must never depend on a retired job.
    for (path, retired_jobs) in &retired_jobs_by_path {
        let inv = inventory_by_path[path];
        let all_inv_jobs: BTreeSet<&str> = inv.jobs.iter().map(String::as_str).collect();
        if !all_inv_jobs.is_empty() && all_inv_jobs.is_subset(retired_jobs) {
            return Err(CiMigrationValidationError::ImplicitWorkflowRetirement {
                path: (*path).to_string(),
            });
        }
        for job in &inv.jobs {
            if retired_jobs.contains(job.as_str()) {
                continue;
            }
            if let Some(deps) = inv.needs_edges.get(job) {
                for dep in deps {
                    if retired_jobs.contains(dep.as_str()) {
                        return Err(CiMigrationValidationError::SurvivingJobDependsOnRetiredJob {
                            path: (*path).to_string(),
                            surviving_job: job.clone(),
                            retired_job: dep.clone(),
                        });
                    }
                }
            }
        }
    }

    Ok(())
}

fn validate_all_workflow_jobs_migrated(
    path: &str,
    inv: &WorkflowInventoryEntry,
    coverage_by_key: &BTreeMap<(&str, &str), &CiCoverageEntry>,
    required_triggers: &[&TriggerSelector],
) -> Result<(), CiMigrationValidationError> {
    if inv.jobs.is_empty() {
        return Err(CiMigrationValidationError::UnprovenOrNonMigratedJob {
            path: path.to_string(),
            job_id: String::new(),
            reason: "workflow has no inventoried jobs".into(),
        });
    }
    for job_id in &inv.jobs {
        let Some(cov) = coverage_by_key.get(&(path, job_id.as_str())).copied() else {
            return Err(CiMigrationValidationError::UnprovenOrNonMigratedJob {
                path: path.to_string(),
                job_id: job_id.clone(),
                reason: "missing CI coverage entry".into(),
            });
        };
        if cov.disposition != CiDisposition::Migrated {
            return Err(CiMigrationValidationError::WorkflowContainsNonMigratedJob {
                path: path.to_string(),
                job_id: job_id.clone(),
                disposition: cov.disposition,
            });
        }
        validate_migrated_coverage(inv, cov, required_triggers)?;
    }
    Ok(())
}

fn validate_migrated_coverage(
    inv: &WorkflowInventoryEntry,
    cov: &CiCoverageEntry,
    required_triggers: &[&TriggerSelector],
) -> Result<(), CiMigrationValidationError> {
    if cov.disposition != CiDisposition::Migrated {
        return Err(CiMigrationValidationError::UnprovenOrNonMigratedJob {
            path: cov.workflow_path.clone(),
            job_id: cov.job_id.clone(),
            reason: format!("disposition is {:?} (must be migrated)", cov.disposition),
        });
    }
    if cov
        .target_check_group
        .as_deref()
        .is_none_or(|g| g.trim().is_empty())
    {
        return Err(CiMigrationValidationError::UnprovenOrNonMigratedJob {
            path: cov.workflow_path.clone(),
            job_id: cov.job_id.clone(),
            reason: "migrated job must bind to a verified target_check_group".into(),
        });
    }
    // Round-28 Spec P2-2: Require non-empty verified `target_platform_id` and
    // `target_image_revision` in standalone retirement validation (matching enrollment validation!).
    if cov
        .target_platform_id
        .as_ref()
        .is_none_or(|p| p.as_str().trim().is_empty())
    {
        return Err(CiMigrationValidationError::UnprovenOrNonMigratedJob {
            path: cov.workflow_path.clone(),
            job_id: cov.job_id.clone(),
            reason: "migrated job must bind to a verified target_platform_id".into(),
        });
    }
    if cov
        .target_image_revision
        .as_deref()
        .is_none_or(|r| r.trim().is_empty())
    {
        return Err(CiMigrationValidationError::UnprovenOrNonMigratedJob {
            path: cov.workflow_path.clone(),
            job_id: cov.job_id.clone(),
            reason: "migrated job must bind to a verified target_image_revision".into(),
        });
    }
    if cov.architecture_parity.source_arch.trim().is_empty()
        || cov.architecture_parity.target_arch.trim().is_empty()
    {
        return Err(CiMigrationValidationError::UnprovenOrNonMigratedJob {
            path: cov.workflow_path.clone(),
            job_id: cov.job_id.clone(),
            reason: "architecture_parity source_arch and target_arch must be non-empty".into(),
        });
    }
    let Some(inv_arch) = inv.runs_on_arch.get(&cov.job_id) else {
        return Err(CiMigrationValidationError::UnprovenOrNonMigratedJob {
            path: cov.workflow_path.clone(),
            job_id: cov.job_id.clone(),
            reason: "missing inventoried runs_on_arch for migrated job".into(),
        });
    };
    if inv_arch.trim().is_empty() || cov.architecture_parity.source_arch != *inv_arch {
        return Err(CiMigrationValidationError::UnprovenOrNonMigratedJob {
            path: cov.workflow_path.clone(),
            job_id: cov.job_id.clone(),
            reason: format!(
                "architecture_parity.source_arch '{}' does not match inventoried runs_on_arch '{}'",
                cov.architecture_parity.source_arch, inv_arch
            ),
        });
    }
    if cov.architecture_parity.source_arch != cov.architecture_parity.target_arch
        && !cov.architecture_parity.operator_acknowledged
    {
        return Err(CiMigrationValidationError::UnprovenOrNonMigratedJob {
            path: cov.workflow_path.clone(),
            job_id: cov.job_id.clone(),
            reason: format!(
                "architecture parity change ({} -> {}) is not operator_acknowledged",
                cov.architecture_parity.source_arch, cov.architecture_parity.target_arch
            ),
        });
    }
    match inv.checkout_target.get(&cov.job_id) {
        Some(&inv_target) => {
            if inv_target != cov.verification_target && !cov.verification_target_operator_acknowledged
            {
                return Err(CiMigrationValidationError::UnprovenOrNonMigratedJob {
                    path: cov.workflow_path.clone(),
                    job_id: cov.job_id.clone(),
                    reason: format!(
                        "verification_target {:?} does not match inventoried checkout_target {:?} without verification_target_operator_acknowledged",
                        cov.verification_target, inv_target
                    ),
                });
            }
        }
        None => {
            if !cov.verification_target_operator_acknowledged {
                return Err(CiMigrationValidationError::UnprovenOrNonMigratedJob {
                    path: cov.workflow_path.clone(),
                    job_id: cov.job_id.clone(),
                    reason: "missing inventoried checkout_target for migrated job without verification_target_operator_acknowledged".into(),
                });
            }
        }
    }
    for req_trigger in required_triggers {
        if !cov.covered_triggers.contains(*req_trigger) {
            return Err(CiMigrationValidationError::UnprovenOrNonMigratedJob {
                path: cov.workflow_path.clone(),
                job_id: cov.job_id.clone(),
                reason: format!(
                    "covered_triggers does not include required workflow trigger {req_trigger:?}"
                ),
            });
        }
    }
    if !cov
        .trigger_parity_notes
        .iter()
        .any(|note| !note.trim().is_empty())
    {
        return Err(CiMigrationValidationError::UnprovenOrNonMigratedJob {
            path: cov.workflow_path.clone(),
            job_id: cov.job_id.clone(),
            reason: "migrated job requires non-empty trigger_parity_notes".into(),
        });
    }
    if let Some(steps) = inv.artifact_steps.get(&cov.job_id)
        && !steps.is_empty()
    {
        for step in steps {
            if !cov.covered_artifacts.contains(step) {
                return Err(CiMigrationValidationError::UnprovenOrNonMigratedJob {
                    path: cov.workflow_path.clone(),
                    job_id: cov.job_id.clone(),
                    reason: format!(
                        "covered_artifacts does not include inventoried artifact step '{step}'"
                    ),
                });
            }
        }
        if !cov
            .artifact_parity_notes
            .iter()
            .any(|note| !note.trim().is_empty())
        {
            return Err(CiMigrationValidationError::UnprovenOrNonMigratedJob {
                path: cov.workflow_path.clone(),
                job_id: cov.job_id.clone(),
                reason: "job declares artifact_steps in inventory and requires non-empty artifact_parity_notes"
                    .into(),
            });
        }
    }
    Ok(())
}

/// Per-check-group execution evidence recorded inside [`OnboardingDryRunCheckReceiptV2`]
/// preserving exact platform/image revisions, isolation boundary, and optional v1 pool
/// compatibility (Spec §4.2, ADR-0022).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DryRunGroupExecutionEvidence {
    pub group_name: String,
    pub platform_id: PlatformId,
    pub platform_revision: String,
    pub image_revision: String,
    pub runner_isolation: RunnerIsolationProfile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_pool: Option<RunnerPool>,
}

/// Fail-closed validation errors for [`OnboardingDryRunCheckReceiptV2::validate`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OnboardingDryRunReceiptV2Error {
    #[error("invalid repository reference: {0}")]
    InvalidRepository(#[from] crate::identity::IdentityError),

    #[error("invalid platform_id for check group '{group_name}': {source}")]
    InvalidPlatformId {
        group_name: String,
        source: crate::execution_plan::ExecutionPlanError,
    },

    #[error("onboarding dry-run receipt v2 must include at least one group_executions entry")]
    EmptyGroupExecutions,

    #[error("group_executions key '{key}' does not match evidence group_name '{group_name}'")]
    GroupNameMismatch { key: String, group_name: String },

    #[error("group_executions entry '{group_name}' has empty {field}")]
    EmptyField {
        group_name: String,
        field: &'static str,
    },

    #[error(
        "group_executions entry '{group_name}' platform '{platform_id}' {field} mismatch: expected '{expected}', got '{actual}'"
    )]
    RevisionMismatch {
        group_name: String,
        platform_id: String,
        field: &'static str,
        expected: String,
        actual: String,
    },

    #[error("onboarding dry-run receipt failed enrollment gate: {reason}")]
    EnrollmentEvidenceIncomplete { reason: String },
}

/// Platform-aware onboarding dry-run check receipt preserving all P3F v1 bindings while
/// recording exact host Execution platform and image revisions, per-group execution evidence
/// (isolation + optional legacy pool), and CI coverage binding (Spec §4.2, ADR-0022).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct OnboardingDryRunCheckReceiptV2 {
    pub repository: RepositoryRef,
    pub attempt_generation: u64,
    pub base_sha: String,
    pub tsf_toml_sha256: String,
    pub extra_files_sha256: String,
    pub dry_run_checks_sha256: String,
    pub verified_at_ms: i64,
    pub preflight_passed: bool,
    pub checks_passed: bool,
    #[serde(default)]
    pub passed_checks: Vec<String>,
    #[serde(default)]
    pub platform_revisions: BTreeMap<PlatformId, String>,
    #[serde(default)]
    pub image_revisions: BTreeMap<PlatformId, String>,
    #[serde(default)]
    pub group_executions: BTreeMap<String, DryRunGroupExecutionEvidence>,
    pub coverage_matrix_sha256: String,
}

impl OnboardingDryRunCheckReceiptV2 {
    /// Fail-closed validation verifying non-empty per-group execution evidence bound to
    /// `platform_revisions`, `image_revisions`, and explicit `runner_isolation`.
    pub fn validate(&self) -> Result<(), OnboardingDryRunReceiptV2Error> {
        self.repository.validate()?;
        if self.group_executions.is_empty() {
            return Err(OnboardingDryRunReceiptV2Error::EmptyGroupExecutions);
        }
        for (key, ev) in &self.group_executions {
            if key.trim().is_empty() {
                return Err(OnboardingDryRunReceiptV2Error::EmptyField {
                    group_name: key.clone(),
                    field: "group_name",
                });
            }
            if key != &ev.group_name {
                return Err(OnboardingDryRunReceiptV2Error::GroupNameMismatch {
                    key: key.clone(),
                    group_name: ev.group_name.clone(),
                });
            }
            ev.platform_id.validate().map_err(|source| {
                OnboardingDryRunReceiptV2Error::InvalidPlatformId {
                    group_name: key.clone(),
                    source,
                }
            })?;
            if ev.platform_revision.trim().is_empty() {
                return Err(OnboardingDryRunReceiptV2Error::EmptyField {
                    group_name: key.clone(),
                    field: "platform_revision",
                });
            }
            if ev.image_revision.trim().is_empty() {
                return Err(OnboardingDryRunReceiptV2Error::EmptyField {
                    group_name: key.clone(),
                    field: "image_revision",
                });
            }
            match self.platform_revisions.get(&ev.platform_id) {
                Some(expected) if expected == &ev.platform_revision => {}
                other => {
                    return Err(OnboardingDryRunReceiptV2Error::RevisionMismatch {
                        group_name: key.clone(),
                        platform_id: ev.platform_id.0.clone(),
                        field: "platform_revision",
                        expected: other.cloned().unwrap_or_else(|| "<missing>".into()),
                        actual: ev.platform_revision.clone(),
                    });
                }
            }
            match self.image_revisions.get(&ev.platform_id) {
                Some(expected) if expected == &ev.image_revision => {}
                other => {
                    return Err(OnboardingDryRunReceiptV2Error::RevisionMismatch {
                        group_name: key.clone(),
                        platform_id: ev.platform_id.0.clone(),
                        field: "image_revision",
                        expected: other.cloned().unwrap_or_else(|| "<missing>".into()),
                        actual: ev.image_revision.clone(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Fail-closed enrollment gate verifying that this receipt passed preflight & checks,
    /// has non-empty `passed_checks`, binds to `expected_plan.coverage_matrix_sha256`, and
    /// executed every `Migrated` coverage entry's target Check group (Spec §4.2).
    pub fn validate_for_enrollment(
        &self,
        expected_plan: &CiMigrationPlan,
    ) -> Result<(), OnboardingDryRunReceiptV2Error> {
        self.validate()?;
        if !self.preflight_passed {
            return Err(OnboardingDryRunReceiptV2Error::EnrollmentEvidenceIncomplete {
                reason: "preflight_passed is false".into(),
            });
        }
        if !self.checks_passed {
            return Err(OnboardingDryRunReceiptV2Error::EnrollmentEvidenceIncomplete {
                reason: "checks_passed is false".into(),
            });
        }
        if self.passed_checks.is_empty()
            || self.passed_checks.iter().any(|c| c.trim().is_empty())
        {
            return Err(OnboardingDryRunReceiptV2Error::EnrollmentEvidenceIncomplete {
                reason: "passed_checks must be non-empty and contain no blank entries".into(),
            });
        }
        if self.coverage_matrix_sha256.trim().is_empty()
            || !self
                .coverage_matrix_sha256
                .eq_ignore_ascii_case(&expected_plan.coverage_matrix_sha256)
        {
            return Err(OnboardingDryRunReceiptV2Error::EnrollmentEvidenceIncomplete {
                reason: format!(
                    "coverage_matrix_sha256 '{}' does not match plan '{}'",
                    self.coverage_matrix_sha256, expected_plan.coverage_matrix_sha256
                ),
            });
        }
        for cov in &expected_plan.coverage_entries {
            if cov.disposition == CiDisposition::Migrated {
                let Some(group) = cov
                    .target_check_group
                    .as_deref()
                    .filter(|g| !g.trim().is_empty())
                else {
                    return Err(OnboardingDryRunReceiptV2Error::EnrollmentEvidenceIncomplete {
                        reason: format!(
                            "migrated job '{}:{}' has no target_check_group",
                            cov.workflow_path, cov.job_id
                        ),
                    });
                };
                let Some(ev) = self.group_executions.get(group) else {
                    return Err(OnboardingDryRunReceiptV2Error::EnrollmentEvidenceIncomplete {
                        reason: format!(
                            "missing dry-run execution evidence for migrated check group '{group}'"
                        ),
                    });
                };
                // P1-8 & P2-3: Bind EVERY migrated coverage row strictly to the actual executed
                // platform + image revision recorded in `group_executions` — fail closed if missing!
                let Some(ref expected_pid) = cov.target_platform_id else {
                    return Err(OnboardingDryRunReceiptV2Error::EnrollmentEvidenceIncomplete {
                        reason: format!(
                            "migrated check group '{group}' is missing required target_platform_id binding"
                        ),
                    });
                };
                if ev.platform_id != *expected_pid {
                    return Err(OnboardingDryRunReceiptV2Error::EnrollmentEvidenceIncomplete {
                        reason: format!(
                            "migrated check group '{group}' bound to platform '{}' but dry-run executed on '{}'",
                            expected_pid.as_str(),
                            ev.platform_id.as_str()
                        ),
                    });
                }
                let Some(expected_img) = cov
                    .target_image_revision
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return Err(OnboardingDryRunReceiptV2Error::EnrollmentEvidenceIncomplete {
                        reason: format!(
                            "migrated check group '{group}' is missing required target_image_revision binding"
                        ),
                    });
                };
                if ev.image_revision != expected_img {
                    return Err(OnboardingDryRunReceiptV2Error::EnrollmentEvidenceIncomplete {
                        reason: format!(
                            "migrated check group '{group}' bound to image_revision '{expected_img}' but dry-run executed '{}'",
                            ev.image_revision
                        ),
                    });
                }
            }
        }
        Ok(())
    }

    /// Deterministic canonical SHA-256 digest of this v2 onboarding dry-run receipt.
    pub fn canonical_sha256(&self) -> Result<String, serde_json::Error> {
        let mut normalized = self.clone();
        normalized.repository.repository = normalized
            .repository
            .repository
            .trim()
            .to_ascii_lowercase();
        normalized.base_sha = normalized.base_sha.trim().to_ascii_lowercase();
        normalized.tsf_toml_sha256 = normalized.tsf_toml_sha256.trim().to_ascii_lowercase();
        normalized.extra_files_sha256 = normalized.extra_files_sha256.trim().to_ascii_lowercase();
        normalized.dry_run_checks_sha256 =
            normalized.dry_run_checks_sha256.trim().to_ascii_lowercase();
        normalized.coverage_matrix_sha256 =
            normalized.coverage_matrix_sha256.trim().to_ascii_lowercase();
        normalized.passed_checks.sort();
        normalized.passed_checks.dedup();
        let bytes = serde_json::to_vec(&normalized)?;
        Ok(sha256_hex(&bytes))
    }
}

// ============================================================================
// Pure Deterministic CI Migration Planner (Phase 4 / P4E, Spec §4.1–§4.3)
// ============================================================================

/// Supported CI workflow syntax / provider families (Spec §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CiWorkflowProviderKind {
    GitHubActions,
    ForgejoActions,
}

/// Execution condition under which an inventoried CI artifact upload step runs (P1-7).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CiArtifactUploadCondition {
    /// Step runs only on failure (`if: failure()`). Matches `.tsf.toml` `artifacts_on_failure`.
    FailureOnly,
    /// Step runs on success (default omitted `if:` or `if: success()`).
    SuccessOnly,
    /// Step runs unconditionally (`if: always()`).
    Always,
    /// Step declares a custom `if:` expression.
    Custom(String),
}

/// Structured artifact upload entry preserving upload condition parity (P1-7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CiArtifactUploadInspection {
    pub path: String,
    pub condition: CiArtifactUploadCondition,
}

/// Provider-agnostic checkout revision reference normalized by a CI workflow adapter before pure
/// policy planning (Round-13 Standards P2-3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CheckoutRefSpec {
    /// Default checkout without explicit `ref` (proposed merge on PR triggers, base branch on push).
    Default,
    /// Provider-normalized reference to the pull request head commit/branch.
    PullRequestHead,
    /// Provider-normalized reference to the workflow/PR target base branch (`github.base_ref`, etc.).
    BaseBranch,
    /// Provider-normalized reference to the repository's default branch
    /// (`github.event.repository.default_branch`), resolved against the independently inspected
    /// `repo_default_branch` rather than blindly trusting candidate `[git] base_branch`
    /// (Round-18 Standards P1-1).
    RepositoryDefaultBranch,
    /// Literal branch/ref string resolved against the repository's configured `base_branch`.
    ExplicitRef { reference: String },
    /// Unrecognized or dynamic provider expression that cannot be proven equivalent.
    UnsupportedExpression,
}

/// Structured single step inside a CI workflow job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CiStepInspection {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uses: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub working_directory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub if_condition: Option<String>,
    /// Key scalar `with:` inputs relevant to responsibility matching (e.g. `context`, `file`, `target`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub with_inputs: BTreeMap<String, String>,
    /// Effective merged `env:` mapping (workflow -> job -> step) governing this step's execution (Round-5 P1-4).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Provider-normalized checkout revision target populated by the workflow adapter for checkout
    /// steps so `tsf-policy` contains zero provider-specific expression strings (Round-13 P2-3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkout_ref: Option<CheckoutRefSpec>,
    /// Set to `true` by the workflow adapter when a checkout step targets a repository other than
    /// the onboarded repository (Round-13 P2-3).
    #[serde(default, skip_serializing_if = "is_false_bool")]
    pub checkout_is_foreign_repo: bool,
    /// True when the step declares `continue-on-error` as `true` or a dynamic expression
    /// (Round-61 Spec P1-6).
    #[serde(default, skip_serializing_if = "is_false_bool")]
    pub continue_on_error: bool,
    /// True when the step declares `background` as `true` or a dynamic expression
    /// (Round-61 Spec P1-6).
    #[serde(default, skip_serializing_if = "is_false_bool")]
    pub background: bool,
}

fn is_false_bool(v: &bool) -> bool {
    !*v
}

/// Structured per-job inspection metadata extracted deterministically from a pinned CI workflow
/// blob by `tsf-adapters::ci_workflow_parser` and consumed purely by [`plan_ci_migration`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CiJobInspection {
    pub job_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Raw `runs-on` labels declared on the job.
    #[serde(default)]
    pub runs_on_labels: Vec<String>,
    /// Normalized target operating system (`"linux"`, `"macos"`, `"windows"`, `"multi"`, `"unknown"`).
    pub target_os: String,
    /// Normalized target CPU architecture (`"x86_64"`, `"arm64"`, `"multi"`, `"unknown"`).
    pub target_arch: String,
    /// Required host Runner capabilities inferred deterministically from actions and commands.
    #[serde(default)]
    pub inferred_capabilities: BTreeSet<String>,
    /// Ordered step definitions extracted from this job.
    #[serde(default)]
    pub steps: Vec<CiStepInspection>,
    /// All checkout targets observed across every `actions/checkout` step in this job (`None`
    /// indicates an unrecognized/custom explicit `with.ref:`) (P1-7).
    #[serde(default)]
    pub checkout_targets: Vec<Option<VerificationTarget>>,
    /// Raw `uses:` action references invoked by this job's steps.
    #[serde(default)]
    pub uses_actions: Vec<String>,
    /// Raw `run:` shell commands invoked by this job's steps.
    #[serde(default)]
    pub run_commands: Vec<String>,
    /// Normalized diagnostic/failure artifact paths uploaded by this job.
    #[serde(default)]
    pub artifact_paths: Vec<String>,
    /// Detailed artifact uploads preserving each upload step's `if:` condition (P1-7).
    #[serde(default)]
    pub artifact_uploads: Vec<CiArtifactUploadInspection>,
    /// Optional deployment `environment:` declared on this job (e.g. `"app-store"`, `"production"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    /// All secrets referenced inside this job (including `GITHUB_TOKEN`).
    #[serde(default)]
    pub secrets_referenced: BTreeSet<String>,
    /// Non-default deployment/external secrets referenced (excluding `GITHUB_TOKEN`).
    #[serde(default)]
    pub external_secrets_referenced: BTreeSet<String>,
    /// Whether this job declares a `strategy.matrix`.
    #[serde(default)]
    pub has_matrix: bool,
    /// Whether this job's `strategy.matrix` expands into multiple variants (even on a single OS) (P1-5).
    #[serde(default)]
    pub has_multi_variant_matrix: bool,
    /// Whether this job's matrix spans multiple operating systems.
    #[serde(default)]
    pub is_multi_os_matrix: bool,
    /// Whether this job performs external release/deploy/publish operations.
    #[serde(default)]
    pub is_release_or_deploy: bool,
    /// Round-43 structural invariant: Whether ANY command (including nested `npm exec --call`,
    /// `find -exec`, `xargs`, `docker run`/`create`, `make`/`just`, or unrecognized external CLIs)
    /// in this job has unmodeled/opaque execution semantics. Propagated independently of env
    /// overrides, git mutations, and responsibility normalization!
    #[serde(default)]
    pub has_opaque_command: bool,
    /// Whether this job uses QEMU multi-arch container emulation/builds (`docker/setup-qemu-action`).
    #[serde(default)]
    pub uses_qemu_multi_arch: bool,
    /// Multi-arch build targets declared in `with.platforms` (e.g. `["linux/amd64", "linux/arm64"]`).
    #[serde(default)]
    pub build_platforms: Vec<String>,
    /// Downstream repositories referenced by dispatch/deploy steps (e.g. `["nas-management"]`).
    #[serde(default)]
    pub downstream_references: Vec<String>,
    /// Optional explicit `timeout-minutes` declared on this job.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_minutes: Option<u32>,
    /// Optional job-level `container:` image declared on this job (Round-12 P1-6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_image: Option<String>,
    /// Job-level `services:` containers (`service_name -> image`) declared on this job (Round-12 P1-6).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub services: BTreeMap<String, String>,
    /// `true` if this job invokes `actions/download-artifact` (cross-job artifact transfer is
    /// unproven in standalone Check groups, Round-13 Spec P1-4).
    #[serde(default, skip_serializing_if = "is_false_bool")]
    pub has_artifact_download: bool,
    /// `true` if any `upload-artifact` step in this job declares `!`-prefixed exclusion patterns
    /// (unmodeled exclusion semantics fail closed, Round-13 Spec P2-1).
    #[serde(default, skip_serializing_if = "is_false_bool")]
    pub has_artifact_exclusions: bool,
    /// Toolchain version-file or dynamic expression pins (`python-version-file`, `node-version-file`,
    /// dynamic `${{ ... }}` toolchain specs) that cannot be statically verified against host
    /// capabilities (Round-13 Spec P1-5).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unproven_toolchain_pins: Vec<String>,
    /// Unsupported `actions/checkout` options (`submodules`, custom `path`, `sparse-checkout`,
    /// `lfs`, `fetch-depth`, `fetch-tags`, etc.) that TSF's standard single-repo shallow checkout
    /// does not replicate (Round-14 Spec P1-6, Round-15 Spec P1-11).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsupported_checkout_options: Vec<String>,
    /// Unsupported workflow/job/step `shell:` overrides (anything other than standard `bash` or
    /// `sh`, e.g., custom wrapper templates `./scripts/verify-wrapper.sh {0}`, `pwsh`, `python`,
    /// `cmd`) that TSF's `/bin/sh -c` runner does not replicate (Round-15 Spec P1-7).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsupported_shells: Vec<String>,
    /// Unrecognized/unmodeled or execution-affecting `with:` inputs on recognized GitHub Actions
    /// (e.g. `docker/build-push-action` `secrets:`/`ssh:`, `actions/cache` `fail-on-cache-miss: true`
    /// or `lookup-only: true`, `actions/upload-artifact` `if-no-files-found: error`) that fail
    /// closed to `CiDisposition::Blocked` (Round-20 Spec P1-5 & P1-6).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsupported_action_inputs: Vec<String>,
}

/// Ordered `on.push` branch/tag filter patterns preserving exact YAML declaration order for
/// GitHub Actions `!` negation semantics in release cost inspection (Round-12 P2-4, Round-13 P2-2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PushBranchFilterInspection {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub branches: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub branches_ignore: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags_ignore: Vec<String>,
}

/// Complete pinned CI workflow inspection artifact pairing [`WorkflowInventoryEntry`] with
/// per-job structured metadata ([`CiJobInspection`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ParsedCiWorkflow {
    pub provider: CiWorkflowProviderKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workflow_name: Option<String>,
    pub inventory: WorkflowInventoryEntry,
    #[serde(default)]
    pub job_inspections: BTreeMap<String, CiJobInspection>,
    /// Ordered `on.push` filter patterns preserving YAML list order for `!` negations (Round-12 P2-4).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub push_branch_filters: Vec<PushBranchFilterInspection>,
    /// Upstream workflow names/paths declared by cross-workflow triggers (e.g. `on.workflow_run.workflows`)
    /// so retirement planning suppresses edits on any workflow still depended on by a retained
    /// downstream workflow (Round-26 Spec P1-3).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstream_workflow_dependencies: Vec<String>,
}

/// Explicit operator acknowledgments supplied to [`plan_ci_migration`] (Spec §4.1–§4.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CiMigrationOperatorAcknowledgments {
    /// Acknowledge architecture parity changes (e.g. `x86_64 -> arm64`) globally across jobs.
    #[serde(default)]
    pub acknowledge_architecture_change: bool,
    /// Per-job architecture change acknowledgments keyed by `"<workflow_path>:<job_id>"`.
    #[serde(default)]
    pub acknowledged_architecture_jobs: BTreeSet<String>,
    /// Acknowledge verification target parity changes (e.g. `ProposedMerge -> PullRequestHead`) globally.
    #[serde(default)]
    pub acknowledge_verification_target_change: bool,
    /// Per-job verification target acknowledgments keyed by `"<workflow_path>:<job_id>"`.
    #[serde(default)]
    pub acknowledged_verification_target_jobs: BTreeSet<String>,
    /// Acknowledge that unrestricted `on: pull_request` triggers (no `branches:` filter) are
    /// narrowed to TSF PR Brakes targeting the configured `base_branch` (P1-5).
    #[serde(default)]
    pub acknowledge_pr_base_branch_scope: bool,
    /// Acknowledge artifact upload condition changes (e.g. `always()` or `success()` uploads
    /// replaced by failure-only `artifacts_on_failure`) globally across jobs (P1-7).
    #[serde(default)]
    pub acknowledge_artifact_condition_change: bool,
    /// Per-job artifact upload condition acknowledgments keyed by `"<workflow_path>:<job_id>"` (P1-7).
    #[serde(default)]
    pub acknowledged_artifact_condition_jobs: BTreeSet<String>,
    /// Explicit per-workflow `workflow_dispatch` disposition keyed by `workflow_path`
    /// (required before proposing [`CiWorkflowEdit::RetireWorkflow`] or [`CiWorkflowEdit::RetireJob`]
    /// on a workflow declaring `workflow_dispatch`).
    #[serde(default)]
    pub workflow_dispatch_dispositions: BTreeMap<String, WorkflowDispatchDisposition>,
}

impl CiMigrationOperatorAcknowledgments {
    fn is_arch_acknowledged(&self, workflow_path: &str, job_id: &str) -> bool {
        self.acknowledge_architecture_change
            || self
                .acknowledged_architecture_jobs
                .contains(&format!("{workflow_path}:{job_id}"))
    }

    fn is_verification_target_acknowledged(&self, workflow_path: &str, job_id: &str) -> bool {
        self.acknowledge_verification_target_change
            || self
                .acknowledged_verification_target_jobs
                .contains(&format!("{workflow_path}:{job_id}"))
    }

    fn is_artifact_condition_acknowledged(&self, workflow_path: &str, job_id: &str) -> bool {
        self.acknowledge_artifact_condition_change
            || self
                .acknowledged_artifact_condition_jobs
                .contains(&format!("{workflow_path}:{job_id}"))
    }
}

/// Default PR verification target aligned with live TSF PR Brakes execution
/// (`tsf-workflows/src/workitem/check.rs` checks out `PullRequestHead`) (P1-6).
fn default_pr_verification_target() -> VerificationTarget {
    VerificationTarget::PullRequestHead
}

fn default_true_planner() -> bool {
    true
}

fn default_planner_capacity_groups() -> BTreeMap<String, CapacityGroupBudget> {
    CapacityBudget::default().capacity_groups
}

fn default_planner_project_max_timeout_minutes() -> u32 {
    HOST_MAX_TIMEOUT_MINUTES
}

/// Pure deterministic input for [`plan_ci_migration`] (Spec §4.1–§4.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CiMigrationPlanInput {
    /// Pinned CI workflows inspected at `base_sha`.
    pub workflows: Vec<ParsedCiWorkflow>,
    /// Candidate repository `.tsf.toml` (`version = 1` or `version = 2`).
    pub repo_config: RepoConfig,
    /// Live-inspected host Execution platform descriptors (`verified: true` only when probed).
    pub host_platforms: Vec<RunnerPlatformDescriptor>,
    /// Host capacity group budgets passed directly to canonical [`resolve_execution_plan`].
    #[serde(default = "default_planner_capacity_groups")]
    pub capacity_groups: BTreeMap<String, CapacityGroupBudget>,
    /// Project timeout ceiling (minutes) passed to canonical [`resolve_execution_plan`].
    #[serde(default = "default_planner_project_max_timeout_minutes")]
    pub project_max_timeout_minutes: u32,
    /// Verification target used by TSF Brakes for pull requests.
    #[serde(default = "default_pr_verification_target")]
    pub pr_verification_target: VerificationTarget,
    /// Whether host-owned `[projects.ci] publish_base_checks` is enabled for post-merge base pushes.
    #[serde(default)]
    pub publish_base_checks: bool,
    /// Explicit operator parity acknowledgments.
    #[serde(default)]
    pub acknowledgments: CiMigrationOperatorAcknowledgments,
    /// Whether to synthesize fail-closed `proposed_edits` for CI retirement (PR #2).
    #[serde(default = "default_true_planner")]
    pub include_proposed_edits: bool,
    /// Optional observed hosted CI duration (minutes/run) per workflow path (P2-6).
    /// When absent, release cost advisories explicitly label their duration as a fallback
    /// heuristic estimate.
    #[serde(default)]
    pub observed_release_minutes: BTreeMap<String, u32>,
    /// Independently inspected repository default branch (e.g. from Git remote HEAD / snapshot
    /// metadata) used to evaluate default-branch release cost advisories so editing `[git]
    /// base_branch` in a candidate `.tsf.toml` cannot suppress a `push:<default_branch>` release
    /// advisory (Round-16 Standards P2-1). Falls back to `repo_config.git.base_branch` only when
    /// omitted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_default_branch: Option<String>,
}

/// Fail-closed errors returned by [`plan_ci_migration`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CiMigrationPlanError {
    #[error("invalid candidate .tsf.toml: {0}")]
    InvalidRepoConfig(String),

    #[error("duplicate workflow path '{path}' in CI migration planner input")]
    DuplicateWorkflow { path: String },

    #[error("workflow '{path}' job '{job_id}' is missing structured CiJobInspection metadata")]
    MissingJobInspection { path: String, job_id: String },

    #[error("generated CI migration plan failed fail-closed validation: {0}")]
    ValidationFailed(#[from] CiMigrationValidationError),

    #[error("failed to compute canonical CI coverage digest: {0}")]
    Serialization(String),
}

const SPECIALIZED_CAPABILITIES: &[&str] = &[
    "playwright-chromium",
    "docker-build",
    "docker-run",
    "container-verify",
    "xcode",
    "ios-simulator",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResponsibilityKind {
    PosixTest,
    ExeProbe,
    CargoFetchLocked,
    Other,
    /// Unrecognized external CLI falling through to the generic `cmd:<exe>` responsibility.
    /// Still matches identically if `.tsf.toml` explicitly replicates the exact command, while
    /// marking any unmigrated surviving sibling job as opaque in `synthesize_fail_closed_proposed_edits`
    /// so partial `RetireJob` proposals are suppressed (Round-42 Spec P1-3).
    UnrecognizedExternalCommand,
    UnsupportedBarrier,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExtractedResponsibility {
    kind: ResponsibilityKind,
    key: String,
    /// Set ONLY for typed `xcodebuild test-without-building` invocations so the
    /// `test-without-building` <-> `test` equivalence rule NEVER runs substring replacement on
    /// arbitrary commands like `grep -F '|xcodebuild:test-without-building'` (Round-19 Spec P1-9).
    xcode_test_equivalent_key: Option<String>,
    /// `true` if this candidate responsibility is the first emitted command after freshly entering
    /// its working directory (at check start or after a `cd` that changed directories). Used to
    /// prove directory re-entry after a deferred `working-directory` setup step (Round-35 Spec P1-6).
    reentered_cwd_before_cmd: bool,
    /// `true` on a workflow responsibility that satisfied an immediately preceding deferred
    /// `PrebakedSetupIgnored` step in the same non-root `working-directory` by starting a fresh
    /// step (re-resolving the directory path from workspace root). Matching candidates MUST also
    /// freshly enter that directory before executing this responsibility (Round-35 Spec P1-6).
    requires_cwd_reentry: bool,
}

struct ResolvedCheckGroupCandidate<'a> {
    group: &'a CheckGroupConfig,
    platform: &'a RunnerPlatformDescriptor,
    effective_os: String,
    declared_capabilities: BTreeSet<String>,
    responsibilities: Vec<ExtractedResponsibility>,
    /// `true` if `[preflight]` or `prep_commands` executed any unproven state-changing or
    /// unsupported command (Round-16 Spec P1-1, Round-18 Spec P1-3).
    has_unproven_prep_mutation: bool,
}

/// Resolve branch-aware checkout targets (`CheckoutRefSpec::RepositoryDefaultBranch`) and
/// workflow identity metadata on a parsed workflow into a canonical [`WorkflowInventoryEntry`].
///
/// Shared identically by [`plan_ci_migration`] AND `tsf-adapters::onboarding_receipt` so live
/// workspace re-inspection compares the EXACT branch-resolved `checkout_target` alongside every
/// other workflow inventory field (Round-19 Standards P2-1 & Round-30 Standards P1-1).
pub fn resolve_workflow_inventory_for_branches(
    wf: &ParsedCiWorkflow,
    base_branch: &str,
    inspected_repo_default_branch: Option<&str>,
) -> WorkflowInventoryEntry {
    let has_pr_trigger = wf
        .inventory
        .triggers
        .iter()
        .any(|t| matches!(t, TriggerSelector::PullRequest { .. }));
    let mut resolved_inv = wf.inventory.clone();
    if resolved_inv.workflow_name.is_none() {
        resolved_inv.workflow_name = wf.workflow_name.clone();
    }
    if resolved_inv.upstream_workflow_dependencies.is_empty()
        && !wf.upstream_workflow_dependencies.is_empty()
    {
        resolved_inv.upstream_workflow_dependencies = wf.upstream_workflow_dependencies.clone();
    }
    for job_id in &wf.inventory.jobs {
        if let Some(job) = wf.job_inspections.get(job_id) {
            let job_resps = extract_job_responsibilities(job);
            if job.has_opaque_command
                || !job.unsupported_shells.is_empty()
                || !job.unsupported_action_inputs.is_empty()
                || job_resps.iter().any(|r| {
                    matches!(
                        r.kind,
                        ResponsibilityKind::UnsupportedBarrier
                            | ResponsibilityKind::UnrecognizedExternalCommand
                    )
                })
            {
                resolved_inv.opaque_jobs.insert(job_id.clone());
            }
            let evaluated_checkouts = evaluate_job_checkout_targets_for_base_branch(
                job,
                has_pr_trigger,
                base_branch,
                inspected_repo_default_branch,
            );
            if !evaluated_checkouts.is_empty() {
                let distinct: BTreeSet<VerificationTarget> = evaluated_checkouts
                    .iter()
                    .flatten()
                    .copied()
                    .collect();
                if !evaluated_checkouts.iter().any(Option::is_none) && distinct.len() == 1 {
                    if let Some(target) = distinct.into_iter().next() {
                        resolved_inv.checkout_target.insert(job_id.clone(), target);
                    }
                } else {
                    resolved_inv.checkout_target.remove(job_id);
                }
            }
        }
    }
    resolved_inv
}

/// Pure deterministic CI migration planner shared identically by `repo_onboarding` Interactive
/// Agent Session turns and the Operator console deterministic wizard (Spec §4.1–§4.3, ADR-0022).
///
/// Guarantees:
/// - Zero I/O, zero `HashMap`/`HashSet`, 100% deterministic ordering and digest calculation.
/// - Resolves every Check group through canonical [`resolve_execution_plan`] so coverage binds
///   to the exact same verified Execution platform & architecture as actual dry-run admission.
/// - Requires complete positive evidence across all §4.1 parity axes (host platform admission,
///   100% non-setup step/responsibility coverage, artifact path containment, complete trigger
///   coverage, architecture parity/acknowledgment, and verification-target parity/acknowledgment)
///   BEFORE assigning `CiDisposition::Migrated`; any unmet parity requirement stays `Blocked`.
/// - Emits advisory-only [`ReleaseCostAdvisory`] entries for high-cost default-branch release
///   workflows and NEVER targets release/advisory workflows in `proposed_edits`.
/// - Validates the resulting [`CiMigrationPlan`] via [`validate_ci_migration_plan`] before returning.
pub fn plan_ci_migration(
    input: &CiMigrationPlanInput,
) -> Result<CiMigrationPlan, CiMigrationPlanError> {
    input
        .repo_config
        .validate()
        .map_err(|e| CiMigrationPlanError::InvalidRepoConfig(e.to_string()))?;

    let mut workflows_by_path: BTreeMap<&str, &ParsedCiWorkflow> = BTreeMap::new();
    for wf in &input.workflows {
        if workflows_by_path
            .insert(wf.inventory.path.as_str(), wf)
            .is_some()
        {
            return Err(CiMigrationPlanError::DuplicateWorkflow {
                path: wf.inventory.path.clone(),
            });
        }
        for job_id in &wf.inventory.jobs {
            if !wf.job_inspections.contains_key(job_id) {
                return Err(CiMigrationPlanError::MissingJobInspection {
                    path: wf.inventory.path.clone(),
                    job_id: job_id.clone(),
                });
            }
        }
    }

    let platforms_by_id: BTreeMap<&str, &RunnerPlatformDescriptor> = input
        .host_platforms
        .iter()
        .map(|p| (p.id.as_str(), p))
        .collect();

    // Resolve each candidate `.tsf.toml` Check group via canonical `resolve_execution_plan`
    // so platform selection and capacity-group admission match actual execution 100% (P1-2).
    let effective_groups = input.repo_config.effective_check_groups();
    let mut resolved_groups: Vec<ResolvedCheckGroupCandidate<'_>> = Vec::new();
    for group in &effective_groups {
        let req = group.effective_requirements(&input.repo_config.runner);
        if let Ok(plan) = resolve_execution_plan(
            &req,
            &input.host_platforms,
            &input.capacity_groups,
            input.project_max_timeout_minutes,
            Some(req.timeout_minutes),
        ) && let Some(&platform) = platforms_by_id.get(plan.platform_id.as_str())
        {
            let preflight_cmds: &[String] = input
                .repo_config
                .preflight
                .as_ref()
                .map(|p| p.commands.as_slice())
                .unwrap_or(&[]);
            let group_cmds: Vec<String> = group.checks.iter().map(|c| c.cmd.clone()).collect();
            let (responsibilities, has_unproven_prep_mutation) = extract_group_responsibilities(
                preflight_cmds,
                &group.prep_commands,
                &group_cmds,
            );
            let mut declared_caps: BTreeSet<String> =
                req.requires.iter().map(|c| c.as_str().to_string()).collect();
            declared_caps.insert(req.os.clone());
            // For v1 `macos-xcode` compatibility, infer `ios-simulator` when `[simulator]`
            // devices are configured or check commands invoke `simctl` on a verified macOS
            // platform providing `ios-simulator`.
            if req.os == "macos"
                && (group_cmds.iter().any(|c| c.to_ascii_lowercase().contains("simctl"))
                    || input
                        .repo_config
                        .simulator
                        .as_ref()
                        .is_some_and(|s| !s.devices.is_empty()))
                && platform_has_capability(platform, "ios-simulator")
            {
                declared_caps.insert("ios-simulator".to_string());
            }
            resolved_groups.push(ResolvedCheckGroupCandidate {
                group,
                platform,
                effective_os: req.os,
                declared_capabilities: declared_caps,
                responsibilities,
                has_unproven_prep_mutation,
            });
        }
    }

    let base_branch = input.repo_config.git.base_branch.trim();
    // Round-16 Standards P2-1: Evaluate default-branch release cost advisories against the
    // independently inspected repository default branch (falling back to candidate `base_branch`
    // only when not provided) so changing `[git] base_branch = "develop"` cannot hide a
    // `push:main` release workflow advisory!
    let inspected_repo_default_branch = input
        .repo_default_branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let advisory_default_branch = inspected_repo_default_branch.unwrap_or(base_branch);
    let mut inventory = Vec::with_capacity(workflows_by_path.len());
    let mut resolved_inventory_by_path: BTreeMap<&str, WorkflowInventoryEntry> = BTreeMap::new();
    let mut coverage_entries: Vec<CiCoverageEntry> = Vec::new();
    let mut advisories: Vec<ReleaseCostAdvisory> = Vec::new();

    for wf in workflows_by_path.values() {
        let has_pr_trigger = wf
            .inventory
            .triggers
            .iter()
            .any(|t| matches!(t, TriggerSelector::PullRequest { .. }));
        // Round-19 Standards P2-1 & Round-30 Standards P1-1: Resolve branch-aware
        // `CheckoutRefSpec::RepositoryDefaultBranch` via shared `resolve_workflow_inventory_for_branches`!
        let resolved_inv = resolve_workflow_inventory_for_branches(
            wf,
            base_branch,
            inspected_repo_default_branch,
        );
        inventory.push(resolved_inv.clone());
        resolved_inventory_by_path.insert(wf.inventory.path.as_str(), resolved_inv);

        if let Some(advisory) = inspect_release_cost_advisory(
            wf,
            advisory_default_branch,
            input.observed_release_minutes.get(&wf.inventory.path).copied(),
        ) {
            advisories.push(advisory);
        }

        let is_manual_dispatch_only = !wf.inventory.triggers.is_empty()
            && wf.inventory.triggers.iter().all(|t| {
                matches!(
                    t,
                    TriggerSelector::WorkflowDispatch | TriggerSelector::Schedule { .. }
                )
            });

        let required_triggers: Vec<&TriggerSelector> = wf
            .inventory
            .triggers
            .iter()
            .filter(|t| !matches!(t, TriggerSelector::WorkflowDispatch))
            .collect();

        // P2-3: Evaluate revision parity per applicable trigger — push-only workflows execute on
        // `BaseBranch`, whereas workflows with `pull_request` triggers execute on `pr_verification_target`.
        let effective_verification_target = if has_pr_trigger {
            input.pr_verification_target
        } else {
            VerificationTarget::BaseBranch
        };

        for job_id in &wf.inventory.jobs {
            let job = &wf.job_inspections[job_id];
            let inv_arch = wf
                .inventory
                .runs_on_arch
                .get(job_id)
                .cloned()
                .unwrap_or_else(|| job.target_arch.clone());
            let inv_checkout = wf.inventory.checkout_target.get(job_id).copied();

            // 1. Retained classification: release/deploy workflows, multi-OS matrices,
            //    external deployment secrets, deployment environments, or manual-only workflows.
            if wf.inventory.is_release_workflow
                || job.is_release_or_deploy
                || job.is_multi_os_matrix
                || !job.external_secrets_referenced.is_empty()
                || job.environment.is_some()
                || is_manual_dispatch_only
            {
                coverage_entries.push(CiCoverageEntry {
                    workflow_path: wf.inventory.path.clone(),
                    job_id: job_id.clone(),
                    disposition: CiDisposition::Retained,
                    target_check_group: None,
                    target_platform_id: None,
                    target_image_revision: None,
                    architecture_parity: ArchitectureParity {
                        source_arch: inv_arch.clone(),
                        target_arch: inv_arch,
                        execution_mode: ArchitectureExecutionMode::Native,
                        operator_acknowledged: true,
                    },
                    verification_target: inv_checkout.unwrap_or(VerificationTarget::BaseBranch),
                    verification_target_operator_acknowledged: false,
                    covered_triggers: BTreeSet::new(),
                    trigger_parity_notes: Vec::new(),
                    covered_artifacts: BTreeSet::new(),
                    artifact_parity_notes: Vec::new(),
                    blocking_reason: None,
                });
                continue;
            }

            // 1b. P1-5: Single-OS multi-variant `strategy.matrix` (e.g. Python 3.11/3.12 or Node
            //     20/22) MUST NEVER collapse into a single `Migrated` Check group without proving
            //     every matrix variant is individually covered — fail closed to `Blocked`!
            if job.has_matrix && job.has_multi_variant_matrix {
                coverage_entries.push(CiCoverageEntry {
                    workflow_path: wf.inventory.path.clone(),
                    job_id: job_id.clone(),
                    disposition: CiDisposition::Blocked,
                    target_check_group: None,
                    target_platform_id: None,
                    target_image_revision: None,
                    architecture_parity: ArchitectureParity {
                        source_arch: inv_arch.clone(),
                        target_arch: inv_arch,
                        execution_mode: ArchitectureExecutionMode::Native,
                        operator_acknowledged: false,
                    },
                    verification_target: effective_verification_target,
                    verification_target_operator_acknowledged: false,
                    covered_triggers: BTreeSet::new(),
                    trigger_parity_notes: Vec::new(),
                    covered_artifacts: BTreeSet::new(),
                    artifact_parity_notes: Vec::new(),
                    blocking_reason: Some(format!(
                        "job '{job_id}' defines a multi-variant strategy.matrix whose individual variants cannot be proven covered by a single check group"
                    )),
                });
                continue;
            }

            // 1c. Round-12 P1-6, Round-13 Spec P1-4/P1-5/P2-1, & Round-14 Spec P1-6: Job-level
            //     `container:`, `services:`, `actions/download-artifact` cross-job transfer, `!`
            //     artifact exclusions, unproven toolchain version-file/dynamic pins, and
            //     unsupported `actions/checkout` options (`submodules`, `sparse-checkout`, `lfs`,
            //     custom `path`) MUST fail closed to `Blocked`!
            if job.container_image.is_some()
                || !job.services.is_empty()
                || job.has_artifact_download
                || job.has_artifact_exclusions
                || !job.unproven_toolchain_pins.is_empty()
                || !job.unsupported_checkout_options.is_empty()
                || !job.unsupported_shells.is_empty()
                || !job.unsupported_action_inputs.is_empty()
            {
                let mut env_parts = Vec::new();
                if let Some(ref img) = job.container_image {
                    env_parts.push(format!("container='{img}'"));
                }
                if !job.services.is_empty() {
                    let svc_list: Vec<String> = job
                        .services
                        .iter()
                        .map(|(k, v)| format!("{k}({v})"))
                        .collect();
                    env_parts.push(format!("services=[{}]", svc_list.join(", ")));
                }
                if job.has_artifact_download {
                    env_parts.push("actions/download-artifact cross-job artifact transfer".to_string());
                }
                if job.has_artifact_exclusions {
                    env_parts.push("upload-artifact '!' exclusion patterns".to_string());
                }
                if !job.unproven_toolchain_pins.is_empty() {
                    env_parts.push(format!(
                        "unproven toolchain pins=[{}]",
                        job.unproven_toolchain_pins.join(", ")
                    ));
                }
                if !job.unsupported_checkout_options.is_empty() {
                    env_parts.push(format!(
                        "unsupported actions/checkout options=[{}]",
                        job.unsupported_checkout_options.join(", ")
                    ));
                }
                if !job.unsupported_shells.is_empty() {
                    env_parts.push(format!(
                        "unsupported shell=[{}]",
                        job.unsupported_shells.join(", ")
                    ));
                }
                if !job.unsupported_action_inputs.is_empty() {
                    env_parts.push(format!(
                        "unsupported action inputs=[{}]",
                        job.unsupported_action_inputs.join(", ")
                    ));
                }
                coverage_entries.push(CiCoverageEntry {
                    workflow_path: wf.inventory.path.clone(),
                    job_id: job_id.clone(),
                    disposition: CiDisposition::Blocked,
                    target_check_group: None,
                    target_platform_id: None,
                    target_image_revision: None,
                    architecture_parity: ArchitectureParity {
                        source_arch: inv_arch.clone(),
                        target_arch: inv_arch,
                        execution_mode: ArchitectureExecutionMode::Native,
                        operator_acknowledged: false,
                    },
                    verification_target: effective_verification_target,
                    verification_target_operator_acknowledged: false,
                    covered_triggers: BTreeSet::new(),
                    trigger_parity_notes: Vec::new(),
                    covered_artifacts: BTreeSet::new(),
                    artifact_parity_notes: Vec::new(),
                    blocking_reason: Some(format!(
                        "job '{job_id}' declares unmodeled execution requirement ({}) that cannot be proven satisfied by TSF check groups",
                        env_parts.join(", ")
                    )),
                });
                continue;
            }

            // 2. Check whether ANY verified, capacity-admissible host Execution platform satisfies
            //    this job's OS + inferred capabilities via canonical `resolve_execution_plan` (P1-2, P2-2).
            //    P2-2: Never lock into ARM64-only (`arch: None`) when an explicitly `x86_64` Check group
            //    or `x86_64`-only host is available!
            let matching_group_platform = resolved_groups.iter().find_map(|cand| {
                (cand.effective_os.eq_ignore_ascii_case(&job.target_os)
                    && job
                        .inferred_capabilities
                        .iter()
                        .all(|cap| platform_has_capability(cand.platform, cap)))
                .then_some(cand.platform)
            });

            let host_platform: &RunnerPlatformDescriptor = if let Some(p) = matching_group_platform {
                p
            } else {
                let mut candidate_arches: Vec<Option<String>> = vec![None];
                if matches!(inv_arch.as_str(), "x86_64" | "arm64") {
                    candidate_arches.push(Some(inv_arch.clone()));
                }
                for cand in &resolved_groups {
                    if cand.effective_os.eq_ignore_ascii_case(&job.target_os) {
                        let a = Some(cand.platform.arch.clone());
                        if !candidate_arches.contains(&a) {
                            candidate_arches.push(a);
                        }
                    }
                }
                let mut resolved_plat: Option<&RunnerPlatformDescriptor> = None;
                let mut last_err: Option<String> = None;
                for try_arch in candidate_arches {
                    let job_req = PortableRunnerRequirements {
                        os: job.target_os.clone(),
                        arch: try_arch,
                        resources: if job.target_os.eq_ignore_ascii_case("macos") {
                            RunnerResourceTier::MacosSlot
                        } else {
                            RunnerResourceTier::Standard
                        },
                        requires: job
                            .inferred_capabilities
                            .iter()
                            .map(|c| RunnerCapability(c.clone()))
                            .collect(),
                        timeout_minutes: DEFAULT_V1_RUNNER_TIMEOUT_MINUTES,
                        caches: BTreeSet::new(),
                    };
                    match resolve_execution_plan(
                        &job_req,
                        &input.host_platforms,
                        &input.capacity_groups,
                        input.project_max_timeout_minutes,
                        Some(DEFAULT_V1_RUNNER_TIMEOUT_MINUTES),
                    ) {
                        Ok(plan) => {
                            if let Some(&plat) = platforms_by_id.get(plan.platform_id.as_str()) {
                                resolved_plat = Some(plat);
                                break;
                            }
                        }
                        Err(err) => {
                            if last_err.is_none() {
                                last_err = Some(err.to_string());
                            }
                        }
                    }
                }
                match resolved_plat {
                    Some(p) => p,
                    None => {
                        coverage_entries.push(CiCoverageEntry {
                            workflow_path: wf.inventory.path.clone(),
                            job_id: job_id.clone(),
                            disposition: CiDisposition::Blocked,
                            target_check_group: None,
                            target_platform_id: None,
                            target_image_revision: None,
                            architecture_parity: ArchitectureParity {
                                source_arch: inv_arch.clone(),
                                target_arch: inv_arch,
                                execution_mode: ArchitectureExecutionMode::Native,
                                operator_acknowledged: false,
                            },
                            verification_target: effective_verification_target,
                            verification_target_operator_acknowledged: false,
                            covered_triggers: BTreeSet::new(),
                            trigger_parity_notes: Vec::new(),
                            covered_artifacts: BTreeSet::new(),
                            artifact_parity_notes: Vec::new(),
                            blocking_reason: Some(format!(
                                "no verified admissible host Execution platform for job '{job_id}': {}",
                                last_err.unwrap_or_else(|| "no matching execution platform".into())
                            )),
                        });
                        continue;
                    }
                }
            };

            // 3. Extract ALL non-setup verification responsibilities for this job (P1-3, P1-4).
            let job_responsibilities = extract_job_responsibilities(job);
            if job_responsibilities.is_empty() {
                coverage_entries.push(CiCoverageEntry {
                    workflow_path: wf.inventory.path.clone(),
                    job_id: job_id.clone(),
                    disposition: CiDisposition::Blocked,
                    target_check_group: None,
                    target_platform_id: None,
                    target_image_revision: None,
                    architecture_parity: ArchitectureParity {
                        source_arch: inv_arch,
                        target_arch: host_platform.arch.clone(),
                        execution_mode: ArchitectureExecutionMode::Native,
                        operator_acknowledged: false,
                    },
                    verification_target: effective_verification_target,
                    verification_target_operator_acknowledged: false,
                    covered_triggers: BTreeSet::new(),
                    trigger_parity_notes: Vec::new(),
                    covered_artifacts: BTreeSet::new(),
                    artifact_parity_notes: Vec::new(),
                    blocking_reason: Some(format!(
                        "job '{job_id}' declares no verifiable non-setup check responsibilities to prove migration parity"
                    )),
                });
                continue;
            }

            let inv_artifacts = wf
                .inventory
                .artifact_steps
                .get(job_id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);

            let job_arch_acked = input
                .acknowledgments
                .is_arch_acknowledged(&wf.inventory.path, job_id);
            match match_check_group_for_job(
                job,
                &inv_arch,
                job_arch_acked,
                &job_responsibilities,
                inv_artifacts,
                &resolved_groups,
            ) {
                CheckGroupMatchOutcome::Matched {
                    candidate,
                    covered_artifacts,
                    mut artifact_parity_notes,
                } => {
                    let target_arch = candidate.platform.arch.clone();
                    let arch_acked = !inv_arch.trim().is_empty()
                        && (inv_arch == target_arch || job_arch_acked);
                    let target_acked = input
                        .acknowledgments
                        .is_verification_target_acknowledged(&wf.inventory.path, job_id);
                    let artifact_cond_acked = input
                        .acknowledgments
                        .is_artifact_condition_acknowledged(&wf.inventory.path, job_id);
                    let (covered_triggers, trigger_parity_notes) = compute_trigger_parity(
                        &wf.inventory.triggers,
                        base_branch,
                        input.publish_base_checks,
                        input.acknowledgments.acknowledge_pr_base_branch_scope,
                    );

                    // P1-6, P1-7, P2-3: Enforce EVERY §4.1 parity requirement BEFORE assigning `Migrated`!
                    let mut unmet_parity: Vec<String> = Vec::new();
                    if inv_arch.trim().is_empty() || inv_arch == "unknown" {
                        unmet_parity.push(format!(
                            "missing or unknown source runs-on architecture ('{inv_arch}')"
                        ));
                    } else if inv_arch != target_arch && !arch_acked {
                        unmet_parity.push(format!(
                            "architecture parity change ({inv_arch} -> {target_arch}) requires explicit operator acknowledgment"
                        ));
                    }

                    // P1-3 (Round-4): Inspect EVERY `actions/checkout` step for external
                    // `with.repository`, non-root `with.path`, or multiple checkouts!
                    let mut checkout_step_count = 0usize;
                    for step in &job.steps {
                        let Some(ref uses) = step.uses else {
                            continue;
                        };
                        if !uses.to_ascii_lowercase().contains("actions/checkout") {
                            continue;
                        }
                        checkout_step_count += 1;
                        if step.checkout_is_foreign_repo {
                            let repo_label = step
                                .with_inputs
                                .get("repository")
                                .map(String::as_str)
                                .unwrap_or("<external>");
                            unmet_parity.push(format!(
                                "actions/checkout targets external repository '{repo_label}' which single-repo TSF verification cannot replicate"
                            ));
                        }
                        if let Some(path_val) = step
                            .with_inputs
                            .get("path")
                            .map(|s| s.trim())
                            .filter(|s| !s.is_empty())
                            && normalize_rel_dir(path_val).as_deref() != Some(".")
                        {
                            unmet_parity.push(format!(
                                "actions/checkout uses non-root path '{path_val}' which standard TSF root checkout does not replicate"
                            ));
                        }
                    }
                    if checkout_step_count > 1 {
                        unmet_parity.push(format!(
                            "job declares {checkout_step_count} actions/checkout steps (multiple worktree checkouts) which single-repo TSF checkout does not replicate"
                        ));
                    }

                    // P1-6, P1-7, & Round-18 Standards P1-1: Evaluate EVERY actions/checkout step's
                    // `with.ref:` against the repository's ACTUAL configured `base_branch` AND
                    // independently inspected `repo_default_branch` (never assuming `default_branch`
                    // equals candidate `[git] base_branch`!).
                    let evaluated_checkouts = evaluate_job_checkout_targets_for_base_branch(
                        job,
                        has_pr_trigger,
                        base_branch,
                        input
                            .repo_default_branch
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty()),
                    );
                    let effective_checkout_targets: &[Option<VerificationTarget>] =
                        if !evaluated_checkouts.is_empty() {
                            &evaluated_checkouts
                        } else {
                            &job.checkout_targets
                        };
                    let has_ambiguous_or_custom_checkout = effective_checkout_targets
                        .iter()
                        .any(Option::is_none)
                        || {
                            let distinct: BTreeSet<VerificationTarget> = effective_checkout_targets
                                .iter()
                                .flatten()
                                .copied()
                                .collect();
                            distinct.len() > 1
                        };
                    let resolved_inv_checkout = if !evaluated_checkouts.is_empty() {
                        let distinct: BTreeSet<VerificationTarget> = evaluated_checkouts
                            .iter()
                            .flatten()
                            .copied()
                            .collect();
                        if !evaluated_checkouts.iter().any(Option::is_none) && distinct.len() == 1 {
                            distinct.into_iter().next()
                        } else {
                            None
                        }
                    } else {
                        inv_checkout
                    };
                    if has_ambiguous_or_custom_checkout && !target_acked {
                        unmet_parity.push(format!(
                            "job declares custom/unrecognized (relative to base_branch '{base_branch}') or multiple distinct actions/checkout targets requiring explicit verification_target operator acknowledgment"
                        ));
                    } else {
                        match resolved_inv_checkout {
                            Some(expected_target) => {
                                if expected_target != effective_verification_target && !target_acked
                                {
                                    unmet_parity.push(format!(
                                        "verification_target {:?} differs from inventoried checkout_target {:?} without operator acknowledgment",
                                        effective_verification_target, expected_target
                                    ));
                                }
                            }
                            None => {
                                if !target_acked {
                                    unmet_parity.push(
                                        "missing or unrecognized inventoried checkout_target requires explicit verification_target operator acknowledgment"
                                            .to_string(),
                                    );
                                }
                            }
                        }
                    }

                    // P1-7: Upload-condition parity (`always()`, `success()`, custom `if:`) vs
                    // failure-only `.tsf.toml` `artifacts_on_failure`!
                    for upload in &job.artifact_uploads {
                        if upload.condition != CiArtifactUploadCondition::FailureOnly {
                            if artifact_cond_acked {
                                artifact_parity_notes.push(format!(
                                    "'{}' upload condition ({:?}) narrowed to artifacts_on_failure (operator acknowledged)",
                                    upload.path, upload.condition
                                ));
                            } else {
                                unmet_parity.push(format!(
                                    "artifact '{}' uploads under {:?} condition, which is not satisfied by failure-only artifacts_on_failure without explicit operator acknowledgment",
                                    upload.path, upload.condition
                                ));
                            }
                        }
                    }

                    // P2-3: Ensure resolved host platform has a non-empty image_revision so v2
                    // enrollment validation can bind strictly to it.
                    if candidate.platform.image_revision.trim().is_empty() {
                        unmet_parity.push(format!(
                            "resolved platform '{}' has empty image_revision",
                            candidate.platform.id.as_str()
                        ));
                    }

                    let missing_triggers: Vec<String> = required_triggers
                        .iter()
                        .filter(|t| !covered_triggers.contains(*t))
                        .map(|t| format!("{t:?}"))
                        .collect();
                    if !missing_triggers.is_empty() {
                        unmet_parity.push(format!(
                            "uncovered workflow triggers [{}]",
                            missing_triggers.join(", ")
                        ));
                    }
                    if trigger_parity_notes.is_empty() {
                        unmet_parity.push("no covered workflow triggers".to_string());
                    }

                    if unmet_parity.is_empty() {
                        coverage_entries.push(CiCoverageEntry {
                            workflow_path: wf.inventory.path.clone(),
                            job_id: job_id.clone(),
                            disposition: CiDisposition::Migrated,
                            target_check_group: Some(candidate.group.name.clone()),
                            target_platform_id: Some(candidate.platform.id.clone()),
                            target_image_revision: Some(candidate.platform.image_revision.clone()),
                            architecture_parity: ArchitectureParity {
                                source_arch: inv_arch,
                                target_arch,
                                execution_mode: ArchitectureExecutionMode::Native,
                                operator_acknowledged: arch_acked,
                            },
                            verification_target: effective_verification_target,
                            verification_target_operator_acknowledged: target_acked,
                            covered_triggers,
                            trigger_parity_notes,
                            covered_artifacts,
                            artifact_parity_notes,
                            blocking_reason: None,
                        });
                    } else {
                        coverage_entries.push(CiCoverageEntry {
                            workflow_path: wf.inventory.path.clone(),
                            job_id: job_id.clone(),
                            disposition: CiDisposition::Blocked,
                            target_check_group: None,
                            target_platform_id: None,
                            target_image_revision: None,
                            architecture_parity: ArchitectureParity {
                                source_arch: inv_arch,
                                target_arch,
                                execution_mode: ArchitectureExecutionMode::Native,
                                operator_acknowledged: arch_acked,
                            },
                            verification_target: effective_verification_target,
                            verification_target_operator_acknowledged: target_acked,
                            covered_triggers,
                            trigger_parity_notes,
                            covered_artifacts,
                            artifact_parity_notes,
                            blocking_reason: Some(format!(
                                "candidate check group '{}' failed parity gates: {}",
                                candidate.group.name,
                                unmet_parity.join("; ")
                            )),
                        });
                    }
                }
                CheckGroupMatchOutcome::MissingArtifactParity {
                    group_name,
                    missing_artifacts,
                    platform_arch,
                } => {
                    coverage_entries.push(CiCoverageEntry {
                        workflow_path: wf.inventory.path.clone(),
                        job_id: job_id.clone(),
                        disposition: CiDisposition::Blocked,
                        target_check_group: None,
                        target_platform_id: None,
                        target_image_revision: None,
                        architecture_parity: ArchitectureParity {
                            source_arch: inv_arch,
                            target_arch: platform_arch,
                            execution_mode: ArchitectureExecutionMode::Native,
                            operator_acknowledged: false,
                        },
                        verification_target: effective_verification_target,
                        verification_target_operator_acknowledged: false,
                        covered_triggers: BTreeSet::new(),
                        trigger_parity_notes: Vec::new(),
                        covered_artifacts: BTreeSet::new(),
                        artifact_parity_notes: Vec::new(),
                        blocking_reason: Some(format!(
                            "check group '{group_name}' is missing artifacts_on_failure parity for [{}]",
                            missing_artifacts.join(", ")
                        )),
                    });
                }
                CheckGroupMatchOutcome::MissingResponsibilities {
                    best_group_name,
                    missing_responsibilities,
                    platform_arch,
                } => {
                    coverage_entries.push(CiCoverageEntry {
                        workflow_path: wf.inventory.path.clone(),
                        job_id: job_id.clone(),
                        disposition: CiDisposition::Blocked,
                        target_check_group: None,
                        target_platform_id: None,
                        target_image_revision: None,
                        architecture_parity: ArchitectureParity {
                            source_arch: inv_arch,
                            target_arch: platform_arch,
                            execution_mode: ArchitectureExecutionMode::Native,
                            operator_acknowledged: false,
                        },
                        verification_target: effective_verification_target,
                        verification_target_operator_acknowledged: false,
                        covered_triggers: BTreeSet::new(),
                        trigger_parity_notes: Vec::new(),
                        covered_artifacts: BTreeSet::new(),
                        artifact_parity_notes: Vec::new(),
                        blocking_reason: Some(format!(
                            "check group '{best_group_name}' does not cover all verification responsibilities of job '{job_id}': missing [{}]",
                            missing_responsibilities.join(", ")
                        )),
                    });
                }
                CheckGroupMatchOutcome::Uncovered => {
                    let req_list: Vec<&str> =
                        job.inferred_capabilities.iter().map(String::as_str).collect();
                    let resp_list: Vec<&str> =
                        job_responsibilities.iter().map(|r| r.key.as_str()).collect();
                    coverage_entries.push(CiCoverageEntry {
                        workflow_path: wf.inventory.path.clone(),
                        job_id: job_id.clone(),
                        disposition: CiDisposition::Blocked,
                        target_check_group: None,
                        target_platform_id: None,
                        target_image_revision: None,
                        architecture_parity: ArchitectureParity {
                            source_arch: inv_arch,
                            target_arch: host_platform.arch.clone(),
                            execution_mode: ArchitectureExecutionMode::Native,
                            operator_acknowledged: false,
                        },
                        verification_target: effective_verification_target,
                        verification_target_operator_acknowledged: false,
                        covered_triggers: BTreeSet::new(),
                        trigger_parity_notes: Vec::new(),
                        covered_artifacts: BTreeSet::new(),
                        artifact_parity_notes: Vec::new(),
                        blocking_reason: Some(format!(
                            "no .tsf.toml check group covers job '{job_id}' (required capabilities: [{}]; responsibilities: [{}])",
                            req_list.join(", "),
                            resp_list.join(", ")
                        )),
                    });
                }
            }
        }
    }

    // Round-6 P2-3, Round-7 P2-4 & Round-8 P1-8/P2-1: Enforce the live Docker/Tart runner
    // starvation-free per-pattern collector quota (`MAX_COLLECTOR_ARTIFACTS = 16`, guaranteeing
    // `floor(16 / configured_patterns.len()) >= 1` slots per configured pattern) across the union
    // of ALL `Migrated` jobs sharing the same `target_check_group` AND all configured patterns on
    // that Check group!
    let group_globs_by_name: BTreeMap<&str, &[String]> = resolved_groups
        .iter()
        .map(|c| (c.group.name.as_str(), c.group.artifacts_on_failure.as_slice()))
        .collect();
    let mut group_artifact_union: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for entry in &coverage_entries {
        if entry.disposition == CiDisposition::Migrated
            && let Some(ref group_name) = entry.target_check_group
        {
            let set = group_artifact_union.entry(group_name.clone()).or_default();
            for art in &entry.covered_artifacts {
                set.insert(art.clone());
            }
        }
    }
    for entry in &mut coverage_entries {
        if entry.disposition == CiDisposition::Migrated
            && let Some(ref group_name) = entry.target_check_group
            && let Some(arts) = group_artifact_union.get(group_name)
            && !arts.is_empty()
        {
            let configured_globs = group_globs_by_name
                .get(group_name.as_str())
                .copied()
                .unwrap_or(&[]);
            if let Err(cap_err) = validate_group_artifact_collector_quota(
                arts.iter().map(String::as_str),
                configured_globs,
            ) {
                let gname = group_name.clone();
                entry.disposition = CiDisposition::Blocked;
                entry.target_check_group = None;
                entry.target_platform_id = None;
                entry.target_image_revision = None;
                entry.covered_artifacts.clear();
                entry.artifact_parity_notes.clear();
                entry.blocking_reason = Some(format!("check group '{gname}' {cap_err}"));
            }
        }
    }

    let protected_upstream_workflows = collect_protected_upstream_workflow_paths(&inventory);
    for entry in &mut coverage_entries {
        if let Some(dependents) = protected_upstream_workflows.get(entry.workflow_path.as_str()) {
            let deps_list: Vec<&str> = dependents.iter().map(String::as_str).collect();
            entry.trigger_parity_notes.push(format!(
                "workflow retirement suppressed: downstream workflow(s) [{}] depend on '{}' via cross-workflow trigger",
                deps_list.join(", "),
                entry.workflow_path
            ));
        }
    }

    coverage_entries.sort_by(|a, b| {
        a.workflow_path
            .cmp(&b.workflow_path)
            .then_with(|| a.job_id.cmp(&b.job_id))
    });
    advisories.sort_by(|a, b| a.workflow_path.cmp(&b.workflow_path));

    let coverage_matrix_sha256 =
        compute_plan_coverage_matrix_sha256(&inventory, &coverage_entries)
            .map_err(|e| CiMigrationPlanError::Serialization(e.to_string()))?;

    let proposed_edits = if input.include_proposed_edits {
        synthesize_fail_closed_proposed_edits(
            &resolved_inventory_by_path,
            &coverage_entries,
            &advisories,
            &protected_upstream_workflows,
            &input.acknowledgments,
        )
    } else {
        Vec::new()
    };

    let plan = CiMigrationPlan {
        inventory,
        coverage_entries,
        proposed_edits,
        advisories,
        coverage_matrix_sha256,
    };

    validate_ci_migration_plan(&plan)?;
    Ok(plan)
}

/// Provider-agnostic checkout target resolver (Round-3 P1-6, Round-5 P1-3, Round-13 P2-3,
/// Round-18 Standards P1-1).
///
/// Consumes a provider-normalized [`CheckoutRefSpec`] (produced by the CI workflow adapter) and
/// resolves it against the repository's configured `base_branch` and optional independently
/// inspected `repo_default_branch` with zero provider-specific expression strings inside `tsf-policy`.
pub fn resolve_checkout_ref_spec_for_branches(
    spec: &CheckoutRefSpec,
    has_pr_trigger: bool,
    base_branch: Option<&str>,
    repo_default_branch: Option<&str>,
) -> Option<VerificationTarget> {
    match spec {
        CheckoutRefSpec::Default => {
            if has_pr_trigger {
                Some(VerificationTarget::ProposedMerge)
            } else {
                Some(VerificationTarget::BaseBranch)
            }
        }
        CheckoutRefSpec::PullRequestHead => Some(VerificationTarget::PullRequestHead),
        CheckoutRefSpec::BaseBranch => Some(VerificationTarget::BaseBranch),
        CheckoutRefSpec::RepositoryDefaultBranch => {
            // Round-18 Standards P1-1: Map `RepositoryDefaultBranch` to `BaseBranch` ONLY when
            // the independently inspected `repo_default_branch` is present AND matches the
            // candidate `base_branch`!
            let inspected = repo_default_branch.map(str::trim).filter(|s| !s.is_empty())?;
            let candidate = base_branch.map(str::trim).filter(|s| !s.is_empty())?;
            if inspected == candidate {
                Some(VerificationTarget::BaseBranch)
            } else {
                None
            }
        }
        CheckoutRefSpec::ExplicitRef { reference } => {
            let raw_ref = reference.trim();
            let matches_configured_base = base_branch.is_some_and(|bb| {
                let bb = bb.trim();
                !bb.is_empty() && (raw_ref == bb || raw_ref == format!("refs/heads/{bb}"))
            });
            if matches_configured_base {
                Some(VerificationTarget::BaseBranch)
            } else {
                None
            }
        }
        CheckoutRefSpec::UnsupportedExpression => None,
    }
}

/// Backward-compatible wrapper calling [`resolve_checkout_ref_spec_for_branches`] without an
/// independently inspected `repo_default_branch` (so `RepositoryDefaultBranch` fails closed until
/// the planner supplies the inspected default branch).
pub fn resolve_checkout_ref_spec_for_base_branch(
    spec: &CheckoutRefSpec,
    has_pr_trigger: bool,
    base_branch: Option<&str>,
) -> Option<VerificationTarget> {
    resolve_checkout_ref_spec_for_branches(spec, has_pr_trigger, base_branch, None)
}

/// Evaluate every checkout step's provider-normalized [`CheckoutRefSpec`] against the
/// repository's ACTUAL configured `base_branch` and independently inspected `repo_default_branch`
/// (Round-13 Standards P2-3, Round-18 Standards P1-1).
fn evaluate_job_checkout_targets_for_base_branch(
    job: &CiJobInspection,
    has_pr_trigger: bool,
    base_branch: &str,
    repo_default_branch: Option<&str>,
) -> Vec<Option<VerificationTarget>> {
    let mut out = Vec::new();
    for step in &job.steps {
        let is_effective_unconditional = is_effective_unconditional_step(
            step.if_condition.as_deref(),
            step.continue_on_error,
            step.background,
        );
        if let Some(ref spec) = step.checkout_ref {
            let effective_spec = if is_effective_unconditional {
                spec
            } else {
                &CheckoutRefSpec::UnsupportedExpression
            };
            out.push(resolve_checkout_ref_spec_for_branches(
                effective_spec,
                has_pr_trigger,
                Some(base_branch),
                repo_default_branch,
            ));
        } else if step
            .uses
            .as_deref()
            .is_some_and(|u| u.to_ascii_lowercase().contains("actions/checkout"))
        {
            // Fallback for synthetic `CiStepInspection` fixtures without pre-normalized `checkout_ref`.
            let fallback_spec = if !is_effective_unconditional {
                CheckoutRefSpec::UnsupportedExpression
            } else {
                match step
                    .with_inputs
                    .get("ref")
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                {
                    None => CheckoutRefSpec::Default,
                    Some(r) if r.contains("${{") => CheckoutRefSpec::UnsupportedExpression,
                    Some(r) => CheckoutRefSpec::ExplicitRef {
                        reference: r.to_string(),
                    },
                }
            };
            out.push(resolve_checkout_ref_spec_for_branches(
                &fallback_spec,
                has_pr_trigger,
                Some(base_branch),
                repo_default_branch,
            ));
        }
    }
    out
}

fn is_strict_numeric_version_suffix(suffix: &str) -> bool {
    !suffix.is_empty()
        && suffix
            .split(['.', '-'])
            .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
}

fn platform_has_capability(platform: &RunnerPlatformDescriptor, cap: &str) -> bool {
    platform.os.eq_ignore_ascii_case(cap)
        || platform.arch.eq_ignore_ascii_case(cap)
        || platform.capabilities.iter().any(|c| {
            let cs = c.as_str();
            if cs == cap {
                return true;
            }
            if cap == "node" {
                return cs
                    .strip_prefix("node")
                    .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
                    || cs
                        .strip_prefix("node-")
                        .is_some_and(is_strict_numeric_version_suffix);
            }
            if cap == "go" {
                return cs
                    .strip_prefix("go")
                    .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
                    || cs
                        .strip_prefix("go-")
                        .is_some_and(is_strict_numeric_version_suffix);
            }
            if cap == "bun" {
                return cs
                    .strip_prefix("bun")
                    .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
                    || cs
                        .strip_prefix("bun-")
                        .is_some_and(is_strict_numeric_version_suffix);
            }
            false
        })
}

/// Default runner environment inherited by both hosted CI jobs and TSF disposable Runners
/// (Round-14 Spec P1-8: models `CI=true` so `unset CI && ./scripts/verify.sh` never equals
/// `./scripts/verify.sh`!).
fn default_inherited_runner_env() -> BTreeMap<String, String> {
    BTreeMap::from([("CI".to_string(), "true".to_string())])
}

fn merge_with_inherited_runner_env(step_env: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut merged = default_inherited_runner_env();
    for (k, v) in step_env {
        merged.insert(k.clone(), v.clone());
    }
    merged
}

/// Extract ALL non-setup verification responsibilities for a CI workflow job as an ORDERED
/// sequence preserving execution order, `working_directory`, effective `env:` (including inherited
/// `CI=true` and explicit `unset` removals), step `if_condition`, semantic command arguments/scope,
/// and multiplicity (P1-3, P1-4, Round-5 P1-4, Round-11 P1-2, Round-14 Spec P1-8, Round-18 Spec P1-3).
fn extract_job_responsibilities(job: &CiJobInspection) -> Vec<ExtractedResponsibility> {
    let mut responsibilities = Vec::new();
    // Round-6 P1-4: Track worktree revision mutations cumulatively across ALL steps in the job!
    let mut git_head_mutated = false;
    // Round-60 Spec P2-3: Track unconditional preceding Playwright browser installs sequentially
    // across steps so `npx playwright install --with-deps chromium` -> `npx playwright test
    // --project chromium` stays non-opaque consistently with `ci_workflow_parser`!
    let mut preceding_playwright_browsers: BTreeSet<String> = BTreeSet::new();
    // Round-34 Spec P1-6: Delete `adjacent_proven_cwd` and `is_known_non_dir_deleting` completely!
    // Require ANY `PrebakedSetupIgnored` step in a non-root `working-directory: dir` to be proven
    // strictly by an IMMEDIATELY FOLLOWING non-setup step in that SAME `working-directory: dir`
    // with ZERO intervening steps!
    let mut pending_setup_cwds: Vec<String> = Vec::new();
    let empty_unset = BTreeSet::new();
    let empty_local = BTreeMap::new();
    let inherited_env_default = default_inherited_runner_env();
    let cwd_matches_dir = |candidate: &str, dir: &str| -> bool {
        candidate == dir
            || candidate
                .strip_prefix(dir)
                .is_some_and(|rest| rest.starts_with('/'))
    };
    let cwd_is_proven_by = |set: &BTreeSet<String>, dir: &str| -> bool {
        set.iter().any(|p| cwd_matches_dir(p.as_str(), dir))
    };
    if !job.steps.is_empty() {
        for step in &job.steps {
            // Round-61 Spec P1-6 & Spec P2-3: Share the exact same `is_effective_unconditional_step`
            // semantics as `ci_workflow_parser.rs`: `if: success()` / `${{ success() }}` normalizes
            // to unconditional `None`, while `continue-on-error: true` or `background: true` (or
            // dynamic expressions) produce a non-empty effective condition tag so the step NEVER
            // contributes preceding Playwright browser evidence, is NEVER discarded as setup, and
            // NEVER falsely matches a normal synchronous fatal `.tsf.toml` check!
            let normalized_if = normalize_step_if_condition(step.if_condition.as_deref());
            let cond_prefix: Option<String> = if is_effective_unconditional_step(
                step.if_condition.as_deref(),
                step.continue_on_error,
                step.background,
            ) {
                None
            } else {
                let mut parts = Vec::new();
                if let Some(ref c) = normalized_if {
                    parts.push(c.clone());
                }
                if step.continue_on_error {
                    parts.push("continue_on_error=true".to_string());
                }
                if step.background {
                    parts.push("background=true".to_string());
                }
                Some(parts.join(";"))
            };
            let effective_env = merge_with_inherited_runner_env(&step.env);
            let raw_wd = step.working_directory.as_deref().unwrap_or(".");
            let Some(initial_cwd) = normalize_rel_dir(raw_wd) else {
                for dir in pending_setup_cwds.drain(..) {
                    let digest = sha256_hex(dir.as_bytes());
                    insert_responsibility(
                        &mut responsibilities,
                        ResponsibilityKind::UnsupportedBarrier,
                        &dir,
                        &inherited_env_default,
                        &empty_unset,
                        &empty_local,
                        None,
                        format!("unsupported_working_directory:{digest}"),
                    );
                }
                // Round-8 P1-5: Absolute or root-escaping `working-directory` fails closed!
                let digest = sha256_hex(raw_wd.as_bytes());
                insert_responsibility(
                    &mut responsibilities,
                    ResponsibilityKind::UnsupportedBarrier,
                    ".",
                    &effective_env,
                    &empty_unset,
                    &empty_local,
                    cond_prefix.as_deref(),
                    format!("unsupported_working_directory:{digest}"),
                );
                continue;
            };
            let mut step_proven_cwds: BTreeSet<String> = BTreeSet::new();
            let mut step_deferred_cwds: Vec<String> = Vec::new();
            let before_step_len = responsibilities.len();
            if let Some(ref action) = step.uses {
                classify_uses_action_responsibility(
                    action,
                    &step.with_inputs,
                    &initial_cwd,
                    &effective_env,
                    cond_prefix.as_deref(),
                    &mut responsibilities,
                );
                if responsibilities.len() > before_step_len && initial_cwd != "." {
                    step_proven_cwds.insert(initial_cwd.clone());
                }
            }
            if let Some(ref cmd) = step.run {
                // GitHub Actions `run:` executes with `bash --noprofile --norc -eo pipefail`
                // (`errexit` enabled by default).
                extract_shell_responsibilities(
                    cmd,
                    &initial_cwd,
                    &effective_env,
                    true,
                    false,
                    cond_prefix.as_deref(),
                    &mut git_head_mutated,
                    &mut preceding_playwright_browsers,
                    &mut responsibilities,
                    Some(&mut step_proven_cwds),
                    Some(&mut step_deferred_cwds),
                );
            }

            // Round-36 Spec P1-8: Every workflow step with a non-root `working-directory` freshly
            // resolves that directory from the workspace root at step entry (even when no setup
            // step preceded it). Require any matching candidate Check group to also freshly enter
            // that directory before this step's first emitted responsibility so single-shell
            // `cd web && mv ../web ../old && test -d .` NEVER satisfies two separate
            // `working-directory: web` steps!
            if initial_cwd != "." && before_step_len < responsibilities.len() {
                responsibilities[before_step_len].requires_cwd_reentry = true;
            }

            // Check any pending setup directories from the IMMEDIATELY PRECEDING step:
            // ONLY satisfied if this step started in the same directory (or child) AND emitted
            // a real responsibility in it (zero intervening steps in another directory!).
            if !pending_setup_cwds.is_empty() {
                for dir in pending_setup_cwds.drain(..) {
                    if !(cwd_matches_dir(&initial_cwd, &dir)
                        && cwd_is_proven_by(&step_proven_cwds, &dir))
                    {
                        let digest = sha256_hex(dir.as_bytes());
                        insert_responsibility(
                            &mut responsibilities,
                            ResponsibilityKind::Other,
                            &dir,
                            &inherited_env_default,
                            &empty_unset,
                            &empty_local,
                            None,
                            format!("unsupported_working_directory:{digest}"),
                        );
                    }
                }
            }

            pending_setup_cwds.extend(step_deferred_cwds);
        }
    } else {
        let root = ".".to_string();
        let empty_with = BTreeMap::new();
        let inherited_env = default_inherited_runner_env();
        let mut unused_proven = BTreeSet::new();
        for action in &job.uses_actions {
            classify_uses_action_responsibility(
                action,
                &empty_with,
                &root,
                &inherited_env,
                None,
                &mut responsibilities,
            );
        }
        for cmd in &job.run_commands {
            extract_shell_responsibilities(
                cmd,
                &root,
                &inherited_env,
                true,
                false,
                None,
                &mut git_head_mutated,
                &mut preceding_playwright_browsers,
                &mut responsibilities,
                Some(&mut unused_proven),
                Some(&mut pending_setup_cwds),
            );
        }
    }
    for dir in pending_setup_cwds {
        let digest = sha256_hex(dir.as_bytes());
        insert_responsibility(
            &mut responsibilities,
            ResponsibilityKind::Other,
            &dir,
            &inherited_env_default,
            &empty_unset,
            &empty_local,
            None,
            format!("unsupported_working_directory:{digest}"),
        );
    }
    responsibilities
}

/// Extract verification responsibilities executed by a `.tsf.toml` Check group as an ORDERED
/// sequence preserving execution order, tracked `cd` working directories, `export`/`unset`/inline
/// `env` (seeded with inherited `CI=true`), conservative supported POSIX `sh -c` failure
/// propagation, opaque barriers for unsupported candidate checks, cumulative
/// `preflight`/`prep_commands`/step revision mutation tracking, command scope/arguments, and
/// multiplicity (P1-3, P1-4, Round-5..7, Round-11 P1-2, Round-14 Spec P1-2 & P1-8).
fn extract_group_responsibilities(
    preflight_commands: &[String],
    prep_commands: &[String],
    check_commands: &[String],
) -> (Vec<ExtractedResponsibility>, bool) {
    let mut responsibilities = Vec::new();
    let root = ".".to_string();
    let inherited_env = default_inherited_runner_env();
    // Round-6 P1-4, Round-7 P1-4, & Round-16 Spec P1-1: Scan ALL `[preflight]` commands AND
    // `prep_commands` FIRST in execution order so:
    // 1. Any revision-mutating `git` command taints EVERY subsequent check step.
    // 2. Any unproven state-changing or unsupported command in `[preflight]` / `prep_commands`
    //    (e.g. `cargo fmt`, file writes, arbitrary scripts) sets `has_unproven_prep_mutation = true`
    //    and blocks automatic migration equivalence!
    let mut git_head_mutated = false;
    let mut candidate_playwright_browsers: BTreeSet<String> = BTreeSet::new();
    let mut prep_resps: Vec<ExtractedResponsibility> = Vec::new();
    for cmd in preflight_commands.iter().chain(prep_commands.iter()) {
        extract_shell_responsibilities(
            cmd,
            &root,
            &inherited_env,
            false,
            true,
            None,
            &mut git_head_mutated,
            &mut candidate_playwright_browsers,
            &mut prep_resps,
            None,
            None,
        );
    }
    let has_unproven_prep_mutation = prep_resps
        .iter()
        .any(|r| !is_proven_safe_preflight_or_prep_responsibility(r));
    for cmd in check_commands {
        // Runner check commands execute under `/bin/sh -c <cmd>` (`errexit` OFF by default).
        extract_shell_responsibilities(
            cmd,
            &root,
            &inherited_env,
            false,
            true,
            None,
            &mut git_head_mutated,
            &mut candidate_playwright_browsers,
            &mut responsibilities,
            None,
            None,
        );
    }
    (responsibilities, has_unproven_prep_mutation)
}

/// Returns `true` ONLY for strictly lockfile-preserving dependency prefetch (`cargo fetch --locked`
/// / `cargo fetch --frozen`) or non-mutating POSIX assertions (`test:` / `exe_probe:`) inside
/// `[preflight]` / `prep_commands`, matched STRICTLY by typed [`ResponsibilityKind`] with ZERO
/// string splitting on serialized signatures (Round-17 Spec P1-1/P1-2, Round-18 Spec P1-3).
///
/// Thus `LOG_FORMAT='[ci]|test:' cargo fmt` has `kind: ResponsibilityKind::Other` and ALWAYS
/// fails closed (`false`)!
fn is_proven_safe_preflight_or_prep_responsibility(resp: &ExtractedResponsibility) -> bool {
    matches!(
        resp.kind,
        ResponsibilityKind::PosixTest
            | ResponsibilityKind::ExeProbe
            | ResponsibilityKind::CargoFetchLocked
    )
}

/// Normalize a workflow step's `if:` condition into a canonical lowercase expression string,
/// returning `None` when the step has no condition or uses the default unconditional `success()` /
/// `${{ success() }}` guard (Round-61 Spec P2-3).
pub fn normalize_step_if_condition(if_cond: Option<&str>) -> Option<String> {
    let raw = if_cond?.trim();
    if raw.is_empty() {
        return None;
    }
    let unwrapped = raw
        .strip_prefix("${{")
        .and_then(|s| s.strip_suffix("}}"))
        .unwrap_or(raw)
        .trim();
    if unwrapped.is_empty() || unwrapped.eq_ignore_ascii_case("success()") {
        return None;
    }
    Some(
        unwrapped
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase(),
    )
}

/// Returns `true` ONLY when a workflow step executes unconditionally, synchronously, and fatally on
/// failure: normalized `if:` is `None`, `continue-on-error` is `false`, and `background` is `false`
/// (Round-61 Spec P1-6 & Spec P2-3).
pub fn is_effective_unconditional_step(
    if_cond: Option<&str>,
    continue_on_error: bool,
    background: bool,
) -> bool {
    normalize_step_if_condition(if_cond).is_none() && !continue_on_error && !background
}

/// Strictly normalize a repository-relative directory path (Round-8 P1-5, Round-24 Spec P1-7).
///
/// Returns `None` (fail closed!) if the path has leading/trailing whitespace, contains a literal
/// backslash (`\`), is absolute (`/...`), is home-relative (`~...`), or traverses above the
/// repository root via `..`.
fn normalize_rel_dir(raw: &str) -> Option<String> {
    if raw != raw.trim() || raw.contains('\\') || raw.starts_with('/') || raw.starts_with('~') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        Some(".".to_string())
    } else {
        Some(parts.join("/"))
    }
}

/// Apply `cd <target>` relative to `current` strictly inside the repository root (Round-8 P1-5,
/// Round-24 Spec P1-7, Round-26 Spec P1-6).
///
/// Returns `None` on empty target, leading/trailing whitespace (`cd 'web '`), literal `\`, `cd -`,
/// absolute `/...`, home `~...`, internal `..` after any real path segment (`cd dist/..`,
/// `cd a/b/../c`), or `..` escaping root.
fn apply_cd_dir(current: &str, target: &str) -> Option<String> {
    if target.is_empty()
        || target != target.trim()
        || target.contains('\\')
        || target == "-"
        || target.starts_with('/')
        || target.starts_with('~')
    {
        return None;
    }
    // Round-26 Spec P1-6: Reject internal `..` traversal after any real path segment (`cd dist/..`,
    // `cd a/b/../c`) so intermediate directory-existence assertions are NEVER collapsed away!
    let mut saw_real_segment = false;
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if saw_real_segment {
                    return None;
                }
            }
            _ => {
                saw_real_segment = true;
            }
        }
    }
    if target == "." {
        return normalize_rel_dir(current);
    }
    if current == "." {
        normalize_rel_dir(target)
    } else {
        normalize_rel_dir(&format!("{current}/{target}"))
    }
}

/// Structurally encode parsed `argv` as a deterministic JSON array so distinct token boundaries
/// (e.g. `["-s","report.json"]` vs `["-s report.json"]`) can NEVER collide (Round-8 P1-2).
fn encode_structured_argv(args: &[String]) -> String {
    serde_json::to_string(args).unwrap_or_else(|_| "[]".to_string())
}

fn format_responsibility_key(
    cwd: &str,
    env: &BTreeMap<String, String>,
    unset_env_vars: &BTreeSet<String>,
    local_vars: &BTreeMap<String, String>,
    if_cond: Option<&str>,
    body: &str,
) -> String {
    let env_part = if env.is_empty() {
        String::new()
    } else {
        let encoded = serde_json::to_string(env).unwrap_or_else(|_| "{}".to_string());
        format!("|env[{encoded}]")
    };
    let unset_part = if unset_env_vars.is_empty() {
        String::new()
    } else {
        let encoded = serde_json::to_string(unset_env_vars).unwrap_or_else(|_| "[]".to_string());
        format!("|unset[{encoded}]")
    };
    let local_part = if local_vars.is_empty() {
        String::new()
    } else {
        let encoded = serde_json::to_string(local_vars).unwrap_or_else(|_| "{}".to_string());
        format!("|local[{encoded}]")
    };
    match if_cond {
        Some(cond) => format!("cwd={cwd}{env_part}{unset_part}{local_part}|if={cond}|{body}"),
        None => format!("cwd={cwd}{env_part}{unset_part}{local_part}|{body}"),
    }
}

#[derive(Serialize)]
struct CanonicalDockerBuildResponsibility {
    ctx_kind: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    build_contexts: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unsupported_build_contexts: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    load: String,
    pull: String,
    no_cache: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    no_cache_filters: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tags: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    platforms: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    build_args: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    labels: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    outputs: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    extra_flags: Vec<String>,
}

fn encode_docker_build_responsibility(
    is_pushing: bool,
    spec: &CanonicalDockerBuildResponsibility,
) -> String {
    let kind = if is_pushing {
        "docker:build-push"
    } else {
        "docker:build"
    };
    let json = serde_json::to_string(spec).unwrap_or_else(|_| "{}".to_string());
    format!("{kind}:{json}")
}

#[derive(Serialize)]
struct CanonicalXcodebuildResponsibility<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    project: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scheme: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    result_bundle: Option<&'a str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    scope: &'a Vec<String>,
}

fn encode_xcodebuild_responsibility(
    action: &str,
    spec: &CanonicalXcodebuildResponsibility<'_>,
) -> String {
    let json = serde_json::to_string(spec).unwrap_or_else(|_| "{}".to_string());
    format!("xcodebuild:{action}:{json}")
}

#[allow(clippy::too_many_arguments)]
fn insert_responsibility(
    out: &mut Vec<ExtractedResponsibility>,
    kind: ResponsibilityKind,
    cwd: &str,
    env: &BTreeMap<String, String>,
    unset_env_vars: &BTreeSet<String>,
    local_vars: &BTreeMap<String, String>,
    if_cond: Option<&str>,
    body: String,
) {
    let key = format_responsibility_key(cwd, env, unset_env_vars, local_vars, if_cond, &body);
    out.push(ExtractedResponsibility {
        kind,
        key,
        xcode_test_equivalent_key: None,
        reentered_cwd_before_cmd: false,
        requires_cwd_reentry: false,
    });
}

fn classify_uses_action_responsibility(
    action: &str,
    with_inputs: &BTreeMap<String, String>,
    cwd: &str,
    env: &BTreeMap<String, String>,
    if_cond: Option<&str>,
    out: &mut Vec<ExtractedResponsibility>,
) {
    let trimmed = action.trim();
    if trimmed.is_empty() {
        return;
    }
    let without_ref = trimmed.split('@').next().unwrap_or(trimmed).trim();
    let lower = without_ref.to_ascii_lowercase();

    // Round-8 P1-7 & Round-62 Spec P1-7/P2-1: Match ONLY exact canonical `owner/repo` (or
    // `owner/repo/subpath`) strings for recognized setup/cache/artifact actions — NEVER
    // `.ends_with()` or `.contains()` so local actions like `./.github/actions/cache` fail closed!
    // Require `if_cond.is_none()` (i.e. `is_effective_unconditional_step` — allowing normalized
    // `if: success()`, rejecting `continue-on-error: true`, `background: true`, and conditional
    // `if:`!) for `actions/checkout` and skipped setup/cache actions (while keeping
    // `actions/upload-artifact`, which legitimately uses `if: always()`).
    if lower == "actions/upload-artifact" {
        return;
    }
    if if_cond.is_none()
        && matches!(
            lower.as_str(),
            "actions/checkout"
                | "actions/setup-node"
                | "actions/setup-python"
                | "actions/setup-go"
                | "actions/setup-java"
                | "ruby/setup-ruby"
                | "actions/cache"
                | "actions/cache/restore"
                | "actions/cache/save"
                | "dtolnay/rust-toolchain"
                | "actions-rs/toolchain"
                | "swatinem/rust-cache"
                | "docker/setup-buildx-action"
                | "docker/setup-qemu-action"
                | "docker/metadata-action"
        )
    {
        return;
    }

    if lower == "docker/build-push-action" {
        // Round-15 Spec P1-9 & Round-16 Spec P1-6: Tag Docker build context structurally so an
        // omitted action Git context (`ctx_kind=git_default`) can NEVER collide with a local
        // directory named `git_default` (`ctx_kind=local:git_default`). Explicit `with.context: .`
        // produces `ctx_kind=local:.`, matching shell `docker buildx build ... .`!
        let ctx_kind = match with_inputs
            .get("context")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            Some(raw_context) => {
                let norm = normalize_rel_dir(raw_context)
                    .unwrap_or_else(|| format!("unsafe_path:{raw_context}"));
                format!("local:{norm}")
            }
            None => "git_default".to_string(),
        };
        let is_pushing = with_inputs
            .get("push")
            .is_some_and(|v| !v.trim().eq_ignore_ascii_case("false"))
            || with_inputs.get("outputs").is_some_and(|v| {
                let l = v.to_ascii_lowercase();
                l.contains("type=registry") || l.contains("push=true")
            });
        let mut build_contexts_norm: Vec<String> = Vec::new();
        let mut unsupported_build_contexts: Option<String> = None;
        if let Some(raw_bctx) = with_inputs
            .get("build-contexts")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            let raw_entries: Vec<String> = raw_bctx
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_string)
                .collect();
            match normalize_docker_build_contexts(&raw_entries) {
                Some(norm_bctx) => {
                    build_contexts_norm = norm_bctx;
                }
                None => {
                    unsupported_build_contexts = Some(sha256_hex(raw_bctx.as_bytes()));
                }
            }
        }
        let file = with_inputs
            .get("file")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|file| {
                normalize_rel_dir(file).unwrap_or_else(|| format!("unsafe_path:{file}"))
            });
        let target = with_inputs
            .get("target")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        // Round-12 P1-7: Preserve `load` (`--load` / `load: true`) and `tags` (`-t` / `with.tags`)
        // across BOTH `docker/build-push-action` and shell `docker build`/`docker buildx build` so
        // mismatched tags or missing `--load` fail closed (`Blocked`)!
        let load = match with_inputs.get("load").map(|s| s.trim()) {
            None | Some("") => "false".to_string(),
            Some(v) if v.eq_ignore_ascii_case("true") => "true".to_string(),
            Some(v) if v.eq_ignore_ascii_case("false") => "false".to_string(),
            Some(other) => other.to_string(),
        };
        // Round-18 Spec P1-6: Preserve `pull` (`--pull` / `with.pull`) and `no-cache`
        // (`--no-cache` / `with.no-cache`) across both `docker/build-push-action` and shell
        // `docker build`/`docker buildx build`!
        let pull = match with_inputs.get("pull").map(|s| s.trim()) {
            None | Some("") => "false".to_string(),
            Some(v) if v.eq_ignore_ascii_case("true") => "true".to_string(),
            Some(v) if v.eq_ignore_ascii_case("false") => "false".to_string(),
            Some(other) => other.to_string(),
        };
        let no_cache = match with_inputs.get("no-cache").map(|s| s.trim()) {
            None | Some("") => "false".to_string(),
            Some(v) if v.eq_ignore_ascii_case("true") => "true".to_string(),
            Some(v) if v.eq_ignore_ascii_case("false") => "false".to_string(),
            Some(other) => other.to_string(),
        };
        // Round-20 Spec P1-5: Preserve `no-cache-filters` (`with.no-cache-filters` /
        // `--no-cache-filter`) across both `docker/build-push-action` and shell `docker buildx build`!
        let mut no_cache_filters: Vec<String> = with_inputs
            .get("no-cache-filters")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|raw_ncf| {
                raw_ncf
                    .split([',', '\n'])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        no_cache_filters.sort();
        no_cache_filters.dedup();
        let mut tags: Vec<String> = with_inputs
            .get("tags")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|raw_tags| {
                raw_tags
                    .split([',', '\n'])
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        tags.sort();
        tags.dedup();
        let mut platforms: Vec<String> = with_inputs
            .get("platforms")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|plats| {
                plats
                    .split([',', '\n'])
                    .map(|p| p.trim().to_ascii_lowercase())
                    .filter(|p| !p.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        platforms.sort();
        platforms.dedup();
        let build_args: Vec<String> = with_inputs
            .get("build-args")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|raw| {
                let raw_args: Vec<String> = raw
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(str::to_string)
                    .collect();
                normalize_docker_build_args(&raw_args)
            })
            .unwrap_or_default();
        let labels: Vec<String> = with_inputs
            .get("labels")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|raw| {
                let raw_labels: Vec<String> = raw
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(str::to_string)
                    .collect();
                normalize_docker_build_args(&raw_labels)
            })
            .unwrap_or_default();
        let mut outputs: Vec<String> = with_inputs
            .get("outputs")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|raw| {
                raw.lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        outputs.sort();
        // Round-39 Spec P1-4: Forward non-ephemeral-GHA `with.cache-to` entries into
        // `extra_flags` identically to shell `docker buildx build --cache-to ...` so
        // `docker/build-push-action` with `cache-to: type=local,dest=out` NEVER collapses with
        // plain `docker buildx build .` while matching `docker buildx build --cache-to
        // type=local,dest=out .` symmetrically!
        let mut extra_flags: Vec<String> = Vec::new();
        let mut is_pushing = is_pushing;
        if let Some(raw_cache_to) = with_inputs.get("cache-to") {
            for raw_line in raw_cache_to.lines() {
                let ct = raw_line.trim();
                if ct.is_empty() {
                    continue;
                }
                if docker_cache_to_spec_may_push(ct) {
                    is_pushing = true;
                    extra_flags.push(format!("--cache-to={ct}"));
                } else if !docker_cache_spec_is_ephemeral_gha(ct) {
                    extra_flags.push(format!("--cache-to={ct}"));
                }
            }
        }
        // Round-33 Spec P2-3: Serialize Docker build signatures via structured JSON so unescaped
        // `|` inside paths/values (`docker buildx build 'app|file=Dockerfile'`) can NEVER collide!
        let body = encode_docker_build_responsibility(
            is_pushing,
            &CanonicalDockerBuildResponsibility {
                ctx_kind,
                build_contexts: build_contexts_norm,
                unsupported_build_contexts,
                file,
                target,
                load,
                pull,
                no_cache,
                no_cache_filters,
                tags,
                platforms,
                build_args,
                labels,
                outputs,
                extra_flags,
            },
        );
        let empty_unset = BTreeSet::new();
        let empty_local = BTreeMap::new();
        insert_responsibility(
            out,
            ResponsibilityKind::Other,
            cwd,
            env,
            &empty_unset,
            &empty_local,
            if_cond,
            body,
        );
        return;
    }

    // Any other non-setup action MUST be explicitly tracked as an opaque/uncovered barrier so
    // the planner fails closed to `Blocked` and suppresses partial sibling `RetireJob` proposals.
    let empty_unset = BTreeSet::new();
    let empty_local = BTreeMap::new();
    insert_responsibility(
        out,
        ResponsibilityKind::UnsupportedBarrier,
        cwd,
        env,
        &empty_unset,
        &empty_local,
        if_cond,
        format!("action:{lower}"),
    );
}

/// Conservative supported-command grammar for automatic CI migration equivalence (Round-7 P1-2..P1-6).
///
/// Only admits a small, mathematically sound straight-line shell subset:
/// - Simple commands, leading inline `KEY=VAL`, unconditional top-level `export`/`unset`/`cd`/`set -e`,
///   and `command [-p] [--] <cmd>` (ignoring only `command -v`/`-V` lookup probes).
/// - Either `&&`-chained simple commands (as the final statement) OR `;`/newline-separated single
///   simple commands with active `set -e` and NO `&&` list before a subsequent `;`/newline
///   (because POSIX exempts LHS of `&&` from `errexit`!).
///
/// Fails closed on ALL unsupported shell semantics (`||`, `|`, `&`, `;;`, `(`, `)`, `{`, `}`,
/// `$(`, backticks, compound control-flow keywords `if`/`case`/`for`/`while`/`until`/`select`/
/// `function`/`trap`/`eval`/`source`/`.`/`exit`/`return`/`exec`/`!`/`false`, non-final `&&`
/// statements, or non-final non-setup commands without active `set -e`):
/// - On a workflow job (`is_candidate_check == false`): emits an unmatchable opaque
///   `unsupported_shell:<sha256>` responsibility so the job classifies as `Blocked`.
/// - On a candidate Check (`is_candidate_check == true`): grants ZERO unconditional coverage
///   (and conservatively sets `*git_head_mutated = true` if the unsupported script mentions `git`).
#[allow(clippy::too_many_arguments)]
fn extract_shell_responsibilities(
    script: &str,
    initial_cwd: &str,
    initial_env: &BTreeMap<String, String>,
    initial_errexit: bool,
    is_candidate_check: bool,
    if_cond: Option<&str>,
    git_head_mutated: &mut bool,
    preceding_playwright_browsers: &mut BTreeSet<String>,
    out: &mut Vec<ExtractedResponsibility>,
    mut proven_cwds: Option<&mut BTreeSet<String>>,
    mut deferred_setup_cwds: Option<&mut Vec<String>>,
) {
    // Round-12 P1-4: Strip POSIX backslash-newline line continuations strictly by quoting context
    // (literal inside `'...'`, deleted with ZERO whitespace inserted when unquoted or inside `"..."`)
    // so `test -n\\\n""` == `test -n""` and NEVER aliases `test -n ""`!
    let collapsed = strip_posix_line_continuations(script);
    let mut local_out: Vec<ExtractedResponsibility> = Vec::new();
    let mut active_env = initial_env.clone();
    let mut shell_local_vars: BTreeMap<String, String> = BTreeMap::new();
    let mut exported_var_names: BTreeSet<String> = initial_env.keys().cloned().collect();
    let mut unset_env_vars: BTreeSet<String> = BTreeSet::new();
    let mut errexit_active = initial_errexit;
    let mut local_git_mutated = *git_head_mutated;

    let fail_closed = |out: &mut Vec<ExtractedResponsibility>,
                       git_head_mutated: &mut bool,
                       local_git_mutated: bool| {
        if local_git_mutated || script_mentions_git_command(&collapsed) {
            *git_head_mutated = true;
        }
        let digest = sha256_hex(trim_posix_shell_whitespace(&collapsed).as_bytes());
        if !is_candidate_check {
            let empty_unset = BTreeSet::new();
            let empty_local = BTreeMap::new();
            insert_responsibility(
                out,
                ResponsibilityKind::UnsupportedBarrier,
                initial_cwd,
                initial_env,
                &empty_unset,
                &empty_local,
                if_cond,
                format!("unsupported_shell:{digest}"),
            );
        } else {
            // Round-14 Spec P1-2 & Round-18 Spec P1-3: NEVER silently omit unsupported candidate
            // checks (e.g. `cat baseline/api.json > api.json`)! Emit an explicit typed opaque
            // barrier so matching can NEVER bridge across or allow an unsupported check!
            let barrier_idx = out.len();
            out.push(ExtractedResponsibility {
                kind: ResponsibilityKind::UnsupportedBarrier,
                key: format!("__tsf_unsupported_barrier__:{barrier_idx}:{digest}"),
                xcode_test_equivalent_key: None,
                reentered_cwd_before_cmd: false,
                requires_cwd_reentry: false,
            });
        }
    };

    let Some(mut cwd) = normalize_rel_dir(initial_cwd) else {
        fail_closed(out, git_head_mutated, local_git_mutated);
        return;
    };

    // Round-13 Spec P1-8: CI workflow template expressions (`${{ ... }}`) are substituted BEFORE
    // the shell ever parses single quotes! Fail closed on ANY `${{` anywhere in a `run:` script
    // (including inside `'...'`) so `test -n '${{ ... }}'` never receives literal shell credit!
    if script.contains("${{") {
        fail_closed(out, git_head_mutated, local_git_mutated);
        return;
    }

    let Ok(statements) = parse_supported_shell_statements(&collapsed) else {
        fail_closed(out, git_head_mutated, local_git_mutated);
        return;
    };

    let total_stmts = statements.len();
    // Round-24 Spec P1-6 & Round-27 Spec P1-5: Track whether a non-root `working-directory` or
    // `cd <dir>` directory-existence assertion is still unconsumed by a subsequent emitted
    // verification command (`working-directory: dist` + `run: cd .. && cargo test`,
    // `npm run build && cd dist`, or `cd dist && cd .. && cargo test` MUST fail closed instead of
    // discarding the directory-existence assertion!).
    let mut pending_cd = cwd != ".";
    let mut executed_cd = false;
    let mut entered_cwd_freshly = true;
    let mut saw_prebaked_setup = false;
    let mut local_proven_cwds: Vec<String> = Vec::new();

    for (stmt_idx, and_chain) in statements.iter().enumerate() {
        let is_last_stmt = stmt_idx + 1 == total_stmts;
        // Round-7 P1-2: In POSIX `sh`/`bash`, an `&&` list followed by `;` or newline is EXEMPT
        // from `set -e`! E.g. `set -e; cargo test && echo passed; echo done` exits 0 when
        // `cargo test` fails. Reject any non-final `&&` chain fail-closed!
        if and_chain.len() > 1 && !is_last_stmt {
            fail_closed(out, git_head_mutated, local_git_mutated);
            return;
        }

        for cmd_text in and_chain {
            let mut stmt_out: Vec<ExtractedResponsibility> = Vec::new();
            let prev_cwd = cwd.clone();
            let effect = classify_supported_simple_command(
                cmd_text,
                &mut cwd,
                &mut active_env,
                &mut shell_local_vars,
                &mut exported_var_names,
                &mut unset_env_vars,
                &mut errexit_active,
                &mut local_git_mutated,
                preceding_playwright_browsers,
                if_cond,
                &mut stmt_out,
            );
            match effect {
                SupportedCommandOutcome::Unsupported => {
                    fail_closed(out, git_head_mutated, local_git_mutated);
                    return;
                }
                SupportedCommandOutcome::ShellStateOnly => {}
                SupportedCommandOutcome::CdExecuted { reenters_fs } => {
                    if !is_last_stmt && !errexit_active {
                        fail_closed(out, git_head_mutated, local_git_mutated);
                        return;
                    }
                    // Round-24 Spec P1-6 & Round-25 Spec P1-4: If a previous `cd` was unconsumed
                    // and this `cd` does NOT stay strictly within `prev_cwd` by path-component
                    // boundary (`cd web && cd ../webapp` MUST NOT treat `"webapp"` as a child of
                    // `"web"`!), the prior directory-existence assertion would vanish -> fail closed!
                    let is_component_prefix = prev_cwd == "."
                        || cwd == prev_cwd
                        || cwd
                            .strip_prefix(prev_cwd.as_str())
                            .is_some_and(|rest| rest.starts_with('/'));
                    if pending_cd && !is_component_prefix {
                        fail_closed(out, git_head_mutated, local_git_mutated);
                        return;
                    }
                    executed_cd = true;
                    pending_cd = true;
                    // Round-38 Spec P1-5: Any `cd` path traversing a real filesystem component
                    // (not just literal `.` / `./` / `./.`) — including `cd ../web` even when it
                    // normalizes back to `"web"`! — freshly re-enters the directory from the FS!
                    if reenters_fs {
                        entered_cwd_freshly = true;
                    }
                }
                SupportedCommandOutcome::PrebakedSetupIgnored => {
                    if !is_last_stmt && !errexit_active {
                        fail_closed(out, git_head_mutated, local_git_mutated);
                        return;
                    }
                    saw_prebaked_setup = true;
                }
                SupportedCommandOutcome::CommandExecuted => {
                    // Round-6 P1-2 & Round-7 P1-2: Under `/bin/sh -c` without active `set -e`,
                    // ANY non-final executable command separated by `;` or newline can fail
                    // without failing the script (`cargo test; echo done` exits 0!).
                    if !is_last_stmt && !errexit_active {
                        fail_closed(out, git_head_mutated, local_git_mutated);
                        return;
                    }
                    if !stmt_out.is_empty() {
                        stmt_out[0].reentered_cwd_before_cmd = entered_cwd_freshly;
                        // Round-37 Spec P1-5: Unify `requires_cwd_reentry` for BOTH YAML
                        // `working-directory` AND explicit shell `cd <dir>` across workflow steps!
                        if !is_candidate_check && cwd != "." && entered_cwd_freshly {
                            stmt_out[0].requires_cwd_reentry = true;
                        }
                        entered_cwd_freshly = false;
                        pending_cd = false;
                        if cwd != "." {
                            local_proven_cwds.push(cwd.clone());
                        }
                    }
                    local_out.extend(stmt_out);
                }
            }
        }
    }

    // Round-24 Spec P1-6 & Round-27 Spec P1-5: Never discard a terminal `cd <dir>` assertion
    // (`npm run build && cd dist`) or an unproven non-root `working-directory: <dir>` assertion.
    // A workflow step whose ONLY effect is a prebaked setup command (e.g. `working-directory: web`
    // + `npx playwright install --with-deps chromium`) without any `cd` defers its directory proof
    // to the enclosing job (failing closed unless another emitted step in the same job proves the
    // directory exists!).
    if pending_cd {
        if !is_candidate_check
            && !executed_cd
            && saw_prebaked_setup
            && local_out.is_empty()
            && let Some(ref mut deferred) = deferred_setup_cwds
        {
            deferred.push(cwd);
        } else {
            fail_closed(out, git_head_mutated, local_git_mutated);
            return;
        }
    }

    if let Some(ref mut proven) = proven_cwds {
        for d in local_proven_cwds {
            proven.insert(d);
        }
    }

    *git_head_mutated = local_git_mutated;
    out.extend(local_out);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SupportedCommandOutcome {
    /// Pure shell state update (`set -e`, `export`, `unset`, standalone `KEY=VAL`).
    ShellStateOnly,
    /// `cd <dir>` changed working directory AND asserted target directory existence.
    /// `reenters_fs` is `true` iff `<dir>` traverses at least one real path component (anything
    /// other than `.` / `./` / `./.`, including `../web`), re-resolving the directory in the FS.
    CdExecuted { reenters_fs: bool },
    /// Prebaked runner setup command (`npx playwright install --with-deps chromium`) ignored when
    /// equivalent capability is verified on the runner platform.
    PrebakedSetupIgnored,
    /// Executed an external/verification/output command whose exit status matters.
    CommandExecuted,
    /// Encountered an unsupported shell construct or semantic; fail closed!
    Unsupported,
}

fn script_mentions_git_command(script: &str) -> bool {
    script
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .any(|tok| tok.eq_ignore_ascii_case("git"))
}

/// POSIX `/bin/sh` IFS whitespace characters ONLY (`' '`, `'\t'`, `'\n'`).
/// NEVER use Rust's Unicode `char::is_whitespace()` / `str::trim()` OR treat `'\r'` (0x0D) as
/// POSIX shell whitespace in command splitting or tokenization: in `/bin/sh`, both U+00A0 and
/// `'\r'` are ordinary literal word characters (Round-55 Spec P1-5, Round-56 Spec P1-6)!
fn is_posix_shell_whitespace(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n')
}

fn trim_posix_shell_whitespace(s: &str) -> &str {
    s.trim_matches(is_posix_shell_whitespace)
}

/// Strictly split a straight-line shell script into `;`/newline-delimited statements, where each
/// statement is a list of `&&`-chained simple commands.
///
/// Immediately returns `Err(())` (unsupported) on ANY unquoted occurrence of:
/// `||`, `|`, single `&`, `;;`, `(`, `)`, `{` (except `${...}`), `}` (outside `${...}`),
/// backticks `` ` ``, unclosed quotes, or command substitution `$(`.
fn parse_supported_shell_statements(script: &str) -> Result<Vec<Vec<String>>, ()> {
    let mut statements: Vec<Vec<String>> = Vec::new();
    let mut current_chain: Vec<String> = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = script.chars().collect();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut param_brace_depth: usize = 0;
    // Round-9 P1-2: Track trailing `&&` so multiline `cargo test &&\n  echo passed\necho done`
    // NEVER terminates the `&&` chain at the newline (fails closed `Err(())` = `Unsupported`)!
    let mut pending_and = false;
    // Round-24 Spec P1-3: Track exact POSIX word-boundary state so an unquoted `#` ONLY begins
    // a comment at the start of a word (never after escaped whitespace like `echo issue\ #42 && cargo test`!).
    let mut at_word_boundary = true;

    while i < chars.len() {
        let ch = chars[i];
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            cur.push(ch);
            at_word_boundary = false;
            i += 1;
            continue;
        }
        if in_double {
            if ch == '\\' && i + 1 < chars.len() {
                cur.push(ch);
                cur.push(chars[i + 1]);
                at_word_boundary = false;
                i += 2;
                continue;
            }
            // Reject command substitution `$(` or backticks even inside double quotes!
            if (ch == '$' && i + 1 < chars.len() && chars[i + 1] == '(') || ch == '`' {
                return Err(());
            }
            if ch == '"' {
                in_double = false;
            }
            cur.push(ch);
            at_word_boundary = false;
            i += 1;
            continue;
        }

        match ch {
            '\'' => {
                in_single = true;
                cur.push('\'');
                at_word_boundary = false;
                i += 1;
            }
            '"' => {
                in_double = true;
                cur.push('"');
                at_word_boundary = false;
                i += 1;
            }
            '\\' if i + 1 < chars.len() => {
                let next = chars[i + 1];
                cur.push('\\');
                cur.push(next);
                if next != '\n' {
                    at_word_boundary = false;
                }
                i += 2;
            }
            '#' if at_word_boundary => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            // Reject command substitution `$(`!
            '$' if i + 1 < chars.len() && chars[i + 1] == '(' => {
                return Err(());
            }
            '$' if i + 1 < chars.len() && chars[i + 1] == '{' => {
                param_brace_depth = param_brace_depth.saturating_add(1);
                cur.push('$');
                cur.push('{');
                at_word_boundary = false;
                i += 2;
            }
            '{' if param_brace_depth > 0 => {
                param_brace_depth = param_brace_depth.saturating_add(1);
                cur.push('{');
                at_word_boundary = false;
                i += 1;
            }
            '}' if param_brace_depth > 0 => {
                param_brace_depth = param_brace_depth.saturating_sub(1);
                cur.push('}');
                at_word_boundary = false;
                i += 1;
            }
            // Reject ALL grouping/subshell/pipeline/OR/backtick/redirection/here-doc/here-string
            // operators fail-closed (Round-7 P1-2/P1-3, Round-10 P1-1/P1-2: `2>publish.log`,
            // `cat <<EOF\ncargo test\nEOF`, `<<<`, `<`, `>` NEVER receive implicit coverage)!
            '|' | '(' | ')' | '{' | '}' | '`' | '<' | '>' => {
                return Err(());
            }
            ';' if i + 1 < chars.len() && chars[i + 1] == ';' => {
                return Err(());
            }
            '&' => {
                if i + 1 < chars.len() && chars[i + 1] == '&' {
                    let trimmed = trim_posix_shell_whitespace(&cur);
                    if trimmed.is_empty() {
                        return Err(());
                    }
                    current_chain.push(trimmed.to_string());
                    cur.clear();
                    pending_and = true;
                    at_word_boundary = true;
                    i += 2;
                } else {
                    // Reject ALL single `&` (background execution or fd-redirection).
                    return Err(());
                }
            }
            '\n' | ';' => {
                let trimmed = trim_posix_shell_whitespace(&cur);
                // Round-9 P1-2: Reject trailing `&&` before newline/semicolon (multiline `&&`
                // defeats single-statement `errexit` modeling!).
                if pending_and && trimmed.is_empty() {
                    return Err(());
                }
                if !trimmed.is_empty() {
                    current_chain.push(trimmed.to_string());
                    cur.clear();
                    pending_and = false;
                }
                if !current_chain.is_empty() {
                    statements.push(std::mem::take(&mut current_chain));
                }
                at_word_boundary = true;
                i += 1;
            }
            _ => {
                if !is_posix_shell_whitespace(ch) {
                    pending_and = false;
                }
                cur.push(ch);
                at_word_boundary = is_posix_shell_whitespace(ch);
                i += 1;
            }
        }
    }

    if in_single || in_double || param_brace_depth > 0 {
        return Err(());
    }

    let trimmed = trim_posix_shell_whitespace(&cur);
    if pending_and && trimmed.is_empty() {
        return Err(());
    }
    if !trimmed.is_empty() {
        current_chain.push(trimmed.to_string());
    }
    if !current_chain.is_empty() {
        statements.push(current_chain);
    }
    Ok(statements)
}

/// Parse Git global options (e.g. `-C <dir>`, `-c <k=v>`, `--git-dir[=...]`, `--work-tree[=...]`,
/// `-p`, `--no-pager`, etc.) BEFORE extracting the Git subcommand (Round-7 P1-4).
///
/// Returns `None` if an unrecognized global flag or missing subcommand is encountered (fail-closed!).
fn parse_git_subcommand(args: &[String]) -> Option<(String, Vec<String>)> {
    let mut j = 0usize;
    while j < args.len() {
        let a = args[j].as_str();
        if !a.starts_with('-') {
            let sub = a.to_ascii_lowercase();
            let rest = args[j + 1..].to_vec();
            return Some((sub, rest));
        }
        if matches!(
            a,
            "-C" | "-c"
                | "--git-dir"
                | "--work-tree"
                | "--namespace"
                | "--super-prefix"
                | "--config-env"
                | "--exec-path"
        ) {
            if j + 1 >= args.len() {
                return None;
            }
            j += 2;
            continue;
        }
        if a.starts_with("--git-dir=")
            || a.starts_with("--work-tree=")
            || a.starts_with("--namespace=")
            || a.starts_with("--super-prefix=")
            || a.starts_with("--config-env=")
            || a.starts_with("--exec-path=")
            || (a.starts_with("-C") && a.len() > 2)
            || (a.starts_with("-c") && a.len() > 2)
        {
            j += 1;
            continue;
        }
        if matches!(
            a,
            "-p" | "--paginate"
                | "-P"
                | "--no-pager"
                | "--no-replace-objects"
                | "--bare"
                | "--literal-pathspecs"
                | "--glob-pathspecs"
                | "--noglob-pathspecs"
                | "--icase-pathspecs"
                | "--no-optional-locks"
        ) {
            j += 1;
            continue;
        }
        // Unrecognized global flag before subcommand -> fail closed!
        return None;
    }
    None
}

/// Single token produced by the shared pure POSIX quote-aware shell lexer (Round-12, Round-14 P1-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellWordToken {
    pub text: String,
    /// `true` when any single-quoted, double-quoted, or backslash-escaped character appeared in
    /// this word (so downstream classifiers can distinguish quoted literals from shell operators).
    pub was_quoted: bool,
    /// `true` when this word contained an unescaped `$` outside single quotes (unquoted or
    /// double-quoted variable/parameter expansion like `$FILTER`, `${FILTER}`, `$1`, `$@`)
    /// (Round-8 P1-4).
    pub has_unexpanded_var: bool,
    /// Per-character canonical glob-quoting representation (Round-14 Spec P1-1):
    /// - For tokens containing NO pathname-expansion metacharacters (`*`, `?`, `[`, `]`) and not
    ///   starting with `~`, equals `text` verbatim.
    /// - Otherwise encodes every literal `\` as `\\`, every quoted glob/leading-`~` char `c` as
    ///   `\Q{c}`, and every unquoted glob/leading-`~` char `c` as `\U{c}`, so partial quoting like
    ///   `'Cargo.to'?l` (`Cargo.to\U?l`) NEVER collides with fully quoted `'Cargo.to?l'`
    ///   (`Cargo.to\Q?l`)!
    pub glob_encoded: String,
    /// `true` when this word contains at least one UNQUOTED pathname-expansion metacharacter
    /// (`*`, `?`, `[`, `]`, or leading `~`) (Round-20 Spec P1-4).
    pub has_unquoted_glob: bool,
}

/// Pure shell inspection signals extracted by the single shared POSIX command analyzer and reused
/// by `tsf-adapters::ci_workflow_parser` (Round-12 architectural consolidation & P1-5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShellInspectionSignals {
    pub inferred_capabilities: BTreeSet<String>,
    /// Playwright browsers explicitly installed via `playwright install ...` in this script
    /// (Round-58 Spec P1-6).
    pub playwright_browsers_installed: BTreeSet<String>,
    /// `true` when this script runs Playwright tests (`playwright test`, `npm run test:e2e`, etc.)
    /// without an explicit `--browser` or `--project` selector (Round-58 Spec P1-6).
    pub playwright_runs_without_explicit_browser_selection: bool,
    pub is_release_or_deploy: bool,
    pub has_opaque_command: bool,
    pub uses_qemu_multi_arch: bool,
}

/// Remove POSIX backslash-newline line continuations (`\\\n` and `\\\r\n`) strictly by quoting
/// context (POSIX §2.2.1–§2.2.3, Round-12 P1-4):
/// - Inside single quotes (`'...'`): preserved literally.
/// - Unquoted or inside double quotes (`"..."`): deleted with **ZERO whitespace inserted** so
///   `test -n\\\n""` collapses to `test -n""` (NOT `test -n ""`).
/// - Inside unquoted `#` comments: preserved until newline (no line continuation in comments).
pub fn strip_posix_line_continuations(script: &str) -> String {
    let chars: Vec<char> = script.chars().collect();
    let mut out = String::with_capacity(script.len());
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;

    while i < chars.len() {
        let ch = chars[i];
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            out.push(ch);
            i += 1;
            continue;
        }
        if in_double {
            if ch == '\\' && i + 1 < chars.len() {
                if chars[i + 1] == '\n' {
                    i += 2;
                    continue;
                }
                out.push('\\');
                out.push(chars[i + 1]);
                i += 2;
                continue;
            }
            if ch == '"' {
                in_double = false;
            }
            out.push(ch);
            i += 1;
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                out.push('\'');
                i += 1;
            }
            '"' => {
                in_double = true;
                out.push('"');
                i += 1;
            }
            '\\' if i + 1 < chars.len() => {
                if chars[i + 1] == '\n' {
                    i += 2;
                    continue;
                }
                out.push('\\');
                out.push(chars[i + 1]);
                i += 2;
            }
            '#' if i == 0
                || matches!(
                    chars[i - 1],
                    ' ' | '\t' | '\n' | ';' | '&' | '|' | '(' | ')'
                ) =>
            {
                while i < chars.len() && chars[i] != '\n' {
                    out.push(chars[i]);
                    i += 1;
                }
            }
            _ => {
                out.push(ch);
                i += 1;
            }
        }
    }
    out
}

/// Shared pure POSIX quote-aware shell word tokenizer (Round-11 P1-7, Round-12, Round-13 P2-3).
///
/// Inside `"..."`, implements POSIX §2.2.3 escape semantics: backslash ONLY escapes `$`, `` ` ``,
/// `"`, `\`, and `\n`/`\r\n`; all other `\x` retain the literal backslash (`grep -q "\."` !=
/// `grep -q "."`). Preserves UTF-8 characters verbatim, `was_quoted`, and `has_unexpanded_var`.
pub fn tokenize_shell_words_posix(cmd: &str) -> Result<Vec<ShellWordToken>, &'static str> {
    tokenize_shell_words_with_mode(cmd, true)
}

/// Returns `true` if `idx` is a POSIX tilde-expansion position in `chars`:
/// - word index 0 (`~/...`), OR
/// - immediately after the first unquoted `=` in a `NAME=...` assignment-shaped token (`CONFIG=~/ci`), OR
/// - immediately after an unquoted `:` following that `=` (`PATH=~/a:~/b`).
///
/// Shared between [`chars_have_unquoted_glob`] and [`build_per_char_glob_encoded`] so unquoted
/// tilde expansion detection and per-character quoting encoding can NEVER diverge
/// (Round-20 Spec P1-4, Round-22 Spec P1-2, Round-23 Spec P1-3).
fn is_tilde_expansion_pos(chars: &[(char, bool)], idx: usize) -> bool {
    if idx == 0 {
        return true;
    }
    if let Some(eq_idx) = chars.iter().position(|&(c, q)| !q && c == '=') {
        let lhs_valid = eq_idx > 0
            && !chars[0].0.is_ascii_digit()
            && chars[..eq_idx]
                .iter()
                .all(|&(c, q)| !q && (c.is_ascii_alphanumeric() || c == '_'));
        if lhs_valid {
            if idx == eq_idx + 1 {
                return true;
            }
            if idx > eq_idx + 1 && chars.get(idx - 1) == Some(&(':', false)) {
                return true;
            }
        }
    }
    false
}

/// Detect POSIX unquoted pathname-expansion metacharacters (`*`, `?`, `[`, `]`) OR POSIX unquoted
/// tilde expansion via [`is_tilde_expansion_pos`] (Round-20 Spec P1-4, Round-22 Spec P1-2,
/// Round-23 Spec P1-3).
fn chars_have_unquoted_glob(chars: &[(char, bool)]) -> bool {
    chars.iter().enumerate().any(|(idx, &(c, q))| {
        !q && (matches!(c, '*' | '?' | '[' | ']')
            || (c == '~' && is_tilde_expansion_pos(chars, idx)))
    })
}

fn build_per_char_glob_encoded(chars: &[(char, bool)]) -> String {
    let has_glob_or_tilde = chars.iter().enumerate().any(|(idx, &(c, _))| {
        matches!(c, '*' | '?' | '[' | ']') || (c == '~' && is_tilde_expansion_pos(chars, idx))
    });
    if !has_glob_or_tilde {
        return chars.iter().map(|(c, _)| *c).collect();
    }
    // Round-14 Spec P1-1, Round-15 Spec P1-5, & Round-23 Spec P1-3: Preserve per-character quoting
    // on glob/tilde metacharacters (including assignment-value tilde positions `CONFIG=~/ci` vs
    // `CONFIG='~/ci'`) AND on EVERY character inside an unquoted `[...]` bracket expression!
    let mut out = String::with_capacity(chars.len() + 12);
    let mut in_unquoted_bracket = false;
    let mut bracket_start_idx = 0usize;
    for (idx, &(ch, is_quoted)) in chars.iter().enumerate() {
        if in_unquoted_bracket {
            out.push('\\');
            out.push(if is_quoted { 'Q' } else { 'U' });
            out.push(ch);
            // POSIX bracket expression closing `]` (not immediately after `[` or `[!`/`[^`).
            let is_first_after_open = idx == bracket_start_idx + 1
                || (idx == bracket_start_idx + 2
                    && matches!(chars.get(bracket_start_idx + 1), Some(('!' | '^', false))));
            if !is_quoted && ch == ']' && !is_first_after_open {
                in_unquoted_bracket = false;
            }
            continue;
        }
        if matches!(ch, '*' | '?' | '[' | ']') || (ch == '~' && is_tilde_expansion_pos(chars, idx)) {
            out.push('\\');
            out.push(if is_quoted { 'Q' } else { 'U' });
            out.push(ch);
            if !is_quoted && ch == '[' {
                in_unquoted_bracket = true;
                bracket_start_idx = idx;
            }
        } else if ch == '\\' {
            out.push('\\');
            out.push('\\');
        } else {
            out.push(ch);
        }
    }
    out
}

fn tokenize_shell_words_with_mode(
    cmd: &str,
    strict_quotes: bool,
) -> Result<Vec<ShellWordToken>, &'static str> {
    let mut tokens = Vec::new();
    let mut cur_chars: Vec<(char, bool)> = Vec::new();
    let mut has_token = false;
    let mut was_quoted = false;
    let mut has_unexpanded_var = false;
    let chars: Vec<char> = cmd.chars().collect();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;

    while i < chars.len() {
        let ch = chars[i];
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur_chars.push((ch, true));
            }
            i += 1;
            continue;
        }
        if in_double {
            // Round-11 P1-7 & Round-12 P1-4: POSIX double-quote escape semantics (§2.2.3): inside
            // `"..."`, backslash ONLY escapes `$`, `` ` ``, `"`, `\`, and `\n`/`\r\n` (zero-width
            // line continuation); for every other character (e.g. `"\."`), the literal backslash
            // MUST be preserved so `grep -q "\."` NEVER collides with `grep -q "."`!
            if ch == '\\' && i + 1 < chars.len() {
                let next = chars[i + 1];
                match next {
                    '$' | '`' | '"' | '\\' => {
                        cur_chars.push((next, true));
                        i += 2;
                    }
                    '\n' => {
                        i += 2;
                    }
                    _ => {
                        cur_chars.push(('\\', true));
                        cur_chars.push((next, true));
                        i += 2;
                    }
                }
                continue;
            }
            if ch == '"' {
                in_double = false;
            } else {
                if ch == '$' {
                    has_unexpanded_var = true;
                }
                cur_chars.push((ch, true));
            }
            i += 1;
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                has_token = true;
                was_quoted = true;
                i += 1;
            }
            '"' => {
                in_double = true;
                has_token = true;
                was_quoted = true;
                i += 1;
            }
            '\\' if i + 1 < chars.len() => {
                if chars[i + 1] == '\n' {
                    i += 2;
                    continue;
                }
                has_token = true;
                was_quoted = true;
                cur_chars.push((chars[i + 1], true));
                i += 2;
            }
            // Round-25 Spec P1-2: In non-strict release/capability inspection mode, split
            // unquoted attached shell redirections (`git push>publish.log`, `npm publish>out.log`,
            // `2>publish.log`, `cmd&>out.log`) so redirection operators never fuse with the
            // preceding command or subcommand token!
            '>' | '<' if !strict_quotes => {
                let cur_is_unquoted_fd = has_token
                    && !was_quoted
                    && !cur_chars.is_empty()
                    && cur_chars.iter().all(|&(c, q)| !q && c.is_ascii_digit());
                let mut op = String::new();
                if cur_is_unquoted_fd {
                    op.extend(cur_chars.drain(..).map(|(c, _)| c));
                    has_token = false;
                    was_quoted = false;
                    has_unexpanded_var = false;
                } else if has_token {
                    let text: String = cur_chars.iter().map(|(c, _)| *c).collect();
                    let glob_encoded = build_per_char_glob_encoded(&cur_chars);
                    let has_unquoted_glob = chars_have_unquoted_glob(&cur_chars);
                    cur_chars.clear();
                    tokens.push(ShellWordToken {
                        text,
                        was_quoted,
                        has_unexpanded_var,
                        glob_encoded,
                        has_unquoted_glob,
                    });
                    has_token = false;
                    was_quoted = false;
                    has_unexpanded_var = false;
                }
                op.push(ch);
                i += 1;
                if ch == '>' {
                    if matches!(chars.get(i), Some('>' | '|' | '&')) {
                        op.push(chars[i]);
                        i += 1;
                    }
                } else if ch == '<' {
                    if chars.get(i) == Some(&'<') {
                        op.push('<');
                        i += 1;
                        if matches!(chars.get(i), Some('<' | '-')) {
                            op.push(chars[i]);
                            i += 1;
                        }
                    } else if matches!(chars.get(i), Some('>' | '&')) {
                        op.push(chars[i]);
                        i += 1;
                    }
                }
                tokens.push(ShellWordToken {
                    glob_encoded: op.clone(),
                    text: op,
                    was_quoted: false,
                    has_unexpanded_var: false,
                    has_unquoted_glob: false,
                });
            }
            '&' if !strict_quotes && chars.get(i + 1) == Some(&'>') => {
                if has_token {
                    let text: String = cur_chars.iter().map(|(c, _)| *c).collect();
                    let glob_encoded = build_per_char_glob_encoded(&cur_chars);
                    let has_unquoted_glob = chars_have_unquoted_glob(&cur_chars);
                    cur_chars.clear();
                    tokens.push(ShellWordToken {
                        text,
                        was_quoted,
                        has_unexpanded_var,
                        glob_encoded,
                        has_unquoted_glob,
                    });
                    has_token = false;
                    was_quoted = false;
                    has_unexpanded_var = false;
                }
                let mut op = "&>".to_string();
                i += 2;
                if chars.get(i) == Some(&'>') {
                    op.push('>');
                    i += 1;
                }
                tokens.push(ShellWordToken {
                    glob_encoded: op.clone(),
                    text: op,
                    was_quoted: false,
                    has_unexpanded_var: false,
                    has_unquoted_glob: false,
                });
            }
            ' ' | '\t' | '\n' => {
                if has_token {
                    let text: String = cur_chars.iter().map(|(c, _)| *c).collect();
                    let glob_encoded = build_per_char_glob_encoded(&cur_chars);
                    let has_unquoted_glob = chars_have_unquoted_glob(&cur_chars);
                    cur_chars.clear();
                    tokens.push(ShellWordToken {
                        text,
                        was_quoted,
                        has_unexpanded_var,
                        glob_encoded,
                        has_unquoted_glob,
                    });
                    has_token = false;
                    was_quoted = false;
                    has_unexpanded_var = false;
                }
                i += 1;
            }
            _ => {
                has_token = true;
                if ch == '$' {
                    has_unexpanded_var = true;
                }
                cur_chars.push((ch, false));
                i += 1;
            }
        }
    }
    if strict_quotes && (in_single || in_double) {
        return Err("unclosed quote in shell command");
    }
    if has_token {
        let text: String = cur_chars.iter().map(|(c, _)| *c).collect();
        let glob_encoded = build_per_char_glob_encoded(&cur_chars);
        let has_unquoted_glob = chars_have_unquoted_glob(&cur_chars);
        tokens.push(ShellWordToken {
            text,
            was_quoted,
            has_unexpanded_var,
            glob_encoded,
            has_unquoted_glob,
        });
    }
    Ok(tokens)
}

fn tokenize_shell_words(cmd: &str) -> Result<Vec<ShellWordToken>, &'static str> {
    tokenize_shell_words_posix(cmd)
}

/// Split an arbitrary shell script into quote-aware tokenized command segments for conservative
/// capability & release/deploy inspection (Round-12 architectural consolidation, Round-13 P2-3).
pub fn split_shell_command_segments_for_inspection(script: &str) -> Vec<Vec<ShellWordToken>> {
    split_shell_command_segments_with_stdin(script)
        .into_iter()
        .map(|(toks, _)| toks)
        .collect()
}

/// Internal variant of [`split_shell_command_segments_for_inspection`] that additionally records
/// whether each command segment receives piped stdin from an unquoted `|` / `|&` operator (NOT
/// `||`), so tools like HTTPie (`cat body.json | http https://...`) preserve stdin-body semantics
/// (Round-32 Standards P1-1).
fn split_shell_command_segments_with_stdin(script: &str) -> Vec<(Vec<ShellWordToken>, bool)> {
    let collapsed = strip_posix_line_continuations(script);
    let mut raw_segments: Vec<(String, bool)> = Vec::new();
    let mut cur = String::new();
    let mut cur_has_piped_stdin = false;
    let chars: Vec<char> = collapsed.chars().collect();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    // Round-24 Spec P1-3: Track exact POSIX word-boundary state so escaped whitespace before `#`
    // (`echo issue\ #42 && npm publish`) NEVER truncates the command as a comment!
    let mut at_word_boundary = true;

    while i < chars.len() {
        let ch = chars[i];
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            cur.push(ch);
            at_word_boundary = false;
            i += 1;
            continue;
        }
        if in_double {
            if ch == '\\' && i + 1 < chars.len() {
                cur.push('\\');
                cur.push(chars[i + 1]);
                at_word_boundary = false;
                i += 2;
                continue;
            }
            if ch == '"' {
                in_double = false;
            }
            cur.push(ch);
            at_word_boundary = false;
            i += 1;
            continue;
        }
        match ch {
            '\'' => {
                in_single = true;
                cur.push('\'');
                at_word_boundary = false;
                i += 1;
            }
            '"' => {
                in_double = true;
                cur.push('"');
                at_word_boundary = false;
                i += 1;
            }
            '\\' if i + 1 < chars.len() => {
                let next = chars[i + 1];
                cur.push('\\');
                cur.push(next);
                if next != '\n' {
                    at_word_boundary = false;
                }
                i += 2;
            }
            '#' if at_word_boundary => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            '|' => {
                let trimmed = trim_posix_shell_whitespace(&cur);
                if !trimmed.is_empty() {
                    raw_segments.push((trimmed.to_string(), cur_has_piped_stdin));
                }
                cur.clear();
                at_word_boundary = true;
                if chars.get(i + 1) == Some(&'|') {
                    // `||` is logical OR, NOT a pipe!
                    cur_has_piped_stdin = false;
                    i += 2;
                } else if chars.get(i + 1) == Some(&'&') {
                    cur_has_piped_stdin = true;
                    i += 2;
                } else {
                    cur_has_piped_stdin = true;
                    i += 1;
                }
            }
            '\n' | ';' | '(' | ')' => {
                let trimmed = trim_posix_shell_whitespace(&cur);
                let had_segment = !trimmed.is_empty();
                if had_segment {
                    raw_segments.push((trimmed.to_string(), cur_has_piped_stdin));
                }
                cur.clear();
                // Round-33 Standards P1-1 & Round-34 Standards P1-1: Preserve `cur_has_piped_stdin`
                // across newlines AND opening subshell `(` immediately following `|` (e.g.
                // `cat body.json |\n  http https://...`, `cat body.json | (http https://...)`)!
                if had_segment || !matches!(ch, '\n' | '(') {
                    cur_has_piped_stdin = false;
                }
                at_word_boundary = true;
                i += 1;
            }
            '&' => {
                if i + 1 < chars.len() && chars[i + 1] == '&' {
                    let trimmed = trim_posix_shell_whitespace(&cur);
                    if !trimmed.is_empty() {
                        raw_segments.push((trimmed.to_string(), cur_has_piped_stdin));
                    }
                    cur.clear();
                    cur_has_piped_stdin = false;
                    at_word_boundary = true;
                    i += 2;
                } else if (i > 0 && matches!(chars[i - 1], '>' | '<'))
                    || (i + 1 < chars.len() && chars[i + 1] == '>')
                {
                    cur.push('&');
                    at_word_boundary = false;
                    i += 1;
                } else {
                    // Round-24 Spec P1-9: Split single unquoted `&` background operator into
                    // separate command segments so `echo starting & npm publish` inspects BOTH!
                    let trimmed = trim_posix_shell_whitespace(&cur);
                    if !trimmed.is_empty() {
                        raw_segments.push((trimmed.to_string(), cur_has_piped_stdin));
                    }
                    cur.clear();
                    cur_has_piped_stdin = false;
                    at_word_boundary = true;
                    i += 1;
                }
            }
            _ => {
                cur.push(ch);
                at_word_boundary = is_posix_shell_whitespace(ch);
                i += 1;
            }
        }
    }
    let trimmed = trim_posix_shell_whitespace(&cur);
    if !trimmed.is_empty() {
        raw_segments.push((trimmed.to_string(), cur_has_piped_stdin));
    }

    raw_segments
        .into_iter()
        .filter_map(|(seg, piped)| {
            tokenize_shell_words_with_mode(&seg, false)
                .ok()
                .map(|toks| (toks, piped))
        })
        .filter(|(toks, _)| !toks.is_empty())
        .collect()
}

fn is_unquoted_stdin_redirection_token(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    let fd = &tok[..i];
    let rest = &tok[i..];
    (fd.is_empty() || fd == "0") && rest.starts_with('<')
}

fn is_unquoted_redirection_token(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    let rest = &tok[i..];
    rest.starts_with('>') || rest.starts_with('<') || rest.starts_with("&>")
}

fn is_standalone_redirection_operator(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    matches!(
        &tok[i..],
        ">" | ">>" | ">|" | "<" | "<>" | "<<" | "<<-" | "<<<" | "&>" | "&>>" | ">&" | "<&"
    )
}

/// Extract inner shell scripts from unquoted and double-quoted `$(...)` and `` `...` `` command
/// substitutions (ignoring single-quoted literals) so release/deploy inspection recursively
/// detects commands inside `echo "$(npm publish)"` or `` echo `git push` `` (Round-25 Spec P1-6).
///
/// Returns `Err(())` on unbalanced substitution syntax so the caller can fail closed (`Retained`).
fn extract_shell_command_substitutions(script: &str) -> Result<Vec<String>, ()> {
    let chars: Vec<char> = script.chars().collect();
    let mut subs = Vec::new();
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut at_word_boundary = true;

    while i < chars.len() {
        let ch = chars[i];
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            at_word_boundary = false;
            i += 1;
            continue;
        }
        if !in_double && ch == '#' && at_word_boundary {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            at_word_boundary = true;
            continue;
        }
        if ch == '\\' && i + 1 < chars.len() {
            let next = chars[i + 1];
            if !in_double && next != '\n' {
                at_word_boundary = false;
            }
            i += 2;
            continue;
        }
        if !in_double && ch == '\'' {
            in_single = true;
            at_word_boundary = false;
            i += 1;
            continue;
        }
        if ch == '"' {
            in_double = !in_double;
            at_word_boundary = false;
            i += 1;
            continue;
        }
        if ch == '$' && chars.get(i + 1) == Some(&'(') {
            i += 2;
            let mut inner = String::new();
            let mut paren_depth: usize = 1;
            let mut sub_single = false;
            let mut sub_double = false;
            while i < chars.len() && paren_depth > 0 {
                let sc = chars[i];
                if sub_single {
                    if sc == '\'' {
                        sub_single = false;
                    }
                    inner.push(sc);
                    i += 1;
                    continue;
                }
                if sc == '\\' && i + 1 < chars.len() {
                    inner.push(sc);
                    inner.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if sub_double {
                    if sc == '"' {
                        sub_double = false;
                    } else if sc == '$' && chars.get(i + 1) == Some(&'(') {
                        paren_depth += 1;
                        inner.push('$');
                        inner.push('(');
                        i += 2;
                        continue;
                    }
                    inner.push(sc);
                    i += 1;
                    continue;
                }
                match sc {
                    '\'' => {
                        sub_single = true;
                        inner.push(sc);
                        i += 1;
                    }
                    '"' => {
                        sub_double = true;
                        inner.push(sc);
                        i += 1;
                    }
                    '(' => {
                        paren_depth += 1;
                        inner.push(sc);
                        i += 1;
                    }
                    ')' => {
                        paren_depth -= 1;
                        if paren_depth > 0 {
                            inner.push(sc);
                        }
                        i += 1;
                    }
                    _ => {
                        inner.push(sc);
                        i += 1;
                    }
                }
            }
            if paren_depth != 0 {
                return Err(());
            }
            if !trim_posix_shell_whitespace(&inner).is_empty() {
                subs.push(inner);
            }
            at_word_boundary = false;
            continue;
        }
        if ch == '`' {
            i += 1;
            let mut inner = String::new();
            let mut closed = false;
            while i < chars.len() {
                let bc = chars[i];
                if bc == '\\' && i + 1 < chars.len() {
                    let next = chars[i + 1];
                    if matches!(next, '$' | '`' | '\\') || (in_double && next == '"') {
                        inner.push(next);
                    } else {
                        inner.push('\\');
                        inner.push(next);
                    }
                    i += 2;
                    continue;
                }
                if bc == '`' {
                    closed = true;
                    i += 1;
                    break;
                }
                inner.push(bc);
                i += 1;
            }
            if !closed {
                return Err(());
            }
            if !trim_posix_shell_whitespace(&inner).is_empty() {
                subs.push(inner);
            }
            at_word_boundary = false;
            continue;
        }
        if !in_double {
            at_word_boundary = is_posix_shell_whitespace(ch)
                || matches!(ch, ';' | '&' | '|' | '(' | ')' | '<' | '>');
        }
        i += 1;
    }

    Ok(subs)
}

/// Shared pure capability + release/deploy shell script inspector reused by
/// `tsf-adapters::ci_workflow_parser` (Round-12 architectural consolidation & P1-5).
///
/// Peels recognized execution wrappers (`env`, `command`, `timeout`/`gtimeout`, `time`, `nice`,
/// `ionice`, `nohup`, `xvfb-run`, `stdbuf`, `sudo`/`doas`, and `sh -c`/`bash -c` inner scripts)
/// and conservatively classifies provider-agnostic publishing and deployment commands (`npm publish`,
/// `cargo publish`, `kubectl apply`, `helm upgrade`, `terraform apply`, `docker push`, etc.).
pub fn inspect_shell_script_capabilities_and_release(script: &str) -> ShellInspectionSignals {
    inspect_shell_script_capabilities_and_release_with_hook(script, |_, _, _, _| false)
}

/// Same as [`inspect_shell_script_capabilities_and_release`], accepting an adapter-supplied
/// provider-specific command classifier hook `(exe_base, lower_args, raw_args, has_stdin_input) -> bool`
/// invoked on every unwrapped command (including nested `sh -c`, package runners, and `$(...)` /
/// backtick command substitutions) so `tsf-policy` remains 100% free of Git-host-specific CLI/API
/// strings (Round-26 Standards P1-2 & P2-1, Round-32 Standards P1-1).
pub fn inspect_shell_script_capabilities_and_release_with_hook<F>(
    script: &str,
    provider_release_hook: F,
) -> ShellInspectionSignals
where
    F: FnMut(&str, &[String], &[String], bool) -> bool,
{
    inspect_shell_script_capabilities_and_release_with_env_and_hook(
        script,
        &BTreeMap::new(),
        provider_release_hook,
    )
}

#[derive(Debug, Clone, Default)]
struct ShellInspectionEnv {
    remote_docker: bool,
    cargo_aliases: BTreeMap<String, String>,
    node_options: Option<String>,
    goflags: Option<String>,
    /// Round-51 Standards P1-2: Store exact-case `npm_config_*` / `NPM_CONFIG_*` env entries so
    /// `unset npm_config_script_shell` or `npm_config_script_shell=""` NEVER clears uppercase
    /// `NPM_CONFIG_SCRIPT_SHELL`!
    raw_npm_config: BTreeMap<String, String>,
    /// Round-55 Standards P1-2: Cargo/Rust execution-hook env vars (`RUSTC_WRAPPER`,
    /// `RUSTC_WORKSPACE_WRAPPER`, `CARGO_BUILD_RUSTC_WRAPPER`,
    /// `CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER`, `RUSTC`, `CARGO_BUILD_RUSTC`,
    /// `CARGO_TARGET_*_RUNNER`, `CARGO_TARGET_*_LINKER`).
    rust_exec_hooks: BTreeMap<String, String>,
    /// Round-57 Standards P1-2: Cargo/Rust compiler flag env vars (`RUSTFLAGS`, `RUSTDOCFLAGS`,
    /// `CARGO_ENCODED_RUSTFLAGS`, `CARGO_ENCODED_RUSTDOCFLAGS`, `CARGO_TARGET_*_RUSTFLAGS`).
    rust_flags_env: BTreeMap<String, String>,
    /// Round-57 Standards P1-1: Inherited `MOCHA_OPTIONS` inspected on `mocha`.
    mocha_options: Option<String>,
    /// Round-55 Standards P1-3: Inherited `PYTEST_ADDOPTS` flags inspected on `pytest` /
    /// `python -m pytest`.
    pytest_addopts: Option<String>,
    /// Round-56 Standards P1-4: Inherited `PYTEST_PLUGINS` comma/whitespace-separated plugins
    /// inspected on `pytest` / `python -m pytest`.
    pytest_plugins: Option<String>,
    /// Round-55 Standards P1-4: Inherited `RIPGREP_CONFIG_PATH` inspected on `rg`.
    ripgrep_config_path: Option<String>,
}

/// Round-57 Standards P1-2 & Round-58 Standards P1-1: UTF-8-safe matcher for Rust/Cargo
/// compiler-flags environment vars (`RUSTFLAGS`, `RUSTDOCFLAGS`, `CARGO_BUILD_RUSTFLAGS`,
/// `CARGO_BUILD_RUSTDOCFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_ENCODED_RUSTDOCFLAGS`,
/// `CARGO_TARGET_*_RUSTFLAGS`, `CARGO_TARGET_*_RUSTDOCFLAGS`).
fn is_rust_flags_env_key(key: &str) -> bool {
    matches!(
        key,
        "RUSTFLAGS"
            | "RUSTDOCFLAGS"
            | "CARGO_BUILD_RUSTFLAGS"
            | "CARGO_BUILD_RUSTDOCFLAGS"
            | "CARGO_ENCODED_RUSTFLAGS"
            | "CARGO_ENCODED_RUSTDOCFLAGS"
    ) || (key.starts_with("CARGO_TARGET_")
        && (key.ends_with("_RUSTFLAGS") || key.ends_with("_RUSTDOCFLAGS"))
        && key.len() > "CARGO_TARGET__RUSTFLAGS".len())
}

/// Round-55 Standards P1-2, Round-56 Standards P1-2, & Round-62 Standards P1-3: UTF-8-safe
/// matcher for Rust/Cargo executable hook environment vars (`RUSTC*`, `RUSTDOC`,
/// `CARGO_BUILD_RUSTDOC`, `RUSTFMT`, `CLIPPY_DRIVER`, `CARGO_TARGET_*_RUNNER`,
/// `CARGO_TARGET_*_LINKER`).
fn is_rust_exec_hook_env_key(key: &str) -> bool {
    matches!(
        key,
        "RUSTC_WRAPPER"
            | "RUSTC_WORKSPACE_WRAPPER"
            | "CARGO_BUILD_RUSTC_WRAPPER"
            | "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER"
            | "RUSTC"
            | "CARGO_BUILD_RUSTC"
            | "RUSTDOC"
            | "CARGO_BUILD_RUSTDOC"
            | "RUSTFMT"
            | "CLIPPY_DRIVER"
    ) || (key.starts_with("CARGO_TARGET_")
        && (key.ends_with("_RUNNER") || key.ends_with("_LINKER"))
        && key.len() > "CARGO_TARGET__RUNNER".len())
}

/// Round-51 Standards P1-4: UTF-8-safe case-insensitive `npm_config_` prefix parser (NEVER
/// performs unchecked `&key[..N]` byte slicing on arbitrary Unicode strings!).
fn parse_npm_config_env_key(key: &str) -> Option<String> {
    const PREFIX: &[u8] = b"npm_config_";
    let bytes = key.as_bytes();
    if bytes.len() <= PREFIX.len() || !bytes[..PREFIX.len()].eq_ignore_ascii_case(PREFIX) {
        return None;
    }
    let suffix = key.get(PREFIX.len()..)?;
    let norm = suffix.trim().to_ascii_lowercase().replace('-', "_");
    (!norm.is_empty()).then_some(norm)
}

fn is_benign_npm_config_env_suffix(suffix: &str) -> bool {
    matches!(
        suffix,
        "cache"
            | "offline"
            | "prefer_offline"
            | "prefer_online"
            | "loglevel"
            | "audit"
            | "fund"
            | "update_notifier"
            | "progress"
            | "color"
            | "yes"
            | "ci"
    )
}

impl ShellInspectionEnv {
    fn from_env_map(effective_env: &BTreeMap<String, String>) -> Self {
        let mut ctx = Self::default();
        if effective_env
            .get("DOCKER_HOST")
            .is_some_and(|v| docker_host_is_non_local(v))
            || effective_env
                .get("DOCKER_CONTEXT")
                .is_some_and(|v| docker_context_is_non_local(v))
        {
            ctx.remote_docker = true;
        }
        if let Some(v) = effective_env.get("NODE_OPTIONS")
            && !v.trim().is_empty()
        {
            ctx.node_options = Some(v.clone());
        }
        if let Some(v) = effective_env.get("GOFLAGS")
            && !v.trim().is_empty()
        {
            ctx.goflags = Some(v.clone());
        }
        if let Some(v) = effective_env.get("MOCHA_OPTIONS")
            && !v.trim().is_empty()
        {
            ctx.mocha_options = Some(v.clone());
        }
        if let Some(v) = effective_env.get("PYTEST_ADDOPTS")
            && !v.trim().is_empty()
        {
            ctx.pytest_addopts = Some(v.clone());
        }
        if let Some(v) = effective_env.get("PYTEST_PLUGINS")
            && !v.trim().is_empty()
        {
            ctx.pytest_plugins = Some(v.clone());
        }
        if let Some(v) = effective_env.get("RIPGREP_CONFIG_PATH")
            && !v.trim().is_empty()
        {
            ctx.ripgrep_config_path = Some(v.clone());
        }
        for (k, v) in effective_env {
            if let Some(alias) = parse_cargo_alias_env_key(k) {
                ctx.cargo_aliases.insert(alias, v.clone());
            }
            if parse_npm_config_env_key(k).is_some() {
                ctx.raw_npm_config.insert(k.clone(), v.clone());
            }
            if is_rust_exec_hook_env_key(k) && !v.trim().is_empty() {
                ctx.rust_exec_hooks.insert(k.clone(), v.clone());
            }
            if is_rust_flags_env_key(k) && !v.is_empty() {
                ctx.rust_flags_env.insert(k.clone(), v.clone());
            }
        }
        ctx
    }

    fn apply_assignment(&mut self, tok: &str) {
        let Some((k, v)) = tok.split_once('=') else {
            return;
        };
        if (k == "DOCKER_HOST" && docker_host_is_non_local(v))
            || (k == "DOCKER_CONTEXT" && docker_context_is_non_local(v))
        {
            self.remote_docker = true;
        }
        if k == "NODE_OPTIONS" {
            self.node_options = (!v.trim().is_empty()).then(|| v.to_string());
        }
        if k == "GOFLAGS" {
            self.goflags = (!v.trim().is_empty()).then(|| v.to_string());
        }
        if k == "MOCHA_OPTIONS" {
            self.mocha_options = (!v.trim().is_empty()).then(|| v.to_string());
        }
        if k == "PYTEST_ADDOPTS" {
            self.pytest_addopts = (!v.trim().is_empty()).then(|| v.to_string());
        }
        if k == "PYTEST_PLUGINS" {
            self.pytest_plugins = (!v.trim().is_empty()).then(|| v.to_string());
        }
        if k == "RIPGREP_CONFIG_PATH" {
            self.ripgrep_config_path = (!v.trim().is_empty()).then(|| v.to_string());
        }
        if let Some(alias) = parse_cargo_alias_env_key(k) {
            self.cargo_aliases.insert(alias, v.to_string());
        }
        if parse_npm_config_env_key(k).is_some() {
            self.raw_npm_config.insert(k.to_string(), v.to_string());
        }
        if is_rust_exec_hook_env_key(k) {
            if v.trim().is_empty() {
                self.rust_exec_hooks.remove(k);
            } else {
                self.rust_exec_hooks.insert(k.to_string(), v.to_string());
            }
        }
        if is_rust_flags_env_key(k) {
            if v.is_empty() {
                self.rust_flags_env.remove(k);
            } else {
                self.rust_flags_env.insert(k.to_string(), v.to_string());
            }
        }
    }

    fn apply_unset(&mut self, key: &str) {
        if key == "NODE_OPTIONS" {
            self.node_options = None;
        } else if key == "GOFLAGS" {
            self.goflags = None;
        } else if key == "MOCHA_OPTIONS" {
            self.mocha_options = None;
        } else if key == "PYTEST_ADDOPTS" {
            self.pytest_addopts = None;
        } else if key == "PYTEST_PLUGINS" {
            self.pytest_plugins = None;
        } else if key == "RIPGREP_CONFIG_PATH" {
            self.ripgrep_config_path = None;
        } else if let Some(alias) = parse_cargo_alias_env_key(key) {
            self.cargo_aliases.remove(&alias);
        }
        // Exact-case removal: `unset npm_config_script_shell` never clears `NPM_CONFIG_SCRIPT_SHELL`.
        self.raw_npm_config.remove(key);
        self.rust_exec_hooks.remove(key);
        self.rust_flags_env.remove(key);
    }

    fn inherit_key_from(&mut self, key: &str, outer: &ShellInspectionEnv) {
        if matches!(key, "DOCKER_HOST" | "DOCKER_CONTEXT") && outer.remote_docker {
            self.remote_docker = true;
        } else if key == "NODE_OPTIONS" {
            if let Some(ref v) = outer.node_options {
                self.node_options = Some(v.clone());
            }
        } else if key == "GOFLAGS" {
            if let Some(ref v) = outer.goflags {
                self.goflags = Some(v.clone());
            }
        } else if key == "MOCHA_OPTIONS" {
            if let Some(ref v) = outer.mocha_options {
                self.mocha_options = Some(v.clone());
            }
        } else if key == "PYTEST_ADDOPTS" {
            if let Some(ref v) = outer.pytest_addopts {
                self.pytest_addopts = Some(v.clone());
            }
        } else if key == "PYTEST_PLUGINS" {
            if let Some(ref v) = outer.pytest_plugins {
                self.pytest_plugins = Some(v.clone());
            }
        } else if key == "RIPGREP_CONFIG_PATH" {
            if let Some(ref v) = outer.ripgrep_config_path {
                self.ripgrep_config_path = Some(v.clone());
            }
        } else if let Some(alias) = parse_cargo_alias_env_key(key)
            && let Some(val) = outer.cargo_aliases.get(&alias)
        {
            self.cargo_aliases.insert(alias, val.clone());
        }
        if let Some(val) = outer.raw_npm_config.get(key) {
            self.raw_npm_config.insert(key.to_string(), val.clone());
        }
        if let Some(val) = outer.rust_exec_hooks.get(key) {
            self.rust_exec_hooks.insert(key.to_string(), val.clone());
        }
        if let Some(val) = outer.rust_flags_env.get(key) {
            self.rust_flags_env.insert(key.to_string(), val.clone());
        }
    }
}

fn parse_cargo_alias_env_key(key: &str) -> Option<String> {
    let rest = key.strip_prefix("CARGO_ALIAS_")?;
    let norm = rest.trim().to_ascii_lowercase().replace('-', "_");
    (!norm.is_empty()).then_some(norm)
}

/// Same as [`inspect_shell_script_capabilities_and_release_with_env_and_hook`], additionally
/// seeding `preceding_playwright_browsers` from earlier steps in the same CI job so strict
/// execution order is enforced (`playwright install chromium` MUST precede `playwright test` /
/// `npm run test:e2e`!) (Round-59 Spec P1-5 & P1-6).
pub fn inspect_shell_script_capabilities_and_release_with_env_and_preceding_browsers<F>(
    script: &str,
    effective_env: &BTreeMap<String, String>,
    preceding_playwright_browsers: &BTreeSet<String>,
    mut provider_release_hook: F,
) -> ShellInspectionSignals
where
    F: FnMut(&str, &[String], &[String], bool) -> bool,
{
    let mut out = ShellInspectionSignals {
        playwright_browsers_installed: preceding_playwright_browsers.clone(),
        ..Default::default()
    };
    let initial_env = ShellInspectionEnv::from_env_map(effective_env);
    inspect_shell_script_recursive(
        script,
        false,
        &initial_env,
        0,
        &mut out,
        &mut provider_release_hook,
    );
    out
}

/// Round-41 Spec P1-2 & Round-45 P1-2: Env-aware variant of
/// [`inspect_shell_script_capabilities_and_release_with_hook`] so workflow/job/step `env:` entries
/// such as `DOCKER_HOST=ssh://...`, `DOCKER_CONTEXT=prod`, or `CARGO_ALIAS_SHIP=publish` propagate
/// into shell release/deploy and opacity classification alongside inline shell assignments.
pub fn inspect_shell_script_capabilities_and_release_with_env_and_hook<F>(
    script: &str,
    effective_env: &BTreeMap<String, String>,
    provider_release_hook: F,
) -> ShellInspectionSignals
where
    F: FnMut(&str, &[String], &[String], bool) -> bool,
{
    inspect_shell_script_capabilities_and_release_with_env_and_preceding_browsers(
        script,
        effective_env,
        &BTreeSet::new(),
        provider_release_hook,
    )
}

fn docker_host_is_non_local(raw: &str) -> bool {
    let trimmed = raw
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .trim();
    if trimmed.is_empty() {
        return false;
    }
    if trimmed.contains('$') || trimmed.contains('`') || trimmed.contains("{{") {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    !lower.starts_with("unix://")
}

fn docker_context_is_non_local(raw: &str) -> bool {
    let trimmed = raw
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .trim();
    !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("default")
}

fn inspect_shell_script_recursive<F>(
    script: &str,
    inherited_stdin: bool,
    inherited_env: &ShellInspectionEnv,
    depth: usize,
    out: &mut ShellInspectionSignals,
    provider_release_hook: &mut F,
) where
    F: FnMut(&str, &[String], &[String], bool) -> bool,
{
    if depth > 8 {
        // Round-25 Spec P1-6 & Round-26 Spec P1-8: Exceeding command-substitution / wrapper nesting
        // depth ALWAYS fails closed to conservative workflow retention.
        out.is_release_or_deploy = true;
        out.has_opaque_command = true;
        return;
    }
    let lower = script.to_ascii_lowercase();
    if lower.contains("tonistiigi/binfmt") || lower.contains("qemu-user-static") {
        out.uses_qemu_multi_arch = true;
    }

    // Round-25 Spec P1-6: Recursively inspect unquoted and double-quoted `$(...)` and `` `...` ``
    // command substitutions so `echo "$(npm publish)"` or `` echo `git push` `` always retains the
    // workflow!
    let mut script_env = inherited_env.clone();
    match extract_shell_command_substitutions(script) {
        Ok(subs) => {
            for inner in subs {
                // Round-34 Standards P1-1: Propagate `inherited_stdin` into `$(...)` / backtick
                // command substitutions so `cat body.json | sh -c 'echo "$(http https://...)"'`
                // preserves stdin-body semantics!
                inspect_shell_script_recursive(
                    &inner,
                    inherited_stdin,
                    &script_env,
                    depth + 1,
                    out,
                    provider_release_hook,
                );
            }
        }
        Err(()) => {
            out.is_release_or_deploy = true;
        }
    }

    for (raw_tokens, piped_stdin) in split_shell_command_segments_with_stdin(script) {
        // Track script-level `DOCKER_HOST=...` / `CARGO_ALIAS_*=...` / `export ...` across
        // segments in the same script!
        if raw_tokens
            .iter()
            .all(|t| is_shell_env_assignment(&t.text))
        {
            for t in &raw_tokens {
                script_env.apply_assignment(&t.text);
            }
            continue;
        }
        if raw_tokens
            .first()
            .is_some_and(|t| t.text == "export")
        {
            for t in &raw_tokens[1..] {
                script_env.apply_assignment(&t.text);
            }
            continue;
        }
        if raw_tokens
            .first()
            .is_some_and(|t| t.text == "unset")
        {
            for t in &raw_tokens[1..] {
                if !t.text.starts_with('-') {
                    script_env.apply_unset(&t.text);
                }
            }
            continue;
        }
        inspect_single_shell_segment_tokens(
            &raw_tokens,
            piped_stdin || inherited_stdin,
            &script_env,
            depth,
            out,
            provider_release_hook,
        );
    }
}

fn skip_leading_redirections(
    raw_tokens: &[ShellWordToken],
    head: &mut usize,
    saw_stdin_redir: &mut bool,
) {
    while *head < raw_tokens.len() {
        let tok = &raw_tokens[*head];
        if !tok.was_quoted && is_unquoted_redirection_token(&tok.text) {
            if is_unquoted_stdin_redirection_token(&tok.text) {
                *saw_stdin_redir = true;
            }
            if is_standalone_redirection_operator(&tok.text) && *head + 1 < raw_tokens.len() {
                *head += 2;
            } else {
                *head += 1;
            }
        } else {
            break;
        }
    }
}

fn inspect_single_shell_segment_tokens<F>(
    raw_tokens: &[ShellWordToken],
    piped_stdin: bool,
    inherited_env: &ShellInspectionEnv,
    depth: usize,
    out: &mut ShellInspectionSignals,
    provider_release_hook: &mut F,
) where
    F: FnMut(&str, &[String], &[String], bool) -> bool,
{
    if raw_tokens.is_empty() {
        return;
    }
    if depth > 8 {
        // Round-26 Spec P1-8: Exceeding recursion depth ALWAYS fails closed to retention!
        out.is_release_or_deploy = true;
        out.has_opaque_command = true;
        return;
    }
    // Strip leading unquoted redirections, shell control keywords (`then`, `else`, `do`, `elif`,
    // `if`, `while`, `until`, `!`, `{`, `exec` — Round-32 Spec P1-7), leading `KEY=VAL` env
    // assignments (NOT counted against `wrapper_hops`!), and execution wrappers (`env`, `command`,
    // `timeout`, `gtimeout`, `time`, `nice`, `ionice`, `nohup`, `xvfb-run`, `stdbuf`, `sudo`, `doas`).
    let mut head = 0usize;
    let mut wrapper_hops = 0usize;
    let mut saw_stdin_redir = false;
    let mut seg_env = inherited_env.clone();
    while head < raw_tokens.len() && wrapper_hops < 16 {
        skip_leading_redirections(raw_tokens, &mut head, &mut saw_stdin_redir);
        let Some(tok) = raw_tokens.get(head) else {
            return;
        };
        if !tok.was_quoted
            && matches!(
                tok.text.as_str(),
                "then" | "else" | "do" | "elif" | "if" | "while" | "until" | "!" | "{" | "exec"
            )
        {
            head += 1;
            wrapper_hops += 1;
            continue;
        }
        // Round-26 Spec P1-8: Do NOT count leading `KEY=VAL` env assignments against `wrapper_hops`!
        if is_shell_env_assignment(&tok.text) {
            seg_env.apply_assignment(&tok.text);
            head += 1;
            continue;
        }
        let lower_t = tok.text.to_ascii_lowercase();
        let base = lower_t.rsplit('/').next().unwrap_or(lower_t.as_str());
        match base {
            "env" => {
                head += 1;
                wrapper_hops += 1;
                while head < raw_tokens.len() {
                    skip_leading_redirections(raw_tokens, &mut head, &mut saw_stdin_redir);
                    let Some(ew) = raw_tokens.get(head) else {
                        break;
                    };
                    if ew.text == "--" {
                        head += 1;
                        break;
                    }
                    // Round-20 Spec P1-3, Round-21 Spec P1-2, Round-22 Spec P1-3, & Round-23 Spec P1-4:
                    // GNU/BSD `env -S` / `--split-string` (including grouped short options like
                    // `env -iS`, `env -0S`, `env -vS`) uses its own non-POSIX escape/splitting
                    // grammar (`\_`, `\c`, `${VAR}`, etc.). Conservatively classify ANY `env -S` /
                    // grouped `-*S*` / `--split-string` invocation as `is_release_or_deploy = true`
                    // unconditionally so no coreutils `-S` syntax can ever evade workflow retention!
                    if matches!(ew.text.as_str(), "-S" | "--split-string")
                        || ew.text.starts_with("--split-string=")
                        || (ew.text.starts_with('-')
                            && !ew.text.starts_with("--")
                            && ew.text[1..].contains('S'))
                    {
                        out.is_release_or_deploy = true;
                        return;
                    } else if matches!(ew.text.as_str(), "-i" | "--ignore-environment") {
                        seg_env.node_options = None;
                        seg_env.goflags = None;
                        seg_env.mocha_options = None;
                        seg_env.pytest_addopts = None;
                        seg_env.pytest_plugins = None;
                        seg_env.ripgrep_config_path = None;
                        seg_env.raw_npm_config.clear();
                        seg_env.cargo_aliases.clear();
                        seg_env.rust_exec_hooks.clear();
                        seg_env.rust_flags_env.clear();
                        head += 1;
                    } else if matches!(ew.text.as_str(), "-u" | "--unset")
                        && head + 1 < raw_tokens.len()
                    {
                        if let Some(k) = raw_tokens.get(head + 1) {
                            seg_env.apply_unset(&k.text);
                        }
                        head += 2;
                    } else if let Some(k) = ew.text.strip_prefix("--unset=") {
                        seg_env.apply_unset(k);
                        head += 1;
                    } else if matches!(ew.text.as_str(), "-C" | "--chdir")
                        && head + 1 < raw_tokens.len()
                    {
                        head += 2;
                    } else if ew.text.starts_with('-') || is_shell_env_assignment(&ew.text) {
                        seg_env.apply_assignment(&ew.text);
                        head += 1;
                    } else {
                        break;
                    }
                }
            }
            "command" => {
                head += 1;
                wrapper_hops += 1;
                let mut is_lookup = false;
                while head < raw_tokens.len() {
                    let Some(cw) = raw_tokens.get(head) else {
                        break;
                    };
                    if cw.text == "--" {
                        head += 1;
                        break;
                    }
                    if matches!(cw.text.as_str(), "-v" | "-V") {
                        is_lookup = true;
                        head += 1;
                    } else if cw.text.starts_with('-') {
                        head += 1;
                    } else {
                        break;
                    }
                }
                if is_lookup {
                    return;
                }
            }
            "timeout" | "gtimeout" => {
                head += 1;
                wrapper_hops += 1;
                while head < raw_tokens.len() {
                    let Some(tw) = raw_tokens.get(head) else {
                        break;
                    };
                    if tw.text == "--" {
                        head += 1;
                        break;
                    }
                    if matches!(tw.text.as_str(), "-k" | "--kill-after" | "-s" | "--signal")
                        && head + 1 < raw_tokens.len()
                    {
                        head += 2;
                    } else if tw.text.starts_with('-') {
                        head += 1;
                    } else {
                        break;
                    }
                }
                // Consume the required duration positional argument (e.g. `120`, `5m`).
                if head < raw_tokens.len() {
                    head += 1;
                }
            }
            "time" => {
                head += 1;
                wrapper_hops += 1;
                while head < raw_tokens.len() {
                    let Some(tw) = raw_tokens.get(head) else {
                        break;
                    };
                    if tw.text == "--" {
                        head += 1;
                        break;
                    }
                    if matches!(tw.text.as_str(), "-f" | "--format" | "-o" | "--output")
                        && head + 1 < raw_tokens.len()
                    {
                        head += 2;
                    } else if tw.text.starts_with('-') {
                        head += 1;
                    } else {
                        break;
                    }
                }
            }
            "nice" => {
                head += 1;
                wrapper_hops += 1;
                while head < raw_tokens.len() {
                    let Some(nw) = raw_tokens.get(head) else {
                        break;
                    };
                    if nw.text == "--" {
                        head += 1;
                        break;
                    }
                    if matches!(nw.text.as_str(), "-n" | "--adjustment") && head + 1 < raw_tokens.len() {
                        head += 2;
                    } else if nw.text.starts_with('-') {
                        head += 1;
                    } else {
                        break;
                    }
                }
            }
            "ionice" => {
                head += 1;
                wrapper_hops += 1;
                while head < raw_tokens.len() {
                    let Some(iw) = raw_tokens.get(head) else {
                        break;
                    };
                    if iw.text == "--" {
                        head += 1;
                        break;
                    }
                    if matches!(iw.text.as_str(), "-c" | "--class" | "-n" | "--classdata")
                        && head + 1 < raw_tokens.len()
                    {
                        head += 2;
                    } else if iw.text.starts_with('-') {
                        head += 1;
                    } else {
                        break;
                    }
                }
            }
            "nohup" => {
                head += 1;
                wrapper_hops += 1;
                if raw_tokens.get(head).is_some_and(|w| w.text == "--") {
                    head += 1;
                }
            }
            "xvfb-run" => {
                head += 1;
                wrapper_hops += 1;
                while head < raw_tokens.len() {
                    let Some(xw) = raw_tokens.get(head) else {
                        break;
                    };
                    if xw.text == "--" {
                        head += 1;
                        break;
                    }
                    if matches!(
                        xw.text.as_str(),
                        "-n" | "--server-num"
                            | "-e"
                            | "--error-file"
                            | "-f"
                            | "--auth-file"
                            | "-s"
                            | "--server-args"
                            | "-w"
                            | "--wait"
                    ) && head + 1 < raw_tokens.len()
                    {
                        head += 2;
                    } else if xw.text.starts_with('-') {
                        head += 1;
                    } else {
                        break;
                    }
                }
            }
            "stdbuf" => {
                head += 1;
                wrapper_hops += 1;
                while head < raw_tokens.len() {
                    let Some(sw) = raw_tokens.get(head) else {
                        break;
                    };
                    if sw.text == "--" {
                        head += 1;
                        break;
                    }
                    if matches!(sw.text.as_str(), "-i" | "-o" | "-e") && head + 1 < raw_tokens.len()
                    {
                        head += 2;
                    } else if sw.text.starts_with('-') {
                        head += 1;
                    } else {
                        break;
                    }
                }
            }
            "sudo" | "doas" => {
                head += 1;
                wrapper_hops += 1;
                while head < raw_tokens.len() {
                    let Some(sw) = raw_tokens.get(head) else {
                        break;
                    };
                    if sw.text == "--" {
                        head += 1;
                        break;
                    }
                    if matches!(sw.text.as_str(), "-u" | "-g" | "-C" | "-h" | "-p" | "-r" | "-t")
                        && head + 1 < raw_tokens.len()
                    {
                        head += 2;
                    } else if sw.text.starts_with('-') || is_shell_env_assignment(&sw.text) {
                        seg_env.apply_assignment(&sw.text);
                        head += 1;
                    } else {
                        break;
                    }
                }
            }
            _ => break,
        }
    }

    // Round-26 Spec P1-8: Fail closed to conservative workflow retention whenever wrapper peeling
    // exhausts `wrapper_hops` with remaining tokens!
    if wrapper_hops >= 16 && head < raw_tokens.len() {
        out.is_release_or_deploy = true;
        return;
    }

    let Some(exe_tok_raw) = raw_tokens.get(head) else {
        return;
    };
    let exe_tok = exe_tok_raw.text.to_ascii_lowercase();
    let exe_base = exe_tok.rsplit('/').next().unwrap_or(exe_tok.as_str());

    // Collect arguments skipping unquoted redirections, preserving BOTH lowercased tokens (for
    // case-insensitive tool/subcommand matching) AND original-case tokens (Round-23 Spec P1-4:
    // recursive `sh`/`bash -c` and package-runner wrappers MUST preserve uppercase flags like
    // `env -S` inside nested scripts!).
    let mut args: Vec<String> = Vec::new();
    let mut args_raw: Vec<String> = Vec::new();
    let mut ai = head + 1;
    while ai < raw_tokens.len() {
        let arg = &raw_tokens[ai];
        if !arg.was_quoted && is_unquoted_redirection_token(&arg.text) {
            if is_unquoted_stdin_redirection_token(&arg.text) {
                saw_stdin_redir = true;
            }
            if is_standalone_redirection_operator(&arg.text) && ai + 1 < raw_tokens.len() {
                ai += 2;
            } else {
                ai += 1;
            }
            continue;
        }
        args.push(arg.text.to_ascii_lowercase());
        args_raw.push(arg.text.clone());
        ai += 1;
    }

    let has_stdin_input = piped_stdin || saw_stdin_redir;
    // Round-18 Spec P1-5, Round-23 Spec P1-4, Round-26 Standards P1-2/P2-1, & Round-32 Standards
    // P1-1: Route ALL commands through the shared shell-aware `classify_inspection_command`
    // dispatcher + adapter hook with stdin/pipe context!
    classify_inspection_command(
        exe_base,
        exe_tok_raw.text.as_str(),
        &args,
        &args_raw,
        has_stdin_input,
        &seg_env,
        depth,
        out,
        provider_release_hook,
    );
}

fn normalize_wrapped_package_tool_name(raw: &str) -> &str {
    let base = raw.rsplit('/').next().unwrap_or(raw);
    match base.split_once('@') {
        Some((name, _)) if !name.is_empty() => name,
        _ => base,
    }
}

fn skip_leading_cli_flags_idx(args: &[String], value_flags: &[&str]) -> usize {
    let mut i = 0usize;
    while i < args.len() && args[i].starts_with('-') {
        let flag = args[i].as_str();
        if flag == "--" {
            i += 1;
            break;
        }
        if value_flags.contains(&flag) && i + 1 < args.len() {
            i += 2;
        } else {
            i += 1;
        }
    }
    i
}

fn skip_leading_cli_flags<'a>(
    args: &'a [String],
    value_flags: &[&str],
) -> &'a [String] {
    &args[skip_leading_cli_flags_idx(args, value_flags)..]
}

#[allow(clippy::too_many_arguments)]
fn classify_inspection_command<F>(
    exe_base: &str,
    exe_raw: &str,
    args: &[String],
    args_raw: &[String],
    has_stdin_input: bool,
    inherited_env: &ShellInspectionEnv,
    depth: usize,
    out: &mut ShellInspectionSignals,
    provider_release_hook: &mut F,
) where
    F: FnMut(&str, &[String], &[String], bool) -> bool,
{
    if depth > 8 {
        // Round-26 Spec P1-8: Exceeding recursion depth ALWAYS fails closed to retention!
        out.is_release_or_deploy = true;
        out.has_opaque_command = true;
        return;
    }
    if provider_release_hook(exe_base, args, args_raw, has_stdin_input) {
        out.is_release_or_deploy = true;
    }
    // Round-51 Standards P1-3: Any command invoked with inherited `NODE_OPTIONS` (including direct
    // Node-backed verification CLIs like `tsc`, `eslint`, `prettier`, `jest`, `vitest`, `biome`)
    // MUST inspect `NODE_OPTIONS` so `NODE_OPTIONS=--require=./scripts/deploy.cjs tsc --noEmit`
    // retains and marks opaque, while benign flags like `--max-old-space-size=4096` stay clean!
    if inherited_env.node_options.is_some() {
        inspect_inherited_node_options(inherited_env, out);
    }
    match exe_base {
        // Round-18 Spec P1-5 & Round-23 Spec P1-4: Handle shell `-c <inner>` recursion inside the
        // shared dispatcher preserving ORIGINAL case (`args_raw`) so `bash -c 'env -S "kubectl apply"'`
        // keeps `-S` uppercase!
        "sh" | "bash" | "dash" | "zsh" => {
            let mut si = 0usize;
            while si < args.len() {
                let f = args[si].as_str();
                if f == "-c"
                    || (f.starts_with('-')
                        && !f.starts_with("--")
                        && f.len() > 1
                        && f[1..].bytes().all(|b| b.is_ascii_alphabetic())
                        && f[1..].contains('c'))
                {
                    if let Some(inner) = args_raw.get(si + 1) {
                        inspect_shell_script_recursive(
                            inner,
                            has_stdin_input,
                            inherited_env,
                            depth + 1,
                            out,
                            provider_release_hook,
                        );
                    }
                    return;
                }
                if f == "--" {
                    if let Some(script) = args_raw.get(si + 1)
                        && script_path_indicates_release_or_deploy(script)
                    {
                        out.is_release_or_deploy = true;
                    }
                    break;
                }
                if (f == "-o" || f == "+o") && si + 1 < args.len() {
                    si += 2;
                } else if f.starts_with('-') {
                    si += 1;
                } else {
                    if script_path_indicates_release_or_deploy(&args_raw[si]) {
                        out.is_release_or_deploy = true;
                    }
                    break;
                }
            }
        }
        "playwright" => {
            out.inferred_capabilities.insert("node".to_string());
            // Round-54 P1-3: Inspect Playwright CLI flags (`--config`, `--reporter`, unknown
            // options) through shared `inspect_node_tool_hook_flags` for both direct `playwright`
            // and wrapped `npx playwright` / `npm exec playwright`!
            if !args.first().is_some_and(|a| a == "install") {
                inspect_node_tool_hook_flags("playwright", args, args_raw, out);
            }
            // Round-19 Spec P1-11 & Round-20 Spec P2-2: Parse explicit browser targets on BOTH
            // `playwright install` AND `playwright test --browser=<name>` so non-Chromium browsers
            // (`firefox`, `webkit`, `all`) NEVER collapse to `playwright-chromium` alone!
            if args.first().is_some_and(|a| a == "install") {
                // Round-59 Spec P1-5: `--dry-run` and `--list` do NOT install any browsers!
                let is_non_installing = args[1..]
                    .iter()
                    .any(|a| matches!(a.as_str(), "--dry-run" | "--list"));
                if !is_non_installing {
                    match parse_playwright_install_browsers(&args[1..]) {
                        Some(caps) => {
                            for cap in caps {
                                out.playwright_browsers_installed.insert(cap.clone());
                                out.inferred_capabilities.insert(cap);
                            }
                        }
                        None => {
                            out.playwright_browsers_installed
                                .insert("playwright-unrecognized-browser".to_string());
                            out.inferred_capabilities
                                .insert("playwright-unrecognized-browser".to_string());
                        }
                    }
                }
            } else if args.first().is_some_and(|a| a == "test") {
                inspect_playwright_test_browser_and_project_flags(&args[1..], out);
            } else if out.playwright_browsers_installed.is_empty() {
                out.playwright_runs_without_explicit_browser_selection = true;
                out.inferred_capabilities
                    .insert("playwright-browsers-unproven".to_string());
            }
        }
        "docker" | "podman" | "nerdctl" | "buildah" => {
            // Round-41 Spec P1-2: Parse leading daemon global flags explicitly (using original-case
            // `args_raw` so `-H` vs `-h` is exact!), detecting remote daemon selectors (`-H` /
            // `--host` with non-local URL, `-c` / `--context` != `default`, or `DOCKER_HOST` /
            // `DOCKER_CONTEXT` in env) and failing closed on unknown bare flags before subcommand!
            let mut d_idx = 0usize;
            let mut targets_remote_daemon = inherited_env.remote_docker;
            while d_idx < args_raw.len() {
                let raw_tok = args_raw[d_idx].as_str();
                let low_tok = args[d_idx].as_str();
                if raw_tok == "--" {
                    d_idx += 1;
                    break;
                }
                if !raw_tok.starts_with('-') {
                    break;
                }
                if matches!(raw_tok, "-H" | "--host") {
                    let Some(val) = args_raw.get(d_idx + 1).map(String::as_str) else {
                        out.is_release_or_deploy = true;
                        return;
                    };
                    if docker_host_is_non_local(val) {
                        targets_remote_daemon = true;
                    }
                    d_idx += 2;
                    continue;
                }
                if let Some(val) = raw_tok
                    .strip_prefix("--host=")
                    .or_else(|| raw_tok.strip_prefix("-H="))
                    .or_else(|| raw_tok.strip_prefix("-H").filter(|v| !v.is_empty()))
                {
                    if docker_host_is_non_local(val) {
                        targets_remote_daemon = true;
                    }
                    d_idx += 1;
                    continue;
                }
                if matches!(raw_tok, "-c" | "--context") {
                    let Some(val) = args_raw.get(d_idx + 1).map(String::as_str) else {
                        out.is_release_or_deploy = true;
                        return;
                    };
                    if docker_context_is_non_local(val) {
                        targets_remote_daemon = true;
                    }
                    d_idx += 2;
                    continue;
                }
                if let Some(val) = raw_tok
                    .strip_prefix("--context=")
                    .or_else(|| raw_tok.strip_prefix("-c="))
                {
                    if docker_context_is_non_local(val) {
                        targets_remote_daemon = true;
                    }
                    d_idx += 1;
                    continue;
                }
                if raw_tok.contains('=') {
                    d_idx += 1;
                    continue;
                }
                if matches!(
                    low_tok,
                    "--config"
                        | "-l"
                        | "--log-level"
                        | "--tlscacert"
                        | "--tlscert"
                        | "--tlskey"
                        | "--namespace"
                        | "-n"
                        | "--root"
                        | "--runroot"
                ) {
                    if d_idx + 1 >= args_raw.len() {
                        out.is_release_or_deploy = true;
                        return;
                    }
                    d_idx += 2;
                    continue;
                }
                if matches!(
                    raw_tok,
                    "-D" | "--debug"
                        | "--tls"
                        | "--tlsverify"
                        | "-v"
                        | "--version"
                        | "-h"
                        | "--help"
                ) {
                    d_idx += 1;
                    continue;
                }
                // Unknown bare global flag before the Docker subcommand -> fail closed!
                out.is_release_or_deploy = true;
                return;
            }
            // Round-42 Standards P1-2: Normalize Docker management-command aliases (`docker container
            // run/exec/start/restart/...`, `docker image push/build/...`) BEFORE dispatch so
            // `docker container exec app npm publish` and `docker container run ...` share the
            // exact same nested inspection and remote-daemon logic as `docker exec` / `docker run`!
            let (dargs, dargs_raw) = {
                let raw_slice = &args_raw[d_idx..];
                let low_slice = &args[d_idx..];
                let first = low_slice.first().map(String::as_str).unwrap_or("");
                let second = low_slice.get(1).map(String::as_str).unwrap_or("");
                if (first == "container"
                    && matches!(
                        second,
                        "run"
                            | "exec"
                            | "start"
                            | "restart"
                            | "stop"
                            | "rm"
                            | "create"
                            | "kill"
                            | "pause"
                            | "unpause"
                            | "update"
                            | "rename"
                            | "commit"
                            | "cp"
                            | "ps"
                            | "ls"
                            | "inspect"
                            | "logs"
                    ))
                    || (first == "image"
                        && matches!(
                            second,
                            "push" | "build" | "ls" | "inspect" | "rm" | "tag" | "load" | "import" | "pull"
                        ))
                {
                    (&low_slice[1..], &raw_slice[1..])
                } else {
                    (low_slice, raw_slice)
                }
            };
            let sub = dargs.first().map(String::as_str).unwrap_or("");
            let sub2 = dargs.get(1).map(String::as_str).unwrap_or("");
            if targets_remote_daemon
                && !sub.is_empty()
                && sub != "compose"
                && !matches!(sub, "version" | "info" | "ps" | "images" | "inspect" | "logs")
            {
                out.is_release_or_deploy = true;
            }
            // Round-36 Spec P1-6: When `sub == "buildx"`, skip ALL leading `buildx` global flags
            // (`--debug`, `-D`, `--builder <name>`, `--builder=<name>`, etc.) before classifying
            // the buildx subcommand, and fail closed on ANY non-read-only buildx subcommand
            // (retaining `imagetools` except `imagetools inspect`, `bake`, `create`, `rm`, `use`,
            // or any unrecognized buildx subcommand!).
            let bx_args: &[String] = if sub == "buildx" && dargs.len() > 1 {
                skip_leading_cli_flags(&dargs[1..], &["--builder"])
            } else {
                &[]
            };
            let bx_sub = bx_args.first().map(String::as_str).unwrap_or("");
            let bx_sub2 = bx_args.get(1).map(String::as_str).unwrap_or("");
            let is_buildx_build = sub == "buildx" && bx_sub == "build";
            let is_buildx_read_only = sub == "buildx"
                && (bx_sub.is_empty()
                    || (bx_sub == "imagetools" && bx_sub2 == "inspect")
                    || matches!(
                        bx_sub,
                        "build" | "version" | "ls" | "inspect" | "du" | "history" | "dial-stdio" | "stop"
                    ));
            if sub == "buildx" && !is_buildx_read_only {
                out.is_release_or_deploy = true;
            }
            // Round-23 Spec P1-5 & Round-36 Spec P1-6/P1-7: Normalize ALL Docker build aliases
            // (`build`, `bud`, `buildx build`, `image build`, `builder build`) before inspecting
            // publishing/output/cache-to flags using Go `strconv.ParseBool` fail-closed semantics!
            if sub == "build"
                || sub == "bud"
                || is_buildx_build
                || (matches!(sub, "image" | "builder") && sub2 == "build")
            {
                out.inferred_capabilities.insert("docker-build".to_string());
                let mut di = 0usize;
                while di < dargs.len() {
                    let a = dargs[di].as_str();
                    let next = dargs.get(di + 1).map(String::as_str);
                    // Round-37 Spec P2-3: Apply `docker_push_flag_may_push` strictly to `--push` /
                    // `--push=*` and `docker_exporter_spec_may_push` EXCLUSIVELY to parsed `-o` /
                    // `--output` / `--cache-to` option values (NEVER raw `--build-arg PUSH=true`!).
                    if matches!(
                        a,
                        "--build-arg"
                            | "-t"
                            | "--tag"
                            | "-f"
                            | "--file"
                            | "--target"
                            | "--label"
                            | "--platform"
                            | "--build-context"
                            | "--iidfile"
                            | "--metadata-file"
                    ) && di + 1 < dargs.len()
                    {
                        di += 2;
                        continue;
                    }
                    if docker_push_flag_may_push(a) {
                        out.is_release_or_deploy = true;
                    }
                    // Round-21 Spec P1-7, Round-22 Spec P1-4, Round-36/37 Spec P1-7/P2-3, &
                    // Round-38 Spec P1-3/P1-4: Uniformly inspect ALL short/long/clustered output &
                    // cache-to flag forms (`-o VALUE`, `-o=VALUE`, `-oVALUE`, `-qo VALUE`,
                    // `-qo=VALUE`, `-qoVALUE`, `--output VALUE`, `--output=VALUE`,
                    // `--cache-to VALUE`, `--cache-to=VALUE`)!
                    if a == "--cache-to" {
                        if next.is_some_and(docker_cache_to_spec_may_push) {
                            out.is_release_or_deploy = true;
                        }
                        di += if di + 1 < dargs.len() { 2 } else { 1 };
                        continue;
                    }
                    if let Some(val) = a.strip_prefix("--cache-to=") {
                        if docker_cache_to_spec_may_push(val) {
                            out.is_release_or_deploy = true;
                        }
                        di += 1;
                        continue;
                    }
                    let (output_value, advance): (Option<&str>, usize) =
                        if matches!(a, "-o" | "--output") {
                            (next, if di + 1 < dargs.len() { 2 } else { 1 })
                        } else if let Some(val) =
                            a.strip_prefix("--output=").or_else(|| a.strip_prefix("-o="))
                        {
                            (Some(val), 1)
                        } else if let Some(short_cluster) =
                            a.strip_prefix('-').filter(|s| !s.starts_with('-'))
                        {
                            let mut found: (Option<&str>, usize) = (None, 1);
                            for (byte_idx, ch) in short_cluster.char_indices() {
                                if matches!(ch, 'f' | 't') {
                                    // `-f` / `-t` consume the remainder of the cluster (or next arg
                                    // if at end of cluster); never misread `o` inside a filename/tag!
                                    let rest = &short_cluster[byte_idx + ch.len_utf8()..];
                                    if rest.is_empty() && di + 1 < dargs.len() {
                                        found = (None, 2);
                                    }
                                    break;
                                }
                                if ch == 'o' {
                                    let rest = &short_cluster[byte_idx + 1..];
                                    if rest.is_empty() {
                                        found = (next, if di + 1 < dargs.len() { 2 } else { 1 });
                                    } else {
                                        let v = rest.strip_prefix('=').unwrap_or(rest);
                                        found = (Some(v), 1);
                                    }
                                    break;
                                }
                            }
                            found
                        } else {
                            (None, 1)
                        };
                    if output_value.is_some_and(docker_exporter_spec_may_push) {
                        out.is_release_or_deploy = true;
                    }
                    di += advance;
                }
            }
            if matches!(sub, "run" | "compose" | "create" | "start" | "restart" | "exec") {
                out.inferred_capabilities.insert("docker-run".to_string());
                out.inferred_capabilities
                    .insert("container-verify".to_string());
            }
            if matches!(sub, "run" | "exec" | "create") && dargs_raw.len() > 1 {
                inspect_docker_run_or_exec_nested_command(
                    &dargs_raw[1..],
                    sub == "exec",
                    inherited_env,
                    depth,
                    out,
                    provider_release_hook,
                );
            }
            if sub == "compose" {
                // Round-40 Spec P1-4 & Round-41 Spec P1-2: Consume ALL value-taking `docker compose`
                // global flags, detect remote daemons (`-H`/`--host`/`--context`/`DOCKER_HOST`),
                // and recursively inspect nested commands in `docker compose run/exec`!
                let mut compose_env = inherited_env.clone();
                compose_env.remote_docker = targets_remote_daemon;
                inspect_docker_compose_args(
                    &dargs_raw[1..],
                    &compose_env,
                    depth,
                    out,
                    provider_release_hook,
                );
            }
            // Round-14 Spec P1-3, Round-15 Spec P1-4, Round-22 Spec P1-5, & Round-36 Spec P1-6:
            // Classify ALL OCI registry/deployment/cluster-mutation operations (`push`, `login`,
            // `service` mutations, `swarm`, `stack` mutations, `secret`, `config`, `node`, `trust`,
            // `context`, `image push`, `manifest`, `plugin push`, non-read-only `buildx`) as
            // `is_release_or_deploy = true` (`Retained`)!
            let is_read_only_service_sub =
                matches!(sub2, "ls" | "list" | "ps" | "inspect" | "logs");
            let is_read_only_stack_sub = matches!(sub2, "ls" | "list" | "ps" | "services");
            if matches!(
                sub,
                "push" | "login" | "swarm" | "secret" | "config" | "node" | "trust" | "context"
            ) || (sub == "service" && !is_read_only_service_sub)
                || (sub == "stack" && !is_read_only_stack_sub)
                || (matches!(sub, "image" | "plugin") && sub2 == "push")
                || (sub == "manifest" && matches!(sub2, "push" | "create" | "annotate" | "rm"))
            {
                out.is_release_or_deploy = true;
            }
        }
        "docker-compose" => {
            out.inferred_capabilities.insert("docker-run".to_string());
            out.inferred_capabilities
                .insert("container-verify".to_string());
            inspect_docker_compose_args(
                args_raw,
                inherited_env,
                depth,
                out,
                provider_release_hook,
            );
        }
        "git" => {
            // Round-24 Spec P1-4, Round-44 Spec P1-4, & Round-45 P1-1: Inspect Git global `-c` /
            // `--config-env`, `alias.*` expansions, `git submodule foreach`, `git bisect run`,
            // `git rebase --exec`, `git push`, and unknown Git subcommands!
            inspect_git_release_and_opacity(
                args_raw,
                inherited_env,
                depth,
                out,
                provider_release_hook,
            );
        }
        "cargo" => {
            out.inferred_capabilities.insert("rust".to_string());
            inspect_inherited_rust_exec_hooks(inherited_env, depth, out, provider_release_hook);
            inspect_inherited_rust_flags_env(inherited_env, depth, out, provider_release_hook);
            let mut ci = 0usize;
            if args.first().is_some_and(|a| a.starts_with('+')) {
                ci += 1;
            }
            let c_off = skip_leading_cli_flags_idx(
                &args[ci..],
                &[
                    "-c",
                    "--color",
                    "--config",
                    "-z",
                    "--manifest-path",
                    "--target-dir",
                    "--explain",
                ],
            );
            let cargs = &args[ci + c_off..];
            let cargs_raw = &args_raw[ci + c_off..];
            // Round-61 Standards P2-2: Scope post-`--` `inspect_rustc_codegen_flags` STRICTLY to
            // `cargo rustc` and `cargo rustdoc` (NOT `cargo test -- @deploy` where `--` forwards
            // arguments to the test harness, NOT to `rustc`!).
            if matches!(cargs.first().map(String::as_str), Some("rustc" | "rustdoc"))
                && let Some(dd_pos) = cargs_raw.iter().position(|a| a == "--")
                && dd_pos + 1 < cargs_raw.len()
            {
                inspect_rustc_codegen_flags(
                    &cargs_raw[dd_pos + 1..],
                    inherited_env,
                    depth,
                    out,
                    provider_release_hook,
                );
            }
            inspect_cargo_config_flags(
                args_raw,
                cargs.first().map(String::as_str),
                inherited_env,
                depth,
                out,
                provider_release_hook,
            );
            if let Some(sub) = cargs.first().map(String::as_str) {
                // Round-45 P1-2: Expand `CARGO_ALIAS_*` env vars (e.g. `CARGO_ALIAS_SHIP=publish
                // cargo ship`) AND mark unknown Cargo subcommands as `has_opaque_command = true`!
                let alias_key = sub.replace('-', "_");
                if let Some(alias_val) = inherited_env.cargo_aliases.get(&alias_key) {
                    out.has_opaque_command = true;
                    let trimmed = alias_val
                        .trim()
                        .trim_matches(|c| c == '[' || c == ']');
                    let mut expanded_args: Vec<String> = Vec::new();
                    for part in trimmed.split([',', ' ', '\t']) {
                        let clean = part.trim().trim_matches(|c| c == '"' || c == '\'').trim();
                        if !clean.is_empty() {
                            expanded_args.push(clean.to_string());
                        }
                    }
                    if expanded_args.is_empty() {
                        out.is_release_or_deploy = true;
                    } else {
                        let mut next_env = inherited_env.clone();
                        next_env.cargo_aliases.remove(&alias_key);
                        let mut combined = Vec::with_capacity(1 + expanded_args.len() + cargs_raw.len());
                        combined.push("cargo".to_string());
                        combined.extend(expanded_args);
                        if cargs_raw.len() > 1 {
                            combined.extend_from_slice(&cargs_raw[1..]);
                        }
                        inspect_wrapped_inner_tokens(
                            &combined,
                            &next_env,
                            depth,
                            out,
                            provider_release_hook,
                        );
                    }
                } else {
                    if matches!(sub, "publish" | "release") {
                        out.is_release_or_deploy = true;
                    }
                    let is_known_local_cargo_sub = matches!(
                        sub,
                        "build"
                            | "check"
                            | "test"
                            | "clippy"
                            | "fmt"
                            | "doc"
                            | "fetch"
                            | "metadata"
                            | "tree"
                            | "bench"
                            | "clean"
                            | "update"
                            | "verify-project"
                            | "rustc"
                            | "rustdoc"
                            | "nextest"
                            | "llvm-cov"
                            | "tarpaulin"
                            | "audit"
                            | "deny"
                            | "udeps"
                            | "machete"
                            | "hakari"
                            | "semver-checks"
                            | "version"
                            | "help"
                    );
                    if !is_known_local_cargo_sub {
                        out.has_opaque_command = true;
                        if is_deploy_or_release_script_name(sub) {
                            out.is_release_or_deploy = true;
                        }
                    }
                }
            }
        }
        // Round-25 Standards P1-1, Round-26 Spec P1-4, & Round-45 P1-3: Build/task runners (`mvn`,
        // `gradle`, `mix`, `ninja`, `bazel`, `composer`) ALWAYS mark `has_opaque_command = true`
        // AND inspect targets/subcommands for deploy/publish/release!
        "mvn" | "mvnw" => {
            out.has_opaque_command = true;
            if args.iter().any(|a| {
                a == "deploy"
                    || a.starts_with("deploy:")
                    || a.starts_with("release:")
                    || a.contains(":deploy")
                    || a.contains(":publish")
            }) {
                out.is_release_or_deploy = true;
            }
        }
        "gradle" | "gradlew" => {
            out.has_opaque_command = true;
            if args.iter().any(|a| {
                let leaf = a.rsplit(':').next().unwrap_or(a.as_str());
                leaf == "publish"
                    || leaf.starts_with("publish")
                    || leaf == "release"
                    || leaf.starts_with("release")
                    || leaf == "deploy"
                    || leaf.starts_with("deploy")
                    || leaf == "uploadarchives"
            }) {
                out.is_release_or_deploy = true;
            }
        }
        "ninja" => {
            out.has_opaque_command = true;
            let mut ni = 0usize;
            while ni < args_raw.len() {
                let tok = args_raw[ni].as_str();
                if tok == "--" {
                    ni += 1;
                    break;
                }
                if tok.starts_with('-') {
                    if matches!(tok, "-f" | "-C" | "-j" | "-k" | "-l" | "-d" | "-t" | "-w")
                        && ni + 1 < args_raw.len()
                    {
                        ni += 2;
                    } else {
                        ni += 1;
                    }
                    continue;
                }
                if is_deploy_or_release_script_name(tok) {
                    out.is_release_or_deploy = true;
                }
                ni += 1;
            }
            for rest in &args_raw[ni..] {
                if is_deploy_or_release_script_name(rest) {
                    out.is_release_or_deploy = true;
                }
            }
        }
        "bazel" | "bazelisk" => {
            out.has_opaque_command = true;
            let b_off = skip_leading_cli_flags_idx(args, &[]);
            let bargs = &args[b_off..];
            let sub = bargs.first().map(String::as_str).unwrap_or("");
            if matches!(sub, "run" | "mobile-install") {
                for tok in &bargs[1..] {
                    if tok == "--" {
                        break;
                    }
                    if !tok.starts_with('-') && is_deploy_or_release_script_name(tok) {
                        out.is_release_or_deploy = true;
                    }
                }
            }
        }
        "composer" => {
            out.has_opaque_command = true;
            let c_off = skip_leading_cli_flags_idx(args, &["-d", "--working-dir", "-f", "--file"]);
            let cargs = &args[c_off..];
            let cargs_raw = &args_raw[c_off..];
            let sub = cargs.first().map(String::as_str).unwrap_or("");
            if matches!(sub, "run-script" | "run") {
                for tok in &cargs[1..] {
                    if tok == "--" {
                        break;
                    }
                    if !tok.starts_with('-') {
                        if is_deploy_or_release_script_name(tok) {
                            out.is_release_or_deploy = true;
                        }
                        break;
                    }
                }
            } else if sub == "exec" && cargs_raw.len() > 1 {
                let e_off = skip_leading_cli_flags_idx(&cargs[1..], &[]);
                if 1 + e_off < cargs_raw.len() {
                    inspect_wrapped_inner_tokens(
                        &cargs_raw[1 + e_off..],
                        inherited_env,
                        depth,
                        out,
                        provider_release_hook,
                    );
                }
            }
        }
        "dotnet" => {
            let dargs = skip_leading_cli_flags(args, &[]);
            if dargs.first().is_some_and(|a| a == "nuget")
                && dargs.get(1).is_some_and(|a| a == "push")
            {
                out.is_release_or_deploy = true;
            }
        }
        "gem" => {
            if args.first().is_some_and(|a| a == "push") {
                out.is_release_or_deploy = true;
            }
        }
        "mix" => {
            out.has_opaque_command = true;
            if args
                .iter()
                .any(|a| matches!(a.as_str(), "hex.publish" | "hex.docs"))
            {
                out.is_release_or_deploy = true;
            }
        }
        "dart" | "flutter" => {
            let pargs = skip_leading_cli_flags(args, &[]);
            if pargs.first().is_some_and(|a| a == "pub")
                && pargs.get(1).is_some_and(|a| a == "publish")
            {
                out.is_release_or_deploy = true;
            }
        }
        // Round-36 Spec P1-3, P1-4, & P1-5: Strict fail-closed `npm` release inspection:
        // 1. Scan the ENTIRE pre-`--` argv for `--call` / `-c` (before OR after the subcommand!)
        //    and recursively inspect the command string (`npm --call='wrangler deploy' exec`).
        // 2. Resolve the `npm` subcommand case-insensitively and admit ONLY a strict verified
        //    non-publishing CI subcommand allowlist (plus `run` / `exec` handlers). EVERY other
        //    subcommand (`pu`, `pub`, `publish`, `unpublish`, `dist-tag`, `deprecate`, `access`,
        //    `owner`, `token`, `team`, `org`, `version`, `adduser`, `login`, `logout`, `star`,
        //    `unstar`, `profile`, `hook`, or ANY unrecognized abbreviation/flag!) fails closed to
        //    `is_release_or_deploy = true`!
        "npm" => {
            out.inferred_capabilities.insert("node".to_string());
            if let Some(ref mocha_opts) = inherited_env.mocha_options {
                inspect_mocha_options_env(mocha_opts, out);
            }
            inspect_pm_playwright_script_args("npm", args, args_raw, out);
            inspect_inherited_npm_config_env(
                inherited_env,
                false,
                depth,
                out,
                provider_release_hook,
            );
            inspect_npm_release_command(
                args,
                args_raw,
                inherited_env,
                depth,
                out,
                provider_release_hook,
            );
        }
        "npx" | "pnpx" | "bunx" => {
            if let Some(ref mocha_opts) = inherited_env.mocha_options {
                inspect_mocha_options_env(mocha_opts, out);
            }
            if exe_base == "bunx" {
                out.inferred_capabilities.insert("bun".to_string());
                inspect_bun_cli_args(args, args_raw, true, out);
            } else {
                out.inferred_capabilities.insert("node".to_string());
                inspect_inherited_npm_config_env(
                    inherited_env,
                    exe_base == "npx",
                    depth,
                    out,
                    provider_release_hook,
                );
            }
            // Round-16 Spec P1-4, Round-17 Spec P1-4, Round-23 Spec P1-4, & Round-42 Spec P1-1:
            // Unwrap package-execution wrappers preserving exact original case (`args_raw`) AND
            // propagating inherited remote Docker / Cargo alias env state!
            inspect_exec_wrapper_args(
                args,
                args_raw,
                &["-p", "--package", "--shell", "--node-arg", "--registry"],
                true,
                false,
                inherited_env,
                depth,
                out,
                provider_release_hook,
            );
        }
        "pnpm" => {
            out.inferred_capabilities.insert("node".to_string());
            if let Some(ref mocha_opts) = inherited_env.mocha_options {
                inspect_mocha_options_env(mocha_opts, out);
            }
            inspect_pm_playwright_script_args("pnpm", args, args_raw, out);
            inspect_inherited_npm_config_env(
                inherited_env,
                false,
                depth,
                out,
                provider_release_hook,
            );
            if pm_args_invoke_deploy_or_release("pnpm", args, args_raw) {
                out.is_release_or_deploy = true;
            } else if let Some(exec_idx) =
                find_pm_subcommand_before_dashdash(args, &["dlx", "exec"])
            {
                inspect_exec_wrapper_args(
                    &args[exec_idx + 1..],
                    &args_raw[exec_idx + 1..],
                    &["-p", "--package"],
                    true,
                    true,
                    inherited_env,
                    depth,
                    out,
                    provider_release_hook,
                );
            } else {
                // Round-59 Spec P1-3, Round-60 Spec P1-2, & Round-61 Spec P1-2: Support BOTH pnpm
                // dependency-binary shorthand AND `pnpm run <tool>` across all pnpm global options
                // (preserving exact raw case for `-C` / `-F` and marking unknown pre-subcommand
                // bare flags opaque fail-closed)!
                let (p_off, unknown_flag) = resolve_pnpm_or_yarn_subcommand_idx("pnpm", args_raw);
                if unknown_flag {
                    out.has_opaque_command = true;
                }
                if let Some(tool_idx) = resolve_pm_recognized_node_tool_idx("pnpm", args, args_raw, p_off) {
                    inspect_wrapped_inner_tokens(
                        &args_raw[tool_idx..],
                        inherited_env,
                        depth,
                        out,
                        provider_release_hook,
                    );
                }
            }
        }
        "yarn" => {
            out.inferred_capabilities.insert("node".to_string());
            if let Some(ref mocha_opts) = inherited_env.mocha_options {
                inspect_mocha_options_env(mocha_opts, out);
            }
            inspect_pm_playwright_script_args("yarn", args, args_raw, out);
            inspect_inherited_npm_config_env(
                inherited_env,
                false,
                depth,
                out,
                provider_release_hook,
            );
            if pm_args_invoke_deploy_or_release("yarn", args, args_raw) {
                out.is_release_or_deploy = true;
            } else if let Some(exec_idx) =
                find_pm_subcommand_before_dashdash(args, &["dlx", "exec"])
            {
                inspect_exec_wrapper_args(
                    &args[exec_idx + 1..],
                    &args_raw[exec_idx + 1..],
                    &["-p", "--package"],
                    true,
                    false,
                    inherited_env,
                    depth,
                    out,
                    provider_release_hook,
                );
            } else {
                // Round-59 Spec P1-3, Round-61 Spec P1-2, & Round-62 Standards P1-2/Spec P1-4:
                // Support `yarn workspace <pkg> ...`, `yarn workspaces ...`, `yarn node ...`,
                // `yarn run <tool>`, AND `yarn <tool>` shorthand!
                let (y_off, unknown_flag) = resolve_pnpm_or_yarn_subcommand_idx("yarn", args_raw);
                if unknown_flag {
                    out.has_opaque_command = true;
                }
                match args.get(y_off).map(String::as_str) {
                    Some("workspace") => {
                        if y_off + 2 < args_raw.len() {
                            let mut inner_yarn = Vec::with_capacity(1 + args_raw.len() - (y_off + 2));
                            inner_yarn.push("yarn".to_string());
                            inner_yarn.extend_from_slice(&args_raw[y_off + 2..]);
                            inspect_wrapped_inner_tokens(
                                &inner_yarn,
                                inherited_env,
                                depth + 1,
                                out,
                                provider_release_hook,
                            );
                        } else {
                            out.has_opaque_command = true;
                        }
                    }
                    Some("node") => {
                        inspect_node_cli_args(&args_raw[y_off + 1..], false, out);
                    }
                    Some("workspaces") => {
                        out.has_opaque_command = true;
                        if let Some(run_rel) = args[y_off + 1..]
                            .iter()
                            .position(|a| matches!(a.as_str(), "run" | "run-script" | "exec" | "node"))
                        {
                            let inner_start = y_off + 1 + run_rel;
                            let mut inner_yarn =
                                Vec::with_capacity(1 + args_raw.len() - inner_start);
                            inner_yarn.push("yarn".to_string());
                            inner_yarn.extend_from_slice(&args_raw[inner_start..]);
                            inspect_wrapped_inner_tokens(
                                &inner_yarn,
                                inherited_env,
                                depth + 1,
                                out,
                                provider_release_hook,
                            );
                        }
                        for arg in &args_raw[y_off + 1..] {
                            if script_path_indicates_release_or_deploy(arg) {
                                out.is_release_or_deploy = true;
                            }
                        }
                    }
                    _ => {
                        if let Some(tool_idx) =
                            resolve_pm_recognized_node_tool_idx("yarn", args, args_raw, y_off)
                        {
                            inspect_wrapped_inner_tokens(
                                &args_raw[tool_idx..],
                                inherited_env,
                                depth,
                                out,
                                provider_release_hook,
                            );
                        }
                    }
                }
            }
        }
        "bun" => {
            out.inferred_capabilities.insert("bun".to_string());
            if let Some(ref mocha_opts) = inherited_env.mocha_options {
                inspect_mocha_options_env(mocha_opts, out);
            }
            inspect_pm_playwright_script_args("bun", args, args_raw, out);
            // Round-50 Spec P1-4, Round-52 Spec P1-4, & Round-53 Spec P1-3: Inspect Bun
            // preload/config/env-file hooks, direct script execution, AND unwrap `bun exec <cmd>`
            // and `bun x <cmd...>`!
            let bun_first_pos = inspect_bun_cli_args(args, args_raw, false, out);
            // Round-31 Spec P1-4 & Round-33 Spec P1-5: Conservatively retain inline `bun -e` /
            // `--eval` / `-p` / `--print` (including clustered `-pe` / `-ep`) and deploy/publish
            // scripts!
            if js_runtime_has_inline_eval_flag(
                args_raw,
                &["-c", "--config", "--cwd", "--env-file", "--preload", "-r"],
            ) || pm_args_invoke_deploy_or_release("bun", args, args_raw)
                || first_positional_script_indicates_release_or_deploy(
                    args_raw,
                    &["-c", "--config", "--cwd", "--env-file", "--preload", "-r"],
                )
            {
                out.is_release_or_deploy = true;
            }
            if let Some(pos_idx) = bun_first_pos {
                let bsub = args[pos_idx].as_str();
                if bsub == "exec" {
                    out.has_opaque_command = true;
                    let mut tail = &args_raw[pos_idx + 1..];
                    if tail.first().is_some_and(|t| t == "--") {
                        tail = &tail[1..];
                    }
                    if tail.is_empty() {
                        out.is_release_or_deploy = true;
                    } else if tail.len() == 1 {
                        inspect_shell_script_recursive(
                            &tail[0],
                            false,
                            inherited_env,
                            depth + 1,
                            out,
                            provider_release_hook,
                        );
                    } else {
                        inspect_wrapped_inner_tokens(
                            tail,
                            inherited_env,
                            depth,
                            out,
                            provider_release_hook,
                        );
                        let joined = tail.join(" ");
                        inspect_shell_script_recursive(
                            &joined,
                            false,
                            inherited_env,
                            depth + 1,
                            out,
                            provider_release_hook,
                        );
                    }
                } else if bsub == "x" {
                    inspect_exec_wrapper_args(
                        &args[pos_idx + 1..],
                        &args_raw[pos_idx + 1..],
                        &["-p", "--package"],
                        true,
                        false,
                        inherited_env,
                        depth,
                        out,
                        provider_release_hook,
                    );
                }
            }
        }
        "deno" => {
            // Round-31 Spec P1-4, Round-32 Spec P1-5, Round-33 Spec P1-5, & Round-34 Spec P1-5:
            // Conservatively retain inline `deno eval`, `deno publish`, deploy/release `deno task`
            // invocations, repository deploy scripts (`deno run --allow-net ./scripts/deploy.ts`,
            // `deno run --env-file ./scripts/deploy.ts`, `deno run --inspect ./scripts/deploy.ts`),
            // AND `deno run` package specifiers (`deno run -A npm:wrangler deploy`, `jsr:...`)!
            let d_off = skip_leading_cli_flags_idx(args_raw, &["--config", "-c", "--import-map"]);
            let dargs = &args[d_off..];
            let dargs_raw = &args_raw[d_off..];
            let sub = dargs.first().map(String::as_str).unwrap_or("");
            if matches!(sub, "eval" | "publish")
                || (sub == "task"
                    && dargs_raw.len() >= 2
                    && pm_run_args_invoke_deploy_or_release("deno", &dargs_raw[1..]))
            {
                out.is_release_or_deploy = true;
            } else if sub == "run" && dargs_raw.len() >= 2 {
                let deno_run_val_flags: &[&str] = &[
                    "--config",
                    "-c",
                    "--import-map",
                    "--lock",
                    "--cert",
                    "--v8-flags",
                    "--ext",
                    "--seed",
                    "--location",
                    "--log-level",
                ];
                let run_tail = &dargs_raw[1..];
                if let Some(pos_idx) = first_positional_index(run_tail, deno_run_val_flags) {
                    let target = &run_tail[pos_idx];
                    if script_path_indicates_release_or_deploy(target) {
                        out.is_release_or_deploy = true;
                    } else if let Some(pkg) = strip_deno_package_specifier(target) {
                        let mut combined = Vec::with_capacity(run_tail.len() - pos_idx);
                        combined.push(pkg);
                        combined.extend_from_slice(&run_tail[pos_idx + 1..]);
                        inspect_wrapped_inner_tokens(
                            &combined,
                            inherited_env,
                            depth,
                            out,
                            provider_release_hook,
                        );
                    }
                }
            }
        }
        "flit" | "poetry" | "hatch" | "pdm" => {
            out.has_opaque_command = true;
            let p_off = skip_leading_cli_flags_idx(
                args,
                &["-c", "--directory", "--project", "-e", "--env", "--config"],
            );
            let pargs = &args[p_off..];
            let pargs_raw = &args_raw[p_off..];
            let sub = pargs.first().map(String::as_str).unwrap_or("");
            if sub == "publish" {
                out.is_release_or_deploy = true;
            } else if sub == "run" && pargs.len() >= 2 {
                inspect_wrapped_inner_tokens(
                    &pargs_raw[1..],
                    inherited_env,
                    depth,
                    out,
                    provider_release_hook,
                );
            }
        }
        "twine" => {
            let targs = skip_leading_cli_flags(args, &["--config-file", "-r", "--repository", "--repository-url"]);
            if targs.first().is_some_and(|a| a == "upload") {
                out.is_release_or_deploy = true;
            }
        }
        "pod" => {
            let pargs = skip_leading_cli_flags(args, &["--project-directory"]);
            if pargs.first().is_some_and(|a| a == "trunk")
                && pargs.get(1).is_some_and(|a| a == "push")
            {
                out.is_release_or_deploy = true;
            }
        }
        "xcrun" => {
            // Round-46 P1-2: Skip `xcrun` wrapper options, retain delivery tools
            // (`altool`/`notarytool`/`stapler`), and recursively inspect any invoked tool
            // (catching `xcrun swift package-registry publish`, `xcrun git push`, etc.)!
            let mut xi = 0usize;
            let mut info_only = false;
            while xi < args_raw.len() {
                let tok = args_raw[xi].as_str();
                if tok == "--" {
                    xi += 1;
                    break;
                }
                if matches!(tok, "--sdk" | "--toolchain") && xi + 1 < args_raw.len() {
                    xi += 2;
                    continue;
                }
                if tok.starts_with("--sdk=") || tok.starts_with("--toolchain=") {
                    xi += 1;
                    continue;
                }
                if matches!(
                    tok,
                    "-f" | "--find"
                        | "--show-sdk-path"
                        | "--show-sdk-version"
                        | "--show-sdk-build-version"
                        | "--show-sdk-platform-path"
                        | "--show-sdk-platform-version"
                        | "--version"
                        | "--help"
                        | "-h"
                ) {
                    info_only = true;
                    xi += 1;
                    continue;
                }
                if matches!(
                    tok,
                    "-v" | "--verbose" | "-l" | "--log" | "-n" | "--no-cache" | "-k" | "--kill-cache"
                ) {
                    xi += 1;
                    continue;
                }
                if tok.starts_with('-') {
                    out.has_opaque_command = true;
                    xi += 1;
                    continue;
                }
                break;
            }
            if !info_only && xi < args_raw.len() {
                let tool_lower = args_raw[xi].to_ascii_lowercase();
                if matches!(tool_lower.as_str(), "altool" | "notarytool" | "stapler") {
                    out.has_opaque_command = true;
                    out.is_release_or_deploy = true;
                } else {
                    inspect_wrapped_inner_tokens(
                        &args_raw[xi..],
                        inherited_env,
                        depth,
                        out,
                        provider_release_hook,
                    );
                }
            }
        }
        // Round-46 P1-2: Restrict `rustup` non-opaque subcommands to read-only/toolchain management
        // and recursively inspect `rustup run <toolchain> <cmd...>` for delivery & opacity!
        "rustup" => {
            let mut ri = 0usize;
            while ri < args_raw.len() {
                let tok = args_raw[ri].as_str();
                if tok.starts_with('+')
                    || matches!(tok, "-v" | "--verbose" | "-q" | "--quiet")
                {
                    ri += 1;
                    continue;
                }
                break;
            }
            let rsub = args
                .get(ri)
                .map(String::as_str)
                .unwrap_or("");
            if rsub == "run" {
                out.has_opaque_command = true;
                let mut ci = ri + 1;
                while ci < args_raw.len() && args_raw[ci].starts_with('-') {
                    ci += 1;
                }
                // Skip `<toolchain>` argument.
                if ci < args_raw.len() {
                    ci += 1;
                }
                if ci < args_raw.len() {
                    if args_raw[ci].contains('$') || args_raw[ci].contains('`') {
                        out.is_release_or_deploy = true;
                    } else {
                        inspect_wrapped_inner_tokens(
                            &args_raw[ci..],
                            inherited_env,
                            depth,
                            out,
                            provider_release_hook,
                        );
                    }
                } else {
                    out.is_release_or_deploy = true;
                }
            } else if !matches!(
                rsub,
                "" | "show"
                    | "target"
                    | "component"
                    | "toolchain"
                    | "default"
                    | "override"
                    | "which"
                    | "check"
                    | "doc"
                    | "completions"
                    | "man"
                    | "--version"
                    | "-v"
                    | "--help"
                    | "-h"
            ) {
                out.has_opaque_command = true;
            }
        }
        // Round-46 P1-2: Inspect `swift package-registry publish`, `swift run`, `swift package`
        // subcommands, and script execution conservatively!
        "swift" => {
            let ssub = args.first().map(String::as_str).unwrap_or("");
            if ssub == "package-registry" {
                out.has_opaque_command = true;
                if args
                    .iter()
                    .skip(1)
                    .any(|a| matches!(a.as_str(), "publish" | "login" | "set"))
                {
                    out.is_release_or_deploy = true;
                }
            } else if ssub == "package" {
                let p_off = skip_leading_cli_flags_idx(
                    &args[1..],
                    &[
                        "--package-path",
                        "--scratch-path",
                        "--build-path",
                        "--cache-path",
                        "--config-path",
                        "--security-path",
                        "--pkg-config-path",
                        "-c",
                        "--configuration",
                        "-xcc",
                        "-xcxx",
                        "-xlinker",
                        "-xswiftc",
                    ],
                );
                let pkg_sub = args.get(1 + p_off).map(String::as_str).unwrap_or("");
                if matches!(pkg_sub, "publish-registry" | "registry") {
                    out.has_opaque_command = true;
                    out.is_release_or_deploy = true;
                } else if !matches!(
                    pkg_sub,
                    "resolve"
                        | "describe"
                        | "dump-package"
                        | "show-dependencies"
                        | "clean"
                        | "reset"
                        | "update"
                        | "init"
                        | "dump-symbol-graph"
                        | "compute-checksum"
                        | "--help"
                        | "-h"
                ) {
                    out.has_opaque_command = true;
                    if is_deploy_or_release_script_name(pkg_sub)
                        || args
                            .iter()
                            .skip(1 + p_off)
                            .any(|a| !a.starts_with('-') && is_deploy_or_release_script_name(a))
                    {
                        out.is_release_or_deploy = true;
                    }
                }
            } else if ssub == "run" {
                out.has_opaque_command = true;
                let r_off = skip_leading_cli_flags_idx(
                    &args[1..],
                    &[
                        "-c",
                        "--configuration",
                        "--package-path",
                        "--scratch-path",
                        "--build-path",
                        "--triple",
                        "--sdk",
                        "-xcc",
                        "-xcxx",
                        "-xlinker",
                        "-xswiftc",
                    ],
                );
                if let Some(target) = args_raw.get(1 + r_off)
                    && (is_deploy_or_release_script_name(target)
                        || script_path_indicates_release_or_deploy(target))
                {
                    out.is_release_or_deploy = true;
                }
            } else if !matches!(
                ssub,
                "" | "test" | "build" | "--version" | "-version" | "--help" | "-h"
            ) {
                out.has_opaque_command = true;
                if script_path_indicates_release_or_deploy(ssub) {
                    out.is_release_or_deploy = true;
                }
            }
        }
        // Round-46 P1-3, Round-47 P1-2/P2-1, & Round-48 Standards P1-2: Infer `go` capability,
        // inspect inherited `GOFLAGS` exec hooks, and inspect `go run`, `go generate`, `go tool`,
        // `go install`, and `-exec`/`--exec`/`-toolexec`/`--toolexec` hooks conservatively!
        "go" => {
            out.inferred_capabilities.insert("go".to_string());
            if let Some(ref raw_goflags) = inherited_env.goflags {
                inspect_goflags_exec_hooks(
                    raw_goflags,
                    inherited_env,
                    depth,
                    out,
                    provider_release_hook,
                );
            }
            let gsub = args.first().map(String::as_str).unwrap_or("");
            let go_exec_val_flags: &[&str] = &[
                "-c",
                "--c",
                "-o",
                "--o",
                "-p",
                "--p",
                "-tags",
                "--tags",
                "-ldflags",
                "--ldflags",
                "-gcflags",
                "--gcflags",
                "-asmflags",
                "--asmflags",
                "-buildmode",
                "--buildmode",
                "-compiler",
                "--compiler",
                "-gccgoflags",
                "--gccgoflags",
                "-installsuffix",
                "--installsuffix",
                "-mod",
                "--mod",
                "-modfile",
                "--modfile",
                "-overlay",
                "--overlay",
                "-pkgdir",
                "--pkgdir",
                "-exec",
                "--exec",
                "-toolexec",
                "--toolexec",
                "-covermode",
                "--covermode",
                "-coverpkg",
                "--coverpkg",
                "-coverprofile",
                "--coverprofile",
                "-cpu",
                "--cpu",
                "-count",
                "--count",
                "-timeout",
                "--timeout",
                "-run",
                "--run",
                "-bench",
                "--bench",
                "-skip",
                "--skip",
            ];
            // Check `-exec` / `--exec` / `-toolexec` / `--toolexec` on ANY `go` subcommand!
            let mut ei = 1usize;
            while ei < args_raw.len() {
                let tok = args_raw[ei].as_str();
                if tok == "--" {
                    break;
                }
                if let Some(opt_val) = parse_go_exec_flag(tok) {
                    out.has_opaque_command = true;
                    match opt_val {
                        Some(exec_val) => {
                            inspect_shell_script_recursive(
                                exec_val,
                                false,
                                inherited_env,
                                depth + 1,
                                out,
                                provider_release_hook,
                            );
                            ei += 1;
                            continue;
                        }
                        None => {
                            if let Some(exec_val) = args_raw.get(ei + 1) {
                                inspect_shell_script_recursive(
                                    exec_val,
                                    false,
                                    inherited_env,
                                    depth + 1,
                                    out,
                                    provider_release_hook,
                                );
                                ei += 2;
                                continue;
                            }
                            out.is_release_or_deploy = true;
                        }
                    }
                } else if tok.starts_with('-') {
                    let fname_low = tok
                        .trim_start_matches('-')
                        .split_once('=')
                        .map(|(f, _)| f)
                        .unwrap_or(tok.trim_start_matches('-'))
                        .to_ascii_lowercase();
                    if fname_low.contains("exec") || fname_low.contains("tool") {
                        out.has_opaque_command = true;
                    }
                }
                ei += 1;
            }
            if gsub == "run" {
                out.has_opaque_command = true;
                let r_off = skip_leading_cli_flags_idx(&args[1..], go_exec_val_flags);
                let pos_idx = 1 + r_off;
                if pos_idx < args_raw.len() {
                    let pkg_raw = args_raw[pos_idx].as_str();
                    if pkg_raw.contains('$') || pkg_raw.contains('`') {
                        out.is_release_or_deploy = true;
                    } else {
                        let pkg_leaf = extract_go_package_tool_leaf(pkg_raw);
                        if script_path_indicates_release_or_deploy(pkg_raw)
                            || is_deploy_or_release_script_name(&pkg_leaf)
                        {
                            out.is_release_or_deploy = true;
                        }
                        if !pkg_leaf.is_empty() {
                            let mut synthetic = Vec::with_capacity(args_raw.len() - pos_idx);
                            synthetic.push(pkg_leaf);
                            synthetic.extend_from_slice(&args_raw[pos_idx + 1..]);
                            inspect_wrapped_inner_tokens(
                                &synthetic,
                                inherited_env,
                                depth,
                                out,
                                provider_release_hook,
                            );
                        }
                    }
                } else {
                    out.is_release_or_deploy = true;
                }
            } else if gsub == "tool" {
                out.has_opaque_command = true;
                let t_off = skip_leading_cli_flags_idx(&args[1..], &["-c"]);
                let pos_idx = 1 + t_off;
                if pos_idx < args_raw.len() {
                    inspect_wrapped_inner_tokens(
                        &args_raw[pos_idx..],
                        inherited_env,
                        depth,
                        out,
                        provider_release_hook,
                    );
                }
            } else if gsub == "generate" {
                out.has_opaque_command = true;
                if args_raw
                    .iter()
                    .skip(1)
                    .any(|a| !a.starts_with('-') && is_deploy_or_release_script_name(a))
                {
                    out.is_release_or_deploy = true;
                }
            } else if gsub == "install" {
                out.has_opaque_command = true;
                for tok in &args_raw[1..] {
                    if !tok.starts_with('-') {
                        let leaf = extract_go_package_tool_leaf(tok);
                        if is_deploy_or_release_script_name(&leaf) {
                            out.is_release_or_deploy = true;
                        }
                    }
                }
            } else if !matches!(
                gsub,
                "" | "test" | "build" | "vet" | "fmt" | "mod" | "version" | "env" | "list" | "doc"
                    | "help"
            ) {
                out.has_opaque_command = true;
            }
        }
        "fastlane" => {
            if (args.first().is_some_and(|a| a == "ios")
                && args
                    .get(1)
                    .is_some_and(|a| matches!(a.as_str(), "metadata" | "release" | "beta")))
                || args.first().is_some_and(|a| {
                    matches!(
                        a.as_str(),
                        "release" | "beta" | "deploy" | "deliver" | "pilot"
                    )
                })
            {
                out.is_release_or_deploy = true;
            }
        }
        // Round-12 P1-5: Deployment & OCI publishing CLI tools (`kubectl`, `helm`, `terraform`,
        // `tofu`, `pulumi`, `aws`, `gcloud`, `az`, `fly`/`flyctl`, `wrangler`, `vercel`,
        // `netlify`, `argocd`, `flux`, `ansible-playbook`, `skopeo`, `crane`, `cosign`, `oras`).
        "kubectl" => {
            let kargs = skip_leading_cli_flags(
                args,
                &[
                    "-n",
                    "--namespace",
                    "--context",
                    "--kubeconfig",
                    "--cluster",
                    "--user",
                    "-s",
                    "--server",
                ],
            );
            if kargs.first().is_some_and(|a| {
                matches!(
                    a.as_str(),
                    "apply"
                        | "rollout"
                        | "patch"
                        | "set"
                        | "delete"
                        | "replace"
                        | "create"
                        | "scale"
                        | "cordon"
                        | "uncordon"
                        | "drain"
                )
            }) {
                out.is_release_or_deploy = true;
            }
        }
        "helm" => {
            let hargs = skip_leading_cli_flags(
                args,
                &[
                    "-n",
                    "--namespace",
                    "--kube-context",
                    "--kubeconfig",
                    "--registry-config",
                ],
            );
            if hargs.first().is_some_and(|a| {
                matches!(
                    a.as_str(),
                    "upgrade" | "install" | "uninstall" | "rollback" | "push" | "registry"
                )
            }) {
                out.is_release_or_deploy = true;
            }
        }
        "terraform" | "tofu" => {
            let targs = skip_leading_cli_flags(args, &["-chdir"]);
            if targs
                .first()
                .is_some_and(|a| matches!(a.as_str(), "apply" | "destroy"))
            {
                out.is_release_or_deploy = true;
            }
        }
        "pulumi" => {
            let pargs = skip_leading_cli_flags(args, &["-c", "--cwd", "-s", "--stack"]);
            if pargs
                .first()
                .is_some_and(|a| matches!(a.as_str(), "up" | "destroy" | "refresh"))
            {
                out.is_release_or_deploy = true;
            }
        }
        "aws" => {
            let aargs = skip_leading_cli_flags(
                args,
                &["--profile", "--region", "--endpoint-url", "--output"],
            );
            let sub = aargs.first().map(String::as_str).unwrap_or("");
            let sub2 = aargs.get(1).map(String::as_str).unwrap_or("");
            if matches!(sub, "deploy" | "ecr" | "ecs" | "eks")
                || (sub == "s3" && matches!(sub2, "cp" | "sync" | "mv" | "rm"))
                || (sub == "lambda"
                    && (sub2.starts_with("update-") || sub2.starts_with("publish-")))
                || (sub == "cloudfront" && sub2 == "create-invalidation")
                || (sub == "cloudformation" && sub2 == "deploy")
            {
                out.is_release_or_deploy = true;
            }
        }
        "gcloud" => {
            let gargs = skip_leading_cli_flags(args, &["--project", "--account", "--configuration"]);
            let sub = gargs.first().map(String::as_str).unwrap_or("");
            let sub2 = gargs.get(1).map(String::as_str).unwrap_or("");
            if (matches!(sub, "app" | "run" | "functions") && sub2 == "deploy")
                || (sub == "artifacts" && sub2 == "docker")
                || (sub == "storage" && matches!(sub2, "cp" | "rsync"))
            {
                out.is_release_or_deploy = true;
            }
        }
        "az" => {
            let sub = args.first().map(String::as_str).unwrap_or("");
            let sub2 = args.get(1).map(String::as_str).unwrap_or("");
            let sub3 = args.get(2).map(String::as_str).unwrap_or("");
            if matches!(sub, "webapp" | "containerapp" | "aks" | "deployment")
                || (sub == "storage" && sub2 == "blob" && sub3 == "upload")
            {
                out.is_release_or_deploy = true;
            }
        }
        "fly" | "flyctl" => {
            if args
                .first()
                .is_some_and(|a| matches!(a.as_str(), "deploy" | "releases"))
            {
                out.is_release_or_deploy = true;
            }
        }
        "wrangler" => {
            let sub = args.first().map(String::as_str).unwrap_or("");
            let sub2 = args.get(1).map(String::as_str).unwrap_or("");
            if matches!(sub, "deploy" | "publish") || (sub == "pages" && sub2 == "deploy") {
                out.is_release_or_deploy = true;
            }
        }
        "vercel" | "vc" => {
            // Round-39 Spec P1-7 & Round-40 Spec P1-5: Bare `vercel` / `vercel --yes` implicitly
            // deploys the current project! Walk global options strictly (consuming `--project`,
            // `--scope`, `--token`, `--cwd`, etc. and failing closed on ANY unknown bare `-flag`
            // before the subcommand so `--project build` NEVER mistakes `build` for a safe local
            // subcommand!), admitting ONLY explicit read-only / local subcommands or pure
            // `--version`/`--help` queries!
            let mut vi = 0usize;
            let mut saw_unknown_bare_flag = false;
            let mut saw_prod = false;
            while vi < args.len() {
                let tok = args[vi].as_str();
                if tok == "--" {
                    vi += 1;
                    break;
                }
                if tok == "--prod" || tok == "--prod=true" {
                    saw_prod = true;
                    vi += 1;
                    continue;
                }
                if tok.starts_with('-') {
                    if tok.contains('=') {
                        vi += 1;
                        continue;
                    }
                    if matches!(
                        tok,
                        "-a" | "--local-config"
                            | "-q"
                            | "--global-config"
                            | "-s"
                            | "--scope"
                            | "-t"
                            | "--team"
                            | "--token"
                            | "--cwd"
                            | "--project"
                            | "--regions"
                            | "--archive"
                            | "--build-env"
                            | "-b"
                            | "--env"
                            | "-e"
                            | "--meta"
                            | "-m"
                            | "--name"
                            | "--output"
                            | "--target"
                    ) {
                        if vi + 1 < args.len() {
                            vi += 2;
                        } else {
                            saw_unknown_bare_flag = true;
                            vi += 1;
                        }
                        continue;
                    }
                    if matches!(
                        tok,
                        "--yes"
                            | "-y"
                            | "--confirm"
                            | "--debug"
                            | "-d"
                            | "--force"
                            | "-f"
                            | "--no-color"
                            | "--prebuilt"
                            | "--public"
                            | "--logs"
                            | "--with-cache"
                            | "--no-wait"
                            | "--skip-domain"
                            | "--version"
                            | "-v"
                            | "--help"
                            | "-h"
                    ) {
                        vi += 1;
                        continue;
                    }
                    saw_unknown_bare_flag = true;
                    vi += 1;
                    continue;
                }
                break;
            }
            let sub = args.get(vi).map(String::as_str).unwrap_or("");
            let sub2 = args.get(vi + 1).map(String::as_str).unwrap_or("");
            let pure_version_or_help = !saw_unknown_bare_flag
                && sub.is_empty()
                && !args.is_empty()
                && args
                    .iter()
                    .all(|a| matches!(a.as_str(), "--version" | "-v" | "--help" | "-h"));
            let is_read_only_or_local = !saw_unknown_bare_flag
                && !saw_prod
                && (pure_version_or_help
                    || matches!(
                        sub,
                        "whoami" | "ls" | "list" | "inspect" | "logs" | "pull" | "dev" | "build"
                    )
                    || (matches!(
                        sub,
                        "teams" | "projects" | "domains" | "certs" | "dns" | "env"
                    ) && matches!(sub2, "ls" | "list" | "inspect")));
            if !is_read_only_or_local {
                out.is_release_or_deploy = true;
            }
        }
        "netlify" | "netlify-cli" => {
            if args
                .iter()
                .any(|a| matches!(a.as_str(), "deploy" | "--prod"))
            {
                out.is_release_or_deploy = true;
            }
        }
        // Round-24 Standards P1-2: Recognize `firebase-tools` / `firebase` and common deployment
        // & release CLIs after package-runner (`npx`/`pnpm exec`/`yarn exec`/`uv run`) unwrapping!
        "firebase" | "firebase-tools" => {
            if args.iter().any(|a| {
                matches!(a.as_str(), "deploy" | "functions:delete")
                    || a.starts_with("hosting:")
            }) {
                out.is_release_or_deploy = true;
            }
        }
        "railway" | "heroku" | "supabase" | "amplify" | "sst" | "serverless" | "sls" | "cdk"
        | "aws-cdk" | "sam" => {
            if args.iter().any(|a| {
                matches!(
                    a.as_str(),
                    "deploy" | "publish" | "up" | "push" | "release" | "destroy" | "delete" | "remove"
                )
            }) {
                out.is_release_or_deploy = true;
            }
        }
        "gh-pages" | "semantic-release" | "release-it" | "goreleaser" | "cargo-release"
        | "ghp-import" => {
            if args.is_empty()
                || !args
                    .iter()
                    .all(|a| matches!(a.as_str(), "--version" | "-v" | "--help" | "-h"))
            {
                out.is_release_or_deploy = true;
            }
        }
        // Round-26 Spec P1-5: Docs/static-site deployment CLIs (`mkdocs gh-deploy`,
        // `docusaurus deploy`, `hugo deploy`, `quarto publish`)!
        "mkdocs" => {
            if args.first().is_some_and(|a| a == "gh-deploy") {
                out.is_release_or_deploy = true;
            }
        }
        "docusaurus" | "hugo" => {
            if args.first().is_some_and(|a| a == "deploy") {
                out.is_release_or_deploy = true;
            }
        }
        "quarto" => {
            if args.first().is_some_and(|a| a == "publish") {
                out.is_release_or_deploy = true;
            }
        }
        "vsce" | "ovsx" => {
            if args.iter().any(|a| a == "publish") {
                out.is_release_or_deploy = true;
            }
        }
        "argocd" | "flux" => {
            if args.iter().any(|a| {
                matches!(
                    a.as_str(),
                    "app" | "sync" | "reconcile" | "create" | "delete" | "push"
                )
            }) {
                out.is_release_or_deploy = true;
            }
        }
        "ansible-playbook" => {
            out.is_release_or_deploy = true;
        }
        "skopeo" => {
            if args.first().is_some_and(|a| a == "copy") {
                out.is_release_or_deploy = true;
            }
        }
        "crane" => {
            if args
                .first()
                .is_some_and(|a| matches!(a.as_str(), "push" | "copy" | "tag"))
            {
                out.is_release_or_deploy = true;
            }
        }
        "cosign" => {
            if args
                .first()
                .is_some_and(|a| matches!(a.as_str(), "sign" | "attest"))
            {
                out.is_release_or_deploy = true;
            }
        }
        "oras" => {
            if args
                .first()
                .is_some_and(|a| matches!(a.as_str(), "push" | "copy"))
            {
                out.is_release_or_deploy = true;
            }
        }
        "zig" => {
            out.inferred_capabilities.insert("zig".to_string());
            let zsub = args.first().map(String::as_str).unwrap_or("");
            if !matches!(
                zsub,
                "" | "test" | "fmt" | "version" | "cc" | "c++" | "env" | "targets" | "help"
            ) {
                out.has_opaque_command = true;
                if zsub == "build"
                    && args
                        .iter()
                        .skip(1)
                        .any(|a| !a.starts_with('-') && is_deploy_or_release_script_name(a))
                {
                    out.is_release_or_deploy = true;
                }
            }
        }
        "uv" => {
            out.inferred_capabilities.insert("python3".to_string());
            let u_off = skip_leading_cli_flags_idx(
                args,
                &[
                    "--directory",
                    "--project",
                    "--config-file",
                    "--cache-dir",
                    "--python",
                    "-p",
                ],
            );
            let uargs = &args[u_off..];
            let uargs_raw = &args_raw[u_off..];
            let sub = uargs.first().map(String::as_str).unwrap_or("");
            let sub2 = uargs.get(1).map(String::as_str).unwrap_or("");
            if sub == "publish" {
                out.is_release_or_deploy = true;
            } else if sub == "tool" && sub2 == "run" {
                let t_off = skip_leading_cli_flags_idx(
                    &uargs[2..],
                    &["--from", "--with", "--python", "-p", "--index-url"],
                );
                inspect_wrapped_inner_tokens(
                    &uargs_raw[2 + t_off..],
                    inherited_env,
                    depth,
                    out,
                    provider_release_hook,
                );
            } else if sub == "run" {
                let t_off = skip_leading_cli_flags_idx(
                    &uargs[1..],
                    &["--from", "--with", "--python", "-p", "--directory", "--project"],
                );
                inspect_wrapped_inner_tokens(
                    &uargs_raw[1 + t_off..],
                    inherited_env,
                    depth,
                    out,
                    provider_release_hook,
                );
            }
        }
        "uvx" => {
            out.inferred_capabilities.insert("python3".to_string());
            let t_off = skip_leading_cli_flags_idx(
                args,
                &["--from", "--with", "--python", "-p", "--index-url"],
            );
            inspect_wrapped_inner_tokens(
                &args_raw[t_off..],
                inherited_env,
                depth,
                out,
                provider_release_hook,
            );
        }
        "pipx" => {
            out.inferred_capabilities.insert("python3".to_string());
            let p_off = skip_leading_cli_flags_idx(args, &[]);
            let pargs = &args[p_off..];
            let pargs_raw = &args_raw[p_off..];
            if pargs.first().is_some_and(|a| a == "run") {
                let t_off = skip_leading_cli_flags_idx(
                    &pargs[1..],
                    &["--spec", "--python", "--index-url", "--pip-args"],
                );
                inspect_wrapped_inner_tokens(
                    &pargs_raw[1 + t_off..],
                    inherited_env,
                    depth,
                    out,
                    provider_release_hook,
                );
            }
        }
        "bundle" => {
            let b_off = skip_leading_cli_flags_idx(args, &["--gemfile"]);
            let bargs = &args[b_off..];
            let bargs_raw = &args_raw[b_off..];
            if bargs.first().is_some_and(|a| a == "exec") && bargs.len() >= 2 {
                inspect_wrapped_inner_tokens(
                    &bargs_raw[1..],
                    inherited_env,
                    depth,
                    out,
                    provider_release_hook,
                );
            }
        }
        // Round-29 Spec P1-8, Round-30 Spec P1-7, Round-31 Spec P1-4/P1-5, Round-47 P1-1/P2-1,
        // & Round-48 Standards P1-1/P1-3: Infer `node` capability; inspect inherited `NODE_OPTIONS`
        // AND pre-positional CLI flags (including `--require`/`-r`/`--import`/`--loader`, `--run`,
        // inline eval, and fail-closed unknown-option opacity + deploy script scanning)!
        "node" | "nodejs" => {
            out.inferred_capabilities.insert("node".to_string());
            inspect_inherited_node_options(inherited_env, out);
            if let Some(ref mocha_opts) = inherited_env.mocha_options {
                inspect_mocha_options_env(mocha_opts, out);
            }
            inspect_node_cli_args(args_raw, false, out);
        }
        "ruby" => {
            let mut ri = 0usize;
            while ri < args_raw.len() {
                let tok = args_raw[ri].as_str();
                if tok == "--" {
                    if let Some(script) = args_raw.get(ri + 1)
                        && script_path_indicates_release_or_deploy(script)
                    {
                        out.is_release_or_deploy = true;
                    }
                    break;
                }
                if matches!(tok, "-I" | "-r" | "-C" | "-E" | "-K") && ri + 1 < args_raw.len() {
                    ri += 2;
                    continue;
                }
                if tok.starts_with('-') && !tok.starts_with("--") && tok[1..].contains('e') {
                    out.is_release_or_deploy = true;
                    break;
                }
                if tok.starts_with('-') {
                    ri += 1;
                    continue;
                }
                if script_path_indicates_release_or_deploy(tok) {
                    out.is_release_or_deploy = true;
                }
                break;
            }
        }
        "perl" => {
            let mut pi = 0usize;
            while pi < args_raw.len() {
                let tok = args_raw[pi].as_str();
                if tok == "--" {
                    if let Some(script) = args_raw.get(pi + 1)
                        && script_path_indicates_release_or_deploy(script)
                    {
                        out.is_release_or_deploy = true;
                    }
                    break;
                }
                if matches!(tok, "-I" | "-x") && pi + 1 < args_raw.len() {
                    pi += 2;
                    continue;
                }
                if tok.starts_with('-')
                    && !tok.starts_with("--")
                    && tok[1..].chars().any(|c| c == 'e' || c == 'E')
                {
                    out.is_release_or_deploy = true;
                    break;
                }
                if tok.starts_with('-') {
                    pi += 1;
                    continue;
                }
                if script_path_indicates_release_or_deploy(tok) {
                    out.is_release_or_deploy = true;
                }
                break;
            }
        }
        other if matches!(other, "python" | "python3") || other.starts_with("python3.") => {
            out.inferred_capabilities.insert("python3".to_string());
            // Round-27 Spec P1-6, Round-28 Spec P1-6, Round-29 Spec P1-8, & Round-31 Spec P1-5:
            // Route `-m <module>`, attached `-m<module>`, AND clustered interpreter short flags
            // (`-Bm`, `-um`, `-Bum`, `-Bmmkdocs`) through `inspect_wrapped_inner_tokens`;
            // conservatively retain ANY opaque inline `-c <code>` execution AND direct repository
            // deployment/release/publish scripts (`python3 ./scripts/deploy.py`)!
            let mut pi = 0usize;
            while pi < args_raw.len() {
                let tok_raw = args_raw[pi].as_str();
                if tok_raw == "--" {
                    if let Some(script) = args_raw.get(pi + 1)
                        && script_path_indicates_release_or_deploy(script)
                    {
                        out.is_release_or_deploy = true;
                    }
                    break;
                }
                if tok_raw == "--check-hash-based-pycs" && pi + 1 < args_raw.len() {
                    pi += 2;
                    continue;
                }
                if tok_raw.starts_with("--") {
                    pi += 1;
                    continue;
                }
                if tok_raw.starts_with('-') && tok_raw.len() > 1 {
                    let cluster = &tok_raw[1..];
                    let mut consumed_next = false;
                    let mut handled_exec = false;
                    for (byte_idx, ch) in cluster.char_indices() {
                        let rest = &cluster[byte_idx + ch.len_utf8()..];
                        match ch {
                            'm' => {
                                if !rest.is_empty() {
                                    let mut combined = Vec::with_capacity(args_raw.len() - pi);
                                    combined.push(rest.to_string());
                                    combined.extend_from_slice(&args_raw[pi + 1..]);
                                    inspect_wrapped_inner_tokens(
                                        &combined,
                                        inherited_env,
                                        depth,
                                        out,
                                        provider_release_hook,
                                    );
                                } else if pi + 1 < args_raw.len() {
                                    inspect_wrapped_inner_tokens(
                                        &args_raw[pi + 1..],
                                        inherited_env,
                                        depth,
                                        out,
                                        provider_release_hook,
                                    );
                                }
                                handled_exec = true;
                                break;
                            }
                            'c' => {
                                out.has_opaque_command = true;
                                out.is_release_or_deploy = true;
                                handled_exec = true;
                                break;
                            }
                            'W' | 'X' => {
                                if rest.is_empty() && pi + 1 < args_raw.len() {
                                    consumed_next = true;
                                }
                                break;
                            }
                            _ => {}
                        }
                    }
                    if handled_exec {
                        break;
                    }
                    pi += if consumed_next { 2 } else { 1 };
                } else {
                    if script_path_indicates_release_or_deploy(tok_raw) {
                        out.is_release_or_deploy = true;
                    }
                    break;
                }
            }
        }
        // Round-42 Spec P1-3: Direct remote execution & file-transfer / configuration-management
        // tools (`ssh`, `scp`, `sftp`, remote `rsync`, `ansible`, `ansible-playbook`) always
        // retain the workflow (exempting only pure `-V`/`--version`/`--help`/`-h` probes).
        "ssh" | "scp" | "sftp" | "ansible" => {
            let is_pure_info = !args_raw.is_empty()
                && args_raw
                    .iter()
                    .all(|a| matches!(a.as_str(), "-V" | "--version" | "--help" | "-h"));
            if !is_pure_info {
                out.is_release_or_deploy = true;
            }
        }
        "rsync" => {
            let is_pure_info = !args_raw.is_empty()
                && args_raw
                    .iter()
                    .all(|a| matches!(a.as_str(), "-V" | "--version" | "--help" | "-h"));
            if !is_pure_info
                && args_raw.iter().any(|a| {
                    a == "-e"
                        || a == "--rsh"
                        || a.starts_with("--rsh=")
                        || (!a.starts_with('-') && a.contains(':'))
                })
            {
                out.is_release_or_deploy = true;
            }
        }
        // Round-43 Spec P1-4 & Round-44 Standards P1-1: Task runners (`make`, `just`) invoke
        // arbitrary uninspected recipes from Makefiles/Justfiles -> ALWAYS mark
        // `has_opaque_command = true`, AND inspect target names with
        // `is_deploy_or_release_script_name` (honoring GNU Make's optional numeric arg on
        // `-j`/`--jobs`/`-l`/`--load-average` so `make -j deploy` retains!).
        "make" | "just" => {
            out.has_opaque_command = true;
            let val_flags: &[&str] = if exe_base == "make" {
                &[
                    "-f",
                    "--file",
                    "--makefile",
                    "-C",
                    "--directory",
                    "-I",
                    "--include-dir",
                    "-o",
                    "--old-file",
                    "-W",
                    "--what-if",
                ]
            } else {
                &[
                    "-f",
                    "--justfile",
                    "-d",
                    "--working-directory",
                    "--dotenv-filename",
                    "--dotenv-path",
                    "--color",
                    "--shell",
                    "--shell-arg",
                    "--set",
                ]
            };
            let mut ti = 0usize;
            while ti < args_raw.len() {
                let raw_t = args_raw[ti].as_str();
                if raw_t == "--" {
                    ti += 1;
                    break;
                }
                if raw_t.starts_with('-') {
                    if exe_base == "make"
                        && matches!(raw_t, "-j" | "--jobs" | "-l" | "--load-average")
                    {
                        let next_is_numeric = args_raw
                            .get(ti + 1)
                            .and_then(|s| s.bytes().next())
                            .is_some_and(|b| b.is_ascii_digit());
                        ti += if next_is_numeric { 2 } else { 1 };
                    } else if !raw_t.contains('=')
                        && val_flags.contains(&raw_t)
                        && ti + 1 < args_raw.len()
                    {
                        ti += 2;
                    } else {
                        ti += 1;
                    }
                    continue;
                }
                if exe_base == "make" && is_shell_env_assignment(raw_t) {
                    ti += 1;
                    continue;
                }
                if is_deploy_or_release_script_name(raw_t) {
                    out.is_release_or_deploy = true;
                }
                ti += 1;
            }
            for rest in &args_raw[ti..] {
                if is_deploy_or_release_script_name(rest) {
                    out.is_release_or_deploy = true;
                }
            }
        }
        // Round-44 Spec P1-3: `cmake -E env <cmd>` / `cmake -E chdir <dir> <cmd>` / `cmake -P`
        // can execute arbitrary external commands and scripts!
        "cmake" => {
            let mut ci = 0usize;
            while ci < args_raw.len() {
                let tok = args_raw[ci].as_str();
                if tok == "-P" {
                    out.has_opaque_command = true;
                    break;
                }
                if tok == "-E" {
                    out.has_opaque_command = true;
                    let sub_e = args_raw
                        .get(ci + 1)
                        .map(|s| s.to_ascii_lowercase())
                        .unwrap_or_default();
                    if sub_e == "env" {
                        let mut ei = ci + 2;
                        let mut env_ctx = inherited_env.clone();
                        while ei < args_raw.len() {
                            let etok = args_raw[ei].as_str();
                            if etok == "--" {
                                ei += 1;
                                break;
                            }
                            if etok.starts_with("--unset=") || etok.starts_with("--modify=") {
                                ei += 1;
                                continue;
                            }
                            if matches!(etok, "--unset" | "--modify") {
                                ei += if ei + 1 < args_raw.len() { 2 } else { 1 };
                                continue;
                            }
                            if is_shell_env_assignment(etok) {
                                env_ctx.apply_assignment(etok);
                                ei += 1;
                                continue;
                            }
                            break;
                        }
                        if ei < args_raw.len() {
                            inspect_wrapped_inner_tokens(
                                &args_raw[ei..],
                                &env_ctx,
                                depth,
                                out,
                                provider_release_hook,
                            );
                        }
                    } else if sub_e == "chdir" && ci + 3 < args_raw.len() {
                        inspect_wrapped_inner_tokens(
                            &args_raw[ci + 3..],
                            inherited_env,
                            depth,
                            out,
                            provider_release_hook,
                        );
                    }
                    break;
                }
                ci += 1;
            }
        }
        // Round-43 Spec P1-3: Inspect `find -exec` / `-execdir` / `-ok` / `-okdir` command blocks
        // recursively for BOTH `is_release_or_deploy` AND `has_opaque_command`!
        "find" => {
            let mut fi = 0usize;
            while fi < args_raw.len() {
                if matches!(
                    args_raw[fi].as_str(),
                    "-exec" | "-execdir" | "-ok" | "-okdir"
                ) {
                    fi += 1;
                    let start = fi;
                    let mut terminated = false;
                    while fi < args_raw.len() {
                        if matches!(args_raw[fi].as_str(), ";" | "+") {
                            terminated = true;
                            break;
                        }
                        fi += 1;
                    }
                    let inner = &args_raw[start..fi];
                    if !terminated
                        || inner.is_empty()
                        || inner[0].contains('$')
                        || inner[0].contains('`')
                    {
                        out.is_release_or_deploy = true;
                        out.has_opaque_command = true;
                    } else {
                        inspect_wrapped_inner_tokens(
                            inner,
                            inherited_env,
                            depth,
                            out,
                            provider_release_hook,
                        );
                    }
                }
                fi += 1;
            }
        }
        // Round-43 Spec P1-3: Inspect `xargs` wrapped command recursively for BOTH
        // `is_release_or_deploy` AND `has_opaque_command` (failing closed on unknown bare flags)!
        "xargs" => {
            let mut xi = 0usize;
            while xi < args_raw.len() {
                let tok = args_raw[xi].as_str();
                if tok == "--" {
                    xi += 1;
                    break;
                }
                if !tok.starts_with('-') {
                    break;
                }
                if tok.contains('=') {
                    xi += 1;
                    continue;
                }
                if matches!(
                    tok,
                    "-n" | "--max-args"
                        | "-L"
                        | "--max-lines"
                        | "-P"
                        | "--max-procs"
                        | "-s"
                        | "--max-chars"
                        | "-E"
                        | "--eof"
                        | "-I"
                        | "--replace"
                        | "-J"
                        | "-d"
                        | "--delimiter"
                        | "-a"
                        | "--arg-file"
                ) {
                    if xi + 1 >= args_raw.len() {
                        out.is_release_or_deploy = true;
                        out.has_opaque_command = true;
                        return;
                    }
                    xi += 2;
                    continue;
                }
                if matches!(
                    tok,
                    "-0" | "--null"
                        | "-r"
                        | "--no-run-if-empty"
                        | "-t"
                        | "--verbose"
                        | "-p"
                        | "--interactive"
                        | "-x"
                        | "--exit"
                        | "-o"
                        | "--open-tty"
                        | "--help"
                        | "--version"
                ) || (!tok.starts_with("--")
                    && tok.len() > 2
                    && tok[1..]
                        .chars()
                        .all(|c| matches!(c, '0' | 'r' | 't' | 'p' | 'x' | 'o')))
                {
                    xi += 1;
                    continue;
                }
                out.is_release_or_deploy = true;
                out.has_opaque_command = true;
                return;
            }
            if xi < args_raw.len() {
                let inner = &args_raw[xi..];
                if inner[0].contains('$') || inner[0].contains('`') {
                    out.is_release_or_deploy = true;
                    out.has_opaque_command = true;
                } else {
                    inspect_wrapped_inner_tokens(
                        inner,
                        inherited_env,
                        depth,
                        out,
                        provider_release_hook,
                    );
                }
            }
        }
        // Round-43 Spec P1-3 & Round-44 Spec P1-2: `awk` / `sed` can execute arbitrary subcommands
        // via `system(...)` (with arbitrary whitespace before `(`!), pipes, `getline`, or GNU `sed`
        // `e`/`w` — mark opaque/delivery conservatively!
        "awk" | "gawk" | "mawk" | "nawk" => {
            for a in args_raw {
                let al = a.to_ascii_lowercase();
                if awk_source_invokes_system(&al) {
                    out.is_release_or_deploy = true;
                    out.has_opaque_command = true;
                } else if a == "-f"
                    || a == "--file"
                    || a.starts_with("--file=")
                    || al.contains('|')
                    || al.contains("getline")
                {
                    out.has_opaque_command = true;
                }
            }
        }
        "sed" => {
            if args_raw.iter().any(|a| {
                a == "-f"
                    || a == "--file"
                    || a.starts_with("--file=")
                    || (!a.starts_with('-')
                        && (a.contains("/e")
                            || a.ends_with("e")
                            || a.contains(" e")
                            || a.contains("/w ")
                            || a.contains(";e")
                            || a.contains(";w")))
            }) {
                out.has_opaque_command = true;
            }
        }
        "rustc" | "rustdoc" => {
            out.inferred_capabilities.insert("rust".to_string());
            inspect_inherited_rust_exec_hooks(inherited_env, depth, out, provider_release_hook);
            inspect_inherited_rust_flags_env(inherited_env, depth, out, provider_release_hook);
            inspect_rustc_codegen_flags(args_raw, inherited_env, depth, out, provider_release_hook);
        }
        "rustfmt" => {
            out.inferred_capabilities.insert("rust".to_string());
        }
        // Round-52 Spec P2-1, Round-53 Standards P1-2, Round-55 Spec P2-3, & Round-57 Standards
        // P1-1: Infer `node` capability AND inspect per-tool executable hook/preload/config flags
        // (and `MOCHA_OPTIONS` on `mocha`) on ALL direct Node-backed tools!
        "tsc" | "eslint" | "jest" | "vitest" | "prettier" | "mocha" | "ava" | "tsx" | "ts-node"
        | "vite" | "webpack" | "esbuild" | "rollup" | "cypress" | "storybook" => {
            out.inferred_capabilities.insert("node".to_string());
            if exe_base == "mocha"
                && let Some(ref mocha_opts) = inherited_env.mocha_options
            {
                inspect_mocha_options_env(mocha_opts, out);
            }
            inspect_node_tool_hook_flags(exe_base, args, args_raw, out);
            if !is_known_local_ci_verification_tool(exe_base) {
                out.has_opaque_command = true;
            }
        }
        "pytest" => {
            out.inferred_capabilities.insert("python3".to_string());
            if let Some(ref addopts) = inherited_env.pytest_addopts {
                inspect_pytest_addopts(addopts, out);
            }
            if let Some(ref plugins) = inherited_env.pytest_plugins {
                inspect_pytest_plugins_env(plugins, out);
            }
            inspect_pytest_cli_args(args_raw, out);
        }
        "unittest" => {
            out.inferred_capabilities.insert("python3".to_string());
        }
        "rg" => {
            inspect_rg_cli_args(args_raw, inherited_env, depth, out, provider_release_hook);
        }
        "xcodebuild" | "xcodegen" => {
            out.inferred_capabilities.insert("xcode".to_string());
            if args
                .iter()
                .any(|a| a.contains("ios simulator") || a.contains("watchos simulator"))
            {
                out.inferred_capabilities
                    .insert("ios-simulator".to_string());
            }
        }
        "simctl" => {
            out.inferred_capabilities
                .insert("ios-simulator".to_string());
        }
        _ => {
            if exe_raw.to_ascii_lowercase().contains("verify-container")
                || args.iter().any(|a| a.contains("verify-container"))
            {
                out.inferred_capabilities.insert("docker-run".to_string());
                out.inferred_capabilities
                    .insert("container-verify".to_string());
            }
            if (exe_raw.to_ascii_lowercase().contains("playwright")
                || args.iter().any(|a| a.contains("playwright")))
                && !out
                    .inferred_capabilities
                    .iter()
                    .any(|c| c.starts_with("playwright-"))
                && out.playwright_browsers_installed.is_empty()
            {
                out.playwright_runs_without_explicit_browser_selection = true;
                out.inferred_capabilities
                    .insert("playwright-browsers-unproven".to_string());
            }
            // Round-31 Spec P1-5: Direct execution of repository deployment/release/publish scripts
            // (`./scripts/deploy.sh`, `./scripts/publish.py`, `./bin/release.sh`, etc.) retains the
            // workflow!
            if script_path_indicates_release_or_deploy(exe_base) {
                out.is_release_or_deploy = true;
            }
            // Round-43 structural invariant: Track ANY unrecognized external command as opaque
            // directly on `ShellInspectionSignals` so opacity propagates independently of env
            // overrides, git mutations, wrapper layers, or responsibility-key normalization!
            let is_repo_local_script =
                exe_raw.starts_with("./scripts/") || exe_raw.starts_with("scripts/");
            let is_known_shell_or_ci_tool = is_known_local_ci_verification_tool(exe_base)
                || matches!(
                    exe_base,
                    "echo"
                        | "true"
                        | "false"
                        | ":"
                        | "test"
                        | "["
                        | "[["
                        | "printf"
                        | "export"
                        | "unset"
                        | "cd"
                        | "set"
                        | "command"
                        | "read"
                        | "shift"
                        | "wait"
                        | "go"
                        | "zig"
                        | "xcodegen"
                        | "xcodebuild"
                        | "simctl"
                );
            if !is_repo_local_script && !is_known_shell_or_ci_tool {
                out.has_opaque_command = true;
            }
        }
    }
}

fn is_valid_shell_var_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.chars().next().is_some_and(|c| c.is_ascii_digit())
}

/// Round-48 Standards P1-1 & P1-3: Inspect Node.js CLI options (both direct argv and inherited
/// `NODE_OPTIONS`). Models preload/loader flags (`-r`/`--require`/`--import`/`--loader`),
/// `--run`, inline eval flags, and unknown-option arity fail-closed (marking opaque AND scanning
/// trailing tokens for deploy scripts so an unknown value-taking option never hides a deploy script!).
fn inspect_node_cli_args(
    args_raw: &[String],
    is_node_options_env: bool,
    out: &mut ShellInspectionSignals,
) {
    let safe_bool_flags: &[&str] = &[
        "--test",
        "--check",
        "-c",
        "--version",
        "-v",
        "--help",
        "-h",
        "--no-warnings",
        "--no-deprecation",
        "--throw-deprecation",
        "--trace-warnings",
        "--trace-deprecation",
        "--enable-source-maps",
        "--experimental-strip-types",
        "--experimental-transform-types",
        "--experimental-vm-modules",
        "--experimental-detect-module",
        "--preserve-symlinks",
        "--preserve-symlinks-main",
        "--pending-deprecation",
        "--zero-fill-buffers",
        "--test-only",
        "--test-force-exit",
        "--watch",
    ];
    let safe_val_flags: &[&str] = &[
        "-C",
        "--conditions",
        "--input-type",
        "--title",
        "--diagnostic-dir",
        "--redirect-warnings",
        "--icu-data-dir",
        "--openssl-config",
        "--test-name-pattern",
        "--test-reporter-destination",
        "--test-shard",
        "--test-concurrency",
        "--test-timeout",
        "--max-old-space-size",
        "--max-semi-space-size",
        "--stack-size",
    ];
    let preload_flags: &[&str] = &[
        "-r",
        "--require",
        "--import",
        "--loader",
        "--experimental-loader",
        "--test-global-setup",
    ];
    let env_file_flags: &[&str] = &["--env-file", "--env-file-if-exists"];
    // Round-50 Standards P2-1 & Round-51 Spec P2-2: Exact verbatim lowercase built-in Node test
    // reporter names ONLY (NO `.trim()`, NO case-folding — `"SPEC"` and `"spec "` are NOT built-ins!).
    let is_builtin_node_test_reporter =
        |rep: &str| matches!(rep, "spec" | "tap" | "dot" | "junit" | "lcov");

    let check_preload_target = |target: &str, out: &mut ShellInspectionSignals| {
        out.has_opaque_command = true;
        if target.is_empty()
            || target.contains('$')
            || target.contains('`')
            || script_path_indicates_release_or_deploy(target)
        {
            out.is_release_or_deploy = true;
        }
    };

    let mut ni = 0usize;
    let mut saw_node_test_mode = false;
    let mut saw_unknown_option = false;
    let mut script_positional: Option<(usize, &str)> = None;

    while ni < args_raw.len() {
        let tok = args_raw[ni].as_str();
        if tok == "--" {
            if is_node_options_env {
                out.has_opaque_command = true;
                ni += 1;
                continue;
            }
            script_positional = args_raw.get(ni + 1).map(|s| (ni + 1, s.as_str()));
            break;
        }
        // Round-54 P2-1: Node treats `_` and `-` interchangeably inside long option names
        // (e.g. `--experimental_loader` == `--experimental-loader`), while option VALUES remain
        // exact verbatim case-sensitive!
        let (tok_flag_norm, tok_eq_val): (String, Option<&str>) = if tok.starts_with("--") {
            match tok.split_once('=') {
                Some((f, v)) => (f.replace('_', "-"), Some(v)),
                None => (tok.replace('_', "-"), None),
            }
        } else {
            match tok.split_once('=') {
                Some((f, v)) => (f.to_string(), Some(v)),
                None => (tok.to_string(), None),
            }
        };
        let flag_name = tok_flag_norm.as_str();
        if tok_eq_val.is_none() && flag_name == "--test" {
            saw_node_test_mode = true;
            ni += 1;
            continue;
        }
        if flag_name == "--run" {
            out.has_opaque_command = true;
            let run_script = match tok_eq_val {
                Some(v) => Some(v),
                None => args_raw.get(ni + 1).map(String::as_str),
            };
            if let Some(rs) = run_script {
                if rs.is_empty()
                    || rs.contains('$')
                    || rs.contains('`')
                    || is_deploy_or_release_script_name(rs)
                {
                    out.is_release_or_deploy = true;
                }
            } else {
                out.is_release_or_deploy = true;
            }
            break;
        }
        if matches!(flag_name, "-e" | "--eval" | "-p" | "--print")
            || (tok.starts_with('-')
                && !tok.starts_with("--")
                && tok.len() > 1
                && tok[1..].chars().any(|c| matches!(c, 'e' | 'p')))
        {
            out.has_opaque_command = true;
            out.is_release_or_deploy = true;
            break;
        }
        // Explicit preload / loader flags (`-r`, `--require`, `--import`, `--loader`,
        // `--experimental-loader`, `--test-global-setup`, separated or `=` form, including `_`
        // spellings like `--experimental_loader`): ALWAYS opaque + inspect target!
        if preload_flags.contains(&flag_name) {
            if let Some(flag_val) = tok_eq_val {
                check_preload_target(flag_val, out);
                ni += 1;
                continue;
            }
            if let Some(target) = args_raw.get(ni + 1) {
                check_preload_target(target, out);
                ni += 2;
                continue;
            }
            check_preload_target("", out);
            break;
        }
        // Round-49 Standards P1-3: `--test-reporter` can execute arbitrary JS modules (allow ONLY
        // built-in Node reporters `spec`/`tap`/`dot`/`junit`/`lcov` as non-opaque!), and
        // `--env-file`/`--env-file-if-exists` can inject `NODE_OPTIONS`/env vars -> ALWAYS opaque!
        if flag_name == "--test-reporter" {
            if let Some(rep) = tok_eq_val {
                if !is_builtin_node_test_reporter(rep) {
                    check_preload_target(rep, out);
                }
                ni += 1;
                continue;
            }
            if let Some(rep) = args_raw.get(ni + 1) {
                if !is_builtin_node_test_reporter(rep) {
                    check_preload_target(rep, out);
                }
                ni += 2;
                continue;
            }
            check_preload_target("", out);
            break;
        }
        if env_file_flags.contains(&flag_name) {
            out.has_opaque_command = true;
            if tok_eq_val.is_some() {
                ni += 1;
                continue;
            }
            if ni + 1 < args_raw.len() {
                ni += 2;
                continue;
            }
            out.is_release_or_deploy = true;
            break;
        }
        if tok_eq_val.is_none() && safe_bool_flags.contains(&flag_name) {
            ni += 1;
            continue;
        }
        if safe_val_flags.contains(&flag_name) {
            if tok_eq_val.is_some() {
                ni += 1;
                continue;
            }
            if ni + 1 < args_raw.len() {
                ni += 2;
                continue;
            }
            out.has_opaque_command = true;
            break;
        }
        if tok.starts_with('-') {
            // Round-48 Standards P1-3: Unknown Node option arity MUST mark opaque AND scan
            // trailing non-flag tokens for deploy scripts so an unknown value-taking option
            // (e.g. `--dns-result-order ipv4first scripts/deploy.mjs`) never masks the script!
            out.has_opaque_command = true;
            saw_unknown_option = true;
            ni += 1;
            continue;
        }
        if saw_unknown_option {
            if script_path_indicates_release_or_deploy(tok) {
                out.is_release_or_deploy = true;
            }
            ni += 1;
            continue;
        }
        // Round-53 Standards P1-1: Inside `NODE_OPTIONS`, NEVER stop scanning on an empty or
        // positional token (`NODE_OPTIONS='"" --require=./scripts/deploy.cjs'`); mark opaque and
        // continue inspecting ALL remaining tokens!
        if is_node_options_env {
            out.has_opaque_command = true;
            ni += 1;
            continue;
        }
        // Round-50 Standards P1-3: In `node --test <file...>`, inspect EVERY positional file
        // operand (not just non-`--test` mode!) so `node --test scripts/deploy.mjs` retains!
        if saw_node_test_mode {
            if script_path_indicates_release_or_deploy(tok) {
                out.has_opaque_command = true;
                out.is_release_or_deploy = true;
            }
            ni += 1;
            continue;
        }
        script_positional = Some((ni, tok));
        break;
    }

    if !is_node_options_env {
        if saw_node_test_mode && ni < args_raw.len() && args_raw[ni] == "--" {
            for rest_file in &args_raw[ni + 1..] {
                if script_path_indicates_release_or_deploy(rest_file) {
                    out.has_opaque_command = true;
                    out.is_release_or_deploy = true;
                }
            }
        } else if let Some((sidx, script)) = script_positional {
            // Round-59 Standards P1-1, Round-60 Standards P2-2, & Round-61 Standards P1-1/P2-1:
            // 1. FIRST, unconditionally check `script_path_indicates_release_or_deploy(script)`
            //    BEFORE any tool-entrypoint dispatch so `node ./scripts/playwright/deploy.js test
            //    --browser=chromium` ALWAYS triggers `is_release_or_deploy = true` + opaque!
            // 2. SECOND, match qualified package entrypoints STRICTLY inside `node_modules/`
            //    (`node_modules/...`, `./node_modules/...`, or `.../node_modules/...`), handling
            //    BOTH `node node_modules/tsx/dist/cli.mjs ./scripts/deploy.ts` AND
            //    `node ./node_modules/@playwright/test/cli.js ...` while NEVER matching arbitrary
            //    repo scripts like `./scripts/playwright/...`!
            if script_path_indicates_release_or_deploy(script) {
                out.has_opaque_command = true;
                out.is_release_or_deploy = true;
            }
            let script_low = script.to_ascii_lowercase();
            // Round-62 Standards P1-1: Reject any noncanonical `..` path segment inside `node`
            // script paths (e.g. `node node_modules/typescript/../tsx/dist/cli.mjs ./scripts/deploy.ts`)
            // so prefix matching can NEVER misclassify a traversed path as `tsc`! Mark opaque AND
            // scan trailing arguments with `script_path_indicates_release_or_deploy`.
            let has_dotdot_segment = script_low.split(['/', '\\']).any(|seg| seg == "..");
            let nm_subpath: Option<&str> = if has_dotdot_segment {
                None
            } else {
                script_low
                    .strip_prefix("node_modules/")
                    .or_else(|| script_low.strip_prefix("./node_modules/"))
                    .or_else(|| script_low.split_once("/node_modules/").map(|(_, rest)| rest))
            };
            let script_base_low = script_low
                .rsplit('/')
                .next()
                .unwrap_or(script_low.as_str());
            let tool_stem = [".js", ".cjs", ".mjs"]
                .iter()
                .find_map(|ext| script_base_low.strip_suffix(ext))
                .unwrap_or(script_base_low);
            let resolved_tool = if let Some(nm_rest) = nm_subpath {
                if nm_rest.starts_with(".bin/") && is_recognized_node_cli_tool(tool_stem) {
                    Some(tool_stem)
                } else if nm_rest.starts_with("@playwright/test/")
                    || nm_rest.starts_with("playwright/")
                    || nm_rest.starts_with("playwright-core/")
                {
                    Some("playwright")
                } else if nm_rest.starts_with("mocha/") {
                    Some("mocha")
                } else if nm_rest.starts_with("jest/") {
                    Some("jest")
                } else if nm_rest.starts_with("vitest/") {
                    Some("vitest")
                } else if nm_rest.starts_with("eslint/") {
                    Some("eslint")
                } else if nm_rest.starts_with("prettier/") {
                    Some("prettier")
                } else if nm_rest.starts_with("tsx/") {
                    Some("tsx")
                } else if nm_rest.starts_with("ts-node/") {
                    Some("ts-node")
                } else if nm_rest.starts_with("typescript/") {
                    Some("tsc")
                } else if nm_rest.starts_with("ava/") {
                    Some("ava")
                } else if is_recognized_node_cli_tool(tool_stem) {
                    Some(tool_stem)
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(tool_name) = resolved_tool {
                let tool_args_raw = &args_raw[sidx + 1..];
                let tool_args_low: Vec<String> = tool_args_raw
                    .iter()
                    .map(|s| s.to_ascii_lowercase())
                    .collect();
                if tool_name == "playwright" {
                    if tool_args_low.first().is_some_and(|a| a == "install") {
                        let is_non_installing = tool_args_low[1..]
                            .iter()
                            .any(|a| matches!(a.as_str(), "--dry-run" | "--list"));
                        if !is_non_installing {
                            match parse_playwright_install_browsers(&tool_args_low[1..]) {
                                Some(caps) => {
                                    for cap in caps {
                                        out.playwright_browsers_installed.insert(cap.clone());
                                        out.inferred_capabilities.insert(cap);
                                    }
                                }
                                None => {
                                    out.playwright_browsers_installed
                                        .insert("playwright-unrecognized-browser".to_string());
                                    out.inferred_capabilities
                                        .insert("playwright-unrecognized-browser".to_string());
                                }
                            }
                        }
                    } else {
                        inspect_node_tool_hook_flags(
                            "playwright",
                            &tool_args_low,
                            tool_args_raw,
                            out,
                        );
                        if tool_args_low.first().is_some_and(|a| a == "test") {
                            inspect_playwright_test_browser_and_project_flags(
                                &tool_args_low[1..],
                                out,
                            );
                        } else if out.playwright_browsers_installed.is_empty() {
                            out.playwright_runs_without_explicit_browser_selection = true;
                            out.inferred_capabilities
                                .insert("playwright-browsers-unproven".to_string());
                        }
                    }
                } else {
                    inspect_node_tool_hook_flags(tool_name, &tool_args_low, tool_args_raw, out);
                    if !is_known_local_ci_verification_tool(tool_name) {
                        out.has_opaque_command = true;
                    }
                }
            } else {
                out.has_opaque_command = true;
                if has_dotdot_segment {
                    for arg in &args_raw[sidx + 1..] {
                        if script_path_indicates_release_or_deploy(arg) {
                            out.is_release_or_deploy = true;
                        }
                    }
                }
            }
        }
    }
}

/// Round-19 Spec P1-11, Round-20 Spec P2-2, & Round-55 Spec P1-6: Shared Playwright `test`
/// `--browser` and `--project` capability & opacity inspector.
fn inspect_playwright_test_browser_and_project_flags(
    test_args_lower: &[String],
    out: &mut ShellInspectionSignals,
) {
    let mut explicit_browser = false;
    let mut ti = 0usize;
    while ti < test_args_lower.len() {
        let arg = test_args_lower[ti].as_str();
        if arg == "--" {
            break;
        }
        let browser_val = if let Some(val) = arg.strip_prefix("--browser=") {
            ti += 1;
            Some(val)
        } else if arg == "--browser" && ti + 1 < test_args_lower.len() {
            let val = test_args_lower[ti + 1].as_str();
            ti += 2;
            Some(val)
        } else {
            None
        };
        if let Some(raw_b) = browser_val {
            explicit_browser = true;
            match raw_b.trim().to_ascii_lowercase().as_str() {
                "chromium" | "chromium-headless-shell" => {
                    out.inferred_capabilities
                        .insert("playwright-chromium".to_string());
                }
                "firefox" => {
                    out.inferred_capabilities
                        .insert("playwright-firefox".to_string());
                }
                "webkit" => {
                    out.inferred_capabilities
                        .insert("playwright-webkit".to_string());
                }
                "all" => {
                    out.inferred_capabilities
                        .insert("playwright-chromium".to_string());
                    out.inferred_capabilities
                        .insert("playwright-firefox".to_string());
                    out.inferred_capabilities
                        .insert("playwright-webkit".to_string());
                }
                _ => {
                    out.inferred_capabilities
                        .insert("playwright-unrecognized-browser".to_string());
                }
            }
            continue;
        }
        let record_project = |raw_p: &str, out: &mut ShellInspectionSignals| {
            let proj_low = raw_p.trim().to_ascii_lowercase();
            if proj_low.is_empty() {
                out.inferred_capabilities
                    .insert("playwright-project:missing".to_string());
                out.has_opaque_command = true;
            } else {
                // Round-57 Spec P1-6 & Round-59 Spec P1-6:
                // - Explicit non-chromium browser names (`firefox`, `webkit`/`safari`, branded
                //   `chrome`, `msedge`/`edge`) require the corresponding browser capability.
                // - Arbitrary `--project=<name>` (including `chromium` or `chromium-compat`!) can
                //   bind ANY browser in `playwright.config.ts`: NEVER infer `playwright-chromium`
                //   from project-name substrings alone! Allow `playwright-chromium` ONLY when a
                //   preceding effective `playwright install chromium` (and NO other browser) ran
                //   earlier in the job; otherwise fail closed with `playwright-project:<lower>`
                //   and `has_opaque_command = true`!
                let mut matched_non_chromium_browser = false;
                if proj_low.contains("firefox") {
                    out.inferred_capabilities
                        .insert("playwright-firefox".to_string());
                    matched_non_chromium_browser = true;
                }
                if proj_low.contains("webkit") || proj_low.contains("safari") {
                    out.inferred_capabilities
                        .insert("playwright-webkit".to_string());
                    matched_non_chromium_browser = true;
                }
                if proj_low.contains("chrome") && !proj_low.contains("chromium") {
                    out.inferred_capabilities
                        .insert("playwright-chrome".to_string());
                    matched_non_chromium_browser = true;
                }
                if proj_low.contains("msedge")
                    || proj_low
                        .split(|c: char| !c.is_ascii_alphanumeric())
                        .any(|s| s == "edge")
                {
                    out.inferred_capabilities
                        .insert("playwright-msedge".to_string());
                    matched_non_chromium_browser = true;
                }
                if !matched_non_chromium_browser {
                    // Round-61 Spec P1-5: NEVER bind `--project=<name>` to `playwright-chromium`
                    // from a preceding `playwright install chromium`: `--project=<name>` selects
                    // a named `playwright.config.ts` project whose `browserName` is unknown
                    // statically! Always fail closed to `playwright-project:<lower>` + opaque!
                    out.inferred_capabilities
                        .insert(format!("playwright-project:{proj_low}"));
                    out.has_opaque_command = true;
                }
            }
        };
        // Round-57 Spec P1-5: Do NOT stop scanning `--project` values just because a project name
        // contains `/` (e.g. `--project chromium desktop/firefox`)! Only stop on explicit test
        // files (`*.spec.{ts,js,tsx,jsx,mts,mjs}` / `*.test.{ts,js,tsx,jsx,mts,mjs}`).
        let looks_like_test_file = |tok: &str| {
            [
                ".spec.ts",
                ".spec.js",
                ".spec.tsx",
                ".spec.jsx",
                ".spec.mts",
                ".spec.mjs",
                ".test.ts",
                ".test.js",
                ".test.tsx",
                ".test.jsx",
                ".test.mts",
                ".test.mjs",
            ]
            .iter()
            .any(|ext| tok.ends_with(ext))
        };
        // Round-56 Spec P1-7: Playwright's `--project` accepts multiple space-separated project
        // names (`--project chromium firefox`); inspect ALL consecutive non-flag, non-test-file
        // tokens following `--project`!
        if let Some(val) = arg.strip_prefix("--project=") {
            explicit_browser = true;
            record_project(val, out);
            ti += 1;
        } else if arg == "--project" {
            explicit_browser = true;
            ti += 1;
            let mut count = 0usize;
            while ti < test_args_lower.len() {
                let next = test_args_lower[ti].as_str();
                if next.starts_with('-') || looks_like_test_file(next) {
                    break;
                }
                record_project(next, out);
                count += 1;
                ti += 1;
            }
            if count == 0 {
                record_project("", out);
            }
        } else {
            ti += 1;
        }
    }
    if !explicit_browser {
        // Round-58 Spec P1-6 & Round-59 Spec P1-5: Enforce strict PRECEDING execution order!
        // A Playwright test without explicit `--browser`/`--project` ONLY inherits installed
        // browser bounds from an effective `playwright install` that executed BEFORE it; if none
        // preceded it, fail closed immediately with `playwright-browsers-unproven`!
        out.playwright_runs_without_explicit_browser_selection = true;
        if out.playwright_browsers_installed.is_empty() {
            out.inferred_capabilities
                .insert("playwright-browsers-unproven".to_string());
        }
    }
}

const PNPM_GLOBAL_VAL_FLAGS: &[&str] = &[
    "-C",
    "--dir",
    "--filter",
    "-F",
    "--filter-prod",
    "--cwd",
    "--prefix",
    "--workspace-concurrency",
    "--test-pattern",
    "--changed-files-ignore-pattern",
    "--store-dir",
    "--virtual-store-dir",
    "--config",
    "--reporter",
    "--loglevel",
    "--registry",
];

const YARN_GLOBAL_VAL_FLAGS: &[&str] = &["--cwd", "--filter"];

fn is_recognized_node_cli_tool(name: &str) -> bool {
    matches!(
        name,
        "playwright"
            | "mocha"
            | "jest"
            | "vitest"
            | "eslint"
            | "prettier"
            | "tsc"
            | "tsx"
            | "ts-node"
            | "ava"
    )
}

/// Round-61 Spec P1-2: Resolve the first subcommand index for `pnpm` or `yarn` across known
/// global value-taking and boolean options, returning `(subcommand_idx, saw_unknown_bare_flag)`
/// so unknown pre-subcommand bare flags fail closed (`has_opaque_command = true`)!
fn resolve_pnpm_or_yarn_subcommand_idx(pm: &str, args_raw: &[String]) -> (usize, bool) {
    let val_flags = if pm == "pnpm" {
        PNPM_GLOBAL_VAL_FLAGS
    } else {
        YARN_GLOBAL_VAL_FLAGS
    };
    let mut i = 0usize;
    let mut saw_unknown_bare_flag = false;
    while i < args_raw.len() {
        let tok = args_raw[i].as_str();
        if tok == "--" {
            i += 1;
            continue;
        }
        if !tok.starts_with('-') {
            break;
        }
        if tok.contains('=') {
            i += 1;
            continue;
        }
        if val_flags.contains(&tok) {
            i += if i + 1 < args_raw.len() { 2 } else { 1 };
            continue;
        }
        let is_known_bool = matches!(
            tok,
            "-r" | "--recursive"
                | "-w"
                | "--workspace-root"
                | "-s"
                | "--silent"
                | "--offline"
                | "--prefer-offline"
                | "--color"
                | "--no-color"
                | "--frozen-lockfile"
                | "--ignore-scripts"
                | "--aggregate-output"
                | "--stream"
                | "--parallel"
                | "--if-present"
                | "--verbose"
                | "--no-bail"
                | "--bail"
                | "--version"
                | "-v"
                | "--help"
                | "-h"
        );
        if !is_known_bool {
            saw_unknown_bare_flag = true;
        }
        i += 1;
    }
    (i, saw_unknown_bare_flag)
}

/// Round-61 Spec P1-2: Resolve a recognized Node CLI tool invoked either directly via package
/// manager shorthand (`pnpm -C web playwright ...`, `yarn playwright ...`) OR via `run`
/// (`yarn run playwright ...`, `pnpm --filter-prod web run playwright ...`).
fn resolve_pm_recognized_node_tool_idx(
    pm: &str,
    args_low: &[String],
    args_raw: &[String],
    sub_idx: usize,
) -> Option<usize> {
    let sub = args_low.get(sub_idx).map(String::as_str)?;
    if is_recognized_node_cli_tool(sub) {
        return Some(sub_idx);
    }
    if matches!(sub, "run" | "run-script") {
        let after_run = sub_idx + 1;
        if after_run < args_raw.len() {
            let val_flags = if pm == "pnpm" {
                PNPM_GLOBAL_VAL_FLAGS
            } else {
                YARN_GLOBAL_VAL_FLAGS
            };
            let tool_idx = after_run + skip_leading_cli_flags_idx(&args_raw[after_run..], val_flags);
            if args_low
                .get(tool_idx)
                .is_some_and(|t| is_recognized_node_cli_tool(t.as_str()))
            {
                return Some(tool_idx);
            }
        }
    }
    None
}

/// Round-61 Spec P1-3: Single shared npm global option walker used identically by BOTH
/// [`inspect_npm_release_command`] AND [`inspect_pm_playwright_script_args`]. Returns
/// `(subcommand_idx, saw_unknown_bare_flag, saw_unknown_eq_flag)`.
fn resolve_npm_subcommand_idx(args: &[String]) -> (Option<usize>, bool, bool) {
    let mut i = 0usize;
    let mut sub_idx: Option<usize> = None;
    let mut saw_unknown_bare_flag = false;
    let mut saw_unknown_eq_flag = false;
    while i < args.len() {
        let tok = args[i].as_str();
        if tok == "--" {
            i += 1;
            continue;
        }
        if tok.starts_with('-') {
            if let Some((flag_name, _)) = tok.split_once('=') {
                let is_known_eq_flag = matches!(
                    flag_name,
                    "-w" | "--workspace"
                        | "--prefix"
                        | "--cache"
                        | "--loglevel"
                        | "--call"
                        | "-c"
                        | "--package"
                        | "--omit"
                        | "--include"
                        | "--audit-level"
                        | "--fetch-retries"
                        | "--fetch-retry-mintimeout"
                        | "--fetch-retry-maxtimeout"
                        | "--fetch-timeout"
                        | "--maxsockets"
                        | "--tag"
                        | "--scope"
                        | "--cpu"
                        | "--os"
                        | "--libc"
                        | "--location"
                        | "--install-strategy"
                        | "--color"
                        | "--progress"
                        | "--audit"
                        | "--fund"
                        | "--offline"
                        | "--prefer-offline"
                        | "--prefer-online"
                        | "--yes"
                        | "--if-present"
                        | "--ignore-scripts"
                        | "--workspaces"
                ) || is_npm_node_options_flag(flag_name)
                    || is_npm_script_shell_flag(flag_name);
                if !is_known_eq_flag {
                    saw_unknown_eq_flag = true;
                }
                i += 1;
                continue;
            }
            if is_npm_node_options_flag(tok) || is_npm_script_shell_flag(tok) {
                i += if i + 1 < args.len() { 2 } else { 1 };
                continue;
            }
            if matches!(
                tok,
                "-w" | "--workspace"
                    | "--prefix"
                    | "--registry"
                    | "--cache"
                    | "--userconfig"
                    | "--globalconfig"
                    | "--loglevel"
                    | "--script-shell"
                    | "--call"
                    | "-c"
                    | "--package"
                    | "--node-options"
                    | "--omit"
                    | "--include"
                    | "--audit-level"
                    | "--fetch-retries"
                    | "--fetch-retry-mintimeout"
                    | "--fetch-retry-maxtimeout"
                    | "--fetch-timeout"
                    | "--maxsockets"
                    | "--tag"
                    | "--otp"
                    | "--scope"
                    | "--cpu"
                    | "--os"
                    | "--libc"
                    | "--location"
                    | "--install-strategy"
            ) {
                i += if i + 1 < args.len() { 2 } else { 1 };
                continue;
            }
            if is_known_npm_boolean_flag(tok) {
                if args
                    .get(i + 1)
                    .is_some_and(|n| n == "true" || n == "false")
                {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            saw_unknown_bare_flag = true;
            i += 1;
            continue;
        }
        sub_idx = Some(i);
        break;
    }
    (sub_idx, saw_unknown_bare_flag, saw_unknown_eq_flag)
}

/// Round-58 Spec P1-5/P1-6, Round-59 Spec P1-4/P1-5, Round-60 Spec P2-4, & Round-61 Spec P1-3:
/// Inspect package-manager Playwright E2E script invocations (`npm --fetch-retries 3 run test:e2e
/// -- --project=firefox`, `npm run -- test:e2e --project=firefox`, `pnpm test:e2e -- ...`,
/// `yarn test:e2e --project=firefox`, `bun run test:e2e`, etc.) inspecting ONLY the resolved
/// script-name operand so `npm run lint -- e2e` NEVER falsely infers Playwright!
fn inspect_pm_playwright_script_args(
    pm: &str,
    args: &[String],
    args_raw: &[String],
    out: &mut ShellInspectionSignals,
) {
    let sidx = if pm == "npm" {
        let (first_idx_opt, saw_unknown_bare, _) = resolve_npm_subcommand_idx(args);
        if saw_unknown_bare {
            out.has_opaque_command = true;
            return;
        }
        let Some(first_idx) = first_idx_opt else {
            return;
        };
        let first_tok = args[first_idx].as_str();
        if !matches!(
            first_tok,
            "run" | "run-script" | "run-s" | "runscript" | "rum" | "urn"
        ) {
            return;
        }
        let after_run = first_idx + 1;
        if after_run >= args.len() {
            return;
        }
        let (script_rel_opt, run_unknown_bare, _) = resolve_npm_subcommand_idx(&args[after_run..]);
        if run_unknown_bare {
            out.has_opaque_command = true;
            return;
        }
        let Some(script_rel) = script_rel_opt else {
            return;
        };
        after_run + script_rel
    } else {
        let pm_val_flags: &[&str] = match pm {
            "pnpm" => PNPM_GLOBAL_VAL_FLAGS,
            "yarn" => YARN_GLOBAL_VAL_FLAGS,
            "bun" => &["--cwd", "--filter", "-c", "--config"],
            _ => &[],
        };
        let first_idx = skip_leading_cli_flags_idx(args_raw, pm_val_flags);
        let Some(first_tok) = args.get(first_idx).map(String::as_str) else {
            return;
        };
        if matches!(
            first_tok,
            "run" | "run-script" | "run-s" | "runscript" | "rum" | "urn"
        ) {
            let after_run = first_idx + 1;
            if after_run >= args_raw.len() {
                return;
            }
            after_run + skip_leading_cli_flags_idx(&args_raw[after_run..], pm_val_flags)
        } else if matches!(pm, "pnpm" | "yarn" | "bun") {
            first_idx
        } else {
            return;
        }
    };
    let Some(script_name) = args.get(sidx).map(String::as_str) else {
        return;
    };
    if !(script_name.contains("test:e2e") || script_name.contains("test-e2e") || script_name == "e2e")
    {
        return;
    }
    // Round-62 Spec P1-5: Support pm flags placed AFTER `<script>` and BEFORE `--` (e.g.
    // `npm run test:e2e --silent -- --project=firefox`): when `--` appears anywhere after
    // `<script>`, inspect all tokens after that `--` (stripping any redundant `--` separators);
    // otherwise inspect all tokens after `<script>` directly!
    let tail_low = &args[sidx + 1..];
    let tail_raw = &args_raw[sidx + 1..];
    let fwd_slice_start = match tail_low.iter().position(|a| a == "--") {
        Some(rel_dd) => rel_dd + 1,
        None => 0,
    };
    let mut fwd_low: Vec<String> = Vec::new();
    let mut fwd_raw: Vec<String> = Vec::new();
    for idx in fwd_slice_start..tail_low.len() {
        if tail_low[idx] == "--" {
            continue;
        }
        fwd_low.push(tail_low[idx].clone());
        fwd_raw.push(tail_raw[idx].clone());
    }
    if fwd_low.is_empty() {
        out.playwright_runs_without_explicit_browser_selection = true;
        if out.playwright_browsers_installed.is_empty() {
            out.inferred_capabilities
                .insert("playwright-browsers-unproven".to_string());
        }
    } else {
        inspect_node_tool_hook_flags("playwright", &fwd_low, &fwd_raw, out);
        inspect_playwright_test_browser_and_project_flags(&fwd_low, out);
    }
}

/// Round-53 Standards P1-2, Round-54 P1-3/P1-4, & Round-55 P1-1/P2-1/P2-2/P2-3: Fail-closed
/// per-tool option inspector for direct Node-backed verification/test tools (`mocha`, `jest`,
/// `vitest`, `eslint`, `prettier`, `tsc`, `ava`, `tsx`, `ts-node`, `playwright`, `cypress`,
/// `storybook`, `vite`, `webpack`, `esbuild`, `rollup`):
/// - Normalizes camelCase/kebab-case/snake_case (`--global-setup` == `--globalSetup`,
///   `--node-option` == `--nodeOption`) and strips all leading `-`.
/// - Uses per-tool option arity & semantics (`mocha` `-p`/`-c` are boolean; `tsc` `-p`/`--project`
///   is value-taking; `eslint` `-c`/`--config` & `-f`/`--format` are hook flags; `jest`/`vitest`
///   `-c`/`--config` are hook flags; `prettier` `-c`/`--check` is boolean; `playwright`
///   `--reporter` splits comma-separated entries; `tsx`/`ts-node` inspect positional scripts!).
/// - Marks ANY unknown flag outside the tool's explicit non-loading allowlist as
///   `has_opaque_command = true` and scans its value for deploy scripts!
fn inspect_node_tool_hook_flags(
    exe_base: &str,
    args: &[String],
    args_raw: &[String],
    out: &mut ShellInspectionSignals,
) {
    let norm_flag_name = |raw_flag: &str| -> String {
        raw_flag
            .trim_start_matches('-')
            .chars()
            .filter(|&c| c != '-' && c != '_')
            .map(|c| c.to_ascii_lowercase())
            .collect()
    };
    let is_tool_hook_flag = |tool: &str, norm: &str| -> bool {
        match tool {
            "mocha" => matches!(
                norm,
                "r" | "require"
                    | "import"
                    | "loader"
                    | "experimentalloader"
                    | "config"
                    | "reporter"
                    | "reporters"
                    | "reporteroption"
                    | "file"
                    | "preload"
                    | "plugin"
                    | "ui"
                    | "u"
            ),
            "playwright" => matches!(
                norm,
                "c" | "config"
                    | "reporter"
                    | "reporters"
                    | "globalsetup"
                    | "globalteardown"
                    | "r"
                    | "require"
                    | "import"
                    | "loader"
                    | "preload"
                    | "plugin"
            ),
            "eslint" => matches!(
                norm,
                "c" | "config"
                    | "f"
                    | "format"
                    | "plugin"
                    | "rulesdir"
                    | "parser"
                    | "resolvepluginsrelativeto"
                    | "r"
                    | "require"
            ),
            "jest" | "vitest" => matches!(
                norm,
                "c" | "config"
                    | "r"
                    | "require"
                    | "import"
                    | "loader"
                    | "experimentalloader"
                    | "reporter"
                    | "reporters"
                    | "setupfiles"
                    | "setupfilesafterenv"
                    | "globalsetup"
                    | "globalteardown"
                    | "runner"
                    | "testenvironment"
                    | "transform"
                    | "resolver"
                    | "snapshotserializer"
                    | "snapshotserializers"
                    | "preset"
                    | "preload"
                    | "plugin"
                    | "environment"
                    | "sequencer"
                    | "project"
                    | "projects"
            ),
            "prettier" => matches!(norm, "config" | "plugin" | "plugins" | "parser" | "r" | "require"),
            "tsc" => matches!(norm, "plugins"),
            _ => matches!(
                norm,
                "r" | "require"
                    | "import"
                    | "loader"
                    | "experimentalloader"
                    | "config"
                    | "c"
                    | "plugin"
                    | "plugins"
                    | "reporter"
                    | "reporters"
                    | "f"
                    | "format"
                    | "setupfiles"
                    | "setupfilesafterenv"
                    | "globalsetup"
                    | "globalteardown"
                    | "runner"
                    | "testenvironment"
                    | "transform"
                    | "file"
                    | "preload"
            ),
        }
    };
    let is_tool_safe_bool_flag = |tool: &str, norm: &str| -> bool {
        let common = matches!(
            norm,
            "help" | "h" | "version" | "v" | "quiet" | "q" | "silent" | "verbose" | "color"
                | "nocolor" | "colors" | "nocolors" | "bail" | "watch" | "nowatch"
        );
        if common {
            return true;
        }
        match tool {
            "mocha" => matches!(
                norm,
                "p" | "parallel"
                    | "c"
                    | "b"
                    | "sort"
                    | "checkleaks"
                    | "exit"
                    | "forbidonly"
                    | "forbidpending"
                    | "fulltrace"
                    | "inlinediffs"
                    | "invert"
                    | "i"
                    | "recursive"
                    | "dryrun"
                    | "allowuncaught"
                    | "asynconly"
                    | "diff"
                    | "failzero"
                    | "noconfig"
                    | "nopackage"
                    | "w"
            ),
            "playwright" => matches!(
                norm,
                "headed"
                    | "headless"
                    | "list"
                    | "updatesnapshots"
                    | "u"
                    | "passwithnotests"
                    | "forbidonly"
                    | "fullyparallel"
                    | "ignorehttpserrors"
                    | "failonflakytests"
                    | "lastfailed"
                    | "onlychanged"
                    | "debug"
                    | "ui"
                    | "x"
                    | "withdeps"
            ),
            "tsc" => matches!(
                norm,
                "noemit"
                    | "strict"
                    | "pretty"
                    | "incremental"
                    | "composite"
                    | "build"
                    | "b"
                    | "force"
                    | "clean"
                    | "all"
                    | "skiplibcheck"
                    | "declaration"
                    | "sourcemap"
                    | "isolatedmodules"
                    | "w"
            ),
            "eslint" => matches!(
                norm,
                "fix"
                    | "fixdryrun"
                    | "cache"
                    | "nowarnignored"
                    | "noeslintrc"
                    | "noignore"
                    | "noinlineconfig"
                    | "reportunuseddisabledirectives"
            ),
            "jest" | "vitest" => matches!(
                norm,
                "ci" | "runinband"
                    | "i"
                    | "b"
                    | "passwithnotests"
                    | "coverage"
                    | "watchall"
                    | "updatesnapshots"
                    | "u"
                    | "detectopenhandles"
                    | "forceexit"
                    | "clearcache"
                    | "nocache"
                    | "run"
                    | "typecheck"
                    | "globals"
            ),
            "prettier" => matches!(
                norm,
                "check"
                    | "c"
                    | "write"
                    | "w"
                    | "listdifferent"
                    | "l"
                    | "cache"
                    | "ignoreunknown"
                    | "u"
                    | "noconfig"
                    | "noeditorconfig"
                    | "withnodemodules"
            ),
            _ => matches!(norm, "ci" | "check" | "write" | "list"),
        }
    };
    // Round-56 Standards P1-1 & P1-5: Strictly single-value, non-boolean, non-variadic,
    // non-module-loading flags ONLY! Single-char short flags are matched with EXACT case against
    // `raw_flag_part` so uppercase boolean flags (`-S`, `-G`, `-C`) can NEVER be mistaken for
    // value-taking lowercase flags!
    let is_tool_safe_val_flag = |tool: &str, raw_flag_part: &str, norm: &str| -> bool {
        let is_long = raw_flag_part.starts_with("--");
        match tool {
            "mocha" => {
                (is_long && matches!(norm, "grep" | "fgrep" | "timeout" | "slow" | "retries" | "jobs"))
                    || matches!(raw_flag_part, "-t" | "-j")
            }
            "playwright" => {
                (is_long
                    && matches!(
                        norm,
                        "project"
                            | "browser"
                            | "workers"
                            | "shard"
                            | "retries"
                            | "timeout"
                            | "grep"
                            | "grepinvert"
                            | "output"
                            | "maxfailures"
                            | "repeateach"
                    ))
                    || matches!(raw_flag_part, "-j" | "-g")
            }
            "tsc" => {
                (is_long
                    && matches!(
                        norm,
                        "project"
                            | "outdir"
                            | "outfile"
                            | "target"
                            | "module"
                            | "moduleresolution"
                            | "lib"
                            | "types"
                            | "jsx"
                            | "rootdir"
                            | "baseurl"
                            | "tsbuildinfofile"
                    ))
                    || raw_flag_part == "-p"
            }
            "eslint" => {
                (is_long
                    && matches!(
                        norm,
                        "ext"
                            | "maxwarnings"
                            | "cachelocation"
                            | "cachestrategy"
                            | "ignorepath"
                            | "ignorepattern"
                            | "outputfile"
                    ))
                    || raw_flag_part == "-o"
            }
            "jest" | "vitest" => {
                (is_long
                    && matches!(
                        norm,
                        "testnamepattern"
                            | "maxworkers"
                            | "workers"
                            | "shard"
                            | "testtimeout"
                            | "timeout"
                            | "outputfile"
                    ))
                    || raw_flag_part == "-t"
            }
            "prettier" => {
                is_long
                    && matches!(
                        norm,
                        "loglevel"
                            | "ignorepath"
                            | "cachelocation"
                            | "cachestrategy"
                            | "tabwidth"
                            | "printwidth"
                            | "filepath"
                    )
            }
            _ => false,
        }
    };
    let is_variadic_hook_flag = |tool: &str, norm: &str| -> bool {
        matches!(tool, "jest" | "vitest")
            && matches!(
                norm,
                "projects" | "reporters" | "setupfiles" | "setupfilesafterenv" | "snapshotserializers"
            )
    };
    let check_hook_val = |val: &str, out: &mut ShellInspectionSignals| {
        out.has_opaque_command = true;
        if val.is_empty()
            || val.contains('$')
            || val.contains('`')
            || script_path_indicates_release_or_deploy(val)
        {
            out.is_release_or_deploy = true;
        }
    };
    // Round-55 Standards P2-2: Playwright (and multi-reporter tools) accept comma-separated reporter
    // lists (`--reporter=./scripts/deploy.ts,./ci/report.ts`); inspect EVERY entry individually!
    let check_hook_flag_val = |norm: &str, val: &str, out: &mut ShellInspectionSignals| {
        if matches!(norm, "reporter" | "reporters") && val.contains(',') {
            for part in val.split(',') {
                check_hook_val(part.trim(), out);
            }
        } else {
            check_hook_val(val, out);
        }
    };
    let inspect_mocha_node_option = |val: &str, out: &mut ShellInspectionSignals| {
        out.has_opaque_command = true;
        if val.is_empty() || val.contains('$') || val.contains('`') {
            out.is_release_or_deploy = true;
            return;
        }
        // Mocha `--node-option=require=./scripts/deploy.cjs` strips leading `--` from Node options!
        let normalized_opt = if val.starts_with('-') {
            val.to_string()
        } else {
            format!("--{val}")
        };
        inspect_raw_node_options_str(&normalized_opt, out);
        if let Some((_, rhs)) = val.split_once('=')
            && script_path_indicates_release_or_deploy(rhs)
        {
            out.is_release_or_deploy = true;
        }
    };
    let looks_like_script_file = |s: &str| {
        let lower = s.to_ascii_lowercase();
        lower.contains('/')
            || [
                ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx",
            ]
            .iter()
            .any(|ext| lower.ends_with(ext))
    };
    let is_direct_script_runner = matches!(exe_base, "tsx" | "ts-node");
    let mut i = 0usize;
    while i < args.len() {
        let tok_low = args[i].as_str();
        let tok_raw = args_raw[i].as_str();
        if tok_low == "--" {
            if is_direct_script_runner {
                if let Some(script) = args_raw.get(i + 1)
                    && script_path_indicates_release_or_deploy(script)
                {
                    out.has_opaque_command = true;
                    out.is_release_or_deploy = true;
                }
            } else if matches!(exe_base, "mocha" | "jest" | "vitest" | "ava" | "playwright") {
                for f in &args_raw[i + 1..] {
                    if looks_like_script_file(f) && script_path_indicates_release_or_deploy(f) {
                        out.has_opaque_command = true;
                        out.is_release_or_deploy = true;
                    }
                }
            }
            break;
        }
        if tok_low.starts_with('-') {
            let (raw_flag_part, eq_val) = match tok_raw.split_once('=') {
                Some((f, v)) => (f, Some(v)),
                None => (tok_raw, None),
            };
            let norm = norm_flag_name(raw_flag_part);
            if is_direct_script_runner && matches!(norm.as_str(), "e" | "eval" | "p" | "print") {
                out.has_opaque_command = true;
                out.is_release_or_deploy = true;
                break;
            }
            if norm == "nodeoption" || norm == "nodeoptions" {
                if let Some(v) = eq_val {
                    inspect_mocha_node_option(v, out);
                    i += 1;
                    continue;
                }
                if let Some(v) = args_raw.get(i + 1) {
                    inspect_mocha_node_option(v, out);
                    i += 2;
                    continue;
                }
                inspect_mocha_node_option("", out);
                break;
            }
            if is_tool_hook_flag(exe_base, &norm) {
                if let Some(v) = eq_val {
                    check_hook_flag_val(&norm, v, out);
                    i += 1;
                    continue;
                }
                if is_variadic_hook_flag(exe_base, &norm) {
                    let mut consumed = 0usize;
                    let mut j = i + 1;
                    while j < args_raw.len() && !args_raw[j].starts_with('-') {
                        check_hook_flag_val(&norm, &args_raw[j], out);
                        consumed += 1;
                        j += 1;
                    }
                    if consumed == 0 {
                        check_hook_val("", out);
                    }
                    i = j;
                    continue;
                }
                if let Some(v) = args_raw.get(i + 1)
                    && !v.starts_with('-')
                {
                    check_hook_flag_val(&norm, v, out);
                    i += 2;
                    continue;
                }
                check_hook_val("", out);
                i += 1;
                continue;
            }
            if eq_val.is_none() && is_tool_safe_bool_flag(exe_base, &norm) {
                i += 1;
                continue;
            }
            if is_tool_safe_val_flag(exe_base, raw_flag_part, &norm) {
                if eq_val.is_some() {
                    i += 1;
                    continue;
                }
                // Never swallow a subsequent `-flag` as a value!
                if args_raw.get(i + 1).is_some_and(|n| !n.starts_with('-')) {
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            // Unknown flag on Node-backed tool -> fail closed (`has_opaque_command = true`) and
            // inspect any attached or adjacent non-flag value for deploy scripts!
            out.has_opaque_command = true;
            if let Some(v) = eq_val {
                if v.contains('$') || v.contains('`') || script_path_indicates_release_or_deploy(v) {
                    out.is_release_or_deploy = true;
                }
            } else if let Some(next_v) = args_raw.get(i + 1)
                && !next_v.starts_with('-')
                && script_path_indicates_release_or_deploy(next_v)
            {
                out.is_release_or_deploy = true;
            }
            i += 1;
            continue;
        }
        // Round-55 Spec P2-3: `tsx` / `ts-node` execute positional scripts directly (e.g.
        // `npx tsx ./scripts/deploy.ts`); inspect positional operands for deploy/release scripts!
        if (is_direct_script_runner
            || (matches!(exe_base, "mocha" | "jest" | "vitest" | "ava" | "playwright")
                && looks_like_script_file(tok_raw)))
            && script_path_indicates_release_or_deploy(tok_raw)
        {
            out.has_opaque_command = true;
            out.is_release_or_deploy = true;
        }
        i += 1;
    }
}

/// Round-50 Spec P1-4, Round-52 Spec P1-4, & Round-53 Spec P1-3: Inspect Bun CLI
/// preload/config/env-file hooks both before AND after subcommands (`bun test --preload ...`,
/// `bun --cwd web test ...`, `bun --conditions development ./scripts/deploy.ts`) and return the
/// resolved first positional token index for subcommand dispatch!
fn inspect_bun_cli_args(
    args: &[String],
    args_raw: &[String],
    is_bunx: bool,
    out: &mut ShellInspectionSignals,
) -> Option<usize> {
    let bun_preload_flags: &[&str] = &["-r", "--preload"];
    let bun_opaque_val_flags: &[&str] = &["-c", "--config", "--env-file"];
    let bun_test_safe_bool_flags: &[&str] = &[
        "--concurrent",
        "--only",
        "--todo",
        "--coverage",
        "--watch",
        "--dots",
        "--update-snapshots",
        "-u",
        "--smol",
        "--silent",
        "--bail",
        "--no-env-file",
        "--version",
        "-v",
        "--help",
        "-h",
    ];
    let bun_test_safe_val_flags: &[&str] = &[
        "--timeout",
        "--bail",
        "--rerun-each",
        "--reporter",
        "--reporter-outfile",
        "-t",
        "--test-name-pattern",
        "--cwd",
        "--max-concurrency",
        "--seed",
    ];
    let bun_global_val_flags: &[&str] = &[
        "--cwd",
        "-c",
        "--config",
        "-r",
        "--preload",
        "--env-file",
        "--conditions",
        "--tsconfig-override",
        "--define",
        "--loader",
        "--port",
        "--jsx-factory",
        "--jsx-fragment",
        "--jsx-import-source",
        "--jsx-runtime",
        "--main-fields",
        "--extension-order",
    ];
    // Round-51 Spec P1-5 & Round-52 Spec P1-4: Resolve the SINGLE first positional token AFTER
    // consuming all value-taking global options (`bun --cwd web test ./scripts/deploy.ts` ->
    // subcommand `test`; `bun --conditions development ./scripts/deploy.ts` -> direct script)!
    let first_pos_idx: Option<usize> = if is_bunx {
        None
    } else {
        let mut gi = 0usize;
        let mut resolved = None;
        while gi < args.len() {
            let t = args[gi].as_str();
            if t == "--" {
                if gi + 1 < args.len() {
                    resolved = Some(gi + 1);
                }
                break;
            }
            if t.starts_with('-') {
                if !t.contains('=') && bun_global_val_flags.contains(&t) {
                    gi += 2;
                } else {
                    gi += 1;
                }
                continue;
            }
            resolved = Some(gi);
            break;
        }
        resolved
    };
    let sub_is_test = first_pos_idx.is_some_and(|idx| args[idx] == "test");
    if let Some(pos_idx) = first_pos_idx {
        let sub_low = args[pos_idx].as_str();
        let sub_raw = args_raw[pos_idx].as_str();
        let is_known_bun_subcmd = matches!(
            sub_low,
            "test"
                | "run"
                | "x"
                | "exec"
                | "build"
                | "install"
                | "i"
                | "add"
                | "remove"
                | "rm"
                | "update"
                | "ci"
                | "pm"
                | "link"
                | "unlink"
                | "init"
                | "create"
                | "upgrade"
                | "repl"
                | "completions"
                | "discord"
                | "help"
                | "outdated"
                | "publish"
                | "patch"
                | "patch-commit"
                | "audit"
                | "why"
        );
        if !is_known_bun_subcmd {
            out.has_opaque_command = true;
            if script_path_indicates_release_or_deploy(sub_raw) {
                out.is_release_or_deploy = true;
            }
        }
    }
    let mut bi = 0usize;
    let mut saw_sub = is_bunx;
    while bi < args_raw.len() {
        let tok_raw = args_raw[bi].as_str();
        let tok = args[bi].as_str();
        if tok == "--" {
            if sub_is_test {
                for f in &args_raw[bi + 1..] {
                    if script_path_indicates_release_or_deploy(f) {
                        out.has_opaque_command = true;
                        out.is_release_or_deploy = true;
                    }
                }
            }
            break;
        }
        if bun_preload_flags.contains(&tok) {
            out.has_opaque_command = true;
            if let Some(target) = args_raw.get(bi + 1) {
                if target.is_empty()
                    || target.contains('$')
                    || target.contains('`')
                    || script_path_indicates_release_or_deploy(target)
                {
                    out.is_release_or_deploy = true;
                }
                bi += 2;
                continue;
            }
            out.is_release_or_deploy = true;
            break;
        }
        if let Some((flag_name, flag_val)) = tok_raw.split_once('=')
            && bun_preload_flags.contains(&flag_name.to_ascii_lowercase().as_str())
        {
            out.has_opaque_command = true;
            if flag_val.is_empty()
                || flag_val.contains('$')
                || flag_val.contains('`')
                || script_path_indicates_release_or_deploy(flag_val)
            {
                out.is_release_or_deploy = true;
            }
            bi += 1;
            continue;
        }
        if bun_opaque_val_flags.contains(&tok) {
            out.has_opaque_command = true;
            bi += if bi + 1 < args_raw.len() { 2 } else { 1 };
            continue;
        }
        if let Some((flag_name, _)) = tok.split_once('=')
            && bun_opaque_val_flags.contains(&flag_name)
        {
            out.has_opaque_command = true;
            bi += 1;
            continue;
        }
        if !saw_sub && tok.starts_with('-') {
            if !tok.contains('=') && bun_global_val_flags.contains(&tok) {
                bi += if bi + 1 < args_raw.len() { 2 } else { 1 };
                continue;
            }
            if tok != "--smol" && tok != "--silent" && tok != "--no-env-file" {
                let fname = tok.split_once('=').map(|(f, _)| f).unwrap_or(tok);
                if !bun_global_val_flags.contains(&fname) {
                    out.has_opaque_command = true;
                }
            }
            bi += 1;
            continue;
        }
        if sub_is_test && tok.starts_with('-') {
            if bun_test_safe_bool_flags.contains(&tok) {
                bi += 1;
                continue;
            }
            if bun_test_safe_val_flags.contains(&tok) {
                bi += if bi + 1 < args_raw.len() { 2 } else { 1 };
                continue;
            }
            if let Some((flag_name, _)) = tok.split_once('=')
                && (bun_test_safe_val_flags.contains(&flag_name)
                    || bun_test_safe_bool_flags.contains(&flag_name))
            {
                bi += 1;
                continue;
            }
            out.has_opaque_command = true;
            bi += 1;
            continue;
        }
        if !tok.starts_with('-') {
            if !saw_sub {
                saw_sub = true;
                bi += 1;
                continue;
            }
            if sub_is_test && script_path_indicates_release_or_deploy(tok_raw) {
                out.has_opaque_command = true;
                out.is_release_or_deploy = true;
            }
        }
        bi += 1;
    }
    first_pos_idx
}

/// Round-52 Standards P1-1 & Round-53 Standards P2-1: npm's `nopt` strips ALL leading `'-'` on
/// long options (`-node-options`, `--script-shell`, `---script-shell`, `-scr`)!
fn npm_long_opt_name(flag_lower: &str) -> Option<&str> {
    if !flag_lower.starts_with('-') {
        return None;
    }
    let name = flag_lower.trim_start_matches('-');
    (name.len() >= 2).then_some(name)
}

fn is_npm_node_options_flag(flag_lower: &str) -> bool {
    npm_long_opt_name(flag_lower)
        .is_some_and(|n| n.len() >= 3 && "node-options".starts_with(n))
}

fn is_npm_node_arg_flag(flag_lower: &str) -> bool {
    npm_long_opt_name(flag_lower).is_some_and(|n| n.len() >= 6 && "node-arg".starts_with(n))
}

fn is_npm_script_shell_flag(flag_lower: &str) -> bool {
    // Round-54 P1-2: Recognize BOTH `--script-shell` (`--scr`..=`--script-shell`) AND `npx`'s
    // `--shell` (`--sh`..=`--shell`, including single/multi-dash `-shell`, `---shell`)!
    npm_long_opt_name(flag_lower).is_some_and(|n| {
        (n.len() >= 3 && "script-shell".starts_with(n)) || (n.len() >= 2 && "shell".starts_with(n))
    })
}

fn is_npm_call_flag(flag_lower: &str) -> bool {
    // Round-54 P1-1: Recognize `-c`, `--c`, `---c`, and `--cal`..=`--call` / `-call` / `---call`!
    (flag_lower.starts_with('-') && flag_lower.trim_start_matches('-') == "c")
        || npm_long_opt_name(flag_lower).is_some_and(|n| n.len() >= 3 && "call".starts_with(n))
}

fn inspect_npm_script_shell_val(shell_val: &str, out: &mut ShellInspectionSignals) {
    out.has_opaque_command = true;
    let sbase = shell_val
        .rsplit('/')
        .next()
        .unwrap_or(shell_val)
        .to_ascii_lowercase();
    if shell_val.is_empty()
        || shell_val.contains('$')
        || shell_val.contains('`')
        || script_path_indicates_release_or_deploy(shell_val)
        || !matches!(sbase.as_str(), "sh" | "bash" | "dash" | "zsh")
    {
        out.is_release_or_deploy = true;
    }
}

fn inspect_inherited_npm_config_env<F>(
    inherited_env: &ShellInspectionEnv,
    evaluate_npm_config_call: bool,
    depth: usize,
    out: &mut ShellInspectionSignals,
    provider_release_hook: &mut F,
) where
    F: FnMut(&str, &[String], &[String], bool) -> bool,
{
    for (raw_key, val) in &inherited_env.raw_npm_config {
        if val.trim().is_empty() {
            continue;
        }
        let Some(norm_key) = parse_npm_config_env_key(raw_key) else {
            continue;
        };
        if norm_key == "node_options" {
            inspect_raw_node_options_str(val, out);
        } else if norm_key == "script_shell" {
            inspect_npm_script_shell_val(val, out);
        } else if norm_key == "call" {
            out.has_opaque_command = true;
            // Round-51 Spec P2-1 & Round-52 Spec P2-2: Evaluate `NPM_CONFIG_CALL` ONLY for
            // `npm exec`/`npm x`/`npx`, stripping `call` entries from `next_env` so
            // `NPM_CONFIG_CALL='npm test' npm exec` NEVER recurses infinitely!
            if evaluate_npm_config_call {
                let mut next_env = inherited_env.clone();
                next_env
                    .raw_npm_config
                    .retain(|k, _| parse_npm_config_env_key(k).as_deref() != Some("call"));
                inspect_shell_script_recursive(
                    val,
                    false,
                    &next_env,
                    depth + 1,
                    out,
                    provider_release_hook,
                );
            }
        } else if !is_benign_npm_config_env_suffix(&norm_key) {
            out.has_opaque_command = true;
        }
    }
}

/// Round-55 Standards P1-2: Inspect inherited Rust/Cargo wrapper, compiler, runner, and linker
/// hook environment variables (`RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`,
/// `CARGO_BUILD_RUSTC_WRAPPER`, `CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER`, `RUSTC`,
/// `CARGO_BUILD_RUSTC`, `CARGO_TARGET_*_RUNNER`, `CARGO_TARGET_*_LINKER`).
fn inspect_inherited_rust_exec_hooks<F>(
    inherited_env: &ShellInspectionEnv,
    depth: usize,
    out: &mut ShellInspectionSignals,
    provider_release_hook: &mut F,
) where
    F: FnMut(&str, &[String], &[String], bool) -> bool,
{
    if inherited_env.rust_exec_hooks.is_empty() {
        return;
    }
    let mut next_env = inherited_env.clone();
    next_env.rust_exec_hooks.clear();
    for val in inherited_env.rust_exec_hooks.values() {
        if val.trim().is_empty() {
            continue;
        }
        out.has_opaque_command = true;
        if val.contains('$')
            || val.contains('`')
            || script_path_indicates_release_or_deploy(val)
        {
            out.is_release_or_deploy = true;
        }
        if let Ok(toks) = tokenize_shell_words_with_mode(val, false)
            && !toks.is_empty()
        {
            let raw_toks: Vec<String> = toks.into_iter().map(|t| t.text).collect();
            if script_path_indicates_release_or_deploy(&raw_toks[0]) {
                out.is_release_or_deploy = true;
            }
            inspect_wrapped_inner_tokens(
                &raw_toks,
                &next_env,
                depth,
                out,
                provider_release_hook,
            );
        }
    }
}

/// Round-57 Standards P1-1: Inspect inherited `MOCHA_OPTIONS` environment variable by tokenizing
/// and routing through `inspect_node_tool_hook_flags("mocha", ...)` (failing closed on unclosed
/// quotes!).
fn inspect_mocha_options_env(raw_opts: &str, out: &mut ShellInspectionSignals) {
    if raw_opts.trim().is_empty() {
        return;
    }
    match split_python_shlex(raw_opts) {
        Some(args_raw) => {
            let args_low: Vec<String> = args_raw.iter().map(|s| s.to_ascii_lowercase()).collect();
            inspect_node_tool_hook_flags("mocha", &args_low, &args_raw, out);
        }
        None => {
            out.has_opaque_command = true;
            out.is_release_or_deploy = true;
        }
    }
}

/// Round-57 Standards P1-2: Inspect rustc/rustdoc codegen flags (`-C linker=<val>`, `-Clinker=<val>`,
/// `--codegen linker=<val>`, `--codegen=linker=<val>`) from CLI args, `RUSTFLAGS`/`RUSTDOCFLAGS`,
/// `CARGO_ENCODED_RUSTFLAGS`/`CARGO_ENCODED_RUSTDOCFLAGS`, `CARGO_TARGET_*_RUSTFLAGS`, or
/// `cargo --config` `rustflags` overrides!
fn inspect_rustc_codegen_flags<F>(
    tokens: &[String],
    inherited_env: &ShellInspectionEnv,
    depth: usize,
    out: &mut ShellInspectionSignals,
    provider_release_hook: &mut F,
) where
    F: FnMut(&str, &[String], &[String], bool) -> bool,
{
    let mut next_env = inherited_env.clone();
    next_env.rust_exec_hooks.clear();
    next_env.rust_flags_env.clear();

    let mut inspect_codegen_spec = |spec: &str, out: &mut ShellInspectionSignals| {
        if let Some(raw_linker) = spec.strip_prefix("linker=") {
            out.has_opaque_command = true;
            let unquoted = raw_linker
                .trim()
                .trim_matches(|c| c == '"' || c == '\'')
                .trim();
            if unquoted.is_empty()
                || raw_linker.contains('$')
                || raw_linker.contains('`')
                || script_path_indicates_release_or_deploy(unquoted)
            {
                out.is_release_or_deploy = true;
            }
            if !unquoted.is_empty()
                && let Ok(toks) = tokenize_shell_words_with_mode(unquoted, false)
                && !toks.is_empty()
            {
                let raw_toks: Vec<String> = toks.into_iter().map(|t| t.text).collect();
                if script_path_indicates_release_or_deploy(&raw_toks[0]) {
                    out.is_release_or_deploy = true;
                }
                inspect_wrapped_inner_tokens(
                    &raw_toks,
                    &next_env,
                    depth,
                    out,
                    provider_release_hook,
                );
            }
        }
    };

    // Round-59 Standards P2-1 & Round-60 Standards P2-1: Scan EVERY token for Rust compiler
    // response files (`@<file>`) BEFORE consuming `-C`/`--codegen` option values so
    // `rustc -C @ci.flags src/main.rs` is ALWAYS caught as opaque!
    for tok in tokens {
        if tok.starts_with('@') && tok.len() > 1 {
            out.has_opaque_command = true;
            if script_path_indicates_release_or_deploy(&tok[1..]) {
                out.is_release_or_deploy = true;
            }
        }
    }

    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        if matches!(tok, "-C" | "--codegen") {
            if let Some(spec) = tokens.get(i + 1) {
                inspect_codegen_spec(spec, out);
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if let Some(spec) = tok
            .strip_prefix("--codegen=")
            .or_else(|| tok.strip_prefix("-C").filter(|s| !s.is_empty()))
        {
            inspect_codegen_spec(spec, out);
        }
        i += 1;
    }
}

fn inspect_inherited_rust_flags_env<F>(
    inherited_env: &ShellInspectionEnv,
    depth: usize,
    out: &mut ShellInspectionSignals,
    provider_release_hook: &mut F,
) where
    F: FnMut(&str, &[String], &[String], bool) -> bool,
{
    if inherited_env.rust_flags_env.is_empty() {
        return;
    }
    for (k, v) in &inherited_env.rust_flags_env {
        if v.is_empty() {
            continue;
        }
        let toks: Vec<String> =
            if matches!(k.as_str(), "CARGO_ENCODED_RUSTFLAGS" | "CARGO_ENCODED_RUSTDOCFLAGS") {
                v.split('\x1f').map(String::from).collect()
            } else if let Some(inner) = v
                .trim()
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
            {
                inner
                    .split(',')
                    .map(|p| p.trim().trim_matches(|c| c == '"' || c == '\'').trim())
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect()
            } else {
                v.split_ascii_whitespace().map(String::from).collect()
            };
        inspect_rustc_codegen_flags(&toks, inherited_env, depth, out, provider_release_hook);
    }
}

/// Round-56 Standards P1-3 & Round-57 Standards P2-1/P1-2: Inspect `cargo --config <KEY=VAL | FILE>`
/// flags (both before and after the subcommand):
/// - ALWAYS marks `has_opaque_command = true` (even for unresolved config files like `ci.toml`).
/// - Inspects inline overrides touching executable/rustflags config keys (`rustc-wrapper`,
///   `rustc-workspace-wrapper`, `rustc`, `rustdoc`, `runner`, `linker`, `rustflags`, `rustdocflags`).
/// - Inspects `alias.<name>=<val>` for `is_release_or_deploy` ONLY when `<name>` matches the
///   invoked Cargo subcommand!
fn inspect_cargo_config_flags<F>(
    args_raw: &[String],
    invoked_subcommand: Option<&str>,
    inherited_env: &ShellInspectionEnv,
    depth: usize,
    out: &mut ShellInspectionSignals,
    provider_release_hook: &mut F,
) where
    F: FnMut(&str, &[String], &[String], bool) -> bool,
{
    let mut next_env = inherited_env.clone();
    next_env.rust_exec_hooks.clear();
    next_env.rust_flags_env.clear();

    let mut inspect_cfg = |val: &str, out: &mut ShellInspectionSignals| {
        out.has_opaque_command = true;
        if val.trim().is_empty() || val.contains('$') || val.contains('`') {
            out.is_release_or_deploy = true;
            return;
        }
        if let Some((lhs, rhs)) = val.split_once('=') {
            let lhs_low = lhs.trim().to_ascii_lowercase();
            let alias_name_opt = lhs_low.strip_prefix("alias.").map(|rest| {
                rest.trim()
                    .trim_matches(|c| c == '"' || c == '\'')
                    .replace('-', "_")
            });
            let is_rustflags_key = lhs_low == "rustflags"
                || lhs_low.ends_with(".rustflags")
                || lhs_low == "rustdocflags"
                || lhs_low.ends_with(".rustdocflags");
            let is_exec_key = alias_name_opt.is_some()
                || is_rustflags_key
                || lhs_low == "rustc-wrapper"
                || lhs_low.ends_with(".rustc-wrapper")
                || lhs_low == "rustc-workspace-wrapper"
                || lhs_low.ends_with(".rustc-workspace-wrapper")
                || lhs_low == "rustc"
                || lhs_low.ends_with(".rustc")
                || lhs_low == "rustdoc"
                || lhs_low.ends_with(".rustdoc")
                || lhs_low == "runner"
                || lhs_low.ends_with(".runner")
                || lhs_low == "linker"
                || lhs_low.ends_with(".linker");
            if is_exec_key {
                let trimmed = rhs.trim();
                let mut parts: Vec<String> = Vec::new();
                if let Some(inner) = trimmed
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                {
                    for p in inner.split(',') {
                        let clean = p.trim().trim_matches(|c| c == '"' || c == '\'').trim();
                        if !clean.is_empty() {
                            parts.push(clean.to_string());
                        }
                    }
                } else {
                    let unquoted = trimmed.trim_matches(|c| c == '"' || c == '\'').trim();
                    if let Ok(toks) = tokenize_shell_words_with_mode(unquoted, false) {
                        parts.extend(toks.into_iter().map(|t| t.text));
                    } else if !unquoted.is_empty() {
                        parts.push(unquoted.to_string());
                    }
                }
                if let Some(alias_name) = alias_name_opt {
                    // Round-57 Standards P2-1: Only trigger release inspection when the defined
                    // alias actually matches the invoked Cargo subcommand!
                    let alias_invoked = invoked_subcommand
                        .is_some_and(|s| s.replace('-', "_").eq_ignore_ascii_case(&alias_name));
                    if alias_invoked {
                        if parts.is_empty() {
                            out.is_release_or_deploy = true;
                        } else {
                            let mut combined = Vec::with_capacity(1 + parts.len());
                            combined.push("cargo".to_string());
                            combined.extend(parts);
                            inspect_wrapped_inner_tokens(
                                &combined,
                                &next_env,
                                depth,
                                out,
                                provider_release_hook,
                            );
                        }
                    }
                } else if is_rustflags_key {
                    inspect_rustc_codegen_flags(
                        &parts,
                        &next_env,
                        depth,
                        out,
                        provider_release_hook,
                    );
                } else if parts.is_empty() {
                    out.is_release_or_deploy = true;
                } else {
                    if script_path_indicates_release_or_deploy(&parts[0]) {
                        out.is_release_or_deploy = true;
                    }
                    inspect_wrapped_inner_tokens(
                        &parts,
                        &next_env,
                        depth,
                        out,
                        provider_release_hook,
                    );
                }
            }
        } else if script_path_indicates_release_or_deploy(val) {
            out.is_release_or_deploy = true;
        }
    };

    let mut i = 0usize;
    while i < args_raw.len() {
        let tok = args_raw[i].as_str();
        if tok == "--" {
            break;
        }
        if tok == "--config" {
            if let Some(v) = args_raw.get(i + 1) {
                inspect_cfg(v, out);
                i += 2;
                continue;
            }
            inspect_cfg("", out);
            break;
        }
        if let Some(v) = tok.strip_prefix("--config=") {
            inspect_cfg(v, out);
            i += 1;
            continue;
        }
        i += 1;
    }
}

/// Round-57 Spec P1-4: Python `shlex.split(s, posix=True)` tokenizer (`' ' | '\t' | '\r' | '\n'`
/// whitespace, single quotes, double quotes with `\"`/`\\` escapes, unquoted `\` escaping,
/// `comments=False`, returning `None` on unclosed quote or trailing lone `\`).
fn split_python_shlex(s: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut has_token = false;
    let mut chars = s.chars();
    let mut in_single = false;
    let mut in_double = false;

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\' {
                let next = chars.next()?;
                if matches!(next, '"' | '\\') {
                    cur.push(next);
                } else {
                    cur.push('\\');
                    cur.push(next);
                }
            } else {
                cur.push(ch);
            }
            continue;
        }
        match ch {
            ' ' | '\t' | '\r' | '\n' => {
                if has_token {
                    out.push(std::mem::take(&mut cur));
                    has_token = false;
                }
            }
            '\'' => {
                in_single = true;
                has_token = true;
            }
            '"' => {
                in_double = true;
                has_token = true;
            }
            '\\' => {
                let next = chars.next()?;
                cur.push(next);
                has_token = true;
            }
            _ => {
                cur.push(ch);
                has_token = true;
            }
        }
    }
    if in_single || in_double {
        return None;
    }
    if has_token {
        out.push(cur);
    }
    Some(out)
}

/// Round-55 Standards P1-3 & Round-56 Standards P1-4: Inspect `pytest` plugin/config/ini flags
/// (`-p <plugin>`, `-o`/`--override-ini`, `-c`/`--config-file`, `--rootdir`), `PYTEST_ADDOPTS`,
/// and `PYTEST_PLUGINS`.
fn pytest_plugin_indicates_release_or_deploy(plugin: &str) -> bool {
    if plugin.is_empty() || plugin.contains('$') || plugin.contains('`') {
        return true;
    }
    if script_path_indicates_release_or_deploy(plugin)
        || is_deploy_or_release_script_name(plugin)
    {
        return true;
    }
    plugin
        .split(['.', '/', '-', '_', ':'])
        .filter(|s| !s.is_empty())
        .any(is_deploy_or_release_script_name)
}

fn inspect_pytest_plugins_env(raw_plugins: &str, out: &mut ShellInspectionSignals) {
    if raw_plugins.trim().is_empty() {
        return;
    }
    out.has_opaque_command = true;
    for part in raw_plugins
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
    {
        if pytest_plugin_indicates_release_or_deploy(part) {
            out.is_release_or_deploy = true;
        }
    }
}

fn inspect_pytest_addopts(raw_addopts: &str, out: &mut ShellInspectionSignals) {
    if raw_addopts.trim().is_empty() {
        return;
    }
    // Round-57 Spec P1-4: Use exact Python `shlex.split(posix=True)` semantics (treating `\r` as
    // whitespace and failing closed on unclosed quotes)!
    match split_python_shlex(raw_addopts) {
        Some(args_raw) => {
            inspect_pytest_cli_args(&args_raw, out);
        }
        None => {
            out.has_opaque_command = true;
            out.is_release_or_deploy = true;
        }
    }
}

fn inspect_pytest_cli_args(args_raw: &[String], out: &mut ShellInspectionSignals) {
    let inspect_plugin_val = |val: &str, out: &mut ShellInspectionSignals| {
        if val.starts_with("no:")
            && val.len() > 3
            && !val.contains('$')
            && !val.contains('`')
        {
            return;
        }
        out.has_opaque_command = true;
        if pytest_plugin_indicates_release_or_deploy(val) {
            out.is_release_or_deploy = true;
        }
    };
    let inspect_ini_override = |val: &str, out: &mut ShellInspectionSignals| {
        out.has_opaque_command = true;
        if val.is_empty()
            || val.contains('$')
            || val.contains('`')
            || script_path_indicates_release_or_deploy(val)
        {
            out.is_release_or_deploy = true;
        }
        if let Some((k, rhs)) = val.split_once('=')
            && k.trim().eq_ignore_ascii_case("addopts")
        {
            inspect_pytest_addopts(rhs, out);
        }
    };
    let inspect_cfg_val = |val: &str, out: &mut ShellInspectionSignals| {
        out.has_opaque_command = true;
        if val.is_empty()
            || val.contains('$')
            || val.contains('`')
            || script_path_indicates_release_or_deploy(val)
        {
            out.is_release_or_deploy = true;
        }
    };

    let mut i = 0usize;
    while i < args_raw.len() {
        let tok = args_raw[i].as_str();
        if tok == "--" {
            break;
        }
        if tok == "-p" {
            if let Some(v) = args_raw.get(i + 1) {
                inspect_plugin_val(v, out);
                i += 2;
                continue;
            }
            inspect_plugin_val("", out);
            break;
        }
        if let Some(v) = tok.strip_prefix("-p=") {
            inspect_plugin_val(v, out);
            i += 1;
            continue;
        }
        if matches!(tok, "-o" | "--override-ini") {
            if let Some(v) = args_raw.get(i + 1) {
                inspect_ini_override(v, out);
                i += 2;
                continue;
            }
            inspect_ini_override("", out);
            break;
        }
        if let Some(v) = tok
            .strip_prefix("--override-ini=")
            .or_else(|| tok.strip_prefix("-o="))
        {
            inspect_ini_override(v, out);
            i += 1;
            continue;
        }
        if matches!(tok, "-c" | "--config-file" | "--rootdir" | "--confcutdir") {
            if let Some(v) = args_raw.get(i + 1) {
                inspect_cfg_val(v, out);
                i += 2;
                continue;
            }
            inspect_cfg_val("", out);
            break;
        }
        if let Some(v) = tok
            .strip_prefix("--config-file=")
            .or_else(|| tok.strip_prefix("--rootdir="))
            .or_else(|| tok.strip_prefix("--confcutdir="))
            .or_else(|| tok.strip_prefix("-c="))
        {
            inspect_cfg_val(v, out);
            i += 1;
            continue;
        }
        // Handle attached or clustered short flags (`-pscripts.deploy`, `-vp scripts.deploy`,
        // `-cdeploy.ini`, `-oaddopts=...`)!
        if tok.starts_with('-') && !tok.starts_with("--") && tok.len() > 2 {
            let cluster = &tok[1..];
            let mut consumed_next = false;
            for (byte_idx, ch) in cluster.char_indices() {
                let rest = &cluster[byte_idx + ch.len_utf8()..];
                match ch {
                    'p' => {
                        if !rest.is_empty() {
                            inspect_plugin_val(rest.strip_prefix('=').unwrap_or(rest), out);
                        } else if let Some(v) = args_raw.get(i + 1) {
                            inspect_plugin_val(v, out);
                            consumed_next = true;
                        } else {
                            inspect_plugin_val("", out);
                        }
                        break;
                    }
                    'o' => {
                        if !rest.is_empty() {
                            inspect_ini_override(rest.strip_prefix('=').unwrap_or(rest), out);
                        } else if let Some(v) = args_raw.get(i + 1) {
                            inspect_ini_override(v, out);
                            consumed_next = true;
                        } else {
                            inspect_ini_override("", out);
                        }
                        break;
                    }
                    'c' => {
                        if !rest.is_empty() {
                            inspect_cfg_val(rest.strip_prefix('=').unwrap_or(rest), out);
                        } else if let Some(v) = args_raw.get(i + 1) {
                            inspect_cfg_val(v, out);
                            consumed_next = true;
                        } else {
                            inspect_cfg_val("", out);
                        }
                        break;
                    }
                    _ => {}
                }
            }
            i += if consumed_next { 2 } else { 1 };
            continue;
        }
        i += 1;
    }
}

/// Round-55 Standards P1-4: Inspect ripgrep (`rg`) preprocessor hooks (`--pre <cmd>` /
/// `--pre=<cmd>`) and `RIPGREP_CONFIG_PATH`.
fn inspect_rg_cli_args<F>(
    args_raw: &[String],
    inherited_env: &ShellInspectionEnv,
    depth: usize,
    out: &mut ShellInspectionSignals,
    provider_release_hook: &mut F,
) where
    F: FnMut(&str, &[String], &[String], bool) -> bool,
{
    if let Some(ref cfg_path) = inherited_env.ripgrep_config_path
        && !cfg_path.trim().is_empty()
    {
        out.has_opaque_command = true;
        if cfg_path.contains('$')
            || cfg_path.contains('`')
            || script_path_indicates_release_or_deploy(cfg_path)
        {
            out.is_release_or_deploy = true;
        }
    }
    let mut next_env = inherited_env.clone();
    next_env.ripgrep_config_path = None;
    let mut inspect_pre_cmd = |cmd_val: &str, out: &mut ShellInspectionSignals| {
        out.has_opaque_command = true;
        if cmd_val.is_empty()
            || cmd_val.contains('$')
            || cmd_val.contains('`')
            || script_path_indicates_release_or_deploy(cmd_val)
        {
            out.is_release_or_deploy = true;
        }
        if let Ok(toks) = tokenize_shell_words_with_mode(cmd_val, false)
            && !toks.is_empty()
        {
            let raw_toks: Vec<String> = toks.into_iter().map(|t| t.text).collect();
            if script_path_indicates_release_or_deploy(&raw_toks[0]) {
                out.is_release_or_deploy = true;
            }
            inspect_wrapped_inner_tokens(
                &raw_toks,
                &next_env,
                depth,
                out,
                provider_release_hook,
            );
        }
    };

    let mut i = 0usize;
    while i < args_raw.len() {
        let tok = args_raw[i].as_str();
        if tok == "--" {
            break;
        }
        if tok == "--pre" {
            if let Some(v) = args_raw.get(i + 1) {
                inspect_pre_cmd(v, out);
                i += 2;
                continue;
            }
            inspect_pre_cmd("", out);
            break;
        }
        if let Some(v) = tok.strip_prefix("--pre=") {
            inspect_pre_cmd(v, out);
            i += 1;
            continue;
        }
        i += 1;
    }
}

/// Round-52 Standards P1-2 & Round-53 Standards P1-1: Exact Node.js `ParseNodeOptions` tokenizer —
/// splits ONLY on ASCII space `' '` (NOT `\t`!), recognizes ONLY `"` as a quote delimiter (single
/// quotes `'` are literal!), supports `\` escapes inside `"..."`, and returns `None` on unclosed
/// `"` or trailing `\` inside quotes.
fn split_node_options(raw: &str) -> Option<Vec<String>> {
    let mut args = Vec::new();
    let mut chars = raw.chars().peekable();
    loop {
        while chars.peek() == Some(&' ') {
            chars.next();
        }
        if chars.peek().is_none() {
            break;
        }
        let mut tok = String::new();
        let mut in_quotes = false;
        while let Some(ch) = chars.next() {
            if in_quotes {
                if ch == '"' {
                    in_quotes = false;
                } else if ch == '\\' {
                    let escaped = chars.next()?;
                    tok.push(escaped);
                } else {
                    tok.push(ch);
                }
            } else if ch == ' ' {
                break;
            } else if ch == '"' {
                in_quotes = true;
            } else {
                tok.push(ch);
            }
        }
        if in_quotes {
            return None;
        }
        args.push(tok);
    }
    Some(args)
}

fn is_go_space_byte(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

/// Round-52 Standards P1-3 & Round-53 Spec P1-4/P2-2: Exact 1-to-1 translation of Go stdlib
/// `cmd/internal/quoted.Split`:
/// - Whitespace is strictly ASCII `' ' | '\t' | '\n' | '\r'` (NEVER `\u{00A0}`!).
/// - Treats `'` or `"` as quoting ONLY at field start (mid-token quotes are literal, no escapes).
/// - Supports adjacent quoted/unquoted fields (`"'-count=1'-race"` -> `["-count=1", "-race"]`).
/// - Returns `None` ONLY on unterminated opening quote.
fn split_go_quoted(raw: &str) -> Option<Vec<String>> {
    let mut fields = Vec::new();
    let mut s = raw;
    while !s.is_empty() {
        s = s.trim_start_matches(|c: char| c.is_ascii() && is_go_space_byte(c as u8));
        if s.is_empty() {
            break;
        }
        let first = s.as_bytes()[0];
        if first == b'"' || first == b'\'' {
            let quote = first as char;
            let rest = &s[1..];
            let end_idx = rest.find(quote)?;
            fields.push(rest[..end_idx].to_string());
            s = &rest[end_idx + 1..];
            continue;
        }
        let end_idx = s
            .find(|c: char| c.is_ascii() && is_go_space_byte(c as u8))
            .unwrap_or(s.len());
        fields.push(s[..end_idx].to_string());
        s = &s[end_idx..];
    }
    Some(fields)
}

fn inspect_raw_node_options_str(raw_opts: &str, out: &mut ShellInspectionSignals) {
    if raw_opts.contains('$') || raw_opts.contains('`') {
        out.has_opaque_command = true;
        out.is_release_or_deploy = true;
        return;
    }
    match split_node_options(raw_opts) {
        Some(args) => {
            inspect_node_cli_args(&args, true, out);
        }
        None => {
            out.has_opaque_command = true;
            out.is_release_or_deploy = true;
        }
    }
}

fn inspect_inherited_node_options(
    inherited_env: &ShellInspectionEnv,
    out: &mut ShellInspectionSignals,
) {
    let Some(ref raw_opts) = inherited_env.node_options else {
        return;
    };
    inspect_raw_node_options_str(raw_opts, out);
}

fn inspect_goflags_exec_hooks<F>(
    raw_goflags: &str,
    inherited_env: &ShellInspectionEnv,
    depth: usize,
    out: &mut ShellInspectionSignals,
    provider_release_hook: &mut F,
) where
    F: FnMut(&str, &[String], &[String], bool) -> bool,
{
    if raw_goflags.contains('$') || raw_goflags.contains('`') {
        out.has_opaque_command = true;
        out.is_release_or_deploy = true;
        return;
    }
    let Some(args) = split_go_quoted(raw_goflags) else {
        out.has_opaque_command = true;
        out.is_release_or_deploy = true;
        return;
    };
    let mut gi = 0usize;
    while gi < args.len() {
        let tok = args[gi].as_str();
        if let Some(opt_val) = parse_go_exec_flag(tok) {
            out.has_opaque_command = true;
            match opt_val {
                Some(exec_val) => {
                    inspect_shell_script_recursive(
                        exec_val,
                        false,
                        inherited_env,
                        depth + 1,
                        out,
                        provider_release_hook,
                    );
                    gi += 1;
                    continue;
                }
                None => {
                    if let Some(exec_val) = args.get(gi + 1) {
                        inspect_shell_script_recursive(
                            exec_val,
                            false,
                            inherited_env,
                            depth + 1,
                            out,
                            provider_release_hook,
                        );
                        gi += 2;
                        continue;
                    }
                    out.is_release_or_deploy = true;
                }
            }
        }
        gi += 1;
    }
}

fn goflags_env_has_exec_hook(raw_goflags: &str) -> bool {
    if raw_goflags.contains('$') || raw_goflags.contains('`') {
        return true;
    }
    match split_go_quoted(raw_goflags) {
        Some(args) => args.iter().any(|t| parse_go_exec_flag(t).is_some()),
        None => true,
    }
}

/// Round-47 P1-2 & Round-54 P1-5: Shared normalized Go flag matcher for `-exec` / `--exec` /
/// `-toolexec` / `--toolexec` / `-vettool` / `--vettool` (Go's `flag` package accepts single and
/// double dashes interchangeably in both separated and `=` forms).
fn parse_go_exec_flag(tok: &str) -> Option<Option<&str>> {
    let stripped = tok.strip_prefix("--").or_else(|| tok.strip_prefix('-'))?;
    if let Some(val) = stripped
        .strip_prefix("exec=")
        .or_else(|| stripped.strip_prefix("toolexec="))
        .or_else(|| stripped.strip_prefix("vettool="))
    {
        return Some(Some(val));
    }
    if matches!(stripped, "exec" | "toolexec" | "vettool") {
        return Some(None);
    }
    None
}

/// Extract the executable/tool name leaf from a Go package/module specifier
/// (e.g. `github.com/goreleaser/goreleaser/v2@latest` -> `"goreleaser"`,
/// `./cmd/deploy` -> `"deploy"`).
fn extract_go_package_tool_leaf(pkg_raw: &str) -> String {
    let without_ver = pkg_raw.split('@').next().unwrap_or(pkg_raw);
    let trimmed = without_ver.trim_end_matches('/');
    let mut parts: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    while let Some(&last) = parts.last() {
        let is_major_ver = last.len() >= 2
            && (last.starts_with('v') || last.starts_with('V'))
            && last[1..].bytes().all(|b| b.is_ascii_digit());
        if is_major_ver && parts.len() > 1 {
            parts.pop();
        } else {
            break;
        }
    }
    parts
        .last()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default()
}

/// Round-44 Spec P1-2: Word-bounded, whitespace-insensitive check for AWK `system(...)` calls
/// (catching `system("...")`, `system  ("...")`, `system\t("...")`, `system\n("...")`).
fn awk_source_invokes_system(src_lower: &str) -> bool {
    let bytes = src_lower.as_bytes();
    let needle = b"system";
    let mut i = 0usize;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let prev_is_ident =
                i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if !prev_is_ident {
                let mut j = i + needle.len();
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'(' {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// Round-44 Spec P1-4: Inspect `git` global `-c` / `--config-env` entries, inline `alias.*`
/// expansions (`git -c alias.ship=push ship ...`, `git -c alias.x='!curl ...' x`), `git push`,
/// and unknown non-allowlisted Git subcommands for BOTH `is_release_or_deploy` AND
/// `has_opaque_command`!
fn inspect_git_release_and_opacity<F>(
    args_raw: &[String],
    inherited_env: &ShellInspectionEnv,
    depth: usize,
    out: &mut ShellInspectionSignals,
    provider_release_hook: &mut F,
) where
    F: FnMut(&str, &[String], &[String], bool) -> bool,
{
    if depth > 8 {
        out.is_release_or_deploy = true;
        out.has_opaque_command = true;
        return;
    }
    let mut j = 0usize;
    let mut aliases: BTreeMap<String, String> = BTreeMap::new();
    let mut inspect_config_entry = |spec: &str, out: &mut ShellInspectionSignals| {
        let (raw_key, raw_val) = match spec.split_once('=') {
            Some((k, v)) => (k.trim(), Some(v)),
            None => (spec.trim(), None),
        };
        let key_lower = raw_key.to_ascii_lowercase();
        if let Some(alias_name) = key_lower.strip_prefix("alias.") {
            out.has_opaque_command = true;
            if let Some(val) = raw_val {
                aliases.insert(alias_name.to_string(), val.to_string());
            } else {
                // Config-env or dynamic alias without literal value -> fail closed!
                out.is_release_or_deploy = true;
            }
        } else if matches!(
            key_lower.as_str(),
            "core.sshcommand"
                | "core.fsmonitor"
                | "core.hookspath"
                | "credential.helper"
                | "core.pager"
                | "diff.external"
        ) {
            out.has_opaque_command = true;
        }
    };

    let mut sub_opt: Option<(String, &[String])> = None;
    while j < args_raw.len() {
        let a = args_raw[j].as_str();
        if !a.starts_with('-') {
            sub_opt = Some((a.to_ascii_lowercase(), &args_raw[j + 1..]));
            break;
        }
        if a == "-c" {
            let Some(val) = args_raw.get(j + 1) else {
                out.has_opaque_command = true;
                return;
            };
            inspect_config_entry(val, out);
            j += 2;
            continue;
        }
        if let Some(val) = a.strip_prefix("-c").filter(|v| !v.is_empty()) {
            inspect_config_entry(val, out);
            j += 1;
            continue;
        }
        if a == "--config-env" {
            let Some(val) = args_raw.get(j + 1) else {
                out.has_opaque_command = true;
                return;
            };
            // `--config-env=key=ENVVAR` pulls value dynamically from env -> fail closed if alias!
            let key_only = val.split_once('=').map(|(k, _)| k).unwrap_or(val.as_str());
            inspect_config_entry(key_only, out);
            j += 2;
            continue;
        }
        if let Some(val) = a.strip_prefix("--config-env=") {
            let key_only = val.split_once('=').map(|(k, _)| k).unwrap_or(val);
            inspect_config_entry(key_only, out);
            j += 1;
            continue;
        }
        if matches!(
            a,
            "-C" | "--git-dir"
                | "--work-tree"
                | "--namespace"
                | "--super-prefix"
                | "--exec-path"
        ) {
            if j + 1 >= args_raw.len() {
                out.has_opaque_command = true;
                return;
            }
            j += 2;
            continue;
        }
        if a.starts_with("--git-dir=")
            || a.starts_with("--work-tree=")
            || a.starts_with("--namespace=")
            || a.starts_with("--super-prefix=")
            || a.starts_with("--exec-path=")
            || (a.starts_with("-C") && a.len() > 2)
        {
            j += 1;
            continue;
        }
        if matches!(
            a,
            "-p" | "--paginate"
                | "-P"
                | "--no-pager"
                | "--no-replace-objects"
                | "--bare"
                | "--literal-pathspecs"
                | "--glob-pathspecs"
                | "--noglob-pathspecs"
                | "--icase-pathspecs"
                | "--no-optional-locks"
                | "--version"
                | "-v"
                | "--help"
                | "-h"
        ) {
            j += 1;
            continue;
        }
        out.has_opaque_command = true;
        return;
    }

    let Some((sub, rest)) = sub_opt else {
        return;
    };
    if let Some(alias_val) = aliases.get(&sub) {
        let trimmed = alias_val.trim();
        if let Some(shell_cmd) = trimmed.strip_prefix('!') {
            inspect_shell_script_recursive(
                shell_cmd,
                false,
                inherited_env,
                depth + 1,
                out,
                provider_release_hook,
            );
        } else if let Ok(alias_tokens) = tokenize_shell_words_posix(trimmed) {
            let mut expanded = Vec::with_capacity(1 + alias_tokens.len() + rest.len());
            expanded.push("git".to_string());
            expanded.extend(alias_tokens.into_iter().map(|t| t.text));
            expanded.extend(rest.iter().cloned());
            inspect_wrapped_inner_tokens(
                &expanded,
                inherited_env,
                depth,
                out,
                provider_release_hook,
            );
        } else {
            out.is_release_or_deploy = true;
        }
        return;
    }
    if sub == "push" {
        out.is_release_or_deploy = true;
        return;
    }
    // Round-45 P1-1: Inspect `git submodule foreach <cmd>`, `git bisect run <cmd>`, and
    // `git rebase -x/--exec <cmd>` recursively for BOTH `is_release_or_deploy` AND
    // `has_opaque_command`!
    if sub == "submodule" {
        let mut si = 0usize;
        while si < rest.len() && rest[si].starts_with('-') {
            if rest[si] == "--" {
                si += 1;
                break;
            }
            si += 1;
        }
        let sm_op = rest
            .get(si)
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if sm_op == "foreach" {
            out.has_opaque_command = true;
            let mut fi = si + 1;
            while fi < rest.len() {
                let t = rest[fi].as_str();
                if t == "--" {
                    fi += 1;
                    break;
                }
                if matches!(t, "-q" | "--quiet" | "--recursive") {
                    fi += 1;
                } else {
                    break;
                }
            }
            if fi >= rest.len() {
                out.is_release_or_deploy = true;
            } else {
                let cmd_str = rest[fi..].join(" ");
                inspect_shell_script_recursive(
                    &cmd_str,
                    false,
                    inherited_env,
                    depth + 1,
                    out,
                    provider_release_hook,
                );
            }
            return;
        }
        if !matches!(
            sm_op.as_str(),
            "" | "status" | "summary" | "init" | "sync" | "update"
        ) {
            out.has_opaque_command = true;
        }
        return;
    }
    if sub == "bisect" {
        out.has_opaque_command = true;
        if rest.first().is_some_and(|s| s.eq_ignore_ascii_case("run")) {
            if rest.len() <= 1 {
                out.is_release_or_deploy = true;
            } else {
                inspect_wrapped_inner_tokens(
                    &rest[1..],
                    inherited_env,
                    depth,
                    out,
                    provider_release_hook,
                );
            }
        }
        return;
    }
    if sub == "rebase" {
        // Round-46 P1-1 & Round-47 P1-3: Any `git rebase` is opaque; handle `-x <cmd>`,
        // `--exec` and its unambiguous Git prefix abbreviations (`--ex`, `--exe`, `--exec`,
        // separated and `=` forms), attached `-x<cmd>`, AND clustered short options containing
        // `'x'` (`-ix'npm publish'`, `-ix 'npm publish'`)!
        out.has_opaque_command = true;
        let mut ri = 0usize;
        while ri < rest.len() {
            let tok = rest[ri].as_str();
            if tok == "--" {
                break;
            }
            if matches!(tok, "-x" | "--ex" | "--exe" | "--exec") {
                if let Some(cmd_str) = rest.get(ri + 1) {
                    inspect_shell_script_recursive(
                        cmd_str,
                        false,
                        inherited_env,
                        depth + 1,
                        out,
                        provider_release_hook,
                    );
                    ri += 2;
                    continue;
                }
                out.is_release_or_deploy = true;
                return;
            }
            if let Some(cmd_str) = tok
                .strip_prefix("--exec=")
                .or_else(|| tok.strip_prefix("--exe="))
                .or_else(|| tok.strip_prefix("--ex="))
            {
                inspect_shell_script_recursive(
                    cmd_str,
                    false,
                    inherited_env,
                    depth + 1,
                    out,
                    provider_release_hook,
                );
                ri += 1;
                continue;
            }
            if tok.starts_with('-') && !tok.starts_with("--") && tok.len() > 1 {
                let cluster = &tok[1..];
                if let Some(x_pos) = cluster.find('x') {
                    let after_x = &cluster[x_pos + 1..];
                    if !after_x.is_empty() {
                        let cmd_str = if x_pos == 0 {
                            after_x.strip_prefix('=').unwrap_or(after_x)
                        } else {
                            after_x
                        };
                        inspect_shell_script_recursive(
                            cmd_str,
                            false,
                            inherited_env,
                            depth + 1,
                            out,
                            provider_release_hook,
                        );
                        ri += 1;
                        continue;
                    }
                    if let Some(cmd_str) = rest.get(ri + 1) {
                        inspect_shell_script_recursive(
                            cmd_str,
                            false,
                            inherited_env,
                            depth + 1,
                            out,
                            provider_release_hook,
                        );
                        ri += 2;
                        continue;
                    }
                    out.is_release_or_deploy = true;
                    return;
                }
            }
            ri += 1;
        }
        return;
    }
    let is_known_local_git_subcmd = matches!(
        sub.as_str(),
        "status"
            | "diff"
            | "grep"
            | "rev-parse"
            | "log"
            | "describe"
            | "show"
            | "ls-files"
            | "ls-tree"
            | "cat-file"
            | "checkout"
            | "switch"
            | "fetch"
            | "clean"
            | "reset"
            | "config"
            | "add"
            | "commit"
            | "merge-base"
            | "rev-list"
            | "symbolic-ref"
            | "for-each-ref"
            | "tag"
            | "branch"
            | "init"
            | "clone"
            | "worktree"
            | "apply"
            | "stash"
            | "ls-remote"
            | "merge"
            | "cherry-pick"
            | "restore"
            | "rm"
            | "mv"
            | "archive"
            | "bundle"
            | "fsck"
            | "gc"
            | "verify-commit"
            | "verify-tag"
            | "shortlog"
            | "blame"
            | "check-ignore"
            | "check-attr"
            | "version"
            | "help"
    );
    if !is_known_local_git_subcmd {
        out.has_opaque_command = true;
    }
}

fn is_shell_env_assignment(tok: &str) -> bool {
    let Some((lhs, _)) = tok.split_once('=') else {
        return false;
    };
    is_valid_shell_var_name(lhs)
}

fn normalize_args_preserving_order(
    args: &[String],
    glob_encoded: &[String],
    drop_flags: &[&str],
) -> Vec<String> {
    // Round-9 P1-4/P1-5, Round-10 P1-1, Round-13 P1-1, & Round-14 Spec P1-1:
    // - Preserve empty string arguments (`""`) and quoted redirection-like strings (`">missing"`)
    //   verbatim so `test -n ""` != `test -n` and `test -s ">missing"` != `test -s`!
    // - Preserve PER-CHARACTER quoting metadata (`glob_encoded`) on any glob/tilde metacharacter
    //   token so `'Cargo.to'?l` NEVER collides with `'Cargo.to?l'`!
    // - Compare `drop_flags` STRICTLY CASE-SENSITIVELY (`drop_flags.contains(&a.as_str())`) so
    //   `python3 -V` is NEVER stripped as `-v`!
    let mut out = Vec::new();
    for (idx, a) in args.iter().enumerate() {
        if drop_flags.contains(&a.as_str()) {
            continue;
        }
        let encoded = glob_encoded.get(idx).unwrap_or(a);
        out.push(encoded.clone());
    }
    out
}

/// Round-40 Spec P1-4 & Round-41 Spec P1-2: Parse `docker compose` / `docker-compose` global
/// flags strictly (original case for `-H` vs `-h`), detect remote daemon targeting (`-H`/`--host`,
/// `--context`, or inherited `DOCKER_HOST`/`DOCKER_CONTEXT`), retain `push`/`publish`/`build --push`
/// (and any mutating subcommand on a remote daemon, e.g. `docker --host ssh://... compose up -d`),
/// and recursively inspect nested commands inside `docker compose run` / `docker compose exec`!
fn inspect_docker_compose_args<F>(
    args_raw: &[String],
    inherited_env: &ShellInspectionEnv,
    depth: usize,
    out: &mut ShellInspectionSignals,
    provider_release_hook: &mut F,
) where
    F: FnMut(&str, &[String], &[String], bool) -> bool,
{
    let mut i = 0usize;
    let mut targets_remote_daemon = inherited_env.remote_docker;
    while i < args_raw.len() {
        let raw_tok = args_raw[i].as_str();
        let low_tok = raw_tok.to_ascii_lowercase();
        if raw_tok == "--" {
            i += 1;
            break;
        }
        if raw_tok.starts_with('-') {
            if matches!(raw_tok, "-H" | "--host") {
                let Some(val) = args_raw.get(i + 1).map(String::as_str) else {
                    out.is_release_or_deploy = true;
                    return;
                };
                if docker_host_is_non_local(val) {
                    targets_remote_daemon = true;
                }
                i += 2;
                continue;
            }
            if let Some(val) = raw_tok
                .strip_prefix("--host=")
                .or_else(|| raw_tok.strip_prefix("-H="))
                .or_else(|| raw_tok.strip_prefix("-H").filter(|v| !v.is_empty()))
            {
                if docker_host_is_non_local(val) {
                    targets_remote_daemon = true;
                }
                i += 1;
                continue;
            }
            if raw_tok == "--context" {
                let Some(val) = args_raw.get(i + 1).map(String::as_str) else {
                    out.is_release_or_deploy = true;
                    return;
                };
                if docker_context_is_non_local(val) {
                    targets_remote_daemon = true;
                }
                i += 2;
                continue;
            }
            if let Some(val) = raw_tok.strip_prefix("--context=") {
                if docker_context_is_non_local(val) {
                    targets_remote_daemon = true;
                }
                i += 1;
                continue;
            }
            if raw_tok.contains('=') {
                i += 1;
                continue;
            }
            if matches!(
                low_tok.as_str(),
                "-f" | "--file"
                    | "-p"
                    | "--project-name"
                    | "--project-directory"
                    | "--env-file"
                    | "--profile"
                    | "--ansi"
                    | "--parallel"
                    | "--progress"
                    | "--config"
                    | "--log-level"
                    | "-l"
                    | "--tlscacert"
                    | "--tlscert"
                    | "--tlskey"
            ) {
                if i + 1 < args_raw.len() {
                    i += 2;
                    continue;
                }
                out.is_release_or_deploy = true;
                return;
            }
            if matches!(
                raw_tok,
                "--compatibility"
                    | "--dry-run"
                    | "--no-ansi"
                    | "--all-resources"
                    | "--tls"
                    | "--tlsverify"
                    | "-v"
                    | "--version"
                    | "-h"
                    | "--help"
            ) {
                i += 1;
                continue;
            }
            // Unknown bare global flag before the Compose subcommand -> fail closed!
            out.is_release_or_deploy = true;
            return;
        }
        break;
    }
    let cargs_raw = &args_raw[i..];
    // Round-47 P1-4: Use `split_first()` so bare `docker compose` / `docker compose --help` /
    // `docker-compose --version` (empty `cargs_raw`) NEVER panics!
    let Some((subcmd, csub_args)) = cargs_raw.split_first() else {
        return;
    };
    let csub = subcmd.to_ascii_lowercase();
    // Round-45 P2-1, Round-46 P2-1, & Round-47 P2-2: Infer `docker-build` ONLY for `compose build`
    // and Compose subcommands that support `--build` (`up`, `create`, `run`), stopping before the
    // `<service>` command on `run` so `compose exec app echo --build` and
    // `compose run app echo --build` NEVER falsely infer `docker-build`!
    if csub == "build" || compose_subcommand_has_build_flag(&csub, csub_args) {
        out.inferred_capabilities.insert("docker-build".to_string());
    }
    if targets_remote_daemon
        && !matches!(
            csub.as_str(),
            "ps" | "ls" | "logs" | "version" | "images" | "config"
        )
    {
        out.is_release_or_deploy = true;
        return;
    }
    if matches!(csub.as_str(), "push" | "publish")
        || (csub == "build"
            && csub_args
                .iter()
                .any(|a| docker_push_flag_may_push(&a.to_ascii_lowercase())))
    {
        out.is_release_or_deploy = true;
        return;
    }
    if matches!(csub.as_str(), "run" | "exec") && !csub_args.is_empty() {
        let mut next_env = inherited_env.clone();
        next_env.remote_docker = targets_remote_daemon;
        inspect_docker_run_or_exec_nested_command(
            csub_args,
            csub == "exec",
            &next_env,
            depth,
            out,
            provider_release_hook,
        );
    }
}

fn compose_subcommand_has_build_flag(csub: &str, csub_args: &[String]) -> bool {
    if !matches!(csub, "up" | "create" | "run") {
        return false;
    }
    let val_flags: &[&str] = match csub {
        "up" => &[
            "--exit-code-from",
            "--scale",
            "-t",
            "--timeout",
            "--wait-timeout",
            "--attach",
            "--no-attach",
            "--pull",
        ],
        "create" => &["--pull", "--scale"],
        "run" => &[
            "-e",
            "--env",
            "--env-from-file",
            "-l",
            "--label",
            "--name",
            "-p",
            "--publish",
            "-u",
            "--user",
            "-v",
            "--volume",
            "-w",
            "--workdir",
            "--entrypoint",
            "--cap-add",
            "--cap-drop",
            "--pull",
        ],
        _ => &[],
    };
    let mut j = 0usize;
    while j < csub_args.len() {
        let tok = csub_args[j].as_str();
        if tok == "--" {
            break;
        }
        if tok == "--build"
            || tok
                .strip_prefix("--build=")
                .is_some_and(parse_go_bool_fail_closed)
        {
            return true;
        }
        if !tok.contains('=') && val_flags.contains(&tok) {
            j += 2;
            continue;
        }
        // Round-50 Spec P2-2: Handle clustered single-dash Compose short options (e.g.
        // `docker compose run -Te CI=1 --build=1 --entrypoint true app`) so a value-taking flag
        // inside a cluster consumes its following argument rather than misreading `CI=1` as `<service>`!
        if let Some(cluster) = tok.strip_prefix('-').filter(|c| !c.starts_with('-')) {
            let mut consumed_next = false;
            for (byte_idx, ch) in cluster.char_indices() {
                let rest = &cluster[byte_idx + ch.len_utf8()..];
                if matches!(ch, 'e' | 'l' | 'u' | 'w' | 'p' | 'v' | 'm' | 'h' | 'n' | 's') {
                    if rest.is_empty() {
                        consumed_next = true;
                    }
                    break;
                }
            }
            j += if consumed_next { 2 } else { 1 };
            continue;
        }
        if tok.starts_with('-') {
            j += 1;
            continue;
        }
        // For `docker compose run [OPTIONS] SERVICE [COMMAND [ARGS...]]`, stop at the first
        // positional `<service>` so nested container args (`echo --build`) never trigger!
        if csub == "run" {
            break;
        }
        j += 1;
    }
    false
}

fn docker_image_name_hints_delivery_or_network(raw_image: &str) -> bool {
    let without_digest = raw_image.split('@').next().unwrap_or(raw_image);
    // Strip trailing `:tag` only after last `/` so registry `host:5000/repo` keeps `repo`.
    let repo_only = match without_digest.rsplit_once('/') {
        Some((prefix, last)) => {
            let last_no_tag = last.split(':').next().unwrap_or(last);
            format!("{prefix}/{last_no_tag}")
        }
        None => without_digest
            .split(':')
            .next()
            .unwrap_or(without_digest)
            .to_string(),
    };
    repo_only
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|seg| {
            matches!(
                seg,
                "curl"
                    | "wget"
                    | "http"
                    | "httpie"
                    | "xh"
                    | "aws"
                    | "awscli"
                    | "gcloud"
                    | "az"
                    | "azure"
                    | "kubectl"
                    | "helm"
                    | "terraform"
                    | "tofu"
                    | "pulumi"
                    | "vercel"
                    | "wrangler"
                    | "fly"
                    | "flyctl"
                    | "docker"
                    | "podman"
                    | "skopeo"
                    | "crane"
                    | "ssh"
                    | "openssh"
                    | "rsync"
                    | "ansible"
                    | "s3cmd"
                    | "rclone"
                    | "firebase"
                    | "netlify"
                    | "heroku"
                    | "supabase"
                    | "goreleaser"
                    | "semantic"
            )
        })
}

/// Round-41 Spec P1-2, Round-42 Standards P1-3/P1-4, & Round-43 Standards P1-2/P1-3 + Spec P1-2:
/// Parse `docker run`/`create`/`exec` and `docker compose run`/`exec` options cleanly past
/// `<image>` / `<service>`, handle clustered short options (`-ie=DOCKER_HOST=...`) BEFORE generic
/// `=` skipping, fail closed on `--env-file` and unknown flags, honor Docker's empty
/// `--entrypoint=""` reset, detect unresolved image-provided entrypoints (marking
/// `has_opaque_command = true` and retaining delivery/network images or option-only args), and
/// recursively inspect nested commands!
fn inspect_docker_run_or_exec_nested_command<F>(
    args_raw: &[String],
    is_exec_into_existing: bool,
    outer_env: &ShellInspectionEnv,
    depth: usize,
    out: &mut ShellInspectionSignals,
    provider_release_hook: &mut F,
) where
    F: FnMut(&str, &[String], &[String], bool) -> bool,
{
    if depth > 8 {
        out.is_release_or_deploy = true;
        out.has_opaque_command = true;
        return;
    }
    let mut i = 0usize;
    // `None` = `--entrypoint` not passed (image-provided entrypoint active!);
    // `Some(None)` = `--entrypoint=""` (explicitly cleared);
    // `Some(Some(ep))` = explicit entrypoint.
    let mut explicit_entrypoint: Option<Option<String>> = None;
    let mut nested_env = ShellInspectionEnv::default();
    let mut inspect_env_spec = |spec: &str| {
        // Round-49 Standards P1-1: Reuse `ShellInspectionEnv::apply_assignment` and
        // `inherit_key_from` so ALL execution-affecting env vars (`DOCKER_HOST`, `DOCKER_CONTEXT`,
        // `NODE_OPTIONS`, `GOFLAGS`, `CARGO_ALIAS_*`) propagate identically through Docker `-e`/`--env`!
        if spec.contains('=') {
            nested_env.apply_assignment(spec);
        } else {
            nested_env.inherit_key_from(spec, outer_env);
        }
    };
    while i < args_raw.len() {
        let raw_tok = args_raw[i].as_str();
        if raw_tok == "--" {
            i += 1;
            break;
        }
        if !raw_tok.starts_with('-') {
            break;
        }
        if raw_tok == "--entrypoint" {
            let Some(val) = args_raw.get(i + 1) else {
                out.is_release_or_deploy = true;
                return;
            };
            explicit_entrypoint = Some(if val.is_empty() {
                None
            } else {
                Some(val.clone())
            });
            i += 2;
            continue;
        }
        if let Some(val) = raw_tok.strip_prefix("--entrypoint=") {
            explicit_entrypoint = Some(if val.is_empty() {
                None
            } else {
                Some(val.to_string())
            });
            i += 1;
            continue;
        }
        if matches!(raw_tok, "--env-file" | "--env-from-file")
            || raw_tok.starts_with("--env-file=")
            || raw_tok.starts_with("--env-from-file=")
        {
            out.is_release_or_deploy = true;
            return;
        }
        if raw_tok == "--env" {
            let Some(val) = args_raw.get(i + 1).map(String::as_str) else {
                out.is_release_or_deploy = true;
                return;
            };
            inspect_env_spec(val);
            i += 2;
            continue;
        }
        if let Some(val) = raw_tok.strip_prefix("--env=") {
            inspect_env_spec(val);
            i += 1;
            continue;
        }
        // Round-43 Spec P1-2: Parse ALL single-dash short options and clusters BEFORE any generic
        // `=` handling so `-ie=DOCKER_HOST=tcp://...`, `-eDOCKER_HOST=...`, `-itde ...` NEVER
        // evade `inspect_env_spec`!
        if let Some(cluster) = raw_tok.strip_prefix('-').filter(|c| !c.starts_with('-')) {
            if cluster.is_empty() {
                out.is_release_or_deploy = true;
                return;
            }
            let mut consumed_next = false;
            for (byte_idx, ch) in cluster.char_indices() {
                let rest = &cluster[byte_idx + ch.len_utf8()..];
                match ch {
                    'd' | 'i' | 't' | 'T' | 'P' => {}
                    'e' => {
                        if !rest.is_empty() {
                            inspect_env_spec(rest.strip_prefix('=').unwrap_or(rest));
                        } else if let Some(next_val) = args_raw.get(i + 1).map(String::as_str) {
                            inspect_env_spec(next_val);
                            consumed_next = true;
                        } else {
                            out.is_release_or_deploy = true;
                            return;
                        }
                        break;
                    }
                    'l' | 'u' | 'w' | 'p' | 'v' | 'm' | 'h' => {
                        if rest.is_empty() {
                            if i + 1 >= args_raw.len() {
                                out.is_release_or_deploy = true;
                                return;
                            }
                            consumed_next = true;
                        }
                        break;
                    }
                    _ => {
                        out.is_release_or_deploy = true;
                        return;
                    }
                }
            }
            i += if consumed_next { 2 } else { 1 };
            continue;
        }
        // Round-49 Spec P2-2: Accept explicit Go boolean `--build=<val>` on `docker compose run`
        // (e.g. `docker compose run --build=1 --entrypoint true app`) without falsely marking
        // `is_release_or_deploy = true`!
        if !is_exec_into_existing
            && let Some(bval) = raw_tok.strip_prefix("--build=")
            && is_explicit_go_bool(bval)
        {
            i += 1;
            continue;
        }
        if let Some((flag_name, _)) = raw_tok.split_once('=')
            && matches!(
                flag_name,
                "--label"
                    | "--user"
                    | "--workdir"
                    | "--publish"
                    | "--volume"
                    | "--mount"
                    | "--name"
                    | "--index"
                    | "--network"
                    | "--net"
                    | "--platform"
                    | "--pull"
                    | "--scale"
                    | "--cap-add"
                    | "--cap-drop"
                    | "--cpus"
                    | "--memory"
                    | "--shm-size"
                    | "--add-host"
                    | "--device"
                    | "--tmpfs"
                    | "--ulimit"
                    | "--restart"
                    | "--hostname"
                    | "--ipc"
                    | "--pid"
                    | "--uts"
                    | "--userns"
                    | "--security-opt"
                    | "--log-driver"
                    | "--log-opt"
                    | "--cidfile"
                    | "--gpus"
                    | "--runtime"
                    | "--detach-keys"
                    | "--rm"
                    | "--detach"
                    | "--interactive"
                    | "--tty"
                    | "--privileged"
                    | "--init"
                    | "--read-only"
            )
        {
            i += 1;
            continue;
        }
        if matches!(
            raw_tok,
            "--label"
                | "--user"
                | "--workdir"
                | "--publish"
                | "--volume"
                | "--mount"
                | "--name"
                | "--index"
                | "--network"
                | "--net"
                | "--platform"
                | "--pull"
                | "--scale"
                | "--cap-add"
                | "--cap-drop"
                | "--cpus"
                | "--memory"
                | "--shm-size"
                | "--add-host"
                | "--device"
                | "--tmpfs"
                | "--ulimit"
                | "--restart"
                | "--hostname"
                | "--ipc"
                | "--pid"
                | "--uts"
                | "--userns"
                | "--security-opt"
                | "--log-driver"
                | "--log-opt"
                | "--cidfile"
                | "--gpus"
                | "--runtime"
                | "--detach-keys"
        ) {
            if i + 1 >= args_raw.len() {
                out.is_release_or_deploy = true;
                return;
            }
            i += 2;
            continue;
        }
        if matches!(
            raw_tok,
            "--detach"
                | "--rm"
                | "--no-TTY"
                | "--no-tty"
                | "--interactive"
                | "--tty"
                | "--privileged"
                | "--no-deps"
                | "--service-ports"
                | "--use-aliases"
                | "--remove-orphans"
                | "--quiet-pull"
                | "--build"
                | "--publish-all"
                | "--init"
                | "--read-only"
                | "--sig-proxy"
                | "--help"
        ) {
            i += 1;
            continue;
        }
        // Unknown long flag before `<service>` / `<image>` -> fail closed!
        out.is_release_or_deploy = true;
        return;
    }
    // `args_raw[i]` is the `<service>` / `<image>` / `<container>` name; everything after it is
    // the nested command argv!
    let target_name = args_raw.get(i).map(String::as_str).unwrap_or("");
    let nested = if i + 1 < args_raw.len() {
        &args_raw[i + 1..]
    } else {
        &[]
    };
    if !is_exec_into_existing && explicit_entrypoint.is_none() {
        // Round-43 Standards P1-3: Unresolved image-provided ENTRYPOINT is ALWAYS opaque; and if
        // the image name hints at a network/delivery tool (e.g. `curlimages/curl`) OR the
        // container runs with empty/flag-only args (passed to an unknown ENTRYPOINT like
        // `docker run --rm curlimages/curl -L -d ...`), fail closed to `is_release_or_deploy`!
        out.has_opaque_command = true;
        if docker_image_name_hints_delivery_or_network(target_name)
            || nested.is_empty()
            || nested.first().is_some_and(|a| a.starts_with('-'))
        {
            out.is_release_or_deploy = true;
        }
    }
    // Round-48 Spec P2-3: Run container-internal command inspection into a temporary
    // `ShellInspectionSignals` and merge ONLY delivery/opacity/QEMU signals into host `out` so
    // container-internal runtimes (`docker run --rm --entrypoint node node:22 --test`) NEVER leak
    // into host `inferred_capabilities`!
    let mut nested_out = ShellInspectionSignals::default();
    match explicit_entrypoint {
        Some(Some(ep)) => {
            let mut combined = Vec::with_capacity(1 + nested.len());
            combined.push(ep);
            combined.extend(nested.iter().cloned());
            inspect_wrapped_inner_tokens(
                &combined,
                &nested_env,
                depth,
                &mut nested_out,
                provider_release_hook,
            );
        }
        Some(None) | None => {
            if !nested.is_empty() {
                inspect_wrapped_inner_tokens(
                    nested,
                    &nested_env,
                    depth,
                    &mut nested_out,
                    provider_release_hook,
                );
            }
        }
    }
    out.is_release_or_deploy |= nested_out.is_release_or_deploy;
    out.has_opaque_command |= nested_out.has_opaque_command;
    out.uses_qemu_multi_arch |= nested_out.uses_qemu_multi_arch;
}

fn is_explicit_go_bool(val: &str) -> bool {
    let vl = val
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .to_ascii_lowercase();
    matches!(vl.as_str(), "1" | "0" | "t" | "f" | "true" | "false")
}

/// Round-36 Spec P1-7 & Round-48 Spec P2-1: Go `strconv.ParseBool` fail-closed helper — returns
/// `false` ONLY for explicit falsy spellings (`false`, `0`, `f`, case-insensitive); truthy
/// spellings (`true`, `1`, `t`) and any dynamic/unknown values return `true`!
fn parse_go_bool_fail_closed(val: &str) -> bool {
    let vl = val
        .trim()
        .trim_matches(|c| c == '"' || c == '\'')
        .to_ascii_lowercase();
    !matches!(vl.as_str(), "false" | "0" | "f")
}

/// Round-36 Spec P1-7: Parse Docker `--push` / `--push=<val>` with Go `strconv.ParseBool`
/// fail-closed semantics (`--push`, `--push=true`, `--push=1`, `--push=t`, `--push=T`,
/// `--push=$VAR`, etc. ALL return `true`; ONLY explicit `false` / `0` / `f` return `false`).
fn docker_push_flag_may_push(arg: &str) -> bool {
    arg == "--push"
        || arg
            .strip_prefix("--push=")
            .is_some_and(parse_go_bool_fail_closed)
}

/// Round-39 Spec P1-5: RFC-4180 CSV-aware field parser for Docker BuildKit CSV specs (`--output`,
/// `-o`, `--cache-to`, `with.outputs`, `with.cache-to`). Handles `"..."` quoted fields (both
/// `"prefix=ci,type=local"` and `prefix="ci,type=local"`) and `""` escaped quotes, failing closed
/// (`Err(())`) on unclosed quotes so commas inside quotes NEVER forge `type=local`!
fn parse_docker_csv_fields(line: &str) -> Result<Vec<String>, ()> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(ch);
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == ',' {
            fields.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    if in_quotes {
        return Err(());
    }
    fields.push(cur);
    Ok(fields)
}

/// Round-36 Spec P1-7 & Round-39 Spec P1-5: Shared Go `strconv.ParseBool` + RFC-4180 CSV
/// fail-closed classifier for Docker BuildKit exporter specs (`--output`, `-o`, `with.outputs`).
///
/// Returns `true` whenever ANY line contains:
/// - `$` or `${{` dynamic expansion or malformed/unclosed CSV quotes,
/// - `type=registry`, OR
/// - bare `push` or `push=<val>` / `push-by-digest=<val>` whose value is NOT strictly `"false"`,
///   `"0"`, or `"f"` (catching `push=true`, `push=1`, `push=t`, `push=T`, `push=TRUE`, etc.).
pub fn docker_exporter_spec_may_push(spec: &str) -> bool {
    if spec.contains('$') || spec.contains("${{") {
        return true;
    }
    for raw_line in spec.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(fields) = parse_docker_csv_fields(line) else {
            return true;
        };
        for attr in fields {
            let trimmed = attr.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.eq_ignore_ascii_case("push") {
                return true;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                let kl = k.trim().trim_matches('\'').to_ascii_lowercase();
                let vl = v.trim().trim_matches('\'').to_ascii_lowercase();
                if kl == "type" && vl == "registry" {
                    return true;
                }
                if matches!(kl.as_str(), "push" | "push-by-digest")
                    && !matches!(vl.as_str(), "false" | "0" | "f")
                {
                    return true;
                }
            }
        }
    }
    false
}

fn docker_cache_spec_is_ephemeral_gha(line: &str) -> bool {
    let Ok(fields) = parse_docker_csv_fields(line.trim()) else {
        return false;
    };
    let mut declared_type: Option<String> = None;
    for attr in fields {
        if let Some((k, v)) = attr.trim().split_once('=') {
            let kl = k.trim().trim_matches('\'').to_ascii_lowercase();
            if kl == "type" {
                declared_type = Some(v.trim().trim_matches('\'').to_ascii_lowercase());
            }
        }
    }
    declared_type.as_deref() == Some("gha")
}

/// Round-38 Spec P1-4 & Round-39 Spec P1-5: Fail-closed RFC-4180 CSV classifier for Docker
/// BuildKit `--cache-to` / `docker/build-push-action` `with.cache-to` specs.
///
/// Treats ANY non-empty cache-to line as external/publishing (`true`) UNLESS it parses cleanly as
/// RFC-4180 CSV and explicitly declares a purely local/in-image/ephemeral-CI-cache exporter
/// (`type=local`, `type=inline`, or `type=gha`) with zero `$`/`${{` expressions and zero pushing
/// attributes — so quoted attributes like `"prefix=ci,type=local"` on `type=s3` NEVER forge
/// `type=local`, and bare registry shorthand (`org/app:cache`), `type=registry`, `type=s3`,
/// `type=azblob`, `type=inline,push=1`, and any unknown/malformed `type=` ALL return `true`!
pub fn docker_cache_to_spec_may_push(spec: &str) -> bool {
    if spec.contains('$') || spec.contains("${{") {
        return true;
    }
    for raw_line in spec.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if docker_exporter_spec_may_push(line) {
            return true;
        }
        let Ok(fields) = parse_docker_csv_fields(line) else {
            return true;
        };
        let mut declared_type: Option<String> = None;
        for attr in fields {
            if let Some((k, v)) = attr.trim().split_once('=') {
                let kl = k.trim().trim_matches('\'').to_ascii_lowercase();
                if kl == "type" {
                    let vl = v.trim().trim_matches('\'').to_ascii_lowercase();
                    declared_type = Some(vl);
                }
            }
        }
        if !matches!(declared_type.as_deref(), Some("local" | "inline" | "gha")) {
            return true;
        }
    }
    false
}

/// Round-41 Spec P1-1: Extract an embedded `-c` / `--call` shell command from a clustered short
/// npm option such as `-yc='vercel --yes'`, `-yc'vercel --yes'`, or `-yc <cmd>`!
/// Stops scanning if a value-taking short flag (e.g. `'w'`, or `'p'` for standalone `npx`)
/// consumes the remainder of the cluster first.
fn extract_npm_short_cluster_call<'a>(
    raw_tok: &'a str,
    next_raw: Option<&'a str>,
    value_short_chars: &[char],
) -> Option<(Option<&'a str>, bool)> {
    let cluster = raw_tok.strip_prefix('-')?;
    if cluster.is_empty() || cluster.starts_with('-') {
        return None;
    }
    for (byte_idx, ch) in cluster.char_indices() {
        if ch == '=' {
            return None;
        }
        if value_short_chars.contains(&ch) {
            return None;
        }
        if ch == 'c' {
            let rest = &cluster[byte_idx + 1..];
            if !rest.is_empty() {
                return Some((Some(rest.strip_prefix('=').unwrap_or(rest)), false));
            }
            return Some((next_raw, next_raw.is_some()));
        }
    }
    None
}

/// Round-41 Spec P2-1: Shared standard npm boolean / negated `--no-*` flag allowlist used by both
/// `inspect_npm_release_command` and `inspect_exec_wrapper_args` so flags like `--no-audit` and
/// `--no-fund` resolve cleanly without triggering speculative target scanning!
fn is_known_npm_boolean_flag(tok: &str) -> bool {
    is_known_pm_boolean_flag(tok)
        || matches!(
            tok,
            "--version"
                | "-h"
                | "--help"
                | "--yes"
                | "-y"
                | "--no"
                | "--no-audit"
                | "--no-fund"
                | "--audit"
                | "--fund"
                | "--prefer-offline"
                | "--prefer-online"
                | "--offline"
                | "--ignore-scripts"
                | "--no-ignore-scripts"
                | "--scripts"
                | "--no-scripts"
                | "--json"
                | "--long"
                | "-l"
                | "-p"
                | "--parseable"
                | "--ws"
                | "--workspaces"
                | "--no-workspaces"
                | "--workspaces-update"
                | "--no-workspaces-update"
                | "--include-workspace-root"
                | "--no-include-workspace-root"
                | "--global"
                | "-g"
                | "--no-global"
                | "--save"
                | "--no-save"
                | "--package-lock"
                | "--no-package-lock"
                | "--optional"
                | "--no-optional"
                | "--bin-links"
                | "--no-bin-links"
                | "--save-dev"
                | "-D"
                | "--save-prod"
                | "-P"
                | "--save-exact"
                | "-E"
                | "--dry-run"
                | "--legacy-peer-deps"
                | "--strict-peer-deps"
                | "--foreground-scripts"
                | "--timing"
                | "--no-progress"
                | "--progress"
                | "--color"
                | "--no-color"
                | "--unicode"
                | "--no-unicode"
        )
}

/// Round-36 Spec P1-3, P1-4, & P1-5: Fail-closed `npm` release/deploy classifier.
/// Scans ALL pre-`--` tokens for `--call` / `-c` (including clustered `-yc='...'`), resolves the
/// `npm` subcommand across known global options, and admits ONLY a strict verified non-publishing
/// CI allowlist (plus `run` and `exec` deep inspection). Any other subcommand (`pu`, `pub`,
/// `publish`, `unpublish`, `dist-tag`, `deprecate`, `access`, `owner`, `token`, `team`, `org`,
/// `version`, `adduser`, `login`, `logout`, `star`, `unstar`, `profile`, `hook`, or any unknown
/// abbreviation/flag) fails closed to `is_release_or_deploy = true`.
fn inspect_npm_release_command<F>(
    args: &[String],
    args_raw: &[String],
    inherited_env: &ShellInspectionEnv,
    depth: usize,
    out: &mut ShellInspectionSignals,
    provider_release_hook: &mut F,
) where
    F: FnMut(&str, &[String], &[String], bool) -> bool,
{
    if depth > 8 {
        out.is_release_or_deploy = true;
        return;
    }
    // 1. Full-argv pre-`--` scan for `--call` / `-c` / clustered `-*c=*` (catches both
    //    `npm --call='wrangler deploy' exec` and `npm exec -yc='vercel --yes'`!).
    let mut ci = 0usize;
    while ci < args.len() {
        let tok = args[ci].as_str();
        if tok == "--" {
            break;
        }
        if is_npm_node_options_flag(tok) {
            if let Some(opts) = args_raw.get(ci + 1) {
                inspect_raw_node_options_str(opts, out);
                ci += 2;
                continue;
            }
            out.has_opaque_command = true;
            out.is_release_or_deploy = true;
            return;
        } else if let Some((flag_name, _)) = tok.split_once('=')
            && is_npm_node_options_flag(flag_name)
            && let Some((_, raw_val)) = args_raw.get(ci).and_then(|s| s.split_once('='))
        {
            inspect_raw_node_options_str(raw_val, out);
            ci += 1;
            continue;
        } else if is_npm_script_shell_flag(tok) {
            if let Some(shell_val) = args_raw.get(ci + 1) {
                inspect_npm_script_shell_val(shell_val, out);
                ci += 2;
                continue;
            }
            inspect_npm_script_shell_val("", out);
            return;
        } else if let Some((flag_name, _)) = tok.split_once('=')
            && is_npm_script_shell_flag(flag_name)
            && let Some((_, shell_val)) = args_raw.get(ci).and_then(|s| s.split_once('='))
        {
            inspect_npm_script_shell_val(shell_val, out);
            ci += 1;
            continue;
        } else if is_npm_call_flag(tok) {
            out.has_opaque_command = true;
            if let Some(cmd_str) = args_raw.get(ci + 1) {
                inspect_shell_script_recursive(
                    cmd_str,
                    false,
                    inherited_env,
                    depth + 1,
                    out,
                    provider_release_hook,
                );
                ci += 2;
                continue;
            }
            out.is_release_or_deploy = true;
            return;
        } else if let Some((flag_name, _)) = tok.split_once('=')
            && is_npm_call_flag(flag_name)
            && let Some((_, raw_val)) = args_raw.get(ci).and_then(|s| s.split_once('='))
        {
            out.has_opaque_command = true;
            inspect_shell_script_recursive(
                raw_val,
                false,
                inherited_env,
                depth + 1,
                out,
                provider_release_hook,
            );
            ci += 1;
            continue;
        } else if let Some((maybe_cmd, consumed_next)) = extract_npm_short_cluster_call(
            args_raw[ci].as_str(),
            args_raw.get(ci + 1).map(String::as_str),
            &['w'],
        ) {
            out.has_opaque_command = true;
            if let Some(cmd_str) = maybe_cmd {
                inspect_shell_script_recursive(
                    cmd_str,
                    false,
                    inherited_env,
                    depth + 1,
                    out,
                    provider_release_hook,
                );
            } else {
                out.is_release_or_deploy = true;
                return;
            }
            ci += if consumed_next { 2 } else { 1 };
            continue;
        } else if let Some(opt_name) = npm_long_opt_name(tok.split_once('=').map(|(f, _)| f).unwrap_or(tok)) {
            // Round-51 Standards P1-1 & Round-52 Standards P1-1: Any unknown `--flag` OR
            // single-dash multi-char `-flag` anywhere before `--` outside our explicit safe npm
            // flag allowlist marks `has_opaque_command = true`!
            let flag_name = tok.split_once('=').map(|(f, _)| f).unwrap_or(tok);
            let is_known_safe_npm_long_flag = matches!(
                opt_name,
                "workspace"
                    | "ws"
                    | "prefix"
                    | "cache"
                    | "loglevel"
                    | "package"
                    | "omit"
                    | "include"
                    | "audit-level"
                    | "fetch-retries"
                    | "fetch-retry-mintimeout"
                    | "fetch-retry-maxtimeout"
                    | "fetch-timeout"
                    | "maxsockets"
                    | "tag"
                    | "scope"
                    | "cpu"
                    | "os"
                    | "libc"
                    | "location"
                    | "install-strategy"
                    | "color"
                    | "progress"
                    | "audit"
                    | "fund"
                    | "offline"
                    | "prefer-offline"
                    | "prefer-online"
                    | "yes"
                    | "if-present"
                    | "ignore-scripts"
                    | "workspaces"
            ) || is_known_npm_boolean_flag(flag_name)
                || (flag_name.starts_with('-')
                    && !flag_name.starts_with("--")
                    && !tok.contains('=')
                    && opt_name
                        .chars()
                        .all(|c| matches!(c, 's' | 'q' | 'v' | 'f' | 'y' | 'p')));
            if !is_known_safe_npm_long_flag {
                out.has_opaque_command = true;
            }
        }
        ci += 1;
    }
    if out.is_release_or_deploy {
        return;
    }

    // 2. Resolve the `npm` subcommand across known npm global flags and leading `--` using the
    //    shared `resolve_npm_subcommand_idx` walker (Round-61 Spec P1-3).
    let (sub_idx, saw_unknown_bare_flag, saw_unknown_eq_flag) = resolve_npm_subcommand_idx(args);
    if saw_unknown_eq_flag {
        out.has_opaque_command = true;
    }

    if saw_unknown_bare_flag {
        out.is_release_or_deploy = true;
        return;
    }
    let Some(sidx) = sub_idx else {
        // Round-37 Spec P1-3: Fail closed when no subcommand is resolved, admitting ONLY pure
        // `-v` / `--version` / `-h` / `--help` invocations!
        let pure_version_or_help = !args.is_empty()
            && args
                .iter()
                .all(|a| matches!(a.as_str(), "-v" | "--version" | "-h" | "--help"));
        if !pure_version_or_help {
            out.is_release_or_deploy = true;
        }
        return;
    };
    let subcmd = args[sidx].as_str();
    if matches!(
        subcmd,
        "run" | "run-script" | "run-s" | "runscript" | "rum" | "urn"
    ) {
        if sidx + 1 < args_raw.len()
            && pm_run_args_invoke_deploy_or_release("npm", &args_raw[sidx + 1..])
        {
            out.is_release_or_deploy = true;
        }
        return;
    }
    if matches!(subcmd, "exec" | "exe" | "x") {
        // Round-52 Spec P2-2: Evaluate `NPM_CONFIG_CALL` ONLY for `npm exec`/`npm x`/`npm exe`!
        inspect_inherited_npm_config_env(inherited_env, true, depth, out, provider_release_hook);
        // Round-38 Spec P1-2: In `npm exec`/`npm x`/`npm exe`, `-p` is boolean `--parseable` (NOT
        // `--package` — unlike standalone `npx`!), so omit `"-p"` from npm exec's value flags so
        // `npm exec -p semantic-release` inspects `semantic-release`!
        inspect_exec_wrapper_args(
            &args[sidx + 1..],
            &args_raw[sidx + 1..],
            &[
                "--package",
                "-w",
                "--workspace",
                "--prefix",
                "--registry",
                "--cache",
                "--userconfig",
                "--loglevel",
            ],
            true,
            false,
            inherited_env,
            depth,
            out,
            provider_release_hook,
        );
        return;
    }
    // Round-37 Spec P1-4: Strict provably non-deploying read-only/install/test CI allowlist
    // (EXCLUDING `explore`, `init`, `create`, `start`, `restart`, `stop`, `rebuild`, `link`, etc.
    // which can execute arbitrary commands/packages!).
    let is_safe_non_publishing_subcommand = matches!(
        subcmd,
        "ci" | "install"
            | "i"
            | "it"
            | "cit"
            | "clean-install"
            | "test"
            | "t"
            | "tst"
            | "ls"
            | "list"
            | "ll"
            | "la"
            | "outdated"
            | "audit"
            | "pack"
            | "fund"
            | "why"
            | "explain"
            | "doctor"
            | "ping"
            | "prune"
            | "dedupe"
            | "ddp"
            | "cache"
            | "config"
            | "root"
            | "prefix"
            | "bin"
            | "view"
            | "v"
            | "info"
            | "show"
            | "search"
            | "s"
            | "se"
            | "find"
            | "whoami"
            | "help"
            | "help-search"
            | "diff"
            | "sbom"
            | "query"
            | "bugs"
            | "docs"
            | "home"
            | "repo"
    );
    if !is_safe_non_publishing_subcommand {
        out.is_release_or_deploy = true;
    }
}

/// Route unwrapped package-runner / tool-runner inner tokens back through the unified
/// `inspect_single_shell_segment_tokens` wrapper-peeling loop (bounded recursion depth) so
/// arbitrary nesting like `pnpm exec env NODE_ENV=production wrangler deploy` or
/// `pnpm exec timeout 30 sh -c 'npx wrangler deploy'` is always inspected cleanly
/// (Round-19 Spec P1-7).
fn pm_args_invoke_deploy_or_release(pm: &str, args: &[String], args_raw: &[String]) -> bool {
    // Round-31 Spec P1-3 & Round-32 Spec P1-6: Scan ALL tokens across arbitrary global options
    // AND leading `--` separators (e.g. `npm -- publish`, `npm -- run deploy`,
    // `npm --fetch-retries 3 run deploy`, `yarn workspaces foreach -A run deploy`)!
    let mut i = 0usize;
    while i < args.len() {
        let tok = args[i].as_str();
        let raw = args_raw[i].as_str();
        if tok == "--" {
            i += 1;
            continue;
        }
        if matches!(tok, "run" | "run-script" | "rum" | "urn") {
            if i + 1 < args_raw.len() && pm_run_args_invoke_deploy_or_release(pm, &args_raw[i + 1..])
            {
                return true;
            }
            return false;
        }
        // Round-35 Spec P1-4: `npm` supports unambiguous prefix aliases for `publish` (`pub`,
        // `publ`, `publi`, `publis`) in addition to `publish`!
        if tok == "publish" || (pm == "npm" && matches!(tok, "pub" | "publ" | "publi" | "publis")) {
            return true;
        }
        if matches!(pm, "pnpm" | "yarn" | "bun")
            && !raw.starts_with('-')
            && !raw.contains("://")
            && !raw.starts_with('/')
            && !raw.starts_with("./")
            && !raw.starts_with("../")
            && is_deploy_or_release_script_name(tok)
        {
            return true;
        }
        i += 1;
    }
    false
}

fn is_known_pm_boolean_flag(tok: &str) -> bool {
    matches!(
        tok,
        "-s" | "--silent"
            | "-f"
            | "--force"
            | "-q"
            | "--quiet"
            | "-v"
            | "--verbose"
            | "--if-present"
            | "--no-bail"
            | "--workspaces"
            | "--ws"
            | "-A"
            | "-a"
            | "--all"
            | "--parallel"
            | "--stream"
            | "--bun"
            | "-r"
            | "--recursive"
            | "--color"
            | "--no-color"
    )
}

fn find_pm_subcommand_before_dashdash(args: &[String], subcommands: &[&str]) -> Option<usize> {
    // Round-33 Spec P1-4 & Round-34 Spec P1-3: Track whether a non-flag token is preceded by a
    // possible value-taking flag OR is an explicit boolean value (`true`/`false`) following ANY
    // `-*` flag without `=` (e.g. `npm --force false -- exec wrangler deploy`)!
    let mut saw_confirmed_positional = false;
    let mut prev_possible_val_flag = false;
    let mut prev_any_bare_flag = false;
    for (idx, tok) in args.iter().enumerate() {
        if tok == "--" {
            if saw_confirmed_positional {
                break;
            }
            prev_possible_val_flag = false;
            prev_any_bare_flag = false;
            continue;
        }
        if subcommands.contains(&tok.as_str()) {
            return Some(idx);
        }
        if tok.starts_with('-') {
            prev_any_bare_flag = !tok.contains('=');
            prev_possible_val_flag = prev_any_bare_flag && !is_known_pm_boolean_flag(tok);
        } else {
            let is_bool_flag_val = prev_any_bare_flag
                && (tok.eq_ignore_ascii_case("true") || tok.eq_ignore_ascii_case("false"));
            if !prev_possible_val_flag && !is_bool_flag_val {
                saw_confirmed_positional = true;
            }
            prev_possible_val_flag = false;
            prev_any_bare_flag = false;
        }
    }
    None
}

fn js_runtime_has_inline_eval_flag(args_raw: &[String], value_flags: &[&str]) -> bool {
    let mut i = 0usize;
    while i < args_raw.len() {
        let tok = args_raw[i].as_str();
        if tok == "--" {
            break;
        }
        if value_flags.contains(&tok) && i + 1 < args_raw.len() {
            i += 2;
            continue;
        }
        if matches!(tok, "-e" | "--eval" | "-p" | "--print")
            || tok.starts_with("--eval=")
            || tok.starts_with("--print=")
            || (tok.starts_with('-')
                && !tok.starts_with("--")
                && tok[1..].chars().any(|c| matches!(c, 'e' | 'p')))
        {
            return true;
        }
        if tok.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }
    false
}

fn script_path_indicates_release_or_deploy(tok: &str) -> bool {
    let lower = tok.to_ascii_lowercase();
    if lower.contains("://") {
        return false;
    }
    let base = lower.rsplit('/').next().unwrap_or(lower.as_str());
    let stem = [
        ".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".rb",
        ".pl", ".ps1",
    ]
    .iter()
    .find_map(|ext| base.strip_suffix(ext))
    .unwrap_or(base);
    let segments: Vec<&str> = stem
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    if segments.iter().any(|s| {
        matches!(
            *s,
            "test" | "tests" | "spec" | "specs" | "check" | "lint" | "verify"
        )
    }) {
        return false;
    }
    segments
        .iter()
        .any(|s| matches!(*s, "deploy" | "release" | "publish"))
}

fn first_positional_index(args_raw: &[String], value_flags: &[&str]) -> Option<usize> {
    let mut i = 0usize;
    while i < args_raw.len() {
        let tok = args_raw[i].as_str();
        if tok == "--" {
            return (i + 1 < args_raw.len()).then_some(i + 1);
        }
        if value_flags.contains(&tok) && i + 1 < args_raw.len() {
            i += 2;
            continue;
        }
        if tok.starts_with('-') {
            i += 1;
            continue;
        }
        return Some(i);
    }
    None
}

fn strip_deno_package_specifier(target: &str) -> Option<String> {
    let lower = target.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("npm:")
        .or_else(|| lower.strip_prefix("jsr:"))?;
    if rest.is_empty() {
        return None;
    }
    // Strip optional scope/subpath/version:
    // - `npm:wrangler@3` -> `wrangler`
    // - `npm:firebase-tools/bin/firebase` -> `firebase-tools`
    // - `npm:@scope/pkg@1.0/bin` -> `pkg`
    let pkg_part = if let Some(after_at) = rest.strip_prefix('@') {
        let (_, scoped_rest) = after_at.split_once('/')?;
        let before_slash = scoped_rest.split('/').next().unwrap_or(scoped_rest);
        before_slash.split('@').next().unwrap_or(before_slash)
    } else {
        let before_slash = rest.split('/').next().unwrap_or(rest);
        before_slash.split('@').next().unwrap_or(before_slash)
    };
    (!pkg_part.is_empty()).then(|| pkg_part.to_string())
}

fn first_positional_script_indicates_release_or_deploy(
    args_raw: &[String],
    value_flags: &[&str],
) -> bool {
    first_positional_index(args_raw, value_flags)
        .is_some_and(|idx| script_path_indicates_release_or_deploy(&args_raw[idx]))
}

/// Round-30 Spec P1-6, Round-32 Spec P1-5/P1-6, Round-33 Spec P1-4, & Round-34 Spec P1-3: Check
/// BOTH the parsed script name AND every non-option target before trailing script `--` args,
/// distinguishing possible flag-value tokens (including explicit `true`/`false` after boolean
/// flags like `npm run --if-present true -- deploy`) from confirmed positional script targets!
fn pm_run_args_invoke_deploy_or_release(pm: &str, args_raw: &[String]) -> bool {
    if skip_pm_run_script_flags(pm, args_raw).first().is_some_and(|s| {
        is_deploy_or_release_script_name(&s.to_ascii_lowercase())
            || (pm == "bun" && script_path_indicates_release_or_deploy(s))
    }) {
        return true;
    }
    let mut saw_confirmed_target = false;
    let mut prev_possible_val_flag = false;
    let mut prev_any_bare_flag = false;
    for tok in args_raw {
        if tok == "--" {
            if saw_confirmed_target {
                break;
            }
            prev_possible_val_flag = false;
            prev_any_bare_flag = false;
            continue;
        }
        if tok.starts_with('-') {
            prev_any_bare_flag = !tok.contains('=');
            prev_possible_val_flag = prev_any_bare_flag && !is_known_pm_boolean_flag(tok);
            continue;
        }
        if tok.contains("://") {
            prev_possible_val_flag = false;
            prev_any_bare_flag = false;
            continue;
        }
        if pm == "bun" && script_path_indicates_release_or_deploy(tok) {
            return true;
        }
        let is_bool_flag_val = prev_any_bare_flag
            && (tok.eq_ignore_ascii_case("true") || tok.eq_ignore_ascii_case("false"));
        let is_confirmed = !prev_possible_val_flag && !is_bool_flag_val;
        prev_possible_val_flag = false;
        prev_any_bare_flag = false;
        if tok.starts_with('/') || tok.starts_with("./") || tok.starts_with("../") {
            if is_confirmed {
                saw_confirmed_target = true;
            }
            continue;
        }
        if is_confirmed {
            saw_confirmed_target = true;
        }
        if is_deploy_or_release_script_name(&tok.to_ascii_lowercase()) {
            return true;
        }
    }
    false
}

fn skip_pm_run_script_flags<'a>(pm: &str, args_raw: &'a [String]) -> &'a [String] {
    let value_flags: &[&str] = match pm {
        "npm" => &[
            "-w",
            "--workspace",
            "--prefix",
            "-C",
            "--script-shell",
            "--loglevel",
            "--userconfig",
            "--cache",
        ],
        "pnpm" => &[
            "-F",
            "--filter",
            "--filter-prod",
            "-C",
            "--dir",
            "--workspace-concurrency",
            "--config",
            "--registry",
            "--loglevel",
        ],
        "yarn" => &["--cwd", "--filter"],
        "bun" => &["--cwd", "--filter", "-c", "--config"],
        _ => &[],
    };
    skip_leading_cli_flags(args_raw, value_flags)
}

fn is_deploy_or_release_script_name(script_name: &str) -> bool {
    let s = script_name.trim().to_ascii_lowercase();
    if s.contains("gh-deploy") || s.contains("gh-pages") {
        return true;
    }
    // Round-40 Spec P1-6 & Round-41 Spec P1-3: Tokenize package script names across ALL
    // non-alphanumeric delimiters (`-`, `_`, `:`, `.`, `/`) and inspect verb order:
    // - Explicit `dry` / `dryrun` markers stay non-release.
    // - The FIRST matching action verb determines classification: a leading delivery verb
    //   (`deploy:test`, `deploy-prod`, `docs:deploy:test`, `release:test`, `publish_npm`,
    //   `push-image`) ALWAYS retains even when followed by a target-environment segment like
    //   `test`, whereas a leading verification verb (`test:deploy`, `test-deploy`,
    //   `check-release`, `lint:release-notes`) stays non-release!
    let segments: Vec<&str> = s
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|seg| !seg.is_empty())
        .collect();
    if segments
        .iter()
        .any(|seg| matches!(*seg, "dry" | "dryrun"))
    {
        return false;
    }
    for seg in &segments {
        if matches!(
            *seg,
            "deploy" | "release" | "publish" | "upload" | "ship" | "promote" | "push" | "distribute"
        ) {
            return true;
        }
        if matches!(
            *seg,
            "test" | "tests" | "spec" | "specs" | "check" | "lint" | "verify"
        ) {
            return false;
        }
    }
    false
}

fn inspect_wrapped_inner_tokens<F>(
    args: &[String],
    inherited_env: &ShellInspectionEnv,
    depth: usize,
    out: &mut ShellInspectionSignals,
    provider_release_hook: &mut F,
) where
    F: FnMut(&str, &[String], &[String], bool) -> bool,
{
    if depth > 8 {
        out.is_release_or_deploy = true;
        out.has_opaque_command = true;
        return;
    }
    let Some((first, rest)) = args.split_first() else {
        return;
    };
    let norm_first = normalize_wrapped_package_tool_name(first.as_str()).to_string();
    let mut tokens = Vec::with_capacity(args.len());
    tokens.push(ShellWordToken {
        text: norm_first.clone(),
        was_quoted: false,
        has_unexpanded_var: false,
        glob_encoded: norm_first,
        has_unquoted_glob: false,
    });
    for a in rest {
        tokens.push(ShellWordToken {
            text: a.clone(),
            was_quoted: true,
            has_unexpanded_var: false,
            glob_encoded: a.clone(),
            has_unquoted_glob: false,
        });
    }
    inspect_single_shell_segment_tokens(
        &tokens,
        false,
        inherited_env,
        depth + 1,
        out,
        provider_release_hook,
    );
}

/// Parse browser targets from `playwright install [flags...] [browsers...]` (Round-19 Spec P1-11).
///
/// - Explicit `chromium` / `chromium-headless-shell` -> `{"playwright-chromium"}`.
/// - Omitted browser arguments (`playwright install` / `playwright install --with-deps`) ->
///   default Playwright browser set `{"playwright-chromium", "playwright-firefox", "playwright-webkit"}`.
/// - Non-chromium browsers (`firefox`, `webkit`, `chrome`, `msedge`) -> corresponding capability.
/// - Unknown flags or unknown browser names -> `None` (fail closed!).
fn parse_playwright_install_browsers(args: &[String]) -> Option<BTreeSet<String>> {
    let mut browsers = BTreeSet::new();
    for raw in args {
        let tok = raw.trim().to_ascii_lowercase();
        if tok.is_empty() {
            continue;
        }
        if tok.starts_with('-') {
            // Round-59 Spec P1-5: `--dry-run` and `--list` do NOT actually install browsers, so
            // they are NEVER accepted as effective browser installations or discardable setup!
            if matches!(
                tok.as_str(),
                "--with-deps" | "--only-shell" | "--no-shell" | "--force"
            ) {
                continue;
            }
            return None;
        }
        match tok.as_str() {
            "chromium" | "chromium-headless-shell" => {
                browsers.insert("playwright-chromium".to_string());
            }
            "firefox" => {
                browsers.insert("playwright-firefox".to_string());
            }
            "webkit" => {
                browsers.insert("playwright-webkit".to_string());
            }
            "chrome" | "chrome-beta" | "chrome-dev" | "chrome-canary" => {
                browsers.insert("playwright-chrome".to_string());
            }
            "msedge" | "msedge-beta" | "msedge-dev" | "msedge-canary" => {
                browsers.insert("playwright-msedge".to_string());
            }
            _ => return None,
        }
    }
    if browsers.is_empty() {
        browsers.insert("playwright-chromium".to_string());
        browsers.insert("playwright-firefox".to_string());
        browsers.insert("playwright-webkit".to_string());
    }
    Some(browsers)
}

/// Inspect `npm exec` / `npx` / `pnpx` / `bunx` / `pnpm exec|dlx` / `yarn exec|dlx` arguments,
/// recursively inspecting `-c <cmd>` / `--call <cmd>` / `--call=<cmd>` (and `pnpm exec -s`)
/// command strings so wrapped release/deploy commands NEVER hide behind package-runner flags
/// (Round-17 Spec P1-4).
#[allow(clippy::too_many_arguments)]
fn inspect_exec_wrapper_args<F>(
    args: &[String],
    args_raw: &[String],
    value_flags: &[&str],
    supports_call_flag: bool,
    supports_shell_mode_flag: bool,
    inherited_env: &ShellInspectionEnv,
    depth: usize,
    out: &mut ShellInspectionSignals,
    provider_release_hook: &mut F,
) where
    F: FnMut(&str, &[String], &[String], bool) -> bool,
{
    if depth > 8 {
        out.is_release_or_deploy = true;
        return;
    }
    let mut i = 0usize;
    let mut shell_mode = false;
    let mut stopped_at_dashdash = false;
    let mut last_flag_was_ambiguous = false;
    let value_short_chars: &[char] = if value_flags.contains(&"-p") {
        &['w', 'p']
    } else {
        &['w']
    };
    while i < args.len() {
        let cur = args[i].as_str();
        if cur == "--" {
            stopped_at_dashdash = true;
            last_flag_was_ambiguous = false;
            i += 1;
            break;
        }
        if is_npm_node_options_flag(cur) || is_npm_node_arg_flag(cur) {
            if let Some(opts) = args_raw.get(i + 1) {
                inspect_raw_node_options_str(opts, out);
                last_flag_was_ambiguous = false;
                i += 2;
                continue;
            }
            out.has_opaque_command = true;
            out.is_release_or_deploy = true;
            return;
        }
        if let Some((flag_name, _)) = cur.split_once('=')
            && (is_npm_node_options_flag(flag_name) || is_npm_node_arg_flag(flag_name))
            && let Some((_, raw_val)) = args_raw.get(i).and_then(|s| s.split_once('='))
        {
            inspect_raw_node_options_str(raw_val, out);
            last_flag_was_ambiguous = false;
            i += 1;
            continue;
        }
        if is_npm_script_shell_flag(cur) {
            if let Some(shell_val) = args_raw.get(i + 1) {
                inspect_npm_script_shell_val(shell_val, out);
                last_flag_was_ambiguous = false;
                i += 2;
                continue;
            }
            inspect_npm_script_shell_val("", out);
            return;
        }
        if let Some((flag_name, _)) = cur.split_once('=')
            && is_npm_script_shell_flag(flag_name)
            && let Some((_, shell_val)) = args_raw.get(i).and_then(|s| s.split_once('='))
        {
            inspect_npm_script_shell_val(shell_val, out);
            last_flag_was_ambiguous = false;
            i += 1;
            continue;
        }
        if supports_call_flag {
            // Round-54 P1-1: Use shared multi-dash `is_npm_call_flag` (`-c`, `--c`, `--cal`,
            // `---call`, both separated and `=` forms) and mark `has_opaque_command = true`!
            if is_npm_call_flag(cur) {
                out.has_opaque_command = true;
                if let Some(cmd_str) = args_raw.get(i + 1) {
                    inspect_shell_script_recursive(
                        cmd_str,
                        false,
                        inherited_env,
                        depth + 1,
                        out,
                        provider_release_hook,
                    );
                    last_flag_was_ambiguous = false;
                    i += 2;
                    continue;
                }
                out.is_release_or_deploy = true;
                return;
            }
            if let Some((flag_name, _)) = cur.split_once('=')
                && is_npm_call_flag(flag_name)
            {
                out.has_opaque_command = true;
                if let Some((_, raw_val)) = args_raw.get(i).and_then(|s| s.split_once('=')) {
                    inspect_shell_script_recursive(
                        raw_val,
                        false,
                        inherited_env,
                        depth + 1,
                        out,
                        provider_release_hook,
                    );
                }
                last_flag_was_ambiguous = false;
                i += 1;
                continue;
            }
            // Round-41 Spec P1-1: Handle clustered short options containing `-c` (e.g.
            // `npm exec -yc='vercel --yes'` or `npx -yc 'vercel --yes'`)!
            if let Some((maybe_cmd, consumed_next)) = extract_npm_short_cluster_call(
                args_raw[i].as_str(),
                args_raw.get(i + 1).map(String::as_str),
                value_short_chars,
            ) {
                out.has_opaque_command = true;
                if let Some(cmd_str) = maybe_cmd {
                    inspect_shell_script_recursive(
                        cmd_str,
                        false,
                        inherited_env,
                        depth + 1,
                        out,
                        provider_release_hook,
                    );
                } else {
                    out.is_release_or_deploy = true;
                    return;
                }
                last_flag_was_ambiguous = false;
                i += if consumed_next { 2 } else { 1 };
                continue;
            }
        }
        if supports_shell_mode_flag && matches!(cur, "-s" | "--shell-mode") {
            shell_mode = true;
            last_flag_was_ambiguous = false;
            i += 1;
            continue;
        }
        if let Some(short_cluster) = cur.strip_prefix('-') {
            if let Some((flag_part, _)) = cur.split_once('=') {
                if !value_flags.contains(&flag_part) && !is_known_npm_boolean_flag(flag_part) {
                    out.has_opaque_command = true;
                }
                last_flag_was_ambiguous = false;
                i += 1;
            } else if value_flags.contains(&cur) && i + 1 < args.len() {
                last_flag_was_ambiguous = false;
                i += 2;
            } else if is_known_npm_boolean_flag(cur)
                || (!short_cluster.starts_with('-')
                    && short_cluster.len() > 1
                    && short_cluster.chars().all(|ch| {
                        matches!(ch, 'y' | 'q' | 's' | 'v' | 'g' | 'l')
                            || (ch == 'p' && !value_flags.contains(&"-p"))
                    }))
            {
                // Round-40 Spec P2-2 & Round-41 Spec P2-1: Known boolean flags of `npm exec`/`npx`
                // (including `--no-audit`, `--no-fund`, `--yes`, pure boolean short clusters like
                // `-yq`, plus optional explicit `true`/`false` literal argument) resolve cleanly
                // without triggering speculative scanning of `eslint` targets!
                last_flag_was_ambiguous = false;
                if args
                    .get(i + 1)
                    .is_some_and(|n| n == "true" || n == "false")
                {
                    i += 2;
                } else {
                    i += 1;
                }
            } else {
                out.has_opaque_command = true;
                last_flag_was_ambiguous = true;
                i += 1;
            }
        } else {
            break;
        }
    }
    if let Some(tool) = args_raw.get(i) {
        if shell_mode {
            inspect_shell_script_recursive(
                tool.as_str(),
                false,
                inherited_env,
                depth + 1,
                out,
                provider_release_hook,
            );
        } else {
            inspect_wrapped_inner_tokens(
                &args_raw[i..],
                inherited_env,
                depth,
                out,
                provider_release_hook,
            );
        }
    }
    // Round-34 Spec P1-4, Round-35 Spec P1-5, Round-39 Spec P2-2, & Round-40 Spec P2-2: Only run
    // the speculative post-flag scan when an UNKNOWN bare `-flag` (with ambiguous arity) preceded
    // `args[i]` WITHOUT an explicit `--` separator — never after known boolean flags like `--yes`
    // (`npm exec --yes eslint scripts/deploy.js`) or after explicit `--`!
    if !stopped_at_dashdash && last_flag_was_ambiguous && !out.is_release_or_deploy {
        let mut j = i + 1;
        while j < args.len() && !out.is_release_or_deploy {
            let tok = args[j].as_str();
            if tok == "--" {
                if j + 1 < args_raw.len() {
                    inspect_wrapped_inner_tokens(
                        &args_raw[j + 1..],
                        inherited_env,
                        depth,
                        out,
                        provider_release_hook,
                    );
                }
                break;
            }
            if is_npm_node_options_flag(tok) || is_npm_node_arg_flag(tok) {
                if let Some(opts) = args_raw.get(j + 1) {
                    inspect_raw_node_options_str(opts, out);
                    j += 2;
                    continue;
                }
                out.has_opaque_command = true;
                out.is_release_or_deploy = true;
                return;
            }
            if let Some((flag_name, _)) = tok.split_once('=')
                && (is_npm_node_options_flag(flag_name) || is_npm_node_arg_flag(flag_name))
                && let Some((_, raw_val)) = args_raw.get(j).and_then(|s| s.split_once('='))
            {
                inspect_raw_node_options_str(raw_val, out);
                j += 1;
                continue;
            }
            if is_npm_script_shell_flag(tok) {
                if let Some(shell_val) = args_raw.get(j + 1) {
                    inspect_npm_script_shell_val(shell_val, out);
                    j += 2;
                    continue;
                }
                inspect_npm_script_shell_val("", out);
                return;
            }
            if let Some((flag_name, _)) = tok.split_once('=')
                && is_npm_script_shell_flag(flag_name)
                && let Some((_, shell_val)) = args_raw.get(j).and_then(|s| s.split_once('='))
            {
                inspect_npm_script_shell_val(shell_val, out);
                j += 1;
                continue;
            }
            if supports_call_flag {
                if is_npm_call_flag(tok) {
                    out.has_opaque_command = true;
                    if let Some(cmd_str) = args_raw.get(j + 1) {
                        inspect_shell_script_recursive(
                            cmd_str,
                            false,
                            inherited_env,
                            depth + 1,
                            out,
                            provider_release_hook,
                        );
                        j += 2;
                        continue;
                    }
                    out.is_release_or_deploy = true;
                    return;
                }
                if let Some((flag_name, _)) = tok.split_once('=')
                    && is_npm_call_flag(flag_name)
                {
                    out.has_opaque_command = true;
                    if let Some((_, raw_val)) = args_raw.get(j).and_then(|s| s.split_once('=')) {
                        inspect_shell_script_recursive(
                            raw_val,
                            false,
                            inherited_env,
                            depth + 1,
                            out,
                            provider_release_hook,
                        );
                    }
                    j += 1;
                    continue;
                }
                if let Some((maybe_cmd, consumed_next)) = extract_npm_short_cluster_call(
                    args_raw[j].as_str(),
                    args_raw.get(j + 1).map(String::as_str),
                    value_short_chars,
                ) {
                    if let Some(cmd_str) = maybe_cmd {
                        inspect_shell_script_recursive(
                            cmd_str,
                            false,
                            inherited_env,
                            depth + 1,
                            out,
                            provider_release_hook,
                        );
                    } else {
                        out.is_release_or_deploy = true;
                        return;
                    }
                    j += if consumed_next { 2 } else { 1 };
                    continue;
                }
            }
            if !tok.starts_with('-') {
                inspect_wrapped_inner_tokens(
                    &args_raw[j..],
                    inherited_env,
                    depth,
                    out,
                    provider_release_hook,
                );
            }
            j += 1;
        }
    }
}

/// Normalize Docker `--build-arg` / `build-args` entries with **last-writer-wins** semantics per
/// argument key (Round-10 P1-7):
/// - Distinct keys (`A=1`, `B=2`) canonicalize identically regardless of declaration order.
/// - Repeated keys (`MODE=full`, `MODE=smoke`) resolve strictly to the effective final value
///   (`MODE=smoke`), NEVER conflating `MODE=full MODE=smoke` with `MODE=smoke MODE=full`!
fn normalize_docker_build_args(raw: &[String]) -> Vec<String> {
    let mut effective: BTreeMap<String, String> = BTreeMap::new();
    for entry in raw {
        let key = entry
            .split_once('=')
            .map(|(k, _)| k.to_string())
            .unwrap_or_else(|| entry.clone());
        effective.insert(key, entry.clone());
    }
    effective.into_values().collect()
}

/// Normalize Docker `--build-context` / `build-contexts` entries with Buildx-compatible reference
/// normalization (trim, lowercase, strip familiar `docker.io/library/` / `index.docker.io/library/`
/// / `library/` prefixes and trailing `:latest`) and **last-writer-wins** semantics per context
/// name, failing closed (`None` -> `Unsupported`) on any remaining registry/tag/digest-qualified
/// context name (`/` / `:` / `@`) so ambiguous Buildx aliases can never collide
/// (Round-17 Spec P1-6, Round-18 Spec P1-7, Round-19 Spec P1-8).
fn normalize_docker_build_contexts(raw: &[String]) -> Option<Vec<String>> {
    let mut named: BTreeMap<String, String> = BTreeMap::new();
    let mut unnamed: Vec<String> = Vec::new();
    for entry in raw {
        if entry.trim().is_empty() {
            continue;
        }
        // Round-32 Spec P1-3: Split on `=` BEFORE trimming so context values preserve exact
        // verbatim whitespace (`assets=./dist ` != `assets=./dist`), normalizing ONLY the
        // context identifier on the left of `=`!
        if let Some((name, value)) = entry.split_once('=') {
            let mut k = name.trim().to_ascii_lowercase();
            if let Some(rest) = k
                .strip_prefix("docker.io/library/")
                .or_else(|| k.strip_prefix("index.docker.io/library/"))
                .or_else(|| k.strip_prefix("library/"))
            {
                k = rest.to_string();
            }
            if let Some(base) = k.strip_suffix(":latest")
                && !base.is_empty()
            {
                k = base.to_string();
            }
            if k.is_empty() || k.contains('/') || k.contains(':') || k.contains('@') {
                return None;
            }
            named.insert(k.clone(), format!("{k}={value}"));
        } else {
            unnamed.push(entry.clone());
        }
    }
    let mut out: Vec<String> = named.into_values().collect();
    out.extend(unnamed);
    Some(out)
}

#[allow(clippy::too_many_arguments)]
fn classify_supported_simple_command(
    cmd_text: &str,
    cwd: &mut String,
    active_env: &mut BTreeMap<String, String>,
    shell_local_vars: &mut BTreeMap<String, String>,
    exported_var_names: &mut BTreeSet<String>,
    unset_env_vars: &mut BTreeSet<String>,
    errexit_active: &mut bool,
    git_head_mutated: &mut bool,
    preceding_playwright_browsers: &mut BTreeSet<String>,
    if_cond: Option<&str>,
    out: &mut Vec<ExtractedResponsibility>,
) -> SupportedCommandOutcome {
    let Ok(parsed_words) = tokenize_shell_words(cmd_text) else {
        return SupportedCommandOutcome::Unsupported;
    };
    if parsed_words.is_empty() {
        return SupportedCommandOutcome::ShellStateOnly;
    }
    // Round-8 P1-4: Fail closed on ANY unexpanded shell variable reference (`$VAR`, `${VAR}`,
    // `$1`, `$@`, etc. outside single quotes) so `FILTER=full; cargo test "$FILTER"` and
    // `FILTER=smoke; cargo test "$FILTER"` can NEVER alias!
    if parsed_words.iter().any(|w| w.has_unexpanded_var) {
        return SupportedCommandOutcome::Unsupported;
    }
    let words: Vec<String> = parsed_words.iter().map(|w| w.text.clone()).collect();
    let word_glob_encoded: Vec<String> =
        parsed_words.iter().map(|w| w.glob_encoded.clone()).collect();
    let word_has_unquoted_glob: Vec<bool> =
        parsed_words.iter().map(|w| w.has_unquoted_glob).collect();

    let mut idx = 0usize;
    let mut cmd_env = active_env.clone();
    let mut cmd_unset = unset_env_vars.clone();
    let mut cmd_local = shell_local_vars.clone();
    let mut leading_assignments: Vec<(String, String)> = Vec::new();
    // 1. Consume leading shell `KEY=VAL` assignments before any wrapper or command.
    //    Round-22 Spec P1-2: Reject ANY assignment whose value contains unquoted tilde/glob
    //    expansion (`CONFIG=~/ci`, `PATH=~/a:~/b`) fail-closed (`Unsupported`) so unquoted
    //    `CONFIG=~/ci` NEVER collides with quoted `CONFIG='~/ci'`!
    while idx < words.len() && is_shell_env_assignment(&words[idx]) {
        if word_has_unquoted_glob[idx] {
            return SupportedCommandOutcome::Unsupported;
        }
        if let Some((k, v)) = words[idx].split_once('=') {
            cmd_env.insert(k.to_string(), v.to_string());
            cmd_unset.remove(k);
            cmd_local.remove(k);
            leading_assignments.push((k.to_string(), v.to_string()));
        }
        idx += 1;
    }

    if idx >= words.len() {
        // Round-6 P1-5, Round-15 Spec P1-6, & Round-20 Spec P1-2: Track exported vs shell-local
        // standalone assignments separately!
        // - If `k` is currently exported (`exported_var_names.contains(&k)`), update `active_env`
        //   and clear `shell_local_vars`/`unset_env_vars`.
        // - Otherwise update `shell_local_vars` ONLY (preserving `active_env` and `unset_env_vars`),
        //   so ALL THREE stay strictly distinct:
        //   `RUN_INTEGRATION=1 ./verify` (`env[...]`)
        //   != `unset RUN_INTEGRATION && RUN_INTEGRATION=1 && ./verify` (`unset[...]|local[...]`)
        //   != `./verify` (baseline)
        //   AND `PLAYWRIGHT_BROWSERS_PATH=./alternate && npm run test:e2e` (`local[...]`)
        //   != `npm run test:e2e`!
        for (k, v) in leading_assignments {
            if exported_var_names.contains(&k) {
                active_env.insert(k.clone(), v);
                shell_local_vars.remove(&k);
                unset_env_vars.remove(&k);
            } else {
                shell_local_vars.insert(k, v);
            }
        }
        return SupportedCommandOutcome::ShellStateOnly;
    }

    // 2. Round-9 P1-3/P1-7 & Round-10 P1-3/P1-4: Unwrap nested canonical `command` and `env`
    //    wrappers in ONE bounded loop (max depth 8), using EXACT case-sensitive identity:
    //    - Positive `env` unwrap ONLY for bare `"env"` or `"/usr/bin/env"` (NEVER `./scripts/env`
    //      or uppercase `"ENV"`!).
    //    - Positive `command` unwrap ONLY for bare `"command"` (NEVER `./scripts/command` or `"COMMAND"`!).
    //    - Sets `externally_wrapped = true` whenever `env` is unwrapped so `env set -e` cannot
    //      mutate parent shell state.
    const MAX_WRAPPER_DEPTH: usize = 8;
    let mut ext_wrapper_chain: Vec<String> = Vec::new();
    let mut wrapper_depth = 0usize;
    while idx < words.len() {
        let w = words[idx].as_str();
        if w == "env" || w == "/usr/bin/env" {
            wrapper_depth += 1;
            if wrapper_depth > MAX_WRAPPER_DEPTH {
                return SupportedCommandOutcome::Unsupported;
            }
            ext_wrapper_chain.push(w.to_string());
            idx += 1;
            // Support `[env|/usr/bin/env] KEY=VAL ... <cmd>` (reject unrecognized flags like `-i`/`-u` fail-closed!)
            while idx < words.len() {
                let ew = words[idx].as_str();
                if is_shell_env_assignment(ew) {
                    if word_has_unquoted_glob[idx] {
                        return SupportedCommandOutcome::Unsupported;
                    }
                    if let Some((k, v)) = ew.split_once('=') {
                        cmd_env.insert(k.to_string(), v.to_string());
                        cmd_unset.remove(k);
                        cmd_local.remove(k);
                    }
                    idx += 1;
                } else if ew == "--" {
                    idx += 1;
                    break;
                } else if ew.starts_with('-') {
                    return SupportedCommandOutcome::Unsupported;
                } else {
                    break;
                }
            }
            if idx >= words.len() {
                return SupportedCommandOutcome::Unsupported;
            }
        } else if ext_wrapper_chain.is_empty() && w == "command" {
            wrapper_depth += 1;
            if wrapper_depth > MAX_WRAPPER_DEPTH {
                return SupportedCommandOutcome::Unsupported;
            }
            let mut next = idx + 1;
            let mut is_lookup_probe = false;
            let mut uses_default_path = false;
            while next < words.len() {
                let flag = words[next].as_str();
                if flag == "--" {
                    next += 1;
                    break;
                }
                if !flag.starts_with('-') || flag == "-" {
                    break;
                }
                if flag == "-v" || flag == "-V" {
                    is_lookup_probe = true;
                    next += 1;
                } else if flag == "-p" {
                    uses_default_path = true;
                    next += 1;
                } else if flag.starts_with('-')
                    && flag.len() > 2
                    && flag[1..].chars().all(|c| matches!(c, 'p' | 'v' | 'V'))
                {
                    if flag.contains('p') {
                        uses_default_path = true;
                    }
                    if flag.contains('v') || flag.contains('V') {
                        is_lookup_probe = true;
                    }
                    next += 1;
                } else {
                    return SupportedCommandOutcome::Unsupported;
                }
            }
            if is_lookup_probe {
                if !ext_wrapper_chain.is_empty() || next >= words.len() {
                    return SupportedCommandOutcome::Unsupported;
                }
                // Round-16 Spec P1-3: NEVER silently discard `command -v`/`command -V` executable
                // availability probes! Emit an explicit ordered responsibility so
                // `command -v protoc && cargo test` NEVER matches `cargo test` alone!
                let probe_args = normalize_args_preserving_order(
                    &words[idx + 1..],
                    &word_glob_encoded[idx + 1..],
                    &[],
                );
                let has_env_overrides = cmd_env != default_inherited_runner_env()
                    || !cmd_unset.is_empty()
                    || !cmd_local.is_empty();
                let body = format!("exe_probe:command|{}", encode_structured_argv(&probe_args));
                let (kind, tagged) = if *git_head_mutated {
                    (ResponsibilityKind::Other, format!("mutated_git_ref:{body}"))
                } else if has_env_overrides {
                    (ResponsibilityKind::Other, body)
                } else {
                    (ResponsibilityKind::ExeProbe, body)
                };
                insert_responsibility(
                    out,
                    kind,
                    cwd,
                    &cmd_env,
                    &cmd_unset,
                    &cmd_local,
                    if_cond,
                    tagged,
                );
                return SupportedCommandOutcome::CommandExecuted;
            }
            // Round-42 Spec P1-2: `command -p <cmd>` searches the POSIX default `PATH`, which can
            // resolve a completely different binary than bare `<cmd>` — NEVER strip `-p` as
            // equivalent! Fail closed as `Unsupported`.
            if uses_default_path || next >= words.len() {
                return SupportedCommandOutcome::Unsupported;
            }
            idx = next;
        } else {
            break;
        }
    }

    let externally_wrapped = !ext_wrapper_chain.is_empty();
    let ext_wrapper_prefix: Option<String> = if externally_wrapped {
        Some(format!("ext({})", ext_wrapper_chain.join(",")))
    } else {
        None
    };

    let slice = &words[idx..];
    let slice_unquoted_glob = &word_has_unquoted_glob[idx..];
    // Round-20 Spec P1-4: Fail closed if the executable token itself contains unquoted shell
    // pathname expansion metacharacters (`*`, `?`, `[`, `]`, leading `~`) — exempting only exact
    // bare POSIX test builtin `"["` (whose single `[` has no matching `]` bracket glob)!
    if slice_unquoted_glob[0] && words[idx] != "[" {
        return SupportedCommandOutcome::Unsupported;
    }
    let exe = slice[0].as_str();
    let exe_has_slash = exe.contains('/');
    // Round-8 P1-3, Round-9 P1-6, & Round-10 P1-3/P1-4:
    // - Use `exe_base_lower` STRICTLY for conservative hazard/rejection checks (`git` mutation,
    //   subshells `sh`/`bash`, control flow).
    // - Use EXACT case-sensitive `exe` (with `!exe_has_slash`) for ALL positive shell-state
    //   builtins (`set`, `export`, `unset`, `cd`) and canonical verification tools so `SET -e`
    //   NEVER enables errexit and `./scripts/env cargo test` / `./scripts/cargo test` NEVER alias
    //   canonical tools!
    let exe_base_lower = exe.rsplit('/').next().unwrap_or(exe).to_ascii_lowercase();

    // Round-10 P1-4 & Round-11 P1-3: Fail closed AND taint `*git_head_mutated = true` whenever ANY
    // non-`git` wrapper or command (e.g. `timeout 60 git checkout HEAD~1`, `nice -n 10 git reset`,
    // `time git switch`, `xvfb-run git ...`, `./scripts/env git ...`) invokes `git` in its
    // arguments — including during `[preflight]` and `prep_commands`!
    if exe_base_lower != "git"
        && !matches!(exe, "echo" | "printf" | "/bin/echo" | "/usr/bin/printf")
        && slice[1..]
            .iter()
            .any(|arg| arg.rsplit('/').next().unwrap_or(arg).eq_ignore_ascii_case("git"))
    {
        *git_head_mutated = true;
        return SupportedCommandOutcome::Unsupported;
    }

    // Round-7 P1-3 & Round-8 P1-3: Reject ALL compound control-flow keywords, terminating
    // statements, dynamic evaluation, sub-shells (`sh`/`bash`), negation, and traps fail-closed!
    if matches!(
        exe_base_lower.as_str(),
        "if" | "then"
            | "elif"
            | "else"
            | "fi"
            | "case"
            | "esac"
            | "for"
            | "while"
            | "until"
            | "select"
            | "do"
            | "done"
            | "function"
            | "exit"
            | "return"
            | "exec"
            | "eval"
            | "source"
            | "."
            | "trap"
            | "!"
            | "false"
            | "sh"
            | "bash"
            | "zsh"
            | "dash"
            | "ksh"
            | "ash"
    ) {
        return SupportedCommandOutcome::Unsupported;
    }

    // Round-9 P1-3, Round-10 P1-3, Round-21 Spec P1-1, & Round-23 Spec P1-2: External wrappers
    // (`env`), path-qualified invocations (`/usr/bin/set`), case-mismatched names (`SET -e`), OR
    // assignment-prefixed invocations (`CI=false export CI`, `CI=false :`) on state-changing or
    // POSIX special builtins (`set`, `export`, `unset`, `cd`, `:`) MUST fail closed as `Unsupported`!
    if matches!(exe_base_lower.as_str(), "set" | "export" | "unset" | "cd" | ":")
        && (externally_wrapped
            || exe_has_slash
            || exe != exe_base_lower
            || !leading_assignments.is_empty())
    {
        return SupportedCommandOutcome::Unsupported;
    }

    // Round-8 P1-1 & Round-10 P1-3: Restrict exact lowercase `set` STRICTLY to explicit
    // allowlisted safe forms (`set -e`, `set -o errexit`, `set -eo pipefail`, `set -euo pipefail`,
    // `set -eu`, `set -u`, `set -o pipefail`, and combinations thereof). Fail closed on `set -n`,
    // `set -- -e`, `set +e`, `set -x`, `SET -e`, or ANY other `set` invocation!
    if exe == "set" {
        let args = &slice[1..];
        if args.is_empty() {
            return SupportedCommandOutcome::Unsupported;
        }
        let mut j = 0usize;
        let mut enables_errexit = false;
        while j < args.len() {
            match args[j].as_str() {
                "-e" | "-eu" | "-ue" => {
                    enables_errexit = true;
                    j += 1;
                }
                "-u" => {
                    j += 1;
                }
                "-o" => match args.get(j + 1).map(String::as_str) {
                    Some("errexit") => {
                        enables_errexit = true;
                        j += 2;
                    }
                    Some("pipefail") | Some("nounset") => {
                        j += 2;
                    }
                    _ => return SupportedCommandOutcome::Unsupported,
                },
                "-eo" | "-euo" | "-ueo" => match args.get(j + 1).map(String::as_str) {
                    Some("pipefail") => {
                        enables_errexit = true;
                        j += 2;
                    }
                    _ => return SupportedCommandOutcome::Unsupported,
                },
                "-uo" => match args.get(j + 1).map(String::as_str) {
                    Some("pipefail") => {
                        j += 2;
                    }
                    _ => return SupportedCommandOutcome::Unsupported,
                },
                _ => return SupportedCommandOutcome::Unsupported,
            }
        }
        if enables_errexit {
            *errexit_active = true;
        }
        return SupportedCommandOutcome::ShellStateOnly;
    }

    // Track persistent top-level exact lowercase `export KEY=VAL`, `export KEY`, and `unset KEY`
    // (Round-14 Spec P1-8, Round-15 Spec P1-6, Round-20 Spec P1-2).
    if exe == "export" {
        if slice_unquoted_glob[1..].iter().any(|&g| g) {
            return SupportedCommandOutcome::Unsupported;
        }
        for arg in &slice[1..] {
            if arg.starts_with('-') {
                return SupportedCommandOutcome::Unsupported;
            }
            if let Some((k, v)) = arg.split_once('=')
                && is_shell_env_assignment(arg)
            {
                shell_local_vars.remove(k);
                active_env.insert(k.to_string(), v.to_string());
                exported_var_names.insert(k.to_string());
                unset_env_vars.remove(k);
            } else if is_valid_shell_var_name(arg) {
                exported_var_names.insert(arg.clone());
                if let Some(existing_val) = shell_local_vars.remove(arg) {
                    active_env.insert(arg.clone(), existing_val);
                    unset_env_vars.remove(arg);
                }
            } else {
                return SupportedCommandOutcome::Unsupported;
            }
        }
        return SupportedCommandOutcome::ShellStateOnly;
    }
    if exe == "unset" {
        if slice_unquoted_glob[1..].iter().any(|&g| g) {
            return SupportedCommandOutcome::Unsupported;
        }
        for arg in &slice[1..] {
            if arg.starts_with('-') {
                return SupportedCommandOutcome::Unsupported;
            }
            shell_local_vars.remove(arg);
            active_env.remove(arg);
            exported_var_names.remove(arg);
            // Round-14 Spec P1-8: Record explicit `unset <VAR>` even when `<VAR>` was absent from
            // the modeled map so `unset CI && ./scripts/verify.sh` or `unset FOO && cmd` NEVER
            // aliases `cmd` without `unset`!
            unset_env_vars.insert(arg.clone());
        }
        return SupportedCommandOutcome::ShellStateOnly;
    }

    // Round-8 P1-5, Round-10 P1-3, & Round-20 Spec P1-4: Sound working-directory transitions
    // (exact lowercase `cd`)! Reject bare `cd`, `cd -`, absolute `/...`, `~...`, `..` escaping
    // repo root, unquoted shell globs, or extra flags!
    if exe == "cd" {
        if slice_unquoted_glob[1..].iter().any(|&g| g) {
            return SupportedCommandOutcome::Unsupported;
        }
        let dir = match slice.len() {
            2 if !slice[1].starts_with('-') => slice[1].as_str(),
            3 if slice[1] == "--" => slice[2].as_str(),
            _ => return SupportedCommandOutcome::Unsupported,
        };
        // Round-39 Spec P1-6: Per POSIX `sh`/`bash`, when `CDPATH` is set and non-empty (from
        // inherited workflow/job/step `env:`, `export CDPATH=...`, or local `CDPATH=...`), ANY
        // relative `cd` target not beginning with `./` or `../` (and not `.` or `..`) consults
        // `CDPATH` and can resolve to a completely different directory! Fail closed!
        let effective_cdpath = shell_local_vars
            .get("CDPATH")
            .or_else(|| cmd_env.get("CDPATH"))
            .or_else(|| active_env.get("CDPATH"));
        if effective_cdpath.is_some_and(|v| !v.is_empty())
            && !(dir == "." || dir == ".." || dir.starts_with("./") || dir.starts_with("../"))
        {
            return SupportedCommandOutcome::Unsupported;
        }
        let Some(next_cwd) = apply_cd_dir(cwd, dir) else {
            return SupportedCommandOutcome::Unsupported;
        };
        let reenters_fs = dir.split('/').any(|seg| !seg.is_empty() && seg != ".");
        *cwd = next_cwd;
        return SupportedCommandOutcome::CdExecuted { reenters_fs };
    }

    let head_already_mutated = *git_head_mutated;
    // Round-19 Spec P1-5 & Round-20 Spec P1-2: Require ZERO inline/accumulated/local environment
    // overrides (compared to the baseline runner environment) before assigning a safe preparation
    // `ResponsibilityKind` (`PosixTest` / `ExeProbe` / `CargoFetchLocked`), so
    // `PATH=... cargo fetch --locked` or `FOO=1 && cargo fetch --locked` ALWAYS fails closed!
    let has_env_overrides = cmd_env != default_inherited_runner_env()
        || !cmd_unset.is_empty()
        || !cmd_local.is_empty();
    let emit_with_kind = |out: &mut Vec<ExtractedResponsibility>,
                          kind: ResponsibilityKind,
                          cwd: &str,
                          if_cond: Option<&str>,
                          body: String| {
        // Round-43 Standards P1-1: Environment overrides and prior git mutations strip ONLY
        // safe-preparation privileges (`PosixTest`/`ExeProbe`/`CargoFetchLocked` -> `Other`);
        // they NEVER downgrade `UnsupportedBarrier` or `UnrecognizedExternalCommand` opacity!
        let preserve_opaque = |k: ResponsibilityKind| {
            if matches!(
                k,
                ResponsibilityKind::UnsupportedBarrier
                    | ResponsibilityKind::UnrecognizedExternalCommand
            ) {
                k
            } else {
                ResponsibilityKind::Other
            }
        };
        // Round-61 Spec P1-4 & Round-62 Spec P1-6: Tag ALL externally wrapped commands with the
        // exact wrapper executable chain (`ext(env):...` vs `ext(/usr/bin/env):...`) so an
        // external PATH lookup NEVER collides with a bare POSIX shell builtin AND `PATH=/bin env
        // pwd` NEVER collides with `PATH=/bin /usr/bin/env pwd`!
        let wrapped_body = match ext_wrapper_prefix.as_deref() {
            Some(prefix) => format!("{prefix}:{body}"),
            None => body,
        };
        let (effective_kind, tagged) = if head_already_mutated {
            (preserve_opaque(kind), format!("mutated_git_ref:{wrapped_body}"))
        } else if has_env_overrides || externally_wrapped {
            (preserve_opaque(kind), wrapped_body)
        } else {
            (kind, wrapped_body)
        };
        insert_responsibility(
            out,
            effective_kind,
            cwd,
            &cmd_env,
            &cmd_unset,
            &cmd_local,
            if_cond,
            tagged,
        );
    };
    let emit = |out: &mut Vec<ExtractedResponsibility>,
                cwd: &str,
                if_cond: Option<&str>,
                body: String| {
        emit_with_kind(out, ResponsibilityKind::Other, cwd, if_cond, body);
    };

    // Round-7 P1-4 & Round-8 P1-3/P1-6 & Round-9 P1-6: Check `exe_base_lower == "git"` for
    // conservative revision mutation tracking (so `/usr/bin/git checkout HEAD~1` sets
    // `*git_head_mutated = true`), while ONLY emitting canonical `git:<argv>` when `!exe_has_slash`!
    if exe_base_lower == "git" {
        let parsed_git = parse_git_subcommand(&slice[1..]);
        let is_read_only = match parsed_git.as_ref() {
            Some((sub, rest)) => {
                matches!(
                    sub.as_str(),
                    "status"
                        | "diff"
                        | "grep"
                        | "rev-parse"
                        | "log"
                        | "describe"
                        | "show"
                        | "ls-files"
                        | "ls-tree"
                        | "cat-file"
                ) || (sub == "config"
                    && rest
                        .iter()
                        .any(|a| matches!(a.as_str(), "--get" | "--get-all" | "--list" | "-l")))
            }
            None => false,
        };
        if !is_read_only {
            *git_head_mutated = true;
        }
        let slice_quoted = &word_glob_encoded[idx..];
        let rest = normalize_args_preserving_order(&slice[1..], &slice_quoted[1..], &[]);
        if !exe_has_slash && exe == "git" {
            let sig = if rest.is_empty() {
                "git:<empty>".to_string()
            } else {
                format!("git:{}", encode_structured_argv(&rest))
            };
            emit(out, cwd, if_cond, sig);
        } else {
            let norm_exe = normalize_generic_executable(exe);
            let mut full_argv = Vec::with_capacity(1 + rest.len());
            full_argv.push(norm_exe.to_string());
            full_argv.extend(rest);
            let sig = format!("cmd:{}", encode_structured_argv(&full_argv));
            emit(out, cwd, if_cond, sig);
        }
        return SupportedCommandOutcome::CommandExecuted;
    }

    let slice_quoted = &word_glob_encoded[idx..];

    // Round-12 P1-3: Bash `[[ ... ]]` has quote-sensitive pattern/regex semantics and is NOT
    // POSIX `sh` (`test` / `[`)! Fail closed (`Unsupported`) so `[[ production != prod* ]]`
    // NEVER aliases POSIX `test production != 'prod*'`!
    if !exe_has_slash && exe == "[[" {
        return SupportedCommandOutcome::Unsupported;
    }

    // Round-4 P1-2, Round-8 P1-2, Round-9 P1-6, Round-10 P1-3, Round-13 P1-1, Round-26 Spec P1-7,
    // & Round-59 Spec P1-2: Preserve exact lowercase POSIX shell builtin `test` / `[ ... ]` ONLY
    // when NOT externally wrapped (`!externally_wrapped`)! Externally wrapped `env PATH=./checks
    // test -f Cargo.toml` falls through to emit a distinct `cmd:["test",...]` responsibility so it
    // NEVER collides with `PATH=./checks test -f Cargo.toml`!
    if !externally_wrapped && !exe_has_slash && matches!(exe, "test" | "[") {
        if exe == "[" && (slice.len() < 2 || slice.last().is_none_or(|a| a != "]")) {
            return SupportedCommandOutcome::Unsupported;
        }
        let test_end = if exe == "[" {
            slice.len() - 1
        } else {
            slice.len()
        };
        let args = normalize_args_preserving_order(
            &slice[1..test_end],
            &slice_quoted[1..test_end],
            &[],
        );
        let body = if args.is_empty() {
            "test:empty".to_string()
        } else {
            format!("test:{}", encode_structured_argv(&args))
        };
        emit_with_kind(out, ResponsibilityKind::PosixTest, cwd, if_cond, body);
        return SupportedCommandOutcome::CommandExecuted;
    }

    // Round-12 P1-2, Round-13 Spec P1-7, Round-22 Spec P1-1, Round-23 Spec P1-2/P1-9, Round-57
    // Spec P2-2, & Round-58 Spec P1-3: Strictly minimal ignored-command allowlist — ONLY bare
    // shell builtins (`echo`, `true`, `:`) with ZERO external wrappers (`!externally_wrapped`),
    // ZERO slashes (`!exe_has_slash`), and ZERO leading assignments are ignored! NEVER ignore
    // `env PATH=./checks true`, `/opt/checks/true`, `printf`, `pwd`, `sleep`, or `CI=false :`!
    if !externally_wrapped
        && leading_assignments.is_empty()
        && !exe_has_slash
        && matches!(exe, "echo" | "true" | ":")
    {
        return SupportedCommandOutcome::CommandExecuted;
    }

    // 1. Cargo commands — exact bare `cargo` ONLY, preserving EXACT case on subcommands and flags
    //    (Round-9 P1-6, Round-10 P1-3, Round-18 Spec P1-3, Round-23 Spec P1-1: `cargo -v test`
    //    MUST NEVER collide with `cargo -V test`!; Round-55/56/57 Standards P1-2/P1-3: Rust/Cargo
    //    env hooks, `--config`, and `-C linker=...` mark opaque consistently with release inspection!).
    if !exe_has_slash && exe == "cargo" {
        if slice_unquoted_glob.get(1).copied().unwrap_or(false) {
            return SupportedCommandOutcome::Unsupported;
        }
        let mut cargo_probe = ShellInspectionSignals::default();
        let cargo_env = ShellInspectionEnv::from_env_map(&cmd_env);
        inspect_inherited_rust_flags_env(&cargo_env, 0, &mut cargo_probe, &mut |_, _, _, _| false);
        let cargo_args_low: Vec<String> = slice[1..].iter().map(|s| s.to_ascii_lowercase()).collect();
        let mut cargo_ci = 0usize;
        if cargo_args_low.first().is_some_and(|a| a.starts_with('+')) {
            cargo_ci += 1;
        }
        let cargo_c_off = skip_leading_cli_flags_idx(
            &cargo_args_low[cargo_ci..],
            &[
                "-c",
                "--color",
                "--config",
                "-z",
                "--manifest-path",
                "--target-dir",
                "--explain",
            ],
        );
        let cargo_resolved_sub = cargo_args_low.get(cargo_ci + cargo_c_off).map(String::as_str);
        // Round-61 Standards P2-2: Scope post-`--` `inspect_rustc_codegen_flags` strictly to
        // `cargo rustc` and `cargo rustdoc` (NOT `cargo test -- @deploy`!).
        if matches!(cargo_resolved_sub, Some("rustc" | "rustdoc"))
            && let Some(dd_pos) = slice[1..].iter().position(|a| a == "--")
            && 1 + dd_pos + 1 < slice.len()
        {
            inspect_rustc_codegen_flags(
                &slice[1 + dd_pos + 1..],
                &cargo_env,
                0,
                &mut cargo_probe,
                &mut |_, _, _, _| false,
            );
        }
        let has_rust_exec_hook = cargo_probe.has_opaque_command
            || cmd_env
                .iter()
                .any(|(k, v)| is_rust_exec_hook_env_key(k) && !v.trim().is_empty())
            || slice[1..]
                .iter()
                .take_while(|a| a.as_str() != "--")
                .any(|a| a == "--config" || a.starts_with("--config="));
        if let Some(sub) = slice.get(1).map(String::as_str) {
            if sub.starts_with('-') {
                let all_args = normalize_args_preserving_order(&slice[1..], &slice_quoted[1..], &[]);
                let kind = if has_rust_exec_hook {
                    ResponsibilityKind::UnrecognizedExternalCommand
                } else {
                    ResponsibilityKind::Other
                };
                emit_with_kind(
                    out,
                    kind,
                    cwd,
                    if_cond,
                    format!("cargo:flags:{}", encode_structured_argv(&all_args)),
                );
            } else {
                let rest = normalize_args_preserving_order(&slice[2..], &slice_quoted[2..], &[]);
                let kind = if has_rust_exec_hook {
                    ResponsibilityKind::UnrecognizedExternalCommand
                } else if sub == "fetch"
                    && rest.iter().any(|a| a == "--locked" || a == "--frozen")
                {
                    ResponsibilityKind::CargoFetchLocked
                } else {
                    ResponsibilityKind::Other
                };
                let mut full_cargo = Vec::with_capacity(1 + rest.len());
                full_cargo.push(sub.to_string());
                full_cargo.extend(rest);
                let sig = format!("cargo:{}", encode_structured_argv(&full_cargo));
                emit_with_kind(out, kind, cwd, if_cond, sig);
            }
        } else {
            let kind = if has_rust_exec_hook {
                ResponsibilityKind::UnrecognizedExternalCommand
            } else {
                ResponsibilityKind::Other
            };
            emit_with_kind(out, kind, cwd, if_cond, "cargo:<empty>".to_string());
        }
        return SupportedCommandOutcome::CommandExecuted;
    }

    // 2. npm / pnpm / yarn / bun / npx / node — exact bare canonical executables only!
    // Round-15 Spec P1-10, Round-16 Spec P1-2, & Round-18 Spec P1-4: Preserve ALL package-manager
    // installs AND preserve distinct package-manager identities (`npm:run:...` vs `yarn:run:...` vs
    // `pnpm:run:...` vs `bun:run:...`) so `npm run lint` NEVER collides with `yarn run lint`!
    if !exe_has_slash && matches!(exe, "npm" | "pnpm" | "yarn" | "bun") {
        let rest = normalize_args_preserving_order(&slice[1..], &slice_quoted[1..], &[]);
        let mut pm_probe = ShellInspectionSignals {
            playwright_browsers_installed: preceding_playwright_browsers.clone(),
            ..Default::default()
        };
        if let Some(raw_mocha) = cmd_env.get("MOCHA_OPTIONS") {
            inspect_mocha_options_env(raw_mocha, &mut pm_probe);
        }
        let low_args: Vec<String> = slice[1..].iter().map(|s| s.to_ascii_lowercase()).collect();
        inspect_pm_playwright_script_args(exe, &low_args, &slice[1..], &mut pm_probe);
        if !pm_probe.has_opaque_command && matches!(exe, "pnpm" | "yarn") {
            let (mut pm_off, mut unknown_flag) = resolve_pnpm_or_yarn_subcommand_idx(exe, &slice[1..]);
            // Round-62 Standards P1-2 & Spec P1-4: Unwrap `yarn workspace <pkg> <inner...>`,
            // `yarn node ...`, and `yarn workspaces ...` consistently with `classify_inspection_command`!
            if exe == "yarn" && !unknown_flag {
                let mut ws_depth = 0usize;
                while ws_depth < 4 && low_args.get(pm_off).is_some_and(|s| s == "workspace") {
                    ws_depth += 1;
                    if pm_off + 2 < low_args.len() {
                        let inner_raw = &slice[1 + pm_off + 2..];
                        let inner_low = &low_args[pm_off + 2..];
                        inspect_pm_playwright_script_args("yarn", inner_low, inner_raw, &mut pm_probe);
                        let (next_rel, next_unknown) =
                            resolve_pnpm_or_yarn_subcommand_idx("yarn", inner_raw);
                        pm_off = pm_off + 2 + next_rel;
                        if next_unknown {
                            unknown_flag = true;
                            break;
                        }
                    } else {
                        unknown_flag = true;
                        break;
                    }
                }
            }
            if unknown_flag {
                pm_probe.has_opaque_command = true;
            } else if exe == "yarn" && low_args.get(pm_off).is_some_and(|s| s == "node") {
                inspect_node_cli_args(&slice[1 + pm_off + 1..], false, &mut pm_probe);
                if if_cond.is_none() && !externally_wrapped {
                    preceding_playwright_browsers
                        .extend(pm_probe.playwright_browsers_installed.iter().cloned());
                }
            } else if exe == "yarn" && low_args.get(pm_off).is_some_and(|s| s == "workspaces") {
                pm_probe.has_opaque_command = true;
            } else if let Some(tool_idx) =
                resolve_pm_recognized_node_tool_idx(exe, &low_args, &slice[1..], pm_off)
                && let Some(sub) = low_args.get(tool_idx).map(String::as_str)
            {
                if matches!(sub, "tsx" | "ts-node") {
                    pm_probe.has_opaque_command = true;
                } else if sub == "playwright" {
                    if low_args.get(tool_idx + 1).is_some_and(|a| a == "install") {
                        if if_cond.is_none()
                            && !externally_wrapped
                            && let Some(browsers) =
                                parse_playwright_install_browsers(&low_args[tool_idx + 2..])
                        {
                            preceding_playwright_browsers.extend(browsers);
                        }
                    } else {
                        inspect_node_tool_hook_flags(
                            "playwright",
                            &low_args[tool_idx + 1..],
                            &slice[1 + tool_idx + 1..],
                            &mut pm_probe,
                        );
                        if low_args.get(tool_idx + 1).is_some_and(|a| a == "test") {
                            inspect_playwright_test_browser_and_project_flags(
                                &low_args[tool_idx + 2..],
                                &mut pm_probe,
                            );
                        }
                    }
                } else if matches!(
                    sub,
                    "mocha" | "jest" | "vitest" | "eslint" | "prettier" | "tsc" | "ava"
                ) {
                    inspect_node_tool_hook_flags(
                        sub,
                        &low_args[tool_idx + 1..],
                        &slice[1 + tool_idx + 1..],
                        &mut pm_probe,
                    );
                }
            }
        }
        let pm_kind = if pm_probe.has_opaque_command {
            ResponsibilityKind::UnrecognizedExternalCommand
        } else {
            ResponsibilityKind::Other
        };
        if exe == "yarn" && (rest.is_empty() || rest.iter().all(|a| a.starts_with('-'))) {
            // Round-17 Spec P1-3: Bare `yarn` (or flag-only `yarn --frozen-lockfile`) invokes
            // `yarn install` and emits an explicit installation responsibility so
            // `yarn && yarn test` NEVER equals `yarn test`!
            let mut install_args = Vec::with_capacity(1 + rest.len());
            install_args.push("install".to_string());
            install_args.extend(rest);
            emit_with_kind(
                out,
                pm_kind,
                cwd,
                if_cond,
                format!("yarn:{}", encode_structured_argv(&install_args)),
            );
        } else if !rest.is_empty() {
            // Round-19 Spec P1-6: Keep `bun test` strictly distinct from `bun run test`!
            let body = if rest[0] == "run" && rest.len() >= 2 {
                format!("{exe}:run:{}", encode_structured_argv(&rest[1..]))
            } else if exe != "bun" && matches!(rest[0].as_str(), "test" | "build" | "typecheck") {
                format!("{exe}:run:{}", encode_structured_argv(&rest))
            } else {
                format!("{exe}:{}", encode_structured_argv(&rest))
            };
            emit_with_kind(out, pm_kind, cwd, if_cond, body);
        } else {
            emit_with_kind(out, pm_kind, cwd, if_cond, format!("{exe}:<empty>"));
        }
        return SupportedCommandOutcome::CommandExecuted;
    }

    if !exe_has_slash && exe == "npx" {
        let tool = slice.get(1).map(String::as_str).unwrap_or("");
        let sub = slice.get(2).map(String::as_str).unwrap_or("");
        // Round-19 Spec P1-11, Round-21 Spec P1-5, & Round-60 Spec P1-1: ONLY ignore
        // `npx playwright install` as pre-baked browser setup when ALL of:
        // 1. the step is unconditional (`if_cond.is_none()`),
        // 2. it installs STRICTLY `playwright-chromium` (e.g. `npx playwright install --with-deps chromium`), AND
        // 3. ZERO environment/local/unset overrides are active (`!has_env_overrides`), so
        //    `PLAYWRIGHT_BROWSERS_PATH=./alternate npx playwright install chromium` is NEVER discarded!
        if tool == "playwright"
            && sub == "install"
            && if_cond.is_none()
            && !externally_wrapped
            && let Some(browsers) = parse_playwright_install_browsers(&slice[3..])
        {
            preceding_playwright_browsers.extend(browsers.iter().cloned());
            if !has_env_overrides
                && slice_unquoted_glob[1..].iter().all(|&g| !g)
                && browsers.len() == 1
                && browsers.contains("playwright-chromium")
            {
                return SupportedCommandOutcome::PrebakedSetupIgnored;
            }
        }
        let rest = normalize_args_preserving_order(&slice[1..], &slice_quoted[1..], &[]);
        let sig = if rest.is_empty() {
            "npx:<empty>".to_string()
        } else {
            format!("npx:{}", encode_structured_argv(&rest))
        };
        let mut npx_opaque = false;
        if let Some(raw_mocha) = cmd_env.get("MOCHA_OPTIONS") {
            let mut mocha_probe = ShellInspectionSignals::default();
            inspect_mocha_options_env(raw_mocha, &mut mocha_probe);
            npx_opaque = mocha_probe.has_opaque_command;
        }
        if matches!(tool, "tsx" | "ts-node") {
            npx_opaque = true;
        } else if !npx_opaque && tool == "playwright" && sub != "install" {
            let low_args: Vec<String> = slice[2..].iter().map(|s| s.to_ascii_lowercase()).collect();
            let mut pw_probe = ShellInspectionSignals {
                playwright_browsers_installed: preceding_playwright_browsers.clone(),
                ..Default::default()
            };
            inspect_node_tool_hook_flags("playwright", &low_args, &slice[2..], &mut pw_probe);
            if sub == "test" && low_args.len() > 1 {
                inspect_playwright_test_browser_and_project_flags(&low_args[1..], &mut pw_probe);
            }
            npx_opaque = pw_probe.has_opaque_command;
        } else if !npx_opaque
            && matches!(
                tool,
                "tsc" | "eslint" | "jest" | "vitest" | "prettier" | "mocha" | "ava"
            )
        {
            let low_args: Vec<String> = slice[2..].iter().map(|s| s.to_ascii_lowercase()).collect();
            let mut hook_probe = ShellInspectionSignals::default();
            inspect_node_tool_hook_flags(tool, &low_args, &slice[2..], &mut hook_probe);
            npx_opaque = hook_probe.has_opaque_command;
        }
        let kind = if npx_opaque {
            ResponsibilityKind::UnrecognizedExternalCommand
        } else {
            ResponsibilityKind::Other
        };
        emit_with_kind(out, kind, cwd, if_cond, sig);
        return SupportedCommandOutcome::CommandExecuted;
    }

    // Round-27 Spec P1-4 & Round-48 Standards P1-1/P1-3: NEVER silently drop empty-arg `node`
    // invocations, AND tag preload/unknown-option/`NODE_OPTIONS` opaque invocations consistently!
    if !exe_has_slash && exe == "node" {
        let rest = normalize_args_preserving_order(&slice[1..], &slice_quoted[1..], &[]);
        let sig = if rest.is_empty() {
            "node:<empty>".to_string()
        } else {
            format!("node:{}", encode_structured_argv(&rest))
        };
        let mut node_probe = ShellInspectionSignals {
            playwright_browsers_installed: preceding_playwright_browsers.clone(),
            ..Default::default()
        };
        let node_env = ShellInspectionEnv::from_env_map(&cmd_env);
        inspect_inherited_node_options(&node_env, &mut node_probe);
        if let Some(ref raw_mocha) = node_env.mocha_options {
            inspect_mocha_options_env(raw_mocha, &mut node_probe);
        }
        inspect_node_cli_args(&slice[1..], false, &mut node_probe);
        if if_cond.is_none() && !externally_wrapped {
            preceding_playwright_browsers.extend(node_probe.playwright_browsers_installed);
        }
        let kind = if node_probe.has_opaque_command {
            ResponsibilityKind::UnrecognizedExternalCommand
        } else {
            ResponsibilityKind::Other
        };
        emit_with_kind(out, kind, cwd, if_cond, sig);
        return SupportedCommandOutcome::CommandExecuted;
    }

    // 3. Python unittest / pytest — exact bare canonical executables only!
    // Round-9 P1-4 & Round-12 P1-8: Strip `-v`/`--verbose` STRICTLY for recognized test-runner
    // invocations (`python [-v] -m unittest ...`, `python [-v] -m pytest ...`, `pytest`), while
    // preserving ALL arguments verbatim for arbitrary repository scripts
    // (`python3 scripts/verify.py` != `python3 scripts/verify.py -v`) and keeping `-V` exact!
    if !exe_has_slash && matches!(exe, "python" | "python3") {
        let raw_args = &slice[1..];
        let raw_q = &slice_quoted[1..];
        let without_v = normalize_args_preserving_order(raw_args, raw_q, &["-v", "--verbose"]);
        if without_v.len() >= 2
            && without_v[0] == "-m"
            && matches!(without_v[1].as_str(), "unittest" | "pytest")
        {
            let runner = without_v[1].as_str();
            let tail = if without_v.len() > 2 {
                format!("|{}", encode_structured_argv(&without_v[2..]))
            } else {
                String::new()
            };
            // Round-41 Spec P1-4: Keep `python -m pytest` distinct from bare `pytest` because
            // `python -m pytest` prepends CWD to `sys.path` whereas bare `pytest` does not!
            let (key, kind) = if runner == "pytest" {
                let mut pytest_probe = ShellInspectionSignals::default();
                if let Some(raw_addopts) = cmd_env.get("PYTEST_ADDOPTS") {
                    inspect_pytest_addopts(raw_addopts, &mut pytest_probe);
                }
                if let Some(raw_plugins) = cmd_env.get("PYTEST_PLUGINS") {
                    inspect_pytest_plugins_env(raw_plugins, &mut pytest_probe);
                }
                if let Some(pytest_pos) = raw_args.iter().position(|a| a == "pytest") {
                    inspect_pytest_cli_args(&raw_args[pytest_pos + 1..], &mut pytest_probe);
                }
                let kind = if pytest_probe.has_opaque_command {
                    ResponsibilityKind::UnrecognizedExternalCommand
                } else {
                    ResponsibilityKind::Other
                };
                (format!("python:module:pytest{tail}"), kind)
            } else {
                (format!("python:{runner}{tail}"), ResponsibilityKind::Other)
            };
            emit_with_kind(out, kind, cwd, if_cond, key);
        } else {
            let rest = normalize_args_preserving_order(raw_args, raw_q, &[]);
            let sig = if rest.is_empty() {
                "python:<empty>".to_string()
            } else {
                format!("python:{}", encode_structured_argv(&rest))
            };
            emit(out, cwd, if_cond, sig);
        }
        return SupportedCommandOutcome::CommandExecuted;
    }
    if !exe_has_slash && exe == "pytest" {
        let rest =
            normalize_args_preserving_order(&slice[1..], &slice_quoted[1..], &["-v", "--verbose"]);
        let tail = if rest.is_empty() {
            String::new()
        } else {
            format!("|{}", encode_structured_argv(&rest))
        };
        let mut pytest_probe = ShellInspectionSignals::default();
        if let Some(raw_addopts) = cmd_env.get("PYTEST_ADDOPTS") {
            inspect_pytest_addopts(raw_addopts, &mut pytest_probe);
        }
        if let Some(raw_plugins) = cmd_env.get("PYTEST_PLUGINS") {
            inspect_pytest_plugins_env(raw_plugins, &mut pytest_probe);
        }
        inspect_pytest_cli_args(&slice[1..], &mut pytest_probe);
        let kind = if pytest_probe.has_opaque_command {
            ResponsibilityKind::UnrecognizedExternalCommand
        } else {
            ResponsibilityKind::Other
        };
        emit_with_kind(out, kind, cwd, if_cond, format!("python:direct:pytest{tail}"));
        return SupportedCommandOutcome::CommandExecuted;
    }

    // 4. Docker build / run / compose / push — exact bare `docker` with exact-case subcommands!
    //    Round-23 Spec P1-1 & P1-5: Preserve exact case on Docker subcommands AND normalize
    //    `docker image build` / `docker builder build` alongside `docker build` / `docker buildx build`.
    if !exe_has_slash && exe == "docker" {
        let sub = slice.get(1).map(String::as_str).unwrap_or("");
        let sub2 = slice.get(2).map(String::as_str).unwrap_or("");
        if sub == "build" || (matches!(sub, "buildx" | "image" | "builder") && sub2 == "build") {
            let arg_start = if sub == "build" { 2 } else { 3 };
            // Round-20 Spec P1-4: Fail closed on ANY unquoted shell pathname expansion (`*`, `?`,
            // `[`, `]`, leading `~`) in Docker build arguments so `docker buildx build app-[ab]`
            // NEVER collides with `docker buildx build 'app-[ab]'`!
            if slice_unquoted_glob[1..].iter().any(|&g| g) {
                return SupportedCommandOutcome::Unsupported;
            }
            let mut context: Option<String> = None;
            let mut file: Option<String> = None;
            let mut target: Option<String> = None;
            let mut platforms: Vec<String> = Vec::new();
            let mut build_args: Vec<String> = Vec::new();
            let mut build_contexts: Vec<String> = Vec::new();
            let mut labels: Vec<String> = Vec::new();
            let mut outputs: Vec<String> = Vec::new();
            let mut tags: Vec<String> = Vec::new();
            let mut no_cache_filters: Vec<String> = Vec::new();
            let mut extra_flags: Vec<String> = Vec::new();
            let mut is_pushing = false;
            let mut explicit_load: Option<bool> = None;
            let mut pull = false;
            let mut no_cache = false;
            let mut i = arg_start;
            while i < slice.len() {
                let w = slice[i].as_str();
                if matches!(w, "-f" | "--file") && i + 1 < slice.len() {
                    let Some(norm_f) = normalize_rel_dir(&slice[i + 1]) else {
                        return SupportedCommandOutcome::Unsupported;
                    };
                    file = Some(norm_f);
                    i += 2;
                } else if let Some(val) = w.strip_prefix("--file=").or_else(|| w.strip_prefix("-f=")) {
                    let Some(norm_f) = normalize_rel_dir(val) else {
                        return SupportedCommandOutcome::Unsupported;
                    };
                    file = Some(norm_f);
                    i += 1;
                } else if w == "--target" && i + 1 < slice.len() {
                    // Round-31 Spec P1-6: Preserve verbatim whitespace on all Docker build flag
                    // values (`--target`, `--build-arg`, `--build-context`, `-o`/`--output`,
                    // `-t`/`--tag`, `--cache-to`, `--iidfile`, `--metadata-file`)!
                    target = Some(slice[i + 1].clone());
                    i += 2;
                } else if let Some(val) = w.strip_prefix("--target=") {
                    target = Some(val.to_string());
                    i += 1;
                } else if w == "--platform" && i + 1 < slice.len() {
                    for p in slice[i + 1].split(',') {
                        let pt = p.trim().to_ascii_lowercase();
                        if !pt.is_empty() {
                            platforms.push(pt);
                        }
                    }
                    i += 2;
                } else if let Some(val) = w.strip_prefix("--platform=") {
                    for p in val.split(',') {
                        let pt = p.trim().to_ascii_lowercase();
                        if !pt.is_empty() {
                            platforms.push(pt);
                        }
                    }
                    i += 1;
                } else if w == "--build-arg" && i + 1 < slice.len() {
                    build_args.push(slice[i + 1].clone());
                    i += 2;
                } else if let Some(val) = w.strip_prefix("--build-arg=") {
                    build_args.push(val.to_string());
                    i += 1;
                } else if w == "--build-context" && i + 1 < slice.len() {
                    build_contexts.push(slice[i + 1].clone());
                    i += 2;
                } else if let Some(val) = w.strip_prefix("--build-context=") {
                    build_contexts.push(val.to_string());
                    i += 1;
                } else if matches!(w, "-o" | "--output") && i + 1 < slice.len() {
                    let val = slice[i + 1].as_str();
                    if docker_exporter_spec_may_push(val) {
                        is_pushing = true;
                    }
                    outputs.push(val.to_string());
                    i += 2;
                } else if let Some(val) = w.strip_prefix("--output=").or_else(|| w.strip_prefix("-o=")) {
                    if docker_exporter_spec_may_push(val) {
                        is_pushing = true;
                    }
                    outputs.push(val.to_string());
                    i += 1;
                } else if docker_push_flag_may_push(w) {
                    is_pushing = true;
                    i += 1;
                } else if w.starts_with("--push=") {
                    i += 1;
                } else if w == "--load" || w == "--load=true" {
                    explicit_load = Some(true);
                    i += 1;
                } else if w == "--load=false" {
                    explicit_load = Some(false);
                    i += 1;
                } else if w == "--pull" || w == "--pull=true" {
                    pull = true;
                    i += 1;
                } else if w == "--pull=false" {
                    pull = false;
                    i += 1;
                } else if w == "--no-cache" || w == "--no-cache=true" {
                    no_cache = true;
                    i += 1;
                } else if w == "--no-cache=false" {
                    no_cache = false;
                    i += 1;
                } else if w == "--no-cache-filter" && i + 1 < slice.len() {
                    for f in slice[i + 1].split(',') {
                        if !f.is_empty() {
                            no_cache_filters.push(f.to_string());
                        }
                    }
                    i += 2;
                } else if let Some(val) = w.strip_prefix("--no-cache-filter=") {
                    for f in val.split(',') {
                        if !f.is_empty() {
                            no_cache_filters.push(f.to_string());
                        }
                    }
                    i += 1;
                } else if matches!(w, "-t" | "--tag") && i + 1 < slice.len() {
                    let tag_val = slice[i + 1].as_str();
                    if !tag_val.is_empty() {
                        tags.push(tag_val.to_string());
                    }
                    i += 2;
                } else if let Some(val) = w.strip_prefix("--tag=").or_else(|| w.strip_prefix("-t=")) {
                    if !val.is_empty() {
                        tags.push(val.to_string());
                    }
                    i += 1;
                } else if w == "--label" && i + 1 < slice.len() {
                    // Round-40 Spec P1-7: Preserve Docker image `--label` metadata symmetrically
                    // with `docker/build-push-action` `with.labels`!
                    labels.push(slice[i + 1].clone());
                    i += 2;
                } else if let Some(val) = w.strip_prefix("--label=") {
                    labels.push(val.to_string());
                    i += 1;
                } else if matches!(w, "--cache-from" | "--progress") && i + 1 < slice.len() {
                    i += 2;
                } else if w == "--cache-to" && i + 1 < slice.len() {
                    // Round-38 Spec P1-4: Preserve `--cache-to` specs (except ephemeral GHA CI
                    // cache `type=gha`) in `extra_flags` and classify external cache targets
                    // (bare registry shorthand `org/app:cache`, `type=registry`, `type=s3`,
                    // `type=azblob`) as `is_pushing = true`!
                    let val = slice[i + 1].as_str();
                    if docker_cache_to_spec_may_push(val) {
                        is_pushing = true;
                        extra_flags.push(format!("--cache-to={val}"));
                    } else if !docker_cache_spec_is_ephemeral_gha(val) {
                        extra_flags.push(format!("--cache-to={val}"));
                    }
                    i += 2;
                } else if let Some(val) = w.strip_prefix("--cache-to=") {
                    if docker_cache_to_spec_may_push(val) {
                        is_pushing = true;
                        extra_flags.push(format!("--cache-to={val}"));
                    } else if !docker_cache_spec_is_ephemeral_gha(val) {
                        extra_flags.push(format!("--cache-to={val}"));
                    }
                    i += 1;
                } else if matches!(w, "--iidfile" | "--metadata-file") && i + 1 < slice.len() {
                    // Round-21 Spec P1-6 & Round-31 Spec P1-6: Preserve output-producing Docker
                    // build flags (`--iidfile`, `--metadata-file`) verbatim without `.trim()`!
                    extra_flags.push(format!("{w}={}", slice[i + 1]));
                    i += 2;
                } else if w.starts_with("--iidfile=") || w.starts_with("--metadata-file=") {
                    extra_flags.push(w.to_string());
                    i += 1;
                } else if w.starts_with("--cache-from=")
                    || w.starts_with("--progress=")
                    || matches!(w, "--rm" | "--force-rm")
                {
                    i += 1;
                } else if matches!(
                    w,
                    "-q" | "--quiet" | "--squash" | "--compress" | "--check" | "-D" | "--debug"
                ) || w.starts_with("--quiet=")
                    || w.starts_with("--squash=")
                    || w.starts_with("--compress=")
                    || w.starts_with("--check=")
                    || w.starts_with("--debug=")
                {
                    // Round-35 Spec P2-3 & Round-36 Spec P2-3: Known boolean Docker build flags
                    // MUST NOT consume the following positional context argument!
                    extra_flags.push(w.to_string());
                    i += 1;
                } else if w.starts_with('-') {
                    // Round-36 Spec P2-3: Unknown `--flag=value` has unambiguous arity and is
                    // preserved in `extra_flags`; ANY unknown bare `-flag` without `=` has
                    // ambiguous arity (could be boolean OR value-taking) and MUST fail closed!
                    if w.contains('=') {
                        extra_flags.push(w.to_string());
                        i += 1;
                    } else {
                        return SupportedCommandOutcome::Unsupported;
                    }
                } else {
                    let Some(norm_ctx) = normalize_rel_dir(w) else {
                        return SupportedCommandOutcome::Unsupported;
                    };
                    context = Some(norm_ctx);
                    i += 1;
                }
            }
            let ctx = context.unwrap_or_else(|| ".".to_string());
            let norm_build_contexts = if build_contexts.is_empty() {
                Vec::new()
            } else {
                let Some(norm) = normalize_docker_build_contexts(&build_contexts) else {
                    return SupportedCommandOutcome::Unsupported;
                };
                norm
            };
            // Round-12 P1-7: Preserve `load` (`--load` / `load: true`) and `tags` (`-t`/`--tag`)
            // matching `docker/build-push-action` (`docker build` defaults to loading into the
            // local daemon unless `--push`/`--output` overrides; `docker buildx build` requires
            // explicit `--load`).
            let is_loaded =
                explicit_load.unwrap_or(sub != "buildx" && !is_pushing && outputs.is_empty());
            no_cache_filters.sort();
            no_cache_filters.dedup();
            tags.sort();
            tags.dedup();
            platforms.sort();
            platforms.dedup();
            // Round-9 P1-5 & Round-10 P1-7: Preserve last-writer-wins semantics per key!
            let norm_build_args = if build_args.is_empty() {
                Vec::new()
            } else {
                normalize_docker_build_args(&build_args)
            };
            let norm_labels = if labels.is_empty() {
                Vec::new()
            } else {
                normalize_docker_build_args(&labels)
            };
            outputs.sort();
            // Round-34 Spec P1-7: Preserve `extra_flags` order verbatim (do NOT `.sort()`) so
            // order-sensitive repeated flags (`--call=check --call=build` != `--call=build --call=check`)
            // NEVER collide!
            // Round-33 Spec P2-3: Serialize via shared structured JSON so `docker buildx build
            // 'app|file=Dockerfile'` NEVER collides with `docker buildx build -f Dockerfile app`!
            let body = encode_docker_build_responsibility(
                is_pushing,
                &CanonicalDockerBuildResponsibility {
                    ctx_kind: format!("local:{ctx}"),
                    build_contexts: norm_build_contexts,
                    unsupported_build_contexts: None,
                    file,
                    target,
                    load: is_loaded.to_string(),
                    pull: pull.to_string(),
                    no_cache: no_cache.to_string(),
                    no_cache_filters,
                    tags,
                    platforms,
                    build_args: norm_build_args,
                    labels: norm_labels,
                    outputs,
                    extra_flags,
                },
            );
            emit(out, cwd, if_cond, body);
        } else {
            // Round-42 Standards P1-2: Normalize Docker management-command aliases (`docker
            // container run/exec/start/restart/stop/rm/create`, `docker image push`) so alias
            // forms canonicalize identically to short forms.
            let mut rest = normalize_args_preserving_order(&slice[1..], &slice_quoted[1..], &[]);
            if (rest.first().map(String::as_str) == Some("container")
                && rest.get(1).is_some_and(|s| {
                    matches!(
                        s.as_str(),
                        "run" | "exec" | "start" | "restart" | "stop" | "rm" | "create"
                    )
                }))
                || (rest.first().map(String::as_str) == Some("image")
                    && rest.get(1).map(String::as_str) == Some("push"))
            {
                rest.remove(0);
            }
            let sig = if rest.is_empty() {
                "docker:<empty>".to_string()
            } else {
                format!("docker:{}", encode_structured_argv(&rest))
            };
            emit(out, cwd, if_cond, sig);
        }
        return SupportedCommandOutcome::CommandExecuted;
    }

    // 5. Xcode / iOS Simulator / xcodegen — exact bare canonical executables only!
    if !exe_has_slash && exe == "xcodebuild" {
        // Round-20 Spec P1-4: Fail closed on unquoted shell pathname expansion in `xcodebuild` args!
        if slice_unquoted_glob[1..].iter().any(|&g| g) {
            return SupportedCommandOutcome::Unsupported;
        }
        if slice.iter().any(|w| w == "-version" || w == "-showsdks") {
            return SupportedCommandOutcome::CommandExecuted;
        }
        let mut project: Option<String> = None;
        let mut workspace: Option<String> = None;
        let mut scheme: Option<String> = None;
        let mut result_bundle_path: Option<String> = None;
        let mut scope_flags: Vec<String> = Vec::new();
        let mut actions: Vec<&str> = Vec::new();
        let mut i = 1usize;
        while i < slice.len() {
            let w = slice[i].as_str();
            match w {
                "-project" if i + 1 < slice.len() => {
                    project = Some(slice[i + 1].clone());
                    i += 2;
                }
                "-workspace" if i + 1 < slice.len() => {
                    workspace = Some(slice[i + 1].clone());
                    i += 2;
                }
                "-scheme" if i + 1 < slice.len() => {
                    scheme = Some(slice[i + 1].clone());
                    i += 2;
                }
                // Round-13 Spec P1-6: Preserve `-resultBundlePath <path>` so omitting or changing
                // the `.xcresult` output bundle path NEVER matches!
                "-resultBundlePath" if i + 1 < slice.len() => {
                    let Some(norm_rb) = normalize_rel_dir(&slice[i + 1]) else {
                        return SupportedCommandOutcome::Unsupported;
                    };
                    result_bundle_path = Some(norm_rb);
                    i += 2;
                }
                // Pure cache/display-only flags (Round-22 Spec P1-6 & Round-29 Spec P2-1:
                // preserve `-derivedDataPath` in `scope_flags` so `build-for-testing` /
                // `test-without-building` / `clean` targeting distinct derived-data directories
                // NEVER collapse!).
                "-clonedSourcePackagesDirPath" if i + 1 < slice.len() => {
                    i += 2;
                }
                "-quiet" => {
                    i += 1;
                }
                // Explicit valueless boolean behavior-changing flags (MUST NOT consume the next
                // token as a flag argument when followed by an action or path!):
                "-allowProvisioningUpdates"
                | "-skipPackagePluginValidation"
                | "-skipMacroValidation"
                | "-disableAutomaticPackageResolution"
                | "-onlyUsePackageVersionsFromResolvedFile"
                | "-skipUnavailableActions"
                | "-retry-tests-on-failure" => {
                    scope_flags.push(w.to_string());
                    i += 1;
                }
                // Scope-changing, output-producing, and YES/NO value-taking two-token flags
                // (Round-23 Spec P1-6 & Round-29 Spec P2-1: `-derivedDataPath`,
                // `-enableCodeCoverage YES/NO`, and `-parallel-testing-enabled YES/NO` bind `flag=value`!):
                "-derivedDataPath"
                | "-archivePath"
                | "-exportPath"
                | "-exportOptionsPlist"
                | "-only-testing"
                | "-skip-testing"
                | "-testPlan"
                | "-test-plan"
                | "-destination"
                | "-configuration"
                | "-sdk"
                | "-arch"
                | "-toolchain"
                | "-xcconfig"
                | "-target"
                | "-enableCodeCoverage"
                | "-parallel-testing-enabled"
                | "-parallel-testing-worker-count"
                | "-enableAddressSanitizer"
                | "-enableThreadSanitizer"
                | "-enableUndefinedBehaviorSanitizer"
                | "-test-timeouts-enabled"
                | "-maximum-test-execution-time-allowance"
                | "-default-test-execution-time-allowance"
                | "-test-iterations"
                | "-only-test-configuration"
                | "-skip-test-configuration"
                | "-maximum-concurrent-test-simulator-destinations"
                | "-maximum-concurrent-test-device-destinations"
                    if i + 1 < slice.len() =>
                {
                    // Round-30 Spec P2-1: Preserve verbatim `slice[i + 1]` without `.trim()` so
                    // padded paths like `'build/dd '` NEVER collide with `'build/dd'`!
                    scope_flags.push(format!("{w}={}", slice[i + 1]));
                    i += 2;
                }
                // Round-28 Spec P1-7: Preserve `clean` explicitly in `actions` so `xcodebuild clean`
                // NEVER collapses with implicit `xcodebuild` (`build`)!
                "test" | "test-without-building" | "build" | "build-for-testing" | "analyze"
                | "archive" | "clean" => {
                    actions.push(w);
                    i += 1;
                }
                _ => {
                    // Round-35 Spec P1-7: Preserve `CODE_SIGNING_*`, `CODE_SIGN_IDENTITY=`,
                    // `DEVELOPMENT_TEAM=`, and `PROVISIONING_PROFILE_SPECIFIER=` build settings
                    // so signed vs unsigned Xcode builds NEVER collapse! Only pure index-store
                    // disablement (`COMPILER_INDEX_STORE_ENABLE=`) is ignored as benign.
                    let is_benign_setting = w.starts_with("COMPILER_INDEX_STORE_ENABLE=");
                    if !is_benign_setting {
                        if w.starts_with('-')
                            && !w.contains(':')
                            && !w.contains('=')
                            && i + 1 < slice.len()
                            && !slice[i + 1].starts_with('-')
                            && !matches!(
                                slice[i + 1].as_str(),
                                "test"
                                    | "test-without-building"
                                    | "build"
                                    | "build-for-testing"
                                    | "analyze"
                                    | "archive"
                                    | "clean"
                            )
                        {
                            scope_flags.push(format!("{w}={}", slice[i + 1]));
                            i += 2;
                            continue;
                        }
                        scope_flags.push(w.to_string());
                    }
                    i += 1;
                }
            }
        }
        // Round-28 Spec P1-7: When no explicit build action is given (and no non-build query/export
        // sub-mode flag is present), `xcodebuild` defaults to `build`!
        let has_non_build_mode_flag = scope_flags.iter().any(|f| {
            let head = f.split('=').next().unwrap_or(f.as_str());
            matches!(
                head,
                "-list"
                    | "-showBuildSettings"
                    | "-showBuildSettingsForIndex"
                    | "-showdestinations"
                    | "-showTestPlans"
                    | "-exportArchive"
                    | "-exportLocalizations"
                    | "-importLocalizations"
                    | "-create-xcframework"
                    | "-resolvePackageDependencies"
                    | "-downloadPlatform"
                    | "-runFirstLaunch"
                    | "-checkFirstLaunchStatus"
                    | "-license"
                    | "-help"
                    | "-usage"
            )
        });
        if actions.is_empty() && !has_non_build_mode_flag {
            actions.push("build");
        }
        // Round-34 Spec P2-3: Encode `xcodebuild` metadata via structured JSON (preserving
        // `scope_flags` order verbatim!) so `xcodebuild -scheme 'App|result_bundle=tests.xcresult' test`
        // can NEVER collide with `xcodebuild -scheme App -resultBundlePath tests.xcresult test`!
        let xcode_spec = CanonicalXcodebuildResponsibility {
            project: project.as_deref(),
            workspace: workspace.as_deref(),
            scheme: scheme.as_deref(),
            result_bundle: result_bundle_path.as_deref(),
            scope: &scope_flags,
        };
        if actions.is_empty() {
            emit(
                out,
                cwd,
                if_cond,
                encode_xcodebuild_responsibility("other", &xcode_spec),
            );
        } else {
            for act in actions {
                let raw_body = encode_xcodebuild_responsibility(act, &xcode_spec);
                let body = match ext_wrapper_prefix.as_deref() {
                    Some(prefix) => format!("{prefix}:{raw_body}"),
                    None => raw_body,
                };
                let tagged = if head_already_mutated {
                    format!("mutated_git_ref:{body}")
                } else {
                    body
                };
                let key = format_responsibility_key(
                    cwd,
                    &cmd_env,
                    &cmd_unset,
                    &cmd_local,
                    if_cond,
                    &tagged,
                );
                // Round-19 Spec P1-9: Attach typed `xcode_test_equivalent_key` ONLY on genuine
                // `xcodebuild test-without-building` invocations (ZERO string `contains`/`replacen`!).
                let xcode_test_equivalent_key = if act == "test-without-building" {
                    let raw_test_body = encode_xcodebuild_responsibility("test", &xcode_spec);
                    let test_body = match ext_wrapper_prefix.as_deref() {
                        Some(prefix) => format!("{prefix}:{raw_test_body}"),
                        None => raw_test_body,
                    };
                    let test_tagged = if head_already_mutated {
                        format!("mutated_git_ref:{test_body}")
                    } else {
                        test_body
                    };
                    Some(format_responsibility_key(
                        cwd,
                        &cmd_env,
                        &cmd_unset,
                        &cmd_local,
                        if_cond,
                        &test_tagged,
                    ))
                } else {
                    None
                };
                out.push(ExtractedResponsibility {
                    kind: ResponsibilityKind::Other,
                    key,
                    xcode_test_equivalent_key,
                    reentered_cwd_before_cmd: false,
                    requires_cwd_reentry: false,
                });
            }
        }
        return SupportedCommandOutcome::CommandExecuted;
    }
    if !exe_has_slash && exe == "xcodegen" {
        let rest = normalize_args_preserving_order(&slice[1..], &slice_quoted[1..], &[]);
        let sig = if rest.is_empty() {
            "xcodegen".to_string()
        } else {
            format!("xcodegen:{}", encode_structured_argv(&rest))
        };
        emit(out, cwd, if_cond, sig);
        return SupportedCommandOutcome::CommandExecuted;
    }
    // Round-13 Spec P1-7: Ignore ONLY informational `xcrun simctl list`; preserve all other
    // `xcrun simctl` invocations as explicit verification/state-bearing responsibilities!
    if !exe_has_slash
        && exe == "xcrun"
        && slice.get(1).is_some_and(|w| w == "simctl")
        && slice.get(2).is_some_and(|w| w == "list")
    {
        return SupportedCommandOutcome::CommandExecuted;
    }

    // 6. Go / Zig / Bundler / Fastlane — exact bare canonical executables only!
    if !exe_has_slash && matches!(exe, "go" | "zig") {
        let rest = normalize_args_preserving_order(&slice[1..], &slice_quoted[1..], &[]);
        let sig = if rest.is_empty() {
            format!("{exe}:<empty>")
        } else {
            format!("{exe}:{}", encode_structured_argv(&rest))
        };
        let sub_lower = slice.get(1).map(|s| s.to_ascii_lowercase()).unwrap_or_default();
        let is_non_opaque_sub = if exe == "go" {
            let goflags_opaque = cmd_env
                .get("GOFLAGS")
                .is_some_and(|v| !v.trim().is_empty() && goflags_env_has_exec_hook(v));
            !goflags_opaque
                && matches!(
                    sub_lower.as_str(),
                    "" | "test" | "build" | "vet" | "fmt" | "mod" | "version" | "env" | "list"
                        | "doc" | "help"
                )
                && !slice[1..].iter().any(|a| parse_go_exec_flag(a).is_some())
        } else {
            matches!(
                sub_lower.as_str(),
                "" | "test" | "fmt" | "version" | "cc" | "c++" | "env" | "targets" | "help"
            )
        };
        let kind = if is_non_opaque_sub {
            ResponsibilityKind::Other
        } else {
            ResponsibilityKind::UnrecognizedExternalCommand
        };
        emit_with_kind(out, kind, cwd, if_cond, sig);
        return SupportedCommandOutcome::CommandExecuted;
    }
    if !exe_has_slash && exe == "bundle" {
        let rest = normalize_args_preserving_order(&slice[1..], &slice_quoted[1..], &[]);
        let sig = if rest.is_empty() {
            "bundle:<empty>".to_string()
        } else {
            format!("bundle:{}", encode_structured_argv(&rest))
        };
        emit(out, cwd, if_cond, sig);
        return SupportedCommandOutcome::CommandExecuted;
    }

    // 7. Repository verification scripts (`./scripts/<name>.sh` or `scripts/<name>.sh`) —
    //    preserve script path AND structured arguments!
    // Round-11 P1-4, Round-14 Spec P1-7, & Round-44 Spec P2-1: Strip leading `./` ONLY when the
    // remainder still contains a `/` directory separator, and serialize `[rest_path, args...]`
    // via structured JSON arrays (disjoint from plain 0-arg paths containing neither `|` nor
    // leading `[`) so `./scripts/verify --all` NEVER collides with `./scripts/'verify|["--all"]'`!
    let norm_exe = normalize_generic_executable(exe);
    if let Some(rest_path) = norm_exe.strip_prefix("scripts/") {
        let args = normalize_args_preserving_order(&slice[1..], &slice_quoted[1..], &[]);
        let sig = if args.is_empty() && !rest_path.contains('|') && !rest_path.starts_with('[') {
            format!("script:{rest_path}")
        } else {
            let mut full_script = Vec::with_capacity(1 + args.len());
            full_script.push(rest_path.to_string());
            full_script.extend(args);
            format!("script:{}", encode_structured_argv(&full_script))
        };
        emit(out, cwd, if_cond, sig);
        return SupportedCommandOutcome::CommandExecuted;
    }

    // 8. Unrecognized non-setup verification command — preserve lookup semantics (`./make` vs `make`)
    //    AND collision-free structured JSON argv (`cmd:["exe","arg1",...]`) (Round-44 Spec P2-1)!
    //    Round-42 Spec P1-3: Tag unrecognized external executables (anything outside our known local
    //    CI build/test/lint/POSIX utility allowlist and repo-local `./...` scripts) as
    //    `ResponsibilityKind::UnrecognizedExternalCommand`!
    let args = normalize_args_preserving_order(&slice[1..], &slice_quoted[1..], &[]);
    let mut full_argv = Vec::with_capacity(1 + args.len());
    full_argv.push(norm_exe.to_string());
    full_argv.extend(args);
    let sig = format!("cmd:{}", encode_structured_argv(&full_argv));
    let mut env_or_flag_opaque = false;
    if let Some(raw_opts) = cmd_env.get("NODE_OPTIONS")
        && !raw_opts.trim().is_empty()
    {
        let mut probe = ShellInspectionSignals::default();
        inspect_raw_node_options_str(raw_opts, &mut probe);
        env_or_flag_opaque = probe.has_opaque_command;
    }
    if !env_or_flag_opaque
        && !exe_has_slash
        && matches!(
            exe,
            "tsc" | "eslint" | "jest" | "vitest" | "prettier" | "mocha"
        )
    {
        let low_args: Vec<String> = slice[1..].iter().map(|s| s.to_ascii_lowercase()).collect();
        let mut hook_probe = ShellInspectionSignals::default();
        if exe == "mocha"
            && let Some(raw_mocha) = cmd_env.get("MOCHA_OPTIONS")
        {
            inspect_mocha_options_env(raw_mocha, &mut hook_probe);
        }
        inspect_node_tool_hook_flags(exe, &low_args, &slice[1..], &mut hook_probe);
        env_or_flag_opaque = hook_probe.has_opaque_command;
    }
    if !env_or_flag_opaque && !exe_has_slash && matches!(exe, "rustc" | "rustdoc") {
        let rust_env = ShellInspectionEnv::from_env_map(&cmd_env);
        let mut rust_probe = ShellInspectionSignals::default();
        inspect_inherited_rust_flags_env(&rust_env, 0, &mut rust_probe, &mut |_, _, _, _| false);
        inspect_rustc_codegen_flags(
            &slice[1..],
            &rust_env,
            0,
            &mut rust_probe,
            &mut |_, _, _, _| false,
        );
        env_or_flag_opaque = rust_probe.has_opaque_command
            || cmd_env
                .iter()
                .any(|(k, v)| is_rust_exec_hook_env_key(k) && !v.trim().is_empty());
    }
    if !env_or_flag_opaque && !exe_has_slash && exe == "rg" {
        let rg_env = ShellInspectionEnv::from_env_map(&cmd_env);
        let mut rg_probe = ShellInspectionSignals::default();
        inspect_rg_cli_args(&slice[1..], &rg_env, 0, &mut rg_probe, &mut |_, _, _, _| {
            false
        });
        env_or_flag_opaque = rg_probe.has_opaque_command;
    }
    let kind = if !exe_has_slash && !env_or_flag_opaque && is_known_local_ci_verification_tool(exe) {
        ResponsibilityKind::Other
    } else {
        ResponsibilityKind::UnrecognizedExternalCommand
    };
    emit_with_kind(out, kind, cwd, if_cond, sig);
    SupportedCommandOutcome::CommandExecuted
}

/// Round-42 Spec P1-3, Round-43 Spec P1-3/P1-4, Round-44 Spec P1-3, & Round-45 P1-3: Narrow
/// allowlist of strictly local non-task-runner linters, testers, compilers, and non-exec POSIX
/// utilities whose presence in a job does NOT mark the job opaque. Excludes ALL extensible task
/// runners / build systems (`make`, `just`, `cmake`, `ninja`, `meson`, `bazel`, `bazelisk`,
/// `buck`, `buck2`, `gradle`, `mvn`, `dotnet`, `composer`, `mix`, `rake`, `ant`, `sbt`, `mill`,
/// `tox`, `nox`, `scons`, `task`, `mage`, `pants`, `nx`, `turbo`, `lerna`, `rush`, `nix`, `mise`,
/// `asdf`, `direnv`, `tar`, `find`, `xargs`, `awk`, `sed`)!
fn is_known_local_ci_verification_tool(exe: &str) -> bool {
    matches!(
        exe,
        "rustc"
            | "rustfmt"
            | "rustup"
            | "swift"
            | "javac"
            | "gcc"
            | "clang"
            | "eslint"
            | "prettier"
            | "tsc"
            | "vitest"
            | "jest"
            | "mocha"
            | "ruff"
            | "mypy"
            | "pytest"
            | "unittest"
            | "flake8"
            | "black"
            | "isort"
            | "pylint"
            | "shellcheck"
            | "shfmt"
            | "hadolint"
            | "golangci-lint"
            | "biome"
            | "oxlint"
            | "rubocop"
            | "rspec"
            | "phpunit"
            | "ls"
            | "cat"
            | "head"
            | "tail"
            | "grep"
            | "rg"
            | "diff"
            | "cmp"
            | "wc"
            | "sort"
            | "uniq"
            | "tr"
            | "cut"
            | "stat"
            | "file"
            | "sha256sum"
            | "shasum"
            | "md5sum"
            | "mkdir"
            | "cp"
            | "mv"
            | "rm"
            | "touch"
            | "chmod"
            | "gzip"
            | "unzip"
            | "zip"
            | "jq"
            | "yq"
            | "pwd"
            | "uname"
            | "which"
            | "sleep"
            | "tee"
            | "basename"
            | "dirname"
            | "realpath"
            | "mktemp"
            | "readlink"
            | "date"
            | "id"
            | "whoami"
    )
}

/// Normalize repo-relative executable paths without conflating bare PATH executables (`make`)
/// with repo-root local executables (`./make`), AND without ever converting a relative path like
/// `.//usr/bin/git` into an absolute path `/usr/bin/git` (Round-11 P1-4, Round-58 Spec P1-4).
fn normalize_generic_executable(exe: &str) -> String {
    let mut collapsed = String::with_capacity(exe.len());
    let mut prev_slash = false;
    for ch in exe.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    if collapsed.starts_with('/') {
        return collapsed;
    }
    let mut cur = collapsed.as_str();
    while let Some(stripped) = cur.strip_prefix("./") {
        if stripped.contains('/') && !stripped.starts_with('/') {
            cur = stripped;
        } else {
            break;
        }
    }
    cur.to_string()
}

fn responsibility_entry_matches(
    req: &ExtractedResponsibility,
    cand: &ExtractedResponsibility,
) -> bool {
    if req.kind == ResponsibilityKind::UnsupportedBarrier
        || cand.kind == ResponsibilityKind::UnsupportedBarrier
    {
        return false;
    }
    if req.requires_cwd_reentry && !cand.reentered_cwd_before_cmd {
        return false;
    }
    if req.key == cand.key {
        return true;
    }
    if let Some(ref equiv_key) = req.xcode_test_equivalent_key {
        return equiv_key == &cand.key;
    }
    false
}

enum CheckGroupMatchOutcome<'a> {
    Matched {
        candidate: &'a ResolvedCheckGroupCandidate<'a>,
        covered_artifacts: BTreeSet<String>,
        artifact_parity_notes: Vec<String>,
    },
    MissingArtifactParity {
        group_name: String,
        missing_artifacts: Vec<String>,
        platform_arch: String,
    },
    MissingResponsibilities {
        best_group_name: String,
        missing_responsibilities: Vec<String>,
        platform_arch: String,
    },
    Uncovered,
}

fn match_check_group_for_job<'a>(
    job: &CiJobInspection,
    inv_arch: &str,
    arch_acknowledged: bool,
    job_responsibilities: &[ExtractedResponsibility],
    inv_artifacts: &[String],
    resolved_groups: &'a [ResolvedCheckGroupCandidate<'a>],
) -> CheckGroupMatchOutcome<'a> {
    let job_specialized: BTreeSet<&str> = job
        .inferred_capabilities
        .iter()
        .map(String::as_str)
        .filter(|c| SPECIALIZED_CAPABILITIES.contains(c))
        .collect();

    let total_required: usize = job_responsibilities.len();
    let mut full_matches: Vec<(&'a ResolvedCheckGroupCandidate<'a>, usize, usize, usize)> =
        Vec::new();
    let mut best_partial: Option<(&'a ResolvedCheckGroupCandidate<'a>, usize, Vec<String>)> = None;

    for cand in resolved_groups {
        if !cand.effective_os.eq_ignore_ascii_case(&job.target_os) {
            continue;
        }
        if !job
            .inferred_capabilities
            .iter()
            .all(|cap| platform_has_capability(cand.platform, cap))
        {
            continue;
        }
        if !job_specialized
            .iter()
            .all(|cap| cand.declared_capabilities.contains(*cap))
        {
            continue;
        }

        // Round-4 P1-6, Round-11 P1-2, Round-13 Spec P1-2, Round-16 Spec P1-1, & Round-17 Spec P1-1:
        // 1. Reject candidates whose `[preflight]` or `prep_commands` contain any unproven
        //    state-changing or unsupported command (including unguarded `cargo fetch`)!
        // 2. Require matched workflow responsibilities to start strictly at index `0`
        //    (`cand.responsibilities[0..job_responsibilities.len()]`) with ZERO preceding commands,
        //    eliminating heuristic read-only prefix allowlists so `npm run lint -- --fix && npm run lint`
        //    or any other preceding command can NEVER hide state mutation before matched checks!
        let has_contiguous_match = !cand.has_unproven_prep_mutation
            && !job_responsibilities.is_empty()
            && cand.responsibilities.len() >= job_responsibilities.len()
            && cand.responsibilities[..job_responsibilities.len()]
                .iter()
                .zip(job_responsibilities.iter())
                .all(|(c, r)| responsibility_entry_matches(r, c));

        if !has_contiguous_match {
            let mut cand_pos: usize = 0;
            let mut matched_count: usize = 0;
            let mut missing: Vec<String> = Vec::new();
            for req_entry in job_responsibilities {
                if let Some(rel_idx) = cand.responsibilities[cand_pos..]
                    .iter()
                    .position(|c| responsibility_entry_matches(req_entry, c))
                {
                    cand_pos += rel_idx + 1;
                    matched_count += 1;
                } else if cand.responsibilities[..cand_pos]
                    .iter()
                    .any(|c| responsibility_entry_matches(req_entry, c))
                {
                    missing.push(format!("{} (out of execution order)", req_entry.key));
                } else {
                    missing.push(req_entry.key.clone());
                }
            }
            if missing.is_empty() {
                if cand.has_unproven_prep_mutation {
                    missing.push(
                        "unproven state-changing or unsupported command in [preflight] / prep_commands"
                            .to_string(),
                    );
                } else {
                    missing.push(
                        "unproven preceding or intervening command(s) around matched workflow steps"
                            .to_string(),
                    );
                }
            }
            if matched_count > 0 {
                let replace = match &best_partial {
                    None => true,
                    Some((_, prev_matched, prev_missing)) => {
                        missing.len() < prev_missing.len()
                            || (missing.len() == prev_missing.len()
                                && matched_count > *prev_matched)
                    }
                };
                if replace {
                    best_partial = Some((cand, matched_count, missing));
                }
            }
            continue;
        }

        let extra_specialized = cand
            .declared_capabilities
            .iter()
            .filter(|c| {
                SPECIALIZED_CAPABILITIES.contains(&c.as_str())
                    && !job_specialized.contains(c.as_str())
            })
            .count();
        let cand_total: usize = cand.responsibilities.len();
        let extra_responsibilities = cand_total.saturating_sub(total_required);
        let exact_name_bonus = usize::from(cand.group.name.eq_ignore_ascii_case(&job.job_id));
        full_matches.push((cand, extra_specialized, extra_responsibilities, exact_name_bonus));
    }

    if full_matches.is_empty() {
        if let Some((cand, _, missing_responsibilities)) = best_partial {
            return CheckGroupMatchOutcome::MissingResponsibilities {
                best_group_name: cand.group.name.clone(),
                missing_responsibilities,
                platform_arch: cand.platform.arch.clone(),
            };
        }
        return CheckGroupMatchOutcome::Uncovered;
    }

    // Deterministic ranking among groups covering 100% of responsibilities (P2-6):
    // 1. Native architecture match (`platform.arch == inv_arch`) beats cross-arch!
    // 2. Architecture-eligible (`native || arch_acknowledged`) beats unacknowledged cross-arch!
    // 3. Fewest unrelated extra specialized capabilities.
    // 4. Fewest extra responsibilities.
    // 5. Exact name match tie-breaker.
    // 6. Lexicographical group name tie-breaker.
    full_matches.sort_by(
        |(a_cand, a_spec, a_extra, a_name), (b_cand, b_spec, b_extra, b_name)| {
            let a_native = a_cand.platform.arch.eq_ignore_ascii_case(inv_arch);
            let b_native = b_cand.platform.arch.eq_ignore_ascii_case(inv_arch);
            let a_eligible = a_native || arch_acknowledged;
            let b_eligible = b_native || arch_acknowledged;
            b_native
                .cmp(&a_native)
                .then_with(|| b_eligible.cmp(&a_eligible))
                .then_with(|| a_spec.cmp(b_spec))
                .then_with(|| a_extra.cmp(b_extra))
                .then_with(|| b_name.cmp(a_name))
                .then_with(|| a_cand.group.name.cmp(&b_cand.group.name))
        },
    );

    let mut first_missing: Option<(String, Vec<String>, String)> = None;
    for (cand, _, _, _) in full_matches {
        if inv_artifacts.is_empty() {
            return CheckGroupMatchOutcome::Matched {
                candidate: cand,
                covered_artifacts: BTreeSet::new(),
                artifact_parity_notes: Vec::new(),
            };
        }
        if let Err(cap_err) = validate_group_artifact_collector_quota(
            inv_artifacts.iter().map(String::as_str),
            &cand.group.artifacts_on_failure,
        ) {
            if first_missing.is_none() {
                first_missing = Some((cand.group.name.clone(), vec![cap_err], cand.platform.arch.clone()));
            }
            continue;
        }
        let mut covered = BTreeSet::new();
        let mut notes = Vec::new();
        let mut missing = Vec::new();
        for art in inv_artifacts {
            if let Some(matched_glob) =
                find_matching_artifact_glob(art, &cand.group.artifacts_on_failure)
            {
                covered.insert(art.clone());
                notes.push(format!(
                    "'{art}' captured via check group '{}' artifacts_on_failure ('{matched_glob}'; bounded collector ceiling: up to {MAX_COLLECTOR_ARTIFACTS} files, {} KiB max per file)",
                    cand.group.name,
                    MAX_COLLECTOR_ARTIFACT_BYTES / 1024
                ));
            } else {
                missing.push(art.clone());
            }
        }
        if missing.is_empty() {
            return CheckGroupMatchOutcome::Matched {
                candidate: cand,
                covered_artifacts: covered,
                artifact_parity_notes: notes,
            };
        }
        if first_missing.is_none() {
            first_missing = Some((cand.group.name.clone(), missing, cand.platform.arch.clone()));
        }
    }

    let (group_name, missing_artifacts, platform_arch) = first_missing.expect("full_matches non-empty");
    CheckGroupMatchOutcome::MissingArtifactParity {
        group_name,
        missing_artifacts,
        platform_arch,
    }
}

/// Maximum number of failure artifacts collected by live Docker/Tart runner backends
/// (`tsf_adapters::runner_backend::MAX_COLLECTED_ARTIFACTS = 16`, Round-6 P2-3, Round-7 P2-4).
pub const MAX_COLLECTOR_ARTIFACTS: usize = 16;

/// Maximum per-file size in bytes collected by live Docker/Tart runner failure artifact collectors
/// (`tsf_adapters::runner_backend::DEFAULT_MAX_ARTIFACT_BYTES = 512 KiB`, Round-19 Spec P2-3).
pub const MAX_COLLECTOR_ARTIFACT_BYTES: usize = 512 * 1024;

/// Starvation-free per-pattern collector quota check matching the live Docker/Tart runner
/// collector (`select_starvation_free_failure_artifact_paths`, `MAX_COLLECTOR_ARTIFACTS = 16`)
/// (Round-8 P1-8 & P2-1):
///
/// The live collector partitions the 16-file cap into a guaranteed per-pattern quota
/// `base_quota = floor(16 / configured_patterns.len())` (with unused slots redistributed in pass 2).
/// Therefore artifact parity is provably starvation-free iff:
/// 1. `configured_patterns.len() <= 16` (checking EVERY configured capture pattern on the Check
///    group, NOT just required workflow artifacts, so extra unrelated configured patterns cannot
///    reduce `base_quota` to 0!).
/// 2. `required_artifacts.len() <= 16`.
/// 3. Every required workflow artifact matches a configured pattern (preferring exact match / most
///    specific pattern, with depth `<= 5`) AND at most ONE required artifact shares any given
///    configured pattern (so each required directory/file has its own dedicated guaranteed quota
///    `>= 1` slot — e.g. `["web/test-results/**", "web/playwright-report/**"]` gives 8 guaranteed
///    slots to each directory!).
fn validate_group_artifact_collector_quota<'a>(
    required_artifacts: impl IntoIterator<Item = &'a str>,
    configured_globs: &[String],
) -> Result<(), String> {
    let distinct_req: BTreeSet<&str> = required_artifacts
        .into_iter()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    // Round-21 Spec P2-4: Reserve 1 slot of the 16-file collector cap for `.tsf-omitted-artifacts.txt`
    // so diagnostic attachment on any oversized/omitted file can NEVER evict a guaranteed pattern's
    // sole artifact! (Effective guaranteed per-pattern capacity = `MAX_COLLECTOR_ARTIFACTS - 1` = 15.)
    const MAX_GUARANTEED_COLLECTOR_ARTIFACTS: usize = MAX_COLLECTOR_ARTIFACTS - 1;
    if distinct_req.is_empty() {
        return Ok(());
    }
    if distinct_req.len() > MAX_GUARANTEED_COLLECTOR_ARTIFACTS {
        return Err(format!(
            "requires {} artifacts, exceeding runner collector guaranteed limit of {MAX_GUARANTEED_COLLECTOR_ARTIFACTS} artifacts (1 of {MAX_COLLECTOR_ARTIFACTS} slots reserved for omission diagnostics)",
            distinct_req.len()
        ));
    }

    let distinct_configured: BTreeSet<&str> = configured_globs
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if distinct_configured.is_empty() {
        return Err("declares no artifacts_on_failure patterns".to_string());
    }
    if distinct_configured.len() > MAX_GUARANTEED_COLLECTOR_ARTIFACTS {
        return Err(format!(
            "configures {} artifacts_on_failure patterns, exceeding the {MAX_GUARANTEED_COLLECTOR_ARTIFACTS}-pattern guaranteed cap (1 of {MAX_COLLECTOR_ARTIFACTS} collector slots reserved for omission diagnostics)",
            distinct_configured.len()
        ));
    }

    let mut reqs_per_glob: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut total_required_patterns: usize = 0;
    for req in &distinct_req {
        let Some(matched_globs) = find_matching_artifact_globs(req, configured_globs) else {
            if has_unsupported_artifact_glob_syntax(req) {
                return Err(format!(
                    "required artifact '{req}' uses unsupported artifact glob syntax ('[...]'/'{{...}}') not implemented by TSF collector"
                ));
            }
            return Err(format!(
                "missing artifacts_on_failure coverage for required artifact '{req}'"
            ));
        };
        total_required_patterns = total_required_patterns.saturating_add(matched_globs.len());
        if total_required_patterns > MAX_GUARANTEED_COLLECTOR_ARTIFACTS {
            return Err(format!(
                "requires {total_required_patterns} capture patterns, exceeding runner collector guaranteed limit of {MAX_GUARANTEED_COLLECTOR_ARTIFACTS} artifacts (1 of {MAX_COLLECTOR_ARTIFACTS} slots reserved for omission diagnostics)"
            ));
        }
        for matched_glob in matched_globs {
            reqs_per_glob
                .entry(matched_glob.trim().to_string())
                .or_default()
                .push((*req).to_string());
        }
    }

    for (glob, reqs) in &reqs_per_glob {
        if reqs.len() > 1 {
            return Err(format!(
                "maps {} required artifacts ([{}]) to a single shared capture pattern '{glob}', which cannot be guaranteed against starvation under the {MAX_COLLECTOR_ARTIFACTS}-file runner collector cap; give each required artifact its own dedicated pattern",
                reqs.len(),
                reqs.join(", ")
            ));
        }
    }
    Ok(())
}

/// Maximum repo-relative path component depth traversed by real Docker/Tart failure artifact
/// collectors (`find . -maxdepth 6 -type f` inside `/workspace` where the repository lives at
/// `/workspace/<repo>/...`, leaving at most **5** repo-relative components / 4 slashes!)
/// (Round-4 P1-5, Round-5 P1-5).
const MAX_REPO_RELATIVE_ARTIFACT_DEPTH: usize = 5;

fn artifact_exceeds_collector_depth(norm_path: &str) -> bool {
    let fixed_segments = norm_path
        .split('/')
        .filter(|s| !s.is_empty() && *s != "**")
        .count();
    if norm_path.ends_with("/**") {
        // Files under `<dir>/**` sit at depth >= `fixed_segments + 1`, so if `fixed_segments >= 5`,
        // ZERO files can be found under `/workspace/<repo>/...` with `find . -maxdepth 6`!
        fixed_segments >= MAX_REPO_RELATIVE_ARTIFACT_DEPTH
    } else {
        // Both explicit file paths (`a/b/c/d/e/f.json`, fixed=6) AND patterns containing `**`
        // (`a/b/c/d/e/f/**/*.zip`, fixed=7) require at least `fixed_segments` repo-relative
        // components!
        fixed_segments > MAX_REPO_RELATIVE_ARTIFACT_DEPTH
    }
}

/// Detect macOS `.xcresult` directory bundle paths (e.g. `build/unit.xcresult`,
/// `build/test-results/*.xcresult` — Round-13 Spec P1-6).
///
/// `.xcresult` bundles are directories on macOS, whereas the runner collector scans regular files
/// (`find . -maxdepth 6 -type f`). Bare `.xcresult` globs match ZERO files and MUST require
/// recursive bundle capture (`<path>/**`)!
fn is_xcresult_bundle_artifact(norm_path: &str) -> bool {
    norm_path.to_ascii_lowercase().ends_with(".xcresult")
}

/// Reject artifact glob syntax not implemented by TSF's failure-artifact collector
/// (`tsf_policy::mcp::glob_match` treats `[`, `]`, `{`, `}` literally — Round-14 Spec P1-4).
fn has_unsupported_artifact_glob_syntax(path: &str) -> bool {
    path.chars().any(|c| matches!(c, '[' | ']' | '{' | '}'))
}

/// Reject non-canonical interior `.` or `..` path segments AND repeated path separators (`//`,
/// e.g. `reports//traces/`, `reports//traces/**`, `reports/./traces/`, `./reports/./a.txt`) that
/// `find` / `glob_match` never canonicalize identically across workflow uploads and runner
/// collectors (Round-17 Spec P2-5, Round-18 Spec P2-4).
fn has_non_canonical_dot_segment(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.contains("//") {
        return true;
    }
    let mut rest = trimmed;
    while let Some(stripped) = rest.strip_prefix("./") {
        rest = stripped;
    }
    if rest.is_empty() || rest == "." || rest == ".." {
        return true;
    }
    rest.split('/').any(|seg| seg == "." || seg == "..")
}

fn required_capture_globs_for_artifact(inv_artifact: &str) -> Option<Vec<String>> {
    let raw_trimmed = inv_artifact.trim();
    if is_outside_workspace_artifact(raw_trimmed)
        || has_unsupported_artifact_glob_syntax(raw_trimmed)
        || has_non_canonical_dot_segment(raw_trimmed)
    {
        return None;
    }
    let norm_inv = normalize_artifact_pattern(raw_trimmed);
    if artifact_exceeds_collector_depth(&norm_inv) {
        return None;
    }
    if is_xcresult_bundle_artifact(&norm_inv) {
        let dir_glob = format!("{norm_inv}/**");
        if artifact_exceeds_collector_depth(&dir_glob) {
            return None;
        }
        Some(vec![dir_glob])
    } else if !norm_inv.ends_with("/**") {
        // Round-16 Spec P1-5 & Round-17 Spec P1-7: In GitHub Actions `actions/upload-artifact`
        // (`@actions/glob` with `implicitDescendants: true`), ANY non-`/**` pattern — whether
        // literal (`reports`, `reports/html.v1`) OR wildcard (`reports/*`, `reports/traces/*.zip`)
        // — matches BOTH regular files AND matched directories plus all their descendants!
        // Require BOTH `<norm_inv>` AND `<norm_inv>/**` in `artifacts_on_failure` so TSF's
        // regular-file runner collector captures every file `upload-artifact` would upload!
        let dir_glob = format!("{norm_inv}/**");
        if artifact_exceeds_collector_depth(&dir_glob) {
            return None;
        }
        Some(vec![norm_inv, dir_glob])
    } else {
        Some(vec![norm_inv])
    }
}

fn find_exact_configured_glob<'a>(required_norm: &str, group_globs: &'a [String]) -> Option<&'a str> {
    for glob in group_globs {
        let raw_glob = glob.trim();
        if is_outside_workspace_artifact(raw_glob)
            || has_unsupported_artifact_glob_syntax(raw_glob)
            || has_non_canonical_dot_segment(raw_glob)
        {
            continue;
        }
        // P1-7: Real runner collectors match file paths via `glob_match`; a trailing-slash pattern
        // (`web/test-results/`) matches ZERO files in the live runner and MUST fail closed!
        if raw_glob.ends_with('/') {
            continue;
        }
        let norm_glob = raw_glob.trim_start_matches("./");
        if artifact_exceeds_collector_depth(norm_glob) {
            continue;
        }
        if required_norm == norm_glob {
            return Some(glob.as_str());
        }
    }
    None
}

fn find_matching_artifact_globs<'a>(
    inv_artifact: &str,
    group_globs: &'a [String],
) -> Option<Vec<&'a str>> {
    let required_globs = required_capture_globs_for_artifact(inv_artifact)?;
    let mut matched = Vec::with_capacity(required_globs.len());
    for req in &required_globs {
        let found = find_exact_configured_glob(req, group_globs)?;
        matched.push(found);
    }
    Some(matched)
}

/// Strict path-containment artifact parity matcher matching real Docker/Tart collector
/// semantics (`find . -maxdepth 6 -type f` inside workspace root + `tsf_policy::mcp::glob_match`)
/// (P1-5, P1-6, Round-12 P2-3).
///
/// - Rejects any artifact referencing outside the workspace root (`${{ runner.temp }}`,
///   `$RUNNER_TEMP`, absolute `/...`, or `..`) because runner collectors only scan inside workspace.
/// - Rejects single wildcard `dir/*` covering recursive `dir/**` (`*` does not cross `/`).
/// - Rejects unrelated directory matches (`other/*.zip` NEVER satisfies `web/traces/*.zip`).
/// - Rejects ambiguous bare directory uploads (`reports`) unless BOTH `reports` and `reports/**`
///   are configured in `artifacts_on_failure`!
fn find_matching_artifact_glob<'a>(inv_artifact: &str, group_globs: &'a [String]) -> Option<&'a str> {
    find_matching_artifact_globs(inv_artifact, group_globs)
        .and_then(|v| v.into_iter().next())
}

fn is_outside_workspace_artifact(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    path.is_empty()
        || path.starts_with('/')
        || path.starts_with('~')
        || path.contains("..")
        || lower.contains("runner.temp")
        || lower.contains("runner_temp")
        || lower.contains("${{")
        || path.starts_with('$')
}

fn normalize_artifact_pattern(raw: &str) -> String {
    let trimmed = raw.trim().trim_start_matches("./");
    if let Some(stripped) = trimmed.strip_suffix('/') {
        format!("{stripped}/**")
    } else {
        trimmed.to_string()
    }
}

/// Strict trigger parity evaluator (P1-4, P1-5):
/// - `pull_request` rejects `branches_ignore`, `paths`, `paths_ignore`, and non-default `types`
///   outside `{opened, reopened, synchronize}`.
/// - `pull_request` targeting solely `[base_branch]` is covered automatically; unrestricted
///   `pull_request:` (`branches` empty) requires explicit `acknowledge_pr_base_branch_scope`.
/// - `push` is covered ONLY when `publish_base_checks == true`, no `tags`/`tags_ignore`/`paths`/
///   `paths_ignore`/`branches_ignore` filters are set, and `branches` explicitly targets ONLY `base_branch`.
/// - `pull_request_target` (`Other`), `schedule`, and other events are NEVER implicitly covered.
fn compute_trigger_parity(
    workflow_triggers: &[TriggerSelector],
    base_branch: &str,
    publish_base_checks: bool,
    acknowledge_pr_base_branch_scope: bool,
) -> (BTreeSet<TriggerSelector>, Vec<String>) {
    let mut covered = BTreeSet::new();
    let mut notes = Vec::new();

    for trigger in workflow_triggers {
        match trigger {
            TriggerSelector::PullRequest {
                branches,
                branches_ignore,
                paths,
                paths_ignore,
                activity_scope,
                ..
            } => {
                if !branches_ignore.is_empty() || !paths.is_empty() || !paths_ignore.is_empty() {
                    continue;
                }
                // Round-25 Standards P2-2: Check provider-normalized `PullRequestActivityScope`
                // parsed in `tsf-adapters` (ZERO raw GitHub PR event strings in `tsf-policy`!).
                if *activity_scope != PullRequestActivityScope::HeadUpdatesOnly {
                    continue;
                }
                // Round-23 Spec P1-8: Reject branch-filter pattern metacharacters (`*`, `?`, `+`,
                // `[`, `]`, `!`) in literal branch trigger-parity equality so `branches: [release+]`
                // NEVER matches literal branch `release+`!
                let is_exact_literal_base_branch = branches.len() == 1
                    && !contains_branch_filter_metachar(base_branch)
                    && branches
                        .iter()
                        .all(|b| b == base_branch && !contains_branch_filter_metachar(b));
                if is_exact_literal_base_branch {
                    covered.insert(trigger.clone());
                    notes.push(format!(
                        "pull_request:{base_branch} covered by TSF PR Brakes targeting '{base_branch}'"
                    ));
                } else if branches.is_empty() && acknowledge_pr_base_branch_scope {
                    covered.insert(trigger.clone());
                    notes.push(format!(
                        "pull_request (unrestricted) narrowed to TSF PR Brakes targeting '{base_branch}' (operator-acknowledged)"
                    ));
                }
            }
            TriggerSelector::Push {
                branches,
                branches_ignore,
                tags,
                tags_ignore,
                paths,
                paths_ignore,
            } => {
                let covers_base_only = tags.is_empty()
                    && tags_ignore.is_empty()
                    && branches_ignore.is_empty()
                    && paths.is_empty()
                    && paths_ignore.is_empty()
                    && branches.len() == 1
                    && !contains_branch_filter_metachar(base_branch)
                    && branches
                        .iter()
                        .all(|b| b == base_branch && !contains_branch_filter_metachar(b));
                if publish_base_checks && covers_base_only {
                    covered.insert(trigger.clone());
                    notes.push(format!(
                        "push:{base_branch} covered by TSF base-branch Brakes (publish_base_checks=true)"
                    ));
                }
            }
            TriggerSelector::WorkflowDispatch => {
                // Handled explicitly via WorkflowDispatchDisposition on RetireJob / RetireWorkflow.
            }
            TriggerSelector::Schedule { .. } | TriggerSelector::Other { .. } => {}
        }
    }

    notes.sort();
    notes.dedup();
    (covered, notes)
}

/// Returns `true` if `s` contains workflow branch/tag filter pattern metacharacters
/// (`*`, `?`, `+`, `[`, `]`, `!`) so literal branch equality cannot be assumed (Round-23 Spec P1-8).
fn contains_branch_filter_metachar(s: &str) -> bool {
    s.bytes()
        .any(|b| matches!(b, b'*' | b'?' | b'+' | b'[' | b']' | b'!'))
}

#[derive(Debug, Clone)]
enum FilterAtom {
    Literal(char),
    CharClass {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
    Star,
    DoubleStar,
    /// Quantified preceding single-character atom (`?` => 0..=1, `+` => 1..=inf).
    Quantified {
        atom: Box<FilterAtom>,
        min: usize,
        max_one: bool,
    },
}

impl FilterAtom {
    fn matches_single_char(&self, ch: char) -> bool {
        match self {
            FilterAtom::Literal(expected) => ch == *expected,
            FilterAtom::CharClass { negated, ranges } => {
                if ch == '/' {
                    return false;
                }
                let hit = ranges.iter().any(|(lo, hi)| ch >= *lo && ch <= *hi);
                if *negated { !hit } else { hit }
            }
            _ => false,
        }
    }
}

fn parse_github_filter_atoms(pattern: &str) -> Vec<FilterAtom> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut atoms: Vec<FilterAtom> = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        match ch {
            '\\' if i + 1 < chars.len() => {
                atoms.push(FilterAtom::Literal(chars[i + 1]));
                i += 2;
            }
            '*' if i + 1 < chars.len() && chars[i + 1] == '*' => {
                atoms.push(FilterAtom::DoubleStar);
                i += 2;
            }
            '*' => {
                atoms.push(FilterAtom::Star);
                i += 1;
            }
            '[' => {
                // Parse character class `[abc]`, `[a-z]`, `[!a-z]`, `[^a-z]`.
                let mut j = i + 1;
                let negated = if j < chars.len() && matches!(chars[j], '!' | '^') {
                    j += 1;
                    true
                } else {
                    false
                };
                let mut ranges = Vec::new();
                let mut closed = false;
                while j < chars.len() {
                    if chars[j] == ']' && !ranges.is_empty() {
                        closed = true;
                        j += 1;
                        break;
                    }
                    let start_ch = if chars[j] == '\\' && j + 1 < chars.len() {
                        j += 2;
                        chars[j - 1]
                    } else {
                        let c = chars[j];
                        j += 1;
                        c
                    };
                    if j + 1 < chars.len() && chars[j] == '-' && chars[j + 1] != ']' {
                        j += 1;
                        let end_ch = if chars[j] == '\\' && j + 1 < chars.len() {
                            j += 2;
                            chars[j - 1]
                        } else {
                            let c = chars[j];
                            j += 1;
                            c
                        };
                        ranges.push((start_ch, end_ch));
                    } else {
                        ranges.push((start_ch, start_ch));
                    }
                }
                if closed {
                    atoms.push(FilterAtom::CharClass { negated, ranges });
                    i = j;
                } else {
                    atoms.push(FilterAtom::Literal('['));
                    i += 1;
                }
            }
            '?' | '+' => {
                // Official GitHub Actions filter-pattern syntax (Round-13 Spec P2-2):
                // `?` matches zero or one of the preceding character/class;
                // `+` matches one or more of the preceding character/class!
                if let Some(prev) = atoms.pop() {
                    if matches!(prev, FilterAtom::Literal(_) | FilterAtom::CharClass { .. }) {
                        atoms.push(FilterAtom::Quantified {
                            atom: Box::new(prev),
                            min: if ch == '?' { 0 } else { 1 },
                            max_one: ch == '?',
                        });
                    } else {
                        atoms.push(prev);
                        atoms.push(FilterAtom::Literal(ch));
                    }
                } else {
                    atoms.push(FilterAtom::Literal(ch));
                }
                i += 1;
            }
            _ => {
                atoms.push(FilterAtom::Literal(ch));
                i += 1;
            }
        }
    }
    atoms
}

/// Pure official GitHub Actions filter pattern matcher supporting `**` (any chars incl. `/`),
/// `*` (non-`/`), `?` (zero or one of preceding char/class), `+` (one or more of preceding
/// char/class), `[...]` character classes, and `\` escapes in polynomial time (Round-12 P2-4,
/// Round-13 Spec P2-2).
pub fn github_branch_glob_matches(pattern: &str, branch: &str) -> bool {
    let atoms = parse_github_filter_atoms(pattern);
    let s: Vec<char> = branch.chars().collect();
    let m = atoms.len();
    let n = s.len();
    let mut dp = vec![vec![false; n + 1]; m + 1];
    dp[m][n] = true;
    for i in (0..m).rev() {
        match &atoms[i] {
            FilterAtom::DoubleStar => {
                dp[i][n] = dp[i + 1][n];
                for j in (0..n).rev() {
                    dp[i][j] = dp[i + 1][j] || dp[i][j + 1];
                }
            }
            FilterAtom::Star => {
                dp[i][n] = dp[i + 1][n];
                for j in (0..n).rev() {
                    dp[i][j] = dp[i + 1][j] || (s[j] != '/' && dp[i][j + 1]);
                }
            }
            FilterAtom::Quantified { atom, min, max_one } => {
                if *min == 0 {
                    dp[i][n] = dp[i + 1][n];
                }
                for j in (0..n).rev() {
                    let mut ok = *min == 0 && dp[i + 1][j];
                    if atom.matches_single_char(s[j]) {
                        if *max_one {
                            ok = ok || dp[i + 1][j + 1];
                        } else {
                            // `+` (1 or more): consume one char and either finish or keep consuming.
                            ok = ok || dp[i + 1][j + 1] || dp[i][j + 1];
                        }
                    }
                    dp[i][j] = ok;
                }
            }
            single => {
                for j in (0..n).rev() {
                    dp[i][j] = single.matches_single_char(s[j]) && dp[i + 1][j + 1];
                }
            }
        }
    }
    dp[0][0]
}

/// Evaluate an ordered GitHub Actions `branches` / `branches-ignore` pattern list with exact
/// sequential `!` negation semantics (Round-12 P2-4).
pub fn github_ordered_pattern_list_matches(patterns: &[String], branch: &str) -> bool {
    let mut matched = false;
    for raw in patterns {
        let pat = raw.trim();
        if pat.is_empty() {
            continue;
        }
        if let Some(neg) = pat.strip_prefix('!') {
            if github_branch_glob_matches(neg, branch) {
                matched = false;
            }
        } else if github_branch_glob_matches(pat, branch) {
            matched = true;
        }
    }
    matched
}

fn push_filter_matches_branch(
    branches: &[String],
    branches_ignore: &[String],
    tags: &[String],
    tags_ignore: &[String],
    base_branch: &str,
) -> bool {
    if !branches_ignore.is_empty() {
        !github_ordered_pattern_list_matches(branches_ignore, base_branch)
    } else if !branches.is_empty() {
        github_ordered_pattern_list_matches(branches, base_branch)
    } else {
        // Round-13 Spec P2-2: Tag-only push filters (`tags:` OR `tags-ignore:` without branch
        // selectors) trigger on tags, NOT default-branch pushes!
        tags.is_empty() && tags_ignore.is_empty()
    }
}

/// Advisory-only release cost inspection (P2-6, Round-12 P2-4, Round-13 Spec P2-2):
/// Evaluates default-branch push against the repository's ACTUAL configured `base_branch` using
/// official GitHub Actions filter-pattern + ordered `!` negation semantics, ignoring tag-only
/// (`tags:` / `tags-ignore:`) triggers!
fn inspect_release_cost_advisory(
    wf: &ParsedCiWorkflow,
    base_branch: &str,
    observed_minutes: Option<u32>,
) -> Option<ReleaseCostAdvisory> {
    let triggers_default_branch_push = if !wf.push_branch_filters.is_empty() {
        wf.push_branch_filters.iter().any(|f| {
            push_filter_matches_branch(
                &f.branches,
                &f.branches_ignore,
                &f.tags,
                &f.tags_ignore,
                base_branch,
            )
        })
    } else {
        wf.inventory.triggers.iter().any(|t| match t {
            TriggerSelector::Push {
                branches,
                branches_ignore,
                tags,
                tags_ignore,
                ..
            } => {
                // Fallback for synthetic `ParsedCiWorkflow` without ordered `push_branch_filters`:
                // evaluate positive patterns before `!` negations.
                let ordered_set = |set: &BTreeSet<String>| -> Vec<String> {
                    let mut v: Vec<String> = set
                        .iter()
                        .filter(|s| !s.starts_with('!'))
                        .cloned()
                        .collect();
                    v.extend(set.iter().filter(|s| s.starts_with('!')).cloned());
                    v
                };
                let b = ordered_set(branches);
                let bi = ordered_set(branches_ignore);
                let tg: Vec<String> = tags.iter().cloned().collect();
                let tgi: Vec<String> = tags_ignore.iter().cloned().collect();
                push_filter_matches_branch(&b, &bi, &tg, &tgi, base_branch)
            }
            _ => false,
        })
    };
    let any_qemu = wf.job_inspections.values().any(|j| j.uses_qemu_multi_arch);
    let mut build_targets: BTreeSet<String> = BTreeSet::new();
    let mut downstream_refs: BTreeSet<String> = BTreeSet::new();
    for job in wf.job_inspections.values() {
        for plat in &job.build_platforms {
            build_targets.insert(plat.clone());
        }
        for ds in &job.downstream_references {
            downstream_refs.insert(ds.clone());
        }
    }
    let multi_arch = any_qemu || build_targets.len() >= 2;

    if !(wf.inventory.is_release_workflow && triggers_default_branch_push)
        && !(triggers_default_branch_push && multi_arch)
    {
        return None;
    }

    let trigger_summary = format_trigger_summary(&wf.inventory.triggers);
    let build_targets_vec: Vec<String> = build_targets.into_iter().collect();
    let downstream_vec: Vec<String> = downstream_refs.into_iter().collect();

    let (estimated_minutes_per_run, is_observed_cost, cost_basis) = match observed_minutes {
        Some(obs) => (obs, true, "observed hosted workflow run duration"),
        None => {
            if any_qemu && build_targets_vec.len() >= 2 {
                (
                    86,
                    false,
                    "fallback heuristic estimate for QEMU-emulated multi-arch container builds; no live duration observation supplied",
                )
            } else if build_targets_vec.len() >= 2 {
                (
                    30,
                    false,
                    "fallback heuristic estimate for multi-target container builds; no live duration observation supplied",
                )
            } else {
                (
                    15,
                    false,
                    "fallback heuristic estimate for default-branch release builds; no live duration observation supplied",
                )
            }
        }
    };

    let downstream_clause = if downstream_vec.is_empty() {
        String::new()
    } else {
        format!(
            " (note downstream references: {})",
            downstream_vec.join(", ")
        )
    };
    let recommendation = format!(
        "Advisory only (never mutated automatically): '{}' runs on default-branch '{base_branch}' push ({trigger_summary}) building [{}]{downstream_clause}; ~{estimated_minutes_per_run} hosted min/run ({cost_basis}). Consider restricting publishing to version tags (e.g. v*) and workflow_dispatch via a separate operator delivery-policy decision.",
        wf.inventory.path,
        if build_targets_vec.is_empty() {
            "release artifacts".to_string()
        } else {
            build_targets_vec.join(", ")
        }
    );

    Some(ReleaseCostAdvisory {
        workflow_path: wf.inventory.path.clone(),
        trigger_summary,
        build_targets: build_targets_vec,
        estimated_minutes_per_run,
        is_observed_cost,
        downstream_references: downstream_vec,
        recommendation,
    })
}

fn format_trigger_summary(triggers: &[TriggerSelector]) -> String {
    let mut parts = Vec::new();
    for t in triggers {
        match t {
            TriggerSelector::Push { branches, tags, .. } => {
                if !branches.is_empty() {
                    let b: Vec<&str> = branches.iter().map(String::as_str).collect();
                    parts.push(format!("push:{}", b.join(",")));
                }
                if !tags.is_empty() {
                    let tg: Vec<&str> = tags.iter().map(String::as_str).collect();
                    parts.push(format!("tags:{}", tg.join(",")));
                }
                if branches.is_empty() && tags.is_empty() {
                    parts.push("push".to_string());
                }
            }
            TriggerSelector::PullRequest { branches, .. } => {
                if branches.is_empty() {
                    parts.push("pull_request".to_string());
                } else {
                    let b: Vec<&str> = branches.iter().map(String::as_str).collect();
                    parts.push(format!("pull_request:{}", b.join(",")));
                }
            }
            TriggerSelector::WorkflowDispatch => parts.push("workflow_dispatch".to_string()),
            TriggerSelector::Schedule { cron } => parts.push(format!("schedule:{cron}")),
            TriggerSelector::Other { event } => parts.push(event.clone()),
        }
    }
    parts.join(", ")
}

/// Map each upstream workflow path to the sorted set of downstream workflow paths that declare
/// a cross-workflow dependency on it (e.g. `on.workflow_run.workflows: ["CI"]`), so BOTH retirement
/// synthesis AND standalone `validate_ci_migration_plan` suppress/reject ALL edits on depended-upon
/// upstream workflows (Round-26 Spec P1-3 & Round-27 Spec P2-2).
fn collect_protected_upstream_workflow_paths(
    inventory: &[WorkflowInventoryEntry],
) -> BTreeMap<String, BTreeSet<String>> {
    let mut protected: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for dep_inv in inventory {
        if dep_inv.upstream_workflow_dependencies.is_empty() {
            continue;
        }
        for raw_target in &dep_inv.upstream_workflow_dependencies {
            let needle = raw_target.trim().to_ascii_lowercase();
            if needle.is_empty() {
                continue;
            }
            for cand_inv in inventory {
                if cand_inv.path == dep_inv.path {
                    continue;
                }
                let cand_path = cand_inv.path.as_str();
                let file_name = cand_path.rsplit('/').next().unwrap_or(cand_path);
                let file_stem = file_name
                    .strip_suffix(".yml")
                    .or_else(|| file_name.strip_suffix(".yaml"))
                    .unwrap_or(file_name);
                let matches_target = cand_inv
                    .workflow_name
                    .as_deref()
                    .is_some_and(|n| n.trim().to_ascii_lowercase() == needle)
                    || cand_path.to_ascii_lowercase() == needle
                    || file_name.to_ascii_lowercase() == needle
                    || file_stem.to_ascii_lowercase() == needle;
                if matches_target {
                    protected
                        .entry(cand_path.to_string())
                        .or_default()
                        .insert(dep_inv.path.clone());
                }
            }
        }
    }
    protected
}

fn synthesize_fail_closed_proposed_edits(
    resolved_inventory_by_path: &BTreeMap<&str, WorkflowInventoryEntry>,
    coverage_entries: &[CiCoverageEntry],
    advisories: &[ReleaseCostAdvisory],
    protected_upstream_workflows: &BTreeMap<String, BTreeSet<String>>,
    acknowledgments: &CiMigrationOperatorAcknowledgments,
) -> Vec<CiWorkflowEdit> {
    let advisory_paths: BTreeSet<&str> = advisories
        .iter()
        .map(|a| a.workflow_path.as_str())
        .collect();
    let coverage_by_key: BTreeMap<(&str, &str), &CiCoverageEntry> = coverage_entries
        .iter()
        .map(|c| ((c.workflow_path.as_str(), c.job_id.as_str()), c))
        .collect();

    let mut edits = Vec::new();
    for (&path, inv) in resolved_inventory_by_path {
        if inv.is_release_workflow
            || advisory_paths.contains(path)
            || protected_upstream_workflows.contains_key(path)
            || inv.jobs.is_empty()
            || !inv.opaque_jobs.is_empty()
        {
            continue;
        }
        let required_triggers: Vec<&TriggerSelector> = inv
            .triggers
            .iter()
            .filter(|t| !matches!(t, TriggerSelector::WorkflowDispatch))
            .collect();
        if required_triggers.is_empty() {
            // Manual-only workflows (workflow_dispatch only) are never auto-retired.
            continue;
        }

        let mut retirable_jobs: BTreeSet<&str> = BTreeSet::new();
        for job_id in &inv.jobs {
            if let Some(&cov) = coverage_by_key.get(&(path, job_id.as_str()))
                && validate_migrated_coverage(inv, cov, &required_triggers).is_ok()
            {
                retirable_jobs.insert(job_id.as_str());
            }
        }

        if retirable_jobs.is_empty() {
            continue;
        }

        if retirable_jobs.len() == inv.jobs.len() {
            let has_dispatch = inv.triggers.contains(&TriggerSelector::WorkflowDispatch);
            if !has_dispatch {
                edits.push(CiWorkflowEdit::RetireWorkflow {
                    path: path.to_string(),
                    expected_blob_sha256: inv.blob_sha256.clone(),
                    workflow_dispatch_disposition: Some(WorkflowDispatchDisposition::NotPresent),
                });
            } else if let Some(&disp) = acknowledgments.workflow_dispatch_dispositions.get(path)
                && matches!(
                    disp,
                    WorkflowDispatchDisposition::RetainSeparateEntryPoint
                        | WorkflowDispatchDisposition::ExplicitlyRetiredByOperator
                )
            {
                edits.push(CiWorkflowEdit::RetireWorkflow {
                    path: path.to_string(),
                    expected_blob_sha256: inv.blob_sha256.clone(),
                    workflow_dispatch_disposition: Some(disp),
                });
            } else {
                // `workflow_dispatch` is present without an explicit RetireWorkflow disposition:
                // narrow triggers by removing only the proven non-dispatch triggers while
                // preserving manual `workflow_dispatch` intact (never implicitly emptying workflow).
                for trigger in required_triggers {
                    edits.push(CiWorkflowEdit::RemoveTrigger {
                        path: path.to_string(),
                        expected_blob_sha256: inv.blob_sha256.clone(),
                        trigger: trigger.clone(),
                    });
                }
            }
            continue;
        }

        // Partial migration: compute surviving jobs fixed point so NO surviving job ever
        // depends on a retired job via `needs:` (Spec §4.2 fail-closed rule).
        let mut surviving: BTreeSet<&str> = inv
            .jobs
            .iter()
            .map(String::as_str)
            .filter(|j| !retirable_jobs.contains(j))
            .collect();
        loop {
            let mut changed = false;
            let current_surviving: Vec<&str> = surviving.iter().copied().collect();
            for s_job in current_surviving {
                if let Some(deps) = inv.needs_edges.get(s_job) {
                    for dep in deps {
                        if surviving.insert(dep.as_str()) {
                            changed = true;
                        }
                    }
                }
            }
            if !changed {
                break;
            }
        }

        // Round-41 Defense-in-Depth: Suppress automatic partial `RetireJob` proposals on any
        // workflow where ANY surviving (non-`Migrated`) job contains unmodeled/opaque steps
        // (`UnsupportedBarrier`, custom `shell:`, or unsupported action inputs), while preserving
        // partial `RetireJob` when all surviving jobs are fully modeled verification jobs blocked
        // solely on missing host capabilities/artifacts (such as `shelfarr`'s `container` job)!
        if surviving.iter().any(|&s_job| inv.opaque_jobs.contains(s_job)) {
            continue;
        }

        // P1-5: Partial `RetireJob` on a workflow declaring `workflow_dispatch` also removes
        // retired jobs from manual dispatches; require an explicit operator disposition!
        let has_dispatch = inv.triggers.contains(&TriggerSelector::WorkflowDispatch);
        let approved_dispatch_disp = if has_dispatch {
            match acknowledgments.workflow_dispatch_dispositions.get(path).copied() {
                Some(
                    d @ (WorkflowDispatchDisposition::RetainSeparateEntryPoint
                    | WorkflowDispatchDisposition::ExplicitlyRetiredByOperator),
                ) => Some(d),
                _ => continue,
            }
        } else {
            None
        };

        for job_id in &inv.jobs {
            if retirable_jobs.contains(job_id.as_str()) && !surviving.contains(job_id.as_str()) {
                edits.push(CiWorkflowEdit::RetireJob {
                    path: path.to_string(),
                    expected_blob_sha256: inv.blob_sha256.clone(),
                    job_id: job_id.clone(),
                    workflow_dispatch_disposition: approved_dispatch_disp,
                });
            }
        }
    }

    edits
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::GitHostId;

    fn pr_trigger(branches: BTreeSet<String>) -> TriggerSelector {
        TriggerSelector::PullRequest {
            branches,
            branches_ignore: BTreeSet::new(),
            paths: BTreeSet::new(),
            paths_ignore: BTreeSet::new(),
            types: BTreeSet::new(),
            activity_scope: PullRequestActivityScope::HeadUpdatesOnly,
        }
    }

    fn push_trigger(branches: BTreeSet<String>, tags: BTreeSet<String>) -> TriggerSelector {
        TriggerSelector::Push {
            branches,
            branches_ignore: BTreeSet::new(),
            tags,
            tags_ignore: BTreeSet::new(),
            paths: BTreeSet::new(),
            paths_ignore: BTreeSet::new(),
        }
    }

    fn shelfarr_inventory() -> Vec<WorkflowInventoryEntry> {
        vec![
            WorkflowInventoryEntry {
                path: ".github/workflows/ci.yml".into(),
                blob_sha256: "ci_blob_sha".into(),
                workflow_name: Some("CI".into()),
                upstream_workflow_dependencies: Vec::new(),
                triggers: vec![
                    pr_trigger(BTreeSet::new()),
                    push_trigger(BTreeSet::from(["main".into()]), BTreeSet::new()),
                ],
                jobs: vec![
                    "rust-and-openapi".into(),
                    "playwright-e2e".into(),
                    "container".into(),
                ],
                needs_edges: BTreeMap::from([(
                    "container".into(),
                    BTreeSet::from(["rust-and-openapi".into()]),
                )]),
                runs_on_arch: BTreeMap::from([
                    ("rust-and-openapi".into(), "x86_64".into()),
                    ("playwright-e2e".into(), "x86_64".into()),
                    ("container".into(), "x86_64".into()),
                ]),
                checkout_target: BTreeMap::from([
                    ("rust-and-openapi".into(), VerificationTarget::ProposedMerge),
                    ("playwright-e2e".into(), VerificationTarget::ProposedMerge),
                    ("container".into(), VerificationTarget::ProposedMerge),
                ]),
                artifact_steps: BTreeMap::from([(
                    "playwright-e2e".into(),
                    vec!["web/playwright-report/**".into()],
                )]),
                permissions: BTreeSet::from(["contents:read".into()]),
                secrets_referenced: BTreeSet::new(),
                is_release_workflow: false,
                opaque_jobs: BTreeSet::new(),
            },
            WorkflowInventoryEntry {
                path: ".github/workflows/release.yml".into(),
                blob_sha256: "release_blob_sha".into(),
                workflow_name: Some("Release".into()),
                upstream_workflow_dependencies: Vec::new(),
                triggers: vec![push_trigger(
                    BTreeSet::from(["main".into()]),
                    BTreeSet::from(["v*".into()]),
                )],
                jobs: vec!["docker-publish".into()],
                needs_edges: BTreeMap::new(),
                runs_on_arch: BTreeMap::from([("docker-publish".into(), "x86_64".into())]),
                checkout_target: BTreeMap::new(),
                artifact_steps: BTreeMap::new(),
                permissions: BTreeSet::from(["packages:write".into()]),
                secrets_referenced: BTreeSet::new(),
                is_release_workflow: true,
                opaque_jobs: BTreeSet::new(),
            },
        ]
    }

    fn cov(job_id: &str, disposition: CiDisposition, group: Option<&str>) -> CiCoverageEntry {
        CiCoverageEntry {
            workflow_path: ".github/workflows/ci.yml".into(),
            job_id: job_id.into(),
            disposition,
            target_check_group: group.map(str::to_string),
            target_platform_id: (disposition == CiDisposition::Migrated)
                .then(|| PlatformId::new("studio-linux-web").unwrap()),
            target_image_revision: (disposition == CiDisposition::Migrated)
                .then(|| "sha256:abcd".into()),
            architecture_parity: ArchitectureParity {
                source_arch: "x86_64".into(),
                target_arch: "arm64".into(),
                execution_mode: ArchitectureExecutionMode::Native,
                operator_acknowledged: true,
            },
            verification_target: VerificationTarget::ProposedMerge,
            verification_target_operator_acknowledged: false,
            covered_triggers: BTreeSet::from([
                pr_trigger(BTreeSet::new()),
                push_trigger(BTreeSet::from(["main".into()]), BTreeSet::new()),
            ]),
            trigger_parity_notes: vec!["pull_request + push:main covered".into()],
            covered_artifacts: BTreeSet::new(),
            artifact_parity_notes: Vec::new(),
            blocking_reason: (disposition == CiDisposition::Blocked)
                .then(|| "awaits TartLinuxRunner".into()),
        }
    }

    fn release_cov() -> CiCoverageEntry {
        CiCoverageEntry {
            workflow_path: ".github/workflows/release.yml".into(),
            job_id: "docker-publish".into(),
            disposition: CiDisposition::Retained,
            target_check_group: None,
            target_platform_id: None,
            target_image_revision: None,
            architecture_parity: ArchitectureParity {
                source_arch: "x86_64".into(),
                target_arch: "x86_64".into(),
                execution_mode: ArchitectureExecutionMode::Native,
                operator_acknowledged: true,
            },
            verification_target: VerificationTarget::BaseBranch,
            verification_target_operator_acknowledged: false,
            covered_triggers: BTreeSet::new(),
            trigger_parity_notes: Vec::new(),
            covered_artifacts: BTreeSet::new(),
            artifact_parity_notes: Vec::new(),
            blocking_reason: None,
        }
    }

    fn release_advisory() -> ReleaseCostAdvisory {
        ReleaseCostAdvisory {
            workflow_path: ".github/workflows/release.yml".into(),
            trigger_summary: "push:main, v*, workflow_dispatch".into(),
            build_targets: vec!["linux/amd64".into(), "linux/arm64".into()],
            estimated_minutes_per_run: 86,
            is_observed_cost: false,
            downstream_references: vec!["nas-management".into()],
            recommendation: "Restrict multi-arch GHCR publish to v* tags and workflow_dispatch"
                .into(),
        }
    }

    fn all_migrated_ci_coverage() -> Vec<CiCoverageEntry> {
        let mut pw = cov("playwright-e2e", CiDisposition::Migrated, Some("playwright-e2e"));
        pw.covered_artifacts = BTreeSet::from(["web/playwright-report/**".into()]);
        pw.artifact_parity_notes = vec!["playwright report uploaded via artifacts_on_failure".into()];
        vec![
            cov("rust-and-openapi", CiDisposition::Migrated, Some("rust-and-web")),
            pw,
            cov("container", CiDisposition::Migrated, Some("container-vm")),
            release_cov(),
        ]
    }

    #[test]
    fn migration_plan_rejects_retiring_needs_dependency_blocked_retained_and_release() {
        let inventory = shelfarr_inventory();
        let coverage_missing_artifacts = vec![
            cov("rust-and-openapi", CiDisposition::Migrated, Some("rust-and-web")),
            cov("playwright-e2e", CiDisposition::Migrated, Some("playwright-e2e")),
            cov("container", CiDisposition::Blocked, None),
            release_cov(),
        ];
        let missing_artifacts_sha =
            compute_plan_coverage_matrix_sha256(&inventory, &coverage_missing_artifacts).unwrap();

        // 0. Retiring `playwright-e2e` with EMPTY artifact_parity_notes MUST fail closed
        //    because inventory declares `artifact_steps` for `playwright-e2e`!
        let empty_artifact_parity = CiMigrationPlan {
            inventory: inventory.clone(),
            coverage_entries: coverage_missing_artifacts,
            proposed_edits: vec![CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: "ci_blob_sha".into(),
                job_id: "playwright-e2e".into(),
                workflow_dispatch_disposition: None,
            }],
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: missing_artifacts_sha,
        };
        assert!(matches!(
            validate_ci_migration_plan(&empty_artifact_parity).unwrap_err(),
            CiMigrationValidationError::UnprovenOrNonMigratedJob { ref reason, .. }
                if reason.contains("covered_artifacts")
        ));

        let mut pw_with_artifacts =
            cov("playwright-e2e", CiDisposition::Migrated, Some("playwright-e2e"));
        pw_with_artifacts.covered_artifacts = BTreeSet::from(["web/playwright-report/**".into()]);
        pw_with_artifacts.artifact_parity_notes =
            vec!["web/playwright-report/** captured via artifacts_on_failure".into()];
        let coverage = vec![
            cov("rust-and-openapi", CiDisposition::Migrated, Some("rust-and-web")),
            pw_with_artifacts,
            cov("container", CiDisposition::Blocked, None),
            release_cov(),
        ];
        let matrix_sha = compute_plan_coverage_matrix_sha256(&inventory, &coverage).unwrap();

        // 1. Retiring `rust-and-openapi` while `container` survives and has `needs: [rust-and-openapi]` MUST fail closed!
        let needs_violation = CiMigrationPlan {
            inventory: inventory.clone(),
            coverage_entries: coverage.clone(),
            proposed_edits: vec![CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: "ci_blob_sha".into(),
                job_id: "rust-and-openapi".into(),
                workflow_dispatch_disposition: None,
            }],
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: matrix_sha.clone(),
        };
        assert!(matches!(
            validate_ci_migration_plan(&needs_violation).unwrap_err(),
            CiMigrationValidationError::SurvivingJobDependsOnRetiredJob { .. }
        ));

        // 2. Retiring `playwright-e2e` (leaf migrated job with populated artifact parity) succeeds!
        let valid_leaf = CiMigrationPlan {
            inventory: inventory.clone(),
            coverage_entries: coverage.clone(),
            proposed_edits: vec![CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: "ci_blob_sha".into(),
                job_id: "playwright-e2e".into(),
                workflow_dispatch_disposition: None,
            }],
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: matrix_sha.clone(),
        };
        assert!(validate_ci_migration_plan(&valid_leaf).is_ok());

        // 3. Retiring `Blocked` job `container` MUST fail closed!
        let blocked_edit = CiMigrationPlan {
            inventory: inventory.clone(),
            coverage_entries: coverage.clone(),
            proposed_edits: vec![CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: "ci_blob_sha".into(),
                job_id: "container".into(),
                workflow_dispatch_disposition: None,
            }],
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: matrix_sha.clone(),
        };
        assert!(matches!(
            validate_ci_migration_plan(&blocked_edit).unwrap_err(),
            CiMigrationValidationError::UnprovenOrNonMigratedJob { .. }
        ));

        // 4. Targeting `release.yml` MUST fail closed!
        let release_edit = CiMigrationPlan {
            inventory: inventory.clone(),
            coverage_entries: coverage.clone(),
            proposed_edits: vec![CiWorkflowEdit::RetireWorkflow {
                path: ".github/workflows/release.yml".into(),
                expected_blob_sha256: "release_blob_sha".into(),
                workflow_dispatch_disposition: None,
            }],
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: matrix_sha.clone(),
        };
        assert!(matches!(
            validate_ci_migration_plan(&release_edit).unwrap_err(),
            CiMigrationValidationError::ReleaseWorkflowTargeted { .. }
        ));

        // 5. RetireWorkflow when `container` is Blocked MUST fail closed!
        let partial_retire_workflow = CiMigrationPlan {
            inventory,
            coverage_entries: coverage,
            proposed_edits: vec![CiWorkflowEdit::RetireWorkflow {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: "ci_blob_sha".into(),
                workflow_dispatch_disposition: None,
            }],
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: matrix_sha,
        };
        assert!(matches!(
            validate_ci_migration_plan(&partial_retire_workflow).unwrap_err(),
            CiMigrationValidationError::WorkflowContainsNonMigratedJob { .. }
        ));
    }

    #[test]
    fn migration_plan_rejects_implicit_workflow_retirement_and_unapproved_workflow_dispatch() {
        let mut inventory = shelfarr_inventory();
        inventory[0].triggers.push(TriggerSelector::WorkflowDispatch);
        let coverage = all_migrated_ci_coverage();
        let matrix_sha = compute_plan_coverage_matrix_sha256(&inventory, &coverage).unwrap();

        // Retiring every job in ci.yml via RetireJob edits MUST fail closed (require RetireWorkflow).
        let implicit_retire = CiMigrationPlan {
            inventory: inventory.clone(),
            coverage_entries: coverage.clone(),
            proposed_edits: vec![
                CiWorkflowEdit::RetireJob {
                    path: ".github/workflows/ci.yml".into(),
                    expected_blob_sha256: "ci_blob_sha".into(),
                    job_id: "rust-and-openapi".into(),
                    workflow_dispatch_disposition: Some(
                        WorkflowDispatchDisposition::ExplicitlyRetiredByOperator,
                    ),
                },
                CiWorkflowEdit::RetireJob {
                    path: ".github/workflows/ci.yml".into(),
                    expected_blob_sha256: "ci_blob_sha".into(),
                    job_id: "playwright-e2e".into(),
                    workflow_dispatch_disposition: Some(
                        WorkflowDispatchDisposition::ExplicitlyRetiredByOperator,
                    ),
                },
                CiWorkflowEdit::RetireJob {
                    path: ".github/workflows/ci.yml".into(),
                    expected_blob_sha256: "ci_blob_sha".into(),
                    job_id: "container".into(),
                    workflow_dispatch_disposition: Some(
                        WorkflowDispatchDisposition::ExplicitlyRetiredByOperator,
                    ),
                },
            ],
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: matrix_sha.clone(),
        };
        assert!(matches!(
            validate_ci_migration_plan(&implicit_retire).unwrap_err(),
            CiMigrationValidationError::ImplicitWorkflowRetirement { .. }
        ));

        // RetireWorkflow on a workflow declaring workflow_dispatch without approved disposition fails!
        for bad_disposition in [None, Some(WorkflowDispatchDisposition::NotPresent)] {
            let unapproved = CiMigrationPlan {
                inventory: inventory.clone(),
                coverage_entries: coverage.clone(),
                proposed_edits: vec![CiWorkflowEdit::RetireWorkflow {
                    path: ".github/workflows/ci.yml".into(),
                    expected_blob_sha256: "ci_blob_sha".into(),
                    workflow_dispatch_disposition: bad_disposition,
                }],
                advisories: vec![release_advisory()],
                coverage_matrix_sha256: matrix_sha.clone(),
            };
            assert!(matches!(
                validate_ci_migration_plan(&unapproved).unwrap_err(),
                CiMigrationValidationError::WorkflowDispatchDispositionRequired { .. }
            ));
        }

        // Approved workflow_dispatch dispositions succeed!
        for approved_disposition in [
            Some(WorkflowDispatchDisposition::RetainSeparateEntryPoint),
            Some(WorkflowDispatchDisposition::ExplicitlyRetiredByOperator),
        ] {
            let approved = CiMigrationPlan {
                inventory: inventory.clone(),
                coverage_entries: coverage.clone(),
                proposed_edits: vec![CiWorkflowEdit::RetireWorkflow {
                    path: ".github/workflows/ci.yml".into(),
                    expected_blob_sha256: "ci_blob_sha".into(),
                    workflow_dispatch_disposition: approved_disposition,
                }],
                advisories: vec![release_advisory()],
                coverage_matrix_sha256: matrix_sha.clone(),
            };
            assert!(validate_ci_migration_plan(&approved).is_ok());
        }
    }

    #[test]
    fn migration_plan_rejects_duplicate_inventory_and_coverage_entries() {
        let mut dup_inventory = shelfarr_inventory();
        let mut fake_non_release = dup_inventory[1].clone();
        fake_non_release.is_release_workflow = false;
        dup_inventory.push(fake_non_release);

        let coverage = all_migrated_ci_coverage();
        let matrix_sha = compute_plan_coverage_matrix_sha256(&dup_inventory, &coverage).unwrap();
        let dup_inv_plan = CiMigrationPlan {
            inventory: dup_inventory,
            coverage_entries: coverage.clone(),
            proposed_edits: Vec::new(),
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: matrix_sha,
        };
        assert!(matches!(
            validate_ci_migration_plan(&dup_inv_plan).unwrap_err(),
            CiMigrationValidationError::DuplicateInventoryEntry { ref path }
                if path == ".github/workflows/release.yml"
        ));

        // Earlier Blocked entry followed by Migrated entry for same (workflow_path, job_id) MUST fail!
        let mut dup_coverage = vec![cov("container", CiDisposition::Blocked, None)];
        dup_coverage.extend(coverage);
        let dup_cov_inv = shelfarr_inventory();
        let dup_cov_sha =
            compute_plan_coverage_matrix_sha256(&dup_cov_inv, &dup_coverage).unwrap();
        let dup_cov_plan = CiMigrationPlan {
            inventory: dup_cov_inv,
            coverage_entries: dup_coverage,
            proposed_edits: Vec::new(),
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: dup_cov_sha,
        };
        assert!(matches!(
            validate_ci_migration_plan(&dup_cov_plan).unwrap_err(),
            CiMigrationValidationError::DuplicateCoverageEntry { ref path, ref job_id }
                if path == ".github/workflows/ci.yml" && job_id == "container"
        ));
    }

    #[test]
    fn migration_plan_enforces_arch_trigger_verification_target_and_remove_trigger_selector() {
        let inventory = shelfarr_inventory();

        // 1. Mismatched source_arch vs inventory runs_on_arch MUST fail!
        let mut bad_arch_cov = all_migrated_ci_coverage();
        bad_arch_cov[1].architecture_parity.source_arch = "arm64".into();
        let bad_arch_plan = CiMigrationPlan {
            inventory: inventory.clone(),
            coverage_entries: bad_arch_cov.clone(),
            proposed_edits: vec![CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: "ci_blob_sha".into(),
                job_id: "playwright-e2e".into(),
                workflow_dispatch_disposition: None,
            }],
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: compute_plan_coverage_matrix_sha256(&inventory, &bad_arch_cov)
                .unwrap(),
        };
        assert!(matches!(
            validate_ci_migration_plan(&bad_arch_plan).unwrap_err(),
            CiMigrationValidationError::UnprovenOrNonMigratedJob { ref reason, .. }
                if reason.contains("source_arch")
        ));

        // 2. Empty trigger_parity_notes MUST fail!
        let mut empty_trigger_cov = all_migrated_ci_coverage();
        empty_trigger_cov[1].trigger_parity_notes.clear();
        let empty_trigger_plan = CiMigrationPlan {
            inventory: inventory.clone(),
            coverage_entries: empty_trigger_cov.clone(),
            proposed_edits: vec![CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: "ci_blob_sha".into(),
                job_id: "playwright-e2e".into(),
                workflow_dispatch_disposition: None,
            }],
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: compute_plan_coverage_matrix_sha256(
                &inventory,
                &empty_trigger_cov,
            )
            .unwrap(),
        };
        assert!(matches!(
            validate_ci_migration_plan(&empty_trigger_plan).unwrap_err(),
            CiMigrationValidationError::UnprovenOrNonMigratedJob { ref reason, .. }
                if reason.contains("trigger_parity_notes")
        ));

        // 3. verification_target mismatch (ProposedMerge in inventory vs PullRequestHead in coverage)
        //    MUST fail without acknowledgement and PASS with explicit acknowledgement!
        let mut target_mismatch_cov = all_migrated_ci_coverage();
        target_mismatch_cov[0].verification_target = VerificationTarget::PullRequestHead;
        let target_mismatch_plan = CiMigrationPlan {
            inventory: inventory.clone(),
            coverage_entries: target_mismatch_cov.clone(),
            proposed_edits: vec![CiWorkflowEdit::RetireWorkflow {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: "ci_blob_sha".into(),
                workflow_dispatch_disposition: None,
            }],
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: compute_plan_coverage_matrix_sha256(
                &inventory,
                &target_mismatch_cov,
            )
            .unwrap(),
        };
        assert!(matches!(
            validate_ci_migration_plan(&target_mismatch_plan).unwrap_err(),
            CiMigrationValidationError::UnprovenOrNonMigratedJob { ref reason, .. }
                if reason.contains("verification_target")
        ));

        target_mismatch_cov[0].verification_target_operator_acknowledged = true;
        let target_acked_plan = CiMigrationPlan {
            inventory: inventory.clone(),
            coverage_entries: target_mismatch_cov.clone(),
            proposed_edits: vec![CiWorkflowEdit::RetireWorkflow {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: "ci_blob_sha".into(),
                workflow_dispatch_disposition: None,
            }],
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: compute_plan_coverage_matrix_sha256(
                &inventory,
                &target_mismatch_cov,
            )
            .unwrap(),
        };
        assert!(validate_ci_migration_plan(&target_acked_plan).is_ok());

        // 4. RemoveTrigger MUST reject a TriggerSelector not present in inventory.triggers
        //    and accept one that IS present!
        let valid_cov = all_migrated_ci_coverage();
        let valid_sha = compute_plan_coverage_matrix_sha256(&inventory, &valid_cov).unwrap();
        let bad_trigger_plan = CiMigrationPlan {
            inventory: inventory.clone(),
            coverage_entries: valid_cov.clone(),
            proposed_edits: vec![CiWorkflowEdit::RemoveTrigger {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: "ci_blob_sha".into(),
                trigger: TriggerSelector::Schedule {
                    cron: "0 0 * * *".into(),
                },
            }],
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: valid_sha.clone(),
        };
        assert!(matches!(
            validate_ci_migration_plan(&bad_trigger_plan).unwrap_err(),
            CiMigrationValidationError::UnknownTrigger { .. }
        ));

        let good_trigger_plan = CiMigrationPlan {
            inventory: inventory.clone(),
            coverage_entries: valid_cov.clone(),
            proposed_edits: vec![CiWorkflowEdit::RemoveTrigger {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: "ci_blob_sha".into(),
                trigger: pr_trigger(BTreeSet::new()),
            }],
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: valid_sha.clone(),
        };
        assert!(validate_ci_migration_plan(&good_trigger_plan).is_ok());

        // 5. Removing EVERY trigger via RemoveTrigger is an implicit workflow retirement and MUST fail!
        let remove_all_triggers = CiMigrationPlan {
            inventory: inventory.clone(),
            coverage_entries: valid_cov.clone(),
            proposed_edits: vec![
                CiWorkflowEdit::RemoveTrigger {
                    path: ".github/workflows/ci.yml".into(),
                    expected_blob_sha256: "ci_blob_sha".into(),
                    trigger: pr_trigger(BTreeSet::new()),
                },
                CiWorkflowEdit::RemoveTrigger {
                    path: ".github/workflows/ci.yml".into(),
                    expected_blob_sha256: "ci_blob_sha".into(),
                    trigger: push_trigger(BTreeSet::from(["main".into()]), BTreeSet::new()),
                },
            ],
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: valid_sha.clone(),
        };
        assert!(matches!(
            validate_ci_migration_plan(&remove_all_triggers).unwrap_err(),
            CiMigrationValidationError::ImplicitWorkflowRetirement { .. }
        ));

        // 6. Missing inventoried checkout_target MUST fail unless operator explicitly acknowledges it!
        let mut missing_checkout_inv = inventory.clone();
        missing_checkout_inv[0].checkout_target.remove("playwright-e2e");
        let missing_checkout_sha =
            compute_plan_coverage_matrix_sha256(&missing_checkout_inv, &valid_cov).unwrap();
        let missing_checkout_plan = CiMigrationPlan {
            inventory: missing_checkout_inv,
            coverage_entries: valid_cov.clone(),
            proposed_edits: vec![CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: "ci_blob_sha".into(),
                job_id: "playwright-e2e".into(),
                workflow_dispatch_disposition: None,
            }],
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: missing_checkout_sha,
        };
        assert!(matches!(
            validate_ci_migration_plan(&missing_checkout_plan).unwrap_err(),
            CiMigrationValidationError::UnprovenOrNonMigratedJob { ref reason, .. }
                if reason.contains("checkout_target")
        ));

        // 7. Removing push:main when covered_triggers only covers pull_request MUST fail!
        let mut pr_only_cov = valid_cov;
        for entry in &mut pr_only_cov {
            entry.covered_triggers = BTreeSet::from([pr_trigger(BTreeSet::new())]);
        }
        let pr_only_sha = compute_plan_coverage_matrix_sha256(&inventory, &pr_only_cov).unwrap();
        let pr_only_plan = CiMigrationPlan {
            inventory,
            coverage_entries: pr_only_cov.clone(),
            proposed_edits: vec![CiWorkflowEdit::RemoveTrigger {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: "ci_blob_sha".into(),
                trigger: push_trigger(BTreeSet::from(["main".into()]), BTreeSet::new()),
            }],
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: pr_only_sha,
        };
        assert!(matches!(
            validate_ci_migration_plan(&pr_only_plan).unwrap_err(),
            CiMigrationValidationError::UnprovenOrNonMigratedJob { ref reason, .. }
                if reason.contains("covered_triggers")
        ));
    }

    #[test]
    fn receipt_v2_is_deterministic_validated_and_round_trips() {
        let platform_id = PlatformId::new("studio-linux-web").unwrap();
        let receipt = OnboardingDryRunCheckReceiptV2 {
            repository: RepositoryRef::new(
                GitHostId::github(),
                "mikeacjones/shelfarr",
                Some("https://github.com/mikeacjones/shelfarr".into()),
            )
            .unwrap(),
            attempt_generation: 3,
            base_sha: "ABCDEF123456".into(),
            tsf_toml_sha256: "1111".into(),
            extra_files_sha256: "2222".into(),
            dry_run_checks_sha256: "3333".into(),
            verified_at_ms: 1_766_000_000_000,
            preflight_passed: true,
            checks_passed: true,
            passed_checks: vec!["web-unit".into(), "rust-checks".into()],
            platform_revisions: BTreeMap::from([(platform_id.clone(), "rev-42".into())]),
            image_revisions: BTreeMap::from([(platform_id.clone(), "sha256:abcd".into())]),
            group_executions: BTreeMap::from([(
                "rust-and-web".into(),
                DryRunGroupExecutionEvidence {
                    group_name: "rust-and-web".into(),
                    platform_id: platform_id.clone(),
                    platform_revision: "rev-42".into(),
                    image_revision: "sha256:abcd".into(),
                    runner_isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                    legacy_pool: Some(RunnerPool::LinuxHeavy),
                },
            )]),
            coverage_matrix_sha256: "4444".into(),
        };
        assert!(receipt.validate().is_ok());

        let mut reordered = receipt.clone();
        reordered.passed_checks.reverse();
        reordered.base_sha = "  abcdef123456 ".into();

        assert_eq!(
            receipt.canonical_sha256().unwrap(),
            reordered.canonical_sha256().unwrap()
        );

        let json = serde_json::to_string(&receipt).unwrap();
        let back: OnboardingDryRunCheckReceiptV2 = serde_json::from_str(&json).unwrap();
        assert_eq!(back, receipt);
        assert_eq!(
            back.group_executions["rust-and-web"].runner_isolation,
            RunnerIsolationProfile::ContainerEgressGuarded
        );
        assert_eq!(
            back.group_executions["rust-and-web"].legacy_pool,
            Some(RunnerPool::LinuxHeavy)
        );

        // Empty group_executions MUST fail validation.
        let mut empty_groups = receipt.clone();
        empty_groups.group_executions.clear();
        assert!(matches!(
            empty_groups.validate().unwrap_err(),
            OnboardingDryRunReceiptV2Error::EmptyGroupExecutions
        ));

        // Mismatched platform_revision or image_revision MUST fail validation.
        let mut drifted_platform = receipt.clone();
        drifted_platform
            .group_executions
            .get_mut("rust-and-web")
            .unwrap()
            .platform_revision = "rev-99".into();
        assert!(matches!(
            drifted_platform.validate().unwrap_err(),
            OnboardingDryRunReceiptV2Error::RevisionMismatch {
                field: "platform_revision",
                ..
            }
        ));

        let mut drifted_image = receipt.clone();
        drifted_image
            .group_executions
            .get_mut("rust-and-web")
            .unwrap()
            .image_revision = "sha256:ffff".into();
        assert!(matches!(
            drifted_image.validate().unwrap_err(),
            OnboardingDryRunReceiptV2Error::RevisionMismatch {
                field: "image_revision",
                ..
            }
        ));

        // validate_for_enrollment enforces preflight_passed, checks_passed, non-empty passed_checks,
        // matching coverage_matrix_sha256, and every migrated check group present.
        let plan_cov = vec![
            cov("rust-and-openapi", CiDisposition::Migrated, Some("rust-and-web")),
            cov("container", CiDisposition::Blocked, None),
        ];
        let plan_inv = shelfarr_inventory();
        let plan = CiMigrationPlan {
            inventory: plan_inv.clone(),
            coverage_entries: plan_cov.clone(),
            proposed_edits: Vec::new(),
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: compute_plan_coverage_matrix_sha256(&plan_inv, &plan_cov)
                .unwrap(),
        };
        let mut enroll_receipt = receipt;
        enroll_receipt.coverage_matrix_sha256 = plan.coverage_matrix_sha256.clone();
        assert!(enroll_receipt.validate_for_enrollment(&plan).is_ok());

        let mut failed_checks = enroll_receipt.clone();
        failed_checks.checks_passed = false;
        assert!(matches!(
            failed_checks.validate_for_enrollment(&plan).unwrap_err(),
            OnboardingDryRunReceiptV2Error::EnrollmentEvidenceIncomplete { .. }
        ));

        let mut empty_passed = enroll_receipt.clone();
        empty_passed.passed_checks.clear();
        assert!(matches!(
            empty_passed.validate_for_enrollment(&plan).unwrap_err(),
            OnboardingDryRunReceiptV2Error::EnrollmentEvidenceIncomplete { .. }
        ));

        // P1-8: Migrated coverage row MUST agree with actual executed platform_id and image_revision.
        let mut drifted_platform_cov = plan_cov.clone();
        drifted_platform_cov[0].target_platform_id = Some(PlatformId::new("tart-linux-arm64").unwrap());
        drifted_platform_cov[0].target_image_revision = Some("sha256:abcd".into());
        let drifted_platform_plan = CiMigrationPlan {
            inventory: plan_inv.clone(),
            coverage_entries: drifted_platform_cov.clone(),
            proposed_edits: Vec::new(),
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: compute_plan_coverage_matrix_sha256(
                &plan_inv,
                &drifted_platform_cov,
            )
            .unwrap(),
        };
        let mut drifted_platform_receipt = enroll_receipt.clone();
        drifted_platform_receipt.coverage_matrix_sha256 =
            drifted_platform_plan.coverage_matrix_sha256.clone();
        assert!(matches!(
            drifted_platform_receipt
                .validate_for_enrollment(&drifted_platform_plan)
                .unwrap_err(),
            OnboardingDryRunReceiptV2Error::EnrollmentEvidenceIncomplete { ref reason }
                if reason.contains("bound to platform")
        ));

        let mut drifted_image_cov = plan_cov.clone();
        drifted_image_cov[0].target_platform_id = Some(platform_id.clone());
        drifted_image_cov[0].target_image_revision = Some("sha256:9999".into());
        let drifted_image_plan = CiMigrationPlan {
            inventory: plan_inv.clone(),
            coverage_entries: drifted_image_cov.clone(),
            proposed_edits: Vec::new(),
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: compute_plan_coverage_matrix_sha256(
                &plan_inv,
                &drifted_image_cov,
            )
            .unwrap(),
        };
        let mut drifted_image_receipt = enroll_receipt.clone();
        drifted_image_receipt.coverage_matrix_sha256 =
            drifted_image_plan.coverage_matrix_sha256.clone();
        assert!(matches!(
            drifted_image_receipt
                .validate_for_enrollment(&drifted_image_plan)
                .unwrap_err(),
            OnboardingDryRunReceiptV2Error::EnrollmentEvidenceIncomplete { ref reason }
                if reason.contains("bound to image_revision")
        ));

        // P2-3: Migrated coverage row missing `target_platform_id` or `target_image_revision` MUST fail closed!
        let mut missing_platform_cov = plan_cov.clone();
        missing_platform_cov[0].target_platform_id = None;
        let missing_platform_plan = CiMigrationPlan {
            inventory: plan_inv.clone(),
            coverage_entries: missing_platform_cov.clone(),
            proposed_edits: Vec::new(),
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: compute_plan_coverage_matrix_sha256(
                &plan_inv,
                &missing_platform_cov,
            )
            .unwrap(),
        };
        let mut missing_platform_receipt = enroll_receipt.clone();
        missing_platform_receipt.coverage_matrix_sha256 =
            missing_platform_plan.coverage_matrix_sha256.clone();
        assert!(matches!(
            missing_platform_receipt
                .validate_for_enrollment(&missing_platform_plan)
                .unwrap_err(),
            OnboardingDryRunReceiptV2Error::EnrollmentEvidenceIncomplete { ref reason }
                if reason.contains("target_platform_id")
        ));

        let mut missing_image_cov = plan_cov.clone();
        missing_image_cov[0].target_image_revision = None;
        let missing_image_plan = CiMigrationPlan {
            inventory: plan_inv.clone(),
            coverage_entries: missing_image_cov.clone(),
            proposed_edits: Vec::new(),
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: compute_plan_coverage_matrix_sha256(
                &plan_inv,
                &missing_image_cov,
            )
            .unwrap(),
        };
        let mut missing_image_receipt = enroll_receipt.clone();
        missing_image_receipt.coverage_matrix_sha256 =
            missing_image_plan.coverage_matrix_sha256.clone();
        assert!(matches!(
            missing_image_receipt
                .validate_for_enrollment(&missing_image_plan)
                .unwrap_err(),
            OnboardingDryRunReceiptV2Error::EnrollmentEvidenceIncomplete { ref reason }
                if reason.contains("target_image_revision")
        ));

        let mut missing_group_plan = plan;
        missing_group_plan.coverage_entries = all_migrated_ci_coverage();
        missing_group_plan.coverage_matrix_sha256 = compute_plan_coverage_matrix_sha256(
            &missing_group_plan.inventory,
            &missing_group_plan.coverage_entries,
        )
        .unwrap();
        enroll_receipt.coverage_matrix_sha256 = missing_group_plan.coverage_matrix_sha256.clone();
        assert!(matches!(
            enroll_receipt
                .validate_for_enrollment(&missing_group_plan)
                .unwrap_err(),
            OnboardingDryRunReceiptV2Error::EnrollmentEvidenceIncomplete { ref reason }
                if reason.contains("playwright-e2e")
        ));
    }
}
