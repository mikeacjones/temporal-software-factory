//! Pure deterministic CI migration planner contracts, coverage evidence,
//! workflow edit validation, and v2 onboarding dry-run receipts
//! (ADR-0022, Phase 4 Spec §4.1–§4.3).
//!
//! Pure, deterministic, zero I/O, zero `HashMap`/`HashSet`.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::RunnerPool;
use crate::execution_plan::{PlatformId, RunnerIsolationProfile};
use crate::identity::{RepositoryRef, VerificationTarget};
use crate::triage::sha256_hex;

/// Selector identifying a workflow trigger targeted by [`CiWorkflowEdit::RemoveTrigger`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TriggerSelector {
    PullRequest {
        #[serde(default)]
        branches: BTreeSet<String>,
    },
    Push {
        #[serde(default)]
        branches: BTreeSet<String>,
        #[serde(default)]
        tags: BTreeSet<String>,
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

    #[error("job '{job_id}' in '{path}' is unknown to pinned workflow inventory")]
    UnknownJob { path: String, job_id: String },

    #[error("trigger {trigger:?} in '{path}' is not present in pinned workflow inventory")]
    UnknownTrigger {
        path: String,
        trigger: TriggerSelector,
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

/// Pure fail-closed validation of a [`CiMigrationPlan`] (Spec §4.1–§4.2).
///
/// Enforces:
/// 1. `coverage_matrix_sha256` matches [`compute_coverage_matrix_sha256`].
/// 2. Every edit targets a discovered workflow with matching `expected_blob_sha256`.
/// 3. **NEVER** allows targeting a release workflow (`is_release_workflow` or in `advisories`).
/// 4. **NEVER** allows retiring an unproven, `Blocked`, or `Retained` job (nor one with
///    unacknowledged architecture change or missing `target_check_group`).
/// 5. **NEVER** allows retiring a job referenced in `needs:` by any surviving job.
pub fn validate_ci_migration_plan(plan: &CiMigrationPlan) -> Result<(), CiMigrationValidationError> {
    let computed_sha = compute_coverage_matrix_sha256(&plan.coverage_entries)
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

        match edit {
            CiWorkflowEdit::RetireJob { job_id, .. } => {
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
                        trigger: trigger.clone(),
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
                if !self.group_executions.contains_key(group) {
                    return Err(OnboardingDryRunReceiptV2Error::EnrollmentEvidenceIncomplete {
                        reason: format!(
                            "missing dry-run execution evidence for migrated check group '{group}'"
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::GitHostId;

    fn shelfarr_inventory() -> Vec<WorkflowInventoryEntry> {
        vec![
            WorkflowInventoryEntry {
                path: ".github/workflows/ci.yml".into(),
                blob_sha256: "ci_blob_sha".into(),
                triggers: vec![
                    TriggerSelector::PullRequest {
                        branches: BTreeSet::new(),
                    },
                    TriggerSelector::Push {
                        branches: BTreeSet::from(["main".into()]),
                        tags: BTreeSet::new(),
                    },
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
            },
            WorkflowInventoryEntry {
                path: ".github/workflows/release.yml".into(),
                blob_sha256: "release_blob_sha".into(),
                triggers: vec![TriggerSelector::Push {
                    branches: BTreeSet::from(["main".into()]),
                    tags: BTreeSet::from(["v*".into()]),
                }],
                jobs: vec!["docker-publish".into()],
                needs_edges: BTreeMap::new(),
                runs_on_arch: BTreeMap::from([("docker-publish".into(), "x86_64".into())]),
                checkout_target: BTreeMap::new(),
                artifact_steps: BTreeMap::new(),
                permissions: BTreeSet::from(["packages:write".into()]),
                secrets_referenced: BTreeSet::new(),
                is_release_workflow: true,
            },
        ]
    }

    fn cov(job_id: &str, disposition: CiDisposition, group: Option<&str>) -> CiCoverageEntry {
        CiCoverageEntry {
            workflow_path: ".github/workflows/ci.yml".into(),
            job_id: job_id.into(),
            disposition,
            target_check_group: group.map(str::to_string),
            architecture_parity: ArchitectureParity {
                source_arch: "x86_64".into(),
                target_arch: "arm64".into(),
                execution_mode: ArchitectureExecutionMode::Native,
                operator_acknowledged: true,
            },
            verification_target: VerificationTarget::ProposedMerge,
            verification_target_operator_acknowledged: false,
            covered_triggers: BTreeSet::from([
                TriggerSelector::PullRequest {
                    branches: BTreeSet::new(),
                },
                TriggerSelector::Push {
                    branches: BTreeSet::from(["main".into()]),
                    tags: BTreeSet::new(),
                },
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
            compute_coverage_matrix_sha256(&coverage_missing_artifacts).unwrap();

        // 0. Retiring `playwright-e2e` with EMPTY artifact_parity_notes MUST fail closed
        //    because inventory declares `artifact_steps` for `playwright-e2e`!
        let empty_artifact_parity = CiMigrationPlan {
            inventory: inventory.clone(),
            coverage_entries: coverage_missing_artifacts,
            proposed_edits: vec![CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: "ci_blob_sha".into(),
                job_id: "playwright-e2e".into(),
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
        let matrix_sha = compute_coverage_matrix_sha256(&coverage).unwrap();

        // 1. Retiring `rust-and-openapi` while `container` survives and has `needs: [rust-and-openapi]` MUST fail closed!
        let needs_violation = CiMigrationPlan {
            inventory: inventory.clone(),
            coverage_entries: coverage.clone(),
            proposed_edits: vec![CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: "ci_blob_sha".into(),
                job_id: "rust-and-openapi".into(),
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
        let matrix_sha = compute_coverage_matrix_sha256(&coverage).unwrap();

        // Retiring every job in ci.yml via RetireJob edits MUST fail closed (require RetireWorkflow).
        let implicit_retire = CiMigrationPlan {
            inventory: inventory.clone(),
            coverage_entries: coverage.clone(),
            proposed_edits: vec![
                CiWorkflowEdit::RetireJob {
                    path: ".github/workflows/ci.yml".into(),
                    expected_blob_sha256: "ci_blob_sha".into(),
                    job_id: "rust-and-openapi".into(),
                },
                CiWorkflowEdit::RetireJob {
                    path: ".github/workflows/ci.yml".into(),
                    expected_blob_sha256: "ci_blob_sha".into(),
                    job_id: "playwright-e2e".into(),
                },
                CiWorkflowEdit::RetireJob {
                    path: ".github/workflows/ci.yml".into(),
                    expected_blob_sha256: "ci_blob_sha".into(),
                    job_id: "container".into(),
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
        let matrix_sha = compute_coverage_matrix_sha256(&coverage).unwrap();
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
        let dup_cov_sha = compute_coverage_matrix_sha256(&dup_coverage).unwrap();
        let dup_cov_plan = CiMigrationPlan {
            inventory: shelfarr_inventory(),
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
            }],
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: compute_coverage_matrix_sha256(&bad_arch_cov).unwrap(),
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
            }],
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: compute_coverage_matrix_sha256(&empty_trigger_cov).unwrap(),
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
            coverage_matrix_sha256: compute_coverage_matrix_sha256(&target_mismatch_cov).unwrap(),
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
            coverage_matrix_sha256: compute_coverage_matrix_sha256(&target_mismatch_cov).unwrap(),
        };
        assert!(validate_ci_migration_plan(&target_acked_plan).is_ok());

        // 4. RemoveTrigger MUST reject a TriggerSelector not present in inventory.triggers
        //    and accept one that IS present!
        let valid_cov = all_migrated_ci_coverage();
        let valid_sha = compute_coverage_matrix_sha256(&valid_cov).unwrap();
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
                trigger: TriggerSelector::PullRequest {
                    branches: BTreeSet::new(),
                },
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
                    trigger: TriggerSelector::PullRequest {
                        branches: BTreeSet::new(),
                    },
                },
                CiWorkflowEdit::RemoveTrigger {
                    path: ".github/workflows/ci.yml".into(),
                    expected_blob_sha256: "ci_blob_sha".into(),
                    trigger: TriggerSelector::Push {
                        branches: BTreeSet::from(["main".into()]),
                        tags: BTreeSet::new(),
                    },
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
        let missing_checkout_plan = CiMigrationPlan {
            inventory: missing_checkout_inv,
            coverage_entries: valid_cov.clone(),
            proposed_edits: vec![CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: "ci_blob_sha".into(),
                job_id: "playwright-e2e".into(),
            }],
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: valid_sha,
        };
        assert!(matches!(
            validate_ci_migration_plan(&missing_checkout_plan).unwrap_err(),
            CiMigrationValidationError::UnprovenOrNonMigratedJob { ref reason, .. }
                if reason.contains("checkout_target")
        ));

        // 7. Removing push:main when covered_triggers only covers pull_request MUST fail!
        let mut pr_only_cov = valid_cov;
        for entry in &mut pr_only_cov {
            entry.covered_triggers = BTreeSet::from([TriggerSelector::PullRequest {
                branches: BTreeSet::new(),
            }]);
        }
        let pr_only_plan = CiMigrationPlan {
            inventory,
            coverage_entries: pr_only_cov.clone(),
            proposed_edits: vec![CiWorkflowEdit::RemoveTrigger {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: "ci_blob_sha".into(),
                trigger: TriggerSelector::Push {
                    branches: BTreeSet::from(["main".into()]),
                    tags: BTreeSet::new(),
                },
            }],
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: compute_coverage_matrix_sha256(&pr_only_cov).unwrap(),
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
        let plan = CiMigrationPlan {
            inventory: shelfarr_inventory(),
            coverage_entries: plan_cov.clone(),
            proposed_edits: Vec::new(),
            advisories: vec![release_advisory()],
            coverage_matrix_sha256: compute_coverage_matrix_sha256(&plan_cov).unwrap(),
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

        let mut missing_group_plan = plan;
        missing_group_plan.coverage_entries = all_migrated_ci_coverage();
        missing_group_plan.coverage_matrix_sha256 =
            compute_coverage_matrix_sha256(&missing_group_plan.coverage_entries).unwrap();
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
