//! Pure deterministic CI migration planner contracts, coverage evidence,
//! workflow edit validation, and v2 onboarding dry-run receipts
//! (ADR-0022, Phase 4 Spec §4.1–§4.3).
//!
//! Pure, deterministic, zero I/O, zero `HashMap`/`HashSet`.

use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::execution_plan::PlatformId;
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
    pub trigger_parity_notes: Vec<String>,
    #[serde(default)]
    pub artifact_parity_notes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking_reason: Option<String>,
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
        inventory_by_path.insert(entry.path.as_str(), entry);
    }

    let advisory_paths: BTreeSet<&str> = plan
        .advisories
        .iter()
        .map(|a| a.workflow_path.as_str())
        .collect();

    let mut coverage_by_key: BTreeMap<(&str, &str), &CiCoverageEntry> = BTreeMap::new();
    for cov in &plan.coverage_entries {
        coverage_by_key.insert((cov.workflow_path.as_str(), cov.job_id.as_str()), cov);
    }

    let mut retired_jobs_by_path: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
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
                validate_migrated_coverage(cov)?;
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
            CiWorkflowEdit::RetireWorkflow { .. } | CiWorkflowEdit::RemoveTrigger { .. } => {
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
                    validate_migrated_coverage(cov)?;
                }
                if matches!(edit, CiWorkflowEdit::RetireWorkflow { .. })
                    && !retired_workflows.insert(path)
                {
                    return Err(CiMigrationValidationError::ConflictingEdits {
                        path: path.to_string(),
                        reason: "duplicate RetireWorkflow edit".into(),
                    });
                }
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
    }

    // Fail closed on `needs:` chains: a surviving job must never depend on a retired job.
    for (path, retired_jobs) in &retired_jobs_by_path {
        let inv = inventory_by_path[path];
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

fn validate_migrated_coverage(cov: &CiCoverageEntry) -> Result<(), CiMigrationValidationError> {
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
    Ok(())
}

/// Platform-aware onboarding dry-run check receipt preserving all P3F v1 bindings while
/// recording exact host Execution platform and image revisions plus CI coverage binding
/// (Spec §4.2, ADR-0022).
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
    pub coverage_matrix_sha256: String,
}

impl OnboardingDryRunCheckReceiptV2 {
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
                checkout_target: BTreeMap::from([(
                    "rust-and-openapi".into(),
                    VerificationTarget::ProposedMerge,
                )]),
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
            trigger_parity_notes: vec!["pull_request + push:main covered".into()],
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
            trigger_parity_notes: Vec::new(),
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

    #[test]
    fn migration_plan_rejects_retiring_needs_dependency_blocked_retained_and_release() {
        let inventory = shelfarr_inventory();
        let coverage = vec![
            cov("rust-and-openapi", CiDisposition::Migrated, Some("rust-and-web")),
            cov("playwright-e2e", CiDisposition::Migrated, Some("playwright-e2e")),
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

        // 2. Retiring `playwright-e2e` (leaf migrated job) succeeds!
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
    fn receipt_v2_is_deterministic_and_round_trips() {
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
            platform_revisions: BTreeMap::from([(
                PlatformId::new("studio-linux-web").unwrap(),
                "rev-42".into(),
            )]),
            image_revisions: BTreeMap::from([(
                PlatformId::new("studio-linux-web").unwrap(),
                "sha256:abcd".into(),
            )]),
            coverage_matrix_sha256: "4444".into(),
        };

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
    }
}
