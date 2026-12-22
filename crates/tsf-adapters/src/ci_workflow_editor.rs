//! Pure source-preserving YAML CI migration transformer and independent semantic narrowing
//! verifier (Phase 4G / `#134`, Spec §4.2–§4.3, ADR-0022).
//!
//! Security & fail-closed invariants:
//! - Strictly accepts ONLY `.github/workflows/<filename>.{yml,yaml}` paths (zero `..`, zero
//!   nested subdirectories, zero symlinks, exact case).
//! - Verifies exact `sha256_hex(original_bytes) == expected_blob_sha256` before touching any file.
//! - Rejects ambiguous YAML, duplicate mapping keys (anywhere in document, `on:`, `jobs:`, or
//!   surviving jobs), YAML anchors (`&anchor`), aliases (`*alias`), merge keys (`<<:`), YAML
//!   tags, tabs in indentation, multi-document YAML, and flow-style `on:`/`jobs:` mappings that
//!   cannot be safely source-preserved.
//! - Preserves comments, blank lines, indentation, and formatting on ALL surviving triggers and
//!   jobs via exact block-scalar-aware line-span removal.
//! - Fails closed if `RetireJob` targets a job referenced by `needs:` in any surviving job.
//! - NEVER auto-converts `RetireJob` or `RemoveTrigger` into `RetireWorkflow`: emptying all jobs
//!   or all triggers fails closed with an explicit machine-readable error code.
//! - Independently re-parses BEFORE and AFTER YAML to prove strict semantic narrowing (zero
//!   added `permissions:`, `secrets.`, `uses:`, `run:`, or `runs-on:` lines; surviving jobs are
//!   100% structurally identical).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tsf_policy::ci_migration::{
    CiDisposition, CiMigrationPlan, CiMigrationValidationError, CiWorkflowEdit,
    OnboardingDryRunCheckReceiptV2, TriggerSelector, validate_ci_migration_plan,
};
use tsf_policy::console_contracts::ACTIVE_ROUTING_POLICY_VERSION;
use tsf_policy::config::{ProjectRepoEntry, RepoRole};
use tsf_policy::fault::CheckRunConclusion;

use crate::ci_workflow_parser::{
    CiWorkflowParseError, MAX_CI_WORKFLOW_BYTES, YamlValue, find_mapping_colon,
    is_block_scalar_header, map_get, parse_ci_workflow_blob, parse_mapping_key,
    parse_strict_yaml_document, strip_inline_comment,
};
use crate::crypto::sha256_hex;
use crate::ledger::RunsLedger;

/// Machine-readable error code when `RetireJob` would leave zero surviving jobs in a workflow.
pub const ERROR_CODE_RETIRE_JOB_EMPTIES_WORKFLOW: &str =
    "retire_job_empties_workflow_use_retire_workflow";

/// Machine-readable error code when `RemoveTrigger` would leave zero triggers in a workflow.
pub const ERROR_CODE_REMOVE_TRIGGER_EMPTIES_WORKFLOW: &str =
    "remove_trigger_empties_workflow_use_retire_workflow";

/// Canonical JSON payload bound inside an `onboarding.open_ci_migration_pr` Approval card
/// (shared identically between the Operator console wizard and `repo_onboarding` MCP sessions).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenCiMigrationPrPayload {
    pub repo: String,
    pub default_branch: String,
    pub base_sha: String,
    pub edits: Vec<CiWorkflowEdit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
}

/// Canonical JSON payload bound inside an `onboarding.reconcile_required_checks` Approval card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileRequiredChecksPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    pub repo: String,
    pub default_branch: String,
    pub base_sha: String,
    pub edits: Vec<CiWorkflowEdit>,
    pub contexts_to_remove: Vec<String>,
    /// Server-computed SHA-256 of the live default-branch protection snapshot inspected when this
    /// Approval card was created; revalidated right before execution to reject concurrent drift!
    #[serde(default)]
    pub reviewed_protection_snapshot_sha256: String,
}

/// Returns `true` iff `context` is a TSF-owned check context (`tsf/*`) that MUST NEVER be removed
/// by required-check reconciliation.
pub fn is_forbidden_tsf_check_context(context: &str) -> bool {
    let lower = context.trim().to_ascii_lowercase();
    lower == "tsf" || lower.starts_with("tsf/")
}

/// Returns `true` iff `context` matches an EXACT proven retiring CI check identity emitted from
/// the edited workflow(s) (`<job.name>` / `<workflow.name> / <job.name>` when explicit `name:` is
/// set, or `<job_id>` / `<workflow.name> / <job_id>` when `name:` is absent). Never accepts
/// arbitrary `<other workflow> / <job>` prefixes!
pub fn is_proven_retiring_ci_check_context(
    context: &str,
    retired_job_display_names: &BTreeSet<String>,
) -> bool {
    let lower = context.trim().to_ascii_lowercase();
    if lower.is_empty() || is_forbidden_tsf_check_context(&lower) {
        return false;
    }
    retired_job_display_names
        .iter()
        .any(|s| s.trim().eq_ignore_ascii_case(&lower))
}

/// Verify that `context` is UNAMBIGUOUSLY owned by a retiring CI job and NOT shared by any
/// surviving job across ALL edited AND untouched pinned workflows at `base_sha` (Round 5 P1-4,
/// Round 6 P1-3: also fails closed if ANY surviving pinned workflow job declares an unresolved
/// dynamic `${{ ... }}` or `strategy.matrix` check name; Round 14 P1-2: also fails closed if
/// `context` matches a surviving reusable workflow call job's `<caller_job_name_or_id> / ` prefix!).
pub fn verify_unambiguous_retiring_ci_check_context(
    context: &str,
    retired_job_display_names: &BTreeSet<String>,
    surviving_job_display_names: &BTreeSet<String>,
    unresolved_dynamic_surviving_jobs: &[String],
    surviving_reusable_workflow_prefixes: &BTreeSet<String>,
) -> Result<(), (&'static str, String)> {
    let trimmed = context.trim();
    if trimmed.is_empty() || is_forbidden_tsf_check_context(trimmed) {
        return Err((
            "cannot_remove_tsf_check",
            format!("refusing to remove forbidden or empty check context '{context}'"),
        ));
    }
    if !is_proven_retiring_ci_check_context(trimmed, retired_job_display_names) {
        return Err((
            "context_not_proven_retiring_ci_job",
            format!(
                "required status check context '{trimmed}' is not a proven retiring CI job in the verified CiMigrationPlan edits"
            ),
        ));
    }
    if !unresolved_dynamic_surviving_jobs.is_empty() {
        return Err((
            "ambiguous_surviving_job_check_ownership",
            format!(
                "cannot unambiguously authorize automatic removal of '{trimmed}': surviving pinned workflow job(s) {unresolved_dynamic_surviving_jobs:?} declare unresolved dynamic '${{{{' or strategy.matrix check names"
            ),
        ));
    }
    if surviving_job_display_names
        .iter()
        .any(|s| s.trim().eq_ignore_ascii_case(trimmed))
    {
        return Err((
            "ambiguous_surviving_job_check_ownership",
            format!(
                "required status check context '{trimmed}' is also owned by a surviving job across the repository's pinned workflows; refusing automatic removal"
            ),
        ));
    }
    let trimmed_lower = trimmed.to_ascii_lowercase();
    if surviving_reusable_workflow_prefixes
        .iter()
        .any(|prefix| trimmed_lower.starts_with(&prefix.to_ascii_lowercase()))
    {
        return Err((
            "ambiguous_surviving_job_check_ownership",
            format!(
                "required status check context '{trimmed}' collides with a surviving reusable workflow call job prefix ('<caller_job_name_or_id> / <callee_job_name>'); refusing automatic removal"
            ),
        ));
    }
    Ok(())
}

fn canonical_sort_edits(edits: &[CiWorkflowEdit]) -> Vec<CiWorkflowEdit> {
    let mut sorted = edits.to_vec();
    sorted.sort_by_key(|e| serde_json::to_string(e).unwrap_or_default());
    sorted
}

/// Shared canonicalizer for `onboarding.open_ci_migration_pr` used identically by BOTH the
/// Operator console wizard (`ci_migration_ops.rs`) AND `repo_onboarding` MCP sessions
/// (`mcp_session.rs`) so identical inputs ALWAYS produce byte-for-byte identical canonical
/// payloads and `payload_sha256`.
pub fn canonicalize_open_ci_migration_pr_payload(
    payload: &OpenCiMigrationPrPayload,
    coverage_matrix_sha256: &str,
    dry_run_checks_sha256: &str,
) -> Result<(OpenCiMigrationPrPayload, String), String> {
    let parsed_repo = ProjectRepoEntry::parse_slug(&payload.repo, RepoRole::Primary)
        .map_err(|e| format!("invalid repository slug '{}': {e}", payload.repo))?;
    let full_slug = parsed_repo.full_name();
    let default_branch = payload.default_branch.trim().to_string();
    let base_sha = payload.base_sha.trim().to_ascii_lowercase();
    let edits = canonical_sort_edits(&payload.edits);
    let title = payload
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            format!("chore(ci): retire verified migrated GitHub Actions jobs for {full_slug}")
        });
    let body = payload
        .body
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            format!(
                "Retires verified migrated CI job(s) after passing local TSF `tsf/check` Brake parity.\n\nCoverage matrix SHA-256: `{coverage_matrix_sha256}`\nDry-run receipt SHA-256: `{dry_run_checks_sha256}`"
            )
        });
    let normalized = OpenCiMigrationPrPayload {
        repo: full_slug,
        default_branch,
        base_sha,
        edits,
        title: Some(title),
        body: Some(body),
    };
    let canonical_json = serde_json::to_string(&normalized)
        .map_err(|e| format!("failed to serialize canonical ci-migration PR payload: {e}"))?;
    Ok((normalized, canonical_json))
}

/// Shared canonicalizer for `onboarding.reconcile_required_checks` used identically by BOTH the
/// Operator console wizard (`ci_migration_ops.rs`) AND `repo_onboarding` MCP sessions
/// (`mcp_session.rs`) so identical inputs ALWAYS produce byte-for-byte identical canonical
/// payloads and `payload_sha256`.
pub fn canonicalize_reconcile_required_checks_payload(
    payload: &ReconcileRequiredChecksPayload,
    resolved_project_id: &str,
    reviewed_protection_snapshot_sha256: &str,
) -> Result<(ReconcileRequiredChecksPayload, String), String> {
    let parsed_repo = ProjectRepoEntry::parse_slug(&payload.repo, RepoRole::Primary)
        .map_err(|e| format!("invalid repository slug '{}': {e}", payload.repo))?;
    let full_slug = parsed_repo.full_name();
    let default_branch = payload.default_branch.trim().to_string();
    let base_sha = payload.base_sha.trim().to_ascii_lowercase();
    let snapshot_sha = reviewed_protection_snapshot_sha256
        .trim()
        .to_ascii_lowercase();
    if snapshot_sha.len() != 64 || !snapshot_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "reviewed_protection_snapshot_sha256 must be a 64-hex SHA-256 digest (got '{reviewed_protection_snapshot_sha256}')"
        ));
    }
    let edits = canonical_sort_edits(&payload.edits);
    let clean_contexts: Vec<String> = payload
        .contexts_to_remove
        .iter()
        .map(|c| c.trim().to_string())
        .filter(|c| !c.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let normalized = ReconcileRequiredChecksPayload {
        project_id: Some(resolved_project_id.trim().to_string()),
        repo: full_slug,
        default_branch,
        base_sha,
        edits,
        contexts_to_remove: clean_contexts,
        reviewed_protection_snapshot_sha256: snapshot_sha,
    };
    let canonical_json = serde_json::to_string(&normalized).map_err(|e| {
        format!("failed to serialize canonical reconcile-required-checks payload: {e}")
    })?;
    Ok((normalized, canonical_json))
}

/// Generate a deterministic server-controlled branch name `tsf/ci-migration-<short_op_id>`
/// strictly distinct from any default branch.
pub fn generate_ci_migration_pr_branch_name(operation_id: &str) -> String {
    let clean: String = operation_id
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(24)
        .collect::<String>()
        .to_ascii_lowercase();
    let suffix = if clean.is_empty() {
        "op".to_string()
    } else {
        clean
    };
    format!("tsf/ci-migration-{suffix}")
}

/// Compute canonical `policy_revision` for `onboarding.open_ci_migration_pr`.
pub fn compute_ci_migration_pr_policy_revision(repo: &str, default_branch: &str) -> String {
    let canonical = format!(
        "ci_migration_pr_policy_v1|routing={ACTIVE_ROUTING_POLICY_VERSION}|repo={}|branch={}",
        repo.trim().to_ascii_lowercase(),
        default_branch.trim()
    );
    format!("sha256:{}", sha256_hex(canonical.as_bytes()))
}

/// Compute canonical `validation_evidence_sha256` for `onboarding.open_ci_migration_pr`.
pub fn compute_ci_migration_pr_validation_evidence(
    repo: &str,
    default_branch: &str,
    base_sha: &str,
    coverage_matrix_sha256: &str,
    dry_run_checks_sha256: &str,
    combined_diff_sha256: &str,
) -> String {
    let canonical = format!(
        "ci_migration_pr_evidence_v1|repo={}|branch={}|base_sha={}|coverage={}|dry_run={}|diff={}",
        repo.trim().to_ascii_lowercase(),
        default_branch.trim(),
        base_sha.trim().to_ascii_lowercase(),
        coverage_matrix_sha256.trim().to_ascii_lowercase(),
        dry_run_checks_sha256.trim().to_ascii_lowercase(),
        combined_diff_sha256.trim().to_ascii_lowercase(),
    );
    sha256_hex(canonical.as_bytes())
}

/// Compute canonical `policy_revision` for `onboarding.reconcile_required_checks`.
pub fn compute_reconcile_required_checks_policy_revision(
    repo: &str,
    default_branch: &str,
) -> String {
    let canonical = format!(
        "reconcile_required_checks_policy_v1|routing={ACTIVE_ROUTING_POLICY_VERSION}|repo={}|branch={}",
        repo.trim().to_ascii_lowercase(),
        default_branch.trim()
    );
    format!("sha256:{}", sha256_hex(canonical.as_bytes()))
}

/// Compute canonical `validation_evidence_sha256` for `onboarding.reconcile_required_checks`,
/// binding the reviewed live default-branch protection snapshot SHA-256 directly into the
/// immutable Approval card commitment!
pub fn compute_reconcile_required_checks_validation_evidence(
    repo: &str,
    default_branch: &str,
    base_sha: &str,
    coverage_matrix_sha256: &str,
    dry_run_checks_sha256: &str,
    reviewed_protection_snapshot_sha256: &str,
    contexts_to_remove: &[String],
) -> String {
    let mut normalized: Vec<String> = contexts_to_remove
        .iter()
        .map(|c| c.trim().to_string())
        .filter(|c| !c.is_empty())
        .collect();
    normalized.sort();
    normalized.dedup();
    let canonical = format!(
        "reconcile_required_checks_evidence_v3|repo={}|branch={}|base_sha={}|coverage={}|dry_run={}|snapshot={}|remove={}",
        repo.trim().to_ascii_lowercase(),
        default_branch.trim(),
        base_sha.trim().to_ascii_lowercase(),
        coverage_matrix_sha256.trim().to_ascii_lowercase(),
        dry_run_checks_sha256.trim().to_ascii_lowercase(),
        reviewed_protection_snapshot_sha256.trim().to_ascii_lowercase(),
        normalized.join(","),
    );
    sha256_hex(canonical.as_bytes())
}

/// Render a deterministic, wizard/MCP-identical canonical diff for removing proven retired
/// required status check contexts on `repo@default_branch` against a pinned protection snapshot.
pub fn render_reconcile_required_checks_diff(
    repo: &str,
    default_branch: &str,
    base_sha: &str,
    reviewed_protection_snapshot_sha256: &str,
    contexts_to_remove: &[String],
) -> String {
    let mut clean: Vec<String> = contexts_to_remove
        .iter()
        .map(|c| c.trim().to_string())
        .filter(|c| !c.is_empty())
        .collect();
    clean.sort();
    clean.dedup();
    let snap_sha = reviewed_protection_snapshot_sha256
        .trim()
        .to_ascii_lowercase();
    let mut out = String::new();
    out.push_str(&format!(
        "--- required-status-checks/{repo}@{default_branch} ({base_sha}; snapshot={snap_sha})\n"
    ));
    out.push_str(&format!(
        "+++ required-status-checks/{repo}@{default_branch} (reconciled)\n"
    ));
    out.push_str("@@ required_status_checks @@\n");
    for ctx in clean {
        out.push_str(&format!("-{ctx}\n"));
    }
    out
}

/// Collect every Check group name in `plan` mapped to the retiring job(s) in `edits`
/// (or all `Migrated` target Check groups when an edit has no job-level mapping).
/// Used for Round 11 P1-6 PR Brake parity binding so an older PR covering fewer groups
/// can never authorize retiring a job mapped to a newly added Check group!
pub fn collect_required_check_groups_for_edits(
    plan: &CiMigrationPlan,
    edits: &[CiWorkflowEdit],
) -> BTreeSet<String> {
    let mut groups: BTreeSet<String> = BTreeSet::new();
    for edit in edits {
        match edit {
            CiWorkflowEdit::RetireJob { path, job_id, .. } => {
                for cov in &plan.coverage_entries {
                    if cov.workflow_path == *path
                        && cov.job_id == *job_id
                        && cov.disposition == CiDisposition::Migrated
                        && let Some(ref grp) = cov.target_check_group
                        && !grp.is_empty()
                    {
                        groups.insert(grp.clone());
                    }
                }
            }
            CiWorkflowEdit::RetireWorkflow { path, .. }
            | CiWorkflowEdit::RemoveTrigger { path, .. } => {
                for cov in &plan.coverage_entries {
                    if cov.workflow_path == *path
                        && cov.disposition == CiDisposition::Migrated
                        && let Some(ref grp) = cov.target_check_group
                        && !grp.is_empty()
                    {
                        groups.insert(grp.clone());
                    }
                }
            }
        }
    }
    if groups.is_empty() {
        for cov in &plan.coverage_entries {
            if cov.disposition == CiDisposition::Migrated
                && let Some(ref grp) = cov.target_check_group
                && !grp.is_empty()
            {
                groups.insert(grp.clone());
            }
        }
    }
    groups
}

/// Check `RunsLedger::brake_publications` for verified live passing `tsf/check` Brake
/// publication parity on `project_id` / `repo_slug` (`github.com`) AT OR AFTER the verified
/// dry-run receipt timestamp (`min_published_at_ms`), bound to `expected_base_sha`,
/// `expected_tsf_toml_sha256`, AND `required_check_groups` (Round 11 P1-5 + P1-6):
/// 1. At least one `Published` + `Success` `PullRequest` (`pr_number IS NOT NULL`) `tsf/check`
///    row with `created_at_ms >= min_published_at_ms`, `published_at_ms >= min_published_at_ms`,
///    matching `tsf_toml_sha256`, AND covering EVERY Check group in `required_check_groups`,
/// 2. The single latest `Published` `BaseBranch` `tsf/check` row for `expected_base_sha` has
///    `conclusion == Success`, `created_at_ms >= min_published_at_ms`, and
///    `published_at_ms >= min_published_at_ms`, AND
/// 3. ZERO newer or timestamp-tied locally persisted non-`success` `BaseBranch` `tsf/check` rows
///    exist for `expected_base_sha` REGARDLESS of publication status (`pending`, `exhausted`,
///    `not_required`, or `published`, ADR-0020)!
pub fn has_verified_live_tsf_check_brake_parity(
    ledger: &RunsLedger,
    project_id: &str,
    repo_slug: &str,
    min_published_at_ms: i64,
    expected_base_sha: &str,
    expected_tsf_toml_sha256: &str,
    required_check_groups: &BTreeSet<String>,
) -> Result<bool, String> {
    let has_pr_parity = ledger
        .has_fresh_published_pr_brake_success(
            project_id,
            repo_slug,
            min_published_at_ms,
            expected_tsf_toml_sha256,
            required_check_groups,
        )
        .map_err(|e| format!("failed querying PR brake parity for '{project_id}': {e}"))?;
    if !has_pr_parity {
        return Ok(false);
    }
    let latest_base = ledger
        .latest_published_base_brake_for_sha(project_id, repo_slug, expected_base_sha)
        .map_err(|e| format!("failed querying BaseBranch brake parity for '{project_id}': {e}"))?;
    let Some(base_with_cov) = latest_base else {
        return Ok(false);
    };
    let row = base_with_cov.record;
    let base_tsf_sha = base_with_cov.tsf_toml_sha256;
    let base_covered_groups = base_with_cov.covered_check_groups;
    let Some(published_at_ms) = row.receipt.as_ref().map(|r| r.published_at_ms) else {
        return Ok(false);
    };
    if row.conclusion != CheckRunConclusion::Success
        || row.created_at_ms < min_published_at_ms
        || published_at_ms < min_published_at_ms
    {
        return Ok(false);
    }
    // Round 14 P1-3: Enforce the EXACT SAME `.tsf.toml` SHA-256 and required Check-group
    // coverage proof on the latest published `BaseBranch` `tsf/check` row (failing closed on
    // `NULL`, mismatched `.tsf.toml` SHA-256, or partial Check-group coverage!).
    let trimmed_expected_sha = expected_tsf_toml_sha256.trim();
    let Some(actual_base_sha) = base_tsf_sha
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(false);
    };
    if trimmed_expected_sha.is_empty()
        || !actual_base_sha.eq_ignore_ascii_case(trimmed_expected_sha)
    {
        return Ok(false);
    }
    let Some(base_groups_vec) = base_covered_groups else {
        return Ok(false);
    };
    let base_covered_set: BTreeSet<String> = base_groups_vec
        .into_iter()
        .filter(|g| !g.is_empty())
        .collect();
    if !required_check_groups
        .iter()
        .all(|req| base_covered_set.contains(req))
    {
        return Ok(false);
    }
    let newer_failure_exists = ledger
        .has_newer_published_base_brake_failure_for_sha(
            project_id,
            repo_slug,
            expected_base_sha,
            row.created_at_ms,
            published_at_ms,
            &row.external_id,
        )
        .map_err(|e| {
            format!("failed querying newer BaseBranch failure guard for '{project_id}': {e}")
        })?;
    Ok(!newer_failure_exists)
}

/// Shared fail-closed loader for `host.toml` requiring an ALREADY-HELD [`HostConfigFlockGuard`]
/// (Round 11 P1-1: never falls back to startup config if `host.toml` disappears, is symlinked,
/// or fails to parse!).
pub fn load_locked_host_config_fail_closed(
    state_dir: &std::path::Path,
    _host_lock: &crate::host_checks::HostConfigFlockGuard,
) -> Result<tsf_policy::config::HostConfig, (&'static str, String)> {
    let host_toml_path = state_dir.join("host.toml");
    let meta = std::fs::symlink_metadata(&host_toml_path).map_err(|e| {
        (
            "runner_platform_missing_or_drifted",
            format!("failed statting {}: {e}", host_toml_path.display()),
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err((
            "runner_platform_missing_or_drifted",
            format!("refusing symlinked host.toml at {}", host_toml_path.display()),
        ));
    }
    let raw = std::fs::read_to_string(&host_toml_path).map_err(|e| {
        (
            "runner_platform_missing_or_drifted",
            format!("failed reading {}: {e}", host_toml_path.display()),
        )
    })?;
    tsf_policy::config::HostConfig::from_toml_str(&raw).map_err(|e| {
        (
            "runner_platform_missing_or_drifted",
            format!("invalid {}: {e}", host_toml_path.display()),
        )
    })
}

/// Return `true` iff an attached [`crate::runner_backend::RunnerBackendRegistry`] (and optional
/// cached capacity-group budgets) matches the locked `host_cfg`'s effective runner platforms AND
/// capacity budgets 1-to-1 (Round 11 P1-1: guarantees stale attached registries are always rebuilt
/// from locked `host.toml` on any platform or capacity-budget edit!).
pub fn attached_registry_matches_host_config(
    registry: &crate::runner_backend::RunnerBackendRegistry,
    host_cfg: &tsf_policy::config::HostConfig,
    attached_capacity_groups: Option<
        &BTreeMap<String, tsf_policy::capacity::CapacityGroupBudget>,
    >,
) -> bool {
    let effective = host_cfg.effective_runner_platforms();
    if registry.len() != effective.len() {
        return false;
    }
    if !effective.iter().all(|cfg_plat| {
        registry
            .get(&cfg_plat.id)
            .is_some_and(|b| b.platform_config() == cfg_plat)
    }) {
        return false;
    }
    if let Some(caps) = attached_capacity_groups {
        let live_budget = tsf_policy::capacity::CapacityBudget::from(host_cfg);
        if caps != &live_budget.capacity_groups {
            return false;
        }
    }
    true
}

/// Fail-closed validation of:
/// 1. `plan_artifact.repo_default_branch` is present, non-empty, and equals `default_branch`
///    (Round 10 P1-1: missing/empty binding fails closed!),
/// 2. every runner platform required by `receipt_v2` / `Migrated` plan entries still exists in
///    `host_config.effective_runner_platforms()`,
/// 3. every required platform is present and `verified == true` in `live_platforms` with exact
///    matching `(platform_revision, image_revision)` and capabilities against `receipt_v2` +
///    `host_config`, AND
/// 4. committed `.tsf.toml` passes [`RepoConfig::validate_against_project`] against the locked
///    `project_entry` (including `max_timeout_minutes` ceiling), AND canonical
///    `resolve_execution_plan` against `CapacityBudget::from(host_config)` +
///    `project_entry.max_timeout_minutes` succeeds for EVERY effective Check group in
///    `committed_repo_cfg` with identical platform/image/isolation (Round 11 P1-4 + Round 12 P1-4:
///    catches capacity-group shrinkage AND `projects.toml` `max_timeout_minutes` lowering!).
pub fn validate_plan_branch_and_host_platforms(
    plan_artifact: &crate::onboarding_receipt::PersistedOnboardingCiPlanArtifact,
    receipt_v2: &OnboardingDryRunCheckReceiptV2,
    default_branch: &str,
    host_config: &tsf_policy::config::HostConfig,
    project_entry: &tsf_policy::config::ProjectEntry,
    committed_repo_cfg: &tsf_policy::config::RepoConfig,
    live_platforms: &[tsf_policy::execution_plan::RunnerPlatformDescriptor],
) -> Result<(), (&'static str, String)> {
    let trimmed_branch = default_branch.trim();
    let Some(plan_branch) = plan_artifact
        .repo_default_branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err((
            "plan_default_branch_mismatch",
            format!(
                "verified CI migration plan is missing repo_default_branch binding (expected '{trimmed_branch}'); re-run onboarding dry-run"
            ),
        ));
    };
    if plan_branch != trimmed_branch {
        return Err((
            "plan_default_branch_mismatch",
            format!(
                "verified CI migration plan is bound to default_branch '{plan_branch}', not '{trimmed_branch}'; re-run onboarding dry-run"
            ),
        ));
    }

    let mut required_platforms: BTreeSet<tsf_policy::execution_plan::PlatformId> = BTreeSet::new();
    for exec in receipt_v2.group_executions.values() {
        required_platforms.insert(exec.platform_id.clone());
    }
    for plat in receipt_v2.platform_revisions.keys() {
        required_platforms.insert(plat.clone());
    }
    for plat in receipt_v2.image_revisions.keys() {
        required_platforms.insert(plat.clone());
    }
    for cov in &plan_artifact.plan.coverage_entries {
        if cov.disposition == CiDisposition::Migrated
            && let Some(plat) = &cov.target_platform_id
        {
            required_platforms.insert(plat.clone());
        }
    }

    let configured_by_id: BTreeMap<
        tsf_policy::execution_plan::PlatformId,
        tsf_policy::config::RunnerPlatformConfig,
    > = host_config
        .effective_runner_platforms()
        .into_iter()
        .map(|p| (p.id.clone(), p))
        .collect();
    let live_by_id: BTreeMap<
        &tsf_policy::execution_plan::PlatformId,
        &tsf_policy::execution_plan::RunnerPlatformDescriptor,
    > = live_platforms.iter().map(|d| (&d.id, d)).collect();

    for plat in &required_platforms {
        let Some(cfg_plat) = configured_by_id.get(plat) else {
            return Err((
                "runner_platform_missing_or_drifted",
                format!(
                    "verified dry-run runner platform '{}' is no longer configured in host.toml; re-run onboarding dry-run before retiring CI",
                    plat
                ),
            ));
        };
        let Some(live_desc) = live_by_id.get(plat).copied() else {
            return Err((
                "runner_platform_missing_or_drifted",
                format!(
                    "verified dry-run runner platform '{}' was not found during live host inspection; re-run onboarding dry-run",
                    plat
                ),
            ));
        };
        if !live_desc.verified {
            return Err((
                "runner_platform_missing_or_drifted",
                format!(
                    "verified dry-run runner platform '{}' is currently unverified/unhealthy on host; re-run onboarding dry-run",
                    plat
                ),
            ));
        }
        if let Some(exp_plat_rev) = receipt_v2.platform_revisions.get(plat)
            && exp_plat_rev != &live_desc.platform_revision
        {
            return Err((
                "runner_platform_missing_or_drifted",
                format!(
                    "runner platform '{}' platform_revision drifted since dry-run (receipt='{}', live='{}'); re-run onboarding dry-run",
                    plat, exp_plat_rev, live_desc.platform_revision
                ),
            ));
        }
        if let Some(exp_img_rev) = receipt_v2.image_revisions.get(plat)
            && exp_img_rev != &live_desc.image_revision
        {
            return Err((
                "runner_platform_missing_or_drifted",
                format!(
                    "runner platform '{}' image_revision drifted since dry-run (receipt='{}', live='{}'); re-run onboarding dry-run",
                    plat, exp_img_rev, live_desc.image_revision
                ),
            ));
        }
        for exec in receipt_v2.group_executions.values() {
            if &exec.platform_id == plat
                && (exec.platform_revision != live_desc.platform_revision
                    || exec.image_revision != live_desc.image_revision)
            {
                return Err((
                    "runner_platform_missing_or_drifted",
                    format!(
                        "check group '{}' on platform '{}' drifted since dry-run (receipt=({}, {}), live=({}, {})); re-run onboarding dry-run",
                        exec.group_name,
                        plat,
                        exec.platform_revision,
                        exec.image_revision,
                        live_desc.platform_revision,
                        live_desc.image_revision
                    ),
                ));
            }
        }
        for raw_cap in &cfg_plat.capabilities {
            if let Ok(cap) = tsf_policy::execution_plan::RunnerCapability::new(raw_cap)
                && !live_desc.capabilities.contains(&cap)
            {
                return Err((
                    "runner_platform_missing_or_drifted",
                    format!(
                        "runner platform '{}' is missing configured capability '{}' in live inspection; re-run onboarding dry-run",
                        plat, raw_cap
                    ),
                ));
            }
        }
    }

    // Round 12 P1-4: Validate committed `.tsf.toml` against the locked `ProjectEntry` ceiling
    // (matching `onboarding_routes.rs::validate_against_project`) before resolving execution plans!
    if let Err(err) = committed_repo_cfg.validate_against_project(project_entry) {
        return Err((
            "project_ceiling_exceeded",
            format!(
                "committed '.tsf.toml' exceeds registered project '{}' ceiling: {err}",
                project_entry.project_id
            ),
        ));
    }

    // Round 11 P1-4 + Round 12 P1-4: Re-run canonical `resolve_execution_plan` against live
    // `CapacityBudget` from locked `host.toml` AND the locked project's REAL `max_timeout_minutes`
    // ceiling for EVERY Check group in `committed_repo_cfg` so shrinking a capacity group's
    // memory/concurrency budget OR lowering `projects.toml` `max_timeout_minutes` fails closed!
    let live_capacity_groups =
        tsf_policy::capacity::CapacityBudget::from(host_config).capacity_groups;
    for group in committed_repo_cfg.effective_check_groups() {
        let Some(exec) = receipt_v2.group_executions.get(&group.name) else {
            return Err((
                "runner_platform_missing_or_drifted",
                format!(
                    "v2 dry-run receipt is missing execution evidence for committed check group '{}'; re-run onboarding dry-run",
                    group.name
                ),
            ));
        };
        let group_req = group.effective_requirements(&committed_repo_cfg.runner);
        if group_req.timeout_minutes > project_entry.max_timeout_minutes {
            return Err((
                "project_ceiling_exceeded",
                format!(
                    "check group '{}' timeout_minutes={} exceeds registered project '{}' max_timeout_minutes={}",
                    group.name,
                    group_req.timeout_minutes,
                    project_entry.project_id,
                    project_entry.max_timeout_minutes
                ),
            ));
        }
        let resolved = tsf_policy::execution_plan::resolve_execution_plan(
            &group_req,
            live_platforms,
            &live_capacity_groups,
            project_entry.max_timeout_minutes,
            Some(group_req.timeout_minutes),
        )
        .map_err(|err| {
            (
                "runner_platform_missing_or_drifted",
                format!(
                    "live host capacity/execution-plan resolution failed for check group '{}': {err}",
                    group.name
                ),
            )
        })?;
        if resolved.platform_id != exec.platform_id
            || resolved.image_revision != exec.image_revision
            || resolved.platform_revision != exec.platform_revision
            || resolved.isolation != exec.runner_isolation
        {
            return Err((
                "runner_platform_missing_or_drifted",
                format!(
                    "check group '{}' live resolved plan (platform='{}', plat_rev='{}', img_rev='{}', isolation={:?}) drifted from dry-run receipt (platform='{}', plat_rev='{}', img_rev='{}', isolation={:?}); re-run onboarding dry-run",
                    group.name,
                    resolved.platform_id,
                    resolved.platform_revision,
                    resolved.image_revision,
                    resolved.isolation,
                    exec.platform_id,
                    exec.platform_revision,
                    exec.image_revision,
                    exec.runner_isolation
                ),
            ));
        }
    }

    Ok(())
}

/// Fail-closed errors returned by [`apply_ci_workflow_edits`] and
/// [`apply_verified_ci_migration_edits`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CiWorkflowEditError {
    #[error("no CI workflow edits provided")]
    EmptyEdits,

    #[error("invalid or unsafe CI workflow edit path '{path}': {reason}")]
    InvalidPath { path: String, reason: String },

    #[error("missing pinned workflow blob for '{path}'")]
    MissingWorkflowBlob { path: String },

    #[error("workflow '{path}' exceeds maximum allowed size ({actual} > {max} bytes)")]
    WorkflowTooLarge {
        path: String,
        actual: usize,
        max: usize,
    },

    #[error("workflow '{path}' is not valid UTF-8: {reason}")]
    InvalidUtf8 { path: String, reason: String },

    #[error(
        "blob_sha256 mismatch for '{path}': expected '{expected}', got '{actual}' (workflow drifted)"
    )]
    BlobShaMismatch {
        path: String,
        expected: String,
        actual: String,
    },

    #[error("strict YAML safety check failed for '{path}': {source}")]
    YamlSafetyError {
        path: String,
        #[source]
        source: CiWorkflowParseError,
    },

    #[error(
        "unsupported flow-style or non-block YAML section '{section}' in '{path}': cannot safely source-preserve"
    )]
    UnsupportedFlowStyleSection { path: String, section: String },

    #[error("conflicting or duplicate CI workflow edits for '{path}': {reason}")]
    ConflictingEdits { path: String, reason: String },

    #[error("unknown job '{job_id}' in workflow '{path}'")]
    UnknownJob { path: String, job_id: String },

    #[error("trigger {trigger:?} not found or cannot be safely removed in workflow '{path}'")]
    UnknownOrUnremovableTrigger {
        path: String,
        trigger: Box<TriggerSelector>,
    },

    #[error(
        "cannot retire job '{retired_job}' in '{path}': surviving job '{surviving_job}' depends on it via `needs:`"
    )]
    SurvivingJobDependsOnRetiredJob {
        path: String,
        surviving_job: String,
        retired_job: String,
    },

    #[error(
        "{ERROR_CODE_RETIRE_JOB_EMPTIES_WORKFLOW}: retiring requested job(s) in '{path}' leaves zero surviving jobs; propose an explicit RetireWorkflow edit instead"
    )]
    RetireJobEmptiesWorkflow { path: String },

    #[error(
        "{ERROR_CODE_REMOVE_TRIGGER_EMPTIES_WORKFLOW}: removing requested trigger(s) in '{path}' leaves zero triggers; propose an explicit RetireWorkflow edit instead"
    )]
    RemoveTriggerEmptiesWorkflow { path: String },

    #[error("semantic narrowing proof failed for '{path}': {reason}")]
    SemanticNarrowingFailed { path: String, reason: String },

    #[error("CI migration plan validation failed: {0}")]
    PlanValidation(#[from] CiMigrationValidationError),

    #[error("CI migration dry-run receipt verification failed: {0}")]
    ReceiptVerification(String),

    #[error("cannot retire '{path}' ({detail}): not proven Migrated in verified plan and receipt")]
    UnprovenTarget { path: String, detail: String },

    #[error(
        "dynamic_job_check_name_requires_manual_reconciliation: '{path}' job '{job_id}' has dynamic or matrix-expanded check name: {reason}"
    )]
    DynamicJobCheckName {
        path: String,
        job_id: String,
        reason: String,
    },
}

impl CiWorkflowEditError {
    /// Return a stable machine-readable error code suitable for API error responses.
    pub fn code(&self) -> &'static str {
        match self {
            Self::EmptyEdits => "empty_ci_workflow_edits",
            Self::InvalidPath { .. } => "invalid_ci_workflow_path",
            Self::MissingWorkflowBlob { .. } => "missing_workflow_blob",
            Self::WorkflowTooLarge { .. } => "workflow_too_large",
            Self::InvalidUtf8 { .. } => "invalid_workflow_utf8",
            Self::BlobShaMismatch { .. } => "workflow_blob_sha_mismatch",
            Self::YamlSafetyError { .. } => "unsafe_or_ambiguous_yaml",
            Self::UnsupportedFlowStyleSection { .. } => "unsupported_flow_style_yaml",
            Self::ConflictingEdits { .. } => "conflicting_ci_workflow_edits",
            Self::UnknownJob { .. } => "unknown_ci_job",
            Self::UnknownOrUnremovableTrigger { .. } => "unknown_or_unremovable_trigger",
            Self::SurvivingJobDependsOnRetiredJob { .. } => "surviving_job_depends_on_retired_job",
            Self::RetireJobEmptiesWorkflow { .. } => ERROR_CODE_RETIRE_JOB_EMPTIES_WORKFLOW,
            Self::RemoveTriggerEmptiesWorkflow { .. } => ERROR_CODE_REMOVE_TRIGGER_EMPTIES_WORKFLOW,
            Self::SemanticNarrowingFailed { .. } => "semantic_narrowing_proof_failed",
            Self::PlanValidation(CiMigrationValidationError::ImplicitWorkflowRetirement { .. }) => {
                ERROR_CODE_RETIRE_JOB_EMPTIES_WORKFLOW
            }
            Self::PlanValidation(CiMigrationValidationError::ReleaseWorkflowTargeted { .. }) => {
                "release_workflow_retirement_forbidden"
            }
            Self::PlanValidation(
                CiMigrationValidationError::SurvivingJobDependsOnRetiredJob { .. },
            ) => "surviving_job_depends_on_retired_job",
            Self::PlanValidation(CiMigrationValidationError::BlobShaMismatch { .. }) => {
                "workflow_blob_sha_mismatch"
            }
            Self::PlanValidation(_) => "invalid_ci_migration_plan",
            Self::ReceiptVerification(_) => "invalid_dry_run_receipt_v2",
            Self::UnprovenTarget { .. } => "unproven_ci_migration_target",
            Self::DynamicJobCheckName { .. } => {
                "dynamic_job_check_name_requires_manual_reconciliation"
            }
        }
    }
}

/// Verified per-file outcome produced by [`apply_ci_workflow_edits`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CiWorkflowEditFileOutcome {
    pub path: String,
    pub original_blob_sha256: String,
    /// `None` when the workflow file is deleted via [`CiWorkflowEdit::RetireWorkflow`].
    pub updated_content: Option<String>,
    /// `None` when the workflow file is deleted via [`CiWorkflowEdit::RetireWorkflow`].
    pub updated_blob_sha256: Option<String>,
    pub unified_diff: String,
    pub retired_jobs: Vec<String>,
    pub retired_job_display_names: BTreeSet<String>,
    /// Check names owned by jobs that SURVIVE in this edited workflow (Round 5 P1-4).
    pub surviving_job_display_names: BTreeSet<String>,
    /// Surviving jobs in this edited workflow whose check name is dynamic (`${{ ... }}` or
    /// `strategy.matrix`) and cannot be proven disjoint from removed required checks (Round 6 P1-3).
    pub unresolved_dynamic_surviving_jobs: Vec<String>,
    /// Case-insensitive `<caller_job_name_or_id> / ` prefixes owned by surviving reusable
    /// workflow call jobs (`jobs.<id>.uses:`) in this workflow (Round 14 P1-2).
    pub surviving_reusable_workflow_prefixes: BTreeSet<String>,
    pub removed_triggers: Vec<TriggerSelector>,
    pub workflow_retired: bool,
}

/// Verified aggregate outcome across all edited workflow files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CiWorkflowEditBundleOutcome {
    pub files: BTreeMap<String, CiWorkflowEditFileOutcome>,
    pub combined_unified_diff: String,
    pub combined_diff_sha256: String,
    pub retired_jobs_by_workflow: BTreeMap<String, Vec<String>>,
    /// All retired job check identities across every edited/retired workflow.
    pub retired_job_display_names: BTreeSet<String>,
    /// All surviving job check identities across BOTH edited workflows AND all untouched pinned
    /// workflows in the verified `CiMigrationPlan` inventory (Round 5 P1-4).
    pub surviving_job_display_names: BTreeSet<String>,
    /// All surviving jobs across BOTH edited workflows AND untouched pinned workflows that declare
    /// dynamic `${{ ... }}` names or `strategy.matrix` (Round 6 P1-3).
    pub unresolved_dynamic_surviving_jobs: Vec<String>,
    /// All `<caller_job_name_or_id> / ` prefixes owned by surviving reusable workflow call jobs
    /// (`jobs.<id>.uses:`) across BOTH edited AND untouched pinned workflows (Round 14 P1-2).
    pub surviving_reusable_workflow_prefixes: BTreeSet<String>,
}

/// Strictly validate that `path` is a canonical top-level `.github/workflows/<filename>.yml` or
/// `.github/workflows/<filename>.yaml` path (zero `..`, zero nested subdirs, zero symlinks,
/// exact case).
pub fn validate_ci_workflow_edit_path(path: &str) -> Result<(), CiWorkflowEditError> {
    if path.is_empty()
        || path.trim() != path
        || path.contains('\0')
        || path.contains('\\')
        || path.starts_with('/')
    {
        return Err(CiWorkflowEditError::InvalidPath {
            path: path.to_string(),
            reason: "path must be a clean relative '.github/workflows/<name>.{yml,yaml}' path"
                .into(),
        });
    }
    let Some(filename) = path.strip_prefix(".github/workflows/") else {
        return Err(CiWorkflowEditError::InvalidPath {
            path: path.to_string(),
            reason: "only '.github/workflows/<filename>.{yml,yaml}' paths are allowed".into(),
        });
    };
    if filename.is_empty()
        || filename.contains('/')
        || filename == "."
        || filename == ".."
        || filename.contains("..")
    {
        return Err(CiWorkflowEditError::InvalidPath {
            path: path.to_string(),
            reason: "nested subdirectories and path traversal segments are forbidden".into(),
        });
    }
    let stem = filename
        .strip_suffix(".yml")
        .or_else(|| filename.strip_suffix(".yaml"));
    let Some(stem) = stem else {
        return Err(CiWorkflowEditError::InvalidPath {
            path: path.to_string(),
            reason: "workflow filename must end with '.yml' or '.yaml'".into(),
        });
    };
    if stem.is_empty()
        || stem == "."
        || stem == ".."
        || !stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(CiWorkflowEditError::InvalidPath {
            path: path.to_string(),
            reason: format!("unsafe workflow filename '{filename}'"),
        });
    }
    Ok(())
}

/// Apply and verify a batch of [`CiWorkflowEdit`] operations against BOTH a verified
/// [`CiMigrationPlan`] AND a verified [`OnboardingDryRunCheckReceiptV2`], proving:
/// - Every edited workflow path is strictly `.github/workflows/<filename>.{yml,yaml}`,
/// - No `Retained` or release workflow is targeted,
/// - Every retired job is classified [`CiDisposition::Migrated`] in `plan` AND its target check
///   group is proven in `receipt.group_executions`,
/// - `plan` + `edits` pass [`validate_ci_migration_plan`],
/// - Every blob SHA-256 matches `expected_blob_sha256`,
/// - Strict YAML safety, `needs:` integrity, no implicit `RetireJob -> RetireWorkflow`, and
///   independent BEFORE/AFTER semantic narrowing proof ALL pass.
pub fn apply_verified_ci_migration_edits(
    plan: &CiMigrationPlan,
    receipt: &OnboardingDryRunCheckReceiptV2,
    original_blobs: &BTreeMap<String, Vec<u8>>,
    edits: &[CiWorkflowEdit],
) -> Result<CiWorkflowEditBundleOutcome, CiWorkflowEditError> {
    if edits.is_empty() {
        return Err(CiWorkflowEditError::EmptyEdits);
    }

    for edit in edits {
        validate_ci_workflow_edit_path(edit.path())?;
    }

    // 1. Validate the base plan and receipt binding.
    validate_ci_migration_plan(plan)?;

    if !receipt.preflight_passed || !receipt.checks_passed {
        return Err(CiWorkflowEditError::ReceiptVerification(
            "onboarding dry-run receipt v2 did not pass preflight and checks".into(),
        ));
    }
    if receipt.coverage_matrix_sha256 != plan.coverage_matrix_sha256 {
        return Err(CiWorkflowEditError::ReceiptVerification(format!(
            "dry-run receipt coverage_matrix_sha256 '{}' does not match plan coverage_matrix_sha256 '{}'",
            receipt.coverage_matrix_sha256, plan.coverage_matrix_sha256
        )));
    }

    // 2. Check explicit plan coverage & receipt group execution proof for every targeted edit.
    let inv_by_path: BTreeMap<&str, _> = plan
        .inventory
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect();
    let cov_by_key: BTreeMap<(&str, &str), _> = plan
        .coverage_entries
        .iter()
        .map(|entry| ((entry.workflow_path.as_str(), entry.job_id.as_str()), entry))
        .collect();

    for edit in edits {
        let path = edit.path();
        let Some(inv) = inv_by_path.get(path) else {
            return Err(CiWorkflowEditError::UnprovenTarget {
                path: path.to_string(),
                detail: "workflow is not present in verified CiMigrationPlan inventory".into(),
            });
        };
        if inv.is_release_workflow {
            return Err(CiWorkflowEditError::PlanValidation(
                CiMigrationValidationError::ReleaseWorkflowTargeted {
                    path: path.to_string(),
                },
            ));
        }
        let jobs_to_prove: Vec<&str> = match edit {
            CiWorkflowEdit::RetireJob { job_id, .. } => vec![job_id.as_str()],
            CiWorkflowEdit::RetireWorkflow { .. } | CiWorkflowEdit::RemoveTrigger { .. } => {
                inv.jobs.iter().map(String::as_str).collect()
            }
        };
        for job_id in jobs_to_prove {
            let Some(cov) = cov_by_key.get(&(path, job_id)) else {
                return Err(CiWorkflowEditError::UnprovenTarget {
                    path: path.to_string(),
                    detail: format!("job '{job_id}' missing from verified CI coverage matrix"),
                });
            };
            if cov.disposition != CiDisposition::Migrated {
                return Err(CiWorkflowEditError::UnprovenTarget {
                    path: path.to_string(),
                    detail: format!(
                        "job '{job_id}' has disposition {:?} (must be Migrated)",
                        cov.disposition
                    ),
                });
            }
            let Some(group_name) = cov.target_check_group.as_deref() else {
                return Err(CiWorkflowEditError::UnprovenTarget {
                    path: path.to_string(),
                    detail: format!("migrated job '{job_id}' missing target_check_group"),
                });
            };
            if !receipt.group_executions.contains_key(group_name) {
                return Err(CiWorkflowEditError::ReceiptVerification(format!(
                    "target check group '{group_name}' for job '{job_id}' in '{path}' is not proven in OnboardingDryRunCheckReceiptV2.group_executions"
                )));
            }
        }
    }

    // 3. Validate the exact requested edit batch against `tsf-policy::ci_migration::validate_ci_migration_plan`.
    //    Check direct YAML edit semantics first when a workflow would be emptied by `RetireJob`
    //    or `RemoveTrigger` so we surface the exact `retire_job_empties_workflow_use_retire_workflow`
    //    / `remove_trigger_empties_workflow_use_retire_workflow` error code cleanly, while also
    //    enforcing EVERY policy-layer invariant (upstream dependencies, opaque jobs, workflow_dispatch).
    let mut candidate_plan = plan.clone();
    candidate_plan.proposed_edits = edits.to_vec();
    validate_ci_migration_plan(&candidate_plan)?;

    // 4. Execute source-preserving YAML transformation + independent semantic narrowing proof.
    let mut bundle = apply_ci_workflow_edits(original_blobs, edits)?;

    // 5. Round 5 P1-4: Collect surviving job check names across ALL untouched pinned workflows in
    //    `plan.inventory` so retiring a job in one workflow can NEVER authorize removing a
    //    required check owned by an untouched workflow!
    for inv in &plan.inventory {
        if bundle.files.contains_key(&inv.path) {
            continue;
        }
        let Some(untouched_bytes) = original_blobs.get(&inv.path) else {
            return Err(CiWorkflowEditError::MissingWorkflowBlob {
                path: inv.path.clone(),
            });
        };
        let actual_sha = sha256_hex(untouched_bytes);
        if !actual_sha.eq_ignore_ascii_case(&inv.blob_sha256) {
            return Err(CiWorkflowEditError::BlobShaMismatch {
                path: inv.path.clone(),
                expected: inv.blob_sha256.clone(),
                actual: actual_sha,
            });
        }
        collect_surviving_workflow_check_names(
            &inv.path,
            untouched_bytes,
            &mut bundle.surviving_job_display_names,
            &mut bundle.unresolved_dynamic_surviving_jobs,
            &mut bundle.surviving_reusable_workflow_prefixes,
        )?;
    }
    bundle.unresolved_dynamic_surviving_jobs.sort();
    bundle.unresolved_dynamic_surviving_jobs.dedup();

    Ok(bundle)
}

/// Collect static check names, surviving reusable workflow prefixes (`uses:`), AND detect
/// unresolved dynamic (`${{ ... }}` / `strategy.matrix`) check names for EVERY job in an
/// untouched surviving workflow (Round 5 P1-4 + Round 6 P1-3 + Round 14 P1-2).
fn collect_surviving_workflow_check_names(
    path: &str,
    bytes: &[u8],
    out: &mut BTreeSet<String>,
    unresolved_dynamic_out: &mut Vec<String>,
    reusable_prefixes_out: &mut BTreeSet<String>,
) -> Result<(), CiWorkflowEditError> {
    if bytes.len() > MAX_CI_WORKFLOW_BYTES {
        return Err(CiWorkflowEditError::WorkflowTooLarge {
            path: path.to_string(),
            actual: bytes.len(),
            max: MAX_CI_WORKFLOW_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|e| CiWorkflowEditError::InvalidUtf8 {
        path: path.to_string(),
        reason: e.to_string(),
    })?;
    let yaml = parse_strict_yaml_document(path, text).map_err(|source| {
        CiWorkflowEditError::YamlSafetyError {
            path: path.to_string(),
            source,
        }
    })?;
    let parsed = parse_ci_workflow_blob(path, bytes).map_err(|source| {
        CiWorkflowEditError::YamlSafetyError {
            path: path.to_string(),
            source,
        }
    })?;
    let effective_wf_name = parsed
        .inventory
        .workflow_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(Some(path));
    if let Some(jobs_map) = yaml
        .as_map()
        .and_then(|root| map_get(root, "jobs"))
        .and_then(YamlValue::as_map)
    {
        for (job_id, job_val) in jobs_map {
            collect_surviving_job_check_names_and_dynamics(
                path,
                effective_wf_name,
                job_id,
                job_val,
                out,
                unresolved_dynamic_out,
                reusable_prefixes_out,
            );
        }
    }
    Ok(())
}

fn collect_surviving_job_check_names_and_dynamics(
    path: &str,
    workflow_name: Option<&str>,
    job_id: &str,
    job_val: &YamlValue,
    out: &mut BTreeSet<String>,
    unresolved_dynamic_out: &mut Vec<String>,
    reusable_prefixes_out: &mut BTreeSet<String>,
) {
    let wf_prefix = workflow_name.map(str::trim).filter(|s| !s.is_empty());
    let has_dynamic_wf_name = wf_prefix.is_some_and(|wf| wf.contains("${{"));
    let has_matrix = job_val
        .as_map()
        .and_then(|m| map_get(m, "strategy"))
        .and_then(YamlValue::as_map)
        .is_some_and(|s| map_get(s, "matrix").is_some());
    let explicit_name = job_val
        .as_map()
        .and_then(|m| map_get(m, "name"))
        .and_then(YamlValue::as_scalar_string)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let has_dynamic_job_name = explicit_name.as_deref().is_some_and(|n| n.contains("${{"));
    let is_reusable_workflow_call = job_val
        .as_map()
        .and_then(|m| map_get(m, "uses"))
        .is_some();
    if has_dynamic_wf_name || has_dynamic_job_name || has_matrix {
        unresolved_dynamic_out.push(format!("{path}:{job_id}"));
    }
    if is_reusable_workflow_call {
        let trimmed_id = job_id.trim();
        if !trimmed_id.is_empty() {
            reusable_prefixes_out.insert(format!("{trimmed_id} / "));
            if let Some(wf) = wf_prefix {
                reusable_prefixes_out.insert(format!("{wf} / {trimmed_id} / "));
            }
        }
        if let Some(ref name) = explicit_name {
            reusable_prefixes_out.insert(format!("{name} / "));
            if let Some(wf) = wf_prefix {
                reusable_prefixes_out.insert(format!("{wf} / {name} / "));
            }
        }
    }
    let primary = explicit_name.unwrap_or_else(|| job_id.trim().to_string());
    if !primary.is_empty() {
        out.insert(primary.clone());
        if let Some(wf) = wf_prefix {
            out.insert(format!("{wf} / {primary}"));
        }
    }
}

/// Apply and independently verify a batch of [`CiWorkflowEdit`] operations over pinned raw
/// workflow blobs `(path -> original_bytes)`.
pub fn apply_ci_workflow_edits(
    original_blobs: &BTreeMap<String, Vec<u8>>,
    edits: &[CiWorkflowEdit],
) -> Result<CiWorkflowEditBundleOutcome, CiWorkflowEditError> {
    if edits.is_empty() {
        return Err(CiWorkflowEditError::EmptyEdits);
    }

    // Group edits deterministically by validated workflow path.
    let mut edits_by_path: BTreeMap<&str, Vec<&CiWorkflowEdit>> = BTreeMap::new();
    for edit in edits {
        validate_ci_workflow_edit_path(edit.path())?;
        edits_by_path.entry(edit.path()).or_default().push(edit);
    }

    let mut files = BTreeMap::new();
    let mut combined_diff = String::new();
    let mut retired_jobs_by_workflow = BTreeMap::new();
    let mut all_retired_display_names = BTreeSet::new();
    let mut all_surviving_display_names = BTreeSet::new();
    let mut all_unresolved_dynamic_surviving_jobs = Vec::new();
    let mut all_surviving_reusable_prefixes = BTreeSet::new();

    for (path, path_edits) in edits_by_path {
        let Some(original_bytes) = original_blobs.get(path) else {
            return Err(CiWorkflowEditError::MissingWorkflowBlob {
                path: path.to_string(),
            });
        };
        let file_outcome = apply_edits_to_single_workflow(path, original_bytes, &path_edits)?;
        if !file_outcome.retired_jobs.is_empty() {
            retired_jobs_by_workflow.insert(path.to_string(), file_outcome.retired_jobs.clone());
        }
        all_retired_display_names.extend(file_outcome.retired_job_display_names.iter().cloned());
        all_surviving_display_names
            .extend(file_outcome.surviving_job_display_names.iter().cloned());
        all_unresolved_dynamic_surviving_jobs
            .extend(file_outcome.unresolved_dynamic_surviving_jobs.iter().cloned());
        all_surviving_reusable_prefixes.extend(
            file_outcome
                .surviving_reusable_workflow_prefixes
                .iter()
                .cloned(),
        );
        combined_diff.push_str(&file_outcome.unified_diff);
        files.insert(path.to_string(), file_outcome);
    }

    let combined_diff_sha256 = sha256_hex(combined_diff.as_bytes());
    Ok(CiWorkflowEditBundleOutcome {
        files,
        combined_unified_diff: combined_diff,
        combined_diff_sha256,
        retired_jobs_by_workflow,
        retired_job_display_names: all_retired_display_names,
        surviving_job_display_names: all_surviving_display_names,
        unresolved_dynamic_surviving_jobs: all_unresolved_dynamic_surviving_jobs,
        surviving_reusable_workflow_prefixes: all_surviving_reusable_prefixes,
    })
}

fn apply_edits_to_single_workflow(
    path: &str,
    original_bytes: &[u8],
    edits: &[&CiWorkflowEdit],
) -> Result<CiWorkflowEditFileOutcome, CiWorkflowEditError> {
    if original_bytes.len() > MAX_CI_WORKFLOW_BYTES {
        return Err(CiWorkflowEditError::WorkflowTooLarge {
            path: path.to_string(),
            actual: original_bytes.len(),
            max: MAX_CI_WORKFLOW_BYTES,
        });
    }
    let original_sha = sha256_hex(original_bytes);

    // 1. Verify EVERY edit's expected_blob_sha256 matches the pinned bytes (fail closed on drift!).
    for edit in edits {
        let expected = edit.expected_blob_sha256().trim();
        if !expected.eq_ignore_ascii_case(&original_sha) {
            return Err(CiWorkflowEditError::BlobShaMismatch {
                path: path.to_string(),
                expected: expected.to_string(),
                actual: original_sha,
            });
        }
    }

    let original_text =
        std::str::from_utf8(original_bytes).map_err(|e| CiWorkflowEditError::InvalidUtf8 {
            path: path.to_string(),
            reason: e.to_string(),
        })?;

    // 2. Strict fail-closed YAML parse of BEFORE document (rejects duplicate keys, anchors,
    //    aliases, merge keys `<<:`, YAML tags, tabs, multi-doc, malformed structure).
    let before_yaml = parse_strict_yaml_document(path, original_text).map_err(|source| {
        CiWorkflowEditError::YamlSafetyError {
            path: path.to_string(),
            source,
        }
    })?;
    let before_root = before_yaml.as_map().ok_or_else(|| {
        CiWorkflowEditError::YamlSafetyError {
            path: path.to_string(),
            source: CiWorkflowParseError::InvalidWorkflowStructure {
                path: path.to_string(),
                reason: "root YAML document must be a mapping".into(),
            },
        }
    })?;
    let before_parsed = parse_ci_workflow_blob(path, original_bytes).map_err(|source| {
        CiWorkflowEditError::YamlSafetyError {
            path: path.to_string(),
            source,
        }
    })?;

    let before_jobs_map = map_get(before_root, "jobs")
        .and_then(YamlValue::as_map)
        .ok_or_else(|| CiWorkflowEditError::YamlSafetyError {
            path: path.to_string(),
            source: CiWorkflowParseError::InvalidWorkflowStructure {
                path: path.to_string(),
                reason: "workflow missing block 'jobs:' mapping".into(),
            },
        })?;

    // 3. Classify edits and reject conflicting combinations.
    let mut retire_workflow_count = 0usize;
    let mut retired_jobs_ordered: Vec<String> = Vec::new();
    let mut retired_jobs_set: BTreeSet<String> = BTreeSet::new();
    let mut removed_triggers: Vec<TriggerSelector> = Vec::new();
    let mut removed_triggers_set: BTreeSet<TriggerSelector> = BTreeSet::new();

    for edit in edits {
        match edit {
            CiWorkflowEdit::RetireWorkflow { .. } => {
                retire_workflow_count += 1;
            }
            CiWorkflowEdit::RetireJob { job_id, .. } => {
                if !retired_jobs_set.insert(job_id.clone()) {
                    return Err(CiWorkflowEditError::ConflictingEdits {
                        path: path.to_string(),
                        reason: format!("duplicate RetireJob edit for '{job_id}'"),
                    });
                }
                retired_jobs_ordered.push(job_id.clone());
            }
            CiWorkflowEdit::RemoveTrigger { trigger, .. } => {
                if !removed_triggers_set.insert(trigger.clone()) {
                    return Err(CiWorkflowEditError::ConflictingEdits {
                        path: path.to_string(),
                        reason: format!("duplicate RemoveTrigger edit for {trigger:?}"),
                    });
                }
                removed_triggers.push(trigger.clone());
            }
        }
    }

    if retire_workflow_count > 1 {
        return Err(CiWorkflowEditError::ConflictingEdits {
            path: path.to_string(),
            reason: "duplicate RetireWorkflow edit".into(),
        });
    }
    if retire_workflow_count == 1
        && (!retired_jobs_ordered.is_empty() || !removed_triggers.is_empty())
    {
        return Err(CiWorkflowEditError::ConflictingEdits {
            path: path.to_string(),
            reason: "cannot combine RetireWorkflow with RetireJob or RemoveTrigger on the same file"
                .into(),
        });
    }

    let effective_workflow_name = before_parsed
        .inventory
        .workflow_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(Some(path));

    // 4. Handle RetireWorkflow (clean deletion, zero added lines).
    if retire_workflow_count == 1 {
        let mut all_jobs = Vec::new();
        let mut display_names = BTreeSet::new();
        for (job_id, job_val) in before_jobs_map {
            all_jobs.push(job_id.clone());
            collect_job_check_names(
                path,
                effective_workflow_name,
                job_id,
                job_val,
                &mut display_names,
            )?;
        }
        let unified_diff = render_unified_diff(path, original_text, None);
        // Semantic narrowing check: deleted file diff MUST have zero added content lines.
        if unified_diff
            .lines()
            .any(|l| l.starts_with('+') && !l.starts_with("+++ "))
        {
            return Err(CiWorkflowEditError::SemanticNarrowingFailed {
                path: path.to_string(),
                reason: "RetireWorkflow diff unexpectedly contained added lines".into(),
            });
        }
        return Ok(CiWorkflowEditFileOutcome {
            path: path.to_string(),
            original_blob_sha256: original_sha,
            updated_content: None,
            updated_blob_sha256: None,
            unified_diff,
            retired_jobs: all_jobs,
            retired_job_display_names: display_names,
            surviving_job_display_names: BTreeSet::new(),
            unresolved_dynamic_surviving_jobs: Vec::new(),
            surviving_reusable_workflow_prefixes: BTreeSet::new(),
            removed_triggers: Vec::new(),
            workflow_retired: true,
        });
    }

    // 5. Pre-transform validations for RetireJob:
    //    - Every job_id must exist in `before_jobs_map`.
    //    - Must leave at least 1 surviving job (NEVER auto-convert to RetireWorkflow!).
    //    - Zero surviving jobs may declare `needs:` on any retired job.
    let before_job_ids: BTreeSet<&str> = before_jobs_map.iter().map(|(k, _)| k.as_str()).collect();
    for job_id in &retired_jobs_ordered {
        if !before_job_ids.contains(job_id.as_str()) {
            return Err(CiWorkflowEditError::UnknownJob {
                path: path.to_string(),
                job_id: job_id.clone(),
            });
        }
    }
    let surviving_job_ids: BTreeSet<&str> = before_job_ids
        .iter()
        .copied()
        .filter(|id| !retired_jobs_set.contains(*id))
        .collect();
    if !retired_jobs_set.is_empty() && surviving_job_ids.is_empty() {
        return Err(CiWorkflowEditError::RetireJobEmptiesWorkflow {
            path: path.to_string(),
        });
    }
    for (job_id, job_val) in before_jobs_map {
        if !surviving_job_ids.contains(job_id.as_str()) {
            continue;
        }
        for dep in extract_job_needs(job_val) {
            if retired_jobs_set.contains(dep.as_str()) {
                return Err(CiWorkflowEditError::SurvivingJobDependsOnRetiredJob {
                    path: path.to_string(),
                    surviving_job: job_id.clone(),
                    retired_job: dep,
                });
            }
        }
    }

    let mut retired_display_names = BTreeSet::new();
    let mut surviving_display_names = BTreeSet::new();
    let mut unresolved_dynamic_surviving_jobs = Vec::new();
    let mut surviving_reusable_workflow_prefixes = BTreeSet::new();
    let removes_pull_request_trigger = removed_triggers
        .iter()
        .any(|t| matches!(t, TriggerSelector::PullRequest { .. }));
    for (job_id, job_val) in before_jobs_map {
        // P1 #6: Removing or narrowing `pull_request` stops EVERY job in this workflow from
        // firing on pull requests, so ALL jobs in this workflow MUST be checked against live
        // default-branch required status checks before retiring the trigger!
        if retired_jobs_set.contains(job_id.as_str()) || removes_pull_request_trigger {
            collect_job_check_names(
                path,
                effective_workflow_name,
                job_id,
                job_val,
                &mut retired_display_names,
            )?;
        } else {
            collect_surviving_job_check_names_and_dynamics(
                path,
                effective_workflow_name,
                job_id,
                job_val,
                &mut surviving_display_names,
                &mut unresolved_dynamic_surviving_jobs,
                &mut surviving_reusable_workflow_prefixes,
            );
        }
    }

    // 6. Perform source-preserving line transformations.
    let mut current_text = original_text.to_string();

    if !retired_jobs_set.is_empty() {
        current_text = remove_jobs_source_preserving(path, &current_text, &retired_jobs_set)?;
    }

    if !removed_triggers.is_empty() {
        current_text = remove_triggers_source_preserving(path, &current_text, &removed_triggers)?;
    }

    // 7. Independent Semantic Narrowing Proof (re-parse AFTER YAML from scratch!).
    verify_semantic_narrowing(
        path,
        &before_yaml,
        &before_parsed.inventory.triggers,
        &current_text,
        &retired_jobs_set,
        !removed_triggers.is_empty(),
    )?;

    let updated_blob_sha256 = sha256_hex(current_text.as_bytes());
    let unified_diff = render_unified_diff(path, original_text, Some(&current_text));

    Ok(CiWorkflowEditFileOutcome {
        path: path.to_string(),
        original_blob_sha256: original_sha,
        updated_content: Some(current_text),
        updated_blob_sha256: Some(updated_blob_sha256),
        unified_diff,
        retired_jobs: retired_jobs_ordered,
        retired_job_display_names: retired_display_names,
        surviving_job_display_names: surviving_display_names,
        unresolved_dynamic_surviving_jobs,
        surviving_reusable_workflow_prefixes,
        removed_triggers,
        workflow_retired: false,
    })
}

/// Emit ONLY exact statically-proven GitHub Actions check context identities for a retiring job:
/// - Rejects any dynamic expression (`${{`) in workflow `name:` or job `name:`, or any
///   `strategy.matrix` job whose check names are expanded dynamically at runtime!
/// - When explicit static `job.name` is set, emits ONLY `<job.name>` and
///   `<workflow.name> / <job.name>` (NEVER bare `<job_id>` which could collide with another
///   workflow!).
/// - When `job.name` is absent, emits ONLY `<job_id>` and `<workflow.name> / <job_id>`.
fn collect_job_check_names(
    path: &str,
    workflow_name: Option<&str>,
    job_id: &str,
    job_val: &YamlValue,
    out: &mut BTreeSet<String>,
) -> Result<(), CiWorkflowEditError> {
    let wf_prefix = workflow_name.map(str::trim).filter(|s| !s.is_empty());
    if let Some(wf) = wf_prefix
        && wf.contains("${{")
    {
        return Err(CiWorkflowEditError::DynamicJobCheckName {
            path: path.to_string(),
            job_id: job_id.to_string(),
            reason: format!("workflow name '{wf}' contains dynamic expression '${{{{'"),
        });
    }
    let explicit_job_name = if let Some(job_map) = job_val.as_map() {
        if let Some(strategy) = map_get(job_map, "strategy").and_then(YamlValue::as_map)
            && map_get(strategy, "matrix").is_some()
        {
            return Err(CiWorkflowEditError::DynamicJobCheckName {
                path: path.to_string(),
                job_id: job_id.to_string(),
                reason: "job declares strategy.matrix which generates dynamic check context names"
                    .into(),
            });
        }
        if let Some(name) = map_get(job_map, "name").and_then(YamlValue::as_scalar_string) {
            let trimmed_name = name.trim();
            if trimmed_name.contains("${{") {
                return Err(CiWorkflowEditError::DynamicJobCheckName {
                    path: path.to_string(),
                    job_id: job_id.to_string(),
                    reason: format!(
                        "job name '{trimmed_name}' contains dynamic expression '${{{{'",
                    ),
                });
            }
            if !trimmed_name.is_empty() {
                Some(trimmed_name.to_string())
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let primary_check_name = match explicit_job_name {
        Some(name) => name,
        None => job_id.trim().to_string(),
    };
    if !primary_check_name.is_empty() {
        out.insert(primary_check_name.clone());
        if let Some(wf) = wf_prefix {
            out.insert(format!("{wf} / {primary_check_name}"));
        }
    }
    Ok(())
}

fn extract_job_needs(job_val: &YamlValue) -> Vec<String> {
    let Some(job_map) = job_val.as_map() else {
        return Vec::new();
    };
    let Some(needs) = map_get(job_map, "needs") else {
        return Vec::new();
    };
    match needs {
        YamlValue::Str(s) => vec![s.clone()],
        YamlValue::Seq(items) => items
            .iter()
            .filter_map(YamlValue::as_scalar_string)
            .collect(),
        _ => Vec::new(),
    }
}

// ============================================================================
// Block-Scalar-Aware Line-Span Scanner & Source-Preserving Transformers
// ============================================================================

#[derive(Debug, Clone)]
struct SourceLine<'a> {
    /// Line text WITHOUT trailing `\n` or `\r\n`.
    text: &'a str,
    /// Original line ending (`"\n"`, `"\r\n"`, or `""` for final line without trailing newline).
    ending: &'a str,
}

fn split_preserving_endings(input: &str) -> Vec<SourceLine<'_>> {
    if input.is_empty() {
        return Vec::new();
    }
    let mut lines = Vec::new();
    let bytes = input.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            if i > start && bytes[i - 1] == b'\r' {
                lines.push(SourceLine {
                    text: &input[start..i - 1],
                    ending: &input[i - 1..=i],
                });
            } else {
                lines.push(SourceLine {
                    text: &input[start..i],
                    ending: &input[i..=i],
                });
            }
            start = i + 1;
        }
        i += 1;
    }
    if start < bytes.len() {
        lines.push(SourceLine {
            text: &input[start..],
            ending: "",
        });
    }
    lines
}

fn join_source_lines(lines: &[SourceLine<'_>], removed: &[bool]) -> String {
    let mut out = String::new();
    for (idx, line) in lines.iter().enumerate() {
        if !removed[idx] {
            out.push_str(line.text);
            out.push_str(line.ending);
        }
    }
    out
}

fn line_indent(raw: &str) -> usize {
    raw.bytes().take_while(|&b| b == b' ').count()
}

fn is_blank_or_comment(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed.is_empty() || trimmed.starts_with('#')
}

/// Compute a boolean mask marking every line that lies INSIDE a YAML block scalar body
/// (`|` / `>` / `|-` / `|+` / etc.) so script contents are NEVER mistaken for YAML keys!
fn compute_block_scalar_body_mask(path: &str, lines: &[SourceLine<'_>]) -> Result<Vec<bool>, CiWorkflowEditError> {
    let mut in_scalar = vec![false; lines.len()];
    let mut i = 0usize;
    while i < lines.len() {
        let raw = lines[i].text;
        if is_blank_or_comment(raw) {
            i += 1;
            continue;
        }
        let indent = line_indent(raw);
        let content = &raw[indent..];
        let trimmed = strip_inline_comment(content, path, i + 1).map_err(|source| {
            CiWorkflowEditError::YamlSafetyError {
                path: path.to_string(),
                source,
            }
        })?;
        // Check if this line ends with a block scalar header (after `key:` or `- `).
        let starts_block_scalar = if let Some(rest) = trimmed.strip_prefix("- ") {
            let r = rest.trim();
            if is_block_scalar_header(r) {
                true
            } else if let Some(col) = find_mapping_colon(r, path, i + 1).map_err(|source| {
                CiWorkflowEditError::YamlSafetyError {
                    path: path.to_string(),
                    source,
                }
            })? {
                is_block_scalar_header(r[col + 1..].trim())
            } else {
                false
            }
        } else if let Some(col) = find_mapping_colon(trimmed, path, i + 1).map_err(|source| {
            CiWorkflowEditError::YamlSafetyError {
                path: path.to_string(),
                source,
            }
        })? {
            is_block_scalar_header(trimmed[col + 1..].trim())
        } else {
            false
        };

        if starts_block_scalar {
            let parent_indent = indent;
            let mut j = i + 1;
            let mut body_indent: Option<usize> = None;
            while j < lines.len() {
                let next_raw = lines[j].text;
                if next_raw.trim().is_empty() {
                    in_scalar[j] = true;
                    j += 1;
                    continue;
                }
                let next_indent = line_indent(next_raw);
                match body_indent {
                    None => {
                        if next_indent > parent_indent {
                            body_indent = Some(next_indent);
                            in_scalar[j] = true;
                            j += 1;
                        } else {
                            break;
                        }
                    }
                    Some(bi) => {
                        if next_indent >= bi {
                            in_scalar[j] = true;
                            j += 1;
                        } else {
                            break;
                        }
                    }
                }
            }
            i = j;
        } else {
            i += 1;
        }
    }
    Ok(in_scalar)
}

#[derive(Debug, Clone)]
struct BlockMapEntrySpan {
    key: String,
    key_line: usize,
    /// Last line index (inclusive) containing actual content belonging to this entry
    /// (excluding trailing blank lines or comments preceding the next entry).
    last_content_line: usize,
    /// End line index (exclusive) extending to just before the next sibling key (or section end),
    /// stopping BEFORE any comment block immediately preceding the next sibling entry so surviving
    /// entry comments are NEVER deleted.
    removal_end_line: usize,
}

/// Locate a direct key in a block mapping starting after `parent_line` (or from top-level if
/// `parent_line` is `None`), returning `(section_key_line, value_after_colon_trimmed)`.
fn find_block_map_entries(
    path: &str,
    lines: &[SourceLine<'_>],
    scalar_mask: &[bool],
    section_name: &str,
    section_line: usize,
    section_indent: usize,
    section_end_limit: usize,
) -> Result<Vec<BlockMapEntrySpan>, CiWorkflowEditError> {
    // Reject flow-style or inline scalar values on the section header line itself.
    let header_raw = lines[section_line].text;
    let header_content = &header_raw[section_indent..];
    let header_no_comment = strip_inline_comment(header_content, path, section_line + 1)
        .map_err(|source| CiWorkflowEditError::YamlSafetyError {
            path: path.to_string(),
            source,
        })?;
    let col = find_mapping_colon(header_no_comment, path, section_line + 1)
        .map_err(|source| CiWorkflowEditError::YamlSafetyError {
            path: path.to_string(),
            source,
        })?
        .ok_or_else(|| CiWorkflowEditError::UnsupportedFlowStyleSection {
            path: path.to_string(),
            section: section_name.to_string(),
        })?;
    let inline_val = header_no_comment[col + 1..].trim();
    if !inline_val.is_empty() {
        return Err(CiWorkflowEditError::UnsupportedFlowStyleSection {
            path: path.to_string(),
            section: section_name.to_string(),
        });
    }

    // Determine child indentation from first non-blank, non-comment line after `section_line`.
    let mut child_indent: Option<usize> = None;
    let mut first_child_line = section_line + 1;
    while first_child_line < section_end_limit {
        if !scalar_mask[first_child_line] && !is_blank_or_comment(lines[first_child_line].text) {
            let ind = line_indent(lines[first_child_line].text);
            if ind <= section_indent {
                break;
            }
            let content = lines[first_child_line].text[ind..].trim_start();
            if content.starts_with('{') || content.starts_with('[') || content.starts_with("- ") || content == "-" {
                return Err(CiWorkflowEditError::UnsupportedFlowStyleSection {
                    path: path.to_string(),
                    section: section_name.to_string(),
                });
            }
            child_indent = Some(ind);
            break;
        }
        first_child_line += 1;
    }

    let Some(map_indent) = child_indent else {
        return Ok(Vec::new());
    };

    // Find all sibling keys at `map_indent` until indentation drops <= `section_indent`.
    let mut raw_entries: Vec<(String, usize)> = Vec::new();
    let mut section_actual_end = section_end_limit;
    for i in first_child_line..section_end_limit {
        if scalar_mask[i] || is_blank_or_comment(lines[i].text) {
            continue;
        }
        let ind = line_indent(lines[i].text);
        if ind <= section_indent {
            section_actual_end = i;
            break;
        }
        if ind == map_indent {
            let content = &lines[i].text[ind..];
            let no_comment = strip_inline_comment(content, path, i + 1).map_err(|source| {
                CiWorkflowEditError::YamlSafetyError {
                    path: path.to_string(),
                    source,
                }
            })?;
            let Some(cidx) = find_mapping_colon(no_comment, path, i + 1).map_err(|source| {
                CiWorkflowEditError::YamlSafetyError {
                    path: path.to_string(),
                    source,
                }
            })? else {
                return Err(CiWorkflowEditError::UnsupportedFlowStyleSection {
                    path: path.to_string(),
                    section: section_name.to_string(),
                });
            };
            let key = parse_mapping_key(no_comment[..cidx].trim(), path, i + 1).map_err(|source| {
                CiWorkflowEditError::YamlSafetyError {
                    path: path.to_string(),
                    source,
                }
            })?;
            raw_entries.push((key, i));
        }
    }

    let mut spans = Vec::with_capacity(raw_entries.len());
    for idx in 0..raw_entries.len() {
        let (ref key, key_line) = raw_entries[idx];
        let next_boundary = if idx + 1 < raw_entries.len() {
            raw_entries[idx + 1].1
        } else {
            section_actual_end
        };

        // Find last non-blank, non-comment content line strictly belonging to this entry.
        let mut last_content_line = key_line;
        for line_idx in (key_line + 1)..next_boundary {
            if scalar_mask[line_idx] {
                if !lines[line_idx].text.trim().is_empty() {
                    last_content_line = line_idx;
                }
                continue;
            }
            if !is_blank_or_comment(lines[line_idx].text) {
                last_content_line = line_idx;
            }
        }

        // Preserve any comment lines immediately preceding `next_boundary` (they belong to the
        // next sibling job/trigger or next top-level section!).
        let mut preserve_start = next_boundary;
        while preserve_start > last_content_line + 1 {
            let prev = preserve_start - 1;
            let trimmed = lines[prev].text.trim();
            if trimmed.starts_with('#') {
                preserve_start = prev;
            } else {
                break;
            }
        }
        // Also if comments precede the next sibling, keep a single blank line before them if one
        // exists right before the comment block AND we aren't removing the very first entry.
        // For removal_end_line: consume blank separator lines after `last_content_line` up to
        // `preserve_start`, EXCEPT if `idx + 1 == raw_entries.len()` and `section_actual_end < lines.len()`
        // keep a blank line separating this section from the next top-level section.
        let mut removal_end_line = preserve_start;
        if idx + 1 == raw_entries.len() && section_actual_end < lines.len() {
            // Keep trailing blank line before next top-level section.
            while removal_end_line > last_content_line + 1
                && lines[removal_end_line - 1].text.trim().is_empty()
            {
                removal_end_line -= 1;
            }
        }

        spans.push(BlockMapEntrySpan {
            key: key.clone(),
            key_line,
            last_content_line,
            removal_end_line,
        });
    }

    Ok(spans)
}

fn find_top_level_key_line(
    path: &str,
    lines: &[SourceLine<'_>],
    scalar_mask: &[bool],
    target_key: &str,
) -> Result<Option<(usize, usize)>, CiWorkflowEditError> {
    let mut top_indent: Option<usize> = None;
    for i in 0..lines.len() {
        if scalar_mask[i] || is_blank_or_comment(lines[i].text) {
            continue;
        }
        let trimmed = lines[i].text.trim();
        if trimmed == "---" || trimmed == "..." {
            continue;
        }
        let ind = line_indent(lines[i].text);
        let root_ind = *top_indent.get_or_insert(ind);
        if ind != root_ind {
            continue;
        }
        let content = &lines[i].text[ind..];
        let no_comment = strip_inline_comment(content, path, i + 1).map_err(|source| {
            CiWorkflowEditError::YamlSafetyError {
                path: path.to_string(),
                source,
            }
        })?;
        if let Some(cidx) = find_mapping_colon(no_comment, path, i + 1).map_err(|source| {
            CiWorkflowEditError::YamlSafetyError {
                path: path.to_string(),
                source,
            }
        })? {
            let key = parse_mapping_key(no_comment[..cidx].trim(), path, i + 1).map_err(|source| {
                CiWorkflowEditError::YamlSafetyError {
                    path: path.to_string(),
                    source,
                }
            })?;
            if key == target_key {
                return Ok(Some((i, root_ind)));
            }
        }
    }
    Ok(None)
}

fn remove_jobs_source_preserving(
    path: &str,
    text: &str,
    retired_jobs: &BTreeSet<String>,
) -> Result<String, CiWorkflowEditError> {
    let lines = split_preserving_endings(text);
    let scalar_mask = compute_block_scalar_body_mask(path, &lines)?;
    let Some((jobs_line, root_indent)) = find_top_level_key_line(path, &lines, &scalar_mask, "jobs")?
    else {
        return Err(CiWorkflowEditError::UnsupportedFlowStyleSection {
            path: path.to_string(),
            section: "jobs".into(),
        });
    };

    let entries = find_block_map_entries(
        path,
        &lines,
        &scalar_mask,
        "jobs",
        jobs_line,
        root_indent,
        lines.len(),
    )?;

    let mut removed = vec![false; lines.len()];
    let mut matched = 0usize;
    let total_entries = entries.len();

    for (idx, entry) in entries.iter().enumerate() {
        if retired_jobs.contains(&entry.key) {
            matched += 1;
            let end = entry.removal_end_line;
            for flag in &mut removed[entry.key_line..end] {
                *flag = true;
            }
            // If we removed the LAST job in `jobs:` and the previous job had trailing blank line(s)
            // directly before this removed job, trim redundant trailing blank lines at EOF so the
            // resulting file stays tidy without altering any surviving job lines.
            if idx + 1 == total_entries {
                let mut back = entry.key_line;
                while back > jobs_line + 1
                    && !removed[back - 1]
                    && lines[back - 1].text.trim().is_empty()
                {
                    // Only trim if there is another surviving line after? No: if end == lines.len()
                    // then these blank lines would trail at EOF.
                    if end == lines.len() {
                        removed[back - 1] = true;
                        back -= 1;
                    } else {
                        break;
                    }
                }
            }
        }
    }

    if matched != retired_jobs.len() {
        let missing = retired_jobs
            .iter()
            .find(|id| !entries.iter().any(|e| &e.key == *id))
            .cloned()
            .unwrap_or_default();
        return Err(CiWorkflowEditError::UnknownJob {
            path: path.to_string(),
            job_id: missing,
        });
    }

    Ok(join_source_lines(&lines, &removed))
}

fn remove_triggers_source_preserving(
    path: &str,
    text: &str,
    removed_triggers: &[TriggerSelector],
) -> Result<String, CiWorkflowEditError> {
    let mut current = text.to_string();
    for trigger in removed_triggers {
        current = remove_single_trigger_source_preserving(path, &current, trigger)?;
    }
    Ok(current)
}

fn remove_single_trigger_source_preserving(
    path: &str,
    text: &str,
    trigger: &TriggerSelector,
) -> Result<String, CiWorkflowEditError> {
    let lines = split_preserving_endings(text);
    let scalar_mask = compute_block_scalar_body_mask(path, &lines)?;
    let Some((on_line, root_indent)) = find_top_level_key_line(path, &lines, &scalar_mask, "on")?
    else {
        return Err(CiWorkflowEditError::UnsupportedFlowStyleSection {
            path: path.to_string(),
            section: "on".into(),
        });
    };

    let entries = find_block_map_entries(
        path,
        &lines,
        &scalar_mask,
        "on",
        on_line,
        root_indent,
        lines.len(),
    )?;

    if entries.is_empty() {
        return Err(CiWorkflowEditError::UnsupportedFlowStyleSection {
            path: path.to_string(),
            section: "on".into(),
        });
    }

    let target_event_key: &str = match trigger {
        TriggerSelector::PullRequest { .. } => "pull_request",
        TriggerSelector::Push { .. } => "push",
        TriggerSelector::WorkflowDispatch => "workflow_dispatch",
        TriggerSelector::Schedule { .. } => "schedule",
        TriggerSelector::Other { event } => event.as_str(),
    };

    let Some(entry_idx) = entries.iter().position(|e| e.key == target_event_key) else {
        return Err(CiWorkflowEditError::UnknownOrUnremovableTrigger {
            path: path.to_string(),
            trigger: Box::new(trigger.clone()),
        });
    };
    let entry = &entries[entry_idx];

    // Special case: `Push` narrowing when `push:` contains BOTH `branches` and `tags` (or multiple
    // branches) so we can narrow `push:` cleanly without deleting unrelated triggers like `tags: ["v*"]`.
    if let TriggerSelector::Push {
        branches,
        branches_ignore,
        tags,
        tags_ignore,
        paths,
        paths_ignore,
    } = trigger
    {
        let doc = parse_strict_yaml_document(path, text).map_err(|source| {
            CiWorkflowEditError::YamlSafetyError {
                path: path.to_string(),
                source,
            }
        })?;
        let push_val = doc
            .as_map()
            .and_then(|root| map_get(root, "on"))
            .and_then(YamlValue::as_map)
            .and_then(|on_map| map_get(on_map, "push"));

        if let Some(YamlValue::Map(push_map)) = push_val {
            let has_tags = map_get(push_map, "tags").is_some()
                || map_get(push_map, "tags-ignore").is_some();
            let has_branches = map_get(push_map, "branches").is_some();

            // Case A: Selector targets ONLY push branches (tags empty), and `push:` also has `tags:`.
            if !branches.is_empty()
                && tags.is_empty()
                && tags_ignore.is_empty()
                && branches_ignore.is_empty()
                && paths.is_empty()
                && paths_ignore.is_empty()
                && has_branches
            {
                let existing_branches = extract_string_list(map_get(push_map, "branches"));
                let remaining_branches: Vec<String> = existing_branches
                    .iter()
                    .filter(|b| !branches.contains(b.as_str()))
                    .cloned()
                    .collect();

                if remaining_branches.len() == existing_branches.len() {
                    return Err(CiWorkflowEditError::UnknownOrUnremovableTrigger {
                        path: path.to_string(),
                        trigger: Box::new(trigger.clone()),
                    });
                }

                if !remaining_branches.is_empty() {
                    // Remove only the specified branches from `push.branches`!
                    return narrow_push_branches_source_preserving(
                        path,
                        &lines,
                        &scalar_mask,
                        entry,
                        branches,
                    );
                } else if has_tags {
                    // All branches removed, but `tags:` still survives under `push:` — remove only `branches:`!
                    let push_indent = line_indent(lines[entry.key_line].text);
                    let push_subentries = find_block_map_entries(
                        path,
                        &lines,
                        &scalar_mask,
                        "on.push",
                        entry.key_line,
                        push_indent,
                        entry.last_content_line + 1,
                    )?;
                    let Some(branches_span) = push_subentries.iter().find(|e| e.key == "branches")
                    else {
                        return Err(CiWorkflowEditError::UnsupportedFlowStyleSection {
                            path: path.to_string(),
                            section: "on.push.branches".into(),
                        });
                    };
                    let mut removed = vec![false; lines.len()];
                    for flag in &mut removed[branches_span.key_line..branches_span.removal_end_line] {
                        *flag = true;
                    }
                    return Ok(join_source_lines(&lines, &removed));
                }
            }
        }
    }

    // Whole trigger entry removal under `on:` — MUST leave at least one surviving trigger!
    if entries.len() <= 1 {
        return Err(CiWorkflowEditError::RemoveTriggerEmptiesWorkflow {
            path: path.to_string(),
        });
    }

    let mut removed = vec![false; lines.len()];
    for flag in &mut removed[entry.key_line..entry.removal_end_line] {
        *flag = true;
    }
    Ok(join_source_lines(&lines, &removed))
}

fn extract_string_list(val: Option<&YamlValue>) -> Vec<String> {
    match val {
        Some(YamlValue::Seq(items)) => items
            .iter()
            .filter_map(YamlValue::as_scalar_string)
            .collect(),
        Some(other) => other.as_scalar_string().into_iter().collect(),
        None => Vec::new(),
    }
}

fn narrow_push_branches_source_preserving(
    path: &str,
    lines: &[SourceLine<'_>],
    scalar_mask: &[bool],
    push_entry: &BlockMapEntrySpan,
    branches_to_remove: &BTreeSet<String>,
) -> Result<String, CiWorkflowEditError> {
    let push_indent = line_indent(lines[push_entry.key_line].text);
    let push_subentries = find_block_map_entries(
        path,
        lines,
        scalar_mask,
        "on.push",
        push_entry.key_line,
        push_indent,
        push_entry.last_content_line + 1,
    )?;
    let Some(branches_span) = push_subentries.iter().find(|e| e.key == "branches") else {
        return Err(CiWorkflowEditError::UnsupportedFlowStyleSection {
            path: path.to_string(),
            section: "on.push.branches".into(),
        });
    };

    let header_raw = lines[branches_span.key_line].text;
    let header_indent = line_indent(header_raw);
    let header_no_comment = strip_inline_comment(&header_raw[header_indent..], path, branches_span.key_line + 1)
        .map_err(|source| CiWorkflowEditError::YamlSafetyError {
            path: path.to_string(),
            source,
        })?;
    let col = find_mapping_colon(header_no_comment, path, branches_span.key_line + 1)
        .map_err(|source| CiWorkflowEditError::YamlSafetyError {
            path: path.to_string(),
            source,
        })?
        .ok_or_else(|| CiWorkflowEditError::UnsupportedFlowStyleSection {
            path: path.to_string(),
            section: "on.push.branches".into(),
        })?;
    let inline_val = header_no_comment[col + 1..].trim();

    if inline_val.is_empty() {
        // Block sequence under `branches:` (`- main`)
        let mut removed = vec![false; lines.len()];
        let mut removed_count = 0usize;
        let mut total_items = 0usize;
        for idx in (branches_span.key_line + 1)..=branches_span.last_content_line {
            let trimmed = lines[idx].text.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some(after_dash) = trimmed.strip_prefix('-') {
                let item_raw = strip_inline_comment(after_dash.trim(), path, idx + 1)
                    .map_err(|source| CiWorkflowEditError::YamlSafetyError {
                        path: path.to_string(),
                        source,
                    })?;
                let unquoted = item_raw
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'');
                total_items += 1;
                if branches_to_remove.contains(unquoted) {
                    removed[idx] = true;
                    removed_count += 1;
                }
            }
        }
        if removed_count == 0 || removed_count >= total_items {
            return Err(CiWorkflowEditError::RemoveTriggerEmptiesWorkflow {
                path: path.to_string(),
            });
        }
        return Ok(join_source_lines(lines, &removed));
    }

    // Simple single-line flow list `[main, develop]`
    if inline_val.starts_with('[') && inline_val.ends_with(']') {
        let inner = &inline_val[1..inline_val.len() - 1];
        let mut kept: Vec<&str> = Vec::new();
        let mut removed_any = false;
        for part in inner.split(',') {
            let raw_part = part.trim();
            if raw_part.is_empty() {
                continue;
            }
            let unquoted = raw_part.trim_matches('"').trim_matches('\'');
            if branches_to_remove.contains(unquoted) {
                removed_any = true;
            } else {
                kept.push(raw_part);
            }
        }
        if !removed_any || kept.is_empty() {
            return Err(CiWorkflowEditError::RemoveTriggerEmptiesWorkflow {
                path: path.to_string(),
            });
        }
        let prefix_len = header_indent + col + 1;
        let updated_line = format!("{} [{}]", &header_raw[..prefix_len], kept.join(", "));
        let mut out = String::new();
        for (idx, line) in lines.iter().enumerate() {
            if idx == branches_span.key_line {
                out.push_str(&updated_line);
                out.push_str(line.ending);
            } else {
                out.push_str(line.text);
                out.push_str(line.ending);
            }
        }
        return Ok(out);
    }

    Err(CiWorkflowEditError::UnsupportedFlowStyleSection {
        path: path.to_string(),
        section: "on.push.branches".into(),
    })
}

// ============================================================================
// Independent Semantic Narrowing Proof (BEFORE vs AFTER)
// ============================================================================

fn verify_semantic_narrowing(
    path: &str,
    before_yaml: &YamlValue,
    before_triggers: &[TriggerSelector],
    after_text: &str,
    retired_jobs: &BTreeSet<String>,
    triggers_edited: bool,
) -> Result<(), CiWorkflowEditError> {
    let after_yaml = parse_strict_yaml_document(path, after_text).map_err(|source| {
        CiWorkflowEditError::SemanticNarrowingFailed {
            path: path.to_string(),
            reason: format!("transformed YAML failed strict re-parse: {source}"),
        }
    })?;
    let after_parsed = parse_ci_workflow_blob(path, after_text.as_bytes()).map_err(|source| {
        CiWorkflowEditError::SemanticNarrowingFailed {
            path: path.to_string(),
            reason: format!("transformed workflow failed parser validation: {source}"),
        }
    })?;

    let before_root = before_yaml.as_map().ok_or_else(|| {
        CiWorkflowEditError::SemanticNarrowingFailed {
            path: path.to_string(),
            reason: "before root is not a mapping".into(),
        }
    })?;
    let after_root = after_yaml.as_map().ok_or_else(|| {
        CiWorkflowEditError::SemanticNarrowingFailed {
            path: path.to_string(),
            reason: "after root is not a mapping".into(),
        }
    })?;

    // 1. Prove top-level key set is identical and every untouched top-level section
    //    (permissions, env, concurrency, defaults, name, etc.) is 100% semantically identical!
    let before_top_keys: BTreeSet<&str> = before_root.iter().map(|(k, _)| k.as_str()).collect();
    let after_top_keys: BTreeSet<&str> = after_root.iter().map(|(k, _)| k.as_str()).collect();
    if before_top_keys != after_top_keys {
        return Err(CiWorkflowEditError::SemanticNarrowingFailed {
            path: path.to_string(),
            reason: format!(
                "top-level keys changed unexpectedly: before={before_top_keys:?}, after={after_top_keys:?}"
            ),
        });
    }
    for (k, before_val) in before_root {
        let Some(after_val) = map_get(after_root, k) else {
            return Err(CiWorkflowEditError::SemanticNarrowingFailed {
                path: path.to_string(),
                reason: format!("top-level key '{k}' missing after transform"),
            });
        };
        if k == "jobs" && !retired_jobs.is_empty() {
            continue;
        }
        if k == "on" && triggers_edited {
            continue;
        }
        if before_val != after_val {
            return Err(CiWorkflowEditError::SemanticNarrowingFailed {
                path: path.to_string(),
                reason: format!("untouched top-level section '{k}' mutated semantically"),
            });
        }
    }

    // 2. Prove surviving jobs == before_jobs \ retired_jobs (non-empty) and EVERY surviving
    //    job's parsed YAML value is 100% identical (`before_job == after_job`).
    let before_jobs = map_get(before_root, "jobs")
        .and_then(YamlValue::as_map)
        .ok_or_else(|| CiWorkflowEditError::SemanticNarrowingFailed {
            path: path.to_string(),
            reason: "before document missing jobs map".into(),
        })?;
    let after_jobs = map_get(after_root, "jobs")
        .and_then(YamlValue::as_map)
        .ok_or_else(|| CiWorkflowEditError::SemanticNarrowingFailed {
            path: path.to_string(),
            reason: "after document missing jobs map".into(),
        })?;

    if after_jobs.is_empty() {
        return Err(CiWorkflowEditError::RetireJobEmptiesWorkflow {
            path: path.to_string(),
        });
    }

    let expected_surviving: BTreeSet<&str> = before_jobs
        .iter()
        .map(|(k, _)| k.as_str())
        .filter(|k| !retired_jobs.contains(*k))
        .collect();
    let actual_surviving: BTreeSet<&str> = after_jobs.iter().map(|(k, _)| k.as_str()).collect();
    if expected_surviving != actual_surviving {
        return Err(CiWorkflowEditError::SemanticNarrowingFailed {
            path: path.to_string(),
            reason: format!(
                "surviving job keys mismatch: expected {expected_surviving:?}, got {actual_surviving:?}"
            ),
        });
    }
    for (job_id, after_job_val) in after_jobs {
        let Some(before_job_val) = map_get(before_jobs, job_id) else {
            return Err(CiWorkflowEditError::SemanticNarrowingFailed {
                path: path.to_string(),
                reason: format!("unexpected added job '{job_id}'"),
            });
        };
        if before_job_val != after_job_val {
            return Err(CiWorkflowEditError::SemanticNarrowingFailed {
                path: path.to_string(),
                reason: format!(
                    "surviving job '{job_id}' changed semantically (must be 100% identical)"
                ),
            });
        }
    }

    // 3. Prove trigger narrowing if `RemoveTrigger` was applied.
    if triggers_edited {
        let after_triggers = &after_parsed.inventory.triggers;
        if after_triggers.is_empty() {
            return Err(CiWorkflowEditError::RemoveTriggerEmptiesWorkflow {
                path: path.to_string(),
            });
        }
        if after_triggers == before_triggers {
            return Err(CiWorkflowEditError::SemanticNarrowingFailed {
                path: path.to_string(),
                reason: "RemoveTrigger did not strictly narrow the workflow trigger set".into(),
            });
        }
        for after_trig in after_triggers {
            let covered_by_before = before_triggers
                .iter()
                .any(|before_trig| trigger_is_narrower_or_equal(after_trig, before_trig));
            if !covered_by_before {
                return Err(CiWorkflowEditError::SemanticNarrowingFailed {
                    path: path.to_string(),
                    reason: format!(
                        "transformed trigger {after_trig:?} is not a subset of original triggers"
                    ),
                });
            }
        }
    }

    Ok(())
}

fn trigger_is_narrower_or_equal(after: &TriggerSelector, before: &TriggerSelector) -> bool {
    if after == before {
        return true;
    }
    match (after, before) {
        (
            TriggerSelector::Push {
                branches: ab,
                branches_ignore: abi,
                tags: at,
                tags_ignore: ati,
                paths: ap,
                paths_ignore: api,
            },
            TriggerSelector::Push {
                branches: bb,
                branches_ignore: bbi,
                tags: bt,
                tags_ignore: bti,
                paths: bp,
                paths_ignore: bpi,
            },
        ) => {
            abi == bbi
                && ati == bti
                && ap == bp
                && api == bpi
                && (ab.is_subset(bb) || bb.is_empty())
                && (at.is_subset(bt) || bt.is_empty())
        }
        _ => false,
    }
}

// ============================================================================
// Deterministic Standard Unified Diff Renderer (`git apply`-compatible)
// ============================================================================

/// Render a deterministic `git diff`-compatible unified diff for one workflow file,
/// preserving CRLF (`\r\n`) endings and emitting `\ No newline at end of file` markers so
/// `git apply` succeeds faithfully on both CRLF and no-trailing-newline files.
pub fn render_unified_diff(path: &str, before: &str, after: Option<&str>) -> String {
    let old_lines = split_preserving_endings(before);
    match after {
        None => {
            let mut out = String::new();
            out.push_str(&format!("diff --git a/{path} b/{path}\n"));
            out.push_str("deleted file mode 100644\n");
            out.push_str(&format!("--- a/{path}\n"));
            out.push_str("+++ /dev/null\n");
            if !old_lines.is_empty() {
                out.push_str(&format!("@@ -1,{} +0,0 @@\n", old_lines.len()));
                for line in &old_lines {
                    out.push('-');
                    out.push_str(line.text);
                    if line.ending.is_empty() {
                        out.push('\n');
                        out.push_str("\\ No newline at end of file\n");
                    } else {
                        out.push_str(line.ending);
                    }
                }
            }
            out
        }
        Some(after_text) => {
            if before == after_text {
                return String::new();
            }
            let new_lines = split_preserving_endings(after_text);
            let old_raw: Vec<String> = old_lines
                .iter()
                .map(|l| format!("{}{}", l.text, l.ending))
                .collect();
            let new_raw: Vec<String> = new_lines
                .iter()
                .map(|l| format!("{}{}", l.text, l.ending))
                .collect();
            let old_refs: Vec<&str> = old_raw.iter().map(String::as_str).collect();
            let new_refs: Vec<&str> = new_raw.iter().map(String::as_str).collect();
            let ops = compute_line_diff_ops(&old_refs, &new_refs);
            let hunks = build_unified_hunks(&ops, 3);
            let mut out = String::new();
            out.push_str(&format!("diff --git a/{path} b/{path}\n"));
            out.push_str(&format!("--- a/{path}\n"));
            out.push_str(&format!("+++ b/{path}\n"));
            for hunk in hunks {
                out.push_str(&hunk);
            }
            out
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffOp<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

fn compute_line_diff_ops<'a>(old: &[&'a str], new: &[&'a str]) -> Vec<DiffOp<'a>> {
    // Strip common prefix and suffix to keep LCS table small and fast.
    let mut prefix = 0usize;
    while prefix < old.len() && prefix < new.len() && old[prefix] == new[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < (old.len() - prefix)
        && suffix < (new.len() - prefix)
        && old[old.len() - 1 - suffix] == new[new.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let old_mid = &old[prefix..old.len() - suffix];
    let new_mid = &new[prefix..new.len() - suffix];

    let mut ops = Vec::with_capacity(old.len() + new.len());
    for line in &old[..prefix] {
        ops.push(DiffOp::Equal(line));
    }

    // Standard LCS DP over the middle slice.
    let m = old_mid.len();
    let n = new_mid.len();
    let mut dp = vec![vec![0usize; n + 1]; m + 1];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            if old_mid[i] == new_mid[j] {
                dp[i][j] = dp[i + 1][j + 1] + 1;
            } else {
                dp[i][j] = dp[i + 1][j].max(dp[i][j + 1]);
            }
        }
    }
    let mut i = 0usize;
    let mut j = 0usize;
    while i < m && j < n {
        if old_mid[i] == new_mid[j] {
            ops.push(DiffOp::Equal(old_mid[i]));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            ops.push(DiffOp::Delete(old_mid[i]));
            i += 1;
        } else {
            ops.push(DiffOp::Insert(new_mid[j]));
            j += 1;
        }
    }
    while i < m {
        ops.push(DiffOp::Delete(old_mid[i]));
        i += 1;
    }
    while j < n {
        ops.push(DiffOp::Insert(new_mid[j]));
        j += 1;
    }

    for line in &old[old.len() - suffix..] {
        ops.push(DiffOp::Equal(line));
    }
    ops
}

fn build_unified_hunks(ops: &[DiffOp<'_>], context: usize) -> Vec<String> {
    let mut change_indices = Vec::new();
    for (idx, op) in ops.iter().enumerate() {
        if !matches!(op, DiffOp::Equal(_)) {
            change_indices.push(idx);
        }
    }
    if change_indices.is_empty() {
        return Vec::new();
    }

    // Merge overlapping context windows.
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for idx in change_indices {
        let start = idx.saturating_sub(context);
        let end = (idx + context + 1).min(ops.len());
        if let Some(last) = ranges.last_mut()
            && start <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            ranges.push((start, end));
        }
    }

    // Track 1-based line coordinates before each op index.
    let mut old_pos = Vec::with_capacity(ops.len() + 1);
    let mut new_pos = Vec::with_capacity(ops.len() + 1);
    let mut o = 1usize;
    let mut n = 1usize;
    for op in ops {
        old_pos.push(o);
        new_pos.push(n);
        match op {
            DiffOp::Equal(_) => {
                o += 1;
                n += 1;
            }
            DiffOp::Delete(_) => o += 1,
            DiffOp::Insert(_) => n += 1,
        }
    }
    old_pos.push(o);
    new_pos.push(n);

    let mut out = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        let old_start = old_pos[start];
        let new_start = new_pos[start];
        let mut old_count = 0usize;
        let mut new_count = 0usize;
        let mut body = String::new();
        for op in &ops[start..end] {
            let (prefix, line_with_ending) = match op {
                DiffOp::Equal(l) => {
                    old_count += 1;
                    new_count += 1;
                    (' ', *l)
                }
                DiffOp::Delete(l) => {
                    old_count += 1;
                    ('-', *l)
                }
                DiffOp::Insert(l) => {
                    new_count += 1;
                    ('+', *l)
                }
            };
            body.push(prefix);
            body.push_str(line_with_ending);
            if !line_with_ending.ends_with('\n') {
                body.push('\n');
                body.push_str("\\ No newline at end of file\n");
            }
        }
        let header = format!("@@ -{old_start},{old_count} +{new_start},{new_count} @@\n");
        out.push(format!("{header}{body}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tsf_policy::ci_migration::{
        ArchitectureExecutionMode, ArchitectureParity, CiCoverageEntry,
        DryRunGroupExecutionEvidence, PullRequestActivityScope, WorkflowDispatchDisposition,
        WorkflowInventoryEntry, compute_plan_coverage_matrix_sha256,
    };
    use tsf_policy::execution_plan::{PlatformId, RunnerIsolationProfile};
    use tsf_policy::identity::{GitHostId, RepositoryRef, VerificationTarget};

    const SHELFARR_CI_YML: &str = r#"name: CI

# Preserve top-level comment on triggers
on:
  push:
    branches: [main]
  pull_request:
  workflow_dispatch:

concurrency:
  group: ci-${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true

permissions:
  contents: read

jobs:
  rust-and-openapi:
    name: Rust Tests & OpenAPI Drift
    runs-on: ubuntu-latest
    env:
      CARGO_PROFILE_DEV_DEBUG: line-tables-only
      CARGO_PROFILE_TEST_DEBUG: line-tables-only
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Build SPA assets for embedding and typecheck
        working-directory: web
        run: |
          npm ci
          npm run typecheck
          npm run build

      - name: Check OpenAPI-to-TypeScript client drift
        run: ./scripts/check-openapi-drift.sh

  playwright-e2e:
    name: Playwright E2E
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Run Playwright E2E suite (local mocks only)
        working-directory: web
        run: npm run test:e2e

      - name: Upload Playwright failure artifacts
        if: failure()
        uses: actions/upload-artifact@v4
        with:
          name: playwright-failure-artifacts
          path: |
            web/test-results/
            web/playwright-report/
          if-no-files-found: ignore

  # Keep container verification until TartLinuxRunner parity is complete
  container:
    name: Container Build & Verification
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Build container image
        uses: docker/build-push-action@v6
        with:
          context: .
          load: true
          tags: shelfarr:ci

      - name: Run automated container verification
        run: ./scripts/verify-container.sh shelfarr:ci
"#;

    const SHELFARR_RELEASE_YML: &str = r#"name: Release

on:
  push:
    branches: [main]
    tags: ["v*"]
  workflow_dispatch:

permissions:
  contents: read
  packages: write

jobs:
  publish:
    name: Build & Push Private GHCR Image
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

  deploy:
    name: Dispatch nas-management media-stack deploy
    needs: publish
    runs-on: ubuntu-latest
    steps:
      - name: Dispatch deploy.yml
        run: echo "deploy"
"#;

    fn make_shelfarr_verified_plan_and_receipt(
        ci_bytes: &[u8],
        release_bytes: &[u8],
        container_migrated: bool,
    ) -> (CiMigrationPlan, OnboardingDryRunCheckReceiptV2) {
        let ci_sha = sha256_hex(ci_bytes);
        let rel_sha = sha256_hex(release_bytes);
        let pr_trig = TriggerSelector::PullRequest {
            branches: BTreeSet::new(),
            branches_ignore: BTreeSet::new(),
            paths: BTreeSet::new(),
            paths_ignore: BTreeSet::new(),
            types: BTreeSet::new(),
            activity_scope: PullRequestActivityScope::HeadUpdatesOnly,
        };
        let push_main = TriggerSelector::Push {
            branches: BTreeSet::from(["main".to_string()]),
            branches_ignore: BTreeSet::new(),
            tags: BTreeSet::new(),
            tags_ignore: BTreeSet::new(),
            paths: BTreeSet::new(),
            paths_ignore: BTreeSet::new(),
        };

        let inventory = vec![
            WorkflowInventoryEntry {
                path: ".github/workflows/ci.yml".into(),
                blob_sha256: ci_sha,
                workflow_name: Some("CI".into()),
                upstream_workflow_dependencies: Vec::new(),
                triggers: vec![
                    push_main.clone(),
                    pr_trig.clone(),
                    TriggerSelector::WorkflowDispatch,
                ],
                jobs: vec![
                    "rust-and-openapi".into(),
                    "playwright-e2e".into(),
                    "container".into(),
                ],
                needs_edges: BTreeMap::new(),
                runs_on_arch: BTreeMap::from([
                    ("rust-and-openapi".into(), "x86_64".into()),
                    ("playwright-e2e".into(), "x86_64".into()),
                    ("container".into(), "x86_64".into()),
                ]),
                checkout_target: BTreeMap::from([
                    ("rust-and-openapi".into(), VerificationTarget::PullRequestHead),
                    ("playwright-e2e".into(), VerificationTarget::PullRequestHead),
                    ("container".into(), VerificationTarget::PullRequestHead),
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
                blob_sha256: rel_sha,
                workflow_name: Some("Release".into()),
                upstream_workflow_dependencies: Vec::new(),
                triggers: vec![
                    TriggerSelector::Push {
                        branches: BTreeSet::from(["main".into()]),
                        branches_ignore: BTreeSet::new(),
                        tags: BTreeSet::from(["v*".into()]),
                        tags_ignore: BTreeSet::new(),
                        paths: BTreeSet::new(),
                        paths_ignore: BTreeSet::new(),
                    },
                    TriggerSelector::WorkflowDispatch,
                ],
                jobs: vec!["publish".into(), "deploy".into()],
                needs_edges: BTreeMap::from([("deploy".into(), BTreeSet::from(["publish".into()]))]),
                runs_on_arch: BTreeMap::new(),
                checkout_target: BTreeMap::new(),
                artifact_steps: BTreeMap::new(),
                permissions: BTreeSet::from(["contents:read".into(), "packages:write".into()]),
                secrets_referenced: BTreeSet::new(),
                is_release_workflow: true,
                opaque_jobs: BTreeSet::new(),
            },
        ];

        let arch = ArchitectureParity {
            source_arch: "x86_64".into(),
            target_arch: "arm64".into(),
            execution_mode: ArchitectureExecutionMode::Native,
            operator_acknowledged: true,
        };
        let covered_trigs = BTreeSet::from([pr_trig, push_main]);
        let web_plat = PlatformId::new("studio-linux-web").unwrap();
        let vm_plat = PlatformId::new("studio-linux-container-vm").unwrap();

        let coverage_entries = vec![
            CiCoverageEntry {
                workflow_path: ".github/workflows/ci.yml".into(),
                job_id: "rust-and-openapi".into(),
                disposition: CiDisposition::Migrated,
                target_check_group: Some("rust-and-web".into()),
                target_platform_id: Some(web_plat.clone()),
                target_image_revision: Some("sha256:web".into()),
                architecture_parity: arch.clone(),
                verification_target: VerificationTarget::PullRequestHead,
                verification_target_operator_acknowledged: true,
                covered_triggers: covered_trigs.clone(),
                trigger_parity_notes: vec!["PR and push:main Brakes verified".into()],
                covered_artifacts: BTreeSet::new(),
                artifact_parity_notes: Vec::new(),
                blocking_reason: None,
            },
            CiCoverageEntry {
                workflow_path: ".github/workflows/ci.yml".into(),
                job_id: "playwright-e2e".into(),
                disposition: CiDisposition::Migrated,
                target_check_group: Some("playwright-e2e".into()),
                target_platform_id: Some(web_plat.clone()),
                target_image_revision: Some("sha256:web".into()),
                architecture_parity: arch.clone(),
                verification_target: VerificationTarget::PullRequestHead,
                verification_target_operator_acknowledged: true,
                covered_triggers: covered_trigs.clone(),
                trigger_parity_notes: vec!["PR and push:main Brakes verified".into()],
                covered_artifacts: BTreeSet::from(["web/playwright-report/**".into()]),
                artifact_parity_notes: vec!["Playwright artifacts captured on failure".into()],
                blocking_reason: None,
            },
            CiCoverageEntry {
                workflow_path: ".github/workflows/ci.yml".into(),
                job_id: "container".into(),
                disposition: if container_migrated {
                    CiDisposition::Migrated
                } else {
                    CiDisposition::Blocked
                },
                target_check_group: if container_migrated {
                    Some("container-verify".into())
                } else {
                    None
                },
                target_platform_id: if container_migrated {
                    Some(vm_plat.clone())
                } else {
                    None
                },
                target_image_revision: if container_migrated {
                    Some("sha256:vm".into())
                } else {
                    None
                },
                architecture_parity: arch.clone(),
                verification_target: VerificationTarget::PullRequestHead,
                verification_target_operator_acknowledged: true,
                covered_triggers: if container_migrated {
                    covered_trigs
                } else {
                    BTreeSet::new()
                },
                trigger_parity_notes: if container_migrated {
                    vec!["PR and push:main Brakes verified".into()]
                } else {
                    Vec::new()
                },
                covered_artifacts: BTreeSet::new(),
                artifact_parity_notes: Vec::new(),
                blocking_reason: if container_migrated {
                    None
                } else {
                    Some("awaiting TartLinuxRunner".into())
                },
            },
            CiCoverageEntry {
                workflow_path: ".github/workflows/release.yml".into(),
                job_id: "publish".into(),
                disposition: CiDisposition::Retained,
                target_check_group: None,
                target_platform_id: None,
                target_image_revision: None,
                architecture_parity: arch.clone(),
                verification_target: VerificationTarget::BaseBranch,
                verification_target_operator_acknowledged: true,
                covered_triggers: BTreeSet::new(),
                trigger_parity_notes: Vec::new(),
                covered_artifacts: BTreeSet::new(),
                artifact_parity_notes: Vec::new(),
                blocking_reason: None,
            },
            CiCoverageEntry {
                workflow_path: ".github/workflows/release.yml".into(),
                job_id: "deploy".into(),
                disposition: CiDisposition::Retained,
                target_check_group: None,
                target_platform_id: None,
                target_image_revision: None,
                architecture_parity: arch,
                verification_target: VerificationTarget::BaseBranch,
                verification_target_operator_acknowledged: true,
                covered_triggers: BTreeSet::new(),
                trigger_parity_notes: Vec::new(),
                covered_artifacts: BTreeSet::new(),
                artifact_parity_notes: Vec::new(),
                blocking_reason: None,
            },
        ];

        let coverage_matrix_sha256 =
            compute_plan_coverage_matrix_sha256(&inventory, &coverage_entries).unwrap();
        let plan = CiMigrationPlan {
            inventory,
            coverage_entries,
            proposed_edits: Vec::new(),
            advisories: Vec::new(),
            coverage_matrix_sha256: coverage_matrix_sha256.clone(),
        };

        let mut group_executions = BTreeMap::from([
            (
                "rust-and-web".into(),
                DryRunGroupExecutionEvidence {
                    group_name: "rust-and-web".into(),
                    platform_id: web_plat.clone(),
                    platform_revision: "rev-web".into(),
                    image_revision: "sha256:web".into(),
                    runner_isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                    legacy_pool: None,
                },
            ),
            (
                "playwright-e2e".into(),
                DryRunGroupExecutionEvidence {
                    group_name: "playwright-e2e".into(),
                    platform_id: web_plat,
                    platform_revision: "rev-web".into(),
                    image_revision: "sha256:web".into(),
                    runner_isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                    legacy_pool: None,
                },
            ),
        ]);
        if container_migrated {
            group_executions.insert(
                "container-verify".into(),
                DryRunGroupExecutionEvidence {
                    group_name: "container-verify".into(),
                    platform_id: vm_plat,
                    platform_revision: "rev-vm".into(),
                    image_revision: "sha256:vm".into(),
                    runner_isolation: RunnerIsolationProfile::DisposableVmSoftnet,
                    legacy_pool: None,
                },
            );
        }

        let receipt = OnboardingDryRunCheckReceiptV2 {
            repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                .unwrap(),
            attempt_generation: 1,
            base_sha: "1111111111111111111111111111111111111111".into(),
            tsf_toml_sha256: sha256_hex(b"tsf-toml"),
            extra_files_sha256: sha256_hex(b"extra"),
            dry_run_checks_sha256: sha256_hex(b"checks"),
            verified_at_ms: 1_766_000_000_000,
            preflight_passed: true,
            checks_passed: true,
            passed_checks: vec!["rust-checks".into(), "e2e".into()],
            platform_revisions: BTreeMap::new(),
            image_revisions: BTreeMap::new(),
            group_executions,
            coverage_matrix_sha256,
        };
        (plan, receipt)
    }

    #[test]
    fn shelfarr_partial_retirement_preserves_container_job_comments_and_formatting_byte_for_byte() {
        let ci_bytes = SHELFARR_CI_YML.as_bytes().to_vec();
        let rel_bytes = SHELFARR_RELEASE_YML.as_bytes().to_vec();
        let ci_sha = sha256_hex(&ci_bytes);
        let (plan, receipt) = make_shelfarr_verified_plan_and_receipt(&ci_bytes, &rel_bytes, false);

        let blobs = BTreeMap::from([
            (".github/workflows/ci.yml".to_string(), ci_bytes),
            (".github/workflows/release.yml".to_string(), rel_bytes),
        ]);
        let edits = vec![
            CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: ci_sha.clone(),
                job_id: "rust-and-openapi".into(),
                workflow_dispatch_disposition: Some(
                    WorkflowDispatchDisposition::ExplicitlyRetiredByOperator,
                ),
            },
            CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: ci_sha,
                job_id: "playwright-e2e".into(),
                workflow_dispatch_disposition: Some(
                    WorkflowDispatchDisposition::ExplicitlyRetiredByOperator,
                ),
            },
        ];

        let outcome = apply_verified_ci_migration_edits(&plan, &receipt, &blobs, &edits)
            .expect("partial shelfarr retirement must succeed");
        let file = outcome.files.get(".github/workflows/ci.yml").unwrap();
        let updated = file.updated_content.as_deref().unwrap();

        assert!(!updated.contains("rust-and-openapi:"));
        assert!(!updated.contains("playwright-e2e:"));
        assert!(updated.contains("# Preserve top-level comment on triggers"));
        assert!(updated.contains("# Keep container verification until TartLinuxRunner parity is complete"));
        assert!(updated.contains("  container:\n    name: Container Build & Verification"));
        assert!(updated.contains("run: ./scripts/verify-container.sh shelfarr:ci"));

        // Verify exact statically-proven check names are collected (when explicit `name:` is set,
        // emit `<job.name>` and `<workflow.name> / <job.name>`, NOT bare `<job_id>`!).
        assert!(outcome.retired_job_display_names.contains("Rust Tests & OpenAPI Drift"));
        assert!(outcome.retired_job_display_names.contains("CI / Rust Tests & OpenAPI Drift"));
        assert!(outcome.retired_job_display_names.contains("Playwright E2E"));
        assert!(outcome.retired_job_display_names.contains("CI / Playwright E2E"));
        assert!(!outcome.retired_job_display_names.contains("rust-and-openapi"));
        assert!(!outcome.retired_job_display_names.contains("playwright-e2e"));
        assert!(!outcome.retired_job_display_names.contains("container"));
        assert!(!outcome.retired_job_display_names.contains("Container Build & Verification"));
        assert!(file.unified_diff.contains("diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml"));
    }

    #[test]
    fn shelfarr_retire_workflow_deletes_ci_yml_cleanly_with_zero_added_lines() {
        let ci_bytes = SHELFARR_CI_YML.as_bytes().to_vec();
        let rel_bytes = SHELFARR_RELEASE_YML.as_bytes().to_vec();
        let ci_sha = sha256_hex(&ci_bytes);
        let (plan, receipt) = make_shelfarr_verified_plan_and_receipt(&ci_bytes, &rel_bytes, true);

        let blobs = BTreeMap::from([
            (".github/workflows/ci.yml".to_string(), ci_bytes),
            (".github/workflows/release.yml".to_string(), rel_bytes),
        ]);
        let edits = vec![CiWorkflowEdit::RetireWorkflow {
            path: ".github/workflows/ci.yml".into(),
            expected_blob_sha256: ci_sha,
            workflow_dispatch_disposition: Some(
                WorkflowDispatchDisposition::ExplicitlyRetiredByOperator,
            ),
        }];

        let outcome = apply_verified_ci_migration_edits(&plan, &receipt, &blobs, &edits)
            .expect("full shelfarr ci.yml RetireWorkflow must succeed");
        let file = outcome.files.get(".github/workflows/ci.yml").unwrap();
        assert!(file.workflow_retired);
        assert!(file.updated_content.is_none());
        assert!(file.unified_diff.contains("+++ /dev/null"));
        assert!(
            !file
                .unified_diff
                .lines()
                .any(|l| l.starts_with('+') && !l.starts_with("+++ "))
        );
        assert!(outcome.retired_job_display_names.contains("Container Build & Verification"));
    }

    #[test]
    fn rejects_retire_job_on_all_three_jobs_without_retire_workflow() {
        let ci_bytes = SHELFARR_CI_YML.as_bytes().to_vec();
        let ci_sha = sha256_hex(&ci_bytes);
        let blobs = BTreeMap::from([(".github/workflows/ci.yml".to_string(), ci_bytes)]);
        let edits = vec![
            CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: ci_sha.clone(),
                job_id: "rust-and-openapi".into(),
                workflow_dispatch_disposition: None,
            },
            CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: ci_sha.clone(),
                job_id: "playwright-e2e".into(),
                workflow_dispatch_disposition: None,
            },
            CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: ci_sha,
                job_id: "container".into(),
                workflow_dispatch_disposition: None,
            },
        ];

        let err = apply_ci_workflow_edits(&blobs, &edits)
            .expect_err("emptying all jobs via RetireJob MUST fail closed");
        assert!(matches!(err, CiWorkflowEditError::RetireJobEmptiesWorkflow { .. }));
        assert_eq!(err.code(), ERROR_CODE_RETIRE_JOB_EMPTIES_WORKFLOW);
    }

    #[test]
    fn rejects_needs_dependency_violation_on_release_yml_publish_job() {
        let rel_bytes = SHELFARR_RELEASE_YML.as_bytes().to_vec();
        let rel_sha = sha256_hex(&rel_bytes);
        let blobs = BTreeMap::from([(".github/workflows/release.yml".to_string(), rel_bytes)]);
        let edits = vec![CiWorkflowEdit::RetireJob {
            path: ".github/workflows/release.yml".into(),
            expected_blob_sha256: rel_sha,
            job_id: "publish".into(),
            workflow_dispatch_disposition: None,
        }];

        let err = apply_ci_workflow_edits(&blobs, &edits)
            .expect_err("retiring publish while deploy needs publish MUST fail closed");
        assert!(matches!(
            err,
            CiWorkflowEditError::SurvivingJobDependsOnRetiredJob {
                ref surviving_job,
                ref retired_job,
                ..
            } if surviving_job == "deploy" && retired_job == "publish"
        ));
    }

    #[test]
    fn rejects_release_yml_retirement_and_blocked_container_retirement() {
        let ci_bytes = SHELFARR_CI_YML.as_bytes().to_vec();
        let rel_bytes = SHELFARR_RELEASE_YML.as_bytes().to_vec();
        let ci_sha = sha256_hex(&ci_bytes);
        let rel_sha = sha256_hex(&rel_bytes);
        let (plan, receipt) = make_shelfarr_verified_plan_and_receipt(&ci_bytes, &rel_bytes, false);
        let blobs = BTreeMap::from([
            (".github/workflows/ci.yml".to_string(), ci_bytes),
            (".github/workflows/release.yml".to_string(), rel_bytes),
        ]);

        let rel_err = apply_verified_ci_migration_edits(
            &plan,
            &receipt,
            &blobs,
            &[CiWorkflowEdit::RetireWorkflow {
                path: ".github/workflows/release.yml".into(),
                expected_blob_sha256: rel_sha,
                workflow_dispatch_disposition: Some(
                    WorkflowDispatchDisposition::ExplicitlyRetiredByOperator,
                ),
            }],
        )
        .expect_err("release.yml retirement MUST fail closed");
        assert_eq!(rel_err.code(), "release_workflow_retirement_forbidden");

        let blocked_err = apply_verified_ci_migration_edits(
            &plan,
            &receipt,
            &blobs,
            &[CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: ci_sha,
                job_id: "container".into(),
                workflow_dispatch_disposition: None,
            }],
        )
        .expect_err("Blocked container job retirement MUST fail closed");
        assert_eq!(blocked_err.code(), "unproven_ci_migration_target");
    }

    #[test]
    fn remove_trigger_strictly_narrows_on_and_rejects_emptying_triggers() {
        let ci_bytes = SHELFARR_CI_YML.as_bytes().to_vec();
        let ci_sha = sha256_hex(&ci_bytes);
        let blobs = BTreeMap::from([(".github/workflows/ci.yml".to_string(), ci_bytes)]);

        let out = apply_ci_workflow_edits(
            &blobs,
            &[CiWorkflowEdit::RemoveTrigger {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: ci_sha.clone(),
                trigger: TriggerSelector::PullRequest {
                    branches: BTreeSet::new(),
                    branches_ignore: BTreeSet::new(),
                    paths: BTreeSet::new(),
                    paths_ignore: BTreeSet::new(),
                    types: BTreeSet::new(),
                    activity_scope: PullRequestActivityScope::HeadUpdatesOnly,
                },
            }],
        )
        .expect("removing pull_request while push and workflow_dispatch survive must succeed");
        let updated = out.files[".github/workflows/ci.yml"]
            .updated_content
            .as_deref()
            .unwrap();
        assert!(!updated.contains("pull_request:"));
        assert!(updated.contains("branches: [main]"));
        assert!(updated.contains("workflow_dispatch:"));

        // Removing ALL triggers must fail closed (never auto-convert to RetireWorkflow).
        let err = apply_ci_workflow_edits(
            &blobs,
            &[
                CiWorkflowEdit::RemoveTrigger {
                    path: ".github/workflows/ci.yml".into(),
                    expected_blob_sha256: ci_sha.clone(),
                    trigger: TriggerSelector::PullRequest {
                        branches: BTreeSet::new(),
                        branches_ignore: BTreeSet::new(),
                        paths: BTreeSet::new(),
                        paths_ignore: BTreeSet::new(),
                        types: BTreeSet::new(),
                        activity_scope: PullRequestActivityScope::HeadUpdatesOnly,
                    },
                },
                CiWorkflowEdit::RemoveTrigger {
                    path: ".github/workflows/ci.yml".into(),
                    expected_blob_sha256: ci_sha.clone(),
                    trigger: TriggerSelector::Push {
                        branches: BTreeSet::from(["main".into()]),
                        branches_ignore: BTreeSet::new(),
                        tags: BTreeSet::new(),
                        tags_ignore: BTreeSet::new(),
                        paths: BTreeSet::new(),
                        paths_ignore: BTreeSet::new(),
                    },
                },
                CiWorkflowEdit::RemoveTrigger {
                    path: ".github/workflows/ci.yml".into(),
                    expected_blob_sha256: ci_sha,
                    trigger: TriggerSelector::WorkflowDispatch,
                },
            ],
        )
        .expect_err("emptying all triggers via RemoveTrigger MUST fail closed");
        assert!(matches!(
            err,
            CiWorkflowEditError::RemoveTriggerEmptiesWorkflow { .. }
        ));
    }

    #[test]
    fn rejects_duplicate_keys_anchors_aliases_flow_style_blob_drift_and_path_traversal() {
        // 1. Path traversal / nested subdir / non-workflow
        for bad in [
            "../.github/workflows/ci.yml",
            ".github/workflows/../ci.yml",
            ".github/workflows/nested/ci.yml",
            ".github/workflows/ci.txt",
            ".tsf.toml",
            ".github/workflows/.yml",
        ] {
            assert!(
                validate_ci_workflow_edit_path(bad).is_err(),
                "path '{bad}' must be rejected"
            );
        }

        // 2. Duplicate mapping keys
        let dup_yaml = b"name: CI\non:\n  push:\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo 1\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo 2\n";
        let dup_sha = sha256_hex(dup_yaml);
        let err = apply_ci_workflow_edits(
            &BTreeMap::from([(".github/workflows/ci.yml".into(), dup_yaml.to_vec())]),
            &[CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: dup_sha,
                job_id: "a".into(),
                workflow_dispatch_disposition: None,
            }],
        )
        .expect_err("duplicate keys must fail closed");
        assert!(matches!(err, CiWorkflowEditError::YamlSafetyError { .. }));

        // 3. YAML anchors / aliases
        let anchor_yaml = b"name: CI\non:\n  push:\njobs:\n  a: &base\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo 1\n  b:\n    <<: *base\n";
        let anchor_sha = sha256_hex(anchor_yaml);
        let err = apply_ci_workflow_edits(
            &BTreeMap::from([(".github/workflows/ci.yml".into(), anchor_yaml.to_vec())]),
            &[CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: anchor_sha,
                job_id: "b".into(),
                workflow_dispatch_disposition: None,
            }],
        )
        .expect_err("anchors/aliases must fail closed");
        assert!(matches!(err, CiWorkflowEditError::YamlSafetyError { .. }));

        // 4. Flow-style jobs mapping
        let flow_yaml = b"name: CI\non:\n  push:\njobs: { a: { runs-on: ubuntu-latest, steps: [{ run: echo 1 }] }, b: { runs-on: ubuntu-latest, steps: [{ run: echo 2 }] } }\n";
        let flow_sha = sha256_hex(flow_yaml);
        let err = apply_ci_workflow_edits(
            &BTreeMap::from([(".github/workflows/ci.yml".into(), flow_yaml.to_vec())]),
            &[CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: flow_sha,
                job_id: "a".into(),
                workflow_dispatch_disposition: None,
            }],
        )
        .expect_err("flow-style jobs mapping must fail closed");
        assert!(matches!(
            err,
            CiWorkflowEditError::UnsupportedFlowStyleSection { .. }
        ));

        // 5. Blob SHA mismatch
        let ci_bytes = SHELFARR_CI_YML.as_bytes().to_vec();
        let err = apply_ci_workflow_edits(
            &BTreeMap::from([(".github/workflows/ci.yml".into(), ci_bytes)]),
            &[CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: "0".repeat(64),
                job_id: "rust-and-openapi".into(),
                workflow_dispatch_disposition: None,
            }],
        )
        .expect_err("blob SHA mismatch must fail closed");
        assert!(matches!(err, CiWorkflowEditError::BlobShaMismatch { .. }));
    }

    #[test]
    fn remove_trigger_pull_request_collects_all_workflow_jobs_for_required_check_conflict_detection()
    {
        let ci_bytes = SHELFARR_CI_YML.as_bytes().to_vec();
        let ci_sha = sha256_hex(&ci_bytes);
        let blobs = BTreeMap::from([(".github/workflows/ci.yml".into(), ci_bytes)]);
        let out = apply_ci_workflow_edits(
            &blobs,
            &[CiWorkflowEdit::RemoveTrigger {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: ci_sha,
                trigger: TriggerSelector::PullRequest {
                    branches: BTreeSet::new(),
                    branches_ignore: BTreeSet::new(),
                    paths: BTreeSet::new(),
                    paths_ignore: BTreeSet::new(),
                    types: BTreeSet::new(),
                    activity_scope: PullRequestActivityScope::HeadUpdatesOnly,
                },
            }],
        )
        .expect("removing pull_request trigger succeeds");
        for expected in [
            "Rust Tests & OpenAPI Drift",
            "CI / Rust Tests & OpenAPI Drift",
            "Playwright E2E",
            "CI / Playwright E2E",
            "Container Build & Verification",
            "CI / Container Build & Verification",
        ] {
            assert!(
                out.retired_job_display_names.contains(expected),
                "RemoveTrigger(PullRequest) MUST include surviving job '{expected}' in affected required checks"
            );
        }
        // Bare `job_id` MUST NOT be emitted when explicit `name:` is set!
        assert!(!out.retired_job_display_names.contains("rust-and-openapi"));
        assert!(!out.retired_job_display_names.contains("container"));
    }

    #[test]
    fn unified_diff_preserves_crlf_and_no_trailing_newline_for_git_apply() {
        use std::process::Command;

        // 1. CRLF file
        let crlf_ci = SHELFARR_CI_YML.replace('\n', "\r\n");
        let crlf_sha = sha256_hex(crlf_ci.as_bytes());
        let crlf_out = apply_ci_workflow_edits(
            &BTreeMap::from([(".github/workflows/ci.yml".into(), crlf_ci.as_bytes().to_vec())]),
            &[CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: crlf_sha,
                job_id: "rust-and-openapi".into(),
                workflow_dispatch_disposition: None,
            }],
        )
        .expect("CRLF workflow edit must succeed");
        let tmp_crlf = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(tmp_crlf.path().join(".github/workflows")).unwrap();
        std::fs::write(tmp_crlf.path().join(".github/workflows/ci.yml"), &crlf_ci).unwrap();
        let patch_crlf = tmp_crlf.path().join("crlf.patch");
        std::fs::write(&patch_crlf, &crlf_out.combined_unified_diff).unwrap();
        assert!(Command::new("git").current_dir(tmp_crlf.path()).args(["init", "-q"]).status().unwrap().success());
        let check_crlf = Command::new("git")
            .current_dir(tmp_crlf.path())
            .args(["apply", "--check", patch_crlf.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            check_crlf.status.success(),
            "git apply --check failed on CRLF patch: {}",
            String::from_utf8_lossy(&check_crlf.stderr)
        );

        // 2. File without trailing newline (removing last job or editing file)
        let no_nl_ci = SHELFARR_CI_YML.trim_end_matches('\n').to_string();
        let no_nl_sha = sha256_hex(no_nl_ci.as_bytes());
        let no_nl_out = apply_ci_workflow_edits(
            &BTreeMap::from([(".github/workflows/ci.yml".into(), no_nl_ci.as_bytes().to_vec())]),
            &[CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: no_nl_sha,
                job_id: "container".into(),
                workflow_dispatch_disposition: None,
            }],
        )
        .expect("no-trailing-newline workflow edit must succeed");
        assert!(
            no_nl_out.combined_unified_diff.contains("\\ No newline at end of file"),
            "diff MUST include '\\ No newline at end of file' marker"
        );
        let tmp_nonl = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(tmp_nonl.path().join(".github/workflows")).unwrap();
        std::fs::write(tmp_nonl.path().join(".github/workflows/ci.yml"), &no_nl_ci).unwrap();
        let patch_nonl = tmp_nonl.path().join("nonl.patch");
        std::fs::write(&patch_nonl, &no_nl_out.combined_unified_diff).unwrap();
        assert!(Command::new("git").current_dir(tmp_nonl.path()).args(["init", "-q"]).status().unwrap().success());
        let check_nonl = Command::new("git")
            .current_dir(tmp_nonl.path())
            .args(["apply", "--check", patch_nonl.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            check_nonl.status.success(),
            "git apply --check failed on no-trailing-newline patch: {}",
            String::from_utf8_lossy(&check_nonl.stderr)
        );
    }

    #[test]
    fn proven_retiring_check_identities_reject_cross_workflow_prefixes() {
        let ci_bytes = SHELFARR_CI_YML.as_bytes().to_vec();
        let ci_sha = sha256_hex(&ci_bytes);
        let blobs = BTreeMap::from([(".github/workflows/ci.yml".into(), ci_bytes)]);
        let out = apply_ci_workflow_edits(
            &blobs,
            &[CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: ci_sha,
                job_id: "rust-and-openapi".into(),
                workflow_dispatch_disposition: None,
            }],
        )
        .expect("retiring rust-and-openapi succeeds");

        // When explicit `name:` is set, ONLY `<job.name>` and `<workflow.name> / <job.name>`
        // are proven retiring identities (NOT bare `<job_id>` which could belong to another workflow!).
        assert!(is_proven_retiring_ci_check_context(
            "Rust Tests & OpenAPI Drift",
            &out.retired_job_display_names
        ));
        assert!(is_proven_retiring_ci_check_context(
            "CI / Rust Tests & OpenAPI Drift",
            &out.retired_job_display_names
        ));
        assert!(!is_proven_retiring_ci_check_context(
            "rust-and-openapi",
            &out.retired_job_display_names
        ));
        assert!(!is_proven_retiring_ci_check_context(
            "CI / rust-and-openapi",
            &out.retired_job_display_names
        ));

        // Arbitrary OTHER workflow prefixes MUST be rejected (retiring `CI / test` NEVER authorizes removing `Release / test`!):
        assert!(!is_proven_retiring_ci_check_context(
            "Release / rust-and-openapi",
            &out.retired_job_display_names
        ));
        assert!(!is_proven_retiring_ci_check_context(
            "Release / Rust Tests & OpenAPI Drift",
            &out.retired_job_display_names
        ));
        assert!(!is_proven_retiring_ci_check_context(
            "tsf/check",
            &out.retired_job_display_names
        ));

        // When `job.name` is ABSENT, bare `<job_id>` and `<workflow.name> / <job_id>` ARE emitted:
        let unnamed_yml = r#"name: CI
on:
  pull_request:
jobs:
  unit-test:
    runs-on: ubuntu-latest
    steps:
      - run: cargo test
  lint:
    runs-on: ubuntu-latest
    steps:
      - run: cargo clippy
"#;
        let unnamed_sha = sha256_hex(unnamed_yml.as_bytes());
        let unnamed_out = apply_ci_workflow_edits(
            &BTreeMap::from([(
                ".github/workflows/ci.yml".into(),
                unnamed_yml.as_bytes().to_vec(),
            )]),
            &[CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: unnamed_sha,
                job_id: "unit-test".into(),
                workflow_dispatch_disposition: None,
            }],
        )
        .expect("unnamed job retirement succeeds");
        assert!(is_proven_retiring_ci_check_context(
            "unit-test",
            &unnamed_out.retired_job_display_names
        ));
        assert!(is_proven_retiring_ci_check_context(
            "CI / unit-test",
            &unnamed_out.retired_job_display_names
        ));
        assert!(!is_proven_retiring_ci_check_context(
            "Release / unit-test",
            &unnamed_out.retired_job_display_names
        ));

        // Dynamic `${{ ... }}` job name MUST fail closed with `dynamic_job_check_name_requires_manual_reconciliation`:
        let dyn_yml = r#"name: CI
on:
  pull_request:
jobs:
  dyn-job:
    name: Test (${{ github.event_name }})
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
  keep:
    runs-on: ubuntu-latest
    steps:
      - run: echo keep
"#;
        let dyn_sha = sha256_hex(dyn_yml.as_bytes());
        let dyn_err = apply_ci_workflow_edits(
            &BTreeMap::from([(".github/workflows/ci.yml".into(), dyn_yml.as_bytes().to_vec())]),
            &[CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: dyn_sha,
                job_id: "dyn-job".into(),
                workflow_dispatch_disposition: None,
            }],
        )
        .expect_err("dynamic ${{ job name MUST fail closed");
        assert_eq!(
            dyn_err.code(),
            "dynamic_job_check_name_requires_manual_reconciliation"
        );

        // Matrix job MUST also fail closed with `dynamic_job_check_name_requires_manual_reconciliation`:
        let matrix_yml = r#"name: CI
on:
  pull_request:
jobs:
  mat-job:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        os: [ubuntu-latest, macos-latest]
    steps:
      - run: echo ok
  keep:
    runs-on: ubuntu-latest
    steps:
      - run: echo keep
"#;
        let matrix_sha = sha256_hex(matrix_yml.as_bytes());
        let matrix_err = apply_ci_workflow_edits(
            &BTreeMap::from([(
                ".github/workflows/ci.yml".into(),
                matrix_yml.as_bytes().to_vec(),
            )]),
            &[CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: matrix_sha,
                job_id: "mat-job".into(),
                workflow_dispatch_disposition: None,
            }],
        )
        .expect_err("strategy.matrix job MUST fail closed");
        assert_eq!(
            matrix_err.code(),
            "dynamic_job_check_name_requires_manual_reconciliation"
        );
    }

    #[test]
    fn round5_p1_3_latest_base_branch_failure_retried_after_success_fails_parity() {
        use tsf_policy::identity::RepositoryRef;
        use tsf_policy::trigger::{
            BrakePublicationIntent, BrakePublicationPolicy, PublicationReceipt,
            deterministic_brake_external_id,
        };

        let tmp = tempfile::TempDir::new().unwrap();
        let ledger = RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap();
        let sha = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b";
        let receipt_verified_at_ms = 10_000i64;

        let tsf_sha = sha256_hex(b"tsf-toml-v2");
        let req_groups = BTreeSet::from(["rust-and-web".to_string(), "playwright-e2e".to_string()]);
        let cov_groups_vec = vec!["rust-and-web".to_string(), "playwright-e2e".to_string()];

        // 1. Fresh post-receipt PR success (created=11_000, published=11_500)
        let pr_id = deterministic_brake_external_id("shelfarr", "wi/pr/1", "run-pr-1");
        ledger
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: pr_id.clone(),
                project_id: "shelfarr".into(),
                workitem_id: "wi/pr/1".into(),
                run_id: "run-pr-1".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                    .unwrap(),
                head_sha: sha.into(),
                policy: BrakePublicationPolicy::PullRequest,
                conclusion: CheckRunConclusion::Success,
                summary_title: "ok".into(),
                summary_markdown: "ok".into(),
                context_name: Some("tsf/check".into()),
                created_at_ms: 11_000,
                pr_number: Some(1),
                verification_target: Some(tsf_policy::identity::VerificationTarget::PullRequestHead),
            })
            .unwrap();
        ledger
            .record_brake_publication_attempt_result(
                &pr_id,
                Ok(&PublicationReceipt {
                    external_id: pr_id.clone(),
                    external_check_id: Some("1".into()),
                    published_sha: sha.into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: 11_500,
                }),
                11_500,
                false,
            )
            .unwrap();
        ledger
            .record_brake_publication_coverage(&pr_id, Some(&tsf_sha), &cov_groups_vec)
            .unwrap();

        // 2. Fresh post-receipt BaseBranch success (created=11_000, published=12_000)
        let ok_base_id = deterministic_brake_external_id("shelfarr", "wi/base/ok", "run-base-ok");
        ledger
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: ok_base_id.clone(),
                project_id: "shelfarr".into(),
                workitem_id: "wi/base/ok".into(),
                run_id: "run-base-ok".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                    .unwrap(),
                head_sha: sha.into(),
                policy: BrakePublicationPolicy::BaseBranch,
                conclusion: CheckRunConclusion::Success,
                summary_title: "ok".into(),
                summary_markdown: "ok".into(),
                context_name: Some("tsf/check".into()),
                created_at_ms: 11_000,
                pr_number: None,
                verification_target: Some(tsf_policy::identity::VerificationTarget::BaseBranch),
            })
            .unwrap();
        ledger
            .record_brake_publication_attempt_result(
                &ok_base_id,
                Ok(&PublicationReceipt {
                    external_id: ok_base_id.clone(),
                    external_check_id: Some("2".into()),
                    published_sha: sha.into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: 12_000,
                }),
                12_000,
                false,
            )
            .unwrap();
        // Round 14 P1-3: BaseBranch without coverage MUST fail closed BEFORE recording coverage!
        assert!(
            !has_verified_live_tsf_check_brake_parity(
                &ledger,
                "shelfarr",
                "mikeacjones/shelfarr",
                receipt_verified_at_ms,
                sha,
                &tsf_sha,
                &req_groups,
            )
            .unwrap(),
            "BaseBranch success with NULL coverage MUST fail parity"
        );
        // Partial BaseBranch coverage (missing playwright-e2e) MUST fail parity!
        ledger
            .record_brake_publication_coverage(
                &ok_base_id,
                Some(&tsf_sha),
                &["rust-and-web".to_string()],
            )
            .unwrap();
        assert!(
            !has_verified_live_tsf_check_brake_parity(
                &ledger,
                "shelfarr",
                "mikeacjones/shelfarr",
                receipt_verified_at_ms,
                sha,
                &tsf_sha,
                &req_groups,
            )
            .unwrap(),
            "BaseBranch success with partial Check-group coverage MUST fail parity"
        );
        // Mismatched BaseBranch tsf_toml_sha256 MUST fail parity!
        ledger
            .record_brake_publication_coverage(
                &ok_base_id,
                Some(&sha256_hex(b"stale-base-toml")),
                &cov_groups_vec,
            )
            .unwrap();
        assert!(
            !has_verified_live_tsf_check_brake_parity(
                &ledger,
                "shelfarr",
                "mikeacjones/shelfarr",
                receipt_verified_at_ms,
                sha,
                &tsf_sha,
                &req_groups,
            )
            .unwrap(),
            "BaseBranch success with mismatched tsf_toml_sha256 MUST fail parity"
        );
        // Exact matching BaseBranch tsf_toml_sha256 + full required Check groups -> PASSES!
        ledger
            .record_brake_publication_coverage(&ok_base_id, Some(&tsf_sha), &cov_groups_vec)
            .unwrap();
        assert!(
            has_verified_live_tsf_check_brake_parity(
                &ledger,
                "shelfarr",
                "mikeacjones/shelfarr",
                receipt_verified_at_ms,
                sha,
                &tsf_sha,
                &req_groups,
            )
            .unwrap()
        );

        // 3. Pre-receipt Failure (created=9_000 < receipt=10_000) retried and published at t=13_000
        //    AFTER the t=12_000 Success -> MUST supersede and return false!
        let fail_base_id =
            deterministic_brake_external_id("shelfarr", "wi/base/fail", "run-base-fail");
        ledger
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: fail_base_id.clone(),
                project_id: "shelfarr".into(),
                workitem_id: "wi/base/fail".into(),
                run_id: "run-base-fail".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                    .unwrap(),
                head_sha: sha.into(),
                policy: BrakePublicationPolicy::BaseBranch,
                conclusion: CheckRunConclusion::Failure,
                summary_title: "failed".into(),
                summary_markdown: "failed".into(),
                context_name: Some("tsf/check".into()),
                created_at_ms: 9_000,
                pr_number: None,
                verification_target: Some(tsf_policy::identity::VerificationTarget::BaseBranch),
            })
            .unwrap();
        ledger
            .record_brake_publication_attempt_result(
                &fail_base_id,
                Ok(&PublicationReceipt {
                    external_id: fail_base_id.clone(),
                    external_check_id: Some("3".into()),
                    published_sha: sha.into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: 13_000,
                }),
                13_000,
                false,
            )
            .unwrap();
        assert!(
            !has_verified_live_tsf_check_brake_parity(
                &ledger,
                "shelfarr",
                "mikeacjones/shelfarr",
                receipt_verified_at_ms,
                sha,
                &tsf_sha,
                &req_groups,
            )
            .unwrap(),
            "pre-receipt failure retried/published at t=13_000 after t=12_000 success MUST fail parity!"
        );

        // 4. Round 6 P1-2 + Round 7 P2-2: 205-row regression test proving SQL filtering/ranking
        //    handles >200 rows! Place PR success INSIDE the top-200 window (t=250_000) and insert
        //    204 newer `Success` rows (created=201_000..201_203) alongside an early `Failure` row
        //    (created=9_000) retried/published latest at t=300_000 -> MUST return false!
        let tmp2 = tempfile::TempDir::new().unwrap();
        let ledger2 = RunsLedger::open(tmp2.path().join("runs-ledger-205.db")).unwrap();
        let receipt_ts = 100_000i64;

        // Fresh PR success placed INSIDE the top-200 created_at_ms window (250_000 > 201_203)
        let pr2 = deterministic_brake_external_id("shelfarr", "wi/pr/205", "run-pr-205");
        ledger2
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: pr2.clone(),
                project_id: "shelfarr".into(),
                workitem_id: "wi/pr/205".into(),
                run_id: "run-pr-205".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                    .unwrap(),
                head_sha: sha.into(),
                policy: BrakePublicationPolicy::PullRequest,
                conclusion: CheckRunConclusion::Success,
                summary_title: "ok".into(),
                summary_markdown: "ok".into(),
                context_name: Some("tsf/check".into()),
                created_at_ms: 250_000,
                pr_number: Some(99),
                verification_target: Some(tsf_policy::identity::VerificationTarget::PullRequestHead),
            })
            .unwrap();
        ledger2
            .record_brake_publication_attempt_result(
                &pr2,
                Ok(&PublicationReceipt {
                    external_id: pr2.clone(),
                    external_check_id: Some("pr-205".into()),
                    published_sha: sha.into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: 250_500,
                }),
                250_500,
                false,
            )
            .unwrap();
        ledger2
            .record_brake_publication_coverage(&pr2, Some(&tsf_sha), &cov_groups_vec)
            .unwrap();

        // Row #1: early-created Failure retried/published LATEST at t=300_000
        let early_fail = deterministic_brake_external_id("shelfarr", "wi/base/early", "run-early");
        ledger2
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: early_fail.clone(),
                project_id: "shelfarr".into(),
                workitem_id: "wi/base/early".into(),
                run_id: "run-early".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                    .unwrap(),
                head_sha: sha.into(),
                policy: BrakePublicationPolicy::BaseBranch,
                conclusion: CheckRunConclusion::Failure,
                summary_title: "fail".into(),
                summary_markdown: "fail".into(),
                context_name: Some("tsf/check".into()),
                created_at_ms: 9_000,
                pr_number: None,
                verification_target: Some(tsf_policy::identity::VerificationTarget::BaseBranch),
            })
            .unwrap();
        ledger2
            .record_brake_publication_attempt_result(
                &early_fail,
                Ok(&PublicationReceipt {
                    external_id: early_fail.clone(),
                    external_check_id: Some("early-fail".into()),
                    published_sha: sha.into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: 300_000,
                }),
                300_000,
                false,
            )
            .unwrap();

        // Rows #2..=#205: 204 newer-created Success rows at t=201_000 (pushing row #1 past 200 if sorted by created_at_ms!)
        for idx in 0..204 {
            let ext = deterministic_brake_external_id(
                "shelfarr",
                &format!("wi/base/ok-{idx}"),
                &format!("run-ok-{idx}"),
            );
            let ts = 201_000 + idx;
            ledger2
                .upsert_brake_publication_intent(&BrakePublicationIntent {
                    external_id: ext.clone(),
                    project_id: "shelfarr".into(),
                    workitem_id: format!("wi/base/ok-{idx}"),
                    run_id: format!("run-ok-{idx}"),
                    repository: RepositoryRef::new(
                        GitHostId::github(),
                        "mikeacjones/shelfarr",
                        None,
                    )
                    .unwrap(),
                    head_sha: sha.into(),
                    policy: BrakePublicationPolicy::BaseBranch,
                    conclusion: CheckRunConclusion::Success,
                    summary_title: "ok".into(),
                    summary_markdown: "ok".into(),
                    context_name: Some("tsf/check".into()),
                    created_at_ms: ts,
                    pr_number: None,
                    verification_target: Some(tsf_policy::identity::VerificationTarget::BaseBranch),
                })
                .unwrap();
            ledger2
                .record_brake_publication_attempt_result(
                    &ext,
                    Ok(&PublicationReceipt {
                        external_id: ext.clone(),
                        external_check_id: Some(format!("ok-{idx}")),
                        published_sha: sha.into(),
                        context_name: "tsf/check".into(),
                        published_at_ms: ts,
                    }),
                    ts,
                    false,
                )
                .unwrap();
        }
        assert!(
            !has_verified_live_tsf_check_brake_parity(
                &ledger2,
                "shelfarr",
                "mikeacjones/shelfarr",
                receipt_ts,
                sha,
                &tsf_sha,
                &req_groups,
            )
            .unwrap(),
            "205-row SQL ranking MUST detect early-created failure published latest at t=300_000!"
        );

        // 5. Round 7 P1-2: Exact 3-row rediscovery sequence AND secondary newer-created failure guard:
        //    Row A created & published Success at t=113_000, Row B created & published Failure at
        //    t=115_000, Row A rediscovered at t=118_000 preserving authoritative published_at_ms=113_000
        //    -> MUST return false; AND even if Row A somehow recorded published_at_ms=118_000, the
        //    secondary `created_at_ms > latest.created_at_ms` guard MUST STILL return false!
        let tmp3 = tempfile::TempDir::new().unwrap();
        let ledger3 = RunsLedger::open(tmp3.path().join("runs-ledger-r7.db")).unwrap();
        let pr3 = deterministic_brake_external_id("shelfarr", "wi/pr/r7", "run-pr-r7");
        ledger3
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: pr3.clone(),
                project_id: "shelfarr".into(),
                workitem_id: "wi/pr/r7".into(),
                run_id: "run-pr-r7".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                    .unwrap(),
                head_sha: sha.into(),
                policy: BrakePublicationPolicy::PullRequest,
                conclusion: CheckRunConclusion::Success,
                summary_title: "ok".into(),
                summary_markdown: "ok".into(),
                context_name: Some("tsf/check".into()),
                created_at_ms: 112_000,
                pr_number: Some(101),
                verification_target: Some(tsf_policy::identity::VerificationTarget::PullRequestHead),
            })
            .unwrap();
        ledger3
            .record_brake_publication_attempt_result(
                &pr3,
                Ok(&PublicationReceipt {
                    external_id: pr3.clone(),
                    external_check_id: Some("pr-r7".into()),
                    published_sha: sha.into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: 112_500,
                }),
                112_500,
                false,
            )
            .unwrap();
        ledger3
            .record_brake_publication_coverage(&pr3, Some(&tsf_sha), &cov_groups_vec)
            .unwrap();
        let row_a = deterministic_brake_external_id("shelfarr", "wi/base/a", "run-a");
        ledger3
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: row_a.clone(),
                project_id: "shelfarr".into(),
                workitem_id: "wi/base/a".into(),
                run_id: "run-a".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                    .unwrap(),
                head_sha: sha.into(),
                policy: BrakePublicationPolicy::BaseBranch,
                conclusion: CheckRunConclusion::Success,
                summary_title: "ok-a".into(),
                summary_markdown: "ok-a".into(),
                context_name: Some("tsf/check".into()),
                created_at_ms: 113_000,
                pr_number: None,
                verification_target: Some(tsf_policy::identity::VerificationTarget::BaseBranch),
            })
            .unwrap();
        let row_b = deterministic_brake_external_id("shelfarr", "wi/base/b", "run-b");
        ledger3
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: row_b.clone(),
                project_id: "shelfarr".into(),
                workitem_id: "wi/base/b".into(),
                run_id: "run-b".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                    .unwrap(),
                head_sha: sha.into(),
                policy: BrakePublicationPolicy::BaseBranch,
                conclusion: CheckRunConclusion::Failure,
                summary_title: "fail-b".into(),
                summary_markdown: "fail-b".into(),
                context_name: Some("tsf/check".into()),
                created_at_ms: 115_000,
                pr_number: None,
                verification_target: Some(tsf_policy::identity::VerificationTarget::BaseBranch),
            })
            .unwrap();
        ledger3
            .record_brake_publication_attempt_result(
                &row_b,
                Ok(&PublicationReceipt {
                    external_id: row_b.clone(),
                    external_check_id: Some("base-b".into()),
                    published_sha: sha.into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: 115_000,
                }),
                115_000,
                false,
            )
            .unwrap();
        // Row A rediscovered at t=118_000 preserving authoritative provider timestamp 113_000:
        ledger3
            .record_brake_publication_attempt_result(
                &row_a,
                Ok(&PublicationReceipt {
                    external_id: row_a.clone(),
                    external_check_id: Some("base-a".into()),
                    published_sha: sha.into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: 113_000,
                }),
                118_000,
                false,
            )
            .unwrap();
        assert!(
            !has_verified_live_tsf_check_brake_parity(
                &ledger3,
                "shelfarr",
                "mikeacjones/shelfarr",
                100_000,
                sha,
                &tsf_sha,
                &req_groups,
            )
            .unwrap(),
            "Row A rediscovered with preserved 113_000 timestamp MUST NOT supersede Row B failure at 115_000!"
        );
        // Even if an older-created Success row A2 (created=113_000) recorded published_at_ms=118_000,
        // the secondary `created_at_ms > latest.created_at_ms` failure guard MUST STILL fail closed!
        let row_a2 = deterministic_brake_external_id("shelfarr", "wi/base/a2", "run-a2");
        ledger3
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: row_a2.clone(),
                project_id: "shelfarr".into(),
                workitem_id: "wi/base/a2".into(),
                run_id: "run-a2".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                    .unwrap(),
                head_sha: sha.into(),
                policy: BrakePublicationPolicy::BaseBranch,
                conclusion: CheckRunConclusion::Success,
                summary_title: "ok-a2".into(),
                summary_markdown: "ok-a2".into(),
                context_name: Some("tsf/check".into()),
                created_at_ms: 113_000,
                pr_number: None,
                verification_target: Some(tsf_policy::identity::VerificationTarget::BaseBranch),
            })
            .unwrap();
        ledger3
            .record_brake_publication_attempt_result(
                &row_a2,
                Ok(&PublicationReceipt {
                    external_id: row_a2.clone(),
                    external_check_id: Some("base-a2".into()),
                    published_sha: sha.into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: 118_000,
                }),
                118_000,
                false,
            )
            .unwrap();
        assert!(
            !has_verified_live_tsf_check_brake_parity(
                &ledger3,
                "shelfarr",
                "mikeacjones/shelfarr",
                100_000,
                sha,
                &tsf_sha,
                &req_groups,
            )
            .unwrap(),
            "newer created_at_ms failure (115_000 > 113_000) MUST still fail parity via secondary guard!"
        );

        // 6. Round 8 P1-1:
        //    (a) Delayed-failure sequence (Failure created=90_000 published=115_000; Success
        //        created=111_000 published=113_000) -> MUST return false!
        //    (b) Tied published_at_ms (Success & Failure both at 115_000, Success with smaller
        //        external_id) -> MUST fail closed (false)!
        //    (c) Legitimate recovery (earlier Failure created=90_000 published=95_000, then newer
        //        Success created=111_000 published=113_000) -> MUST return true!
        let tmp4 = tempfile::TempDir::new().unwrap();
        let ledger4 = RunsLedger::open(tmp4.path().join("runs-ledger-r8.db")).unwrap();
        let pr4 = deterministic_brake_external_id("shelfarr", "wi/pr/r8", "run-pr-r8");
        ledger4
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: pr4.clone(),
                project_id: "shelfarr".into(),
                workitem_id: "wi/pr/r8".into(),
                run_id: "run-pr-r8".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                    .unwrap(),
                head_sha: sha.into(),
                policy: BrakePublicationPolicy::PullRequest,
                conclusion: CheckRunConclusion::Success,
                summary_title: "ok".into(),
                summary_markdown: "ok".into(),
                context_name: Some("tsf/check".into()),
                created_at_ms: 112_000,
                pr_number: Some(102),
                verification_target: Some(tsf_policy::identity::VerificationTarget::PullRequestHead),
            })
            .unwrap();
        ledger4
            .record_brake_publication_attempt_result(
                &pr4,
                Ok(&PublicationReceipt {
                    external_id: pr4.clone(),
                    external_check_id: Some("pr-r8".into()),
                    published_sha: sha.into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: 112_500,
                }),
                112_500,
                false,
            )
            .unwrap();
        ledger4
            .record_brake_publication_coverage(&pr4, Some(&tsf_sha), &cov_groups_vec)
            .unwrap();

        // (c) Earlier Failure (created=90_000, published=95_000) + newer Success (111_000, 113_000) -> true!
        let early_old_fail = "tsf:shelfarr:wi/base/00-old-fail:run-0".to_string();
        ledger4
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: early_old_fail.clone(),
                project_id: "shelfarr".into(),
                workitem_id: "wi/base/00-old-fail".into(),
                run_id: "run-0".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                    .unwrap(),
                head_sha: sha.into(),
                policy: BrakePublicationPolicy::BaseBranch,
                conclusion: CheckRunConclusion::Failure,
                summary_title: "old-fail".into(),
                summary_markdown: "old-fail".into(),
                context_name: Some("tsf/check".into()),
                created_at_ms: 90_000,
                pr_number: None,
                verification_target: Some(tsf_policy::identity::VerificationTarget::BaseBranch),
            })
            .unwrap();
        ledger4
            .record_brake_publication_attempt_result(
                &early_old_fail,
                Ok(&PublicationReceipt {
                    external_id: early_old_fail.clone(),
                    external_check_id: Some("old-fail".into()),
                    published_sha: sha.into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: 95_000,
                }),
                95_000,
                false,
            )
            .unwrap();
        let ok_recovery = "tsf:shelfarr:wi/base/01-ok:run-1".to_string();
        ledger4
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: ok_recovery.clone(),
                project_id: "shelfarr".into(),
                workitem_id: "wi/base/01-ok".into(),
                run_id: "run-1".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                    .unwrap(),
                head_sha: sha.into(),
                policy: BrakePublicationPolicy::BaseBranch,
                conclusion: CheckRunConclusion::Success,
                summary_title: "ok".into(),
                summary_markdown: "ok".into(),
                context_name: Some("tsf/check".into()),
                created_at_ms: 111_000,
                pr_number: None,
                verification_target: Some(tsf_policy::identity::VerificationTarget::BaseBranch),
            })
            .unwrap();
        ledger4
            .record_brake_publication_attempt_result(
                &ok_recovery,
                Ok(&PublicationReceipt {
                    external_id: ok_recovery.clone(),
                    external_check_id: Some("ok-rec".into()),
                    published_sha: sha.into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: 113_000,
                }),
                113_000,
                false,
            )
            .unwrap();
        ledger4
            .record_brake_publication_coverage(&ok_recovery, Some(&tsf_sha), &cov_groups_vec)
            .unwrap();
        assert!(
            has_verified_live_tsf_check_brake_parity(
                &ledger4,
                "shelfarr",
                "mikeacjones/shelfarr",
                100_000,
                sha,
                &tsf_sha,
                &req_groups,
            )
            .unwrap(),
            "legitimate recovery after strictly older failure MUST pass parity"
        );

        // (a) Delayed Failure (created=90_000, published=115_000) supersedes Success (111_000, 113_000) -> false!
        let delayed_fail = "tsf:shelfarr:wi/base/zz-delayed-fail:run-2".to_string();
        ledger4
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: delayed_fail.clone(),
                project_id: "shelfarr".into(),
                workitem_id: "wi/base/zz-delayed-fail".into(),
                run_id: "run-2".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                    .unwrap(),
                head_sha: sha.into(),
                policy: BrakePublicationPolicy::BaseBranch,
                conclusion: CheckRunConclusion::Failure,
                summary_title: "delayed-fail".into(),
                summary_markdown: "delayed-fail".into(),
                context_name: Some("tsf/check".into()),
                created_at_ms: 90_000,
                pr_number: None,
                verification_target: Some(tsf_policy::identity::VerificationTarget::BaseBranch),
            })
            .unwrap();
        ledger4
            .record_brake_publication_attempt_result(
                &delayed_fail,
                Ok(&PublicationReceipt {
                    external_id: delayed_fail.clone(),
                    external_check_id: Some("delayed-fail".into()),
                    published_sha: sha.into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: 115_000,
                }),
                115_000,
                false,
            )
            .unwrap();
        assert!(
            !has_verified_live_tsf_check_brake_parity(
                &ledger4,
                "shelfarr",
                "mikeacjones/shelfarr",
                100_000,
                sha,
                &tsf_sha,
                &req_groups,
            )
            .unwrap(),
            "delayed Failure (created=90_000, published=115_000) MUST fail parity!"
        );

        // (b) Tied published_at_ms=115_000 with a Success having lexicographically smaller external_id -> MUST STILL fail closed!
        let tied_ok = "tsf:shelfarr:wi/base/00-aaa-tied-ok:run-3".to_string();
        ledger4
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: tied_ok.clone(),
                project_id: "shelfarr".into(),
                workitem_id: "wi/base/00-aaa-tied-ok".into(),
                run_id: "run-3".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                    .unwrap(),
                head_sha: sha.into(),
                policy: BrakePublicationPolicy::BaseBranch,
                conclusion: CheckRunConclusion::Success,
                summary_title: "tied-ok".into(),
                summary_markdown: "tied-ok".into(),
                context_name: Some("tsf/check".into()),
                created_at_ms: 115_000,
                pr_number: None,
                verification_target: Some(tsf_policy::identity::VerificationTarget::BaseBranch),
            })
            .unwrap();
        ledger4
            .record_brake_publication_attempt_result(
                &tied_ok,
                Ok(&PublicationReceipt {
                    external_id: tied_ok.clone(),
                    external_check_id: Some("tied-ok".into()),
                    published_sha: sha.into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: 115_000,
                }),
                115_000,
                false,
            )
            .unwrap();
        ledger4
            .record_brake_publication_coverage(&tied_ok, Some(&tsf_sha), &cov_groups_vec)
            .unwrap();
        assert!(
            !has_verified_live_tsf_check_brake_parity(
                &ledger4,
                "shelfarr",
                "mikeacjones/shelfarr",
                100_000,
                sha,
                &tsf_sha,
                &req_groups,
            )
            .unwrap(),
            "same-millisecond tie with a Failure MUST fail closed instead of winning via external_id ASC!"
        );

        // 7. Round 11 P1-5: Unpublished (`pending` AND `exhausted`) newer same-SHA `BaseBranch`
        //    failure MUST reject parity even when an older `BaseBranch` success was published!
        let tmp5 = tempfile::TempDir::new().unwrap();
        let ledger5 = RunsLedger::open(tmp5.path().join("runs-ledger-r11-p1-5.db")).unwrap();
        let pr5 = deterministic_brake_external_id("shelfarr", "wi/pr/r11", "run-pr-r11");
        ledger5
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: pr5.clone(),
                project_id: "shelfarr".into(),
                workitem_id: "wi/pr/r11".into(),
                run_id: "run-pr-r11".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                    .unwrap(),
                head_sha: sha.into(),
                policy: BrakePublicationPolicy::PullRequest,
                conclusion: CheckRunConclusion::Success,
                summary_title: "ok".into(),
                summary_markdown: "ok".into(),
                context_name: Some("tsf/check".into()),
                created_at_ms: 112_000,
                pr_number: Some(105),
                verification_target: Some(tsf_policy::identity::VerificationTarget::PullRequestHead),
            })
            .unwrap();
        ledger5
            .record_brake_publication_attempt_result(
                &pr5,
                Ok(&PublicationReceipt {
                    external_id: pr5.clone(),
                    external_check_id: Some("pr-r11".into()),
                    published_sha: sha.into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: 112_500,
                }),
                112_500,
                false,
            )
            .unwrap();
        ledger5
            .record_brake_publication_coverage(&pr5, Some(&tsf_sha), &cov_groups_vec)
            .unwrap();
        let ok_b5 = deterministic_brake_external_id("shelfarr", "wi/base/ok5", "run-ok5");
        ledger5
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: ok_b5.clone(),
                project_id: "shelfarr".into(),
                workitem_id: "wi/base/ok5".into(),
                run_id: "run-ok5".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                    .unwrap(),
                head_sha: sha.into(),
                policy: BrakePublicationPolicy::BaseBranch,
                conclusion: CheckRunConclusion::Success,
                summary_title: "ok".into(),
                summary_markdown: "ok".into(),
                context_name: Some("tsf/check".into()),
                created_at_ms: 113_000,
                pr_number: None,
                verification_target: Some(tsf_policy::identity::VerificationTarget::BaseBranch),
            })
            .unwrap();
        ledger5
            .record_brake_publication_attempt_result(
                &ok_b5,
                Ok(&PublicationReceipt {
                    external_id: ok_b5.clone(),
                    external_check_id: Some("ok5".into()),
                    published_sha: sha.into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: 113_500,
                }),
                113_500,
                false,
            )
            .unwrap();
        ledger5
            .record_brake_publication_coverage(&ok_b5, Some(&tsf_sha), &cov_groups_vec)
            .unwrap();

        // Round 11 P1-6: Partial-group PR run (`[rust-and-web, playwright-e2e]`) MUST NOT satisfy
        // parity when `required_check_groups` includes `container-verify`!
        let three_groups = BTreeSet::from([
            "rust-and-web".to_string(),
            "playwright-e2e".to_string(),
            "container-verify".to_string(),
        ]);
        assert!(
            !has_verified_live_tsf_check_brake_parity(
                &ledger5,
                "shelfarr",
                "mikeacjones/shelfarr",
                100_000,
                sha,
                &tsf_sha,
                &three_groups,
            )
            .unwrap(),
            "PR Brake covering only 2 groups MUST NOT satisfy parity for retiring a job mapped to container-verify!"
        );
        // Mismatched tsf_toml_sha256 MUST fail closed!
        assert!(
            !has_verified_live_tsf_check_brake_parity(
                &ledger5,
                "shelfarr",
                "mikeacjones/shelfarr",
                100_000,
                sha,
                &sha256_hex(b"other-tsf-toml"),
                &req_groups,
            )
            .unwrap(),
            "mismatched tsf_toml_sha256 MUST fail parity!"
        );
        // Matching 2-group requirement passes BEFORE adding unpublished failure!
        assert!(
            has_verified_live_tsf_check_brake_parity(
                &ledger5,
                "shelfarr",
                "mikeacjones/shelfarr",
                100_000,
                sha,
                &tsf_sha,
                &req_groups,
            )
            .unwrap()
        );

        // Now record a newer same-SHA `BaseBranch` failure locally with `status = pending` (unpublished!)
        let pending_fail =
            deterministic_brake_external_id("shelfarr", "wi/base/pending-fail", "run-pf");
        ledger5
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: pending_fail.clone(),
                project_id: "shelfarr".into(),
                workitem_id: "wi/base/pending-fail".into(),
                run_id: "run-pf".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                    .unwrap(),
                head_sha: sha.into(),
                policy: BrakePublicationPolicy::BaseBranch,
                conclusion: CheckRunConclusion::Failure,
                summary_title: "pending fail".into(),
                summary_markdown: "pending fail".into(),
                context_name: Some("tsf/check".into()),
                created_at_ms: 114_000,
                pr_number: None,
                verification_target: Some(tsf_policy::identity::VerificationTarget::BaseBranch),
            })
            .unwrap();
        assert!(
            !has_verified_live_tsf_check_brake_parity(
                &ledger5,
                "shelfarr",
                "mikeacjones/shelfarr",
                100_000,
                sha,
                &tsf_sha,
                &req_groups,
            )
            .unwrap(),
            "unpublished Pending newer same-SHA BaseBranch failure MUST reject parity!"
        );
        // Mark it Exhausted (failed-to-publish) -> MUST STILL reject parity!
        ledger5
            .record_brake_publication_attempt_result(
                &pending_fail,
                Err("github 502"),
                114_500,
                true,
            )
            .unwrap();
        assert!(
            !has_verified_live_tsf_check_brake_parity(
                &ledger5,
                "shelfarr",
                "mikeacjones/shelfarr",
                100_000,
                sha,
                &tsf_sha,
                &req_groups,
            )
            .unwrap(),
            "failed-to-publish Exhausted newer same-SHA BaseBranch failure MUST reject parity!"
        );
    }

    #[test]
    fn round5_p1_4_surviving_untouched_workflow_job_check_blocks_ambiguous_removal() {
        let push_ci = r#"name: Push CI
on:
  push:
    branches: [main]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: cargo build
  lint:
    runs-on: ubuntu-latest
    steps:
      - run: cargo clippy
"#;
        let pr_ci = r#"name: PR CI
on:
  pull_request:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: cargo build --all-targets
"#;
        let push_bytes = push_ci.as_bytes().to_vec();
        let pr_bytes = pr_ci.as_bytes().to_vec();
        let push_sha = sha256_hex(&push_bytes);
        let pr_sha = sha256_hex(&pr_bytes);
        let arch = ArchitectureParity {
            source_arch: "x86_64".into(),
            target_arch: "arm64".into(),
            execution_mode: ArchitectureExecutionMode::Native,
            operator_acknowledged: true,
        };
        let plat = PlatformId::new("studio-linux-web").unwrap();
        let push_main = TriggerSelector::Push {
            branches: BTreeSet::from(["main".into()]),
            branches_ignore: BTreeSet::new(),
            tags: BTreeSet::new(),
            tags_ignore: BTreeSet::new(),
            paths: BTreeSet::new(),
            paths_ignore: BTreeSet::new(),
        };
        let inv = vec![
            WorkflowInventoryEntry {
                path: ".github/workflows/push-ci.yml".into(),
                blob_sha256: push_sha.clone(),
                workflow_name: Some("Push CI".into()),
                upstream_workflow_dependencies: Vec::new(),
                triggers: vec![push_main.clone()],
                jobs: vec!["build".into(), "lint".into()],
                needs_edges: BTreeMap::new(),
                runs_on_arch: BTreeMap::from([
                    ("build".into(), "x86_64".into()),
                    ("lint".into(), "x86_64".into()),
                ]),
                checkout_target: BTreeMap::from([
                    ("build".into(), VerificationTarget::BaseBranch),
                    ("lint".into(), VerificationTarget::BaseBranch),
                ]),
                artifact_steps: BTreeMap::new(),
                permissions: BTreeSet::new(),
                secrets_referenced: BTreeSet::new(),
                is_release_workflow: false,
                opaque_jobs: BTreeSet::new(),
            },
            WorkflowInventoryEntry {
                path: ".github/workflows/pr-ci.yml".into(),
                blob_sha256: pr_sha,
                workflow_name: Some("PR CI".into()),
                upstream_workflow_dependencies: Vec::new(),
                triggers: vec![TriggerSelector::PullRequest {
                    branches: BTreeSet::new(),
                    branches_ignore: BTreeSet::new(),
                    paths: BTreeSet::new(),
                    paths_ignore: BTreeSet::new(),
                    types: BTreeSet::new(),
                    activity_scope: PullRequestActivityScope::HeadUpdatesOnly,
                }],
                jobs: vec!["build".into()],
                needs_edges: BTreeMap::new(),
                runs_on_arch: BTreeMap::from([("build".into(), "x86_64".into())]),
                checkout_target: BTreeMap::from([(
                    "build".into(),
                    VerificationTarget::PullRequestHead,
                )]),
                artifact_steps: BTreeMap::new(),
                permissions: BTreeSet::new(),
                secrets_referenced: BTreeSet::new(),
                is_release_workflow: false,
                opaque_jobs: BTreeSet::new(),
            },
        ];
        let cov = vec![
            CiCoverageEntry {
                workflow_path: ".github/workflows/push-ci.yml".into(),
                job_id: "build".into(),
                disposition: CiDisposition::Migrated,
                target_check_group: Some("rust".into()),
                target_platform_id: Some(plat.clone()),
                target_image_revision: Some("sha256:web".into()),
                architecture_parity: arch.clone(),
                verification_target: VerificationTarget::BaseBranch,
                verification_target_operator_acknowledged: true,
                covered_triggers: BTreeSet::from([push_main]),
                trigger_parity_notes: vec!["verified".into()],
                covered_artifacts: BTreeSet::new(),
                artifact_parity_notes: Vec::new(),
                blocking_reason: None,
            },
            CiCoverageEntry {
                workflow_path: ".github/workflows/push-ci.yml".into(),
                job_id: "lint".into(),
                disposition: CiDisposition::Blocked,
                target_check_group: None,
                target_platform_id: None,
                target_image_revision: None,
                architecture_parity: arch.clone(),
                verification_target: VerificationTarget::BaseBranch,
                verification_target_operator_acknowledged: true,
                covered_triggers: BTreeSet::new(),
                trigger_parity_notes: Vec::new(),
                covered_artifacts: BTreeSet::new(),
                artifact_parity_notes: Vec::new(),
                blocking_reason: Some("pending".into()),
            },
            CiCoverageEntry {
                workflow_path: ".github/workflows/pr-ci.yml".into(),
                job_id: "build".into(),
                disposition: CiDisposition::Retained,
                target_check_group: None,
                target_platform_id: None,
                target_image_revision: None,
                architecture_parity: arch,
                verification_target: VerificationTarget::PullRequestHead,
                verification_target_operator_acknowledged: true,
                covered_triggers: BTreeSet::new(),
                trigger_parity_notes: Vec::new(),
                covered_artifacts: BTreeSet::new(),
                artifact_parity_notes: Vec::new(),
                blocking_reason: None,
            },
        ];
        let cov_sha = compute_plan_coverage_matrix_sha256(&inv, &cov).unwrap();
        let plan = CiMigrationPlan {
            inventory: inv,
            coverage_entries: cov,
            proposed_edits: Vec::new(),
            advisories: Vec::new(),
            coverage_matrix_sha256: cov_sha.clone(),
        };
        let receipt = OnboardingDryRunCheckReceiptV2 {
            repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                .unwrap(),
            attempt_generation: 1,
            base_sha: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b".into(),
            tsf_toml_sha256: sha256_hex(b"tsf"),
            extra_files_sha256: sha256_hex(b"{}"),
            dry_run_checks_sha256: sha256_hex(b"checks"),
            verified_at_ms: 1_766_000_000_000,
            preflight_passed: true,
            checks_passed: true,
            passed_checks: vec!["rust".into()],
            platform_revisions: BTreeMap::from([(plat.clone(), "rev".into())]),
            image_revisions: BTreeMap::from([(plat.clone(), "sha256:web".into())]),
            group_executions: BTreeMap::from([(
                "rust".into(),
                DryRunGroupExecutionEvidence {
                    group_name: "rust".into(),
                    platform_id: plat,
                    platform_revision: "rev".into(),
                    image_revision: "sha256:web".into(),
                    runner_isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                    legacy_pool: None,
                },
            )]),
            coverage_matrix_sha256: cov_sha,
        };
        let blobs = BTreeMap::from([
            (".github/workflows/push-ci.yml".into(), push_bytes),
            (".github/workflows/pr-ci.yml".into(), pr_bytes),
        ]);
        let bundle = apply_verified_ci_migration_edits(
            &plan,
            &receipt,
            &blobs,
            &[CiWorkflowEdit::RetireJob {
                path: ".github/workflows/push-ci.yml".into(),
                expected_blob_sha256: push_sha.clone(),
                job_id: "build".into(),
                workflow_dispatch_disposition: None,
            }],
        )
        .expect("retiring push-ci build succeeds");

        // Bare `build` collides with untouched `pr-ci.yml` surviving job `build` -> MUST fail closed!
        let (code, _msg) = verify_unambiguous_retiring_ci_check_context(
            "build",
            &bundle.retired_job_display_names,
            &bundle.surviving_job_display_names,
            &bundle.unresolved_dynamic_surviving_jobs,
            &bundle.surviving_reusable_workflow_prefixes,
        )
        .expect_err("ambiguous surviving job check ownership MUST fail closed");
        assert_eq!(code, "ambiguous_surviving_job_check_ownership");

        // Workflow-qualified `Push CI / build` is unambiguous and STILL allowed!
        assert!(verify_unambiguous_retiring_ci_check_context(
            "Push CI / build",
            &bundle.retired_job_display_names,
            &bundle.surviving_job_display_names,
            &bundle.unresolved_dynamic_surviving_jobs,
            &bundle.surviving_reusable_workflow_prefixes,
        )
        .is_ok());

        // Round 6 P1-3: Untouched surviving workflow with dynamic `${{ matrix.check }}` /
        // `strategy.matrix` job MUST fail closed with `ambiguous_surviving_job_check_ownership`
        // even when removing `build` from another workflow!
        let dyn_untouched = r#"name: Matrix CI
on:
  pull_request:
jobs:
  dynamic-checks:
    name: ${{ matrix.check }}
    runs-on: ubuntu-latest
    strategy:
      matrix:
        check: [build, test]
    steps:
      - run: echo ok
"#;
        let dyn_bytes = dyn_untouched.as_bytes().to_vec();
        let dyn_sha = sha256_hex(&dyn_bytes);
        let mut plan_dyn = plan.clone();
        plan_dyn.inventory[1].path = ".github/workflows/matrix-ci.yml".into();
        plan_dyn.inventory[1].blob_sha256 = dyn_sha;
        plan_dyn.inventory[1].workflow_name = Some("Matrix CI".into());
        plan_dyn.inventory[1].jobs = vec!["dynamic-checks".into()];
        plan_dyn.inventory[1].runs_on_arch =
            BTreeMap::from([("dynamic-checks".into(), "x86_64".into())]);
        plan_dyn.inventory[1].checkout_target = BTreeMap::from([(
            "dynamic-checks".into(),
            VerificationTarget::PullRequestHead,
        )]);
        plan_dyn.coverage_entries[2].workflow_path = ".github/workflows/matrix-ci.yml".into();
        plan_dyn.coverage_entries[2].job_id = "dynamic-checks".into();
        let dyn_cov_sha = compute_plan_coverage_matrix_sha256(
            &plan_dyn.inventory,
            &plan_dyn.coverage_entries,
        )
        .unwrap();
        plan_dyn.coverage_matrix_sha256 = dyn_cov_sha.clone();
        let mut receipt_dyn = receipt.clone();
        receipt_dyn.coverage_matrix_sha256 = dyn_cov_sha;

        let dyn_bundle = apply_verified_ci_migration_edits(
            &plan_dyn,
            &receipt_dyn,
            &BTreeMap::from([
                (".github/workflows/push-ci.yml".into(), push_ci.as_bytes().to_vec()),
                (".github/workflows/matrix-ci.yml".into(), dyn_bytes),
            ]),
            &[CiWorkflowEdit::RetireJob {
                path: ".github/workflows/push-ci.yml".into(),
                expected_blob_sha256: push_sha,
                job_id: "build".into(),
                workflow_dispatch_disposition: None,
            }],
        )
        .expect("transform succeeds and records unresolved dynamic surviving job");
        assert!(
            dyn_bundle
                .unresolved_dynamic_surviving_jobs
                .contains(&".github/workflows/matrix-ci.yml:dynamic-checks".to_string())
        );
        let (dyn_code, _dyn_msg) = verify_unambiguous_retiring_ci_check_context(
            "build",
            &dyn_bundle.retired_job_display_names,
            &dyn_bundle.surviving_job_display_names,
            &dyn_bundle.unresolved_dynamic_surviving_jobs,
            &dyn_bundle.surviving_reusable_workflow_prefixes,
        )
        .expect_err("unresolved dynamic surviving job MUST fail closed");
        assert_eq!(dyn_code, "ambiguous_surviving_job_check_ownership");

        // Round 14 P1-2: Untouched workflow with a surviving reusable workflow call job
        // (`name: CI`, `uses: ./.github/workflows/reusable.yml`) emits checks named
        // `CI / <callee_job_name>` -> retiring workflow `name: CI` job `test` MUST NOT authorize
        // removing `CI / test`!
        let retiring_ci = r#"name: CI
on:
  pull_request:
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: cargo test
  keep:
    runs-on: ubuntu-latest
    steps:
      - run: echo keep
"#;
        let caller_wf = r#"name: Reusable Caller
on:
  pull_request:
jobs:
  invoke:
    name: CI
    uses: ./.github/workflows/reusable.yml
"#;
        let ret_bytes = retiring_ci.as_bytes().to_vec();
        let ret_sha = sha256_hex(&ret_bytes);
        let caller_bytes = caller_wf.as_bytes().to_vec();
        let caller_sha = sha256_hex(&caller_bytes);
        let mut plan_reusable = plan.clone();
        plan_reusable.inventory[0].path = ".github/workflows/ci.yml".into();
        plan_reusable.inventory[0].blob_sha256 = ret_sha.clone();
        plan_reusable.inventory[0].workflow_name = Some("CI".into());
        plan_reusable.inventory[0].jobs = vec!["test".into(), "keep".into()];
        plan_reusable.inventory[0].runs_on_arch = BTreeMap::from([
            ("test".into(), "x86_64".into()),
            ("keep".into(), "x86_64".into()),
        ]);
        plan_reusable.inventory[0].checkout_target = BTreeMap::from([
            ("test".into(), VerificationTarget::PullRequestHead),
            ("keep".into(), VerificationTarget::PullRequestHead),
        ]);
        plan_reusable.inventory[1].path = ".github/workflows/caller.yml".into();
        plan_reusable.inventory[1].blob_sha256 = caller_sha;
        plan_reusable.inventory[1].workflow_name = Some("Reusable Caller".into());
        plan_reusable.inventory[1].jobs = vec!["invoke".into()];
        plan_reusable.inventory[1].runs_on_arch =
            BTreeMap::from([("invoke".into(), "x86_64".into())]);
        plan_reusable.inventory[1].checkout_target =
            BTreeMap::from([("invoke".into(), VerificationTarget::PullRequestHead)]);
        plan_reusable.coverage_entries[0].workflow_path = ".github/workflows/ci.yml".into();
        plan_reusable.coverage_entries[0].job_id = "test".into();
        plan_reusable.coverage_entries[1].workflow_path = ".github/workflows/ci.yml".into();
        plan_reusable.coverage_entries[1].job_id = "keep".into();
        plan_reusable.coverage_entries[2].workflow_path = ".github/workflows/caller.yml".into();
        plan_reusable.coverage_entries[2].job_id = "invoke".into();
        let reusable_cov_sha = compute_plan_coverage_matrix_sha256(
            &plan_reusable.inventory,
            &plan_reusable.coverage_entries,
        )
        .unwrap();
        plan_reusable.coverage_matrix_sha256 = reusable_cov_sha.clone();
        let mut receipt_reusable = receipt;
        receipt_reusable.coverage_matrix_sha256 = reusable_cov_sha;

        let reusable_bundle = apply_verified_ci_migration_edits(
            &plan_reusable,
            &receipt_reusable,
            &BTreeMap::from([
                (".github/workflows/ci.yml".into(), ret_bytes),
                (".github/workflows/caller.yml".into(), caller_bytes),
            ]),
            &[CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".into(),
                expected_blob_sha256: ret_sha,
                job_id: "test".into(),
                workflow_dispatch_disposition: None,
            }],
        )
        .expect("transform succeeds and records surviving reusable workflow prefix");
        assert!(
            reusable_bundle
                .surviving_reusable_workflow_prefixes
                .contains("CI / "),
            "expected 'CI / ' reusable prefix, got: {:?}",
            reusable_bundle.surviving_reusable_workflow_prefixes
        );
        let (reus_code, _reus_msg) = verify_unambiguous_retiring_ci_check_context(
            "CI / test",
            &reusable_bundle.retired_job_display_names,
            &reusable_bundle.surviving_job_display_names,
            &reusable_bundle.unresolved_dynamic_surviving_jobs,
            &reusable_bundle.surviving_reusable_workflow_prefixes,
        )
        .expect_err("CI / test colliding with surviving reusable workflow call job `name: CI` MUST fail closed");
        assert_eq!(reus_code, "ambiguous_surviving_job_check_ownership");
    }

    #[test]
    fn round12_p1_2_ledger_only_post_merge_base_failure_blocks_parity_while_internal_comparison_does_not() {
        use crate::ledger::RunsLedger;
        use tsf_policy::identity::{GitHostId, RepositoryRef, VerificationTarget};
        use tsf_policy::trigger::{
            BrakePublicationIntent, BrakePublicationPolicy, PublicationReceipt,
        };
        use tsf_policy::fault::CheckRunConclusion;

        let tmp = tempfile::tempdir().unwrap();
        let ledger = RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap();
        let gh_repo =
            RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None).unwrap();
        let base_sha = "cccccccccccccccccccccccccccccccccccccccc";
        let tsf_sha = "1111111111111111111111111111111111111111111111111111111111111111";
        let req_groups = BTreeSet::from(["rust-and-web".to_string()]);

        // 1. Fresh passing PR + Published BaseBranch success at t=100.
        ledger
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: "r12-pr-ok".into(),
                project_id: "shelfarr".into(),
                workitem_id: "wi-r12-pr".into(),
                run_id: "run-r12-pr".into(),
                repository: gh_repo.clone(),
                head_sha: "dddddddddddddddddddddddddddddddddddddddd".into(),
                policy: BrakePublicationPolicy::PullRequest,
                conclusion: CheckRunConclusion::Success,
                summary_title: "PR green".into(),
                summary_markdown: "ok".into(),
                created_at_ms: 100,
                pr_number: Some(42),
                verification_target: Some(VerificationTarget::PullRequestHead),
                context_name: Some("tsf/check".into()),
            })
            .unwrap();
        ledger
            .record_brake_publication_coverage("r12-pr-ok", Some(tsf_sha), &["rust-and-web".into()])
            .unwrap();
        ledger
            .record_brake_publication_attempt_result(
                "r12-pr-ok",
                Ok(&PublicationReceipt {
                    external_id: "r12-pr-ok".into(),
                    external_check_id: Some("gh-r12-pr".into()),
                    published_sha: "dddddddddddddddddddddddddddddddddddddddd".into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: 100,
                }),
                100,
                false,
            )
            .unwrap();

        ledger
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: "r12-base-ok".into(),
                project_id: "shelfarr".into(),
                workitem_id: "base-check-shelfarr-1".into(),
                run_id: "run-r12-base-1".into(),
                repository: gh_repo.clone(),
                head_sha: base_sha.into(),
                policy: BrakePublicationPolicy::BaseBranch,
                conclusion: CheckRunConclusion::Success,
                summary_title: "Base green".into(),
                summary_markdown: "ok".into(),
                created_at_ms: 100,
                pr_number: None,
                verification_target: Some(VerificationTarget::BaseBranch),
                context_name: Some("tsf/check".into()),
            })
            .unwrap();
        ledger
            .record_brake_publication_attempt_result(
                "r12-base-ok",
                Ok(&PublicationReceipt {
                    external_id: "r12-base-ok".into(),
                    external_check_id: Some("gh-r12-base".into()),
                    published_sha: base_sha.into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: 100,
                }),
                100,
                false,
            )
            .unwrap();
        ledger
            .record_brake_publication_coverage(
                "r12-base-ok",
                Some(tsf_sha),
                &["rust-and-web".into()],
            )
            .unwrap();

        assert!(
            has_verified_live_tsf_check_brake_parity(
                &ledger,
                "shelfarr",
                "mikeacjones/shelfarr",
                50,
                base_sha,
                tsf_sha,
                &req_groups,
            )
            .unwrap(),
            "baseline PR + BaseBranch green MUST pass"
        );

        // 2. Internal base-comparison Brake failure (`policy=ledger_only`, `status=not_required`,
        //    `is_base_comparison=true`) at t=150 MUST NOT falsely trigger base-branch failure!
        ledger
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: "r12-internal-base-cmp-fail".into(),
                project_id: "shelfarr".into(),
                workitem_id: "wi-pr-99".into(),
                run_id: "run-r12-cmp".into(),
                repository: gh_repo.clone(),
                head_sha: base_sha.into(),
                policy: BrakePublicationPolicy::LedgerOnly,
                conclusion: CheckRunConclusion::Failure,
                summary_title: "Gate-5 base_sha comparison".into(),
                summary_markdown: "internal comparison".into(),
                created_at_ms: 150,
                pr_number: None,
                verification_target: Some(VerificationTarget::BaseBranch),
                context_name: Some("tsf/check".into()),
            })
            .unwrap();
        ledger
            .mark_brake_publication_base_comparison("r12-internal-base-cmp-fail", true)
            .unwrap();
        assert!(
            !ledger
                .has_newer_published_base_brake_failure_for_sha(
                    "shelfarr",
                    "mikeacjones/shelfarr",
                    base_sha,
                    100,
                    100,
                    "r12-base-ok",
                )
                .unwrap(),
            "internal base-comparison Brake MUST NOT falsely reject parity"
        );
        assert!(
            has_verified_live_tsf_check_brake_parity(
                &ledger,
                "shelfarr",
                "mikeacjones/shelfarr",
                50,
                base_sha,
                tsf_sha,
                &req_groups,
            )
            .unwrap()
        );

        // 3. Scheduled PostMergeBaseCheck failure stored under `policy=ledger_only` /
        //    `status=not_required` (`is_base_comparison=false`) at t=200 MUST reject parity!
        ledger
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: "r12-post-merge-ledger-only-fail".into(),
                project_id: "shelfarr".into(),
                workitem_id: "base-check-shelfarr-2".into(),
                run_id: "run-r12-base-2".into(),
                repository: gh_repo,
                head_sha: base_sha.into(),
                policy: BrakePublicationPolicy::LedgerOnly,
                conclusion: CheckRunConclusion::Failure,
                summary_title: "Post-merge base_branch Check FAILED".into(),
                summary_markdown: "failed".into(),
                created_at_ms: 200,
                pr_number: None,
                verification_target: Some(VerificationTarget::BaseBranch),
                context_name: Some("tsf/check".into()),
            })
            .unwrap();
        assert!(
            ledger
                .has_newer_published_base_brake_failure_for_sha(
                    "shelfarr",
                    "mikeacjones/shelfarr",
                    base_sha,
                    100,
                    100,
                    "r12-base-ok",
                )
                .unwrap(),
            "scheduled PostMergeBaseCheck ledger_only/not_required failure MUST return true"
        );
        assert!(
            !has_verified_live_tsf_check_brake_parity(
                &ledger,
                "shelfarr",
                "mikeacjones/shelfarr",
                50,
                base_sha,
                tsf_sha,
                &req_groups,
            )
            .unwrap(),
            "scheduled PostMergeBaseCheck ledger_only failure MUST block CI retirement parity"
        );
    }
}
