//! Pure, deterministic security & monotonicity policy floor for autonomous
//! `.github/workflows/**` edits (ADR-0023, Fix #64).
//!
//! Pure, deterministic, zero I/O, zero `HashMap`/`HashSet`.

use std::collections::{BTreeMap, BTreeSet};

use crate::config::CiAutomationConfig;
use crate::mcp::glob_match;

/// Return `true` when `raw_path` targets `.github/workflows` or any file under it.
pub fn is_workflow_path(raw_path: &str) -> bool {
    let p = normalize_repo_path(raw_path);
    p == ".github/workflows" || p.starts_with(".github/workflows/")
}

/// Return `true` when `raw_path` is a release, publish, or deployment workflow (permanently
/// human-only even when `[ci_automation].enabled = true`).
pub fn is_release_or_deploy_workflow_path(raw_path: &str) -> bool {
    let p = normalize_repo_path(raw_path);
    if !is_workflow_path(p) {
        return false;
    }
    let file_name = p
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let stem = file_name
        .strip_suffix(".yml")
        .or_else(|| file_name.strip_suffix(".yaml"))
        .unwrap_or(&file_name);
    stem == "cd"
        || stem.starts_with("cd-")
        || stem.ends_with("-cd")
        || stem.contains("release")
        || stem.contains("deploy")
        || stem.contains("publish")
        || stem.contains("prod")
        || stem.contains("codeql")
        || stem.contains("security")
}

/// Return `true` iff `raw_path` is allowed by the repository's `[ci_automation]` configuration
/// (enabled, matches `effective_allowed_globs()`, not a release/deploy workflow, and not in
/// `forbidden_workflow_globs`).
pub fn is_workflow_path_allowed_by_config(raw_path: &str, cfg: &CiAutomationConfig) -> bool {
    if !cfg.enabled {
        return false;
    }
    let path = normalize_repo_path(raw_path);
    if !path.starts_with(".github/workflows/")
        || (!path.ends_with(".yml") && !path.ends_with(".yaml"))
    {
        return false;
    }
    if is_release_or_deploy_workflow_path(path) {
        return false;
    }
    if cfg
        .forbidden_workflow_globs
        .iter()
        .any(|g| glob_match(g, path))
    {
        return false;
    }
    cfg.effective_allowed_globs()
        .iter()
        .any(|g| glob_match(g, path))
}

/// Return `true` iff `raw_path` is BOTH allowed by `[ci_automation]` AND explicitly authorized
/// by the workitem's locked `VerificationContract.must_touch_globs` (separation of duties:
/// arbitrary feature PRs cannot silently modify CI workflows).
pub fn is_workflow_path_authorized(
    raw_path: &str,
    cfg: &CiAutomationConfig,
    contract_must_touch_globs: &[String],
) -> bool {
    if !is_workflow_path_allowed_by_config(raw_path, cfg) {
        return false;
    }
    let path = normalize_repo_path(raw_path);
    contract_must_touch_globs.iter().any(|g| {
        let norm_g = normalize_repo_path(g);
        norm_g.starts_with(".github/workflows/") && glob_match(norm_g, path)
    })
}

/// Validate a proposed `.github/workflows/*.yml` edit against the deterministic security and
/// monotonicity policy floor (ADR-0023, Fix #64).
///
/// Checks enforced fail-closed:
/// 1. Workflow path is allowed by `[ci_automation]` and is not a release/deploy workflow.
/// 2. Workflow YAML defines at least one `jobs:` entry (non-empty valid workflow structure).
/// 3. Forbids `pull_request_target` and `workflow_run` triggers.
/// 4. Forbids privilege escalation in top-level or job-level `permissions:` (no newly granted
///    `write` / `write-all` scopes, and cannot strip top-level `permissions:` when base had it).
/// 5. Forbids introducing any `${{ secrets.* }}` reference not already present in `base_yaml`
///    (ignoring `GITHUB_TOKEN`).
/// 6. Requires every non-local `uses:` action/reusable-workflow reference to be pinned to a full
///    40-character hexadecimal commit SHA.
/// 7. Monotonic CI floor: cannot delete any existing job from `base_yaml`, disable an existing job
///    with `if: false`, add `continue-on-error: true` where `base_yaml` did not have it, or weaken
///    existing `run:` commands with newly appended `|| true` / `; true`.
pub fn validate_ci_workflow_policy_diff(
    raw_path: &str,
    base_yaml: Option<&str>,
    head_yaml: &str,
    cfg: &CiAutomationConfig,
) -> Result<(), Vec<String>> {
    let path = normalize_repo_path(raw_path);
    let mut errors = Vec::new();

    if !is_workflow_path_allowed_by_config(path, cfg) {
        errors.push(format!(
            "ForbiddenPath: workflow '{path}' is not permitted under [ci_automation] policy (enabled={}, release/deploy workflows are always excluded)",
            cfg.enabled
        ));
        return Err(errors);
    }

    if head_yaml.trim().is_empty() {
        errors.push(format!(
            "ForbiddenPath: workflow '{path}' must not be empty or deleted"
        ));
        return Err(errors);
    }

    let head = parse_workflow_summary(head_yaml);
    let base = base_yaml.map(parse_workflow_summary);

    if head.jobs.is_empty() {
        errors.push(format!(
            "ForbiddenPath: workflow '{path}' must declare at least one job under 'jobs:'"
        ));
    }

    // 3. Reject dangerous triggers (`pull_request_target`, `workflow_run`).
    for forbidden_trigger in ["pull_request_target", "workflow_run"] {
        if head.triggers.contains(forbidden_trigger) {
            errors.push(format!(
                "ForbiddenPath: workflow '{path}' uses forbidden trigger '{forbidden_trigger}'"
            ));
        }
    }

    // 4. Reject privilege escalation in top-level and job-level `permissions:`.
    if let Some(ref b) = base
        && b.has_top_level_permissions
        && !head.has_top_level_permissions
    {
        errors.push(format!(
            "ForbiddenPath: workflow '{path}' removed top-level 'permissions:' block"
        ));
    }
    for (scope, level) in &head.top_permissions {
        if is_escalated_permission(level) {
            let already_on_base = base
                .as_ref()
                .and_then(|b| b.top_permissions.get(scope))
                .is_some_and(|bl| bl == level);
            if !already_on_base {
                errors.push(format!(
                    "ForbiddenPath: workflow '{path}' grants escalated top-level permission '{scope}: {level}' (must remain read/none)"
                ));
            }
        }
    }
    for (job_id, job) in &head.jobs {
        let base_job = base.as_ref().and_then(|b| b.jobs.get(job_id));
        for (scope, level) in &job.permissions {
            if is_escalated_permission(level) {
                let already_on_base = base_job
                    .and_then(|bj| bj.permissions.get(scope))
                    .is_some_and(|bl| bl == level);
                if !already_on_base {
                    errors.push(format!(
                        "ForbiddenPath: workflow '{path}' job '{job_id}' grants escalated permission '{scope}: {level}' (must remain read/none)"
                    ));
                }
            }
        }
    }

    // 5. Reject any newly introduced `${{ secrets.* }}` reference (ignoring `GITHUB_TOKEN`).
    let base_secrets: BTreeSet<String> = base
        .as_ref()
        .map(|b| b.secrets.clone())
        .unwrap_or_default();
    for secret in &head.secrets {
        if !base_secrets.contains(secret) {
            errors.push(format!(
                "ForbiddenPath: workflow '{path}' introduces new secret reference 'secrets.{secret}'"
            ));
        }
    }

    // 6. Require 40-char SHA-pinned `uses:` for all non-local actions / reusable workflows.
    for uses_ref in &head.uses_refs {
        if !is_sha_pinned_uses(uses_ref) {
            errors.push(format!(
                "ForbiddenPath: workflow '{path}' action reference 'uses: {uses_ref}' must be pinned to a full 40-char hexadecimal commit SHA"
            ));
        }
    }

    // 7. Monotonic CI job floor against `base_yaml`.
    if let Some(ref b) = base {
        for (job_id, base_job) in &b.jobs {
            let Some(head_job) = head.jobs.get(job_id) else {
                errors.push(format!(
                    "ForbiddenPath: workflow '{path}' deletes existing CI job '{job_id}' (monotonic CI floor)"
                ));
                continue;
            };
            if head_job.disabled_by_if_false && !base_job.disabled_by_if_false {
                errors.push(format!(
                    "ForbiddenPath: workflow '{path}' disables existing CI job '{job_id}' via 'if: false'"
                ));
            }
            if head_job.continue_on_error_true_count > base_job.continue_on_error_true_count {
                errors.push(format!(
                    "ForbiddenPath: workflow '{path}' adds 'continue-on-error: true' to existing CI job '{job_id}'"
                ));
            }
            if head_job.swallow_error_run_count > base_job.swallow_error_run_count {
                errors.push(format!(
                    "ForbiddenPath: workflow '{path}' weakens existing CI job '{job_id}' by adding '|| true' / '; true' to a run command"
                ));
            }
        }
    }

    // Also forbid newly added jobs from disabling failures via `continue-on-error: true` or `|| true`
    // only on existing jobs? Wait: check newly added jobs don't have `if: false` silently? No,
    // allow conditional steps in new jobs while keeping the 6 security checks universal.

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn normalize_repo_path(raw: &str) -> &str {
    raw.trim().trim_start_matches("./")
}

fn is_escalated_permission(level: &str) -> bool {
    let l = level.trim().trim_matches(|c| c == '\'' || c == '"').to_ascii_lowercase();
    l == "write" || l == "write-all"
}

fn is_sha_pinned_uses(uses_ref: &str) -> bool {
    let trimmed = uses_ref
        .trim()
        .trim_matches(|c| c == '\'' || c == '"');
    if trimmed.starts_with("./") || trimmed.starts_with("docker://") {
        // Local repo actions are verified as part of the PR tree; docker:// images require @sha256:
        if let Some(rest) = trimmed.strip_prefix("docker://") {
            return rest.contains("@sha256:")
                && rest
                    .rsplit_once("@sha256:")
                    .is_some_and(|(_, hex)| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()));
        }
        return true;
    }
    let Some((_, rev)) = trimmed.rsplit_once('@') else {
        return false;
    };
    rev.len() == 40 && rev.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Debug, Default)]
struct JobSummary {
    permissions: BTreeMap<String, String>,
    disabled_by_if_false: bool,
    continue_on_error_true_count: usize,
    swallow_error_run_count: usize,
}

#[derive(Debug, Default)]
struct WorkflowSummary {
    triggers: BTreeSet<String>,
    has_top_level_permissions: bool,
    top_permissions: BTreeMap<String, String>,
    jobs: BTreeMap<String, JobSummary>,
    uses_refs: Vec<String>,
    secrets: BTreeSet<String>,
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single
                && !in_double
                && (i == 0 || bytes[i - 1].is_ascii_whitespace()) =>
            {
                return &line[..i];
            }
            _ => {}
        }
    }
    line
}

fn extract_secret_refs(raw_yaml: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let bytes = raw_yaml.as_bytes();
    let needle = b"secrets.";
    let mut i = 0usize;
    while i + needle.len() <= bytes.len() {
        if bytes[i..].starts_with(needle) {
            let prev_ok = i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_' || bytes[i - 1] == b'.');
            if prev_ok {
                let start = i + needle.len();
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                {
                    end += 1;
                }
                if end > start {
                    let name = &raw_yaml[start..end];
                    if !name.eq_ignore_ascii_case("GITHUB_TOKEN") {
                        out.insert(name.to_string());
                    }
                    i = end;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

fn parse_workflow_summary(raw_yaml: &str) -> WorkflowSummary {
    let mut summary = WorkflowSummary {
        secrets: extract_secret_refs(raw_yaml),
        ..WorkflowSummary::default()
    };

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum TopSection {
        None,
        On,
        Permissions,
        Jobs,
    }

    let mut top_section = TopSection::None;
    let mut current_job: Option<(String, usize)> = None;
    let mut in_job_permissions: Option<usize> = None;
    let mut in_run_block_indent: Option<usize> = None;

    for raw_line in raw_yaml.lines() {
        let indent = raw_line.bytes().take_while(|&b| b == b' ').count();
        let trimmed_raw = raw_line.trim();
        if trimmed_raw.is_empty() || trimmed_raw.starts_with('#') {
            continue;
        }

        // Track multiline `run: |` / `run: >` blocks for `|| true` detection without confusing
        // YAML keys inside shell scripts.
        if let Some(run_indent) = in_run_block_indent {
            if indent > run_indent {
                if let Some((ref job_id, _)) = current_job
                    && line_swallows_errors(trimmed_raw)
                    && let Some(j) = summary.jobs.get_mut(job_id)
                {
                    j.swallow_error_run_count += 1;
                }
                continue;
            } else {
                in_run_block_indent = None;
            }
        }

        let line = strip_yaml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        // Top-level keys (indent == 0)
        if indent == 0 {
            current_job = None;
            in_job_permissions = None;
            if let Some(rest) = line.strip_prefix("on:").or_else(|| line.strip_prefix("\"on\":")).or_else(|| line.strip_prefix("'on':")) {
                top_section = TopSection::On;
                parse_inline_triggers(rest.trim(), &mut summary.triggers);
            } else if let Some(rest) = line.strip_prefix("permissions:") {
                top_section = TopSection::Permissions;
                summary.has_top_level_permissions = true;
                let val = rest.trim();
                if !val.is_empty() {
                    summary
                        .top_permissions
                        .insert("*".into(), val.to_string());
                }
            } else if line.starts_with("jobs:") {
                top_section = TopSection::Jobs;
            } else {
                top_section = TopSection::None;
            }
            continue;
        }

        match top_section {
            TopSection::On => {
                if indent <= 2 {
                    if let Some(item) = line.strip_prefix("- ") {
                        let ev = item.trim().trim_matches(|c| c == '\'' || c == '"');
                        if !ev.is_empty() {
                            summary.triggers.insert(ev.to_string());
                        }
                    } else if let Some((key, _)) = line.split_once(':') {
                        let ev = key.trim().trim_matches(|c| c == '\'' || c == '"');
                        if !ev.is_empty() {
                            summary.triggers.insert(ev.to_string());
                        }
                    }
                }
            }
            TopSection::Permissions => {
                if let Some((scope, level)) = line.split_once(':') {
                    let s = scope.trim().trim_matches(|c| c == '\'' || c == '"');
                    let l = level.trim().trim_matches(|c| c == '\'' || c == '"');
                    if !s.is_empty() && !l.is_empty() {
                        summary.top_permissions.insert(s.to_string(), l.to_string());
                    }
                }
            }
            TopSection::Jobs => {
                // Close job permissions block if dedented
                if let Some(perm_indent) = in_job_permissions
                    && indent <= perm_indent
                {
                    in_job_permissions = None;
                }

                // Direct child of `jobs:` (indent == 2, or first observed job indent)
                let is_new_job = match &current_job {
                    None => line.ends_with(':') && !line.starts_with("- "),
                    Some((_, job_indent)) => {
                        indent == *job_indent && !line.starts_with("- ") && line.contains(':')
                    }
                };
                if is_new_job
                    && let Some((key, _)) = line.split_once(':')
                {
                    let job_id = key
                        .trim()
                        .trim_matches(|c| c == '\'' || c == '"')
                        .to_string();
                    if !job_id.is_empty() {
                        summary.jobs.entry(job_id.clone()).or_default();
                        current_job = Some((job_id, indent));
                        in_job_permissions = None;
                        continue;
                    }
                }

                let Some((ref job_id, job_indent)) = current_job else {
                    continue;
                };

                if let Some(perm_indent) = in_job_permissions
                    && indent > perm_indent
                {
                    if let Some((scope, level)) = line.split_once(':') {
                        let s = scope.trim().trim_matches(|c| c == '\'' || c == '"');
                        let l = level.trim().trim_matches(|c| c == '\'' || c == '"');
                        if !s.is_empty() && !l.is_empty()
                            && let Some(j) = summary.jobs.get_mut(job_id)
                        {
                            j.permissions.insert(s.to_string(), l.to_string());
                        }
                    }
                    continue;
                }

                let normalized_step_line = line.strip_prefix("- ").map(str::trim).unwrap_or(line);

                if let Some(rest) = normalized_step_line.strip_prefix("permissions:") {
                    let val = rest.trim();
                    if val.is_empty() {
                        in_job_permissions = Some(indent);
                    } else if let Some(j) = summary.jobs.get_mut(job_id) {
                        j.permissions.insert("*".into(), val.to_string());
                    }
                } else if let Some(rest) = normalized_step_line.strip_prefix("uses:") {
                    let val = rest.trim();
                    if !val.is_empty() {
                        summary.uses_refs.push(val.to_string());
                    }
                } else if let Some(rest) = normalized_step_line.strip_prefix("continue-on-error:") {
                    let val = rest.trim().trim_matches(|c| c == '\'' || c == '"');
                    if val.eq_ignore_ascii_case("true")
                        && let Some(j) = summary.jobs.get_mut(job_id)
                    {
                        j.continue_on_error_true_count += 1;
                    }
                } else if indent == job_indent + 2
                    && let Some(rest) = line.strip_prefix("if:")
                {
                    let val = rest
                        .trim()
                        .trim_matches(|c| c == '\'' || c == '"')
                        .replace(' ', "")
                        .to_ascii_lowercase();
                    if (val == "false" || val == "${{false}}")
                        && let Some(j) = summary.jobs.get_mut(job_id)
                    {
                        j.disabled_by_if_false = true;
                    }
                } else if let Some(rest) = normalized_step_line.strip_prefix("run:") {
                    let val = rest.trim();
                    if matches!(val, "|" | "|-" | "|+" | ">" | ">-" | ">+") {
                        in_run_block_indent = Some(indent);
                    } else if line_swallows_errors(val)
                        && let Some(j) = summary.jobs.get_mut(job_id)
                    {
                        j.swallow_error_run_count += 1;
                    }
                }
            }
            TopSection::None => {}
        }
    }

    summary
}

fn parse_inline_triggers(rest: &str, triggers: &mut BTreeSet<String>) {
    if rest.is_empty() {
        return;
    }
    if let Some(inner) = rest.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        for part in inner.split(',') {
            let ev = part.trim().trim_matches(|c| c == '\'' || c == '"');
            if !ev.is_empty() {
                triggers.insert(ev.to_string());
            }
        }
    } else if !rest.starts_with('{') {
        let ev = rest.trim().trim_matches(|c| c == '\'' || c == '"');
        if !ev.is_empty() {
            triggers.insert(ev.to_string());
        }
    } else if let Some(inner) = rest.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        for part in inner.split(',') {
            if let Some((k, _)) = part.split_once(':') {
                let ev = k.trim().trim_matches(|c| c == '\'' || c == '"');
                if !ev.is_empty() {
                    triggers.insert(ev.to_string());
                }
            }
        }
    }
}

fn line_swallows_errors(cmd_line: &str) -> bool {
    let trimmed = cmd_line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return false;
    }
    // Check common error-swallowing suffixes on test/check commands (`|| true`, `; true`, `|| :`).
    let normalized: String = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
    normalized.ends_with("|| true")
        || normalized.ends_with("; true")
        || normalized.ends_with("|| :")
        || normalized.contains("|| true;")
        || normalized.contains("|| true &&")
}
