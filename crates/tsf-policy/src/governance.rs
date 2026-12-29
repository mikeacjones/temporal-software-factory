//! Pure, deterministic Project Constitution & Governance Policy evaluator (ADR-0024, Fix #65).
//!
//! Enforces:
//! 1. Immutable repository license files (`LICENSE*`, `COPYING`, or `protected_license_files`).
//! 2. Deterministic SPDX dependency license expression evaluation (`OR`, `AND`, `/`, `(...)`).
//! 3. Lockfile/manifest diff -> third-party attribution notice file (`THIRD_PARTY_NOTICES.md`)
//!    coverage across SwiftPM (`Package.resolved`), Cargo (`Cargo.lock`), Blood (`package.lock`),
//!    Zig (`build.zig.zon`), npm (`package-lock.json`), and pnpm (`pnpm-lock.yaml`).
//! 4. Local `[[checks]]` vs. GitHub Actions CI workflow parity (`enforce_ci_parity = true`).
//!
//! Pure, deterministic, zero I/O, zero `HashMap`/`HashSet`.

use std::collections::{BTreeMap, BTreeSet};

use crate::config::{CheckStepConfig, CheckTier, GovernanceConfig};
use crate::mcp::glob_match;

/// One lockfile or manifest file's `(base_content, head_content)` pair for governance auditing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GovernanceFileDiff {
    pub path: String,
    pub base_content: Option<String>,
    pub head_content: Option<String>,
}

/// Pure host-provided snapshot evaluated by [`evaluate_governance_audit`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GovernanceAuditInput {
    /// Repository-relative paths changed in `base_sha..head_sha`.
    pub changed_paths: Vec<String>,
    /// Diff snapshots for changed dependency manifests / lockfiles.
    pub modified_manifests: Vec<GovernanceFileDiff>,
    /// Current head contents of `cfg.notices_file`, if present in the PR tree.
    pub notices_file_content: Option<String>,
    /// Active `[[checks]]` declared in `tsf.toml` (for CI parity auditing).
    pub checks: Vec<CheckStepConfig>,
    /// Current head contents of `cfg.effective_ci_parity_workflow_path()`, if present.
    pub ci_workflow_content: Option<String>,
}

/// Structured result of deterministic `[governance]` auditing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GovernanceAuditResult {
    /// Violations that must fail closed with `FaultCode::ForbiddenPath` (e.g., tampering with
    /// protected repository `LICENSE` files).
    pub forbidden_path_errors: Vec<String>,
    /// Actionable compliance violations that fail `tsf/check` so `Rework` can fix attribution
    /// notices, remove disallowed dependencies, or update CI parity.
    pub compliance_errors: Vec<String>,
    /// Newly added dependency names discovered across modified lockfiles.
    pub newly_added_dependencies: Vec<String>,
}

impl GovernanceAuditResult {
    pub fn is_ok(&self) -> bool {
        self.forbidden_path_errors.is_empty() && self.compliance_errors.is_empty()
    }

    pub fn all_errors(&self) -> Vec<String> {
        let mut out = self.forbidden_path_errors.clone();
        out.extend(self.compliance_errors.iter().cloned());
        out
    }
}

fn normalize_path(raw: &str) -> &str {
    raw.trim().trim_start_matches("./")
}

/// Reject any modification or deletion of repository license files protected by `[governance]`.
pub fn validate_protected_license_paths(
    changed_paths: &[String],
    cfg: &GovernanceConfig,
) -> Result<(), Vec<String>> {
    let protected = cfg.effective_protected_license_files();
    if protected.is_empty() {
        return Ok(());
    }
    let mut errors = Vec::new();
    for raw in changed_paths {
        let path = normalize_path(raw);
        if protected
            .iter()
            .any(|g| glob_match(normalize_path(g), path))
        {
            errors.push(format!(
                "ForbiddenPath: '{path}' is a protected project license file under [governance] (project license changes require human operator approval)"
            ));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Return `true` when `path` matches `[governance]`'s monitored dependency manifest / lockfile globs.
pub fn is_monitored_dependency_manifest(path: &str, cfg: &GovernanceConfig) -> bool {
    let norm = normalize_path(path);
    cfg.effective_dependency_manifest_globs()
        .iter()
        .any(|g| glob_match(normalize_path(g), norm))
}

/// Evaluate an SPDX license expression (supporting `OR`, `AND`, legacy `/`, `WITH`, and parentheses)
/// against a human-declared allowlist of SPDX identifiers (case-insensitive).
pub fn evaluate_spdx_expression(expr: &str, allowed_licenses: &[String]) -> Result<(), String> {
    let trimmed = expr.trim().trim_matches(|c| c == '"' || c == '\'');
    if trimmed.is_empty() {
        return Err("empty SPDX license expression".into());
    }
    if allowed_licenses.is_empty() {
        return Ok(());
    }
    let allowed_lower: BTreeSet<String> = allowed_licenses
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if allowed_lower.is_empty() {
        return Ok(());
    }

    let tokens = tokenize_spdx(trimmed)?;
    if tokens.is_empty() {
        return Err(format!("empty SPDX license expression '{trimmed}'"));
    }
    let mut pos = 0usize;
    let outcome = parse_spdx_or(&tokens, &mut pos, &allowed_lower)?;
    if pos != tokens.len() {
        return Err(format!(
            "unexpected trailing SPDX token '{}' in '{trimmed}'",
            tokens[pos]
        ));
    }
    match outcome {
        Ok(()) => Ok(()),
        Err(disallowed) => Err(format!(
            "SPDX license '{trimmed}' is not permitted by [governance].allowed_dependency_licenses ({disallowed})"
        )),
    }
}

fn tokenize_spdx(input: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let flush = |cur: &mut String, out: &mut Vec<String>| {
        if !cur.is_empty() {
            out.push(std::mem::take(cur));
        }
    };
    for ch in input.chars() {
        match ch {
            '(' | ')' => {
                flush(&mut current, &mut tokens);
                tokens.push(ch.to_string());
            }
            '/' => {
                flush(&mut current, &mut tokens);
                tokens.push("OR".to_string());
            }
            c if c.is_ascii_whitespace() => {
                flush(&mut current, &mut tokens);
            }
            c => current.push(c),
        }
    }
    flush(&mut current, &mut tokens);
    Ok(tokens)
}

fn parse_spdx_or(
    tokens: &[String],
    pos: &mut usize,
    allowed_lower: &BTreeSet<String>,
) -> Result<Result<(), String>, String> {
    let mut lhs = parse_spdx_and(tokens, pos, allowed_lower)?;
    while *pos < tokens.len() && tokens[*pos].eq_ignore_ascii_case("OR") {
        *pos += 1;
        let rhs = parse_spdx_and(tokens, pos, allowed_lower)?;
        lhs = match (lhs, rhs) {
            (Ok(()), _) | (_, Ok(())) => Ok(()),
            (Err(a), Err(b)) => Err(format!("{a}; {b}")),
        };
    }
    Ok(lhs)
}

fn parse_spdx_and(
    tokens: &[String],
    pos: &mut usize,
    allowed_lower: &BTreeSet<String>,
) -> Result<Result<(), String>, String> {
    let mut lhs = parse_spdx_atom(tokens, pos, allowed_lower)?;
    while *pos < tokens.len() && tokens[*pos].eq_ignore_ascii_case("AND") {
        *pos += 1;
        let rhs = parse_spdx_atom(tokens, pos, allowed_lower)?;
        lhs = match (lhs, rhs) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(a), Ok(())) => Err(a),
            (Ok(()), Err(b)) => Err(b),
            (Err(a), Err(b)) => Err(format!("{a}; {b}")),
        };
    }
    Ok(lhs)
}

fn parse_spdx_atom(
    tokens: &[String],
    pos: &mut usize,
    allowed_lower: &BTreeSet<String>,
) -> Result<Result<(), String>, String> {
    if *pos >= tokens.len() {
        return Err("unexpected end of SPDX license expression".into());
    }
    if tokens[*pos] == "(" {
        *pos += 1;
        let inner = parse_spdx_or(tokens, pos, allowed_lower)?;
        if *pos >= tokens.len() || tokens[*pos] != ")" {
            return Err("unclosed '(' in SPDX license expression".into());
        }
        *pos += 1;
        return Ok(inner);
    }
    let id = tokens[*pos].clone();
    if id == ")" || id.eq_ignore_ascii_case("OR") || id.eq_ignore_ascii_case("AND") {
        return Err(format!("unexpected SPDX token '{id}'"));
    }
    *pos += 1;

    // Support `Apache-2.0 WITH LLVM-exception` as a single compound SPDX license ID.
    let full_id = if *pos + 1 < tokens.len() && tokens[*pos].eq_ignore_ascii_case("WITH") {
        *pos += 1;
        let exc = tokens[*pos].clone();
        *pos += 1;
        format!("{id} WITH {exc}")
    } else {
        id
    };

    let lower = full_id.to_ascii_lowercase();
    if lower == "none" || lower == "noassertion" || lower == "unknown" {
        return Ok(Err(format!("disallowed unspecified license '{full_id}'")));
    }
    if allowed_lower.contains(&lower) {
        Ok(Ok(()))
    } else {
        Ok(Err(format!("'{full_id}' not in allowlist")))
    }
}

/// Deterministically extract third-party package identifiers from supported lockfiles/manifests.
pub fn extract_lockfile_packages(raw_path: &str, content: &str) -> BTreeSet<String> {
    let path = normalize_path(raw_path);
    let file_name = path.rsplit('/').next().unwrap_or(path);
    match file_name {
        "Package.resolved" => extract_swift_package_resolved(content),
        "Cargo.lock" => extract_cargo_lock_packages(content),
        "package.lock" => extract_blood_package_lock(content),
        "build.zig.zon" => extract_zig_zon_dependencies(content),
        "package-lock.json" => extract_npm_package_lock(content),
        "pnpm-lock.yaml" => extract_pnpm_lock_packages(content),
        _ => BTreeSet::new(),
    }
}

fn extract_swift_package_resolved(content: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Ok(val) = serde_json::from_str::<serde_json::Value>(content) else {
        return out;
    };
    // SwiftPM v2/v3: `{ "pins": [ { "identity": "...", "location": "..." } ] }`
    if let Some(pins) = val.get("pins").and_then(|v| v.as_array()) {
        for pin in pins {
            if let Some(id) = pin
                .get("identity")
                .or_else(|| pin.get("package"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                out.insert(id.to_string());
            }
        }
    }
    // SwiftPM v1: `{ "object": { "pins": [ { "package": "..." } ] } }`
    if let Some(pins) = val
        .get("object")
        .and_then(|o| o.get("pins"))
        .and_then(|v| v.as_array())
    {
        for pin in pins {
            if let Some(pkg) = pin
                .get("package")
                .or_else(|| pin.get("identity"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                out.insert(pkg.to_string());
            }
        }
    }
    out
}

fn extract_cargo_lock_packages(content: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut in_pkg = false;
    let mut current_name: Option<String> = None;
    let mut has_source = false;

    let flush = |name: &mut Option<String>, sourced: &mut bool, out: &mut BTreeSet<String>| {
        if *sourced
            && let Some(n) = name.take()
        {
            out.insert(n);
        } else {
            *name = None;
        }
        *sourced = false;
    };

    for raw in content.lines() {
        let line = raw.trim();
        if line == "[[package]]" {
            flush(&mut current_name, &mut has_source, &mut out);
            in_pkg = true;
            continue;
        }
        if line.starts_with('[') {
            flush(&mut current_name, &mut has_source, &mut out);
            in_pkg = false;
            continue;
        }
        if !in_pkg {
            continue;
        }
        if let Some(rest) = line.strip_prefix("name")
            && let Some((_, val)) = rest.split_once('=')
        {
            let n = val.trim().trim_matches('"').trim();
            if !n.is_empty() {
                current_name = Some(n.to_string());
            }
        } else if line.starts_with("source") && line.contains('=') {
            // Only external packages carry a `source = "..."` line in Cargo.lock (workspace crates omit it).
            has_source = true;
        }
    }
    flush(&mut current_name, &mut has_source, &mut out);
    out
}

fn extract_blood_package_lock(content: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let trimmed = content.trim();
    if trimmed.starts_with('{')
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed)
    {
        if let Some(pkgs) = val.get("packages").and_then(|v| v.as_object()) {
            for k in pkgs.keys() {
                if !k.trim().is_empty() {
                    out.insert(k.trim().to_string());
                }
            }
        } else if let Some(pkgs) = val.get("packages").and_then(|v| v.as_array()) {
            for p in pkgs {
                if let Some(n) = p.get("name").and_then(|v| v.as_str()) {
                    out.insert(n.trim().to_string());
                }
            }
        }
        return out;
    }
    // Blood native `Lock { deps: [ LockedDep { name: "verify" ... } ] }` syntax
    if trimmed.contains("LockedDep") {
        let mut in_locked_dep = false;
        for raw in content.lines() {
            let line = raw.trim();
            if line.starts_with("LockedDep") {
                in_locked_dep = true;
                continue;
            }
            if in_locked_dep && line.starts_with('}') {
                in_locked_dep = false;
                continue;
            }
            if in_locked_dep
                && let Some(rest) = line.strip_prefix("name:")
            {
                let n = rest.trim().trim_end_matches(',').trim_matches('"').trim_matches('\'').trim();
                if !n.is_empty() {
                    out.insert(n.to_string());
                }
            }
        }
        return out;
    }
    // TOML-like `[[package]]` / `[packages.<name>]`
    let mut in_pkg = false;
    for raw in content.lines() {
        let line = raw.trim();
        if line == "[[package]]" || line == "[[packages]]" {
            in_pkg = true;
            continue;
        }
        if let Some(inner) = line
            .strip_prefix("[packages.")
            .and_then(|s| s.strip_suffix(']'))
        {
            let name = inner.trim().trim_matches('"').trim_matches('\'');
            if !name.is_empty() {
                out.insert(name.to_string());
            }
            in_pkg = false;
            continue;
        }
        if line.starts_with('[') {
            in_pkg = false;
            continue;
        }
        if in_pkg
            && let Some(rest) = line.strip_prefix("name")
            && let Some((_, val)) = rest.split_once('=')
        {
            let n = val.trim().trim_matches('"').trim_matches('\'').trim();
            if !n.is_empty() {
                out.insert(n.to_string());
            }
        }
    }
    out
}

fn extract_zig_zon_dependencies(content: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Some(dep_idx) = content.find(".dependencies") else {
        return out;
    };
    let rest = &content[dep_idx..];
    let Some(brace_rel) = rest.find('{') else {
        return out;
    };
    let mut depth = 0i32;
    for line in rest[brace_rel..].lines() {
        let code = line.split("//").next().unwrap_or("");
        let trimmed = code.trim();
        if depth == 1
            && let Some(after_dot) = trimmed.strip_prefix('.')
            && let Some((key, rhs)) = after_dot.split_once('=')
            && rhs.contains('{')
        {
            let name = key
                .trim()
                .trim_start_matches('@')
                .trim_matches('"')
                .trim();
            if !name.is_empty() {
                out.insert(name.to_string());
            }
        }
        for ch in code.chars() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth <= 0 {
                        return out;
                    }
                }
                _ => {}
            }
        }
    }
    out
}

fn extract_npm_package_lock(content: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Ok(val) = serde_json::from_str::<serde_json::Value>(content) else {
        return out;
    };
    if let Some(pkgs) = val.get("packages").and_then(|v| v.as_object()) {
        for key in pkgs.keys() {
            if let Some(name) = key.rsplit("node_modules/").next()
                && !key.is_empty()
                && !name.is_empty()
                && key.contains("node_modules/")
            {
                out.insert(name.to_string());
            }
        }
    }
    if out.is_empty()
        && let Some(deps) = val.get("dependencies").and_then(|v| v.as_object())
    {
        for key in deps.keys() {
            if !key.is_empty() {
                out.insert(key.clone());
            }
        }
    }
    out
}

fn extract_pnpm_lock_packages(content: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut in_packages = false;
    for raw in content.lines() {
        if !raw.starts_with(' ') && !raw.starts_with('\t') {
            in_packages = raw.trim() == "packages:";
            continue;
        }
        if !in_packages {
            continue;
        }
        let indent = raw.bytes().take_while(|b| *b == b' ').count();
        if indent == 2 {
            let trimmed = raw.trim();
            if let Some((key, _)) = trimmed.split_once(':') {
                let clean = key
                    .trim()
                    .trim_matches('\'')
                    .trim_matches('"')
                    .trim_start_matches('/');
                // Strip `@version` suffix while keeping scoped `@scope/pkg` prefix.
                let pkg_name = if let Some(rest) = clean.strip_prefix('@') {
                    match rest.find('@') {
                        Some(idx) => &clean[..idx + 1],
                        None => clean,
                    }
                } else {
                    clean.split('@').next().unwrap_or(clean)
                };
                if !pkg_name.is_empty() {
                    out.insert(pkg_name.to_string());
                }
            }
        }
    }
    out
}

/// Extract `(subject_label, spdx_expression)` pairs declared in a notices markdown file
/// (e.g., `THIRD_PARTY_NOTICES.md`) using `License: <expr>` or `SPDX-License-Identifier: <expr>`
/// lines under headings.
pub fn extract_notices_declared_licenses(notices_content: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut current_heading = String::from("THIRD_PARTY_NOTICES");
    for raw in notices_content.lines() {
        let line = raw.trim();
        if line.starts_with('#') {
            let heading = line.trim_start_matches('#').trim();
            if !heading.is_empty() {
                current_heading = heading.to_string();
            }
            continue;
        }
        let stripped = line
            .trim_start_matches('-')
            .trim_start_matches('*')
            .trim()
            .replace("**", "");
        for prefix in ["License:", "SPDX-License-Identifier:", "SPDX:"] {
            if let Some(idx) = stripped
                .to_ascii_lowercase()
                .find(&prefix.to_ascii_lowercase())
                && (idx == 0 || stripped.as_bytes()[idx - 1].is_ascii_whitespace())
            {
                let raw_val = stripped[idx + prefix.len()..].trim();
                let val = raw_val
                    .trim_matches('`')
                    .trim_matches('"')
                    .trim_matches('\'')
                    .split(" — ")
                    .next()
                    .unwrap_or(raw_val)
                    .trim();
                if !val.is_empty() {
                    out.push((current_heading.clone(), val.to_string()));
                }
                break;
            }
        }
    }
    out
}

/// Extract canonical `executable [subcommand]` signatures from a `tsf.toml` check command
/// for CI parity matching (e.g., `"blood test --skip-tag core-ffi"` -> `"blood test"`).
fn extract_check_command_signature(cmd: &str) -> Option<String> {
    let first_segment = cmd.split("&&").next().unwrap_or(cmd).trim();
    let tokens: Vec<&str> = first_segment
        .split_whitespace()
        .skip_while(|tok| tok.contains('=') && !tok.starts_with('-'))
        .collect();
    let first = *tokens.first()?;
    if first.starts_with("if") || first == "true" || first == ":" {
        return None;
    }
    let second = tokens
        .get(1)
        .copied()
        .filter(|t| !t.starts_with('-'));
    Some(match second {
        Some(sub) => format!("{first} {sub}"),
        None => first.to_string(),
    })
}

/// Extract active `run:` command lines from a GitHub Actions workflow YAML (ignoring comments).
fn extract_workflow_run_text(workflow_yaml: &str) -> String {
    let mut buf = String::new();
    let mut in_block_run_indent: Option<usize> = None;
    for raw in workflow_yaml.lines() {
        let indent = raw.bytes().take_while(|b| *b == b' ').count();
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(block_indent) = in_block_run_indent {
            if indent > block_indent {
                buf.push_str(trimmed);
                buf.push('\n');
                continue;
            }
            in_block_run_indent = None;
        }
        let body = trimmed.strip_prefix("- ").unwrap_or(trimmed).trim();
        if let Some(after) = body.strip_prefix("run:") {
            let val = after.trim();
            if val == "|" || val == "|-" || val == "|+" || val == ">" || val == ">-" {
                in_block_run_indent = Some(indent);
            } else if !val.is_empty() {
                buf.push_str(val);
                buf.push('\n');
            }
        }
    }
    buf
}

/// Verify that every non-exempt, non-simulator `[[checks]]` step declared in `tsf.toml` is
/// represented in the repository's CI workflow when `[governance].enforce_ci_parity = true`.
pub fn validate_ci_parity(
    checks: &[CheckStepConfig],
    workflow_path: &str,
    workflow_yaml: Option<&str>,
    cfg: &GovernanceConfig,
) -> Vec<String> {
    if !cfg.enforce_ci_parity {
        return Vec::new();
    }
    let Some(yaml) = workflow_yaml.filter(|s| !s.trim().is_empty()) else {
        return vec![format!(
            "Governance CI parity: [governance].enforce_ci_parity = true but workflow '{workflow_path}' is missing or empty"
        )];
    };
    let run_text = extract_workflow_run_text(yaml);
    let exempt: BTreeSet<&str> = cfg
        .ci_parity_exempt_checks
        .iter()
        .map(|s| s.trim())
        .collect();
    let mut errors = Vec::new();
    for check in checks {
        if check.tier == CheckTier::Simulator || exempt.contains(check.name.as_str()) {
            continue;
        }
        let Some(sig) = extract_check_command_signature(&check.cmd) else {
            continue;
        };
        if !run_text.contains(&sig) {
            errors.push(format!(
                "Governance CI parity: check '{}' (`{sig}`) from tsf.toml is not invoked in '{workflow_path}'",
                check.name
            ));
        }
    }
    errors
}

/// Run the full deterministic `[governance]` audit against host-inspected repository blobs.
pub fn evaluate_governance_audit(
    input: &GovernanceAuditInput,
    cfg: &GovernanceConfig,
) -> GovernanceAuditResult {
    let mut result = GovernanceAuditResult::default();
    if !cfg.is_active() {
        return result;
    }

    // 1. Immutable project license files (`ForbiddenPath`).
    if let Err(errs) = validate_protected_license_paths(&input.changed_paths, cfg) {
        result.forbidden_path_errors.extend(errs);
    }

    let exceptions_lower: BTreeSet<String> = cfg
        .allowed_dependency_exceptions
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    // 2. Lockfile / manifest diff -> newly added third-party dependencies -> `notices_file` check.
    let mut added_by_manifest: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for diff in &input.modified_manifests {
        if !is_monitored_dependency_manifest(&diff.path, cfg) {
            continue;
        }
        let base_pkgs = diff
            .base_content
            .as_deref()
            .map(|c| extract_lockfile_packages(&diff.path, c))
            .unwrap_or_default();
        let head_pkgs = diff
            .head_content
            .as_deref()
            .map(|c| extract_lockfile_packages(&diff.path, c))
            .unwrap_or_default();
        let added: Vec<String> = head_pkgs
            .difference(&base_pkgs)
            .filter(|pkg| !exceptions_lower.contains(&pkg.to_ascii_lowercase()))
            .cloned()
            .collect();
        if !added.is_empty() {
            for pkg in &added {
                if !result.newly_added_dependencies.contains(pkg) {
                    result.newly_added_dependencies.push(pkg.clone());
                }
            }
            added_by_manifest.insert(diff.path.clone(), added);
        }
    }

    if let Some(notices_path) = cfg
        .notices_file
        .as_deref()
        .map(normalize_path)
        .filter(|s| !s.is_empty())
    {
        if !added_by_manifest.is_empty() {
            match input.notices_file_content.as_deref() {
                None => {
                    result.compliance_errors.push(format!(
                        "Governance notices: newly added dependencies ({}) require attribution in '{notices_path}', which does not exist",
                        result.newly_added_dependencies.join(", ")
                    ));
                }
                Some(notices) => {
                    let notices_lower = notices.to_ascii_lowercase();
                    for (manifest, pkgs) in &added_by_manifest {
                        for pkg in pkgs {
                            if !notices_lower.contains(&pkg.to_ascii_lowercase()) {
                                result.compliance_errors.push(format!(
                                    "Governance notices: newly added dependency '{pkg}' in '{manifest}' is missing from '{notices_path}'"
                                ));
                            }
                        }
                    }
                }
            }
        }

        // 3. SPDX license allowlist validation on every license declared in `notices_file`.
        if !cfg.allowed_dependency_licenses.is_empty()
            && let Some(notices) = input.notices_file_content.as_deref()
        {
            for (heading, spdx_expr) in extract_notices_declared_licenses(notices) {
                let heading_lower = heading.to_ascii_lowercase();
                if exceptions_lower
                    .iter()
                    .any(|exc| heading_lower.contains(exc.as_str()))
                {
                    continue;
                }
                if let Err(err) =
                    evaluate_spdx_expression(&spdx_expr, &cfg.allowed_dependency_licenses)
                {
                    result.compliance_errors.push(format!(
                        "Governance license ({notices_path} / '{heading}'): {err}"
                    ));
                }
            }
        }
    }

    // 4. CI-vs-`tsf.toml` parity enforcement.
    if cfg.enforce_ci_parity {
        let wf_path = cfg.effective_ci_parity_workflow_path();
        result.compliance_errors.extend(validate_ci_parity(
            &input.checks,
            wf_path,
            input.ci_workflow_content.as_deref(),
            cfg,
        ));
    }

    result
}
