//! Pure, deterministic Engineering Skills Pack manifest, pure-skill frontmatter/bundle
//! validation, 3-tier skill resolution with protected-skill & embedded-only cold-Brake
//! enforcement, 3-CLI projection targets, and `[runner.lsp_plugins]` `lspServers`-only
//! capability validation (Spec §4.1–§4.5, ADR-0018).
//!
//! Strictly zero-I/O and deterministic (`BTreeMap`/`BTreeSet` only, ADR-0010).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::mcp::AgentTaskRole;

/// Forbidden file names or path prefixes inside any skill bundle (Spec §4.1).
pub const FORBIDDEN_SKILL_FILE_NAMES: &[&str] = &[
    "plugin.json",
    "mcp_config.json",
    "hooks.json",
    "settings.json",
];

/// Forbidden plugin manifest capability keys for `[runner.lsp_plugins]` (Spec §4.5).
pub const FORBIDDEN_LSP_PLUGIN_CAPABILITY_KEYS: &[&str] =
    &["skills", "hooks", "agents", "commands", "mcpServers"];

/// Skill pack tier classification (Spec §4.1–§4.2, ADR-0018).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SkillTier {
    RunnerCore,
    InteractiveEngineering,
    ProtectedOps,
}

impl SkillTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RunnerCore => "runner_core",
            Self::InteractiveEngineering => "interactive_engineering",
            Self::ProtectedOps => "protected_ops",
        }
    }
}

impl fmt::Display for SkillTier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Origin provenance of an embedded skill (Spec §4.1).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum SkillOrigin {
    TsfNative,
    VendoredUpstream,
}

impl SkillOrigin {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TsfNative => "tsf-native",
            Self::VendoredUpstream => "vendored-upstream",
        }
    }
}

/// Source precedence layer from which a skill was resolved (`Embedded < HostOverride < RepoBase`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SkillSourceLayer {
    Embedded,
    HostOverride,
    RepoBase,
}

impl SkillSourceLayer {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Embedded => "embedded",
            Self::HostOverride => "host_override",
            Self::RepoBase => "repo_base",
        }
    }
}

/// Execution context profile governing which skills are eligible and whether overrides are allowed
/// (Spec §1.2, §4.2–§4.4, ADR-0018).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum SkillResolutionProfile {
    AutonomousRun,
    ColdBrake,
    InteractiveHostOnboarding,
    InteractiveRepoOnboarding,
    InteractiveProjectAssist,
    InteractivePipelineAuthoring,
}

impl SkillResolutionProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AutonomousRun => "autonomous_run",
            Self::ColdBrake => "cold_brake",
            Self::InteractiveHostOnboarding => "interactive_host_onboarding",
            Self::InteractiveRepoOnboarding => "interactive_repo_onboarding",
            Self::InteractiveProjectAssist => "interactive_project_assist",
            Self::InteractivePipelineAuthoring => "interactive_pipeline_authoring",
        }
    }

    /// Map an autonomous [`AgentTaskRole`] to its strict [`SkillResolutionProfile`].
    pub const fn from_agent_task_role(role: AgentTaskRole) -> Self {
        if role.is_cold_brake() {
            Self::ColdBrake
        } else {
            Self::AutonomousRun
        }
    }

    /// Return `true` when host and repository overrides are strictly prohibited (cold Brakes).
    pub const fn is_embedded_only(self) -> bool {
        matches!(self, Self::ColdBrake)
    }

    /// Return `true` when base-pinned repository `.tsf/skills/` overrides may be considered.
    pub const fn allows_repo_overrides(self) -> bool {
        matches!(
            self,
            Self::AutonomousRun
                | Self::InteractiveRepoOnboarding
                | Self::InteractiveProjectAssist
                | Self::InteractivePipelineAuthoring
        )
    }

    /// Return `true` when host overrides (`<state_dir>/skills/overrides/`) may be considered.
    pub const fn allows_host_overrides(self) -> bool {
        !self.is_embedded_only()
    }

    /// Return `true` if an embedded skill manifest entry is eligible for projection under `self`.
    pub fn admits_embedded_entry(self, entry: &SkillManifestEntry) -> bool {
        match self {
            Self::ColdBrake => entry.allowed_in_cold_review && entry.tier == SkillTier::RunnerCore,
            Self::AutonomousRun => entry.tier == SkillTier::RunnerCore,
            Self::InteractiveHostOnboarding => matches!(
                entry.id.as_str(),
                "tsf-host-onboarding" | "tsf-troubleshooting" | "wizard"
            ),
            Self::InteractiveRepoOnboarding => {
                matches!(
                    entry.tier,
                    SkillTier::RunnerCore | SkillTier::InteractiveEngineering
                ) || matches!(
                    entry.id.as_str(),
                    "tsf-repo-onboarding" | "tsf-pipeline-authoring"
                )
            }
            Self::InteractiveProjectAssist => {
                matches!(
                    entry.tier,
                    SkillTier::RunnerCore | SkillTier::InteractiveEngineering
                ) || entry.id == "tsf-troubleshooting"
            }
            Self::InteractivePipelineAuthoring => {
                matches!(
                    entry.tier,
                    SkillTier::RunnerCore | SkillTier::InteractiveEngineering
                ) || matches!(
                    entry.id.as_str(),
                    "tsf-pipeline-authoring" | "tsf-troubleshooting"
                )
            }
        }
    }
}

/// CLI harness target determining the isolated-home projection path (Spec §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkillCliTarget {
    Agy,
    Claude,
    Codex,
}

impl SkillCliTarget {
    /// Relative directory under `$ISOLATED_HOME` where skills are projected for this CLI.
    ///
    /// - `agy` -> `.gemini/config/skills`
    /// - `claude` -> `.claude/skills`
    /// - `codex` -> `.agents/skills` (explicitly `$HOME`, NOT `$CODEX_HOME`, per Spec §4.3)
    pub const fn relative_skills_dir(self) -> &'static str {
        match self {
            Self::Agy => ".gemini/config/skills",
            Self::Claude => ".claude/skills",
            Self::Codex => ".agents/skills",
        }
    }
}

/// Single skill entry declared in `skills/manifest.toml` (Spec §4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SkillManifestEntry {
    pub id: String,
    pub path: String,
    pub tier: SkillTier,
    pub version: String,
    pub origin: SkillOrigin,
    pub revision: String,
    pub license: String,
    pub content_sha256: String,
    pub protected: bool,
    pub model_invocable: bool,
    #[serde(default)]
    pub allowed_in_cold_review: bool,
}

/// Root manifest parsed from `skills/manifest.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SkillManifest {
    pub pack_version: String,
    pub skills: Vec<SkillManifestEntry>,
}

/// One regular file inside a pure skill directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillFile {
    pub rel_path: String,
    pub contents: Vec<u8>,
}

/// Complete in-memory representation of a skill directory and its metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillBundle {
    pub entry: SkillManifestEntry,
    pub files: Vec<SkillFile>,
}

/// One resolved skill selected for projection into a disposable Runner or Session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedSkill {
    pub id: String,
    pub source: SkillSourceLayer,
    pub protected: bool,
    pub model_invocable: bool,
    pub entry: SkillManifestEntry,
    pub files: Vec<SkillFile>,
}

/// Non-fatal diagnostic emitted when an override skill is rejected or ignored during resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SkillResolutionWarning {
    pub skill_id: String,
    pub layer: SkillSourceLayer,
    pub reason: String,
}

/// Deterministic output of [`resolve_skills_for_profile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedSkillPack {
    pub profile: SkillResolutionProfile,
    pub skills: Vec<ResolvedSkill>,
    pub warnings: Vec<SkillResolutionWarning>,
}

impl ResolvedSkillPack {
    pub fn get(&self, id: &str) -> Option<&ResolvedSkill> {
        self.skills.iter().find(|s| s.id == id)
    }

    pub fn skill_ids(&self) -> Vec<&str> {
        self.skills.iter().map(|s| s.id.as_str()).collect()
    }
}

/// Parsed pure-skill YAML frontmatter from `SKILL.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSkillFrontmatter {
    pub name: String,
    pub description: String,
    pub disable_model_invocation: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SkillValidationError {
    #[error("invalid skill id '{0}': must be lowercase ASCII kebab-case")]
    InvalidSkillId(String),

    #[error("skill '{0}' is missing required SKILL.md")]
    MissingSkillMd(String),

    #[error("skill '{0}' contains forbidden path '{1}': {2}")]
    ForbiddenFile(String, String, String),

    #[error("skill '{0}' SKILL.md frontmatter error: {1}")]
    InvalidFrontmatter(String, String),
}

/// Return `true` if `id` is valid lowercase kebab-case (`[a-z0-9]`, single interior `-`).
pub fn is_valid_skill_id(id: &str) -> bool {
    if id.is_empty() || id.starts_with('-') || id.ends_with('-') || id.contains("--") {
        return false;
    }
    id.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Parse and strictly validate `SKILL.md` YAML frontmatter (Spec §4.1).
///
/// Enforces:
/// - Leading `---` ... `---` frontmatter block
/// - Lowercase kebab-case `name` strictly matching `expected_id`
/// - Non-empty `description`
/// - Zero `hooks:` key declarations
/// - If `expected_model_invocable` is `Some(flag)`, enforces `disable-model-invocation: true` iff `!flag`.
pub fn validate_skill_frontmatter(
    expected_id: &str,
    skill_md: &str,
    expected_model_invocable: Option<bool>,
) -> Result<ParsedSkillFrontmatter, SkillValidationError> {
    if !is_valid_skill_id(expected_id) {
        return Err(SkillValidationError::InvalidSkillId(
            expected_id.to_string(),
        ));
    }

    let normalized = skill_md.strip_prefix('\u{feff}').unwrap_or(skill_md);
    let mut lines = normalized.lines();
    let Some(first_line) = lines.next() else {
        return Err(SkillValidationError::InvalidFrontmatter(
            expected_id.into(),
            "SKILL.md is empty".into(),
        ));
    };
    if first_line.trim() != "---" {
        return Err(SkillValidationError::InvalidFrontmatter(
            expected_id.into(),
            "SKILL.md must begin with YAML frontmatter delimiter '---'".into(),
        ));
    }

    let mut fm_lines = Vec::new();
    let mut closed = false;
    for line in lines {
        if line.trim() == "---" {
            closed = true;
            break;
        }
        fm_lines.push(line);
    }
    if !closed {
        return Err(SkillValidationError::InvalidFrontmatter(
            expected_id.into(),
            "unterminated YAML frontmatter block (missing closing '---')".into(),
        ));
    }

    let mut name: Option<String> = None;
    let mut description: Option<String> = None;
    let mut disable_model_invocation = false;
    let mut in_description_block = false;

    for raw_line in &fm_lines {
        let trimmed_end = raw_line.trim_end();
        if trimmed_end.trim().is_empty() || trimmed_end.trim_start().starts_with('#') {
            continue;
        }
        let is_indented = raw_line.starts_with(' ') || raw_line.starts_with('\t');
        if is_indented {
            if in_description_block && let Some(desc) = description.as_mut() {
                if !desc.is_empty() {
                    desc.push(' ');
                }
                desc.push_str(trimmed_end.trim());
            }
            continue;
        }

        in_description_block = false;
        let Some((raw_key, raw_val)) = trimmed_end.split_once(':') else {
            return Err(SkillValidationError::InvalidFrontmatter(
                expected_id.into(),
                format!("malformed frontmatter line '{trimmed_end}'"),
            ));
        };
        let key = raw_key.trim();
        let val = unquote_yaml_scalar(raw_val.trim());

        if key.eq_ignore_ascii_case("hooks") {
            return Err(SkillValidationError::InvalidFrontmatter(
                expected_id.into(),
                "frontmatter must not declare 'hooks:'".into(),
            ));
        }

        match key {
            "name" => name = Some(val),
            "description" => {
                if matches!(raw_val.trim(), "|" | ">" | "|-" | ">-") {
                    in_description_block = true;
                    description = Some(String::new());
                } else {
                    description = Some(val);
                }
            }
            "disable-model-invocation" => match val.to_ascii_lowercase().as_str() {
                "true" => disable_model_invocation = true,
                "false" => disable_model_invocation = false,
                other => {
                    return Err(SkillValidationError::InvalidFrontmatter(
                        expected_id.into(),
                        format!(
                            "disable-model-invocation must be boolean true/false, got '{other}'"
                        ),
                    ));
                }
            },
            _ => {}
        }
    }

    let name = name.unwrap_or_default();
    if name != expected_id {
        return Err(SkillValidationError::InvalidFrontmatter(
            expected_id.into(),
            format!("frontmatter name '{name}' must exactly match skill id '{expected_id}'"),
        ));
    }

    let description = description.unwrap_or_default();
    if description.trim().is_empty() {
        return Err(SkillValidationError::InvalidFrontmatter(
            expected_id.into(),
            "frontmatter description must be non-empty".into(),
        ));
    }

    if let Some(model_invocable) = expected_model_invocable {
        let expected_disable = !model_invocable;
        if disable_model_invocation != expected_disable {
            return Err(SkillValidationError::InvalidFrontmatter(
                expected_id.into(),
                format!(
                    "disable-model-invocation={disable_model_invocation} contradicts manifest model_invocable={model_invocable}"
                ),
            ));
        }
    }

    Ok(ParsedSkillFrontmatter {
        name,
        description,
        disable_model_invocation,
    })
}

fn unquote_yaml_scalar(raw: &str) -> String {
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        let inner = &raw[1..raw.len() - 1];
        return inner.replace("\\\"", "\"").replace("\\\\", "\\");
    }
    if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        let inner = &raw[1..raw.len() - 1];
        return inner.replace("''", "'");
    }
    raw.to_string()
}

/// Validate a relative POSIX path inside a skill bundle against traversal and forbidden manifests.
pub fn validate_skill_rel_path(skill_id: &str, rel_path: &str) -> Result<(), SkillValidationError> {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.starts_with('\\')
        || rel_path.contains('\\')
        || rel_path.contains('\0')
    {
        return Err(SkillValidationError::ForbiddenFile(
            skill_id.into(),
            rel_path.into(),
            "must be a clean relative POSIX path".into(),
        ));
    }
    let segments: Vec<&str> = rel_path.split('/').collect();
    for seg in &segments {
        if seg.is_empty() || *seg == "." || *seg == ".." {
            return Err(SkillValidationError::ForbiddenFile(
                skill_id.into(),
                rel_path.into(),
                "must not contain empty, '.', or '..' path segments".into(),
            ));
        }
        if *seg == ".claude-plugin" {
            return Err(SkillValidationError::ForbiddenFile(
                skill_id.into(),
                rel_path.into(),
                ".claude-plugin directory is forbidden inside pure skills".into(),
            ));
        }
    }
    if let Some(file_name) = segments.last()
        && FORBIDDEN_SKILL_FILE_NAMES.contains(file_name)
    {
        return Err(SkillValidationError::ForbiddenFile(
            skill_id.into(),
            rel_path.into(),
            format!("manifest file '{file_name}' is forbidden inside pure skills"),
        ));
    }
    Ok(())
}

/// Validate an entire [`SkillBundle`] (path hygiene, presence of UTF-8 `SKILL.md`, frontmatter).
pub fn validate_skill_bundle(
    bundle: &SkillBundle,
    check_model_invocable_match: bool,
) -> Result<ParsedSkillFrontmatter, SkillValidationError> {
    let id = bundle.entry.id.as_str();
    if !is_valid_skill_id(id) {
        return Err(SkillValidationError::InvalidSkillId(id.to_string()));
    }

    let mut skill_md_bytes: Option<&[u8]> = None;
    for f in &bundle.files {
        validate_skill_rel_path(id, &f.rel_path)?;
        if f.rel_path == "SKILL.md" {
            skill_md_bytes = Some(&f.contents);
        }
    }

    let Some(raw_md) = skill_md_bytes else {
        return Err(SkillValidationError::MissingSkillMd(id.to_string()));
    };
    let text = std::str::from_utf8(raw_md).map_err(|e| {
        SkillValidationError::InvalidFrontmatter(
            id.to_string(),
            format!("SKILL.md is not valid UTF-8: {e}"),
        )
    })?;

    let expected_mi = check_model_invocable_match.then_some(bundle.entry.model_invocable);
    validate_skill_frontmatter(id, text, expected_mi)
}

/// Deterministically resolve the effective skill set for `profile` using strict 3-tier precedence:
///
/// - **Cold Brakes (`SkillResolutionProfile::ColdBrake`)**: Embedded-only (`allowed_in_cold_review`).
///   Host overrides and repo overrides are **never** applied; any supplied override is logged as a
///   rejected warning.
/// - **Non-cold profiles**: `Embedded < HostOverride < RepoBase` with whole-skill replacement by ID.
///   Any override targeting a `protected == true` embedded skill (e.g. `pr`, `tsf-*`) or failing
///   pure-skill validation is rejected and recorded in `warnings`.
pub fn resolve_skills_for_profile(
    profile: SkillResolutionProfile,
    embedded: &[SkillBundle],
    host_overrides: &[SkillBundle],
    repo_overrides: &[SkillBundle],
) -> ResolvedSkillPack {
    let mut warnings = Vec::new();
    let mut protected_ids: BTreeSet<String> = BTreeSet::new();
    let mut resolved_map: BTreeMap<String, ResolvedSkill> = BTreeMap::new();

    for bundle in embedded {
        if bundle.entry.protected {
            protected_ids.insert(bundle.entry.id.clone());
        }
        if !profile.admits_embedded_entry(&bundle.entry) {
            continue;
        }
        let mut sorted_files = bundle.files.clone();
        sorted_files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        resolved_map.insert(
            bundle.entry.id.clone(),
            ResolvedSkill {
                id: bundle.entry.id.clone(),
                source: SkillSourceLayer::Embedded,
                protected: bundle.entry.protected,
                model_invocable: bundle.entry.model_invocable,
                entry: bundle.entry.clone(),
                files: sorted_files,
            },
        );
    }

    let apply_layer = |layer: SkillSourceLayer,
                       candidates: &[SkillBundle],
                       allowed_for_profile: bool,
                       resolved_map: &mut BTreeMap<String, ResolvedSkill>,
                       warnings: &mut Vec<SkillResolutionWarning>| {
        for bundle in candidates {
            let id = &bundle.entry.id;
            if !allowed_for_profile {
                warnings.push(SkillResolutionWarning {
                    skill_id: id.clone(),
                    layer,
                    reason: format!(
                        "{} overrides are prohibited for profile '{}'",
                        layer.as_str(),
                        profile.as_str()
                    ),
                });
                continue;
            }
            if protected_ids.contains(id) {
                warnings.push(SkillResolutionWarning {
                    skill_id: id.clone(),
                    layer,
                    reason: format!(
                        "refused to override protected skill '{id}' from {}",
                        layer.as_str()
                    ),
                });
                continue;
            }
            let parsed = match validate_skill_bundle(bundle, false) {
                Ok(p) => p,
                Err(err) => {
                    warnings.push(SkillResolutionWarning {
                        skill_id: id.clone(),
                        layer,
                        reason: format!("rejected invalid override skill '{id}': {err}"),
                    });
                    continue;
                }
            };
            let mut sorted_files = bundle.files.clone();
            sorted_files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
            let mut entry = bundle.entry.clone();
            entry.protected = false;
            entry.model_invocable = !parsed.disable_model_invocation;
            resolved_map.insert(
                id.clone(),
                ResolvedSkill {
                    id: id.clone(),
                    source: layer,
                    protected: false,
                    model_invocable: entry.model_invocable,
                    entry,
                    files: sorted_files,
                },
            );
        }
    };

    apply_layer(
        SkillSourceLayer::HostOverride,
        host_overrides,
        profile.allows_host_overrides(),
        &mut resolved_map,
        &mut warnings,
    );
    apply_layer(
        SkillSourceLayer::RepoBase,
        repo_overrides,
        profile.allows_repo_overrides(),
        &mut resolved_map,
        &mut warnings,
    );

    ResolvedSkillPack {
        profile,
        skills: resolved_map.into_values().collect(),
        warnings,
    }
}

/// Explicit opt-in `[runner.lsp_plugins]` allowlist permitting ONLY manifest-verified
/// `lspServers`-only plugins (Spec §4.5, ADR-0018).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LspPluginsConfig {
    #[serde(default)]
    pub allowed: Vec<String>,
}

impl LspPluginsConfig {
    /// Validate that every allowed plugin ID is a clean non-empty identifier without duplicates.
    pub fn validate(&self) -> Result<(), String> {
        let mut seen = BTreeSet::new();
        for name in &self.allowed {
            let trimmed = name.trim();
            if trimmed.is_empty() || trimmed != name {
                return Err(format!(
                    "runner.lsp_plugins.allowed entry '{name}' must be non-empty without surrounding whitespace"
                ));
            }
            if trimmed.contains('/')
                || trimmed.contains('\\')
                || trimmed.contains("..")
                || trimmed.contains('\0')
            {
                return Err(format!(
                    "runner.lsp_plugins.allowed entry '{name}' must be a simple plugin identifier"
                ));
            }
            if !seen.insert(trimmed) {
                return Err(format!(
                    "duplicate runner.lsp_plugins.allowed entry '{trimmed}'"
                ));
            }
        }
        Ok(())
    }

    pub fn is_allowed(&self, plugin_name: &str) -> bool {
        self.allowed.iter().any(|p| p == plugin_name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LspPluginValidationError {
    #[error("plugin '{0}' is not listed in [runner.lsp_plugins].allowed")]
    NotAllowlisted(String),

    #[error("plugin '{0}' manifest JSON is invalid: {1}")]
    InvalidJson(String, String),

    #[error("plugin '{0}' declares forbidden capability '{1}' (only lspServers is permitted)")]
    ForbiddenCapability(String, String),
}

/// Validate a plugin's `plugin.json` manifest against Spec §4.5 `lspServers`-only capability rules.
///
/// Rejects any plugin declaring `skills`, `hooks`, `agents`, `commands`, or `mcpServers`
/// (whether non-empty or empty, so capability-bearing plugins are strictly blocked).
pub fn validate_lsp_plugin_manifest_json(
    plugin_name: &str,
    manifest_json: &str,
) -> Result<(), LspPluginValidationError> {
    let val: serde_json::Value = serde_json::from_str(manifest_json)
        .map_err(|e| LspPluginValidationError::InvalidJson(plugin_name.into(), e.to_string()))?;
    let Some(obj) = val.as_object() else {
        return Err(LspPluginValidationError::InvalidJson(
            plugin_name.into(),
            "plugin manifest root must be a JSON object".into(),
        ));
    };

    for &forbidden in FORBIDDEN_LSP_PLUGIN_CAPABILITY_KEYS {
        if obj.contains_key(forbidden) {
            return Err(LspPluginValidationError::ForbiddenCapability(
                plugin_name.into(),
                forbidden.into(),
            ));
        }
    }
    Ok(())
}

/// Validate a plugin against both the explicit [`LspPluginsConfig`] allowlist AND the
/// `lspServers`-only manifest rule.
pub fn validate_allowlisted_lsp_plugin(
    allowlist: &LspPluginsConfig,
    plugin_name: &str,
    manifest_json: &str,
) -> Result<(), LspPluginValidationError> {
    if !allowlist.is_allowed(plugin_name) {
        return Err(LspPluginValidationError::NotAllowlisted(
            plugin_name.into(),
        ));
    }
    validate_lsp_plugin_manifest_json(plugin_name, manifest_json)
}
