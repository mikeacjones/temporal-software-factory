use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use schemars::{JsonSchema, schema_for};
use serde::{Deserialize, Serialize};

use super::{ConfigError, HOST_MAX_TIMEOUT_MINUTES, ProjectEntry, ScheduledTicketPolicy};
use crate::execution_plan::{
    ResourceTier, RunnerArch, RunnerCapability, RunnerOs, RunnerRequirements,
    portable_requirements_from_v1_pool, portable_requirements_from_v1_runner,
};

/// Repository-owned `.tsf.toml` v1/v2 configuration (working repositories only;
/// never placed in `public_release` repositories, ADR-0011, ADR-0021).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RepoConfig {
    pub version: u32,
    pub runner: RunnerConfig,
    #[serde(default)]
    pub git: GitConfig,
    #[serde(default)]
    pub preflight: Option<PreflightConfig>,
    #[serde(default)]
    pub simulator: Option<SimulatorConfig>,
    #[serde(default)]
    pub checks: Vec<CheckStepConfig>,
    /// Ordered Check groups supported in `.tsf.toml` `version = 2` (Spec §3.2, ADR-0021).
    /// Each group runs atomically on one admitted Runner as a single Run.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub check_groups: Vec<CheckGroupConfig>,
    #[serde(default)]
    pub adversarial: Option<AdversarialConfig>,
    #[serde(default)]
    pub evidence: Option<EvidenceConfig>,
    #[serde(default)]
    pub triage: TriageConfig,
    #[serde(default)]
    pub climbs: Vec<ClimbConfig>,
    #[serde(default)]
    pub perf_guards: Vec<PerfGuardConfig>,
    #[serde(default)]
    pub perf_optimize: Option<PerfOptimizeConfig>,
    #[serde(default)]
    pub schedules: Vec<ScheduleConfig>,
    /// Optional per-stage/role model configuration (`[models]`), read strictly from trusted
    /// default-branch `base_sha` and overridable per-project in `projects.toml`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub models: Option<crate::harness::StageModelsConfig>,
    /// Opt-in policy governing autonomous `.github/workflows/**` edits (ADR-0023, Fix #64).
    #[serde(default)]
    pub ci_automation: CiAutomationConfig,
    /// Declarative project constitution governing license protection, SPDX dependency allowlists,
    /// attribution notices, and CI-vs-`tsf.toml` parity (ADR-0024, Fix #65).
    #[serde(default)]
    pub governance: GovernanceConfig,
    /// Opt-in cross-ticket failure-cluster quarantine and automatic CI/env self-healing
    /// (ADR-0025, Fix #66).
    #[serde(default)]
    pub self_healing: SelfHealingConfig,
    /// Per-project declarative release pipeline configuration (ADR-0026, Fix #67).
    #[serde(default)]
    pub release: ReleaseConfig,
    /// Project-level engineering prompt rules injected into every matching agent Run
    /// across all roles and CLI harnesses (ADR-0030).
    #[serde(default)]
    pub prompts: PromptsConfig,
}

fn default_applies_to_all() -> Vec<String> {
    vec!["all".to_string()]
}

/// Enforcement severity for a project-level prompt rule (ADR-0030).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleSeverity {
    /// Mandatory blocking invariant enforced by coding, planning, and cold-review roles.
    #[default]
    Hard,
    /// Non-blocking guidance unless paired with a spec or correctness defect.
    Advisory,
}

/// Trusted origin for an external Markdown rule file referenced by `[prompts]` (ADR-0030).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RuleFileSource {
    /// Check host-owned `<repo_configs_dir>/repos/<host>/<owner>/<repo>/<path>` first,
    /// then fall back to `base_sha:<path>` in the repository bare mirror (never PR `head_sha`).
    #[default]
    Auto,
    /// Strictly read from host-owned `<repo_configs_dir>/repos/<host>/<owner>/<repo>/<path>`.
    Host,
    /// Strictly read from `base_sha:<path>` in the repository bare mirror (never PR `head_sha`).
    RepoBase,
}

/// Structured inline project rule injected into matching agent roles (ADR-0030).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectRuleConfig {
    /// Stable lowercase slug identifier (`^[a-z0-9][a-z0-9_-]{0,63}$`) cited in review findings.
    pub id: String,
    /// Optional short human-readable title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Rule body injected into matching prompts and `/run/context/project-rules.md`.
    pub text: String,
    /// Target roles or group aliases (`"all"`, `"coding"`, `"review"`, `"planning"`,
    /// `"maintenance"`, or exact `AgentTaskRole` snake_case names). Defaults to `["all"]`.
    #[serde(default = "default_applies_to_all")]
    pub applies_to: Vec<String>,
    /// Enforcement severity (`"hard"` by default).
    #[serde(default)]
    pub severity: RuleSeverity,
}

/// External Markdown rule file staged and injected into matching agent roles (ADR-0030).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectRuleFileConfig {
    /// Safe relative path inside host repo config dir and/or repository `base_sha`.
    pub path: String,
    /// Where to resolve `path` from (`"auto"` by default: host config dir first, then `base_sha`).
    #[serde(default)]
    pub source: RuleFileSource,
    /// Target roles or group aliases. Defaults to `["all"]`.
    #[serde(default = "default_applies_to_all")]
    pub applies_to: Vec<String>,
    /// Enforcement severity (`"hard"` by default).
    #[serde(default)]
    pub severity: RuleSeverity,
    /// When `false` (default), a missing file fails Run startup fail-closed; when `true`, skips cleanly.
    #[serde(default)]
    pub optional: bool,
}

/// Project-level prompt rules configuration (`[prompts]`, ADR-0030).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PromptsConfig {
    /// Lightweight one-liner `[HARD]` rules applied to every role (`applies_to = ["all"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub global_rules: Vec<String>,
    /// Structured inline project rules with explicit IDs, optional role scoping, and severity.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<ProjectRuleConfig>,
    /// Trusted Markdown rule files resolved from host config dir and/or `base_sha` bare mirror.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_files: Vec<ProjectRuleFileConfig>,
}

impl PromptsConfig {
    /// Return `true` when at least one global rule, structured rule, or rule file is configured.
    pub fn is_active(&self) -> bool {
        !self.global_rules.is_empty() || !self.rules.is_empty() || !self.rule_files.is_empty()
    }

    /// Validate `[prompts]` slugs, role selectors, rule bodies, and safe relative file paths.
    pub fn validate(&self) -> Result<(), ConfigError> {
        for (idx, line) in self.global_rules.iter().enumerate() {
            if line.trim().is_empty() {
                return Err(ConfigError::validation(format!(
                    "prompts.global_rules[{idx}] must not be empty"
                )));
            }
        }

        let mut seen_ids = BTreeSet::new();
        for rule in &self.rules {
            if !crate::prompts::is_valid_rule_id(&rule.id) {
                return Err(ConfigError::validation(format!(
                    "prompts.rules id '{}' must match ^[a-z0-9][a-z0-9_-]{{0,63}}$",
                    rule.id
                )));
            }
            if !seen_ids.insert(rule.id.as_str()) {
                return Err(ConfigError::validation(format!(
                    "duplicate prompts.rules id '{}'",
                    rule.id
                )));
            }
            if rule.text.trim().is_empty() {
                return Err(ConfigError::validation(format!(
                    "prompts.rules '{}' text must not be empty",
                    rule.id
                )));
            }
            if rule.applies_to.is_empty() {
                return Err(ConfigError::validation(format!(
                    "prompts.rules '{}' applies_to must not be empty (omit or use [\"all\"])",
                    rule.id
                )));
            }
            for target in &rule.applies_to {
                if !crate::prompts::is_valid_rule_target(target) {
                    return Err(ConfigError::validation(format!(
                        "prompts.rules '{}' has invalid applies_to target '{target}'",
                        rule.id
                    )));
                }
            }
        }

        let mut seen_paths = BTreeSet::new();
        for file in &self.rule_files {
            if !crate::prompts::is_valid_rule_file_path(&file.path) {
                return Err(ConfigError::validation(format!(
                    "prompts.rule_files path '{}' must be a safe relative path without leading '/', '..', or control chars",
                    file.path
                )));
            }
            if !seen_paths.insert((file.path.as_str(), file.source as u8)) {
                return Err(ConfigError::validation(format!(
                    "duplicate prompts.rule_files entry for path '{}'",
                    file.path
                )));
            }
            if file.applies_to.is_empty() {
                return Err(ConfigError::validation(format!(
                    "prompts.rule_files '{}' applies_to must not be empty (omit or use [\"all\"])",
                    file.path
                )));
            }
            for target in &file.applies_to {
                if !crate::prompts::is_valid_rule_target(target) {
                    return Err(ConfigError::validation(format!(
                        "prompts.rule_files '{}' has invalid applies_to target '{target}'",
                        file.path
                    )));
                }
            }
        }

        Ok(())
    }
}

/// Opt-in policy for autonomous `.github/workflows/**` edits (ADR-0023, Fix #64).
///
/// Disabled by default (`enabled = false`): repositories preserve ADR-0004's blanket
/// `ForbiddenPath` block on `.github/workflows/**` unless explicitly opted in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CiAutomationConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Allowlist of workflow file paths/globs permitted for autonomous edits.
    /// Defaults to `[".github/workflows/ci.yml", ".github/workflows/ci.yaml"]` when empty.
    #[serde(default)]
    pub allowed_workflow_globs: Vec<String>,
    /// Additional workflow globs permanently forbidden for autonomous edits (release/deploy
    /// workflows are always forbidden regardless of this list).
    #[serde(default)]
    pub forbidden_workflow_globs: Vec<String>,
}

impl CiAutomationConfig {
    /// Effective allowed workflow globs when `enabled == true`.
    pub fn effective_allowed_globs(&self) -> Vec<String> {
        if self.allowed_workflow_globs.is_empty() {
            vec![
                ".github/workflows/ci.yml".into(),
                ".github/workflows/ci.yaml".into(),
            ]
        } else {
            self.allowed_workflow_globs.clone()
        }
    }
}

/// Declarative project constitution governing license protection, SPDX dependency allowlists,
/// third-party attribution notices, and local-vs-CI check parity (ADR-0024, Fix #65).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GovernanceConfig {
    /// Expected repository license SPDX identifier (e.g., `"AGPL-3.0-or-later"`, `"MIT"`).
    /// Setting this protects repository license files (`LICENSE*`, `COPYING`) as immutable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_license: Option<String>,
    /// Explicit repository-relative license file paths/globs protected from agent edits.
    /// Defaults to `["LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING"]` whenever
    /// `project_license` is set and this list is empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protected_license_files: Vec<String>,
    /// Allowlisted SPDX license identifiers permitted for third-party dependencies
    /// (e.g., `["MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "Zlib"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_dependency_licenses: Vec<String>,
    /// Explicit package names exempted by the human operator from SPDX / notice checks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_dependency_exceptions: Vec<String>,
    /// Repository-relative path to the third-party attribution notices file
    /// (e.g., `"THIRD_PARTY_NOTICES.md"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notices_file: Option<String>,
    /// Dependency lockfiles/manifests monitored when `notices_file` is configured.
    /// Defaults to common lockfiles (`Package.resolved`, `Cargo.lock`, `package.lock`,
    /// `build.zig.zon`, `package-lock.json`, `pnpm-lock.yaml`) when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dependency_manifest_globs: Vec<String>,
    /// When `true`, `tsf/check` verifies every non-exempt non-simulator `[[checks]]` command is
    /// represented in `ci_parity_workflow_path` (default `.github/workflows/ci.yml`).
    #[serde(default)]
    pub enforce_ci_parity: bool,
    /// Workflow file path checked when `enforce_ci_parity = true`
    /// (defaults to `".github/workflows/ci.yml"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci_parity_workflow_path: Option<String>,
    /// Check step names explicitly exempted from CI parity (e.g., host-only or simulator steps).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ci_parity_exempt_checks: Vec<String>,
}

impl GovernanceConfig {
    /// Return `true` when at least one governance rule is configured.
    pub fn is_active(&self) -> bool {
        self.project_license.is_some()
            || !self.protected_license_files.is_empty()
            || !self.allowed_dependency_licenses.is_empty()
            || self.notices_file.is_some()
            || self.enforce_ci_parity
    }

    /// Protected license file paths/globs that agents may never modify or delete.
    pub fn effective_protected_license_files(&self) -> Vec<String> {
        if !self.protected_license_files.is_empty() {
            return self.protected_license_files.clone();
        }
        if self.project_license.is_some() {
            vec![
                "LICENSE".into(),
                "LICENSE.md".into(),
                "LICENSE.txt".into(),
                "COPYING".into(),
            ]
        } else {
            Vec::new()
        }
    }

    /// Lockfile/manifest globs monitored for newly added dependencies.
    pub fn effective_dependency_manifest_globs(&self) -> Vec<String> {
        if !self.dependency_manifest_globs.is_empty() {
            return self.dependency_manifest_globs.clone();
        }
        vec![
            "Package.resolved".into(),
            "**/Package.resolved".into(),
            "Cargo.lock".into(),
            "**/Cargo.lock".into(),
            "package.lock".into(),
            "**/package.lock".into(),
            "build.zig.zon".into(),
            "**/build.zig.zon".into(),
            "package-lock.json".into(),
            "**/package-lock.json".into(),
            "pnpm-lock.yaml".into(),
            "**/pnpm-lock.yaml".into(),
        ]
    }

    /// Workflow path audited when `enforce_ci_parity = true`.
    pub fn effective_ci_parity_workflow_path(&self) -> &str {
        self.ci_parity_workflow_path
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(".github/workflows/ci.yml")
    }
}

fn default_cluster_threshold() -> u32 {
    2
}

fn default_cluster_window_minutes() -> u32 {
    30
}

fn default_quarantine_ttl_minutes() -> u32 {
    120
}

/// Opt-in policy governing cross-ticket failure-cluster quarantine and automatic CI/env
/// self-healing (ADR-0025, Fix #66).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SelfHealingConfig {
    /// Enable cross-ticket failure-cluster quarantine and automatic self-healing (default `false`).
    #[serde(default)]
    pub enabled: bool,
    /// Minimum number of distinct workitems hitting the same systemic failure cluster within
    /// `window_minutes` before quarantining feature dispatch (default `2`, clamped >= `2`).
    #[serde(default = "default_cluster_threshold")]
    pub cluster_threshold: u32,
    /// Sliding lookback window in minutes for cross-ticket failure clustering (default `30`).
    #[serde(default = "default_cluster_window_minutes")]
    pub window_minutes: u32,
    /// Automatically open ONE deduplicated `tsf:self-heal` + `tsf:ready` repair issue when
    /// `base_branch` breaks or a CI failure cluster trips (default `true`).
    #[serde(default = "default_true")]
    pub auto_open_repair_ticket: bool,
    /// Maximum age in minutes before an unresolved quarantine auto-expires (default `120`).
    #[serde(default = "default_quarantine_ttl_minutes")]
    pub quarantine_ttl_minutes: u32,
}

impl Default for SelfHealingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cluster_threshold: default_cluster_threshold(),
            window_minutes: default_cluster_window_minutes(),
            auto_open_repair_ticket: true,
            quarantine_ttl_minutes: default_quarantine_ttl_minutes(),
        }
    }
}

impl SelfHealingConfig {
    pub fn effective_cluster_threshold(&self) -> usize {
        (self.cluster_threshold as usize).max(2)
    }

    pub fn effective_window_ms(&self) -> i64 {
        i64::from(self.window_minutes.max(1)) * 60_000
    }

    pub fn effective_quarantine_ttl_ms(&self) -> i64 {
        i64::from(self.quarantine_ttl_minutes.max(5)) * 60_000
    }
}

/// Generic factory release publication strategy (ADR-0026, Fix #67).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseStrategy {
    /// Push an Ed25519 SSH-signed annotated Git tag (`vX.Y.Z`) and publish a GitHub Release
    /// with optional prebuilt binary/archive assets + host-generated `SHA256SUMS.txt`.
    #[default]
    GithubTagRelease,
}

/// One per-project prebuilt binary/archive artifact built in a disposable Runner and attached
/// to the GitHub Release alongside `SHA256SUMS.txt` (ADR-0026, Fix #67).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReleaseArtifactSpec {
    /// Logical asset name / filename attached to the GitHub Release (e.g.
    /// `"libtemporal_blood_core-linux-arm64.tar.gz"`).
    pub name: String,
    /// Shell command executed inside a disposable Runner checkout of the release commit to build
    /// the artifact (receives `TSF_RELEASE_TAG`, `TSF_RELEASE_VERSION`, `TSF_RELEASE_SHA`).
    pub build_cmd: String,
    /// Repository-relative path produced by `build_cmd` to extract from the Runner and upload.
    pub output_path: String,
    /// Optional target OS constraint (`linux` | `macos`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<RunnerOs>,
    /// Optional target CPU architecture (`arm64` | `x86_64`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<RunnerArch>,
    /// Optional MIME content type (defaults to `"application/octet-stream"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
}

fn default_tag_prefix() -> String {
    "v".to_string()
}

fn default_min_commits_since_last_tag() -> u32 {
    1
}

/// Per-project declarative release pipeline configuration (`[release]`, ADR-0026, Fix #67).
///
/// The factory provides generic release machinery (eligibility pre-gates, clean-room consumer
/// smoke tests, prebuilt binary extraction + `SHA256SUMS.txt`, host SSH-signed annotated tags,
/// GitHub Release publication, and post-tag live verification); each project declares its own
/// pipeline parameters here in host-owned `tsf.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReleaseConfig {
    /// Enable the generic release pipeline for this repository (default `false`).
    #[serde(default)]
    pub enabled: bool,
    /// Publication strategy (default `"github_tag_release"`).
    #[serde(default)]
    pub strategy: ReleaseStrategy,
    /// Tag prefix prepended to SemVer versions (default `"v"`).
    #[serde(default = "default_tag_prefix")]
    pub tag_prefix: String,
    /// Repository-relative version manifest files (e.g., `["pkg/temporal/package.blood"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub version_files: Vec<String>,
    /// Optional changelog path (e.g., `"CHANGELOG.md"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changelog_file: Option<String>,
    /// Permit autonomous `patch` releases without human approval (default `true`).
    #[serde(default = "default_true")]
    pub allow_autonomous_patch: bool,
    /// Permit autonomous `minor` releases without human approval (default `true`).
    #[serde(default = "default_true")]
    pub allow_autonomous_minor: bool,
    /// Permit autonomous `prerelease` (`-rc.N`, `-alpha.N`) cuts without human approval (default `true`).
    #[serde(default = "default_true")]
    pub allow_autonomous_prerelease: bool,
    /// Require explicit human approval (`--approve`) before cutting a `major` (`vX.0.0`) release (default `true`).
    #[serde(default = "default_true")]
    pub require_human_approval_for_major: bool,
    /// Minimum number of commits ahead of the latest release tag before cutting a new release (default `1`).
    #[serde(default = "default_min_commits_since_last_tag")]
    pub min_commits_since_last_tag: u32,
    /// Require passing host `PostMergeCheck` (`tsf/check`) on `base_branch` HEAD (default `true`).
    #[serde(default = "default_true")]
    pub require_clean_post_merge_check: bool,
    /// Require green external CI (GitHub Actions) on `base_branch` HEAD (default `true`).
    #[serde(default = "default_true")]
    pub require_green_external_ci: bool,
    /// Refuse releasing while any `[self_healing]` quarantine or `tsf:self-heal` ticket is open (default `true`).
    #[serde(default = "default_true")]
    pub require_zero_quarantines: bool,
    /// Require `[governance]` audit clean on `base_branch` HEAD (default `true`).
    #[serde(default = "default_true")]
    pub require_governance_clean: bool,
    /// Publish GitHub Release as draft (default `false`).
    #[serde(default)]
    pub draft: bool,
    /// Ask GitHub to auto-append commit/PR notes (default `true`).
    #[serde(default = "default_true")]
    pub generate_github_notes: bool,
    /// Optional prebuilt binary/archive artifacts built and attached with `SHA256SUMS.txt`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts: Vec<ReleaseArtifactSpec>,
    /// Clean-room consumer smoke commands executed in a disposable Runner BEFORE tagging.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pre_tag_smoke_commands: Vec<String>,
    /// Clean-room consumer smoke commands executed AFTER the tag & GitHub Release are live.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub post_tag_smoke_commands: Vec<String>,
}

impl Default for ReleaseConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            strategy: ReleaseStrategy::GithubTagRelease,
            tag_prefix: default_tag_prefix(),
            version_files: Vec::new(),
            changelog_file: None,
            allow_autonomous_patch: true,
            allow_autonomous_minor: true,
            allow_autonomous_prerelease: true,
            require_human_approval_for_major: true,
            min_commits_since_last_tag: default_min_commits_since_last_tag(),
            require_clean_post_merge_check: true,
            require_green_external_ci: true,
            require_zero_quarantines: true,
            require_governance_clean: true,
            draft: false,
            generate_github_notes: true,
            artifacts: Vec::new(),
            pre_tag_smoke_commands: Vec::new(),
            post_tag_smoke_commands: Vec::new(),
        }
    }
}

impl ReleaseConfig {
    pub fn effective_tag_prefix(&self) -> &str {
        self.tag_prefix.trim()
    }
}

/// Execution pool tier for a disposable Runner (ADR-0005).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum RunnerPool {
    #[default]
    LinuxStandard,
    LinuxHeavy,
    MacosXcode,
}

impl RunnerPool {
    /// Canonical `.tsf.toml` and `runs-ledger.db` string identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxStandard => "linux-standard",
            Self::LinuxHeavy => "linux-heavy",
            Self::MacosXcode => "macos-xcode",
        }
    }
}

impl fmt::Display for RunnerPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RunnerPool {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "linux-standard" => Ok(Self::LinuxStandard),
            "linux-heavy" => Ok(Self::LinuxHeavy),
            "macos-xcode" => Ok(Self::MacosXcode),
            other => Err(format!(
                "unsupported runner pool '{other}'; expected 'linux-standard', 'linux-heavy', or 'macos-xcode'"
            )),
        }
    }
}

/// Whitelisted package/build cache names managed under the 40 GiB host cache ceiling.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum RunnerCache {
    Cargo,
    Sccache,
    Zig,
    Blood,
    Gomod,
    Pnpm,
    Npm,
    Uv,
    Swiftpm,
    Bundler,
}

impl RunnerCache {
    /// Canonical `.tsf.toml` and `runner-caches/<name>/` directory identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cargo => "cargo",
            Self::Sccache => "sccache",
            Self::Zig => "zig",
            Self::Blood => "blood",
            Self::Gomod => "gomod",
            Self::Pnpm => "pnpm",
            Self::Npm => "npm",
            Self::Uv => "uv",
            Self::Swiftpm => "swiftpm",
            Self::Bundler => "bundler",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RunnerConfig {
    /// Legacy v1 pool identifier (`linux-standard`, `linux-heavy`, `macos-xcode`).
    /// Required in `.tsf.toml` `version = 1`; synthesized automatically from portable
    /// requirements (`os`, `resources`) when omitted in `version = 2`.
    #[serde(default)]
    pub pool: RunnerPool,
    /// Portable target OS (`version = 2`, Spec §3.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<RunnerOs>,
    /// Portable target CPU architecture (`version = 2`, Spec §3.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<RunnerArch>,
    /// Portable resource tier (`version = 2`, Spec §3.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<ResourceTier>,
    /// Portable host-verified capability slugs (`version = 2`, Spec §3.2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<String>,
    pub timeout_minutes: u32,
    #[serde(default)]
    pub caches: Vec<RunnerCache>,
    #[serde(default)]
    pub task_pools: BTreeMap<String, RunnerPool>,
    /// Explicit opt-in `lspServers`-only plugin allowlist (Spec §4.5, ADR-0018).
    #[serde(default)]
    pub lsp_plugins: Option<crate::skills::LspPluginsConfig>,
    /// Optional declarative compiler toolchain pins (e.g. `{ blood = "0.0.26" }`, ADR-0028).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub toolchains: BTreeMap<String, String>,
}

/// GitHub pull request merge strategy (`#76`).
///
/// - `rebase` (**default**): Fast-forwards or replays PR commits onto `base_branch` while
///   preserving the human `Author` identity (zero `tsf-factory[bot]` author entries on `main`).
///   Note on GitHub's `required_signatures` ruleset: GitHub's server-side `rebase` leaves
///   rewritten commits unsigned whenever `base_branch` has moved ahead of the PR's base SHA, so
///   `required_signatures` requires the single SSH-signed PR commit to be strictly
///   fast-forwardable onto current `base_branch` before a `rebase` merge.
/// - `merge`: Creates a merge commit preserving the PR's SSH-signed human commits verbatim. On
///   `human_merge` PRs (`gh pr merge --merge`), GitHub attributes the GitHub-signed merge commit
///   to the human merger (`Author = human`, `Committer = GitHub`) with zero `tsf-factory[bot]` in
///   history even when `base_branch` has moved ahead under `required_signatures`.
/// - `squash`: Host-signed single-commit squash + fast-forward (`Fix #61`). When SSH signing is
///   configured, the host squashes the PR branch locally into one Ed25519 SSH-signed human commit
///   titled `<PR title> (#<pr_number>)` (`Author = human`, `Committer = human`, zero
///   `tsf-factory[bot]` authorship, portable across GitHub/Forgejo/GitLab), verifies the diff
///   deterministically with zero-token Stage-2 carry-forward, and fast-forwards `base_branch`.
///   Falls back to git-host squash API only when host signing is unconfigured.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MergeMethod {
    #[default]
    Rebase,
    Merge,
    Squash,
}

impl MergeMethod {
    /// Canonical `.tsf.toml` and GitHub REST API `merge_method` string (`"rebase"`, `"merge"`, `"squash"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rebase => "rebase",
            Self::Merge => "merge",
            Self::Squash => "squash",
        }
    }
}

impl fmt::Display for MergeMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for MergeMethod {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "rebase" => Ok(Self::Rebase),
            "merge" => Ok(Self::Merge),
            "squash" => Ok(Self::Squash),
            other => Err(format!(
                "unsupported merge_method '{other}'; expected 'rebase', 'merge', or 'squash'"
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GitConfig {
    pub base_branch: String,
    /// Optional git branch prefix (e.g. `"tsf/"` or `"feat/"`). Defaults to `""` (empty) so
    /// delivery, retro, and climb branches are strictly named for what they do without a
    /// synthetic `tsf/` prefix.
    #[serde(default)]
    pub branch_prefix: String,
    /// Pull request merge method (`"rebase"`, `"merge"`, or `"squash"`). Defaults to `"rebase"` so
    /// App-opened PRs preserve the SSH-signed human `Author` instead of attributing commits to
    /// `tsf-factory[bot]` (`#76`).
    #[serde(default)]
    pub merge_method: MergeMethod,
}

impl Default for GitConfig {
    fn default() -> Self {
        Self {
            base_branch: "main".to_string(),
            branch_prefix: String::new(),
            merge_method: MergeMethod::Rebase,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PreflightConfig {
    #[serde(default)]
    pub require_bins: Vec<String>,
    #[serde(default)]
    pub commands: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SimulatorConfig {
    #[serde(default)]
    pub devices: Vec<SimulatorDeviceConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SimulatorDeviceConfig {
    pub name: String,
    pub device_type: String,
    pub runtime: String,
    #[serde(default)]
    pub paired: bool,
    #[serde(default = "default_true")]
    pub boot: bool,
}

/// Determinism / environment tier of a `[[checks]]` Brake step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CheckTier {
    Hermetic,
    Host,
    Simulator,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CheckStepConfig {
    pub name: String,
    pub tier: CheckTier,
    pub cmd: String,
}

/// Ordered Check group declared under `[[check_groups]]` in `.tsf.toml` `version = 2`
/// (Spec §3.2, ADR-0021). Repositories never declare arbitrary container/VM images here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CheckGroupConfig {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<RunnerOs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<RunnerArch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<ResourceTier>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<String>,
    /// Optional controlled credential-free cold-cache dependency preparation commands
    /// executed under verified LAN/host-loopback egress blocking before checks (Spec §3.3).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prep_commands: Vec<String>,
    pub checks: Vec<CheckStepConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts_on_failure: Vec<String>,
}

impl CheckGroupConfig {
    /// Resolve portable [`RunnerRequirements`] for this Check group by merging its overrides
    /// with the repository's base `[runner]` configuration.
    pub fn effective_requirements(&self, base_runner: &RunnerConfig) -> RunnerRequirements {
        let os = self.os.or(base_runner.os).unwrap_or(
            if base_runner.pool == RunnerPool::MacosXcode {
                RunnerOs::Macos
            } else {
                RunnerOs::Linux
            },
        );
        let arch = self.arch.or(base_runner.arch).map(|a| a.as_str().to_string()).or_else(|| {
            if os == RunnerOs::Macos {
                Some(RunnerArch::Arm64.as_str().to_string())
            } else {
                None
            }
        });
        let resources = self.resources.or(base_runner.resources).unwrap_or(match (os, base_runner.pool) {
            (RunnerOs::Macos, _) => ResourceTier::MacosSlot,
            (_, RunnerPool::LinuxHeavy) => ResourceTier::Heavy,
            _ => ResourceTier::Standard,
        });
        let raw_caps = if !self.requires.is_empty() {
            &self.requires
        } else {
            &base_runner.requires
        };
        let mut requires: BTreeSet<RunnerCapability> = raw_caps
            .iter()
            .map(|c| RunnerCapability(c.clone()))
            .collect();
        if requires.is_empty() {
            requires.insert(RunnerCapability(os.as_str().to_string()));
            if os == RunnerOs::Macos && base_runner.pool == RunnerPool::MacosXcode {
                requires.insert(RunnerCapability("xcode".to_string()));
            }
        }
        RunnerRequirements {
            os: os.as_str().to_string(),
            arch,
            resources,
            requires,
            timeout_minutes: base_runner.timeout_minutes,
            caches: base_runner.caches.iter().copied().collect(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AdversarialProbeMode {
    AutonomousOnly,
    Always,
    Never,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AdversarialConfig {
    pub enabled: bool,
    #[serde(default)]
    pub test_globs: Vec<String>,
    #[serde(default)]
    pub allow_untested_globs: Vec<String>,
    pub probe: AdversarialProbeMode,
    /// Optional subset of `[[checks]]` step names to execute during Stage-1 `AdversarialVerify`
    /// (empty = all `effective_checks`, `#84`).
    #[serde(default)]
    pub stage1_checks: Vec<String>,
    /// Optional globs for root-module files that register standalone test files (e.g.,
    /// `["src/temporal.zig"]`; defaults to empty, with automatic fallback heuristics for common
    /// root files like `src/temporal.zig`, `src/root.zig`, `src/lib.rs`, `src/main.rs`, `#82`).
    #[serde(default)]
    pub test_root_globs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EvidenceConfig {
    #[serde(default)]
    pub require_pr_screenshots_on_globs: Vec<String>,
    #[serde(default = "default_max_screenshots")]
    pub max_screenshots: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TriageConfig {
    #[serde(default = "default_flaky_reruns")]
    pub flaky_reruns: u8,
}

impl Default for TriageConfig {
    fn default() -> Self {
        Self {
            flaky_reruns: default_flaky_reruns(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ClimbDirection {
    Maximize,
    Minimize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClimbConfig {
    pub name: String,
    pub metric_cmd: String,
    pub direction: ClimbDirection,
    pub min_delta: f64,
    #[serde(default = "default_climb_samples")]
    pub samples: u8,
    #[serde(default)]
    pub target_score: Option<f64>,
    pub immutable_globs: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PerfDirection {
    LowerIsBetter,
    HigherIsBetter,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PerfGuardMode {
    #[default]
    Blocking,
    Advisory,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PerfGuardConfig {
    pub name: String,
    #[serde(default = "default_perf_guard_tier")]
    pub tier: CheckTier,
    pub cmd: String,
    pub direction: PerfDirection,
    #[serde(default)]
    pub mode: PerfGuardMode,
    #[serde(default, alias = "abs_tol")]
    pub max_regression_abs: f64,
    #[serde(default, alias = "rel_tol")]
    pub max_regression_rel: f64,
    #[serde(default = "default_perf_samples")]
    pub samples: u8,
    #[serde(default)]
    pub warmup_samples: u8,
    #[serde(default)]
    pub paired: Option<bool>,
    #[serde(default)]
    pub warn_ratio: Option<f64>,
    #[serde(default)]
    pub trigger_globs: Vec<String>,
    #[serde(default)]
    pub immutable_globs: Vec<String>,
    #[serde(default)]
    pub harness_globs: Vec<String>,
}

impl PerfGuardConfig {
    /// Whether this guard runs interleaved `(base_sha, head_sha)` paired samples on the same Runner.
    pub fn is_paired(&self) -> bool {
        self.paired.unwrap_or(self.samples > 1)
    }

    /// Whether this guard is advisory-only (records delta without failing `Check`).
    pub const fn is_advisory(&self) -> bool {
        matches!(self.mode, PerfGuardMode::Advisory)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PerfOptimizeConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub guards: Vec<String>,
    #[serde(default = "default_perf_min_gain_rel")]
    pub min_gain_rel: f64,
    #[serde(default = "default_perf_max_diff_lines")]
    pub max_diff_lines: u32,
}

impl Default for PerfOptimizeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            guards: Vec::new(),
            min_gain_rel: default_perf_min_gain_rel(),
            max_diff_lines: default_perf_max_diff_lines(),
        }
    }
}

/// Minimum SemVer bump level that triggers an upstream watch assessment (Spec §2.1).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum VersionBumpKind {
    #[default]
    Patch,
    Minor,
    Major,
}

/// First-run cursor bootstrap behavior for `task = "upstream_watch"` schedules (Spec §2.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WatchBootstrapMode {
    #[default]
    #[serde(alias = "record_only")]
    RecordLatest,
    AssessLatest,
}

/// Fixed-allowlist external release feed source for `task = "upstream_watch"` (Spec §2.1, ADR-0016).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum UpstreamWatchSource {
    GithubReleases {
        repo: String,
        #[serde(default)]
        tag_prefix: Option<String>,
        #[serde(default)]
        include_prereleases: bool,
        #[serde(default)]
        min_bump: VersionBumpKind,
    },
    XcodeReleases {
        #[serde(default)]
        include_betas: bool,
        #[serde(default)]
        min_bump: VersionBumpKind,
    },
    Rubygems {
        gem: String,
        #[serde(default)]
        include_prereleases: bool,
        #[serde(default)]
        min_bump: VersionBumpKind,
    },
    RunnerToolchain {
        #[serde(default)]
        pool: RunnerPool,
    },
}

/// Alias matching Spec §2.1 terminology (`UpstreamSourceConfig`).
pub type UpstreamSourceConfig = UpstreamWatchSource;

/// Upstream release watcher settings attached to `[[schedules]]` when `task = "upstream_watch"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UpstreamWatchConfig {
    #[serde(default)]
    pub bootstrap_mode: WatchBootstrapMode,
    pub source: UpstreamWatchSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleTask {
    Scout,
    Explore,
    Ratchet,
    Retro,
    UpstreamWatch,
    ReleaseSteward,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScheduleConfig {
    pub name: String,
    pub cron: String,
    pub timezone: String,
    pub task: ScheduleTask,
    #[serde(default)]
    pub climb: String,
    #[serde(default)]
    pub prompt_file: String,
    pub pool: RunnerPool,
    #[serde(default)]
    pub ticket_policy: Option<ScheduledTicketPolicy>,
    #[serde(default = "default_true")]
    pub allow_noop: bool,
    #[serde(default)]
    pub watch: Option<UpstreamWatchConfig>,
}

fn default_true() -> bool {
    true
}

fn default_max_screenshots() -> u32 {
    5
}

fn default_flaky_reruns() -> u8 {
    1
}

fn default_climb_samples() -> u8 {
    1
}

fn default_perf_guard_tier() -> CheckTier {
    CheckTier::Host
}

fn default_perf_samples() -> u8 {
    1
}

fn default_perf_min_gain_rel() -> f64 {
    0.10
}

fn default_perf_max_diff_lines() -> u32 {
    250
}

impl RepoConfig {
    /// Parse and validate `.tsf.toml` v1 or v2 content.
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let mut cfg: Self = toml::from_str(input)?;
        let raw_val: toml::Value = toml::from_str(input)?;
        let pool_explicit = raw_val
            .get("runner")
            .and_then(|r| r.get("pool"))
            .is_some();
        let git_explicit = raw_val.get("git").is_some();

        if cfg.version == 1 {
            if !pool_explicit {
                return Err(ConfigError::validation(
                    "runner.pool is required in .tsf.toml version = 1",
                ));
            }
            if !git_explicit {
                return Err(ConfigError::validation(
                    "[git] section is required in .tsf.toml version = 1",
                ));
            }
        } else if cfg.version == 2 && !pool_explicit {
            cfg.runner.pool = synthesize_v2_legacy_pool(cfg.runner.os, cfg.runner.resources);
        }

        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate standalone `.tsf.toml` v1 or v2 invariants (including the host 40m ceiling).
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.version != 1 && self.version != 2 {
            return Err(ConfigError::validation(format!(
                "unsupported .tsf.toml version {}; expected 1 or 2",
                self.version
            )));
        }

        if self.runner.timeout_minutes == 0
            || self.runner.timeout_minutes > HOST_MAX_TIMEOUT_MINUTES
        {
            return Err(ConfigError::validation(format!(
                "runner.timeout_minutes={} must be within 1..={}",
                self.runner.timeout_minutes, HOST_MAX_TIMEOUT_MINUTES
            )));
        }

        if let Some(lsp) = &self.runner.lsp_plugins {
            lsp.validate().map_err(ConfigError::validation)?;
        }

        for (tool, ver) in &self.runner.toolchains {
            crate::toolchain::ManagedToolchainKind::from_str(tool)
                .map_err(ConfigError::validation)?;
            if crate::toolchain::normalize_toolchain_version(ver).is_none() {
                return Err(ConfigError::validation(format!(
                    "runner.toolchains.{tool}='{ver}' is not a valid SemVer version"
                )));
            }
        }

        if self.git.base_branch.trim().is_empty() {
            return Err(ConfigError::validation("git.base_branch must not be empty"));
        }
        if !self.git.branch_prefix.is_empty() {
            let prefix = &self.git.branch_prefix;
            if prefix.trim() != prefix
                || prefix.starts_with('/')
                || prefix.contains("..")
                || prefix.contains("//")
                || prefix.chars().any(|c| {
                    c.is_whitespace()
                        || c.is_control()
                        || matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
                })
            {
                return Err(ConfigError::validation(format!(
                    "git.branch_prefix '{prefix}' is not a valid git ref prefix"
                )));
            }
        }

        if self.version == 1 {
            if !self.check_groups.is_empty() {
                return Err(ConfigError::validation(
                    "[[check_groups]] requires .tsf.toml version = 2",
                ));
            }
            if self.runner.os.is_some()
                || self.runner.arch.is_some()
                || self.runner.resources.is_some()
                || !self.runner.requires.is_empty()
            {
                return Err(ConfigError::validation(
                    "portable [runner] fields (os, arch, resources, requires) require .tsf.toml version = 2",
                ));
            }
            if let Some(sim) = &self.simulator
                && !sim.devices.is_empty()
                && self.runner.pool != RunnerPool::MacosXcode
            {
                return Err(ConfigError::validation(
                    "simulator.devices requires runner.pool = \"macos-xcode\"",
                ));
            }
            if self.checks.is_empty() {
                return Err(ConfigError::validation(
                    "[[checks]] must contain at least one Check Brake step",
                ));
            }
            validate_check_steps("[[checks]]", &self.checks)?;
        } else {
            // version == 2
            for cap in &self.runner.requires {
                RunnerCapability::new(cap.as_str()).map_err(|e| {
                    ConfigError::validation(format!(
                        "runner.requires contains invalid capability '{cap}': {e}"
                    ))
                })?;
            }
            let effective_os = self.runner.os.unwrap_or_else(|| {
                if self.runner.pool == RunnerPool::MacosXcode {
                    RunnerOs::Macos
                } else {
                    RunnerOs::Linux
                }
            });
            if let Some(sim) = &self.simulator
                && !sim.devices.is_empty()
                && effective_os != RunnerOs::Macos
            {
                return Err(ConfigError::validation(
                    "simulator.devices requires a macOS runner (os = \"macos\")",
                ));
            }
            if self.check_groups.is_empty() && self.checks.is_empty() {
                return Err(ConfigError::validation(
                    ".tsf.toml version = 2 requires at least one [[check_groups]] (or [[checks]]) entry",
                ));
            }
            if !self.checks.is_empty() {
                validate_check_steps("[[checks]]", &self.checks)?;
            }
            let mut seen_groups = BTreeSet::new();
            for group in &self.check_groups {
                if group.name.trim().is_empty() {
                    return Err(ConfigError::validation(
                        "each [[check_groups]] entry requires a non-empty name",
                    ));
                }
                if !seen_groups.insert(group.name.as_str()) {
                    return Err(ConfigError::validation(format!(
                        "duplicate [[check_groups]] name '{}'",
                        group.name
                    )));
                }
                for cap in &group.requires {
                    RunnerCapability::new(cap.as_str()).map_err(|e| {
                        ConfigError::validation(format!(
                            "check_groups '{}' has invalid capability '{cap}': {e}",
                            group.name
                        ))
                    })?;
                }
                for prep in &group.prep_commands {
                    if prep.trim().is_empty() {
                        return Err(ConfigError::validation(format!(
                            "check_groups '{}' prep_commands entries must not be empty",
                            group.name
                        )));
                    }
                }
                for glob in &group.artifacts_on_failure {
                    crate::mcp::validate_glob_pattern(glob).map_err(|reason| {
                        ConfigError::validation(format!(
                            "check_groups '{}' artifacts_on_failure invalid glob '{glob}': {reason}",
                            group.name
                        ))
                    })?;
                }
                if group.checks.is_empty() {
                    return Err(ConfigError::validation(format!(
                        "check_groups '{}' must contain at least one check",
                        group.name
                    )));
                }
                let ctx = format!("check_groups '{}'", group.name);
                validate_check_steps(&ctx, &group.checks)?;
            }
        }

        if self.triage.flaky_reruns > 1 {
            return Err(ConfigError::validation(format!(
                "triage.flaky_reruns={} must be 0 or 1",
                self.triage.flaky_reruns
            )));
        }

        let mut climb_names = BTreeSet::new();
        for climb in &self.climbs {
            if climb.name.trim().is_empty() || climb.metric_cmd.trim().is_empty() {
                return Err(ConfigError::validation(
                    "each [[climbs]] entry requires non-empty name and metric_cmd",
                ));
            }
            if !climb_names.insert(climb.name.as_str()) {
                return Err(ConfigError::validation(format!(
                    "duplicate [[climbs]] name '{}'",
                    climb.name
                )));
            }
            if !(1..=5).contains(&climb.samples) {
                return Err(ConfigError::validation(format!(
                    "climb '{}' samples={} must be within 1..=5",
                    climb.name, climb.samples
                )));
            }
            if !climb.min_delta.is_finite() || climb.min_delta <= 0.0 {
                return Err(ConfigError::validation(format!(
                    "climb '{}' min_delta must be finite and > 0",
                    climb.name
                )));
            }
            if climb.immutable_globs.is_empty() {
                return Err(ConfigError::validation(format!(
                    "climb '{}' immutable_globs must not be empty",
                    climb.name
                )));
            }
        }

        let mut perf_guard_names = BTreeSet::new();
        for guard in &self.perf_guards {
            if guard.name.trim().is_empty() || guard.cmd.trim().is_empty() {
                return Err(ConfigError::validation(
                    "each [[perf_guards]] entry requires non-empty name and cmd",
                ));
            }
            if !perf_guard_names.insert(guard.name.as_str()) {
                return Err(ConfigError::validation(format!(
                    "duplicate [[perf_guards]] name '{}'",
                    guard.name
                )));
            }
            if !matches!(guard.tier, CheckTier::Hermetic | CheckTier::Host) {
                return Err(ConfigError::validation(format!(
                    "perf_guard '{}' tier must be 'hermetic' or 'host' (evaluated before simulator checks)",
                    guard.name
                )));
            }
            if !guard.max_regression_abs.is_finite() || guard.max_regression_abs < 0.0 {
                return Err(ConfigError::validation(format!(
                    "perf_guard '{}' max_regression_abs must be finite and >= 0.0",
                    guard.name
                )));
            }
            if !guard.max_regression_rel.is_finite() || guard.max_regression_rel < 0.0 {
                return Err(ConfigError::validation(format!(
                    "perf_guard '{}' max_regression_rel must be finite and >= 0.0",
                    guard.name
                )));
            }
            if !(1..=5).contains(&guard.samples) {
                return Err(ConfigError::validation(format!(
                    "perf_guard '{}' samples={} must be within 1..=5",
                    guard.name, guard.samples
                )));
            }
            if guard.warmup_samples > 3 {
                return Err(ConfigError::validation(format!(
                    "perf_guard '{}' warmup_samples={} must be within 0..=3",
                    guard.name, guard.warmup_samples
                )));
            }
            if let Some(ratio) = guard.warn_ratio
                && (!ratio.is_finite() || !(0.0..=1.0).contains(&ratio))
            {
                return Err(ConfigError::validation(format!(
                    "perf_guard '{}' warn_ratio must be finite and within 0.0..=1.0",
                    guard.name
                )));
            }
            for (field, globs) in [
                ("trigger_globs", &guard.trigger_globs),
                ("immutable_globs", &guard.immutable_globs),
                ("harness_globs", &guard.harness_globs),
            ] {
                for g in globs {
                    crate::mcp::validate_glob_pattern(g).map_err(|reason| {
                        ConfigError::validation(format!(
                            "perf_guard '{}' {field} invalid glob '{g}': {reason}",
                            guard.name
                        ))
                    })?;
                }
            }
        }

        if let Some(opt) = &self.perf_optimize {
            if !opt.min_gain_rel.is_finite() || opt.min_gain_rel <= 0.0 {
                return Err(ConfigError::validation(
                    "perf_optimize.min_gain_rel must be finite and > 0.0",
                ));
            }
            if opt.max_diff_lines == 0 {
                return Err(ConfigError::validation(
                    "perf_optimize.max_diff_lines must be >= 1",
                ));
            }
            if opt.enabled && opt.guards.is_empty() {
                return Err(ConfigError::validation(
                    "perf_optimize.enabled = true requires at least one guard in perf_optimize.guards",
                ));
            }
            for guard_name in &opt.guards {
                if !perf_guard_names.contains(guard_name.as_str()) {
                    return Err(ConfigError::validation(format!(
                        "perf_optimize.guards references undefined [[perf_guards]] '{guard_name}'"
                    )));
                }
            }
        }

        let mut schedule_names = BTreeSet::new();
        for sched in &self.schedules {
            if sched.name.trim().is_empty()
                || sched.cron.trim().is_empty()
                || sched.timezone.trim().is_empty()
                || (sched.task != ScheduleTask::ReleaseSteward
                    && sched.prompt_file.trim().is_empty())
            {
                return Err(ConfigError::validation(
                    "each [[schedules]] entry requires non-empty name, cron, timezone, and prompt_file (optional for release_steward)",
                ));
            }
            if !schedule_names.insert(sched.name.as_str()) {
                return Err(ConfigError::validation(format!(
                    "duplicate [[schedules]] name '{}'",
                    sched.name
                )));
            }
            if sched.task == ScheduleTask::Ratchet {
                if sched.climb.trim().is_empty() {
                    return Err(ConfigError::validation(format!(
                        "schedule '{}' with task = \"ratchet\" must specify a non-empty climb",
                        sched.name
                    )));
                }
                if !climb_names.contains(sched.climb.as_str()) {
                    return Err(ConfigError::validation(format!(
                        "schedule '{}' references undefined climb '{}'",
                        sched.name, sched.climb
                    )));
                }
            }
            if sched.task == ScheduleTask::UpstreamWatch {
                if !sched.climb.trim().is_empty() {
                    return Err(ConfigError::validation(format!(
                        "schedule '{}' with task = \"upstream_watch\" must not specify climb",
                        sched.name
                    )));
                }
                let Some(watch) = &sched.watch else {
                    return Err(ConfigError::validation(format!(
                        "schedule '{}' with task = \"upstream_watch\" requires [schedules.watch]",
                        sched.name
                    )));
                };
                validate_upstream_watch_config(&sched.name, watch)?;
            } else if sched.watch.is_some() {
                return Err(ConfigError::validation(format!(
                    "schedule '{}' with task != \"upstream_watch\" must not specify [schedules.watch]",
                    sched.name
                )));
            }
        }

        if let Some(models) = &self.models {
            models.validate()?;
        }

        self.prompts.validate()?;

        Ok(())
    }

    /// Validate repository config invariants against its enrolled host `ProjectEntry`.
    pub fn validate_against_project(&self, project: &ProjectEntry) -> Result<(), ConfigError> {
        self.validate()?;
        if self.runner.timeout_minutes > project.max_timeout_minutes {
            return Err(ConfigError::validation(format!(
                "runner.timeout_minutes={} exceeds project '{}' max_timeout_minutes={}",
                self.runner.timeout_minutes, project.project_id, project.max_timeout_minutes
            )));
        }
        Ok(())
    }

    /// Downward-clamp a `.tsf.toml` schedule's `ticket_policy` against the host
    /// `projects.toml` ceiling (`Intake < AutoReady`, ADR-0011).
    pub fn effective_ticket_policy(
        project_policy: ScheduledTicketPolicy,
        schedule_override: Option<ScheduledTicketPolicy>,
    ) -> ScheduledTicketPolicy {
        match schedule_override {
            Some(override_policy) => project_policy.min(override_policy),
            None => project_policy,
        }
    }

    /// Return ordered Check groups for this repository (Spec §3.2, ADR-0021).
    ///
    /// - `.tsf.toml` `version = 1` maps losslessly to a single `"default"` Check group via
    ///   [`portable_requirements_from_v1_pool`].
    /// - `.tsf.toml` `version = 2` returns declared `[[check_groups]]` in order, or maps flat
    ///   `[[checks]]` to a single `"default"` Check group if `[[check_groups]]` is omitted.
    pub fn effective_check_groups(&self) -> Vec<CheckGroupConfig> {
        if self.version == 1 {
            let req = portable_requirements_from_v1_pool(self.runner.pool);
            return vec![CheckGroupConfig {
                name: "default".to_string(),
                os: RunnerOs::from_str(&req.os).ok(),
                arch: req
                    .arch
                    .as_deref()
                    .and_then(|a| RunnerArch::from_str(a).ok()),
                resources: Some(req.resources),
                requires: req.requires.into_iter().map(|c| c.0).collect(),
                prep_commands: Vec::new(),
                checks: self.checks.clone(),
                artifacts_on_failure: Vec::new(),
            }];
        }

        if !self.check_groups.is_empty() {
            return self.check_groups.clone();
        }

        let req = self.effective_runner_requirements(None);
        vec![CheckGroupConfig {
            name: "default".to_string(),
            os: RunnerOs::from_str(&req.os).ok(),
            arch: req
                .arch
                .as_deref()
                .and_then(|a| RunnerArch::from_str(a).ok()),
            resources: Some(req.resources),
            requires: req.requires.into_iter().map(|c| c.0).collect(),
            prep_commands: Vec::new(),
            checks: self.checks.clone(),
            artifacts_on_failure: Vec::new(),
        }]
    }

    /// Resolve portable [`RunnerRequirements`] for the repository (or an optional `task_name`
    /// override from `runner.task_pools`), working uniformly across `.tsf.toml` v1 and v2.
    pub fn effective_runner_requirements(&self, task_name: Option<&str>) -> RunnerRequirements {
        if self.version == 1 {
            let mapped = portable_requirements_from_v1_runner(&self.runner);
            return match task_name {
                Some(task) => mapped.for_task(task).clone(),
                None => mapped.default,
            };
        }

        if let Some(task) = task_name
            && let Some(&pool) = self.runner.task_pools.get(task)
        {
            let mut req = portable_requirements_from_v1_pool(pool);
            req.timeout_minutes = self.runner.timeout_minutes;
            req.caches = self.runner.caches.iter().copied().collect();
            return req;
        }

        let os = self.runner.os.unwrap_or(
            if self.runner.pool == RunnerPool::MacosXcode {
                RunnerOs::Macos
            } else {
                RunnerOs::Linux
            },
        );
        let arch = self
            .runner
            .arch
            .map(|a| a.as_str().to_string())
            .or_else(|| {
                if os == RunnerOs::Macos {
                    Some(RunnerArch::Arm64.as_str().to_string())
                } else {
                    None
                }
            });
        let resources = self
            .runner
            .resources
            .unwrap_or(match (os, self.runner.pool) {
                (RunnerOs::Macos, _) => ResourceTier::MacosSlot,
                (_, RunnerPool::LinuxHeavy) => ResourceTier::Heavy,
                _ => ResourceTier::Standard,
            });
        let mut requires: BTreeSet<RunnerCapability> = self
            .runner
            .requires
            .iter()
            .map(|c| RunnerCapability(c.clone()))
            .collect();
        if requires.is_empty() {
            requires.insert(RunnerCapability(os.as_str().to_string()));
            if os == RunnerOs::Macos && self.runner.pool == RunnerPool::MacosXcode {
                requires.insert(RunnerCapability("xcode".to_string()));
            }
        }

        RunnerRequirements {
            os: os.as_str().to_string(),
            arch,
            resources,
            requires,
            timeout_minutes: self.runner.timeout_minutes,
            caches: self.runner.caches.iter().copied().collect(),
        }
    }
}

fn synthesize_v2_legacy_pool(
    os: Option<RunnerOs>,
    resources: Option<ResourceTier>,
) -> RunnerPool {
    match (os, resources) {
        (Some(RunnerOs::Macos), _) | (_, Some(ResourceTier::MacosSlot)) => RunnerPool::MacosXcode,
        (_, Some(ResourceTier::Heavy)) => RunnerPool::LinuxHeavy,
        _ => RunnerPool::LinuxStandard,
    }
}

fn validate_check_steps(context: &str, checks: &[CheckStepConfig]) -> Result<(), ConfigError> {
    let mut seen_checks = BTreeSet::new();
    for check in checks {
        if check.name.trim().is_empty() || check.cmd.trim().is_empty() {
            return Err(ConfigError::validation(format!(
                "each {context} check entry requires non-empty name and cmd"
            )));
        }
        if !seen_checks.insert(check.name.as_str()) {
            return Err(ConfigError::validation(format!(
                "duplicate {context} check name '{}'",
                check.name
            )));
        }
    }
    Ok(())
}

fn validate_upstream_watch_config(
    schedule_name: &str,
    watch: &UpstreamWatchConfig,
) -> Result<(), ConfigError> {
    match &watch.source {
        UpstreamWatchSource::GithubReleases {
            repo, tag_prefix, ..
        } => {
            if repo.contains("://") {
                return Err(ConfigError::validation(format!(
                    "schedule '{schedule_name}' watch.source.repo must be '<owner>/<repo>', never a URL"
                )));
            }
            super::ProjectRepoEntry::parse_slug(repo, super::RepoRole::Primary).map_err(|_| {
                ConfigError::validation(format!(
                    "schedule '{schedule_name}' watch.source.repo '{repo}' must be a valid '<owner>/<repo>' slug"
                ))
            })?;
            if let Some(prefix) = tag_prefix
                && prefix
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || c == '/')
            {
                return Err(ConfigError::validation(format!(
                    "schedule '{schedule_name}' watch.source.tag_prefix '{prefix}' contains forbidden characters"
                )));
            }
        }
        UpstreamWatchSource::Rubygems { gem, .. } => {
            let trimmed = gem.trim();
            let valid = !trimmed.is_empty()
                && trimmed == gem
                && trimmed != "."
                && trimmed != ".."
                && !trimmed.contains("..")
                && trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
            if !valid {
                return Err(ConfigError::validation(format!(
                    "schedule '{schedule_name}' watch.source.gem '{gem}' must match ^[A-Za-z0-9._-]+$"
                )));
            }
        }
        UpstreamWatchSource::XcodeReleases { .. } | UpstreamWatchSource::RunnerToolchain { .. } => {
        }
    }
    Ok(())
}

/// Generate the JSON Schema for `.tsf.toml` v1 (`tsf ctl schema`).
pub fn repo_config_json_schema() -> serde_json::Value {
    let schema = schema_for!(RepoConfig);
    serde_json::to_value(schema).expect("RepoConfig JSON schema serialization cannot fail")
}
