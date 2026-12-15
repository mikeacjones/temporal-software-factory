use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use schemars::{JsonSchema, schema_for};
use serde::{Deserialize, Serialize};

use super::{ConfigError, HOST_MAX_TIMEOUT_MINUTES, ProjectEntry, ScheduledTicketPolicy};

/// Repository-owned `.tsf.toml` v1 configuration (working repositories only;
/// never placed in `public_release` repositories, ADR-0011).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RepoConfig {
    pub version: u32,
    pub runner: RunnerConfig,
    pub git: GitConfig,
    #[serde(default)]
    pub preflight: Option<PreflightConfig>,
    #[serde(default)]
    pub simulator: Option<SimulatorConfig>,
    #[serde(default)]
    pub checks: Vec<CheckStepConfig>,
    #[serde(default)]
    pub adversarial: Option<AdversarialConfig>,
    #[serde(default)]
    pub evidence: Option<EvidenceConfig>,
    #[serde(default)]
    pub triage: TriageConfig,
    #[serde(default)]
    pub climbs: Vec<ClimbConfig>,
    #[serde(default)]
    pub schedules: Vec<ScheduleConfig>,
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
    pub pool: RunnerPool,
    pub timeout_minutes: u32,
    #[serde(default)]
    pub caches: Vec<RunnerCache>,
    #[serde(default)]
    pub task_pools: BTreeMap<String, RunnerPool>,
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
/// - `squash`: Opt-in squash merge. Note that GitHub's REST `merge_method: "squash"` always
///   attributes the squash commit's Git `Author` to the PR opener (`tsf-factory[bot]` on
///   App-opened PRs) and replaces the SSH signature with GitHub's `web-flow` signature.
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
    pub branch_prefix: String,
    /// Pull request merge method (`"rebase"`, `"merge"`, or `"squash"`). Defaults to `"rebase"` so
    /// App-opened PRs preserve the SSH-signed human `Author` instead of attributing commits to
    /// `tsf-factory[bot]` (`#76`).
    #[serde(default)]
    pub merge_method: MergeMethod,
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
pub enum ScheduleTask {
    Scout,
    Explore,
    Ratchet,
    Retro,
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
    pub prompt_file: String,
    pub pool: RunnerPool,
    #[serde(default)]
    pub ticket_policy: Option<ScheduledTicketPolicy>,
    #[serde(default = "default_true")]
    pub allow_noop: bool,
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

impl RepoConfig {
    /// Parse and validate `.tsf.toml` v1 content.
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(input)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate standalone `.tsf.toml` v1 invariants (including the host 40m ceiling).
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.version != 1 {
            return Err(ConfigError::validation(format!(
                "unsupported .tsf.toml version {}; expected 1",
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

        if self.git.base_branch.trim().is_empty() {
            return Err(ConfigError::validation("git.base_branch must not be empty"));
        }
        if self.git.branch_prefix.trim().is_empty() {
            return Err(ConfigError::validation(
                "git.branch_prefix must not be empty",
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
        let mut seen_checks = BTreeSet::new();
        for check in &self.checks {
            if check.name.trim().is_empty() || check.cmd.trim().is_empty() {
                return Err(ConfigError::validation(
                    "each [[checks]] entry requires non-empty name and cmd",
                ));
            }
            if !seen_checks.insert(check.name.as_str()) {
                return Err(ConfigError::validation(format!(
                    "duplicate [[checks]] name '{}'",
                    check.name
                )));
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

        let mut schedule_names = BTreeSet::new();
        for sched in &self.schedules {
            if sched.name.trim().is_empty()
                || sched.cron.trim().is_empty()
                || sched.timezone.trim().is_empty()
                || sched.prompt_file.trim().is_empty()
            {
                return Err(ConfigError::validation(
                    "each [[schedules]] entry requires non-empty name, cron, timezone, and prompt_file",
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
        }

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
}

/// Generate the JSON Schema for `.tsf.toml` v1 (`tsf ctl schema`).
pub fn repo_config_json_schema() -> serde_json::Value {
    let schema = schema_for!(RepoConfig);
    serde_json::to_value(schema).expect("RepoConfig JSON schema serialization cannot fail")
}
