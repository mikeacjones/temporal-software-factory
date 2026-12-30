//! Strict TOML configuration models (`host.toml`, `projects.toml`, `.tsf.toml`)
//! and JSON Schema export for `.tsf.toml` v1.

mod error;
mod host;
mod projects;
mod repo;

pub use error::ConfigError;
pub use host::{
    CapacityGroupConfig, CapacityHostConfig, DEFAULT_LEGACY_LINUX_PLATFORM_IMAGE,
    GitHostAdapterKind, GitHostConfig, GitHubAppConfig, GitHubHostConfig,
    HOST_MAX_TIMEOUT_MINUTES, HostConfig, IngressHostConfig, MAX_MACOS_SLOTS,
    ObservabilityHostConfig, RunnerAdapterKind, RunnerPlatformConfig, SigningHostConfig,
    TemporalHostConfig, TicketTrackerAdapterKind, TicketTrackerConfig,
    is_digest_pinned_docker_image,
};
pub use crate::execution_plan::{
    ResourceTier, RunnerArch, RunnerOs, RunnerRequirements,
};
pub use projects::{
    AmbiguousRepoError, AppleSigningMode, AutonomyMode, ProjectCiConfig, ProjectEntry,
    ProjectRepoEntry, ProjectTestFlightConfig, ProjectUpsertOutcome, ProjectsConfig,
    PublicAssetCopy, PublicSanitizationConfig, ReleaseStagingTrigger, RepoRole,
    ScheduledTicketPolicy,
};
pub use repo::{
    AdversarialConfig, AdversarialProbeMode, CheckGroupConfig, CheckStepConfig, CheckTier,
    CiAutomationConfig, ClimbConfig, ClimbDirection, EvidenceConfig, GitConfig, GovernanceConfig,
    MergeMethod, PerfDirection, PerfGuardConfig, PerfGuardMode, PerfOptimizeConfig,
    PreflightConfig, ProjectRuleConfig, ProjectRuleFileConfig, PromptsConfig, ReleaseArtifactSpec,
    ReleaseConfig, ReleaseStrategy, RepoConfig, RuleFileSource, RuleSeverity, RunnerCache,
    RunnerConfig, RunnerPool, ScheduleConfig, ScheduleTask, SelfHealingConfig, SimulatorConfig,
    SimulatorDeviceConfig, TriageConfig, UpstreamSourceConfig, UpstreamWatchConfig,
    UpstreamWatchSource, VersionBumpKind, WatchBootstrapMode, repo_config_json_schema,
};
