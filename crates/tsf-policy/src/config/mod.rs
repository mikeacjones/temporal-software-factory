//! Strict TOML configuration models (`host.toml`, `projects.toml`, `.tsf.toml`)
//! and JSON Schema export for `.tsf.toml` v1.

mod error;
mod host;
mod projects;
mod repo;

pub use error::ConfigError;
pub use host::{
    CapacityHostConfig, GitHostAdapterKind, GitHostConfig, GitHubAppConfig, GitHubHostConfig,
    HOST_MAX_TIMEOUT_MINUTES, HostConfig, IngressHostConfig, MAX_MACOS_SLOTS,
    ObservabilityHostConfig, SigningHostConfig, TemporalHostConfig, TicketTrackerAdapterKind,
    TicketTrackerConfig,
};
pub use projects::{
    AmbiguousRepoError, AppleSigningMode, AutonomyMode, ProjectCiConfig, ProjectEntry,
    ProjectRepoEntry, ProjectTestFlightConfig, ProjectUpsertOutcome, ProjectsConfig,
    PublicAssetCopy, PublicSanitizationConfig, ReleaseStagingTrigger, RepoRole,
    ScheduledTicketPolicy,
};
pub use repo::{
    AdversarialConfig, AdversarialProbeMode, CheckStepConfig, CheckTier, ClimbConfig,
    ClimbDirection, EvidenceConfig, GitConfig, MergeMethod, PerfDirection, PerfGuardConfig,
    PerfGuardMode, PerfOptimizeConfig, PreflightConfig, RepoConfig, RunnerCache, RunnerConfig,
    RunnerPool, ScheduleConfig, ScheduleTask, SimulatorConfig, SimulatorDeviceConfig,
    TriageConfig, UpstreamSourceConfig, UpstreamWatchConfig, UpstreamWatchSource, VersionBumpKind,
    WatchBootstrapMode, repo_config_json_schema,
};
