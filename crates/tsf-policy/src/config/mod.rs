//! Strict TOML configuration models (`host.toml`, `projects.toml`, `.tsf.toml`)
//! and JSON Schema export for `.tsf.toml` v1.

mod error;
mod host;
mod projects;
mod repo;

pub use error::ConfigError;
pub use host::{
    CapacityHostConfig, GitHubAppConfig, GitHubHostConfig, HOST_MAX_TIMEOUT_MINUTES, HostConfig,
    IngressHostConfig, MAX_MACOS_SLOTS, ObservabilityHostConfig, SigningHostConfig,
    TemporalHostConfig,
};
pub use projects::{
    AutonomyMode, ProjectEntry, ProjectRepoEntry, ProjectUpsertOutcome, ProjectsConfig,
    PublicSanitizationConfig, RepoRole, ScheduledTicketPolicy,
};
pub use repo::{
    AdversarialConfig, AdversarialProbeMode, CheckStepConfig, CheckTier, ClimbConfig,
    ClimbDirection, EvidenceConfig, GitConfig, MergeMethod, PreflightConfig, RepoConfig,
    RunnerCache, RunnerConfig, RunnerPool, ScheduleConfig, ScheduleTask, SimulatorConfig,
    SimulatorDeviceConfig, TriageConfig, repo_config_json_schema,
};
