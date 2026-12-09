use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{ConfigError, HOST_MAX_TIMEOUT_MINUTES};

/// Host-owned registry of enrolled Projects (`~/Library/Application Support/tsf/projects.toml`).
///
/// Never editable by agents inside Runners (ADR-0011).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectsConfig {
    pub version: u32,
    #[serde(default)]
    pub projects: Vec<ProjectEntry>,
}

/// One enrolled Project spanning `1..N` repositories on the Git host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectEntry {
    pub project_id: String,
    pub enabled: bool,
    pub autonomy_mode: AutonomyMode,
    pub max_timeout_minutes: u32,
    pub max_concurrent_workitems: u32,
    pub explore_auto_ready: bool,
    pub schedules_enabled: bool,
    pub max_scheduled_runs_per_day: u32,
    pub scheduled_ticket_policy: ScheduledTicketPolicy,
    pub repos: Vec<ProjectRepoEntry>,
    #[serde(default)]
    pub public_sanitization: Option<PublicSanitizationConfig>,
}

/// Autonomy graduation level for a Project (ADR-0011, ADR-0012).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutonomyMode {
    HumanMerge,
    AutonomousSquash,
}

/// Policy governing whether scheduled Scout/intake tickets start as `tsf:intake` or `tsf:ready`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ScheduledTicketPolicy {
    Intake,
    AutoReady,
}

/// Role of a repository within a multi-repository Project (ADR-0011).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepoRole {
    Primary,
    CompanionWorking,
    PublicRelease,
}

/// One repository attached to an enrolled Project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectRepoEntry {
    pub owner: String,
    pub name: String,
    pub role: RepoRole,
}

/// Four-layer zero-leak sanitization rules required when a `public_release` repo is attached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicSanitizationConfig {
    pub include_paths: Vec<String>,
    pub public_owned_paths: Vec<String>,
    pub forbidden_patterns: Vec<String>,
    #[serde(default)]
    pub public_pages_urls: Vec<String>,
    pub ingest_public_issues: bool,
}

impl ProjectsConfig {
    /// Parse and validate `projects.toml` content.
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(input)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate all semantic invariants across enrolled Projects.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.version != 1 {
            return Err(ConfigError::validation(format!(
                "unsupported projects.toml version {}; expected 1",
                self.version
            )));
        }

        let mut seen_projects = BTreeSet::new();
        let mut seen_repos = BTreeSet::new();

        for project in &self.projects {
            if project.project_id.trim().is_empty() {
                return Err(ConfigError::validation(
                    "projects[].project_id must not be empty",
                ));
            }
            if !seen_projects.insert(project.project_id.as_str()) {
                return Err(ConfigError::validation(format!(
                    "duplicate project_id '{}'",
                    project.project_id
                )));
            }
            project.validate(&mut seen_repos)?;
        }

        Ok(())
    }

    /// Look up an enrolled repository by `(owner, name)` across enabled Projects.
    pub fn find_enrolled_repo(
        &self,
        owner: &str,
        name: &str,
    ) -> Option<(&ProjectEntry, &ProjectRepoEntry)> {
        for project in &self.projects {
            if !project.enabled {
                continue;
            }
            if let Some(repo) = project
                .repos
                .iter()
                .find(|r| r.owner.eq_ignore_ascii_case(owner) && r.name.eq_ignore_ascii_case(name))
            {
                return Some((project, repo));
            }
        }
        None
    }
}

impl ProjectEntry {
    fn validate(&self, seen_repos: &mut BTreeSet<(String, String)>) -> Result<(), ConfigError> {
        if self.max_timeout_minutes == 0 || self.max_timeout_minutes > HOST_MAX_TIMEOUT_MINUTES {
            return Err(ConfigError::validation(format!(
                "project '{}' max_timeout_minutes={} must be within 1..={}",
                self.project_id, self.max_timeout_minutes, HOST_MAX_TIMEOUT_MINUTES
            )));
        }
        if self.max_concurrent_workitems == 0 {
            return Err(ConfigError::validation(format!(
                "project '{}' max_concurrent_workitems must be >= 1",
                self.project_id
            )));
        }
        if self.repos.is_empty() {
            return Err(ConfigError::validation(format!(
                "project '{}' must declare at least one repository",
                self.project_id
            )));
        }

        let mut primary_count = 0usize;
        let mut has_public_release = false;

        for repo in &self.repos {
            if repo.owner.trim().is_empty() || repo.name.trim().is_empty() {
                return Err(ConfigError::validation(format!(
                    "project '{}' has a repository with empty owner or name",
                    self.project_id
                )));
            }
            let key = (
                repo.owner.to_ascii_lowercase(),
                repo.name.to_ascii_lowercase(),
            );
            if !seen_repos.insert(key) {
                return Err(ConfigError::validation(format!(
                    "duplicate enrolled repository '{}/{}'",
                    repo.owner, repo.name
                )));
            }
            match repo.role {
                RepoRole::Primary => primary_count += 1,
                RepoRole::CompanionWorking => {}
                RepoRole::PublicRelease => has_public_release = true,
            }
        }

        if primary_count != 1 {
            return Err(ConfigError::validation(format!(
                "project '{}' must have exactly 1 primary repository (found {primary_count})",
                self.project_id
            )));
        }

        if has_public_release {
            let sanitization = self.public_sanitization.as_ref().ok_or_else(|| {
                ConfigError::validation(format!(
                    "project '{}' attaches a public_release repo and must define [projects.public_sanitization]",
                    self.project_id
                ))
            })?;
            if sanitization.include_paths.is_empty() {
                return Err(ConfigError::validation(format!(
                    "project '{}' public_sanitization.include_paths must not be empty",
                    self.project_id
                )));
            }
            if sanitization.forbidden_patterns.is_empty() {
                return Err(ConfigError::validation(format!(
                    "project '{}' public_sanitization.forbidden_patterns must not be empty",
                    self.project_id
                )));
            }
        }

        Ok(())
    }
}
