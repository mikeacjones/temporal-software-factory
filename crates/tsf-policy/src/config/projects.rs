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

/// Outcome of upserting a Project into `projects.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectUpsertOutcome {
    Registered,
    Updated,
}

impl ProjectRepoEntry {
    /// Parse a strict `<owner>/<repo>` repository slug with the given role.
    pub fn parse_slug(slug: &str, role: RepoRole) -> Result<Self, ConfigError> {
        let trimmed = slug.trim();
        let mut parts = trimmed.split('/');
        let Some(owner) = parts.next() else {
            return Err(ConfigError::validation(format!(
                "invalid repository slug '{slug}'; expected '<owner>/<repo>'"
            )));
        };
        let Some(name) = parts.next() else {
            return Err(ConfigError::validation(format!(
                "invalid repository slug '{slug}'; expected '<owner>/<repo>'"
            )));
        };
        if parts.next().is_some()
            || !is_valid_repo_segment(owner)
            || !is_valid_repo_segment(name)
        {
            return Err(ConfigError::validation(format!(
                "invalid repository slug '{slug}'; expected '<owner>/<repo>' with safe path segments"
            )));
        }
        Ok(Self {
            owner: owner.to_string(),
            name: name.to_string(),
            role,
        })
    }

    /// Return the canonical `<owner>/<repo>` string.
    pub fn full_name(&self) -> String {
        format!("{}/{}", self.owner, self.name)
    }
}

fn is_valid_repo_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.contains("..")
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

impl ProjectsConfig {
    /// Parse and validate `projects.toml` content.
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(input)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate and serialize `projects.toml` into canonical pretty TOML text.
    pub fn to_toml_string(&self) -> Result<String, ConfigError> {
        self.validate()?;
        toml::to_string_pretty(self)
            .map_err(|e| ConfigError::validation(format!("failed to serialize projects.toml: {e}")))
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

    /// Insert a new Project or replace an existing Project with the same `project_id`,
    /// validating all registry invariants before mutating `self`.
    pub fn upsert_project(
        &mut self,
        entry: ProjectEntry,
    ) -> Result<ProjectUpsertOutcome, ConfigError> {
        let mut candidate = self.clone();
        let outcome = if let Some(existing) = candidate
            .projects
            .iter_mut()
            .find(|p| p.project_id == entry.project_id)
        {
            *existing = entry;
            ProjectUpsertOutcome::Updated
        } else {
            candidate.projects.push(entry);
            ProjectUpsertOutcome::Registered
        };
        candidate.validate()?;
        *self = candidate;
        Ok(outcome)
    }

    /// Serialize `ProjectsConfig` to pretty TOML.
    pub fn to_toml_pretty(&self) -> Result<String, ConfigError> {
        toml::to_string_pretty(self).map_err(|e| ConfigError::validation(e.to_string()))
    }

    /// Toggle `enabled` for an enrolled Project, returning its previous `enabled` state.
    pub fn set_project_enabled(
        &mut self,
        project_id: &str,
        enabled: bool,
    ) -> Result<bool, ConfigError> {
        let project = self
            .projects
            .iter_mut()
            .find(|p| p.project_id == project_id)
            .ok_or_else(|| {
                ConfigError::validation(format!(
                    "project_id '{project_id}' is not enrolled in projects.toml"
                ))
            })?;
        let previous = project.enabled;
        project.enabled = enabled;
        Ok(previous)
    }
}

impl ProjectEntry {
    /// Return the single `primary` repository of this Project.
    pub fn primary_repo(&self) -> Option<&ProjectRepoEntry> {
        self.repos.iter().find(|r| r.role == RepoRole::Primary)
    }

    /// Return all working repositories (`primary` first, followed by `companion_working` repos in
    /// declaration order), strictly excluding `RepoRole::PublicRelease` (`#34` AC 3, ADR-0011).
    pub fn working_repos(&self) -> Vec<&ProjectRepoEntry> {
        let mut out = Vec::new();
        for repo in &self.repos {
            if repo.role == RepoRole::Primary {
                out.push(repo);
            }
        }
        for repo in &self.repos {
            if repo.role == RepoRole::CompanionWorking {
                out.push(repo);
            }
        }
        out
    }

    /// Return all `companion_working` repositories attached to this Project.
    pub fn companion_working_repos(&self) -> Vec<&ProjectRepoEntry> {
        self.repos
            .iter()
            .filter(|r| r.role == RepoRole::CompanionWorking)
            .collect()
    }

    /// Return the passive `public_release` repository attached to this Project, if any.
    pub fn public_release_repo(&self) -> Option<&ProjectRepoEntry> {
        self.repos
            .iter()
            .find(|r| r.role == RepoRole::PublicRelease)
    }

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
        let mut public_release_count = 0usize;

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
                RepoRole::PublicRelease => public_release_count += 1,
            }
        }

        if primary_count != 1 {
            return Err(ConfigError::validation(format!(
                "project '{}' must have exactly 1 primary repository (found {primary_count})",
                self.project_id
            )));
        }

        if public_release_count > 1 {
            return Err(ConfigError::validation(format!(
                "project '{}' may attach at most 1 public_release repository (found {public_release_count})",
                self.project_id
            )));
        }

        if public_release_count == 1 {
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
