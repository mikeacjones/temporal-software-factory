use std::collections::{BTreeMap, BTreeSet};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::{ConfigError, HOST_MAX_TIMEOUT_MINUTES};
use crate::feature::FeaturePlanningLimits;
use crate::identity::{GitHostId, IdentityError, RepositoryRef, TicketTrackerId};

/// Error returned when bare `(owner, name)` coordinates match multiple repositories across
/// distinct `git_host`s within the same enrolled Project.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error(
    "repository '{owner}/{name}' in project '{project_id}' is ambiguous across multiple git_hosts ({hosts}); specify an explicit git_host"
)]
pub struct AmbiguousRepoError {
    pub project_id: String,
    pub owner: String,
    pub name: String,
    pub hosts: String,
}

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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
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
    #[serde(default)]
    pub testflight: Option<ProjectTestFlightConfig>,
    #[serde(default)]
    pub feature_planning: Option<FeaturePlanningLimits>,
    /// Host-owned `[projects.ci]` settings governing post-merge base-branch Brake publication (Spec §2.3, §2.6).
    #[serde(default, skip_serializing_if = "ProjectCiConfig::is_default")]
    pub ci: ProjectCiConfig,
    /// Optional Ticket tracker binding ID from `host.toml` `[ticket_trackers.<id>]` (defaults to `"github"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_tracker: Option<String>,
    /// Optional repository slug on the configured Ticket tracker when it differs from the primary
    /// Git host repository (e.g. `"operator/tickets-only"` on a hybrid `GitHub + Forgejo` Project).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_tracker_repository: Option<String>,
    /// Explicit operator acknowledgment of degraded native protection guarantees required when
    /// enrolling non-GitHub `human_merge` Projects (ADR-0020, Spec §2.4, §2.7).
    #[serde(default, skip_serializing_if = "is_false")]
    pub operator_acknowledged_protection_limitations: bool,
    /// Optional host-owned per-stage/role model overrides (`[projects.models]`), taking
    /// precedence over repository `.tsf.toml` `[models]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub models: Option<crate::harness::StageModelsConfig>,
}

const fn is_false(v: &bool) -> bool {
    !*v
}

/// Host-owned `[projects.ci]` settings in `projects.toml` (Spec §2.3, §2.6).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectCiConfig {
    /// When `true`, publish post-merge default-branch `tsf/check` Brakes to the Git host.
    /// Defaults to `false` to preserve pre-Phase-4 behavior for already-enrolled Projects.
    #[serde(default)]
    pub publish_base_checks: bool,
}

impl ProjectCiConfig {
    pub const fn is_default(&self) -> bool {
        !self.publish_base_checks
    }
}

/// Autonomy graduation level for a Project (ADR-0011, ADR-0012).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RepoRole {
    Primary,
    CompanionWorking,
    PublicRelease,
}

/// One repository attached to an enrolled Project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectRepoEntry {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    pub role: RepoRole,
    /// Optional Git host binding ID from `host.toml` `[git_hosts.<id>]` (defaults to `"github"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_host: Option<String>,
    /// Optional provider-canonical repository key (e.g. `"mikeacjones/shelfarr"`),
    /// backward-compatible with legacy `owner` + `name` fields (Spec §2.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
}

/// One declarative Layer-1 asset copy entry executed during `Public Release` extraction (Spec §4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PublicAssetCopy {
    pub src: String,
    pub dst: String,
    #[serde(default)]
    pub strip_png_metadata: bool,
}

/// Four-layer zero-leak sanitization rules required when a `public_release` repo is attached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PublicSanitizationConfig {
    pub include_paths: Vec<String>,
    pub public_owned_paths: Vec<String>,
    pub forbidden_patterns: Vec<String>,
    #[serde(default)]
    pub public_pages_urls: Vec<String>,
    pub ingest_public_issues: bool,
    #[serde(default)]
    pub asset_copies: Vec<PublicAssetCopy>,
}

/// Only explicit operator-triggered release staging is permitted (ADR-0015, Spec §5.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseStagingTrigger {
    #[default]
    Explicit,
}

/// Distribution signing mode for trusted host-side iOS archiving (ADR-0015).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AppleSigningMode {
    #[default]
    Manual,
}

/// Host-owned `[projects.testflight]` release-staging settings in `projects.toml` (ADR-0015, Spec §5.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProjectTestFlightConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub trigger: ReleaseStagingTrigger,
    #[serde(default = "default_signing_user")]
    pub signing_user: String,
    #[serde(default)]
    pub team_id: String,
    #[serde(default)]
    pub asc_app_id: String,
    #[serde(default)]
    pub bundle_id: String,
    #[serde(default)]
    pub scheme: String,
    #[serde(default)]
    pub signing_mode: AppleSigningMode,
    #[serde(default)]
    pub internal_only: bool,
    #[serde(default)]
    pub internal_group_ids: Vec<String>,
    #[serde(default = "default_processing_timeout_minutes")]
    pub processing_timeout_minutes: u32,
    #[serde(default = "default_build_number_floor")]
    pub build_number_floor: u64,
    #[serde(default, alias = "provisioning_profiles")]
    pub profiles: BTreeMap<String, String>,
    #[serde(default)]
    pub asc_key_id: Option<String>,
    #[serde(default)]
    pub asc_issuer_id: Option<String>,
    #[serde(default)]
    pub asc_key_keychain_account: Option<String>,
    #[serde(default = "default_signing_identity")]
    pub signing_identity: String,
    #[serde(default)]
    pub signing_keychain_path: Option<String>,
    #[serde(default = "default_export_method")]
    pub export_method: String,
}

fn default_signing_user() -> String {
    "tsf-signer".into()
}

const fn default_processing_timeout_minutes() -> u32 {
    45
}

const fn default_build_number_floor() -> u64 {
    1
}

fn default_signing_identity() -> String {
    "Apple Distribution".into()
}

fn default_export_method() -> String {
    "app-store-connect".into()
}

/// Outcome of upserting a Project into `projects.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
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
            git_host: None,
            repository: None,
        })
    }

    /// Return the effective [`GitHostId`] for this repository, defaulting to `"github"`.
    pub fn effective_git_host_id(&self) -> GitHostId {
        self.git_host
            .as_deref()
            .and_then(|raw| GitHostId::new(raw).ok())
            .unwrap_or_else(GitHostId::github)
    }

    /// Return the provider-canonical repository key (`repository` if set, otherwise `<owner>/<name>`).
    pub fn canonical_repository(&self) -> String {
        if let Some(repo) = self
            .repository
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            repo.to_string()
        } else {
            format!("{}/{}", self.owner, self.name)
        }
    }

    /// Return `(owner, name)` segments when either legacy `owner`/`name` are populated or
    /// `repository` is in `<owner>/<name>` form.
    pub fn effective_owner_and_name(&self) -> Option<(&str, &str)> {
        if !self.owner.trim().is_empty() && !self.name.trim().is_empty() {
            return Some((self.owner.as_str(), self.name.as_str()));
        }
        let repo = self.repository.as_deref()?.trim();
        let (owner, name) = repo.split_once('/')?;
        if owner.is_empty() || name.is_empty() || name.contains('/') {
            return None;
        }
        Some((owner, name))
    }

    /// Convert this configured repository entry into a validated [`RepositoryRef`].
    pub fn to_repository_ref(&self, web_url: Option<String>) -> Result<RepositoryRef, IdentityError> {
        let host = match &self.git_host {
            Some(raw) => GitHostId::new(raw.clone())?,
            None => GitHostId::github(),
        };
        RepositoryRef::new(host, self.canonical_repository(), web_url)
    }

    /// Return the canonical `<owner>/<repo>` string (or provider-canonical `repository` key).
    pub fn full_name(&self) -> String {
        self.canonical_repository()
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
        let mut seen_tracker_repos = BTreeSet::new();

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
            if project.enabled
                && let Some(tracker_repo) = project.effective_ticket_tracker_repository()
            {
                let tracker_key = (
                    project.effective_ticket_tracker_id().as_str().to_string(),
                    tracker_repo.to_ascii_lowercase(),
                );
                if !seen_tracker_repos.insert(tracker_key) {
                    return Err(ConfigError::validation(format!(
                        "project '{}' shares authoritative ticket tracker repository '{}:{}' with another enabled project",
                        project.project_id,
                        project.effective_ticket_tracker_id(),
                        tracker_repo
                    )));
                }
            }
            if let Some(models) = &project.models {
                models.validate()?;
            }
        }

        Ok(())
    }

    /// Look up an enrolled repository by `(owner, name)` across enabled Projects
    /// (matching both legacy `owner`/`name` entries and `repository = "<owner>/<name>"` entries).
    pub fn find_enrolled_repo(
        &self,
        owner: &str,
        name: &str,
    ) -> Option<(&ProjectEntry, &ProjectRepoEntry)> {
        for project in &self.projects {
            if !project.enabled {
                continue;
            }
            if let Some(repo) = project.repos.iter().find(|r| {
                r.effective_owner_and_name()
                    .is_some_and(|(o, n)| o.eq_ignore_ascii_case(owner) && n.eq_ignore_ascii_case(name))
            }) {
                return Some((project, repo));
            }
        }
        None
    }

    /// Look up an enrolled repository by provider-qualified [`RepositoryRef`] across enabled Projects.
    pub fn find_enrolled_repo_ref(
        &self,
        target: &RepositoryRef,
    ) -> Option<(&ProjectEntry, &ProjectRepoEntry)> {
        for project in &self.projects {
            if !project.enabled {
                continue;
            }
            if let Some(repo) = project.repos.iter().find(|r| {
                r.effective_git_host_id() == target.git_host
                    && r.canonical_repository()
                        .eq_ignore_ascii_case(target.repository.trim())
            }) {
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
    /// Return the effective [`TicketTrackerId`] for this Project, defaulting to `"github"`.
    pub fn effective_ticket_tracker_id(&self) -> TicketTrackerId {
        self.ticket_tracker
            .as_deref()
            .and_then(|raw| TicketTrackerId::new(raw).ok())
            .unwrap_or_else(TicketTrackerId::github)
    }

    /// Return the effective authoritative Ticket tracker repository slug (`<owner>/<repo>`),
    /// using explicit `ticket_tracker_repository` when set or defaulting to the `primary`
    /// repository's canonical slug (`P4H`, ADR-0020).
    pub fn effective_ticket_tracker_repository(&self) -> Option<String> {
        if let Some(explicit) = self
            .ticket_tracker_repository
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(explicit.to_string());
        }
        self.primary_repo().map(|r| r.canonical_repository())
    }

    /// Enforce the ADR-0020 native protection floor fail-closed at admission time.
    ///
    /// Returns `Some(reason)` whenever this Project attaches a non-GitHub working repository
    /// (`primary` or `companion_working`) and either targets `autonomous_squash` OR lacks
    /// explicit `operator_acknowledged_protection_limitations = true`.
    pub fn protection_floor_admission_error(&self) -> Option<String> {
        let has_non_github_working = self
            .working_repos()
            .iter()
            .any(|r| r.effective_git_host_id() != GitHostId::github());
        if !has_non_github_working {
            return None;
        }
        if self.autonomy_mode == AutonomyMode::AutonomousSquash {
            return Some(format!(
                "project '{}' attaches a non-GitHub working repository and cannot run under autonomy_mode = autonomous_squash (ADR-0020)",
                self.project_id
            ));
        }
        if !self.operator_acknowledged_protection_limitations {
            return Some(format!(
                "project '{}' attaches a non-GitHub working repository without operator_acknowledged_protection_limitations = true (ADR-0020)",
                self.project_id
            ));
        }
        None
    }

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

    /// Resolve a repository entry within this Project by `(owner, name)` and optional `git_host`.
    ///
    /// Matches both legacy `owner`/`name` fields and `repository = "<owner>/<name>"` via
    /// [`ProjectRepoEntry::effective_owner_and_name`].
    ///
    /// - When `git_host` is `Some(host)`, matches strictly
    ///   `(effective_git_host_id() == *host, effective_owner_and_name() == (owner, name))`.
    /// - When `git_host` is `None`, collects all entries matching `(owner, name)`; if multiple
    ///   entries match across distinct `git_host`s, returns `Err(AmbiguousRepoError)` fail-closed
    ///   instead of silently picking the first entry.
    pub fn resolve_repo_for_host(
        &self,
        git_host: Option<&GitHostId>,
        owner: &str,
        name: &str,
    ) -> Result<Option<&ProjectRepoEntry>, AmbiguousRepoError> {
        let slug_matches = |r: &ProjectRepoEntry| {
            r.effective_owner_and_name()
                .map(|(o, n)| o.eq_ignore_ascii_case(owner) && n.eq_ignore_ascii_case(name))
                .unwrap_or_else(|| {
                    r.owner.eq_ignore_ascii_case(owner) && r.name.eq_ignore_ascii_case(name)
                })
        };

        if let Some(host) = git_host {
            return Ok(self
                .repos
                .iter()
                .find(|r| r.effective_git_host_id() == *host && slug_matches(r)));
        }

        let matches: Vec<&ProjectRepoEntry> = self
            .repos
            .iter()
            .filter(|r| slug_matches(r))
            .collect();
        match matches.as_slice() {
            [] => Ok(None),
            [single] => Ok(Some(*single)),
            many => {
                let mut host_ids: Vec<String> = many
                    .iter()
                    .map(|r| r.effective_git_host_id().to_string())
                    .collect();
                host_ids.sort();
                host_ids.dedup();
                Err(AmbiguousRepoError {
                    project_id: self.project_id.clone(),
                    owner: owner.to_string(),
                    name: name.to_string(),
                    hosts: host_ids.join(", "),
                })
            }
        }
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

        if let Some(tracker) = &self.ticket_tracker {
            TicketTrackerId::new(tracker.clone()).map_err(|e| {
                ConfigError::validation(format!(
                    "project '{}' has invalid ticket_tracker '{tracker}': {e}",
                    self.project_id
                ))
            })?;
        }
        if let Some(tracker_repo) = &self.ticket_tracker_repository {
            let trimmed = tracker_repo.trim();
            if trimmed.is_empty() || trimmed != tracker_repo || !trimmed.contains('/') {
                return Err(ConfigError::validation(format!(
                    "project '{}' has invalid ticket_tracker_repository '{tracker_repo}' (expected '<owner>/<repo>')",
                    self.project_id
                )));
            }
        }

        let mut primary_count = 0usize;
        let mut public_release_count = 0usize;
        let mut has_non_github_working_repo = false;

        for repo in &self.repos {
            let git_host_id = match &repo.git_host {
                Some(raw) => GitHostId::new(raw.clone()).map_err(|e| {
                    ConfigError::validation(format!(
                        "project '{}' has invalid repo git_host '{raw}': {e}",
                        self.project_id
                    ))
                })?,
                None => GitHostId::github(),
            };
            if git_host_id != GitHostId::github() && repo.role != RepoRole::PublicRelease {
                has_non_github_working_repo = true;
            }

            let has_owner = !repo.owner.trim().is_empty();
            let has_name = !repo.name.trim().is_empty();
            if has_owner != has_name {
                return Err(ConfigError::validation(format!(
                    "project '{}' has a repository with partial owner/name (both must be set or omitted when using 'repository')",
                    self.project_id
                )));
            }
            let has_owner_and_name = has_owner && has_name;

            if let Some(raw_repo) = &repo.repository {
                let trimmed = raw_repo.trim();
                if trimmed.is_empty() || trimmed != raw_repo {
                    return Err(ConfigError::validation(format!(
                        "project '{}' has a repository with empty or whitespace-padded 'repository' field",
                        self.project_id
                    )));
                }
                if has_owner_and_name {
                    let combined = format!("{}/{}", repo.owner, repo.name);
                    if !combined.eq_ignore_ascii_case(trimmed) {
                        return Err(ConfigError::validation(format!(
                            "project '{}' repository '{}' conflicts with owner/name '{combined}'",
                            self.project_id, raw_repo
                        )));
                    }
                }
            } else if !has_owner_and_name {
                return Err(ConfigError::validation(format!(
                    "project '{}' has a repository with empty owner/name and missing 'repository'",
                    self.project_id
                )));
            }

            let canonical = repo.canonical_repository();
            let key = (
                git_host_id.as_str().to_string(),
                canonical.to_ascii_lowercase(),
            );
            if !seen_repos.insert(key) {
                return Err(ConfigError::validation(format!(
                    "duplicate enrolled repository '{canonical}' on git_host '{git_host_id}'"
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
            for (idx, copy) in sanitization.asset_copies.iter().enumerate() {
                validate_safe_relative_asset_path(
                    &self.project_id,
                    idx,
                    "src",
                    &copy.src,
                )?;
                validate_safe_relative_asset_path(
                    &self.project_id,
                    idx,
                    "dst",
                    &copy.dst,
                )?;
            }
        } else if let Some(sanitization) = &self.public_sanitization {
            for (idx, copy) in sanitization.asset_copies.iter().enumerate() {
                validate_safe_relative_asset_path(
                    &self.project_id,
                    idx,
                    "src",
                    &copy.src,
                )?;
                validate_safe_relative_asset_path(
                    &self.project_id,
                    idx,
                    "dst",
                    &copy.dst,
                )?;
            }
        }

        if let Some(tf) = &self.testflight {
            validate_project_testflight_config(&self.project_id, tf)?;
        }

        if let Some(fp) = &self.feature_planning {
            fp.validate().map_err(|msg| {
                ConfigError::validation(format!("project '{}': {msg}", self.project_id))
            })?;
        }

        if self.enabled
            && has_non_github_working_repo
            && self.autonomy_mode == AutonomyMode::AutonomousSquash
        {
            return Err(ConfigError::validation(format!(
                "project '{}' attaches a non-GitHub working repository and cannot enable autonomy_mode = \"autonomous_squash\" (degraded native protection guarantees require human_merge; ADR-0020)",
                self.project_id
            )));
        }

        Ok(())
    }
}

fn validate_safe_relative_asset_path(
    project_id: &str,
    idx: usize,
    field: &str,
    raw: &str,
) -> Result<(), ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed != raw {
        return Err(ConfigError::validation(format!(
            "project '{project_id}' public_sanitization.asset_copies[{idx}].{field} must be a non-empty relative path without surrounding whitespace"
        )));
    }
    if trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
        || trimmed.starts_with('~')
    {
        return Err(ConfigError::validation(format!(
            "project '{project_id}' public_sanitization.asset_copies[{idx}].{field} '{raw}' must be a relative POSIX path (no leading '/', '~', or backslashes)"
        )));
    }
    let segments: Vec<&str> = trimmed.split('/').collect();
    if segments.iter().any(|seg| seg.is_empty() || *seg == "." || *seg == "..") {
        return Err(ConfigError::validation(format!(
            "project '{project_id}' public_sanitization.asset_copies[{idx}].{field} '{raw}' must not contain empty, '.', or '..' path segments"
        )));
    }
    Ok(())
}

fn validate_project_testflight_config(
    project_id: &str,
    tf: &ProjectTestFlightConfig,
) -> Result<(), ConfigError> {
    if tf.processing_timeout_minutes == 0 || tf.processing_timeout_minutes > 180 {
        return Err(ConfigError::validation(format!(
            "project '{project_id}' testflight.processing_timeout_minutes={} must be within 1..=180",
            tf.processing_timeout_minutes
        )));
    }
    if tf.build_number_floor == 0 {
        return Err(ConfigError::validation(format!(
            "project '{project_id}' testflight.build_number_floor must be >= 1"
        )));
    }
    if !matches!(tf.export_method.as_str(), "app-store-connect" | "app-store") {
        return Err(ConfigError::validation(format!(
            "project '{project_id}' testflight.export_method '{}' must be 'app-store-connect' or 'app-store'",
            tf.export_method
        )));
    }
    if let Some(kc_path) = &tf.signing_keychain_path
        && (kc_path.trim().is_empty() || kc_path.contains('\0'))
    {
        return Err(ConfigError::validation(format!(
            "project '{project_id}' testflight.signing_keychain_path must be non-empty if specified"
        )));
    }
    if tf.enabled {
        for (name, val) in [
            ("signing_user", tf.signing_user.as_str()),
            ("team_id", tf.team_id.as_str()),
            ("asc_app_id", tf.asc_app_id.as_str()),
            ("bundle_id", tf.bundle_id.as_str()),
            ("scheme", tf.scheme.as_str()),
            ("signing_identity", tf.signing_identity.as_str()),
        ] {
            if val.trim().is_empty() {
                return Err(ConfigError::validation(format!(
                    "project '{project_id}' testflight.{name} must not be empty when testflight.enabled = true"
                )));
            }
        }
        if !tf.asc_app_id.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ConfigError::validation(format!(
                "project '{project_id}' testflight.asc_app_id '{}' must be numeric when testflight.enabled = true",
                tf.asc_app_id
            )));
        }
        if tf.internal_group_ids.is_empty()
            || tf.internal_group_ids.iter().any(|g| g.trim().is_empty())
        {
            return Err(ConfigError::validation(format!(
                "project '{project_id}' testflight.internal_group_ids must contain at least one non-empty group ID when testflight.enabled = true"
            )));
        }
        if tf.profiles.is_empty()
            || tf
                .profiles
                .iter()
                .any(|(k, v)| k.trim().is_empty() || v.trim().is_empty())
        {
            return Err(ConfigError::validation(format!(
                "project '{project_id}' testflight.profiles must contain at least one non-empty target -> profile mapping when testflight.enabled = true"
            )));
        }
    }
    Ok(())
}

/// Return `true` if `key` is a valid reverse-DNS Apple `CFBundleIdentifier` (e.g.
/// `"com.example.SpokenShelf"` or `"com.example.SpokenShelf.watchkitapp"`).
///
/// Requires at least two dot-separated non-empty segments containing only ASCII alphanumerics
/// or `-` (starting/ending with alphanumeric), matching Apple `ExportOptions.plist`
/// `<key>provisioningProfiles</key>` requirements (Spec §5.6).
pub fn is_valid_reverse_dns_bundle_id(key: &str) -> bool {
    let trimmed = key.trim();
    if trimmed.is_empty() || trimmed != key {
        return false;
    }
    let segments: Vec<&str> = trimmed.split('.').collect();
    if segments.len() < 2 {
        return false;
    }
    segments.iter().all(|seg| {
        !seg.is_empty()
            && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && seg.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
            && seg.bytes().last().is_some_and(|b| b.is_ascii_alphanumeric())
    })
}

impl ProjectTestFlightConfig {
    /// Return `true` if `key` is a valid reverse-DNS Apple `CFBundleIdentifier` (Spec §5.6).
    pub fn is_valid_reverse_dns_bundle_id(key: &str) -> bool {
        is_valid_reverse_dns_bundle_id(key)
    }

    /// Return any `[projects.testflight.profiles]` keys that do not match reverse-DNS
    /// `CFBundleIdentifier` format (e.g. legacy Xcode scheme/target names like `"SpokenShelf"`).
    pub fn legacy_non_bundle_id_profile_keys(&self) -> Vec<String> {
        self.profiles
            .keys()
            .filter(|k| !is_valid_reverse_dns_bundle_id(k))
            .cloned()
            .collect()
    }

    /// Strictly validate that every `[projects.testflight.profiles]` key is a reverse-DNS
    /// `CFBundleIdentifier` (Spec §5.6).
    pub fn validate_profile_bundle_ids(&self, project_id: &str) -> Result<(), ConfigError> {
        let bad = self.legacy_non_bundle_id_profile_keys();
        if bad.is_empty() {
            return Ok(());
        }
        Err(ConfigError::validation(format!(
            "project '{project_id}' testflight.profiles contains non-bundle-ID key(s) [{}]; \
             xcodebuild ExportOptions.plist requires quoted reverse-DNS CFBundleIdentifier keys \
             (e.g. \"{}\")",
            bad.join(", "),
            if self.bundle_id.trim().is_empty() {
                "com.example.App"
            } else {
                self.bundle_id.trim()
            }
        )))
    }

    /// Emit actionable diagnostics for any legacy target-name keys in `[projects.testflight.profiles]`.
    pub fn profile_bundle_id_warnings(&self, project_id: &str) -> Vec<String> {
        let bad = self.legacy_non_bundle_id_profile_keys();
        if bad.is_empty() {
            return Vec::new();
        }
        let example_id = if self.bundle_id.trim().is_empty() {
            "com.example.App"
        } else {
            self.bundle_id.trim()
        };
        vec![format!(
            "project '{project_id}' [projects.testflight.profiles] uses legacy non-bundle-ID key(s) \
             [{}]; replace with quoted reverse-DNS CFBundleIdentifier keys (e.g. \"{example_id}\") \
             so xcodebuild ExportOptions.plist maps provisioningProfiles cleanly (Spec §5.6)",
            bad.join(", ")
        )]
    }
}
