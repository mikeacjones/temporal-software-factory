//! Pure deterministic policy for two-stage zero-repository greenfield Project
//! inception (`workitem/inception/<ulid>`, `tsf ctl project new`, Spec §2.1 #5, ADR-0011).

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::config::{
    AutonomyMode, ProjectEntry, ProjectRepoEntry, RepoRole, RunnerPool, ScheduledTicketPolicy,
};
use crate::mcp::SlugOption;

/// Canonical GitHub issue label applied to Issue `#1` opened by `ProvisionRepository`.
pub const INCEPTION_WAYFINDER_LABEL: &str = "wayfinder:map";

/// Maximum permitted byte length for a GitHub repository slug.
pub const MAX_INCEPTION_SLUG_LEN: usize = 100;

/// Default Run timeout ceiling (minutes) assigned to newly provisioned Projects.
pub const DEFAULT_INCEPTION_TIMEOUT_MINUTES: u32 = 35;

/// Default concurrent Work item cap assigned to newly provisioned Projects.
pub const DEFAULT_INCEPTION_CONCURRENT_WORKITEMS: u32 = 2;

/// Default daily scheduled Runs cap assigned to newly provisioned Projects.
pub const DEFAULT_INCEPTION_SCHEDULED_RUNS_PER_DAY: u32 = 4;

/// Allowed GitHub repository owners for `tsf ctl project new --owner`.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
pub enum InceptionOwner {
    #[default]
    #[serde(rename = "mikeacjones")]
    Mikeacjones,
    #[serde(rename = "temporal-sa")]
    TemporalSa,
}

impl InceptionOwner {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mikeacjones => "mikeacjones",
            Self::TemporalSa => "temporal-sa",
        }
    }
}

impl fmt::Display for InceptionOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for InceptionOwner {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "mikeacjones" => Ok(Self::Mikeacjones),
            "temporal-sa" => Ok(Self::TemporalSa),
            other => Err(format!(
                "unsupported inception owner '{other}'; expected 'mikeacjones' or 'temporal-sa'"
            )),
        }
    }
}

/// Repository visibility passed to `gh repo create` (`--private` by default).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum InceptionVisibility {
    #[default]
    Private,
    Public,
}

impl InceptionVisibility {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Public => "public",
        }
    }

    pub const fn gh_create_flag(self) -> &'static str {
        match self {
            Self::Private => "--private",
            Self::Public => "--public",
        }
    }
}

impl fmt::Display for InceptionVisibility {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for InceptionVisibility {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "private" => Ok(Self::Private),
            "public" => Ok(Self::Public),
            other => Err(format!(
                "unsupported repository visibility '{other}'; expected 'private' or 'public'"
            )),
        }
    }
}

/// Canonical Temporal Workflow ID for greenfield Project inception (`workitem/inception/<ulid>`).
pub fn workitem_inception_workflow_id(inception_id: &str) -> String {
    format!("workitem/inception/{}", inception_id.trim())
}

/// Validate a proposed GitHub repository slug (`[a-z0-9][a-z0-9._-]{0,99}`, no `..`, no `/`, no `.git` suffix).
pub fn validate_inception_repo_slug(slug: &str) -> Result<(), String> {
    if slug.is_empty() {
        return Err("repository slug must not be empty".into());
    }
    if slug.len() > MAX_INCEPTION_SLUG_LEN {
        return Err(format!(
            "repository slug '{slug}' exceeds {MAX_INCEPTION_SLUG_LEN} characters"
        ));
    }
    if slug == "." || slug == ".." || slug.contains("..") {
        return Err(format!(
            "repository slug '{slug}' must not contain '..' path segments"
        ));
    }
    if slug == ".git" || slug.ends_with(".git") {
        return Err(format!(
            "repository slug '{slug}' must not end with '.git'"
        ));
    }

    let bytes = slug.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(format!(
            "repository slug '{slug}' must start with a lowercase ASCII letter or digit"
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "repository slug '{slug}' may only contain lowercase ASCII letters, digits, '-', '_', or '.'"
        ));
    }

    Ok(())
}

/// Resolve an operator's choice (`"1"`, `"2"`, `"3"`, or an exact proposed slug) against the 3 candidates.
pub fn resolve_inception_slug_choice(
    choice: &str,
    candidates: &[SlugOption],
) -> Result<SlugOption, String> {
    let trimmed = choice.trim();
    if trimmed.is_empty() {
        return Err("slug selection must not be empty (choose 1, 2, 3, or an exact slug)".into());
    }

    if let Ok(index_1_based) = trimmed.parse::<usize>() {
        if (1..=candidates.len()).contains(&index_1_based) {
            return Ok(candidates[index_1_based - 1].clone());
        }
        return Err(format!(
            "choice '{trimmed}' is out of range; expected 1..={}",
            candidates.len()
        ));
    }

    if let Some(found) = candidates.iter().find(|c| c.slug == trimmed) {
        return Ok(found.clone());
    }

    let valid_list: Vec<&str> = candidates.iter().map(|c| c.slug.as_str()).collect();
    Err(format!(
        "choice '{trimmed}' does not match 1..={} or any proposed slug ({})",
        candidates.len(),
        valid_list.join(", ")
    ))
}

/// Specification for rendering the initial seed commit files on `main`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InceptionSeedSpec {
    pub owner: InceptionOwner,
    pub slug: String,
    pub idea: String,
    pub rationale: String,
    #[serde(default)]
    pub pool: RunnerPool,
}

/// Render deterministic starter `README.md`, `AGENTS.md`, and `.tsf.toml` v1 files for the seed commit.
pub fn render_inception_seed_files(spec: &InceptionSeedSpec) -> BTreeMap<String, String> {
    let mut files = BTreeMap::new();

    let readme = format!(
        "# {slug}\n\n{idea}\n\n## Naming Rationale\n\n{rationale}\n\n## Status\n\nBootstrapped via Temporal Software Factory greenfield inception (`{owner}/{slug}`).\nSee Issue `#1` (`{label}`) for project planning and architecture decisions.\n",
        slug = spec.slug,
        idea = spec.idea.trim(),
        rationale = spec.rationale.trim(),
        owner = spec.owner.as_str(),
        label = INCEPTION_WAYFINDER_LABEL,
    );

    let agents_md = format!(
        "# {slug}\n\n## Project Overview\n\n{idea}\n\n## Workflow & Standards\n\n- Issues, Wayfinder maps, and specs live in GitHub Issues for `{owner}/{slug}`.\n- Factory verification checks are configured in `.tsf.toml` (v1).\n- Keep `.tsf.toml` `[[checks]]` non-empty and deterministic.\n",
        slug = spec.slug,
        idea = spec.idea.trim(),
        owner = spec.owner.as_str(),
    );

    let tsf_toml = match spec.pool {
        RunnerPool::LinuxStandard => concat!(
            "version = 1\n\n",
            "[runner]\n",
            "pool = \"linux-standard\"\n",
            "timeout_minutes = 25\n\n",
            "[git]\n",
            "base_branch = \"main\"\n",
            "branch_prefix = \"tsf/\"\n\n",
            "[[checks]]\n",
            "name = \"bootstrap-verify\"\n",
            "tier = \"hermetic\"\n",
            "cmd = \"test -f README.md && test -f AGENTS.md && test -f .tsf.toml\"\n",
        )
        .to_string(),
        RunnerPool::LinuxHeavy => concat!(
            "version = 1\n\n",
            "[runner]\n",
            "pool = \"linux-heavy\"\n",
            "timeout_minutes = 35\n\n",
            "[git]\n",
            "base_branch = \"main\"\n",
            "branch_prefix = \"tsf/\"\n\n",
            "[[checks]]\n",
            "name = \"bootstrap-verify\"\n",
            "tier = \"hermetic\"\n",
            "cmd = \"test -f README.md && test -f AGENTS.md && test -f .tsf.toml\"\n",
        )
        .to_string(),
        RunnerPool::MacosXcode => concat!(
            "version = 1\n\n",
            "[runner]\n",
            "pool = \"macos-xcode\"\n",
            "timeout_minutes = 35\n",
            "caches = [\"swiftpm\"]\n\n",
            "[git]\n",
            "base_branch = \"main\"\n",
            "branch_prefix = \"tsf/\"\n\n",
            "[preflight]\n",
            "require_bins = [\"xcodebuild\", \"xcrun\", \"xcodegen\"]\n",
            "commands = [\"xcodebuild -version\", \"xcodegen --version\"]\n\n",
            "[[checks]]\n",
            "name = \"bootstrap-verify\"\n",
            "tier = \"hermetic\"\n",
            "cmd = \"test -f README.md && test -f AGENTS.md && test -f .tsf.toml\"\n",
        )
        .to_string(),
    };

    files.insert("README.md".into(), readme);
    files.insert("AGENTS.md".into(), agents_md);
    files.insert(".tsf.toml".into(), tsf_toml);
    files
}

/// Hidden HTML marker embedded in Issue `#1` (`wayfinder:map`) for idempotent retry detection.
pub fn inception_issue_dedupe_marker(inception_id: &str) -> String {
    format!("<!-- tsf-inception: {} -->", inception_id.trim())
}

/// Deterministic title for Issue `#1` (`wayfinder:map`).
pub fn render_wayfinder_seed_issue_title(slug: &str) -> String {
    format!("Wayfinder Map: {slug}")
}

/// Render the Issue `#1` (`wayfinder:map`) body seeded with the operator's raw idea.
pub fn render_wayfinder_seed_issue_body(
    inception_id: &str,
    idea: &str,
    slug: &str,
    rationale: &str,
) -> String {
    let marker = inception_issue_dedupe_marker(inception_id);
    format!(
        "{marker}\n\n## Project Idea\n\n{idea}\n\n## Selected Repository Slug\n\n- **Slug**: `{slug}`\n- **Rationale**: {rationale}\n\n## Next Steps\n\nUse this `{label}` ticket to align on domain vocabulary (`GLOSSARY.md`), architecture decisions (`docs/adr/`), and initial vertical delivery slices.\n",
        idea = idea.trim(),
        rationale = rationale.trim(),
        label = INCEPTION_WAYFINDER_LABEL,
    )
}

/// Build the system prompt for Stage 1 `AgentTaskRole::Inception`.
pub fn build_inception_system_prompt(
    owner: InceptionOwner,
    visibility: InceptionVisibility,
) -> String {
    format!(
        "You are executing Stage 1 of Greenfield Project Inception for GitHub owner '{}' (visibility: '{}'). \
This is a read-only zero-repository naming & bootstrap Task inside an empty scratch /workspace. \
Do NOT run git init or create files. Propose exactly 3 distinct, concise, memorable lowercase kebab-case \
GitHub repository slugs (`[a-z0-9][a-z0-9._-]{{0,99}}`, no slashes, no `.git` suffix) with a clear 1-2 sentence \
rationale for each, and submit them via the MCP tool `submit_proposal` (`kind = \"inception_slugs\"`). \
`submit_proposal` probes live GitHub `GET /repos/{}/<slug>` and host `projects.toml` availability synchronously: \
if any candidate already exists, replace the colliding slug(s) and call `submit_proposal` again until accepted.",
        owner.as_str(),
        visibility.as_str(),
        owner.as_str(),
    )
}

/// Build the bounded prompt packet staged at `/run/context/workitem.md` and passed to Stage 1 `Inception`.
pub fn build_inception_prompt_packet(
    inception_id: &str,
    owner: InceptionOwner,
    visibility: InceptionVisibility,
    idea: &str,
) -> String {
    format!(
        "# Greenfield Project Inception (`{inception_id}`)\n\n\
- **Target GitHub Owner**: `{owner}`\n\
- **Visibility**: `{visibility}`\n\n\
## Operator Idea\n\n\
{idea}\n\n\
## Required Action\n\n\
Call `submit_proposal` with `kind = \"inception_slugs\"`, providing:\n\
1. `candidates`: exactly 3 unique, collision-free repository slugs under `{owner}/<slug>` with non-empty `rationale`s.\n\
2. `summary_md`: brief summary of the naming direction.\n",
        owner = owner.as_str(),
        visibility = visibility.as_str(),
        idea = idea.trim(),
    )
}

/// Construct the initial `projects.toml` [`ProjectEntry`] for a newly provisioned greenfield repository
/// (`autonomy_mode = "human_merge"`, `enabled = true`).
pub fn build_inception_project_entry(owner: InceptionOwner, slug: &str) -> ProjectEntry {
    ProjectEntry {
        project_id: slug.to_string(),
        enabled: true,
        autonomy_mode: AutonomyMode::HumanMerge,
        max_timeout_minutes: DEFAULT_INCEPTION_TIMEOUT_MINUTES,
        max_concurrent_workitems: DEFAULT_INCEPTION_CONCURRENT_WORKITEMS,
        explore_auto_ready: false,
        schedules_enabled: false,
        max_scheduled_runs_per_day: DEFAULT_INCEPTION_SCHEDULED_RUNS_PER_DAY,
        scheduled_ticket_policy: ScheduledTicketPolicy::Intake,
        repos: vec![ProjectRepoEntry {
            owner: owner.as_str().to_string(),
            name: slug.to_string(),
            role: RepoRole::Primary,
            git_host: None,
            repository: None,
        }],
        public_sanitization: None,
        testflight: None,
        feature_planning: None,
        ci: Default::default(),
        ticket_tracker: None,
        ticket_tracker_repository: None,
        operator_acknowledged_protection_limitations: false,
        models: None,
    }
}
