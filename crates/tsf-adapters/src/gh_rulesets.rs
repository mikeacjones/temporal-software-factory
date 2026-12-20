//! Host `gh` CLI adapter for idempotent GitHub Repository Rulesets
//! (`tsf-default-branch`, `tsf-immutable-tags`), GitHub Immutable Releases
//! (`PUT /repos/{owner}/{repo}/immutable-releases`), and read-only file fetches
//! during `--dry-run` onboarding (ADR-0004, ADR-0011).

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tsf_policy::config::{AutonomyMode, MergeMethod, RepoRole};

use crate::github_rulesets::{
    DEFAULT_BRANCH_RULESET_NAME, ExistingGitHubRuleset, GitHubImmutableReleasesAction,
    GitHubRulesetAction, IMMUTABLE_TAGS_RULESET_NAME, desired_github_default_branch_ruleset,
    desired_github_immutable_tags_ruleset, plan_github_immutable_releases,
    plan_github_ruleset_reconciliation,
};

use crate::host_checks::DEFAULT_GH_BIN;

#[derive(Debug, Error)]
pub enum GhRulesetsError {
    #[error("failed to execute gh CLI '{bin}': {source}")]
    Spawn {
        bin: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("gh api {method} {endpoint} failed (exit {code}): {stderr}")]
    CommandFailed {
        method: String,
        endpoint: String,
        code: i32,
        stderr: String,
    },

    #[error("failed to parse JSON from gh api {endpoint}: {source}")]
    JsonParse {
        endpoint: String,
        #[source]
        source: serde_json::Error,
    },

    #[error("failed to serialize Ruleset payload: {0}")]
    JsonSerialize(#[from] serde_json::Error),
}

/// Request to reconcile immutability protections on a single GitHub repository.
#[derive(Debug, Clone)]
pub struct ReconcileRepoProtectionsRequest {
    pub owner: String,
    pub repo: String,
    pub role: RepoRole,
    pub autonomy_mode: AutonomyMode,
    pub app_integration_id: Option<u64>,
    pub dry_run: bool,
}

/// Reconciliation outcome for a single Ruleset (`tsf-default-branch` or `tsf-immutable-tags`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesetReconcileOutcome {
    pub name: String,
    /// One of `"create"`, `"update"`, or `"unchanged"`.
    pub action: String,
    pub ruleset_id: Option<u64>,
    pub applied: bool,
}

/// Reconciliation outcome for GitHub Immutable Releases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImmutableReleasesOutcome {
    /// One of `"enable"` or `"already_enabled"`.
    pub action: String,
    pub applied: bool,
}

/// Complete reconciliation report for one repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoProtectionReport {
    pub repo: String,
    pub role: RepoRole,
    pub dry_run: bool,
    pub default_branch: RulesetReconcileOutcome,
    pub immutable_tags: RulesetReconcileOutcome,
    pub immutable_releases: ImmutableReleasesOutcome,
}

#[derive(Debug, Deserialize)]
struct RulesetListSummary {
    id: u64,
    name: String,
}

#[derive(Debug, Deserialize)]
struct CreatedRulesetResponse {
    id: u64,
}

#[derive(Debug, Deserialize)]
struct ImmutableReleasesStatus {
    enabled: bool,
}

/// Host `gh` CLI wrapper authenticated as the operator (`mikeacjones`).
#[derive(Debug, Clone)]
pub struct GhCliRulesetClient {
    gh_bin: PathBuf,
}

impl GhCliRulesetClient {
    /// Create a client invoking a specific `gh` executable path.
    pub fn new(gh_bin: impl Into<PathBuf>) -> Self {
        Self {
            gh_bin: gh_bin.into(),
        }
    }

    /// Resolve the default host `gh` executable (`/opt/homebrew/bin/gh` if present, else `gh`).
    pub fn resolve_default() -> Self {
        let homebrew = PathBuf::from(DEFAULT_GH_BIN);
        if homebrew.exists() {
            Self::new(homebrew)
        } else {
            Self::new("gh")
        }
    }

    pub fn gh_bin(&self) -> &Path {
        &self.gh_bin
    }

    /// Fetch raw file contents from a GitHub repository read-only via `gh api`
    /// (returns `Ok(None)` on HTTP `404`).
    pub fn fetch_repo_file_raw(
        &self,
        owner: &str,
        repo: &str,
        file_path: &str,
    ) -> Result<Option<String>, GhRulesetsError> {
        let endpoint = format!("repos/{owner}/{repo}/contents/{file_path}");
        let output = Command::new(&self.gh_bin)
            .args([
                "api",
                "-H",
                "Accept: application/vnd.github.raw+json",
                &endpoint,
            ])
            .output()
            .map_err(|source| GhRulesetsError::Spawn {
                bin: self.gh_bin.clone(),
                source,
            })?;

        if output.status.success() {
            return Ok(Some(String::from_utf8_lossy(&output.stdout).to_string()));
        }

        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if stderr.contains("404") || stderr.contains("Not Found") {
            return Ok(None);
        }

        Err(GhRulesetsError::CommandFailed {
            method: "GET".into(),
            endpoint,
            code: output.status.code().unwrap_or(-1),
            stderr,
        })
    }

    /// Idempotently plan (when `dry_run = true`) or enforce (when `dry_run = false`)
    /// `tsf-default-branch`, `tsf-immutable-tags`, and Immutable Releases on `owner/repo`.
    pub fn reconcile_repo_protections(
        &self,
        req: &ReconcileRepoProtectionsRequest,
    ) -> Result<RepoProtectionReport, GhRulesetsError> {
        let existing = self.fetch_managed_rulesets(&req.owner, &req.repo)?;

        let desired_branch = desired_github_default_branch_ruleset(
            req.role,
            req.autonomy_mode,
            req.app_integration_id,
            MergeMethod::Squash,
        );
        let desired_tags = desired_github_immutable_tags_ruleset();

        let branch_action = plan_github_ruleset_reconciliation(&existing, &desired_branch);
        let tags_action = plan_github_ruleset_reconciliation(&existing, &desired_tags);

        let currently_immutable = self.get_immutable_releases_enabled(&req.owner, &req.repo)?;
        let releases_action = plan_github_immutable_releases(currently_immutable);

        let default_branch = self.execute_ruleset_action(
            &req.owner,
            &req.repo,
            DEFAULT_BRANCH_RULESET_NAME,
            branch_action,
            req.dry_run,
        )?;
        let immutable_tags = self.execute_ruleset_action(
            &req.owner,
            &req.repo,
            IMMUTABLE_TAGS_RULESET_NAME,
            tags_action,
            req.dry_run,
        )?;
        let immutable_releases = self.execute_immutable_releases_action(
            &req.owner,
            &req.repo,
            releases_action,
            req.dry_run,
        )?;

        Ok(RepoProtectionReport {
            repo: format!("{}/{}", req.owner, req.repo),
            role: req.role,
            dry_run: req.dry_run,
            default_branch,
            immutable_tags,
            immutable_releases,
        })
    }

    pub(crate) fn fetch_immutable_releases_enabled(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<Option<bool>, GhRulesetsError> {
        self.get_immutable_releases_enabled(owner, repo)
    }

    pub(crate) fn enable_immutable_releases(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<(), GhRulesetsError> {
        let endpoint = format!("repos/{owner}/{repo}/immutable-releases");
        let _ = self.run_gh_api("PUT", &endpoint, None)?;
        Ok(())
    }

    pub(crate) fn api_request(
        &self,
        method: &str,
        endpoint: &str,
        json_body: Option<&str>,
    ) -> Result<String, GhRulesetsError> {
        self.run_gh_api(method, endpoint, json_body)
    }

    fn fetch_managed_rulesets(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<Vec<ExistingGitHubRuleset>, GhRulesetsError> {
        let list_endpoint = format!("repos/{owner}/{repo}/rulesets");
        let raw_list = self.run_gh_api("GET", &list_endpoint, None)?;
        let summaries: Vec<RulesetListSummary> = if raw_list.trim().is_empty() {
            Vec::new()
        } else {
            serde_json::from_str(&raw_list).map_err(|source| GhRulesetsError::JsonParse {
                endpoint: list_endpoint.clone(),
                source,
            })?
        };

        let mut full_rulesets = Vec::new();
        for summary in summaries {
            if summary.name != DEFAULT_BRANCH_RULESET_NAME
                && summary.name != IMMUTABLE_TAGS_RULESET_NAME
            {
                continue;
            }
            let detail_endpoint = format!("repos/{owner}/{repo}/rulesets/{}", summary.id);
            let raw_detail = self.run_gh_api("GET", &detail_endpoint, None)?;
            let parsed: ExistingGitHubRuleset =
                serde_json::from_str(&raw_detail).map_err(|source| GhRulesetsError::JsonParse {
                    endpoint: detail_endpoint,
                    source,
                })?;
            full_rulesets.push(parsed);
        }

        Ok(full_rulesets)
    }

    fn get_immutable_releases_enabled(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<Option<bool>, GhRulesetsError> {
        let endpoint = format!("repos/{owner}/{repo}/immutable-releases");
        match self.run_gh_api("GET", &endpoint, None) {
            Ok(raw) => {
                if raw.trim().is_empty() {
                    return Ok(None);
                }
                match serde_json::from_str::<ImmutableReleasesStatus>(&raw) {
                    Ok(status) => Ok(Some(status.enabled)),
                    Err(_) => Ok(None),
                }
            }
            Err(GhRulesetsError::CommandFailed { stderr, .. })
                if stderr.contains("404") || stderr.contains("Not Found") =>
            {
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    fn execute_ruleset_action(
        &self,
        owner: &str,
        repo: &str,
        name: &str,
        action: GitHubRulesetAction,
        dry_run: bool,
    ) -> Result<RulesetReconcileOutcome, GhRulesetsError> {
        match action {
            GitHubRulesetAction::Unchanged { id } => Ok(RulesetReconcileOutcome {
                name: name.into(),
                action: "unchanged".into(),
                ruleset_id: Some(id),
                applied: false,
            }),
            GitHubRulesetAction::Create(spec) => {
                if dry_run {
                    return Ok(RulesetReconcileOutcome {
                        name: name.into(),
                        action: "create".into(),
                        ruleset_id: None,
                        applied: false,
                    });
                }
                let endpoint = format!("repos/{owner}/{repo}/rulesets");
                let payload = serde_json::to_string(&spec)?;
                let resp = self.run_gh_api("POST", &endpoint, Some(&payload))?;
                let created_id = serde_json::from_str::<CreatedRulesetResponse>(&resp)
                    .ok()
                    .map(|r| r.id);
                Ok(RulesetReconcileOutcome {
                    name: name.into(),
                    action: "create".into(),
                    ruleset_id: created_id,
                    applied: true,
                })
            }
            GitHubRulesetAction::Update { id, spec } => {
                if dry_run {
                    return Ok(RulesetReconcileOutcome {
                        name: name.into(),
                        action: "update".into(),
                        ruleset_id: Some(id),
                        applied: false,
                    });
                }
                let endpoint = format!("repos/{owner}/{repo}/rulesets/{id}");
                let payload = serde_json::to_string(&spec)?;
                self.run_gh_api("PUT", &endpoint, Some(&payload))?;
                Ok(RulesetReconcileOutcome {
                    name: name.into(),
                    action: "update".into(),
                    ruleset_id: Some(id),
                    applied: true,
                })
            }
        }
    }

    fn execute_immutable_releases_action(
        &self,
        owner: &str,
        repo: &str,
        action: GitHubImmutableReleasesAction,
        dry_run: bool,
    ) -> Result<ImmutableReleasesOutcome, GhRulesetsError> {
        match action {
            GitHubImmutableReleasesAction::AlreadyEnabled => Ok(ImmutableReleasesOutcome {
                action: "already_enabled".into(),
                applied: false,
            }),
            GitHubImmutableReleasesAction::Enable => {
                if dry_run {
                    return Ok(ImmutableReleasesOutcome {
                        action: "enable".into(),
                        applied: false,
                    });
                }
                let endpoint = format!("repos/{owner}/{repo}/immutable-releases");
                self.run_gh_api("PUT", &endpoint, None)?;
                Ok(ImmutableReleasesOutcome {
                    action: "enable".into(),
                    applied: true,
                })
            }
        }
    }

    fn run_gh_api(
        &self,
        method: &str,
        endpoint: &str,
        json_body: Option<&str>,
    ) -> Result<String, GhRulesetsError> {
        let mut cmd = Command::new(&self.gh_bin);
        cmd.args(["api", "--method", method, endpoint]);
        if json_body.is_some() {
            cmd.args(["--input", "-"]);
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|source| GhRulesetsError::Spawn {
            bin: self.gh_bin.clone(),
            source,
        })?;

        if let Some(body) = json_body {
            let mut stdin = child.stdin.take().expect("piped stdin");
            stdin
                .write_all(body.as_bytes())
                .map_err(|source| GhRulesetsError::Spawn {
                    bin: self.gh_bin.clone(),
                    source,
                })?;
        }

        let output = child.wait_with_output().map_err(|source| GhRulesetsError::Spawn {
            bin: self.gh_bin.clone(),
            source,
        })?;

        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).to_string())
        } else {
            Err(GhRulesetsError::CommandFailed {
                method: method.into(),
                endpoint: endpoint.into(),
                code: output.status.code().unwrap_or(-1),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            })
        }
    }
}
