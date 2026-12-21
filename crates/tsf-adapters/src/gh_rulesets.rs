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
use tsf_policy::protection::{ProtectionIntent, ProtectionReport};
use tsf_policy::workitem::DEFAULT_OPERATOR_LOGIN;

use crate::gh_operator::{GhCliOperatorClient, GhOperatorError, OperatorGitHubClient};
use crate::github_rulesets::{
    DEFAULT_BRANCH_RULESET_NAME, ExistingGitHubRuleset, GitHubImmutableReleasesAction,
    GitHubRulesetAction, IMMUTABLE_TAGS_RULESET_NAME, build_github_protection_report,
    desired_github_default_branch_ruleset, desired_github_immutable_tags_ruleset,
    plan_github_immutable_releases, plan_github_ruleset_reconciliation,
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

    #[error(
        "unauthorized host gh identity '{actual}': operator GitHub ruleset mutations must execute strictly as '{expected}' (never a [bot] identity)"
    )]
    UnauthorizedIdentity { expected: String, actual: String },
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
    expected_operator_login: Option<String>,
    hostname: Option<String>,
}

impl GhCliRulesetClient {
    /// Create a client invoking a specific `gh` executable path.
    ///
    /// Enforces `DEFAULT_OPERATOR_LOGIN` (`mikeacjones`) by default before any mutation so
    /// `--gh-bin` overrides can NEVER bypass operator identity verification.
    pub fn new(gh_bin: impl Into<PathBuf>) -> Self {
        Self {
            gh_bin: gh_bin.into(),
            expected_operator_login: Some(DEFAULT_OPERATOR_LOGIN.to_string()),
            hostname: None,
        }
    }

    /// Pin all `gh` CLI invocations to an explicit GitHub hostname (passes `--hostname <host>`
    /// and sets `GH_HOST=<host>` to override any ambient `GH_HOST`).
    pub fn with_hostname(mut self, hostname: impl Into<String>) -> Self {
        let host = hostname.into();
        let trimmed = host.trim();
        self.hostname = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
        self
    }

    /// Construct a client pinned strictly to `github.com`.
    pub fn for_github_com(gh_bin: impl Into<PathBuf>) -> Self {
        Self::new(gh_bin).with_hostname("github.com")
    }

    /// Require `gh api user` to resolve strictly to `expected_login` (never empty or a `[bot]`)
    /// before any mutating `gh api` call (`POST`/`PUT`/`PATCH`/`DELETE`).
    pub fn with_expected_operator_login(mut self, expected_login: impl Into<String>) -> Self {
        self.expected_operator_login = Some(expected_login.into());
        self
    }

    /// Resolve the default host `gh` executable (`/opt/homebrew/bin/gh` if present, else `gh`)
    /// enforcing `DEFAULT_OPERATOR_LOGIN` (`mikeacjones`) before any mutation.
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

    pub fn expected_operator_login(&self) -> Option<&str> {
        self.expected_operator_login
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    pub fn hostname(&self) -> Option<&str> {
        self.hostname.as_deref()
    }

    fn apply_operator_env(&self, cmd: &mut Command) {
        cmd.env("GH_PROMPT_DISABLED", "1");
        cmd.env_remove("GITHUB_TOKEN");
        cmd.env_remove("GH_TOKEN");
        if let Some(host) = self.hostname.as_deref() {
            cmd.env("GH_HOST", host);
        }
    }

    fn build_gh_api_command(
        &self,
        method: &str,
        endpoint: &str,
        has_json_body: bool,
    ) -> Command {
        let mut cmd = Command::new(&self.gh_bin);
        cmd.arg("api");
        if let Some(host) = self.hostname.as_deref() {
            cmd.args(["--hostname", host]);
        }
        cmd.args(["--method", method, endpoint]);
        self.apply_operator_env(&mut cmd);
        if has_json_body {
            cmd.args(["--input", "-"]);
            cmd.stdin(Stdio::piped());
        } else {
            cmd.stdin(Stdio::null());
        }
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        cmd
    }

    fn ensure_verified_operator(&self) -> Result<(), GhRulesetsError> {
        let expected = self
            .expected_operator_login
            .as_deref()
            .map(str::trim)
            .unwrap_or("");
        if expected.is_empty() || expected.ends_with("[bot]") {
            return Err(GhRulesetsError::UnauthorizedIdentity {
                expected: expected.to_string(),
                actual: String::new(),
            });
        }
        // Always perform a live `gh api user` check (with `GH_TOKEN`/`GITHUB_TOKEN` stripped)
        // immediately before each mutating operation; never cache across subprocesses.
        let mut op = GhCliOperatorClient::new(&self.gh_bin, expected);
        if let Some(host) = self.hostname.as_deref() {
            op = op.with_hostname(host);
        }
        let _verified = op
            .verify_operator_identity()
            .map_err(|err| match err {
                GhOperatorError::UnauthorizedIdentity { expected, actual } => {
                    GhRulesetsError::UnauthorizedIdentity { expected, actual }
                }
                GhOperatorError::Spawn { bin, source } => GhRulesetsError::Spawn { bin, source },
                GhOperatorError::CommandFailed {
                    method,
                    endpoint,
                    code,
                    stderr,
                } => GhRulesetsError::CommandFailed {
                    method,
                    endpoint,
                    code,
                    stderr,
                },
                GhOperatorError::JsonParse { endpoint, source } => {
                    GhRulesetsError::JsonParse { endpoint, source }
                }
                other => GhRulesetsError::CommandFailed {
                    method: "GET".into(),
                    endpoint: "user".into(),
                    code: -1,
                    stderr: other.to_string(),
                },
            })?;
        Ok(())
    }

    /// Fetch raw file contents from a GitHub repository read-only via `gh api`
    /// (returns `Ok(None)` on HTTP `404`), strictly isolating operator credentials.
    pub fn fetch_repo_file_raw(
        &self,
        owner: &str,
        repo: &str,
        file_path: &str,
    ) -> Result<Option<String>, GhRulesetsError> {
        let endpoint = format!("repos/{owner}/{repo}/contents/{file_path}");
        let mut cmd = Command::new(&self.gh_bin);
        cmd.arg("api");
        if let Some(host) = self.hostname.as_deref() {
            cmd.args(["--hostname", host]);
        }
        cmd.args([
            "-H",
            "Accept: application/vnd.github.raw+json",
            &endpoint,
        ]);
        self.apply_operator_env(&mut cmd);
        let output = cmd.output().map_err(|source| GhRulesetsError::Spawn {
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

    /// Inspect live GitHub Repository Rulesets and Immutable Releases state for `owner/repo`
    /// and construct a verified [`ProtectionReport`] evaluated against `intent` and
    /// `expected_integration_id`.
    pub fn inspect_live_protection_report(
        &self,
        owner: &str,
        repo: &str,
        intent: &ProtectionIntent,
        expected_integration_id: Option<u64>,
    ) -> Result<ProtectionReport, GhRulesetsError> {
        let existing = self.fetch_managed_rulesets(owner, repo)?;
        let immutable_enabled = self.get_immutable_releases_enabled(owner, repo)?;
        Ok(build_github_protection_report(
            intent,
            &existing,
            immutable_enabled,
            expected_integration_id,
        ))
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
        if !method.eq_ignore_ascii_case("GET") {
            self.ensure_verified_operator()?;
        }
        let mut cmd = self.build_gh_api_command(method, endpoint, json_body.is_some());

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

#[cfg(test)]
mod hostname_pinning_tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn gh_rulesets_for_github_com_pins_hostname_arg_and_env_override() {
        let pinned = GhCliRulesetClient::for_github_com("/usr/bin/gh");
        assert_eq!(pinned.hostname(), Some("github.com"));
        let cmd = pinned.build_gh_api_command("PUT", "repos/org/app/rulesets/1", true);
        let args: Vec<&str> = cmd
            .get_args()
            .map(|a| a.to_str().expect("utf8 arg"))
            .collect();
        assert_eq!(
            args,
            vec![
                "api",
                "--hostname",
                "github.com",
                "--method",
                "PUT",
                "repos/org/app/rulesets/1",
                "--input",
                "-",
            ]
        );
        assert!(
            cmd.get_envs()
                .any(|(k, v)| k == OsStr::new("GH_HOST") && v == Some(OsStr::new("github.com")))
        );

        let unpinned = GhCliRulesetClient::new("/usr/bin/gh");
        assert_eq!(unpinned.hostname(), None);
        let unpinned_cmd = unpinned.build_gh_api_command("GET", "repos/org/app/rulesets", false);
        let unpinned_args: Vec<&str> = unpinned_cmd
            .get_args()
            .map(|a| a.to_str().expect("utf8 arg"))
            .collect();
        assert_eq!(
            unpinned_args,
            vec!["api", "--method", "GET", "repos/org/app/rulesets"]
        );
    }
}
