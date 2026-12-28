//! Host `gh` CLI adapter for idempotent GitHub Repository Rulesets
//! (`tsf-default-branch`, `tsf-immutable-tags`), GitHub Immutable Releases
//! (`PUT /repos/{owner}/{repo}/immutable-releases`), and read-only file fetches
//! during `--dry-run` onboarding (ADR-0004, ADR-0011).

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tsf_policy::config::{AutonomyMode, MergeMethod, RepoRole};
use tsf_policy::console_contracts_v2::{
    RequiredStatusCheckEntry, RequiredStatusCheckSource, RequiredStatusChecksSnapshot,
    RulesetRequiredChecksSnapshot,
};
use tsf_policy::protection::{ProtectionIntent, ProtectionReport};
use tsf_policy::workitem::DEFAULT_OPERATOR_LOGIN;

use crate::gh_operator::{GhCliOperatorClient, GhOperatorError, OperatorGitHubClient};
use crate::github_rulesets::{
    DEFAULT_BRANCH_PR_RULESET_NAME, DEFAULT_BRANCH_RULESET_NAME, ExistingGitHubRuleset,
    GitHubImmutableReleasesAction, GitHubRulesetAction, IMMUTABLE_TAGS_RULESET_NAME,
    build_github_protection_report, desired_github_default_branch_ruleset,
    desired_github_immutable_tags_ruleset, desired_github_pr_gate_ruleset,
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

    #[error("invalid required status check reconciliation request: {0}")]
    Validation(String),

    #[error("required status check concurrency conflict: {0}")]
    Conflict(String),
}

/// Official GitHub Actions GitHub App integration ID (`15368`).
pub const GITHUB_ACTIONS_INTEGRATION_ID: i64 = 15368;

/// Returns `true` iff a required status check's `app_id` / `integration_id` (`Option<i64>`)
/// represents GitHub Actions (`15368`) or "any source" (`None` or `-1`). Third-party / TSF
/// GitHub App checks (e.g. `6139565`) return `false` and MUST be preserved untouched!
pub fn is_github_actions_or_any_integration(integration_id: Option<i64>) -> bool {
    matches!(
        integration_id,
        None | Some(-1) | Some(GITHUB_ACTIONS_INTEGRATION_ID)
    )
}

pub fn is_forbidden_tsf_context(ctx: &str) -> bool {
    let lower = ctx.trim().to_ascii_lowercase();
    lower == "tsf" || lower.starts_with("tsf/")
}

pub fn compute_required_checks_snapshot_sha256(
    snapshot: &RequiredStatusChecksSnapshot,
) -> Result<String, GhRulesetsError> {
    let bytes = serde_json::to_vec(snapshot)?;
    Ok(crate::crypto::sha256_hex(&bytes))
}

#[derive(Debug, Clone)]
enum FnmatchToken {
    /// `**/` matching 0 or more directory segments (`""` or any prefix ending in `'/'`).
    DoubleStarSlash,
    /// `*` (and terminal `**` under Ruby `File.fnmatch(..., FNM_PATHNAME)`) matching 0 or more
    /// non-`'/'` bytes.
    Star,
    /// `?` matching any single byte except `'/'`.
    Question,
    /// `[...]` character class matching a single non-`'/'` byte.
    CharClass { negated: bool, ranges: Vec<(u8, u8)> },
    /// Literal byte.
    Literal(u8),
}

fn parse_fnmatch_tokens(pattern: &str) -> Result<Vec<FnmatchToken>, &'static str> {
    let p = pattern.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    while i < p.len() {
        let b = p[i];
        // Unsupported brace expansion or extglob syntax -> fail closed (`Err(...)`).
        if b == b'{' || b == b'}' {
            return Err("unsupported brace expansion in ref glob");
        }
        if matches!(b, b'@' | b'+' | b'!') && i + 1 < p.len() && p[i + 1] == b'(' {
            return Err("unsupported extglob syntax in ref glob");
        }
        if b == b'*' {
            if i + 1 < p.len() && p[i + 1] == b'*' {
                // Round 5 P1-2: Ruby `File.fnmatch(..., FNM_PATHNAME)` ONLY treats `**/` as a
                // recursive directory-segment matcher when it starts at a path-component boundary
                // (`i == 0 || p[i - 1] == b'/'`)! Otherwise (e.g. `refs/heads/ma**/in`), `**`
                // behaves like `*` (non-`/` only) followed by literal `/`.
                if i + 2 < p.len() && p[i + 2] == b'/' && (i == 0 || p[i - 1] == b'/') {
                    tokens.push(FnmatchToken::DoubleStarSlash);
                    i += 3;
                } else {
                    tokens.push(FnmatchToken::Star);
                    i += 2;
                }
            } else {
                tokens.push(FnmatchToken::Star);
                i += 1;
            }
        } else if b == b'?' {
            tokens.push(FnmatchToken::Question);
            i += 1;
        } else if b == b'[' {
            i += 1;
            if i >= p.len() {
                return Err("unclosed character class in ref glob");
            }
            let negated = if p[i] == b'!' || p[i] == b'^' {
                i += 1;
                true
            } else {
                false
            };
            let mut ranges = Vec::new();
            let mut first = true;
            let mut closed = false;
            while i < p.len() {
                if p[i] == b']' && !first {
                    i += 1;
                    closed = true;
                    break;
                }
                first = false;
                let start_ch = p[i];
                if i + 2 < p.len() && p[i + 1] == b'-' && p[i + 2] != b']' {
                    let end_ch = p[i + 2];
                    if start_ch <= end_ch {
                        ranges.push((start_ch, end_ch));
                    } else {
                        ranges.push((end_ch, start_ch));
                    }
                    i += 3;
                } else {
                    ranges.push((start_ch, start_ch));
                    i += 1;
                }
            }
            if !closed || ranges.is_empty() {
                return Err("unclosed or empty character class in ref glob");
            }
            tokens.push(FnmatchToken::CharClass { negated, ranges });
        } else if b == b'\\' && i + 1 < p.len() {
            tokens.push(FnmatchToken::Literal(p[i + 1]));
            i += 2;
        } else {
            tokens.push(FnmatchToken::Literal(b));
            i += 1;
        }
    }
    Ok(tokens)
}

/// Checked Ruby/GitHub `File.fnmatch(..., FNM_PATHNAME)` ref glob matcher:
/// - `**/` matches 0 or more directory segments (`refs/heads/**/*` matches `refs/heads/main`
///   AND `refs/heads/a/b/main`),
/// - `*` AND terminal `**` (without trailing `/`) match 0 or more non-`/` bytes ONLY
///   (`refs/heads/release/**` does NOT match `refs/heads/release/v1/hotfix`),
/// - `?` matches any single byte EXCEPT `/`,
/// - `[...]` matches character classes/ranges/negation against a single non-`/` byte,
/// - Malformed or unsupported syntax (unclosed `[`, `{...}`, extglob) returns `Err(...)` so
///   callers fail closed conservatively!
pub fn fnmatch_ref_glob_checked(pattern: &str, text: &str) -> Result<bool, &'static str> {
    let tokens = parse_fnmatch_tokens(pattern)?;
    let t = text.as_bytes();
    let pn = tokens.len();
    let tn = t.len();
    let mut dp = vec![vec![false; tn + 1]; pn + 1];
    dp[pn][tn] = true;
    for i in (0..pn).rev() {
        match &tokens[i] {
            FnmatchToken::DoubleStarSlash => {
                // Matches 0 directories (`dp[i+1][j]`) OR `t[j..=k]` where `t[k] == b'/'`
                // followed by `dp[i+1][k+1]`.
                let mut has_slash_suffix_match = false;
                for j in (0..=tn).rev() {
                    if j < tn && t[j] == b'/' && dp[i + 1][j + 1] {
                        has_slash_suffix_match = true;
                    }
                    dp[i][j] = dp[i + 1][j] || has_slash_suffix_match;
                }
            }
            FnmatchToken::Star => {
                for j in (0..=tn).rev() {
                    dp[i][j] = dp[i + 1][j] || (j < tn && t[j] != b'/' && dp[i][j + 1]);
                }
            }
            FnmatchToken::Question => {
                for j in (0..tn).rev() {
                    dp[i][j] = t[j] != b'/' && dp[i + 1][j + 1];
                }
            }
            FnmatchToken::CharClass { negated, ranges } => {
                for j in (0..tn).rev() {
                    let ch = t[j];
                    if ch != b'/' {
                        let in_set = ranges.iter().any(|&(lo, hi)| ch >= lo && ch <= hi);
                        dp[i][j] = (in_set ^ *negated) && dp[i + 1][j + 1];
                    }
                }
            }
            FnmatchToken::Literal(lit) => {
                for j in (0..tn).rev() {
                    dp[i][j] = t[j] == *lit && dp[i + 1][j + 1];
                }
            }
        }
    }
    Ok(dp[0][0])
}

/// Convenience wrapper for [`fnmatch_ref_glob_checked`] returning `false` on malformed patterns.
pub fn fnmatch_ref_glob(pattern: &str, text: &str) -> bool {
    fnmatch_ref_glob_checked(pattern, text).unwrap_or(false)
}

fn ref_pattern_matches_checked(
    pattern: &str,
    full_ref: &str,
    default_branch: &str,
) -> Result<bool, &'static str> {
    let p = pattern.trim();
    if p == "~DEFAULT_BRANCH" || p == "~ALL" {
        return Ok(true);
    }
    if p == full_ref || p == default_branch {
        return Ok(true);
    }
    fnmatch_ref_glob_checked(p, full_ref)
}

/// Return `true` iff a GitHub branch Ruleset's `conditions.ref_name` targets `default_branch`
/// (and does not exclude it). Used for inspection / conflict detection across ALL active rulesets
/// affecting `default_branch` (including `~ALL`, multi-branch, and conservatively any malformed
/// or unsupported glob pattern in `include`!).
pub fn ruleset_targets_default_branch(detail: &Value, default_branch: &str) -> bool {
    let full_ref = format!("refs/heads/{default_branch}");
    let Some(ref_name) = detail
        .get("conditions")
        .and_then(|c| c.get("ref_name"))
    else {
        return false;
    };
    let includes: Vec<&str> = ref_name
        .get("include")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    // Fail closed conservatively during inspection: any malformed/unsupported include pattern
    // is treated as possibly matching `default_branch`.
    if !includes.iter().any(|pat| {
        matches!(
            ref_pattern_matches_checked(pat, &full_ref, default_branch),
            Ok(true) | Err(_)
        )
    }) {
        return false;
    }
    let excludes: Vec<&str> = ref_name
        .get("exclude")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    // Fail closed conservatively: malformed/unsupported exclude pattern does NOT suppress a match.
    !excludes.iter().any(|pat| {
        matches!(
            ref_pattern_matches_checked(pat, &full_ref, default_branch),
            Ok(true)
        )
    })
}

/// Return `true` iff a GitHub branch Ruleset applies **EXCLUSIVELY** to `default_branch`
/// (`include` is non-empty and every entry is strictly `"~DEFAULT_BRANCH"` or exact
/// `"refs/heads/<default_branch>"`, with zero wildcards, zero `~ALL`, zero other branches,
/// and empty `exclude`).
pub fn is_default_branch_exclusive_ruleset(detail: &Value, default_branch: &str) -> bool {
    if !ruleset_targets_default_branch(detail, default_branch) {
        return false;
    }
    let full_ref = format!("refs/heads/{default_branch}");
    let Some(ref_name) = detail
        .get("conditions")
        .and_then(|c| c.get("ref_name"))
    else {
        return false;
    };
    let includes: Vec<&str> = ref_name
        .get("include")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if includes.is_empty() {
        return false;
    }
    let has_excludes = ref_name
        .get("exclude")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty());
    if has_excludes {
        return false;
    }
    includes.iter().all(|pat| {
        let p = pat.trim();
        p == "~DEFAULT_BRANCH" || p == full_ref
    })
}

/// Outcome returned by [`GhCliRulesetClient::remove_default_branch_required_status_checks`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileRequiredChecksOutcome {
    pub repo: String,
    pub default_branch: String,
    pub removed_contexts: Vec<String>,
    pub remaining_required_checks: Vec<String>,
    pub pre_change_snapshot: RequiredStatusChecksSnapshot,
    pub applied: bool,
}

/// Normalize any-source integration IDs (`None` and `Some(-1)`) into a single canonical
/// `Some(-1)` representation while preserving every positive GitHub App ID verbatim!
fn normalize_binding_integration_id(integration_id: Option<i64>) -> Option<i64> {
    match integration_id {
        None | Some(-1) => Some(-1),
        Some(other) => Some(other),
    }
}

/// Complete post-write surviving-binding verifier shared identically by BOTH live
/// [`GhCliRulesetClient::remove_default_branch_required_status_checks`] AND startup crash
/// recovery (`onboarding.reconcile_required_checks`):
/// 1. Proves ZERO GitHub-Actions-or-any-source entries matching `contexts_to_remove` remain
///    in `post_snapshot.checks`.
/// 2. Proves EVERY surviving `(source, ruleset_id, context, integration_id)` binding from
///    `pre_snapshot.checks` (treating `None` and `Some(-1)` as equivalent any-source bindings,
///    and enforcing exact equality for every positive `app_id`) is STILL present in
///    `post_snapshot.checks`!
pub fn verify_post_write_required_checks_preserved(
    pre_snapshot: &RequiredStatusChecksSnapshot,
    post_snapshot: &RequiredStatusChecksSnapshot,
    contexts_to_remove: &[String],
) -> Result<(), String> {
    let remove_set: BTreeSet<String> = contexts_to_remove
        .iter()
        .map(|c| c.trim().to_ascii_lowercase())
        .filter(|c| !c.is_empty())
        .collect();
    let still_present: Vec<String> = post_snapshot
        .checks
        .iter()
        .filter(|e| {
            is_github_actions_or_any_integration(e.integration_id)
                && remove_set.contains(&e.context.trim().to_ascii_lowercase())
        })
        .map(|e| e.context.clone())
        .collect();
    if !still_present.is_empty() {
        return Err(format!(
            "post-write verification failed: required status checks {still_present:?} still remain enforced on '{}@{}'",
            post_snapshot.repo, post_snapshot.default_branch
        ));
    }
    let post_bindings: BTreeSet<(RequiredStatusCheckSource, Option<u64>, String, Option<i64>)> =
        post_snapshot
            .checks
            .iter()
            .map(|e| {
                (
                    e.source,
                    e.ruleset_id,
                    e.context.trim().to_ascii_lowercase(),
                    normalize_binding_integration_id(e.integration_id),
                )
            })
            .collect();
    for surviving in pre_snapshot.checks.iter().filter(|e| {
        !(is_github_actions_or_any_integration(e.integration_id)
            && remove_set.contains(&e.context.trim().to_ascii_lowercase()))
    }) {
        let key = (
            surviving.source,
            surviving.ruleset_id,
            surviving.context.trim().to_ascii_lowercase(),
            normalize_binding_integration_id(surviving.integration_id),
        );
        if !post_bindings.contains(&key) {
            return Err(format!(
                "post-write verification failed: surviving required status check '{}' (source={:?}, app_id={:?}) binding was not preserved on '{}@{}'",
                surviving.context,
                surviving.source,
                surviving.integration_id,
                post_snapshot.repo,
                post_snapshot.default_branch
            ));
        }
    }
    Ok(())
}

/// Return any live GitHub-Actions-or-any-source required status check contexts on the default
/// branch that still match an exact retired CI check identity (`job_id`, `job.name`,
/// `<workflow.name> / <job_id>`, or `<workflow.name> / <job.name>`).
///
/// NOTE (Round 4 P1-6): Does NOT skip `tsf/*` contexts here — if a retiring GitHub Actions job
/// was explicitly named `tsf/build` (`app_id = 15368`) and is still required on the default
/// branch, retiring it MUST still be flagged as a conflict to prevent merge deadlocks (while
/// `reconcile_required_checks` continues to forbid automatic removal of `tsf/*`!).
pub fn find_conflicting_required_checks(
    snapshot: &RequiredStatusChecksSnapshot,
    retired_job_ids_and_names: &BTreeSet<String>,
) -> Vec<String> {
    let normalized_retired: BTreeSet<String> = retired_job_ids_and_names
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    if normalized_retired.is_empty() {
        return Vec::new();
    }
    let mut conflicts = BTreeSet::new();
    for entry in &snapshot.checks {
        if !is_github_actions_or_any_integration(entry.integration_id) {
            continue;
        }
        let ctx_trimmed = entry.context.trim();
        let ctx_lower = ctx_trimmed.to_ascii_lowercase();
        if ctx_lower.is_empty() {
            continue;
        }
        if normalized_retired.contains(&ctx_lower) {
            conflicts.insert(ctx_trimmed.to_string());
        }
    }
    conflicts.into_iter().collect()
}

/// Request to reconcile immutability protections on a single GitHub repository.
#[derive(Debug, Clone)]
pub struct ReconcileRepoProtectionsRequest {
    pub owner: String,
    pub repo: String,
    pub role: RepoRole,
    pub autonomy_mode: AutonomyMode,
    pub app_integration_id: Option<u64>,
    /// Configured `[git].merge_method` from `.tsf.toml` (defaults to [`MergeMethod::Rebase`] so
    /// App-opened PRs preserve human commit authorship instead of allowing squash-merge bot leaks).
    pub merge_method: MergeMethod,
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
            req.merge_method,
        );
        let intent = match req.role {
            RepoRole::PublicRelease => ProtectionIntent::for_public_release(),
            RepoRole::Primary | RepoRole::CompanionWorking => {
                ProtectionIntent::for_working_repository(req.autonomy_mode)
            }
        };
        let desired_pr_gate =
            desired_github_pr_gate_ruleset(&intent, req.app_integration_id, req.merge_method);
        let desired_tags = desired_github_immutable_tags_ruleset();

        let branch_action = plan_github_ruleset_reconciliation(&existing, &desired_branch);
        let pr_gate_action = desired_pr_gate
            .as_ref()
            .map(|spec| plan_github_ruleset_reconciliation(&existing, spec));
        let obsolete_pr_gate_id = if desired_pr_gate.is_none() {
            existing
                .iter()
                .find(|r| r.name == DEFAULT_BRANCH_PR_RULESET_NAME)
                .map(|r| r.id)
        } else {
            None
        };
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
        if let Some(action) = pr_gate_action {
            let _ = self.execute_ruleset_action(
                &req.owner,
                &req.repo,
                DEFAULT_BRANCH_PR_RULESET_NAME,
                action,
                req.dry_run,
            )?;
        } else if let Some(id) = obsolete_pr_gate_id
            && !req.dry_run
        {
            let endpoint = format!("repos/{}/{}/rulesets/{id}", req.owner, req.repo);
            let _ = self.run_gh_api("DELETE", &endpoint, None)?;
        }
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

    /// Inspect ALL live required status checks on `owner/repo`'s `default_branch` across BOTH:
    /// 1. Classic Branch Protection (`GET repos/{owner}/{repo}/branches/{branch}/protection/required_status_checks`), AND
    /// 2. GitHub Repository Rulesets (`GET repos/{owner}/{repo}/rulesets` -> `required_status_checks` rules).
    ///
    /// Captures recoverable pre-change snapshots of every matching ruleset and classic protection
    /// context list. Fails closed on API errors (only HTTP 404 on classic protection is empty).
    pub fn inspect_default_branch_required_status_checks(
        &self,
        owner: &str,
        repo: &str,
        default_branch: &str,
    ) -> Result<RequiredStatusChecksSnapshot, GhRulesetsError> {
        let full_repo = format!("{owner}/{repo}");
        let encoded_branch = percent_encode_branch_segment(default_branch);
        let mut checks: Vec<RequiredStatusCheckEntry> = Vec::new();
        let mut raw_bp_contexts: Vec<String> = Vec::new();
        let mut raw_ruleset_snapshots: Vec<RulesetRequiredChecksSnapshot> = Vec::new();

        // 1. Classic branch protection required_status_checks (404 == no classic protection)
        let bp_ep = format!(
            "repos/{owner}/{repo}/branches/{encoded_branch}/protection/required_status_checks"
        );
        match self.run_gh_api("GET", &bp_ep, None) {
            Ok(raw) if !raw.trim().is_empty() => {
                let parsed: Value = serde_json::from_str(&raw).map_err(|source| {
                    GhRulesetsError::JsonParse {
                        endpoint: bp_ep.clone(),
                        source,
                    }
                })?;
                let mut seen_bp_pairs: BTreeSet<(String, Option<i64>)> = BTreeSet::new();
                let mut seen_bp_contexts: BTreeSet<String> = BTreeSet::new();
                if let Some(arr) = parsed.get("checks").and_then(Value::as_array) {
                    for item in arr {
                        if let Some(ctx) = item
                            .get("context")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            // Preserve explicit `-1` ("any source") as `Some(-1)` via `as_i64()`!
                            let app_id = item.get("app_id").and_then(Value::as_i64);
                            if seen_bp_pairs.insert((ctx.to_string(), app_id)) {
                                if seen_bp_contexts.insert(ctx.to_string()) {
                                    raw_bp_contexts.push(ctx.to_string());
                                }
                                checks.push(RequiredStatusCheckEntry {
                                    source: RequiredStatusCheckSource::BranchProtection,
                                    ruleset_id: None,
                                    ruleset_name: None,
                                    context: ctx.to_string(),
                                    integration_id: app_id,
                                });
                            }
                        }
                    }
                }
                if let Some(arr) = parsed.get("contexts").and_then(Value::as_array) {
                    for item in arr {
                        if let Some(ctx) = item
                            .as_str()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            && seen_bp_contexts.insert(ctx.to_string())
                        {
                            raw_bp_contexts.push(ctx.to_string());
                            checks.push(RequiredStatusCheckEntry {
                                source: RequiredStatusCheckSource::BranchProtection,
                                ruleset_id: None,
                                ruleset_name: None,
                                context: ctx.to_string(),
                                integration_id: None,
                            });
                        }
                    }
                }
            }
            Ok(_) => {}
            Err(GhRulesetsError::CommandFailed { stderr, .. })
                if stderr.contains("404")
                    || stderr.contains("Not Found")
                    || stderr.contains("Branch not protected") => {}
            Err(err) => return Err(err),
        }

        // 2. Paginate ALL Repository Rulesets (`per_page=100&page=N`) and inspect strictly
        //    `enforcement == "active"` branch rulesets targeting `default_branch` (skipping
        //    disabled/evaluate rulesets and non-default-branch / release-only rulesets!).
        const RULESETS_PER_PAGE: usize = 100;
        const MAX_RULESET_PAGES: usize = 50;
        let mut summaries: Vec<RulesetListSummary> = Vec::new();
        let mut seen_ruleset_ids: BTreeSet<u64> = BTreeSet::new();
        for page in 1..=MAX_RULESET_PAGES {
            let list_ep = format!(
                "repos/{owner}/{repo}/rulesets?per_page={RULESETS_PER_PAGE}&page={page}"
            );
            let raw_list = self.run_gh_api("GET", &list_ep, None)?;
            let page_items: Vec<RulesetListSummary> = if raw_list.trim().is_empty() {
                Vec::new()
            } else {
                serde_json::from_str(&raw_list).map_err(|source| GhRulesetsError::JsonParse {
                    endpoint: list_ep.clone(),
                    source,
                })?
            };
            let count = page_items.len();
            for item in page_items {
                if seen_ruleset_ids.insert(item.id) {
                    summaries.push(item);
                }
            }
            if count < RULESETS_PER_PAGE {
                break;
            }
        }
        for summary in summaries {
            let detail_ep = format!("repos/{owner}/{repo}/rulesets/{}", summary.id);
            let raw_detail = self.run_gh_api("GET", &detail_ep, None)?;
            let detail: Value = serde_json::from_str(&raw_detail).map_err(|source| {
                GhRulesetsError::JsonParse {
                    endpoint: detail_ep.clone(),
                    source,
                }
            })?;
            let is_branch_target = detail
                .get("target")
                .and_then(Value::as_str)
                == Some("branch");
            let is_active = detail
                .get("enforcement")
                .and_then(Value::as_str)
                == Some("active");
            if !is_branch_target
                || !is_active
                || !ruleset_targets_default_branch(&detail, default_branch)
            {
                continue;
            }
            let mut ruleset_contexts = Vec::new();
            if let Some(rules) = detail.get("rules").and_then(Value::as_array) {
                for rule in rules {
                    if rule.get("type").and_then(Value::as_str) == Some("required_status_checks")
                        && let Some(req_checks) = rule
                            .get("parameters")
                            .and_then(|p| p.get("required_status_checks"))
                            .and_then(Value::as_array)
                    {
                        for item in req_checks {
                            if let Some(ctx) = item
                                .get("context")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                let int_id = item.get("integration_id").and_then(Value::as_i64);
                                ruleset_contexts.push(ctx.to_string());
                                checks.push(RequiredStatusCheckEntry {
                                    source: RequiredStatusCheckSource::Ruleset,
                                    ruleset_id: Some(summary.id),
                                    ruleset_name: Some(summary.name.clone()),
                                    context: ctx.to_string(),
                                    integration_id: int_id,
                                });
                            }
                        }
                    }
                }
            }
            if !ruleset_contexts.is_empty() {
                raw_ruleset_snapshots.push(RulesetRequiredChecksSnapshot {
                    ruleset_id: summary.id,
                    ruleset_name: summary.name,
                    contexts: ruleset_contexts,
                    raw_ruleset_json: raw_detail,
                });
            }
        }

        checks.sort();
        raw_bp_contexts.sort();
        Ok(RequiredStatusChecksSnapshot {
            repo: full_repo,
            default_branch: default_branch.to_string(),
            checks,
            raw_branch_protection_contexts: raw_bp_contexts,
            raw_ruleset_snapshots,
        })
    }

    /// Revalidate authoritative repository `default_branch` AND live default-branch `HEAD` SHA
    /// against `github.com` right before each protection mutation, during post-write
    /// verification, and during startup crash recovery (Round 12 P1-3 + Round 13 P1-3).
    pub fn verify_authoritative_default_branch_and_head(
        &self,
        owner: &str,
        repo: &str,
        expected_default_branch: &str,
        expected_head_sha: &str,
    ) -> Result<(), String> {
        let trimmed_sha = expected_head_sha.trim();
        if trimmed_sha.len() != 40 || !trimmed_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "invalid expected_head_sha '{expected_head_sha}' for '{owner}/{repo}'"
            ));
        }

        let repo_ep = format!("repos/{owner}/{repo}");
        let raw_repo = self
            .run_gh_api("GET", &repo_ep, None)
            .map_err(|e| format!("failed to fetch live repository metadata '{repo_ep}': {e}"))?;
        let repo_json: Value = serde_json::from_str(&raw_repo)
            .map_err(|e| format!("invalid JSON from '{repo_ep}': {e}"))?;
        let live_default_branch = repo_json
            .get("default_branch")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("repository metadata '{repo_ep}' missing 'default_branch'"))?;
        if live_default_branch != expected_default_branch {
            return Err(format!(
                "repository '{owner}/{repo}' authoritative default_branch drifted from '{expected_default_branch}' to '{live_default_branch}'"
            ));
        }

        let encoded_branch_path = expected_default_branch
            .split('/')
            .map(percent_encode_branch_segment)
            .collect::<Vec<_>>()
            .join("/");
        let ref_ep = format!("repos/{owner}/{repo}/git/ref/heads/{encoded_branch_path}");
        let raw_ref = self
            .run_gh_api("GET", &ref_ep, None)
            .map_err(|e| format!("failed to fetch live branch HEAD '{ref_ep}': {e}"))?;
        let ref_json: Value = serde_json::from_str(&raw_ref)
            .map_err(|e| format!("invalid JSON from '{ref_ep}': {e}"))?;
        if !ref_json.is_object() {
            return Err(format!(
                "unexpected non-object ref response from '{ref_ep}' (possible prefix match)"
            ));
        }
        let expected_full_ref = format!("refs/heads/{expected_default_branch}");
        let live_ref = ref_json
            .get("ref")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        if live_ref != expected_full_ref {
            return Err(format!(
                "branch ref '{ref_ep}' returned '{live_ref}', expected '{expected_full_ref}'"
            ));
        }
        let live_sha = ref_json
            .get("object")
            .and_then(|o| o.get("sha"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("branch ref '{ref_ep}' missing 'object.sha'"))?;
        if !live_sha.eq_ignore_ascii_case(trimmed_sha) {
            return Err(format!(
                "default branch '{expected_default_branch}' HEAD drifted on '{owner}/{repo}' (expected '{trimmed_sha}', live '{live_sha}')"
            ));
        }
        Ok(())
    }

    /// Explicitly remove retired CI status check contexts from `owner/repo`'s `default_branch`
    /// across both classic branch protection AND active default-branch GitHub Repository Rulesets
    /// under verified human operator authority (`github.com`-pinned when constructed with
    /// `for_github_com`).
    ///
    /// Hard safety guards:
    /// - NEVER allows removing ANY `tsf/*` status check (`tsf/check`, `tsf/automated-review`, etc.).
    /// - Revalidates authoritative `default_branch` AND live `expected_head_sha` immediately
    ///   before EACH mutation and during post-write verification (Round 12 P1-3).
    /// - When `expected_pre_snapshot` is provided, re-inspects live state immediately before
    ///   mutating and FAILS CLOSED with [`GhRulesetsError::Conflict`] on any concurrent drift.
    /// - Preserves explicit GitHub App `app_id` bindings when patching classic branch protection
    ///   (`checks: [{ "context": ..., "app_id": ... }]`).
    /// - Performs a fresh post-write live inspection to verify zero removed contexts remain.
    pub fn remove_default_branch_required_status_checks(
        &self,
        owner: &str,
        repo: &str,
        default_branch: &str,
        expected_head_sha: &str,
        contexts_to_remove: &[String],
        expected_pre_snapshot: Option<&RequiredStatusChecksSnapshot>,
    ) -> Result<ReconcileRequiredChecksOutcome, GhRulesetsError> {
        let remove_set: BTreeSet<String> = contexts_to_remove
            .iter()
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty())
            .collect();
        if remove_set.is_empty() {
            return Err(GhRulesetsError::Validation(
                "contexts_to_remove must contain at least one non-empty check context".into(),
            ));
        }
        if remove_set.iter().any(|c| is_forbidden_tsf_context(c)) {
            return Err(GhRulesetsError::Validation(
                "refusing to remove any TSF-owned 'tsf/*' context from required status checks"
                    .into(),
            ));
        }

        self.ensure_verified_operator()?;

        let pre_snapshot =
            self.inspect_default_branch_required_status_checks(owner, repo, default_branch)?;
        if let Some(expected) = expected_pre_snapshot {
            let expected_sha = compute_required_checks_snapshot_sha256(expected)?;
            let live_sha = compute_required_checks_snapshot_sha256(&pre_snapshot)?;
            if expected_sha != live_sha {
                return Err(GhRulesetsError::Conflict(format!(
                    "required_checks_snapshot_drift: live default-branch required checks changed concurrently (expected snapshot sha256 '{expected_sha}', live '{live_sha}')"
                )));
            }
        }

        let encoded_branch = percent_encode_branch_segment(default_branch);
        let mut removed_contexts: BTreeSet<String> = BTreeSet::new();
        let mut applied = false;

        // 0. Pre-validate ALL affected rulesets BEFORE performing ANY mutation (classic branch
        //    protection OR ruleset PUT) so shared-scope rulesets (`~ALL`, multi-branch, wildcards)
        //    fail closed atomically without weakening unrelated branches!
        let mut ruleset_mutations: Vec<(u64, String, Value, Value, Vec<String>)> = Vec::new();
        for rs in &pre_snapshot.raw_ruleset_snapshots {
            let rs_matching: Vec<String> = pre_snapshot
                .checks
                .iter()
                .filter(|e| {
                    e.source == RequiredStatusCheckSource::Ruleset
                        && e.ruleset_id == Some(rs.ruleset_id)
                        && is_github_actions_or_any_integration(e.integration_id)
                        && remove_set.contains(&e.context.trim().to_ascii_lowercase())
                })
                .map(|e| e.context.clone())
                .collect();
            if rs_matching.is_empty() {
                continue;
            }
            let reviewed_detail: Value =
                serde_json::from_str(&rs.raw_ruleset_json).map_err(|source| {
                    GhRulesetsError::JsonParse {
                        endpoint: format!("repos/{owner}/{repo}/rulesets/{}", rs.ruleset_id),
                        source,
                    }
                })?;
            let mut detail = reviewed_detail.clone();
            if !is_default_branch_exclusive_ruleset(&detail, default_branch) {
                return Err(GhRulesetsError::Validation(format!(
                    "shared_scope_ruleset_requires_manual_reconciliation: ruleset '{}' (id={}) applies beyond default branch '{default_branch}' and cannot be mutated automatically",
                    rs.ruleset_name, rs.ruleset_id
                )));
            }
            if let Some(rules) = detail.get_mut("rules").and_then(Value::as_array_mut) {
                rules.retain_mut(|rule| {
                    if rule.get("type").and_then(Value::as_str) != Some("required_status_checks") {
                        return true;
                    }
                    if let Some(arr) = rule
                        .get_mut("parameters")
                        .and_then(|p| p.get_mut("required_status_checks"))
                        .and_then(Value::as_array_mut)
                    {
                        arr.retain(|item| {
                            let integration_id = item
                                .get("integration_id")
                                .and_then(Value::as_i64);
                            if !is_github_actions_or_any_integration(integration_id) {
                                // Preserve non-GitHub-Actions GitHub App required checks!
                                return true;
                            }
                            item.get("context")
                                .and_then(Value::as_str)
                                .is_none_or(|c| !remove_set.contains(&c.trim().to_ascii_lowercase()))
                        });
                        // Keep rule only if at least one required check remains (GitHub rejects empty array).
                        return !arr.is_empty();
                    }
                    true
                });
            }
            // Strip read-only response fields before PUT.
            if let Some(obj) = detail.as_object_mut() {
                for readonly in [
                    "id",
                    "node_id",
                    "source_type",
                    "source",
                    "created_at",
                    "updated_at",
                    "_links",
                    "current_user_can_bypass",
                ] {
                    obj.remove(readonly);
                }
            }
            ruleset_mutations.push((
                rs.ruleset_id,
                rs.ruleset_name.clone(),
                reviewed_detail,
                detail,
                rs_matching,
            ));
        }

        let mut mutated_targets: Vec<String> = Vec::new();

        // 1. Update classic branch protection if any GitHub-Actions-or-any-source matching context
        //    is present, preserving BOTH surviving checks AND any non-GitHub-Actions app checks
        //    that happen to share a context string (preserving explicit `app_id` bindings!).
        //    Round 11 P1-3: Re-fetch classic branch protection LIVE immediately before PATCH so
        //    concurrent admin edits fail closed instead of being overwritten!
        let bp_entries: Vec<&RequiredStatusCheckEntry> = pre_snapshot
            .checks
            .iter()
            .filter(|e| e.source == RequiredStatusCheckSource::BranchProtection)
            .collect();
        let bp_matching: Vec<String> = bp_entries
            .iter()
            .filter(|e| {
                is_github_actions_or_any_integration(e.integration_id)
                    && remove_set.contains(&e.context.trim().to_ascii_lowercase())
            })
            .map(|e| e.context.clone())
            .collect();
        if !bp_matching.is_empty() {
            // Round 12 P1-3: Revalidate authoritative `default_branch` & `HEAD` immediately before PATCH!
            if let Err(reason) = self.verify_authoritative_default_branch_and_head(
                owner,
                repo,
                default_branch,
                expected_head_sha,
            ) {
                return Err(GhRulesetsError::Conflict(format!(
                    "required_checks_branch_or_head_drifted: {reason}"
                )));
            }
            let bp_ep = format!(
                "repos/{owner}/{repo}/branches/{encoded_branch}/protection/required_status_checks"
            );
            let live_bp_raw = self.run_gh_api("GET", &bp_ep, None)?;
            let live_bp_parsed: Value =
                serde_json::from_str(&live_bp_raw).map_err(|source| GhRulesetsError::JsonParse {
                    endpoint: bp_ep.clone(),
                    source,
                })?;
            let mut live_bp_pairs: BTreeSet<(String, Option<i64>)> = BTreeSet::new();
            let mut live_bp_contexts: BTreeSet<String> = BTreeSet::new();
            if let Some(arr) = live_bp_parsed.get("checks").and_then(Value::as_array) {
                for item in arr {
                    if let Some(ctx) = item
                        .get("context")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let app_id = item.get("app_id").and_then(Value::as_i64);
                        let norm_app = if matches!(app_id, None | Some(-1)) {
                            None
                        } else {
                            app_id
                        };
                        live_bp_contexts.insert(ctx.to_string());
                        live_bp_pairs.insert((ctx.to_string(), norm_app));
                    }
                }
            }
            if let Some(arr) = live_bp_parsed.get("contexts").and_then(Value::as_array) {
                for item in arr {
                    if let Some(ctx) = item
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        && live_bp_contexts.insert(ctx.to_string())
                    {
                        live_bp_pairs.insert((ctx.to_string(), None));
                    }
                }
            }
            let expected_bp_pairs: BTreeSet<(String, Option<i64>)> = bp_entries
                .iter()
                .map(|e| {
                    let norm_app = if matches!(e.integration_id, None | Some(-1)) {
                        None
                    } else {
                        e.integration_id
                    };
                    (e.context.clone(), norm_app)
                })
                .collect();
            if live_bp_pairs != expected_bp_pairs {
                return Err(GhRulesetsError::Conflict(format!(
                    "required_checks_snapshot_drift: classic branch protection on '{owner}/{repo}@{default_branch}' changed concurrently immediately before PATCH"
                )));
            }

            let remaining_bp_checks: Vec<Value> = bp_entries
                .iter()
                .filter(|e| {
                    !(is_github_actions_or_any_integration(e.integration_id)
                        && remove_set.contains(&e.context.trim().to_ascii_lowercase()))
                })
                .map(|e| {
                    // Round 4 P1-7: Emit explicit `"app_id": -1` for ALL unbound (`None | Some(-1)`)
                    // surviving classic checks so GitHub NEVER auto-binds a recent publishing app!
                    let app_id = e.integration_id.unwrap_or(-1);
                    json!({
                        "context": e.context,
                        "app_id": app_id,
                    })
                })
                .collect();
            let payload = serde_json::to_string(&json!({
                "checks": remaining_bp_checks,
            }))?;
            self.run_gh_api("PATCH", &bp_ep, Some(&payload))?;
            mutated_targets.push(format!("branch_protection:{default_branch}"));
            for c in bp_matching {
                removed_contexts.insert(c);
            }
            applied = true;
        }

        // 2. Round 11 P1-3 + Round 12 P1-3: Revalidate authoritative `default_branch` & `HEAD`
        //    AND re-fetch EACH affected ruleset LIVE immediately before PUT, verifying its current
        //    JSON still matches the reviewed snapshot (plus exclusive default-branch scope). If
        //    drift or write failure occurs AFTER an earlier target was already mutated, return
        //    explicit `required_checks_partial_apply_uncertain`!
        for (ruleset_id, ruleset_name, reviewed_detail, detail, rs_matching) in ruleset_mutations {
            if let Err(reason) = self.verify_authoritative_default_branch_and_head(
                owner,
                repo,
                default_branch,
                expected_head_sha,
            ) {
                if !mutated_targets.is_empty() {
                    return Err(GhRulesetsError::Conflict(format!(
                        "required_checks_partial_apply_uncertain: already mutated {mutated_targets:?} before authoritative branch/HEAD drift detected prior to ruleset '{ruleset_name}' (id={ruleset_id}): {reason}"
                    )));
                }
                return Err(GhRulesetsError::Conflict(format!(
                    "required_checks_branch_or_head_drifted: {reason}"
                )));
            }
            let put_ep = format!("repos/{owner}/{repo}/rulesets/{ruleset_id}");
            let live_raw = match self.run_gh_api("GET", &put_ep, None) {
                Ok(raw) => raw,
                Err(err) => {
                    if !mutated_targets.is_empty() {
                        return Err(GhRulesetsError::Conflict(format!(
                            "required_checks_partial_apply_uncertain: already mutated {mutated_targets:?} before re-fetching ruleset '{ruleset_name}' (id={ruleset_id}) failed: {err}"
                        )));
                    }
                    return Err(err);
                }
            };
            let live_detail: Value = match serde_json::from_str(&live_raw) {
                Ok(v) => v,
                Err(source) => {
                    if !mutated_targets.is_empty() {
                        return Err(GhRulesetsError::Conflict(format!(
                            "required_checks_partial_apply_uncertain: already mutated {mutated_targets:?} before parsing live ruleset '{ruleset_name}' (id={ruleset_id}) failed: {source}"
                        )));
                    }
                    return Err(GhRulesetsError::JsonParse {
                        endpoint: put_ep,
                        source,
                    });
                }
            };
            let live_still_exclusive = is_default_branch_exclusive_ruleset(&live_detail, default_branch);
            if !live_still_exclusive || live_detail != reviewed_detail {
                if !mutated_targets.is_empty() {
                    return Err(GhRulesetsError::Conflict(format!(
                        "required_checks_partial_apply_uncertain: already mutated {mutated_targets:?} before concurrent drift detected on ruleset '{ruleset_name}' (id={ruleset_id}); refusing to overwrite concurrent edits"
                    )));
                }
                return Err(GhRulesetsError::Conflict(format!(
                    "required_checks_snapshot_drift: ruleset '{ruleset_name}' (id={ruleset_id}) changed concurrently immediately before PUT"
                )));
            }

            let payload = serde_json::to_string(&detail)?;
            if let Err(err) = self.run_gh_api("PUT", &put_ep, Some(&payload)) {
                if !mutated_targets.is_empty() {
                    return Err(GhRulesetsError::Conflict(format!(
                        "required_checks_partial_apply_uncertain: already mutated {mutated_targets:?} before PUT on ruleset '{ruleset_name}' (id={ruleset_id}) failed: {err}"
                    )));
                }
                return Err(err);
            }
            mutated_targets.push(format!("ruleset:{ruleset_id}"));
            for c in rs_matching {
                removed_contexts.insert(c);
            }
            applied = true;
        }

        // 3. Post-write live verification: revalidate authoritative `default_branch` & `HEAD`,
        //    re-inspect default-branch required checks, and prove:
        //    (a) ZERO GitHub-Actions-or-any-source removed contexts remain active, AND
        //    (b) EVERY surviving `(source, ruleset_id, context, integration_id)` binding from
        //        `pre_snapshot` (treating `None`/`Some(-1)` as equivalent any-source and keeping
        //        every positive `app_id` exact!) was preserved unchanged!
        if let Err(reason) = self.verify_authoritative_default_branch_and_head(
            owner,
            repo,
            default_branch,
            expected_head_sha,
        ) {
            if !mutated_targets.is_empty() {
                return Err(GhRulesetsError::Conflict(format!(
                    "required_checks_partial_apply_uncertain: authoritative branch/HEAD drifted during post-write verification after mutating {mutated_targets:?}: {reason}"
                )));
            }
            return Err(GhRulesetsError::Conflict(format!(
                "required_checks_branch_or_head_drifted: {reason}"
            )));
        }
        let post_snapshot =
            self.inspect_default_branch_required_status_checks(owner, repo, default_branch)?;
        let post_contexts = post_snapshot.all_context_names();
        verify_post_write_required_checks_preserved(
            &pre_snapshot,
            &post_snapshot,
            contexts_to_remove,
        )
        .map_err(|reason| {
            if !mutated_targets.is_empty() {
                GhRulesetsError::Conflict(format!(
                    "required_checks_partial_apply_uncertain: post-write verification failed after mutating {mutated_targets:?}: {reason}"
                ))
            } else {
                GhRulesetsError::Conflict(reason)
            }
        })?;

        Ok(ReconcileRequiredChecksOutcome {
            repo: format!("{owner}/{repo}"),
            default_branch: default_branch.to_string(),
            removed_contexts: removed_contexts.into_iter().collect(),
            remaining_required_checks: post_contexts,
            pre_change_snapshot: pre_snapshot,
            applied,
        })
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
                && summary.name != DEFAULT_BRANCH_PR_RULESET_NAME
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

fn percent_encode_branch_segment(branch: &str) -> String {
    let mut encoded = String::with_capacity(branch.len());
    for byte in branch.bytes() {
        let keep = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~');
        if keep {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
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

    #[test]
    fn ruleset_default_branch_scoping_and_tsf_prefix_guard() {
        let default_rs = json!({
            "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } }
        });
        assert!(ruleset_targets_default_branch(&default_rs, "main"));

        let release_only_rs = json!({
            "conditions": { "ref_name": { "include": ["refs/heads/release/*"], "exclude": [] } }
        });
        assert!(!ruleset_targets_default_branch(&release_only_rs, "main"));

        let excluded_main_rs = json!({
            "conditions": { "ref_name": { "include": ["~ALL"], "exclude": ["refs/heads/main"] } }
        });
        assert!(!ruleset_targets_default_branch(&excluded_main_rs, "main"));

        assert!(is_forbidden_tsf_context("tsf/check"));
        assert!(is_forbidden_tsf_context("TSF/automated-review"));
        assert!(is_forbidden_tsf_context("tsf/adversarial-verify"));
        assert!(!is_forbidden_tsf_context("Rust Tests & OpenAPI Drift"));
    }

    #[test]
    fn required_checks_pagination_active_filtering_app_id_preservation_and_drift_rejection() {
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::TempDir::new().unwrap();
        let state_file = tmp.path().join("state.txt");
        let patch_log = tmp.path().join("patch_payload.json");
        let fake_gh = tmp.path().join("gh");

        // Fake `gh` script simulating:
        // - `GET user` -> mikeacjones
        // - `GET .../protection/required_status_checks` -> classic checks with app_id=15368 & 999
        // - `PATCH .../protection/required_status_checks` -> records payload and marks removed
        // - `GET .../rulesets?per_page=100&page=1` -> 100 items (id 1..=100)
        // - `GET .../rulesets?per_page=100&page=2` -> 2 items (id 101 active release-only, 102 active default-branch)
        // - `GET .../rulesets/<id>` -> returns disabled/evaluate/release-only/active-default rulesets
        let script = format!(
            r#"#!/bin/sh
STATE_FILE="{state}"
PATCH_LOG="{patch}"
METHOD="GET"
ENDPOINT=""
HAS_INPUT=0
while [ $# -gt 0 ]; do
  case "$1" in
    --method) METHOD="$2"; shift 2 ;;
    --hostname) shift 2 ;;
    --input) HAS_INPUT=1; shift 2 ;;
    api) shift ;;
    -H) shift 2 ;;
    *) ENDPOINT="$1"; shift ;;
  esac
done
if [ "$ENDPOINT" = "user" ]; then
  echo '{{"login":"mikeacjones"}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app" ]; then
  echo '{{"default_branch":"main"}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/git/ref/heads/main" ]; then
  echo '{{"ref":"refs/heads/main","object":{{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/branches/main/protection/required_status_checks" ]; then
  if [ "$METHOD" = "PATCH" ]; then
    cat > "$PATCH_LOG"
    echo "patched" > "$STATE_FILE"
    echo '{{}}'
    exit 0
  fi
  if [ -f "$STATE_FILE" ]; then
    echo '{{"checks":[{{"context":"tsf/check","app_id":999}}]}}'
  else
    echo '{{"checks":[{{"context":"tsf/check","app_id":999}},{{"context":"legacy-ci","app_id":15368}}]}}'
  fi
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/rulesets?per_page=100&page=1" ]; then
  printf '['
  i=1
  while [ $i -le 100 ]; do
    [ $i -gt 1 ] && printf ','
    printf '{{"id":%d,"name":"rs-%d"}}' "$i" "$i"
    i=$((i + 1))
  done
  printf ']\n'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/rulesets?per_page=100&page=2" ]; then
  echo '[{{"id":101,"name":"release-only"}},{{"id":102,"name":"default-active"}}]'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/rulesets/101" ]; then
  echo '{{"id":101,"name":"release-only","target":"branch","enforcement":"active","conditions":{{"ref_name":{{"include":["refs/heads/release/*"],"exclude":[]}}}},"rules":[{{"type":"required_status_checks","parameters":{{"required_status_checks":[{{"context":"release-check"}}]}}}}]}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/rulesets/102" ]; then
  if [ "$METHOD" = "PUT" ]; then
    cat >/dev/null
    echo '{{}}'
    exit 0
  fi
  echo '{{"id":102,"name":"default-active","target":"branch","enforcement":"active","conditions":{{"ref_name":{{"include":["~DEFAULT_BRANCH"],"exclude":[]}}}},"rules":[{{"type":"required_status_checks","parameters":{{"required_status_checks":[{{"context":"tsf/check","integration_id":999}}]}}}}]}}'
  exit 0
fi
# All page-1 rulesets 1..=100 are evaluate-only (must be ignored!)
echo '{{"id":1,"name":"eval-only","target":"branch","enforcement":"evaluate","conditions":{{"ref_name":{{"include":["~DEFAULT_BRANCH"],"exclude":[]}}}},"rules":[{{"type":"required_status_checks","parameters":{{"required_status_checks":[{{"context":"evaluate-only-check"}}]}}}}]}}'
"#,
            state = state_file.display(),
            patch = patch_log.display()
        );
        std::fs::write(&fake_gh, script).unwrap();
        std::fs::set_permissions(&fake_gh, std::fs::Permissions::from_mode(0o755)).unwrap();

        let client = GhCliRulesetClient::for_github_com(&fake_gh);

        // 1. Inspect paginates to page 2, skips evaluate-only & release-only rulesets, includes classic + active default!
        let snap = client
            .inspect_default_branch_required_status_checks("org", "app", "main")
            .expect("inspect succeeds");
        let contexts = snap.all_context_names();
        assert!(contexts.contains(&"legacy-ci".to_string()));
        assert!(contexts.contains(&"tsf/check".to_string()));
        assert!(!contexts.contains(&"release-check".to_string()));
        assert!(!contexts.contains(&"evaluate-only-check".to_string()));

        const TEST_HEAD_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

        // 2. Rejects any `tsf/*` removal!
        let err_tsf = client
            .remove_default_branch_required_status_checks(
                "org",
                "app",
                "main",
                TEST_HEAD_SHA,
                &["tsf/automated-review".to_string()],
                Some(&snap),
            )
            .expect_err("tsf/* removal MUST fail closed");
        assert!(matches!(err_tsf, GhRulesetsError::Validation(_)));

        // 3. Rejects concurrent snapshot drift BEFORE mutating!
        let mut drifted = snap.clone();
        drifted.raw_branch_protection_contexts.push("stale".into());
        let err_drift = client
            .remove_default_branch_required_status_checks(
                "org",
                "app",
                "main",
                TEST_HEAD_SHA,
                &["legacy-ci".to_string()],
                Some(&drifted),
            )
            .expect_err("drifted snapshot MUST fail closed");
        assert!(matches!(err_drift, GhRulesetsError::Conflict(_)));
        assert!(!patch_log.exists(), "drifted call MUST NOT mutate GitHub");

        // 4. Matching pre-snapshot succeeds, sends `checks` with preserved `app_id: 999`, and verifies post-write!
        let out = client
            .remove_default_branch_required_status_checks(
                "org",
                "app",
                "main",
                TEST_HEAD_SHA,
                &["legacy-ci".to_string()],
                Some(&snap),
            )
            .expect("removal succeeds");
        assert_eq!(out.removed_contexts, vec!["legacy-ci"]);
        assert_eq!(out.remaining_required_checks, vec!["tsf/check"]);
        let patch_json: Value =
            serde_json::from_str(&std::fs::read_to_string(&patch_log).unwrap()).unwrap();
        assert_eq!(
            patch_json,
            json!({ "checks": [{ "context": "tsf/check", "app_id": 999 }] }),
            "classic branch protection PATCH MUST preserve explicit app_id via checks[]"
        );
    }

    #[test]
    fn fnmatch_star_does_not_cross_slash_and_shared_scope_or_non_actions_app_is_protected() {
        use std::os::unix::fs::PermissionsExt as _;

        // 1. Ruby/GitHub `File.fnmatch(..., FNM_PATHNAME)` rules:
        //    - `*` AND terminal `**` (no trailing `/`) do NOT cross `/`
        //    - `**/` matches 0 or more directory segments (`refs/heads/**/*` matches `refs/heads/main`
        //      AND `refs/heads/release/**/*` matches `refs/heads/release/v1/hotfix`)
        //    - `[...]` character classes / ranges / negation
        //    - malformed / unsupported patterns return `Err(...)` and fail closed conservatively!
        assert!(fnmatch_ref_glob("refs/heads/release/*", "refs/heads/release/v1"));
        assert!(!fnmatch_ref_glob("refs/heads/release/*", "refs/heads/release/v1/hotfix"));
        assert!(!fnmatch_ref_glob("refs/heads/release/**", "refs/heads/release/v1/hotfix"));
        assert!(fnmatch_ref_glob("refs/heads/release/**", "refs/heads/release/v1"));
        assert!(fnmatch_ref_glob("refs/heads/release/**/*", "refs/heads/release/v1/hotfix"));
        assert!(fnmatch_ref_glob("refs/heads/**/*", "refs/heads/main"));
        assert!(fnmatch_ref_glob("refs/heads/**/*", "refs/heads/a/b/main"));
        assert!(fnmatch_ref_glob("refs/heads/**/main", "refs/heads/main"));
        assert!(fnmatch_ref_glob("refs/heads/**/main", "refs/heads/a/main"));
        assert!(!fnmatch_ref_glob("refs/heads/**/main", "refs/heads/xmain"));
        assert!(!fnmatch_ref_glob("refs/heads/ma**/in", "refs/heads/main"));
        assert!(fnmatch_ref_glob("refs/heads/[mt]ain", "refs/heads/main"));
        assert!(fnmatch_ref_glob("refs/heads/[mt]ain", "refs/heads/tain"));
        assert!(!fnmatch_ref_glob("refs/heads/[mt]ain", "refs/heads/gain"));
        assert!(fnmatch_ref_glob("refs/heads/[!g]ain", "refs/heads/main"));
        assert!(!fnmatch_ref_glob("refs/heads/[!g]ain", "refs/heads/gain"));
        assert!(fnmatch_ref_glob("refs/heads/[a-z]ain", "refs/heads/main"));
        assert!(fnmatch_ref_glob("refs/heads/v?", "refs/heads/v1"));
        assert!(!fnmatch_ref_glob("refs/heads/v?", "refs/heads/v/"));
        assert!(fnmatch_ref_glob_checked("refs/heads/[unclosed", "refs/heads/main").is_err());
        assert!(fnmatch_ref_glob_checked("refs/heads/{main,dev}", "refs/heads/main").is_err());

        let malformed_rs = json!({
            "conditions": { "ref_name": { "include": ["refs/heads/[unclosed"], "exclude": [] } }
        });
        assert!(
            ruleset_targets_default_branch(&malformed_rs, "main"),
            "malformed include glob MUST fail closed conservatively on inspect"
        );
        assert!(
            !is_default_branch_exclusive_ruleset(&malformed_rs, "main"),
            "malformed include glob MUST NOT be treated as exclusive on mutate"
        );

        // 2. Exclusive default-branch vs shared-scope rulesets:
        let exclusive_default = json!({
            "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } }
        });
        let exclusive_exact = json!({
            "conditions": { "ref_name": { "include": ["refs/heads/main"], "exclude": [] } }
        });
        let shared_all = json!({
            "conditions": { "ref_name": { "include": ["~ALL"], "exclude": [] } }
        });
        let shared_multi = json!({
            "conditions": { "ref_name": { "include": ["refs/heads/main", "refs/heads/release/*"], "exclude": [] } }
        });
        assert!(is_default_branch_exclusive_ruleset(&exclusive_default, "main"));
        assert!(is_default_branch_exclusive_ruleset(&exclusive_exact, "main"));
        assert!(ruleset_targets_default_branch(&shared_all, "main"));
        assert!(!is_default_branch_exclusive_ruleset(&shared_all, "main"));
        assert!(ruleset_targets_default_branch(&shared_multi, "main"));
        assert!(!is_default_branch_exclusive_ruleset(&shared_multi, "main"));

        // 3. `remove_default_branch_required_status_checks` refuses to mutate `~ALL` / multi-branch rulesets!
        let tmp = tempfile::TempDir::new().unwrap();
        let mut_log = tmp.path().join("mutated.log");
        let fake_gh_shared = tmp.path().join("gh-shared");
        let shared_script = format!(
            r#"#!/bin/sh
MUT_LOG="{mut_log}"
METHOD="GET"
ENDPOINT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --method) METHOD="$2"; shift 2 ;;
    --hostname) shift 2 ;;
    --input) shift 2 ;;
    api) shift ;;
    -H) shift 2 ;;
    *) ENDPOINT="$1"; shift ;;
  esac
done
if [ "$METHOD" = "PATCH" ] || [ "$METHOD" = "PUT" ]; then
  echo "$METHOD $ENDPOINT" >> "$MUT_LOG"
  cat >/dev/null
  echo '{{}}'
  exit 0
fi
if [ "$ENDPOINT" = "user" ]; then
  echo '{{"login":"mikeacjones"}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app" ]; then
  echo '{{"default_branch":"main"}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/git/ref/heads/main" ]; then
  echo '{{"ref":"refs/heads/main","object":{{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/branches/main/protection/required_status_checks" ]; then
  echo '{{"checks":[{{"context":"legacy-ci","app_id":15368}}]}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/rulesets?per_page=100&page=1" ]; then
  echo '[{{"id":201,"name":"all-branches"}}]'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/rulesets/201" ]; then
  echo '{{"id":201,"name":"all-branches","target":"branch","enforcement":"active","conditions":{{"ref_name":{{"include":["~ALL"],"exclude":[]}}}},"rules":[{{"type":"required_status_checks","parameters":{{"required_status_checks":[{{"context":"legacy-ci","integration_id":15368}},{{"context":"tsf/check","integration_id":6139565}}]}}}}]}}'
  exit 0
fi
exit 1
"#,
            mut_log = mut_log.display()
        );
        std::fs::write(&fake_gh_shared, shared_script).unwrap();
        std::fs::set_permissions(&fake_gh_shared, std::fs::Permissions::from_mode(0o755)).unwrap();

        let shared_client = GhCliRulesetClient::for_github_com(&fake_gh_shared);
        // Inspect STILL detects `legacy-ci` from the `~ALL` ruleset (so `open_ci_migration_pr` won't deadlock PRs)!
        let shared_snap = shared_client
            .inspect_default_branch_required_status_checks("org", "app", "main")
            .expect("inspect detects ~ALL ruleset");
        assert!(shared_snap.all_context_names().contains(&"legacy-ci".to_string()));
        // Mutation FAILS CLOSED with `shared_scope_ruleset_requires_manual_reconciliation` and performs ZERO writes!
        let err_shared = shared_client
            .remove_default_branch_required_status_checks(
                "org",
                "app",
                "main",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                &["legacy-ci".to_string()],
                Some(&shared_snap),
            )
            .expect_err("shared-scope ~ALL ruleset MUST fail closed");
        assert!(
            err_shared
                .to_string()
                .contains("shared_scope_ruleset_requires_manual_reconciliation"),
            "unexpected error: {err_shared}"
        );
        assert!(
            !mut_log.exists(),
            "shared-scope rejection MUST abort BEFORE any classic PATCH or ruleset PUT"
        );

        // 4. Non-GitHub-Actions app_id (e.g. `app_id = 6139565`) sharing the same context name MUST be preserved!
        let patch_log_2 = tmp.path().join("patch_app.json");
        let put_log_2 = tmp.path().join("put_app.json");
        let state_2 = tmp.path().join("state2.txt");
        let fake_gh_app = tmp.path().join("gh-app");
        let app_script = format!(
            r#"#!/bin/sh
STATE_FILE="{state}"
PATCH_LOG="{patch}"
PUT_LOG="{put}"
METHOD="GET"
ENDPOINT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --method) METHOD="$2"; shift 2 ;;
    --hostname) shift 2 ;;
    --input) shift 2 ;;
    api) shift ;;
    -H) shift 2 ;;
    *) ENDPOINT="$1"; shift ;;
  esac
done
if [ "$ENDPOINT" = "user" ]; then
  echo '{{"login":"mikeacjones"}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app" ]; then
  echo '{{"default_branch":"main"}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/git/ref/heads/main" ]; then
  echo '{{"ref":"refs/heads/main","object":{{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/branches/main/protection/required_status_checks" ]; then
  if [ "$METHOD" = "PATCH" ]; then
    cat > "$PATCH_LOG"
    echo "done" > "$STATE_FILE"
    echo '{{}}'
    exit 0
  fi
  if [ -f "$STATE_FILE" ]; then
    echo '{{"checks":[{{"context":"test","app_id":6139565}}]}}'
  else
    echo '{{"checks":[{{"context":"test","app_id":15368}},{{"context":"test","app_id":6139565}}]}}'
  fi
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/rulesets?per_page=100&page=1" ]; then
  echo '[{{"id":301,"name":"default-only"}}]'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/rulesets/301" ]; then
  if [ "$METHOD" = "PUT" ]; then
    cat > "$PUT_LOG"
    echo '{{}}'
    exit 0
  fi
  if [ -f "$PUT_LOG" ]; then
    echo '{{"id":301,"name":"default-only","target":"branch","enforcement":"active","conditions":{{"ref_name":{{"include":["~DEFAULT_BRANCH"],"exclude":[]}}}},"rules":[{{"type":"required_status_checks","parameters":{{"required_status_checks":[{{"context":"test","integration_id":6139565}}]}}}}]}}'
  else
    echo '{{"id":301,"name":"default-only","target":"branch","enforcement":"active","conditions":{{"ref_name":{{"include":["~DEFAULT_BRANCH"],"exclude":[]}}}},"rules":[{{"type":"required_status_checks","parameters":{{"required_status_checks":[{{"context":"test","integration_id":15368}},{{"context":"test","integration_id":6139565}}]}}}}]}}'
  fi
  exit 0
fi
exit 1
"#,
            state = state_2.display(),
            patch = patch_log_2.display(),
            put = put_log_2.display()
        );
        std::fs::write(&fake_gh_app, app_script).unwrap();
        std::fs::set_permissions(&fake_gh_app, std::fs::Permissions::from_mode(0o755)).unwrap();

        let app_client = GhCliRulesetClient::for_github_com(&fake_gh_app);
        let snap_app = app_client
            .inspect_default_branch_required_status_checks("org", "app", "main")
            .unwrap();
        let out_app = app_client
            .remove_default_branch_required_status_checks(
                "org",
                "app",
                "main",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                &["test".to_string()],
                Some(&snap_app),
            )
            .expect("removes GitHub Actions entry while preserving app_id=6139565");
        assert!(out_app.applied);
        let bp_patched: Value =
            serde_json::from_str(&std::fs::read_to_string(&patch_log_2).unwrap()).unwrap();
        assert_eq!(
            bp_patched,
            json!({ "checks": [{ "context": "test", "app_id": 6139565 }] }),
            "classic branch protection MUST preserve third-party app_id=6139565"
        );
        let rs_put: Value =
            serde_json::from_str(&std::fs::read_to_string(&put_log_2).unwrap()).unwrap();
        let rs_checks = rs_put["rules"][0]["parameters"]["required_status_checks"]
            .as_array()
            .unwrap();
        assert_eq!(
            rs_checks,
            &vec![json!({ "context": "test", "integration_id": 6139565 })],
            "ruleset PUT MUST preserve third-party integration_id=6139565"
        );

        // 5. P1-5: Classic branch protection surviving check with explicit `app_id: -1` (any-source)
        //    MUST be emitted as `"app_id": -1` in the PATCH body AND verified post-write!
        let patch_log_any = tmp.path().join("patch_any_source.json");
        let state_any = tmp.path().join("state_any.txt");
        let fake_gh_any = tmp.path().join("gh-any");
        let any_script = format!(
            r#"#!/bin/sh
STATE_FILE="{state}"
PATCH_LOG="{patch}"
METHOD="GET"
ENDPOINT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --method) METHOD="$2"; shift 2 ;;
    --hostname) shift 2 ;;
    --input) shift 2 ;;
    api) shift ;;
    -H) shift 2 ;;
    *) ENDPOINT="$1"; shift ;;
  esac
done
if [ "$ENDPOINT" = "user" ]; then
  echo '{{"login":"mikeacjones"}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app" ]; then
  echo '{{"default_branch":"main"}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/git/ref/heads/main" ]; then
  echo '{{"ref":"refs/heads/main","object":{{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/branches/main/protection/required_status_checks" ]; then
  if [ "$METHOD" = "PATCH" ]; then
    cat > "$PATCH_LOG"
    echo "done" > "$STATE_FILE"
    echo '{{}}'
    exit 0
  fi
  if [ -f "$STATE_FILE" ]; then
    echo '{{"checks":[{{"context":"external-any","app_id":-1}}]}}'
  else
    echo '{{"checks":[{{"context":"external-any","app_id":-1}},{{"context":"legacy-ci","app_id":15368}}]}}'
  fi
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/rulesets?per_page=100&page=1" ]; then
  echo '[]'
  exit 0
fi
exit 1
"#,
            state = state_any.display(),
            patch = patch_log_any.display()
        );
        std::fs::write(&fake_gh_any, any_script).unwrap();
        std::fs::set_permissions(&fake_gh_any, std::fs::Permissions::from_mode(0o755)).unwrap();

        let any_client = GhCliRulesetClient::for_github_com(&fake_gh_any);
        let snap_any = any_client
            .inspect_default_branch_required_status_checks("org", "app", "main")
            .unwrap();
        assert!(
            snap_any
                .checks
                .iter()
                .any(|c| c.context == "external-any" && c.integration_id == Some(-1)),
            "inspect MUST preserve explicit app_id: -1 as Some(-1)"
        );
        let out_any = any_client
            .remove_default_branch_required_status_checks(
                "org",
                "app",
                "main",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                &["legacy-ci".to_string()],
                Some(&snap_any),
            )
            .expect("removal preserving app_id=-1 succeeds");
        assert_eq!(out_any.removed_contexts, vec!["legacy-ci"]);
        let bp_any_patched: Value =
            serde_json::from_str(&std::fs::read_to_string(&patch_log_any).unwrap()).unwrap();
        assert_eq!(
            bp_any_patched,
            json!({ "checks": [{ "context": "external-any", "app_id": -1 }] }),
            "classic PATCH MUST emit explicit app_id: -1 for surviving any-source checks"
        );

        // 6. Round 4 P1-7: Classic surviving check with `app_id: null` (`None`) MUST ALSO be
        //    emitted as explicit `"app_id": -1` and pass post-write verification (`None <-> Some(-1)`)!
        let patch_log_null = tmp.path().join("patch_null_app.json");
        let state_null = tmp.path().join("state_null.txt");
        let fake_gh_null = tmp.path().join("gh-null");
        let null_script = format!(
            r#"#!/bin/sh
STATE_FILE="{state}"
PATCH_LOG="{patch}"
METHOD="GET"
ENDPOINT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --method) METHOD="$2"; shift 2 ;;
    --hostname) shift 2 ;;
    --input) shift 2 ;;
    api) shift ;;
    -H) shift 2 ;;
    *) ENDPOINT="$1"; shift ;;
  esac
done
if [ "$ENDPOINT" = "user" ]; then
  echo '{{"login":"mikeacjones"}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app" ]; then
  echo '{{"default_branch":"main"}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/git/ref/heads/main" ]; then
  echo '{{"ref":"refs/heads/main","object":{{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/branches/main/protection/required_status_checks" ]; then
  if [ "$METHOD" = "PATCH" ]; then
    cat > "$PATCH_LOG"
    echo "done" > "$STATE_FILE"
    echo '{{}}'
    exit 0
  fi
  if [ -f "$STATE_FILE" ]; then
    echo '{{"checks":[{{"context":"unbound-check","app_id":-1}}]}}'
  else
    echo '{{"checks":[{{"context":"unbound-check","app_id":null}},{{"context":"legacy-ci","app_id":15368}}]}}'
  fi
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/rulesets?per_page=100&page=1" ]; then
  echo '[]'
  exit 0
fi
exit 1
"#,
            state = state_null.display(),
            patch = patch_log_null.display()
        );
        std::fs::write(&fake_gh_null, null_script).unwrap();
        std::fs::set_permissions(&fake_gh_null, std::fs::Permissions::from_mode(0o755)).unwrap();

        let null_client = GhCliRulesetClient::for_github_com(&fake_gh_null);
        let snap_null = null_client
            .inspect_default_branch_required_status_checks("org", "app", "main")
            .unwrap();
        assert!(
            snap_null
                .checks
                .iter()
                .any(|c| c.context == "unbound-check" && c.integration_id.is_none()),
            "app_id: null parses to integration_id = None"
        );
        null_client
            .remove_default_branch_required_status_checks(
                "org",
                "app",
                "main",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                &["legacy-ci".to_string()],
                Some(&snap_null),
            )
            .expect("removal emitting app_id=-1 for app_id:null surviving check succeeds");
        let bp_null_patched: Value =
            serde_json::from_str(&std::fs::read_to_string(&patch_log_null).unwrap()).unwrap();
        assert_eq!(
            bp_null_patched,
            json!({ "checks": [{ "context": "unbound-check", "app_id": -1 }] }),
            "classic PATCH MUST emit explicit app_id: -1 for unbound (None) surviving checks"
        );

        // 7. Round 4 P1-6: A retiring GitHub Actions job explicitly named `tsf/build`
        //    (`integration_id = Some(15368)`) IS flagged as a conflict by
        //    `find_conflicting_required_checks`, while still forbidden from automatic removal!
        let tsf_named_snap = RequiredStatusChecksSnapshot {
            repo: "org/app".into(),
            default_branch: "main".into(),
            checks: vec![
                RequiredStatusCheckEntry {
                    source: RequiredStatusCheckSource::Ruleset,
                    ruleset_id: Some(9),
                    ruleset_name: Some("default".into()),
                    context: "tsf/build".into(),
                    integration_id: Some(15368),
                },
                RequiredStatusCheckEntry {
                    source: RequiredStatusCheckSource::Ruleset,
                    ruleset_id: Some(9),
                    ruleset_name: Some("default".into()),
                    context: "tsf/check".into(),
                    integration_id: Some(6139565),
                },
            ],
            raw_branch_protection_contexts: Vec::new(),
            raw_ruleset_snapshots: Vec::new(),
        };
        let conflicts = find_conflicting_required_checks(
            &tsf_named_snap,
            &BTreeSet::from(["tsf/build".to_string()]),
        );
        assert_eq!(
            conflicts,
            vec!["tsf/build".to_string()],
            "find_conflicting_required_checks MUST NOT skip GitHub Actions checks named tsf/*"
        );
        assert!(
            is_forbidden_tsf_context("tsf/build"),
            "automatic removal MUST still forbid tsf/*"
        );

        // 8. Round 11 P1-3: Per-resource pre-write revalidation & partial-apply uncertainty!
        //    With 2 rulesets (A=501, B=502), after PUT succeeds on A=501, an admin concurrently
        //    edits B=502 before PUT on B=502 -> B=502 MUST NOT be overwritten AND the call MUST
        //    return `required_checks_partial_apply_uncertain`!
        let rs_a_put = tmp.path().join("r11_rs_a_put.json");
        let rs_b_put = tmp.path().join("r11_rs_b_put.json");
        let fake_gh_r11 = tmp.path().join("gh-r11-partial");
        let r11_script = format!(
            r#"#!/bin/sh
RS_A_PUT="{a_put}"
RS_B_PUT="{b_put}"
METHOD="GET"
ENDPOINT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --method) METHOD="$2"; shift 2 ;;
    --hostname) shift 2 ;;
    --input) shift 2 ;;
    api) shift ;;
    -H) shift 2 ;;
    *) ENDPOINT="$1"; shift ;;
  esac
done
if [ "$ENDPOINT" = "user" ]; then
  echo '{{"login":"mikeacjones"}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app" ]; then
  echo '{{"default_branch":"main"}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/git/ref/heads/main" ]; then
  echo '{{"ref":"refs/heads/main","object":{{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/branches/main/protection/required_status_checks" ]; then
  echo '{{"message":"Branch not protected"}}' >&2
  exit 1
fi
if [ "$ENDPOINT" = "repos/org/app/rulesets?per_page=100&page=1" ]; then
  echo '[{{"id":501,"name":"rs-a","enforcement":"active"}},{{"id":502,"name":"rs-b","enforcement":"active"}}]'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/rulesets/501" ]; then
  if [ "$METHOD" = "PUT" ]; then
    cat > "$RS_A_PUT"
    echo '{{}}'
    exit 0
  fi
  echo '{{"id":501,"name":"rs-a","target":"branch","enforcement":"active","conditions":{{"ref_name":{{"include":["~DEFAULT_BRANCH"],"exclude":[]}}}},"rules":[{{"type":"required_status_checks","parameters":{{"required_status_checks":[{{"context":"legacy-ci","integration_id":15368}},{{"context":"tsf/check","integration_id":6139565}}]}}}}]}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/rulesets/502" ]; then
  if [ "$METHOD" = "PUT" ]; then
    cat > "$RS_B_PUT"
    echo '{{}}'
    exit 0
  fi
  if [ -f "$RS_A_PUT" ]; then
    # Concurrent admin edit landed on ruleset B right after ruleset A was updated!
    echo '{{"id":502,"name":"rs-b","target":"branch","enforcement":"active","conditions":{{"ref_name":{{"include":["~DEFAULT_BRANCH"],"exclude":[]}}}},"rules":[{{"type":"required_status_checks","parameters":{{"required_status_checks":[{{"context":"legacy-ci","integration_id":15368}},{{"context":"new-admin-security-gate","integration_id":99999}},{{"context":"tsf/check","integration_id":6139565}}]}}}}]}}'
  else
    echo '{{"id":502,"name":"rs-b","target":"branch","enforcement":"active","conditions":{{"ref_name":{{"include":["~DEFAULT_BRANCH"],"exclude":[]}}}},"rules":[{{"type":"required_status_checks","parameters":{{"required_status_checks":[{{"context":"legacy-ci","integration_id":15368}},{{"context":"tsf/check","integration_id":6139565}}]}}}}]}}'
  fi
  exit 0
fi
exit 1
"#,
            a_put = rs_a_put.display(),
            b_put = rs_b_put.display()
        );
        std::fs::write(&fake_gh_r11, r11_script).unwrap();
        std::fs::set_permissions(&fake_gh_r11, std::fs::Permissions::from_mode(0o755)).unwrap();
        let r11_client = GhCliRulesetClient::for_github_com(&fake_gh_r11);
        let snap_r11 = r11_client
            .inspect_default_branch_required_status_checks("org", "app", "main")
            .unwrap();
        let err_r11 = r11_client
            .remove_default_branch_required_status_checks(
                "org",
                "app",
                "main",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                &["legacy-ci".to_string()],
                Some(&snap_r11),
            )
            .expect_err("mid-flight concurrent edit on ruleset B MUST fail with partial_apply_uncertain");
        assert!(
            err_r11
                .to_string()
                .contains("required_checks_partial_apply_uncertain"),
            "expected required_checks_partial_apply_uncertain, got: {err_r11}"
        );
        assert!(rs_a_put.exists(), "ruleset A was mutated before B drifted");
        assert!(
            !rs_b_put.exists(),
            "ruleset B MUST NOT be overwritten after concurrent admin edit!"
        );

        // 9a. Round 12 P1-3: Default branch changes on `repos/org/app` right before PUT on a
        //     `~DEFAULT_BRANCH` ruleset -> MUST fail closed with
        //     `required_checks_branch_or_head_drifted` and perform ZERO writes!
        let r12a_put = tmp.path().join("r12a_rs_put.json");
        let fake_gh_r12a = tmp.path().join("gh-r12a-branch-drift");
        let r12a_script = format!(
            r#"#!/bin/sh
RS_PUT="{put}"
METHOD="GET"
ENDPOINT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --method) METHOD="$2"; shift 2 ;;
    --hostname) shift 2 ;;
    --input) shift 2 ;;
    api) shift ;;
    -H) shift 2 ;;
    *) ENDPOINT="$1"; shift ;;
  esac
done
if [ "$ENDPOINT" = "user" ]; then
  echo '{{"login":"mikeacjones"}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app" ]; then
  # Admin changed default_branch from main -> trunk right before PUT!
  echo '{{"default_branch":"trunk"}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/git/ref/heads/main" ]; then
  echo '{{"ref":"refs/heads/main","object":{{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/branches/main/protection/required_status_checks" ]; then
  echo '{{"message":"Branch not protected"}}' >&2
  exit 1
fi
if [ "$ENDPOINT" = "repos/org/app/rulesets?per_page=100&page=1" ]; then
  echo '[{{"id":601,"name":"default-only","enforcement":"active"}}]'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/rulesets/601" ]; then
  if [ "$METHOD" = "PUT" ]; then
    cat > "$RS_PUT"
    echo '{{}}'
    exit 0
  fi
  echo '{{"id":601,"name":"default-only","target":"branch","enforcement":"active","conditions":{{"ref_name":{{"include":["~DEFAULT_BRANCH"],"exclude":[]}}}},"rules":[{{"type":"required_status_checks","parameters":{{"required_status_checks":[{{"context":"legacy-ci","integration_id":15368}},{{"context":"tsf/check","integration_id":6139565}}]}}}}]}}'
  exit 0
fi
exit 1
"#,
            put = r12a_put.display()
        );
        std::fs::write(&fake_gh_r12a, r12a_script).unwrap();
        std::fs::set_permissions(&fake_gh_r12a, std::fs::Permissions::from_mode(0o755)).unwrap();
        let r12a_client = GhCliRulesetClient::for_github_com(&fake_gh_r12a);
        let snap_r12a = r12a_client
            .inspect_default_branch_required_status_checks("org", "app", "main")
            .unwrap();
        let err_r12a = r12a_client
            .remove_default_branch_required_status_checks(
                "org",
                "app",
                "main",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                &["legacy-ci".to_string()],
                Some(&snap_r12a),
            )
            .expect_err("default_branch drift before PUT MUST fail closed");
        assert!(
            err_r12a
                .to_string()
                .contains("required_checks_branch_or_head_drifted"),
            "expected required_checks_branch_or_head_drifted, got: {err_r12a}"
        );
        assert!(
            !r12a_put.exists(),
            "ruleset PUT MUST NOT run when authoritative default_branch drifted"
        );

        // 9b. Round 12 P1-3: Default branch changes AFTER target 1 PUT (602) before target 2 PUT
        //     (603) -> MUST refuse target 2 PUT and return `required_checks_partial_apply_uncertain`!
        let r12b_put_1 = tmp.path().join("r12b_rs1_put.json");
        let r12b_put_2 = tmp.path().join("r12b_rs2_put.json");
        let fake_gh_r12b = tmp.path().join("gh-r12b-partial-branch-drift");
        let r12b_script = format!(
            r#"#!/bin/sh
RS1_PUT="{put1}"
RS2_PUT="{put2}"
METHOD="GET"
ENDPOINT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --method) METHOD="$2"; shift 2 ;;
    --hostname) shift 2 ;;
    --input) shift 2 ;;
    api) shift ;;
    -H) shift 2 ;;
    *) ENDPOINT="$1"; shift ;;
  esac
done
if [ "$ENDPOINT" = "user" ]; then
  echo '{{"login":"mikeacjones"}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app" ]; then
  if [ -f "$RS1_PUT" ]; then
    # Default branch retargeted after target 1 PUT!
    echo '{{"default_branch":"release-v2"}}'
  else
    echo '{{"default_branch":"main"}}'
  fi
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/git/ref/heads/main" ]; then
  echo '{{"ref":"refs/heads/main","object":{{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/branches/main/protection/required_status_checks" ]; then
  echo '{{"message":"Branch not protected"}}' >&2
  exit 1
fi
if [ "$ENDPOINT" = "repos/org/app/rulesets?per_page=100&page=1" ]; then
  echo '[{{"id":602,"name":"rs-1","enforcement":"active"}},{{"id":603,"name":"rs-2","enforcement":"active"}}]'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/rulesets/602" ]; then
  if [ "$METHOD" = "PUT" ]; then
    cat > "$RS1_PUT"
    echo '{{}}'
    exit 0
  fi
  echo '{{"id":602,"name":"rs-1","target":"branch","enforcement":"active","conditions":{{"ref_name":{{"include":["~DEFAULT_BRANCH"],"exclude":[]}}}},"rules":[{{"type":"required_status_checks","parameters":{{"required_status_checks":[{{"context":"legacy-ci","integration_id":15368}},{{"context":"tsf/check","integration_id":6139565}}]}}}}]}}'
  exit 0
fi
if [ "$ENDPOINT" = "repos/org/app/rulesets/603" ]; then
  if [ "$METHOD" = "PUT" ]; then
    cat > "$RS2_PUT"
    echo '{{}}'
    exit 0
  fi
  echo '{{"id":603,"name":"rs-2","target":"branch","enforcement":"active","conditions":{{"ref_name":{{"include":["~DEFAULT_BRANCH"],"exclude":[]}}}},"rules":[{{"type":"required_status_checks","parameters":{{"required_status_checks":[{{"context":"legacy-ci","integration_id":15368}},{{"context":"tsf/check","integration_id":6139565}}]}}}}]}}'
  exit 0
fi
exit 1
"#,
            put1 = r12b_put_1.display(),
            put2 = r12b_put_2.display()
        );
        std::fs::write(&fake_gh_r12b, r12b_script).unwrap();
        std::fs::set_permissions(&fake_gh_r12b, std::fs::Permissions::from_mode(0o755)).unwrap();
        let r12b_client = GhCliRulesetClient::for_github_com(&fake_gh_r12b);
        let snap_r12b = r12b_client
            .inspect_default_branch_required_status_checks("org", "app", "main")
            .unwrap();
        let err_r12b = r12b_client
            .remove_default_branch_required_status_checks(
                "org",
                "app",
                "main",
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                &["legacy-ci".to_string()],
                Some(&snap_r12b),
            )
            .expect_err("default_branch drift after target 1 MUST return partial_apply_uncertain");
        assert!(
            err_r12b
                .to_string()
                .contains("required_checks_partial_apply_uncertain"),
            "expected required_checks_partial_apply_uncertain, got: {err_r12b}"
        );
        assert!(r12b_put_1.exists(), "target 1 was mutated before branch drifted");
        assert!(
            !r12b_put_2.exists(),
            "target 2 MUST NOT be written after authoritative default_branch drifted!"
        );
    }
}
