//! Phase 4G (`#134`) Local-Only Operator CI Retirement (`onboarding.open_ci_migration_pr`)
//! and Required-Check Reconciliation (`onboarding.reconcile_required_checks`), Spec §4.2–§4.3,
//! ADR-0022.
//!
//! Security & authority invariants:
//! - Mounted STRICTLY on Local Mac UDS (`/local/v2/onboarding/open-ci-migration-pr` and
//!   `/local/v2/onboarding/reconcile-required-checks`); remote `:7334` returns `403 local_uds_required`.
//! - NEVER widens generic `extra_files` to `.github/workflows/**`.
//! - `workflows: write` remains permanently withheld from `tsf-factory[bot]`: all workflow commits,
//!   pushes, and PRs execute exclusively under verified operator credentials (`github.com`-pinned
//!   `gh` CLI), failing closed to a `0600` reviewed local `.patch` file when the operator token
//!   lacks the `workflow` OAuth scope.
//! - Obeys strict global lock order: `HostConfigFlockGuard` -> `RegistryFlockGuard` ->
//!   `DryRunReceiptFlockGuard`, revalidating effective `github.com` host binding inside
//!   `HostConfigFlockGuard` via `ensure_github_com_host_binding_locked`.
//! - Stamps server-controlled `interactive_approvals.execution_github_hostname = Some("github.com")`
//!   on creation AND claim, and carries it through both blocking and async startup crash recovery.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, State};
use axum::http::StatusCode;
use axum::response::Response;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tsf_adapters::ci_workflow_editor::{
    OpenCiMigrationPrPayload, ReconcileRequiredChecksPayload, apply_verified_ci_migration_edits,
    canonicalize_open_ci_migration_pr_payload, canonicalize_reconcile_required_checks_payload,
    compute_ci_migration_pr_policy_revision, compute_ci_migration_pr_validation_evidence,
    compute_reconcile_required_checks_policy_revision,
    compute_reconcile_required_checks_validation_evidence, generate_ci_migration_pr_branch_name,
    has_verified_live_tsf_check_brake_parity, is_forbidden_tsf_check_context,
    render_reconcile_required_checks_diff, validate_ci_workflow_edit_path,
    verify_unambiguous_retiring_ci_check_context,
};
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::gh_operator::{GhCliOperatorClient, OperatorGitHubClient};
use tsf_adapters::gh_rulesets::{
    GhCliRulesetClient, compute_required_checks_snapshot_sha256, find_conflicting_required_checks,
    is_github_actions_or_any_integration, verify_post_write_required_checks_preserved,
};
use tsf_adapters::github_inception::RegistryFlockGuard;
use tsf_adapters::host_checks::{DEFAULT_GH_BIN, HostConfigFlockGuard};
use tsf_adapters::keychain::random_hex;
use tsf_adapters::ledger_sessions::{CreateProposalAndApprovalParams, SessionLedgerError};
use tsf_adapters::onboarding_receipt::empty_onboarding_extra_files_sha256;
use tsf_adapters::signing::{CommitMetadata, SshCommitSigner};
use tsf_policy::config::{HostConfig, ProjectRepoEntry, RepoRole};
use zeroize::Zeroizing;
use tsf_policy::console_contracts::{
    ApprovalManifest, ConsoleOperation, ERROR_CODE_LOCAL_UDS_REQUIRED, ForbiddenErrorResponse,
    ProposalKind, ProposalOrigin, RequiredAuthority, check_operation_authority,
};
use tsf_policy::console_contracts_v2::{
    OnboardingCiMigrationPrOutcomeV2, OnboardingCiMigrationPrResponseV2,
    OnboardingOpenCiMigrationPrRequestV2, OnboardingReconcileRequiredChecksRequestV2,
    OnboardingReconcileRequiredChecksResponseV2, RequiredStatusChecksSnapshot,
};
use tsf_policy::identity::GitHostId;
use tsf_policy::workitem::DEFAULT_OPERATOR_LOGIN;

use crate::ui::UiConsoleState;
use crate::ui::auth::{AuthenticatedCaller, current_unix_ms};
use crate::ui::console_routes::{
    ApprovalExecutionContext, ApprovalExecutionEvidence, ApprovalExecutionOutcome,
    ApprovalReconciliationOutcome, json_no_store, read_approval_evidence,
    write_approval_evidence_atomic,
};
use crate::ui::console_v2_routes::ensure_github_com_host_binding_locked;
use crate::ui::onboarding_routes::{
    OpenConfigPrError, OpenedConfigPrResult, ProjectsRegistryLoadError,
    find_registered_primary_project_fail_closed, is_safe_git_branch_name, is_valid_40_hex_sha,
    resolve_or_ensure_onboarding_session, write_confined_file,
};

/// Machine-readable error code returned when any retired CI job ID or display name is still
/// enforced as a required status check on the repository's default branch.
pub const ERROR_CODE_RETIRED_JOB_STILL_REQUIRED: &str =
    "retired_job_still_required_status_check";

/// Machine-readable fallback reason recorded when the operator's GitHub token lacks the
/// `workflow` OAuth scope and TSF fails closed to a reviewed `0600` local `.patch` file.
pub const FALLBACK_REASON_MISSING_WORKFLOW_SCOPE: &str = "missing_operator_workflow_scope";

/// Verified status of the operator's GitHub `workflow` OAuth scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperatorWorkflowScopeStatus {
    Verified {
        scopes: BTreeSet<String>,
    },
    Missing {
        observed_scopes: BTreeSet<String>,
        reason: String,
    },
}

/// Execution request supplied to [`OnboardingCiMigrationPrOpener::open_ci_migration_pr`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenCiMigrationPrExecutionRequest {
    pub operation_id: String,
    pub owner: String,
    pub repo: String,
    pub default_branch: String,
    pub base_sha: String,
    pub branch_name: String,
    /// Validated `.github/workflows/<name>.{yml,yaml}` file mutations (`Some(new_text)` = modify,
    /// `None` = delete via `RetireWorkflow`).
    pub workflow_updates: BTreeMap<String, Option<String>>,
    pub expected_diff_sha256: String,
    pub combined_unified_diff: String,
    pub title: String,
    pub body: String,
    pub state_dir: PathBuf,
    /// Host-side Ed25519 SSH signing private key PEM loaded in memory from Keychain (`ADR-0004`).
    /// `LiveGhOnboardingCiMigrationPrOpener` fails closed if absent (zero `--no-gpg-sign`!).
    pub ssh_signing_key_pem: Option<Zeroizing<String>>,
}

/// Injectable operator-only PR opener for `onboarding.open_ci_migration_pr` (Phase 4G).
///
/// Separate from [`crate::ui::OnboardingPrOpener`] so generic config PRs (`extra_files`) NEVER
/// touch `.github/workflows/**`, while verified CI retirement PRs execute strictly under operator
/// credentials with explicit `workflow` OAuth scope verification.
pub trait OnboardingCiMigrationPrOpener: Send + Sync {
    fn check_operator_workflow_scope<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = OperatorWorkflowScopeStatus> + Send + 'a>>;

    fn open_ci_migration_pr<'a>(
        &'a self,
        req: OpenCiMigrationPrExecutionRequest,
    ) -> Pin<Box<dyn Future<Output = Result<OpenedConfigPrResult, OpenConfigPrError>> + Send + 'a>>;

    fn pinned_to_hostname(
        &self,
        _hostname: &str,
    ) -> Option<Arc<dyn OnboardingCiMigrationPrOpener>> {
        None
    }
}

/// Production [`OnboardingCiMigrationPrOpener`] pinned to `github.com` operator `gh` CLI.
#[derive(Debug, Clone)]
pub struct LiveGhOnboardingCiMigrationPrOpener {
    gh_bin: PathBuf,
    git_bin: PathBuf,
    remote_url_override: Option<String>,
    hostname: Option<String>,
}

impl Default for LiveGhOnboardingCiMigrationPrOpener {
    fn default() -> Self {
        let homebrew = PathBuf::from(DEFAULT_GH_BIN);
        let gh_bin = if homebrew.exists() {
            homebrew
        } else {
            PathBuf::from("gh")
        };
        Self {
            gh_bin,
            git_bin: PathBuf::from("git"),
            remote_url_override: None,
            hostname: Some("github.com".to_string()),
        }
    }
}

impl LiveGhOnboardingCiMigrationPrOpener {
    pub fn new(gh_bin: impl Into<PathBuf>) -> Self {
        Self {
            gh_bin: gh_bin.into(),
            git_bin: PathBuf::from("git"),
            remote_url_override: None,
            hostname: Some("github.com".to_string()),
        }
    }

    pub fn with_git_bin(mut self, git_bin: impl Into<PathBuf>) -> Self {
        self.git_bin = git_bin.into();
        self
    }

    pub fn with_remote_url_override(mut self, remote_url: impl Into<String>) -> Self {
        self.remote_url_override = Some(remote_url.into());
        self
    }

    pub fn with_hostname(mut self, hostname: impl Into<String>) -> Self {
        let trimmed = hostname.into();
        let clean = trimmed.trim();
        self.hostname = if clean.is_empty() {
            None
        } else {
            Some(clean.to_string())
        };
        self
    }

    pub fn for_github_com(gh_bin: impl Into<PathBuf>) -> Self {
        Self::new(gh_bin).with_hostname("github.com")
    }

    fn operator_client(&self) -> GhCliOperatorClient {
        let mut client = GhCliOperatorClient::new(&self.gh_bin, DEFAULT_OPERATOR_LOGIN);
        let host = self.hostname.as_deref().unwrap_or("github.com");
        client = client.with_hostname(host);
        client
    }
}

impl OnboardingCiMigrationPrOpener for LiveGhOnboardingCiMigrationPrOpener {
    fn check_operator_workflow_scope<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = OperatorWorkflowScopeStatus> + Send + 'a>> {
        let client = self.operator_client();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || match client.fetch_operator_oauth_scopes() {
                Ok(scopes) if scopes.contains("workflow") => {
                    OperatorWorkflowScopeStatus::Verified { scopes }
                }
                Ok(scopes) => OperatorWorkflowScopeStatus::Missing {
                    observed_scopes: scopes,
                    reason:
                        "operator GitHub token does not include required 'workflow' OAuth scope"
                            .to_string(),
                },
                Err(err) => OperatorWorkflowScopeStatus::Missing {
                    observed_scopes: BTreeSet::new(),
                    reason: format!("failed to verify operator GitHub 'workflow' scope: {err}"),
                },
            })
            .await
            .unwrap_or_else(|err| OperatorWorkflowScopeStatus::Missing {
                observed_scopes: BTreeSet::new(),
                reason: format!("operator workflow scope check task failed: {err}"),
            })
        })
    }

    fn open_ci_migration_pr<'a>(
        &'a self,
        req: OpenCiMigrationPrExecutionRequest,
    ) -> Pin<Box<dyn Future<Output = Result<OpenedConfigPrResult, OpenConfigPrError>> + Send + 'a>>
    {
        let opener = self.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || opener.open_ci_migration_pr_blocking(req))
                .await
                .map_err(|e| {
                    OpenConfigPrError::PostMutationUncertain(format!(
                        "CI migration PR opener task failed: {e}"
                    ))
                })?
        })
    }

    fn pinned_to_hostname(
        &self,
        hostname: &str,
    ) -> Option<Arc<dyn OnboardingCiMigrationPrOpener>> {
        Some(Arc::new(self.clone().with_hostname(hostname)))
    }
}

impl LiveGhOnboardingCiMigrationPrOpener {
    fn open_ci_migration_pr_blocking(
        &self,
        req: OpenCiMigrationPrExecutionRequest,
    ) -> Result<OpenedConfigPrResult, OpenConfigPrError> {
        // 1. Validate every target path strictly against `.github/workflows/<name>.{yml,yaml}`.
        if req.workflow_updates.is_empty() {
            return Err(OpenConfigPrError::PreMutation(
                "no workflow updates provided for CI migration PR".into(),
            ));
        }
        for path in req.workflow_updates.keys() {
            validate_ci_workflow_edit_path(path).map_err(|e| {
                OpenConfigPrError::PreMutation(format!(
                    "invalid workflow path '{path}' in CI migration PR execution: {e}"
                ))
            })?;
        }

        let operator = self.operator_client();
        let actor = operator.verify_operator_identity().map_err(|e| {
            OpenConfigPrError::PreMutation(format!(
                "failed to verify operator identity before opening CI migration PR: {e}"
            ))
        })?;

        let remote_url = self.remote_url_override.clone().unwrap_or_else(|| {
            format!(
                "https://github.com/{}/{}.git",
                req.owner, req.repo
            )
        });

        let op_token = if self.remote_url_override.is_none() {
            operator
                .operator_auth_token()
                .map_err(|e| {
                    OpenConfigPrError::PreMutation(format!(
                        "failed to fetch operator git token from github.com gh CLI: {e}"
                    ))
                })?
                .ok_or_else(|| {
                    OpenConfigPrError::PreMutation(
                        "operator github.com gh CLI returned an empty auth token".into(),
                    )
                })?
        } else {
            String::new()
        };

        // 2. Create isolated `0700` scratch directory (zero repo hooks!).
        let suffix = random_hex(12).map_err(|e| {
            OpenConfigPrError::PreMutation(format!("failed to generate scratch dir suffix: {e}"))
        })?;
        let scratch = std::env::temp_dir().join(format!(
            "tsf-ci-mig-{}-{}",
            std::process::id(),
            suffix.as_str()
        ));
        fs::create_dir_all(&scratch).map_err(|e| {
            OpenConfigPrError::PreMutation(format!(
                "failed to create scratch dir '{}': {e}",
                scratch.display()
            ))
        })?;
        let _ = fs::set_permissions(&scratch, fs::Permissions::from_mode(0o700));
        struct RemoveOnDrop(PathBuf);
        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = RemoveOnDrop(scratch.clone());

        let run_git = |args: &[&str], auth_header: Option<&str>| -> Result<String, String> {
            let mut cmd = Command::new(&self.git_bin);
            cmd.current_dir(&scratch)
                .env("GIT_TERMINAL_PROMPT", "0")
                .env_remove("GITHUB_TOKEN")
                .env_remove("GH_TOKEN")
                .args(["-c", "core.hooksPath=/dev/null", "-c", "core.autocrlf=false"]);
            if let Some(hdr) = auth_header {
                cmd.args(["-c", &format!("http.https://github.com/.extraHeader={hdr}")]);
            }
            cmd.args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let out = cmd.output().map_err(|e| format!("failed spawning git: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "git {} failed: {}",
                    args.join(" "),
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        };
        let run_git_raw = |args: &[&str]| -> Result<(bool, Vec<u8>, String), String> {
            let out = Command::new(&self.git_bin)
                .current_dir(&scratch)
                .env("GIT_TERMINAL_PROMPT", "0")
                .env_remove("GITHUB_TOKEN")
                .env_remove("GH_TOKEN")
                .args(["-c", "core.hooksPath=/dev/null", "-c", "core.autocrlf=false"])
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .map_err(|e| format!("failed spawning git: {e}"))?;
            Ok((
                out.status.success(),
                out.stdout,
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ))
        };

        let basic_header = if !op_token.is_empty() {
            let b64 = base64_encode_std(format!("x-access-token:{op_token}").as_bytes());
            Some(format!("Authorization: Basic {b64}"))
        } else {
            None
        };

        // 3. Init, fetch pinned `base_sha`, checkout fresh branch `req.branch_name`.
        run_git(&["init", "--quiet"], None).map_err(OpenConfigPrError::PreMutation)?;
        run_git(&["remote", "add", "origin", &remote_url], None)
            .map_err(OpenConfigPrError::PreMutation)?;
        run_git(
            &["fetch", "--depth=1", "origin", &req.base_sha],
            basic_header.as_deref(),
        )
        .map_err(OpenConfigPrError::PreMutation)?;
        run_git(
            &["checkout", "--quiet", "-b", &req.branch_name, &req.base_sha],
            None,
        )
        .map_err(OpenConfigPrError::PreMutation)?;

        // 4. Apply ONLY the verified `.github/workflows/<name>.{yml,yaml}` edits.
        for (rel_path, maybe_content) in &req.workflow_updates {
            let rel = Path::new(rel_path);
            match maybe_content {
                Some(new_text) => {
                    write_confined_file(&scratch, rel, new_text.as_bytes())
                        .map_err(OpenConfigPrError::PreMutation)?;
                }
                None => {
                    remove_confined_workflow_file(&scratch, rel_path)
                        .map_err(OpenConfigPrError::PreMutation)?;
                }
            }
        }

        // 5. Stage ONLY targeted workflow paths and verify exact staged tree bytes BEFORE signing
        //    (Round 4 P1-3: catches any `.gitattributes` filter/CRLF/LF normalization drift!).
        let mut add_args: Vec<&str> = vec!["add", "--all", "--"];
        for p in req.workflow_updates.keys() {
            add_args.push(p.as_str());
        }
        run_git(&add_args, None).map_err(OpenConfigPrError::PreMutation)?;

        let name_status = run_git(&["diff", "--cached", "--name-status"], None)
            .map_err(OpenConfigPrError::PreMutation)?;
        let mut staged_map: BTreeMap<String, String> = BTreeMap::new();
        for line in name_status.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut parts = trimmed.split('\t');
            let status_code = parts.next().unwrap_or("").trim().to_string();
            let path_part = parts.next().unwrap_or("").trim().trim_matches('"').to_string();
            if parts.next().is_some() || path_part.is_empty() {
                return Err(OpenConfigPrError::PreMutation(format!(
                    "refusing CI migration commit: unexpected staged diff entry '{trimmed}'"
                )));
            }
            if !req.workflow_updates.contains_key(&path_part) {
                return Err(OpenConfigPrError::PreMutation(format!(
                    "refusing CI migration commit: unexpected staged path '{path_part}'"
                )));
            }
            staged_map.insert(path_part, status_code);
        }
        if staged_map.len() != req.workflow_updates.len() {
            return Err(OpenConfigPrError::PreMutation(format!(
                "refusing CI migration commit: staged path set {:?} does not match expected workflow_updates {:?}",
                staged_map.keys().collect::<Vec<_>>(),
                req.workflow_updates.keys().collect::<Vec<_>>()
            )));
        }
        for (rel_path, maybe_expected) in &req.workflow_updates {
            let status = staged_map.get(rel_path).map(String::as_str).unwrap_or("");
            match maybe_expected {
                Some(expected_text) => {
                    if status != "M" && status != "A" {
                        return Err(OpenConfigPrError::PreMutation(format!(
                            "refusing CI migration commit: expected modified/added status for '{rel_path}', got '{status}'"
                        )));
                    }
                    let index_spec = format!(":{rel_path}");
                    let (ok, staged_bytes, stderr) = run_git_raw(&["cat-file", "-p", &index_spec])
                        .map_err(OpenConfigPrError::PreMutation)?;
                    if !ok {
                        return Err(OpenConfigPrError::PreMutation(format!(
                            "failed reading staged index blob '{index_spec}': {stderr}"
                        )));
                    }
                    if staged_bytes != expected_text.as_bytes() {
                        return Err(OpenConfigPrError::PreMutation(format!(
                            "staged_blob_mismatch: staged git blob for '{rel_path}' differs from verified transform bytes (possible .gitattributes filter/EOL normalization); refusing to sign"
                        )));
                    }
                }
                None => {
                    if status != "D" {
                        return Err(OpenConfigPrError::PreMutation(format!(
                            "refusing CI migration commit: expected deleted status for '{rel_path}', got '{status}'"
                        )));
                    }
                    let index_spec = format!(":{rel_path}");
                    let (exists_in_index, _, _) = run_git_raw(&["cat-file", "-e", &index_spec])
                        .map_err(OpenConfigPrError::PreMutation)?;
                    if exists_in_index {
                        return Err(OpenConfigPrError::PreMutation(format!(
                            "refusing CI migration commit: retired workflow '{rel_path}' still exists in git index"
                        )));
                    }
                }
            }
        }

        // 5b. Host-side Ed25519 SSH commit signing in memory per ADR-0004 (NEVER `--no-gpg-sign`!).
        let pem = req
            .ssh_signing_key_pem
            .as_ref()
            .filter(|k| !k.trim().is_empty())
            .ok_or_else(|| {
                OpenConfigPrError::PreMutation(
                    "missing_ssh_signing_key: operator host SSH signing key is not available in Keychain; refusing unsigned CI retirement commit per ADR-0004"
                        .into(),
                )
            })?;
        let signer = SshCommitSigner::from_openssh_pem(pem.as_str()).map_err(|e| {
            OpenConfigPrError::PreMutation(format!("invalid_ssh_signing_key: {e}"))
        })?;

        let commit_msg = format!(
            "{}\n\nOperation-Id: {}\n",
            req.title.trim(),
            req.operation_id
        );
        let author_name = actor.clone();
        let author_email = format!("{actor}@users.noreply.github.com");
        let tree_sha =
            run_git(&["write-tree"], None).map_err(OpenConfigPrError::PreMutation)?;
        let now_secs = current_unix_ms() / 1_000;
        let head_sha = signer
            .write_signed_commit(
                &scratch,
                &CommitMetadata {
                    tree: tree_sha,
                    parents: vec![req.base_sha.clone()],
                    author_name: author_name.clone(),
                    author_email: author_email.clone(),
                    author_timestamp_secs: now_secs,
                    author_tz: "+0000".into(),
                    committer_name: author_name,
                    committer_email: author_email,
                    committer_timestamp_secs: now_secs,
                    committer_tz: "+0000".into(),
                    message: commit_msg,
                },
            )
            .map_err(|e| {
                OpenConfigPrError::PreMutation(format!(
                    "failed writing ADR-0004 SSH-signed CI migration commit: {e}"
                ))
            })?;
        let target_ref = format!("refs/heads/{}", req.branch_name);
        run_git(&["update-ref", &target_ref, &head_sha], None)
            .map_err(OpenConfigPrError::PreMutation)?;

        // 5c. Round 4 P1-2: Persist the signed commit SHA atomically (`0600`) BEFORE `git push`
        //     so PR crash recovery can require an exact `headRefOid == commit_sha` match!
        write_ci_migration_commit_record_atomic(
            &req.state_dir,
            &req.operation_id,
            &req.branch_name,
            &head_sha,
        )
        .map_err(OpenConfigPrError::PreMutation)?;

        // 6. Push via operator git auth pinned to `github.com` (NEVER bot token!).
        //    Once push starts, failures are `PostMutationUncertain` so startup crash recovery can probe.
        let refspec = format!("{head_sha}:{target_ref}");
        run_git(
            &["push", "origin", &refspec],
            basic_header.as_deref(),
        )
        .map_err(OpenConfigPrError::PostMutationUncertain)?;

        // 7. Round 5 P1-1: Open or reuse PR via `github.com`-pinned operator `gh` CLI and
        //    enforce the EXACT SAME strict PR identity predicate (`headRefName`, `headRefOid`,
        //    `baseRefName`, `Operation-Id` marker, non-cross-repo) used by crash recovery!
        let pr_body = ensure_operation_id_marker(&req.body, &req.operation_id);
        let existing_prs = operator
            .list_pull_requests_json(
                &req.owner,
                &req.repo,
                &req.branch_name,
                "open",
                "number,url,state,body,baseRefName,headRefName,headRefOid,isCrossRepository",
            )
            .map_err(|e| {
                OpenConfigPrError::PostMutationUncertain(format!(
                    "CI migration branch '{}' pushed (head {head_sha}), but listing existing PRs failed: {e}",
                    req.branch_name
                ))
            })?;

        let (pr_number, pr_url) = if !existing_prs.is_empty() {
            existing_prs
                .iter()
                .find_map(|pr| {
                    match_ci_migration_pr_identity(
                        pr,
                        &req.owner,
                        &req.repo,
                        &req.branch_name,
                        &req.default_branch,
                        &head_sha,
                        &req.operation_id,
                    )
                    .map(|(n, u, _)| (n, u))
                })
                .ok_or_else(|| {
                    OpenConfigPrError::PostMutationUncertain(format!(
                        "existing open PR(s) on branch '{}' failed strict CI migration PR identity verification (expected base='{}', headRefOid='{head_sha}', Operation-Id='{}')",
                        req.branch_name, req.default_branch, req.operation_id
                    ))
                })?
        } else {
            let (created_num, created_url) = operator
                .open_or_find_pull_request(
                    &req.owner,
                    &req.repo,
                    &req.default_branch,
                    &req.branch_name,
                    req.title.trim(),
                    &pr_body,
                    false,
                )
                .map_err(|e| {
                    OpenConfigPrError::PostMutationUncertain(format!(
                        "CI migration branch '{}' pushed (head {head_sha}), but PR creation returned an error: {e}",
                        req.branch_name
                    ))
                })?;

            // Re-verify live PR identity after creation so normal execution NEVER records
            // `Executed` against a mismatched PR!
            let post_prs = operator
                .list_pull_requests_json(
                    &req.owner,
                    &req.repo,
                    &req.branch_name,
                    "all",
                    "number,url,state,body,baseRefName,headRefName,headRefOid,isCrossRepository",
                )
                .map_err(|e| {
                    OpenConfigPrError::PostMutationUncertain(format!(
                        "CI migration PR #{created_num} ({created_url}) created on '{}', but post-create identity verification failed: {e}",
                        req.branch_name
                    ))
                })?;
            post_prs
                .iter()
                .find_map(|pr| {
                    match_ci_migration_pr_identity(
                        pr,
                        &req.owner,
                        &req.repo,
                        &req.branch_name,
                        &req.default_branch,
                        &head_sha,
                        &req.operation_id,
                    )
                    .filter(|(n, _, _)| *n == created_num)
                    .map(|(n, u, _)| (n, u))
                })
                .ok_or_else(|| {
                    OpenConfigPrError::PostMutationUncertain(format!(
                        "created CI migration PR #{created_num} ({created_url}) failed strict post-create identity verification (expected base='{}', headRefOid='{head_sha}', Operation-Id='{}')",
                        req.default_branch, req.operation_id
                    ))
                })?
        };

        Ok(OpenedConfigPrResult {
            pr_number,
            pr_url,
            branch_name: req.branch_name,
            head_sha,
            default_branch: req.default_branch,
        })
    }
}

/// Shared strict PR identity predicate used identically by BOTH live PR execution (Round 5 P1-1)
/// AND startup PR crash recovery (`reconcile_ci_migration_operation_blocking`).
fn match_ci_migration_pr_identity(
    pr: &serde_json::Value,
    owner: &str,
    repo: &str,
    expected_branch: &str,
    expected_base_branch: &str,
    expected_head_sha: &str,
    operation_id: &str,
) -> Option<(u64, String, String)> {
    let is_cross = pr
        .get("isCrossRepository")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true);
    if is_cross {
        return None;
    }
    let head_ref = pr
        .get("headRefName")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let base_ref = pr
        .get("baseRefName")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let body = pr
        .get("body")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let pr_number = pr.get("number").and_then(serde_json::Value::as_u64)?;
    let head_sha = pr
        .get("headRefOid")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| is_valid_40_hex_sha(s))?;
    let marker = format!("Operation-Id: {operation_id}");
    if head_ref != expected_branch
        || base_ref != expected_base_branch
        || !head_sha.eq_ignore_ascii_case(expected_head_sha)
        || !body
            .replace("\r\n", "\n")
            .lines()
            .any(|l| l.trim() == marker)
    {
        return None;
    }
    let pr_url = pr
        .get("url")
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| format!("https://github.com/{owner}/{repo}/pull/{pr_number}"));
    Some((pr_number, pr_url, head_sha.to_ascii_lowercase()))
}

fn remove_confined_workflow_file(scratch_root: &Path, rel_path: &str) -> Result<(), String> {
    validate_ci_workflow_edit_path(rel_path).map_err(|e| e.to_string())?;
    let canonical_root = fs::canonicalize(scratch_root)
        .map_err(|e| format!("failed to canonicalize scratch root: {e}"))?;
    let gh_dir = canonical_root.join(".github");
    let wf_dir = gh_dir.join("workflows");
    for anc in [&gh_dir, &wf_dir] {
        let meta = fs::symlink_metadata(anc)
            .map_err(|e| format!("failed to stat '{}': {e}", anc.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(format!(
                "refusing to delete through symlink or non-directory '{}'",
                anc.display()
            ));
        }
    }
    let file_name = rel_path
        .strip_prefix(".github/workflows/")
        .ok_or_else(|| format!("invalid workflow path '{rel_path}'"))?;
    let target = wf_dir.join(file_name);
    let meta = fs::symlink_metadata(&target)
        .map_err(|e| format!("failed to stat target workflow '{rel_path}': {e}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "refusing to remove symlink or non-regular workflow file '{rel_path}'"
        ));
    }
    fs::remove_file(&target)
        .map_err(|e| format!("failed to remove workflow file '{rel_path}': {e}"))
}

fn ensure_operation_id_marker(body: &str, operation_id: &str) -> String {
    let marker = format!("Operation-Id: {operation_id}");
    if body
        .replace("\r\n", "\n")
        .lines()
        .any(|line| line.trim() == marker)
    {
        body.to_string()
    } else if body.trim().is_empty() {
        marker
    } else {
        format!("{}\n\n{marker}", body.trim_end())
    }
}

fn base64_encode_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Atomic `0600` Artifacts & Durable Approval Evidence Persistence
// ---------------------------------------------------------------------------

fn validate_safe_op_id_filename(operation_id: &str) -> Result<&str, String> {
    let clean = operation_id.trim();
    if clean.is_empty()
        || clean.len() > 128
        || clean.contains('/')
        || clean.contains('\\')
        || clean.contains("..")
        || !clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(format!("unsafe operation_id '{operation_id}'"));
    }
    Ok(clean)
}

fn ensure_private_dir_no_symlink(dir: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(format!(
                "refusing to write through symlink or non-directory '{}'",
                dir.display()
            ));
        }
    } else {
        fs::create_dir_all(dir)
            .map_err(|e| format!("failed to create directory '{}': {e}", dir.display()))?;
    }
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    Ok(())
}

fn write_file_atomic_0600(dir: &Path, filename: &str, bytes: &[u8]) -> Result<PathBuf, String> {
    ensure_private_dir_no_symlink(dir)?;
    let target = dir.join(filename);
    if let Ok(meta) = fs::symlink_metadata(&target)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing to overwrite symlink at '{}'",
            target.display()
        ));
    }
    let tmp_suffix = random_hex(8).map_err(|e| format!("random_hex failed: {e}"))?;
    let tmp_path = dir.join(format!(".{filename}.tmp.{}", tmp_suffix.as_str()));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
        .map_err(|e| format!("failed creating temp file '{}': {e}", tmp_path.display()))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("failed writing temp file '{}': {e}", tmp_path.display()))?;
    drop(f);
    let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp_path, &target).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "failed atomically renaming '{}' -> '{}': {e}",
            tmp_path.display(),
            target.display()
        )
    })?;
    Ok(target)
}

fn read_regular_file_no_follow(path: &Path) -> Result<Option<String>, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("failed statting '{}': {e}", path.display())),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "refusing to read symlink or non-regular file '{}'",
                    path.display()
                ));
            }
        }
    }
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("failed opening '{}': {e}", path.display()))?;
    let mut buf = String::new();
    f.read_to_string(&mut buf)
        .map_err(|e| format!("failed reading '{}': {e}", path.display()))?;
    Ok(Some(buf))
}

/// Atomically write the reviewed `.patch` fallback file with `0600` permissions under
/// `<state_dir>/onboarding/ci-migration-patches/<operation_id>.patch`.
pub fn write_ci_migration_patch_atomic(
    state_dir: &Path,
    operation_id: &str,
    patch_content: &str,
) -> Result<(PathBuf, String), String> {
    let op_id = validate_safe_op_id_filename(operation_id)?;
    let dir = state_dir
        .join("onboarding")
        .join("ci-migration-patches");
    let path = write_file_atomic_0600(&dir, &format!("{op_id}.patch"), patch_content.as_bytes())?;
    let sha = sha256_hex(patch_content.as_bytes());
    Ok((path, sha))
}

/// Persisted signed commit metadata written atomically (`0600`) BEFORE `git push` so PR crash
/// recovery verifies exact `headRefOid == commit_sha` (Round 4 P1-2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiMigrationSignedCommitRecord {
    pub operation_id: String,
    pub branch_name: String,
    pub commit_sha: String,
}

/// Atomically persist the signed commit SHA with `0600` permissions under
/// `<state_dir>/onboarding/ci-migration-commits/<operation_id>.json` BEFORE pushing.
pub fn write_ci_migration_commit_record_atomic(
    state_dir: &Path,
    operation_id: &str,
    branch_name: &str,
    commit_sha: &str,
) -> Result<PathBuf, String> {
    let op_id = validate_safe_op_id_filename(operation_id)?;
    let sha_clean = commit_sha.trim().to_ascii_lowercase();
    if !is_valid_40_hex_sha(&sha_clean) {
        return Err(format!("invalid signed commit SHA '{commit_sha}'"));
    }
    let rec = CiMigrationSignedCommitRecord {
        operation_id: op_id.to_string(),
        branch_name: branch_name.trim().to_string(),
        commit_sha: sha_clean,
    };
    let dir = state_dir
        .join("onboarding")
        .join("ci-migration-commits");
    let bytes = serde_json::to_vec_pretty(&rec)
        .map_err(|e| format!("failed serializing ci-migration commit record: {e}"))?;
    write_file_atomic_0600(&dir, &format!("{op_id}.json"), &bytes)
}

pub fn read_ci_migration_commit_record(
    state_dir: &Path,
    operation_id: &str,
) -> Option<CiMigrationSignedCommitRecord> {
    let op_id = validate_safe_op_id_filename(operation_id).ok()?;
    let path = state_dir
        .join("onboarding")
        .join("ci-migration-commits")
        .join(format!("{op_id}.json"));
    let raw = read_regular_file_no_follow(&path).ok()??;
    let rec: CiMigrationSignedCommitRecord = serde_json::from_str(&raw).ok()?;
    if rec.operation_id == op_id && is_valid_40_hex_sha(&rec.commit_sha) {
        Some(rec)
    } else {
        None
    }
}

/// Atomically persist the recoverable pre-change required-checks snapshot with `0600` permissions
/// under `<state_dir>/onboarding/required-checks-snapshots/<operation_id>.json`.
pub fn write_required_checks_snapshot_atomic(
    state_dir: &Path,
    operation_id: &str,
    snapshot: &RequiredStatusChecksSnapshot,
) -> Result<(PathBuf, String), String> {
    let op_id = validate_safe_op_id_filename(operation_id)?;
    let dir = state_dir
        .join("onboarding")
        .join("required-checks-snapshots");
    let rendered = serde_json::to_string_pretty(snapshot)
        .map_err(|e| format!("failed serializing required-checks snapshot: {e}"))?;
    let path = write_file_atomic_0600(&dir, &format!("{op_id}.json"), rendered.as_bytes())?;
    let sha = sha256_hex(rendered.as_bytes());
    Ok((path, sha))
}

/// Durable evidence record for `onboarding.open_ci_migration_pr`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiMigrationPrApprovalEvidence {
    pub operation_id: String,
    pub approval_id: String,
    pub operation: String,
    pub target: String,
    pub payload_sha256: String,
    pub diff_sha256: String,
    pub outcome: OnboardingCiMigrationPrOutcomeV2,
    pub recorded_at_ms: i64,
}

/// Durable evidence record for `onboarding.reconcile_required_checks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequiredChecksReconciliationOutcome {
    pub operation_id: String,
    pub repo: String,
    pub default_branch: String,
    pub removed_contexts: Vec<String>,
    pub remaining_required_checks: Vec<String>,
    pub snapshot_path: String,
    pub snapshot_sha256: String,
    pub applied: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequiredChecksApprovalEvidence {
    pub operation_id: String,
    pub approval_id: String,
    pub operation: String,
    pub target: String,
    pub payload_sha256: String,
    pub diff_sha256: String,
    pub reconciliation: RequiredChecksReconciliationOutcome,
    pub recorded_at_ms: i64,
}

pub fn write_ci_migration_pr_evidence_atomic(
    state_dir: &Path,
    ev: &CiMigrationPrApprovalEvidence,
) -> Result<(), String> {
    let op_id = validate_safe_op_id_filename(&ev.operation_id)?;
    let dir = state_dir.join("approval-evidence");
    let bytes = serde_json::to_vec_pretty(ev)
        .map_err(|e| format!("failed serializing ci-migration evidence: {e}"))?;
    let _ = write_file_atomic_0600(&dir, &format!("{op_id}.ci-migration.json"), &bytes)?;
    Ok(())
}

pub fn read_ci_migration_pr_evidence(
    state_dir: &Path,
    operation_id: &str,
) -> Option<CiMigrationPrApprovalEvidence> {
    let op_id = validate_safe_op_id_filename(operation_id).ok()?;
    let path = state_dir
        .join("approval-evidence")
        .join(format!("{op_id}.ci-migration.json"));
    let raw = read_regular_file_no_follow(&path).ok()??;
    serde_json::from_str(&raw).ok()
}

pub fn write_required_checks_evidence_atomic(
    state_dir: &Path,
    ev: &RequiredChecksApprovalEvidence,
) -> Result<(), String> {
    let op_id = validate_safe_op_id_filename(&ev.operation_id)?;
    let dir = state_dir.join("approval-evidence");
    let bytes = serde_json::to_vec_pretty(ev)
        .map_err(|e| format!("failed serializing required-checks evidence: {e}"))?;
    let _ = write_file_atomic_0600(&dir, &format!("{op_id}.required-checks.json"), &bytes)?;
    Ok(())
}

pub fn read_required_checks_evidence(
    state_dir: &Path,
    operation_id: &str,
) -> Option<RequiredChecksApprovalEvidence> {
    let op_id = validate_safe_op_id_filename(operation_id).ok()?;
    let path = state_dir
        .join("approval-evidence")
        .join(format!("{op_id}.required-checks.json"));
    let raw = read_regular_file_no_follow(&path).ok()??;
    serde_json::from_str(&raw).ok()
}

// ---------------------------------------------------------------------------
// Shared Lock-Order & Live Committed-HEAD Verification Helpers (P1 #1, P1 #5)
// ---------------------------------------------------------------------------

enum HostAndRegistryLockError {
    GithubBindingRejected,
    Internal(String),
}

/// Acquire `HostConfigFlockGuard` -> revalidate effective `github.com` binding -> acquire
/// `RegistryFlockGuard` in strict global lock order (`HostConfigFlockGuard` -> `RegistryFlockGuard`
/// -> `DryRunReceiptFlockGuard`).
async fn acquire_host_and_registry_locks_for_github_com(
    pinned_state: Arc<UiConsoleState>,
    state_dir: PathBuf,
) -> Result<(HostConfigFlockGuard, RegistryFlockGuard), HostAndRegistryLockError> {
    match tokio::task::spawn_blocking(move || {
        let host_lock = HostConfigFlockGuard::acquire(&state_dir)
            .map_err(|e| HostAndRegistryLockError::Internal(format!("failed acquiring HostConfigFlockGuard: {e}")))?;
        if ensure_github_com_host_binding_locked(&pinned_state, false, &host_lock).is_err() {
            return Err(HostAndRegistryLockError::GithubBindingRejected);
        }
        let registry_lock = RegistryFlockGuard::acquire(&state_dir)
            .map_err(|e| HostAndRegistryLockError::Internal(format!("failed acquiring RegistryFlockGuard: {e}")))?;
        Ok((host_lock, registry_lock))
    })
    .await
    {
        Ok(res) => res,
        Err(err) => Err(HostAndRegistryLockError::Internal(format!(
            "lock acquisition task failed: {err}"
        ))),
    }
}

struct LiveCommittedHeadCheckError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

/// Acquire shared `DryRunReceiptFlockGuard` (STRICTLY AFTER `HostConfigFlockGuard` and
/// `RegistryFlockGuard`) and read + verify `(PersistedOnboardingCiPlanArtifact,
/// OnboardingDryRunCheckReceiptV2)` under that lock, returning the live guard so callers hold it
/// across live runner inspection AND external mutation (Round 11 P1-2).
async fn acquire_shared_receipt_lock_and_read_v2(
    state_dir: PathBuf,
    owner: String,
    repo: String,
    base_sha: String,
) -> Result<
    Option<(
        tsf_adapters::onboarding_receipt::DryRunReceiptFlockGuard,
        tsf_adapters::onboarding_receipt::PersistedOnboardingCiPlanArtifact,
        tsf_policy::ci_migration::OnboardingDryRunCheckReceiptV2,
    )>,
    String,
> {
    tokio::task::spawn_blocking(move || {
        if !state_dir.join("onboarding-dry-run").exists() {
            return Ok(None);
        }
        let receipt_lock =
            tsf_adapters::onboarding_receipt::DryRunReceiptFlockGuard::acquire_shared(
                &state_dir, &owner, &repo, &base_sha,
            )?;
        let Some((plan_artifact, receipt_v2)) =
            tsf_adapters::onboarding_receipt::read_verified_onboarding_receipt_and_plan_v2_locked(
                &state_dir,
                &GitHostId::github(),
                &owner,
                &repo,
                &base_sha,
                &receipt_lock,
            )?
        else {
            return Ok(None);
        };
        Ok(Some((receipt_lock, plan_artifact, receipt_v2)))
    })
    .await
    .map_err(|err| format!("dry-run receipt task failed: {err}"))?
}

/// Round 9/10/11/12 P1-1 + P1-4: Under the ALREADY-HELD `HostConfigFlockGuard`, load `host.toml`
/// fail-closed (never falling back to startup config), rebuild `RunnerBackendRegistry` whenever
/// the attached registry is absent or drifted from locked `host.toml`, inspect live descriptors,
/// and validate `repo_default_branch`, platform/image revisions, capabilities, locked
/// `ProjectEntry` ceilings (`max_timeout_minutes`), AND canonical `resolve_execution_plan`
/// capacity budgets for EVERY Check group in `committed_repo_cfg`!
#[allow(clippy::too_many_arguments)]
async fn validate_plan_branch_and_live_host_platforms(
    state: &UiConsoleState,
    state_dir: &Path,
    host_lock: &HostConfigFlockGuard,
    plan_artifact: &tsf_adapters::onboarding_receipt::PersistedOnboardingCiPlanArtifact,
    receipt_v2: &tsf_policy::ci_migration::OnboardingDryRunCheckReceiptV2,
    default_branch: &str,
    project_entry: &tsf_policy::config::ProjectEntry,
    committed_repo_cfg: &tsf_policy::config::RepoConfig,
) -> Result<(), (&'static str, String)> {
    let host_cfg =
        tsf_adapters::ci_workflow_editor::load_locked_host_config_fail_closed(state_dir, host_lock)?;

    let use_attached_registry = state.runner_registry.as_ref().is_some_and(|reg| {
        tsf_adapters::ci_workflow_editor::attached_registry_matches_host_config(reg, &host_cfg, None)
    });
    let registry_owned;
    let registry: &tsf_adapters::runner_backend::RunnerBackendRegistry =
        if use_attached_registry {
            state.runner_registry.as_deref().expect("checked above")
        } else {
            registry_owned = tsf_adapters::runner_backend::RunnerBackendRegistry::from_host_config(
                &host_cfg, None, None, None,
            );
            &registry_owned
        };

    let live_platforms = registry.inspect_descriptors().await;

    tsf_adapters::ci_workflow_editor::validate_plan_branch_and_host_platforms(
        plan_artifact,
        receipt_v2,
        default_branch,
        &host_cfg,
        project_entry,
        committed_repo_cfg,
        &live_platforms,
    )
}

/// P1 #5 + Round 11 P1-4: Verify live default-branch HEAD == `base_sha`, committed `.tsf.toml`
/// SHA-256 at `base_sha` matches `receipt_v2.tsf_toml_sha256`, `receipt_v2.extra_files_sha256`
/// equals the canonical empty overlay digest, AND parse + return the committed `RepoConfig` for
/// capacity-budget validation!
async fn verify_live_committed_head_matches_receipt(
    pinned_state: &UiConsoleState,
    state_dir: &Path,
    owner: &str,
    repo: &str,
    expected_default_branch: &str,
    expected_base_sha: &str,
    receipt_v2: &tsf_policy::ci_migration::OnboardingDryRunCheckReceiptV2,
) -> Result<tsf_policy::config::RepoConfig, LiveCommittedHeadCheckError> {
    let empty_extra_sha = empty_onboarding_extra_files_sha256();
    if !receipt_v2
        .extra_files_sha256
        .eq_ignore_ascii_case(&empty_extra_sha)
    {
        return Err(LiveCommittedHeadCheckError {
            status: StatusCode::CONFLICT,
            code: "unmerged_extra_files_overlay_in_receipt",
            message: format!(
                "dry-run receipt v2 for '{owner}/{repo}@{expected_base_sha}' contains an unmerged extra_files overlay; re-run dry-run against committed files on '{expected_default_branch}' before retiring CI"
            ),
        });
    }

    let verified_head = pinned_state
        .repo_head_verifier
        .verify_live_head_and_tsf_toml(owner, repo, expected_base_sha)
        .await
        .map_err(|err| LiveCommittedHeadCheckError {
            status: StatusCode::CONFLICT,
            code: "live_repo_head_verification_failed",
            message: format!(
                "live default-branch HEAD / committed .tsf.toml verification failed for '{owner}/{repo}@{expected_base_sha}': {err}"
            ),
        })?;

    if verified_head.default_branch != expected_default_branch {
        return Err(LiveCommittedHeadCheckError {
            status: StatusCode::BAD_REQUEST,
            code: "default_branch_mismatch",
            message: format!(
                "default_branch '{expected_default_branch}' does not match live repository default branch '{}'",
                verified_head.default_branch
            ),
        });
    }
    if !verified_head
        .head_sha
        .eq_ignore_ascii_case(expected_base_sha)
    {
        return Err(LiveCommittedHeadCheckError {
            status: StatusCode::CONFLICT,
            code: "base_sha_not_live_default_head",
            message: format!(
                "base_sha '{expected_base_sha}' does not match live default-branch HEAD '{}' for '{owner}/{repo}'",
                verified_head.head_sha
            ),
        });
    }
    if !verified_head
        .tsf_toml_sha256
        .eq_ignore_ascii_case(&receipt_v2.tsf_toml_sha256)
    {
        return Err(LiveCommittedHeadCheckError {
            status: StatusCode::CONFLICT,
            code: "committed_tsf_toml_mismatch",
            message: format!(
                "committed '.tsf.toml' SHA-256 ('{}') at live '{expected_default_branch}' HEAD '{expected_base_sha}' does not match verified dry-run receipt SHA-256 ('{}')",
                verified_head.tsf_toml_sha256, receipt_v2.tsf_toml_sha256
            ),
        });
    }
    let pinned_toml = pinned_state
        .onboarding_inspector
        .read_pinned_files(
            Some(state_dir),
            owner,
            repo,
            expected_base_sha,
            &[".tsf.toml".to_string()],
        )
        .await
        .map_err(|err| LiveCommittedHeadCheckError {
            status: StatusCode::CONFLICT,
            code: "committed_tsf_toml_read_failed",
            message: format!(
                "failed reading committed '.tsf.toml' at '{owner}/{repo}@{expected_base_sha}': {err}"
            ),
        })?;
    let raw_toml = pinned_toml
        .files
        .get(".tsf.toml")
        .and_then(|opt| opt.as_deref())
        .ok_or_else(|| LiveCommittedHeadCheckError {
            status: StatusCode::CONFLICT,
            code: "committed_tsf_toml_missing",
            message: format!(
                "committed '.tsf.toml' missing at '{owner}/{repo}@{expected_base_sha}'"
            ),
        })?;
    let inspected_sha = sha256_hex(raw_toml.as_bytes());
    if !inspected_sha.eq_ignore_ascii_case(&receipt_v2.tsf_toml_sha256) {
        return Err(LiveCommittedHeadCheckError {
            status: StatusCode::CONFLICT,
            code: "committed_tsf_toml_mismatch",
            message: format!(
                "inspected committed '.tsf.toml' SHA-256 ('{inspected_sha}') does not match verified dry-run receipt SHA-256 ('{}')",
                receipt_v2.tsf_toml_sha256
            ),
        });
    }
    tsf_policy::config::RepoConfig::from_toml_str(raw_toml).map_err(|err| {
        LiveCommittedHeadCheckError {
            status: StatusCode::CONFLICT,
            code: "invalid_committed_tsf_toml",
            message: format!(
                "committed '.tsf.toml' at '{owner}/{repo}@{expected_base_sha}' is invalid: {err}"
            ),
        }
    })
}

// ---------------------------------------------------------------------------
// Local-Only Endpoint 1: `POST /local/v2/onboarding/reconcile-required-checks`
// ---------------------------------------------------------------------------

pub async fn handle_onboarding_reconcile_required_checks_v2(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<OnboardingReconcileRequiredChecksRequestV2>,
) -> Response {
    if let Err(err) =
        check_operation_authority(caller.authority, ConsoleOperation::RepoOnboardingPreEnrollment)
    {
        return json_no_store(
            StatusCode::FORBIDDEN,
            &ForbiddenErrorResponse {
                error: err.to_string(),
                code: err.error_code().to_string(),
            },
        );
    }

    let parsed_repo = match ProjectRepoEntry::parse_slug(&req.repo, RepoRole::Primary) {
        Ok(r) => r,
        Err(err) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({ "error": format!("invalid repo slug '{}': {err}", req.repo), "code": "invalid_repo_slug" }),
            );
        }
    };
    let base_sha = req.base_sha.trim().to_ascii_lowercase();
    if !is_valid_40_hex_sha(&base_sha) {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": format!("base_sha must be a strict 40-hex SHA (got '{}')", req.base_sha), "code": "invalid_base_sha" }),
        );
    }
    if req.edits.is_empty() {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "edits must contain the planned CiWorkflowEdit entries proving which CI jobs are retiring", "code": "empty_ci_workflow_edits" }),
        );
    }
    for edit in &req.edits {
        if let Err(err) = validate_ci_workflow_edit_path(edit.path()) {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({ "error": err.to_string(), "code": err.code() }),
            );
        }
    }
    let clean_contexts: Vec<String> = {
        let mut set = BTreeSet::new();
        for c in &req.contexts_to_remove {
            let trimmed = c.trim();
            if !trimmed.is_empty() {
                set.insert(trimmed.to_string());
            }
        }
        set.into_iter().collect()
    };
    if clean_contexts.is_empty() {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "contexts_to_remove must contain at least one check context", "code": "empty_contexts_to_remove" }),
        );
    }
    if clean_contexts
        .iter()
        .any(|c| is_forbidden_tsf_check_context(c))
    {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "refusing to remove any TSF-owned 'tsf/*' context from required status checks", "code": "cannot_remove_tsf_check" }),
        );
    }

    let default_branch = req
        .default_branch
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("main")
        .to_string();
    if !is_safe_git_branch_name(&default_branch) {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": format!("unsafe default_branch '{default_branch}'"), "code": "invalid_default_branch" }),
        );
    }

    let Some(state_dir) = state.state_dir.clone() else {
        return json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({ "error": "host state_dir not configured", "code": "missing_state_dir" }),
        );
    };
    let full_slug = parsed_repo.full_name();
    let pinned_state = state.with_github_com_pinned_clients();

    // P1 #1: Acquire `HostConfigFlockGuard` -> revalidate `github.com` binding -> acquire
    // `RegistryFlockGuard` strictly BEFORE `DryRunReceiptFlockGuard`!
    let (_host_lock, _registry_lock) = match acquire_host_and_registry_locks_for_github_com(
        Arc::clone(&pinned_state),
        state_dir.clone(),
    )
    .await
    {
        Ok(locks) => locks,
        Err(HostAndRegistryLockError::GithubBindingRejected) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({
                    "error": "host is not configured with standard github.com binding; refusing GitHub required-check reconciliation",
                    "code": "github_com_binding_required"
                }),
            );
        }
        Err(HostAndRegistryLockError::Internal(err)) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": err }),
            );
        }
    };

    let fallback_projects = pinned_state.projects.load_projects().ok();
    let registered_project = match find_registered_primary_project_fail_closed(
        Some(&state_dir),
        fallback_projects.as_ref(),
        &full_slug,
    ) {
        Ok(Some(p)) => p,
        Ok(None) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({
                    "error": format!("repository '{full_slug}' is not enrolled as a primary GitHub project"),
                    "code": "project_not_enrolled"
                }),
            );
        }
        Err(ProjectsRegistryLoadError::SymlinkConflict(msg)) => {
            return json_no_store(
                StatusCode::CONFLICT,
                &json!({ "error": msg, "code": "registry_conflict" }),
            );
        }
        Err(ProjectsRegistryLoadError::Unavailable(msg)) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": msg, "code": "projects_registry_unavailable" }),
            );
        }
    };
    if let Some(ref req_pid) = req.project_id
        && req_pid.trim() != registered_project.project_id
    {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": format!("project_id '{}' does not match enrolled project '{}' for '{full_slug}'", req_pid, registered_project.project_id),
                "code": "project_id_mismatch"
            }),
        );
    }

    // Round 7 P1-1: Fail closed if project is disabled/paused!
    if !registered_project.enabled {
        return json_no_store(
            StatusCode::CONFLICT,
            &json!({
                "error": format!(
                    "project '{}' is disabled or paused; re-enable it before reconciling required checks",
                    registered_project.project_id
                ),
                "code": "project_disabled_or_paused"
            }),
        );
    }

    // Round 3 P1-4: Require `[projects.ci].publish_base_checks = true` before reconciling required checks!
    if !registered_project.ci.publish_base_checks {
        return json_no_store(
            StatusCode::CONFLICT,
            &json!({
                "error": format!(
                    "project '{}' has [projects.ci].publish_base_checks = false; enable base-branch tsf/check publication before reconciling required checks",
                    registered_project.project_id
                ),
                "code": "publish_base_checks_disabled"
            }),
        );
    }

    // P1 #2 & P1 #5 + Round 11 P1-2: Acquire shared `DryRunReceiptFlockGuard` in strict global
    // lock order (`HostConfigFlockGuard -> RegistryFlockGuard -> DryRunReceiptFlockGuard`) and
    // hold it across receipt validation, runner/capacity inspection, and Approval card creation!
    let (_receipt_lock, plan_artifact, receipt_v2) = match acquire_shared_receipt_lock_and_read_v2(
        state_dir.clone(),
        parsed_repo.owner.clone(),
        parsed_repo.name.clone(),
        base_sha.clone(),
    )
    .await
    {
        Ok(Some(triple)) => triple,
        Ok(None) => {
            return json_no_store(
                StatusCode::CONFLICT,
                &json!({
                    "error": format!("no verified OnboardingDryRunCheckReceiptV2 and CiMigrationPlan found for '{full_slug}@{base_sha}'"),
                    "code": "missing_verified_dry_run_receipt_v2"
                }),
            );
        }
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": format!("failed reading verified dry-run receipt v2: {err}") }),
            );
        }
    };

    let committed_repo_cfg = match verify_live_committed_head_matches_receipt(
        &pinned_state,
        &state_dir,
        &parsed_repo.owner,
        &parsed_repo.name,
        &default_branch,
        &base_sha,
        &receipt_v2,
    )
    .await
    {
        Ok(cfg) => cfg,
        Err(err) => {
            return json_no_store(
                err.status,
                &json!({ "error": err.message, "code": err.code }),
            );
        }
    };

    // Round 9/10/11 P1-1 & P1-4: Revalidate plan `repo_default_branch`, live host runner
    // platforms/revisions/capabilities, AND `resolve_execution_plan` capacity budgets!
    if let Err((code, msg)) = validate_plan_branch_and_live_host_platforms(
        &pinned_state,
        &state_dir,
        &_host_lock,
        &plan_artifact,
        &receipt_v2,
        &default_branch,
        &registered_project,
        &committed_repo_cfg,
    )
    .await
    {
        return json_no_store(
            StatusCode::CONFLICT,
            &json!({ "error": msg, "code": code }),
        );
    }

    // Round 2 P1 #3 + Round 3 P1-4 + Round 11 P1-5/P1-6: Enforce post-receipt live PR
    // (bound to verified `.tsf.toml` SHA-256 & required retiring Check groups) + `BaseBranch`
    // (zero newer/tied unpublished or published failures!) `tsf/check` parity!
    let required_check_groups =
        tsf_adapters::ci_workflow_editor::collect_required_check_groups_for_edits(
            &plan_artifact.plan,
            &req.edits,
        );
    let brake_ok = {
        let guard = pinned_state.ledger.lock().expect("runs-ledger mutex");
        match has_verified_live_tsf_check_brake_parity(
            &guard,
            &registered_project.project_id,
            &full_slug,
            receipt_v2.verified_at_ms,
            &base_sha,
            &receipt_v2.tsf_toml_sha256,
            &required_check_groups,
        ) {
            Ok(ok) => ok,
            Err(err) => {
                return json_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({ "error": err, "code": "brake_parity_query_failed" }),
                );
            }
        }
    };
    if !brake_ok {
        return json_no_store(
            StatusCode::CONFLICT,
            &json!({
                "error": format!(
                    "project '{}' ('{full_slug}') has no verified post-receipt live PR + BaseBranch passing Published 'tsf/check' Brake publication for '{base_sha}'; verify live TSF Brakes before reconciling required checks",
                    registered_project.project_id
                ),
                "code": "missing_live_tsf_check_brake_parity"
            }),
        );
    }

    // P1 #2: Inspect live default-branch protection snapshot BEFORE building the canonical
    // approval payload so `reviewed_protection_snapshot_sha256` is bound immutably into the
    // Approval card commitment (`payload_sha256`, `diff_sha256`, `validation_evidence_sha256`)!
    let Some(reconciler) = pinned_state.ruleset_reconciler.clone() else {
        return json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({
                "error": "ruleset_reconciler not configured; cannot inspect default-branch required checks",
                "code": "ruleset_reconciler_unavailable"
            }),
        );
    };
    let owner_i = parsed_repo.owner.clone();
    let repo_i = parsed_repo.name.clone();
    let branch_i = default_branch.clone();
    let pre_snapshot = match tokio::task::spawn_blocking(move || {
        reconciler.inspect_required_status_checks(&owner_i, &repo_i, &branch_i)
    })
    .await
    {
        Ok(Ok(snap)) => snap,
        Ok(Err(err)) => {
            return json_no_store(
                StatusCode::BAD_GATEWAY,
                &json!({
                    "error": format!("failed inspecting live default-branch required checks: {err}"),
                    "code": "required_checks_inspection_failed"
                }),
            );
        }
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": format!("required-checks inspection task failed: {err}") }),
            );
        }
    };
    let reviewed_snapshot_sha = match compute_required_checks_snapshot_sha256(&pre_snapshot) {
        Ok(s) => s,
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": format!("failed hashing reviewed protection snapshot: {err}") }),
            );
        }
    };

    let raw_payload = ReconcileRequiredChecksPayload {
        project_id: Some(registered_project.project_id.clone()),
        repo: full_slug.clone(),
        default_branch: default_branch.clone(),
        base_sha: base_sha.clone(),
        edits: req.edits,
        contexts_to_remove: clean_contexts,
        reviewed_protection_snapshot_sha256: reviewed_snapshot_sha.clone(),
    };
    let (canonical_struct, canonical_payload) =
        match canonicalize_reconcile_required_checks_payload(
            &raw_payload,
            &registered_project.project_id,
            &reviewed_snapshot_sha,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                return json_no_store(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": err, "code": "invalid_reconcile_required_checks_payload" }),
                );
            }
        };

    let mut target_paths_set: BTreeSet<String> = canonical_struct
        .edits
        .iter()
        .map(|e| e.path().to_string())
        .collect();
    for inv in &plan_artifact.plan.inventory {
        target_paths_set.insert(inv.path.clone());
    }
    let target_paths: Vec<String> = target_paths_set.into_iter().collect();
    let mut inspect_paths = target_paths.clone();
    inspect_paths.push(".tsf.toml".to_string());

    let pinned_snap = match pinned_state
        .onboarding_inspector
        .read_pinned_files(
            Some(&state_dir),
            &parsed_repo.owner,
            &parsed_repo.name,
            &base_sha,
            &inspect_paths,
        )
        .await
    {
        Ok(snap) => snap,
        Err(err) => {
            return json_no_store(
                StatusCode::BAD_GATEWAY,
                &json!({
                    "error": format!("failed reading pinned workflow files at '{base_sha}': {err}"),
                    "code": "pinned_workflow_read_failed"
                }),
            );
        }
    };
    if pinned_snap.default_branch != default_branch {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": format!(
                    "default_branch '{default_branch}' does not match verified repository default branch '{}'",
                    pinned_snap.default_branch
                ),
                "code": "default_branch_mismatch"
            }),
        );
    }
    if let Some(Some(tsf_raw)) = pinned_snap.files.get(".tsf.toml") {
        let pinned_tsf_sha = sha256_hex(tsf_raw.as_bytes());
        if !pinned_tsf_sha.eq_ignore_ascii_case(&receipt_v2.tsf_toml_sha256) {
            return json_no_store(
                StatusCode::CONFLICT,
                &json!({
                    "error": format!(
                        "pinned '.tsf.toml' SHA-256 ('{pinned_tsf_sha}') at '{base_sha}' does not match verified dry-run receipt SHA-256 ('{}')",
                        receipt_v2.tsf_toml_sha256
                    ),
                    "code": "committed_tsf_toml_mismatch"
                }),
            );
        }
    }

    let mut original_blobs = BTreeMap::new();
    for path in &target_paths {
        if let Some(Some(content)) = pinned_snap.files.get(path) {
            original_blobs.insert(path.clone(), content.as_bytes().to_vec());
        }
    }

    let edit_outcome = match apply_verified_ci_migration_edits(
        &plan_artifact.plan,
        &receipt_v2,
        &original_blobs,
        &canonical_struct.edits,
    ) {
        Ok(out) => out,
        Err(err) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({ "error": err.to_string(), "code": err.code() }),
            );
        }
    };

    for ctx in &canonical_struct.contexts_to_remove {
        if let Err((code, msg)) = verify_unambiguous_retiring_ci_check_context(
            ctx,
            &edit_outcome.retired_job_display_names,
            &edit_outcome.surviving_job_display_names,
            &edit_outcome.unresolved_dynamic_surviving_jobs,
            &edit_outcome.surviving_reusable_workflow_prefixes,
        ) {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({ "error": msg, "code": code }),
            );
        }
    }

    // Round 3 P2: Integration-aware preview of remaining checks so preserved non-GitHub-Actions
    // app checks sharing the same context name remain accurately listed!
    let remove_lower: BTreeSet<String> = canonical_struct
        .contexts_to_remove
        .iter()
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let remaining_required_checks: Vec<String> = pre_snapshot
        .checks
        .iter()
        .filter(|e| {
            !(is_github_actions_or_any_integration(e.integration_id)
                && remove_lower.contains(&e.context.trim().to_ascii_lowercase()))
        })
        .map(|e| e.context.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let canonical_diff = render_reconcile_required_checks_diff(
        &full_slug,
        &canonical_struct.default_branch,
        &canonical_struct.base_sha,
        &canonical_struct.reviewed_protection_snapshot_sha256,
        &canonical_struct.contexts_to_remove,
    );
    let validation_evidence_sha256 = compute_reconcile_required_checks_validation_evidence(
        &full_slug,
        &canonical_struct.default_branch,
        &canonical_struct.base_sha,
        &plan_artifact.plan.coverage_matrix_sha256,
        &receipt_v2.dry_run_checks_sha256,
        &canonical_struct.reviewed_protection_snapshot_sha256,
        &canonical_struct.contexts_to_remove,
    );
    let policy_revision = compute_reconcile_required_checks_policy_revision(
        &full_slug,
        &canonical_struct.default_branch,
    );

    let now_ms = current_unix_ms();
    let (session_id, writer_revision) = match resolve_or_ensure_onboarding_session(
        &pinned_state,
        &caller,
        req.session_id.as_deref(),
        &full_slug,
        Some(&base_sha),
        true,
        now_ms,
    ) {
        Ok(res) => res,
        Err(resp) => return resp,
    };

    let turn_id = req
        .turn_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let origin = if turn_id.is_some() {
        ProposalOrigin::AgentTurn
    } else {
        ProposalOrigin::DeterministicWizard
    };
    let summary = req.summary.unwrap_or_else(|| {
        format!(
            "Remove retired CI required status checks {:?} from '{full_slug}@{default_branch}' (preserving tsf/check)",
            canonical_struct.contexts_to_remove
        )
    });

    let params = CreateProposalAndApprovalParams {
        session_id: session_id.clone(),
        turn_id,
        origin,
        proposal_kind: ProposalKind::ConfigChange,
        operation: "onboarding.reconcile_required_checks".to_string(),
        target: format!("required-checks:{full_slug}@{}", canonical_struct.default_branch),
        base_sha: Some(canonical_struct.base_sha.clone()),
        diff_text: Some(canonical_diff),
        canonical_payload,
        validation_evidence_sha256: Some(validation_evidence_sha256.clone()),
        registry_revision: None,
        policy_revision: Some(policy_revision.clone()),
        summary,
        authorized_principal: caller.principal(),
        required_authority: RequiredAuthority::LocalUds,
        now_ms,
    };

    let created = {
        let guard = pinned_state.ledger.lock().expect("runs-ledger mutex");
        guard.create_proposal_with_approval_and_hostname(&params, Some("github.com"))
    };
    match created {
        Ok((proposal, approval)) => {
            let diff_sha256 = approval.diff_sha256.clone();
            json_no_store(
                StatusCode::OK,
                &OnboardingReconcileRequiredChecksResponseV2 {
                    session_id,
                    writer_revision,
                    proposal,
                    approval,
                    diff_sha256,
                    validation_evidence_sha256,
                    policy_revision,
                    repo: full_slug,
                    default_branch: canonical_struct.default_branch,
                    base_sha: canonical_struct.base_sha,
                    reviewed_protection_snapshot_sha256: canonical_struct
                        .reviewed_protection_snapshot_sha256,
                    contexts_to_remove: canonical_struct.contexts_to_remove,
                    remaining_required_checks,
                    pre_change_snapshot: pre_snapshot,
                },
            )
        }
        Err(SessionLedgerError::LocalUdsRequired) => json_no_store(
            StatusCode::FORBIDDEN,
            &ForbiddenErrorResponse {
                error: "operation requires Local Mac UDS authority".to_string(),
                code: ERROR_CODE_LOCAL_UDS_REQUIRED.to_string(),
            },
        ),
        Err(err) => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": format!("failed to create onboarding.reconcile_required_checks approval: {err}") }),
        ),
    }
}

// ---------------------------------------------------------------------------
// Local-Only Endpoint 2: `POST /local/v2/onboarding/open-ci-migration-pr`
// ---------------------------------------------------------------------------

pub async fn handle_onboarding_open_ci_migration_pr_v2(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<OnboardingOpenCiMigrationPrRequestV2>,
) -> Response {
    if let Err(err) =
        check_operation_authority(caller.authority, ConsoleOperation::RepoOnboardingPreEnrollment)
    {
        return json_no_store(
            StatusCode::FORBIDDEN,
            &ForbiddenErrorResponse {
                error: err.to_string(),
                code: err.error_code().to_string(),
            },
        );
    }

    if req.edits.is_empty() {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "edits must not be empty", "code": "empty_ci_workflow_edits" }),
        );
    }
    for edit in &req.edits {
        if let Err(err) = validate_ci_workflow_edit_path(edit.path()) {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({ "error": err.to_string(), "code": err.code() }),
            );
        }
    }

    let parsed_repo = match ProjectRepoEntry::parse_slug(&req.repo, RepoRole::Primary) {
        Ok(r) => r,
        Err(err) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({ "error": format!("invalid repo slug '{}': {err}", req.repo), "code": "invalid_repo_slug" }),
            );
        }
    };
    if !is_safe_git_branch_name(&req.default_branch) {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": format!("unsafe default_branch '{}'", req.default_branch), "code": "invalid_default_branch" }),
        );
    }
    let base_sha = req.base_sha.trim().to_ascii_lowercase();
    if !is_valid_40_hex_sha(&base_sha) {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": format!("base_sha must be a strict 40-hex SHA (got '{}')", req.base_sha), "code": "invalid_base_sha" }),
        );
    }

    let Some(state_dir) = state.state_dir.clone() else {
        return json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({ "error": "host state_dir not configured", "code": "missing_state_dir" }),
        );
    };
    let full_slug = parsed_repo.full_name();
    let pinned_state = state.with_github_com_pinned_clients();

    // 1. P1 #1: Acquire `HostConfigFlockGuard` -> revalidate `github.com` binding -> acquire
    //    `RegistryFlockGuard` strictly BEFORE `DryRunReceiptFlockGuard`!
    let (_host_lock, _registry_lock) = match acquire_host_and_registry_locks_for_github_com(
        Arc::clone(&pinned_state),
        state_dir.clone(),
    )
    .await
    {
        Ok(locks) => locks,
        Err(HostAndRegistryLockError::GithubBindingRejected) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({
                    "error": "host is not configured with standard github.com binding; refusing CI migration PR",
                    "code": "github_com_binding_required"
                }),
            );
        }
        Err(HostAndRegistryLockError::Internal(err)) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": err }),
            );
        }
    };

    // 2. Verify repository is enrolled as a Primary GitHub project.
    let fallback_projects = pinned_state.projects.load_projects().ok();
    let registered_project = match find_registered_primary_project_fail_closed(
        Some(&state_dir),
        fallback_projects.as_ref(),
        &full_slug,
    ) {
        Ok(Some(p)) => p,
        Ok(None) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({
                    "error": format!("repository '{full_slug}' must be enrolled as a primary GitHub project before opening a CI retirement PR"),
                    "code": "project_not_enrolled"
                }),
            );
        }
        Err(ProjectsRegistryLoadError::SymlinkConflict(msg)) => {
            return json_no_store(
                StatusCode::CONFLICT,
                &json!({ "error": msg, "code": "registry_conflict" }),
            );
        }
        Err(ProjectsRegistryLoadError::Unavailable(msg)) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": msg, "code": "projects_registry_unavailable" }),
            );
        }
    };

    // Round 7 P1-1: Fail closed if project is disabled/paused!
    if !registered_project.enabled {
        return json_no_store(
            StatusCode::CONFLICT,
            &json!({
                "error": format!(
                    "project '{}' is disabled or paused; re-enable it before retiring GitHub Actions CI",
                    registered_project.project_id
                ),
                "code": "project_disabled_or_paused"
            }),
        );
    }

    // 3. Round 3 P1-4: Require `[projects.ci].publish_base_checks = true` and load verified
    //    `CiMigrationPlan` + `OnboardingDryRunCheckReceiptV2` under `DryRunReceiptFlockGuard`.
    if !registered_project.ci.publish_base_checks {
        return json_no_store(
            StatusCode::CONFLICT,
            &json!({
                "error": format!(
                    "project '{}' has [projects.ci].publish_base_checks = false; enable base-branch tsf/check publication before retiring GitHub Actions CI",
                    registered_project.project_id
                ),
                "code": "publish_base_checks_disabled"
            }),
        );
    }

    // Round 11 P1-2: Acquire shared `DryRunReceiptFlockGuard` strictly AFTER
    // `HostConfigFlockGuard -> RegistryFlockGuard` and hold through validation + approval creation!
    let (_receipt_lock, plan_artifact, receipt_v2) = match acquire_shared_receipt_lock_and_read_v2(
        state_dir.clone(),
        parsed_repo.owner.clone(),
        parsed_repo.name.clone(),
        base_sha.clone(),
    )
    .await
    {
        Ok(Some(triple)) => triple,
        Ok(None) => {
            return json_no_store(
                StatusCode::CONFLICT,
                &json!({
                    "error": format!("no verified OnboardingDryRunCheckReceiptV2 and CiMigrationPlan found for '{full_slug}@{base_sha}'"),
                    "code": "missing_verified_dry_run_receipt_v2"
                }),
            );
        }
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": format!("failed reading verified dry-run receipt v2: {err}") }),
            );
        }
    };

    // 4a. P1 #5: Verify live default-branch HEAD == `base_sha`, committed `.tsf.toml` SHA-256
    //     matches `receipt_v2.tsf_toml_sha256`, and parse committed `RepoConfig`!
    let committed_repo_cfg = match verify_live_committed_head_matches_receipt(
        &pinned_state,
        &state_dir,
        &parsed_repo.owner,
        &parsed_repo.name,
        &req.default_branch,
        &base_sha,
        &receipt_v2,
    )
    .await
    {
        Ok(cfg) => cfg,
        Err(err) => {
            return json_no_store(
                err.status,
                &json!({ "error": err.message, "code": err.code }),
            );
        }
    };

    // Round 9/10/11 P1-1 & P1-4: Revalidate plan `repo_default_branch`, live host runner
    // platforms/revisions/capabilities, AND `resolve_execution_plan` capacity budgets!
    if let Err((code, msg)) = validate_plan_branch_and_live_host_platforms(
        &pinned_state,
        &state_dir,
        &_host_lock,
        &plan_artifact,
        &receipt_v2,
        &req.default_branch,
        &registered_project,
        &committed_repo_cfg,
    )
    .await
    {
        return json_no_store(
            StatusCode::CONFLICT,
            &json!({ "error": msg, "code": code }),
        );
    }

    // 4b. Verify post-receipt live PR (bound to `.tsf.toml` SHA-256 & required retiring Check
    //     groups) + BaseBranch (zero newer/tied unpublished or published failures!) `tsf/check`!
    let required_check_groups =
        tsf_adapters::ci_workflow_editor::collect_required_check_groups_for_edits(
            &plan_artifact.plan,
            &req.edits,
        );
    let brake_ok = {
        let guard = pinned_state.ledger.lock().expect("runs-ledger mutex");
        match has_verified_live_tsf_check_brake_parity(
            &guard,
            &registered_project.project_id,
            &full_slug,
            receipt_v2.verified_at_ms,
            &base_sha,
            &receipt_v2.tsf_toml_sha256,
            &required_check_groups,
        ) {
            Ok(ok) => ok,
            Err(err) => {
                return json_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({ "error": err, "code": "brake_parity_query_failed" }),
                );
            }
        }
    };
    if !brake_ok {
        return json_no_store(
            StatusCode::CONFLICT,
            &json!({
                "error": format!(
                    "project '{}' ('{full_slug}') has no verified post-receipt live PR + BaseBranch passing Published 'tsf/check' Brake publication for '{base_sha}'; verify live TSF Brakes before retiring GitHub Actions CI",
                    registered_project.project_id
                ),
                "code": "missing_live_tsf_check_brake_parity"
            }),
        );
    }

    // 5. P1 #3: Canonicalize payload through the shared canonicalizer used identically by MCP,
    //    then read pinned workflow blobs (+ `.tsf.toml`) at `base_sha` via `onboarding_inspector`.
    let raw_payload = OpenCiMigrationPrPayload {
        repo: full_slug.clone(),
        default_branch: req.default_branch.clone(),
        base_sha: base_sha.clone(),
        edits: req.edits,
        title: req.title,
        body: req.body,
    };
    let (canonical_struct, canonical_payload) = match canonicalize_open_ci_migration_pr_payload(
        &raw_payload,
        &plan_artifact.plan.coverage_matrix_sha256,
        &receipt_v2.dry_run_checks_sha256,
    ) {
        Ok(pair) => pair,
        Err(err) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({ "error": err, "code": "invalid_ci_migration_pr_payload" }),
            );
        }
    };

    let mut target_paths_set: BTreeSet<String> = canonical_struct
        .edits
        .iter()
        .map(|e| e.path().to_string())
        .collect();
    for inv in &plan_artifact.plan.inventory {
        target_paths_set.insert(inv.path.clone());
    }
    let target_paths: Vec<String> = target_paths_set.into_iter().collect();
    let mut inspect_paths = target_paths.clone();
    inspect_paths.push(".tsf.toml".to_string());

    let pinned_snap = match pinned_state
        .onboarding_inspector
        .read_pinned_files(
            Some(&state_dir),
            &parsed_repo.owner,
            &parsed_repo.name,
            &base_sha,
            &inspect_paths,
        )
        .await
    {
        Ok(snap) => snap,
        Err(err) => {
            return json_no_store(
                StatusCode::BAD_GATEWAY,
                &json!({
                    "error": format!("failed reading pinned workflow files at '{base_sha}': {err}"),
                    "code": "pinned_workflow_read_failed"
                }),
            );
        }
    };
    if pinned_snap.default_branch != canonical_struct.default_branch {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": format!(
                    "default_branch '{}' does not match verified repository default branch '{}'",
                    canonical_struct.default_branch, pinned_snap.default_branch
                ),
                "code": "default_branch_mismatch"
            }),
        );
    }
    if let Some(Some(tsf_raw)) = pinned_snap.files.get(".tsf.toml") {
        let pinned_tsf_sha = sha256_hex(tsf_raw.as_bytes());
        if !pinned_tsf_sha.eq_ignore_ascii_case(&receipt_v2.tsf_toml_sha256) {
            return json_no_store(
                StatusCode::CONFLICT,
                &json!({
                    "error": format!(
                        "pinned '.tsf.toml' SHA-256 ('{pinned_tsf_sha}') at '{base_sha}' does not match verified dry-run receipt SHA-256 ('{}')",
                        receipt_v2.tsf_toml_sha256
                    ),
                    "code": "committed_tsf_toml_mismatch"
                }),
            );
        }
    }

    let mut original_blobs = BTreeMap::new();
    for path in &target_paths {
        if let Some(Some(content)) = pinned_snap.files.get(path) {
            original_blobs.insert(path.clone(), content.as_bytes().to_vec());
        }
    }

    // 6. Dry-run source-preserving YAML transform + independent semantic narrowing proof!
    let edit_outcome = match apply_verified_ci_migration_edits(
        &plan_artifact.plan,
        &receipt_v2,
        &original_blobs,
        &canonical_struct.edits,
    ) {
        Ok(out) => out,
        Err(err) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({ "error": err.to_string(), "code": err.code() }),
            );
        }
    };

    // 7. Verify live default-branch required status checks contain ZERO retired job IDs or display names!
    let Some(reconciler) = pinned_state.ruleset_reconciler.clone() else {
        return json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({
                "error": "ruleset_reconciler not configured; refusing CI retirement without live required-checks verification",
                "code": "ruleset_reconciler_unavailable"
            }),
        );
    };
    let owner_rc = parsed_repo.owner.clone();
    let repo_rc = parsed_repo.name.clone();
    let branch_rc = req.default_branch.clone();
    let required_checks_snap = match tokio::task::spawn_blocking(move || {
        reconciler.inspect_required_status_checks(&owner_rc, &repo_rc, &branch_rc)
    })
    .await
    {
        Ok(Ok(snap)) => snap,
        Ok(Err(err)) => {
            return json_no_store(
                StatusCode::BAD_GATEWAY,
                &json!({
                    "error": format!("failed inspecting live default-branch required checks: {err}"),
                    "code": "required_checks_inspection_failed"
                }),
            );
        }
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": format!("required-checks inspection task failed: {err}") }),
            );
        }
    };

    let conflicting_checks =
        find_conflicting_required_checks(&required_checks_snap, &edit_outcome.retired_job_display_names);
    if !conflicting_checks.is_empty() {
        return json_no_store(
            StatusCode::CONFLICT,
            &json!({
                "error": format!(
                    "cannot retire CI jobs while default branch '{}' still requires status checks {:?}; run POST /local/v2/onboarding/reconcile-required-checks first",
                    req.default_branch, conflicting_checks
                ),
                "code": ERROR_CODE_RETIRED_JOB_STILL_REQUIRED,
                "conflicting_required_checks": conflicting_checks,
            }),
        );
    }

    // 8. Probe operator `workflow` scope preview (approval card creation still proceeds so
    //    approving without `workflow` scope deterministically produces the `0600` `.patch` fallback).
    let scope_status = pinned_state
        .onboarding_ci_migration_pr_opener
        .check_operator_workflow_scope()
        .await;
    let workflow_scope_verified = matches!(scope_status, OperatorWorkflowScopeStatus::Verified { .. });
    let preview_fallback_reason = match scope_status {
        OperatorWorkflowScopeStatus::Verified { .. } => None,
        OperatorWorkflowScopeStatus::Missing { .. } => {
            Some(FALLBACK_REASON_MISSING_WORKFLOW_SCOPE.to_string())
        }
    };

    // 9. Create 15-minute single-use Approval card (`execution_github_hostname = Some("github.com")`).
    let validation_evidence_sha256 = compute_ci_migration_pr_validation_evidence(
        &full_slug,
        &req.default_branch,
        &base_sha,
        &plan_artifact.plan.coverage_matrix_sha256,
        &receipt_v2.dry_run_checks_sha256,
        &edit_outcome.combined_diff_sha256,
    );
    let policy_revision = compute_ci_migration_pr_policy_revision(&full_slug, &req.default_branch);

    let now_ms = current_unix_ms();
    let (session_id, writer_revision) = match resolve_or_ensure_onboarding_session(
        &pinned_state,
        &caller,
        req.session_id.as_deref(),
        &full_slug,
        Some(&base_sha),
        true,
        now_ms,
    ) {
        Ok(res) => res,
        Err(resp) => return resp,
    };

    let retired_jobs_flat: Vec<String> = edit_outcome
        .retired_jobs_by_workflow
        .iter()
        .flat_map(|(wf, jobs)| jobs.iter().map(move |j| format!("{wf}:{j}")))
        .collect();
    let remaining_required_checks = required_checks_snap.all_context_names();

    let turn_id = req
        .turn_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let origin = if turn_id.is_some() {
        ProposalOrigin::AgentTurn
    } else {
        ProposalOrigin::DeterministicWizard
    };

    let params = CreateProposalAndApprovalParams {
        session_id: session_id.clone(),
        turn_id,
        origin,
        proposal_kind: ProposalKind::ConfigChange,
        operation: "onboarding.open_ci_migration_pr".to_string(),
        target: format!("ci-migration:{full_slug}@{}", canonical_struct.default_branch),
        base_sha: Some(base_sha.clone()),
        diff_text: Some(edit_outcome.combined_unified_diff.clone()),
        canonical_payload,
        validation_evidence_sha256: Some(validation_evidence_sha256.clone()),
        registry_revision: None,
        policy_revision: Some(policy_revision.clone()),
        summary: format!(
            "Open operator-attributed CI retirement PR for '{full_slug}' off {base_sha} (retiring {:?})",
            retired_jobs_flat
        ),
        authorized_principal: caller.principal(),
        required_authority: RequiredAuthority::LocalUds,
        now_ms,
    };

    let created = {
        let guard = pinned_state.ledger.lock().expect("runs-ledger mutex");
        guard.create_proposal_with_approval_and_hostname(&params, Some("github.com"))
    };
    match created {
        Ok((proposal, approval)) => {
            let diff_sha256 = approval.diff_sha256.clone();
            json_no_store(
                StatusCode::OK,
                &OnboardingCiMigrationPrResponseV2 {
                    session_id,
                    writer_revision,
                    proposal,
                    approval,
                    diff_sha256,
                    validation_evidence_sha256,
                    policy_revision,
                    repo: full_slug,
                    default_branch: req.default_branch,
                    base_sha,
                    workflow_scope_verified,
                    retired_jobs: retired_jobs_flat,
                    remaining_required_checks,
                    fallback_patch_path: None,
                    fallback_patch_sha256: None,
                    fallback_reason: preview_fallback_reason,
                    outcome: None,
                },
            )
        }
        Err(SessionLedgerError::LocalUdsRequired) => json_no_store(
            StatusCode::FORBIDDEN,
            &ForbiddenErrorResponse {
                error: "operation requires Local Mac UDS authority".to_string(),
                code: ERROR_CODE_LOCAL_UDS_REQUIRED.to_string(),
            },
        ),
        Err(err) => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": format!("failed to create onboarding.open_ci_migration_pr approval: {err}") }),
        ),
    }
}

// ---------------------------------------------------------------------------
// Approval Execution: `onboarding.reconcile_required_checks`
// ---------------------------------------------------------------------------

pub async fn execute_reconcile_required_checks(
    ctx: ApprovalExecutionContext<'_>,
) -> ApprovalExecutionOutcome {
    let Some(state_dir) = ctx.state.state_dir.clone() else {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: host state_dir not configured for onboarding.reconcile_required_checks",
                ctx.operation_id
            ),
        };
    };

    let Some(expected_base_sha) = ctx
        .manifest
        .base_sha
        .as_deref()
        .map(str::trim)
        .filter(|s| is_valid_40_hex_sha(s))
        .map(str::to_ascii_lowercase)
    else {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: onboarding.reconcile_required_checks requires a valid 40-hex manifest.base_sha",
                ctx.operation_id
            ),
        };
    };

    let payload: ReconcileRequiredChecksPayload = match serde_json::from_str(ctx.canonical_payload) {
        Ok(p) => p,
        Err(err) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!(
                    "op={}: invalid onboarding.reconcile_required_checks payload: {err}",
                    ctx.operation_id
                ),
            };
        }
    };
    let parsed_repo = match ProjectRepoEntry::parse_slug(&payload.repo, RepoRole::Primary) {
        Ok(r) => r,
        Err(err) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!("op={}: invalid repo slug: {err}", ctx.operation_id),
            };
        }
    };
    if !is_safe_git_branch_name(&payload.default_branch) {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: unsafe default_branch '{}'",
                ctx.operation_id, payload.default_branch
            ),
        };
    }
    if !payload
        .base_sha
        .trim()
        .eq_ignore_ascii_case(&expected_base_sha)
    {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: payload base_sha '{}' does not match manifest.base_sha '{expected_base_sha}'",
                ctx.operation_id, payload.base_sha
            ),
        };
    }
    if payload.edits.is_empty() {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: onboarding.reconcile_required_checks requires planned CiWorkflowEdit entries",
                ctx.operation_id
            ),
        };
    }
    for edit in &payload.edits {
        if let Err(err) = validate_ci_workflow_edit_path(edit.path()) {
            return ApprovalExecutionOutcome::Failed {
                reason: format!("op={}: {err}", ctx.operation_id),
            };
        }
    }
    let clean_contexts: Vec<String> = {
        let mut set = BTreeSet::new();
        for c in &payload.contexts_to_remove {
            let t = c.trim();
            if !t.is_empty() {
                set.insert(t.to_string());
            }
        }
        set.into_iter().collect()
    };
    if clean_contexts.is_empty()
        || clean_contexts
            .iter()
            .any(|c| is_forbidden_tsf_check_context(c))
    {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: invalid contexts_to_remove (empty or contains forbidden TSF-owned 'tsf/*' context)",
                ctx.operation_id
            ),
        };
    }

    let reviewed_snapshot_sha = payload
        .reviewed_protection_snapshot_sha256
        .trim()
        .to_ascii_lowercase();
    if reviewed_snapshot_sha.len() != 64
        || !reviewed_snapshot_sha
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: onboarding.reconcile_required_checks requires a valid 64-hex reviewed_protection_snapshot_sha256",
                ctx.operation_id
            ),
        };
    }

    let full_slug = parsed_repo.full_name();
    let expected_target = format!("required-checks:{full_slug}@{}", payload.default_branch);
    if ctx.manifest.target.trim() != expected_target {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: manifest target '{}' does not match expected '{expected_target}'",
                ctx.operation_id, ctx.manifest.target
            ),
        };
    }
    let live_policy =
        compute_reconcile_required_checks_policy_revision(&full_slug, &payload.default_branch);
    if ctx.manifest.policy_revision.as_deref() != Some(live_policy.as_str()) {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: policy_revision mismatch for onboarding.reconcile_required_checks",
                ctx.operation_id
            ),
        };
    }
    let expected_diff_text = render_reconcile_required_checks_diff(
        &full_slug,
        &payload.default_branch,
        &expected_base_sha,
        &reviewed_snapshot_sha,
        &clean_contexts,
    );
    let recomputed_diff_sha = sha256_hex(expected_diff_text.as_bytes());
    if ctx.manifest.diff_sha256.trim() != recomputed_diff_sha {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: recomputed reconcile diff_sha256 '{recomputed_diff_sha}' does not match manifest.diff_sha256 '{}'",
                ctx.operation_id, ctx.manifest.diff_sha256
            ),
        };
    }

    // P1 #1: Hold `HostConfigFlockGuard` -> `RegistryFlockGuard` (strictly BEFORE
    // `DryRunReceiptFlockGuard`) across binding revalidation + registry check + live mutation!
    let pinned_state = ctx.state.with_github_com_pinned_clients();
    let (_host_lock, _registry_lock) = match acquire_host_and_registry_locks_for_github_com(
        Arc::clone(&pinned_state),
        state_dir.clone(),
    )
    .await
    {
        Ok(locks) => locks,
        Err(HostAndRegistryLockError::GithubBindingRejected) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!(
                    "op={}: effective github.com host binding check under HostConfigFlockGuard failed",
                    ctx.operation_id
                ),
            };
        }
        Err(HostAndRegistryLockError::Internal(err)) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!("op={}: {err}", ctx.operation_id),
            };
        }
    };

    let fallback_projects = pinned_state.projects.load_projects().ok();
    let registered_project = match find_registered_primary_project_fail_closed(
        Some(&state_dir),
        fallback_projects.as_ref(),
        &full_slug,
    ) {
        Ok(Some(p)) => p,
        Ok(None) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!(
                    "op={}: repository '{full_slug}' is not enrolled as a primary GitHub project",
                    ctx.operation_id
                ),
            };
        }
        Err(ProjectsRegistryLoadError::SymlinkConflict(msg)) => {
            return ApprovalExecutionOutcome::FailedConflict {
                code: "registry_conflict".into(),
                reason: format!("op={}: {msg}", ctx.operation_id),
            };
        }
        Err(ProjectsRegistryLoadError::Unavailable(msg)) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!("op={}: {msg}", ctx.operation_id),
            };
        }
    };

    // Round 7 P1-1: Fail closed under `RegistryFlockGuard` if project was disabled/paused!
    if !registered_project.enabled {
        return ApprovalExecutionOutcome::FailedConflict {
            code: "project_disabled_or_paused".to_string(),
            reason: format!(
                "op={}: project_disabled_or_paused: project '{}' is disabled or paused",
                ctx.operation_id, registered_project.project_id
            ),
        };
    }

    // Round 3 P1-4: Require `[projects.ci].publish_base_checks = true` before mutating!
    if !registered_project.ci.publish_base_checks {
        return ApprovalExecutionOutcome::FailedConflict {
            code: "publish_base_checks_disabled".to_string(),
            reason: format!(
                "op={}: publish_base_checks_disabled: project '{}' has publish_base_checks = false",
                ctx.operation_id, registered_project.project_id
            ),
        };
    }

    // P1 #2 & P1 #5 + Round 11 P1-2: Acquire shared `DryRunReceiptFlockGuard` strictly AFTER
    // `HostConfigFlockGuard -> RegistryFlockGuard` and HOLD IT across receipt validation, live
    // runner/capacity inspection, AND external GitHub required-check mutation!
    let (_receipt_lock, plan_artifact, receipt_v2) = match acquire_shared_receipt_lock_and_read_v2(
        state_dir.clone(),
        parsed_repo.owner.clone(),
        parsed_repo.name.clone(),
        expected_base_sha.clone(),
    )
    .await
    {
        Ok(Some(triple)) => triple,
        Ok(None) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!(
                    "op={}: no verified OnboardingDryRunCheckReceiptV2 found for '{full_slug}@{expected_base_sha}'",
                    ctx.operation_id
                ),
            };
        }
        Err(err) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!(
                    "op={}: failed reading verified receipt v2: {err}",
                    ctx.operation_id
                ),
            };
        }
    };

    let committed_repo_cfg = match verify_live_committed_head_matches_receipt(
        &pinned_state,
        &state_dir,
        &parsed_repo.owner,
        &parsed_repo.name,
        &payload.default_branch,
        &expected_base_sha,
        &receipt_v2,
    )
    .await
    {
        Ok(cfg) => cfg,
        Err(err) => {
            return ApprovalExecutionOutcome::FailedConflict {
                code: err.code.to_string(),
                reason: format!("op={}: {}: {}", ctx.operation_id, err.code, err.message),
            };
        }
    };

    // Round 9/10/11 P1-1 & P1-4: Revalidate plan `repo_default_branch`, live host runner
    // platforms/revisions/capabilities, AND `resolve_execution_plan` capacity budgets!
    if let Err((code, msg)) = validate_plan_branch_and_live_host_platforms(
        &pinned_state,
        &state_dir,
        &_host_lock,
        &plan_artifact,
        &receipt_v2,
        &payload.default_branch,
        &registered_project,
        &committed_repo_cfg,
    )
    .await
    {
        return ApprovalExecutionOutcome::FailedConflict {
            code: code.to_string(),
            reason: format!("op={}: {code}: {msg}", ctx.operation_id),
        };
    }

    let required_check_groups =
        tsf_adapters::ci_workflow_editor::collect_required_check_groups_for_edits(
            &plan_artifact.plan,
            &payload.edits,
        );
    let brake_ok = {
        let guard = pinned_state.ledger.lock().expect("runs-ledger mutex");
        match has_verified_live_tsf_check_brake_parity(
            &guard,
            &registered_project.project_id,
            &full_slug,
            receipt_v2.verified_at_ms,
            &expected_base_sha,
            &receipt_v2.tsf_toml_sha256,
            &required_check_groups,
        ) {
            Ok(ok) => ok,
            Err(err) => {
                return ApprovalExecutionOutcome::Failed {
                    reason: format!("op={}: {err}", ctx.operation_id),
                };
            }
        }
    };
    if !brake_ok {
        return ApprovalExecutionOutcome::FailedConflict {
            code: "missing_live_tsf_check_brake_parity".to_string(),
            reason: format!(
                "op={}: missing_live_tsf_check_brake_parity: project '{}' lacks post-receipt live PR + BaseBranch passing Published 'tsf/check' Brake parity for '{expected_base_sha}'",
                ctx.operation_id, registered_project.project_id
            ),
        };
    }

    let live_ev = compute_reconcile_required_checks_validation_evidence(
        &full_slug,
        &payload.default_branch,
        &expected_base_sha,
        &plan_artifact.plan.coverage_matrix_sha256,
        &receipt_v2.dry_run_checks_sha256,
        &reviewed_snapshot_sha,
        &clean_contexts,
    );
    if ctx.manifest.validation_evidence_sha256.as_deref() != Some(live_ev.as_str()) {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: validation_evidence_sha256 mismatch for onboarding.reconcile_required_checks",
                ctx.operation_id
            ),
        };
    }

    let mut target_paths_set: BTreeSet<String> = payload
        .edits
        .iter()
        .map(|e| e.path().to_string())
        .collect();
    for inv in &plan_artifact.plan.inventory {
        target_paths_set.insert(inv.path.clone());
    }
    let target_paths: Vec<String> = target_paths_set.into_iter().collect();
    let mut inspect_paths = target_paths.clone();
    inspect_paths.push(".tsf.toml".to_string());
    let pinned_snap = match pinned_state
        .onboarding_inspector
        .read_pinned_files(
            Some(&state_dir),
            &parsed_repo.owner,
            &parsed_repo.name,
            &expected_base_sha,
            &inspect_paths,
        )
        .await
    {
        Ok(snap) => snap,
        Err(err) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!(
                    "op={}: failed reading pinned workflow blobs at '{expected_base_sha}': {err}",
                    ctx.operation_id
                ),
            };
        }
    };
    if pinned_snap.default_branch != payload.default_branch {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: payload default_branch '{}' does not match verified repository default branch '{}'",
                ctx.operation_id, payload.default_branch, pinned_snap.default_branch
            ),
        };
    }
    if let Some(Some(tsf_raw)) = pinned_snap.files.get(".tsf.toml") {
        let pinned_tsf_sha = sha256_hex(tsf_raw.as_bytes());
        if !pinned_tsf_sha.eq_ignore_ascii_case(&receipt_v2.tsf_toml_sha256) {
            return ApprovalExecutionOutcome::Failed {
                reason: format!(
                    "op={}: committed_tsf_toml_mismatch: pinned '.tsf.toml' SHA-256 ('{pinned_tsf_sha}') does not match receipt ('{}')",
                    ctx.operation_id, receipt_v2.tsf_toml_sha256
                ),
            };
        }
    }
    let mut original_blobs = BTreeMap::new();
    for path in &target_paths {
        if let Some(Some(content)) = pinned_snap.files.get(path) {
            original_blobs.insert(path.clone(), content.as_bytes().to_vec());
        }
    }
    let edit_outcome = match apply_verified_ci_migration_edits(
        &plan_artifact.plan,
        &receipt_v2,
        &original_blobs,
        &payload.edits,
    ) {
        Ok(out) => out,
        Err(err) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!("op={}: {}: {err}", ctx.operation_id, err.code()),
            };
        }
    };
    for check_ctx in &clean_contexts {
        if let Err((code, msg)) = verify_unambiguous_retiring_ci_check_context(
            check_ctx,
            &edit_outcome.retired_job_display_names,
            &edit_outcome.surviving_job_display_names,
            &edit_outcome.unresolved_dynamic_surviving_jobs,
            &edit_outcome.surviving_reusable_workflow_prefixes,
        ) {
            return ApprovalExecutionOutcome::Failed {
                reason: format!("op={}: {code}: {msg}", ctx.operation_id),
            };
        }
    }

    let Some(reconciler) = pinned_state.ruleset_reconciler.clone() else {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: ruleset_reconciler not configured",
                ctx.operation_id
            ),
        };
    };

    // Inspect pre-change snapshot and persist it atomically (0600) BEFORE mutating GitHub.
    let reconciler_pre = Arc::clone(&reconciler);
    let owner_p = parsed_repo.owner.clone();
    let repo_p = parsed_repo.name.clone();
    let branch_p = payload.default_branch.clone();
    let pre_snap = match tokio::task::spawn_blocking(move || {
        reconciler_pre.inspect_required_status_checks(&owner_p, &repo_p, &branch_p)
    })
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!(
                    "op={}: failed inspecting required status checks before mutation: {err}",
                    ctx.operation_id
                ),
            };
        }
        Err(err) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!("op={}: inspection task failed: {err}", ctx.operation_id),
            };
        }
    };

    // P1 #2: Compare the fresh live pre-mutation snapshot digest against the EXACT
    // `reviewed_protection_snapshot_sha256` committed into the immutable Approval card!
    // Fails closed with 409 `required_checks_snapshot_drift` if ANY ruleset or check changed
    // between Approval card review and Approval execution!
    let live_pre_sha = match compute_required_checks_snapshot_sha256(&pre_snap) {
        Ok(s) => s,
        Err(err) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!(
                    "op={}: failed hashing live pre-mutation protection snapshot: {err}",
                    ctx.operation_id
                ),
            };
        }
    };
    if !live_pre_sha.eq_ignore_ascii_case(&reviewed_snapshot_sha) {
        return ApprovalExecutionOutcome::FailedConflict {
            code: "required_checks_snapshot_drift".to_string(),
            reason: format!(
                "op={}: required_checks_snapshot_drift: live default-branch protection snapshot ('{live_pre_sha}') differs from approved reviewed snapshot ('{reviewed_snapshot_sha}'); re-preview and re-approve before mutating",
                ctx.operation_id
            ),
        };
    }

    let (snapshot_path, snapshot_sha256) =
        match write_required_checks_snapshot_atomic(&state_dir, ctx.operation_id, &pre_snap) {
            Ok(pair) => pair,
            Err(err) => {
                return ApprovalExecutionOutcome::Failed {
                    reason: format!(
                        "op={}: failed persisting recoverable pre-change required-checks snapshot: {err}",
                        ctx.operation_id
                    ),
                };
            }
        };

    // P1 #8 + Round 12 P1-3: Bind live required status check removal to the persisted pre-change
    // snapshot AND authoritative `(default_branch, base_sha)` (revalidated right before EACH
    // mutation and during post-write verification!).
    let owner_m = parsed_repo.owner.clone();
    let repo_m = parsed_repo.name.clone();
    let branch_m = payload.default_branch.clone();
    let head_sha_m = payload.base_sha.clone();
    let contexts_m = clean_contexts.clone();
    let pre_snap_for_write = pre_snap.clone();
    let remove_res = tokio::task::spawn_blocking(move || {
        reconciler.remove_required_status_checks(
            &owner_m,
            &repo_m,
            &branch_m,
            &head_sha_m,
            &contexts_m,
            Some(&pre_snap_for_write),
        )
    })
    .await;

    let outcome = match remove_res {
        Ok(Ok(res)) => res,
        Ok(Err(err)) if err.contains("required_checks_partial_apply_uncertain") => {
            return ApprovalExecutionOutcome::Uncertain {
                reason: format!(
                    "op={}: {err} (pre-change snapshot at '{}')",
                    ctx.operation_id,
                    snapshot_path.display()
                ),
            };
        }
        Ok(Err(err)) if err.contains("required_checks_branch_or_head_drifted") => {
            return ApprovalExecutionOutcome::FailedConflict {
                code: "required_checks_branch_or_head_drifted".to_string(),
                reason: format!(
                    "op={}: {err} (pre-change snapshot at '{}')",
                    ctx.operation_id,
                    snapshot_path.display()
                ),
            };
        }
        Ok(Err(err)) if err.contains("required_checks_snapshot_drift") => {
            return ApprovalExecutionOutcome::FailedConflict {
                code: "required_checks_snapshot_drift".to_string(),
                reason: format!(
                    "op={}: {err} (pre-change snapshot at '{}')",
                    ctx.operation_id,
                    snapshot_path.display()
                ),
            };
        }
        Ok(Err(err)) if err.contains("shared_scope_ruleset_requires_manual_reconciliation") => {
            return ApprovalExecutionOutcome::FailedConflict {
                code: "shared_scope_ruleset_requires_manual_reconciliation".to_string(),
                reason: format!(
                    "op={}: {err} (pre-change snapshot at '{}')",
                    ctx.operation_id,
                    snapshot_path.display()
                ),
            };
        }
        Ok(Err(err)) => {
            return ApprovalExecutionOutcome::Uncertain {
                reason: format!(
                    "op={}: GitHub required-checks mutation returned an error (recoverable snapshot at '{}'): {err}",
                    ctx.operation_id,
                    snapshot_path.display()
                ),
            };
        }
        Err(err) => {
            return ApprovalExecutionOutcome::Uncertain {
                reason: format!(
                    "op={}: required-checks mutation task failed (recoverable snapshot at '{}'): {err}",
                    ctx.operation_id,
                    snapshot_path.display()
                ),
            };
        }
    };

    let now_ms = current_unix_ms();
    let rec_outcome = RequiredChecksReconciliationOutcome {
        operation_id: ctx.operation_id.to_string(),
        repo: full_slug.clone(),
        default_branch: payload.default_branch.clone(),
        removed_contexts: outcome.removed_contexts.clone(),
        remaining_required_checks: outcome.remaining_required_checks.clone(),
        snapshot_path: snapshot_path.display().to_string(),
        snapshot_sha256,
        applied: outcome.applied,
    };
    let rc_ev = RequiredChecksApprovalEvidence {
        operation_id: ctx.operation_id.to_string(),
        approval_id: ctx.manifest.approval_id.clone(),
        operation: ctx.manifest.operation.clone(),
        target: ctx.manifest.target.clone(),
        payload_sha256: ctx.manifest.payload_sha256.clone(),
        diff_sha256: ctx.manifest.diff_sha256.clone(),
        reconciliation: rec_outcome.clone(),
        recorded_at_ms: now_ms,
    };
    if let Err(err) = write_required_checks_evidence_atomic(&state_dir, &rc_ev) {
        return ApprovalExecutionOutcome::Uncertain {
            reason: format!(
                "op={}: removed required checks {:?} on '{full_slug}@{}' but failed writing durable evidence: {err}",
                ctx.operation_id, outcome.removed_contexts, payload.default_branch
            ),
        };
    }
    let base_ev = ApprovalExecutionEvidence {
        operation_id: ctx.operation_id.to_string(),
        approval_id: ctx.manifest.approval_id.clone(),
        operation: ctx.manifest.operation.clone(),
        target: ctx.manifest.target.clone(),
        payload_sha256: ctx.manifest.payload_sha256.clone(),
        diff_sha256: ctx.manifest.diff_sha256.clone(),
        project_id: registered_project.project_id,
        previous_registry_revision: String::new(),
        resulting_registry_revision: format!(
            "required-checks:removed={}",
            outcome.removed_contexts.len()
        ),
        reconciled_repos: vec![full_slug.clone()],
        recorded_at_ms: now_ms,
    };
    if let Err(err) = write_approval_evidence_atomic(&state_dir, &base_ev) {
        return ApprovalExecutionOutcome::Uncertain {
            reason: format!(
                "op={}: removed required checks {:?} on '{full_slug}@{}' but failed writing base approval evidence: {err}",
                ctx.operation_id, outcome.removed_contexts, payload.default_branch
            ),
        };
    }

    ApprovalExecutionOutcome::Executed {
        summary: format!(
            "op={}: reconciled required status checks on '{full_slug}@{}' (removed={:?}, remaining={:?}, snapshot={})",
            ctx.operation_id,
            payload.default_branch,
            rec_outcome.removed_contexts,
            rec_outcome.remaining_required_checks,
            rec_outcome.snapshot_path
        ),
    }
}

// ---------------------------------------------------------------------------
// Approval Execution: `onboarding.open_ci_migration_pr`
// ---------------------------------------------------------------------------

pub async fn execute_open_ci_migration_pr(
    ctx: ApprovalExecutionContext<'_>,
) -> ApprovalExecutionOutcome {
    let Some(state_dir) = ctx.state.state_dir.clone() else {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: host state_dir not configured for onboarding.open_ci_migration_pr",
                ctx.operation_id
            ),
        };
    };

    let Some(expected_base_sha) = ctx
        .manifest
        .base_sha
        .as_deref()
        .map(str::trim)
        .filter(|s| is_valid_40_hex_sha(s))
        .map(str::to_ascii_lowercase)
    else {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: onboarding.open_ci_migration_pr requires a valid 40-hex manifest.base_sha",
                ctx.operation_id
            ),
        };
    };
    let expected_diff_sha256 = ctx.manifest.diff_sha256.trim().to_string();
    if expected_diff_sha256.is_empty() {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: onboarding.open_ci_migration_pr requires non-empty manifest.diff_sha256",
                ctx.operation_id
            ),
        };
    }
    let Some(expected_validation_sha) = ctx
        .manifest
        .validation_evidence_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
    else {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: onboarding.open_ci_migration_pr requires non-empty manifest.validation_evidence_sha256",
                ctx.operation_id
            ),
        };
    };
    let Some(expected_policy_revision) = ctx
        .manifest
        .policy_revision
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
    else {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: onboarding.open_ci_migration_pr requires non-empty manifest.policy_revision",
                ctx.operation_id
            ),
        };
    };

    let payload: OpenCiMigrationPrPayload = match serde_json::from_str(ctx.canonical_payload) {
        Ok(p) => p,
        Err(err) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!(
                    "op={}: invalid onboarding.open_ci_migration_pr payload: {err}",
                    ctx.operation_id
                ),
            };
        }
    };
    if payload.edits.is_empty() {
        return ApprovalExecutionOutcome::Failed {
            reason: format!("op={}: empty CI workflow edits", ctx.operation_id),
        };
    }
    for edit in &payload.edits {
        if let Err(err) = validate_ci_workflow_edit_path(edit.path()) {
            return ApprovalExecutionOutcome::Failed {
                reason: format!("op={}: {err}", ctx.operation_id),
            };
        }
    }
    let parsed_repo = match ProjectRepoEntry::parse_slug(&payload.repo, RepoRole::Primary) {
        Ok(r) => r,
        Err(err) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!("op={}: invalid repo slug: {err}", ctx.operation_id),
            };
        }
    };
    if !is_safe_git_branch_name(&payload.default_branch) {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: unsafe default_branch '{}'",
                ctx.operation_id, payload.default_branch
            ),
        };
    }
    if !payload.base_sha.trim().eq_ignore_ascii_case(&expected_base_sha) {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: payload base_sha '{}' does not match manifest.base_sha '{expected_base_sha}'",
                ctx.operation_id, payload.base_sha
            ),
        };
    }
    let full_slug = parsed_repo.full_name();
    let expected_target = format!("ci-migration:{full_slug}@{}", payload.default_branch);
    if ctx.manifest.target.trim() != expected_target {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: manifest target '{}' does not match expected '{expected_target}'",
                ctx.operation_id, ctx.manifest.target
            ),
        };
    }
    let live_policy = compute_ci_migration_pr_policy_revision(&full_slug, &payload.default_branch);
    if live_policy != expected_policy_revision {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: policy_revision mismatch: expected '{expected_policy_revision}', live '{live_policy}'",
                ctx.operation_id
            ),
        };
    }

    // 1. P1 #1: Hold `HostConfigFlockGuard` -> `RegistryFlockGuard` (strictly BEFORE
    //    `DryRunReceiptFlockGuard`) across binding revalidation + registry verification + execution!
    let pinned_state = ctx.state.with_github_com_pinned_clients();
    let (_host_lock, _registry_lock) = match acquire_host_and_registry_locks_for_github_com(
        Arc::clone(&pinned_state),
        state_dir.clone(),
    )
    .await
    {
        Ok(locks) => locks,
        Err(HostAndRegistryLockError::GithubBindingRejected) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!(
                    "op={}: effective github.com host binding check under HostConfigFlockGuard failed before CI migration PR execution",
                    ctx.operation_id
                ),
            };
        }
        Err(HostAndRegistryLockError::Internal(err)) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!("op={}: {err}", ctx.operation_id),
            };
        }
    };

    // 2. Re-verify enrolled primary GitHub project + live `tsf/check` Brake parity.
    let fallback_projects = pinned_state.projects.load_projects().ok();
    let registered_project = match find_registered_primary_project_fail_closed(
        Some(&state_dir),
        fallback_projects.as_ref(),
        &full_slug,
    ) {
        Ok(Some(p)) => p,
        Ok(None) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!(
                    "op={}: repository '{full_slug}' is not enrolled as a primary GitHub project",
                    ctx.operation_id
                ),
            };
        }
        Err(ProjectsRegistryLoadError::SymlinkConflict(msg)) => {
            return ApprovalExecutionOutcome::FailedConflict {
                code: "registry_conflict".into(),
                reason: format!("op={}: {msg}", ctx.operation_id),
            };
        }
        Err(ProjectsRegistryLoadError::Unavailable(msg)) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!("op={}: {msg}", ctx.operation_id),
            };
        }
    };

    // Round 7 P1-1: Fail closed under `RegistryFlockGuard` if project was disabled/paused!
    if !registered_project.enabled {
        return ApprovalExecutionOutcome::FailedConflict {
            code: "project_disabled_or_paused".to_string(),
            reason: format!(
                "op={}: project_disabled_or_paused: project '{}' is disabled or paused",
                ctx.operation_id, registered_project.project_id
            ),
        };
    }

    // Round 3 P1-4: Require `[projects.ci].publish_base_checks = true` before executing!
    if !registered_project.ci.publish_base_checks {
        return ApprovalExecutionOutcome::FailedConflict {
            code: "publish_base_checks_disabled".to_string(),
            reason: format!(
                "op={}: publish_base_checks_disabled: project '{}' has publish_base_checks = false",
                ctx.operation_id, registered_project.project_id
            ),
        };
    }

    // 3. Round 11 P1-2: Acquire shared `DryRunReceiptFlockGuard` strictly AFTER
    //    `HostConfigFlockGuard -> RegistryFlockGuard` and HOLD IT across receipt validation,
    //    live runner/capacity inspection, AND external GitHub PR creation / patch fallback!
    let (_receipt_lock, plan_artifact, receipt_v2) = match acquire_shared_receipt_lock_and_read_v2(
        state_dir.clone(),
        parsed_repo.owner.clone(),
        parsed_repo.name.clone(),
        expected_base_sha.clone(),
    )
    .await
    {
        Ok(Some(triple)) => triple,
        Ok(None) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!(
                    "op={}: no verified OnboardingDryRunCheckReceiptV2 found for '{full_slug}@{expected_base_sha}'",
                    ctx.operation_id
                ),
            };
        }
        Err(err) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!("op={}: failed reading verified receipt v2: {err}", ctx.operation_id),
            };
        }
    };

    // 3a. P1 #5: Re-verify live default-branch HEAD == `expected_base_sha`, committed `.tsf.toml`
    //     SHA-256 matches `receipt_v2.tsf_toml_sha256`, and parse committed `RepoConfig`!
    let committed_repo_cfg = match verify_live_committed_head_matches_receipt(
        &pinned_state,
        &state_dir,
        &parsed_repo.owner,
        &parsed_repo.name,
        &payload.default_branch,
        &expected_base_sha,
        &receipt_v2,
    )
    .await
    {
        Ok(cfg) => cfg,
        Err(err) => {
            return ApprovalExecutionOutcome::FailedConflict {
                code: err.code.to_string(),
                reason: format!("op={}: {}: {}", ctx.operation_id, err.code, err.message),
            };
        }
    };

    // Round 9/10/11 P1-1 & P1-4: Revalidate plan `repo_default_branch`, live host runner
    // platforms/revisions/capabilities, AND `resolve_execution_plan` capacity budgets!
    if let Err((code, msg)) = validate_plan_branch_and_live_host_platforms(
        &pinned_state,
        &state_dir,
        &_host_lock,
        &plan_artifact,
        &receipt_v2,
        &payload.default_branch,
        &registered_project,
        &committed_repo_cfg,
    )
    .await
    {
        return ApprovalExecutionOutcome::FailedConflict {
            code: code.to_string(),
            reason: format!("op={}: {code}: {msg}", ctx.operation_id),
        };
    }

    let required_check_groups =
        tsf_adapters::ci_workflow_editor::collect_required_check_groups_for_edits(
            &plan_artifact.plan,
            &payload.edits,
        );
    let brake_ok = {
        let guard = pinned_state.ledger.lock().expect("runs-ledger mutex");
        match has_verified_live_tsf_check_brake_parity(
            &guard,
            &registered_project.project_id,
            &full_slug,
            receipt_v2.verified_at_ms,
            &expected_base_sha,
            &receipt_v2.tsf_toml_sha256,
            &required_check_groups,
        ) {
            Ok(ok) => ok,
            Err(err) => {
                return ApprovalExecutionOutcome::Failed {
                    reason: format!("op={}: {err}", ctx.operation_id),
                };
            }
        }
    };
    if !brake_ok {
        return ApprovalExecutionOutcome::FailedConflict {
            code: "missing_live_tsf_check_brake_parity".to_string(),
            reason: format!(
                "op={}: missing_live_tsf_check_brake_parity: project '{}' has no verified post-receipt live PR + BaseBranch passing Published 'tsf/check' Brake publication for '{expected_base_sha}'",
                ctx.operation_id, registered_project.project_id
            ),
        };
    }

    // 4. Re-read pinned `base_sha` workflow blobs (+ `.tsf.toml`) and re-run source-preserving
    //    YAML transform + independent semantic narrowing proof!
    let mut target_paths_set: BTreeSet<String> = payload
        .edits
        .iter()
        .map(|e| e.path().to_string())
        .collect();
    for inv in &plan_artifact.plan.inventory {
        target_paths_set.insert(inv.path.clone());
    }
    let target_paths: Vec<String> = target_paths_set.into_iter().collect();
    let mut inspect_paths = target_paths.clone();
    inspect_paths.push(".tsf.toml".to_string());
    let pinned_snap = match pinned_state
        .onboarding_inspector
        .read_pinned_files(
            Some(&state_dir),
            &parsed_repo.owner,
            &parsed_repo.name,
            &expected_base_sha,
            &inspect_paths,
        )
        .await
    {
        Ok(snap) => snap,
        Err(err) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!(
                    "op={}: failed reading pinned workflow blobs at '{expected_base_sha}': {err}",
                    ctx.operation_id
                ),
            };
        }
    };
    if pinned_snap.default_branch != payload.default_branch {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: payload default_branch '{}' does not match verified repository default branch '{}'",
                ctx.operation_id, payload.default_branch, pinned_snap.default_branch
            ),
        };
    }
    if let Some(Some(tsf_raw)) = pinned_snap.files.get(".tsf.toml") {
        let pinned_tsf_sha = sha256_hex(tsf_raw.as_bytes());
        if !pinned_tsf_sha.eq_ignore_ascii_case(&receipt_v2.tsf_toml_sha256) {
            return ApprovalExecutionOutcome::Failed {
                reason: format!(
                    "op={}: committed_tsf_toml_mismatch: pinned '.tsf.toml' SHA-256 ('{pinned_tsf_sha}') does not match receipt ('{}')",
                    ctx.operation_id, receipt_v2.tsf_toml_sha256
                ),
            };
        }
    }

    let mut original_blobs = BTreeMap::new();
    for path in &target_paths {
        if let Some(Some(content)) = pinned_snap.files.get(path) {
            original_blobs.insert(path.clone(), content.as_bytes().to_vec());
        }
    }

    let edit_outcome = match apply_verified_ci_migration_edits(
        &plan_artifact.plan,
        &receipt_v2,
        &original_blobs,
        &payload.edits,
    ) {
        Ok(out) => out,
        Err(err) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!("op={}: {}: {err}", ctx.operation_id, err.code()),
            };
        }
    };

    if edit_outcome.combined_diff_sha256 != expected_diff_sha256 {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: recomputed CI migration diff_sha256 '{}' does not match manifest.diff_sha256 '{expected_diff_sha256}'",
                ctx.operation_id, edit_outcome.combined_diff_sha256
            ),
        };
    }
    let recomputed_ev = compute_ci_migration_pr_validation_evidence(
        &full_slug,
        &payload.default_branch,
        &expected_base_sha,
        &plan_artifact.plan.coverage_matrix_sha256,
        &receipt_v2.dry_run_checks_sha256,
        &edit_outcome.combined_diff_sha256,
    );
    if recomputed_ev != expected_validation_sha {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: validation_evidence_sha256 mismatch: expected '{expected_validation_sha}', recomputed '{recomputed_ev}'",
                ctx.operation_id
            ),
        };
    }

    // 5. Re-verify live default-branch required checks contain ZERO retired job IDs or display names!
    let Some(reconciler) = ctx.state.ruleset_reconciler.clone() else {
        return ApprovalExecutionOutcome::Failed {
            reason: format!(
                "op={}: ruleset_reconciler not configured; cannot verify live required checks",
                ctx.operation_id
            ),
        };
    };
    let owner_rc = parsed_repo.owner.clone();
    let repo_rc = parsed_repo.name.clone();
    let branch_rc = payload.default_branch.clone();
    let required_checks_snap = match tokio::task::spawn_blocking(move || {
        reconciler.inspect_required_status_checks(&owner_rc, &repo_rc, &branch_rc)
    })
    .await
    {
        Ok(Ok(snap)) => snap,
        Ok(Err(err)) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!(
                    "op={}: failed inspecting live default-branch required checks: {err}",
                    ctx.operation_id
                ),
            };
        }
        Err(err) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!(
                    "op={}: required-checks inspection task failed: {err}",
                    ctx.operation_id
                ),
            };
        }
    };
    let conflicting =
        find_conflicting_required_checks(&required_checks_snap, &edit_outcome.retired_job_display_names);
    if !conflicting.is_empty() {
        return ApprovalExecutionOutcome::FailedConflict {
            code: ERROR_CODE_RETIRED_JOB_STILL_REQUIRED.to_string(),
            reason: format!(
                "op={}: {ERROR_CODE_RETIRED_JOB_STILL_REQUIRED}: default branch '{}' still requires status checks {:?}; run onboarding.reconcile_required_checks first",
                ctx.operation_id, payload.default_branch, conflicting
            ),
        };
    }

    let retired_jobs_flat: Vec<String> = edit_outcome
        .retired_jobs_by_workflow
        .iter()
        .flat_map(|(wf, jobs)| jobs.iter().map(move |j| format!("{wf}:{j}")))
        .collect();
    let remaining_required_checks = required_checks_snap.all_context_names();

    // 6. Verify operator `workflow` OAuth scope FAIL CLOSED!
    //    If absent -> persist `0600` reviewed `.patch` fallback under
    //    `<state_dir>/onboarding/ci-migration-patches/<operation_id>.patch` and return cleanly
    //    without touching GitHub!
    let scope_status = ctx
        .state
        .onboarding_ci_migration_pr_opener
        .check_operator_workflow_scope()
        .await;
    if let OperatorWorkflowScopeStatus::Missing { reason, .. } = scope_status {
        let (patch_path, patch_sha256) = match write_ci_migration_patch_atomic(
            &state_dir,
            ctx.operation_id,
            &edit_outcome.combined_unified_diff,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                return ApprovalExecutionOutcome::Failed {
                    reason: format!(
                        "op={}: missing operator workflow scope ({reason}) AND failed writing 0600 fallback patch: {err}",
                        ctx.operation_id
                    ),
                };
            }
        };
        let now_ms = current_unix_ms();
        let fallback_outcome = OnboardingCiMigrationPrOutcomeV2 {
            operation_id: ctx.operation_id.to_string(),
            repo: full_slug.clone(),
            default_branch: payload.default_branch.clone(),
            base_sha: expected_base_sha,
            workflow_scope_verified: false,
            pr_number: None,
            pr_url: None,
            branch_name: None,
            head_sha: None,
            fallback_patch_path: Some(patch_path.display().to_string()),
            fallback_patch_sha256: Some(patch_sha256.clone()),
            fallback_reason: Some(FALLBACK_REASON_MISSING_WORKFLOW_SCOPE.to_string()),
            retired_jobs: retired_jobs_flat,
            remaining_required_checks,
        };
        let ev = CiMigrationPrApprovalEvidence {
            operation_id: ctx.operation_id.to_string(),
            approval_id: ctx.manifest.approval_id.clone(),
            operation: ctx.manifest.operation.clone(),
            target: ctx.manifest.target.clone(),
            payload_sha256: ctx.manifest.payload_sha256.clone(),
            diff_sha256: ctx.manifest.diff_sha256.clone(),
            outcome: fallback_outcome.clone(),
            recorded_at_ms: now_ms,
        };
        if let Err(err) = write_ci_migration_pr_evidence_atomic(&state_dir, &ev) {
            return ApprovalExecutionOutcome::Failed {
                reason: format!(
                    "op={}: wrote 0600 fallback patch '{}' but failed writing durable evidence: {err}",
                    ctx.operation_id,
                    patch_path.display()
                ),
            };
        }
        let base_ev = ApprovalExecutionEvidence {
            operation_id: ctx.operation_id.to_string(),
            approval_id: ctx.manifest.approval_id.clone(),
            operation: ctx.manifest.operation.clone(),
            target: ctx.manifest.target.clone(),
            payload_sha256: ctx.manifest.payload_sha256.clone(),
            diff_sha256: ctx.manifest.diff_sha256.clone(),
            project_id: registered_project.project_id,
            previous_registry_revision: String::new(),
            resulting_registry_revision: format!("patch:sha256:{patch_sha256}"),
            reconciled_repos: vec![full_slug],
            recorded_at_ms: now_ms,
        };
        let _ = write_approval_evidence_atomic(&state_dir, &base_ev);

        return ApprovalExecutionOutcome::Executed {
            summary: format!(
                "op={}: fallback_reason={FALLBACK_REASON_MISSING_WORKFLOW_SCOPE}; wrote 0600 reviewed patch '{}' (sha256={patch_sha256}); zero GitHub mutations performed ({reason})",
                ctx.operation_id,
                patch_path.display()
            ),
        };
    }

    // 7. Operator `workflow` scope IS verified: open operator-attributed CI retirement PR on
    //    deterministic branch `tsf/ci-migration-<short_op_id>` pinned strictly to `github.com`!
    let branch_name = generate_ci_migration_pr_branch_name(ctx.operation_id);
    let workflow_updates: BTreeMap<String, Option<String>> = edit_outcome
        .files
        .iter()
        .map(|(path, file_out)| (path.clone(), file_out.updated_content.clone()))
        .collect();
    let title = payload.title.unwrap_or_else(|| {
        format!("chore(ci): retire verified migrated GitHub Actions jobs for {full_slug}")
    });
    let body = payload.body.unwrap_or_else(|| {
        format!(
            "Retires verified migrated CI jobs for `{full_slug}` off `{expected_base_sha}`."
        )
    });

    // Load host SSH signing key from Keychain / SecretStore for ADR-0004 in-memory signing!
    let ssh_signing_key_pem: Option<Zeroizing<String>> =
        fs::read_to_string(state_dir.join("host.toml"))
            .ok()
            .and_then(|raw| HostConfig::from_toml_str(&raw).ok())
            .and_then(|hc| {
                pinned_state
                    .secret_store
                    .read_secret(&hc.signing.ssh_signing_keychain_account)
                    .ok()
            })
            .and_then(|bytes| String::from_utf8(bytes.to_vec()).ok())
            .map(Zeroizing::new);

    let pr_result = match pinned_state
        .onboarding_ci_migration_pr_opener
        .open_ci_migration_pr(OpenCiMigrationPrExecutionRequest {
            operation_id: ctx.operation_id.to_string(),
            owner: parsed_repo.owner.clone(),
            repo: parsed_repo.name.clone(),
            default_branch: payload.default_branch.clone(),
            base_sha: expected_base_sha.clone(),
            branch_name: branch_name.clone(),
            workflow_updates,
            expected_diff_sha256: edit_outcome.combined_diff_sha256.clone(),
            combined_unified_diff: edit_outcome.combined_unified_diff.clone(),
            title,
            body,
            state_dir: state_dir.clone(),
            ssh_signing_key_pem,
        })
        .await
    {
        Ok(res) => res,
        Err(OpenConfigPrError::PreMutation(msg)) => {
            return ApprovalExecutionOutcome::Failed {
                reason: format!("op={}: {msg}", ctx.operation_id),
            };
        }
        Err(OpenConfigPrError::PostMutationUncertain(msg)) => {
            return ApprovalExecutionOutcome::Uncertain {
                reason: format!("op={}: {msg}", ctx.operation_id),
            };
        }
    };

    let now_ms = current_unix_ms();
    let pr_outcome = OnboardingCiMigrationPrOutcomeV2 {
        operation_id: ctx.operation_id.to_string(),
        repo: full_slug.clone(),
        default_branch: pr_result.default_branch.clone(),
        base_sha: expected_base_sha,
        workflow_scope_verified: true,
        pr_number: Some(pr_result.pr_number),
        pr_url: Some(pr_result.pr_url.clone()),
        branch_name: Some(pr_result.branch_name.clone()),
        head_sha: Some(pr_result.head_sha.clone()),
        fallback_patch_path: None,
        fallback_patch_sha256: None,
        fallback_reason: None,
        retired_jobs: retired_jobs_flat,
        remaining_required_checks,
    };
    let ev = CiMigrationPrApprovalEvidence {
        operation_id: ctx.operation_id.to_string(),
        approval_id: ctx.manifest.approval_id.clone(),
        operation: ctx.manifest.operation.clone(),
        target: ctx.manifest.target.clone(),
        payload_sha256: ctx.manifest.payload_sha256.clone(),
        diff_sha256: ctx.manifest.diff_sha256.clone(),
        outcome: pr_outcome,
        recorded_at_ms: now_ms,
    };
    if let Err(err) = write_ci_migration_pr_evidence_atomic(&state_dir, &ev) {
        return ApprovalExecutionOutcome::Uncertain {
            reason: format!(
                "op={}: opened CI migration PR #{} ({}) on '{}' but failed writing durable evidence: {err}",
                ctx.operation_id, pr_result.pr_number, pr_result.pr_url, pr_result.branch_name
            ),
        };
    }
    let base_ev = ApprovalExecutionEvidence {
        operation_id: ctx.operation_id.to_string(),
        approval_id: ctx.manifest.approval_id.clone(),
        operation: ctx.manifest.operation.clone(),
        target: ctx.manifest.target.clone(),
        payload_sha256: ctx.manifest.payload_sha256.clone(),
        diff_sha256: ctx.manifest.diff_sha256.clone(),
        project_id: registered_project.project_id,
        previous_registry_revision: String::new(),
        resulting_registry_revision: format!(
            "ci-migration-pr#{}@{}",
            pr_result.pr_number, pr_result.head_sha
        ),
        reconciled_repos: vec![full_slug.clone()],
        recorded_at_ms: now_ms,
    };
    if let Err(err) = write_approval_evidence_atomic(&state_dir, &base_ev) {
        return ApprovalExecutionOutcome::Uncertain {
            reason: format!(
                "op={}: opened CI migration PR #{} ({}) on '{}' but failed writing base approval evidence: {err}",
                ctx.operation_id, pr_result.pr_number, pr_result.pr_url, pr_result.branch_name
            ),
        };
    }

    ApprovalExecutionOutcome::Executed {
        summary: format!(
            "op={}: opened operator-attributed CI retirement PR #{} ({}) on branch '{}' for '{full_slug}' (head {})",
            ctx.operation_id,
            pr_result.pr_number,
            pr_result.pr_url,
            pr_result.branch_name,
            pr_result.head_sha
        ),
    }
}

// ---------------------------------------------------------------------------
// Crash-Safe Startup Reconciliation (Blocking & Async, Hostname-Pinned!)
// ---------------------------------------------------------------------------

pub fn reconcile_ci_migration_operation_blocking(
    operation_id: &str,
    manifest: &ApprovalManifest,
    canonical_payload: &str,
    state_dir: &Path,
    gh_bin_override: Option<&Path>,
    execution_github_hostname: Option<&str>,
) -> ApprovalReconciliationOutcome {
    if manifest.operation == "onboarding.reconcile_required_checks" {
        if let Some(ev) = read_required_checks_evidence(state_dir, operation_id) {
            if !(ev.operation_id == operation_id
                && ev.approval_id == manifest.approval_id
                && ev.operation == manifest.operation
                && ev.target == manifest.target
                && ev.payload_sha256 == manifest.payload_sha256
                && ev.diff_sha256 == manifest.diff_sha256)
            {
                return ApprovalReconciliationOutcome::StillUncertain {
                    diagnostic: format!(
                        "durable required-checks evidence for op={operation_id} failed strict manifest binding check"
                    ),
                };
            }
            if read_approval_evidence(state_dir, operation_id).is_none() {
                let repaired = ApprovalExecutionEvidence {
                    operation_id: operation_id.to_string(),
                    approval_id: manifest.approval_id.clone(),
                    operation: manifest.operation.clone(),
                    target: manifest.target.clone(),
                    payload_sha256: manifest.payload_sha256.clone(),
                    diff_sha256: manifest.diff_sha256.clone(),
                    project_id: ev
                        .reconciliation
                        .repo
                        .rsplit('/')
                        .next()
                        .unwrap_or(&ev.reconciliation.repo)
                        .to_string(),
                    previous_registry_revision: String::new(),
                    resulting_registry_revision: format!(
                        "required-checks:removed={}",
                        ev.reconciliation.removed_contexts.len()
                    ),
                    reconciled_repos: vec![ev.reconciliation.repo.clone()],
                    recorded_at_ms: ev.recorded_at_ms,
                };
                if let Err(err) = write_approval_evidence_atomic(state_dir, &repaired) {
                    return ApprovalReconciliationOutcome::StillUncertain {
                        diagnostic: format!(
                            "durable required-checks evidence matched op={operation_id} but failed to repair base evidence: {err}"
                        ),
                    };
                }
            }
            return ApprovalReconciliationOutcome::Executed {
                summary: format!(
                    "reconciled on startup from durable required-checks evidence: op={} removed {:?} on '{}@{}'",
                    ev.operation_id,
                    ev.reconciliation.removed_contexts,
                    ev.reconciliation.repo,
                    ev.reconciliation.default_branch
                ),
            };
        }
        // P2-2: If durable evidence is missing (crash right after GitHub API mutation),
        // verify whether the pre-change snapshot was persisted (proving execution started) and
        // inspect live default-branch required checks pinned strictly to server-controlled
        // `execution_github_hostname` (`Some("github.com")`). If ALL targeted contexts are gone
        // from live GitHub, persist durable evidence and resolve `uncertain_reconciling -> executed`!
        if let Ok(op_id_clean) = validate_safe_op_id_filename(operation_id) {
            let snap_path = state_dir
                .join("onboarding")
                .join("required-checks-snapshots")
                .join(format!("{op_id_clean}.json"));
            if let Ok(Some(snap_raw)) = read_regular_file_no_follow(&snap_path)
                && let Ok(pre_snapshot) =
                    serde_json::from_str::<RequiredStatusChecksSnapshot>(&snap_raw)
                && let Ok(payload) =
                    serde_json::from_str::<ReconcileRequiredChecksPayload>(canonical_payload)
                && let Ok(pre_snap_sha) = compute_required_checks_snapshot_sha256(&pre_snapshot)
                && pre_snap_sha.eq_ignore_ascii_case(&payload.reviewed_protection_snapshot_sha256)
                && let Ok(parsed_repo) =
                    ProjectRepoEntry::parse_slug(&payload.repo, RepoRole::Primary)
                && is_safe_git_branch_name(&payload.default_branch)
                && let Some(expected_base_sha) = manifest
                    .base_sha
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| is_valid_40_hex_sha(s))
                && payload
                    .base_sha
                    .trim()
                    .eq_ignore_ascii_case(expected_base_sha)
            {
                let clean_contexts: Vec<String> = payload
                    .contexts_to_remove
                    .iter()
                    .map(|c| c.trim().to_string())
                    .filter(|c| !c.is_empty())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                if !clean_contexts.is_empty()
                    && !clean_contexts
                        .iter()
                        .any(|c| is_forbidden_tsf_check_context(c))
                {
                    let gh_bin = gh_bin_override
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| {
                            let hb = PathBuf::from(DEFAULT_GH_BIN);
                            if hb.exists() {
                                hb
                            } else {
                                PathBuf::from("gh")
                            }
                        });
                    let mut ruleset_client = GhCliRulesetClient::new(gh_bin);
                    if let Some(host) = execution_github_hostname
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        ruleset_client = ruleset_client.with_hostname(host);
                    }
                    // Round 13 P1-3: Revalidate authoritative `default_branch` AND approved `HEAD`
                    // SHA before trusting surviving protection evidence on startup crash recovery
                    // so a post-write branch/HEAD drift stays `StillUncertain`!
                    if let Err(err) = ruleset_client.verify_authoritative_default_branch_and_head(
                        &parsed_repo.owner,
                        &parsed_repo.name,
                        &payload.default_branch,
                        expected_base_sha,
                    ) {
                        return ApprovalReconciliationOutcome::StillUncertain {
                            diagnostic: format!(
                                "live required-checks crash recovery rejected authoritative default_branch/HEAD drift for op={operation_id}: {err}"
                            ),
                        };
                    }
                    if let Ok(live_snap) = ruleset_client.inspect_default_branch_required_status_checks(
                        &parsed_repo.owner,
                        &parsed_repo.name,
                        &payload.default_branch,
                    ) {
                        // Round 4 P1-1: Verify BOTH zero removable contexts remain AND EVERY
                        // surviving `(source, ruleset_id, context, integration_id)` binding from
                        // the reviewed pre-change snapshot (including `tsf/check` and third-party
                        // app bindings) was preserved unchanged before marking Executed!
                        let live_remaining = live_snap.all_context_names();
                        if let Err(err) = verify_post_write_required_checks_preserved(
                            &pre_snapshot,
                            &live_snap,
                            &clean_contexts,
                        ) {
                            return ApprovalReconciliationOutcome::StillUncertain {
                                diagnostic: format!(
                                    "live required-checks crash recovery failed post-write survivor verification for op={operation_id}: {err}"
                                ),
                            };
                        }
                        let now_ms = current_unix_ms();
                        let snap_sha = sha256_hex(snap_raw.as_bytes());
                        let rec_outcome = RequiredChecksReconciliationOutcome {
                            operation_id: operation_id.to_string(),
                            repo: parsed_repo.full_name(),
                            default_branch: payload.default_branch.clone(),
                            removed_contexts: clean_contexts.clone(),
                            remaining_required_checks: live_remaining.clone(),
                            snapshot_path: snap_path.display().to_string(),
                            snapshot_sha256: snap_sha,
                            applied: true,
                        };
                        let rc_ev = RequiredChecksApprovalEvidence {
                            operation_id: operation_id.to_string(),
                            approval_id: manifest.approval_id.clone(),
                            operation: manifest.operation.clone(),
                            target: manifest.target.clone(),
                            payload_sha256: manifest.payload_sha256.clone(),
                            diff_sha256: manifest.diff_sha256.clone(),
                            reconciliation: rec_outcome,
                            recorded_at_ms: now_ms,
                        };
                        if let Err(err) = write_required_checks_evidence_atomic(state_dir, &rc_ev)
                        {
                            return ApprovalReconciliationOutcome::StillUncertain {
                                diagnostic: format!(
                                    "live required-checks probe confirmed removal for op={operation_id} but failed persisting durable evidence: {err}"
                                ),
                            };
                        }
                        let base_ev = ApprovalExecutionEvidence {
                            operation_id: operation_id.to_string(),
                            approval_id: manifest.approval_id.clone(),
                            operation: manifest.operation.clone(),
                            target: manifest.target.clone(),
                            payload_sha256: manifest.payload_sha256.clone(),
                            diff_sha256: manifest.diff_sha256.clone(),
                            project_id: payload
                                .project_id
                                .unwrap_or_else(|| parsed_repo.name.clone()),
                            previous_registry_revision: String::new(),
                            resulting_registry_revision: format!(
                                "required-checks:removed={}",
                                clean_contexts.len()
                            ),
                            reconciled_repos: vec![parsed_repo.full_name()],
                            recorded_at_ms: now_ms,
                        };
                        if let Err(err) = write_approval_evidence_atomic(state_dir, &base_ev) {
                            return ApprovalReconciliationOutcome::StillUncertain {
                                diagnostic: format!(
                                    "live required-checks probe confirmed removal for op={operation_id} but failed persisting base approval evidence: {err}"
                                ),
                            };
                        }
                        return ApprovalReconciliationOutcome::Executed {
                            summary: format!(
                                "reconciled on startup from live required-checks probe: op={operation_id} verified {:?} removed and all surviving bindings preserved on '{}@{}' (remaining={:?})",
                                clean_contexts,
                                parsed_repo.full_name(),
                                payload.default_branch,
                                live_remaining
                            ),
                        };
                    }
                }
            }
        }
        return ApprovalReconciliationOutcome::StillUncertain {
            diagnostic: format!(
                "no durable required-checks evidence found and live probe did not confirm full removal for op={operation_id}; keeping approval in uncertain_reconciling"
            ),
        };
    }

    // `onboarding.open_ci_migration_pr`:
    // 1. Check durable `<op_id>.ci-migration.json` first (with strict manifest binding).
    if let Some(ev) = read_ci_migration_pr_evidence(state_dir, operation_id) {
        if !(ev.operation_id == operation_id
            && ev.approval_id == manifest.approval_id
            && ev.operation == manifest.operation
            && ev.target == manifest.target
            && ev.payload_sha256 == manifest.payload_sha256
            && ev.diff_sha256 == manifest.diff_sha256)
        {
            return ApprovalReconciliationOutcome::StillUncertain {
                diagnostic: format!(
                    "durable CI migration PR evidence for op={operation_id} failed strict manifest binding check"
                ),
            };
        }
        if read_approval_evidence(state_dir, operation_id).is_none() {
            let repaired = ApprovalExecutionEvidence {
                operation_id: operation_id.to_string(),
                approval_id: manifest.approval_id.clone(),
                operation: manifest.operation.clone(),
                target: manifest.target.clone(),
                payload_sha256: manifest.payload_sha256.clone(),
                diff_sha256: manifest.diff_sha256.clone(),
                project_id: ev
                    .outcome
                    .repo
                    .rsplit('/')
                    .next()
                    .unwrap_or(&ev.outcome.repo)
                    .to_string(),
                previous_registry_revision: String::new(),
                resulting_registry_revision: ev
                    .outcome
                    .pr_number
                    .map(|n| format!("ci-migration-pr#{n}"))
                    .or_else(|| {
                        ev.outcome
                            .fallback_patch_sha256
                            .as_deref()
                            .map(|s| format!("patch:sha256:{s}"))
                    })
                    .unwrap_or_default(),
                reconciled_repos: vec![ev.outcome.repo.clone()],
                recorded_at_ms: ev.recorded_at_ms,
            };
            if let Err(err) = write_approval_evidence_atomic(state_dir, &repaired) {
                return ApprovalReconciliationOutcome::StillUncertain {
                    diagnostic: format!(
                        "durable CI migration evidence matched op={operation_id} but failed to repair base evidence: {err}"
                    ),
                };
            }
        }
        return ApprovalReconciliationOutcome::Executed {
            summary: format!(
                "reconciled on startup from durable CI migration evidence: op={} repo='{}' pr={:?} fallback_patch={:?}",
                ev.operation_id,
                ev.outcome.repo,
                ev.outcome.pr_number,
                ev.outcome.fallback_patch_path
            ),
        };
    }

    // 2. If durable evidence is missing (crash right after `gh pr create`), probe GitHub on the
    //    deterministic branch `tsf/ci-migration-<short_op_id>` pinned STRICTLY to server-controlled
    //    `execution_github_hostname` (`Some("github.com")`) — NEVER reading hostname from JSON payload!
    //    Round 4 P1-2: Require a persisted pre-push signed commit record (`<state_dir>/onboarding/
    //    ci-migration-commits/<op_id>.json`) AND exact `headRefOid == commit_sha` match!
    if let Some(commit_rec) = read_ci_migration_commit_record(state_dir, operation_id)
        && let Ok(payload) = serde_json::from_str::<OpenCiMigrationPrPayload>(canonical_payload)
        && let Ok(parsed_repo) = ProjectRepoEntry::parse_slug(&payload.repo, RepoRole::Primary)
        && is_safe_git_branch_name(&payload.default_branch)
        && let Some(expected_base_sha) = manifest
            .base_sha
            .as_deref()
            .map(str::trim)
            .filter(|s| is_valid_40_hex_sha(s))
        && payload
            .base_sha
            .trim()
            .eq_ignore_ascii_case(expected_base_sha)
    {
        let expected_branch = generate_ci_migration_pr_branch_name(operation_id);
        if commit_rec.branch_name != expected_branch {
            return ApprovalReconciliationOutcome::StillUncertain {
                diagnostic: format!(
                    "persisted signed commit branch '{}' does not match expected '{expected_branch}' for op={operation_id}",
                    commit_rec.branch_name
                ),
            };
        }
        let gh_bin = gh_bin_override
            .map(Path::to_path_buf)
            .unwrap_or_else(|| {
                let hb = PathBuf::from(DEFAULT_GH_BIN);
                if hb.exists() {
                    hb
                } else {
                    PathBuf::from("gh")
                }
            });
        let mut op_client = GhCliOperatorClient::new(gh_bin, DEFAULT_OPERATOR_LOGIN);
        if let Some(host) = execution_github_hostname
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            op_client = op_client.with_hostname(host);
        }

        if let Ok(prs) = op_client.list_pull_requests_json(
            &parsed_repo.owner,
            &parsed_repo.name,
            &expected_branch,
            "all",
            "number,url,state,body,baseRefName,headRefName,headRefOid,isCrossRepository",
        ) {
            for pr in prs {
                let Some((pr_number, pr_url, head_sha)) = match_ci_migration_pr_identity(
                    &pr,
                    &parsed_repo.owner,
                    &parsed_repo.name,
                    &expected_branch,
                    &payload.default_branch,
                    &commit_rec.commit_sha,
                    operation_id,
                ) else {
                    continue;
                };

                let now_ms = current_unix_ms();
                let outcome = OnboardingCiMigrationPrOutcomeV2 {
                    operation_id: operation_id.to_string(),
                    repo: parsed_repo.full_name(),
                    default_branch: payload.default_branch.clone(),
                    base_sha: expected_base_sha.to_string(),
                    workflow_scope_verified: true,
                    pr_number: Some(pr_number),
                    pr_url: Some(pr_url.clone()),
                    branch_name: Some(expected_branch.clone()),
                    head_sha: Some(head_sha.clone()),
                    fallback_patch_path: None,
                    fallback_patch_sha256: None,
                    fallback_reason: None,
                    retired_jobs: Vec::new(),
                    remaining_required_checks: Vec::new(),
                };
                let ev = CiMigrationPrApprovalEvidence {
                    operation_id: operation_id.to_string(),
                    approval_id: manifest.approval_id.clone(),
                    operation: manifest.operation.clone(),
                    target: manifest.target.clone(),
                    payload_sha256: manifest.payload_sha256.clone(),
                    diff_sha256: manifest.diff_sha256.clone(),
                    outcome,
                    recorded_at_ms: now_ms,
                };
                if let Err(err) = write_ci_migration_pr_evidence_atomic(state_dir, &ev) {
                    return ApprovalReconciliationOutcome::StillUncertain {
                        diagnostic: format!(
                            "live CI migration PR probe matched PR #{pr_number} for op={operation_id} but failed persisting durable evidence: {err}"
                        ),
                    };
                }
                let base_ev = ApprovalExecutionEvidence {
                    operation_id: operation_id.to_string(),
                    approval_id: manifest.approval_id.clone(),
                    operation: manifest.operation.clone(),
                    target: manifest.target.clone(),
                    payload_sha256: manifest.payload_sha256.clone(),
                    diff_sha256: manifest.diff_sha256.clone(),
                    project_id: parsed_repo.name.clone(),
                    previous_registry_revision: String::new(),
                    resulting_registry_revision: format!("ci-migration-pr#{pr_number}@{head_sha}"),
                    reconciled_repos: vec![parsed_repo.full_name()],
                    recorded_at_ms: now_ms,
                };
                if let Err(err) = write_approval_evidence_atomic(state_dir, &base_ev) {
                    return ApprovalReconciliationOutcome::StillUncertain {
                        diagnostic: format!(
                            "live CI migration PR probe matched PR #{pr_number} for op={operation_id} but failed persisting base approval evidence: {err}"
                        ),
                    };
                }
                return ApprovalReconciliationOutcome::Executed {
                    summary: format!(
                        "reconciled on startup from live CI migration PR probe: op={operation_id} matched PR #{pr_number} ({pr_url}) on branch '{expected_branch}'"
                    ),
                };
            }
        }
    }

    ApprovalReconciliationOutcome::StillUncertain {
        diagnostic: format!(
            "no durable CI migration evidence or matching PR found for op={operation_id}; keeping approval in uncertain_reconciling"
        ),
    }
}
