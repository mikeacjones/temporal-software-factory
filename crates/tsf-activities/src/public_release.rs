//! Orchestrator activity executors for paired `primary` ↔ `public_release` Project operations:
//! fenced `<untrusted_public_issue>` mirroring into `primary` (`tsf:intake`) and the two-step
//! zero-bot `Public Release` pipeline (Spec §1.4, §2.1 #12, §2.2 #2, `#45`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::future::Future;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::json;
use temporalio_sdk::activities::ActivityError;
use temporalio_sdk::error::ApplicationFailure;
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::github::HumanSurface;
use tsf_adapters::host_checks::{DEFAULT_GH_BIN, probe_http_get_200_urls};
use tsf_adapters::keychain::SecretStore;
use tsf_adapters::ledger::{EventInsert, RunsLedger, TicketDedupeRow};
use tsf_adapters::signing::{CommitMetadata, SshCommitSigner};
use tsf_adapters::time::{current_unix_ms, current_unix_secs};
use tsf_policy::config::{
    ProjectEntry, ProjectsConfig, PublicAssetCopy, PublicSanitizationConfig, RepoConfig, RunnerPool,
};
use tsf_policy::fault::FaultCode;
use tsf_policy::public_release::{
    ExistingPublicIssueDedupe, PUBLIC_ISSUE_DEDUPE_SOURCE_KIND, PublicIssueDedupeDecision,
    PublicIssuePayload, PublicLeakScanInput, SemverReleaseTag, build_public_release_prompt_packet,
    build_public_release_system_prompt, evaluate_public_issue_dedupe, merge_public_release_tree,
    public_issue_dedupe_key, public_issue_evidence_sha256, render_fenced_public_issue_body,
    render_fenced_public_issue_supplement, render_fenced_public_issue_title,
    render_public_release_pr_body, scan_public_release_for_leaks, validate_allowed_write_paths,
};
use tsf_workflows::activities::{
    FinalizePublicReleaseInput, FinalizePublicReleaseOutput, IngestPublicIssueInput,
    IngestPublicIssueOutput, PreparePublicReleaseTreeInput, PreparePublicReleaseTreeOutput,
    PublishPublicReleasePrInput, PublishPublicReleasePrOutput, StageAndScanPublicReleaseInput,
    StageAndScanPublicReleaseOutput, StageSpokenShelfDraftPrInput, StageSpokenShelfDraftPrOutput,
};

use crate::github_error_to_activity_error;

/// Injectable host-`gh` / HTTP Git host seam for zero-bot `Public Release` PR, Release, and Pages verification.
pub trait PublicReleaseGitHost: Send + Sync {
    /// Return an operator OAuth token (`gh auth token`) for HTTPS git pushes to `public_release`
    /// so zero `tsf-factory[bot]` tokens ever touch `public_release`.
    fn operator_git_token(&self) -> Result<Option<String>, String>;

    /// Open (or idempotently locate an existing open) `Release X.Y.Z` Pull Request on `public_release`
    /// authored as `mikeacjones` via host `gh` CLI.
    fn ensure_release_pull_request(
        &self,
        owner: &str,
        repo: &str,
        base_branch: &str,
        head_branch: &str,
        title: &str,
        body: &str,
    ) -> Result<(u64, String), String>;

    /// Open (or idempotently locate an existing open) pre-tag `--draft` `Release X.Y.Z` Pull Request
    /// on `public_release` authored as `mikeacjones` via host `gh` CLI (Spec §4.2, ADR-0015).
    fn ensure_draft_release_pull_request(
        &self,
        owner: &str,
        repo: &str,
        base_branch: &str,
        head_branch: &str,
        title: &str,
        body: &str,
    ) -> Result<(u64, String), String> {
        self.ensure_release_pull_request(owner, repo, base_branch, head_branch, title, body)
    }

    /// Create (or idempotently locate) GitHub Release `<tag>` on `public_release` via host `gh` CLI.
    fn ensure_github_release(
        &self,
        owner: &str,
        repo: &str,
        tag: &str,
        notes: &str,
    ) -> Result<String, String>;

    /// Verify HTTP `200 OK` across every configured `public_pages_urls` endpoint.
    fn verify_public_pages_urls<'a>(
        &'a self,
        urls: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + 'a>>;
}

/// Production host-`gh` CLI + `reqwest` implementation of [`PublicReleaseGitHost`].
pub struct GhCliPublicReleaseGitHost {
    gh_bin: PathBuf,
}

impl GhCliPublicReleaseGitHost {
    pub fn new(gh_bin: Option<PathBuf>) -> Self {
        let resolved = match gh_bin {
            Some(p) => p,
            None => {
                let hb = PathBuf::from(DEFAULT_GH_BIN);
                if hb.exists() { hb } else { PathBuf::from("gh") }
            }
        };
        Self { gh_bin: resolved }
    }

    #[allow(clippy::too_many_arguments)]
    fn ensure_release_pr_inner(
        &self,
        owner: &str,
        repo: &str,
        base_branch: &str,
        head_branch: &str,
        title: &str,
        body: &str,
        draft: bool,
    ) -> Result<(u64, String), String> {
        let full_repo = format!("{owner}/{repo}");
        // 1. Idempotently check if an open PR already exists for `head_branch`.
        if let Ok(list_out) = Command::new(&self.gh_bin)
            .args([
                "pr",
                "list",
                "--repo",
                &full_repo,
                "--head",
                head_branch,
                "--state",
                "open",
                "--json",
                "number,url",
            ])
            .env("GH_PROMPT_DISABLED", "1")
            .output()
            && list_out.status.success()
            && let Ok(arr) = serde_json::from_slice::<Vec<serde_json::Value>>(&list_out.stdout)
            && let Some(first) = arr.first()
            && let Some(num) = first.get("number").and_then(serde_json::Value::as_u64)
        {
            let url = first
                .get("url")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
                .unwrap_or_else(|| format!("https://github.com/{full_repo}/pull/{num}"));
            return Ok((num, url));
        }

        // 2. Create the PR as `mikeacjones` via host `gh pr create` (with `--draft` for pre-tag staging).
        let mut args = vec![
            "pr",
            "create",
            "--repo",
            &full_repo,
            "--base",
            base_branch,
            "--head",
            head_branch,
            "--title",
            title,
            "--body",
            body,
        ];
        if draft {
            args.push("--draft");
        }
        let create_out = Command::new(&self.gh_bin)
            .args(&args)
            .env("GH_PROMPT_DISABLED", "1")
            .output()
            .map_err(|e| format!("failed to spawn gh pr create: {e}"))?;
        if !create_out.status.success() {
            return Err(format!(
                "gh pr create failed on {full_repo}: {}",
                String::from_utf8_lossy(&create_out.stderr).trim()
            ));
        }
        let stdout = String::from_utf8_lossy(&create_out.stdout);
        let url = stdout
            .lines()
            .rev()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("")
            .to_string();
        let pr_num = parse_pr_number_from_url(&url).unwrap_or(1);
        Ok((
            pr_num,
            if url.is_empty() {
                format!("https://github.com/{full_repo}/pull/{pr_num}")
            } else {
                url
            },
        ))
    }
}

impl PublicReleaseGitHost for GhCliPublicReleaseGitHost {
    fn operator_git_token(&self) -> Result<Option<String>, String> {
        let out = Command::new(&self.gh_bin)
            .args(["auth", "token"])
            .env("GH_PROMPT_DISABLED", "1")
            .output()
            .map_err(|e| format!("failed to spawn '{} auth token': {e}", self.gh_bin.display()))?;
        if !out.status.success() {
            return Err(format!(
                "gh auth token failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let tok = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok((!tok.is_empty()).then_some(tok))
    }

    fn ensure_release_pull_request(
        &self,
        owner: &str,
        repo: &str,
        base_branch: &str,
        head_branch: &str,
        title: &str,
        body: &str,
    ) -> Result<(u64, String), String> {
        self.ensure_release_pr_inner(owner, repo, base_branch, head_branch, title, body, false)
    }

    fn ensure_draft_release_pull_request(
        &self,
        owner: &str,
        repo: &str,
        base_branch: &str,
        head_branch: &str,
        title: &str,
        body: &str,
    ) -> Result<(u64, String), String> {
        self.ensure_release_pr_inner(owner, repo, base_branch, head_branch, title, body, true)
    }

    fn ensure_github_release(
        &self,
        owner: &str,
        repo: &str,
        tag: &str,
        notes: &str,
    ) -> Result<String, String> {
        let full_repo = format!("{owner}/{repo}");
        if let Ok(view_out) = Command::new(&self.gh_bin)
            .args(["release", "view", tag, "--repo", &full_repo, "--json", "url"])
            .env("GH_PROMPT_DISABLED", "1")
            .output()
            && view_out.status.success()
        {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&view_out.stdout)
                && let Some(u) = v.get("url").and_then(serde_json::Value::as_str)
            {
                return Ok(u.to_string());
            }
            return Ok(format!("https://github.com/{full_repo}/releases/tag/{tag}"));
        }

        // Fail-closed `--verify-tag` guarantees GitHub never implicitly creates a tag on arbitrary `main` HEAD (Spec §4.1).
        let create_out = Command::new(&self.gh_bin)
            .args([
                "release",
                "create",
                tag,
                "--repo",
                &full_repo,
                "--verify-tag",
                "--title",
                tag,
                "--notes",
                notes,
            ])
            .env("GH_PROMPT_DISABLED", "1")
            .output()
            .map_err(|e| format!("failed to spawn gh release create {tag}: {e}"))?;
        if !create_out.status.success() {
            return Err(format!(
                "gh release create {tag} failed on {full_repo}: {}",
                String::from_utf8_lossy(&create_out.stderr).trim()
            ));
        }
        let url = String::from_utf8_lossy(&create_out.stdout)
            .lines()
            .rev()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("https://github.com/{full_repo}/releases/tag/{tag}"));
        Ok(url)
    }

    fn verify_public_pages_urls<'a>(
        &'a self,
        urls: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + 'a>> {
        Box::pin(async move { probe_http_get_200_urls(urls, Duration::from_secs(15)).await })
    }
}

fn parse_pr_number_from_url(url: &str) -> Option<u64> {
    let (_, after) = url.rsplit_once("/pull/")?;
    let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
    digits.parse::<u64>().ok().filter(|&n| n > 0)
}

/// Injectable Orchestrator seam for `#45` public issue intake and two-step `Public Release`.
pub trait PublicReleaseExecutor: Send + Sync {
    fn ingest_public_issue<'a>(
        &'a self,
        input: IngestPublicIssueInput,
    ) -> Pin<Box<dyn Future<Output = Result<IngestPublicIssueOutput, ActivityError>> + Send + 'a>>;

    fn prepare_public_release_tree<'a>(
        &'a self,
        input: PreparePublicReleaseTreeInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PreparePublicReleaseTreeOutput, ActivityError>> + Send + 'a>,
    >;

    fn stage_and_scan_public_release<'a>(
        &'a self,
        input: StageAndScanPublicReleaseInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<StageAndScanPublicReleaseOutput, ActivityError>> + Send + 'a,
        >,
    >;

    fn publish_public_release_pr<'a>(
        &'a self,
        input: PublishPublicReleasePrInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PublishPublicReleasePrOutput, ActivityError>> + Send + 'a>,
    >;

    fn finalize_public_release<'a>(
        &'a self,
        input: FinalizePublicReleaseInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<FinalizePublicReleaseOutput, ActivityError>> + Send + 'a>,
    >;
}

/// Configuration for [`LivePublicReleaseExecutor`].
#[derive(Clone)]
pub struct LivePublicReleaseConfig {
    pub state_dir: PathBuf,
    pub ledger: Arc<Mutex<RunsLedger>>,
    /// `tsf-factory[bot]` surface used STRICTLY on `primary` (`tsf:intake`), never on `public_release`.
    pub github: Arc<dyn HumanSurface>,
    pub secret_store: Arc<dyn SecretStore>,
    pub signing_key_account: String,
    pub committer_name: String,
    pub committer_email: String,
    pub gh_bin: Option<PathBuf>,
    pub git_remote_base_url: Option<String>,
    pub git_host_override: Option<Arc<dyn PublicReleaseGitHost>>,
}

/// Production retryable executor for paired `primary` ↔ `public_release` activities (`#45`).
pub struct LivePublicReleaseExecutor {
    cfg: LivePublicReleaseConfig,
}

impl LivePublicReleaseExecutor {
    pub fn new(cfg: LivePublicReleaseConfig) -> Self {
        Self { cfg }
    }

    fn git_host(&self) -> Arc<dyn PublicReleaseGitHost> {
        match &self.cfg.git_host_override {
            Some(h) => Arc::clone(h),
            None => Arc::new(GhCliPublicReleaseGitHost::new(self.cfg.gh_bin.clone())),
        }
    }

    fn resolve_remote_url(&self, owner: &str, repo: &str) -> (String, bool) {
        match &self.cfg.git_remote_base_url {
            Some(base) => {
                let url = format!("{}/{owner}/{repo}.git", base.trim_end_matches('/'));
                let is_local = url.starts_with('/')
                    || url.starts_with("./")
                    || url.starts_with("../")
                    || url.starts_with("file://");
                (url, is_local)
            }
            None => (format!("https://github.com/{owner}/{repo}.git"), false),
        }
    }

    fn load_project_and_sanitization(
        &self,
        project_id: &str,
    ) -> Result<(ProjectEntry, PublicSanitizationConfig), ActivityError> {
        let path = self.cfg.state_dir.join("projects.toml");
        let raw = fs::read_to_string(&path).map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "failed to read '{}': {e}",
                path.display()
            ))))
        })?;
        let projects = ProjectsConfig::from_toml_str(&raw).map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "invalid projects.toml: {e}"
            ))))
        })?;
        let proj = projects
            .projects
            .into_iter()
            .find(|p| p.project_id == project_id)
            .ok_or_else(|| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "project '{project_id}' not found in projects.toml"
                ))))
            })?;
        let sanitization = proj.public_sanitization.clone().ok_or_else(|| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "project '{project_id}' does not configure [projects.public_sanitization]"
            ))))
        })?;
        if proj.public_release_repo().is_none() {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "project '{project_id}' has no public_release repository attached"
                )),
            )));
        }
        Ok((proj, sanitization))
    }

    fn load_signer(&self) -> Result<SshCommitSigner, ActivityError> {
        let pem_bytes = self
            .cfg
            .secret_store
            .read_secret(&self.cfg.signing_key_account)
            .map_err(|e| {
                ActivityError::Application(Box::new(
                    ApplicationFailure::builder(format!(
                        "failed to read SSH signing key '{}' from keychain: {e}",
                        self.cfg.signing_key_account
                    ))
                    .type_name(FaultCode::AuthFailed.as_str().to_string())
                    .non_retryable(true)
                    .build(),
                ))
            })?;
        let pem_str = std::str::from_utf8(pem_bytes.as_slice()).map_err(|e| {
            ActivityError::Application(Box::new(
                ApplicationFailure::builder(format!("SSH signing key is not valid UTF-8: {e}"))
                    .type_name(FaultCode::AuthFailed.as_str().to_string())
                    .non_retryable(true)
                    .build(),
            ))
        })?;
        SshCommitSigner::from_openssh_pem(pem_str).map_err(|e| {
            ActivityError::Application(Box::new(
                ApplicationFailure::builder(format!("invalid Ed25519 SSH signing key: {e}"))
                    .type_name(FaultCode::AuthFailed.as_str().to_string())
                    .non_retryable(true)
                    .build(),
            ))
        })
    }

    /// Resolve git auth for `public_release`: strictly `GitAuth::None` on local remotes or
    /// operator `gh auth token` on HTTPS remotes — NEVER `tsf-factory[bot]`!
    fn resolve_zero_bot_public_git_auth(&self, is_local: bool) -> Result<GitAuth, ActivityError> {
        if is_local {
            return Ok(GitAuth::None);
        }
        match self.git_host().operator_git_token() {
            Ok(Some(tok)) => Ok(GitAuth::https_bearer_token(&tok)),
            Ok(None) => Ok(GitAuth::None),
            Err(err) => Err(ActivityError::Application(Box::new(
                ApplicationFailure::builder(format!(
                    "failed to obtain operator gh auth token for zero-bot public push: {err}"
                ))
                .type_name(FaultCode::AuthFailed.as_str().to_string())
                .non_retryable(true)
                .build(),
            ))),
        }
    }

    /// Pre-tag sanitized `SpokenShelf` Draft PR staging helper shared with `ReleaseStagingWorkflow`
    /// (Spec §4.1, §4.2, ADR-0015).
    ///
    /// Extracts directly from a pinned pre-tag `source_sha` (no `vX.Y.Z` tag required), applies
    /// Layer-1 `include_paths` + `public_owned_paths` + declarative `asset_copies` (with symlink
    /// escape rejection & optional PNG metadata stripping), runs the Layer-2 `forbidden_patterns`
    /// leak scan AFTER `asset_copies`, signs ONE disconnected `mikeacjones` commit, pushes
    /// `release/vX.Y.Z` with CAS `--force-with-lease=<ref>:<expected-sha>`, and opens a `--draft`
    /// Pull Request. Never auto-merges, never pushes a tag, and never calls `finalize_public_release`.
    pub async fn stage_pre_tag_public_draft_pr(
        &self,
        input: StageSpokenShelfDraftPrInput,
    ) -> Result<StageSpokenShelfDraftPrOutput, ActivityError> {
        let raw_tag = if input.version.trim().starts_with('v') {
            input.version.trim().to_string()
        } else {
            format!("v{}", input.version.trim())
        };
        let tag = SemverReleaseTag::parse(&raw_tag).ok_or_else(|| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "invalid SemVer version '{}' for pre-tag public staging",
                input.version
            ))))
        })?;
        let (project, sanitization) = self.load_project_and_sanitization(&input.project_id)?;
        let pub_repo_entry = project.public_release_repo().unwrap().clone();
        let signer = self.load_signer()?;

        let (primary_url, primary_is_local) =
            self.resolve_remote_url(&input.primary_owner, &input.primary_repo);
        let primary_auth = if primary_is_local {
            GitAuth::None
        } else {
            match self
                .cfg
                .github
                .mint_git_write_token(&input.primary_owner, &input.primary_repo)
                .await
            {
                Ok(tok) => GitAuth::https_bearer_token(tok.as_str()),
                Err(_) => GitAuth::None,
            }
        };

        let (public_url, public_is_local) =
            self.resolve_remote_url(&pub_repo_entry.owner, &pub_repo_entry.name);
        let public_auth = self.resolve_zero_bot_public_git_auth(public_is_local)?;
        let git_host = self.git_host();

        let state_dir = self.cfg.state_dir.clone();
        let committer_name = self.cfg.committer_name.clone();
        let committer_email = self.cfg.committer_email.clone();
        let ledger = Arc::clone(&self.cfg.ledger);
        let public_owner = pub_repo_entry.owner.clone();
        let public_repo = pub_repo_entry.name.clone();

        tokio::task::spawn_blocking(move || {
            let mirrors = BareMirrorStore::in_state_dir(&state_dir);

            // 1. Sync `primary` mirror at pinned pre-tag `source_sha` (zero tag requirement).
            mirrors
                .sync_repo(&MirrorSyncRequest {
                    owner: input.primary_owner.clone(),
                    repo: input.primary_repo.clone(),
                    remote_url: primary_url,
                    auth: primary_auth,
                    extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
                    target_rev: Some(input.source_sha.clone()),
                })
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                        "failed to sync primary mirror {}/{} for source_sha '{}': {e}",
                        input.primary_owner, input.primary_repo, input.source_sha
                    ))))
                })?;

            let verified_source_sha = mirrors
                .resolve_commit_sha(&input.primary_owner, &input.primary_repo, &input.source_sha)
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                        "source_sha '{}' not found on primary: {e}",
                        input.source_sha
                    ))))
                })?;

            let primary_mirror_path = mirrors
                .repo_mirror_path(&input.primary_owner, &input.primary_repo)
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        e.to_string(),
                    )))
                })?;

            // 2. Sync `public_release` mirror and read current `main`.
            let public_mirror_path = mirrors
                .repo_mirror_path(&public_owner, &public_repo)
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        e.to_string(),
                    )))
                })?;
            let _ = mirrors.sync_repo(&MirrorSyncRequest {
                owner: public_owner.clone(),
                repo: public_repo.clone(),
                remote_url: public_url.clone(),
                auth: public_auth.clone(),
                extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
                target_rev: None,
            });
            if !public_mirror_path.exists() {
                ensure_empty_bare_mirror(&public_mirror_path, &public_url)?;
            }

            let public_base_branch = "main".to_string();
            let public_base_sha = mirrors
                .resolve_commit_sha(
                    &public_owner,
                    &public_repo,
                    &format!("refs/heads/{public_base_branch}"),
                )
                .ok();
            let (existing_public_files, public_exec_paths) = match &public_base_sha {
                Some(sha) => read_git_tree_files(&public_mirror_path, sha)?,
                None => (BTreeMap::new(), BTreeSet::new()),
            };

            // 3. Layer-1 extraction + symlink escape rejection + declarative `asset_copies` (PNG strip).
            let (merged_files, exec_paths) = build_sanitized_layer1_tree(
                &primary_mirror_path,
                &verified_source_sha,
                &existing_public_files,
                &public_exec_paths,
                &sanitization,
            )?;

            // 4. Layer-2 fail-closed `forbidden_patterns` scan AFTER `asset_copies`.
            let pr_title = tag.release_pr_title();
            let pr_body = render_public_release_pr_body(&tag, None);
            let commit_message = format!("{pr_title}\n");
            if let Err(refusal) = scan_public_release_for_leaks(
                &PublicLeakScanInput {
                    staged_files: merged_files.clone(),
                    commit_messages: vec![commit_message.clone()],
                    pr_title: pr_title.clone(),
                    pr_body: pr_body.clone(),
                },
                &sanitization.forbidden_patterns,
            ) {
                let detail = refusal
                    .findings
                    .iter()
                    .map(|f| f.detail.as_str())
                    .collect::<Vec<_>>()
                    .join("; ");
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::builder(format!(
                        "pre-tag Layer-2 leak scan refused: {detail}"
                    ))
                    .type_name(FaultCode::LeakScanRefused.as_str().to_string())
                    .non_retryable(true)
                    .build(),
                )));
            }

            // 5. Write tree & author ONE disconnected SSH-signed commit.
            let public_tree_sha =
                write_files_as_git_tree(&public_mirror_path, &merged_files, &exec_paths)?;
            let now_secs = current_unix_secs() as i64;
            let parents: Vec<String> = public_base_sha.iter().cloned().collect();
            let signed_head_sha = signer
                .write_signed_commit(
                    &public_mirror_path,
                    &CommitMetadata {
                        tree: public_tree_sha.clone(),
                        parents,
                        author_name: committer_name.clone(),
                        author_email: committer_email.clone(),
                        author_timestamp_secs: now_secs,
                        author_tz: "+0000".into(),
                        committer_name,
                        committer_email,
                        committer_timestamp_secs: now_secs,
                        committer_tz: "+0000".into(),
                        message: commit_message,
                    },
                )
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                        "failed to SSH-sign pre-tag public release commit: {e}"
                    ))))
                })?;

            // 6. CAS `--force-with-lease=<ref>:<expected-sha>` push (never clobbers human edits).
            let branch_name = tag.release_branch_name();
            let target_ref = format!("refs/heads/{branch_name}");
            let expected_remote_sha = resolve_expected_remote_release_tip(
                &public_mirror_path,
                &ledger,
                &input.project_id,
                &tag,
            );
            update_git_ref(&public_mirror_path, &target_ref, &signed_head_sha)?;
            update_git_ref(
                &public_mirror_path,
                &format!("refs/tsf-public-candidate/{}", tag.tag()),
                &signed_head_sha,
            )?;
            push_ref_cas_zero_bot(
                &public_mirror_path,
                &public_url,
                &public_auth,
                public_is_local,
                &signed_head_sha,
                &target_ref,
                expected_remote_sha.as_deref(),
            )?;
            update_git_ref(
                &public_mirror_path,
                &format!("refs/tsf-public-published/{}", tag.tag()),
                &signed_head_sha,
            )?;

            // 7. Open paired sanitized `--draft` PR (never auto-merged, zero tags pushed).
            let (public_pr_number, public_pr_url) = git_host
                .ensure_draft_release_pull_request(
                    &public_owner,
                    &public_repo,
                    &public_base_branch,
                    &branch_name,
                    &pr_title,
                    &pr_body,
                )
                .map_err(|e| {
                    ActivityError::Application(Box::new(
                        ApplicationFailure::builder(e)
                            .type_name(FaultCode::NetworkBlip.as_str().to_string())
                            .build(),
                    ))
                })?;

            {
                let guard = ledger.lock().expect("poisoned RunsLedger mutex");
                let _ = guard.append_event(&EventInsert {
                    project_id: input.project_id.clone(),
                    channel_path: format!("{}/prs", input.project_id),
                    thread_id: input.candidate_id.clone(),
                    workitem_id: Some(input.candidate_id.clone()),
                    run_ulid: Some(input.run_id.to_string()),
                    block_schema: "release-gate@1".into(),
                    actionable: true,
                    prompt_rev: None,
                    issue_body_sha256: None,
                    payload_json: json!({
                        "candidate_id": input.candidate_id,
                        "tag": tag.tag(),
                        "version": tag.version(),
                        "public_repo": format!("{public_owner}/{public_repo}"),
                        "pr_number": public_pr_number,
                        "pr_url": public_pr_url,
                        "head_sha": signed_head_sha,
                        "public_tree_sha": public_tree_sha,
                        "branch": branch_name,
                        "draft": true,
                        "stage": "staged_draft_pr",
                    })
                    .to_string(),
                    created_at_ms: current_unix_ms(),
                });
            }

            Ok(StageSpokenShelfDraftPrOutput {
                candidate_id: input.candidate_id,
                public_owner: public_owner.clone(),
                public_repo: public_repo.clone(),
                public_pr_number,
                public_pr_url,
                public_head_sha: signed_head_sha,
                public_tree_sha,
                branch_name,
                summary: format!(
                    "Staged sanitized Draft PR #{public_pr_number} on {public_owner}/{public_repo} for {}",
                    tag.tag()
                ),
            })
        })
        .await
        .map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "stage_pre_tag_public_draft_pr task panicked: {e}"
            ))))
        })?
    }
}

impl PublicReleaseExecutor for LivePublicReleaseExecutor {
    fn ingest_public_issue<'a>(
        &'a self,
        input: IngestPublicIssueInput,
    ) -> Pin<Box<dyn Future<Output = Result<IngestPublicIssueOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let dedupe_key = public_issue_dedupe_key(
                &input.public_owner,
                &input.public_repo,
                input.public_issue_number,
            );
            let evidence_sha = public_issue_evidence_sha256(
                &input.title,
                &input.body,
                input.latest_comment.as_deref(),
            );

            let mut existing_row = {
                let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                guard
                    .get_ticket_dedupe(
                        &input.project_id,
                        PUBLIC_ISSUE_DEDUPE_SOURCE_KIND,
                        &dedupe_key,
                    )
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!("ledger get_ticket_dedupe failed: {e}"),
                        )))
                    })?
            };

            if let Some(row) = &mut existing_row
                && row.issue_state.eq_ignore_ascii_case("open")
                && row.issue_number > 0
                && let Ok(detail) = self
                    .cfg
                    .github
                    .get_issue(
                        &input.primary_owner,
                        &input.primary_repo,
                        row.issue_number as u64,
                    )
                    .await
                && !detail.state.eq_ignore_ascii_case("open")
            {
                let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                let _ = guard.update_ticket_dedupe_issue_state_by_number(
                    &input.project_id,
                    row.issue_number,
                    "closed",
                );
                if let Ok(Some(refreshed)) = guard.get_ticket_dedupe(
                    &input.project_id,
                    PUBLIC_ISSUE_DEDUPE_SOURCE_KIND,
                    &dedupe_key,
                ) {
                    *row = refreshed;
                } else {
                    row.issue_state = "closed".into();
                }
            }

            let existing_proj = existing_row.as_ref().map(|r| ExistingPublicIssueDedupe {
                primary_issue_number: r.issue_number.max(0) as u64,
                issue_state: r.issue_state.clone(),
                evidence_sha256: r.evidence_sha256.clone(),
                last_supplemented_at_ms: r.last_supplemented_at_ms,
            });

            let decision =
                evaluate_public_issue_dedupe(existing_proj.as_ref(), &evidence_sha, input.now_ms);
            let payload = PublicIssuePayload {
                public_owner: input.public_owner.clone(),
                public_repo: input.public_repo.clone(),
                public_issue_number: input.public_issue_number,
                author_login: input.author_login.clone(),
                title: input.title.clone(),
                body: input.body.clone(),
            };

            match &decision {
                PublicIssueDedupeDecision::CreatePrimaryIntake => {
                    let rendered_title = render_fenced_public_issue_title(&payload);
                    let rendered_body = render_fenced_public_issue_body(&payload);
                    let labels = vec!["tsf:intake".to_string()];

                    let created_number = self
                        .cfg
                        .github
                        .create_issue(
                            &input.primary_owner,
                            &input.primary_repo,
                            &rendered_title,
                            &rendered_body,
                            &labels,
                        )
                        .await
                        .map_err(|err| {
                            github_error_to_activity_error(
                                "create_issue(primary tsf:intake)",
                                err,
                            )
                        })?;

                    let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                    guard
                        .upsert_ticket_dedupe(&TicketDedupeRow {
                            project_id: input.project_id.clone(),
                            source_kind: PUBLIC_ISSUE_DEDUPE_SOURCE_KIND.into(),
                            dedupe_key: dedupe_key.clone(),
                            issue_number: created_number as i64,
                            issue_state: "open".into(),
                            evidence_sha256: evidence_sha,
                            last_supplemented_at_ms: None,
                            created_at_ms: input.now_ms,
                        })
                        .map_err(|e| {
                            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                                format!("ledger upsert_ticket_dedupe failed: {e}"),
                            )))
                        })?;

                    Ok(IngestPublicIssueOutput {
                        dedupe_key,
                        decision,
                        primary_issue_number: Some(created_number),
                        created_issue: true,
                        appended_supplement: false,
                    })
                }
                PublicIssueDedupeDecision::AppendSupplementalUpdate {
                    primary_issue_number,
                } => {
                    let target_issue = *primary_issue_number;
                    let comment_md = render_fenced_public_issue_supplement(
                        &payload,
                        input.latest_comment.as_deref(),
                    );
                    self.cfg
                        .github
                        .create_issue_comment(
                            &input.primary_owner,
                            &input.primary_repo,
                            target_issue,
                            &comment_md,
                        )
                        .await
                        .map_err(|err| {
                            github_error_to_activity_error(
                                "create_issue_comment(primary public intake supplement)",
                                err,
                            )
                        })?;

                    let created_at_ms = existing_row
                        .as_ref()
                        .map(|r| r.created_at_ms)
                        .unwrap_or(input.now_ms);
                    let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                    guard
                        .upsert_ticket_dedupe(&TicketDedupeRow {
                            project_id: input.project_id.clone(),
                            source_kind: PUBLIC_ISSUE_DEDUPE_SOURCE_KIND.into(),
                            dedupe_key: dedupe_key.clone(),
                            issue_number: target_issue as i64,
                            issue_state: "open".into(),
                            evidence_sha256: evidence_sha,
                            last_supplemented_at_ms: Some(input.now_ms),
                            created_at_ms,
                        })
                        .map_err(|e| {
                            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                                format!("ledger upsert_ticket_dedupe supplement failed: {e}"),
                            )))
                        })?;

                    Ok(IngestPublicIssueOutput {
                        dedupe_key,
                        decision,
                        primary_issue_number: Some(target_issue),
                        created_issue: false,
                        appended_supplement: true,
                    })
                }
                PublicIssueDedupeDecision::IgnoreUnchanged {
                    primary_issue_number,
                }
                | PublicIssueDedupeDecision::IgnoreCooldown {
                    primary_issue_number,
                    ..
                }
                | PublicIssueDedupeDecision::IgnoreTombstoned {
                    primary_issue_number,
                }
                | PublicIssueDedupeDecision::IgnoreClosed {
                    primary_issue_number,
                } => Ok(IngestPublicIssueOutput {
                    dedupe_key,
                    primary_issue_number: Some(*primary_issue_number),
                    decision,
                    created_issue: false,
                    appended_supplement: false,
                }),
            }
        })
    }

    fn prepare_public_release_tree<'a>(
        &'a self,
        input: PreparePublicReleaseTreeInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PreparePublicReleaseTreeOutput, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            let tag = SemverReleaseTag::parse(&input.tag).ok_or_else(|| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "invalid SemVer release tag '{}'; expected vMAJOR.MINOR.PATCH",
                    input.tag
                ))))
            })?;
            let (project, sanitization) = self.load_project_and_sanitization(&input.project_id)?;
            let pub_repo_entry = project.public_release_repo().unwrap().clone();

            let (primary_url, primary_is_local) =
                self.resolve_remote_url(&input.primary_owner, &input.primary_repo);
            let primary_auth = if primary_is_local {
                GitAuth::None
            } else {
                match self
                    .cfg
                    .github
                    .mint_git_write_token(&input.primary_owner, &input.primary_repo)
                    .await
                {
                    Ok(tok) => GitAuth::https_bearer_token(tok.as_str()),
                    Err(_) => GitAuth::None,
                }
            };

            let (public_url, public_is_local) =
                self.resolve_remote_url(&pub_repo_entry.owner, &pub_repo_entry.name);
            let public_auth = if public_is_local {
                GitAuth::None
            } else {
                self.resolve_zero_bot_public_git_auth(false)
                    .unwrap_or(GitAuth::None)
            };

            let state_dir = self.cfg.state_dir.clone();
            let primary_owner = input.primary_owner.clone();
            let primary_repo = input.primary_repo.clone();
            let public_owner = pub_repo_entry.owner.clone();
            let public_repo = pub_repo_entry.name.clone();
            let max_project_timeout = project.max_timeout_minutes;

            tokio::task::spawn_blocking(move || {
                let mirrors = BareMirrorStore::in_state_dir(&state_dir);

                // 1. Sync `primary` bare mirror including tags and resolve `<vX.Y.Z>`.
                mirrors
                    .sync_repo(&MirrorSyncRequest {
                        owner: primary_owner.clone(),
                        repo: primary_repo.clone(),
                        remote_url: primary_url,
                        auth: primary_auth,
                        extra_refspecs: vec![
                            "+refs/tags/*:refs/tags/*".into(),
                            "+refs/heads/*:refs/heads/*".into(),
                        ],
                        target_rev: Some(format!("refs/tags/{}", tag.tag())),
                    })
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!(
                                "failed to sync primary mirror {primary_owner}/{primary_repo} for tag '{}': {e}",
                                tag.tag()
                            ),
                        )))
                    })?;

                let primary_tag_sha = mirrors
                    .resolve_commit_sha(
                        &primary_owner,
                        &primary_repo,
                        &format!("refs/tags/{}^{{commit}}", tag.tag()),
                    )
                    .or_else(|_| {
                        mirrors.resolve_commit_sha(&primary_owner, &primary_repo, tag.tag())
                    })
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!("tag '{}' not found on primary: {e}", tag.tag()),
                        )))
                    })?;

                let primary_repo_cfg = mirrors
                    .read_blob(&primary_owner, &primary_repo, &primary_tag_sha, ".tsf.toml")
                    .ok()
                    .flatten()
                    .and_then(|b| String::from_utf8(b).ok())
                    .and_then(|s| RepoConfig::from_toml_str(&s).ok());
                let primary_pool = primary_repo_cfg
                    .as_ref()
                    .map(|c| c.runner.pool)
                    .unwrap_or(RunnerPool::LinuxStandard);
                let timeout_minutes = primary_repo_cfg
                    .as_ref()
                    .map(|c| c.runner.timeout_minutes.min(max_project_timeout))
                    .unwrap_or(max_project_timeout);

                // 2. Sync `public_release` bare mirror with zero-bot auth and read `main`.
                let primary_mirror_path =
                    mirrors.repo_mirror_path(&primary_owner, &primary_repo).map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            e.to_string(),
                        )))
                    })?;

                let public_mirror_path =
                    mirrors.repo_mirror_path(&public_owner, &public_repo).map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            e.to_string(),
                        )))
                    })?;
                let _ = mirrors.sync_repo(&MirrorSyncRequest {
                    owner: public_owner.clone(),
                    repo: public_repo.clone(),
                    remote_url: public_url.clone(),
                    auth: public_auth,
                    extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
                    target_rev: None,
                });
                if !public_mirror_path.exists() {
                    ensure_empty_bare_mirror(&public_mirror_path, &public_url)?;
                }

                let public_base_branch = "main".to_string();
                let public_base_sha = mirrors
                    .resolve_commit_sha(
                        &public_owner,
                        &public_repo,
                        &format!("refs/heads/{public_base_branch}"),
                    )
                    .ok();

                let (existing_public_files, public_exec_paths) = match &public_base_sha {
                    Some(sha) => read_git_tree_files(&public_mirror_path, sha)?,
                    None => (BTreeMap::new(), BTreeSet::new()),
                };

                // 3. Layer-1 whitelist merge (`include_paths` from primary + `public_owned_paths`
                //    preserved) + declarative `asset_copies` (with symlink escape rejection &
                //    optional PNG metadata stripping).
                let (merged_files, exec_paths) = build_sanitized_layer1_tree(
                    &primary_mirror_path,
                    tag.tag(),
                    &existing_public_files,
                    &public_exec_paths,
                    &sanitization,
                )?;

                let extracted_paths: Vec<String> = merged_files.keys().cloned().collect();
                let pre_agent_tree =
                    write_files_as_git_tree(&public_mirror_path, &merged_files, &exec_paths)?;
                let pre_agent_sha = write_local_staging_commit(
                    &public_mirror_path,
                    &pre_agent_tree,
                    public_base_sha.as_deref(),
                    &format!("Prepare public release {}\n", tag.version()),
                )?;
                update_git_ref(
                    &public_mirror_path,
                    &format!("refs/tsf-public-prep/{}", tag.tag()),
                    &pre_agent_sha,
                )?;

                let system_prompt = build_public_release_system_prompt(
                    &public_owner,
                    &public_repo,
                    &tag,
                    &sanitization.public_owned_paths,
                    &sanitization.forbidden_patterns,
                );
                let prompt_packet_md = build_public_release_prompt_packet(
                    &public_owner,
                    &public_repo,
                    &tag,
                    &extracted_paths,
                    &sanitization.public_owned_paths,
                );

                Ok(PreparePublicReleaseTreeOutput {
                    public_owner,
                    public_repo,
                    public_base_branch,
                    public_base_sha,
                    primary_tag_sha,
                    pre_agent_sha,
                    primary_pool,
                    timeout_minutes,
                    public_owned_paths: sanitization.public_owned_paths,
                    system_prompt,
                    prompt_packet_md,
                })
            })
            .await
            .map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "prepare_public_release_tree task panicked: {e}"
                ))))
            })?
        })
    }

    fn stage_and_scan_public_release<'a>(
        &'a self,
        input: StageAndScanPublicReleaseInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<StageAndScanPublicReleaseOutput, ActivityError>> + Send + 'a,
        >,
    > {
        Box::pin(async move {
            let tag = SemverReleaseTag::parse(&input.tag).ok_or_else(|| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "invalid SemVer tag '{}'",
                    input.tag
                ))))
            })?;
            let (project, sanitization) = self.load_project_and_sanitization(&input.project_id)?;
            let state_dir = self.cfg.state_dir.clone();
            let ledger = Arc::clone(&self.cfg.ledger);

            tokio::task::spawn_blocking(move || {
                let mirrors = BareMirrorStore::in_state_dir(&state_dir);

                // If a non-cancelled/non-failed staged release candidate exists in `runs-ledger.db`
                // for `(project_id, version)`, fail closed unless the peeled primary tag commit SHA
                // matches the TestFlight-QA'd candidate's `source_sha` (Spec §4.1 / §4.5).
                let staged_candidate = {
                    let guard = ledger.lock().expect("poisoned RunsLedger mutex");
                    guard
                        .latest_release_staging_record(&input.project_id, tag.version())
                        .map_err(|e| {
                            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                                format!(
                                    "fail-closed stage_and_scan_public_release: failed to query release_staging_records for ({}, {}): {e}",
                                    input.project_id,
                                    tag.version()
                                ),
                            )))
                        })?
                };
                if let Some(row) = staged_candidate
                    && !matches!(row.state.as_str(), "cancelled" | "failed")
                {
                    let primary_repo = project.primary_repo().ok_or_else(|| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!(
                                "fail-closed stage_and_scan_public_release: project '{}' has no primary repository to verify staged candidate '{}'",
                                input.project_id, row.candidate_id
                            ),
                        )))
                    })?;
                    let peeled_tag_sha = mirrors
                        .resolve_commit_sha(
                            &primary_repo.owner,
                            &primary_repo.name,
                            &format!("refs/tags/{}^{{commit}}", tag.tag()),
                        )
                        .or_else(|_| {
                            mirrors.resolve_commit_sha(
                                &primary_repo.owner,
                                &primary_repo.name,
                                tag.tag(),
                            )
                        })
                        .map_err(|e| {
                            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                                format!(
                                    "fail-closed stage_and_scan_public_release: unable to peel primary tag '{}' on {}/{} to verify staged candidate '{}' (source_sha {}): {e}",
                                    tag.tag(),
                                    primary_repo.owner,
                                    primary_repo.name,
                                    row.candidate_id,
                                    row.source_sha
                                ),
                            )))
                        })?;
                    let expected_source_sha = row.source_sha.trim();
                    if expected_source_sha.is_empty()
                        || peeled_tag_sha.trim() != expected_source_sha
                    {
                        return Err(ActivityError::Application(Box::new(
                            ApplicationFailure::non_retryable(format!(
                                "fail-closed stage_and_scan_public_release: primary tag '{}' peeled to {} on {}/{}, which does not match staged TestFlight candidate '{}' (state='{}', source_sha={})",
                                tag.tag(),
                                peeled_tag_sha.trim(),
                                primary_repo.owner,
                                primary_repo.name,
                                row.candidate_id,
                                row.state,
                                expected_source_sha
                            )),
                        )));
                    }
                }

                let public_mirror_path = mirrors
                    .repo_mirror_path(&input.public_owner, &input.public_repo)
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            e.to_string(),
                        )))
                    })?;

                let mut candidate_commit = input.pre_agent_sha.clone();
                let mut agent_commit_messages = Vec::new();

                if let Some(bundle_str) = &input.agent_bundle_path {
                    let bundle_path = PathBuf::from(bundle_str);
                    if bundle_path.exists() {
                        let staging_ref = format!(
                            "refs/tsf-staging/{}",
                            input
                                .agent_run_id
                                .map(|r| r.to_string())
                                .unwrap_or_else(|| tag.tag().to_string())
                        );
                        run_git_in_bare(
                            &public_mirror_path,
                            &[
                                "fetch",
                                "--quiet",
                                "--no-tags",
                                "--force",
                                bundle_path.to_str().unwrap_or_default(),
                                &format!("HEAD:{staging_ref}"),
                            ],
                        )?;

                        // Enforce strict `public_owned_paths` write scope on the host!
                        let diff_out = run_git_in_bare(
                            &public_mirror_path,
                            &[
                                "diff",
                                "--name-only",
                                &format!("{}..{staging_ref}", input.pre_agent_sha),
                            ],
                        )?;
                        let changed_paths: Vec<String> = diff_out
                            .lines()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .collect();

                        if let Err(errs) = validate_allowed_write_paths(
                            &changed_paths,
                            &sanitization.public_owned_paths,
                        ) {
                            let _ = delete_git_ref(&public_mirror_path, &staging_ref);
                            return Ok(StageAndScanPublicReleaseOutput {
                                passed: false,
                                fault_code: Some(FaultCode::ForbiddenPath),
                                fault_detail: Some(errs.join("; ")),
                                candidate_check_sha: String::new(),
                                final_tree_sha: String::new(),
                                pr_title: String::new(),
                                pr_body: String::new(),
                            });
                        }

                        let log_msgs = run_git_in_bare(
                            &public_mirror_path,
                            &[
                                "log",
                                "--format=%B",
                                &format!("{}..{staging_ref}", input.pre_agent_sha),
                            ],
                        )?;
                        if !log_msgs.trim().is_empty() {
                            agent_commit_messages.push(log_msgs);
                        }

                        candidate_commit = run_git_in_bare(
                            &public_mirror_path,
                            &["rev-parse", &staging_ref],
                        )?
                        .trim()
                        .to_string();
                        let _ = delete_git_ref(&public_mirror_path, &staging_ref);
                    }
                }

                let final_tree_sha = run_git_in_bare(
                    &public_mirror_path,
                    &["rev-parse", &format!("{candidate_commit}^{{tree}}")],
                )?
                .trim()
                .to_string();
                let (staged_files, _) = read_git_tree_files(&public_mirror_path, &candidate_commit)?;

                let pr_title = tag.release_pr_title();
                let pr_body = render_public_release_pr_body(&tag, input.proposal.as_ref());
                let release_commit_msg = format!("{pr_title}\n");
                let mut commit_messages = vec![release_commit_msg];
                commit_messages.extend(agent_commit_messages);

                // Layer-2 Fail-Closed `forbidden_patterns` Leak Scan (`PolicyStop:LeakScanRefused`).
                let leak_input = PublicLeakScanInput {
                    staged_files,
                    commit_messages,
                    pr_title: pr_title.clone(),
                    pr_body: pr_body.clone(),
                };
                if let Err(refusal) =
                    scan_public_release_for_leaks(&leak_input, &sanitization.forbidden_patterns)
                {
                    let detail = refusal
                        .findings
                        .iter()
                        .map(|f| f.detail.as_str())
                        .collect::<Vec<_>>()
                        .join("; ");
                    return Ok(StageAndScanPublicReleaseOutput {
                        passed: false,
                        fault_code: Some(refusal.fault_code),
                        fault_detail: Some(detail),
                        candidate_check_sha: String::new(),
                        final_tree_sha: String::new(),
                        pr_title: String::new(),
                        pr_body: String::new(),
                    });
                }

                // Write local-only `candidate_check_sha` for clean-room public `Check` (zero GitHub push yet!).
                let candidate_check_sha = write_local_staging_commit(
                    &public_mirror_path,
                    &final_tree_sha,
                    input.public_base_sha.as_deref(),
                    &format!("{pr_title}\n"),
                )?;
                update_git_ref(
                    &public_mirror_path,
                    &format!("refs/tsf-public-candidate/{}", tag.tag()),
                    &candidate_check_sha,
                )?;

                Ok(StageAndScanPublicReleaseOutput {
                    passed: true,
                    fault_code: None,
                    fault_detail: None,
                    candidate_check_sha,
                    final_tree_sha,
                    pr_title,
                    pr_body,
                })
            })
            .await
            .map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "stage_and_scan_public_release task panicked: {e}"
                ))))
            })?
        })
    }

    fn publish_public_release_pr<'a>(
        &'a self,
        input: PublishPublicReleasePrInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PublishPublicReleasePrOutput, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            let tag = SemverReleaseTag::parse(&input.tag).ok_or_else(|| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "invalid SemVer tag '{}'",
                    input.tag
                ))))
            })?;
            let (_, sanitization) = self.load_project_and_sanitization(&input.project_id)?;
            let signer = self.load_signer()?;
            let (public_url, is_local) =
                self.resolve_remote_url(&input.public_owner, &input.public_repo);
            let public_auth = self.resolve_zero_bot_public_git_auth(is_local)?;
            let git_host = self.git_host();

            let state_dir = self.cfg.state_dir.clone();
            let committer_name = self.cfg.committer_name.clone();
            let committer_email = self.cfg.committer_email.clone();
            let ledger = Arc::clone(&self.cfg.ledger);

            tokio::task::spawn_blocking(move || {
                let mirrors = BareMirrorStore::in_state_dir(&state_dir);
                let public_mirror_path = mirrors
                    .repo_mirror_path(&input.public_owner, &input.public_repo)
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            e.to_string(),
                        )))
                    })?;

                // Defense-in-depth re-scan of final tree + commit message + PR prose before signing & pushing.
                let (staged_files, _) =
                    read_git_tree_files(&public_mirror_path, &input.final_tree_sha)?;
                let commit_message = format!("{}\n", input.pr_title);
                if let Err(refusal) = scan_public_release_for_leaks(
                    &PublicLeakScanInput {
                        staged_files,
                        commit_messages: vec![commit_message.clone()],
                        pr_title: input.pr_title.clone(),
                        pr_body: input.pr_body.clone(),
                    },
                    &sanitization.forbidden_patterns,
                ) {
                    return Err(ActivityError::Application(Box::new(
                        ApplicationFailure::builder(format!(
                            "defense-in-depth leak scan refused: {:?}",
                            refusal.findings
                        ))
                        .type_name(FaultCode::LeakScanRefused.as_str().to_string())
                        .non_retryable(true)
                        .build(),
                    )));
                }

                // Author ONE single disconnected `mikeacjones`-SSH-signed commit (zero shared git
                // ancestry with `primary`!).
                let now_secs = current_unix_secs() as i64;
                let parents: Vec<String> = input.public_base_sha.iter().cloned().collect();
                let signed_head_sha = signer
                    .write_signed_commit(
                        &public_mirror_path,
                        &CommitMetadata {
                            tree: input.final_tree_sha.clone(),
                            parents,
                            author_name: committer_name.clone(),
                            author_email: committer_email.clone(),
                            author_timestamp_secs: now_secs,
                            author_tz: "+0000".into(),
                            committer_name,
                            committer_email,
                            committer_timestamp_secs: now_secs,
                            committer_tz: "+0000".into(),
                            message: commit_message,
                        },
                    )
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!("failed to SSH-sign public release commit: {e}"),
                        )))
                    })?;

                let branch_name = tag.release_branch_name();
                let target_ref = format!("refs/heads/{branch_name}");
                let expected_remote_sha = resolve_expected_remote_release_tip(
                    &public_mirror_path,
                    &ledger,
                    &input.project_id,
                    &tag,
                );
                update_git_ref(&public_mirror_path, &target_ref, &signed_head_sha)?;
                push_ref_cas_zero_bot(
                    &public_mirror_path,
                    &public_url,
                    &public_auth,
                    is_local,
                    &signed_head_sha,
                    &target_ref,
                    expected_remote_sha.as_deref(),
                )?;
                update_git_ref(
                    &public_mirror_path,
                    &format!("refs/tsf-public-published/{}", tag.tag()),
                    &signed_head_sha,
                )?;

                let (pr_number, pr_url) = git_host
                    .ensure_release_pull_request(
                        &input.public_owner,
                        &input.public_repo,
                        &input.public_base_branch,
                        &branch_name,
                        &input.pr_title,
                        &input.pr_body,
                    )
                    .map_err(|e| {
                        ActivityError::Application(Box::new(
                            ApplicationFailure::builder(e)
                                .type_name(FaultCode::NetworkBlip.as_str().to_string())
                                .build(),
                        ))
                    })?;

                let event_id = {
                    let guard = ledger.lock().expect("poisoned RunsLedger mutex");
                    guard
                        .append_event(&EventInsert {
                            project_id: input.project_id.clone(),
                            channel_path: format!("{}/prs", input.project_id),
                            thread_id: input.workitem_id.clone(),
                            workitem_id: Some(input.workitem_id.clone()),
                            run_ulid: input.run_id.map(|r| r.to_string()),
                            block_schema: "release-gate@1".into(),
                            actionable: true,
                            prompt_rev: None,
                            issue_body_sha256: None,
                            payload_json: json!({
                                "tag": tag.tag(),
                                "version": tag.version(),
                                "public_repo": format!("{}/{}", input.public_owner, input.public_repo),
                                "pr_number": pr_number,
                                "pr_url": pr_url,
                                "head_sha": signed_head_sha,
                                "public_tree_sha": input.final_tree_sha,
                                "branch": branch_name,
                                "stage": "awaiting_human_merge",
                            })
                            .to_string(),
                            created_at_ms: current_unix_ms(),
                        })
                        .map_err(|e| {
                            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                                format!("failed to append release-gate@1 event: {e}"),
                            )))
                        })?
                };

                Ok(PublishPublicReleasePrOutput {
                    branch_name,
                    signed_head_sha,
                    pr_number,
                    pr_url,
                    release_gate_event_id: event_id,
                })
            })
            .await
            .map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "publish_public_release_pr task panicked: {e}"
                ))))
            })?
        })
    }

    fn finalize_public_release<'a>(
        &'a self,
        input: FinalizePublicReleaseInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<FinalizePublicReleaseOutput, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            let tag = SemverReleaseTag::parse(&input.tag).ok_or_else(|| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "invalid SemVer tag '{}'",
                    input.tag
                ))))
            })?;
            let (_, sanitization) = self.load_project_and_sanitization(&input.project_id)?;
            let (public_url, is_local) =
                self.resolve_remote_url(&input.public_owner, &input.public_repo);
            let public_auth = self.resolve_zero_bot_public_git_auth(is_local)?;
            let git_host = self.git_host();

            let state_dir = self.cfg.state_dir.clone();
            let public_owner = input.public_owner.clone();
            let public_repo = input.public_repo.clone();
            let public_base_branch = input.public_base_branch.clone();
            let merge_sha_hint = input.merge_commit_sha.clone();
            let expected_tree_sha_hint = input.expected_tree_sha.clone();
            let release_notes = input.release_notes_md.clone();
            let tag_clone = tag.clone();
            let git_host_for_blocking = Arc::clone(&git_host);

            let (tagged_sha, release_url) = tokio::task::spawn_blocking(move || {
                // Fail-closed: NEVER fall back to `refs/heads/{public_base_branch}` if
                // `merge_commit_sha` is missing, empty, or fails to resolve (Spec §4.1).
                let raw_merge_sha = merge_sha_hint
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!(
                                "fail-closed finalize_public_release: missing explicit merge_commit_sha for {} on {public_owner}/{public_repo}; refusing to fall back to {public_base_branch} HEAD",
                                tag_clone.tag()
                            ),
                        )))
                    })?
                    .to_string();

                // Fail-closed: ALWAYS require an explicit non-empty `expected_tree_sha`
                // so tree verification can NEVER be skipped (Spec §4.1).
                let expected_tree_sha = expected_tree_sha_hint
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!(
                                "fail-closed finalize_public_release: missing explicit expected_tree_sha for {} on {public_owner}/{public_repo}; refusing to tag without tree verification",
                                tag_clone.tag()
                            ),
                        )))
                    })?
                    .to_string();

                let mirrors = BareMirrorStore::in_state_dir(&state_dir);
                mirrors
                    .sync_repo(&MirrorSyncRequest {
                        owner: public_owner.clone(),
                        repo: public_repo.clone(),
                        remote_url: public_url.clone(),
                        auth: public_auth.clone(),
                        extra_refspecs: vec![
                            "+refs/heads/*:refs/heads/*".into(),
                            "+refs/tags/*:refs/tags/*".into(),
                        ],
                        target_rev: None,
                    })
                    .map_err(|e| {
                        ActivityError::Application(Box::new(
                            ApplicationFailure::builder(format!(
                                "failed to sync public_release mirror before tagging: {e}"
                            ))
                            .type_name(FaultCode::NetworkBlip.as_str().to_string())
                            .build(),
                        ))
                    })?;

                let public_mirror_path = mirrors
                    .repo_mirror_path(&public_owner, &public_repo)
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            e.to_string(),
                        )))
                    })?;

                let target_sha = mirrors
                    .resolve_commit_sha(&public_owner, &public_repo, &raw_merge_sha)
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!(
                                "fail-closed finalize_public_release: merge_commit_sha '{raw_merge_sha}' could not be resolved on {public_owner}/{public_repo} (refusing fallback to {public_base_branch} HEAD): {e}"
                            ),
                        )))
                    })?;

                // Verify merged commit's tree strictly matches `expected_tree_sha` (Spec §4.1).
                let merged_tree_sha = run_git_in_bare(
                    &public_mirror_path,
                    &["rev-parse", &format!("{target_sha}^{{tree}}")],
                )?
                .trim()
                .to_string();
                if merged_tree_sha != expected_tree_sha {
                    return Err(ActivityError::Application(Box::new(
                        ApplicationFailure::non_retryable(format!(
                            "fail-closed finalize_public_release: merged commit {target_sha} tree {merged_tree_sha} does not match expected staged public_tree_sha {expected_tree_sha} for {}",
                            tag_clone.tag()
                        )),
                    )));
                }

                // Idempotently push immutable tag `refs/tags/<vX.Y.Z>` under `tsf-immutable-tags`,
                // failing closed if the remote tag already points to a different commit.
                let tag_ref = format!("refs/tags/{}", tag_clone.tag());
                match ls_remote_ref_sha(&public_mirror_path, &public_url, &public_auth, is_local, &tag_ref) {
                    Some(existing) if existing == target_sha => {}
                    Some(existing) => {
                        return Err(ActivityError::Application(Box::new(
                            ApplicationFailure::non_retryable(format!(
                                "fail-closed finalize_public_release: remote tag {tag_ref} already points to {existing}, expected {target_sha}"
                            )),
                        )));
                    }
                    None => {
                        push_ref_zero_bot(
                            &public_mirror_path,
                            &public_url,
                            &public_auth,
                            is_local,
                            &format!("{target_sha}:{tag_ref}"),
                        )?;
                    }
                }

                let release_url = git_host_for_blocking
                    .ensure_github_release(
                        &public_owner,
                        &public_repo,
                        tag_clone.tag(),
                        &release_notes,
                    )
                    .map_err(|e| {
                        ActivityError::Application(Box::new(
                            ApplicationFailure::builder(e)
                                .type_name(FaultCode::NetworkBlip.as_str().to_string())
                                .build(),
                        ))
                    })?;

                Ok::<(String, String), ActivityError>((target_sha, release_url))
            })
            .await
            .map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "finalize_public_release blocking task panicked: {e}"
                ))))
            })??;

            // Verify HTTP `200` across every configured `public_pages_urls` endpoint (`#45` AC 3).
            let verified_pages_urls = git_host
                .verify_public_pages_urls(&sanitization.public_pages_urls)
                .await
                .map_err(|err| {
                    ActivityError::Application(Box::new(
                        ApplicationFailure::builder(format!(
                            "public_pages_urls HTTP 200 assertion failed: {err}"
                        ))
                        .type_name(FaultCode::NetworkBlip.as_str().to_string())
                        .build(),
                    ))
                })?;

            {
                let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                let _ = guard.append_event(&EventInsert {
                    project_id: input.project_id.clone(),
                    channel_path: format!("{}/prs", input.project_id),
                    thread_id: input.workitem_id.clone(),
                    workitem_id: Some(input.workitem_id),
                    run_ulid: None,
                    block_schema: "release-gate@1".into(),
                    actionable: false,
                    prompt_rev: None,
                    issue_body_sha256: None,
                    payload_json: json!({
                        "tag": tag.tag(),
                        "version": tag.version(),
                        "public_repo": format!("{}/{}", input.public_owner, input.public_repo),
                        "pr_number": input.pr_number,
                        "tagged_sha": tagged_sha,
                        "release_url": release_url,
                        "verified_pages_urls": verified_pages_urls,
                        "stage": "released",
                    })
                    .to_string(),
                    created_at_ms: current_unix_ms(),
                });
            }

            Ok(FinalizePublicReleaseOutput {
                tagged_sha,
                release_url,
                verified_pages_urls,
            })
        })
    }
}

// ── Pure-Git Bare-Mirror Helpers (Zero Host Worktrees, Zero Bot Footprint) ─────────────

fn run_git_in_bare(mirror_path: &Path, args: &[&str]) -> Result<String, ActivityError> {
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_path)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "failed to spawn git {:?}: {e}",
                args
            ))))
        })?;
    if !out.status.success() {
        return Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(format!(
                "git {:?} failed in {}: {}",
                args,
                mirror_path.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            )),
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn ensure_empty_bare_mirror(mirror_path: &Path, remote_url: &str) -> Result<(), ActivityError> {
    if let Some(parent) = mirror_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    run_git_in_bare(
        mirror_path,
        &[
            "init",
            "--bare",
            "--initial-branch=main",
            mirror_path.to_str().unwrap_or_default(),
        ],
    )?;
    let _ = run_git_in_bare(mirror_path, &["remote", "add", "origin", remote_url]);
    Ok(())
}

struct ScopedTempDir(PathBuf);

impl ScopedTempDir {
    fn new(prefix: &str) -> Result<Self, ActivityError> {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "tsf-{prefix}-{}-{}-{seq}",
            std::process::id(),
            current_unix_ms()
        ));
        fs::create_dir_all(&dir).map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "mkdir temp dir failed: {e}"
            ))))
        })?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

type ExtractedTreeFiles = (BTreeMap<String, Vec<u8>>, BTreeSet<String>);

fn forbidden_path_error(msg: impl Into<String>) -> ActivityError {
    ActivityError::Application(Box::new(
        ApplicationFailure::builder(msg.into())
            .type_name(FaultCode::ForbiddenPath.as_str().to_string())
            .non_retryable(true)
            .build(),
    ))
}

/// Strip ancillary metadata chunks (`tEXt`, `zTXt`, `iTXt`, `eXIf`, `tIME`, etc.) from a PNG
/// image while preserving critical chunks (`IHDR`, `PLTE`, `IDAT`, `IEND`) and essential
/// rendering chunks (`tRNS`, `sRGB`, `gAMA`, `cHRM`, `pHYs`). Returns the input unchanged if it
/// is not a valid PNG (Spec §4.1).
pub fn strip_png_ancillary_metadata(bytes: &[u8]) -> Vec<u8> {
    const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    if bytes.len() < PNG_SIG.len() || bytes[..8] != PNG_SIG {
        return bytes.to_vec();
    }

    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&PNG_SIG);

    let mut pos = 8usize;
    let mut saw_iend = false;
    while pos + 12 <= bytes.len() {
        let len = u32::from_be_bytes([
            bytes[pos],
            bytes[pos + 1],
            bytes[pos + 2],
            bytes[pos + 3],
        ]) as usize;
        let chunk_type = &bytes[pos + 4..pos + 8];
        let Some(chunk_end) = pos.checked_add(12).and_then(|v| v.checked_add(len)) else {
            return bytes.to_vec();
        };
        if chunk_end > bytes.len() {
            return bytes.to_vec();
        }

        let is_critical = (chunk_type[0] & 0x20) == 0;
        let is_safe_rendering = matches!(
            chunk_type,
            b"tRNS" | b"sRGB" | b"gAMA" | b"cHRM" | b"pHYs"
        );
        if is_critical || is_safe_rendering {
            out.extend_from_slice(&bytes[pos..chunk_end]);
        }
        pos = chunk_end;
        if chunk_type == b"IEND" {
            saw_iend = true;
            break;
        }
    }

    if saw_iend {
        out
    } else {
        bytes.to_vec()
    }
}

/// Normalize a path lexically (resolving `.` and `..`) without hitting the filesystem so even
/// dangling escaping symlinks are rejected fail-closed.
fn normalize_lexical_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

/// Reject any symlink whose target is absolute or resolves outside `canon_root` (`PolicyStop:ForbiddenPath`).
fn verify_symlink_within_root(canon_root: &Path, symlink_path: &Path) -> Result<(), ActivityError> {
    let target = fs::read_link(symlink_path).map_err(|e| {
        forbidden_path_error(format!(
            "ForbiddenPath: failed to inspect symlink '{}': {e}",
            symlink_path.display()
        ))
    })?;
    if target.is_absolute() {
        return Err(forbidden_path_error(format!(
            "ForbiddenPath: symlink '{}' targets absolute path '{}' outside extraction root",
            symlink_path.display(),
            target.display()
        )));
    }
    let parent = symlink_path.parent().unwrap_or(canon_root);
    let canon_parent = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    let lexical = normalize_lexical_path(&canon_parent.join(&target));
    if !lexical.starts_with(canon_root) {
        return Err(forbidden_path_error(format!(
            "ForbiddenPath: symlink '{}' escapes extraction root via '{}'",
            symlink_path.display(),
            target.display()
        )));
    }
    if let Ok(resolved) = fs::canonicalize(symlink_path)
        && !resolved.starts_with(canon_root)
    {
        return Err(forbidden_path_error(format!(
            "ForbiddenPath: canonical symlink '{}' resolves to '{}' outside extraction root",
            symlink_path.display(),
            resolved.display()
        )));
    }
    Ok(())
}

fn validate_safe_relative_posix_path(raw: &str, label: &str) -> Result<String, ActivityError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed != raw
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.starts_with('~')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(forbidden_path_error(format!(
            "ForbiddenPath: invalid {label} path '{raw}' in asset_copies"
        )));
    }
    if trimmed
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(forbidden_path_error(format!(
            "ForbiddenPath: {label} path '{raw}' contains unsafe path segments"
        )));
    }
    Ok(trimmed.to_string())
}

/// Execute declarative Layer-1 `asset_copies` (`src -> dst`) from `extract_root` into `merged_files`,
/// rejecting any symlinks or path escapes via canonicalize/prefix checks (`PolicyStop:ForbiddenPath`)
/// and stripping PNG ancillary metadata when `strip_png_metadata == true` (Spec §4.1).
pub fn apply_layer1_asset_copies(
    extract_root: &Path,
    asset_copies: &[PublicAssetCopy],
    merged_files: &mut BTreeMap<String, Vec<u8>>,
    exec_paths: &mut BTreeSet<String>,
) -> Result<(), ActivityError> {
    if asset_copies.is_empty() {
        return Ok(());
    }
    let canon_root = fs::canonicalize(extract_root).map_err(|e| {
        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
            "failed to canonicalize extraction root '{}': {e}",
            extract_root.display()
        ))))
    })?;

    for copy in asset_copies {
        let src_rel = validate_safe_relative_posix_path(&copy.src, "asset_copies.src")?;
        let dst_rel = validate_safe_relative_posix_path(&copy.dst, "asset_copies.dst")?;

        // Walk every component of `src_rel` via `symlink_metadata` so intermediate or leaf
        // symlinks (including dangling symlinks or symlinks to private files like `.tsf.toml`)
        // are rejected fail-closed before reading any bytes.
        let mut cursor = canon_root.clone();
        let mut missing = false;
        for seg in src_rel.split('/') {
            cursor.push(seg);
            match fs::symlink_metadata(&cursor) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(forbidden_path_error(format!(
                            "ForbiddenPath: asset_copies source '{}' traverses symlink '{}'",
                            copy.src,
                            cursor.display()
                        )));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    missing = true;
                    break;
                }
                Err(e) => {
                    return Err(ActivityError::Application(Box::new(
                        ApplicationFailure::non_retryable(format!(
                            "failed to stat asset_copies source '{}': {e}",
                            cursor.display()
                        )),
                    )));
                }
            }
        }
        if missing {
            continue;
        }

        let canon_src = fs::canonicalize(&cursor).map_err(|e| {
            forbidden_path_error(format!(
                "ForbiddenPath: failed to canonicalize asset_copies source '{}': {e}",
                copy.src
            ))
        })?;
        if !canon_src.starts_with(&canon_root) {
            return Err(forbidden_path_error(format!(
                "ForbiddenPath: asset_copies source '{}' resolves outside extraction root",
                copy.src
            )));
        }

        let meta = fs::symlink_metadata(&canon_src).map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e.to_string())))
        })?;
        if meta.file_type().is_symlink() {
            return Err(forbidden_path_error(format!(
                "ForbiddenPath: asset_copies source '{}' must not be a symlink",
                copy.src
            )));
        }

        if meta.is_file() {
            let mut bytes = fs::read(&canon_src).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                    e.to_string(),
                )))
            })?;
            if copy.strip_png_metadata && dst_rel.to_ascii_lowercase().ends_with(".png") {
                bytes = strip_png_ancillary_metadata(&bytes);
            }
            if (meta.permissions().mode() & 0o111) != 0 {
                exec_paths.insert(dst_rel.clone());
            } else {
                exec_paths.remove(&dst_rel);
            }
            merged_files.insert(dst_rel, bytes);
        } else if meta.is_dir() {
            copy_asset_dir_recursive(
                &canon_root,
                &canon_src,
                &canon_src,
                &dst_rel,
                copy.strip_png_metadata,
                merged_files,
                exec_paths,
            )?;
        }
    }
    Ok(())
}

fn copy_asset_dir_recursive(
    canon_root: &Path,
    canon_src_root: &Path,
    cur_dir: &Path,
    dst_prefix: &str,
    strip_png_metadata: bool,
    merged_files: &mut BTreeMap<String, Vec<u8>>,
    exec_paths: &mut BTreeSet<String>,
) -> Result<(), ActivityError> {
    let entries = fs::read_dir(cur_dir).map_err(|e| {
        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e.to_string())))
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e.to_string())))
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e.to_string())))
        })?;
        if meta.file_type().is_symlink() {
            return Err(forbidden_path_error(format!(
                "ForbiddenPath: symlink '{}' rejected inside asset_copies directory",
                path.display()
            )));
        }
        let canon_entry = fs::canonicalize(&path).map_err(|e| {
            forbidden_path_error(format!(
                "ForbiddenPath: failed to canonicalize asset '{}': {e}",
                path.display()
            ))
        })?;
        if !canon_entry.starts_with(canon_src_root) || !canon_entry.starts_with(canon_root) {
            return Err(forbidden_path_error(format!(
                "ForbiddenPath: asset '{}' escapes allowed extraction root",
                path.display()
            )));
        }

        if meta.is_dir() {
            copy_asset_dir_recursive(
                canon_root,
                canon_src_root,
                &canon_entry,
                dst_prefix,
                strip_png_metadata,
                merged_files,
                exec_paths,
            )?;
        } else if meta.is_file() {
            let rel = canon_entry
                .strip_prefix(canon_src_root)
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        e.to_string(),
                    )))
                })?
                .to_string_lossy()
                .replace('\\', "/");
            let dst_path = format!("{dst_prefix}/{rel}");
            let mut bytes = fs::read(&canon_entry).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                    e.to_string(),
                )))
            })?;
            if strip_png_metadata && dst_path.to_ascii_lowercase().ends_with(".png") {
                bytes = strip_png_ancillary_metadata(&bytes);
            }
            if (meta.permissions().mode() & 0o111) != 0 {
                exec_paths.insert(dst_path.clone());
            } else {
                exec_paths.remove(&dst_path);
            }
            merged_files.insert(dst_path, bytes);
        }
    }
    Ok(())
}

/// Extract `git archive --format=tar <rev>` from `primary` bare mirror, reject any escaping
/// symlinks, perform Layer-1 `include_paths` + `public_owned_paths` merge, and apply declarative
/// Layer-1 `asset_copies` (with symlink rejection & PNG metadata stripping).
fn build_sanitized_layer1_tree(
    primary_mirror_path: &Path,
    rev: &str,
    existing_public_files: &BTreeMap<String, Vec<u8>>,
    public_exec_paths: &BTreeSet<String>,
    sanitization: &PublicSanitizationConfig,
) -> Result<ExtractedTreeFiles, ActivityError> {
    let temp = ScopedTempDir::new("pub-archive")?;
    let tar_file = temp.path().join("archive.tar");
    let extract_dir = temp.path().join("extracted");
    fs::create_dir_all(&extract_dir).map_err(|e| {
        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e.to_string())))
    })?;

    run_git_in_bare(
        primary_mirror_path,
        &[
            "archive",
            "--format=tar",
            "-o",
            tar_file.to_str().unwrap_or_default(),
            rev,
        ],
    )?;

    let untar = Command::new("tar")
        .args([
            "-xf",
            tar_file.to_str().unwrap_or_default(),
            "-C",
            extract_dir.to_str().unwrap_or_default(),
        ])
        .output()
        .map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "tar -xf failed: {e}"
            ))))
        })?;
    if !untar.status.success() {
        return Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(format!(
                "tar -xf archive.tar failed: {}",
                String::from_utf8_lossy(&untar.stderr).trim()
            )),
        )));
    }

    let canon_root = fs::canonicalize(&extract_dir).map_err(|e| {
        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e.to_string())))
    })?;
    let mut primary_archive_files = BTreeMap::new();
    let mut primary_exec_paths = BTreeSet::new();
    collect_dir_files_recursive(
        &canon_root,
        &extract_dir,
        &extract_dir,
        &mut primary_archive_files,
        &mut primary_exec_paths,
    )?;

    let mut merged_files = merge_public_release_tree(
        &primary_archive_files,
        existing_public_files,
        &sanitization.include_paths,
        &sanitization.public_owned_paths,
    );
    let mut exec_paths = primary_exec_paths;
    for p in public_exec_paths {
        exec_paths.insert(p.clone());
    }

    apply_layer1_asset_copies(
        &extract_dir,
        &sanitization.asset_copies,
        &mut merged_files,
        &mut exec_paths,
    )?;

    Ok((merged_files, exec_paths))
}

fn collect_dir_files_recursive(
    canon_root: &Path,
    root: &Path,
    cur: &Path,
    files: &mut BTreeMap<String, Vec<u8>>,
    exec_paths: &mut BTreeSet<String>,
) -> Result<(), ActivityError> {
    let entries = fs::read_dir(cur).map_err(|e| {
        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e.to_string())))
    })?;
    for entry_res in entries {
        let entry = entry_res.map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e.to_string())))
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e.to_string())))
        })?;
        if meta.file_type().is_symlink() {
            // Reject any symlink escaping the extraction root fail-closed (`PolicyStop:ForbiddenPath`).
            verify_symlink_within_root(canon_root, &path)?;
            continue;
        }
        if meta.is_dir() {
            collect_dir_files_recursive(canon_root, root, &path, files, exec_paths)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        e.to_string(),
                    )))
                })?
                .to_string_lossy()
                .replace('\\', "/");
            let bytes = fs::read(&path).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                    e.to_string(),
                )))
            })?;
            if (meta.permissions().mode() & 0o111) != 0 {
                exec_paths.insert(rel.clone());
            }
            files.insert(rel, bytes);
        }
    }
    Ok(())
}

/// Read all regular files (and executable-bit flags) from a commit or tree SHA in a bare mirror.
fn read_git_tree_files(
    mirror_path: &Path,
    rev_or_tree: &str,
) -> Result<ExtractedTreeFiles, ActivityError> {
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_path)
        .args(["ls-tree", "-r", "-z", rev_or_tree])
        .output()
        .map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e.to_string())))
        })?;
    if !out.status.success() {
        return Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(format!(
                "git ls-tree {rev_or_tree} failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )),
        )));
    }

    let mut files = BTreeMap::new();
    let mut exec_paths = BTreeSet::new();
    for record in out.stdout.split(|&b| b == 0) {
        if record.is_empty() {
            continue;
        }
        let line = String::from_utf8_lossy(record);
        let Some((meta, rel_path)) = line.split_once('\t') else {
            continue;
        };
        let mut parts = meta.split_whitespace();
        let mode = parts.next().unwrap_or("");
        let kind = parts.next().unwrap_or("");
        let blob_sha = parts.next().unwrap_or("");
        if kind != "blob" || blob_sha.is_empty() {
            continue;
        }
        let blob_out = Command::new("git")
            .arg("--git-dir")
            .arg(mirror_path)
            .args(["cat-file", "blob", blob_sha])
            .output()
            .map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                    e.to_string(),
                )))
            })?;
        if !blob_out.status.success() {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!("git cat-file blob {blob_sha} failed")),
            )));
        }
        if mode == "100755" {
            exec_paths.insert(rel_path.to_string());
        }
        files.insert(rel_path.to_string(), blob_out.stdout);
    }
    Ok((files, exec_paths))
}

/// Write an arbitrary nested `BTreeMap<path, bytes>` file map into `mirror_path` using an
/// ephemeral `GIT_INDEX_FILE` (`git hash-object -w` + `git update-index` + `git write-tree`),
/// requiring zero git worktrees on the host.
fn write_files_as_git_tree(
    mirror_path: &Path,
    files: &BTreeMap<String, Vec<u8>>,
    exec_paths: &BTreeSet<String>,
) -> Result<String, ActivityError> {
    use std::io::Write as _;
    use std::process::Stdio;

    let temp_idx = ScopedTempDir::new("pub-idx")?;
    let index_file = temp_idx.path().join("index");

    let mut index_lines = String::new();
    for (rel_path, content) in files {
        let mut child = Command::new("git")
            .arg("--git-dir")
            .arg(mirror_path)
            .args(["hash-object", "-w", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                    e.to_string(),
                )))
            })?;
        child
            .stdin
            .take()
            .expect("stdin")
            .write_all(content)
            .map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                    e.to_string(),
                )))
            })?;
        let out = child.wait_with_output().map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e.to_string())))
        })?;
        if !out.status.success() {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "git hash-object failed for '{rel_path}': {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )),
            )));
        }
        let blob_sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let mode = if exec_paths.contains(rel_path) {
            "100755"
        } else {
            "100644"
        };
        index_lines.push_str(&format!("{mode} blob {blob_sha}\t{rel_path}\n"));
    }

    let mut upd = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_path)
        .args(["update-index", "--index-info"])
        .env("GIT_INDEX_FILE", &index_file)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e.to_string())))
        })?;
    upd.stdin
        .take()
        .expect("stdin")
        .write_all(index_lines.as_bytes())
        .map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e.to_string())))
        })?;
    let upd_out = upd.wait_with_output().map_err(|e| {
        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e.to_string())))
    })?;
    if !upd_out.status.success() {
        return Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(format!(
                "git update-index failed: {}",
                String::from_utf8_lossy(&upd_out.stderr).trim()
            )),
        )));
    }

    let wt_out = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_path)
        .arg("write-tree")
        .env("GIT_INDEX_FILE", &index_file)
        .output()
        .map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e.to_string())))
        })?;
    if !wt_out.status.success() {
        return Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(format!(
                "git write-tree failed: {}",
                String::from_utf8_lossy(&wt_out.stderr).trim()
            )),
        )));
    }
    Ok(String::from_utf8_lossy(&wt_out.stdout).trim().to_string())
}

fn write_local_staging_commit(
    mirror_path: &Path,
    tree_sha: &str,
    parent_sha: Option<&str>,
    message: &str,
) -> Result<String, ActivityError> {
    let mut cmd = Command::new("git");
    cmd.args(["-c", "commit.gpgsign=false"])
        .arg("--git-dir")
        .arg(mirror_path)
        .arg("commit-tree")
        .arg(tree_sha);
    if let Some(p) = parent_sha {
        cmd.args(["-p", p]);
    }
    cmd.args(["-m", message.trim()])
        .env("GIT_AUTHOR_NAME", "TSF Staging")
        .env("GIT_AUTHOR_EMAIL", "staging@localhost")
        .env("GIT_COMMITTER_NAME", "TSF Staging")
        .env("GIT_COMMITTER_EMAIL", "staging@localhost");
    let out = cmd.output().map_err(|e| {
        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e.to_string())))
    })?;
    if !out.status.success() {
        return Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(format!(
                "git commit-tree failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )),
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn update_git_ref(mirror_path: &Path, ref_name: &str, sha: &str) -> Result<(), ActivityError> {
    run_git_in_bare(mirror_path, &["update-ref", ref_name, sha]).map(|_| ())
}

fn delete_git_ref(mirror_path: &Path, ref_name: &str) -> Result<(), ActivityError> {
    run_git_in_bare(mirror_path, &["update-ref", "-d", ref_name]).map(|_| ())
}

fn configure_zero_bot_git_auth(cmd: &mut Command, auth: &GitAuth, is_local: bool) {
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    if is_local {
        cmd.env("GIT_ALLOW_PROTOCOL", "file");
    }
    if let GitAuth::HttpsBearerToken(token) = auth {
        // Basic auth with `x-access-token:<oauth_token>` via transient env config (never embedded in URLs).
        let basic = encode_basic_auth(&format!("x-access-token:{}", token.as_str()));
        cmd.env("GIT_CONFIG_COUNT", "1");
        cmd.env("GIT_CONFIG_KEY_0", "http.https://github.com/.extraheader");
        cmd.env("GIT_CONFIG_VALUE_0", format!("AUTHORIZATION: basic {basic}"));
    }
}

/// Resolve the last TSF-published tip SHA for `release/vX.Y.Z` so CAS `--force-with-lease`
/// refuses to clobber human commits pushed to the remote branch (`None` asserts ref non-existence).
fn resolve_expected_remote_release_tip(
    public_mirror_path: &Path,
    ledger: &Arc<Mutex<RunsLedger>>,
    project_id: &str,
    tag: &SemverReleaseTag,
) -> Option<String> {
    if let Ok(out) = run_git_in_bare(
        public_mirror_path,
        &[
            "rev-parse",
            "--verify",
            &format!("refs/tsf-public-published/{}", tag.tag()),
        ],
    ) {
        let sha = out.trim();
        if !sha.is_empty() {
            return Some(sha.to_string());
        }
    }
    let guard = ledger.lock().expect("poisoned RunsLedger mutex");
    if let Ok(Some(row)) = guard.latest_release_staging_record(project_id, tag.version())
        && let Some(head_sha) = row.public_head_sha
        && !head_sha.trim().is_empty()
    {
        return Some(head_sha);
    }
    None
}

/// Push `local_sha` to `target_ref` using atomic CAS `--force-with-lease=<target_ref>:<expected>`
/// (expecting ref non-existence when `expected_remote_sha` is `None`), refusing to overwrite
/// diverged human commits on `release/vX.Y.Z` (Spec §4.1).
fn push_ref_cas_zero_bot(
    mirror_path: &Path,
    remote_url: &str,
    auth: &GitAuth,
    is_local: bool,
    local_sha: &str,
    target_ref: &str,
    expected_remote_sha: Option<&str>,
) -> Result<(), ActivityError> {
    let expected = expected_remote_sha.unwrap_or("");
    let lease_arg = format!("--force-with-lease={target_ref}:{expected}");
    let refspec = format!("{local_sha}:{target_ref}");

    let mut cmd = Command::new("git");
    configure_zero_bot_git_auth(&mut cmd, auth, is_local);
    cmd.arg("--git-dir")
        .arg(mirror_path)
        .args(["push", "--quiet", &lease_arg, remote_url, &refspec]);
    let out = cmd.output().map_err(|e| {
        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
            "failed to spawn CAS git push: {e}"
        ))))
    })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let lower = stderr.to_ascii_lowercase();
        let is_cas_conflict = lower.contains("stale info")
            || lower.contains("rejected")
            || lower.contains("non-fast-forward")
            || lower.contains("fetch first")
            || lower.contains("already exists")
            || lower.contains("failed to push some refs");
        if is_cas_conflict {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "CAS push rejected ({lease_arg}): remote branch '{target_ref}' diverged from expected tip '{}'; refusing to overwrite human edits: {stderr}",
                    if expected.is_empty() { "<absent>" } else { expected }
                )),
            )));
        }
        return Err(ActivityError::Application(Box::new(
            ApplicationFailure::builder(format!("git push {lease_arg} {refspec} failed: {stderr}"))
                .type_name(FaultCode::NetworkBlip.as_str().to_string())
                .build(),
        )));
    }
    Ok(())
}

fn push_ref_zero_bot(
    mirror_path: &Path,
    remote_url: &str,
    auth: &GitAuth,
    is_local: bool,
    refspec: &str,
) -> Result<(), ActivityError> {
    let mut cmd = Command::new("git");
    configure_zero_bot_git_auth(&mut cmd, auth, is_local);
    cmd.arg("--git-dir")
        .arg(mirror_path)
        .args(["push", "--quiet", remote_url, refspec]);
    let out = cmd.output().map_err(|e| {
        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
            "failed to spawn git push: {e}"
        ))))
    })?;
    if !out.status.success() {
        return Err(ActivityError::Application(Box::new(
            ApplicationFailure::builder(format!(
                "git push {refspec} failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
            .type_name(FaultCode::NetworkBlip.as_str().to_string())
            .build(),
        )));
    }
    Ok(())
}

fn ls_remote_ref_sha(
    mirror_path: &Path,
    remote_url: &str,
    auth: &GitAuth,
    is_local: bool,
    ref_name: &str,
) -> Option<String> {
    let mut cmd = Command::new("git");
    configure_zero_bot_git_auth(&mut cmd, auth, is_local);
    cmd.arg("--git-dir")
        .arg(mirror_path)
        .args(["ls-remote", "--refs", remote_url, ref_name]);
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().next())
        .map(str::to_string)
}

fn encode_basic_auth(raw: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let input = raw.as_bytes();
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}
