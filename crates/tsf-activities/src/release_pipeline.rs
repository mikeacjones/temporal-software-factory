//! Generic factory-level library/SDK release pipeline executor driven by each repository's
//! declarative `[release]` configuration in host-owned `tsf.toml` (ADR-0026, Fix #67).
//!
//! Works uniformly across Blood, Zig, Rust, Go, SwiftPM, and other ecosystems:
//! 1. Deterministic preflight eligibility gate (green `PostMergeCheck`, green external CI, zero
//!    active `[self_healing]` quarantines, clean `[governance]` audit, monotonic SemVer, and
//!    channel approval policy).
//! 2. Pre-tag clean-room consumer smoke tests (`pre_tag_smoke_commands`) inside a disposable
//!    checkout before any tag is created.
//! 3. Per-project prebuilt binary/archive builds (`[[release.artifacts]]`) + host `SHA256SUMS.txt`.
//! 4. In-memory Ed25519 SSH-signed annotated tag (`vX.Y.Z`, attributed to the human operator,
//!    zero `tsf-factory[bot]` signatures) + idempotent GitHub Release + asset uploads.
//! 5. Post-tag live consumer smoke verification (`post_tag_smoke_commands`).

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::git_publish::{
    SignedTagPublishRequest, count_commits_since_tag_in_mirror, list_semver_tags_in_mirror,
    publish_signed_annotated_tag,
};
use tsf_adapters::github::{
    CreateGitHubReleaseRequest, GitHubAppClient, GitHubReleaseInfo, HumanSurface,
};
use tsf_adapters::keychain::SecretStore;
use tsf_adapters::ledger::{LibraryReleaseRow, RunsLedger};
use tsf_adapters::signing::SshCommitSigner;
use tsf_adapters::time::{current_unix_ms, current_unix_secs};
use tsf_policy::config::{ReleaseArtifactSpec, RepoConfig};
use tsf_policy::external_ci::{ExternalCiEvaluation, evaluate_external_ci};
use tsf_policy::governance::{GovernanceAuditInput, evaluate_governance_audit};
pub use tsf_policy::release_pipeline::ExecuteLibraryReleaseOutcome;
use tsf_policy::release_pipeline::{
    ReleaseEligibilityInput, ReleaseEligibilityOutcome, ReleaseProposal,
    evaluate_release_eligibility, render_release_notes_markdown, render_sha256sums,
};

struct ScratchDirGuard(PathBuf);

impl ScratchDirGuard {
    fn create() -> Result<Self, String> {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "tsf-release-{}-{}-{seq}",
            std::process::id(),
            current_unix_ms()
        ));
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("failed creating release scratch dir '{}': {e}", dir.display()))?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Result of running one clean-room smoke command or artifact build step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseStepOutput {
    pub exit_code: i32,
    pub combined_output: String,
    pub extracted_artifact_bytes: Option<Vec<u8>>,
}

/// Pluggable runner seam executing per-project smoke tests and prebuilt binary builds in an
/// isolated checkout of `target_sha` (production uses disposable Docker/local scratch checkouts;
/// unit tests use hermetic recorders).
pub trait ReleaseStepRunner: Send + Sync {
    #[allow(clippy::too_many_arguments)]
    fn run_release_command<'a>(
        &'a self,
        mirror_path: &'a Path,
        target_sha: &'a str,
        command: &'a str,
        env_vars: &'a BTreeMap<String, String>,
        extract_output_path: Option<&'a str>,
        artifact_spec: Option<&'a ReleaseArtifactSpec>,
    ) -> Pin<Box<dyn Future<Output = Result<ReleaseStepOutput, String>> + Send + 'a>>;
}

/// Default isolated scratch-checkout runner executing per-project smoke & artifact build commands
/// in an ephemeral temp directory cloned from the host bare mirror (cleaned up automatically on drop).
#[derive(Debug, Default)]
pub struct ScratchCheckoutReleaseRunner {
    /// Optional Docker image tag (e.g. `tsf-linux-runner@sha256:...`) for running commands inside
    /// an ephemeral Linux container when configured.
    pub docker_image: Option<String>,
}

impl ScratchCheckoutReleaseRunner {
    pub fn new(docker_image: Option<String>) -> Self {
        Self { docker_image }
    }
}

const RELEASE_CACHES_ENV_KEY: &str = "TSF_INTERNAL_RELEASE_CACHES";

fn parse_release_cache_names(raw: &str) -> Vec<tsf_policy::config::RunnerCache> {
    use tsf_policy::config::RunnerCache;
    raw.split(',')
        .filter_map(|part| match part.trim().to_ascii_lowercase().as_str() {
            "cargo" => Some(RunnerCache::Cargo),
            "sccache" => Some(RunnerCache::Sccache),
            "zig" => Some(RunnerCache::Zig),
            "blood" => Some(RunnerCache::Blood),
            "gomod" => Some(RunnerCache::Gomod),
            "pnpm" => Some(RunnerCache::Pnpm),
            "npm" => Some(RunnerCache::Npm),
            "uv" => Some(RunnerCache::Uv),
            "bundler" => Some(RunnerCache::Bundler),
            "swiftpm" => Some(RunnerCache::Swiftpm),
            _ => None,
        })
        .collect()
}

impl ReleaseStepRunner for ScratchCheckoutReleaseRunner {
    fn run_release_command<'a>(
        &'a self,
        mirror_path: &'a Path,
        target_sha: &'a str,
        command: &'a str,
        env_vars: &'a BTreeMap<String, String>,
        extract_output_path: Option<&'a str>,
        _artifact_spec: Option<&'a ReleaseArtifactSpec>,
    ) -> Pin<Box<dyn Future<Output = Result<ReleaseStepOutput, String>> + Send + 'a>> {
        Box::pin(async move {
            let tmp = ScratchDirGuard::create()?;
            let work = tmp.path().join("repo");
            let mirrors_dir = mirror_path.parent().unwrap_or(mirror_path);
            BareMirrorStore::new(mirrors_dir.to_path_buf())
                .materialize_checkout_with_submodules(mirror_path, target_sha, &work)
                .map_err(|e| format!("materialize release checkout {target_sha} failed: {e}"))?;

            let out = if let Some(ref image) = self.docker_image {
                let mut cmd = Command::new("docker");
                cmd.args(["run", "--rm", "-w", "/workspace/repo", "-v"]);
                cmd.arg(format!("{}:/workspace/repo", work.display()));
                let mut mounted_vols = std::collections::BTreeSet::new();
                for (k, v) in env_vars {
                    if k == tsf_adapters::runner::HOST_TOOLCHAINS_MOUNT_ENV_KEY {
                        let trimmed = v.trim();
                        if !trimmed.is_empty() && Path::new(trimmed).is_dir() {
                            cmd.arg("-v").arg(format!(
                                "{trimmed}:{}:ro",
                                tsf_policy::toolchain::GUEST_TOOLCHAINS_MOUNT_PATH
                            ));
                        }
                        continue;
                    }
                    if k == RELEASE_CACHES_ENV_KEY {
                        for cache in parse_release_cache_names(v) {
                            for &(vol_name, guest_path) in
                                tsf_adapters::runner::linux_cache_volume_mounts(cache)
                            {
                                if mounted_vols.insert(vol_name) {
                                    cmd.arg("-v").arg(format!("{vol_name}:{guest_path}"));
                                }
                            }
                        }
                        continue;
                    }
                    cmd.arg("-e").arg(format!("{k}={v}"));
                }
                cmd.arg(image);
                cmd.args(["bash", "-lc", command]);
                cmd.output()
                    .map_err(|e| format!("docker release step failed: {e}"))?
            } else {
                let mut cmd = Command::new("bash");
                cmd.args(["-lc", command]).current_dir(&work);
                for (k, v) in env_vars {
                    if k == tsf_adapters::runner::HOST_TOOLCHAINS_MOUNT_ENV_KEY
                        || k == RELEASE_CACHES_ENV_KEY
                    {
                        continue;
                    }
                    cmd.env(k, v);
                }
                cmd.output()
                    .map_err(|e| format!("bash release step failed: {e}"))?
            };

            let exit_code = out.status.code().unwrap_or(-1);
            let mut combined = String::from_utf8_lossy(&out.stdout).to_string();
            let stderr = String::from_utf8_lossy(&out.stderr);
            if !stderr.is_empty() {
                if !combined.is_empty() && !combined.ends_with('\n') {
                    combined.push('\n');
                }
                combined.push_str(&stderr);
            }

            let extracted_artifact_bytes = if exit_code == 0
                && let Some(rel_path) = extract_output_path
            {
                let full_path = work.join(rel_path.trim().trim_start_matches("./"));
                let bytes = std::fs::read(&full_path).map_err(|e| {
                    format!(
                        "release artifact '{rel_path}' was not produced at '{}': {e}",
                        full_path.display()
                    )
                })?;
                Some(bytes)
            } else {
                None
            };

            Ok(ReleaseStepOutput {
                exit_code,
                combined_output: combined,
                extracted_artifact_bytes,
            })
        })
    }
}

/// Pluggable GitHub Release & CI publication surface (implemented by [`GitHubAppClient`]).
pub trait LibraryReleaseGitHubSurface: Send + Sync {
    fn check_external_ci_green<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        head_sha: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>>;

    fn count_open_self_heal_issues<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<usize, String>> + Send + 'a>>;

    fn mint_tag_push_token<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<GitAuth, String>> + Send + 'a>>;

    fn create_or_get_release<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        req: &'a CreateGitHubReleaseRequest,
    ) -> Pin<Box<dyn Future<Output = Result<GitHubReleaseInfo, String>> + Send + 'a>>;

    fn upload_release_asset<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        upload_url_template: &'a str,
        asset_name: &'a str,
        content_type: &'a str,
        bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

    /// Transition a draft release to published (`draft: false`) after uploading all assets.
    /// Required so repositories with GitHub Immutable Releases seal the release atomically
    /// with all prebuilt archives and `SHA256SUMS.txt` attached (Fix #82).
    fn publish_release<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        release_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<GitHubReleaseInfo, String>> + Send + 'a>>;

    /// Open (or reuse an existing open) deduplicated `tsf:self-heal` + `tsf:ready` repair
    /// ticket when a pre-tag consumer smoke test or release artifact build fails (Fix #71).
    fn ensure_release_blocker_repair_issue<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _dedup_marker: &'a str,
        _title: &'a str,
        _body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<u64>, String>> + Send + 'a>> {
        Box::pin(async { Ok(None) })
    }
}

impl LibraryReleaseGitHubSurface for GitHubAppClient {
    fn check_external_ci_green<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        head_sha: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
        Box::pin(async move {
            let items = self
                .list_external_ci_checks_for_ref(owner, repo, head_sha)
                .await
                .map_err(|e| format!("list_external_ci_checks_for_ref failed: {e}"))?;
            let eval = evaluate_external_ci(&items);
            Ok(matches!(
                eval,
                ExternalCiEvaluation::AllGreen { .. } | ExternalCiEvaluation::NoExternalChecks
            ))
        })
    }

    fn count_open_self_heal_issues<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<usize, String>> + Send + 'a>> {
        Box::pin(async move {
            let issues = self
                .list_repo_issues_detailed(owner, repo)
                .await
                .map_err(|e| format!("list_repo_issues_detailed failed: {e}"))?;
            Ok(issues
                .iter()
                .filter(|i| {
                    i.state.eq_ignore_ascii_case("open")
                        && i.labels
                            .iter()
                            .any(|l| l.eq_ignore_ascii_case(tsf_policy::self_healing::SELF_HEAL_LABEL))
                })
                .count())
        })
    }

    fn mint_tag_push_token<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<GitAuth, String>> + Send + 'a>> {
        Box::pin(async move {
            let tok = self
                .mint_contents_write_token(owner, repo)
                .await
                .map_err(|e| format!("mint_contents_write_token failed: {e}"))?;
            Ok(GitAuth::HttpsBearerToken(tok))
        })
    }

    fn create_or_get_release<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        req: &'a CreateGitHubReleaseRequest,
    ) -> Pin<Box<dyn Future<Output = Result<GitHubReleaseInfo, String>> + Send + 'a>> {
        Box::pin(async move {
            self.create_or_get_github_release(owner, repo, req)
                .await
                .map_err(|e| format!("create_or_get_github_release failed: {e}"))
        })
    }

    fn upload_release_asset<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        upload_url_template: &'a str,
        asset_name: &'a str,
        content_type: &'a str,
        bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.upload_github_release_asset(
                owner,
                repo,
                upload_url_template,
                asset_name,
                content_type,
                bytes,
            )
            .await
            .map(|_| ())
            .map_err(|e| format!("upload_github_release_asset('{asset_name}') failed: {e}"))
        })
    }

    fn publish_release<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        release_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<GitHubReleaseInfo, String>> + Send + 'a>> {
        Box::pin(async move {
            self.publish_github_release(owner, repo, release_id)
                .await
                .map_err(|e| format!("publish_github_release({release_id}) failed: {e}"))
        })
    }

    fn ensure_release_blocker_repair_issue<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        dedup_marker: &'a str,
        title: &'a str,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<u64>, String>> + Send + 'a>> {
        Box::pin(async move {
            let open_issues = self
                .list_repo_issues_detailed(owner, repo)
                .await
                .map_err(|e| format!("list_repo_issues_detailed failed: {e}"))?;
            if let Some(existing) = open_issues.iter().find(|i| {
                i.state.eq_ignore_ascii_case("open")
                    && (i.body.contains(dedup_marker)
                        || (i.labels.iter().any(|l| {
                            l.eq_ignore_ascii_case(tsf_policy::self_healing::SELF_HEAL_LABEL)
                        }) && i.title.eq_ignore_ascii_case(title)))
            }) {
                return Ok(Some(existing.number));
            }
            let labels = vec![
                "tsf:ready".to_string(),
                tsf_policy::self_healing::SELF_HEAL_LABEL.to_string(),
            ];
            let created =
                tsf_adapters::github::HumanSurface::create_sub_issue_ticket(
                    self, owner, repo, title, body, &labels,
                )
                .await
                .map_err(|e| format!("create_sub_issue_ticket failed: {e}"))?;
            Ok(Some(created.number))
        })
    }
}

/// Input to execute the generic release pipeline for an enrolled repository.
#[derive(Debug, Clone)]
pub struct ExecuteLibraryReleaseInput {
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub proposal: ReleaseProposal,
    pub human_approved: bool,
    pub dry_run: bool,
    /// Optional local/custom git remote URL override (defaults to `https://github.com/{owner}/{repo}.git`).
    pub remote_url_override: Option<String>,
    /// Skip remote mirror fetch when mirror is already synced (useful in hermetic tests).
    pub skip_mirror_sync: bool,
}

/// Configuration for [`LiveLibraryReleaseExecutor`].
pub struct LiveLibraryReleaseConfig {
    pub state_dir: PathBuf,
    pub ledger: Arc<Mutex<RunsLedger>>,
    pub secret_store: Arc<dyn SecretStore>,
    pub signing_key_account: String,
    pub committer_name: String,
    pub committer_email: String,
    pub github: Arc<dyn LibraryReleaseGitHubSurface>,
    pub step_runner: Arc<dyn ReleaseStepRunner>,
}

/// Generic host-side release pipeline executor (ADR-0026, Fix #67).
pub struct LiveLibraryReleaseExecutor {
    cfg: LiveLibraryReleaseConfig,
}

impl LiveLibraryReleaseExecutor {
    pub fn new(cfg: LiveLibraryReleaseConfig) -> Self {
        Self { cfg }
    }

    fn load_signer(&self) -> Result<SshCommitSigner, String> {
        let pem = self
            .cfg
            .secret_store
            .read_secret(&self.cfg.signing_key_account)
            .map_err(|e| {
                format!(
                    "failed reading SSH signing key '{}': {e}",
                    self.cfg.signing_key_account
                )
            })?;
        let pem_str = std::str::from_utf8(pem.as_slice())
            .map_err(|e| format!("SSH signing key is not valid UTF-8: {e}"))?;
        SshCommitSigner::from_openssh_pem(pem_str)
            .map_err(|e| format!("invalid Ed25519 SSH signing key: {e}"))
    }

    /// Execute the full deterministic 5-stage library/SDK release pipeline.
    pub async fn execute(
        &self,
        input: ExecuteLibraryReleaseInput,
    ) -> Result<ExecuteLibraryReleaseOutcome, String> {
        let now_ms = current_unix_ms();
        let now_secs = current_unix_secs() as i64;
        let repo_slug = format!("{}/{}", input.owner, input.repo);
        let mirrors = BareMirrorStore::in_state_dir(&self.cfg.state_dir);
        let mirror_path = mirrors
            .repo_mirror_path(&input.owner, &input.repo)
            .map_err(|e| format!("invalid mirror path: {e}"))?;
        let remote_url = input
            .remote_url_override
            .clone()
            .unwrap_or_else(|| format!("https://github.com/{}/{}.git", input.owner, input.repo));
        let is_local_remote = remote_url.starts_with('/')
            || remote_url.starts_with("./")
            || remote_url.starts_with("../")
            || remote_url.starts_with("file://");

        // 1. Sync mirror (unless skipped) and resolve base_branch HEAD + RepoConfig.
        let auth = if is_local_remote {
            GitAuth::None
        } else {
            self.cfg
                .github
                .mint_tag_push_token(&input.owner, &input.repo)
                .await?
        };
        if !input.skip_mirror_sync {
            let sync_res = mirrors.sync_repo(&MirrorSyncRequest {
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                remote_url: remote_url.clone(),
                auth: auth.clone(),
                extra_refspecs: vec!["refs/tags/*:refs/tags/*".into()],
                target_rev: None,
            });
            if let Err(err) = sync_res {
                return Err(format!("mirror sync failed for {repo_slug}: {err}"));
            }
        }

        let repo_cfg = mirrors
            .read_blob(&input.owner, &input.repo, "HEAD", ".tsf.toml")
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|raw| RepoConfig::from_toml_str(&raw).ok())
            .ok_or_else(|| {
                format!(
                    "unable to load tsf.toml for '{repo_slug}' (ensure host-owned or repo .tsf.toml exists)"
                )
            })?;

        let base_branch = &repo_cfg.git.base_branch;
        let head_sha = resolve_branch_head_sha(&mirror_path, base_branch)?;

        // 2. Gather deterministic eligibility inputs.
        let semver_tags =
            list_semver_tags_in_mirror(&mirror_path, repo_cfg.release.effective_tag_prefix())
                .map_err(|e| format!("list_semver_tags_in_mirror failed: {e}"))?;
        let latest_tag = semver_tags.last().cloned();
        let commits_since_last_tag = count_commits_since_tag_in_mirror(
            &mirror_path,
            latest_tag.as_ref().map(|(_, t)| t.as_str()),
            &head_sha,
        )
        .map_err(|e| format!("count_commits_since_tag_in_mirror failed: {e}"))?;

        let (post_merge_check_passed, active_quarantine_exists) = {
            let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
            let has_passing_base_check = guard
                .list_runs(&tsf_adapters::ledger::RunListFilter {
                    project_id: Some(input.project_id.clone()),
                    task: Some("check-base".into()),
                    limit: Some(20),
                    ..Default::default()
                })
                .ok()
                .is_some_and(|runs| {
                    runs.iter().any(|r| {
                        r.head_sha.as_deref() == Some(head_sha.as_str())
                            && r.fault_code.is_none()
                    })
                })
                || guard
                    .list_runs(&tsf_adapters::ledger::RunListFilter {
                        project_id: Some(input.project_id.clone()),
                        task: Some("check".into()),
                        limit: Some(50),
                        ..Default::default()
                    })
                    .ok()
                    .is_some_and(|runs| {
                        runs.iter().any(|r| {
                            r.head_sha.as_deref() == Some(head_sha.as_str())
                                && r.fault_code.is_none()
                        })
                    });
            let active_q = guard
                .active_project_quarantine(&input.project_id, now_ms)
                .ok()
                .flatten()
                .is_some();
            (has_passing_base_check, active_q)
        };

        let external_ci_passed = if repo_cfg.release.require_green_external_ci {
            self.cfg
                .github
                .check_external_ci_green(&input.owner, &input.repo, &head_sha)
                .await?
        } else {
            true
        };
        let open_self_heal_issues = if repo_cfg.release.require_zero_quarantines {
            self.cfg
                .github
                .count_open_self_heal_issues(&input.owner, &input.repo)
                .await
                .unwrap_or(0)
        } else {
            0
        };
        let governance_clean = if repo_cfg.release.require_governance_clean
            && repo_cfg.governance.is_active()
        {
            let notices_file_content = repo_cfg
                .governance
                .notices_file
                .as_deref()
                .and_then(|p| {
                    mirrors
                        .read_blob(&input.owner, &input.repo, &head_sha, p)
                        .ok()
                        .flatten()
                })
                .and_then(|b| String::from_utf8(b).ok());
            let ci_workflow_content = if repo_cfg.governance.enforce_ci_parity {
                mirrors
                    .read_blob(
                        &input.owner,
                        &input.repo,
                        &head_sha,
                        repo_cfg.governance.effective_ci_parity_workflow_path(),
                    )
                    .ok()
                    .flatten()
                    .and_then(|b| String::from_utf8(b).ok())
            } else {
                None
            };
            let audit = evaluate_governance_audit(
                &GovernanceAuditInput {
                    changed_paths: Vec::new(),
                    modified_manifests: Vec::new(),
                    notices_file_content,
                    checks: repo_cfg.checks.clone(),
                    ci_workflow_content,
                },
                &repo_cfg.governance,
            );
            audit.is_ok()
        } else {
            true
        };

        let eligibility = evaluate_release_eligibility(
            &input.proposal,
            &ReleaseEligibilityInput {
                latest_version: latest_tag.map(|(v, _)| v),
                commits_since_last_tag,
                head_sha: head_sha.clone(),
                post_merge_check_passed,
                external_ci_passed,
                active_quarantine_exists,
                governance_clean,
                open_self_heal_issues,
                human_approved: input.human_approved,
            },
            &repo_cfg.release,
        );

        let (target_version, tag_name, is_prerelease) = match eligibility {
            ReleaseEligibilityOutcome::NoReleaseNeeded { reason } => {
                return Ok(ExecuteLibraryReleaseOutcome::NoReleaseNeeded { reason });
            }
            ReleaseEligibilityOutcome::BlockerReported {
                title,
                dedupe_key,
                details_md,
                rationale,
            } => {
                let repair_issue = if !input.dry_run
                    && repo_cfg.self_healing.enabled
                    && repo_cfg.self_healing.auto_open_repair_ticket
                {
                    let marker = format!("<!-- tsf-release-blocker: steward key={dedupe_key} -->");
                    let body = format!(
                        "{marker}\n\n\
                         Autonomous `ReleaseSteward` detected a release blocker on `{}` @ `{}`:\n\n\
                         {rationale}\n\n\
                         ## Blocker Details & Acceptance Criteria\n\n\
                         {details_md}\n",
                        repo_cfg.git.base_branch,
                        &head_sha[..head_sha.len().min(12)],
                    );
                    self.cfg
                        .github
                        .ensure_release_blocker_repair_issue(
                            &input.owner,
                            &input.repo,
                            &marker,
                            &title,
                            &body,
                        )
                        .await
                        .ok()
                        .flatten()
                } else {
                    None
                };
                let summary = match repair_issue {
                    Some(num) => {
                        format!("ReleaseSteward reported blocker (repair ticket #{num}): {title}")
                    }
                    None => format!("ReleaseSteward reported blocker: {title}"),
                };
                let row = LibraryReleaseRow {
                    release_id: format!(
                        "rel-blocker-{}-{}",
                        input.project_id,
                        &head_sha[..head_sha.len().min(12)]
                    ),
                    project_id: input.project_id.clone(),
                    repo: repo_slug,
                    tag_name: "unreleased".into(),
                    version: "0.0.0".into(),
                    target_sha: head_sha,
                    status: "steward_blocker_reported".into(),
                    release_url: None,
                    artifacts: Vec::new(),
                    rationale: summary.clone(),
                    created_at_ms: now_ms,
                    updated_at_ms: now_ms,
                };
                let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                let _ = guard.upsert_library_release(&row);
                return Ok(ExecuteLibraryReleaseOutcome::Blocked {
                    reasons: vec![summary],
                });
            }
            ReleaseEligibilityOutcome::Blocked { reasons } => {
                return Ok(ExecuteLibraryReleaseOutcome::Blocked { reasons });
            }
            ReleaseEligibilityOutcome::RequiresHumanApproval {
                target_version,
                tag_name,
                reason,
            } => {
                let row = LibraryReleaseRow {
                    release_id: format!("rel-{}-{tag_name}", input.project_id),
                    project_id: input.project_id.clone(),
                    repo: repo_slug,
                    tag_name: tag_name.clone(),
                    version: target_version.to_string(),
                    target_sha: head_sha.clone(),
                    status: "awaiting_human_approval".into(),
                    release_url: None,
                    artifacts: Vec::new(),
                    rationale: format!("{} ({reason})", input.proposal.rationale),
                    created_at_ms: now_ms,
                    updated_at_ms: now_ms,
                };
                let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                let _ = guard.upsert_library_release(&row);
                return Ok(ExecuteLibraryReleaseOutcome::AwaitingHumanApproval {
                    tag_name,
                    version: target_version.to_string(),
                    target_sha: head_sha,
                    reason,
                });
            }
            ReleaseEligibilityOutcome::Approved {
                target_version,
                tag_name,
                is_prerelease,
            } => (target_version, tag_name, is_prerelease),
        };

        if input.dry_run {
            return Ok(ExecuteLibraryReleaseOutcome::DryRunApproved {
                tag_name,
                version: target_version.to_string(),
                target_sha: head_sha,
                is_prerelease,
                commits_since_last_tag,
                artifact_count: repo_cfg.release.artifacts.len(),
                pre_tag_smoke_count: repo_cfg.release.pre_tag_smoke_commands.len(),
                post_tag_smoke_count: repo_cfg.release.post_tag_smoke_commands.len(),
            });
        }

        let release_id = format!("rel-{}-{tag_name}", input.project_id);
        let version_str = target_version.to_string();
        let mut base_env = BTreeMap::new();
        base_env.insert("TSF_RELEASE_TAG".into(), tag_name.clone());
        base_env.insert("TSF_RELEASE_VERSION".into(), version_str.clone());
        base_env.insert("TSF_RELEASE_SHA".into(), head_sha.clone());
        base_env.insert("TSF_RELEASE_REPO".into(), repo_slug.clone());
        base_env.insert("TSF_RELEASE_LIVE".into(), "0".into());
        if repo_cfg.runner.pool != tsf_policy::config::RunnerPool::MacosXcode {
            if !repo_cfg.runner.caches.is_empty() {
                let cache_csv: Vec<&str> = repo_cfg
                    .runner
                    .caches
                    .iter()
                    .map(|c| c.as_str())
                    .collect();
                base_env.insert(RELEASE_CACHES_ENV_KEY.into(), cache_csv.join(","));
            }
            for (k, v) in crate::runner_common::prepare_branch_toolchain_env(
                &self.cfg.state_dir,
                &mirror_path,
                &head_sha,
                &repo_cfg.runner.toolchains,
            )
            .await
            {
                base_env.insert(k, v);
            }
        }

        // 3. Stage 2: Pre-tag clean-room consumer smoke tests (MUST pass before any tag is pushed!).
        for smoke_cmd in &repo_cfg.release.pre_tag_smoke_commands {
            let res = self
                .cfg
                .step_runner
                .run_release_command(&mirror_path, &head_sha, smoke_cmd, &base_env, None, None)
                .await?;
            if res.exit_code != 0 {
                let repair_issue = if repo_cfg.self_healing.enabled
                    && repo_cfg.self_healing.auto_open_repair_ticket
                {
                    let marker = format!("<!-- tsf-release-blocker: pre-smoke cmd={smoke_cmd} -->");
                    let title = format!("fix(release): pre-tag consumer smoke failed ({smoke_cmd})");
                    let tail_excerpt = tail_utf8_bytes(&res.combined_output, 4096);
                    let body = format!(
                        "{marker}\n\n\
                         Autonomous `ReleaseSteward` attempted to cut `{tag_name}` at `{}` (`{}`) \
                         and safely aborted before pushing any tag because the clean-room pre-tag \
                         consumer smoke command `{smoke_cmd}` exited with status `{}`.\n\n\
                         ## Failing Output (Tail)\n\n```text\n{tail_excerpt}\n```\n\n\
                         ## Acceptance Criteria\n\
                         - Fix the root cause so `{smoke_cmd}` passes cleanly in a clean-room external consumer project.\n\
                         - Add or update regression tests covering this external consumer failure mode.\n\
                         - Keep all existing checks (`tsf/check`) green.\n",
                        &head_sha[..head_sha.len().min(12)],
                        repo_cfg.git.base_branch,
                        res.exit_code,
                    );
                    self.cfg
                        .github
                        .ensure_release_blocker_repair_issue(
                            &input.owner,
                            &input.repo,
                            &marker,
                            &title,
                            &body,
                        )
                        .await
                        .ok()
                        .flatten()
                } else {
                    None
                };
                let rationale = match repair_issue {
                    Some(num) => {
                        format!("pre-tag smoke failed ({smoke_cmd}); repair ticket #{num}")
                    }
                    None => format!("pre-tag smoke failed ({smoke_cmd})"),
                };
                let row = LibraryReleaseRow {
                    release_id,
                    project_id: input.project_id,
                    repo: repo_slug,
                    tag_name: tag_name.clone(),
                    version: version_str,
                    target_sha: head_sha,
                    status: "pre_smoke_failed".into(),
                    release_url: None,
                    artifacts: Vec::new(),
                    rationale,
                    created_at_ms: now_ms,
                    updated_at_ms: current_unix_ms(),
                };
                let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                let _ = guard.upsert_library_release(&row);
                return Ok(ExecuteLibraryReleaseOutcome::PreSmokeFailed {
                    tag_name,
                    command: smoke_cmd.clone(),
                    exit_code: res.exit_code,
                    output: res.combined_output,
                });
            }
        }

        // 4. Stage 3: Build per-project prebuilt binary/archive artifacts + compute SHA-256 digests.
        struct BuiltArtifact {
            name: String,
            content_type: String,
            bytes: Vec<u8>,
            sha256: String,
        }
        let mut built_artifacts = Vec::with_capacity(repo_cfg.release.artifacts.len());
        for spec in &repo_cfg.release.artifacts {
            let res = self
                .cfg
                .step_runner
                .run_release_command(
                    &mirror_path,
                    &head_sha,
                    &spec.build_cmd,
                    &base_env,
                    Some(spec.output_path.as_str()),
                    Some(spec),
                )
                .await?;
            if res.exit_code != 0 {
                let repair_issue = if repo_cfg.self_healing.enabled
                    && repo_cfg.self_healing.auto_open_repair_ticket
                {
                    let marker = format!(
                        "<!-- tsf-release-blocker: artifact name={} -->",
                        spec.name
                    );
                    let title = format!("fix(release): artifact build failed ({})", spec.name);
                    let tail_excerpt = tail_utf8_bytes(&res.combined_output, 4096);
                    let body = format!(
                        "{marker}\n\n\
                         Autonomous `ReleaseSteward` attempted to cut `{tag_name}` at `{}` (`{}`) \
                         and safely aborted before pushing any tag because release artifact `{}` \
                         (`{}`) exited with status `{}`.\n\n\
                         ## Failing Output (Tail)\n\n```text\n{tail_excerpt}\n```\n\n\
                         ## Acceptance Criteria\n\
                         - Fix the root cause so `{}` succeeds and writes `{}` cleanly.\n\
                         - Keep all existing checks (`tsf/check`) green.\n",
                        &head_sha[..head_sha.len().min(12)],
                        repo_cfg.git.base_branch,
                        spec.name,
                        spec.build_cmd,
                        res.exit_code,
                        spec.build_cmd,
                        spec.output_path,
                    );
                    self.cfg
                        .github
                        .ensure_release_blocker_repair_issue(
                            &input.owner,
                            &input.repo,
                            &marker,
                            &title,
                            &body,
                        )
                        .await
                        .ok()
                        .flatten()
                } else {
                    None
                };
                let rationale = match repair_issue {
                    Some(num) => {
                        format!(
                            "artifact '{}' build failed; repair ticket #{num}",
                            spec.name
                        )
                    }
                    None => format!("artifact '{}' build failed", spec.name),
                };
                let row = LibraryReleaseRow {
                    release_id,
                    project_id: input.project_id,
                    repo: repo_slug,
                    tag_name: tag_name.clone(),
                    version: version_str,
                    target_sha: head_sha,
                    status: "artifact_build_failed".into(),
                    release_url: None,
                    artifacts: Vec::new(),
                    rationale,
                    created_at_ms: now_ms,
                    updated_at_ms: current_unix_ms(),
                };
                let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                let _ = guard.upsert_library_release(&row);
                return Ok(ExecuteLibraryReleaseOutcome::ArtifactBuildFailed {
                    tag_name,
                    artifact_name: spec.name.clone(),
                    exit_code: res.exit_code,
                    output: res.combined_output,
                });
            }
            let bytes = res.extracted_artifact_bytes.ok_or_else(|| {
                format!(
                    "artifact '{}' build exited 0 but returned no bytes from '{}'",
                    spec.name, spec.output_path
                )
            })?;
            let sha256 = sha256_hex(&bytes);
            built_artifacts.push(BuiltArtifact {
                name: spec.name.clone(),
                content_type: spec
                    .content_type
                    .clone()
                    .unwrap_or_else(|| "application/octet-stream".into()),
                bytes,
                sha256,
            });
        }

        // 5. Stage 4: Host Ed25519 SSH-signed annotated tag + GitHub Release + asset uploads.
        let signer = self.load_signer()?;
        let tag_result = publish_signed_annotated_tag(
            &SignedTagPublishRequest {
                mirror_path: mirror_path.clone(),
                remote_url: remote_url.clone(),
                auth,
                tag_name: tag_name.clone(),
                target_commit_sha: head_sha.clone(),
                tagger_name: self.cfg.committer_name.clone(),
                tagger_email: self.cfg.committer_email.clone(),
                timestamp_secs: now_secs,
                message: format!("Release {tag_name}\n\n{}\n", input.proposal.rationale.trim()),
            },
            &signer,
        )
        .map_err(|e| format!("publish_signed_annotated_tag failed: {e}"))?;

        let checksum_pairs: Vec<(String, String)> = built_artifacts
            .iter()
            .map(|a| (a.name.clone(), a.sha256.clone()))
            .collect();
        let notes_md = render_release_notes_markdown(
            &tag_name,
            input.proposal.release_notes_md.as_deref().unwrap_or(""),
            &checksum_pairs,
        );
        // Fix #82: When prebuilt assets exist, always use 2-phase publish (create as `draft: true`,
        // upload all archives + `SHA256SUMS.txt`, then `PATCH { "draft": false }`) so repositories
        // with GitHub Immutable Releases seal the release atomically with every asset attached.
        let create_as_draft = repo_cfg.release.draft || !built_artifacts.is_empty();
        let mut release_info = self
            .cfg
            .github
            .create_or_get_release(
                &input.owner,
                &input.repo,
                &CreateGitHubReleaseRequest {
                    tag_name: tag_name.clone(),
                    target_commitish: head_sha.clone(),
                    name: tag_name.clone(),
                    body: notes_md,
                    draft: create_as_draft,
                    prerelease: is_prerelease,
                    generate_release_notes: repo_cfg.release.generate_github_notes,
                },
            )
            .await?;

        let mut uploaded_assets = Vec::new();
        for art in &built_artifacts {
            self.cfg
                .github
                .upload_release_asset(
                    &input.owner,
                    &input.repo,
                    &release_info.upload_url,
                    &art.name,
                    &art.content_type,
                    art.bytes.clone(),
                )
                .await?;
            uploaded_assets.push(art.name.clone());
        }
        if !checksum_pairs.is_empty() {
            let sums_txt = render_sha256sums(&checksum_pairs);
            self.cfg
                .github
                .upload_release_asset(
                    &input.owner,
                    &input.repo,
                    &release_info.upload_url,
                    "SHA256SUMS.txt",
                    "text/plain; charset=utf-8",
                    sums_txt.into_bytes(),
                )
                .await?;
            uploaded_assets.push("SHA256SUMS.txt".into());
        }
        if release_info.draft && !repo_cfg.release.draft {
            release_info = self
                .cfg
                .github
                .publish_release(&input.owner, &input.repo, release_info.id)
                .await?;
        }

        // 6. Stage 5: Post-tag live consumer smoke verification.
        let mut live_env = base_env;
        live_env.insert("TSF_RELEASE_LIVE".into(), "1".into());
        let mut post_smoke_verified = true;
        let mut post_smoke_warning = None;
        for post_cmd in &repo_cfg.release.post_tag_smoke_commands {
            let res = self
                .cfg
                .step_runner
                .run_release_command(&mirror_path, &head_sha, post_cmd, &live_env, None, None)
                .await?;
            if res.exit_code != 0 {
                post_smoke_verified = false;
                post_smoke_warning = Some(format!(
                    "post-tag smoke command '{post_cmd}' exited {}: {}",
                    res.exit_code,
                    res.combined_output.trim()
                ));
                break;
            }
        }

        let final_status = if post_smoke_verified {
            "verified"
        } else {
            "post_smoke_failed"
        };
        let row = LibraryReleaseRow {
            release_id,
            project_id: input.project_id,
            repo: repo_slug,
            tag_name: tag_name.clone(),
            version: version_str.clone(),
            target_sha: head_sha.clone(),
            status: final_status.into(),
            release_url: Some(release_info.html_url.clone()),
            artifacts: uploaded_assets.clone(),
            rationale: input.proposal.rationale,
            created_at_ms: now_ms,
            updated_at_ms: current_unix_ms(),
        };
        {
            let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
            let _ = guard.upsert_library_release(&row);
        }

        Ok(ExecuteLibraryReleaseOutcome::Published {
            tag_name,
            version: version_str,
            target_sha: head_sha,
            tag_object_sha: tag_result.tag_object_sha,
            release_url: release_info.html_url,
            is_prerelease,
            uploaded_assets,
            post_smoke_verified,
            post_smoke_warning,
        })
    }
}

fn resolve_branch_head_sha(mirror_path: &Path, base_branch: &str) -> Result<String, String> {
    // In a bare `--mirror` repository, `git fetch --prune origin` updates `refs/heads/<branch>`
    // authoritatively, whereas `refs/remotes/origin/<branch>` may remain stale from an earlier
    // rework fetch (Fix #78). Always check `refs/heads/<branch>` first!
    let candidates = [
        format!("refs/heads/{base_branch}"),
        format!("refs/remotes/origin/{base_branch}"),
        "HEAD".to_string(),
    ];
    for ref_name in candidates {
        let out = Command::new("git")
            .arg("--git-dir")
            .arg(mirror_path)
            .args(["rev-parse", "--verify", "--quiet", &ref_name])
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .map_err(|e| format!("git rev-parse {ref_name} failed: {e}"))?;
        if out.status.success() {
            let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Ok(sha);
            }
        }
    }
    Err(format!(
        "could not resolve commit SHA for base branch '{base_branch}' in '{}'",
        mirror_path.display()
    ))
}

/// Activity executor seam for scheduled `ReleaseSteward` ticks (`ADR-0026`, Fix #68).
pub trait ReleaseStewardExecutor: Send + Sync {
    fn fetch_release_steward_context<'a>(
        &'a self,
        input: tsf_workflows::activities::FetchReleaseStewardContextInput,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        tsf_workflows::activities::FetchReleaseStewardContextOutput,
                        temporalio_sdk::activities::ActivityError,
                    >,
                > + Send
                + 'a,
        >,
    >;

    fn publish_release_steward_effects<'a>(
        &'a self,
        input: tsf_workflows::activities::PublishReleaseStewardEffectsInput,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        tsf_workflows::activities::PublishReleaseStewardEffectsOutput,
                        temporalio_sdk::activities::ActivityError,
                    >,
                > + Send
                + 'a,
        >,
    >;
}

impl ReleaseStewardExecutor for LiveLibraryReleaseExecutor {
    fn fetch_release_steward_context<'a>(
        &'a self,
        input: tsf_workflows::activities::FetchReleaseStewardContextInput,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        tsf_workflows::activities::FetchReleaseStewardContextOutput,
                        temporalio_sdk::activities::ActivityError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            use temporalio_sdk::activities::ActivityError;
            use temporalio_sdk::error::ApplicationFailure;
            use tsf_workflows::activities::FetchReleaseStewardContextOutput;

            let skip = |reason: String| FetchReleaseStewardContextOutput {
                skip_reason: Some(reason),
                base_sha: String::new(),
                system_prompt: String::new(),
                prompt_packet_md: String::new(),
                pool: input.pool,
                timeout_minutes: 15,
                max_project_workitems: 1,
            };

            let projects_path = self.cfg.state_dir.join("projects.toml");
            let projects_raw = std::fs::read_to_string(&projects_path).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "failed reading projects.toml: {e}"
                ))))
            })?;
            let projects_cfg = tsf_policy::config::ProjectsConfig::from_toml_str(&projects_raw)
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("invalid projects.toml: {e}"),
                    )))
                })?;
            let Some(project) = projects_cfg
                .projects
                .iter()
                .find(|p| p.project_id == input.project_id)
            else {
                return Ok(skip(format!(
                    "project '{}' not enrolled in projects.toml",
                    input.project_id
                )));
            };
            if !project.enabled && !input.manual_trigger {
                return Ok(skip(format!("project '{}' is paused", input.project_id)));
            }
            if !project.schedules_enabled && !input.manual_trigger {
                return Ok(skip(format!(
                    "project '{}' has schedules_enabled = false",
                    input.project_id
                )));
            }

            let mirrors = BareMirrorStore::in_state_dir(&self.cfg.state_dir);
            let remote_url = format!("https://github.com/{}/{}.git", input.owner, input.repo);
            let auth = self
                .cfg
                .github
                .mint_tag_push_token(&input.owner, &input.repo)
                .await
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::builder(e).build()))
                })?;
            if let Err(err) = mirrors.sync_repo(&MirrorSyncRequest {
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                remote_url,
                auth,
                extra_refspecs: vec!["refs/tags/*:refs/tags/*".into()],
                target_rev: None,
            }) {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::builder(format!("mirror sync failed: {err}")).build(),
                )));
            }

            let Some(repo_cfg) = mirrors
                .read_blob(&input.owner, &input.repo, "HEAD", ".tsf.toml")
                .ok()
                .flatten()
                .and_then(|b| String::from_utf8(b).ok())
                .and_then(|raw| RepoConfig::from_toml_str(&raw).ok())
            else {
                return Ok(skip(format!(
                    "no tsf.toml configured for '{}/{}'",
                    input.owner, input.repo
                )));
            };
            if !repo_cfg.release.enabled {
                return Ok(skip("[release].enabled is false".into()));
            }

            let mirror_path = mirrors
                .repo_mirror_path(&input.owner, &input.repo)
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        e.to_string(),
                    )))
                })?;
            let head_sha = resolve_branch_head_sha(&mirror_path, &repo_cfg.git.base_branch)
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e)))
                })?;

            let semver_tags =
                list_semver_tags_in_mirror(&mirror_path, repo_cfg.release.effective_tag_prefix())
                    .unwrap_or_default();
            let latest_tag = semver_tags.last().map(|(_, t)| t.clone());
            let commits_since = count_commits_since_tag_in_mirror(
                &mirror_path,
                latest_tag.as_deref(),
                &head_sha,
            )
            .unwrap_or(0);
            let min_commits = repo_cfg.release.min_commits_since_last_tag as usize;
            if commits_since < min_commits {
                return Ok(skip(format!(
                    "only {commits_since} commit(s) since latest tag {:?} (minimum {min_commits}); skipping LLM evaluation",
                    latest_tag
                )));
            }

            // Active quarantine short-circuit (zero tokens burned while project is quarantined).
            {
                let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                if let Ok(Some(q)) = guard.active_project_quarantine(&input.project_id, input.now_ms)
                {
                    return Ok(skip(format!(
                        "project '{}' is currently quarantined ('{}'); deferring release evaluation",
                        input.project_id, q.cluster_key
                    )));
                }
            }

            let log_range = match latest_tag.as_deref() {
                Some(t) => format!("{t}..{head_sha}"),
                None => head_sha.clone(),
            };
            let git_log = Command::new("git")
                .arg("--git-dir")
                .arg(&mirror_path)
                .args(["log", "--oneline", "-n", "60", &log_range])
                .env("GIT_TERMINAL_PROMPT", "0")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_default();

            let custom_prompt = if !input.prompt_file.trim().is_empty() {
                mirrors
                    .read_blob(&input.owner, &input.repo, &head_sha, input.prompt_file.trim())
                    .ok()
                    .flatten()
                    .and_then(|b| String::from_utf8(b).ok())
                    .unwrap_or_default()
            } else {
                String::new()
            };

            let system_prompt = "You are the autonomous read-only ReleaseSteward for this repository (ADR-0026).\n\
                Inspect the repository state, PARITY.md / CHANGELOG.md / manifests, and the commits since the latest release tag.\n\
                Decide whether the current default branch HEAD warrants cutting a new SemVer release right now:\n\
                - Submit `action = \"no_release_needed\"` ONLY if changes are incomplete, mid-epic, or purely internal chores (nothing is broken, just not ready to cut yet).\n\
                - Submit `action = \"report_blocker\"` with `blocker_title`, stable lowercase `blocker_dedupe_key`, `blocker_details_md` (exact failing command/error + concrete acceptance criteria), and `rationale` whenever a milestone WOULD be releasable except a concrete defect breaks a release gate (e.g., failing consumer smoke test, external-package capability refusal, broken artifact build, or packaging error). Never silently defer a broken release gate with `no_release_needed` — reporting a blocker automatically opens ONE deduplicated `tsf:self-heal` + `tsf:ready` repair ticket so the factory fixes it autonomously.\n\
                - Submit `action = \"cut_release\"` with `bump` (`patch`, `minor`, `major`, or `prerelease`), optional `prerelease_channel` (e.g. `alpha` or `rc`), `rationale`, and concise `release_notes_md` when a cohesive user-facing milestone or fix is ready.\n\
                Never edit files or run `git tag` — the deterministic host `[release]` pipeline validates all gates, builds prebuilt artifacts, signs the tag, and publishes the GitHub Release."
                .to_string();

            let artifact_names: Vec<&str> = repo_cfg
                .release
                .artifacts
                .iter()
                .map(|a| a.name.as_str())
                .collect();
            let prompt_packet_md = format!(
                "# ReleaseSteward Evaluation: `{}/{}`\n\n\
                 - **Base branch**: `{}` @ `{}`\n\
                 - **Latest SemVer tag**: `{}`\n\
                 - **Commits since latest tag**: `{commits_since}`\n\
                 - **Autonomous channels**: patch={}, minor={}, prerelease={}, major_requires_human={}\n\
                 - **Configured release artifacts**: `{}`\n\n\
                 ## Commits Since Latest Tag (up to 60)\n```\n{git_log}\n```\n\n\
                 {custom_prompt}\n",
                input.owner,
                input.repo,
                repo_cfg.git.base_branch,
                &head_sha[..head_sha.len().min(12)],
                latest_tag.as_deref().unwrap_or("(none — initial release)"),
                repo_cfg.release.allow_autonomous_patch,
                repo_cfg.release.allow_autonomous_minor,
                repo_cfg.release.allow_autonomous_prerelease,
                repo_cfg.release.require_human_approval_for_major,
                if artifact_names.is_empty() {
                    "(none)".to_string()
                } else {
                    artifact_names.join(", ")
                },
            );

            Ok(FetchReleaseStewardContextOutput {
                skip_reason: None,
                base_sha: head_sha,
                system_prompt,
                prompt_packet_md,
                pool: input.pool,
                timeout_minutes: repo_cfg.runner.timeout_minutes.min(20),
                max_project_workitems: project.max_concurrent_workitems,
            })
        })
    }

    fn publish_release_steward_effects<'a>(
        &'a self,
        input: tsf_workflows::activities::PublishReleaseStewardEffectsInput,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        tsf_workflows::activities::PublishReleaseStewardEffectsOutput,
                        temporalio_sdk::activities::ActivityError,
                    >,
                > + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            use tsf_adapters::ledger::{RunFtsEntry, RunRecord};
            use tsf_workflows::activities::PublishReleaseStewardEffectsOutput;

            let workitem_id = format!("sched/{}/{}", input.project_id, input.schedule_name);
            let repo_slug = format!("{}/{}", input.owner, input.repo);

            let (succeeded, detail, outcome, fault_code) = match input.proposal {
                None => (
                    false,
                    input.error_detail.clone().unwrap_or_else(|| {
                        "ReleaseSteward exited without submitting a ReleaseProposal".into()
                    }),
                    None,
                    input
                        .fault_code
                        .or(Some(tsf_policy::fault::FaultCode::SchemaProposalInvalid)),
                ),
                Some(proposal) => match self
                    .execute(ExecuteLibraryReleaseInput {
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        proposal,
                        human_approved: false,
                        dry_run: false,
                        remote_url_override: None,
                        skip_mirror_sync: true,
                    })
                    .await
                {
                    Ok(out) => {
                        let (ok, msg) = match &out {
                            ExecuteLibraryReleaseOutcome::NoReleaseNeeded { reason } => {
                                (true, format!("ReleaseSteward deferred release: {reason}"))
                            }
                            ExecuteLibraryReleaseOutcome::Blocked { reasons } => (
                                true,
                                format!(
                                    "Release pipeline blocked by eligibility gates: {}",
                                    reasons.join("; ")
                                ),
                            ),
                            ExecuteLibraryReleaseOutcome::AwaitingHumanApproval {
                                tag_name,
                                reason,
                                ..
                            } => (
                                true,
                                format!(
                                    "Release '{tag_name}' awaiting human approval (`tsf ctl release cut {} --bump major --approve`): {reason}",
                                    input.project_id
                                ),
                            ),
                            ExecuteLibraryReleaseOutcome::DryRunApproved { tag_name, .. } => {
                                (true, format!("Dry-run approved for '{tag_name}'"))
                            }
                            ExecuteLibraryReleaseOutcome::PreSmokeFailed {
                                tag_name,
                                command,
                                exit_code,
                                ..
                            } => (
                                false,
                                format!(
                                    "Pre-tag consumer smoke failed for '{tag_name}' (`{command}` exit={exit_code}); zero tags pushed"
                                ),
                            ),
                            ExecuteLibraryReleaseOutcome::ArtifactBuildFailed {
                                tag_name,
                                artifact_name,
                                exit_code,
                                ..
                            } => (
                                false,
                                format!(
                                    "Release artifact '{artifact_name}' build failed for '{tag_name}' (exit={exit_code}); zero tags pushed"
                                ),
                            ),
                            ExecuteLibraryReleaseOutcome::Published {
                                tag_name,
                                release_url,
                                uploaded_assets,
                                post_smoke_verified,
                                ..
                            } => (
                                true,
                                format!(
                                    "Published SSH-signed release '{tag_name}' at {release_url} (assets={}, post_smoke_verified={post_smoke_verified})",
                                    uploaded_assets.len()
                                ),
                            ),
                        };
                        (ok, msg, Some(out), None)
                    }
                    Err(err) => (
                        false,
                        format!("Release pipeline execution error: {err}"),
                        None,
                        Some(tsf_policy::fault::FaultCode::CheckFailed),
                    ),
                },
            };

            let now_ms = current_unix_ms();
            {
                let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                let _ = guard.upsert_run(
                    &RunRecord {
                        run_ulid: input.run_id.to_string(),
                        workitem_id,
                        project_id: input.project_id,
                        repo: repo_slug,
                        task: "release_steward".into(),
                        tier: "standard".into(),
                        runner_pool: input.pool.as_str().into(),
                        harness: input.harness.map(|h| h.as_str().to_string()),
                        model: input.model,
                        effort: None,
                        epoch_id: 0,
                        base_sha: Some(input.base_sha),
                        head_sha: None,
                        failure_bucket: fault_code.map(|f| f.bucket().as_str().to_string()),
                        fault_code: fault_code.map(|f| f.as_str().to_string()),
                        failure_sig_hash: None,
                        duration_ms: Some(input.duration_ms as i64),
                        turns: None,
                        input_tokens: Some(input.usage.input_tokens as i64),
                        output_tokens: Some(input.usage.output_tokens as i64),
                        cache_read_tokens: Some(input.usage.cache_read_tokens as i64),
                        thinking_tokens: Some(input.usage.thinking_tokens as i64),
                        landed_at_ms: None,
                        archive_pruned_stage: 0,
                        started_at_ms: input.started_at_ms,
                        finished_at_ms: Some(now_ms),
                    },
                    Some(&RunFtsEntry {
                        summary_text: detail.clone(),
                        findings_text: String::new(),
                        check_excerpt: String::new(),
                        tool_signatures: String::new(),
                    }),
                );
            }

            Ok(PublishReleaseStewardEffectsOutput {
                run_id: input.run_id,
                succeeded,
                detail,
                outcome,
                fault_code,
            })
        })
    }
}

fn tail_utf8_bytes(raw: &str, max_bytes: usize) -> &str {
    let trimmed = raw.trim();
    if trimmed.len() <= max_bytes {
        return trimmed;
    }
    let mut start = trimmed.len().saturating_sub(max_bytes);
    while start < trimmed.len() && !trimmed.is_char_boundary(start) {
        start += 1;
    }
    &trimmed[start..]
}
