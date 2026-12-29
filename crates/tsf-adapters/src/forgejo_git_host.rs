//! Forgejo implementation of the narrow [`GitHost`] adapter seam (ADR-0020, Phase 4 Spec §2.7).
//!
//! Strictly separates [`AuthorityContext::Factory`] and [`AuthorityContext::Operator`] credentials
//! via [`ForgejoClient`], isolates Forgejo refspecs (`refs/pull/<n>/head`, `refs/pull/<n>/merge`)
//! strictly inside this adapter, generates canonical `{base_url}/{owner}/{repo}...` web URLs with
//! zero hardcoded `github.com` references, and reports Forgejo's real native capability floor so
//! `tsf_policy::protection::evaluate_protection_floor` **always refuses `autonomous_squash`
//! fail-closed** while permitting explicitly acknowledged `human_merge`.

use std::sync::Arc;

use tsf_policy::config::{GitHostAdapterKind, MergeMethod};
use tsf_policy::fault::CheckRunConclusion;
use tsf_policy::identity::{GitHostId, PullRequestRef, RepositoryRef, VerificationTarget};
use tsf_policy::protection::{NativeGuaranteeLevel, ProtectionIntent, ProtectionReport};
use tsf_policy::trigger::{
    AuthorityContext, BrakePublicationPolicy, CheckoutTarget, PublicationReceipt,
};

use crate::forgejo_client::{
    ForgejoBranchProtection, ForgejoBranchProtectionPayload, ForgejoClient,
    ForgejoCreateCommitStatus, ForgejoCreatePullRequest, ForgejoError, ForgejoMergeOutcome,
    ForgejoMergePullRequest, ForgejoPullRequest, ForgejoUpdatePullRequest,
};
use crate::git_host::{
    BoxGitHostFuture, BrakePublicationRequest, CheckoutSource, ConditionalMergeRequest, GitHost,
    GitHostError, MergeReceipt, PullRequestMutation, PullRequestSnapshot, RepositorySnapshot,
    ResolvedVerificationRevision,
};
use crate::time::current_unix_ms;

/// Maximum Forgejo commit status description length (Forgejo enforces <= 255 chars).
const FORGEJO_STATUS_DESC_MAX_CHARS: usize = 250;

/// Production Forgejo [`GitHost`] adapter backed by [`ForgejoClient`].
pub struct ForgejoGitHost {
    host_id: GitHostId,
    web_base_url: String,
    client: Arc<ForgejoClient>,
}

impl ForgejoGitHost {
    /// Construct a new [`ForgejoGitHost`] for `host_id` using `client.base_url()` as its
    /// canonical web origin.
    pub fn new(host_id: GitHostId, client: Arc<ForgejoClient>) -> Self {
        let web_base_url = client.base_url().trim_end_matches('/').to_string();
        Self {
            host_id,
            web_base_url,
            client,
        }
    }

    /// Override the canonical web origin used to synthesize `web_url` fields.
    pub fn with_web_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.web_base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    /// Adapter implementation kind backing this Git host.
    pub const fn adapter_kind(&self) -> GitHostAdapterKind {
        GitHostAdapterKind::Forgejo
    }

    /// Underlying [`ForgejoClient`].
    pub fn client(&self) -> &Arc<ForgejoClient> {
        &self.client
    }

    /// Pure Forgejo translation from provider-agnostic [`CheckoutTarget`] to provider-resolved
    /// [`CheckoutSource`] refspecs.
    ///
    /// Forgejo's `refs/pull/<n>/head` and `refs/pull/<n>/merge` live exclusively inside this
    /// adapter and never leak into `tsf-policy` or `tsf-workflows`.
    pub fn checkout_refspec_for_target(
        web_base_url: &str,
        target: &CheckoutTarget,
    ) -> Result<CheckoutSource, GitHostError> {
        let base = web_base_url.trim_end_matches('/');
        let repo_ref = target.repository();
        let (owner, repo) = split_forgejo_repo(repo_ref)?;
        let remote_url = format!("{base}/{owner}/{repo}.git");

        match target {
            CheckoutTarget::PullRequestHead {
                pull_request,
                expected_sha,
            } => {
                let pr_num = parse_forgejo_pr_number(pull_request)?;
                let local_ref = format!("refs/tsf/pr/{pr_num}/head");
                Ok(CheckoutSource {
                    repository: repo_ref.clone(),
                    remote_url,
                    fetch_refspecs: vec![format!("+refs/pull/{pr_num}/head:{local_ref}")],
                    target_rev: expected_sha.clone().unwrap_or(local_ref),
                    expected_sha: expected_sha.clone(),
                })
            }
            CheckoutTarget::ProposedMerge {
                pull_request,
                expected_sha,
            } => {
                let pr_num = parse_forgejo_pr_number(pull_request)?;
                let local_ref = format!("refs/tsf/pr/{pr_num}/merge");
                Ok(CheckoutSource {
                    repository: repo_ref.clone(),
                    remote_url,
                    fetch_refspecs: vec![format!("+refs/pull/{pr_num}/merge:{local_ref}")],
                    target_rev: expected_sha.clone().unwrap_or(local_ref),
                    expected_sha: expected_sha.clone(),
                })
            }
            CheckoutTarget::BaseBranch {
                repository,
                branch,
                expected_sha,
            } => {
                let clean_branch = branch.trim();
                if clean_branch.is_empty() {
                    return Err(GitHostError::InvalidTarget(
                        "CheckoutTarget::BaseBranch requires a non-empty branch name".into(),
                    ));
                }
                let local_ref = format!("refs/remotes/origin/{clean_branch}");
                Ok(CheckoutSource {
                    repository: repository.clone(),
                    remote_url,
                    fetch_refspecs: vec![format!("+refs/heads/{clean_branch}:{local_ref}")],
                    target_rev: expected_sha.clone().unwrap_or(local_ref),
                    expected_sha: expected_sha.clone(),
                })
            }
            CheckoutTarget::CommitSha { repository, sha } => {
                let clean_sha = sha.trim();
                if clean_sha.is_empty() {
                    return Err(GitHostError::InvalidTarget(
                        "CheckoutTarget::CommitSha requires a non-empty commit SHA".into(),
                    ));
                }
                Ok(CheckoutSource {
                    repository: repository.clone(),
                    remote_url,
                    fetch_refspecs: vec![clean_sha.to_string()],
                    target_rev: clean_sha.to_string(),
                    expected_sha: Some(clean_sha.to_string()),
                })
            }
        }
    }

    fn map_forgejo_error(err: ForgejoError) -> GitHostError {
        match err {
            ForgejoError::RateLimited {
                retry_after_secs,
                message,
            } => GitHostError::RateLimited {
                retry_after_secs,
                message,
            },
            ForgejoError::Api {
                status: 404,
                message,
            } => GitHostError::NotFound(message),
            ForgejoError::Api {
                status: 409 | 405,
                message,
            } => GitHostError::Conflict(message),
            other => GitHostError::Provider(other.to_string()),
        }
    }

    fn validate_repo_host(&self, target: &RepositoryRef) -> Result<(), GitHostError> {
        if target.git_host != self.host_id {
            return Err(GitHostError::InvalidTarget(format!(
                "repository git_host '{}' does not match ForgejoGitHost '{}'",
                target.git_host, self.host_id
            )));
        }
        Ok(())
    }

    fn snapshot_from_pr(
        &self,
        repo: &RepositoryRef,
        pr: ForgejoPullRequest,
    ) -> PullRequestSnapshot {
        let pr_id = pr.number.to_string();
        let web_url = if !pr.html_url.trim().is_empty() {
            Some(pr.html_url)
        } else {
            Some(self.pull_request_web_url(&repo.repository, &pr_id))
        };
        let is_draft = is_forgejo_draft_pr(Some(pr.draft), &pr.title);
        let author_login = pr
            .user
            .as_ref()
            .map(|u| u.login.clone())
            .unwrap_or_default();
        let author_is_bot = author_login.ends_with("[bot]")
            || author_login.eq_ignore_ascii_case("tsf-factory");
        let labels = pr.labels.into_iter().map(|l| l.name).collect();
        PullRequestSnapshot {
            pull_request: PullRequestRef {
                repository: repo.clone(),
                pull_request_id: pr_id,
                display_key: format!("#{}", pr.number),
                web_url,
            },
            title: pr.title,
            body: pr.body,
            state: if pr.state.is_empty() {
                "open".into()
            } else {
                pr.state
            },
            is_draft,
            merged: pr.merged,
            head_branch: pr.head.git_ref,
            head_sha: pr.head.sha,
            base_branch: pr.base.git_ref,
            base_sha: pr.base.sha,
            mergeable: pr.mergeable,
            labels,
            author_login,
            author_is_bot,
        }
    }
}

impl GitHost for ForgejoGitHost {
    fn host_id(&self) -> &GitHostId {
        &self.host_id
    }

    fn adapter_kind(&self) -> GitHostAdapterKind {
        GitHostAdapterKind::Forgejo
    }

    fn descriptor(&self) -> tsf_policy::console_contracts_v2::GitHostDescriptor {
        crate::git_host::git_host_descriptor_from_config(
            &self.host_id,
            &tsf_policy::config::GitHostConfig {
                adapter: GitHostAdapterKind::Forgejo,
                base_url: Some(self.web_base_url.clone()),
                credential_account: None,
            },
        )
    }

    fn repository_web_url(&self, repository: &str) -> String {
        crate::git_host::join_encoded_provider_url(&self.web_base_url, repository, &[])
            .unwrap_or_default()
    }

    fn pull_request_web_url(&self, repository: &str, pull_request_id: &str) -> String {
        crate::git_host::join_encoded_provider_url(
            &self.web_base_url,
            repository,
            &["pulls", pull_request_id.trim()],
        )
        .unwrap_or_default()
    }

    fn commit_web_url(&self, repository: &str, sha: &str) -> String {
        crate::git_host::join_encoded_provider_url(
            &self.web_base_url,
            repository,
            &["commit", sha.trim()],
        )
        .unwrap_or_default()
    }

    fn inspect<'a>(&'a self, target: &'a RepositoryRef) -> BoxGitHostFuture<'a, RepositorySnapshot> {
        Box::pin(async move {
            self.validate_repo_host(target)?;
            let (owner, repo) = split_forgejo_repo(target)?;
            let meta = self
                .client
                .get_repository(owner, repo, AuthorityContext::Factory)
                .await
                .map_err(Self::map_forgejo_error)?;
            let default_branch = if meta.default_branch.trim().is_empty() {
                "main".to_string()
            } else {
                meta.default_branch
            };
            let head_sha = match self
                .client
                .get_branch(owner, repo, &default_branch, AuthorityContext::Factory)
                .await
            {
                Ok(b) => Some(b.commit.id),
                Err(ForgejoError::Api { status: 404, .. }) => None,
                Err(e) => return Err(Self::map_forgejo_error(e)),
            };
            let web_url = if !meta.html_url.trim().is_empty() {
                Some(meta.html_url)
            } else {
                Some(self.repository_web_url(&target.repository))
            };
            let clone_url = if !meta.clone_url.trim().is_empty() {
                meta.clone_url
            } else {
                format!("{}/{owner}/{repo}.git", self.web_base_url)
            };

            Ok(RepositorySnapshot {
                repository: RepositoryRef {
                    git_host: target.git_host.clone(),
                    repository: target.repository.clone(),
                    web_url,
                },
                default_branch,
                default_branch_head_sha: head_sha,
                is_private: meta.private,
                clone_url,
            })
        })
    }

    fn prepare_checkout<'a>(
        &'a self,
        target: &'a CheckoutTarget,
    ) -> BoxGitHostFuture<'a, CheckoutSource> {
        Box::pin(async move {
            self.validate_repo_host(target.repository())?;
            Self::checkout_refspec_for_target(&self.web_base_url, target)
        })
    }

    fn resolve_verification_target<'a>(
        &'a self,
        target: &'a PullRequestRef,
        mode: VerificationTarget,
    ) -> BoxGitHostFuture<'a, ResolvedVerificationRevision> {
        Box::pin(async move {
            self.validate_repo_host(&target.repository)?;
            let (owner, repo) = split_forgejo_repo(&target.repository)?;
            let pr_num = parse_forgejo_pr_number(target)?;
            let pr = self
                .client
                .get_pull_request(owner, repo, pr_num, AuthorityContext::Factory)
                .await
                .map_err(Self::map_forgejo_error)?;

            let resolved_sha = match mode {
                VerificationTarget::PullRequestHead => pr.head.sha.clone(),
                VerificationTarget::BaseBranch => pr.base.sha.clone(),
                VerificationTarget::ProposedMerge => {
                    if pr.mergeable == Some(false) {
                        return Err(GitHostError::Conflict(format!(
                            "Forgejo PR #{pr_num} on {owner}/{repo} is not mergeable; proposed merge revision unavailable"
                        )));
                    }
                    pr.merge_commit_sha
                        .clone()
                        .or_else(|| pr.merged_commit_sha.clone())
                        .filter(|s| !s.trim().is_empty())
                        .ok_or_else(|| {
                            GitHostError::Conflict(format!(
                                "Forgejo PR #{pr_num} on {owner}/{repo} has no computed merge commit SHA"
                            ))
                        })?
                }
            };

            let mut pr_ref = target.clone();
            if pr_ref.web_url.is_none() {
                pr_ref.web_url = if !pr.html_url.trim().is_empty() {
                    Some(pr.html_url)
                } else {
                    Some(self.pull_request_web_url(
                        &target.repository.repository,
                        &target.pull_request_id,
                    ))
                };
            }

            Ok(ResolvedVerificationRevision {
                pull_request: pr_ref,
                target: mode,
                resolved_sha,
                head_sha: pr.head.sha,
                base_sha: pr.base.sha,
                is_mergeable: pr.mergeable,
            })
        })
    }

    fn publish_brake<'a>(
        &'a self,
        req: &'a BrakePublicationRequest,
    ) -> BoxGitHostFuture<'a, PublicationReceipt> {
        Box::pin(async move {
            self.validate_repo_host(&req.repository)?;
            let now_ms = current_unix_ms();
            if req.policy == BrakePublicationPolicy::LedgerOnly {
                return Ok(PublicationReceipt {
                    external_id: req.external_id.clone(),
                    external_check_id: None,
                    published_sha: req.head_sha.clone(),
                    context_name: req.context_name.clone(),
                    published_at_ms: now_ms,
                });
            }

            let (owner, repo) = split_forgejo_repo(&req.repository)?;
            let marker = brake_status_external_id_marker(&req.external_id);
            let target_url = format!(
                "{}#tsf-external-id={}",
                self.commit_web_url(&req.repository.repository, &req.head_sha),
                crate::forgejo_client::encode_path_segment(&req.external_id)
            );

            // Step 1: Reconcile existing commit statuses by deterministic `external_id` marker
            // + context name BEFORE posting a new commit status (Spec §2.6).
            let existing = self
                .client
                .list_commit_statuses(owner, repo, &req.head_sha, AuthorityContext::Factory)
                .await
                .map_err(Self::map_forgejo_error)?;
            if let Some(found) = existing.iter().find(|st| {
                st.context == req.context_name
                    && (st.description.contains(&marker) || st.target_url == target_url)
            }) {
                return Ok(PublicationReceipt {
                    external_id: req.external_id.clone(),
                    external_check_id: Some(found.id.to_string()),
                    published_sha: req.head_sha.clone(),
                    context_name: req.context_name.clone(),
                    published_at_ms: now_ms,
                });
            }

            // Step 2: Publish a new Forgejo commit status via Factory authority.
            let description = format_brake_status_description(&req.external_id, &req.summary_title);
            let payload = ForgejoCreateCommitStatus {
                state: map_conclusion_to_forgejo_state(req.conclusion).to_string(),
                context: req.context_name.clone(),
                description,
                target_url: Some(target_url),
            };
            let created = self
                .client
                .create_commit_status(
                    owner,
                    repo,
                    &req.head_sha,
                    &payload,
                    AuthorityContext::Factory,
                )
                .await
                .map_err(Self::map_forgejo_error)?;

            Ok(PublicationReceipt {
                external_id: req.external_id.clone(),
                external_check_id: Some(created.id.to_string()),
                published_sha: req.head_sha.clone(),
                context_name: req.context_name.clone(),
                published_at_ms: now_ms,
            })
        })
    }

    fn list_external_ci_checks<'a>(
        &'a self,
        repository: &'a RepositoryRef,
        head_sha: &'a str,
    ) -> BoxGitHostFuture<'a, Vec<tsf_policy::external_ci::ExternalCiCheckItem>> {
        Box::pin(async move {
            let (owner, repo) = split_forgejo_repo(repository)?;
            let statuses = self
                .client
                .list_commit_statuses(owner, repo, head_sha, AuthorityContext::Factory)
                .await
                .map_err(Self::map_forgejo_error)?;
            Ok(statuses
                .into_iter()
                .map(|st| {
                    let state = st.status.trim().to_ascii_lowercase();
                    let (status, conclusion) = if state == "pending" {
                        ("pending".to_string(), None)
                    } else {
                        ("completed".to_string(), Some(state))
                    };
                    tsf_policy::external_ci::ExternalCiCheckItem {
                        name: st.context,
                        source: tsf_policy::external_ci::ExternalCiSource::CommitStatus,
                        id: Some(st.id),
                        status,
                        conclusion,
                        details_url: (!st.target_url.trim().is_empty()).then_some(st.target_url),
                        summary: (!st.description.trim().is_empty()).then_some(st.description),
                    }
                })
                .collect())
        })
    }

    fn reconcile_protections<'a>(
        &'a self,
        target: &'a RepositoryRef,
        intent: &'a ProtectionIntent,
        authority: AuthorityContext,
    ) -> BoxGitHostFuture<'a, ProtectionReport> {
        Box::pin(async move {
            // Strict authority separation: Factory tokens NEVER reconcile repository protections.
            if authority != AuthorityContext::Operator {
                return Err(GitHostError::UnauthorizedAuthority {
                    operation: "reconcile_protections",
                    expected: AuthorityContext::Operator,
                    actual: authority,
                });
            }

            self.validate_repo_host(target)?;
            let (owner, repo) = split_forgejo_repo(target)?;
            let meta = self
                .client
                .get_repository(owner, repo, AuthorityContext::Operator)
                .await
                .map_err(Self::map_forgejo_error)?;
            let default_branch = if meta.default_branch.trim().is_empty() {
                "main".to_string()
            } else {
                meta.default_branch
            };

            let existing = self
                .client
                .list_branch_protections(owner, repo, AuthorityContext::Operator)
                .await
                .map_err(Self::map_forgejo_error)?;
            let existing_rule = existing.iter().find(|bp| {
                bp.effective_rule_name() == default_branch || bp.branch_name == default_branch
            });
            // Fail closed against weakening or mutating existing protections (ADR-0020):
            // 1. Forgejo can NEVER satisfy `autonomous_squash` (lacks GitHub-App `integration_id`
            //    provenance pinning and native immutable tag/release rulesets). Any autonomous
            //    intent (`required_approving_review_count == 0`) MUST remain strictly non-mutating
            //    so existing rules (approvals, CI contexts, outdated-branch blocking, signed
            //    commits) are NEVER weakened before `evaluate_protection_floor` rejects graduation.
            // 2. For `human_merge` updates against an existing rule, preserve EVERY stronger
            //    protection individually (union required status contexts, never weaken approvals,
            //    signed commits, push protection, or outdated-branch blocking).
            let reconciled = if intent.required_approving_review_count == 0 {
                existing_rule.cloned().unwrap_or(ForgejoBranchProtection {
                    branch_name: default_branch.clone(),
                    rule_name: default_branch.clone(),
                    enable_push: true,
                    enable_status_check: false,
                    status_check_contexts: Vec::new(),
                    required_approvals: 0,
                    dismiss_stale_approvals: false,
                    block_on_rejected_reviews: false,
                    block_on_official_review_requests: false,
                    block_on_outdated_branch: false,
                    require_signed_commits: false,
                })
            } else {
                let mut merged_contexts: std::collections::BTreeSet<String> =
                    intent.required_check_contexts.iter().cloned().collect();
                if let Some(found) = existing_rule {
                    for ctx in &found.status_check_contexts {
                        if !ctx.trim().is_empty() {
                            merged_contexts.insert(ctx.clone());
                        }
                    }
                }
                let desired = ForgejoBranchProtectionPayload {
                    branch_name: default_branch.clone(),
                    rule_name: default_branch.clone(),
                    enable_push: existing_rule
                        .map(|f| f.enable_push && !intent.default_branch_pr_only)
                        .unwrap_or(!intent.default_branch_pr_only),
                    enable_status_check: !merged_contexts.is_empty(),
                    status_check_contexts: merged_contexts.into_iter().collect(),
                    required_approvals: existing_rule
                        .map(|f| f.required_approvals.max(intent.required_approving_review_count))
                        .unwrap_or(intent.required_approving_review_count),
                    dismiss_stale_approvals: true,
                    block_on_rejected_reviews: true,
                    block_on_official_review_requests: true,
                    block_on_outdated_branch: existing_rule
                        .is_some_and(|f| f.block_on_outdated_branch),
                    require_signed_commits: existing_rule
                        .is_some_and(|f| f.require_signed_commits)
                        || intent.require_signed_commits,
                };
                if let Some(found) = existing_rule {
                    self.client
                        .update_branch_protection(
                            owner,
                            repo,
                            found.effective_rule_name(),
                            &desired,
                            AuthorityContext::Operator,
                        )
                        .await
                        .map_err(Self::map_forgejo_error)?
                } else {
                    self.client
                        .create_branch_protection(owner, repo, &desired, AuthorityContext::Operator)
                        .await
                        .map_err(Self::map_forgejo_error)?
                }
            };

            let branch_protection_verified =
                !intent.default_branch_pr_only || !reconciled.enable_push;
            let signed_commits_level = if !intent.require_signed_commits
                || reconciled.require_signed_commits
            {
                NativeGuaranteeLevel::VerifiedNative
            } else {
                NativeGuaranteeLevel::SoftwareFallbackOnly
            };

            // CRITICAL PROTECTION FLOOR INVARIANT (ADR-0020, Spec §2.4, §2.7):
            // Forgejo does NOT provide GitHub-App-pinned `integration_id` Check Run provenance
            // (it uses generic commit statuses writable by any collaborator) and does NOT provide
            // GitHub-equivalent native immutable releases/tags rulesets. Reporting these accurately
            // as `SoftwareFallbackOnly` with `integration_id_verified = false` guarantees
            // `tsf_policy::protection::evaluate_protection_floor` ALWAYS refuses `autonomous_squash`
            // fail-closed while permitting explicitly acknowledged `human_merge`.
            let mut diagnostics = vec![
                "Forgejo commit statuses lack GitHub-App integration_id provenance pinning (integration_id_verified=false); autonomous_squash is ineligible".to_string(),
                "Forgejo does not enforce GitHub-equivalent native immutable tags and immutable releases rulesets; software fallback only".to_string(),
                "Forgejo branch protections do not enforce native review thread resolution; software fallback only".to_string(),
            ];
            if !branch_protection_verified {
                diagnostics.push(format!(
                    "Forgejo branch protection on '{default_branch}' still allows direct push (enable_push={})",
                    reconciled.enable_push
                ));
            }

            Ok(ProtectionReport {
                default_branch_protection: if branch_protection_verified {
                    NativeGuaranteeLevel::VerifiedNative
                } else {
                    NativeGuaranteeLevel::SoftwareFallbackOnly
                },
                required_checks: NativeGuaranteeLevel::SoftwareFallbackOnly,
                conditional_expected_sha_merge: NativeGuaranteeLevel::VerifiedNative,
                immutable_tags: NativeGuaranteeLevel::SoftwareFallbackOnly,
                immutable_releases: NativeGuaranteeLevel::SoftwareFallbackOnly,
                signed_commits: signed_commits_level,
                review_thread_resolution: NativeGuaranteeLevel::SoftwareFallbackOnly,
                integration_id_verified: false,
                diagnostics,
            })
        })
    }

    fn open_or_update_pr<'a>(
        &'a self,
        req: &'a PullRequestMutation,
        authority: AuthorityContext,
    ) -> BoxGitHostFuture<'a, PullRequestSnapshot> {
        Box::pin(async move {
            self.validate_repo_host(&req.repository)?;
            let (owner, repo) = split_forgejo_repo(&req.repository)?;
            let effective_title = format_forgejo_pr_title(&req.title, req.draft);

            let pr = if let Some(existing_id) = req.existing_pull_request_id.as_deref() {
                let pr_num = existing_id.parse::<u64>().map_err(|_| {
                    GitHostError::InvalidTarget(format!(
                        "invalid Forgejo pull request number '{existing_id}'"
                    ))
                })?;
                self.client
                    .update_pull_request(
                        owner,
                        repo,
                        pr_num,
                        &ForgejoUpdatePullRequest {
                            title: Some(effective_title),
                            body: Some(req.body.clone()),
                            base: Some(req.base_branch.clone()),
                            state: None,
                        },
                        authority,
                    )
                    .await
                    .map_err(Self::map_forgejo_error)?
            } else {
                let open_prs = self
                    .client
                    .list_pull_requests(owner, repo, "open", authority)
                    .await
                    .map_err(Self::map_forgejo_error)?;
                if let Some(existing) = open_prs.into_iter().find(|p| {
                    p.head.git_ref == req.head_branch
                        && p.base.git_ref == req.base_branch
                        && p.head.is_same_repo(owner, repo)
                }) {
                    self.client
                        .update_pull_request(
                            owner,
                            repo,
                            existing.number,
                            &ForgejoUpdatePullRequest {
                                title: Some(effective_title),
                                body: Some(req.body.clone()),
                                base: None,
                                state: None,
                            },
                            authority,
                        )
                        .await
                        .map_err(Self::map_forgejo_error)?
                } else {
                    self.client
                        .create_pull_request(
                            owner,
                            repo,
                            &ForgejoCreatePullRequest {
                                title: effective_title,
                                body: req.body.clone(),
                                head: req.head_branch.clone(),
                                base: req.base_branch.clone(),
                            },
                            authority,
                        )
                        .await
                        .map_err(Self::map_forgejo_error)?
                }
            };

            Ok(self.snapshot_from_pr(&req.repository, pr))
        })
    }

    fn get_pull_request<'a>(
        &'a self,
        target: &'a PullRequestRef,
    ) -> BoxGitHostFuture<'a, PullRequestSnapshot> {
        Box::pin(async move {
            self.validate_repo_host(&target.repository)?;
            let (owner, repo) = split_forgejo_repo(&target.repository)?;
            let pr_num = parse_forgejo_pr_number(target)?;
            let pr = self
                .client
                .get_pull_request(owner, repo, pr_num, AuthorityContext::Factory)
                .await
                .map_err(Self::map_forgejo_error)?;
            Ok(self.snapshot_from_pr(&target.repository, pr))
        })
    }

    fn handoff_pr_to_human_review<'a>(
        &'a self,
        target: &'a PullRequestRef,
        reviewer_login: &'a str,
    ) -> BoxGitHostFuture<'a, (bool, bool)> {
        Box::pin(async move {
            self.validate_repo_host(&target.repository)?;
            let (owner, repo) = split_forgejo_repo(&target.repository)?;
            let pr_num = parse_forgejo_pr_number(target)?;
            let pr = self
                .client
                .get_pull_request(owner, repo, pr_num, AuthorityContext::Factory)
                .await
                .map_err(Self::map_forgejo_error)?;

            let mut undrafted = false;
            if is_forgejo_draft_pr(Some(pr.draft), &pr.title) {
                let ready_title = format_forgejo_pr_title(&pr.title, false);
                let updated = self
                    .client
                    .update_pull_request(
                        owner,
                        repo,
                        pr_num,
                        &ForgejoUpdatePullRequest {
                            title: Some(ready_title),
                            body: None,
                            base: None,
                            state: None,
                        },
                        AuthorityContext::Factory,
                    )
                    .await
                    .map_err(Self::map_forgejo_error)?;
                undrafted = !is_forgejo_draft_pr(Some(updated.draft), &updated.title);
            }

            let mut review_requested = false;
            let reviewer = reviewer_login.trim();
            if !reviewer.is_empty() {
                let already_requested = pr.requested_reviewers.iter().any(|u| {
                    u.effective_login().eq_ignore_ascii_case(reviewer)
                });
                let is_pr_author = pr
                    .user
                    .as_ref()
                    .is_some_and(|u| u.effective_login().eq_ignore_ascii_case(reviewer));
                if !already_requested && !is_pr_author {
                    match self
                        .client
                        .request_pull_request_reviewers(
                            owner,
                            repo,
                            pr_num,
                            std::slice::from_ref(&reviewer.to_string()),
                            AuthorityContext::Factory,
                        )
                        .await
                    {
                        Ok(()) => review_requested = true,
                        Err(ForgejoError::Api { status: 422, .. }) => {
                            // Forgejo rejects self-review / duplicate review requests with 422;
                            // treat only 422 as benign while propagating retryable/server/auth errors.
                            review_requested = false;
                        }
                        Err(err) => return Err(Self::map_forgejo_error(err)),
                    }
                }
            }

            Ok((undrafted, review_requested))
        })
    }

    fn find_open_pr_for_branch<'a>(
        &'a self,
        repository: &'a RepositoryRef,
        head_branch: &'a str,
    ) -> BoxGitHostFuture<'a, Option<PullRequestSnapshot>> {
        Box::pin(async move {
            self.validate_repo_host(repository)?;
            let (owner, repo) = split_forgejo_repo(repository)?;
            let open_prs = self
                .client
                .list_pull_requests(owner, repo, "open", AuthorityContext::Factory)
                .await
                .map_err(Self::map_forgejo_error)?;
            let matched = open_prs
                .into_iter()
                .find(|pr| pr.head.git_ref == head_branch && pr.head.is_same_repo(owner, repo));
            Ok(matched.map(|pr| self.snapshot_from_pr(repository, pr)))
        })
    }

    fn publish_pr_discussion_update<'a>(
        &'a self,
        target: &'a PullRequestRef,
        kind: &'a crate::ticket_tracker::TicketUpdateKind,
        authority: AuthorityContext,
    ) -> BoxGitHostFuture<'a, PublicationReceipt> {
        Box::pin(async move {
            self.validate_repo_host(&target.repository)?;
            let (owner, repo) = split_forgejo_repo(&target.repository)?;
            let pr_num = parse_forgejo_pr_number(target)?;
            let tracker_id = tsf_policy::identity::TicketTrackerId::new(self.host_id.as_str())
                .unwrap_or_else(|_| tsf_policy::identity::TicketTrackerId::github());
            let ticket_adapter = crate::forgejo_ticket_tracker::ForgejoTicketTracker::new(
                tracker_id.clone(),
                Arc::clone(&self.client),
            )
            .with_git_host_id(self.host_id.clone());
            let ticket_ref = tsf_policy::identity::TicketRef {
                tracker: tracker_id,
                ticket_id: format!("{owner}/{repo}#{pr_num}"),
                display_key: format!("#{pr_num}"),
                web_url: target.web_url.clone(),
            };
            let update = crate::ticket_tracker::TicketUpdate {
                repository: target.repository.clone(),
                ticket: ticket_ref,
                kind: kind.clone(),
                authority,
            };
            crate::ticket_tracker::TicketTracker::publish_update(&ticket_adapter, &update)
                .await
                .map_err(|err| match err {
                    crate::ticket_tracker::TicketTrackerError::RateLimited {
                        retry_after_secs,
                        message,
                    } => GitHostError::RateLimited {
                        retry_after_secs,
                        message,
                    },
                    crate::ticket_tracker::TicketTrackerError::NotFound(m) => {
                        GitHostError::NotFound(m)
                    }
                    crate::ticket_tracker::TicketTrackerError::InvalidTarget(m) => {
                        GitHostError::InvalidTarget(m)
                    }
                    crate::ticket_tracker::TicketTrackerError::UnauthorizedAuthority {
                        operation,
                        expected,
                        actual,
                    } => GitHostError::UnauthorizedAuthority {
                        operation,
                        expected,
                        actual,
                    },
                    other => GitHostError::Provider(other.to_string()),
                })
        })
    }

    fn merge_pr<'a>(
        &'a self,
        req: &'a ConditionalMergeRequest,
    ) -> BoxGitHostFuture<'a, MergeReceipt> {
        Box::pin(async move {
            self.validate_repo_host(&req.pull_request.repository)?;
            let (owner, repo) = split_forgejo_repo(&req.pull_request.repository)?;
            let pr_num = parse_forgejo_pr_number(&req.pull_request)?;
            let expected_head_sha = validate_expected_head_sha(&req.expected_head_sha)?;
            let method = match req.merge_method {
                MergeMethod::Squash => "squash",
                MergeMethod::Merge => "merge",
                MergeMethod::Rebase => "rebase",
            };
            let merge_req = ForgejoMergePullRequest {
                method: method.to_string(),
                head_commit_id: expected_head_sha.to_string(),
                merge_title_field: req.commit_title.clone(),
                merge_message_field: req.commit_message.clone(),
                force_merge: None,
            };

            let outcome = self
                .client
                .merge_pull_request(owner, repo, pr_num, &merge_req, req.authority)
                .await
                .map_err(Self::map_forgejo_error)?;

            match outcome {
                ForgejoMergeOutcome::Merged { message } => {
                    let pr_after = self
                        .client
                        .get_pull_request(owner, repo, pr_num, req.authority)
                        .await
                        .ok();
                    let merge_commit_sha = pr_after.and_then(|p| {
                        p.merged_commit_sha
                            .or(p.merge_commit_sha)
                            .filter(|s| !s.trim().is_empty())
                    });
                    Ok(MergeReceipt {
                        pull_request: req.pull_request.clone(),
                        merged: true,
                        merge_commit_sha,
                        message,
                        head_sha_mismatch: false,
                        not_mergeable: false,
                    })
                }
                ForgejoMergeOutcome::HeadShaMismatch { message } => Ok(MergeReceipt {
                    pull_request: req.pull_request.clone(),
                    merged: false,
                    merge_commit_sha: None,
                    message,
                    head_sha_mismatch: true,
                    not_mergeable: false,
                }),
                ForgejoMergeOutcome::NotMergeable { message } => Ok(MergeReceipt {
                    pull_request: req.pull_request.clone(),
                    merged: false,
                    merge_commit_sha: None,
                    message,
                    head_sha_mismatch: false,
                    not_mergeable: true,
                }),
            }
        })
    }
}

fn split_forgejo_repo(repo_ref: &RepositoryRef) -> Result<(&str, &str), GitHostError> {
    repo_ref.owner_and_repo().ok_or_else(|| {
        GitHostError::InvalidTarget(format!(
            "Forgejo repository '{}' must be in '<owner>/<repo>' form",
            repo_ref.repository
        ))
    })
}

fn parse_forgejo_pr_number(pr_ref: &PullRequestRef) -> Result<u64, GitHostError> {
    pr_ref.pull_request_id.parse::<u64>().map_err(|_| {
        GitHostError::InvalidTarget(format!(
            "Forgejo pull_request_id '{}' must be a numeric PR number",
            pr_ref.pull_request_id
        ))
    })
}

fn map_conclusion_to_forgejo_state(conclusion: CheckRunConclusion) -> &'static str {
    match conclusion {
        CheckRunConclusion::Success | CheckRunConclusion::Neutral => "success",
        CheckRunConclusion::Failure => "failure",
        CheckRunConclusion::ActionRequired => "warning",
    }
}

pub(crate) fn brake_status_external_id_marker(external_id: &str) -> String {
    format!("[tsf-id:{}]", external_id.trim())
}

fn format_brake_status_description(external_id: &str, summary_title: &str) -> String {
    let marker = brake_status_external_id_marker(external_id);
    let clean_title = summary_title.trim();
    let full = if clean_title.is_empty() {
        marker
    } else {
        format!("{marker} {clean_title}")
    };
    if full.chars().count() <= FORGEJO_STATUS_DESC_MAX_CHARS {
        full
    } else {
        full.chars()
            .take(FORGEJO_STATUS_DESC_MAX_CHARS)
            .collect::<String>()
    }
}

fn validate_expected_head_sha(raw: &str) -> Result<&str, GitHostError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed != raw
        || !(trimmed.len() == 40 || trimmed.len() == 64)
        || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(GitHostError::InvalidTarget(format!(
            "ConditionalMergeRequest.expected_head_sha '{raw}' must be a non-empty 40- or 64-character hex commit SHA"
        )));
    }
    Ok(trimmed)
}

/// UTF-8-safe check for Forgejo draft/WIP PR title prefixes (`WIP:`, `WIP `, `[WIP]`).
pub(crate) fn is_wip_title(title: &str) -> bool {
    let trimmed = title.trim_start();
    trimmed
        .get(..4)
        .is_some_and(|p| p.eq_ignore_ascii_case("wip:") || p.eq_ignore_ascii_case("wip "))
        || trimmed
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case("[wip]"))
}

/// Shared Forgejo draft PR predicate: `draft == Some(true)` OR a `WIP` title prefix
/// (explicit `draft: Some(false)` never suppresses a `WIP:` title).
pub(crate) fn is_forgejo_draft_pr(draft_field: Option<bool>, title: &str) -> bool {
    draft_field == Some(true) || is_wip_title(title)
}

fn format_forgejo_pr_title(title: &str, draft: bool) -> String {
    let trimmed = title.trim();
    if draft {
        if is_wip_title(trimmed) {
            trimmed.to_string()
        } else {
            format!("WIP: {trimmed}")
        }
    } else if trimmed
        .get(..4)
        .is_some_and(|p| p.eq_ignore_ascii_case("wip:"))
    {
        trimmed[4..].trim_start().to_string()
    } else if trimmed
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case("[wip]"))
    {
        trimmed[5..].trim_start().to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkout_refspecs_and_web_urls_contain_zero_github_hardcoding() {
        let host_id = GitHostId::new("forgejo_local").unwrap();
        let client = Arc::new(ForgejoClient::new("http://127.0.0.1:3000/").unwrap());
        let host = ForgejoGitHost::new(host_id.clone(), client);

        assert_eq!(host.adapter_kind(), GitHostAdapterKind::Forgejo);
        assert_eq!(
            host.repository_web_url("operator/demo"),
            "http://127.0.0.1:3000/operator/demo"
        );
        assert_eq!(
            host.pull_request_web_url("operator/demo", "7"),
            "http://127.0.0.1:3000/operator/demo/pulls/7"
        );
        assert_eq!(
            host.commit_web_url("operator/demo", "deadbeef"),
            "http://127.0.0.1:3000/operator/demo/commit/deadbeef"
        );

        let repo_ref = RepositoryRef::new(host_id, "operator/demo", None).unwrap();
        let pr_ref = PullRequestRef {
            repository: repo_ref.clone(),
            pull_request_id: "7".into(),
            display_key: "#7".into(),
            web_url: None,
        };
        let pr_head = ForgejoGitHost::checkout_refspec_for_target(
            "http://127.0.0.1:3000",
            &CheckoutTarget::PullRequestHead {
                pull_request: pr_ref.clone(),
                expected_sha: Some("aaaa".into()),
            },
        )
        .unwrap();
        assert_eq!(pr_head.remote_url, "http://127.0.0.1:3000/operator/demo.git");
        assert_eq!(pr_head.fetch_refspecs, vec!["+refs/pull/7/head:refs/tsf/pr/7/head"]);
        assert_eq!(pr_head.target_rev, "aaaa");

        let proposed = ForgejoGitHost::checkout_refspec_for_target(
            "http://127.0.0.1:3000",
            &CheckoutTarget::ProposedMerge {
                pull_request: pr_ref,
                expected_sha: None,
            },
        )
        .unwrap();
        assert_eq!(
            proposed.fetch_refspecs,
            vec!["+refs/pull/7/merge:refs/tsf/pr/7/merge"]
        );
        assert_eq!(proposed.target_rev, "refs/tsf/pr/7/merge");
    }

    #[test]
    fn draft_title_formatting_and_utf8_wip_predicate_are_safe() {
        assert_eq!(format_forgejo_pr_title("Add feature", true), "WIP: Add feature");
        assert_eq!(format_forgejo_pr_title("WIP: Add feature", true), "WIP: Add feature");
        assert_eq!(format_forgejo_pr_title("WIP: Add feature", false), "Add feature");
        assert_eq!(format_forgejo_pr_title("[WIP] Add feature", false), "Add feature");
        assert_eq!(format_forgejo_pr_title("Add feature", false), "Add feature");

        // Multibyte UTF-8 titles MUST NOT panic when checking prefix.
        assert!(!is_forgejo_draft_pr(Some(false), "éé"));
        assert!(!is_forgejo_draft_pr(None, "🚀 feat"));
        assert_eq!(format_forgejo_pr_title("éé feat", false), "éé feat");
        assert_eq!(format_forgejo_pr_title("🚀 feat", true), "WIP: 🚀 feat");

        // Explicit draft=Some(false) must NOT suppress a WIP: title.
        assert!(is_forgejo_draft_pr(Some(false), "WIP: still working"));
        assert!(is_forgejo_draft_pr(Some(false), "[WIP] still working"));
        assert!(is_forgejo_draft_pr(Some(true), "Ready looking title"));
    }

    #[tokio::test]
    async fn rejects_mismatched_git_host_and_invalid_expected_head_sha_fail_closed() {
        let host = ForgejoGitHost::new(
            GitHostId::new("forgejo_local").unwrap(),
            Arc::new(ForgejoClient::new("http://127.0.0.1:1").unwrap()),
        );
        let wrong_repo = RepositoryRef::new(GitHostId::github(), "operator/demo", None).unwrap();
        let err = host.inspect(&wrong_repo).await.unwrap_err();
        assert!(matches!(err, GitHostError::InvalidTarget(_)));

        let right_repo =
            RepositoryRef::new(GitHostId::new("forgejo_local").unwrap(), "operator/demo", None)
                .unwrap();
        let pr_ref = PullRequestRef {
            repository: right_repo,
            pull_request_id: "1".into(),
            display_key: "#1".into(),
            web_url: None,
        };
        for bad_sha in ["", "   ", "not-a-sha", "abc123", " 0000000000000000000000000000000000000000"] {
            let merge_err = host
                .merge_pr(&ConditionalMergeRequest {
                    pull_request: pr_ref.clone(),
                    expected_head_sha: bad_sha.into(),
                    merge_method: MergeMethod::Squash,
                    commit_title: None,
                    commit_message: None,
                    authority: AuthorityContext::Operator,
                    include_workflows_write: false,
                })
                .await
                .unwrap_err();
            assert!(
                matches!(merge_err, GitHostError::InvalidTarget(_)),
                "expected InvalidTarget for bad sha '{bad_sha}', got {merge_err:?}"
            );
        }
    }

    #[test]
    fn pr_adoption_head_repo_check_rejects_forks_and_missing_head_repo() {
        use crate::forgejo_client::{ForgejoPrBranchInfo, ForgejoPrBranchRepo, ForgejoUser};

        let same_repo = ForgejoPrBranchInfo {
            git_ref: "tsf/issue-7".into(),
            sha: "abc".into(),
            repo: Some(ForgejoPrBranchRepo {
                full_name: "operator/demo".into(),
                name: "demo".into(),
                owner: Some(ForgejoUser {
                    login: "operator".into(),
                    ..Default::default()
                }),
            }),
        };
        assert!(same_repo.is_same_repo("operator", "demo"));
        assert!(same_repo.is_same_repo("Operator", "DEMO"));

        let fork_repo = ForgejoPrBranchInfo {
            git_ref: "tsf/issue-7".into(),
            sha: "abc".into(),
            repo: Some(ForgejoPrBranchRepo {
                full_name: "attacker/demo".into(),
                name: "demo".into(),
                owner: Some(ForgejoUser {
                    login: "attacker".into(),
                    ..Default::default()
                }),
            }),
        };
        assert!(!fork_repo.is_same_repo("operator", "demo"));

        let missing_repo = ForgejoPrBranchInfo {
            git_ref: "tsf/issue-7".into(),
            sha: "abc".into(),
            repo: None,
        };
        assert!(!missing_repo.is_same_repo("operator", "demo"));
    }
}
