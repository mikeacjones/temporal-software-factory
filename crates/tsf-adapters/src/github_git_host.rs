//! GitHub implementation of the narrow [`GitHost`] adapter seam (ADR-0020, Spec §2.2).
//!
//! Strictly separates:
//! - [`AuthorityContext::Factory`]: GitHub App installation tokens via [`GitHubAppClient`]
//!   (never granted `workflows: write`, never allowed to reconcile repository rulesets).
//! - [`AuthorityContext::Operator`]: host `gh` CLI via [`GhCliOperatorClient`] and
//!   [`GhCliRulesetClient`] (privileged protections, bot-free `public_release` PRs, human merges).
//!
//! All GitHub-specific refspecs (`refs/pull/<n>/head`, `refs/pull/<n>/merge`) live exclusively
//! inside [`GitHubGitHost::checkout_refspec_for_target`].

use std::collections::BTreeMap;
use std::sync::Arc;

use tsf_policy::config::MergeMethod;
use tsf_policy::identity::{GitHostId, PullRequestRef, RepositoryRef, VerificationTarget};
use tsf_policy::protection::{ProtectionIntent, ProtectionReport};
use tsf_policy::trigger::{
    AuthorityContext, BrakePublicationPolicy, CheckoutTarget, PublicationReceipt,
};

use crate::gh_operator::{
    GhCliOperatorClient, GhOperatorError, OperatorGitHubClient, OperatorPrMergeMethod,
    OperatorPrMergeRequest,
};
use crate::gh_rulesets::{GhCliRulesetClient, GhRulesetsError};
use crate::git_host::{
    BoxGitHostFuture, BrakePublicationRequest, CheckoutSource, ConditionalMergeRequest, GitHost,
    GitHostError, MergeReceipt, PullRequestMutation, PullRequestSnapshot, RepositorySnapshot,
    ResolvedVerificationRevision,
};
use crate::github::{
    CreateCheckRunRequest, CreatePullRequestRequest, ExistingCheckRunSummary, GitHubAppClient,
    GitHubError, HumanSurface,
};
use crate::github_automerge::{SquashMergePullRequestOutcome, SquashMergePullRequestRequest};
use crate::github_rulesets::reconcile_github_protections_via_cli;
use crate::github_webhook::DEFAULT_GITHUB_WEB_BASE_URL;
use crate::time::current_unix_ms;

/// Production GitHub [`GitHost`] adapter wrapping [`GitHubAppClient`] (`Factory`) and
/// [`GhCliOperatorClient`] / [`GhCliRulesetClient`] (`Operator`).
pub struct GitHubGitHost {
    host_id: GitHostId,
    web_base_url: String,
    app_client: Arc<GitHubAppClient>,
    operator_client: Option<Arc<GhCliOperatorClient>>,
    rulesets_client: Option<GhCliRulesetClient>,
    app_integration_ids: BTreeMap<String, u64>,
    default_merge_method: MergeMethod,
    dry_run_protections: bool,
}

impl GitHubGitHost {
    /// Construct a new [`GitHubGitHost`] for the default `"github"` host ID.
    pub fn new(app_client: Arc<GitHubAppClient>) -> Self {
        Self {
            host_id: GitHostId::github(),
            web_base_url: DEFAULT_GITHUB_WEB_BASE_URL.to_string(),
            app_client,
            operator_client: None,
            rulesets_client: None,
            app_integration_ids: BTreeMap::new(),
            default_merge_method: MergeMethod::default(),
            dry_run_protections: false,
        }
    }

    pub fn with_host_id(mut self, host_id: GitHostId) -> Self {
        self.host_id = host_id;
        self
    }

    pub fn with_web_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.web_base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    pub fn with_operator_client(mut self, client: Arc<GhCliOperatorClient>) -> Self {
        self.operator_client = Some(client);
        self
    }

    pub fn with_rulesets_client(mut self, client: GhCliRulesetClient) -> Self {
        self.rulesets_client = Some(client);
        self
    }

    pub fn with_app_integration_ids(mut self, ids: BTreeMap<String, u64>) -> Self {
        self.app_integration_ids = ids
            .into_iter()
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v))
            .collect();
        self
    }

    pub fn with_default_merge_method(mut self, method: MergeMethod) -> Self {
        self.default_merge_method = method;
        self
    }

    pub fn with_dry_run_protections(mut self, dry_run: bool) -> Self {
        self.dry_run_protections = dry_run;
        self
    }

    pub fn app_client(&self) -> &Arc<GitHubAppClient> {
        &self.app_client
    }

    pub fn operator_client(&self) -> Option<&Arc<GhCliOperatorClient>> {
        self.operator_client.as_ref()
    }

    /// Pure GitHub translation from provider-agnostic [`CheckoutTarget`] to provider-resolved
    /// [`CheckoutSource`] refspecs.
    ///
    /// `refs/pull/<n>/head` and `refs/pull/<n>/merge` live exclusively inside this adapter.
    pub fn checkout_refspec_for_target(
        web_base_url: &str,
        target: &CheckoutTarget,
    ) -> Result<CheckoutSource, GitHostError> {
        let base = web_base_url.trim_end_matches('/');
        let repo_ref = target.repository();
        let (owner, repo) = split_github_repo(repo_ref)?;
        let remote_url = format!("{base}/{owner}/{repo}.git");

        match target {
            CheckoutTarget::PullRequestHead {
                pull_request,
                expected_sha,
            } => {
                let pr_num = parse_github_pr_number(pull_request)?;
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
                let pr_num = parse_github_pr_number(pull_request)?;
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

    fn map_github_error(err: GitHubError) -> GitHostError {
        match err {
            GitHubError::RateLimited {
                retry_after,
                message,
                ..
            } => GitHostError::RateLimited {
                retry_after_secs: retry_after.as_secs().max(1),
                message,
            },
            GitHubError::Api {
                status: 401 | 403,
                message,
            } => GitHostError::InvalidTarget(format!(
                "permanent GitHub authorization error (HTTP 401/403): {message}"
            )),
            GitHubError::UnknownOwner(owner) => {
                GitHostError::InvalidTarget(format!("unknown GitHub App owner '{owner}'"))
            }
            GitHubError::InvalidRepoSlug(slug) => {
                GitHostError::InvalidTarget(format!("invalid GitHub repository slug '{slug}'"))
            }
            GitHubError::Api { status: 404, message } => GitHostError::NotFound(message),
            GitHubError::Api {
                status: 409 | 405,
                message,
            } => GitHostError::Conflict(message),
            other => GitHostError::Provider(other.to_string()),
        }
    }

    fn map_operator_error(err: GhOperatorError) -> GitHostError {
        match err {
            GhOperatorError::Conflict(msg) => GitHostError::Conflict(msg),
            GhOperatorError::Validation(msg) => GitHostError::InvalidTarget(msg),
            other => GitHostError::Provider(other.to_string()),
        }
    }

    fn map_rulesets_error(err: GhRulesetsError) -> GitHostError {
        GitHostError::Provider(err.to_string())
    }
}

impl GitHost for GitHubGitHost {
    fn host_id(&self) -> &GitHostId {
        &self.host_id
    }

    fn adapter_kind(&self) -> tsf_policy::config::GitHostAdapterKind {
        tsf_policy::config::GitHostAdapterKind::Github
    }

    fn descriptor(&self) -> tsf_policy::console_contracts_v2::GitHostDescriptor {
        crate::git_host::git_host_descriptor_from_config(
            &self.host_id,
            &tsf_policy::config::GitHostConfig {
                adapter: tsf_policy::config::GitHostAdapterKind::Github,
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
            &["pull", pull_request_id.trim()],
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
            let (owner, repo) = split_github_repo(target)?;
            let meta = self
                .app_client
                .fetch_repository_metadata(owner, repo)
                .await
                .map_err(Self::map_github_error)?;
            let head_sha = HumanSurface::get_branch_sha(
                self.app_client.as_ref(),
                owner,
                repo,
                &meta.default_branch,
            )
            .await
            .map_err(Self::map_github_error)?;

            let web_url = meta
                .html_url
                .or_else(|| Some(self.repository_web_url(&target.repository)));
            let clone_url = meta
                .clone_url
                .unwrap_or_else(|| format!("{}/{owner}/{repo}.git", self.web_base_url));
            Ok(RepositorySnapshot {
                repository: RepositoryRef {
                    git_host: target.git_host.clone(),
                    repository: target.repository.clone(),
                    web_url,
                },
                default_branch: meta.default_branch,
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
        Box::pin(async move { Self::checkout_refspec_for_target(&self.web_base_url, target) })
    }

    fn resolve_verification_target<'a>(
        &'a self,
        target: &'a PullRequestRef,
        mode: VerificationTarget,
    ) -> BoxGitHostFuture<'a, ResolvedVerificationRevision> {
        Box::pin(async move {
            let (owner, repo) = split_github_repo(&target.repository)?;
            let pr_num = parse_github_pr_number(target)?;
            let info = self
                .app_client
                .fetch_pull_request_verification_info(owner, repo, pr_num)
                .await
                .map_err(Self::map_github_error)?;

            let resolved_sha = match mode {
                VerificationTarget::PullRequestHead => info.head_sha.clone(),
                VerificationTarget::BaseBranch => info.base_sha.clone(),
                VerificationTarget::ProposedMerge => {
                    if info.mergeable == Some(false) {
                        return Err(GitHostError::Conflict(format!(
                            "PR #{pr_num} on {owner}/{repo} has merge conflicts; proposed merge revision unavailable"
                        )));
                    }
                    info.merge_commit_sha
                        .clone()
                        .filter(|s| !s.trim().is_empty())
                        .ok_or_else(|| {
                            GitHostError::Conflict(format!(
                                "PR #{pr_num} on {owner}/{repo} has no computed merge_commit_sha yet"
                            ))
                        })?
                }
            };

            let mut pr_ref = target.clone();
            if pr_ref.web_url.is_none() {
                pr_ref.web_url = info
                    .html_url
                    .or_else(|| Some(self.pull_request_web_url(&target.repository.repository, &target.pull_request_id)));
            }

            Ok(ResolvedVerificationRevision {
                pull_request: pr_ref,
                target: mode,
                resolved_sha,
                head_sha: info.head_sha,
                base_sha: info.base_sha,
                is_mergeable: info.mergeable,
            })
        })
    }

    fn publish_brake<'a>(
        &'a self,
        req: &'a BrakePublicationRequest,
    ) -> BoxGitHostFuture<'a, PublicationReceipt> {
        Box::pin(async move {
            if req.policy == BrakePublicationPolicy::LedgerOnly {
                return Ok(PublicationReceipt {
                    external_id: req.external_id.clone(),
                    external_check_id: None,
                    published_sha: req.head_sha.clone(),
                    context_name: req.context_name.clone(),
                    published_at_ms: current_unix_ms(),
                });
            }

            let (owner, repo) = split_github_repo(&req.repository)?;

            // Step 1: Reconcile by deterministic `external_id` BEFORE creating a new Check Run
            // so retries after uncertain transport errors never duplicate checks (Spec §2.6).
            if let Some(existing) = self
                .app_client
                .find_check_run_by_external_id(
                    owner,
                    repo,
                    &req.head_sha,
                    &req.context_name,
                    &req.external_id,
                )
                .await
                .map_err(Self::map_github_error)?
            {
                validate_rediscovered_check_run(
                    &existing,
                    req.conclusion,
                    self.app_client.app_id_for_owner(owner),
                )?;
                let published_at_ms = resolve_github_check_run_published_at_ms(
                    existing.completed_at.as_deref(),
                    existing.started_at.as_deref(),
                    current_unix_ms(),
                );
                return Ok(PublicationReceipt {
                    external_id: req.external_id.clone(),
                    external_check_id: Some(existing.id.to_string()),
                    published_sha: req.head_sha.clone(),
                    context_name: req.context_name.clone(),
                    published_at_ms,
                });
            }

            // Step 2: Publish completed Check Run via Factory App installation token and preserve
            // GitHub's authoritative `completed_at` / `started_at` timestamp (Round 8 P1-1).
            let create_req = CreateCheckRunRequest {
                name: req.context_name.clone(),
                head_sha: req.head_sha.clone(),
                status: "completed".into(),
                conclusion: Some(req.conclusion),
                external_id: Some(req.external_id.clone()),
                output_title: req.summary_title.clone(),
                output_summary: req.summary_markdown.clone(),
                output_text: req.details_text.clone(),
            };
            let created = self
                .app_client
                .create_check_run_with_timestamps(owner, repo, &create_req)
                .await
                .map_err(Self::map_github_error)?;
            let published_at_ms = resolve_github_check_run_published_at_ms(
                created.completed_at.as_deref(),
                created.started_at.as_deref(),
                current_unix_ms(),
            );

            Ok(PublicationReceipt {
                external_id: req.external_id.clone(),
                external_check_id: Some(created.id.to_string()),
                published_sha: req.head_sha.clone(),
                context_name: req.context_name.clone(),
                published_at_ms,
            })
        })
    }

    fn reconcile_protections<'a>(
        &'a self,
        target: &'a RepositoryRef,
        intent: &'a ProtectionIntent,
        authority: AuthorityContext,
    ) -> BoxGitHostFuture<'a, ProtectionReport> {
        Box::pin(async move {
            // Strict authority separation: Factory App tokens NEVER reconcile repository rulesets.
            if authority != AuthorityContext::Operator {
                return Err(GitHostError::UnauthorizedAuthority {
                    operation: "reconcile_protections",
                    expected: AuthorityContext::Operator,
                    actual: authority,
                });
            }
            let (owner, repo) = split_github_repo(target)?;
            let rulesets_client = self
                .rulesets_client
                .clone()
                .unwrap_or_else(GhCliRulesetClient::resolve_default);
            let owner_owned = owner.to_string();
            let repo_owned = repo.to_string();
            let intent_owned = intent.clone();
            let app_integration_id = self
                .app_integration_ids
                .get(&owner.to_ascii_lowercase())
                .copied();
            let merge_method = self.default_merge_method;
            let dry_run = self.dry_run_protections;

            tokio::task::spawn_blocking(move || {
                reconcile_github_protections_via_cli(
                    &rulesets_client,
                    &owner_owned,
                    &repo_owned,
                    &intent_owned,
                    app_integration_id,
                    merge_method,
                    dry_run,
                )
            })
            .await
            .map_err(|e| GitHostError::Provider(format!("reconcile_protections task failed: {e}")))?
            .map_err(Self::map_rulesets_error)
        })
    }

    fn open_or_update_pr<'a>(
        &'a self,
        req: &'a PullRequestMutation,
        authority: AuthorityContext,
    ) -> BoxGitHostFuture<'a, PullRequestSnapshot> {
        Box::pin(async move {
            let (owner, repo) = split_github_repo(&req.repository)?;

            match authority {
                AuthorityContext::Factory => {
                    let pr_info = if let Some(existing_id) = req.existing_pull_request_id.as_deref()
                    {
                        let pr_num = existing_id.parse::<u64>().map_err(|_| {
                            GitHostError::InvalidTarget(format!(
                                "invalid GitHub pull request number '{existing_id}'"
                            ))
                        })?;
                        HumanSurface::update_pull_request_body(
                            self.app_client.as_ref(),
                            owner,
                            repo,
                            pr_num,
                            Some(&req.title),
                            &req.body,
                        )
                        .await
                        .map_err(Self::map_github_error)?
                    } else if let Some(existing) = HumanSurface::find_open_pr_for_branch(
                        self.app_client.as_ref(),
                        owner,
                        repo,
                        &req.head_branch,
                    )
                    .await
                    .map_err(Self::map_github_error)?
                    {
                        HumanSurface::update_pull_request_body(
                            self.app_client.as_ref(),
                            owner,
                            repo,
                            existing.number,
                            Some(&req.title),
                            &req.body,
                        )
                        .await
                        .map_err(Self::map_github_error)?
                    } else {
                        let create_req = CreatePullRequestRequest {
                            title: req.title.clone(),
                            head: req.head_branch.clone(),
                            base: req.base_branch.clone(),
                            body: req.body.clone(),
                            draft: req.draft,
                        };
                        HumanSurface::create_draft_pull_request(
                            self.app_client.as_ref(),
                            owner,
                            repo,
                            &create_req,
                        )
                        .await
                        .map_err(Self::map_github_error)?
                    };

                    let pr_id = pr_info.number.to_string();
                    let web_url = pr_info
                        .html_url
                        .or_else(|| Some(self.pull_request_web_url(&req.repository.repository, &pr_id)));
                    Ok(PullRequestSnapshot {
                        pull_request: PullRequestRef {
                            repository: req.repository.clone(),
                            pull_request_id: pr_id,
                            display_key: format!("#{}", pr_info.number),
                            web_url,
                        },
                        title: pr_info.title,
                        body: pr_info.body,
                        state: "open".into(),
                        is_draft: pr_info.draft,
                        merged: false,
                        head_branch: pr_info.head_ref,
                        head_sha: pr_info.head_sha,
                        base_branch: pr_info.base_ref,
                        base_sha: pr_info.base_sha,
                        mergeable: None,
                        labels: Vec::new(),
                        author_login: String::new(),
                        author_is_bot: false,
                    })
                }
                AuthorityContext::Operator => {
                    let op_client = self
                        .operator_client
                        .clone()
                        .unwrap_or_else(|| Arc::new(GhCliOperatorClient::resolve_default()));
                    let owner_owned = owner.to_string();
                    let repo_owned = repo.to_string();
                    let base = req.base_branch.clone();
                    let head = req.head_branch.clone();
                    let title = req.title.clone();
                    let body = req.body.clone();
                    let draft = req.draft;

                    let (pr_num, url) = tokio::task::spawn_blocking(move || {
                        op_client.open_or_find_pull_request(
                            &owner_owned,
                            &repo_owned,
                            &base,
                            &head,
                            &title,
                            &body,
                            draft,
                        )
                    })
                    .await
                    .map_err(|e| GitHostError::Provider(format!("operator PR task failed: {e}")))?
                    .map_err(Self::map_operator_error)?;

                    Ok(PullRequestSnapshot {
                        pull_request: PullRequestRef {
                            repository: req.repository.clone(),
                            pull_request_id: pr_num.to_string(),
                            display_key: format!("#{pr_num}"),
                            web_url: Some(url),
                        },
                        title: req.title.clone(),
                        body: req.body.clone(),
                        state: "open".into(),
                        is_draft: req.draft,
                        merged: false,
                        head_branch: req.head_branch.clone(),
                        head_sha: String::new(),
                        base_branch: req.base_branch.clone(),
                        base_sha: String::new(),
                        mergeable: None,
                        labels: Vec::new(),
                        author_login: String::new(),
                        author_is_bot: false,
                    })
                }
            }
        })
    }

    fn merge_pr<'a>(
        &'a self,
        req: &'a ConditionalMergeRequest,
    ) -> BoxGitHostFuture<'a, MergeReceipt> {
        Box::pin(async move {
            let (owner, repo) = split_github_repo(&req.pull_request.repository)?;
            let pr_num = parse_github_pr_number(&req.pull_request)?;

            match req.authority {
                AuthorityContext::Factory => {
                    let merge_req = SquashMergePullRequestRequest {
                        sha: req.expected_head_sha.clone(),
                        commit_title: req.commit_title.clone(),
                        commit_message: req.commit_message.clone(),
                        merge_method: Some(req.merge_method),
                        include_workflows_write: req.include_workflows_write,
                    };
                    let outcome = self
                        .app_client
                        .put_pull_request_squash_merge(owner, repo, pr_num, &merge_req)
                        .await
                        .map_err(Self::map_github_error)?;
                    match outcome {
                        SquashMergePullRequestOutcome::Merged { sha, message } => Ok(MergeReceipt {
                            pull_request: req.pull_request.clone(),
                            merged: true,
                            merge_commit_sha: (!sha.is_empty()).then_some(sha),
                            message,
                            head_sha_mismatch: false,
                            not_mergeable: false,
                        }),
                        SquashMergePullRequestOutcome::HeadShaMismatch { message, .. } => {
                            Ok(MergeReceipt {
                                pull_request: req.pull_request.clone(),
                                merged: false,
                                merge_commit_sha: None,
                                message,
                                head_sha_mismatch: true,
                                not_mergeable: false,
                            })
                        }
                        SquashMergePullRequestOutcome::NotMergeable { message, .. } => {
                            Ok(MergeReceipt {
                                pull_request: req.pull_request.clone(),
                                merged: false,
                                merge_commit_sha: None,
                                message,
                                head_sha_mismatch: false,
                                not_mergeable: true,
                            })
                        }
                    }
                }
                AuthorityContext::Operator => {
                    let op_client = self
                        .operator_client
                        .clone()
                        .unwrap_or_else(|| Arc::new(GhCliOperatorClient::resolve_default()));
                    let op_method = match req.merge_method {
                        MergeMethod::Squash => OperatorPrMergeMethod::Squash,
                        MergeMethod::Merge => OperatorPrMergeMethod::Merge,
                        MergeMethod::Rebase => OperatorPrMergeMethod::Rebase,
                    };
                    let op_req = OperatorPrMergeRequest {
                        owner: owner.to_string(),
                        repo: repo.to_string(),
                        pr_number: pr_num,
                        merge_method: op_method,
                        expected_head_sha: Some(req.expected_head_sha.clone()),
                        commit_title: req.commit_title.clone(),
                        commit_message: req.commit_message.clone(),
                    };
                    let res = tokio::task::spawn_blocking(move || {
                        op_client.merge_pull_request(&op_req)
                    })
                    .await
                    .map_err(|e| GitHostError::Provider(format!("operator merge task failed: {e}")))?;

                    match res {
                        Ok(receipt) => Ok(MergeReceipt {
                            pull_request: req.pull_request.clone(),
                            merged: receipt.merged,
                            merge_commit_sha: (!receipt.merge_commit_sha.is_empty())
                                .then_some(receipt.merge_commit_sha),
                            message: receipt.message,
                            head_sha_mismatch: false,
                            not_mergeable: false,
                        }),
                        Err(GhOperatorError::Conflict(msg)) => {
                            let lower = msg.to_ascii_lowercase();
                            let sha_mismatch = lower.contains("head branch was modified")
                                || lower.contains("head") && lower.contains("modified");
                            Ok(MergeReceipt {
                                pull_request: req.pull_request.clone(),
                                merged: false,
                                merge_commit_sha: None,
                                message: msg,
                                head_sha_mismatch: sha_mismatch,
                                not_mergeable: !sha_mismatch,
                            })
                        }
                        Err(other) => Err(Self::map_operator_error(other)),
                    }
                }
            }
        })
    }

    fn find_open_pr_for_branch<'a>(
        &'a self,
        repository: &'a RepositoryRef,
        head_branch: &'a str,
    ) -> BoxGitHostFuture<'a, Option<PullRequestSnapshot>> {
        Box::pin(async move {
            let (owner, repo) = split_github_repo(repository)?;
            let found = HumanSurface::find_open_pr_for_branch(
                self.app_client.as_ref(),
                owner,
                repo,
                head_branch,
            )
            .await
            .map_err(Self::map_github_error)?;
            Ok(found.map(|pr| PullRequestSnapshot {
                pull_request: PullRequestRef {
                    repository: repository.clone(),
                    pull_request_id: pr.number.to_string(),
                    display_key: format!("#{}", pr.number),
                    web_url: pr
                        .html_url
                        .or_else(|| Some(self.pull_request_web_url(&repository.repository, &pr.number.to_string()))),
                },
                title: pr.title,
                body: pr.body,
                state: "open".to_string(),
                is_draft: pr.draft,
                merged: false,
                head_branch: pr.head_ref,
                head_sha: pr.head_sha,
                base_branch: pr.base_ref,
                base_sha: pr.base_sha,
                mergeable: None,
                labels: Vec::new(),
                author_login: String::new(),
                author_is_bot: false,
            }))
        })
    }

    fn publish_pr_discussion_update<'a>(
        &'a self,
        target: &'a PullRequestRef,
        kind: &'a crate::ticket_tracker::TicketUpdateKind,
        authority: AuthorityContext,
    ) -> BoxGitHostFuture<'a, PublicationReceipt> {
        Box::pin(async move {
            use crate::ticket_tracker::TicketUpdateKind;
            if authority != AuthorityContext::Factory {
                return Err(GitHostError::UnauthorizedAuthority {
                    operation: "publish_pr_discussion_update",
                    expected: AuthorityContext::Factory,
                    actual: authority,
                });
            }
            let (owner, repo) = split_github_repo(&target.repository)?;
            let pr_num = parse_github_pr_number(target)?;
            let external_id = match kind {
                TicketUpdateKind::PinnedStatusComment { workitem_id, body } => {
                    let cid = HumanSurface::upsert_pinned_status_comment(
                        self.app_client.as_ref(),
                        owner,
                        repo,
                        pr_num,
                        workitem_id,
                        body,
                    )
                    .await
                    .map_err(Self::map_github_error)?;
                    cid.to_string()
                }
                TicketUpdateKind::Comment { body } => {
                    let cid = HumanSurface::create_comment(
                        self.app_client.as_ref(),
                        owner,
                        repo,
                        pr_num,
                        body,
                    )
                    .await
                    .map_err(Self::map_github_error)?;
                    cid.to_string()
                }
                TicketUpdateKind::AddLabels { labels } => {
                    HumanSurface::add_labels(self.app_client.as_ref(), owner, repo, pr_num, labels)
                        .await
                        .map_err(Self::map_github_error)?;
                    format!("labels-add:{pr_num}")
                }
                TicketUpdateKind::RemoveLabel { label } => {
                    HumanSurface::remove_label(self.app_client.as_ref(), owner, repo, pr_num, label)
                        .await
                        .map_err(Self::map_github_error)?;
                    format!("label-remove:{pr_num}")
                }
                TicketUpdateKind::Close { .. } => {
                    return Err(GitHostError::UnsupportedCapability(
                        "closing standalone PRs via discussion update is unsupported".into(),
                    ));
                }
            };
            Ok(PublicationReceipt {
                external_id: external_id.clone(),
                external_check_id: Some(external_id),
                published_sha: String::new(),
                context_name: "pr-discussion".to_string(),
                published_at_ms: crate::time::current_unix_ms(),
            })
        })
    }
}

fn split_github_repo(repo_ref: &RepositoryRef) -> Result<(&str, &str), GitHostError> {
    repo_ref.owner_and_repo().ok_or_else(|| {
        GitHostError::InvalidTarget(format!(
            "GitHub repository '{}' must be in '<owner>/<repo>' form",
            repo_ref.repository
        ))
    })
}

fn parse_github_pr_number(pr_ref: &PullRequestRef) -> Result<u64, GitHostError> {
    pr_ref.pull_request_id.parse::<u64>().map_err(|_| {
        GitHostError::InvalidTarget(format!(
            "GitHub pull_request_id '{}' must be a numeric PR number",
            pr_ref.pull_request_id
        ))
    })
}

/// Fail closed unless a rediscovered GitHub Check Run matching `external_id` is:
/// 1. `status == "completed"`,
/// 2. `conclusion` matching `expected_conclusion` (case-insensitive), AND
/// 3. owned by the configured Factory GitHub App (`existing.app.id == expected_app_id`).
///
/// Prevents minting a false [`PublicationReceipt`] from an in-progress run, mismatched
/// verdict, or spoofed third-party Check Run sharing `external_id` (Round 9 P1-2).
fn validate_rediscovered_check_run(
    existing: &ExistingCheckRunSummary,
    expected_conclusion: tsf_policy::fault::CheckRunConclusion,
    expected_app_id: Option<u64>,
) -> Result<(), GitHostError> {
    if !existing.status.trim().eq_ignore_ascii_case("completed") {
        return Err(GitHostError::Conflict(format!(
            "rediscovered GitHub check run {} has non-completed status '{}' (expected 'completed')",
            existing.id, existing.status
        )));
    }
    let expected_conc = expected_conclusion.as_str();
    let actual_conc = existing.conclusion.as_deref().map(str::trim);
    if !actual_conc.is_some_and(|c| c.eq_ignore_ascii_case(expected_conc)) {
        return Err(GitHostError::Conflict(format!(
            "rediscovered GitHub check run {} has mismatched conclusion {:?} (expected '{}')",
            existing.id, actual_conc, expected_conc
        )));
    }
    let Some(expected_id) = expected_app_id else {
        return Err(GitHostError::Conflict(format!(
            "cannot verify factory GitHub App ownership for rediscovered check run {}: no configured app_id",
            existing.id
        )));
    };
    let actual_app_id = existing.app.as_ref().map(|a| a.id);
    if actual_app_id != Some(expected_id) {
        return Err(GitHostError::Conflict(format!(
            "rediscovered GitHub check run {} belongs to foreign/unknown GitHub App {:?} (expected factory app_id={})",
            existing.id, actual_app_id, expected_id
        )));
    }
    Ok(())
}

/// Resolve the authoritative publication timestamp (Unix milliseconds) for a rediscovered
/// GitHub Check Run from GitHub's RFC-3339 `completed_at` (falling back to `started_at`,
/// and only to `fallback_now_ms` if neither provider timestamp is present/valid) so
/// idempotent retries NEVER overwrite historical timestamps with `now_ms` (Round 7 P1-2).
fn resolve_github_check_run_published_at_ms(
    completed_at: Option<&str>,
    started_at: Option<&str>,
    fallback_now_ms: i64,
) -> i64 {
    completed_at
        .and_then(crate::time::parse_rfc3339_ms)
        .or_else(|| started_at.and_then(crate::time::parse_rfc3339_ms))
        .and_then(|ms| i64::try_from(ms).ok())
        .unwrap_or(fallback_now_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round7_p1_2_rediscovered_check_run_uses_authoritative_github_timestamps() {
        let fallback_now_ms = 1_900_000_000_000i64;
        let completed = "2026-12-22T01:02:03Z";
        let started = "2026-12-22T01:00:00Z";
        let expected_completed_ms =
            i64::try_from(crate::time::parse_rfc3339_ms(completed).unwrap()).unwrap();
        let expected_started_ms =
            i64::try_from(crate::time::parse_rfc3339_ms(started).unwrap()).unwrap();

        // Prefers completed_at over started_at and fallback_now_ms.
        assert_eq!(
            resolve_github_check_run_published_at_ms(
                Some(completed),
                Some(started),
                fallback_now_ms,
            ),
            expected_completed_ms
        );

        // Falls back to started_at when completed_at is missing.
        assert_eq!(
            resolve_github_check_run_published_at_ms(None, Some(started), fallback_now_ms),
            expected_started_ms
        );

        // Falls back to fallback_now_ms only when neither provider timestamp is present.
        assert_eq!(
            resolve_github_check_run_published_at_ms(None, None, fallback_now_ms),
            fallback_now_ms
        );
    }

    #[tokio::test]
    async fn round8_p1_1_newly_created_check_run_records_authoritative_github_completed_at() {
        use std::process::Command;

        use axum::routing::{get, post};
        use axum::{Json, Router};
        use serde_json::json;
        use tempfile::TempDir;
        use tokio::net::TcpListener;
        use tsf_policy::config::GitHubAppConfig;
        use tsf_policy::fault::CheckRunConclusion;
        use tsf_policy::identity::{GitHostId, RepositoryRef};

        use crate::keychain::{InMemorySecretStore, SecretStore};

        let tmp = TempDir::new().unwrap();
        let priv_path = tmp.path().join("app.pem");
        let status = Command::new("/usr/bin/openssl")
            .args(["genrsa", "-out", priv_path.to_str().unwrap(), "2048"])
            .status()
            .expect("openssl genrsa failed");
        assert!(status.success());
        let priv_pem = std::fs::read(&priv_path).unwrap();

        let authoritative_completed_at = "2026-12-22T02:01:05Z";
        let expected_ms =
            i64::try_from(crate::time::parse_rfc3339_ms(authoritative_completed_at).unwrap())
                .unwrap();

        let app = Router::new()
            .route(
                "/app/installations",
                get(|| async {
                    Json(json!([{
                        "id": 777,
                        "account": { "login": "mikeacjones" }
                    }]))
                }),
            )
            .route(
                "/app/installations/777/access_tokens",
                post(|| async {
                    Json(json!({
                        "token": "ghs_test_token_round8",
                        "expires_at": "2099-01-01T00:00:00Z"
                    }))
                }),
            )
            .route(
                "/repos/mikeacjones/shelfarr/commits/{sha}/check-runs",
                get(|| async { Json(json!({ "check_runs": [] })) }),
            )
            .route(
                "/repos/mikeacjones/shelfarr/check-runs",
                post(move || async move {
                    Json(json!({
                        "id": 9001,
                        "html_url": "https://github.com/mikeacjones/shelfarr/runs/9001",
                        "started_at": "2026-12-22T02:00:00Z",
                        "completed_at": authoritative_completed_at
                    }))
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
        store
            .set_secret("github_app_private_key", &priv_pem)
            .unwrap();
        let cfg = GitHubAppConfig {
            app_id: 123_456,
            app_slug: "tsf-factory".into(),
            installation_id: 777,
            private_key_keychain_account: "github_app_private_key".into(),
            webhook_secret_keychain_account: "github_webhook_secret".into(),
        };
        let apps = BTreeMap::from([("mikeacjones".to_string(), cfg)]);
        let client = Arc::new(
            GitHubAppClient::new(apps, store)
                .unwrap()
                .with_api_base_url(format!("http://{addr}")),
        );
        let adapter = GitHubGitHost::new(client);

        let receipt = adapter
            .publish_brake(&BrakePublicationRequest {
                external_id: "tsf:shelfarr:wi/base/r8:run-r8".into(),
                repository: RepositoryRef::new(
                    GitHostId::github(),
                    "mikeacjones/shelfarr",
                    None,
                )
                .unwrap(),
                head_sha: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b".into(),
                policy: BrakePublicationPolicy::BaseBranch,
                conclusion: CheckRunConclusion::Success,
                context_name: "tsf/check".into(),
                summary_title: "tsf/check passed".into(),
                summary_markdown: "all checks green".into(),
                details_text: None,
            })
            .await
            .expect("publish_brake on newly created check run should succeed");

        assert_eq!(receipt.external_check_id.as_deref(), Some("9001"));
        assert_eq!(
            receipt.published_at_ms, expected_ms,
            "newly created check run MUST record GitHub's authoritative completed_at timestamp!"
        );

        srv.abort();
    }

    #[test]
    fn round9_p1_2_rediscovered_check_run_requires_completed_matching_conclusion_and_factory_app() {
        use tsf_policy::fault::CheckRunConclusion;

        use crate::github::ExistingCheckRunAppSummary;

        let base = ExistingCheckRunSummary {
            id: 4242,
            name: "tsf/check".into(),
            external_id: Some("tsf/shelfarr/wi/base/1".into()),
            head_sha: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b".into(),
            status: "completed".into(),
            conclusion: Some("success".into()),
            started_at: Some("2026-12-22T01:00:00Z".into()),
            completed_at: Some("2026-12-22T01:02:00Z".into()),
            app: Some(ExistingCheckRunAppSummary {
                id: 123_456,
                slug: Some("tsf-factory".into()),
            }),
        };

        // (d) Matching completed + matching conclusion + matching factory app_id -> accepted!
        assert!(
            validate_rediscovered_check_run(&base, CheckRunConclusion::Success, Some(123_456))
                .is_ok()
        );

        // (a) Incomplete status = "in_progress" -> rejected!
        let mut in_progress = base.clone();
        in_progress.status = "in_progress".into();
        let err_status = validate_rediscovered_check_run(
            &in_progress,
            CheckRunConclusion::Success,
            Some(123_456),
        )
        .expect_err("in_progress check run MUST fail closed");
        assert!(err_status.to_string().contains("non-completed status"));

        // (b) Mismatched conclusion = "failure" when expecting Success -> rejected!
        let mut wrong_conclusion = base.clone();
        wrong_conclusion.conclusion = Some("failure".into());
        let err_conc = validate_rediscovered_check_run(
            &wrong_conclusion,
            CheckRunConclusion::Success,
            Some(123_456),
        )
        .expect_err("mismatched conclusion MUST fail closed");
        assert!(err_conc.to_string().contains("mismatched conclusion"));

        // (c) Foreign app.id (or missing app) -> rejected!
        let mut foreign_app = base.clone();
        foreign_app.app = Some(ExistingCheckRunAppSummary {
            id: 999_999,
            slug: Some("third-party-ci".into()),
        });
        let err_foreign = validate_rediscovered_check_run(
            &foreign_app,
            CheckRunConclusion::Success,
            Some(123_456),
        )
        .expect_err("foreign GitHub App MUST fail closed");
        assert!(err_foreign.to_string().contains("foreign/unknown GitHub App"));

        let mut missing_app = base;
        missing_app.app = None;
        assert!(
            validate_rediscovered_check_run(
                &missing_app,
                CheckRunConclusion::Success,
                Some(123_456),
            )
            .is_err()
        );
    }
}
