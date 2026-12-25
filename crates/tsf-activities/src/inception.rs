//! Stage 2 `ProvisionRepository` Orchestrator activity executor for two-stage greenfield
//! Project inception (`workitem/inception/<ulid>`, Spec §2.1 #5, ADR-0011, `#35`).

use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use temporalio_sdk::activities::ActivityError;
use temporalio_sdk::error::ApplicationFailure;
use tsf_adapters::gh_operator::{GhCliOperatorClient, GhOperatorError};
use tsf_adapters::gh_rulesets::{GhCliRulesetClient, ReconcileRepoProtectionsRequest};
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::git_publish::{SeedCommitPublishRequest, publish_signed_seed_commit};
use tsf_adapters::github::HumanSurface;
use tsf_adapters::github_inception::{
    mark_inception_reservation_completed, release_inception_reservation_atomic,
    reserve_inception_slug_atomic, upsert_inception_project_atomic,
};
use tsf_adapters::keychain::SecretStore;
use tsf_adapters::signing::SshCommitSigner;
use tsf_adapters::time::current_unix_secs;
use tsf_policy::config::{AutonomyMode, RepoRole};
use tsf_policy::fault::FaultCode;
use tsf_policy::implement::compute_issue_body_sha256;
use tsf_policy::inception::{
    INCEPTION_WAYFINDER_LABEL, InceptionSeedSpec, inception_issue_dedupe_marker,
    render_inception_seed_files, render_wayfinder_seed_issue_body,
    render_wayfinder_seed_issue_title, validate_inception_repo_slug,
};
use tsf_policy::wayfinder::WayfinderTicketMode;
use tsf_policy::webhook::workitem_issue_workflow_id;
use tsf_policy::workitem::{DEFAULT_OPERATOR_LOGIN, WorkItemKind};
use tsf_workflows::WorkflowTimingConfig;
use tsf_workflows::activities::{ProvisionRepositoryInput, ProvisionRepositoryOutput};
use tsf_workflows::workitem::{WorkItemSignal, WorkItemWorkflowInput};

use crate::github_error_to_activity_error;
use crate::webhook::WebhookTriggerClient;

/// Injectable execution seam for `OrchestratorActivities::provision_repository`.
pub trait ProvisionRepositoryExecutor: Send + Sync {
    fn provision_repository<'a>(
        &'a self,
        input: ProvisionRepositoryInput,
    ) -> Pin<Box<dyn Future<Output = Result<ProvisionRepositoryOutput, ActivityError>> + Send + 'a>>;
}

/// Configuration for [`LiveProvisionRepositoryExecutor`].
#[derive(Clone)]
pub struct LiveProvisionRepositoryConfig {
    pub state_dir: PathBuf,
    pub github: Arc<dyn HumanSurface>,
    pub secret_store: Arc<dyn SecretStore>,
    /// Keychain account holding the OpenSSH Ed25519 signing private key (`github-ssh-signing-ed25519`).
    pub signing_key_account: String,
    pub committer_name: String,
    pub committer_email: String,
    /// Optional explicit path to `gh` CLI (defaults to `/opt/homebrew/bin/gh` or `gh`).
    pub gh_bin: Option<PathBuf>,
    /// Optional local/test git remote base directory or URL (defaults to `https://github.com`).
    pub git_remote_base_url: Option<String>,
    /// Optional GitHub App integration ID pinned on `tsf/*` Ruleset status checks.
    pub app_integration_id: Option<u64>,
}

/// Production retryable `ProvisionRepository` executor on `orchestrator` (`#35`).
pub struct LiveProvisionRepositoryExecutor {
    cfg: LiveProvisionRepositoryConfig,
    app_ids_by_owner: BTreeMap<String, u64>,
    trigger_client: Option<Arc<dyn WebhookTriggerClient>>,
    operator_login: String,
}

impl LiveProvisionRepositoryExecutor {
    pub fn new(cfg: LiveProvisionRepositoryConfig) -> Self {
        Self {
            cfg,
            app_ids_by_owner: BTreeMap::new(),
            trigger_client: None,
            operator_login: "mikeacjones".into(),
        }
    }

    /// Supply per-owner GitHub App integration IDs (`owner -> app_id`) from `host.toml`.
    pub fn with_app_ids_by_owner(mut self, map: BTreeMap<String, u64>) -> Self {
        self.app_ids_by_owner = map
            .into_iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v))
            .collect();
        self
    }

    /// Attach a [`WebhookTriggerClient`] so greenfield `Inception` Issue `#1` (`wayfinder:map`)
    /// immediately dispatches Round 1 of stateless `Wayfinder` planning upon completion (`#48` AC 1).
    pub fn with_trigger_client(mut self, client: Arc<dyn WebhookTriggerClient>) -> Self {
        self.trigger_client = Some(client);
        self
    }

    /// Override the operator GitHub login passed to the dispatched `Wayfinder` Work item.
    pub fn with_operator_login(mut self, login: impl Into<String>) -> Self {
        self.operator_login = login.into();
        self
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

    fn ruleset_client(&self) -> GhCliRulesetClient {
        match &self.cfg.gh_bin {
            Some(bin) => GhCliRulesetClient::for_github_com(bin.clone()),
            None => GhCliRulesetClient::resolve_default().with_hostname("github.com"),
        }
    }

    fn operator_client(&self) -> GhCliOperatorClient {
        let gh_bin = self.ruleset_client().gh_bin().to_path_buf();
        GhCliOperatorClient::for_github_com(gh_bin, DEFAULT_OPERATOR_LOGIN)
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
}

impl ProvisionRepositoryExecutor for LiveProvisionRepositoryExecutor {
    fn provision_repository<'a>(
        &'a self,
        input: ProvisionRepositoryInput,
    ) -> Pin<Box<dyn Future<Output = Result<ProvisionRepositoryOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            if let Err(reason) = validate_inception_repo_slug(&input.slug) {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "invalid inception repository slug '{}': {reason}",
                        input.slug
                    )),
                )));
            }

            let owner_str = input.owner.as_str();
            let full_repo = format!("{owner_str}/{}", input.slug);

            // Step 0: Acquire atomic `(owner, slug)` reservation lock in the host Project registry
            // BEFORE invoking `gh repo create` (idempotent when retried by the same `inception_id`,
            // including post-completion retries where the transient lock was already deleted and
            // GitHub Issue #1 carries `<!-- tsf-inception: <inception_id> -->`; non-retryable
            // failure when colliding with another enrolled project or competing inception).
            {
                let state_dir = self.cfg.state_dir.clone();
                let inception_id = input.inception_id.clone();
                let owner_owned = owner_str.to_string();
                let slug_owned = input.slug.clone();
                let reserve_res = tokio::task::spawn_blocking(move || {
                    reserve_inception_slug_atomic(
                        &state_dir,
                        &inception_id,
                        &owner_owned,
                        &slug_owned,
                    )
                })
                .await
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("reservation task panicked: {e}"),
                    )))
                })?;

                if let Err(reason) = reserve_res {
                    let marker = inception_issue_dedupe_marker(&input.inception_id);
                    let owned_by_completed_self = self
                        .cfg
                        .github
                        .repo_exists(owner_str, &input.slug)
                        .await
                        .unwrap_or(false)
                        && self
                            .cfg
                            .github
                            .list_repo_issues(owner_str, &input.slug, 50)
                            .await
                            .is_ok_and(|issues| issues.iter().any(|iss| iss.body.contains(&marker)));
                    if !owned_by_completed_self {
                        return Err(ActivityError::Application(Box::new(
                            ApplicationFailure::non_retryable(reason),
                        )));
                    }
                }
            }

            // Step 1: Create empty GitHub repository (`--private` by default) ONLY if absent.
            let already_exists = self
                .cfg
                .github
                .repo_exists(owner_str, &input.slug)
                .await
                .map_err(|err| github_error_to_activity_error("repo_exists", err))?;

            let repo_created = if already_exists {
                false
            } else {
                let operator = self.operator_client();
                let owner_owned = owner_str.to_string();
                let slug_owned = input.slug.clone();
                let vis_flag = input.visibility.gh_create_flag().to_string();
                let create_res = match tokio::task::spawn_blocking(move || {
                    operator.create_repository(&owner_owned, &slug_owned, &vis_flag)
                })
                .await
                {
                    Ok(res) => res,
                    Err(e) => {
                        let _ = release_inception_reservation_atomic(
                            &self.cfg.state_dir,
                            &input.inception_id,
                            owner_str,
                            &input.slug,
                        );
                        return Err(ActivityError::Application(Box::new(
                            ApplicationFailure::non_retryable(format!(
                                "gh repo create task panicked: {e}"
                            )),
                        )));
                    }
                };

                match create_res {
                    Ok(_) => true,
                    Err(GhOperatorError::Spawn { source, .. }) => {
                        let _ = release_inception_reservation_atomic(
                            &self.cfg.state_dir,
                            &input.inception_id,
                            owner_str,
                            &input.slug,
                        );
                        return Err(ActivityError::Application(Box::new(
                            ApplicationFailure::builder(format!(
                                "failed to spawn gh repo create for '{full_repo}': {source}"
                            ))
                            .type_name(FaultCode::NetworkBlip.as_str().to_string())
                            .build(),
                        )));
                    }
                    Err(err) => {
                        // Check whether `gh repo create` actually succeeded right before a transient drop.
                        let exists_now = self
                            .cfg
                            .github
                            .repo_exists(owner_str, &input.slug)
                            .await
                            .unwrap_or(false);
                        if !exists_now {
                            // Release the local reservation lock when no GitHub repo was created so
                            // permanent errors or cancelled retries never leave the slug wedged; any
                            // Temporal retry re-acquires the lock atomically in Step 0.
                            let _ = release_inception_reservation_atomic(
                                &self.cfg.state_dir,
                                &input.inception_id,
                                owner_str,
                                &input.slug,
                            );
                            let stderr = match err {
                                GhOperatorError::CommandFailed { stderr, .. } => stderr,
                                other => other.to_string(),
                            };
                            return Err(ActivityError::Application(Box::new(
                                ApplicationFailure::builder(format!(
                                    "gh repo create '{full_repo}' failed: {stderr}"
                                ))
                                .type_name(FaultCode::NetworkBlip.as_str().to_string())
                                .build(),
                            )));
                        }
                        false
                    }
                }
            };

            // Step 2: Author & push `Verified` `mikeacjones`-SSH-signed seed commit (`README.md`,
            // `AGENTS.md`, `.tsf.toml`) ONLY when remote `main` is unborn.
            let (remote_url, is_local) = self.resolve_remote_url(owner_str, &input.slug);
            let git_auth = if is_local {
                GitAuth::None
            } else {
                let tok = self
                    .cfg
                    .github
                    .mint_git_write_token(owner_str, &input.slug)
                    .await
                    .map_err(|err| github_error_to_activity_error("mint_git_write_token", err))?;
                GitAuth::https_bearer_token(tok.as_str())
            };

            let existing_main_sha = self
                .cfg
                .github
                .get_branch_sha(owner_str, &input.slug, "main")
                .await
                .map_err(|err| github_error_to_activity_error("get_branch_sha(main)", err))?;

            let (seed_commit_sha, seed_pushed) = if let Some(sha) = existing_main_sha {
                (sha, false)
            } else {
                let signer = self.load_signer()?;
                let seed_strings = render_inception_seed_files(&InceptionSeedSpec {
                    owner: input.owner,
                    slug: input.slug.clone(),
                    idea: input.idea.clone(),
                    rationale: input.rationale.clone(),
                    pool: input.pool,
                });
                let files: BTreeMap<String, Vec<u8>> = seed_strings
                    .into_iter()
                    .map(|(k, v)| (k, v.into_bytes()))
                    .collect();
                let seed_req = SeedCommitPublishRequest {
                    remote_url: remote_url.clone(),
                    auth: git_auth.clone(),
                    branch_name: "main".into(),
                    files,
                    committer_name: self.cfg.committer_name.clone(),
                    committer_email: self.cfg.committer_email.clone(),
                    timestamp_secs: current_unix_secs() as i64,
                    commit_message: format!(
                        "chore: bootstrap {} via TSF greenfield inception\n",
                        input.slug
                    ),
                };
                let pub_res =
                    tokio::task::spawn_blocking(move || publish_signed_seed_commit(&seed_req, &signer))
                        .await
                        .map_err(|e| {
                            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                                format!("publish_signed_seed_commit panicked: {e}"),
                            )))
                        })?
                        .map_err(|e| {
                            ActivityError::Application(Box::new(
                                ApplicationFailure::builder(format!(
                                    "failed to publish signed seed commit for '{full_repo}': {e}"
                                ))
                                .type_name(FaultCode::NetworkBlip.as_str().to_string())
                                .build(),
                            ))
                        })?;
                (pub_res.commit_sha, pub_res.pushed)
            };

            // Step 3: Idempotently reconcile `tsf-default-branch`, `tsf-immutable-tags`,
            // and GitHub Immutable Releases (`PUT repos/{owner}/{slug}/immutable-releases`).
            {
                let ruleset_client = self.ruleset_client();
                let app_id = self
                    .app_ids_by_owner
                    .get(&owner_str.to_ascii_lowercase())
                    .copied()
                    .or(self.cfg.app_integration_id);
                let prot_req = ReconcileRepoProtectionsRequest {
                    owner: owner_str.to_string(),
                    repo: input.slug.clone(),
                    role: RepoRole::Primary,
                    autonomy_mode: AutonomyMode::HumanMerge,
                    app_integration_id: app_id,
                    merge_method: tsf_policy::config::MergeMethod::default(),
                    dry_run: false,
                };
                tokio::task::spawn_blocking(move || {
                    ruleset_client.reconcile_repo_protections(&prot_req)
                })
                .await
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("reconcile_repo_protections panicked: {e}"),
                    )))
                })?
                .map_err(|e| {
                    ActivityError::Application(Box::new(
                        ApplicationFailure::builder(format!(
                            "failed to reconcile repository protections for '{full_repo}': {e}"
                        ))
                        .type_name(FaultCode::NetworkBlip.as_str().to_string())
                        .build(),
                    ))
                })?;
            }

            // Step 4: Initialize local host bare mirror (`mirrors/<owner>__<slug>.git`) and
            // atomically register Project in `projects.toml` (`autonomy_mode = "human_merge"`).
            let mirror_sync = {
                let state_dir = self.cfg.state_dir.clone();
                let sync_req = MirrorSyncRequest {
                    owner: owner_str.to_string(),
                    repo: input.slug.clone(),
                    remote_url,
                    auth: git_auth,
                    extra_refspecs: Vec::new(),
                    target_rev: Some(seed_commit_sha.clone()),
                };
                tokio::task::spawn_blocking(move || {
                    BareMirrorStore::in_state_dir(&state_dir).sync_repo(&sync_req)
                })
                .await
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("bare mirror sync panicked: {e}"),
                    )))
                })?
                .map_err(|e| {
                    ActivityError::Application(Box::new(
                        ApplicationFailure::builder(format!(
                            "failed to initialize bare mirror for '{full_repo}': {e}"
                        ))
                        .type_name(FaultCode::NetworkBlip.as_str().to_string())
                        .build(),
                    ))
                })?
            };

            {
                let state_dir = self.cfg.state_dir.clone();
                let inception_id = input.inception_id.clone();
                let owner = input.owner;
                let slug = input.slug.clone();
                tokio::task::spawn_blocking(move || {
                    upsert_inception_project_atomic(&state_dir, &inception_id, owner, &slug)
                })
                .await
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("upsert_inception_project_atomic panicked: {e}"),
                    )))
                })?
                .map_err(|reason| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(reason)))
                })?;
            }

            // Step 5: Ensure `wayfinder:map` label exists and idempotently open Issue `#1`
            // (checking `<!-- tsf-inception: <ulid> -->` or existing `wayfinder:map` Issue `#1` first!).
            self.cfg
                .github
                .ensure_label(
                    owner_str,
                    &input.slug,
                    INCEPTION_WAYFINDER_LABEL,
                    "1d76db",
                    "TSF Wayfinder planning and architecture map",
                )
                .await
                .map_err(|err| github_error_to_activity_error("ensure_label(wayfinder:map)", err))?;

            let existing_issues = self
                .cfg
                .github
                .list_repo_issues(owner_str, &input.slug, 50)
                .await
                .map_err(|err| github_error_to_activity_error("list_repo_issues", err))?;

            let marker = inception_issue_dedupe_marker(&input.inception_id);
            let existing_wayfinder = existing_issues.into_iter().find(|iss| {
                iss.body.contains(&marker)
                    || (iss.number == 1
                        && iss
                            .labels
                            .iter()
                            .any(|l| l.eq_ignore_ascii_case(INCEPTION_WAYFINDER_LABEL)))
            });

            let (wayfinder_issue, issue_created) = match existing_wayfinder {
                Some(found) => (found, false),
                None => {
                    let title = render_wayfinder_seed_issue_title(&input.slug);
                    let body = render_wayfinder_seed_issue_body(
                        &input.inception_id,
                        &input.idea,
                        &input.slug,
                        &input.rationale,
                    );
                    let labels = vec![INCEPTION_WAYFINDER_LABEL.to_string()];
                    let created = self
                        .cfg
                        .github
                        .create_seeded_issue(owner_str, &input.slug, &title, &body, &labels)
                        .await
                        .map_err(|err| {
                            github_error_to_activity_error("create_seeded_issue(#1)", err)
                        })?;
                    (created, true)
                }
            };

            {
                let state_dir = self.cfg.state_dir.clone();
                let inception_id = input.inception_id.clone();
                let owner_owned = owner_str.to_string();
                let slug_owned = input.slug.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    mark_inception_reservation_completed(
                        &state_dir,
                        &inception_id,
                        &owner_owned,
                        &slug_owned,
                    )
                })
                .await;
            }

            // Step 6: Immediately dispatch Round 1 of stateless `Wayfinder` planning on Issue `#1`
            // (`workitem/<owner>/<slug>/issue/<n>`, `#48` AC 1). Any duplicate GitHub `issues.opened`
            // webhook echo is deduplicated deterministically by `(by_human=false, issue_body_sha256)`.
            if let Some(trigger) = &self.trigger_client {
                let wf_id = workitem_issue_workflow_id(owner_str, &input.slug, wayfinder_issue.number);
                let wf_input = WorkItemWorkflowInput {
                    workitem_id: wf_id,
                    project_id: input.slug.clone(),
                    owner: owner_str.to_string(),
                    repo: input.slug.clone(),
                    kind: WorkItemKind::Planning,
                    timing: WorkflowTimingConfig::default(),
                    coordinator_workflow_id: None,
                    enable_check_execution: true,
                    enable_implement_execution: true,
                    enable_rework_execution: true,
                    autonomy_mode: AutonomyMode::HumanMerge,
                    default_pool: input.pool,
                    max_project_workitems: 2,
                    operator_login: self.operator_login.clone(),
                    base_branch: "main".into(),
                    branch_prefix: String::new(),
                    continue_as_new_event_threshold: None,
                    carried_state: None,
                    inception: None,
                    enable_explore_execution: true,
                    explore_auto_ready: false,
                };
                let wf_sig = WorkItemSignal {
                    delivery_id: format!(
                        "inception:{}:wayfinder-{}",
                        input.inception_id, wayfinder_issue.number
                    ),
                    event_type: "issues".into(),
                    action: Some("opened".into()),
                    sender: Some("tsf-factory[bot]".into()),
                    payload_summary: format!(
                        "greenfield inception Wayfinder kickoff for #{}",
                        wayfinder_issue.number
                    ),
                    issue_number: Some(wayfinder_issue.number),
                    by_human: Some(false),
                    label: Some(INCEPTION_WAYFINDER_LABEL.to_string()),
                    wayfinder_mode: Some(WayfinderTicketMode::Map),
                    issue_body_sha256: Some(compute_issue_body_sha256(&wayfinder_issue.body)),
                    ..Default::default()
                };
                trigger
                    .signal_with_start_workitem(wf_input, wf_sig)
                    .await
                    .map_err(|msg| {
                        ActivityError::Application(Box::new(
                            ApplicationFailure::builder(format!(
                                "failed to dispatch Wayfinder WorkItemWorkflow for '{full_repo} #{}': {msg}",
                                wayfinder_issue.number
                            ))
                            .type_name(FaultCode::NetworkBlip.as_str().to_string())
                            .build(),
                        ))
                    })?;
            }

            let repo_url = format!("https://github.com/{owner_str}/{}", input.slug);
            let wayfinder_issue_url = wayfinder_issue
                .html_url
                .unwrap_or_else(|| format!("{repo_url}/issues/{}", wayfinder_issue.number));

            Ok(ProvisionRepositoryOutput {
                project_id: input.slug.clone(),
                owner: input.owner,
                slug: input.slug,
                repo_url,
                seed_commit_sha,
                mirror_path: mirror_sync.mirror_path.display().to_string(),
                wayfinder_issue_number: wayfinder_issue.number,
                wayfinder_issue_url,
                repo_created,
                seed_pushed,
                issue_created,
            })
        })
    }
}

#[cfg(test)]
mod hostname_pinning_tests {
    use super::*;

    #[test]
    fn inception_provisioning_clients_pin_github_com() {
        let op = GhCliOperatorClient::for_github_com("/usr/bin/gh", DEFAULT_OPERATOR_LOGIN);
        assert_eq!(op.hostname(), Some("github.com"));
        let rs = GhCliRulesetClient::for_github_com("/usr/bin/gh");
        assert_eq!(rs.hostname(), Some("github.com"));
    }
}
