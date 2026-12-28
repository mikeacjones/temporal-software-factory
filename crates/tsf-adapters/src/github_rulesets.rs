//! GitHub-specific Repository Rulesets (`tsf-default-branch`, `tsf-immutable-tags`,
//! `RepositoryRole: 5`, `integration_id`, `immutable-releases`) translation from portable
//! [`ProtectionIntent`] and live [`ProtectionReport`] evaluation (ADR-0020, Spec §2.2, §2.4).
//!
//! Lives strictly inside `tsf-adapters` so deleting the GitHub Adapter deletes all GitHub
//! Ruleset payload builders and server JSON matching logic.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tsf_policy::config::{AutonomyMode, MergeMethod, RepoRole};
use tsf_policy::protection::{
    NativeGuaranteeLevel, ProtectionIntent, ProtectionReport,
    WORKING_AUTONOMOUS_SQUASH_CHECK_CONTEXTS,
};

pub use tsf_policy::protection::{
    WORKING_AUTONOMOUS_SQUASH_CHECK_CONTEXTS as GITHUB_AUTONOMOUS_SQUASH_CHECK_CONTEXTS,
    WORKING_HUMAN_MERGE_CHECK_CONTEXTS as GITHUB_HUMAN_MERGE_CHECK_CONTEXTS,
};

use crate::gh_rulesets::{GhCliRulesetClient, GhRulesetsError};

/// Default-branch protection Ruleset name enforced on every onboarded GitHub repository.
pub const DEFAULT_BRANCH_RULESET_NAME: &str = "tsf-default-branch";

/// Companion PR-gate Ruleset name used under `autonomous_squash` + `merge_method = "rebase"`
/// so `tsf-factory[bot]` can bypass ONLY the GitHub PR-merge-button wrapper to perform a
/// server-verified fast-forward `PATCH /git/refs/heads/<base>` of SSH-signed human commits,
/// while `tsf-default-branch` keeps `deletion`, `non_fast_forward`, `required_signatures`,
/// and source-pinned `required_status_checks` 100% unbypassable (Fix #47).
pub const DEFAULT_BRANCH_PR_RULESET_NAME: &str = "tsf-default-branch-pr";

/// Immutable tag protection Ruleset name enforced on every onboarded GitHub repository.
pub const IMMUTABLE_TAGS_RULESET_NAME: &str = "tsf-immutable-tags";

/// GitHub `RepositoryRole` ID for Repository Admin (`bypass_mode: "pull_request"`).
pub const REPOSITORY_ADMIN_ROLE_ID: u64 = 5;

/// Ref-name condition block inside a GitHub Repository Ruleset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefNameCondition {
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
}

/// Top-level `conditions` block inside a GitHub Repository Ruleset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesetConditions {
    pub ref_name: RefNameCondition,
}

/// Ruleset bypass actor entry (strictly `RepositoryRole: 5` with `bypass_mode: "pull_request"`,
/// never `tsf-factory[bot]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BypassActor {
    pub actor_id: u64,
    pub actor_type: String,
    pub bypass_mode: String,
}

/// One typed rule entry inside a GitHub Repository Ruleset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesetRule {
    #[serde(rename = "type")]
    pub rule_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameters: Option<Value>,
}

/// Desired GitHub Repository Ruleset payload serialized for `POST`/`PUT /repos/{o}/{r}/rulesets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitHubRulesetSpec {
    pub name: String,
    pub target: String,
    pub enforcement: String,
    pub conditions: RulesetConditions,
    pub bypass_actors: Vec<BypassActor>,
    pub rules: Vec<RulesetRule>,
}

/// Existing GitHub Repository Ruleset returned by `GET /repos/{o}/{r}/rulesets/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExistingGitHubRuleset {
    pub id: u64,
    pub name: String,
    pub target: String,
    pub enforcement: String,
    pub conditions: RulesetConditions,
    #[serde(default)]
    pub bypass_actors: Vec<BypassActor>,
    #[serde(default)]
    pub rules: Vec<RulesetRule>,
}

/// Planned reconciliation action for a single GitHub Repository Ruleset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum GitHubRulesetAction {
    Create(GitHubRulesetSpec),
    Update { id: u64, spec: GitHubRulesetSpec },
    Unchanged { id: u64 },
}

/// Planned reconciliation action for GitHub Immutable Releases (`PUT .../immutable-releases`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitHubImmutableReleasesAction {
    Enable,
    AlreadyEnabled,
}

fn split_pr_gate_integration_id(
    intent: &ProtectionIntent,
    app_integration_id: Option<u64>,
    merge_method: MergeMethod,
) -> Option<u64> {
    if intent.default_branch_pr_only
        && intent.required_approving_review_count == 0
        && intent.require_signed_commits
        && matches!(merge_method, MergeMethod::Rebase | MergeMethod::Squash)
    {
        app_integration_id.filter(|id| *id > 0)
    } else {
        None
    }
}

/// Build the optional companion `tsf-default-branch-pr` Ruleset for `autonomous_squash` +
/// `merge_method = "rebase"` or `"squash"` repositories (Fix #47, Fix #61).
///
/// GitHub's `PUT /pulls/{n}/merge` with `merge_method: "rebase"` always rejects with HTTP 405
/// on branches enforcing `required_signatures`, and GitHub's server-side `merge_method: "squash"`
/// attributes the squashed commit to `tsf-factory[bot]` on App-opened PRs. Splitting ONLY the
/// `pull_request` rule into `tsf-default-branch-pr` with `Integration(app_id, always)` lets
/// `tsf-factory[bot]` fast-forward already-SSH-signed human commits (rebased or host-squashed
/// with `(#N)` PR linkage) onto `~DEFAULT_BRANCH` via `PATCH /git/refs/heads/<base>`
/// (`force: false`) while keeping `tsf-default-branch` (`deletion`, `non_fast_forward`,
/// `required_signatures`, `required_status_checks`) 100% unbypassable.
///
/// Allows `["merge", "rebase"]` so human maintainers can always click **Create a merge commit**
/// in GitHub UI on human-merged PRs (`Author = human`, `Verified`, PR-linked) without being
/// deadlocked by GitHub's refusal to run unsigned UI rebases under `required_signatures` (Fix #61).
pub fn desired_github_pr_gate_ruleset(
    intent: &ProtectionIntent,
    app_integration_id: Option<u64>,
    merge_method: MergeMethod,
) -> Option<GitHubRulesetSpec> {
    let app_id = split_pr_gate_integration_id(intent, app_integration_id, merge_method)?;
    Some(GitHubRulesetSpec {
        name: DEFAULT_BRANCH_PR_RULESET_NAME.into(),
        target: "branch".into(),
        enforcement: "active".into(),
        conditions: RulesetConditions {
            ref_name: RefNameCondition {
                include: vec!["~DEFAULT_BRANCH".into()],
                exclude: Vec::new(),
            },
        },
        bypass_actors: vec![
            BypassActor {
                actor_id: REPOSITORY_ADMIN_ROLE_ID,
                actor_type: "RepositoryRole".into(),
                bypass_mode: "pull_request".into(),
            },
            BypassActor {
                actor_id: app_id,
                actor_type: "Integration".into(),
                bypass_mode: "always".into(),
            },
        ],
        rules: vec![RulesetRule {
            rule_type: "pull_request".into(),
            parameters: Some(json!({
                "required_approving_review_count": intent.required_approving_review_count,
                "dismiss_stale_reviews_on_push": true,
                "require_code_owner_review": false,
                "require_last_push_approval": false,
                "required_review_thread_resolution": intent.require_review_thread_resolution,
                "allowed_merge_methods": ["merge", "rebase"],
            })),
        }],
    })
}

/// Translate portable [`ProtectionIntent`] into GitHub's `tsf-default-branch` and optional
/// `tsf-immutable-tags` ruleset payloads (ADR-0020, Spec §2.4).
///
/// - Never grants `tsf-factory[bot]` bypass access on `tsf-default-branch`; only
///   `RepositoryRole: 5` (`pull_request`).
/// - Under `autonomous_squash` + `merge_method = "rebase"` with a verified `app_integration_id`,
///   moves ONLY `pull_request` to [`desired_github_pr_gate_ruleset`] (`tsf-default-branch-pr`)
///   so `tsf-factory[bot]` can fast-forward SSH-signed commits while `tsf-default-branch`
///   continues enforcing `deletion`, `non_fast_forward`, `required_signatures`, and
///   source-pinned `required_status_checks` with zero App bypass (Fix #47).
/// - Pins every required status check to `app_integration_id` when `Some(id > 0)`; omitting
///   `app_integration_id` omits `"integration_id"` in the payload, which [`build_github_protection_report`]
///   explicitly flags as `integration_id_verified = false` so `autonomous_squash` fails closed.
pub fn desired_github_rulesets_from_intent(
    intent: &ProtectionIntent,
    app_integration_id: Option<u64>,
    merge_method: MergeMethod,
) -> (GitHubRulesetSpec, Option<GitHubRulesetSpec>) {
    let split_pr_gate =
        split_pr_gate_integration_id(intent, app_integration_id, merge_method).is_some();
    let allowed_merge_methods = if intent.required_approving_review_count == 0 {
        json!([merge_method.as_str()])
    } else if merge_method == MergeMethod::Squash {
        json!(["squash", "rebase", "merge"])
    } else {
        // Disallow GitHub squash-merge in `human_merge` rulesets unless `[git].merge_method = "squash"`
        // is explicitly opted in: GitHub always attributes squash commits on App-opened PRs to
        // `tsf-factory[bot]`, overwriting the human SSH-signed commit Author (#76).
        json!(["rebase", "merge"])
    };

    let mut rules = Vec::new();
    if intent.block_deletion {
        rules.push(RulesetRule {
            rule_type: "deletion".into(),
            parameters: None,
        });
    }
    if intent.block_force_push {
        rules.push(RulesetRule {
            rule_type: "non_fast_forward".into(),
            parameters: None,
        });
    }
    if intent.require_signed_commits {
        rules.push(RulesetRule {
            rule_type: "required_signatures".into(),
            parameters: None,
        });
    }
    if intent.default_branch_pr_only && !split_pr_gate {
        rules.push(RulesetRule {
            rule_type: "pull_request".into(),
            parameters: Some(json!({
                "required_approving_review_count": intent.required_approving_review_count,
                "dismiss_stale_reviews_on_push": true,
                "require_code_owner_review": false,
                "require_last_push_approval": false,
                "required_review_thread_resolution": intent.require_review_thread_resolution,
                "allowed_merge_methods": allowed_merge_methods,
            })),
        });
    }
    if !intent.required_check_contexts.is_empty() {
        let integration = app_integration_id.filter(|id| *id > 0);
        let mut ordered_contexts: Vec<&str> =
            Vec::with_capacity(intent.required_check_contexts.len());
        for canonical in WORKING_AUTONOMOUS_SQUASH_CHECK_CONTEXTS {
            if intent.required_check_contexts.contains(*canonical) {
                ordered_contexts.push(canonical);
            }
        }
        for ctx in &intent.required_check_contexts {
            if !ordered_contexts.contains(&ctx.as_str()) {
                ordered_contexts.push(ctx.as_str());
            }
        }
        let checks: Vec<Value> = ordered_contexts
            .iter()
            .map(|ctx| match integration {
                Some(id) => json!({ "context": ctx, "integration_id": id }),
                None => json!({ "context": ctx }),
            })
            .collect();
        rules.push(RulesetRule {
            rule_type: "required_status_checks".into(),
            parameters: Some(json!({
                "strict_required_status_checks_policy": false,
                "do_not_enforce_on_create": false,
                "required_status_checks": checks,
            })),
        });
    }

    let default_branch = GitHubRulesetSpec {
        name: DEFAULT_BRANCH_RULESET_NAME.into(),
        target: "branch".into(),
        enforcement: "active".into(),
        conditions: RulesetConditions {
            ref_name: RefNameCondition {
                include: vec!["~DEFAULT_BRANCH".into()],
                exclude: Vec::new(),
            },
        },
        bypass_actors: vec![BypassActor {
            actor_id: REPOSITORY_ADMIN_ROLE_ID,
            actor_type: "RepositoryRole".into(),
            bypass_mode: "pull_request".into(),
        }],
        rules,
    };

    let immutable_tags = intent
        .require_immutable_tags
        .then(desired_github_immutable_tags_ruleset);

    (default_branch, immutable_tags)
}

/// Build the desired `tsf-default-branch` GitHub Ruleset for a `(role, autonomy_mode, merge_method)`.
pub fn desired_github_default_branch_ruleset(
    role: RepoRole,
    autonomy_mode: AutonomyMode,
    app_integration_id: Option<u64>,
    merge_method: MergeMethod,
) -> GitHubRulesetSpec {
    let intent = match role {
        RepoRole::PublicRelease => ProtectionIntent::for_public_release(),
        RepoRole::Primary | RepoRole::CompanionWorking => {
            ProtectionIntent::for_working_repository(autonomy_mode)
        }
    };
    desired_github_rulesets_from_intent(&intent, app_integration_id, merge_method).0
}

/// Build the desired `tsf-immutable-tags` Ruleset (`~ALL` tags, zero bypass actors).
pub fn desired_github_immutable_tags_ruleset() -> GitHubRulesetSpec {
    GitHubRulesetSpec {
        name: IMMUTABLE_TAGS_RULESET_NAME.into(),
        target: "tag".into(),
        enforcement: "active".into(),
        conditions: RulesetConditions {
            ref_name: RefNameCondition {
                include: vec!["~ALL".into()],
                exclude: Vec::new(),
            },
        },
        bypass_actors: Vec::new(),
        rules: vec![
            RulesetRule {
                rule_type: "update".into(),
                parameters: None,
            },
            RulesetRule {
                rule_type: "deletion".into(),
                parameters: None,
            },
            RulesetRule {
                rule_type: "non_fast_forward".into(),
                parameters: None,
            },
        ],
    }
}

/// Compute the idempotent reconciliation action (`Create`, `Update`, or `Unchanged`).
pub fn plan_github_ruleset_reconciliation(
    existing: &[ExistingGitHubRuleset],
    desired: &GitHubRulesetSpec,
) -> GitHubRulesetAction {
    let Some(current) = existing.iter().find(|r| r.name == desired.name) else {
        return GitHubRulesetAction::Create(desired.clone());
    };
    if ruleset_semantically_matches(current, desired) {
        GitHubRulesetAction::Unchanged { id: current.id }
    } else {
        GitHubRulesetAction::Update {
            id: current.id,
            spec: desired.clone(),
        }
    }
}

/// Compute the idempotent reconciliation action for GitHub Immutable Releases.
pub fn plan_github_immutable_releases(
    currently_enabled: Option<bool>,
) -> GitHubImmutableReleasesAction {
    if currently_enabled == Some(true) {
        GitHubImmutableReleasesAction::AlreadyEnabled
    } else {
        GitHubImmutableReleasesAction::Enable
    }
}

/// Construct a real [`ProtectionReport`] by inspecting the live/post-reconciliation GitHub
/// rulesets and immutable-releases state against `intent` and `expected_integration_id`.
///
/// Explicitly sets `integration_id_verified = false` whenever required checks are missing an
/// `integration_id` (or do not match `expected_integration_id`), ensuring
/// `tsf_policy::protection::evaluate_protection_floor` rejects `autonomous_squash` fail-closed.
pub fn build_github_protection_report(
    intent: &ProtectionIntent,
    installed_rulesets: &[ExistingGitHubRuleset],
    immutable_releases_enabled: Option<bool>,
    expected_integration_id: Option<u64>,
) -> ProtectionReport {
    let mut diagnostics = Vec::new();
    let expected_int_id = expected_integration_id.filter(|id| *id > 0);

    let default_branch_ruleset = installed_rulesets.iter().find(|r| {
        r.name == DEFAULT_BRANCH_RULESET_NAME
            && r.target == "branch"
            && r.enforcement == "active"
            && r.conditions
                .ref_name
                .include
                .iter()
                .any(|inc| inc == "~DEFAULT_BRANCH")
    });

    let default_branch_scope_ok = default_branch_ruleset.is_some_and(|rs| {
        if !rs.conditions.ref_name.exclude.is_empty() {
            diagnostics.push(format!(
                "tsf-default-branch ruleset has non-empty ref_name.exclude ({:?}), weakening default-branch scope",
                rs.conditions.ref_name.exclude
            ));
            false
        } else {
            true
        }
    });

    let default_branch_bypass_ok = default_branch_ruleset.is_some_and(|rs| {
        let unauthorized: Vec<&BypassActor> = rs
            .bypass_actors
            .iter()
            .filter(|actor| !is_allowed_default_branch_bypass_actor(actor))
            .collect();
        if !unauthorized.is_empty() {
            diagnostics.push(format!(
                "tsf-default-branch ruleset contains unauthorized bypass_actors ({unauthorized:?}); only RepositoryRole {REPOSITORY_ADMIN_ROLE_ID} with bypass_mode='pull_request' is allowed"
            ));
            false
        } else {
            true
        }
    });

    let pr_gate_ruleset = installed_rulesets.iter().find(|r| {
        r.name == DEFAULT_BRANCH_PR_RULESET_NAME
            && r.target == "branch"
            && r.enforcement == "active"
            && r.conditions
                .ref_name
                .include
                .iter()
                .any(|inc| inc == "~DEFAULT_BRANCH")
    });

    let (default_branch_protection, signed_commits, review_thread_resolution) =
        if let Some(rs) = default_branch_ruleset {
            let has_deletion = rs.rules.iter().any(|r| r.rule_type == "deletion");
            let has_non_ff = rs.rules.iter().any(|r| r.rule_type == "non_fast_forward");
            let inline_pr_rule = rs.rules.iter().find(|r| r.rule_type == "pull_request");
            let companion_pr_rule = if inline_pr_rule.is_none()
                && intent.required_approving_review_count == 0
                && let Some(pr_rs) = pr_gate_ruleset
            {
                let scope_ok = pr_rs.conditions.ref_name.exclude.is_empty();
                let only_pr_rule =
                    !pr_rs.rules.is_empty() && pr_rs.rules.iter().all(|r| r.rule_type == "pull_request");
                let bypass_ok = pr_rs.bypass_actors.iter().all(|actor| {
                    is_allowed_default_branch_bypass_actor(actor)
                        || expected_int_id.is_some_and(|exp| {
                            actor.actor_type == "Integration"
                                && actor.actor_id == exp
                                && actor.bypass_mode == "always"
                        })
                });
                if !scope_ok {
                    diagnostics.push(format!(
                        "tsf-default-branch-pr ruleset has non-empty ref_name.exclude ({:?})",
                        pr_rs.conditions.ref_name.exclude
                    ));
                }
                if !only_pr_rule {
                    diagnostics.push(
                        "tsf-default-branch-pr ruleset must contain only the pull_request rule"
                            .into(),
                    );
                }
                if !bypass_ok {
                    diagnostics.push(format!(
                        "tsf-default-branch-pr ruleset contains unauthorized bypass_actors ({:?})",
                        pr_rs.bypass_actors
                    ));
                }
                if scope_ok && only_pr_rule && bypass_ok {
                    pr_rs.rules.iter().find(|r| r.rule_type == "pull_request")
                } else {
                    None
                }
            } else {
                None
            };
            let pr_rule = inline_pr_rule.or(companion_pr_rule);
            let pr_approvals_ok = pr_rule
                .and_then(|r| r.parameters.as_ref())
                .and_then(|p| p.get("required_approving_review_count"))
                .and_then(Value::as_u64)
                .is_some_and(|count| count >= u64::from(intent.required_approving_review_count));
            let pr_ok = pr_rule.is_some()
                && (intent.required_approving_review_count == 0 || pr_approvals_ok);

            let branch_rules_ok = (!intent.block_deletion || has_deletion)
                && (!intent.block_force_push || has_non_ff)
                && (!intent.default_branch_pr_only || pr_ok);
            if !branch_rules_ok {
                diagnostics.push(
                    "tsf-default-branch ruleset is missing required deletion, non_fast_forward, or pull_request rules"
                        .into(),
                );
            }
            let branch_ok = branch_rules_ok && default_branch_scope_ok && default_branch_bypass_ok;
            let branch_level = if branch_ok {
                NativeGuaranteeLevel::VerifiedNative
            } else {
                NativeGuaranteeLevel::SoftwareFallbackOnly
            };

            let sig_ok = rs.rules.iter().any(|r| r.rule_type == "required_signatures");
            if intent.require_signed_commits && !sig_ok {
                diagnostics.push("tsf-default-branch ruleset missing required_signatures rule".into());
            }
            let sig_level = if sig_ok && default_branch_scope_ok && default_branch_bypass_ok {
                NativeGuaranteeLevel::VerifiedNative
            } else if sig_ok {
                NativeGuaranteeLevel::SoftwareFallbackOnly
            } else {
                NativeGuaranteeLevel::Unavailable
            };

            let thread_ok = pr_rule
                .and_then(|r| r.parameters.as_ref())
                .and_then(|p| p.get("required_review_thread_resolution"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if intent.require_review_thread_resolution && !thread_ok {
                diagnostics.push(
                    "tsf-default-branch pull_request rule missing required_review_thread_resolution=true"
                        .into(),
                );
            }
            let thread_level = if thread_ok && default_branch_scope_ok && default_branch_bypass_ok {
                NativeGuaranteeLevel::VerifiedNative
            } else if thread_ok {
                NativeGuaranteeLevel::SoftwareFallbackOnly
            } else {
                NativeGuaranteeLevel::Unavailable
            };

            (branch_level, sig_level, thread_level)
        } else {
            diagnostics.push("active tsf-default-branch ruleset not found on repository".into());
            (
                NativeGuaranteeLevel::Unavailable,
                NativeGuaranteeLevel::Unavailable,
                NativeGuaranteeLevel::Unavailable,
            )
        };

    // Inspect required status checks & source-pinning (`integration_id`).
    let (required_checks, integration_id_verified) = if intent.required_check_contexts.is_empty()
        && !intent.require_source_pinned_checks
    {
        (NativeGuaranteeLevel::VerifiedNative, true)
    } else if let Some(rs) = default_branch_ruleset {
        if let Some(checks_arr) = rs
            .rules
            .iter()
            .find(|r| r.rule_type == "required_status_checks")
            .and_then(|r| r.parameters.as_ref())
            .and_then(|p| p.get("required_status_checks"))
            .and_then(Value::as_array)
        {
            let mut all_contexts_present = true;
            let mut all_integration_ids_pinned = true;

            for required_ctx in &intent.required_check_contexts {
                let matched = checks_arr.iter().find(|entry| {
                    entry
                        .get("context")
                        .and_then(Value::as_str)
                        .is_some_and(|c| c == required_ctx)
                });
                match matched {
                    None => {
                        all_contexts_present = false;
                        all_integration_ids_pinned = false;
                        diagnostics.push(format!(
                            "required status check context '{required_ctx}' missing from tsf-default-branch"
                        ));
                    }
                    Some(entry) => {
                        let actual_int_id = entry
                            .get("integration_id")
                            .and_then(Value::as_u64)
                            .filter(|id| *id > 0);
                        let pinned_ok = match (expected_int_id, actual_int_id) {
                            (Some(exp), Some(act)) if act == exp => true,
                            (Some(exp), Some(act)) => {
                                diagnostics.push(format!(
                                    "required check '{required_ctx}' has integration_id={act} (expected {exp})"
                                ));
                                false
                            }
                            (Some(exp), None) => {
                                diagnostics.push(format!(
                                    "required check '{required_ctx}' omits integration_id (expected {exp})"
                                ));
                                false
                            }
                            (None, Some(act)) => {
                                diagnostics.push(format!(
                                    "required check '{required_ctx}' has integration_id={act} but expected app integration_id is not configured"
                                ));
                                false
                            }
                            (None, None) => {
                                diagnostics.push(format!(
                                    "required check '{required_ctx}' has no source-pinned integration_id and expected app integration_id is not configured"
                                ));
                                false
                            }
                        };
                        if !pinned_ok {
                            all_integration_ids_pinned = false;
                        }
                    }
                }
            }

            if intent.required_check_contexts.is_empty() && expected_int_id.is_none() {
                all_integration_ids_pinned = false;
                diagnostics.push("app integration_id not configured for source-pinned checks".into());
            }

            if !all_contexts_present {
                (NativeGuaranteeLevel::Unavailable, false)
            } else if all_integration_ids_pinned
                && default_branch_scope_ok
                && default_branch_bypass_ok
            {
                (NativeGuaranteeLevel::VerifiedNative, true)
            } else {
                (
                    NativeGuaranteeLevel::SoftwareFallbackOnly,
                    all_integration_ids_pinned,
                )
            }
        } else {
            diagnostics.push("tsf-default-branch missing required_status_checks rule".into());
            (NativeGuaranteeLevel::Unavailable, false)
        }
    } else {
        (NativeGuaranteeLevel::Unavailable, false)
    };

    // Inspect `tsf-immutable-tags`.
    let immutable_tags = if let Some(tag_rs) = installed_rulesets.iter().find(|r| {
        r.name == IMMUTABLE_TAGS_RULESET_NAME
            && r.target == "tag"
            && r.enforcement == "active"
            && r.conditions
                .ref_name
                .include
                .iter()
                .any(|inc| inc == "~ALL")
    }) {
        let has_update = tag_rs.rules.iter().any(|r| r.rule_type == "update");
        let has_deletion = tag_rs.rules.iter().any(|r| r.rule_type == "deletion");
        let has_non_ff = tag_rs.rules.iter().any(|r| r.rule_type == "non_fast_forward");
        let zero_bypass = tag_rs.bypass_actors.is_empty();
        let no_excludes = tag_rs.conditions.ref_name.exclude.is_empty();
        if has_update && has_deletion && has_non_ff && zero_bypass && no_excludes {
            NativeGuaranteeLevel::VerifiedNative
        } else {
            diagnostics.push(
                "tsf-immutable-tags ruleset is incomplete, excludes tags, or contains forbidden bypass_actors"
                    .into(),
            );
            NativeGuaranteeLevel::SoftwareFallbackOnly
        }
    } else {
        diagnostics.push("active tsf-immutable-tags ruleset not found on repository".into());
        NativeGuaranteeLevel::Unavailable
    };

    // Inspect Immutable Releases.
    let immutable_releases = if immutable_releases_enabled == Some(true) {
        NativeGuaranteeLevel::VerifiedNative
    } else {
        diagnostics.push("GitHub Immutable Releases is not enabled on repository".into());
        NativeGuaranteeLevel::Unavailable
    };

    ProtectionReport {
        default_branch_protection,
        required_checks,
        conditional_expected_sha_merge: NativeGuaranteeLevel::VerifiedNative,
        immutable_tags,
        immutable_releases,
        signed_commits,
        review_thread_resolution,
        integration_id_verified,
        diagnostics,
    }
}

/// Reconcile a repository's GitHub Rulesets & Immutable Releases against [`ProtectionIntent`]
/// via the operator-authenticated [`GhCliRulesetClient`] and return a verified [`ProtectionReport`].
#[allow(clippy::too_many_arguments)]
pub fn reconcile_github_protections_via_cli(
    client: &GhCliRulesetClient,
    owner: &str,
    repo: &str,
    intent: &ProtectionIntent,
    app_integration_id: Option<u64>,
    merge_method: MergeMethod,
    dry_run: bool,
) -> Result<ProtectionReport, GhRulesetsError> {
    let (desired_branch, desired_tags) =
        desired_github_rulesets_from_intent(intent, app_integration_id, merge_method);
    let desired_pr_gate = desired_github_pr_gate_ruleset(intent, app_integration_id, merge_method);

    let mut installed = fetch_existing_github_rulesets(client, owner, repo)?;
    let branch_action = plan_github_ruleset_reconciliation(&installed, &desired_branch);
    let pr_gate_action = desired_pr_gate
        .as_ref()
        .map(|spec| plan_github_ruleset_reconciliation(&installed, spec));
    let obsolete_pr_gate_id = if desired_pr_gate.is_none() {
        installed
            .iter()
            .find(|r| r.name == DEFAULT_BRANCH_PR_RULESET_NAME)
            .map(|r| r.id)
    } else {
        None
    };
    let tags_action = desired_tags
        .as_ref()
        .map(|spec| plan_github_ruleset_reconciliation(&installed, spec));

    let mut immutable_enabled = client.fetch_immutable_releases_enabled(owner, repo)?;
    let releases_action = plan_github_immutable_releases(immutable_enabled);

    if !dry_run {
        apply_github_ruleset_action(client, owner, repo, branch_action)?;
        if let Some(action) = pr_gate_action {
            apply_github_ruleset_action(client, owner, repo, action)?;
        } else if let Some(id) = obsolete_pr_gate_id {
            let ep = format!("repos/{owner}/{repo}/rulesets/{id}");
            let _ = client.api_request("DELETE", &ep, None)?;
        }
        if let Some(action) = tags_action {
            apply_github_ruleset_action(client, owner, repo, action)?;
        }
        if releases_action == GitHubImmutableReleasesAction::Enable {
            client.enable_immutable_releases(owner, repo)?;
            immutable_enabled = Some(true);
        }
        // Re-fetch post-mutation state so the report reflects actual GitHub enforcement.
        installed = fetch_existing_github_rulesets(client, owner, repo)?;
    }

    Ok(build_github_protection_report(
        intent,
        &installed,
        immutable_enabled,
        app_integration_id,
    ))
}

#[derive(Debug, Deserialize)]
struct RulesetListItem {
    id: u64,
    name: String,
}

fn fetch_existing_github_rulesets(
    client: &GhCliRulesetClient,
    owner: &str,
    repo: &str,
) -> Result<Vec<ExistingGitHubRuleset>, GhRulesetsError> {
    let list_ep = format!("repos/{owner}/{repo}/rulesets");
    let raw_list = client.api_request("GET", &list_ep, None)?;
    let summaries: Vec<RulesetListItem> = if raw_list.trim().is_empty() {
        Vec::new()
    } else {
        serde_json::from_str(&raw_list).map_err(|source| GhRulesetsError::JsonParse {
            endpoint: list_ep,
            source,
        })?
    };

    let mut out = Vec::new();
    for item in summaries {
        if item.name != DEFAULT_BRANCH_RULESET_NAME
            && item.name != DEFAULT_BRANCH_PR_RULESET_NAME
            && item.name != IMMUTABLE_TAGS_RULESET_NAME
        {
            continue;
        }
        let detail_ep = format!("repos/{owner}/{repo}/rulesets/{}", item.id);
        let raw_detail = client.api_request("GET", &detail_ep, None)?;
        let parsed: ExistingGitHubRuleset =
            serde_json::from_str(&raw_detail).map_err(|source| GhRulesetsError::JsonParse {
                endpoint: detail_ep,
                source,
            })?;
        out.push(parsed);
    }
    Ok(out)
}

fn apply_github_ruleset_action(
    client: &GhCliRulesetClient,
    owner: &str,
    repo: &str,
    action: GitHubRulesetAction,
) -> Result<(), GhRulesetsError> {
    match action {
        GitHubRulesetAction::Unchanged { .. } => Ok(()),
        GitHubRulesetAction::Create(spec) => {
            let ep = format!("repos/{owner}/{repo}/rulesets");
            let payload = serde_json::to_string(&spec)?;
            let _ = client.api_request("POST", &ep, Some(&payload))?;
            Ok(())
        }
        GitHubRulesetAction::Update { id, spec } => {
            let ep = format!("repos/{owner}/{repo}/rulesets/{id}");
            let payload = serde_json::to_string(&spec)?;
            let _ = client.api_request("PUT", &ep, Some(&payload))?;
            Ok(())
        }
    }
}

fn is_allowed_default_branch_bypass_actor(actor: &BypassActor) -> bool {
    actor.actor_type == "RepositoryRole"
        && actor.actor_id == REPOSITORY_ADMIN_ROLE_ID
        && actor.bypass_mode == "pull_request"
}

fn ruleset_semantically_matches(
    current: &ExistingGitHubRuleset,
    desired: &GitHubRulesetSpec,
) -> bool {
    if current.name != desired.name
        || current.target != desired.target
        || current.enforcement != desired.enforcement
        || current.conditions != desired.conditions
        || current.bypass_actors != desired.bypass_actors
    {
        return false;
    }

    if current.rules.len() != desired.rules.len() {
        return false;
    }

    for desired_rule in &desired.rules {
        let Some(actual_rule) = current
            .rules
            .iter()
            .find(|r| r.rule_type == desired_rule.rule_type)
        else {
            return false;
        };
        if !rule_parameters_match(
            actual_rule.parameters.as_ref(),
            desired_rule.parameters.as_ref(),
        ) {
            return false;
        }
    }
    true
}

fn rule_parameters_match(actual: Option<&Value>, desired: Option<&Value>) -> bool {
    match (actual, desired) {
        (_, None) => true,
        (None, Some(_)) => false,
        (Some(actual_val), Some(desired_val)) => value_contains_expected(actual_val, desired_val),
    }
}

fn value_contains_expected(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::Object(a_map), Value::Object(e_map)) => {
            for (k, e_val) in e_map {
                match a_map.get(k) {
                    Some(a_val) => {
                        if !value_contains_expected(a_val, e_val) {
                            return false;
                        }
                    }
                    None => return false,
                }
            }
            true
        }
        (Value::Array(a_arr), Value::Array(e_arr)) => {
            if a_arr.len() != e_arr.len() {
                return false;
            }
            a_arr
                .iter()
                .zip(e_arr.iter())
                .all(|(a, e)| value_contains_expected(a, e))
        }
        _ => actual == expected,
    }
}
