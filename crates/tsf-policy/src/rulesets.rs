//! Pure GitHub Repository Rulesets and Immutable Releases reconciliation policy
//! (ADR-0004, ADR-0011, Spec §2.3).
//!
//! Computes exact desired `tsf-default-branch` and `tsf-immutable-tags` payloads
//! and deterministic idempotent reconciliation plans with zero I/O.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::{AutonomyMode, MergeMethod, RepoRole};

/// Default-branch protection Ruleset name enforced on every onboarded repository.
pub const DEFAULT_BRANCH_RULESET_NAME: &str = "tsf-default-branch";

/// Immutable tag protection Ruleset name enforced on every onboarded repository.
pub const IMMUTABLE_TAGS_RULESET_NAME: &str = "tsf-immutable-tags";

/// GitHub `RepositoryRole` ID for Repository Admin (`bypass_mode: "pull_request"`).
pub const REPOSITORY_ADMIN_ROLE_ID: u64 = 5;

/// Required `tsf/*` Check Run contexts on working repositories in `human_merge` mode.
pub const WORKING_HUMAN_MERGE_CHECK_CONTEXTS: &[&str] = &["tsf/check", "tsf/automated-review"];

/// Required `tsf/*` Check Run contexts on working repositories in `autonomous_squash` mode.
pub const WORKING_AUTONOMOUS_SQUASH_CHECK_CONTEXTS: &[&str] = &[
    "tsf/check",
    "tsf/automated-review",
    "tsf/adversarial-verify",
];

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
///
/// Intentionally omits `deny_unknown_fields` to ignore server-generated metadata
/// (`node_id`, `source`, `created_at`, `updated_at`, `_links`, etc.).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExistingRuleset {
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
pub enum RulesetAction {
    Create(GitHubRulesetSpec),
    Update { id: u64, spec: GitHubRulesetSpec },
    Unchanged { id: u64 },
}

/// Planned reconciliation action for GitHub Immutable Releases (`PUT .../immutable-releases`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImmutableReleasesAction {
    Enable,
    AlreadyEnabled,
}

/// Build the desired `tsf-default-branch` Ruleset payload for a repository based on its role
/// and Project autonomy mode (ADR-0004, ADR-0011).
///
/// - `public_release` repositories always stay `required_approving_review_count: 1`, allow
///   `["squash", "rebase", "merge"]`, and **omit** `required_status_checks` completely so zero
///   `tsf/*` bot checks ever appear on clean public repositories.
/// - Working repositories (`primary`, `companion_working`) enforce `tsf/check` +
///   `tsf/automated-review` (plus `tsf/adversarial-verify` under `autonomous_squash`).
/// - Never grants `tsf-factory[bot]` bypass access; only `RepositoryRole: 5` (`pull_request`).
pub fn desired_default_branch_ruleset(
    role: RepoRole,
    autonomy_mode: AutonomyMode,
    app_integration_id: Option<u64>,
) -> GitHubRulesetSpec {
    desired_default_branch_ruleset_with_merge_method(
        role,
        autonomy_mode,
        app_integration_id,
        MergeMethod::Squash,
    )
}

/// Build the desired `tsf-default-branch` Ruleset payload for a repository with an explicit
/// autonomous merge strategy (`"rebase"`, `"merge"`, or `"squash"`, `#76`).
///
/// - Under `autonomous_squash` on working repositories, `allowed_merge_methods` permits the
///   configured `merge_method` (allowing `"rebase"` or `"merge"` to preserve SSH-signed human
///   commits without `tsf-factory[bot]` author attribution, or `"squash"` when explicitly opted in).
/// - Under `human_merge` and `public_release`, `allowed_merge_methods` always permits
///   `["squash", "rebase", "merge"]` so human operators can choose `--merge` or `--rebase`.
pub fn desired_default_branch_ruleset_with_merge_method(
    role: RepoRole,
    autonomy_mode: AutonomyMode,
    app_integration_id: Option<u64>,
    merge_method: MergeMethod,
) -> GitHubRulesetSpec {
    let is_working = matches!(role, RepoRole::Primary | RepoRole::CompanionWorking);
    let autonomous_working = is_working && autonomy_mode == AutonomyMode::AutonomousSquash;

    let (required_approvals, allowed_merge_methods) = if autonomous_working {
        (0u64, json!([merge_method.as_str()]))
    } else {
        (1u64, json!(["squash", "rebase", "merge"]))
    };

    let mut rules = vec![
        RulesetRule {
            rule_type: "deletion".into(),
            parameters: None,
        },
        RulesetRule {
            rule_type: "non_fast_forward".into(),
            parameters: None,
        },
        RulesetRule {
            rule_type: "required_signatures".into(),
            parameters: None,
        },
        RulesetRule {
            rule_type: "pull_request".into(),
            parameters: Some(json!({
                "required_approving_review_count": required_approvals,
                "dismiss_stale_reviews_on_push": true,
                "require_code_owner_review": false,
                "require_last_push_approval": false,
                "required_review_thread_resolution": true,
                "allowed_merge_methods": allowed_merge_methods,
            })),
        },
    ];

    if is_working {
        let contexts = if autonomous_working {
            WORKING_AUTONOMOUS_SQUASH_CHECK_CONTEXTS
        } else {
            WORKING_HUMAN_MERGE_CHECK_CONTEXTS
        };
        let integration = app_integration_id.filter(|id| *id > 0);
        let checks: Vec<Value> = contexts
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

    GitHubRulesetSpec {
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
    }
}

/// Build the desired `tsf-immutable-tags` Ruleset payload (`~ALL` tags, zero bypass actors).
pub fn desired_immutable_tags_ruleset() -> GitHubRulesetSpec {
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

/// Compute the idempotent reconciliation action (`Create`, `Update`, or `Unchanged`)
/// for a desired Ruleset against currently installed repository Rulesets.
pub fn plan_ruleset_reconciliation(
    existing: &[ExistingRuleset],
    desired: &GitHubRulesetSpec,
) -> RulesetAction {
    let Some(current) = existing.iter().find(|r| r.name == desired.name) else {
        return RulesetAction::Create(desired.clone());
    };

    if ruleset_semantically_matches(current, desired) {
        RulesetAction::Unchanged { id: current.id }
    } else {
        RulesetAction::Update {
            id: current.id,
            spec: desired.clone(),
        }
    }
}

/// Compute the idempotent reconciliation action for GitHub Immutable Releases.
pub fn plan_immutable_releases(currently_enabled: Option<bool>) -> ImmutableReleasesAction {
    if currently_enabled == Some(true) {
        ImmutableReleasesAction::AlreadyEnabled
    } else {
        ImmutableReleasesAction::Enable
    }
}

fn ruleset_semantically_matches(current: &ExistingRuleset, desired: &GitHubRulesetSpec) -> bool {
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

/// Compare JSON objects/arrays semantically: every key specified in `expected` must match `actual`,
/// tolerating extra server-default keys on GitHub-returned rule parameter objects and treating
/// omitted vs `null` `integration_id` consistently.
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
