//! Pure, deterministic cross-ticket failure-cluster quarantine and automatic CI/env
//! self-healing policy (ADR-0025, Fix #66).
//!
//! Pure, deterministic, zero I/O, zero `HashMap`/`HashSet`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::config::{CheckTier, SelfHealingConfig};
use crate::contract::{ContractCheck, VerificationContract, render_verification_contract_marker};
use crate::fault::FaultCode;
use crate::mcp::ChangeKind;

/// Label attached to factory-created self-healing repair tickets.
pub const SELF_HEAL_LABEL: &str = "tsf:self-heal";

/// HTML marker embedded in self-healing repair issue bodies for idempotent deduplication.
pub const SELF_HEAL_CLUSTER_MARKER_PREFIX: &str = "<!-- tsf-self-heal-cluster:";

/// One recent failed Run observed in `RunsLedger` for cross-ticket cluster analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecentProjectFailure {
    pub workitem_id: String,
    pub run_ulid: String,
    pub fault_code: FaultCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_sig_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failing_step: Option<String>,
    pub summary: String,
    pub finished_at_ms: i64,
}

/// Optional immediate `base_branch` break signal (from `PostMergeCheck` or `BaseBranchBroken`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseBreakTrigger {
    pub workitem_id: String,
    pub base_sha: String,
    pub failing_step: Option<String>,
    pub failure_sig_hash: Option<String>,
    pub summary: String,
}

/// Action the host control plane should execute when a systemic failure cluster is detected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SelfHealAction {
    /// Open ONE deduplicated `tsf:self-heal` + `tsf:ready` repair ticket and park unrelated
    /// feature tickets in the project until the repair merges.
    OpenCiRepairTicket {
        failing_step: Option<String>,
        failure_summary: String,
        allow_workflow_edit: bool,
    },
    /// Run deterministic host-side remediation (mirror re-sync, disk/Docker/cache health check)
    /// before escalating to an ops incident.
    RunHostEnvSelfHeal { summary: String },
    /// Pause feature dispatch via quarantine and emit ONE deduplicated `tsf:ops` incident for
    /// human action (e.g., rotated credentials, disk full, or `auto_open_repair_ticket = false`).
    PauseAndAlertOps { summary: String },
}

impl SelfHealAction {
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::OpenCiRepairTicket { .. } => "open_ci_repair_ticket",
            Self::RunHostEnvSelfHeal { .. } => "run_host_env_self_heal",
            Self::PauseAndAlertOps { .. } => "pause_and_alert_ops",
        }
    }
}

/// Deterministic decision returned by [`evaluate_failure_cluster`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailureClusterDecision {
    Healthy,
    Quarantine {
        cluster_key: String,
        fault_code: FaultCode,
        affected_workitems: Vec<String>,
        action: SelfHealAction,
    },
}

/// Compute a stable cluster key for grouping identical systemic failures across distinct workitems.
pub fn compute_failure_cluster_key(
    fault_code: FaultCode,
    failure_sig_hash: Option<&str>,
    failing_step: Option<&str>,
) -> Option<String> {
    match fault_code {
        // Systemic host/environment faults cluster immediately by fault code (plus optional sig).
        FaultCode::StartFailed
        | FaultCode::RunnerReaped
        | FaultCode::RunnerOom
        | FaultCode::DoctorContractFailed
        | FaultCode::DiskFloorRefused
        | FaultCode::AuthFailed
        | FaultCode::BaseBranchBroken => {
            let suffix = failure_sig_hash
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| &s[..s.len().min(16)])
                .or_else(|| failing_step.map(str::trim).filter(|s| !s.is_empty()))
                .unwrap_or("global");
            Some(format!("{}:{suffix}", fault_code.as_str()))
        }
        // Check/CI failures cluster strictly when they share a failure signature or step
        // across multiple distinct workitems (preventing unrelated feature test failures from
        // tripping a project-wide quarantine).
        FaultCode::CheckFailed | FaultCode::CiRefused => {
            let sig = failure_sig_hash
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| &s[..s.len().min(16)]);
            let step = failing_step.map(str::trim).filter(|s| !s.is_empty());
            match (sig, step) {
                (Some(s), _) => Some(format!("{}:{s}", fault_code.as_str())),
                (None, Some(st)) if fault_code == FaultCode::CiRefused => {
                    Some(format!("{}:{st}", fault_code.as_str()))
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// Evaluate recent project failures (and an optional `base_branch` break trigger) to decide
/// whether the project should enter failure-cluster quarantine and what self-healing action to take.
pub fn evaluate_failure_cluster(
    recent_failures: &[RecentProjectFailure],
    base_break: Option<&BaseBreakTrigger>,
    cfg: &SelfHealingConfig,
    ci_automation_enabled: bool,
    now_ms: i64,
) -> FailureClusterDecision {
    if !cfg.enabled {
        return FailureClusterDecision::Healthy;
    }

    // 1. Immediate `base_branch` break triggers quarantine + scoped CI/code repair ticket
    //    (without waiting for N feature PRs to fail redundantly against broken `main`).
    if let Some(bb) = base_break {
        let cluster_key = compute_failure_cluster_key(
            FaultCode::BaseBranchBroken,
            bb.failure_sig_hash.as_deref(),
            bb.failing_step.as_deref(),
        )
        .unwrap_or_else(|| "BaseBranchBroken:global".into());
        let action = if cfg.auto_open_repair_ticket {
            SelfHealAction::OpenCiRepairTicket {
                failing_step: bb.failing_step.clone(),
                failure_summary: bb.summary.clone(),
                allow_workflow_edit: ci_automation_enabled,
            }
        } else {
            SelfHealAction::PauseAndAlertOps {
                summary: format!(
                    "base_branch broken at {}: {}",
                    &bb.base_sha[..bb.base_sha.len().min(12)],
                    bb.summary
                ),
            }
        };
        return FailureClusterDecision::Quarantine {
            cluster_key,
            fault_code: FaultCode::BaseBranchBroken,
            affected_workitems: vec![bb.workitem_id.clone()],
            action,
        };
    }

    // 2. Cross-ticket sliding-window failure-cluster detection across distinct `workitem_id`s.
    let cutoff_ms = now_ms.saturating_sub(cfg.effective_window_ms());
    let threshold = cfg.effective_cluster_threshold();

    struct ClusterBucket<'a> {
        fault_code: FaultCode,
        workitems: BTreeSet<String>,
        latest_ms: i64,
        latest_failure: &'a RecentProjectFailure,
    }

    let mut buckets: BTreeMap<String, ClusterBucket<'_>> = BTreeMap::new();
    for f in recent_failures {
        if f.finished_at_ms < cutoff_ms {
            continue;
        }
        let Some(key) = compute_failure_cluster_key(
            f.fault_code,
            f.failure_sig_hash.as_deref(),
            f.failing_step.as_deref(),
        ) else {
            continue;
        };
        let entry = buckets.entry(key).or_insert_with(|| ClusterBucket {
            fault_code: f.fault_code,
            workitems: BTreeSet::new(),
            latest_ms: f.finished_at_ms,
            latest_failure: f,
        });
        entry.workitems.insert(f.workitem_id.clone());
        if f.finished_at_ms >= entry.latest_ms {
            entry.latest_ms = f.finished_at_ms;
            entry.latest_failure = f;
        }
    }

    // Pick the most recent cluster whose distinct affected workitem count reaches `threshold`.
    let triggered = buckets
        .into_iter()
        .filter(|(_, b)| b.workitems.len() >= threshold)
        .max_by_key(|(_, b)| (b.workitems.len(), b.latest_ms));

    let Some((cluster_key, bucket)) = triggered else {
        return FailureClusterDecision::Healthy;
    };

    let affected_workitems: Vec<String> = bucket.workitems.into_iter().collect();
    let latest = bucket.latest_failure;
    let action = match bucket.fault_code {
        FaultCode::StartFailed
        | FaultCode::RunnerReaped
        | FaultCode::RunnerOom
        | FaultCode::DoctorContractFailed => SelfHealAction::RunHostEnvSelfHeal {
            summary: format!(
                "{} distinct workitems hit {} cluster '{cluster_key}': {}",
                affected_workitems.len(),
                bucket.fault_code.as_str(),
                latest.summary
            ),
        },
        FaultCode::AuthFailed | FaultCode::DiskFloorRefused => SelfHealAction::PauseAndAlertOps {
            summary: format!(
                "{} distinct workitems hit {} cluster '{cluster_key}': {}",
                affected_workitems.len(),
                bucket.fault_code.as_str(),
                latest.summary
            ),
        },
        FaultCode::BaseBranchBroken | FaultCode::CheckFailed | FaultCode::CiRefused => {
            if cfg.auto_open_repair_ticket {
                SelfHealAction::OpenCiRepairTicket {
                    failing_step: latest.failing_step.clone(),
                    failure_summary: latest.summary.clone(),
                    allow_workflow_edit: ci_automation_enabled,
                }
            } else {
                SelfHealAction::PauseAndAlertOps {
                    summary: format!(
                        "{} distinct workitems hit {} cluster '{cluster_key}': {}",
                        affected_workitems.len(),
                        bucket.fault_code.as_str(),
                        latest.summary
                    ),
                }
            }
        }
        _ => SelfHealAction::PauseAndAlertOps {
            summary: latest.summary.clone(),
        },
    };

    FailureClusterDecision::Quarantine {
        cluster_key,
        fault_code: bucket.fault_code,
        affected_workitems,
        action,
    }
}

/// Inputs for rendering a deduplicated `tsf:self-heal` repair GitHub issue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfHealRepairIssueInput<'a> {
    pub repo_slug: &'a str,
    pub cluster_key: &'a str,
    pub fault_code: FaultCode,
    pub failing_step: Option<&'a str>,
    pub failure_summary: &'a str,
    pub affected_workitems: &'a [String],
    pub base_branch: &'a str,
    pub base_sha: &'a str,
    pub allow_workflow_edit: bool,
    pub ci_workflow_path: &'a str,
}

/// Render a deterministic, contract-locked GitHub issue `(title, body)` for an automatic
/// `tsf:self-heal` CI or base-branch repair ticket (ADR-0023 + ADR-0025).
pub fn render_self_heal_repair_issue(input: &SelfHealRepairIssueInput<'_>) -> (String, String) {
    let step_label = input
        .failing_step
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("ci");
    let fault_code = input.fault_code;
    let title = format!("fix(ci): self-heal systemic {fault_code} failure in `{step_label}`");
    // Only require touching the workflow file when CI refused while local checks passed;
    // base-branch code/test regressions may be fixed purely in source/tests without touching CI.
    let authorize_workflow_glob = input.allow_workflow_edit && fault_code == FaultCode::CiRefused;
    let must_touch_globs = if authorize_workflow_glob {
        vec![input.ci_workflow_path.to_string()]
    } else {
        Vec::new()
    };
    let contract = VerificationContract {
        expected_change_kind: ChangeKind::Bugfix,
        verifications: vec![ContractCheck {
            name: format!("self-heal-{step_label}"),
            cmd: "true".into(),
            tier: CheckTier::Hermetic,
            expect_fail_on_base: false,
        }],
        must_touch_globs,
        must_not_modify_globs: Vec::new(),
        behavioral_criteria: vec![
            format!(
                "Positive: root-cause fix resolves the systemic `{fault_code}` failure in `{step_label}` on `{}` so all `tsf/check` and GitHub Actions checks pass cleanly.",
                input.base_branch
            ),
            "Negative: do not weaken, skip, or disable existing CI jobs or test assertions."
                .into(),
        ],
    };
    let contract_marker = render_verification_contract_marker(&contract);
    let short_sha = &input.base_sha[..input.base_sha.len().min(12)];
    let affected_list = if input.affected_workitems.is_empty() {
        "- (base branch check)".to_string()
    } else {
        input
            .affected_workitems
            .iter()
            .map(|w| format!("- `{w}`"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let workflow_note = if authorize_workflow_glob {
        format!(
            "\n\n### CI Workflow Authorization (ADR-0023)\nThis self-healing ticket is authorized to make policy-compliant edits to `{}` (SHA-pinned actions, read-only permissions, monotonic jobs) if the root cause is in CI configuration.",
            input.ci_workflow_path
        )
    } else {
        String::new()
    };
    let body = format!(
        "{SELF_HEAL_CLUSTER_MARKER_PREFIX} {} -->\n\
         ## Automated Self-Healing Incident (`{fault_code}`)\n\n\
         TSF detected a systemic failure cluster (`{}`) on `{}` (`{}` @ `{short_sha}`) and temporarily quarantined unrelated feature dispatch until this repair lands.\n\n\
         ### Failing Step\n`{step_label}`\n\n\
         ### Observed Failure Summary\n```\n{}\n```\n\n\
         ### Quarantined / Affected WorkItems\n{affected_list}{workflow_note}\n\n\
         {contract_marker}\n",
        input.cluster_key,
        input.cluster_key,
        input.repo_slug,
        input.base_branch,
        input.failure_summary
    );
    (title, body)
}
