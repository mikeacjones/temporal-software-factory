//! Pure, deterministic policy for gating PR handoff and autonomous merge on external CI checks.
//!
//! TSF runs its own 3 automated Brakes (`tsf/check`, `tsf/adversarial-verify`,
//! `tsf/automated-review`), while repositories frequently run additional external CI pipelines
//! (e.g. GitHub Actions matrix builds on macOS/x86_64/musl, sample suites, Forgejo commit
//! statuses). A PR must never be marked ready for review or autonomously merged while external
//! CI on its current `head_sha` is still running or red.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::truncate_utf8_bytes;

/// Maximum UTF-8 bytes retained for a single failing external check summary/excerpt.
pub const MAX_EXTERNAL_CI_SUMMARY_BYTES: usize = 4 * 1024;

/// Maximum number of failing external checks captured in a single evaluation/rework packet.
pub const MAX_EXTERNAL_CI_FAILED_CHECKS: usize = 16;

/// Origin API of an external CI status check on a commit SHA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalCiSource {
    CheckRun,
    CommitStatus,
}

/// Normalized snapshot of one check run or commit status recorded on a PR `head_sha`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalCiCheckItem {
    pub name: String,
    pub source: ExternalCiSource,
    /// Monotonic provider ID when available (e.g. GitHub check-run `id`), used to pick the
    /// latest run when a check with the same name is re-run on the same `head_sha`.
    #[serde(default)]
    pub id: Option<u64>,
    /// Lifecycle status (`queued`, `in_progress`, `completed`, `pending`, `waiting`, `requested`).
    pub status: String,
    /// Terminal conclusion when completed (`success`, `neutral`, `skipped`, `failure`, `timed_out`,
    /// `action_required`, `cancelled`, `startup_failure`, `stale`, `error`).
    #[serde(default)]
    pub conclusion: Option<String>,
    #[serde(default)]
    pub details_url: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
}

/// Bounded diagnostic detail for one failed external CI check, surfaced to `Rework` and status UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalCiFailureDetail {
    pub name: String,
    pub conclusion: String,
    #[serde(default)]
    pub details_url: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
}

/// Deterministic rollup of all non-TSF external CI checks on a PR's current `head_sha`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ExternalCiEvaluation {
    /// Repository has no non-`tsf/*` checks recorded on this `head_sha`.
    NoExternalChecks,
    /// Every latest non-`tsf/*` check concluded green (`success`, `neutral`, or `skipped`).
    AllGreen { passed_count: usize },
    /// No latest check failed or was cancelled, and at least one is still queued/in-progress.
    Pending {
        pending_checks: Vec<String>,
        passed_count: usize,
    },
    /// At least one latest check concluded with a real failure (`failure`, `timed_out`,
    /// `action_required`, `error`).
    Failed {
        failed_checks: Vec<ExternalCiFailureDetail>,
        #[serde(default)]
        pending_checks: Vec<String>,
        passed_count: usize,
    },
    /// Zero checks failed with a code/test error, but at least one latest check concluded
    /// `cancelled`, `startup_failure`, or `stale` (hold Draft; do not wake code rework).
    CancelledOrBlocked {
        cancelled_checks: Vec<String>,
        #[serde(default)]
        pending_checks: Vec<String>,
        passed_count: usize,
    },
}

/// Returns `true` for TSF's own check contexts (`tsf/check`, `tsf/adversarial-verify`,
/// `tsf/automated-review`, etc.), which must be excluded from external CI gating.
pub fn is_tsf_internal_check_name(name: &str) -> bool {
    let trimmed = name.trim();
    trimmed
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("tsf/"))
}

/// Deduplicate `checks` by check name (keeping the latest run per name) and classify the
/// aggregate external CI status on a PR `head_sha`.
pub fn evaluate_external_ci(checks: &[ExternalCiCheckItem]) -> ExternalCiEvaluation {
    let mut latest_by_name: BTreeMap<String, (usize, &ExternalCiCheckItem)> = BTreeMap::new();

    for (idx, item) in checks.iter().enumerate() {
        let name = item.name.trim();
        if name.is_empty() || is_tsf_internal_check_name(name) {
            continue;
        }
        let key = name.to_string();
        match latest_by_name.get(&key) {
            None => {
                latest_by_name.insert(key, (idx, item));
            }
            Some(&(prev_idx, prev)) => {
                let replace = match (prev.id, item.id) {
                    (Some(prev_id), Some(cur_id)) => cur_id >= prev_id,
                    _ => idx >= prev_idx,
                };
                if replace {
                    latest_by_name.insert(key, (idx, item));
                }
            }
        }
    }

    if latest_by_name.is_empty() {
        return ExternalCiEvaluation::NoExternalChecks;
    }

    let mut passed_count = 0usize;
    let mut pending_checks = Vec::new();
    let mut failed_checks = Vec::new();
    let mut cancelled_checks = Vec::new();

    for (name, (_idx, item)) in latest_by_name {
        let status = item.status.trim().to_ascii_lowercase();
        let conclusion = item
            .conclusion
            .as_deref()
            .map(|c| c.trim().to_ascii_lowercase())
            .filter(|c| !c.is_empty());

        if is_pending_status(&status) || (status == "completed" && conclusion.is_none()) {
            pending_checks.push(name);
            continue;
        }

        let effective = conclusion.as_deref().unwrap_or(status.as_str());
        match effective {
            "success" | "neutral" | "skipped" => {
                passed_count = passed_count.saturating_add(1);
            }
            "failure" | "timed_out" | "action_required" | "error" => {
                if failed_checks.len() < MAX_EXTERNAL_CI_FAILED_CHECKS {
                    let summary = item
                        .summary
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| truncate_utf8_bytes(s, MAX_EXTERNAL_CI_SUMMARY_BYTES).to_string());
                    failed_checks.push(ExternalCiFailureDetail {
                        name,
                        conclusion: effective.to_string(),
                        details_url: item.details_url.clone(),
                        summary,
                    });
                }
            }
            "cancelled" | "startup_failure" | "stale" => {
                cancelled_checks.push(name);
            }
            _ => {
                cancelled_checks.push(name);
            }
        }
    }

    if !failed_checks.is_empty() {
        ExternalCiEvaluation::Failed {
            failed_checks,
            pending_checks,
            passed_count,
        }
    } else if !cancelled_checks.is_empty() {
        ExternalCiEvaluation::CancelledOrBlocked {
            cancelled_checks,
            pending_checks,
            passed_count,
        }
    } else if !pending_checks.is_empty() {
        ExternalCiEvaluation::Pending {
            pending_checks,
            passed_count,
        }
    } else {
        ExternalCiEvaluation::AllGreen { passed_count }
    }
}

fn is_pending_status(status: &str) -> bool {
    matches!(
        status,
        "queued" | "in_progress" | "pending" | "waiting" | "requested"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(
        name: &str,
        id: Option<u64>,
        status: &str,
        conclusion: Option<&str>,
    ) -> ExternalCiCheckItem {
        ExternalCiCheckItem {
            name: name.into(),
            source: ExternalCiSource::CheckRun,
            id,
            status: status.into(),
            conclusion: conclusion.map(str::to_string),
            details_url: None,
            summary: None,
        }
    }

    #[test]
    fn empty_or_only_tsf_checks_returns_no_external_checks() {
        assert_eq!(
            evaluate_external_ci(&[]),
            ExternalCiEvaluation::NoExternalChecks
        );
        assert_eq!(
            evaluate_external_ci(&[
                check("tsf/check", Some(1), "completed", Some("success")),
                check("TSF/automated-review", Some(2), "in_progress", None),
                check("tsf/adversarial-verify", Some(3), "completed", Some("failure")),
            ]),
            ExternalCiEvaluation::NoExternalChecks
        );
    }

    #[test]
    fn all_green_accepts_success_neutral_and_skipped() {
        let eval = evaluate_external_ci(&[
            check("tsf/check", Some(1), "completed", Some("success")),
            check("unit-test (linux)", Some(10), "completed", Some("success")),
            check("changelog", Some(11), "completed", Some("neutral")),
            check("release-only", Some(12), "completed", Some("skipped")),
        ]);
        assert_eq!(eval, ExternalCiEvaluation::AllGreen { passed_count: 3 });
    }

    #[test]
    fn pending_holds_when_any_check_is_queued_or_in_progress() {
        let eval = evaluate_external_ci(&[
            check("unit-test (x86_64)", Some(10), "completed", Some("success")),
            check("unit-test (macos)", Some(11), "queued", None),
            check("samples-test", Some(12), "in_progress", None),
        ]);
        assert_eq!(
            eval,
            ExternalCiEvaluation::Pending {
                pending_checks: vec!["samples-test".into(), "unit-test (macos)".into()],
                passed_count: 1,
            }
        );
    }

    #[test]
    fn newer_rerun_success_supersedes_older_failure_on_same_sha() {
        let eval = evaluate_external_ci(&[
            check("samples-test (macos)", Some(100), "completed", Some("failure")),
            check("samples-test (macos)", Some(200), "completed", Some("success")),
            check("unit-test (linux)", Some(101), "completed", Some("success")),
        ]);
        assert_eq!(eval, ExternalCiEvaluation::AllGreen { passed_count: 2 });
    }

    #[test]
    fn failed_takes_precedence_over_pending_and_cancelled() {
        let mut failing = check("unit-test (macos)", Some(50), "completed", Some("failure"));
        failing.details_url = Some("https://github.com/org/repo/actions/runs/1/job/50".into());
        failing.summary = Some("error: TestUnexpectedResult".into());
        let eval = evaluate_external_ci(&[
            check("unit-test (linux)", Some(49), "completed", Some("success")),
            failing,
            check("samples-test", Some(51), "queued", None),
            check("lint", Some(52), "completed", Some("cancelled")),
        ]);
        match eval {
            ExternalCiEvaluation::Failed {
                failed_checks,
                pending_checks,
                passed_count,
            } => {
                assert_eq!(passed_count, 1);
                assert_eq!(pending_checks, vec!["samples-test"]);
                assert_eq!(failed_checks.len(), 1);
                assert_eq!(failed_checks[0].name, "unit-test (macos)");
                assert_eq!(failed_checks[0].conclusion, "failure");
                assert_eq!(
                    failed_checks[0].summary.as_deref(),
                    Some("error: TestUnexpectedResult")
                );
            }
            other => panic!("expected Failed, got {other:?}"),
        }
    }

    #[test]
    fn cancelled_only_returns_cancelled_or_blocked_not_failed() {
        let eval = evaluate_external_ci(&[
            check("unit-test (linux)", Some(10), "completed", Some("success")),
            check("samples-test (macos)", Some(11), "completed", Some("cancelled")),
        ]);
        assert_eq!(
            eval,
            ExternalCiEvaluation::CancelledOrBlocked {
                cancelled_checks: vec!["samples-test (macos)".into()],
                pending_checks: vec![],
                passed_count: 1,
            }
        );
    }

    #[test]
    fn legacy_commit_status_pending_and_error_work() {
        let status_item = ExternalCiCheckItem {
            name: "ci/buildkite".into(),
            source: ExternalCiSource::CommitStatus,
            id: None,
            status: "error".into(),
            conclusion: Some("error".into()),
            details_url: None,
            summary: Some("buildkite failed".into()),
        };
        let eval = evaluate_external_ci(&[status_item]);
        assert!(matches!(eval, ExternalCiEvaluation::Failed { .. }));
    }
}
