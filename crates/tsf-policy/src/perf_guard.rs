//! Pure, deterministic policy for declarative per-PR `[[perf_guards]]` regression gating
//! and `[perf_optimize]` materiality acceptance (Spec §3, ADR-0013 amendment).
//!
//! Strictly zero-I/O and deterministic (`BTreeMap`/`BTreeSet` only, ADR-0010).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::config::{PerfDirection, PerfGuardConfig, PerfGuardMode};
use crate::mcp::glob_match;
use crate::triage::sha256_hex;

/// Parsed final JSON metric emitted by a `[[perf_guards]]` command:
/// `{"score": <f64>, "unit": "<str>", "metrics": { ... }}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParsedPerfMetric {
    pub score: f64,
    #[serde(default)]
    pub unit: String,
    #[serde(default)]
    pub metrics: BTreeMap<String, f64>,
}

/// Parse the final JSON metric object emitted on stdout by a `[[perf_guards]]` command,
/// strictly rejecting `NaN` / `inf` / `-inf` scores or metric values (Spec §3.1).
pub fn parse_perf_metric_json(stdout: &str) -> Result<ParsedPerfMetric, String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err("perf guard command produced empty stdout (expected JSON metric object)".into());
    }

    // Try last non-empty line first (commands often log lines before emitting final JSON).
    let candidate = trimmed
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| line.starts_with('{') && line.ends_with('}'))
        .or_else(|| {
            // Fall back to full stdout if multi-line pretty JSON was printed.
            if trimmed.starts_with('{') && trimmed.ends_with('}') {
                Some(trimmed)
            } else {
                None
            }
        })
        .ok_or_else(|| {
            "perf guard stdout did not contain a JSON object with a finite 'score' field".to_string()
        })?;

    let val: serde_json::Value =
        serde_json::from_str(candidate).map_err(|e| format!("invalid perf metric JSON: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "perf metric payload must be a JSON object".to_string())?;
    let score = obj
        .get("score")
        .and_then(serde_json::Value::as_f64)
        .ok_or_else(|| "perf metric JSON requires finite numeric 'score'".to_string())?;
    if !score.is_finite() {
        return Err(format!("perf metric 'score' is non-finite ({score})"));
    }

    let unit = obj
        .get("unit")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string();

    let mut metrics = BTreeMap::new();
    if let Some(raw_metrics) = obj.get("metrics") {
        let m_obj = raw_metrics
            .as_object()
            .ok_or_else(|| "perf metric JSON 'metrics' must be an object".to_string())?;
        for (k, v) in m_obj {
            let num = v.as_f64().ok_or_else(|| {
                format!("perf metric 'metrics.{k}' must be a finite number")
            })?;
            if !num.is_finite() {
                return Err(format!("perf metric 'metrics.{k}' is non-finite ({num})"));
            }
            metrics.insert(k.clone(), num);
        }
    }

    Ok(ParsedPerfMetric {
        score,
        unit,
        metrics,
    })
}

/// Compute the deterministic median of a non-empty slice of finite `f64` samples.
pub fn median_f64(samples: &[f64]) -> Result<f64, String> {
    if samples.is_empty() {
        return Err("cannot compute median of empty sample set".into());
    }
    if samples.iter().any(|v| !v.is_finite()) {
        return Err("cannot compute median containing non-finite f64 sample".into());
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        Ok(sorted[mid])
    } else {
        Ok((sorted[mid - 1] + sorted[mid]) / 2.0)
    }
}

/// Verdict for a single `[[perf_guards]]` evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PerfGuardVerdict {
    Pass,
    AdvisoryRegression,
    BlockingRegression,
}

impl PerfGuardVerdict {
    pub const fn is_blocking_failure(self) -> bool {
        matches!(self, Self::BlockingRegression)
    }
}

/// Deterministic evaluation result of one `[[perf_guards]]` check against `base_sha`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PerfGuardEvaluation {
    pub guard_name: String,
    pub direction: PerfDirection,
    pub mode: PerfGuardMode,
    pub baseline_median: f64,
    pub candidate_median: f64,
    pub delta: f64,
    pub rel_delta: f64,
    pub tolerance: f64,
    pub unit: String,
    pub verdict: PerfGuardVerdict,
    pub paired: bool,
}

/// Evaluate direction-aware finite-float regression inequality (Spec §3.1):
/// - `tol = f64::max(max_regression_abs, baseline.abs() * max_regression_rel)`
/// - `LowerIsBetter`: regressed iff `candidate - baseline > tol`
/// - `HigherIsBetter`: regressed iff `baseline - candidate > tol`
/// - Unchanged (`candidate == baseline`) always passes.
pub fn evaluate_perf_guard_regression(
    guard: &PerfGuardConfig,
    baseline: f64,
    candidate: f64,
    unit: &str,
) -> Result<PerfGuardEvaluation, String> {
    if !baseline.is_finite() || !candidate.is_finite() {
        return Err(format!(
            "perf guard '{}' requires finite baseline ({baseline}) and candidate ({candidate}) scores",
            guard.name
        ));
    }
    if !guard.max_regression_abs.is_finite()
        || guard.max_regression_abs < 0.0
        || !guard.max_regression_rel.is_finite()
        || guard.max_regression_rel < 0.0
    {
        return Err(format!(
            "perf guard '{}' has invalid non-finite or negative tolerance",
            guard.name
        ));
    }

    let tol = f64::max(
        guard.max_regression_abs,
        baseline.abs() * guard.max_regression_rel,
    );
    let regression_amount = match guard.direction {
        PerfDirection::LowerIsBetter => candidate - baseline,
        PerfDirection::HigherIsBetter => baseline - candidate,
    };
    let regressed = regression_amount > tol;
    let verdict = if !regressed {
        PerfGuardVerdict::Pass
    } else if guard.mode == PerfGuardMode::Advisory {
        PerfGuardVerdict::AdvisoryRegression
    } else {
        PerfGuardVerdict::BlockingRegression
    };
    let delta = candidate - baseline;
    let rel_delta = if baseline.abs() > 0.0 {
        delta / baseline.abs()
    } else if delta == 0.0 {
        0.0
    } else {
        delta.signum()
    };

    Ok(PerfGuardEvaluation {
        guard_name: guard.name.clone(),
        direction: guard.direction,
        mode: guard.mode,
        baseline_median: baseline,
        candidate_median: candidate,
        delta,
        rel_delta,
        tolerance: tol,
        unit: unit.to_string(),
        verdict,
        paired: guard.is_paired(),
    })
}

/// Evaluate whether an `AgentTaskRole::Optimize` candidate achieves a material improvement
/// (`>= min_gain_rel`) over PR `head_sha` (Spec §3.4).
pub fn evaluate_perf_optimize_gain(
    direction: PerfDirection,
    head_baseline: f64,
    candidate: f64,
    min_gain_rel: f64,
) -> Result<bool, String> {
    if !head_baseline.is_finite() || !candidate.is_finite() {
        return Err("optimize gain comparison requires finite head_baseline and candidate".into());
    }
    if !min_gain_rel.is_finite() || min_gain_rel <= 0.0 {
        return Err("min_gain_rel must be finite and > 0.0".into());
    }
    let improvement = match direction {
        PerfDirection::LowerIsBetter => head_baseline - candidate,
        PerfDirection::HigherIsBetter => candidate - head_baseline,
    };
    if improvement <= 0.0 {
        return Ok(false);
    }
    let denom = head_baseline.abs();
    if denom == 0.0 {
        return Ok(improvement > 0.0);
    }
    Ok((improvement / denom) >= min_gain_rel)
}

/// Return `true` when `guard` should execute for `changed_paths` (empty `trigger_globs` = always).
pub fn perf_guard_matches_changed_paths(
    guard: &PerfGuardConfig,
    changed_paths: &[String],
) -> bool {
    if guard.trigger_globs.is_empty() {
        return true;
    }
    for raw in changed_paths {
        let path = raw.trim().trim_start_matches("./");
        if path.is_empty() {
            continue;
        }
        if guard.trigger_globs.iter().any(|g| glob_match(g, path)) {
            return true;
        }
    }
    false
}

/// Compute the replay-safe `p2-skip-green-check-on-retry-v2` perf fingerprint (Spec §3.3):
/// `sha256(base_sha || perf_config_sha || harness_tree_sha)`.
pub fn compute_perf_fingerprint(
    base_sha: &str,
    perf_config_sha: &str,
    harness_tree_sha: &str,
) -> String {
    let canonical = format!(
        "base:{}\nperf_cfg:{}\nharness:{}",
        base_sha.trim(),
        perf_config_sha.trim(),
        harness_tree_sha.trim()
    );
    sha256_hex(canonical.as_bytes())
}
