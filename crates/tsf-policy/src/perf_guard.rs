//! Pure, deterministic policy for declarative per-PR `[[perf_guards]]` regression gating
//! and `[perf_optimize]` materiality acceptance (Spec §3, ADR-0013 amendment).
//!
//! Strictly zero-I/O and deterministic (`BTreeMap`/`BTreeSet` only, ADR-0010).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::config::{
    CheckTier, PerfDirection, PerfGuardConfig, PerfGuardMode, PerfOptimizeConfig,
};
use crate::mcp::glob_match;
use crate::triage::sha256_hex;

/// Parsed metric emitted by a `[[perf_guards]]` command:
/// `{"score": <f64>, "unit": "<str>", "metrics": { ... }}`, `TSF_METRIC:<f64> [unit]`,
/// or a final standalone finite float line.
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
            let num = v
                .as_f64()
                .ok_or_else(|| format!("perf metric 'metrics.{k}' must be a finite number"))?;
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

/// Parse a `[[perf_guards]]` command output supporting three clean formats (in precedence order):
/// 1. `TSF_METRIC:<f64>` (optional trailing unit token, e.g. `TSF_METRIC:42.5 ms`; last matching line wins)
/// 2. JSON object `{"score": <f64>, "unit": "<str>", "metrics": { ... }}`
/// 3. Final non-empty line containing a standalone finite `f64`
///
/// Strictly rejects `NaN`, `+inf`, `-inf`, and malformed payloads as hard measurement failures.
pub fn parse_perf_metric_output(stdout: &str) -> Result<ParsedPerfMetric, String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err("perf guard command produced empty stdout".into());
    }

    // 1. Explicit `TSF_METRIC:<value> [unit]` marker (last matching line wins).
    for line in trimmed.lines().rev().map(str::trim) {
        if let Some(rest) = line.strip_prefix("TSF_METRIC:") {
            let rest = rest.trim();
            if rest.is_empty() {
                return Err("TSF_METRIC: line missing numeric value".into());
            }
            let mut parts = rest.split_whitespace();
            let raw_num = parts.next().unwrap_or("");
            let unit = parts.collect::<Vec<_>>().join(" ");
            let score = raw_num
                .parse::<f64>()
                .map_err(|e| format!("invalid TSF_METRIC numeric value '{raw_num}': {e}"))?;
            if !score.is_finite() {
                return Err(format!("TSF_METRIC value is non-finite ({raw_num})"));
            }
            return Ok(ParsedPerfMetric {
                score,
                unit,
                metrics: BTreeMap::new(),
            });
        }
    }

    // 2. JSON object payload `{"score": <f64>, ...}`.
    let has_json_candidate = trimmed
        .lines()
        .rev()
        .map(str::trim)
        .any(|line| line.starts_with('{') && line.ends_with('}'))
        || (trimmed.starts_with('{') && trimmed.ends_with('}'));
    if has_json_candidate {
        return parse_perf_metric_json(trimmed);
    }

    // 3. Final non-empty line as a bare finite float.
    let last_line = trimmed
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .ok_or_else(|| "perf guard command produced empty stdout".to_string())?;
    let score = last_line.parse::<f64>().map_err(|_| {
        format!(
            "perf guard stdout did not contain TSF_METRIC:<value>, JSON {{\"score\": ...}}, or finite float (last line: '{last_line}')"
        )
    })?;
    if !score.is_finite() {
        return Err(format!("perf guard metric value is non-finite ({last_line})"));
    }

    Ok(ParsedPerfMetric {
        score,
        unit: String::new(),
        metrics: BTreeMap::new(),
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
    let med = if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        (sorted[mid - 1] + sorted[mid]) / 2.0
    };
    if !med.is_finite() {
        return Err("computed median overflowed to non-finite f64".into());
    }
    Ok(med)
}

/// Compute the deterministic arithmetic mean of a non-empty slice of finite `f64` samples.
pub fn mean_f64(samples: &[f64]) -> Result<f64, String> {
    if samples.is_empty() {
        return Err("cannot compute mean of empty sample set".into());
    }
    if samples.iter().any(|v| !v.is_finite()) {
        return Err("cannot compute mean containing non-finite f64 sample".into());
    }
    let sum: f64 = samples.iter().copied().sum();
    let mean = sum / (samples.len() as f64);
    if !mean.is_finite() {
        return Err("computed mean overflowed to non-finite f64".into());
    }
    Ok(mean)
}

/// Aggregated sample statistics after discarding `warmup_samples`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SampleAggregation {
    pub measured_samples: Vec<f64>,
    pub median: f64,
    pub mean: f64,
    pub warmup_discarded: usize,
}

/// Discard the leading `warmup_samples` from `raw_samples` and compute both median and mean
/// over the remaining measured samples. Rejects any non-finite measurement (even during warmup)
/// or insufficient sample count.
pub fn aggregate_samples(
    raw_samples: &[f64],
    warmup_samples: u8,
) -> Result<SampleAggregation, String> {
    if raw_samples.iter().any(|v| !v.is_finite()) {
        return Err("perf guard sample set contains non-finite f64 measurement".into());
    }
    let warmup = usize::from(warmup_samples);
    if raw_samples.len() <= warmup {
        return Err(format!(
            "insufficient perf guard samples ({}) after discarding {warmup} warmup sample(s)",
            raw_samples.len()
        ));
    }
    let measured = &raw_samples[warmup..];
    let median = median_f64(measured)?;
    let mean = mean_f64(measured)?;
    Ok(SampleAggregation {
        measured_samples: measured.to_vec(),
        median,
        mean,
        warmup_discarded: warmup,
    })
}

/// Aggregate paired interleaved `(baseline_raw, candidate_raw)` sample vectors, verifying equal
/// sample counts, rejecting non-finite measurements, and discarding `warmup_samples` pairs.
pub fn aggregate_paired_samples(
    baseline_raw: &[f64],
    candidate_raw: &[f64],
    warmup_samples: u8,
) -> Result<(SampleAggregation, SampleAggregation), String> {
    if baseline_raw.len() != candidate_raw.len() {
        return Err(format!(
            "paired perf guard sample counts must match (baseline={}, candidate={})",
            baseline_raw.len(),
            candidate_raw.len()
        ));
    }
    let base_agg = aggregate_samples(baseline_raw, warmup_samples)?;
    let cand_agg = aggregate_samples(candidate_raw, warmup_samples)?;
    Ok((base_agg, cand_agg))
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
    #[serde(default)]
    pub warn_triggered: bool,
    #[serde(default)]
    pub optimize_recommended: bool,
}

/// Evaluate direction-aware finite-float regression inequality (Spec §3.1):
/// - `tol = f64::max(max_regression_abs, baseline.abs() * max_regression_rel)`
/// - `LowerIsBetter`: regressed iff `candidate - baseline > tol`
/// - `HigherIsBetter`: regressed iff `baseline - candidate > tol`
/// - Unchanged (`candidate == baseline`) always passes.
/// - Warning band: when passing hard threshold and `warn_ratio` is set, sets
///   `warn_triggered = true` iff `regression_amount > 0.0 && regression_amount > tol * warn_ratio`.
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
    if let Some(ratio) = guard.warn_ratio
        && (!ratio.is_finite() || !(0.0..=1.0).contains(&ratio))
    {
        return Err(format!(
            "perf guard '{}' has invalid warn_ratio ({ratio}); expected finite value in 0.0..=1.0",
            guard.name
        ));
    }

    let rel_tol = baseline.abs() * guard.max_regression_rel;
    if !rel_tol.is_finite() {
        return Err(format!(
            "perf guard '{}' relative tolerance overflowed to non-finite f64",
            guard.name
        ));
    }
    let tol = f64::max(guard.max_regression_abs, rel_tol);
    let regression_amount = match guard.direction {
        PerfDirection::LowerIsBetter => candidate - baseline,
        PerfDirection::HigherIsBetter => baseline - candidate,
    };
    if !regression_amount.is_finite() {
        return Err(format!(
            "perf guard '{}' regression delta overflowed to non-finite f64",
            guard.name
        ));
    }
    let regressed = regression_amount > tol;
    let verdict = if !regressed {
        PerfGuardVerdict::Pass
    } else if guard.mode == PerfGuardMode::Advisory {
        PerfGuardVerdict::AdvisoryRegression
    } else {
        PerfGuardVerdict::BlockingRegression
    };
    let warn_triggered = !regressed
        && guard
            .warn_ratio
            .is_some_and(|ratio| regression_amount > 0.0 && regression_amount > tol * ratio);
    let optimize_recommended = warn_triggered || verdict == PerfGuardVerdict::AdvisoryRegression;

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
        warn_triggered,
        optimize_recommended,
    })
}

/// Aggregate raw baseline/candidate samples (paired or independent, discarding `warmup_samples`)
/// and evaluate the resulting medians against `guard`.
pub fn evaluate_perf_guard_samples(
    guard: &PerfGuardConfig,
    baseline_raw: &[f64],
    candidate_raw: &[f64],
    unit: &str,
) -> Result<(PerfGuardEvaluation, SampleAggregation, SampleAggregation), String> {
    let (base_agg, cand_agg) = if guard.is_paired() {
        aggregate_paired_samples(baseline_raw, candidate_raw, guard.warmup_samples)?
    } else {
        (
            aggregate_samples(baseline_raw, guard.warmup_samples)?,
            aggregate_samples(candidate_raw, guard.warmup_samples)?,
        )
    };
    let eval = evaluate_perf_guard_regression(guard, base_agg.median, cand_agg.median, unit)?;
    Ok((eval, base_agg, cand_agg))
}

/// Return `true` when `guard` should signal `optimize_recommended` / `optimize_eligible` in
/// `PerfEvidenceSnapshot`:
/// - Never recommends post-review `Optimize` on a `BlockingRegression` (that routes to `Rework`).
/// - Respects `[perf_optimize].guards` allowlist when configured and non-empty.
/// - Recommends `Optimize` when the guard hit an `AdvisoryRegression`, degraded past
///   `warn_ratio * tol` (`warn_triggered`), OR its non-empty `trigger_globs` matched `changed_paths`.
pub fn is_guard_optimize_recommended(
    guard: &PerfGuardConfig,
    eval: &PerfGuardEvaluation,
    optimize_cfg: Option<&PerfOptimizeConfig>,
    changed_paths: &[String],
) -> bool {
    if eval.verdict.is_blocking_failure() {
        return false;
    }
    if let Some(opt) = optimize_cfg
        && !opt.guards.is_empty()
        && !opt.guards.iter().any(|name| name == &guard.name)
    {
        return false;
    }
    eval.optimize_recommended
        || eval.warn_triggered
        || eval.verdict == PerfGuardVerdict::AdvisoryRegression
        || (!guard.trigger_globs.is_empty()
            && perf_guard_matches_changed_paths(guard, changed_paths))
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

/// Violation emitted when a candidate PR modifies a path protected by a `base_sha`-anchored
/// `[[perf_guards]]` entry's `immutable_globs` or `harness_globs` (ADR-0013 amendment).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PerfGuardImmutableViolation {
    pub guard_name: String,
    pub path: String,
    pub matched_glob: String,
    pub source: String,
}

/// Verify `changed_paths` against every `base_sha`-anchored `[[perf_guards]]` entry's
/// `immutable_globs` and `harness_globs`. Fails closed on any match so a candidate PR cannot
/// tamper with benchmark harnesses or fixtures.
pub fn check_perf_guard_immutable_paths(
    base_guards: &[PerfGuardConfig],
    changed_paths: &[String],
) -> Result<(), Vec<PerfGuardImmutableViolation>> {
    let mut violations = Vec::new();
    for raw in changed_paths {
        let path = raw.trim().trim_start_matches("./");
        if path.is_empty() {
            continue;
        }
        for guard in base_guards {
            for pat in &guard.immutable_globs {
                let p = pat.trim();
                if !p.is_empty() && glob_match(p, path) {
                    violations.push(PerfGuardImmutableViolation {
                        guard_name: guard.name.clone(),
                        path: path.to_string(),
                        matched_glob: p.to_string(),
                        source: "immutable_globs".into(),
                    });
                }
            }
            for pat in &guard.harness_globs {
                let p = pat.trim();
                if !p.is_empty() && glob_match(p, path) {
                    violations.push(PerfGuardImmutableViolation {
                        guard_name: guard.name.clone(),
                        path: path.to_string(),
                        matched_glob: p.to_string(),
                        source: "harness_globs".into(),
                    });
                }
            }
        }
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

fn normalize_zero(v: f64) -> f64 {
    if v == 0.0 { 0.0 } else { v }
}

#[derive(Serialize)]
struct CanonicalPerfGuard<'a> {
    name: &'a str,
    tier: CheckTier,
    cmd: &'a str,
    direction: PerfDirection,
    mode: PerfGuardMode,
    max_regression_abs: f64,
    max_regression_rel: f64,
    samples: u8,
    warmup_samples: u8,
    paired: bool,
    warn_ratio: Option<f64>,
    trigger_globs: &'a [String],
    immutable_globs: &'a [String],
    harness_globs: &'a [String],
}

#[derive(Serialize)]
struct CanonicalPerfOptimize<'a> {
    enabled: bool,
    guards: &'a [String],
    min_gain_rel: f64,
    max_diff_lines: u32,
}

#[derive(Serialize)]
struct CanonicalPerfConfig<'a> {
    guards: BTreeMap<&'a str, CanonicalPerfGuard<'a>>,
    optimize: Option<CanonicalPerfOptimize<'a>>,
}

/// Compute a deterministic SHA-256 digest of the effective `[[perf_guards]]` and `[perf_optimize]`
/// configuration, invariant to TOML array ordering and `-0.0` float sign (Spec §3.3).
pub fn compute_perf_config_sha(
    guards: &[PerfGuardConfig],
    optimize_cfg: Option<&PerfOptimizeConfig>,
) -> String {
    let mut canonical_guards = BTreeMap::new();
    for g in guards {
        canonical_guards.insert(
            g.name.as_str(),
            CanonicalPerfGuard {
                name: g.name.as_str(),
                tier: g.tier,
                cmd: g.cmd.as_str(),
                direction: g.direction,
                mode: g.mode,
                max_regression_abs: normalize_zero(g.max_regression_abs),
                max_regression_rel: normalize_zero(g.max_regression_rel),
                samples: g.samples,
                warmup_samples: g.warmup_samples,
                paired: g.is_paired(),
                warn_ratio: g.warn_ratio.map(normalize_zero),
                trigger_globs: &g.trigger_globs,
                immutable_globs: &g.immutable_globs,
                harness_globs: &g.harness_globs,
            },
        );
    }
    let optimize = optimize_cfg.map(|o| CanonicalPerfOptimize {
        enabled: o.enabled,
        guards: &o.guards,
        min_gain_rel: normalize_zero(o.min_gain_rel),
        max_diff_lines: o.max_diff_lines,
    });
    let payload = CanonicalPerfConfig {
        guards: canonical_guards,
        optimize,
    };
    let bytes = serde_json::to_vec(&payload)
        .expect("canonical perf guard config JSON serialization cannot fail");
    sha256_hex(&bytes)
}

/// Compute a deterministic SHA-256 digest over a set of harness/fixture `(repo_relative_path, bytes)`
/// entries (sorted by normalized relative path, zero I/O).
pub fn compute_harness_tree_sha(files: &BTreeMap<String, Vec<u8>>) -> String {
    let mut normalized: BTreeMap<String, String> = BTreeMap::new();
    for (raw_path, bytes) in files {
        let path = raw_path.trim().trim_start_matches("./").to_string();
        if path.is_empty() {
            continue;
        }
        normalized.insert(path, sha256_hex(bytes));
    }
    let mut preimage = String::new();
    for (path, digest) in normalized {
        preimage.push_str(&path);
        preimage.push('\0');
        preimage.push_str(&digest);
        preimage.push('\n');
    }
    sha256_hex(preimage.as_bytes())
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

/// Compute an extended perf environment fingerprint incorporating an optional toolchain fingerprint
/// (e.g. Xcode/Swift/Rust version or Runner pool). When `toolchain_fingerprint` is `None` or blank,
/// produces the exact same digest as [`compute_perf_fingerprint`].
pub fn compute_perf_environment_fingerprint(
    base_sha: &str,
    perf_config_sha: &str,
    harness_tree_sha: &str,
    toolchain_fingerprint: Option<&str>,
) -> String {
    match toolchain_fingerprint.map(str::trim).filter(|s| !s.is_empty()) {
        None => compute_perf_fingerprint(base_sha, perf_config_sha, harness_tree_sha),
        Some(tc) => {
            let canonical = format!(
                "base:{}\nperf_cfg:{}\nharness:{}\ntoolchain:{}",
                base_sha.trim(),
                perf_config_sha.trim(),
                harness_tree_sha.trim(),
                tc
            );
            sha256_hex(canonical.as_bytes())
        }
    }
}
