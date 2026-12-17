use std::collections::BTreeMap;

use tsf_policy::config::{
    CheckTier, PerfDirection, PerfGuardConfig, PerfGuardMode, PerfOptimizeConfig,
};
use tsf_policy::perf_guard::{
    PerfGuardVerdict, aggregate_paired_samples, aggregate_samples,
    check_perf_guard_immutable_paths, compute_harness_tree_sha, compute_perf_config_sha,
    compute_perf_environment_fingerprint, compute_perf_fingerprint, evaluate_perf_guard_regression,
    evaluate_perf_guard_samples, evaluate_perf_optimize_gain, is_guard_optimize_recommended,
    mean_f64, median_f64, parse_perf_metric_json, parse_perf_metric_output,
    perf_guard_matches_changed_paths,
};

fn sample_guard(direction: PerfDirection, mode: PerfGuardMode) -> PerfGuardConfig {
    PerfGuardConfig {
        name: "search-bench".into(),
        tier: CheckTier::Host,
        cmd: "swift test --filter PerfBudgetTests".into(),
        direction,
        mode,
        max_regression_abs: 2.0,
        max_regression_rel: 0.05,
        samples: 3,
        warmup_samples: 0,
        paired: Some(true),
        warn_ratio: None,
        trigger_globs: vec![],
        immutable_globs: vec![],
        harness_globs: vec![],
    }
}

#[test]
fn lower_is_better_and_higher_is_better_enforce_direction_aware_inequalities() {
    // LowerIsBetter: tol = max(2.0, 100.0 * 0.05) = 5.0
    let lower = sample_guard(PerfDirection::LowerIsBetter, PerfGuardMode::Blocking);
    assert_eq!(
        evaluate_perf_guard_regression(&lower, 100.0, 100.0, "ms")
            .unwrap()
            .verdict,
        PerfGuardVerdict::Pass
    );
    assert_eq!(
        evaluate_perf_guard_regression(&lower, 100.0, 80.0, "ms")
            .unwrap()
            .verdict,
        PerfGuardVerdict::Pass
    );
    assert_eq!(
        evaluate_perf_guard_regression(&lower, 100.0, 105.0, "ms")
            .unwrap()
            .verdict,
        PerfGuardVerdict::Pass
    );
    let lower_fail = evaluate_perf_guard_regression(&lower, 100.0, 105.01, "ms").unwrap();
    assert_eq!(lower_fail.verdict, PerfGuardVerdict::BlockingRegression);
    assert!(lower_fail.verdict.is_blocking_failure());
    assert!((lower_fail.tolerance - 5.0).abs() < 1e-12);

    // HigherIsBetter: tol = max(2.0, 100.0 * 0.05) = 5.0
    let higher = sample_guard(PerfDirection::HigherIsBetter, PerfGuardMode::Blocking);
    assert_eq!(
        evaluate_perf_guard_regression(&higher, 100.0, 100.0, "ops/s")
            .unwrap()
            .verdict,
        PerfGuardVerdict::Pass
    );
    assert_eq!(
        evaluate_perf_guard_regression(&higher, 100.0, 125.0, "ops/s")
            .unwrap()
            .verdict,
        PerfGuardVerdict::Pass
    );
    assert_eq!(
        evaluate_perf_guard_regression(&higher, 100.0, 95.0, "ops/s")
            .unwrap()
            .verdict,
        PerfGuardVerdict::Pass
    );
    let higher_fail = evaluate_perf_guard_regression(&higher, 100.0, 94.99, "ops/s").unwrap();
    assert_eq!(higher_fail.verdict, PerfGuardVerdict::BlockingRegression);

    // Advisory mode records AdvisoryRegression without blocking
    let higher_adv = sample_guard(PerfDirection::HigherIsBetter, PerfGuardMode::Advisory);
    let adv_res = evaluate_perf_guard_regression(&higher_adv, 100.0, 90.0, "ops/s").unwrap();
    assert_eq!(adv_res.verdict, PerfGuardVerdict::AdvisoryRegression);
    assert!(!adv_res.verdict.is_blocking_failure());
    assert!(adv_res.optimize_recommended);
}

#[test]
fn tolerance_uses_max_of_abs_tol_and_abs_base_times_rel_tol() {
    let mut guard = sample_guard(PerfDirection::LowerIsBetter, PerfGuardMode::Blocking);
    guard.max_regression_abs = 4.0;
    guard.max_regression_rel = 0.05;

    // Small baseline (20.0): rel = 1.0 < abs = 4.0 -> tol = 4.0
    let small_ok = evaluate_perf_guard_regression(&guard, 20.0, 24.0, "ms").unwrap();
    assert_eq!(small_ok.verdict, PerfGuardVerdict::Pass);
    assert!((small_ok.tolerance - 4.0).abs() < 1e-12);
    let small_bad = evaluate_perf_guard_regression(&guard, 20.0, 24.1, "ms").unwrap();
    assert_eq!(small_bad.verdict, PerfGuardVerdict::BlockingRegression);

    // Large baseline (200.0): rel = 10.0 > abs = 4.0 -> tol = 10.0
    let large_ok = evaluate_perf_guard_regression(&guard, 200.0, 210.0, "ms").unwrap();
    assert_eq!(large_ok.verdict, PerfGuardVerdict::Pass);
    assert!((large_ok.tolerance - 10.0).abs() < 1e-12);
    let large_bad = evaluate_perf_guard_regression(&guard, 200.0, 210.1, "ms").unwrap();
    assert_eq!(large_bad.verdict, PerfGuardVerdict::BlockingRegression);

    // Negative baseline uses |base| * rel_tol (-200.0 -> 10.0)
    let neg_ok = evaluate_perf_guard_regression(&guard, -200.0, -190.0, "dB").unwrap();
    assert_eq!(neg_ok.verdict, PerfGuardVerdict::Pass);
    assert!((neg_ok.tolerance - 10.0).abs() < 1e-12);

    // Zero baseline with zero tolerances: unchanged passes, any positive regression fails
    guard.max_regression_abs = 0.0;
    guard.max_regression_rel = 0.10;
    assert_eq!(
        evaluate_perf_guard_regression(&guard, 0.0, 0.0, "queries")
            .unwrap()
            .verdict,
        PerfGuardVerdict::Pass
    );
    assert_eq!(
        evaluate_perf_guard_regression(&guard, 0.0, 1.0, "queries")
            .unwrap()
            .verdict,
        PerfGuardVerdict::BlockingRegression
    );
}

#[test]
fn non_finite_measurements_and_tolerances_are_rejected_as_hard_errors() {
    let guard = sample_guard(PerfDirection::LowerIsBetter, PerfGuardMode::Blocking);

    // Direct regression evaluation
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert!(evaluate_perf_guard_regression(&guard, bad, 10.0, "ms").is_err());
        assert!(evaluate_perf_guard_regression(&guard, 10.0, bad, "ms").is_err());
        assert!(median_f64(&[1.0, bad, 3.0]).is_err());
        assert!(mean_f64(&[1.0, bad, 3.0]).is_err());
        assert!(aggregate_samples(&[bad, 10.0, 11.0], 1).is_err());
        assert!(evaluate_perf_optimize_gain(PerfDirection::LowerIsBetter, bad, 10.0, 0.1).is_err());
        assert!(evaluate_perf_optimize_gain(PerfDirection::LowerIsBetter, 10.0, bad, 0.1).is_err());
    }

    // Invalid guard tolerances / warn_ratio
    let mut bad_guard = guard.clone();
    bad_guard.max_regression_abs = f64::NAN;
    assert!(evaluate_perf_guard_regression(&bad_guard, 10.0, 10.0, "ms").is_err());

    let mut bad_ratio = guard.clone();
    bad_ratio.warn_ratio = Some(1.5);
    assert!(evaluate_perf_guard_regression(&bad_ratio, 10.0, 10.0, "ms").is_err());

    // Output parsers reject NaN / Inf / malformed outputs
    for raw in [
        "",
        "   ",
        "TSF_METRIC:NaN",
        "TSF_METRIC:inf",
        "TSF_METRIC:-inf",
        "TSF_METRIC:Infinity ms",
        "TSF_METRIC:",
        "NaN",
        "inf",
        "-inf",
        "{\"score\": NaN}",
        "{\"score\": null}",
        "{\"score\": \"12.3\"}",
        "{\"score\": 10.0, \"metrics\": {\"bad\": null}}",
    ] {
        assert!(
            parse_perf_metric_output(raw).is_err(),
            "expected parse failure for '{raw}'"
        );
    }
    assert!(parse_perf_metric_json("{\"score\": null}").is_err());
}

#[test]
fn output_parser_supports_tsf_metric_json_and_bare_float() {
    let m1 = parse_perf_metric_output("warmup...\nTSF_METRIC: 12.5 ms\n").unwrap();
    assert!((m1.score - 12.5).abs() < 1e-12);
    assert_eq!(m1.unit, "ms");

    // Last TSF_METRIC line wins
    let m2 = parse_perf_metric_output("TSF_METRIC:99.0\nTSF_METRIC:42.25 queries").unwrap();
    assert!((m2.score - 42.25).abs() < 1e-12);
    assert_eq!(m2.unit, "queries");

    // JSON object with trailing log noise before it
    let m3 = parse_perf_metric_output(
        "running tests...\n{\"score\": 18.75, \"unit\": \"ms\", \"metrics\": {\"p99\": 24.0}}",
    )
    .unwrap();
    assert!((m3.score - 18.75).abs() < 1e-12);
    assert_eq!(m3.unit, "ms");
    assert_eq!(m3.metrics.get("p99"), Some(&24.0));

    // Pretty multi-line JSON
    let m4 = parse_perf_metric_output("{\n  \"score\": 7.0,\n  \"unit\": \"allocs\"\n}").unwrap();
    assert!((m4.score - 7.0).abs() < 1e-12);
    assert_eq!(m4.unit, "allocs");

    // Bare final float
    let m5 = parse_perf_metric_output("done\n123.456\n").unwrap();
    assert!((m5.score - 123.456).abs() < 1e-12);
    assert!(m5.unit.is_empty());
}

#[test]
fn paired_sampling_discards_warmup_and_resists_outliers_with_median() {
    let mut guard = sample_guard(PerfDirection::LowerIsBetter, PerfGuardMode::Blocking);
    guard.max_regression_abs = 0.0;
    guard.max_regression_rel = 0.05;
    guard.samples = 3;
    guard.warmup_samples = 1;
    guard.paired = Some(true);

    // Warmup pair (500.0, 900.0) discarded; measured base=[100, 102, 98] (median 100),
    // measured cand=[101, 250 (outlier!), 103] (median 103 <= 105 -> Pass!)
    let (eval, base_agg, cand_agg) = evaluate_perf_guard_samples(
        &guard,
        &[500.0, 100.0, 102.0, 98.0],
        &[900.0, 101.0, 250.0, 103.0],
        "ms",
    )
    .unwrap();
    assert_eq!(base_agg.warmup_discarded, 1);
    assert_eq!(base_agg.measured_samples, vec![100.0, 102.0, 98.0]);
    assert!((base_agg.median - 100.0).abs() < 1e-12);
    assert!((base_agg.mean - 100.0).abs() < 1e-12);
    assert_eq!(cand_agg.measured_samples, vec![101.0, 250.0, 103.0]);
    assert!((cand_agg.median - 103.0).abs() < 1e-12);
    assert!(cand_agg.mean > 150.0);
    assert_eq!(eval.verdict, PerfGuardVerdict::Pass);
    assert!(eval.paired);

    // Mismatched paired sample lengths rejected
    assert!(aggregate_paired_samples(&[10.0, 11.0], &[10.0], 0).is_err());
    // Insufficient samples after warmup rejected
    assert!(aggregate_samples(&[10.0, 11.0], 2).is_err());
}

#[test]
fn warn_ratio_band_and_trigger_globs_drive_optimize_recommendation() {
    let mut guard = sample_guard(PerfDirection::LowerIsBetter, PerfGuardMode::Blocking);
    guard.max_regression_abs = 10.0;
    guard.max_regression_rel = 0.0;
    guard.warn_ratio = Some(0.5);
    guard.trigger_globs = vec!["ShelfCore/**".into()];

    let opt_cfg = PerfOptimizeConfig {
        enabled: true,
        guards: vec!["search-bench".into()],
        min_gain_rel: 0.10,
        max_diff_lines: 250,
    };

    // Unchanged: warn_triggered=false, but matching trigger_globs still signals hot-path optimize
    let unchanged = evaluate_perf_guard_regression(&guard, 100.0, 100.0, "ms").unwrap();
    assert!(!unchanged.warn_triggered);
    assert!(!unchanged.optimize_recommended);
    assert!(is_guard_optimize_recommended(
        &guard,
        &unchanged,
        Some(&opt_cfg),
        &["ShelfCore/Search.swift".into()]
    ));
    assert!(!is_guard_optimize_recommended(
        &guard,
        &unchanged,
        Some(&opt_cfg),
        &["Docs/README.md".into()]
    ));

    // At warn_ratio boundary (5.0 == 0.5 * 10.0): not strictly past warn band
    let at_boundary = evaluate_perf_guard_regression(&guard, 100.0, 105.0, "ms").unwrap();
    assert_eq!(at_boundary.verdict, PerfGuardVerdict::Pass);
    assert!(!at_boundary.warn_triggered);

    // Strictly past warn_ratio * tol (6.0 > 5.0) while <= tol (10.0): Pass + warn_triggered!
    let warned = evaluate_perf_guard_regression(&guard, 100.0, 106.0, "ms").unwrap();
    assert_eq!(warned.verdict, PerfGuardVerdict::Pass);
    assert!(warned.warn_triggered);
    assert!(warned.optimize_recommended);
    assert!(is_guard_optimize_recommended(
        &guard,
        &warned,
        Some(&opt_cfg),
        &[]
    ));

    // Guard excluded from [perf_optimize].guards allowlist is not recommended
    let other_opt = PerfOptimizeConfig {
        enabled: true,
        guards: vec!["other-guard".into()],
        min_gain_rel: 0.10,
        max_diff_lines: 250,
    };
    assert!(!is_guard_optimize_recommended(
        &guard,
        &warned,
        Some(&other_opt),
        &["ShelfCore/Search.swift".into()]
    ));

    // Blocking regression routes to Rework, NOT post-review Optimize
    let blocking = evaluate_perf_guard_regression(&guard, 100.0, 115.0, "ms").unwrap();
    assert_eq!(blocking.verdict, PerfGuardVerdict::BlockingRegression);
    assert!(!blocking.warn_triggered);
    assert!(!is_guard_optimize_recommended(
        &guard,
        &blocking,
        Some(&opt_cfg),
        &["ShelfCore/Search.swift".into()]
    ));
}

#[test]
fn trigger_globs_and_immutable_harness_globs_enforce_paths_deterministically() {
    let mut guard = sample_guard(PerfDirection::LowerIsBetter, PerfGuardMode::Blocking);
    // Empty trigger_globs matches any change (including empty changed_paths)
    assert!(perf_guard_matches_changed_paths(&guard, &[]));

    guard.trigger_globs = vec!["ShelfCore/**".into(), "src/query/*.rs".into()];
    assert!(!perf_guard_matches_changed_paths(
        &guard,
        &["README.md".into()]
    ));
    assert!(perf_guard_matches_changed_paths(
        &guard,
        &["./ShelfCore/DB/Search.swift".into()]
    ));
    assert!(perf_guard_matches_changed_paths(
        &guard,
        &["src/query/index.rs".into()]
    ));

    // Base-anchored immutable_globs & harness_globs tampering detection
    guard.immutable_globs = vec!["benches/budget/**".into()];
    guard.harness_globs = vec!["fixtures/perf_dataset.json".into()];

    assert!(
        check_perf_guard_immutable_paths(&[guard.clone()], &["ShelfCore/Search.swift".into()])
            .is_ok()
    );

    let imm_err = check_perf_guard_immutable_paths(
        &[guard.clone()],
        &["./benches/budget/search_test.swift".into()],
    )
    .unwrap_err();
    assert_eq!(imm_err.len(), 1);
    assert_eq!(imm_err[0].source, "immutable_globs");
    assert_eq!(imm_err[0].guard_name, "search-bench");

    let har_err = check_perf_guard_immutable_paths(
        &[guard],
        &["fixtures/perf_dataset.json".into()],
    )
    .unwrap_err();
    assert_eq!(har_err.len(), 1);
    assert_eq!(har_err[0].source, "harness_globs");
}

#[test]
fn config_sha_harness_digest_and_perf_fingerprints_are_stable_and_sensitive() {
    let mut g1 = sample_guard(PerfDirection::LowerIsBetter, PerfGuardMode::Blocking);
    g1.name = "alpha".into();
    g1.max_regression_abs = -0.0;
    let mut g2 = sample_guard(PerfDirection::HigherIsBetter, PerfGuardMode::Advisory);
    g2.name = "beta".into();

    let mut g1_pos_zero = g1.clone();
    g1_pos_zero.max_regression_abs = 0.0;

    let opt = PerfOptimizeConfig {
        enabled: true,
        guards: vec!["alpha".into()],
        min_gain_rel: 0.10,
        max_diff_lines: 200,
    };

    // Order-invariant across guards array and sign-invariant for -0.0 vs 0.0
    let sha_a = compute_perf_config_sha(&[g1.clone(), g2.clone()], Some(&opt));
    let sha_b = compute_perf_config_sha(&[g2.clone(), g1_pos_zero], Some(&opt));
    assert_eq!(sha_a, sha_b);

    // Sensitive to tolerance or optimize config change
    let mut g1_changed = g1.clone();
    g1_changed.max_regression_rel = 0.06;
    assert_ne!(
        sha_a,
        compute_perf_config_sha(&[g1_changed, g2.clone()], Some(&opt))
    );
    assert_ne!(sha_a, compute_perf_config_sha(&[g1, g2], None));

    // Harness file digest invariant to path prefix `./` and sensitive to content
    let mut files_a = BTreeMap::new();
    files_a.insert("./benches/a.sh".into(), b"echo 1".to_vec());
    files_a.insert("benches/b.json".into(), b"{}".to_vec());
    let mut files_b = BTreeMap::new();
    files_b.insert("benches/b.json".into(), b"{}".to_vec());
    files_b.insert("benches/a.sh".into(), b"echo 1".to_vec());
    let har_a = compute_harness_tree_sha(&files_a);
    let har_b = compute_harness_tree_sha(&files_b);
    assert_eq!(har_a, har_b);

    let mut files_c = files_b.clone();
    files_c.insert("benches/a.sh".into(), b"echo 2".to_vec());
    let har_c = compute_harness_tree_sha(&files_c);
    assert_ne!(har_a, har_c);

    // Perf fingerprint & optional toolchain fingerprint
    let fp = compute_perf_fingerprint("base_sha_1", &sha_a, &har_a);
    assert_eq!(
        fp,
        compute_perf_environment_fingerprint("base_sha_1", &sha_a, &har_a, None)
    );
    assert_eq!(
        fp,
        compute_perf_environment_fingerprint("base_sha_1", &sha_a, &har_a, Some("  "))
    );
    let fp_tc1 =
        compute_perf_environment_fingerprint("base_sha_1", &sha_a, &har_a, Some("xcode-27.2"));
    let fp_tc2 =
        compute_perf_environment_fingerprint("base_sha_1", &sha_a, &har_a, Some("xcode-27.3"));
    assert_ne!(fp, fp_tc1);
    assert_ne!(fp_tc1, fp_tc2);
}
