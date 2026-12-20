use serde_json::json;
use tsf_policy::climb::{
    CLIMB_LABEL_PREFIX, ClimbParetoInput, ClimbPromptInput, build_climb_prompt_packet,
    climb_branch_name, climb_branch_prefix, compute_median_score, effective_climb_immutable_globs,
    evaluate_climb_pareto_gate, extract_climb_name_from_pr, extract_metric_cmd_script_paths,
    parse_climb_label, parse_climb_pr_marker, parse_metric_sample_json, render_climb_pr_marker,
    validate_climb_immutable_coverage,
};
use tsf_policy::config::{
    AutonomyMode, ClimbConfig, ClimbDirection, ProjectEntry, ProjectRepoEntry, ProjectsConfig,
    RepoRole, ScheduledTicketPolicy,
};
use tsf_policy::evidence::{CiHealthStepSummary, EvidenceBlackboardInput};
use tsf_policy::id::RunId;
use tsf_policy::implement::PromptDiscoveryInput;
use tsf_policy::webhook::{RoutedWebhookDetail, WebhookRouteDecision, route_github_webhook};
use tsf_policy::workitem::WorkItemKind;

fn sample_climb(direction: ClimbDirection) -> ClimbConfig {
    ClimbConfig {
        name: "ga-sdk-parity".into(),
        metric_cmd: "scripts/parity-check.sh --json".into(),
        direction,
        min_delta: 1.0,
        samples: 3,
        target_score: Some(54.0),
        immutable_globs: vec!["scripts/parity-check*.sh".into(), ".tsf.toml".into()],
    }
}

fn sample_projects() -> ProjectsConfig {
    ProjectsConfig {
        version: 1,
        projects: vec![ProjectEntry {
            project_id: "temporal-sdk-zig".into(),
            enabled: true,
            autonomy_mode: AutonomyMode::HumanMerge,
            max_timeout_minutes: 35,
            max_concurrent_workitems: 2,
            explore_auto_ready: false,
            schedules_enabled: true,
            max_scheduled_runs_per_day: 4,
            scheduled_ticket_policy: ScheduledTicketPolicy::Intake,
            repos: vec![ProjectRepoEntry {
                owner: "mikeacjones".into(),
                name: "temporal-sdk-zig".into(),
                role: RepoRole::Primary,
                git_host: None,
                repository: None,
            }],
            public_sanitization: None,
            testflight: None,
            feature_planning: None,
            ci: Default::default(),
            ticket_tracker: None,
        }],
    }
}

#[test]
fn climb_labels_branches_and_pr_markers_roundtrip() {
    assert_eq!(CLIMB_LABEL_PREFIX, "tsf:climb:");
    assert_eq!(
        parse_climb_label("tsf:climb:ga-sdk-parity").as_deref(),
        Some("ga-sdk-parity")
    );
    assert_eq!(parse_climb_label("tsf:ready"), None);
    assert_eq!(parse_climb_label("tsf:climb:   "), None);

    let run_id = RunId::from_parts(1_770_000_000_000, 42);
    let prefix = climb_branch_prefix("tsf/", "ga-sdk-parity");
    assert_eq!(prefix, "tsf/climb-ga-sdk-parity-");

    let branch = climb_branch_name("tsf", "GA SDK Parity", run_id);
    assert!(branch.starts_with("tsf/climb-ga-sdk-parity-"));
    assert_eq!(branch.len(), "tsf/climb-ga-sdk-parity-".len() + 8);

    let marker = render_climb_pr_marker("ga-sdk-parity", "Inline fast-path buffer reuse", &["src/client.zig".into()]);
    let parsed = parse_climb_pr_marker(&format!("Summary\n\n{marker}\n")).expect("marker must parse");
    assert_eq!(parsed.climb_name, "ga-sdk-parity");
    assert_eq!(parsed.hypothesis, "Inline fast-path buffer reuse");
    assert_eq!(parsed.changed_paths, vec!["src/client.zig".to_string()]);

    assert_eq!(
        extract_climb_name_from_pr(Some(&branch), Some(&marker)).as_deref(),
        Some("ga-sdk-parity")
    );
    assert_eq!(
        extract_climb_name_from_pr(Some("tsf/climb-decode-ms-01jxyz12"), None).as_deref(),
        Some("decode-ms")
    );
    assert_eq!(
        extract_climb_name_from_pr(Some("tsf/issue-7-fix"), Some("normal pr")),
        None
    );
}

#[test]
fn immutable_globs_must_cover_tsf_toml_and_metric_cmd_scripts() {
    let valid = sample_climb(ClimbDirection::Maximize);
    assert!(validate_climb_immutable_coverage(&valid).is_ok());

    let missing_toml = ClimbConfig {
        immutable_globs: vec!["scripts/parity-check*.sh".into()],
        ..valid.clone()
    };
    let err_toml = validate_climb_immutable_coverage(&missing_toml)
        .expect_err("immutable_globs omitting .tsf.toml must fail");
    assert!(err_toml.contains("ForbiddenPath"));
    assert!(err_toml.contains(".tsf.toml"));

    let missing_script = ClimbConfig {
        metric_cmd: "python3 tools/bench_latency.py --json".into(),
        immutable_globs: vec![".tsf.toml".into(), "scripts/**".into()],
        ..valid.clone()
    };
    let err_script = validate_climb_immutable_coverage(&missing_script)
        .expect_err("immutable_globs omitting metric_cmd script must fail");
    assert!(err_script.contains("ForbiddenPath"));
    assert!(err_script.contains("tools/bench_latency.py"));

    let paths = extract_metric_cmd_script_paths("ENV_A=1 python3 ./tools/bench_latency.py --samples 1 | jq .");
    assert_eq!(paths, vec!["tools/bench_latency.py".to_string()]);

    let effective = effective_climb_immutable_globs(&missing_script, &["Cargo.lock".into()]);
    assert!(effective.contains(&".tsf.toml".to_string()));
    assert!(effective.contains(&"tools/bench_latency.py".to_string()));
    assert!(effective.contains(&"Cargo.lock".to_string()));
}

#[test]
fn metric_json_parser_median_and_directional_pareto_gate_work() {
    let parsed = parse_metric_sample_json("warming up...\n{\"score\": 43.5, \"unit\": \"features\"}\n")
        .expect("last-line metric JSON should parse");
    assert!((parsed.score - 43.5).abs() < 1e-9);
    assert_eq!(parsed.unit, "features");

    assert!(parse_metric_sample_json("{\"unit\": \"ms\"}").is_err());
    assert!(parse_metric_sample_json("{\"score\": \"bad\", \"unit\": \"ms\"}").is_err());

    assert!((compute_median_score(&[19.0, 11.0, 15.0]).unwrap() - 15.0).abs() < 1e-9);
    assert!((compute_median_score(&[10.0, 20.0, 30.0, 40.0]).unwrap() - 25.0).abs() < 1e-9);
    assert!(compute_median_score(&[]).is_err());
    assert!(compute_median_score(&[f64::NAN]).is_err());

    let max_ok = evaluate_climb_pareto_gate(&ClimbParetoInput {
        direction: ClimbDirection::Maximize,
        min_delta: 1.0,
        target_score: Some(54.0),
        base_score: 42.0,
        candidate_score: 43.0,
        checks_passed: true,
    });
    assert!(max_ok.accepted);
    assert!((max_ok.improvement - 1.0).abs() < 1e-9);
    assert!(!max_ok.target_reached);

    let max_noise = evaluate_climb_pareto_gate(&ClimbParetoInput {
        direction: ClimbDirection::Maximize,
        min_delta: 1.0,
        target_score: Some(54.0),
        base_score: 42.0,
        candidate_score: 42.8,
        checks_passed: true,
    });
    assert!(!max_noise.accepted);

    let min_ok = evaluate_climb_pareto_gate(&ClimbParetoInput {
        direction: ClimbDirection::Minimize,
        min_delta: 5.0,
        target_score: Some(80.0),
        base_score: 90.0,
        candidate_score: 80.0,
        checks_passed: true,
    });
    assert!(min_ok.accepted);
    assert!(min_ok.target_reached);
    assert!((min_ok.improvement - 10.0).abs() < 1e-9);

    let broken_checks = evaluate_climb_pareto_gate(&ClimbParetoInput {
        direction: ClimbDirection::Maximize,
        min_delta: 1.0,
        target_score: Some(54.0),
        base_score: 42.0,
        candidate_score: 50.0,
        checks_passed: false,
    });
    assert!(!broken_checks.accepted);
}

#[test]
fn climb_prompt_packet_injects_dead_end_discoveries_and_ci_health() {
    let prompt = build_climb_prompt_packet(&ClimbPromptInput {
        project_id: "temporal-sdk-zig".into(),
        owner: "mikeacjones".into(),
        repo: "temporal-sdk-zig".into(),
        climb: sample_climb(ClimbDirection::Maximize),
        base_sha: "abc1234567".into(),
        cached_base_score: Some((42.0, "features".into())),
        custom_prompt_md: Some("Prioritize SDK GA parity checklist items.".into()),
        issue_context_md: None,
        blackboard: EvidenceBlackboardInput {
            discoveries: vec![PromptDiscoveryInput {
                kind: "dead_end".into(),
                repo: "mikeacjones/temporal-sdk-zig".into(),
                paths: vec!["src/worker.zig".into()],
                symbol: Some("pollLoop".into()),
                summary: "Hypothesis 'unbuffered recv' scored 42.0 vs base 42.0 (delta 0.0 < 1.0)".into(),
            }],
            ci_health: vec![CiHealthStepSummary {
                repo: "mikeacjones/temporal-sdk-zig".into(),
                step_name: "zig-test".into(),
                pass_count: 14,
                flake_count: 0,
                fail_count: 0,
                refused_count: 0,
                latest_recorded_at_ms: 1_770_000_000_000,
            }],
        },
    });

    assert!(prompt.len() <= 32 * 1024);
    assert!(prompt.contains("ga-sdk-parity"));
    assert!(prompt.contains("42"));
    assert!(prompt.contains("unbuffered recv"));
    assert!(prompt.contains("zig-test"));
    assert!(prompt.contains("submit_proposal"));
}

#[test]
fn webhook_routes_climb_label_and_climb_pr_to_delivery_workitem() {
    let projects = sample_projects();

    let issue_payload = json!({
        "action": "labeled",
        "repository": {
            "owner": { "login": "mikeacjones" },
            "name": "temporal-sdk-zig"
        },
        "sender": { "login": "mikeacjones" },
        "label": { "name": "tsf:climb:ga-sdk-parity" },
        "issue": {
            "number": 77,
            "body": "Run parity climb",
            "labels": [{ "name": "tsf:climb:ga-sdk-parity" }]
        }
    });
    let issue_decision =
        route_github_webhook("issues", &issue_payload, &projects, "mikeacjones").unwrap();
    match issue_decision {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workitem_kind, WorkItemKind::Delivery);
            assert_eq!(d.workflow_id, "workitem/mikeacjones/temporal-sdk-zig/issue/77");
            match d.detail {
                RoutedWebhookDetail::Issue { climb_name, .. } => {
                    assert_eq!(climb_name.as_deref(), Some("ga-sdk-parity"));
                }
                other => panic!("expected Issue detail, got {other:?}"),
            }
        }
        other => panic!("expected Dispatch, got {other:?}"),
    }

    let pr_payload = json!({
        "action": "opened",
        "repository": {
            "owner": { "login": "mikeacjones" },
            "name": "temporal-sdk-zig"
        },
        "sender": { "login": "tsf-factory[bot]" },
        "pull_request": {
            "number": 301,
            "draft": true,
            "body": "Hill-climb candidate\n\n<!-- tsf-climb: {\"climb_name\":\"ga-sdk-parity\",\"hypothesis\":\"add heartbeat endpoint\"} -->",
            "head": { "ref": "tsf/climb-ga-sdk-parity-01jxyz01", "sha": "head301" },
            "base": { "ref": "main", "sha": "base000" },
            "labels": []
        }
    });
    let pr_decision =
        route_github_webhook("pull_request", &pr_payload, &projects, "mikeacjones").unwrap();
    match pr_decision {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workitem_kind, WorkItemKind::Delivery);
            assert_eq!(d.workflow_id, "workitem/mikeacjones/temporal-sdk-zig/pr/301");
        }
        other => panic!("expected Dispatch, got {other:?}"),
    }
}
