use tsf_policy::config::{AutonomyMode, RepoConfig, SelfHealingConfig};
use tsf_policy::contract::{evaluate_base_anchored_repo_config, parse_verification_contract};
use tsf_policy::fault::FaultCode;
use tsf_policy::self_healing::{
    BaseBreakTrigger, FailureClusterDecision, RecentProjectFailure, SELF_HEAL_CLUSTER_MARKER_PREFIX,
    SelfHealAction, SelfHealRepairIssueInput, evaluate_failure_cluster,
    render_self_heal_repair_issue,
};

fn failure(
    workitem_id: &str,
    fault_code: FaultCode,
    sig: Option<&str>,
    step: Option<&str>,
    finished_at_ms: i64,
) -> RecentProjectFailure {
    RecentProjectFailure {
        workitem_id: workitem_id.into(),
        run_ulid: format!("run-{workitem_id}-{finished_at_ms}"),
        fault_code,
        failure_sig_hash: sig.map(str::to_string),
        failing_step: step.map(str::to_string),
        summary: format!("{fault_code} on {workitem_id}"),
        finished_at_ms,
    }
}

#[test]
fn self_healing_config_defaults_disabled_parses_opt_in_and_anchors_to_base() {
    let base_toml = r#"
version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 30

[git]
base_branch = "main"
branch_prefix = ""

[[checks]]
name = "test"
tier = "hermetic"
cmd = "cargo test"

[self_healing]
enabled = true
cluster_threshold = 2
window_minutes = 20
auto_open_repair_ticket = true
quarantine_ttl_minutes = 90
"#;
    let base_cfg = RepoConfig::from_toml_str(base_toml).expect("valid self_healing RepoConfig");
    assert!(base_cfg.self_healing.enabled);
    assert_eq!(base_cfg.self_healing.effective_cluster_threshold(), 2);
    assert_eq!(base_cfg.self_healing.effective_window_ms(), 20 * 60_000);
    assert_eq!(base_cfg.self_healing.effective_quarantine_ttl_ms(), 90 * 60_000);

    // PR attempting to disable `[self_healing]` fails closed under autonomous_squash!
    let head_cfg = RepoConfig::from_toml_str(&base_toml.replace("enabled = true", "enabled = false"))
        .expect("valid toml");
    let floor = evaluate_base_anchored_repo_config(
        Some(&base_cfg),
        &head_cfg,
        AutonomyMode::AutonomousSquash,
    );
    assert_eq!(floor.rejected_fault, Some(FaultCode::ForbiddenPath));
    assert!(floor.relaxations.iter().any(|r| r.contains("[self_healing]")));
}

#[test]
fn cross_ticket_cluster_ignores_single_workitem_retries_and_trips_on_distinct_workitems() {
    let cfg = SelfHealingConfig {
        enabled: true,
        cluster_threshold: 2,
        window_minutes: 30,
        auto_open_repair_ticket: true,
        quarantine_ttl_minutes: 120,
    };
    let now = 1_765_800_000_000i64;

    // Same workitem failing twice does NOT trip cross-ticket quarantine.
    let same_wi = vec![
        failure("wi/proj/issue/1", FaultCode::CheckFailed, Some("sig_deadbeef"), Some("test"), now - 10_000),
        failure("wi/proj/issue/1", FaultCode::CheckFailed, Some("sig_deadbeef"), Some("test"), now - 5_000),
    ];
    assert_eq!(
        evaluate_failure_cluster(&same_wi, None, &cfg, true, now),
        FailureClusterDecision::Healthy
    );

    // Two distinct workitems hitting DIFFERENT failure_sig_hash do NOT trip quarantine.
    let disjoint = vec![
        failure("wi/proj/issue/1", FaultCode::CheckFailed, Some("sig_1111"), Some("test"), now - 10_000),
        failure("wi/proj/issue/2", FaultCode::CheckFailed, Some("sig_2222"), Some("test"), now - 5_000),
    ];
    assert_eq!(
        evaluate_failure_cluster(&disjoint, None, &cfg, true, now),
        FailureClusterDecision::Healthy
    );

    // Two distinct workitems hitting the SAME CiRefused cluster -> OpenCiRepairTicket with workflow edit!
    let ext_ci_cluster = vec![
        failure("wi/proj/issue/10", FaultCode::CiRefused, Some("sig_ci_red"), Some("ci"), now - 60_000),
        failure("wi/proj/issue/11", FaultCode::CiRefused, Some("sig_ci_red"), Some("ci"), now - 10_000),
    ];
    match evaluate_failure_cluster(&ext_ci_cluster, None, &cfg, true, now) {
        FailureClusterDecision::Quarantine {
            cluster_key,
            fault_code,
            affected_workitems,
            action,
        } => {
            assert_eq!(fault_code, FaultCode::CiRefused);
            assert!(cluster_key.starts_with("CIRefused:"));
            assert_eq!(affected_workitems, vec!["wi/proj/issue/10", "wi/proj/issue/11"]);
            assert!(matches!(
                action,
                SelfHealAction::OpenCiRepairTicket {
                    allow_workflow_edit: true,
                    ..
                }
            ));
        }
        other => panic!("expected Quarantine, got {other:?}"),
    }

    // Two distinct workitems hitting StartFailed -> RunHostEnvSelfHeal!
    let runner_cluster = vec![
        failure("wi/proj/issue/20", FaultCode::StartFailed, None, None, now - 60_000),
        failure("wi/proj/issue/21", FaultCode::StartFailed, None, None, now - 5_000),
    ];
    assert!(matches!(
        evaluate_failure_cluster(&runner_cluster, None, &cfg, true, now),
        FailureClusterDecision::Quarantine {
            fault_code: FaultCode::StartFailed,
            action: SelfHealAction::RunHostEnvSelfHeal { .. },
            ..
        }
    ));

    // Two distinct workitems hitting AuthFailed -> PauseAndAlertOps!
    let auth_cluster = vec![
        failure("wi/proj/issue/30", FaultCode::AuthFailed, None, None, now - 60_000),
        failure("wi/proj/issue/31", FaultCode::AuthFailed, None, None, now - 5_000),
    ];
    assert!(matches!(
        evaluate_failure_cluster(&auth_cluster, None, &cfg, true, now),
        FailureClusterDecision::Quarantine {
            fault_code: FaultCode::AuthFailed,
            action: SelfHealAction::PauseAndAlertOps { .. },
            ..
        }
    ));
}

#[test]
fn base_branch_break_immediately_quarantines_and_renders_valid_contract_repair_issue() {
    let cfg = SelfHealingConfig {
        enabled: true,
        ..Default::default()
    };
    let bb = BaseBreakTrigger {
        workitem_id: "sched/blood/post-merge".into(),
        base_sha: "abcdef1234567890abcdef1234567890abcdef12".into(),
        failing_step: Some("test-vm".into()),
        failure_sig_hash: Some("deadbeef12345678".into()),
        summary: "blood test failed on main".into(),
    };
    let decision = evaluate_failure_cluster(&[], Some(&bb), &cfg, true, 1_765_800_000_000);
    assert!(matches!(
        decision,
        FailureClusterDecision::Quarantine {
            fault_code: FaultCode::BaseBranchBroken,
            action: SelfHealAction::OpenCiRepairTicket { .. },
            ..
        }
    ));

    // CiRefused repair issue authorizes `.github/workflows/ci.yml` in VerificationContract.
    let (title, body) = render_self_heal_repair_issue(&SelfHealRepairIssueInput {
        repo_slug: "mikeacjones/temporal-sdk-blood",
        cluster_key: "CIRefused:sig_ci_red",
        fault_code: FaultCode::CiRefused,
        failing_step: Some("ci"),
        failure_summary: "GitHub Actions failed on core-ffi tag",
        affected_workitems: &["workitem/blood/issue/42".into()],
        base_branch: "main",
        base_sha: "abcdef1234567890abcdef1234567890abcdef12",
        allow_workflow_edit: true,
        ci_workflow_path: ".github/workflows/ci.yml",
    });
    assert!(title.contains("self-heal"));
    assert!(body.contains(SELF_HEAL_CLUSTER_MARKER_PREFIX));
    let parsed = parse_verification_contract(&body)
        .expect("valid contract marker")
        .expect("contract present");
    assert_eq!(
        parsed.contract.must_touch_globs,
        vec![".github/workflows/ci.yml".to_string()]
    );
}
