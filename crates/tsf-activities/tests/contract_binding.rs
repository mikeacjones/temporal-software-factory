use temporalio_sdk::WorkerOptions;
use tsf_activities::{MaintenanceActivitiesImpl, OrchestratorActivitiesImpl, RunnerActivitiesImpl};

#[test]
fn runner_activities_impl_registers_against_workflow_contract() {
    let runner_opts = WorkerOptions::new("runner-linux")
        .register_activities(RunnerActivitiesImpl::default())
        .build();
    let orch_opts = WorkerOptions::new("orchestrator")
        .register_activities(OrchestratorActivitiesImpl::default())
        .register_activities(MaintenanceActivitiesImpl::default())
        .build();
    let _ = (runner_opts, orch_opts);
}

#[test]
fn orchestrator_activities_impl_registers_against_workflow_contract() {
    let opts = WorkerOptions::new("orchestrator")
        .register_activities(OrchestratorActivitiesImpl::default())
        .build();
    let _ = opts;
}

#[tokio::test]
async fn orchestrator_activities_registers_reconcile_feature_frontier_and_verify_human_blocker() {
    use temporalio_sdk::testing::ActivityEnvironment;
    use tsf_policy::config::{AutonomyMode, RunnerPool};
    use tsf_policy::feature::{
        HumanOnlyBlocker, HumanOnlyBlockerKind, PlanAuthorization, VerificationRequirement,
    };
    use tsf_policy::id::RunId;
    use tsf_workflows::activities::{ReconcileFeatureFrontierInput, VerifyHumanBlockerInput};

    // Compile-time + runtime registration proof that production `OrchestratorActivitiesImpl`
    // binds BOTH Phase 3 Feature Request activities and fails closed when unconfigured (Finding #11).
    let env = ActivityEnvironment::builder()
        .register_activities(OrchestratorActivitiesImpl::default())
        .build();

    let rec_err = env
        .run(
            OrchestratorActivitiesImpl::reconcile_feature_frontier,
            ReconcileFeatureFrontierInput {
                run_id: RunId::from_parts(1000, 1),
                workitem_id: "workitem/o/r/issue/1".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 1,
                merged_child_issue_number: None,
                merged_pr_number: None,
                merged_commit_sha: None,
                plan_authorization: PlanAuthorization::AwaitingOperator,
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 2,
                max_parallel_tickets: None,
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                already_dispatched_issue_numbers: vec![],
                parked_branch_issue_numbers: vec![],
                verified_merged_issue_numbers: vec![],
            },
        )
        .await;
    assert!(rec_err.is_err(), "unconfigured worker must fail closed");

    let req = VerificationRequirement::CredentialPresent {
        account: "test-acct".into(),
    };
    let ver_err = env
        .run(
            OrchestratorActivitiesImpl::verify_human_blocker,
            VerifyHumanBlockerInput {
                workitem_id: "workitem/o/r/issue/1".into(),
                project_id: "proj".into(),
                blocker: HumanOnlyBlocker {
                    blocker_id: "blk-1".into(),
                    feature_id: "feat-1".into(),
                    workitem_id: "workitem/o/r/issue/1".into(),
                    kind: HumanOnlyBlockerKind::MissingCredential,
                    summary: "missing".into(),
                    required_action: "set".into(),
                    verification: req.clone(),
                    planning_revision: 1,
                    created_at_ms: 1000,
                },
                requirement: req,
                resolution_note: String::new(),
                resolved_by_principal: None,
                operator_confirmation_passed: false,
            },
        )
        .await;
    assert!(ver_err.is_err(), "unconfigured worker must fail closed");
}
