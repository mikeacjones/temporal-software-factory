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
