use temporalio_sdk::WorkerOptions;
use tsf_activities::{OrchestratorActivitiesImpl, RunnerActivitiesImpl};

#[test]
fn runner_activities_impl_registers_against_workflow_contract() {
    let opts = WorkerOptions::new("runner-linux")
        .register_activities(RunnerActivitiesImpl::default())
        .build();
    let _ = opts;
}

#[test]
fn orchestrator_activities_impl_registers_against_workflow_contract() {
    let opts = WorkerOptions::new("orchestrator")
        .register_activities(OrchestratorActivitiesImpl::default())
        .build();
    let _ = opts;
}
