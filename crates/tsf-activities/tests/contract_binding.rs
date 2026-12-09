use temporalio_sdk::WorkerOptions;
use tsf_activities::RunnerActivitiesImpl;

#[test]
fn runner_activities_impl_registers_against_workflow_contract() {
    let opts = WorkerOptions::new("runner-linux")
        .register_activities(RunnerActivitiesImpl::default())
        .build();
    let _ = opts;
}
