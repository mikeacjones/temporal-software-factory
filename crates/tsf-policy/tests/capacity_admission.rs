use tsf_policy::capacity::{
    CapacityAdmissionState, CapacityBudget, CliSlotKind, LeasePriority, LeaseRequest, pool_ram_gib,
};
use tsf_policy::config::RunnerPool;
use tsf_policy::id::RunId;

fn run_id(seq: u128) -> RunId {
    RunId::from_parts(1_765_300_000_000 + seq as u64, seq)
}

fn req(
    id: u128,
    pool: RunnerPool,
    cli_slot: Option<CliSlotKind>,
    project_id: &str,
    workitem: Option<&str>,
    priority: LeasePriority,
) -> LeaseRequest {
    LeaseRequest {
        run_id: run_id(id),
        pool,
        cli_slot,
        workitem_id: workitem.map(str::to_string),
        project_id: project_id.to_string(),
        max_project_workitems: 2,
        priority,
        maintenance_barrier: false,
    }
}

#[test]
fn pool_ram_and_default_128_gib_budget_match_spec() {
    let budget = CapacityBudget::default();
    assert_eq!(budget.total_ram_gib, 128);
    assert_eq!(budget.host_reserve_gib, 32);
    assert_eq!(budget.linux_pool_gib, 48);
    assert_eq!(budget.macos_slot_gib, 24);
    assert_eq!(budget.macos_slots, 1);
    assert_eq!(budget.max_concurrent_agy, 2);
    assert_eq!(budget.max_concurrent_claude, 2);

    assert_eq!(pool_ram_gib(RunnerPool::LinuxStandard), 8);
    assert_eq!(pool_ram_gib(RunnerPool::LinuxHeavy), 16);
    assert_eq!(pool_ram_gib(RunnerPool::MacosXcode), 24);
}

#[test]
fn enforces_linux_48_gib_pool_and_macos_slot_isolation() {
    let mut state = CapacityAdmissionState::new(CapacityBudget::default());

    // 3 x linux-heavy (16 GiB each) = 48 GiB Linux pool saturated
    for i in 1..=3 {
        state.enqueue(req(
            i,
            RunnerPool::LinuxHeavy,
            None,
            &format!("proj-{i}"),
            Some(&format!("wi-{i}")),
            LeasePriority::P1,
        ));
    }
    // 4th Linux request must wait
    state.enqueue(req(
        4,
        RunnerPool::LinuxStandard,
        None,
        "proj-4",
        Some("wi-4"),
        LeasePriority::P1,
    ));
    // Independent macOS request must still admit (1 slot, 24 GiB; 32 + 48 + 24 = 104 <= 128)
    state.enqueue(req(
        5,
        RunnerPool::MacosXcode,
        None,
        "proj-5",
        Some("wi-5"),
        LeasePriority::P2,
    ));
    // 2nd macOS request at P1 takes priority over P2 macOS when admitted in the same pass
    state.enqueue(req(
        6,
        RunnerPool::MacosXcode,
        None,
        "proj-6",
        Some("wi-6"),
        LeasePriority::P1,
    ));

    let granted = state.admit_ready(false);
    let granted_ids: Vec<RunId> = granted.iter().map(|g| g.run_id).collect();
    assert_eq!(
        granted_ids,
        vec![run_id(1), run_id(2), run_id(3), run_id(6)]
    );
    assert_eq!(state.used_linux_gib(), 48);
    assert_eq!(state.used_macos_gib(), 24);
    assert_eq!(state.queued_len(), 2);

    // Releasing one linux-heavy frees 16 GiB -> admits queued linux-standard (run 4)
    assert!(state.release(run_id(1)));
    let next = state.admit_ready(false);
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].run_id, run_id(4));
    assert_eq!(state.used_linux_gib(), 40);

    // Releasing macOS slot admits queued P2 macOS run 5
    assert!(state.release(run_id(6)));
    let next_mac = state.admit_ready(false);
    assert_eq!(next_mac.len(), 1);
    assert_eq!(next_mac[0].run_id, run_id(5));
}

#[test]
fn enforces_per_cli_concurrency_caps_while_allowing_zero_slot_check_runs() {
    let mut state = CapacityAdmissionState::new(CapacityBudget::default());

    // 2 active agy runs saturate max_concurrent_agy = 2
    state.enqueue(req(1, RunnerPool::LinuxStandard, Some(CliSlotKind::Agy), "p1", Some("w1"), LeasePriority::P3));
    state.enqueue(req(2, RunnerPool::LinuxStandard, Some(CliSlotKind::Agy), "p2", Some("w2"), LeasePriority::P3));
    assert_eq!(state.admit_ready(false).len(), 2);

    // 3rd agy must wait even at P2; claude and 0-slot Check must still admit
    state.enqueue(req(3, RunnerPool::LinuxStandard, Some(CliSlotKind::Agy), "p3", Some("w3"), LeasePriority::P2));
    state.enqueue(req(4, RunnerPool::LinuxStandard, Some(CliSlotKind::Claude), "p4", Some("w4"), LeasePriority::P3));
    state.enqueue(req(5, RunnerPool::LinuxStandard, None, "p5", Some("w5"), LeasePriority::P1));

    let granted = state.admit_ready(false);
    let ids: Vec<RunId> = granted.iter().map(|g| g.run_id).collect();
    assert_eq!(ids, vec![run_id(5), run_id(4)]);
    assert_eq!(state.used_agy_slots(), 2);
    assert_eq!(state.used_claude_slots(), 1);

    // Releasing one agy slot admits run 3
    assert!(state.release(run_id(1)));
    let next = state.admit_ready(false);
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].run_id, run_id(3));
}

#[test]
fn enforces_per_project_max_concurrent_workitems_cap() {
    let mut state = CapacityAdmissionState::new(CapacityBudget::default());

    state.enqueue(req(1, RunnerPool::LinuxStandard, None, "alpha", Some("issue/1"), LeasePriority::P3));
    state.enqueue(req(2, RunnerPool::LinuxStandard, None, "alpha", Some("issue/2"), LeasePriority::P3));
    // 3rd distinct workitem in project "alpha" must wait
    state.enqueue(req(3, RunnerPool::LinuxStandard, None, "alpha", Some("issue/3"), LeasePriority::P1));
    // Different project "beta" must still admit
    state.enqueue(req(4, RunnerPool::LinuxStandard, None, "beta", Some("issue/1"), LeasePriority::P3));

    let granted = state.admit_ready(false);
    let ids: Vec<RunId> = granted.iter().map(|g| g.run_id).collect();
    // P1 for alpha/issue/3 is admitted ahead of P3 alpha/issue/2!
    assert_eq!(ids, vec![run_id(3), run_id(1), run_id(4)]);
    assert_eq!(state.queued_len(), 1);

    assert!(state.release(run_id(1)));
    let next = state.admit_ready(false);
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].run_id, run_id(2));
}

#[test]
fn schedules_strict_p1_gt_p2_gt_p3_gt_p4_without_starving_heavy_high_priority() {
    let mut state = CapacityAdmissionState::new(CapacityBudget::default());

    // Fill 40 GiB of the 48 GiB Linux pool (5 x 8 GiB), leaving 8 GiB free
    for i in 1..=5 {
        state.enqueue(req(
            i,
            RunnerPool::LinuxStandard,
            None,
            &format!("fill-{i}"),
            Some(&format!("w-{i}")),
            LeasePriority::P3,
        ));
    }
    assert_eq!(state.admit_ready(false).len(), 5);
    assert_eq!(state.used_linux_gib(), 40);

    // Enqueue P4 (8 GiB), P3 (8 GiB), P2 (8 GiB), and P1 heavy (16 GiB).
    // Even though 8 GiB is free, P1 heavy (16 GiB) MUST NOT be starved by lower-priority 8 GiB requests!
    state.enqueue(req(10, RunnerPool::LinuxStandard, None, "p4", Some("w10"), LeasePriority::P4));
    state.enqueue(req(11, RunnerPool::LinuxStandard, None, "p3", Some("w11"), LeasePriority::P3));
    state.enqueue(req(12, RunnerPool::LinuxStandard, None, "p2", Some("w12"), LeasePriority::P2));
    state.enqueue(req(13, RunnerPool::LinuxHeavy, None, "p1", Some("w13"), LeasePriority::P1));

    assert!(
        state.admit_ready(false).is_empty(),
        "lower-priority 8 GiB requests must not jump ahead of blocked P1 16 GiB request"
    );

    // Free 1 more 8 GiB slot -> 16 GiB free -> P1 heavy admits first!
    assert!(state.release(run_id(1)));
    let g1 = state.admit_ready(false);
    assert_eq!(g1.len(), 1);
    assert_eq!(g1[0].run_id, run_id(13));

    // Free 3 more 8 GiB slots -> remaining admit strictly in P2 -> P3 -> P4 order
    assert!(state.release(run_id(2)));
    assert!(state.release(run_id(3)));
    assert!(state.release(run_id(4)));
    let g2 = state.admit_ready(false);
    let ids: Vec<RunId> = g2.iter().map(|g| g.run_id).collect();
    assert_eq!(ids, vec![run_id(12), run_id(11), run_id(10)]);
}

#[test]
fn draining_pauses_new_admissions_and_cancel_removes_queued_waiter() {
    let mut state = CapacityAdmissionState::new(CapacityBudget::default());

    state.enqueue(req(1, RunnerPool::LinuxStandard, None, "p1", Some("w1"), LeasePriority::P1));
    state.enqueue(req(2, RunnerPool::LinuxStandard, None, "p2", Some("w2"), LeasePriority::P2));

    // While draining, zero leases are admitted
    assert!(state.admit_ready(true).is_empty());
    assert_eq!(state.queued_len(), 2);

    // Cancel queued run 1
    assert!(state.cancel_waiter(run_id(1)));
    assert_eq!(state.queued_len(), 1);

    // Clearing drain admits only run 2
    let granted = state.admit_ready(false);
    assert_eq!(granted.len(), 1);
    assert_eq!(granted[0].run_id, run_id(2));
}

#[test]
fn p4_maintenance_barrier_waits_for_zero_active_linux_leases() {
    let mut state = CapacityAdmissionState::new(CapacityBudget::default());

    state.enqueue(req(1, RunnerPool::LinuxStandard, None, "p1", Some("w1"), LeasePriority::P3));
    assert_eq!(state.admit_ready(false).len(), 1);

    let mut barrier = req(2, RunnerPool::LinuxStandard, None, "_factory", None, LeasePriority::P4);
    barrier.maintenance_barrier = true;
    state.enqueue(barrier);

    // Blocked while an active Linux lease exists
    assert!(state.admit_ready(false).is_empty());

    // Once active Linux leases drop to 0, barrier admits
    assert!(state.release(run_id(1)));
    let granted = state.admit_ready(false);
    assert_eq!(granted.len(), 1);
    assert_eq!(granted[0].run_id, run_id(2));
}
