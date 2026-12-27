use tsf_policy::capacity::{
    CapacityAdmissionState, CapacityBudget, CliSlotKind, LeasePriority, LeaseRequest,
    is_post_merge_base_check_workitem, pool_ram_gib,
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
        fallback_cli_slot: None,
        workitem_id: workitem.map(str::to_string),
        project_id: project_id.to_string(),
        max_project_workitems: 2,
        priority,
        maintenance_barrier: false,
        trusted_macos_release: false,
        capacity_group: None,
        memory_mib: None,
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

#[test]
fn post_merge_base_check_serializes_per_project_and_exempts_from_delivery_workitem_cap() {
    assert!(is_post_merge_base_check_workitem(Some(
        "sched/temporal-sdk-zig/post-merge-base-check/ddf81da0dbbb"
    )));
    assert!(is_post_merge_base_check_workitem(Some(
        "sched/temporal-sdk-zig/post-merge-base-check-ddf81da0dbbb"
    )));
    assert!(is_post_merge_base_check_workitem(Some(
        "sched/demo/post-merge-base-check"
    )));
    assert!(!is_post_merge_base_check_workitem(Some(
        "workitem/mikeacjones/temporal-sdk-zig/pr/723"
    )));
    assert!(!is_post_merge_base_check_workitem(Some(
        "sched/demo/scout/nightly"
    )));
    assert!(!is_post_merge_base_check_workitem(None));

    let mut state = CapacityAdmissionState::new(CapacityBudget::default());

    // Two back-to-back P1 post-merge-base-check runs (16 GiB each) for the same project.
    state.enqueue(req(
        1,
        RunnerPool::LinuxHeavy,
        None,
        "temporal-sdk-zig",
        Some("sched/temporal-sdk-zig/post-merge-base-check/ddf81da0dbbb"),
        LeasePriority::P1,
    ));
    state.enqueue(req(
        2,
        RunnerPool::LinuxHeavy,
        None,
        "temporal-sdk-zig",
        Some("sched/temporal-sdk-zig/post-merge-base-check/58934e17d0cc"),
        LeasePriority::P1,
    ));

    // Two delivery Work items for the same project (max_project_workitems = 2, 8 GiB each),
    // plus a 3rd delivery Work item that should hit the delivery cap of 2.
    state.enqueue(req(
        3,
        RunnerPool::LinuxStandard,
        None,
        "temporal-sdk-zig",
        Some("workitem/mikeacjones/temporal-sdk-zig/pr/723"),
        LeasePriority::P1,
    ));
    state.enqueue(req(
        4,
        RunnerPool::LinuxStandard,
        Some(CliSlotKind::Agy),
        "temporal-sdk-zig",
        Some("workitem/mikeacjones/temporal-sdk-zig/issue/718"),
        LeasePriority::P3,
    ));
    state.enqueue(req(
        5,
        RunnerPool::LinuxStandard,
        Some(CliSlotKind::Agy),
        "temporal-sdk-zig",
        Some("workitem/mikeacjones/temporal-sdk-zig/issue/719"),
        LeasePriority::P3,
    ));

    // A post-merge-base-check for a DIFFERENT project can still run concurrently (8 GiB; total 40 <= 48 GiB).
    state.enqueue(req(
        6,
        RunnerPool::LinuxStandard,
        None,
        "other-project",
        Some("sched/other-project/post-merge-base-check/abcdef123456"),
        LeasePriority::P1,
    ));

    let granted = state.admit_ready(false);
    let granted_ids: Vec<RunId> = granted.iter().map(|g| g.run_id).collect();
    // Base-check #1 admits; base-check #2 MUST wait behind base-check #1 for the same project!
    // BOTH delivery Work items (#3 and #4) MUST admit (base-check #1 does not consume delivery slots,
    // and queued P1 base-check #2 does not starve P3 delivery Work item #4)!
    // Delivery Work item #5 stays queued (delivery cap = 2).
    // Other project's base-check #6 admits concurrently.
    assert_eq!(
        granted_ids,
        vec![run_id(1), run_id(3), run_id(6), run_id(4)]
    );
    assert_eq!(state.active_project_base_check_count("temporal-sdk-zig"), 1);
    assert_eq!(state.active_project_workitems("temporal-sdk-zig").len(), 2);
    assert_eq!(state.queued_run_ids(), vec![run_id(2), run_id(5)]);

    // Releasing base-check #1 admits queued base-check #2 even while 2 delivery Work items remain active.
    assert!(state.release(run_id(1)));
    let next = state.admit_ready(false);
    let next_ids: Vec<RunId> = next.iter().map(|g| g.run_id).collect();
    assert_eq!(next_ids, vec![run_id(2)]);
    assert_eq!(state.active_project_base_check_count("temporal-sdk-zig"), 1);
    assert_eq!(state.active_project_workitems("temporal-sdk-zig").len(), 2);
    assert_eq!(state.queued_run_ids(), vec![run_id(5)]);
}

#[test]
fn cli_fallback_override_and_swap_enforce_claude_cap_without_occupying_agy_slots() {
    let budget = CapacityBudget {
        max_concurrent_agy: 1,
        max_concurrent_claude: 1,
        ..CapacityBudget::default()
    };
    let mut state = CapacityAdmissionState::new(budget);

    // 1. Live swap_cli_slot on an active Agy lease shifts accounting to Claude and frees Agy.
    let mut r1 = req(
        1,
        RunnerPool::LinuxStandard,
        Some(CliSlotKind::Agy),
        "p1",
        Some("wi-1"),
        LeasePriority::P3,
    );
    r1.fallback_cli_slot = Some(CliSlotKind::Claude);
    state.enqueue(r1);
    let g1 = state.admit_ready_at(false, 1_000);
    assert_eq!(g1.len(), 1);
    assert_eq!(g1[0].cli_slot, Some(CliSlotKind::Agy));
    assert_eq!(state.used_agy_slots(), 1);
    assert_eq!(state.used_claude_slots(), 0);

    // Enqueue an Agy-only CrossFamilyBrake (fallback_cli_slot = None) -> blocked on max_concurrent_agy=1.
    state.enqueue(req(
        2,
        RunnerPool::LinuxStandard,
        Some(CliSlotKind::Agy),
        "p2",
        Some("wi-2"),
        LeasePriority::P2,
    ));
    assert!(state.admit_ready_at(false, 1_000).is_empty());

    // Run 1 falls back mid-flight from Agy to Claude -> swap_cli_slot frees Agy and claims Claude.
    let prev = state.swap_cli_slot(run_id(1), CliSlotKind::Claude);
    assert_eq!(prev, Some(Some(CliSlotKind::Agy)));
    state.set_cli_fallback(CliSlotKind::Agy, CliSlotKind::Claude, Some(10_000));
    assert_eq!(state.used_agy_slots(), 0);
    assert_eq!(state.used_claude_slots(), 1);

    // Now the queued Agy-only CrossFamilyBrake (run 2) admits immediately!
    let g2 = state.admit_ready_at(false, 1_500);
    assert_eq!(g2.len(), 1);
    assert_eq!(g2[0].run_id, run_id(2));
    assert_eq!(g2[0].cli_slot, Some(CliSlotKind::Agy));
    assert_eq!(state.used_agy_slots(), 1);
    assert_eq!(state.used_claude_slots(), 1);

    // 2. While Agy -> Claude fallback is active, a new Standard run (cli_slot=Agy, fallback=Claude)
    //    must resolve to Claude and wait behind max_concurrent_claude=1 (even after run 2 releases Agy!).
    assert!(state.release(run_id(2)));
    assert_eq!(state.used_agy_slots(), 0);
    assert_eq!(state.used_claude_slots(), 1);

    let mut r3 = req(
        3,
        RunnerPool::LinuxStandard,
        Some(CliSlotKind::Agy),
        "p3",
        Some("wi-3"),
        LeasePriority::P3,
    );
    r3.fallback_cli_slot = Some(CliSlotKind::Claude);
    state.enqueue(r3);
    assert!(
        state.admit_ready_at(false, 2_000).is_empty(),
        "fallback run must queue behind max_concurrent_claude=1 instead of consuming an agy slot"
    );

    // Releasing run 1 frees Claude -> run 3 admits onto Claude (used_claude=1, used_agy=0).
    assert!(state.release(run_id(1)));
    let g3 = state.admit_ready_at(false, 2_500);
    assert_eq!(g3.len(), 1);
    assert_eq!(g3[0].run_id, run_id(3));
    assert_eq!(g3[0].cli_slot, Some(CliSlotKind::Claude));
    assert_eq!(g3[0].requested_cli_slot, Some(CliSlotKind::Agy));
    assert_eq!(state.used_agy_slots(), 0);
    assert_eq!(state.used_claude_slots(), 1);

    // 3. After TTL expiry (now_ms >= 10_000), a new Standard run returns to Agy.
    let mut r4 = req(
        4,
        RunnerPool::LinuxStandard,
        Some(CliSlotKind::Agy),
        "p4",
        Some("wi-4"),
        LeasePriority::P3,
    );
    r4.fallback_cli_slot = Some(CliSlotKind::Claude);
    state.enqueue(r4);
    let g4 = state.admit_ready_at(false, 10_000);
    assert_eq!(g4.len(), 1);
    assert_eq!(g4[0].run_id, run_id(4));
    assert_eq!(g4[0].cli_slot, Some(CliSlotKind::Agy));
    assert_eq!(state.used_agy_slots(), 1);
    assert_eq!(state.used_claude_slots(), 1);
}

#[test]
fn unified_128_gib_resource_group_admission_decouples_linux_vm_from_macos_eula_cap() {
    use std::collections::BTreeMap;
    use tsf_policy::capacity::CapacityGroupBudget;

    // 128 GiB total, 32 GiB host reserve -> 96 GiB (98304 MiB) unified ceiling across ALL groups!
    let mut groups = BTreeMap::new();
    groups.insert(
        "studio-linux".to_string(),
        CapacityGroupBudget {
            memory_mib: 48 * 1024,
            max_concurrent_runs: 6,
            is_macos_guest: false,
        },
    );
    groups.insert(
        "studio-linux-vm".to_string(),
        CapacityGroupBudget {
            memory_mib: 12 * 1024,
            max_concurrent_runs: 1,
            is_macos_guest: false,
        },
    );
    groups.insert(
        "studio-macos".to_string(),
        CapacityGroupBudget {
            memory_mib: 48 * 1024,
            max_concurrent_runs: 2,
            is_macos_guest: true,
        },
    );

    let budget = CapacityBudget {
        macos_slots: 2,
        capacity_groups: groups,
        ..CapacityBudget::default()
    };
    let mut state = CapacityAdmissionState::new(budget);

    // 1. Admit 2 x macOS VMs (2 x 24 GiB = 48 GiB) saturating Apple's 2-VM macOS guest EULA cap.
    for i in 1..=2u128 {
        let mut r = req(i, RunnerPool::MacosXcode, None, &format!("mac-{i}"), Some(&format!("w-{i}")), LeasePriority::P1);
        r.capacity_group = Some("studio-macos".into());
        r.memory_mib = Some(24 * 1024);
        state.enqueue(r);
    }
    // 3rd macOS VM MUST be blocked by Apple's 2-VM EULA cap.
    let mut mac3 = req(3, RunnerPool::MacosXcode, None, "mac-3", Some("w-3"), LeasePriority::P1);
    mac3.capacity_group = Some("studio-macos".into());
    mac3.memory_mib = Some(24 * 1024);
    state.enqueue(mac3);

    // 2. Simultaneously admit 1 x studio-linux-vm (12288 MiB, max_concurrent_runs = 1) —
    //    MUST admit despite 2 active macOS VMs because Linux VM is decoupled from Apple's macOS SLA!
    let mut lvm1 = req(4, RunnerPool::LinuxHeavy, None, "shelfarr", Some("wi-vm1"), LeasePriority::P1);
    lvm1.capacity_group = Some("studio-linux-vm".into());
    lvm1.memory_mib = Some(12 * 1024);
    state.enqueue(lvm1);

    // 2nd studio-linux-vm MUST wait behind studio-linux-vm max_concurrent_runs = 1.
    let mut lvm2 = req(5, RunnerPool::LinuxHeavy, None, "shelfarr-2", Some("wi-vm2"), LeasePriority::P1);
    lvm2.capacity_group = Some("studio-linux-vm".into());
    lvm2.memory_mib = Some(12 * 1024);
    state.enqueue(lvm2);

    // 3. Admit studio-linux runs up to the unified 96 GiB ceiling:
    //    Currently 48 GiB (macos) + 12 GiB (linux-vm) = 60 GiB -> 36 GiB remaining!
    //    So 2 x 16 GiB (32 GiB -> total 92 GiB) admit, and a 3rd 8 GiB (total 100 GiB > 96 GiB) MUST block on TotalRam!
    for i in 6..=7u128 {
        let mut r = req(i, RunnerPool::LinuxHeavy, None, &format!("lin-{i}"), Some(&format!("wl-{i}")), LeasePriority::P1);
        r.capacity_group = Some("studio-linux".into());
        r.memory_mib = Some(16 * 1024);
        state.enqueue(r);
    }
    let mut over_unified = req(8, RunnerPool::LinuxStandard, None, "lin-8", Some("wl-8"), LeasePriority::P1);
    over_unified.capacity_group = Some("studio-linux".into());
    over_unified.memory_mib = Some(8 * 1024);
    state.enqueue(over_unified);

    let granted = state.admit_ready(false);
    let granted_ids: Vec<RunId> = granted.iter().map(|g| g.run_id).collect();
    assert_eq!(
        granted_ids,
        vec![run_id(1), run_id(2), run_id(4), run_id(6), run_id(7)]
    );
    assert_eq!(state.active_macos_guest_count(), 2);
    assert_eq!(state.active_group_count("studio-linux-vm"), 1);
    assert_eq!(state.used_total_ram_mib(), (48 + 12 + 32) * 1024);
    assert!(state.used_total_ram_mib() <= state.usable_ram_mib());

    // 4. Trusted macOS release (16 GiB) also shares the 96 GiB unified ceiling (92 + 16 = 108 > 96 -> blocked!).
    let mut rel = req(9, RunnerPool::MacosXcode, None, "rel-proj", Some("rel-1"), LeasePriority::P1);
    rel.trusted_macos_release = true;
    state.enqueue(rel);
    assert!(state.admit_ready(false).is_empty());

    // Releasing one 16 GiB studio-linux lease frees 16 GiB (92 - 16 = 76 GiB), allowing run 8 (8 GiB -> 84 GiB)
    // and then releasing the other 16 GiB allows trusted_macos_release (16 GiB)!
    assert!(state.release(run_id(6)));
    let next1 = state.admit_ready(false);
    assert!(next1.iter().any(|g| g.run_id == run_id(8)));

    assert!(state.release(run_id(7)));
    let next2 = state.admit_ready(false);
    assert!(next2.iter().any(|g| g.run_id == run_id(9) && g.trusted_macos_release));
}

#[test]
fn maintenance_barriers_are_strictly_exclusive_and_wait_for_custom_linux_capacity_groups() {
    use std::collections::BTreeMap;
    use tsf_policy::capacity::CapacityGroupBudget;

    let mut groups = BTreeMap::new();
    groups.insert(
        "studio-linux".to_string(),
        CapacityGroupBudget {
            memory_mib: 48 * 1024,
            max_concurrent_runs: 6,
            is_macos_guest: false,
        },
    );
    groups.insert(
        "studio-linux-vm".to_string(),
        CapacityGroupBudget {
            memory_mib: 12 * 1024,
            max_concurrent_runs: 2,
            is_macos_guest: false,
        },
    );
    groups.insert(
        "my-linux".to_string(),
        CapacityGroupBudget {
            memory_mib: 16 * 1024,
            max_concurrent_runs: 2,
            is_macos_guest: false,
        },
    );
    groups.insert(
        "studio-macos".to_string(),
        CapacityGroupBudget {
            memory_mib: 24 * 1024,
            max_concurrent_runs: 1,
            is_macos_guest: true,
        },
    );

    let budget = CapacityBudget {
        capacity_groups: groups,
        ..CapacityBudget::default()
    };
    let mut state = CapacityAdmissionState::new(budget);

    // 1. Active `studio-linux-vm` and custom `my-linux` leases MUST both block a maintenance barrier.
    let mut vm_req = req(
        1,
        RunnerPool::LinuxHeavy,
        None,
        "p-vm",
        Some("wi-vm"),
        LeasePriority::P1,
    );
    vm_req.capacity_group = Some("studio-linux-vm".into());
    vm_req.memory_mib = Some(8 * 1024);
    state.enqueue(vm_req);

    let mut custom_req = req(
        2,
        RunnerPool::LinuxStandard,
        None,
        "p-custom",
        Some("wi-custom"),
        LeasePriority::P1,
    );
    custom_req.capacity_group = Some("my-linux".into());
    custom_req.memory_mib = Some(8 * 1024);
    state.enqueue(custom_req);

    assert_eq!(state.admit_ready(false).len(), 2);
    assert_eq!(state.active_linux_count(), 2);

    // Enqueue TWO maintenance barriers. Neither can admit while custom Linux groups are active.
    let mut barrier_1 = req(10, RunnerPool::LinuxStandard, None, "_factory", None, LeasePriority::P4);
    barrier_1.maintenance_barrier = true;
    let mut barrier_2 = req(11, RunnerPool::LinuxStandard, None, "_factory", None, LeasePriority::P4);
    barrier_2.maintenance_barrier = true;
    state.enqueue(barrier_1);
    state.enqueue(barrier_2);
    assert!(
        state.admit_ready(false).is_empty(),
        "maintenance barrier must wait while studio-linux-vm and my-linux are active"
    );

    // Releasing only studio-linux-vm leaves custom my-linux active -> barrier STILL waits!
    assert!(state.release(run_id(1)));
    assert_eq!(state.active_linux_count(), 1);
    assert!(
        state.admit_ready(false).is_empty(),
        "maintenance barrier must wait while custom my-linux group is active"
    );

    // Releasing custom my-linux -> ONLY barrier_1 admits! barrier_2 MUST NOT overlap barrier_1!
    assert!(state.release(run_id(2)));
    assert_eq!(state.active_linux_count(), 0);
    let g_barrier = state.admit_ready(false);
    assert_eq!(g_barrier.len(), 1, "two maintenance barriers must NEVER overlap");
    assert_eq!(g_barrier[0].run_id, run_id(10));
    assert!(g_barrier[0].maintenance_barrier);

    // 2. While barrier_1 is active, NO normal workload (studio-linux, studio-linux-vm, my-linux,
    //    or studio-macos) nor barrier_2 may admit!
    let mut next_vm = req(12, RunnerPool::LinuxHeavy, None, "p-vm2", Some("wi-vm2"), LeasePriority::P1);
    next_vm.capacity_group = Some("studio-linux-vm".into());
    next_vm.memory_mib = Some(8 * 1024);
    state.enqueue(next_vm);

    let mut next_mac = req(13, RunnerPool::MacosXcode, None, "p-mac", Some("wi-mac"), LeasePriority::P1);
    next_mac.capacity_group = Some("studio-macos".into());
    next_mac.memory_mib = Some(24 * 1024);
    state.enqueue(next_mac);

    assert!(
        state.admit_ready(false).is_empty(),
        "no workload or second barrier may admit while a maintenance barrier is active"
    );

    // Releasing barrier_1 allows P1 workloads (12, 13) to admit ahead of P4 barrier_2.
    assert!(state.release(run_id(10)));
    let after_release = state.admit_ready(false);
    let after_ids: Vec<RunId> = after_release.iter().map(|g| g.run_id).collect();
    assert_eq!(after_ids, vec![run_id(12), run_id(13)]);

    // Once active Linux lease 12 finishes, barrier_2 can admit (macOS lease 13 is not Linux).
    assert!(state.release(run_id(12)));
    let g_barrier_2 = state.admit_ready(false);
    assert_eq!(g_barrier_2.len(), 1);
    assert_eq!(g_barrier_2[0].run_id, run_id(11));
}

#[test]
fn paused_project_holds_queued_waiters_without_starving_other_projects_and_resumes_on_unpause() {
    let budget = CapacityBudget {
        total_ram_gib: 64,
        host_reserve_gib: 16,
        linux_pool_gib: 16,
        macos_slot_gib: 24,
        macos_slots: 1,
        max_concurrent_agy: 2,
        max_concurrent_claude: 2,
        max_concurrent_codex: 2,
        trusted_macos_release_slots: 1,
        trusted_macos_release_ram_gib: 16,
        capacity_groups: std::collections::BTreeMap::new(),
    };

    for legacy in [false, true] {
        let mut state = CapacityAdmissionState::new(budget.clone());

        // Fill the 16 GiB Linux pool with 2 active 8 GiB runs for proj-a.
        state.enqueue(req(1, RunnerPool::LinuxStandard, None, "proj-a", Some("wi-1"), LeasePriority::P1));
        state.enqueue(req(2, RunnerPool::LinuxStandard, None, "proj-a", Some("wi-2"), LeasePriority::P1));
        let initial = if legacy {
            state.admit_ready_at_legacy(false, 100)
        } else {
            state.admit_ready_at(false, 100)
        };
        assert_eq!(initial.len(), 2);

        // Queue a P1 waiter for proj-a AND a lower-priority P3 waiter for proj-b.
        state.enqueue(req(3, RunnerPool::LinuxStandard, None, "proj-a", Some("wi-3"), LeasePriority::P1));
        state.enqueue(req(4, RunnerPool::LinuxStandard, None, "proj-b", Some("wi-4"), LeasePriority::P3));

        // Pause proj-a, then free one active slot from proj-a.
        state.set_project_paused("proj-a", true);
        assert!(state.paused_projects().contains("proj-a"));
        assert!(state.release(run_id(1)));

        // Queued P1 proj-a waiter MUST NOT admit while paused, and MUST NOT starve P3 proj-b!
        let after_pause_release = if legacy {
            state.admit_ready_at_legacy(false, 200)
        } else {
            state.admit_ready_at(false, 200)
        };
        assert_eq!(
            after_pause_release.iter().map(|g| g.run_id).collect::<Vec<_>>(),
            vec![run_id(4)],
            "legacy={legacy}: paused proj-a waiter must stay queued while unpaused proj-b admits"
        );
        assert_eq!(state.queued_run_ids(), vec![run_id(3)]);

        // Free the other active slot -> proj-a STILL must not admit while paused.
        assert!(state.release(run_id(2)));
        let still_paused = if legacy {
            state.admit_ready_at_legacy(false, 300)
        } else {
            state.admit_ready_at(false, 300)
        };
        assert!(
            still_paused.is_empty(),
            "legacy={legacy}: paused proj-a waiter must stay held when pool has spare capacity"
        );

        // Unpause proj-a -> queued P1 waiter immediately admits!
        state.set_project_paused("proj-a", false);
        assert!(!state.paused_projects().contains("proj-a"));
        let resumed = if legacy {
            state.admit_ready_at_legacy(false, 400)
        } else {
            state.admit_ready_at(false, 400)
        };
        assert_eq!(
            resumed.iter().map(|g| g.run_id).collect::<Vec<_>>(),
            vec![run_id(3)],
            "legacy={legacy}: unpausing proj-a must immediately admit its queued waiter"
        );
    }
}
