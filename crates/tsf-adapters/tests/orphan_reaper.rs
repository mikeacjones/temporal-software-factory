use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};

use tempfile::TempDir;
use tsf_adapters::reaper::{
    ActiveRunDirEntry, ActiveRunLease, CoordinatorLeaseEntry, FenceError, ManagedContainer,
    ORPHAN_GRACE_WINDOW_MS, OrphanReaper, OrphanResourceBackend, PidKillDecision,
    RunWorkflowFenceStatus, StagingRefEntry, WorkflowStatusFence, current_boot_session_uuid,
    delete_bare_mirror_staging_ref, list_bare_mirror_staging_refs, process_start_time_secs,
    verify_and_kill_process_group, write_active_run_lease,
};
use tsf_policy::id::RunId;

#[test]
fn macos_boot_session_uuid_and_process_start_time_work_via_libc() {
    let uuid = current_boot_session_uuid().expect("read kern.bootsessionuuid via sysctlbyname");
    assert!(
        uuid.len() >= 16,
        "expected valid boot session UUID, got '{uuid}'"
    );

    let pid = std::process::id() as i32;
    let start_secs = process_start_time_secs(pid)
        .expect("read proc_pidinfo for current process")
        .expect("current process must exist");
    assert!(start_secs > 1_700_000_000, "unexpected start_secs={start_secs}");

    // Very high non-existent PID returns Ok(None)
    let missing = process_start_time_secs(999_999).expect("missing pid should return Ok(None)");
    assert_eq!(missing, None);
}

#[test]
fn verify_and_kill_process_group_guards_against_reboot_and_recycled_pids() {
    let lease = ActiveRunLease {
        run_id: RunId::from_parts(1_765_300_000_000, 1),
        pgid: 4242,
        boot_session_uuid: "BOOT-UUID-A".into(),
        pbi_start_tvsec: 1_765_300_000,
        runner_kind: "docker".into(),
        runner_id: "tsf-run-test".into(),
        created_at_ms: 1_765_300_000_000,
        owner_workflow_id: None,
        run_kind: None,
    };

    // 1. Reboot (mismatched boot_session_uuid) -> never killpg
    let mut killed = Vec::new();
    let d1 = verify_and_kill_process_group(
        &lease,
        "BOOT-UUID-B",
        |_| Ok(Some(1_765_300_000)),
        |pgid| {
            killed.push(pgid);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(d1, PidKillDecision::SkippedBootSessionMismatch);
    assert!(killed.is_empty());

    // 2. Recycled PID (different pbi_start_tvsec) -> never killpg
    let d2 = verify_and_kill_process_group(
        &lease,
        "BOOT-UUID-A",
        |_| Ok(Some(1_765_300_999)),
        |pgid| {
            killed.push(pgid);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(d2, PidKillDecision::SkippedPidRecycled);
    assert!(killed.is_empty());

    // 3. Process already gone -> skipped cleanly
    let d3 = verify_and_kill_process_group(
        &lease,
        "BOOT-UUID-A",
        |_| Ok(None),
        |pgid| {
            killed.push(pgid);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(d3, PidKillDecision::ProcessNotFound);
    assert!(killed.is_empty());

    // 4. Exact boot_session_uuid + exact pbi_start_tvsec match -> killpg invoked!
    let d4 = verify_and_kill_process_group(
        &lease,
        "BOOT-UUID-A",
        |_| Ok(Some(1_765_300_000)),
        |pgid| {
            killed.push(pgid);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(d4, PidKillDecision::Killed { pgid: 4242 });
    assert_eq!(killed, vec![4242]);
}

struct MockFence {
    unavailable: bool,
    statuses: BTreeMap<String, RunWorkflowFenceStatus>,
}

impl WorkflowStatusFence for MockFence {
    fn describe_run_workflow<'a>(
        &'a self,
        workflow_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<RunWorkflowFenceStatus, FenceError>> + Send + 'a>> {
        Box::pin(async move {
            if self.unavailable {
                return Err(FenceError::TemporalUnavailable(
                    "gRPC connection refused".into(),
                ));
            }
            Ok(self
                .statuses
                .get(workflow_id)
                .copied()
                .unwrap_or(RunWorkflowFenceStatus::NotFound))
        })
    }
}

#[derive(Default)]
struct MockBackendState {
    containers: Vec<ManagedContainer>,
    tart_vms: Vec<String>,
    staging_refs: Vec<StagingRefEntry>,
    active_run_dirs: Vec<ActiveRunDirEntry>,
    coordinator_leases: Vec<RunId>,

    removed_containers: BTreeSet<String>,
    removed_tart_vms: BTreeSet<String>,
    deleted_staging_refs: BTreeSet<String>,
    removed_active_dirs: BTreeSet<PathBuf>,
    killed_pgids: Vec<i32>,
    released_leases: BTreeSet<RunId>,
}

struct MockBackend {
    state: Arc<Mutex<MockBackendState>>,
    boot_uuid: String,
    pid_starts: BTreeMap<i32, u64>,
}

impl OrphanResourceBackend for MockBackend {
    fn current_boot_session_uuid(&self) -> Result<String, String> {
        Ok(self.boot_uuid.clone())
    }

    fn process_start_time_secs(&self, pid: i32) -> Result<Option<u64>, String> {
        Ok(self.pid_starts.get(&pid).copied())
    }

    fn kill_process_group(&self, pgid: i32) -> Result<(), String> {
        self.state.lock().unwrap().killed_pgids.push(pgid);
        Ok(())
    }

    fn list_managed_docker_containers<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<ManagedContainer>, String>> + Send + 'a>> {
        Box::pin(async move { Ok(self.state.lock().unwrap().containers.clone()) })
    }

    fn remove_docker_container<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.state
                .lock()
                .unwrap()
                .removed_containers
                .insert(name.to_string());
            Ok(())
        })
    }

    fn list_tart_vms<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + 'a>> {
        Box::pin(async move { Ok(self.state.lock().unwrap().tart_vms.clone()) })
    }

    fn remove_tart_vm<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.state
                .lock()
                .unwrap()
                .removed_tart_vms
                .insert(name.to_string());
            Ok(())
        })
    }

    fn list_staging_refs<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<StagingRefEntry>, String>> + Send + 'a>> {
        Box::pin(async move { Ok(self.state.lock().unwrap().staging_refs.clone()) })
    }

    fn delete_staging_ref<'a>(
        &'a self,
        entry: &'a StagingRefEntry,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.state
                .lock()
                .unwrap()
                .deleted_staging_refs
                .insert(entry.ref_name.clone());
            Ok(())
        })
    }

    fn list_active_run_dirs<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<ActiveRunDirEntry>, String>> + Send + 'a>> {
        Box::pin(async move { Ok(self.state.lock().unwrap().active_run_dirs.clone()) })
    }

    fn remove_active_run_dir<'a>(
        &'a self,
        path: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.state
                .lock()
                .unwrap()
                .removed_active_dirs
                .insert(path.to_path_buf());
            Ok(())
        })
    }

    fn list_coordinator_leases<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<CoordinatorLeaseEntry>, String>> + Send + 'a>> {
        Box::pin(async move {
            Ok(self
                .state
                .lock()
                .unwrap()
                .coordinator_leases
                .iter()
                .copied()
                .map(|run_id| CoordinatorLeaseEntry::new(run_id, None))
                .collect())
        })
    }

    fn release_coordinator_lease<'a>(
        &'a self,
        run_id: RunId,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.state
                .lock()
                .unwrap()
                .released_leases
                .insert(run_id);
            Ok(())
        })
    }
}

#[tokio::test]
async fn reaper_fails_closed_when_temporal_unreachable_and_enforces_2m_grace_and_fencing() {
    let now_ms = 1_765_300_500_000u64;
    let old_orphan = RunId::from_parts(now_ms - ORPHAN_GRACE_WINDOW_MS - 30_000, 1);
    let old_running = RunId::from_parts(now_ms - ORPHAN_GRACE_WINDOW_MS - 60_000, 2);
    let young_orphan = RunId::from_parts(now_ms - 30_000, 3); // < 2m grace window!

    let make_state = || {
        Arc::new(Mutex::new(MockBackendState {
            containers: vec![
                ManagedContainer {
                    name: old_orphan.runner_name(),
                    run_id: old_orphan,
                    owner_workflow_id: None,
                    run_kind: None,
                },
                ManagedContainer {
                    name: old_running.runner_name(),
                    run_id: old_running,
                    owner_workflow_id: None,
                    run_kind: None,
                },
                ManagedContainer {
                    name: young_orphan.runner_name(),
                    run_id: young_orphan,
                    owner_workflow_id: None,
                    run_kind: None,
                },
            ],
            tart_vms: vec![old_orphan.runner_name(), old_running.runner_name()],
            staging_refs: vec![
                StagingRefEntry {
                    mirror_path: PathBuf::from("/tmp/m.git"),
                    ref_name: format!("refs/tsf-staging/{old_orphan}"),
                    run_id: old_orphan,
                },
                StagingRefEntry {
                    mirror_path: PathBuf::from("/tmp/m.git"),
                    ref_name: format!("refs/tsf-staging/{old_running}"),
                    run_id: old_running,
                },
            ],
            active_run_dirs: vec![ActiveRunDirEntry {
                path: PathBuf::from(format!("/tmp/active-runs/{old_orphan}")),
                run_id: old_orphan,
                lease: Some(ActiveRunLease {
                    run_id: old_orphan,
                    pgid: 9001,
                    boot_session_uuid: "BOOT-1".into(),
                    pbi_start_tvsec: 1_765_300_000,
                    runner_kind: "docker".into(),
                    runner_id: old_orphan.runner_name(),
                    created_at_ms: now_ms - 180_000,
                    owner_workflow_id: None,
                    run_kind: None,
                }),
                mtime_ms: now_ms - 180_000,
            }],
            coordinator_leases: vec![old_orphan, old_running, young_orphan],
            ..Default::default()
        }))
    };

    // 1. Temporal unreachable -> FAIL CLOSED (reap NOTHING!)
    let state_down = make_state();
    let reaper_down = OrphanReaper::new(
        Arc::new(MockFence {
            unavailable: true,
            statuses: BTreeMap::new(),
        }),
        Arc::new(MockBackend {
            state: state_down.clone(),
            boot_uuid: "BOOT-1".into(),
            pid_starts: BTreeMap::from([(9001, 1_765_300_000)]),
        }),
    );
    let err = reaper_down
        .reconcile_at(now_ms)
        .await
        .expect_err("must fail closed when Temporal gRPC is unreachable");
    assert!(err.to_string().contains("unreachable") || err.to_string().contains("fail-closed"));
    {
        let st = state_down.lock().unwrap();
        assert!(st.removed_containers.is_empty());
        assert!(st.removed_tart_vms.is_empty());
        assert!(st.deleted_staging_refs.is_empty());
        assert!(st.removed_active_dirs.is_empty());
        assert!(st.killed_pgids.is_empty());
        assert!(st.released_leases.is_empty());
    }

    // 2. Temporal reachable: reaps ONLY `old_orphan`, spares `old_running` and `young_orphan`
    let state_ok = make_state();
    let mut statuses = BTreeMap::new();
    statuses.insert(old_orphan.workflow_id(), RunWorkflowFenceStatus::Terminal);
    statuses.insert(old_running.workflow_id(), RunWorkflowFenceStatus::Running);
    statuses.insert(young_orphan.workflow_id(), RunWorkflowFenceStatus::NotFound);

    let reaper_ok = OrphanReaper::new(
        Arc::new(MockFence {
            unavailable: false,
            statuses,
        }),
        Arc::new(MockBackend {
            state: state_ok.clone(),
            boot_uuid: "BOOT-1".into(),
            pid_starts: BTreeMap::from([(9001, 1_765_300_000)]),
        }),
    );
    let report = reaper_ok.reconcile_at(now_ms).await.expect("reconcile sweep");
    assert_eq!(report.reaped_containers, vec![old_orphan.runner_name()]);
    assert_eq!(report.reaped_tart_vms, vec![old_orphan.runner_name()]);
    assert_eq!(
        report.deleted_staging_refs,
        vec![format!("refs/tsf-staging/{old_orphan}")]
    );
    assert_eq!(report.reaped_active_dirs, 1);
    assert_eq!(report.killed_process_groups, vec![9001]);
    assert_eq!(report.released_leases, vec![old_orphan]);
    assert!(report.skipped_grace_window >= 1);
    assert!(report.skipped_running >= 1);

    let st = state_ok.lock().unwrap();
    assert!(!st.removed_containers.contains(&old_running.runner_name()));
    assert!(!st.removed_containers.contains(&young_orphan.runner_name()));
    assert!(!st.released_leases.contains(&old_running));
    assert!(!st.released_leases.contains(&young_orphan));
}

#[test]
fn real_bare_mirror_staging_refs_and_active_run_lease_files_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let mirrors_dir = tmp.path().join("mirrors");
    let mirror = mirrors_dir.join("mikeacjones__demo.git");
    std::fs::create_dir_all(&mirror).unwrap();

    // Init bare mirror with one commit and a refs/tsf-staging/<ulid> ref
    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let run = |dir: &Path, args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "T")
            .env("GIT_AUTHOR_EMAIL", "t@e.com")
            .env("GIT_COMMITTER_NAME", "T")
            .env("GIT_COMMITTER_EMAIL", "t@e.com")
            .output()
            .unwrap();
        assert!(out.status.success(), "{:?}", out);
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run(&work, &["init", "--initial-branch=main"]);
    std::fs::write(work.join("a.txt"), "hi").unwrap();
    run(&work, &["add", "."]);
    run(&work, &["commit", "-m", "init"]);
    let sha = run(&work, &["rev-parse", "HEAD"]);
    run(&mirror, &["init", "--bare"]);
    run(&work, &["push", &mirror.display().to_string(), "main"]);

    let run_id = RunId::from_parts(1_765_300_000_000, 55);
    let staging_ref = format!("refs/tsf-staging/{run_id}");
    run(&mirror, &["update-ref", &staging_ref, &sha]);

    let listed = list_bare_mirror_staging_refs(&mirrors_dir).expect("list staging refs");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].run_id, run_id);
    assert_eq!(listed[0].ref_name, staging_ref);

    delete_bare_mirror_staging_ref(&listed[0]).expect("delete staging ref");
    let after = list_bare_mirror_staging_refs(&mirrors_dir).expect("list after delete");
    assert!(after.is_empty());

    // Active run lease.json write in isolated cache_dir
    let lease = ActiveRunLease {
        run_id,
        pgid: std::process::id() as i32,
        boot_session_uuid: current_boot_session_uuid().unwrap(),
        pbi_start_tvsec: process_start_time_secs(std::process::id() as i32)
            .unwrap()
            .unwrap(),
        runner_kind: "docker".into(),
        runner_id: run_id.runner_name(),
        created_at_ms: 1_765_300_000_000,
        owner_workflow_id: None,
        run_kind: None,
    };
    let active_dir = write_active_run_lease(tmp.path(), &lease).expect("write lease.json");
    assert!(active_dir.join("lease.json").exists());
}

#[test]
fn verify_and_kill_refuses_to_kill_own_pid_or_pgid() {
    let run_id = RunId::from_parts(1_765_300_000_000, 99);
    let own_pid = std::process::id() as i32;
    let own_pgid = unsafe { libc::getpgrp() };
    let boot = "BOOT-SELF".to_string();

    for dangerous_pgid in [0, -1, 1, own_pid, own_pgid] {
        let lease = ActiveRunLease {
            run_id,
            pgid: dangerous_pgid,
            boot_session_uuid: boot.clone(),
            pbi_start_tvsec: 1_765_300_000,
            runner_kind: "docker".into(),
            runner_id: run_id.runner_name(),
            created_at_ms: 1_765_300_000_000,
            owner_workflow_id: None,
            run_kind: None,
        };
        let mut kill_invoked = false;
        let decision = verify_and_kill_process_group(
            &lease,
            &boot,
            |_| Ok(Some(1_765_300_000)),
            |_| {
                kill_invoked = true;
                Ok(())
            },
        )
        .expect("self-kill guard should return Ok(SkippedInvalidPgid)");
        assert!(
            !kill_invoked,
            "reaper MUST NEVER invoke killpg on pgid={dangerous_pgid} (own_pid={own_pid}, own_pgid={own_pgid})"
        );
        assert_eq!(decision, PidKillDecision::SkippedInvalidPgid);
    }
}

#[tokio::test]
async fn orphan_reaper_fences_and_reaps_abandoned_inception_reservations_and_completed_locks_leave_no_shadow_file()
 {
    use tsf_adapters::github_inception::{
        check_local_registry_collision, inception_reservation_path,
        list_inception_reservations_in_state_dir, mark_inception_reservation_completed,
        release_inception_reservation_atomic, reserve_inception_slug_atomic,
    };

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path();

    // 1. Completing or explicitly releasing a reservation deletes the local shadow file.
    reserve_inception_slug_atomic(state_dir, "01jq0000000000000000000001", "mikeacjones", "done-slug")
        .unwrap();
    assert!(inception_reservation_path(state_dir, "mikeacjones", "done-slug").exists());
    mark_inception_reservation_completed(
        state_dir,
        "01jq0000000000000000000001",
        "mikeacjones",
        "done-slug",
    )
    .unwrap();
    assert!(
        !inception_reservation_path(state_dir, "mikeacjones", "done-slug").exists(),
        "completed inception must not leave permanent shadow reservation files on disk"
    );

    reserve_inception_slug_atomic(state_dir, "01jq0000000000000000000002", "mikeacjones", "aborted-slug")
        .unwrap();
    release_inception_reservation_atomic(
        state_dir,
        "01jq0000000000000000000002",
        "mikeacjones",
        "aborted-slug",
    )
    .unwrap();
    assert!(check_local_registry_collision(state_dir, "mikeacjones", "aborted-slug", None).is_ok());

    // 2. Abandoned reservation left behind by a crashed/cancelled `workitem/inception/<id>`:
    let crashed_id = "01jq0000000000000000000003";
    let running_id = "01jq0000000000000000000004";
    let mut rec_crashed =
        reserve_inception_slug_atomic(state_dir, crashed_id, "mikeacjones", "wedged-slug").unwrap();
    rec_crashed.reserved_at_secs = 1_765_300_000;
    std::fs::write(
        inception_reservation_path(state_dir, "mikeacjones", "wedged-slug"),
        serde_json::to_vec(&rec_crashed).unwrap(),
    )
    .unwrap();

    let mut rec_running =
        reserve_inception_slug_atomic(state_dir, running_id, "mikeacjones", "live-slug").unwrap();
    rec_running.reserved_at_secs = 1_765_300_000;
    std::fs::write(
        inception_reservation_path(state_dir, "mikeacjones", "live-slug"),
        serde_json::to_vec(&rec_running).unwrap(),
    )
    .unwrap();

    assert!(check_local_registry_collision(state_dir, "mikeacjones", "wedged-slug", None).is_err());
    assert_eq!(list_inception_reservations_in_state_dir(state_dir).unwrap().len(), 2);

    struct DirInceptionBackend {
        state_dir: PathBuf,
    }
    impl OrphanResourceBackend for DirInceptionBackend {
        fn current_boot_session_uuid(&self) -> Result<String, String> {
            Ok("BOOT-1".into())
        }
        fn process_start_time_secs(&self, _pid: i32) -> Result<Option<u64>, String> {
            Ok(None)
        }
        fn kill_process_group(&self, _pgid: i32) -> Result<(), String> {
            Ok(())
        }
        fn list_managed_docker_containers<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<ManagedContainer>, String>> + Send + 'a>> {
            Box::pin(async { Ok(vec![]) })
        }
        fn remove_docker_container<'a>(
            &'a self,
            _: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_tart_vms<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + 'a>> {
            Box::pin(async { Ok(vec![]) })
        }
        fn remove_tart_vm<'a>(
            &'a self,
            _: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_staging_refs<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<StagingRefEntry>, String>> + Send + 'a>> {
            Box::pin(async { Ok(vec![]) })
        }
        fn delete_staging_ref<'a>(
            &'a self,
            _: &'a StagingRefEntry,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_active_run_dirs<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<ActiveRunDirEntry>, String>> + Send + 'a>> {
            Box::pin(async { Ok(vec![]) })
        }
        fn remove_active_run_dir<'a>(
            &'a self,
            _: &'a Path,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_coordinator_leases<'a>(
            &'a self,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<CoordinatorLeaseEntry>, String>> + Send + 'a>> {
            Box::pin(async { Ok(vec![]) })
        }
        fn release_coordinator_lease<'a>(
            &'a self,
            _: RunId,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn list_inception_reservations<'a>(
            &'a self,
        ) -> Pin<
            Box<
                dyn Future<
                        Output = Result<
                            Vec<tsf_adapters::reaper::InceptionReservationEntry>,
                            String,
                        >,
                    > + Send
                    + 'a,
            >,
        > {
            let sd = self.state_dir.clone();
            Box::pin(async move { list_inception_reservations_in_state_dir(&sd) })
        }
        fn remove_inception_reservation<'a>(
            &'a self,
            entry: &'a tsf_adapters::reaper::InceptionReservationEntry,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            let sd = self.state_dir.clone();
            Box::pin(async move {
                release_inception_reservation_atomic(
                    &sd,
                    &entry.inception_id,
                    &entry.owner,
                    &entry.slug,
                )
            })
        }
    }

    let backend: Arc<dyn OrphanResourceBackend> = Arc::new(DirInceptionBackend {
        state_dir: state_dir.to_path_buf(),
    });

    // Within 2m grace window -> neither reservation is reaped.
    let mut statuses = BTreeMap::new();
    statuses.insert(
        format!("workitem/inception/{crashed_id}"),
        RunWorkflowFenceStatus::Terminal,
    );
    statuses.insert(
        format!("workitem/inception/{running_id}"),
        RunWorkflowFenceStatus::Running,
    );
    let reaper = OrphanReaper::new(
        Arc::new(MockFence {
            unavailable: false,
            statuses,
        }),
        Arc::clone(&backend),
    );
    let within_grace_ms = 1_765_300_000_000 + ORPHAN_GRACE_WINDOW_MS - 1_000;
    let r_grace = reaper.reconcile_at(within_grace_ms).await.unwrap();
    assert!(r_grace.reaped_inception_reservations.is_empty());
    assert!(inception_reservation_path(state_dir, "mikeacjones", "wedged-slug").exists());

    // Fail-closed when Temporal gRPC is unreachable -> reaps nothing!
    let reaper_down = OrphanReaper::new(
        Arc::new(MockFence {
            unavailable: true,
            statuses: BTreeMap::new(),
        }),
        Arc::clone(&backend),
    );
    let after_grace_ms = 1_765_300_000_000 + ORPHAN_GRACE_WINDOW_MS + 5_000;
    assert!(reaper_down.reconcile_at(after_grace_ms).await.is_err());
    assert!(inception_reservation_path(state_dir, "mikeacjones", "wedged-slug").exists());

    // After 2m grace window with healthy fence -> Terminal `wedged-slug` is reaped, Running `live-slug` stays!
    let r_after = reaper.reconcile_at(after_grace_ms).await.unwrap();
    assert_eq!(
        r_after.reaped_inception_reservations,
        vec!["mikeacjones/wedged-slug".to_string()]
    );
    assert!(
        check_local_registry_collision(state_dir, "mikeacjones", "wedged-slug", None).is_ok(),
        "reaped slug must immediately become available again"
    );
    assert!(
        check_local_registry_collision(state_dir, "mikeacjones", "live-slug", None).is_err(),
        "in-flight Running inception reservation must remain protected"
    );
}
