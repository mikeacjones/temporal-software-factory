use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde_json::json;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::github::GitHubAppClient;
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::{RunFtsEntry, RunRecord, RunsLedger};
use tsf_adapters::prune::{
    DAY_MS, FilesystemRunnerCacheBackend, PruneCachesConfig, prune_caches_and_archives,
};
use tsf_policy::config::{
    AutonomyMode, GitHubAppConfig, ProjectEntry, ProjectRepoEntry, ProjectsConfig, RepoRole,
    ScheduledTicketPolicy,
};

fn run_git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Seed")
        .env("GIT_AUTHOR_EMAIL", "seed@example.com")
        .env("GIT_COMMITTER_NAME", "Seed")
        .env("GIT_COMMITTER_EMAIL", "seed@example.com")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn generate_test_rsa_pem() -> Vec<u8> {
    let dir = TempDir::new().unwrap();
    let priv_path = dir.path().join("app.pem");
    let status = Command::new("/usr/bin/openssl")
        .args(["genrsa", "-out", priv_path.to_str().unwrap(), "2048"])
        .status()
        .expect("openssl genrsa");
    assert!(status.success());
    fs::read(&priv_path).unwrap()
}

fn create_archive_fixture(
    state_dir: &Path,
    ledger: &RunsLedger,
    run_ulid: &str,
    started_at_ms: i64,
    landed_at_ms: Option<i64>,
    bundle_size: usize,
    transcript_size: usize,
) {
    let run_dir = state_dir.join("runs").join(run_ulid);
    fs::create_dir_all(run_dir.join("artifacts")).unwrap();
    fs::write(
        run_dir.join("workspace-demo.bundle"),
        vec![b'B'; bundle_size],
    )
    .unwrap();
    fs::write(run_dir.join("wip.patch"), b"diff --git a/x b/x\n").unwrap();
    fs::write(
        run_dir.join("artifacts").join("shot.png"),
        b"\x89PNG\r\n\x1a\nraw",
    )
    .unwrap();
    fs::write(
        run_dir.join("transcript.ndjson.zst"),
        vec![b'T'; transcript_size],
    )
    .unwrap();
    fs::write(run_dir.join("check.log.zst"), b"zst-log").unwrap();
    fs::write(run_dir.join("hooks.ndjson"), b"{}\n").unwrap();
    fs::write(run_dir.join("proposal.json"), b"{}\n").unwrap();
    fs::write(
        run_dir.join("manifest.json"),
        serde_json::to_vec(&json!({
            "run_id": run_ulid,
            "workitem_id": "workitem/mikeacjones/temporal-sdk-zig/issue/11",
            "project_id": "temporal-sdk-zig",
            "task": "implement",
            "head_sha": landed_at_ms.map(|_| "sha123"),
            "base_sha": "base000",
            "passed": landed_at_ms.is_some(),
            "fault_code": null,
            "duration_ms": 100,
            "started_at_ms": started_at_ms,
            "finished_at_ms": started_at_ms + 100
        }))
        .unwrap(),
    )
    .unwrap();

    ledger
        .upsert_run(
            &RunRecord {
                run_ulid: run_ulid.into(),
                workitem_id: "workitem/mikeacjones/temporal-sdk-zig/issue/11".into(),
                project_id: "temporal-sdk-zig".into(),
                repo: "mikeacjones/temporal-sdk-zig".into(),
                task: "implement".into(),
                tier: "standard".into(),
                runner_pool: "linux-standard".into(),
                harness: Some("agy".into()),
                model: Some("gemini-4-neon-high".into()),
                effort: Some("high".into()),
                epoch_id: 1,
                base_sha: Some("base000".into()),
                head_sha: landed_at_ms.map(|_| "sha123".into()),
                failure_bucket: None,
                fault_code: None,
                failure_sig_hash: None,
                duration_ms: Some(100),
                turns: Some(2),
                input_tokens: Some(100),
                output_tokens: Some(50),
                cache_read_tokens: Some(0),
                thinking_tokens: Some(0),
                landed_at_ms,
                archive_pruned_stage: 0,
                started_at_ms,
                finished_at_ms: Some(started_at_ms + 100),
            },
            Some(&RunFtsEntry {
                summary_text: format!("permanent searchable summary for {run_ulid}"),
                findings_text: String::new(),
                check_excerpt: String::new(),
                tool_signatures: String::new(),
            }),
        )
        .unwrap();
}

#[derive(Default)]
struct MockPruneGhState {
    deleted_refs: Vec<String>,
}

#[tokio::test]
async fn prune_caches_and_archives_enforces_cache_ceiling_7d_30d_archive_tiers_size_cap_and_closed_pr_artifact_branch_cleanup()
 {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");
    fs::create_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&cache_dir).unwrap();

    // 1. Seed Runner package caches (`zig` old = 600 bytes, `cargo` new = 500 bytes; ceiling = 700 bytes -> evicts `zig`!)
    let zig_cache = cache_dir.join("runner-caches").join("tsf-cache-zig");
    let cargo_cache = cache_dir.join("runner-caches").join("tsf-cache-cargo");
    fs::create_dir_all(&zig_cache).unwrap();
    fs::create_dir_all(&cargo_cache).unwrap();
    fs::write(zig_cache.join("pkg.tar"), vec![b'Z'; 600]).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(25));
    fs::write(cargo_cache.join("crate.tar"), vec![b'C'; 500]).unwrap();

    // 2. Seed tiered Run archives in `<state_dir>/runs/` + `runs-ledger.db`
    let now_ms: i64 = 1_800_000_000_000;
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let r_landed_31d = "01J00000000000000000000001";
    let r_unlanded_32d = "01J00000000000000000000002";
    let r_landed_8d = "01J00000000000000000000003";
    let r_unlanded_10d = "01J00000000000000000000004";
    let r_fresh_landed_2d = "01J00000000000000000000005";

    {
        let g = ledger.lock().unwrap();
        // > 30d landed -> Stage 2 full archive dir removal
        create_archive_fixture(
            &state_dir,
            &g,
            r_landed_31d,
            now_ms - 31 * DAY_MS,
            Some(now_ms - 31 * DAY_MS),
            400,
            200,
        );
        // > 30d unlanded -> Stage 2 full archive dir removal
        create_archive_fixture(
            &state_dir,
            &g,
            r_unlanded_32d,
            now_ms - 32 * DAY_MS,
            None,
            400,
            200,
        );
        // 8d landed (> 7d, < 30d) -> Stage 1 heavy bundle/patch/artifacts removal; transcripts/manifests kept!
        create_archive_fixture(
            &state_dir,
            &g,
            r_landed_8d,
            now_ms - 8 * DAY_MS,
            Some(now_ms - 8 * DAY_MS),
            400,
            200,
        );
        // 10d unlanded (< 30d) -> MUST NOT be Stage-1 pruned by age TTL!
        create_archive_fixture(
            &state_dir,
            &g,
            r_unlanded_10d,
            now_ms - 10 * DAY_MS,
            None,
            400,
            200,
        );
        // 2d landed (< 7d) -> untouched!
        create_archive_fixture(
            &state_dir,
            &g,
            r_fresh_landed_2d,
            now_ms - 2 * DAY_MS,
            Some(now_ms - 2 * DAY_MS),
            400,
            200,
        );
    }

    // 3. Seed local bare mirror & remote with `_tsf-artifacts/pr-12` (closed/merged) and `_tsf-artifacts/pr-19` (open)
    let remote_root = tmp.path().join("remotes");
    let remote_bare = remote_root.join("mikeacjones").join("temporal-sdk-zig.git");
    fs::create_dir_all(&remote_bare).unwrap();
    run_git(&remote_bare, &["init", "--bare", "--initial-branch=main"]);
    let seed = tmp.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    run_git(&seed, &["init", "--initial-branch=main"]);
    fs::write(seed.join("README.md"), "# Zig SDK\n").unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-m", "init"]);
    let base_sha = run_git(&seed, &["rev-parse", "HEAD"]);
    run_git(
        &seed,
        &["remote", "add", "origin", remote_bare.to_str().unwrap()],
    );
    run_git(&seed, &["push", "origin", "main"]);
    run_git(
        &seed,
        &["push", "origin", "HEAD:refs/heads/_tsf-artifacts/pr-12"],
    );
    run_git(
        &seed,
        &["push", "origin", "HEAD:refs/heads/_tsf-artifacts/pr-19"],
    );

    let mirrors = BareMirrorStore::in_state_dir(&state_dir);
    mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: "mikeacjones".into(),
            repo: "temporal-sdk-zig".into(),
            remote_url: remote_bare.display().to_string(),
            auth: GitAuth::None,
            extra_refspecs: vec!["+refs/heads/_tsf-artifacts/*:refs/heads/_tsf-artifacts/*".into()],
            target_rev: Some(base_sha),
        })
        .unwrap();

    let projects = ProjectsConfig {
        version: 1,
        projects: vec![ProjectEntry {
            project_id: "temporal-sdk-zig".into(),
            enabled: true,
            autonomy_mode: AutonomyMode::HumanMerge,
            max_timeout_minutes: 30,
            max_concurrent_workitems: 2,
            explore_auto_ready: false,
            schedules_enabled: false,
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
            ticket_tracker_repository: None,
            operator_acknowledged_protection_limitations: false,
            models: None,
        }],
    };
    fs::write(
        state_dir.join("projects.toml"),
        projects.to_toml_string().unwrap(),
    )
    .unwrap();

    let gh_st = Arc::new(Mutex::new(MockPruneGhState::default()));
    let app = Router::new()
        .route(
            "/app/installations/{inst}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_prune",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/git/matching-refs/heads/_tsf-artifacts/pr-",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!([
                        {"ref": "refs/heads/_tsf-artifacts/pr-12"},
                        {"ref": "refs/heads/_tsf-artifacts/pr-19"}
                    ])),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{pr}",
            get(
                |AxumPath((_o, _r, pr)): AxumPath<(String, String, u64)>| async move {
                    let state = if pr == 12 { "closed" } else { "open" };
                    (
                        StatusCode::OK,
                        Json(json!({
                            "number": pr,
                            "node_id": format!("PR_{pr}"),
                            "title": "PR",
                            "body": "",
                            "state": state,
                            "draft": false,
                            "user": {"login": "mikeacjones", "type": "User"},
                            "labels": [],
                            "requested_reviewers": [],
                            "head": {"ref": "feat/x", "sha": "111"},
                            "base": {"ref": "main", "sha": "000"}
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/git/refs/heads/{*branch}",
            delete(
                |State(s): State<Arc<Mutex<MockPruneGhState>>>,
                 AxumPath((_o, _r, branch)): AxumPath<(String, String, String)>| async move {
                    s.lock().unwrap().deleted_refs.push(branch);
                    StatusCode::NO_CONTENT
                },
            ),
        )
        .with_state(gh_st.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret("github-app-pem-mikeacjones", &generate_test_rsa_pem())
        .unwrap();
    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".into(),
        GitHubAppConfig {
            app_id: 1,
            app_slug: "tsf-factory".into(),
            installation_id: 2,
            private_key_keychain_account: "github-app-pem-mikeacjones".into(),
            webhook_secret_keychain_account: "github-webhook-secret-mikeacjones".into(),
        },
    );
    let gh_client = Arc::new(
        GitHubAppClient::new(apps, secrets)
            .unwrap()
            .with_api_base_url(format!("http://{addr}")),
    );

    let cache_backend = FilesystemRunnerCacheBackend::new(cache_dir.join("runner-caches"));
    let report = prune_caches_and_archives(
        &PruneCachesConfig {
            state_dir: state_dir.clone(),
            now_ms,
            runner_cache_ceiling_bytes: 700,
            run_archive_ceiling_bytes: 10 * 1024 * 1024, // 10 MiB (no size backstop yet)
            git_remote_base_url: Some(remote_root.display().to_string()),
        },
        &ledger,
        &cache_backend,
        Some(gh_client.as_ref()),
    )
    .await
    .expect("prune pass 1");

    // Verify Runner cache pruning: older `tsf-cache-zig` evicted, newer `tsf-cache-cargo` kept under 700B ceiling!
    assert_eq!(
        report.evicted_runner_caches,
        vec!["tsf-cache-zig".to_string()]
    );
    assert!(!zig_cache.exists());
    assert!(cargo_cache.exists());
    assert!(report.runner_cache_bytes_after <= 700);

    // Verify Run archive TTL tiers:
    // - 31d landed & 32d unlanded -> Stage 2 (dir deleted, SQLite + FTS5 rows retained!)
    assert!(!state_dir.join("runs").join(r_landed_31d).exists());
    assert!(!state_dir.join("runs").join(r_unlanded_32d).exists());
    // - 8d landed -> Stage 1 (heavy bundle/patch/artifacts deleted; transcript/check/manifest kept!)
    let dir_8d = state_dir.join("runs").join(r_landed_8d);
    assert!(!dir_8d.join("workspace-demo.bundle").exists());
    assert!(!dir_8d.join("wip.patch").exists());
    assert!(!dir_8d.join("artifacts").exists());
    assert!(dir_8d.join("transcript.ndjson.zst").exists());
    assert!(dir_8d.join("check.log.zst").exists());
    assert!(dir_8d.join("manifest.json").exists());
    // - 10d unlanded -> Stage 0 untouched!
    let dir_unlanded_10d = state_dir.join("runs").join(r_unlanded_10d);
    assert!(dir_unlanded_10d.join("workspace-demo.bundle").exists());
    assert!(dir_unlanded_10d.join("transcript.ndjson.zst").exists());
    // - 2d landed -> Stage 0 untouched!
    assert!(
        state_dir
            .join("runs")
            .join(r_fresh_landed_2d)
            .join("workspace-demo.bundle")
            .exists()
    );

    // Verify permanent SQLite + FTS5 retention even on Stage 2 runs!
    {
        let g = ledger.lock().unwrap();
        assert_eq!(
            g.get_run(r_landed_31d)
                .unwrap()
                .unwrap()
                .run
                .archive_pruned_stage,
            2
        );
        assert_eq!(
            g.get_run(r_unlanded_32d)
                .unwrap()
                .unwrap()
                .run
                .archive_pruned_stage,
            2
        );
        assert_eq!(
            g.get_run(r_landed_8d)
                .unwrap()
                .unwrap()
                .run
                .archive_pruned_stage,
            1
        );
        assert_eq!(
            g.get_run(r_unlanded_10d)
                .unwrap()
                .unwrap()
                .run
                .archive_pruned_stage,
            0
        );
        let hits = g.search_runs(r_landed_31d, &Default::default()).unwrap();
        assert_eq!(
            hits.len(),
            1,
            "runs_fts row must remain permanently searchable"
        );
    }

    // Verify closed/merged PR #12 artifact branch deleted on GitHub + local remote + bare mirror, while open PR #19 kept!
    assert_eq!(
        report.deleted_artifact_branches,
        vec!["mikeacjones/temporal-sdk-zig:_tsf-artifacts/pr-12".to_string()]
    );
    assert_eq!(
        gh_st.lock().unwrap().deleted_refs,
        vec!["_tsf-artifacts/pr-12".to_string()]
    );
    let mirror_path = mirrors
        .repo_mirror_path("mikeacjones", "temporal-sdk-zig")
        .unwrap();
    let mirror_refs = run_git(&mirror_path, &["for-each-ref", "--format=%(refname)"]);
    assert!(!mirror_refs.contains("_tsf-artifacts/pr-12"));
    assert!(mirror_refs.contains("_tsf-artifacts/pr-19"));

    // 4. Now test the 10 GiB (tight byte ceiling = 350 bytes) backstop eviction!
    let report_cap = prune_caches_and_archives(
        &PruneCachesConfig {
            state_dir: state_dir.clone(),
            now_ms,
            runner_cache_ceiling_bytes: 700,
            run_archive_ceiling_bytes: 350,
            git_remote_base_url: None,
        },
        &ledger,
        &cache_backend,
        None,
    )
    .await
    .expect("prune pass 2 size ceiling");
    assert!(
        report_cap.run_archive_bytes_after <= 350,
        "expected total run archive bytes <= 350, got {}",
        report_cap.run_archive_bytes_after
    );
    assert!(report_cap.ceiling_evicted_runs >= 1);

    srv.abort();
}
