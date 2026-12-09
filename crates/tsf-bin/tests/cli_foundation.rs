use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;

use temporalio_client::{ClientOptions, WorkflowStartOptions};
use temporalio_sdk::testing::{EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::task::LocalSet;
use tsf_activities::RunnerActivitiesImpl;
use tsf_bin::build_id::{current_build_id, format_build_id};
use tsf_workflows::UpgradeWorkflow;

fn tsf_bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_tsf")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
}

#[test]
fn build_id_formats_clean_and_dirty_variants_deterministically() {
    assert_eq!(
        format_build_id("0.1.0", "427c1afa9ebf", false, None),
        "0.1.0+427c1afa9ebf"
    );
    // SHA-256("abc") starts with ba7816bf
    assert_eq!(
        format_build_id("0.1.0", "427c1afa9ebf", true, Some(b"abc")),
        "0.1.0+427c1afa9ebf.dirty.ba7816bf"
    );

    let live = current_build_id().expect("current_build_id should succeed");
    assert!(
        live.starts_with(concat!(env!("CARGO_PKG_VERSION"), "+")),
        "unexpected BuildID format: {live}"
    );

    let out = Command::new(tsf_bin_path())
        .args(["ctl", "build-id"])
        .output()
        .expect("run tsf ctl build-id");
    assert!(
        out.status.success(),
        "tsf ctl build-id failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
    assert!(
        stdout
            .trim()
            .starts_with(concat!(env!("CARGO_PKG_VERSION"), "+")),
        "unexpected CLI build-id: {stdout}"
    );

    let ver_out = Command::new(tsf_bin_path())
        .arg("--version")
        .output()
        .expect("run tsf --version");
    assert!(ver_out.status.success());
    let ver_stdout = String::from_utf8(ver_out.stdout).expect("utf8 stdout");
    assert!(
        ver_stdout.contains(stdout.trim()),
        "tsf --version ({ver_stdout}) must embed BuildID ({stdout})"
    );
}

#[test]
fn cli_ctl_validate_config_checks_files_and_project_ceiling() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let projects_path = tmp.path().join("projects.toml");
    let repo_path = tmp.path().join(".tsf.toml");

    std::fs::write(
        &projects_path,
        r#"
version = 1

[[projects]]
project_id = "demo"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 20
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "demo"
role = "primary"
"#,
    )
    .expect("write projects.toml");

    std::fs::write(
        &repo_path,
        r#"
version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 25

[git]
base_branch = "main"
branch_prefix = "tsf/"

[[checks]]
name = "unit"
tier = "hermetic"
cmd = "cargo test"
"#,
    )
    .expect("write .tsf.toml");

    // Standalone .tsf.toml passes (25 <= 40 host ceiling)
    let ok_standalone = Command::new(tsf_bin_path())
        .args([
            "ctl",
            "validate-config",
            "--repo",
            repo_path.to_str().expect("utf8"),
        ])
        .output()
        .expect("run validate-config standalone");
    assert!(ok_standalone.status.success());

    // Cross-checked against project max_timeout_minutes = 20 fails
    let fail_ceiling = Command::new(tsf_bin_path())
        .args([
            "ctl",
            "validate-config",
            "--projects",
            projects_path.to_str().expect("utf8"),
            "--repo",
            repo_path.to_str().expect("utf8"),
            "--project-id",
            "demo",
        ])
        .output()
        .expect("run validate-config against project");
    assert!(
        !fail_ceiling.status.success(),
        "timeout exceeding project ceiling must fail validate-config"
    );
}

#[test]
fn cli_ctl_schema_outputs_valid_repo_config_json_schema() {
    let out = Command::new(tsf_bin_path())
        .args(["ctl", "schema"])
        .output()
        .expect("run tsf ctl schema");
    assert!(
        out.status.success(),
        "tsf ctl schema failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let schema: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("schema output must be valid JSON");
    assert!(schema.get("$schema").is_some());
    assert_eq!(
        schema.get("additionalProperties").and_then(|v| v.as_bool()),
        Some(false)
    );
    let props = schema
        .get("properties")
        .and_then(|v| v.as_object())
        .expect("schema must have properties");
    for key in [
        "version",
        "runner",
        "git",
        "checks",
        "triage",
        "climbs",
        "schedules",
    ] {
        assert!(props.contains_key(key), "missing property '{key}'");
    }
}

#[test]
fn cli_worker_verify_replay_passes_golden_fixture_and_rejects_corrupt_input() {
    let histories_dir = repo_root().join("testdata/histories");
    let out = Command::new(tsf_bin_path())
        .args([
            "worker",
            "--verify-replay",
            "--histories-dir",
            histories_dir.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("run tsf worker --verify-replay");
    assert!(
        out.status.success(),
        "tsf worker --verify-replay failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );

    let tmp = tempfile::tempdir().expect("tempdir");
    let bad_file = tmp.path().join("bad-history.json");
    std::fs::write(&bad_file, b"{not valid json").expect("write corrupt history");
    let bad_out = Command::new(tsf_bin_path())
        .args([
            "worker",
            "--verify-replay",
            "--history",
            bad_file.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("run tsf worker --verify-replay on corrupt file");
    assert!(
        !bad_out.status.success(),
        "corrupt history must fail --verify-replay"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_ctl_export_history_exports_replayable_snake_case_json_from_local_server() {
    // Pick a free ephemeral localhost port for the local Temporal dev server.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();
    drop(listener);

    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .port(port)
            .extra_args(vec!["--sqlite-pragma".into(), "journal_mode=WAL".into()])
            .build(),
    )
    .await
    .expect("start local Temporal dev server");

    let client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).expect("Temporal runtime");

    let orch_opts = WorkerOptions::new("orchestrator")
        .detect_nondeterministic_futures(true)
        .register_workflow::<UpgradeWorkflow>()
        .expect("register UpgradeWorkflow")
        .build();
    let runner_opts = WorkerOptions::new("runner-linux")
        .register_activities(RunnerActivitiesImpl::default())
        .build();

    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).expect("orch worker");
    let mut runner_worker =
        Worker::new(&runtime, client.clone(), runner_opts).expect("runner worker");
    let orch_shutdown = orch_worker.shutdown_handle();
    let runner_shutdown = runner_worker.shutdown_handle();

    let workflow_id = "workitem/test/export-history-1";
    let local = LocalSet::new();
    let result = local
        .run_until(async {
            let orch_task = tokio::task::spawn_local(async move { orch_worker.run().await });
            let runner_task = tokio::task::spawn_local(async move { runner_worker.run().await });

            let handle = client
                .start_workflow(
                    UpgradeWorkflow::run,
                    "export-test".to_string(),
                    WorkflowStartOptions::new("orchestrator", workflow_id).build(),
                )
                .await
                .expect("start UpgradeWorkflow");

            handle
                .signal(UpgradeWorkflow::proceed, (), Default::default())
                .await
                .expect("signal proceed");

            let output = handle
                .get_result(Default::default())
                .await
                .expect("UpgradeWorkflow result");

            runner_shutdown();
            orch_shutdown();
            let _ = runner_task.await;
            let _ = orch_task.await;
            output
        })
        .await;

    assert_eq!(
        result,
        "v2-patched:ok(export-test:step-1)+ok(export-test:step-2-patched)"
    );

    // Export workflow history via the compiled `tsf ctl export-history` binary.
    let tmp = tempfile::tempdir().expect("tempdir");
    let exported_path = tmp.path().join("exported.json");
    let addr = format!("http://127.0.0.1:{port}");
    let export_out = Command::new(tsf_bin_path())
        .args([
            "ctl",
            "export-history",
            workflow_id,
            "-o",
            exported_path.to_str().expect("utf8 path"),
            "--address",
            &addr,
            "--namespace",
            "factory",
        ])
        .output()
        .expect("run tsf ctl export-history");
    assert!(
        export_out.status.success(),
        "tsf ctl export-history failed: stdout={} stderr={}",
        String::from_utf8_lossy(&export_out.stdout),
        String::from_utf8_lossy(&export_out.stderr),
    );

    // Verify snake_case JSON structure (prost + serde, NOT Go protojson camelCase).
    let raw = std::fs::read_to_string(&exported_path).expect("read exported history");
    let parsed: serde_json::Value = serde_json::from_str(&raw).expect("valid JSON");
    let events = parsed
        .get("events")
        .and_then(|v| v.as_array())
        .expect("events array");
    assert!(!events.is_empty(), "exported history must have events");
    assert!(
        events[0].get("event_id").is_some(),
        "exported history must use snake_case field names (event_id)"
    );

    // Replay the freshly exported file via `tsf worker --verify-replay --history <file>`.
    let replay_out = Command::new(tsf_bin_path())
        .args([
            "worker",
            "--verify-replay",
            "--history",
            exported_path.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("run tsf worker --verify-replay on exported history");
    assert!(
        replay_out.status.success(),
        "exported history failed replay: stdout={} stderr={}",
        String::from_utf8_lossy(&replay_out.stdout),
        String::from_utf8_lossy(&replay_out.stderr),
    );

    env.shutdown().await.expect("shutdown local server");
}
