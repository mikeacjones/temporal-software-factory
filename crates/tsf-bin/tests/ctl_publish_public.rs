use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::process::Command;

use serde_json::Value;
use tempfile::TempDir;
use temporalio_client::{ClientOptions, WorkflowQueryOptions};
use temporalio_sdk::testing::{
    EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::workitem::WorkItemWorkflow;

const TSF_BIN: &str = env!("CARGO_BIN_EXE_tsf");

fn pick_free_port() -> u16 {
    let l = StdTcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn sample_projects_toml() -> &'static str {
    r#"
version = 1

[[projects]]
project_id = "audiobookshelf-ios"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "audiobookshelf-ios"
role = "primary"

[[projects.repos]]
owner = "mikeacjones"
name = "SpokenShelf"
role = "public_release"

[projects.public_sanitization]
include_paths = ["SpokenShelf/**", "project.yml"]
public_owned_paths = ["LICENSE", "README.md", "changelog.md"]
forbidden_patterns = ["audiobookshelf-ios", ".tsf.toml"]
public_pages_urls = []
ingest_public_issues = true

[[projects]]
project_id = "internal-only"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "internal-only"
role = "primary"
"#
}

#[test]
fn ctl_project_publish_public_validates_semver_tag_and_enrolled_public_release_repo() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("projects.toml"), sample_projects_toml()).unwrap();

    // 1. Invalid SemVer tag without leading `v` fails closed before Temporal connection.
    let bad_tag = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "publish-public",
            "audiobookshelf-ios",
            "1.2.0",
        ])
        .output()
        .unwrap();
    assert!(!bad_tag.status.success());
    let stderr = String::from_utf8_lossy(&bad_tag.stderr);
    assert!(
        stderr.contains("vMAJOR.MINOR.PATCH") || stderr.contains("SemVer"),
        "expected SemVer validation error, got: {stderr}"
    );

    // 2. Project with no `public_release` repo configured fails closed.
    let no_public = Command::new(TSF_BIN)
        .args([
            "ctl",
            "project",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "publish-public",
            "internal-only",
            "v1.2.0",
        ])
        .output()
        .unwrap();
    assert!(!no_public.status.success());
    let stderr2 = String::from_utf8_lossy(&no_public.stderr);
    assert!(
        stderr2.contains("public_release"),
        "expected missing public_release error, got: {stderr2}"
    );
}

#[tokio::test]
async fn ctl_project_publish_public_dispatches_release_workflow_with_positional_and_flag_tag() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    fs::write(state_dir.join("projects.toml"), sample_projects_toml()).unwrap();

    let temporal_port = pick_free_port();
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .port(temporal_port)
            .build(),
    )
    .await
    .expect("start local Temporal");
    let client = env.client().clone();
    let addr = format!("http://127.0.0.1:{temporal_port}");

    // 1. Positional `<vX.Y.Z>`: `tsf ctl project publish-public audiobookshelf-ios v1.2.0`
    let sd1 = state_dir.clone();
    let addr1 = addr.clone();
    let out1 = tokio::task::spawn_blocking(move || {
        Command::new(TSF_BIN)
            .args([
                "ctl",
                "project",
                "--state-dir",
                sd1.to_str().unwrap(),
                "publish-public",
                "audiobookshelf-ios",
                "v1.2.0",
                "--address",
                &addr1,
                "--namespace",
                "factory",
                "--json",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        out1.status.success(),
        "positional publish-public failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out1.stdout),
        String::from_utf8_lossy(&out1.stderr)
    );
    let report1: Value = serde_json::from_slice(&out1.stdout).unwrap();
    assert_eq!(report1["project_id"], "audiobookshelf-ios");
    assert_eq!(report1["primary_repo"], "mikeacjones/audiobookshelf-ios");
    assert_eq!(report1["public_release_repo"], "mikeacjones/SpokenShelf");
    assert_eq!(report1["tag"], "v1.2.0");
    assert_eq!(
        report1["workflow_id"],
        "workitem/mikeacjones/audiobookshelf-ios/release/v1.2.0"
    );

    let h1 = client.get_workflow_handle::<WorkItemWorkflow>(
        "workitem/mikeacjones/audiobookshelf-ios/release/v1.2.0",
    );
    let desc1 = h1.describe(Default::default()).await.expect("workflow v1.2.0 exists");
    assert!(desc1.raw_description.workflow_execution_info.is_some());

    // 2. `--tag <vX.Y.Z>` flag form: `tsf ctl project publish-public audiobookshelf-ios --tag v1.2.1`
    let sd2 = state_dir.clone();
    let addr2 = addr.clone();
    let out2 = tokio::task::spawn_blocking(move || {
        Command::new(TSF_BIN)
            .args([
                "ctl",
                "project",
                "--state-dir",
                sd2.to_str().unwrap(),
                "publish-public",
                "audiobookshelf-ios",
                "--tag",
                "v1.2.1",
                "--address",
                &addr2,
                "--namespace",
                "factory",
                "--json",
            ])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        out2.status.success(),
        "--tag publish-public failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out2.stdout),
        String::from_utf8_lossy(&out2.stderr)
    );
    let report2: Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(report2["tag"], "v1.2.1");
    assert_eq!(
        report2["workflow_id"],
        "workitem/mikeacjones/audiobookshelf-ios/release/v1.2.1"
    );

    let h2 = client.get_workflow_handle::<WorkItemWorkflow>(
        "workitem/mikeacjones/audiobookshelf-ios/release/v1.2.1",
    );
    let desc2 = h2.describe(Default::default()).await.expect("workflow v1.2.1 exists");
    assert!(desc2.raw_description.workflow_execution_info.is_some());

    let _ = (WorkItemKind::PublicRelease, WorkflowQueryOptions::default());
    env.shutdown().await.unwrap();
}
