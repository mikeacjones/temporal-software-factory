use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::{post, put};
use axum::{Json, Router};
use rmcp::ServiceExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tsf_adapters::github::{GitHubAppClient, HumanSurface};
use tsf_adapters::github_automerge::{
    SquashMergePullRequestOutcome, SquashMergePullRequestRequest,
};
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::mcp_broker::{
    BrokerContextData, ContextItem, GuestFileReader, GuestGitValidation, GuestProposalValidator,
    HostMcpBroker, HostMcpBrokerConfig,
};
use tsf_adapters::stage_home::{
    build_agy_workspace_mcp_json_for_stage2, build_claude_mcp_json_for_stage2,
};
use tsf_policy::adversarial::{
    READ_ONLY_PLAYWRIGHT_MCP_TOOLS, READ_ONLY_SIMULATOR_MCP_TOOLS, Stage2UiRuntimeToolGrant,
};
use tsf_policy::config::{AutonomyMode, GitHubAppConfig, RepoConfig, RunnerPool};
use tsf_policy::contract::VerificationContract;
use tsf_policy::id::RunId;
use tsf_policy::mcp::{AgentTaskRole, ChangeKind};
use tsf_policy::readiness::{
    AUTONOMY_CIRCUIT_BREAKER_WINDOW, AutonomyCircuitBreakerInput, AutonomyCircuitBreakerReason,
    evaluate_autonomy_circuit_breaker,
};

fn generate_test_rsa_pem() -> Vec<u8> {
    let dir = TempDir::new().unwrap();
    let priv_path = dir.path().join("app.pem");
    let status = Command::new("/usr/bin/openssl")
        .args(["genrsa", "-out", priv_path.to_str().unwrap(), "2048"])
        .status()
        .expect("openssl genrsa");
    assert!(status.success());
    std::fs::read(&priv_path).unwrap()
}

#[derive(Default)]
struct MockAutomergeState {
    next_status: u16,
    next_body: Value,
    recorded_merge_bodies: Vec<Value>,
}

#[tokio::test]
async fn github_automerge_client_executes_squash_merge_with_sha_guard_and_maps_conflict_vs_sha_mismatch()
 {
    let state = Arc::new(Mutex::new(MockAutomergeState {
        next_status: 200,
        next_body: json!({
            "sha": "merged9999aaaa",
            "merged": true,
            "message": "Pull Request successfully merged"
        }),
        recorded_merge_bodies: Vec::new(),
    }));

    let app = Router::new()
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_automerge_token",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{num}/merge",
            put(
                |State(st): State<Arc<Mutex<MockAutomergeState>>>,
                 AxumPath((_o, _r, _num)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    g.recorded_merge_bodies.push(body);
                    let status = StatusCode::from_u16(g.next_status).unwrap();
                    (status, Json(g.next_body.clone()))
                },
            ),
        )
        .with_state(Arc::clone(&state));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _srv = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let secrets = Arc::new(InMemorySecretStore::default());
    secrets
        .set_secret("gh-app-pem", &generate_test_rsa_pem())
        .unwrap();
    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".to_string(),
        GitHubAppConfig {
            app_id: 901,
            app_slug: "tsf-factory".to_string(),
            installation_id: 77,
            private_key_keychain_account: "gh-app-pem".to_string(),
            webhook_secret_keychain_account: "gh-hook-sec".to_string(),
        },
    );
    let client = GitHubAppClient::new(apps, secrets)
        .unwrap()
        .with_api_base_url(format!("http://{addr}"));

    // 1. 200 OK -> Merged with strict merge_method: "squash" and sha guard.
    let res1 = client
        .merge_pull_request_squash(
            "mikeacjones",
            "demo",
            52,
            &SquashMergePullRequestRequest {
                sha: "head11112222".to_string(),
                commit_title: Some("feat: add timer (#52)".to_string()),
                commit_message: None,
                merge_method: None,
                include_workflows_write: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        res1,
        SquashMergePullRequestOutcome::Merged {
            sha: "merged9999aaaa".to_string(),
            message: "Pull Request successfully merged".to_string(),
        }
    );
    {
        let g = state.lock().unwrap();
        assert_eq!(g.recorded_merge_bodies.len(), 1);
        assert_eq!(g.recorded_merge_bodies[0]["merge_method"], "rebase");
        assert_eq!(g.recorded_merge_bodies[0]["sha"], "head11112222");
        assert!(g.recorded_merge_bodies[0].get("commit_title").is_none());
    }

    // 2. 405 Method Not Allowed -> NotMergeable (conflict or branch protection).
    {
        let mut g = state.lock().unwrap();
        g.next_status = 405;
        g.next_body = json!({ "message": "Pull Request is not mergeable" });
    }
    let res2 = client
        .merge_pull_request_squash(
            "mikeacjones",
            "demo",
            52,
            &SquashMergePullRequestRequest {
                sha: "head11112222".to_string(),
                commit_title: None,
                commit_message: None,
                merge_method: None,
                include_workflows_write: false,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        res2,
        SquashMergePullRequestOutcome::NotMergeable { status: 405, .. }
    ));

    // 3. 409 Head branch modified -> HeadShaMismatch (superseded SHA).
    {
        let mut g = state.lock().unwrap();
        g.next_status = 409;
        g.next_body = json!({
            "message": "Head branch was modified. Review and try the merge again."
        });
    }
    let res3 = client
        .merge_pull_request_squash(
            "mikeacjones",
            "demo",
            52,
            &SquashMergePullRequestRequest {
                sha: "stale0000".to_string(),
                commit_title: None,
                commit_message: None,
                merge_method: None,
                include_workflows_write: false,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        res3,
        SquashMergePullRequestOutcome::HeadShaMismatch { status: 409, .. }
    ));

    // 4. Explicit merge_method = Rebase omits commit_title/commit_message and sends "rebase" (#76).
    {
        let mut g = state.lock().unwrap();
        g.next_status = 200;
        g.next_body = json!({ "sha": "rebased1111", "merged": true, "message": "Rebased" });
    }
    let res_rebase = client
        .merge_pull_request_squash(
            "mikeacjones",
            "demo",
            52,
            &SquashMergePullRequestRequest {
                sha: "head_rebase".to_string(),
                commit_title: Some("should be omitted for rebase".to_string()),
                commit_message: Some("body omitted".to_string()),
                merge_method: Some(tsf_policy::config::MergeMethod::Rebase),
                include_workflows_write: false,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        res_rebase,
        SquashMergePullRequestOutcome::Merged { ref sha, .. } if sha == "rebased1111"
    ));

    // 5. Explicit merge_method = Merge sends "merge" and preserves commit_title (#76).
    {
        let mut g = state.lock().unwrap();
        g.next_status = 200;
        g.next_body = json!({ "sha": "mergecommit2222", "merged": true, "message": "Merged" });
    }
    let res_merge = client
        .merge_pull_request_squash(
            "mikeacjones",
            "demo",
            52,
            &SquashMergePullRequestRequest {
                sha: "head_merge".to_string(),
                commit_title: Some("Merge PR #52".to_string()),
                commit_message: None,
                merge_method: Some(tsf_policy::config::MergeMethod::Merge),
                include_workflows_write: false,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        res_merge,
        SquashMergePullRequestOutcome::Merged { ref sha, .. } if sha == "mergecommit2222"
    ));

    // 6. Explicit merge_method = Squash sends "squash" (#76).
    {
        let mut g = state.lock().unwrap();
        g.next_status = 200;
        g.next_body = json!({ "sha": "squash3333", "merged": true, "message": "Squashed" });
    }
    let _ = client
        .merge_pull_request_squash(
            "mikeacjones",
            "demo",
            52,
            &SquashMergePullRequestRequest {
                sha: "head_squash".to_string(),
                commit_title: Some("feat: opt-in squash".to_string()),
                commit_message: None,
                merge_method: Some(tsf_policy::config::MergeMethod::Squash),
                include_workflows_write: false,
            },
        )
        .await
        .unwrap();

    {
        let g = state.lock().unwrap();
        let rebase_body = &g.recorded_merge_bodies[3];
        assert_eq!(rebase_body["merge_method"], "rebase");
        assert_eq!(rebase_body["sha"], "head_rebase");
        assert!(rebase_body.get("commit_title").is_none());
        assert!(rebase_body.get("commit_message").is_none());

        let merge_body = &g.recorded_merge_bodies[4];
        assert_eq!(merge_body["merge_method"], "merge");
        assert_eq!(merge_body["sha"], "head_merge");
        assert_eq!(merge_body["commit_title"], "Merge PR #52");

        let squash_body = &g.recorded_merge_bodies[5];
        assert_eq!(squash_body["merge_method"], "squash");
        assert_eq!(squash_body["sha"], "head_squash");
        assert_eq!(squash_body["commit_title"], "feat: opt-in squash");
    }
}

#[tokio::test]
async fn github_automerge_rebase_falls_back_to_strict_fast_forward_on_signed_commit_405() {
    use axum::routing::{get, patch};

    #[derive(Default)]
    struct MockFastForwardState {
        pr_state: String,
        pr_head_sha: String,
        ff_status: u16,
        ff_body: Value,
        recorded_ff_patches: Vec<(String, Value)>,
        recorded_deleted_refs: Vec<String>,
    }

    let state = Arc::new(Mutex::new(MockFastForwardState {
        pr_state: "open".to_string(),
        pr_head_sha: "signed_head_1111".to_string(),
        ff_status: 200,
        ff_body: json!({ "ref": "refs/heads/main", "object": { "sha": "signed_head_1111" } }),
        recorded_ff_patches: Vec::new(),
        recorded_deleted_refs: Vec::new(),
    }));

    let app = Router::new()
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_automerge_ff_token",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{num}/merge",
            put(|| async {
                (
                    StatusCode::METHOD_NOT_ALLOWED,
                    Json(json!({
                        "message": "Base branch requires signed commits. Rebase merges cannot be automatically signed by GitHub"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{num}",
            get(|State(st): State<Arc<Mutex<MockFastForwardState>>>| async move {
                let g = st.lock().unwrap();
                (
                    StatusCode::OK,
                    Json(json!({
                        "state": g.pr_state,
                        "head": { "ref": "feat/core-bridge", "sha": g.pr_head_sha },
                        "base": { "ref": "main", "sha": "base_0000" }
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/git/refs/heads/{*ref_name}",
            patch(
                |State(st): State<Arc<Mutex<MockFastForwardState>>>,
                 AxumPath((_o, _r, ref_name)): AxumPath<(String, String, String)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    g.recorded_ff_patches.push((ref_name, body));
                    let status = StatusCode::from_u16(g.ff_status).unwrap();
                    (status, Json(g.ff_body.clone()))
                },
            )
            .delete(
                |State(st): State<Arc<Mutex<MockFastForwardState>>>,
                 AxumPath((_o, _r, ref_name)): AxumPath<(String, String, String)>| async move {
                    st.lock().unwrap().recorded_deleted_refs.push(ref_name);
                    StatusCode::NO_CONTENT
                },
            ),
        )
        .with_state(Arc::clone(&state));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let _srv = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let secrets = Arc::new(InMemorySecretStore::default());
    secrets
        .set_secret("gh-app-pem", &generate_test_rsa_pem())
        .unwrap();
    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".to_string(),
        GitHubAppConfig {
            app_id: 901,
            app_slug: "tsf-factory".to_string(),
            installation_id: 77,
            private_key_keychain_account: "gh-app-pem".to_string(),
            webhook_secret_keychain_account: "gh-hook-sec".to_string(),
        },
    );
    let client = GitHubAppClient::new(apps, secrets)
        .unwrap()
        .with_api_base_url(format!("http://{addr}"));

    // 1. Happy path: 405 signed-commit rebase refusal -> GET PR -> PATCH refs/heads/main (force=false) -> Merged + head branch deleted.
    let res1 = client
        .merge_pull_request_squash(
            "mikeacjones",
            "temporal-sdk-blood",
            31,
            &SquashMergePullRequestRequest {
                sha: "signed_head_1111".to_string(),
                commit_title: None,
                commit_message: None,
                merge_method: Some(tsf_policy::config::MergeMethod::Rebase),
                include_workflows_write: false,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        res1,
        SquashMergePullRequestOutcome::Merged { ref sha, .. } if sha == "signed_head_1111"
    ));
    {
        let g = state.lock().unwrap();
        assert_eq!(g.recorded_ff_patches.len(), 1);
        assert_eq!(g.recorded_ff_patches[0].0, "main");
        assert_eq!(g.recorded_ff_patches[0].1["sha"], "signed_head_1111");
        assert_eq!(g.recorded_ff_patches[0].1["force"], false);
        assert_eq!(g.recorded_deleted_refs, vec!["feat/core-bridge".to_string()]);
    }

    // 2. Race guard: head moved before PATCH -> HeadShaMismatch without issuing PATCH.
    {
        let mut g = state.lock().unwrap();
        g.pr_head_sha = "newer_head_2222".to_string();
    }
    let res2 = client
        .merge_pull_request_squash(
            "mikeacjones",
            "temporal-sdk-blood",
            31,
            &SquashMergePullRequestRequest {
                sha: "signed_head_1111".to_string(),
                commit_title: None,
                commit_message: None,
                merge_method: Some(tsf_policy::config::MergeMethod::Rebase),
                include_workflows_write: false,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        res2,
        SquashMergePullRequestOutcome::HeadShaMismatch { status: 409, .. }
    ));
    assert_eq!(state.lock().unwrap().recorded_ff_patches.len(), 1);

    // 3. Base advanced (not a fast-forward): PATCH 422 -> NotMergeable -> triggers rebase rework cleanly.
    {
        let mut g = state.lock().unwrap();
        g.pr_head_sha = "signed_head_1111".to_string();
        g.ff_status = 422;
        g.ff_body = json!({ "message": "Update is not a fast forward" });
    }
    let res3 = client
        .merge_pull_request_squash(
            "mikeacjones",
            "temporal-sdk-blood",
            31,
            &SquashMergePullRequestRequest {
                sha: "signed_head_1111".to_string(),
                commit_title: None,
                commit_message: None,
                merge_method: Some(tsf_policy::config::MergeMethod::Rebase),
                include_workflows_write: false,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        res3,
        SquashMergePullRequestOutcome::NotMergeable { status: 422, ref message }
            if message.contains("not a fast forward")
    ));
}

#[test]
fn stage2_mcp_config_grants_strictly_read_only_ui_runtime_tools_and_omits_uninstalled_playwright() {
    // 1. Non-UI diff on macOS Xcode -> NO mobilebuildmcp and NO playwright!
    let claude_none = build_claude_mcp_json_for_stage2(
        RunnerPool::MacosXcode,
        Stage2UiRuntimeToolGrant::None,
        true,
    );
    let parsed_none: Value = serde_json::from_str(&claude_none).unwrap();
    assert!(parsed_none["mcpServers"]["tsf"].is_object());
    assert!(parsed_none["mcpServers"].get("mobilebuildmcp").is_none());
    assert!(parsed_none["mcpServers"].get("playwright").is_none());

    // 2. UI diff on macOS Xcode -> mobilebuildmcp with read-only allowlist & telemetry disabled.
    let claude_sim = build_claude_mcp_json_for_stage2(
        RunnerPool::MacosXcode,
        Stage2UiRuntimeToolGrant::SimulatorReadOnly,
        false,
    );
    let parsed_sim: Value = serde_json::from_str(&claude_sim).unwrap();
    let sim_srv = &parsed_sim["mcpServers"]["mobilebuildmcp"];
    assert_eq!(sim_srv["env"]["MOBILEBUILDMCP_DISABLE_TELEMETRY"], "1");
    assert_eq!(sim_srv["env"]["MOBILEBUILDMCP_SENTRY_DISABLED"], "1");
    assert_eq!(sim_srv["env"]["MOBILEBUILDMCP_READ_ONLY"], "1");
    let sim_tools: Vec<&str> = sim_srv["allowedTools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(sim_tools, READ_ONLY_SIMULATOR_MCP_TOOLS);

    // 3. UI diff on Linux with playwright-mcp installed -> headless isolated playwright with read-only allowlist.
    let agy_pw = build_agy_workspace_mcp_json_for_stage2(
        RunnerPool::LinuxStandard,
        Stage2UiRuntimeToolGrant::PlaywrightReadOnly,
        true,
    );
    let parsed_pw: Value = serde_json::from_str(&agy_pw).unwrap();
    let pw_srv = &parsed_pw["mcpServers"]["playwright"];
    assert_eq!(pw_srv["command"], "playwright-mcp");
    let pw_tools: Vec<&str> = pw_srv["allowedTools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(pw_tools, READ_ONLY_PLAYWRIGHT_MCP_TOOLS);

    // 4. UI diff on Linux when playwright-mcp binary is absent -> omitted cleanly to prevent Claude mcp_server_errors.
    let claude_pw_missing = build_claude_mcp_json_for_stage2(
        RunnerPool::LinuxStandard,
        Stage2UiRuntimeToolGrant::PlaywrightReadOnly,
        false,
    );
    let parsed_pw_missing: Value = serde_json::from_str(&claude_pw_missing).unwrap();
    assert!(parsed_pw_missing["mcpServers"].get("playwright").is_none());
}

#[test]
fn ledger_deduplicates_autonomous_and_webhook_merges_and_tracks_rolling_5_circuit_breaker_outcomes()
{
    let ledger = RunsLedger::open_in_memory().unwrap();

    // Synchronous automerge records delivery merge; subsequent GitHub pull_request.closed webhook
    // calling record_merged_delivery_pr for the same workitem MUST NOT double-count!
    let r1 = ledger
        .record_merged_delivery_pr(
            "demo",
            "workitem/mikeacjones/demo/issue/10",
            101,
            true,
            1_000,
        )
        .unwrap();
    assert_eq!(r1.merged_delivery_prs, 1);
    let r1_dup = ledger
        .record_merged_delivery_pr(
            "demo",
            "workitem/mikeacjones/demo/issue/10",
            101,
            true,
            1_005,
        )
        .unwrap();
    assert_eq!(
        r1_dup.merged_delivery_prs, 1,
        "webhook echo of an already-automerged workitem must be idempotent"
    );

    // Record 4 more distinct workitem outcomes across rolling window of 5:
    // #10: merged (true)
    // #11: ReworkCapReached (false)
    // #12: merged (true)
    // #13: merged (true)
    // #14: ReworkCapReached (false) -> 2 failures in rolling 5 -> trips Breaker #3!
    let after_11 = ledger
        .record_autonomy_workitem_failure(
            "demo",
            "workitem/mikeacjones/demo/issue/11",
            1,
            "ReworkCapReached",
            "3 rework attempts exhausted",
            2_000,
        )
        .unwrap();
    assert_eq!(after_11, vec![true, false]);

    ledger
        .record_merged_delivery_pr(
            "demo",
            "workitem/mikeacjones/demo/issue/12",
            102,
            true,
            3_000,
        )
        .unwrap();
    ledger
        .record_merged_delivery_pr(
            "demo",
            "workitem/mikeacjones/demo/issue/13",
            103,
            true,
            4_000,
        )
        .unwrap();

    let before_second_fail = ledger
        .query_trailing_autonomy_workitem_outcomes("demo", AUTONOMY_CIRCUIT_BREAKER_WINDOW)
        .unwrap();
    assert_eq!(before_second_fail, vec![true, false, true, true]);
    assert_eq!(
        evaluate_autonomy_circuit_breaker(&AutonomyCircuitBreakerInput {
            autonomy_mode: AutonomyMode::AutonomousSquash,
            post_merge_base_broken_detail: None,
            human_revert_commit: None,
            rolling_workitem_outcomes: &before_second_fail,
            triggering_workitem_id: Some("workitem/mikeacjones/demo/issue/13".into()),
        }),
        None
    );

    let after_14 = ledger
        .record_autonomy_workitem_failure(
            "demo",
            "workitem/mikeacjones/demo/issue/14",
            1,
            "ReworkCapReached",
            "conflict rework failed",
            5_000,
        )
        .unwrap();
    assert_eq!(after_14, vec![true, false, true, true, false]);
    assert_eq!(
        evaluate_autonomy_circuit_breaker(&AutonomyCircuitBreakerInput {
            autonomy_mode: AutonomyMode::AutonomousSquash,
            post_merge_base_broken_detail: None,
            human_revert_commit: None,
            rolling_workitem_outcomes: &after_14,
            triggering_workitem_id: Some("workitem/mikeacjones/demo/issue/14".into()),
        }),
        Some(
            AutonomyCircuitBreakerReason::RollingFailureThresholdExceeded {
                recent_failures: 2,
                window_size: 5,
                triggering_workitem_id: Some("workitem/mikeacjones/demo/issue/14".into()),
            }
        )
    );
    assert!(
        ledger.list_events_after(0, 50).unwrap().is_empty(),
        "rolling merge/revert/autonomy outcomes must live in project_rollups.rolling_outcomes_json without polluting events.block_schema"
    );
    let bad_ev = ledger.append_event(&tsf_adapters::ledger::EventInsert {
        project_id: "demo".into(),
        channel_path: "demo/tickets".into(),
        thread_id: "t1".into(),
        workitem_id: None,
        run_ulid: None,
        block_schema: "clarification-request@1".into(),
        actionable: true,
        prompt_rev: Some(1),
        issue_body_sha256: Some("abc".into()),
        payload_json: "{}".into(),
        created_at_ms: 6_000,
    });
    assert!(
        bad_ev.is_err(),
        "RunsLedger::append_event must reject block_schema outside the 9 Spec §1.6 schemas"
    );
}

struct NoopGuestFiles;

impl GuestFileReader for NoopGuestFiles {
    fn read_guest_file<'a>(
        &'a self,
        guest_path: &'a str,
        _max_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + 'a>> {
        Box::pin(async move { Err(format!("not found: {guest_path}")) })
    }
}

struct CleanProbeGitValidator;

impl GuestProposalValidator for CleanProbeGitValidator {
    fn validate_git_state<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<GuestGitValidation, String>> + Send + 'a>> {
        Box::pin(async {
            Ok(GuestGitValidation {
                working_tree_clean: false,
                dirty_files: vec!["tests/adversarial_probe_repro.rs".into()],
                has_commits_ahead_of_base: false,
                changed_paths: Vec::new(),
                modified_tsf_toml: None,
            })
        })
    }

    fn validate_review_anchor<'a>(
        &'a self,
        _repo: &'a str,
        _path: &'a str,
        _start_line: i64,
        _end_line: i64,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

async fn send_jsonrpc<W: AsyncWriteExt + Unpin, R: AsyncBufReadExt + Unpin>(
    writer: &mut W,
    reader: &mut R,
    msg: Value,
) -> Value {
    let mut line = serde_json::to_string(&msg).unwrap();
    line.push('\n');
    writer.write_all(line.as_bytes()).await.unwrap();
    writer.flush().await.unwrap();
    let mut resp_line = String::new();
    let n = reader.read_line(&mut resp_line).await.unwrap();
    assert!(n > 0, "expected JSON-RPC response line");
    serde_json::from_str(&resp_line).unwrap()
}

#[tokio::test]
async fn stage2_cold_mcp_broker_returns_permission_denied_on_blackboard_and_agent_prose_and_accepts_counterexample_without_commits()
 {
    let tmp = TempDir::new().unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));

    let broker = HostMcpBroker::new(HostMcpBrokerConfig {
        run_id: RunId::from_parts(1_765_400_100_000, 2),
        project_id: "demo".into(),
        role: AgentTaskRole::AdversarialVerify,
        state_dir: tmp.path().to_path_buf(),
        max_screenshots: 4,
        immutable_globs: Vec::new(),
        ledger,
        context_data: BrokerContextData {
            issue_comments: vec![ContextItem {
                id: "c1".into(),
                summary: "Human comment: negative values must clamp to 0.".into(),
                unresolved: false,
            }],
            pr_prose: vec![ContextItem {
                id: "p1".into(),
                summary: "SECRET_IMPLEMENTER_SELF_REPORT".into(),
                unresolved: false,
            }],
            prior_attempts: vec![ContextItem {
                id: "a1".into(),
                summary: "Prior attempt notes".into(),
                unresolved: false,
            }],
            pr_threads: vec![ContextItem {
                id: "t1".into(),
                summary: "Thread note".into(),
                unresolved: true,
            }],
            ..Default::default()
        },
        guest_files: Arc::new(NoopGuestFiles),
        proposal_validator: Arc::new(CleanProbeGitValidator),
        on_heartbeat: None,
    })
    .with_verification_contract(Some(VerificationContract {
        expected_change_kind: ChangeKind::Bugfix,
        verifications: Vec::new(),
        must_touch_globs: vec!["src/**".into()],
        must_not_modify_globs: Vec::new(),
        behavioral_criteria: vec!["Tapping Pause freezes countdown.".into()],
    }))
    .with_base_repo_policy(
        Some(
            RepoConfig::from_toml_str(
                r#"
version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 20
[git]
base_branch = "main"
branch_prefix = "tsf/"
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "cargo test"
"#,
            )
            .unwrap(),
        ),
        AutonomyMode::AutonomousSquash,
    );

    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let broker_srv = broker.clone();
    let _srv = tokio::spawn(async move {
        let running = broker_srv.serve(server_io).await.unwrap();
        let _ = running.waiting().await;
    });

    let (client_r, mut client_w) = tokio::io::split(client_io);
    let mut client_r = BufReader::new(client_r);

    let _ = send_jsonrpc(
        &mut client_w,
        &mut client_r,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2026-07-28",
                "capabilities": {},
                "clientInfo": { "name": "stage2-probe", "version": "1.0" }
            }
        }),
    )
    .await;
    let mut notif =
        serde_json::to_string(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
            .unwrap();
    notif.push('\n');
    client_w.write_all(notif.as_bytes()).await.unwrap();

    // Cold read barrier: discoveries, ci_health, pr_threads all return PermissionDenied!
    for (idx, forbidden_stream) in ["discoveries", "ci_health", "pr_threads"]
        .iter()
        .enumerate()
    {
        let resp = send_jsonrpc(
            &mut client_w,
            &mut client_r,
            json!({
                "jsonrpc": "2.0",
                "id": 10 + idx,
                "method": "tools/call",
                "params": {
                    "name": "get_context",
                    "arguments": {
                        "kind": forbidden_stream
                    }
                }
            }),
        )
        .await;
        let err_text = resp["error"]["message"]
            .as_str()
            .or_else(|| resp["result"]["content"][0]["text"].as_str())
            .unwrap_or("");
        assert!(
            err_text.contains("PermissionDenied"),
            "expected PermissionDenied error code on {forbidden_stream}, got: {resp}"
        );
    }

    // Forbidden write/log tools (`record_discovery`, `get_check_log`, `stage_artifact`) also return PermissionDenied!
    for (idx, (tool_name, args)) in [
        (
            "record_discovery",
            json!({
                "kind": "dead_end",
                "repo": "demo",
                "paths": ["src/lib.rs"],
                "summary": "attempted blackboard write from cold brake"
            }),
        ),
        ("get_check_log", json!({ "step": "unit" })),
        (
            "stage_artifact",
            json!({
                "guest_path": "/tmp/shot.png",
                "alt": "shot"
            }),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let resp = send_jsonrpc(
            &mut client_w,
            &mut client_r,
            json!({
                "jsonrpc": "2.0",
                "id": 20 + idx,
                "method": "tools/call",
                "params": {
                    "name": tool_name,
                    "arguments": args
                }
            }),
        )
        .await;
        let err_text = resp["error"]["message"]
            .as_str()
            .or_else(|| resp["result"]["content"][0]["text"].as_str())
            .unwrap_or("");
        assert!(
            err_text.contains("PermissionDenied"),
            "expected PermissionDenied on {tool_name}, got: {resp}"
        );
    }

    // Allowed stream: human issue_comments succeeds.
    let ok_comments = send_jsonrpc(
        &mut client_w,
        &mut client_r,
        json!({
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": {
                "name": "get_context",
                "arguments": {
                    "kind": "issue_comments"
                }
            }
        }),
    )
    .await;
    assert_ne!(ok_comments["result"]["isError"], Value::Bool(true));

    // Submitting CounterexampleFound succeeds EVEN WITH dirty probe files and zero git commits!
    let submit = send_jsonrpc(
        &mut client_w,
        &mut client_r,
        json!({
            "jsonrpc": "2.0",
            "id": 40,
            "method": "tools/call",
            "params": {
                "name": "submit_proposal",
                "arguments": {
                    "proposal": {
                        "kind": "adversarial_probe_result",
                        "outcome": "counterexample_found",
                        "test_diff": "+#[test] fn pause_freezes_timer() { assert_eq!(t.remaining(), 60); }",
                        "failing_step": "playwright: tap Pause button",
                        "failure_excerpt": "Pause button rendered in DOM without onClick handler; countdown continued to 58s."
                    }
                }
            }
        }),
    )
    .await;
    assert_ne!(
        submit["result"]["isError"],
        Value::Bool(true),
        "Stage-2 probe proposal must be accepted without git commits: {submit}"
    );
    assert!(broker.accepted_proposal().is_some());
}

#[test]
fn write_projects_toml_atomic_enforces_0600_mode_and_flock_lockfile() {
    use std::os::unix::fs::PermissionsExt as _;
    use tsf_adapters::github_inception::write_projects_toml_atomic;
    use tsf_policy::config::ProjectsConfig;
    use tsf_policy::inception::{InceptionOwner, build_inception_project_entry};

    let tmp = std::env::temp_dir().join(format!(
        "tsf-projects-atomic-{}-{}",
        std::process::id(),
        tsf_adapters::time::current_unix_ms()
    ));
    let _ = std::fs::remove_dir_all(&tmp);

    let mut cfg = ProjectsConfig {
        version: 1,
        projects: Vec::new(),
    };
    cfg.upsert_project(build_inception_project_entry(
        InceptionOwner::Mikeacjones,
        "demo-flock",
    ))
    .unwrap();

    let written_path = write_projects_toml_atomic(&tmp, &cfg).expect("atomic projects.toml write");
    assert_eq!(written_path, tmp.join("projects.toml"));
    assert!(
        tmp.join(".projects.toml.lock").exists(),
        "shared atomic writer must coordinate through .projects.toml.lock"
    );
    let mode = std::fs::metadata(&written_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "projects.toml must be written with 0600 mode");

    let roundtrip =
        ProjectsConfig::from_toml_str(&std::fs::read_to_string(&written_path).unwrap()).unwrap();
    assert_eq!(roundtrip.projects.len(), 1);
    assert_eq!(roundtrip.projects[0].project_id, "demo-flock");

    let _ = std::fs::remove_dir_all(&tmp);
}
