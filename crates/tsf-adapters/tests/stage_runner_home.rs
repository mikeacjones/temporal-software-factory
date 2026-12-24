use std::fs;
use std::future::Future;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::Value;
use tempfile::TempDir;
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::stage_home::{
    AgyUsageRunner, CLAUDE_OAUTH_KEYCHAIN_ACCOUNT, StageRunnerHomeRequest,
    build_agy_workspace_hooks_json, build_agy_workspace_mcp_json, build_claude_mcp_json,
    build_claude_settings_json, build_claude_settings_json_for_hooks_path, preflight_agy_quota,
    stage_runner_home,
};
use tsf_policy::harness::{HarnessKind, QuotaPool, QuotaReserves};
use tsf_policy::id::RunId;

struct MockAgyUsageRunner {
    payload: String,
    active_calls: AtomicUsize,
    max_concurrent: AtomicUsize,
    total_calls: AtomicUsize,
}

impl MockAgyUsageRunner {
    fn new(payload: impl Into<String>) -> Self {
        Self {
            payload: payload.into(),
            active_calls: AtomicUsize::new(0),
            max_concurrent: AtomicUsize::new(0),
            total_calls: AtomicUsize::new(0),
        }
    }
}

impl AgyUsageRunner for MockAgyUsageRunner {
    fn run_usage_json<'a>(
        &'a self,
        _auth_dir: &'a std::path::Path,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
        Box::pin(async move {
            let cur = self.active_calls.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_concurrent.fetch_max(cur, Ordering::SeqCst);
            self.total_calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            self.active_calls.fetch_sub(1, Ordering::SeqCst);
            Ok(self.payload.clone())
        })
    }
}

#[tokio::test]
async fn stage_runner_home_dereferences_symlinks_discovers_plugins_and_wipes_on_drop() {
    let tmp = TempDir::new().unwrap();
    let host_home = tmp.path().join("host-home");
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");

    // External skill source linked via symlink into ~/.claude/skills & ~/.gemini/config/skills
    let real_skill_dir = tmp.path().join("external-skills").join("tdd");
    fs::create_dir_all(real_skill_dir.join(".git")).unwrap();
    fs::create_dir_all(real_skill_dir.join("node_modules").join("junk")).unwrap();
    fs::write(real_skill_dir.join("SKILL.md"), "# TDD skill\n").unwrap();
    fs::write(real_skill_dir.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(
        real_skill_dir.join("node_modules").join("junk").join("a.js"),
        "junk",
    )
    .unwrap();

    fs::create_dir_all(host_home.join(".claude").join("skills")).unwrap();
    fs::create_dir_all(host_home.join(".claude").join("rules")).unwrap();
    fs::create_dir_all(host_home.join(".claude").join("agents")).unwrap();
    fs::create_dir_all(host_home.join(".claude").join("commands")).unwrap();
    symlink(
        &real_skill_dir,
        host_home.join(".claude").join("skills").join("tdd"),
    )
    .unwrap();
    fs::write(host_home.join(".claude").join("rules").join("r.md"), "rule").unwrap();
    fs::write(
        host_home.join(".claude").join("agents").join("reviewer.md"),
        "agent",
    )
    .unwrap();
    fs::write(
        host_home.join(".claude").join("commands").join("cmd.md"),
        "cmd",
    )
    .unwrap();

    // Host plugin cache + host-path-hardcoded JSON files that MUST NOT be staged!
    let plugin_ver_dir = host_home
        .join(".claude")
        .join("plugins")
        .join("cache")
        .join("acme")
        .join("my-plugin")
        .join("1.2.3");
    fs::create_dir_all(plugin_ver_dir.join(".claude-plugin")).unwrap();
    fs::write(
        plugin_ver_dir.join(".claude-plugin").join("plugin.json"),
        r#"{"name":"my-plugin"}"#,
    )
    .unwrap();
    fs::write(
        host_home
            .join(".claude")
            .join("plugins")
            .join("installed_plugins.json"),
        r#"{"path":"/Users/operator/hardcoded"}"#,
    )
    .unwrap();
    fs::write(
        host_home
            .join(".claude")
            .join("plugins")
            .join("known_marketplaces.json"),
        r#"{"path":"/Users/operator/hardcoded"}"#,
    )
    .unwrap();
    fs::create_dir_all(
        host_home
            .join(".claude")
            .join("plugins")
            .join("marketplaces")
            .join("big-repo"),
    )
    .unwrap();

    // Gemini skills symlink
    fs::create_dir_all(host_home.join(".gemini").join("config").join("skills")).unwrap();
    symlink(
        &real_skill_dir,
        host_home
            .join(".gemini")
            .join("config")
            .join("skills")
            .join("tdd"),
    )
    .unwrap();

    // Keychain secret for Claude
    let secrets = InMemorySecretStore::new();
    secrets
        .set_secret(CLAUDE_OAUTH_KEYCHAIN_ACCOUNT, b"sk-ant-oat01-test-token")
        .unwrap();

    let run_id = RunId::from_parts(1_765_300_000_000, 10);
    let staged_root;
    {
        let staged = stage_runner_home(&StageRunnerHomeRequest {
            run_id,
            harness: HarnessKind::Claude,
            host_home_dir: host_home.clone(),
            state_dir: state_dir.clone(),
            cache_dir: cache_dir.clone(),
            secret_store: Some(&secrets),
            system_prompt: "You are implementing issue #1.".into(),
        })
        .expect("stage claude runner home");

        staged_root = staged.staging_root().to_path_buf();

        // Symlink dereferenced as real file, excluding .git and node_modules
        let staged_skill = staged
            .home_dir()
            .join(".claude")
            .join("skills")
            .join("tdd")
            .join("SKILL.md");
        assert!(staged_skill.is_file());
        assert!(
            !staged
                .home_dir()
                .join(".claude")
                .join("skills")
                .join("tdd")
                .symlink_metadata()
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            !staged
                .home_dir()
                .join(".claude")
                .join("skills")
                .join("tdd")
                .join(".git")
                .exists()
        );
        assert!(
            !staged
                .home_dir()
                .join(".claude")
                .join("skills")
                .join("tdd")
                .join("node_modules")
                .exists()
        );

        // installed_plugins.json, known_marketplaces.json, and marketplaces/ MUST NOT be copied
        assert!(
            !staged
                .home_dir()
                .join(".claude")
                .join("plugins")
                .join("installed_plugins.json")
                .exists()
        );
        assert!(
            !staged
                .home_dir()
                .join(".claude")
                .join("plugins")
                .join("known_marketplaces.json")
                .exists()
        );
        assert!(
            !staged
                .home_dir()
                .join(".claude")
                .join("plugins")
                .join("marketplaces")
                .exists()
        );

        // Discovered repeatable --plugin-dir guest path
        assert_eq!(
            staged.claude_plugin_dirs(),
            &["/home/runner/.claude/plugins/cache/acme/my-plugin/1.2.3".to_string()]
        );

        // .claude.json onboarding flag
        let dot_claude = fs::read_to_string(staged.home_dir().join(".claude.json")).unwrap();
        let dot_claude_val: Value = serde_json::from_str(&dot_claude).unwrap();
        assert_eq!(dot_claude_val["hasCompletedOnboarding"], true);

        // Keychain token loaded into Zeroizing env without leaking into files
        assert_eq!(
            staged.claude_oauth_token().map(|z| z.as_str()),
            Some("sk-ant-oat01-test-token")
        );

        // Clean synthesized settings.json has empty commit/PR attribution
        let settings: Value = serde_json::from_str(&build_claude_settings_json()).unwrap();
        assert_eq!(settings["attribution"]["commit"], "");
        assert_eq!(settings["attribution"]["pr"], "");

        // MCP config uses alwaysLoad: true and tsf-mcp-relay connect
        let mcp: Value = serde_json::from_str(&build_claude_mcp_json()).unwrap();
        assert_eq!(mcp["mcpServers"]["tsf"]["alwaysLoad"], true);
        assert_eq!(
            mcp["mcpServers"]["tsf"]["command"],
            "/usr/local/bin/tsf-mcp-relay"
        );
    }

    // Drop automatically wiped staged home directory!
    assert!(
        !staged_root.exists(),
        "staging root must be wiped immediately on Drop"
    );
}

#[tokio::test]
async fn stage_runner_home_agy_auth_serialization_quota_reserves_and_workspace_configs() {
    let tmp = TempDir::new().unwrap();
    let host_home = tmp.path().join("host-home");
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");

    // Seed factory-owned agy credentials
    let agy_auth_dir = state_dir.join("auth").join("agy-runner");
    fs::create_dir_all(&agy_auth_dir).unwrap();
    fs::write(agy_auth_dir.join("antigravity-oauth-token"), "oauth-secret").unwrap();
    fs::write(agy_auth_dir.join("credential-user-scope"), "scope-secret").unwrap();
    fs::create_dir_all(host_home.join(".gemini").join("config").join("skills")).unwrap();

    // Test mutex serialization across concurrent preflight_agy_quota calls + reserve enforcement!
    let usage_json = r#"{
        "conversation_id": "",
        "status": "SUCCESS",
        "response": "",
        "duration_seconds": 0,
        "num_turns": 0,
        "usage": {"input_tokens":0,"output_tokens":0,"thinking_tokens":0,"cache_read_tokens":0,"total_tokens":0},
        "command": {
            "name": "usage",
            "data": {
                "description": "Quota usage",
                "groups": [
                    {
                        "name": "Gemini Models",
                        "buckets": [
                            {"id": "gemini-5h", "name": "Five Hour Limit Remaining", "window": "5h", "remaining_fraction": 0.14, "reset_time": "2026-12-09T23:00:00Z"}
                        ]
                    },
                    {
                        "name": "Claude and GPT models",
                        "buckets": [
                            {"id": "3p-5h", "name": "Five Hour Limit Remaining", "window": "5h", "remaining_fraction": 0.05, "reset_time": "2026-12-09T23:30:00Z"}
                        ]
                    }
                ]
            }
        }
    }"#;
    let runner = Arc::new(MockAgyUsageRunner::new(usage_json));
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));

    let run_id = RunId::from_parts(1_765_300_000_000, 11);
    let (res1, res2) = tokio::join!(
        preflight_agy_quota(
            &state_dir,
            Some(run_id),
            runner.as_ref(),
            &ledger,
            1_765_300_000_000
        ),
        preflight_agy_quota(
            &state_dir,
            Some(run_id),
            runner.as_ref(),
            &ledger,
            1_765_300_000_000
        )
    );
    let snapshots = res1.expect("first preflight ok");
    res2.expect("second preflight ok");

    // Strictly serialized behind host mutex!
    assert_eq!(runner.max_concurrent.load(Ordering::SeqCst), 1);
    assert_eq!(runner.total_calls.load(Ordering::SeqCst), 2);

    // Recorded in RunsLedger quota_snapshots!
    {
        let g = ledger.lock().unwrap();
        let latest_gemini = g.latest_quota_snapshot("agy:gemini").unwrap().unwrap();
        assert!((latest_gemini.remaining_fraction - 0.14).abs() < 1e-6);
        let latest_3p = g.latest_quota_snapshot("agy:3p").unwrap().unwrap();
        assert!((latest_3p.remaining_fraction - 0.05).abs() < 1e-6);
    }

    // Reserve enforcement: 14% < 15% on agy:gemini -> no headroom; 5% >= 0% on agy:3p -> has headroom!
    let reserves = QuotaReserves::default();
    assert_eq!(reserves.agy_gemini_pct, 15);
    assert_eq!(reserves.claude_max_pct, 0);
    assert_eq!(reserves.agy_3p_pct, 0);
    assert!(
        !snapshots
            .get(&QuotaPool::AgyGemini)
            .unwrap()
            .has_headroom(reserves.reserve_pct_for(QuotaPool::AgyGemini))
    );
    assert!(
        snapshots
            .get(&QuotaPool::Agy3p)
            .unwrap()
            .has_headroom(reserves.reserve_pct_for(QuotaPool::Agy3p))
    );

    // Stage agy home and verify 0600 credentials + empty global mcp_config.json + .agents configs
    let staged = stage_runner_home(&StageRunnerHomeRequest {
        run_id,
        harness: HarnessKind::Agy,
        host_home_dir: host_home,
        state_dir,
        cache_dir,
        secret_store: None,
        system_prompt: "Implement feature X.".into(),
    })
    .expect("stage agy runner home");

    let tok_path = staged
        .home_dir()
        .join(".gemini")
        .join("antigravity-cli")
        .join("antigravity-oauth-token");
    assert_eq!(fs::read_to_string(&tok_path).unwrap(), "oauth-secret");
    assert_eq!(fs::metadata(&tok_path).unwrap().permissions().mode() & 0o777, 0o600);

    let scope_path = staged
        .home_dir()
        .join(".config")
        .join("antigravity")
        .join("credential-user-scope");
    assert_eq!(fs::read_to_string(&scope_path).unwrap(), "scope-secret");
    assert_eq!(fs::metadata(&scope_path).unwrap().permissions().mode() & 0o777, 0o600);

    let global_mcp: Value = serde_json::from_str(
        &fs::read_to_string(
            staged
                .home_dir()
                .join(".gemini")
                .join("config")
                .join("mcp_config.json"),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(global_mcp, serde_json::json!({"mcpServers": {}}));

    let ws_mcp: Value = serde_json::from_str(&build_agy_workspace_mcp_json()).unwrap();
    for tool in [
        "get_context",
        "get_check_log",
        "record_discovery",
        "stage_artifact",
        "submit_proposal",
    ] {
        assert_eq!(ws_mcp["mcpServers"]["tsf"]["tools"][tool]["eager"], true);
        assert_eq!(
            ws_mcp["mcpServers"]["tsf"]["tools"][tool]["background"],
            "off"
        );
    }

    let hooks_raw = build_agy_workspace_hooks_json("Implement feature X.");
    let hooks: Value = serde_json::from_str(&hooks_raw).unwrap();
    for event in ["SessionStart", "PreInvocation", "Stop"] {
        let handlers = hooks["hooks"][event]
            .as_array()
            .unwrap_or_else(|| panic!("{event} must be an array"));
        assert_eq!(handlers.len(), 1);
        assert_eq!(handlers[0]["type"], "command");
        assert!(
            handlers[0]["command"].as_str().is_some_and(|c| !c.is_empty()),
            "{event}[0] must directly specify a flat 'command' string (not nested under 'hooks')"
        );
        assert!(
            handlers[0].get("hooks").is_none(),
            "{event}[0] must use agy's flat handler schema"
        );
    }
}

#[test]
fn agy_workspace_hooks_execute_and_emit_valid_protojson_outputs() {
    use std::io::Write as _;
    use std::process::{Command, Stdio};
    use std::time::{SystemTime, UNIX_EPOCH};

    let tmp = TempDir::new().unwrap();
    let hooks_path = tmp.path().join("hooks.ndjson");
    let hooks_raw = tsf_adapters::stage_home::build_agy_workspace_hooks_json_for_hooks_path(
        "Implement feature X.",
        hooks_path.to_str().unwrap(),
    );
    let hooks: Value = serde_json::from_str(&hooks_raw).unwrap();

    let run_hook = |cmd: &str, stdin_json: &str, deadline_epoch: Option<u64>| -> Value {
        let mut child_cmd = Command::new("sh");
        child_cmd
            .args(["-c", cmd])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(dl) = deadline_epoch {
            child_cmd.env("TSF_RUN_DEADLINE_EPOCH", dl.to_string());
        } else {
            child_cmd.env_remove("TSF_RUN_DEADLINE_EPOCH");
        }
        let mut child = child_cmd.spawn().expect("spawn hook command");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(stdin_json.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "hook exited non-zero: stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        serde_json::from_str(stdout.trim())
            .unwrap_or_else(|e| panic!("invalid JSON stdout `{stdout}`: {e}"))
    };

    // 1. SessionStart emits injectSteps[].systemMessage.systemMessage
    let ss_cmd = hooks["hooks"]["SessionStart"][0]["command"]
        .as_str()
        .unwrap();
    let ss_out = run_hook(ss_cmd, r#"{"conversationId":"c-1"}"#, None);
    assert_eq!(
        ss_out["injectSteps"][0]["systemMessage"]["systemMessage"],
        "Implement feature X."
    );

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let pre_cmd = hooks["hooks"]["PreInvocation"][0]["command"]
        .as_str()
        .unwrap();

    // 2. PreInvocation well before deadline -> empty object {}
    let pre_ok = run_hook(pre_cmd, r#"{"invocationNum":0}"#, Some(now + 900));
    assert_eq!(pre_ok, serde_json::json!({}));

    // 3. PreInvocation within T-180s -> injectSteps[].systemMessage.systemMessage warning
    let pre_warn = run_hook(pre_cmd, r#"{"invocationNum":1}"#, Some(now + 120));
    let warn_text = pre_warn["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .expect("deadline warning must use injectSteps[].systemMessage.systemMessage");
    assert!(warn_text.contains("DEADLINE WARNING"));

    // 4. PreInvocation within T-30s -> injectSteps[].errorMessage.userMessage + terminationBehavior=terminate
    let pre_term = run_hook(pre_cmd, r#"{"invocationNum":2}"#, Some(now + 15));
    assert_eq!(pre_term["terminationBehavior"], "terminate");
    assert!(
        pre_term["injectSteps"][0]["errorMessage"]["userMessage"]
            .as_str()
            .is_some_and(|s| s.contains("Run deadline reached")),
        "terminate must use injectSteps[].errorMessage.userMessage: {pre_term}"
    );
    assert!(
        pre_term.get("decision").is_none(),
        "PreInvocation output must not include unknown protojson key 'decision'"
    );

    // 5. Stop emits {} and appends Stop event to hooks.ndjson
    let stop_cmd = hooks["hooks"]["Stop"][0]["command"].as_str().unwrap();
    let stop_out = run_hook(stop_cmd, r#"{"terminationReason":"NO_TOOL_CALL"}"#, None);
    assert_eq!(stop_out, serde_json::json!({}));

    let ndjson = fs::read_to_string(&hooks_path).unwrap();
    let parsed_records = tsf_adapters::harness::agy::parse_agy_hooks(&ndjson)
        .expect("written hooks.ndjson must parse cleanly with parse_agy_hooks");
    assert_eq!(parsed_records.len(), 5);
    assert_eq!(parsed_records[0].event, "SessionStart");
    assert_eq!(parsed_records[1].event, "PreInvocation");
    assert_eq!(parsed_records[4].event, "Stop");
    assert_eq!(
        parsed_records[4].termination_reason.as_deref(),
        Some("NO_TOOL_CALL")
    );
}

#[test]
fn claude_structured_output_pre_tool_use_hook_guides_submit_proposal_first() {
    use std::process::{Command, Stdio};
    use std::time::{SystemTime, UNIX_EPOCH};

    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();

    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(&repo_dir)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@local")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@local")
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?} failed: {out:?}");
    };
    run_git(&["init", "--initial-branch=main"]);
    fs::write(repo_dir.join("README.md"), "hello\n").unwrap();
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "init"]);

    let hooks_path = tmp.path().join("hooks.ndjson");
    fs::write(&hooks_path, "").unwrap();
    let settings: Value = serde_json::from_str(&build_claude_settings_json_for_hooks_path(
        hooks_path.to_str().unwrap(),
    ))
    .unwrap();

    let pre_tool_hooks = settings["hooks"]["PreToolUse"]
        .as_array()
        .expect("PreToolUse must be an array");
    let so_entry = pre_tool_hooks
        .iter()
        .find(|entry| entry["matcher"] == "StructuredOutput")
        .expect("PreToolUse must include StructuredOutput matcher");
    let guard_cmd = so_entry["hooks"][0]["command"]
        .as_str()
        .expect("StructuredOutput hook command");

    let run_hook = |env_vars: &[(&str, &str)]| {
        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg(guard_cmd)
            .current_dir(&repo_dir)
            .env_remove("TSF_REQUIRE_SUBMIT_PROPOSAL")
            .env_remove("TSF_RUN_DEADLINE_EPOCH")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in env_vars {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn hook command");
        {
            use std::io::Write;
            let stdin = child.stdin.as_mut().unwrap();
            let _ = stdin.write_all(br#"{"tool_name":"StructuredOutput"}"#);
        }
        let out = child.wait_with_output().expect("wait hook command");
        assert!(
            out.status.success(),
            "hook exited non-zero: status={:?} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).expect("UTF-8 stdout")
    };

    // 1. Unset TSF_REQUIRE_SUBMIT_PROPOSAL -> allows (empty stdout, exit 0).
    assert_eq!(run_hook(&[]).trim(), "");

    // 2. TSF_REQUIRE_SUBMIT_PROPOSAL=1 with no submit_proposal in hooks.ndjson -> denies and
    //    mentions mcp__tsf__submit_proposal AND uncommitted files when dirty!
    fs::write(repo_dir.join("dirty.rs"), "fn unfinished() {}\n").unwrap();
    let deny_dirty_out = run_hook(&[("TSF_REQUIRE_SUBMIT_PROPOSAL", "1")]);
    let deny_dirty_json: Value = serde_json::from_str(deny_dirty_out.trim())
        .unwrap_or_else(|e| panic!("expected valid JSON denial, got '{deny_dirty_out}': {e}"));
    assert_eq!(
        deny_dirty_json["hookSpecificOutput"]["hookEventName"],
        "PreToolUse"
    );
    assert_eq!(
        deny_dirty_json["hookSpecificOutput"]["permissionDecision"],
        "deny"
    );
    let reason = deny_dirty_json["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap();
    assert!(
        reason.contains("mcp__tsf__submit_proposal"),
        "denial reason must guide caller to mcp__tsf__submit_proposal: {reason}"
    );
    assert!(
        reason.contains("dirty.rs"),
        "denial reason must mention uncommitted dirty files: {reason}"
    );

    // 3. TSF_RUN_DEADLINE_EPOCH within <= 45s -> allows emergency fallback StructuredOutput!
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let near_deadline = (now_secs + 30).to_string();
    assert_eq!(
        run_hook(&[
            ("TSF_REQUIRE_SUBMIT_PROPOSAL", "1"),
            ("TSF_RUN_DEADLINE_EPOCH", &near_deadline),
        ])
        .trim(),
        "",
        "near-deadline fallback must be allowed when rem <= 45s"
    );

    // 4. Once hooks.ndjson records `"mcp__tsf__submit_proposal"` -> allows!
    fs::write(
        &hooks_path,
        "{\"hook_event_name\":\"PostToolUse\",\"tool_name\":\"mcp__tsf__submit_proposal\"}\n",
    )
    .unwrap();
    let far_deadline = (now_secs + 600).to_string();
    assert_eq!(
        run_hook(&[
            ("TSF_REQUIRE_SUBMIT_PROPOSAL", "1"),
            ("TSF_RUN_DEADLINE_EPOCH", &far_deadline),
        ])
        .trim(),
        "",
        "StructuredOutput must be allowed after mcp__tsf__submit_proposal is logged in hooks.ndjson"
    );
}

#[test]
fn stage_runner_home_agy_mirrors_host_claude_rules_dereferenced() {
    let tmp = TempDir::new().unwrap();
    let host_home = tmp.path().join("host-home");
    let state_dir = tmp.path().join("state");
    let cache_dir = tmp.path().join("cache");

    // Seed factory-owned agy credentials
    let agy_auth_dir = state_dir.join("auth").join("agy-runner");
    fs::create_dir_all(&agy_auth_dir).unwrap();
    fs::write(agy_auth_dir.join("antigravity-oauth-token"), "oauth-secret").unwrap();
    fs::write(agy_auth_dir.join("credential-user-scope"), "scope-secret").unwrap();

    // Symlinked rule file inside ~/.claude/rules (matching real host setup such as commit-pr-style.md)
    let external_rules_dir = tmp.path().join("machine-config").join("rules");
    fs::create_dir_all(&external_rules_dir).unwrap();
    let commit_rule_src = external_rules_dir.join("commit-pr-style.md");
    fs::write(&commit_rule_src, "# Commit and PR Style\nUse imperative subject.\n").unwrap();

    fs::create_dir_all(host_home.join(".claude").join("rules")).unwrap();
    symlink(
        &commit_rule_src,
        host_home
            .join(".claude")
            .join("rules")
            .join("commit-pr-style.md"),
    )
    .unwrap();
    fs::write(
        host_home.join(".claude").join("rules").join("shared-rule.md"),
        "from-claude\n",
    )
    .unwrap();

    // Optional native ~/.gemini/config/rules takes precedence on filename collision while keeping mirrored rules
    fs::create_dir_all(host_home.join(".gemini").join("config").join("rules")).unwrap();
    fs::write(
        host_home
            .join(".gemini")
            .join("config")
            .join("rules")
            .join("shared-rule.md"),
        "from-gemini\n",
    )
    .unwrap();

    let run_id = RunId::from_parts(1_765_300_000_000, 22);
    let staged = stage_runner_home(&StageRunnerHomeRequest {
        run_id,
        harness: HarnessKind::Agy,
        host_home_dir: host_home,
        state_dir: state_dir.clone(),
        cache_dir: cache_dir.clone(),
        secret_store: None,
        system_prompt: "Implement feature Y.".into(),
    })
    .expect("stage agy runner home with mirrored rules");

    let staged_commit_rule = staged
        .home_dir()
        .join(".gemini")
        .join("config")
        .join("rules")
        .join("commit-pr-style.md");
    assert!(
        staged_commit_rule.is_file(),
        "host ~/.claude/rules/commit-pr-style.md must be mirrored into agy staged home"
    );
    assert!(
        !staged_commit_rule
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink(),
        "mirrored rule file must be dereferenced as a regular file"
    );
    assert_eq!(
        fs::read_to_string(&staged_commit_rule).unwrap(),
        "# Commit and PR Style\nUse imperative subject.\n"
    );

    let staged_shared_rule = staged
        .home_dir()
        .join(".gemini")
        .join("config")
        .join("rules")
        .join("shared-rule.md");
    assert_eq!(
        fs::read_to_string(&staged_shared_rule).unwrap(),
        "from-gemini\n"
    );

    // When neither ~/.claude/rules nor ~/.gemini/config/rules exists, staging succeeds cleanly.
    let empty_host_home = tmp.path().join("empty-host-home");
    fs::create_dir_all(&empty_host_home).unwrap();
    let run_id_empty = RunId::from_parts(1_765_300_000_000, 23);
    let staged_empty = stage_runner_home(&StageRunnerHomeRequest {
        run_id: run_id_empty,
        harness: HarnessKind::Agy,
        host_home_dir: empty_host_home,
        state_dir,
        cache_dir,
        secret_store: None,
        system_prompt: "Implement feature Z.".into(),
    })
    .expect("stage agy runner home without rules");
    assert!(
        !staged_empty
            .home_dir()
            .join(".gemini")
            .join("config")
            .join("rules")
            .exists()
    );
}
