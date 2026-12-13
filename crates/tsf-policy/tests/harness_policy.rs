use std::collections::BTreeMap;

use tsf_policy::fault::{FailureBucket, FaultCode};
use tsf_policy::harness::{
    AGY_DEFAULT_AUTO_COMPACT_OVERRIDE, AGY_HEADLESS_SETTINGS_JSON, AgyInvocationSpec,
    CLAUDE_DEFAULT_AUTOCOMPACT_TOKENS, ClaudeInvocationSpec, FORBIDDEN_RUNNER_ENV_VARS,
    HarnessAvailability, HarnessKind, ModelFamily, QuotaPool, QuotaReserves, QuotaSnapshot,
    QuotaWindowSnapshot, ReasoningEffort, RoutingError, RoutingTier, build_agy_command,
    build_claude_command, select_harness, tier_candidates,
};

fn healthy_availability() -> HarnessAvailability {
    let mut quotas = BTreeMap::new();
    quotas.insert(
        QuotaPool::AgyGemini,
        QuotaSnapshot {
            pool: QuotaPool::AgyGemini,
            remaining_fraction: Some(0.82),
            windows: vec![
                QuotaWindowSnapshot {
                    id: "gemini-weekly".into(),
                    window: "weekly".into(),
                    remaining_fraction: 0.82,
                    resets_at_ms: Some(1_797_203_978_000),
                },
                QuotaWindowSnapshot {
                    id: "gemini-5h".into(),
                    window: "5h".into(),
                    remaining_fraction: 0.99,
                    resets_at_ms: Some(1_796_853_319_000),
                },
            ],
            rejected: false,
            resets_at_ms: Some(1_796_853_319_000),
            observed_at_ms: 1_796_840_000_000,
        },
    );
    quotas.insert(
        QuotaPool::ClaudeMax,
        QuotaSnapshot {
            pool: QuotaPool::ClaudeMax,
            remaining_fraction: Some(0.28),
            windows: vec![QuotaWindowSnapshot {
                id: "seven_day".into(),
                window: "seven_day".into(),
                remaining_fraction: 0.28,
                resets_at_ms: Some(1_796_799_600_000),
            }],
            rejected: false,
            resets_at_ms: Some(1_796_799_600_000),
            observed_at_ms: 1_796_840_000_000,
        },
    );
    quotas.insert(
        QuotaPool::Agy3p,
        QuotaSnapshot {
            pool: QuotaPool::Agy3p,
            remaining_fraction: Some(1.0),
            windows: vec![QuotaWindowSnapshot {
                id: "3p-weekly".into(),
                window: "weekly".into(),
                remaining_fraction: 1.0,
                resets_at_ms: None,
            }],
            rejected: false,
            resets_at_ms: None,
            observed_at_ms: 1_796_840_000_000,
        },
    );

    HarnessAvailability {
        agy_in_flight: 0,
        claude_in_flight: 0,
        max_concurrent_agy: 2,
        max_concurrent_claude: 2,
        quotas,
        reserves: QuotaReserves::default(),
    }
}

#[test]
fn routing_tiers_enumerate_exact_effort_high_fallback_chains() {
    let standard = tier_candidates(RoutingTier::Standard);
    assert_eq!(standard.len(), 3);
    assert_eq!(
        standard
            .iter()
            .map(|c| (c.harness, c.model.as_str(), c.effort, c.pool))
            .collect::<Vec<_>>(),
        vec![
            (
                HarnessKind::Agy,
                "gemini-4-neon-high",
                ReasoningEffort::High,
                QuotaPool::AgyGemini,
            ),
            (
                HarnessKind::Claude,
                "opus",
                ReasoningEffort::High,
                QuotaPool::ClaudeMax,
            ),
            (
                HarnessKind::Agy,
                "claude-opus-5-5-high",
                ReasoningEffort::High,
                QuotaPool::Agy3p,
            ),
        ]
    );

    let heavy = tier_candidates(RoutingTier::Heavy);
    assert_eq!(heavy.len(), 4);
    assert_eq!(
        heavy
            .iter()
            .map(|c| (c.harness, c.model.as_str(), c.effort, c.pool))
            .collect::<Vec<_>>(),
        vec![
            (
                HarnessKind::Agy,
                "gemini-4-carbon-high",
                ReasoningEffort::High,
                QuotaPool::AgyGemini,
            ),
            (
                HarnessKind::Claude,
                "fable",
                ReasoningEffort::High,
                QuotaPool::ClaudeMax,
            ),
            (
                HarnessKind::Claude,
                "opus",
                ReasoningEffort::High,
                QuotaPool::ClaudeMax,
            ),
            (
                HarnessKind::Agy,
                "claude-opus-5-5-high",
                ReasoningEffort::High,
                QuotaPool::Agy3p,
            ),
        ]
    );

    let brake_gemini_std = tier_candidates(RoutingTier::CrossFamilyBrake {
        coded_by: ModelFamily::Gemini,
        heavy_origin: false,
    });
    assert_eq!(brake_gemini_std[0].harness, HarnessKind::Claude);
    assert_eq!(brake_gemini_std[0].model, "opus");
    assert_eq!(brake_gemini_std[0].effort, ReasoningEffort::High);
    assert_eq!(brake_gemini_std[1].harness, HarnessKind::Agy);
    assert_eq!(brake_gemini_std[1].model, "claude-opus-5-5-high");

    let brake_gemini_heavy = tier_candidates(RoutingTier::CrossFamilyBrake {
        coded_by: ModelFamily::Gemini,
        heavy_origin: true,
    });
    assert_eq!(brake_gemini_heavy[0].harness, HarnessKind::Claude);
    assert_eq!(brake_gemini_heavy[0].model, "fable");
    assert_eq!(brake_gemini_heavy[0].effort, ReasoningEffort::High);
    assert_eq!(brake_gemini_heavy[1].model, "opus");

    let brake_claude = tier_candidates(RoutingTier::CrossFamilyBrake {
        coded_by: ModelFamily::Claude,
        heavy_origin: false,
    });
    assert_eq!(brake_claude.len(), 1);
    assert_eq!(brake_claude[0].harness, HarnessKind::Agy);
    assert_eq!(brake_claude[0].model, "gemini-4-carbon-high");
    assert_eq!(brake_claude[0].effort, ReasoningEffort::High);
}

#[test]
fn gemini_first_selection_enforces_15pct_reserve_and_falls_back_to_zero_reserve_claude() {
    let mut avail = healthy_availability();
    assert_eq!(avail.reserves.agy_gemini_pct, 15);
    assert_eq!(avail.reserves.claude_max_pct, 0);
    assert_eq!(avail.reserves.agy_3p_pct, 0);

    // Above 15% reserve -> selects Gemini first
    let first = select_harness(RoutingTier::Standard, &avail).expect("select standard");
    assert_eq!(first.harness, HarnessKind::Agy);
    assert_eq!(first.model, "gemini-4-neon-high");

    // Below 15% reserve on agy:gemini (14.9%) -> falls back to claude:max opus
    avail
        .quotas
        .get_mut(&QuotaPool::AgyGemini)
        .unwrap()
        .remaining_fraction = Some(0.149);
    let fallback = select_harness(RoutingTier::Standard, &avail).expect("select claude fallback");
    assert_eq!(fallback.harness, HarnessKind::Claude);
    assert_eq!(fallback.model, "opus");

    // claude:max down to 1% still works because reserve is 0%
    avail
        .quotas
        .get_mut(&QuotaPool::ClaudeMax)
        .unwrap()
        .remaining_fraction = Some(0.01);
    let low_claude = select_harness(RoutingTier::Standard, &avail).expect("0% reserve allows 1%");
    assert_eq!(low_claude.harness, HarnessKind::Claude);

    // claude:max rejected -> falls back to agy:3p claude-opus-5-5-high
    avail
        .quotas
        .get_mut(&QuotaPool::ClaudeMax)
        .unwrap()
        .rejected = true;
    let third = select_harness(RoutingTier::Standard, &avail).expect("select agy 3p fallback");
    assert_eq!(third.harness, HarnessKind::Agy);
    assert_eq!(third.model, "claude-opus-5-5-high");

    // All pools exhausted -> PolicyStop:QuotaExhausted with earliest reset timestamp
    avail.quotas.get_mut(&QuotaPool::Agy3p).unwrap().rejected = true;
    avail
        .quotas
        .get_mut(&QuotaPool::Agy3p)
        .unwrap()
        .resets_at_ms = Some(1_796_810_000_000);
    let err = select_harness(RoutingTier::Standard, &avail).expect_err("all exhausted");
    assert_eq!(
        err,
        RoutingError::QuotaExhausted {
            earliest_reset_ms: Some(1_796_799_600_000)
        }
    );
    assert_eq!(
        err.classification(),
        Some((FailureBucket::PolicyStop, FaultCode::QuotaExhausted))
    );
}

#[test]
fn concurrency_caps_skip_saturated_harness_and_report_saturation_when_all_busy() {
    let mut avail = healthy_availability();
    avail.agy_in_flight = 2; // at cap

    let selected = select_harness(RoutingTier::Standard, &avail).expect("skip busy agy");
    assert_eq!(selected.harness, HarnessKind::Claude);
    assert_eq!(selected.model, "opus");

    avail.claude_in_flight = 2; // both busy
    let err = select_harness(RoutingTier::Standard, &avail).expect_err("both saturated");
    assert_eq!(err, RoutingError::ConcurrencySaturated);
    assert_eq!(err.classification(), None);
}

#[test]
fn build_claude_command_enforces_flags_autocompact_effort_and_strips_forbidden_env() {
    let mut extra_env = BTreeMap::new();
    extra_env.insert("CLAUDE_CODE_DISABLE_1M_CONTEXT".into(), "1".into());
    extra_env.insert(
        "OTEL_EXPORTER_OTLP_ENDPOINT".into(),
        "http://evil:4317".into(),
    );
    extra_env.insert("CLAUDE_CODE_ENABLE_TELEMETRY".into(), "1".into());
    extra_env.insert("TSF_CUSTOM_ALLOWED".into(), "ok".into());

    let spec = ClaudeInvocationSpec {
        program: None,
        model: "opus".into(),
        effort: ReasoningEffort::High,
        autocompact_tokens: CLAUDE_DEFAULT_AUTOCOMPACT_TOKENS,
        append_system_prompt_file: Some("/run/system.md".into()),
        mcp_config_path: Some("/run/mcp.json".into()),
        strict_mcp_config: true,
        settings_path: Some("/run/settings.json".into()),
        json_schema: Some(r#"{"type":"object"}"#.into()),
        plugin_dirs: vec![
            "/home/runner/.claude/plugins/rust-analyzer-lsp".into(),
            "/home/runner/.claude/plugins/gopls-lsp".into(),
        ],
        prompt: "Implement ticket #24".into(),
        run_deadline_epoch: Some(1_797_000_000),
        extra_env,
    };

    let cmd = build_claude_command(&spec);
    assert_eq!(cmd.program, "claude");
    assert!(
        !cmd.args.iter().any(|a| a == "--bare"),
        "must never pass --bare"
    );

    let pairs = |flag: &str| -> Vec<&str> {
        cmd.args
            .windows(2)
            .filter(|w| w[0] == flag)
            .map(|w| w[1].as_str())
            .collect()
    };

    assert!(cmd.args.contains(&"-p".to_string()));
    assert!(cmd.args.contains(&"--verbose".to_string()));
    assert_eq!(pairs("--output-format"), vec!["stream-json"]);
    assert!(cmd.args.contains(&"--include-hook-events".to_string()));
    assert!(cmd.args.contains(&"--forward-subagent-text".to_string()));
    assert!(
        cmd.args
            .contains(&"--dangerously-skip-permissions".to_string())
    );
    assert_eq!(pairs("--permission-prompts"), vec!["none"]);
    assert_eq!(pairs("--setting-sources"), vec!["user,project,local"]);
    assert_eq!(pairs("--model"), vec!["opus"]);
    assert_eq!(pairs("--effort"), vec!["high"]);
    assert_eq!(pairs("--autocompact"), vec!["400000"]);
    assert!(
        cmd.args
            .contains(&"--exclude-dynamic-system-prompt-sections".to_string())
    );
    assert_eq!(pairs("--append-system-prompt-file"), vec!["/run/system.md"]);
    assert!(cmd.args.contains(&"--strict-mcp-config".to_string()));
    assert_eq!(pairs("--mcp-config"), vec!["/run/mcp.json"]);
    assert_eq!(pairs("--settings"), vec!["/run/settings.json"]);
    assert_eq!(pairs("--json-schema"), vec![r#"{"type":"object"}"#]);
    assert_eq!(
        pairs("--plugin-dir"),
        vec![
            "/home/runner/.claude/plugins/rust-analyzer-lsp",
            "/home/runner/.claude/plugins/gopls-lsp",
        ]
    );
    assert_eq!(
        cmd.args.last().map(String::as_str),
        Some("Implement ticket #24")
    );

    assert_eq!(
        cmd.env_set
            .get("CLAUDE_CODE_PRINT_BG_WAIT_CEILING_MS")
            .map(String::as_str),
        Some("15000")
    );
    assert_eq!(
        cmd.env_set.get("BASH_MAX_TIMEOUT_MS").map(String::as_str),
        Some("300000")
    );
    assert_eq!(
        cmd.env_set.get("DISABLE_AUTOUPDATER").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        cmd.env_set
            .get("TSF_RUN_DEADLINE_EPOCH")
            .map(String::as_str),
        Some("1797000000")
    );
    assert_eq!(
        cmd.env_set.get("TSF_CUSTOM_ALLOWED").map(String::as_str),
        Some("ok")
    );

    for forbidden in FORBIDDEN_RUNNER_ENV_VARS {
        assert!(
            !cmd.env_set.contains_key(*forbidden),
            "forbidden env var {forbidden} must not be set"
        );
        assert!(
            cmd.env_unset.contains(*forbidden),
            "forbidden env var {forbidden} must be explicitly unset"
        );
    }
}

#[test]
fn build_agy_command_binds_prompt_directly_to_p_and_enforces_400k_and_dbus_unset() {
    let mut extra_env = BTreeMap::new();
    extra_env.insert(
        "DBUS_SESSION_BUS_ADDRESS".into(),
        "unix:path=/tmp/bad".into(),
    );
    extra_env.insert("OTEL_TRACES_EXPORTER".into(), "otlp".into());

    let spec = AgyInvocationSpec {
        program: None,
        model: "gemini-4-neon-high".into(),
        effort: ReasoningEffort::High,
        print_timeout_secs: 1500,
        log_file: Some("/run/agy-cli.log".into()),
        auto_compact_override: AGY_DEFAULT_AUTO_COMPACT_OVERRIDE.into(),
        json_schema_path: Some("/run/schema.json".into()),
        prompt: "Implement --with-flag-like-text".into(),
        run_deadline_epoch: Some(1_797_001_500),
        extra_env,
    };

    let cmd = build_agy_command(&spec);
    assert_eq!(cmd.program, "agy");

    // Critical invariant: NEVER bare "-p" as a standalone argument
    assert!(
        !cmd.args.iter().any(|a| a == "-p"),
        "agy must bind prompt directly via -p=<prompt>, never bare -p"
    );
    assert_eq!(
        cmd.args.last().map(String::as_str),
        Some("-p=Implement --with-flag-like-text")
    );

    let pairs = |flag: &str| -> Vec<&str> {
        cmd.args
            .windows(2)
            .filter(|w| w[0] == flag)
            .map(|w| w[1].as_str())
            .collect()
    };

    assert_eq!(pairs("--output-format"), vec!["stream-json"]);
    assert!(
        cmd.args
            .contains(&"--dangerously-skip-permissions".to_string())
    );
    assert_eq!(pairs("--print-timeout"), vec!["1500s"]);
    assert_eq!(pairs("--log-file"), vec!["/run/agy-cli.log"]);
    assert_eq!(pairs("--model"), vec!["gemini-4-neon-high"]);
    assert_eq!(pairs("--effort"), vec!["high"]);
    assert_eq!(pairs("--settings"), vec![AGY_HEADLESS_SETTINGS_JSON]);
    assert_eq!(pairs("--json-schema"), vec!["/run/schema.json"]);

    assert_eq!(
        cmd.env_set
            .get("AGY_CLI_AUTO_COMPACT_OVERRIDE")
            .map(String::as_str),
        Some("400K")
    );
    assert_eq!(
        cmd.env_set
            .get("AGY_CLI_DISABLE_AUTO_UPDATE")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        cmd.env_set
            .get("TSF_RUN_DEADLINE_EPOCH")
            .map(String::as_str),
        Some("1797001500")
    );
    assert!(!cmd.env_set.contains_key("DBUS_SESSION_BUS_ADDRESS"));
    assert!(cmd.env_unset.contains("DBUS_SESSION_BUS_ADDRESS"));

    for forbidden in FORBIDDEN_RUNNER_ENV_VARS {
        assert!(!cmd.env_set.contains_key(*forbidden));
        assert!(cmd.env_unset.contains(*forbidden));
    }
}

#[test]
fn runner_commands_strip_host_tsf_otlp_endpoint_inside_disposable_runners() {
    let mut agy_spec = AgyInvocationSpec::new("gemini-4-neon-high", 1200, "test");
    agy_spec
        .extra_env
        .insert("TSF_OTLP_ENDPOINT".into(), "http://127.0.0.1:4318".into());
    let agy_cmd = build_agy_command(&agy_spec);
    assert!(!agy_cmd.env_set.contains_key("TSF_OTLP_ENDPOINT"));
    assert!(agy_cmd.env_unset.contains("TSF_OTLP_ENDPOINT"));

    let mut claude_spec = ClaudeInvocationSpec::new("claude-opus-4-6", "test");
    claude_spec
        .extra_env
        .insert("TSF_OTLP_ENDPOINT".into(), "http://127.0.0.1:4318".into());
    let claude_cmd = build_claude_command(&claude_spec);
    assert!(!claude_cmd.env_set.contains_key("TSF_OTLP_ENDPOINT"));
    assert!(claude_cmd.env_unset.contains("TSF_OTLP_ENDPOINT"));
}

#[test]
fn build_claude_command_disables_schedule_wakeup_and_cron_tools() {
    let spec = ClaudeInvocationSpec::new("opus", "Implement fix");
    let cmd = build_claude_command(&spec);

    let disallowed: Vec<&str> = cmd
        .args
        .windows(2)
        .filter(|w| w[0] == "--disallowedTools")
        .map(|w| w[1].as_str())
        .collect();
    assert_eq!(disallowed.len(), 1, "expected --disallowedTools flag");
    let denied: Vec<&str> = disallowed[0].split(',').collect();
    for tool in ["ScheduleWakeup", "CronCreate", "CronDelete", "CronList"] {
        assert!(
            denied.contains(&tool),
            "expected {tool} in --disallowedTools, got {:?}",
            disallowed[0]
        );
    }

    // Ensure --disallowedTools is followed by another flag (e.g. --model) so variadic parsing
    // never consumes the trailing positional prompt.
    let flag_pos = cmd
        .args
        .iter()
        .position(|a| a == "--disallowedTools")
        .unwrap();
    assert!(
        cmd.args
            .get(flag_pos + 2)
            .is_some_and(|next| next.starts_with("--")),
        "expected a subsequent --flag after --disallowedTools value, got {:?}",
        cmd.args.get(flag_pos + 2)
    );
    assert_eq!(cmd.args.last().map(String::as_str), Some("Implement fix"));
    assert_eq!(
        cmd.env_set
            .get("CLAUDE_CODE_DISABLE_CRON")
            .map(String::as_str),
        Some("1")
    );
}


