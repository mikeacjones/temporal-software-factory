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
        codex_in_flight: 0,
        max_concurrent_agy: 2,
        max_concurrent_claude: 2,
        max_concurrent_codex: 2,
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

#[test]
fn codex_astra_medium_v1_routing_replaces_claude_and_enforces_slot_rebind() {
    use tsf_policy::capacity::{CapacityAdmissionState, CapacityBudget, CliSlotKind, LeasePriority, LeaseRequest};
    use tsf_policy::config::RunnerPool;
    use tsf_policy::harness::{
        CODEX_FORBIDDEN_ENV_VARS, CodexInvocationSpec, RoutingPolicyVersion, SlotSelectionOutcome,
        build_codex_command, select_harness_for_granted_slot, tier_candidates_for_policy,
    };
    use tsf_policy::id::RunId;
    use tsf_policy::mcp::{AgentTaskRole, codex_output_schema_for_role};
    use tsf_policy::review::infer_coding_model_family;

    let std_cands =
        tier_candidates_for_policy(RoutingTier::Standard, RoutingPolicyVersion::CodexAstraMediumV1);
    assert_eq!(
        std_cands
            .iter()
            .map(|c| (c.harness, c.model.as_str(), c.effort, c.family, c.pool))
            .collect::<Vec<_>>(),
        vec![
            (
                HarnessKind::Agy,
                "gemini-4-neon-high",
                ReasoningEffort::High,
                ModelFamily::Gemini,
                QuotaPool::AgyGemini,
            ),
            (
                HarnessKind::Codex,
                "gpt-6.3-astra",
                ReasoningEffort::Medium,
                ModelFamily::OpenAi,
                QuotaPool::CodexChatgpt,
            ),
        ]
    );

    let brake_gemini = tier_candidates_for_policy(
        RoutingTier::CrossFamilyBrake {
            coded_by: ModelFamily::Gemini,
            heavy_origin: true,
        },
        RoutingPolicyVersion::CodexAstraMediumV1,
    );
    assert_eq!(brake_gemini.len(), 1);
    assert_eq!(brake_gemini[0].harness, HarnessKind::Codex);
    assert_eq!(brake_gemini[0].model, "gpt-6.3-astra");
    assert_eq!(brake_gemini[0].effort, ReasoningEffort::Medium);

    let brake_openai = tier_candidates_for_policy(
        RoutingTier::CrossFamilyBrake {
            coded_by: ModelFamily::OpenAi,
            heavy_origin: false,
        },
        RoutingPolicyVersion::CodexAstraMediumV1,
    );
    assert_eq!(brake_openai.len(), 1);
    assert_eq!(brake_openai[0].harness, HarnessKind::Agy);
    assert_eq!(brake_openai[0].model, "gemini-4-carbon-high");

    assert_eq!(
        infer_coding_model_family(Some(HarnessKind::Codex), Some("gpt-6.3-astra")),
        ModelFamily::OpenAi
    );

    // Exhaust agy:gemini -> Standard run holding Agy slot must request SlotRebind(Codex) instead of bypassing cap!
    let mut avail = healthy_availability();
    let observed_ms = avail.quotas[&QuotaPool::AgyGemini].observed_at_ms;
    avail.quotas.get_mut(&QuotaPool::AgyGemini).unwrap().rejected = true;
    avail
        .quotas
        .get_mut(&QuotaPool::AgyGemini)
        .unwrap()
        .resets_at_ms = Some(observed_ms + 500_000);
    let sel = select_harness_for_granted_slot(
        RoutingTier::Standard,
        &avail,
        RoutingPolicyVersion::CodexAstraMediumV1,
        Some(CliSlotKind::Agy),
        Some(observed_ms + 100_000),
    )
    .expect("fallback should signal rebind");
    assert!(matches!(
        sel,
        SlotSelectionOutcome::RebindSlot {
            target_slot: CliSlotKind::Codex,
            ..
        }
    ));

    // Once now_ms >= resets_at_ms, stale rejected snapshot expires and Agy is eligible again!
    let recovered = select_harness_for_granted_slot(
        RoutingTier::Standard,
        &avail,
        RoutingPolicyVersion::CodexAstraMediumV1,
        Some(CliSlotKind::Agy),
        Some(observed_ms + 500_000),
    )
    .expect("expired rejection must auto-recover");
    assert!(matches!(recovered, SlotSelectionOutcome::Execute(c) if c.harness == HarnessKind::Agy));

    // Mandatory acceptance check: occupy both Codex slots with Brakes, then rebind Standard runs ->
    // neither may launch Codex until a Codex slot is released!
    let mut state = CapacityAdmissionState::new(CapacityBudget::default());
    let brake1 = RunId::from_parts(1_765_700_000_000, 1);
    let brake2 = RunId::from_parts(1_765_700_000_000, 2);
    let std1 = RunId::from_parts(1_765_700_000_000, 3);
    let std2 = RunId::from_parts(1_765_700_000_000, 4);
    for (id, slot, prio, wi) in [
        (brake1, CliSlotKind::Codex, LeasePriority::P2, "wi-1"),
        (brake2, CliSlotKind::Codex, LeasePriority::P2, "wi-2"),
        (std1, CliSlotKind::Agy, LeasePriority::P3, "wi-3"),
        (std2, CliSlotKind::Agy, LeasePriority::P3, "wi-4"),
    ] {
        state.enqueue(LeaseRequest {
            run_id: id,
            pool: RunnerPool::LinuxStandard,
            cli_slot: Some(slot),
            fallback_cli_slot: None,
            workitem_id: Some(wi.into()),
            project_id: "demo".into(),
            max_project_workitems: 4,
            priority: prio,
            maintenance_barrier: false,
            trusted_macos_release: false,
            capacity_group: None,
            memory_mib: None,
        });
    }
    let admitted = state.admit_ready(false);
    assert_eq!(admitted.len(), 4);
    assert_eq!(state.used_codex_slots(), 2);
    assert_eq!(state.used_agy_slots(), 2);

    // Both Standard runs attempt to rebind Agy -> Codex while both Codex slots are full -> re-queued!
    assert_eq!(
        state.rebind_or_requeue_cli_slot(std1, CliSlotKind::Codex, 4),
        Err(true)
    );
    assert_eq!(
        state.rebind_or_requeue_cli_slot(std2, CliSlotKind::Codex, 4),
        Err(true)
    );
    assert_eq!(state.used_codex_slots(), 2);
    assert!(state.admit_ready(false).is_empty());

    // Releasing brake1 admits ONLY std1 on Codex (still <= 2)!
    assert!(state.release(brake1));
    let next = state.admit_ready(false);
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].run_id, std1);
    assert_eq!(next[0].cli_slot, Some(CliSlotKind::Codex));
    assert_eq!(state.used_codex_slots(), 2);

    // Verify build_codex_command wire flags and env hygiene
    let mut extra = BTreeMap::new();
    extra.insert("OPENAI_API_KEY".into(), "sk-should-drop".into());
    let mut spec = CodexInvocationSpec::new("gpt-6.3-astra");
    spec.codex_home = Some("/home/runner/.codex".into());
    spec.output_schema_path = Some("/tmp/schema.json".into());
    spec.output_last_message_path = Some("/tmp/last.json".into());
    spec.run_deadline_epoch = Some(1_797_002_000);
    spec.extra_env = extra;
    let cmd = build_codex_command(&spec);
    assert_eq!(cmd.program, "codex");
    assert_eq!(cmd.args.first().map(String::as_str), Some("exec"));
    assert_eq!(cmd.args.last().map(String::as_str), Some("-"));
    assert!(cmd.args.contains(&"--strict-config".to_string()));
    assert!(cmd.args.contains(&"--dangerously-bypass-approvals-and-sandbox".to_string()));
    assert!(cmd.args.contains(&"--dangerously-bypass-hook-trust".to_string()));
    assert!(!cmd.args.contains(&"--trust".to_string()));
    for k in CODEX_FORBIDDEN_ENV_VARS {
        assert!(!cmd.env_set.contains_key(*k));
        assert!(cmd.env_unset.contains(*k));
    }

    // Verify codex_output_schema_for_role satisfies OpenAI strict rules for all roles
    assert!(codex_output_schema_for_role(AgentTaskRole::Wayfinder).is_none());
    for role in [
        AgentTaskRole::Implement,
        AgentTaskRole::Rework,
        AgentTaskRole::AutomatedReview,
        AgentTaskRole::JudgementCallArbiter,
        AgentTaskRole::Simplify,
        AgentTaskRole::AdversarialVerify,
        AgentTaskRole::Explore,
        AgentTaskRole::Decompose,
        AgentTaskRole::Ratchet,
        AgentTaskRole::Scout,
        AgentTaskRole::Retro,
        AgentTaskRole::PublicRelease,
        AgentTaskRole::Inception,
        AgentTaskRole::UpstreamAssess,
        AgentTaskRole::Optimize,
        AgentTaskRole::ReleasePrep,
    ] {
        let raw = codex_output_schema_for_role(role).expect("role must have strict schema");
        let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert!(!raw.contains("\"oneOf\""), "oneOf leaked for {role:?}");
        assert!(!raw.contains("\"allOf\""), "allOf leaked for {role:?}");
        fn assert_strict(v: &serde_json::Value) {
            match v {
                serde_json::Value::Object(m) => {
                    if m.contains_key("$ref") {
                        assert_eq!(m.len(), 1, "$ref must not have sibling keys: {m:?}");
                        return;
                    }
                    if let Some(serde_json::Value::Object(props)) = m.get("properties") {
                        assert_eq!(
                            m.get("additionalProperties"),
                            Some(&serde_json::Value::Bool(false)),
                            "missing additionalProperties:false on {m:?}"
                        );
                        let req = m
                            .get("required")
                            .and_then(serde_json::Value::as_array)
                            .expect("required must be array");
                        assert_eq!(req.len(), props.len(), "required must list every property");
                    }
                    for child in m.values() {
                        assert_strict(child);
                    }
                }
                serde_json::Value::Array(arr) => {
                    for child in arr {
                        assert_strict(child);
                    }
                }
                _ => {}
            }
        }
        assert_strict(&parsed);
    }
}

#[test]
fn neon_astra_high_v2_routing_uses_neon_high_and_astra_high_without_claude() {
    use tsf_policy::capacity::CliSlotKind;
    use tsf_policy::harness::{
        RoutingPolicyVersion, SlotSelectionOutcome, fallback_cli_slot_for_policy,
        preferred_cli_slot_for_policy, select_harness_for_granted_slot, select_harness_for_policy,
        tier_candidates_for_policy,
    };

    assert!(!RoutingPolicyVersion::LegacyDualCli.uses_codex_slot_routing());
    assert!(RoutingPolicyVersion::CodexAstraMediumV1.uses_codex_slot_routing());
    assert!(RoutingPolicyVersion::NeonAstraHighV2.uses_codex_slot_routing());

    let expected_standard_and_heavy = vec![
        (
            HarnessKind::Agy,
            "gemini-4-neon-high",
            ReasoningEffort::High,
            ModelFamily::Gemini,
            QuotaPool::AgyGemini,
        ),
        (
            HarnessKind::Codex,
            "gpt-6.3-astra",
            ReasoningEffort::High,
            ModelFamily::OpenAi,
            QuotaPool::CodexChatgpt,
        ),
    ];

    // Standard tier: Agy gemini-4-neon-high / High -> fallback Codex gpt-6.3-astra / High, zero Claude
    let std_cands =
        tier_candidates_for_policy(RoutingTier::Standard, RoutingPolicyVersion::NeonAstraHighV2);
    assert_eq!(
        std_cands
            .iter()
            .map(|c| (c.harness, c.model.as_str(), c.effort, c.family, c.pool))
            .collect::<Vec<_>>(),
        expected_standard_and_heavy
    );
    assert_eq!(
        preferred_cli_slot_for_policy(RoutingTier::Standard, RoutingPolicyVersion::NeonAstraHighV2),
        CliSlotKind::Agy
    );
    assert_eq!(
        fallback_cli_slot_for_policy(
            RoutingTier::Standard,
            RoutingPolicyVersion::NeonAstraHighV2,
            CliSlotKind::Agy,
        ),
        Some(CliSlotKind::Codex)
    );

    // Heavy tier: Agy gemini-4-neon-high / High -> fallback Codex gpt-6.3-astra / High (never Carbon or Claude)
    let heavy_cands =
        tier_candidates_for_policy(RoutingTier::Heavy, RoutingPolicyVersion::NeonAstraHighV2);
    assert_eq!(
        heavy_cands
            .iter()
            .map(|c| (c.harness, c.model.as_str(), c.effort, c.family, c.pool))
            .collect::<Vec<_>>(),
        expected_standard_and_heavy
    );
    assert!(heavy_cands.iter().all(|c| !c.model.contains("carbon")));

    // CrossFamilyBrake { coded_by: Gemini, .. } -> Codex gpt-6.3-astra / High (never Medium, never Claude)
    for heavy_origin in [false, true] {
        let brake_gemini = tier_candidates_for_policy(
            RoutingTier::CrossFamilyBrake {
                coded_by: ModelFamily::Gemini,
                heavy_origin,
            },
            RoutingPolicyVersion::NeonAstraHighV2,
        );
        assert_eq!(brake_gemini.len(), 1);
        assert_eq!(brake_gemini[0].harness, HarnessKind::Codex);
        assert_eq!(brake_gemini[0].model, "gpt-6.3-astra");
        assert_eq!(brake_gemini[0].effort, ReasoningEffort::High);
        assert_eq!(brake_gemini[0].family, ModelFamily::OpenAi);
        assert_eq!(brake_gemini[0].pool, QuotaPool::CodexChatgpt);
        assert_eq!(
            preferred_cli_slot_for_policy(
                RoutingTier::CrossFamilyBrake {
                    coded_by: ModelFamily::Gemini,
                    heavy_origin,
                },
                RoutingPolicyVersion::NeonAstraHighV2,
            ),
            CliSlotKind::Codex
        );
    }

    // CrossFamilyBrake { coded_by: OpenAi | Claude, .. } -> Agy gemini-4-neon-high / High
    for coded_by in [ModelFamily::OpenAi, ModelFamily::Claude] {
        for heavy_origin in [false, true] {
            let brake_other = tier_candidates_for_policy(
                RoutingTier::CrossFamilyBrake {
                    coded_by,
                    heavy_origin,
                },
                RoutingPolicyVersion::NeonAstraHighV2,
            );
            assert_eq!(brake_other.len(), 1);
            assert_eq!(brake_other[0].harness, HarnessKind::Agy);
            assert_eq!(brake_other[0].model, "gemini-4-neon-high");
            assert_eq!(brake_other[0].effort, ReasoningEffort::High);
            assert_eq!(brake_other[0].family, ModelFamily::Gemini);
            assert_eq!(brake_other[0].pool, QuotaPool::AgyGemini);
        }
    }

    // Zero Claude or Agy3p candidates anywhere in NeonAstraHighV2
    let all_tiers = [
        RoutingTier::Standard,
        RoutingTier::Heavy,
        RoutingTier::CrossFamilyBrake {
            coded_by: ModelFamily::Gemini,
            heavy_origin: false,
        },
        RoutingTier::CrossFamilyBrake {
            coded_by: ModelFamily::Gemini,
            heavy_origin: true,
        },
        RoutingTier::CrossFamilyBrake {
            coded_by: ModelFamily::OpenAi,
            heavy_origin: false,
        },
        RoutingTier::CrossFamilyBrake {
            coded_by: ModelFamily::OpenAi,
            heavy_origin: true,
        },
        RoutingTier::CrossFamilyBrake {
            coded_by: ModelFamily::Claude,
            heavy_origin: false,
        },
        RoutingTier::CrossFamilyBrake {
            coded_by: ModelFamily::Claude,
            heavy_origin: true,
        },
    ];
    for tier in all_tiers {
        for cand in tier_candidates_for_policy(tier, RoutingPolicyVersion::NeonAstraHighV2) {
            assert_ne!(cand.harness, HarnessKind::Claude);
            assert_ne!(cand.family, ModelFamily::Claude);
            assert_ne!(cand.pool, QuotaPool::ClaudeMax);
            assert_ne!(cand.pool, QuotaPool::Agy3p);
            assert_eq!(cand.effort, ReasoningEffort::High);
        }
    }

    // Slot-aware fallback: exhausting AgyGemini on Standard/Heavy requests RebindSlot(Codex) at High effort
    let mut avail = healthy_availability();
    let observed_ms = avail.quotas[&QuotaPool::AgyGemini].observed_at_ms;
    avail.quotas.get_mut(&QuotaPool::AgyGemini).unwrap().rejected = true;
    avail
        .quotas
        .get_mut(&QuotaPool::AgyGemini)
        .unwrap()
        .resets_at_ms = Some(observed_ms + 500_000);

    for tier in [RoutingTier::Standard, RoutingTier::Heavy] {
        let sel = select_harness_for_granted_slot(
            tier,
            &avail,
            RoutingPolicyVersion::NeonAstraHighV2,
            Some(CliSlotKind::Agy),
            Some(observed_ms + 100_000),
        )
        .expect("fallback should request Codex slot rebind");
        match sel {
            SlotSelectionOutcome::RebindSlot {
                target_slot,
                candidate,
            } => {
                assert_eq!(target_slot, CliSlotKind::Codex);
                assert_eq!(candidate.harness, HarnessKind::Codex);
                assert_eq!(candidate.model, "gpt-6.3-astra");
                assert_eq!(candidate.effort, ReasoningEffort::High);
            }
            other => panic!("expected RebindSlot(Codex), got {other:?}"),
        }

        let direct = select_harness_for_policy(
            tier,
            &avail,
            RoutingPolicyVersion::NeonAstraHighV2,
            Some(observed_ms + 100_000),
        )
        .expect("direct fallback should select Codex");
        assert_eq!(direct.harness, HarnessKind::Codex);
        assert_eq!(direct.model, "gpt-6.3-astra");
        assert_eq!(direct.effort, ReasoningEffort::High);
    }

    // Auto-recovery once resets_at_ms elapses
    let recovered = select_harness_for_granted_slot(
        RoutingTier::Heavy,
        &avail,
        RoutingPolicyVersion::NeonAstraHighV2,
        Some(CliSlotKind::Agy),
        Some(observed_ms + 500_000),
    )
    .expect("expired AgyGemini rejection must auto-recover");
    assert!(matches!(
        recovered,
        SlotSelectionOutcome::Execute(c)
            if c.harness == HarnessKind::Agy
                && c.model == "gemini-4-neon-high"
                && c.effort == ReasoningEffort::High
    ));
}

#[test]
fn neon_claude_opus_5_6_medium_v3_uses_neon_high_and_claude_opus_5_6_medium_without_codex() {
    use tsf_policy::capacity::CliSlotKind;
    use tsf_policy::feature::{
        validate_arbiter_challenger_identity, validate_arbiter_cross_family,
        validate_arbiter_proposer_identity,
    };
    use tsf_policy::harness::{
        RoutingPolicyVersion, SlotSelectionOutcome, fallback_cli_slot_for_policy,
        preferred_cli_slot_for_policy, select_harness_for_granted_slot, select_harness_for_policy,
        tier_candidates_for_policy,
    };

    let policy = RoutingPolicyVersion::NeonClaudeOpus56MediumV3;
    assert!(!policy.uses_codex_slot_routing());
    assert!(policy.uses_slot_aware_rebind_routing());

    let expected_standard_and_heavy = vec![
        (
            HarnessKind::Agy,
            "gemini-4-neon-high",
            ReasoningEffort::High,
            ModelFamily::Gemini,
            QuotaPool::AgyGemini,
        ),
        (
            HarnessKind::Claude,
            "claude-opus-5-6",
            ReasoningEffort::Medium,
            ModelFamily::Claude,
            QuotaPool::ClaudeMax,
        ),
    ];

    for tier in [RoutingTier::Standard, RoutingTier::Heavy] {
        let cands = tier_candidates_for_policy(tier, policy);
        assert_eq!(
            cands
                .iter()
                .map(|c| (c.harness, c.model.as_str(), c.effort, c.family, c.pool))
                .collect::<Vec<_>>(),
            expected_standard_and_heavy
        );
        assert_eq!(preferred_cli_slot_for_policy(tier, policy), CliSlotKind::Agy);
        assert_eq!(
            fallback_cli_slot_for_policy(tier, policy, CliSlotKind::Agy),
            Some(CliSlotKind::Claude)
        );
    }

    // DecisionProposer strictly pinned to Gemini Neon High with zero fallback
    let prop = tier_candidates_for_policy(RoutingTier::DecisionProposer, policy);
    assert_eq!(prop.len(), 1);
    assert_eq!(prop[0].harness, HarnessKind::Agy);
    assert_eq!(prop[0].model, "gemini-4-neon-high");
    assert_eq!(prop[0].effort, ReasoningEffort::High);

    // CrossFamilyBrake for Gemini work -> Claude Opus 5.6 Medium (no 5.5, no Codex)
    for heavy_origin in [false, true] {
        let brake = tier_candidates_for_policy(
            RoutingTier::CrossFamilyBrake {
                coded_by: ModelFamily::Gemini,
                heavy_origin,
            },
            policy,
        );
        assert_eq!(brake.len(), 1);
        assert_eq!(brake[0].harness, HarnessKind::Claude);
        assert_eq!(brake[0].model, "claude-opus-5-6");
        assert_eq!(brake[0].effort, ReasoningEffort::Medium);
        assert_eq!(brake[0].family, ModelFamily::Claude);
        assert_eq!(brake[0].pool, QuotaPool::ClaudeMax);
    }

    // CrossFamilyBrake for Claude or OpenAI work -> Gemini Neon High
    for coded_by in [ModelFamily::Claude, ModelFamily::OpenAi] {
        let brake = tier_candidates_for_policy(
            RoutingTier::CrossFamilyBrake {
                coded_by,
                heavy_origin: true,
            },
            policy,
        );
        assert_eq!(brake.len(), 1);
        assert_eq!(brake[0].harness, HarnessKind::Agy);
        assert_eq!(brake[0].model, "gemini-4-neon-high");
        assert_eq!(brake[0].effort, ReasoningEffort::High);
    }

    // Zero Codex or Agy3p candidates anywhere in NeonClaudeOpus56MediumV3
    for tier in [
        RoutingTier::Standard,
        RoutingTier::Heavy,
        RoutingTier::DecisionProposer,
        RoutingTier::CrossFamilyBrake {
            coded_by: ModelFamily::Gemini,
            heavy_origin: false,
        },
        RoutingTier::CrossFamilyBrake {
            coded_by: ModelFamily::Gemini,
            heavy_origin: true,
        },
        RoutingTier::CrossFamilyBrake {
            coded_by: ModelFamily::Claude,
            heavy_origin: true,
        },
    ] {
        for cand in tier_candidates_for_policy(tier, policy) {
            assert_ne!(cand.harness, HarnessKind::Codex);
            assert_ne!(cand.family, ModelFamily::OpenAi);
            assert_ne!(cand.pool, QuotaPool::CodexChatgpt);
            assert_ne!(cand.pool, QuotaPool::Agy3p);
            assert!(!cand.model.contains("5-5"));
        }
    }

    // Slot-aware fallback: exhausting AgyGemini requests RebindSlot(Claude) at Medium effort
    let mut avail = healthy_availability();
    let observed_ms = avail.quotas[&QuotaPool::AgyGemini].observed_at_ms;
    avail.quotas.get_mut(&QuotaPool::AgyGemini).unwrap().rejected = true;
    avail
        .quotas
        .get_mut(&QuotaPool::AgyGemini)
        .unwrap()
        .resets_at_ms = Some(observed_ms + 500_000);

    for tier in [RoutingTier::Standard, RoutingTier::Heavy] {
        let sel = select_harness_for_granted_slot(
            tier,
            &avail,
            policy,
            Some(CliSlotKind::Agy),
            Some(observed_ms + 100_000),
        )
        .expect("fallback should request Claude slot rebind");
        match sel {
            SlotSelectionOutcome::RebindSlot {
                target_slot,
                candidate,
            } => {
                assert_eq!(target_slot, CliSlotKind::Claude);
                assert_eq!(candidate.harness, HarnessKind::Claude);
                assert_eq!(candidate.model, "claude-opus-5-6");
                assert_eq!(candidate.effort, ReasoningEffort::Medium);
            }
            other => panic!("expected RebindSlot(Claude), got {other:?}"),
        }

        let direct = select_harness_for_policy(tier, &avail, policy, Some(observed_ms + 100_000))
            .expect("direct fallback should select Claude Opus 5.6 Medium");
        assert_eq!(direct.harness, HarnessKind::Claude);
        assert_eq!(direct.model, "claude-opus-5-6");
        assert_eq!(direct.effort, ReasoningEffort::Medium);
    }

    // DecisionArbiter identity enforcement under NeonClaudeOpus56MediumV3
    assert!(validate_arbiter_cross_family(ModelFamily::Gemini, ModelFamily::Claude, policy).is_ok());
    assert!(validate_arbiter_cross_family(ModelFamily::Gemini, ModelFamily::OpenAi, policy).is_err());
    assert!(validate_arbiter_cross_family(ModelFamily::Claude, ModelFamily::Gemini, policy).is_err());
    assert!(
        validate_arbiter_proposer_identity(
            Some(HarnessKind::Agy),
            Some("gemini-4-neon-high"),
            ModelFamily::Gemini,
            policy,
        )
        .is_ok()
    );
    assert!(
        validate_arbiter_challenger_identity(
            Some(HarnessKind::Claude),
            Some("claude-opus-5-6"),
            ModelFamily::Claude,
            policy,
        )
        .is_ok()
    );
    assert!(
        validate_arbiter_challenger_identity(
            Some(HarnessKind::Claude),
            Some("claude-opus-5-6-20261201"),
            ModelFamily::Claude,
            policy,
        )
        .is_ok()
    );
    assert!(
        validate_arbiter_challenger_identity(
            Some(HarnessKind::Claude),
            Some("claude-opus-5-5"),
            ModelFamily::Claude,
            policy,
        )
        .is_err()
    );
    assert!(
        validate_arbiter_challenger_identity(
            Some(HarnessKind::Codex),
            Some("gpt-6.3-astra"),
            ModelFamily::OpenAi,
            policy,
        )
        .is_err()
    );

    // Ledger effort telemetry helper matches actual execution effort for Claude Opus 5.6 Medium
    assert_eq!(
        tsf_policy::harness::infer_ledger_effort(
            Some(HarnessKind::Claude),
            Some("claude-opus-5-6")
        ),
        "medium"
    );
    assert_eq!(
        tsf_policy::harness::infer_ledger_effort(
            Some(HarnessKind::Claude),
            Some("claude-opus-5-6-20261201")
        ),
        "medium"
    );
    assert_eq!(
        tsf_policy::harness::infer_ledger_effort(Some(HarnessKind::Claude), Some("opus")),
        "high"
    );
    assert_eq!(
        tsf_policy::harness::infer_ledger_effort(
            Some(HarnessKind::Agy),
            Some("gemini-4-neon-high")
        ),
        "high"
    );
}



