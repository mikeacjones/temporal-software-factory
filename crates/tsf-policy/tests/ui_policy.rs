use std::collections::{BTreeMap, BTreeSet};

use tsf_policy::config::{AutonomyMode, ProjectsConfig};
use tsf_policy::ui::{
    ADVERSARIAL_PROOF_BLOCK_SCHEMA, ALL_KNOWN_UI_BLOCK_SCHEMAS, CHECK_FAILURE_BLOCK_SCHEMA,
    CLIMB_RESULT_BLOCK_SCHEMA, CORE_UI_BLOCK_SCHEMAS, DISCOVERY_BLOCK_SCHEMA,
    FLAKE_SIGHTING_BLOCK_SCHEMA, GLOBAL_INCEPTION_CHANNEL, GLOBAL_OPS_CHANNEL,
    INCEPTION_OPTIONS_BLOCK_SCHEMA, OPS_FAULT_BLOCK_SCHEMA, ProjectChannelKind,
    PromptConcurrencyToken, RELEASE_GATE_BLOCK_SCHEMA, REVIEW_FINDING_BLOCK_SCHEMA, UiBlockSchema,
    UiChannelMetric, UiSecurityError, build_compacted_channel_tree, canonical_ui_channel_path,
    extract_bearer_token, is_forbidden_browser_header_name, validate_anti_browser_headers,
    validate_headless_api_request_headers, validate_ui_host_header, verify_prompt_concurrency,
};
use tsf_policy::webhook::CidrAllowlist;

fn default_ui_allowlist() -> CidrAllowlist {
    CidrAllowlist::from_strings(&[
        "127.0.0.0/8".into(),
        "192.168.3.0/24".into(),
        "192.168.1.0/24".into(),
    ])
    .expect("valid default allowlist")
}

#[test]
fn parses_all_core_and_phase2_ui_block_schemas_with_forward_compatible_unknown_fallback() {
    assert_eq!(CORE_UI_BLOCK_SCHEMAS.len(), 9);
    assert_eq!(ALL_KNOWN_UI_BLOCK_SCHEMAS.len(), 9);
    for expected in [
        CHECK_FAILURE_BLOCK_SCHEMA,
        REVIEW_FINDING_BLOCK_SCHEMA,
        ADVERSARIAL_PROOF_BLOCK_SCHEMA,
        CLIMB_RESULT_BLOCK_SCHEMA,
        DISCOVERY_BLOCK_SCHEMA,
        FLAKE_SIGHTING_BLOCK_SCHEMA,
        INCEPTION_OPTIONS_BLOCK_SCHEMA,
        RELEASE_GATE_BLOCK_SCHEMA,
        OPS_FAULT_BLOCK_SCHEMA,
    ] {
        let parsed = UiBlockSchema::parse(expected);
        assert!(parsed.is_known(), "schema {expected} must be recognized");
        assert_eq!(parsed.as_str(), expected);
    }

    for non_spec in [
        "clarification-request@1",
        "explore-report@1",
        "decompose-plan@1",
        "scout-digest@1",
        "delivery-merged@1",
        "human-revert@1",
        "autonomy-outcome@1",
        "future-widget@2",
    ] {
        let custom = UiBlockSchema::parse(non_spec);
        assert!(
            !custom.is_known(),
            "non-spec block_schema '{non_spec}' must not be recognized as a known schema"
        );
        assert_eq!(custom, UiBlockSchema::Unknown(non_spec.into()));
        assert_eq!(custom.as_str(), non_spec);
    }
}

#[test]
fn host_anti_browser_and_bearer_policy_enforces_subnet_hosts_rejects_origin_and_sec_fetch_and_parses_bearer() {
    let allowlist = default_ui_allowlist();

    // Allowed Host authorities across loopback, WireGuard (192.168.3.0/24), and home LAN (192.168.1.0/24)
    for valid_host in [
        "127.0.0.1:7334",
        "127.0.0.1",
        "localhost:7334",
        "LOCALHOST:7334",
        "[::1]:7334",
        "192.168.3.1:7334",
        "192.168.1.201:7334",
    ] {
        assert!(
            validate_ui_host_header(Some(valid_host), &allowlist).is_ok(),
            "expected valid Host '{valid_host}'"
        );
        assert!(
            validate_headless_api_request_headers(
                Some(valid_host),
                ["host", "authorization", "accept", "user-agent"],
                &allowlist,
            )
            .is_ok(),
            "expected native URLSession request to pass for '{valid_host}'"
        );
    }

    // Disallowed Host headers: missing, DNS rebinding domains, container bridges, WAN IPs, malformed ports
    assert_eq!(
        validate_ui_host_header(None, &allowlist),
        Err(UiSecurityError::MissingHost)
    );
    for disallowed_host in [
        "evil-rebind.attacker.example:7334",
        "tsf-hooks.example.com:7334",
        "192.168.138.4:7334",
        "172.17.0.2:7334",
        "203.0.113.10:7334",
    ] {
        assert!(
            matches!(
                validate_ui_host_header(Some(disallowed_host), &allowlist),
                Err(UiSecurityError::DisallowedHost { .. })
            ),
            "expected DisallowedHost for '{disallowed_host}'"
        );
    }
    for malformed_host in ["", "127.0.0.1:99999", "127.0.0.1/evil", "user@127.0.0.1:7334"] {
        assert!(
            matches!(
                validate_ui_host_header(Some(malformed_host), &allowlist),
                Err(UiSecurityError::MalformedHost { .. } | UiSecurityError::MissingHost)
            ),
            "expected MalformedHost for '{malformed_host}'"
        );
    }

    // Anti-browser guard: ANY Origin or Sec-Fetch-* header (case-insensitive) is rejected!
    for origin_name in ["origin", "Origin", "ORIGIN"] {
        assert!(is_forbidden_browser_header_name(origin_name));
        assert_eq!(
            validate_anti_browser_headers(["host", origin_name]),
            Err(UiSecurityError::BrowserOriginRejected)
        );
        assert_eq!(
            validate_headless_api_request_headers(
                Some("127.0.0.1:7334"),
                ["host", origin_name],
                &allowlist,
            ),
            Err(UiSecurityError::BrowserOriginRejected)
        );
    }

    for sec_fetch_name in [
        "sec-fetch-mode",
        "Sec-Fetch-Mode",
        "SEC-FETCH-SITE",
        "Sec-Fetch-Dest",
        "Sec-Fetch-User",
        "sec-fetch-storage-access",
    ] {
        assert!(
            is_forbidden_browser_header_name(sec_fetch_name),
            "expected '{sec_fetch_name}' to be classified as forbidden browser header"
        );
        assert!(matches!(
            validate_anti_browser_headers(["host", "authorization", sec_fetch_name]),
            Err(UiSecurityError::BrowserSecFetchRejected { .. })
        ));
        assert!(matches!(
            validate_headless_api_request_headers(
                Some("192.168.1.201:7334"),
                ["host", sec_fetch_name],
                &allowlist,
            ),
            Err(UiSecurityError::BrowserSecFetchRejected { .. })
        ));
    }

    // Non-browser headers beginning with "sec-" (e.g., non-fetch headers) or standard native headers pass
    for allowed_name in ["authorization", "accept", "content-type", "user-agent", "sec-ch-ua-custom-none"] {
        if !allowed_name.to_ascii_lowercase().starts_with("sec-fetch-") {
            assert!(!is_forbidden_browser_header_name(allowed_name));
        }
    }

    // Stateless Authorization: Bearer <token> parser
    assert_eq!(extract_bearer_token("Bearer secret-token-123"), Some("secret-token-123"));
    assert_eq!(extract_bearer_token("bearer   secret-token-123  "), Some("secret-token-123"));
    assert_eq!(extract_bearer_token("BEARER\tdeadbeef01"), Some("deadbeef01"));
    assert_eq!(extract_bearer_token(""), None);
    assert_eq!(extract_bearer_token("Bearer"), None);
    assert_eq!(extract_bearer_token("Bearer    "), None);
    assert_eq!(extract_bearer_token("Basic dXNlcjpwYXNz"), None);
    assert_eq!(extract_bearer_token("Bearer two tokens"), None);
}

#[test]
fn builds_compacted_project_channel_tree_and_validates_prompt_concurrency_tokens() {
    let projects = ProjectsConfig::from_toml_str(
        r#"
version = 1

[[projects]]
project_id = "temporal-sdk-zig"
enabled = true
autonomy_mode = "autonomous_squash"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "temporal-sdk-zig"
role = "primary"
"#,
    )
    .unwrap();

    assert_eq!(canonical_ui_channel_path("ops"), GLOBAL_OPS_CHANNEL);
    assert_eq!(canonical_ui_channel_path("inception/"), GLOBAL_INCEPTION_CHANNEL);
    assert_eq!(
        canonical_ui_channel_path("temporal-sdk-zig/prs/"),
        "temporal-sdk-zig/prs"
    );

    let mut metrics = BTreeMap::new();
    metrics.insert(
        "temporal-sdk-zig/prs".into(),
        UiChannelMetric {
            event_count: 4,
            actionable_count: 1,
            latest_cursor_id: 42,
            latest_created_at_ms: Some(1_770_000_000_000),
        },
    );
    metrics.insert(
        GLOBAL_OPS_CHANNEL.into(),
        UiChannelMetric {
            event_count: 2,
            actionable_count: 2,
            latest_cursor_id: 45,
            latest_created_at_ms: Some(1_770_000_050_000),
        },
    );

    let mut blackboard_counts = BTreeMap::new();
    blackboard_counts.insert("temporal-sdk-zig".into(), (3, 2));

    let tree = build_compacted_channel_tree(
        &projects,
        &BTreeSet::new(),
        &metrics,
        &blackboard_counts,
    );

    assert_eq!(tree.projects.len(), 1);
    let zig = &tree.projects[0];
    assert_eq!(zig.project_id, "temporal-sdk-zig");
    assert_eq!(zig.autonomy_mode, AutonomyMode::AutonomousSquash);
    assert_eq!(zig.total_events, 4);
    assert_eq!(zig.actionable_count, 1);
    assert_eq!(zig.active_discoveries, 3);
    assert_eq!(zig.ci_health_steps, 2);
    assert_eq!(zig.channels.len(), ProjectChannelKind::ALL.len());

    // `prs` (has events) and `blackboard` (has discoveries & ci_health) are expanded; idle `tickets`/`schedules`/`climbs` are compacted!
    let by_path: BTreeMap<&str, _> = zig
        .channels
        .iter()
        .map(|c| (c.channel_path.as_str(), c))
        .collect();
    assert!(!by_path["temporal-sdk-zig/prs"].compacted_idle);
    assert!(!by_path["temporal-sdk-zig/blackboard"].compacted_idle);
    assert!(by_path["temporal-sdk-zig/tickets"].compacted_idle);
    assert!(by_path["temporal-sdk-zig/schedules"].compacted_idle);
    assert!(by_path["temporal-sdk-zig/climbs"].compacted_idle);

    assert_eq!(tree.global_channels.len(), 2);
    assert_eq!(tree.global_channels[0].channel_path, GLOBAL_INCEPTION_CHANNEL);
    assert!(tree.global_channels[0].compacted_idle);
    assert_eq!(tree.global_channels[1].channel_path, GLOBAL_OPS_CHANNEL);
    assert!(!tree.global_channels[1].compacted_idle);
    assert_eq!(tree.global_channels[1].actionable_count, 2);

    // Optimistic (prompt_rev, issue_body_sha256) concurrency guard
    let current = PromptConcurrencyToken {
        prompt_rev: 3,
        issue_body_sha256: "sha256-abc".into(),
    };
    assert!(verify_prompt_concurrency(&current, &current).is_ok());

    let stale_rev = PromptConcurrencyToken {
        prompt_rev: 2,
        issue_body_sha256: "sha256-abc".into(),
    };
    let err = verify_prompt_concurrency(&stale_rev, &current).unwrap_err();
    assert_eq!(err.expected_prompt_rev, 2);
    assert_eq!(err.actual_prompt_rev, 3);
}

#[test]
fn derives_canonical_ui_write_through_webhook_echo_keys_and_normalizes_slash_commands() {
    use serde_json::json;
    use tsf_policy::ui::{
        UiWebhookEchoKey, extract_ui_echo_key_from_webhook, normalize_ui_slash_command,
        ui_echo_delivery_key_for_comment, ui_echo_delivery_key_for_issue_label,
        ui_echo_delivery_key_for_pr_merge, ui_echo_delivery_key_for_pr_review,
    };
    use tsf_policy::workitem::SlashCommand;

    // 1. Comment echo key matches `issue_comment.created` webhook payload
    let comment_key = ui_echo_delivery_key_for_comment("MikeAcJones", "Temporal-SDK-Zig", 987_654);
    assert_eq!(
        comment_key,
        "ui-echo:issue_comment:mikeacjones/temporal-sdk-zig:987654"
    );
    let comment_wh = json!({
        "action": "created",
        "repository": { "owner": { "login": "mikeacjones" }, "name": "temporal-sdk-zig" },
        "comment": { "id": 987_654, "body": "/tsf retry" }
    });
    assert_eq!(
        extract_ui_echo_key_from_webhook("issue_comment", &comment_wh),
        Some(UiWebhookEchoKey::Immutable(comment_key))
    );

    // 2. PR review echo key matches `pull_request_review.submitted` webhook payload
    let review_key = ui_echo_delivery_key_for_pr_review("mikeacjones", "IronPath", 55_443);
    assert_eq!(
        extract_ui_echo_key_from_webhook(
            "pull_request_review",
            &json!({
                "action": "submitted",
                "repository": { "owner": { "login": "mikeacjones" }, "name": "IronPath" },
                "review": { "id": 55_443, "state": "approved" }
            })
        ),
        Some(UiWebhookEchoKey::Immutable(review_key))
    );

    // 3. PR merge echo key matches `pull_request.closed` ONLY when `merged == true`
    let merge_key = ui_echo_delivery_key_for_pr_merge("mikeacjones", "SpokenShelf", 17);
    assert_eq!(
        extract_ui_echo_key_from_webhook(
            "pull_request",
            &json!({
                "action": "closed",
                "repository": { "owner": { "login": "mikeacjones" }, "name": "SpokenShelf" },
                "pull_request": { "number": 17, "merged": true }
            })
        ),
        Some(UiWebhookEchoKey::Immutable(merge_key))
    );
    assert_eq!(
        extract_ui_echo_key_from_webhook(
            "pull_request",
            &json!({
                "action": "closed",
                "repository": { "owner": { "login": "mikeacjones" }, "name": "SpokenShelf" },
                "pull_request": { "number": 17, "merged": false }
            })
        ),
        None
    );

    // 4. Label promotion echo key is Consumable so future re-labels on later epochs still fire
    let label_key =
        ui_echo_delivery_key_for_issue_label("mikeacjones", "audiobookshelf-ios", 42, "tsf:ready");
    assert_eq!(
        extract_ui_echo_key_from_webhook(
            "issues",
            &json!({
                "action": "labeled",
                "repository": { "owner": { "login": "mikeacjones" }, "name": "audiobookshelf-ios" },
                "issue": { "number": 42 },
                "label": { "name": "tsf:ready" }
            })
        ),
        Some(UiWebhookEchoKey::Consumable(label_key))
    );

    // 5. UI slash-command normalizer accepts bare or `/tsf`-prefixed commands and rejects non-commands
    for (raw, expected_cmd, expected_body) in [
        ("retry", SlashCommand::Retry, "/tsf retry"),
        ("/tsf review", SlashCommand::Review, "/tsf review"),
        ("verify", SlashCommand::Verify, "/tsf verify"),
        ("/tsf pause", SlashCommand::Pause, "/tsf pause"),
        (
            "rework handle empty queue",
            SlashCommand::Rework {
                instructions: Some("handle empty queue".into()),
            },
            "/tsf rework handle empty queue",
        ),
        (
            "rework Fix CI:\n\n```\nerror: boom\n```\n- item 1",
            SlashCommand::Rework {
                instructions: Some("Fix CI:\n\n```\nerror: boom\n```\n- item 1".into()),
            },
            "/tsf rework Fix CI:\n\n```\nerror: boom\n```\n- item 1",
        ),
        (
            "/tsf rework\nFix CI:\n- item 1",
            SlashCommand::Rework {
                instructions: Some("Fix CI:\n- item 1".into()),
            },
            "/tsf rework Fix CI:\n- item 1",
        ),
    ] {
        let (parsed, rendered) = normalize_ui_slash_command(raw).unwrap();
        assert_eq!(parsed, expected_cmd);
        assert_eq!(rendered, expected_body);
    }
    assert!(normalize_ui_slash_command("ship-everything").is_err());
    assert!(normalize_ui_slash_command("skip-review").is_err());
}
