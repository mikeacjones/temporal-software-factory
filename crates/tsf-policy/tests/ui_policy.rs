use std::collections::{BTreeMap, BTreeSet};

use tsf_policy::config::{AutonomyMode, ProjectsConfig};
use tsf_policy::ui::{
    ADVERSARIAL_PROOF_BLOCK_SCHEMA, CHECK_FAILURE_BLOCK_SCHEMA, CLARIFICATION_REQUEST_BLOCK_SCHEMA,
    CLIMB_RESULT_BLOCK_SCHEMA, CORE_UI_BLOCK_SCHEMAS, DECOMPOSE_PLAN_BLOCK_SCHEMA,
    DISCOVERY_BLOCK_SCHEMA, EXPLORE_REPORT_BLOCK_SCHEMA, FLAKE_SIGHTING_BLOCK_SCHEMA,
    GLOBAL_INCEPTION_CHANNEL, GLOBAL_OPS_CHANNEL, INCEPTION_OPTIONS_BLOCK_SCHEMA,
    OPS_FAULT_BLOCK_SCHEMA, ProjectChannelKind, PromptConcurrencyToken, RELEASE_GATE_BLOCK_SCHEMA,
    REVIEW_FINDING_BLOCK_SCHEMA, SCOUT_DIGEST_BLOCK_SCHEMA, UiBlockSchema, UiChannelMetric,
    UiSecurityError, build_compacted_channel_tree, canonical_ui_channel_path,
    validate_ui_host_header, validate_ui_origin_header, verify_prompt_concurrency,
};
use tsf_policy::webhook::CidrAllowlist;

fn default_ui_allowlist() -> CidrAllowlist {
    CidrAllowlist::from_strings(&[
        "127.0.0.0/8".into(),
        "192.168.3.0/24".into(),
        "192.168.101.0/24".into(),
    ])
    .expect("valid default allowlist")
}

#[test]
fn parses_all_core_and_phase2_ui_block_schemas_with_forward_compatible_unknown_fallback() {
    assert_eq!(CORE_UI_BLOCK_SCHEMAS.len(), 9);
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
        CLARIFICATION_REQUEST_BLOCK_SCHEMA,
        EXPLORE_REPORT_BLOCK_SCHEMA,
        DECOMPOSE_PLAN_BLOCK_SCHEMA,
        SCOUT_DIGEST_BLOCK_SCHEMA,
    ] {
        let parsed = UiBlockSchema::parse(expected);
        assert!(parsed.is_known(), "schema {expected} must be recognized");
        assert_eq!(parsed.as_str(), expected);
    }

    let custom = UiBlockSchema::parse("future-widget@2");
    assert!(!custom.is_known());
    assert_eq!(custom, UiBlockSchema::Unknown("future-widget@2".into()));
    assert_eq!(custom.as_str(), "future-widget@2");
}

#[test]
fn host_and_origin_validation_allows_loopback_wireguard_and_lan_while_blocking_dns_rebinding_and_csrf() {
    let allowlist = default_ui_allowlist();

    // Allowed Host authorities across loopback, WireGuard (192.168.3.0/24), and home LAN (192.168.101.0/24)
    for valid_host in [
        "127.0.0.1:7334",
        "127.0.0.1",
        "localhost:7334",
        "LOCALHOST:7334",
        "[::1]:7334",
        "192.168.3.1:7334",
        "192.168.101.201:7334",
    ] {
        assert!(
            validate_ui_host_header(Some(valid_host), &allowlist).is_ok(),
            "expected valid Host '{valid_host}'"
        );
    }

    // Disallowed Host headers: missing, DNS rebinding domains, container bridges, WAN IPs, malformed ports
    assert_eq!(
        validate_ui_host_header(None, &allowlist),
        Err(UiSecurityError::MissingHost)
    );
    for disallowed_host in [
        "evil-rebind.attacker.example:7334",
        "tsf-hooks.cruzjones.tv:7334",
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

    // Read-only GET without Origin passes when Host is valid, but cross-origin GET is rejected!
    assert_eq!(
        validate_ui_origin_header(None, Some("127.0.0.1:7334"), false, &allowlist),
        Ok(())
    );
    assert!(matches!(
        validate_ui_origin_header(
            Some("https://evil.example"),
            Some("127.0.0.1:7334"),
            false,
            &allowlist
        ),
        Err(UiSecurityError::DisallowedOrigin { .. })
    ));

    // State-changing POST requires matching Origin == Host within allowlist
    assert_eq!(
        validate_ui_origin_header(None, Some("127.0.0.1:7334"), true, &allowlist),
        Err(UiSecurityError::MissingOrigin)
    );
    assert!(matches!(
        validate_ui_origin_header(Some("null"), Some("127.0.0.1:7334"), true, &allowlist),
        Err(UiSecurityError::MalformedOrigin { .. })
    ));
    assert!(matches!(
        validate_ui_origin_header(
            Some("http://192.168.3.1:7334"),
            Some("127.0.0.1:7334"),
            true,
            &allowlist
        ),
        Err(UiSecurityError::OriginHostMismatch { .. })
    ));
    assert_eq!(
        validate_ui_origin_header(
            Some("http://192.168.3.1:7334"),
            Some("192.168.3.1:7334"),
            true,
            &allowlist
        ),
        Ok(())
    );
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
