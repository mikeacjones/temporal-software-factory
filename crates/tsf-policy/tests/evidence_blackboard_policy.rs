use tsf_policy::evidence::{
    CI_HEALTH_ROLLING_WINDOW_MS, CiHealthStepSummary, DISCOVERY_BLOCK_SCHEMA, DISCOVERY_TTL_MS,
    EvidenceBlackboardInput, FLAKE_SIGHTING_BLOCK_SCHEMA, MAX_BLACKBOARD_BYTES,
    MAX_BLACKBOARD_ENTRIES_PER_STREAM, compute_discovery_anchor_hash,
    discovery_id_from_anchor_hash, is_discovery_staled_by_push, normalize_discovery_paths,
    render_evidence_blackboard_for_role,
};
use tsf_policy::implement::PromptDiscoveryInput;
use tsf_policy::mcp::{
    AgentTaskRole, ContextStreamKind, DiscoveryKind, McpToolKind, can_call_tool,
    can_read_context_stream,
};

#[test]
fn role_grant_matrix_and_prompt_renderer_enforce_strict_stream_isolation_and_8kib_20_entry_bounds() {
    assert_eq!(DISCOVERY_TTL_MS, 30 * 24 * 60 * 60 * 1000);
    assert_eq!(CI_HEALTH_ROLLING_WINDOW_MS, 30 * 24 * 60 * 60 * 1000);
    assert_eq!(MAX_BLACKBOARD_ENTRIES_PER_STREAM, 20);
    assert_eq!(MAX_BLACKBOARD_BYTES, 8 * 1024);
    assert_eq!(DISCOVERY_BLOCK_SCHEMA, "discovery@1");
    assert_eq!(FLAKE_SIGHTING_BLOCK_SCHEMA, "flake-sighting@1");

    let discoveries: Vec<PromptDiscoveryInput> = (0..28)
        .map(|i| PromptDiscoveryInput {
            kind: "root_cause".into(),
            repo: "mikeacjones/audiobookshelf-ios".into(),
            paths: vec![format!("Sources/Feature{i}.swift")],
            symbol: Some(format!("handleEvent{i}")),
            summary: format!("Discovery #{i}: {}", "x".repeat(360)),
        })
        .collect();
    let ci_health: Vec<CiHealthStepSummary> = (0..25)
        .map(|i| CiHealthStepSummary {
            repo: "mikeacjones/audiobookshelf-ios".into(),
            step_name: format!("step-{i:02}"),
            pass_count: 18,
            flake_count: if i % 3 == 0 { 2 } else { 0 },
            fail_count: 1,
            refused_count: 0,
            latest_recorded_at_ms: 1_765_400_000_000,
        })
        .collect();
    let input = EvidenceBlackboardInput {
        discoveries,
        ci_health,
    };

    // 1. Cold Brakes (`AutomatedReview`, Stage-2 `AdversarialVerify`) + leak-sensitive/pre-repo
    //    roles (`PublicRelease`, `Inception`) MUST receive zero discoveries and zero ci-health.
    for denied_role in [
        AgentTaskRole::AutomatedReview,
        AgentTaskRole::AdversarialVerify,
        AgentTaskRole::PublicRelease,
        AgentTaskRole::Inception,
    ] {
        assert!(!can_read_context_stream(
            denied_role,
            ContextStreamKind::Discoveries
        ));
        assert!(!can_read_context_stream(
            denied_role,
            ContextStreamKind::CiHealth
        ));
        assert!(!can_call_tool(denied_role, McpToolKind::RecordDiscovery));

        let rendered = render_evidence_blackboard_for_role(denied_role, &input);
        assert!(
            rendered.markdown.is_empty(),
            "role {denied_role} must never receive blackboard markdown"
        );
        assert_eq!(rendered.included_discoveries, 0);
        assert_eq!(rendered.discoveries_bytes, 0);
        assert_eq!(rendered.included_ci_health, 0);
        assert_eq!(rendered.ci_health_bytes, 0);
    }

    // 2. `Implement`, `Rework`, `Explore`, `Decompose`, `Wayfinder`:
    //    authorized for `<project>/discoveries` ONLY (`ci_health` hidden!), bounded `<= 20` & `<= 8 KiB`.
    for disc_only_role in [
        AgentTaskRole::Implement,
        AgentTaskRole::Rework,
        AgentTaskRole::Explore,
        AgentTaskRole::Decompose,
        AgentTaskRole::Wayfinder,
    ] {
        assert!(can_read_context_stream(
            disc_only_role,
            ContextStreamKind::Discoveries
        ));
        assert!(!can_read_context_stream(
            disc_only_role,
            ContextStreamKind::CiHealth
        ));

        let rendered = render_evidence_blackboard_for_role(disc_only_role, &input);
        assert!(rendered.included_discoveries > 0);
        assert!(rendered.included_discoveries <= 20);
        assert!(rendered.discoveries_bytes <= 8 * 1024);
        assert_eq!(rendered.included_ci_health, 0);
        assert_eq!(rendered.ci_health_bytes, 0);
        assert!(rendered.markdown.len() <= 8 * 1024);
        assert!(rendered.markdown.contains("## Project Discoveries"));
        assert!(!rendered.markdown.contains("CI Health"));
    }

    // 3. `Scout`, `Ratchet`, `Retro`:
    //    authorized for BOTH `<project>/discoveries` AND `<project>/ci-health`, bounded `<= 20` & `<= 8 KiB`.
    for both_role in [
        AgentTaskRole::Scout,
        AgentTaskRole::Ratchet,
        AgentTaskRole::Retro,
    ] {
        assert!(can_read_context_stream(
            both_role,
            ContextStreamKind::Discoveries
        ));
        assert!(can_read_context_stream(
            both_role,
            ContextStreamKind::CiHealth
        ));

        let rendered = render_evidence_blackboard_for_role(both_role, &input);
        assert!(rendered.included_discoveries > 0);
        assert!(rendered.included_discoveries <= 20);
        assert!(rendered.included_ci_health > 0);
        assert!(rendered.included_ci_health <= 20);
        assert!(rendered.discoveries_bytes <= 8 * 1024);
        assert!(rendered.ci_health_bytes <= 8 * 1024);
        assert!(
            rendered.markdown.len() <= 8 * 1024,
            "combined blackboard section ({}) must respect 8 KiB cap",
            rendered.markdown.len()
        );
        assert!(rendered.markdown.contains("## Project Discoveries"));
        assert!(rendered.markdown.contains("## Rolling 30-Day CI Health"));
    }
}

#[test]
fn discovery_anchor_hash_canonicalizes_paths_and_path_staleness_matches_exact_dir_and_globs_per_repo() {
    let norm_a = normalize_discovery_paths(&[
        "./Sources/Player/AudioEngine.swift".into(),
        "Sources/Player/Queue.swift".into(),
        "Sources/Player/AudioEngine.swift".into(),
    ]);
    let norm_b = normalize_discovery_paths(&[
        "/Sources/Player/Queue.swift".into(),
        "Sources/Player/AudioEngine.swift/".into(),
    ]);
    assert_eq!(
        norm_a,
        vec![
            "Sources/Player/AudioEngine.swift".to_string(),
            "Sources/Player/Queue.swift".to_string(),
        ]
    );
    assert_eq!(norm_a, norm_b);

    let h1 = compute_discovery_anchor_hash(
        "audiobookshelf-ios",
        "mikeacjones/audiobookshelf-ios",
        DiscoveryKind::Invariant,
        &norm_a,
        Some(" AudioEngine.start "),
    );
    let h2 = compute_discovery_anchor_hash(
        "audiobookshelf-ios",
        "mikeacjones/audiobookshelf-ios",
        DiscoveryKind::Invariant,
        &norm_b,
        Some("AudioEngine.start"),
    );
    assert_eq!(h1, h2);
    assert_eq!(discovery_id_from_anchor_hash(&h1).len(), 21); // "disc-" + 16 hex

    // Exact file touch on matching repo -> stale
    assert!(is_discovery_staled_by_push(
        "mikeacjones/audiobookshelf-ios",
        &["Sources/Player/AudioEngine.swift".into()],
        "mikeacjones",
        "audiobookshelf-ios",
        &["README.md".into(), "Sources/Player/AudioEngine.swift".into()],
    ));

    // Short repo slug in discovery matches pushed repo name
    assert!(is_discovery_staled_by_push(
        "audiobookshelf-ios",
        &["Sources/Player".into()],
        "mikeacjones",
        "audiobookshelf-ios",
        &["Sources/Player/Nested/Track.swift".into()],
    ));

    // Glob pattern in discovery paths matches touched file
    assert!(is_discovery_staled_by_push(
        "mikeacjones/audiobookshelf-ios",
        &["Sources/**/Player*.swift".into()],
        "mikeacjones",
        "audiobookshelf-ios",
        &["Sources/UI/PlayerView.swift".into()],
    ));

    // False segment prefix ("Sources/Play" vs "Sources/Player.swift") MUST NOT false-match!
    assert!(!is_discovery_staled_by_push(
        "mikeacjones/audiobookshelf-ios",
        &["Sources/Play".into()],
        "mikeacjones",
        "audiobookshelf-ios",
        &["Sources/Player.swift".into()],
    ));

    // Push on a sibling companion repo MUST NOT stale a discovery anchored to primary repo!
    assert!(!is_discovery_staled_by_push(
        "mikeacjones/audiobookshelf-ios",
        &["Sources/Player/AudioEngine.swift".into()],
        "mikeacjones",
        "abs-companion",
        &["Sources/Player/AudioEngine.swift".into()],
    ));
}
