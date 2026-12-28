use std::collections::BTreeSet;

use schemars::schema_for;
use tsf_policy::mcp::{
    AgentTaskRole, ArtifactFormat, ChangeKind, ChildSpec, ClimbOutcomeProposal, ClimbStatus,
    CodeChangeProposal, ContextStreamKind, DecomposePlanProposal, GetCheckLogParams,
    GetContextParams, McpToolKind, ProposedTicket, RecordDiscoveryParams, ReviewFinding,
    ReviewVerdictProposal, RunProposal, ScoutReportProposal, ScoutStatus, SimplifyOutcomeProposal,
    StageArtifactParams, SubmitProposalParams, can_call_tool, can_read_agent_pr_prose,
    can_read_context_stream, can_read_prior_attempts, detect_artifact_format,
    extract_tsf_artifact_refs, has_uint64_format, is_proposal_allowed_for_role,
    validate_changed_paths, validate_decompose_dag, validate_proposal_structure,
    validate_tsf_toml_update,
};

#[test]
fn role_read_write_grant_matrix_enforces_cold_brake_isolation() {
    // Cold Brakes (`AutomatedReview` and Stage-2 `AdversarialVerify`) MUST be denied
    // discoveries, ci_health, agent PR prose, prior_attempts, get_check_log, record_discovery, stage_artifact.
    for cold_role in [
        AgentTaskRole::AutomatedReview,
        AgentTaskRole::AdversarialVerify,
    ] {
        assert!(can_read_context_stream(
            cold_role,
            ContextStreamKind::IssueComments
        ));
        assert!(can_read_context_stream(
            cold_role,
            ContextStreamKind::Commits
        ));

        // Prior review rounds (`PrThreads`), Evidence blackboard (`Discoveries`, `CiHealth`),
        // agent PR prose (`PrProse`), and `PriorAttempts` MUST all return `false` (`PermissionDenied`).
        assert!(!can_read_context_stream(
            cold_role,
            ContextStreamKind::PrThreads
        ));
        assert!(!can_read_context_stream(
            cold_role,
            ContextStreamKind::Discoveries
        ));
        assert!(!can_read_context_stream(
            cold_role,
            ContextStreamKind::CiHealth
        ));
        assert!(!can_read_agent_pr_prose(cold_role));
        assert!(!can_read_prior_attempts(cold_role));

        assert!(can_call_tool(cold_role, McpToolKind::GetContext));
        assert!(can_call_tool(cold_role, McpToolKind::SubmitProposal));
        assert!(!can_call_tool(cold_role, McpToolKind::GetCheckLog));
        assert!(!can_call_tool(cold_role, McpToolKind::RecordDiscovery));
        assert!(!can_call_tool(cold_role, McpToolKind::StageArtifact));
    }

    // Implement & Rework: can read discoveries, call get_check_log/record_discovery/stage_artifact; hidden ci_health.
    for dev_role in [AgentTaskRole::Implement, AgentTaskRole::Rework] {
        assert!(can_read_context_stream(
            dev_role,
            ContextStreamKind::Discoveries
        ));
        assert!(!can_read_context_stream(
            dev_role,
            ContextStreamKind::CiHealth
        ));
        assert!(can_call_tool(dev_role, McpToolKind::GetCheckLog));
        assert!(can_call_tool(dev_role, McpToolKind::RecordDiscovery));
        assert!(can_call_tool(dev_role, McpToolKind::StageArtifact));
        assert!(can_read_agent_pr_prose(dev_role));
        assert!(can_read_prior_attempts(dev_role));
    }

    //MCP get_context wire surface strictly exposes ONLY the 5 Spec §1.5 stream kinds.
    for valid_kind in [
        "issue_comments",
        "pr_threads",
        "commits",
        "discoveries",
        "ci_health",
    ] {
        let parsed: Result<GetContextParams, _> =
            serde_json::from_value(serde_json::json!({ "kind": valid_kind }));
        assert!(parsed.is_ok(), "get_context must accept '{valid_kind}'");
    }
    for non_spec_kind in ["pr_prose", "prior_attempts"] {
        let parsed: Result<GetContextParams, _> =
            serde_json::from_value(serde_json::json!({ "kind": non_spec_kind }));
        assert!(
            parsed.is_err(),
            "get_context wire surface must reject non-spec kind '{non_spec_kind}'"
        );
    }
    let schema_json = serde_json::to_string(&schema_for!(GetContextParams)).unwrap();
    assert!(!schema_json.contains("pr_prose"));
    assert!(!schema_json.contains("prior_attempts"));

    // Scout, Ratchet, Retro: can read ci_health; record_discovery allowed for Scout & Ratchet (not Retro).
    for ops_role in [
        AgentTaskRole::Scout,
        AgentTaskRole::Ratchet,
        AgentTaskRole::Retro,
    ] {
        assert!(can_read_context_stream(
            ops_role,
            ContextStreamKind::CiHealth
        ));
        assert!(can_read_context_stream(
            ops_role,
            ContextStreamKind::Discoveries
        ));
    }
    assert!(can_call_tool(
        AgentTaskRole::Scout,
        McpToolKind::RecordDiscovery
    ));
    assert!(can_call_tool(
        AgentTaskRole::Ratchet,
        McpToolKind::RecordDiscovery
    ));
    assert!(!can_call_tool(
        AgentTaskRole::Retro,
        McpToolKind::RecordDiscovery
    ));
    assert!(can_call_tool(
        AgentTaskRole::Ratchet,
        McpToolKind::GetCheckLog
    ));
    assert!(can_call_tool(
        AgentTaskRole::Retro,
        McpToolKind::GetCheckLog
    ));
    assert!(!can_call_tool(
        AgentTaskRole::Scout,
        McpToolKind::GetCheckLog
    ));

    // Explore can call record_discovery, Decompose and Wayfinder cannot.
    assert!(can_call_tool(
        AgentTaskRole::Explore,
        McpToolKind::RecordDiscovery
    ));
    assert!(!can_call_tool(
        AgentTaskRole::Decompose,
        McpToolKind::RecordDiscovery
    ));
    assert!(!can_call_tool(
        AgentTaskRole::Wayfinder,
        McpToolKind::RecordDiscovery
    ));
}

#[test]
fn proposal_role_lock_and_code_change_validation() {
    let valid_code_change = RunProposal::CodeChange(CodeChangeProposal {
        pr_title: "feat: add rmcp broker".into(),
        summary_md: "Adds host broker.".into(),
        evidence_md: "Verified screenshot ![ok](tsf-artifact://abc123.png).".into(),
        merge_danger_md: "Low risk; new module.".into(),
        change_kind: ChangeKind::NewFeature,
        review_replies: vec![],
    });

    assert!(is_proposal_allowed_for_role(
        AgentTaskRole::Implement,
        &valid_code_change
    ));
    assert!(is_proposal_allowed_for_role(
        AgentTaskRole::Rework,
        &valid_code_change
    ));
    assert!(!is_proposal_allowed_for_role(
        AgentTaskRole::AutomatedReview,
        &valid_code_change
    ));
    // Spec §2.1 #11: Retro opens a tsf/retro-* PR (CodeChange) or submits a noop outcome.
    assert!(is_proposal_allowed_for_role(
        AgentTaskRole::Retro,
        &valid_code_change
    ));
    let retro_noop_scout = RunProposal::ScoutReport(ScoutReportProposal {
        status: ScoutStatus::Noop,
        reason: Some("no regressions or churn found".into()),
        tickets: vec![],
        next_cursor_json: None,
    });
    assert!(is_proposal_allowed_for_role(
        AgentTaskRole::Retro,
        &retro_noop_scout
    ));
    let retro_noop_climb = RunProposal::ClimbOutcome(tsf_policy::mcp::ClimbOutcomeProposal {
        status: tsf_policy::mcp::ClimbStatus::Noop,
        hypothesis: "no improvements needed".into(),
        reason: Some("metrics flat".into()),
        code_change: None,
    });
    assert!(is_proposal_allowed_for_role(
        AgentTaskRole::Retro,
        &retro_noop_climb
    ));
    let retro_disallowed_explore = RunProposal::ExploreProposal(tsf_policy::mcp::ExploreProposal {
        outcome: tsf_policy::mcp::ExploreOutcome::ReadyWithFindings,
        close_reason: None,
        findings_md: "explore".into(),
        repro_cmd: None,
        contract: None,
    });
    assert!(!is_proposal_allowed_for_role(
        AgentTaskRole::Retro,
        &retro_disallowed_explore
    ));

    let refs = extract_tsf_artifact_refs("See ![ui](tsf-artifact://abc123.png) and tsf-artifact://def456.webp.");
    assert!(refs.contains("abc123.png"));
    assert!(refs.contains("def456.webp"));

    // Fails when referenced artifact was not staged in this Run.
    let empty_staged = BTreeSet::new();
    let errs = validate_proposal_structure(
        AgentTaskRole::Implement,
        &valid_code_change,
        &empty_staged,
    )
    .expect_err("unstaged artifact must fail");
    assert!(errs.iter().any(|e| e.contains("abc123.png")));

    // Succeeds once artifact is staged.
    let mut staged = BTreeSet::new();
    staged.insert("abc123.png".to_string());
    assert!(
        validate_proposal_structure(AgentTaskRole::Implement, &valid_code_change, &staged).is_ok()
    );

    // Rejects missing pr-skill sections.
    let incomplete = RunProposal::CodeChange(CodeChangeProposal {
        pr_title: "  ".into(),
        summary_md: "ok".into(),
        evidence_md: "".into(),
        merge_danger_md: "ok".into(),
        change_kind: ChangeKind::Bugfix,
        review_replies: vec![],
    });
    let errs = validate_proposal_structure(AgentTaskRole::Implement, &incomplete, &staged)
        .expect_err("empty pr_title and evidence_md must fail");
    assert!(errs.len() >= 2);
}

#[test]
fn decompose_dag_cycle_and_scout_report_validation() {
    let sample_contract = tsf_policy::contract::VerificationContract {
        expected_change_kind: ChangeKind::NewFeature,
        verifications: vec![tsf_policy::contract::ContractCheck {
            name: "unit".into(),
            cmd: "cargo test".into(),
            tier: tsf_policy::config::CheckTier::Hermetic,
            expect_fail_on_base: false,
        }],
        must_touch_globs: vec![],
        must_not_modify_globs: vec![],
        behavioral_criteria: vec![],
    };

    let cyclic = DecomposePlanProposal {
        rationale_md: None,
        children: vec![
            ChildSpec {
                id: "a".into(),
                title: "A".into(),
                body_md: "body".into(),
                depends_on: vec!["b".into()],
                external_blocked_by: Vec::new(),
                contract: Some(sample_contract.clone()),
            },
            ChildSpec {
                id: "b".into(),
                title: "B".into(),
                body_md: "body".into(),
                depends_on: vec!["a".into()],
                external_blocked_by: Vec::new(),
                contract: Some(sample_contract.clone()),
            },
        ],
    };
    assert!(validate_decompose_dag(&cyclic).is_err());

    let acyclic = DecomposePlanProposal {
        rationale_md: None,
        children: vec![
            ChildSpec {
                id: "a".into(),
                title: "A".into(),
                body_md: "body".into(),
                depends_on: vec![],
                external_blocked_by: Vec::new(),
                contract: Some(sample_contract.clone()),
            },
            ChildSpec {
                id: "b".into(),
                title: "B".into(),
                body_md: "body".into(),
                depends_on: vec!["a".into()],
                external_blocked_by: Vec::new(),
                contract: Some(sample_contract),
            },
        ],
    };
    assert!(validate_decompose_dag(&acyclic).is_ok());

    let too_many_tickets = RunProposal::ScoutReport(ScoutReportProposal {
        status: ScoutStatus::ProposeTickets,
        reason: None,
        tickets: (0..4)
            .map(|i| ProposedTicket {
                dedupe_key: format!("k-{i}"),
                title: format!("T {i}"),
                body_md: "body".into(),
                labels: vec![],
                contract: tsf_policy::contract::VerificationContract {
                    expected_change_kind: ChangeKind::Bugfix,
                    verifications: vec![],
                    must_touch_globs: vec![],
                    must_not_modify_globs: vec![],
                    behavioral_criteria: vec![],
                },
            })
            .collect(),
        next_cursor_json: None,
    });
    assert!(
        validate_proposal_structure(AgentTaskRole::Scout, &too_many_tickets, &BTreeSet::new())
            .is_err()
    );
}

#[test]
fn path_boundaries_tsf_toml_guard_and_artifact_magic_bytes() {
    let bad_paths = vec![
        ".github/workflows/ci.yml".into(),
        ".agents/mcp_config.json".into(),
        "scripts/parity-check.sh".into(),
        "src/lib.rs".into(),
    ];
    let immutable = vec!["scripts/parity-check*.sh".into(), ".tsf.toml".into()];
    let errs = validate_changed_paths(&bad_paths, &immutable).expect_err("must reject forbidden");
    assert!(errs.iter().any(|e| e.contains(".github/workflows/ci.yml")));
    assert!(errs.iter().any(|e| e.contains(".agents/mcp_config.json")));
    assert!(errs.iter().any(|e| e.contains("scripts/parity-check.sh")));

    assert!(validate_changed_paths(&["src/lib.rs".into()], &immutable).is_ok());

    // `.tsf.toml` guard rejects empty `[[checks]]`
    let empty_checks_toml = r#"
version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 15
[git]
base_branch = "main"
checks = []
"#;
    assert!(validate_tsf_toml_update(empty_checks_toml).is_err());

    // Artifact magic bytes
    assert_eq!(
        detect_artifact_format(b"\x89PNG\r\n\x1a\nrest"),
        Some(ArtifactFormat::Png)
    );
    assert_eq!(
        detect_artifact_format(b"RIFF\x24\x00\x00\x00WEBPpayload"),
        Some(ArtifactFormat::Webp)
    );
    assert_eq!(
        detect_artifact_format(b"<?xml version=\"1.0\"?><svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"),
        Some(ArtifactFormat::Svg)
    );
    assert_eq!(detect_artifact_format(b"#!/bin/sh\necho hi"), None);
}

#[test]
fn generated_mcp_tool_schemas_contain_zero_uint64_formats() {
    let schemas = [
        serde_json::to_value(schema_for!(GetContextParams)).unwrap(),
        serde_json::to_value(schema_for!(GetCheckLogParams)).unwrap(),
        serde_json::to_value(schema_for!(RecordDiscoveryParams)).unwrap(),
        serde_json::to_value(schema_for!(StageArtifactParams)).unwrap(),
        serde_json::to_value(schema_for!(SubmitProposalParams)).unwrap(),
        serde_json::to_value(schema_for!(RunProposal)).unwrap(),
        serde_json::to_value(schema_for!(ReviewVerdictProposal)).unwrap(),
        serde_json::to_value(schema_for!(SimplifyOutcomeProposal)).unwrap(),
        serde_json::to_value(schema_for!(ClimbOutcomeProposal)).unwrap(),
    ];

    for (idx, schema) in schemas.iter().enumerate() {
        assert!(
            !has_uint64_format(schema),
            "schema #{idx} MUST NOT emit uint64 format (causes claude stderr warnings): {schema}"
        );
    }

    // Confirm ReviewFinding line numbers are signed i64
    let _ = ReviewFinding {
        repo: "demo".into(),
        path: "src/lib.rs".into(),
        start_line: 10,
        end_line: 12,
        message: "fix".into(),
        suggestion: None,
    };
    let _ = ClimbStatus::Candidate;

    let draft07_raw = tsf_policy::mcp::submit_proposal_json_schema();
    let draft07_val: serde_json::Value =
        serde_json::from_str(&draft07_raw).expect("valid draft-07 JSON schema");
    assert_eq!(
        draft07_val.get("$schema").and_then(|v| v.as_str()),
        Some("http://json-schema.org/draft-07/schema#"),
        "claude --json-schema requires Draft-07 $schema, never Draft 2020-12"
    );
    assert!(!has_uint64_format(&draft07_val));
    let suggestion_desc = draft07_val
        .pointer("/definitions/ReviewFinding/properties/suggestion/description")
        .and_then(|v| v.as_str())
        .expect("ReviewFinding.suggestion must carry a JSON Schema description");
    assert!(
        suggestion_desc.contains("never English prose"),
        "ReviewFinding.suggestion description must forbid prose in GitHub suggestion blocks: {suggestion_desc}"
    );
}

#[test]
fn explore_proposal_routing_outcomes_validate_and_serialize_cleanly() {
    use tsf_policy::mcp::{ExploreCloseReason, ExploreOutcome, ExploreProposal};

    let staged = BTreeSet::new();
    for (outcome, expected_wire) in [
        (ExploreOutcome::NeedsWayfinderSpec, "\"needs_wayfinder_spec\""),
        (ExploreOutcome::NeedsDecompose, "\"needs_decompose\""),
    ] {
        assert_eq!(serde_json::to_string(&outcome).unwrap(), expected_wire);
        assert_eq!(
            serde_json::from_str::<ExploreOutcome>(expected_wire).unwrap(),
            outcome
        );

        let valid = RunProposal::ExploreProposal(ExploreProposal {
            outcome,
            close_reason: None,
            findings_md: "Large cross-cutting feature spanning storage, policy, and CLI.".into(),
            repro_cmd: None,
            contract: None,
        });
        assert!(is_proposal_allowed_for_role(AgentTaskRole::Explore, &valid));
        assert!(validate_proposal_structure(AgentTaskRole::Explore, &valid, &staged).is_ok());

        // Rejects empty findings_md
        let empty_findings = RunProposal::ExploreProposal(ExploreProposal {
            outcome,
            close_reason: None,
            findings_md: "   ".into(),
            repro_cmd: None,
            contract: None,
        });
        let errs = validate_proposal_structure(AgentTaskRole::Explore, &empty_findings, &staged)
            .expect_err("empty findings_md must be rejected");
        assert!(errs.iter().any(|e| e.contains("findings_md")));

        // Rejects close_reason when outcome != RecommendClose
        let bad_close = RunProposal::ExploreProposal(ExploreProposal {
            outcome,
            close_reason: Some(ExploreCloseReason::OutOfScope),
            findings_md: "Needs spec".into(),
            repro_cmd: None,
            contract: None,
        });
        let errs = validate_proposal_structure(AgentTaskRole::Explore, &bad_close, &staged)
            .expect_err("close_reason must be rejected on routing outcomes");
        assert!(errs.iter().any(|e| e.contains("close_reason")));
    }
}

#[test]
fn role_mcp_instructions_and_allowlists_match_grant_matrix_without_advertising_denied_capabilities() {
    use tsf_policy::mcp::{
        allowed_context_streams_for_role, allowed_tools_for_role, format_role_mcp_instructions,
    };

    // Cold-brake review & arbiter roles: strictly get_context + submit_proposal, strictly issue_comments + commits.
    for role in [
        AgentTaskRole::AutomatedReview,
        AgentTaskRole::JudgementCallArbiter,
        AgentTaskRole::AdversarialVerify,
    ] {
        assert_eq!(
            allowed_tools_for_role(role),
            vec![McpToolKind::GetContext, McpToolKind::SubmitProposal],
            "unexpected tool allowlist for {role:?}"
        );
        assert_eq!(
            allowed_context_streams_for_role(role),
            vec![ContextStreamKind::IssueComments, ContextStreamKind::Commits],
            "unexpected stream allowlist for {role:?}"
        );
        let instr = format_role_mcp_instructions(role, false);
        assert!(!instr.contains("record_discovery"), "{instr}");
        assert!(!instr.contains("get_check_log"), "{instr}");
        assert!(!instr.contains("stage_artifact"), "{instr}");
        assert!(!instr.contains("pr_threads"), "{instr}");
        assert!(!instr.contains("discoveries"), "{instr}");
        assert!(!instr.contains("ci_health"), "{instr}");

        let codex_instr = format_role_mcp_instructions(role, true);
        assert!(codex_instr.contains("`mcp__tsf__get_context`"), "{codex_instr}");
        assert!(codex_instr.contains("`mcp__tsf__submit_proposal`"), "{codex_instr}");
        assert!(!codex_instr.contains("record_discovery"), "{codex_instr}");
        assert!(!codex_instr.contains("pr_threads"), "{codex_instr}");
    }

    // Wayfinder & Decompose: no record_discovery, no ci_health.
    for role in [AgentTaskRole::Wayfinder, AgentTaskRole::Decompose] {
        assert!(!allowed_tools_for_role(role).contains(&McpToolKind::RecordDiscovery));
        assert!(!allowed_context_streams_for_role(role).contains(&ContextStreamKind::CiHealth));
        assert!(allowed_context_streams_for_role(role).contains(&ContextStreamKind::Discoveries));
    }

    // Implement & Rework: all 5 tools, no ci_health stream.
    for role in [AgentTaskRole::Implement, AgentTaskRole::Rework] {
        assert_eq!(allowed_tools_for_role(role).len(), 5);
        assert!(!allowed_context_streams_for_role(role).contains(&ContextStreamKind::CiHealth));
        assert!(allowed_context_streams_for_role(role).contains(&ContextStreamKind::PrThreads));
    }

    // Scout: includes ci_health and record_discovery, excludes stage_artifact.
    assert!(allowed_context_streams_for_role(AgentTaskRole::Scout).contains(&ContextStreamKind::CiHealth));
    assert!(allowed_tools_for_role(AgentTaskRole::Scout).contains(&McpToolKind::RecordDiscovery));
    assert!(!allowed_tools_for_role(AgentTaskRole::Scout).contains(&McpToolKind::StageArtifact));
}
