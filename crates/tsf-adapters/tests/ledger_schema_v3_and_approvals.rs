//! Integration tests for `runs-ledger.db` Schema v3 migration, deterministic vs. agent proposals,
//! strict 15-minute `ApprovalManifest` bindings, crash-safe two-phase approval consumption,
//! independent 365-day approval audit retention across 30-day session pruning, secret redaction,
//! 14-day delta compaction + `410 Gone` (`ResyncRequired`), writer-lease fencing, Feature Requests,
//! all 11 `HumanOnlyBlockerKind` variants, per-device credentials, and ECDSA P-256 TLS SPKI pinning.

use rusqlite::{Connection, params};
use serde_json::json;
use tempfile::TempDir;
use tsf_adapters::console_auth::{
    ConsoleAuthError, PairingChallengeStore, ensure_console_tls_identity,
};
use tsf_adapters::ledger::{LEDGER_SCHEMA_VERSION, RunRecord, RunsLedger};
use tsf_adapters::ledger_sessions::{
    AttachSessionParams, BootstrapStepRow, ClaimApprovalParams, ClaimedApproval,
    CreateFeatureRequestParams, CreateHumanOnlyBlockerParams, CreateProposalAndApprovalParams,
    CreateSessionParams, SessionLedgerError, SubmitTurnParams, scrub_secrets,
};
use tsf_policy::console_contracts::{
    APPROVAL_MANIFEST_TTL_MS, ApprovalDecision, ApprovalDecisionRequest, ApprovalStatus,
    ApprovalVerificationError, AttachmentMode, CallerAuthority, CheckpointPackageDto,
    ConsoleDevicePlatform, ConsoleFeatureInvolvement, ConsoleFeaturePlanningLimits,
    ConsoleHumanOnlyBlockerKind, ConsoleHumanOnlyBlockerStatus, ConsolePlanAuthorizationState,
    ProposalKind, ProposalOrigin, RequiredAuthority, SessionEventKind, SessionExecutionMode,
    SessionProfile, SessionState, WRITER_LEASE_TTL_MS,
};
use tsf_policy::feature::VerificationRequirement;

#[test]
fn schema_v2_to_v3_migration_is_additive_idempotent_and_fk_clean() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("runs-ledger.db");

    // Seed a real Schema v2 database with existing v1/v2 rows.
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE runs (
                 run_ulid TEXT PRIMARY KEY,
                 workitem_id TEXT NOT NULL,
                 project_id TEXT NOT NULL,
                 repo TEXT NOT NULL,
                 task TEXT NOT NULL,
                 tier TEXT NOT NULL,
                 runner_pool TEXT NOT NULL,
                 harness TEXT,
                 model TEXT,
                 effort TEXT,
                 epoch_id INTEGER NOT NULL DEFAULT 1,
                 base_sha TEXT,
                 head_sha TEXT,
                 failure_bucket TEXT,
                 fault_code TEXT,
                 failure_sig_hash TEXT,
                 duration_ms INTEGER,
                 turns INTEGER,
                 input_tokens INTEGER,
                 output_tokens INTEGER,
                 cache_read_tokens INTEGER,
                 thinking_tokens INTEGER,
                 landed_at_ms INTEGER,
                 archive_pruned_stage INTEGER NOT NULL DEFAULT 0,
                 started_at_ms INTEGER NOT NULL,
                 finished_at_ms INTEGER
             );
             INSERT INTO runs (
                 run_ulid, workitem_id, project_id, repo, task, tier, runner_pool, started_at_ms
             ) VALUES (
                 '01JV2EXISTINGRUN0000000001', 'workitem/demo/1', 'demo', 'mikeacjones/demo',
                 'implement', 'standard', 'linux-standard', 1700000000000
             );
             PRAGMA user_version = 2;",
        )
        .unwrap();
    }

    // Reopen twice via RunsLedger::open to verify v2 -> v3 migration & idempotency.
    for _ in 0..2 {
        let ledger = RunsLedger::open(&db_path).unwrap();
        assert_eq!(LEDGER_SCHEMA_VERSION, 3);
        assert_eq!(ledger.schema_version().unwrap(), 3);

        let tables = ledger.list_tables().unwrap();
        for expected in [
            "interactive_sessions",
            "interactive_turns",
            "interactive_events",
            "interactive_proposals",
            "interactive_approvals",
            "interactive_attachments",
            "console_devices",
            "bootstrap_steps",
            "feature_requests",
            "human_only_blockers",
        ] {
            assert!(
                tables.iter().any(|t| t == expected),
                "missing Schema v3 table '{expected}' in {tables:?}"
            );
        }

        // Pre-existing v2 row preserved intact.
        let run = ledger.get_run("01JV2EXISTINGRUN0000000001").unwrap();
        assert!(run.is_some());

        let (integrity, fk_errors) = ledger.check_integrity_and_foreign_keys().unwrap();
        assert_eq!(integrity, "ok");
        assert!(fk_errors.is_empty(), "FK errors: {fk_errors:?}");
    }

    // Also verify fresh insert works on v1 tables after migration.
    let ledger = RunsLedger::open(&db_path).unwrap();
    ledger
        .upsert_run(
            &RunRecord {
                run_ulid: "01JV3NEWRUN000000000000001".into(),
                workitem_id: "workitem/demo/2".into(),
                project_id: "demo".into(),
                repo: "mikeacjones/demo".into(),
                task: "review".into(),
                tier: "standard".into(),
                runner_pool: "linux-standard".into(),
                harness: Some("codex".into()),
                model: Some("gpt-6.3-astra".into()),
                effort: Some("high".into()),
                epoch_id: 1,
                base_sha: None,
                head_sha: None,
                failure_bucket: None,
                fault_code: None,
                failure_sig_hash: None,
                duration_ms: Some(1200),
                turns: Some(1),
                input_tokens: Some(500),
                output_tokens: Some(100),
                cache_read_tokens: None,
                thinking_tokens: None,
                landed_at_ms: None,
                archive_pruned_stage: 0,
                started_at_ms: 1_797_695_000_000,
                finished_at_ms: Some(1_797_695_001_200),
            },
            None,
        )
        .unwrap();
}

#[test]
fn two_phase_approvals_crash_recovery_deterministic_proposals_and_365d_retention() {
    let ledger = RunsLedger::open_in_memory().unwrap();
    let t0 = 1_797_695_000_000_i64;

    let (session, _lease) = ledger
        .create_interactive_session(&CreateSessionParams {
            profile: SessionProfile::HostOnboarding,
            project_id: None,
            repo: None,
            workitem_id: None,
            pinned_sha: None,
            harness: Some("codex".into()),
            adapter_mode: "app_server".into(),
            execution_mode: SessionExecutionMode::DeterministicLocal,
            title: "Bootstrap Mac Studio".into(),
            created_by_device: "dev_local_01".into(),
            caller_authority: CallerAuthority::LocalMacUds,
            idempotency_key: Some("idem-sess-1".into()),
            now_ms: t0,
        })
        .unwrap();
    assert_eq!(session.writer_revision, 1);
    assert_eq!(session.last_seq, 1);

    // Proposal origin validation: agent_turn without turn_id MUST fail; deterministic_wizard with turn_id MUST fail.
    let err_agent_no_turn = ledger
        .create_proposal_with_approval(&CreateProposalAndApprovalParams {
            session_id: session.session_id.clone(),
            turn_id: None,
            origin: ProposalOrigin::AgentTurn,
            proposal_kind: ProposalKind::HostOperation,
            operation: "host.init_keychain_and_signing".into(),
            target: "host:keychain".into(),
            base_sha: None,
            diff_text: None,
            canonical_payload: r#"{"op":"init"}"#.into(),
            validation_evidence_sha256: Some("ev1".into()),
            registry_revision: Some("reg1".into()),
            policy_revision: Some("v3".into()),
            summary: "Init keychain".into(),
            authorized_principal: "device:dev_local_01".into(),
            required_authority: RequiredAuthority::LocalUds,
            now_ms: t0 + 100,
        })
        .unwrap_err();
    assert!(matches!(err_agent_no_turn, SessionLedgerError::InvalidInput(_)));

    let err_det_with_turn = ledger
        .create_proposal_with_approval(&CreateProposalAndApprovalParams {
            session_id: session.session_id.clone(),
            turn_id: Some("trn_fake".into()),
            origin: ProposalOrigin::DeterministicWizard,
            proposal_kind: ProposalKind::HostOperation,
            operation: "host.init_keychain_and_signing".into(),
            target: "host:keychain".into(),
            base_sha: None,
            diff_text: None,
            canonical_payload: r#"{"op":"init"}"#.into(),
            validation_evidence_sha256: Some("ev1".into()),
            registry_revision: Some("reg1".into()),
            policy_revision: Some("v3".into()),
            summary: "Init keychain".into(),
            authorized_principal: "device:dev_local_01".into(),
            required_authority: RequiredAuthority::LocalUds,
            now_ms: t0 + 100,
        })
        .unwrap_err();
    assert!(matches!(err_det_with_turn, SessionLedgerError::InvalidInput(_)));

    // Empty or wildcard authorized_principal MUST fail at creation time.
    for bad_principal in ["", "   ", "*"] {
        let err = ledger
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: session.session_id.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::HostOperation,
                operation: "onboarding.enroll".into(),
                target: "host:projects.toml:demo".into(),
                base_sha: None,
                diff_text: None,
                canonical_payload: r#"{"project_id":"demo"}"#.into(),
                validation_evidence_sha256: None,
                registry_revision: None,
                policy_revision: None,
                summary: "Invalid wildcard principal".into(),
                authorized_principal: bad_principal.into(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms: t0 + 500,
            })
            .unwrap_err();
        assert!(matches!(err, SessionLedgerError::InvalidInput(_)));
    }

    // Deterministic wizard proposal (turn_id = None) succeeds with strict 15-minute TTL.
    let (proposal, manifest) = ledger
        .create_proposal_with_approval(&CreateProposalAndApprovalParams {
            session_id: session.session_id.clone(),
            turn_id: None,
            origin: ProposalOrigin::DeterministicWizard,
            proposal_kind: ProposalKind::HostOperation,
            operation: "onboarding.enroll".into(),
            target: "host:projects.toml:demo".into(),
            base_sha: Some("base_sha_1".into()),
            diff_text: Some("+enabled = true\n".into()),
            canonical_payload: r#"{"project_id":"demo"}"#.into(),
            validation_evidence_sha256: Some("ev_sha_1".into()),
            registry_revision: Some("reg_sha_1".into()),
            policy_revision: Some("v3:neon_astra_high_v2".into()),
            summary: "Enroll demo project".into(),
            authorized_principal: "device:dev_local_01".into(),
            required_authority: RequiredAuthority::LocalUds,
            now_ms: t0 + 1_000,
        })
        .unwrap();
    assert_eq!(proposal.origin, ProposalOrigin::DeterministicWizard);
    assert_eq!(proposal.turn_id, None);
    assert_eq!(manifest.expires_at_ms - (t0 + 1_000), APPROVAL_MANIFEST_TTL_MS);

    let valid_decision = ApprovalDecisionRequest {
        decision: ApprovalDecision::Approve,
        expected_nonce: manifest.nonce.clone(),
        expected_diff_sha256: manifest.diff_sha256.clone(),
        expected_base_sha: manifest.base_sha.clone(),
        expected_validation_evidence_sha256: manifest.validation_evidence_sha256.clone(),
        expected_registry_revision: manifest.registry_revision.clone(),
        expected_policy_revision: manifest.policy_revision.clone(),
        writer_revision: 1,
    };

    // RemotePairedDevice cannot approve a LocalUds approval.
    let err_remote = ledger
        .claim_approval_for_execution(&ClaimApprovalParams {
            session_id: session.session_id.clone(),
            approval_id: manifest.approval_id.clone(),
            decision_idemp_key: "idemp-remote-attempt".into(),
            caller_device_id: "dev_local_01".into(),
            caller_principal: "device:dev_local_01".into(),
            caller_authority: CallerAuthority::RemotePairedDevice,
            request: valid_decision.clone(),
            now_ms: t0 + 2_000,
        })
        .unwrap_err();
    assert!(matches!(
        err_remote,
        SessionLedgerError::ApprovalVerification(ApprovalVerificationError::InsufficientAuthority)
    ));

    // Wrong diff_sha256 echo fails with BindingMismatch.
    let mut bad_echo = valid_decision.clone();
    bad_echo.expected_diff_sha256 = "wrong_hash".into();
    let err_mismatch = ledger
        .claim_approval_for_execution(&ClaimApprovalParams {
            session_id: session.session_id.clone(),
            approval_id: manifest.approval_id.clone(),
            decision_idemp_key: "idemp-bad-echo".into(),
            caller_device_id: "dev_local_01".into(),
            caller_principal: "device:dev_local_01".into(),
            caller_authority: CallerAuthority::LocalMacUds,
            request: bad_echo,
            now_ms: t0 + 2_000,
        })
        .unwrap_err();
    assert!(matches!(
        err_mismatch,
        SessionLedgerError::ApprovalVerification(ApprovalVerificationError::BindingMismatch {
            field: "diff_sha256"
        })
    ));

    // Phase 1: Durable claim commits `approved_executing` + durable `operation_id` BEFORE side effect.
    let claimed = ledger
        .claim_approval_for_execution(&ClaimApprovalParams {
            session_id: session.session_id.clone(),
            approval_id: manifest.approval_id.clone(),
            decision_idemp_key: "idemp-approve-1".into(),
            caller_device_id: "dev_local_01".into(),
            caller_principal: "device:dev_local_01".into(),
            caller_authority: CallerAuthority::LocalMacUds,
            request: valid_decision.clone(),
            now_ms: t0 + 3_000,
        })
        .unwrap();
    let op_id = match claimed {
        ClaimedApproval::Executing {
            record,
            operation_id,
            already_claimed,
            ..
        } => {
            assert!(!already_claimed);
            assert_eq!(record.manifest.status, ApprovalStatus::ApprovedExecuting);
            assert!(operation_id.starts_with("op_"));
            operation_id
        }
        other => panic!("expected Executing, got {other:?}"),
    };

    // Replay with the SAME idempotency key but WRONG authority, WRONG diff_sha256, or WRONG decision
    // MUST be rejected BEFORE returning the idempotent retry match!
    let err_idemp_remote = ledger
        .claim_approval_for_execution(&ClaimApprovalParams {
            session_id: session.session_id.clone(),
            approval_id: manifest.approval_id.clone(),
            decision_idemp_key: "idemp-approve-1".into(),
            caller_device_id: "dev_local_01".into(),
            caller_principal: "device:dev_local_01".into(),
            caller_authority: CallerAuthority::RemotePairedDevice,
            request: valid_decision.clone(),
            now_ms: t0 + 3_100,
        })
        .unwrap_err();
    assert!(matches!(
        err_idemp_remote,
        SessionLedgerError::ApprovalVerification(ApprovalVerificationError::InsufficientAuthority)
    ));
    let mut bad_idemp_decision = valid_decision.clone();
    bad_idemp_decision.decision = ApprovalDecision::Deny;
    let err_idemp_flip = ledger
        .claim_approval_for_execution(&ClaimApprovalParams {
            session_id: session.session_id.clone(),
            approval_id: manifest.approval_id.clone(),
            decision_idemp_key: "idemp-approve-1".into(),
            caller_device_id: "dev_local_01".into(),
            caller_principal: "device:dev_local_01".into(),
            caller_authority: CallerAuthority::LocalMacUds,
            request: bad_idemp_decision,
            now_ms: t0 + 3_200,
        })
        .unwrap_err();
    assert!(matches!(
        err_idemp_flip,
        SessionLedgerError::ApprovalVerification(ApprovalVerificationError::BindingMismatch {
            field: "decision"
        })
    ));

    // Replay with a DIFFERENT idempotency key is rejected as already_consumed.
    let err_replay = ledger
        .claim_approval_for_execution(&ClaimApprovalParams {
            session_id: session.session_id.clone(),
            approval_id: manifest.approval_id.clone(),
            decision_idemp_key: "idemp-replay-2".into(),
            caller_device_id: "dev_local_01".into(),
            caller_principal: "device:dev_local_01".into(),
            caller_authority: CallerAuthority::LocalMacUds,
            request: valid_decision.clone(),
            now_ms: t0 + 3_500,
        })
        .unwrap_err();
    assert!(matches!(
        err_replay,
        SessionLedgerError::ApprovalVerification(ApprovalVerificationError::AlreadyConsumed {
            status: ApprovalStatus::ApprovedExecuting
        })
    ));

    // Startup recovery transitions interrupted `approved_executing` approvals into `uncertain_reconciling`.
    let recovered = ledger.recover_interrupted_approvals(t0 + 4_000).unwrap();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].manifest.approval_id, manifest.approval_id);
    assert_eq!(recovered[0].manifest.status, ApprovalStatus::UncertainReconciling);
    // Secret scrubbing on mark_approval_uncertain (on a fresh executing approval or via complete_approval_execution):
    let in_flight = ledger.list_uncertain_or_executing_approvals().unwrap();
    assert_eq!(in_flight.len(), 1);
    assert_eq!(in_flight[0].operation_id.as_deref(), Some(op_id.as_str()));

    let finalized = ledger
        .complete_approval_execution(
            &manifest.approval_id,
            &op_id,
            true,
            "reconciled: projects.toml updated (scrub Bearer ghp_secret123456789)",
            t0 + 5_000,
        )
        .unwrap();
    assert_eq!(finalized.manifest.status, ApprovalStatus::Executed);
    assert!(
        !finalized
            .execution_result
            .as_deref()
            .unwrap()
            .contains("ghp_secret123456789"),
        "secret must be scrubbed from execution_result"
    );

    // Close session and prune 30-day closed sessions: approval & referenced proposal MUST survive!
    let closed = ledger
        .close_interactive_session(&session.session_id, "dev_local_01", 1, "operator_closed", t0 + 6_000)
        .unwrap();
    assert_eq!(closed.expired_approval_ids.len(), 0);

    let day_ms = 86_400_000_i64;
    let prune_at_day_31 = t0 + 31 * day_ms;
    let report = ledger
        .prune_closed_sessions(prune_at_day_31 - 30 * day_ms, prune_at_day_31 - 365 * day_ms)
        .unwrap();
    assert_eq!(report.pruned_sessions, 1);
    assert_eq!(report.pruned_expired_approvals, 0);
    assert_eq!(report.pruned_unreferenced_proposals, 0);

    // Session is gone, yet 365-day approval AND proposal (with session_id=NULL, session_id_audit intact) remain!
    assert!(ledger.get_interactive_session(&session.session_id).unwrap().is_none());
    let surviving_apr = ledger.get_approval(&manifest.approval_id).unwrap().unwrap();
    assert_eq!(surviving_apr.manifest.status, ApprovalStatus::Executed);
    let surviving_props = ledger.list_session_proposals(&session.session_id).unwrap();
    assert_eq!(surviving_props.len(), 1);
    assert_eq!(surviving_props[0].session_id, None);
    assert_eq!(surviving_props[0].session_id_audit, session.session_id);

    let (integrity, fk_errors) = ledger.check_integrity_and_foreign_keys().unwrap();
    assert_eq!(integrity, "ok");
    assert!(fk_errors.is_empty());

    // After 366 days, independent approval retention prunes the approval and then the unreferenced proposal.
    let prune_at_day_366 = t0 + 366 * day_ms;
    let report_366 = ledger
        .prune_closed_sessions(prune_at_day_366 - 30 * day_ms, prune_at_day_366 - 365 * day_ms)
        .unwrap();
    assert_eq!(report_366.pruned_expired_approvals, 1);
    assert_eq!(report_366.pruned_unreferenced_proposals, 1);
    assert!(ledger.get_approval(&manifest.approval_id).unwrap().is_none());
}

#[test]
fn writer_lease_fencing_compaction_resync_410_and_secret_scrubbing() {
    let ledger = RunsLedger::open_in_memory().unwrap();
    let t0 = 1_797_695_000_000_i64;
    let iphone = ledger
        .provision_console_device(
            "iPhone",
            ConsoleDevicePlatform::Ios,
            CallerAuthority::RemotePairedDevice,
            None,
            t0,
        )
        .unwrap();

    let (session, lease1) = ledger
        .create_interactive_session(&CreateSessionParams {
            profile: SessionProfile::ProjectAssist,
            project_id: Some("temporal-sdk-zig".into()),
            repo: Some("mikeacjones/temporal-sdk-zig".into()),
            workitem_id: None,
            pinned_sha: None,
            harness: Some("agy".into()),
            adapter_mode: "stream_json".into(),
            execution_mode: SessionExecutionMode::DisposableRunner,
            title: "Debug build".into(),
            created_by_device: "dev_mac_lan".into(),
            caller_authority: CallerAuthority::LocalMacUds,
            idempotency_key: None,
            now_ms: t0,
        })
        .unwrap();
    assert_eq!(lease1.writer_revision, 1);
    assert_eq!(lease1.lease_expires_at_ms, Some(t0 + WRITER_LEASE_TTL_MS));

    // Another remote device cannot acquire writer while lease is unexpired without takeover (409).
    let conflict = ledger
        .attach_session(&AttachSessionParams {
            session_id: session.session_id.clone(),
            device_id: iphone.device.device_id.clone(),
            mode: AttachmentMode::Writer,
            takeover: false,
            expected_writer_revision: None,
            caller_authority: CallerAuthority::RemotePairedDevice,
            now_ms: t0 + 10_000,
        })
        .unwrap_err();
    assert!(matches!(
        conflict,
        SessionLedgerError::WriterConflict {
            writer_revision: 1,
            ..
        }
    ));

    // Remote device cannot force takeover (403 LocalUdsRequired).
    let remote_takeover = ledger
        .attach_session(&AttachSessionParams {
            session_id: session.session_id.clone(),
            device_id: iphone.device.device_id.clone(),
            mode: AttachmentMode::Writer,
            takeover: true,
            expected_writer_revision: None,
            caller_authority: CallerAuthority::RemotePairedDevice,
            now_ms: t0 + 10_000,
        })
        .unwrap_err();
    assert!(matches!(remote_takeover, SessionLedgerError::LocalUdsRequired));

    // Local Mac UDS CAN force takeover, incrementing writer_revision to 2.
    let local_takeover = ledger
        .attach_session(&AttachSessionParams {
            session_id: session.session_id.clone(),
            device_id: "dev_local_uds".into(),
            mode: AttachmentMode::Writer,
            takeover: true,
            expected_writer_revision: Some(1),
            caller_authority: CallerAuthority::LocalMacUds,
            now_ms: t0 + 15_000,
        })
        .unwrap();
    assert_eq!(local_takeover.writer_revision, 2);

    // Stale writer_revision=1 turn submission fails with WriterConflict.
    let stale_turn = ledger
        .submit_interactive_turn(&SubmitTurnParams {
            session_id: session.session_id.clone(),
            caller_device_id: "dev_local_uds".into(),
            idempotency_key: "turn-stale".into(),
            prompt: "hello".into(),
            harness: "agy".into(),
            model: Some("gemini-4-neon-high".into()),
            writer_revision: 1,
            now_ms: t0 + 16_000,
        })
        .unwrap_err();
    assert!(matches!(
        stale_turn,
        SessionLedgerError::WriterConflict {
            writer_revision: 2,
            ..
        }
    ));

    // Observer device (even knowing current writer_revision=2!) CANNOT submit turn, interrupt, or close!
    let observer_turn = ledger
        .submit_interactive_turn(&SubmitTurnParams {
            session_id: session.session_id.clone(),
            caller_device_id: "dev_iphone".into(),
            idempotency_key: "turn-observer".into(),
            prompt: "hijack".into(),
            harness: "agy".into(),
            model: None,
            writer_revision: 2,
            now_ms: t0 + 16_500,
        })
        .unwrap_err();
    assert!(matches!(observer_turn, SessionLedgerError::WriterConflict { .. }));

    // Expired writer lease CANNOT submit turn even with matching device_id and writer_revision!
    let expired_turn = ledger
        .submit_interactive_turn(&SubmitTurnParams {
            session_id: session.session_id.clone(),
            caller_device_id: "dev_local_uds".into(),
            idempotency_key: "turn-expired".into(),
            prompt: "expired".into(),
            harness: "agy".into(),
            model: None,
            writer_revision: 2,
            now_ms: t0 + 15_000 + WRITER_LEASE_TTL_MS + 1,
        })
        .unwrap_err();
    assert!(matches!(expired_turn, SessionLedgerError::WriterConflict { .. }));

    // Current writer_revision=2 turn succeeds and redacts secrets BEFORE persistence.
    let turn = ledger
        .submit_interactive_turn(&SubmitTurnParams {
            session_id: session.session_id.clone(),
            caller_device_id: "dev_local_uds".into(),
            idempotency_key: "turn-1".into(),
            prompt: "Check token Bearer tsf_dev_abc1234567890 and sk-ant-api03-secretkey999 and ghp_mysecretpat12345"
                .into(),
            harness: "agy".into(),
            model: Some("gemini-4-neon-high".into()),
            writer_revision: 2,
            now_ms: t0 + 17_000,
        })
        .unwrap();
    assert!(!turn.prompt_redacted.contains("tsf_dev_abc"));
    assert!(!turn.prompt_redacted.contains("sk-ant-api03"));
    assert!(!turn.prompt_redacted.contains("ghp_mysecretpat"));

    // Observer cannot interrupt active turn; active writer can!
    assert!(matches!(
        ledger.interrupt_interactive_turn(&session.session_id, "dev_iphone", 2, "observer", t0 + 17_500),
        Err(SessionLedgerError::WriterConflict { .. })
    ));

    // Emit assistant.delta containing a multiline PEM private key inside JSON, plus assistant.completed.
    let pem_secret = "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIG0xSECRETKEYBYTES9999999999\n-----END EC PRIVATE KEY-----";
    let delta_evt = ledger
        .append_session_event(
            &session.session_id,
            Some(&turn.turn_id),
            SessionEventKind::AssistantDelta,
            &json!({ "text": format!("leaked:\n{pem_secret}\ndone"), "nested": [pem_secret], "chunk_index": 0 }),
            t0 + 18_000,
        )
        .unwrap();
    assert!(
        !delta_evt.payload.to_string().contains("MHcCAQEEIG0xSECRETKEYBYTES"),
        "multiline PEM private key inside JSON event must be completely redacted"
    );
    assert!(delta_evt.payload["text"].as_str().unwrap().contains("[REDACTED_PRIVATE_KEY]"));
    assert_eq!(delta_evt.payload["nested"][0], "[REDACTED_PRIVATE_KEY]");

    let completed_evt = ledger
        .append_session_event(
            &session.session_id,
            Some(&turn.turn_id),
            SessionEventKind::AssistantCompleted,
            &json!({ "message_redacted": "preserved completed content" }),
            t0 + 19_000,
        )
        .unwrap();

    // Cleanly detach writer lease: detached writer MUST fail to close until re-attaching!
    let detached = ledger
        .detach_session(
            &session.session_id,
            "dev_local_uds",
            &local_takeover.attachment_id,
            Some(2),
            t0 + 20_000,
        )
        .unwrap();
    assert!(detached.detached && detached.writer_lease_released);
    assert!(matches!(
        ledger.close_interactive_session(&session.session_id, "dev_local_uds", 2, "detached", t0 + 20_500),
        Err(SessionLedgerError::WriterConflict { .. })
    ));

    // Re-attach as writer (bumps writer_revision to 3) and close session cleanly.
    let reattached = ledger
        .attach_session(&AttachSessionParams {
            session_id: session.session_id.clone(),
            device_id: "dev_local_uds".into(),
            mode: AttachmentMode::Writer,
            takeover: false,
            expected_writer_revision: Some(2),
            caller_authority: CallerAuthority::LocalMacUds,
            now_ms: t0 + 20_800,
        })
        .unwrap();
    assert_eq!(reattached.writer_revision, 3);

    ledger
        .close_interactive_session(&session.session_id, "dev_local_uds", 3, "operator_closed", t0 + 21_000)
        .unwrap();
    assert_eq!(
        ledger
            .get_interactive_session(&session.session_id)
            .unwrap()
            .unwrap()
            .state,
        SessionState::Closed
    );

    // Compact deltas: MUST preserve assistant.completed AND advance earliest_retained_seq past removed delta
    // so stale cursors (after=1) deterministically receive 410 ResyncRequired!
    let deleted = ledger.compact_closed_session_deltas(t0 + 30_000).unwrap();
    assert_eq!(deleted, 1);
    let after_compact_session = ledger
        .get_interactive_session(&session.session_id)
        .unwrap()
        .unwrap();
    assert_eq!(after_compact_session.earliest_retained_seq, delta_evt.seq + 1);
    assert!(matches!(
        ledger.list_session_events_after(&session.session_id, 1, 50),
        Err(SessionLedgerError::ResyncRequired(_))
    ));
    let full_resync = ledger.list_session_events_after(&session.session_id, 0, 50).unwrap();
    assert!(
        full_resync
            .events
            .iter()
            .any(|e| e.seq == completed_evt.seq && e.payload["message_redacted"] == "preserved completed content"),
        "assistant.completed content must survive delta compaction"
    );

    // Verify PEM (both raw multiline and JSON-escaped `\n`) + JWT secret scrubbing directly.
    let scrubbed = scrub_secrets(
        "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG\n-----END PRIVATE KEY-----\n\
         escaped=\"-----BEGIN RSA PRIVATE KEY-----\\nABCDEF123456\\n-----END RSA PRIVATE KEY-----\"\n\
         jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart12345",
    );
    assert!(scrubbed.contains("[REDACTED_PRIVATE_KEY]"));
    assert!(scrubbed.contains("[REDACTED_JWT]"));
    assert!(!scrubbed.contains("MIIEvgIBADANBgkqhkiG"));
    assert!(!scrubbed.contains("ABCDEF123456"));
}

#[test]
fn feature_requests_all_11_blockers_bootstrap_steps_devices_and_tls_spki() {
    let ledger = RunsLedger::open_in_memory().unwrap();
    let t0 = 1_797_695_000_000_i64;

    // 1. Feature request + plan approval + all 11 HumanOnlyBlockerKind variants.
    let feat = ledger
        .create_feature_request(&CreateFeatureRequestParams {
            project_id: "temporal-sdk-zig".into(),
            repo: "mikeacjones/temporal-sdk-zig".into(),
            parent_issue_number: 204,
            workitem_id: "workitem/feature/temporal-sdk-zig/204".into(),
            involvement: ConsoleFeatureInvolvement::Checkpoint,
            request_body: "Add workflow update support".into(),
            policy_revision: "v3:neon_astra_high_v2".into(),
            limits: ConsoleFeaturePlanningLimits::default(),
            created_by_principal: "device:dev_local_01".into(),
            now_ms: t0,
        })
        .unwrap();
    assert_eq!(
        feat.plan_authorization_state,
        ConsolePlanAuthorizationState::AwaitingOperator
    );

    // Approving BEFORE a server-generated checkpoint is recorded MUST fail with PlanConflict!
    assert!(matches!(
        ledger.approve_feature_plan(&feat.feature_id, 1, "arbitrary_client_digest", &[205], t0 + 50),
        Err(SessionLedgerError::PlanConflict(_))
    ));

    // Record a server-generated pending checkpoint on feature_requests.
    ledger
        .record_pending_feature_checkpoint(
            &CheckpointPackageDto {
                feature_id: feat.feature_id.clone(),
                planning_revision: 1,
                plan_sha256: "planhash_v1".into(),
                spec_summary_md: "## Spec".into(),
                accepted_decisions: Vec::new(),
                child_issue_numbers: vec![205, 206],
                prerequisites: Vec::new(),
                assumptions_and_risks: Vec::new(),
                limits: ConsoleFeaturePlanningLimits::default(),
            },
            t0 + 75,
        )
        .unwrap();

    // Stale planning_revision, mismatched digest, or mismatched child issues are rejected.
    assert!(matches!(
        ledger.approve_feature_plan(&feat.feature_id, 99, "planhash_v1", &[205, 206], t0 + 100),
        Err(SessionLedgerError::PlanConflict(_))
    ));
    assert!(matches!(
        ledger.approve_feature_plan(&feat.feature_id, 1, "wrong_digest", &[205, 206], t0 + 120),
        Err(SessionLedgerError::PlanConflict(_))
    ));
    assert!(matches!(
        ledger.approve_feature_plan(&feat.feature_id, 1, "planhash_v1", &[205], t0 + 140),
        Err(SessionLedgerError::PlanConflict(_))
    ));

    let (approved, approved_children) = ledger
        .approve_feature_plan(&feat.feature_id, 1, "planhash_v1", &[206, 205], t0 + 200)
        .unwrap();
    assert_eq!(
        approved.plan_authorization_state,
        ConsolePlanAuthorizationState::OperatorApproved
    );
    assert_eq!(approved.authorized_plan_sha256.as_deref(), Some("planhash_v1"));
    assert_eq!(approved_children, vec![205, 206]);

    for kind in ConsoleHumanOnlyBlockerKind::ALL {
        let req_ver = VerificationRequirement::OperatorConfirmation {
            confirmation_key: format!("confirm-{}", kind.as_db_str()),
        };
        let blk = ledger
            .create_human_only_blocker(&CreateHumanOnlyBlockerParams {
                feature_id: feat.feature_id.clone(),
                workitem_id: feat.workitem_id.clone(),
                kind,
                summary: format!("Blocker for {:?}", kind),
                required_action: "Complete manual step".into(),
                verification: serde_json::to_value(&req_ver).unwrap(),
                planning_revision: 1,
                now_ms: t0 + 300,
            })
            .unwrap();
        assert_eq!(blk.status, ConsoleHumanOnlyBlockerStatus::Open);
        // Empty verification evidence MUST be rejected.
        assert!(matches!(
            ledger.resolve_human_only_blocker(&feat.feature_id, &blk.blocker_id, "device:dev_local_01", "", t0 + 350),
            Err(SessionLedgerError::BlockerVerificationFailed(_))
        ));
        let resolved = ledger
            .resolve_human_only_blocker(
                &feat.feature_id,
                &blk.blocker_id,
                "device:dev_local_01",
                "verified operator_confirmation",
                t0 + 400,
            )
            .unwrap();
        assert_eq!(resolved.status, ConsoleHumanOnlyBlockerStatus::Resolved);
    }
    assert_eq!(ledger.list_feature_blockers(&feat.feature_id).unwrap().len(), 11);

    // 2. Bootstrap steps B0-B5 upsert & list.
    ledger
        .upsert_bootstrap_step(&BootstrapStepRow {
            step_id: "b0-probe".into(),
            stage: "B0".into(),
            op_kind: "host.probe_prerequisites".into(),
            status: "verified".into(),
            mode: "deterministic".into(),
            session_id: None,
            last_approval_id: None,
            plan_json: Some("{}".into()),
            verify_json: Some(r#"{"ok":true}"#.into()),
            error_message: None,
            updated_at_ms: t0,
        })
        .unwrap();
    assert_eq!(ledger.list_bootstrap_steps().unwrap().len(), 1);

    // 3. Per-device salted HMAC-SHA256 credential provisioning, auth, and revocation.
    let dev = ledger
        .provision_console_device(
            "Mike's iPhone",
            ConsoleDevicePlatform::Ios,
            CallerAuthority::RemotePairedDevice,
            Some("pin123"),
            t0,
        )
        .unwrap();
    assert!(dev.raw_token.starts_with("tsf_dev_"));
    let authed = ledger
        .authenticate_console_device_token(dev.raw_token.as_str(), t0 + 100)
        .unwrap();
    assert_eq!(authed.device_id, dev.device.device_id);
    assert_eq!(authed.authority_tier, CallerAuthority::RemotePairedDevice);

    ledger
        .revoke_console_device(&dev.device.device_id, Some("lost phone"), t0 + 200)
        .unwrap();
    let rev_err = ledger
        .authenticate_console_device_token(dev.raw_token.as_str(), t0 + 300)
        .unwrap_err();
    assert!(matches!(rev_err, ConsoleAuthError::DeviceRevoked { .. }));

    // 4. Single-use 120s pairing challenges (URI never carries reusable token).
    let challenges = PairingChallengeStore::new();
    let ch = challenges
        .create_challenge(
            "iPad Pro",
            Some(ConsoleDevicePlatform::Ipados),
            "spkipinhex",
            "192.168.1.201",
            7334,
            t0,
        )
        .unwrap();
    assert!(ch.pair_uri.starts_with("tsf-console://pair?v=2&"));
    assert!(ch.pair_uri.contains("challenge="));
    assert!(ch.pair_uri.contains("pin=spkipinhex"));
    assert!(!ch.pair_uri.contains("token="));
    assert_eq!(ch.expires_at_ms - t0, 120_000);
    // Single-use consume succeeds once, fails second time.
    assert!(challenges.consume_challenge(&ch.challenge, t0 + 1_000).is_ok());
    assert!(matches!(
        challenges.consume_challenge(&ch.challenge, t0 + 2_000),
        Err(ConsoleAuthError::InvalidPairingChallenge)
    ));

    // 5. Self-signed ECDSA P-256 TLS leaf cert + SPKI SHA-256 pin generation via openssl.
    let tls_tmp = TempDir::new().unwrap();
    let tls1 = ensure_console_tls_identity(
        tls_tmp.path(),
        &["127.0.0.1".into(), "192.168.1.201".into()],
        &["localhost".into()],
    )
    .unwrap();
    assert_eq!(tls1.spki_pin_sha256.len(), 64);
    assert!(tls1.cert_path.exists() && tls1.key_path.exists());
    // Idempotent reload produces identical SPKI pin.
    let tls2 = ensure_console_tls_identity(tls_tmp.path(), &["127.0.0.1".into()], &[]).unwrap();
    assert_eq!(tls1.spki_pin_sha256, tls2.spki_pin_sha256);
}

#[test]
fn revoked_remote_device_cannot_attach_and_idempotency_key_cannot_disclose_other_sessions() {
    let ledger = RunsLedger::open_in_memory().unwrap();
    let t0 = 1_797_695_000_000_i64;

    let remote_dev = ledger
        .provision_console_device(
            "Remote Mac",
            ConsoleDevicePlatform::MacosLan,
            CallerAuthority::RemotePairedDevice,
            None,
            t0,
        )
        .unwrap();

    // Local UDS creates a local-only host_onboarding session with an idempotency key.
    let (local_sess, _) = ledger
        .create_interactive_session(&CreateSessionParams {
            profile: SessionProfile::HostOnboarding,
            project_id: None,
            repo: None,
            workitem_id: None,
            pinned_sha: None,
            harness: Some("agy".into()),
            adapter_mode: "app_server".into(),
            execution_mode: SessionExecutionMode::BootstrapContainer,
            title: "Secret Host Bootstrap".into(),
            created_by_device: "dev_local_uds".into(),
            caller_authority: CallerAuthority::LocalMacUds,
            idempotency_key: Some("shared-idemp-key-1".into()),
            now_ms: t0,
        })
        .unwrap();

    // Same device + same parameters replays cleanly.
    let (replayed, _) = ledger
        .create_interactive_session(&CreateSessionParams {
            profile: SessionProfile::HostOnboarding,
            project_id: None,
            repo: None,
            workitem_id: None,
            pinned_sha: None,
            harness: Some("agy".into()),
            adapter_mode: "app_server".into(),
            execution_mode: SessionExecutionMode::BootstrapContainer,
            title: "Secret Host Bootstrap".into(),
            created_by_device: "dev_local_uds".into(),
            caller_authority: CallerAuthority::LocalMacUds,
            idempotency_key: Some("shared-idemp-key-1".into()),
            now_ms: t0 + 100,
        })
        .unwrap();
    assert_eq!(replayed.session_id, local_sess.session_id);

    // Different device supplying the same idempotency_key MUST fail with Conflict (never disclose!).
    let cross_device_err = ledger
        .create_interactive_session(&CreateSessionParams {
            profile: SessionProfile::ProjectAssist,
            project_id: Some("temporal-sdk-zig".into()),
            repo: None,
            workitem_id: None,
            pinned_sha: None,
            harness: Some("agy".into()),
            adapter_mode: "app_server".into(),
            execution_mode: SessionExecutionMode::DisposableRunner,
            title: "Probe".into(),
            created_by_device: remote_dev.device.device_id.clone(),
            caller_authority: CallerAuthority::RemotePairedDevice,
            idempotency_key: Some("shared-idemp-key-1".into()),
            now_ms: t0 + 200,
        })
        .unwrap_err();
    assert!(matches!(cross_device_err, SessionLedgerError::Conflict(_)));

    // Same device with mismatched profile/project_id also fails with Conflict.
    let mismatch_profile_err = ledger
        .create_interactive_session(&CreateSessionParams {
            profile: SessionProfile::RepoOnboarding,
            project_id: Some("other".into()),
            repo: None,
            workitem_id: None,
            pinned_sha: None,
            harness: Some("agy".into()),
            adapter_mode: "app_server".into(),
            execution_mode: SessionExecutionMode::DisposableRunner,
            title: "Mismatch".into(),
            created_by_device: "dev_local_uds".into(),
            caller_authority: CallerAuthority::LocalMacUds,
            idempotency_key: Some("shared-idemp-key-1".into()),
            now_ms: t0 + 300,
        })
        .unwrap_err();
    assert!(matches!(
        mismatch_profile_err,
        SessionLedgerError::Conflict(_)
    ));

    // Create a remote-accessible session, revoke remote_dev, and verify attach_session fails closed
    // inside the IMMEDIATE transaction with SessionLedgerError::DeviceRevoked.
    let (assist_sess, _) = ledger
        .create_interactive_session(&CreateSessionParams {
            profile: SessionProfile::ProjectAssist,
            project_id: Some("temporal-sdk-zig".into()),
            repo: None,
            workitem_id: None,
            pinned_sha: None,
            harness: Some("agy".into()),
            adapter_mode: "app_server".into(),
            execution_mode: SessionExecutionMode::DisposableRunner,
            title: "Assist".into(),
            created_by_device: "dev_local_uds".into(),
            caller_authority: CallerAuthority::LocalMacUds,
            idempotency_key: None,
            now_ms: t0 + 400,
        })
        .unwrap();

    ledger
        .revoke_console_device(&remote_dev.device.device_id, Some("revoked"), t0 + 500)
        .unwrap();
    assert!(
        !ledger
            .is_console_device_active(&remote_dev.device.device_id)
            .unwrap()
    );

    let attach_err = ledger
        .attach_session(&AttachSessionParams {
            session_id: assist_sess.session_id.clone(),
            device_id: remote_dev.device.device_id.clone(),
            mode: AttachmentMode::Writer,
            takeover: false,
            expected_writer_revision: None,
            caller_authority: CallerAuthority::RemotePairedDevice,
            now_ms: t0 + 70_000,
        })
        .unwrap_err();
    assert!(matches!(attach_err, SessionLedgerError::DeviceRevoked(_)));

    // Fix 7: Revoked (or unknown) remote device MUST ALSO fail closed inside create_interactive_session's
    // IMMEDIATE transaction with SessionLedgerError::DeviceRevoked without creating session/lease rows!
    let create_revoked_err = ledger
        .create_interactive_session(&CreateSessionParams {
            profile: SessionProfile::ProjectAssist,
            project_id: Some("temporal-sdk-zig".into()),
            repo: None,
            workitem_id: None,
            pinned_sha: None,
            harness: Some("agy".into()),
            adapter_mode: "app_server".into(),
            execution_mode: SessionExecutionMode::DisposableRunner,
            title: "Revoked Race Create".into(),
            created_by_device: remote_dev.device.device_id.clone(),
            caller_authority: CallerAuthority::RemotePairedDevice,
            idempotency_key: Some("revoked-create-key".into()),
            now_ms: t0 + 71_000,
        })
        .unwrap_err();
    assert!(matches!(
        create_revoked_err,
        SessionLedgerError::DeviceRevoked(_)
    ));

    let create_unknown_err = ledger
        .create_interactive_session(&CreateSessionParams {
            profile: SessionProfile::ProjectAssist,
            project_id: Some("temporal-sdk-zig".into()),
            repo: None,
            workitem_id: None,
            pinned_sha: None,
            harness: Some("agy".into()),
            adapter_mode: "app_server".into(),
            execution_mode: SessionExecutionMode::DisposableRunner,
            title: "Unknown Remote Create".into(),
            created_by_device: "dev_does_not_exist".into(),
            caller_authority: CallerAuthority::RemotePairedDevice,
            idempotency_key: None,
            now_ms: t0 + 72_000,
        })
        .unwrap_err();
    assert!(matches!(
        create_unknown_err,
        SessionLedgerError::DeviceRevoked(_)
    ));
}

#[test]
fn delta_compaction_preserves_transcript_by_materializing_or_skipping_opaque_deltas() {
    let ledger = RunsLedger::open_in_memory().unwrap();
    let t0 = 1_797_695_000_000_i64;

    // Session 1: Closed session with two text deltas and NO assistant.completed row.
    // Compaction MUST materialize a single assistant.completed event with concatenated text BEFORE
    // deleting the deltas so the transcript is never lost!
    let (s_mat, _) = ledger
        .create_interactive_session(&CreateSessionParams {
            profile: SessionProfile::ProjectAssist,
            project_id: Some("temporal-sdk-zig".into()),
            repo: None,
            workitem_id: None,
            pinned_sha: None,
            harness: Some("agy".into()),
            adapter_mode: "app_server".into(),
            execution_mode: SessionExecutionMode::DisposableRunner,
            title: "Delta Only Transcript".into(),
            created_by_device: "dev_local_uds".into(),
            caller_authority: CallerAuthority::LocalMacUds,
            idempotency_key: None,
            now_ms: t0,
        })
        .unwrap();
    let turn = ledger
        .submit_interactive_turn(&SubmitTurnParams {
            session_id: s_mat.session_id.clone(),
            caller_device_id: "dev_local_uds".into(),
            idempotency_key: "trn-compact-1".into(),
            prompt: "Explain durability".into(),
            harness: "agy".into(),
            model: None,
            writer_revision: 1,
            now_ms: t0 + 100,
        })
        .unwrap();
    ledger
        .append_session_event(
            &s_mat.session_id,
            Some(&turn.turn_id),
            SessionEventKind::AssistantDelta,
            &json!({ "text": "Hello, " }),
            t0 + 200,
        )
        .unwrap();
    let d2 = ledger
        .append_session_event(
            &s_mat.session_id,
            Some(&turn.turn_id),
            SessionEventKind::AssistantDelta,
            &json!({ "delta": "durable world!" }),
            t0 + 300,
        )
        .unwrap();
    ledger
        .close_interactive_session(&s_mat.session_id, "dev_local_uds", 1, "done", t0 + 400)
        .unwrap();

    // Session 2: Closed session with opaque non-text delta and NO assistant.completed row.
    // Compaction MUST skip deleting it so it never destroys the only copy!
    let (s_opaque, _) = ledger
        .create_interactive_session(&CreateSessionParams {
            profile: SessionProfile::ProjectAssist,
            project_id: Some("temporal-sdk-zig".into()),
            repo: None,
            workitem_id: None,
            pinned_sha: None,
            harness: Some("agy".into()),
            adapter_mode: "app_server".into(),
            execution_mode: SessionExecutionMode::DisposableRunner,
            title: "Opaque Delta".into(),
            created_by_device: "dev_local_uds".into(),
            caller_authority: CallerAuthority::LocalMacUds,
            idempotency_key: None,
            now_ms: t0,
        })
        .unwrap();
    let d_opaque = ledger
        .append_session_event(
            &s_opaque.session_id,
            None,
            SessionEventKind::AssistantDelta,
            &json!({ "binary_chunk_id": 42 }),
            t0 + 250,
        )
        .unwrap();
    ledger
        .close_interactive_session(&s_opaque.session_id, "dev_local_uds", 1, "done", t0 + 400)
        .unwrap();

    let deleted = ledger.compact_closed_session_deltas(t0 + 10_000).unwrap();
    assert_eq!(deleted, 2, "only the 2 materializable deltas should be compacted");

    // Verify s_mat has materialized assistant.completed with concatenated text and earliest_retained_seq = d2.seq + 1.
    let s_mat_after = ledger
        .get_interactive_session(&s_mat.session_id)
        .unwrap()
        .unwrap();
    assert_eq!(s_mat_after.earliest_retained_seq, d2.seq + 1);
    let mat_events = ledger
        .list_session_events_after(&s_mat.session_id, 0, 50)
        .unwrap();
    assert!(
        mat_events
            .events
            .iter()
            .all(|e| e.kind != SessionEventKind::AssistantDelta)
    );
    assert!(
        mat_events.events.iter().any(|e| {
            e.kind == SessionEventKind::AssistantCompleted
                && e.turn_id.as_deref() == Some(turn.turn_id.as_str())
                && e.payload["message_redacted"] == "Hello, durable world!"
                && e.payload["compacted_from_deltas"] == true
        }),
        "materialized assistant.completed must retain full concatenated transcript: {:?}",
        mat_events.events
    );

    // Verify s_opaque STILL retains its opaque delta untouched!
    let opaque_events = ledger
        .list_session_events_after(&s_opaque.session_id, 0, 50)
        .unwrap();
    assert!(
        opaque_events
            .events
            .iter()
            .any(|e| e.seq == d_opaque.seq && e.kind == SessionEventKind::AssistantDelta),
        "opaque delta without assistant.completed must NOT be deleted"
    );
}

#[test]
fn delta_compaction_splits_per_message_segments_and_preserves_trailing_uncovered_message() {
    let ledger = RunsLedger::open_in_memory().unwrap();
    let t0 = 1_797_695_100_000_i64;

    let (session, _) = ledger
        .create_interactive_session(&CreateSessionParams {
            profile: SessionProfile::ProjectAssist,
            project_id: Some("temporal-sdk-zig".into()),
            repo: None,
            workitem_id: None,
            pinned_sha: None,
            harness: Some("agy".into()),
            adapter_mode: "app_server".into(),
            execution_mode: SessionExecutionMode::DisposableRunner,
            title: "Multi-message Turn Compaction".into(),
            created_by_device: "dev_local_uds".into(),
            caller_authority: CallerAuthority::LocalMacUds,
            idempotency_key: None,
            now_ms: t0,
        })
        .unwrap();
    let turn = ledger
        .submit_interactive_turn(&SubmitTurnParams {
            session_id: session.session_id.clone(),
            caller_device_id: "dev_local_uds".into(),
            idempotency_key: "trn-multi-msg-1".into(),
            prompt: "Run checks and summarize".into(),
            harness: "agy".into(),
            model: None,
            writer_revision: 1,
            now_ms: t0 + 100,
        })
        .unwrap();

    // Message 1: covered by an immediately following non-empty `assistant.completed`.
    let d1 = ledger
        .append_session_event(
            &session.session_id,
            Some(&turn.turn_id),
            SessionEventKind::AssistantDelta,
            &json!({ "text": "msg1-a" }),
            t0 + 200,
        )
        .unwrap();
    let c1 = ledger
        .append_session_event(
            &session.session_id,
            Some(&turn.turn_id),
            SessionEventKind::AssistantCompleted,
            &json!({ "content": "msg1-a", "message_redacted": "msg1-a" }),
            t0 + 250,
        )
        .unwrap();

    // Message 2 in the SAME turn: interrupted BEFORE emitting `assistant.completed`!
    let _d2_1 = ledger
        .append_session_event(
            &session.session_id,
            Some(&turn.turn_id),
            SessionEventKind::AssistantDelta,
            &json!({ "text": "msg2-part1" }),
            t0 + 300,
        )
        .unwrap();
    let d2_2 = ledger
        .append_session_event(
            &session.session_id,
            Some(&turn.turn_id),
            SessionEventKind::AssistantDelta,
            &json!({ "delta": "msg2-part2" }),
            t0 + 350,
        )
        .unwrap();

    ledger
        .close_interactive_session(&session.session_id, "dev_local_uds", 1, "interrupted", t0 + 400)
        .unwrap();

    let deleted = ledger.compact_closed_session_deltas(t0 + 10_000).unwrap();
    assert_eq!(
        deleted, 3,
        "all 3 deltas (1 covered + 2 materialized trailing) should be deleted"
    );

    let after_session = ledger
        .get_interactive_session(&session.session_id)
        .unwrap()
        .unwrap();
    assert_eq!(after_session.earliest_retained_seq, d2_2.seq + 1);
    assert!(d1.seq < c1.seq && c1.seq < d2_2.seq);

    let events = ledger
        .list_session_events_after(&session.session_id, 0, 50)
        .unwrap()
        .events;
    assert!(
        events
            .iter()
            .all(|e| e.kind != SessionEventKind::AssistantDelta),
        "no assistant.delta rows should remain after compaction: {events:?}"
    );
    assert!(
        events.iter().any(|e| {
            e.kind == SessionEventKind::AssistantCompleted
                && e.seq == c1.seq
                && e.payload["content"] == "msg1-a"
        }),
        "original msg1 assistant.completed must be preserved: {events:?}"
    );
    assert!(
        events.iter().any(|e| {
            e.kind == SessionEventKind::AssistantCompleted
                && e.turn_id.as_deref() == Some(turn.turn_id.as_str())
                && e.payload["compacted_from_deltas"] == true
                && e.payload["content"] == "msg2-part1msg2-part2"
                && e.payload["message_redacted"] == "msg2-part1msg2-part2"
                && e.payload["compacted_delta_count"] == 2
        }),
        "trailing uncovered deltas MUST be preserved via a materialized assistant.completed row: {events:?}"
    );

    // Second session: message 1 has extractable deltas (materialized on pass 1), followed by
    // an empty completion and an opaque delta (skipped on pass 1). A SECOND compaction pass MUST
    // NOT treat pass 1's synthesized `assistant.completed` as covering the earlier opaque delta!
    let (s2, _) = ledger
        .create_interactive_session(&CreateSessionParams {
            profile: SessionProfile::ProjectAssist,
            project_id: Some("temporal-sdk-zig".into()),
            repo: None,
            workitem_id: None,
            pinned_sha: None,
            harness: Some("agy".into()),
            adapter_mode: "app_server".into(),
            execution_mode: SessionExecutionMode::DisposableRunner,
            title: "Two-Pass Opaque Delta Compaction".into(),
            created_by_device: "dev_local_uds".into(),
            caller_authority: CallerAuthority::LocalMacUds,
            idempotency_key: None,
            now_ms: t0 + 500,
        })
        .unwrap();
    let t2 = ledger
        .submit_interactive_turn(&SubmitTurnParams {
            session_id: s2.session_id.clone(),
            caller_device_id: "dev_local_uds".into(),
            idempotency_key: "trn-two-pass-opaque".into(),
            prompt: "Stream text and opaque frame".into(),
            harness: "agy".into(),
            model: None,
            writer_revision: 1,
            now_ms: t0 + 550,
        })
        .unwrap();
    ledger
        .append_session_event(
            &s2.session_id,
            Some(&t2.turn_id),
            SessionEventKind::AssistantDelta,
            &json!({ "text": "extractable-part" }),
            t0 + 600,
        )
        .unwrap();
    // Empty completion delimits segment 1 (uncovered -> materialized on pass 1).
    ledger
        .append_session_event(
            &s2.session_id,
            Some(&t2.turn_id),
            SessionEventKind::AssistantCompleted,
            &json!({ "content": "" }),
            t0 + 650,
        )
        .unwrap();
    // Segment 2: opaque delta without text -> must survive BOTH pass 1 and pass 2!
    let opaque = ledger
        .append_session_event(
            &s2.session_id,
            Some(&t2.turn_id),
            SessionEventKind::AssistantDelta,
            &json!({ "binary_chunk_id": 42 }),
            t0 + 700,
        )
        .unwrap();
    ledger
        .close_interactive_session(&s2.session_id, "dev_local_uds", 1, "done", t0 + 750)
        .unwrap();

    let pass1 = ledger.compact_closed_session_deltas(t0 + 20_000).unwrap();
    assert_eq!(pass1, 1, "pass 1 should compact only the extractable segment");
    let pass2 = ledger.compact_closed_session_deltas(t0 + 20_000).unwrap();
    assert_eq!(
        pass2, 0,
        "pass 2 must NOT delete skipped opaque deltas using pass 1's synthesized completion"
    );
    let s2_events = ledger
        .list_session_events_after(&s2.session_id, 0, 50)
        .unwrap()
        .events;
    assert!(
        s2_events
            .iter()
            .any(|e| e.seq == opaque.seq && e.payload["binary_chunk_id"] == 42),
        "opaque delta must survive repeated compaction passes: {s2_events:?}"
    );
}

#[test]
fn codex_p2_9_10_reconciliation_diagnostic_preserves_prior_result_and_emits_session_event() {
    let ledger = RunsLedger::open_in_memory().unwrap();
    let t0 = 1_750_000_000_000i64;
    let (session, att) = ledger
        .create_interactive_session(&CreateSessionParams {
            profile: SessionProfile::RepoOnboarding,
            project_id: None,
            repo: Some("acme/demo".into()),
            workitem_id: None,
            pinned_sha: None,
            harness: Some("codex".into()),
            adapter_mode: "app_server".into(),
            execution_mode: SessionExecutionMode::DisposableRunner,
            title: "Uncertain reconciliation diagnostic test".into(),
            created_by_device: "dev_local_uds".into(),
            caller_authority: CallerAuthority::LocalMacUds,
            idempotency_key: Some("codex-p2-9-10".into()),
            now_ms: t0,
        })
        .unwrap();

    let (_, manifest) = ledger
        .create_proposal_with_approval(&CreateProposalAndApprovalParams {
            session_id: session.session_id.clone(),
            turn_id: None,
            origin: ProposalOrigin::DeterministicWizard,
            proposal_kind: ProposalKind::ConfigChange,
            operation: "onboarding.enroll".into(),
            target: "demo:acme/demo".into(),
            base_sha: Some("1111111111111111111111111111111111111111".into()),
            diff_text: Some("+project_id = \"demo\"\n".into()),
            canonical_payload: r#"{"project_id":"demo"}"#.into(),
            validation_evidence_sha256: Some("ev_sha".into()),
            registry_revision: Some("rev_1".into()),
            policy_revision: Some("pol_1".into()),
            summary: "Enroll demo".into(),
            authorized_principal: "device:dev_local_uds".into(),
            required_authority: RequiredAuthority::LocalUds,
            now_ms: t0 + 10,
        })
        .unwrap();

    let claimed = ledger
        .claim_approval_for_execution(&ClaimApprovalParams {
            approval_id: manifest.approval_id.clone(),
            session_id: session.session_id.clone(),
            decision_idemp_key: "codex-p2-9-10-claim".into(),
            caller_device_id: "dev_local_uds".into(),
            caller_principal: "device:dev_local_uds".into(),
            caller_authority: CallerAuthority::LocalMacUds,
            request: ApprovalDecisionRequest {
                decision: ApprovalDecision::Approve,
                expected_nonce: manifest.nonce.clone(),
                expected_diff_sha256: manifest.diff_sha256.clone(),
                expected_base_sha: manifest.base_sha.clone(),
                expected_validation_evidence_sha256: manifest.validation_evidence_sha256.clone(),
                expected_registry_revision: manifest.registry_revision.clone(),
                expected_policy_revision: manifest.policy_revision.clone(),
                writer_revision: att.writer_revision,
            },
            now_ms: t0 + 20,
        })
        .unwrap();
    let op_id = match claimed {
        ClaimedApproval::Executing { operation_id, .. } => operation_id,
        other => panic!("expected Executing claim, got {other:?}"),
    };

    // Enter uncertain_reconciling with rich partial-mutation diagnostic.
    let prior_reason = "failed while reconciling live GitHub rulesets/protections for 'acme/b' (previously reconciled: [\"acme/a\"])";
    ledger
        .mark_approval_uncertain(&manifest.approval_id, &op_id, prior_reason, t0 + 30)
        .unwrap();

    let events_before = ledger
        .list_session_events_after(&session.session_id, 0, 100)
        .unwrap()
        .events;
    let seq_before = events_before.last().map(|e| e.seq).unwrap_or(0);

    // Startup reconciliation records a StillUncertain diagnostic.
    let startup_diag = format!(
        "no durable operation evidence found for op={op_id}; keeping approval in uncertain_reconciling"
    );
    assert!(
        ledger
            .record_uncertain_reconciliation_diagnostic_at(
                &manifest.approval_id,
                &op_id,
                &startup_diag,
                t0 + 40,
            )
            .unwrap()
    );

    // P2 #9: Prior execution_result MUST be preserved alongside the new startup diagnostic!
    let updated = ledger
        .get_approval(&manifest.approval_id)
        .unwrap()
        .expect("approval exists");
    assert_eq!(updated.manifest.status, ApprovalStatus::UncertainReconciling);
    let exec_res = updated
        .execution_result
        .as_deref()
        .expect("execution_result present");
    assert!(
        exec_res.contains(prior_reason) && exec_res.contains(&startup_diag),
        "P2 #9: prior execution_result MUST be preserved alongside startup diagnostic, got: {exec_res}"
    );

    // P2 #10: Structured canonical diagnostic event MUST be appended to session_events!
    let new_events = ledger
        .list_session_events_after(&session.session_id, seq_before, 100)
        .unwrap()
        .events;
    assert_eq!(
        new_events.len(),
        1,
        "P2 #10: expected 1 new structured diagnostic event in session_events, got: {new_events:?}"
    );
    assert_eq!(new_events[0].kind, SessionEventKind::ApprovalResolved);
    assert_eq!(new_events[0].payload["approval_id"], manifest.approval_id);
    assert_eq!(new_events[0].payload["operation_id"], op_id);
    assert_eq!(new_events[0].payload["status"], "uncertain_reconciling");
    assert_eq!(
        new_events[0].payload["reconciliation_diagnostic"],
        startup_diag
    );
    assert!(
        new_events[0].payload["execution_result"]
            .as_str()
            .unwrap_or("")
            .contains(prior_reason),
        "P2 #10: event execution_result must include preserved prior context: {:?}",
        new_events[0].payload
    );

    // Idempotent on identical repeat startup reconciliation (no duplicate event or text).
    let seq_after = new_events[0].seq;
    ledger
        .record_uncertain_reconciliation_diagnostic_at(
            &manifest.approval_id,
            &op_id,
            &startup_diag,
            t0 + 50,
        )
        .unwrap();
    let repeat_events = ledger
        .list_session_events_after(&session.session_id, seq_after, 100)
        .unwrap()
        .events;
    assert!(
        repeat_events.is_empty(),
        "identical repeat diagnostic should not spam duplicate events: {repeat_events:?}"
    );
}

#[test]
fn codex_p2_8_and_9_startup_reconcile_atomic_tx_and_exact_last_segment_dedupe() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("runs-ledger.db");
    let ledger = RunsLedger::open(&db_path).unwrap();
    let t0 = 1_770_000_000_000i64;

    let (session, att) = ledger
        .create_interactive_session(&CreateSessionParams {
            profile: SessionProfile::RepoOnboarding,
            project_id: None,
            repo: Some("acme/atomic".into()),
            workitem_id: None,
            pinned_sha: None,
            harness: Some("codex".into()),
            adapter_mode: "app_server".into(),
            execution_mode: SessionExecutionMode::DisposableRunner,
            title: "Atomic reconcile test".into(),
            created_by_device: "dev_local_uds".into(),
            caller_authority: CallerAuthority::LocalMacUds,
            idempotency_key: Some("codex-p2-8-9".into()),
            now_ms: t0,
        })
        .unwrap();

    let (_prop, manifest) = ledger
        .create_proposal_with_approval(&CreateProposalAndApprovalParams {
            session_id: session.session_id.clone(),
            turn_id: None,
            origin: ProposalOrigin::DeterministicWizard,
            proposal_kind: ProposalKind::ConfigChange,
            operation: "onboarding.open_config_pr".into(),
            target: "acme/atomic".into(),
            base_sha: Some("1111111111111111111111111111111111111111".into()),
            diff_text: Some("+++ .tsf.toml\n+version = 1\n".into()),
            canonical_payload: r#"{"repo":"acme/atomic"}"#.into(),
            validation_evidence_sha256: Some("ev".into()),
            registry_revision: None,
            policy_revision: Some("pol".into()),
            summary: "Open config PR".into(),
            authorized_principal: "device:dev_local_uds".into(),
            required_authority: RequiredAuthority::LocalUds,
            now_ms: t0 + 10,
        })
        .unwrap();

    let claimed = ledger
        .claim_approval_for_execution(&ClaimApprovalParams {
            approval_id: manifest.approval_id.clone(),
            session_id: session.session_id.clone(),
            decision_idemp_key: "codex-p2-8-9-claim".into(),
            caller_device_id: "dev_local_uds".into(),
            caller_principal: "device:dev_local_uds".into(),
            caller_authority: CallerAuthority::LocalMacUds,
            request: ApprovalDecisionRequest {
                decision: ApprovalDecision::Approve,
                expected_nonce: manifest.nonce.clone(),
                expected_diff_sha256: manifest.diff_sha256.clone(),
                expected_base_sha: manifest.base_sha.clone(),
                expected_validation_evidence_sha256: manifest.validation_evidence_sha256.clone(),
                expected_registry_revision: manifest.registry_revision.clone(),
                expected_policy_revision: manifest.policy_revision.clone(),
                writer_revision: att.writer_revision,
            },
            now_ms: t0 + 20,
        })
        .unwrap();
    let op_id = match claimed {
        ClaimedApproval::Executing { operation_id, .. } => operation_id,
        other => panic!("expected Executing claim, got {other:?}"),
    };

    // Seed prior execution error containing `"network timeout"` (NO `startup_reconcile:` yet).
    let prior_err = "push failed: network timeout";
    ledger
        .mark_approval_uncertain(&manifest.approval_id, &op_id, prior_err, t0 + 30)
        .unwrap();

    let seq0 = ledger
        .list_session_events_after(&session.session_id, 0, 100)
        .unwrap()
        .events
        .last()
        .map(|e| e.seq)
        .unwrap_or(0);

    // P2 #9 Case 1: First startup diagnostic is a substring of prior execution error (`"network timeout"`).
    // Must NOT be suppressed by substring match against prior execution error!
    assert!(
        ledger
            .record_uncertain_reconciliation_diagnostic_at(
                &manifest.approval_id,
                &op_id,
                "network timeout",
                t0 + 40,
            )
            .unwrap(),
        "P2 #9: first startup_reconcile diagnostic MUST NOT be suppressed by prior error substring"
    );
    let ev1 = ledger
        .list_session_events_after(&session.session_id, seq0, 100)
        .unwrap()
        .events;
    assert_eq!(ev1.len(), 1);
    assert_eq!(ev1[0].payload["reconciliation_diagnostic"], "network timeout");
    let seq1 = ev1[0].seq;

    // P2 #9 Case 2: Exact repeat of the MOST RECENT `startup_reconcile:` segment deduplicates.
    assert!(
        !ledger
            .record_uncertain_reconciliation_diagnostic_at(
                &manifest.approval_id,
                &op_id,
                "network timeout",
                t0 + 50,
            )
            .unwrap()
    );
    assert!(
        ledger
            .list_session_events_after(&session.session_id, seq1, 100)
            .unwrap()
            .events
            .is_empty()
    );

    // P2 #9 Case 3: Shorter substring of last diagnostic (`"network"`) is NOT equal and MUST record.
    assert!(
        ledger
            .record_uncertain_reconciliation_diagnostic_at(
                &manifest.approval_id,
                &op_id,
                "network",
                t0 + 60,
            )
            .unwrap(),
        "P2 #9: substring of previous diagnostic must NOT be suppressed"
    );
    let ev2 = ledger
        .list_session_events_after(&session.session_id, seq1, 100)
        .unwrap()
        .events;
    assert_eq!(ev2.len(), 1);
    assert_eq!(ev2[0].payload["reconciliation_diagnostic"], "network");
    let seq2 = ev2[0].seq;

    // P2 #9 Case 4: Alternating back to earlier state (`"network timeout"`) MUST record!
    assert!(
        ledger
            .record_uncertain_reconciliation_diagnostic_at(
                &manifest.approval_id,
                &op_id,
                "network timeout",
                t0 + 70,
            )
            .unwrap(),
        "P2 #9: recurring state transition A -> B -> A MUST be recorded"
    );
    let ev3 = ledger
        .list_session_events_after(&session.session_id, seq2, 100)
        .unwrap()
        .events;
    assert_eq!(ev3.len(), 1);
    assert_eq!(ev3[0].payload["reconciliation_diagnostic"], "network timeout");
    let seq3 = ev3[0].seq;

    let before_abort_result = ledger
        .get_approval(&manifest.approval_id)
        .unwrap()
        .unwrap()
        .execution_result
        .unwrap();

    // P2 #8: Simulate a SQLite failure during `session_events` insert and verify the ENTIRE
    // `IMMEDIATE` transaction rolls back so `interactive_approvals.execution_result` and
    // `session_events` NEVER diverge!
    {
        let raw_conn = Connection::open(&db_path).unwrap();
        raw_conn
            .execute_batch(
                "CREATE TRIGGER fail_session_event_insert
                 BEFORE INSERT ON interactive_events
                 BEGIN
                     SELECT RAISE(ABORT, 'simulated session_events insert failure');
                 END;",
            )
            .unwrap();
    }

    let err = ledger
        .record_uncertain_reconciliation_diagnostic_at(
            &manifest.approval_id,
            &op_id,
            "branch state changed after trigger",
            t0 + 80,
        )
        .expect_err("P2 #8: event insert failure MUST propagate instead of being swallowed");
    assert!(
        err.to_string().contains("simulated session_events insert failure"),
        "expected trigger error, got: {err}"
    );

    let after_abort_result = ledger
        .get_approval(&manifest.approval_id)
        .unwrap()
        .unwrap()
        .execution_result
        .unwrap();
    assert_eq!(
        after_abort_result, before_abort_result,
        "P2 #8: interactive_approvals.execution_result MUST roll back atomically when session_events insert fails!"
    );
    assert!(
        ledger
            .list_session_events_after(&session.session_id, seq3, 100)
            .unwrap()
            .events
            .is_empty(),
        "P2 #8: no partial session event may be committed on rollback"
    );
}

#[test]
fn feature_checkpoint_decision_claim_state_machine_and_cap_override_restoration() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("runs-ledger.db");
    let ledger = RunsLedger::open(&db_path).unwrap();
    let t0 = 1_797_750_000_000_i64;

    // Seed a legacy `feature_checkpoints` table WITHOUT `status`, `revision_feedback`,
    // `claim_id`, `claimed_at_ms` to verify backwards-compatible ALTER TABLE migration!
    {
        let raw = Connection::open(&db_path).unwrap();
        raw.execute_batch(
            "CREATE TABLE IF NOT EXISTS feature_checkpoints (
                feature_id        TEXT PRIMARY KEY REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
                planning_revision INTEGER NOT NULL,
                plan_sha256       TEXT NOT NULL,
                checkpoint_json   TEXT NOT NULL,
                created_at_ms     INTEGER NOT NULL,
                updated_at_ms     INTEGER NOT NULL
             );",
        )
        .unwrap();
    }

    let feat = ledger
        .create_feature_request(&CreateFeatureRequestParams {
            project_id: "demo-claim".into(),
            repo: "mikeacjones/demo-claim".into(),
            parent_issue_number: 801,
            workitem_id: "workitem/mikeacjones/demo-claim/issue-801".into(),
            involvement: ConsoleFeatureInvolvement::Checkpoint,
            request_body: "Test durable checkpoint decision claim state machine".into(),
            policy_revision: "pol_claim_1".into(),
            limits: ConsoleFeaturePlanningLimits::default(),
            created_by_principal: "device:dev_local".into(),
            now_ms: t0,
        })
        .unwrap();

    let plan_sha = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    ledger
        .record_pending_feature_checkpoint(
            &CheckpointPackageDto {
                feature_id: feat.feature_id.clone(),
                planning_revision: 1,
                plan_sha256: plan_sha.into(),
                spec_summary_md: "## Spec rev 1".into(),
                accepted_decisions: vec![],
                child_issue_numbers: vec![101, 102],
                prerequisites: vec![],
                assumptions_and_risks: vec![],
                limits: ConsoleFeaturePlanningLimits::default(),
            },
            t0 + 10,
        )
        .unwrap();

    // 1. Phase-1 claim for approval transitions `pending -> dispatching_approve` WITHOUT
    //    prematurely setting `plan_authorization_state = OperatorApproved`!
    let app_claim = ledger
        .claim_feature_checkpoint_approval(&feat.feature_id, 1, plan_sha, &[101, 102], "clm_app_1", t0 + 20)
        .unwrap();
    assert_eq!(app_claim.canonical_plan_sha256, plan_sha);
    assert_eq!(
        ledger
            .get_feature_request(&feat.feature_id)
            .unwrap()
            .unwrap()
            .plan_authorization_state,
        ConsolePlanAuthorizationState::AwaitingOperator,
        "claim must NOT prematurely set OperatorApproved before Temporal confirms delivery"
    );

    // 2. While `dispatching_approve` is active (<60s), competing `request-changes` AND duplicate
    //    `approve` MUST both fail with `CheckpointDecisionInFlight`!
    assert!(matches!(
        ledger.claim_feature_checkpoint_revision(
            &feat.feature_id,
            1,
            plan_sha,
            "competing feedback",
            "clm_rev_race",
            t0 + 25,
        ),
        Err(SessionLedgerError::CheckpointDecisionInFlight(_))
    ));
    assert!(matches!(
        ledger.claim_feature_checkpoint_approval(
            &feat.feature_id,
            1,
            plan_sha,
            &[101, 102],
            "clm_app_race",
            t0 + 25,
        ),
        Err(SessionLedgerError::CheckpointDecisionInFlight(_))
    ));

    // 3. Ambiguous Temporal 503 transitions `dispatching_approve -> uncertain_approve` (NEVER back to `pending`),
    //    fenced strictly by `claim_id`, preserving locked approve intent.
    assert!(
        !ledger
            .mark_feature_checkpoint_claim_uncertain(&feat.feature_id, 1, "wrong_claim_id", t0 + 30)
            .unwrap()
    );
    assert!(
        ledger
            .mark_feature_checkpoint_claim_uncertain(&feat.feature_id, 1, "clm_app_1", t0 + 30)
            .unwrap()
    );
    assert!(
        ledger
            .get_pending_feature_checkpoint(&feat.feature_id)
            .unwrap()
            .is_none(),
        "uncertain_approve MUST NOT reopen checkpoint as pending"
    );
    let unc_app_state = ledger
        .get_feature_checkpoint_state(&feat.feature_id)
        .unwrap()
        .unwrap();
    assert_eq!(unc_app_state.status, "uncertain_approve");
    assert_eq!(unc_app_state.claim_id.as_deref(), Some("clm_app_1"));
    assert_eq!(
        unc_app_state.claimed_approved_children,
        Some(vec![101, 102])
    );
    // Competing `request-changes` MUST fail closed with `CheckpointDecisionUncertain`!
    assert!(matches!(
        ledger.claim_feature_checkpoint_revision(
            &feat.feature_id,
            1,
            plan_sha,
            "competing feedback after uncertain approve",
            "clm_rev_blocked",
            t0 + 32,
        ),
        Err(SessionLedgerError::CheckpointDecisionUncertain(_))
    ));
    // Exact same-intent `approve` retry MUST reclaim cleanly!
    let reclaimed_app = ledger
        .claim_feature_checkpoint_approval(
            &feat.feature_id,
            1,
            plan_sha,
            &[102, 101], // normalized order matches `[101, 102]`
            "clm_app_retry",
            t0 + 35,
        )
        .unwrap();
    assert_eq!(reclaimed_app.claim_id, "clm_app_retry");

    // 4. Stale (>60s) crashed `dispatching_approve` claim recovered on startup transitions to
    //    `uncertain_approve` (NEVER `pending`), blocking opposite `request-changes` while allowing
    //    same-intent `approve` retry!
    assert_eq!(
        ledger
            .recover_stale_checkpoint_decision_claims(t0 + 35 + 5_000)
            .unwrap(),
        0,
        "fresh <60s claim must not be recovered prematurely"
    );
    assert_eq!(
        ledger
            .recover_stale_checkpoint_decision_claims(
                t0 + 35 + tsf_adapters::ledger_sessions::CHECKPOINT_DECISION_CLAIM_STALE_MS
            )
            .unwrap(),
        1,
        "stale >=60s crashed claim must transition to uncertain_approve"
    );
    let recovered_state = ledger
        .get_feature_checkpoint_state(&feat.feature_id)
        .unwrap()
        .unwrap();
    assert_eq!(recovered_state.status, "uncertain_approve");
    assert!(matches!(
        ledger.claim_feature_checkpoint_revision(
            &feat.feature_id,
            1,
            plan_sha,
            "opposite decision after crash recovery",
            "clm_rev_after_crash",
            t0 + 99_000,
        ),
        Err(SessionLedgerError::CheckpointDecisionUncertain(_))
    ));
    // Finalize the recovered approve cleanly and verify `operator_approved`.
    let app_claim2 = ledger
        .claim_feature_checkpoint_approval(
            &feat.feature_id,
            1,
            plan_sha,
            &[101, 102],
            "clm_app_2",
            t0 + 100_060,
        )
        .unwrap();
    let (approved, children) = ledger
        .finalize_feature_checkpoint_approval(
            &feat.feature_id,
            1,
            &app_claim2.canonical_plan_sha256,
            &app_claim2.approved_child_issue_numbers,
            &app_claim2.claim_id,
            t0 + 100_070,
        )
        .unwrap();
    assert_eq!(
        approved.plan_authorization_state,
        ConsolePlanAuthorizationState::OperatorApproved
    );
    assert_eq!(approved.authorized_plan_sha256.as_deref(), Some(plan_sha));
    assert_eq!(children, vec![101, 102]);
}

#[test]
fn feature_checkpoint_uncertain_revision_claim_bound_cap_recovery_and_idempotent_pending_sync() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("runs-ledger.db");
    let ledger = RunsLedger::open(&db_path).unwrap();
    let t0 = 1_797_760_000_000_i64;

    // 1. Create feature + rev 1 checkpoint.
    let feat = ledger
        .create_feature_request(&CreateFeatureRequestParams {
            project_id: "demo-claim-bound".into(),
            repo: "mikeacjones/demo-claim-bound".into(),
            parent_issue_number: 802,
            workitem_id: "workitem/mikeacjones/demo-claim-bound/issue-802".into(),
            involvement: ConsoleFeatureInvolvement::Checkpoint,
            request_body: "Test uncertain revision, claim-bound cap override, and idempotent pending sync".into(),
            policy_revision: "pol_claim_2".into(),
            limits: ConsoleFeaturePlanningLimits::default(),
            created_by_principal: "device:dev_local".into(),
            now_ms: t0,
        })
        .unwrap();
    let sha_rev1 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let cp_rev1 = CheckpointPackageDto {
        feature_id: feat.feature_id.clone(),
        planning_revision: 1,
        plan_sha256: sha_rev1.into(),
        spec_summary_md: "## Spec rev 1".into(),
        accepted_decisions: vec![],
        child_issue_numbers: vec![101, 102],
        prerequisites: vec![],
        assumptions_and_risks: vec![],
        limits: ConsoleFeaturePlanningLimits::default(),
    };
    ledger
        .record_pending_feature_checkpoint(&cp_rev1, t0 + 10)
        .unwrap();

    // 2. Ambiguous 503 on `request-changes` moves checkpoint to `uncertain_revision`:
    //    competing `approve` AND modified feedback MUST fail with `CheckpointDecisionUncertain`,
    //    while exact same feedback reclaims and finalizes to `revision_requested` preserving `claim_id`!
    let c1 = ledger
        .claim_feature_checkpoint_revision(
            &feat.feature_id,
            1,
            sha_rev1,
            "Tighten slice boundaries",
            "claim-1",
            t0 + 20,
        )
        .unwrap();
    assert!(
        ledger
            .mark_feature_checkpoint_claim_uncertain(&feat.feature_id, 1, &c1.claim_id, t0 + 25)
            .unwrap()
    );
    assert_eq!(
        ledger
            .get_feature_checkpoint_state(&feat.feature_id)
            .unwrap()
            .unwrap()
            .status,
        "uncertain_revision"
    );
    // Retried `record_pending_feature_checkpoint` with same `(rev, sha)` MUST preserve `uncertain_revision`!
    ledger
        .record_pending_feature_checkpoint(&cp_rev1, t0 + 26)
        .unwrap();
    assert_eq!(
        ledger
            .get_feature_checkpoint_state(&feat.feature_id)
            .unwrap()
            .unwrap()
            .status,
        "uncertain_revision"
    );
    // Competing approve blocked!
    assert!(matches!(
        ledger.claim_feature_checkpoint_approval(
            &feat.feature_id,
            1,
            sha_rev1,
            &[101, 102],
            "claim-app-blocked",
            t0 + 27,
        ),
        Err(SessionLedgerError::CheckpointDecisionUncertain(_))
    ));
    // Modified feedback blocked!
    assert!(matches!(
        ledger.claim_feature_checkpoint_revision(
            &feat.feature_id,
            1,
            sha_rev1,
            "Different feedback text",
            "claim-rev-diff",
            t0 + 28,
        ),
        Err(SessionLedgerError::CheckpointDecisionUncertain(_))
    ));
    // Exact same feedback reclaims and finalizes!
    let c1_retry = ledger
        .claim_feature_checkpoint_revision(
            &feat.feature_id,
            1,
            sha_rev1,
            "  Tighten slice boundaries  ",
            "claim-1-retry",
            t0 + 30,
        )
        .unwrap();
    assert!(
        ledger
            .finalize_feature_checkpoint_revision(
                &feat.feature_id,
                1,
                sha_rev1,
                &c1_retry.scrubbed_feedback,
                &c1_retry.claim_id,
                t0 + 35,
            )
            .unwrap()
    );
    let rev_req_state = ledger
        .get_feature_checkpoint_state(&feat.feature_id)
        .unwrap()
        .unwrap();
    assert_eq!(rev_req_state.status, "revision_requested");
    assert_eq!(rev_req_state.claim_id.as_deref(), Some("claim-1-retry"));

    // 3. Codex P1 #2 exact 4-step sequence:
    //    Step 1: Record `ReplanCapExceeded` blocker `blk-1` for rev 1 -> captures `claim-1-retry`.
    let blk1 = ledger
        .create_human_only_blocker(&CreateHumanOnlyBlockerParams {
            feature_id: feat.feature_id.clone(),
            workitem_id: feat.workitem_id.clone(),
            kind: ConsoleHumanOnlyBlockerKind::ReplanCapExceeded,
            summary: "max_replans reached".into(),
            required_action: "Confirm cap override".into(),
            verification: serde_json::to_value(VerificationRequirement::OperatorConfirmation {
                confirmation_key: "cap_override:replan_cap_exceeded:rev1".into(),
            })
            .unwrap(),
            planning_revision: 1,
            now_ms: t0 + 40,
        })
        .unwrap();

    //    Step 2a (Fix 2): Calling `restore_feature_checkpoint_pending_for_blocker` while `blk-1`
    //            is still `'open'` OR `'verifying'` MUST fail closed (return `Ok(false)`, leave
    //            `checkpoint_restored = 0`, keep checkpoint `revision_requested`, and reject
    //            competing `approve`)!
    assert!(
        !ledger
            .restore_feature_checkpoint_pending_for_blocker(
                &feat.feature_id,
                1,
                &blk1.blocker_id,
                t0 + 45,
            )
            .unwrap(),
        "open ReplanCapExceeded blocker MUST NOT restore checkpoint"
    );
    ledger
        .mark_human_only_blocker_verifying(
            &feat.feature_id,
            &blk1.blocker_id,
            "device:dev_local",
            "cap_override:replan_cap_exceeded:rev1",
        )
        .unwrap();
    assert!(
        !ledger
            .restore_feature_checkpoint_pending_for_blocker(
                &feat.feature_id,
                1,
                &blk1.blocker_id,
                t0 + 48,
            )
            .unwrap(),
        "verifying ReplanCapExceeded blocker MUST NOT restore checkpoint before authoritative worker resolution"
    );
    assert_eq!(
        ledger
            .get_feature_checkpoint_state(&feat.feature_id)
            .unwrap()
            .unwrap()
            .status,
        "revision_requested"
    );
    assert!(matches!(
        ledger.claim_feature_checkpoint_approval(
            &feat.feature_id,
            1,
            sha_rev1,
            &[101, 102],
            "claim-app-while-verifying",
            t0 + 49,
        ),
        Err(SessionLedgerError::PlanConflict(_))
    ));

    //    Step 2b: Authoritative worker `resolve_human_only_blocker(..., blk-1)` marks
    //            `status = 'resolved'` + `resolved_at_ms = Some(...)` -> restores rev 1 to `pending`
    //            and marks `checkpoint_restored = 1`!
    ledger
        .resolve_human_only_blocker(
            &feat.feature_id,
            &blk1.blocker_id,
            "device:dev_local",
            "cap_override:replan_cap_exceeded:rev1",
            t0 + 50,
        )
        .unwrap();
    assert!(
        ledger
            .get_pending_feature_checkpoint(&feat.feature_id)
            .unwrap()
            .is_some()
    );

    //    Step 3: Operator submits a NEW `request-changes` -> creates `claim-2` (`revision_requested`).
    let c2 = ledger
        .claim_feature_checkpoint_revision(
            &feat.feature_id,
            1,
            sha_rev1,
            "Second change request after cap override",
            "claim-2",
            t0 + 60,
        )
        .unwrap();
    assert!(
        ledger
            .finalize_feature_checkpoint_revision(
                &feat.feature_id,
                1,
                sha_rev1,
                &c2.scrubbed_feedback,
                &c2.claim_id,
                t0 + 65,
            )
            .unwrap()
    );

    //    Step 4: Late/replayed `restore_feature_checkpoint_pending_for_blocker(blk-1)` AND
    //            `record_feature_planning_stage("awaiting_plan_approval")` run ->
    //            MUST be NO-OPs! Rev 1 MUST stay `revision_requested` (`claim-2`) and
    //            a competing `approve` MUST be REJECTED!
    assert!(
        !ledger
            .restore_feature_checkpoint_pending_for_blocker(
                &feat.feature_id,
                1,
                &blk1.blocker_id,
                t0 + 70,
            )
            .unwrap()
    );
    ledger
        .record_feature_planning_stage(&feat.feature_id, 1, "awaiting_plan_approval", t0 + 75)
        .unwrap();

    let after_step4 = ledger
        .get_feature_checkpoint_state(&feat.feature_id)
        .unwrap()
        .unwrap();
    assert_eq!(after_step4.status, "revision_requested");
    assert_eq!(after_step4.claim_id.as_deref(), Some("claim-2"));
    assert!(matches!(
        ledger.claim_feature_checkpoint_approval(
            &feat.feature_id,
            1,
            sha_rev1,
            &[101, 102],
            "claim-app-stale",
            t0 + 80,
        ),
        Err(SessionLedgerError::PlanConflict(_))
    ));

    // 4. P2 #1: Retried `record_pending_feature_checkpoint` with same `(rev, sha)` preserves
    //    `revision_requested`, `dispatching_approve`, `uncertain_approve`, and `approved` states
    //    untouched, rejects mismatched SHA on non-pending, and rejects older revisions!
    let mut cp_rev1_upper = cp_rev1.clone();
    cp_rev1_upper.plan_sha256 = sha_rev1.to_uppercase();
    ledger
        .record_pending_feature_checkpoint(&cp_rev1_upper, t0 + 85)
        .unwrap();
    assert_eq!(
        ledger
            .get_feature_checkpoint_state(&feat.feature_id)
            .unwrap()
            .unwrap()
            .status,
        "revision_requested"
    );
    let mut cp_rev1_diff_sha = cp_rev1.clone();
    cp_rev1_diff_sha.plan_sha256 =
        "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into();
    assert!(matches!(
        ledger.record_pending_feature_checkpoint(&cp_rev1_diff_sha, t0 + 86),
        Err(SessionLedgerError::Conflict(_))
    ));

    // Advance to rev 2 -> rev 1 is now an older revision and MUST be rejected without mutating!
    let sha_rev2 = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    let cp_rev2 = CheckpointPackageDto {
        feature_id: feat.feature_id.clone(),
        planning_revision: 2,
        plan_sha256: sha_rev2.into(),
        spec_summary_md: "## Spec rev 2".into(),
        accepted_decisions: vec![],
        child_issue_numbers: vec![101, 102],
        prerequisites: vec![],
        assumptions_and_risks: vec![],
        limits: ConsoleFeaturePlanningLimits::default(),
    };
    ledger
        .record_pending_feature_checkpoint(&cp_rev2, t0 + 90)
        .unwrap();
    assert!(matches!(
        ledger.record_pending_feature_checkpoint(&cp_rev1, t0 + 95),
        Err(SessionLedgerError::PlanConflict(_))
    ));

    // Claim rev 2 (`dispatching_approve`), retry same `(rev 2, sha_rev2)` -> stays `dispatching_approve`!
    let c_app2 = ledger
        .claim_feature_checkpoint_approval(
            &feat.feature_id,
            2,
            sha_rev2,
            &[101, 102],
            "claim-app-rev2",
            t0 + 100,
        )
        .unwrap();
    ledger
        .record_pending_feature_checkpoint(&cp_rev2, t0 + 101)
        .unwrap();
    let st_disp = ledger
        .get_feature_checkpoint_state(&feat.feature_id)
        .unwrap()
        .unwrap();
    assert_eq!(st_disp.status, "dispatching_approve");
    assert_eq!(st_disp.claim_id.as_deref(), Some("claim-app-rev2"));

    // Mark uncertain (`uncertain_approve`), retry same `(rev 2, sha_rev2)` -> stays `uncertain_approve`!
    assert!(
        ledger
            .mark_feature_checkpoint_claim_uncertain(&feat.feature_id, 2, &c_app2.claim_id, t0 + 105)
            .unwrap()
    );
    ledger
        .record_pending_feature_checkpoint(&cp_rev2, t0 + 106)
        .unwrap();
    assert_eq!(
        ledger
            .get_feature_checkpoint_state(&feat.feature_id)
            .unwrap()
            .unwrap()
            .status,
        "uncertain_approve"
    );

    // Reclaim + finalize (`approved`), retry same `(rev 2, sha_rev2)` -> stays `approved` & `OperatorApproved`!
    let c_app2_retry = ledger
        .claim_feature_checkpoint_approval(
            &feat.feature_id,
            2,
            sha_rev2,
            &[101, 102],
            "claim-app-rev2-retry",
            t0 + 110,
        )
        .unwrap();
    ledger
        .finalize_feature_checkpoint_approval(
            &feat.feature_id,
            2,
            sha_rev2,
            &c_app2_retry.approved_child_issue_numbers,
            &c_app2_retry.claim_id,
            t0 + 115,
        )
        .unwrap();
    ledger
        .record_pending_feature_checkpoint(&cp_rev2, t0 + 120)
        .unwrap();
    let st_app = ledger
        .get_feature_checkpoint_state(&feat.feature_id)
        .unwrap()
        .unwrap();
    assert_eq!(st_app.status, "approved");
    assert_eq!(
        ledger
            .get_feature_request(&feat.feature_id)
            .unwrap()
            .unwrap()
            .plan_authorization_state,
        ConsolePlanAuthorizationState::OperatorApproved
    );
}

#[test]
fn feature_checkpoint_fast_restart_and_transactional_stale_claim_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("runs-ledger.db");
    let ledger = RunsLedger::open(&db_path).unwrap();
    let t0 = 1_797_770_000_000_i64;
    let stale_ms = tsf_adapters::ledger_sessions::CHECKPOINT_DECISION_CLAIM_STALE_MS;

    let seed_feature = |suffix: &str, parent_issue: u64, sha: &str| {
        let feat = ledger
            .create_feature_request(&CreateFeatureRequestParams {
                project_id: format!("demo-rec-{suffix}"),
                repo: format!("mikeacjones/demo-rec-{suffix}"),
                parent_issue_number: parent_issue,
                workitem_id: format!("workitem/mikeacjones/demo-rec-{suffix}/issue-{parent_issue}"),
                involvement: ConsoleFeatureInvolvement::Checkpoint,
                request_body: format!("Recovery test {suffix}"),
                policy_revision: "pol_rec_1".into(),
                limits: ConsoleFeaturePlanningLimits::default(),
                created_by_principal: "device:dev_local".into(),
                now_ms: t0,
            })
            .unwrap();
        ledger
            .record_pending_feature_checkpoint(
                &CheckpointPackageDto {
                    feature_id: feat.feature_id.clone(),
                    planning_revision: 1,
                    plan_sha256: sha.into(),
                    spec_summary_md: "## Spec rev 1".into(),
                    accepted_decisions: vec![],
                    child_issue_numbers: vec![101, 102],
                    prerequisites: vec![],
                    assumptions_and_risks: vec![],
                    limits: ConsoleFeaturePlanningLimits::default(),
                },
                t0 + 10,
            )
            .unwrap();
        feat
    };

    let spawn_and_reap_dead_pid = || -> i64 {
        let mut child = std::process::Command::new("/usr/bin/true")
            .spawn()
            .expect("spawn /usr/bin/true for guaranteed dead PID");
        let pid = i64::from(child.id());
        let status = child.wait().expect("wait /usr/bin/true");
        assert!(status.success());
        assert!(
            tsf_adapters::ledger_sessions::is_pid_demonstrably_dead(Some(pid)),
            "reaped /usr/bin/true pid {pid} must be demonstrably dead"
        );
        pid
    };

    // 1a. Live sibling PID (`std::process::id()`) with fresh `< 60s` `dispatching_approve`:
    //     startup recovery MUST leave it untouched in `dispatching_approve` so overlapping
    //     `tsf-ingress` + `tsf console helper` processes NEVER preempt a live claim!
    let sha_live = "0000000000000000000000000000000000000000000000000000000000000001";
    let feat_live = seed_feature("live-sibling", 810, sha_live);
    let c_live = ledger
        .claim_feature_checkpoint_approval(
            &feat_live.feature_id,
            1,
            sha_live,
            &[101, 102],
            "clm_live_sibling",
            t0 + 20,
        )
        .unwrap();
    assert_eq!(
        ledger
            .get_feature_checkpoint_state(&feat_live.feature_id)
            .unwrap()
            .unwrap()
            .claimed_by_pid,
        Some(i64::from(std::process::id()))
    );
    assert_eq!(
        ledger
            .recover_in_flight_checkpoint_decision_claims_on_startup(t0 + 20 + 10_000)
            .unwrap(),
        0,
        "startup recovery MUST NOT invalidate a fresh (< 60s) claim held by a live sibling PID"
    );
    assert_eq!(
        ledger
            .get_feature_checkpoint_state(&feat_live.feature_id)
            .unwrap()
            .unwrap()
            .status,
        "dispatching_approve"
    );
    assert!(matches!(
        ledger.claim_feature_checkpoint_revision(
            &feat_live.feature_id,
            1,
            sha_live,
            "Competing revision while sibling live",
            "clm_live_comp",
            t0 + 20 + 10_050,
        ),
        Err(SessionLedgerError::CheckpointDecisionInFlight(_))
    ));
    let (live_approved, _) = ledger
        .finalize_feature_checkpoint_approval(
            &feat_live.feature_id,
            1,
            sha_live,
            &[101, 102],
            &c_live.claim_id,
            t0 + 20 + 10_100,
        )
        .unwrap();
    assert_eq!(
        live_approved.plan_authorization_state,
        ConsolePlanAuthorizationState::OperatorApproved
    );

    // 1b. Demonstrably dead PID (spawn + wait `/usr/bin/true`) with fresh 10s `dispatching_approve`
    //     and `dispatching_revision`: startup recovery MUST immediately transition BOTH to
    //     `uncertain_*` without waiting 60s!
    let sha_a = "1111111111111111111111111111111111111111111111111111111111111111";
    let sha_b = "2222222222222222222222222222222222222222222222222222222222222222";
    let feat_a = seed_feature("fast-app", 811, sha_a);
    let feat_b = seed_feature("fast-rev", 812, sha_b);

    let ca = ledger
        .claim_feature_checkpoint_approval(&feat_a.feature_id, 1, sha_a, &[101, 102], "clm_fast_a1", t0 + 20)
        .unwrap();
    let cb = ledger
        .claim_feature_checkpoint_revision(&feat_b.feature_id, 1, sha_b, "Split slice 2", "clm_fast_b1", t0 + 20)
        .unwrap();

    let dead_pid = spawn_and_reap_dead_pid();
    {
        let raw = Connection::open(&db_path).unwrap();
        raw.execute(
            "UPDATE feature_checkpoints SET claimed_by_pid = ?1 WHERE feature_id IN (?2, ?3)",
            params![dead_pid, feat_a.feature_id, feat_b.feature_id],
        )
        .unwrap();
    }

    assert_eq!(
        ledger
            .recover_in_flight_checkpoint_decision_claims_on_startup(t0 + 20 + 10_000)
            .unwrap(),
        2,
        "startup recovery MUST immediately transition fresh dispatching_* claims owned by a dead PID"
    );
    let st_a = ledger
        .get_feature_checkpoint_state(&feat_a.feature_id)
        .unwrap()
        .unwrap();
    let st_b = ledger
        .get_feature_checkpoint_state(&feat_b.feature_id)
        .unwrap()
        .unwrap();
    assert_eq!(st_a.status, "uncertain_approve");
    assert_eq!(st_a.decision_id.as_deref(), Some(ca.decision_id.as_str()));
    assert_eq!(st_b.status, "uncertain_revision");
    assert_eq!(st_b.decision_id.as_deref(), Some(cb.decision_id.as_str()));

    // Opposite intents fail closed with `CheckpointDecisionUncertain` (HTTP 409):
    assert!(matches!(
        ledger.claim_feature_checkpoint_revision(
            &feat_a.feature_id,
            1,
            sha_a,
            "Opposite rev on fast-recovered approve",
            "clm_opp_a",
            t0 + 20 + 10_100,
        ),
        Err(SessionLedgerError::CheckpointDecisionUncertain(_))
    ));
    assert!(matches!(
        ledger.claim_feature_checkpoint_approval(
            &feat_b.feature_id,
            1,
            sha_b,
            &[101, 102],
            "clm_opp_b",
            t0 + 20 + 10_100,
        ),
        Err(SessionLedgerError::CheckpointDecisionUncertain(_))
    ));

    // Exact same-intent retries succeed immediately while preserving `decision_id`!
    let ca_retry = ledger
        .claim_feature_checkpoint_approval(
            &feat_a.feature_id,
            1,
            sha_a,
            &[101, 102],
            "clm_fast_a2",
            t0 + 20 + 10_200,
        )
        .unwrap();
    assert_eq!(ca_retry.decision_id, ca.decision_id);
    assert_eq!(ca_retry.claim_id, "clm_fast_a2");
    ledger
        .finalize_feature_checkpoint_approval(
            &feat_a.feature_id,
            1,
            sha_a,
            &[101, 102],
            &ca_retry.claim_id,
            t0 + 20 + 10_250,
        )
        .unwrap();

    let cb_retry = ledger
        .claim_feature_checkpoint_revision(
            &feat_b.feature_id,
            1,
            sha_b,
            "Split slice 2",
            "clm_fast_b2",
            t0 + 20 + 10_200,
        )
        .unwrap();
    assert_eq!(cb_retry.decision_id, cb.decision_id);
    assert_eq!(cb_retry.claim_id, "clm_fast_b2");
    assert!(
        ledger
            .finalize_feature_checkpoint_revision(
                &feat_b.feature_id,
                1,
                sha_b,
                &cb_retry.scrubbed_feedback,
                &cb_retry.claim_id,
                t0 + 20 + 10_250,
            )
            .unwrap()
    );

    // 2. WITHOUT restart or periodic sweep, expired (`>= 60s`) `dispatching_*` claims MUST be
    //    promoted transactionally inside `claim_feature_checkpoint_*`!
    let sha_c1 = "3333333333333333333333333333333333333333333333333333333333333333";
    let sha_c2 = "4444444444444444444444444444444444444444444444444444444444444444";
    let sha_d1 = "5555555555555555555555555555555555555555555555555555555555555555";
    let sha_d2 = "6666666666666666666666666666666666666666666666666666666666666666";
    let feat_c1 = seed_feature("stale-app-opp", 813, sha_c1);
    let feat_c2 = seed_feature("stale-app-same", 814, sha_c2);
    let feat_d1 = seed_feature("stale-rev-opp", 815, sha_d1);
    let feat_d2 = seed_feature("stale-rev-same", 816, sha_d2);

    let cc1 = ledger
        .claim_feature_checkpoint_approval(&feat_c1.feature_id, 1, sha_c1, &[101, 102], "clm_c1", t0 + 100)
        .unwrap();
    let cc2 = ledger
        .claim_feature_checkpoint_approval(&feat_c2.feature_id, 1, sha_c2, &[101, 102], "clm_c2", t0 + 100)
        .unwrap();
    let cd1 = ledger
        .claim_feature_checkpoint_revision(&feat_d1.feature_id, 1, sha_d1, "Add retry test", "clm_d1", t0 + 100)
        .unwrap();
    let cd2 = ledger
        .claim_feature_checkpoint_revision(&feat_d2.feature_id, 1, sha_d2, "Add retry test", "clm_d2", t0 + 100)
        .unwrap();

    // Still fresh at `stale_ms - 1` -> `CheckpointDecisionInFlight`:
    assert!(matches!(
        ledger.claim_feature_checkpoint_approval(
            &feat_c2.feature_id,
            1,
            sha_c2,
            &[101, 102],
            "clm_c2_early",
            t0 + 100 + stale_ms - 1,
        ),
        Err(SessionLedgerError::CheckpointDecisionInFlight(_))
    ));

    // At `>= stale_ms` WITHOUT calling any recovery method:
    // (a) Opposite intent against expired `dispatching_approve` promotes to `uncertain_approve` and returns `CheckpointDecisionUncertain`!
    assert!(matches!(
        ledger.claim_feature_checkpoint_revision(
            &feat_c1.feature_id,
            1,
            sha_c1,
            "Opposite after 60s expiry",
            "clm_c1_opp",
            t0 + 100 + stale_ms,
        ),
        Err(SessionLedgerError::CheckpointDecisionUncertain(_))
    ));
    let st_c1 = ledger
        .get_feature_checkpoint_state(&feat_c1.feature_id)
        .unwrap()
        .unwrap();
    assert_eq!(st_c1.status, "uncertain_approve");
    assert_eq!(st_c1.decision_id.as_deref(), Some(cc1.decision_id.as_str()));

    // (b) Same intent against expired `dispatching_approve` promotes & reclaims in ONE transaction!
    let cc2_retry = ledger
        .claim_feature_checkpoint_approval(
            &feat_c2.feature_id,
            1,
            sha_c2,
            &[102, 101],
            "clm_c2_reclaim",
            t0 + 100 + stale_ms,
        )
        .unwrap();
    assert_eq!(cc2_retry.decision_id, cc2.decision_id);
    assert_eq!(cc2_retry.claim_id, "clm_c2_reclaim");
    ledger
        .finalize_feature_checkpoint_approval(
            &feat_c2.feature_id,
            1,
            sha_c2,
            &[101, 102],
            &cc2_retry.claim_id,
            t0 + 100 + stale_ms + 5,
        )
        .unwrap();

    // (c) Opposite intent against expired `dispatching_revision` promotes to `uncertain_revision` and returns `CheckpointDecisionUncertain`!
    assert!(matches!(
        ledger.claim_feature_checkpoint_approval(
            &feat_d1.feature_id,
            1,
            sha_d1,
            &[101, 102],
            "clm_d1_opp",
            t0 + 100 + stale_ms,
        ),
        Err(SessionLedgerError::CheckpointDecisionUncertain(_))
    ));
    let st_d1 = ledger
        .get_feature_checkpoint_state(&feat_d1.feature_id)
        .unwrap()
        .unwrap();
    assert_eq!(st_d1.status, "uncertain_revision");
    assert_eq!(st_d1.decision_id.as_deref(), Some(cd1.decision_id.as_str()));

    // (d) Same intent against expired `dispatching_revision` promotes & reclaims in ONE transaction!
    let cd2_retry = ledger
        .claim_feature_checkpoint_revision(
            &feat_d2.feature_id,
            1,
            sha_d2,
            "Add retry test",
            "clm_d2_reclaim",
            t0 + 100 + stale_ms,
        )
        .unwrap();
    assert_eq!(cd2_retry.decision_id, cd2.decision_id);
    assert_eq!(cd2_retry.claim_id, "clm_d2_reclaim");
    assert!(
        ledger
            .finalize_feature_checkpoint_revision(
                &feat_d2.feature_id,
                1,
                sha_d2,
                &cd2_retry.scrubbed_feedback,
                &cd2_retry.claim_id,
                t0 + 100 + stale_ms + 5,
            )
            .unwrap()
    );
}

#[test]
fn feature_checkpoint_stable_decision_id_and_early_replan_cap_reconciliation() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("runs-ledger.db");
    let ledger = RunsLedger::open(&db_path).unwrap();
    let t0 = 1_797_780_000_000_i64;

    let seed_feature = |suffix: &str, parent_issue: u64, sha: &str| {
        let feat = ledger
            .create_feature_request(&CreateFeatureRequestParams {
                project_id: format!("demo-cap-{suffix}"),
                repo: format!("mikeacjones/demo-cap-{suffix}"),
                parent_issue_number: parent_issue,
                workitem_id: format!("workitem/mikeacjones/demo-cap-{suffix}/issue-{parent_issue}"),
                involvement: ConsoleFeatureInvolvement::Checkpoint,
                request_body: format!("Early cap & stable decision_id test {suffix}"),
                policy_revision: "pol_cap_1".into(),
                limits: ConsoleFeaturePlanningLimits::default(),
                created_by_principal: "device:dev_local".into(),
                now_ms: t0,
            })
            .unwrap();
        ledger
            .record_pending_feature_checkpoint(
                &CheckpointPackageDto {
                    feature_id: feat.feature_id.clone(),
                    planning_revision: 1,
                    plan_sha256: sha.into(),
                    spec_summary_md: "## Spec rev 1".into(),
                    accepted_decisions: vec![],
                    child_issue_numbers: vec![101, 102],
                    prerequisites: vec![],
                    assumptions_and_risks: vec![],
                    limits: ConsoleFeaturePlanningLimits::default(),
                },
                t0 + 10,
            )
            .unwrap();
        feat
    };

    // Case 1: Early cap resolution BEFORE `finalize_feature_checkpoint_revision`:
    //         blocker is created AND resolved while checkpoint is still `dispatching_revision` ->
    //         finalization MUST atomically reconcile checkpoint directly to `pending` and set
    //         `human_only_blockers.checkpoint_restored = 1`!
    let sha_1 = "7777777777777777777777777777777777777777777777777777777777777777";
    let feat_1 = seed_feature("early-fin", 821, sha_1);
    let c1 = ledger
        .claim_feature_checkpoint_revision(&feat_1.feature_id, 1, sha_1, "Replan A", "clm_fin_1", t0 + 20)
        .unwrap();
    let blk1 = ledger
        .create_human_only_blocker(&CreateHumanOnlyBlockerParams {
            feature_id: feat_1.feature_id.clone(),
            workitem_id: feat_1.workitem_id.clone(),
            kind: ConsoleHumanOnlyBlockerKind::ReplanCapExceeded,
            summary: "max_replans reached while dispatching".into(),
            required_action: "Confirm cap override".into(),
            verification: serde_json::to_value(VerificationRequirement::OperatorConfirmation {
                confirmation_key: "cap_override:early_fin".into(),
            })
            .unwrap(),
            planning_revision: 1,
            now_ms: t0 + 25,
        })
        .unwrap();
    // Resolve blocker while checkpoint is still `dispatching_revision`:
    ledger
        .resolve_human_only_blocker(
            &feat_1.feature_id,
            &blk1.blocker_id,
            "device:dev_local",
            "cap_override:early_fin",
            t0 + 30,
        )
        .unwrap();
    assert_eq!(
        ledger
            .get_feature_checkpoint_state(&feat_1.feature_id)
            .unwrap()
            .unwrap()
            .status,
        "dispatching_revision",
        "resolving blocker while dispatch is still in-flight must not prematurely mutate dispatching_revision"
    );
    // Finalization reconciles checkpoint straight to `pending` and marks `checkpoint_restored = 1`:
    assert!(
        ledger
            .finalize_feature_checkpoint_revision(
                &feat_1.feature_id,
                1,
                sha_1,
                &c1.scrubbed_feedback,
                &c1.claim_id,
                t0 + 35,
            )
            .unwrap()
    );
    let st_1 = ledger
        .get_feature_checkpoint_state(&feat_1.feature_id)
        .unwrap()
        .unwrap();
    assert_eq!(st_1.status, "pending");
    assert_eq!(st_1.decision_id, None);
    assert_eq!(st_1.claim_id, None);
    assert!(
        ledger
            .get_pending_feature_checkpoint(&feat_1.feature_id)
            .unwrap()
            .is_some()
    );
    {
        let raw = Connection::open(&db_path).unwrap();
        let (bound_dec, restored): (Option<String>, i64) = raw
            .query_row(
                "SELECT triggered_checkpoint_claim_id, checkpoint_restored FROM human_only_blockers WHERE blocker_id = ?1",
                params![blk1.blocker_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(bound_dec.as_deref(), Some(c1.decision_id.as_str()));
        assert_eq!(restored, 1);
    }

    // Case 2: Early cap resolution BEFORE `mark_feature_checkpoint_claim_uncertain`:
    //         blocker is created AND resolved while checkpoint is `dispatching_revision`, then
    //         dispatch hits 503 -> `mark_feature_checkpoint_claim_uncertain` MUST reconcile
    //         directly to `pending` and mark `checkpoint_restored = 1`!
    let sha_2 = "8888888888888888888888888888888888888888888888888888888888888888";
    let feat_2 = seed_feature("early-unc", 822, sha_2);
    let c2 = ledger
        .claim_feature_checkpoint_revision(&feat_2.feature_id, 1, sha_2, "Replan B", "clm_unc_1", t0 + 20)
        .unwrap();
    let blk2 = ledger
        .create_human_only_blocker(&CreateHumanOnlyBlockerParams {
            feature_id: feat_2.feature_id.clone(),
            workitem_id: feat_2.workitem_id.clone(),
            kind: ConsoleHumanOnlyBlockerKind::ReplanCapExceeded,
            summary: "max_replans reached before 503".into(),
            required_action: "Confirm cap override".into(),
            verification: serde_json::to_value(VerificationRequirement::OperatorConfirmation {
                confirmation_key: "cap_override:early_unc".into(),
            })
            .unwrap(),
            planning_revision: 1,
            now_ms: t0 + 25,
        })
        .unwrap();
    ledger
        .resolve_human_only_blocker(
            &feat_2.feature_id,
            &blk2.blocker_id,
            "device:dev_local",
            "cap_override:early_unc",
            t0 + 30,
        )
        .unwrap();
    assert!(
        ledger
            .mark_feature_checkpoint_claim_uncertain(&feat_2.feature_id, 1, &c2.claim_id, t0 + 35)
            .unwrap()
    );
    let st_2 = ledger
        .get_feature_checkpoint_state(&feat_2.feature_id)
        .unwrap()
        .unwrap();
    assert_eq!(st_2.status, "pending");
    assert_eq!(st_2.decision_id, None);
    assert_eq!(st_2.claim_id, None);
    {
        let raw = Connection::open(&db_path).unwrap();
        let restored: i64 = raw
            .query_row(
                "SELECT checkpoint_restored FROM human_only_blockers WHERE blocker_id = ?1",
                params![blk2.blocker_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(restored, 1);
    }

    // Case 3: Same-intent retry attribution across `claim_id` rotation (before cap blocker exists):
    //         `request-changes` hits 503 (`uncertain_revision`, `decision_id = D1`) -> exact
    //         same-intent retry rotates `claim_id` (`C1 -> C2`) while `decision_id` STAYS `D1` ->
    //         Temporal parks on `ReplanCapExceeded` (`blk3` bound to `D1`) -> blocker resolution
    //         restores checkpoint cleanly to `pending`!
    let sha_3 = "9999999999999999999999999999999999999999999999999999999999999999";
    let feat_3 = seed_feature("retry-attr", 823, sha_3);
    let c3_first = ledger
        .claim_feature_checkpoint_revision(
            &feat_3.feature_id,
            1,
            sha_3,
            "Tighten module seams",
            "clm_retry_c1",
            t0 + 40,
        )
        .unwrap();
    assert!(
        ledger
            .mark_feature_checkpoint_claim_uncertain(
                &feat_3.feature_id,
                1,
                &c3_first.claim_id,
                t0 + 45,
            )
            .unwrap()
    );
    // Exact same-intent retry rotates `claim_id` (`C1 -> C2`) while keeping `decision_id == D1`!
    let c3_retry = ledger
        .claim_feature_checkpoint_revision(
            &feat_3.feature_id,
            1,
            sha_3,
            "Tighten module seams",
            "clm_retry_c2",
            t0 + 50,
        )
        .unwrap();
    assert_ne!(c3_retry.claim_id, c3_first.claim_id);
    assert_eq!(
        c3_retry.decision_id, c3_first.decision_id,
        "same-intent retry MUST preserve stable decision_id while rotating per-attempt claim_id"
    );
    assert!(
        ledger
            .finalize_feature_checkpoint_revision(
                &feat_3.feature_id,
                1,
                sha_3,
                &c3_retry.scrubbed_feedback,
                &c3_retry.claim_id,
                t0 + 55,
            )
            .unwrap()
    );
    let blk3 = ledger
        .create_human_only_blocker(&CreateHumanOnlyBlockerParams {
            feature_id: feat_3.feature_id.clone(),
            workitem_id: feat_3.workitem_id.clone(),
            kind: ConsoleHumanOnlyBlockerKind::ReplanCapExceeded,
            summary: "max_replans reached after retry".into(),
            required_action: "Confirm cap override".into(),
            verification: serde_json::to_value(VerificationRequirement::OperatorConfirmation {
                confirmation_key: "cap_override:retry_attr".into(),
            })
            .unwrap(),
            planning_revision: 1,
            now_ms: t0 + 60,
        })
        .unwrap();
    // Resolving `blk3` MUST match stable `decision_id` (`D1`) and restore checkpoint to `pending`!
    ledger
        .resolve_human_only_blocker(
            &feat_3.feature_id,
            &blk3.blocker_id,
            "device:dev_local",
            "cap_override:retry_attr",
            t0 + 65,
        )
        .unwrap();
    let st_3 = ledger
        .get_feature_checkpoint_state(&feat_3.feature_id)
        .unwrap()
        .unwrap();
    assert_eq!(st_3.status, "pending");
    assert_eq!(st_3.decision_id, None);
    assert_eq!(st_3.claim_id, None);
    assert!(
        ledger
            .get_pending_feature_checkpoint(&feat_3.feature_id)
            .unwrap()
            .is_some()
    );

    // Case 4 (Fix 3): When Dispatch A already reached Temporal and recorded `ReplanCapExceeded`
    //                 bound to `D1` before returning 503 (`uncertain_revision`, `D1`):
    //   (a) If `blk` is OPEN, retry B MUST be rejected with `ReplanCapExceeded` (409) and
    //       atomically finalize `uncertain_revision -> revision_requested` (preserving `D1`).
    //   (b) If `blk` is RESOLVED unconsumed (`checkpoint_restored = 0`) while `uncertain_revision`,
    //       retry B MUST atomically mark `checkpoint_restored = 1` and mint a BRAND NEW
    //       `decision_id = D2 != D1`!
    let sha_4 = "abababababababababababababababababababababababababababababababab";
    let feat_4 = seed_feature("retry-cap-guard", 824, sha_4);
    let c4_a = ledger
        .claim_feature_checkpoint_revision(
            &feat_4.feature_id,
            1,
            sha_4,
            "Split DAG further",
            "clm_cap4_a",
            t0 + 70,
        )
        .unwrap();
    let blk4 = ledger
        .create_human_only_blocker(&CreateHumanOnlyBlockerParams {
            feature_id: feat_4.feature_id.clone(),
            workitem_id: feat_4.workitem_id.clone(),
            kind: ConsoleHumanOnlyBlockerKind::ReplanCapExceeded,
            summary: "max_replans reached by Dispatch A".into(),
            required_action: "Confirm cap override".into(),
            verification: serde_json::to_value(VerificationRequirement::OperatorConfirmation {
                confirmation_key: "cap_override:guard4".into(),
            })
            .unwrap(),
            planning_revision: 1,
            now_ms: t0 + 72,
        })
        .unwrap();
    assert!(
        ledger
            .mark_feature_checkpoint_claim_uncertain(
                &feat_4.feature_id,
                1,
                &c4_a.claim_id,
                t0 + 75,
            )
            .unwrap()
    );
    assert!(matches!(
        ledger.claim_feature_checkpoint_revision(
            &feat_4.feature_id,
            1,
            sha_4,
            "Split DAG further",
            "clm_cap4_b_blocked",
            t0 + 80,
        ),
        Err(SessionLedgerError::ReplanCapExceeded(_))
    ));
    let st_4_after_open = ledger
        .get_feature_checkpoint_state(&feat_4.feature_id)
        .unwrap()
        .unwrap();
    assert_eq!(st_4_after_open.status, "revision_requested");
    assert_eq!(
        st_4_after_open.decision_id.as_deref(),
        Some(c4_a.decision_id.as_str())
    );

    {
        let raw = Connection::open(&db_path).unwrap();
        raw.execute(
            "UPDATE feature_checkpoints SET status = 'uncertain_revision' WHERE feature_id = ?1",
            params![feat_4.feature_id],
        )
        .unwrap();
        raw.execute(
            "UPDATE human_only_blockers SET status = 'resolved', resolved_at_ms = ?2, checkpoint_restored = 0 WHERE blocker_id = ?1",
            params![blk4.blocker_id, t0 + 82],
        )
        .unwrap();
    }
    let c4_b = ledger
        .claim_feature_checkpoint_revision(
            &feat_4.feature_id,
            1,
            sha_4,
            "Split DAG further",
            "clm_cap4_b_fresh",
            t0 + 85,
        )
        .unwrap();
    assert_ne!(
        c4_b.decision_id, c4_a.decision_id,
        "retry after resolved ReplanCapExceeded override MUST mint a brand-new decision_id (D2 != D1)"
    );
    {
        let raw = Connection::open(&db_path).unwrap();
        let restored: i64 = raw
            .query_row(
                "SELECT checkpoint_restored FROM human_only_blockers WHERE blocker_id = ?1",
                params![blk4.blocker_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(restored, 1, "resolved D1 blocker must be marked consumed");
    }
    assert!(
        ledger
            .finalize_feature_checkpoint_revision(
                &feat_4.feature_id,
                1,
                sha_4,
                &c4_b.scrubbed_feedback,
                &c4_b.claim_id,
                t0 + 90,
            )
            .unwrap()
    );
    assert_eq!(
        ledger
            .get_feature_checkpoint_state(&feat_4.feature_id)
            .unwrap()
            .unwrap()
            .status,
        "revision_requested",
        "D2 finalization must NOT be undone by D1's historical resolved blocker"
    );
}

#[test]
fn legacy_f359c04_migration_backfills_decision_id_blocker_and_allows_retry_and_restore() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("legacy-f359c04.db");
    let t0 = 1_797_790_000_000_i64;
    let sha_app = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let sha_rev_null = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let sha_rev_claim = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    // Build an EXACT `f359c04`-era SQLite database BEFORE opening through `RunsLedger::open`:
    // - `feature_checkpoints` WITHOUT `claimed_approved_children_json` or `decision_id`
    // - `human_only_blockers` WITHOUT `triggered_checkpoint_claim_id` or `checkpoint_restored`
    {
        let raw = Connection::open(&db_path).unwrap();
        raw.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE feature_requests (
                 feature_id               TEXT PRIMARY KEY,
                 project_id               TEXT NOT NULL,
                 repo                     TEXT NOT NULL,
                 parent_issue_number      INTEGER NOT NULL,
                 workitem_id              TEXT NOT NULL UNIQUE,
                 involvement              TEXT NOT NULL,
                 request_body_sha256      TEXT NOT NULL,
                 planning_revision        INTEGER NOT NULL DEFAULT 1,
                 policy_revision          TEXT NOT NULL,
                 plan_authorization_state TEXT NOT NULL,
                 authorized_plan_sha256   TEXT,
                 limits_json              TEXT NOT NULL,
                 created_by_principal     TEXT NOT NULL,
                 created_at_ms            INTEGER NOT NULL,
                 updated_at_ms            INTEGER NOT NULL
             );
             CREATE TABLE feature_checkpoints (
                 feature_id        TEXT PRIMARY KEY REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
                 planning_revision INTEGER NOT NULL,
                 plan_sha256       TEXT NOT NULL,
                 checkpoint_json   TEXT NOT NULL,
                 status            TEXT NOT NULL DEFAULT 'pending',
                 revision_feedback TEXT,
                 claim_id          TEXT,
                 claimed_at_ms     INTEGER,
                 created_at_ms     INTEGER NOT NULL,
                 updated_at_ms     INTEGER NOT NULL
             );
             CREATE TABLE human_only_blockers (
                 blocker_id            TEXT PRIMARY KEY,
                 feature_id            TEXT NOT NULL REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
                 workitem_id           TEXT NOT NULL,
                 kind                  TEXT NOT NULL,
                 summary               TEXT NOT NULL,
                 required_action       TEXT NOT NULL,
                 verification_json     TEXT NOT NULL,
                 planning_revision     INTEGER NOT NULL,
                 status                TEXT NOT NULL,
                 resolved_by_principal TEXT,
                 created_at_ms         INTEGER NOT NULL,
                 resolved_at_ms        INTEGER
             );",
        )
        .unwrap();

        let limits_json = serde_json::to_string(&ConsoleFeaturePlanningLimits::default()).unwrap();
        let insert_feat = |fid: &str, parent_num: i64| {
            raw.execute(
                "INSERT INTO feature_requests (
                    feature_id, project_id, repo, parent_issue_number, workitem_id, involvement,
                    request_body_sha256, planning_revision, policy_revision, plan_authorization_state,
                    authorized_plan_sha256, limits_json, created_by_principal, created_at_ms, updated_at_ms
                 ) VALUES (?1, 'legacy-proj', 'mikeacjones/legacy-proj', ?2, ?3, 'checkpoint',
                           'reqsha', 1, 'pol_legacy', 'awaiting_operator', NULL, ?4, 'device:legacy', ?5, ?5)",
                params![fid, parent_num, format!("workitem/mikeacjones/legacy-proj/issue-{parent_num}"), limits_json, t0],
            )
            .unwrap();
        };
        let cp_json = |fid: &str, sha: &str| {
            serde_json::to_string(&CheckpointPackageDto {
                feature_id: fid.into(),
                planning_revision: 1,
                plan_sha256: sha.into(),
                spec_summary_md: "## Legacy Spec".into(),
                accepted_decisions: vec![],
                child_issue_numbers: vec![101, 102],
                prerequisites: vec![],
                assumptions_and_risks: vec![],
                limits: ConsoleFeaturePlanningLimits::default(),
            })
            .unwrap()
        };

        // Legacy feature 1: `dispatching_approve` missing `claimed_approved_children_json` & `decision_id`.
        insert_feat("feat_legacy_app", 901);
        raw.execute(
            "INSERT INTO feature_checkpoints (
                feature_id, planning_revision, plan_sha256, checkpoint_json,
                status, revision_feedback, claim_id, claimed_at_ms, created_at_ms, updated_at_ms
             ) VALUES ('feat_legacy_app', 1, ?1, ?2, 'dispatching_approve', NULL, 'clm_legacy_app', ?3, ?3, ?3)",
            params![sha_app, cp_json("feat_legacy_app", sha_app), t0],
        )
        .unwrap();

        // Legacy feature 2: `revision_requested` with NULL `claim_id` + legacy `ReplanCapExceeded` blocker.
        insert_feat("feat_legacy_rev_null", 902);
        raw.execute(
            "INSERT INTO feature_checkpoints (
                feature_id, planning_revision, plan_sha256, checkpoint_json,
                status, revision_feedback, claim_id, claimed_at_ms, created_at_ms, updated_at_ms
             ) VALUES ('feat_legacy_rev_null', 1, ?1, ?2, 'revision_requested', 'legacy feedback', NULL, ?3, ?3, ?3)",
            params![sha_rev_null, cp_json("feat_legacy_rev_null", sha_rev_null), t0],
        )
        .unwrap();
        let ver_json = serde_json::to_string(&VerificationRequirement::OperatorConfirmation {
            confirmation_key: "cap_override:legacy".into(),
        })
        .unwrap();
        raw.execute(
            "INSERT INTO human_only_blockers (
                blocker_id, feature_id, workitem_id, kind, summary, required_action,
                verification_json, planning_revision, status, resolved_by_principal,
                created_at_ms, resolved_at_ms
             ) VALUES ('blk_legacy_null', 'feat_legacy_rev_null', 'workitem/mikeacjones/legacy-proj/issue-902',
                       'replan_cap_exceeded', 'legacy cap', 'confirm', ?1, 1, 'open', NULL, ?2, NULL)",
            params![ver_json, t0 + 5],
        )
        .unwrap();

        // Legacy feature 3: `revision_requested` with non-null `claim_id` + legacy `ReplanCapExceeded` blocker.
        insert_feat("feat_legacy_rev_claim", 903);
        raw.execute(
            "INSERT INTO feature_checkpoints (
                feature_id, planning_revision, plan_sha256, checkpoint_json,
                status, revision_feedback, claim_id, claimed_at_ms, created_at_ms, updated_at_ms
             ) VALUES ('feat_legacy_rev_claim', 1, ?1, ?2, 'revision_requested', 'legacy feedback 3', 'clm_legacy_rev_3', ?3, ?3, ?3)",
            params![sha_rev_claim, cp_json("feat_legacy_rev_claim", sha_rev_claim), t0],
        )
        .unwrap();
        raw.execute(
            "INSERT INTO human_only_blockers (
                blocker_id, feature_id, workitem_id, kind, summary, required_action,
                verification_json, planning_revision, status, resolved_by_principal,
                created_at_ms, resolved_at_ms
             ) VALUES ('blk_legacy_claim', 'feat_legacy_rev_claim', 'workitem/mikeacjones/legacy-proj/issue-903',
                       'replan_cap_exceeded', 'legacy cap 3', 'confirm', ?1, 1, 'open', NULL, ?2, NULL)",
            params![ver_json, t0 + 5],
        )
        .unwrap();
    }

    // Open through `RunsLedger::open` (runs one-time migration + backfill):
    let ledger = RunsLedger::open(&db_path).expect("RunsLedger::open must migrate legacy f359c04 DB cleanly");
    let stale_ms = tsf_adapters::ledger_sessions::CHECKPOINT_DECISION_CLAIM_STALE_MS;
    assert_eq!(
        ledger
            .recover_in_flight_checkpoint_decision_claims_on_startup(t0 + 10_000)
            .unwrap(),
        0,
        "legacy dispatching_approve without claimed_by_pid must NOT be preempted before 60s"
    );
    assert_eq!(
        ledger
            .recover_in_flight_checkpoint_decision_claims_on_startup(t0 + stale_ms)
            .unwrap(),
        1,
        "startup recovery must promote legacy dispatching_approve -> uncertain_approve once stale (>= 60s)"
    );

    // Verify backfilled `decision_id` on all three legacy checkpoints:
    let st_app = ledger
        .get_feature_checkpoint_state("feat_legacy_app")
        .unwrap()
        .unwrap();
    assert_eq!(st_app.status, "uncertain_approve");
    assert_eq!(st_app.decision_id.as_deref(), Some("clm_legacy_app"));
    assert_eq!(st_app.claimed_approved_children, None);

    let st_rev_null = ledger
        .get_feature_checkpoint_state("feat_legacy_rev_null")
        .unwrap()
        .unwrap();
    assert_eq!(
        st_rev_null.decision_id.as_deref(),
        Some("legacy-feat_legacy_rev_null-r1")
    );
    let st_rev_claim = ledger
        .get_feature_checkpoint_state("feat_legacy_rev_claim")
        .unwrap()
        .unwrap();
    assert_eq!(st_rev_claim.decision_id.as_deref(), Some("clm_legacy_rev_3"));

    // 1. Legacy approval retry succeeds when exact DAG child list `[101, 102]` (decoded from
    //    `checkpoint_json`) is supplied, while opposite `request-changes` still fails closed!
    assert!(matches!(
        ledger.claim_feature_checkpoint_revision(
            "feat_legacy_app",
            1,
            sha_app,
            "Opposite after upgrade",
            "clm_opp_legacy",
            t0 + 10_100,
        ),
        Err(SessionLedgerError::CheckpointDecisionUncertain(_))
    ));
    let reclaimed_legacy_app = ledger
        .claim_feature_checkpoint_approval(
            "feat_legacy_app",
            1,
            sha_app,
            &[101, 102],
            "clm_legacy_app_retry",
            t0 + 10_200,
        )
        .expect("legacy uncertain_approve without claimed_approved_children_json MUST remain retryable");
    assert_eq!(reclaimed_legacy_app.decision_id, "clm_legacy_app");
    let (approved, children) = ledger
        .finalize_feature_checkpoint_approval(
            "feat_legacy_app",
            1,
            sha_app,
            &[101, 102],
            &reclaimed_legacy_app.claim_id,
            t0 + 10_300,
        )
        .unwrap();
    assert_eq!(
        approved.plan_authorization_state,
        ConsolePlanAuthorizationState::OperatorApproved
    );
    assert_eq!(children, vec![101, 102]);

    // 2. Legacy `ReplanCapExceeded` blockers restore BOTH `feat_legacy_rev_null` (NULL claim_id)
    //    AND `feat_legacy_rev_claim` (non-null claim_id) back to `pending` cleanly!
    ledger
        .resolve_human_only_blocker(
            "feat_legacy_rev_null",
            "blk_legacy_null",
            "device:dev_local",
            "cap_override:legacy",
            t0 + 10_400,
        )
        .unwrap();
    assert!(
        ledger
            .get_pending_feature_checkpoint("feat_legacy_rev_null")
            .unwrap()
            .is_some(),
        "legacy ReplanCapExceeded blocker (NULL claim_id) MUST restore checkpoint to pending"
    );

    ledger
        .resolve_human_only_blocker(
            "feat_legacy_rev_claim",
            "blk_legacy_claim",
            "device:dev_local",
            "cap_override:legacy",
            t0 + 10_500,
        )
        .unwrap();
    assert!(
        ledger
            .get_pending_feature_checkpoint("feat_legacy_rev_claim")
            .unwrap()
            .is_some(),
        "legacy ReplanCapExceeded blocker (non-null claim_id) MUST restore checkpoint to pending"
    );
}

#[test]
fn legacy_f359c04_consumed_historical_override_never_reopens_future_revision_decision() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("legacy-f359c04-historical.db");
    let t0 = 1_797_795_000_000_i64;
    let sha_rev1 = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

    // Build an `f359c04`-era DB where rev 1 ALREADY had a resolved `ReplanCapExceeded` blocker
    // AND the checkpoint was ALREADY back at `pending`.
    {
        let raw = Connection::open(&db_path).unwrap();
        raw.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE feature_requests (
                 feature_id               TEXT PRIMARY KEY,
                 project_id               TEXT NOT NULL,
                 repo                     TEXT NOT NULL,
                 parent_issue_number      INTEGER NOT NULL,
                 workitem_id              TEXT NOT NULL UNIQUE,
                 involvement              TEXT NOT NULL,
                 request_body_sha256      TEXT NOT NULL,
                 planning_revision        INTEGER NOT NULL DEFAULT 1,
                 policy_revision          TEXT NOT NULL,
                 plan_authorization_state TEXT NOT NULL,
                 authorized_plan_sha256   TEXT,
                 limits_json              TEXT NOT NULL,
                 created_by_principal     TEXT NOT NULL,
                 created_at_ms            INTEGER NOT NULL,
                 updated_at_ms            INTEGER NOT NULL
             );
             CREATE TABLE feature_checkpoints (
                 feature_id        TEXT PRIMARY KEY REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
                 planning_revision INTEGER NOT NULL,
                 plan_sha256       TEXT NOT NULL,
                 checkpoint_json   TEXT NOT NULL,
                 status            TEXT NOT NULL DEFAULT 'pending',
                 revision_feedback TEXT,
                 claim_id          TEXT,
                 claimed_at_ms     INTEGER,
                 created_at_ms     INTEGER NOT NULL,
                 updated_at_ms     INTEGER NOT NULL
             );
             CREATE TABLE human_only_blockers (
                 blocker_id            TEXT PRIMARY KEY,
                 feature_id            TEXT NOT NULL REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
                 workitem_id           TEXT NOT NULL,
                 kind                  TEXT NOT NULL,
                 summary               TEXT NOT NULL,
                 required_action       TEXT NOT NULL,
                 verification_json     TEXT NOT NULL,
                 planning_revision     INTEGER NOT NULL,
                 status                TEXT NOT NULL,
                 resolved_by_principal TEXT,
                 created_at_ms         INTEGER NOT NULL,
                 resolved_at_ms        INTEGER
             );",
        )
        .unwrap();

        let limits_json = serde_json::to_string(&ConsoleFeaturePlanningLimits::default()).unwrap();
        raw.execute(
            "INSERT INTO feature_requests (
                feature_id, project_id, repo, parent_issue_number, workitem_id, involvement,
                request_body_sha256, planning_revision, policy_revision, plan_authorization_state,
                authorized_plan_sha256, limits_json, created_by_principal, created_at_ms, updated_at_ms
             ) VALUES ('feat_hist_override', 'legacy-hist', 'mikeacjones/legacy-hist', 911,
                       'workitem/mikeacjones/legacy-hist/issue-911', 'checkpoint',
                       'reqsha', 1, 'pol_hist', 'awaiting_operator', NULL, ?1, 'device:legacy', ?2, ?2)",
            params![limits_json, t0],
        )
        .unwrap();

        let cp_json = serde_json::to_string(&CheckpointPackageDto {
            feature_id: "feat_hist_override".into(),
            planning_revision: 1,
            plan_sha256: sha_rev1.into(),
            spec_summary_md: "## Historical Spec".into(),
            accepted_decisions: vec![],
            child_issue_numbers: vec![101, 102],
            prerequisites: vec![],
            assumptions_and_risks: vec![],
            limits: ConsoleFeaturePlanningLimits::default(),
        })
        .unwrap();
        raw.execute(
            "INSERT INTO feature_checkpoints (
                feature_id, planning_revision, plan_sha256, checkpoint_json,
                status, revision_feedback, claim_id, claimed_at_ms, created_at_ms, updated_at_ms
             ) VALUES ('feat_hist_override', 1, ?1, ?2, 'pending', NULL, NULL, NULL, ?3, ?3)",
            params![sha_rev1, cp_json, t0],
        )
        .unwrap();

        let ver_json = serde_json::to_string(&VerificationRequirement::OperatorConfirmation {
            confirmation_key: "cap_override:hist".into(),
        })
        .unwrap();
        raw.execute(
            "INSERT INTO human_only_blockers (
                blocker_id, feature_id, workitem_id, kind, summary, required_action,
                verification_json, planning_revision, status, resolved_by_principal,
                created_at_ms, resolved_at_ms
             ) VALUES ('blk_hist_resolved', 'feat_hist_override',
                       'workitem/mikeacjones/legacy-hist/issue-911',
                       'replan_cap_exceeded', 'historical cap', 'confirm', ?1, 1,
                       'resolved', 'device:legacy', ?2, ?3)",
            params![ver_json, t0 + 1, t0 + 2],
        )
        .unwrap();
    }

    // Open through `RunsLedger::open` -> runs one-time migration guard `'checkpoint_blocker_backfill_v1'`
    // and immediately marks `blk_hist_resolved` as `checkpoint_restored = 1`!
    let ledger = RunsLedger::open(&db_path).expect("RunsLedger::open migrates historical DB");
    {
        let raw = Connection::open(&db_path).unwrap();
        let (bound_claim, restored): (Option<String>, i64) = raw
            .query_row(
                "SELECT triggered_checkpoint_claim_id, checkpoint_restored FROM human_only_blockers WHERE blocker_id = 'blk_hist_resolved'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(bound_claim, None);
        assert_eq!(
            restored, 1,
            "consumed historical f359c04 resolved blocker MUST be marked checkpoint_restored = 1 on migration"
        );
    }

    // Submit a NEW `request-changes` after migration -> gets a fresh `decision_id`, finalizes to
    // `revision_requested`, is NOT undone by the historical blocker, and competing `approve` fails!
    let claimed = ledger
        .claim_feature_checkpoint_revision(
            "feat_hist_override",
            1,
            sha_rev1,
            "Fresh revision request after upgrade",
            "clm_fresh_post_mig",
            t0 + 100,
        )
        .unwrap();
    assert!(claimed.decision_id.starts_with("cpdec_"));
    assert!(
        ledger
            .finalize_feature_checkpoint_revision(
                "feat_hist_override",
                1,
                sha_rev1,
                &claimed.scrubbed_feedback,
                &claimed.claim_id,
                t0 + 110,
            )
            .unwrap()
    );
    let st = ledger
        .get_feature_checkpoint_state("feat_hist_override")
        .unwrap()
        .unwrap();
    assert_eq!(
        st.status, "revision_requested",
        "historical f359c04 resolved blocker MUST NEVER reopen a fresh post-migration revision decision"
    );
    assert_eq!(st.decision_id.as_deref(), Some(claimed.decision_id.as_str()));

    assert!(matches!(
        ledger.claim_feature_checkpoint_approval(
            "feat_hist_override",
            1,
            sha_rev1,
            &[101, 102],
            "clm_competing_app",
            t0 + 120,
        ),
        Err(SessionLedgerError::PlanConflict(_))
    ));
}

#[test]
fn legacy_f359c04_stranded_revision_checkpoint_reconciles_to_pending_once_on_migration() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("legacy-f359c04-stranded.db");
    let t0 = 1_797_796_000_000_i64;
    let sha_stranded = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

    // Build an `f359c04`-era DB where rev 1 is STUCK in `revision_requested` AND already has a
    // resolved legacy `ReplanCapExceeded` blocker (plus an older superseded resolved blocker).
    {
        let raw = Connection::open(&db_path).unwrap();
        raw.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE feature_requests (
                 feature_id               TEXT PRIMARY KEY,
                 project_id               TEXT NOT NULL,
                 repo                     TEXT NOT NULL,
                 parent_issue_number      INTEGER NOT NULL,
                 workitem_id              TEXT NOT NULL UNIQUE,
                 involvement              TEXT NOT NULL,
                 request_body_sha256      TEXT NOT NULL,
                 planning_revision        INTEGER NOT NULL DEFAULT 1,
                 policy_revision          TEXT NOT NULL,
                 plan_authorization_state TEXT NOT NULL,
                 authorized_plan_sha256   TEXT,
                 limits_json              TEXT NOT NULL,
                 created_by_principal     TEXT NOT NULL,
                 created_at_ms            INTEGER NOT NULL,
                 updated_at_ms            INTEGER NOT NULL
             );
             CREATE TABLE feature_checkpoints (
                 feature_id        TEXT PRIMARY KEY REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
                 planning_revision INTEGER NOT NULL,
                 plan_sha256       TEXT NOT NULL,
                 checkpoint_json   TEXT NOT NULL,
                 status            TEXT NOT NULL DEFAULT 'pending',
                 revision_feedback TEXT,
                 claim_id          TEXT,
                 claimed_at_ms     INTEGER,
                 created_at_ms     INTEGER NOT NULL,
                 updated_at_ms     INTEGER NOT NULL
             );
             CREATE TABLE human_only_blockers (
                 blocker_id            TEXT PRIMARY KEY,
                 feature_id            TEXT NOT NULL REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
                 workitem_id           TEXT NOT NULL,
                 kind                  TEXT NOT NULL,
                 summary               TEXT NOT NULL,
                 required_action       TEXT NOT NULL,
                 verification_json     TEXT NOT NULL,
                 planning_revision     INTEGER NOT NULL,
                 status                TEXT NOT NULL,
                 resolved_by_principal TEXT,
                 created_at_ms         INTEGER NOT NULL,
                 resolved_at_ms        INTEGER
             );",
        )
        .unwrap();

        let limits_json = serde_json::to_string(&ConsoleFeaturePlanningLimits::default()).unwrap();
        raw.execute(
            "INSERT INTO feature_requests (
                feature_id, project_id, repo, parent_issue_number, workitem_id, involvement,
                request_body_sha256, planning_revision, policy_revision, plan_authorization_state,
                authorized_plan_sha256, limits_json, created_by_principal, created_at_ms, updated_at_ms
             ) VALUES ('feat_stranded', 'legacy-stranded', 'mikeacjones/legacy-stranded', 912,
                       'workitem/mikeacjones/legacy-stranded/issue-912', 'checkpoint',
                       'reqsha', 1, 'pol_stranded', 'awaiting_operator', NULL, ?1, 'device:legacy', ?2, ?2)",
            params![limits_json, t0],
        )
        .unwrap();

        let cp_json = serde_json::to_string(&CheckpointPackageDto {
            feature_id: "feat_stranded".into(),
            planning_revision: 1,
            plan_sha256: sha_stranded.into(),
            spec_summary_md: "## Stranded Spec".into(),
            accepted_decisions: vec![],
            child_issue_numbers: vec![101, 102],
            prerequisites: vec![],
            assumptions_and_risks: vec![],
            limits: ConsoleFeaturePlanningLimits::default(),
        })
        .unwrap();
        raw.execute(
            "INSERT INTO feature_checkpoints (
                feature_id, planning_revision, plan_sha256, checkpoint_json,
                status, revision_feedback, claim_id, claimed_at_ms, created_at_ms, updated_at_ms
             ) VALUES ('feat_stranded', 1, ?1, ?2, 'revision_requested', 'stuck feedback', 'clm_stuck_1', ?3, ?3, ?3)",
            params![sha_stranded, cp_json, t0],
        )
        .unwrap();

        let ver_json = serde_json::to_string(&VerificationRequirement::OperatorConfirmation {
            confirmation_key: "cap_override:stranded".into(),
        })
        .unwrap();
        // Older superseded resolved blocker:
        raw.execute(
            "INSERT INTO human_only_blockers (
                blocker_id, feature_id, workitem_id, kind, summary, required_action,
                verification_json, planning_revision, status, resolved_by_principal,
                created_at_ms, resolved_at_ms
             ) VALUES ('blk_stranded_old', 'feat_stranded',
                       'workitem/mikeacjones/legacy-stranded/issue-912',
                       'replan_cap_exceeded', 'older cap', 'confirm', ?1, 1,
                       'resolved', 'device:legacy', ?2, ?3)",
            params![ver_json, t0 + 1, t0 + 2],
        )
        .unwrap();
        // Most recent resolved blocker for the stranded checkpoint:
        raw.execute(
            "INSERT INTO human_only_blockers (
                blocker_id, feature_id, workitem_id, kind, summary, required_action,
                verification_json, planning_revision, status, resolved_by_principal,
                created_at_ms, resolved_at_ms
             ) VALUES ('blk_stranded_latest', 'feat_stranded',
                       'workitem/mikeacjones/legacy-stranded/issue-912',
                       'replan_cap_exceeded', 'latest cap', 'confirm', ?1, 1,
                       'resolved', 'device:legacy', ?2, ?3)",
            params![ver_json, t0 + 5, t0 + 6],
        )
        .unwrap();
    }

    // Open through `RunsLedger::open` -> migration immediately reconciles rev 1 back to `pending`
    // and marks `checkpoint_restored = 1` on both blockers!
    let ledger = RunsLedger::open(&db_path).expect("RunsLedger::open reconciles stranded checkpoint");
    let st = ledger
        .get_feature_checkpoint_state("feat_stranded")
        .unwrap()
        .unwrap();
    assert_eq!(st.status, "pending");
    assert_eq!(st.decision_id, None);
    assert_eq!(st.claim_id, None);
    assert_eq!(st.claimed_at_ms, None);
    assert_eq!(st.claimed_by_pid, None);
    assert!(
        ledger
            .get_pending_feature_checkpoint("feat_stranded")
            .unwrap()
            .is_some()
    );
    {
        let raw = Connection::open(&db_path).unwrap();
        let (old_bound, old_restored): (Option<String>, i64) = raw
            .query_row(
                "SELECT triggered_checkpoint_claim_id, checkpoint_restored FROM human_only_blockers WHERE blocker_id = 'blk_stranded_old'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(old_bound, None);
        assert_eq!(old_restored, 1);

        let (latest_bound, latest_restored): (Option<String>, i64) = raw
            .query_row(
                "SELECT triggered_checkpoint_claim_id, checkpoint_restored FROM human_only_blockers WHERE blocker_id = 'blk_stranded_latest'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(latest_bound.as_deref(), Some("clm_stuck_1"));
        assert_eq!(latest_restored, 1);
    }

    // A brand-new `approve` now succeeds cleanly on the reconciled checkpoint!
    let (approved, children) = ledger
        .approve_feature_plan("feat_stranded", 1, sha_stranded, &[101, 102], t0 + 100)
        .unwrap();
    assert_eq!(
        approved.plan_authorization_state,
        ConsolePlanAuthorizationState::OperatorApproved
    );
    assert_eq!(children, vec![101, 102]);
}

#[test]
fn legacy_f359c04_historical_d1_override_never_reopens_pre_upgrade_d2_decision() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("legacy-f359c04-d1-vs-d2.db");
    let sha_rev1 = "abababababababababababababababababababababababababababababababab";

    // Build an `f359c04`-era DB where D1's `ReplanCapExceeded` blocker was resolved at `t = 1000`
    // and a newer decision D2 was ALREADY submitted BEFORE upgrade (`claimed_at_ms = 2000`):
    // - `feat_d2_rev_req`: D2 in `revision_requested` (`claimed_at_ms = 2000`)
    // - `feat_d2_dispatching`: D2 in `dispatching_revision` (`claimed_at_ms = 2000`)
    // - `feat_d2_null_claimed`: D2 in `revision_requested` with ambiguous `claimed_at_ms = NULL`
    {
        let raw = Connection::open(&db_path).unwrap();
        raw.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE feature_requests (
                 feature_id               TEXT PRIMARY KEY,
                 project_id               TEXT NOT NULL,
                 repo                     TEXT NOT NULL,
                 parent_issue_number      INTEGER NOT NULL,
                 workitem_id              TEXT NOT NULL UNIQUE,
                 involvement              TEXT NOT NULL,
                 request_body_sha256      TEXT NOT NULL,
                 planning_revision        INTEGER NOT NULL DEFAULT 1,
                 policy_revision          TEXT NOT NULL,
                 plan_authorization_state TEXT NOT NULL,
                 authorized_plan_sha256   TEXT,
                 limits_json              TEXT NOT NULL,
                 created_by_principal     TEXT NOT NULL,
                 created_at_ms            INTEGER NOT NULL,
                 updated_at_ms            INTEGER NOT NULL
             );
             CREATE TABLE feature_checkpoints (
                 feature_id        TEXT PRIMARY KEY REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
                 planning_revision INTEGER NOT NULL,
                 plan_sha256       TEXT NOT NULL,
                 checkpoint_json   TEXT NOT NULL,
                 status            TEXT NOT NULL DEFAULT 'pending',
                 revision_feedback TEXT,
                 claim_id          TEXT,
                 claimed_at_ms     INTEGER,
                 created_at_ms     INTEGER NOT NULL,
                 updated_at_ms     INTEGER NOT NULL
             );
             CREATE TABLE human_only_blockers (
                 blocker_id            TEXT PRIMARY KEY,
                 feature_id            TEXT NOT NULL REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
                 workitem_id           TEXT NOT NULL,
                 kind                  TEXT NOT NULL,
                 summary               TEXT NOT NULL,
                 required_action       TEXT NOT NULL,
                 verification_json     TEXT NOT NULL,
                 planning_revision     INTEGER NOT NULL,
                 status                TEXT NOT NULL,
                 resolved_by_principal TEXT,
                 created_at_ms         INTEGER NOT NULL,
                 resolved_at_ms        INTEGER
             );",
        )
        .unwrap();

        let limits_json = serde_json::to_string(&ConsoleFeaturePlanningLimits::default()).unwrap();
        let ver_json = serde_json::to_string(&VerificationRequirement::OperatorConfirmation {
            confirmation_key: "cap_override:d1_hist".into(),
        })
        .unwrap();

        for (fid, parent_num, cp_status, claim_id, claimed_at_ms, blk_id) in [
            (
                "feat_d2_rev_req",
                921_i64,
                "revision_requested",
                "clm_d2_rev_req",
                Some(2_000_i64),
                "blk_d1_hist_rev_req",
            ),
            (
                "feat_d2_dispatching",
                922_i64,
                "dispatching_revision",
                "clm_d2_dispatching",
                Some(2_000_i64),
                "blk_d1_hist_dispatching",
            ),
            (
                "feat_d2_null_claimed",
                923_i64,
                "revision_requested",
                "clm_d2_null_claimed",
                None,
                "blk_d1_hist_null_claimed",
            ),
        ] {
            let wf_id = format!("workitem/mikeacjones/legacy-d1d2/issue-{parent_num}");
            raw.execute(
                "INSERT INTO feature_requests (
                    feature_id, project_id, repo, parent_issue_number, workitem_id, involvement,
                    request_body_sha256, planning_revision, policy_revision, plan_authorization_state,
                    authorized_plan_sha256, limits_json, created_by_principal, created_at_ms, updated_at_ms
                 ) VALUES (?1, 'legacy-d1d2', 'mikeacjones/legacy-d1d2', ?2, ?3, 'checkpoint',
                           'reqsha', 1, 'pol_d1d2', 'awaiting_operator', NULL, ?4, 'device:legacy', 500, 2000)",
                params![fid, parent_num, wf_id, limits_json],
            )
            .unwrap();

            let cp_json = serde_json::to_string(&CheckpointPackageDto {
                feature_id: fid.into(),
                planning_revision: 1,
                plan_sha256: sha_rev1.into(),
                spec_summary_md: "## D1 vs D2 Spec".into(),
                accepted_decisions: vec![],
                child_issue_numbers: vec![101, 102],
                prerequisites: vec![],
                assumptions_and_risks: vec![],
                limits: ConsoleFeaturePlanningLimits::default(),
            })
            .unwrap();
            raw.execute(
                "INSERT INTO feature_checkpoints (
                    feature_id, planning_revision, plan_sha256, checkpoint_json,
                    status, revision_feedback, claim_id, claimed_at_ms, created_at_ms, updated_at_ms
                 ) VALUES (?1, 1, ?2, ?3, ?4, 'D2 revision feedback', ?5, ?6, 500, 2000)",
                params![fid, sha_rev1, cp_json, cp_status, claim_id, claimed_at_ms],
            )
            .unwrap();

            // D1's historical blocker was created at t=800 and resolved at t=1000 (< D2's claimed_at_ms=2000).
            raw.execute(
                "INSERT INTO human_only_blockers (
                    blocker_id, feature_id, workitem_id, kind, summary, required_action,
                    verification_json, planning_revision, status, resolved_by_principal,
                    created_at_ms, resolved_at_ms
                 ) VALUES (?1, ?2, ?3, 'replan_cap_exceeded', 'historical D1 cap', 'confirm',
                           ?4, 1, 'resolved', 'device:legacy', 800, 1000)",
                params![blk_id, fid, wf_id, ver_json],
            )
            .unwrap();
        }
    }

    // Open via `RunsLedger::open` -> timestamp-fenced fail-closed migration runs!
    let ledger = RunsLedger::open(&db_path).expect("RunsLedger::open migrates f359c04 DB");

    for (fid, expected_status, expected_dec_id, blk_id) in [
        (
            "feat_d2_rev_req",
            "revision_requested",
            "clm_d2_rev_req",
            "blk_d1_hist_rev_req",
        ),
        (
            "feat_d2_dispatching",
            "dispatching_revision",
            "clm_d2_dispatching",
            "blk_d1_hist_dispatching",
        ),
        (
            "feat_d2_null_claimed",
            "revision_requested",
            "clm_d2_null_claimed",
            "blk_d1_hist_null_claimed",
        ),
    ] {
        let raw = Connection::open(&db_path).unwrap();
        let (bound_claim, restored): (Option<String>, i64) = raw
            .query_row(
                "SELECT triggered_checkpoint_claim_id, checkpoint_restored
                 FROM human_only_blockers WHERE blocker_id = ?1",
                params![blk_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            bound_claim, None,
            "historical D1 blocker '{blk_id}' MUST NEVER be attached to newer decision D2"
        );
        assert_eq!(
            restored, 1,
            "historical/ambiguous D1 blocker '{blk_id}' MUST be marked checkpoint_restored = 1 immediately"
        );

        let st = ledger
            .get_feature_checkpoint_state(fid)
            .unwrap()
            .unwrap();
        assert_eq!(
            st.status, expected_status,
            "D2 checkpoint on '{fid}' MUST remain locked in '{expected_status}'"
        );
        assert_eq!(st.decision_id.as_deref(), Some(expected_dec_id));

        // Competing `approve` against D2 MUST fail closed (409)!
        let app_err = ledger
            .claim_feature_checkpoint_approval(
                fid,
                1,
                sha_rev1,
                &[101, 102],
                "clm_competing_app",
                2_100,
            )
            .expect_err("competing approve against D2 MUST fail closed");
        assert!(
            matches!(
                app_err,
                SessionLedgerError::PlanConflict(_)
                    | SessionLedgerError::CheckpointDecisionInFlight(_)
            ),
            "unexpected error for competing approve on '{fid}': {app_err:?}"
        );
    }
}

#[test]
fn legacy_a5a560d_rotated_claim_stranded_blocker_reconciles_on_migration() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("legacy-a5a560d-rotated.db");
    let sha_rev1 = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

    // Build an `a5a560d`-era DB:
    // - `feature_checkpoints` has `claim_id` & `claimed_at_ms`, NO `decision_id` column yet!
    // - `human_only_blockers` has `triggered_checkpoint_claim_id` & `checkpoint_restored`.
    // Case A (`feat_rotated_stranded`):
    //   Dispatch A (`claim-A`) created `blk_rotated_a` (`triggered_checkpoint_claim_id = 'claim-A'`,
    //   `created_at_ms = 1500`), retry B rotated `claim_id = 'claim-B'` (`claimed_at_ms = 2000`,
    //   `status = 'revision_requested'`), and operator resolved `blk_rotated_a` at `resolved_at_ms = 3000`
    //   (`>= 2000`) -> stranded! Migration MUST rebind & reconcile to `pending` (`checkpoint_restored = 1`).
    // Case B (`feat_rotated_historical`):
    //   Historical `blk_old_a` (`triggered_checkpoint_claim_id = 'claim-A'`) was resolved at
    //   `resolved_at_ms = 1000` (`< claimed_at_ms = 2000` of `'claim-B'`) -> MUST NOT reopen `'claim-B'`!
    {
        let raw = Connection::open(&db_path).unwrap();
        raw.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE feature_requests (
                 feature_id               TEXT PRIMARY KEY,
                 project_id               TEXT NOT NULL,
                 repo                     TEXT NOT NULL,
                 parent_issue_number      INTEGER NOT NULL,
                 workitem_id              TEXT NOT NULL UNIQUE,
                 involvement              TEXT NOT NULL,
                 request_body_sha256      TEXT NOT NULL,
                 planning_revision        INTEGER NOT NULL DEFAULT 1,
                 policy_revision          TEXT NOT NULL,
                 plan_authorization_state TEXT NOT NULL,
                 authorized_plan_sha256   TEXT,
                 limits_json              TEXT NOT NULL,
                 created_by_principal     TEXT NOT NULL,
                 created_at_ms            INTEGER NOT NULL,
                 updated_at_ms            INTEGER NOT NULL
             );
             CREATE TABLE feature_checkpoints (
                 feature_id                     TEXT PRIMARY KEY REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
                 planning_revision              INTEGER NOT NULL,
                 plan_sha256                    TEXT NOT NULL,
                 checkpoint_json                TEXT NOT NULL,
                 status                         TEXT NOT NULL DEFAULT 'pending',
                 revision_feedback              TEXT,
                 claimed_approved_children_json TEXT,
                 claim_id                       TEXT,
                 claimed_at_ms                  INTEGER,
                 created_at_ms                  INTEGER NOT NULL,
                 updated_at_ms                  INTEGER NOT NULL
             );
             CREATE TABLE human_only_blockers (
                 blocker_id                    TEXT PRIMARY KEY,
                 feature_id                    TEXT NOT NULL REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
                 workitem_id                   TEXT NOT NULL,
                 kind                          TEXT NOT NULL,
                 summary                       TEXT NOT NULL,
                 required_action               TEXT NOT NULL,
                 verification_json             TEXT NOT NULL,
                 planning_revision             INTEGER NOT NULL,
                 status                        TEXT NOT NULL,
                 resolved_by_principal         TEXT,
                 created_at_ms                 INTEGER NOT NULL,
                 resolved_at_ms                INTEGER,
                 triggered_checkpoint_claim_id TEXT,
                 checkpoint_restored           INTEGER NOT NULL DEFAULT 0
             );",
        )
        .unwrap();

        let limits_json = serde_json::to_string(&ConsoleFeaturePlanningLimits::default()).unwrap();
        let ver_json = serde_json::to_string(&VerificationRequirement::OperatorConfirmation {
            confirmation_key: "cap_override:rotated".into(),
        })
        .unwrap();

        for (fid, parent_num, blk_id, blk_created_ms, blk_resolved_ms) in [
            ("feat_rotated_stranded", 931_i64, "blk_rotated_a", 1_500_i64, 3_000_i64),
            ("feat_rotated_historical", 932_i64, "blk_old_a", 900_i64, 1_000_i64),
        ] {
            let wf_id = format!("workitem/mikeacjones/legacy-a5a5/issue-{parent_num}");
            raw.execute(
                "INSERT INTO feature_requests (
                    feature_id, project_id, repo, parent_issue_number, workitem_id, involvement,
                    request_body_sha256, planning_revision, policy_revision, plan_authorization_state,
                    authorized_plan_sha256, limits_json, created_by_principal, created_at_ms, updated_at_ms
                 ) VALUES (?1, 'legacy-a5a5', 'mikeacjones/legacy-a5a5', ?2, ?3, 'checkpoint',
                           'reqsha', 1, 'pol_a5a5', 'awaiting_operator', NULL, ?4, 'device:legacy', 500, 2000)",
                params![fid, parent_num, wf_id, limits_json],
            )
            .unwrap();

            let cp_json = serde_json::to_string(&CheckpointPackageDto {
                feature_id: fid.into(),
                planning_revision: 1,
                plan_sha256: sha_rev1.into(),
                spec_summary_md: "## Rotated Claim Spec".into(),
                accepted_decisions: vec![],
                child_issue_numbers: vec![101, 102],
                prerequisites: vec![],
                assumptions_and_risks: vec![],
                limits: ConsoleFeaturePlanningLimits::default(),
            })
            .unwrap();
            raw.execute(
                "INSERT INTO feature_checkpoints (
                    feature_id, planning_revision, plan_sha256, checkpoint_json,
                    status, revision_feedback, claim_id, claimed_at_ms, created_at_ms, updated_at_ms
                 ) VALUES (?1, 1, ?2, ?3, 'revision_requested', 'retry B feedback', 'claim-B', 2000, 500, 2000)",
                params![fid, sha_rev1, cp_json],
            )
            .unwrap();

            raw.execute(
                "INSERT INTO human_only_blockers (
                    blocker_id, feature_id, workitem_id, kind, summary, required_action,
                    verification_json, planning_revision, status, resolved_by_principal,
                    created_at_ms, resolved_at_ms, triggered_checkpoint_claim_id, checkpoint_restored
                 ) VALUES (?1, ?2, ?3, 'replan_cap_exceeded', 'rotated cap', 'confirm',
                           ?4, 1, 'resolved', 'device:legacy', ?5, ?6, 'claim-A', 0)",
                params![blk_id, fid, wf_id, ver_json, blk_created_ms, blk_resolved_ms],
            )
            .unwrap();
        }
    }

    let ledger = RunsLedger::open(&db_path).expect("RunsLedger::open migrates a5a560d DB");

    // Case A: stranded rotated-claim checkpoint MUST reconcile to `pending` and mark `checkpoint_restored = 1`!
    let st_stranded = ledger
        .get_feature_checkpoint_state("feat_rotated_stranded")
        .unwrap()
        .unwrap();
    assert_eq!(st_stranded.status, "pending");
    assert_eq!(st_stranded.decision_id, None);
    assert_eq!(st_stranded.claim_id, None);
    assert!(
        ledger
            .get_pending_feature_checkpoint("feat_rotated_stranded")
            .unwrap()
            .is_some()
    );
    {
        let raw = Connection::open(&db_path).unwrap();
        let (bound_claim, restored): (Option<String>, i64) = raw
            .query_row(
                "SELECT triggered_checkpoint_claim_id, checkpoint_restored
                 FROM human_only_blockers WHERE blocker_id = 'blk_rotated_a'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(bound_claim.as_deref(), Some("claim-B"));
        assert_eq!(restored, 1);
    }
    let (approved, children) = ledger
        .approve_feature_plan("feat_rotated_stranded", 1, sha_rev1, &[101, 102], 4_000)
        .unwrap();
    assert_eq!(
        approved.plan_authorization_state,
        ConsolePlanAuthorizationState::OperatorApproved
    );
    assert_eq!(children, vec![101, 102]);

    // Case B: historical blocker resolved BEFORE `claim-B` was claimed MUST NOT reopen `claim-B`!
    let st_hist = ledger
        .get_feature_checkpoint_state("feat_rotated_historical")
        .unwrap()
        .unwrap();
    assert_eq!(st_hist.status, "revision_requested");
    assert_eq!(st_hist.decision_id.as_deref(), Some("claim-B"));
    assert!(matches!(
        ledger.claim_feature_checkpoint_approval(
            "feat_rotated_historical",
            1,
            sha_rev1,
            &[101, 102],
            "clm_app_rejected",
            4_000,
        ),
        Err(SessionLedgerError::PlanConflict(_))
    ));
}

#[test]
fn legacy_f359c04_genuine_null_claim_and_claimed_at_open_and_verifying_blockers_restore_on_worker_resolution()
{
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("legacy-f359c04-genuine-null.db");
    let t0 = 1_797_797_000_000_i64;
    let sha_rev1 = "f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1";

    // Build a genuine `f359c04`-era DB where `finalize_feature_checkpoint_revision` cleared BOTH
    // `claim_id = NULL` AND `claimed_at_ms = NULL` on `status = 'revision_requested'`, with an
    // active `open` blocker on `feat_f359_open` and an active `verifying` blocker on `feat_f359_verifying`.
    {
        let raw = Connection::open(&db_path).unwrap();
        raw.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE feature_requests (
                 feature_id               TEXT PRIMARY KEY,
                 project_id               TEXT NOT NULL,
                 repo                     TEXT NOT NULL,
                 parent_issue_number      INTEGER NOT NULL,
                 workitem_id              TEXT NOT NULL UNIQUE,
                 involvement              TEXT NOT NULL,
                 request_body_sha256      TEXT NOT NULL,
                 planning_revision        INTEGER NOT NULL DEFAULT 1,
                 policy_revision          TEXT NOT NULL,
                 plan_authorization_state TEXT NOT NULL,
                 authorized_plan_sha256   TEXT,
                 limits_json              TEXT NOT NULL,
                 created_by_principal     TEXT NOT NULL,
                 created_at_ms            INTEGER NOT NULL,
                 updated_at_ms            INTEGER NOT NULL
             );
             CREATE TABLE feature_checkpoints (
                 feature_id        TEXT PRIMARY KEY REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
                 planning_revision INTEGER NOT NULL,
                 plan_sha256       TEXT NOT NULL,
                 checkpoint_json   TEXT NOT NULL,
                 status            TEXT NOT NULL DEFAULT 'pending',
                 revision_feedback TEXT,
                 claim_id          TEXT,
                 claimed_at_ms     INTEGER,
                 created_at_ms     INTEGER NOT NULL,
                 updated_at_ms     INTEGER NOT NULL
             );
             CREATE TABLE human_only_blockers (
                 blocker_id            TEXT PRIMARY KEY,
                 feature_id            TEXT NOT NULL REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
                 workitem_id           TEXT NOT NULL,
                 kind                  TEXT NOT NULL,
                 summary               TEXT NOT NULL,
                 required_action       TEXT NOT NULL,
                 verification_json     TEXT NOT NULL,
                 planning_revision     INTEGER NOT NULL,
                 status                TEXT NOT NULL,
                 resolved_by_principal TEXT,
                 created_at_ms         INTEGER NOT NULL,
                 resolved_at_ms        INTEGER
             );",
        )
        .unwrap();

        let limits_json = serde_json::to_string(&ConsoleFeaturePlanningLimits::default()).unwrap();
        let ver_json = serde_json::to_string(&VerificationRequirement::OperatorConfirmation {
            confirmation_key: "cap_override:genuine_f359c04".into(),
        })
        .unwrap();

        for (fid, parent_num, blk_id, blk_status) in [
            ("feat_f359_open", 941_i64, "blk_f359_open", "open"),
            (
                "feat_f359_verifying",
                942_i64,
                "blk_f359_verifying",
                "verifying",
            ),
        ] {
            let wf_id = format!("workitem/mikeacjones/legacy-f359/issue-{parent_num}");
            raw.execute(
                "INSERT INTO feature_requests (
                    feature_id, project_id, repo, parent_issue_number, workitem_id, involvement,
                    request_body_sha256, planning_revision, policy_revision, plan_authorization_state,
                    authorized_plan_sha256, limits_json, created_by_principal, created_at_ms, updated_at_ms
                 ) VALUES (?1, 'legacy-f359', 'mikeacjones/legacy-f359', ?2, ?3, 'checkpoint',
                           'reqsha', 1, 'pol_f359', 'awaiting_operator', NULL, ?4, 'device:legacy', ?5, ?5)",
                params![fid, parent_num, wf_id, limits_json, t0],
            )
            .unwrap();

            let cp_json = serde_json::to_string(&CheckpointPackageDto {
                feature_id: fid.into(),
                planning_revision: 1,
                plan_sha256: sha_rev1.into(),
                spec_summary_md: "## Genuine f359c04 Spec".into(),
                accepted_decisions: vec![],
                child_issue_numbers: vec![101, 102],
                prerequisites: vec![],
                assumptions_and_risks: vec![],
                limits: ConsoleFeaturePlanningLimits::default(),
            })
            .unwrap();
            // Genuine `f359c04` finalized row: BOTH `claim_id` AND `claimed_at_ms` are NULL!
            raw.execute(
                "INSERT INTO feature_checkpoints (
                    feature_id, planning_revision, plan_sha256, checkpoint_json,
                    status, revision_feedback, claim_id, claimed_at_ms, created_at_ms, updated_at_ms
                 ) VALUES (?1, 1, ?2, ?3, 'revision_requested', 'genuine f359c04 feedback', NULL, NULL, ?4, ?4)",
                params![fid, sha_rev1, cp_json, t0],
            )
            .unwrap();

            raw.execute(
                "INSERT INTO human_only_blockers (
                    blocker_id, feature_id, workitem_id, kind, summary, required_action,
                    verification_json, planning_revision, status, resolved_by_principal,
                    created_at_ms, resolved_at_ms
                 ) VALUES (?1, ?2, ?3, 'replan_cap_exceeded', 'genuine f359c04 cap', 'confirm',
                           ?4, 1, ?5, NULL, ?6, NULL)",
                params![blk_id, fid, wf_id, ver_json, blk_status, t0 + 10],
            )
            .unwrap();
        }
    }

    let ledger = RunsLedger::open(&db_path).expect("RunsLedger::open migrates genuine f359c04 DB");

    for (fid, blk_id) in [
        ("feat_f359_open", "blk_f359_open"),
        ("feat_f359_verifying", "blk_f359_verifying"),
    ] {
        let expected_dec_id = format!("legacy-{fid}-r1");
        // Checkpoint MUST remain locked while blocker is still open/verifying (strictly resolved-only)!
        let st = ledger.get_feature_checkpoint_state(fid).unwrap().unwrap();
        assert_eq!(st.status, "revision_requested");
        assert_eq!(st.decision_id.as_deref(), Some(expected_dec_id.as_str()));
        assert!(
            ledger
                .get_pending_feature_checkpoint(fid)
                .unwrap()
                .is_none(),
            "checkpoint on '{fid}' MUST remain locked while blocker '{blk_id}' is active"
        );

        // Migration v2 MUST have bound the active blocker to `decision_id` even with `claimed_at_ms = NULL`!
        let raw = Connection::open(&db_path).unwrap();
        let (bound_claim, restored): (Option<String>, i64) = raw
            .query_row(
                "SELECT triggered_checkpoint_claim_id, checkpoint_restored
                 FROM human_only_blockers WHERE blocker_id = ?1",
                params![blk_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(bound_claim.as_deref(), Some(expected_dec_id.as_str()));
        assert_eq!(restored, 0);

        // Authoritative worker resolution MUST now match `decision_id` and restore checkpoint to `pending`!
        ledger
            .resolve_human_only_blocker(
                fid,
                blk_id,
                "device:dev_local",
                "cap_override:genuine_f359c04",
                t0 + 200,
            )
            .unwrap();
        let st_after = ledger.get_feature_checkpoint_state(fid).unwrap().unwrap();
        assert_eq!(st_after.status, "pending");
        assert_eq!(st_after.decision_id, None);
        assert!(
            ledger
                .get_pending_feature_checkpoint(fid)
                .unwrap()
                .is_some(),
            "resolving '{blk_id}' MUST restore genuine f359c04 checkpoint '{fid}' to pending"
        );
    }
}

#[test]
fn legacy_a5a560d_rotated_claim_open_and_verifying_blockers_rebind_and_restore_after_upgrade() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("legacy-a5a560d-rotated-active.db");
    let sha_rev1 = "f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2";

    // Build an `a5a560d`-era DB where retry B finalized `claim_id = 'claim-B'` while A's blocker
    // (`triggered_checkpoint_claim_id = 'claim-A'`) is still `open` or `verifying` during upgrade!
    {
        let raw = Connection::open(&db_path).unwrap();
        raw.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE feature_requests (
                 feature_id               TEXT PRIMARY KEY,
                 project_id               TEXT NOT NULL,
                 repo                     TEXT NOT NULL,
                 parent_issue_number      INTEGER NOT NULL,
                 workitem_id              TEXT NOT NULL UNIQUE,
                 involvement              TEXT NOT NULL,
                 request_body_sha256      TEXT NOT NULL,
                 planning_revision        INTEGER NOT NULL DEFAULT 1,
                 policy_revision          TEXT NOT NULL,
                 plan_authorization_state TEXT NOT NULL,
                 authorized_plan_sha256   TEXT,
                 limits_json              TEXT NOT NULL,
                 created_by_principal     TEXT NOT NULL,
                 created_at_ms            INTEGER NOT NULL,
                 updated_at_ms            INTEGER NOT NULL
             );
             CREATE TABLE feature_checkpoints (
                 feature_id                     TEXT PRIMARY KEY REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
                 planning_revision              INTEGER NOT NULL,
                 plan_sha256                    TEXT NOT NULL,
                 checkpoint_json                TEXT NOT NULL,
                 status                         TEXT NOT NULL DEFAULT 'pending',
                 revision_feedback              TEXT,
                 claimed_approved_children_json TEXT,
                 claim_id                       TEXT,
                 claimed_at_ms                  INTEGER,
                 created_at_ms                  INTEGER NOT NULL,
                 updated_at_ms                  INTEGER NOT NULL
             );
             CREATE TABLE human_only_blockers (
                 blocker_id                    TEXT PRIMARY KEY,
                 feature_id                    TEXT NOT NULL REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
                 workitem_id                   TEXT NOT NULL,
                 kind                          TEXT NOT NULL,
                 summary                       TEXT NOT NULL,
                 required_action               TEXT NOT NULL,
                 verification_json             TEXT NOT NULL,
                 planning_revision             INTEGER NOT NULL,
                 status                        TEXT NOT NULL,
                 resolved_by_principal         TEXT,
                 created_at_ms                 INTEGER NOT NULL,
                 resolved_at_ms                INTEGER,
                 triggered_checkpoint_claim_id TEXT,
                 checkpoint_restored           INTEGER NOT NULL DEFAULT 0
             );",
        )
        .unwrap();

        let limits_json = serde_json::to_string(&ConsoleFeaturePlanningLimits::default()).unwrap();
        let ver_json = serde_json::to_string(&VerificationRequirement::OperatorConfirmation {
            confirmation_key: "cap_override:rotated_active".into(),
        })
        .unwrap();

        for (fid, parent_num, blk_id, blk_status) in [
            ("feat_rot_open", 951_i64, "blk_rot_open", "open"),
            (
                "feat_rot_verifying",
                952_i64,
                "blk_rot_verifying",
                "verifying",
            ),
        ] {
            let wf_id = format!("workitem/mikeacjones/legacy-rot-act/issue-{parent_num}");
            raw.execute(
                "INSERT INTO feature_requests (
                    feature_id, project_id, repo, parent_issue_number, workitem_id, involvement,
                    request_body_sha256, planning_revision, policy_revision, plan_authorization_state,
                    authorized_plan_sha256, limits_json, created_by_principal, created_at_ms, updated_at_ms
                 ) VALUES (?1, 'legacy-rot-act', 'mikeacjones/legacy-rot-act', ?2, ?3, 'checkpoint',
                           'reqsha', 1, 'pol_rot', 'awaiting_operator', NULL, ?4, 'device:legacy', 500, 2000)",
                params![fid, parent_num, wf_id, limits_json],
            )
            .unwrap();

            let cp_json = serde_json::to_string(&CheckpointPackageDto {
                feature_id: fid.into(),
                planning_revision: 1,
                plan_sha256: sha_rev1.into(),
                spec_summary_md: "## Rotated Active Spec".into(),
                accepted_decisions: vec![],
                child_issue_numbers: vec![101, 102],
                prerequisites: vec![],
                assumptions_and_risks: vec![],
                limits: ConsoleFeaturePlanningLimits::default(),
            })
            .unwrap();
            raw.execute(
                "INSERT INTO feature_checkpoints (
                    feature_id, planning_revision, plan_sha256, checkpoint_json,
                    status, revision_feedback, claim_id, claimed_at_ms, created_at_ms, updated_at_ms
                 ) VALUES (?1, 1, ?2, ?3, 'revision_requested', 'retry B feedback', 'claim-B', 2000, 500, 2000)",
                params![fid, sha_rev1, cp_json],
            )
            .unwrap();

            raw.execute(
                "INSERT INTO human_only_blockers (
                    blocker_id, feature_id, workitem_id, kind, summary, required_action,
                    verification_json, planning_revision, status, resolved_by_principal,
                    created_at_ms, resolved_at_ms, triggered_checkpoint_claim_id, checkpoint_restored
                 ) VALUES (?1, ?2, ?3, 'replan_cap_exceeded', 'rotated active cap', 'confirm',
                           ?4, 1, ?5, NULL, 1500, NULL, 'claim-A', 0)",
                params![blk_id, fid, wf_id, ver_json, blk_status],
            )
            .unwrap();
        }
    }

    let ledger = RunsLedger::open(&db_path).expect("RunsLedger::open migrates rotated active DB");

    for (fid, blk_id) in [
        ("feat_rot_open", "blk_rot_open"),
        ("feat_rot_verifying", "blk_rot_verifying"),
    ] {
        // Still locked while open/verifying:
        let st = ledger.get_feature_checkpoint_state(fid).unwrap().unwrap();
        assert_eq!(st.status, "revision_requested");
        assert_eq!(st.decision_id.as_deref(), Some("claim-B"));

        // Rebound from `claim-A` to `claim-B` by `checkpoint_blocker_backfill_v2`:
        let raw = Connection::open(&db_path).unwrap();
        let (bound_claim, restored): (Option<String>, i64) = raw
            .query_row(
                "SELECT triggered_checkpoint_claim_id, checkpoint_restored
                 FROM human_only_blockers WHERE blocker_id = ?1",
                params![blk_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(bound_claim.as_deref(), Some("claim-B"));
        assert_eq!(restored, 0);

        // Subsequent authoritative worker resolution restores checkpoint cleanly to `pending`!
        ledger
            .resolve_human_only_blocker(
                fid,
                blk_id,
                "device:dev_local",
                "cap_override:rotated_active",
                3_000,
            )
            .unwrap();
        let st_after = ledger.get_feature_checkpoint_state(fid).unwrap().unwrap();
        assert_eq!(st_after.status, "pending");
        assert_eq!(st_after.decision_id, None);
        assert!(
            ledger
                .get_pending_feature_checkpoint(fid)
                .unwrap()
                .is_some()
        );
    }
}

#[test]
fn db_previously_migrated_by_v1_backfill_repairs_rotated_resolved_and_open_blockers_via_v2() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("prev-migrated-218064d.db");
    let sha_rev1 = "f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3";

    // Simulate a database previously opened by `218064d`:
    // - `ledger_meta` ALREADY has `('checkpoint_blocker_backfill_v1', 'applied')` (NOT `v2`!).
    // - `feature_checkpoints` ALREADY has the `decision_id` column (`added_decision_id_col == false`).
    // Contains:
    // 1. `feat_v1_rot_resolved`: rotated-claim RESOLVED blocker (`claim-A` vs `decision_id = 'claim-B'`,
    //    `claimed_at_ms = 2000`, `resolved_at_ms = 3000 >= 2000`, `checkpoint_restored = 0`) -> MUST reconcile!
    // 2. `feat_v1_open_null`: genuine `f359c04` finalized `revision_requested` (`claim_id = NULL`,
    //    `claimed_at_ms = NULL`, `decision_id = 'legacy-feat_v1_open_null-r1'`) + unbound OPEN blocker
    //    -> MUST rebind while keeping locked, then restore on authoritative worker resolution!
    // 3. `feat_v1_rot_hist`: historical rotated-claim RESOLVED blocker (`resolved_at_ms = 1000 < 2000`)
    //    -> MUST NOT reopen `claim-B`!
    {
        let raw = Connection::open(&db_path).unwrap();
        raw.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE ledger_meta (
                 key   TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );
             INSERT INTO ledger_meta (key, value) VALUES ('checkpoint_blocker_backfill_v1', 'applied');
             CREATE TABLE feature_requests (
                 feature_id               TEXT PRIMARY KEY,
                 project_id               TEXT NOT NULL,
                 repo                     TEXT NOT NULL,
                 parent_issue_number      INTEGER NOT NULL,
                 workitem_id              TEXT NOT NULL UNIQUE,
                 involvement              TEXT NOT NULL,
                 request_body_sha256      TEXT NOT NULL,
                 planning_revision        INTEGER NOT NULL DEFAULT 1,
                 policy_revision          TEXT NOT NULL,
                 plan_authorization_state TEXT NOT NULL,
                 authorized_plan_sha256   TEXT,
                 limits_json              TEXT NOT NULL,
                 created_by_principal     TEXT NOT NULL,
                 created_at_ms            INTEGER NOT NULL,
                 updated_at_ms            INTEGER NOT NULL
             );
             CREATE TABLE feature_checkpoints (
                 feature_id                     TEXT PRIMARY KEY REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
                 planning_revision              INTEGER NOT NULL,
                 plan_sha256                    TEXT NOT NULL,
                 checkpoint_json                TEXT NOT NULL,
                 status                         TEXT NOT NULL DEFAULT 'pending',
                 revision_feedback              TEXT,
                 claimed_approved_children_json TEXT,
                 decision_id                    TEXT,
                 claim_id                       TEXT,
                 claimed_at_ms                  INTEGER,
                 claimed_by_pid                 INTEGER,
                 created_at_ms                  INTEGER NOT NULL,
                 updated_at_ms                  INTEGER NOT NULL
             );
             CREATE TABLE human_only_blockers (
                 blocker_id                    TEXT PRIMARY KEY,
                 feature_id                    TEXT NOT NULL REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
                 workitem_id                   TEXT NOT NULL,
                 kind                          TEXT NOT NULL,
                 summary                       TEXT NOT NULL,
                 required_action               TEXT NOT NULL,
                 verification_json             TEXT NOT NULL,
                 planning_revision             INTEGER NOT NULL,
                 status                        TEXT NOT NULL,
                 resolved_by_principal         TEXT,
                 created_at_ms                 INTEGER NOT NULL,
                 resolved_at_ms                INTEGER,
                 triggered_checkpoint_claim_id TEXT,
                 checkpoint_restored           INTEGER NOT NULL DEFAULT 0
             );",
        )
        .unwrap();

        let limits_json = serde_json::to_string(&ConsoleFeaturePlanningLimits::default()).unwrap();
        let ver_json = serde_json::to_string(&VerificationRequirement::OperatorConfirmation {
            confirmation_key: "cap_override:v2_repair".into(),
        })
        .unwrap();

        let insert_row = |fid: &str,
                          parent_num: i64,
                          dec_id: &str,
                          claim_id: Option<&str>,
                          claimed_at_ms: Option<i64>,
                          blk_id: &str,
                          blk_status: &str,
                          blk_created: i64,
                          blk_resolved: Option<i64>,
                          blk_claim: Option<&str>| {
            let wf_id = format!("workitem/mikeacjones/v2-repair/issue-{parent_num}");
            raw.execute(
                "INSERT INTO feature_requests (
                    feature_id, project_id, repo, parent_issue_number, workitem_id, involvement,
                    request_body_sha256, planning_revision, policy_revision, plan_authorization_state,
                    authorized_plan_sha256, limits_json, created_by_principal, created_at_ms, updated_at_ms
                 ) VALUES (?1, 'v2-repair', 'mikeacjones/v2-repair', ?2, ?3, 'checkpoint',
                           'reqsha', 1, 'pol_v2', 'awaiting_operator', NULL, ?4, 'device:legacy', 500, 2000)",
                params![fid, parent_num, wf_id, limits_json],
            )
            .unwrap();
            let cp_json = serde_json::to_string(&CheckpointPackageDto {
                feature_id: fid.into(),
                planning_revision: 1,
                plan_sha256: sha_rev1.into(),
                spec_summary_md: "## v2 Repair Spec".into(),
                accepted_decisions: vec![],
                child_issue_numbers: vec![101, 102],
                prerequisites: vec![],
                assumptions_and_risks: vec![],
                limits: ConsoleFeaturePlanningLimits::default(),
            })
            .unwrap();
            raw.execute(
                "INSERT INTO feature_checkpoints (
                    feature_id, planning_revision, plan_sha256, checkpoint_json,
                    status, revision_feedback, decision_id, claim_id, claimed_at_ms, created_at_ms, updated_at_ms
                 ) VALUES (?1, 1, ?2, ?3, 'revision_requested', 'v1-era feedback', ?4, ?5, ?6, 500, 2000)",
                params![fid, sha_rev1, cp_json, dec_id, claim_id, claimed_at_ms],
            )
            .unwrap();
            raw.execute(
                "INSERT INTO human_only_blockers (
                    blocker_id, feature_id, workitem_id, kind, summary, required_action,
                    verification_json, planning_revision, status, resolved_by_principal,
                    created_at_ms, resolved_at_ms, triggered_checkpoint_claim_id, checkpoint_restored
                 ) VALUES (?1, ?2, ?3, 'replan_cap_exceeded', 'v2 repair cap', 'confirm',
                           ?4, 1, ?5, CASE WHEN ?5 = 'resolved' THEN 'device:legacy' ELSE NULL END,
                           ?6, ?7, ?8, 0)",
                params![blk_id, fid, wf_id, ver_json, blk_status, blk_created, blk_resolved, blk_claim],
            )
            .unwrap();
        };

        insert_row(
            "feat_v1_rot_resolved",
            961,
            "claim-B",
            Some("claim-B"),
            Some(2_000),
            "blk_v1_rot_resolved",
            "resolved",
            1_500,
            Some(3_000),
            Some("claim-A"),
        );
        insert_row(
            "feat_v1_open_null",
            962,
            "legacy-feat_v1_open_null-r1",
            None,
            None,
            "blk_v1_open_null",
            "open",
            1_500,
            None,
            None,
        );
        insert_row(
            "feat_v1_rot_hist",
            963,
            "claim-B",
            Some("claim-B"),
            Some(2_000),
            "blk_v1_rot_hist",
            "resolved",
            900,
            Some(1_000),
            Some("claim-A"),
        );
    }

    // Open through `RunsLedger::open`: `v1` is already applied, so `v2` MUST run and repair both!
    let ledger = RunsLedger::open(&db_path).expect("RunsLedger::open runs checkpoint_blocker_backfill_v2");

    // Verify `checkpoint_blocker_backfill_v2` was recorded in `ledger_meta`:
    {
        let raw = Connection::open(&db_path).unwrap();
        let v2_val: String = raw
            .query_row(
                "SELECT value FROM ledger_meta WHERE key = 'checkpoint_blocker_backfill_v2'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(v2_val, "applied");
    }

    // 1. `feat_v1_rot_resolved`: reconciled to `pending`, blocker rebound to `claim-B` & `checkpoint_restored = 1`!
    let st_rot = ledger
        .get_feature_checkpoint_state("feat_v1_rot_resolved")
        .unwrap()
        .unwrap();
    assert_eq!(st_rot.status, "pending");
    assert_eq!(st_rot.decision_id, None);
    assert_eq!(st_rot.claim_id, None);
    assert_eq!(st_rot.claimed_at_ms, None);
    assert_eq!(st_rot.claimed_by_pid, None);
    {
        let raw = Connection::open(&db_path).unwrap();
        let (bound_claim, restored): (Option<String>, i64) = raw
            .query_row(
                "SELECT triggered_checkpoint_claim_id, checkpoint_restored
                 FROM human_only_blockers WHERE blocker_id = 'blk_v1_rot_resolved'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(bound_claim.as_deref(), Some("claim-B"));
        assert_eq!(restored, 1);
    }

    // 2. `feat_v1_open_null`: bound to `legacy-feat_v1_open_null-r1`, still locked while open,
    //    and restored cleanly on authoritative worker resolution!
    let st_open = ledger
        .get_feature_checkpoint_state("feat_v1_open_null")
        .unwrap()
        .unwrap();
    assert_eq!(st_open.status, "revision_requested");
    assert_eq!(
        st_open.decision_id.as_deref(),
        Some("legacy-feat_v1_open_null-r1")
    );
    {
        let raw = Connection::open(&db_path).unwrap();
        let (bound_claim, restored): (Option<String>, i64) = raw
            .query_row(
                "SELECT triggered_checkpoint_claim_id, checkpoint_restored
                 FROM human_only_blockers WHERE blocker_id = 'blk_v1_open_null'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            bound_claim.as_deref(),
            Some("legacy-feat_v1_open_null-r1")
        );
        assert_eq!(restored, 0);
    }
    ledger
        .resolve_human_only_blocker(
            "feat_v1_open_null",
            "blk_v1_open_null",
            "device:dev_local",
            "cap_override:v2_repair",
            4_000,
        )
        .unwrap();
    assert_eq!(
        ledger
            .get_feature_checkpoint_state("feat_v1_open_null")
            .unwrap()
            .unwrap()
            .status,
        "pending"
    );

    // 3. `feat_v1_rot_hist`: historical override (`resolved_at_ms = 1000 < 2000`) MUST remain locked!
    let st_hist = ledger
        .get_feature_checkpoint_state("feat_v1_rot_hist")
        .unwrap()
        .unwrap();
    assert_eq!(st_hist.status, "revision_requested");
    assert_eq!(st_hist.decision_id.as_deref(), Some("claim-B"));
}

#[test]
fn v3_backfill_reconciles_f359c04_blocker_resolved_between_v1_and_v2_and_fences_historical() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("caaf6bc-between-v1-and-v2.db");
    let sha_rev1 = "f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4f4";

    // Simulate a genuine `f359c04` finalized checkpoint (`claim_id = NULL`, `claimed_at_ms = NULL`,
    // `updated_at_ms = 2000`, `decision_id = 'legacy-...'`) on a DB where `v1` ALREADY ran,
    // and then the blocker resolved on `caaf6bc` BEFORE `v2` existed (`triggered_checkpoint_claim_id = NULL`,
    // `checkpoint_restored = 0`):
    // 1. `feat_v3_resolved_after`: `resolved_at_ms = 3000 >= updated_at_ms = 2000`
    //    -> v3 MUST bind `decision_id`, reconcile checkpoint to `pending` (clearing `decision_id`,
    //    `claim_id`, `claimed_at_ms`, `claimed_by_pid`), and mark `checkpoint_restored = 1`!
    // 2. `feat_v3_resolved_before`: sibling historical override (`resolved_at_ms = 1000 < updated_at_ms = 2000`)
    //    -> v3 MUST mark `checkpoint_restored = 1` fail-closed while keeping checkpoint locked!
    {
        let raw = Connection::open(&db_path).unwrap();
        raw.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE ledger_meta (
                 key   TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );
             INSERT INTO ledger_meta (key, value) VALUES ('checkpoint_blocker_backfill_v1', 'applied');
             CREATE TABLE feature_requests (
                 feature_id               TEXT PRIMARY KEY,
                 project_id               TEXT NOT NULL,
                 repo                     TEXT NOT NULL,
                 parent_issue_number      INTEGER NOT NULL,
                 workitem_id              TEXT NOT NULL UNIQUE,
                 involvement              TEXT NOT NULL,
                 request_body_sha256      TEXT NOT NULL,
                 planning_revision        INTEGER NOT NULL DEFAULT 1,
                 policy_revision          TEXT NOT NULL,
                 plan_authorization_state TEXT NOT NULL,
                 authorized_plan_sha256   TEXT,
                 limits_json              TEXT NOT NULL,
                 created_by_principal     TEXT NOT NULL,
                 created_at_ms            INTEGER NOT NULL,
                 updated_at_ms            INTEGER NOT NULL
             );
             CREATE TABLE feature_checkpoints (
                 feature_id                     TEXT PRIMARY KEY REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
                 planning_revision              INTEGER NOT NULL,
                 plan_sha256                    TEXT NOT NULL,
                 checkpoint_json                TEXT NOT NULL,
                 status                         TEXT NOT NULL DEFAULT 'pending',
                 revision_feedback              TEXT,
                 claimed_approved_children_json TEXT,
                 decision_id                    TEXT,
                 claim_id                       TEXT,
                 claimed_at_ms                  INTEGER,
                 claimed_by_pid                 INTEGER,
                 created_at_ms                  INTEGER NOT NULL,
                 updated_at_ms                  INTEGER NOT NULL
             );
             CREATE TABLE human_only_blockers (
                 blocker_id                    TEXT PRIMARY KEY,
                 feature_id                    TEXT NOT NULL REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
                 workitem_id                   TEXT NOT NULL,
                 kind                          TEXT NOT NULL,
                 summary                       TEXT NOT NULL,
                 required_action               TEXT NOT NULL,
                 verification_json             TEXT NOT NULL,
                 planning_revision             INTEGER NOT NULL,
                 status                        TEXT NOT NULL,
                 resolved_by_principal         TEXT,
                 created_at_ms                 INTEGER NOT NULL,
                 resolved_at_ms                INTEGER,
                 triggered_checkpoint_claim_id TEXT,
                 checkpoint_restored           INTEGER NOT NULL DEFAULT 0
             );",
        )
        .unwrap();

        let limits_json = serde_json::to_string(&ConsoleFeaturePlanningLimits::default()).unwrap();
        let ver_json = serde_json::to_string(&VerificationRequirement::OperatorConfirmation {
            confirmation_key: "cap_override:v3_caaf6bc".into(),
        })
        .unwrap();

        for (fid, parent_num, blk_id, blk_created, blk_resolved) in [
            ("feat_v3_resolved_after", 971_i64, "blk_v3_after", 2_500_i64, 3_000_i64),
            ("feat_v3_resolved_before", 972_i64, "blk_v3_before", 800_i64, 1_000_i64),
        ] {
            let wf_id = format!("workitem/mikeacjones/v3-f359/issue-{parent_num}");
            let dec_id = format!("legacy-{fid}-r1");
            raw.execute(
                "INSERT INTO feature_requests (
                    feature_id, project_id, repo, parent_issue_number, workitem_id, involvement,
                    request_body_sha256, planning_revision, policy_revision, plan_authorization_state,
                    authorized_plan_sha256, limits_json, created_by_principal, created_at_ms, updated_at_ms
                 ) VALUES (?1, 'v3-f359', 'mikeacjones/v3-f359', ?2, ?3, 'checkpoint',
                           'reqsha', 1, 'pol_v3', 'awaiting_operator', NULL, ?4, 'device:legacy', 500, 2000)",
                params![fid, parent_num, wf_id, limits_json],
            )
            .unwrap();
            let cp_json = serde_json::to_string(&CheckpointPackageDto {
                feature_id: fid.into(),
                planning_revision: 1,
                plan_sha256: sha_rev1.into(),
                spec_summary_md: "## v3 caaf6bc Repair Spec".into(),
                accepted_decisions: vec![],
                child_issue_numbers: vec![101, 102],
                prerequisites: vec![],
                assumptions_and_risks: vec![],
                limits: ConsoleFeaturePlanningLimits::default(),
            })
            .unwrap();
            // Genuine `f359c04` finalized checkpoint: `claim_id = NULL`, `claimed_at_ms = NULL`,
            // `updated_at_ms = 2000`, `decision_id = 'legacy-...'`.
            raw.execute(
                "INSERT INTO feature_checkpoints (
                    feature_id, planning_revision, plan_sha256, checkpoint_json,
                    status, revision_feedback, decision_id, claim_id, claimed_at_ms, claimed_by_pid,
                    created_at_ms, updated_at_ms
                 ) VALUES (?1, 1, ?2, ?3, 'revision_requested', 'legacy finalized feedback',
                           ?4, NULL, NULL, NULL, 500, 2000)",
                params![fid, sha_rev1, cp_json, dec_id],
            )
            .unwrap();
            // Unbound resolved blocker (`triggered_checkpoint_claim_id = NULL`, `checkpoint_restored = 0`).
            raw.execute(
                "INSERT INTO human_only_blockers (
                    blocker_id, feature_id, workitem_id, kind, summary, required_action,
                    verification_json, planning_revision, status, resolved_by_principal,
                    created_at_ms, resolved_at_ms, triggered_checkpoint_claim_id, checkpoint_restored
                 ) VALUES (?1, ?2, ?3, 'replan_cap_exceeded', 'v3 caaf6bc cap', 'confirm',
                           ?4, 1, 'resolved', 'device:legacy', ?5, ?6, NULL, 0)",
                params![blk_id, fid, wf_id, ver_json, blk_created, blk_resolved],
            )
            .unwrap();
        }
    }

    let ledger = RunsLedger::open(&db_path)
        .expect("RunsLedger::open runs checkpoint_blocker_backfill_v3");

    // Verify `checkpoint_blocker_backfill_v3` recorded in `ledger_meta`:
    {
        let raw = Connection::open(&db_path).unwrap();
        let v3_val: String = raw
            .query_row(
                "SELECT value FROM ledger_meta WHERE key = 'checkpoint_blocker_backfill_v3'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(v3_val, "applied");
    }

    // 1. `feat_v3_resolved_after` (`resolved_at_ms = 3000 >= updated_at_ms = 2000`):
    //    v3 MUST reconcile checkpoint to `pending`, bind `triggered_checkpoint_claim_id`, and set `checkpoint_restored = 1`!
    let st_after = ledger
        .get_feature_checkpoint_state("feat_v3_resolved_after")
        .unwrap()
        .unwrap();
    assert_eq!(st_after.status, "pending");
    assert_eq!(st_after.decision_id, None);
    assert_eq!(st_after.claim_id, None);
    assert_eq!(st_after.claimed_at_ms, None);
    assert_eq!(st_after.claimed_by_pid, None);
    assert!(
        ledger
            .get_pending_feature_checkpoint("feat_v3_resolved_after")
            .unwrap()
            .is_some(),
        "reconciled f359c04 checkpoint must be pending again for operator decision"
    );
    {
        let raw = Connection::open(&db_path).unwrap();
        let (bound_claim, restored): (Option<String>, i64) = raw
            .query_row(
                "SELECT triggered_checkpoint_claim_id, checkpoint_restored
                 FROM human_only_blockers WHERE blocker_id = 'blk_v3_after'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            bound_claim.as_deref(),
            Some("legacy-feat_v3_resolved_after-r1")
        );
        assert_eq!(restored, 1);
    }

    // 2. `feat_v3_resolved_before` (`resolved_at_ms = 1000 < updated_at_ms = 2000`):
    //    v3 MUST mark `checkpoint_restored = 1` fail-closed while keeping checkpoint locked!
    let st_before = ledger
        .get_feature_checkpoint_state("feat_v3_resolved_before")
        .unwrap()
        .unwrap();
    assert_eq!(st_before.status, "revision_requested");
    assert_eq!(
        st_before.decision_id.as_deref(),
        Some("legacy-feat_v3_resolved_before-r1")
    );
    assert!(
        ledger
            .get_pending_feature_checkpoint("feat_v3_resolved_before")
            .unwrap()
            .is_none(),
        "historical override resolved before checkpoint.updated_at_ms MUST NOT reopen checkpoint"
    );
    {
        let raw = Connection::open(&db_path).unwrap();
        let (bound_claim, restored): (Option<String>, i64) = raw
            .query_row(
                "SELECT triggered_checkpoint_claim_id, checkpoint_restored
                 FROM human_only_blockers WHERE blocker_id = 'blk_v3_before'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(bound_claim, None);
        assert_eq!(restored, 1);
    }
}

#[test]
fn v3_backfill_rebinds_rotated_a5a560d_dispatching_revision_and_startup_recovery_restores() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("a5a560d-rotated-dispatching.db");
    let sha_rev1 = "f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5f5";

    let mut child = std::process::Command::new("/usr/bin/true")
        .spawn()
        .expect("spawn /usr/bin/true for guaranteed dead PID");
    let dead_pid = i64::from(child.id());
    assert!(child.wait().expect("wait /usr/bin/true").success());
    assert!(tsf_adapters::ledger_sessions::is_pid_demonstrably_dead(
        Some(dead_pid)
    ));

    // Simulate a DB where `v1` and `v2` ALREADY ran (e.g. `91b5b5d`) with a rotated `a5a560d`
    // claim interrupted in `dispatching_revision` (`claim-B`, dead PID, `claimed_at_ms = 2000`):
    // 1. `feat_v3_disp_rebind`: resolved blocker bound to `claim-A` with `resolved_at_ms = 3000 >= 2000`,
    //    `checkpoint_restored = 0`:
    //    - `RunsLedger::open` (v3) MUST rebind `triggered_checkpoint_claim_id = 'claim-B'` ONLY,
    //      leaving checkpoint in `dispatching_revision` and `checkpoint_restored = 0`.
    //    - `recover_in_flight_checkpoint_decision_claims_on_startup` MUST then transition &
    //      atomically reconcile checkpoint to `pending` with `checkpoint_restored = 1`!
    // 2. `feat_v3_disp_hist`: sibling historical blocker bound to `claim-A` with
    //    `resolved_at_ms = 1000 < 2000` -> v3 MUST NOT rebind it, and startup recovery MUST
    //    transition checkpoint to `uncertain_revision` (NOT `pending`)!
    {
        let raw = Connection::open(&db_path).unwrap();
        raw.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE ledger_meta (
                 key   TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );
             INSERT INTO ledger_meta (key, value) VALUES ('checkpoint_blocker_backfill_v1', 'applied');
             INSERT INTO ledger_meta (key, value) VALUES ('checkpoint_blocker_backfill_v2', 'applied');
             CREATE TABLE feature_requests (
                 feature_id               TEXT PRIMARY KEY,
                 project_id               TEXT NOT NULL,
                 repo                     TEXT NOT NULL,
                 parent_issue_number      INTEGER NOT NULL,
                 workitem_id              TEXT NOT NULL UNIQUE,
                 involvement              TEXT NOT NULL,
                 request_body_sha256      TEXT NOT NULL,
                 planning_revision        INTEGER NOT NULL DEFAULT 1,
                 policy_revision          TEXT NOT NULL,
                 plan_authorization_state TEXT NOT NULL,
                 authorized_plan_sha256   TEXT,
                 limits_json              TEXT NOT NULL,
                 created_by_principal     TEXT NOT NULL,
                 created_at_ms            INTEGER NOT NULL,
                 updated_at_ms            INTEGER NOT NULL
             );
             CREATE TABLE feature_checkpoints (
                 feature_id                     TEXT PRIMARY KEY REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
                 planning_revision              INTEGER NOT NULL,
                 plan_sha256                    TEXT NOT NULL,
                 checkpoint_json                TEXT NOT NULL,
                 status                         TEXT NOT NULL DEFAULT 'pending',
                 revision_feedback              TEXT,
                 claimed_approved_children_json TEXT,
                 decision_id                    TEXT,
                 claim_id                       TEXT,
                 claimed_at_ms                  INTEGER,
                 claimed_by_pid                 INTEGER,
                 created_at_ms                  INTEGER NOT NULL,
                 updated_at_ms                  INTEGER NOT NULL
             );
             CREATE TABLE human_only_blockers (
                 blocker_id                    TEXT PRIMARY KEY,
                 feature_id                    TEXT NOT NULL REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
                 workitem_id                   TEXT NOT NULL,
                 kind                          TEXT NOT NULL,
                 summary                       TEXT NOT NULL,
                 required_action               TEXT NOT NULL,
                 verification_json             TEXT NOT NULL,
                 planning_revision             INTEGER NOT NULL,
                 status                        TEXT NOT NULL,
                 resolved_by_principal         TEXT,
                 created_at_ms                 INTEGER NOT NULL,
                 resolved_at_ms                INTEGER,
                 triggered_checkpoint_claim_id TEXT,
                 checkpoint_restored           INTEGER NOT NULL DEFAULT 0
             );",
        )
        .unwrap();

        let limits_json = serde_json::to_string(&ConsoleFeaturePlanningLimits::default()).unwrap();
        let ver_json = serde_json::to_string(&VerificationRequirement::OperatorConfirmation {
            confirmation_key: "cap_override:v3_disp_rotated".into(),
        })
        .unwrap();

        for (fid, parent_num, blk_id, blk_created, blk_resolved) in [
            ("feat_v3_disp_rebind", 981_i64, "blk_v3_disp_rebind", 1_500_i64, 3_000_i64),
            ("feat_v3_disp_hist", 982_i64, "blk_v3_disp_hist", 800_i64, 1_000_i64),
        ] {
            let wf_id = format!("workitem/mikeacjones/v3-disp/issue-{parent_num}");
            raw.execute(
                "INSERT INTO feature_requests (
                    feature_id, project_id, repo, parent_issue_number, workitem_id, involvement,
                    request_body_sha256, planning_revision, policy_revision, plan_authorization_state,
                    authorized_plan_sha256, limits_json, created_by_principal, created_at_ms, updated_at_ms
                 ) VALUES (?1, 'v3-disp', 'mikeacjones/v3-disp', ?2, ?3, 'checkpoint',
                           'reqsha', 1, 'pol_v3_disp', 'awaiting_operator', NULL, ?4, 'device:legacy', 500, 2000)",
                params![fid, parent_num, wf_id, limits_json],
            )
            .unwrap();
            let cp_json = serde_json::to_string(&CheckpointPackageDto {
                feature_id: fid.into(),
                planning_revision: 1,
                plan_sha256: sha_rev1.into(),
                spec_summary_md: "## v3 Rotated Dispatching Spec".into(),
                accepted_decisions: vec![],
                child_issue_numbers: vec![101, 102],
                prerequisites: vec![],
                assumptions_and_risks: vec![],
                limits: ConsoleFeaturePlanningLimits::default(),
            })
            .unwrap();
            raw.execute(
                "INSERT INTO feature_checkpoints (
                    feature_id, planning_revision, plan_sha256, checkpoint_json,
                    status, revision_feedback, decision_id, claim_id, claimed_at_ms, claimed_by_pid,
                    created_at_ms, updated_at_ms
                 ) VALUES (?1, 1, ?2, ?3, 'dispatching_revision', 'interrupted retry B',
                           'claim-B', 'claim-B', 2000, ?4, 500, 2000)",
                params![fid, sha_rev1, cp_json, dead_pid],
            )
            .unwrap();
            raw.execute(
                "INSERT INTO human_only_blockers (
                    blocker_id, feature_id, workitem_id, kind, summary, required_action,
                    verification_json, planning_revision, status, resolved_by_principal,
                    created_at_ms, resolved_at_ms, triggered_checkpoint_claim_id, checkpoint_restored
                 ) VALUES (?1, ?2, ?3, 'replan_cap_exceeded', 'rotated dispatching cap', 'confirm',
                           ?4, 1, 'resolved', 'device:legacy', ?5, ?6, 'claim-A', 0)",
                params![blk_id, fid, wf_id, ver_json, blk_created, blk_resolved],
            )
            .unwrap();
        }
    }

    // Step 1: Open via `RunsLedger::open` -> v3 MUST rebind `blk_v3_disp_rebind` to `claim-B` ONLY
    // while leaving `dispatching_revision` intact and `checkpoint_restored = 0`!
    let ledger = RunsLedger::open(&db_path)
        .expect("RunsLedger::open runs checkpoint_blocker_backfill_v3");

    let st_before_recovery = ledger
        .get_feature_checkpoint_state("feat_v3_disp_rebind")
        .unwrap()
        .unwrap();
    assert_eq!(st_before_recovery.status, "dispatching_revision");
    assert_eq!(st_before_recovery.decision_id.as_deref(), Some("claim-B"));
    {
        let raw = Connection::open(&db_path).unwrap();
        let (bound_claim, restored): (Option<String>, i64) = raw
            .query_row(
                "SELECT triggered_checkpoint_claim_id, checkpoint_restored
                 FROM human_only_blockers WHERE blocker_id = 'blk_v3_disp_rebind'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(bound_claim.as_deref(), Some("claim-B"));
        assert_eq!(restored, 0);

        // Historical sibling MUST NOT be rebound!
        let (hist_claim, hist_restored): (Option<String>, i64) = raw
            .query_row(
                "SELECT triggered_checkpoint_claim_id, checkpoint_restored
                 FROM human_only_blockers WHERE blocker_id = 'blk_v3_disp_hist'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(hist_claim.as_deref(), Some("claim-A"));
        assert_eq!(hist_restored, 0);
    }

    // Step 2: Run startup recovery -> transitions dead-PID `dispatching_revision` to
    // `uncertain_revision` and atomically reconciles `feat_v3_disp_rebind` to `pending`!
    let recovered = ledger
        .recover_in_flight_checkpoint_decision_claims_on_startup(4_000)
        .unwrap();
    assert_eq!(recovered, 2);

    let st_after_recovery = ledger
        .get_feature_checkpoint_state("feat_v3_disp_rebind")
        .unwrap()
        .unwrap();
    assert_eq!(st_after_recovery.status, "pending");
    assert_eq!(st_after_recovery.decision_id, None);
    assert_eq!(st_after_recovery.claim_id, None);
    assert_eq!(st_after_recovery.claimed_at_ms, None);
    assert_eq!(st_after_recovery.claimed_by_pid, None);
    assert!(
        ledger
            .get_pending_feature_checkpoint("feat_v3_disp_rebind")
            .unwrap()
            .is_some(),
        "startup recovery MUST reconcile rebound dispatching_revision checkpoint to pending"
    );
    {
        let raw = Connection::open(&db_path).unwrap();
        let (bound_claim, restored): (Option<String>, i64) = raw
            .query_row(
                "SELECT triggered_checkpoint_claim_id, checkpoint_restored
                 FROM human_only_blockers WHERE blocker_id = 'blk_v3_disp_rebind'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(bound_claim.as_deref(), Some("claim-B"));
        assert_eq!(restored, 1);
    }

    // Historical sibling MUST remain locked in `uncertain_revision`!
    let st_hist_after = ledger
        .get_feature_checkpoint_state("feat_v3_disp_hist")
        .unwrap()
        .unwrap();
    assert_eq!(st_hist_after.status, "uncertain_revision");
    assert_eq!(st_hist_after.decision_id.as_deref(), Some("claim-B"));
}

#[test]
fn v4_backfill_reconciles_rotated_claim_uncertain_and_revision_requested_with_fencing() {
    let tmp = tempfile::tempdir().unwrap();
    let db_path = tmp.path().join("v4-rotated-all-statuses.db");
    let sha_rev1 = "a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6";

    let mut child = std::process::Command::new("/usr/bin/true")
        .spawn()
        .expect("spawn /usr/bin/true for guaranteed dead PID");
    let dead_pid = i64::from(child.id());
    assert!(child.wait().expect("wait /usr/bin/true").success());
    assert!(tsf_adapters::ledger_sessions::is_pid_demonstrably_dead(
        Some(dead_pid)
    ));

    // Reproduce exact upgrade sequence across `a5a560d` -> `91b5b5d` -> `ec6d622` -> `v4`:
    // - `ledger_meta` ALREADY has `v1`, `v2`, and `v3` marked `'applied'`.
    // 1. `feat_v4_uncertain_rotated`: `a5a560d` blocker bound to `claim-A` resolved at 3000 while
    //    retry `claim-B` (`claimed_at_ms = 2000`) was `dispatching_revision`; `91b5b5d` v2 marked
    //    complete AND startup recovery already converted `claim-B` to `uncertain_revision`
    //    (leaving resolved blocker bound to `claim-A`, `checkpoint_restored = 0`).
    //    -> `v4` MUST immediately reconcile to `pending` and mark `checkpoint_restored = 1`!
    // 2. `feat_v4_revreq_rotated`: same rotated-claim scenario already finalized in
    //    `revision_requested` (`claimed_at_ms = 2000`, `resolved_at_ms = 3000`).
    //    -> `v4` MUST immediately reconcile to `pending` and mark `checkpoint_restored = 1`!
    // 3. `feat_v4_disp_rotated`: rotated-claim still in `dispatching_revision` (`claimed_at_ms = 2000`,
    //    `resolved_at_ms = 3000`).
    //    -> `v4` MUST rebind `triggered_checkpoint_claim_id = 'claim-B'` ONLY (deferring restoration
    //    to startup/stale recovery or finalization, `checkpoint_restored = 0`).
    // 4. `feat_v4_uncertain_hist` & `feat_v4_revreq_hist`: historical resolved blockers bound to
    //    `claim-A` with `resolved_at_ms = 1000 < claimed_at_ms = 2000`.
    //    -> `v4` MUST preserve the fail-closed fence (do NOT touch checkpoints or rebind blockers)!
    // 5. `feat_v4_active_blocker`: `uncertain_revision` with a rotated resolved blocker PLUS an
    //    active `open` `ReplanCapExceeded` blocker.
    //    -> `v4` MUST skip while an active blocker exists!
    {
        let raw = Connection::open(&db_path).unwrap();
        raw.execute_batch(
            "PRAGMA foreign_keys = ON;
             CREATE TABLE ledger_meta (
                 key   TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );
             INSERT INTO ledger_meta (key, value) VALUES ('checkpoint_blocker_backfill_v1', 'applied');
             INSERT INTO ledger_meta (key, value) VALUES ('checkpoint_blocker_backfill_v2', 'applied');
             INSERT INTO ledger_meta (key, value) VALUES ('checkpoint_blocker_backfill_v3', 'applied');
             CREATE TABLE feature_requests (
                 feature_id               TEXT PRIMARY KEY,
                 project_id               TEXT NOT NULL,
                 repo                     TEXT NOT NULL,
                 parent_issue_number      INTEGER NOT NULL,
                 workitem_id              TEXT NOT NULL UNIQUE,
                 involvement              TEXT NOT NULL,
                 request_body_sha256      TEXT NOT NULL,
                 planning_revision        INTEGER NOT NULL DEFAULT 1,
                 policy_revision          TEXT NOT NULL,
                 plan_authorization_state TEXT NOT NULL,
                 authorized_plan_sha256   TEXT,
                 limits_json              TEXT NOT NULL,
                 created_by_principal     TEXT NOT NULL,
                 created_at_ms            INTEGER NOT NULL,
                 updated_at_ms            INTEGER NOT NULL
             );
             CREATE TABLE feature_checkpoints (
                 feature_id                     TEXT PRIMARY KEY REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
                 planning_revision              INTEGER NOT NULL,
                 plan_sha256                    TEXT NOT NULL,
                 checkpoint_json                TEXT NOT NULL,
                 status                         TEXT NOT NULL DEFAULT 'pending',
                 revision_feedback              TEXT,
                 claimed_approved_children_json TEXT,
                 decision_id                    TEXT,
                 claim_id                       TEXT,
                 claimed_at_ms                  INTEGER,
                 claimed_by_pid                 INTEGER,
                 created_at_ms                  INTEGER NOT NULL,
                 updated_at_ms                  INTEGER NOT NULL
             );
             CREATE TABLE human_only_blockers (
                 blocker_id                    TEXT PRIMARY KEY,
                 feature_id                    TEXT NOT NULL REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
                 workitem_id                   TEXT NOT NULL,
                 kind                          TEXT NOT NULL,
                 summary                       TEXT NOT NULL,
                 required_action               TEXT NOT NULL,
                 verification_json             TEXT NOT NULL,
                 planning_revision             INTEGER NOT NULL,
                 status                        TEXT NOT NULL,
                 resolved_by_principal         TEXT,
                 created_at_ms                 INTEGER NOT NULL,
                 resolved_at_ms                INTEGER,
                 triggered_checkpoint_claim_id TEXT,
                 checkpoint_restored           INTEGER NOT NULL DEFAULT 0
             );",
        )
        .unwrap();

        let limits_json = serde_json::to_string(&ConsoleFeaturePlanningLimits::default()).unwrap();
        let ver_json = serde_json::to_string(&VerificationRequirement::OperatorConfirmation {
            confirmation_key: "cap_override:v4_rotated".into(),
        })
        .unwrap();

        for (fid, parent_num, cp_status, cp_updated, blk_id, blk_created, blk_resolved) in [
            (
                "feat_v4_uncertain_rotated",
                991_i64,
                "uncertain_revision",
                3_500_i64,
                "blk_v4_uncertain",
                1_500_i64,
                3_000_i64,
            ),
            (
                "feat_v4_revreq_rotated",
                992_i64,
                "revision_requested",
                3_500_i64,
                "blk_v4_revreq",
                1_500_i64,
                3_000_i64,
            ),
            (
                "feat_v4_disp_rotated",
                993_i64,
                "dispatching_revision",
                2_000_i64,
                "blk_v4_disp",
                1_500_i64,
                3_000_i64,
            ),
            (
                "feat_v4_uncertain_hist",
                994_i64,
                "uncertain_revision",
                3_500_i64,
                "blk_v4_uncertain_hist",
                800_i64,
                1_000_i64,
            ),
            (
                "feat_v4_revreq_hist",
                995_i64,
                "revision_requested",
                3_500_i64,
                "blk_v4_revreq_hist",
                800_i64,
                1_000_i64,
            ),
            (
                "feat_v4_active_blocker",
                996_i64,
                "uncertain_revision",
                3_500_i64,
                "blk_v4_active_resolved",
                1_500_i64,
                3_000_i64,
            ),
        ] {
            let wf_id = format!("workitem/mikeacjones/v4-rot/issue-{parent_num}");
            raw.execute(
                "INSERT INTO feature_requests (
                    feature_id, project_id, repo, parent_issue_number, workitem_id, involvement,
                    request_body_sha256, planning_revision, policy_revision, plan_authorization_state,
                    authorized_plan_sha256, limits_json, created_by_principal, created_at_ms, updated_at_ms
                 ) VALUES (?1, 'v4-rot', 'mikeacjones/v4-rot', ?2, ?3, 'checkpoint',
                           'reqsha', 1, 'pol_v4_rot', 'awaiting_operator', NULL, ?4, 'device:legacy', 500, 3500)",
                params![fid, parent_num, wf_id, limits_json],
            )
            .unwrap();
            let cp_json = serde_json::to_string(&CheckpointPackageDto {
                feature_id: fid.into(),
                planning_revision: 1,
                plan_sha256: sha_rev1.into(),
                spec_summary_md: "## v4 Rotated Claim Spec".into(),
                accepted_decisions: vec![],
                child_issue_numbers: vec![101, 102],
                prerequisites: vec![],
                assumptions_and_risks: vec![],
                limits: ConsoleFeaturePlanningLimits::default(),
            })
            .unwrap();
            raw.execute(
                "INSERT INTO feature_checkpoints (
                    feature_id, planning_revision, plan_sha256, checkpoint_json,
                    status, revision_feedback, decision_id, claim_id, claimed_at_ms, claimed_by_pid,
                    created_at_ms, updated_at_ms
                 ) VALUES (?1, 1, ?2, ?3, ?4, 'rotated retry B',
                           'claim-B', 'claim-B', 2000, ?5, 500, ?6)",
                params![fid, sha_rev1, cp_json, cp_status, dead_pid, cp_updated],
            )
            .unwrap();
            raw.execute(
                "INSERT INTO human_only_blockers (
                    blocker_id, feature_id, workitem_id, kind, summary, required_action,
                    verification_json, planning_revision, status, resolved_by_principal,
                    created_at_ms, resolved_at_ms, triggered_checkpoint_claim_id, checkpoint_restored
                 ) VALUES (?1, ?2, ?3, 'replan_cap_exceeded', 'rotated cap', 'confirm',
                           ?4, 1, 'resolved', 'device:legacy', ?5, ?6, 'claim-A', 0)",
                params![blk_id, fid, wf_id, ver_json, blk_created, blk_resolved],
            )
            .unwrap();
        }

        // Add active `open` blocker on `feat_v4_active_blocker`:
        raw.execute(
            "INSERT INTO human_only_blockers (
                blocker_id, feature_id, workitem_id, kind, summary, required_action,
                verification_json, planning_revision, status, resolved_by_principal,
                created_at_ms, resolved_at_ms, triggered_checkpoint_claim_id, checkpoint_restored
             ) VALUES ('blk_v4_active_open', 'feat_v4_active_blocker',
                       'workitem/mikeacjones/v4-rot/issue-996', 'replan_cap_exceeded',
                       'active cap', 'confirm', ?1, 1, 'open', NULL, 3600, NULL, 'claim-B', 0)",
            params![ver_json],
        )
        .unwrap();
    }

    // Open via `RunsLedger::open` -> runs `checkpoint_blocker_backfill_v4`!
    let ledger = RunsLedger::open(&db_path)
        .expect("RunsLedger::open runs checkpoint_blocker_backfill_v4");

    // Verify `checkpoint_blocker_backfill_v4` recorded in `ledger_meta`:
    {
        let raw = Connection::open(&db_path).unwrap();
        let v4_val: String = raw
            .query_row(
                "SELECT value FROM ledger_meta WHERE key = 'checkpoint_blocker_backfill_v4'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(v4_val, "applied");
    }

    // 1 & 2. `uncertain_revision` and `revision_requested` with `resolved_at_ms >= claimed_at_ms`:
    //        v4 MUST immediately reconcile both to `pending` and set `checkpoint_restored = 1`!
    for (fid, blk_id) in [
        ("feat_v4_uncertain_rotated", "blk_v4_uncertain"),
        ("feat_v4_revreq_rotated", "blk_v4_revreq"),
    ] {
        let st = ledger
            .get_feature_checkpoint_state(fid)
            .unwrap()
            .unwrap();
        assert_eq!(st.status, "pending", "{fid} must be reconciled to pending");
        assert_eq!(st.decision_id, None);
        assert_eq!(st.claim_id, None);
        assert_eq!(st.claimed_at_ms, None);
        assert_eq!(st.claimed_by_pid, None);
        assert!(
            ledger.get_pending_feature_checkpoint(fid).unwrap().is_some(),
            "{fid} must be pending again for operator decision"
        );
        let raw = Connection::open(&db_path).unwrap();
        let (bound_claim, restored): (Option<String>, i64) = raw
            .query_row(
                "SELECT triggered_checkpoint_claim_id, checkpoint_restored
                 FROM human_only_blockers WHERE blocker_id = ?1",
                params![blk_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(bound_claim.as_deref(), Some("claim-B"));
        assert_eq!(restored, 1);
    }

    // 3. `dispatching_revision`: v4 MUST rebind `claim-B` ONLY and leave status/restored intact
    //    until startup recovery reconciles it!
    let st_disp = ledger
        .get_feature_checkpoint_state("feat_v4_disp_rotated")
        .unwrap()
        .unwrap();
    assert_eq!(st_disp.status, "dispatching_revision");
    assert_eq!(st_disp.decision_id.as_deref(), Some("claim-B"));
    {
        let raw = Connection::open(&db_path).unwrap();
        let (bound_claim, restored): (Option<String>, i64) = raw
            .query_row(
                "SELECT triggered_checkpoint_claim_id, checkpoint_restored
                 FROM human_only_blockers WHERE blocker_id = 'blk_v4_disp'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(bound_claim.as_deref(), Some("claim-B"));
        assert_eq!(restored, 0);
    }
    let recovered = ledger
        .recover_in_flight_checkpoint_decision_claims_on_startup(4_000)
        .unwrap();
    assert_eq!(recovered, 1);
    let st_disp_after = ledger
        .get_feature_checkpoint_state("feat_v4_disp_rotated")
        .unwrap()
        .unwrap();
    assert_eq!(st_disp_after.status, "pending");
    assert_eq!(st_disp_after.decision_id, None);
    {
        let raw = Connection::open(&db_path).unwrap();
        let restored: i64 = raw
            .query_row(
                "SELECT checkpoint_restored FROM human_only_blockers WHERE blocker_id = 'blk_v4_disp'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(restored, 1);
    }

    // 4. Historical fail-closed fencing (`resolved_at_ms = 1000 < claimed_at_ms = 2000`):
    //    MUST NOT touch either `uncertain_revision` or `revision_requested` checkpoint!
    for (fid, expected_status, blk_id) in [
        (
            "feat_v4_uncertain_hist",
            "uncertain_revision",
            "blk_v4_uncertain_hist",
        ),
        (
            "feat_v4_revreq_hist",
            "revision_requested",
            "blk_v4_revreq_hist",
        ),
    ] {
        let st = ledger
            .get_feature_checkpoint_state(fid)
            .unwrap()
            .unwrap();
        assert_eq!(st.status, expected_status);
        assert_eq!(st.decision_id.as_deref(), Some("claim-B"));
        assert!(ledger.get_pending_feature_checkpoint(fid).unwrap().is_none());
        let raw = Connection::open(&db_path).unwrap();
        let (bound_claim, restored): (Option<String>, i64) = raw
            .query_row(
                "SELECT triggered_checkpoint_claim_id, checkpoint_restored
                 FROM human_only_blockers WHERE blocker_id = ?1",
                params![blk_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(bound_claim.as_deref(), Some("claim-A"));
        assert_eq!(restored, 0);
    }

    // 5. Active `open` blocker fence: MUST NOT touch `feat_v4_active_blocker`!
    let st_active = ledger
        .get_feature_checkpoint_state("feat_v4_active_blocker")
        .unwrap()
        .unwrap();
    assert_eq!(st_active.status, "uncertain_revision");
    assert_eq!(st_active.decision_id.as_deref(), Some("claim-B"));
    {
        let raw = Connection::open(&db_path).unwrap();
        let (bound_claim, restored): (Option<String>, i64) = raw
            .query_row(
                "SELECT triggered_checkpoint_claim_id, checkpoint_restored
                 FROM human_only_blockers WHERE blocker_id = 'blk_v4_active_resolved'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(bound_claim.as_deref(), Some("claim-A"));
        assert_eq!(restored, 0);
    }
}
