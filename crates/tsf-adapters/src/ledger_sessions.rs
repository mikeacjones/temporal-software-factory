//! Schema v3 Interactive Agent Sessions, crash-safe two-phase approvals,
//! sequential wakeup-driven event streaming, bootstrap steps, Feature Requests,
//! and Human-Only Blockers persistence (`runs-ledger.db`, Spec §1.6, §2.2–§2.4, §8).

use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tsf_policy::console_contracts::{
    APPROVAL_MANIFEST_TTL_MS, ApprovalDecision, ApprovalDecisionRequest, ApprovalManifest,
    ApprovalStatus, ApprovalVerificationError, AttachmentMode, CallerAuthority,
    CheckpointPackageDto, ConsoleFeatureInvolvement, ConsoleFeaturePlanningLimits,
    ConsoleHumanOnlyBlockerKind, ConsoleHumanOnlyBlockerStatus, ConsolePlanAuthorizationState,
    FeatureSummaryDto, HumanOnlyBlockerDto, ProposalKind, ProposalOrigin, RequiredAuthority,
    ResyncRequiredResponse, SESSION_EVENT_SCHEMA_VERSION, SessionAttachmentDto, SessionEvent,
    SessionEventKind, SessionExecutionMode, SessionProfile, SessionProposalDto, SessionState,
    SessionSummaryDto, SessionTurnDto, SessionTurnState, WRITER_LEASE_TTL_MS,
};
use tsf_policy::feature::VerificationRequirement;

use crate::crypto::sha256_hex;
use crate::keychain::random_hex;
use crate::ledger::{
    ImmediateTx, LedgerError, ReleaseStagingRecordRow, RunsLedger, UpstreamWatchAssessmentRow,
    UpstreamWatchCursorRow,
};

/// Errors returned by Schema v3 session, approval, feature, and blocker operations.
#[derive(Debug, Error)]
pub enum SessionLedgerError {
    #[error("ledger error: {0}")]
    Ledger(#[from] LedgerError),

    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("entropy generation error: {0}")]
    Entropy(String),

    #[error("entity not found: {0}")]
    NotFound(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("local_uds authority required for this operation")]
    LocalUdsRequired,

    #[error("console device '{0}' has been revoked or is not active")]
    DeviceRevoked(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("writer lease conflict (current_writer={current_writer_device_id:?}, writer_revision={writer_revision})")]
    WriterConflict {
        current_writer_device_id: Option<String>,
        writer_revision: i64,
        lease_expires_at_ms: Option<i64>,
    },

    #[error("turn conflict: {0}")]
    TurnConflict(String),

    #[error("approval verification failed: {0}")]
    ApprovalVerification(#[from] ApprovalVerificationError),

    #[error("approval state conflict: {0}")]
    ApprovalConflict(String),

    #[error("feature plan authorization conflict: {0}")]
    PlanConflict(String),

    #[error("feature checkpoint decision already in flight: {0}")]
    CheckpointDecisionInFlight(String),

    #[error("feature checkpoint decision outcome uncertain: {0}")]
    CheckpointDecisionUncertain(String),

    #[error("feature replan cap exceeded: {0}")]
    ReplanCapExceeded(String),

    #[error("human-only blocker verification failed: {0}")]
    BlockerVerificationFailed(String),

    #[error("event cursor out of retained range (resync_required)")]
    ResyncRequired(ResyncRequiredResponse),
}

/// Parameters for creating an Interactive Agent Session.
#[derive(Debug, Clone)]
pub struct CreateSessionParams {
    pub profile: SessionProfile,
    pub project_id: Option<String>,
    pub repo: Option<String>,
    pub workitem_id: Option<String>,
    pub pinned_sha: Option<String>,
    pub harness: Option<String>,
    pub adapter_mode: String,
    pub execution_mode: SessionExecutionMode,
    pub title: String,
    pub created_by_device: String,
    pub caller_authority: CallerAuthority,
    pub idempotency_key: Option<String>,
    pub now_ms: i64,
}

/// Filter for listing Interactive Agent Sessions.
#[derive(Debug, Clone, Default)]
pub struct SessionListFilter {
    pub profile: Option<SessionProfile>,
    pub project_id: Option<String>,
    pub state: Option<SessionState>,
    pub limit: Option<usize>,
    /// When true (remote paired callers), strictly excludes `host_onboarding` and `repo_onboarding`.
    pub exclude_local_only_profiles: bool,
}

/// Parameters for attaching/renewing a writer lease or observer on a session.
#[derive(Debug, Clone)]
pub struct AttachSessionParams {
    pub session_id: String,
    pub device_id: String,
    pub mode: AttachmentMode,
    pub takeover: bool,
    pub expected_writer_revision: Option<i64>,
    pub caller_authority: CallerAuthority,
    pub now_ms: i64,
}

/// Outcome of `detach_session`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetachSessionOutcome {
    pub detached: bool,
    pub writer_lease_released: bool,
}

/// Outcome of `close_interactive_session`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloseSessionOutcome {
    pub session_id: String,
    pub expired_approval_ids: Vec<String>,
    pub closed_at_ms: i64,
}

/// Parameters for submitting an interactive Agent turn.
#[derive(Debug, Clone)]
pub struct SubmitTurnParams {
    pub session_id: String,
    pub caller_device_id: String,
    pub idempotency_key: String,
    pub prompt: String,
    pub harness: String,
    pub model: Option<String>,
    pub writer_revision: i64,
    pub now_ms: i64,
}

/// Page of sequential events returned by `list_events_after`.
#[derive(Debug, Clone)]
pub struct SessionEventsPage {
    pub session_id: String,
    pub earliest_retained_seq: i64,
    pub latest_seq: i64,
    pub events: Vec<SessionEvent>,
}

/// Parameters for creating an `interactive_proposals` row paired with a 15-minute `ApprovalManifest`.
#[derive(Debug, Clone)]
pub struct CreateProposalAndApprovalParams {
    pub session_id: String,
    pub turn_id: Option<String>,
    pub origin: ProposalOrigin,
    pub proposal_kind: ProposalKind,
    pub operation: String,
    pub target: String,
    pub base_sha: Option<String>,
    pub diff_text: Option<String>,
    pub canonical_payload: String,
    pub validation_evidence_sha256: Option<String>,
    pub registry_revision: Option<String>,
    pub policy_revision: Option<String>,
    pub summary: String,
    pub authorized_principal: String,
    pub required_authority: RequiredAuthority,
    pub now_ms: i64,
}

/// Parameters for Phase-1 crash-safe approval claim (`claim_approval_for_execution`).
#[derive(Debug, Clone)]
pub struct ClaimApprovalParams {
    pub session_id: String,
    pub approval_id: String,
    pub decision_idemp_key: String,
    pub caller_device_id: String,
    pub caller_principal: String,
    pub caller_authority: CallerAuthority,
    pub request: ApprovalDecisionRequest,
    pub now_ms: i64,
}

/// Full persisted row from `interactive_approvals`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRecord {
    pub manifest: ApprovalManifest,
    pub operation_id: Option<String>,
    pub decided_by_device: Option<String>,
    pub decision_idemp_key: Option<String>,
    pub execution_result: Option<String>,
    pub created_at_ms: i64,
    pub resolved_at_ms: Option<i64>,
    /// Server-controlled GitHub hostname pinned at approval claim time (e.g. `Some("github.com")`
    /// for Console API v2 approvals) so live execution and startup crash recovery ALWAYS target
    /// the identical host without mutating `canonical_payload` / `payload_sha256`.
    pub execution_github_hostname: Option<String>,
}

/// Result of Phase-1 approval claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimedApproval {
    /// Phase-1 committed `approved_executing` with a durable `operation_id` BEFORE external side effect.
    Executing {
        record: ApprovalRecord,
        operation_id: String,
        canonical_payload: String,
        already_claimed: bool,
    },
    /// Operator denied the approval (`pending -> denied`).
    Denied { record: ApprovalRecord },
}

/// Report returned by `prune_closed_sessions`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionPruneReport {
    pub pruned_sessions: usize,
    pub pruned_unreferenced_proposals: usize,
    pub pruned_expired_approvals: usize,
}

/// Persisted row from `bootstrap_steps`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapStepRow {
    pub step_id: String,
    pub stage: String,
    pub op_kind: String,
    pub status: String,
    pub mode: String,
    pub session_id: Option<String>,
    pub last_approval_id: Option<String>,
    pub plan_json: Option<String>,
    pub verify_json: Option<String>,
    pub error_message: Option<String>,
    pub updated_at_ms: i64,
}

/// Parameters for inserting a new `feature_requests` row.
#[derive(Debug, Clone)]
pub struct CreateFeatureRequestParams {
    pub project_id: String,
    pub repo: String,
    pub parent_issue_number: u64,
    pub workitem_id: String,
    pub involvement: ConsoleFeatureInvolvement,
    pub request_body: String,
    pub policy_revision: String,
    pub limits: ConsoleFeaturePlanningLimits,
    pub created_by_principal: String,
    pub now_ms: i64,
}

/// Parameters for inserting a new `human_only_blockers` row.
#[derive(Debug, Clone)]
pub struct CreateHumanOnlyBlockerParams {
    pub feature_id: String,
    pub workitem_id: String,
    pub kind: ConsoleHumanOnlyBlockerKind,
    pub summary: String,
    pub required_action: String,
    pub verification: Value,
    pub planning_revision: u64,
    pub now_ms: i64,
}

// ---------------------------------------------------------------------------
// Pre-persistence secret redaction (Spec §2.4)
// ---------------------------------------------------------------------------

/// Centralized secret scrubber run BEFORE any SQLite insert or SSE broadcast (Spec §2.4).
///
/// Strips:
/// - PEM private key blocks (`-----BEGIN ... PRIVATE KEY-----` .. `-----END ... PRIVATE KEY-----`),
/// - `Authorization: Bearer <token>` / `Bearer <token>` values,
/// - TSF per-device tokens (`tsf_dev_*`),
/// - Anthropic/OpenAI keys (`sk-ant-*`, `sk-proj-*`),
/// - GitHub tokens (`ghp_*`, `ghs_*`, `github_pat_*`, `gho_*`, `ghu_*`),
/// - Compact JWTs (`eyJ<hdr>.eyJ<payload>.<sig>`).
pub fn scrub_secrets(input: &str) -> String {
    let mut s = scrub_pem_blocks(input);
    s = scrub_bearer_tokens(&s);
    for prefix in [
        "tsf_dev_",
        "sk-ant-",
        "sk-proj-",
        "ghp_",
        "ghs_",
        "gho_",
        "ghu_",
        "github_pat_",
    ] {
        s = scrub_prefixed_tokens(&s, prefix);
    }
    scrub_jwt_tokens(&s)
}

/// Recursively traverse a JSON value and redact every `Value::String` (including unescaped
/// multiline PEM private key blocks and escaped `\n` PEM blocks) BEFORE serialization or storage.
pub fn scrub_json_value(value: &Value) -> Value {
    match value {
        Value::String(s) => Value::String(scrub_secrets(s)),
        Value::Array(items) => Value::Array(items.iter().map(scrub_json_value).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), scrub_json_value(v)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn scrub_json_or_text(raw: &str) -> String {
    if let Ok(parsed) = serde_json::from_str::<Value>(raw) {
        let scrubbed = scrub_json_value(&parsed);
        if let Ok(serialized) = serde_json::to_string(&scrubbed) {
            return serialized;
        }
    }
    scrub_secrets(raw)
}

fn scrub_pem_blocks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("-----BEGIN ") {
        let after_begin = &rest[start..];
        let header_body = &after_begin["-----BEGIN ".len()..];
        let Some(header_close) = header_body.find("-----") else {
            if header_body.to_ascii_uppercase().contains("PRIVATE KEY") {
                out.push_str(&rest[..start]);
                out.push_str("[REDACTED_PRIVATE_KEY]");
                rest = "";
            }
            break;
        };
        let label = &header_body[..header_close];
        let header_end = "-----BEGIN ".len() + header_close + 5;
        if !label.to_ascii_uppercase().contains("PRIVATE KEY") {
            out.push_str(&rest[..start + header_end]);
            rest = &after_begin[header_end..];
            continue;
        }
        out.push_str(&rest[..start]);
        out.push_str("[REDACTED_PRIVATE_KEY]");
        let body_after_header = &after_begin[header_end..];
        if let Some(end_marker) = body_after_header.find("-----END ") {
            let tail = &body_after_header[end_marker + "-----END ".len()..];
            if let Some(end_close) = tail.find("-----") {
                rest = &tail[end_close + 5..];
                continue;
            }
        }
        rest = "";
        break;
    }
    out.push_str(rest);
    out
}

fn scrub_bearer_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 7 <= bytes.len() && bytes[i..i + 7].eq_ignore_ascii_case(b"bearer ") {
            out.push_str(&input[i..i + 7]);
            i += 7;
            while i < bytes.len() && bytes[i] == b' ' {
                out.push(' ');
                i += 1;
            }
            let tok_start = i;
            while i < bytes.len() && is_token_char(bytes[i]) {
                i += 1;
            }
            if i > tok_start {
                out.push_str("[REDACTED_TOKEN]");
            }
        } else {
            let ch = input[i..].chars().next().expect("valid utf8 boundary");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn scrub_prefixed_tokens(input: &str, prefix: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find(prefix) {
        out.push_str(&rest[..idx]);
        let after = &rest[idx..];
        let mut len = prefix.len();
        for b in after.as_bytes().iter().skip(prefix.len()) {
            if is_token_char(*b) {
                len += 1;
            } else {
                break;
            }
        }
        if len > prefix.len() {
            out.push_str("[REDACTED_SECRET]");
            rest = &after[len..];
        } else {
            out.push_str(prefix);
            rest = &after[prefix.len()..];
        }
    }
    out.push_str(rest);
    out
}

fn scrub_jwt_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(idx) = rest.find("eyJ") {
        out.push_str(&rest[..idx]);
        let cand = &rest[idx..];
        let mut end = 0;
        for b in cand.as_bytes() {
            if b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_' | b'.') {
                end += 1;
            } else {
                break;
            }
        }
        let slice = &cand[..end];
        let parts: Vec<&str> = slice.split('.').collect();
        if parts.len() == 3
            && parts[0].len() >= 10
            && parts[1].starts_with("eyJ")
            && parts[1].len() >= 10
            && parts[2].len() >= 10
        {
            out.push_str("[REDACTED_JWT]");
            rest = &cand[end..];
        } else {
            out.push_str("eyJ");
            rest = &cand[3..];
        }
    }
    out.push_str(rest);
    out
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'/' | b'=')
}

fn mint_prefixed_id(prefix: &str) -> Result<String, SessionLedgerError> {
    let hex = random_hex(12).map_err(|e| SessionLedgerError::Entropy(e.to_string()))?;
    Ok(format!("{prefix}_{}", hex.as_str()))
}

// ---------------------------------------------------------------------------
// RunsLedger Schema v3 implementation
// ---------------------------------------------------------------------------

/// Durable feature workflow dispatch claim state (#3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeatureDispatchClaimState {
    Claimed { claim_generation: i64 },
    ActiveProvisioning,
    AlreadyDispatched,
}

/// Duration after which an in-flight `dispatching_approve` or `dispatching_revision`
/// checkpoint decision claim is considered abandoned (e.g., hard process crash) and eligible
/// for automatic reclamation (`60s`).
pub const CHECKPOINT_DECISION_CLAIM_STALE_MS: i64 = 60_000;

/// Result of atomically claiming a pending feature checkpoint for an in-flight
/// `approve_feature_plan` Temporal dispatch (`pending -> dispatching_approve`).
#[derive(Debug, Clone)]
pub struct ClaimedCheckpointApproval {
    pub feature: FeatureSummaryDto,
    pub canonical_plan_sha256: String,
    pub approved_child_issue_numbers: Vec<u64>,
    pub decision_id: String,
    pub claim_id: String,
}

/// Result of atomically claiming a pending (or matching uncertain) feature checkpoint for an
/// in-flight `request_feature_plan_changes` Temporal dispatch
/// (`pending | uncertain_revision -> dispatching_revision`).
#[derive(Debug, Clone)]
pub struct ClaimedCheckpointRevision {
    pub feature: FeatureSummaryDto,
    pub canonical_plan_sha256: String,
    pub scrubbed_feedback: String,
    pub decision_id: String,
    pub claim_id: String,
}

/// Snapshot of a `feature_checkpoints` row's durable decision state machine fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureCheckpointState {
    pub planning_revision: u64,
    pub plan_sha256: String,
    pub status: String,
    pub decision_id: Option<String>,
    pub claim_id: Option<String>,
    pub claimed_at_ms: Option<i64>,
    pub claimed_by_pid: Option<i64>,
    pub revision_feedback: Option<String>,
    pub claimed_approved_children: Option<Vec<u64>>,
}

/// Returns `true` ONLY when `pid` is a valid positive OS process ID that is demonstrably dead
/// (`kill(pid, 0) == -1` with `errno == ESRCH` on Unix).
///
/// Returns `false` for `None` (legacy rows without a recorded PID, which fall back to the 60s
/// age gate so live legacy claims are never preempted), for live processes (`0`), and for
/// processes owned by another UID (`EPERM`).
pub fn is_pid_demonstrably_dead(pid: Option<i64>) -> bool {
    #[cfg(unix)]
    {
        let Some(p) = pid else {
            return false;
        };
        if p <= 0 || p > i64::from(libc::pid_t::MAX) {
            return false;
        }
        // SAFETY: `kill(pid, 0)` delivers no signal; it only probes whether the PID exists.
        let rc = unsafe { libc::kill(p as libc::pid_t, 0) };
        if rc == -1 {
            std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
        } else {
            false
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

impl RunsLedger {
    /// Create a new Interactive Agent Session (idempotent on `idempotency_key`),
    /// allocate initial writer attachment (60s TTL, `writer_revision = 1`), and
    /// commit the initial `session.created` (`seq = 1`) event before waking listeners.
    pub fn create_interactive_session(
        &self,
        params_in: &CreateSessionParams,
    ) -> Result<(SessionSummaryDto, SessionAttachmentDto), SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;

        if params_in.caller_authority == CallerAuthority::RemotePairedDevice {
            let revoked_at: Option<Option<i64>> = self
                .conn
                .query_row(
                    "SELECT revoked_at_ms FROM console_devices WHERE device_id = ?1",
                    params![params_in.created_by_device],
                    |r| r.get(0),
                )
                .optional()?;
            if !matches!(revoked_at, Some(None)) {
                return Err(SessionLedgerError::DeviceRevoked(
                    params_in.created_by_device.clone(),
                ));
            }
        }

        let normalized_idemp = params_in
            .idempotency_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if let Some(idemp) = normalized_idemp
            && let Some(existing_id) = self
                .conn
                .query_row(
                    "SELECT session_id FROM interactive_sessions WHERE idempotency_key = ?1",
                    params![idemp],
                    |row| row.get::<_, String>(0),
                )
                .optional()?
        {
            let summary = load_session_summary_conn(&self.conn, &existing_id)?
                .ok_or_else(|| SessionLedgerError::NotFound(existing_id.clone()))?;
            if summary.created_by_device != params_in.created_by_device
                || summary.profile != params_in.profile
                || summary.project_id != params_in.project_id
                || summary.repo != params_in.repo
                || summary.workitem_id != params_in.workitem_id
            {
                return Err(SessionLedgerError::Conflict(
                    "idempotency_key already used by another principal or session parameters"
                        .into(),
                ));
            }
            let attachment = load_latest_writer_attachment_conn(&self.conn, &existing_id)?
                .unwrap_or(SessionAttachmentDto {
                    attachment_id: format!("att_existing_{existing_id}"),
                    session_id: existing_id,
                    device_id: params_in.created_by_device.clone(),
                    mode: AttachmentMode::Writer,
                    writer_revision: summary.writer_revision,
                    lease_expires_at_ms: summary.writer_lease_exp_ms,
                });
            tx.commit()?;
            return Ok((summary, attachment));
        }

        let session_id = mint_prefixed_id("ses")?;
        let attachment_id = mint_prefixed_id("att")?;
        let lease_exp = params_in.now_ms.saturating_add(WRITER_LEASE_TTL_MS);
        let writer_revision = 1_i64;
        let clean_title = scrub_secrets(&params_in.title);

        self.conn.execute(
            "INSERT INTO interactive_sessions (
                session_id, profile, state, project_id, repo, workitem_id, pinned_sha,
                harness, adapter_mode, cli_session_ref, continuation_sha256, execution_mode,
                title, writer_device_id, writer_revision, writer_lease_exp_ms,
                earliest_retained_seq, last_seq, created_by_device, idempotency_key,
                created_at_ms, updated_at_ms, closed_at_ms
             ) VALUES (
                ?1, ?2, 'idle', ?3, ?4, ?5, ?6,
                ?7, ?8, NULL, NULL, ?9,
                ?10, ?11, ?12, ?13,
                1, 0, ?11, ?14,
                ?15, ?15, NULL
             )",
            params![
                session_id,
                params_in.profile.as_db_str(),
                params_in.project_id,
                params_in.repo,
                params_in.workitem_id,
                params_in.pinned_sha,
                params_in.harness,
                params_in.adapter_mode,
                params_in.execution_mode.as_db_str(),
                clean_title,
                params_in.created_by_device,
                writer_revision,
                lease_exp,
                normalized_idemp,
                params_in.now_ms,
            ],
        )?;

        self.conn.execute(
            "INSERT INTO interactive_attachments (
                attachment_id, session_id, device_id, mode, writer_revision,
                lease_expires_at_ms, connected_at_ms, last_seen_at_ms
             ) VALUES (?1, ?2, ?3, 'writer', ?4, ?5, ?6, ?6)",
            params![
                attachment_id,
                session_id,
                params_in.created_by_device,
                writer_revision,
                lease_exp,
                params_in.now_ms,
            ],
        )?;

        let created_payload = json!({
            "profile": params_in.profile,
            "project_id": params_in.project_id,
            "harness": params_in.harness,
            "execution_mode": params_in.execution_mode,
        });
        append_event_in_tx(
            &self.conn,
            &session_id,
            None,
            SessionEventKind::SessionCreated,
            &created_payload,
            params_in.now_ms,
        )?;

        let summary = load_session_summary_conn(&self.conn, &session_id)?
            .ok_or_else(|| SessionLedgerError::NotFound(session_id.clone()))?;
        let attachment = SessionAttachmentDto {
            attachment_id,
            session_id,
            device_id: params_in.created_by_device.clone(),
            mode: AttachmentMode::Writer,
            writer_revision,
            lease_expires_at_ms: Some(lease_exp),
        };
        tx.commit()?;
        self.notify_session_change();
        Ok((summary, attachment))
    }

    /// Fetch one Interactive Agent Session summary by ID.
    pub fn get_interactive_session(
        &self,
        session_id: &str,
    ) -> Result<Option<SessionSummaryDto>, SessionLedgerError> {
        load_session_summary_conn(&self.conn, session_id)
    }

    /// List Interactive Agent Sessions ordered newest-updated first.
    pub fn list_interactive_sessions(
        &self,
        filter: &SessionListFilter,
    ) -> Result<Vec<SessionSummaryDto>, SessionLedgerError> {
        let mut sql = String::from(
            "SELECT s.session_id, s.profile, s.state, s.project_id, s.repo, s.workitem_id,
                    s.pinned_sha, s.harness, s.adapter_mode, s.execution_mode, s.title,
                    s.writer_device_id, s.writer_revision, s.writer_lease_exp_ms,
                    s.earliest_retained_seq, s.last_seq,
                    (SELECT COUNT(*) FROM interactive_approvals a
                      WHERE a.session_id = s.session_id AND a.status = 'pending') AS pending_cnt,
                    s.created_by_device, s.created_at_ms, s.updated_at_ms, s.closed_at_ms
             FROM interactive_sessions s
             WHERE 1 = 1",
        );
        let mut binds: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(p) = filter.profile {
            sql.push_str(" AND s.profile = ?");
            binds.push(p.as_db_str().to_string().into());
        }
        if let Some(proj) = &filter.project_id {
            sql.push_str(" AND s.project_id = ?");
            binds.push(proj.clone().into());
        }
        if let Some(st) = filter.state {
            sql.push_str(" AND s.state = ?");
            binds.push(st.as_db_str().to_string().into());
        }
        if filter.exclude_local_only_profiles {
            sql.push_str(" AND s.profile NOT IN ('host_onboarding','repo_onboarding')");
        }
        let limit = filter.limit.unwrap_or(50).clamp(1, 200) as i64;
        sql.push_str(" ORDER BY s.updated_at_ms DESC, s.session_id DESC LIMIT ?");
        binds.push(limit.into());

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(binds), row_to_session_summary)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Acquire or renew a single-writer lease (60s TTL, fencing `writer_revision`) or register an observer.
    /// Forced takeover (`takeover = true`) while another writer lease is unexpired requires `LocalMacUds`.
    pub fn attach_session(
        &self,
        req: &AttachSessionParams,
    ) -> Result<SessionAttachmentDto, SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        if req.caller_authority == CallerAuthority::RemotePairedDevice {
            let revoked_at: Option<Option<i64>> = self
                .conn
                .query_row(
                    "SELECT revoked_at_ms FROM console_devices WHERE device_id = ?1",
                    params![req.device_id],
                    |r| r.get(0),
                )
                .optional()?;
            if !matches!(revoked_at, Some(None)) {
                return Err(SessionLedgerError::DeviceRevoked(req.device_id.clone()));
            }
        }
        let session = load_session_summary_conn(&self.conn, &req.session_id)?
            .ok_or_else(|| SessionLedgerError::NotFound(req.session_id.clone()))?;
        if !session
            .profile
            .required_authority()
            .is_satisfied_by(req.caller_authority)
        {
            return Err(SessionLedgerError::LocalUdsRequired);
        }
        if session.state == SessionState::Closed {
            return Err(SessionLedgerError::TurnConflict(format!(
                "session '{}' is closed",
                req.session_id
            )));
        }

        let (attachment_id, new_revision, lease_exp) = match req.mode {
            AttachmentMode::Observer => {
                let att_id = mint_prefixed_id("att")?;
                self.conn.execute(
                    "INSERT INTO interactive_attachments (
                        attachment_id, session_id, device_id, mode, writer_revision,
                        lease_expires_at_ms, connected_at_ms, last_seen_at_ms
                     ) VALUES (?1, ?2, ?3, 'observer', ?4, NULL, ?5, ?5)",
                    params![
                        att_id,
                        req.session_id,
                        req.device_id,
                        session.writer_revision,
                        req.now_ms,
                    ],
                )?;
                (att_id, session.writer_revision, None)
            }
            AttachmentMode::Writer => {
                let active_writer = session
                    .writer_device_id
                    .as_deref()
                    .filter(|_| session.writer_lease_exp_ms.unwrap_or(0) > req.now_ms);
                let is_same_writer = active_writer == Some(req.device_id.as_str());

                if let Some(expected) = req.expected_writer_revision
                    && expected != session.writer_revision
                {
                    return Err(SessionLedgerError::WriterConflict {
                        current_writer_device_id: session.writer_device_id,
                        writer_revision: session.writer_revision,
                        lease_expires_at_ms: session.writer_lease_exp_ms,
                    });
                }

                let next_revision = if is_same_writer {
                    session.writer_revision
                } else if active_writer.is_some() {
                    if !req.takeover {
                        return Err(SessionLedgerError::WriterConflict {
                            current_writer_device_id: session.writer_device_id,
                            writer_revision: session.writer_revision,
                            lease_expires_at_ms: session.writer_lease_exp_ms,
                        });
                    }
                    if req.caller_authority != CallerAuthority::LocalMacUds {
                        return Err(SessionLedgerError::LocalUdsRequired);
                    }
                    session.writer_revision.saturating_add(1)
                } else {
                    session.writer_revision.saturating_add(1)
                };

                let exp = req.now_ms.saturating_add(WRITER_LEASE_TTL_MS);
                self.conn.execute(
                    "UPDATE interactive_sessions
                     SET writer_device_id = ?2,
                         writer_revision = ?3,
                         writer_lease_exp_ms = ?4,
                         updated_at_ms = ?5
                     WHERE session_id = ?1",
                    params![req.session_id, req.device_id, next_revision, exp, req.now_ms],
                )?;

                // Preserve the active writer's `attachment_id` across same-device renewals so a
                // concurrent `/detach` never races against a freshly rotated attachment ID.
                let existing_same_writer_att: Option<String> = if is_same_writer {
                    self.conn
                        .query_row(
                            "SELECT attachment_id FROM interactive_attachments
                             WHERE session_id = ?1 AND device_id = ?2 AND mode = 'writer'
                             ORDER BY connected_at_ms DESC LIMIT 1",
                            params![req.session_id, req.device_id],
                            |row| row.get(0),
                        )
                        .optional()?
                } else {
                    None
                };

                let att_id = if let Some(existing_att_id) = existing_same_writer_att {
                    self.conn.execute(
                        "UPDATE interactive_attachments
                         SET writer_revision = ?2,
                             lease_expires_at_ms = ?3,
                             last_seen_at_ms = ?4
                         WHERE attachment_id = ?1",
                        params![existing_att_id, next_revision, exp, req.now_ms],
                    )?;
                    existing_att_id
                } else {
                    self.conn.execute(
                        "DELETE FROM interactive_attachments WHERE session_id = ?1 AND mode = 'writer'",
                        params![req.session_id],
                    )?;
                    let new_att_id = mint_prefixed_id("att")?;
                    self.conn.execute(
                        "INSERT INTO interactive_attachments (
                            attachment_id, session_id, device_id, mode, writer_revision,
                            lease_expires_at_ms, connected_at_ms, last_seen_at_ms
                         ) VALUES (?1, ?2, ?3, 'writer', ?4, ?5, ?6, ?6)",
                        params![
                            new_att_id,
                            req.session_id,
                            req.device_id,
                            next_revision,
                            exp,
                            req.now_ms,
                        ],
                    )?;
                    new_att_id
                };
                (att_id, next_revision, Some(exp))
            }
        };

        let observer_count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM interactive_attachments WHERE session_id = ?1 AND mode = 'observer'",
            params![req.session_id],
            |row| row.get(0),
        )?;
        let current_writer: Option<String> = self.conn.query_row(
            "SELECT writer_device_id FROM interactive_sessions WHERE session_id = ?1",
            params![req.session_id],
            |row| row.get(0),
        )?;

        let payload = json!({
            "attachment_id": attachment_id,
            "device_id": req.device_id,
            "mode": req.mode,
            "writer_device_id": current_writer,
            "writer_revision": new_revision,
            "observer_count": observer_count,
            "lease_expires_at_ms": lease_exp,
        });
        append_event_in_tx(
            &self.conn,
            &req.session_id,
            None,
            SessionEventKind::SessionAttached,
            &payload,
            req.now_ms,
        )?;

        tx.commit()?;
        self.notify_session_change();
        Ok(SessionAttachmentDto {
            attachment_id,
            session_id: req.session_id.clone(),
            device_id: req.device_id.clone(),
            mode: req.mode,
            writer_revision: new_revision,
            lease_expires_at_ms: lease_exp,
        })
    }

    /// Detach an observer or immediately release an active writer lease without waiting for 60s TTL.
    pub fn detach_session(
        &self,
        session_id: &str,
        device_id: &str,
        attachment_id: &str,
        writer_revision: Option<i64>,
        now_ms: i64,
    ) -> Result<DetachSessionOutcome, SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let session = load_session_summary_conn(&self.conn, session_id)?
            .ok_or_else(|| SessionLedgerError::NotFound(session_id.to_string()))?;

        let att_row: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT device_id, mode FROM interactive_attachments
                 WHERE attachment_id = ?1 AND session_id = ?2",
                params![attachment_id, session_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        let Some((att_device, att_mode)) = att_row else {
            tx.commit()?;
            return Ok(DetachSessionOutcome {
                detached: false,
                writer_lease_released: false,
            });
        };

        if att_device != device_id {
            return Err(SessionLedgerError::WriterConflict {
                current_writer_device_id: session.writer_device_id,
                writer_revision: session.writer_revision,
                lease_expires_at_ms: session.writer_lease_exp_ms,
            });
        }

        let mut writer_released = false;
        if att_mode == "writer" {
            if let Some(expected_rev) = writer_revision
                && expected_rev != session.writer_revision
            {
                return Err(SessionLedgerError::WriterConflict {
                    current_writer_device_id: session.writer_device_id,
                    writer_revision: session.writer_revision,
                    lease_expires_at_ms: session.writer_lease_exp_ms,
                });
            }
            if session.writer_device_id.as_deref() == Some(device_id) {
                self.conn.execute(
                    "UPDATE interactive_sessions
                     SET writer_device_id = NULL,
                         writer_lease_exp_ms = NULL,
                         updated_at_ms = ?2
                     WHERE session_id = ?1",
                    params![session_id, now_ms],
                )?;
                writer_released = true;
            }
        }

        self.conn.execute(
            "DELETE FROM interactive_attachments WHERE attachment_id = ?1",
            params![attachment_id],
        )?;
        tx.commit()?;
        self.notify_session_change();
        Ok(DetachSessionOutcome {
            detached: true,
            writer_lease_released: writer_released,
        })
    }

    /// Release all writer leases and attachment rows held by a revoked device immediately.
    pub fn release_device_writer_leases(
        &self,
        device_id: &str,
        now_ms: i64,
    ) -> Result<u64, SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let released = self.conn.execute(
            "UPDATE interactive_sessions
             SET writer_device_id = NULL,
                 writer_lease_exp_ms = NULL,
                 updated_at_ms = ?2
             WHERE writer_device_id = ?1",
            params![device_id, now_ms],
        )? as u64;
        self.conn.execute(
            "DELETE FROM interactive_attachments WHERE device_id = ?1",
            params![device_id],
        )?;
        tx.commit()?;
        if released > 0 {
            self.notify_session_change();
        }
        Ok(released)
    }

    /// List active attachments for a session.
    pub fn list_session_attachments(
        &self,
        session_id: &str,
    ) -> Result<Vec<SessionAttachmentDto>, SessionLedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT attachment_id, session_id, device_id, mode, writer_revision, lease_expires_at_ms
             FROM interactive_attachments
             WHERE session_id = ?1
             ORDER BY connected_at_ms ASC",
        )?;
        let rows = stmt.query_map(params![session_id], |row| {
            let mode_str: String = row.get(3)?;
            Ok(SessionAttachmentDto {
                attachment_id: row.get(0)?,
                session_id: row.get(1)?,
                device_id: row.get(2)?,
                mode: AttachmentMode::parse_db_str(&mode_str).unwrap_or(AttachmentMode::Observer),
                writer_revision: row.get(4)?,
                lease_expires_at_ms: row.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Submit a new Agent turn (fenced by active writer lease: `caller_device_id`,
    /// `writer_revision`, and unexpired `writer_lease_exp_ms`; idempotent on `(session_id, idempotency_key)`).
    pub fn submit_interactive_turn(
        &self,
        req: &SubmitTurnParams,
    ) -> Result<SessionTurnDto, SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let session = load_session_summary_conn(&self.conn, &req.session_id)?
            .ok_or_else(|| SessionLedgerError::NotFound(req.session_id.clone()))?;
        if session.state == SessionState::Closed {
            return Err(SessionLedgerError::TurnConflict(format!(
                "session '{}' is closed",
                req.session_id
            )));
        }
        verify_active_writer_lease(
            &session,
            &req.caller_device_id,
            req.writer_revision,
            req.now_ms,
        )?;

        if let Some(existing) = self
            .conn
            .query_row(
                "SELECT turn_id, session_id, turn_index, workflow_id, prompt_redacted, harness,
                        model, state, resumed_from_summary, failure_bucket, fault_code,
                        input_tokens, output_tokens, cached_tokens, started_at_ms,
                        finished_at_ms, created_at_ms
                 FROM interactive_turns
                 WHERE session_id = ?1 AND idempotency_key = ?2",
                params![req.session_id, req.idempotency_key],
                row_to_turn_dto,
            )
            .optional()?
        {
            tx.commit()?;
            return Ok(existing);
        }

        let active_count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM interactive_turns
             WHERE session_id = ?1 AND state IN ('queued','running')",
            params![req.session_id],
            |row| row.get(0),
        )?;
        if active_count > 0 {
            return Err(SessionLedgerError::TurnConflict(
                "another turn is already active for this session".into(),
            ));
        }

        let next_index: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(turn_index), 0) + 1 FROM interactive_turns WHERE session_id = ?1",
            params![req.session_id],
            |row| row.get(0),
        )?;
        let turn_id = mint_prefixed_id("trn")?;
        let workflow_id = format!("session-turn/{}/{}", req.session_id, turn_id);
        let prompt_redacted = scrub_secrets(&req.prompt);

        self.conn.execute(
            "INSERT INTO interactive_turns (
                turn_id, session_id, turn_index, workflow_id, idempotency_key,
                prompt_redacted, harness, model, state, resumed_from_summary,
                created_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'queued', 0, ?9)",
            params![
                turn_id,
                req.session_id,
                next_index,
                workflow_id,
                req.idempotency_key,
                prompt_redacted,
                req.harness,
                req.model,
                req.now_ms,
            ],
        )?;

        self.conn.execute(
            "UPDATE interactive_sessions SET state = 'queued', updated_at_ms = ?2 WHERE session_id = ?1",
            params![req.session_id, req.now_ms],
        )?;

        let waiting_reason = if session.execution_mode == SessionExecutionMode::DeterministicLocal {
            "local_lock"
        } else {
            "capacity_slot"
        };
        let payload = json!({
            "turn_id": turn_id,
            "prompt_redacted": prompt_redacted,
            "priority": "P3",
            "waiting_reason": waiting_reason,
        });
        append_event_in_tx(
            &self.conn,
            &req.session_id,
            Some(&turn_id),
            SessionEventKind::TurnQueued,
            &payload,
            req.now_ms,
        )?;

        let turn = SessionTurnDto {
            turn_id,
            session_id: req.session_id.clone(),
            turn_index: next_index,
            workflow_id: Some(workflow_id),
            prompt_redacted,
            harness: req.harness.clone(),
            model: req.model.clone(),
            state: SessionTurnState::Queued,
            resumed_from_summary: false,
            failure_bucket: None,
            fault_code: None,
            input_tokens: None,
            output_tokens: None,
            cached_tokens: None,
            started_at_ms: None,
            finished_at_ms: None,
            created_at_ms: req.now_ms,
        };
        tx.commit()?;
        self.notify_session_change();
        Ok(turn)
    }

    /// Interrupt the currently active turn (`queued` or `running`) fenced by active writer lease
    /// (`caller_device_id`, `writer_revision`, and unexpired `writer_lease_exp_ms`).
    pub fn interrupt_interactive_turn(
        &self,
        session_id: &str,
        caller_device_id: &str,
        writer_revision: i64,
        interrupted_by: &str,
        now_ms: i64,
    ) -> Result<Option<String>, SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let session = load_session_summary_conn(&self.conn, session_id)?
            .ok_or_else(|| SessionLedgerError::NotFound(session_id.to_string()))?;
        verify_active_writer_lease(&session, caller_device_id, writer_revision, now_ms)?;

        let active_turn_id: Option<String> = self
            .conn
            .query_row(
                "SELECT turn_id FROM interactive_turns
                 WHERE session_id = ?1 AND state IN ('queued','running')
                 ORDER BY turn_index DESC LIMIT 1",
                params![session_id],
                |row| row.get(0),
            )
            .optional()?;

        if let Some(ref tid) = active_turn_id {
            self.conn.execute(
                "UPDATE interactive_turns
                 SET state = 'interrupted', finished_at_ms = ?2
                 WHERE turn_id = ?1",
                params![tid, now_ms],
            )?;
            self.conn.execute(
                "UPDATE interactive_sessions SET state = 'idle', updated_at_ms = ?2 WHERE session_id = ?1",
                params![session_id, now_ms],
            )?;
            let payload = json!({
                "turn_id": tid,
                "interrupted_by": interrupted_by,
                "usage_recovered": true,
            });
            append_event_in_tx(
                &self.conn,
                session_id,
                Some(tid),
                SessionEventKind::TurnInterrupted,
                &payload,
                now_ms,
            )?;
        }

        tx.commit()?;
        if active_turn_id.is_some() {
            self.notify_session_change();
        }
        Ok(active_turn_id)
    }

    /// Fenced variant of [`Self::interrupt_interactive_turn`]: inside `BEGIN IMMEDIATE`, re-reads
    /// all currently active (`queued`/`running`) turn IDs for `session_id` and aborts with
    /// [`SessionLedgerError::Conflict`] (`409 Conflict`) if ANY active turn ID was NOT in
    /// `expected_active_turn_ids` (i.e., a newer turn started concurrently after discovery and
    /// was never signaled for interruption).
    pub fn interrupt_interactive_turn_fenced(
        &self,
        session_id: &str,
        caller_device_id: &str,
        writer_revision: i64,
        expected_active_turn_ids: &[String],
        interrupted_by: &str,
        now_ms: i64,
    ) -> Result<Option<String>, SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let session = load_session_summary_conn(&self.conn, session_id)?
            .ok_or_else(|| SessionLedgerError::NotFound(session_id.to_string()))?;
        verify_active_writer_lease(&session, caller_device_id, writer_revision, now_ms)?;

        let current_active_ids: Vec<String> = {
            let mut stmt = self.conn.prepare(
                "SELECT turn_id FROM interactive_turns
                 WHERE session_id = ?1 AND state IN ('queued','running')
                 ORDER BY turn_index ASC",
            )?;
            let rows = stmt.query_map(params![session_id], |row| row.get(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        if current_active_ids
            .iter()
            .any(|tid| !expected_active_turn_ids.iter().any(|exp| exp == tid))
        {
            return Err(SessionLedgerError::Conflict(
                "active_turn_changed: a newer turn started before interrupt committed; retry"
                    .to_string(),
            ));
        }

        let mut last_interrupted: Option<String> = None;
        for tid in &current_active_ids {
            self.conn.execute(
                "UPDATE interactive_turns
                 SET state = 'interrupted', finished_at_ms = ?2
                 WHERE turn_id = ?1",
                params![tid, now_ms],
            )?;
            let payload = json!({
                "turn_id": tid,
                "interrupted_by": interrupted_by,
                "usage_recovered": true,
            });
            append_event_in_tx(
                &self.conn,
                session_id,
                Some(tid),
                SessionEventKind::TurnInterrupted,
                &payload,
                now_ms,
            )?;
            last_interrupted = Some(tid.clone());
        }
        if last_interrupted.is_some() {
            self.conn.execute(
                "UPDATE interactive_sessions SET state = 'idle', updated_at_ms = ?2 WHERE session_id = ?1",
                params![session_id, now_ms],
            )?;
        }

        tx.commit()?;
        if last_interrupted.is_some() {
            self.notify_session_change();
        }
        Ok(last_interrupted)
    }

    /// Return all active (`queued` or `running`) turn IDs for `session_id` persisted in SQLite
    /// (survives ingress restarts so `/interrupt` and `/close` always discover live turn workflows).
    pub fn list_active_turn_ids(&self, session_id: &str) -> Result<Vec<String>, SessionLedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT turn_id FROM interactive_turns
             WHERE session_id = ?1 AND state IN ('queued','running')
             ORDER BY turn_index ASC",
        )?;
        let ids: Vec<String> = stmt
            .query_map(params![session_id], |row| row.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ids)
    }

    /// Verify active writer lease for `session_id` WITHOUT mutating SQLite, and return all
    /// currently active (`queued` or `running`) turn IDs so callers can signal Temporal BEFORE
    /// transitioning ledger state (failing closed on transport errors without falsely closing or
    /// interrupting the session).
    pub fn verify_session_writer_and_list_active_turns(
        &self,
        session_id: &str,
        caller_device_id: &str,
        writer_revision: i64,
        now_ms: i64,
    ) -> Result<Vec<String>, SessionLedgerError> {
        let session = load_session_summary_conn(&self.conn, session_id)?
            .ok_or_else(|| SessionLedgerError::NotFound(session_id.to_string()))?;
        verify_active_writer_lease(&session, caller_device_id, writer_revision, now_ms)?;
        self.list_active_turn_ids(session_id)
    }

    /// Return the currently active (`queued` or `running`) turn for a session, if any.
    pub fn get_active_turn(
        &self,
        session_id: &str,
    ) -> Result<Option<SessionTurnDto>, SessionLedgerError> {
        self.conn
            .query_row(
                "SELECT turn_id, session_id, turn_index, workflow_id, prompt_redacted, harness,
                        model, state, resumed_from_summary, failure_bucket, fault_code,
                        input_tokens, output_tokens, cached_tokens, started_at_ms,
                        finished_at_ms, created_at_ms
                 FROM interactive_turns
                 WHERE session_id = ?1 AND state IN ('queued','running')
                 ORDER BY turn_index DESC LIMIT 1",
                params![session_id],
                row_to_turn_dto,
            )
            .optional()
            .map_err(SessionLedgerError::from)
    }

    /// Verify inside SQLite that `turn_id` is still active (`'queued'` or `'running'`) and the
    /// parent session is NOT `'closed'` immediately before spawning a container (supporting both
    /// initial attempt and continuation fallback attempt #2 while rejecting interrupted/closed turns).
    pub fn ensure_turn_active_for_spawn(
        &self,
        session_id: &str,
        turn_id: &str,
    ) -> Result<(), SessionLedgerError> {
        let session_state: Option<String> = self
            .conn
            .query_row(
                "SELECT state FROM interactive_sessions WHERE session_id = ?1",
                params![session_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(session_state) = session_state else {
            return Err(SessionLedgerError::NotFound(session_id.to_string()));
        };
        if session_state == "closed" {
            return Err(SessionLedgerError::Conflict(format!(
                "turn_already_terminal: session '{session_id}' is closed"
            )));
        }
        let turn_state: Option<String> = self
            .conn
            .query_row(
                "SELECT state FROM interactive_turns WHERE turn_id = ?1 AND session_id = ?2",
                params![turn_id, session_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(turn_state) = turn_state else {
            return Err(SessionLedgerError::NotFound(turn_id.to_string()));
        };
        if turn_state != "queued" && turn_state != "running" {
            return Err(SessionLedgerError::Conflict(format!(
                "turn_already_terminal: turn '{turn_id}' is already '{turn_state}'"
            )));
        }
        Ok(())
    }

    /// Verify inside SQLite that `turn_id` for `session_id` is still `'queued'` and the parent
    /// session is NOT `'closed'` before launching a container or committing `turn.started` (#11).
    ///
    /// Returns [`SessionLedgerError::Conflict`] (`turn_already_terminal: ...`) if the turn is
    /// already `'interrupted'`, `'failed'`, `'completed'`, or `'running'`, or if the session is
    /// `'closed'`.
    pub fn ensure_turn_queued_for_launch(
        &self,
        session_id: &str,
        turn_id: &str,
    ) -> Result<(), SessionLedgerError> {
        let session_state: Option<String> = self
            .conn
            .query_row(
                "SELECT state FROM interactive_sessions WHERE session_id = ?1",
                params![session_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(session_state) = session_state else {
            return Err(SessionLedgerError::NotFound(session_id.to_string()));
        };
        if session_state == "closed" {
            return Err(SessionLedgerError::Conflict(format!(
                "turn_already_terminal: session '{session_id}' is closed"
            )));
        }

        let turn_state: Option<String> = self
            .conn
            .query_row(
                "SELECT state FROM interactive_turns WHERE turn_id = ?1 AND session_id = ?2",
                params![turn_id, session_id],
                |row| row.get(0),
            )
            .optional()?;
        let Some(turn_state) = turn_state else {
            return Err(SessionLedgerError::NotFound(turn_id.to_string()));
        };
        if turn_state != "queued" {
            return Err(SessionLedgerError::Conflict(format!(
                "turn_already_terminal: turn '{turn_id}' is '{turn_state}', expected 'queued'"
            )));
        }
        Ok(())
    }

    /// Commit a sequential `SessionEvent` (`schema_version = 1`) into `interactive_events`
    /// with secret redaction, committing BEFORE sending any dataless wakeup (Spec §2.2).
    pub fn append_session_event(
        &self,
        session_id: &str,
        turn_id: Option<&str>,
        kind: SessionEventKind,
        payload: &Value,
        now_ms: i64,
    ) -> Result<SessionEvent, SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let evt = append_event_in_tx(&self.conn, session_id, turn_id, kind, payload, now_ms)?;
        tx.commit()?;
        self.notify_session_change();
        Ok(evt)
    }

    /// Sequentially drain `interactive_events` where `seq > after_seq`.
    /// Returns [`SessionLedgerError::ResyncRequired`] (`410 Gone`) when
    /// `after_seq > 0 && after_seq < earliest_retained_seq` (Spec §2.2).
    pub fn list_session_events_after(
        &self,
        session_id: &str,
        after_seq: i64,
        limit: usize,
    ) -> Result<SessionEventsPage, SessionLedgerError> {
        self.list_session_events_after_with_resync(session_id, after_seq, limit, false)
    }

    /// Deterministic pagination variant of [`Self::list_session_events_after`] used when a client is
    /// performing authoritative `410 Gone` recovery (`resync=true`) and must page across >200
    /// surviving pre-boundary events without re-triggering `410 Gone` mid-resync.
    pub fn list_session_events_after_with_resync(
        &self,
        session_id: &str,
        after_seq: i64,
        limit: usize,
        allow_resync_pagination: bool,
    ) -> Result<SessionEventsPage, SessionLedgerError> {
        let row: Option<(i64, i64)> = self
            .conn
            .query_row(
                "SELECT earliest_retained_seq, last_seq FROM interactive_sessions WHERE session_id = ?1",
                params![session_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((earliest_retained_seq, latest_seq)) = row else {
            return Err(SessionLedgerError::NotFound(session_id.to_string()));
        };

        if !allow_resync_pagination && after_seq > 0 && after_seq < earliest_retained_seq {
            return Err(SessionLedgerError::ResyncRequired(
                ResyncRequiredResponse::new(
                    session_id,
                    after_seq,
                    earliest_retained_seq,
                    latest_seq,
                ),
            ));
        }

        let limit = limit.clamp(1, 500) as i64;
        let mut stmt = self.conn.prepare(
            "SELECT schema_version, seq, event_id, session_id, turn_id, created_at_ms, kind, payload_json
             FROM interactive_events
             WHERE session_id = ?1 AND seq > ?2
             ORDER BY seq ASC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![session_id, after_seq, limit], |r| {
            let schema_version: u32 = r.get(0)?;
            let seq: i64 = r.get(1)?;
            let event_id: String = r.get(2)?;
            let sid: String = r.get(3)?;
            let turn_id: Option<String> = r.get(4)?;
            let ts_ms: i64 = r.get(5)?;
            let kind_str: String = r.get(6)?;
            let payload_raw: String = r.get(7)?;
            let kind = SessionEventKind::parse(&kind_str).unwrap_or(SessionEventKind::AssistantDelta);
            let payload: Value =
                serde_json::from_str(&payload_raw).unwrap_or_else(|_| json!({ "raw": payload_raw }));
            Ok(SessionEvent {
                schema_version,
                seq,
                event_id,
                session_id: sid,
                turn_id,
                ts_ms,
                kind,
                payload,
            })
        })?;
        let mut events = Vec::new();
        for evt in rows {
            events.push(evt?);
        }
        Ok(SessionEventsPage {
            session_id: session_id.to_string(),
            earliest_retained_seq,
            latest_seq,
            events,
        })
    }

    /// Compact `assistant.delta` rows for closed sessions older than `cutoff_ms` (14d, Spec §2.4),
    /// walking each turn's `assistant.delta` and `assistant.completed` events in `seq ASC` order
    /// to split deltas into per-message segments:
    /// - Segments immediately followed by a non-empty `assistant.completed` event in the same turn
    ///   are covered and deleted safely.
    /// - Any uncovered segment (including trailing deltas AFTER the last `assistant.completed` in
    ///   a multi-message turn, or deltas preceding an empty `assistant.completed`) has a compacted
    ///   `assistant.completed` event materialized in the same transaction BEFORE deleting those
    ///   deltas (or is skipped intact if any delta in the segment is opaque/non-extractable).
    /// - Advances `earliest_retained_seq` past the highest removed delta `seq` so stale cursors
    ///   deterministically receive `410 Gone`.
    pub fn compact_closed_session_deltas(&self, cutoff_ms: i64) -> Result<usize, SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let mut stmt = self.conn.prepare(
            "SELECT session_id, last_seq FROM interactive_sessions
             WHERE state = 'closed' AND closed_at_ms IS NOT NULL AND closed_at_ms <= ?1",
        )?;
        let sessions: Vec<(String, i64)> = stmt
            .query_map(params![cutoff_ms], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        let mut deleted_total = 0_usize;
        for (sid, _last_seq) in sessions {
            let mut evt_stmt = self.conn.prepare(
                "SELECT seq, turn_id, kind, payload_json, created_at_ms
                 FROM interactive_events
                 WHERE session_id = ?1 AND kind IN ('assistant.delta', 'assistant.completed')
                 ORDER BY seq ASC",
            )?;
            let assistant_rows: Vec<(i64, Option<String>, String, String, i64)> = evt_stmt
                .query_map(params![sid], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            drop(evt_stmt);

            if !assistant_rows.iter().any(|(_, _, kind, _, _)| kind == "assistant.delta") {
                continue;
            }

            struct AssistantEventRow {
                seq: i64,
                kind: String,
                payload_json: String,
                created_at_ms: i64,
            }
            struct DeltaChunk {
                seq: i64,
                payload_json: String,
                created_at_ms: i64,
            }
            struct DeltaSegment {
                chunks: Vec<DeltaChunk>,
                covered: bool,
            }

            // Group ordered assistant events by turn_id (preserving first-seen turn order & seq ASC within each turn).
            let mut group_order: Vec<Option<String>> = Vec::new();
            let mut groups: std::collections::BTreeMap<Option<String>, Vec<AssistantEventRow>> =
                std::collections::BTreeMap::new();
            for (seq, turn_id, kind, payload_json, created_at_ms) in assistant_rows {
                if !groups.contains_key(&turn_id) {
                    group_order.push(turn_id.clone());
                }
                groups
                    .entry(turn_id)
                    .or_default()
                    .push(AssistantEventRow {
                        seq,
                        kind,
                        payload_json,
                        created_at_ms,
                    });
            }

            let mut max_removed_seq: Option<i64> = None;
            for turn_id_opt in group_order {
                let Some(events) = groups.remove(&turn_id_opt) else {
                    continue;
                };

                // Split deltas into per-message segments separated by `assistant.completed` events.
                let mut segments: Vec<DeltaSegment> = Vec::new();
                let mut current_segment: Vec<DeltaChunk> = Vec::new();

                for evt in events {
                    if evt.kind == "assistant.delta" {
                        current_segment.push(DeltaChunk {
                            seq: evt.seq,
                            payload_json: evt.payload_json,
                            created_at_ms: evt.created_at_ms,
                        });
                    } else if evt.kind == "assistant.completed"
                        && !is_compacted_assistant_completion(&evt.payload_json)
                        && !current_segment.is_empty()
                    {
                        let covered = extract_assistant_completed_text(&evt.payload_json).is_some();
                        segments.push(DeltaSegment {
                            chunks: std::mem::take(&mut current_segment),
                            covered,
                        });
                    }
                }
                if !current_segment.is_empty() {
                    segments.push(DeltaSegment {
                        chunks: current_segment,
                        covered: false,
                    });
                }

                for segment in segments {
                    if !segment.covered {
                        let mut combined = String::new();
                        let mut extracted_any = false;
                        let mut all_chunks_extractable = true;
                        let mut last_ts = cutoff_ms;
                        for chunk in &segment.chunks {
                            last_ts = chunk.created_at_ms;
                            if let Some(piece) = extract_assistant_delta_text(&chunk.payload_json) {
                                combined.push_str(&piece);
                                extracted_any = true;
                            } else {
                                all_chunks_extractable = false;
                            }
                        }
                        // Never destroy uncovered deltas if we cannot losslessly materialize a
                        // compacted `assistant.completed` record from this segment.
                        if !extracted_any || !all_chunks_extractable || combined.is_empty() {
                            continue;
                        }
                        let seq_start = segment.chunks.first().map(|c| c.seq).unwrap_or(0);
                        let seq_end = segment.chunks.last().map(|c| c.seq).unwrap_or(seq_start);
                        let materialized_payload = json!({
                            "message_redacted": combined,
                            "content": combined,
                            "compacted_from_deltas": true,
                            "compacted_delta_count": segment.chunks.len(),
                            "compacted_seq_start": seq_start,
                            "compacted_seq_end": seq_end,
                        });
                        append_event_in_tx(
                            &self.conn,
                            &sid,
                            turn_id_opt.as_deref(),
                            SessionEventKind::AssistantCompleted,
                            &materialized_payload,
                            last_ts,
                        )?;
                    }

                    for chunk in &segment.chunks {
                        let deleted = self.conn.execute(
                            "DELETE FROM interactive_events
                             WHERE session_id = ?1 AND seq = ?2 AND kind = 'assistant.delta'",
                            params![sid, chunk.seq],
                        )?;
                        if deleted > 0 {
                            deleted_total += deleted;
                            max_removed_seq = Some(
                                max_removed_seq.map_or(chunk.seq, |prev| prev.max(chunk.seq)),
                            );
                        }
                    }
                }
            }

            if let Some(max_removed) = max_removed_seq {
                let next_earliest = max_removed.saturating_add(1);
                self.conn.execute(
                    "UPDATE interactive_sessions
                     SET earliest_retained_seq = MAX(earliest_retained_seq, ?2)
                     WHERE session_id = ?1",
                    params![sid, next_earliest],
                )?;
            }
        }
        tx.commit()?;
        Ok(deleted_total)
    }

    /// Persist a proposal (`agent_turn` requiring `turn_id`, or `deterministic_wizard` requiring
    /// `turn_id == None`) together with an immutable 15-minute `ApprovalManifest` (Spec §1.6, §2.4).
    pub fn create_proposal_with_approval(
        &self,
        p: &CreateProposalAndApprovalParams,
    ) -> Result<(SessionProposalDto, ApprovalManifest), SessionLedgerError> {
        self.create_proposal_with_approval_and_hostname(p, None)
    }

    /// Variant of [`Self::create_proposal_with_approval`] also recording the server-controlled
    /// `execution_github_hostname` column on `interactive_approvals` (e.g. `Some("github.com")`
    /// for Console API v2 approvals) so live execution (even via v1) and startup crash recovery
    /// share a single durable server-controlled host binding.
    pub fn create_proposal_with_approval_and_hostname(
        &self,
        p: &CreateProposalAndApprovalParams,
        execution_github_hostname: Option<&str>,
    ) -> Result<(SessionProposalDto, ApprovalManifest), SessionLedgerError> {
        match p.origin {
            ProposalOrigin::AgentTurn if p.turn_id.is_none() => {
                return Err(SessionLedgerError::InvalidInput(
                    "proposal with origin='agent_turn' MUST provide turn_id".into(),
                ));
            }
            ProposalOrigin::DeterministicWizard if p.turn_id.is_some() => {
                return Err(SessionLedgerError::InvalidInput(
                    "proposal with origin='deterministic_wizard' MUST have turn_id = None".into(),
                ));
            }
            _ => {}
        }

        let trimmed_principal = p.authorized_principal.trim();
        if trimmed_principal.is_empty() || trimmed_principal == "*" {
            return Err(SessionLedgerError::InvalidInput(
                "approval authorized_principal must be a concrete non-empty, non-wildcard principal"
                    .into(),
            ));
        }

        let tx = ImmediateTx::begin(&self.conn)?;
        let Some(sess) = load_session_summary_conn(&self.conn, &p.session_id)? else {
            return Err(SessionLedgerError::NotFound(p.session_id.clone()));
        };
        if sess.state == SessionState::Closed || sess.closed_at_ms.is_some() {
            return Err(SessionLedgerError::Conflict(format!(
                "cannot create proposal on closed session '{}'",
                p.session_id
            )));
        }

        // Round-7 P2 #11: Enforce active-turn ownership atomically inside the shared
        // `create_proposal_with_approval` transaction whenever `origin == ProposalOrigin::AgentTurn`
        // (or any `turn_id` is supplied): the referenced turn MUST belong to `p.session_id` AND
        // MUST currently be in `'running'` state (not `'queued'`, `'interrupted'`, `'completed'`,
        // or `'failed'`) BEFORE inserting the proposal or moving session state to `waiting_approval`!
        if p.origin == ProposalOrigin::AgentTurn || p.turn_id.is_some() {
            let tid = p.turn_id.as_deref().ok_or_else(|| {
                SessionLedgerError::InvalidInput(
                    "proposal with origin='agent_turn' MUST provide turn_id".into(),
                )
            })?;
            let turn_row: Option<(String, String)> = self
                .conn
                .query_row(
                    "SELECT session_id, state FROM interactive_turns WHERE turn_id = ?1",
                    params![tid],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let Some((turn_session_id, turn_state)) = turn_row else {
                return Err(SessionLedgerError::NotFound(format!(
                    "turn '{tid}' does not exist for session '{}'",
                    p.session_id
                )));
            };
            if turn_session_id != p.session_id {
                return Err(SessionLedgerError::Conflict(format!(
                    "turn '{tid}' belongs to session '{turn_session_id}', not '{}'",
                    p.session_id
                )));
            }
            if turn_state != "running" {
                return Err(SessionLedgerError::Conflict(format!(
                    "turn '{tid}' is '{turn_state}' (must be 'running' to emit an agent_turn proposal)"
                )));
            }
        }

        let proposal_id = mint_prefixed_id("prp")?;
        let approval_id = mint_prefixed_id("apr")?;
        let nonce = mint_prefixed_id("nce")?;
        let clean_payload = scrub_json_or_text(&p.canonical_payload);
        let clean_diff = p.diff_text.as_deref().map(scrub_secrets);
        let clean_summary = scrub_secrets(&p.summary);
        let payload_sha256 = sha256_hex(clean_payload.as_bytes());
        let diff_sha256 = sha256_hex(clean_diff.as_deref().unwrap_or("").as_bytes());
        let expires_at_ms = ApprovalManifest::compute_expires_at_ms(p.now_ms);
        debug_assert_eq!(expires_at_ms - p.now_ms, APPROVAL_MANIFEST_TTL_MS);

        self.conn.execute(
            "INSERT INTO interactive_proposals (
                proposal_id, session_id, session_id_audit, turn_id, origin, proposal_kind,
                operation, target, base_sha, diff_sha256, payload_sha256,
                validation_evidence_sha256, registry_revision, policy_revision,
                summary, canonical_payload, diff_text, created_at_ms
             ) VALUES (
                ?1, ?2, ?2, ?3, ?4, ?5,
                ?6, ?7, ?8, ?9, ?10,
                ?11, ?12, ?13,
                ?14, ?15, ?16, ?17
             )",
            params![
                proposal_id,
                p.session_id,
                p.turn_id,
                p.origin.as_db_str(),
                p.proposal_kind.as_db_str(),
                p.operation,
                p.target,
                p.base_sha,
                diff_sha256,
                payload_sha256,
                p.validation_evidence_sha256,
                p.registry_revision,
                p.policy_revision,
                clean_summary,
                clean_payload,
                clean_diff,
                p.now_ms,
            ],
        )?;

        let clean_exec_host = execution_github_hostname
            .map(str::trim)
            .filter(|s| !s.is_empty());
        self.conn.execute(
            "INSERT INTO interactive_approvals (
                approval_id, nonce, authorized_principal, session_id, proposal_id,
                operation, target, base_sha, diff_sha256, payload_sha256,
                validation_evidence_sha256, registry_revision, policy_revision,
                required_authority, operation_id, status, decided_by_device,
                decision_idemp_key, execution_result, expires_at_ms, created_at_ms, resolved_at_ms,
                execution_github_hostname
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5,
                ?6, ?7, ?8, ?9, ?10,
                ?11, ?12, ?13,
                ?14, NULL, 'pending', NULL,
                NULL, NULL, ?15, ?16, NULL,
                ?17
             )",
            params![
                approval_id,
                nonce,
                p.authorized_principal,
                p.session_id,
                proposal_id,
                p.operation,
                p.target,
                p.base_sha,
                diff_sha256,
                payload_sha256,
                p.validation_evidence_sha256,
                p.registry_revision,
                p.policy_revision,
                p.required_authority.as_db_str(),
                expires_at_ms,
                p.now_ms,
                clean_exec_host,
            ],
        )?;

        self.conn.execute(
            "UPDATE interactive_sessions SET state = 'waiting_approval', updated_at_ms = ?2 WHERE session_id = ?1",
            params![p.session_id, p.now_ms],
        )?;

        let proposal_dto = SessionProposalDto {
            proposal_id: proposal_id.clone(),
            session_id: Some(p.session_id.clone()),
            session_id_audit: p.session_id.clone(),
            turn_id: p.turn_id.clone(),
            origin: p.origin,
            proposal_kind: p.proposal_kind,
            operation: p.operation.clone(),
            target: p.target.clone(),
            base_sha: p.base_sha.clone(),
            diff_sha256: diff_sha256.clone(),
            payload_sha256: payload_sha256.clone(),
            validation_evidence_sha256: p.validation_evidence_sha256.clone(),
            registry_revision: p.registry_revision.clone(),
            policy_revision: p.policy_revision.clone(),
            summary: clean_summary.clone(),
            diff_text: clean_diff.clone(),
            created_at_ms: p.now_ms,
        };
        let manifest = ApprovalManifest {
            approval_id,
            nonce,
            authorized_principal: p.authorized_principal.clone(),
            session_id: p.session_id.clone(),
            proposal_id,
            operation: p.operation.clone(),
            target: p.target.clone(),
            base_sha: p.base_sha.clone(),
            diff_sha256: diff_sha256.clone(),
            payload_sha256,
            validation_evidence_sha256: p.validation_evidence_sha256.clone(),
            registry_revision: p.registry_revision.clone(),
            policy_revision: p.policy_revision.clone(),
            required_authority: p.required_authority,
            expires_at_ms,
            status: ApprovalStatus::Pending,
        };

        let prop_evt = json!({
            "proposal_id": proposal_dto.proposal_id,
            "origin": proposal_dto.origin,
            "proposal_kind": proposal_dto.proposal_kind,
            "target": proposal_dto.target,
            "summary": clean_summary,
            "diff_preview": clean_diff.as_deref().unwrap_or(""),
            "diff_sha256": diff_sha256,
        });
        append_event_in_tx(
            &self.conn,
            &p.session_id,
            p.turn_id.as_deref(),
            SessionEventKind::ProposalCreated,
            &prop_evt,
            p.now_ms,
        )?;
        let apr_evt = serde_json::to_value(&manifest).unwrap_or_else(|_| json!({}));
        append_event_in_tx(
            &self.conn,
            &p.session_id,
            p.turn_id.as_deref(),
            SessionEventKind::ApprovalRequested,
            &apr_evt,
            p.now_ms,
        )?;

        tx.commit()?;
        self.notify_session_change();
        Ok((proposal_dto, manifest))
    }

    /// **Phase 1 of crash-safe two-phase approval consumption (Spec §1.6)**:
    /// Inside an `IMMEDIATE` SQLite transaction, verifies writer revision, `pending` status,
    /// strict 15-minute expiry (`expires_at_ms > now_ms`), caller authority, `authorized_principal`,
    /// and every manifest echo field; mints a durable `operation_id`, transitions
    /// `pending -> approved_executing` (or `denied`), and **COMMITS BEFORE any external side effect**.
    pub fn claim_approval_for_execution(
        &self,
        req: &ClaimApprovalParams,
    ) -> Result<ClaimedApproval, SessionLedgerError> {
        self.claim_approval_for_execution_inner(req, false, None, false)
    }

    /// Production Phase-1 approval claim that samples the live wall clock **AFTER** acquiring
    /// SQLite's `BEGIN IMMEDIATE` write transaction so SQLite writer contention cannot bypass the
    /// strict 15-minute expiry boundary (`expires_at_ms > now_ms`, Spec §1.6).
    pub fn claim_approval_for_execution_live(
        &self,
        req: &ClaimApprovalParams,
    ) -> Result<ClaimedApproval, SessionLedgerError> {
        self.claim_approval_for_execution_inner(req, true, None, false)
    }

    /// Variant of [`Self::claim_approval_for_execution_live`] that atomically persists a
    /// server-controlled `execution_github_hostname` (e.g. `Some("github.com")`) inside the same
    /// `BEGIN IMMEDIATE` transaction that transitions `pending -> approved_executing`.
    pub fn claim_approval_for_execution_live_with_hostname(
        &self,
        req: &ClaimApprovalParams,
        execution_github_hostname: Option<&str>,
    ) -> Result<ClaimedApproval, SessionLedgerError> {
        self.claim_approval_for_execution_inner(req, true, execution_github_hostname, false)
    }

    /// Variant of [`Self::claim_approval_for_execution_live`] that, when
    /// `pin_github_com_for_github_ops` is `true`, inspects the authoritative approval record
    /// loaded inside `BEGIN IMMEDIATE` and atomically stamps
    /// `execution_github_hostname = COALESCE(execution_github_hostname, "github.com")` for all
    /// GitHub config PR and enrollment operations (zero separate pre-lookup, zero silent fallback).
    pub fn claim_approval_for_execution_live_pinning_github_ops(
        &self,
        req: &ClaimApprovalParams,
        pin_github_com_for_github_ops: bool,
    ) -> Result<ClaimedApproval, SessionLedgerError> {
        self.claim_approval_for_execution_inner(req, true, None, pin_github_com_for_github_ops)
    }

    fn claim_approval_for_execution_inner(
        &self,
        req: &ClaimApprovalParams,
        sample_live_clock_after_begin: bool,
        execution_github_hostname: Option<&str>,
        pin_github_com_for_github_ops: bool,
    ) -> Result<ClaimedApproval, SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let effective_now_ms = if sample_live_clock_after_begin {
            crate::time::current_unix_ms()
        } else {
            req.now_ms
        };

        let session = load_session_summary_conn(&self.conn, &req.session_id)?
            .ok_or_else(|| SessionLedgerError::NotFound(req.session_id.clone()))?;
        verify_active_writer_lease(
            &session,
            &req.caller_device_id,
            req.request.writer_revision,
            effective_now_ms,
        )?;

        let mut record = load_approval_record_conn(&self.conn, &req.approval_id)?
            .ok_or_else(|| SessionLedgerError::NotFound(req.approval_id.clone()))?;
        if record.manifest.session_id != req.session_id {
            return Err(SessionLedgerError::NotFound(req.approval_id.clone()));
        }

        // Validate authority, exact authenticated principal, and all cryptographic bindings
        // BEFORE checking or returning any idempotent retry match (Spec §1.6).
        record.manifest.verify_decision_bindings(
            &req.request,
            &req.caller_principal,
            req.caller_authority,
        )?;

        // Idempotent retry by `decision_idemp_key` returns the already-claimed record cleanly
        // ONLY after authority, principal, device, decision, and echo bindings have been verified.
        if !req.decision_idemp_key.is_empty()
            && record.decision_idemp_key.as_deref() == Some(req.decision_idemp_key.as_str())
        {
            if record.decided_by_device.as_deref() != Some(req.caller_device_id.as_str()) {
                return Err(SessionLedgerError::ApprovalVerification(
                    ApprovalVerificationError::BindingMismatch {
                        field: "authorized_principal",
                    },
                ));
            }
            let recorded_was_deny = record.manifest.status == ApprovalStatus::Denied;
            let req_is_deny = req.request.decision == ApprovalDecision::Deny;
            if recorded_was_deny != req_is_deny {
                return Err(SessionLedgerError::ApprovalVerification(
                    ApprovalVerificationError::BindingMismatch { field: "decision" },
                ));
            }
            let canonical_payload: String = self.conn.query_row(
                "SELECT canonical_payload FROM interactive_proposals WHERE proposal_id = ?1",
                params![record.manifest.proposal_id],
                |r| r.get(0),
            )?;
            tx.commit()?;
            if recorded_was_deny {
                return Ok(ClaimedApproval::Denied { record });
            }
            let op_id = record.operation_id.clone().unwrap_or_default();
            return Ok(ClaimedApproval::Executing {
                record,
                operation_id: op_id,
                canonical_payload,
                already_claimed: true,
            });
        }

        if let Err(err) = record.manifest.verify_decision_echo(
            &req.request,
            &req.caller_principal,
            req.caller_authority,
            effective_now_ms,
        ) {
            if matches!(err, ApprovalVerificationError::Expired { .. })
                && record.manifest.status == ApprovalStatus::Pending
            {
                self.conn.execute(
                    "UPDATE interactive_approvals
                     SET status = 'expired', resolved_at_ms = ?2
                     WHERE approval_id = ?1 AND status = 'pending'",
                    params![req.approval_id, effective_now_ms],
                )?;
                let exp_evt = json!({
                    "approval_id": req.approval_id,
                    "decision": "expired",
                    "status": "expired",
                });
                let _ = append_event_in_tx(
                    &self.conn,
                    &req.session_id,
                    None,
                    SessionEventKind::ApprovalResolved,
                    &exp_evt,
                    effective_now_ms,
                );
                tx.commit()?;
                self.notify_session_change();
            }
            return Err(SessionLedgerError::ApprovalVerification(err));
        }

        let canonical_payload: String = self.conn.query_row(
            "SELECT canonical_payload FROM interactive_proposals WHERE proposal_id = ?1",
            params![record.manifest.proposal_id],
            |r| r.get(0),
        )?;

        match req.request.decision {
            ApprovalDecision::Deny => {
                self.conn.execute(
                    "UPDATE interactive_approvals
                     SET status = 'denied',
                         decided_by_device = ?2,
                         decision_idemp_key = ?3,
                         resolved_at_ms = ?4
                     WHERE approval_id = ?1 AND status = 'pending'",
                    params![
                        req.approval_id,
                        req.caller_device_id,
                        req.decision_idemp_key,
                        effective_now_ms,
                    ],
                )?;
                self.conn.execute(
                    "UPDATE interactive_sessions SET state = 'idle', updated_at_ms = ?2 WHERE session_id = ?1",
                    params![req.session_id, effective_now_ms],
                )?;
                let resolved_evt = json!({
                    "approval_id": req.approval_id,
                    "decision": "denied",
                    "decided_by_device_id": req.caller_device_id,
                    "status": "denied",
                });
                append_event_in_tx(
                    &self.conn,
                    &req.session_id,
                    None,
                    SessionEventKind::ApprovalResolved,
                    &resolved_evt,
                    effective_now_ms,
                )?;
                record.manifest.status = ApprovalStatus::Denied;
                record.decided_by_device = Some(req.caller_device_id.clone());
                record.decision_idemp_key = Some(req.decision_idemp_key.clone());
                record.resolved_at_ms = Some(effective_now_ms);
                tx.commit()?;
                self.notify_session_change();
                Ok(ClaimedApproval::Denied { record })
            }
            ApprovalDecision::Approve => {
                let operation_id = mint_prefixed_id("op")?;
                let is_github_op = matches!(
                    record.manifest.operation.as_str(),
                    "onboarding.open_config_pr"
                        | "projects.open_config_pr"
                        | "config.open_pr"
                        | "pipeline.open_pr"
                        | "onboarding.enroll"
                        | "projects.enroll"
                        | "onboarding.open_ci_migration_pr"
                        | "onboarding.reconcile_required_checks"
                );
                let host_clean = execution_github_hostname
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| (pin_github_com_for_github_ops && is_github_op).then_some("github.com"));
                let updated = self.conn.execute(
                    "UPDATE interactive_approvals
                     SET status = 'approved_executing',
                         operation_id = ?2,
                         decided_by_device = ?3,
                         decision_idemp_key = ?4,
                         execution_github_hostname = COALESCE(execution_github_hostname, ?6)
                     WHERE approval_id = ?1 AND status = 'pending' AND expires_at_ms > ?5",
                    params![
                        req.approval_id,
                        operation_id,
                        req.caller_device_id,
                        req.decision_idemp_key,
                        effective_now_ms,
                        host_clean,
                    ],
                )?;
                if updated == 0 {
                    return Err(SessionLedgerError::ApprovalConflict(
                        "approval was concurrently claimed or expired".into(),
                    ));
                }
                record.manifest.status = ApprovalStatus::ApprovedExecuting;
                record.operation_id = Some(operation_id.clone());
                record.decided_by_device = Some(req.caller_device_id.clone());
                record.decision_idemp_key = Some(req.decision_idemp_key.clone());
                if record.execution_github_hostname.is_none() {
                    record.execution_github_hostname = host_clean.map(str::to_string);
                }
                tx.commit()?;
                Ok(ClaimedApproval::Executing {
                    record,
                    operation_id,
                    canonical_payload,
                    already_claimed: false,
                })
            }
        }
    }

    /// **Phase 3 of crash-safe two-phase approval consumption**:
    /// Finalize `approved_executing` or `uncertain_reconciling` into `executed` or `failed`.
    pub fn complete_approval_execution(
        &self,
        approval_id: &str,
        operation_id: &str,
        succeeded: bool,
        execution_result: &str,
        now_ms: i64,
    ) -> Result<ApprovalRecord, SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let target_status = if succeeded {
            ApprovalStatus::Executed
        } else {
            ApprovalStatus::Failed
        };
        let scrubbed_result = scrub_secrets(execution_result);
        let changed = self.conn.execute(
            "UPDATE interactive_approvals
             SET status = ?3,
                 execution_result = ?4,
                 resolved_at_ms = ?5
             WHERE approval_id = ?1
               AND operation_id = ?2
               AND status IN ('approved_executing','uncertain_reconciling')",
            params![
                approval_id,
                operation_id,
                target_status.as_db_str(),
                scrubbed_result,
                now_ms,
            ],
        )?;
        if changed == 0 {
            return Err(SessionLedgerError::ApprovalConflict(format!(
                "approval '{approval_id}' with operation_id '{operation_id}' is not in executing/reconciling state"
            )));
        }

        let record = load_approval_record_conn(&self.conn, approval_id)?
            .ok_or_else(|| SessionLedgerError::NotFound(approval_id.to_string()))?;

        // Emit `approval.resolved` only if the parent session still exists (it may have been pruned after 30d).
        if load_session_summary_conn(&self.conn, &record.manifest.session_id)?.is_some() {
            self.conn.execute(
                "UPDATE interactive_sessions SET state = 'idle', updated_at_ms = ?2 WHERE session_id = ?1 AND state != 'closed'",
                params![record.manifest.session_id, now_ms],
            )?;
            let evt_payload = json!({
                "approval_id": approval_id,
                "operation_id": operation_id,
                "decision": "approved",
                "decided_by_device_id": record.decided_by_device,
                "status": target_status,
            });
            append_event_in_tx(
                &self.conn,
                &record.manifest.session_id,
                None,
                SessionEventKind::ApprovalResolved,
                &evt_payload,
                now_ms,
            )?;
        }

        tx.commit()?;
        self.notify_session_change();
        Ok(record)
    }

    /// Transition an interrupted/ambiguous execution into `uncertain_reconciling` so crash
    /// recovery probes external state by `operation_id` without double-executing (Spec §1.6).
    pub fn mark_approval_uncertain(
        &self,
        approval_id: &str,
        operation_id: &str,
        diagnostic: &str,
        now_ms: i64,
    ) -> Result<ApprovalRecord, SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let scrubbed = scrub_secrets(diagnostic);
        let changed = self.conn.execute(
            "UPDATE interactive_approvals
             SET status = 'uncertain_reconciling',
                 execution_result = ?3
             WHERE approval_id = ?1
               AND operation_id = ?2
               AND status = 'approved_executing'",
            params![approval_id, operation_id, scrubbed],
        )?;
        if changed == 0 {
            return Err(SessionLedgerError::ApprovalConflict(format!(
                "approval '{approval_id}' with operation_id '{operation_id}' is not in approved_executing state"
            )));
        }
        let record = load_approval_record_conn(&self.conn, approval_id)?
            .ok_or_else(|| SessionLedgerError::NotFound(approval_id.to_string()))?;

        if load_session_summary_conn(&self.conn, &record.manifest.session_id)?.is_some() {
            let evt_payload = json!({
                "approval_id": approval_id,
                "operation_id": operation_id,
                "decision": "approved",
                "decided_by_device_id": record.decided_by_device,
                "status": "uncertain_reconciling",
            });
            append_event_in_tx(
                &self.conn,
                &record.manifest.session_id,
                None,
                SessionEventKind::ApprovalResolved,
                &evt_payload,
                now_ms,
            )?;
        }

        tx.commit()?;
        self.notify_session_change();
        Ok(record)
    }

    /// Startup crash recovery for a single flock-fenced approval (Spec §1.6): transition
    /// `approved_executing -> uncertain_reconciling` ONLY for `approval_id` after the caller
    /// has acquired the exclusive per-approval OS `flock` proving no live process is executing it.
    pub fn recover_interrupted_approval_by_id(
        &self,
        approval_id: &str,
        now_ms: i64,
    ) -> Result<Option<ApprovalRecord>, SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let changed = self.conn.execute(
            "UPDATE interactive_approvals
             SET status = 'uncertain_reconciling',
                 execution_result = COALESCE(
                     execution_result,
                     'startup recovery: process exited while approved_executing; marked uncertain_reconciling'
                 )
             WHERE approval_id = ?1 AND status = 'approved_executing'",
            params![approval_id],
        )?;
        if changed == 0 {
            tx.commit()?;
            return Ok(None);
        }
        let rec = load_approval_record_conn(&self.conn, approval_id)?;
        if let Some(ref r) = rec
            && load_session_summary_conn(&self.conn, &r.manifest.session_id)?.is_some()
        {
            let evt_payload = json!({
                "approval_id": approval_id,
                "operation_id": r.operation_id,
                "decision": "approved",
                "decided_by_device_id": r.decided_by_device,
                "status": "uncertain_reconciling",
            });
            append_event_in_tx(
                &self.conn,
                &r.manifest.session_id,
                None,
                SessionEventKind::ApprovalResolved,
                &evt_payload,
                now_ms,
            )?;
        }
        tx.commit()?;
        if rec.is_some() {
            self.notify_session_change();
        }
        Ok(rec)
    }

    /// Persist a startup reconciliation diagnostic onto an approval currently in
    /// `uncertain_reconciling` status without changing its status, preserving any existing
    /// `execution_result` context (`prior: <existing> | startup_reconcile: <diagnostic>`) AND
    /// appending a structured canonical `approval.resolved` diagnostic event to `session_events`
    /// so operators retrieve the updated reason through normal session refresh / event catch-up
    /// (P2 #9 & P2 #10).
    pub fn record_uncertain_reconciliation_diagnostic(
        &self,
        approval_id: &str,
        operation_id: &str,
        diagnostic: &str,
    ) -> Result<bool, SessionLedgerError> {
        self.record_uncertain_reconciliation_diagnostic_at(
            approval_id,
            operation_id,
            diagnostic,
            crate::time::current_unix_ms(),
        )
    }

    /// Timestamp-parameterized variant of [`Self::record_uncertain_reconciliation_diagnostic`].
    pub fn record_uncertain_reconciliation_diagnostic_at(
        &self,
        approval_id: &str,
        operation_id: &str,
        diagnostic: &str,
        now_ms: i64,
    ) -> Result<bool, SessionLedgerError> {
        let scrubbed = scrub_secrets(diagnostic).trim().to_string();
        if scrubbed.is_empty() {
            return Ok(false);
        }
        let tx = ImmediateTx::begin(&self.conn)?;
        let existing_row: Option<(String, Option<String>, Option<String>)> = self
            .conn
            .query_row(
                "SELECT session_id, decided_by_device, execution_result
                 FROM interactive_approvals
                 WHERE approval_id = ?1
                   AND operation_id = ?2
                   AND status = 'uncertain_reconciling'",
                params![approval_id, operation_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((session_id, decided_by_device, existing_result)) = existing_row else {
            tx.commit()?;
            return Ok(false);
        };

        // P2 #9: Deduplicate ONLY against the exact *most recent* `startup_reconcile:` segment
        // (NEVER arbitrary substring match against prior execution errors or earlier alternating
        // states) so the first structured reconciliation event is never suppressed and recurring
        // state transitions (A -> B -> A) are faithfully recorded.
        let last_reconcile_segment = existing_result.as_deref().and_then(|existing| {
            if let Some((_, last)) = existing.rsplit_once(" | startup_reconcile: ") {
                Some(last.trim())
            } else {
                existing
                    .trim()
                    .strip_prefix("startup_reconcile: ")
                    .map(str::trim)
            }
        });
        if last_reconcile_segment == Some(scrubbed.as_str()) {
            tx.commit()?;
            return Ok(false);
        }

        let combined_result = match existing_result
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(existing)
                if existing.starts_with("prior: ") || existing.starts_with("startup_reconcile: ") =>
            {
                format!("{existing} | startup_reconcile: {scrubbed}")
            }
            Some(existing) => format!("prior: {existing} | startup_reconcile: {scrubbed}"),
            None => format!("startup_reconcile: {scrubbed}"),
        };

        let changed = self.conn.execute(
            "UPDATE interactive_approvals
             SET execution_result = ?1
             WHERE approval_id = ?2
               AND operation_id = ?3
               AND status = 'uncertain_reconciling'",
            params![combined_result, approval_id, operation_id],
        )?;
        // P2 #8: Propagate any error from inserting the `ApprovalResolved` event inside this
        // single `IMMEDIATE` transaction so `ImmediateTx::drop` rolls back the `UPDATE` cleanly
        // and the approval row and session event log can NEVER diverge!
        if changed > 0 && load_session_summary_conn(&self.conn, &session_id)?.is_some() {
            let evt_payload = json!({
                "approval_id": approval_id,
                "operation_id": operation_id,
                "decision": "approved",
                "decided_by_device_id": decided_by_device,
                "status": "uncertain_reconciling",
                "reconciliation_diagnostic": scrubbed,
                "execution_result": combined_result,
            });
            append_event_in_tx(
                &self.conn,
                &session_id,
                None,
                SessionEventKind::ApprovalResolved,
                &evt_payload,
                now_ms,
            )?;
        }
        tx.commit()?;
        if changed > 0 {
            self.notify_session_change();
        }
        Ok(changed > 0)
    }

    /// Startup crash recovery (Spec §1.6): transition any interrupted `approved_executing`
    /// approvals into `uncertain_reconciling` so callers/operators reconcile by `operation_id`
    /// instead of assuming execution succeeded or double-executing.
    pub fn recover_interrupted_approvals(
        &self,
        now_ms: i64,
    ) -> Result<Vec<ApprovalRecord>, SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let mut stmt = self.conn.prepare(
            "SELECT approval_id, operation_id FROM interactive_approvals
             WHERE status = 'approved_executing'
             ORDER BY created_at_ms ASC",
        )?;
        let rows: Vec<(String, Option<String>)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        if rows.is_empty() {
            tx.commit()?;
            return Ok(Vec::new());
        }

        let mut recovered = Vec::with_capacity(rows.len());
        for (approval_id, op_id) in rows {
            self.conn.execute(
                "UPDATE interactive_approvals
                 SET status = 'uncertain_reconciling',
                     execution_result = COALESCE(
                         execution_result,
                         'startup recovery: process exited while approved_executing; marked uncertain_reconciling'
                     )
                 WHERE approval_id = ?1 AND status = 'approved_executing'",
                params![approval_id],
            )?;
            if let Some(rec) = load_approval_record_conn(&self.conn, &approval_id)? {
                if load_session_summary_conn(&self.conn, &rec.manifest.session_id)?.is_some() {
                    let evt_payload = json!({
                        "approval_id": approval_id,
                        "operation_id": op_id,
                        "decision": "approved",
                        "decided_by_device_id": rec.decided_by_device,
                        "status": "uncertain_reconciling",
                    });
                    let _ = append_event_in_tx(
                        &self.conn,
                        &rec.manifest.session_id,
                        None,
                        SessionEventKind::ApprovalResolved,
                        &evt_payload,
                        now_ms,
                    );
                }
                recovered.push(rec);
            }
        }
        tx.commit()?;
        if !recovered.is_empty() {
            self.notify_session_change();
        }
        Ok(recovered)
    }

    /// Fetch an approval record by ID.
    pub fn get_approval(&self, approval_id: &str) -> Result<Option<ApprovalRecord>, SessionLedgerError> {
        load_approval_record_conn(&self.conn, approval_id)
    }

    /// Fetch the stored `canonical_payload` for a proposal by ID (used during crash-recovery reconciliation).
    pub fn get_proposal_canonical_payload(
        &self,
        proposal_id: &str,
    ) -> Result<Option<String>, SessionLedgerError> {
        self.conn
            .query_row(
                "SELECT canonical_payload FROM interactive_proposals WHERE proposal_id = ?1",
                params![proposal_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(SessionLedgerError::from)
    }

    /// List approvals in `approved_executing` or `uncertain_reconciling` for crash-recovery reconciliation.
    pub fn list_uncertain_or_executing_approvals(
        &self,
    ) -> Result<Vec<ApprovalRecord>, SessionLedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT approval_id FROM interactive_approvals
             WHERE status IN ('approved_executing','uncertain_reconciling')
             ORDER BY created_at_ms ASC",
        )?;
        let ids: Vec<String> = stmt
            .query_map([], |r| r.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(rec) = load_approval_record_conn(&self.conn, &id)? {
                out.push(rec);
            }
        }
        Ok(out)
    }

    /// List proposals associated with a session (using `session_id_audit` so audit history stays intact).
    pub fn list_session_proposals(
        &self,
        session_id: &str,
    ) -> Result<Vec<SessionProposalDto>, SessionLedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT proposal_id, session_id, session_id_audit, turn_id, origin, proposal_kind,
                    operation, target, base_sha, diff_sha256, payload_sha256,
                    validation_evidence_sha256, registry_revision, policy_revision,
                    summary, diff_text, created_at_ms
             FROM interactive_proposals
             WHERE session_id_audit = ?1
             ORDER BY created_at_ms DESC",
        )?;
        let rows = stmt.query_map(params![session_id], row_to_proposal_dto)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// List approval manifests for a session (optionally filtered to `pending` only).
    pub fn list_session_approvals(
        &self,
        session_id: &str,
        pending_only: bool,
    ) -> Result<Vec<ApprovalManifest>, SessionLedgerError> {
        let sql = if pending_only {
            "SELECT approval_id FROM interactive_approvals
             WHERE session_id = ?1 AND status = 'pending'
             ORDER BY created_at_ms DESC"
        } else {
            "SELECT approval_id FROM interactive_approvals
             WHERE session_id = ?1
             ORDER BY created_at_ms DESC"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let ids: Vec<String> = stmt
            .query_map(params![session_id], |r| r.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(rec) = load_approval_record_conn(&self.conn, &id)? {
                out.push(rec.manifest);
            }
        }
        Ok(out)
    }

    /// Close a session cleanly: interrupts active turn, expires pending approvals, releases writer
    /// lease, and commits `session.closed` event.
    pub fn close_interactive_session(
        &self,
        session_id: &str,
        closed_by_device_id: &str,
        writer_revision: i64,
        reason: &str,
        now_ms: i64,
    ) -> Result<CloseSessionOutcome, SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let session = load_session_summary_conn(&self.conn, session_id)?
            .ok_or_else(|| SessionLedgerError::NotFound(session_id.to_string()))?;
        verify_active_writer_lease(&session, closed_by_device_id, writer_revision, now_ms)?;

        // Interrupt any active turn.
        self.conn.execute(
            "UPDATE interactive_turns
             SET state = 'interrupted', finished_at_ms = ?2
             WHERE session_id = ?1 AND state IN ('queued','running')",
            params![session_id, now_ms],
        )?;

        // Expire all pending approvals belonging to this session.
        let mut stmt = self.conn.prepare(
            "SELECT approval_id FROM interactive_approvals
             WHERE session_id = ?1 AND status = 'pending'",
        )?;
        let expired_approval_ids: Vec<String> = stmt
            .query_map(params![session_id], |r| r.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        if !expired_approval_ids.is_empty() {
            self.conn.execute(
                "UPDATE interactive_approvals
                 SET status = 'expired', resolved_at_ms = ?2
                 WHERE session_id = ?1 AND status = 'pending'",
                params![session_id, now_ms],
            )?;
        }

        self.conn.execute(
            "DELETE FROM interactive_attachments WHERE session_id = ?1",
            params![session_id],
        )?;
        self.conn.execute(
            "UPDATE interactive_sessions
             SET state = 'closed',
                 writer_device_id = NULL,
                 writer_lease_exp_ms = NULL,
                 updated_at_ms = ?2,
                 closed_at_ms = ?2
             WHERE session_id = ?1",
            params![session_id, now_ms],
        )?;

        let closed_evt = json!({
            "closed_by_device_id": closed_by_device_id,
            "reason": reason,
            "expired_approval_ids": expired_approval_ids,
        });
        append_event_in_tx(
            &self.conn,
            session_id,
            None,
            SessionEventKind::SessionClosed,
            &closed_evt,
            now_ms,
        )?;

        tx.commit()?;
        self.notify_session_change();
        Ok(CloseSessionOutcome {
            session_id: session_id.to_string(),
            expired_approval_ids,
            closed_at_ms: now_ms,
        })
    }

    /// Fenced variant of [`Self::close_interactive_session`]: inside `BEGIN IMMEDIATE`, re-reads
    /// all currently active (`queued`/`running`) turn IDs for `session_id` and aborts with
    /// [`SessionLedgerError::Conflict`] (`409 Conflict`) if ANY active turn ID was NOT in
    /// `expected_active_turn_ids` (preventing `/close` from silently marking an unsignaled new
    /// turn interrupted and closing the session underneath it).
    pub fn close_interactive_session_fenced(
        &self,
        session_id: &str,
        closed_by_device_id: &str,
        writer_revision: i64,
        expected_active_turn_ids: &[String],
        reason: &str,
        now_ms: i64,
    ) -> Result<CloseSessionOutcome, SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let session = load_session_summary_conn(&self.conn, session_id)?
            .ok_or_else(|| SessionLedgerError::NotFound(session_id.to_string()))?;
        verify_active_writer_lease(&session, closed_by_device_id, writer_revision, now_ms)?;

        let current_active_ids: Vec<String> = {
            let mut stmt = self.conn.prepare(
                "SELECT turn_id FROM interactive_turns
                 WHERE session_id = ?1 AND state IN ('queued','running')
                 ORDER BY turn_index ASC",
            )?;
            let rows = stmt.query_map(params![session_id], |row| row.get(0))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };

        if current_active_ids
            .iter()
            .any(|tid| !expected_active_turn_ids.iter().any(|exp| exp == tid))
        {
            return Err(SessionLedgerError::Conflict(
                "active_turn_changed: a newer turn started before close committed; retry"
                    .to_string(),
            ));
        }

        for tid in &current_active_ids {
            self.conn.execute(
                "UPDATE interactive_turns
                 SET state = 'interrupted', finished_at_ms = ?2
                 WHERE turn_id = ?1",
                params![tid, now_ms],
            )?;
        }

        // Expire all pending approvals belonging to this session.
        let mut stmt = self.conn.prepare(
            "SELECT approval_id FROM interactive_approvals
             WHERE session_id = ?1 AND status = 'pending'",
        )?;
        let expired_approval_ids: Vec<String> = stmt
            .query_map(params![session_id], |r| r.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        if !expired_approval_ids.is_empty() {
            self.conn.execute(
                "UPDATE interactive_approvals
                 SET status = 'expired', resolved_at_ms = ?2
                 WHERE session_id = ?1 AND status = 'pending'",
                params![session_id, now_ms],
            )?;
        }

        self.conn.execute(
            "DELETE FROM interactive_attachments WHERE session_id = ?1",
            params![session_id],
        )?;
        self.conn.execute(
            "UPDATE interactive_sessions
             SET state = 'closed',
                 writer_device_id = NULL,
                 writer_lease_exp_ms = NULL,
                 updated_at_ms = ?2,
                 closed_at_ms = ?2
             WHERE session_id = ?1",
            params![session_id, now_ms],
        )?;

        let closed_evt = json!({
            "closed_by_device_id": closed_by_device_id,
            "reason": reason,
            "expired_approval_ids": expired_approval_ids,
        });
        append_event_in_tx(
            &self.conn,
            session_id,
            None,
            SessionEventKind::SessionClosed,
            &closed_evt,
            now_ms,
        )?;

        tx.commit()?;
        self.notify_session_change();
        Ok(CloseSessionOutcome {
            session_id: session_id.to_string(),
            expired_approval_ids,
            closed_at_ms: now_ms,
        })
    }

    /// Prune closed sessions older than `session_cutoff_ms` (30d) while **NEVER** deleting
    /// 365-day `interactive_approvals` or their referenced `interactive_proposals` (`ON DELETE RESTRICT`
    /// and `ON DELETE SET NULL` on `interactive_proposals.{session_id, turn_id}`, Spec §2.4).
    ///
    /// Approvals older than `approval_audit_cutoff_ms` (365d) are pruned independently.
    pub fn prune_closed_sessions(
        &self,
        session_cutoff_ms: i64,
        approval_audit_cutoff_ms: i64,
    ) -> Result<SessionPruneReport, SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;

        // 1. Delete closed sessions older than 30d. Foreign keys automatically CASCADE
        //    interactive_turns, interactive_events, interactive_attachments, and SET NULL on
        //    interactive_proposals.{session_id, turn_id}, leaving interactive_approvals intact.
        let pruned_sessions = self.conn.execute(
            "DELETE FROM interactive_sessions
             WHERE state = 'closed' AND closed_at_ms IS NOT NULL AND closed_at_ms <= ?1",
            params![session_cutoff_ms],
        )?;

        // 2. Independently prune 365-day terminal approvals older than approval_audit_cutoff_ms.
        let pruned_expired_approvals = self.conn.execute(
            "DELETE FROM interactive_approvals
             WHERE created_at_ms <= ?1
               AND status NOT IN ('pending','approved_executing','uncertain_reconciling')",
            params![approval_audit_cutoff_ms],
        )?;

        // 3. Delete only proposals that are orphaned (session_id IS NULL) AND have zero
        //    referencing interactive_approvals rows (respecting ON DELETE RESTRICT).
        let pruned_unreferenced_proposals = self.conn.execute(
            "DELETE FROM interactive_proposals
             WHERE session_id IS NULL
               AND NOT EXISTS (
                   SELECT 1 FROM interactive_approvals a
                   WHERE a.proposal_id = interactive_proposals.proposal_id
               )",
            [],
        )?;

        tx.commit()?;
        Ok(SessionPruneReport {
            pruned_sessions,
            pruned_unreferenced_proposals,
            pruned_expired_approvals,
        })
    }

    // -----------------------------------------------------------------------
    // Bootstrap steps (B0-B5)
    // -----------------------------------------------------------------------

    pub fn upsert_bootstrap_step(&self, row: &BootstrapStepRow) -> Result<(), SessionLedgerError> {
        let clean_plan = row.plan_json.as_deref().map(scrub_json_or_text);
        let clean_verify = row.verify_json.as_deref().map(scrub_json_or_text);
        let clean_err = row.error_message.as_deref().map(scrub_secrets);
        self.conn.execute(
            "INSERT INTO bootstrap_steps (
                step_id, stage, op_kind, status, mode, session_id, last_approval_id,
                plan_json, verify_json, error_message, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(step_id) DO UPDATE SET
                stage = excluded.stage,
                op_kind = excluded.op_kind,
                status = excluded.status,
                mode = excluded.mode,
                session_id = excluded.session_id,
                last_approval_id = excluded.last_approval_id,
                plan_json = excluded.plan_json,
                verify_json = excluded.verify_json,
                error_message = excluded.error_message,
                updated_at_ms = excluded.updated_at_ms",
            params![
                row.step_id,
                row.stage,
                row.op_kind,
                row.status,
                row.mode,
                row.session_id,
                row.last_approval_id,
                clean_plan,
                clean_verify,
                clean_err,
                row.updated_at_ms,
            ],
        )?;
        Ok(())
    }

    pub fn list_bootstrap_steps(&self) -> Result<Vec<BootstrapStepRow>, SessionLedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT step_id, stage, op_kind, status, mode, session_id, last_approval_id,
                    plan_json, verify_json, error_message, updated_at_ms
             FROM bootstrap_steps
             ORDER BY stage ASC, step_id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(BootstrapStepRow {
                step_id: r.get(0)?,
                stage: r.get(1)?,
                op_kind: r.get(2)?,
                status: r.get(3)?,
                mode: r.get(4)?,
                session_id: r.get(5)?,
                last_approval_id: r.get(6)?,
                plan_json: r.get(7)?,
                verify_json: r.get(8)?,
                error_message: r.get(9)?,
                updated_at_ms: r.get(10)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // -----------------------------------------------------------------------
    // Feature Requests & Human-Only Blockers (Spec §2.4, §8)
    // -----------------------------------------------------------------------

    pub fn create_feature_request(
        &self,
        p: &CreateFeatureRequestParams,
    ) -> Result<FeatureSummaryDto, SessionLedgerError> {
        self.create_feature_request_idempotent(p, None)
    }

    /// Principal-scoped idempotent Feature Request creation: when `idempotency_key` is supplied,
    /// retries with identical `(project_id, repo, request_body_sha256, involvement, created_by_principal)`
    /// return the original `FeatureSummaryDto` without duplicating rows, while mismatched reuse
    /// fails closed with `SessionLedgerError::Conflict`.
    pub fn create_feature_request_idempotent(
        &self,
        p: &CreateFeatureRequestParams,
        idempotency_key: Option<&str>,
    ) -> Result<FeatureSummaryDto, SessionLedgerError> {
        self.create_feature_request_idempotent_claim(p, idempotency_key)
            .map(|(dto, _)| dto)
    }

    /// Atomic `BEGIN IMMEDIATE` idempotent claim for Feature Request creation.
    ///
    /// Returns `(summary, already_existed)` where `already_existed == true` indicates an earlier
    /// or concurrent caller already claimed this idempotency key so the caller MUST NOT perform
    /// duplicate external side effects (e.g. creating a duplicate GitHub parent issue).
    pub fn create_feature_request_idempotent_claim(
        &self,
        p: &CreateFeatureRequestParams,
        idempotency_key: Option<&str>,
    ) -> Result<(FeatureSummaryDto, bool), SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let request_body_sha256 = sha256_hex(p.request_body.as_bytes());
        let idemp_trimmed = idempotency_key
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let feature_id = if let Some(key) = idemp_trimmed {
            let scoped = format!("feature-idemp-v1|{}|{key}", p.created_by_principal);
            let derived_id = format!("ftr_{}", &sha256_hex(scoped.as_bytes())[..24]);
            if let Some(existing) = self.get_feature_request(&derived_id)? {
                if existing.created_by_principal != p.created_by_principal
                    || existing.project_id != p.project_id
                    || existing.repo != p.repo
                    || existing.request_body_sha256 != request_body_sha256
                    || existing.involvement != p.involvement
                {
                    return Err(SessionLedgerError::Conflict(
                        "idempotency_key already used for a different feature request".into(),
                    ));
                }
                tx.commit()?;
                return Ok((existing, true));
            }
            derived_id
        } else {
            mint_prefixed_id("ftr")?
        };
        let plan_state = match p.involvement {
            ConsoleFeatureInvolvement::Autonomous => ConsolePlanAuthorizationState::PolicyAuthorized,
            ConsoleFeatureInvolvement::HandsOn | ConsoleFeatureInvolvement::Checkpoint => {
                ConsolePlanAuthorizationState::AwaitingOperator
            }
        };
        let limits_json = serde_json::to_string(&p.limits)
            .map_err(|e| SessionLedgerError::InvalidInput(e.to_string()))?;

        self.conn.execute(
            "INSERT INTO feature_requests (
                feature_id, project_id, repo, parent_issue_number, workitem_id,
                involvement, request_body_sha256, planning_revision, policy_revision,
                plan_authorization_state, authorized_plan_sha256, limits_json,
                created_by_principal, created_at_ms, updated_at_ms
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5,
                ?6, ?7, 1, ?8,
                ?9, NULL, ?10,
                ?11, ?12, ?12
             )",
            params![
                feature_id,
                p.project_id,
                p.repo,
                p.parent_issue_number as i64,
                p.workitem_id,
                p.involvement.as_db_str(),
                request_body_sha256,
                p.policy_revision,
                plan_state.as_db_str(),
                limits_json,
                p.created_by_principal,
                p.now_ms,
            ],
        )?;
        tx.commit()?;
        self.bump_ui_change();

        Ok((
            FeatureSummaryDto {
                feature_id,
                project_id: p.project_id.clone(),
                repo: p.repo.clone(),
                parent_issue_number: p.parent_issue_number,
                workitem_id: p.workitem_id.clone(),
                involvement: p.involvement,
                request_body_sha256,
                planning_revision: 1,
                policy_revision: p.policy_revision.clone(),
                plan_authorization_state: plan_state,
                authorized_plan_sha256: None,
                limits: p.limits.clone(),
                open_blocker_count: 0,
                created_by_principal: p.created_by_principal.clone(),
                created_at_ms: p.now_ms,
                updated_at_ms: p.now_ms,
            },
            false,
        ))
    }

    pub fn get_feature_request(
        &self,
        feature_id: &str,
    ) -> Result<Option<FeatureSummaryDto>, SessionLedgerError> {
        self.conn
            .query_row(
                "SELECT f.feature_id, f.project_id, f.repo, f.parent_issue_number, f.workitem_id,
                        f.involvement, f.request_body_sha256, f.planning_revision, f.policy_revision,
                        f.plan_authorization_state, f.authorized_plan_sha256, f.limits_json,
                        (SELECT COUNT(*) FROM human_only_blockers b
                          WHERE b.feature_id = f.feature_id AND b.status IN ('open','verifying')) AS open_cnt,
                        f.created_by_principal, f.created_at_ms, f.updated_at_ms
                 FROM feature_requests f
                 WHERE f.feature_id = ?1",
                params![feature_id],
                row_to_feature_summary,
            )
            .optional()
            .map_err(SessionLedgerError::from)
    }

    pub fn list_feature_requests(
        &self,
        project_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<FeatureSummaryDto>, SessionLedgerError> {
        let mut sql = String::from(
            "SELECT f.feature_id, f.project_id, f.repo, f.parent_issue_number, f.workitem_id,
                    f.involvement, f.request_body_sha256, f.planning_revision, f.policy_revision,
                    f.plan_authorization_state, f.authorized_plan_sha256, f.limits_json,
                    (SELECT COUNT(*) FROM human_only_blockers b
                      WHERE b.feature_id = f.feature_id AND b.status IN ('open','verifying')) AS open_cnt,
                    f.created_by_principal, f.created_at_ms, f.updated_at_ms
             FROM feature_requests f
             WHERE 1 = 1",
        );
        let mut binds: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(proj) = project_id {
            sql.push_str(" AND f.project_id = ?");
            binds.push(proj.to_string().into());
        }
        let lim = limit.clamp(1, 200) as i64;
        sql.push_str(" ORDER BY f.updated_at_ms DESC, f.feature_id DESC LIMIT ?");
        binds.push(lim.into());

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(binds), row_to_feature_summary)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Check whether an idempotency key already maps to an existing Feature Request for
    /// `created_by_principal`, validating payload equivalence (`Conflict` on mismatched reuse)
    /// BEFORE any external side effects (such as creating a GitHub parent issue).
    pub fn lookup_idempotent_feature_request(
        &self,
        project_id: &str,
        repo: &str,
        request_body: &str,
        involvement: ConsoleFeatureInvolvement,
        created_by_principal: &str,
        idempotency_key: &str,
    ) -> Result<Option<FeatureSummaryDto>, SessionLedgerError> {
        let key = idempotency_key.trim();
        if key.is_empty() {
            return Ok(None);
        }
        let request_body_sha256 = sha256_hex(request_body.as_bytes());
        let scoped = format!("feature-idemp-v1|{created_by_principal}|{key}");
        let derived_id = format!("ftr_{}", &sha256_hex(scoped.as_bytes())[..24]);
        let Some(existing) = self.get_feature_request(&derived_id)? else {
            return Ok(None);
        };
        if existing.created_by_principal != created_by_principal
            || existing.project_id != project_id
            || existing.repo != repo
            || existing.request_body_sha256 != request_body_sha256
            || existing.involvement != involvement
        {
            return Err(SessionLedgerError::Conflict(
                "idempotency_key already used for a different feature request".into(),
            ));
        }
        Ok(Some(existing))
    }

    /// Persist a dynamically provisioned `parent_issue_number` onto an existing `feature_requests`
    /// row (only when current `parent_issue_number == 0`, preserving retry idempotency).
    pub fn record_feature_parent_issue_number(
        &self,
        feature_id: &str,
        parent_issue_number: u64,
        now_ms: i64,
    ) -> Result<bool, SessionLedgerError> {
        if parent_issue_number == 0 {
            return Err(SessionLedgerError::InvalidInput(
                "parent_issue_number must be > 0".into(),
            ));
        }
        let changed = self.conn.execute(
            "UPDATE feature_requests
             SET parent_issue_number = ?2,
                 updated_at_ms = ?3
             WHERE feature_id = ?1 AND parent_issue_number = 0",
            params![feature_id, parent_issue_number as i64, now_ms],
        )?;
        if changed > 0 {
            self.bump_ui_change();
        }
        Ok(changed > 0)
    }

    /// Persist frozen plan authorization state (`policy_authorized` or `operator_approved`) and
    /// `authorized_plan_sha256` onto `feature_requests` so Console API reflects authorized plans.
    pub fn record_feature_plan_authorization(
        &self,
        feature_id: &str,
        planning_revision: u64,
        plan_authorization_state: ConsolePlanAuthorizationState,
        authorized_plan_sha256: &str,
        now_ms: i64,
    ) -> Result<bool, SessionLedgerError> {
        if authorized_plan_sha256.trim().is_empty() {
            return Err(SessionLedgerError::InvalidInput(
                "authorized_plan_sha256 must be non-empty".into(),
            ));
        }
        let changed = self.conn.execute(
            "UPDATE feature_requests
             SET planning_revision = ?2,
                 plan_authorization_state = ?3,
                 authorized_plan_sha256 = ?4,
                 updated_at_ms = ?5
             WHERE feature_id = ?1",
            params![
                feature_id,
                planning_revision as i64,
                plan_authorization_state.as_db_str(),
                authorized_plan_sha256,
                now_ms,
            ],
        )?;
        if changed > 0 {
            self.bump_ui_change();
        }
        Ok(changed > 0)
    }

    /// Persist the current Feature Planning workflow stage (e.g. `awaiting_wayfinder_approval`,
    /// `awaiting_spec_approval`, `spec_authoring`, `decompose`) so HTTP `POST /approve-stage`
    /// can fail closed with `409 Conflict` (`stage_not_ready`) on premature approvals (#16).
    pub fn record_feature_planning_stage(
        &self,
        feature_id: &str,
        planning_revision: u64,
        stage: &str,
        now_ms: i64,
    ) -> Result<bool, SessionLedgerError> {
        let stage_trimmed = stage.trim();
        if stage_trimmed.is_empty() {
            return Err(SessionLedgerError::InvalidInput(
                "stage must be non-empty".into(),
            ));
        }
        let tx = ImmediateTx::begin(&self.conn)?;
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS feature_planning_stages (
                feature_id TEXT PRIMARY KEY,
                planning_revision INTEGER NOT NULL,
                stage TEXT NOT NULL,
                updated_at_ms INTEGER NOT NULL
             );",
        )?;
        if self.get_feature_request(feature_id)?.is_none() {
            return Ok(false);
        }
        self.conn.execute(
            "INSERT INTO feature_planning_stages (
                feature_id, planning_revision, stage, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(feature_id) DO UPDATE SET
                planning_revision = excluded.planning_revision,
                stage = excluded.stage,
                updated_at_ms = excluded.updated_at_ms",
            params![feature_id, planning_revision as i64, stage_trimmed, now_ms],
        )?;
        // Keep `feature_requests.planning_revision` synchronized whenever revision-changing
        // feedback advances `planning_revision` so `POST /features/{id}/approve-stage` agrees.
        self.conn.execute(
            "UPDATE feature_requests
             SET planning_revision = MAX(planning_revision, ?2),
                 updated_at_ms = ?3
             WHERE feature_id = ?1",
            params![feature_id, planning_revision as i64, now_ms],
        )?;
        tx.commit()?;
        self.bump_ui_change();
        Ok(true)
    }

    /// Read the most recently persisted Feature Planning workflow `(planning_revision, stage)`
    /// for `feature_id`, if recorded.
    pub fn get_feature_planning_stage(
        &self,
        feature_id: &str,
    ) -> Result<Option<(u64, String)>, SessionLedgerError> {
        let table_exists: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'feature_planning_stages')",
            [],
            |r| Ok(r.get::<_, i64>(0)? != 0),
        )?;
        if !table_exists {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT planning_revision, stage FROM feature_planning_stages WHERE feature_id = ?1",
                params![feature_id],
                |r| {
                    let rev: i64 = r.get(0)?;
                    let st: String = r.get(1)?;
                    Ok((rev.max(0) as u64, st))
                },
            )
            .optional()
            .map_err(SessionLedgerError::from)
    }

    /// Persist a server-generated pending checkpoint package for a Feature Request revision
    /// so `approve_feature_plan` can atomically verify `(planning_revision, plan_sha256, child_issue_numbers)`.
    pub fn record_pending_feature_checkpoint(
        &self,
        checkpoint: &CheckpointPackageDto,
        now_ms: i64,
    ) -> Result<(), SessionLedgerError> {
        self.record_pending_feature_checkpoint_with_details(checkpoint, None, now_ms)
    }

    /// Persist a server-generated pending checkpoint package along with optional supplemental
    /// Spec §8.6 review details (`blocked_by_edges`, `verification_contracts`, `pending_impasses`)
    /// merged into the stored `checkpoint_json`.
    pub fn record_pending_feature_checkpoint_with_details(
        &self,
        checkpoint: &CheckpointPackageDto,
        extras: Option<&serde_json::Map<String, Value>>,
        now_ms: i64,
    ) -> Result<(), SessionLedgerError> {
        if checkpoint.plan_sha256.trim().is_empty() {
            return Err(SessionLedgerError::InvalidInput(
                "checkpoint plan_sha256 must be non-empty".into(),
            ));
        }
        let tx = ImmediateTx::begin(&self.conn)?;
        ensure_feature_checkpoints_table_conn(&self.conn)?;
        let feature = self
            .get_feature_request(&checkpoint.feature_id)?
            .ok_or_else(|| SessionLedgerError::NotFound(checkpoint.feature_id.clone()))?;
        if checkpoint.planning_revision < feature.planning_revision {
            return Err(SessionLedgerError::PlanConflict(format!(
                "stale checkpoint planning_revision {} is older than current feature planning_revision {} for '{}'",
                checkpoint.planning_revision, feature.planning_revision, checkpoint.feature_id
            )));
        }

        let existing_cp: Option<(i64, String, String)> = self
            .conn
            .query_row(
                "SELECT planning_revision, plan_sha256, status
                 FROM feature_checkpoints
                 WHERE feature_id = ?1",
                params![checkpoint.feature_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((existing_rev, existing_sha, existing_status)) = existing_cp {
            let incoming_rev = checkpoint.planning_revision as i64;
            if incoming_rev < existing_rev {
                return Err(SessionLedgerError::PlanConflict(format!(
                    "stale checkpoint planning_revision {} is older than persisted checkpoint revision {} for '{}'",
                    checkpoint.planning_revision, existing_rev, checkpoint.feature_id
                )));
            }
            if incoming_rev == existing_rev {
                if existing_sha
                    .trim()
                    .eq_ignore_ascii_case(checkpoint.plan_sha256.trim())
                {
                    // Idempotent no-op: preserve in-flight/uncertain/decided checkpoint state and
                    // `feature_requests.plan_authorization_state` untouched across worker retries.
                    tx.commit()?;
                    return Ok(());
                }
                if existing_status != "pending" {
                    return Err(SessionLedgerError::Conflict(format!(
                        "cannot overwrite non-pending checkpoint (status='{existing_status}') for feature '{}' rev {} with different plan_sha256",
                        checkpoint.feature_id, checkpoint.planning_revision
                    )));
                }
            }
        }

        let mut val = serde_json::to_value(checkpoint)
            .map_err(|e| SessionLedgerError::InvalidInput(e.to_string()))?;
        if let (Some(obj), Some(extra_map)) = (val.as_object_mut(), extras) {
            for (k, v) in extra_map {
                obj.insert(k.clone(), v.clone());
            }
        }
        let scrubbed_checkpoint = scrub_json_value(&val);
        let checkpoint_json = serde_json::to_string(&scrubbed_checkpoint)
            .map_err(|e| SessionLedgerError::InvalidInput(e.to_string()))?;

        self.conn.execute(
            "INSERT INTO feature_checkpoints (
                feature_id, planning_revision, plan_sha256, checkpoint_json,
                status, revision_feedback, claimed_approved_children_json,
                decision_id, claim_id, claimed_at_ms, claimed_by_pid, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, 'pending', NULL, NULL, NULL, NULL, NULL, NULL, ?5, ?5)
             ON CONFLICT(feature_id) DO UPDATE SET
                planning_revision = excluded.planning_revision,
                plan_sha256 = excluded.plan_sha256,
                checkpoint_json = excluded.checkpoint_json,
                status = 'pending',
                revision_feedback = NULL,
                claimed_approved_children_json = NULL,
                decision_id = NULL,
                claim_id = NULL,
                claimed_at_ms = NULL,
                claimed_by_pid = NULL,
                updated_at_ms = excluded.updated_at_ms",
            params![
                checkpoint.feature_id,
                checkpoint.planning_revision as i64,
                checkpoint.plan_sha256,
                checkpoint_json,
                now_ms,
            ],
        )?;
        self.conn.execute(
            "UPDATE feature_requests
             SET planning_revision = ?2,
                 plan_authorization_state = 'awaiting_operator',
                 authorized_plan_sha256 = NULL,
                 updated_at_ms = ?3
             WHERE feature_id = ?1",
            params![
                checkpoint.feature_id,
                checkpoint.planning_revision as i64,
                now_ms,
            ],
        )?;
        tx.commit()?;
        self.bump_ui_change();
        Ok(())
    }

    /// Load the pending server-generated checkpoint package for `feature_id`, if present.
    pub fn get_pending_feature_checkpoint(
        &self,
        feature_id: &str,
    ) -> Result<Option<CheckpointPackageDto>, SessionLedgerError> {
        load_pending_feature_checkpoint_conn(&self.conn, feature_id)
    }

    /// Load the full pending checkpoint JSON object for `feature_id` (validating that it still
    /// satisfies [`CheckpointPackageDto`] while preserving Spec §8.6 supplemental fields such as
    /// `blocked_by_edges`, `verification_contracts`, and `pending_impasses`).
    pub fn get_pending_feature_checkpoint_json(
        &self,
        feature_id: &str,
    ) -> Result<Option<Value>, SessionLedgerError> {
        let table_exists: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'feature_checkpoints')",
            [],
            |r| Ok(r.get::<_, i64>(0)? != 0),
        )?;
        if !table_exists {
            return Ok(None);
        }
        let sql = if feature_checkpoints_has_status_col(&self.conn)? {
            "SELECT checkpoint_json FROM feature_checkpoints WHERE feature_id = ?1 AND status != 'revision_requested'"
        } else {
            "SELECT checkpoint_json FROM feature_checkpoints WHERE feature_id = ?1"
        };
        let raw: Option<String> = self
            .conn
            .query_row(sql, params![feature_id], |r| r.get(0))
            .optional()?;
        let Some(json_str) = raw else {
            return Ok(None);
        };
        let _: CheckpointPackageDto = serde_json::from_str(&json_str)
            .map_err(|e| SessionLedgerError::InvalidInput(format!("corrupt checkpoint JSON: {e}")))?;
        let val: Value = serde_json::from_str(&json_str)
            .map_err(|e| SessionLedgerError::InvalidInput(format!("corrupt checkpoint JSON: {e}")))?;
        Ok(Some(val))
    }

    /// Inspect the durable decision state machine fields of the `feature_checkpoints` row
    /// for `feature_id`, if present.
    pub fn get_feature_checkpoint_state(
        &self,
        feature_id: &str,
    ) -> Result<Option<FeatureCheckpointState>, SessionLedgerError> {
        let table_exists: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'feature_checkpoints')",
            [],
            |r| Ok(r.get::<_, i64>(0)? != 0),
        )?;
        if !table_exists {
            return Ok(None);
        }
        ensure_feature_checkpoints_table_conn(&self.conn)?;
        let state: Option<FeatureCheckpointState> = self
            .conn
            .query_row(
                "SELECT planning_revision, plan_sha256, status, decision_id, claim_id,
                        claimed_at_ms, claimed_by_pid, revision_feedback, claimed_approved_children_json
                 FROM feature_checkpoints
                 WHERE feature_id = ?1",
                params![feature_id],
                |r| {
                    let planning_revision: i64 = r.get(0)?;
                    let plan_sha256: String = r.get(1)?;
                    let status: String = r.get(2)?;
                    let decision_id: Option<String> = r.get(3)?;
                    let claim_id: Option<String> = r.get(4)?;
                    let claimed_at_ms: Option<i64> = r.get(5)?;
                    let claimed_by_pid: Option<i64> = r.get(6)?;
                    let revision_feedback: Option<String> = r.get(7)?;
                    let claimed_approved_children_json: Option<String> = r.get(8)?;
                    let claimed_approved_children = claimed_approved_children_json
                        .as_deref()
                        .and_then(|s| serde_json::from_str::<Vec<u64>>(s).ok());
                    Ok(FeatureCheckpointState {
                        planning_revision: planning_revision.max(0) as u64,
                        plan_sha256,
                        status,
                        decision_id,
                        claim_id,
                        claimed_at_ms,
                        claimed_by_pid,
                        revision_feedback,
                        claimed_approved_children,
                    })
                },
            )
            .optional()?;
        Ok(state)
    }

    /// Shared Phase-1 atomic claim for `approve_feature_plan`: validates feature state,
    /// revision, cryptographic `plan_sha256`, and non-empty `approved_child_issue_numbers`,
    /// then transitions `feature_checkpoints.status` from `pending` — or reclaims from
    /// `uncertain_approve` ONLY when `(expected_planning_revision, expected_plan_sha256,
    /// normalized approved_child_issue_numbers)` EXACTLY matches the locked approve intent —
    /// to `dispatching_approve` WITHOUT prematurely setting `plan_authorization_state = 'operator_approved'`.
    pub fn claim_feature_checkpoint_approval(
        &self,
        feature_id: &str,
        expected_planning_revision: u64,
        expected_plan_sha256: &str,
        approved_child_issue_numbers: &[u64],
        claim_id: &str,
        now_ms: i64,
    ) -> Result<ClaimedCheckpointApproval, SessionLedgerError> {
        let trimmed_claim = claim_id.trim();
        if trimmed_claim.is_empty() {
            return Err(SessionLedgerError::InvalidInput(
                "claim_id must be non-empty".into(),
            ));
        }
        if approved_child_issue_numbers.is_empty() {
            return Err(SessionLedgerError::InvalidInput(
                "approved_child_issue_numbers must not be empty".into(),
            ));
        }
        let tx = ImmediateTx::begin(&self.conn)?;
        ensure_feature_checkpoints_table_conn(&self.conn)?;
        let mut loaded = load_checkpoint_for_claim_in_tx(
            self,
            feature_id,
            expected_planning_revision,
            expected_plan_sha256,
        )?;

        let mut expected_children = loaded.pending.child_issue_numbers.clone();
        expected_children.sort_unstable();
        expected_children.dedup();
        let mut supplied_children = approved_child_issue_numbers.to_vec();
        supplied_children.sort_unstable();
        supplied_children.dedup();
        if expected_children != supplied_children {
            return Err(SessionLedgerError::PlanConflict(
                "approved_child_issue_numbers does not match server-generated pending checkpoint"
                    .into(),
            ));
        }

        // Before rejecting an existing `dispatching_*` row, transactionally promote expired
        // (`>= CHECKPOINT_DECISION_CLAIM_STALE_MS`) claims to `uncertain_*` right here so
        // same-intent retries succeed immediately without waiting for a restart while opposite
        // intents still fail closed with `409 Conflict` (`CheckpointDecisionUncertain`).
        let promoted_expired = promote_expired_dispatching_checkpoint_in_tx(
            &self.conn,
            feature_id,
            expected_planning_revision,
            &mut loaded,
            now_ms,
        )?;

        let decision_id = match loaded.status.as_str() {
            "pending" => mint_prefixed_id("cpdec")?,
            "uncertain_approve" => {
                let locked_children = match loaded
                    .claimed_approved_children_json
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(raw) => serde_json::from_str::<Vec<u64>>(raw).ok().map(|mut v| {
                        v.sort_unstable();
                        v.dedup();
                        v
                    }),
                    None => {
                        // Backwards-compatible fallback for legacy `f359c04`-era rows where
                        // `claimed_approved_children_json` was not persisted: decode expected
                        // child issue numbers from `checkpoint_json` (`expected_children`).
                        Some(expected_children.clone())
                    }
                };
                if locked_children.as_deref() != Some(supplied_children.as_slice()) {
                    if promoted_expired {
                        tx.commit()?;
                        self.bump_ui_change();
                    }
                    return Err(SessionLedgerError::CheckpointDecisionUncertain(format!(
                        "checkpoint for feature '{feature_id}' rev {expected_planning_revision} is locked in 'uncertain_approve' with a different approved_child_issue_numbers payload"
                    )));
                }
                loaded
                    .decision_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        loaded
                            .claim_id
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("legacy-{feature_id}-r{expected_planning_revision}"))
            }
            "dispatching_approve" | "dispatching_revision" => {
                return Err(SessionLedgerError::CheckpointDecisionInFlight(format!(
                    "checkpoint decision '{}' is already in flight for feature '{feature_id}'",
                    loaded.status
                )));
            }
            "uncertain_revision" => {
                if promoted_expired {
                    tx.commit()?;
                    self.bump_ui_change();
                }
                return Err(SessionLedgerError::CheckpointDecisionUncertain(format!(
                    "checkpoint for feature '{feature_id}' rev {expected_planning_revision} is locked in 'uncertain_revision'; cannot switch to approve"
                )));
            }
            other => {
                return Err(SessionLedgerError::PlanConflict(format!(
                    "no pending server-generated checkpoint exists for feature '{feature_id}' (current status: {other})"
                )));
            }
        };

        let claimed_children_json = serde_json::to_string(&supplied_children)
            .map_err(|e| SessionLedgerError::InvalidInput(e.to_string()))?;

        let current_pid = i64::from(std::process::id());
        let changed = self.conn.execute(
            "UPDATE feature_checkpoints
             SET status = 'dispatching_approve',
                 revision_feedback = NULL,
                 claimed_approved_children_json = ?4,
                 decision_id = ?7,
                 claim_id = ?2,
                 claimed_at_ms = ?3,
                 claimed_by_pid = ?8,
                 updated_at_ms = ?3
             WHERE feature_id = ?1
               AND planning_revision = ?5
               AND status = ?6",
            params![
                feature_id,
                trimmed_claim,
                now_ms,
                claimed_children_json,
                expected_planning_revision as i64,
                loaded.status,
                decision_id,
                current_pid,
            ],
        )?;
        if changed == 0 {
            return Err(SessionLedgerError::CheckpointDecisionInFlight(format!(
                "checkpoint for feature '{feature_id}' rev {expected_planning_revision} was concurrently claimed"
            )));
        }
        tx.commit()?;
        self.bump_ui_change();
        Ok(ClaimedCheckpointApproval {
            feature: loaded.feature,
            canonical_plan_sha256: loaded.pending.plan_sha256,
            approved_child_issue_numbers: loaded.pending.child_issue_numbers,
            decision_id,
            claim_id: trimmed_claim.to_string(),
        })
    }

    /// Shared Phase-1 atomic claim for `request_feature_plan_changes`: validates feature state,
    /// revision, cryptographic `plan_sha256`, and non-empty feedback, then transitions
    /// `feature_checkpoints.status` from `pending` — or reclaims from `uncertain_revision`
    /// ONLY when `(expected_planning_revision, expected_plan_sha256, trimmed feedback)` EXACTLY
    /// matches the locked revision intent — to `dispatching_revision` BEFORE signaling Temporal
    /// so concurrent `approve` and `request-changes` calls are strictly mutually exclusive.
    pub fn claim_feature_checkpoint_revision(
        &self,
        feature_id: &str,
        expected_planning_revision: u64,
        expected_plan_sha256: &str,
        feedback: &str,
        claim_id: &str,
        now_ms: i64,
    ) -> Result<ClaimedCheckpointRevision, SessionLedgerError> {
        let trimmed_claim = claim_id.trim();
        if trimmed_claim.is_empty() {
            return Err(SessionLedgerError::InvalidInput(
                "claim_id must be non-empty".into(),
            ));
        }
        let trimmed_feedback = feedback.trim();
        if trimmed_feedback.is_empty() {
            return Err(SessionLedgerError::InvalidInput(
                "feedback must be non-empty".into(),
            ));
        }
        let tx = ImmediateTx::begin(&self.conn)?;
        ensure_feature_checkpoints_table_conn(&self.conn)?;
        let mut loaded = load_checkpoint_for_claim_in_tx(
            self,
            feature_id,
            expected_planning_revision,
            expected_plan_sha256,
        )?;
        let scrubbed_feedback = scrub_secrets(trimmed_feedback);

        // Before rejecting an existing `dispatching_*` row, transactionally promote expired
        // (`>= CHECKPOINT_DECISION_CLAIM_STALE_MS`) claims to `uncertain_*` right here so
        // same-intent retries succeed immediately without waiting for a restart while opposite
        // intents still fail closed with `409 Conflict` (`CheckpointDecisionUncertain`).
        let promoted_expired = promote_expired_dispatching_checkpoint_in_tx(
            &self.conn,
            feature_id,
            expected_planning_revision,
            &mut loaded,
            now_ms,
        )?;

        let decision_id = match loaded.status.as_str() {
            "pending" => mint_prefixed_id("cpdec")?,
            "uncertain_revision" => {
                let existing_decision_id = loaded
                    .decision_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        loaded
                            .claim_id
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("legacy-{feature_id}-r{expected_planning_revision}"));

                // Check whether Dispatch A (bound to `existing_decision_id`) ALREADY reached
                // Temporal and parked on `ReplanCapExceeded`!
                if table_exists_conn(&self.conn, "human_only_blockers")? {
                    ensure_human_only_blockers_columns_conn(&self.conn)?;
                    let open_blocker: Option<String> = self
                        .conn
                        .query_row(
                            "SELECT blocker_id
                             FROM human_only_blockers
                             WHERE feature_id = ?1
                               AND planning_revision = ?2
                               AND kind = 'replan_cap_exceeded'
                               AND triggered_checkpoint_claim_id = ?3
                               AND status IN ('open', 'verifying')
                             ORDER BY created_at_ms DESC
                             LIMIT 1",
                            params![
                                feature_id,
                                expected_planning_revision as i64,
                                existing_decision_id
                            ],
                            |r| r.get(0),
                        )
                        .optional()?;
                    if let Some(open_blk_id) = open_blocker {
                        // Dispatch A ALREADY reached Temporal and parked on `ReplanCapExceeded`!
                        // Atomically finalize `uncertain_revision -> revision_requested` (preserving
                        // `decision_id = D1`) and fail closed with `409 replan_cap_exceeded` so the
                        // operator resolves the blocker instead of sending a duplicate signal.
                        self.conn.execute(
                            "UPDATE feature_checkpoints
                             SET status = 'revision_requested',
                                 decision_id = ?3,
                                 updated_at_ms = ?4
                             WHERE feature_id = ?1
                               AND planning_revision = ?2
                               AND status = 'uncertain_revision'",
                            params![
                                feature_id,
                                expected_planning_revision as i64,
                                existing_decision_id,
                                now_ms,
                            ],
                        )?;
                        tx.commit()?;
                        self.bump_ui_change();
                        return Err(SessionLedgerError::ReplanCapExceeded(format!(
                            "replan cap exceeded blocker '{open_blk_id}' is active for feature '{feature_id}' rev {expected_planning_revision}; resolve the blocker before requesting further changes"
                        )));
                    }

                    let resolved_unconsumed_blocker: Option<String> = self
                        .conn
                        .query_row(
                            "SELECT blocker_id
                             FROM human_only_blockers
                             WHERE feature_id = ?1
                               AND planning_revision = ?2
                               AND kind = 'replan_cap_exceeded'
                               AND triggered_checkpoint_claim_id = ?3
                               AND status = 'resolved'
                               AND checkpoint_restored = 0
                             ORDER BY resolved_at_ms DESC, created_at_ms DESC
                             LIMIT 1",
                            params![
                                feature_id,
                                expected_planning_revision as i64,
                                existing_decision_id
                            ],
                            |r| r.get(0),
                        )
                        .optional()?;
                    if let Some(resolved_blk_id) = resolved_unconsumed_blocker {
                        // Dispatch A ALREADY reached Temporal AND the operator ALREADY verified
                        // the cap override! Consume `resolved_blk_id` atomically and mint a BRAND
                        // NEW `decision_id` (D2 != D1) so this new dispatch can NEVER consume D1's
                        // historical blocker on finalization!
                        self.conn.execute(
                            "UPDATE human_only_blockers
                             SET checkpoint_restored = 1
                             WHERE blocker_id = ?1
                               AND feature_id = ?2
                               AND checkpoint_restored = 0",
                            params![resolved_blk_id, feature_id],
                        )?;
                        mint_prefixed_id("cpdec")?
                    } else {
                        if loaded.revision_feedback.as_deref() != Some(scrubbed_feedback.as_str()) {
                            if promoted_expired {
                                tx.commit()?;
                                self.bump_ui_change();
                            }
                            return Err(SessionLedgerError::CheckpointDecisionUncertain(format!(
                                "checkpoint for feature '{feature_id}' rev {expected_planning_revision} is locked in 'uncertain_revision' with different revision feedback"
                            )));
                        }
                        existing_decision_id
                    }
                } else {
                    if loaded.revision_feedback.as_deref() != Some(scrubbed_feedback.as_str()) {
                        if promoted_expired {
                            tx.commit()?;
                            self.bump_ui_change();
                        }
                        return Err(SessionLedgerError::CheckpointDecisionUncertain(format!(
                            "checkpoint for feature '{feature_id}' rev {expected_planning_revision} is locked in 'uncertain_revision' with different revision feedback"
                        )));
                    }
                    existing_decision_id
                }
            }
            "dispatching_approve" | "dispatching_revision" => {
                return Err(SessionLedgerError::CheckpointDecisionInFlight(format!(
                    "checkpoint decision '{}' is already in flight for feature '{feature_id}'",
                    loaded.status
                )));
            }
            "uncertain_approve" => {
                if promoted_expired {
                    tx.commit()?;
                    self.bump_ui_change();
                }
                return Err(SessionLedgerError::CheckpointDecisionUncertain(format!(
                    "checkpoint for feature '{feature_id}' rev {expected_planning_revision} is locked in 'uncertain_approve'; cannot switch to request-changes"
                )));
            }
            other => {
                return Err(SessionLedgerError::PlanConflict(format!(
                    "no pending server-generated checkpoint exists for feature '{feature_id}' (current status: {other})"
                )));
            }
        };

        let current_pid = i64::from(std::process::id());
        let changed = self.conn.execute(
            "UPDATE feature_checkpoints
             SET status = 'dispatching_revision',
                 revision_feedback = ?2,
                 claimed_approved_children_json = NULL,
                 decision_id = ?7,
                 claim_id = ?3,
                 claimed_at_ms = ?4,
                 claimed_by_pid = ?8,
                 updated_at_ms = ?4
             WHERE feature_id = ?1
               AND planning_revision = ?5
               AND status = ?6",
            params![
                feature_id,
                scrubbed_feedback,
                trimmed_claim,
                now_ms,
                expected_planning_revision as i64,
                loaded.status,
                decision_id,
                current_pid,
            ],
        )?;
        if changed == 0 {
            return Err(SessionLedgerError::CheckpointDecisionInFlight(format!(
                "checkpoint for feature '{feature_id}' rev {expected_planning_revision} was concurrently claimed"
            )));
        }
        tx.commit()?;
        self.bump_ui_change();
        Ok(ClaimedCheckpointRevision {
            feature: loaded.feature,
            canonical_plan_sha256: loaded.pending.plan_sha256,
            scrubbed_feedback,
            decision_id,
            claim_id: trimmed_claim.to_string(),
        })
    }

    /// Transition an in-flight `dispatching_approve` or `dispatching_revision` checkpoint claim
    /// into its intent-locked uncertain state (`uncertain_approve` / `uncertain_revision`) when
    /// Temporal signal dispatch returns an ambiguous error (e.g. HTTP `503`), fenced strictly by
    /// `(feature_id, expected_planning_revision, claim_id)`.
    ///
    /// Preserves `decision_id`, `claim_id`, `claimed_at_ms`, `claimed_approved_children_json`, and
    /// `revision_feedback` so ONLY an exact same-intent retry can reclaim the checkpoint, while
    /// opposite or modified decisions fail closed with `409 Conflict`.
    ///
    /// If a `ReplanCapExceeded` blocker bound to this revision's `decision_id` was ALREADY
    /// resolved before this uncertain transition ran, atomically reconciles the checkpoint
    /// directly back to `pending` and marks `human_only_blockers.checkpoint_restored = 1`!
    pub fn mark_feature_checkpoint_claim_uncertain(
        &self,
        feature_id: &str,
        expected_planning_revision: u64,
        claim_id: &str,
        now_ms: i64,
    ) -> Result<bool, SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        ensure_feature_checkpoints_table_conn(&self.conn)?;
        let matched: Option<(String, Option<String>)> = self
            .conn
            .query_row(
                "SELECT status, decision_id
                 FROM feature_checkpoints
                 WHERE feature_id = ?1
                   AND planning_revision = ?2
                   AND claim_id = ?3
                   AND status IN ('dispatching_approve', 'dispatching_revision')",
                params![feature_id, expected_planning_revision as i64, claim_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((prev_status, decision_id)) = matched else {
            tx.commit()?;
            return Ok(false);
        };
        let next_status = if prev_status == "dispatching_approve" {
            "uncertain_approve"
        } else {
            "uncertain_revision"
        };
        let changed = self.conn.execute(
            "UPDATE feature_checkpoints
             SET status = ?4,
                 updated_at_ms = ?5
             WHERE feature_id = ?1
               AND planning_revision = ?2
               AND claim_id = ?3
               AND status = ?6",
            params![
                feature_id,
                expected_planning_revision as i64,
                claim_id,
                next_status,
                now_ms,
                prev_status,
            ],
        )?;
        if changed > 0 && next_status == "uncertain_revision" {
            reconcile_resolved_replan_cap_blocker_in_tx(
                &self.conn,
                feature_id,
                expected_planning_revision,
                decision_id.as_deref(),
                now_ms,
            )?;
        }
        tx.commit()?;
        if changed > 0 {
            self.bump_ui_change();
        }
        Ok(changed > 0)
    }

    /// Phase-2 finalization for `approve_feature_plan`: ONLY called AFTER Temporal confirms
    /// signal delivery (or in ledger-only mode). Atomically transitions `dispatching_approve -> approved`
    /// and sets `feature_requests.plan_authorization_state = 'operator_approved'`.
    pub fn finalize_feature_checkpoint_approval(
        &self,
        feature_id: &str,
        expected_planning_revision: u64,
        expected_plan_sha256: &str,
        approved_child_issue_numbers: &[u64],
        claim_id: &str,
        now_ms: i64,
    ) -> Result<(FeatureSummaryDto, Vec<u64>), SessionLedgerError> {
        let trimmed_sha = expected_plan_sha256.trim();
        if trimmed_sha.is_empty() {
            return Err(SessionLedgerError::InvalidInput(
                "expected_plan_sha256 must be non-empty".into(),
            ));
        }
        let tx = ImmediateTx::begin(&self.conn)?;
        ensure_feature_checkpoints_table_conn(&self.conn)?;
        let existing = self
            .get_feature_request(feature_id)?
            .ok_or_else(|| SessionLedgerError::NotFound(feature_id.to_string()))?;

        let cp_changed = self.conn.execute(
            "UPDATE feature_checkpoints
             SET status = 'approved',
                 updated_at_ms = ?2
             WHERE feature_id = ?1
               AND planning_revision = ?3
               AND claim_id = ?4
               AND status = 'dispatching_approve'",
            params![
                feature_id,
                now_ms,
                expected_planning_revision as i64,
                claim_id,
            ],
        )?;

        if cp_changed == 0 {
            // Fast-worker race safety: if WorkItemWorkflow already processed `approve_feature_plan`
            // and synced `operator_approved` for this exact `(planning_revision, plan_sha256)`,
            // return the committed state cleanly instead of a spurious 409!
            if existing.plan_authorization_state == ConsolePlanAuthorizationState::OperatorApproved
                && existing.planning_revision == expected_planning_revision
                && existing
                    .authorized_plan_sha256
                    .as_deref()
                    .is_some_and(|sha| sha.trim().eq_ignore_ascii_case(trimmed_sha))
            {
                tx.commit()?;
                return Ok((existing, approved_child_issue_numbers.to_vec()));
            }
            return Err(SessionLedgerError::PlanConflict(format!(
                "checkpoint approval claim '{claim_id}' for feature '{feature_id}' rev {expected_planning_revision} is no longer active"
            )));
        }

        let feat_changed = self.conn.execute(
            "UPDATE feature_requests
             SET plan_authorization_state = 'operator_approved',
                 authorized_plan_sha256 = ?2,
                 updated_at_ms = ?3
             WHERE feature_id = ?1
               AND planning_revision = ?4
               AND (
                   plan_authorization_state = 'awaiting_operator'
                   OR (
                       plan_authorization_state = 'operator_approved'
                       AND lower(COALESCE(authorized_plan_sha256, '')) = lower(?2)
                   )
               )",
            params![
                feature_id,
                trimmed_sha,
                now_ms,
                expected_planning_revision as i64,
            ],
        )?;
        if feat_changed == 0 {
            return Err(SessionLedgerError::PlanConflict(
                "feature planning_revision or authorization state changed concurrently".into(),
            ));
        }
        tx.commit()?;
        self.bump_ui_change();
        let updated = self
            .get_feature_request(feature_id)?
            .ok_or_else(|| SessionLedgerError::NotFound(feature_id.to_string()))?;
        Ok((updated, approved_child_issue_numbers.to_vec()))
    }

    /// Phase-2 finalization for `request_feature_plan_changes`: ONLY called AFTER Temporal
    /// confirms signal delivery (or in ledger-only mode). Atomically transitions
    /// `dispatching_revision -> revision_requested` (preserving `claim_id` for claim-bound
    /// `ReplanCapExceeded` blocker attribution) without clobbering rev N+1 if the workflow
    /// already synced a newer revision.
    pub fn finalize_feature_checkpoint_revision(
        &self,
        feature_id: &str,
        expected_planning_revision: u64,
        expected_plan_sha256: &str,
        feedback: &str,
        claim_id: &str,
        now_ms: i64,
    ) -> Result<bool, SessionLedgerError> {
        let trimmed_feedback = feedback.trim();
        if trimmed_feedback.is_empty() {
            return Err(SessionLedgerError::InvalidInput(
                "feedback must be non-empty".into(),
            ));
        }
        if expected_plan_sha256.trim().is_empty() {
            return Err(SessionLedgerError::InvalidInput(
                "expected_plan_sha256 must be non-empty".into(),
            ));
        }
        let tx = ImmediateTx::begin(&self.conn)?;
        ensure_feature_checkpoints_table_conn(&self.conn)?;
        let existing = self
            .get_feature_request(feature_id)?
            .ok_or_else(|| SessionLedgerError::NotFound(feature_id.to_string()))?;

        // If WorkItemWorkflow already processed the change-request signal and synced rev N+1
        // before this post-signal ledger update ran, do NOT clobber the newer checkpoint!
        if existing.planning_revision > expected_planning_revision {
            tx.commit()?;
            return Ok(false);
        }

        let decision_id: Option<String> = self
            .conn
            .query_row(
                "SELECT decision_id
                 FROM feature_checkpoints
                 WHERE feature_id = ?1
                   AND planning_revision = ?2
                   AND claim_id = ?3
                   AND status = 'dispatching_revision'",
                params![feature_id, expected_planning_revision as i64, claim_id],
                |r| r.get(0),
            )
            .optional()?
            .flatten();

        let scrubbed_feedback = scrub_secrets(trimmed_feedback);
        let changed = self.conn.execute(
            "UPDATE feature_checkpoints
             SET status = 'revision_requested',
                 revision_feedback = ?2,
                 updated_at_ms = ?3
             WHERE feature_id = ?1
               AND planning_revision = ?4
               AND claim_id = ?5
               AND status = 'dispatching_revision'",
            params![
                feature_id,
                scrubbed_feedback,
                now_ms,
                expected_planning_revision as i64,
                claim_id,
            ],
        )?;
        if changed == 0 {
            let current_rev: Option<i64> = self
                .conn
                .query_row(
                    "SELECT planning_revision FROM feature_checkpoints WHERE feature_id = ?1",
                    params![feature_id],
                    |r| r.get(0),
                )
                .optional()?;
            if current_rev.is_some_and(|rev| rev > expected_planning_revision as i64) {
                tx.commit()?;
                return Ok(false);
            }
            return Err(SessionLedgerError::PlanConflict(format!(
                "checkpoint revision claim '{claim_id}' for feature '{feature_id}' rev {expected_planning_revision} is no longer active"
            )));
        }
        // If a `ReplanCapExceeded` blocker bound to this decision was ALREADY resolved while the
        // dispatch was still in-flight, immediately reconcile the checkpoint back to `pending` and
        // mark `human_only_blockers.checkpoint_restored = 1` atomically in the same transaction!
        reconcile_resolved_replan_cap_blocker_in_tx(
            &self.conn,
            feature_id,
            expected_planning_revision,
            decision_id.as_deref(),
            now_ms,
        )?;
        tx.commit()?;
        self.bump_ui_change();
        Ok(true)
    }

    /// Single-shot, decision-bound restoration of a `revision_requested` / `uncertain_revision`
    /// checkpoint on `(feature_id, planning_revision)` back to `pending` when a verified
    /// `ReplanCapExceeded` blocker is authoritatively resolved.
    ///
    /// Strictly requires `blocker.kind == 'replan_cap_exceeded'`, `blocker.status == 'resolved'`,
    /// `blocker.resolved_at_ms IS NOT NULL`, `blocker.checkpoint_restored == 0`,
    /// `feature_checkpoints.status IN ('revision_requested', 'uncertain_revision')`, AND
    /// `feature_checkpoints.decision_id == blocker.triggered_checkpoint_claim_id`.
    /// Calling while the blocker is `'open'` or `'verifying'`, or on any stale replay / newer
    /// decision with a new `decision_id`, is a guaranteed NO-OP.
    pub fn restore_feature_checkpoint_pending_for_blocker(
        &self,
        feature_id: &str,
        planning_revision: u64,
        blocker_id: &str,
        now_ms: i64,
    ) -> Result<bool, SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let restored = restore_checkpoint_pending_for_blocker_in_tx(
            &self.conn,
            feature_id,
            planning_revision,
            blocker_id,
            now_ms,
        )?;
        tx.commit()?;
        if restored {
            self.bump_ui_change();
        }
        Ok(restored)
    }

    /// Process-safe startup crash-recovery: transition leftover `dispatching_approve` /
    /// `dispatching_revision` checkpoint claims into intent-locked `uncertain_approve` /
    /// `uncertain_revision` (and reconcile any already-resolved `ReplanCapExceeded` blocker bound
    /// to a recovered revision decision) ONLY when EITHER:
    /// (a) the claim is stale (`now_ms - claimed_at_ms >= CHECKPOINT_DECISION_CLAIM_STALE_MS`), OR
    /// (b) the claiming process PID (`claimed_by_pid`) is demonstrably dead (`kill(pid, 0) == ESRCH`).
    ///
    /// Fresh (`< 60s`) claims held by a LIVE sibling process (e.g. `tsf-ingress` dispatching while
    /// `tsf console helper` initializes `UiConsoleState`) or legacy rows without a PID (`None`)
    /// are NEVER preempted!
    pub fn recover_in_flight_checkpoint_decision_claims_on_startup(
        &self,
        now_ms: i64,
    ) -> Result<usize, SessionLedgerError> {
        self.recover_checkpoint_decision_claims_inner(now_ms)
    }

    /// Periodic crash-recovery: transition any `dispatching_approve` or
    /// `dispatching_revision` checkpoint claims that are older than
    /// [`CHECKPOINT_DECISION_CLAIM_STALE_MS`] OR whose claiming process PID is demonstrably dead
    /// into intent-locked `uncertain_approve` / `uncertain_revision` (NEVER back to `pending`
    /// without authoritative Temporal query proof or an already-resolved bound `ReplanCapExceeded`
    /// blocker).
    pub fn recover_stale_checkpoint_decision_claims(
        &self,
        now_ms: i64,
    ) -> Result<usize, SessionLedgerError> {
        self.recover_checkpoint_decision_claims_inner(now_ms)
    }

    fn recover_checkpoint_decision_claims_inner(
        &self,
        now_ms: i64,
    ) -> Result<usize, SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let table_exists: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'feature_checkpoints')",
            [],
            |r| Ok(r.get::<_, i64>(0)? != 0),
        )?;
        if !table_exists {
            tx.commit()?;
            return Ok(0);
        }
        ensure_feature_checkpoints_table_conn(&self.conn)?;

        struct DispatchingRow {
            feature_id: String,
            planning_revision: u64,
            status: String,
            decision_id: Option<String>,
            claimed_at_ms: Option<i64>,
            claimed_by_pid: Option<i64>,
        }

        let mut candidates: Vec<DispatchingRow> = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT feature_id, planning_revision, status, decision_id, claimed_at_ms, claimed_by_pid
                 FROM feature_checkpoints
                 WHERE status IN ('dispatching_approve', 'dispatching_revision')",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(DispatchingRow {
                    feature_id: r.get(0)?,
                    planning_revision: r.get::<_, i64>(1)?.max(0) as u64,
                    status: r.get(2)?,
                    decision_id: r.get(3)?,
                    claimed_at_ms: r.get(4)?,
                    claimed_by_pid: r.get(5)?,
                })
            })?;
            for row in rows {
                let row = row?;
                let is_stale = row
                    .claimed_at_ms
                    .is_none_or(|ts| now_ms.saturating_sub(ts) >= CHECKPOINT_DECISION_CLAIM_STALE_MS);
                if is_stale || is_pid_demonstrably_dead(row.claimed_by_pid) {
                    candidates.push(row);
                }
            }
        }

        let mut recovered = 0_usize;
        for row in &candidates {
            let next_status = if row.status == "dispatching_approve" {
                "uncertain_approve"
            } else {
                "uncertain_revision"
            };
            let changed = self.conn.execute(
                "UPDATE feature_checkpoints
                 SET status = ?3,
                     updated_at_ms = ?4
                 WHERE feature_id = ?1
                   AND planning_revision = ?2
                   AND status = ?5",
                params![
                    row.feature_id,
                    row.planning_revision as i64,
                    next_status,
                    now_ms,
                    row.status,
                ],
            )?;
            if changed > 0 {
                recovered += changed;
                if next_status == "uncertain_revision" {
                    reconcile_resolved_replan_cap_blocker_in_tx(
                        &self.conn,
                        &row.feature_id,
                        row.planning_revision,
                        row.decision_id.as_deref(),
                        now_ms,
                    )?;
                }
            }
        }

        tx.commit()?;
        if recovered > 0 {
            self.bump_ui_change();
        }
        Ok(recovered)
    }

    /// Authorize a Feature Request plan bound strictly to a server-generated pending checkpoint's
    /// `(planning_revision, plan_sha256, approved_child_issue_numbers)` (single-step ledger helper
    /// built on the shared claim + finalize state machine).
    pub fn approve_feature_plan(
        &self,
        feature_id: &str,
        expected_planning_revision: u64,
        expected_plan_sha256: &str,
        approved_child_issue_numbers: &[u64],
        now_ms: i64,
    ) -> Result<(FeatureSummaryDto, Vec<u64>), SessionLedgerError> {
        let claim_id = mint_prefixed_id("cpapp")?;
        let claimed = self.claim_feature_checkpoint_approval(
            feature_id,
            expected_planning_revision,
            expected_plan_sha256,
            approved_child_issue_numbers,
            &claim_id,
            now_ms,
        )?;
        self.finalize_feature_checkpoint_approval(
            feature_id,
            expected_planning_revision,
            &claimed.canonical_plan_sha256,
            &claimed.approved_child_issue_numbers,
            &claimed.claim_id,
            now_ms,
        )
    }

    /// Atomically mark a pending server-generated checkpoint as `revision_requested`
    /// (single-step ledger helper built on the shared claim + finalize state machine).
    ///
    /// - Rejects stale approvals of `(expected_planning_revision, expected_plan_sha256)` immediately
    ///   without prematurely incrementing `feature_requests.planning_revision` (owned by `WorkItemWorkflow`).
    /// - If the workflow has already processed the signal and synced a newer revision
    ///   (`existing.planning_revision > expected_planning_revision`), leaves the newer revision
    ///   untouched and returns `Ok(false)`.
    pub fn mark_feature_checkpoint_revision_requested(
        &self,
        feature_id: &str,
        expected_planning_revision: u64,
        expected_plan_sha256: &str,
        feedback: &str,
        now_ms: i64,
    ) -> Result<bool, SessionLedgerError> {
        if let Some(existing) = self.get_feature_request(feature_id)?
            && existing.planning_revision > expected_planning_revision
        {
            return Ok(false);
        }
        let claim_id = mint_prefixed_id("cprev")?;
        let claimed = self.claim_feature_checkpoint_revision(
            feature_id,
            expected_planning_revision,
            expected_plan_sha256,
            feedback,
            &claim_id,
            now_ms,
        )?;
        self.finalize_feature_checkpoint_revision(
            feature_id,
            expected_planning_revision,
            &claimed.canonical_plan_sha256,
            &claimed.scrubbed_feedback,
            &claimed.claim_id,
            now_ms,
        )
    }

    pub fn create_human_only_blocker(
        &self,
        p: &CreateHumanOnlyBlockerParams,
    ) -> Result<HumanOnlyBlockerDto, SessionLedgerError> {
        let blocker_id = mint_prefixed_id("blk")?;
        let scrubbed_verification = scrub_json_value(&p.verification);
        let verification_json = serde_json::to_string(&scrubbed_verification)
            .map_err(|e| SessionLedgerError::InvalidInput(e.to_string()))?;
        let summary = scrub_secrets(&p.summary);
        let required_action = scrub_secrets(&p.required_action);
        let tx = ImmediateTx::begin(&self.conn)?;
        ensure_human_only_blockers_columns_conn(&self.conn)?;
        let triggered_checkpoint_claim_id: Option<String> =
            if p.kind == ConsoleHumanOnlyBlockerKind::ReplanCapExceeded {
                let cp_exists: bool = self.conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'feature_checkpoints')",
                    [],
                    |r| Ok(r.get::<_, i64>(0)? != 0),
                )?;
                if cp_exists {
                    ensure_feature_checkpoints_table_conn(&self.conn)?;
                    self.conn
                        .query_row(
                            "SELECT COALESCE(NULLIF(trim(decision_id), ''), NULLIF(trim(claim_id), ''))
                             FROM feature_checkpoints
                             WHERE feature_id = ?1
                               AND planning_revision = ?2
                               AND status IN ('dispatching_revision', 'revision_requested', 'uncertain_revision')",
                            params![p.feature_id, p.planning_revision as i64],
                            |r| r.get::<_, Option<String>>(0),
                        )
                        .optional()?
                        .flatten()
                        .filter(|c| !c.trim().is_empty())
                } else {
                    None
                }
            } else {
                None
            };
        self.conn.execute(
            "INSERT INTO human_only_blockers (
                blocker_id, feature_id, workitem_id, kind, summary, required_action,
                verification_json, planning_revision, status, resolved_by_principal,
                created_at_ms, resolved_at_ms, triggered_checkpoint_claim_id, checkpoint_restored
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'open', NULL, ?9, NULL, ?10, 0)",
            params![
                blocker_id,
                p.feature_id,
                p.workitem_id,
                p.kind.as_db_str(),
                summary,
                required_action,
                verification_json,
                p.planning_revision as i64,
                p.now_ms,
                triggered_checkpoint_claim_id,
            ],
        )?;
        tx.commit()?;
        self.bump_ui_change();
        let verification =
            serde_json::from_str(&verification_json).unwrap_or_else(|_| json!({}));
        Ok(HumanOnlyBlockerDto {
            blocker_id,
            feature_id: p.feature_id.clone(),
            workitem_id: p.workitem_id.clone(),
            kind: p.kind,
            summary,
            required_action,
            verification,
            planning_revision: p.planning_revision,
            status: ConsoleHumanOnlyBlockerStatus::Open,
            host_privileged: p.kind.is_host_privileged(),
            resolved_by_principal: None,
            created_at_ms: p.now_ms,
            resolved_at_ms: None,
        })
    }

    pub fn get_human_only_blocker(
        &self,
        blocker_id: &str,
    ) -> Result<Option<HumanOnlyBlockerDto>, SessionLedgerError> {
        self.conn
            .query_row(
                "SELECT blocker_id, feature_id, workitem_id, kind, summary, required_action,
                        verification_json, planning_revision, status, resolved_by_principal,
                        created_at_ms, resolved_at_ms
                 FROM human_only_blockers
                 WHERE blocker_id = ?1",
                params![blocker_id],
                row_to_blocker_dto,
            )
            .optional()
            .map_err(SessionLedgerError::from)
    }

    pub fn list_feature_blockers(
        &self,
        feature_id: &str,
    ) -> Result<Vec<HumanOnlyBlockerDto>, SessionLedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT blocker_id, feature_id, workitem_id, kind, summary, required_action,
                    verification_json, planning_revision, status, resolved_by_principal,
                    created_at_ms, resolved_at_ms
             FROM human_only_blockers
             WHERE feature_id = ?1
             ORDER BY created_at_ms DESC",
        )?;
        let rows = stmt.query_map(params![feature_id], row_to_blocker_dto)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn resolve_human_only_blocker(
        &self,
        feature_id: &str,
        blocker_id: &str,
        resolved_by_principal: &str,
        verification_evidence: &str,
        now_ms: i64,
    ) -> Result<HumanOnlyBlockerDto, SessionLedgerError> {
        self.resolve_human_only_blocker_inner(
            feature_id,
            blocker_id,
            resolved_by_principal,
            verification_evidence,
            now_ms,
            false,
        )
    }

    /// Console HTTP ledger-only blocker resolution: identical to [`Self::resolve_human_only_blocker`]
    /// except that for `ReplanCapExceeded` blockers it first atomically rejects with
    /// [`SessionLedgerError::CheckpointDecisionInFlight`] (`409 checkpoint_decision_in_flight`) if
    /// the matching `(feature_id, planning_revision)` checkpoint has a live in-flight
    /// `dispatching_revision` claim (after promoting any expired/dead claim).
    pub fn resolve_human_only_blocker_for_console_http(
        &self,
        feature_id: &str,
        blocker_id: &str,
        resolved_by_principal: &str,
        verification_evidence: &str,
        now_ms: i64,
    ) -> Result<HumanOnlyBlockerDto, SessionLedgerError> {
        self.resolve_human_only_blocker_inner(
            feature_id,
            blocker_id,
            resolved_by_principal,
            verification_evidence,
            now_ms,
            true,
        )
    }

    fn resolve_human_only_blocker_inner(
        &self,
        feature_id: &str,
        blocker_id: &str,
        resolved_by_principal: &str,
        verification_evidence: &str,
        now_ms: i64,
        reject_if_revision_in_flight: bool,
    ) -> Result<HumanOnlyBlockerDto, SessionLedgerError> {
        if verification_evidence.trim().is_empty() {
            return Err(SessionLedgerError::BlockerVerificationFailed(
                "cannot resolve human-only blocker without verified completion evidence".into(),
            ));
        }
        let tx = ImmediateTx::begin(&self.conn)?;
        let existing = self
            .get_human_only_blocker(blocker_id)?
            .filter(|b| b.feature_id == feature_id)
            .ok_or_else(|| SessionLedgerError::NotFound(blocker_id.to_string()))?;
        if !matches!(
            existing.status,
            ConsoleHumanOnlyBlockerStatus::Open | ConsoleHumanOnlyBlockerStatus::Verifying
        ) {
            return Err(SessionLedgerError::BlockerVerificationFailed(format!(
                "blocker '{blocker_id}' is already {:?}",
                existing.status
            )));
        }
        if reject_if_revision_in_flight
            && existing.kind == ConsoleHumanOnlyBlockerKind::ReplanCapExceeded
        {
            reject_if_replan_cap_revision_dispatch_in_flight_in_tx(
                &self.conn,
                feature_id,
                existing.planning_revision,
                now_ms,
            )?;
        }
        let requirement: VerificationRequirement =
            serde_json::from_value(existing.verification.clone()).map_err(|err| {
                SessionLedgerError::BlockerVerificationFailed(format!(
                    "stored blocker verification requirement is invalid: {err}"
                ))
            })?;
        requirement
            .validate()
            .map_err(SessionLedgerError::BlockerVerificationFailed)?;

        let changed = self.conn.execute(
            "UPDATE human_only_blockers
             SET status = 'resolved',
                 resolved_by_principal = ?3,
                 resolved_at_ms = ?4
             WHERE blocker_id = ?1 AND feature_id = ?2 AND status IN ('open','verifying')",
            params![blocker_id, feature_id, resolved_by_principal, now_ms],
        )?;
        if changed == 0 {
            return Err(SessionLedgerError::BlockerVerificationFailed(format!(
                "blocker '{blocker_id}' changed state concurrently"
            )));
        }
        // When a `ReplanCapExceeded` blocker is deterministically verified and resolved,
        // perform a single-shot, claim-bound restoration of the originating
        // `revision_requested` / `uncertain_revision` checkpoint back to `pending`.
        // If HTTP already restored this blocker (`checkpoint_restored == 1`) or a newer
        // decision acquired a new `decision_id`, this is a guaranteed NO-OP.
        if existing.kind == ConsoleHumanOnlyBlockerKind::ReplanCapExceeded {
            restore_checkpoint_pending_for_blocker_in_tx(
                &self.conn,
                feature_id,
                existing.planning_revision,
                blocker_id,
                now_ms,
            )?;
        }
        tx.commit()?;
        self.bump_ui_change();
        self.get_human_only_blocker(blocker_id)?
            .ok_or_else(|| SessionLedgerError::NotFound(blocker_id.to_string()))
    }

    /// Transition an open human-only blocker into `verifying` when a live Temporal workflow has
    /// been signaled to perform authoritative worker-side `VerificationRequirement` checking.
    pub fn mark_human_only_blocker_verifying(
        &self,
        feature_id: &str,
        blocker_id: &str,
        resolved_by_principal: &str,
        verification_evidence: &str,
    ) -> Result<HumanOnlyBlockerDto, SessionLedgerError> {
        if verification_evidence.trim().is_empty() {
            return Err(SessionLedgerError::BlockerVerificationFailed(
                "cannot verify human-only blocker without completion evidence".into(),
            ));
        }
        let tx = ImmediateTx::begin(&self.conn)?;
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS blocker_verifying_claims (
                blocker_id TEXT PRIMARY KEY,
                claimed_at_ms INTEGER NOT NULL
             );",
        )?;
        let existing = self
            .get_human_only_blocker(blocker_id)?
            .filter(|b| b.feature_id == feature_id)
            .ok_or_else(|| SessionLedgerError::NotFound(blocker_id.to_string()))?;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
        const VERIFYING_CLAIM_STALE_MS: i64 = 60_000;
        let can_reclaim_stale_verifying =
            if existing.status == ConsoleHumanOnlyBlockerStatus::Verifying {
                let claimed_at: Option<i64> = self
                    .conn
                    .query_row(
                        "SELECT claimed_at_ms FROM blocker_verifying_claims WHERE blocker_id = ?1",
                        params![blocker_id],
                        |r| r.get(0),
                    )
                    .optional()?;
                claimed_at.is_some_and(|ts| now_ms.saturating_sub(ts) >= VERIFYING_CLAIM_STALE_MS)
            } else {
                false
            };
        if existing.status != ConsoleHumanOnlyBlockerStatus::Open && !can_reclaim_stale_verifying {
            return Err(SessionLedgerError::Conflict(format!(
                "blocker '{blocker_id}' is already {:?}",
                existing.status
            )));
        }
        if existing.kind == ConsoleHumanOnlyBlockerKind::ReplanCapExceeded {
            reject_if_replan_cap_revision_dispatch_in_flight_in_tx(
                &self.conn,
                feature_id,
                existing.planning_revision,
                now_ms,
            )?;
        }
        let requirement: VerificationRequirement =
            serde_json::from_value(existing.verification.clone()).map_err(|err| {
                SessionLedgerError::BlockerVerificationFailed(format!(
                    "stored blocker verification requirement is invalid: {err}"
                ))
            })?;
        requirement
            .validate()
            .map_err(SessionLedgerError::BlockerVerificationFailed)?;

        let changed = if can_reclaim_stale_verifying {
            self.conn.execute(
                "UPDATE human_only_blockers
                 SET status = 'verifying',
                     resolved_by_principal = ?3
                 WHERE blocker_id = ?1 AND feature_id = ?2 AND status = 'verifying'",
                params![blocker_id, feature_id, resolved_by_principal],
            )?
        } else {
            self.conn.execute(
                "UPDATE human_only_blockers
                 SET status = 'verifying',
                     resolved_by_principal = ?3
                 WHERE blocker_id = ?1 AND feature_id = ?2 AND status = 'open'",
                params![blocker_id, feature_id, resolved_by_principal],
            )?
        };
        if changed == 0 {
            return Err(SessionLedgerError::Conflict(format!(
                "blocker '{blocker_id}' is already verifying or resolved"
            )));
        }
        self.conn.execute(
            "INSERT INTO blocker_verifying_claims (blocker_id, claimed_at_ms)
             VALUES (?1, ?2)
             ON CONFLICT(blocker_id) DO UPDATE SET claimed_at_ms = excluded.claimed_at_ms",
            params![blocker_id, now_ms],
        )?;
        tx.commit()?;
        self.bump_ui_change();
        self.get_human_only_blocker(blocker_id)?
            .ok_or_else(|| SessionLedgerError::NotFound(blocker_id.to_string()))
    }

    /// Outcome of attempting to acquire durable dispatch ownership for a newly claimed feature.
    /// Keeps the original `feature_id` and `workitem_id` intact across retries so ambiguous
    /// Temporal starts never spawn duplicate workflows or GitHub parent issues (#3).
    pub fn claim_feature_dispatch(
        &self,
        feature_id: &str,
        now_ms: i64,
    ) -> Result<FeatureDispatchClaimState, SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS feature_dispatch_claims (
                feature_id TEXT PRIMARY KEY,
                state TEXT NOT NULL,
                claim_generation INTEGER NOT NULL DEFAULT 1,
                updated_at_ms INTEGER NOT NULL
             );",
        )?;
        // Upgrade existing table cleanly if created without `claim_generation`.
        let _ = self.conn.execute(
            "ALTER TABLE feature_dispatch_claims ADD COLUMN claim_generation INTEGER NOT NULL DEFAULT 1",
            [],
        );
        const STALE_PROVISIONING_MS: i64 = 30_000;
        let existing: Option<(String, i64, i64)> = self
            .conn
            .query_row(
                "SELECT state, claim_generation, updated_at_ms FROM feature_dispatch_claims WHERE feature_id = ?1",
                params![feature_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        match existing {
            Some((state, _, _)) if state == "dispatched" => {
                Ok(FeatureDispatchClaimState::AlreadyDispatched)
            }
            Some((state, _, updated_at_ms))
                if state == "provisioning"
                    && now_ms.saturating_sub(updated_at_ms) < STALE_PROVISIONING_MS =>
            {
                Ok(FeatureDispatchClaimState::ActiveProvisioning)
            }
            other => {
                let next_gen = other.map(|(_, g, _)| g.saturating_add(1)).unwrap_or(1);
                self.conn.execute(
                    "INSERT INTO feature_dispatch_claims (feature_id, state, claim_generation, updated_at_ms)
                     VALUES (?1, 'provisioning', ?2, ?3)
                     ON CONFLICT(feature_id) DO UPDATE SET
                        state = 'provisioning',
                        claim_generation = excluded.claim_generation,
                        updated_at_ms = excluded.updated_at_ms",
                    params![feature_id, next_gen, now_ms],
                )?;
                tx.commit()?;
                Ok(FeatureDispatchClaimState::Claimed {
                    claim_generation: next_gen,
                })
            }
        }
    }

    /// Record final dispatch outcome (`'dispatched'` or `'retry_needed'`) fenced on
    /// `claim_generation` so an expired claimant can NEVER overwrite a newer claimant's state (#3).
    pub fn set_feature_dispatch_state(
        &self,
        feature_id: &str,
        claim_generation: i64,
        state: &str,
        now_ms: i64,
    ) -> Result<bool, SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS feature_dispatch_claims (
                feature_id TEXT PRIMARY KEY,
                state TEXT NOT NULL,
                claim_generation INTEGER NOT NULL DEFAULT 1,
                updated_at_ms INTEGER NOT NULL
             );",
        )?;
        let changed = self.conn.execute(
            "UPDATE feature_dispatch_claims
             SET state = ?3,
                 updated_at_ms = ?4
             WHERE feature_id = ?1 AND claim_generation = ?2",
            params![feature_id, claim_generation, state, now_ms],
        )?;
        tx.commit()?;
        Ok(changed > 0)
    }

    /// Revert a `verifying` human-only blocker back to `open` when authoritative worker-side
    /// verification fails, allowing the operator to fix the issue and retry cleanly.
    pub fn reopen_human_only_blocker_after_failed_verification(
        &self,
        feature_id: &str,
        blocker_id: &str,
    ) -> Result<Option<HumanOnlyBlockerDto>, SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let changed = self.conn.execute(
            "UPDATE human_only_blockers
             SET status = 'open',
                 resolved_by_principal = NULL,
                 resolved_at_ms = NULL
             WHERE blocker_id = ?1 AND feature_id = ?2 AND status = 'verifying'",
            params![blocker_id, feature_id],
        )?;
        tx.commit()?;
        if changed > 0 {
            self.bump_ui_change();
        }
        self.get_human_only_blocker(blocker_id)
    }

    // -----------------------------------------------------------------------
    // Read queries for GET /api/v1/watches and GET /api/v1/releases
    // -----------------------------------------------------------------------

    pub fn list_upstream_watch_cursors(
        &self,
        project_filter: Option<&str>,
    ) -> Result<Vec<UpstreamWatchCursorRow>, LedgerError> {
        let mut sql = String::from(
            "SELECT project_id, repo, schedule_name, source_fingerprint, baseline_release_id,
                    last_seen_version, last_assessed_version, etag, last_modified,
                    last_checked_at_ms, last_success_at_ms, consecutive_errors,
                    backoff_until_ms, updated_at_ms
             FROM upstream_watch_cursors",
        );
        let mut binds: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(p) = project_filter {
            sql.push_str(" WHERE project_id = ?");
            binds.push(p.to_string().into());
        }
        sql.push_str(" ORDER BY updated_at_ms DESC, project_id ASC, schedule_name ASC");
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(binds), |r| {
            Ok(UpstreamWatchCursorRow {
                project_id: r.get(0)?,
                repo: r.get(1)?,
                schedule_name: r.get(2)?,
                source_fingerprint: r.get(3)?,
                baseline_release_id: r.get(4)?,
                last_seen_version: r.get(5)?,
                last_assessed_version: r.get(6)?,
                etag: r.get(7)?,
                last_modified: r.get(8)?,
                last_checked_at_ms: r.get(9)?,
                last_success_at_ms: r.get(10)?,
                consecutive_errors: r.get(11)?,
                backoff_until_ms: r.get(12)?,
                updated_at_ms: r.get(13)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_upstream_watch_assessments(
        &self,
        project_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<UpstreamWatchAssessmentRow>, LedgerError> {
        let mut sql = String::from(
            "SELECT assessment_id, project_id, repo, schedule_name, source_fingerprint,
                    release_identity, observed_version, covered_releases_json, evidence_sha256,
                    evidence_path, base_sha, status, run_ulid, verdict_json, issue_number,
                    attempts, updated_at_ms
             FROM upstream_watch_assessments",
        );
        let mut binds: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(p) = project_filter {
            sql.push_str(" WHERE project_id = ?");
            binds.push(p.to_string().into());
        }
        sql.push_str(" ORDER BY updated_at_ms DESC LIMIT ?");
        binds.push((limit.clamp(1, 200) as i64).into());
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(binds), |r| {
            Ok(UpstreamWatchAssessmentRow {
                assessment_id: r.get(0)?,
                project_id: r.get(1)?,
                repo: r.get(2)?,
                schedule_name: r.get(3)?,
                source_fingerprint: r.get(4)?,
                release_identity: r.get(5)?,
                observed_version: r.get(6)?,
                covered_releases_json: r.get(7)?,
                evidence_sha256: r.get(8)?,
                evidence_path: r.get(9)?,
                base_sha: r.get(10)?,
                status: r.get(11)?,
                run_ulid: r.get(12)?,
                verdict_json: r.get(13)?,
                issue_number: r.get(14)?,
                attempts: r.get(15)?,
                updated_at_ms: r.get(16)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list_release_staging_records_filtered(
        &self,
        project_filter: Option<&str>,
        version_filter: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ReleaseStagingRecordRow>, LedgerError> {
        let mut sql = String::from(
            "SELECT candidate_id, project_id, version, generation, source_sha,
                    private_pr_number, private_pr_head_sha, public_pr_number,
                    public_head_sha, public_tree_sha, build_number, asc_build_id,
                    state, updated_at_ms
             FROM release_staging_records
             WHERE 1 = 1",
        );
        let mut binds: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(p) = project_filter {
            sql.push_str(" AND project_id = ?");
            binds.push(p.to_string().into());
        }
        if let Some(v) = version_filter {
            sql.push_str(" AND version = ?");
            binds.push(v.to_string().into());
        }
        sql.push_str(" ORDER BY updated_at_ms DESC, generation DESC LIMIT ?");
        binds.push((limit.clamp(1, 200) as i64).into());
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params_from_iter(binds), |r| {
            Ok(ReleaseStagingRecordRow {
                candidate_id: r.get(0)?,
                project_id: r.get(1)?,
                version: r.get(2)?,
                generation: r.get(3)?,
                source_sha: r.get(4)?,
                private_pr_number: r.get(5)?,
                private_pr_head_sha: r.get(6)?,
                public_pr_number: r.get(7)?,
                public_head_sha: r.get(8)?,
                public_tree_sha: r.get(9)?,
                build_number: r.get(10)?,
                asc_build_id: r.get(11)?,
                state: r.get(12)?,
                updated_at_ms: r.get(13)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Run `PRAGMA integrity_check` and `PRAGMA foreign_key_check` returning diagnostic errors if any.
    pub fn check_integrity_and_foreign_keys(&self) -> Result<(String, Vec<String>), LedgerError> {
        let integrity: String = self
            .conn
            .query_row("PRAGMA integrity_check;", [], |r| r.get(0))?;
        let mut stmt = self.conn.prepare("PRAGMA foreign_key_check;")?;
        let fk_rows = stmt.query_map([], |r| {
            let table: String = r.get(0)?;
            let rowid: i64 = r.get(1)?;
            let parent: String = r.get(2)?;
            Ok(format!("{table}(rowid={rowid})->{parent}"))
        })?;
        let mut fk_errors = Vec::new();
        for row in fk_rows {
            fk_errors.push(row?);
        }
        Ok((integrity, fk_errors))
    }
}

// ---------------------------------------------------------------------------
// Internal SQL helpers
// ---------------------------------------------------------------------------

fn extract_assistant_delta_text(payload_raw: &str) -> Option<String> {
    let val: Value = serde_json::from_str(payload_raw).ok()?;
    let obj = val.as_object()?;
    for key in ["text", "delta", "content", "message_redacted"] {
        if let Some(s) = obj.get(key).and_then(|v| v.as_str()) {
            return Some(s.to_string());
        }
    }
    None
}

fn is_compacted_assistant_completion(payload_raw: &str) -> bool {
    serde_json::from_str::<Value>(payload_raw)
        .ok()
        .and_then(|val| val.get("compacted_from_deltas").and_then(Value::as_bool))
        .unwrap_or(false)
}

fn extract_assistant_completed_text(payload_raw: &str) -> Option<String> {
    let val: Value = serde_json::from_str(payload_raw).ok()?;
    let obj = val.as_object()?;
    for key in ["message_redacted", "content", "text"] {
        if let Some(s) = obj.get(key).and_then(|v| v.as_str())
            && !s.trim().is_empty()
        {
            return Some(s.to_string());
        }
    }
    None
}

fn verify_active_writer_lease(
    session: &SessionSummaryDto,
    caller_device_id: &str,
    expected_writer_revision: i64,
    now_ms: i64,
) -> Result<(), SessionLedgerError> {
    let lease_active = session.writer_lease_exp_ms.is_some_and(|exp| exp > now_ms);
    let is_holder = !caller_device_id.trim().is_empty()
        && session.writer_device_id.as_deref() == Some(caller_device_id);
    if !lease_active || !is_holder || expected_writer_revision != session.writer_revision {
        return Err(SessionLedgerError::WriterConflict {
            current_writer_device_id: session.writer_device_id.clone(),
            writer_revision: session.writer_revision,
            lease_expires_at_ms: session.writer_lease_exp_ms,
        });
    }
    Ok(())
}

fn feature_checkpoints_columns(conn: &Connection) -> Result<Vec<String>, SessionLedgerError> {
    let mut stmt = conn.prepare("PRAGMA table_info(feature_checkpoints)")?;
    let cols = stmt.query_map([], |r| r.get::<_, String>(1))?;
    let mut out = Vec::new();
    for col in cols {
        out.push(col?);
    }
    Ok(out)
}

fn feature_checkpoints_has_status_col(conn: &Connection) -> Result<bool, SessionLedgerError> {
    Ok(feature_checkpoints_columns(conn)?
        .iter()
        .any(|c| c == "status"))
}

fn table_exists_conn(conn: &Connection, table: &str) -> Result<bool, rusqlite::Error> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
        params![table],
        |r| Ok(r.get::<_, i64>(0)? != 0),
    )
}

fn ensure_feature_checkpoints_columns_only_conn(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS feature_checkpoints (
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
         );",
    )?;
    let mut stmt = conn.prepare("PRAGMA table_info(feature_checkpoints)")?;
    let cols_iter = stmt.query_map([], |r| r.get::<_, String>(1))?;
    let mut cols = Vec::new();
    for col in cols_iter {
        cols.push(col?);
    }
    drop(stmt);
    if !cols.iter().any(|c| c == "status") {
        conn.execute(
            "ALTER TABLE feature_checkpoints ADD COLUMN status TEXT NOT NULL DEFAULT 'pending'",
            [],
        )?;
    }
    if !cols.iter().any(|c| c == "revision_feedback") {
        conn.execute(
            "ALTER TABLE feature_checkpoints ADD COLUMN revision_feedback TEXT",
            [],
        )?;
    }
    if !cols.iter().any(|c| c == "claimed_approved_children_json") {
        conn.execute(
            "ALTER TABLE feature_checkpoints ADD COLUMN claimed_approved_children_json TEXT",
            [],
        )?;
    }
    if !cols.iter().any(|c| c == "decision_id") {
        conn.execute(
            "ALTER TABLE feature_checkpoints ADD COLUMN decision_id TEXT",
            [],
        )?;
    }
    if !cols.iter().any(|c| c == "claim_id") {
        conn.execute(
            "ALTER TABLE feature_checkpoints ADD COLUMN claim_id TEXT",
            [],
        )?;
    }
    if !cols.iter().any(|c| c == "claimed_at_ms") {
        conn.execute(
            "ALTER TABLE feature_checkpoints ADD COLUMN claimed_at_ms INTEGER",
            [],
        )?;
    }
    if !cols.iter().any(|c| c == "claimed_by_pid") {
        conn.execute(
            "ALTER TABLE feature_checkpoints ADD COLUMN claimed_by_pid INTEGER",
            [],
        )?;
    }
    Ok(())
}

fn ensure_human_only_blockers_columns_only_conn(conn: &Connection) -> Result<(), rusqlite::Error> {
    if !table_exists_conn(conn, "human_only_blockers")? {
        return Ok(());
    }
    let mut stmt = conn.prepare("PRAGMA table_info(human_only_blockers)")?;
    let cols_iter = stmt.query_map([], |r| r.get::<_, String>(1))?;
    let mut cols = Vec::new();
    for col in cols_iter {
        cols.push(col?);
    }
    drop(stmt);
    if !cols.iter().any(|c| c == "triggered_checkpoint_claim_id") {
        conn.execute(
            "ALTER TABLE human_only_blockers ADD COLUMN triggered_checkpoint_claim_id TEXT",
            [],
        )?;
    }
    if !cols.iter().any(|c| c == "checkpoint_restored") {
        conn.execute(
            "ALTER TABLE human_only_blockers ADD COLUMN checkpoint_restored INTEGER NOT NULL DEFAULT 0",
            [],
        )?;
    }
    Ok(())
}

/// One-time legacy migration backfill (`checkpoint_blocker_backfill_v1`), executed AT MOST ONCE
/// per database inside `RunsLedger::migrate()`!
fn run_one_time_checkpoint_blocker_backfill_v1(conn: &Connection) -> Result<(), rusqlite::Error> {
    let has_blockers = table_exists_conn(conn, "human_only_blockers")?;
    let has_checkpoints = table_exists_conn(conn, "feature_checkpoints")?;

    // 1. Exclude demonstrably historical or ambiguous `f359c04` overrides fail-closed:
    //    any unbound (`triggered_checkpoint_claim_id IS NULL`) already-resolved `ReplanCapExceeded`
    //    blocker where EITHER:
    //      (a) no active revision checkpoint (`dispatching_revision` / `uncertain_revision` /
    //          `revision_requested`) exists at `(feature_id, planning_revision)`, OR
    //      (b) `blocker.resolved_at_ms IS NULL` (ambiguous), OR
    //      (c) `checkpoint.claimed_at_ms IS NOT NULL` and `blocker.resolved_at_ms < checkpoint.claimed_at_ms`
    //          (or `blocker.created_at_ms < checkpoint.claimed_at_ms`, proving it predates D2), OR
    //      (d) `checkpoint.claimed_at_ms IS NULL` (ambiguous attribution — preserve the decision lock)
    //    is marked `checkpoint_restored = 1` IMMEDIATELY and NEVER attached to a newer decision D2!
    if has_blockers {
        if has_checkpoints {
            conn.execute(
                "UPDATE human_only_blockers
                 SET checkpoint_restored = 1
                 WHERE kind = 'replan_cap_exceeded'
                   AND (triggered_checkpoint_claim_id IS NULL OR trim(triggered_checkpoint_claim_id) = '')
                   AND checkpoint_restored = 0
                   AND (status = 'resolved' OR resolved_at_ms IS NOT NULL)
                   AND (
                       resolved_at_ms IS NULL
                       OR NOT EXISTS (
                           SELECT 1
                           FROM feature_checkpoints fc
                           WHERE fc.feature_id = human_only_blockers.feature_id
                             AND fc.planning_revision = human_only_blockers.planning_revision
                             AND fc.status IN ('dispatching_revision', 'uncertain_revision', 'revision_requested')
                             AND fc.claimed_at_ms IS NOT NULL
                             AND human_only_blockers.created_at_ms >= fc.claimed_at_ms
                             AND human_only_blockers.resolved_at_ms >= fc.claimed_at_ms
                       )
                   )",
                [],
            )?;
        } else {
            conn.execute(
                "UPDATE human_only_blockers
                 SET checkpoint_restored = 1
                 WHERE kind = 'replan_cap_exceeded'
                   AND (triggered_checkpoint_claim_id IS NULL OR trim(triggered_checkpoint_claim_id) = '')
                   AND checkpoint_restored = 0
                   AND (status = 'resolved' OR resolved_at_ms IS NOT NULL)",
                [],
            )?;
        }
    }

    if !has_checkpoints {
        return Ok(());
    }

    // 2. Backfill `feature_checkpoints.decision_id` for existing non-pending rows where `decision_id`
    //    is NULL or blank.
    conn.execute(
        "UPDATE feature_checkpoints
         SET decision_id = COALESCE(
             NULLIF(trim(claim_id), ''),
             'legacy-' || feature_id || '-r' || planning_revision
         )
         WHERE status != 'pending'
           AND (decision_id IS NULL OR trim(decision_id) = '')",
        [],
    )?;

    if !has_blockers {
        return Ok(());
    }

    struct ActiveRevCheckpoint {
        feature_id: String,
        planning_revision: i64,
        decision_id: String,
        status: String,
        claimed_at_ms: Option<i64>,
        updated_at_ms: i64,
    }

    let active_rev_checkpoints: Vec<ActiveRevCheckpoint> = {
        let mut stmt = conn.prepare(
            "SELECT feature_id, planning_revision, decision_id, status, claimed_at_ms, updated_at_ms
             FROM feature_checkpoints
             WHERE status IN ('dispatching_revision', 'uncertain_revision', 'revision_requested')
               AND decision_id IS NOT NULL
               AND trim(decision_id) != ''",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ActiveRevCheckpoint {
                feature_id: r.get(0)?,
                planning_revision: r.get(1)?,
                decision_id: r.get(2)?,
                status: r.get(3)?,
                claimed_at_ms: r.get(4)?,
                updated_at_ms: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out
    };

    // 3. Bind provably attributable `f359c04` unbound `ReplanCapExceeded` blockers ONLY when
    //    `checkpoint.claimed_at_ms IS NOT NULL` AND `blocker.created_at_ms >= checkpoint.claimed_at_ms`
    //    (and if resolved, `blocker.resolved_at_ms >= checkpoint.claimed_at_ms`).
    //    Bind ONLY the single most recent such blocker to `checkpoint.decision_id` and mark any
    //    older superseded resolved ones `checkpoint_restored = 1`.
    for cp in &active_rev_checkpoints {
        let Some(cp_claimed_at_ms) = cp.claimed_at_ms else {
            continue;
        };
        let legacy_blockers: Vec<(String, String, Option<i64>)> = {
            let mut stmt = conn.prepare(
                "SELECT blocker_id, status, resolved_at_ms
                 FROM human_only_blockers
                 WHERE feature_id = ?1
                   AND planning_revision = ?2
                   AND kind = 'replan_cap_exceeded'
                   AND (triggered_checkpoint_claim_id IS NULL OR trim(triggered_checkpoint_claim_id) = '')
                   AND checkpoint_restored = 0
                   AND created_at_ms >= ?3
                   AND (status != 'resolved' OR (resolved_at_ms IS NOT NULL AND resolved_at_ms >= ?3))
                 ORDER BY created_at_ms DESC, COALESCE(resolved_at_ms, 0) DESC, blocker_id DESC",
            )?;
            let rows = stmt.query_map(
                params![cp.feature_id, cp.planning_revision, cp_claimed_at_ms],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            out
        };
        if let Some((latest_blk_id, _, _)) = legacy_blockers.first() {
            conn.execute(
                "UPDATE human_only_blockers
                 SET triggered_checkpoint_claim_id = ?3
                 WHERE blocker_id = ?1
                   AND feature_id = ?2
                   AND (triggered_checkpoint_claim_id IS NULL OR trim(triggered_checkpoint_claim_id) = '')",
                params![latest_blk_id, cp.feature_id, cp.decision_id],
            )?;
        }
        for (older_blk_id, older_status, older_resolved_at) in legacy_blockers.iter().skip(1) {
            if older_status == "resolved" || older_resolved_at.is_some() {
                conn.execute(
                    "UPDATE human_only_blockers
                     SET checkpoint_restored = 1
                     WHERE blocker_id = ?1
                       AND feature_id = ?2
                       AND checkpoint_restored = 0",
                    params![older_blk_id, cp.feature_id],
                )?;
            }
        }
    }

    // 4. Reconcile previously stranded legacy checkpoints ONCE during migration:
    //    for any checkpoint in `('revision_requested', 'uncertain_revision')` that has a matching
    //    resolved unconsumed `ReplanCapExceeded` blocker bound to `checkpoint.decision_id`,
    //    immediately restore it to `status = 'pending'` and mark `checkpoint_restored = 1`!
    for cp in &active_rev_checkpoints {
        if cp.status != "revision_requested" && cp.status != "uncertain_revision" {
            continue;
        }
        let matching_resolved: Option<(String, Option<i64>)> = conn
            .query_row(
                "SELECT blocker_id, resolved_at_ms
                 FROM human_only_blockers
                 WHERE feature_id = ?1
                   AND planning_revision = ?2
                   AND kind = 'replan_cap_exceeded'
                   AND status = 'resolved'
                   AND resolved_at_ms IS NOT NULL
                   AND checkpoint_restored = 0
                   AND triggered_checkpoint_claim_id = ?3
                 ORDER BY resolved_at_ms DESC, created_at_ms DESC
                 LIMIT 1",
                params![cp.feature_id, cp.planning_revision, cp.decision_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((blk_id, resolved_at_ms)) = matching_resolved {
            let restore_ts = resolved_at_ms
                .unwrap_or(cp.updated_at_ms)
                .max(cp.updated_at_ms);
            let changed = conn.execute(
                "UPDATE feature_checkpoints
                 SET status = 'pending',
                     revision_feedback = NULL,
                     claimed_approved_children_json = NULL,
                     decision_id = NULL,
                     claim_id = NULL,
                     claimed_at_ms = NULL,
                     claimed_by_pid = NULL,
                     updated_at_ms = ?4
                 WHERE feature_id = ?1
                   AND planning_revision = ?2
                   AND decision_id = ?3
                   AND status IN ('revision_requested', 'uncertain_revision')",
                params![cp.feature_id, cp.planning_revision, cp.decision_id, restore_ts],
            )?;
            if changed > 0 {
                conn.execute(
                    "UPDATE human_only_blockers
                     SET checkpoint_restored = 1
                     WHERE blocker_id = ?1
                       AND feature_id = ?2
                       AND checkpoint_restored = 0",
                    params![blk_id, cp.feature_id],
                )?;
            }
        }
    }

    Ok(())
}

/// Separately versioned one-time corrective migration (`checkpoint_blocker_backfill_v2`),
/// executed AT MOST ONCE per database inside `RunsLedger::migrate()` (including databases
/// previously opened by `218064d` or `caaf6bc` where `checkpoint_blocker_backfill_v1` already ran):
///
/// 1. Genuine `f359c04` open/verifying blockers (`claim_id = NULL, claimed_at_ms = NULL` on
///    finalized `revision_requested`) AND `a5a560d` rotated-claim open/verifying blockers
///    (`triggered_checkpoint_claim_id = A != B`):
///    ensures `feature_checkpoints.decision_id` is populated and binds the most recent active
///    (`status IN ('open', 'verifying')`, `checkpoint_restored = 0`) `ReplanCapExceeded` blocker
///    to `feature_checkpoints.decision_id` WITHOUT prematurely restoring the checkpoint while
///    still `open`/`verifying`.
/// 2. Resolved rotated-claim `a5a560d` blockers (NOT gated on `added_decision_id_col`, so DBs
///    previously migrated by `218064d` are also repaired):
///    for any `status = 'resolved'` (`resolved_at_ms IS NOT NULL`, `checkpoint_restored = 0`)
///    `ReplanCapExceeded` blocker with non-null `triggered_checkpoint_claim_id != checkpoint.decision_id`
///    where the matching checkpoint is in `('revision_requested', 'uncertain_revision')`,
///    `checkpoint.claimed_at_ms IS NOT NULL`, `blocker.resolved_at_ms >= checkpoint.claimed_at_ms`,
///    and no active (`open`/`verifying`) `ReplanCapExceeded` blocker exists for that checkpoint,
///    rebinds `triggered_checkpoint_claim_id = checkpoint.decision_id`, reconciles the stranded
///    checkpoint to `pending`, and marks `checkpoint_restored = 1`.
/// 3. Preserves strict fail-closed fencing on historical RESOLVED `f359c04` overrides (never
///    touches already-resolved unbound blockers or historical overrides with
///    `resolved_at_ms < checkpoint.claimed_at_ms`).
fn run_one_time_checkpoint_blocker_backfill_v2(conn: &Connection) -> Result<(), rusqlite::Error> {
    let has_checkpoints = table_exists_conn(conn, "feature_checkpoints")?;
    if !has_checkpoints {
        return Ok(());
    }

    // 1. Ensure `feature_checkpoints.decision_id` is populated for all non-pending rows.
    conn.execute(
        "UPDATE feature_checkpoints
         SET decision_id = COALESCE(
             NULLIF(trim(claim_id), ''),
             'legacy-' || feature_id || '-r' || planning_revision
         )
         WHERE status != 'pending'
           AND (decision_id IS NULL OR trim(decision_id) = '')",
        [],
    )?;

    let has_blockers = table_exists_conn(conn, "human_only_blockers")?;
    if !has_blockers {
        return Ok(());
    }

    struct ActiveRevCheckpointV2 {
        feature_id: String,
        planning_revision: i64,
        decision_id: String,
        status: String,
        claimed_at_ms: Option<i64>,
        updated_at_ms: i64,
    }

    let active_rev_checkpoints: Vec<ActiveRevCheckpointV2> = {
        let mut stmt = conn.prepare(
            "SELECT feature_id, planning_revision, decision_id, status, claimed_at_ms, updated_at_ms
             FROM feature_checkpoints
             WHERE status IN ('dispatching_revision', 'uncertain_revision', 'revision_requested')
               AND decision_id IS NOT NULL
               AND trim(decision_id) != ''",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ActiveRevCheckpointV2 {
                feature_id: r.get(0)?,
                planning_revision: r.get(1)?,
                decision_id: r.get(2)?,
                status: r.get(3)?,
                claimed_at_ms: r.get(4)?,
                updated_at_ms: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out
    };

    // 2. Active (`open`/`verifying`) `ReplanCapExceeded` blockers:
    //    bind the most recent active blocker's `triggered_checkpoint_claim_id = checkpoint.decision_id`
    //    even if `checkpoint.claimed_at_ms IS NULL` (genuine `f359c04` finalized `revision_requested`)
    //    and even if `triggered_checkpoint_claim_id` previously held an older rotated claim `A != B`.
    //    Strictly resolved-only: never restore the checkpoint while still `open`/`verifying`.
    for cp in &active_rev_checkpoints {
        let latest_active_blk: Option<String> = conn
            .query_row(
                "SELECT blocker_id
                 FROM human_only_blockers
                 WHERE feature_id = ?1
                   AND planning_revision = ?2
                   AND kind = 'replan_cap_exceeded'
                   AND status IN ('open', 'verifying')
                   AND checkpoint_restored = 0
                 ORDER BY created_at_ms DESC, blocker_id DESC
                 LIMIT 1",
                params![cp.feature_id, cp.planning_revision],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(active_blk_id) = latest_active_blk {
            conn.execute(
                "UPDATE human_only_blockers
                 SET triggered_checkpoint_claim_id = ?3
                 WHERE blocker_id = ?1
                   AND feature_id = ?2
                   AND status IN ('open', 'verifying')
                   AND checkpoint_restored = 0
                   AND (
                       triggered_checkpoint_claim_id IS NULL
                       OR trim(triggered_checkpoint_claim_id) = ''
                       OR triggered_checkpoint_claim_id != ?3
                   )",
                params![active_blk_id, cp.feature_id, cp.decision_id],
            )?;
            continue;
        }

        // 3. Resolved rotated-claim `a5a560d` blockers (unconditionally, NOT gated on
        //    `added_decision_id_col`, so DBs previously migrated by `218064d` are also repaired):
        //    only when `checkpoint.status IN ('revision_requested', 'uncertain_revision')`,
        //    `checkpoint.claimed_at_ms IS NOT NULL`, and `blocker.resolved_at_ms >= checkpoint.claimed_at_ms`
        //    (proving the blocker resolved AFTER the retry was claimed, never a historical override).
        if cp.status != "revision_requested" && cp.status != "uncertain_revision" {
            continue;
        }
        let Some(cp_claimed_at_ms) = cp.claimed_at_ms else {
            continue;
        };
        let rotated_resolved: Option<(String, Option<i64>)> = conn
            .query_row(
                "SELECT blocker_id, resolved_at_ms
                 FROM human_only_blockers
                 WHERE feature_id = ?1
                   AND planning_revision = ?2
                   AND kind = 'replan_cap_exceeded'
                   AND status = 'resolved'
                   AND resolved_at_ms IS NOT NULL
                   AND resolved_at_ms >= ?3
                   AND checkpoint_restored = 0
                   AND triggered_checkpoint_claim_id IS NOT NULL
                   AND trim(triggered_checkpoint_claim_id) != ''
                   AND triggered_checkpoint_claim_id != ?4
                 ORDER BY resolved_at_ms DESC, created_at_ms DESC, blocker_id DESC
                 LIMIT 1",
                params![
                    cp.feature_id,
                    cp.planning_revision,
                    cp_claimed_at_ms,
                    cp.decision_id,
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((rotated_blk_id, resolved_at_ms)) = rotated_resolved {
            conn.execute(
                "UPDATE human_only_blockers
                 SET triggered_checkpoint_claim_id = ?3
                 WHERE blocker_id = ?1
                   AND feature_id = ?2
                   AND checkpoint_restored = 0",
                params![rotated_blk_id, cp.feature_id, cp.decision_id],
            )?;
            let restore_ts = resolved_at_ms
                .unwrap_or(cp.updated_at_ms)
                .max(cp.updated_at_ms);
            let changed = conn.execute(
                "UPDATE feature_checkpoints
                 SET status = 'pending',
                     revision_feedback = NULL,
                     claimed_approved_children_json = NULL,
                     decision_id = NULL,
                     claim_id = NULL,
                     claimed_at_ms = NULL,
                     claimed_by_pid = NULL,
                     updated_at_ms = ?4
                 WHERE feature_id = ?1
                   AND planning_revision = ?2
                   AND decision_id = ?3
                   AND status IN ('revision_requested', 'uncertain_revision')",
                params![cp.feature_id, cp.planning_revision, cp.decision_id, restore_ts],
            )?;
            if changed > 0 {
                conn.execute(
                    "UPDATE human_only_blockers
                     SET checkpoint_restored = 1
                     WHERE blocker_id = ?1
                       AND feature_id = ?2
                       AND checkpoint_restored = 0",
                    params![rotated_blk_id, cp.feature_id],
                )?;
            }
        }
    }

    Ok(())
}

/// Separately versioned one-time corrective migration (`checkpoint_blocker_backfill_v3`),
/// executed AT MOST ONCE per database inside `RunsLedger::migrate()` (including databases
/// previously opened by `caaf6bc` / `218064d` / `91b5b5d` where `v1`/`v2` already ran):
///
/// - **Case A (genuine `f359c04` finalized checkpoint whose blocker resolved on `caaf6bc` between
///   `v1` and `v2`)**:
///   For any `status = 'resolved'` (`resolved_at_ms IS NOT NULL`) `ReplanCapExceeded` blocker
///   with `triggered_checkpoint_claim_id IS NULL` (or blank) AND `checkpoint_restored = 0` against
///   a matching `(feature_id, planning_revision)` checkpoint in `('revision_requested', 'uncertain_revision')`
///   where `checkpoint.claimed_at_ms IS NULL` AND `checkpoint.decision_id LIKE 'legacy-%'` AND
///   there is NO active `open`/`verifying` `ReplanCapExceeded` blocker:
///   - If `blocker.resolved_at_ms >= checkpoint.updated_at_ms`: bind
///     `triggered_checkpoint_claim_id = checkpoint.decision_id`, reconcile the checkpoint to
///     `pending` (clearing `decision_id`, `claim_id`, `claimed_at_ms`, `claimed_by_pid`), and
///     mark `checkpoint_restored = 1`.
///   - If `blocker.resolved_at_ms < checkpoint.updated_at_ms`: mark `checkpoint_restored = 1`
///     fail-closed without touching the checkpoint.
/// - **Case B (rotated `a5a560d` claim interrupted in `dispatching_revision` while resolved
///   blocker is still bound to `claim-A`)**:
///   For any `status = 'resolved'` (`resolved_at_ms IS NOT NULL`) `ReplanCapExceeded` blocker
///   with `checkpoint_restored = 0` AND non-null `triggered_checkpoint_claim_id != checkpoint.decision_id`
///   against a matching `(feature_id, planning_revision)` checkpoint in `status = 'dispatching_revision'`
///   where `checkpoint.claimed_at_ms IS NOT NULL` AND `blocker.resolved_at_ms >= checkpoint.claimed_at_ms`
///   AND there is NO active `open`/`verifying` `ReplanCapExceeded` blocker:
///   - Rebind `triggered_checkpoint_claim_id = checkpoint.decision_id` ONLY, deferring actual
///     checkpoint restoration to startup/stale recovery or finalization where
///     `reconcile_resolved_replan_cap_blocker_in_tx` matches `decision_id` and restores atomically.
fn run_one_time_checkpoint_blocker_backfill_v3(conn: &Connection) -> Result<(), rusqlite::Error> {
    if !table_exists_conn(conn, "feature_checkpoints")?
        || !table_exists_conn(conn, "human_only_blockers")?
    {
        return Ok(());
    }

    // Defensive: ensure `decision_id` is populated on any non-pending checkpoint row.
    conn.execute(
        "UPDATE feature_checkpoints
         SET decision_id = COALESCE(
             NULLIF(trim(claim_id), ''),
             'legacy-' || feature_id || '-r' || planning_revision
         )
         WHERE status != 'pending'
           AND (decision_id IS NULL OR trim(decision_id) = '')",
        [],
    )?;

    struct ActiveRevCheckpointV3 {
        feature_id: String,
        planning_revision: i64,
        decision_id: String,
        status: String,
        claimed_at_ms: Option<i64>,
        updated_at_ms: i64,
    }

    let active_rev_checkpoints: Vec<ActiveRevCheckpointV3> = {
        let mut stmt = conn.prepare(
            "SELECT feature_id, planning_revision, decision_id, status, claimed_at_ms, updated_at_ms
             FROM feature_checkpoints
             WHERE status IN ('dispatching_revision', 'uncertain_revision', 'revision_requested')
               AND decision_id IS NOT NULL
               AND trim(decision_id) != ''",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ActiveRevCheckpointV3 {
                feature_id: r.get(0)?,
                planning_revision: r.get(1)?,
                decision_id: r.get(2)?,
                status: r.get(3)?,
                claimed_at_ms: r.get(4)?,
                updated_at_ms: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out
    };

    for cp in &active_rev_checkpoints {
        let has_active_blocker: bool = conn.query_row(
            "SELECT EXISTS(
                 SELECT 1
                 FROM human_only_blockers
                 WHERE feature_id = ?1
                   AND planning_revision = ?2
                   AND kind = 'replan_cap_exceeded'
                   AND status IN ('open', 'verifying')
             )",
            params![cp.feature_id, cp.planning_revision],
            |r| Ok(r.get::<_, i64>(0)? != 0),
        )?;
        if has_active_blocker {
            continue;
        }

        // Case A: Genuine `f359c04` finalized checkpoint (`claimed_at_ms IS NULL`,
        // `decision_id LIKE 'legacy-%'`) with an unbound resolved `ReplanCapExceeded` blocker.
        if (cp.status == "revision_requested" || cp.status == "uncertain_revision")
            && cp.claimed_at_ms.is_none()
            && cp.decision_id.starts_with("legacy-")
        {
            let unbound_resolved: Vec<(String, i64)> = {
                let mut stmt = conn.prepare(
                    "SELECT blocker_id, resolved_at_ms
                     FROM human_only_blockers
                     WHERE feature_id = ?1
                       AND planning_revision = ?2
                       AND kind = 'replan_cap_exceeded'
                       AND status = 'resolved'
                       AND resolved_at_ms IS NOT NULL
                       AND checkpoint_restored = 0
                       AND (triggered_checkpoint_claim_id IS NULL OR trim(triggered_checkpoint_claim_id) = '')
                     ORDER BY resolved_at_ms DESC, created_at_ms DESC, blocker_id DESC",
                )?;
                let rows = stmt.query_map(params![cp.feature_id, cp.planning_revision], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                })?;
                let mut out = Vec::new();
                for row in rows {
                    out.push(row?);
                }
                out
            };

            if let Some((latest_blk_id, latest_resolved_at_ms)) = unbound_resolved.first() {
                if *latest_resolved_at_ms >= cp.updated_at_ms {
                    conn.execute(
                        "UPDATE human_only_blockers
                         SET triggered_checkpoint_claim_id = ?3
                         WHERE blocker_id = ?1
                           AND feature_id = ?2
                           AND checkpoint_restored = 0",
                        params![latest_blk_id, cp.feature_id, cp.decision_id],
                    )?;
                    let restore_ts = (*latest_resolved_at_ms).max(cp.updated_at_ms);
                    let changed = conn.execute(
                        "UPDATE feature_checkpoints
                         SET status = 'pending',
                             revision_feedback = NULL,
                             claimed_approved_children_json = NULL,
                             decision_id = NULL,
                             claim_id = NULL,
                             claimed_at_ms = NULL,
                             claimed_by_pid = NULL,
                             updated_at_ms = ?4
                         WHERE feature_id = ?1
                           AND planning_revision = ?2
                           AND decision_id = ?3
                           AND status IN ('revision_requested', 'uncertain_revision')",
                        params![cp.feature_id, cp.planning_revision, cp.decision_id, restore_ts],
                    )?;
                    if changed > 0 {
                        for (blk_id, _) in &unbound_resolved {
                            conn.execute(
                                "UPDATE human_only_blockers
                                 SET checkpoint_restored = 1
                                 WHERE blocker_id = ?1
                                   AND feature_id = ?2
                                   AND checkpoint_restored = 0",
                                params![blk_id, cp.feature_id],
                            )?;
                        }
                    }
                } else {
                    // Fail-closed: historical override predating this legacy finalized checkpoint.
                    for (blk_id, _) in &unbound_resolved {
                        conn.execute(
                            "UPDATE human_only_blockers
                             SET checkpoint_restored = 1
                             WHERE blocker_id = ?1
                               AND feature_id = ?2
                               AND checkpoint_restored = 0",
                            params![blk_id, cp.feature_id],
                        )?;
                    }
                }
            }
            continue;
        }

        // Case B: Rotated `a5a560d` claim interrupted in `dispatching_revision` while resolved
        // blocker is still bound to an earlier rotated claim (`claim-A != checkpoint.decision_id`).
        if cp.status == "dispatching_revision"
            && let Some(cp_claimed_at_ms) = cp.claimed_at_ms
        {
            let rotated_resolved_id: Option<String> = conn
                .query_row(
                    "SELECT blocker_id
                     FROM human_only_blockers
                     WHERE feature_id = ?1
                       AND planning_revision = ?2
                       AND kind = 'replan_cap_exceeded'
                       AND status = 'resolved'
                       AND resolved_at_ms IS NOT NULL
                       AND resolved_at_ms >= ?3
                       AND checkpoint_restored = 0
                       AND triggered_checkpoint_claim_id IS NOT NULL
                       AND trim(triggered_checkpoint_claim_id) != ''
                       AND triggered_checkpoint_claim_id != ?4
                     ORDER BY resolved_at_ms DESC, created_at_ms DESC, blocker_id DESC
                     LIMIT 1",
                    params![
                        cp.feature_id,
                        cp.planning_revision,
                        cp_claimed_at_ms,
                        cp.decision_id,
                    ],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(rotated_blk_id) = rotated_resolved_id {
                conn.execute(
                    "UPDATE human_only_blockers
                     SET triggered_checkpoint_claim_id = ?3
                     WHERE blocker_id = ?1
                       AND feature_id = ?2
                       AND checkpoint_restored = 0",
                    params![rotated_blk_id, cp.feature_id, cp.decision_id],
                )?;
            }
        }
    }

    Ok(())
}

/// Separately versioned one-time corrective migration (`checkpoint_blocker_backfill_v4`),
/// executed AT MOST ONCE per database inside `RunsLedger::migrate()` (including databases
/// previously opened by `91b5b5d` or `ec6d622` where `v1`/`v2`/`v3` already ran):
///
/// Covers ALL THREE active revision checkpoint statuses
/// `('dispatching_revision', 'uncertain_revision', 'revision_requested')` for rotated-claim
/// resolved `ReplanCapExceeded` blockers (`checkpoint_restored = 0`, non-null
/// `triggered_checkpoint_claim_id != checkpoint.decision_id`, `checkpoint.claimed_at_ms IS NOT NULL`,
/// `blocker.resolved_at_ms >= checkpoint.claimed_at_ms`, and no active `open`/`verifying`
/// `ReplanCapExceeded` blocker):
/// - If `checkpoint.status == 'dispatching_revision'`: rebind
///   `triggered_checkpoint_claim_id = checkpoint.decision_id` ONLY (deferring checkpoint
///   restoration to startup/stale recovery or finalization).
/// - If `checkpoint.status IN ('uncertain_revision', 'revision_requested')`: rebind
///   `triggered_checkpoint_claim_id = checkpoint.decision_id`, immediately reconcile the
///   checkpoint to `pending` (clearing `revision_feedback`, `claimed_approved_children_json`,
///   `decision_id`, `claim_id`, `claimed_at_ms`, `claimed_by_pid`), and mark
///   `checkpoint_restored = 1`.
/// - If `blocker.resolved_at_ms < checkpoint.claimed_at_ms`: preserve the fail-closed fence
///   without touching the checkpoint or rebinding the historical blocker.
fn run_one_time_checkpoint_blocker_backfill_v4(conn: &Connection) -> Result<(), rusqlite::Error> {
    if !table_exists_conn(conn, "feature_checkpoints")?
        || !table_exists_conn(conn, "human_only_blockers")?
    {
        return Ok(());
    }

    // Defensive: ensure `decision_id` is populated on any non-pending checkpoint row.
    conn.execute(
        "UPDATE feature_checkpoints
         SET decision_id = COALESCE(
             NULLIF(trim(claim_id), ''),
             'legacy-' || feature_id || '-r' || planning_revision
         )
         WHERE status != 'pending'
           AND (decision_id IS NULL OR trim(decision_id) = '')",
        [],
    )?;

    struct ActiveRevCheckpointV4 {
        feature_id: String,
        planning_revision: i64,
        decision_id: String,
        status: String,
        claimed_at_ms: i64,
        updated_at_ms: i64,
    }

    let active_rev_checkpoints: Vec<ActiveRevCheckpointV4> = {
        let mut stmt = conn.prepare(
            "SELECT feature_id, planning_revision, decision_id, status, claimed_at_ms, updated_at_ms
             FROM feature_checkpoints
             WHERE status IN ('dispatching_revision', 'uncertain_revision', 'revision_requested')
               AND decision_id IS NOT NULL
               AND trim(decision_id) != ''
               AND claimed_at_ms IS NOT NULL",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ActiveRevCheckpointV4 {
                feature_id: r.get(0)?,
                planning_revision: r.get(1)?,
                decision_id: r.get(2)?,
                status: r.get(3)?,
                claimed_at_ms: r.get(4)?,
                updated_at_ms: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out
    };

    for cp in &active_rev_checkpoints {
        let has_active_blocker: bool = conn.query_row(
            "SELECT EXISTS(
                 SELECT 1
                 FROM human_only_blockers
                 WHERE feature_id = ?1
                   AND planning_revision = ?2
                   AND kind = 'replan_cap_exceeded'
                   AND status IN ('open', 'verifying')
             )",
            params![cp.feature_id, cp.planning_revision],
            |r| Ok(r.get::<_, i64>(0)? != 0),
        )?;
        if has_active_blocker {
            continue;
        }

        let rotated_resolved: Option<(String, i64)> = conn
            .query_row(
                "SELECT blocker_id, resolved_at_ms
                 FROM human_only_blockers
                 WHERE feature_id = ?1
                   AND planning_revision = ?2
                   AND kind = 'replan_cap_exceeded'
                   AND status = 'resolved'
                   AND resolved_at_ms IS NOT NULL
                   AND resolved_at_ms >= ?3
                   AND checkpoint_restored = 0
                   AND triggered_checkpoint_claim_id IS NOT NULL
                   AND trim(triggered_checkpoint_claim_id) != ''
                   AND triggered_checkpoint_claim_id != ?4
                 ORDER BY resolved_at_ms DESC, created_at_ms DESC, blocker_id DESC
                 LIMIT 1",
                params![
                    cp.feature_id,
                    cp.planning_revision,
                    cp.claimed_at_ms,
                    cp.decision_id,
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        if let Some((rotated_blk_id, resolved_at_ms)) = rotated_resolved {
            conn.execute(
                "UPDATE human_only_blockers
                 SET triggered_checkpoint_claim_id = ?3
                 WHERE blocker_id = ?1
                   AND feature_id = ?2
                   AND checkpoint_restored = 0",
                params![rotated_blk_id, cp.feature_id, cp.decision_id],
            )?;
            if cp.status == "dispatching_revision" {
                continue;
            }
            let restore_ts = resolved_at_ms.max(cp.updated_at_ms);
            let changed = conn.execute(
                "UPDATE feature_checkpoints
                 SET status = 'pending',
                     revision_feedback = NULL,
                     claimed_approved_children_json = NULL,
                     decision_id = NULL,
                     claim_id = NULL,
                     claimed_at_ms = NULL,
                     claimed_by_pid = NULL,
                     updated_at_ms = ?4
                 WHERE feature_id = ?1
                   AND planning_revision = ?2
                   AND decision_id = ?3
                   AND status IN ('revision_requested', 'uncertain_revision')",
                params![cp.feature_id, cp.planning_revision, cp.decision_id, restore_ts],
            )?;
            if changed > 0 {
                conn.execute(
                    "UPDATE human_only_blockers
                     SET checkpoint_restored = 1
                     WHERE blocker_id = ?1
                       AND feature_id = ?2
                       AND checkpoint_restored = 0",
                    params![rotated_blk_id, cp.feature_id],
                )?;
            }
        }
    }

    Ok(())
}

/// Called from `RunsLedger::migrate()` during `RunsLedger::open` to upgrade pre-column legacy
/// `f359c04`/`a5a560d`-era `feature_checkpoints` and `human_only_blockers` tables in place and run
/// the one-time `checkpoint_blocker_backfill_v1`, `checkpoint_blocker_backfill_v2`,
/// `checkpoint_blocker_backfill_v3`, and `checkpoint_blocker_backfill_v4` migrations AT MOST ONCE
/// per database without eagerly creating `feature_checkpoints` on brand-new databases.
pub(crate) fn migrate_checkpoint_and_blocker_schemas_if_present(
    conn: &Connection,
) -> Result<(), rusqlite::Error> {
    ensure_human_only_blockers_columns_only_conn(conn)?;
    if table_exists_conn(conn, "feature_checkpoints")? {
        ensure_feature_checkpoints_columns_only_conn(conn)?;
    }
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS ledger_meta (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
         );",
    )?;
    let v1_applied: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM ledger_meta WHERE key = 'checkpoint_blocker_backfill_v1')",
        [],
        |r| Ok(r.get::<_, i64>(0)? != 0),
    )?;
    if !v1_applied {
        run_one_time_checkpoint_blocker_backfill_v1(conn)?;
        conn.execute(
            "INSERT INTO ledger_meta (key, value) VALUES ('checkpoint_blocker_backfill_v1', 'applied')",
            [],
        )?;
    }
    let v2_applied: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM ledger_meta WHERE key = 'checkpoint_blocker_backfill_v2')",
        [],
        |r| Ok(r.get::<_, i64>(0)? != 0),
    )?;
    if !v2_applied {
        run_one_time_checkpoint_blocker_backfill_v2(conn)?;
        conn.execute(
            "INSERT INTO ledger_meta (key, value) VALUES ('checkpoint_blocker_backfill_v2', 'applied')",
            [],
        )?;
    }
    let v3_applied: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM ledger_meta WHERE key = 'checkpoint_blocker_backfill_v3')",
        [],
        |r| Ok(r.get::<_, i64>(0)? != 0),
    )?;
    if !v3_applied {
        run_one_time_checkpoint_blocker_backfill_v3(conn)?;
        conn.execute(
            "INSERT INTO ledger_meta (key, value) VALUES ('checkpoint_blocker_backfill_v3', 'applied')",
            [],
        )?;
    }
    let v4_applied: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM ledger_meta WHERE key = 'checkpoint_blocker_backfill_v4')",
        [],
        |r| Ok(r.get::<_, i64>(0)? != 0),
    )?;
    if !v4_applied {
        run_one_time_checkpoint_blocker_backfill_v4(conn)?;
        conn.execute(
            "INSERT INTO ledger_meta (key, value) VALUES ('checkpoint_blocker_backfill_v4', 'applied')",
            [],
        )?;
    }
    Ok(())
}

fn ensure_feature_checkpoints_table_conn(conn: &Connection) -> Result<(), SessionLedgerError> {
    ensure_feature_checkpoints_columns_only_conn(conn)?;
    ensure_human_only_blockers_columns_only_conn(conn)?;
    Ok(())
}

fn ensure_human_only_blockers_columns_conn(conn: &Connection) -> Result<(), SessionLedgerError> {
    ensure_human_only_blockers_columns_only_conn(conn)?;
    Ok(())
}

fn reconcile_resolved_replan_cap_blocker_in_tx(
    conn: &Connection,
    feature_id: &str,
    planning_revision: u64,
    decision_id: Option<&str>,
    now_ms: i64,
) -> Result<bool, SessionLedgerError> {
    let Some(expected_decision_id) = decision_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(false);
    };
    if !table_exists_conn(conn, "human_only_blockers")? {
        return Ok(false);
    }
    ensure_human_only_blockers_columns_conn(conn)?;
    let resolved_blocker_id: Option<String> = conn
        .query_row(
            "SELECT blocker_id
             FROM human_only_blockers
             WHERE feature_id = ?1
               AND planning_revision = ?2
               AND kind = 'replan_cap_exceeded'
               AND status = 'resolved'
               AND resolved_at_ms IS NOT NULL
               AND checkpoint_restored = 0
               AND triggered_checkpoint_claim_id = ?3
             ORDER BY resolved_at_ms DESC, created_at_ms DESC
             LIMIT 1",
            params![feature_id, planning_revision as i64, expected_decision_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(blocker_id) = resolved_blocker_id else {
        return Ok(false);
    };
    let changed = conn.execute(
        "UPDATE feature_checkpoints
         SET status = 'pending',
             revision_feedback = NULL,
             claimed_approved_children_json = NULL,
             decision_id = NULL,
             claim_id = NULL,
             claimed_at_ms = NULL,
             claimed_by_pid = NULL,
             updated_at_ms = ?4
         WHERE feature_id = ?1
           AND planning_revision = ?2
           AND decision_id = ?3
           AND status IN ('revision_requested', 'uncertain_revision')",
        params![
            feature_id,
            planning_revision as i64,
            expected_decision_id,
            now_ms,
        ],
    )?;
    if changed == 0 {
        return Ok(false);
    }
    conn.execute(
        "UPDATE human_only_blockers
         SET checkpoint_restored = 1
         WHERE blocker_id = ?1 AND feature_id = ?2 AND checkpoint_restored = 0",
        params![blocker_id, feature_id],
    )?;
    Ok(true)
}

fn restore_checkpoint_pending_for_blocker_in_tx(
    conn: &Connection,
    feature_id: &str,
    planning_revision: u64,
    blocker_id: &str,
    now_ms: i64,
) -> Result<bool, SessionLedgerError> {
    let table_exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'feature_checkpoints')",
        [],
        |r| Ok(r.get::<_, i64>(0)? != 0),
    )?;
    if !table_exists {
        return Ok(false);
    }
    ensure_feature_checkpoints_table_conn(conn)?;
    ensure_human_only_blockers_columns_conn(conn)?;

    struct BlockerRestoreRow {
        kind: String,
        planning_revision: i64,
        status: String,
        resolved_at_ms: Option<i64>,
        triggered_checkpoint_claim_id: Option<String>,
        checkpoint_restored: i64,
    }
    let blocker_row: Option<BlockerRestoreRow> = conn
        .query_row(
            "SELECT kind, planning_revision, status, resolved_at_ms, triggered_checkpoint_claim_id, checkpoint_restored
             FROM human_only_blockers
             WHERE blocker_id = ?1 AND feature_id = ?2",
            params![blocker_id, feature_id],
            |r| {
                Ok(BlockerRestoreRow {
                    kind: r.get(0)?,
                    planning_revision: r.get(1)?,
                    status: r.get(2)?,
                    resolved_at_ms: r.get(3)?,
                    triggered_checkpoint_claim_id: r.get(4)?,
                    checkpoint_restored: r.get(5)?,
                })
            },
        )
        .optional()?;
    let Some(BlockerRestoreRow {
        kind,
        planning_revision: blocker_rev,
        status,
        resolved_at_ms,
        triggered_checkpoint_claim_id: triggered_decision_id,
        checkpoint_restored,
    }) = blocker_row
    else {
        return Ok(false);
    };
    if kind != "replan_cap_exceeded"
        || blocker_rev != planning_revision as i64
        || status != "resolved"
        || resolved_at_ms.is_none()
        || checkpoint_restored != 0
    {
        return Ok(false);
    }
    let Some(expected_decision_id) = triggered_decision_id.filter(|c| !c.trim().is_empty()) else {
        return Ok(false);
    };

    let changed = conn.execute(
        "UPDATE feature_checkpoints
         SET status = 'pending',
             revision_feedback = NULL,
             claimed_approved_children_json = NULL,
             decision_id = NULL,
             claim_id = NULL,
             claimed_at_ms = NULL,
             claimed_by_pid = NULL,
             updated_at_ms = ?4
         WHERE feature_id = ?1
           AND planning_revision = ?2
           AND decision_id = ?3
           AND status IN ('revision_requested', 'uncertain_revision')",
        params![
            feature_id,
            planning_revision as i64,
            expected_decision_id,
            now_ms,
        ],
    )?;
    if changed == 0 {
        return Ok(false);
    }
    conn.execute(
        "UPDATE human_only_blockers
         SET checkpoint_restored = 1
         WHERE blocker_id = ?1 AND feature_id = ?2 AND checkpoint_restored = 0",
        params![blocker_id, feature_id],
    )?;
    Ok(true)
}

fn reject_if_replan_cap_revision_dispatch_in_flight_in_tx(
    conn: &Connection,
    feature_id: &str,
    planning_revision: u64,
    now_ms: i64,
) -> Result<(), SessionLedgerError> {
    if !table_exists_conn(conn, "feature_checkpoints")? {
        return Ok(());
    }
    ensure_feature_checkpoints_columns_only_conn(conn)?;
    struct InFlightRevisionRow {
        status: String,
        decision_id: Option<String>,
        claimed_at_ms: Option<i64>,
        claimed_by_pid: Option<i64>,
    }

    let row: Option<InFlightRevisionRow> = conn
        .query_row(
            "SELECT status, decision_id, claimed_at_ms, claimed_by_pid
             FROM feature_checkpoints
             WHERE feature_id = ?1 AND planning_revision = ?2",
            params![feature_id, planning_revision as i64],
            |r| {
                Ok(InFlightRevisionRow {
                    status: r.get(0)?,
                    decision_id: r.get(1)?,
                    claimed_at_ms: r.get(2)?,
                    claimed_by_pid: r.get(3)?,
                })
            },
        )
        .optional()?;
    let Some(InFlightRevisionRow {
        status,
        decision_id,
        claimed_at_ms,
        claimed_by_pid,
    }) = row
    else {
        return Ok(());
    };
    if status != "dispatching_revision" {
        return Ok(());
    }
    let is_expired_or_dead = claimed_at_ms
        .is_none_or(|ts| now_ms.saturating_sub(ts) >= CHECKPOINT_DECISION_CLAIM_STALE_MS)
        || is_pid_demonstrably_dead(claimed_by_pid);
    if is_expired_or_dead {
        let changed = conn.execute(
            "UPDATE feature_checkpoints
             SET status = 'uncertain_revision',
                 updated_at_ms = ?3
             WHERE feature_id = ?1
               AND planning_revision = ?2
               AND status = 'dispatching_revision'",
            params![feature_id, planning_revision as i64, now_ms],
        )?;
        if changed > 0 {
            reconcile_resolved_replan_cap_blocker_in_tx(
                conn,
                feature_id,
                planning_revision,
                decision_id.as_deref(),
                now_ms,
            )?;
        }
        return Ok(());
    }
    Err(SessionLedgerError::CheckpointDecisionInFlight(format!(
        "cannot resolve ReplanCapExceeded blocker while revision dispatch is actively in flight for feature '{feature_id}' rev {planning_revision}"
    )))
}

struct LoadedCheckpointForClaim {
    feature: FeatureSummaryDto,
    pending: CheckpointPackageDto,
    status: String,
    decision_id: Option<String>,
    claim_id: Option<String>,
    claimed_at_ms: Option<i64>,
    claimed_by_pid: Option<i64>,
    revision_feedback: Option<String>,
    claimed_approved_children_json: Option<String>,
}

fn promote_expired_dispatching_checkpoint_in_tx(
    conn: &Connection,
    feature_id: &str,
    planning_revision: u64,
    loaded: &mut LoadedCheckpointForClaim,
    now_ms: i64,
) -> Result<bool, SessionLedgerError> {
    let next_status = match loaded.status.as_str() {
        "dispatching_approve" => "uncertain_approve",
        "dispatching_revision" => "uncertain_revision",
        _ => return Ok(false),
    };
    let is_expired_or_dead = loaded
        .claimed_at_ms
        .is_none_or(|ts| now_ms.saturating_sub(ts) >= CHECKPOINT_DECISION_CLAIM_STALE_MS)
        || is_pid_demonstrably_dead(loaded.claimed_by_pid);
    if !is_expired_or_dead {
        return Ok(false);
    }
    let changed = conn.execute(
        "UPDATE feature_checkpoints
         SET status = ?3,
             updated_at_ms = ?4
         WHERE feature_id = ?1
           AND planning_revision = ?2
           AND status = ?5",
        params![
            feature_id,
            planning_revision as i64,
            next_status,
            now_ms,
            loaded.status,
        ],
    )?;
    if changed == 0 {
        return Ok(false);
    }
    loaded.status = next_status.to_string();
    if next_status == "uncertain_revision"
        && reconcile_resolved_replan_cap_blocker_in_tx(
            conn,
            feature_id,
            planning_revision,
            loaded.decision_id.as_deref(),
            now_ms,
        )?
    {
        loaded.status = "pending".to_string();
        loaded.decision_id = None;
        loaded.claim_id = None;
        loaded.claimed_at_ms = None;
        loaded.claimed_by_pid = None;
        loaded.revision_feedback = None;
        loaded.claimed_approved_children_json = None;
    }
    Ok(true)
}

fn load_checkpoint_for_claim_in_tx(
    ledger: &RunsLedger,
    feature_id: &str,
    expected_planning_revision: u64,
    expected_plan_sha256: &str,
) -> Result<LoadedCheckpointForClaim, SessionLedgerError> {
    let trimmed_sha = expected_plan_sha256.trim();
    if trimmed_sha.is_empty() {
        return Err(SessionLedgerError::InvalidInput(
            "expected_plan_sha256 must be non-empty".into(),
        ));
    }
    let existing = ledger
        .get_feature_request(feature_id)?
        .ok_or_else(|| SessionLedgerError::NotFound(feature_id.to_string()))?;
    if existing.plan_authorization_state != ConsolePlanAuthorizationState::AwaitingOperator {
        return Err(SessionLedgerError::PlanConflict(format!(
            "feature '{feature_id}' plan is already authorized ({:?})",
            existing.plan_authorization_state
        )));
    }
    if existing.planning_revision != expected_planning_revision {
        return Err(SessionLedgerError::PlanConflict(format!(
            "planning_revision mismatch: expected {}, current {}",
            expected_planning_revision, existing.planning_revision
        )));
    }

    struct CheckpointClaimRow {
        row_rev: i64,
        json_str: String,
        status: String,
        decision_id: Option<String>,
        claim_id: Option<String>,
        claimed_at_ms: Option<i64>,
        claimed_by_pid: Option<i64>,
        revision_feedback: Option<String>,
        claimed_approved_children_json: Option<String>,
    }

    let row: Option<CheckpointClaimRow> = ledger
        .conn
        .query_row(
            "SELECT planning_revision, checkpoint_json, status, decision_id, claim_id,
                    claimed_at_ms, claimed_by_pid, revision_feedback, claimed_approved_children_json
             FROM feature_checkpoints
             WHERE feature_id = ?1",
            params![feature_id],
            |r| {
                Ok(CheckpointClaimRow {
                    row_rev: r.get(0)?,
                    json_str: r.get(1)?,
                    status: r.get(2)?,
                    decision_id: r.get(3)?,
                    claim_id: r.get(4)?,
                    claimed_at_ms: r.get(5)?,
                    claimed_by_pid: r.get(6)?,
                    revision_feedback: r.get(7)?,
                    claimed_approved_children_json: r.get(8)?,
                })
            },
        )
        .optional()?;
    let Some(CheckpointClaimRow {
        row_rev,
        json_str,
        status,
        decision_id,
        claim_id,
        claimed_at_ms,
        claimed_by_pid,
        revision_feedback,
        claimed_approved_children_json,
    }) = row
    else {
        return Err(SessionLedgerError::PlanConflict(format!(
            "no pending server-generated checkpoint exists for feature '{feature_id}'"
        )));
    };

    let pending: CheckpointPackageDto = serde_json::from_str(&json_str)
        .map_err(|e| SessionLedgerError::InvalidInput(format!("corrupt checkpoint JSON: {e}")))?;
    if row_rev != expected_planning_revision as i64
        || pending.planning_revision != expected_planning_revision
    {
        return Err(SessionLedgerError::PlanConflict(format!(
            "pending checkpoint revision {} does not match expected revision {}",
            pending.planning_revision, expected_planning_revision
        )));
    }
    if !pending
        .plan_sha256
        .trim()
        .eq_ignore_ascii_case(trimmed_sha)
    {
        return Err(SessionLedgerError::PlanConflict(
            "expected_plan_sha256 does not match server-generated pending checkpoint".into(),
        ));
    }

    Ok(LoadedCheckpointForClaim {
        feature: existing,
        pending,
        status,
        decision_id,
        claim_id,
        claimed_at_ms,
        claimed_by_pid,
        revision_feedback,
        claimed_approved_children_json,
    })
}

fn load_pending_feature_checkpoint_conn(
    conn: &Connection,
    feature_id: &str,
) -> Result<Option<CheckpointPackageDto>, SessionLedgerError> {
    let table_exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'feature_checkpoints')",
        [],
        |r| Ok(r.get::<_, i64>(0)? != 0),
    )?;
    if !table_exists {
        return Ok(None);
    }
    let sql = if feature_checkpoints_has_status_col(conn)? {
        "SELECT checkpoint_json FROM feature_checkpoints WHERE feature_id = ?1 AND status = 'pending'"
    } else {
        "SELECT checkpoint_json FROM feature_checkpoints WHERE feature_id = ?1"
    };
    let raw: Option<String> = conn
        .query_row(sql, params![feature_id], |r| r.get(0))
        .optional()?;
    let Some(json_str) = raw else {
        return Ok(None);
    };
    let dto: CheckpointPackageDto = serde_json::from_str(&json_str)
        .map_err(|e| SessionLedgerError::InvalidInput(format!("corrupt checkpoint JSON: {e}")))?;
    Ok(Some(dto))
}

fn append_event_in_tx(
    conn: &Connection,
    session_id: &str,
    turn_id: Option<&str>,
    kind: SessionEventKind,
    payload: &Value,
    now_ms: i64,
) -> Result<SessionEvent, SessionLedgerError> {
    let cur_seq: Option<i64> = conn
        .query_row(
            "SELECT last_seq FROM interactive_sessions WHERE session_id = ?1",
            params![session_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(last_seq) = cur_seq else {
        return Err(SessionLedgerError::NotFound(session_id.to_string()));
    };
    let next_seq = last_seq.saturating_add(1);
    let event_id = mint_prefixed_id("evt")?;
    let scrubbed_value = scrub_json_value(payload);
    let scrubbed_json = serde_json::to_string(&scrubbed_value)
        .map_err(|e| SessionLedgerError::InvalidInput(e.to_string()))?;

    conn.execute(
        "INSERT INTO interactive_events (
            session_id, seq, schema_version, event_id, turn_id, kind, payload_json, created_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            session_id,
            next_seq,
            SESSION_EVENT_SCHEMA_VERSION,
            event_id,
            turn_id,
            kind.as_str(),
            scrubbed_json,
            now_ms,
        ],
    )?;
    conn.execute(
        "UPDATE interactive_sessions SET last_seq = ?2, updated_at_ms = ?3 WHERE session_id = ?1",
        params![session_id, next_seq, now_ms],
    )?;

    Ok(SessionEvent {
        schema_version: SESSION_EVENT_SCHEMA_VERSION,
        seq: next_seq,
        event_id,
        session_id: session_id.to_string(),
        turn_id: turn_id.map(str::to_string),
        ts_ms: now_ms,
        kind,
        payload: scrubbed_value,
    })
}

fn load_session_summary_conn(
    conn: &Connection,
    session_id: &str,
) -> Result<Option<SessionSummaryDto>, SessionLedgerError> {
    conn.query_row(
        "SELECT s.session_id, s.profile, s.state, s.project_id, s.repo, s.workitem_id,
                s.pinned_sha, s.harness, s.adapter_mode, s.execution_mode, s.title,
                s.writer_device_id, s.writer_revision, s.writer_lease_exp_ms,
                s.earliest_retained_seq, s.last_seq,
                (SELECT COUNT(*) FROM interactive_approvals a
                  WHERE a.session_id = s.session_id AND a.status = 'pending') AS pending_cnt,
                s.created_by_device, s.created_at_ms, s.updated_at_ms, s.closed_at_ms
         FROM interactive_sessions s
         WHERE s.session_id = ?1",
        params![session_id],
        row_to_session_summary,
    )
    .optional()
    .map_err(SessionLedgerError::from)
}

fn load_latest_writer_attachment_conn(
    conn: &Connection,
    session_id: &str,
) -> Result<Option<SessionAttachmentDto>, SessionLedgerError> {
    conn.query_row(
        "SELECT attachment_id, session_id, device_id, mode, writer_revision, lease_expires_at_ms
         FROM interactive_attachments
         WHERE session_id = ?1 AND mode = 'writer'
         ORDER BY connected_at_ms DESC LIMIT 1",
        params![session_id],
        |row| {
            let mode_str: String = row.get(3)?;
            Ok(SessionAttachmentDto {
                attachment_id: row.get(0)?,
                session_id: row.get(1)?,
                device_id: row.get(2)?,
                mode: AttachmentMode::parse_db_str(&mode_str).unwrap_or(AttachmentMode::Writer),
                writer_revision: row.get(4)?,
                lease_expires_at_ms: row.get(5)?,
            })
        },
    )
    .optional()
    .map_err(SessionLedgerError::from)
}

fn load_approval_record_conn(
    conn: &Connection,
    approval_id: &str,
) -> Result<Option<ApprovalRecord>, SessionLedgerError> {
    conn.query_row(
        "SELECT approval_id, nonce, authorized_principal, session_id, proposal_id,
                operation, target, base_sha, diff_sha256, payload_sha256,
                validation_evidence_sha256, registry_revision, policy_revision,
                required_authority, operation_id, status, decided_by_device,
                decision_idemp_key, execution_result, expires_at_ms, created_at_ms, resolved_at_ms,
                execution_github_hostname
         FROM interactive_approvals
         WHERE approval_id = ?1",
        params![approval_id],
        |r| {
            let req_auth_str: String = r.get(13)?;
            let status_str: String = r.get(15)?;
            Ok(ApprovalRecord {
                manifest: ApprovalManifest {
                    approval_id: r.get(0)?,
                    nonce: r.get(1)?,
                    authorized_principal: r.get(2)?,
                    session_id: r.get(3)?,
                    proposal_id: r.get(4)?,
                    operation: r.get(5)?,
                    target: r.get(6)?,
                    base_sha: r.get(7)?,
                    diff_sha256: r.get(8)?,
                    payload_sha256: r.get(9)?,
                    validation_evidence_sha256: r.get(10)?,
                    registry_revision: r.get(11)?,
                    policy_revision: r.get(12)?,
                    required_authority: RequiredAuthority::parse_db_str(&req_auth_str)
                        .unwrap_or(RequiredAuthority::LocalUds),
                    expires_at_ms: r.get(19)?,
                    status: ApprovalStatus::parse_db_str(&status_str)
                        .unwrap_or(ApprovalStatus::Failed),
                },
                operation_id: r.get(14)?,
                decided_by_device: r.get(16)?,
                decision_idemp_key: r.get(17)?,
                execution_result: r.get(18)?,
                created_at_ms: r.get(20)?,
                resolved_at_ms: r.get(21)?,
                execution_github_hostname: r.get(22)?,
            })
        },
    )
    .optional()
    .map_err(SessionLedgerError::from)
}

fn row_to_session_summary(row: &rusqlite::Row<'_>) -> rusqlite::Result<SessionSummaryDto> {
    let profile_s: String = row.get(1)?;
    let state_s: String = row.get(2)?;
    let exec_s: String = row.get(9)?;
    Ok(SessionSummaryDto {
        session_id: row.get(0)?,
        profile: SessionProfile::parse_db_str(&profile_s).unwrap_or(SessionProfile::ProjectAssist),
        state: SessionState::parse_db_str(&state_s).unwrap_or(SessionState::Idle),
        project_id: row.get(3)?,
        repo: row.get(4)?,
        workitem_id: row.get(5)?,
        pinned_sha: row.get(6)?,
        harness: row.get(7)?,
        adapter_mode: row.get(8)?,
        execution_mode: SessionExecutionMode::parse_db_str(&exec_s)
            .unwrap_or(SessionExecutionMode::DisposableRunner),
        title: row.get(10)?,
        writer_device_id: row.get(11)?,
        writer_revision: row.get(12)?,
        writer_lease_exp_ms: row.get(13)?,
        earliest_retained_seq: row.get(14)?,
        last_seq: row.get(15)?,
        pending_approval_count: row.get::<_, i64>(16)?.max(0) as u64,
        created_by_device: row.get(17)?,
        created_at_ms: row.get(18)?,
        updated_at_ms: row.get(19)?,
        closed_at_ms: row.get(20)?,
    })
}

fn row_to_turn_dto(row: &rusqlite::Row<'_>) -> rusqlite::Result<SessionTurnDto> {
    let state_s: String = row.get(7)?;
    Ok(SessionTurnDto {
        turn_id: row.get(0)?,
        session_id: row.get(1)?,
        turn_index: row.get(2)?,
        workflow_id: row.get(3)?,
        prompt_redacted: row.get(4)?,
        harness: row.get(5)?,
        model: row.get(6)?,
        state: SessionTurnState::parse_db_str(&state_s).unwrap_or(SessionTurnState::Queued),
        resumed_from_summary: row.get::<_, i64>(8)? != 0,
        failure_bucket: row.get(9)?,
        fault_code: row.get(10)?,
        input_tokens: row.get(11)?,
        output_tokens: row.get(12)?,
        cached_tokens: row.get(13)?,
        started_at_ms: row.get(14)?,
        finished_at_ms: row.get(15)?,
        created_at_ms: row.get(16)?,
    })
}

fn row_to_proposal_dto(row: &rusqlite::Row<'_>) -> rusqlite::Result<SessionProposalDto> {
    let origin_s: String = row.get(4)?;
    let kind_s: String = row.get(5)?;
    Ok(SessionProposalDto {
        proposal_id: row.get(0)?,
        session_id: row.get(1)?,
        session_id_audit: row.get(2)?,
        turn_id: row.get(3)?,
        origin: ProposalOrigin::parse_db_str(&origin_s).unwrap_or(ProposalOrigin::AgentTurn),
        proposal_kind: ProposalKind::parse_db_str(&kind_s).unwrap_or(ProposalKind::ConfigChange),
        operation: row.get(6)?,
        target: row.get(7)?,
        base_sha: row.get(8)?,
        diff_sha256: row.get(9)?,
        payload_sha256: row.get(10)?,
        validation_evidence_sha256: row.get(11)?,
        registry_revision: row.get(12)?,
        policy_revision: row.get(13)?,
        summary: row.get(14)?,
        diff_text: row.get(15)?,
        created_at_ms: row.get(16)?,
    })
}

fn row_to_feature_summary(row: &rusqlite::Row<'_>) -> rusqlite::Result<FeatureSummaryDto> {
    let inv_s: String = row.get(5)?;
    let auth_s: String = row.get(9)?;
    let limits_raw: String = row.get(11)?;
    let limits: ConsoleFeaturePlanningLimits =
        serde_json::from_str(&limits_raw).unwrap_or_default();
    Ok(FeatureSummaryDto {
        feature_id: row.get(0)?,
        project_id: row.get(1)?,
        repo: row.get(2)?,
        parent_issue_number: row.get::<_, i64>(3)?.max(0) as u64,
        workitem_id: row.get(4)?,
        involvement: ConsoleFeatureInvolvement::parse_db_str(&inv_s)
            .unwrap_or(ConsoleFeatureInvolvement::Checkpoint),
        request_body_sha256: row.get(6)?,
        planning_revision: row.get::<_, i64>(7)?.max(1) as u64,
        policy_revision: row.get(8)?,
        plan_authorization_state: ConsolePlanAuthorizationState::parse_db_str(&auth_s)
            .unwrap_or(ConsolePlanAuthorizationState::AwaitingOperator),
        authorized_plan_sha256: row.get(10)?,
        limits,
        open_blocker_count: row.get::<_, i64>(12)?.max(0) as u64,
        created_by_principal: row.get(13)?,
        created_at_ms: row.get(14)?,
        updated_at_ms: row.get(15)?,
    })
}

fn row_to_blocker_dto(row: &rusqlite::Row<'_>) -> rusqlite::Result<HumanOnlyBlockerDto> {
    let kind_s: String = row.get(3)?;
    let kind = ConsoleHumanOnlyBlockerKind::parse_db_str(&kind_s)
        .unwrap_or(ConsoleHumanOnlyBlockerKind::MissingCredential);
    let ver_raw: String = row.get(6)?;
    let verification = serde_json::from_str(&ver_raw).unwrap_or_else(|_| json!({}));
    let status_s: String = row.get(8)?;
    Ok(HumanOnlyBlockerDto {
        blocker_id: row.get(0)?,
        feature_id: row.get(1)?,
        workitem_id: row.get(2)?,
        kind,
        summary: row.get(4)?,
        required_action: row.get(5)?,
        verification,
        planning_revision: row.get::<_, i64>(7)?.max(1) as u64,
        status: ConsoleHumanOnlyBlockerStatus::parse_db_str(&status_s)
            .unwrap_or(ConsoleHumanOnlyBlockerStatus::Open),
        host_privileged: kind.is_host_privileged(),
        resolved_by_principal: row.get(9)?,
        created_at_ms: row.get(10)?,
        resolved_at_ms: row.get(11)?,
    })
}
