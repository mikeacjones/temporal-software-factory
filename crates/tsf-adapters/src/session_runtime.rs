//! Interactive Agent Session Runtime, 3-CLI Streaming Adapters (`codex`, `agy`, `claude`),
//! Sanitized Continuation Artifact Store + Deterministic Transcript-Summary Fallback, and
//! Per-Harness Concurrency / Clean `/interrupt` Control (Spec §1.1–§1.5, §2.1–§2.5, ADR-0017).
//!
//! Non-negotiable invariants enforced here:
//! 1. **Zero bare-host model execution**: Every model-backed turn MUST run inside
//!    `SessionExecutionMode::BootstrapContainer` (`host_onboarding`) or
//!    `SessionExecutionMode::DisposableRunner` (`repo_onboarding`, `project_assist`,
//!    `pipeline_authoring`). `DeterministicLocal` is rejected for model execution.
//! 2. **Commit-before-wakeup**: Every normalized stream event is committed to SQLite
//!    `interactive_events` BEFORE signaling `RunsLedger::session_event_notifier()`.
//! 3. **Credential-free continuation & automatic summary fallback**: Continuation artifacts
//!    stored at `<state_dir>/session-continuations/<session_id>/bundle.json` (`0700`/`0600`)
//!    exclude credentials/executable config, pass secret scrubbing, and verify `continuation_sha256`
//!    before restore; any missing/corrupt/mismatched bundle or CLI `resume_failed` automatically
//!    falls back to a deterministic redacted transcript summary (`<= 32 KiB`) built from
//!    `RunsLedger` events and sets `interactive_turns.resumed_from_summary = 1`.
//! 4. **Owning-workflow-ID container labels**: Disposable turn containers carry
//!    `tsf.managed=true`, `tsf.run_id=<ulid>`, `tsf.owner_workflow_id=session-turn/<sid>/<tid>`,
//!    and `tsf.run_kind=session_turn` so `OrphanReaper` never reaps live session turns.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::future::Future;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::sync::Notify;
use tsf_policy::console_contracts::{
    SessionEventKind, SessionExecutionMode, SessionProfile, SessionTurnDto, SessionTurnState,
};
use tsf_policy::id::RunId;

use crate::crypto::sha256_hex;
use crate::ledger::{ImmediateTx, RunsLedger};
use crate::ledger_sessions::{SessionLedgerError, scrub_json_value, scrub_secrets};
use crate::reaper::{
    DOCKER_LABEL_OWNER_WORKFLOW_ID, DOCKER_LABEL_RUN_KIND, RUN_KIND_SESSION_TURN,
};
use crate::runner::{Runner, TSF_MANAGED_LABEL};
use crate::time::current_unix_ms;

/// Maximum serialized continuation bundle size per session (`16 MiB`, Spec §2.1).
pub const MAX_CONTINUATION_BUNDLE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum deterministic redacted transcript-summary fallback size (`32 KiB`, Spec §2.1).
pub const MAX_TRANSCRIPT_SUMMARY_BYTES: usize = 32 * 1024;

/// Relative subdirectory under `<state_dir>` storing sanitized continuation bundles.
pub const SESSION_CONTINUATIONS_SUBDIR: &str = "session-continuations";

/// Errors returned by the Interactive Session Runtime.
#[derive(Debug, Error)]
pub enum SessionRuntimeError {
    #[error("bare-host model execution is forbidden (profile={profile:?}, execution_mode={execution_mode:?})")]
    BareHostExecutionForbidden {
        profile: SessionProfile,
        execution_mode: SessionExecutionMode,
    },

    #[error("concurrency cap reached for harness '{harness}' ({active}/{cap})")]
    ConcurrencyCapExceeded {
        harness: String,
        active: usize,
        cap: usize,
    },

    #[error("unsafe session_id '{0}'")]
    UnsafeSessionId(String),

    #[error("continuation artifact exceeds {MAX_CONTINUATION_BUNDLE_BYTES}-byte ceiling ({0} bytes)")]
    ContinuationTooLarge(usize),

    #[error("session ledger error: {0}")]
    Ledger(#[from] SessionLedgerError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("turn executor error: {0}")]
    Executor(String),
}

// ---------------------------------------------------------------------------
// Zero Bare-Host Execution Policy & Container / CLI Invocation Builders
// ---------------------------------------------------------------------------

/// Enforce the zero bare-host model execution invariant (Spec §1.2, §1.5, ADR-0017).
///
/// - `HostOnboarding` MUST execute inside `SessionExecutionMode::BootstrapContainer`.
/// - `RepoOnboarding`, `ProjectAssist`, and `PipelineAuthoring` MUST execute inside
///   `SessionExecutionMode::DisposableRunner`.
/// - `DeterministicLocal` is strictly rejected for model-backed turns.
pub fn validate_session_execution_mode(
    profile: SessionProfile,
    execution_mode: SessionExecutionMode,
) -> Result<(), SessionRuntimeError> {
    match (profile, execution_mode) {
        (SessionProfile::HostOnboarding, SessionExecutionMode::BootstrapContainer) => Ok(()),
        (
            SessionProfile::RepoOnboarding
            | SessionProfile::ProjectAssist
            | SessionProfile::PipelineAuthoring,
            SessionExecutionMode::DisposableRunner,
        ) => Ok(()),
        _ => Err(SessionRuntimeError::BareHostExecutionForbidden {
            profile,
            execution_mode,
        }),
    }
}

/// Canonical owning workflow ID for an interactive Agent turn (`session-turn/<session_id>/<turn_id>`).
pub fn session_turn_workflow_id(session_id: &str, turn_id: &str) -> String {
    format!("session-turn/{session_id}/{turn_id}")
}

/// Build disposable Docker `run -d` arguments for an interactive session turn container,
/// enforcing zero host mounts for `BootstrapContainer` and tagging `tsf.owner_workflow_id`
/// and `tsf.run_kind=session_turn` for `OrphanReaper` fencing.
pub fn build_disposable_turn_container_args(
    run_id: RunId,
    session_id: &str,
    turn_id: &str,
    execution_mode: SessionExecutionMode,
    image: &str,
    env: &[(String, String)],
) -> Result<Vec<String>, SessionRuntimeError> {
    if execution_mode == SessionExecutionMode::DeterministicLocal {
        return Err(SessionRuntimeError::BareHostExecutionForbidden {
            profile: SessionProfile::HostOnboarding,
            execution_mode,
        });
    }
    let owner_wf = session_turn_workflow_id(session_id, turn_id);
    let container_name = format!("tsf-session-{run_id}");
    let mut args = vec![
        "run".to_string(),
        "-d".to_string(),
        "--init".to_string(),
        "--name".to_string(),
        container_name,
        "--label".to_string(),
        TSF_MANAGED_LABEL.to_string(),
        "--label".to_string(),
        format!("tsf.run_id={run_id}"),
        "--label".to_string(),
        format!("{DOCKER_LABEL_OWNER_WORKFLOW_ID}={owner_wf}"),
        "--label".to_string(),
        format!("{DOCKER_LABEL_RUN_KIND}={RUN_KIND_SESSION_TURN}"),
        "--label".to_string(),
        format!("tsf.workflow_id={owner_wf}"),
    ];

    match execution_mode {
        SessionExecutionMode::BootstrapContainer => {
            // Isolated disposable Codex bootstrap container (Spec §1.5, ADR-0017):
            // non-root, read-only rootfs, zero host mounts, zero docker.sock, dropped caps.
            args.extend([
                "--read-only".to_string(),
                "--cap-drop=ALL".to_string(),
                "--security-opt=no-new-privileges:true".to_string(),
                "--memory=4g".to_string(),
                "--memory-swap=4g".to_string(),
                "--cpus=2".to_string(),
                "--pids-limit=256".to_string(),
                "--tmpfs".to_string(),
                "/tmp:rw,noexec,nosuid,size=512m".to_string(),
            ]);
        }
        SessionExecutionMode::DisposableRunner => {
            args.extend([
                "--memory=8g".to_string(),
                "--memory-swap=8g".to_string(),
                "--cpus=4".to_string(),
                "--pids-limit=1024".to_string(),
                "--tmpfs".to_string(),
                "/tmp:rw,exec,size=2g".to_string(),
            ]);
        }
        SessionExecutionMode::DeterministicLocal => unreachable!("checked above"),
    }

    for (k, v) in env {
        args.push("-e".to_string());
        args.push(format!("{k}={v}"));
    }

    args.push(image.to_string());
    args.push("sleep".to_string());
    args.push("infinity".to_string());
    Ok(args)
}

/// Concrete CLI streaming adapter mode (Spec §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InteractiveCliAdapterKind {
    CodexAppServer,
    CodexExecFallback,
    AgyStreamJson,
    ClaudeStreamJson,
}

impl InteractiveCliAdapterKind {
    pub fn from_harness_and_mode(harness: &str, adapter_mode: Option<&str>) -> Self {
        let h = harness.trim().to_ascii_lowercase();
        let m = adapter_mode.unwrap_or("").trim().to_ascii_lowercase();
        match h.as_str() {
            "codex" => {
                if m == "exec_fallback" || m == "exec" {
                    Self::CodexExecFallback
                } else {
                    Self::CodexAppServer
                }
            }
            "claude" => Self::ClaudeStreamJson,
            _ => Self::AgyStreamJson,
        }
    }

    pub const fn harness_str(self) -> &'static str {
        match self {
            Self::CodexAppServer | Self::CodexExecFallback => "codex",
            Self::AgyStreamJson => "agy",
            Self::ClaudeStreamJson => "claude",
        }
    }

    pub const fn adapter_mode_str(self) -> &'static str {
        match self {
            Self::CodexAppServer => "app_server",
            Self::CodexExecFallback => "exec_fallback",
            Self::AgyStreamJson | Self::ClaudeStreamJson => "stream_json",
        }
    }
}

/// Constructed CLI command specification executed INSIDE a disposable container/VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InteractiveCliInvocation {
    pub program: String,
    pub args: Vec<String>,
    pub stdin_payload: Option<String>,
    pub env_set: Vec<(String, String)>,
    pub env_unset: Vec<String>,
}

/// Construct the Spec §2.1 CLI invocation for `codex`, `agy`, or optional `claude`
/// strictly intended for execution inside a disposable container/VM.
pub fn build_cli_turn_invocation(
    kind: InteractiveCliAdapterKind,
    prompt: &str,
    cli_session_ref: Option<&str>,
    mcp_config_path: Option<&str>,
    timeout_secs: u64,
) -> InteractiveCliInvocation {
    let resume_ref = cli_session_ref
        .map(str::trim)
        .filter(|s| !s.is_empty());

    match kind {
        InteractiveCliAdapterKind::CodexAppServer => {
            let mut init_reqs = Vec::new();
            if let Some(tid) = resume_ref {
                init_reqs.push(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "thread/resume",
                        "params": { "threadId": tid, "sandbox": "read-only" }
                    })
                    .to_string(),
                );
            } else {
                init_reqs.push(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "thread/start",
                        "params": { "sandbox": "read-only" }
                    })
                    .to_string(),
                );
            }
            init_reqs.push(
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "turn/start",
                    "params": {
                        "input": [{ "type": "text", "text": prompt }],
                        "sandboxPolicy": { "type": "readOnly", "networkAccess": false }
                    }
                })
                .to_string(),
            );
            InteractiveCliInvocation {
                program: "codex".to_string(),
                args: vec!["app-server".to_string(), "--stdio".to_string()],
                stdin_payload: Some(init_reqs.join("\n") + "\n"),
                env_set: Vec::new(),
                env_unset: Vec::new(),
            }
        }
        InteractiveCliAdapterKind::CodexExecFallback => {
            let mut args = vec![
                "-s".to_string(),
                "read-only".to_string(),
                "-a".to_string(),
                "never".to_string(),
                "exec".to_string(),
            ];
            if let Some(tid) = resume_ref {
                args.push("resume".to_string());
                args.push(tid.to_string());
                args.push("--json".to_string());
                args.push("-".to_string());
            } else {
                args.push("--json".to_string());
                args.push("--strict-config".to_string());
                args.push("-".to_string());
            }
            InteractiveCliInvocation {
                program: "codex".to_string(),
                args,
                stdin_payload: Some(prompt.to_string()),
                env_set: Vec::new(),
                env_unset: Vec::new(),
            }
        }
        InteractiveCliAdapterKind::AgyStreamJson => {
            let mut args = vec!["--no-server".to_string()];
            if let Some(conv_id) = resume_ref {
                args.push("--resume".to_string());
                args.push(conv_id.to_string());
            }
            args.push(format!("-p={prompt}"));
            args.push("--output-format".to_string());
            args.push("stream-json".to_string());
            args.push("--print-timeout".to_string());
            args.push(format!("{timeout_secs}s"));
            InteractiveCliInvocation {
                program: "agy".to_string(),
                args,
                stdin_payload: None,
                env_set: vec![(
                    "AGY_CLI_FORCE_FILE_TOKEN_STORAGE".to_string(),
                    "true".to_string(),
                )],
                env_unset: vec!["DBUS_SESSION_BUS_ADDRESS".to_string()],
            }
        }
        InteractiveCliAdapterKind::ClaudeStreamJson => {
            let mut args = vec![
                "-p".to_string(),
                "--verbose".to_string(),
                "--output-format".to_string(),
                "stream-json".to_string(),
                "--include-partial-messages".to_string(),
                "--tools".to_string(),
                "Read,Glob,Grep".to_string(),
                "--permission-mode".to_string(),
                "plan".to_string(),
                "--permission-prompts".to_string(),
                "none".to_string(),
                "--strict-mcp-config".to_string(),
                "--setting-sources".to_string(),
                String::new(),
            ];
            if let Some(mcp_path) = mcp_config_path {
                args.push("--mcp-config".to_string());
                args.push(mcp_path.to_string());
            }
            if let Some(sid) = resume_ref {
                args.push("--resume".to_string());
                args.push(sid.to_string());
            }
            InteractiveCliInvocation {
                program: "claude".to_string(),
                args,
                stdin_payload: Some(prompt.to_string()),
                env_set: Vec::new(),
                env_unset: Vec::new(),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 3-CLI Streaming Protocol Parsers (Codex, Antigravity, Claude)
// ---------------------------------------------------------------------------

/// Channel for `assistant.delta` streaming chunks (Spec §2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeltaChannel {
    Text,
    Reasoning,
}

impl DeltaChannel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Reasoning => "reasoning",
        }
    }
}

/// Normalized streaming event emitted by any of the 3 CLI adapters before ledger persistence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NormalizedCliEvent {
    SessionRefCaptured(String),
    TurnStarted {
        model: Option<String>,
        cli_session_ref: Option<String>,
    },
    AssistantDelta {
        channel: DeltaChannel,
        text: String,
    },
    AssistantCompleted {
        text: String,
        stop_reason: Option<String>,
    },
    ToolStarted {
        call_id: String,
        tool_name: String,
        source: String,
        args_summary: String,
    },
    ToolCompleted {
        call_id: String,
        tool_name: String,
        status: String,
        duration_ms: i64,
        result_summary: String,
    },
    UsageUpdated {
        input_tokens: i64,
        output_tokens: i64,
        cached_tokens: Option<i64>,
    },
    TurnCompleted {
        final_text: Option<String>,
    },
    TurnInterrupted {
        reason: String,
        usage_recovered: bool,
    },
    TurnFailed {
        failure_bucket: String,
        fault_code: Option<String>,
        message: String,
        resumable: bool,
        resume_failed: bool,
    },
}

/// Stateful per-turn streaming parser for any of the 3 CLIs.
pub trait InteractiveStreamParser: Send {
    fn adapter_kind(&self) -> InteractiveCliAdapterKind;
    fn parse_line(&mut self, raw_line: &str) -> Vec<NormalizedCliEvent>;
    fn cli_session_ref(&self) -> Option<&str>;
}

/// Construct the concrete streaming parser for `kind`.
pub fn make_stream_parser(kind: InteractiveCliAdapterKind) -> Box<dyn InteractiveStreamParser> {
    match kind {
        InteractiveCliAdapterKind::CodexAppServer => Box::new(CodexStreamParser::app_server()),
        InteractiveCliAdapterKind::CodexExecFallback => Box::new(CodexStreamParser::exec_fallback()),
        InteractiveCliAdapterKind::AgyStreamJson => Box::new(AgyStreamParser::default()),
        InteractiveCliAdapterKind::ClaudeStreamJson => Box::new(ClaudeStreamParser::default()),
    }
}

/// Detect whether an error message from any CLI indicates a resume failure
/// (missing thread/conversation, corrupt rollout, or CLI version/schema drift).
fn is_resume_failure_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("resume_failed")
        || lower.contains("failed to resume")
        || lower.contains("cannot resume")
        || lower.contains("thread not found")
        || lower.contains("conversation not found")
        || lower.contains("session not found")
        || lower.contains("invalid rollout")
        || lower.contains("corrupt continuation")
        || lower.contains("schema drift")
}

/// Streaming parser for Codex (`codex app-server --stdio` JSON-RPC 2.0 primary AND
/// `codex exec --json` JSONL fallback).
#[derive(Debug, Default)]
pub struct CodexStreamParser {
    mode: Option<InteractiveCliAdapterKind>,
    thread_id: Option<String>,
    saw_tool_starts: BTreeSet<String>,
}

impl CodexStreamParser {
    pub fn app_server() -> Self {
        Self {
            mode: Some(InteractiveCliAdapterKind::CodexAppServer),
            thread_id: None,
            saw_tool_starts: BTreeSet::new(),
        }
    }

    pub fn exec_fallback() -> Self {
        Self {
            mode: Some(InteractiveCliAdapterKind::CodexExecFallback),
            thread_id: None,
            saw_tool_starts: BTreeSet::new(),
        }
    }

    fn capture_thread_id(&mut self, val: &Value, events: &mut Vec<NormalizedCliEvent>) {
        let found = val
            .get("thread_id")
            .and_then(Value::as_str)
            .or_else(|| val.pointer("/result/thread/id").and_then(Value::as_str))
            .or_else(|| val.pointer("/result/threadId").and_then(Value::as_str))
            .or_else(|| val.pointer("/params/threadId").and_then(Value::as_str))
            .or_else(|| val.pointer("/params/thread/id").and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let Some(tid) = found
            && self.thread_id.as_deref() != Some(tid)
        {
            self.thread_id = Some(tid.to_string());
            events.push(NormalizedCliEvent::SessionRefCaptured(tid.to_string()));
        }
    }
}

impl InteractiveStreamParser for CodexStreamParser {
    fn adapter_kind(&self) -> InteractiveCliAdapterKind {
        self.mode.unwrap_or(InteractiveCliAdapterKind::CodexAppServer)
    }

    fn cli_session_ref(&self) -> Option<&str> {
        self.thread_id.as_deref()
    }

    fn parse_line(&mut self, raw_line: &str) -> Vec<NormalizedCliEvent> {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            return Vec::new();
        }
        let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
            return Vec::new();
        };

        let mut events = Vec::new();
        self.capture_thread_id(&v, &mut events);

        // 1. JSON-RPC 2.0 error response (`codex app-server`)
        if let Some(err) = v.get("error") {
            let msg = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("codex app-server error")
                .to_string();
            let resume_failed = is_resume_failure_message(&msg)
                || err
                    .pointer("/data/code")
                    .and_then(Value::as_str)
                    .is_some_and(|c| c.eq_ignore_ascii_case("resume_failed"));
            events.push(NormalizedCliEvent::TurnFailed {
                failure_bucket: if resume_failed {
                    "continuation_resume_failed".to_string()
                } else {
                    "runner_fault".to_string()
                },
                fault_code: Some(if resume_failed {
                    "resume_failed".to_string()
                } else {
                    "codex_rpc_error".to_string()
                }),
                message: msg,
                resumable: true,
                resume_failed,
            });
            return events;
        }

        // 2. JSON-RPC 2.0 notification (`codex app-server`)
        if let Some(method) = v.get("method").and_then(Value::as_str) {
            let params = v.get("params").unwrap_or(&Value::Null);
            match method {
                "turn/started" => {
                    let model = params
                        .get("model")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    events.push(NormalizedCliEvent::TurnStarted {
                        model,
                        cli_session_ref: self.thread_id.clone(),
                    });
                }
                "item/agentMessage/delta" | "item/agent_message/delta" => {
                    if let Some(delta) = params
                        .get("delta")
                        .or_else(|| params.get("text"))
                        .and_then(Value::as_str)
                        && !delta.is_empty()
                    {
                        events.push(NormalizedCliEvent::AssistantDelta {
                            channel: DeltaChannel::Text,
                            text: delta.to_string(),
                        });
                    }
                }
                "item/reasoning/summaryTextDelta"
                | "item/reasoning/textDelta"
                | "item/reasoning/delta" => {
                    if let Some(delta) = params
                        .get("delta")
                        .or_else(|| params.get("text"))
                        .and_then(Value::as_str)
                        && !delta.is_empty()
                    {
                        events.push(NormalizedCliEvent::AssistantDelta {
                            channel: DeltaChannel::Reasoning,
                            text: delta.to_string(),
                        });
                    }
                }
                "item/started" => {
                    if let Some(item) = params.get("item") {
                        self.parse_codex_item_started(item, &mut events);
                    }
                }
                "item/completed" => {
                    if let Some(item) = params.get("item") {
                        self.parse_codex_item_completed(item, &mut events);
                    }
                }
                "thread/tokenUsage/updated" => {
                    let usage = params.get("tokenUsage").or_else(|| params.get("usage")).unwrap_or(params);
                    if let Some(u) = extract_usage_event(usage) {
                        events.push(u);
                    }
                }
                "turn/completed" => {
                    if let Some(usage) = params.get("usage").and_then(extract_usage_event) {
                        events.push(usage);
                    }
                    let status = params
                        .pointer("/turn/status")
                        .or_else(|| params.get("status"))
                        .and_then(Value::as_str)
                        .unwrap_or("completed");
                    match status {
                        "interrupted" => events.push(NormalizedCliEvent::TurnInterrupted {
                            reason: "operator".to_string(),
                            usage_recovered: true,
                        }),
                        "failed" => {
                            let msg = params
                                .pointer("/turn/error/message")
                                .or_else(|| params.get("error"))
                                .and_then(Value::as_str)
                                .unwrap_or("codex turn failed")
                                .to_string();
                            let resume_failed = is_resume_failure_message(&msg);
                            events.push(NormalizedCliEvent::TurnFailed {
                                failure_bucket: "task_failure".to_string(),
                                fault_code: None,
                                message: msg,
                                resumable: true,
                                resume_failed,
                            });
                        }
                        _ => {
                            let final_text = params
                                .get("finalMessage")
                                .or_else(|| params.get("text"))
                                .and_then(Value::as_str)
                                .map(str::to_string);
                            events.push(NormalizedCliEvent::TurnCompleted { final_text });
                        }
                    }
                }
                _ => {}
            }
            return events;
        }

        // 3. `codex exec --json` JSONL frames
        if let Some(evt_type) = v.get("type").and_then(Value::as_str) {
            match evt_type {
                "thread.started" => {
                    // thread_id already captured above
                }
                "turn.started" => {
                    let model = v.get("model").and_then(Value::as_str).map(str::to_string);
                    events.push(NormalizedCliEvent::TurnStarted {
                        model,
                        cli_session_ref: self.thread_id.clone(),
                    });
                }
                "item.started" => {
                    if let Some(item) = v.get("item") {
                        self.parse_codex_item_started(item, &mut events);
                    }
                }
                "item.completed" => {
                    if let Some(item) = v.get("item") {
                        self.parse_codex_item_completed(item, &mut events);
                    }
                }
                "turn.completed" => {
                    if let Some(usage) = v.get("usage").and_then(extract_usage_event) {
                        events.push(usage);
                    }
                    events.push(NormalizedCliEvent::TurnCompleted { final_text: None });
                }
                "turn.failed" | "error" => {
                    let msg = v
                        .get("message")
                        .or_else(|| v.pointer("/error/message"))
                        .and_then(Value::as_str)
                        .unwrap_or("codex error")
                        .to_string();
                    // Ignore transient reconnect notices from `codex exec --json`.
                    if evt_type == "error" && msg.starts_with("Reconnecting...") {
                        return events;
                    }
                    let resume_failed = is_resume_failure_message(&msg);
                    events.push(NormalizedCliEvent::TurnFailed {
                        failure_bucket: if resume_failed {
                            "continuation_resume_failed".to_string()
                        } else {
                            "runner_fault".to_string()
                        },
                        fault_code: if resume_failed {
                            Some("resume_failed".to_string())
                        } else {
                            None
                        },
                        message: msg,
                        resumable: true,
                        resume_failed,
                    });
                }
                _ => {}
            }
        }

        events
    }
}

impl CodexStreamParser {
    fn parse_codex_item_started(&mut self, item: &Value, events: &mut Vec<NormalizedCliEvent>) {
        let item_type = item.get("type").and_then(Value::as_str).unwrap_or("");
        match item_type {
            "mcp_tool_call" | "mcpToolCall" | "command_execution" | "commandExecution" => {
                let call_id = item
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("tool_call")
                    .to_string();
                if self.saw_tool_starts.insert(call_id.clone()) {
                    let tool_name = item
                        .get("tool")
                        .or_else(|| item.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or(item_type)
                        .to_string();
                    let source = if item_type.contains("mcp") || item_type.contains("Mcp") {
                        "tsf_mcp".to_string()
                    } else {
                        "builtin".to_string()
                    };
                    let args_summary = item
                        .get("arguments")
                        .or_else(|| item.get("command"))
                        .map(|a| a.to_string())
                        .unwrap_or_default();
                    events.push(NormalizedCliEvent::ToolStarted {
                        call_id,
                        tool_name,
                        source,
                        args_summary,
                    });
                }
            }
            _ => {}
        }
    }

    fn parse_codex_item_completed(&mut self, item: &Value, events: &mut Vec<NormalizedCliEvent>) {
        let item_type = item.get("type").and_then(Value::as_str).unwrap_or("");
        match item_type {
            "agent_message" | "agentMessage" => {
                if let Some(text) = item.get("text").and_then(Value::as_str)
                    && !text.is_empty()
                {
                    let stop_reason = item
                        .get("phase")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    events.push(NormalizedCliEvent::AssistantCompleted {
                        text: text.to_string(),
                        stop_reason,
                    });
                }
            }
            "reasoning" => {
                let text = item
                    .get("text")
                    .or_else(|| item.get("summary"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !text.is_empty() {
                    events.push(NormalizedCliEvent::AssistantDelta {
                        channel: DeltaChannel::Reasoning,
                        text: text.to_string(),
                    });
                }
            }
            "mcp_tool_call" | "mcpToolCall" | "command_execution" | "commandExecution" => {
                let call_id = item
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("tool_call")
                    .to_string();
                let tool_name = item
                    .get("tool")
                    .or_else(|| item.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or(item_type)
                    .to_string();
                let source = if item_type.contains("mcp") || item_type.contains("Mcp") {
                    "tsf_mcp".to_string()
                } else {
                    "builtin".to_string()
                };
                if self.saw_tool_starts.insert(call_id.clone()) {
                    events.push(NormalizedCliEvent::ToolStarted {
                        call_id: call_id.clone(),
                        tool_name: tool_name.clone(),
                        source,
                        args_summary: String::new(),
                    });
                }
                let is_err = item.get("error").is_some_and(|e| !e.is_null())
                    || item
                        .get("status")
                        .and_then(Value::as_str)
                        .is_some_and(|s| s.eq_ignore_ascii_case("error") || s.eq_ignore_ascii_case("failed"));
                let result_summary = item
                    .get("result")
                    .or_else(|| item.get("output"))
                    .or_else(|| item.get("error"))
                    .map(|r| r.to_string())
                    .unwrap_or_default();
                events.push(NormalizedCliEvent::ToolCompleted {
                    call_id,
                    tool_name,
                    status: if is_err { "error" } else { "ok" }.to_string(),
                    duration_ms: item
                        .get("duration_ms")
                        .and_then(Value::as_i64)
                        .unwrap_or(0),
                    result_summary,
                });
            }
            _ => {}
        }
    }
}

/// Streaming parser for Antigravity (`agy --output-format stream-json`).
#[derive(Debug, Default)]
pub struct AgyStreamParser {
    conversation_id: Option<String>,
    saw_assistant_completed: bool,
}

impl InteractiveStreamParser for AgyStreamParser {
    fn adapter_kind(&self) -> InteractiveCliAdapterKind {
        InteractiveCliAdapterKind::AgyStreamJson
    }

    fn cli_session_ref(&self) -> Option<&str> {
        self.conversation_id.as_deref()
    }

    fn parse_line(&mut self, raw_line: &str) -> Vec<NormalizedCliEvent> {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            return Vec::new();
        }
        let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
            return Vec::new();
        };

        let mut events = Vec::new();
        if let Some(cid) = v
            .get("conversation_id")
            .or_else(|| v.pointer("/result/conversation_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && self.conversation_id.as_deref() != Some(cid)
        {
            self.conversation_id = Some(cid.to_string());
            events.push(NormalizedCliEvent::SessionRefCaptured(cid.to_string()));
        }

        let event_kind = v
            .get("event")
            .or_else(|| v.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("");

        match event_kind {
            "init" => {
                let model = v
                    .pointer("/init/model")
                    .or_else(|| v.get("model"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                events.push(NormalizedCliEvent::TurnStarted {
                    model,
                    cli_session_ref: self.conversation_id.clone(),
                });
            }
            "agent_response" => {
                let body = v.get("agent_response").unwrap_or(&v);
                if let Some(delta) = body
                    .get("text_delta")
                    .or_else(|| body.get("delta"))
                    .and_then(Value::as_str)
                    && !delta.is_empty()
                {
                    events.push(NormalizedCliEvent::AssistantDelta {
                        channel: DeltaChannel::Text,
                        text: delta.to_string(),
                    });
                }
                if let Some(r_delta) = body
                    .get("reasoning_delta")
                    .or_else(|| body.get("thought_delta"))
                    .and_then(Value::as_str)
                    && !r_delta.is_empty()
                {
                    events.push(NormalizedCliEvent::AssistantDelta {
                        channel: DeltaChannel::Reasoning,
                        text: r_delta.to_string(),
                    });
                }
                if let Some(full) = body.get("text").and_then(Value::as_str)
                    && !full.is_empty()
                    && body.get("done").and_then(Value::as_bool).unwrap_or(false)
                {
                    self.saw_assistant_completed = true;
                    events.push(NormalizedCliEvent::AssistantCompleted {
                        text: full.to_string(),
                        stop_reason: Some("end_turn".to_string()),
                    });
                }
            }
            "step_update" => {
                if let Some(step) = v.get("step_update") {
                    let step_type = step.get("step_type").and_then(Value::as_str).unwrap_or("");
                    let state = step.get("state").and_then(Value::as_str).unwrap_or("");
                    let call_id = step
                        .get("call_id")
                        .and_then(Value::as_str)
                        .map(str::to_string)
                        .or_else(|| {
                            step.get("step_index")
                                .and_then(Value::as_u64)
                                .map(|i| format!("step_{i}"))
                        })
                        .unwrap_or_else(|| "step_0".to_string());

                    match step_type {
                        "tool" => {
                            let tool_name = step
                                .get("tool_name")
                                .and_then(Value::as_str)
                                .unwrap_or("unknown_tool")
                                .to_string();
                            let source = if tool_name.starts_with("session_")
                                || tool_name.starts_with("tsf")
                            {
                                "tsf_mcp".to_string()
                            } else {
                                "builtin".to_string()
                            };
                            if state.eq_ignore_ascii_case("ACTIVE")
                                || state.eq_ignore_ascii_case("RUNNING")
                            {
                                let args_summary = step
                                    .get("args")
                                    .map(|a| a.to_string())
                                    .unwrap_or_default();
                                events.push(NormalizedCliEvent::ToolStarted {
                                    call_id,
                                    tool_name,
                                    source,
                                    args_summary,
                                });
                            } else if state.eq_ignore_ascii_case("DONE")
                                || state.eq_ignore_ascii_case("ERROR")
                                || state.eq_ignore_ascii_case("FAILED")
                            {
                                let status = if state.eq_ignore_ascii_case("DONE") {
                                    "ok"
                                } else {
                                    "error"
                                };
                                let result_summary = step
                                    .get("result")
                                    .or_else(|| step.get("summary"))
                                    .map(|r| r.to_string())
                                    .unwrap_or_default();
                                events.push(NormalizedCliEvent::ToolCompleted {
                                    call_id,
                                    tool_name,
                                    status: status.to_string(),
                                    duration_ms: step
                                        .get("duration_ms")
                                        .and_then(Value::as_i64)
                                        .unwrap_or(0),
                                    result_summary,
                                });
                            }
                        }
                        "thought" | "reasoning" => {
                            if let Some(text) = step
                                .get("summary")
                                .or_else(|| step.get("text"))
                                .and_then(Value::as_str)
                                && !text.is_empty()
                            {
                                events.push(NormalizedCliEvent::AssistantDelta {
                                    channel: DeltaChannel::Reasoning,
                                    text: text.to_string(),
                                });
                            }
                        }
                        _ => {}
                    }
                }
            }
            "result" => {
                let res = v.get("result").unwrap_or(&v);
                if let Some(usage) = res.get("usage").and_then(extract_usage_event) {
                    events.push(usage);
                }
                let is_err = res.get("is_error").and_then(Value::as_bool).unwrap_or(false)
                    || res
                        .get("status")
                        .and_then(Value::as_str)
                        .is_some_and(|s| s.eq_ignore_ascii_case("error") || s.eq_ignore_ascii_case("failed"));
                let is_interrupted = res
                    .get("status")
                    .and_then(Value::as_str)
                    .is_some_and(|s| s.eq_ignore_ascii_case("interrupted"))
                    || res
                        .get("termination_reason")
                        .and_then(Value::as_str)
                        .is_some_and(|s| s.eq_ignore_ascii_case("interrupted"));

                if is_interrupted {
                    events.push(NormalizedCliEvent::TurnInterrupted {
                        reason: "operator".to_string(),
                        usage_recovered: res.get("usage").is_some(),
                    });
                } else if is_err {
                    let msg = res
                        .get("error")
                        .or_else(|| res.get("message"))
                        .and_then(Value::as_str)
                        .unwrap_or("agy turn failed")
                        .to_string();
                    let resume_failed = is_resume_failure_message(&msg);
                    events.push(NormalizedCliEvent::TurnFailed {
                        failure_bucket: if resume_failed {
                            "continuation_resume_failed".to_string()
                        } else {
                            "runner_fault".to_string()
                        },
                        fault_code: if resume_failed {
                            Some("resume_failed".to_string())
                        } else {
                            None
                        },
                        message: msg,
                        resumable: true,
                        resume_failed,
                    });
                } else {
                    let final_text = res
                        .get("response")
                        .or_else(|| res.get("text"))
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    if let Some(ref text) = final_text
                        && !text.is_empty()
                        && !self.saw_assistant_completed
                    {
                        self.saw_assistant_completed = true;
                        events.push(NormalizedCliEvent::AssistantCompleted {
                            text: text.clone(),
                            stop_reason: Some("end_turn".to_string()),
                        });
                    }
                    events.push(NormalizedCliEvent::TurnCompleted { final_text });
                }
            }
            _ => {}
        }

        events
    }
}

/// Streaming parser for Claude (`claude --output-format stream-json`, compile-tested optional opt-in).
#[derive(Debug, Default)]
pub struct ClaudeStreamParser {
    session_id: Option<String>,
    saw_tool_starts: BTreeSet<String>,
    saw_assistant_completed: bool,
}

impl InteractiveStreamParser for ClaudeStreamParser {
    fn adapter_kind(&self) -> InteractiveCliAdapterKind {
        InteractiveCliAdapterKind::ClaudeStreamJson
    }

    fn cli_session_ref(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    fn parse_line(&mut self, raw_line: &str) -> Vec<NormalizedCliEvent> {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            return Vec::new();
        }
        let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
            return Vec::new();
        };

        let mut events = Vec::new();
        if let Some(sid) = v
            .get("session_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && self.session_id.as_deref() != Some(sid)
        {
            self.session_id = Some(sid.to_string());
            events.push(NormalizedCliEvent::SessionRefCaptured(sid.to_string()));
        }

        let kind = v.get("type").and_then(Value::as_str).unwrap_or("");
        let subtype = v.get("subtype").and_then(Value::as_str).unwrap_or("");

        match (kind, subtype) {
            ("system", "init") => {
                let model = v.get("model").and_then(Value::as_str).map(str::to_string);
                events.push(NormalizedCliEvent::TurnStarted {
                    model,
                    cli_session_ref: self.session_id.clone(),
                });
            }
            ("stream_event", _) => {
                if let Some(ev) = v.get("event") {
                    let ev_type = ev.get("type").and_then(Value::as_str).unwrap_or("");
                    match ev_type {
                        "content_block_delta" => {
                            if let Some(delta) = ev.get("delta") {
                                let d_type =
                                    delta.get("type").and_then(Value::as_str).unwrap_or("");
                                if d_type == "text_delta"
                                    && let Some(text) = delta.get("text").and_then(Value::as_str)
                                    && !text.is_empty()
                                {
                                    events.push(NormalizedCliEvent::AssistantDelta {
                                        channel: DeltaChannel::Text,
                                        text: text.to_string(),
                                    });
                                } else if d_type == "thinking_delta"
                                    && let Some(thinking) =
                                        delta.get("thinking").and_then(Value::as_str)
                                    && !thinking.is_empty()
                                {
                                    events.push(NormalizedCliEvent::AssistantDelta {
                                        channel: DeltaChannel::Reasoning,
                                        text: thinking.to_string(),
                                    });
                                }
                            }
                        }
                        "content_block_start" => {
                            if let Some(cb) = ev.get("content_block")
                                && cb.get("type").and_then(Value::as_str) == Some("tool_use")
                            {
                                let call_id = cb
                                    .get("id")
                                    .and_then(Value::as_str)
                                    .unwrap_or("tool_use")
                                    .to_string();
                                if self.saw_tool_starts.insert(call_id.clone()) {
                                    let tool_name = cb
                                        .get("name")
                                        .and_then(Value::as_str)
                                        .unwrap_or("unknown")
                                        .to_string();
                                    let source = if tool_name.starts_with("mcp__")
                                        || tool_name.starts_with("session_")
                                    {
                                        "tsf_mcp".to_string()
                                    } else {
                                        "builtin".to_string()
                                    };
                                    events.push(NormalizedCliEvent::ToolStarted {
                                        call_id,
                                        tool_name,
                                        source,
                                        args_summary: String::new(),
                                    });
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            ("assistant", _) => {
                if let Some(blocks) = v.pointer("/message/content").and_then(Value::as_array) {
                    let mut text_parts = Vec::new();
                    for block in blocks {
                        match block.get("type").and_then(Value::as_str).unwrap_or("") {
                            "tool_use" => {
                                let call_id = block
                                    .get("id")
                                    .and_then(Value::as_str)
                                    .unwrap_or("tool_use")
                                    .to_string();
                                if self.saw_tool_starts.insert(call_id.clone()) {
                                    let tool_name = block
                                        .get("name")
                                        .and_then(Value::as_str)
                                        .unwrap_or("unknown")
                                        .to_string();
                                    let source = if tool_name.starts_with("mcp__")
                                        || tool_name.starts_with("session_")
                                    {
                                        "tsf_mcp".to_string()
                                    } else {
                                        "builtin".to_string()
                                    };
                                    let args_summary = block
                                        .get("input")
                                        .map(|i| i.to_string())
                                        .unwrap_or_default();
                                    events.push(NormalizedCliEvent::ToolStarted {
                                        call_id,
                                        tool_name,
                                        source,
                                        args_summary,
                                    });
                                }
                            }
                            "thinking" => {
                                if let Some(t) = block.get("thinking").and_then(Value::as_str)
                                    && !t.is_empty()
                                {
                                    events.push(NormalizedCliEvent::AssistantDelta {
                                        channel: DeltaChannel::Reasoning,
                                        text: t.to_string(),
                                    });
                                }
                            }
                            "text" => {
                                if let Some(t) = block.get("text").and_then(Value::as_str)
                                    && !t.is_empty()
                                {
                                    text_parts.push(t);
                                }
                            }
                            _ => {}
                        }
                    }
                    if !text_parts.is_empty() {
                        self.saw_assistant_completed = true;
                        events.push(NormalizedCliEvent::AssistantCompleted {
                            text: text_parts.join("\n"),
                            stop_reason: v
                                .pointer("/message/stop_reason")
                                .and_then(Value::as_str)
                                .map(str::to_string),
                        });
                    }
                }
            }
            ("user", _) => {
                if let Some(blocks) = v.pointer("/message/content").and_then(Value::as_array) {
                    for block in blocks {
                        if block.get("type").and_then(Value::as_str) == Some("tool_result") {
                            let call_id = block
                                .get("tool_use_id")
                                .and_then(Value::as_str)
                                .unwrap_or("tool_use")
                                .to_string();
                            let is_err = block
                                .get("is_error")
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                            let result_summary = block
                                .get("content")
                                .map(|c| c.to_string())
                                .unwrap_or_default();
                            events.push(NormalizedCliEvent::ToolCompleted {
                                call_id,
                                tool_name: block
                                    .get("tool_name")
                                    .and_then(Value::as_str)
                                    .unwrap_or("tool")
                                    .to_string(),
                                status: if is_err { "error" } else { "ok" }.to_string(),
                                duration_ms: 0,
                                result_summary,
                            });
                        }
                    }
                }
            }
            ("result", _) => {
                if let Some(usage) = v.get("usage").and_then(extract_usage_event) {
                    events.push(usage);
                }
                let terminal_reason = v.get("terminal_reason").and_then(Value::as_str);
                let is_err = v.get("is_error").and_then(Value::as_bool).unwrap_or(false);
                if terminal_reason == Some("aborted_tools") || subtype == "interrupted" {
                    events.push(NormalizedCliEvent::TurnInterrupted {
                        reason: "operator".to_string(),
                        usage_recovered: v.get("usage").is_some(),
                    });
                } else if is_err {
                    let msg = v
                        .get("result")
                        .or_else(|| v.get("error"))
                        .and_then(Value::as_str)
                        .unwrap_or("claude turn failed")
                        .to_string();
                    let resume_failed = is_resume_failure_message(&msg);
                    events.push(NormalizedCliEvent::TurnFailed {
                        failure_bucket: if resume_failed {
                            "continuation_resume_failed".to_string()
                        } else {
                            "runner_fault".to_string()
                        },
                        fault_code: if resume_failed {
                            Some("resume_failed".to_string())
                        } else {
                            None
                        },
                        message: msg,
                        resumable: true,
                        resume_failed,
                    });
                } else {
                    let final_text = v
                        .get("result")
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    if let Some(ref text) = final_text
                        && !text.is_empty()
                        && !self.saw_assistant_completed
                    {
                        self.saw_assistant_completed = true;
                        events.push(NormalizedCliEvent::AssistantCompleted {
                            text: text.clone(),
                            stop_reason: Some("end_turn".to_string()),
                        });
                    }
                    events.push(NormalizedCliEvent::TurnCompleted { final_text });
                }
            }
            _ => {}
        }

        events
    }
}

fn extract_usage_event(usage: &Value) -> Option<NormalizedCliEvent> {
    let input = usage
        .get("input_tokens")
        .or_else(|| usage.get("inputTokens"))
        .and_then(Value::as_i64)?;
    let output = usage
        .get("output_tokens")
        .or_else(|| usage.get("outputTokens"))
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let cached = usage
        .get("cached_input_tokens")
        .or_else(|| usage.get("cache_read_input_tokens"))
        .or_else(|| usage.get("cachedInputTokens"))
        .and_then(Value::as_i64);
    Some(NormalizedCliEvent::UsageUpdated {
        input_tokens: input,
        output_tokens: output,
        cached_tokens: cached,
    })
}

// ---------------------------------------------------------------------------
// Sanitized Continuation Artifact Store & Transcript-Summary Fallback (§2.1)
// ---------------------------------------------------------------------------

/// Serialized, credential-free continuation artifact persisted under
/// `<state_dir>/session-continuations/<session_id>/bundle.json` (`0600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContinuationBundle {
    pub version: u32,
    pub session_id: String,
    pub harness: String,
    pub cli_session_ref: String,
    pub saved_at_ms: i64,
    pub files: BTreeMap<String, String>,
}

/// Summary returned after saving a sanitized continuation bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedContinuation {
    pub bundle_path: PathBuf,
    pub sha256: String,
    pub cli_session_ref: String,
    pub retained_files: usize,
    pub excluded_files: Vec<String>,
}

/// Outcome of attempting to restore a session's continuation artifact before turn `N + 1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContinuationRestoreOutcome {
    /// No prior continuation exists (first turn of session).
    FreshSession,
    /// Continuation artifact verified byte-for-byte against `continuation_sha256`.
    Restored {
        bundle: ContinuationBundle,
        sha256: String,
    },
    /// Continuation artifact missing, corrupt, oversized, disallowed, or hash-mismatched;
    /// runtime MUST fall back to deterministic redacted transcript summary.
    FallbackRequired { reason: String },
}

/// Rejects credentials, OAuth tokens, executable config, hooks, MCP configs, plugins, and path traversal.
pub fn is_disallowed_continuation_file(rel_path: &str) -> bool {
    let trimmed = rel_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return true;
    }
    let p = Path::new(trimmed);
    if p.is_absolute() {
        return true;
    }
    for comp in p.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return true;
        }
    }
    let lower = trimmed.to_ascii_lowercase();
    let filename = p
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    if matches!(
        filename.as_str(),
        "auth.json"
            | "config.toml"
            | "hooks.json"
            | "settings.json"
            | "mcp_config.json"
            | "credentials.json"
            | ".env"
            | "id_rsa"
            | "id_ed25519"
    ) {
        return true;
    }

    if lower.starts_with("plugins/")
        || lower.contains("/plugins/")
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("credential")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".p12")
        || lower.ends_with(".p8")
        || lower.ends_with(".sh")
        || lower.ends_with(".py")
        || lower.ends_with(".js")
        || lower.ends_with(".ts")
    {
        return true;
    }

    false
}

/// Host store managing sanitized continuation bundles under `<state_dir>/session-continuations/<session_id>/`.
#[derive(Debug, Clone)]
pub struct ContinuationStore {
    root_dir: PathBuf,
}

impl ContinuationStore {
    pub fn new(state_dir: impl AsRef<Path>) -> Self {
        Self {
            root_dir: state_dir.as_ref().join(SESSION_CONTINUATIONS_SUBDIR),
        }
    }

    pub fn session_dir(&self, session_id: &str) -> Result<PathBuf, SessionRuntimeError> {
        validate_safe_session_id(session_id)?;
        Ok(self.root_dir.join(session_id))
    }

    pub fn bundle_path(&self, session_id: &str) -> Result<PathBuf, SessionRuntimeError> {
        Ok(self.session_dir(session_id)?.join("bundle.json"))
    }

    /// Filter disallowed files, scrub secrets, verify size cap (`<= 16 MiB`), write `0600`
    /// atomically under `<state_dir>/session-continuations/<session_id>/bundle.json`, and
    /// persist `cli_session_ref` + `continuation_sha256` on `interactive_sessions`.
    pub fn save_sanitized_bundle(
        &self,
        ledger: &RunsLedger,
        session_id: &str,
        harness: &str,
        cli_session_ref: &str,
        raw_files: &BTreeMap<String, String>,
        now_ms: i64,
    ) -> Result<SavedContinuation, SessionRuntimeError> {
        let session_dir = self.session_dir(session_id)?;
        let bundle_path = session_dir.join("bundle.json");

        let mut sanitized_files = BTreeMap::new();
        let mut excluded_files = Vec::new();
        for (rel_path, raw_content) in raw_files {
            if is_disallowed_continuation_file(rel_path) {
                excluded_files.push(rel_path.clone());
                continue;
            }
            sanitized_files.insert(rel_path.clone(), scrub_secrets(raw_content));
        }

        let bundle = ContinuationBundle {
            version: 1,
            session_id: session_id.to_string(),
            harness: harness.to_string(),
            cli_session_ref: scrub_secrets(cli_session_ref),
            saved_at_ms: now_ms,
            files: sanitized_files,
        };
        let bytes = serde_json::to_vec_pretty(&bundle)?;
        if bytes.len() > MAX_CONTINUATION_BUNDLE_BYTES {
            return Err(SessionRuntimeError::ContinuationTooLarge(bytes.len()));
        }
        let sha256 = sha256_hex(&bytes);

        fs::create_dir_all(&self.root_dir)?;
        let _ = fs::set_permissions(&self.root_dir, fs::Permissions::from_mode(0o700));
        fs::create_dir_all(&session_dir)?;
        let _ = fs::set_permissions(&session_dir, fs::Permissions::from_mode(0o700));

        let tmp_path = session_dir.join(format!(".bundle.json.tmp.{}", std::process::id()));
        {
            let mut file = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp_path)?;
            let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
            file.write_all(&bytes)?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, &bundle_path)?;
        let _ = fs::set_permissions(&bundle_path, fs::Permissions::from_mode(0o600));

        ledger.update_session_continuation(session_id, &bundle.cli_session_ref, &sha256, now_ms)?;

        Ok(SavedContinuation {
            bundle_path,
            sha256,
            cli_session_ref: bundle.cli_session_ref,
            retained_files: bundle.files.len(),
            excluded_files,
        })
    }

    /// Load and verify `<state_dir>/session-continuations/<session_id>/bundle.json` against the
    /// expected `continuation_sha256` stored on `interactive_sessions`.
    pub fn load_and_verify_bundle(
        &self,
        session_id: &str,
        expected_cli_ref: Option<&str>,
        expected_sha256: Option<&str>,
    ) -> ContinuationRestoreOutcome {
        let Some(expected_sha) = expected_sha256.map(str::trim).filter(|s| !s.is_empty()) else {
            if expected_cli_ref.is_some_and(|s| !s.trim().is_empty()) {
                return ContinuationRestoreOutcome::FallbackRequired {
                    reason: "continuation_sha256 missing for existing cli_session_ref".to_string(),
                };
            }
            return ContinuationRestoreOutcome::FreshSession;
        };

        let bundle_path = match self.bundle_path(session_id) {
            Ok(p) => p,
            Err(err) => {
                return ContinuationRestoreOutcome::FallbackRequired {
                    reason: format!("invalid session_id: {err}"),
                };
            }
        };

        let raw_bytes = match fs::read(&bundle_path) {
            Ok(b) => b,
            Err(err) => {
                return ContinuationRestoreOutcome::FallbackRequired {
                    reason: format!("continuation bundle missing or unreadable: {err}"),
                };
            }
        };

        if raw_bytes.len() > MAX_CONTINUATION_BUNDLE_BYTES {
            return ContinuationRestoreOutcome::FallbackRequired {
                reason: format!(
                    "continuation bundle exceeds {} bytes ({})",
                    MAX_CONTINUATION_BUNDLE_BYTES,
                    raw_bytes.len()
                ),
            };
        }

        let actual_sha = sha256_hex(&raw_bytes);
        if actual_sha != expected_sha {
            return ContinuationRestoreOutcome::FallbackRequired {
                reason: format!(
                    "continuation_sha256 mismatch (expected {expected_sha}, got {actual_sha})"
                ),
            };
        }

        let bundle: ContinuationBundle = match serde_json::from_slice(&raw_bytes) {
            Ok(b) => b,
            Err(err) => {
                return ContinuationRestoreOutcome::FallbackRequired {
                    reason: format!("continuation bundle corrupt JSON: {err}"),
                };
            }
        };

        if bundle.session_id != session_id {
            return ContinuationRestoreOutcome::FallbackRequired {
                reason: "continuation bundle session_id mismatch".to_string(),
            };
        }

        for path in bundle.files.keys() {
            if is_disallowed_continuation_file(path) {
                return ContinuationRestoreOutcome::FallbackRequired {
                    reason: format!("continuation bundle contained disallowed file '{path}'"),
                };
            }
        }

        ContinuationRestoreOutcome::Restored {
            bundle,
            sha256: actual_sha,
        }
    }
}

fn validate_safe_session_id(session_id: &str) -> Result<(), SessionRuntimeError> {
    let trimmed = session_id.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
    {
        return Err(SessionRuntimeError::UnsafeSessionId(session_id.to_string()));
    }
    Ok(())
}

/// Build a deterministic, secret-redacted transcript summary (`<= 32 KiB`) from durable
/// `interactive_turns`, `interactive_events`, and `interactive_proposals` rows (Spec §2.1).
pub fn build_redacted_transcript_summary(
    ledger: &RunsLedger,
    session_id: &str,
) -> Result<String, SessionLedgerError> {
    let turns = ledger.list_session_turns(session_id)?;
    let events_page = ledger.list_session_events_after(session_id, 0, 500)?;
    let proposals = ledger.list_session_proposals(session_id)?;

    let mut sections = Vec::new();
    sections.push(format!(
        "## TSF Interactive Session Context Summary (session_id={session_id})"
    ));

    if !turns.is_empty() {
        sections.push("### Prior Turns".to_string());
        for t in &turns {
            sections.push(format!(
                "- Turn #{} ({}, state={}): {}",
                t.turn_index,
                t.turn_id,
                t.state.as_db_str(),
                scrub_secrets(&t.prompt_redacted)
            ));
        }
    }

    let mut assistant_lines = Vec::new();
    let mut tool_lines = Vec::new();
    for evt in &events_page.events {
        match evt.kind {
            SessionEventKind::AssistantCompleted => {
                if let Some(msg) = evt
                    .payload
                    .get("message_redacted")
                    .or_else(|| evt.payload.get("content"))
                    .and_then(Value::as_str)
                    && !msg.trim().is_empty()
                {
                    assistant_lines.push(format!(
                        "- [seq={}] {}",
                        evt.seq,
                        scrub_secrets(msg.trim())
                    ));
                }
            }
            SessionEventKind::ToolCompleted => {
                let tool = evt
                    .payload
                    .get("tool_name")
                    .and_then(Value::as_str)
                    .unwrap_or("tool");
                let status = evt
                    .payload
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("ok");
                let summary = evt
                    .payload
                    .get("result_summary")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                tool_lines.push(format!(
                    "- [seq={}] {tool} ({status}): {}",
                    evt.seq,
                    scrub_secrets(summary)
                ));
            }
            SessionEventKind::QuestionRequested => {
                let title = evt
                    .payload
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or("question");
                assistant_lines.push(format!(
                    "- [seq={}] Question requested: {}",
                    evt.seq,
                    scrub_secrets(title)
                ));
            }
            _ => {}
        }
    }

    if !assistant_lines.is_empty() {
        sections.push("### Assistant Responses".to_string());
        sections.extend(assistant_lines);
    }
    if !tool_lines.is_empty() {
        sections.push("### Tool Evidence".to_string());
        sections.extend(tool_lines);
    }
    if !proposals.is_empty() {
        sections.push("### Proposals".to_string());
        for p in &proposals {
            sections.push(format!(
                "- {} ({}, target={}): {}",
                p.proposal_id,
                p.operation,
                p.target,
                scrub_secrets(&p.summary)
            ));
        }
    }

    let full = scrub_secrets(&sections.join("\n"));
    if full.len() <= MAX_TRANSCRIPT_SUMMARY_BYTES {
        return Ok(full);
    }
    let mut end = MAX_TRANSCRIPT_SUMMARY_BYTES;
    while end > 0 && !full.is_char_boundary(end) {
        end -= 1;
    }
    Ok(full[..end].to_string())
}

// ---------------------------------------------------------------------------
// RunsLedger Runtime Lifecycle Extensions (Commit-Before-Wakeup)
// ---------------------------------------------------------------------------

/// Metadata persisted on `interactive_sessions` for cross-container continuation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionContinuationMeta {
    pub cli_session_ref: Option<String>,
    pub continuation_sha256: Option<String>,
}

impl RunsLedger {
    /// Persist sanitized continuation coordinates (`cli_session_ref`, `continuation_sha256`) on
    /// `interactive_sessions`.
    pub fn update_session_continuation(
        &self,
        session_id: &str,
        cli_session_ref: &str,
        continuation_sha256: &str,
        now_ms: i64,
    ) -> Result<(), SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let clean_ref = scrub_secrets(cli_session_ref);
        let updated = self.conn.execute(
            "UPDATE interactive_sessions
             SET cli_session_ref = ?2,
                 continuation_sha256 = ?3,
                 updated_at_ms = ?4
             WHERE session_id = ?1",
            params![session_id, clean_ref, continuation_sha256, now_ms],
        )?;
        if updated == 0 {
            return Err(SessionLedgerError::NotFound(session_id.to_string()));
        }
        tx.commit()?;
        Ok(())
    }

    /// Read `(cli_session_ref, continuation_sha256)` for `session_id`.
    pub fn get_session_continuation_meta(
        &self,
        session_id: &str,
    ) -> Result<SessionContinuationMeta, SessionLedgerError> {
        let row: Option<(Option<String>, Option<String>)> = self
            .conn
            .query_row(
                "SELECT cli_session_ref, continuation_sha256
                 FROM interactive_sessions
                 WHERE session_id = ?1",
                params![session_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((cli_session_ref, continuation_sha256)) = row else {
            return Err(SessionLedgerError::NotFound(session_id.to_string()));
        };
        Ok(SessionContinuationMeta {
            cli_session_ref,
            continuation_sha256,
        })
    }

    /// List all turns for `session_id` ordered by `turn_index ASC`.
    pub fn list_session_turns(
        &self,
        session_id: &str,
    ) -> Result<Vec<SessionTurnDto>, SessionLedgerError> {
        let mut stmt = self.conn.prepare(
            "SELECT turn_id, session_id, turn_index, workflow_id, prompt_redacted, harness,
                    model, state, resumed_from_summary, failure_bucket, fault_code,
                    input_tokens, output_tokens, cached_tokens, started_at_ms,
                    finished_at_ms, created_at_ms
             FROM interactive_turns
             WHERE session_id = ?1
             ORDER BY turn_index ASC",
        )?;
        let rows = stmt.query_map(params![session_id], |row| {
            let state_str: String = row.get(7)?;
            let resumed: i64 = row.get(8)?;
            Ok(SessionTurnDto {
                turn_id: row.get(0)?,
                session_id: row.get(1)?,
                turn_index: row.get(2)?,
                workflow_id: row.get(3)?,
                prompt_redacted: row.get(4)?,
                harness: row.get(5)?,
                model: row.get(6)?,
                state: SessionTurnState::parse_db_str(&state_str)
                    .unwrap_or(SessionTurnState::Queued),
                resumed_from_summary: resumed != 0,
                failure_bucket: row.get(9)?,
                fault_code: row.get(10)?,
                input_tokens: row.get(11)?,
                output_tokens: row.get(12)?,
                cached_tokens: row.get(13)?,
                started_at_ms: row.get(14)?,
                finished_at_ms: row.get(15)?,
                created_at_ms: row.get(16)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Count currently active (`queued` | `running`) interactive turns for `harness`.
    pub fn count_active_interactive_turns_for_harness(
        &self,
        harness: &str,
    ) -> Result<usize, SessionLedgerError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM interactive_turns
             WHERE harness = ?1 AND state IN ('queued','running')",
            params![harness],
            |r| r.get(0),
        )?;
        Ok(count.max(0) as usize)
    }

    /// Transition a queued turn to `running` and commit `turn.started` BEFORE waking SSE listeners.
    #[allow(clippy::too_many_arguments)]
    pub fn mark_turn_running(
        &self,
        session_id: &str,
        turn_id: &str,
        harness: &str,
        model: Option<&str>,
        adapter_mode: &str,
        cli_session_ref: Option<&str>,
        resumed_from_summary: bool,
        fallback_reason: Option<&str>,
        now_ms: i64,
    ) -> Result<(), SessionLedgerError> {
        {
            let tx = ImmediateTx::begin(&self.conn)?;
            self.conn.execute(
                "UPDATE interactive_turns
                 SET state = 'running',
                     model = COALESCE(?2, model),
                     resumed_from_summary = CASE WHEN ?3 != 0 THEN 1 ELSE resumed_from_summary END,
                     started_at_ms = COALESCE(started_at_ms, ?4)
                 WHERE turn_id = ?1 AND state IN ('queued','running')",
                params![turn_id, model, i64::from(resumed_from_summary), now_ms],
            )?;
            self.conn.execute(
                "UPDATE interactive_sessions
                 SET state = 'running',
                     cli_session_ref = COALESCE(?2, cli_session_ref),
                     updated_at_ms = ?3
                 WHERE session_id = ?1 AND state != 'closed'",
                params![session_id, cli_session_ref, now_ms],
            )?;
            tx.commit()?;
        }
        let payload = json!({
            "turn_id": turn_id,
            "harness": harness,
            "model": model,
            "adapter_mode": adapter_mode,
            "cli_session_ref": cli_session_ref,
            "resumed_from_summary": resumed_from_summary,
            "continuation_fallback": resumed_from_summary,
            "fallback_reason": fallback_reason,
        });
        self.append_session_event(
            session_id,
            Some(turn_id),
            SessionEventKind::TurnStarted,
            &payload,
            now_ms,
        )?;
        Ok(())
    }

    /// Record token usage on `interactive_turns` and commit `usage.updated` BEFORE waking listeners.
    pub fn record_turn_usage(
        &self,
        session_id: &str,
        turn_id: &str,
        input_tokens: i64,
        output_tokens: i64,
        cached_tokens: Option<i64>,
        now_ms: i64,
    ) -> Result<(), SessionLedgerError> {
        {
            let tx = ImmediateTx::begin(&self.conn)?;
            self.conn.execute(
                "UPDATE interactive_turns
                 SET input_tokens = ?2,
                     output_tokens = ?3,
                     cached_tokens = COALESCE(?4, cached_tokens)
                 WHERE turn_id = ?1",
                params![turn_id, input_tokens, output_tokens, cached_tokens],
            )?;
            tx.commit()?;
        }
        let payload = json!({
            "turn_id": turn_id,
            "input_tokens": input_tokens,
            "output_tokens": output_tokens,
            "cached_tokens": cached_tokens,
        });
        self.append_session_event(
            session_id,
            Some(turn_id),
            SessionEventKind::UsageUpdated,
            &payload,
            now_ms,
        )?;
        Ok(())
    }

    /// Mark an active turn `completed`, return the session to `idle` (unless awaiting approval/input),
    /// and commit `turn.completed` BEFORE waking listeners.
    #[allow(clippy::too_many_arguments)]
    pub fn mark_turn_completed(
        &self,
        session_id: &str,
        turn_id: &str,
        final_message: &str,
        duration_ms: i64,
        cli_session_ref: Option<&str>,
        continuation_sha256: Option<&str>,
        now_ms: i64,
    ) -> Result<(), SessionLedgerError> {
        let scrubbed_final = scrub_secrets(final_message);
        let transitioned = {
            let tx = ImmediateTx::begin(&self.conn)?;
            let changed = self.conn.execute(
                "UPDATE interactive_turns
                 SET state = 'completed', finished_at_ms = ?2
                 WHERE turn_id = ?1 AND state IN ('queued','running')",
                params![turn_id, now_ms],
            )?;
            if changed > 0 {
                self.conn.execute(
                    "UPDATE interactive_sessions
                     SET state = CASE WHEN state IN ('running','queued') THEN 'idle' ELSE state END,
                         cli_session_ref = COALESCE(?2, cli_session_ref),
                         continuation_sha256 = COALESCE(?3, continuation_sha256),
                         updated_at_ms = ?4
                     WHERE session_id = ?1",
                    params![session_id, cli_session_ref, continuation_sha256, now_ms],
                )?;
            }
            tx.commit()?;
            changed > 0
        };
        if transitioned {
            let payload = json!({
                "turn_id": turn_id,
                "status": "succeeded",
                "duration_ms": duration_ms,
                "final_message_redacted": scrubbed_final,
                "cli_session_ref": cli_session_ref,
                "continuation_sha256": continuation_sha256,
            });
            self.append_session_event(
                session_id,
                Some(turn_id),
                SessionEventKind::TurnCompleted,
                &payload,
                now_ms,
            )?;
        }
        Ok(())
    }

    /// Mark an active turn `failed` and commit `turn.failed` BEFORE waking listeners.
    #[allow(clippy::too_many_arguments)]
    pub fn mark_turn_failed(
        &self,
        session_id: &str,
        turn_id: &str,
        failure_bucket: &str,
        fault_code: Option<&str>,
        message: &str,
        resumable: bool,
        now_ms: i64,
    ) -> Result<(), SessionLedgerError> {
        let scrubbed_msg = scrub_secrets(message);
        let transitioned = {
            let tx = ImmediateTx::begin(&self.conn)?;
            let changed = self.conn.execute(
                "UPDATE interactive_turns
                 SET state = 'failed',
                     failure_bucket = ?2,
                     fault_code = ?3,
                     finished_at_ms = ?4
                 WHERE turn_id = ?1 AND state IN ('queued','running')",
                params![turn_id, failure_bucket, fault_code, now_ms],
            )?;
            if changed > 0 {
                self.conn.execute(
                    "UPDATE interactive_sessions
                     SET state = CASE WHEN state != 'closed' THEN 'failed' ELSE state END,
                         updated_at_ms = ?2
                     WHERE session_id = ?1",
                    params![session_id, now_ms],
                )?;
            }
            tx.commit()?;
            changed > 0
        };
        if transitioned {
            let payload = json!({
                "turn_id": turn_id,
                "failure_bucket": failure_bucket,
                "fault_code": fault_code,
                "message": scrubbed_msg,
                "resumable": resumable,
            });
            self.append_session_event(
                session_id,
                Some(turn_id),
                SessionEventKind::TurnFailed,
                &payload,
                now_ms,
            )?;
        }
        Ok(())
    }

    /// Idempotently mark an active turn `interrupted` from the session runtime (when not already
    /// interrupted by the HTTP handler) and commit `turn.interrupted` BEFORE waking listeners.
    pub fn mark_turn_interrupted_runtime(
        &self,
        session_id: &str,
        turn_id: &str,
        interrupted_by: &str,
        usage_recovered: bool,
        now_ms: i64,
    ) -> Result<bool, SessionLedgerError> {
        let transitioned = {
            let tx = ImmediateTx::begin(&self.conn)?;
            let changed = self.conn.execute(
                "UPDATE interactive_turns
                 SET state = 'interrupted', finished_at_ms = ?2
                 WHERE turn_id = ?1 AND state IN ('queued','running')",
                params![turn_id, now_ms],
            )?;
            if changed > 0 {
                self.conn.execute(
                    "UPDATE interactive_sessions
                     SET state = CASE WHEN state != 'closed' THEN 'idle' ELSE state END,
                         updated_at_ms = ?2
                     WHERE session_id = ?1",
                    params![session_id, now_ms],
                )?;
            }
            tx.commit()?;
            changed > 0
        };
        if transitioned {
            let payload = json!({
                "turn_id": turn_id,
                "interrupted_by": interrupted_by,
                "usage_recovered": usage_recovered,
            });
            self.append_session_event(
                session_id,
                Some(turn_id),
                SessionEventKind::TurnInterrupted,
                &payload,
                now_ms,
            )?;
        }
        Ok(transitioned)
    }
}

// ---------------------------------------------------------------------------
// Stream Event Committer (Commit-Before-Wakeup)
// ---------------------------------------------------------------------------

/// Summary of applying a stream of CLI JSONL lines to `RunsLedger`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TurnStreamCommitSummary {
    pub cli_session_ref: Option<String>,
    pub model: Option<String>,
    pub final_message: String,
    pub saw_turn_started: bool,
    pub saw_turn_completed: bool,
    pub saw_turn_interrupted: bool,
    pub saw_turn_failed: bool,
    pub resume_failed_reason: Option<String>,
    pub input_tokens: Option<i64>,
    pub output_tokens: Option<i64>,
    pub cached_tokens: Option<i64>,
    pub delta_chunks: usize,
    pub committed_events: usize,
}

/// Stateful helper that feeds raw CLI stdout JSONL lines through one of the 3 CLI parsers and
/// commits every canonical F2 `SessionEvent` to `RunsLedger` (with secret redaction and
/// commit-before-wakeup ordering).
pub struct TurnStreamCommitter {
    session_id: String,
    turn_id: String,
    parser: Box<dyn InteractiveStreamParser>,
    resumed_from_summary: bool,
    fallback_reason: Option<String>,
    accumulated_text: String,
    summary: TurnStreamCommitSummary,
}

impl TurnStreamCommitter {
    pub fn new(
        session_id: impl Into<String>,
        turn_id: impl Into<String>,
        kind: InteractiveCliAdapterKind,
        resumed_from_summary: bool,
        fallback_reason: Option<String>,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            turn_id: turn_id.into(),
            parser: make_stream_parser(kind),
            resumed_from_summary,
            fallback_reason,
            accumulated_text: String::new(),
            summary: TurnStreamCommitSummary::default(),
        }
    }

    pub fn summary(&self) -> &TurnStreamCommitSummary {
        &self.summary
    }

    /// Parse one raw stdout JSONL line and commit resulting canonical events to `RunsLedger`.
    pub fn ingest_line(
        &mut self,
        ledger: &RunsLedger,
        raw_line: &str,
        now_ms: i64,
    ) -> Result<(), SessionLedgerError> {
        let parsed = self.parser.parse_line(raw_line);
        let kind = self.parser.adapter_kind();

        for event in parsed {
            match event {
                NormalizedCliEvent::SessionRefCaptured(ref_id) => {
                    self.summary.cli_session_ref = Some(ref_id);
                }
                NormalizedCliEvent::TurnStarted {
                    model,
                    cli_session_ref,
                } => {
                    if let Some(m) = model {
                        self.summary.model = Some(m);
                    }
                    if let Some(r) = cli_session_ref {
                        self.summary.cli_session_ref = Some(r);
                    }
                    if !self.summary.saw_turn_started {
                        self.summary.saw_turn_started = true;
                        ledger.mark_turn_running(
                            &self.session_id,
                            &self.turn_id,
                            kind.harness_str(),
                            self.summary.model.as_deref(),
                            kind.adapter_mode_str(),
                            self.summary.cli_session_ref.as_deref(),
                            self.resumed_from_summary,
                            self.fallback_reason.as_deref(),
                            now_ms,
                        )?;
                        self.summary.committed_events += 1;
                    }
                }
                NormalizedCliEvent::AssistantDelta { channel, text } => {
                    let chunk_index = self.summary.delta_chunks;
                    self.summary.delta_chunks += 1;
                    if channel == DeltaChannel::Text {
                        self.accumulated_text.push_str(&text);
                    }
                    let payload = scrub_json_value(&json!({
                        "turn_id": self.turn_id,
                        "chunk_index": chunk_index,
                        "channel": channel.as_str(),
                        "text": text,
                    }));
                    ledger.append_session_event(
                        &self.session_id,
                        Some(&self.turn_id),
                        SessionEventKind::AssistantDelta,
                        &payload,
                        now_ms,
                    )?;
                    self.summary.committed_events += 1;
                }
                NormalizedCliEvent::AssistantCompleted { text, stop_reason } => {
                    self.summary.final_message = scrub_secrets(&text);
                    let payload = scrub_json_value(&json!({
                        "turn_id": self.turn_id,
                        "message_redacted": text,
                        "stop_reason": stop_reason,
                    }));
                    ledger.append_session_event(
                        &self.session_id,
                        Some(&self.turn_id),
                        SessionEventKind::AssistantCompleted,
                        &payload,
                        now_ms,
                    )?;
                    self.summary.committed_events += 1;
                }
                NormalizedCliEvent::ToolStarted {
                    call_id,
                    tool_name,
                    source,
                    args_summary,
                } => {
                    let payload = scrub_json_value(&json!({
                        "turn_id": self.turn_id,
                        "call_id": call_id,
                        "tool_name": tool_name,
                        "source": source,
                        "args_summary": args_summary,
                    }));
                    ledger.append_session_event(
                        &self.session_id,
                        Some(&self.turn_id),
                        SessionEventKind::ToolStarted,
                        &payload,
                        now_ms,
                    )?;
                    self.summary.committed_events += 1;
                }
                NormalizedCliEvent::ToolCompleted {
                    call_id,
                    tool_name,
                    status,
                    duration_ms,
                    result_summary,
                } => {
                    let payload = scrub_json_value(&json!({
                        "turn_id": self.turn_id,
                        "call_id": call_id,
                        "tool_name": tool_name,
                        "status": status,
                        "duration_ms": duration_ms,
                        "result_summary": result_summary,
                    }));
                    ledger.append_session_event(
                        &self.session_id,
                        Some(&self.turn_id),
                        SessionEventKind::ToolCompleted,
                        &payload,
                        now_ms,
                    )?;
                    self.summary.committed_events += 1;
                }
                NormalizedCliEvent::UsageUpdated {
                    input_tokens,
                    output_tokens,
                    cached_tokens,
                } => {
                    self.summary.input_tokens = Some(input_tokens);
                    self.summary.output_tokens = Some(output_tokens);
                    self.summary.cached_tokens = cached_tokens;
                    ledger.record_turn_usage(
                        &self.session_id,
                        &self.turn_id,
                        input_tokens,
                        output_tokens,
                        cached_tokens,
                        now_ms,
                    )?;
                    self.summary.committed_events += 1;
                }
                NormalizedCliEvent::TurnCompleted { final_text } => {
                    if let Some(ft) = final_text
                        && !ft.is_empty()
                    {
                        self.summary.final_message = scrub_secrets(&ft);
                    } else if self.summary.final_message.is_empty()
                        && !self.accumulated_text.is_empty()
                    {
                        self.summary.final_message = scrub_secrets(&self.accumulated_text);
                    }
                    self.summary.saw_turn_completed = true;
                }
                NormalizedCliEvent::TurnInterrupted {
                    reason,
                    usage_recovered,
                } => {
                    self.summary.saw_turn_interrupted = true;
                    if ledger.mark_turn_interrupted_runtime(
                        &self.session_id,
                        &self.turn_id,
                        &reason,
                        usage_recovered,
                        now_ms,
                    )? {
                        self.summary.committed_events += 1;
                    }
                }
                NormalizedCliEvent::TurnFailed {
                    failure_bucket,
                    fault_code,
                    message,
                    resumable,
                    resume_failed,
                } => {
                    if resume_failed {
                        self.summary.resume_failed_reason = Some(message);
                    } else {
                        self.summary.saw_turn_failed = true;
                        ledger.mark_turn_failed(
                            &self.session_id,
                            &self.turn_id,
                            &failure_bucket,
                            fault_code.as_deref(),
                            &message,
                            resumable,
                            now_ms,
                        )?;
                        self.summary.committed_events += 1;
                    }
                }
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Interactive Concurrency Caps, Active Turn Handles & Turn Runtime
// ---------------------------------------------------------------------------

/// Per-harness interactive concurrency caps (shared budget preventing interactive turns from
/// starving atomic factory runs or exceeding host limits, Spec §2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionConcurrencyCaps {
    pub max_concurrent_agy: usize,
    pub max_concurrent_codex: usize,
    pub max_concurrent_claude: usize,
}

impl Default for SessionConcurrencyCaps {
    fn default() -> Self {
        Self {
            max_concurrent_agy: 2,
            max_concurrent_codex: 2,
            max_concurrent_claude: 1,
        }
    }
}

impl SessionConcurrencyCaps {
    pub fn cap_for_harness(&self, harness: &str) -> usize {
        match harness.trim().to_ascii_lowercase().as_str() {
            "codex" => self.max_concurrent_codex,
            "claude" => self.max_concurrent_claude,
            _ => self.max_concurrent_agy,
        }
    }
}

/// Cooperative cancellation & container kill handle tracked per active `(session_id, turn_id)`.
#[derive(Clone)]
pub struct TurnCancellationToken {
    cancelled: Arc<AtomicBool>,
    notify: Arc<Notify>,
    reason: Arc<Mutex<Option<String>>>,
}

impl Default for TurnCancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

impl TurnCancellationToken {
    pub fn new() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            notify: Arc::new(Notify::new()),
            reason: Arc::new(Mutex::new(None)),
        }
    }

    pub fn cancel(&self, reason: &str) {
        if let Ok(mut guard) = self.reason.lock()
            && guard.is_none()
        {
            *guard = Some(reason.to_string());
        }
        self.cancelled.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub fn reason(&self) -> String {
        self.reason
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_else(|| "operator".to_string())
    }

    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        let notified = self.notify.notified();
        if self.is_cancelled() {
            return;
        }
        notified.await;
    }
}

/// Request handed to a [`SessionTurnExecutor`] for executing one turn attempt inside a
/// disposable container/VM.
#[derive(Debug, Clone)]
pub struct ExecuteTurnAttemptRequest {
    pub session_id: String,
    pub turn_id: String,
    pub profile: SessionProfile,
    pub execution_mode: SessionExecutionMode,
    pub adapter_kind: InteractiveCliAdapterKind,
    pub prompt: String,
    pub model: Option<String>,
    pub cli_session_ref: Option<String>,
    pub restored_continuation: Option<ContinuationBundle>,
    pub owner_workflow_id: String,
    pub container_name: String,
    pub resumed_from_summary: bool,
    pub fallback_reason: Option<String>,
}

/// Output returned by [`SessionTurnExecutor::execute_attempt`].
#[derive(Debug, Clone, Default)]
pub struct ExecuteTurnAttemptOutput {
    /// Raw stdout JSONL lines emitted by the CLI inside the disposable container.
    pub stdout_lines: Vec<String>,
    /// Optional continuation files extracted from the disposable container BEFORE teardown.
    pub extracted_continuation_files: BTreeMap<String, String>,
    /// Explicit CLI resume failure signaled before/during stream parsing.
    pub resume_failed_reason: Option<String>,
    /// Optional explicit CLI session ref if known out-of-band.
    pub cli_session_ref: Option<String>,
    /// True when the attempt ended due to cooperative cancellation / container kill.
    pub interrupted: bool,
}

type BoxRuntimeFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Pluggable execution seam running one interactive Agent turn attempt strictly inside a
/// disposable container/VM (zero bare-host model execution).
pub trait SessionTurnExecutor: Send + Sync {
    fn execute_attempt<'a>(
        &'a self,
        req: ExecuteTurnAttemptRequest,
        cancel: TurnCancellationToken,
    ) -> BoxRuntimeFuture<'a, Result<ExecuteTurnAttemptOutput, SessionRuntimeError>>;

    /// Tear down / kill an active disposable container cleanly during `/interrupt` or `/close`.
    fn kill_container<'a>(
        &'a self,
        container_name: &'a str,
    ) -> BoxRuntimeFuture<'a, Result<(), String>> {
        let _ = container_name;
        Box::pin(async { Ok(()) })
    }
}

/// Live disposable-container [`SessionTurnExecutor`] backed by [`Runner`] (OrbStack Linux / Tart).
pub struct RunnerSessionTurnExecutor {
    runner: Arc<dyn Runner>,
}

impl RunnerSessionTurnExecutor {
    pub fn new(runner: Arc<dyn Runner>) -> Self {
        Self { runner }
    }
}

impl SessionTurnExecutor for RunnerSessionTurnExecutor {
    fn execute_attempt<'a>(
        &'a self,
        req: ExecuteTurnAttemptRequest,
        cancel: TurnCancellationToken,
    ) -> BoxRuntimeFuture<'a, Result<ExecuteTurnAttemptOutput, SessionRuntimeError>> {
        Box::pin(async move {
            validate_session_execution_mode(req.profile, req.execution_mode)?;
            if cancel.is_cancelled() {
                return Ok(ExecuteTurnAttemptOutput {
                    interrupted: true,
                    ..Default::default()
                });
            }
            let invocation = build_cli_turn_invocation(
                req.adapter_kind,
                &req.prompt,
                req.cli_session_ref.as_deref(),
                Some("/tmp/tsf-mcp-session.json"),
                300,
            );
            let escaped_cmd = std::iter::once(invocation.program)
                .chain(invocation.args)
                .map(|a| format!("'{}'", a.replace('\'', "'\\''")))
                .collect::<Vec<_>>()
                .join(" ");

            let exec_fut = self
                .runner
                .exec_shell(&req.container_name, Some("/workspace"), &escaped_cmd);
            tokio::select! {
                _ = cancel.cancelled() => {
                    let _ = self.runner.remove_container(&req.container_name).await;
                    Ok(ExecuteTurnAttemptOutput {
                        interrupted: true,
                        ..Default::default()
                    })
                }
                res = exec_fut => {
                    let out = res.map_err(|e| SessionRuntimeError::Executor(e.to_string()))?;
                    let stdout_lines = out
                        .combined_output
                        .lines()
                        .map(str::to_string)
                        .collect();
                    Ok(ExecuteTurnAttemptOutput {
                        stdout_lines,
                        extracted_continuation_files: BTreeMap::new(),
                        resume_failed_reason: None,
                        cli_session_ref: None,
                        interrupted: false,
                    })
                }
            }
        })
    }

    fn kill_container<'a>(
        &'a self,
        container_name: &'a str,
    ) -> BoxRuntimeFuture<'a, Result<(), String>> {
        let runner = Arc::clone(&self.runner);
        let name = container_name.to_string();
        Box::pin(async move {
            runner
                .remove_container(&name)
                .await
                .map_err(|e| e.to_string())
        })
    }
}

/// Request to execute a queued interactive turn through [`InteractiveSessionRuntime`].
#[derive(Debug, Clone)]
pub struct RunInteractiveTurnRequest {
    pub session_id: String,
    pub turn_id: String,
    pub profile: SessionProfile,
    pub execution_mode: SessionExecutionMode,
    pub harness: String,
    pub adapter_mode: Option<String>,
    pub model: Option<String>,
    pub prompt: String,
}

/// Outcome returned by [`InteractiveSessionRuntime::execute_turn`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunInteractiveTurnOutcome {
    pub session_id: String,
    pub turn_id: String,
    pub state: SessionTurnState,
    pub cli_session_ref: Option<String>,
    pub continuation_sha256: Option<String>,
    pub resumed_from_summary: bool,
    pub fallback_reason: Option<String>,
    pub committed_events: usize,
}

#[derive(Clone)]
struct ActiveTurnHandle {
    session_id: String,
    turn_id: String,
    harness: String,
    container_name: String,
    owner_workflow_id: String,
    cancel: TurnCancellationToken,
}

/// Coordinator for interactive Agent turns: enforces zero bare-host execution, per-harness
/// concurrency caps, sanitized continuation restore/fallback, canonical F2 event commits,
/// and cooperative `/interrupt` cancellation + container teardown.
pub struct InteractiveSessionRuntime {
    ledger: Arc<Mutex<RunsLedger>>,
    continuations: ContinuationStore,
    executor: Arc<dyn SessionTurnExecutor>,
    caps: SessionConcurrencyCaps,
    active_turns: Arc<Mutex<HashMap<(String, String), ActiveTurnHandle>>>,
}

impl InteractiveSessionRuntime {
    pub fn new(
        ledger: Arc<Mutex<RunsLedger>>,
        state_dir: impl AsRef<Path>,
        executor: Arc<dyn SessionTurnExecutor>,
    ) -> Self {
        Self {
            ledger,
            continuations: ContinuationStore::new(state_dir),
            executor,
            caps: SessionConcurrencyCaps::default(),
            active_turns: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_concurrency_caps(mut self, caps: SessionConcurrencyCaps) -> Self {
        self.caps = caps;
        self
    }

    pub fn continuation_store(&self) -> &ContinuationStore {
        &self.continuations
    }

    /// Return the number of currently active interactive turns across all sessions.
    pub fn active_turn_count(&self) -> usize {
        self.active_turns
            .lock()
            .map(|m| m.len())
            .unwrap_or(0)
    }

    /// Return the owning workflow ID of an active turn if tracked.
    pub fn active_turn_workflow_id(&self, session_id: &str, turn_id: &str) -> Option<String> {
        self.active_turns
            .lock()
            .ok()
            .and_then(|m| {
                m.get(&(session_id.to_string(), turn_id.to_string()))
                    .map(|h| h.owner_workflow_id.clone())
            })
    }

    /// Reserve an active turn slot and cancellation handle, enforcing both zero bare-host
    /// execution and per-harness concurrency caps BEFORE spawning turn execution.
    pub fn check_and_register_turn(
        &self,
        req: &RunInteractiveTurnRequest,
    ) -> Result<(TurnCancellationToken, String), SessionRuntimeError> {
        validate_session_execution_mode(req.profile, req.execution_mode)?;
        let cap = self.caps.cap_for_harness(&req.harness);
        let run_id = RunId::from_parts(current_unix_ms().max(0) as u64, u128::from(rand_u16_nonce()));
        let container_name = format!("tsf-session-{run_id}");
        let owner_workflow_id = session_turn_workflow_id(&req.session_id, &req.turn_id);
        let cancel = TurnCancellationToken::new();

        let mut map = self
            .active_turns
            .lock()
            .map_err(|_| SessionRuntimeError::Executor("active_turns mutex poisoned".into()))?;
        let active_for_harness = map
            .values()
            .filter(|h| h.harness.eq_ignore_ascii_case(&req.harness))
            .count();
        if active_for_harness >= cap {
            return Err(SessionRuntimeError::ConcurrencyCapExceeded {
                harness: req.harness.clone(),
                active: active_for_harness,
                cap,
            });
        }
        map.insert(
            (req.session_id.clone(), req.turn_id.clone()),
            ActiveTurnHandle {
                session_id: req.session_id.clone(),
                turn_id: req.turn_id.clone(),
                harness: req.harness.clone(),
                container_name: container_name.clone(),
                owner_workflow_id,
                cancel: cancel.clone(),
            },
        );
        Ok((cancel, container_name))
    }

    /// Execute one interactive turn end-to-end (including continuation restore, automatic
    /// transcript-summary fallback on corrupt/mismatched artifact OR CLI `resume_failed`,
    /// canonical event commits, continuation save, and clean cancellation handling).
    pub async fn execute_turn(
        &self,
        req: RunInteractiveTurnRequest,
    ) -> Result<RunInteractiveTurnOutcome, SessionRuntimeError> {
        let (cancel, container_name) = self.check_and_register_turn(&req)?;
        self.execute_turn_with_registered_handle(req, cancel, container_name)
            .await
    }

    /// Execute a turn whose active handle was already registered via [`Self::check_and_register_turn`].
    pub async fn execute_turn_with_registered_handle(
        &self,
        req: RunInteractiveTurnRequest,
        cancel: TurnCancellationToken,
        container_name: String,
    ) -> Result<RunInteractiveTurnOutcome, SessionRuntimeError> {
        let started_ms = current_unix_ms();
        let owner_workflow_id = session_turn_workflow_id(&req.session_id, &req.turn_id);
        let adapter_kind = InteractiveCliAdapterKind::from_harness_and_mode(
            &req.harness,
            req.adapter_mode.as_deref(),
        );

        let result = self
            .execute_turn_inner(
                &req,
                adapter_kind,
                &owner_workflow_id,
                &container_name,
                cancel,
                started_ms,
            )
            .await;

        if let Ok(mut map) = self.active_turns.lock() {
            map.remove(&(req.session_id.clone(), req.turn_id.clone()));
        }
        result
    }

    async fn execute_turn_inner(
        &self,
        req: &RunInteractiveTurnRequest,
        adapter_kind: InteractiveCliAdapterKind,
        owner_workflow_id: &str,
        container_name: &str,
        cancel: TurnCancellationToken,
        started_ms: i64,
    ) -> Result<RunInteractiveTurnOutcome, SessionRuntimeError> {
        // 1. Inspect prior continuation metadata & verify continuation_sha256 before restoring.
        let cont_meta = {
            let guard = self
                .ledger
                .lock()
                .map_err(|_| SessionRuntimeError::Executor("runs-ledger mutex poisoned".into()))?;
            guard.get_session_continuation_meta(&req.session_id)?
        };

        let restore_outcome = self.continuations.load_and_verify_bundle(
            &req.session_id,
            cont_meta.cli_session_ref.as_deref(),
            cont_meta.continuation_sha256.as_deref(),
        );

        let (mut cli_session_ref, mut restored_bundle, mut resumed_from_summary, mut fallback_reason, mut effective_prompt) =
            match restore_outcome {
                ContinuationRestoreOutcome::FreshSession => {
                    (None, None, false, None, req.prompt.clone())
                }
                ContinuationRestoreOutcome::Restored { bundle, .. } => (
                    Some(bundle.cli_session_ref.clone()),
                    Some(bundle),
                    false,
                    None,
                    req.prompt.clone(),
                ),
                ContinuationRestoreOutcome::FallbackRequired { reason } => {
                    let summary = {
                        let guard = self.ledger.lock().map_err(|_| {
                            SessionRuntimeError::Executor("runs-ledger mutex poisoned".into())
                        })?;
                        build_redacted_transcript_summary(&guard, &req.session_id)?
                    };
                    let combined = format!("{summary}\n\n## Current Operator Prompt\n{}", req.prompt);
                    (None, None, true, Some(reason), combined)
                }
            };

        // 2. Execute attempt (with automatic single-retry fallback to transcript summary if CLI refuses resume).
        let mut attempt_out: ExecuteTurnAttemptOutput;
        let mut committer: TurnStreamCommitter;
        let mut attempt_num = 0_u8;

        loop {
            attempt_num += 1;
            let attempt_req = ExecuteTurnAttemptRequest {
                session_id: req.session_id.clone(),
                turn_id: req.turn_id.clone(),
                profile: req.profile,
                execution_mode: req.execution_mode,
                adapter_kind,
                prompt: effective_prompt.clone(),
                model: req.model.clone(),
                cli_session_ref: cli_session_ref.clone(),
                restored_continuation: restored_bundle.clone(),
                owner_workflow_id: owner_workflow_id.to_string(),
                container_name: container_name.to_string(),
                resumed_from_summary,
                fallback_reason: fallback_reason.clone(),
            };

            attempt_out = self
                .executor
                .execute_attempt(attempt_req, cancel.clone())
                .await?;

            if attempt_out.interrupted || cancel.is_cancelled() {
                let reason = cancel.reason();
                let now_ms = current_unix_ms();
                let guard = self.ledger.lock().map_err(|_| {
                    SessionRuntimeError::Executor("runs-ledger mutex poisoned".into())
                })?;
                let _ = guard.mark_turn_interrupted_runtime(
                    &req.session_id,
                    &req.turn_id,
                    &reason,
                    false,
                    now_ms,
                )?;
                return Ok(RunInteractiveTurnOutcome {
                    session_id: req.session_id.clone(),
                    turn_id: req.turn_id.clone(),
                    state: SessionTurnState::Interrupted,
                    cli_session_ref: cont_meta.cli_session_ref,
                    continuation_sha256: cont_meta.continuation_sha256,
                    resumed_from_summary,
                    fallback_reason,
                    committed_events: 1,
                });
            }

            // Detect explicit resume failure BEFORE committing turn events so we can cleanly
            // retry once with deterministic transcript summary!
            if attempt_num == 1 && cli_session_ref.is_some() {
                let explicit_resume_err = attempt_out.resume_failed_reason.clone().or_else(|| {
                    detect_resume_failure_in_lines(adapter_kind, &attempt_out.stdout_lines)
                });
                if let Some(reason) = explicit_resume_err {
                    let summary = {
                        let guard = self.ledger.lock().map_err(|_| {
                            SessionRuntimeError::Executor("runs-ledger mutex poisoned".into())
                        })?;
                        build_redacted_transcript_summary(&guard, &req.session_id)?
                    };
                    effective_prompt =
                        format!("{summary}\n\n## Current Operator Prompt\n{}", req.prompt);
                    cli_session_ref = None;
                    restored_bundle = None;
                    resumed_from_summary = true;
                    fallback_reason = Some(format!("cli_resume_failed: {reason}"));
                    continue;
                }
            }

            committer = TurnStreamCommitter::new(
                req.session_id.clone(),
                req.turn_id.clone(),
                adapter_kind,
                resumed_from_summary,
                fallback_reason.clone(),
            );

            // Commit TurnStarted up front if the CLI stream did not emit one as line 1.
            let has_explicit_turn_started = attempt_out.stdout_lines.iter().any(|l| {
                l.contains("\"turn/started\"")
                    || l.contains("\"turn.started\"")
                    || l.contains("\"event\":\"init\"")
                    || l.contains("\"event\": \"init\"")
                    || l.contains("\"subtype\":\"init\"")
                    || l.contains("\"subtype\": \"init\"")
            });
            if !has_explicit_turn_started {
                let guard = self.ledger.lock().map_err(|_| {
                    SessionRuntimeError::Executor("runs-ledger mutex poisoned".into())
                })?;
                guard.mark_turn_running(
                    &req.session_id,
                    &req.turn_id,
                    adapter_kind.harness_str(),
                    req.model.as_deref(),
                    adapter_kind.adapter_mode_str(),
                    cli_session_ref.as_deref(),
                    resumed_from_summary,
                    fallback_reason.as_deref(),
                    current_unix_ms(),
                )?;
                committer.summary.saw_turn_started = true;
                committer.summary.committed_events += 1;
            }

            for line in &attempt_out.stdout_lines {
                let guard = self.ledger.lock().map_err(|_| {
                    SessionRuntimeError::Executor("runs-ledger mutex poisoned".into())
                })?;
                committer.ingest_line(&guard, line, current_unix_ms())?;
            }
            break;
        }

        let finished_ms = current_unix_ms();
        let duration_ms = finished_ms.saturating_sub(started_ms);
        let final_cli_ref = committer
            .summary()
            .cli_session_ref
            .clone()
            .or(attempt_out.cli_session_ref)
            .or(cli_session_ref);

        // 3. Save sanitized continuation bundle if files & cli_session_ref were produced.
        let mut saved_sha: Option<String> = cont_meta.continuation_sha256.clone();
        if let Some(ref c_ref) = final_cli_ref
            && !attempt_out.extracted_continuation_files.is_empty()
            && !committer.summary().saw_turn_failed
        {
            let guard = self
                .ledger
                .lock()
                .map_err(|_| SessionRuntimeError::Executor("runs-ledger mutex poisoned".into()))?;
            let saved = self.continuations.save_sanitized_bundle(
                &guard,
                &req.session_id,
                adapter_kind.harness_str(),
                c_ref,
                &attempt_out.extracted_continuation_files,
                finished_ms,
            )?;
            saved_sha = Some(saved.sha256);
        }

        // 4. Finalize turn state truthfully.
        if committer.summary().saw_turn_interrupted {
            return Ok(RunInteractiveTurnOutcome {
                session_id: req.session_id.clone(),
                turn_id: req.turn_id.clone(),
                state: SessionTurnState::Interrupted,
                cli_session_ref: final_cli_ref,
                continuation_sha256: saved_sha,
                resumed_from_summary,
                fallback_reason,
                committed_events: committer.summary().committed_events,
            });
        }
        if committer.summary().saw_turn_failed {
            return Ok(RunInteractiveTurnOutcome {
                session_id: req.session_id.clone(),
                turn_id: req.turn_id.clone(),
                state: SessionTurnState::Failed,
                cli_session_ref: final_cli_ref,
                continuation_sha256: saved_sha,
                resumed_from_summary,
                fallback_reason,
                committed_events: committer.summary().committed_events,
            });
        }

        let final_msg = committer.summary().final_message.clone();
        {
            let guard = self
                .ledger
                .lock()
                .map_err(|_| SessionRuntimeError::Executor("runs-ledger mutex poisoned".into()))?;
            guard.mark_turn_completed(
                &req.session_id,
                &req.turn_id,
                &final_msg,
                duration_ms,
                final_cli_ref.as_deref(),
                saved_sha.as_deref(),
                finished_ms,
            )?;
        }

        Ok(RunInteractiveTurnOutcome {
            session_id: req.session_id.clone(),
            turn_id: req.turn_id.clone(),
            state: SessionTurnState::Completed,
            cli_session_ref: final_cli_ref,
            continuation_sha256: saved_sha,
            resumed_from_summary,
            fallback_reason,
            committed_events: committer.summary().committed_events + 1,
        })
    }

    /// Cleanly interrupt any active turn for `session_id` (optionally filtered to `turn_id`),
    /// signaling its cooperative cancellation handle and tearing down its disposable container.
    pub async fn interrupt_active_turn(
        &self,
        session_id: &str,
        turn_id: Option<&str>,
        reason: &str,
    ) -> bool {
        let matching: Vec<ActiveTurnHandle> = {
            let Ok(map) = self.active_turns.lock() else {
                return false;
            };
            map.values()
                .filter(|h| {
                    h.session_id == session_id
                        && turn_id.is_none_or(|tid| h.turn_id == tid)
                })
                .cloned()
                .collect()
        };

        if matching.is_empty() {
            return false;
        }

        for handle in &matching {
            handle.cancel.cancel(reason);
            let _ = self.executor.kill_container(&handle.container_name).await;
        }
        true
    }
}

fn detect_resume_failure_in_lines(
    kind: InteractiveCliAdapterKind,
    lines: &[String],
) -> Option<String> {
    let mut parser = make_stream_parser(kind);
    for line in lines {
        for ev in parser.parse_line(line) {
            if let NormalizedCliEvent::TurnFailed {
                resume_failed: true,
                message,
                ..
            } = ev
            {
                return Some(message);
            }
        }
    }
    None
}

fn rand_u16_nonce() -> u16 {
    static COUNTER: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(1);
    COUNTER.fetch_add(1, Ordering::Relaxed)
}
