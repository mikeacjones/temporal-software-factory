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
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::net::IpAddr;
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::io::{AsyncBufRead, AsyncBufReadExt as _, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader};
use tokio::process::Command as TokioCommand;
use tokio::sync::{Notify, mpsc};
use zeroize::Zeroizing;
use tsf_policy::config::{
    AutonomyMode, HostConfig, ProjectEntry, ProjectRepoEntry, ProjectTestFlightConfig,
    ProjectsConfig, RepoConfig, RepoRole, ScheduledTicketPolicy,
};
use tsf_policy::console_contracts::{
    ACTIVE_ROUTING_POLICY_VERSION, ApprovalManifest, ProposalKind, ProposalOrigin,
    SessionEventKind, SessionExecutionMode, SessionProfile, SessionProposalDto, SessionTurnDto,
    SessionTurnState,
};
use tsf_policy::execution_plan::ResolvedExecutionPlan;
use tsf_policy::id::RunId;
use tsf_policy::skills::{
    SkillResolutionProfile, resolve_skills_for_profile, validate_skill_rel_path,
};

use crate::crypto::sha256_hex;
use crate::git_mirror::BareMirrorStore;
use crate::host_checks::{
    ConfigureIngressNetworkPayload, DEFAULT_SOFTNET_PATH, HostCheckResult,
    build_candidate_ingress_host_config, collect_sync_host_readiness_checks,
    compute_bootstrap_policy_revision, evaluate_host_readiness_summary,
    resolve_pinned_temporal_config_path_str,
    is_agent_provider_check_name, preview_ingress_host_config_diff,
    sanitize_host_check_summary_code, shell_single_quote, validate_allowlisted_softnet_path,
    validate_isolated_signing_account_and_keychain, validate_isolated_signing_user,
};
use crate::skills_pack::embedded_skills_pack;
use crate::ledger::{ImmediateTx, RunsLedger};
use crate::ledger_sessions::{
    CreateProposalAndApprovalParams, SessionLedgerError, scrub_json_value, scrub_secrets,
};
use crate::mcp_session::{
    CONTAINER_MCP_BROKER_SOCKET_PATH, JSONRPC_ERR_INVALID_PARAMS, JSONRPC_ERR_METHOD_NOT_FOUND,
    JSONRPC_ERR_PARSE_ERROR, JSONRPC_ERR_PROFILE_DENIED, LOCAL_UDS_OPERATOR_PRINCIPAL,
    McpSessionContext, McpSessionHostBroker, McpSessionServer,
    TOOL_SESSION_GET_OPS_STATUS, TOOL_SESSION_REQUEST_QUESTION, allowed_tools_for_profile,
    is_operation_allowed_for_profile, is_proposal_kind_allowed_for_profile,
    is_valid_host_onboarding_target, required_authority_for_proposal,
};
pub use crate::mcp_session::{TurnYieldReason, TurnYieldSignal};
use crate::reaper::{
    DOCKER_LABEL_OWNER_WORKFLOW_ID, DOCKER_LABEL_RUN_KIND, RUN_KIND_SESSION_TURN,
    parse_tsf_runner_name,
};
use crate::runner::{
    DEFAULT_LINUX_RUNNER_IMAGE, LINUX_RUNNER_IMAGE_ENV, Runner, RunnerError, TSF_MANAGED_LABEL,
};
use crate::runner_backend::{
    AdmittedExecutionPlan, CancellationToken as BackendCancellationToken, ContainerMount,
    DEFAULT_MAX_OUTPUT_BYTES, GuestFileInjection, GuestTarInjection, HookExecutionResult,
    InteractiveTurnWorkload, ResourceOwnership, RunnerBackend, RunnerBackendRegistry,
    RunnerExecutionHook, RunnerWorkload, WorkloadExecutionOptions,
};
use crate::tart_runner::{TART_GUEST_HOME, TART_GUEST_RUN_DIR};
use crate::time::current_unix_ms;

/// Environment variable overriding the digest-pinned Linux bootstrap container image.
pub const BOOTSTRAP_CONTAINER_IMAGE_ENV: &str = "TSF_BOOTSTRAP_CONTAINER_IMAGE";

/// Default restricted provider-only Docker egress network for `BootstrapContainer` turns.
pub const DEFAULT_BOOTSTRAP_EGRESS_NETWORK: &str = "tsf-bootstrap-egress";

/// Prefix for per-turn exclusive isolated `BootstrapContainer` Docker bridge networks (#7).
pub const BOOTSTRAP_TURN_NETWORK_PREFIX: &str = "tsf-bootstrap-turn-";

/// Environment variable overriding the restricted provider-only egress network for `BootstrapContainer`.
pub const BOOTSTRAP_EGRESS_NETWORK_ENV: &str = "TSF_BOOTSTRAP_EGRESS_NETWORK";

/// Default non-root numeric `<uid>:<gid>` used to execute hardened `BootstrapContainer` turns (#8).
pub const DEFAULT_BOOTSTRAP_CONTAINER_USER: &str = "65534:65534";

/// Enforced Codex model for Stage B3 `BootstrapContainer` turns (Spec §5.2, Round-5 #7).
pub const BOOTSTRAP_CODEX_MODEL: &str = "gpt-6.3-astra";

/// Enforced Codex reasoning effort for Stage B3 `BootstrapContainer` turns (Spec §5.2, Round-5 #7).
pub const BOOTSTRAP_CODEX_REASONING_EFFORT: &str = "high";

/// Container-local tmpfs path where `BootstrapContainer` writes `CODEX_HOME/config.toml` (Round-5 #7).
pub const BOOTSTRAP_CODEX_CONFIG_PATH: &str = "/run/tsf-codex/config.toml";

/// Container-local tmpfs path where `BootstrapContainer` writes the inline stdio-to-UDS MCP shim
/// (ZERO TCP sockets, ZERO host mounts, Round-7 P1 #2).
pub const BOOTSTRAP_HOST_MCP_SHIM_PATH: &str = "/run/tsf-codex/tsf-host-mcp-shim.py";

/// Container-local tmpfs path where `BootstrapContainer` writes the reverse-pipe stdio MCP
/// multiplexer wrapping the container CLI process (ZERO TCP sockets, ZERO host mounts, Round-7 P1 #2).
pub const BOOTSTRAP_HOST_MCP_MUX_PATH: &str = "/run/tsf-codex/tsf-host-mcp-mux.py";

/// Container-local tmpfs Unix domain socket path (`0600`) served by `tsf-host-mcp-mux.py` inside
/// `BootstrapContainer` (ZERO host mounts, ZERO TCP sockets, Round-7 P1 #2).
pub const BOOTSTRAP_HOST_MCP_SOCKET_PATH: &str = "/run/tsf-codex/mcp.sock";

/// Line prefix on `docker run -i` stdout carrying a JSON-RPC 2.0 MCP request from container to host.
pub const BOOTSTRAP_MCP_REQ_PREFIX: &str = "TSF_MCP_REQ ";

/// Line prefix on `docker run -i` stdin carrying a JSON-RPC 2.0 MCP response from host to container.
pub const BOOTSTRAP_MCP_RESP_PREFIX: &str = "TSF_MCP_RESP ";

/// Control line on `docker run -i` stdin instructing the container mux to close child stdin while
/// keeping the reverse MCP pipe open for the remainder of the turn.
pub const BOOTSTRAP_MCP_CHILD_STDIN_EOF_FRAME: &str = "TSF_CHILD_STDIN_EOF";

/// Scoped MCP tool names exposed by `BootstrapHostMcpBridgeCore` / `BootstrapStdioMcpMux`
/// (`[mcp_servers.tsf_host]`) (Spec §1.4, Round-5 #7, Round-7 P2 #8).
pub const BOOTSTRAP_MCP_TOOL_GET_SESSION_CONTEXT: &str = "get_session_context";
pub const BOOTSTRAP_MCP_TOOL_GET_HOST_FACTS: &str = "get_host_facts";
pub const BOOTSTRAP_MCP_TOOL_VALIDATE_CONFIGURATION: &str = "validate_configuration";
pub const BOOTSTRAP_MCP_TOOL_PROPOSE_HOST_OPERATION: &str = "propose_host_operation";
pub const BOOTSTRAP_MCP_TOOL_REQUEST_OPERATOR_QUESTION: &str = "request_operator_question";

/// Container-local tmpfs path where `BootstrapContainer` projects embedded
/// `SkillResolutionProfile::InteractiveHostOnboarding` skills (`CODEX_HOME/skills`) (Round-6 P2 #10).
pub const BOOTSTRAP_CODEX_SKILLS_DIR: &str = "/run/tsf-codex/skills";

/// Container-local tmpfs path mirroring embedded onboarding skills under `$HOME/.agents/skills`
/// for Codex skill discovery per Spec §4.3 / §5.2 (Round-6 P2 #10).
pub const BOOTSTRAP_HOME_AGENTS_SKILLS_DIR: &str = "/run/tsf-home/.agents/skills";

fn base64_encode_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Resolve the compile-time embedded `SkillResolutionProfile::InteractiveHostOnboarding` skills
/// (`tsf-host-onboarding`, `tsf-troubleshooting`, `wizard`) and render a self-contained POSIX
/// shell snippet that projects every regular file (`0644`, zero symlinks, zero host mounts) into
/// `target_dirs` inside container-local tmpfs (Round-6 P2 #10).
pub fn render_bootstrap_onboarding_skills_projection_snippet_for_dirs(
    target_dirs: &[&str],
) -> Result<String, SessionRuntimeError> {
    let embedded = embedded_skills_pack();
    let resolved = resolve_skills_for_profile(
        SkillResolutionProfile::InteractiveHostOnboarding,
        &embedded.bundles,
        &[],
        &[],
    );
    if !resolved
        .skills
        .iter()
        .any(|s| s.id == "tsf-host-onboarding")
    {
        return Err(SessionRuntimeError::Executor(
            "embedded InteractiveHostOnboarding skills pack is missing required skill 'tsf-host-onboarding'"
                .into(),
        ));
    }

    let mut files_map: BTreeMap<String, String> = BTreeMap::new();
    for skill in &resolved.skills {
        for file in &skill.files {
            validate_skill_rel_path(&skill.id, &file.rel_path).map_err(|e| {
                SessionRuntimeError::Executor(format!(
                    "embedded skill '{}' contains unsafe rel_path '{}': {e}",
                    skill.id, file.rel_path
                ))
            })?;
            let rel = format!("{}/{}", skill.id, file.rel_path);
            files_map.insert(rel, base64_encode_std(&file.contents));
        }
    }

    let payload_json = serde_json::to_vec(&json!({
        "dirs": target_dirs,
        "files": files_map,
    }))
    .map_err(|e| {
        SessionRuntimeError::Executor(format!(
            "failed to serialize embedded onboarding skills projection payload: {e}"
        ))
    })?;
    let payload_b64 = base64_encode_std(&payload_json);

    // Strictly double-quoted Python snippet (zero single quotes) receiving strictly base64
    // `[A-Za-z0-9+/=]` payload as argv[1] so POSIX `sh -c` requires zero escaping.
    Ok(format!(
        "python3 -c 'import base64,json,os,sys; d=json.loads(base64.b64decode(sys.argv[1])); \
[(os.makedirs(os.path.dirname(os.path.join(root,rel)),exist_ok=True), \
open(os.path.join(root,rel),\"wb\").write(base64.b64decode(b64)), \
os.chmod(os.path.join(root,rel),0o644)) \
for root in d[\"dirs\"] for rel,b64 in d[\"files\"].items()]' '{payload_b64}';"
    ))
}

/// Render the `BootstrapContainer` isolated-tmpfs skills projection snippet projecting embedded
/// `SkillResolutionProfile::InteractiveHostOnboarding` skills into `/run/tsf-codex/skills` and
/// `/run/tsf-home/.agents/skills` (ZERO host mounts, Spec §5.2, Round-6 P2 #10).
pub fn render_bootstrap_onboarding_skills_projection_snippet() -> Result<String, SessionRuntimeError>
{
    render_bootstrap_onboarding_skills_projection_snippet_for_dirs(&[
        BOOTSTRAP_CODEX_SKILLS_DIR,
        BOOTSTRAP_HOME_AGENTS_SKILLS_DIR,
    ])
}

/// Render `CODEX_HOME/config.toml` materialized inside the `BootstrapContainer` isolated tmpfs
/// (`ZERO` host mounts!), enforcing `gpt-6.3-astra` High and registering `[mcp_servers.tsf_host]`
/// backed by the authenticated `tsf-mcp-session` bridge (Round-5 #7).
pub fn render_bootstrap_codex_config_toml() -> String {
    format!(
        "model = \"{BOOTSTRAP_CODEX_MODEL}\"\n\
         model_reasoning_effort = \"{BOOTSTRAP_CODEX_REASONING_EFFORT}\"\n\
         \n\
         [mcp_servers.tsf_host]\n\
         command = \"python3\"\n\
         args = [\"-u\", \"{BOOTSTRAP_HOST_MCP_SHIM_PATH}\"]\n"
    )
}

/// Self-contained Python 3 stdlib stdio JSON-RPC 2.0 <-> container-local Unix domain socket
/// (`/run/tsf-codex/mcp.sock`) shim materialized inside `/run/tsf-codex/tsf-host-mcp-shim.py`
/// (ZERO TCP sockets, ZERO host mounts, ZERO single quotes so POSIX `sh -c` materialization
/// requires zero escaping) (Spec §§1.4 & 5.3, Round-7 P1 #2).
pub const BOOTSTRAP_HOST_MCP_SHIM_PYTHON: &str = r#"import json
import os
import socket
import sys

SOCK_PATH = os.environ.get("TSF_BOOTSTRAP_MCP_SOCK", "/run/tsf-codex/mcp.sock")

for raw_line in iter(sys.stdin.readline, ""):
    line = raw_line.strip()
    if not line:
        continue
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(30.0)
        sock.connect(SOCK_PATH)
        sock.sendall((line + "\n").encode("utf-8"))
        sock.shutdown(socket.SHUT_WR)
        chunks = []
        while True:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
        body = b"".join(chunks).decode("utf-8", errors="replace").strip()
        if body and body != "null":
            sys.stdout.write(body + "\n")
            sys.stdout.flush()
    except Exception as exc:
        err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32603, "message": f"mcp reverse-pipe error: {exc}"}}
        sys.stdout.write(json.dumps(err) + "\n")
        sys.stdout.flush()
    finally:
        try:
            sock.close()
        except OSError:
            pass
"#;

/// Self-contained Python 3 stdlib in-container reverse-pipe stdio MCP multiplexer materialized
/// inside `/run/tsf-codex/tsf-host-mcp-mux.py` (ZERO TCP sockets, ZERO host mounts, ZERO single
/// quotes) (Spec §§1.4 & 5.3, Round-7 P1 #2).
///
/// Serves container-local `0600` Unix domain socket `/run/tsf-codex/mcp.sock` and tunnels every
/// JSON-RPC 2.0 request from `tsf-host-mcp-shim.py` over `docker run -i` stdout/stdin using
/// `TSF_MCP_REQ <json>\n` / `TSF_MCP_RESP <json>\n` while transparently forwarding CLI stdio!
pub const BOOTSTRAP_HOST_MCP_MUX_PYTHON: &str = r#"import os
import queue
import socket
import subprocess
import sys
import threading

SOCK_PATH = os.environ.get("TSF_BOOTSTRAP_MCP_SOCK", "/run/tsf-codex/mcp.sock")
REQ_PREFIX = "TSF_MCP_REQ "
RESP_PREFIX = "TSF_MCP_RESP "
CHILD_EOF_FRAME = "TSF_CHILD_STDIN_EOF"

try:
    os.unlink(SOCK_PATH)
except FileNotFoundError:
    pass

srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
old_umask = os.umask(0o177)
try:
    srv.bind(SOCK_PATH)
    os.chmod(SOCK_PATH, 0o600)
finally:
    os.umask(old_umask)
srv.listen(32)
srv.settimeout(0.2)

stdout_lock = threading.Lock()
rpc_lock = threading.Lock()
resp_queue = queue.Queue()
stop_event = threading.Event()

child = subprocess.Popen(
    sys.argv[1:],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    bufsize=0,
)

def emit_stdout_line(line_text):
    with stdout_lock:
        sys.stdout.write(line_text)
        sys.stdout.flush()

def pump_child_stdout():
    try:
        assert child.stdout is not None
        for raw in iter(child.stdout.readline, b""):
            text = raw.decode("utf-8", errors="replace")
            if not text.endswith("\n"):
                text += "\n"
            emit_stdout_line(text)
    except OSError:
        pass

def pump_host_stdin():
    try:
        for raw in iter(sys.stdin.readline, ""):
            stripped = raw.rstrip("\r\n")
            if stripped.startswith(RESP_PREFIX):
                resp_queue.put(stripped[len(RESP_PREFIX):])
            elif stripped == CHILD_EOF_FRAME:
                if child.stdin is not None:
                    try:
                        child.stdin.close()
                    except OSError:
                        pass
            else:
                if child.stdin is not None:
                    try:
                        child.stdin.write(raw.encode("utf-8"))
                        child.stdin.flush()
                    except OSError:
                        pass
    except OSError:
        pass
    finally:
        if child.stdin is not None:
            try:
                child.stdin.close()
            except OSError:
                pass
        stop_event.set()
        resp_queue.put("{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"host reverse pipe closed\"}}")

def handle_uds_conn(conn):
    try:
        conn.settimeout(30.0)
        chunks = []
        total = 0
        while total < 262144:
            data = conn.recv(16384)
            if not data:
                break
            chunks.append(data)
            total += len(data)
        req_line = b"".join(chunks).decode("utf-8", errors="replace").strip()
        if not req_line:
            return
        one_line = req_line.replace("\r", " ").replace("\n", " ")
        with rpc_lock:
            if stop_event.is_set():
                resp_text = "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"mcp reverse pipe closed\"}}"
            else:
                emit_stdout_line(REQ_PREFIX + one_line + "\n")
                try:
                    resp_text = resp_queue.get(timeout=30.0)
                except queue.Empty:
                    resp_text = "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"mcp reverse pipe timeout\"}}"
        if resp_text and resp_text != "null":
            conn.sendall((resp_text + "\n").encode("utf-8"))
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass

def accept_uds_loop():
    while not stop_event.is_set():
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        threading.Thread(target=handle_uds_conn, args=(conn,), daemon=True).start()

t_out = threading.Thread(target=pump_child_stdout, daemon=True)
t_in = threading.Thread(target=pump_host_stdin, daemon=True)
t_uds = threading.Thread(target=accept_uds_loop, daemon=True)
t_out.start()
t_in.start()
t_uds.start()

rc = child.wait()
t_out.join(timeout=2.0)
stop_event.set()
try:
    srv.close()
except OSError:
    pass
try:
    os.unlink(SOCK_PATH)
except OSError:
    pass
sys.exit(rc)
"#;

/// Enforce Spec §5.2 `gpt-6.3-astra` model policy for `BootstrapContainer` turns (Round-5 #7).
pub fn enforce_bootstrap_codex_model(
    requested_model: Option<&str>,
) -> Result<&'static str, SessionRuntimeError> {
    if let Some(m) = requested_model.map(str::trim).filter(|s| !s.is_empty())
        && m != BOOTSTRAP_CODEX_MODEL
    {
        return Err(SessionRuntimeError::Executor(format!(
            "BootstrapContainer requires model '{BOOTSTRAP_CODEX_MODEL}' (effort='{BOOTSTRAP_CODEX_REASONING_EFFORT}'), rejecting model '{m}'"
        )));
    }
    Ok(BOOTSTRAP_CODEX_MODEL)
}

/// Strip any caller-injected model/reasoning-effort flags from Codex CLI arguments and enforce
/// `-m gpt-6.3-astra -c model_reasoning_effort="high"` at the front (Spec §5.2, Round-5 #7).
pub fn enforce_bootstrap_codex_cli_args(raw_args: &[String]) -> Vec<String> {
    let mut cleaned = Vec::with_capacity(raw_args.len() + 4);
    cleaned.push("-m".to_string());
    cleaned.push(BOOTSTRAP_CODEX_MODEL.to_string());
    cleaned.push("-c".to_string());
    cleaned.push(format!(
        "model_reasoning_effort=\"{BOOTSTRAP_CODEX_REASONING_EFFORT}\""
    ));

    let mut i = 0;
    while i < raw_args.len() {
        let arg = raw_args[i].as_str();
        if matches!(arg, "-m" | "--model") {
            i += 2;
            continue;
        }
        if arg.starts_with("--model=") {
            i += 1;
            continue;
        }
        if matches!(arg, "-c" | "--config")
            && let Some(val) = raw_args.get(i + 1)
        {
            let trimmed = val.trim();
            if trimmed.starts_with("model=") || trimmed.starts_with("model_reasoning_effort=") {
                i += 2;
                continue;
            }
        }
        if arg.starts_with("--config=model=") || arg.starts_with("--config=model_reasoning_effort=")
        {
            i += 1;
            continue;
        }
        cleaned.push(raw_args[i].clone());
        i += 1;
    }
    cleaned
}

/// Docker bridge option enforcing isolated IPv4 gateway mode (blocks host/gateway service reachability) (#7).
pub const DOCKER_BRIDGE_GATEWAY_MODE_IPV4_OPT: &str =
    "com.docker.network.bridge.gateway_mode_ipv4";

/// Required value for [`DOCKER_BRIDGE_GATEWAY_MODE_IPV4_OPT`] on bootstrap egress networks (#7).
pub const DOCKER_BRIDGE_GATEWAY_MODE_ISOLATED: &str = "isolated";

/// Default bounded per-command timeout for sidecar / egress-network Docker subprocesses (#11).
pub const DEFAULT_SIDECAR_DOCKER_CMD_TIMEOUT: Duration = Duration::from_secs(15);

/// Default per-turn execution deadline (`20 minutes`, Spec §2.5) enforced on disposable session containers.
pub const DEFAULT_SESSION_TURN_TIMEOUT: Duration = Duration::from_secs(20 * 60);

/// Minimum clamped per-turn execution deadline in seconds (`60s`, Spec §2.5).
pub const MIN_SESSION_TURN_TIMEOUT_SECS: u64 = 60;

/// Maximum clamped per-turn execution deadline in seconds (`35 minutes`, Spec §2.5).
pub const MAX_SESSION_TURN_TIMEOUT_SECS: u64 = 35 * 60;

/// Maximum per-turn execution deadline (`35 minutes`, Spec §2.5).
pub const MAX_SESSION_TURN_TIMEOUT: Duration = Duration::from_secs(MAX_SESSION_TURN_TIMEOUT_SECS);

/// Return `true` iff `network` is an allowed dedicated restricted bootstrap egress network name.
///
/// Strictly rejects `host`, `bridge`, `default`, `none`, `container:*`, and arbitrary network names
/// fail-closed. Only permits [`DEFAULT_BOOTSTRAP_EGRESS_NETWORK`] (`tsf-bootstrap-egress`),
/// a validated `tsf-bootstrap-egress-<profile>` restricted profile name, or a per-turn exclusive
/// `tsf-bootstrap-turn-<short_turn_id>` network (`[a-z0-9_-]`, <= 64 chars).
pub fn is_valid_bootstrap_egress_network(network: &str) -> bool {
    let trimmed = network.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return false;
    }
    if trimmed == DEFAULT_BOOTSTRAP_EGRESS_NETWORK {
        return true;
    }
    let Some(suffix) = trimmed
        .strip_prefix("tsf-bootstrap-egress-")
        .or_else(|| trimmed.strip_prefix("tsf-bootstrap-egress_"))
        .or_else(|| trimmed.strip_prefix(BOOTSTRAP_TURN_NETWORK_PREFIX))
    else {
        return false;
    };
    !suffix.is_empty()
        && suffix
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

/// Format a unique, valid Docker network name `tsf-bootstrap-turn-<short_turn_id>` for a single
/// live `BootstrapContainer` turn (#7).
pub fn format_bootstrap_turn_network_name(turn_id: &str) -> String {
    let clean: String = turn_id
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .take(16)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let nonce_hex = sha256_hex(
        format!(
            "{turn_id}:{}:{}",
            current_unix_ms(),
            rand_u16_nonce()
        )
        .as_bytes(),
    );
    let short_hash = &nonce_hex[..10];
    if clean.is_empty() {
        format!("{BOOTSTRAP_TURN_NETWORK_PREFIX}{short_hash}")
    } else {
        format!("{BOOTSTRAP_TURN_NETWORK_PREFIX}{clean}-{short_hash}")
    }
}

/// Strictly validate that a container `--user` specification is a non-root numeric `<uid>:<gid>`
/// (`uid > 0 && gid > 0`), rejecting `root`, `0`, `0:0`, `0:<gid>`, `<uid>:0`, usernames, or empty
/// values fail-closed (#8).
pub fn validate_non_root_numeric_user(raw: &str) -> Result<(u32, u32), SessionRuntimeError> {
    let trimmed = raw.trim();
    let Some((uid_str, gid_str)) = trimmed.split_once(':') else {
        return Err(SessionRuntimeError::Executor(format!(
            "BootstrapContainer requires non-root numeric --user <uid>:<gid> (e.g. '{DEFAULT_BOOTSTRAP_CONTAINER_USER}'), rejecting '{raw}'"
        )));
    };
    if uid_str.is_empty()
        || gid_str.is_empty()
        || !uid_str.bytes().all(|b| b.is_ascii_digit())
        || !gid_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(SessionRuntimeError::Executor(format!(
            "BootstrapContainer requires non-root numeric --user <uid>:<gid>, rejecting '{raw}'"
        )));
    }
    let uid: u32 = uid_str.parse().map_err(|_| {
        SessionRuntimeError::Executor(format!(
            "BootstrapContainer invalid numeric uid in --user '{raw}'"
        ))
    })?;
    let gid: u32 = gid_str.parse().map_err(|_| {
        SessionRuntimeError::Executor(format!(
            "BootstrapContainer invalid numeric gid in --user '{raw}'"
        ))
    })?;
    if uid == 0 || gid == 0 {
        return Err(SessionRuntimeError::Executor(format!(
            "BootstrapContainer refuses root execution (--user '{raw}' has uid=0 or gid=0)"
        )));
    }
    Ok((uid, gid))
}

/// Launch-time validator asserting hardened `BootstrapContainer` `docker run` argv invariants (#8, #10):
/// - Non-root numeric `--user <uid>:<gid>` (`uid > 0 && gid > 0`)
/// - `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`
/// - Zero host mounts (`-v`, `--volume`, `--mount`)
/// - Zero proxy credentials (`HTTPS_PROXY=` / `https_proxy=`) in process argv
pub fn validate_bootstrap_container_run_args(args: &[String]) -> Result<(), SessionRuntimeError> {
    let mut found_user: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--user" || arg == "-u" {
            let val = args.get(i + 1).map(String::as_str).ok_or_else(|| {
                SessionRuntimeError::Executor(
                    "BootstrapContainer docker args missing value after --user".into(),
                )
            })?;
            found_user = Some(val);
            i += 2;
            continue;
        }
        if let Some(val) = arg.strip_prefix("--user=") {
            found_user = Some(val);
        }
        if matches!(arg, "-v" | "--volume" | "--mount")
            || arg.starts_with("--volume=")
            || arg.starts_with("--mount=")
        {
            return Err(SessionRuntimeError::Executor(format!(
                "BootstrapContainer launch validation rejected host mount flag '{arg}'"
            )));
        }
        if arg == "--add-host" || arg.starts_with("--add-host=") {
            return Err(SessionRuntimeError::Executor(format!(
                "BootstrapContainer launch validation rejected host-gateway flag '{arg}' (zero host loopback access allowed)"
            )));
        }
        if arg.starts_with("HTTPS_PROXY=")
            || arg.starts_with("https_proxy=")
            || arg.starts_with("TSF_BOOTSTRAP_MCP_CONFIG_JSON=")
        {
            return Err(SessionRuntimeError::Executor(
                "BootstrapContainer launch validation rejected secret proxy/MCP transport vars in docker argv (must use 0600 --env-file)".into(),
            ));
        }
        // Stop inspecting docker flags once we reach the container launcher shell script (`sh -c ...`),
        // then verify the Codex CLI command enforces `-m gpt-6.3-astra` and `-c model_reasoning_effort="high"`.
        if arg == "sh" && args.get(i + 1).map(String::as_str) == Some("-c") {
            let tail = &args[i + 2..];
            if let Some(codex_idx) = tail.iter().position(|a| a == "codex") {
                let codex_args = &tail[codex_idx + 1..];
                let expected_effort = format!(
                    "model_reasoning_effort=\"{BOOTSTRAP_CODEX_REASONING_EFFORT}\""
                );
                let has_model = codex_args
                    .windows(2)
                    .any(|w| w[0] == "-m" && w[1] == BOOTSTRAP_CODEX_MODEL);
                let has_effort = codex_args
                    .windows(2)
                    .any(|w| w[0] == "-c" && w[1] == expected_effort);
                if !has_model || !has_effort {
                    return Err(SessionRuntimeError::Executor(format!(
                        "BootstrapContainer launch validation failed: codex invocation must enforce `-m {BOOTSTRAP_CODEX_MODEL}` and `-c {expected_effort}`"
                    )));
                }
            }
            break;
        }
        i += 1;
    }

    let user_spec = found_user.ok_or_else(|| {
        SessionRuntimeError::Executor(
            "BootstrapContainer launch validation failed: missing mandatory non-root --user <uid>:<gid>"
                .into(),
        )
    })?;
    validate_non_root_numeric_user(user_spec)?;

    for required in [
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
    ] {
        if !args.iter().any(|a| a == required) {
            return Err(SessionRuntimeError::Executor(format!(
                "BootstrapContainer launch validation failed: missing mandatory hardening flag '{required}'"
            )));
        }
    }
    Ok(())
}

/// Sanitized, secret-free host facts snapshot passed via prompt/stdin into zero-mount
/// `BootstrapContainer` turns (`host_onboarding`, Spec §1.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapHostFacts {
    pub os: String,
    pub arch: String,
    pub state_dir_present: bool,
    pub host_toml_present: bool,
    pub projects_toml_present: bool,
    pub codex_auth_present: bool,
    pub agy_auth_present: bool,
    #[serde(default)]
    pub completed_bootstrap_steps: Vec<String>,
    #[serde(default)]
    pub pending_bootstrap_steps: Vec<String>,
}

/// Collect a sanitized, secret-free [`BootstrapHostFacts`] snapshot from `state_dir` and
/// `RunsLedger` (never includes tokens, keys, or raw private host filesystem paths).
pub fn collect_sanitized_bootstrap_host_facts(
    state_dir: Option<&Path>,
    ledger: Option<&Arc<Mutex<RunsLedger>>>,
) -> BootstrapHostFacts {
    let state_dir_present = state_dir.is_some_and(Path::is_dir);
    let host_toml_present = state_dir.is_some_and(|sd| sd.join("host.toml").is_file());
    let projects_toml_present = state_dir.is_some_and(|sd| sd.join("projects.toml").is_file());
    let codex_auth_present =
        state_dir.is_some_and(|sd| crate::codex_auth::codex_runner_auth_path(sd).is_file());
    let agy_auth_present = state_dir.is_some_and(|sd| {
        let dir = sd.join("auth").join("agy-runner");
        dir.join("antigravity-oauth-token").is_file() && dir.join("credential-user-scope").is_file()
    });
    let mut completed_bootstrap_steps = Vec::new();
    let mut pending_bootstrap_steps = Vec::new();
    if let Some(ledger_arc) = ledger
        && let Ok(guard) = ledger_arc.lock()
        && let Ok(steps) = guard.list_bootstrap_steps()
    {
        for step in steps {
            if step.status.eq_ignore_ascii_case("completed")
                || step.status.eq_ignore_ascii_case("verified")
            {
                completed_bootstrap_steps.push(step.step_id);
            } else {
                pending_bootstrap_steps.push(format!("{}:{}", step.step_id, step.status));
            }
        }
    }
    BootstrapHostFacts {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        state_dir_present,
        host_toml_present,
        projects_toml_present,
        codex_auth_present,
        agy_auth_present,
        completed_bootstrap_steps,
        pending_bootstrap_steps,
    }
}

/// Structured proposal JSON envelope emitted on stdout by a zero-mount `BootstrapContainer`
/// Codex turn and validated + persisted host-side into `RunsLedger` via
/// `create_proposal_with_approval` (`LocalUds` authority required, zero host mounts).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapProposalEnvelope {
    pub proposal_kind: ProposalKind,
    pub operation: String,
    pub target: String,
    pub summary: String,
    pub canonical_payload: Value,
    #[serde(default)]
    pub base_sha: Option<String>,
    #[serde(default)]
    pub diff_text: Option<String>,
    #[serde(default)]
    pub registry_revision: Option<String>,
    #[serde(default)]
    pub policy_revision: Option<String>,
}

/// Format a `BootstrapContainer` turn prompt guiding Codex Astra High to use the authenticated
/// `[mcp_servers.tsf_host]` MCP tools (`get_host_facts`, `propose_host_operation`,
/// `request_operator_question`) with ZERO host mounts (Round-5 #7).
pub fn format_bootstrap_turn_prompt(user_prompt: &str, facts: &BootstrapHostFacts) -> String {
    let facts_json = serde_json::to_string_pretty(facts).unwrap_or_else(|_| "{}".to_string());
    format!(
        "## Sanitized HostFacts Snapshot (read-only)\n```json\n{facts_json}\n```\n\n\
         ## Host Onboarding MCP Tools (`tsf_host`)\n\
         Use the authenticated `tsf_host` MCP server tools (`get_host_facts`, \
         `propose_host_operation`, `request_operator_question`) to inspect sanitized host state, \
         create typed operator-approved host operation proposals, or ask the operator a question.\n\
         Never emit raw secrets or credentials.\n\n\
         ## Operator Prompt\n{user_prompt}"
    )
}

fn try_parse_bootstrap_proposal_value(val: &Value) -> Option<BootstrapProposalEnvelope> {
    let obj = val.as_object()?;
    let ty = obj.get("type").and_then(Value::as_str)?;
    if ty != "tsf.bootstrap_proposal" {
        return None;
    }
    serde_json::from_value::<BootstrapProposalEnvelope>(val.clone()).ok()
}

/// Extract validated-syntax [`BootstrapProposalEnvelope`] entries from free-form assistant text
/// or standalone JSON lines (supporting `TSF_BOOTSTRAP_PROPOSAL: {...}` and raw JSON lines with
/// `"type":"tsf.bootstrap_proposal"`).
pub fn extract_bootstrap_proposals_from_text(text: &str) -> Vec<BootstrapProposalEnvelope> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let candidate = trimmed
            .strip_prefix("TSF_BOOTSTRAP_PROPOSAL:")
            .map(str::trim)
            .unwrap_or(trimmed);
        if candidate.starts_with('{')
            && let Ok(val) = serde_json::from_str::<Value>(candidate)
            && let Some(env) = try_parse_bootstrap_proposal_value(&val)
        {
            out.push(env);
        }
    }
    out
}

/// Extract [`BootstrapProposalEnvelope`] entries from raw container stdout JSONL lines and the
/// final assistant message (inspecting direct JSON envelopes as well as Codex `agentMessage` /
/// `agent_message` text payloads).
pub fn extract_bootstrap_proposals_from_output(
    stdout_lines: &[String],
    final_message: &str,
) -> Vec<BootstrapProposalEnvelope> {
    let mut out = Vec::new();
    let mut seen_keys = BTreeSet::new();

    let mut push_unique = |env: BootstrapProposalEnvelope| {
        let key = format!(
            "{}:{}:{}",
            env.operation,
            env.target,
            serde_json::to_string(&env.canonical_payload).unwrap_or_default()
        );
        if seen_keys.insert(key) {
            out.push(env);
        }
    };

    for line in stdout_lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            if let Some(env) = try_parse_bootstrap_proposal_value(&val) {
                push_unique(env);
                continue;
            }
            for ptr in ["/params/item/text", "/item/text", "/result/response"] {
                if let Some(txt) = val.pointer(ptr).and_then(Value::as_str) {
                    for env in extract_bootstrap_proposals_from_text(txt) {
                        push_unique(env);
                    }
                }
            }
        } else {
            for env in extract_bootstrap_proposals_from_text(trimmed) {
                push_unique(env);
            }
        }
    }

    for env in extract_bootstrap_proposals_from_text(final_message) {
        push_unique(env);
    }

    out
}

/// Validate and persist structured `BootstrapProposalEnvelope`s from a `BootstrapContainer`
/// (`HostOnboarding`) turn into `RunsLedger` via `create_proposal_with_approval`, returning
/// the exact created `(SessionProposalDto, ApprovalManifest)` records in creation order.
pub fn persist_bootstrap_proposals_to_ledger_detailed(
    ledger: &RunsLedger,
    session_id: &str,
    turn_id: &str,
    authorized_principal: &str,
    envelopes: &[BootstrapProposalEnvelope],
    now_ms: i64,
) -> Result<Vec<(SessionProposalDto, ApprovalManifest)>, SessionLedgerError> {
    persist_bootstrap_proposals_to_ledger_detailed_with_state_dir(
        ledger,
        session_id,
        turn_id,
        authorized_principal,
        envelopes,
        None,
        now_ms,
    )
}

/// State-dir-aware variant of [`persist_bootstrap_proposals_to_ledger_detailed`] that renders
/// live `<state_dir>/host.toml` unified diffs for `host.configure_ingress_network` (Round-8 P1 #1)
/// and populates server-verified `validation_evidence_sha256` (Round-8 P2 #6).
pub fn persist_bootstrap_proposals_to_ledger_detailed_with_state_dir(
    ledger: &RunsLedger,
    session_id: &str,
    turn_id: &str,
    authorized_principal: &str,
    envelopes: &[BootstrapProposalEnvelope],
    state_dir: Option<&Path>,
    now_ms: i64,
) -> Result<Vec<(SessionProposalDto, ApprovalManifest)>, SessionLedgerError> {
    let mut created = Vec::new();
    for env in envelopes {
        if !is_proposal_kind_allowed_for_profile(SessionProfile::HostOnboarding, env.proposal_kind)
        {
            tracing::warn!(
                session_id,
                turn_id,
                proposal_kind = ?env.proposal_kind,
                "rejecting disallowed bootstrap proposal_kind"
            );
            continue;
        }
        let operation = env.operation.trim();
        if operation.is_empty()
            || !is_operation_allowed_for_profile(SessionProfile::HostOnboarding, operation)
        {
            tracing::warn!(
                session_id,
                turn_id,
                operation,
                "rejecting disallowed bootstrap proposal operation"
            );
            continue;
        }
        let target = env.target.trim();
        if !is_valid_host_onboarding_target(target) {
            tracing::warn!(
                session_id,
                turn_id,
                target,
                "rejecting out-of-scope bootstrap proposal target (must be 'host' or 'host:<component>')"
            );
            continue;
        }
        if !env.canonical_payload.is_object() {
            tracing::warn!(
                session_id,
                turn_id,
                operation,
                "rejecting bootstrap proposal with non-object canonical_payload"
            );
            continue;
        }
        // Spec #17: Agent-originated TestFlight updates MUST bind an explicit registry_revision
        // so execution unconditionally enforces CAS against live projects.toml.
        if matches!(
            operation,
            "release.configure_project_testflight" | "bootstrap.configure_project_testflight"
        ) {
            let has_valid_rev = env
                .registry_revision
                .as_deref()
                .map(str::trim)
                .is_some_and(|r| !r.is_empty());
            if !has_valid_rev {
                tracing::warn!(
                    session_id,
                    turn_id,
                    operation,
                    "rejecting agent-originated TestFlight proposal missing required registry_revision CAS token"
                );
                continue;
            }
        }
        // Round-6 P2 #11: Validate operation-specific required payload keys BEFORE persisting.
        if let Err(reason) = validate_bootstrap_proposal_payload(operation, &env.canonical_payload)
        {
            tracing::warn!(
                session_id,
                turn_id,
                operation,
                reason,
                "rejecting bootstrap proposal with invalid or incomplete canonical_payload"
            );
            continue;
        }
        // Spec #4/#5/#6/#10: Strictly validate structured host paths and compute canonical
        // server-side preview `diff_text` (NEVER trusting agent-supplied `env.diff_text`!).
        if let Err(reason) = validate_bootstrap_proposal_paths(operation, &env.canonical_payload) {
            tracing::warn!(
                session_id,
                turn_id,
                operation,
                reason,
                "rejecting bootstrap proposal with unsafe host path"
            );
            continue;
        }
        let server_diff_text = match render_canonical_bootstrap_proposal_preview_with_state_dir(
            operation,
            &env.canonical_payload,
            state_dir,
        ) {
            Ok(diff) => diff,
            Err(reason) => {
                tracing::warn!(
                    session_id,
                    turn_id,
                    operation,
                    reason,
                    "rejecting bootstrap proposal during server-side preview generation"
                );
                continue;
            }
        };
        // P2 #5: For `host.configure_ingress_network`, compute and bind the exact expected
        // post-write `host.toml` SHA-256 (`resulting_host_toml_sha256`) inside `canonical_payload`
        // so crash recovery compares live `<state_dir>/host.toml` SHA-256 directly against the
        // approved post-write digest (never reconstructing from an already-mutated live file).
        let canonical_payload = if matches!(
            operation,
            "host.configure_ingress_network" | "bootstrap.configure_ingress_network"
        ) {
            let mut parsed: ConfigureIngressNetworkPayload =
                match serde_json::from_value(env.canonical_payload.clone()) {
                    Ok(p) => p,
                    Err(reason) => {
                        tracing::warn!(
                            session_id,
                            turn_id,
                            operation,
                            %reason,
                            "rejecting bootstrap proposal with unparseable ConfigureIngressNetworkPayload"
                        );
                        continue;
                    }
                };
            let candidate_cfg = match build_candidate_ingress_host_config(&parsed, state_dir) {
                Ok(c) => c,
                Err(reason) => {
                    tracing::warn!(
                        session_id,
                        turn_id,
                        operation,
                        reason,
                        "rejecting bootstrap proposal during candidate host.toml construction"
                    );
                    continue;
                }
            };
            let rendered_post_toml = match toml::to_string_pretty(&candidate_cfg) {
                Ok(r) => r,
                Err(reason) => {
                    tracing::warn!(
                        session_id,
                        turn_id,
                        operation,
                        %reason,
                        "rejecting bootstrap proposal: failed to serialize candidate host.toml"
                    );
                    continue;
                }
            };
            parsed.resulting_host_toml_sha256 = Some(sha256_hex(rendered_post_toml.as_bytes()));
            match serde_json::to_value(&parsed) {
                Ok(val) => serde_json::to_string(&scrub_json_value(&val))
                    .unwrap_or_else(|_| "{}".to_string()),
                Err(reason) => {
                    tracing::warn!(
                        session_id,
                        turn_id,
                        operation,
                        %reason,
                        "rejecting bootstrap proposal: failed to serialize canonical payload"
                    );
                    continue;
                }
            }
        } else if matches!(
            operation,
            "host.install_and_start_services" | "bootstrap.install_and_start_services"
        ) {
            // P2 #10: Resolve and bind exact absolute `temporal_config_path` into the immutable
            // canonical payload at proposal creation time so restarting the helper with a
            // different `TEMPORAL_CONFIG_FILE` env can NEVER redirect an approved write.
            let mut bound = env.canonical_payload.clone();
            let Some(obj) = bound.as_object_mut() else {
                continue;
            };
            let explicit = obj
                .get("temporal_config_path")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let pinned_path = match resolve_pinned_temporal_config_path_str(explicit) {
                Ok(p) => p,
                Err(reason) => {
                    tracing::warn!(
                        session_id,
                        turn_id,
                        operation,
                        reason,
                        "rejecting B5 proposal: unable to resolve absolute temporal_config_path"
                    );
                    continue;
                }
            };
            if !is_safe_bootstrap_abs_path(&pinned_path) {
                tracing::warn!(
                    session_id,
                    turn_id,
                    operation,
                    pinned_path,
                    "rejecting B5 proposal: resolved temporal_config_path is unsafe"
                );
                continue;
            }
            obj.insert("temporal_config_path".to_string(), Value::String(pinned_path));
            serde_json::to_string(&scrub_json_value(&bound)).unwrap_or_else(|_| "{}".to_string())
        } else {
            serde_json::to_string(&scrub_json_value(&env.canonical_payload))
                .unwrap_or_else(|_| "{}".to_string())
        };
        let validation_evidence = json!({
            "operation": operation,
            "target": target,
            "payload_sha256": sha256_hex(canonical_payload.as_bytes()),
            "diff_sha256": sha256_hex(scrub_secrets(&server_diff_text).as_bytes()),
            "registry_revision": env.registry_revision,
            "state_dir_bound": state_dir.is_some(),
            "validation": "server_validated_bootstrap_proposal",
        });
        let validation_evidence_sha256 =
            sha256_hex(&serde_json::to_vec(&validation_evidence).unwrap_or_default());
        let required_authority = required_authority_for_proposal(
            SessionProfile::HostOnboarding,
            env.proposal_kind,
            operation,
        );
        // P2 #10: Always derive `policy_revision` server-side from live host state (NEVER trust
        // caller/agent-supplied `env.policy_revision`!).
        let server_policy_revision = match compute_bootstrap_policy_revision(state_dir) {
            Ok(rev) => rev,
            Err(reason) => {
                tracing::warn!(
                    session_id,
                    turn_id,
                    operation,
                    reason,
                    "rejecting bootstrap proposal: failed to compute server policy_revision"
                );
                continue;
            }
        };
        let pair = ledger.create_proposal_with_approval(&CreateProposalAndApprovalParams {
            session_id: session_id.to_string(),
            turn_id: Some(turn_id.to_string()),
            origin: ProposalOrigin::AgentTurn,
            proposal_kind: env.proposal_kind,
            operation: operation.to_string(),
            target: target.to_string(),
            base_sha: env.base_sha.clone(),
            diff_text: Some(server_diff_text),
            canonical_payload,
            validation_evidence_sha256: Some(validation_evidence_sha256),
            registry_revision: env.registry_revision.clone(),
            policy_revision: Some(server_policy_revision),
            summary: scrub_secrets(&env.summary),
            authorized_principal: authorized_principal.to_string(),
            required_authority,
            now_ms,
        })?;
        created.push(pair);
    }
    Ok(created)
}

/// Validate and persist structured `BootstrapProposalEnvelope`s from a `BootstrapContainer`
/// (`HostOnboarding`) turn into `RunsLedger` via `create_proposal_with_approval`, enforcing the
/// exact same profile/operation/authority guardrails as `tsf-mcp-session` (`LocalUds` authority,
/// `ProposalOrigin::AgentTurn`, `validation_evidence_sha256: None`).
pub fn persist_bootstrap_proposals_to_ledger(
    ledger: &RunsLedger,
    session_id: &str,
    turn_id: &str,
    authorized_principal: &str,
    envelopes: &[BootstrapProposalEnvelope],
    now_ms: i64,
) -> Result<usize, SessionLedgerError> {
    Ok(persist_bootstrap_proposals_to_ledger_detailed(
        ledger,
        session_id,
        turn_id,
        authorized_principal,
        envelopes,
        now_ms,
    )?
    .len())
}

/// Optional host-checks provider injected into [`BootstrapHostMcpBridgeCore`] /
/// [`BootstrapHostMcpBridge`] (defaults to real [`collect_sync_host_readiness_checks`]).
pub type BootstrapHostChecksProvider =
    Arc<dyn Fn(Option<&Path>, bool) -> Vec<HostCheckResult> + Send + Sync>;

/// Core JSON-RPC 2.0 MCP handler for [`BootstrapHostMcpBridge`], strictly scoped to
/// `SessionProfile::HostOnboarding` (`get_host_facts`, `propose_host_operation`,
/// `request_operator_question`) and backed by [`McpSessionServer`] + server-side canonical
/// proposal validation/preview generation (Round-5 #7, Round-6 #11–#14).
pub struct BootstrapHostMcpBridgeCore {
    mcp_server: McpSessionServer,
    state_dir: Option<PathBuf>,
    ledger: Arc<Mutex<RunsLedger>>,
    session_id: String,
    turn_id: String,
    yield_signal: Option<TurnYieldSignal>,
    shutdown: Arc<AtomicBool>,
    host_checks_provider: Option<BootstrapHostChecksProvider>,
}

impl BootstrapHostMcpBridgeCore {
    pub fn new(
        state_dir: Option<PathBuf>,
        ledger: Arc<Mutex<RunsLedger>>,
        session_id: impl Into<String>,
        turn_id: impl Into<String>,
        authorized_principal: impl Into<String>,
        yield_signal: Option<TurnYieldSignal>,
    ) -> Self {
        Self::new_with_shutdown_and_checks(
            state_dir,
            ledger,
            session_id,
            turn_id,
            authorized_principal,
            yield_signal,
            Arc::new(AtomicBool::new(false)),
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_shutdown_and_checks(
        state_dir: Option<PathBuf>,
        ledger: Arc<Mutex<RunsLedger>>,
        session_id: impl Into<String>,
        turn_id: impl Into<String>,
        authorized_principal: impl Into<String>,
        yield_signal: Option<TurnYieldSignal>,
        shutdown: Arc<AtomicBool>,
        host_checks_provider: Option<BootstrapHostChecksProvider>,
    ) -> Self {
        let session_id = session_id.into();
        let turn_id = turn_id.into();
        let principal = authorized_principal.into();
        let mut ctx =
            McpSessionContext::new(&session_id, SessionProfile::HostOnboarding, principal)
                .with_turn_id(&turn_id);
        if let Some(ref sd) = state_dir {
            ctx = ctx.with_state_dir(sd);
        }
        let mut server = McpSessionServer::new(ctx, Arc::clone(&ledger));
        if let Some(ref sig) = yield_signal {
            server = server.with_yield_signal(sig.clone());
        }
        Self {
            mcp_server: server,
            state_dir,
            ledger,
            session_id,
            turn_id,
            yield_signal,
            shutdown,
            host_checks_provider,
        }
    }

    pub fn is_shut_down(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }

    fn ensure_active_turn_and_not_shut_down(
        &self,
        guard: &RunsLedger,
    ) -> Result<(), (&'static str, String)> {
        if self.is_shut_down() {
            return Err((
                "bridge_shutting_down",
                "bootstrap host MCP bridge has been shut down for this turn".into(),
            ));
        }
        guard
            .ensure_turn_active_for_spawn(&self.session_id, &self.turn_id)
            .map_err(|err| {
                (
                    "turn_not_active",
                    format!(
                        "session '{}' / turn '{}' is no longer active: {err}",
                        self.session_id, self.turn_id
                    ),
                )
            })
    }

    fn jsonrpc_result(id: Value, result: Value) -> Value {
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": result,
        })
    }

    fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Value {
        let mut err = json!({
            "code": code,
            "message": scrub_secrets(&message.into()),
        });
        if let Some(d) = data {
            err["data"] = scrub_json_value(&d);
        }
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": err,
        })
    }

    /// Process a single JSON-RPC 2.0 MCP request strictly scoped to `host_onboarding`.
    pub fn handle_jsonrpc_request(&self, req: &Value) -> Option<Value> {
        let id = req.get("id").cloned();
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        match method {
            "initialize" | "notifications/initialized" | "ping" => {
                self.mcp_server.handle_jsonrpc_request(req)
            }
            "tools/list" => {
                let id_val = id.unwrap_or(Value::Null);
                Some(Self::jsonrpc_result(
                    id_val,
                    json!({
                        "tools": [
                            {
                                "name": BOOTSTRAP_MCP_TOOL_GET_SESSION_CONTEXT,
                                "description": "Return sanitized session metadata (session_id, turn_id, profile, state, open proposals, pending questions, bootstrap steps).",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": {},
                                    "additionalProperties": false
                                }
                            },
                            {
                                "name": BOOTSTRAP_MCP_TOOL_GET_HOST_FACTS,
                                "description": "Return sanitized, secret-free host onboarding facts, doctor status, and ops status.",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": {},
                                    "additionalProperties": false
                                }
                            },
                            {
                                "name": BOOTSTRAP_MCP_TOOL_VALIDATE_CONFIGURATION,
                                "description": "Validate candidate host.toml, projects.toml, or .tsf.toml content via tsf-policy without mutating host files.",
                                "inputSchema": {
                                    "type": "object",
                                    "required": ["target_kind", "content"],
                                    "properties": {
                                        "target_kind": {
                                            "type": "string",
                                            "enum": ["host_config", "host_toml", "host.toml", "projects_config", "projects_toml", "projects.toml", "repo_config", "tsf_toml", ".tsf.toml"]
                                        },
                                        "content": { "type": "string" }
                                    },
                                    "additionalProperties": false
                                }
                            },
                            {
                                "name": BOOTSTRAP_MCP_TOOL_PROPOSE_HOST_OPERATION,
                                "description": "Propose a typed host_onboarding operation for Local Mac UDS operator approval (never executes directly).",
                                "inputSchema": {
                                    "type": "object",
                                    "required": ["operation", "summary", "canonical_payload"],
                                    "properties": {
                                        "proposal_kind": { "type": "string", "enum": ["host_operation", "config_change"] },
                                        "operation": { "type": "string" },
                                        "target": { "type": "string" },
                                        "summary": { "type": "string" },
                                        "canonical_payload": { "type": "object" },
                                        "base_sha": { "type": "string" },
                                        "registry_revision": { "type": "string" },
                                        "policy_revision": { "type": "string" }
                                    }
                                }
                            },
                            {
                                "name": BOOTSTRAP_MCP_TOOL_REQUEST_OPERATOR_QUESTION,
                                "description": "Ask the operator a structured onboarding question and yield the turn until answered.",
                                "inputSchema": {
                                    "type": "object",
                                    "required": ["title", "instructions_md"],
                                    "properties": {
                                        "title": { "type": "string" },
                                        "instructions_md": { "type": "string" },
                                        "input_kind": { "type": "string", "enum": ["choice", "text", "human_terminal_step", "human_browser_step", "file_path"] },
                                        "options": { "type": "array", "items": { "type": "string" } },
                                        "command_copy_text": { "type": "string" },
                                        "verify_op_kind": { "type": "string" }
                                    }
                                }
                            }
                        ]
                    }),
                ))
            }
            "tools/call" => {
                let id_val = id.unwrap_or(Value::Null);
                let params = req.get("params").unwrap_or(&Value::Null);
                let Some(tool_name) = params
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return Some(Self::jsonrpc_error(
                        id_val,
                        JSONRPC_ERR_INVALID_PARAMS,
                        "tools/call requires non-empty string 'name'",
                        Some(json!({ "code": "invalid_params" })),
                    ));
                };
                let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                match tool_name {
                    BOOTSTRAP_MCP_TOOL_GET_SESSION_CONTEXT => {
                        Some(self.tool_get_session_context(id_val))
                    }
                    BOOTSTRAP_MCP_TOOL_GET_HOST_FACTS => Some(self.tool_get_host_facts(id_val)),
                    BOOTSTRAP_MCP_TOOL_VALIDATE_CONFIGURATION => {
                        Some(self.tool_validate_configuration(id_val, &args))
                    }
                    BOOTSTRAP_MCP_TOOL_PROPOSE_HOST_OPERATION => {
                        Some(self.tool_propose_host_operation(id_val, &args))
                    }
                    BOOTSTRAP_MCP_TOOL_REQUEST_OPERATOR_QUESTION => {
                        if self.is_shut_down() {
                            return Some(Self::jsonrpc_error(
                                id_val,
                                JSONRPC_ERR_PROFILE_DENIED,
                                "bootstrap host MCP bridge has been shut down for this turn",
                                Some(json!({ "code": "bridge_shutting_down" })),
                            ));
                        }
                        {
                            let Ok(guard) = self.ledger.lock() else {
                                return Some(Self::jsonrpc_error(
                                    id_val,
                                    -32603,
                                    "runs-ledger mutex poisoned",
                                    Some(json!({ "code": "ledger_lock_poisoned" })),
                                ));
                            };
                            if let Err((code, msg)) =
                                self.ensure_active_turn_and_not_shut_down(&guard)
                            {
                                return Some(Self::jsonrpc_error(
                                    id_val,
                                    JSONRPC_ERR_PROFILE_DENIED,
                                    msg,
                                    Some(json!({ "code": code })),
                                ));
                            }
                        }
                        let delegated = json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "method": "tools/call",
                            "params": {
                                "name": TOOL_SESSION_REQUEST_QUESTION,
                                "arguments": args,
                            }
                        });
                        self.mcp_server.handle_jsonrpc_request(&delegated)
                    }
                    other => Some(Self::jsonrpc_error(
                        id_val,
                        JSONRPC_ERR_PROFILE_DENIED,
                        format!(
                            "tool '{other}' is not allowed in BootstrapContainer host_onboarding MCP bridge"
                        ),
                        Some(json!({
                            "code": "profile_tool_denied",
                            "tool": other,
                            "profile": SessionProfile::HostOnboarding.as_db_str(),
                        })),
                    )),
                }
            }
            other => {
                if id.is_none() {
                    None
                } else {
                    Some(Self::jsonrpc_error(
                        id.unwrap_or(Value::Null),
                        JSONRPC_ERR_METHOD_NOT_FOUND,
                        format!("unsupported JSON-RPC method '{other}'"),
                        Some(json!({ "code": "method_not_found", "method": other })),
                    ))
                }
            }
        }
    }

    fn extract_mcp_tool_json(resp: Option<Value>) -> Value {
        resp.and_then(|v| {
            v.pointer("/result/content/0/text")
                .and_then(Value::as_str)
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
        })
        .unwrap_or(Value::Null)
    }

    fn tool_get_session_context(&self, id: Value) -> Value {
        let Ok(guard) = self.ledger.lock() else {
            return Self::jsonrpc_error(
                id,
                -32603,
                "runs-ledger mutex poisoned",
                Some(json!({ "code": "ledger_lock_poisoned" })),
            );
        };
        let session_summary = guard
            .get_interactive_session(&self.session_id)
            .ok()
            .flatten()
            .map(|s| {
                json!({
                    "session_id": s.session_id,
                    "profile": s.profile.as_db_str(),
                    "state": s.state,
                    "execution_mode": s.execution_mode,
                    "title": s.title,
                    "created_at_ms": s.created_at_ms,
                    "updated_at_ms": s.updated_at_ms,
                })
            });
        let proposal_summaries: Vec<Value> = guard
            .list_session_proposals(&self.session_id)
            .unwrap_or_default()
            .into_iter()
            .map(|p| {
                json!({
                    "proposal_id": p.proposal_id,
                    "proposal_kind": p.proposal_kind,
                    "operation": p.operation,
                    "target": p.target,
                    "summary": p.summary,
                    "created_at_ms": p.created_at_ms,
                })
            })
            .collect();
        // Round-8 P2 #8: NEVER expose raw `ApprovalManifest` (especially `nonce`!) or global
        // `bootstrap_steps` to the model in `get_session_context`; return sanitized summaries +
        // explicit contract_version, trust_profile, active_capabilities, and active_turn_id.
        let approval_summaries: Vec<Value> = guard
            .list_session_approvals(&self.session_id, false)
            .unwrap_or_default()
            .into_iter()
            .map(|a| {
                json!({
                    "approval_id": a.approval_id,
                    "operation": a.operation,
                    "target": a.target,
                    "status": a.status,
                    "expires_at_ms": a.expires_at_ms,
                })
            })
            .collect();
        let active_capabilities = [
            BOOTSTRAP_MCP_TOOL_GET_SESSION_CONTEXT,
            BOOTSTRAP_MCP_TOOL_GET_HOST_FACTS,
            BOOTSTRAP_MCP_TOOL_VALIDATE_CONFIGURATION,
            BOOTSTRAP_MCP_TOOL_PROPOSE_HOST_OPERATION,
            BOOTSTRAP_MCP_TOOL_REQUEST_OPERATOR_QUESTION,
        ];
        let payload = scrub_json_value(&json!({
            "contract_version": "v1",
            "session_id": self.session_id,
            "turn_id": self.turn_id,
            "active_turn_id": self.turn_id,
            "profile": SessionProfile::HostOnboarding.as_db_str(),
            "trust_profile": SessionProfile::HostOnboarding.as_db_str(),
            "active_capabilities": active_capabilities,
            "session": session_summary,
            "proposals": proposal_summaries,
            "approvals": approval_summaries,
        }));
        let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
        Self::jsonrpc_result(
            id,
            json!({
                "content": [{ "type": "text", "text": text }],
                "isError": false,
            }),
        )
    }

    fn tool_validate_configuration(&self, id: Value, args: &Value) -> Value {
        let Some(obj) = args.as_object() else {
            return Self::jsonrpc_error(
                id,
                JSONRPC_ERR_INVALID_PARAMS,
                "validate_configuration arguments must be a JSON object",
                Some(json!({ "code": "invalid_params" })),
            );
        };
        for key in obj.keys() {
            if !matches!(key.as_str(), "target_kind" | "content") {
                return Self::jsonrpc_error(
                    id,
                    JSONRPC_ERR_INVALID_PARAMS,
                    format!("validate_configuration rejected unknown field '{key}'"),
                    Some(json!({ "code": "invalid_params" })),
                );
            }
        }
        let Some(target_kind_raw) = obj
            .get("target_kind")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Self::jsonrpc_error(
                id,
                JSONRPC_ERR_INVALID_PARAMS,
                "validate_configuration requires non-empty string 'target_kind'",
                Some(json!({ "code": "invalid_params" })),
            );
        };
        let Some(content) = obj.get("content").and_then(Value::as_str) else {
            return Self::jsonrpc_error(
                id,
                JSONRPC_ERR_INVALID_PARAMS,
                "validate_configuration requires string 'content'",
                Some(json!({ "code": "invalid_params" })),
            );
        };
        let kind = target_kind_raw.to_ascii_lowercase();
        let mut errors = Vec::new();
        let normalized_kind = match kind.as_str() {
            "host_config" | "host_toml" | "host.toml" => {
                if let Err(err) = HostConfig::from_toml_str(content) {
                    errors.push(scrub_secrets(&err.to_string()));
                }
                "host_config"
            }
            "projects_config" | "projects_toml" | "projects.toml" | "host_projects_toml" => {
                if let Err(err) = ProjectsConfig::from_toml_str(content) {
                    errors.push(scrub_secrets(&err.to_string()));
                }
                "projects_config"
            }
            "repo_config" | "repo_tsf_toml" | "tsf_toml" | ".tsf.toml" => {
                if let Err(err) = RepoConfig::from_toml_str(content) {
                    errors.push(scrub_secrets(&err.to_string()));
                }
                "repo_config"
            }
            other => {
                return Self::jsonrpc_error(
                    id,
                    JSONRPC_ERR_INVALID_PARAMS,
                    format!(
                        "unsupported target_kind '{other}'; expected host_config, projects_config, or repo_config"
                    ),
                    Some(json!({ "code": "unsupported_validation_target" })),
                );
            }
        };
        let payload = scrub_json_value(&json!({
            "valid": errors.is_empty(),
            "target_kind": normalized_kind,
            "errors": errors,
            "content_sha256": sha256_hex(content.as_bytes()),
        }));
        let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
        Self::jsonrpc_result(
            id,
            json!({
                "content": [{ "type": "text", "text": text }],
                "isError": false,
            }),
        )
    }

    fn tool_get_host_facts(&self, id: Value) -> Value {
        let facts = collect_sanitized_bootstrap_host_facts(
            self.state_dir.as_deref(),
            Some(&self.ledger),
        );
        let ledger_ok = self
            .ledger
            .lock()
            .ok()
            .and_then(|guard| guard.check_integrity_and_foreign_keys().ok())
            .is_some_and(|(status, fk_errs)| status == "ok" && fk_errs.is_empty());

        // Round-6 P2 #14: Evaluate real host readiness (`host.toml`, Keychain, Temporal,
        // local ingress) via `evaluate_host_readiness_summary` instead of trusting SQLite
        // integrity alone so clean unbootstrapped hosts accurately report
        // `infrastructure_ready = false`!
        let (summary, host_checks) = if let Some(ref provider) = self.host_checks_provider {
            let checks = provider(self.state_dir.as_deref(), ledger_ok);
            let summary = evaluate_host_readiness_summary(&checks);
            (summary, checks)
        } else {
            collect_sync_host_readiness_checks(self.state_dir.as_deref(), ledger_ok)
        };
        // P2 #9: Strictly sanitize doctor checks via an allowlist of structured fields
        // (`name`, `status`, `category`, `summary_code`, `informational_only`) — ZERO raw
        // `detail`, ZERO host filesystem paths, and ZERO TOML parse error strings!
        let doctor_checks_json: Vec<Value> = host_checks
            .iter()
            .map(|c| {
                let is_provider = is_agent_provider_check_name(&c.name);
                json!({
                    "name": c.name,
                    "status": c.status,
                    "category": if is_provider { "agent_provider" } else { "infrastructure" },
                    "summary_code": sanitize_host_check_summary_code(c),
                    "informational_only": is_provider,
                })
            })
            .collect();
        let doctor_json = json!({
            "infrastructure_ready": summary.infrastructure_ready,
            "agent_providers_ready": summary.agent_providers_ready,
            "temporal_ok": summary.temporal_ok,
            "keychain_ok": summary.keychain_ok,
            "active_providers": summary.active_providers,
            "routing_policy_version": ACTIVE_ROUTING_POLICY_VERSION,
            "checks": doctor_checks_json,
            "checked_at_ms": current_unix_ms(),
        });
        let ops_resp = self.mcp_server.handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": TOOL_SESSION_GET_OPS_STATUS, "arguments": {} }
        }));
        let payload = scrub_json_value(&json!({
            "infrastructure_ready": summary.infrastructure_ready,
            "agent_providers_ready": summary.agent_providers_ready,
            "temporal_ok": summary.temporal_ok,
            "keychain_ok": summary.keychain_ok,
            "host_facts": facts,
            "doctor": doctor_json,
            "ops_status": Self::extract_mcp_tool_json(ops_resp),
        }));
        let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
        Self::jsonrpc_result(
            id,
            json!({
                "content": [{ "type": "text", "text": text }],
                "isError": false,
            }),
        )
    }

    /// P1 #2: Log detailed internal proposal rejection diagnostics locally via `tracing::warn!`
    /// and return ONLY an allowlisted static `(error_code, safe_message)` pair to the model so
    /// ZERO host filesystem paths, TOML parser excerpts, or `io::Error` strings can ever leak.
    fn sanitized_proposal_error(
        &self,
        id: Value,
        jsonrpc_code: i64,
        raw_code: &'static str,
        detail: &str,
    ) -> Value {
        let scrubbed_detail = scrub_secrets(detail);
        tracing::warn!(
            session_id = %self.session_id,
            turn_id = %self.turn_id,
            error_code = raw_code,
            jsonrpc_code,
            detail = %scrubbed_detail,
            "propose_host_operation rejected"
        );
        let (code, safe_msg): (&'static str, &'static str) = match raw_code {
            "bridge_shutting_down" => (
                "bridge_shutting_down",
                "bridge_shutting_down: bootstrap host MCP bridge has been shut down for this turn",
            ),
            "invalid_params" => (
                "invalid_params",
                "invalid_params: proposal arguments failed schema validation",
            ),
            "proposal_kind_denied" => (
                "proposal_kind_denied",
                "proposal_kind_denied: proposal kind is not permitted for host_onboarding",
            ),
            "operation_denied_for_profile" => (
                "operation_denied_for_profile",
                "operation_denied_for_profile: operation is not permitted for host_onboarding",
            ),
            "invalid_target" => (
                "invalid_target",
                "invalid_target: target is outside host_onboarding scope",
            ),
            "registry_revision_required" => (
                "registry_revision_required",
                "registry_revision_required: TestFlight configuration proposals require a registry_revision token",
            ),
            "invalid_proposal_payload" => (
                "invalid_proposal_payload",
                "proposal_validation_failed: payload failed schema validation",
            ),
            "unsafe_host_path" => (
                "unsafe_host_path",
                "unsafe_host_path: proposal payload contains a disallowed host path",
            ),
            "host_config_invalid" => (
                "host_config_invalid",
                "host_config_invalid: candidate host configuration failed validation",
            ),
            "policy_revision_unavailable" => (
                "policy_revision_unavailable",
                "policy_revision_unavailable: host configuration could not be validated",
            ),
            "ledger_lock_poisoned" => (
                "ledger_lock_poisoned",
                "ledger_lock_poisoned: session ledger is temporarily unavailable",
            ),
            "turn_not_active" => (
                "turn_not_active",
                "turn_not_active: session turn is not active",
            ),
            "proposal_rejected" => (
                "proposal_rejected",
                "proposal_rejected: proposal rejected by host_onboarding policy",
            ),
            "proposal_persist_failed" => (
                "proposal_persist_failed",
                "proposal_persist_failed: proposal could not be persisted",
            ),
            _ => (
                "proposal_validation_failed",
                "proposal_validation_failed: payload failed schema validation",
            ),
        };
        Self::jsonrpc_error(id, jsonrpc_code, safe_msg, Some(json!({ "code": code })))
    }

    fn tool_propose_host_operation(&self, id: Value, args: &Value) -> Value {
        if self.is_shut_down() {
            return self.sanitized_proposal_error(
                id,
                JSONRPC_ERR_PROFILE_DENIED,
                "bridge_shutting_down",
                "bootstrap host MCP bridge has been shut down for this turn",
            );
        }
        let Some(obj) = args.as_object() else {
            return self.sanitized_proposal_error(
                id,
                JSONRPC_ERR_INVALID_PARAMS,
                "invalid_params",
                "propose_host_operation arguments must be a JSON object",
            );
        };
        let proposal_kind = match obj.get("proposal_kind") {
            Some(v) => match serde_json::from_value::<ProposalKind>(v.clone()) {
                Ok(k) => k,
                Err(e) => {
                    return self.sanitized_proposal_error(
                        id,
                        JSONRPC_ERR_INVALID_PARAMS,
                        "invalid_params",
                        &format!("invalid proposal_kind: {e}"),
                    );
                }
            },
            None => ProposalKind::HostOperation,
        };
        if !is_proposal_kind_allowed_for_profile(SessionProfile::HostOnboarding, proposal_kind) {
            return self.sanitized_proposal_error(
                id,
                JSONRPC_ERR_PROFILE_DENIED,
                "proposal_kind_denied",
                &format!("proposal_kind '{proposal_kind:?}' is denied for host_onboarding"),
            );
        }
        let Some(operation) = obj
            .get("operation")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return self.sanitized_proposal_error(
                id,
                JSONRPC_ERR_INVALID_PARAMS,
                "invalid_params",
                "propose_host_operation requires non-empty string 'operation'",
            );
        };
        if !is_operation_allowed_for_profile(SessionProfile::HostOnboarding, operation) {
            return self.sanitized_proposal_error(
                id,
                JSONRPC_ERR_PROFILE_DENIED,
                "operation_denied_for_profile",
                &format!("operation '{operation}' is not allowed in host_onboarding profile"),
            );
        }
        let target = obj
            .get("target")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("host");
        if !is_valid_host_onboarding_target(target) {
            return self.sanitized_proposal_error(
                id,
                JSONRPC_ERR_PROFILE_DENIED,
                "invalid_target",
                &format!(
                    "target '{target}' is outside host_onboarding scope (must be 'host' or 'host:<component>')"
                ),
            );
        }
        let Some(summary) = obj
            .get("summary")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return self.sanitized_proposal_error(
                id,
                JSONRPC_ERR_INVALID_PARAMS,
                "invalid_params",
                "propose_host_operation requires non-empty string 'summary'",
            );
        };
        let Some(canonical_payload) = obj.get("canonical_payload").filter(|v| v.is_object()) else {
            return self.sanitized_proposal_error(
                id,
                JSONRPC_ERR_INVALID_PARAMS,
                "invalid_params",
                "propose_host_operation requires object 'canonical_payload'",
            );
        };
        let registry_revision = obj
            .get("registry_revision")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if matches!(
            operation,
            "release.configure_project_testflight" | "bootstrap.configure_project_testflight"
        ) && registry_revision.is_none()
        {
            return self.sanitized_proposal_error(
                id,
                JSONRPC_ERR_INVALID_PARAMS,
                "registry_revision_required",
                "TestFlight configuration proposals require an explicit 'registry_revision' CAS token",
            );
        }
        if let Err(reason) = validate_bootstrap_proposal_payload(operation, canonical_payload) {
            return self.sanitized_proposal_error(
                id,
                JSONRPC_ERR_INVALID_PARAMS,
                "invalid_proposal_payload",
                &format!("invalid proposal payload for '{operation}': {reason}"),
            );
        }
        if let Err(reason) = validate_bootstrap_proposal_paths(operation, canonical_payload) {
            return self.sanitized_proposal_error(
                id,
                JSONRPC_ERR_INVALID_PARAMS,
                "unsafe_host_path",
                &format!("unsafe host path in proposal payload: {reason}"),
            );
        }
        if let Err(reason) = render_canonical_bootstrap_proposal_preview_with_state_dir(
            operation,
            canonical_payload,
            self.state_dir.as_deref(),
        ) {
            return self.sanitized_proposal_error(
                id,
                JSONRPC_ERR_INVALID_PARAMS,
                "host_config_invalid",
                &format!("failed to generate canonical server preview: {reason}"),
            );
        }

        if let Err(reason) = compute_bootstrap_policy_revision(self.state_dir.as_deref()) {
            return self.sanitized_proposal_error(
                id,
                -32603,
                "policy_revision_unavailable",
                &format!("failed to compute server policy_revision: {reason}"),
            );
        }

        let envelope = BootstrapProposalEnvelope {
            proposal_kind,
            operation: operation.to_string(),
            target: target.to_string(),
            summary: summary.to_string(),
            canonical_payload: canonical_payload.clone(),
            base_sha: obj
                .get("base_sha")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            diff_text: None, // NEVER trust agent-supplied diff_text; always server-canonicalized!
            registry_revision,
            policy_revision: None, // P2 #10: NEVER trust caller/agent-supplied policy_revision!
        };
        let now_ms = current_unix_ms();
        enum PersistAttempt {
            Created(Box<SessionProposalDto>, Box<ApprovalManifest>),
            Rejected,
            Fenced(&'static str, String),
            LedgerErr(SessionLedgerError),
        }
        let persisted_res = {
            let Ok(guard) = self.ledger.lock() else {
                return self.sanitized_proposal_error(
                    id,
                    -32603,
                    "ledger_lock_poisoned",
                    "runs-ledger mutex poisoned",
                );
            };
            // Round-6 P2 #13: Fence against shutdown, closed sessions, and inactive turns
            // atomically under the RunsLedger lock BEFORE persisting any proposal or
            // transitioning session state to `waiting_approval`!
            if let Err((code, msg)) = self.ensure_active_turn_and_not_shut_down(&guard) {
                PersistAttempt::Fenced(code, msg)
            } else {
                // Round-6 P2 #12: Return the EXACT newly created proposal ID & manifest directly
                // from `persist_bootstrap_proposals_to_ledger_detailed` (never `.last()` on a
                // `created_at_ms DESC` list!).
                match persist_bootstrap_proposals_to_ledger_detailed_with_state_dir(
                    &guard,
                    &self.session_id,
                    &self.turn_id,
                    LOCAL_UDS_OPERATOR_PRINCIPAL,
                    &[envelope],
                    self.state_dir.as_deref(),
                    now_ms,
                ) {
                    Ok(mut created) => match created.pop() {
                        Some((proposal, manifest)) => {
                            PersistAttempt::Created(Box::new(proposal), Box::new(manifest))
                        }
                        None => PersistAttempt::Rejected,
                    },
                    Err(err) => PersistAttempt::LedgerErr(err),
                }
            }
        };

        match persisted_res {
            PersistAttempt::Created(created_proposal, created_manifest) => {
                if !self.is_shut_down()
                    && let Some(ref sig) = self.yield_signal
                {
                    sig.trigger(TurnYieldReason::ApprovalRequested);
                }
                // P1 #1: Keep full canonical unified `diff_text` strictly on the local Approval
                // card in `RunsLedger` for the human operator; return ONLY a sanitized summary
                // (ZERO raw `diff_text` / unchanged `host.toml` lines) to the model!
                let result_payload = scrub_json_value(&json!({
                    "executed": false,
                    "status": "pending_operator_approval",
                    "operation": operation,
                    "target": target,
                    "required_authority": "local_uds",
                    "proposal_id": created_proposal.proposal_id,
                    "approval_id": created_manifest.approval_id,
                    "diff_sha256": created_manifest.diff_sha256,
                    "validation_evidence_sha256": created_proposal.validation_evidence_sha256,
                }));
                let text =
                    serde_json::to_string(&result_payload).unwrap_or_else(|_| "{}".to_string());
                Self::jsonrpc_result(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": text }],
                        "isError": false,
                    }),
                )
            }
            PersistAttempt::Fenced(code, msg) => self.sanitized_proposal_error(
                id,
                JSONRPC_ERR_PROFILE_DENIED,
                code,
                &msg,
            ),
            PersistAttempt::Rejected => self.sanitized_proposal_error(
                id,
                JSONRPC_ERR_PROFILE_DENIED,
                "proposal_rejected",
                "proposal rejected by host_onboarding policy",
            ),
            PersistAttempt::LedgerErr(err) => self.sanitized_proposal_error(
                id,
                -32603,
                "proposal_persist_failed",
                &format!("failed to persist proposal: {err}"),
            ),
        }
    }
}

/// Zero-TCP, zero-mount in-process reverse-pipe stdio MCP multiplexer for `BootstrapContainer`
/// turns (`[mcp_servers.tsf_host]`) (Spec §§1.4 & 5.3, Round-7 P1 #2).
///
/// Binds **ZERO TCP sockets** and mounts **ZERO host paths**: inside the container's isolated
/// tmpfs, `/run/tsf-codex/tsf-host-mcp-mux.py` serves `/run/tsf-codex/mcp.sock` (`0600`) for
/// `/run/tsf-codex/tsf-host-mcp-shim.py` and tunnels every JSON-RPC 2.0 request over `docker run -i`'s
/// stdout/stdin pipes (`TSF_MCP_REQ <json>\n` -> [`BootstrapHostMcpBridgeCore`] ->
/// `TSF_MCP_RESP <json>\n`) with active-turn and shutdown fencing!
pub struct BootstrapStdioMcpMux {
    core: Arc<BootstrapHostMcpBridgeCore>,
    shutdown: Arc<AtomicBool>,
}

impl BootstrapStdioMcpMux {
    /// Construct a per-turn reverse-pipe stdio MCP multiplexer (binds ZERO TCP sockets!).
    pub fn new_for_turn(
        state_dir: Option<PathBuf>,
        ledger: Arc<Mutex<RunsLedger>>,
        session_id: impl Into<String>,
        turn_id: impl Into<String>,
        authorized_principal: impl Into<String>,
        yield_signal: Option<TurnYieldSignal>,
    ) -> Self {
        Self::new_for_turn_with_host_checks(
            state_dir,
            ledger,
            session_id,
            turn_id,
            authorized_principal,
            yield_signal,
            None,
        )
    }

    /// Construct a per-turn reverse-pipe stdio MCP multiplexer with an optional custom host
    /// readiness checks provider (defaults to real [`collect_sync_host_readiness_checks`]).
    pub fn new_for_turn_with_host_checks(
        state_dir: Option<PathBuf>,
        ledger: Arc<Mutex<RunsLedger>>,
        session_id: impl Into<String>,
        turn_id: impl Into<String>,
        authorized_principal: impl Into<String>,
        yield_signal: Option<TurnYieldSignal>,
        host_checks_provider: Option<BootstrapHostChecksProvider>,
    ) -> Self {
        let shutdown = Arc::new(AtomicBool::new(false));
        let core = Arc::new(BootstrapHostMcpBridgeCore::new_with_shutdown_and_checks(
            state_dir,
            ledger,
            session_id,
            turn_id,
            authorized_principal,
            yield_signal,
            Arc::clone(&shutdown),
            host_checks_provider,
        ));
        Self { core, shutdown }
    }

    pub fn core(&self) -> &Arc<BootstrapHostMcpBridgeCore> {
        &self.core
    }

    pub fn is_shut_down(&self) -> bool {
        self.shutdown.load(Ordering::SeqCst)
    }

    /// Immediately fence all subsequent reverse-pipe MCP calls for this turn.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }

    pub fn handle_jsonrpc_request(&self, req: &Value) -> Option<Value> {
        if self.is_shut_down() {
            return Some(BootstrapHostMcpBridgeCore::jsonrpc_error(
                req.get("id").cloned().unwrap_or(Value::Null),
                JSONRPC_ERR_PROFILE_DENIED,
                "bootstrap host MCP bridge has been shut down for this turn",
                Some(json!({ "code": "bridge_shutting_down" })),
            ));
        }
        self.core.handle_jsonrpc_request(req)
    }

    /// Extract the raw JSON-RPC payload from a `TSF_MCP_REQ <json>` container stdout frame.
    pub fn parse_req_line(line: &str) -> Option<&str> {
        line.strip_prefix(BOOTSTRAP_MCP_REQ_PREFIX)
    }

    /// Format a host response line (`TSF_MCP_RESP <json>\n` or `TSF_MCP_RESP null\n`).
    pub fn format_resp_line(resp: Option<&Value>) -> String {
        let encoded = match resp {
            Some(v) => serde_json::to_string(v).unwrap_or_else(|_| "{}".to_string()),
            None => "null".to_string(),
        };
        format!("{BOOTSTRAP_MCP_RESP_PREFIX}{encoded}\n")
    }

    /// Process a single stdout line from the container using shared core + shutdown flag.
    fn handle_reverse_pipe_line_inner(
        core: &BootstrapHostMcpBridgeCore,
        shutdown: &AtomicBool,
        line: &str,
    ) -> Option<String> {
        let json_str = Self::parse_req_line(line)?;
        let resp = match serde_json::from_str::<Value>(json_str.trim()) {
            Ok(req_val) => {
                if shutdown.load(Ordering::SeqCst) {
                    Some(BootstrapHostMcpBridgeCore::jsonrpc_error(
                        req_val.get("id").cloned().unwrap_or(Value::Null),
                        JSONRPC_ERR_PROFILE_DENIED,
                        "bootstrap host MCP bridge has been shut down for this turn",
                        Some(json!({ "code": "bridge_shutting_down" })),
                    ))
                } else {
                    core.handle_jsonrpc_request(&req_val)
                }
            }
            Err(err) => Some(BootstrapHostMcpBridgeCore::jsonrpc_error(
                Value::Null,
                JSONRPC_ERR_PARSE_ERROR,
                format!("invalid JSON-RPC payload: {err}"),
                Some(json!({ "code": "parse_error" })),
            )),
        };
        Some(Self::format_resp_line(resp.as_ref()))
    }

    /// Process a single stdout line from the container; returns `Some("TSF_MCP_RESP ...\n")` if
    /// the line was a `TSF_MCP_REQ` reverse-pipe frame, or `None` for normal CLI output.
    pub fn handle_reverse_pipe_line(&self, line: &str) -> Option<String> {
        Self::handle_reverse_pipe_line_inner(&self.core, &self.shutdown, line)
    }

    /// Async wrapper running [`Self::handle_reverse_pipe_line`] on a blocking thread so SQLite
    /// and host readiness checks never stall the Tokio runtime.
    pub async fn handle_reverse_pipe_line_async(&self, line: String) -> Option<String> {
        if !line.starts_with(BOOTSTRAP_MCP_REQ_PREFIX) {
            return None;
        }
        let core = Arc::clone(&self.core);
        let shutdown = Arc::clone(&self.shutdown);
        match tokio::task::spawn_blocking(move || {
            Self::handle_reverse_pipe_line_inner(&core, &shutdown, &line)
        })
        .await
        {
            Ok(resp) => resp,
            Err(_) => Some(Self::format_resp_line(Some(
                &BootstrapHostMcpBridgeCore::jsonrpc_error(
                    Value::Null,
                    -32603,
                    "bridge worker task failed",
                    None,
                ),
            ))),
        }
    }

    /// Drive a pair of reverse stdio pipes (`container_stdout -> host -> container_stdin`),
    /// returning all non-MCP CLI stdout lines once the reader reaches EOF.
    pub async fn serve_stdio_pipes<R, W>(
        &self,
        reader: R,
        mut writer: W,
    ) -> Result<Vec<String>, SessionRuntimeError>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut lines = reader.lines();
        let mut passthrough = Vec::new();
        while let Some(line) = lines.next_line().await.map_err(|e| {
            SessionRuntimeError::Executor(format!("error reading reverse-pipe stdout: {e}"))
        })? {
            if let Some(resp_line) = self.handle_reverse_pipe_line_async(line.clone()).await {
                writer.write_all(resp_line.as_bytes()).await.map_err(|e| {
                    SessionRuntimeError::Executor(format!(
                        "error writing reverse-pipe MCP response: {e}"
                    ))
                })?;
                writer.flush().await.map_err(|e| {
                    SessionRuntimeError::Executor(format!(
                        "error flushing reverse-pipe MCP response: {e}"
                    ))
                })?;
            } else {
                passthrough.push(line);
            }
        }
        Ok(passthrough)
    }
}

impl Drop for BootstrapStdioMcpMux {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Container-visible ephemeral home directory for `DisposableRunner` sessions.
pub const CONTAINER_RUNNER_HOME: &str = "/home/runner";

/// Container-visible mount path for the ephemeral per-turn continuation scratch directory (legacy alias).
pub const CONTAINER_CONTINUATION_DIR: &str = "/run/tsf-continuation";

/// Container-visible mount path for staged read-only Session MCP configuration.
pub const CONTAINER_MCP_CONFIG_DIR: &str = "/run/tsf-mcp";

/// Container-visible JSON MCP config file path registering `tsf-mcp-session`.
pub const CONTAINER_MCP_CONFIG_PATH: &str = "/run/tsf-mcp/tsf-mcp-session.json";

/// Default container-visible path to the `tsf` binary for `tsf mcp-session`.
pub const DEFAULT_CONTAINER_TSF_BIN: &str = "/usr/local/bin/tsf";

/// Return `true` iff `image` carries a canonical `@sha256:<64-hex>` digest pin.
pub fn is_digest_pinned_image(image: &str) -> bool {
    let trimmed = image.trim();
    let Some((repo, digest)) = trimmed.split_once("@sha256:") else {
        return false;
    };
    !repo.is_empty()
        && digest.len() == 64
        && digest.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Durable host bootstrap checkpoint filename inside `<state_dir>` (`0600`).
/// Records Stage B1 verified digest-pinned bootstrap image for Stage B3 execution AND
/// completed bootstrap operation IDs for crash-recovery reconciliation.
pub const BOOTSTRAP_CHECKPOINT_FILENAME: &str = "bootstrap-checkpoint.json";

/// One durable completed bootstrap operation record inside `bootstrap-checkpoint.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapCheckpointOpRecord {
    pub operation_id: String,
    pub approval_id: String,
    pub operation: String,
    pub target: String,
    pub payload_sha256: String,
    pub diff_sha256: String,
    pub step_id: String,
    pub stage: String,
    pub status: String,
    pub summary: String,
    pub recorded_at_ms: i64,
}

/// Durable checkpoint file `<state_dir>/bootstrap-checkpoint.json` written atomically (`0600`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapCheckpointFile {
    #[serde(default = "default_bootstrap_checkpoint_version")]
    pub version: u32,
    #[serde(default)]
    pub verified_bootstrap_image: Option<String>,
    #[serde(default)]
    pub verified_bootstrap_image_digest: Option<String>,
    #[serde(default)]
    pub verified_bootstrap_egress_network: Option<String>,
    #[serde(default)]
    pub b2_skipped: bool,
    #[serde(default)]
    pub operations: BTreeMap<String, BootstrapCheckpointOpRecord>,
    #[serde(default)]
    pub updated_at_ms: i64,
}

const fn default_bootstrap_checkpoint_version() -> u32 {
    1
}

/// Return `<state_dir>/bootstrap-checkpoint.json`.
pub fn bootstrap_checkpoint_path(state_dir: &Path) -> PathBuf {
    state_dir.join(BOOTSTRAP_CHECKPOINT_FILENAME)
}

/// Read `<state_dir>/bootstrap-checkpoint.json` if present.
///
/// Only `ErrorKind::NotFound` returns `Ok(None)`; permission errors, directories, symlinks,
/// and corrupt/unparseable JSON ALWAYS return `Err(...)` so callers fail closed (Round-5 #14).
pub fn read_bootstrap_checkpoint_file(
    state_dir: &Path,
) -> Result<Option<BootstrapCheckpointFile>, String> {
    let path = bootstrap_checkpoint_path(state_dir);
    let raw = match fs::read_to_string(&path) {
        Ok(contents) => contents,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("read '{}': {e}", path.display())),
    };
    let parsed: BootstrapCheckpointFile = serde_json::from_str(&raw)
        .map_err(|e| format!("parse '{}': {e}", path.display()))?;
    Ok(Some(parsed))
}

/// Atomically write `<state_dir>/bootstrap-checkpoint.json` (`0600`, temp + fsync + rename).
pub fn write_bootstrap_checkpoint_file_atomic_0600(
    state_dir: &Path,
    checkpoint: &BootstrapCheckpointFile,
) -> Result<(), String> {
    use std::sync::atomic::AtomicU64;
    static NEXT_CP_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    fs::create_dir_all(state_dir)
        .map_err(|e| format!("create state_dir '{}': {e}", state_dir.display()))?;
    let path = bootstrap_checkpoint_path(state_dir);
    let seq = NEXT_CP_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = state_dir.join(format!(
        ".bootstrap-checkpoint.json.tmp.{}.{seq}",
        std::process::id()
    ));
    let rendered = serde_json::to_vec_pretty(checkpoint)
        .map_err(|e| format!("serialize bootstrap checkpoint: {e}"))?;
    let mut f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| format!("open temp bootstrap checkpoint: {e}"))?;
    f.write_all(&rendered)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("write temp bootstrap checkpoint: {e}"))?;
    drop(f);
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod 0600 temp bootstrap checkpoint: {e}"))?;
    fs::rename(&tmp_path, &path)
        .map_err(|e| format!("rename bootstrap checkpoint '{}': {e}", path.display()))?;
    Ok(())
}

/// Return `true` iff `<state_dir>/bootstrap-checkpoint.json` records `b2_skipped == true`,
/// or fails closed (`true`) when the checkpoint file exists but is unreadable or corrupt (Round-5 #14).
pub fn is_b2_skipped_in_checkpoint(state_dir: &Path) -> bool {
    match read_bootstrap_checkpoint_file(state_dir) {
        Ok(Some(cp)) => cp.b2_skipped,
        Ok(None) => false,
        Err(_) => true,
    }
}

/// Atomically upsert multiple `BootstrapStepRow` records inside a single SQLite `BEGIN IMMEDIATE`
/// transaction so coupled updates (e.g. skipping B2 + auto-skipping B3) either commit together or
/// roll back cleanly (Round-5 #14).
pub fn upsert_bootstrap_steps_atomic(
    ledger: &RunsLedger,
    rows: &[crate::ledger_sessions::BootstrapStepRow],
) -> Result<(), SessionLedgerError> {
    let tx = ImmediateTx::begin(&ledger.conn)?;
    for row in rows {
        ledger.upsert_bootstrap_step(row)?;
    }
    tx.commit()?;
    Ok(())
}

/// Fail-closed B2 skip gate enforcing the 0-CLI deterministic mode invariant across BOTH
/// `<state_dir>/bootstrap-checkpoint.json` (failing closed on corrupt/unreadable files — only
/// `ErrorKind::NotFound` means absent) AND `RunsLedger` `bootstrap_steps` (`B2 == skipped`)
/// whenever `ledger` is available (Round-5 #14).
pub fn ensure_b3_not_disabled_by_b2_skip(
    state_dir: Option<&Path>,
    ledger: Option<&Arc<Mutex<RunsLedger>>>,
) -> Result<(), SessionRuntimeError> {
    if let Some(sd) = state_dir {
        match read_bootstrap_checkpoint_file(sd) {
            Ok(Some(cp)) if cp.b2_skipped => {
                return Err(SessionRuntimeError::Executor(
                    "B3 agent assist is disabled because B2 identity was skipped (complete host.configure_cli_auth to re-enable B3)".into(),
                ));
            }
            Ok(_) => {}
            Err(err) => {
                return Err(SessionRuntimeError::Executor(format!(
                    "cannot verify B2 skip state from bootstrap-checkpoint.json (failing closed for B3): {err}"
                )));
            }
        }
    }
    if let Some(ledger_arc) = ledger {
        let guard = ledger_arc.lock().map_err(|_| {
            SessionRuntimeError::Executor(
                "runs-ledger mutex poisoned while checking B2 skip state (failing closed for B3)"
                    .into(),
            )
        })?;
        let steps = guard.list_bootstrap_steps()?;
        let b2_skipped_in_db = steps.iter().any(|step| {
            (step.stage.eq_ignore_ascii_case("B2") || step.step_id.eq_ignore_ascii_case("B2"))
                && step.status.eq_ignore_ascii_case("skipped")
        });
        if b2_skipped_in_db {
            return Err(SessionRuntimeError::Executor(
                "B3 agent assist is disabled because B2 identity is durably marked skipped in RunsLedger (complete host.configure_cli_auth to re-enable B3)".into(),
            ));
        }
    }
    Ok(())
}

/// Return the Stage B1 verified digest-pinned `@sha256:` image recorded in
/// `<state_dir>/bootstrap-checkpoint.json`, if present and validly pinned.
pub fn read_verified_b1_bootstrap_image(state_dir: &Path) -> Option<String> {
    let cp = read_bootstrap_checkpoint_file(state_dir).ok().flatten()?;
    let img = cp.verified_bootstrap_image?;
    let trimmed = img.trim();
    if is_digest_pinned_image(trimmed) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Return the Stage B1 verified restricted egress network recorded in
/// `<state_dir>/bootstrap-checkpoint.json`, if present and valid (#14).
pub fn read_verified_b1_bootstrap_egress_network(state_dir: &Path) -> Option<String> {
    let cp = read_bootstrap_checkpoint_file(state_dir).ok().flatten()?;
    let net = cp.verified_bootstrap_egress_network?;
    let trimmed = net.trim();
    if is_valid_bootstrap_egress_network(trimmed) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Resolve the dedicated restricted egress network for a Stage B3 `BootstrapContainer` turn (#14).
///
/// Precedence:
/// 1. Explicit `explicit_network` (from `TSF_BOOTSTRAP_EGRESS_NETWORK` env or
///    `DockerSessionContainerConfig::with_egress_network`) — MUST pass
///    [`is_valid_bootstrap_egress_network`], failing closed on invalid/empty values.
/// 2. Stage B1 verified egress network from `<state_dir>/bootstrap-checkpoint.json`.
/// 3. [`DEFAULT_BOOTSTRAP_EGRESS_NETWORK`] (`tsf-bootstrap-egress`).
pub fn resolve_bootstrap_egress_network(
    state_dir: Option<&Path>,
    explicit_network: Option<&str>,
) -> Result<String, SessionRuntimeError> {
    if let Some(raw) = explicit_network {
        let trimmed = raw.trim();
        if !is_valid_bootstrap_egress_network(trimmed) {
            return Err(SessionRuntimeError::Executor(format!(
                "BootstrapContainer requires a dedicated restricted egress_network ('{DEFAULT_BOOTSTRAP_EGRESS_NETWORK}' or 'tsf-bootstrap-egress-<profile>'), rejecting '{raw}'"
            )));
        }
        return Ok(trimmed.to_string());
    }
    if let Some(sd) = state_dir
        && let Some(cp_net) = read_verified_b1_bootstrap_egress_network(sd)
    {
        return Ok(cp_net);
    }
    Ok(DEFAULT_BOOTSTRAP_EGRESS_NETWORK.to_string())
}

/// Resolve the digest-pinned `@sha256:` image for a Stage B3 `BootstrapContainer` turn.
///
/// Precedence:
/// 1. Explicit `configured_image` (from `TSF_BOOTSTRAP_CONTAINER_IMAGE` env or
///    `DockerSessionContainerConfig::with_bootstrap_image`) — MUST be digest-pinned.
/// 2. Stage B1 verified pinned image from `<state_dir>/bootstrap-checkpoint.json`.
/// 3. Actionable error instructing the operator to run Stage B1 (`host.verify_bootstrap_substrate`).
///
/// NEVER falls back to unpinned `tsf-linux-runner:spike`.
pub fn resolve_bootstrap_container_image(
    configured_image: Option<&str>,
    state_dir: Option<&Path>,
) -> Result<String, SessionRuntimeError> {
    if let Some(img) = configured_image.map(str::trim).filter(|s| !s.is_empty()) {
        if !is_digest_pinned_image(img) {
            return Err(SessionRuntimeError::Executor(format!(
                "BootstrapContainer requires a digest-pinned image reference (@sha256:<64-hex>), got '{img}'"
            )));
        }
        return Ok(img.to_string());
    }

    if let Some(sd) = state_dir
        && let Some(pinned) = read_verified_b1_bootstrap_image(sd)
    {
        return Ok(pinned);
    }

    Err(SessionRuntimeError::Executor(format!(
        "BootstrapContainer requires a digest-pinned image reference (@sha256:<64-hex>): \
         {BOOTSTRAP_CONTAINER_IMAGE_ENV} is unset and no verified Stage B1 image was found in \
         bootstrap-checkpoint.json; run Stage B1 (host.verify_bootstrap_substrate) first"
    )))
}

/// Pinned file identity bound into server-computed destructive shred previews (#4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedShredTarget {
    pub canonical_path: PathBuf,
    pub dev: u64,
    pub ino: u64,
    pub sha256: String,
}

/// Format an unambiguous single-line shred authorization directive bound into `diff_text`
/// and covered by `manifest.diff_sha256` (#4).
pub fn format_shred_target_line(target: &PinnedShredTarget) -> String {
    format!(
        "SHRED_TARGET: {} dev={} ino={} sha256={}",
        target.canonical_path.display(),
        target.dev,
        target.ino,
        target.sha256
    )
}

/// Parse exact `SHRED_TARGET: <canonical_path> dev=<dev> ino=<ino> sha256=<sha256>` lines from
/// an approved preview diff (line-exact match — NEVER substring `.contains()`!) (#4).
pub fn parse_shred_target_lines(diff_text: &str) -> Vec<PinnedShredTarget> {
    let mut out = Vec::new();
    for line in diff_text.lines() {
        let Some(rest) = line.strip_prefix("SHRED_TARGET: ") else {
            continue;
        };
        let Some((before_sha, sha)) = rest.rsplit_once(" sha256=") else {
            continue;
        };
        let Some((before_ino, ino_str)) = before_sha.rsplit_once(" ino=") else {
            continue;
        };
        let Some((path_str, dev_str)) = before_ino.rsplit_once(" dev=") else {
            continue;
        };
        if path_str.is_empty()
            || sha.len() != 64
            || !sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            continue;
        }
        let Ok(dev) = dev_str.parse::<u64>() else {
            continue;
        };
        let Ok(ino) = ino_str.parse::<u64>() else {
            continue;
        };
        out.push(PinnedShredTarget {
            canonical_path: PathBuf::from(path_str),
            dev,
            ino,
            sha256: sha.to_string(),
        });
    }
    out
}

/// Validate a shreddable secret file (`.pem`, `.p8`, `.p12`) and pin its exact canonical path,
/// `(dev, ino)` identity, and content SHA-256 via `O_NOFOLLOW` + regular-file + `nlink == 1` (#4).
pub fn compute_pinned_shred_target(
    field: &str,
    raw_path: &str,
    expected_ext: &str,
) -> Result<PinnedShredTarget, String> {
    let trimmed = raw_path.trim();
    if !is_safe_bootstrap_abs_path(trimmed) {
        return Err(format!(
            "{field} '{raw_path}' must be a safe absolute path without '..', quotes, shell metacharacters, or control characters"
        ));
    }
    let path = PathBuf::from(trimmed);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{field} '{raw_path}' must include a valid file name"))?;
    if !file_name
        .to_ascii_lowercase()
        .ends_with(&expected_ext.to_ascii_lowercase())
    {
        return Err(format!(
            "{field} '{raw_path}' must have the expected '{expected_ext}' file extension"
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("{field} '{raw_path}' must have a parent directory"))?;
    let canon_parent = fs::canonicalize(parent).map_err(|e| {
        format!(
            "{field} parent directory '{}' cannot be resolved: {e}",
            parent.display()
        )
    })?;
    let canonical_path = canon_parent.join(file_name);
    let lstat = fs::symlink_metadata(&canonical_path)
        .map_err(|e| format!("{field} '{}' cannot be inspected via lstat: {e}", canonical_path.display()))?;
    if lstat.file_type().is_symlink() {
        return Err(format!(
            "{field} '{raw_path}' must not be a symlink (refusing symlink secret target)"
        ));
    }
    if !lstat.file_type().is_file() {
        return Err(format!(
            "{field} '{raw_path}' must be a regular file (refusing special file/directory)"
        ));
    }
    if lstat.nlink() != 1 {
        return Err(format!(
            "{field} '{raw_path}' must not be a hardlinked file (nlink={})",
            lstat.nlink()
        ));
    }
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&canonical_path)
        .map_err(|e| format!("open '{}' (O_NOFOLLOW): {e}", canonical_path.display()))?;
    let fstat = file
        .metadata()
        .map_err(|e| format!("fstat '{}': {e}", canonical_path.display()))?;
    if !fstat.file_type().is_file() || fstat.nlink() != 1 {
        return Err(format!(
            "{field} '{raw_path}' is not an unlinked-safe single-link regular file"
        ));
    }
    if fstat.dev() != lstat.dev() || fstat.ino() != lstat.ino() {
        return Err(format!(
            "{field} '{}' changed identity between lstat and open",
            canonical_path.display()
        ));
    }
    const MAX_PINNED_SECRET_BYTES: u64 = 4 * 1024 * 1024;
    let mut bytes = Vec::new();
    let mut limited = std::io::Read::take(&mut file, MAX_PINNED_SECRET_BYTES.saturating_add(1));
    limited
        .read_to_end(&mut bytes)
        .map_err(|e| format!("read '{}' for digest pinning: {e}", canonical_path.display()))?;
    if bytes.len() as u64 > MAX_PINNED_SECRET_BYTES {
        return Err(format!(
            "{field} '{}' exceeds maximum secret file size",
            canonical_path.display()
        ));
    }
    let sha256 = sha256_hex(&bytes);
    Ok(PinnedShredTarget {
        canonical_path,
        dev: fstat.dev(),
        ino: fstat.ino(),
        sha256,
    })
}

/// Canonical allowlisted user-home roots permitted as AGY credential capture sources (#5).
pub fn allowlisted_agy_credential_roots(home: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::with_capacity(10);
    let rels = [
        Path::new(".gemini/antigravity"),
        Path::new(".gemini/antigravity-cli"),
        Path::new(".config/antigravity"),
        Path::new("Library/Application Support/Antigravity"),
        Path::new("Library/Application Support/antigravity"),
    ];
    for rel in rels {
        roots.push(home.join(rel));
    }
    if let Ok(canon_home) = fs::canonicalize(home)
        && canon_home != home
    {
        for rel in rels {
            roots.push(canon_home.join(rel));
        }
    }
    roots
}

/// Validate that `raw` resides strictly inside an allowlisted user-home AGY credential root with
/// ZERO symlink components from `$HOME` down to the target file (#5).
pub fn validate_agy_credential_source_path(
    home: &Path,
    field: &str,
    raw: &str,
) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if !is_safe_bootstrap_abs_path(trimmed) {
        return Err(format!(
            "{field} '{raw}' must be a safe absolute path without '..', quotes, shell metacharacters, or control characters"
        ));
    }
    let candidate = PathBuf::from(trimmed);
    let roots = allowlisted_agy_credential_roots(home);
    let Some(matched_root) = roots
        .iter()
        .find(|root| candidate.starts_with(root) && candidate != **root)
        .cloned()
    else {
        return Err(format!(
            "{field} '{trimmed}' is outside the allowlisted user-home AGY credential directories \
             ($HOME/.gemini/antigravity, $HOME/.gemini/antigravity-cli, $HOME/.config/antigravity, \
             $HOME/Library/Application Support/Antigravity)"
        ));
    };

    // Reject symlinks on every existing component from `$HOME` through `matched_root` down to leaf!
    let walk_base = if candidate.starts_with(home) {
        home.to_path_buf()
    } else {
        fs::canonicalize(home).unwrap_or_else(|_| home.to_path_buf())
    };
    let rel = candidate
        .strip_prefix(&walk_base)
        .map_err(|_| format!("{field} '{trimmed}' is not inside user HOME"))?;
    let mut cur = walk_base.clone();
    let comps: Vec<_> = rel.components().collect();
    for (idx, comp) in comps.iter().enumerate() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                let is_leaf = idx + 1 == comps.len();
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(format!(
                                "{field} refuses symlink component '{}' inside AGY credential path",
                                cur.display()
                            ));
                        }
                        if is_leaf {
                            if !meta.file_type().is_file() {
                                return Err(format!(
                                    "{field} '{}' must be a regular file",
                                    cur.display()
                                ));
                            }
                        } else if !meta.file_type().is_dir() {
                            return Err(format!(
                                "{field} ancestor '{}' is not a directory",
                                cur.display()
                            ));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(format!(
                            "{field} cannot inspect component '{}': {e}",
                            cur.display()
                        ));
                    }
                }
            }
            _ => {
                return Err(format!(
                    "{field} '{trimmed}' contains invalid path component"
                ));
            }
        }
    }

    // Also verify canonical parent confinement inside canonicalized root if parent exists on disk.
    if let Some(parent) = candidate.parent()
        && parent.exists()
    {
        let canon_parent = fs::canonicalize(parent)
            .map_err(|e| format!("{field} parent '{}' canonicalize failed: {e}", parent.display()))?;
        let canon_root = fs::canonicalize(&matched_root)
            .map_err(|e| format!("{field} root '{}' canonicalize failed: {e}", matched_root.display()))?;
        if !canon_parent.starts_with(&canon_root) {
            return Err(format!(
                "{field} '{trimmed}' resolves outside allowlisted AGY root '{}'",
                matched_root.display()
            ));
        }
        let file_name = candidate
            .file_name()
            .ok_or_else(|| format!("{field} '{trimmed}' missing filename"))?;
        return Ok(canon_parent.join(file_name));
    }

    Ok(candidate)
}

/// Resolve and validate AGY OAuth token and user-scope source paths strictly inside allowlisted
/// `$HOME` AGY credential directories (#5).
pub fn resolve_agy_credential_sources(
    home: &Path,
    token_src_opt: Option<&str>,
    scope_src_opt: Option<&str>,
) -> Result<(PathBuf, PathBuf), String> {
    let default_token = home
        .join(".gemini")
        .join("antigravity-cli")
        .join("antigravity-oauth-token");
    let token_raw = match token_src_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => s.to_string(),
        None => default_token.to_string_lossy().into_owned(),
    };
    let default_scope = {
        let xdg = home
            .join(".config")
            .join("antigravity")
            .join("credential-user-scope");
        let mac_upper = home
            .join("Library")
            .join("Application Support")
            .join("Antigravity")
            .join("credential-user-scope");
        let mac_lower = home
            .join("Library")
            .join("Application Support")
            .join("antigravity")
            .join("credential-user-scope");
        if xdg.exists() {
            xdg
        } else if mac_upper.exists() {
            mac_upper
        } else if mac_lower.exists() {
            mac_lower
        } else {
            xdg
        }
    };
    let scope_raw = match scope_src_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => s.to_string(),
        None => default_scope.to_string_lossy().into_owned(),
    };
    let token_path = validate_agy_credential_source_path(home, "agy_token_src", &token_raw)?;
    let scope_path = validate_agy_credential_source_path(home, "agy_scope_src", &scope_raw)?;
    Ok((token_path, scope_path))
}

fn is_safe_bootstrap_abs_path(raw: &str) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && trimmed.starts_with('/')
        && !trimmed.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\'' | '"' | '`' | '$' | ';' | '|' | '&' | '<' | '>' | '\\' | '(' | ')' | '{' | '}' | '*' | '?' | '[' | ']'
                )
        })
        && !trimmed.split('/').any(|seg| seg == "..")
}

fn validate_bootstrap_proposal_paths(operation: &str, payload: &Value) -> Result<(), String> {
    let path_fields: &[&str] = match operation {
        "host.probe_prerequisites" | "bootstrap.probe_prerequisites" => &["temporal_config_path"],
        "host.install_and_start_services" | "bootstrap.install_and_start_services" => {
            &["launch_agents_dir", "logs_dir", "temporal_config_path"]
        }
        "host.verify_softnet_and_temporal_pin"
        | "bootstrap.verify_softnet_and_temporal_pin"
        | "host.install_softnet_helper" => &["softnet_path"],
        "release.setup_signing_keychain" | "bootstrap.setup_signing_keychain" => {
            &["signing_keychain_path", "temp_p12_path"]
        }
        "host.verify_github_ssh_signing_key" | "bootstrap.verify_github_ssh_signing_key" => {
            &["public_key_path"]
        }
        "host.import_github_app" | "bootstrap.import_github_app" => &["pem_path"],
        "release.import_asc_key" | "bootstrap.import_asc_key" => &["p8_path"],
        "host.configure_cli_auth" | "bootstrap.configure_cli_auth" => {
            &["agy_token_src", "agy_scope_src"]
        }
        _ => &[],
    };
    for &field in path_fields {
        if let Some(val) = payload.get(field)
            && !val.is_null()
        {
            let Some(raw) = val.as_str() else {
                return Err(format!("field '{field}' must be a string path"));
            };
            if !is_safe_bootstrap_abs_path(raw) {
                return Err(format!(
                    "field '{field}' contains unsafe path characters or traversal"
                ));
            }
        }
    }
    if matches!(
        operation,
        "host.verify_softnet_and_temporal_pin"
            | "bootstrap.verify_softnet_and_temporal_pin"
            | "host.install_softnet_helper"
    ) {
        let softnet_raw = payload
            .get("softnet_path")
            .and_then(Value::as_str)
            .unwrap_or(DEFAULT_SOFTNET_PATH);
        validate_allowlisted_softnet_path(softnet_raw)?;
    }
    if matches!(
        operation,
        "host.verify_github_ssh_signing_key" | "bootstrap.verify_github_ssh_signing_key"
    ) && let Some(v) = payload.get("expected_public_key")
        && !v.is_null()
    {
        return Err(
            "caller-supplied expected_public_key is forbidden; verification always reads <state_dir>/ssh-signing.pub"
                .into(),
        );
    }
    Ok(())
}

/// Validate operation-specific required keys and types for `host.*` / `release.*`
/// (`bootstrap.*`) proposal payloads BEFORE creating any approval card (Round-6 P2 #11).
pub fn validate_bootstrap_proposal_payload(
    operation: &str,
    payload: &Value,
) -> Result<(), String> {
    let Some(obj) = payload.as_object() else {
        return Err("canonical_payload must be a JSON object".into());
    };
    let reject_unknown_fields = |allowed: &[&str]| -> Result<(), String> {
        for key in obj.keys() {
            if !allowed.contains(&key.as_str()) {
                return Err(format!(
                    "{operation} rejected unknown field '{key}' (allowed: {})",
                    allowed.join(", ")
                ));
            }
        }
        Ok(())
    };
    let req_non_empty_str = |field: &str| -> Result<&str, String> {
        obj.get(field)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("{operation} requires non-empty string '{field}'"))
    };
    let opt_non_empty_str = |field: &str| -> Result<Option<&str>, String> {
        match obj.get(field) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) if !s.trim().is_empty() => Ok(Some(s.trim())),
            _ => Err(format!(
                "{operation} field '{field}' must be a non-empty string when provided"
            )),
        }
    };
    let opt_bool = |field: &str| -> Result<Option<bool>, String> {
        match obj.get(field) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(*b)),
            _ => Err(format!(
                "{operation} field '{field}' must be a boolean when provided"
            )),
        }
    };
    let req_positive_u64 = |field: &str| -> Result<u64, String> {
        obj.get(field)
            .and_then(Value::as_u64)
            .filter(|&v| v > 0)
            .ok_or_else(|| format!("{operation} requires positive integer '{field}'"))
    };

    match operation.trim() {
        "host.probe_prerequisites" | "bootstrap.probe_prerequisites" => {
            reject_unknown_fields(&[
                "ssd_floor_gib",
                "tart_base_image",
                "bootstrap_image",
                "temporal_config_path",
            ])?;
            if let Some(v) = obj.get("ssd_floor_gib")
                && !v.is_null()
                && v.as_u64().is_none_or(|n| n == 0)
            {
                return Err(format!("{operation} field 'ssd_floor_gib' must be a positive integer"));
            }
            opt_non_empty_str("tart_base_image")?;
            opt_non_empty_str("temporal_config_path")?;
            if let Some(img) = opt_non_empty_str("bootstrap_image")?
                && !is_digest_pinned_image(img)
            {
                return Err(format!(
                    "{operation} field 'bootstrap_image' must be digest-pinned (@sha256:<64-hex>), got '{img}'"
                ));
            }
        }
        "host.verify_bootstrap_substrate" | "bootstrap.verify_bootstrap_substrate" => {
            // Round-8 P2 #5: Match `bootstrap_ops::VerifyBootstrapSubstratePayload` identically
            // (`image_ref` ONLY — never accept `bootstrap_image` which execution rejects!).
            reject_unknown_fields(&[
                "image_ref",
                "expected_digest_sha256",
                "pull_if_missing",
                "egress_network",
            ])?;
            let img_ref = req_non_empty_str("image_ref")?;
            if !is_digest_pinned_image(img_ref) {
                return Err(format!(
                    "{operation} requires digest-pinned image reference (@sha256:<64-hex>), got '{img_ref}'"
                ));
            }
            if let Some(exp) = opt_non_empty_str("expected_digest_sha256")? {
                let norm = exp.strip_prefix("sha256:").unwrap_or(exp).to_ascii_lowercase();
                if norm.len() != 64 || !norm.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!(
                        "{operation} field 'expected_digest_sha256' must be 64-hex (optional sha256: prefix), got '{exp}'"
                    ));
                }
                if let Some((_, pinned)) = img_ref.split_once("@sha256:")
                    && !pinned.eq_ignore_ascii_case(&norm)
                {
                    return Err(format!(
                        "{operation} 'expected_digest_sha256' does not match digest in '{img_ref}'"
                    ));
                }
            }
            opt_bool("pull_if_missing")?;
            if let Some(net) = opt_non_empty_str("egress_network")?
                && !is_valid_bootstrap_egress_network(net)
            {
                return Err(format!(
                    "{operation} field 'egress_network' '{net}' is invalid"
                ));
            }
        }
        "host.verify_softnet_and_temporal_pin"
        | "bootstrap.verify_softnet_and_temporal_pin"
        | "host.install_softnet_helper" => {
            reject_unknown_fields(&["softnet_path", "pin_temporal"])?;
            if let Some(sp) = opt_non_empty_str("softnet_path")? {
                validate_allowlisted_softnet_path(sp)?;
            }
            opt_bool("pin_temporal")?;
        }
        "host.configure_ingress_network" | "bootstrap.configure_ingress_network" => {
            // Round-8 P1 #1 & P2 #5: Deserialize the exact shared `ConfigureIngressNetworkPayload`
            // and validate via `build_candidate_ingress_host_config` (including `CidrAllowlist`
            // parsing!) so MCP validation matches `bootstrap_ops.rs` execution 100%.
            let parsed: ConfigureIngressNetworkPayload = serde_json::from_value(payload.clone())
                .map_err(|e| format!("{operation} invalid payload: {e}"))?;
            build_candidate_ingress_host_config(&parsed, None)
                .map_err(|e| format!("{operation} {e}"))?;
        }
        "host.init_keychain_and_signing" | "bootstrap.init_keychain_and_signing" => {
            reject_unknown_fields(&[
                "committer_name",
                "committer_email",
                "ops_repo",
                "san_ips",
                "skip_codesign",
            ])?;
            opt_non_empty_str("committer_name")?;
            if let Some(email) = opt_non_empty_str("committer_email")?
                && !email.contains('@')
            {
                return Err(format!(
                    "{operation} field 'committer_email' must be a valid email address"
                ));
            }
            opt_non_empty_str("ops_repo")?;
            opt_bool("skip_codesign")?;
            if let Some(san_ips) = obj.get("san_ips")
                && !san_ips.is_null()
            {
                let arr = san_ips.as_array().ok_or_else(|| {
                    format!("{operation} field 'san_ips' must be an array of IP strings")
                })?;
                for ip in arr {
                    let s = ip.as_str().map(str::trim).ok_or_else(|| {
                        format!("{operation} 'san_ips' entries must be strings")
                    })?;
                    if s.parse::<IpAddr>().is_err() {
                        return Err(format!("{operation} invalid IP '{s}' in 'san_ips'"));
                    }
                }
            }
        }
        "host.verify_github_ssh_signing_key" | "bootstrap.verify_github_ssh_signing_key" => {
            reject_unknown_fields(&["public_key_path", "expected_public_key"])?;
            if let Some(exp) = obj.get("expected_public_key")
                && !exp.is_null()
            {
                return Err(format!(
                    "{operation} forbids caller-supplied 'expected_public_key'"
                ));
            }
            if let Some(p) = opt_non_empty_str("public_key_path")?
                && !p.to_ascii_lowercase().ends_with(".pub")
            {
                return Err(format!(
                    "{operation} field 'public_key_path' must have a '.pub' extension"
                ));
            }
        }
        "host.import_github_app" | "bootstrap.import_github_app" => {
            reject_unknown_fields(&[
                "owner",
                "app_slug",
                "app_id",
                "installation_id",
                "pem_path",
                "delete_pem",
            ])?;
            req_non_empty_str("owner")?;
            req_non_empty_str("app_slug")?;
            req_positive_u64("app_id")?;
            req_positive_u64("installation_id")?;
            let pem = req_non_empty_str("pem_path")?;
            if !pem.to_ascii_lowercase().ends_with(".pem") {
                return Err(format!(
                    "{operation} field 'pem_path' must have a '.pem' extension"
                ));
            }
            opt_bool("delete_pem")?;
        }
        "host.configure_cli_auth" | "bootstrap.configure_cli_auth" => {
            reject_unknown_fields(&[
                "skip",
                "providers",
                "stage",
                "codex_device_auth",
                "agy_token_src",
                "agy_scope_src",
                "skip_probe",
            ])?;
            let skip = opt_bool("skip")?.unwrap_or(false);
            let normalized_stage = match obj.get("stage") {
                None | Some(Value::Null) => "B2",
                Some(Value::String(s)) => match s.trim() {
                    "" | "B2" | "b2" => "B2",
                    "B4" | "b4" => "B4",
                    other => {
                        return Err(format!(
                            "invalid stage '{other}' for {operation}; expected 'B2' or 'B4'"
                        ));
                    }
                },
                _ => {
                    return Err(format!("{operation} field 'stage' must be a string"));
                }
            };
            if skip && normalized_stage != "B2" {
                return Err(format!(
                    "{operation} rejects skip=true for stage '{normalized_stage}' (skip is only permitted for stage 'B2')"
                ));
            }
            opt_bool("codex_device_auth")?;
            opt_bool("skip_probe")?;
            opt_non_empty_str("agy_token_src")?;
            opt_non_empty_str("agy_scope_src")?;
            if let Some(providers_val) = obj.get("providers")
                && !providers_val.is_null()
            {
                let providers = providers_val.as_array().ok_or_else(|| {
                    format!("{operation} field 'providers' must be an array of provider names")
                })?;
                for p in providers {
                    let Some(name) = p.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                        return Err(format!(
                            "{operation} 'providers' entries must be non-empty strings"
                        ));
                    };
                    if !matches!(
                        name.to_ascii_lowercase().as_str(),
                        "codex" | "agy" | "claude"
                    ) {
                        return Err(format!(
                            "{operation} contains unsupported CLI provider '{name}' (expected codex, agy, or claude)"
                        ));
                    }
                }
                if !skip && providers.is_empty() {
                    return Err(format!(
                        "{operation} requires at least one provider in 'providers' when 'skip' is not true"
                    ));
                }
            } else if !skip {
                return Err(format!(
                    "{operation} requires non-empty array 'providers' when 'skip' is not true"
                ));
            }
        }
        "host.install_and_start_services" | "bootstrap.install_and_start_services" => {
            reject_unknown_fields(&[
                "temporal_address",
                "temporal_namespace",
                "temporal_profile",
                "launch_agents_dir",
                "logs_dir",
                "temporal_config_path",
            ])?;
            opt_non_empty_str("temporal_address")?;
            opt_non_empty_str("temporal_namespace")?;
            opt_non_empty_str("temporal_profile")?;
            opt_non_empty_str("launch_agents_dir")?;
            opt_non_empty_str("logs_dir")?;
            opt_non_empty_str("temporal_config_path")?;
        }
        "release.setup_signing_keychain" | "bootstrap.setup_signing_keychain" => {
            reject_unknown_fields(&[
                "project_id",
                "signing_user",
                "signing_keychain_path",
                "signing_identity",
                "team_id",
                "temp_p12_path",
                "profiles",
            ])?;
            req_non_empty_str("project_id")?;
            let kc = req_non_empty_str("signing_keychain_path")?;
            let effective_user = opt_non_empty_str("signing_user")?.unwrap_or("tsf-signer");
            // Round-8 P1 #3: Enforce ADR-0015 signing account & Keychain isolation identically to
            // `bootstrap_ops.rs` (reject root/wheel/admin/nobody/daemon/current operator and any
            // path outside `/Users/<signing_user>/Library/Keychains/<name>.keychain-db`).
            validate_isolated_signing_account_and_keychain(effective_user, kc)
                .map_err(|e| format!("{operation} {e}"))?;
            req_non_empty_str("team_id")?;
            opt_non_empty_str("signing_identity")?;
            if let Some(p12) = opt_non_empty_str("temp_p12_path")?
                && !p12.to_ascii_lowercase().ends_with(".p12")
            {
                return Err(format!(
                    "{operation} field 'temp_p12_path' must have a '.p12' extension"
                ));
            }
            if let Some(profiles) = obj.get("profiles")
                && !profiles.is_null()
            {
                let map = profiles.as_object().ok_or_else(|| {
                    format!("{operation} field 'profiles' must be an object map")
                })?;
                for (k, v) in map {
                    if !ProjectTestFlightConfig::is_valid_reverse_dns_bundle_id(k) {
                        return Err(format!(
                            "{operation} profile key '{k}' must be a valid reverse-DNS CFBundleIdentifier"
                        ));
                    }
                    if v.as_str().map(str::trim).is_none_or(str::is_empty) {
                        return Err(format!(
                            "{operation} 'profiles' entries must have non-empty string values"
                        ));
                    }
                }
            }
        }
        "release.import_asc_key" | "bootstrap.import_asc_key" => {
            reject_unknown_fields(&[
                "project_id",
                "key_id",
                "issuer_id",
                "p8_path",
                "asc_app_id",
                "shred_source",
            ])?;
            let project_id = req_non_empty_str("project_id")?;
            if project_id.contains('/') || project_id.chars().any(char::is_whitespace) {
                return Err(format!("{operation} invalid project_id '{project_id}'"));
            }
            req_non_empty_str("key_id")?;
            req_non_empty_str("issuer_id")?;
            // Round-8 P2 #5: Match `bootstrap_ops::validate_import_asc_key_payload` — require
            // strictly numeric ASCII digits for `asc_app_id`.
            let asc_app_id = req_non_empty_str("asc_app_id")?;
            if !asc_app_id.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!(
                    "{operation} field 'asc_app_id' '{asc_app_id}' must be a strictly numeric App Store Connect app ID"
                ));
            }
            let p8 = req_non_empty_str("p8_path")?;
            if !p8.to_ascii_lowercase().ends_with(".p8") {
                return Err(format!(
                    "{operation} field 'p8_path' must have a '.p8' extension"
                ));
            }
            opt_bool("shred_source")?;
        }
        "release.configure_project_testflight" | "bootstrap.configure_project_testflight" => {
            reject_unknown_fields(&[
                "project_id",
                "testflight",
                "expected_registry_revision",
            ])?;
            let project_id = req_non_empty_str("project_id")?;
            let tf_val = obj.get("testflight").ok_or_else(|| {
                format!("{operation} requires object 'testflight' configuration")
            })?;
            let tf: ProjectTestFlightConfig = serde_json::from_value(tf_val.clone()).map_err(|e| {
                format!("{operation} 'testflight' object is invalid: {e}")
            })?;
            // Round-8 P2 #5 & P1 #3: Match `bootstrap_ops::validate_configure_testflight_payload`
            // identically (reverse-DNS profile keys & bundle_id, ADR-0015 signing isolation, and
            // full ProjectsConfig validation!).
            tf.validate_profile_bundle_ids(project_id)
                .map_err(|e| format!("{operation} {e}"))?;
            if tf.enabled && !ProjectTestFlightConfig::is_valid_reverse_dns_bundle_id(tf.bundle_id.trim()) {
                return Err(format!(
                    "{operation} project '{project_id}' testflight.bundle_id '{}' must be a valid reverse-DNS CFBundleIdentifier",
                    tf.bundle_id
                ));
            }
            validate_isolated_signing_user(&tf.signing_user)
                .map_err(|e| format!("{operation} {e}"))?;
            if let Some(ref kc_path) = tf.signing_keychain_path {
                validate_isolated_signing_account_and_keychain(&tf.signing_user, kc_path)
                    .map_err(|e| format!("{operation} {e}"))?;
            }
            let probe_entry = ProjectEntry {
                project_id: project_id.to_string(),
                enabled: true,
                autonomy_mode: AutonomyMode::HumanMerge,
                max_timeout_minutes: 30,
                max_concurrent_workitems: 2,
                explore_auto_ready: false,
                schedules_enabled: false,
                max_scheduled_runs_per_day: 4,
                scheduled_ticket_policy: ScheduledTicketPolicy::Intake,
                repos: vec![ProjectRepoEntry {
                    owner: "placeholder-owner".into(),
                    name: "placeholder-repo".into(),
                    role: RepoRole::Primary,
                    git_host: None,
                    repository: None,
                }],
                public_sanitization: None,
                testflight: Some(tf),
                feature_planning: None,
                ci: Default::default(),
                ticket_tracker: None,
                ticket_tracker_repository: None,
                operator_acknowledged_protection_limitations: false,
                models: None,
            };
            let wrapper = ProjectsConfig {
                version: 1,
                projects: vec![probe_entry],
            };
            wrapper.validate().map_err(|e| format!("{operation} {e}"))?;
            opt_non_empty_str("expected_registry_revision")?;
        }
        other => {
            return Err(format!("unsupported host bootstrap operation '{other}'"));
        }
    }
    Ok(())
}

/// Compute a deterministic, server-authoritative preview `diff_text` directly from the validated
/// structured bootstrap operation & payload (NEVER trusting agent-supplied `diff_text`) (#4/#5/#6).
pub fn render_canonical_bootstrap_proposal_preview(
    operation: &str,
    payload: &Value,
) -> Result<String, String> {
    render_canonical_bootstrap_proposal_preview_with_state_dir(operation, payload, None)
}

/// State-dir-aware variant of [`render_canonical_bootstrap_proposal_preview`] so
/// `host.configure_ingress_network` renders the exact byte-for-byte `host.toml` unified diff
/// against live `<state_dir>/host.toml` verified at execution time (Round-8 P1 #1).
pub fn render_canonical_bootstrap_proposal_preview_with_state_dir(
    operation: &str,
    payload: &Value,
    state_dir: Option<&Path>,
) -> Result<String, String> {
    validate_bootstrap_proposal_payload(operation, payload)?;
    let scrubbed = scrub_json_value(payload);
    match operation {
        "host.configure_ingress_network" | "bootstrap.configure_ingress_network" => {
            let parsed: ConfigureIngressNetworkPayload = serde_json::from_value(payload.clone())
                .map_err(|e| format!("invalid host.configure_ingress_network payload: {e}"))?;
            preview_ingress_host_config_diff(state_dir, &parsed)
        }
        "host.import_github_app" | "bootstrap.import_github_app" => {
            let owner = scrubbed
                .get("owner")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let app_slug = scrubbed
                .get("app_slug")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let app_id = scrubbed.get("app_id").and_then(Value::as_u64).unwrap_or(0);
            let installation_id = scrubbed
                .get("installation_id")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let pem_path = payload
                .get("pem_path")
                .and_then(Value::as_str)
                .ok_or_else(|| "host.import_github_app requires string 'pem_path'".to_string())?;
            let delete_pem = payload
                .get("delete_pem")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let mut diff = format!(
                "+ [github.apps.{owner}]\n+ app_slug = \"{app_slug}\"\n+ app_id = {app_id}\n+ installation_id = {installation_id}\n+ pem_path = \"{}\"\n+ delete_pem = {delete_pem}\n",
                pem_path.trim()
            );
            if delete_pem {
                let pinned = compute_pinned_shred_target("pem_path", pem_path, ".pem")?;
                diff.push_str(&format!("{}\n", format_shred_target_line(&pinned)));
            }
            Ok(diff)
        }
        "release.import_asc_key" | "bootstrap.import_asc_key" => {
            let project_id = scrubbed
                .get("project_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let key_id = scrubbed
                .get("key_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let issuer_id = scrubbed
                .get("issuer_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let asc_app_id = scrubbed
                .get("asc_app_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let p8_path = payload
                .get("p8_path")
                .and_then(Value::as_str)
                .ok_or_else(|| "release.import_asc_key requires string 'p8_path'".to_string())?;
            let shred_source = payload
                .get("shred_source")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let mut diff = format!(
                "+ import ASC ES256 key '{key_id}' (issuer '{issuer_id}', asc_app_id '{asc_app_id}') for project '{project_id}' into Keychain\n+ p8_path = \"{}\"\n+ shred_source = {shred_source}\n",
                p8_path.trim()
            );
            if shred_source {
                let pinned = compute_pinned_shred_target("p8_path", p8_path, ".p8")?;
                diff.push_str(&format!("{}\n", format_shred_target_line(&pinned)));
            }
            Ok(diff)
        }
        "release.setup_signing_keychain" | "bootstrap.setup_signing_keychain" => {
            let signing_user = scrubbed
                .get("signing_user")
                .and_then(Value::as_str)
                .unwrap_or("tsf-signer")
                .trim();
            let signing_identity = scrubbed
                .get("signing_identity")
                .and_then(Value::as_str)
                .unwrap_or("Apple Distribution")
                .trim();
            let team_id = scrubbed
                .get("team_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let kc_path = scrubbed
                .get("signing_keychain_path")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            let mut diff = format!(
                "+ verify signing identity '{signing_identity}' (team '{team_id}', signer '{signing_user}') at {kc_path}\n"
            );
            if let Some(p12) = payload
                .get("temp_p12_path")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let pinned = compute_pinned_shred_target("temp_p12_path", p12, ".p12")?;
                diff.push_str(&format!("{}\n", format_shred_target_line(&pinned)));
            }
            Ok(diff)
        }
        "host.configure_cli_auth" | "bootstrap.configure_cli_auth" => {
            let skip = payload
                .get("skip")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if skip {
                return Ok("+ skip CLI provider auth (0-CLI deterministic mode)\n".to_string());
            }
            let providers: Vec<String> = payload
                .get("providers")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(|s| s.trim().to_ascii_lowercase())
                        .collect()
                })
                .unwrap_or_default();
            let mut diff = format!(
                "+ configure CLI provider auth for {providers:?} (DBUS_SESSION_BUS_ADDRESS unset for agy)\n"
            );
            let includes_agy = providers.iter().any(|p| p == "agy");
            let has_explicit_agy_src = payload
                .get("agy_token_src")
                .and_then(Value::as_str)
                .is_some()
                || payload
                    .get("agy_scope_src")
                    .and_then(Value::as_str)
                    .is_some();
            if includes_agy || has_explicit_agy_src {
                let home = std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .ok_or_else(|| "HOME unavailable for AGY credential path validation".to_string())?;
                let (tok, scope) = resolve_agy_credential_sources(
                    &home,
                    payload.get("agy_token_src").and_then(Value::as_str),
                    payload.get("agy_scope_src").and_then(Value::as_str),
                )?;
                diff.push_str(&format!("AGY_TOKEN_SRC: {}\n", tok.display()));
                diff.push_str(&format!("AGY_SCOPE_SRC: {}\n", scope.display()));
            }
            Ok(diff)
        }
        "host.install_and_start_services" | "bootstrap.install_and_start_services" => {
            let explicit = payload
                .get("temporal_config_path")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let pinned_path = resolve_pinned_temporal_config_path_str(explicit)?;
            if !is_safe_bootstrap_abs_path(&pinned_path) {
                return Err(format!(
                    "resolved temporal_config_path '{pinned_path}' contains unsafe path characters or traversal"
                ));
            }
            Ok(format!(
                "+ write Temporal factory profile ({pinned_path}), init runs-ledger.db, install/start LaunchAgents (temporal, ingress, worker), reconcile Temporal, verify infrastructure_ready\n"
            ))
        }
        "host.verify_softnet_and_temporal_pin"
        | "bootstrap.verify_softnet_and_temporal_pin"
        | "host.install_softnet_helper" => {
            let softnet_raw = payload
                .get("softnet_path")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_SOFTNET_PATH);
            let validated = validate_allowlisted_softnet_path(softnet_raw)?;
            let quoted = shell_single_quote(&validated.to_string_lossy())?;
            let pin_temporal = payload
                .get("pin_temporal")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            Ok(format!(
                "# Manual sudo command (run in Terminal if not yet set):\n# sudo chown root:wheel {quoted} && sudo chmod 4755 {quoted}\n+ verify softnet SUID root:wheel 4755 at {}\n+ pin_temporal={pin_temporal}\n",
                validated.display()
            ))
        }
        _ => {
            let compact = serde_json::to_string(&scrubbed).unwrap_or_else(|_| "{}".to_string());
            Ok(format!("+ {operation}\n+ payload = {compact}\n"))
        }
    }
}

/// Docker network label marking TSF-managed networks (#12).
pub const TSF_MANAGED_LABEL_KEY: &str = "tsf.managed";

/// Docker network label declaring the verified egress policy (`provider_only`) (#12).
pub const TSF_EGRESS_POLICY_LABEL_KEY: &str = "tsf.egress_policy";

/// Required label value for restricted Stage B3 bootstrap provider-only egress networks (#12).
pub const TSF_EGRESS_POLICY_PROVIDER_ONLY: &str = "provider_only";

/// Docker network label declaring the strict provider egress allowlist (`chatgpt.com:443`) (#7).
pub const TSF_EGRESS_ALLOWLIST_LABEL_KEY: &str = "tsf.egress_allowlist";

/// Required label value for Stage B3 kernel-enforced `--internal` bootstrap egress networks (#7).
pub const TSF_EGRESS_ALLOWLIST_CHATGPT_443: &str = "chatgpt.com:443";

/// Listen port of the per-turn `BootstrapEgressProxySidecar` on `<internal_net>` (#7).
pub const BOOTSTRAP_EGRESS_PROXY_PORT: u16 = 8888;

/// Static proxy username paired with a per-turn 256-bit random secret (#7).
pub const BOOTSTRAP_EGRESS_PROXY_USER: &str = "tsf";

/// Strict allowlisted provider hostname for Stage B3 `BootstrapContainer` egress (#7).
pub const BOOTSTRAP_EGRESS_ALLOWED_HOST: &str = "chatgpt.com";

/// Strict allowlisted provider port for Stage B3 `BootstrapContainer` egress (#7).
pub const BOOTSTRAP_EGRESS_ALLOWED_PORT: u16 = 443;

/// Typed error returned by [`ensure_docker_bootstrap_egress_network_detailed`] distinguishing
/// pre-creation failures (safe terminal `Failed`) from post-creation verification failures
/// (MUST transition to `ApprovalExecutionOutcome::Uncertain`) (#14).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BootstrapEgressNetworkEnsureError {
    #[error("{0}")]
    PreCreation(String),
    #[error("created restricted bootstrap egress network '{network}', but post-creation verification failed: {reason}")]
    PostCreationVerification { network: String, reason: String },
}

/// Execute a synchronous subprocess with an explicit wall-clock deadline, isolating it in its own
/// Unix process group so timeout kills both the child AND any grandchild processes holding pipes
/// open, draining stdout and stderr concurrently without leaking blocking threads (#11).
pub fn run_command_with_timeout(
    program: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<std::process::Output, String> {
    use std::os::unix::process::CommandExt as _;
    const MAX_CAPTURE_BYTES: u64 = 1024 * 1024;
    let mut cmd = std::process::Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn `{}`: {e}", program.display()))?;
    let pgid = child.id() as libc::pid_t;

    let (stdout_tx, stdout_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(1);
    if let Some(mut out) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = out.by_ref().take(MAX_CAPTURE_BYTES).read_to_end(&mut buf);
            let _ = stdout_tx.send(buf);
        });
    } else {
        let _ = stdout_tx.send(Vec::new());
    }
    let (stderr_tx, stderr_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(1);
    if let Some(mut err) = child.stderr.take() {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err.by_ref().take(MAX_CAPTURE_BYTES).read_to_end(&mut buf);
            let _ = stderr_tx.send(buf);
        });
    } else {
        let _ = stderr_tx.send(Vec::new());
    }

    let kill_pgid = || {
        if pgid > 0 {
            // SAFETY: `pgid` was created as the child's own process group via `process_group(0)`,
            // so `killpg(pgid, SIGKILL)` strictly targets this subprocess tree.
            unsafe {
                libc::killpg(pgid, libc::SIGKILL);
            }
        }
    };
    let kill_pgid_and_reap = |child: &mut std::process::Child| {
        kill_pgid();
        let _ = child.kill();
        let _ = child.wait();
    };

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    kill_pgid_and_reap(&mut child);
                    return Err(format!(
                        "command `{}` timed out after {}ms (process group killed)",
                        program.display(),
                        timeout.as_millis()
                    ));
                }
                let sleep_for = deadline
                    .saturating_duration_since(now)
                    .min(Duration::from_millis(15));
                std::thread::sleep(sleep_for);
            }
            Err(e) => {
                kill_pgid_and_reap(&mut child);
                return Err(format!("wait failed for `{}`: {e}", program.display()));
            }
        }
    };

    // Round-5 #9: Bound waiting for stdout/stderr pipe EOF under the exact same `deadline`!
    // If a descendant kept stdout/stderr open after the direct child exited, kill the process
    // group (`killpg(pgid, SIGKILL)`) immediately on timeout instead of blocking past `deadline`.
    let stdout = match stdout_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(buf) => buf,
        Err(_) => {
            kill_pgid();
            return Err(format!(
                "command `{}` stdout pipe read timed out after {}ms (descendant held pipe open; process group killed)",
                program.display(),
                timeout.as_millis()
            ));
        }
    };
    let stderr = match stderr_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(buf) => buf,
        Err(_) => {
            kill_pgid();
            return Err(format!(
                "command `{}` stderr pipe read timed out after {}ms (descendant held pipe open; process group killed)",
                program.display(),
                timeout.as_millis()
            ));
        }
    };
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

fn is_docker_not_found_stderr(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("no such container")
        || lower.contains("no such network")
        || lower.contains("not found")
        || lower.contains("is already in progress")
}

/// Pure verifier evaluating `docker network inspect <name>` JSON output to confirm the network
/// is a genuine kernel-enforced `--internal` Docker bridge with `gateway_mode_ipv4=isolated`,
/// explicit TSF-managed `provider_only` + `chatgpt.com:443` egress policy metadata, and ZERO
/// unexpected attached containers (#7, #12).
pub fn evaluate_bootstrap_egress_network_inspect_json(
    network_name: &str,
    inspect_stdout: &str,
) -> Result<(), String> {
    evaluate_bootstrap_egress_network_inspect_json_with_allowed_containers(
        network_name,
        inspect_stdout,
        &[],
    )
}

/// Variant of [`evaluate_bootstrap_egress_network_inspect_json`] permitting only containers listed
/// in `allowed_container_names` to be attached to `network_name` (#7).
pub fn evaluate_bootstrap_egress_network_inspect_json_with_allowed_containers(
    network_name: &str,
    inspect_stdout: &str,
    allowed_container_names: &[&str],
) -> Result<(), String> {
    let net = network_name.trim();
    if !is_valid_bootstrap_egress_network(net) {
        return Err(format!(
            "BootstrapContainer requires a dedicated restricted egress_network ('{DEFAULT_BOOTSTRAP_EGRESS_NETWORK}', 'tsf-bootstrap-egress-<profile>', or 'tsf-bootstrap-turn-<id>'), rejecting '{network_name}'"
        ));
    }
    let parsed: Value = serde_json::from_str(inspect_stdout.trim()).map_err(|e| {
        format!("failed to parse `docker network inspect {net}` JSON output: {e}")
    })?;
    let entry = if let Some(arr) = parsed.as_array() {
        arr.first().ok_or_else(|| {
            format!("`docker network inspect {net}` returned an empty JSON array")
        })?
    } else if parsed.is_object() {
        &parsed
    } else {
        return Err(format!(
            "`docker network inspect {net}` returned unexpected JSON shape"
        ));
    };

    if let Some(actual_name) = entry.get("Name").and_then(Value::as_str)
        && actual_name != net
    {
        return Err(format!(
            "docker network inspect name mismatch: expected '{net}', got '{actual_name}'"
        ));
    }

    let driver = entry
        .get("Driver")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if driver != "bridge" {
        return Err(format!(
            "bootstrap egress network '{net}' must use Docker driver 'bridge', got '{driver}'"
        ));
    }
    let is_internal = entry
        .get("Internal")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !is_internal {
        return Err(format!(
            "bootstrap egress network '{net}' must be created with `--internal` (Internal=true) to block direct internet routing; refusing non-internal network"
        ));
    }
    let options = entry.get("Options").and_then(Value::as_object);
    let is_default_bridge = options
        .and_then(|opts| opts.get("com.docker.network.bridge.default_bridge"))
        .and_then(Value::as_str)
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    if is_default_bridge {
        return Err(format!(
            "bootstrap egress network '{net}' cannot be Docker's default unrestricted bridge"
        ));
    }
    let gateway_mode = options
        .and_then(|opts| opts.get(DOCKER_BRIDGE_GATEWAY_MODE_IPV4_OPT))
        .and_then(Value::as_str)
        .map(str::trim);
    if gateway_mode != Some(DOCKER_BRIDGE_GATEWAY_MODE_ISOLATED) {
        return Err(format!(
            "bootstrap egress network '{net}' must set option '{DOCKER_BRIDGE_GATEWAY_MODE_IPV4_OPT}={DOCKER_BRIDGE_GATEWAY_MODE_ISOLATED}' to block gateway/host service access, got {:?}",
            gateway_mode
        ));
    }

    let labels = entry.get("Labels").and_then(Value::as_object);
    let managed_ok = labels
        .and_then(|l| l.get(TSF_MANAGED_LABEL_KEY))
        .and_then(Value::as_str)
        .is_some_and(|v| v == "true");
    let policy_ok = labels
        .and_then(|l| l.get(TSF_EGRESS_POLICY_LABEL_KEY))
        .and_then(Value::as_str)
        .is_some_and(|v| v == TSF_EGRESS_POLICY_PROVIDER_ONLY);
    let allowlist_ok = labels
        .and_then(|l| l.get(TSF_EGRESS_ALLOWLIST_LABEL_KEY))
        .and_then(Value::as_str)
        .is_some_and(|v| v == TSF_EGRESS_ALLOWLIST_CHATGPT_443);
    if !managed_ok || !policy_ok || !allowlist_ok {
        return Err(format!(
            "bootstrap egress network '{net}' is not a verified TSF provider-only egress network \
             (missing required labels '{TSF_MANAGED_LABEL_KEY}=true', \
             '{TSF_EGRESS_POLICY_LABEL_KEY}={TSF_EGRESS_POLICY_PROVIDER_ONLY}', and \
             '{TSF_EGRESS_ALLOWLIST_LABEL_KEY}={TSF_EGRESS_ALLOWLIST_CHATGPT_443}'); \
             refusing generic/unlabeled bridge"
        ));
    }

    // Round-5 #12: Fail closed when `Containers` is missing or not a JSON object!
    let Some(containers) = entry.get("Containers").and_then(Value::as_object) else {
        return Err(format!(
            "bootstrap egress network '{net}' inspect JSON missing valid 'Containers' object (fail-closed)"
        ));
    };
    let mut unexpected = Vec::new();
    for (cid, meta) in containers {
        let cname = meta
            .get("Name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(cid.as_str());
        if !allowed_container_names.contains(&cname) {
            unexpected.push(cname.to_string());
        }
    }
    if !unexpected.is_empty() {
        unexpected.sort();
        return Err(format!(
            "bootstrap egress network '{net}' has unexpected attached container(s): {}",
            unexpected.join(", ")
        ));
    }

    Ok(())
}

/// Inspect `<network_name>` via `<docker_bin> network inspect` with bounded timeout and verify it
/// is a kernel-enforced `--internal` + `gateway_mode_ipv4=isolated` TSF-managed `provider_only`
/// (`chatgpt.com:443`) egress network with zero unexpected attached containers (#7, #11, #12).
pub fn verify_docker_bootstrap_egress_network(
    docker_bin: &Path,
    network_name: &str,
) -> Result<(), String> {
    verify_docker_bootstrap_egress_network_with_timeout(
        docker_bin,
        network_name,
        DEFAULT_SIDECAR_DOCKER_CMD_TIMEOUT,
    )
}

pub fn verify_docker_bootstrap_egress_network_with_timeout(
    docker_bin: &Path,
    network_name: &str,
    timeout: Duration,
) -> Result<(), String> {
    verify_docker_bootstrap_egress_network_with_allowed_containers_and_timeout(
        docker_bin,
        network_name,
        &[],
        timeout,
    )
}

/// Variant of [`verify_docker_bootstrap_egress_network_with_timeout`] permitting only containers
/// listed in `allowed_container_names` to be attached to `network_name` (Round-5 #12).
pub fn verify_docker_bootstrap_egress_network_with_allowed_containers_and_timeout(
    docker_bin: &Path,
    network_name: &str,
    allowed_container_names: &[&str],
    timeout: Duration,
) -> Result<(), String> {
    let net = network_name.trim();
    if !is_valid_bootstrap_egress_network(net) {
        return Err(format!(
            "BootstrapContainer requires a dedicated restricted egress_network ('{DEFAULT_BOOTSTRAP_EGRESS_NETWORK}', 'tsf-bootstrap-egress-<profile>', or 'tsf-bootstrap-turn-<id>'), rejecting '{network_name}'"
        ));
    }
    let out = run_command_with_timeout(docker_bin, &["network", "inspect", net], timeout)
        .map_err(|e| format!("failed to run `{} network inspect {net}`: {e}", docker_bin.display()))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "bootstrap egress network '{net}' is missing or could not be inspected (run Stage B1 host.verify_bootstrap_substrate to provision it): {}",
            stderr.trim()
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    evaluate_bootstrap_egress_network_inspect_json_with_allowed_containers(
        net,
        &stdout,
        allowed_container_names,
    )
}

/// Create and immediately verify a per-turn exclusive isolated Docker bridge network
/// (`tsf-bootstrap-turn-<short_turn_id>`, `--driver bridge --internal --opt
/// com.docker.network.bridge.gateway_mode_ipv4=isolated` + all 3 `tsf.*` labels) (#7, #11).
pub fn create_ephemeral_bootstrap_turn_network(
    docker_bin: &Path,
    turn_network: &str,
    session_id: &str,
    turn_id: &str,
    cmd_timeout: Duration,
) -> Result<(), SessionRuntimeError> {
    let net = turn_network.trim();
    if !net.starts_with(BOOTSTRAP_TURN_NETWORK_PREFIX) || !is_valid_bootstrap_egress_network(net) {
        return Err(SessionRuntimeError::Executor(format!(
            "invalid per-turn bootstrap network '{turn_network}'; expected '{BOOTSTRAP_TURN_NETWORK_PREFIX}<short_turn_id>'"
        )));
    }
    let gateway_opt =
        format!("{DOCKER_BRIDGE_GATEWAY_MODE_IPV4_OPT}={DOCKER_BRIDGE_GATEWAY_MODE_ISOLATED}");
    let lbl_managed = format!("{TSF_MANAGED_LABEL_KEY}=true");
    let lbl_policy = format!("{TSF_EGRESS_POLICY_LABEL_KEY}={TSF_EGRESS_POLICY_PROVIDER_ONLY}");
    let lbl_allowlist = format!("{TSF_EGRESS_ALLOWLIST_LABEL_KEY}={TSF_EGRESS_ALLOWLIST_CHATGPT_443}");
    let lbl_sid = format!("tsf.session_id={session_id}");
    let lbl_tid = format!("tsf.turn_id={turn_id}");

    let create_out = run_command_with_timeout(
        docker_bin,
        &[
            "network",
            "create",
            "--driver",
            "bridge",
            "--internal",
            "--opt",
            &gateway_opt,
            "--label",
            &lbl_managed,
            "--label",
            &lbl_policy,
            "--label",
            &lbl_allowlist,
            "--label",
            "tsf.role=bootstrap_turn_network",
            "--label",
            &lbl_sid,
            "--label",
            &lbl_tid,
            net,
        ],
        cmd_timeout,
    )
    .map_err(|e| {
        SessionRuntimeError::Executor(format!(
            "failed to create per-turn isolated bootstrap network '{net}': {e}"
        ))
    })?;
    if !create_out.status.success() {
        let stderr = String::from_utf8_lossy(&create_out.stderr);
        return Err(SessionRuntimeError::Executor(format!(
            "failed to create per-turn isolated bootstrap network '{net}': {}",
            stderr.trim()
        )));
    }

    if let Err(reason) =
        verify_docker_bootstrap_egress_network_with_timeout(docker_bin, net, cmd_timeout)
    {
        let _ = run_command_with_timeout(docker_bin, &["network", "rm", net], cmd_timeout);
        return Err(SessionRuntimeError::Executor(format!(
            "per-turn isolated bootstrap network '{net}' failed post-creation verification: {reason}"
        )));
    }
    Ok(())
}

/// Verify (or provision if absent) the kernel-enforced `--internal` + `gateway_mode_ipv4=isolated`
/// TSF-managed `provider_only` (`chatgpt.com:443`) bootstrap egress network, distinguishing
/// pre-creation failures (safe terminal `Failed`) from ambiguous creation/timeout or
/// post-creation verification failures (MUST transition to `ApprovalExecutionOutcome::Uncertain`)
/// (#7, #11, #14, Round-6 P2 #9).
pub fn ensure_docker_bootstrap_egress_network_detailed(
    docker_bin: &Path,
    network_name: &str,
) -> Result<bool, BootstrapEgressNetworkEnsureError> {
    ensure_docker_bootstrap_egress_network_detailed_with_timeout(
        docker_bin,
        network_name,
        DEFAULT_SIDECAR_DOCKER_CMD_TIMEOUT,
    )
}

/// Timeout-parameterized variant of [`ensure_docker_bootstrap_egress_network_detailed`] for
/// deterministic testing of ambiguous `docker network create` timeouts (Round-6 P2 #9).
pub fn ensure_docker_bootstrap_egress_network_detailed_with_timeout(
    docker_bin: &Path,
    network_name: &str,
    timeout: Duration,
) -> Result<bool, BootstrapEgressNetworkEnsureError> {
    let net = network_name.trim();
    if !is_valid_bootstrap_egress_network(net) {
        return Err(BootstrapEgressNetworkEnsureError::PreCreation(format!(
            "invalid bootstrap egress_network '{network_name}'; expected '{DEFAULT_BOOTSTRAP_EGRESS_NETWORK}' or 'tsf-bootstrap-egress-<profile>'"
        )));
    }
    let inspect = run_command_with_timeout(docker_bin, &["network", "inspect", net], timeout)
        .map_err(|e| {
            BootstrapEgressNetworkEnsureError::PreCreation(format!(
                "failed to run `{} network inspect {net}`: {e}",
                docker_bin.display()
            ))
        })?;
    if inspect.status.success() {
        let stdout = String::from_utf8_lossy(&inspect.stdout);
        evaluate_bootstrap_egress_network_inspect_json(net, &stdout)
            .map_err(BootstrapEgressNetworkEnsureError::PreCreation)?;
        return Ok(false);
    }

    let gateway_opt =
        format!("{DOCKER_BRIDGE_GATEWAY_MODE_IPV4_OPT}={DOCKER_BRIDGE_GATEWAY_MODE_ISOLATED}");
    let lbl_managed = format!("{TSF_MANAGED_LABEL_KEY}=true");
    let lbl_policy = format!("{TSF_EGRESS_POLICY_LABEL_KEY}={TSF_EGRESS_POLICY_PROVIDER_ONLY}");
    let lbl_allowlist = format!("{TSF_EGRESS_ALLOWLIST_LABEL_KEY}={TSF_EGRESS_ALLOWLIST_CHATGPT_443}");
    let create = match run_command_with_timeout(
        docker_bin,
        &[
            "network",
            "create",
            "--driver",
            "bridge",
            "--internal",
            "--opt",
            &gateway_opt,
            "--label",
            &lbl_managed,
            "--label",
            &lbl_policy,
            "--label",
            &lbl_allowlist,
            net,
        ],
        timeout,
    ) {
        Ok(out) => out,
        Err(e) => {
            // Pure spawn errors (docker binary missing / not executable) never reached the daemon.
            if e.starts_with("failed to spawn `") {
                return Err(BootstrapEgressNetworkEnsureError::PreCreation(format!(
                    "failed to create restricted bootstrap egress network '{net}': {e}"
                )));
            }
            // Round-6 P2 #9: Timeout or pipe-read error after spawning `docker network create`
            // is ambiguous because the daemon may have created or partially created the network!
            let post_probe = run_command_with_timeout(
                docker_bin,
                &["network", "inspect", net],
                timeout.min(Duration::from_secs(5)),
            );
            let probe_note = match post_probe {
                Ok(out) if out.status.success() => {
                    "post-timeout inspect shows network now exists".to_string()
                }
                Ok(out) => format!(
                    "post-timeout inspect exited {} ({})",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
                Err(pe) => format!("post-timeout inspect also failed ({pe})"),
            };
            return Err(BootstrapEgressNetworkEnsureError::PostCreationVerification {
                network: net.to_string(),
                reason: format!(
                    "ambiguous `docker network create` failure ({e}); {probe_note}"
                ),
            });
        }
    };
    if !create.status.success() {
        let stderr = String::from_utf8_lossy(&create.stderr).trim().to_string();
        // Round-6 P2 #9: Inspect post-failure state before declaring terminal `PreCreation`;
        // if the network exists or inspect is ambiguous, classify as `PostCreationVerification`
        // so Stage B1 enters `Uncertain` instead of terminal `Failed`!
        let post_probe = run_command_with_timeout(
            docker_bin,
            &["network", "inspect", net],
            timeout.min(Duration::from_secs(5)),
        );
        match post_probe {
            Ok(out) if !out.status.success() => {
                let inspect_err = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
                if inspect_err.contains("no such network") || inspect_err.contains("not found") {
                    return Err(BootstrapEgressNetworkEnsureError::PreCreation(format!(
                        "failed to create restricted bootstrap egress network '{net}': {stderr}"
                    )));
                }
                return Err(BootstrapEgressNetworkEnsureError::PostCreationVerification {
                    network: net.to_string(),
                    reason: format!(
                        "`docker network create` failed ({stderr}) and post-failure inspect was ambiguous ({})",
                        String::from_utf8_lossy(&out.stderr).trim()
                    ),
                });
            }
            Ok(_out_exists) => {
                return Err(BootstrapEgressNetworkEnsureError::PostCreationVerification {
                    network: net.to_string(),
                    reason: format!(
                        "`docker network create` exited non-zero ({stderr}), yet network '{net}' now exists"
                    ),
                });
            }
            Err(pe) => {
                return Err(BootstrapEgressNetworkEnsureError::PostCreationVerification {
                    network: net.to_string(),
                    reason: format!(
                        "`docker network create` failed ({stderr}) and post-failure inspect failed ({pe})"
                    ),
                });
            }
        }
    }

    verify_docker_bootstrap_egress_network(docker_bin, net).map_err(|reason| {
        BootstrapEgressNetworkEnsureError::PostCreationVerification {
            network: net.to_string(),
            reason,
        }
    })?;
    Ok(true)
}

/// Verify (or provision if absent) the kernel-enforced `--internal` TSF-managed `provider_only`
/// (`chatgpt.com:443`) bootstrap egress network (#7, #12).
///
/// - If `<network_name>` already exists and passes policy verification -> returns `Ok(false)`.
/// - If `<network_name>` already exists WITHOUT `Internal: true` or the required TSF egress
///   policy/allowlist labels -> fails closed with `Err(...)`.
/// - If `<network_name>` does not exist yet -> creates it with `--driver bridge --internal`,
///   `tsf.managed=true`, `tsf.egress_policy=provider_only`, and
///   `tsf.egress_allowlist=chatgpt.com:443`, then re-verifies and returns `Ok(true)`.
pub fn ensure_docker_bootstrap_egress_network(
    docker_bin: &Path,
    network_name: &str,
) -> Result<bool, String> {
    ensure_docker_bootstrap_egress_network_detailed(docker_bin, network_name)
        .map_err(|e| e.to_string())
}

/// Pure-Rust validator for the Stage B3 strict `CONNECT`-only HTTPS egress proxy (#7).
///
/// Permits ONLY:
/// - `auth_ok == true` (verified 256-bit `Proxy-Authorization` secret),
/// - exact HTTP method `"CONNECT"`,
/// - exact `authority` matching `chatgpt.com:443` (case-insensitive hostname, exact port `443`).
///
/// Rejects ALL other methods (`GET`, `POST`, etc.), hosts, ports, IPv4/IPv6 literals,
/// userinfo/paths/control characters, and unauthenticated requests with a `403 Forbidden` error.
pub fn validate_egress_proxy_connect_target(
    method: &str,
    authority: &str,
    auth_ok: bool,
) -> Result<(String, u16), String> {
    if !auth_ok {
        return Err("403 Forbidden: invalid or missing Proxy-Authorization".into());
    }
    if method != "CONNECT" {
        return Err(format!(
            "403 Forbidden: HTTP method '{method}' is not allowed (strict CONNECT-only egress proxy)"
        ));
    }
    if authority.is_empty()
        || authority.chars().any(|c| c.is_control() || c.is_whitespace())
        || authority.contains('/')
        || authority.contains('@')
        || authority.contains('[')
        || authority.contains(']')
    {
        return Err(format!(
            "403 Forbidden: invalid CONNECT authority '{authority}'"
        ));
    }
    let Some((host, port_str)) = authority.split_once(':') else {
        return Err(format!(
            "403 Forbidden: CONNECT authority '{authority}' must include explicit port"
        ));
    };
    if port_str.contains(':') || host.is_empty() || port_str.is_empty() {
        return Err(format!(
            "403 Forbidden: malformed CONNECT authority '{authority}'"
        ));
    }
    if host.parse::<IpAddr>().is_ok() {
        return Err(format!(
            "403 Forbidden: IP literal '{host}' is disallowed; only {BOOTSTRAP_EGRESS_ALLOWED_HOST}:{BOOTSTRAP_EGRESS_ALLOWED_PORT} is permitted"
        ));
    }
    let port: u16 = port_str.parse().map_err(|_| {
        format!("403 Forbidden: invalid CONNECT port '{port_str}' in '{authority}'")
    })?;
    if !host.eq_ignore_ascii_case(BOOTSTRAP_EGRESS_ALLOWED_HOST)
        || port != BOOTSTRAP_EGRESS_ALLOWED_PORT
    {
        return Err(format!(
            "403 Forbidden: target '{host}:{port}' is not on the strict egress allowlist ({BOOTSTRAP_EGRESS_ALLOWED_HOST}:{BOOTSTRAP_EGRESS_ALLOWED_PORT})"
        ));
    }
    Ok((
        BOOTSTRAP_EGRESS_ALLOWED_HOST.to_string(),
        BOOTSTRAP_EGRESS_ALLOWED_PORT,
    ))
}

/// Return `true` iff a DNS-resolved IP address is a globally routable public address
/// (rejecting loopback, RFC 1918 private, link-local, CGNAT, ULA, multicast, unspecified,
/// documentation, and IPv4-mapped non-public addresses) (#7).
pub fn is_allowed_egress_resolved_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            let is_cgnat = a == 100 && (64..=127).contains(&b);
            let is_doc = (a == 192 && b == 0 && c == 2)
                || (a == 198 && b == 51 && c == 100)
                || (a == 203 && b == 0 && c == 113);
            let is_benchmark = a == 198 && (b == 18 || b == 19);
            let is_reserved_high = a >= 240;
            let is_this_net = a == 0;
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
                || is_cgnat
                || is_doc
                || is_benchmark
                || is_reserved_high
                || is_this_net)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_allowed_egress_resolved_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            let is_doc = seg0 == 0x2001 && v6.segments()[1] == 0x0db8;
            !(v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || is_unique_local
                || is_link_local
                || is_doc)
        }
    }
}

/// Self-contained strict `CONNECT chatgpt.com:443`-only HTTPS proxy executed inside the per-turn
/// dual-homed `BootstrapEgressProxySidecar` container via `python3 -u -c` (ZERO host mounts, ZERO
/// host loopback access!) (Spec §§1.4 & 5.3, Round-7 P1 #2).
pub const BOOTSTRAP_EGRESS_PROXY_PYTHON_SCRIPT: &str = r#"
import base64
import hmac
import ipaddress
import os
import socket
import threading

ALLOWED_HOST = os.environ.get("TSF_PROXY_ALLOWED_HOST", "chatgpt.com").strip().lower()
ALLOWED_PORT = int(os.environ.get("TSF_PROXY_ALLOWED_PORT", "443"))
LISTEN_PORT = int(os.environ.get("TSF_PROXY_PORT", "8888"))
AUTH_USER = os.environ["TSF_PROXY_AUTH_USER"]
AUTH_TOKEN = os.environ["TSF_PROXY_AUTH_TOKEN"]
EXPECTED_B64 = base64.b64encode(f"{AUTH_USER}:{AUTH_TOKEN}".encode("utf-8")).decode("ascii")
FORBIDDEN = b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"

def ip_allowed(raw_ip):
    ip = ipaddress.ip_address(raw_ip)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )

def pump(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

def handle(client):
    upstream = None
    try:
        client.settimeout(15.0)
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 8192:
            chunk = client.recv(4096)
            if not chunk:
                return
            buf += chunk
        if b"\r\n\r\n" not in buf:
            client.sendall(FORBIDDEN)
            return
        head = buf.split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="strict")
        lines = head.split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3 or parts[0] != "CONNECT" or parts[2] not in ("HTTP/1.1", "HTTP/1.0"):
            client.sendall(FORBIDDEN)
            return
        auth_ok = False
        for hdr in lines[1:]:
            if ":" in hdr:
                k, v = hdr.split(":", 1)
                if k.strip().lower() == "proxy-authorization":
                    val = v.strip()
                    if val.startswith("Basic "):
                        auth_ok = hmac.compare_digest(val[6:].strip(), EXPECTED_B64)
        if not auth_ok:
            client.sendall(FORBIDDEN)
            return
        authority = parts[1]
        if any(ch in authority for ch in ("/", "@", "[", "]", " ", "\t")) or authority.count(":") != 1:
            client.sendall(FORBIDDEN)
            return
        host, port_s = authority.split(":", 1)
        try:
            ipaddress.ip_address(host)
            client.sendall(FORBIDDEN)
            return
        except ValueError:
            pass
        if host.lower() != ALLOWED_HOST or not port_s.isdigit() or int(port_s) != ALLOWED_PORT:
            client.sendall(FORBIDDEN)
            return
        infos = socket.getaddrinfo(ALLOWED_HOST, ALLOWED_PORT, type=socket.SOCK_STREAM)
        safe_targets = []
        for family, socktype, proto, _, sockaddr in infos:
            if ip_allowed(sockaddr[0]):
                safe_targets.append((family, socktype, proto, sockaddr))
        if not safe_targets:
            client.sendall(FORBIDDEN)
            return
        for family, socktype, proto, sockaddr in safe_targets:
            try:
                s = socket.socket(family, socktype, proto)
                s.settimeout(15.0)
                s.connect(sockaddr)
                upstream = s
                break
            except OSError:
                try:
                    s.close()
                except OSError:
                    pass
        if upstream is None:
            client.sendall(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            return
        client.settimeout(None)
        upstream.settimeout(None)
        client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        t1 = threading.Thread(target=pump, args=(client, upstream), daemon=True)
        t2 = threading.Thread(target=pump, args=(upstream, client), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
    except Exception:
        try:
            client.sendall(FORBIDDEN)
        except OSError:
            pass
    finally:
        if upstream is not None:
            try:
                upstream.close()
            except OSError:
                pass
        try:
            client.close()
        except OSError:
            pass

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", LISTEN_PORT))
srv.listen(64)
while True:
    conn, _ = srv.accept()
    threading.Thread(target=handle, args=(conn,), daemon=True).start()
"#;

/// Endpoint metadata for a live per-turn [`BootstrapEgressProxySidecar`] (#7).
#[derive(Clone, PartialEq, Eq)]
pub struct BootstrapEgressProxyEndpoint {
    pub container_name: String,
    pub internal_network: String,
    pub proxy_ip: String,
    pub proxy_port: u16,
    pub proxy_token: Zeroizing<String>,
}

impl std::fmt::Debug for BootstrapEgressProxyEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BootstrapEgressProxyEndpoint")
            .field("container_name", &self.container_name)
            .field("internal_network", &self.internal_network)
            .field("proxy_ip", &self.proxy_ip)
            .field("proxy_port", &self.proxy_port)
            .field("proxy_token", &"[REDACTED]")
            .finish()
    }
}

impl BootstrapEgressProxyEndpoint {
    /// Return the authenticated proxy URL `http://tsf:<token>@<proxy_ip>:<proxy_port>`.
    pub fn proxy_url(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "http://{BOOTSTRAP_EGRESS_PROXY_USER}:{}@{}:{}",
            self.proxy_token.as_str(),
            self.proxy_ip,
            self.proxy_port
        ))
    }
}

fn generate_256bit_hex_secret() -> Result<Zeroizing<String>, SessionRuntimeError> {
    let mut bytes = [0u8; 32];
    SystemRandom::new().fill(&mut bytes).map_err(|_| {
        SessionRuntimeError::Executor("failed to generate 256-bit egress proxy secret".into())
    })?;
    let mut hex = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(Zeroizing::new(hex))
}

/// Build the hardened `docker run -d` argv for a per-turn dual-homed
/// [`BootstrapEgressProxySidecar`] using the exact same digest-pinned B1 bootstrap image,
/// `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--user 65534:65534`,
/// ZERO host mounts, and ZERO `--add-host` host loopback access (Spec §§1.4 & 5.3, Round-7 P1 #2).
#[allow(clippy::too_many_arguments)]
pub fn build_egress_proxy_sidecar_run_args(
    proxy_container_name: &str,
    pinned_image: &str,
    internal_network: &str,
    owner_workflow_id: &str,
    session_id: &str,
    turn_id: &str,
    run_id: &RunId,
    proxy_env_file: &Path,
) -> Result<Vec<String>, SessionRuntimeError> {
    if !is_digest_pinned_image(pinned_image) {
        return Err(SessionRuntimeError::Executor(format!(
            "BootstrapEgressProxySidecar requires a digest-pinned image reference (@sha256:<64-hex>), got '{pinned_image}'"
        )));
    }
    if !is_valid_bootstrap_egress_network(internal_network) {
        return Err(SessionRuntimeError::Executor(format!(
            "BootstrapEgressProxySidecar requires a dedicated restricted internal egress_network, rejecting '{internal_network}'"
        )));
    }
    Ok(vec![
        "run".to_string(),
        "-d".to_string(),
        "--rm".to_string(),
        "--init".to_string(),
        "--name".to_string(),
        proxy_container_name.to_string(),
        "--label".to_string(),
        TSF_MANAGED_LABEL.to_string(),
        "--label".to_string(),
        format!("tsf.run_id={run_id}"),
        "--label".to_string(),
        format!("{DOCKER_LABEL_OWNER_WORKFLOW_ID}={owner_workflow_id}"),
        "--label".to_string(),
        format!("{DOCKER_LABEL_RUN_KIND}={RUN_KIND_SESSION_TURN}"),
        "--label".to_string(),
        format!("tsf.session_id={session_id}"),
        "--label".to_string(),
        format!("tsf.turn_id={turn_id}"),
        "--label".to_string(),
        "tsf.role=bootstrap_egress_proxy".to_string(),
        "--read-only".to_string(),
        "--cap-drop=ALL".to_string(),
        "--security-opt=no-new-privileges:true".to_string(),
        "--user".to_string(),
        "65534:65534".to_string(),
        "--memory=256m".to_string(),
        "--memory-swap=256m".to_string(),
        "--cpus=1".to_string(),
        "--pids-limit=64".to_string(),
        "--tmpfs".to_string(),
        "/tmp:rw,noexec,nosuid,size=16m".to_string(),
        format!("--network={internal_network}"),
        "--env-file".to_string(),
        proxy_env_file.display().to_string(),
        pinned_image.to_string(),
        "python3".to_string(),
        "-u".to_string(),
        "-c".to_string(),
        BOOTSTRAP_EGRESS_PROXY_PYTHON_SCRIPT.to_string(),
    ])
}

/// RAII guard for a per-turn dual-homed strict `CONNECT chatgpt.com:443`-only HTTPS proxy sidecar
/// bridging an exclusive per-turn `--internal` (`gateway_mode_ipv4=isolated`) Docker network to
/// `bridge` (#7, #10, #11, #12).
///
/// Constructed BEFORE running `docker network create` / `docker run -d` so EVEN IF startup times
/// out ambiguously after Docker created the container or network, `Drop` ALWAYS runs
/// `docker rm -f <proxy_name>` first and then `docker network rm <turn_net>`, retrying on failure!
pub struct BootstrapEgressProxySidecar {
    docker_bin: PathBuf,
    endpoint: BootstrapEgressProxyEndpoint,
    ephemeral_turn_network: Option<String>,
    cmd_timeout: Duration,
    network_possibly_created: AtomicBool,
    container_possibly_created: AtomicBool,
    container_removed: AtomicBool,
    network_removed: AtomicBool,
    cleaned_up: AtomicBool,
}

impl BootstrapEgressProxySidecar {
    /// Start a hardened per-turn egress proxy sidecar attached to `internal_network`
    /// and `bridge`, using [`DEFAULT_SIDECAR_DOCKER_CMD_TIMEOUT`] per Docker subprocess (#7, #11).
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        docker_bin: &Path,
        scratch_root: Option<&Path>,
        pinned_image: &str,
        internal_network: &str,
        container_base_name: &str,
        owner_workflow_id: &str,
        session_id: &str,
        turn_id: &str,
    ) -> Result<Self, SessionRuntimeError> {
        Self::start_inner(
            docker_bin,
            scratch_root,
            pinned_image,
            internal_network,
            None,
            container_base_name,
            owner_workflow_id,
            session_id,
            turn_id,
            DEFAULT_SIDECAR_DOCKER_CMD_TIMEOUT,
        )
    }

    /// Start a hardened per-turn egress proxy sidecar with an explicit per-command subprocess
    /// timeout (#11).
    #[allow(clippy::too_many_arguments)]
    pub fn start_with_timeout(
        docker_bin: &Path,
        scratch_root: Option<&Path>,
        pinned_image: &str,
        internal_network: &str,
        container_base_name: &str,
        owner_workflow_id: &str,
        session_id: &str,
        turn_id: &str,
        cmd_timeout: Duration,
    ) -> Result<Self, SessionRuntimeError> {
        Self::start_inner(
            docker_bin,
            scratch_root,
            pinned_image,
            internal_network,
            None,
            container_base_name,
            owner_workflow_id,
            session_id,
            turn_id,
            cmd_timeout,
        )
    }

    /// Create an exclusive per-turn isolated Docker network (`tsf-bootstrap-turn-<short_turn_id>`,
    /// `--internal` + `gateway_mode_ipv4=isolated`) AND launch the per-turn egress proxy sidecar
    /// attached exclusively to that network + `bridge`, with bounded per-subprocess timeouts and
    /// deterministic RAII cleanup of both container and network (strictly `CONNECT chatgpt.com:443`
    /// ONLY — zero host loopback access!) (#7, #10, #11, #12, Round-7 P1 #2).
    #[allow(clippy::too_many_arguments)]
    pub fn start_for_turn_with_timeout(
        docker_bin: &Path,
        scratch_root: Option<&Path>,
        pinned_image: &str,
        container_base_name: &str,
        owner_workflow_id: &str,
        session_id: &str,
        turn_id: &str,
        cmd_timeout: Duration,
    ) -> Result<Self, SessionRuntimeError> {
        let turn_net = format_bootstrap_turn_network_name(turn_id);
        Self::start_inner(
            docker_bin,
            scratch_root,
            pinned_image,
            &turn_net,
            Some(turn_net.clone()),
            container_base_name,
            owner_workflow_id,
            session_id,
            turn_id,
            cmd_timeout,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_inner(
        docker_bin: &Path,
        scratch_root: Option<&Path>,
        pinned_image: &str,
        internal_network: &str,
        ephemeral_turn_network: Option<String>,
        container_base_name: &str,
        owner_workflow_id: &str,
        session_id: &str,
        turn_id: &str,
        cmd_timeout: Duration,
    ) -> Result<Self, SessionRuntimeError> {
        let proxy_token = generate_256bit_hex_secret()?;
        let proxy_name = format!("{container_base_name}-egress-proxy");
        let run_id = parse_tsf_runner_name(container_base_name).unwrap_or_else(|| {
            RunId::from_parts(
                current_unix_ms().max(0) as u64,
                u128::from(rand_u16_nonce()),
            )
        });

        // Round-5 #10: Construct RAII guard with planned `proxy_name` AND `ephemeral_turn_network`
        // BEFORE invoking `docker network create` or `docker run -d` so EVEN IF either Docker CLI
        // call times out ambiguously after Docker already created the resource, `Drop` ALWAYS runs
        // `docker rm -f <proxy_name>` first and then `docker network rm <turn_net>`!
        let mut guard = Self {
            docker_bin: docker_bin.to_path_buf(),
            endpoint: BootstrapEgressProxyEndpoint {
                container_name: proxy_name.clone(),
                internal_network: internal_network.to_string(),
                proxy_ip: String::new(),
                proxy_port: BOOTSTRAP_EGRESS_PROXY_PORT,
                proxy_token: proxy_token.clone(),
            },
            ephemeral_turn_network: ephemeral_turn_network.clone(),
            cmd_timeout,
            network_possibly_created: AtomicBool::new(false),
            container_possibly_created: AtomicBool::new(false),
            container_removed: AtomicBool::new(false),
            network_removed: AtomicBool::new(false),
            cleaned_up: AtomicBool::new(false),
        };

        if let Some(ref turn_net) = ephemeral_turn_network {
            guard.network_possibly_created.store(true, Ordering::SeqCst);
            create_ephemeral_bootstrap_turn_network(
                docker_bin,
                turn_net,
                session_id,
                turn_id,
                cmd_timeout,
            )?;
        }

        // Round-5 #11: Create exclusive 0700 dir + 0600 `O_CREAT | O_EXCL | O_NOFOLLOW | O_RDWR`
        // env-file with RAII cleanup guards installed BEFORE writing any secret bytes!
        let env_base = match scratch_root {
            Some(r) => r.to_path_buf(),
            None => std::env::temp_dir().join("tsf-session-turns"),
        };
        fs::create_dir_all(&env_base).map_err(|e| {
            SessionRuntimeError::Executor(format!(
                "create bootstrap proxy env base dir '{}': {e}",
                env_base.display()
            ))
        })?;
        let _ = fs::set_permissions(&env_base, fs::Permissions::from_mode(0o700));
        let env_base_meta = fs::symlink_metadata(&env_base).map_err(|e| {
            SessionRuntimeError::Executor(format!(
                "inspect bootstrap proxy env base dir '{}': {e}",
                env_base.display()
            ))
        })?;
        if env_base_meta.file_type().is_symlink() || !env_base_meta.file_type().is_dir() {
            return Err(SessionRuntimeError::Executor(format!(
                "refusing bootstrap proxy env base dir '{}': symlink or non-directory",
                env_base.display()
            )));
        }

        let env_dir = env_base.join(format!(
            "bootstrap-proxy-env-{}-{}-{}-{}",
            sanitize_path_segment(session_id),
            sanitize_path_segment(turn_id),
            std::process::id(),
            rand_u16_nonce(),
        ));
        let mut dir_builder = fs::DirBuilder::new();
        dir_builder.mode(0o700);
        dir_builder.create(&env_dir).map_err(|e| {
            SessionRuntimeError::Executor(format!(
                "create exclusive bootstrap proxy env dir '{}': {e}",
                env_dir.display()
            ))
        })?;
        let _ = fs::set_permissions(&env_dir, fs::Permissions::from_mode(0o700));
        // Install dir cleanup guard IMMEDIATELY after dir creation (BEFORE writing secret bytes!).
        struct ProxyEnvDirOnlyGuard {
            env_dir: PathBuf,
        }
        impl Drop for ProxyEnvDirOnlyGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.env_dir);
            }
        }
        let _proxy_env_dir_guard = ProxyEnvDirOnlyGuard {
            env_dir: env_dir.clone(),
        };

        let env_contents = Zeroizing::new(format!(
            "TSF_PROXY_AUTH_USER={BOOTSTRAP_EGRESS_PROXY_USER}\n\
             TSF_PROXY_AUTH_TOKEN={}\n\
             TSF_PROXY_PORT={BOOTSTRAP_EGRESS_PROXY_PORT}\n\
             TSF_PROXY_ALLOWED_HOST={BOOTSTRAP_EGRESS_ALLOWED_HOST}\n\
             TSF_PROXY_ALLOWED_PORT={BOOTSTRAP_EGRESS_ALLOWED_PORT}\n",
            proxy_token.as_str()
        ));
        let proxy_env_guard = create_exclusive_ephemeral_secret_file_with_writer(
            &env_dir,
            "proxy.env",
            |f| f.write_all(env_contents.as_bytes()),
        )?;

        let run_args = build_egress_proxy_sidecar_run_args(
            &proxy_name,
            pinned_image,
            internal_network,
            owner_workflow_id,
            session_id,
            turn_id,
            &run_id,
            proxy_env_guard.path(),
        )?;
        let run_arg_refs: Vec<&str> = run_args.iter().map(String::as_str).collect();
        // Round-5 #10: Mark container as possibly created BEFORE calling `docker run -d` so an
        // ambiguous timeout still triggers `docker rm -f <proxy_name>` before `docker network rm`!
        guard.container_possibly_created.store(true, Ordering::SeqCst);
        let run_out = run_command_with_timeout(docker_bin, &run_arg_refs, cmd_timeout).map_err(
            |e| {
                SessionRuntimeError::Executor(format!(
                    "failed to launch bootstrap egress proxy sidecar '{proxy_name}': {e}"
                ))
            },
        )?;
        if !run_out.status.success() {
            let stderr = String::from_utf8_lossy(&run_out.stderr);
            return Err(SessionRuntimeError::Executor(format!(
                "bootstrap egress proxy sidecar '{proxy_name}' failed to start: {}",
                stderr.trim()
            )));
        }

        // Attach the sidecar's second NIC to `bridge` ONLY so it can open allowlisted
        // `chatgpt.com:443` outbound tunnels while the BootstrapContainer stays strictly
        // isolated on the exclusive per-turn `--internal` network.
        let connect_out = run_command_with_timeout(
            docker_bin,
            &["network", "connect", "bridge", &proxy_name],
            cmd_timeout,
        )
        .map_err(|e| {
            SessionRuntimeError::Executor(format!(
                "failed to attach bootstrap egress proxy '{proxy_name}' to bridge: {e}"
            ))
        })?;
        if !connect_out.status.success() {
            let stderr = String::from_utf8_lossy(&connect_out.stderr);
            return Err(SessionRuntimeError::Executor(format!(
                "failed to attach bootstrap egress proxy '{proxy_name}' to bridge: {}",
                stderr.trim()
            )));
        }

        let inspect_fmt = format!(
            "{{{{with index .NetworkSettings.Networks \"{internal_network}\"}}}}{{{{.IPAddress}}}}{{{{end}}}}"
        );
        let inspect_out = run_command_with_timeout(
            docker_bin,
            &["inspect", "--format", &inspect_fmt, &proxy_name],
            cmd_timeout,
        )
        .map_err(|e| {
            SessionRuntimeError::Executor(format!(
                "failed to inspect bootstrap egress proxy '{proxy_name}' IP on '{internal_network}': {e}"
            ))
        })?;
        if !inspect_out.status.success() {
            let stderr = String::from_utf8_lossy(&inspect_out.stderr);
            return Err(SessionRuntimeError::Executor(format!(
                "failed to inspect bootstrap egress proxy '{proxy_name}' IP on '{internal_network}': {}",
                stderr.trim()
            )));
        }
        let ip_raw = String::from_utf8_lossy(&inspect_out.stdout)
            .trim()
            .to_string();
        if ip_raw.parse::<IpAddr>().is_err() {
            return Err(SessionRuntimeError::Executor(format!(
                "bootstrap egress proxy '{proxy_name}' reported invalid internal IP '{ip_raw}' on '{internal_network}'"
            )));
        }

        // Round-5 #12: Re-verify per-turn network membership AFTER sidecar startup and BEFORE
        // staging credentials or launching `BootstrapContainer`, permitting ONLY `proxy_name`!
        verify_docker_bootstrap_egress_network_with_allowed_containers_and_timeout(
            docker_bin,
            internal_network,
            &[proxy_name.as_str()],
            cmd_timeout,
        )
        .map_err(|reason| {
            SessionRuntimeError::Executor(format!(
                "post-sidecar network membership check failed for '{internal_network}': {reason}"
            ))
        })?;

        guard.endpoint.proxy_ip = ip_raw;
        Ok(guard)
    }

    pub fn endpoint(&self) -> &BootstrapEgressProxyEndpoint {
        &self.endpoint
    }

    pub fn container_name(&self) -> &str {
        &self.endpoint.container_name
    }

    pub fn ephemeral_turn_network(&self) -> Option<&str> {
        self.ephemeral_turn_network.as_deref()
    }

    /// Return `true` iff every resource owned by this guard (sidecar container AND per-turn
    /// isolated network, when present) has been confirmed removed (#11).
    pub fn is_cleaned_up(&self) -> bool {
        self.cleaned_up.load(Ordering::SeqCst)
    }

    /// Deterministically force-remove the per-turn egress proxy sidecar (`docker rm -f`) AND its
    /// exclusive per-turn isolated network (`docker network rm`), with bounded subprocess
    /// timeouts. Only marks `cleaned_up = true` when BOTH removals succeed (or report not-found),
    /// allowing transient failures to be retried on a subsequent call or `Drop` (#7, #10, #11).
    pub fn cleanup(&self) -> bool {
        self.cleanup_with_timeout(self.cmd_timeout)
    }

    pub fn cleanup_with_timeout(&self, timeout: Duration) -> bool {
        if self.cleaned_up.load(Ordering::SeqCst) {
            return true;
        }
        let container_ok = if !self.container_possibly_created.load(Ordering::SeqCst)
            || self.container_removed.load(Ordering::SeqCst)
        {
            true
        } else {
            match run_command_with_timeout(
                &self.docker_bin,
                &["rm", "-f", &self.endpoint.container_name],
                timeout,
            ) {
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    if out.status.success() || is_docker_not_found_stderr(&stderr) {
                        self.container_removed.store(true, Ordering::SeqCst);
                        true
                    } else {
                        false
                    }
                }
                Err(_) => false,
            }
        };

        let network_ok = match self.ephemeral_turn_network.as_deref() {
            None => true,
            Some(_)
                if !self.network_possibly_created.load(Ordering::SeqCst)
                    || self.network_removed.load(Ordering::SeqCst) =>
            {
                true
            }
            Some(turn_net) if container_ok => {
                match run_command_with_timeout(
                    &self.docker_bin,
                    &["network", "rm", turn_net],
                    timeout,
                ) {
                    Ok(out) => {
                        let stderr = String::from_utf8_lossy(&out.stderr);
                        if out.status.success() || is_docker_not_found_stderr(&stderr) {
                            self.network_removed.store(true, Ordering::SeqCst);
                            true
                        } else {
                            false
                        }
                    }
                    Err(_) => false,
                }
            }
            Some(_) => false,
        };

        if container_ok && network_ok {
            self.cleaned_up.store(true, Ordering::SeqCst);
            true
        } else {
            false
        }
    }
}

impl Drop for BootstrapEgressProxySidecar {
    fn drop(&mut self) {
        if !self.cleanup() {
            let _ = self.cleanup();
        }
    }
}

/// Return the container-visible vendor CLI state directory where `DisposableRunner` mounts the
/// ephemeral per-turn continuation directory.
pub const fn vendor_continuation_container_dir(kind: InteractiveCliAdapterKind) -> &'static str {
    match kind {
        InteractiveCliAdapterKind::CodexAppServer
        | InteractiveCliAdapterKind::CodexExecFallback => "/home/runner/.codex/sessions",
        InteractiveCliAdapterKind::AgyStreamJson => {
            "/home/runner/.gemini/antigravity-cli/conversations"
        }
        InteractiveCliAdapterKind::ClaudeStreamJson => "/home/runner/.claude/projects",
    }
}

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

    #[error("harness '{harness}' is not allowed for profile '{profile:?}': {reason}")]
    HarnessNotAllowed {
        profile: SessionProfile,
        harness: String,
        reason: String,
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

    #[error("stale execution plan for platform '{platform_id}': {reason}")]
    StaleExecutionPlan {
        platform_id: String,
        reason: String,
    },

    #[error("turn executor error: {0}")]
    Executor(String),
}

// ---------------------------------------------------------------------------
// Zero Bare-Host Execution Policy & Container / CLI Invocation Builders
// ---------------------------------------------------------------------------

/// Default interactive harness for `profile` under `NeonAstraHighV2` routing (Spec §1.2, ADR-0017):
/// - `HostOnboarding` defaults to `"codex"` (`gpt-6.3-astra` High inside isolated bootstrap container).
/// - All repo profiles (`RepoOnboarding`, `PipelineAuthoring`, `ProjectAssist`) default to `"agy"`.
pub const fn default_harness_for_profile(profile: SessionProfile) -> &'static str {
    match profile {
        SessionProfile::HostOnboarding => "codex",
        SessionProfile::RepoOnboarding
        | SessionProfile::PipelineAuthoring
        | SessionProfile::ProjectAssist => "agy",
    }
}

/// Enforce strict per-profile harness routing policy under `NeonAstraHighV2` (Spec §1.2, ADR-0006, ADR-0017):
/// - `SessionProfile::HostOnboarding` ONLY permits `"codex"` (rejects `"agy"` and `"claude"` fail-closed).
/// - Under active `NeonAstraHighV2` routing, `"claude"` is rejected unless `allow_claude_opt_in == true`.
/// - Unknown harnesses are rejected fail-closed.
pub fn validate_session_harness(
    profile: SessionProfile,
    harness: &str,
    allow_claude_opt_in: bool,
) -> Result<(), SessionRuntimeError> {
    let normalized = harness.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "codex" => Ok(()),
        "agy" => {
            if profile == SessionProfile::HostOnboarding {
                Err(SessionRuntimeError::HarnessNotAllowed {
                    profile,
                    harness: normalized,
                    reason: "host_onboarding only permits 'codex' inside the isolated bootstrap container"
                        .to_string(),
                })
            } else {
                Ok(())
            }
        }
        "claude" => {
            if profile == SessionProfile::HostOnboarding {
                Err(SessionRuntimeError::HarnessNotAllowed {
                    profile,
                    harness: normalized,
                    reason: "host_onboarding only permits 'codex' inside the isolated bootstrap container"
                        .to_string(),
                })
            } else if !allow_claude_opt_in {
                Err(SessionRuntimeError::HarnessNotAllowed {
                    profile,
                    harness: normalized,
                    reason: "claude harness is disabled under NeonAstraHighV2 routing without explicit allow_claude_opt_in"
                        .to_string(),
                })
            } else {
                Ok(())
            }
        }
        other => Err(SessionRuntimeError::HarnessNotAllowed {
            profile,
            harness: other.to_string(),
            reason: "unsupported interactive CLI harness (expected 'codex', 'agy', or opt-in 'claude')"
                .to_string(),
        }),
    }
}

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
            // digest-pinned image, restricted provider-only egress network, non-root,
            // read-only rootfs, zero host mounts, zero docker.sock, dropped caps.
            if !is_digest_pinned_image(image) {
                return Err(SessionRuntimeError::Executor(format!(
                    "BootstrapContainer requires a digest-pinned image reference (@sha256:<64-hex>), got '{image}'"
                )));
            }
            args.extend([
                format!("--network={DEFAULT_BOOTSTRAP_EGRESS_NETWORK}"),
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

/// Render the staged `tsf-mcp-session` JSON MCP configuration pointing to the container-visible
/// `tsf mcp-session --profile <profile> --session-id <sid> --turn-id <tid>` command (and optional
/// `--broker-socket <path>` when host-brokered over a mounted per-turn Unix socket).
pub fn render_mcp_session_config_json(
    tsf_bin: &str,
    profile: SessionProfile,
    session_id: &str,
    turn_id: &str,
    broker_socket_container_path: Option<&str>,
) -> String {
    let mut args = vec![
        "mcp-session".to_string(),
        "--profile".to_string(),
        profile.as_db_str().to_string(),
        "--session-id".to_string(),
        session_id.to_string(),
        "--turn-id".to_string(),
        turn_id.to_string(),
    ];
    if let Some(sock) = broker_socket_container_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        args.push("--broker-socket".to_string());
        args.push(sock.to_string());
    }
    let cfg = json!({
        "mcpServers": {
            "tsf-mcp-session": {
                "command": tsf_bin,
                "args": args
            }
        }
    });
    serde_json::to_string_pretty(&cfg).unwrap_or_else(|_| "{}".to_string())
}

/// Render the staged AGY `.agents/mcp_config.json` / `$AGY_HOME/mcp_config.json` registering
/// `tsf-session` against the exact container-visible `tsf` binary and host-brokered Unix socket
/// (with eager tool loading and `background: "off"` for all tools allowed by `profile`).
pub fn render_agy_mcp_session_config_json(
    tsf_bin: &str,
    profile: SessionProfile,
    session_id: &str,
    turn_id: &str,
    broker_socket_container_path: Option<&str>,
) -> String {
    let mut args = vec![
        "mcp-session".to_string(),
        "--profile".to_string(),
        profile.as_db_str().to_string(),
        "--session-id".to_string(),
        session_id.to_string(),
        "--turn-id".to_string(),
        turn_id.to_string(),
    ];
    if let Some(sock) = broker_socket_container_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        args.push("--broker-socket".to_string());
        args.push(sock.to_string());
    }
    let mut tools_map = serde_json::Map::new();
    for tool_name in allowed_tools_for_profile(profile) {
        tools_map.insert(
            (*tool_name).to_string(),
            json!({ "eager": true, "background": "off" }),
        );
    }
    let cfg = json!({
        "mcpServers": {
            "tsf-session": {
                "command": tsf_bin,
                "args": args,
                "tools": Value::Object(tools_map),
            }
        }
    });
    serde_json::to_string_pretty(&cfg).unwrap_or_else(|_| "{}".to_string())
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
            let mut init_reqs = vec![
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "clientInfo": {
                            "name": "tsf",
                            "version": "0.1.0"
                        }
                    }
                })
                .to_string(),
                json!({
                    "jsonrpc": "2.0",
                    "method": "initialized",
                    "params": {}
                })
                .to_string(),
            ];
            if let Some(tid) = resume_ref {
                init_reqs.push(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "thread/resume",
                        "params": { "threadId": tid, "sandbox": "read-only" }
                    })
                    .to_string(),
                );
            } else {
                init_reqs.push(
                    json!({
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "thread/start",
                        "params": { "sandbox": "read-only" }
                    })
                    .to_string(),
                );
            }
            let mut turn_params = json!({
                "input": [{ "type": "text", "text": prompt }],
                "sandboxPolicy": { "type": "readOnly", "networkAccess": false }
            });
            if let Some(tid) = resume_ref {
                turn_params["threadId"] = json!(tid);
            }
            init_reqs.push(
                json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "turn/start",
                    "params": turn_params
                })
                .to_string(),
            );
            let mut env_set = Vec::new();
            if let Some(mcp_path) = mcp_config_path {
                env_set.push(("TSF_MCP_SESSION_CONFIG".to_string(), mcp_path.to_string()));
            }
            InteractiveCliInvocation {
                program: "codex".to_string(),
                args: vec!["app-server".to_string(), "--stdio".to_string()],
                stdin_payload: Some(init_reqs.join("\n") + "\n"),
                env_set,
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
            let mut env_set = Vec::new();
            if let Some(mcp_path) = mcp_config_path {
                env_set.push(("TSF_MCP_SESSION_CONFIG".to_string(), mcp_path.to_string()));
            }
            InteractiveCliInvocation {
                program: "codex".to_string(),
                args,
                stdin_payload: Some(prompt.to_string()),
                env_set,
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
            let mut env_set = vec![(
                "AGY_CLI_FORCE_FILE_TOKEN_STORAGE".to_string(),
                "true".to_string(),
            )];
            if let Some(mcp_path) = mcp_config_path {
                env_set.push(("TSF_MCP_SESSION_CONFIG".to_string(), mcp_path.to_string()));
            }
            InteractiveCliInvocation {
                program: "agy".to_string(),
                args,
                stdin_payload: None,
                env_set,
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
                "--model".to_string(),
                "claude-opus-5-6".to_string(),
                "--effort".to_string(),
                "medium".to_string(),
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
            let mut env_set = Vec::new();
            if let Some(mcp_path) = mcp_config_path {
                args.push("--mcp-config".to_string());
                args.push(mcp_path.to_string());
                env_set.push(("TSF_MCP_SESSION_CONFIG".to_string(), mcp_path.to_string()));
            }
            if let Some(sid) = resume_ref {
                args.push("--resume".to_string());
                args.push(sid.to_string());
            }
            InteractiveCliInvocation {
                program: "claude".to_string(),
                args,
                stdin_payload: Some(prompt.to_string()),
                env_set,
                env_unset: Vec::new(),
            }
        }
    }
}

/// Construct a CLI turn invocation with `tsf-mcp-session` wired for all 3 CLI adapters
/// (omitting container-local MCP wiring when `mcp_config_path` is `None`, e.g. `BootstrapContainer`).
#[allow(clippy::too_many_arguments)]
pub fn build_cli_turn_invocation_for_session(
    kind: InteractiveCliAdapterKind,
    prompt: &str,
    cli_session_ref: Option<&str>,
    mcp_config_path: Option<&str>,
    tsf_bin_container_path: &str,
    broker_socket_container_path: Option<&str>,
    profile: SessionProfile,
    session_id: &str,
    turn_id: &str,
    timeout_secs: u64,
) -> InteractiveCliInvocation {
    let mut inv = build_cli_turn_invocation(
        kind,
        prompt,
        cli_session_ref,
        mcp_config_path,
        timeout_secs,
    );
    if mcp_config_path.is_some()
        && matches!(
            kind,
            InteractiveCliAdapterKind::CodexAppServer
                | InteractiveCliAdapterKind::CodexExecFallback
        )
    {
        let mut mcp_arg_list = vec![
            "mcp-session".to_string(),
            "--profile".to_string(),
            profile.as_db_str().to_string(),
            "--session-id".to_string(),
            session_id.to_string(),
            "--turn-id".to_string(),
            turn_id.to_string(),
        ];
        if let Some(sock) = broker_socket_container_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            mcp_arg_list.push("--broker-socket".to_string());
            mcp_arg_list.push(sock.to_string());
        }
        let mcp_args = serde_json::to_string(&mcp_arg_list).unwrap_or_else(|_| "[]".to_string());
        let mcp_cmd_val = serde_json::to_string(tsf_bin_container_path)
            .unwrap_or_else(|_| format!("\"{tsf_bin_container_path}\""));
        let mut prefix = vec![
            "-c".to_string(),
            format!("mcp_servers.tsf_mcp_session.command={mcp_cmd_val}"),
            "-c".to_string(),
            format!("mcp_servers.tsf_mcp_session.args={mcp_args}"),
        ];
        prefix.extend(inv.args);
        inv.args = prefix;
    }
    inv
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
                "turn/failed" => {
                    let msg = params
                        .pointer("/turn/error/message")
                        .or_else(|| params.pointer("/error/message"))
                        .or_else(|| params.get("message"))
                        .or_else(|| params.get("error"))
                        .and_then(Value::as_str)
                        .unwrap_or("codex turn failed")
                        .to_string();
                    let resume_failed = is_resume_failure_message(&msg);
                    events.push(NormalizedCliEvent::TurnFailed {
                        failure_bucket: if resume_failed {
                            "continuation_resume_failed".to_string()
                        } else {
                            "task_failure".to_string()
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
                "turn/interrupted" => {
                    events.push(NormalizedCliEvent::TurnInterrupted {
                        reason: params
                            .get("reason")
                            .and_then(Value::as_str)
                            .unwrap_or("operator")
                            .to_string(),
                        usage_recovered: params.get("usage").is_some(),
                    });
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

/// Strict explicit allowlist for continuation bundle relative paths (Spec §2.1).
///
/// ONLY allows:
/// - `transcript.jsonl`
/// - `session.json`
/// - `thread.json`
/// - `state/<name>.json` (non-sensitive safe filename)
/// - `rollouts/<name>.jsonl` (non-sensitive safe filename)
///
/// Strictly rejects `.bashrc`, `.profile`, `.zshrc`, `.env`, any leading `.` dotfile/directory,
/// `*.sh`, `*.py`, `*.js`, `*.ts`, `auth.json`, `config.toml`, `hooks.json`, `settings.json`,
/// `mcp_config.json`, `..`, absolute paths, NUL bytes, backslashes, and symlinks (verified on disk).
pub fn is_allowed_continuation_file(rel_path: &str) -> bool {
    if rel_path.is_empty()
        || rel_path != rel_path.trim()
        || rel_path.contains('\0')
        || rel_path.contains('\\')
    {
        return false;
    }
    let p = Path::new(rel_path);
    if p.is_absolute() {
        return false;
    }

    let mut parts: Vec<&str> = Vec::new();
    for comp in p.components() {
        match comp {
            Component::Normal(os) => {
                let Some(s) = os.to_str() else {
                    return false;
                };
                if s.is_empty()
                    || s.starts_with('.')
                    || !s
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
                {
                    return false;
                }
                parts.push(s);
            }
            _ => return false,
        }
    }

    let is_sensitive_name = |name: &str| -> bool {
        let lower = name.to_ascii_lowercase();
        matches!(
            lower.as_str(),
            "auth.json"
                | "config.toml"
                | "hooks.json"
                | "settings.json"
                | "mcp_config.json"
                | "credentials.json"
                | "id_rsa"
                | "id_ed25519"
        ) || lower.contains("token")
            || lower.contains("secret")
            || lower.contains("credential")
            || lower.contains("auth")
            || lower.contains("hook")
            || lower.contains("mcp_config")
    };

    match parts.as_slice() {
        ["transcript.jsonl"] | ["session.json"] | ["thread.json"] => true,
        ["state", file] => {
            file.ends_with(".json") && file.len() > ".json".len() && !is_sensitive_name(file)
        }
        ["rollouts", file] => {
            file.ends_with(".jsonl") && file.len() > ".jsonl".len() && !is_sensitive_name(file)
        }
        // Vendor-sharded state directories mounted directly into `CODEX_HOME/sessions`,
        // `AGY_HOME/conversations`, or `CLAUDE_CONFIG_DIR/projects` (depth 2..=4, non-sensitive
        // JSON/JSONL data files only).
        parts if parts.len() >= 2 && parts.len() <= 4 => {
            let dir_ok = parts[..parts.len() - 1]
                .iter()
                .all(|seg| !is_sensitive_name(seg));
            let file = parts[parts.len() - 1];
            let ext_ok = (file.ends_with(".jsonl") && file.len() > ".jsonl".len())
                || (file.ends_with(".json") && file.len() > ".json".len());
            dir_ok && ext_ok && !is_sensitive_name(file)
        }
        _ => false,
    }
}

/// Returns `true` iff `rel_path` is NOT on the strict continuation file allowlist.
pub fn is_disallowed_continuation_file(rel_path: &str) -> bool {
    !is_allowed_continuation_file(rel_path)
}

/// Stage verified allowlisted files from `bundle` into an ephemeral container continuation
/// directory (`0700` dirs, `0600` files), refusing symlinks and any path outside the allowlist.
pub fn stage_restored_continuation_dir(
    dest_dir: &Path,
    bundle: &ContinuationBundle,
) -> Result<usize, SessionRuntimeError> {
    fs::create_dir_all(dest_dir)?;
    let _ = fs::set_permissions(dest_dir, fs::Permissions::from_mode(0o700));
    if fs::symlink_metadata(dest_dir)?.file_type().is_symlink() {
        return Err(SessionRuntimeError::Executor(
            "continuation staging root must not be a symlink".into(),
        ));
    }

    let mut staged = 0usize;
    for (rel_path, content) in &bundle.files {
        if !is_allowed_continuation_file(rel_path) {
            return Err(SessionRuntimeError::Executor(format!(
                "refused to stage disallowed continuation file '{rel_path}'"
            )));
        }
        let target = dest_dir.join(rel_path);
        if let Some(parent) = target.parent()
            && parent != dest_dir
        {
            fs::create_dir_all(parent)?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            if fs::symlink_metadata(parent)?.file_type().is_symlink() {
                return Err(SessionRuntimeError::Executor(format!(
                    "refused to stage through symlinked directory for '{rel_path}'"
                )));
            }
        }
        if let Ok(meta) = fs::symlink_metadata(&target)
            && meta.file_type().is_symlink()
        {
            return Err(SessionRuntimeError::Executor(format!(
                "refused to overwrite symlinked continuation target '{rel_path}'"
            )));
        }
        let mut file = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&target)?;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        staged += 1;
    }
    Ok(staged)
}

/// Capture strictly allowlisted regular UTF-8 files from a disposable container's staged
/// continuation directory AFTER turn exit, skipping symlinks and non-allowlisted files.
///
/// Returns `(captured_files, oversized)` where `oversized == true` if cumulative captured bytes
/// exceed [`MAX_CONTINUATION_BUNDLE_BYTES`].
pub fn capture_continuation_dir(
    src_dir: &Path,
) -> Result<(BTreeMap<String, String>, bool), SessionRuntimeError> {
    let mut files = BTreeMap::new();
    let mut total_bytes = 0usize;
    let mut oversized = false;
    if !src_dir.exists() {
        return Ok((files, false));
    }
    if fs::symlink_metadata(src_dir)?.file_type().is_symlink() {
        return Ok((files, false));
    }

    collect_allowlisted_continuation_files(
        src_dir,
        src_dir,
        0,
        &mut files,
        &mut total_bytes,
        &mut oversized,
    )?;
    if oversized {
        files.clear();
    }
    Ok((files, oversized))
}

fn collect_allowlisted_continuation_files(
    root: &Path,
    current: &Path,
    depth: usize,
    out: &mut BTreeMap<String, String>,
    total_bytes: &mut usize,
    oversized: &mut bool,
) -> Result<(), SessionRuntimeError> {
    if depth > 4 || *oversized {
        return Ok(());
    }
    let mut entries: Vec<PathBuf> = fs::read_dir(current)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .collect();
    entries.sort();

    for path in entries {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && !name.starts_with('.')
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            {
                let lower = name.to_ascii_lowercase();
                let sensitive_dir = lower.contains("token")
                    || lower.contains("secret")
                    || lower.contains("credential")
                    || lower.contains("auth")
                    || lower.contains("hook")
                    || lower.contains("mcp_config");
                if !sensitive_dir {
                    collect_allowlisted_continuation_files(
                        root,
                        &path,
                        depth + 1,
                        out,
                        total_bytes,
                        oversized,
                    )?;
                }
            }
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let Some(rel_str) = rel.to_str() else {
            continue;
        };
        if !is_allowed_continuation_file(rel_str) {
            continue;
        }
        let file_len = meta.len() as usize;
        if total_bytes.saturating_add(file_len) > MAX_CONTINUATION_BUNDLE_BYTES {
            *oversized = true;
            return Ok(());
        }
        let raw = fs::read(&path)?;
        if raw.contains(&0) {
            continue;
        }
        let Ok(text) = String::from_utf8(raw) else {
            continue;
        };
        *total_bytes = total_bytes.saturating_add(text.len());
        if *total_bytes > MAX_CONTINUATION_BUNDLE_BYTES {
            *oversized = true;
            return Ok(());
        }
        out.insert(rel_str.to_string(), text);
    }
    Ok(())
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

    /// Remove any persisted continuation bundle on disk for `session_id`.
    pub fn clear_bundle(&self, session_id: &str) -> Result<(), SessionRuntimeError> {
        let path = self.bundle_path(session_id)?;
        if path.exists() {
            let _ = fs::remove_file(&path);
        }
        Ok(())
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

    /// Clear `cli_session_ref` and `continuation_sha256` on `interactive_sessions` (e.g. when a
    /// captured continuation bundle exceeds the 16 MiB cap so the next turn activates summary fallback).
    pub fn clear_session_continuation(
        &self,
        session_id: &str,
        now_ms: i64,
    ) -> Result<(), SessionLedgerError> {
        let tx = ImmediateTx::begin(&self.conn)?;
        let updated = self.conn.execute(
            "UPDATE interactive_sessions
             SET cli_session_ref = NULL,
                 continuation_sha256 = NULL,
                 updated_at_ms = ?2
             WHERE session_id = ?1",
            params![session_id, now_ms],
        )?;
        if updated == 0 {
            return Err(SessionLedgerError::NotFound(session_id.to_string()));
        }
        tx.commit()?;
        Ok(())
    }

    /// Return `true` when `session_id` already has at least one prior turn distinct from `exclude_turn_id`.
    pub fn session_has_prior_turns(
        &self,
        session_id: &str,
        exclude_turn_id: &str,
    ) -> Result<bool, SessionLedgerError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM interactive_turns
             WHERE session_id = ?1 AND turn_id != ?2",
            params![session_id, exclude_turn_id],
            |r| r.get(0),
        )?;
        Ok(count > 0)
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
    ///
    /// Fails closed with [`SessionLedgerError::Conflict`] (`turn_already_terminal: ...`) if the
    /// turn is no longer `'queued'` (e.g. already `'interrupted'`, `'failed'`, or `'completed'`)
    /// or if the parent session is `'closed'` (#11).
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
            self.ensure_turn_queued_for_launch(session_id, turn_id)?;
            let changed = self.conn.execute(
                "UPDATE interactive_turns
                 SET state = 'running',
                     model = COALESCE(?2, model),
                     resumed_from_summary = CASE WHEN ?3 != 0 THEN 1 ELSE resumed_from_summary END,
                     started_at_ms = COALESCE(started_at_ms, ?4)
                 WHERE turn_id = ?1 AND session_id = ?5 AND state = 'queued'",
                params![
                    turn_id,
                    model,
                    i64::from(resumed_from_summary),
                    now_ms,
                    session_id
                ],
            )?;
            if changed == 0 {
                return Err(SessionLedgerError::Conflict(format!(
                    "turn_already_terminal: turn '{turn_id}' transitioned out of 'queued'"
                )));
            }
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

    /// Mark an active turn `completed` after cooperatively yielding on `approval.requested` or
    /// `question.requested`, preserving `waiting_approval` / `waiting_input` on the session so
    /// capacity leases release immediately without marking the turn failed (Spec §2.5).
    #[allow(clippy::too_many_arguments)]
    pub fn mark_turn_yielded(
        &self,
        session_id: &str,
        turn_id: &str,
        yield_reason: TurnYieldReason,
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
                let fallback_state = match yield_reason {
                    TurnYieldReason::ApprovalRequested => "waiting_approval",
                    TurnYieldReason::QuestionRequested => "waiting_input",
                };
                self.conn.execute(
                    "UPDATE interactive_sessions
                     SET state = CASE
                             WHEN state IN ('waiting_approval','waiting_input','closed') THEN state
                             ELSE ?2
                         END,
                         cli_session_ref = COALESCE(?3, cli_session_ref),
                         continuation_sha256 = COALESCE(?4, continuation_sha256),
                         updated_at_ms = ?5
                     WHERE session_id = ?1",
                    params![
                        session_id,
                        fallback_state,
                        cli_session_ref,
                        continuation_sha256,
                        now_ms
                    ],
                )?;
            }
            tx.commit()?;
            changed > 0
        };
        if transitioned {
            let payload = json!({
                "turn_id": turn_id,
                "status": "yielded_awaiting_operator",
                "yielded_awaiting_operator": true,
                "yield_reason": yield_reason.as_str(),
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
        let _ = self.mark_turn_failed_idempotent(
            session_id,
            turn_id,
            failure_bucket,
            fault_code,
            message,
            resumable,
            now_ms,
        )?;
        Ok(())
    }

    /// Idempotently mark an active turn `failed`, return the session to `idle` (unless closed),
    /// and commit `turn.failed` BEFORE waking listeners. Returns `true` iff a transition occurred.
    #[allow(clippy::too_many_arguments)]
    pub fn mark_turn_failed_idempotent(
        &self,
        session_id: &str,
        turn_id: &str,
        failure_bucket: &str,
        fault_code: Option<&str>,
        message: &str,
        resumable: bool,
        now_ms: i64,
    ) -> Result<bool, SessionLedgerError> {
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
        Ok(transitioned)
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
// Stream Event Committer (Commit-Before-Wakeup + Cross-Chunk Secret Holdback)
// ---------------------------------------------------------------------------

/// Trailing character window held back between consecutive `assistant.delta` chunks so secrets
/// split across chunk boundaries (`ghp_...`, `gho_...`, `sk-...`, `tsf_dev_...`, `Bearer ...`,
/// PEM private keys, JWTs) are scrubbed before persistence or SSE broadcast.
const DELTA_HOLDBACK_CHARS: usize = 128;

/// Maximum bytes held back waiting for whitespace inside a single continuous token.
const MAX_TOKEN_HOLDBACK_BYTES: usize = 2048;

/// Maximum bytes held back waiting for a `-----END ... PRIVATE KEY-----` footer.
const MAX_PEM_HOLDBACK_BYTES: usize = 16 * 1024;

fn floor_char_boundary(s: &str, idx: usize) -> usize {
    let mut end = idx.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

fn retain_trailing_chars(s: &str, max_chars: usize) -> String {
    let total = s.chars().count();
    if total <= max_chars {
        return s.to_string();
    }
    let start = s
        .char_indices()
        .nth(total - max_chars)
        .map(|(idx, _)| idx)
        .unwrap_or(0);
    s[start..].to_string()
}

#[derive(Debug, Default)]
struct DeltaHoldbackRedactor {
    pending: String,
    /// Active when an unclosed private-key PEM block exceeded `MAX_PEM_HOLDBACK_BYTES`:
    /// `[REDACTED_PRIVATE_KEY]` was already emitted and all subsequent bytes are suppressed until
    /// `-----END ...-----` arrives so raw PEM body bytes can NEVER leak even for huge keys.
    suppressing_oversized_pem: bool,
}

impl DeltaHoldbackRedactor {
    fn push(&mut self, chunk: &str) -> Option<String> {
        if chunk.is_empty() {
            return None;
        }
        self.pending.push_str(chunk);

        if self.suppressing_oversized_pem {
            if let Some(end_rel) = self.pending.find("-----END ") {
                let tail = &self.pending[end_rel + "-----END ".len()..];
                if let Some(close_rel) = tail.find("-----") {
                    let after_end = end_rel + "-----END ".len() + close_rel + 5;
                    self.pending = self.pending[after_end..].to_string();
                    self.suppressing_oversized_pem = false;
                } else {
                    self.pending = retain_trailing_chars(&self.pending, DELTA_HOLDBACK_CHARS);
                    return None;
                }
            } else {
                self.pending = retain_trailing_chars(&self.pending, DELTA_HOLDBACK_CHARS);
                return None;
            }
        }

        // 1. Scrub every COMPLETE private-key PEM block (`-----BEGIN ... PRIVATE KEY-----` ...
        // `-----END ...-----`) whole inside `self.pending` BEFORE computing emit vs holdback
        // slices so a closed multiline PEM body can NEVER be split across emit/holdback chunks.
        // While an UNCLOSED `-----BEGIN ` block is present, hold back from its start index until
        // `-----END ...-----` arrives (and if it exceeds `MAX_PEM_HOLDBACK_BYTES`, emit
        // `[REDACTED_PRIVATE_KEY]` and suppress raw bytes until `-----END ...-----`).
        if let Some(unclosed_begin_idx) = self.collapse_closed_pem_blocks_and_find_unclosed() {
            let after_begin_len = self.pending.len().saturating_sub(unclosed_begin_idx);
            if after_begin_len >= MAX_PEM_HOLDBACK_BYTES {
                let prefix_scrubbed = if unclosed_begin_idx > 0 {
                    scrub_secrets(&self.pending[..unclosed_begin_idx])
                } else {
                    String::new()
                };
                self.pending = retain_trailing_chars(&self.pending, DELTA_HOLDBACK_CHARS);
                self.suppressing_oversized_pem = true;
                return Some(format!("{prefix_scrubbed}[REDACTED_PRIVATE_KEY]"));
            }
            if unclosed_begin_idx == 0 {
                return None;
            }
            let emit_end = self.align_safe_emit_boundary(unclosed_begin_idx);
            return self.drain_and_scrub(emit_end);
        }

        // 2. Keep a sliding holdback tail of at least DELTA_HOLDBACK_CHARS chars, aligned to the
        // preceding whitespace boundary so a token or `Bearer <token>` is never split in half.
        let char_count = self.pending.chars().count();
        if char_count <= DELTA_HOLDBACK_CHARS {
            return None;
        }
        let target_chars = char_count - DELTA_HOLDBACK_CHARS;
        let cutoff = self
            .pending
            .char_indices()
            .nth(target_chars)
            .map(|(idx, _)| idx)
            .unwrap_or(0);
        let emit_end = self.align_safe_emit_boundary(cutoff);
        self.drain_and_scrub(emit_end)
    }

    /// Scan `self.pending` left-to-right:
    /// - Every complete `-----BEGIN ... PRIVATE KEY----- ... -----END ...-----` block is scrubbed
    ///   whole via `scrub_secrets` in place (replacing it with `[REDACTED_PRIVATE_KEY]`).
    /// - If an unclosed `-----BEGIN ` header or unclosed private-key PEM block is encountered,
    ///   returns `Some(begin_idx)` so the caller holds back everything from `begin_idx` onward.
    fn collapse_closed_pem_blocks_and_find_unclosed(&mut self) -> Option<usize> {
        let mut search_from = 0usize;
        while let Some(rel_begin) = self.pending[search_from..].find("-----BEGIN ") {
            let begin_idx = search_from + rel_begin;
            let header_body_start = begin_idx + "-----BEGIN ".len();
            let Some(header_close_rel) = self.pending[header_body_start..].find("-----") else {
                // Header itself is not yet closed (`-----BEGIN RSA PRIVATE ...`).
                return Some(begin_idx);
            };
            let label = &self.pending[header_body_start..header_body_start + header_close_rel];
            let header_end = header_body_start + header_close_rel + 5;
            if !label.to_ascii_uppercase().contains("PRIVATE KEY") {
                search_from = header_end;
                continue;
            }
            let Some(end_rel) = self.pending[header_end..].find("-----END ") else {
                // Unclosed private-key PEM body: hold back from `begin_idx`.
                return Some(begin_idx);
            };
            let end_body_start = header_end + end_rel + "-----END ".len();
            let Some(end_close_rel) = self.pending[end_body_start..].find("-----") else {
                // Unclosed `-----END ...` footer: hold back from `begin_idx`.
                return Some(begin_idx);
            };
            let pem_end = end_body_start + end_close_rel + 5;
            let scrubbed_block = scrub_secrets(&self.pending[begin_idx..pem_end]);
            let replacement_len = scrubbed_block.len();
            self.pending.replace_range(begin_idx..pem_end, &scrubbed_block);
            search_from = begin_idx + replacement_len;
        }
        None
    }

    fn flush(&mut self) -> Option<String> {
        if self.suppressing_oversized_pem {
            self.pending.clear();
            self.suppressing_oversized_pem = false;
            return None;
        }
        if self.pending.is_empty() {
            return None;
        }
        let raw = std::mem::take(&mut self.pending);
        let scrubbed = scrub_secrets(&raw);
        (!scrubbed.is_empty()).then_some(scrubbed)
    }

    fn align_safe_emit_boundary(&self, cutoff: usize) -> usize {
        let cutoff = floor_char_boundary(&self.pending, cutoff);
        if cutoff == 0 {
            return 0;
        }
        let prefix = &self.pending[..cutoff];
        // Find the last whitespace at or before `cutoff` so we do not cut mid-token.
        if let Some((ws_idx, ws_ch)) = prefix
            .char_indices()
            .rev()
            .find(|(_, ch)| ch.is_whitespace())
        {
            let after_ws = ws_idx + ws_ch.len_utf8();
            // If the word immediately preceding this whitespace is `Bearer` (case-insensitive),
            // back up before `Bearer` so `Bearer <token>` stays together in the holdback window.
            // Use byte-safe boundary checks so multi-byte UTF-8 before whitespace NEVER panics.
            let before_ws = &prefix[..ws_idx];
            if before_ws.len() >= 6 {
                let bearer_start = before_ws.len() - 6;
                if before_ws.is_char_boundary(bearer_start)
                    && before_ws.as_bytes()[bearer_start..].eq_ignore_ascii_case(b"bearer")
                    && (bearer_start == 0
                        || before_ws[..bearer_start]
                            .chars()
                            .next_back()
                            .is_some_and(|c| !c.is_ascii_alphanumeric()))
                {
                    return bearer_start;
                }
            }
            return after_ws;
        }

        // No whitespace in prefix: hold the entire token until MAX_TOKEN_HOLDBACK_BYTES is exceeded.
        if self.pending.len() >= MAX_TOKEN_HOLDBACK_BYTES {
            cutoff
        } else {
            0
        }
    }

    fn drain_and_scrub(&mut self, emit_end: usize) -> Option<String> {
        let safe_end = floor_char_boundary(&self.pending, emit_end);
        if safe_end == 0 {
            return None;
        }
        let head = self.pending[..safe_end].to_string();
        self.pending = self.pending[safe_end..].to_string();
        let scrubbed = scrub_secrets(&head);
        (!scrubbed.is_empty()).then_some(scrubbed)
    }
}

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
/// commits every canonical F2 `SessionEvent` to `RunsLedger` (with cross-chunk streaming secret
/// redaction and commit-before-wakeup ordering).
pub struct TurnStreamCommitter {
    session_id: String,
    turn_id: String,
    parser: Box<dyn InteractiveStreamParser>,
    resumed_from_summary: bool,
    fallback_reason: Option<String>,
    accumulated_text: String,
    text_redactor: DeltaHoldbackRedactor,
    reasoning_redactor: DeltaHoldbackRedactor,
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
            text_redactor: DeltaHoldbackRedactor::default(),
            reasoning_redactor: DeltaHoldbackRedactor::default(),
            summary: TurnStreamCommitSummary::default(),
        }
    }

    /// Seed optional initial model and CLI session reference used when committing `turn.started`.
    pub fn with_initial_context(
        mut self,
        model: Option<String>,
        cli_session_ref: Option<String>,
    ) -> Self {
        if self.summary.model.is_none() {
            self.summary.model = model;
        }
        if self.summary.cli_session_ref.is_none() {
            self.summary.cli_session_ref = cli_session_ref;
        }
        self
    }

    pub fn summary(&self) -> &TurnStreamCommitSummary {
        &self.summary
    }

    fn ensure_turn_started(
        &mut self,
        ledger: &RunsLedger,
        now_ms: i64,
    ) -> Result<(), SessionLedgerError> {
        if !self.summary.saw_turn_started {
            let kind = self.parser.adapter_kind();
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
            self.summary.saw_turn_started = true;
            self.summary.committed_events += 1;
        }
        Ok(())
    }

    fn commit_delta_chunk(
        &mut self,
        ledger: &RunsLedger,
        channel: DeltaChannel,
        scrubbed_text: String,
        now_ms: i64,
    ) -> Result<(), SessionLedgerError> {
        if scrubbed_text.is_empty() {
            return Ok(());
        }
        let chunk_index = self.summary.delta_chunks;
        self.summary.delta_chunks += 1;
        let payload = scrub_json_value(&json!({
            "turn_id": self.turn_id,
            "chunk_index": chunk_index,
            "channel": channel.as_str(),
            "text": scrubbed_text,
        }));
        ledger.append_session_event(
            &self.session_id,
            Some(&self.turn_id),
            SessionEventKind::AssistantDelta,
            &payload,
            now_ms,
        )?;
        self.summary.committed_events += 1;
        Ok(())
    }

    /// Flush any held-back streaming delta tails (scrubbed) to SQLite + SSE listeners.
    pub fn flush_pending_deltas(
        &mut self,
        ledger: &RunsLedger,
        now_ms: i64,
    ) -> Result<(), SessionLedgerError> {
        if let Some(reasoning_tail) = self.reasoning_redactor.flush() {
            self.ensure_turn_started(ledger, now_ms)?;
            self.commit_delta_chunk(ledger, DeltaChannel::Reasoning, reasoning_tail, now_ms)?;
        }
        if let Some(text_tail) = self.text_redactor.flush() {
            self.ensure_turn_started(ledger, now_ms)?;
            self.commit_delta_chunk(ledger, DeltaChannel::Text, text_tail, now_ms)?;
        }
        Ok(())
    }

    /// Parse one raw stdout JSONL line and commit resulting canonical events to `RunsLedger`.
    pub fn ingest_line(
        &mut self,
        ledger: &RunsLedger,
        raw_line: &str,
        now_ms: i64,
    ) -> Result<(), SessionLedgerError> {
        let parsed = self.parser.parse_line(raw_line);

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
                    self.ensure_turn_started(ledger, now_ms)?;
                }
                NormalizedCliEvent::AssistantDelta { channel, text } => {
                    self.ensure_turn_started(ledger, now_ms)?;
                    if channel == DeltaChannel::Text {
                        self.accumulated_text.push_str(&text);
                    }
                    let ready = match channel {
                        DeltaChannel::Text => self.text_redactor.push(&text),
                        DeltaChannel::Reasoning => self.reasoning_redactor.push(&text),
                    };
                    if let Some(scrubbed_ready) = ready {
                        self.commit_delta_chunk(ledger, channel, scrubbed_ready, now_ms)?;
                    }
                }
                NormalizedCliEvent::AssistantCompleted { text, stop_reason } => {
                    self.ensure_turn_started(ledger, now_ms)?;
                    self.flush_pending_deltas(ledger, now_ms)?;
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
                    self.ensure_turn_started(ledger, now_ms)?;
                    self.flush_pending_deltas(ledger, now_ms)?;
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
                    self.ensure_turn_started(ledger, now_ms)?;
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
                    self.ensure_turn_started(ledger, now_ms)?;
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
                    self.ensure_turn_started(ledger, now_ms)?;
                    self.flush_pending_deltas(ledger, now_ms)?;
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
                    self.flush_pending_deltas(ledger, now_ms)?;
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
                        self.flush_pending_deltas(ledger, now_ms)?;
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
    pub project_id: Option<String>,
    pub repo: Option<String>,
    pub pinned_sha: Option<String>,
    pub authorized_principal: Option<String>,
    pub cli_session_ref: Option<String>,
    pub restored_continuation: Option<ContinuationBundle>,
    pub owner_workflow_id: String,
    pub container_name: String,
    pub resumed_from_summary: bool,
    pub fallback_reason: Option<String>,
    /// Optional per-turn execution deadline in seconds (clamped to `60s..=2100s`, 20m default / 35m max).
    pub timeout_secs: Option<u64>,
    /// Remaining overall turn budget computed once from `turn_deadline = Instant::now() + effective_timeout`
    /// so continuation-fallback retries share a single overall deadline and never overrun the
    /// enclosing Temporal activity timeout.
    pub remaining_timeout: Option<Duration>,
}

/// Alias for [`ExecuteTurnAttemptRequest`].
pub type SessionTurnExecutionRequest = ExecuteTurnAttemptRequest;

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
    /// True when the attempt exceeded [`DockerSessionContainerConfig::turn_timeout`].
    pub timed_out: bool,
    /// Set when the attempt cooperatively yielded immediately upon persisting `approval.requested`
    /// or `question.requested` so capacity leases are released with 0 idle RAM / CLI slots.
    pub yielded_reason: Option<TurnYieldReason>,
    /// Container/CLI process exit code when known (`Some(0)` on clean exit; non-zero fails closed).
    pub exit_code: Option<i32>,
    /// Bounded scrubbed tail of stderr output captured from the disposable container.
    pub stderr_tail: Option<String>,
    /// True when captured continuation files exceeded `MAX_CONTINUATION_BUNDLE_BYTES`.
    pub continuation_oversized: bool,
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

    /// Execute one attempt while streaming each stdout JSONL line live over `line_tx` as it is
    /// emitted by the container process so SQLite + SSE listeners receive live deltas before exit.
    fn execute_attempt_streaming<'a>(
        &'a self,
        req: ExecuteTurnAttemptRequest,
        cancel: TurnCancellationToken,
        line_tx: mpsc::UnboundedSender<String>,
    ) -> BoxRuntimeFuture<'a, Result<ExecuteTurnAttemptOutput, SessionRuntimeError>> {
        Box::pin(async move {
            let out = self.execute_attempt(req, cancel).await?;
            for line in &out.stdout_lines {
                let _ = line_tx.send(line.clone());
            }
            Ok(out)
        })
    }

    /// Execute one streaming attempt against an optional admitted Phase 4C [`ResolvedExecutionPlan`]
    /// (Spec §3.3, ADR-0021). Defaults to [`Self::execute_attempt_streaming`].
    fn execute_attempt_streaming_with_plan<'a>(
        &'a self,
        req: ExecuteTurnAttemptRequest,
        cancel: TurnCancellationToken,
        line_tx: mpsc::UnboundedSender<String>,
        resolved_plan: Option<ResolvedExecutionPlan>,
    ) -> BoxRuntimeFuture<'a, Result<ExecuteTurnAttemptOutput, SessionRuntimeError>> {
        let _ = resolved_plan;
        self.execute_attempt_streaming(req, cancel, line_tx)
    }

    /// Tear down / kill an active disposable container cleanly during `/interrupt` or `/close`.
    fn kill_container<'a>(
        &'a self,
        container_name: &'a str,
    ) -> BoxRuntimeFuture<'a, Result<(), String>> {
        let _ = container_name;
        Box::pin(async { Ok(()) })
    }

    /// Default per-turn timeout configured on this executor (used when a turn request leaves
    /// `timeout_secs` unset so `InteractiveSessionRuntime` can compute a single overall turn
    /// deadline spanning initial attempt + continuation fallback).
    fn default_turn_timeout(&self) -> Duration {
        DEFAULT_SESSION_TURN_TIMEOUT
    }
}

/// Injectable policy verifier invoked before launching a Stage B3 `BootstrapContainer` (#12).
pub type BootstrapEgressNetworkVerifier =
    Arc<dyn Fn(&Path, &str) -> Result<(), String> + Send + Sync>;

/// Configuration for [`DockerSessionContainerExecutor`].
#[derive(Clone)]
pub struct DockerSessionContainerConfig {
    pub docker_bin: PathBuf,
    pub bootstrap_image: String,
    pub bootstrap_user: String,
    pub runner_image: String,
    pub egress_network: Option<String>,
    pub egress_network_verifier: Option<BootstrapEgressNetworkVerifier>,
    pub env_overrides: Vec<(String, String)>,
    pub state_dir: Option<PathBuf>,
    pub ledger: Option<Arc<Mutex<RunsLedger>>>,
    pub scratch_root: Option<PathBuf>,
    pub workspace_checkout_dir: Option<PathBuf>,
    pub tsf_bin_container_path: String,
    pub tsf_bin_host_mount: Option<PathBuf>,
    pub turn_timeout: Duration,
    pub allow_claude_opt_in: bool,
}

impl std::fmt::Debug for DockerSessionContainerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DockerSessionContainerConfig")
            .field("docker_bin", &self.docker_bin)
            .field("bootstrap_image", &self.bootstrap_image)
            .field("bootstrap_user", &self.bootstrap_user)
            .field("runner_image", &self.runner_image)
            .field("egress_network", &self.egress_network)
            .field(
                "has_custom_egress_verifier",
                &self.egress_network_verifier.is_some(),
            )
            .field("env_overrides_count", &self.env_overrides.len())
            .field("state_dir", &self.state_dir)
            .field("ledger_attached", &self.ledger.is_some())
            .field("scratch_root", &self.scratch_root)
            .field("workspace_checkout_dir", &self.workspace_checkout_dir)
            .field("tsf_bin_container_path", &self.tsf_bin_container_path)
            .field("tsf_bin_host_mount", &self.tsf_bin_host_mount)
            .field("turn_timeout", &self.turn_timeout)
            .field("allow_claude_opt_in", &self.allow_claude_opt_in)
            .finish()
    }
}

impl Default for DockerSessionContainerConfig {
    fn default() -> Self {
        let runner_image = std::env::var(LINUX_RUNNER_IMAGE_ENV)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_LINUX_RUNNER_IMAGE.to_string());
        let bootstrap_image = std::env::var(BOOTSTRAP_CONTAINER_IMAGE_ENV)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_default();
        let egress_network = std::env::var(BOOTSTRAP_EGRESS_NETWORK_ENV)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self {
            docker_bin: crate::host_checks::resolve_docker_bin(),
            bootstrap_image,
            bootstrap_user: DEFAULT_BOOTSTRAP_CONTAINER_USER.to_string(),
            runner_image,
            egress_network,
            egress_network_verifier: None,
            env_overrides: Vec::new(),
            state_dir: None,
            ledger: None,
            scratch_root: None,
            workspace_checkout_dir: None,
            tsf_bin_container_path: DEFAULT_CONTAINER_TSF_BIN.to_string(),
            tsf_bin_host_mount: None,
            turn_timeout: DEFAULT_SESSION_TURN_TIMEOUT,
            allow_claude_opt_in: false,
        }
    }
}

impl DockerSessionContainerConfig {
    pub fn with_docker_bin(mut self, docker_bin: impl Into<PathBuf>) -> Self {
        self.docker_bin = docker_bin.into();
        self
    }

    pub fn with_bootstrap_image(mut self, image: impl Into<String>) -> Self {
        self.bootstrap_image = image.into();
        self
    }

    pub fn with_bootstrap_user(mut self, user: impl Into<String>) -> Self {
        self.bootstrap_user = user.into();
        self
    }

    pub fn with_runner_image(mut self, image: impl Into<String>) -> Self {
        self.runner_image = image.into();
        self
    }

    pub fn with_egress_network(mut self, network: impl Into<String>) -> Self {
        self.egress_network = Some(network.into());
        self
    }

    pub fn with_egress_network_verifier(
        mut self,
        verifier: BootstrapEgressNetworkVerifier,
    ) -> Self {
        self.egress_network_verifier = Some(verifier);
        self
    }

    pub fn without_egress_network(mut self) -> Self {
        self.egress_network = None;
        self
    }

    pub fn with_env_overrides(mut self, env_overrides: Vec<(String, String)>) -> Self {
        self.env_overrides = env_overrides;
        self
    }

    pub fn with_state_dir(mut self, state_dir: impl Into<PathBuf>) -> Self {
        self.state_dir = Some(state_dir.into());
        self
    }

    pub fn with_ledger(mut self, ledger: Arc<Mutex<RunsLedger>>) -> Self {
        self.ledger = Some(ledger);
        self
    }

    pub fn with_scratch_root(mut self, scratch_root: impl Into<PathBuf>) -> Self {
        self.scratch_root = Some(scratch_root.into());
        self
    }

    pub fn with_workspace_checkout_dir(mut self, checkout_dir: impl Into<PathBuf>) -> Self {
        self.workspace_checkout_dir = Some(checkout_dir.into());
        self
    }

    pub fn with_tsf_bin_container_path(mut self, path: impl Into<String>) -> Self {
        self.tsf_bin_container_path = path.into();
        self
    }

    pub fn with_tsf_bin_host_mount(mut self, host_bin: impl Into<PathBuf>) -> Self {
        self.tsf_bin_host_mount = Some(host_bin.into());
        self
    }

    pub fn with_turn_timeout(mut self, timeout: Duration) -> Self {
        self.turn_timeout = timeout;
        self
    }

    pub fn with_turn_timeout_secs(mut self, secs: u64) -> Self {
        self.turn_timeout = Duration::from_secs(secs);
        self
    }

    pub fn with_allow_claude_opt_in(mut self, allow: bool) -> Self {
        self.allow_claude_opt_in = allow;
        self
    }
}

/// Build the full `docker run -i --rm --init ...` argv for one ephemeral interactive session
/// container turn.
///
/// - Always applies `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`,
///   and owning-workflow labels (`tsf.managed=true`, `tsf.run_id`, `tsf.owner_workflow_id`,
///   `tsf.run_kind=session_turn`, `tsf.session_id`, `tsf.turn_id`).
/// - For `BootstrapContainer`:
///   - Requires a digest-pinned image reference (`@sha256:<64-hex>`) — fails closed otherwise.
///   - Requires a non-empty restricted provider-only `egress_network` (default `tsf-bootstrap-egress`) — fails closed otherwise.
///   - Mounts **ZERO** host directories or sockets (no `-v` workspace, no `-v` continuation, no `-v` MCP config, no broker socket).
/// - For `DisposableRunner`:
///   - Mounts ONLY the isolated read-only workspace checkout (`:ro`), ephemeral per-turn staged
///     home dir, vendor-mapped continuation dir (`CODEX_HOME/sessions`, `AGY_HOME/conversations`,
///     `CLAUDE_CONFIG_DIR/projects`), staged read-only MCP config dir, single per-turn host broker
///     socket (when configured), and optional read-only `tsf` binary mount.
#[allow(clippy::too_many_arguments)]
pub fn build_session_container_run_args(
    req: &ExecuteTurnAttemptRequest,
    cfg: &DockerSessionContainerConfig,
    invocation: &InteractiveCliInvocation,
    home_host_dir: Option<&Path>,
    continuation_host_dir: Option<&Path>,
    mcp_host_dir: Option<&Path>,
    workspace_host_dir: Option<&Path>,
    broker_socket_host_path: Option<&Path>,
    bootstrap_env_file: Option<&Path>,
) -> Result<Vec<String>, SessionRuntimeError> {
    build_session_container_run_args_with_egress_proxy(
        req,
        cfg,
        invocation,
        home_host_dir,
        continuation_host_dir,
        mcp_host_dir,
        workspace_host_dir,
        broker_socket_host_path,
        bootstrap_env_file,
        None,
    )
}

/// Build the hardened `docker run` argv for a Stage B3 `BootstrapContainer` turn wired to its
/// per-turn dual-homed [`BootstrapEgressProxyEndpoint`] on `<internal_net>` with ZERO host mounts (#7).
pub fn build_bootstrap_container_args(
    req: &ExecuteTurnAttemptRequest,
    cfg: &DockerSessionContainerConfig,
    invocation: &InteractiveCliInvocation,
    bootstrap_env_file: Option<&Path>,
    egress_proxy: &BootstrapEgressProxyEndpoint,
) -> Result<Vec<String>, SessionRuntimeError> {
    if req.execution_mode != SessionExecutionMode::BootstrapContainer {
        return Err(SessionRuntimeError::Executor(format!(
            "build_bootstrap_container_args requires BootstrapContainer execution_mode, got {:?}",
            req.execution_mode
        )));
    }
    build_session_container_run_args_with_egress_proxy(
        req,
        cfg,
        invocation,
        None,
        None,
        None,
        None,
        None,
        bootstrap_env_file,
        Some(egress_proxy),
    )
}

#[allow(clippy::too_many_arguments)]
fn build_session_container_run_args_with_egress_proxy(
    req: &ExecuteTurnAttemptRequest,
    cfg: &DockerSessionContainerConfig,
    invocation: &InteractiveCliInvocation,
    home_host_dir: Option<&Path>,
    continuation_host_dir: Option<&Path>,
    mcp_host_dir: Option<&Path>,
    workspace_host_dir: Option<&Path>,
    broker_socket_host_path: Option<&Path>,
    bootstrap_env_file: Option<&Path>,
    egress_proxy: Option<&BootstrapEgressProxyEndpoint>,
) -> Result<Vec<String>, SessionRuntimeError> {
    validate_session_execution_mode(req.profile, req.execution_mode)?;
    validate_session_harness(
        req.profile,
        req.adapter_kind.harness_str(),
        cfg.allow_claude_opt_in,
    )?;

    let run_id = parse_tsf_runner_name(&req.container_name)
        .unwrap_or_else(|| RunId::from_parts(current_unix_ms().max(0) as u64, u128::from(rand_u16_nonce())));
    let image = match req.execution_mode {
        SessionExecutionMode::BootstrapContainer => resolve_bootstrap_container_image(
            Some(cfg.bootstrap_image.as_str()).filter(|s| !s.trim().is_empty()),
            cfg.state_dir.as_deref(),
        )?,
        SessionExecutionMode::DisposableRunner => cfg.runner_image.clone(),
        SessionExecutionMode::DeterministicLocal => {
            return Err(SessionRuntimeError::BareHostExecutionForbidden {
                profile: req.profile,
                execution_mode: req.execution_mode,
            });
        }
    };

    let mut args = vec![
        "run".to_string(),
        "-i".to_string(),
        "--rm".to_string(),
        "--init".to_string(),
        "--name".to_string(),
        req.container_name.clone(),
        "--label".to_string(),
        TSF_MANAGED_LABEL.to_string(),
        "--label".to_string(),
        format!("tsf.run_id={run_id}"),
        "--label".to_string(),
        format!("{DOCKER_LABEL_OWNER_WORKFLOW_ID}={}", req.owner_workflow_id),
        "--label".to_string(),
        format!("{DOCKER_LABEL_RUN_KIND}={RUN_KIND_SESSION_TURN}"),
        "--label".to_string(),
        format!("tsf.workflow_id={}", req.owner_workflow_id),
        "--label".to_string(),
        format!("tsf.session_id={}", req.session_id),
        "--label".to_string(),
        format!("tsf.turn_id={}", req.turn_id),
        "--read-only".to_string(),
        "--cap-drop=ALL".to_string(),
        "--security-opt=no-new-privileges:true".to_string(),
    ];

    match req.execution_mode {
        SessionExecutionMode::BootstrapContainer => {
            // Strict BootstrapContainer isolation (#7, #8, #10, #14):
            // - Mandatory non-root numeric `--user <uid>:<gid>` (default `65534:65534`), rejecting root/0.
            // - Digest-pinned image, dedicated kernel-enforced `--internal` + `gateway_mode_ipv4=isolated`
            //   per-turn egress network, authenticated strict CONNECT-only proxy (`chatgpt.com:443`)
            //   with proxy credentials strictly inside the `0600` zero-shredded `--env-file` (NEVER in argv),
            //   owned tmpfs mounts (`/tmp`, `/run/tsf-home`, `/run/tsf-codex`), and ZERO host mounts!
            let (uid, gid) = validate_non_root_numeric_user(&cfg.bootstrap_user)?;
            let base_net = resolve_bootstrap_egress_network(
                cfg.state_dir.as_deref(),
                cfg.egress_network.as_deref(),
            )?;
            let effective_net = if let Some(proxy) = egress_proxy {
                if !is_valid_bootstrap_egress_network(&proxy.internal_network) {
                    return Err(SessionRuntimeError::Executor(format!(
                        "BootstrapContainer egress proxy internal network '{}' is invalid",
                        proxy.internal_network
                    )));
                }
                if !proxy.internal_network.starts_with(BOOTSTRAP_TURN_NETWORK_PREFIX)
                    && proxy.internal_network != base_net
                {
                    return Err(SessionRuntimeError::Executor(format!(
                        "BootstrapContainer egress proxy network mismatch: container net '{base_net}' vs proxy net '{}'",
                        proxy.internal_network
                    )));
                }
                if bootstrap_env_file.is_none() {
                    return Err(SessionRuntimeError::Executor(
                        "BootstrapContainer with egress proxy requires an ephemeral 0600 --env-file (proxy auth token must never be passed on docker argv)".into(),
                    ));
                }
                proxy.internal_network.clone()
            } else {
                base_net
            };
            args.extend([
                "--user".to_string(),
                format!("{uid}:{gid}"),
                format!("--network={effective_net}"),
                "--memory=4g".to_string(),
                "--memory-swap=4g".to_string(),
                "--cpus=2".to_string(),
                "--pids-limit=256".to_string(),
                "--tmpfs".to_string(),
                format!("/tmp:rw,noexec,nosuid,size=512m,uid={uid},gid={gid},mode=0700"),
                "--tmpfs".to_string(),
                format!("/run/tsf-home:rw,noexec,nosuid,size=64m,uid={uid},gid={gid},mode=0700"),
                "--tmpfs".to_string(),
                format!("/run/tsf-codex:rw,noexec,nosuid,size=64m,uid={uid},gid={gid},mode=0700"),
                "-e".to_string(),
                "HOME=/run/tsf-home".to_string(),
                "-e".to_string(),
                "CODEX_HOME=/run/tsf-codex".to_string(),
            ]);
            if egress_proxy.is_some() {
                // Non-secret proxy overrides stay explicit; authenticated HTTPS_PROXY / https_proxy
                // live strictly inside the 0600 zero-shredded `--env-file` (#10).
                args.extend([
                    "--env".to_string(),
                    "NO_PROXY=".to_string(),
                    "--env".to_string(),
                    "HTTP_PROXY=".to_string(),
                    "--env".to_string(),
                    "http_proxy=".to_string(),
                ]);
            }
            if let Some(env_file) = bootstrap_env_file {
                args.push("--env-file".to_string());
                args.push(env_file.display().to_string());
            }
        }
        SessionExecutionMode::DisposableRunner => {
            if let Some(net) = cfg
                .egress_network
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != DEFAULT_BOOTSTRAP_EGRESS_NETWORK)
            {
                args.push(format!("--network={net}"));
            }
            args.extend([
                "--memory=8g".to_string(),
                "--memory-swap=8g".to_string(),
                "--cpus=4".to_string(),
                "--pids-limit=1024".to_string(),
                "--tmpfs".to_string(),
                "/tmp:rw,exec,size=2g".to_string(),
            ]);
            if let Some(checkout_dir) = workspace_host_dir {
                // Strictly READ-ONLY workspace mount: interactive session agents NEVER mutate
                // host repositories directly (all mutations flow through approved proposals).
                args.push("-v".to_string());
                args.push(format!("{}:/workspace:ro", checkout_dir.display()));
                args.push("-w".to_string());
                args.push("/workspace".to_string());
            }
            if let Some(home_dir) = home_host_dir {
                args.push("-v".to_string());
                args.push(format!("{}:{CONTAINER_RUNNER_HOME}:rw", home_dir.display()));
            }
            let vendor_cont_dir = vendor_continuation_container_dir(req.adapter_kind);
            if let Some(cont_dir) = continuation_host_dir {
                args.push("-v".to_string());
                args.push(format!("{}:{vendor_cont_dir}:rw", cont_dir.display()));
            }
            if let Some(mcp_dir) = mcp_host_dir {
                args.push("-v".to_string());
                args.push(format!("{}:{CONTAINER_MCP_CONFIG_DIR}:ro", mcp_dir.display()));
            }
            if let Some(broker_sock) = broker_socket_host_path {
                args.push("-v".to_string());
                args.push(format!(
                    "{}:{CONTAINER_MCP_BROKER_SOCKET_PATH}:rw",
                    broker_sock.display()
                ));
            }
            if let Some(host_tsf_bin) = &cfg.tsf_bin_host_mount {
                args.push("-v".to_string());
                args.push(format!(
                    "{}:{}:ro",
                    host_tsf_bin.display(),
                    cfg.tsf_bin_container_path
                ));
            }
            args.extend([
                "-e".to_string(),
                format!("HOME={CONTAINER_RUNNER_HOME}"),
                "-e".to_string(),
                format!("TSF_CONTINUATION_DIR={vendor_cont_dir}"),
            ]);
            match req.adapter_kind {
                InteractiveCliAdapterKind::CodexAppServer
                | InteractiveCliAdapterKind::CodexExecFallback => {
                    args.push("-e".to_string());
                    args.push(format!("CODEX_HOME={CONTAINER_RUNNER_HOME}/.codex"));
                }
                InteractiveCliAdapterKind::AgyStreamJson => {
                    args.push("-e".to_string());
                    args.push(format!(
                        "AGY_HOME={CONTAINER_RUNNER_HOME}/.gemini/antigravity-cli"
                    ));
                    args.push("-e".to_string());
                    args.push(format!("XDG_CONFIG_HOME={CONTAINER_RUNNER_HOME}/.config"));
                }
                InteractiveCliAdapterKind::ClaudeStreamJson => {
                    args.push("-e".to_string());
                    args.push(format!("CLAUDE_CONFIG_DIR={CONTAINER_RUNNER_HOME}/.claude"));
                }
            }
        }
        SessionExecutionMode::DeterministicLocal => unreachable!("validated above"),
    }

    // Pass non-secret session metadata and configured env overrides (NEVER log secret values).
    args.push("-e".to_string());
    args.push(format!("TSF_SESSION_ID={}", req.session_id));
    args.push("-e".to_string());
    args.push(format!("TSF_TURN_ID={}", req.turn_id));
    args.push("-e".to_string());
    args.push(format!("TSF_SESSION_PROFILE={}", req.profile.as_db_str()));

    for (k, v) in &invocation.env_set {
        args.push("-e".to_string());
        args.push(format!("{k}={v}"));
    }
    for (k, v) in &cfg.env_overrides {
        args.push("-e".to_string());
        args.push(format!("{k}={v}"));
    }

    args.push(image);

    if req.execution_mode == SessionExecutionMode::BootstrapContainer {
        // Round-5 #7, Round-6 P2 #10 & Round-7 P1 #2: Enforce Spec §5.2 `gpt-6.3-astra` High,
        // materialize `CODEX_HOME/config.toml` (`[mcp_servers.tsf_host]`) + inline stdio-to-UDS
        // MCP shim + container-local reverse-pipe MCP multiplexer (`/run/tsf-codex/mcp.sock`, 0600)
        // + refreshless `auth.json` + embedded `SkillResolutionProfile::InteractiveHostOnboarding`
        // skills strictly inside container-local tmpfs `/run/tsf-codex` & `/run/tsf-home`
        // (ZERO TCP sockets, ZERO host mounts, unsetting transport env vars BEFORE `exec`!).
        enforce_bootstrap_codex_model(req.model.as_deref())?;
        let codex_config_toml = render_bootstrap_codex_config_toml();
        let skills_projection_snippet = render_bootstrap_onboarding_skills_projection_snippet()?;
        let mut launcher = format!(
            "set -eu; umask 077; mkdir -p /run/tsf-home /run/tsf-codex /run/tsf-codex/skills /run/tsf-home/.agents/skills; \
if [ -n \"${{TSF_BOOTSTRAP_CODEX_AUTH_JSON:-}}\" ]; then \
printf '%s\\n' \"$TSF_BOOTSTRAP_CODEX_AUTH_JSON\" > /run/tsf-codex/auth.json; \
chmod 600 /run/tsf-codex/auth.json; \
unset TSF_BOOTSTRAP_CODEX_AUTH_JSON; \
fi; \
printf '%s' '{codex_config_toml}' > {BOOTSTRAP_CODEX_CONFIG_PATH}; \
chmod 600 {BOOTSTRAP_CODEX_CONFIG_PATH}; \
printf '%s' '{BOOTSTRAP_HOST_MCP_SHIM_PYTHON}' > {BOOTSTRAP_HOST_MCP_SHIM_PATH}; \
chmod 600 {BOOTSTRAP_HOST_MCP_SHIM_PATH}; \
printf '%s' '{BOOTSTRAP_HOST_MCP_MUX_PYTHON}' > {BOOTSTRAP_HOST_MCP_MUX_PATH}; \
chmod 600 {BOOTSTRAP_HOST_MCP_MUX_PATH}; \
{skills_projection_snippet} \
export HOME=/run/tsf-home CODEX_HOME=/run/tsf-codex TSF_BOOTSTRAP_MCP_SOCK={BOOTSTRAP_HOST_MCP_SOCKET_PATH}; "
        );
        for var in &invocation.env_unset {
            if !var.is_empty() && var.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                launcher.push_str(&format!("unset {var}; "));
            }
        }
        launcher.push_str(&format!(
            "exec python3 -u {BOOTSTRAP_HOST_MCP_MUX_PATH} \"$@\""
        ));
        args.push("sh".to_string());
        args.push("-c".to_string());
        args.push(launcher);
        args.push("tsf-bootstrap-launcher".to_string());
        args.push(invocation.program.clone());
        let enforced_args = if invocation.program == "codex" {
            enforce_bootstrap_codex_cli_args(&invocation.args)
        } else {
            invocation.args.clone()
        };
        args.extend(enforced_args);
        validate_bootstrap_container_run_args(&args)?;
    } else {
        if !invocation.env_unset.is_empty() {
            args.push("env".to_string());
            for var in &invocation.env_unset {
                args.push("-u".to_string());
                args.push(var.clone());
            }
        }
        args.push(invocation.program.clone());
        args.extend(invocation.args.iter().cloned());
    }

    Ok(args)
}

/// RAII cleanup guard removing ephemeral per-turn staging directories on exit/error/cancellation.
struct EphemeralTurnStagingDir {
    root: PathBuf,
    home_dir: PathBuf,
    continuation_dir: PathBuf,
    mcp_dir: PathBuf,
    workspace_dir: PathBuf,
}

impl EphemeralTurnStagingDir {
    fn create(
        base_root: Option<&Path>,
        session_id: &str,
        turn_id: &str,
    ) -> Result<Self, SessionRuntimeError> {
        let base = base_root
            .map(Path::to_path_buf)
            .unwrap_or_else(|| std::env::temp_dir().join("tsf-session-turns"));
        fs::create_dir_all(&base)?;
        let _ = fs::set_permissions(&base, fs::Permissions::from_mode(0o700));
        let unique = format!(
            "turn-{}-{}-{}-{}",
            sanitize_path_segment(session_id),
            sanitize_path_segment(turn_id),
            std::process::id(),
            rand_u16_nonce()
        );
        let root = base.join(unique);
        let home_dir = root.join("home");
        let continuation_dir = root.join("continuation");
        let mcp_dir = root.join("mcp");
        let workspace_dir = root.join("workspace");
        fs::create_dir_all(&home_dir)?;
        fs::create_dir_all(&continuation_dir)?;
        fs::create_dir_all(&mcp_dir)?;
        let _ = fs::set_permissions(&root, fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(&home_dir, fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(&continuation_dir, fs::Permissions::from_mode(0o700));
        let _ = fs::set_permissions(&mcp_dir, fs::Permissions::from_mode(0o700));
        Ok(Self {
            root,
            home_dir,
            continuation_dir,
            mcp_dir,
            workspace_dir,
        })
    }
}

impl Drop for EphemeralTurnStagingDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Write `bytes` to `rel_path` strictly confined inside `root_dir` with file permissions `mode`,
/// failing closed on any symlink component, parent-directory traversal (`..`), canonical escape
/// outside `root_dir`, or symlink target (`O_NOFOLLOW`).
///
/// Guarantees a malicious repository checkout (e.g. `.agents -> /outside/dir`) can NEVER cause
/// TSF to write or `chmod` any path outside `root_dir`.
pub fn write_confined_file(
    root_dir: &Path,
    rel_path: &Path,
    bytes: &[u8],
    mode: u32,
) -> Result<(), SessionRuntimeError> {
    let root_meta = fs::symlink_metadata(root_dir).map_err(|e| {
        SessionRuntimeError::Executor(format!(
            "confined write root '{}' is unavailable: {e}",
            root_dir.display()
        ))
    })?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err(SessionRuntimeError::Executor(format!(
            "confined write root '{}' must be a real directory (not a symlink)",
            root_dir.display()
        )));
    }
    let canonical_root = fs::canonicalize(root_dir)?;

    let mut normal_parts: Vec<&std::ffi::OsStr> = Vec::new();
    for comp in rel_path.components() {
        match comp {
            Component::Normal(part) => normal_parts.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SessionRuntimeError::Executor(format!(
                    "refusing confined write with non-relative or traversal path '{}'",
                    rel_path.display()
                )));
            }
        }
    }
    let Some((file_name, parent_dirs)) = normal_parts.split_last() else {
        return Err(SessionRuntimeError::Executor(
            "refusing confined write with empty relative path".into(),
        ));
    };

    let mut cur = root_dir.to_path_buf();
    for dir_part in parent_dirs {
        cur.push(dir_part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SessionRuntimeError::Executor(format!(
                        "refusing to traverse symlink directory component '{}' inside confined root '{}'",
                        cur.display(),
                        root_dir.display()
                    )));
                }
                if !meta.file_type().is_dir() {
                    return Err(SessionRuntimeError::Executor(format!(
                        "refusing confined write: ancestor component '{}' is not a directory",
                        cur.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = fs::DirBuilder::new();
                builder.mode(0o700);
                builder.create(&cur)?;
                let created_meta = fs::symlink_metadata(&cur)?;
                if created_meta.file_type().is_symlink() || !created_meta.file_type().is_dir() {
                    return Err(SessionRuntimeError::Executor(format!(
                        "refusing confined write: newly created component '{}' is not a real directory",
                        cur.display()
                    )));
                }
            }
            Err(e) => return Err(SessionRuntimeError::Io(e)),
        }
        let canonical_cur = fs::canonicalize(&cur)?;
        if !canonical_cur.starts_with(&canonical_root) {
            return Err(SessionRuntimeError::Executor(format!(
                "refusing confined write: directory '{}' resolved outside root '{}'",
                cur.display(),
                root_dir.display()
            )));
        }
    }

    let target_path = cur.join(file_name);
    if let Ok(meta) = fs::symlink_metadata(&target_path) {
        if meta.file_type().is_symlink() {
            return Err(SessionRuntimeError::Executor(format!(
                "refusing to overwrite symlink target '{}' inside confined root '{}'",
                target_path.display(),
                root_dir.display()
            )));
        }
        if !meta.file_type().is_file() {
            return Err(SessionRuntimeError::Executor(format!(
                "refusing confined write: target '{}' is not a regular file",
                target_path.display()
            )));
        }
    }

    let mut f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&target_path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                SessionRuntimeError::Executor(format!(
                    "refusing to follow symlink target '{}' (O_NOFOLLOW)",
                    target_path.display()
                ))
            } else {
                SessionRuntimeError::Io(e)
            }
        })?;
    let _ = f.set_permissions(fs::Permissions::from_mode(mode));
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// Hardened zero-shredder for ephemeral secret files (Round-5 #11):
/// - Rejects symlinks via `symlink_metadata` + `O_NOFOLLOW | O_RDWR` (NEVER follows symlinks!).
/// - Verifies the opened descriptor is a regular file via `fstat` (`f.metadata()?.file_type().is_file()`).
/// - Overwrites all bytes with zeros, `sync_all()`, and unlinks the file.
pub fn zero_shred_temp_file(path: &Path) {
    let Ok(lmeta) = fs::symlink_metadata(path) else {
        return;
    };
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return;
    }
    if let Ok(mut f) = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        && let Ok(fmeta) = f.metadata()
        && fmeta.file_type().is_file()
    {
        let _ = f.seek(SeekFrom::Start(0));
        let mut remaining = fmeta.len();
        let zero_chunk = [0u8; 64 * 1024];
        while remaining > 0 {
            let n = remaining.min(zero_chunk.len() as u64) as usize;
            if f.write_all(&zero_chunk[..n]).is_err() {
                break;
            }
            remaining -= n as u64;
        }
        let _ = f.sync_all();
    }
    let _ = fs::remove_file(path);
}

/// Create an exclusive `0600` ephemeral secret file inside `dir` with `O_CREAT | O_EXCL | O_NOFOLLOW | O_RDWR`,
/// installing the RAII zero-shredding [`EphemeralBootstrapEnvFile`] guard IMMEDIATELY after file
/// creation (BEFORE invoking `writer` to write secret bytes) so any partial-write failure STILL
/// zero-shreds and unlinks the file (Round-5 #11).
pub fn create_exclusive_ephemeral_secret_file_with_writer<F>(
    dir: &Path,
    file_name: &str,
    writer: F,
) -> Result<EphemeralBootstrapEnvFile, SessionRuntimeError>
where
    F: FnOnce(&mut fs::File) -> std::io::Result<()>,
{
    let dir_meta = fs::symlink_metadata(dir).map_err(|e| {
        SessionRuntimeError::Executor(format!(
            "ephemeral secret dir '{}' unavailable: {e}",
            dir.display()
        ))
    })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(SessionRuntimeError::Executor(format!(
            "refusing ephemeral secret file creation: '{}' is a symlink or non-directory",
            dir.display()
        )));
    }
    if file_name.is_empty()
        || file_name.contains('/')
        || file_name == "."
        || file_name == ".."
    {
        return Err(SessionRuntimeError::Executor(format!(
            "refusing invalid ephemeral secret filename '{file_name}'"
        )));
    }

    let path = dir.join(file_name);
    let mut f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP)
                || e.kind() == std::io::ErrorKind::AlreadyExists
            {
                SessionRuntimeError::Executor(format!(
                    "refusing pre-existing path or symlink '{}' for exclusive ephemeral secret env-file (O_CREAT|O_EXCL|O_NOFOLLOW): {e}",
                    path.display()
                ))
            } else {
                SessionRuntimeError::Io(e)
            }
        })?;

    // Install RAII zero-shredding guard IMMEDIATELY after O_CREAT|O_EXCL|O_NOFOLLOW creation,
    // BEFORE writing any secret bytes! Any error below drops `guard` and shreds + unlinks `path`.
    let guard = EphemeralBootstrapEnvFile { path: path.clone() };

    let fmeta = f.metadata()?;
    if !fmeta.file_type().is_file() {
        return Err(SessionRuntimeError::Executor(format!(
            "ephemeral secret env-file '{}' is not a regular file",
            path.display()
        )));
    }
    let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
    writer(&mut f)?;
    f.sync_all()?;
    drop(f);
    Ok(guard)
}

/// RAII cleanup guard for an ephemeral `0600` zero-shredded `--env-file` delivering per-turn
/// authenticated egress proxy URLs (`HTTPS_PROXY` / `https_proxy`) and optional refreshless
/// short-lived Codex credentials into a zero-mount `BootstrapContainer` (never contains
/// `refresh_token`, never bind-mounted into the container, zero-shredded and unlinked on Drop;
/// MCP flows strictly over reverse stdio pipes with ZERO TCP/HTTP secrets) (#7, #10, #11, #14,
/// Round-7 P1 #2).
pub struct EphemeralBootstrapEnvFile {
    path: PathBuf,
}

impl EphemeralBootstrapEnvFile {
    /// Create an ephemeral `0600` zero-shredded `--env-file` for a `BootstrapContainer` turn.
    pub fn create_for_bootstrap_turn(
        scratch_root: Option<&Path>,
        state_dir: Option<&Path>,
        session_id: &str,
        turn_id: &str,
        egress_proxy: Option<&BootstrapEgressProxyEndpoint>,
    ) -> Result<Option<Self>, SessionRuntimeError> {
        Self::create_for_bootstrap_turn_with_ledger(
            scratch_root,
            state_dir,
            session_id,
            turn_id,
            egress_proxy,
            None,
        )
    }

    /// Variant of [`Self::create_for_bootstrap_turn`] that also enforces fail-closed B2 skip checks
    /// against `ledger` (Round-5 #11, #14, Round-7 P1 #2).
    pub fn create_for_bootstrap_turn_with_ledger(
        scratch_root: Option<&Path>,
        state_dir: Option<&Path>,
        session_id: &str,
        turn_id: &str,
        egress_proxy: Option<&BootstrapEgressProxyEndpoint>,
        ledger: Option<&Arc<Mutex<RunsLedger>>>,
    ) -> Result<Option<Self>, SessionRuntimeError> {
        ensure_b3_not_disabled_by_b2_skip(state_dir, ledger)?;

        let mut lines = Zeroizing::new(String::new());
        if let Some(sd) = state_dir {
            let auth_src = crate::codex_auth::codex_runner_auth_path(sd);
            if auth_src.is_file() {
                let refreshless = crate::codex_auth::synthesize_refreshless_codex_auth_json(sd)
                    .map_err(|e| {
                        SessionRuntimeError::Executor(format!(
                            "failed to synthesize refreshless bootstrap codex auth.json: {e}"
                        ))
                    })?;
                let compact_val: Value = serde_json::from_str(&refreshless).map_err(|e| {
                    SessionRuntimeError::Executor(format!(
                        "failed to parse synthesized refreshless bootstrap auth.json: {e}"
                    ))
                })?;
                let compact = serde_json::to_string(&compact_val).map_err(|e| {
                    SessionRuntimeError::Executor(format!(
                        "failed to serialize compact refreshless bootstrap auth.json: {e}"
                    ))
                })?;
                lines.push_str(&format!("TSF_BOOTSTRAP_CODEX_AUTH_JSON={compact}\n"));
            }
        }
        if let Some(proxy) = egress_proxy {
            let proxy_url = proxy.proxy_url();
            lines.push_str(&format!("HTTPS_PROXY={}\n", proxy_url.as_str()));
            lines.push_str(&format!("https_proxy={}\n", proxy_url.as_str()));
        }
        if lines.is_empty() {
            return Ok(None);
        }

        let base = scratch_root
            .map(Path::to_path_buf)
            .unwrap_or_else(|| std::env::temp_dir().join("tsf-session-turns"));
        fs::create_dir_all(&base)?;
        let _ = fs::set_permissions(&base, fs::Permissions::from_mode(0o700));
        let env_filename = format!(
            "bootstrap-env-{}-{}-{}-{}.env",
            sanitize_path_segment(session_id),
            sanitize_path_segment(turn_id),
            std::process::id(),
            rand_u16_nonce()
        );
        let guard = create_exclusive_ephemeral_secret_file_with_writer(
            &base,
            &env_filename,
            |f| f.write_all(lines.as_bytes()),
        )?;
        Ok(Some(guard))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for EphemeralBootstrapEnvFile {
    fn drop(&mut self) {
        zero_shred_temp_file(&self.path);
    }
}

/// Strictly read a regular non-symlink file inside `dir` using `O_NOFOLLOW` + `fstat`
/// regular-file verification + bounded size cap (#5).
fn read_confined_regular_file_nofollow(
    dir: &Path,
    file_name: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, SessionRuntimeError> {
    let dir_meta = fs::symlink_metadata(dir)?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(SessionRuntimeError::Executor(format!(
            "refusing confined read: '{}' is a symlink or non-directory",
            dir.display()
        )));
    }
    let path = dir.join(file_name);
    let lstat = fs::symlink_metadata(&path)?;
    if lstat.file_type().is_symlink() {
        return Err(SessionRuntimeError::Executor(format!(
            "refusing to follow symlink credential file '{}'",
            path.display()
        )));
    }
    if !lstat.file_type().is_file() {
        return Err(SessionRuntimeError::Executor(format!(
            "refusing to read non-regular credential file '{}'",
            path.display()
        )));
    }
    let mut f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                SessionRuntimeError::Executor(format!(
                    "refusing to follow symlink credential file '{}' (O_NOFOLLOW)",
                    path.display()
                ))
            } else {
                SessionRuntimeError::Io(e)
            }
        })?;
    let fstat = f.metadata()?;
    if !fstat.file_type().is_file() || fstat.dev() != lstat.dev() || fstat.ino() != lstat.ino() {
        return Err(SessionRuntimeError::Executor(format!(
            "credential file '{}' changed identity or is not a regular file",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    let mut limited = std::io::Read::take(&mut f, (max_bytes as u64).saturating_add(1));
    limited.read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(SessionRuntimeError::Executor(format!(
            "credential file '{}' exceeds maximum allowed size ({max_bytes} bytes)",
            path.display()
        )));
    }
    Ok(buf)
}

/// Stage ephemeral vendor home subdirs and factory-owned provider credentials (`<state_dir>/auth/...`)
/// with `0600` permissions inside `home_dir` (wiped automatically when [`EphemeralTurnStagingDir`]
/// drops). Never reads operator personal `~/.codex`, `~/.gemini`, or `~/.claude` directories, and
/// NEVER copies factory Codex `refresh_token` bytes into disposable containers.
fn stage_provider_credentials_into_home(
    state_dir: Option<&Path>,
    home_dir: &Path,
    kind: InteractiveCliAdapterKind,
) -> Result<(), SessionRuntimeError> {
    match kind {
        InteractiveCliAdapterKind::CodexAppServer
        | InteractiveCliAdapterKind::CodexExecFallback => {
            let codex_dir = home_dir.join(".codex");
            let sessions_dir = codex_dir.join("sessions");
            fs::create_dir_all(&sessions_dir)?;
            let _ = fs::set_permissions(&codex_dir, fs::Permissions::from_mode(0o700));
            let _ = fs::set_permissions(&sessions_dir, fs::Permissions::from_mode(0o700));
            if let Some(sd) = state_dir {
                let auth_src = crate::codex_auth::codex_runner_auth_path(sd);
                if auth_src.is_file() {
                    let refreshless =
                        crate::codex_auth::synthesize_refreshless_codex_auth_json(sd).map_err(
                            |e| {
                                SessionRuntimeError::Executor(format!(
                                    "failed to synthesize refreshless codex auth.json: {e}"
                                ))
                            },
                        )?;
                    write_confined_file(
                        home_dir,
                        Path::new(".codex/auth.json"),
                        refreshless.as_bytes(),
                        0o600,
                    )?;
                }
            }
        }
        InteractiveCliAdapterKind::AgyStreamJson => {
            let agy_cli_dir = home_dir.join(".gemini").join("antigravity-cli");
            let conv_dir = agy_cli_dir.join("conversations");
            let xdg_dir = home_dir.join(".config").join("antigravity");
            fs::create_dir_all(&conv_dir)?;
            fs::create_dir_all(&xdg_dir)?;
            let _ = fs::set_permissions(&agy_cli_dir, fs::Permissions::from_mode(0o700));
            let _ = fs::set_permissions(&conv_dir, fs::Permissions::from_mode(0o700));
            let _ = fs::set_permissions(&xdg_dir, fs::Permissions::from_mode(0o700));
            if let Some(sd) = state_dir {
                let auth_parent = sd.join("auth");
                let auth_dir = auth_parent.join("agy-runner");
                // Security (#5): Reject symlinks at auth/, agy-runner/, or credential files;
                // read strictly with O_NOFOLLOW + fstat regular-file check.
                let auth_dir_exists = match fs::symlink_metadata(&auth_parent) {
                    Ok(m) if m.file_type().is_symlink() || !m.file_type().is_dir() => {
                        return Err(SessionRuntimeError::Executor(format!(
                            "refusing AGY credential staging: '{}' is a symlink or non-directory",
                            auth_parent.display()
                        )));
                    }
                    Ok(_) => match fs::symlink_metadata(&auth_dir) {
                        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_dir() => {
                            return Err(SessionRuntimeError::Executor(format!(
                                "refusing AGY credential staging: '{}' is a symlink or non-directory",
                                auth_dir.display()
                            )));
                        }
                        Ok(_) => true,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                        Err(e) => return Err(SessionRuntimeError::Io(e)),
                    },
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                    Err(e) => return Err(SessionRuntimeError::Io(e)),
                };
                if auth_dir_exists {
                    let tok = auth_dir.join("antigravity-oauth-token");
                    let scope = auth_dir.join("credential-user-scope");
                    let tok_meta = fs::symlink_metadata(&tok);
                    let scope_meta = fs::symlink_metadata(&scope);
                    let tok_present = !matches!(
                        &tok_meta,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound
                    );
                    let scope_present = !matches!(
                        &scope_meta,
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound
                    );
                    if tok_present || scope_present {
                        let tok_bytes = read_confined_regular_file_nofollow(&auth_dir, "antigravity-oauth-token", 1_048_576)?;
                        let scope_bytes = read_confined_regular_file_nofollow(&auth_dir, "credential-user-scope", 1_048_576)?;
                        write_confined_file(
                            home_dir,
                            Path::new(".gemini/antigravity-cli/antigravity-oauth-token"),
                            &tok_bytes,
                            0o600,
                        )?;
                        write_confined_file(
                            home_dir,
                            Path::new(".config/antigravity/credential-user-scope"),
                            &scope_bytes,
                            0o600,
                        )?;
                    }
                }
            }
        }
        InteractiveCliAdapterKind::ClaudeStreamJson => {
            let claude_dir = home_dir.join(".claude");
            let projects_dir = claude_dir.join("projects");
            fs::create_dir_all(&projects_dir)?;
            let _ = fs::set_permissions(&claude_dir, fs::Permissions::from_mode(0o700));
            let _ = fs::set_permissions(&projects_dir, fs::Permissions::from_mode(0o700));
        }
    }
    Ok(())
}

/// Stage an isolated read-only/scratch checkout for `DisposableRunner`, pinning to `pinned_sha`
/// from `<state_dir>/mirrors/<owner>__<repo>.git` (or cloning an explicitly configured repo dir)
/// so the container NEVER mounts a writable host repository directory.
fn stage_isolated_workspace_checkout_owned(
    repo: Option<&str>,
    pinned_sha: Option<&str>,
    state_dir: Option<&Path>,
    workspace_checkout_dir: Option<&Path>,
    workspace_dest: &Path,
    deadline: Instant,
) -> Result<Option<PathBuf>, SessionRuntimeError> {
    let pinned_sha = pinned_sha.map(str::trim).filter(|s| !s.is_empty());

    // 1. Prefer authoritative host bare mirror (`<state_dir>/mirrors/<owner>__<repo>.git`).
    if let (Some(repo_slug), Some(state_dir)) = (
        repo.map(str::trim).filter(|s| !s.is_empty()),
        state_dir,
    ) && let Some((owner, repo_name)) = repo_slug.split_once('/')
    {
        let store = BareMirrorStore::in_state_dir(state_dir);
        if let Ok(mirror_path) = store.repo_mirror_path(owner, repo_name)
            && mirror_path.is_dir()
        {
            clone_isolated_checkout(&mirror_path, workspace_dest, pinned_sha, deadline)?;
            return Ok(Some(workspace_dest.to_path_buf()));
        }
    }

    // 2. Fallback to configured workspace_checkout_dir (cloning if pinned_sha requested, else
    // mounted strictly `:ro` so host repo files cannot be modified by the container).
    if let Some(src_dir) = workspace_checkout_dir {
        if let Some(sha) = pinned_sha
            && src_dir.join(".git").exists()
        {
            clone_isolated_checkout(src_dir, workspace_dest, Some(sha), deadline)?;
            return Ok(Some(workspace_dest.to_path_buf()));
        }
        return Ok(Some(src_dir.to_path_buf()));
    }

    Ok(None)
}

fn clone_isolated_checkout(
    src_git_dir: &Path,
    dest_dir: &Path,
    pinned_sha: Option<&str>,
    deadline: Instant,
) -> Result<(), SessionRuntimeError> {
    if Instant::now() >= deadline {
        return Err(SessionRuntimeError::Executor(
            "workspace staging deadline exceeded before git clone".into(),
        ));
    }
    if dest_dir.exists() {
        let _ = fs::remove_dir_all(dest_dir);
    }
    let clone_out = std::process::Command::new("git")
        .args(["clone", "--no-hardlinks", "--quiet"])
        .arg(src_git_dir)
        .arg(dest_dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .map_err(|e| {
            SessionRuntimeError::Executor(format!("failed to spawn git clone for workspace: {e}"))
        })?;
    if !clone_out.status.success() {
        return Err(SessionRuntimeError::Executor(format!(
            "failed to stage isolated workspace checkout: {}",
            scrub_secrets(String::from_utf8_lossy(&clone_out.stderr).trim())
        )));
    }
    if Instant::now() >= deadline {
        return Err(SessionRuntimeError::Executor(
            "workspace staging deadline exceeded after git clone".into(),
        ));
    }
    if let Some(sha) = pinned_sha {
        let co_out = std::process::Command::new("git")
            .arg("-C")
            .arg(dest_dir)
            .args(["checkout", "--quiet", "--detach", sha])
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .map_err(|e| {
                SessionRuntimeError::Executor(format!(
                    "failed to spawn git checkout for pinned_sha '{sha}': {e}"
                ))
            })?;
        if !co_out.status.success() {
            return Err(SessionRuntimeError::Executor(format!(
                "failed to checkout pinned_sha '{sha}' in isolated workspace: {}",
                scrub_secrets(String::from_utf8_lossy(&co_out.stderr).trim())
            )));
        }
    }
    if Instant::now() >= deadline {
        return Err(SessionRuntimeError::Executor(
            "workspace staging deadline exceeded before stripping git origin".into(),
        ));
    }
    // Strip host origin path from staged `.git/config`.
    let _ = std::process::Command::new("git")
        .arg("-C")
        .arg(dest_dir)
        .args(["remote", "remove", "origin"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output();
    Ok(())
}

fn sanitize_path_segment(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(48)
        .collect();
    if cleaned.is_empty() {
        "session".to_string()
    } else {
        cleaned
    }
}

/// Real ephemeral disposable-container [`SessionTurnExecutor`] spawning `docker run -i --rm --init ...`,
/// streaming stdout line-by-line asynchronously while the container executes, wiring `tsf-mcp-session`
/// config, staging/capturing allowlisted continuation artifacts, and enforcing exit-code verification.
pub struct DockerSessionContainerExecutor {
    config: DockerSessionContainerConfig,
}

impl DockerSessionContainerExecutor {
    pub fn new(config: DockerSessionContainerConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &DockerSessionContainerConfig {
        &self.config
    }

    /// Maximum time allowed for `docker rm -f` teardown so a hung Docker daemon cannot outlive
    /// the Temporal activity deadline (#13).
    const DOCKER_TEARDOWN_MAX_TIMEOUT: Duration = Duration::from_secs(10);
    /// Short bounded teardown grace when `attempt_deadline` has already elapsed during streaming,
    /// ensuring `docker rm -f` still gets a chance to stop the container without hanging (#13).
    const DOCKER_TEARDOWN_MIN_GRACE: Duration = Duration::from_millis(500);
    const DOCKER_TEARDOWN_EXPIRED_GRACE: Duration = Duration::from_secs(2);

    fn teardown_budget_for_deadline(attempt_deadline: Instant, attempt_budget: Duration) -> Duration {
        let remaining = attempt_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            attempt_budget
                .min(Self::DOCKER_TEARDOWN_EXPIRED_GRACE)
                .max(Self::DOCKER_TEARDOWN_MIN_GRACE)
        } else {
            remaining
                .min(Self::DOCKER_TEARDOWN_MAX_TIMEOUT)
                .max(Self::DOCKER_TEARDOWN_MIN_GRACE)
        }
    }

    async fn kill_docker_container(docker_bin: &Path, container_name: &str) -> Result<(), String> {
        Self::kill_docker_container_bounded(
            docker_bin,
            container_name,
            Self::DOCKER_TEARDOWN_MAX_TIMEOUT,
        )
        .await
    }

    async fn kill_docker_container_bounded(
        docker_bin: &Path,
        container_name: &str,
        max_wait: Duration,
    ) -> Result<(), String> {
        let budget = max_wait.min(Self::DOCKER_TEARDOWN_MAX_TIMEOUT);
        let child = TokioCommand::new(docker_bin)
            .args(["rm", "-f", container_name])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("failed to spawn docker rm -f {container_name}: {e}"))?;
        let out = match tokio::time::timeout(budget, child.wait_with_output()).await {
            Ok(Ok(out)) => out,
            Ok(Err(e)) => {
                return Err(format!("failed to run docker rm -f {container_name}: {e}"));
            }
            Err(_) => {
                return Err(format!(
                    "docker rm -f {container_name} timed out after {}ms",
                    budget.as_millis()
                ));
            }
        };
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if !stderr.contains("No such container") {
                return Err(scrub_secrets(stderr.trim()));
            }
        }
        Ok(())
    }
}

impl Default for DockerSessionContainerExecutor {
    fn default() -> Self {
        Self::new(DockerSessionContainerConfig::default())
    }
}

impl SessionTurnExecutor for DockerSessionContainerExecutor {
    fn execute_attempt<'a>(
        &'a self,
        req: ExecuteTurnAttemptRequest,
        cancel: TurnCancellationToken,
    ) -> BoxRuntimeFuture<'a, Result<ExecuteTurnAttemptOutput, SessionRuntimeError>> {
        let (tx, _rx) = mpsc::unbounded_channel();
        self.execute_attempt_streaming(req, cancel, tx)
    }

    fn execute_attempt_streaming<'a>(
        &'a self,
        req: ExecuteTurnAttemptRequest,
        cancel: TurnCancellationToken,
        line_tx: mpsc::UnboundedSender<String>,
    ) -> BoxRuntimeFuture<'a, Result<ExecuteTurnAttemptOutput, SessionRuntimeError>> {
        Box::pin(async move {
            validate_session_execution_mode(req.profile, req.execution_mode)?;
            validate_session_harness(
                req.profile,
                req.adapter_kind.harness_str(),
                self.config.allow_claude_opt_in,
            )?;
            if cancel.is_cancelled() {
                return Ok(ExecuteTurnAttemptOutput {
                    interrupted: true,
                    ..Default::default()
                });
            }

            // Compute a single attempt deadline BEFORE staging so staging + container execution
            // never exceeds the enclosing turn/activity deadline (#9).
            let attempt_budget = match req.remaining_timeout {
                Some(rem) => rem.min(MAX_SESSION_TURN_TIMEOUT),
                None => match req.timeout_secs {
                    Some(secs) => Duration::from_secs(secs.clamp(
                        MIN_SESSION_TURN_TIMEOUT_SECS,
                        MAX_SESSION_TURN_TIMEOUT_SECS,
                    )),
                    None => self.config.turn_timeout.min(MAX_SESSION_TURN_TIMEOUT),
                },
            };
            if attempt_budget.is_zero() {
                return Ok(ExecuteTurnAttemptOutput {
                    timed_out: true,
                    ..Default::default()
                });
            }
            let attempt_deadline = Instant::now() + attempt_budget;

            let is_bootstrap = req.execution_mode == SessionExecutionMode::BootstrapContainer;

            // 1. For DisposableRunner ONLY: create ephemeral per-turn staging dirs, stage provider
            // credentials + isolated read-only/pinned workspace checkout, restore verified
            // continuation files, start per-turn host-brokered `tsf-mcp-session` Unix socket
            // (when state_dir + ledger are configured), and stage `tsf-mcp-session.json`.
            // For BootstrapContainer: mount ZERO host directories and NEVER bind/mount broker socket!
            let mut staging: Option<EphemeralTurnStagingDir> = None;
            let mut staged_workspace: Option<PathBuf> = None;
            let mut broker_guard: Option<McpSessionHostBroker> = None;
            let mut bootstrap_mcp_mux: Option<BootstrapStdioMcpMux> = None;
            let mut bootstrap_env_file: Option<EphemeralBootstrapEnvFile> = None;
            let mut egress_proxy_guard: Option<BootstrapEgressProxySidecar> = None;
            let yield_signal = TurnYieldSignal::new();

            if is_bootstrap {
                // Round-5 #14: Enforce B2 skip -> B3 skip invariant fail-closed across BOTH
                // `<state_dir>/bootstrap-checkpoint.json` (failing closed on corrupt/unreadable
                // checkpoint!) AND `RunsLedger` `bootstrap_steps` (`B2 == skipped`) BEFORE
                // resolving images, touching Docker, or staging any Codex credentials!
                ensure_b3_not_disabled_by_b2_skip(
                    self.config.state_dir.as_deref(),
                    self.config.ledger.as_ref(),
                )?;

                // Round-5 #7: Enforce Spec §5.2 `gpt-6.3-astra` High model policy fail-closed.
                enforce_bootstrap_codex_model(req.model.as_deref())?;

                // Spec #8: Validate non-root numeric `--user` before touching Docker.
                validate_non_root_numeric_user(&self.config.bootstrap_user)?;

                // Validate digest-pinned bootstrap image before inspecting network or staging env.
                let pinned_image = resolve_bootstrap_container_image(
                    Some(self.config.bootstrap_image.as_str()).filter(|s| !s.trim().is_empty()),
                    self.config.state_dir.as_deref(),
                )?;
                // Spec #7 & #14: Resolve base restricted `--internal` egress network dynamically
                // (explicit -> Stage B1 bootstrap-checkpoint.json -> default) and verify it
                // carries `Internal=true`, `gateway_mode_ipv4=isolated`, `Driver=bridge`,
                // all 3 `tsf.*` labels, and zero unexpected attached containers.
                let net = resolve_bootstrap_egress_network(
                    self.config.state_dir.as_deref(),
                    self.config.egress_network.as_deref(),
                )?;
                let docker_bin = self.config.docker_bin.clone();
                let verifier = self.config.egress_network_verifier.clone();
                let net_for_verify = net.clone();
                let remaining_for_net =
                    attempt_deadline.saturating_duration_since(Instant::now());
                if remaining_for_net.is_zero() {
                    return Ok(ExecuteTurnAttemptOutput {
                        timed_out: true,
                        ..Default::default()
                    });
                }
                let net_cmd_timeout = remaining_for_net.min(DEFAULT_SIDECAR_DOCKER_CMD_TIMEOUT);
                let verify_task = tokio::task::spawn_blocking(move || match verifier {
                    Some(v) => v(&docker_bin, &net_for_verify),
                    None => verify_docker_bootstrap_egress_network_with_timeout(
                        &docker_bin,
                        &net_for_verify,
                        net_cmd_timeout,
                    ),
                });
                match tokio::time::timeout(remaining_for_net, verify_task).await {
                    Ok(Ok(Ok(()))) => {}
                    Ok(Ok(Err(reason))) => {
                        return Err(SessionRuntimeError::Executor(reason));
                    }
                    Ok(Err(join_err)) => {
                        return Err(SessionRuntimeError::Executor(format!(
                            "bootstrap egress network verification task failed: {join_err}"
                        )));
                    }
                    Err(_elapsed) => {
                        return Ok(ExecuteTurnAttemptOutput {
                            timed_out: true,
                            ..Default::default()
                        });
                    }
                }

                // Round-7 P1 #2 (Spec §§1.4 & 5.3): Construct zero-TCP in-process reverse-pipe
                // `BootstrapStdioMcpMux` scoped strictly to `SessionProfile::HostOnboarding`
                // (`get_session_context`, `get_host_facts`, `validate_configuration`,
                // `propose_host_operation`, `request_operator_question`) backed by
                // `McpSessionServer` (ZERO TCP sockets, ZERO host mounts!).
                if let Some(ledger) = self.config.ledger.as_ref() {
                    let principal = req
                        .authorized_principal
                        .clone()
                        .unwrap_or_else(|| LOCAL_UDS_OPERATOR_PRINCIPAL.to_string());
                    bootstrap_mcp_mux = Some(BootstrapStdioMcpMux::new_for_turn(
                        self.config.state_dir.clone(),
                        Arc::clone(ledger),
                        &req.session_id,
                        &req.turn_id,
                        principal,
                        Some(yield_signal.clone()),
                    ));
                }

                // Spec #7, #10, #11, #12 & Round-7 P1 #2: Create an exclusive per-turn isolated
                // Docker network (`tsf-bootstrap-turn-<short_turn_id>`, `--internal` +
                // `gateway_mode_ipv4=isolated`) and start the per-turn dual-homed strict
                // `CONNECT chatgpt.com:443`-only egress proxy sidecar (ZERO host loopback access!),
                // verifying post-sidecar network membership BEFORE staging credentials!
                let remaining_for_proxy =
                    attempt_deadline.saturating_duration_since(Instant::now());
                if remaining_for_proxy.is_zero() {
                    if let Some(mux) = bootstrap_mcp_mux.take() {
                        mux.shutdown();
                    }
                    return Ok(ExecuteTurnAttemptOutput {
                        timed_out: true,
                        ..Default::default()
                    });
                }
                let proxy_cmd_timeout = remaining_for_proxy.min(DEFAULT_SIDECAR_DOCKER_CMD_TIMEOUT);
                let proxy_docker_bin = self.config.docker_bin.clone();
                let proxy_scratch = self.config.scratch_root.clone();
                let proxy_image = pinned_image.clone();
                let proxy_base_name = req.container_name.clone();
                let proxy_owner_wf = req.owner_workflow_id.clone();
                let proxy_sid = req.session_id.clone();
                let proxy_tid = req.turn_id.clone();
                let proxy_task = tokio::task::spawn_blocking(move || {
                    BootstrapEgressProxySidecar::start_for_turn_with_timeout(
                        &proxy_docker_bin,
                        proxy_scratch.as_deref(),
                        &proxy_image,
                        &proxy_base_name,
                        &proxy_owner_wf,
                        &proxy_sid,
                        &proxy_tid,
                        proxy_cmd_timeout,
                    )
                });
                match tokio::time::timeout(remaining_for_proxy, proxy_task).await {
                    Ok(Ok(Ok(sidecar))) => {
                        egress_proxy_guard = Some(sidecar);
                    }
                    Ok(Ok(Err(err))) => {
                        if let Some(mux) = bootstrap_mcp_mux.take() {
                            mux.shutdown();
                        }
                        return Err(err);
                    }
                    Ok(Err(join_err)) => {
                        if let Some(mux) = bootstrap_mcp_mux.take() {
                            mux.shutdown();
                        }
                        return Err(SessionRuntimeError::Executor(format!(
                            "bootstrap egress proxy startup task failed: {join_err}"
                        )));
                    }
                    Err(_elapsed) => {
                        if let Some(mux) = bootstrap_mcp_mux.take() {
                            mux.shutdown();
                        }
                        return Ok(ExecuteTurnAttemptOutput {
                            timed_out: true,
                            ..Default::default()
                        });
                    }
                }

                // Spec #7, #10, #11, #14: Stage authenticated HTTPS_PROXY / https_proxy and
                // optional refreshless Codex auth strictly inside an exclusive `O_NOFOLLOW` 0600
                // zero-shredded `--env-file`! (MCP uses reverse stdio pipes — zero HTTP secrets.)
                bootstrap_env_file = EphemeralBootstrapEnvFile::create_for_bootstrap_turn_with_ledger(
                    self.config.scratch_root.as_deref(),
                    self.config.state_dir.as_deref(),
                    &req.session_id,
                    &req.turn_id,
                    egress_proxy_guard
                        .as_ref()
                        .map(BootstrapEgressProxySidecar::endpoint),
                    self.config.ledger.as_ref(),
                )?;
            } else {
                let st = EphemeralTurnStagingDir::create(
                    self.config.scratch_root.as_deref(),
                    &req.session_id,
                    &req.turn_id,
                )?;
                stage_provider_credentials_into_home(
                    self.config.state_dir.as_deref(),
                    &st.home_dir,
                    req.adapter_kind,
                )?;
                let remaining_for_staging =
                    attempt_deadline.saturating_duration_since(Instant::now());
                if remaining_for_staging.is_zero() {
                    return Ok(ExecuteTurnAttemptOutput {
                        timed_out: true,
                        ..Default::default()
                    });
                }
                let stage_repo = req.repo.clone();
                let stage_pinned_sha = req.pinned_sha.clone();
                let stage_state_dir = self.config.state_dir.clone();
                let stage_workspace_checkout = self.config.workspace_checkout_dir.clone();
                let stage_dest = st.workspace_dir.clone();
                let stage_task = tokio::task::spawn_blocking(move || {
                    stage_isolated_workspace_checkout_owned(
                        stage_repo.as_deref(),
                        stage_pinned_sha.as_deref(),
                        stage_state_dir.as_deref(),
                        stage_workspace_checkout.as_deref(),
                        &stage_dest,
                        attempt_deadline,
                    )
                });
                staged_workspace =
                    match tokio::time::timeout(remaining_for_staging, stage_task).await {
                        Ok(Ok(res)) => res?,
                        Ok(Err(join_err)) => {
                            return Err(SessionRuntimeError::Executor(format!(
                                "isolated workspace staging task failed: {join_err}"
                            )));
                        }
                        Err(_elapsed) => {
                            return Ok(ExecuteTurnAttemptOutput {
                                timed_out: true,
                                ..Default::default()
                            });
                        }
                    };
                if let Some(ref bundle) = req.restored_continuation {
                    stage_restored_continuation_dir(&st.continuation_dir, bundle)?;
                }

                // Start per-turn host-brokered `tsf-mcp-session` Unix socket when host state_dir +
                // authoritative RunsLedger are configured, wired with cooperative `yield_signal`
                // so `approval.requested` / `question.requested` immediately releases capacity!
                if let (Some(state_dir), Some(ledger)) =
                    (self.config.state_dir.as_deref(), self.config.ledger.as_ref())
                {
                    let principal = req
                        .authorized_principal
                        .clone()
                        .unwrap_or_else(|| format!("session:{}", req.session_id));
                    let mut mcp_ctx = McpSessionContext::new(&req.session_id, req.profile, principal)
                        .with_turn_id(&req.turn_id)
                        .with_state_dir(state_dir);
                    if let Some(ref proj) = req.project_id {
                        mcp_ctx = mcp_ctx.with_project_id(proj);
                    }
                    if let Some(ref repo) = req.repo {
                        mcp_ctx = mcp_ctx.with_repo(repo);
                    }
                    if let Some(ref ws) = staged_workspace {
                        mcp_ctx = mcp_ctx.with_workspace_root(ws);
                    }
                    let broker = McpSessionHostBroker::bind_for_turn_with_yield(
                        state_dir,
                        &req.turn_id,
                        mcp_ctx,
                        Arc::clone(ledger),
                        Some(yield_signal.clone()),
                    )
                    .map_err(|e| {
                        SessionRuntimeError::Executor(format!(
                            "failed to bind per-turn MCP session host broker: {e}"
                        ))
                    })?;
                    broker_guard = Some(broker);
                }

                let broker_sock_container = broker_guard
                    .as_ref()
                    .map(|_| CONTAINER_MCP_BROKER_SOCKET_PATH);
                let mcp_json = render_mcp_session_config_json(
                    &self.config.tsf_bin_container_path,
                    req.profile,
                    &req.session_id,
                    &req.turn_id,
                    broker_sock_container,
                );
                write_confined_file(
                    &st.mcp_dir,
                    Path::new("tsf-mcp-session.json"),
                    mcp_json.as_bytes(),
                    0o600,
                )?;

                // Wire host-brokered `tsf-session` MCP config for AGY inside staged ephemeral dirs
                // (`.agents/mcp_config.json`, `$HOME/.gemini/config/mcp_config.json`,
                // `$AGY_HOME/mcp_config.json`, and ephemeral cloned workspace `.agents/mcp_config.json`).
                // All writes use `write_confined_file` (no symlink traversal, `O_NOFOLLOW`) so a
                // malicious repository containing `.agents -> /outside` fails closed without ever
                // writing or chmod'ing outside the staged checkout (#5).
                if req.adapter_kind == InteractiveCliAdapterKind::AgyStreamJson {
                    let agy_mcp_json = render_agy_mcp_session_config_json(
                        &self.config.tsf_bin_container_path,
                        req.profile,
                        &req.session_id,
                        &req.turn_id,
                        broker_sock_container,
                    );
                    let agy_bytes = agy_mcp_json.as_bytes();
                    write_confined_file(
                        &st.mcp_dir,
                        Path::new(".agents/mcp_config.json"),
                        agy_bytes,
                        0o600,
                    )?;
                    write_confined_file(
                        &st.home_dir,
                        Path::new(".agents/mcp_config.json"),
                        agy_bytes,
                        0o600,
                    )?;
                    write_confined_file(
                        &st.home_dir,
                        Path::new(".gemini/config/mcp_config.json"),
                        agy_bytes,
                        0o600,
                    )?;
                    write_confined_file(
                        &st.home_dir,
                        Path::new(".gemini/antigravity-cli/mcp_config.json"),
                        agy_bytes,
                        0o600,
                    )?;
                    if staged_workspace.as_deref() == Some(st.workspace_dir.as_path()) {
                        write_confined_file(
                            &st.workspace_dir,
                            Path::new(".agents/mcp_config.json"),
                            agy_bytes,
                            0o600,
                        )?;
                    }
                }
                staging = Some(st);
            }

            // 2. Compute remaining execution budget from `attempt_deadline` (20m default / 35m max,
            //    Spec §2.5), build CLI invocation and hardened `docker run -i --rm --init` argv.
            let effective_timeout = attempt_deadline.saturating_duration_since(Instant::now());
            if effective_timeout.is_zero() {
                if let Some(broker) = broker_guard.take() {
                    broker.shutdown().await;
                }
                if let Some(mux) = bootstrap_mcp_mux.take() {
                    mux.shutdown();
                }
                drop(egress_proxy_guard.take());
                drop(bootstrap_env_file.take());
                return Ok(ExecuteTurnAttemptOutput {
                    timed_out: true,
                    ..Default::default()
                });
            }
            let broker_sock_container = broker_guard
                .as_ref()
                .map(|_| CONTAINER_MCP_BROKER_SOCKET_PATH);
            let mcp_config_opt = (!is_bootstrap).then_some(CONTAINER_MCP_CONFIG_PATH);
            let cli_timeout_secs = effective_timeout
                .as_secs()
                .saturating_add(u64::from(effective_timeout.subsec_nanos() > 0))
                .clamp(1, MAX_SESSION_TURN_TIMEOUT_SECS);
            let invocation = build_cli_turn_invocation_for_session(
                req.adapter_kind,
                &req.prompt,
                req.cli_session_ref.as_deref(),
                mcp_config_opt,
                &self.config.tsf_bin_container_path,
                broker_sock_container,
                req.profile,
                &req.session_id,
                &req.turn_id,
                cli_timeout_secs,
            );
            let run_args = build_session_container_run_args_with_egress_proxy(
                &req,
                &self.config,
                &invocation,
                staging.as_ref().map(|s| s.home_dir.as_path()),
                staging.as_ref().map(|s| s.continuation_dir.as_path()),
                staging.as_ref().map(|s| s.mcp_dir.as_path()),
                staged_workspace.as_deref(),
                broker_guard.as_ref().map(|b| b.socket_path()),
                bootstrap_env_file.as_ref().map(EphemeralBootstrapEnvFile::path),
                egress_proxy_guard
                    .as_ref()
                    .map(BootstrapEgressProxySidecar::endpoint),
            )?;

            // Recheck cancellation and ledger eligibility IMMEDIATELY before spawning Docker
            // so a turn interrupted during workspace/auth staging never launches a container (#11),
            // without misclassifying real SQLite errors as operator interruptions (#5).
            if cancel.is_cancelled() {
                return Ok(ExecuteTurnAttemptOutput {
                    stdout_lines: Vec::new(),
                    extracted_continuation_files: BTreeMap::new(),
                    resume_failed_reason: None,
                    cli_session_ref: None,
                    interrupted: true,
                    timed_out: false,
                    yielded_reason: None,
                    exit_code: None,
                    stderr_tail: None,
                    continuation_oversized: false,
                });
            }
            if let Some(ledger) = &self.config.ledger {
                let check_res = {
                    let guard = ledger.lock().expect("runs-ledger mutex");
                    guard.ensure_turn_active_for_spawn(&req.session_id, &req.turn_id)
                };
                match check_res {
                    Ok(()) => {}
                    Err(SessionLedgerError::Conflict(_)) => {
                        return Ok(ExecuteTurnAttemptOutput {
                            stdout_lines: Vec::new(),
                            extracted_continuation_files: BTreeMap::new(),
                            resume_failed_reason: None,
                            cli_session_ref: None,
                            interrupted: true,
                            timed_out: false,
                            yielded_reason: None,
                            exit_code: None,
                            stderr_tail: None,
                            continuation_oversized: false,
                        });
                    }
                    Err(other) => {
                        return Err(SessionRuntimeError::Ledger(other));
                    }
                }
            }
            if cancel.is_cancelled() {
                return Ok(ExecuteTurnAttemptOutput {
                    stdout_lines: Vec::new(),
                    extracted_continuation_files: BTreeMap::new(),
                    resume_failed_reason: None,
                    cli_session_ref: None,
                    interrupted: true,
                    timed_out: false,
                    yielded_reason: None,
                    exit_code: None,
                    stderr_tail: None,
                    continuation_oversized: false,
                });
            }

            // 3. Spawn real ephemeral container with piped stdin/stdout/stderr.
            let mut child = TokioCommand::new(&self.config.docker_bin)
                .args(&run_args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .map_err(|e| {
                    SessionRuntimeError::Executor(format!(
                        "failed to spawn session container via '{}': {e}",
                        self.config.docker_bin.display()
                    ))
                })?;

            // Drain stderr concurrently (bounded to 16 KiB) to prevent pipe deadlock.
            let stderr_task = child.stderr.take().map(|mut stderr| {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    const MAX_STDERR_BYTES: usize = 16 * 1024;
                    while let Ok(n) = stderr.read(&mut chunk).await {
                        if n == 0 {
                            break;
                        }
                        if buf.len() < MAX_STDERR_BYTES {
                            let take = (MAX_STDERR_BYTES - buf.len()).min(n);
                            buf.extend_from_slice(&chunk[..take]);
                        }
                    }
                    String::from_utf8_lossy(&buf).to_string()
                })
            });

            let stdout = child.stdout.take().ok_or_else(|| {
                SessionRuntimeError::Executor("container stdout pipe unavailable".into())
            })?;
            let mut stdin_opt = child.stdin.take();
            let mut lines_reader = BufReader::new(stdout).lines();
            let mut stdout_lines = Vec::new();
            let mut interrupted = false;
            let mut timed_out = false;
            let mut yielded_reason: Option<TurnYieldReason> = None;

            // 4. Execute streaming loop (with real interactive Codex app-server JSON-RPC handshake
            // keeping stdin open across `initialize` -> `initialized` -> `thread/start|resume` ->
            // `turn/start` with extracted `threadId`), strictly bounded by `effective_timeout`!
            let stream_result: Result<Result<(), SessionRuntimeError>, tokio::time::error::Elapsed> =
                tokio::time::timeout(effective_timeout, async {
                    if req.adapter_kind == InteractiveCliAdapterKind::CodexAppServer {
                        #[derive(Clone, Copy, PartialEq, Eq)]
                        enum CodexHandshakeStage {
                            WaitingInitialize,
                            WaitingThread,
                            StreamingTurn,
                        }

                        // Step 1: Send `initialize` (id = 1) while keeping stdin open.
                        if let Some(stdin) = stdin_opt.as_mut() {
                            let init_frame = json!({
                                "jsonrpc": "2.0",
                                "id": 1,
                                "method": "initialize",
                                "params": {
                                    "clientInfo": {
                                        "name": "tsf",
                                        "version": "0.1.0"
                                    }
                                }
                            })
                            .to_string()
                                + "\n";
                            stdin.write_all(init_frame.as_bytes()).await.map_err(|e| {
                                SessionRuntimeError::Executor(format!(
                                    "failed writing codex initialize frame to '{}': {e}",
                                    req.container_name
                                ))
                            })?;
                            stdin.flush().await.map_err(|e| {
                                SessionRuntimeError::Executor(format!(
                                    "failed flushing codex initialize frame to '{}': {e}",
                                    req.container_name
                                ))
                            })?;
                        }

                        let mut stage = CodexHandshakeStage::WaitingInitialize;
                        loop {
                            tokio::select! {
                                _ = cancel.cancelled() => {
                                    interrupted = true;
                                    break;
                                }
                                reason = yield_signal.yielded() => {
                                    yielded_reason = Some(reason);
                                    break;
                                }
                                next = lines_reader.next_line() => {
                                    match next {
                                        Ok(Some(line)) => {
                                            if let Some(ref mux) = bootstrap_mcp_mux
                                                && let Some(resp_line) =
                                                    mux.handle_reverse_pipe_line_async(line.clone()).await
                                            {
                                                if let Some(stdin) = stdin_opt.as_mut() {
                                                    let _ = stdin.write_all(resp_line.as_bytes()).await;
                                                    let _ = stdin.flush().await;
                                                }
                                                continue;
                                            }
                                            let _ = line_tx.send(line.clone());
                                            stdout_lines.push(line.clone());

                                            if let Ok(val) = serde_json::from_str::<Value>(line.trim()) {
                                                match stage {
                                                    CodexHandshakeStage::WaitingInitialize => {
                                                        if val.get("id") == Some(&json!(1)) {
                                                            if val.get("error").is_some() {
                                                                drop(stdin_opt.take());
                                                                stage = CodexHandshakeStage::StreamingTurn;
                                                            } else if let Some(stdin) = stdin_opt.as_mut() {
                                                                // Step 2: Send exact `initialized` notification + `thread/start` or `thread/resume` (id = 2).
                                                                let initialized_frame = json!({
                                                                    "jsonrpc": "2.0",
                                                                    "method": "initialized",
                                                                    "params": {}
                                                                })
                                                                .to_string()
                                                                    + "\n";
                                                                let thread_frame = if let Some(tid) = req
                                                                    .cli_session_ref
                                                                    .as_deref()
                                                                    .map(str::trim)
                                                                    .filter(|s| !s.is_empty())
                                                                {
                                                                    let mut params = json!({ "threadId": tid, "sandbox": "read-only" });
                                                                    if is_bootstrap {
                                                                        params["model"] = json!(BOOTSTRAP_CODEX_MODEL);
                                                                    }
                                                                    json!({
                                                                        "jsonrpc": "2.0",
                                                                        "id": 2,
                                                                        "method": "thread/resume",
                                                                        "params": params
                                                                    })
                                                                } else {
                                                                    let mut params = json!({ "sandbox": "read-only" });
                                                                    if is_bootstrap {
                                                                        params["model"] = json!(BOOTSTRAP_CODEX_MODEL);
                                                                    }
                                                                    json!({
                                                                        "jsonrpc": "2.0",
                                                                        "id": 2,
                                                                        "method": "thread/start",
                                                                        "params": params
                                                                    })
                                                                }
                                                                .to_string()
                                                                    + "\n";
                                                                stdin.write_all(initialized_frame.as_bytes()).await.map_err(|e| {
                                                                    SessionRuntimeError::Executor(format!(
                                                                        "failed writing codex initialized frame to '{}': {e}",
                                                                        req.container_name
                                                                    ))
                                                                })?;
                                                                stdin.write_all(thread_frame.as_bytes()).await.map_err(|e| {
                                                                    SessionRuntimeError::Executor(format!(
                                                                        "failed writing codex thread frame to '{}': {e}",
                                                                        req.container_name
                                                                    ))
                                                                })?;
                                                                stdin.flush().await.map_err(|e| {
                                                                    SessionRuntimeError::Executor(format!(
                                                                        "failed flushing codex thread frame to '{}': {e}",
                                                                        req.container_name
                                                                    ))
                                                                })?;
                                                                stage = CodexHandshakeStage::WaitingThread;
                                                            }
                                                        }
                                                    }
                                                    CodexHandshakeStage::WaitingThread => {
                                                        if val.get("id") == Some(&json!(2)) {
                                                            if val.get("error").is_some() {
                                                                drop(stdin_opt.take());
                                                                stage = CodexHandshakeStage::StreamingTurn;
                                                            } else {
                                                                let extracted_tid = val
                                                                    .pointer("/result/thread/id")
                                                                    .or_else(|| val.pointer("/result/threadId"))
                                                                    .and_then(Value::as_str)
                                                                    .map(str::trim)
                                                                    .filter(|s| !s.is_empty())
                                                                    .or_else(|| {
                                                                        req.cli_session_ref
                                                                            .as_deref()
                                                                            .map(str::trim)
                                                                            .filter(|s| !s.is_empty())
                                                                    });
                                                                let Some(thread_id) = extracted_tid else {
                                                                    drop(stdin_opt.take());
                                                                    return Err(SessionRuntimeError::Executor(
                                                                        "codex app-server thread/start response missing threadId".into(),
                                                                    ));
                                                                };
                                                                // Step 3: Send `turn/start` (id = 3) WITH extracted `threadId` + prompt!
                                                                if let Some(stdin) = stdin_opt.as_mut() {
                                                                    let mut turn_params = json!({
                                                                        "threadId": thread_id,
                                                                        "input": [{ "type": "text", "text": req.prompt }],
                                                                        "sandboxPolicy": { "type": "readOnly", "networkAccess": false }
                                                                    });
                                                                    if is_bootstrap {
                                                                        turn_params["model"] = json!(BOOTSTRAP_CODEX_MODEL);
                                                                        turn_params["effort"] = json!(BOOTSTRAP_CODEX_REASONING_EFFORT);
                                                                    }
                                                                    let turn_frame = json!({
                                                                        "jsonrpc": "2.0",
                                                                        "id": 3,
                                                                        "method": "turn/start",
                                                                        "params": turn_params
                                                                    })
                                                                    .to_string()
                                                                        + "\n";
                                                                    stdin.write_all(turn_frame.as_bytes()).await.map_err(|e| {
                                                                        SessionRuntimeError::Executor(format!(
                                                                            "failed writing codex turn/start frame to '{}': {e}",
                                                                            req.container_name
                                                                        ))
                                                                    })?;
                                                                    stdin.flush().await.map_err(|e| {
                                                                        SessionRuntimeError::Executor(format!(
                                                                            "failed flushing codex turn/start frame to '{}': {e}",
                                                                            req.container_name
                                                                        ))
                                                                    })?;
                                                                }
                                                                stage = CodexHandshakeStage::StreamingTurn;
                                                            }
                                                        }
                                                    }
                                                    CodexHandshakeStage::StreamingTurn => {
                                                        // Step 4: Close stdin once terminal turn notification/error arrives.
                                                        let is_terminal = matches!(
                                                            val.get("method").and_then(Value::as_str),
                                                            Some("turn/completed" | "turn/failed" | "turn/interrupted")
                                                        ) || (val.get("id") == Some(&json!(3))
                                                            && val.get("error").is_some());
                                                        if is_terminal {
                                                            if is_bootstrap && bootstrap_mcp_mux.is_some() {
                                                                if let Some(stdin) = stdin_opt.as_mut() {
                                                                    let eof_frame = format!(
                                                                        "{BOOTSTRAP_MCP_CHILD_STDIN_EOF_FRAME}\n"
                                                                    );
                                                                    let _ = stdin.write_all(eof_frame.as_bytes()).await;
                                                                    let _ = stdin.flush().await;
                                                                }
                                                            } else {
                                                                drop(stdin_opt.take());
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        Ok(None) => break,
                                        Err(e) => {
                                            return Err(SessionRuntimeError::Executor(format!(
                                                "error reading container stdout stream: {e}"
                                            )));
                                        }
                                    }
                                }
                            }
                        }
                        drop(stdin_opt.take());
                    } else {
                        // Non-app-server adapters (`codex exec`, `agy`, `claude`): write one-shot
                        // stdin payload (if any), signal child stdin EOF (keeping reverse-pipe
                        // container stdin open for BootstrapContainer MCP responses!), and stream
                        // stdout line-by-line.
                        if is_bootstrap && bootstrap_mcp_mux.is_some() {
                            if let Some(stdin) = stdin_opt.as_mut() {
                                if let Some(payload) = invocation.stdin_payload.as_deref() {
                                    stdin.write_all(payload.as_bytes()).await.map_err(|e| {
                                        SessionRuntimeError::Executor(format!(
                                            "failed to write CLI stdin to container '{}': {e}",
                                            req.container_name
                                        ))
                                    })?;
                                    if !payload.ends_with('\n') {
                                        let _ = stdin.write_all(b"\n").await;
                                    }
                                }
                                let eof_frame =
                                    format!("{BOOTSTRAP_MCP_CHILD_STDIN_EOF_FRAME}\n");
                                let _ = stdin.write_all(eof_frame.as_bytes()).await;
                                let _ = stdin.flush().await;
                            }
                        } else if let Some(mut stdin) = stdin_opt.take() {
                            if let Some(payload) = invocation.stdin_payload.as_deref() {
                                stdin.write_all(payload.as_bytes()).await.map_err(|e| {
                                    SessionRuntimeError::Executor(format!(
                                        "failed to write CLI stdin to container '{}': {e}",
                                        req.container_name
                                    ))
                                })?;
                                let _ = stdin.flush().await;
                            }
                            drop(stdin);
                        }
                        loop {
                            tokio::select! {
                                _ = cancel.cancelled() => {
                                    interrupted = true;
                                    break;
                                }
                                reason = yield_signal.yielded() => {
                                    yielded_reason = Some(reason);
                                    break;
                                }
                                next = lines_reader.next_line() => {
                                    match next {
                                        Ok(Some(line)) => {
                                            if let Some(ref mux) = bootstrap_mcp_mux
                                                && let Some(resp_line) =
                                                    mux.handle_reverse_pipe_line_async(line.clone()).await
                                            {
                                                if let Some(stdin) = stdin_opt.as_mut() {
                                                    let _ = stdin.write_all(resp_line.as_bytes()).await;
                                                    let _ = stdin.flush().await;
                                                }
                                                continue;
                                            }
                                            let _ = line_tx.send(line.clone());
                                            stdout_lines.push(line);
                                        }
                                        Ok(None) => break,
                                        Err(e) => {
                                            return Err(SessionRuntimeError::Executor(format!(
                                                "error reading container stdout stream: {e}"
                                            )));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Ok(())
                })
                .await;

            match stream_result {
                Err(_elapsed) => {
                    timed_out = true;
                    drop(stdin_opt.take());
                    let teardown_budget =
                        Self::teardown_budget_for_deadline(attempt_deadline, attempt_budget);
                    let _ = Self::kill_docker_container_bounded(
                        &self.config.docker_bin,
                        &req.container_name,
                        teardown_budget,
                    )
                    .await;
                    let _ = child.start_kill();
                }
                Ok(Err(err)) => {
                    drop(stdin_opt.take());
                    let teardown_budget =
                        Self::teardown_budget_for_deadline(attempt_deadline, attempt_budget);
                    let _ = Self::kill_docker_container_bounded(
                        &self.config.docker_bin,
                        &req.container_name,
                        teardown_budget,
                    )
                    .await;
                    let _ = child.start_kill();
                    let wait_budget = attempt_deadline
                        .saturating_duration_since(Instant::now())
                        .min(Self::DOCKER_TEARDOWN_EXPIRED_GRACE)
                        .max(Duration::from_millis(200));
                    let _ = tokio::time::timeout(wait_budget, child.wait()).await;
                    if let Some(broker) = broker_guard.take() {
                        broker.shutdown().await;
                    }
                    if let Some(mux) = bootstrap_mcp_mux.take() {
                        mux.shutdown();
                    }
                    drop(egress_proxy_guard.take());
                    drop(bootstrap_env_file.take());
                    return Err(err);
                }
                Ok(Ok(())) => {
                    if interrupted || yielded_reason.is_some() {
                        drop(stdin_opt.take());
                        let teardown_budget =
                            Self::teardown_budget_for_deadline(attempt_deadline, attempt_budget);
                        let _ = Self::kill_docker_container_bounded(
                            &self.config.docker_bin,
                            &req.container_name,
                            teardown_budget,
                        )
                        .await;
                        let _ = child.start_kill();
                    }
                }
            }

            // Bound final `child.wait()` under `attempt_deadline` with `start_kill()` fallback so
            // a hung container exit after stdout EOF cannot outlive the turn deadline (#13).
            let status_opt: Option<std::process::ExitStatus> =
                if timed_out || interrupted || yielded_reason.is_some() {
                    let wait_budget = attempt_deadline
                        .saturating_duration_since(Instant::now())
                        .min(Self::DOCKER_TEARDOWN_EXPIRED_GRACE)
                        .max(Duration::from_millis(200));
                    match tokio::time::timeout(wait_budget, child.wait()).await {
                        Ok(Ok(s)) => Some(s),
                        Ok(Err(_)) | Err(_) => {
                            let _ = child.start_kill();
                            None
                        }
                    }
                } else {
                    let wait_budget = attempt_deadline.saturating_duration_since(Instant::now());
                    match tokio::time::timeout(wait_budget, child.wait()).await {
                        Ok(Ok(s)) => Some(s),
                        Ok(Err(e)) => {
                            return Err(SessionRuntimeError::Executor(format!(
                                "failed waiting on session container: {e}"
                            )));
                        }
                        Err(_elapsed) => {
                            timed_out = true;
                            let teardown_budget = Self::teardown_budget_for_deadline(
                                attempt_deadline,
                                attempt_budget,
                            );
                            let _ = Self::kill_docker_container_bounded(
                                &self.config.docker_bin,
                                &req.container_name,
                                teardown_budget,
                            )
                            .await;
                            let _ = child.start_kill();
                            let _ = tokio::time::timeout(
                                Duration::from_millis(300),
                                child.wait(),
                            )
                            .await;
                            None
                        }
                    }
                };
            let stderr_budget = if timed_out || interrupted || yielded_reason.is_some() {
                Duration::from_millis(200)
            } else {
                attempt_deadline
                    .saturating_duration_since(Instant::now())
                    .min(Self::DOCKER_TEARDOWN_EXPIRED_GRACE)
                    .max(Duration::from_millis(200))
            };
            let stderr_raw = match stderr_task {
                Some(mut h) => match tokio::time::timeout(stderr_budget, &mut h).await {
                    Ok(Ok(s)) => s,
                    _ => {
                        h.abort();
                        String::new()
                    }
                },
                None => String::new(),
            };
            let stderr_tail = {
                let scrubbed = scrub_secrets(stderr_raw.trim());
                (!scrubbed.is_empty()).then_some(scrubbed)
            };

            if let Some(broker) = broker_guard.take() {
                broker.shutdown().await;
            }
            if let Some(mux) = bootstrap_mcp_mux.take() {
                mux.shutdown();
            }
            drop(egress_proxy_guard.take());
            drop(bootstrap_env_file.take());

            if timed_out {
                return Ok(ExecuteTurnAttemptOutput {
                    stdout_lines,
                    extracted_continuation_files: BTreeMap::new(),
                    resume_failed_reason: None,
                    cli_session_ref: None,
                    interrupted: false,
                    timed_out: true,
                    yielded_reason: None,
                    exit_code: None,
                    stderr_tail,
                    continuation_oversized: false,
                });
            }

            if let Some(y_reason) = yielded_reason.or_else(|| yield_signal.reason()) {
                let (extracted_continuation_files, continuation_oversized) =
                    if let Some(ref st) = staging {
                        capture_continuation_dir(&st.continuation_dir)?
                    } else {
                        (BTreeMap::new(), false)
                    };
                return Ok(ExecuteTurnAttemptOutput {
                    stdout_lines,
                    extracted_continuation_files,
                    resume_failed_reason: None,
                    cli_session_ref: None,
                    interrupted: false,
                    timed_out: false,
                    yielded_reason: Some(y_reason),
                    exit_code: None,
                    stderr_tail,
                    continuation_oversized,
                });
            }

            if interrupted || cancel.is_cancelled() {
                return Ok(ExecuteTurnAttemptOutput {
                    stdout_lines,
                    extracted_continuation_files: BTreeMap::new(),
                    resume_failed_reason: None,
                    cli_session_ref: None,
                    interrupted: true,
                    timed_out: false,
                    yielded_reason: None,
                    exit_code: status_opt.and_then(|s| s.code()),
                    stderr_tail,
                    continuation_oversized: false,
                });
            }

            let exit_code = Some(status_opt.and_then(|s| s.code()).unwrap_or(-1));

            // 5. Capture allowlisted continuation files AFTER exit (DisposableRunner only, when exit_code == 0).
            let (extracted_continuation_files, continuation_oversized) = if exit_code == Some(0)
                && let Some(ref st) = staging
            {
                capture_continuation_dir(&st.continuation_dir)?
            } else {
                (BTreeMap::new(), false)
            };

            Ok(ExecuteTurnAttemptOutput {
                stdout_lines,
                extracted_continuation_files,
                resume_failed_reason: None,
                cli_session_ref: None,
                interrupted: false,
                timed_out: false,
                yielded_reason: None,
                exit_code,
                stderr_tail,
                continuation_oversized,
            })
        })
    }

    fn kill_container<'a>(
        &'a self,
        container_name: &'a str,
    ) -> BoxRuntimeFuture<'a, Result<(), String>> {
        let docker_bin = self.config.docker_bin.clone();
        let name = container_name.to_string();
        Box::pin(async move { Self::kill_docker_container(&docker_bin, &name).await })
    }

    fn default_turn_timeout(&self) -> Duration {
        self.config.turn_timeout.min(MAX_SESSION_TURN_TIMEOUT)
    }
}

/// Bounded timeout for extracting Tart guest continuation files before VM teardown.
const TART_CONTINUATION_EXTRACT_TIMEOUT: Duration = Duration::from_secs(10);

/// Bounded grace window after cooperative yield cancels `turn_yield_cancel` before escalating to
/// hard `backend_cancel` (strictly greater than [`TART_CONTINUATION_EXTRACT_TIMEOUT`] so Tart VM
/// teardown NEVER preempts continuation extraction during cooperative yield!).
const TART_YIELD_BACKEND_CANCEL_GRACE: Duration = Duration::from_secs(15);

/// Check whether `bytes` begins with a valid Apple Mach-O or Fat/Universal Mach-O binary magic.
pub fn is_macos_macho_magic(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    matches!(
        [bytes[0], bytes[1], bytes[2], bytes[3]],
        [0xCF, 0xFA, 0xED, 0xFE] // MH_MAGIC_64 (arm64/x86_64 macOS LE)
            | [0xFE, 0xED, 0xFA, 0xCF] // MH_CIGAM_64 (BE)
            | [0xCE, 0xFA, 0xED, 0xFE] // MH_MAGIC (32-bit LE)
            | [0xFE, 0xED, 0xFA, 0xCE] // MH_CIGAM (32-bit BE)
            | [0xCA, 0xFE, 0xBA, 0xBE] // FAT_MAGIC (Universal Mach-O)
            | [0xBE, 0xBA, 0xFE, 0xCA] // FAT_CIGAM
            | [0xCA, 0xFE, 0xBA, 0xBF] // FAT_MAGIC_64
            | [0xBF, 0xBA, 0xFE, 0xCA] // FAT_CIGAM_64
    )
}

/// Read and strictly validate a native macOS Mach-O executable for staging into a Tart macOS VM,
/// explicitly rejecting Linux ELF binaries (such as `state_dir/bin/tsf-linux`) and non-Mach-O files.
pub fn read_validated_macos_macho_binary(path: &Path) -> Result<Vec<u8>, SessionRuntimeError> {
    let bytes = fs::read(path).map_err(|e| {
        SessionRuntimeError::Executor(format!(
            "failed reading Tart macOS MCP client binary '{}': {e}",
            path.display()
        ))
    })?;
    if bytes.starts_with(b"\x7fELF") {
        return Err(SessionRuntimeError::Executor(format!(
            "refusing Linux ELF binary '{}' for macOS Tart guest MCP client; configure a native macOS Mach-O tsf binary",
            path.display()
        )));
    }
    if !is_macos_macho_magic(&bytes) {
        return Err(SessionRuntimeError::Executor(format!(
            "refusing non-Mach-O binary '{}' for macOS Tart guest MCP client",
            path.display()
        )));
    }
    Ok(bytes)
}

/// Live disposable-container [`SessionTurnExecutor`] backed by [`DockerSessionContainerExecutor`]
/// (and routing admitted `DisposableRunner` turns through [`RunnerBackendRegistry`] when provided,
/// Spec §3.3, ADR-0021).
pub struct RunnerSessionTurnExecutor {
    runner: Arc<dyn Runner>,
    docker_executor: DockerSessionContainerExecutor,
    runner_backend_registry: Option<Arc<RunnerBackendRegistry>>,
    tart_mcp_client_bin: Option<PathBuf>,
    yield_signal_override: Option<TurnYieldSignal>,
}

impl RunnerSessionTurnExecutor {
    pub fn new(runner: Arc<dyn Runner>) -> Self {
        Self {
            runner,
            docker_executor: DockerSessionContainerExecutor::default(),
            runner_backend_registry: None,
            tart_mcp_client_bin: None,
            yield_signal_override: None,
        }
    }

    pub fn with_docker_config(mut self, config: DockerSessionContainerConfig) -> Self {
        self.docker_executor = DockerSessionContainerExecutor::new(config);
        self
    }

    /// Wire the host-owned [`RunnerBackendRegistry`] so disposable interactive turns with a
    /// [`ResolvedExecutionPlan`] verify live revisions and execute through [`RunnerBackend`]
    /// (Spec §3.3, ADR-0021).
    pub fn with_runner_backend_registry(
        mut self,
        registry: Arc<RunnerBackendRegistry>,
    ) -> Self {
        self.runner_backend_registry = Some(registry);
        self
    }

    /// Configure the native macOS (`Mach-O`) `tsf` binary staged into Tart macOS VMs for
    /// interactive turn MCP bridging (strictly separate from
    /// `DockerSessionContainerConfig::tsf_bin_host_mount`, which holds the Linux ELF binary).
    pub fn with_tart_mcp_client_bin(mut self, bin_path: impl Into<PathBuf>) -> Self {
        self.tart_mcp_client_bin = Some(bin_path.into());
        self
    }

    /// Attach a caller-controlled [`TurnYieldSignal`] (used by tests to trigger cooperative yield
    /// deterministically on a live interactive turn).
    pub fn with_yield_signal(mut self, signal: TurnYieldSignal) -> Self {
        self.yield_signal_override = Some(signal);
        self
    }

    async fn execute_disposable_via_runner_backend(
        &self,
        registry: &RunnerBackendRegistry,
        plan: ResolvedExecutionPlan,
        req: ExecuteTurnAttemptRequest,
        cancel: TurnCancellationToken,
        line_tx: mpsc::UnboundedSender<String>,
    ) -> Result<ExecuteTurnAttemptOutput, SessionRuntimeError> {
        validate_session_execution_mode(req.profile, req.execution_mode)?;
        validate_session_harness(
            req.profile,
            req.adapter_kind.harness_str(),
            self.docker_executor.config.allow_claude_opt_in,
        )?;
        if cancel.is_cancelled() {
            return Ok(ExecuteTurnAttemptOutput {
                interrupted: true,
                ..Default::default()
            });
        }

        let Some(backend) = registry.get(&plan.platform_id) else {
            return Err(SessionRuntimeError::StaleExecutionPlan {
                platform_id: plan.platform_id.0.clone(),
                reason: "platform not found in RunnerBackendRegistry".into(),
            });
        };

        // Fail closed for TartLinux container-verification VMs (minimal Docker-only image with
        // no interactive agent CLI toolchain; must never misroute through Docker or macOS paths).
        if backend.platform_config().adapter == tsf_policy::config::RunnerAdapterKind::TartLinux {
            return Err(SessionRuntimeError::Executor(format!(
                "Interactive Agent Session turns are not supported on TartLinux platform '{}' (use a Docker or Tart macOS Execution platform)",
                plan.platform_id
            )));
        }

        // Fail-closed live revision verification BEFORE staging or launching any Runner (Spec §3.3).
        let live = backend.inspect().await.map_err(|err| {
            SessionRuntimeError::StaleExecutionPlan {
                platform_id: plan.platform_id.0.clone(),
                reason: format!("live platform inspection failed: {err}"),
            }
        })?;
        plan.verify_matches_live(&live).map_err(|err| {
            SessionRuntimeError::StaleExecutionPlan {
                platform_id: plan.platform_id.0.clone(),
                reason: err.to_string(),
            }
        })?;

        let attempt_budget = match req.remaining_timeout {
            Some(rem) => rem.min(MAX_SESSION_TURN_TIMEOUT),
            None => match req.timeout_secs {
                Some(secs) => Duration::from_secs(secs.clamp(
                    MIN_SESSION_TURN_TIMEOUT_SECS,
                    MAX_SESSION_TURN_TIMEOUT_SECS,
                )),
                None => self
                    .docker_executor
                    .config
                    .turn_timeout
                    .min(MAX_SESSION_TURN_TIMEOUT),
            },
        };
        if attempt_budget.is_zero() {
            return Ok(ExecuteTurnAttemptOutput {
                timed_out: true,
                ..Default::default()
            });
        }
        let attempt_deadline = Instant::now() + attempt_budget;

        // 1. Full ephemeral staging pipeline (provider credentials, isolated read-only workspace
        //    checkout, continuation restore, and per-turn MCP session host broker with cooperative
        //    yield — 100% parity with `DockerSessionContainerExecutor`, Spec §2.5 & §3.3).
        let cfg = &self.docker_executor.config;
        let yield_signal = self.yield_signal_override.clone().unwrap_or_default();
        let staging = EphemeralTurnStagingDir::create(
            cfg.scratch_root.as_deref(),
            &req.session_id,
            &req.turn_id,
        )?;
        stage_provider_credentials_into_home(
            cfg.state_dir.as_deref(),
            &staging.home_dir,
            req.adapter_kind,
        )?;

        let remaining_for_staging = attempt_deadline.saturating_duration_since(Instant::now());
        if remaining_for_staging.is_zero() {
            return Ok(ExecuteTurnAttemptOutput {
                timed_out: true,
                ..Default::default()
            });
        }
        let stage_repo = req.repo.clone();
        let stage_pinned_sha = req.pinned_sha.clone();
        let stage_state_dir = cfg.state_dir.clone();
        let stage_workspace_checkout = cfg.workspace_checkout_dir.clone();
        let stage_dest = staging.workspace_dir.clone();
        let stage_task = tokio::task::spawn_blocking(move || {
            stage_isolated_workspace_checkout_owned(
                stage_repo.as_deref(),
                stage_pinned_sha.as_deref(),
                stage_state_dir.as_deref(),
                stage_workspace_checkout.as_deref(),
                &stage_dest,
                attempt_deadline,
            )
        });
        let staged_workspace = match tokio::time::timeout(remaining_for_staging, stage_task).await {
            Ok(Ok(res)) => res?,
            Ok(Err(join_err)) => {
                return Err(SessionRuntimeError::Executor(format!(
                    "isolated workspace staging task failed: {join_err}"
                )));
            }
            Err(_elapsed) => {
                return Ok(ExecuteTurnAttemptOutput {
                    timed_out: true,
                    ..Default::default()
                });
            }
        };

        if let Some(ref bundle) = req.restored_continuation {
            stage_restored_continuation_dir(&staging.continuation_dir, bundle)?;
        }

        let is_tart_vm =
            backend.platform_config().adapter == tsf_policy::config::RunnerAdapterKind::TartMacos;
        let guest_mcp_dir = if is_tart_vm {
            format!("{TART_GUEST_RUN_DIR}/tsf-mcp")
        } else {
            CONTAINER_MCP_CONFIG_DIR.to_string()
        };
        let guest_mcp_config_path = format!("{guest_mcp_dir}/tsf-mcp-session.json");
        let guest_mcp_broker_sock = format!("{guest_mcp_dir}/broker.sock");
        let tart_relay_guest_path = format!("{TART_GUEST_RUN_DIR}/tsf-mcp-relay");

        let mut broker_guard: Option<McpSessionHostBroker> = None;
        let mut tart_relay_bin_bytes: Option<Vec<u8>> = None;
        if let (Some(state_dir), Some(ledger)) = (cfg.state_dir.as_deref(), cfg.ledger.as_ref()) {
            let principal = req
                .authorized_principal
                .clone()
                .unwrap_or_else(|| format!("session:{}", req.session_id));
            let mut mcp_ctx = McpSessionContext::new(&req.session_id, req.profile, principal)
                .with_turn_id(&req.turn_id)
                .with_state_dir(state_dir);
            if let Some(ref proj) = req.project_id {
                mcp_ctx = mcp_ctx.with_project_id(proj);
            }
            if let Some(ref repo) = req.repo {
                mcp_ctx = mcp_ctx.with_repo(repo);
            }
            if let Some(ref ws) = staged_workspace {
                mcp_ctx = mcp_ctx.with_workspace_root(ws);
            }
            let broker = McpSessionHostBroker::bind_for_turn_with_yield(
                state_dir,
                &req.turn_id,
                mcp_ctx,
                Arc::clone(ledger),
                Some(yield_signal.clone()),
            )
            .map_err(|e| {
                SessionRuntimeError::Executor(format!(
                    "failed to bind per-turn MCP session host broker: {e}"
                ))
            })?;
            if is_tart_vm {
                // Tart macOS VMs cannot bind-mount host Unix sockets across the VM boundary;
                // prepare the native `aarch64-apple-darwin` `tsf-mcp-relay` binary to bridge
                // the host `McpSessionHostBroker` over zero-port `tart exec -i` vsock (fail closed!).
                let relay_path =
                    crate::mcp_broker::locate_or_build_native_relay_binary().map_err(|e| {
                        SessionRuntimeError::Executor(format!(
                            "Tart interactive turn requires native tsf-mcp-relay for guest MCP bridge: {e}"
                        ))
                    })?;
                let bytes = fs::read(&relay_path).map_err(|e| {
                    SessionRuntimeError::Executor(format!(
                        "failed reading native tsf-mcp-relay binary '{}': {e}",
                        relay_path.display()
                    ))
                })?;
                tart_relay_bin_bytes = Some(bytes);
            }
            broker_guard = Some(broker);
        }

        // For Tart macOS VMs, NEVER reuse `cfg.tsf_bin_host_mount` (`tsf-linux` ELF)!
        // Select strictly from `self.tart_mcp_client_bin` (or `std::env::current_exe()` on macOS
        // when the MCP broker is active) and validate that it is a native Mach-O binary.
        let mut tart_mcp_client_bytes: Option<Vec<u8>> = None;
        if is_tart_vm {
            let candidate_path = if let Some(ref explicit) = self.tart_mcp_client_bin {
                Some(explicit.clone())
            } else if broker_guard.is_some() && cfg!(target_os = "macos") {
                std::env::current_exe().ok()
            } else {
                None
            };
            if let Some(ref bin_path) = candidate_path {
                match read_validated_macos_macho_binary(bin_path) {
                    Ok(bytes) => {
                        tart_mcp_client_bytes = Some(bytes);
                    }
                    Err(err) => {
                        if let Some(broker) = broker_guard.take() {
                            broker.shutdown().await;
                        }
                        return Err(err);
                    }
                }
            }
        }
        let guest_tsf_bin_path = if is_tart_vm && tart_mcp_client_bytes.is_some() {
            format!("{TART_GUEST_RUN_DIR}/tsf")
        } else {
            cfg.tsf_bin_container_path.clone()
        };

        let broker_sock_container = broker_guard
            .as_ref()
            .map(|_| guest_mcp_broker_sock.as_str());
        let mcp_json = render_mcp_session_config_json(
            &guest_tsf_bin_path,
            req.profile,
            &req.session_id,
            &req.turn_id,
            broker_sock_container,
        );
        write_confined_file(
            &staging.mcp_dir,
            Path::new("tsf-mcp-session.json"),
            mcp_json.as_bytes(),
            0o600,
        )?;
        if req.adapter_kind == InteractiveCliAdapterKind::AgyStreamJson {
            let agy_mcp_json = render_agy_mcp_session_config_json(
                &guest_tsf_bin_path,
                req.profile,
                &req.session_id,
                &req.turn_id,
                broker_sock_container,
            );
            let agy_bytes = agy_mcp_json.as_bytes();
            write_confined_file(
                &staging.mcp_dir,
                Path::new(".agents/mcp_config.json"),
                agy_bytes,
                0o600,
            )?;
            write_confined_file(
                &staging.home_dir,
                Path::new(".agents/mcp_config.json"),
                agy_bytes,
                0o600,
            )?;
            write_confined_file(
                &staging.home_dir,
                Path::new(".gemini/config/mcp_config.json"),
                agy_bytes,
                0o600,
            )?;
            write_confined_file(
                &staging.home_dir,
                Path::new(".gemini/antigravity-cli/mcp_config.json"),
                agy_bytes,
                0o600,
            )?;
            if staged_workspace.as_deref() == Some(staging.workspace_dir.as_path()) {
                write_confined_file(
                    &staging.workspace_dir,
                    Path::new(".agents/mcp_config.json"),
                    agy_bytes,
                    0o600,
                )?;
            }
        }

        // Recheck cancellation and ledger eligibility BEFORE launching container.
        if cancel.is_cancelled() {
            if let Some(broker) = broker_guard.take() {
                broker.shutdown().await;
            }
            return Ok(ExecuteTurnAttemptOutput {
                interrupted: true,
                ..Default::default()
            });
        }
        if let Some(ledger) = &cfg.ledger {
            let check_res = {
                let guard = ledger.lock().expect("runs-ledger mutex");
                guard.ensure_turn_active_for_spawn(&req.session_id, &req.turn_id)
            };
            match check_res {
                Ok(()) => {}
                Err(SessionLedgerError::Conflict(_)) => {
                    if let Some(broker) = broker_guard.take() {
                        broker.shutdown().await;
                    }
                    return Ok(ExecuteTurnAttemptOutput {
                        interrupted: true,
                        ..Default::default()
                    });
                }
                Err(other) => {
                    if let Some(broker) = broker_guard.take() {
                        broker.shutdown().await;
                    }
                    return Err(SessionRuntimeError::Ledger(other));
                }
            }
        }

        let effective_timeout = attempt_deadline.saturating_duration_since(Instant::now());
        if effective_timeout.is_zero() {
            if let Some(broker) = broker_guard.take() {
                broker.shutdown().await;
            }
            return Ok(ExecuteTurnAttemptOutput {
                timed_out: true,
                ..Default::default()
            });
        }
        let cli_timeout_secs = effective_timeout
            .as_secs()
            .saturating_add(u64::from(effective_timeout.subsec_nanos() > 0))
            .clamp(1, MAX_SESSION_TURN_TIMEOUT_SECS);

        let invocation = build_cli_turn_invocation_for_session(
            req.adapter_kind,
            &req.prompt,
            req.cli_session_ref.as_deref(),
            Some(guest_mcp_config_path.as_str()),
            &guest_tsf_bin_path,
            broker_sock_container,
            req.profile,
            &req.session_id,
            &req.turn_id,
            cli_timeout_secs,
        );

        let mut cmd_parts = Vec::with_capacity(invocation.args.len() + 1);
        cmd_parts.push(
            shell_single_quote(&invocation.program).map_err(SessionRuntimeError::Executor)?,
        );
        for arg in &invocation.args {
            cmd_parts.push(shell_single_quote(arg).map_err(SessionRuntimeError::Executor)?);
        }
        let base_cmd = cmd_parts.join(" ");
        let fallback_command = match invocation.stdin_payload.as_deref() {
            Some(stdin_text) if !stdin_text.is_empty() => {
                if stdin_text.contains('\0') {
                    return Err(SessionRuntimeError::Executor(
                        "stdin payload contains forbidden NUL byte".into(),
                    ));
                }
                let quoted_stdin = format!("'{}'", stdin_text.replace('\'', "'\\''"));
                format!("printf '%s' {quoted_stdin} | {base_cmd}")
            }
            _ => base_cmd,
        };

        // 2. Construct admitted staging + env matching `DisposableRunner` invariants.
        //    For Tart macOS VMs (`DisposableVmSoftnet` / `os == "macos"`), stage workspace,
        //    provider home, continuation dir, MCP/prompt files, and vsock `tsf-mcp-relay` via
        //    tar/vsock payloads (`workspace_tar`, `extra_tars`, `injected_files`) instead of
        //    Docker host bind mounts!
        let vendor_cont_dir = vendor_continuation_container_dir(req.adapter_kind);
        let guest_home = if is_tart_vm {
            TART_GUEST_HOME
        } else {
            CONTAINER_RUNNER_HOME
        };
        let guest_cont_dir = if is_tart_vm {
            vendor_cont_dir.replacen(CONTAINER_RUNNER_HOME, TART_GUEST_HOME, 1)
        } else {
            vendor_cont_dir.to_string()
        };
        let mut extra_mounts = Vec::new();
        let mut workspace_tar: Option<Vec<u8>> = None;
        let mut extra_tars: Vec<GuestTarInjection> = Vec::new();
        let mut injected_files: Vec<GuestFileInjection> = Vec::new();

        if is_tart_vm {
            if let Some(ref ws) = staged_workspace {
                workspace_tar = Some(tar_directory_to_bytes(ws)?);
            }
            extra_tars.push(GuestTarInjection {
                guest_path: guest_home.to_string(),
                tar_bytes: tar_directory_to_bytes(&staging.home_dir)?,
                owner: None,
            });
            extra_tars.push(GuestTarInjection {
                guest_path: guest_cont_dir.clone(),
                tar_bytes: tar_directory_to_bytes(&staging.continuation_dir)?,
                owner: None,
            });
            injected_files.extend(collect_injected_files_from_dir(
                &staging.mcp_dir,
                &guest_mcp_dir,
                "0600",
            )?);
            injected_files.push(GuestFileInjection {
                guest_path: format!("{guest_mcp_dir}/prompt.txt"),
                bytes: req.prompt.as_bytes().to_vec(),
                mode: "0600".to_string(),
                owner: None,
            });
            if let Some(relay_bytes) = tart_relay_bin_bytes {
                injected_files.push(GuestFileInjection {
                    guest_path: tart_relay_guest_path.clone(),
                    bytes: relay_bytes,
                    mode: "0755".to_string(),
                    owner: None,
                });
            }
            if let Some(bin_bytes) = tart_mcp_client_bytes {
                injected_files.push(GuestFileInjection {
                    guest_path: guest_tsf_bin_path.clone(),
                    bytes: bin_bytes,
                    mode: "0755".to_string(),
                    owner: None,
                });
            }
        } else {
            if let Some(ref ws) = staged_workspace {
                extra_mounts.push(ContainerMount {
                    host_path: ws.clone(),
                    guest_path: "/workspace".to_string(),
                    read_only: true,
                });
            }
            extra_mounts.push(ContainerMount {
                host_path: staging.home_dir.clone(),
                guest_path: CONTAINER_RUNNER_HOME.to_string(),
                read_only: false,
            });
            extra_mounts.push(ContainerMount {
                host_path: staging.continuation_dir.clone(),
                guest_path: vendor_cont_dir.to_string(),
                read_only: false,
            });
            extra_mounts.push(ContainerMount {
                host_path: staging.mcp_dir.clone(),
                guest_path: CONTAINER_MCP_CONFIG_DIR.to_string(),
                read_only: true,
            });
            if let Some(ref broker) = broker_guard {
                extra_mounts.push(ContainerMount {
                    host_path: broker.socket_path().to_path_buf(),
                    guest_path: CONTAINER_MCP_BROKER_SOCKET_PATH.to_string(),
                    read_only: false,
                });
            }
            if let Some(ref host_tsf_bin) = cfg.tsf_bin_host_mount {
                extra_mounts.push(ContainerMount {
                    host_path: host_tsf_bin.clone(),
                    guest_path: cfg.tsf_bin_container_path.clone(),
                    read_only: true,
                });
            }
        }

        let mut env = vec![
            ("HOME".to_string(), guest_home.to_string()),
            ("TSF_CONTINUATION_DIR".to_string(), guest_cont_dir.clone()),
            ("TSF_SESSION_ID".to_string(), req.session_id.clone()),
            ("TSF_TURN_ID".to_string(), req.turn_id.clone()),
            (
                "TSF_SESSION_PROFILE".to_string(),
                req.profile.as_db_str().to_string(),
            ),
        ];
        match req.adapter_kind {
            InteractiveCliAdapterKind::CodexAppServer
            | InteractiveCliAdapterKind::CodexExecFallback => {
                env.push(("CODEX_HOME".to_string(), format!("{guest_home}/.codex")));
            }
            InteractiveCliAdapterKind::AgyStreamJson => {
                env.push((
                    "AGY_HOME".to_string(),
                    format!("{guest_home}/.gemini/antigravity-cli"),
                ));
                env.push((
                    "XDG_CONFIG_HOME".to_string(),
                    format!("{guest_home}/.config"),
                ));
            }
            InteractiveCliAdapterKind::ClaudeStreamJson => {
                env.push((
                    "CLAUDE_CONFIG_DIR".to_string(),
                    format!("{guest_home}/.claude"),
                ));
            }
        }
        env.extend(invocation.env_set.iter().cloned());
        for (k, v) in &cfg.env_overrides {
            env.push((k.clone(), v.clone()));
        }

        let network = cfg
            .egress_network
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != DEFAULT_BOOTSTRAP_EGRESS_NETWORK)
            .map(ToOwned::to_owned);

        // 3. Build `RunnerExecutionHook` running the real interactive CLI inside the admitted
        //    container with live line-by-line streaming to `line_tx` BEFORE process exit, full
        //    Codex JSON-RPC handshake, cooperative yield, and clean kill on cancel/timeout!
        struct HookTurnOutcome {
            stdout_lines: Vec<String>,
            exit_code: Option<i32>,
            stderr_tail: Option<String>,
            interrupted: bool,
            yielded_reason: Option<TurnYieldReason>,
        }
        let hook_result_slot: Arc<Mutex<Option<Result<HookTurnOutcome, SessionRuntimeError>>>> =
            Arc::new(Mutex::new(None));
        let hook_result_slot_inner = Arc::clone(&hook_result_slot);
        let hook_docker_bin = cfg.docker_bin.clone();
        let hook_has_workspace = staged_workspace.is_some();
        let hook_invocation = invocation.clone();
        let hook_env = env.clone();
        let hook_adapter_kind = req.adapter_kind;
        let hook_prompt = req.prompt.clone();
        let hook_cli_session_ref = req.cli_session_ref.clone();
        let hook_line_tx = line_tx.clone();
        let hook_cancel_ext = cancel.clone();
        let hook_yield = yield_signal.clone();
        let turn_yield_cancel = BackendCancellationToken::new();
        let hook_turn_yield_cancel = turn_yield_cancel.clone();
        let hook_host_broker_sock = broker_guard
            .as_ref()
            .map(|b| b.socket_path().to_path_buf());
        let hook_guest_mcp_sock = guest_mcp_broker_sock.clone();
        let hook_tart_relay_path = tart_relay_guest_path.clone();
        let hook_guest_cont_dir = guest_cont_dir.clone();
        let hook_host_cont_dir = staging.continuation_dir.clone();

        let hook = RunnerExecutionHook::new(move |hook_ctx, hook_cancel| {
            let docker_bin = hook_docker_bin.clone();
            let container_name = hook_ctx.container_name.clone();
            let workspace_root = hook_ctx.workspace_root.clone();
            let runner = Arc::clone(&hook_ctx.runner);
            let runner_kind = hook_ctx.runner.runner_kind();
            let inv = hook_invocation.clone();
            let env_vars = hook_env.clone();
            let adapter_kind = hook_adapter_kind;
            let prompt = hook_prompt.clone();
            let cli_session_ref = hook_cli_session_ref.clone();
            let line_tx_c = hook_line_tx.clone();
            let cancel_ext = hook_cancel_ext.clone();
            let yield_sig = hook_yield.clone();
            let yield_cancel = hook_turn_yield_cancel.clone();
            let slot = Arc::clone(&hook_result_slot_inner);
            let host_broker_sock = hook_host_broker_sock.clone();
            let guest_mcp_sock = hook_guest_mcp_sock.clone();
            let tart_relay_path = hook_tart_relay_path.clone();
            let guest_cont_dir_c = hook_guest_cont_dir.clone();
            let host_cont_dir_c = hook_host_cont_dir.clone();

            Box::pin(async move {
                // On Tart macOS VMs, bridge host `McpSessionHostBroker` into the guest over
                // zero-port `tart exec -i <vm> tsf-mcp-relay serve <guest_sock>` BEFORE spawning
                // the interactive CLI (fail closed if the relay fails handshake!).
                let mut tart_mcp_relay: Option<TartSessionMcpRelay> = None;
                let mut cmd = if runner_kind == "tart" {
                    let tart_bin = runner
                        .cli_binary_path()
                        .unwrap_or_else(|| Path::new("tart"));
                    if let Some(ref host_sock) = host_broker_sock {
                        match TartSessionMcpRelay::spawn(
                            tart_bin,
                            &container_name,
                            &tart_relay_path,
                            &guest_mcp_sock,
                            host_sock,
                        )
                        .await
                        {
                            Ok(relay) => {
                                tart_mcp_relay = Some(relay);
                            }
                            Err(err) => {
                                if let Ok(mut guard) = slot.lock() {
                                    *guard = Some(Err(err));
                                }
                                return Ok(HookExecutionResult {
                                    passed: false,
                                    exit_code: Some(-1),
                                    ..Default::default()
                                });
                            }
                        }
                    }
                    let tart_workdir = hook_has_workspace.then_some(workspace_root.as_str());
                    let wrapped_script = match build_tart_guest_exec_script(
                        &env_vars,
                        &inv,
                        tart_workdir,
                    ) {
                        Ok(s) => s,
                        Err(err) => {
                            if let Some(relay) = tart_mcp_relay.take() {
                                relay.shutdown().await;
                            }
                            if let Ok(mut guard) = slot.lock() {
                                *guard = Some(Err(err));
                            }
                            return Ok(HookExecutionResult {
                                passed: false,
                                exit_code: Some(-1),
                                ..Default::default()
                            });
                        }
                    };
                    let mut c = TokioCommand::new(tart_bin);
                    c.args(["exec", "-i", &container_name, "/bin/sh", "-c", &wrapped_script]);
                    c
                } else {
                    let mut c = TokioCommand::new(&docker_bin);
                    c.args(["exec", "-i"]);
                    if hook_has_workspace {
                        c.args(["-w", "/workspace"]);
                    }
                    c.arg(&container_name);
                    if !inv.env_unset.is_empty() {
                        c.arg("env");
                        for var in &inv.env_unset {
                            c.arg("-u").arg(var);
                        }
                    }
                    c.arg(&inv.program);
                    c.args(&inv.args);
                    c
                };
                cmd.stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true);

                let mut child = match cmd.spawn() {
                    Ok(c) => c,
                    Err(e) => {
                        let err = SessionRuntimeError::Executor(format!(
                            "failed to exec interactive CLI inside admitted container '{container_name}': {e}"
                        ));
                        if let Ok(mut guard) = slot.lock() {
                            *guard = Some(Err(err));
                        }
                        return Ok(HookExecutionResult {
                            passed: false,
                            exit_code: Some(-1),
                            ..Default::default()
                        });
                    }
                };

                let stderr_task = child.stderr.take().map(|mut stderr| {
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 4096];
                        const MAX_STDERR_BYTES: usize = 16 * 1024;
                        while let Ok(n) = stderr.read(&mut chunk).await {
                            if n == 0 {
                                break;
                            }
                            if buf.len() < MAX_STDERR_BYTES {
                                let take = (MAX_STDERR_BYTES - buf.len()).min(n);
                                buf.extend_from_slice(&chunk[..take]);
                            }
                        }
                        String::from_utf8_lossy(&buf).to_string()
                    })
                });

                let Some(stdout) = child.stdout.take() else {
                    let _ = child.start_kill();
                    if let Ok(mut guard) = slot.lock() {
                        *guard = Some(Err(SessionRuntimeError::Executor(
                            "admitted container stdout pipe unavailable".into(),
                        )));
                    }
                    return Ok(HookExecutionResult {
                        passed: false,
                        exit_code: Some(-1),
                        ..Default::default()
                    });
                };

                let mut stdin_opt = child.stdin.take();
                let mut lines_reader = BufReader::new(stdout).lines();
                let mut stdout_lines = Vec::new();
                let mut interrupted = false;
                let mut yielded_reason: Option<TurnYieldReason> = None;
                let mut stream_err: Option<SessionRuntimeError> = None;

                if adapter_kind == InteractiveCliAdapterKind::CodexAppServer {
                    #[derive(Clone, Copy, PartialEq, Eq)]
                    enum CodexStage {
                        WaitingInitialize,
                        WaitingThread,
                        StreamingTurn,
                    }

                    if let Some(stdin) = stdin_opt.as_mut() {
                        let init_frame = json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "initialize",
                            "params": {
                                "clientInfo": { "name": "tsf", "version": "0.1.0" }
                            }
                        })
                        .to_string()
                            + "\n";
                        if let Err(e) = stdin.write_all(init_frame.as_bytes()).await {
                            stream_err = Some(SessionRuntimeError::Executor(format!(
                                "failed writing codex initialize frame to '{container_name}': {e}"
                            )));
                        } else if let Err(e) = stdin.flush().await {
                            stream_err = Some(SessionRuntimeError::Executor(format!(
                                "failed flushing codex initialize frame to '{container_name}': {e}"
                            )));
                        }
                    }

                    let mut stage = CodexStage::WaitingInitialize;
                    while stream_err.is_none() {
                        tokio::select! {
                            _ = hook_cancel.cancelled() => {
                                interrupted = true;
                                break;
                            }
                            _ = cancel_ext.cancelled() => {
                                interrupted = true;
                                break;
                            }
                            _ = yield_cancel.cancelled() => {
                                yielded_reason = Some(
                                    yield_sig
                                        .reason()
                                        .unwrap_or(TurnYieldReason::QuestionRequested),
                                );
                                break;
                            }
                            reason = yield_sig.yielded() => {
                                yielded_reason = Some(reason);
                                break;
                            }
                            next = lines_reader.next_line() => {
                                match next {
                                    Ok(Some(line)) => {
                                        let _ = line_tx_c.send(line.clone());
                                        stdout_lines.push(line.clone());
                                        if let Ok(val) = serde_json::from_str::<Value>(line.trim()) {
                                            match stage {
                                                CodexStage::WaitingInitialize => {
                                                    if val.get("id") == Some(&json!(1)) {
                                                        if val.get("error").is_some() {
                                                            drop(stdin_opt.take());
                                                            stage = CodexStage::StreamingTurn;
                                                        } else if let Some(stdin) = stdin_opt.as_mut() {
                                                            let initialized_frame = json!({
                                                                "jsonrpc": "2.0",
                                                                "method": "initialized",
                                                                "params": {}
                                                            })
                                                            .to_string()
                                                                + "\n";
                                                            let thread_frame = if let Some(tid) = cli_session_ref
                                                                .as_deref()
                                                                .map(str::trim)
                                                                .filter(|s| !s.is_empty())
                                                            {
                                                                json!({
                                                                    "jsonrpc": "2.0",
                                                                    "id": 2,
                                                                    "method": "thread/resume",
                                                                    "params": { "threadId": tid, "sandbox": "read-only" }
                                                                })
                                                            } else {
                                                                json!({
                                                                    "jsonrpc": "2.0",
                                                                    "id": 2,
                                                                    "method": "thread/start",
                                                                    "params": { "sandbox": "read-only" }
                                                                })
                                                            }
                                                            .to_string()
                                                                + "\n";
                                                            if let Err(e) = stdin.write_all(initialized_frame.as_bytes()).await
                                                                .and(stdin.write_all(thread_frame.as_bytes()).await)
                                                                .and(stdin.flush().await)
                                                            {
                                                                stream_err = Some(SessionRuntimeError::Executor(format!(
                                                                    "failed writing codex thread frame to '{container_name}': {e}"
                                                                )));
                                                                break;
                                                            }
                                                            stage = CodexStage::WaitingThread;
                                                        }
                                                    }
                                                }
                                                CodexStage::WaitingThread => {
                                                    if val.get("id") == Some(&json!(2)) {
                                                        if val.get("error").is_some() {
                                                            drop(stdin_opt.take());
                                                            stage = CodexStage::StreamingTurn;
                                                        } else {
                                                            let extracted_tid = val
                                                                .pointer("/result/thread/id")
                                                                .or_else(|| val.pointer("/result/threadId"))
                                                                .and_then(Value::as_str)
                                                                .map(str::trim)
                                                                .filter(|s| !s.is_empty())
                                                                .or_else(|| {
                                                                    cli_session_ref
                                                                        .as_deref()
                                                                        .map(str::trim)
                                                                        .filter(|s| !s.is_empty())
                                                                });
                                                            let Some(thread_id) = extracted_tid else {
                                                                drop(stdin_opt.take());
                                                                stream_err = Some(SessionRuntimeError::Executor(
                                                                    "codex app-server thread/start response missing threadId".into(),
                                                                ));
                                                                break;
                                                            };
                                                            if let Some(stdin) = stdin_opt.as_mut() {
                                                                let turn_frame = json!({
                                                                    "jsonrpc": "2.0",
                                                                    "id": 3,
                                                                    "method": "turn/start",
                                                                    "params": {
                                                                        "threadId": thread_id,
                                                                        "input": [{ "type": "text", "text": prompt }],
                                                                        "sandboxPolicy": { "type": "readOnly", "networkAccess": false }
                                                                    }
                                                                })
                                                                .to_string()
                                                                    + "\n";
                                                                if let Err(e) = stdin.write_all(turn_frame.as_bytes()).await
                                                                    .and(stdin.flush().await)
                                                                {
                                                                    stream_err = Some(SessionRuntimeError::Executor(format!(
                                                                        "failed writing codex turn/start frame to '{container_name}': {e}"
                                                                    )));
                                                                    break;
                                                                }
                                                            }
                                                            stage = CodexStage::StreamingTurn;
                                                        }
                                                    }
                                                }
                                                CodexStage::StreamingTurn => {
                                                    let is_terminal = matches!(
                                                        val.get("method").and_then(Value::as_str),
                                                        Some("turn/completed" | "turn/failed" | "turn/interrupted")
                                                    ) || (val.get("id") == Some(&json!(3))
                                                        && val.get("error").is_some());
                                                    if is_terminal {
                                                        drop(stdin_opt.take());
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    Ok(None) => break,
                                    Err(e) => {
                                        stream_err = Some(SessionRuntimeError::Executor(format!(
                                            "error reading admitted container stdout stream: {e}"
                                        )));
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    drop(stdin_opt.take());
                } else {
                    if let Some(mut stdin) = stdin_opt.take() {
                        if let Some(payload) = inv.stdin_payload.as_deref()
                            && let Err(e) = stdin
                                .write_all(payload.as_bytes())
                                .await
                                .and(stdin.flush().await)
                        {
                            stream_err = Some(SessionRuntimeError::Executor(format!(
                                "failed to write CLI stdin to admitted container '{container_name}': {e}"
                            )));
                        }
                        drop(stdin);
                    }
                    while stream_err.is_none() {
                        tokio::select! {
                            _ = hook_cancel.cancelled() => {
                                interrupted = true;
                                break;
                            }
                            _ = cancel_ext.cancelled() => {
                                interrupted = true;
                                break;
                            }
                            _ = yield_cancel.cancelled() => {
                                yielded_reason = Some(
                                    yield_sig
                                        .reason()
                                        .unwrap_or(TurnYieldReason::QuestionRequested),
                                );
                                break;
                            }
                            reason = yield_sig.yielded() => {
                                yielded_reason = Some(reason);
                                break;
                            }
                            next = lines_reader.next_line() => {
                                match next {
                                    Ok(Some(line)) => {
                                        let _ = line_tx_c.send(line.clone());
                                        stdout_lines.push(line);
                                    }
                                    Ok(None) => break,
                                    Err(e) => {
                                        stream_err = Some(SessionRuntimeError::Executor(format!(
                                            "error reading admitted container stdout stream: {e}"
                                        )));
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }

                if interrupted || yielded_reason.is_some() || stream_err.is_some() {
                    let _ = child.start_kill();
                }

                let status_opt = match tokio::time::timeout(
                    if interrupted || yielded_reason.is_some() || stream_err.is_some() {
                        Duration::from_millis(500)
                    } else {
                        Duration::from_secs(5)
                    },
                    child.wait(),
                )
                .await
                {
                    Ok(Ok(s)) => Some(s),
                    _ => {
                        let _ = child.start_kill();
                        None
                    }
                };

                let stderr_raw = match stderr_task {
                    Some(mut h) => match tokio::time::timeout(Duration::from_millis(250), &mut h).await {
                        Ok(Ok(s)) => s,
                        _ => {
                            h.abort();
                            String::new()
                        }
                    },
                    None => String::new(),
                };
                let stderr_tail = {
                    let scrubbed = scrub_secrets(stderr_raw.trim());
                    (!scrubbed.is_empty()).then_some(scrubbed)
                };

                let exit_code = status_opt.and_then(|s| s.code());
                if let Some(relay) = tart_mcp_relay.take() {
                    relay.shutdown().await;
                }

                // On Tart macOS VMs, continuation state lives inside the guest VM (not a host bind
                // mount). Extract updated continuation files back into `staging.continuation_dir`
                // BEFORE returning so `TartMacosRunnerBackend` teardown does not discard them,
                // propagating any extraction failure or timeout explicitly!
                if runner_kind == "tart"
                    && stream_err.is_none()
                    && (exit_code == Some(0) || yielded_reason.is_some())
                {
                    match tokio::time::timeout(
                        TART_CONTINUATION_EXTRACT_TIMEOUT,
                        retrieve_tart_guest_continuation_dir(
                            runner.as_ref(),
                            &container_name,
                            &guest_cont_dir_c,
                            &host_cont_dir_c,
                        ),
                    )
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => {
                            tracing::error!(
                                vm = %container_name,
                                guest_dir = %guest_cont_dir_c,
                                error = %err,
                                "failed retrieving Tart guest continuation files before VM teardown"
                            );
                            stream_err = Some(err);
                        }
                        Err(_) => {
                            let err = SessionRuntimeError::Executor(format!(
                                "timed out after {}s retrieving Tart guest continuation dir '{guest_cont_dir_c}' from VM '{container_name}' before teardown",
                                TART_CONTINUATION_EXTRACT_TIMEOUT.as_secs()
                            ));
                            tracing::error!(
                                vm = %container_name,
                                guest_dir = %guest_cont_dir_c,
                                error = %err,
                                "timed out retrieving Tart guest continuation files before VM teardown"
                            );
                            stream_err = Some(err);
                        }
                    }
                }

                let passed = stream_err.is_none()
                    && !interrupted
                    && yielded_reason.is_none()
                    && exit_code == Some(0);
                let combined_output = stdout_lines.join("\n");

                if let Ok(mut guard) = slot.lock() {
                    *guard = Some(match stream_err {
                        Some(err) => Err(err),
                        None => Ok(HookTurnOutcome {
                            stdout_lines,
                            exit_code,
                            stderr_tail,
                            interrupted,
                            yielded_reason,
                        }),
                    });
                }

                Ok(HookExecutionResult {
                    passed,
                    exit_code,
                    combined_output,
                    ..Default::default()
                })
            })
        });

        let run_id = parse_tsf_runner_name(&req.container_name).unwrap_or_else(|| {
            RunId::from_parts(current_unix_ms().max(0) as u64, u128::from(rand_u16_nonce()))
        });
        let admitted = AdmittedExecutionPlan {
            run_id,
            workitem_id: Some(req.owner_workflow_id.clone()),
            owner_workflow_id: Some(req.owner_workflow_id.clone()),
            plan: plan.clone(),
        };

        // Fallback streaming channel in case a test double executes `command` instead of `custom_hook`.
        let (chunk_tx, mut chunk_rx) = mpsc::unbounded_channel::<String>();
        let line_tx_fallback = line_tx.clone();
        let fallback_stream_task = tokio::spawn(async move {
            let mut partial = String::new();
            while let Some(chunk) = chunk_rx.recv().await {
                partial.push_str(&chunk);
                while let Some(nl_pos) = partial.find('\n') {
                    let line = partial[..nl_pos].trim_end_matches('\r').to_string();
                    let _ = line_tx_fallback.send(line);
                    partial.drain(..=nl_pos);
                }
            }
            if !partial.is_empty() {
                let _ = line_tx_fallback.send(partial);
            }
        });

        let workload = RunnerWorkload::InteractiveTurn(InteractiveTurnWorkload {
            session_id: req.session_id.clone(),
            turn_id: req.turn_id.clone(),
            workspace_tar,
            caches: Vec::new(),
            env,
            command: fallback_command,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            options: WorkloadExecutionOptions {
                extra_mounts,
                extra_tars,
                injected_files,
                network,
                workdir: staged_workspace.as_ref().map(|_| "/workspace".to_string()),
                output_tx: Some(chunk_tx),
                custom_hook: Some(hook),
                ..Default::default()
            },
        });

        // 4. Cancellation-before-drop: signal `backend_cancel` on deadline timeout, interrupt, or
        //    cooperative yield, and ALWAYS AWAIT `backend.execute(...)` to finish its guaranteed
        //    stop+remove teardown (NEVER dropping `backend.execute` before cancellation!).
        //    Attach a task-abort RAII drop guard so even an abrupt `JoinHandle::abort()` spawns
        //    detached `backend.reconcile(&ownership)` and never leaks a live container/VM!
        let backend_cancel = BackendCancellationToken::new();
        let timed_out_flag = Arc::new(AtomicBool::new(false));
        let ownership = ResourceOwnership {
            run_id: Some(run_id),
            workitem_id: None,
            owner_workflow_id: Some(req.owner_workflow_id.clone()),
            active_run_ids: BTreeSet::new(),
        };
        let mut abort_reconcile_guard = BackendAbortCleanupGuard {
            backend: Some(Arc::clone(backend)),
            ownership: ownership.clone(),
            cancel: backend_cancel.clone(),
            disarmed: false,
        };

        let cancel_bridge = cancel.clone();
        let backend_cancel_for_cancel = backend_cancel.clone();
        let cancel_task = tokio::spawn(async move {
            cancel_bridge.cancelled().await;
            backend_cancel_for_cancel.cancel();
        });

        let yield_bridge = yield_signal.clone();
        let turn_yield_cancel_for_yield = turn_yield_cancel.clone();
        let backend_cancel_for_yield = backend_cancel.clone();
        let yield_task = tokio::spawn(async move {
            let _ = yield_bridge.yielded().await;
            // Signal cooperative yield to the hook FIRST so Tart guest continuation extraction
            // completes while the VM is still alive, and ONLY escalate to hard `backend_cancel`
            // if the hook fails to finish extraction within `TART_YIELD_BACKEND_CANCEL_GRACE`!
            turn_yield_cancel_for_yield.cancel();
            tokio::time::sleep(TART_YIELD_BACKEND_CANCEL_GRACE).await;
            backend_cancel_for_yield.cancel();
        });

        let timed_out_for_timer = Arc::clone(&timed_out_flag);
        let backend_cancel_for_timer = backend_cancel.clone();
        let timer_task = tokio::spawn(async move {
            tokio::time::sleep(effective_timeout).await;
            timed_out_for_timer.store(true, Ordering::SeqCst);
            backend_cancel_for_timer.cancel();
        });

        let exec_res = backend
            .execute(&admitted, workload, backend_cancel.clone())
            .await;

        timer_task.abort();
        cancel_task.abort();
        yield_task.abort();
        let _ = fallback_stream_task.await;

        let did_timeout = timed_out_flag.load(Ordering::SeqCst);
        let did_yield = yield_signal.reason();

        // Safety-net `reconcile(&ownership)` on timeout, cancel, yield, or error BEFORE returning
        // / releasing coordinator capacity so zero orphan containers can survive!
        if did_timeout || cancel.is_cancelled() || did_yield.is_some() || exec_res.is_err() {
            let _ = backend.reconcile(&ownership).await;
        }
        abort_reconcile_guard.disarmed = true;

        if let Some(broker) = broker_guard.take() {
            broker.shutdown().await;
        }

        let hook_slot_out = hook_result_slot.lock().ok().and_then(|mut g| g.take());

        match exec_res {
            Err(RunnerError::StaleExecutionPlan {
                expected_platform_rev,
                live_platform_rev,
                expected_image_rev,
                live_image_rev,
            }) => Err(SessionRuntimeError::StaleExecutionPlan {
                platform_id: plan.platform_id.0,
                reason: format!(
                    "revision drift (platform {expected_platform_rev} != {live_platform_rev}, image {expected_image_rev} != {live_image_rev})"
                ),
            }),
            Err(RunnerError::Cancelled { .. }) => {
                if let Some(y_reason) = did_yield {
                    if let Some(Err(hook_err)) = hook_slot_out {
                        return Err(hook_err);
                    }
                    if is_tart_vm && hook_slot_out.is_none() {
                        return Err(SessionRuntimeError::Executor(
                            "Tart interactive turn cancelled during cooperative yield before guest continuation extraction completed".into(),
                        ));
                    }
                    let (extracted_continuation_files, continuation_oversized) =
                        capture_continuation_dir(&staging.continuation_dir)?;
                    let (stdout_lines, stderr_tail) = match hook_slot_out {
                        Some(Ok(h)) => (h.stdout_lines, h.stderr_tail),
                        _ => (Vec::new(), None),
                    };
                    return Ok(ExecuteTurnAttemptOutput {
                        stdout_lines,
                        extracted_continuation_files,
                        yielded_reason: Some(y_reason),
                        stderr_tail,
                        continuation_oversized,
                        ..Default::default()
                    });
                }
                if did_timeout {
                    let (stdout_lines, stderr_tail) = match hook_slot_out {
                        Some(Ok(h)) => (h.stdout_lines, h.stderr_tail),
                        _ => (Vec::new(), None),
                    };
                    return Ok(ExecuteTurnAttemptOutput {
                        stdout_lines,
                        timed_out: true,
                        stderr_tail,
                        ..Default::default()
                    });
                }
                let (stdout_lines, stderr_tail) = match hook_slot_out {
                    Some(Ok(h)) => (h.stdout_lines, h.stderr_tail),
                    _ => (Vec::new(), None),
                };
                Ok(ExecuteTurnAttemptOutput {
                    stdout_lines,
                    interrupted: true,
                    stderr_tail,
                    ..Default::default()
                })
            }
            Err(other) => Err(SessionRuntimeError::Executor(format!(
                "RunnerBackend interactive turn execution failed: {other}"
            ))),
            Ok(outcome) => {
                if let Some(hook_res) = hook_slot_out {
                    let h = hook_res?;
                    if did_timeout {
                        return Ok(ExecuteTurnAttemptOutput {
                            stdout_lines: h.stdout_lines,
                            timed_out: true,
                            stderr_tail: h.stderr_tail,
                            ..Default::default()
                        });
                    }
                    if let Some(y_reason) = h.yielded_reason.or(did_yield) {
                        let (extracted_continuation_files, continuation_oversized) =
                            capture_continuation_dir(&staging.continuation_dir)?;
                        return Ok(ExecuteTurnAttemptOutput {
                            stdout_lines: h.stdout_lines,
                            extracted_continuation_files,
                            yielded_reason: Some(y_reason),
                            stderr_tail: h.stderr_tail,
                            continuation_oversized,
                            ..Default::default()
                        });
                    }
                    if h.interrupted || cancel.is_cancelled() {
                        return Ok(ExecuteTurnAttemptOutput {
                            stdout_lines: h.stdout_lines,
                            interrupted: true,
                            exit_code: h.exit_code,
                            stderr_tail: h.stderr_tail,
                            ..Default::default()
                        });
                    }
                    let exit_code = Some(h.exit_code.unwrap_or(-1));
                    let (extracted_continuation_files, continuation_oversized) =
                        if exit_code == Some(0) {
                            capture_continuation_dir(&staging.continuation_dir)?
                        } else {
                            (BTreeMap::new(), false)
                        };
                    return Ok(ExecuteTurnAttemptOutput {
                        stdout_lines: h.stdout_lines,
                        extracted_continuation_files,
                        resume_failed_reason: None,
                        cli_session_ref: None,
                        interrupted: false,
                        timed_out: false,
                        yielded_reason: None,
                        exit_code,
                        stderr_tail: h.stderr_tail,
                        continuation_oversized,
                    });
                }

                // Fallback when a test-double backend returned `Ok(outcome)` without running `custom_hook`.
                let raw_out = outcome
                    .steps
                    .first()
                    .map(|s| s.output.as_str())
                    .unwrap_or(outcome.combined_output.as_str());
                let stdout_lines: Vec<String> = raw_out.lines().map(str::to_string).collect();
                for line in &stdout_lines {
                    let _ = line_tx.send(line.clone());
                }
                let (extracted_continuation_files, continuation_oversized) =
                    if outcome.exit_code == Some(0) {
                        capture_continuation_dir(&staging.continuation_dir)?
                    } else {
                        (BTreeMap::new(), false)
                    };
                Ok(ExecuteTurnAttemptOutput {
                    stdout_lines,
                    extracted_continuation_files,
                    cli_session_ref: req.cli_session_ref,
                    exit_code: outcome.exit_code,
                    interrupted: cancel.is_cancelled(),
                    continuation_oversized,
                    ..Default::default()
                })
            }
        }
    }
}

impl SessionTurnExecutor for RunnerSessionTurnExecutor {
    fn execute_attempt<'a>(
        &'a self,
        req: ExecuteTurnAttemptRequest,
        cancel: TurnCancellationToken,
    ) -> BoxRuntimeFuture<'a, Result<ExecuteTurnAttemptOutput, SessionRuntimeError>> {
        self.docker_executor.execute_attempt(req, cancel)
    }

    fn execute_attempt_streaming<'a>(
        &'a self,
        req: ExecuteTurnAttemptRequest,
        cancel: TurnCancellationToken,
        line_tx: mpsc::UnboundedSender<String>,
    ) -> BoxRuntimeFuture<'a, Result<ExecuteTurnAttemptOutput, SessionRuntimeError>> {
        self.docker_executor
            .execute_attempt_streaming(req, cancel, line_tx)
    }

    fn execute_attempt_streaming_with_plan<'a>(
        &'a self,
        req: ExecuteTurnAttemptRequest,
        cancel: TurnCancellationToken,
        line_tx: mpsc::UnboundedSender<String>,
        resolved_plan: Option<ResolvedExecutionPlan>,
    ) -> BoxRuntimeFuture<'a, Result<ExecuteTurnAttemptOutput, SessionRuntimeError>> {
        if req.execution_mode == SessionExecutionMode::DisposableRunner
            && let Some(plan) = resolved_plan
            && let Some(registry) = self.runner_backend_registry.as_ref()
        {
            let registry = Arc::clone(registry);
            return Box::pin(async move {
                self.execute_disposable_via_runner_backend(&registry, plan, req, cancel, line_tx)
                    .await
            });
        }
        self.docker_executor
            .execute_attempt_streaming(req, cancel, line_tx)
    }

    fn kill_container<'a>(
        &'a self,
        container_name: &'a str,
    ) -> BoxRuntimeFuture<'a, Result<(), String>> {
        let runner = Arc::clone(&self.runner);
        let docker_bin = self.docker_executor.config.docker_bin.clone();
        let name = container_name.to_string();
        Box::pin(async move {
            let docker_res = DockerSessionContainerExecutor::kill_docker_container(&docker_bin, &name).await;
            let runner_res = runner.remove_container(&name).await.map_err(|e| e.to_string());
            docker_res.or(runner_res)
        })
    }

    fn default_turn_timeout(&self) -> Duration {
        self.docker_executor.default_turn_timeout()
    }
}

/// Request to execute a queued interactive turn through [`InteractiveSessionRuntime`].
#[derive(Debug, Clone)]
pub struct RunInteractiveTurnRequest {
    pub session_id: String,
    pub turn_id: String,
    /// Optional coordinator-leased `RunId` propagated from `InteractiveTurnWorkflow` so the
    /// disposable container carries the exact `tsf.run_id=<run_id>` matching `ActiveLease.run_id`.
    pub run_id: Option<RunId>,
    pub profile: SessionProfile,
    pub execution_mode: SessionExecutionMode,
    pub harness: String,
    pub adapter_mode: Option<String>,
    pub model: Option<String>,
    pub prompt: String,
    /// Optional per-turn execution deadline in seconds (clamped to `60s..=2100s`, 20m default / 35m max).
    pub timeout_secs: Option<u64>,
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
    pub yielded_awaiting_operator: bool,
    pub yield_reason: Option<TurnYieldReason>,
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

/// RAII drop guard ensuring an abruptly aborted Tokio task executing an admitted
/// `RunnerBackend` turn immediately cancels the backend token and spawns a detached
/// `backend.reconcile(&ownership)` cleanup task so no container or Tart VM leaks.
struct BackendAbortCleanupGuard {
    backend: Option<Arc<dyn RunnerBackend>>,
    ownership: ResourceOwnership,
    cancel: BackendCancellationToken,
    disarmed: bool,
}

impl Drop for BackendAbortCleanupGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            self.cancel.cancel();
            if let Some(backend) = self.backend.take() {
                let ownership = self.ownership.clone();
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(async move {
                        let _ = backend.reconcile(&ownership).await;
                    });
                }
            }
        }
    }
}

fn tar_directory_to_bytes(dir: &Path) -> Result<Vec<u8>, SessionRuntimeError> {
    let mut cmd = std::process::Command::new("tar");
    cmd.env("COPYFILE_DISABLE", "1");
    if cfg!(target_os = "macos") {
        cmd.args(["--no-xattrs", "--no-mac-metadata"]);
    }
    cmd.args(["-cf", "-", "-C"])
        .arg(dir)
        .arg(".")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let out = cmd.output().map_err(|e| {
        SessionRuntimeError::Executor(format!(
            "failed to invoke `tar` for Tart interactive staging ({}): {e}",
            dir.display()
        ))
    })?;
    if !out.status.success() {
        return Err(SessionRuntimeError::Executor(format!(
            "`tar` failed for Tart interactive staging ({}): {}",
            dir.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(out.stdout)
}

/// Build a POSIX `sh -c` wrapper for Tart macOS `tart exec -i` interactive turns that unsets
/// `inv.env_unset`, exports translated guest environment variables (`HOME=/Users/admin`,
/// `XDG_CONFIG_HOME`, `CODEX_HOME`, `AGY_HOME`, `CLAUDE_CONFIG_DIR`, `TSF_CONTINUATION_DIR`, etc.),
/// `cd`s into the guest workspace (`/Users/admin/workspace`) when present, and `exec`s the CLI.
fn build_tart_guest_exec_script(
    env_vars: &[(String, String)],
    inv: &InteractiveCliInvocation,
    workdir: Option<&str>,
) -> Result<String, SessionRuntimeError> {
    let mut parts: Vec<String> = Vec::new();
    for var in &inv.env_unset {
        if var
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !var.is_empty()
        {
            parts.push(format!("unset {var}"));
        }
    }
    parts.push(
        "export PATH='/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin':\"$PATH\""
            .to_string(),
    );
    for (k, v) in env_vars {
        if !k.is_empty()
            && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && !k.chars().next().is_some_and(|c| c.is_ascii_digit())
        {
            let qv = shell_single_quote(v).map_err(SessionRuntimeError::Executor)?;
            parts.push(format!("export {k}={qv}"));
        }
    }
    if let Some(wd) = workdir.map(str::trim).filter(|s| !s.is_empty()) {
        let qwd = shell_single_quote(wd).map_err(SessionRuntimeError::Executor)?;
        parts.push(format!("cd {qwd}"));
    }
    let mut exec_argv = Vec::with_capacity(inv.args.len() + 2);
    exec_argv.push("exec".to_string());
    exec_argv.push(shell_single_quote(&inv.program).map_err(SessionRuntimeError::Executor)?);
    for arg in &inv.args {
        exec_argv.push(shell_single_quote(arg).map_err(SessionRuntimeError::Executor)?);
    }
    parts.push(exec_argv.join(" "));
    Ok(parts.join(" && "))
}

/// Extract updated continuation files from a still-running Tart macOS guest VM back into the
/// host `staging.continuation_dir` before VM teardown so `capture_continuation_dir` captures
/// guest-persisted session state identically to Docker bind-mounted continuations.
async fn retrieve_tart_guest_continuation_dir(
    runner: &dyn Runner,
    vm_name: &str,
    guest_cont_dir: &str,
    host_cont_dir: &Path,
) -> Result<(), SessionRuntimeError> {
    let quoted_dir = shell_single_quote(guest_cont_dir).map_err(SessionRuntimeError::Executor)?;
    let list_script = format!(
        "if [ -d {quoted_dir} ]; then (cd {quoted_dir} && find . -maxdepth 5 -type f | sort); fi"
    );
    let list_out = runner
        .exec_shell(vm_name, None, &list_script)
        .await
        .map_err(|e| {
            SessionRuntimeError::Executor(format!(
                "failed listing Tart guest continuation dir '{guest_cont_dir}': {e}"
            ))
        })?;
    if list_out.exit_code != Some(0) {
        return Err(SessionRuntimeError::Executor(format!(
            "listing Tart guest continuation dir '{guest_cont_dir}' exited {:?}",
            list_out.exit_code
        )));
    }

    let mut rel_paths: Vec<String> = Vec::new();
    for raw_line in list_out.combined_output.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rel = trimmed.strip_prefix("./").unwrap_or(trimmed);
        if rel.is_empty()
            || rel.starts_with('/')
            || rel.contains('\0')
            || Path::new(rel)
                .components()
                .any(|c| !matches!(c, Component::Normal(_)))
        {
            continue;
        }
        rel_paths.push(rel.to_string());
    }

    // Clear host staging continuation dir before writing fresh guest state so deleted guest
    // files are not spuriously re-captured.
    if host_cont_dir.is_dir()
        && let Ok(entries) = fs::read_dir(host_cont_dir)
    {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                let _ = fs::remove_dir_all(&p);
            } else {
                let _ = fs::remove_file(&p);
            }
        }
    }

    // Cap each extracted file slightly above `MAX_CONTINUATION_BUNDLE_BYTES` so host
    // `capture_continuation_dir` still detects oversized continuation bundles accurately.
    let per_file_cap = MAX_CONTINUATION_BUNDLE_BYTES.saturating_add(1024);
    const MAX_GUEST_CONTINUATION_FILES: usize = 64;
    for rel in rel_paths.into_iter().take(MAX_GUEST_CONTINUATION_FILES) {
        let guest_file = format!("{guest_cont_dir}/{rel}");
        let bytes = runner
            .read_file_from_guest(vm_name, &guest_file, per_file_cap)
            .await
            .map_err(|e| {
                SessionRuntimeError::Executor(format!(
                    "failed reading Tart guest continuation file '{guest_file}': {e}"
                ))
            })?;
        write_confined_file(host_cont_dir, Path::new(&rel), &bytes, 0o600)?;
    }
    Ok(())
}

/// Zero-port `tart exec -i` vsock bridge connecting a guest `tsf-mcp-relay serve <guest_sock>`
/// process inside a Tart macOS VM directly to the host [`McpSessionHostBroker`] Unix domain
/// socket using the `TSFMCP01` 9-byte big-endian multiplexed frame protocol (`[id:u32][kind:u8][len:u32]`).
struct TartSessionMcpRelay {
    child: tokio::process::Child,
    demux_task: tokio::task::JoinHandle<()>,
    writer_task: tokio::task::JoinHandle<()>,
}

impl TartSessionMcpRelay {
    async fn spawn(
        tart_bin: &Path,
        vm_name: &str,
        relay_guest_path: &str,
        guest_sock_path: &str,
        host_broker_sock: &Path,
    ) -> Result<Self, SessionRuntimeError> {
        const READY_MAGIC: &[u8; 8] = b"TSFMCP01";
        const FRAME_OPEN: u8 = 1;
        const FRAME_DATA: u8 = 2;
        const FRAME_CLOSE: u8 = 3;
        const MAX_FRAME_LEN: usize = 8 * 1024 * 1024;

        let mut cmd = TokioCommand::new(tart_bin);
        cmd.args([
            "exec",
            "-i",
            vm_name,
            relay_guest_path,
            "serve",
            guest_sock_path,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|e| {
            SessionRuntimeError::Executor(format!(
                "failed spawning Tart MCP vsock relay ({}) for VM '{vm_name}': {e}",
                tart_bin.display()
            ))
        })?;
        let mut stdin = child.stdin.take().ok_or_else(|| {
            SessionRuntimeError::Executor("Tart MCP vsock relay stdin unavailable".into())
        })?;
        let mut stdout = child.stdout.take().ok_or_else(|| {
            SessionRuntimeError::Executor("Tart MCP vsock relay stdout unavailable".into())
        })?;

        let mut magic = [0u8; 8];
        match tokio::time::timeout(Duration::from_secs(10), stdout.read_exact(&mut magic)).await {
            Ok(Ok(_)) if &magic == READY_MAGIC => {}
            Ok(Ok(_)) => {
                let _ = child.kill().await;
                return Err(SessionRuntimeError::Executor(format!(
                    "Tart MCP vsock relay returned invalid readiness magic: {magic:?}"
                )));
            }
            Ok(Err(err)) => {
                let _ = child.kill().await;
                return Err(SessionRuntimeError::Executor(format!(
                    "Tart MCP vsock relay closed before TSFMCP01 handshake: {err}"
                )));
            }
            Err(_) => {
                let _ = child.kill().await;
                return Err(SessionRuntimeError::Executor(
                    "Tart MCP vsock relay timed out waiting for TSFMCP01 handshake".into(),
                ));
            }
        }

        let (frame_tx, mut frame_rx) = mpsc::unbounded_channel::<(u32, u8, Vec<u8>)>();
        let writer_task = tokio::spawn(async move {
            while let Some((stream_id, kind, payload)) = frame_rx.recv().await {
                let Ok(len) = u32::try_from(payload.len()) else {
                    continue;
                };
                let mut hdr = [0u8; 9];
                hdr[0..4].copy_from_slice(&stream_id.to_be_bytes());
                hdr[4] = kind;
                hdr[5..9].copy_from_slice(&len.to_be_bytes());
                if stdin.write_all(&hdr).await.is_err() {
                    break;
                }
                if !payload.is_empty() && stdin.write_all(&payload).await.is_err() {
                    break;
                }
                if stdin.flush().await.is_err() {
                    break;
                }
            }
        });

        let host_sock = host_broker_sock.to_path_buf();
        let demux_task = tokio::spawn(async move {
            let streams: Arc<Mutex<HashMap<u32, mpsc::UnboundedSender<Vec<u8>>>>> =
                Arc::new(Mutex::new(HashMap::new()));
            let mut hdr = [0u8; 9];
            while stdout.read_exact(&mut hdr).await.is_ok() {
                let stream_id = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
                let kind = hdr[4];
                let len = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) as usize;
                if len > MAX_FRAME_LEN {
                    break;
                }
                let mut payload = vec![0u8; len];
                if len > 0 && stdout.read_exact(&mut payload).await.is_err() {
                    break;
                }
                match kind {
                    FRAME_OPEN => {
                        let sock_path = host_sock.clone();
                        let tx_frames = frame_tx.clone();
                        let streams_map = Arc::clone(&streams);
                        let (to_host_tx, mut to_host_rx) = mpsc::unbounded_channel::<Vec<u8>>();
                        if let Ok(mut guard) = streams_map.lock() {
                            guard.insert(stream_id, to_host_tx);
                        }
                        tokio::spawn(async move {
                            let Ok(unix_stream) = tokio::net::UnixStream::connect(&sock_path).await
                            else {
                                if let Ok(mut guard) = streams_map.lock() {
                                    guard.remove(&stream_id);
                                }
                                let _ = tx_frames.send((stream_id, FRAME_CLOSE, Vec::new()));
                                return;
                            };
                            let (mut r_half, mut w_half) = unix_stream.into_split();
                            let w_task = tokio::spawn(async move {
                                while let Some(chunk) = to_host_rx.recv().await {
                                    if w_half.write_all(&chunk).await.is_err() {
                                        break;
                                    }
                                    if w_half.flush().await.is_err() {
                                        break;
                                    }
                                }
                                let _ = w_half.shutdown().await;
                            });
                            let mut buf = [0u8; 16 * 1024];
                            loop {
                                match r_half.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if tx_frames
                                            .send((stream_id, FRAME_DATA, buf[..n].to_vec()))
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                }
                            }
                            w_task.abort();
                            if let Ok(mut guard) = streams_map.lock() {
                                guard.remove(&stream_id);
                            }
                            let _ = tx_frames.send((stream_id, FRAME_CLOSE, Vec::new()));
                        });
                    }
                    FRAME_DATA => {
                        let target = streams
                            .lock()
                            .ok()
                            .and_then(|g| g.get(&stream_id).cloned());
                        if let Some(tx) = target {
                            let _ = tx.send(payload);
                        }
                    }
                    FRAME_CLOSE => {
                        if let Ok(mut guard) = streams.lock() {
                            guard.remove(&stream_id);
                        }
                    }
                    _ => break,
                }
            }
        });

        Ok(Self {
            child,
            demux_task,
            writer_task,
        })
    }

    async fn shutdown(mut self) {
        self.demux_task.abort();
        self.writer_task.abort();
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
    }
}

impl Drop for TartSessionMcpRelay {
    fn drop(&mut self) {
        self.demux_task.abort();
        self.writer_task.abort();
        let _ = self.child.start_kill();
    }
}

fn collect_injected_files_from_dir(
    root: &Path,
    guest_prefix: &str,
    mode: &str,
) -> Result<Vec<GuestFileInjection>, SessionRuntimeError> {
    fn walk(
        base: &Path,
        current: &Path,
        guest_prefix: &str,
        mode: &str,
        out: &mut Vec<GuestFileInjection>,
    ) -> Result<(), SessionRuntimeError> {
        let mut entries: Vec<PathBuf> = fs::read_dir(current)
            .map_err(|e| {
                SessionRuntimeError::Executor(format!(
                    "failed reading staging dir {}: {e}",
                    current.display()
                ))
            })?
            .filter_map(|e| e.ok().map(|entry| entry.path()))
            .collect();
        entries.sort();
        for path in entries {
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                walk(base, &path, guest_prefix, mode, out)?;
            } else if meta.is_file() {
                let rel = path
                    .strip_prefix(base)
                    .map_err(|e| SessionRuntimeError::Executor(e.to_string()))?;
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                let bytes = fs::read(&path).map_err(|e| {
                    SessionRuntimeError::Executor(format!(
                        "failed reading staged file {}: {e}",
                        path.display()
                    ))
                })?;
                out.push(GuestFileInjection {
                    guest_path: format!("{}/{rel_str}", guest_prefix.trim_end_matches('/')),
                    bytes,
                    mode: mode.to_string(),
                    owner: None,
                });
            }
        }
        Ok(())
    }

    let mut files = Vec::new();
    if root.is_dir() {
        walk(root, root, guest_prefix, mode, &mut files)?;
    }
    Ok(files)
}

/// RAII guard guaranteeing the local concurrency permit in `active_turns` is released AND any
/// admitted `RunnerBackend` container/VM is reconciled even on early error returns, panics, or
/// abrupt Tokio task aborts (`JoinHandle::abort()`).
struct ActiveTurnPermitGuard {
    active_turns: Arc<Mutex<HashMap<(String, String), ActiveTurnHandle>>>,
    ledger: Arc<Mutex<RunsLedger>>,
    key: (String, String),
    backend_cleanup: Option<(Arc<dyn RunnerBackend>, ResourceOwnership)>,
    disarmed: bool,
}

impl Drop for ActiveTurnPermitGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.active_turns.lock() {
            map.remove(&self.key);
        }
        if !self.disarmed {
            if let Some((backend, ownership)) = self.backend_cleanup.take()
                && let Ok(handle) = tokio::runtime::Handle::try_current()
            {
                handle.spawn(async move {
                    let _ = backend.reconcile(&ownership).await;
                });
            }
            if let Ok(guard) = self.ledger.lock() {
                let _ = guard.mark_turn_failed(
                    &self.key.0,
                    &self.key.1,
                    "runner_aborted",
                    Some("task_dropped"),
                    "interactive turn task aborted before reaching a terminal state",
                    true,
                    current_unix_ms(),
                );
            }
        }
    }
}

/// Coordinator for interactive Agent turns: enforces zero bare-host execution, strict per-profile
/// harness routing policy, per-harness concurrency caps, sanitized continuation restore/fallback,
/// live streaming canonical F2 event commits with cross-chunk secret scrubbing, and cooperative
/// `/interrupt` cancellation + container teardown.
pub struct InteractiveSessionRuntime {
    ledger: Arc<Mutex<RunsLedger>>,
    state_dir: PathBuf,
    continuations: ContinuationStore,
    executor: Arc<dyn SessionTurnExecutor>,
    runner_backend_registry: Option<Arc<RunnerBackendRegistry>>,
    caps: SessionConcurrencyCaps,
    allow_claude_opt_in: bool,
    active_turns: Arc<Mutex<HashMap<(String, String), ActiveTurnHandle>>>,
}

impl InteractiveSessionRuntime {
    pub fn new(
        ledger: Arc<Mutex<RunsLedger>>,
        state_dir: impl AsRef<Path>,
        executor: Arc<dyn SessionTurnExecutor>,
    ) -> Self {
        let state_dir_buf = state_dir.as_ref().to_path_buf();
        Self {
            ledger,
            continuations: ContinuationStore::new(&state_dir_buf),
            state_dir: state_dir_buf,
            executor,
            runner_backend_registry: None,
            caps: SessionConcurrencyCaps::default(),
            allow_claude_opt_in: false,
            active_turns: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Attach a host-owned [`RunnerBackendRegistry`] for fail-closed live revision verification
    /// when a turn carries an admitted [`ResolvedExecutionPlan`] (Spec §3.3, ADR-0021).
    pub fn with_runner_backend_registry(
        mut self,
        registry: Arc<RunnerBackendRegistry>,
    ) -> Self {
        self.runner_backend_registry = Some(registry);
        self
    }

    pub fn with_concurrency_caps(mut self, caps: SessionConcurrencyCaps) -> Self {
        self.caps = caps;
        self
    }

    /// Explicitly enable or disable optional `claude` harness opt-in under `NeonAstraHighV2`
    /// routing (default `false`; `HostOnboarding` always permits `codex` only).
    pub fn with_allow_claude_opt_in(mut self, allow: bool) -> Self {
        self.allow_claude_opt_in = allow;
        self
    }

    pub fn continuation_store(&self) -> &ContinuationStore {
        &self.continuations
    }

    pub fn ledger(&self) -> &Arc<Mutex<RunsLedger>> {
        &self.ledger
    }

    /// Synchronously validate execution mode (no bare-host execution) and active harness policy
    /// without reserving an in-process concurrency slot (used before Temporal workflow dispatch).
    pub fn validate_turn_request(
        &self,
        req: &RunInteractiveTurnRequest,
    ) -> Result<(), SessionRuntimeError> {
        validate_session_execution_mode(req.profile, req.execution_mode)?;
        validate_session_harness(req.profile, &req.harness, self.allow_claude_opt_in)?;
        Ok(())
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

    fn fail_turn_best_effort(
        &self,
        session_id: &str,
        turn_id: &str,
        failure_bucket: &str,
        fault_code: Option<&str>,
        message: &str,
    ) {
        if let Ok(guard) = self.ledger.lock() {
            let _ = guard.mark_turn_failed(
                session_id,
                turn_id,
                failure_bucket,
                fault_code,
                message,
                true,
                current_unix_ms(),
            );
        }
    }

    /// Reserve an active turn slot and cancellation handle, enforcing zero bare-host execution,
    /// strict per-profile harness routing policy, and per-harness concurrency caps BEFORE spawning
    /// turn execution.
    pub fn check_and_register_turn(
        &self,
        req: &RunInteractiveTurnRequest,
    ) -> Result<(TurnCancellationToken, String), SessionRuntimeError> {
        self.validate_turn_request(req)?;
        let cap = self.caps.cap_for_harness(&req.harness);
        let run_id = req.run_id.unwrap_or_else(|| {
            RunId::from_parts(current_unix_ms().max(0) as u64, u128::from(rand_u16_nonce()))
        });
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
    /// transcript-summary fallback on corrupt/mismatched/oversized artifact OR CLI `resume_failed`,
    /// live streaming canonical event commits, continuation save, fail-closed exit verification,
    /// and clean cancellation/error cleanup).
    pub async fn execute_turn(
        &self,
        req: RunInteractiveTurnRequest,
    ) -> Result<RunInteractiveTurnOutcome, SessionRuntimeError> {
        self.execute_turn_with_plan(req, None).await
    }

    /// Execute one interactive turn end-to-end against an optional admitted Phase 4C
    /// [`ResolvedExecutionPlan`] (Spec §3.3, ADR-0021).
    pub async fn execute_turn_with_plan(
        &self,
        req: RunInteractiveTurnRequest,
        resolved_plan: Option<ResolvedExecutionPlan>,
    ) -> Result<RunInteractiveTurnOutcome, SessionRuntimeError> {
        let (cancel, container_name) = match self.check_and_register_turn(&req) {
            Ok(pair) => pair,
            Err(err) => {
                // Ensure launch rejection transitions any queued turn row out of `queued` -> `failed`
                // and returns the session to `idle` so the session is never permanently wedged.
                self.fail_turn_best_effort(
                    &req.session_id,
                    &req.turn_id,
                    "launch_rejected",
                    None,
                    &err.to_string(),
                );
                return Err(err);
            }
        };
        self.execute_turn_with_registered_handle_and_plan(req, cancel, container_name, resolved_plan)
            .await
    }

    /// Execute a turn whose active handle was already registered via [`Self::check_and_register_turn`].
    pub async fn execute_turn_with_registered_handle(
        &self,
        req: RunInteractiveTurnRequest,
        cancel: TurnCancellationToken,
        container_name: String,
    ) -> Result<RunInteractiveTurnOutcome, SessionRuntimeError> {
        self.execute_turn_with_registered_handle_and_plan(req, cancel, container_name, None)
            .await
    }

    /// Execute a pre-registered turn against an optional admitted Phase 4C [`ResolvedExecutionPlan`]
    /// (Spec §3.3, ADR-0021).
    pub async fn execute_turn_with_registered_handle_and_plan(
        &self,
        req: RunInteractiveTurnRequest,
        cancel: TurnCancellationToken,
        container_name: String,
        resolved_plan: Option<ResolvedExecutionPlan>,
    ) -> Result<RunInteractiveTurnOutcome, SessionRuntimeError> {
        let owner_workflow_id = session_turn_workflow_id(&req.session_id, &req.turn_id);
        let backend_cleanup = resolved_plan
            .as_ref()
            .and_then(|plan| {
                self.runner_backend_registry
                    .as_ref()
                    .and_then(|reg| reg.get(&plan.platform_id))
            })
            .map(|backend| {
                let run_id = req.run_id.or_else(|| parse_tsf_runner_name(&container_name));
                (
                    Arc::clone(backend),
                    ResourceOwnership {
                        run_id,
                        workitem_id: None,
                        owner_workflow_id: Some(owner_workflow_id.clone()),
                        active_run_ids: BTreeSet::new(),
                    },
                )
            });
        let mut permit_guard = ActiveTurnPermitGuard {
            active_turns: Arc::clone(&self.active_turns),
            ledger: Arc::clone(&self.ledger),
            key: (req.session_id.clone(), req.turn_id.clone()),
            backend_cleanup,
            disarmed: false,
        };

        if let Err(err) = validate_session_execution_mode(req.profile, req.execution_mode)
            .and_then(|_| validate_session_harness(req.profile, &req.harness, self.allow_claude_opt_in))
        {
            self.fail_turn_best_effort(
                &req.session_id,
                &req.turn_id,
                "launch_rejected",
                None,
                &err.to_string(),
            );
            permit_guard.disarmed = true;
            return Err(err);
        }

        let started_ms = current_unix_ms();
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
                resolved_plan,
            )
            .await;

        if let Err(ref err) = result
            && !matches!(err, SessionRuntimeError::StaleExecutionPlan { .. })
        {
            self.fail_turn_best_effort(
                &req.session_id,
                &req.turn_id,
                "runner_fault",
                Some("runtime_error"),
                &err.to_string(),
            );
        }
        permit_guard.disarmed = true;

        result
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_turn_inner(
        &self,
        req: &RunInteractiveTurnRequest,
        adapter_kind: InteractiveCliAdapterKind,
        owner_workflow_id: &str,
        container_name: &str,
        cancel: TurnCancellationToken,
        started_ms: i64,
        resolved_plan: Option<ResolvedExecutionPlan>,
    ) -> Result<RunInteractiveTurnOutcome, SessionRuntimeError> {
        // Defense-in-depth fail-closed live revision check when an admitted plan + registry are present.
        if req.execution_mode == SessionExecutionMode::DisposableRunner
            && let Some(ref plan) = resolved_plan
            && let Some(ref registry) = self.runner_backend_registry
        {
            let Some(backend) = registry.get(&plan.platform_id) else {
                return Err(SessionRuntimeError::StaleExecutionPlan {
                    platform_id: plan.platform_id.0.clone(),
                    reason: "platform not found in RunnerBackendRegistry".into(),
                });
            };
            let live = backend.inspect().await.map_err(|err| {
                SessionRuntimeError::StaleExecutionPlan {
                    platform_id: plan.platform_id.0.clone(),
                    reason: format!("live platform inspection failed: {err}"),
                }
            })?;
            plan.verify_matches_live(&live).map_err(|err| {
                SessionRuntimeError::StaleExecutionPlan {
                    platform_id: plan.platform_id.0.clone(),
                    reason: err.to_string(),
                }
            })?;
        }
        // Round-5 #14 & #7: For `BootstrapContainer` turns, enforce the B2 skip gate fail-closed
        // across BOTH `bootstrap-checkpoint.json` and SQLite `RunsLedger` AND enforce Spec §5.2
        // `gpt-6.3-astra` High BEFORE launching any executor!
        if req.execution_mode == SessionExecutionMode::BootstrapContainer {
            ensure_b3_not_disabled_by_b2_skip(
                Some(self.state_dir.as_path()),
                Some(&self.ledger),
            )?;
            enforce_bootstrap_codex_model(req.model.as_deref())?;
        }

        // 0. Compute ONE overall turn deadline BEFORE staging & attempt 1 so continuation-fallback
        //    attempt 2 strictly shares the remaining budget and never exceeds the Temporal activity
        //    deadline (#9).
        let overall_timeout = match req.timeout_secs {
            Some(secs) => Duration::from_secs(secs.clamp(
                MIN_SESSION_TURN_TIMEOUT_SECS,
                MAX_SESSION_TURN_TIMEOUT_SECS,
            )),
            None => self
                .executor
                .default_turn_timeout()
                .min(MAX_SESSION_TURN_TIMEOUT),
        };
        let turn_deadline = Instant::now() + overall_timeout;

        // 1. Verify in SQLite that the turn is STILL `'queued'` and the parent session is NOT
        //    `'closed'` BEFORE staging or launching any container (#11), then inspect session
        //    metadata + prior continuation coordinates & verify continuation_sha256.
        let (cont_meta, has_prior_turns, session_project_id, session_repo, session_pinned_sha, session_principal, prelaunch_terminal) = {
            let guard = self
                .ledger
                .lock()
                .map_err(|_| SessionRuntimeError::Executor("runs-ledger mutex poisoned".into()))?;
            let meta = guard.get_session_continuation_meta(&req.session_id)?;
            let terminal = match guard.ensure_turn_queued_for_launch(&req.session_id, &req.turn_id) {
                Ok(()) => false,
                Err(SessionLedgerError::Conflict(ref msg))
                    if msg.starts_with("turn_already_terminal:") =>
                {
                    true
                }
                Err(err) => return Err(SessionRuntimeError::Ledger(err)),
            };
            if terminal {
                (meta, false, None, None, None, None, true)
            } else {
                let prior = guard.session_has_prior_turns(&req.session_id, &req.turn_id)?;
                let session = guard.get_interactive_session(&req.session_id)?;
                let (project_id, repo, pinned_sha, principal) = match session {
                    Some(s) => (
                        s.project_id,
                        s.repo,
                        s.pinned_sha,
                        Some(format!("device:{}", s.created_by_device)),
                    ),
                    None => (None, None, None, None),
                };
                (meta, prior, project_id, repo, pinned_sha, principal, false)
            }
        };
        if prelaunch_terminal {
            return Ok(RunInteractiveTurnOutcome {
                session_id: req.session_id.clone(),
                turn_id: req.turn_id.clone(),
                state: SessionTurnState::Interrupted,
                cli_session_ref: cont_meta.cli_session_ref,
                continuation_sha256: cont_meta.continuation_sha256,
                resumed_from_summary: false,
                fallback_reason: None,
                committed_events: 0,
                yielded_awaiting_operator: false,
                yield_reason: None,
            });
        }

        let restore_outcome = self.continuations.load_and_verify_bundle(
            &req.session_id,
            cont_meta.cli_session_ref.as_deref(),
            cont_meta.continuation_sha256.as_deref(),
        );

        let (
            mut cli_session_ref,
            mut restored_bundle,
            mut resumed_from_summary,
            mut fallback_reason,
            mut effective_prompt,
        ) = match restore_outcome {
            ContinuationRestoreOutcome::FreshSession if has_prior_turns => {
                let summary = {
                    let guard = self.ledger.lock().map_err(|_| {
                        SessionRuntimeError::Executor("runs-ledger mutex poisoned".into())
                    })?;
                    build_redacted_transcript_summary(&guard, &req.session_id)?
                };
                let combined = format!("{summary}\n\n## Current Operator Prompt\n{}", req.prompt);
                (
                    None,
                    None,
                    true,
                    Some("prior continuation cleared or unavailable; resumed from transcript summary".to_string()),
                    combined,
                )
            }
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

        // For zero-mount `BootstrapContainer` turns, include a sanitized read-only `BootstrapHostFacts`
        // snapshot and direct Codex Astra High to use the authenticated `[mcp_servers.tsf_host]`
        // MCP tools (`get_host_facts`, `propose_host_operation`, `request_operator_question`) —
        // NEVER textual stdout scraping (Round-5 #7).
        if req.execution_mode == SessionExecutionMode::BootstrapContainer {
            let facts = collect_sanitized_bootstrap_host_facts(
                Some(self.state_dir.as_path()),
                Some(&self.ledger),
            );
            effective_prompt = format_bootstrap_turn_prompt(&effective_prompt, &facts);
        }

        // 2. Execute attempt while streaming stdout lines live into SQLite + SSE listeners
        // (with automatic single-retry fallback to transcript summary if CLI refuses resume).
        let mut attempt_out: ExecuteTurnAttemptOutput;
        let mut committer: TurnStreamCommitter;
        let mut attempt_num = 0_u8;

        loop {
            attempt_num += 1;
            // Re-check SQLite before launching each attempt so a queued turn interrupted
            // concurrently (including before a continuation-fallback retry) never launches a
            // container or writes `turn.started` (#11).
            {
                let guard = self.ledger.lock().map_err(|_| {
                    SessionRuntimeError::Executor("runs-ledger mutex poisoned".into())
                })?;
                match guard.ensure_turn_queued_for_launch(&req.session_id, &req.turn_id) {
                    Ok(()) => {}
                    Err(SessionLedgerError::Conflict(ref msg))
                        if msg.starts_with("turn_already_terminal:") =>
                    {
                        return Ok(RunInteractiveTurnOutcome {
                            session_id: req.session_id.clone(),
                            turn_id: req.turn_id.clone(),
                            state: SessionTurnState::Interrupted,
                            cli_session_ref: cont_meta.cli_session_ref,
                            continuation_sha256: cont_meta.continuation_sha256,
                            resumed_from_summary,
                            fallback_reason,
                            committed_events: 0,
                            yielded_awaiting_operator: false,
                            yield_reason: None,
                        });
                    }
                    Err(err) => return Err(SessionRuntimeError::Ledger(err)),
                }
            }
            let remaining_timeout = turn_deadline.saturating_duration_since(Instant::now());
            if remaining_timeout.is_zero() {
                attempt_out = ExecuteTurnAttemptOutput {
                    timed_out: true,
                    ..Default::default()
                };
                committer = TurnStreamCommitter::new(
                    req.session_id.clone(),
                    req.turn_id.clone(),
                    adapter_kind,
                    resumed_from_summary,
                    fallback_reason.clone(),
                );
                break;
            }
            let attempt_req = ExecuteTurnAttemptRequest {
                session_id: req.session_id.clone(),
                turn_id: req.turn_id.clone(),
                profile: req.profile,
                execution_mode: req.execution_mode,
                adapter_kind,
                prompt: effective_prompt.clone(),
                model: req.model.clone(),
                project_id: session_project_id.clone(),
                repo: session_repo.clone(),
                pinned_sha: session_pinned_sha.clone(),
                authorized_principal: session_principal.clone(),
                cli_session_ref: cli_session_ref.clone(),
                restored_continuation: restored_bundle.clone(),
                owner_workflow_id: owner_workflow_id.to_string(),
                container_name: container_name.to_string(),
                resumed_from_summary,
                fallback_reason: fallback_reason.clone(),
                timeout_secs: req.timeout_secs,
                remaining_timeout: Some(remaining_timeout),
            };

            let (line_tx, mut line_rx) = mpsc::unbounded_channel::<String>();
            let ledger_for_stream = Arc::clone(&self.ledger);
            let mut live_committer = TurnStreamCommitter::new(
                req.session_id.clone(),
                req.turn_id.clone(),
                adapter_kind,
                resumed_from_summary,
                fallback_reason.clone(),
            )
            .with_initial_context(req.model.clone(), cli_session_ref.clone());

            let cancel_on_terminal = cancel.clone();
            let exec_fut = self.executor.execute_attempt_streaming_with_plan(
                attempt_req,
                cancel.clone(),
                line_tx,
                resolved_plan.clone(),
            );
            let consume_fut = async move {
                let mut stream_err: Option<SessionRuntimeError> = None;
                let mut turn_already_terminal = false;
                while let Some(line) = line_rx.recv().await {
                    if stream_err.is_some() || turn_already_terminal {
                        continue;
                    }
                    match ledger_for_stream.lock() {
                        Ok(guard) => {
                            if let Err(err) =
                                live_committer.ingest_line(&guard, &line, current_unix_ms())
                            {
                                if matches!(
                                    err,
                                    SessionLedgerError::Conflict(ref msg)
                                        if msg.starts_with("turn_already_terminal:")
                                ) {
                                    turn_already_terminal = true;
                                    cancel_on_terminal.cancel("turn_already_terminal");
                                } else {
                                    stream_err = Some(SessionRuntimeError::Ledger(err));
                                }
                            }
                        }
                        Err(_) => {
                            stream_err = Some(SessionRuntimeError::Executor(
                                "runs-ledger mutex poisoned".into(),
                            ));
                        }
                    }
                }
                (live_committer, stream_err, turn_already_terminal)
            };

            let (exec_res, (finished_committer, stream_err, turn_already_terminal)) =
                tokio::join!(exec_fut, consume_fut);
            committer = finished_committer;
            if turn_already_terminal {
                return Ok(RunInteractiveTurnOutcome {
                    session_id: req.session_id.clone(),
                    turn_id: req.turn_id.clone(),
                    state: SessionTurnState::Interrupted,
                    cli_session_ref: cont_meta.cli_session_ref,
                    continuation_sha256: cont_meta.continuation_sha256,
                    resumed_from_summary,
                    fallback_reason,
                    committed_events: committer.summary().committed_events,
                    yielded_awaiting_operator: false,
                    yield_reason: None,
                });
            }
            attempt_out = exec_res?;
            if let Some(err) = stream_err {
                return Err(err);
            }

            if attempt_out.interrupted || cancel.is_cancelled() {
                let reason = cancel.reason();
                let now_ms = current_unix_ms();
                let guard = self.ledger.lock().map_err(|_| {
                    SessionRuntimeError::Executor("runs-ledger mutex poisoned".into())
                })?;
                committer.flush_pending_deltas(&guard, now_ms)?;
                let transitioned = guard.mark_turn_interrupted_runtime(
                    &req.session_id,
                    &req.turn_id,
                    &reason,
                    false,
                    now_ms,
                )?;
                let committed = committer.summary().committed_events + usize::from(transitioned);
                return Ok(RunInteractiveTurnOutcome {
                    session_id: req.session_id.clone(),
                    turn_id: req.turn_id.clone(),
                    state: SessionTurnState::Interrupted,
                    cli_session_ref: cont_meta.cli_session_ref,
                    continuation_sha256: cont_meta.continuation_sha256,
                    resumed_from_summary,
                    fallback_reason,
                    committed_events: committed.max(1),
                    yielded_awaiting_operator: false,
                    yield_reason: None,
                });
            }

            // Detect explicit resume failure BEFORE finalizing so we can cleanly retry once
            // with deterministic redacted transcript summary.
            if attempt_num == 1 && cli_session_ref.is_some() && !committer.summary().saw_turn_started
            {
                let explicit_resume_err = attempt_out
                    .resume_failed_reason
                    .clone()
                    .or_else(|| committer.summary().resume_failed_reason.clone());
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

            break;
        }

        let finished_ms = current_unix_ms();
        let duration_ms = finished_ms.saturating_sub(started_ms);

        // Flush any remaining held-back streaming delta chunks (scrubbed) before finalization.
        {
            let guard = self
                .ledger
                .lock()
                .map_err(|_| SessionRuntimeError::Executor("runs-ledger mutex poisoned".into()))?;
            committer.flush_pending_deltas(&guard, finished_ms)?;
        }

        let mut final_cli_ref = committer
            .summary()
            .cli_session_ref
            .clone()
            .or(attempt_out.cli_session_ref)
            .or(cli_session_ref);
        let mut saved_sha: Option<String> = cont_meta.continuation_sha256.clone();

        // 3. Verify timeout, cooperative yield, exit status & terminal event presence (FAIL CLOSED!).
        if attempt_out.timed_out {
            let guard = self
                .ledger
                .lock()
                .map_err(|_| SessionRuntimeError::Executor("runs-ledger mutex poisoned".into()))?;
            guard.mark_turn_failed(
                &req.session_id,
                &req.turn_id,
                "timeout_exceeded",
                Some("turn_timeout"),
                "disposable session container exceeded execution deadline",
                true,
                finished_ms,
            )?;
            return Ok(RunInteractiveTurnOutcome {
                session_id: req.session_id.clone(),
                turn_id: req.turn_id.clone(),
                state: SessionTurnState::Failed,
                cli_session_ref: final_cli_ref,
                continuation_sha256: saved_sha,
                resumed_from_summary,
                fallback_reason,
                committed_events: committer.summary().committed_events + 1,
                yielded_awaiting_operator: false,
                yield_reason: None,
            });
        }

        // Cooperative yield on `approval.requested` or `question.requested`: save any captured
        // continuation, or explicitly invalidate stale continuation metadata on oversize / save
        // failure so the next turn triggers transcript-summary fallback rather than restoring
        // stale vendor state (#10). Finalize the turn cleanly as `Completed` while preserving
        // `waiting_approval` / `waiting_input` on the session so `InteractiveTurnWorkflow`
        // releases Runner RAM + CLI slots right away (Spec §2.5).
        if let Some(yield_reason) = attempt_out.yielded_reason {
            if attempt_out.continuation_oversized {
                tracing::warn!(
                    session_id = %req.session_id,
                    turn_id = %req.turn_id,
                    max_bytes = MAX_CONTINUATION_BUNDLE_BYTES,
                    "yielded turn continuation exceeded 16 MiB cap; clearing stale continuation metadata for summary fallback"
                );
                let _ = self.continuations.clear_bundle(&req.session_id);
                {
                    let guard = self.ledger.lock().map_err(|_| {
                        SessionRuntimeError::Executor("runs-ledger mutex poisoned".into())
                    })?;
                    guard.clear_session_continuation(&req.session_id, finished_ms)?;
                }
                final_cli_ref = None;
                saved_sha = None;
                fallback_reason = Some(format!(
                    "continuation_oversized: exceeded {MAX_CONTINUATION_BUNDLE_BYTES} bytes on yield; transcript summary fallback armed for next turn"
                ));
            } else if let Some(ref c_ref) = final_cli_ref
                && !attempt_out.extracted_continuation_files.is_empty()
            {
                let guard = self.ledger.lock().map_err(|_| {
                    SessionRuntimeError::Executor("runs-ledger mutex poisoned".into())
                })?;
                match self.continuations.save_sanitized_bundle(
                    &guard,
                    &req.session_id,
                    adapter_kind.harness_str(),
                    c_ref,
                    &attempt_out.extracted_continuation_files,
                    finished_ms,
                ) {
                    Ok(saved) => {
                        saved_sha = Some(saved.sha256);
                    }
                    Err(err) => {
                        tracing::warn!(
                            session_id = %req.session_id,
                            turn_id = %req.turn_id,
                            error = %err,
                            "yielded turn failed to persist continuation bundle; clearing stale continuation metadata for summary fallback"
                        );
                        let _ = self.continuations.clear_bundle(&req.session_id);
                        guard.clear_session_continuation(&req.session_id, finished_ms)?;
                        final_cli_ref = None;
                        saved_sha = None;
                        fallback_reason = Some(format!(
                            "continuation_save_failed: {err}; transcript summary fallback armed for next turn"
                        ));
                    }
                }
            } else {
                // Yielded turn captured zero allowlisted continuation files (or no cli_session_ref):
                // explicitly invalidate any prior-turn continuation bundle + DB digest so stale
                // prior-turn metadata is NEVER retained across a yield (#14).
                tracing::info!(
                    session_id = %req.session_id,
                    turn_id = %req.turn_id,
                    "yielded turn captured no continuation files; clearing prior continuation metadata for summary fallback"
                );
                let _ = self.continuations.clear_bundle(&req.session_id);
                {
                    let guard = self.ledger.lock().map_err(|_| {
                        SessionRuntimeError::Executor("runs-ledger mutex poisoned".into())
                    })?;
                    guard.clear_session_continuation(&req.session_id, finished_ms)?;
                }
                final_cli_ref = None;
                saved_sha = None;
                fallback_reason = Some(
                    "continuation_empty_on_yield: yielded turn produced zero allowlisted continuation files; transcript summary fallback armed for next turn"
                        .to_string(),
                );
            }
            let final_msg = committer.summary().final_message.clone();
            {
                let guard = self.ledger.lock().map_err(|_| {
                    SessionRuntimeError::Executor("runs-ledger mutex poisoned".into())
                })?;
                guard.mark_turn_yielded(
                    &req.session_id,
                    &req.turn_id,
                    yield_reason,
                    &final_msg,
                    duration_ms,
                    final_cli_ref.as_deref(),
                    saved_sha.as_deref(),
                    finished_ms,
                )?;
            }
            return Ok(RunInteractiveTurnOutcome {
                session_id: req.session_id.clone(),
                turn_id: req.turn_id.clone(),
                state: SessionTurnState::Completed,
                cli_session_ref: final_cli_ref,
                continuation_sha256: saved_sha,
                resumed_from_summary,
                fallback_reason,
                committed_events: committer.summary().committed_events + 1,
                yielded_awaiting_operator: true,
                yield_reason: Some(yield_reason),
            });
        }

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
                yielded_awaiting_operator: false,
                yield_reason: None,
            });
        }

        // Non-zero exit code MUST NEVER report success!
        if let Some(code) = attempt_out.exit_code
            && code != 0
        {
            let mut committed = committer.summary().committed_events;
            if !committer.summary().saw_turn_failed {
                let detail = attempt_out
                    .stderr_tail
                    .as_deref()
                    .map(|s| format!(": {s}"))
                    .unwrap_or_default();
                let msg = format!(
                    "disposable session container exited with non-zero exit code {code}{detail}"
                );
                let fault_code = format!("exit_code_{code}");
                let guard = self.ledger.lock().map_err(|_| {
                    SessionRuntimeError::Executor("runs-ledger mutex poisoned".into())
                })?;
                guard.mark_turn_failed(
                    &req.session_id,
                    &req.turn_id,
                    "runner_fault",
                    Some(&fault_code),
                    &msg,
                    true,
                    finished_ms,
                )?;
                committed += 1;
            }
            return Ok(RunInteractiveTurnOutcome {
                session_id: req.session_id.clone(),
                turn_id: req.turn_id.clone(),
                state: SessionTurnState::Failed,
                cli_session_ref: final_cli_ref,
                continuation_sha256: saved_sha,
                resumed_from_summary,
                fallback_reason,
                committed_events: committed,
                yielded_awaiting_operator: false,
                yield_reason: None,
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
                yielded_awaiting_operator: false,
                yield_reason: None,
            });
        }

        if let Some(ref resume_err) = committer.summary().resume_failed_reason {
            let guard = self
                .ledger
                .lock()
                .map_err(|_| SessionRuntimeError::Executor("runs-ledger mutex poisoned".into()))?;
            guard.mark_turn_failed(
                &req.session_id,
                &req.turn_id,
                "continuation_resume_failed",
                Some("resume_failed"),
                resume_err,
                true,
                finished_ms,
            )?;
            return Ok(RunInteractiveTurnOutcome {
                session_id: req.session_id.clone(),
                turn_id: req.turn_id.clone(),
                state: SessionTurnState::Failed,
                cli_session_ref: final_cli_ref,
                continuation_sha256: saved_sha,
                resumed_from_summary,
                fallback_reason,
                committed_events: committer.summary().committed_events + 1,
                yielded_awaiting_operator: false,
                yield_reason: None,
            });
        }

        // Fail closed if the CLI stream ended WITHOUT emitting a terminal event (`turn.completed` /
        // `turn.interrupted` / `turn.failed`) — NEVER falsely mark the turn completed!
        if !committer.summary().saw_turn_completed {
            let guard = self
                .ledger
                .lock()
                .map_err(|_| SessionRuntimeError::Executor("runs-ledger mutex poisoned".into()))?;
            guard.mark_turn_failed(
                &req.session_id,
                &req.turn_id,
                "runner_fault",
                Some("missing_terminal_event"),
                "CLI exited without emitting terminal event",
                true,
                finished_ms,
            )?;
            return Ok(RunInteractiveTurnOutcome {
                session_id: req.session_id.clone(),
                turn_id: req.turn_id.clone(),
                state: SessionTurnState::Failed,
                cli_session_ref: final_cli_ref,
                continuation_sha256: saved_sha,
                resumed_from_summary,
                fallback_reason,
                committed_events: committer.summary().committed_events + 1,
                yielded_awaiting_operator: false,
                yield_reason: None,
            });
        }

        // 4. Save sanitized continuation bundle if files & cli_session_ref were produced.
        // If captured continuation exceeds 16 MiB (`MAX_CONTINUATION_BUNDLE_BYTES`), DO NOT fail
        // the turn: log a warning, skip persisting the oversized bundle, clear `cli_session_ref`
        // and `continuation_sha256` so the next turn cleanly activates transcript-summary fallback.
        if attempt_out.continuation_oversized {
            tracing::warn!(
                session_id = %req.session_id,
                turn_id = %req.turn_id,
                max_bytes = MAX_CONTINUATION_BUNDLE_BYTES,
                "captured continuation exceeded 16 MiB cap; clearing continuation metadata for summary fallback"
            );
            let _ = self.continuations.clear_bundle(&req.session_id);
            {
                let guard = self.ledger.lock().map_err(|_| {
                    SessionRuntimeError::Executor("runs-ledger mutex poisoned".into())
                })?;
                let _ = guard.clear_session_continuation(&req.session_id, finished_ms);
            }
            final_cli_ref = None;
            saved_sha = None;
            fallback_reason = Some(format!(
                "continuation_oversized: exceeded {MAX_CONTINUATION_BUNDLE_BYTES} bytes; transcript summary fallback armed for next turn"
            ));
        } else if let Some(ref c_ref) = final_cli_ref
            && !attempt_out.extracted_continuation_files.is_empty()
        {
            let guard = self
                .ledger
                .lock()
                .map_err(|_| SessionRuntimeError::Executor("runs-ledger mutex poisoned".into()))?;
            match self.continuations.save_sanitized_bundle(
                &guard,
                &req.session_id,
                adapter_kind.harness_str(),
                c_ref,
                &attempt_out.extracted_continuation_files,
                finished_ms,
            ) {
                Ok(saved) => {
                    saved_sha = Some(saved.sha256);
                }
                Err(SessionRuntimeError::ContinuationTooLarge(bytes)) => {
                    tracing::warn!(
                        session_id = %req.session_id,
                        turn_id = %req.turn_id,
                        bytes,
                        max_bytes = MAX_CONTINUATION_BUNDLE_BYTES,
                        "serialized continuation bundle exceeded 16 MiB cap; skipping persist and arming transcript-summary fallback"
                    );
                    let _ = self.continuations.clear_bundle(&req.session_id);
                    let _ = guard.clear_session_continuation(&req.session_id, finished_ms);
                    final_cli_ref = None;
                    saved_sha = None;
                    fallback_reason = Some(format!(
                        "continuation_oversized: {bytes} bytes exceeds {MAX_CONTINUATION_BUNDLE_BYTES}-byte cap; transcript summary fallback armed for next turn"
                    ));
                }
                Err(err) => return Err(err),
            }
        }

        // 5. Finalize completed turn truthfully. (Round-5 #7: BootstrapContainer proposals flow
        //    strictly through authenticated `[mcp_servers.tsf_host]` MCP tool calls backed by
        //    `McpSessionServer` + `persist_bootstrap_proposals_to_ledger` — NEVER scraped from
        //    unstructured stdout text!)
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
            yielded_awaiting_operator: false,
            yield_reason: None,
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

fn rand_u16_nonce() -> u16 {
    static COUNTER: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(1);
    COUNTER.fetch_add(1, Ordering::Relaxed)
}
