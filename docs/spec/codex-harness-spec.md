# Codex CLI (`gpt-6.3-astra`) Harness Support & Astra 6.3 Medium Routing Experiment — Design Spec

- **Wayfinder Map**: [Add Codex CLI (gpt-6.3-astra) harness support and Astra 6.3 Medium routing experiment](https://github.com/mikeacjones/temporal-software-factory/issues/91)
- **Research Inputs**:
  - [Codex CLI wire format, `--output-schema`, error/rate-limit events, and quota API](https://github.com/mikeacjones/temporal-software-factory/issues/92) (`docs/research/codex-wire-format.md` on `research/codex-wire-format`)
  - [Codex OAuth token lifecycle, host-side refresh serialization, and Runner installation/egress](https://github.com/mikeacjones/temporal-software-factory/issues/93) (`docs/research/codex-auth-runner-egress.md` on `research/codex-auth-runner-egress`)
  - [Codex MCP broker integration, skills/rules staging, and deadline hooks](https://github.com/mikeacjones/temporal-software-factory/issues/94) (`docs/research/codex-mcp-staging-hooks.md` on `research/codex-mcp-staging-hooks`)
- **Architecture Decision**: Amends [ADR-0006](../adr/0006-dual-cli-harness-gemini-first-routing-and-atomic-run-boundary.md)
- **Target CLI Baseline**: `codex-cli 0.178.0`, model `gpt-6.3-astra`, reasoning effort `medium`

---

## 1. Goals & Scope

### In Scope
1. Add `codex` (`codex exec --json`) as a first-class headless CLI harness alongside `agy` and `claude` behind `tsf-adapters::harness::Harness`.
2. Switch all default non-Gemini routing slots (`Standard` fallback, `Heavy` fallback, cold `automated-review`, Stage-2 `adversarial-verify`, and cross-family `JudgementCallArbiter` when reviewing non-Gemini work) from `claude` to `codex` (`gpt-6.3-astra` at `medium` reasoning effort) for an A/B evaluation experiment.
3. Preserve `ClaudeHarness`, `QuotaPool::ClaudeMax`, `QuotaPool::Agy3p`, and explicit per-task/config overrides intact so `claude` can be re-enabled or invoked on demand without code rollback.
4. Close the fallback CLI slot-accounting gap in `CoordinatorWorkflow` / `RunWorkflow` / `ExecuteAgentRun` so concurrent Codex **Runs** never exceed `max_concurrent_codex` even when Gemini **Runs** fall back to Codex.
5. Support both OrbStack Linux Docker (`docker/tsf-linux-runner.Dockerfile`) and Tart macOS (`crates/tsf-adapters/src/tart_runner.rs`) **Runners** with zero-race refreshless OAuth staging, Host-Brokered MCP (`rmcp` + `tsf-mcp-relay`), skills/rules staging, and deadline hooks.

### Out of Scope
- Removing `ClaudeHarness` or breaking explicit `claude` overrides.
- Supporting Codex Cloud (`--cloud`), `OPENAI_API_KEY` pay-per-token billing, or persistent `codex app-server` daemons.
- Rebuilding the live Tart macOS VM golden image during the initial Linux Docker rollout (Tart wiring and install recipe are specified here; live Tart VM rebuild is an ops step).

---

## 2. Domain Model & Policy Types (`tsf-policy`)

All existing `GLOSSARY.md` terms (**Task**, **Run**, **Runner**, **Brake**, **Orchestrator**) remain unchanged. Extend `crates/tsf-policy/src/{harness,capacity,config/host,review}.rs`:

| Type | Addition | Serde / Ledger Representation |
|---|---|---|
| `HarnessKind` | `Codex` | serde `"codex"`, `as_str() == "codex"`, `cli_slot() == CliSlotKind::Codex` |
| `ModelFamily` | `OpenAi` | serde `"openai"` |
| `QuotaPool` | `CodexChatgpt` | serde `"codex_chatgpt"`, ledger `as_str() == "codex:chatgpt"` |
| `CliSlotKind` | `Codex` | independent concurrency cap shared across Linux & macOS Runners |
| `ReasoningEffort` | *(existing)* `Medium` | explicitly set on `gpt-6.3-astra` candidates (default remains `High`) |

### 2.1 Host Configuration (`CapacityHostConfig`)
`CapacityHostConfig` uses `#[serde(deny_unknown_fields)]`. Add with explicit serde defaults:
- `max_concurrent_codex: u32` — default `2` (`default_max_concurrent_codex()`), validated `>= 1`.
- `reserve_pct_codex_chatgpt: u8` — default `0` (`#[serde(default)]`), validated `<= 100`.
- Extend `QuotaReserves` (`codex_chatgpt_pct: u8`, default `0`), `CapacityBudget` (`max_concurrent_codex: u32`, default `2`), and `HarnessAvailability` (`codex_in_flight: u32`, default `0`; `max_concurrent_codex: u32`, default `2`).
- Wire both fields into **both** Linux and macOS activity configs in `crates/tsf-bin/src/cli.rs` and map `"codex:chatgpt"` explicitly in `crates/tsf-adapters/src/ledger_ui.rs` (do not fall into the `agy:3p` catch-all).

### 2.2 Tri-CLI Routing Table (Astra 6.3 Medium Experiment)

Introduce `RoutingPolicyVersion` (`LegacyDualCli` vs `CodexAstraMediumV1`, defaulting to `LegacyDualCli` on legacy workflow deserialization) so replaying pre-upgrade workflows retains legacy `tier_candidates()` while new workflows under `ctx.patched("codex-astra-routing-v1")` use `CodexAstraMediumV1`:

| `RoutingTier` | Ordered Candidates (`CodexAstraMediumV1`) |
|---|---|
| `Standard` | 1. `agy` `gemini-4-neon-high` (`high`, `Gemini`, `agy:gemini`)<br>2. `codex` `gpt-6.3-astra` (`medium`, `OpenAi`, `codex:chatgpt`) |
| `Heavy` | 1. `agy` `gemini-4-carbon-high` (`high`, `Gemini`, `agy:gemini`)<br>2. `codex` `gpt-6.3-astra` (`medium`, `OpenAi`, `codex:chatgpt`) |
| `CrossFamilyBrake { coded_by: Gemini, heavy_origin: _ }` | 1. `codex` `gpt-6.3-astra` (`medium`, `OpenAi`, `codex:chatgpt`) |
| `CrossFamilyBrake { coded_by: OpenAi \| Claude, heavy_origin: _ }` | 1. `agy` `gemini-4-carbon-high` (`high`, `Gemini`, `agy:gemini`) |

Invariants:
- Both `HarnessKind::Claude` and `agy`'s `claude-opus-5-5-high` are removed from default chains during the experiment (retaining `QuotaPool::ClaudeMax` and `QuotaPool::Agy3p` for explicit overrides).
- A **Brake** never falls back to its coding `ModelFamily`, even under quota exhaustion.
- **Arbiter independence**: Propagate the actual `observed_model_family: Option<ModelFamily>` from `ExecuteAgentRunOutput` / `RunWorkflow` (extending `infer_coding_model_family` in `crates/tsf-policy/src/review.rs` for `gpt-*` / `astra` / `codex` as legacy fallback) and preserve `last_coding_family` across `WorkItemWorkflow` Continue-As-New. In `crates/tsf-workflows/src/workitem/review.rs`, determine `reviewed_by` from the actual `AutomatedReview` run's observed family rather than binary inversion of `coded_by`, so Gemini-coded PRs reviewed by Astra (`OpenAi`) are arbitrated by Gemini Carbon (`Gemini`), preserving full reviewer-vs-arbiter independence.

---

## 3. Authoritative CLI Slot Enforcement & Temporal Replay Safety

### 3.1 Closing the Fallback Concurrency Gap
Previously, `RunWorkflow` acquired a preferred `CliSlotKind` lease from `CoordinatorWorkflow`, while `ExecuteAgentRun` independently ran `select_harness` and could fall back to another CLI without verifying capacity on the target slot (allowing 2 Codex Brakes + 2 Gemini fallback runs to launch 4 Codex processes when `max_concurrent_codex = 2`).

Fix (gated behind `ctx.patched("codex-astra-routing-v1")`):
1. `CoordinatorWorkflow` tracks `codex_in_flight` alongside `agy_in_flight` and `claude_in_flight`, including priority blocking (`crates/tsf-policy/src/capacity.rs`), `used_*_slots()`, admission checks, and query outputs.
2. `ExecuteAgentRun` receives the `granted_cli_slot` and **must only launch a candidate whose `harness.cli_slot() == granted_cli_slot`** unless the slot was explicitly exchanged.
3. If host-side quota preflight shows the granted slot's pool lacks headroom (or fails with `QuotaExhausted`) while an alternate candidate in `tier_candidates` has headroom, `ExecuteAgentRun` returns a fast non-execution `SlotRebindRequired { target_slot, quota_snapshots }` outcome (zero tokens spent) and `RunWorkflow` atomically releases/exchanges the lease with `CoordinatorWorkflow` before launching the fallback CLI.
4. **Mandatory acceptance test**: Occupy both `Codex` slots with Brakes, exhaust `agy:gemini` quota, then submit two `Standard` runs. Neither may launch `codex` until a `Codex` slot is released.

### 3.2 Temporal Replay Compatibility
- Guard every new workflow decision (`preferred_cli_slot`, lease exchange, `reviewed_by` propagation, `RoutingPolicyVersion::CodexAstraMediumV1`) behind `ctx.patched("codex-astra-routing-v1")`. Keep `p2-cli-fallback-slot-accounting` and `p2-judgement-call-arbiter` intact.
- Carry `routing_policy_version` explicitly inside `ExecuteAgentRunInput` (defaulting to `LegacyDualCli` on deserialize) so legacy workflows replaying old lease decisions continue matching legacy candidate tables.
- Add golden replay regression tests covering active leases, fallback overrides, review/arbiter, and Continue-As-New.

---

## 4. Zero-Race OAuth Lifecycle & Quota Preflight

### 4.1 Factory-Owned Credential Store (`tsf auth bootstrap --login-codex`)
- **Never copy or share** the operator's interactive `~/.codex/auth.json` — OpenAI rotates `refresh_token` on use and permanently invalidates concurrent/stale copies (`refresh_token_reused` / `refresh_token_invalidated`).
- `tsf auth bootstrap --login-codex` (optional `--codex-device-auth`) creates `<state_dir>/auth/codex-runner/` (`0700`) with a minimal `config.toml` pinning `cli_auth_credentials_store = "file"`, runs `CODEX_HOME=<state_dir>/auth/codex-runner codex login`, and verifies the resulting `auth.json` (`0600`) via `GET https://chatgpt.com/backend-api/wham/usage`.

### 4.2 Host-Side Serialized Refresh & Refreshless Runner Staging
Before staging any Codex **Run**:
1. Acquire an in-process `CODEX_PREFLIGHT_MUTEX` **and** advisory file lock (`flock` on `<state_dir>/auth/codex-runner/auth.json.lock`), then re-read `auth.json` from disk.
2. Decode `tokens.access_token` JWT `exp` (10-day TTL; Codex CLI's own proactive window is only 5m, shorter than our 40m max Run timeout). If `exp - now < 24h` (or `last_refresh >= 8d`), refresh host-side via `reqwest`:
   - `POST https://auth.openai.com/oauth/token` (or `<oauth_provenance.issuer>/oauth/token`)
   - `Content-Type: application/json`, 45s timeout
   - Body: `{"client_id": "app_EMoamEEZ73f0CkXaXp7hrann", "grant_type": "refresh_token", "refresh_token": "<...>", "refresh_reason": "tsf_host_preflight"}`
   - Atomically persist rotated `auth.json` (`0600` + `fsync` + `rename`) before releasing the lock.
   - Permanent `invalid_grant` / `refresh_token_reused` / `refresh_token_invalidated` / `refresh_token_expired` → `PolicyStop:AuthFailed`.
3. **Stage refreshless `auth.json` into the disposable Runner**: write `<guest_home>/.codex/auth.json` (`0600`) with:
   - `"auth_mode": "chatgptAuthTokens"`
   - `"OPENAI_API_KEY": null`
   - `"tokens": { "id_token": "...", "access_token": "...", "refresh_token": "", "account_id": "..." }` (keep `"refresh_token": ""` as an empty string — `TokenData.refresh_token` is required without `#[serde(default)]`).
   - Empirically verified on both macOS and OrbStack Linux `aarch64`: `CodexAuth::ChatgptAuthTokens` **never refreshes** and **never contacts `auth.openai.com`**. The factory `refresh_token` never enters a Runner container/VM.
4. Exclude all auth artifacts and tokens from Temporal payloads, transcripts, command diagnostics, bundles, and crash archives.

### 4.3 Quota Preflight & Degradation Policy
- **Primary preflight**: Host-side `GET https://chatgpt.com/backend-api/wham/usage` with `Authorization: Bearer <access_token>` and `ChatGPT-Account-Id: <account_id>` (zero tokens, zero subprocess). Parse `rate_limit.{allowed, limit_reached, primary_window, secondary_window}` and `model_usage` into `QuotaSnapshot` (`pool: QuotaPool::CodexChatgpt`), persisting to `runs-ledger.db` under `codex:chatgpt`.
- **Degradation matrix**:
  - Valid 200: validate finite percentages and timestamp units; compute `remaining_fraction = min(1.0 - used_percent/100.0)` across active windows; when multiple windows block, set pool `resets_at_ms` to the **latest** blocking reset within the pool (so `select_harness` takes the earliest recovery across alternative pools).
  - Timeout / 5xx: retain fresh cached snapshot; otherwise optimistic unknown (`remaining_fraction: None`).
  - 404 / schema mismatch: emit deduplicated diagnostic, trip bounded circuit breaker (e.g., 15m), fall back to cache/unknown.
  - 429 on usage endpoint: honor `Retry-After`, suppress repeated probes, fall back to cache/unknown (usage-endpoint 429 alone does not establish model execution exhaustion).
  - 401: re-read credentials under lock, refresh once if eligible, retry once; persistent 401 → `PolicyStop:AuthFailed`.
  - Confirmed CLI execution exhaustion: persist `rejected = true` + `resets_at_ms` (never overwrite an active confirmed rejection with an unknown snapshot), and expire stale zero/rejected snapshots in `QuotaSnapshot::has_headroom()` once `now_ms >= resets_at_ms`.
- **Optional diagnostic**: Expose one-shot `codex app-server --stdio` (`initialize` → `initialized` → `account/rateLimits/read`, keeping stdin open until `id: 2` then closing cleanly) in `tsf doctor` only — not on the Run hot path.

---

## 5. Headless Invocation, Staging, MCP Broker, and Hooks

### 5.1 `CodexInvocationSpec` & `build_codex_command()` (`crates/tsf-policy/src/harness.rs`)
```text
codex exec
  --json
  --strict-config
  --dangerously-bypass-approvals-and-sandbox
  --dangerously-bypass-hook-trust
  --ephemeral
  --color never
  --model <model>
  [--output-schema <path>]
  [-o <last_message_path>]
  -
```
- **Prompt delivery**: Always pass `-` and stream the user prompt to stdin followed immediately by EOF (`stdin` closed). Avoids both `ARG_MAX` limits and the verified `codex exec` non-TTY stdin hang (`Reading additional input from stdin. Close stdin to start the turn.`).
- **Environment**:
  - Set `CODEX_HOME=<guest_home>/.codex`, `TSF_RUN_DEADLINE_EPOCH=<epoch>`.
  - Unset `OPENAI_API_KEY`, `CODEX_API_KEY`, `OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE`, and all `FORBIDDEN_RUNNER_ENV_VARS`.
  - Never pass `--trust` (ensures untrusted repo-local `.codex/config.toml` and `.codex/hooks.json` are always ignored even when `--dangerously-bypass-hook-trust` is set).

### 5.2 Synthesized `$CODEX_HOME/config.toml` (Verified with `--strict-config`)
```toml
model = "gpt-6.3-astra"
model_reasoning_effort = "medium"
cli_auth_credentials_store = "file"
approval_policy = "never"
check_for_update_on_startup = false
suppress_unstable_features_warning = true
web_search = "disabled"
developer_instructions = """
<per-Run role/system instructions, including explicit mcp__tsf__* tool names and proposal schema hints>
"""

[analytics]
enabled = false

[feedback]
enabled = false

[history]
persistence = "none"

[otel]
exporter = "none"
metrics_exporter = "none"
trace_exporter = "none"
log_user_prompt = false

[features]
hooks = true
plugins = false
apps = false
memories = false
daemon_auto_start = false
in_app_updates = false
statsig_gates = false

[mcp_servers.tsf]
command = "<relay_bin>"
args = ["connect", "<relay_socket_or_pipe_args>"]
enabled = true
required = true
startup_timeout_sec = 15
tool_timeout_sec = 120
default_tools_approval_mode = "approve"
```
- **Context window & compaction**: Keep `gpt-6.3-astra`'s native **`272k` (`~258k` auto-compact)** defaults for the initial experiment (an explicit experimental exception to ADR-0006's 400K compaction standard, isolating provider/model/effort variables). Record compaction counts via `PreCompact`/`PostCompact` hooks; if compaction degrades Heavy runs, a follow-up controlled trial may test `model_context_window = 480000` + `model_auto_compact_token_limit = 400000` (both verified `--strict-config`).
- **Stage-2 UI MCP servers** (`mobilebuildmcp` / `playwright`): configure as additional `[mcp_servers.<name>]` blocks with `default_tools_approval_mode = "approve"` and `enabled_tools = [...]` (verified strict allowlist parity with Claude's `allowedTools`).
- **Never set `model_instructions_file`**: it replaces Codex's entire 18.5 KiB built-in prompt (`apply_patch`/`exec` guidance). Always use `developer_instructions`.

### 5.3 `StageRunnerHome` Layout (Zero Workspace Leakage)
- **User skills**: Dereference-copy host `~/.agents/skills/` (fallback `~/.claude/skills/`) → `<guest_home>/.agents/skills/<name>/SKILL.md`.
- **Host rules**: Concatenate dereferenced `~/.claude/rules/*.md` (+ `~/.gemini/config/rules/*.md` deduplicated) → `<guest_home>/.codex/AGENTS.override.md` (merges ahead of `<workspace>/<repo>/AGENTS.md`).
- **Zero workspace writes**: Never write `.agents/*` or `.codex/*` inside `<workspace>/<repo>` for `HarnessKind::Codex`.

### 5.4 `$CODEX_HOME/hooks.json` & Deadline Yield Protocol
Configure hooks under `<guest_home>/.codex/hooks.json` (enabled via `[features] hooks = true` + `--dangerously-bypass-hook-trust`):
1. **`PreToolUse`** (omitted matcher = all tools including `Bash`, `apply_patch`, `mcp__tsf__*`):
   - When `TSF_RUN_DEADLINE_EPOCH - now <= 180s`, return `{"hookSpecificOutput":{"hookEventName":"PreToolUse","additionalContext":"DEADLINE WARNING: <=3m remaining. Commit any verified edits and call mcp__tsf__submit_proposal immediately."}}` (never top-level `systemMessage`, which is TUI-only and invisible to the model).
2. **`PostToolUse`**:
   - Log tool execution to `/tmp/tsf-codex-hooks.ndjson` (parse `tool_response` as polymorphic `Option<Box<RawValue>>`: string for `Bash`/`apply_patch`, object for `mcp__tsf__*`), tracking whether `mcp__tsf__submit_proposal` succeeded.
3. **`PostModelRequest`**:
   - Append each API call's `token_usage` to `/tmp/tsf-codex-hooks.ndjson` so interrupted Runs recover exact token accounting.
4. **`Stop`**:
   - If `stop_hook_active == false`, `mcp__tsf__submit_proposal` has not yet been accepted, and `TSF_RUN_DEADLINE_EPOCH - now > 45s`, return `{"decision":"block","reason":"You have not yet called mcp__tsf__submit_proposal. Finish verification and submit your proposal before ending."}`.
5. **External deadline signal**: At `T`, send `SIGTERM` (then `SIGKILL` after grace period) directly to the `codex` process group. Both `SIGINT` and `SIGTERM` exit `1` cleanly (~1s) without emitting `turn.completed` or stdout usage; `CodexHarness` recovers usage from `PostModelRequest` hook logs.

---

## 6. `CodexHarness` Parser & Strict Fallback Schema (`tsf-adapters` / `tsf-policy`)

### 6.1 Stream Parsing (`crates/tsf-adapters/src/harness/codex.rs`)
- Parse 8 `ThreadEvent` variants (`thread.started`, `turn.started`, `item.started`, `item.updated`, `item.completed`, `turn.completed`, `turn.failed`, `error`).
- Ignore `item.completed` error items with `"severity": "warning"` (emitted by `--dangerously-bypass-hook-trust`) and non-fatal `"Reconnecting... N/M"` top-level `error` frames when `turn.completed` follows.
- Extract `session_id` from `thread.started.thread_id`; track `tool_calls` from `mcp_tool_call` (`mcp__<server>__<tool>`) and `command_execution`/`tool_call` items.
- Extract `response_text` from the last `item.completed` with `item.type == "agent_message"` and `item.phase == "final_answer"` (fallback to `-o <last_message_path>` or last `agent_message`).
- **Subset token accounting**: `turn.completed.usage` uses OpenAI subset semantics (`cached_input_tokens ⊆ input_tokens`, `reasoning_output_tokens ⊆ output_tokens`):
  - `input_tokens = usage.input_tokens`
  - `output_tokens = usage.output_tokens`
  - `thinking_tokens = usage.reasoning_output_tokens`
  - `cache_read_tokens = usage.cached_input_tokens`
  - `cache_creation_tokens = usage.cache_write_input_tokens`
  - `total_tokens = usage.input_tokens + usage.output_tokens` *(never add cached or reasoning tokens on top!)*
  - `cost_usd = None`
  - When interrupted before `turn.completed`, aggregate `PostModelRequest` token records from `hooks.ndjson` using the same subset semantics.

### 6.2 ADR-0003 Failure Classification
| Observed Signal | Bucket & `FaultCode` |
|---|---|
| `hit your usage limit` *(apostrophe-agnostic for UTF-8 `U+2019` `’`)*, `usage_limit_reached`, `usageLimitExceeded`, `rate_limit_exceeded`, `rateLimitExceeded`, `credits_depleted`, HTTP `429` | `PolicyStop:QuotaExhausted` |
| `Not logged in`, `access token could not be refreshed`, HTTP `401`/`403` | `PolicyStop:AuthFailed` |
| `Server overloaded`, `server_overloaded`, `policy_capacity_unavailable`, HTTP `5xx` | `TransientInfra:UpstreamOverloaded` |
| `stream disconnected`, `connection failed`, `Error while reading the server response`, `websocket connection is closed` | `TransientInfra:NetworkBlip` |
| Truncated stream + `deadline_exceeded == true` (and `exit_code != 137`) | `TaskFailure:TimeoutExceeded` |
| `exit_code == 137` (or container OOM inspect) | `RunnerFault:RunnerOom` |
| `required MCP servers failed to initialize` or unexpected exit/truncated stream without deadline | `RunnerFault:ContractParseFailed` |

### 6.3 Role-Scoped Strict `--output-schema` (`tsf_policy::mcp::codex_output_schema_for_role`)
Because OpenAI strict structured output (`strict: true`) rejects 5 patterns in `submit_proposal_json_schema()`, add a pure `tsf-policy` generator `codex_output_schema_for_role(role: AgentTaskRole) -> Option<String>`:
1. Scope `proposal` strictly to the variant(s) permitted for `role`.
2. Return `None` for `Wayfinder` (free-form `child_modes` map is incompatible with strict schema; `Wayfinder` relies on `submit_proposal` MCP).
3. Enforce `"additionalProperties": false` on every object schema and include every property in `"required"`.
4. Rewrite `"oneOf"` → `"anyOf"` and strip sibling keywords (`description`, `default`) next to `"$ref"`.
5. After parsing the fallback JSON from `final_answer` text, validate the decoded `RunProposal` against canonical `tsf-policy` proposal validators (closing any weakening introduced by `oneOf` → `anyOf`).

---

## 7. Runner Installation, Egress & Contract Verification

### 7.1 Runner Binary Installation (Pinned `CODEX_RELEASE=0.178.0`)
- **Linux Docker (`docker/tsf-linux-runner.Dockerfile`)**: install as root (before `USER runner`) via official `https://chatgpt.com/codex/install.sh` with `CODEX_NON_INTERACTIVE=true CODEX_RELEASE=0.178.0 CODEX_HOME=/opt/codex CODEX_INSTALL_DIR=/usr/local/bin` + `chmod -R a+rX /opt/codex` (`aarch64-unknown-linux-musl` static binary, zero glibc/Node dependency, never collides with per-Run `/home/runner/.codex`).
- **Tart macOS (`tsf-macos-xcode-27.2`)**: install with `CODEX_NON_INTERACTIVE=true CODEX_RELEASE=0.178.0 CODEX_HOME=/Users/admin/.codex-pkg CODEX_INSTALL_DIR=/Users/admin/.local/bin` (`TART_GUEST_PATH_EXPORT` already includes `/Users/admin/.local/bin`).
- **Egress**: Zero firewall changes needed (`DockerRunner` `DOCKER-USER` denylist and `TartRunner` `--net-softnet` already allow public TCP `443` + WebSocket upgrade). Hardened `config.toml` + refreshless `chatgptAuthTokens` restricts Runner outbound traffic to **`chatgpt.com:443` only**; host-only traffic uses `auth.openai.com:443` and `chatgpt.com:443`.

### 7.2 Contract Verification, `tsf doctor`, and Version Drift
- Extend `VerifiedCliVersions` (`codex_version: Option<String>`, `#[serde(default)]`), `LiveProbeOptions`, `check_cli_version_drift`, and `verify_live_contracts` in `crates/tsf-adapters/src/harness/contracts.rs` + `crates/tsf-bin/src/worker.rs`.
- Make required harnesses in `verify_live_contracts` match enabled routing (do not fail when `claude` is absent/unconfigured if `codex` is active).
- Track verified version against both host CLI and deployed Runner image/binary.
- Add golden fixtures + live contract probes for: (1) `gpt-6.3-astra` `medium` + `--output-schema`, (2) required MCP relay + Stage-2 `enabled_tools` filtering, (3) skills/rules/`developer_instructions` + deadline & `Stop` hooks, (4) warning-only stdout items vs failures, (5) interrupted `SIGTERM` exit `1` + `PostModelRequest` token recovery, (6) `chatgptAuthTokens` refreshless isolation (including negative expired-JWT check), and (7) untrusted repo `.codex/{config.toml,hooks.json}` isolation.
- Extend `tsf doctor` (`crates/tsf-bin/src/doctor.rs`) to verify Codex CLI install, `<state_dir>/auth/codex-runner/auth.json` health, `/backend-api/wham/usage` quota readability, and optional `account/rateLimits/read` diagnostic.

---

## 8. Suggested Implementation Slice Plan (for `/to-tickets`)

1. **Slice 1 (`tsf-policy`)**: Add `HarnessKind::Codex`, `ModelFamily::OpenAi`, `QuotaPool::CodexChatgpt`, `CliSlotKind::Codex`, `RoutingPolicyVersion`, `CodexInvocationSpec` / `build_codex_command`, `codex_output_schema_for_role`, `CapacityHostConfig` / `CapacityBudget` / `QuotaReserves` / `HarnessAvailability` defaults + freshness expiry in `has_headroom()`, and `infer_coding_model_family` updates.
2. **Slice 2 (`tsf-adapters`)**: Implement `CodexHarness` NDJSON parser + hook usage recovery + golden tests, Codex `StageRunnerHome` staging (`config.toml`, `hooks.json`, `AGENTS.override.md`, `~/.agents/skills`, refreshless `chatgptAuthTokens`), host-side serialized OAuth refresh + `/backend-api/wham/usage` client, `ledger_ui.rs` `codex:chatgpt` reserve mapping, and `contracts.rs` live/golden verification.
3. **Slice 3 (`tsf-workflows` + `tsf-activities`)**: Add `CliSlotKind::Codex` + authoritative slot-rebind exchange to `CoordinatorWorkflow` / `RunWorkflow` / `ExecuteAgentRun` behind `ctx.patched("codex-astra-routing-v1")`, propagate `observed_model_family` + `last_coding_family` across `WorkItemWorkflow` (including `review.rs` arbiter and Continue-As-New), wire `Codex` execution/MCP/fallback/hooks in `agent.rs` & `adversarial.rs`, and add golden replay + concurrency-cap acceptance tests.
4. **Slice 4 (`tsf-bin` + Runners + Ops)**: Add `tsf auth bootstrap --login-codex`, `tsf doctor` Codex diagnostics, wire `cli.rs` (both Linux & macOS) + `worker.rs` version drift, update `docker/tsf-linux-runner.Dockerfile` (`CODEX_RELEASE=0.178.0` in `/opt/codex`), rebuild `tsf-linux-runner:spike`, run `tsf auth bootstrap --login-codex`, deploy, and run the live Astra 6.3 Medium experiment against `temporal-sdk-zig`.
