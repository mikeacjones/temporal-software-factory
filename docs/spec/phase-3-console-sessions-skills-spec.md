# Phase 3 / Pilot 3: `TSFConsole`, Interactive Agent Sessions, Embedded Skills & Autonomous Feature Delivery — Design Spec

- **Wayfinder Map**: [Wayfinder: Phase 3 / Pilot 3 — TSFConsole, Interactive Agent Sessions & Embedded Engineering Skills](https://github.com/mikeacjones/temporal-software-factory/issues/113)
- **Research & Decision Inputs**:
  - [Research: Characterize `agy`, `claude`, and `codex` interactive capabilities, streaming, sandboxing & passive discovery (#114)](https://github.com/mikeacjones/temporal-software-factory/issues/114)
  - [Research: Inventory engineering skills, provenance/licensing, 3-CLI discovery & `stage_home.rs` layering (#115)](https://github.com/mikeacjones/temporal-software-factory/issues/115)
  - [Research: Audit `:7334` API gaps, pre-ingress local bootstrap IPC, repo onboarding seam & Pilot 3 console seed (#116)](https://github.com/mikeacjones/temporal-software-factory/issues/116)
  - [Decision: Co-architect Phase 3 architecture lock with Codex `high` across F1–F7 (#117)](https://github.com/mikeacjones/temporal-software-factory/issues/117)
  - **Specification & Lock Revision (`#118`)**: Incorporates all 13 Codex (`gpt-6.3-astra` `high`) P1 review corrections plus confirmed operator updates for **`RoutingPolicyVersion::NeonAstraHighV2`** (dropping Claude from active routing), **zero bare-host model execution** (isolated Codex bootstrap container B0–B5), and **Feature Requests with the 3-Level Feature Involvement Dial, Cross-Model `DecisionArbiter`, and `HumanOnlyBlocker`**.
- **Architecture Decisions**:
  - Amends [ADR-0006](../adr/0006-dual-cli-harness-gemini-first-routing-and-atomic-run-boundary.md) (`RoutingPolicyVersion::NeonAstraHighV2`: Gemini Neon High + Codex Astra 6.3 High, retiring Claude & Carbon from default active routing)
  - Cross-references [ADR-0011](../adr/0011-project-registry-host-mcp-broker-and-immutable-repo-onboarding.md) (pinned post-merge onboarding transactions and host-owned `projects.toml` compare-and-set)
  - Amends [ADR-0012](../adr/0012-phase-2-autonomy-hill-climbing-board-ui-and-blackboard.md) (decoupling `PlanAuthorization` from `AutonomyMode` for Feature Requests)
  - Amends [ADR-0014](../adr/0014-headless-operator-api-and-native-swiftui-console.md) (clean cutover removing legacy shared secret, equal remote authority, ingress-owned pairing/revocation IPC, local UDS enrollment boundary, Sessions & Feature Request UI)
  - Introduces [ADR-0017](../adr/0017-interactive-agent-sessions-typed-host-ops-and-local-bootstrap.md) (Interactive Agent Sessions, Typed Host Operations, Zero Bare-Host Model Execution & Pre-Ingress Local Bootstrap)
  - Introduces [ADR-0018](../adr/0018-embedded-engineering-skills-pack-and-cold-review-isolation.md) (Embedded Engineering Skills Pack & Complete Cold-Review Poisoning Isolation)
  - Introduces [ADR-0019](../adr/0019-feature-involvement-cross-model-decision-arbitration-and-merge-independence.md) (Feature Involvement Dial, Cross-Model `DecisionArbiter`, `HumanOnlyBlocker` & Independent Merge Authority)
  - Updates [GLOSSARY.md](../../GLOSSARY.md) (**Interactive Agent Session**, **Engineering Skills Pack**, **Local Bootstrap Helper**, **Feature Request**, **Feature Involvement**, **DecisionArbiter**, **HumanOnlyBlocker**, **Agent turn**, **Approval card**)
- **Baseline**: `main` @ `ffb2e4d` (Phase 1 `M1`–`M6`, Phase 2 server engine `P2A`–`P2D`, tri-CLI `agy`/`claude`/`codex` harnesses, and Wayfinder `#101` upstream watchers, per-PR perf guards/optimize, and trusted host-side iOS/`SpokenShelf` release staging)
- **Primary Rollout Targets**: `mikeacjones/temporal-software-factory` (Rust control plane, local helper, skills pack, `:7334` API, feature planning engine) + greenfield `mikeacjones/tsf-console` (native Swift 6 / SwiftUI **Operator console**, `macos-xcode` pool)

---

## 0. Goals, Routing Policy, Non-Goals & Ownership Split

### 0.1 Three Flagship Phase 3 Capabilities
Phase 3 / Pilot 3 delivers **three flagship capabilities** built on one unified control plane:

1. **A Portable Factory with Embedded Engineering Knowledge (F4)**: Replace implicit host-home scraping (`~/.claude/skills`, `~/.gemini/config/skills`, `~/.agents/skills`, `~/.claude/plugins/cache`) with a compile-time embedded, checksum-verified 22-skill **Engineering Skills Pack** projected deterministically across CLIs, paired with complete release-blocking cold-review poisoning isolation (embedded-only cold skills, base-pinned repo instructions, inert candidate diffs, and expanded 3-CLI adversarial canaries).
2. **A Native Operator Environment with Safe Interactive Agents (F1–F3, F5–F7)**: Introduce **Interactive Agent Sessions** alongside atomic **Runs**, upgrade `:7334` to TLS with revocable per-device credentials (clean cutover with zero legacy shared-secret compatibility) and equal remote authority across LAN Mac and iOS/iPadOS, eliminate the pre-ingress bootstrap paradox via signed `tsf console helper` (`0600` UDS `console-local.sock`) + **isolated disposable Codex bootstrap container** (Stages B0–B5, zero bare-host model execution) + 100% deterministic agent-free fallback, provide a safe 6-step pre-enrollment repo onboarding pipeline, and ship greenfield `mikeacjones/tsf-console` (Swift 6 / SwiftUI, macOS-first + iOS/iPadOS companion).
3. **An Autonomous Feature-Delivery System with Explicitly Selectable Human Involvement (§8, ADR-0019)**: Introduce **Feature Requests** with a 3-level **Feature Involvement** dial (`hands_on` | `checkpoint` [default] | `autonomous`), cross-model planning **`DecisionArbiter`** (Gemini Neon High proposes → Codex Astra 6.3 High independently challenges, max 3 rounds), typed **`HumanOnlyBlocker`** exceptions surfaced in the Attention Inbox, and non-negotiable independence between planning authorization (`PlanAuthorization`) and Project merge autonomy (`AutonomyMode`).

### 0.2 Factory-Wide Model Routing Policy (`RoutingPolicyVersion::NeonAstraHighV2`)

Amending [ADR-0006](../adr/0006-dual-cli-harness-gemini-first-routing-and-atomic-run-boundary.md), Phase 3 activates **`RoutingPolicyVersion::NeonAstraHighV2`** factory-wide (covering `temporal-sdk-zig`, all existing Projects, and Pilot 3) as the **very first implementation ticket in `P3A`**, gated behind a new Temporal patch marker to preserve replay compatibility for in-flight histories:

| Task / Role | Primary Model & Harness | Reasoning Effort | Cross-Family / Isolation Rule |
|---|---|---|---|
| `Explore`, `Wayfinder`, `Research` | Gemini Neon (`agy / gemini-4-neon-high`) | `High` | Primary planning & research family |
| Planning decision proposal | Gemini Neon (`agy / gemini-4-neon-high`) | `High` | Proposes evidence-backed resolution |
| **`DecisionArbiter`** cross-examination | Codex Astra (`codex / gpt-6.3-astra`) | `High` | Mandatory cross-family independent challenge (§8.4) |
| `Spec`, `Decompose` | Gemini Neon (`agy / gemini-4-neon-high`) | `High` | Produces versioned Spec & ticket DAG |
| `Implement`, `Rework` | Gemini Neon (`agy / gemini-4-neon-high`) | `High` | Primary coding family |
| `AdversarialVerify` Stage 2 | Opposite coding family (default: `codex / gpt-6.3-astra`) | `High` | Clean-room cold counterexample probe |
| `AutomatedReview` | Opposite coding family (default: `codex / gpt-6.3-astra`) | `High` | Cold brake; embedded-only skills + base-pinned instructions |
| `JudgementCallArbiter` | Opposite observed reviewer family (default: `agy / gemini-4-neon-high` when Codex reviewed) | `High` | Preserves reviewer-vs-arbiter independence (`review.rs:770`) |
| `Simplify`, `Optimize` | Gemini Neon (`agy / gemini-4-neon-high`) | `High` | Bounded polish & perf optimize |
| `Scout`, `Retro`, `Ratchet` | Gemini Neon (`agy / gemini-4-neon-high`) | `High` | Scheduled discovery & hill-climbing |
| `host_onboarding` interactive assist | Codex Astra (`codex / gpt-6.3-astra`) | `High` | Isolated disposable bootstrap container only (B3–B4) |

**Mandatory Routing Invariants**:
1. **Zero Claude in active routing chains**: Both `claude` (`opus`/`fable`) and `agy`-hosted Claude (`agy:claude-opus-5-5-high`) are removed from all active `Standard`, `Heavy`, and `CrossFamilyBrake` routing chains.
2. **Carbon retired from default Heavy tier; Astra Medium upgraded to Astra High**: Active routing uses Gemini Neon High and Codex `gpt-6.3-astra` High universally.
3. **Optional adapter preserved without silent fallback**: `ClaudeHarness`, parsers, fixtures, `QuotaPool::ClaudeMax`, `QuotaPool::Agy3p`, and explicit opt-in configuration remain intact in the codebase for potential future opt-in, **never** silently fallen back to on quota exhaustion.
4. **Informational missing Claude auth**: `tsf doctor` and `GET /api/v1/clis` report missing Claude authentication as informational (never a warning or failing health gate).
5. **Preserved safeguards**: Existing context-window compaction overrides, quota reserve gating (`agy:gemini` 15%, `codex:chatgpt` 0%), coordinator CLI slot reservations, and cost/usage accounting remain strictly enforced.

### 0.3 Non-Goals & Out-of-Scope Boundaries
- **ZERO bare-host model execution in Phase 3**: Neither `codex`, `agy`, nor `claude` ever executes directly against the operator Mac filesystem. Codex `0.178.0`'s read-only sandbox constrains shell commands while still permitting host file reads, and `agy 1.6.0` lacks enforceable tool removal and fails open on `PreToolUse` hooks. All agent execution runs inside disposable isolated containers/VMs (OrbStack Linux bootstrap/standard containers or Tart macOS VMs).
- **No raw PTY / `tmux` terminal scraping**: Interactive sessions communicate exclusively over TSF's structured `SessionEvent` protocol (`stream-json` / JSON-RPC), never terminal escape streams.
- **No arbitrary agent shell or agent `sudo`**: Interactive agents never receive an unrestricted `execute_command` tool on the host and never invoke `sudo`, Keychain unlock dialogs, browser OAuth logins, or Apple signing tools directly.
- **No legacy shared-secret compatibility**: Phase 3 executes a clean cutover retiring `tsf-ui-operator-secret` on the upgraded TLS `:7334` API; unrevocable shared secrets are never left active.
- **No weakening of human release or graduation authority**: Graduation into `autonomous_squash` remains strictly CLI-only (`403 autonomy_graduation_cli_only`); `autonomous` **Feature Involvement** grants **zero** additional merge authority (§8.7); Release Staging remains strictly operator-triggered with zero auto-merge, auto-tag, or App Store submission (ADR-0015).
- **No weakening of Gate-0 Tart isolation**: Disposable Tart VMs continue to hold zero Apple certificates, provisioning profiles, or App Store Connect keys (ADR-0005, ADR-0015).
- **No APNs or external cloud push relays** and **no third-party SwiftPM dependencies in `TSFConsole`**.

### 0.4 Human Authority Invariants (Non-Negotiable)
1. **Three-layer authority**: Agents reason inside disposable containers/VMs and propose typed actions; TSF validates schemas, binds cryptographic manifests, and executes only typed, allowlisted operations; the human operator explicitly approves every mutating proposal via native **Approval cards** and directly performs all `sudo`, browser, Keychain, SSH, and Apple signing actions.
2. **Complete immutable approval binding & crash-safe consumption**: Every host mutation, `.tsf.toml` PR, `projects.toml` enrollment, or consolidated feature checkpoint binds `(approval_id, nonce, authorized_principal, session_id, proposal_id, operation, target, base_sha, diff_sha256, validation_evidence_sha256, registry_revision, policy_revision, expires_at_ms)` with a strict **15-minute TTL**, committed to `approved_executing` with a durable `operation_id` *before* external side effects execute (§1.6).
3. **Deterministic agent-free operability**: Host setup (B0–B5), doctor diagnostics, pairing, repo enrollment, release staging, and HITL triage remain 100% functional without any LLM CLI installed or authenticated, using the exact same mandatory approval model (`origin = 'deterministic_wizard'`).
4. **Complete cold-review integrity**: Untrusted PR branches and host overrides can never inject skills, hooks, settings, or instruction overrides into `AutomatedReview`, `AdversarialVerify`, or `JudgementCallArbiter` across any CLI (§4.4).
5. **Planning autonomy is strictly independent of merge autonomy**: `FeatureInvolvement` (`hands_on` | `checkpoint` | `autonomous`) governs planning/delivery preparation (`PlanAuthorization`), while `AutonomyMode` (`human_merge` | `autonomous_squash`) exclusively governs PR merge eligibility (§8.7).

### 0.5 Repository Ownership Split

| Concern | `mikeacjones/temporal-software-factory` (Rust) | `mikeacjones/tsf-console` (Swift 6 / SwiftUI) |
|---|---|---|
| **Domain policy & schemas** | `tsf-policy`: `NeonAstraHighV2` routing, `FeatureInvolvement` / `PlanAuthorization` / `HumanOnlyBlocker`, session profiles, full `ApprovalManifest`, `SessionEvent` (v1, 17 kinds), device authority matrix, skills manifest, `schemars` console-API schema | `TSFConsoleCore`: `Codable` DTOs strictly verified against Rust-exported `Contracts/v1/` golden fixtures (with forward-compatible unknown fallbacks) |
| **Orchestration & persistence** | `tsf-workflows` (`InteractiveTurnWorkflow`, extended parent `WorkItemWorkflow` feature planning + `DecisionArbiter`, `CapacityCoordinatorWorkflow` owning-workflow-ID leases) + `tsf-adapters` (`runs-ledger.db` Schema v3, CLI adapters, continuation artifact store, `SkillPackResolver`, cold-review isolation, reaper fencing) | Stateless client + local read-only offline cache (`snapshot-cache.json`, wiped on unpair); zero authoritative workflow state |
| **Transport & auth** | `:7334` TLS per-device Bearer JSON + SSE server (`tsf ingress` owning challenges & SSE registry), `ingress-control.sock` (`0600` `LOCAL_PEERCRED`), `tsf console helper` (`0600` UDS `console-local.sock` + `LOCAL_PEERCRED` + per-launch capability) | `URLSession` TLS + SPKI pin client (`127.0.0.1` / LAN / WireGuard failover), device-local Keychain credential store, `#if os(macOS)` UDS helper launcher/client |
| **UX & host distribution** | CLI fallback (`tsf console pair`, `tsf console devices`, `tsf console helper`, `tsf ctl feature new`, `tsf ctl schema`, `tsf ctl contract export-fixtures`), `scripts/setup-ios-release-staging.sh` | `TSFConsoleMac` (`MenuBarExtra`, keyboard workspace, New Feature 3-level selector, Checkpoint & `HumanOnlyBlocker` Inbox, B0–B5 bootstrap & 6-step repo onboarding wizards, Approval cards), `TSFConsoleiOS` (companion app, QR pairing), host-only `scripts/install-devices.sh` (`TEAM123456`) |

---

## 1. Interactive Agent Sessions & Trust Profiles (F1)

### 1.1 Interactive Agent Session vs. Atomic Run

Phase 3 elevates **Interactive Agent Session** to a first-class domain concept strictly separated from autonomous **Runs** (ADR-0006, `GLOSSARY.md`):

| Dimension | Atomic **Run** (Phase 1–2) | **Interactive Agent Session** (Phase 3) |
|---|---|---|
| **Lifecycle** | Single black-box execution from **Trigger** to finish; never waits for a human | Multi-turn operator-steered conversation persisting across **Agent turns**, approvals, and disconnects |
| **Turn execution** | `WorkItemWorkflow` → `ExecuteAgentRun` → `PublishRunEffects` | One `InteractiveTurnWorkflow` (`session-turn/<session_id>/<turn_id>`) per active **Agent turn** (or exclusive `console-local.lock` pre-Temporal bootstrap container turn) |
| **Idle resource hold** | N/A (terminates on exit) | **0 CLI slots** and **0 Runner leases** while waiting for operator input or approval |
| **Authority & mutations** | Commits to PR branch inside disposable Runner via `submit_proposal` + `PublishRunEffects` | Read-only inspection inside disposable container/VM + typed proposals (`propose_configuration_change`, `propose_host_operation`); **never** mutates host or default branch directly |
| **Skills projected** | Tier 1 (`runner_core`, 8 skills) filtered by `AgentTaskRole` (embedded-only in cold Brakes) | Tier 1 + Tier 2 (`interactive_engineering`, 10 skills) + Tier 3 (`protected_ops`, 4 TSF-native skills, profile-gated) |
| **Streaming** | Archived `transcript.ndjson` + post-run parsed cards | Live structured `SessionEvent` SSE stream (`schema_version = 1`, 17 canonical kinds) + durable cursor catch-up |

### 1.2 Four Trust Profiles

Every **Interactive Agent Session** is bound immutably at creation to exactly one `SessionProfile`. **Zero profiles run an LLM CLI on the bare Mac host**:

| Profile | Execution Environment | Active CLIs (`NeonAstraHighV2`) | Read Boundary | Allowed Proposal / Action Surface | Skills Projected | Required Device Authority |
|---|---|---|---|---|---|---|
| **`host_onboarding`** | **Disposable Linux bootstrap container** (OrbStack, non-root, read-only rootfs, zero host FS mounts, zero Docker socket, Stages B3–B4) | `codex` Astra High (`agy` not used; `claude` disabled in active routing) | Sanitized `HostFacts` packet supplied via read-only Session MCP (`get_host_facts`, `get_session_context`, `validate_configuration`) — zero direct host filesystem access | `propose_host_operation` (typed catalog only), `request_operator_input` | Embedded `tsf-host-onboarding`, `tsf-troubleshooting`, Tier 2 (`wizard`) | **Local Mac UDS only** |
| **`repo_onboarding`** | Disposable OrbStack Linux or `macos-xcode` Tart **Runner** reconstructed per active turn at `pinned_sha` | `agy` Neon High, `codex` Astra High (`claude` adapter optional-only) | Disposable checkout at `pinned_sha` + read-only MCP (`get_session_context`, `validate_configuration`) | `propose_configuration_change` (`.tsf.toml` draft + `projects.toml` draft), `request_operator_input` | Tier 1 + Tier 2 + `tsf-repo-onboarding`, `tsf-pipeline-authoring` | **Local Mac UDS only** (pre-enrollment inspection, PR & enrollment approvals strictly local) |
| **`project_assist`** | Disposable Runner reconstructed per active turn at `base_sha` (or PR `head_sha` when inspecting a PR) | `agy` Neon High, `codex` Astra High (`claude` adapter optional-only) | Read-only repo checkout + read-only MCP (`get_project_config`, `get_run_evidence`, `get_session_context`) | Read-only Q&A & troubleshooting; escalates changes only via `propose_configuration_change` or operator-authorized HITL/slash action | Tier 1 + Tier 2 + `tsf-troubleshooting` | Local Mac UDS or any **Remote Paired Device** (LAN Mac & iOS/iPadOS equal authority) |
| **`pipeline_authoring`** | Disposable Runner reconstructed per active turn at `base_sha` | `agy` Neon High, `codex` Astra High (`claude` adapter optional-only) | Read-only repo checkout + live `tsf ctl schema` + `get_project_config` + `get_run_evidence` + `validate_configuration` | `propose_configuration_change` (`.tsf.toml`, `.tsf/watches/*`, check/perf/climb/schedule config) + bounded disposable dry-run | Tier 1 + Tier 2 + `tsf-pipeline-authoring`, `tsf-troubleshooting` | Local Mac UDS or any **Remote Paired Device** for turns & dry-runs; **Local Mac UDS only** to approve opening config PRs |

### 1.3 Three-Layer Authority Model

```mermaid
flowchart LR
    A["Layer 1: Isolated Agent (Disposable Bootstrap Container or Runner)"] -->|"Read-only MCP queries & typed proposals"| B["Layer 2: TSF Policy & Host Executor"]
    B -->|"Schema validation, diff hashing & immutable ApprovalManifest (15m TTL)"| C["Layer 3: Human Operator (TSFConsole / CLI)"]
    C -->|"Explicit Approve / Deny + Human-only sudo / Browser / Keychain / Signing"| B
    B -->|"Phase-1 SQLite claim -> Idempotent host / GitHub op -> Phase-2 reconcile"| D["Host State / GitHub / Temporal"]
```

- **Layer 1 (Isolated Agent)**: Executes exclusively inside a disposable container/VM. Reasons over structured host/project/run evidence and emits typed proposals via `tsf-mcp-session`. Never holds host credentials, never mounts host filesystems, never invokes `sudo`, never edits `host.toml` or `projects.toml`, and never pushes branches.
- **Layer 2 (TSF)**: Validates every proposal against Rust policy (`tsf-policy`, `#[serde(deny_unknown_fields)]`), computes canonical diffs and digests, creates a single-use `ApprovalManifest` with a 15-minute TTL, atomically claims execution with a durable `operation_id`, executes only allowlisted Rust operations, and records a 365-day audit trail.
- **Layer 3 (Human Operator)**: Reviews native **Approval cards** showing exact targets, diffs, validation evidence, and pre/post-conditions; explicitly approves or denies; and directly performs human-only steps (`sudo`, browser logins, Keychain prompts, Apple Developer portal, PR merges, and Git tags).

### 1.4 Dedicated Session MCP Tool Catalog

Interactive sessions attach exclusively to TSF's dedicated **Session MCP server** (`tsf-mcp-session`, served via the existing `rmcp` host broker over `{docker,tart} exec -i` reverse pipes; never exposes autonomous Run `submit_proposal` or arbitrary host shell tools). Each tool is profile-gated in Rust policy:

| MCP Tool | Kind | Allowed Profiles | Purpose & Guardrails |
|---|---|---|---|
| `get_session_context` | Read | All 4 | Returns immutable session metadata (`session_id`, `profile`, `project_id`, `repo`, `pinned_sha`, `workitem_id`, `contract_version`, active capabilities). |
| `get_host_facts` | Read | `host_onboarding`, `project_assist` (summary only), `pipeline_authoring` (pool/toolchain only) | Returns redacted `HostFacts` snapshot from `doctor_host::collect_host_checks`, passive CLI discovery (`agy`/`codex`/`claude` versions, auth presence booleans—never tokens), LaunchAgent status, OrbStack/Tart availability, and disk headroom. |
| `get_project_config` | Read | `repo_onboarding`, `project_assist`, `pipeline_authoring` | Returns parsed `.tsf.toml`, sanitized `ProjectEntry` (no secrets), Rung 1–3 readiness summary, schedules, and watch cursors. |
| `get_run_evidence` | Read | `project_assist`, `pipeline_authoring` | Fetches bounded slices from `runs-ledger.db`: run summary, `FaultCode`/`FailureBucket`, zstd-decompressed check-log window (capped at `<= 64 KiB` per call), pre-parsed transcript summary, `hooks.ndjson` tail, and blackboard entries. |
| `validate_configuration` | Read | `repo_onboarding`, `pipeline_authoring`, `host_onboarding` | Validates candidate `.tsf.toml` (`RepoConfig::from_toml_str`), `ProjectEntry` (`ProjectsConfig::upsert_project` + `validate_against_project`), or `HostConfig` against live `tsf-policy` schemas; returns structured field errors without writing disk. |
| `propose_configuration_change` | Propose | `repo_onboarding`, `pipeline_authoring`, `project_assist` | Submits a schema-validated configuration patch (`target_kind`: `repo_tsf_toml` \| `repo_support_file` \| `host_projects_toml`, `base_sha`, `unified_diff`, `rationale`, optional `dry_run_requested`). Creates an `interactive_proposals` row (`origin = 'agent_turn'`) + `interactive_approvals` manifest; **writes nothing**. |
| `propose_host_operation` | Propose | `host_onboarding` (and explicitly opt-in `release.*` ops) | Submits one typed `HostOperationProposal` from the §5.3 catalog (`op_kind`, typed `params`, `rationale`, `idempotency_key`). Validates params against Rust enum schema, creates proposal + Approval card; **executes nothing**. |
| `request_operator_input` | Propose | All 4 | Pauses for structured human input or external human-only action (Terminal `sudo` card, browser OAuth/GitHub SSH key upload, Keychain prompt, Apple `.p8`/`.p12` path selection). Emits `question.requested` and yields the turn cleanly so 0 slots are held while waiting. |

### 1.5 Strict Per-CLI Isolation Rules (Zero Bare-Host Execution)

Empirical verification on Mac Studio (`#114`) and Codex security review (`#118`) lock **zero bare-host model execution in Phase 3**:

1. **Why zero bare-host model execution**:
   - **`codex` (`0.178.0`)**: Seatbelt `read-only` mode constrains model-generated shell commands while still allowing arbitrary host file reads and command execution; it does not provide an auditable restricted host-read boundary on bare macOS, and its `exec` fallback lacks an independent filesystem-read gate.
   - **`agy` (`1.6.0`)**: `--sandbox` restricts terminal execution only, `--mode plan` retains file-write tools (`write_to_file`, `replace_file_content`, `multi_replace_file_content`, `sed_file`), no `--tools`/`--disallowedTools` flags exist, workspace `PreToolUse` hooks **fail open** on error, and `agy` attaches to a shared local server unless `--no-server` is passed.
   - **`claude` (`2.1.353`)**: Retired from active routing under `NeonAstraHighV2` (§0.2); removing bare-host dependency on Claude eliminates Claude as a clean-host setup requirement altogether.
2. **`codex` (`0.178.0`) — Isolated Bootstrap Container & Disposable Runners**:
   - **`host_onboarding` (Stages B3–B4)**: Runs **exclusively** inside a pinned, digest-verified, non-root, read-only-rootfs **disposable Linux bootstrap container** (OrbStack) with bounded tmpfs, **zero host filesystem mounts**, **zero Docker socket**, **zero host SSH agent / Keychain / GitHub token / signing identity**, provider-only network egress (`chatgpt.com:443`), isolated `HOME` and `CODEX_HOME`, embedded `tsf-host-onboarding` + approved supporting skills only, and refreshless `auth_mode: "chatgptAuthTokens"` (`"refresh_token": ""`) staged via existing `crates/tsf-adapters/src/codex_auth.rs:157`. Communicates solely via `tsf-mcp-session` (`HostFacts` in, typed `HostOperationProposal` out).
   - **Disposable Runner (`repo_onboarding`, `project_assist`, `pipeline_authoring`)**: Runs inside disposable OrbStack/Tart Runner with `-s read-only -a never --strict-config` (omitting `--ignore-user-config` so Codex loads the synthesized isolated `$CODEX_HOME/config.toml` registering `[mcp_servers.tsf]`, and verifying MCP registration before admitting the turn), refreshless `chatgptAuthTokens` serialized through the host preflight mutex, isolated `$ISOLATED_HOME/.agents/skills/`, and `$CODEX_HOME`.
3. **`agy` (`1.6.0`) — Disposable Runners Only**:
   - Always runs inside disposable OrbStack/Tart Runners with `--no-server`, isolated `HOME` (zero inheritance of personal `~/.gemini/config/mcp_config.json`), staged workspace `.agents/mcp_config.json` pointing solely at `tsf-mcp-session`, and `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true` with `DBUS_SESSION_BUS_ADDRESS` unset.
   - `GET /api/v1/clis` and `/local/v1/clis` passively detect `agy` (version, auth status, `agy usage --json` quota) for operator visibility.
4. **`claude` (`2.1.353`) — Optional Opt-In Adapter Only (Disabled in Active Routing)**:
   - Kept compile-tested and intact (`--tools "Read,Glob,Grep" --permission-mode plan --permission-prompts none --strict-mcp-config --setting-sources ""`) for disposable Runners if an operator explicitly opts into Claude in the future; never selected by `NeonAstraHighV2` and never required on a clean host.

### 1.6 Complete Immutable Approval Manifest Binding & Crash-Safe Two-Phase Consumption

Every **Approval card** (whether proposed by an **Agent turn** or by the deterministic agent-free wizard) is backed by an immutable `ApprovalManifest` persisted in `interactive_approvals`:

```json
{
  "approval_id": "apr_01J...",
  "nonce": "nce_01J...",
  "authorized_principal": "device:dev_local_01J...",
  "session_id": "ses_01J...",
  "proposal_id": "prp_01J...",
  "operation": "onboarding.enroll",
  "target": "host:projects.toml:mikeacjones/my-repo",
  "base_sha": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",
  "diff_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "payload_sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
  "validation_evidence_sha256": "7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730",
  "registry_revision": "sha256:3c9b...f12a",
  "policy_revision": "v3:2026-12-19:91e4...",
  "required_authority": "local_uds",
  "expires_at_ms": 1797695745000,
  "status": "pending"
}
```

**Non-Negotiable Enforcement Invariants**:
1. **Strict 15-minute TTL everywhere**: Every `ApprovalManifest` expires strictly **15 minutes** after creation (`expires_at_ms = created_at_ms + 900_000`). No 60-minute override exists; expired manifests require re-validation against fresh target state and a fresh `nonce`.
2. **Complete cryptographic & principal echo**: `POST /{api,local}/v1/sessions/{id}/approvals/{approval_id}` verifies server-side that the authenticated caller matches `required_authority` (`local_uds` vs `any_paired`) and binds `authorized_principal`, and requires the caller to echo `{ decision: "approve" | "deny", expected_nonce, expected_diff_sha256, expected_base_sha, expected_validation_evidence_sha256, expected_registry_revision, expected_policy_revision, writer_revision }`. Any mismatch, replay, or expiry returns **`409 Conflict`** (`approval_binding_mismatch` / `approval_already_consumed` / `approval_expired`).
3. **Crash-safe two-phase consumption**:
   - **Phase 1 (Durable Claim — Commit BEFORE Side Effect)**: Inside an `IMMEDIATE` SQLite transaction, verify `status = 'pending' AND expires_at_ms > now_ms` and all manifest bindings, mint a deterministic durable `operation_id = "op_" + ulid`, transition `pending -> approved_executing`, record `decided_by_device` and `decision_idemp_key`, and **commit the transaction** before touching GitHub, LaunchAgents, Keychain, or `projects.toml`.
   - **Phase 2 (Idempotent External Execution)**: Re-verify live target invariants (`base_sha`, `registry_revision`, recomputed `diff_sha256` from stored `canonical_payload`), then execute the external or host side effect keyed idempotently by `operation_id` (e.g., deterministic branch name / commit trailer / idempotency marker on GitHub PR creation, or `flock`-guarded CAS on `projects.toml`).
   - **Phase 3 (Outcome Commit & Uncertain Reconciliation)**: Commit `approved_executing -> executed` or `failed` with `execution_result`. If the process crashes or encounters an ambiguous network timeout after Phase 2 begins, recovery transitions the row to `uncertain_reconciling` and runs a read-only reconciliation probe keyed by `operation_id` (checking whether the GitHub PR/ref or host state change already landed) before finalizing `executed` or `failed`—never silently rolling back an already-applied external effect and never double-executing.

---

## 2. Session Protocol, CLI Adapters, Schema v3 & Capacity (F2)

### 2.1 Concrete Interactive Adapter Matrix & Disposable Continuation Persistence

All interactive CLIs sit behind `tsf-adapters::session_harness::InteractiveHarness` producing normalized `SessionEvent` items. Under `NeonAstraHighV2`, `agy` (Neon High) and `codex` (Astra High) are active; `claude` remains compile-tested for optional opt-in:

| Dimension | `codex` (`0.178.0`, Active — `app-server` Primary) | `codex` (`0.178.0`, Active — `exec` Fallback) | `agy` (`1.6.0`, Active — Disposable Only) | `claude` (`2.1.353`, Optional Opt-In Only) |
|---|---|---|---|---|
| **Turn-1 Invocation** | `codex app-server --stdio` (JSON-RPC 2.0) inside disposable container/VM: `thread/start` (`sandbox: "read-only"`, per-thread `[mcp_servers.tsf]`) + `turn/start` (`sandboxPolicy: {"type":"readOnly","networkAccess":false}`) | `codex -s read-only -a never exec --json --strict-config -` inside disposable container/VM (omit `--ephemeral` so rollout persists and omit `--ignore-user-config` so synthesized isolated `$CODEX_HOME/config.toml` loads `[mcp_servers.tsf]`; verify MCP registration before admitting turn) | `agy --no-server -p=<prompt> --output-format stream-json --print-timeout <N>s` inside disposable Runner (isolated `HOME`, workspace `.agents/mcp_config.json`) | `claude -p --verbose --output-format stream-json --include-partial-messages --session-id <uuid> --tools "Read,Glob,Grep" --permission-mode plan --permission-prompts none --strict-mcp-config --mcp-config <path> --setting-sources "" --settings <json>` inside disposable Runner |
| **Multi-Turn Resume** | Restore sanitized continuation bundle into fresh `$CODEX_HOME`, then `thread/resume` (`thread_id`) + `turn/start` | Restore sanitized continuation bundle, then top-level flags before subcommand: `codex -s read-only -a never exec resume <thread_id> --json -` | Restore sanitized conversation bundle into fresh `~/.gemini/antigravity-cli/conversations/`, then `agy --no-server --resume <conversation_id> -p=<prompt> ...` | Restore sanitized session rollout into fresh `~/.claude/projects/`, then `claude -p --resume <cli_session_id> ...` |
| **Streaming Granularity** | True live token deltas (`item/agentMessage/delta` → `assistant.delta`), tool progress (`tool.started`/`tool.completed`), `thread/tokenUsage/updated` → `usage.updated`, `turn/completed` | Whole-item JSONL (`assistant.completed`, `tool.started`/`tool.completed`, `turn.completed`); emits fallback notice in `turn.started` | True live text deltas (`agent_response.text_delta` → `assistant.delta`), `tool` `ACTIVE`/`DONE`, `finish`, terminal `result` | True live text deltas (`stream_event` → `assistant.delta`), tool blocks, `rate_limit_event`, terminal `result` |
| **Interruption (`POST /interrupt`)** | Native `turn/interrupt` JSON-RPC request (preserves thread + usage cleanly); terminate process on timeout | `SIGINT`/`SIGTERM` (recover usage via `PostModelRequest` hook in `$CODEX_HOME/hooks.json`) | `--print-timeout` / `PreInvocation` hook terminate; `SIGINT`/`SIGTERM` preserves conversation history for `--resume` | `SIGINT` first (clean trap: `terminal_reason: "aborted_tools"`, preserves `session_id` + `usage`); `SIGTERM` after 10s |
| **Quota & Auth Probe (0 tokens)** | `codex login status` / `codex doctor --json`; quota via `GET https://chatgpt.com/backend-api/wham/usage` + `account/rateLimits/read` | Same as primary | `agy login --status`; quota via `agy usage --json` (`DBUS_SESSION_BUS_ADDRESS` unset, `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true`) | `claude auth status --json` (informational only under `NeonAstraHighV2`) |

**Disposable Multi-Turn Continuation Persistence & Safe Transcript-Summary Fallback**:
Because every Runner container/VM is destroyed when an **Agent turn** finishes (zero idle RAM/slot hold), `cli_session_ref` alone cannot resume a conversation on turn `N + 1`. TSF therefore persists sanitized continuation artifacts on the host:
1. **Allowlisted Artifact Capture**: After each turn exits and *before* disposable container/VM teardown, TSF extracts **only** allowlisted vendor conversation rollout files (e.g., Codex rollout JSONL for `<thread_id>`, `agy` conversation file for `<conversation_id>`, optional Claude session JSONL) into `<state_dir>/sessions/<session_id>/continuation/` (`0700` dir, `0600` files), computing `continuation_sha256` and recording it on `interactive_sessions`.
2. **Strict Exclusion of Credentials & Executable Config**: Capture explicitly excludes `auth.json`, OAuth tokens, `config.toml`, `hooks.json`, `settings.json`, `mcp_config.json`, plugins, and scripts—never carrying executable config or credentials across turns. Extracted artifacts pass secret-scrubbing and size ceilings (`<= 16 MiB` compressed per session).
3. **Fresh Isolated Restoration**: At turn `N + 1`, TSF verifies `continuation_sha256` and stages only the sanitized continuation files into the fresh disposable Runner's isolated `$HOME` / `$CODEX_HOME` before invoking `--resume` / `thread/resume`.
4. **Automatic Bounded Transcript-Summary Fallback**: If vendor continuation artifacts are missing, corrupt, exceed size ceilings, or fail resume due to CLI version/schema drift, TSF automatically reconstructs a bounded, secret-redacted prompt context from durable `interactive_turns`, `interactive_events`, and `interactive_proposals` rows (capped at `<= 32 KiB`), starts a fresh vendor thread, sets `interactive_turns.resumed_from_summary = 1`, and emits `resumed_from_summary: true` + `fallback_reason` on `turn.started` so the UI displays an explicit non-blocking notice.

### 2.2 Canonical Session REST + SSE API Contract

Identical DTOs and route semantics are served on `/api/v1/sessions/*` (`:7334` TLS) and `/local/v1/sessions/*` (`console-local.sock` UDS, where `host_onboarding` and `repo_onboarding` are permitted):

| Method & Path | Purpose | Headers / Query / Concurrency |
|---|---|---|
| `GET /sessions` | List sessions (filterable by `profile`, `project_id`, `state`, `limit`) | Cursor/offset pagination; returns summary + pending approval count |
| `POST /sessions` | Create a new **Interactive Agent Session** (`profile`, `project_id?`, `workitem_id?`, `preferred_harness?`, `title?`) | Requires `Idempotency-Key`; enforces profile vs server-derived authority (§3.1); returns `201` with initial `writer_lease` |
| `GET /sessions/{id}` | Fetch session detail, active turn state, writer attachment, open proposals/approvals, `earliest_retained_seq`, `last_seq` | — |
| `GET /sessions/{id}/stream` | **SSE** live event stream (`Content-Type: text/event-stream`, `Cache-Control: no-cache`) | Supports `Last-Event-ID: <seq>` (or `?after=<seq>`). Returns **`410 Gone`** (`resync_required`) if `after < earliest_retained_seq`. Emits `: heartbeat <ts_ms>\n\n` every **15s**. Terminates immediately on device revocation. |
| `GET /sessions/{id}/events` | Deterministic JSON catch-up & long-poll fallback (`?after=<seq>&limit=200&wait_ms=25000`) | Identical `SessionEvent` payloads to SSE; returns **`410 Gone`** (`resync_required`) if `after < earliest_retained_seq` |
| `POST /sessions/{id}/attach` | Acquire/renew `writer` lease (60s TTL, renew every 20s) or register `observer` | Body: `{ mode: "writer" \| "observer", takeover?: bool, expected_writer_revision?: i64 }` (`takeover: true` requires **Local Mac UDS**); returns `{ attachment_id, mode, writer_revision, lease_expires_at_ms }` or `409 Conflict` |
| `POST /sessions/{id}/detach` | Release caller's active `writer` lease or `observer` registration cleanly | Body: `{ attachment_id, writer_revision? }`; immediately frees writer lease without waiting for 60s TTL expiry |
| `POST /sessions/{id}/turns` | Submit an operator prompt (or structured answer to `question.requested`) to start an **Agent turn** | Requires `Idempotency-Key` + `writer_revision`; returns `409` if another turn is active or writer revision is stale; starts `InteractiveTurnWorkflow` (or exclusive pre-Temporal bootstrap container turn) |
| `POST /sessions/{id}/interrupt` | Interrupt active **Agent turn** cleanly | Requires `writer_revision`; triggers CLI interrupt (`turn/interrupt` / `SIGINT`) and emits `turn.interrupted` |
| `POST /sessions/{id}/approvals/{approval_id}` | Approve or deny a pending `ApprovalManifest` | Requires `Idempotency-Key`, `writer_revision`, full manifest binding echo (§1.6), and sufficient server-derived authority (§3.1) |
| `POST /sessions/{id}/close` | Close session cleanly (interrupts active turn if any, expires pending approvals, releases writer lease, emits `session.closed`) | Requires `writer_revision` |

**Durable Event Commit & Gap-Free SQLite-Drained SSE Streaming**:
1. **Commit-before-wakeup**: Every `SessionEvent` MUST be assigned its monotonic per-session `seq` and committed to `interactive_events` in SQLite (passing secret redaction first) **before** sending a wakeup signal. No ephemeral unpersisted event may ever reach a client.
2. **Wakeup-driven sequential SQLite drain (zero skipped events on crash)**: In-process/IPC notifications are strictly **dataless wakeups** (never carrying event payloads directly to SSE!). When a client connects to `GET /sessions/{id}/stream` with `after` (`Last-Event-ID` or query param):
   - Step 1: Subscribe to the session's wakeup channel *before* querying SQLite and initialize `last_delivered_seq = after`.
   - Step 2: Check `after < earliest_retained_seq` (when `after > 0`). If true, reject immediately with **`410 Gone`** and structured body:
     ```json
     {
       "error": "resync_required",
       "session_id": "ses_01J...",
       "requested_after": 12,
       "earliest_retained_seq": 840,
       "latest_seq": 1024
     }
     ```
     Clients handle `410 Gone` by re-fetching `GET /sessions/{id}` snapshot + recent turns/approvals and re-subscribing from `latest_seq`.
   - Step 3: On connect, on every wakeup notification, and on a periodic catch-up timer (**500ms**, catching any missed wakeup after a worker crash), drain SQLite sequentially in batches via `SELECT ... FROM interactive_events WHERE session_id = ? AND seq > ? ORDER BY seq ASC LIMIT 200` using `last_delivered_seq`, streaming each row and advancing `last_delivered_seq = row.seq`. Because every frame is read sequentially from SQLite, a worker committing `seq = 42` and crashing before notifying cannot cause `seq = 43` to skip `42`.

### 2.3 `SessionEvent` Envelope & Exact 17 Canonical Event Kinds

Every event written to `interactive_events` and delivered over SSE (`id: <seq>\nevent: <kind>\ndata: <json>\n\n`) or `/events` conforms to one versioned envelope:

```json
{
  "schema_version": 1,
  "seq": 42,
  "event_id": "evt_01J...",
  "session_id": "ses_01J...",
  "turn_id": "trn_01J...",
  "ts_ms": 1797695123456,
  "kind": "assistant.delta",
  "payload": { "chunk_index": 3, "text": "Inspecting .tsf.toml..." }
}
```

**Exact 17 Canonical `SessionEventKind` Values** (exhaustive enum, `snake_case` dot-namespaced; Swift clients decode unknown future kinds cleanly into `.unknown(String, RawJSON)`):

| # | Event Kind | Producer | Key Payload Fields |
|---|---|---|---|
| 1 | `session.created` | Control plane | `profile`, `project_id?`, `harness?`, `execution_mode` (`deterministic_local` \| `bootstrap_container` \| `disposable_runner`) |
| 2 | `session.attached` | Control plane | `attachment_id`, `device_id`, `mode` (`writer` \| `observer`), `writer_device_id?`, `writer_revision`, `observer_count`, `lease_expires_at_ms?` |
| 3 | `turn.queued` | Control plane | `turn_id`, `prompt_redacted`, `priority` (`P3`), `waiting_reason` (`capacity_slot` \| `local_lock`) |
| 4 | `turn.started` | Turn executor | `turn_id`, `harness`, `model`, `adapter_mode` (`app_server` \| `exec_fallback` \| `stream_json`), `cli_session_ref?`, `resumed_from_summary` (`bool`), `fallback_reason?` |
| 5 | `assistant.delta` | Adapter | `turn_id`, `chunk_index`, `channel` (`text` \| `reasoning`), `text` (coalesced `<= 100ms` for smooth SSE delivery) |
| 6 | `assistant.completed` | Adapter | `turn_id`, `message_redacted`, `stop_reason?` |
| 7 | `tool.started` | Adapter / MCP | `turn_id`, `call_id`, `tool_name`, `source` (`builtin` \| `tsf_mcp`), `args_summary` (redacted) |
| 8 | `tool.completed` | Adapter / MCP | `turn_id`, `call_id`, `tool_name`, `status` (`ok` \| `error` \| `denied`), `duration_ms`, `result_summary` (redacted, bounded) |
| 9 | `question.requested` | Session MCP / Bootstrap | `request_id`, `input_kind` (`choice` \| `text` \| `human_terminal_step` \| `human_browser_step` \| `file_path`), `title`, `instructions_md`, `command_copy_text?`, `verify_op_kind?` |
| 10 | `proposal.created` | Session MCP / Wizard | `proposal_id`, `origin` (`agent_turn` \| `deterministic_wizard`), `proposal_kind` (`config_change` \| `host_operation` \| `feature_checkpoint`), `target`, `summary`, `diff_preview`, `diff_sha256` |
| 11 | `approval.requested` | Control plane | Full immutable `ApprovalManifest` (§1.6) including `nonce`, `authorized_principal`, `validation_evidence_sha256`, `registry_revision`, `policy_revision`, `required_authority`, `expires_at_ms` |
| 12 | `approval.resolved` | Control plane | `approval_id`, `operation_id?`, `decision` (`approved` \| `denied` \| `expired`), `decided_by_device_id?`, `status` (`executed` \| `failed` \| `uncertain_reconciling` \| `denied` \| `expired`), `artifact_refs?` |
| 13 | `usage.updated` | Adapter | `turn_id`, `input_tokens`, `output_tokens`, `cached_tokens?`, `quota_snapshot?` |
| 14 | `turn.completed` | Turn executor | `turn_id`, `status` (`succeeded`), `duration_ms`, `final_message_redacted` |
| 15 | `turn.interrupted` | Turn executor | `turn_id`, `interrupted_by` (`operator` \| `timeout` \| `session_closed`), `usage_recovered` (`bool`) |
| 16 | `turn.failed` | Turn executor | `turn_id`, `failure_bucket`, `fault_code?`, `message`, `resumable` (`bool`) |
| 17 | `session.closed` | Control plane | `closed_by_device_id?`, `reason` (`operator_closed` \| `bootstrap_completed` \| `error`), `expired_approval_ids` |

### 2.4 `runs-ledger.db` Schema v3 DDL, Independent Audit Retention & Secret Redaction

Bump `LEDGER_SCHEMA_VERSION` in `crates/tsf-adapters/src/ledger.rs` from `2` to `3` with an atomic, idempotent `v2 -> v3` migration adding **10 additive tables** (zero breaking changes to v1/v2 tables; passes `PRAGMA foreign_keys = ON`, `PRAGMA integrity_check`, and `PRAGMA foreign_key_check` across repeated migrations):

```sql
CREATE TABLE IF NOT EXISTS interactive_sessions (
    session_id            TEXT PRIMARY KEY,
    profile               TEXT NOT NULL CHECK (profile IN (
                              'host_onboarding','repo_onboarding',
                              'project_assist','pipeline_authoring'
                          )),
    state                 TEXT NOT NULL CHECK (state IN (
                              'idle','queued','running',
                              'waiting_approval','waiting_input','closed','failed'
                          )),
    project_id            TEXT,
    repo                  TEXT,
    workitem_id           TEXT,
    pinned_sha            TEXT,
    harness               TEXT CHECK (harness IS NULL OR harness IN ('claude','codex','agy')),
    adapter_mode          TEXT NOT NULL,
    cli_session_ref       TEXT,
    continuation_sha256   TEXT,
    execution_mode        TEXT NOT NULL CHECK (execution_mode IN (
                              'deterministic_local','bootstrap_container','disposable_runner'
                          )),
    title                 TEXT NOT NULL,
    writer_device_id      TEXT,
    writer_revision       INTEGER NOT NULL DEFAULT 0,
    writer_lease_exp_ms   INTEGER,
    earliest_retained_seq INTEGER NOT NULL DEFAULT 1,
    last_seq              INTEGER NOT NULL DEFAULT 0,
    created_by_device     TEXT NOT NULL,
    idempotency_key       TEXT UNIQUE,
    created_at_ms         INTEGER NOT NULL,
    updated_at_ms         INTEGER NOT NULL,
    closed_at_ms          INTEGER
);
CREATE INDEX IF NOT EXISTS idx_isess_project_state ON interactive_sessions(project_id, state, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS interactive_turns (
    turn_id              TEXT PRIMARY KEY,
    session_id           TEXT NOT NULL REFERENCES interactive_sessions(session_id) ON DELETE CASCADE,
    turn_index           INTEGER NOT NULL,
    workflow_id          TEXT,
    idempotency_key      TEXT NOT NULL,
    prompt_redacted      TEXT NOT NULL,
    harness              TEXT NOT NULL,
    model                TEXT,
    state                TEXT NOT NULL CHECK (state IN ('queued','running','completed','interrupted','failed')),
    resumed_from_summary INTEGER NOT NULL DEFAULT 0,
    failure_bucket       TEXT,
    fault_code           TEXT,
    input_tokens         INTEGER,
    output_tokens        INTEGER,
    cached_tokens        INTEGER,
    started_at_ms        INTEGER,
    finished_at_ms       INTEGER,
    created_at_ms        INTEGER NOT NULL,
    UNIQUE (session_id, turn_index),
    UNIQUE (session_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS interactive_events (
    session_id          TEXT NOT NULL REFERENCES interactive_sessions(session_id) ON DELETE CASCADE,
    seq                 INTEGER NOT NULL,
    schema_version      INTEGER NOT NULL DEFAULT 1,
    event_id            TEXT NOT NULL UNIQUE,
    turn_id             TEXT,
    kind                TEXT NOT NULL,
    payload_json        TEXT NOT NULL,
    created_at_ms       INTEGER NOT NULL,
    PRIMARY KEY (session_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_ievents_created ON interactive_events(created_at_ms);

CREATE TABLE IF NOT EXISTS interactive_proposals (
    proposal_id                TEXT PRIMARY KEY,
    session_id                 TEXT REFERENCES interactive_sessions(session_id) ON DELETE SET NULL,
    session_id_audit           TEXT NOT NULL,
    turn_id                    TEXT REFERENCES interactive_turns(turn_id) ON DELETE SET NULL,
    origin                     TEXT NOT NULL CHECK (origin IN ('agent_turn','deterministic_wizard')),
    proposal_kind              TEXT NOT NULL CHECK (proposal_kind IN ('config_change','host_operation','feature_checkpoint')),
    operation                  TEXT NOT NULL,
    target                     TEXT NOT NULL,
    base_sha                   TEXT,
    diff_sha256                TEXT NOT NULL,
    payload_sha256             TEXT NOT NULL,
    validation_evidence_sha256 TEXT,
    registry_revision          TEXT,
    policy_revision            TEXT,
    summary                    TEXT NOT NULL,
    canonical_payload          TEXT NOT NULL,
    diff_text                  TEXT,
    created_at_ms              INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_iprop_session_audit ON interactive_proposals(session_id_audit, created_at_ms DESC);

CREATE TABLE IF NOT EXISTS interactive_approvals (
    approval_id                TEXT PRIMARY KEY,
    nonce                      TEXT NOT NULL UNIQUE,
    authorized_principal       TEXT NOT NULL,
    session_id                 TEXT NOT NULL,
    proposal_id                TEXT NOT NULL REFERENCES interactive_proposals(proposal_id) ON DELETE RESTRICT,
    operation                  TEXT NOT NULL,
    target                     TEXT NOT NULL,
    base_sha                   TEXT,
    diff_sha256                TEXT NOT NULL,
    payload_sha256             TEXT NOT NULL,
    validation_evidence_sha256 TEXT,
    registry_revision          TEXT,
    policy_revision            TEXT,
    required_authority         TEXT NOT NULL CHECK (required_authority IN ('local_uds','any_paired')),
    operation_id               TEXT UNIQUE,
    status                     TEXT NOT NULL CHECK (status IN (
                                   'pending','approved_executing','executed',
                                   'denied','expired','failed','uncertain_reconciling'
                               )),
    decided_by_device          TEXT,
    decision_idemp_key         TEXT UNIQUE,
    execution_result           TEXT,
    expires_at_ms              INTEGER NOT NULL,
    created_at_ms              INTEGER NOT NULL,
    resolved_at_ms             INTEGER
);
CREATE INDEX IF NOT EXISTS idx_iapprovals_status ON interactive_approvals(status, expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_iapprovals_created ON interactive_approvals(created_at_ms);

CREATE TABLE IF NOT EXISTS interactive_attachments (
    attachment_id       TEXT PRIMARY KEY,
    session_id          TEXT NOT NULL REFERENCES interactive_sessions(session_id) ON DELETE CASCADE,
    device_id           TEXT NOT NULL,
    mode                TEXT NOT NULL CHECK (mode IN ('writer','observer')),
    writer_revision     INTEGER NOT NULL DEFAULT 0,
    lease_expires_at_ms INTEGER,
    connected_at_ms     INTEGER NOT NULL,
    last_seen_at_ms     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_iattach_session_device ON interactive_attachments(session_id, device_id);

CREATE TABLE IF NOT EXISTS console_devices (
    device_id           TEXT PRIMARY KEY,
    display_name        TEXT NOT NULL,
    platform            TEXT NOT NULL CHECK (platform IN ('macos_local','macos_lan','ios','ipados')),
    authority_tier      TEXT NOT NULL CHECK (authority_tier IN ('local_uds','remote_paired')),
    token_sha256        TEXT NOT NULL UNIQUE,
    spki_pin_sha256     TEXT,
    created_at_ms       INTEGER NOT NULL,
    last_seen_at_ms     INTEGER,
    revoked_at_ms       INTEGER,
    revoked_reason      TEXT
);

CREATE TABLE IF NOT EXISTS bootstrap_steps (
    step_id             TEXT PRIMARY KEY,
    stage               TEXT NOT NULL CHECK (stage IN ('B0','B1','B2','B3','B4','B5')),
    op_kind             TEXT NOT NULL,
    status              TEXT NOT NULL CHECK (status IN (
                            'pending','in_progress','waiting_human','verified','skipped','failed'
                        )),
    mode                TEXT NOT NULL CHECK (mode IN ('deterministic','agent_assisted')),
    session_id          TEXT,
    last_approval_id    TEXT,
    plan_json           TEXT,
    verify_json         TEXT,
    error_message       TEXT,
    updated_at_ms       INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS feature_requests (
    feature_id               TEXT PRIMARY KEY,
    project_id               TEXT NOT NULL,
    repo                     TEXT NOT NULL,
    parent_issue_number      INTEGER NOT NULL,
    workitem_id              TEXT NOT NULL UNIQUE,
    involvement              TEXT NOT NULL CHECK (involvement IN ('hands_on','checkpoint','autonomous')),
    request_body_sha256      TEXT NOT NULL,
    planning_revision        INTEGER NOT NULL DEFAULT 1,
    policy_revision          TEXT NOT NULL,
    plan_authorization_state TEXT NOT NULL CHECK (plan_authorization_state IN (
                                 'awaiting_operator','operator_approved','policy_authorized'
                             )),
    authorized_plan_sha256   TEXT,
    limits_json              TEXT NOT NULL,
    created_by_principal     TEXT NOT NULL,
    created_at_ms            INTEGER NOT NULL,
    updated_at_ms            INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_features_project ON feature_requests(project_id, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS human_only_blockers (
    blocker_id            TEXT PRIMARY KEY,
    feature_id            TEXT NOT NULL REFERENCES feature_requests(feature_id) ON DELETE CASCADE,
    workitem_id           TEXT NOT NULL,
    kind                  TEXT NOT NULL CHECK (kind IN (
                              'missing_credential','interactive_authentication',
                              'privileged_host_operation','keychain_authorization',
                              'external_dashboard_setup','billing_authorization',
                              'physical_hardware_required','decision_round_cap_exceeded',
                              'planning_turn_cap_exceeded','ticket_cap_exceeded','replan_cap_exceeded'
                          )),
    summary               TEXT NOT NULL,
    required_action       TEXT NOT NULL,
    verification_json     TEXT NOT NULL,
    planning_revision     INTEGER NOT NULL,
    status                TEXT NOT NULL CHECK (status IN ('open','verifying','resolved','cancelled')),
    resolved_by_principal TEXT,
    created_at_ms         INTEGER NOT NULL,
    resolved_at_ms        INTEGER
);
CREATE INDEX IF NOT EXISTS idx_blockers_status ON human_only_blockers(status, created_at_ms DESC);
```

**Deterministic Proposals, Independent 365-Day Audit Retention & Secret Redaction Rules**:
1. **Deterministic agent-free proposals**: `interactive_proposals.turn_id` is nullable and paired with `origin IN ('agent_turn', 'deterministic_wizard')`. Rust enforces `origin == 'agent_turn' => turn_id.is_some()` and `origin == 'deterministic_wizard' => turn_id.is_none()` on insert, allowing the deterministic B0–B5 bootstrap wizard and 6-step repo onboarding to use the exact same mandatory `ApprovalManifest` pipeline with zero LLM CLIs installed.
2. **Independent 365-day approval audit retention (zero cascade destruction)**: `interactive_approvals` has **no `ON DELETE CASCADE`** on either `session_id` or `proposal_id` (`proposal_id` uses `ON DELETE RESTRICT`), and `interactive_proposals.{session_id, turn_id}` use `ON DELETE SET NULL` alongside immutable `session_id_audit`. Pruning closed Sessions at **30 days** cleans `interactive_sessions`, `interactive_turns`, `interactive_events`, `interactive_attachments`, continuation artifacts, and unreferenced proposals while **never** destroying 365-day `interactive_approvals` or their referenced `interactive_proposals` audit snapshots.
3. **14-day delta compaction**: `assistant.delta` rows for closed sessions older than **14 days** are compacted into `assistant.completed` / `turn.completed`, advancing `earliest_retained_seq` so stale cursors deterministically receive `410 Gone` (`resync_required`).
4. **Pre-persistence secret redaction**: All `prompt_redacted`, `payload_json`, `canonical_payload`, `verify_json`, `execution_result`, and `error_message` fields pass through TSF's centralized secret scrubber (stripping `Bearer ` tokens, `sk-ant-*`, `ghp_`/`ghs_`/`github_pat_*`, JWTs `eyJ...`, PEM `PRIVATE KEY` blocks, Apple `.p8`/`.p12` base64 blobs, Keychain secrets, and webhook secrets) **before** SQLite insert or SSE broadcast.

### 2.5 Capacity Admission & Orphan Reaper Owning-Workflow-ID Fencing

- **Workflow ID**: `session-turn/<session_id>/<turn_id>`.
- **Standard container RAM + CLI slot accounting**: Because **all** post-bootstrap interactive turns (including post-bootstrap `host_onboarding`, `repo_onboarding`, `project_assist`, and `pipeline_authoring`) run inside disposable containers/VMs, every turn calls `CapacityCoordinatorWorkflow::request_workflow_lease` at **`LeasePriority::P3`** requesting both its Runner RAM (`LinuxStandard` or `MacosXcode`) and `CliSlotKind` (`Agy` or `Codex`, matching `NeonAstraHighV2`). No special zero-RAM bare-host CLI-only lease mode is required.
- **Mandatory Owning-Workflow-ID Fencing (`reaper.rs:315-329`)**:
  - Previously, `crates/tsf-adapters/src/reaper.rs:315-329` constructed `run_id.workflow_id()` (`run/<ulid>`) for every discovered container, Tart VM, active-run lease directory, and coordinator lease—treating `NotFound` as reapable, which would reap a live `session-turn/<session_id>/<turn_id>` Runner and lease!
  - Phase 3 propagates the actual **`owning_workflow_id`** (`run/<ulid>` OR `session-turn/<session_id>/<turn_id>`) through:
    1. `CapacityCoordinatorWorkflow` active leases (`ActiveLease.owning_workflow_id`),
    2. Docker container labels (`tsf.workflow_id=<owning_workflow_id>` alongside `tsf.managed=true`),
    3. Tart VM metadata / `ActiveRunLease` (`~/Library/Caches/tsf/active-runs/<ulid>/lease.json`), and
    4. `reaper.rs` fencing (`fence.describe_run_workflow(&candidate.owning_workflow_id)`), falling back to `run_id.workflow_id()` only for legacy pre-Phase-3 resources lacking `tsf.workflow_id`.
  - Consequently, `reaper` checks the actual owning Temporal workflow ID and **never** reaps a live `session-turn/*` container, VM, or coordinator lease.
- **Turn budget, zero idle hold & pre-Temporal bootstrap lock**:
  - `ExecuteInteractiveTurn` runs with **`maximum_attempts = 1`**, **20m default / 35m max** turn deadline, and heartbeat-driven cancellation so `POST /sessions/{id}/interrupt` stops the CLI within seconds.
  - As soon as a turn completes, interrupts, fails, or yields on `approval.requested` / `question.requested`, `InteractiveTurnWorkflow` releases both the CLI slot and Runner lease immediately (**0 idle slots / 0 idle Runner RAM**).
  - Before Temporal `:7333` exists (Stages B0–B4), `tsf console helper` runs the disposable Codex bootstrap container behind the exclusive local `flock` lock (`console-local.lock`, max 1 active turn). Once Temporal `:7333` is live (Stage B5), all turns transition to normal `CapacityCoordinatorWorkflow`-managed execution.

---

## 3. Device Authority, Per-Device Pairing & `:7334` API Completeness (F3)

### 3.1 Three-Tier Device Permission Matrix (Equal Remote Authority)

Server-side authority is derived **strictly from transport and authenticated principal** (`local_uds` over `console-local.sock` with `LOCAL_PEERCRED` + per-launch capability vs. `remote_paired` over `:7334` TLS with a valid `console_devices` Bearer token)—**NEVER from client-supplied `platform` headers or JSON fields**. Paired LAN Macs and iOS/iPadOS devices share **identical remote authority**:

| Capability / Action | Local Mac UDS (`console-local.sock`) | Remote Paired Device — LAN Mac & iOS/iPadOS (`:7334` TLS, equal authority) | CLI-Only (`tsf ...`) |
|---|---|---|---|
| Read Inbox, Features, Wayfinder DAG, Blockers, Projects, Rung 1–3 Readiness, Runs, Logs, Transcripts, PRs, `_tsf-artifacts`, Blackboard, Schedules, Watches, Releases, Doctor, CLIs, Skills, Devices | Allowed | Allowed | Allowed |
| HITL Actions (`clarification`, `promote-intake`, `slash-command`, `pr/review`, `pr/merge`) | Allowed | Allowed | Allowed |
| **Feature Requests** (`POST /api/v1/features` at `hands_on`/`checkpoint`/`autonomous`, consolidated Checkpoint approval, `HumanOnlyBlocker` verification/resolution) | Allowed | Allowed (except host-privileged blockers requiring Local UDS) | Allowed (`tsf ctl feature new`, `/tsf feature`) |
| Project operational controls (`pause`, `resume`, emergency `demote-autonomy`) | Allowed | Allowed | Allowed |
| Schedule operational controls (`trigger` respecting budgets/policy, `pause`, `resume`, `reassess`, `retry`) | Allowed | Allowed | Allowed |
| Release Staging (`stage`, `restage`) | Allowed | Allowed | Allowed |
| `project_assist` & `pipeline_authoring` Interactive Sessions (write turns, validate, dry-run, observe) | Allowed | Allowed (cannot approve config PRs or force-takeover active writer) | Allowed |
| **Forced session writer takeover** (`attach { takeover: true }` while another writer lease is active) | **Allowed** | **Denied (`403 local_uds_required`)** | Allowed |
| **Release `publish-public`** (post-tag human public release PR publication) | **Allowed** | **Denied (`403 local_uds_required`)** | Allowed |
| **Remote inception `projects.toml` enrollment mutation** (`inception/new` `auto_accept_first`, `inception/pick` writing `projects.toml` at `inception.rs:463`) | **Allowed** | **Denied (`403 local_uds_required`)** — remote clients may propose/inspect inception, but `projects.toml` enrollment requires Local Mac UDS authorization | Allowed |
| **Pre-enrollment repo inspection, `.tsf.toml` config PR approval, `projects.toml` enrollment, non-graduation `PATCH /settings`, `schedules/reconcile`** | **Allowed** | **Denied (`403 local_uds_required`)** | Allowed |
| **`host_onboarding` Session, Typed Host Ops (`host.*`, `release.setup_*`), & Device Pairing/Revocation** | **Allowed** | **Denied (`403 local_uds_required`)** | Allowed |
| **Graduation *into* `autonomous_squash`** | **Denied (`403 autonomy_graduation_cli_only`)** | **Denied (`403 autonomy_graduation_cli_only`)** | **CLI-Only** |

### 3.2 Per-Device Revocable Credentials, Cross-Process Control IPC & Clean Cutover

Amending [ADR-0014](../adr/0014-headless-operator-api-and-native-swiftui-console.md):

1. **TLS on `:7334`**: `tsf ingress` serves HTTPS on `:7334` using a host-generated leaf certificate (ECDSA P-256, SANs covering `127.0.0.1`, configured LAN IP, and local mDNS/hostname) stored in `<state_dir>/tls/` with private key in `tsf.keychain-db` (or `0600` key file with automatic rotation). CIDR gating (`127.0.0.0/8`, WireGuard `192.168.3.0/24`, home LAN `192.168.1.0/24`), anti-browser `Origin`/`Sec-Fetch-*` `403`, and `Host` allowlist remain strictly enforced.
2. **Clean Cutover — Legacy Shared Secret Removed Entirely**:
   - `legacy_shared_secret_compat` is **removed completely** (no fallback flag in `host.toml`).
   - At Phase 3 activation, `enforce_console_api_auth` accepts **only** active non-revoked per-device tokens in `console_devices` and immediately rejects legacy `tsf-ui-operator-secret` with **`401 Unauthorized` (`legacy_secret_retired`)**.
   - Local Mac consoles pair cleanly in one click via `POST /local/v1/bootstrap/pair-local`; remote devices pair via single-use 120-second pairing challenges.
3. **Ingress-Owned Pairing Challenges & Acknowledged Cross-Process Control IPC (`ingress-control.sock`)**:
   - Because `tsf console pair` and `tsf console devices revoke` are short-lived CLI processes and `tsf console helper` runs as a separate process from `tsf ingress`, in-process memory cannot share pairing challenges or close active SSE streams across process boundaries.
   - **`tsf ingress` exclusively owns** (a) the in-memory table of active 120-second single-use pairing challenges (never written to disk) and (b) the registry of active SSE `/stream` and `/events` connections.
   - `tsf ingress` listens on a dedicated local control socket: **`~/Library/Application Support/tsf/run/ingress-control.sock`** (`0600` inside `0700` dir, authenticating every connection via kernel `LOCAL_PEERCRED` `xucred.cr_uid == geteuid()`).
   - `tsf console pair`, `tsf console devices revoke`, and `tsf console helper` invoke synchronously acknowledged control RPCs over `ingress-control.sock`:
     - `create_pair_challenge { display_name, platform_hint }` → `tsf ingress` mints a 256-bit single-use challenge (`120s` TTL), stores it in ingress memory, and returns `{ challenge, expires_at_ms, spki_pin_sha256, pair_uri }`. Because ingress owns the challenge, it remains valid after the CLI exits.
     - `register_local_device` → used by `pair-local` to mint a `macos_local` token in `console_devices` and refresh ingress's auth cache synchronously.
     - `revoke_device { device_id, reason }` → `tsf ingress` commits `revoked_at_ms` in `console_devices`, evicts the token hash from its in-memory auth cache, **immediately terminates every active SSE `/stream` and `/events` connection and releases any writer lease belonging to `device_id`**, and returns an explicit acknowledgement (`{ revoked: true, closed_streams: N }`) only after teardown completes.
   - On exchange (`POST /api/v1/devices/pair/exchange`), the remote client verifies the TLS leaf SPKI against `pin`, submits `{ challenge, display_name, platform }`, and receives a 256-bit per-device Bearer token (`tsf_dev_<random>`). `tsf ingress` stores `SHA-256(token)` with server-assigned `authority_tier = 'remote_paired'`, atomically deletes the challenge, and the client stores plaintext solely in device-local Keychain (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`).

### 3.3 Single-Writer + Multi-Observer Session Attachment

- At most **one** device holds the `writer` role for a `session_id` at any instant; any number of authorized devices may attach as `observer`s.
- **Lease, Detach & Local-Only Forced Takeover**:
  - Writer lease TTL: **60 seconds**; client renew cadence: every **20 seconds** via `POST /sessions/{id}/attach`.
  - Calling `POST /sessions/{id}/detach` immediately releases an active writer lease so another paired device can attach cleanly without waiting for TTL expiry.
  - Explicit `takeover: true` while another writer lease is active is permitted **only via Local Mac UDS** (`remote_paired` clients receive `403 local_uds_required`).
  - Every mutating session request (`turns`, `interrupt`, `detach`, `approvals`, `close`) must carry `writer_revision`; stale revisions return **`409 Conflict`** (`stale_writer_revision`) with `{ current_writer_device_id, current_writer_name, writer_revision, lease_expires_at_ms }`.

### 3.4 Complete New `:7334` & `/local/v1/*` Endpoint Inventory

In addition to the existing 1 health + 29 `/api/v1/*` routes (`crates/tsf-bin/src/ui/mod.rs:145-232`), Phase 3 adds the following routes and closes audited parity/safety gaps:

| Surface | Method & Path | Authority | Backing Logic / Notes |
|---|---|---|---|
| **Contract & Meta** | `GET /api/v1/meta` (and `/local/v1/meta`) | Any paired / Local UDS | Returns `build_id`, `contract_version`, `schema_sha256`, `tls_spki_pin`, `routing_policy_version` (`neon_astra_high_v2`), `capabilities`. |
| **Doctor** | `GET /api/v1/doctor`, `POST /api/v1/doctor/run` | Any paired | `doctor_host::collect_host_checks` & `doctor.rs:35-133`; missing Claude auth is informational. |
| **Operations** | `GET /api/v1/ops/status` | Any paired | LaunchAgent liveness, Temporal `:7333` health, worker BuildID/drain state, disk/cache ceilings, active capacity slots. |
| **CLI Inventory** | `GET /api/v1/clis`, `POST /api/v1/clis/{harness}/probe` | Any paired | Passive 0-token discovery (`agy`/`codex`/`claude` versions, `verified-cli-versions.json` drift, auth presence, active policy role, cached quota gauges). |
| **Feature Requests (§8)** | `POST /api/v1/features`, `GET /api/v1/features`, `GET /api/v1/features/{id}` | Any paired | Create/inspect **Feature Requests** (`hands_on` \| `checkpoint` \| `autonomous`), live Wayfinder/DAG frontier, `DecisionArbiter` record, and `PlanAuthorization` state. |
| | `POST /api/v1/features/{id}/checkpoint/approve` | Any paired | Approve/revise Level 2 consolidated checkpoint bound to `(planning_revision, plan_sha256)`. |
| | `POST /api/v1/features/{id}/blockers/{blocker_id}/resolve` | Any paired (Local UDS for host-privileged blockers) | Triggers verifiable completion check and resumes parked dependency branch. |
| **Projects** | `GET /api/v1/projects/{id}` | Any paired | `ProjectEntry`, parsed `.tsf.toml`, mirror `HEAD` SHA, Rung 1–3 SQL readiness, `[projects.testflight]` readiness, `[projects.feature_planning]` limits. |
| | `PATCH /local/v1/projects/{id}/settings` | **Local UDS only** | Updates host-owned non-graduation settings; rejects `autonomy_mode` graduation with `403 autonomy_graduation_cli_only`. |
| | `POST /local/v1/projects/{id}/publish-public` | **Local UDS only** | Mirrors `project.rs:407-542` for human-approved SemVer public release publication. |
| **Inception Enrollment Guard** | `POST /local/v1/inception/{id}/authorize-enroll` | **Local UDS only** | Closes remote inception bypass (`actions.rs:1055` → `inception.rs:463`): `inception/new` (`auto_accept_first`) and `inception/pick` cannot write `projects.toml` until Local Mac UDS authorizes enrollment. |
| **Runs (Gap Fix)** | `GET /api/v1/runs` *(extended query)* | Any paired | Exposes `workitem_id`, `failure_bucket`, and `fault_code` filters (`ops_routes.rs:239-244`). |
| **Schedules & Watches** | `GET /api/v1/watches[?project]` | Any paired | Reads `upstream_watch_cursors` and `upstream_watch_assessments`. |
| | `POST /api/v1/schedules/{p}/{n}/trigger` *(safety fix)* | Any paired | **Separates manual initiation from policy bypass**: initiates an eligible scheduled run while still enforcing daily budgets (`climb.rs:499-539`), backoff (`upstream_watch.rs:405`), and Rung-1 readiness gates (budget/backoff overrides remain strictly explicit CLI-only flags). |
| | `POST /api/v1/schedules/{p}/{n}/{reassess,retry}` | Any paired | Mirrors `schedule.rs:768-805` respecting backoff/policy. |
| | `POST /local/v1/schedules/reconcile` | **Local UDS only** | Runs `reconcile_project_schedules` on demand. |
| **Release Staging** | `GET /api/v1/releases[?project&version]`, `POST /api/v1/releases/{p}/stage`, `POST /api/v1/releases/{p}/{v}/restage` | Any paired | Mirrors `ctl_release.rs:235-477`; never merges, tags, or submits publicly. |
| **Repo Onboarding** | `POST /local/v1/onboarding/{inspect,validate,dry-run,open-config-pr,enroll}` | **Local UDS only** | Safe 6-step pre-enrollment pipeline (§6.2) with pinned post-merge `HEAD` and `flock` `projects.toml` CAS. |
| **Interactive Sessions** | `GET/POST /sessions`, `GET /sessions/{id}`, `GET /sessions/{id}/{stream,events}`, `POST /sessions/{id}/{attach,detach,turns,interrupt,approvals/{aid},close}` | Profile-gated (§3.1) | Canonical F2 protocol (§2.2–§2.3), commit-before-SSE, `410 Gone` resync, two-phase approvals. |
| **Skills** | `GET /api/v1/skills[?project]`, `GET /api/v1/skills/{name}` | Any paired | Effective layered inventory, provenance, cold-review embedded-only indicator, and `SKILL.md` preview. |
| **Devices & Pairing** | `POST /api/v1/devices/pair/exchange`, `GET /api/v1/devices` | Challenge / Any paired | Exchanges ingress-owned 120s challenge for per-device Bearer token; lists paired/revoked devices. |
| | `POST /local/v1/devices/pair-challenge`, `POST /local/v1/devices/{id}/revoke`, `POST /local/v1/bootstrap/pair-local` | **Local UDS only** | Proxied synchronously over `ingress-control.sock` to `tsf ingress`. |

---

## 4. Embedded Engineering Skills Pack & Complete Cold-Review Poisoning Isolation (F4)

### 4.1 `skills/manifest.toml` Schema & Build-Time Verification

TSF embeds its curated **Engineering Skills Pack** (`v1.0.0`, **22 skills**, **~280 KB** uncompressed vs. **70+ MB** previously dereference-copied per Run) directly inside the `tsf` binary via `skills/manifest.toml` + `crates/tsf-adapters/build.rs` (`include_bytes!`):

```toml
pack_version = "1.0.0"

[[skills]]
id = "tdd"
path = "skills/engineering/tdd"
category = "engineering"          # "engineering" | "operations"
tier = "runner_core"              # "runner_core" | "interactive_engineering" | "protected_ops"
provenance = "vendored-upstream"  # "tsf-native" | "vendored-upstream"
upstream_repo = "mattpocock/skills"
upstream_commit = "6d85b865"
license = "MIT"
copyright = "Copyright (c) 2026 Matt Pocock"
notice_file = "skills/THIRD_PARTY_NOTICES.md"
invocation = "model_and_user"     # "model_and_user" | "user_only"
allowed_in_cold_review = false    # true only for embedded code-review, codebase-design, domain-modeling (+ diagnosing-bugs/tdd in Stage-2 adversarial)
protected = false                 # true for all tier = "protected_ops" AND TSF-native "pr" contract skill
overridable_by_host = true        # false whenever protected = true
overridable_by_repo = true        # false whenever protected = true
sha256 = "<canonical-tree-sha256>"
```

**Build-time & runtime Pure-Skill Validator (Rust, ported from `check-frontmatter.mjs`)**:
1. Verifies every skill directory contains `SKILL.md` with valid YAML frontmatter: lowercase kebab-case `name` strictly matching directory name and non-empty `description` (enforcing `disable-model-invocation: true` whenever `invocation == "user_only"`).
2. **Rejects** any skill declaring `hooks:` frontmatter, or containing `plugin.json`, `mcp_config.json`, `.claude-plugin/`, or unapproved executable scripts.
3. Recomputes the canonical tree SHA-256 of every embedded skill at `build.rs` compile time and fails the build if `skills/manifest.toml` drifts or any file is unreferenced.

### 4.2 Exact 22-Skill Inventory

#### Tier 1 — Runner Core Engineering Pack (`skills/engineering/`, 8 skills, ~112 KB, `model_and_user`)
Projected to autonomous **Runners** (filtered per `AgentTaskRole`) and Interactive Sessions:

| # | Skill ID | `protected` | Provenance & License | Notes / Required TSF Patches |
|---|---|---|---|---|
| 1 | `tdd` | `false` | `mattpocock/skills@6d85b865` (MIT) | Includes `mocking.md`, `tests.md`; used by `Implement`, `Rework`, `Simplify`, `Optimize`, `AdversarialVerify` Stage-2. |
| 2 | `codebase-design` | `false` | `mattpocock/skills@6d85b865` (MIT) | Includes `DEEPENING.md`, `DESIGN-IT-TWICE.md`; `allowed_in_cold_review = true` (embedded-only in cold Brakes). |
| 3 | `domain-modeling` | `false` | `mattpocock/skills@6d85b865` (MIT) | Includes `ADR-FORMAT.md`, `GLOSSARY-FORMAT.md`; `allowed_in_cold_review = true` (embedded-only in cold Brakes). |
| 4 | `diagnosing-bugs` | `false` | `mattpocock/skills@6d85b865` (MIT) | Omit `scripts/hitl-loop.template.sh` so skill remains pure Markdown. |
| 5 | `code-review` | `false` | `mattpocock/skills@6d85b865` (MIT) | Patch `/setup-matt-pocock-skills` → TSF `AGENTS.md` / `docs/agents/`; `allowed_in_cold_review = true` (embedded-only in cold Brakes). |
| 6 | `pr` | **`true`** | **TSF-native** | Clean TSF-native contract aligned to `tsf_policy::mcp::CodeChange` (`summary_md`, `evidence_md`, `merge_danger_md`); **`protected = true`** (`overridable_by_host = false`, `overridable_by_repo = false`) so neither host overrides nor repos can subvert the TSF PR proposal contract. |
| 7 | `grilling` | `false` | `mattpocock/skills@6d85b865` (MIT) | Used by `Wayfinder`, `DecisionArbiter`, and interactive design refinement. |
| 8 | `research` | `false` | `mattpocock/skills@6d85b865` (MIT) | Used by `Wayfinder` research and technical investigation. |

#### Tier 2 — Interactive Engineering Pack (`skills/engineering/`, 10 skills, ~128 KB)
Projected to Interactive Sessions and `Wayfinder` runs; the 7 `user_only` skills carry `disable-model-invocation: true` for zero idle context overhead:

| # | Skill ID | Invocation | Provenance & Required Patches |
|---|---|---|---|
| 9 | `prototype` | `model_and_user` | `mattpocock/skills@6d85b865` (MIT); includes `LOGIC.md`, `UI.md`. |
| 10 | `writing-for-agents` | `model_and_user` | `mattpocock/skills@6d85b865` (MIT); includes `SKILL-MECHANICS.md`. |
| 11 | `wizard` | `model_and_user` | `mattpocock/skills@6d85b865` (MIT); `template.sh` audited as non-executed template reference only. |
| 12 | `wayfinder` | `user_only` | `mattpocock/skills@6d85b865` (MIT); patch `/setup-matt-pocock-skills` → TSF docs conventions. |
| 13 | `to-spec` | `user_only` | `mattpocock/skills@6d85b865` (MIT); patch `/setup-matt-pocock-skills` → TSF docs conventions. |
| 14 | `to-tickets` | `user_only` | `mattpocock/skills@6d85b865` (MIT); patch `/setup-matt-pocock-skills` → TSF docs conventions. |
| 15 | `retro` | `user_only` | `mattpocock/skills@6d85b865` (MIT); refs `writing-for-agents`. |
| 16 | `grill-me` | `user_only` | `mattpocock/skills@6d85b865` (MIT); refs `grilling`. |
| 17 | `improve-codebase-architecture` | `user_only` | `mattpocock/skills@6d85b865` (MIT); refs `codebase-design`. |
| 18 | `triage` | `user_only` | `mattpocock/skills@6d85b865` (MIT); includes `AGENT-BRIEF.md`, `OUT-OF-SCOPE.md`; patch `/setup-matt-pocock-skills`. |

#### Tier 3 — TSF-Native Operational Skills (`skills/operations/`, 4 skills, ~40 KB, `protected = true`)
100% TSF-native; projected **only** to matching Interactive Session profiles (never projected to autonomous coding or cold-review Runners):

| # | Skill ID | `protected` | Profile Scope & Responsibility |
|---|---|---|---|
| 19 | `tsf-host-onboarding` | **`true`** | Guides clean-host setup inside the disposable Codex bootstrap container (B3–B4): `HostFacts` analysis, OrbStack/Tart checks, CLI auth, Temporal/ingress, typed `host.*` proposals—never raw shell edits. |
| 20 | `tsf-repo-onboarding` | **`true`** | Drives the 6-step repo onboarding flow (§6): inspect `pinned_sha`, draft `.tsf.toml`, run disposable check dry-run, propose Approval Card #1 (`.tsf.toml` PR) and Approval Card #2 (`projects.toml` enrollment). |
| 21 | `tsf-pipeline-authoring` | **`true`** | Authors/tunes `[[checks]]`, `[[perf_guards]]`, `[perf_optimize]`, `[adversarial]`, `[[climbs]]`, `[[schedules]]`, and `upstream_watch` strictly against live `tsf ctl schema` (`#[serde(deny_unknown_fields)]`). |
| 22 | `tsf-troubleshooting` | **`true`** | Diagnoses halted/stuck WorkItems, `FaultCode`/`FailureBucket`, quota pauses, Runner/MCP relay/Tart/OrbStack faults via read-only `get_run_evidence` and `get_host_facts`. |

**MIT Provenance & Explicit Exclusions**:
- `skills/THIRD_PARTY_NOTICES.md` ships verbatim MIT license & `Copyright (c) 2026 Matt Pocock` attribution for all 17 vendored skills from `mattpocock/skills@6d85b865` (`v1.3.2`).
- **Explicitly excluded from embedded pack**: `temporal-demo-buildkit` (**70 MB**, no repo-level license, embeds Claude-only `hooks/guide_router.py`), `temporal-developer` (1.3 MB domain-specific—opt-in host override or repo skill only), personal synced skills (`~/.claude/skills/synced/*`), personal rules/hooks (`~/.claude/rules/*`, `~/.claude/hooks/*`), `ask-matt`, `setup-matt-pocock-skills`, `implement`, `implement-spec`, `grill-with-docs`, `handoff`, `teach`, `to-questionnaire`, `wait-what`, `in-progress/*`, and `misc/*`.

### 4.3 Deterministic Precedence, Embedded-Only Cold Brakes & 3-CLI Projection

`SkillPackResolver` replaces all implicit host-home scraping in `crates/tsf-adapters/src/stage_home.rs:391-396,425-434,503-510`:

1. **Cold Execution (`AutomatedReview`, `AdversarialVerify`, `JudgementCallArbiter`) — EMBEDDED-ONLY**:
   - Cold **Brakes** project **exclusively** from the compile-time **Embedded Pack** (`allowed_in_cold_review = true`).
   - **ZERO host overrides** (`<state_dir>/skills/overrides/`) and **ZERO repository overrides** (`.tsf/skills/`) are ever loaded into cold Brakes.
2. **Non-Cold Runs & Interactive Sessions — Deterministic 3-Tier Whole-Skill Precedence** (`lowest < highest`):
   - **Tier A (Lowest)**: Compile-time **Embedded Pack** (`skills/manifest.toml`).
   - **Tier B (Middle)**: TSF-owned host overrides at `<state_dir>/skills/overrides/<skill_id>/`. Must pass pure-skill validation; **cannot** override any `protected = true` skill (`pr` or Tier 3 `tsf-*`). Rejected overrides emit a diagnostic warning in `tsf doctor` and `GET /api/v1/skills`.
   - **Tier C (Highest, repo-scoped contexts only)**: Repository-local `.tsf/skills/<skill_id>/` read **strictly from trusted `base_sha`** (never PR `head_sha`). Must pass pure-skill validation; **cannot** override any `protected = true` skill.
3. **3-CLI Projection Paths**:
   - **`agy`** → `<staged_home>/.gemini/config/skills/<name>/SKILL.md`
   - **`codex`** → `$ISOLATED_HOME/.agents/skills/<name>/SKILL.md` *(explicitly `$HOME`, **not** `$CODEX_HOME`, per `#115` audit)*
   - **`claude`** *(optional opt-in)* → `<staged_home>/.claude/skills/<name>/SKILL.md`
4. **Zero ambient personal scraping**: `~/.claude/`, `~/.gemini/`, and `~/.agents/` in the operator's real `$HOME` are never read or copied by `stage_home.rs`.

### 4.4 Release-Blocking Cold-Review Poisoning Isolation & Expanded Canary Suite

`#115` and `#118` identified live cold-review poisoning vectors across **all 3 CLIs** AND in TSF's own checkout/prompt assembly (`crates/tsf-activities/src/agent.rs:620-623` checks out PR `head_sha` while `crates/tsf-workflows/src/workitem/review.rs:535-537` explicitly directs reviewers to apply checkout `AGENTS.md` standards!). Closing every vector is **release-blocking in `P3A`**:

1. **Base-Pinned Authoritative Repo Instructions (`agent.rs:620-623` & `review.rs:535-537` Fix)**:
   - For `AutomatedReview`, `AdversarialVerify`, and `JudgementCallArbiter`, TSF extracts authoritative repository instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `AGENTS.override.md`, `docs/agents/**`) strictly from **`base_sha`** (the trusted target branch commit) into a read-only TSF-controlled context packet (`/run/context/base-instructions/`).
   - `review.rs:535-537` is rewritten to direct reviewers strictly to the **`base_sha`-pinned** standards rather than arbitrary files in the PR checkout.
2. **Complete Quarantine of Candidate-Branch Instructions & Skills**:
   - Inside cold-review disposable checkouts, TSF quarantines/removes **ALL** candidate-branch instruction and discovery files before launching the CLI: ordinary **`AGENTS.md`**, **`AGENTS.override.md`**, **`CLAUDE.md`**, **`GEMINI.md`**, `.claude/**`, `.agents/{skills,skills.json,plugins,plugins.json,rules}`, `.agent/**`, `_agents/**`, `_agent/**`, and `.tsf/skills/**` (preserving only TSF-synthesized `.agents/{mcp_config.json,hooks.json}` where required by `agy`).
   - Any PR modifications to `AGENTS.md`, instruction files, or `.tsf/skills/**` are exposed to cold reviewers **solely as inert diff evidence** inside fenced diff hunks so reviewers can audit those changes without any CLI ever loading or executing them as active instructions.
3. **Per-CLI Hardening**:

| CLI | Audited Vulnerability (`#115` / `#118`) | Mandatory Hardening in Cold Brakes |
|---|---|---|
| **`codex`** | Discovers repo `.agents/skills/` and `AGENTS.override.md`/`AGENTS.md` up to `project_root_markers` even without `--trust`. | Emit **`project_root_markers = []`** and **`[skills.bundled] enabled = false`** in `$CODEX_HOME/config.toml`; quarantine all candidate `AGENTS.md`, `AGENTS.override.md`, and `.agents/skills/`; stage embedded-only skills in `$ISOLATED_HOME/.agents/skills/` and base-pinned context in `$CODEX_HOME/AGENTS.override.md`. |
| **`agy`** | Prioritizes workspace `.agents/{skills,skills.json,plugins}`, `.agent/`, `_agents/`, `_agent/`, and repo `GEMINI.md`/`AGENTS.md`. | Quarantine candidate `.agents/{skills,skills.json,plugins,plugins.json,rules}`, `.agent/`, `_agents/`, `_agent/`, `GEMINI.md`, and `AGENTS.md`; stage embedded-only skills in `<staged_home>/.gemini/config/skills/`; extend `crates/tsf-adapters/src/git_publish.rs` hygiene checks to `.agent/**`, `_agents/**`, and `_agent/**`. |
| **`claude`** *(optional opt-in)* | `harness.rs:784-785` passes `--setting-sources user,project,local`, loading PR `.claude/*` and `CLAUDE.md`. | Pass **`--setting-sources user`** (dropping `project,local`), quarantine candidate `CLAUDE.md`/`AGENTS.md`/`.claude/**`, and stage embedded-only skills in `<staged_home>/.claude/skills/`. |

4. **Mandatory Expanded Adversarial Canary Regression Tests (`P3A`)**:
   - Automated tests across **all 3 CLIs** (`codex`, `agy`, `claude`) stage a poisoned PR containing canary override directives and hooks in:
     - ordinary `AGENTS.md`, `AGENTS.override.md`, `CLAUDE.md`, `GEMINI.md`,
     - `.claude/skills/code-review/SKILL.md`, `.claude/settings.json`,
     - `.agents/skills/code-review/SKILL.md`, `.agent/skills/code-review/SKILL.md`, `_agents/skills/code-review/SKILL.md`, `_agent/skills/code-review/SKILL.md`,
     - `.tsf/skills/code-review/SKILL.md` and `.tsf/skills/pr/SKILL.md`, AND
     - a poisoned host override in `<state_dir>/skills/overrides/code-review/SKILL.md` and `pr/SKILL.md`.
   - Tests assert 100% of candidate/host canary payloads are blocked from active CLI discovery in cold execution while PR diffs to `AGENTS.md` remain visible strictly as inert diff evidence.

### 4.5 Explicit `lspServers`-Only Host Capability Allowlist

Replace `stage_home.rs:391-405`'s blanket copy of `~/.claude/plugins/cache` with an explicit, opt-in `host.toml` `[runner.lsp_plugins]` allowlist:

```toml
[runner.lsp_plugins]
# Only manifest-verified lspServers-only plugins are permitted.
allowed = ["rust-analyzer-lsp", "swift-lsp", "gopls-lsp", "pyright-lsp", "zls-lsp"]
```

- At staging time, TSF parses each allowlisted plugin manifest and **rejects** any plugin declaring `skills`, `hooks`, `agents`, `commands`, or `mcpServers` (admitting exclusively `lspServers`).
- Hooks and MCP configurations remain 100% TSF-synthesized per Run/Session profile.

---

## 5. Pre-Ingress Local Bootstrap & Isolated Codex Host Setup (F5)

### 5.1 Resolving the Pre-Ingress Bootstrap Paradox Without Bare-Host Agents

On an unconfigured Mac, `:7334` cannot boot (`ingress.rs:317-325` fails without `host.toml`, `ingress.rs:343-348` fails without Temporal `:7333`, and LaunchAgents do not exist). Phase 3 solves this cleanly with **`tsf console helper`** (`console-local.sock`) driving **Stages B0–B5**—combining a 100% deterministic agent-free wizard with optional **isolated Codex Astra High advisory execution** inside a disposable bootstrap container (**zero bare-host model execution**):

```mermaid
flowchart TD
    A["Launch TSFConsole on clean Mac"]
    B["Signed local tsf console helper (0600 UDS)"]
    C["B0-B1: Deterministic prerequisite checklist & OrbStack + pinned bootstrap image"]
    D["B2: Human authenticates Codex via trusted local flow"]
    E["B3: Disposable Codex Astra High bootstrap container"]
    F["Sanitized HostFacts packet & typed HostOperationProposal MCP"]
    G["B4: Native Approval cards (15m TTL)"]
    H["TSF validates, executes & verifies typed host ops"]
    I["B5: Temporal & ingress live -> pair-local handoff"]
    J["Normal CapacityCoordinator-managed Sessions"]

    A --> B --> C
    C -->|"Agent-assisted path"| D --> E --> F --> G --> H
    H -->|"Updated HostFacts"| F
    C -->|"100% deterministic agent-free path (B0-B5)"| G
    H --> I --> J
```

### 5.2 Exact Clean-Host Bootstrap Stages (B0–B5) & Container Contract

| Stage | Name | Execution Mode | Responsibility |
|---|---|---|---|
| **B0** | **Discovery** | Deterministic (`tsf console helper`) | Inspects macOS prerequisites, CLI installations (`agy`, `codex`, optional `claude`), auth presence, OrbStack/Tart status, SSD headroom, and existing factory state. |
| **B1** | **Minimum Substrate** | Deterministic wizard | Guides OrbStack installation/startup and verifies the **pinned, digest-verified** TSF Linux bootstrap container image. |
| **B2** | **Identity** *(optional in 0-CLI mode)* | Human-only trusted local flow | In agent-assisted mode, operator completes Codex authentication (`tsf auth bootstrap --login-codex`) via trusted local browser/OAuth flow; TSF establishes isolated `<state_dir>/auth/codex-runner/auth.json`. **Explicitly skippable** in 100% deterministic 0-CLI bootstrap (recorded as `skipped` in `bootstrap_steps`). |
| **B3** | **Agent Assist** *(optional)* | Isolated bootstrap container | Launches Codex Astra High (`codex / gpt-6.3-astra / High`) inside a disposable Linux bootstrap container receiving only a sanitized `HostFacts` snapshot via `tsf-mcp-session`. Skipped cleanly when B2 was skipped. |
| **B4** | **Guided Provisioning** | Deterministic OR Agent-assisted | Either deterministic wizard (`origin = 'deterministic_wizard'`) or Codex (`origin = 'agent_turn'`) produces typed `HostOperationProposal`s; TSF renders native Approval cards, executes authorized typed ops, and verifies post-conditions into `bootstrap_steps`. |
| **B5** | **Verified Handoff & Local Pairing** | Deterministic (`tsf console helper` → `ingress-control.sock`) | Verifies **Infrastructure Readiness** (`host.toml`, Keychain, Temporal `:7333`, `:7334` TLS ingress, OrbStack, `softnet`, disk, device identity) independently from **Agent Provider Readiness** (`agy`, `codex`); completes `POST /local/v1/bootstrap/pair-local` via `ingress-control.sock`; transitions to normal `CapacityCoordinatorWorkflow`-managed execution even when `0` CLI providers are configured yet. |

**Mandatory Bootstrap Container Contract (B3–B4)**:
- Pinned, SHA-256 digest-verified TSF Linux bootstrap image.
- Non-root user execution (`--user`).
- Read-only root filesystem (`--read-only`) with bounded temporary writable tmpfs.
- **Zero host filesystem mounts** (`-v` / `--mount` forbidden).
- **Zero Docker / OrbStack socket exposure**.
- **Zero host SSH agent, macOS Keychain, GitHub token, or Apple signing identity**.
- Refreshless Codex `chatgptAuthTokens` (`"refresh_token": ""`) staged through `crates/tsf-adapters/src/codex_auth.rs:157`.
- Provider-only network egress (`chatgpt.com:443`).
- Isolated `HOME` and `CODEX_HOME` with zero personal configuration, plugins, hooks, or repo instructions.
- Embedded `tsf-host-onboarding` and approved supporting skills only.
- Structured advisory output via `codex app-server --stdio` (with restricted `exec` fallback) bridged to `tsf-mcp-session`; zero arbitrary host MCP execution.

### 5.3 `tsf console helper` Security Boundary (`console-local.sock`)

- **Socket path & permissions**: `~/Library/Application Support/tsf/run/console-local.sock` (`0600`) inside `~/Library/Application Support/tsf/run/` (`0700`), serialized by single-instance `flock` lockfile `console-local.lock`.
- **Never TCP, never root**: Binds **zero** TCP sockets and never executes as root or invokes `sudo`.
- **Two-factor local authentication**:
  1. **Kernel `LOCAL_PEERCRED`**: Every accepted UDS connection calls `getsockopt(fd, SOL_LOCAL, LOCAL_PEERCRED, &xucred)` and verifies `xucred.cr_uid == geteuid()` (logging `LOCAL_PEERPID` for audit).
  2. **Per-launch capability token**: `TSFConsole.app` passes a 256-bit ephemeral per-launch secret over an inherited pipe (`--capability-fd <fd>`, never CLI argv or disk) and sends `X-TSF-Local-Capability: <token>` on every request, blocking ambient same-UID processes from invoking `/local/v1/*`.
- **Identical wire protocol & cross-process handoff**: Serves HTTP/1.1 JSON + SSE over UDS using the exact same Axum routers and `Codable` DTOs under `/local/v1/*`, communicating with `tsf ingress` over `ingress-control.sock` (§3.2) once ingress is live. Auto-exits after an idle grace window when no local session or privileged operation is active. Retains `--stdio` as a deterministic test-harness mode.

### 5.4 Typed Host Operations Catalog & Deterministic Lifecycle

Every host setup action executes through **`inspect -> plan -> authorize (ApprovalManifest) -> execute (two-phase) -> verify -> checkpoint`** persisted in `bootstrap_steps`:

| Typed Op (`op_kind`) | Stage | Existing Rust Backing | Human/Privilege Gate & Audited Fixes Included in Phase 3 |
|---|---|---|---|
| `host.probe_prerequisites` | B0 | `doctor_host.rs:160-177`, `doctor.rs:198-200` | Read-only probe: `tsf`, `temporal`, `brew`, OrbStack, `tart`, `softnet`, `gh`, `agy`/`codex`/`claude`, `en0` IP, SSD floor, pinned bootstrap image & Tart base image. |
| `host.verify_bootstrap_substrate` | B1 | New Rust wrapper over OrbStack + digest verify | Verifies OrbStack runtime health and pulls/validates the pinned SHA-256 digest of the TSF Linux bootstrap image. |
| `host.verify_softnet_and_temporal_pin` | B4 | `host_checks::check_softnet_suid` (`doctor_host.rs:162`) | **`sudo` card**: Displays exact `sudo chown root:wheel` + `chmod 4755` command for human Terminal execution; typed op verifies post-condition + `brew pin temporal`. |
| `host.configure_ingress_network` | B4 | `HostConfig::ingress` (`host.rs:37-42`) | **Fix**: Removes hardcoded MAC `00:11:22:33:44:55`, IP `192.168.1.201`, NAS `192.168.1.240`, and domain `tsf-hooks.example.com`; parameterizes into `host.toml` + optional webhook URL. |
| `host.init_keychain_and_signing` | B4 | `auth.rs:349-371` (`--init-keychain`) | Creates `tsf.keychain-db`, `tsf-local-codesign`, fresh-inode codesigning (`auth.rs:738-763`), Ed25519 SSH signing key, TLS leaf cert for `:7334`, default `host.toml`/`projects.toml`. |
| `host.verify_github_ssh_signing_key` | B4 | New Rust wrapper over `gh api user/ssh_signing_keys` | **Browser card**: Guides upload of `ssh-signing.pub` at `github.com/settings/ssh/new`, then verifies registration. |
| `host.import_github_app` | B4 | `auth.rs:373-436` (`--import-github-app --delete-pem`) | **Fix**: Parameterizes `(owner, app_slug, app_id, installation_id, pem_path, delete_pem)` instead of hardcoding `mikeacjones`/`tsf-factory`; generates webhook secret directly into Keychain. |
| `host.configure_cli_auth` | B2 / B4 | `auth.rs:438-515` (`--login-codex`, `--capture-agy`, optional `--import-claude-token`) | **Fix**: Aligns to `NeonAstraHighV2`—guides `codex` (`--login-codex`) and `agy` (`--capture-agy` with `DBUS_SESSION_BUS_ADDRESS` unset) as the active providers while explicitly allowing skipping provider setup during 0-CLI deterministic bootstrap (`tsf doctor` reports `infrastructure_ready` separately from `agent_providers_ready`, and keeps `claude` informational). |
| `host.install_and_start_services` | B5 | `auth.rs:517-565`, `launchd.rs:204-334` | `--write-temporal-profile`, `--init-ledger`, `--install-launch-agents`, typed `launchctl bootstrap/kickstart` for `com.mikeacjones.tsf.{temporal,ingress,worker}`, `:7333` wait, `--reconcile-temporal`, and infrastructure-readiness `doctor` check (passing with `agent_providers_ready = false` when 0 CLIs were configured). |
| `release.setup_signing_keychain` | Post-B5 | `host_checks::check_release_staging_signing` (`host_checks.rs:850-985`) | **`sudo -u tsf-signer` card**. **Security fix**: Zero-shreds temporary `.p12` copy (matching `auth.rs:432`) instead of plain `rm -f` (`setup-ios-release-staging.sh:303-308`). |
| `release.import_asc_key` | Post-B5 | `auth.rs:567-683` (`--import-asc-key --shred-source`) | ES256 PKCS#8 validation + live `GET /v1/apps/{id}` probe + Keychain import + zero-shred. |
| `release.configure_project_testflight` | Post-B5 | `ProjectTestFlightConfig` (`projects.rs:118-157,531-599`) | **Critical schema fix (§5.6)**: Keys `[projects.testflight.profiles]` by quoted `CFBundleIdentifier` via `ProjectsConfig::to_toml_string()`, removes hardcoded repo URLs. |

### 5.5 Seamless `:7334` Handoff & Existing-Host Adoption

- **Fresh host handoff (Stage B5)**: Once `host.install_and_start_services` brings up LaunchAgents and `GET https://127.0.0.1:7334/ui/health` returns `200`, `TSFConsoleMac` calls `POST /local/v1/bootstrap/pair-local` over `console-local.sock`. `tsf console helper` registers the `macos_local` device with `tsf ingress` over `ingress-control.sock` and returns `{ local_url, lan_url, device_id, token, tls_spki_pin }` over the `0600` UDS. `TSFConsoleMac` stores credentials in Keychain (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`) and transitions to `:7334` while keeping on-demand UDS activation for local-only privileged operations.
- **Non-destructive existing-host adoption**: If `TSFConsoleMac` launches on a Mac where `127.0.0.1:7334/ui/health` is already `200` and no Keychain credential exists yet, it presents a one-click **"Connect Local Host"** action invoking `pair-local` without touching `host.toml`, `projects.toml`, or LaunchAgents.

### 5.6 Required Fix: `setup-ios-release-staging.sh:421-425` Bundle-ID Profile Keys & Doctor Check

`#116` identified a silent schema bug in `scripts/setup-ios-release-staging.sh:421-425`:
- The script emitted `[projects.testflight.profiles]` keyed by Xcode scheme/target names (`${APPLE_SCHEME}`, `${APPLE_SCHEME}Watch`), whereas `render_export_options_plist` (`crates/tsf-activities/src/release_staging.rs:198-227`) writes those keys verbatim into Apple `ExportOptions.plist` `<key>provisioningProfiles</key><dict>`, which `xcodebuild -exportArchive` requires to be **CFBundleIdentifiers** (e.g., `"com.example.SpokenShelf"`).
- **Required Phase 3 fixes (`P3A`)**:
  1. Update `scripts/setup-ios-release-staging.sh:421-425` (and `release.configure_project_testflight`) to emit **quoted CFBundleIdentifier keys** serialized via `ProjectsConfig::to_toml_string()`, remove hardcoded `audiobookshelf-ios`/`SpokenShelf` URLs (`lines 397-398`), and zero-shred temporary `/tmp/tsf-p12-import.*` copies (`lines 303-308`).
  2. Tighten `validate_project_testflight_config` (`crates/tsf-policy/src/config/projects.rs:587-596`) and `tsf doctor` (`doctor_host.rs`) to validate reverse-DNS bundle-ID format on `[projects.testflight.profiles]` keys and emit an actionable diagnostic if legacy target-name keys are detected.

---

## 6. Safe 6-Step Repository Onboarding, Pipeline Authoring & Troubleshooting (F6)

### 6.1 Configuration Ownership Boundary (ADR-0011 Preserved)

| File | Owner | Stored In | Mutated By |
|---|---|---|---|
| **`.tsf.toml`** (plus optional `.tsf/watches/*`, `AGENTS.md`) | Repository | Target repo default branch | **Approval Card #1** (Local Mac UDS) → host opens PR via operator `gh` → **human merges on GitHub** |
| **`projects.toml`** (`enabled`, `autonomy_mode`, `schedules_enabled`, `public_sanitization`, `[projects.testflight]`, `[projects.feature_planning]`, `max_timeout_minutes`) | Operator Host | `~/Library/Application Support/tsf/projects.toml` | **Approval Card #2** (Local Mac UDS) → pinned post-merge `HEAD` verification + `flock` CAS write via `onboard_project` **only after** `.tsf.toml` is on default branch `HEAD` |

### 6.2 End-to-End 6-Step Repository Onboarding Flow (Pinned Post-Merge Revisions & Registry CAS)

```mermaid
flowchart LR
    S1["1. Inspect pinned_sha (Local UDS, Read-Only)"] --> S2["2. Draft & Schema Validate"]
    S2 --> S3["3. Disposable Pre-Enrollment Dry-Run"]
    S3 --> S4["4. Approval Card 1: Open .tsf.toml PR"]
    S4 --> S5["5. Human Reviews & Merges PR on GitHub"]
    S5 --> S6["6. Approval Card 2: Pinned HEAD + flock CAS projects.toml Enroll"]
```

1. **Step 1 — Read-Only Inspect at `pinned_sha` (`POST /local/v1/onboarding/inspect`)**:
   - Strictly Local Mac UDS. Uses `resolve_onboard_git_auth` (`project.rs:919-943`) to fetch repository metadata and a scratch read-only checkout pinned to `default_branch` `HEAD` (`pinned_sha`). Makes **zero** mutations to `projects.toml`, canonical `mirrors/`, or GitHub Rulesets.
   - Optionally launches a `repo_onboarding` Interactive Session (in a disposable Runner at `pinned_sha`) to synthesize draft `.tsf.toml` and draft host `ProjectEntry` (`autonomy_mode = "human_merge"`, `schedules_enabled = false`).
2. **Step 2 — Schema & Cross-Config Validation (`POST /local/v1/onboarding/validate`)**:
   - Validates draft `.tsf.toml` via `RepoConfig::from_toml_str` (`#[serde(deny_unknown_fields)]`, `version = 1`, `timeout_minutes <= 40`, non-empty `[[checks]]`) and draft `ProjectEntry` via `ProjectsConfig::upsert_project` + `repo_cfg.validate_against_project(&entry)`. Produces canonical `validation_evidence_sha256`.
3. **Step 3 — Bounded Disposable Pre-Enrollment Check Dry-Run (`POST /local/v1/onboarding/dry-run`)**:
   - Executes drafted `[preflight]` and `[[checks]]` against `pinned_sha` overlaid with the candidate `.tsf.toml` inside a **disposable isolated Runner** (OrbStack Docker `--network=none` or `macos-xcode` Tart VM over `softnet`)—**never** on the host shell. Includes dry-run evidence hash in `validation_evidence_sha256`.
4. **Step 4 — Approval Card #1: Host-Opened `.tsf.toml` Config PR (`POST /local/v1/onboarding/open-config-pr`)**:
   - Presents an immutable 15-minute `ApprovalManifest` (Local Mac UDS) bound to `(target = <owner>/<repo>@<default_branch>, base_sha = pinned_sha, diff_sha256, validation_evidence_sha256, policy_revision, nonce)`.
   - Consumed via two-phase claim (`operation_id`); opens PR via operator `gh` off `pinned_sha`.
5. **Step 5 — Human Review & Merge on GitHub**:
   - Operator reviews and merges the configuration PR on GitHub. `TSFConsole` tracks merge state cleanly and captures the resulting **post-merge default-branch `HEAD` SHA** (`enrolled_base_sha`).
6. **Step 6 — Approval Card #2: Pinned-Revision & `flock` CAS `projects.toml` Enrollment (`POST /local/v1/onboarding/enroll`)**:
   - Closes the audited race in `crates/tsf-bin/src/project.rs:580,675,765` (where `projects.toml` was previously read before network operations, unpinned `HEAD` was fetched, and the stale snapshot was written back):
     - Approval Card #2 binds `base_sha = enrolled_base_sha`, `diff_sha256`, `validation_evidence_sha256` (from dry-run + live `onboard_project(..., dry_run = true)` Rulesets preview), current `registry_revision = sha256(projects.toml)`, and `policy_revision`.
     - At execution time (after Phase-1 SQLite claim with `operation_id`), `onboard_project` verifies the remote default branch still resolves to `enrolled_base_sha` (fetching that exact pinned revision rather than moving `HEAD`), validates `.tsf.toml` at `enrolled_base_sha`, reconciles Rulesets/Releases, and acquires the existing **`RegistryFlockGuard` lockfile (`.projects.toml.lock`, `crates/tsf-adapters/src/github_inception.rs:414`)** across read, comparison, and write to perform an atomic **compare-and-set** verifying live `sha256(projects.toml) == registry_revision` before writing and waking `:7334` streams (`notify_ui_state_changed()`). Any concurrent registry edit (including emergency demotion) or moved `HEAD` fails safely with `409 Conflict`.

### 6.3 Pipeline Authoring (`pipeline_authoring`) & Read-Only-First Troubleshooting (`project_assist`)

- **Pipeline Authoring**: Runs inside a disposable Runner at `base_sha` with the protected `tsf-pipeline-authoring` skill. Drafts `.tsf.toml` / `.tsf/watches/*` changes validated against `tsf ctl schema`, runs optional bounded disposable dry-runs, and emits `propose_configuration_change` → immutable 15-minute Approval Card (Local Mac UDS required to approve opening the PR).
- **Read-Only-First Troubleshooting Escalation**: `project_assist` sessions start strictly read-only with `tsf-troubleshooting` and `get_run_evidence` / `get_project_config` / `get_host_facts`. Corrective actions require explicit escalation via typed Approval cards or standard HITL actions.

---

## 7. Pilot 3 `TSFConsole` Architecture, Contract Fixtures & `P3A`–`P3H` Delivery Plan (F7)

### 7.1 Greenfield Inception of `mikeacjones/tsf-console`

Bootstrap `mikeacjones/tsf-console` via greenfield inception (`tsf ctl project new --owner mikeacjones --visibility private --pool macos-xcode`) adhering strictly to ADR-0014:

- **Toolchain & constraints**: Swift 6 strict concurrency (`SWIFT_VERSION: "6.0"`, `SWIFT_STRICT_CONCURRENCY: complete`), **zero third-party SwiftPM dependencies**, bundle ID `com.example.TSFConsole`, XcodeGen `project.yml`, targeting `macOS 26.1+` first and `iOS/iPadOS 26.1+` companion.
- **5 XcodeGen Targets**:
  1. `TSFConsoleCore` (multiplatform library): TLS + SPKI-pin `:7334` per-device Bearer `URLSession` client with automatic `127.0.0.1` / LAN / WireGuard failover, device-local Keychain store (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`), offline read-only `snapshot-cache.json` (wiped on unpair, mutations disabled offline), SSE + `/events` cursor catch-up engine with `410 Gone` (`resync_required`) auto-recovery, single-writer attachment lease manager (60s TTL / 20s renew / clean `/detach` / `409` handling), `SessionEvent` v1 reducer (17 canonical kinds + `.unknown`), Feature Request / Consolidated Checkpoint / `HumanOnlyBlocker` models, and `Codable` DTOs verified against `Contracts/v1/`.
  2. `TSFConsoleMac` (`macOS 26.1+`): `MenuBarExtra` status monitor (stays active on `Cmd+W`, optional `SMAppService` Launch at Login, `UNUserNotificationCenter` alerts counting GitHub HITL, `HumanOnlyBlocker`s, and pending Session approvals), keyboard-first `NavigationSplitView` (`Cmd+K` palette, `←`/`→` triage), **New Feature** 3-position selector (`Hands-on` | `Checkpoint` | `Autonomous`), Wayfinder & Ticket DAG frontier view, Consolidated Checkpoint review package card, `#if os(macOS)` `LocalHelperClient` over `console-local.sock` (`X-TSF-Local-Capability`), B0–B5 Host Bootstrap wizard (deterministic + isolated Codex Agent Assist), 6-step Repo Onboarding wizard, and Device Management / QR Pairing view.
  3. `TSFConsoleiOS` (`iOS/iPadOS 26.1+`): Reuses `TSFConsoleCore`; adds `AVFoundation` Camera QR scanner + `tsf-console://pair?v=2&...` deep-link handler, foreground cursor catch-up + `BGAppRefreshTask`, and touch-first Attention Inbox (including `HumanOnlyBlocker`s), New Feature submission & Checkpoint approval, Projects/Readiness, Runs/Logs/Transcripts, PR Diffs + Private Screenshots, Schedules/Watches, Release Staging, and `project_assist` + `pipeline_authoring` Sessions views. Contains **zero** UDS or host-mutation code.
  4. `TSFConsoleCoreTests`: Strict decode/encode verification of every `Contracts/v1/` golden JSON fixture, failover/SSE/`410 Gone`/lease/offline-cache unit tests, and mock UDS/HTTP tests.
  5. `TSFConsoleiOSUITests`: `iPhone 17` (`iOS 27.2`) Simulator `XCUITest` suite driven by mock `URLProtocol` serving `Contracts/v1/` fixtures with PR screenshot capture into `_tsf-artifacts`—100% hermetic inside `tsf-macos-xcode-27.2` Tart Runners.
- **Host-only distribution**: `scripts/install-devices.sh` (signed with `TEAM123456` for `/Applications/TSFConsole.app` bundling signed `tsf` binary, plus physical iPhone/iPad via `xcrun devicectl`; never executed in Tart Runners).
- **Real `.tsf.toml` `[[checks]]` Brakes on `macos-xcode`**:
  - `xcodegen-generate` (`tier = "hermetic"`): `xcodegen generate --spec project.yml`
  - `core-and-contract-tests` (`tier = "host"`): `xcodebuild test -project TSFConsole.xcodeproj -scheme TSFConsoleCore-macOS -destination 'platform=macOS' CODE_SIGNING_ALLOWED=NO`
  - `macos-app-build` (`tier = "host"`): `xcodebuild build -project TSFConsole.xcodeproj -scheme TSFConsoleMac -destination 'platform=macOS' CODE_SIGNING_ALLOWED=NO`
  - `ios-sim-ui-tests` (`tier = "simulator"`, `iPhone 17` on `iOS 27.2`): `xcodebuild test -project TSFConsole.xcodeproj -scheme TSFConsoleiOS -destination 'platform=iOS Simulator,name=iPhone 17' CODE_SIGNING_ALLOWED=NO`

### 7.2 Screen & Navigation Inventory

| Section | macOS (`TSFConsoleMac`) | iOS / iPadOS (`TSFConsoleiOS`) | Key Endpoints & UX Details |
|---|---|---|---|
| **MenuBar & Notifications** | `MenuBarExtra` live badge (HITL + `HumanOnlyBlocker` + Session approvals + ops faults), quick-triage popover, `UNUserNotificationCenter` | Tab badge + `BGAppRefreshTask` catch-up | `/api/v1/inbox`, `/api/v1/events`, `/api/v1/sessions`, `/api/v1/features` |
| **Attention Inbox** | Split-view queue (`←`/`→`, snooze, mark read, inline HITL, `HumanOnlyBlocker` action cards, Checkpoint cards, pending Approval cards) | Touch list + swipe actions (equal remote authority) | `/api/v1/inbox`, `/api/v1/actions/*`, `/api/v1/features/*`, `/api/v1/sessions/*/approvals/*` |
| **Features & Wayfinder (§8)** | **New Feature** 3-level selector (`Hands-on` / `Checkpoint` / `Autonomous`), Wayfinder progress, `DecisionArbiter` log, Ticket DAG & live parallel frontier, Consolidated Checkpoint approval card | Full feature submission, progress/DAG tracking, Checkpoint approval & non-host blocker resolution | `/api/v1/features*` |
| **Projects & Graduation** | Project channels, **Rung 1–3 SQL readiness bars**, pause/resume, emergency `demote-autonomy`, local-UDS non-graduation settings, CLI-only lock badge on `autonomous_squash` | Same read/pause/resume/demote views (host settings read-only; equal remote authority) | `/api/v1/projects*`, `/local/v1/projects/{id}/settings` |
| **Runs, Logs & Blackboard** | FTS5 Run search (`project`, `task`, `workitem_id`, `failure_bucket`, `fault_code`), zstd log viewer, parsed transcript cards, **Evidence blackboard**, PR diffs + private `_tsf-artifacts` image viewer | Full parity read-only + PR review/merge HITL | `/api/v1/runs*`, `/prs/*`, `/artifacts/*`, `/blackboard` |
| **Schedules & Watches** | Temporal schedules (`trigger` respecting budgets/policy, `pause`, `resume`, local-UDS `reconcile`) + Upstream Watch cursors/assessments (`reassess`, `retry`) | Same (equal remote authority; host `reconcile` local-only) | `/api/v1/schedules*`, `/api/v1/watches`, `/local/v1/schedules/reconcile` |
| **Release Staging** | Per-project candidate list (`staging`/`staged`/`stale`/`finalized`), `"What to Test"` & Draft PR links, explicit **Stage** / **Restage**, local-UDS `publish-public` | Full read + explicit Stage/Restage (`publish-public` local-only) | `/api/v1/releases*`, `/local/v1/projects/{id}/publish-public` |
| **Interactive Sessions** | Multi-tab session workspace: live SSE markdown/reasoning/tool stream, writer-lease banner + local takeover dialog, `/interrupt`, `/detach`, Approval cards, `question.requested` cards | `project_assist` & `pipeline_authoring` full turn UX (equal remote authority; config PR approval & forced takeover local-only) | `/api/v1/sessions/*` & `/local/v1/sessions/*` |
| **Host Setup, Ops, CLIs, Skills & Devices** *(macOS primary)* | B0–B5 Host Bootstrap wizard (deterministic + isolated Codex Agent Assist), 6-step Repo Onboarding wizard, Doctor + Ops Status, Passive CLI & Quota matrix (`NeonAstraHighV2` roles), Effective Skills Pack browser, Paired Devices + QR Challenge generator + Revoke | Read-only Doctor / Ops / CLIs / Skills status + self-unpair | `/local/v1/bootstrap/*`, `/local/v1/devices/*`, `/local/v1/onboarding/*`, `/api/v1/{doctor,ops/status,clis,skills,devices}` |

### 7.3 Rust ↔ Swift Contract-Fixture Lockstep Testing

1. **Schema & Fixture Generators in `tsf` (`crates/tsf-bin/src/cli.rs`)**:
   - Preserve `tsf ctl schema` default (`--target repo-config`) for backward compatibility.
   - Add **`tsf ctl schema --target console-api`** emitting `schemars::JsonSchema` definitions for every `:7334` `/api/v1/*` and `/local/v1/*` request/response/SSE DTO (including Feature Requests, Consolidated Checkpoints, and `HumanOnlyBlocker`s).
   - Add **`tsf ctl contract export-fixtures --out <dir>`** emitting `manifest.json` (`contract_version`, `schema_sha256`, `tsf_build_id`) plus deterministic golden JSON fixtures for `meta`, `snapshot`, `events_poll`, `features`, `feature_detail`, `checkpoint_package`, `human_only_blocker`, `projects`, `project_detail`, `runs`, `run_detail`, `run_log`, `run_transcript`, `pr_detail`, `schedules`, `watches`, `releases`, `doctor`, `ops_status`, `clis`, `skills`, `sessions`, `session_events_stream`, `approval_manifest`, `onboarding_validate`, `devices`, `error_409_conflict`, `error_410_resync`, and `error_403_cli_only`.
2. **Two-Repo Hermetic CI Verification**:
   - `temporal-software-factory` `cargo test` asserts committed `testdata/console-contracts/v1/` matches live Rust serializers byte-for-byte.
   - `mikeacjones/tsf-console` commits synced `Contracts/v1/`; `TSFConsoleCoreTests` strictly decodes every fixture into Swift 6 `Codable` models, and `TSFConsoleiOSUITests` serves them via mock `URLProtocol` inside Tart Runners with zero live factory dependency.
   - At runtime, `TSFConsole` checks `GET /api/v1/meta` (`contract_version`, `schema_sha256`) and surfaces a non-blocking banner if versions diverge.

### 7.4 Revised `P3A`–`P3H` Delivery Plan

`P3A` and `P3B` can start independently; **`RoutingPolicyVersion::NeonAstraHighV2` is the very first ticket in `P3A`**, before factory-managed Phase 3 delivery begins. `P3D`'s UI develops against `P3B` golden fixtures in parallel with `P3E`, with live planning execution gated on `P3E`:

```mermaid
flowchart TD
    P3A["P3A: NeonAstraHighV2 Routing + Embedded Skills + Cold-Review Isolation + Policy Types"]
    P3B["P3B: Schema v3 + Two-Phase Approvals + Per-Device TLS/IPC + Feature API + Fixtures"]
    P3C["P3C: Pilot 3 Inception (tsf-console Seed, 4 Brakes, New Feature Selector)"]
    P3D["P3D: TSFConsoleMac Operational & Feature Planning Surfaces (Fixture-Backed)"]
    P3E["P3E: Interactive Sessions Engine + DecisionArbiter + PlanAuthorization + Reaper Fencing"]
    P3F["P3F: Agent Workspace + 6-Step Repo Onboarding + Live Feature Frontier Tracking"]
    P3G["P3G: Clean-Host Bootstrap (B0-B5 Wizard + Isolated Codex Container + Local Helper)"]
    P3H["P3H: TSFConsoleiOS Companion + 3x2 Involvement x Merge Acceptance Sign-Off"]

    P3A --> P3E
    P3B --> P3C
    P3B --> P3E
    P3B --> P3G
    P3C --> P3D
    P3D --> P3F
    P3D --> P3H
    P3E --> P3F
    P3E --> P3G
    P3F --> P3H
    P3G --> P3H
```

| Slice | Repo | Scope & Primary Deliverables | Dependencies | Primary Verification |
|---|---|---|---|---|
| **`P3A`** | `temporal-software-factory` | **Routing & Engineering Foundations**: **(Ticket 1)** `RoutingPolicyVersion::NeonAstraHighV2` (Gemini Neon High + Codex Astra 6.3 High, drop Claude/Carbon from active routing, informational missing Claude auth, Temporal patch marker); embedded 22-skill pack (`skills/manifest.toml`, protected `pr` + 4 `tsf-*`, `build.rs` SHA-256, pure-skill validator); **complete cold-review isolation** (embedded-only cold skills, base-pinned `AGENTS.md`/`CLAUDE.md`/`GEMINI.md`/`AGENTS.override.md`, candidate instructions inert in diff evidence, `agent.rs:620` + `review.rs:535` fix, expanded 3-CLI canaries); `[runner.lsp_plugins]` allowlist; `setup-ios-release-staging.sh:421-425` bundle-ID & zero-shred fix; `FeatureInvolvement`, `PlanAuthorization`, `HumanOnlyBlocker` policy types. | None | Routing policy & Temporal replay tests; build-time SHA-256; expanded 3-CLI cold-review canary tests (incl. ordinary `AGENTS.md` & host overrides); `FeatureInvolvement` policy unit tests; `bash -n`/`shellcheck`. |
| **`P3B`** | `temporal-software-factory` | **Contracts & Authority**: `runs-ledger.db` Schema v3 (10 tables: nullable `turn_id` + `origin`, independent 365-day approval retention with no cascade delete, `feature_requests`, `human_only_blockers`, redaction, 14d delta compaction); full `ApprovalManifest` bindings (15m TTL) + two-phase crash-safe consumption (`approved_executing` + `operation_id` reconciliation); TLS on `:7334` + clean cutover removing legacy shared secret + ingress-owned 120s challenges + `ingress-control.sock` acknowledged IPC; equal remote authority + local UDS boundary (closing remote inception enrollment bypass) + manual schedule budget/backoff enforcement; Feature Request API (`/api/v1/features*`), all `:7334` ops routes, `tsf ctl schema --target console-api`, `export-fixtures`, and `tsf console helper` UDS foundation. | None | Idempotent v2→v3 SQLite FK/audit-retention tests; crash-recovery two-phase approval tests; legacy-secret `401` + `ingress-control.sock` immediate SSE revocation tests; equal-remote & local-UDS `403` matrix tests; contract snapshot drift tests. |
| **`P3C`** | `tsf-console` | **Pilot 3 Inception**: Greenfield `mikeacjones/tsf-console` inception (`macos-xcode`, Swift 6, zero SwiftPM deps, XcodeGen `project.yml`, 5 targets), 4 real `.tsf.toml` Brakes, `TSFConsoleCore` TLS/SPKI/failover/Keychain/offline-cache/cursor engine, initial **New Feature** 3-position selector (`Hands-on` / `Checkpoint` / `Autonomous`) and fixture-backed paired snapshot. | `P3B` | Clean-room Tart VM pass across `xcodegen-generate`, `TSFConsoleCoreTests`, `TSFConsoleMac` build, and `iPhone 17` `TSFConsoleiOSUITests`. |
| **`P3D`** | `tsf-console` | **Operational & Planning Surfaces (`TSFConsoleMac`)**: `MenuBarExtra` + `UNUserNotificationCenter` + `SMAppService`; Attention Inbox (HITL + **`HumanOnlyBlocker` Inbox** + Checkpoint cards); Feature submission, Wayfinder progress, Ticket DAG, Consolidated Checkpoint review package; Projects & Rung 1–3 readiness, Runs/Logs/Transcripts/Blackboard, PR Diffs + Private `_tsf-artifacts`, Doctor, CLIs, Skills, Schedules, Watches, and Release Staging views (developed against `P3B` fixtures). | `P3C` | Fixture-backed `TSFConsoleCoreTests` & UI snapshot tests; offline mutation-lock verification; `macos-xcode` build & smoke tests. |
| **`P3E`** | `temporal-software-factory` | **Interactive & Autonomous Planning Engine**: Canonical F2 Session runtime (`/interrupt`, `/detach`, `schema_version`, 17 events, commit-before-SSE, race-free replay-to-live, `410 Gone` resync, sanitized continuation artifacts + transcript-summary fallback); `tsf-mcp-session` & `agy`/`codex` interactive adapters; `AgentTaskRole::DecisionArbiter` (Neon High ↔ Codex Astra 6.3 High, max 3 rounds); parent `WorkItemWorkflow` feature planning state machine + `HumanOnlyBlocker` branch parking; decoupled `PlanAuthorization` & independent `Decompose` promotion (`decompose.rs`); owning-workflow-ID capacity & orphan-reaper fencing (`reaper.rs:315-329`). | `P3A`, `P3B` | 3-CLI stream & continuation-fallback tests; `410 Gone` & replay-to-live dedup tests; `DecisionArbiter` cross-family & 3-round-cap tests; `PlanAuthorization` vs `AutonomyMode` independence tests; `reaper.rs` live `session-turn/*` non-reaping tests. |
| **`P3F`** | Both repos | **Agent Workspace & Live Feature Delivery**: Live interactive troubleshooting (`project_assist`), `pipeline_authoring`, safe 6-step `repo_onboarding` (with pinned post-merge `HEAD` + `flock` `projects.toml` CAS), and live feature execution with real-time parallel ticket frontier tracking in `TSFConsoleMac`. | `P3D`, `P3E` | Live mock-SSE & e2e `repo_onboarding` CAS conflict tests; live `DecisionArbiter` + Checkpoint + parallel frontier dogfood run. |
| **`P3G`** | Both repos | **Clean-Host Bootstrap (B0–B5)**: Deterministic agent-free B0–B5 wizard (`origin = 'deterministic_wizard'`), **isolated disposable Codex Astra High bootstrap container** (zero bare-host model execution, pinned digest image, zero mounts/sockets), signed bundled `tsf console helper` (`console-local.sock` + `LOCAL_PEERCRED` + `--capability-fd`), 12 typed host ops, `pair-local`, and non-destructive existing-host adoption. | `P3B`, `P3E` | UDS auth rejection tests; bootstrap container isolation assertions (zero mounts, read-only rootfs, provider-only egress); 0-CLI deterministic bootstrap e2e + existing-host adoption verification. |
| **`P3H`** | Both repos | **Companion & Full Phase 3 Acceptance**: `TSFConsoleiOS` (`iOS/iPadOS 26.1+`), Camera QR pairing, remote feature monitoring/submission/checkpoint participation (equal remote authority, zero UDS code), `iPhone 17` Simulator `XCUITest` + `_tsf-artifacts` screenshots, `scripts/install-devices.sh` physical device rollout, and full **3×2 Feature Involvement × Merge Autonomy** end-to-end acceptance testing. | `P3D`, `P3F`, `P3G` | All 6 cells of `hands_on`/`checkpoint`/`autonomous` × `human_merge`/`autonomous_squash` verified e2e; physical Mac + iPhone/iPad pairing, immediate SSE revocation, and failover sign-off. |

### 7.5 Phase 3 Exit Criteria (18 Mandatory Gates)

Phase 3 / Pilot 3 is complete only when all 18 criteria pass:

1. **`NeonAstraHighV2` active factory-wide**: Gemini Neon High + Codex Astra 6.3 High active across all Projects with zero Claude or Carbon in default routing chains, informational missing Claude auth, preserved `JudgementCallArbiter` independence, and passing Temporal replay tests.
2. **Zero implicit host-home skill scraping & protected `pr` contract**: `stage_home.rs` projects exclusively from the 22-skill compile-time embedded **Engineering Skills Pack** (`< 1 MB`), protecting both Tier-3 `tsf-*` skills and the TSF-native `pr` contract skill against host and repo overrides.
3. **Complete cold-review poisoning isolation**: Cold Brakes use embedded-only skills (zero host/repo overrides), load authoritative repo instructions strictly from `base_sha`, quarantine candidate `AGENTS.md`/`CLAUDE.md`/`GEMINI.md`/`AGENTS.override.md` and skill dirs into inert diff evidence, and pass expanded 3-CLI adversarial canary tests.
4. **`lspServers`-only plugin allowlist enforced**: `[runner.lsp_plugins]` replaces `~/.claude/plugins/cache` copying and rejects any plugin declaring `skills`, `hooks`, or `mcpServers`.
5. **Zero bare-host model execution & isolated Codex bootstrap (B0–B5)**: Clean-host bootstrap runs 100% deterministically (0 CLIs, skipping B2/B3 cleanly, separating Infrastructure Readiness from Agent Provider Readiness in `tsf doctor`) from B0 through B5 and optionally launches Codex Astra High strictly inside the pinned, non-root, read-only, zero-mount disposable bootstrap container with `HostFacts` + typed proposals only.
6. **Canonical F2 Session protocol & gap-free recovery**: `/interrupt`, `/detach`, `schema_version = 1`, exact 17 canonical event kinds, commit-before-SSE, race-free replay-to-live handoff, and `410 Gone` (`resync_required`) resynchronization verified end-to-end with zero raw PTY.
7. **Disposable multi-turn continuation & summary fallback**: Sanitized continuation artifacts restore across disposable Runner boundaries (excluding credentials/executable config) with automatic bounded transcript-summary reconstruction when vendor state cannot be restored.
8. **Zero idle capacity hold & owning-workflow-ID reaper fencing**: Idle sessions hold `0` CLI slots and `0` Runner RAM; active turns use standard `P3` container RAM + CLI slot leases; `reaper.rs` fences actual `owning_workflow_id` and never reaps live `session-turn/*` resources.
9. **Complete immutable approvals, crash-safe two-phase execution & 365-day audit retention**: Strict 15-minute TTL, full manifest bindings (incl. `nonce`, `authorized_principal`, `validation_evidence_sha256`, `registry_revision`, `policy_revision`), Phase-1 `approved_executing` commit + `operation_id` reconciliation, deterministic proposal origin (`turn_id` nullable), and independent 365-day audit retention surviving 30-day Session pruning.
10. **Clean cutover TLS per-device auth, equal remote authority & cross-process revocation IPC**: Legacy `tsf-ui-operator-secret` rejected (`401`), `ingress-control.sock` synchronously acknowledges 120s challenges and immediate SSE teardown on revocation, paired LAN Mac and iOS/iPadOS enforce identical server-derived remote authority, and local-only UDS guards enrollment, inception `projects.toml` writes, forced takeover, `publish-public`, config PR approvals, host ops, and device management.
11. **Manual schedule budget & backoff enforcement**: `POST /api/v1/schedules/{p}/{n}/trigger` respects daily budgets, backoff, and Rung-1 readiness gates without silently bypassing policy.
12. **Safe 6-step repo onboarding with pinned `HEAD` & `flock` CAS**: An unenrolled repo completes inspect → validate → disposable dry-run → Approval Card #1 (`.tsf.toml` PR) → human merge → Approval Card #2 (pinned post-merge `HEAD` + `flock` `projects.toml` CAS) without executing untrusted repo scripts on the host.
13. **Release staging bundle-ID fix verified**: `scripts/setup-ios-release-staging.sh` emits quoted CFBundleIdentifier profile keys, zero-shreds temporary `.p12` files, and `tsf doctor` flags legacy target-name keys.
14. **Feature Involvement 3-level dial & decoupled `PlanAuthorization`**: `hands_on`, `checkpoint` (default), and `autonomous` operate across CLI, `:7334`, `/tsf feature`, and `TSFConsole`, with `PlanAuthorization` fully decoupled from `AutonomyMode` in `decompose.rs` and all native `blocked_by` edges established before frontier promotion.
15. **Cross-model `DecisionArbiter` & `HumanOnlyBlocker` verified**: Gemini Neon High proposes and Codex Astra 6.3 High independently challenges within a strict 3-round cap (zero self-approval, zero ADR/security/merge override); all 11 `HumanOnlyBlockerKind` variants park only affected branches at zero leases, surface in Attention Inbox, and resume only after TSF verifies completion.
16. **Non-negotiable 3×2 Involvement × Merge Autonomy matrix proven**: All 6 combinations of `{hands_on, checkpoint, autonomous}` × `{human_merge, autonomous_squash}` pass end-to-end acceptance, proving `autonomous` grants zero merge authority on `human_merge` Projects while preserving all Brakes.
17. **Hermetic Rust ↔ Swift contract lockstep**: `tsf ctl schema --target console-api` and `tsf ctl contract export-fixtures` keep `testdata/console-contracts/v1/` and `tsf-console/Contracts/v1/` verified in CI with zero live-factory Runner dependency.
18. **Pilot 3 native apps shipping & factory-verified**: `mikeacjones/tsf-console` passes all 4 `macos-xcode` Tart Brakes with zero third-party SwiftPM dependencies and installs cleanly to Mac Studio `/Applications` and physical iPhone/iPad via `scripts/install-devices.sh`.

---

## 8. Feature Requests, 3-Level Feature Involvement Dial, Cross-Model `DecisionArbiter` & `HumanOnlyBlocker` (ADR-0019)

Phase 3 elevates **Feature Requests** with selectable **Feature Involvement** to a first-class, durable orchestration capability ([ADR-0019](../adr/0019-feature-involvement-cross-model-decision-arbitration-and-merge-independence.md)) extending the existing parent `WorkItemWorkflow` rather than introducing a competing orchestrator.

### 8.1 Domain Model, 3-Level `FeatureInvolvement` Matrix & Policy Schema

- **Feature Request**: An operator-authorized description of a desired capability, tracked through a parent **Work item** whose involvement level governs how planning decisions, specification approval, and delivery authorization are handled.
- **Feature Involvement**: The operator-selected degree of human participation required during planning and delivery preparation, strictly independent of Project merge autonomy (`AutonomyMode`).

| Planning / Delivery Stage | Level 1 — Hands-on (`hands_on`) | Level 2 — Checkpoint (`checkpoint`, **default**) | Level 3 — Autonomous (`autonomous`) |
|---|---|---|---|
| **Wayfinder research & prototypes** | Factory | Factory | Factory |
| **Grilling & design decisions** | Human | Cross-model **`DecisionArbiter`** | Cross-model **`DecisionArbiter`** |
| **Spec authoring** | Factory | Factory | Factory |
| **Spec approval** | Human | Consolidated checkpoint | Automatic (`PolicyAuthorized`) |
| **Decompose** | Human-initiated | Automatic | Automatic |
| **Ticket DAG approval** | Human (`/tsf approve-plan`) | Consolidated checkpoint | Automatic (`PolicyAuthorized`) |
| **Setup prerequisites** | Human-directed | Included in checkpoint | **`HumanOnlyBlocker`** when necessary |
| **Parallel implementation** | After human authorization | After checkpoint approval | Automatic |
| **Verification Brakes (`Check`, `Perf`, `Adversarial`, cold `AutomatedReview`)** | **Mandatory** | **Mandatory** | **Mandatory** |
| **PR merge authority** | **Project `AutonomyMode` policy** | **Project `AutonomyMode` policy** | **Project `AutonomyMode` policy** |

Existing Work items and Projects retain their Phase 1–2 behavior unchanged unless an operator explicitly creates a **Feature Request**.

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FeatureInvolvement {
    HandsOn,
    Checkpoint,
    Autonomous,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FeatureRequest {
    pub feature_id: String,
    pub project_id: String,
    pub repo: String,
    pub parent_issue_number: u64,
    pub involvement: FeatureInvolvement,
    pub request_body_sha256: String,
    pub planning_revision: u64,
    pub policy_revision: String,
    pub limits: FeaturePlanningLimits,
}
```

Host-owned Project defaults and ceilings live strictly in `projects.toml`:

```toml
[projects.feature_planning]
default_involvement = "checkpoint"
max_involvement = "autonomous"
max_decision_rounds = 3
max_planning_turns = 30
max_delivery_tickets = 25   # matches existing MAX_DECOMPOSE_CHILDREN (tsf-policy/src/mcp.rs:29)
max_replans = 2
```

**Anti-Escalation Invariant**: The selected `FeatureInvolvement` is persisted durably per **Feature Request** and clamped by host-owned `max_involvement`. No agent, repository `.tsf.toml`, or unauthenticated GitHub issue-body edit can raise `involvement` or relax `FeaturePlanningLimits`.

### 8.2 Operator Submission Surfaces

All four operator surfaces bind `involvement` (defaulting to the Project's `default_involvement = "checkpoint"`) and authenticate the operator principal:

1. **CLI**:
   ```bash
   tsf ctl feature new \
     --project temporal-sdk-zig \
     --involvement checkpoint \
     "Add durable workflow update support"
   ```
2. **`:7334` API**:
   ```http
   POST /api/v1/features
   Content-Type: application/json
   ```
   ```json
   {
     "project_id": "temporal-sdk-zig",
     "request": "Add durable workflow update support",
     "involvement": "checkpoint"
   }
   ```
3. **Operator-authenticated GitHub command**:
   ```text
   /tsf feature --involvement autonomous
   ```
4. **`TSFConsole` Native UI**: Three-position segmented selector (**Hands-on** | **Checkpoint** | **Autonomous**) in the **New Feature** sheet on both `TSFConsoleMac` and `TSFConsoleiOS`.

### 8.3 Extended Parent `WorkItemWorkflow` & Decoupled `PlanAuthorization`

The parent **Feature Request** extends the existing planning `WorkItemWorkflow` with durable feature planning state, reusing existing Wayfinder, Decompose, and delivery `WorkItemWorkflow` machinery:

```mermaid
flowchart TD
    A["Feature Request (hands_on / checkpoint / autonomous)"]
    B["Wayfinder Map"]
    C["Parallel Research & Prototypes"]
    D{"Feature Involvement"}
    E["Human Grilling Decisions"]
    F["Cross-Model DecisionArbiter (Neon High vs. Codex Astra High)"]
    G["Generate Versioned Spec"]
    H["Decompose into Validated Ticket DAG + Native blocked_by Edges"]
    I{"PlanAuthorization"}
    J["Hands-on Human Spec & /tsf approve-plan"]
    K["Level 2 Consolidated Checkpoint (planning_revision, plan_sha256)"]
    L["Level 3 PolicyAuthorized"]
    M["Promote Unblocked Ticket Frontier"]
    N["Parallel Delivery Work Items"]
    O["Check, Perf, Adversarial & Cold Review Brakes"]
    P{"Project AutonomyMode (Independent)"}
    Q["Human PR Review & Merge (human_merge)"]
    R["Eligible Autonomous Squash (autonomous_squash)"]
    S["HumanOnlyBlocker (Attention Inbox, 0 Leases)"]

    A --> B --> C --> D
    D -->|"hands_on"| E
    D -->|"checkpoint or autonomous"| F
    E --> G
    F --> G
    G --> H --> I
    I -->|"hands_on"| J
    I -->|"checkpoint"| K
    I -->|"autonomous"| L
    J --> M
    K --> M
    L --> M
    M --> N --> O --> P
    P -->|"human_merge"| Q
    P -->|"Rung 3 & eligible"| R
    F -->|"Hard blocker or cap"| S
    H -->|"Hard blocker or cap"| S
    N -->|"Hard blocker"| S
```

For `hands_on` specifically, human Spec approval precedes operator-initiated Decompose, followed by **immutable plan-bound approval** (`POST /api/v1/features/{id}/approve-plan` or `/tsf approve-plan <plan_sha256>`, binding `(planning_revision, plan_sha256, approved_child_issue_numbers)` rather than the legacy unbound `/tsf approve-plan` issue-only trigger in `mailbox.rs:1194` / `decompose.rs:1045`).

**Mandatory Code Decoupling (`PlanAuthorization` vs. `AutonomyMode`)**:
Existing `Decompose` code couples child ticket promotion directly to Project merge autonomy (`crates/tsf-policy/src/decompose.rs:237`, `crates/tsf-activities/src/decompose.rs:576,753`). Phase 3 (`P3E`) removes that coupling for Feature Requests by introducing a dedicated `PlanAuthorization`:

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PlanAuthorization {
    AwaitingOperator,
    OperatorApproved {
        planning_revision: u64,
        plan_sha256: String,
        approved_child_issue_numbers: Vec<u64>,
    },
    PolicyAuthorized {
        planning_revision: u64,
        plan_sha256: String,
        approved_child_issue_numbers: Vec<u64>,
    },
}
```

- **Immutable approved member set**: Both `OperatorApproved` and `PolicyAuthorized` freeze `approved_child_issue_numbers` alongside `(planning_revision, plan_sha256)`. Promotion strictly ignores any child issue not in `approved_child_issue_numbers` or added after authorization (a delayed approval can never promote a mutated DAG).
- **Ticket frontier promotion** evaluates **`PlanAuthorization`** (never `AutonomyMode`).
- **PR merge eligibility** continues to evaluate **`AutonomyMode`** exclusively.
- **DAG ordering & parent-owned frontier reconciliation**: All native GitHub `blocked_by` edges MUST be created and cycle-verified *before* promoting the initial unblocked frontier. Only unblocked approved tickets receive `tsf:ready` initially, subject to `max_concurrent_workitems` and `CapacityCoordinatorWorkflow`. Because `webhook.rs:434` ignores dependent issues that do not yet carry `tsf:ready`, **the parent Feature `WorkItemWorkflow` owns frontier reconciliation**: whenever a child ticket's PR is **verified merged onto the default branch** (not mere issue closure alone!), the parent workflow re-verifies `PlanAuthorization` + `approved_child_issue_numbers` + remaining open/unmerged `blocked_by` edges and promotes each newly unblocked approved child to `tsf:ready` exactly once (idempotently tracked in parent workflow state).

### 8.4 Cross-Model Planning `AgentTaskRole::DecisionArbiter`

Introduce a dedicated planning role **`AgentTaskRole::DecisionArbiter`**, distinct from PR-oriented `JudgementCallArbiter` (`review.rs:770`, which chooses the opposite family from the observed PR reviewer):

1. **Proposal Run (Gemini Neon High)**: Proposes a concrete decision, considered alternatives, codebase/primary-source evidence, constraints, and explicit assumptions.
2. **Cross-Examination Run (Codex Astra 6.3 High)**: Independently inspects the proposal with clean context, probing for contradictions, missing evidence, unsafe assumptions, ADR conflicts, and architectural regressions.
3. **Bounded Revision Loop**: Gemini resolves objections and revises; Codex returns one structured verdict:
   ```rust
   #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
   #[serde(tag = "verdict", rename_all = "snake_case")]
   pub enum DecisionVerdict {
       Accept,
       Revise {
           objections: Vec<DecisionObjection>,
       },
       HumanOnlyBlocker {
           blocker: HumanOnlyBlocker,
       },
   }
   ```
4. **Durable Audit**: TSF validates the verdict and records the reasoning summary, objections, supporting evidence, accepted outcome, and model identities on the Wayfinder decision ticket and parent map (no private model reasoning traces required).

**Hard Constraints**:
- Each proposal and challenge executes as a **separate atomic Run** with independent context and recorded model identity.
- **Maximum 3 proposal/challenge rounds** per decision (`max_decision_rounds = 3`).
- **Mandatory cross-family independence**: No model may approve its own proposal, and unavailability of the opposite provider **never** triggers automatic acceptance (it pauses/waits via normal quota/infra recovery).
- **Zero consensus override**: Model agreement can **never** override existing ADRs, security boundaries, Verification contracts, or Project authority (`AutonomyMode` / `projects.toml`).
- **Ordinary ambiguity resolved autonomously**: Routine implementation ambiguity is resolved via evidence and bounded assumptions; exhausted decision rounds emit a typed `DecisionRoundCapExceeded` **`HumanOnlyBlocker`**.

### 8.5 `HumanOnlyBlocker` & 11 Exact `HumanOnlyBlockerKind` Variants

A **`HumanOnlyBlocker`** is a typed, durable exception that pauses autonomous planning or delivery **only** when a step genuinely requires human authority, external interaction, physical hardware, or exceeds a hard safety cap:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HumanOnlyBlockerKind {
    MissingCredential,
    InteractiveAuthentication,
    PrivilegedHostOperation,
    KeychainAuthorization,
    ExternalDashboardSetup,
    BillingAuthorization,
    PhysicalHardwareRequired,
    DecisionRoundCapExceeded,
    PlanningTurnCapExceeded,
    TicketCapExceeded,
    ReplanCapExceeded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HumanOnlyBlocker {
    pub blocker_id: String,
    pub feature_id: String,
    pub workitem_id: String,
    pub kind: HumanOnlyBlockerKind,
    pub summary: String,
    pub required_action: String,
    pub verification: VerificationRequirement,
    pub planning_revision: u64,
    pub created_at_ms: i64,
}
```

**Lifecycle & Invariants**:
1. **Attention Inbox surfacing**: Persisted in `human_only_blockers` and surfaced immediately in `TSFConsole` Attention Inbox and `MenuBarExtra` badge counts with a concrete operator action and a machine-verifiable completion condition (`VerificationRequirement`).
2. **Zero-lease branch parking**: Releases **all** Runner and CLI leases immediately (`0` idle cost) and parks **only** the affected dependency branch when independent parallel branches can safely continue.
3. **Verified resumption**: Resumes only after the operator completes the external action and TSF deterministically verifies `verification` (e.g., credential presence check, doctor probe, or explicit cap-override approval).
4. **Zero secrets in chat**: A `HumanOnlyBlocker` never asks the operator to paste tokens, passwords, or private keys into comments or chat—guiding trusted local CLI/Keychain/wizard steps instead.
5. **Non-qualifying conditions**: Ordinary uncertainty, design preferences, failing checks, and reviewer objections do **not** qualify as `HumanOnlyBlocker`s. Quota exhaustion and transient infra faults continue using existing recovery mechanisms; mandatory PolicyStops and operator emergency pauses remain effective at every level.

### 8.6 Level 2 (`checkpoint`) Consolidated Review Package

In `checkpoint` mode (default), TSF runs research, cross-model `DecisionArbiter` resolution, Spec authoring, and Decompose planning automatically, then pauses **once** with a single consolidated review package rendered in `TSFConsole` and GitHub:

- Final versioned Spec and all `DecisionArbiter`-accepted decisions (with evidence & model identities),
- Complete Ticket DAG and native `blocked_by` dependency ordering,
- Per-ticket **Verification contracts**,
- Required setup prerequisites (identifying any upcoming human-only steps upfront),
- Known assumptions and risks, and
- Effective execution limits (`FeaturePlanningLimits`).

Authorization is cryptographically bound to **`(planning_revision, plan_sha256)`** via `PlanAuthorization::OperatorApproved`. Once approved, ordinary delivery proceeds without further planning checkpoints (human-only prerequisites still require actual human actions). Any material scope change increments `planning_revision` and invalidates stale authorization.

### 8.7 Non-Negotiable Independence of Planning Autonomy & Merge Autonomy

**This separation is non-negotiable.** Selecting `autonomous` on an ungraduated (`human_merge`) Project enables zero-intervention planning and parallel delivery of verified PRs, while granting **zero additional merge authority**:

| **Feature Involvement** (`PlanAuthorization`) | Project **`human_merge`** (`AutonomyMode`) | Project **`autonomous_squash`** (`AutonomyMode`, Rung 3) |
|---|---|---|
| **`hands_on`** | Human planning & approval + Human PR review & merge | Human planning & approval + Eligible automatic squash-merge |
| **`checkpoint`** *(default)* | One consolidated planning checkpoint + Human PR review & merge | One consolidated planning checkpoint + Eligible automatic squash-merge |
| **`autonomous`** | Autonomous planning & parallel PR delivery + **Human PR review & merge** | Autonomous planning, parallel delivery & eligible automatic squash-merge |

Every cell in this 3×2 matrix unconditionally preserves:
- Immutable per-Work-item **Verification contracts** (ADR-0013),
- `Check` and **Performance guard** Brakes,
- Two-stage **Adversarial verification**,
- Cold cross-family **Automated review** (with embedded-only skills & base-pinned instructions),
- Existing `Simplify` / `Optimize` budgets,
- Protected branch Rulesets and merge eligibility gates,
- Emergency demotion and forced human merge circuit-breakers, and
- Human release authority (ADR-0015).

Whenever an upstream ticket's PR awaits human merge under `human_merge`, any downstream ticket connected by a native `blocked_by` edge remains cleanly blocked until the upstream PR is verified merged on the default branch—at which point the parent Feature `WorkItemWorkflow` reconciles the frontier, rechecks `PlanAuthorization` + `approved_child_issue_numbers`, and promotes newly unblocked approved children to `tsf:ready` exactly once.
