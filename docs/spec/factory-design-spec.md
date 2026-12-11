# Temporal Software Factory — Authoritative Design Specification & Phased Build Plan

- **Status**: Approved Wayfinder Destination Specification ([Design the Temporal Software Factory](https://github.com/mikeacjones/temporal-software-factory/issues/1) → [Assemble: Final Factory Design Spec & Phased Build Plan](https://github.com/mikeacjones/temporal-software-factory/issues/21))
- **Domain Vocabulary**: [`GLOSSARY.md`](../../GLOSSARY.md) (**Project**, **Task**, **Work item**, **Verification contract**, **Trigger**, **Run**, **Runner**, **Brake**, **Evidence blackboard**, **Ticket tracker**, **Ticket source**, **Git host**, **Orchestrator**, **Operator console**, **Observability platform**)
- **Architecture Decision Records**: [ADR 0002](../adr/0002-local-temporal-start-dev-sqlite.md)–[ADR 0014](../adr/0014-headless-operator-api-and-native-swiftui-console.md) *(Note: former Go ADR 0001 was superseded and removed by [ADR 0010](../adr/0010-rust-temporal-sdk-and-compile-time-layer-isolation.md))*
- **Empirical Provenance (Unmerged Branches & Primary-Source Research)**:
  - [`spike/runner-cli-tart-verification`](https://github.com/mikeacjones/temporal-software-factory/tree/spike/runner-cli-tart-verification) — [Spike: Verify OrbStack Linux Runner, StageRunnerHome CLI auth/skills, and Tart Xcode/Simulator footprint](https://github.com/mikeacjones/temporal-software-factory/issues/16)
  - [`spike/rust-temporal-rmcp-host-verification`](https://github.com/mikeacjones/temporal-software-factory/tree/spike/rust-temporal-rmcp-host-verification) — [Spike: Verify Rust temporalio-sdk v1.4.0 replay/drain, rmcp exec-i MCP bridge, and SWAG/Keychain host assumptions](https://github.com/mikeacjones/temporal-software-factory/issues/20)
  - [Anthropic Primary-Source Research: Verifiable Per-Task Checks, Verification Gates, and Generator–Evaluator Separation](../research/anthropic-verifiable-task-checks.md)
  - Primary-source research branches: `research/temporal-sdk-languages`, `research/local-temporal-server`, `research/claude-and-agy-clis`, `research/local-runners-ios-ci`, `research/ticket-trackers-local-webhooks`, `research/observability-and-telemetry`, `research/buzz-vs-github-interface`

---

## 0. Standing Constraints, Principles & Scope Boundaries

1. **Operator & Repository Scope**: Operated solely by `mikeacjones` across multiple **Projects**—from zero-repo agent-named greenfield inceptions to single-repo codebases (`mikeacjones/temporal-sdk-zig`, `mikeacjones/IronPath`), paired private-working + clean-public-MIT repositories (`mikeacjones/audiobookshelf-ios` ↔ `mikeacjones/SpokenShelf`), and Phase 2+ organization repositories (`temporal-sa/*`, where `mikeacjones` is an Org Admin).
2. **Deterministic Orchestration Over Agent Proposals**: Deterministic Rust code in the **Orchestrator** owns every state transition, failure classification, commit signature, git push, and GitHub mutation. Agents run inside disposable **Runners** with zero GitHub write credentials and zero SSH signing keys, proposing typed outputs over a role-gated Host-Brokered MCP pipe.
3. **Single-Host Local Compute & Zero API-Credit Billing**: All services (**Orchestrator**, **Runners**, local CI **Brakes**, and optional Phase 2+ **Observability platform**) run locally on the `16`-core Apple M4 Max Mac Studio (`128 GiB` Unified Memory, `macOS 27.2.1+`). Only subscription-backed CLIs (`agy` v1.5.25+ on Google AI Ultra and `claude` v2.1.337+ on Claude Max, one account each) are invoked; pay-per-token API billing and Codex are excluded.
4. **Rust Everywhere (`temporalio-sdk` `v1.4.0+`)**: Single compiled Rust `2024` binary (`tsf`) with compile-time physical exclusion of `tokio` and I/O from pure policy (`tsf-policy`) and Temporal workflows (`tsf-workflows`), and zero code or crate carry-over from `~/Source/software-factory`.
5. **Start Slow, Earn Autonomy**: Phase 1 ships a high-trust four-**Task** human-merged loop (`Implement` → `Check` → cold `Automated review` → epoch-bounded `Rework` → mandatory human PR merge). Phase 2+ **Tasks**, scheduled **Ticket sources**, hill-climbing `[[climbs]]`, and unattended `autonomous_squash` delivery unlock per **Project** behind SQL-verified graduation gates (`tsf ctl project readiness`).
6. **Explicitly Out of Scope**:
   - Factory self-iteration (using `tsf` to modify `mikeacjones/temporal-software-factory`; factory engineering and break-glass work happen in a direct interactive agent terminal).
   - Pay-per-token LLM API providers, multi-tenant SaaS user seats, cloud-hosted **Runners**, and HA production Temporal server clustering (only zero-code-change `envconfig` Temporal Cloud client/worker portability is in scope).
   - Interactive desktop GUI screen-scraping / Accessibility / keystroke automation (programmatic Xcode `simctl` / `XCUITest` / `MobileBuildMCP` `AXe` iOS & watchOS Simulator automation inside Tart VMs is in scope).
   - Unattended PR auto-merge in Phase 1.

---

## Part 1 — Unified Architecture & Service-Slot Reference

### 1.1 `/software-factory` Service-Slot Matrix

| Service Slot | Phase 1 Product & Configuration | Phase 2+ Expansion | Governing ADR |
| :--- | :--- | :--- | :--- |
| **Ticket tracker** | **GitHub Issues** (`mikeacjones/*` Pro) behind `tsf-adapters::HumanSurface` / `Notifier`; label/comment/dependency (`blocked_by`) routing, single pinned status comment, `(prompt_rev, issue_body_sha256)` HITL revision tokens, 8-waking-hour stall timer | **`temporal-sa/*` Org Issues** | [ADR 0004](../adr/0004-github-tracker-app-identity-and-lan-ingress.md), [ADR 0012](../adr/0012-phase-2-autonomy-hill-climbing-board-ui-and-blackboard.md) |
| **Ticket source** | Direct operator ticket creation (`mikeacjones`) + two-stage CLI greenfield inception (`tsf ctl project new`) | Fenced `<untrusted_public_issue>` intake from `public_release` repos (`SpokenShelf` → `audiobookshelf-ios` `tsf:intake`), scheduled **`Scout`** **Runs** (`ScoutReport::NoOp` + 2-layer `ticket_dedupe`), **`Decompose`** sub-issue DAGs, and automatic pre-code **`Verification contract`** stamping (`<!-- tsf-verification-contract -->`) | [ADR 0011](../adr/0011-project-registry-host-mcp-broker-and-immutable-repo-onboarding.md), [ADR 0012](../adr/0012-phase-2-autonomy-hill-climbing-board-ui-and-blackboard.md), [ADR 0013](../adr/0013-per-workitem-verification-contracts-and-base-anchored-brakes.md) |
| **Git host** | **GitHub** (`mikeacjones/*`) via private `"Only on this account"` **GitHub App** (`tsf-factory[bot]`, `"All repositories"`, `workflows: write` withheld) + `tsf.keychain-db` Ed25519 **SSH Signing Key** (`Verified` `mikeacjones` commits in memory via `ssh-key`) + host `gh` CLI enforcing `tsf-default-branch`, `tsf-immutable-tags`, and `immutable-releases` | Per-owner private `"Only on this account"` Org GitHub App on **`temporal-sa/*`** (`[github.apps.temporal-sa]`), zero-bot host-`gh` **`Public Release`** PRs (`audiobookshelf-ios` → `SpokenShelf`), and zero-bypass `PUT .../pulls/{n}/merge` for Rung-3 `autonomous_squash` **Projects** | [ADR 0004](../adr/0004-github-tracker-app-identity-and-lan-ingress.md), [ADR 0011](../adr/0011-project-registry-host-mcp-broker-and-immutable-repo-onboarding.md), [ADR 0012](../adr/0012-phase-2-autonomy-hill-climbing-board-ui-and-blackboard.md) |
| **Orchestrator** | Local **`temporal server start-dev`** (`v1.10.1+` / Server `1.32.2+`, SQLite WAL/`FULL`/`fullfsync`, `127.0.0.1:7333` gRPC, `:8333` UI, `:9333` metrics, `factory` namespace `30d` retention, `brew pin temporal`, daily `VACUUM INTO` backups, `envconfig` `[profile.factory]`) + Rust **`tsf`** (`temporalio-sdk` `v1.4.0`, separate `tsf ingress` and `tsf worker` LaunchAgents) | Temporal Schedules via `WorkflowService` (`catchup_window = 2h`, `ScheduleOverlapPolicy::Skip`, `15m` jitter) driving `sched/<project>/<name>` ULID triggers; zero-code-change `envconfig` Temporal Cloud portability | [ADR 0002](../adr/0002-local-temporal-start-dev-sqlite.md), [ADR 0003](../adr/0003-orchestrator-workflow-topology-and-retry-boundary.md), [ADR 0008](../adr/0008-auto-upgrade-worker-versioning-phased-drain-and-fenced-orphan-reaping.md), [ADR 0010](../adr/0010-rust-temporal-sdk-and-compile-time-layer-isolation.md) |
| **Runner** | Two-tier disposable local **Runners** under one `128 GiB` Temporal lease budget (`32 GiB` host reserve + `48 GiB` Linux + `24–48 GiB` macOS): **OrbStack** cgroup-v2 containers (`8 GiB/4 vCPU` standard, `16 GiB/8 vCPU` heavy, `! -i eth0` `DOCKER-USER` LAN egress block) + cold APFS-cloned **Tart** `tsf-macos-xcode-27.2` VMs (`24 GiB/6 vCPU`, `macos_slots = 1..2`, `--net-softnet`, `tart exec -i` `vsock`, Xcode 27.2/Simulator/`AXe`); Orchestrator-driven `check` **Runs** posting `tsf-factory[bot]` **GitHub Check Runs** | Clean-room `Red-on-Base` test-transplant & cross-family adversarial probe **Runs**, multi-sample clean-room `metric_cmd` hill-climbing **Runs**, and cached `.gitmodules` submodule streaming | [ADR 0005](../adr/0005-two-tier-local-runners-and-orchestrator-ci.md), [ADR 0006](../adr/0006-dual-cli-harness-gemini-first-routing-and-atomic-run-boundary.md) |
| **Operator console** | `:7334` `/ui/health` readiness endpoint inside `tsf ingress` + GitHub web/mobile & `tsf ctl` CLI | Headless `:7334` CIDR-gated Keychain-Bearer JSON API (`/api/v1/*`, `0` web assets/cookies/CSRF, `403` on browser `Origin`/`Sec-Fetch-*`, `100%` write-through via host `gh` CLI as `mikeacjones`, paired via `tsf console pair [--qr]`) consumed by **`TSFConsole`** (`mikeacjones/tsf-console`, multiplatform SwiftUI `macOS 26.1+` + `iOS/iPadOS 26.1+`) | [ADR 0012](../adr/0012-phase-2-autonomy-hill-climbing-board-ui-and-blackboard.md), [ADR 0014](../adr/0014-headless-operator-api-and-native-swiftui-console.md) |
| **Observability platform** | **Deliberate none** (`0` extra containers): Temporal Web UI (`:8333`, `Tsf*` Search Attributes + Memos) + GitHub + schema-owned host SQLite **`runs-ledger.db`** (`FTS5`, `<= 64 KiB`/Run) + `10 GiB`-capped `runs/<ulid>/` zstd archives (`7d`/`30d`) + `tsf:ops` tickets & `terminal-notifier` alerts | Opt-in host-side `TSF_OTLP_ENDPOINT` exporting W3C `"_tracer-data"`-parented `gen_ai.*` spans to single-container **Arize Phoenix** (`~0.3–1.5 GiB` RAM, SQLite) or **Grafana `otel-lgtm`** (zero in-**Runner** network OTLP) | [ADR 0007](../adr/0007-deliberate-none-observability-run-ledger-and-deterministic-ops-reporting.md) |

---

### 1.2 System Topology, Process Model & Temporal Workflow Architecture

```mermaid
flowchart LR
  GH["GitHub (mikeacjones/* & temporal-sa/*)"] -->|"HTTPS :443 POST /webhooks/github"| SWAG["NAS SWAG (192.168.101.240)"]
  SWAG -->|"LAN HTTP en0 192.168.101.201:7335"| ING["tsf ingress (axum :7335 webhook / :7334 operator API)"]
  OP["TSFConsole (macOS / iPhone & iPad WireGuard)"] -->|"127/8, 192.168.3/24, 192.168.101/24 Bearer :7334"| ING
  ING -->|"gRPC 127.0.0.1:7333"| TMP["temporal server start-dev (SQLite WAL :7333 / UI :8333)"]
  WRK["tsf worker (LocalSet: orchestrator + runner-linux + runner-macos)"] <-->|"gRPC 127.0.0.1:7333"| TMP
  WRK <-->|"docker exec -i (tsf-mcp-relay / rmcp 3.12.1)"| ORB["OrbStack Linux Containers (48 GiB pool)"]
  WRK <-->|"tart exec -i vsock (tsf-mcp-relay / rmcp 3.12.1)"| TART["Tart macOS Xcode 27.2 VMs (24 GiB x 1..2)"]
  WRK -->|"rusqlite WAL + FTS5"| DB["runs-ledger.db + zstd runs/<ulid>/"]
  WRK -->|"security-framework"| KC["tsf.keychain-db (App PEMs, SSH Signing Key, OAuth)"]
  WRK -->|"reqwest + ssh-key + host gh"| GH
```

#### Three User `launchd` LaunchAgents (`~/Library/LaunchAgents/`)

1. **`com.mikeacjones.tsf.temporal`**: Runs `/opt/homebrew/bin/temporal server start-dev` (`--ip 127.0.0.1 --port 7333 --ui-port 8333 --metrics-port 9333 --namespace factory --db-filename ~/Library/Application\ Support/tsf/temporal.db` with `--sqlite-pragma journal_mode=WAL --sqlite-pragma synchronous=FULL --sqlite-pragma fullfsync=ON --sqlite-pragma busy_timeout=5000`, `ProcessType=Standard`, `ExitTimeOut=30`, `KeepAlive=true`). Namespace retention is reconciled on startup to `30 days`.
2. **`com.mikeacjones.tsf.ingress`**: Runs `tsf ingress` (`ProcessType=Standard`, `ExitTimeOut=15`, `KeepAlive=true`). Hosts two isolated `axum 0.8.9` TCP listeners in one lightweight always-up process so worker drains/deploys never drop webhooks or disconnect the **Operator console**:
   - **Webhook listener (`0.0.0.0:7335` / `192.168.101.201:7335`)**: Serves **only** `POST /webhooks/github` (`404` on all other paths). Enforces `ConnectInfo<SocketAddr>` peer check against `host.toml` `trusted_webhook_proxies` (`["127.0.0.1", "192.168.101.240"]` → `403` otherwise), verifies raw-`Bytes` `X-Hub-Signature-256` (`aws-lc-rs` `HMAC_SHA256`) across configured `[github.apps.<owner>]` secrets **before** JSON deserialization (`401` on tamper), deduplicates `X-GitHub-Delivery` in `runs-ledger.db`, drops unenrolled repositories not active in `projects.toml`, and dispatches `signal_with_start` into Temporal.
   - **Headless Operator API & health listener (`:7334`)**: Serves `/ui/health` in Phase 1 (`M2`) and the headless `/api/v1/*` JSON API in Phase 2 (`P2A`, [ADR 0014](../adr/0014-headless-operator-api-and-native-swiftui-console.md)), enforcing `ConnectInfo<SocketAddr>` subnet allowlisting (`127.0.0.0/8`, WireGuard `192.168.3.0/24`, home LAN `192.168.101.0/24` — denying OrbStack bridges and WAN), strict `Host` allowlist validation, `403` rejection of any request carrying browser `Origin` or `Sec-Fetch-*` headers, and constant-time `tsf.keychain-db`-backed `Authorization: Bearer <secret>` verification (`0` web assets, cookies, or CSRF tokens; `404` on `/webhooks/*`).
3. **`com.mikeacjones.tsf.worker`**: Runs `tsf worker` (`ProcessType=Interactive`, `ExitTimeOut=2700` [`45m`], `AbandonProcessGroup=false`, `EnableTransactions` **omitted** so `launchd` never sends `5s` `SIGKILL`). Supervises three Temporal workers (`orchestrator`, `runner-linux`, `runner-macos`) over one shared gRPC `Connection` inside **`tokio::task::LocalSet` (`spawn_local` / `run_until`)** because `temporalio_sdk::Worker::run(&mut self)` returns a `!Send` future.

#### Four Temporal Workflow Roles & Task Queue Partition

| Workflow | Deterministic Workflow ID | Task Queue & Versioning | Responsibility |
| :--- | :--- | :--- | :--- |
| **`WorkItemWorkflow`** | `workitem/<owner>/<repo>/issue/<n>`, `workitem/<owner>/<repo>/pr/<m>`, `workitem/<owner>/<primary>/release/<vX.Y.Z>`, or `workitem/inception/<ulid>` | `orchestrator` (`use_worker_versioning: true`, `AutoUpgrade`) | Kind-polymorphic (`delivery`, `pr-review`, `inception`, `release`, `planning`) single-writer parent; buffers signals in mailbox, enforces at most **1** active child `run/<ulid>`, owns rework epoch counters, `(prompt_rev, issue_body_sha256)` HITL tokens, 8h stall & `<= 24h` quota timers, calls `Continue-As-New` proactively (`>= 500` events or history size threshold), and completes on close/merge. |
| **`ScheduledTriggerWorkflow`** | `sched/<project>/<name>-<rfc3339>` or `sched/_factory/<name>-<rfc3339>` | `orchestrator` (`use_worker_versioning: true`, `AutoUpgrade`) | Thin scheduled entry workflow started by Temporal Schedules; enforces `projects.toml` `schedules_enabled` / `max_scheduled_runs_per_day` / open-climb-PR gates, allocates a true chronological ULID (`ctx.random_uuid()` / deterministic seed + timestamp), and executes `run/<ulid>` so `ReconcileOrphanResources`'s `tsf-run-<ulid>` ↔ `DescribeWorkflowExecution("run/<ulid>")` invariant holds uniformly. |
| **`RunWorkflow`** | `run/<ulid>` | `orchestrator` (`use_worker_versioning: true`, `AutoUpgrade`) | Ephemeral black-box execution of one **Task** on one disposable **Runner**: acquires lease from `CapacityCoordinatorWorkflow` → dispatches `ExecuteCheckRun` or `ExecuteAgentRun` (`maximum_attempts = 1` on `runner-linux` / `runner-macos`, invoking `ReapAndClassifyOrphanRun` on heartbeat/crash error) → dispatches retryable `PublishRunEffects` on `orchestrator` → releases lease in `finally` path and terminates (never waits for a human). |
| **`CapacityCoordinatorWorkflow`** | `coordinator/mac-studio` | `orchestrator` (`use_worker_versioning: true`, `AutoUpgrade`) | Enforces the `128 GiB` Unified Memory budget (`32 GiB` reserve + `48 GiB` Linux + `24 GiB × macos_slots` macOS), per-CLI concurrency caps (`max_concurrent_agy = 2`, `max_concurrent_claude = 2`), per-**Project** `max_concurrent_workitems = 2`, P1–P4 priority ordering (`P1` `Check`/Stage-1 `Adversarial` > `P2` `Rework`/`Automated review`/Stage-2 `Adversarial` > `P3` `Implement`/`Explore`/`Decompose`/`Wayfinder`/`Public Release` > `P4` scheduled `Scout`/`Ratchet`/`Retro` & daily cache maintenance barrier), and `SetDraining(true)` `45m`-TTL lease pause during deploys. |

#### Worker Versioning, Zero-Overlap `tsf ctl deploy` & Two-Stage `40m` Drain

- **Build ID & Code Signing**: `build.rs` stamps `build_id = "<ver>+<git12>[.dirty.<exe_sha8>]"` (`aws-lc-rs` SHA-256 prefix of `std::env::current_exe()` on dirty worktrees). `tsf ctl deploy` compiles `<bin-dir>/.tsf.tmp.<pid>` (`lto = "thin"`, `debug = "line-tables-only"`) on a fresh Mach-O inode (preventing Apple Silicon XNU `EXC_BAD_ACCESS (Code Signature Invalid)`) and signs it via:
  ```bash
  codesign -f --keychain "$HOME/Library/Application Support/tsf/tsf.keychain-db" \
    -s "<TSF_LOCAL_CODESIGN_CERT_SHA1>" -i com.mikeacjones.tsf "<tmp-bin>"
  ```
- **Pre-Cutover Replay Gate**: Before touching the running daemon, `tsf ctl deploy` runs `<tmp-bin> worker --verify-replay` against all checked-in `testdata/histories/*.json` (`WorkflowHistory::to_json()` snake_case fixtures) **and** every live `ExecutionStatus = 'Running'` workflow fetched read-only from `127.0.0.1:7333`. Any missing `ctx.patched(...)` guard aborts the deploy in `< 1s` (`[TMPRL1100]`).
- **Two-Stage Sequential Drain (`SIGTERM` from `launchctl kickstart -k` or `tsf ctl drain` `launchctl bootout`)**:
  1. **Stage A — Pause Leases & Drain Activity Workers (`<= 40m`)**: Signals `SetDraining(true)` (`45m` TTL) on `coordinator/mac-studio` and invokes `shutdown_handle()()` on `runner-linux` and `runner-macos` (`use_worker_versioning: false`, `WorkerTaskTypes::activity_only()`, `graceful_shutdown_period = 40m`). `ActivityContext::cancelled()` stays `false` at `t = 0` so in-flight 20–35m **Runs** finish undisturbed while Temporal heartbeats and server-initiated superseded-SHA PR `Check` cancellations remain live (`< 700ms`). Meanwhile, `orchestrator` stays **active** so finishing **Runs** execute `PublishRunEffects` and `ReleaseLease`. If any activity is still running at `t = 40m`, `tsf worker` flips a shared `AtomicBool` (`drain_deadline_expired = true`) so `WorkerShutdown` cancellation disambiguates cleanly into `DrainStalled` + bounded `45s` `RunnerFault:RunnerReaped` teardown.
  2. **Stage B — Stop `orchestrator` (`<= 2m`)**: Shuts down `orchestrator` well inside `launchd`'s `45m` `ExitTimeOut=2700`.
- **New-Worker Startup Sequence**: Runs `tsf doctor --verify-contracts` (whenever `claude` or `agy` binary versions changed), reconciles `DOCKER-USER` `tsf-egress-guard`, starts `LocalSet` workers, executes a bounded **`200ms × 25` (`5s`) `WorkflowService::set_worker_deployment_current_version` retry loop** (`deployment_name = "tsf"`, `allow_no_pollers = false`, waiting for initial gRPC poller registration), clears `SetDraining(false)`, and runs `ReconcileOrphanResources`.
- **Fail-Closed `ReconcileOrphanResources` (Startup + Every `15m`)**: Scans `docker ps -a --filter label=tsf.managed=true`, `tart list` (`tsf-run-<ulid>`), `refs/tsf-staging/<ulid>` in bare mirrors, `~/Library/Caches/tsf/active-runs/<ulid>/` (`lease.json` storing `pgid`, `kern.bootsessionuuid`, and `proc_pidinfo(PROC_PIDTBSDINFO)` `pbi_start_tvsec`), and active leases on `coordinator/mac-studio`. Resources younger than a `2m` grace window are skipped; for older markers, queries `DescribeWorkflowExecution("run/<ulid>")` (**failing closed—reaping nothing if Temporal gRPC is unreachable**). Only when `run/<ulid>` is terminal or `NotFound` does the sweeper verify boot-session UUID + process start time before `killpg(pgid)`, run `docker rm -f` / `tart stop --timeout 1` → `tart delete`, delete `refs/tsf-staging/<ulid>`, wipe `active-runs/<ulid>/` credentials, and release leaked coordinator leases.

---

### 1.3 Five-Crate Rust `2024` Cargo Workspace & Compile-Time Layer Isolation

Workspace root `Cargo.toml` targets `rustc 1.100.1+`, `edition = "2024"`, `resolver = "3"`, with `[profile.dev]` and `[profile.release]` setting `debug = "line-tables-only"` (plus `lto = "thin"` on release) to retain `file:line` backtraces while keeping `target/` to `~3–4 GiB` (excluded from the `40 GiB` **Runner** cache pool).

| Crate | Allowed Normal Dependencies | Forbidden Dependencies (Compile-Time & CI Gates) | Core Modules & Ownership |
| :--- | :--- | :--- | :--- |
| **`crates/tsf-policy`** | `serde`, `serde_json` (`raw_value`), `toml 1.2`, `schemars 1.2`, `ulid 3.0` (`default-features = false` or `serde`-only) | **Zero** `temporalio-*`, **zero** `tokio`, **zero** filesystem/network/process I/O; `clippy.toml` bans `HashMap`/`HashSet`/`RandomState`/`SystemTime`/`Instant`/`std::env`/`std::thread`/`Ulid::generate` | Pure `now_ms: u64` state machines (`delivery`, `pr-review`, `inception`, `release`, `planning`), `VerificationContract` JSON parser & `<untrusted_public_issue>` stripper, `base_sha`-anchored `.tsf.toml` floor comparator & `0`-token assertion-weakening scanner, `(FailureBucket, FaultCode)` taxonomy, 6-gate pre-fix failure triage & canonical failure-signature hasher, rework epoch accounting, `DecomposePlan` DAG cycle checker, capacity/quota scoring, `.tsf.toml`/`projects.toml`/`host.toml` data models, and all `BTreeMap`/`BTreeSet` wire DTOs (`< 0.5s` `cargo test -p tsf-policy`). |
| **`crates/tsf-workflows`** | `tsf-policy`, `temporalio-workflow 1.4.0`, `temporalio_common = { package = "temporalio-common-wasm", version = "1.4.0" }`, `temporalio-macros 1.4.0`, `serde` | **Physically excludes `tokio`, `temporalio-sdk`, `temporalio-client`, and `tsf-adapters`** (`cargo tree -p tsf-workflows -e normal --depth 1` enforced in CI; `temporalio-sdk` `testing` + `tokio` in `[dev-dependencies]` only); shares `tsf-policy`'s `clippy.toml` bans + `detect_nondeterministic_futures = true` | `WorkItemWorkflow`, `ScheduledTriggerWorkflow`, `RunWorkflow`, `CapacityCoordinatorWorkflow`, `WorkflowTimingConfig` timer scaling, `ctx.patched` versioning gates, and `#[activity_definitions]` trait markers (`pub use <snake_case>::*;` re-exported for cross-crate binding). |
| **`crates/tsf-adapters`** | `tsf-policy`, `tokio 1.54`, `reqwest 0.13.5` (`rustls`), `jsonwebtoken 12` (`aws_lc_rs`), `aws-lc-rs 1.19`, `ssh-key 0.7` (`ed25519`, `zeroize`), `rusqlite 0.43` (`bundled` SQLite + `FTS5`), `zstd 0.14`, `rmcp 3.12.1` (`default-features = false`, `base64`, `macros`, `server`, `schemars`), `jsonschema 0.65`, `security-framework 3.7`, `libc 0.2.191`, `nix 0.32` | **Zero** `temporalio-sdk` / `temporalio-workflow` (`cargo-deny` bans `ring`, `openssl`, `chrono` `RUSTSEC-2026-0543`, and `octocrab`) | `HumanSurface` & `Notifier` (`GitHubAppClient` + host `gh` CLI + `terminal-notifier`), `Runner` (`OrbStack` `DockerRunner` + `TartRunner` `vsock`), `Harness` (`AgyHarness` + `ClaudeHarness` tolerant NDJSON readers), `HostMcpBroker` (`rmcp` 5-tool server + stream demuxer), `RunsLedger` (`runs-ledger.db` + `zstd` archive), `FactoryKeychain` (`tsf.keychain-db`), and bare-mirror git + in-memory `SshSig::sign` commit author. |
| **`crates/tsf-activities`** | `tsf-policy`, `tsf-workflows`, `tsf-adapters`, `temporalio-sdk 1.4.0`, `temporalio-client 1.4.0` (`vendored-protox`), `futures 0.3`, `tokio 1.54` | Direct untyped activity registration without `#[activity(definition = ...)]` | `#[activities]` implementations (`ExecuteAgentRun`, `ExecuteCheckRun`, `PublishRunEffects`, `ReapAndClassifyOrphanRun`, `ReconcileOrphanResources`, `ReplayMissedWebhooks`, `ProvisionRepository`, `RunHotBackups`, `PruneCachesAndArchives`), `15s`/`60s` heartbeats, `Retry-After` → `ApplicationFailure::next_retry_delay` mapping, and GA `"_tracer-data"` W3C `traceparent` OTLP span export. |
| **`crates/tsf-bin` (`tsf`)** & **`crates/tsf-mcp-relay`** | `tsf-policy`, `tsf-workflows`, `tsf-adapters`, `tsf-activities`, `axum 0.8.9`, `tower-http 0.7`, `clap 4.6`, `temporalio-sdk 1.4.0`, `temporalio-client 1.4.0` (`vendored-protox`) | Any Node.js/TypeScript build dependency (`tsf-mcp-relay` is pure-`std` zero-crate Rust compiled for `aarch64-apple-darwin` and static `aarch64-unknown-linux-musl` via `zig cc -target aarch64-linux-musl -C link-self-contained=no`) | `tsf` CLI (`worker`, `ingress`, `auth`, `doctor`, `ctl`, Phase 2 `console`), dual-listener `axum` `:7335`/`:7334` server, `LocalSet` worker supervisor + two-stage `40m` drain + `WorkflowReplayer` `--verify-replay`, `build.rs` `BuildID` + embedded relay binaries. |

---

### 1.4 Host Filesystem Layout, `tsf.keychain-db` & Configuration Contracts

#### Host Directory & Retention Architecture

- **`~/Library/Application Support/tsf/`** (`0700`):
  - `host.toml` & `projects.toml`: Machine-level daemon settings and enrolled **Project** registry (backed up daily).
  - `tsf.keychain-db` (`0600`) & `keychain.pass` (`0400`, 32-byte random unlock key): Dedicated factory macOS Keychain isolated from `login.keychain-db` (`set-keychain-settings` no-autolock; unlocked in-process via `SecKeychain::open` + `SecKeychain::unlock` under `SecKeychainSetUserInteractionAllowed(0)`). Holds the `tsf-local-codesign` identity (`set-key-partition-list -S apple-tool:,apple:,codesign:`), per-owner GitHub App `.pem` private keys & webhook HMAC secrets, `mikeacjones` factory Ed25519 **SSH Signing Key** (`Zeroize` in memory), `CLAUDE_CODE_OAUTH_TOKEN` (1-year `claude setup-token`), and `:7334` 256-bit operator bearer secret (`tsf-ui-operator-secret`)—each stamped with `-T <tsf-bin>` + `set-generic-password-partition-list -S apple-tool:,apple:,unsigned:`.
  - `auth/agy-runner/{antigravity-oauth-token,credential-user-scope}` (`0600`): Factory-owned `agy` credentials refreshed under one host `tokio::sync::Mutex` via `agy usage --json` before staging into **Runners** (`DBUS_SESSION_BUS_ADDRESS` unset).
  - `temporal.db` (+ `-wal`/`-shm`): Local Temporal `start-dev` SQLite database (`30d` namespace retention).
  - `runs-ledger.db` (+ `-wal`/`-shm`): Permanent schema-owned SQLite/`FTS5` ledger (`< 50 MiB/yr`, retained indefinitely across Temporal SQLite upgrades).
  - `mirrors/<owner>__<repo>.git` & `mirrors/_submodules/<hash>.git`: Bare git mirrors + cached `.gitmodules` submodule mirrors streamed into guest `/workspace/<repo-name>` (zero host `git worktree`s, zero VirtioFS build mounts).
  - `runs/<ulid>/` (`<= 10 GiB` aggregate ceiling, pruned daily oldest-first): `manifest.json`, `proposal.json`, `hooks.ndjson`, and `transcript.ndjson.zst` / `check.log.zst` retained **`30 days`**; `workspace-<repo>.bundle`, `wip.patch`, and `artifacts/*` screenshots pruned **`7 days`** after landing to GitHub (kept **`30 days`** if unlanded/failed).
  - `backups/<YYYY-MM-DD>/`: Automated daily `VACUUM INTO` hot snapshots of `temporal.db` and `runs-ledger.db` plus copies of `host.toml` and `projects.toml` (`14` daily + `4` weekly retained).
- **`~/Library/Caches/tsf/`** (`0700`, excluded from Time Machine backups via `tmutil addexclusion`):
  - `active-runs/<ulid>/` (`0700`): Ephemeral `StageRunnerHome` credentials (`home/`) and `lease.json` (`pgid`, `boot_session_uuid`, `pbi_start_tvsec`, `runner_kind`, `runner_id`), wiped immediately upon **Run** exit or orphan reap.
  - `runner-caches/{cargo,sccache,zig,gomod,pnpm,npm,uv,swiftpm,bundler}/` (`<= 40 GiB` aggregate ceiling, pruned under the daily P4 `active_linux_leases == 0` maintenance barrier; **never** shares mutable Cargo `target/` or Xcode `DerivedData`). Guarded by an **`80 GiB` free-SSD `statvfs` floor** refusing new **Runs** (`RunnerFault:DiskFloorRefused`) before disk exhaustion.

#### `host.toml` Schema (`~/Library/Application Support/tsf/host.toml`)

```toml
version = 1

[temporal]
profile = "factory"                          # ~/.config/temporalio/temporal.toml [profile.factory] (127.0.0.1:7333, namespace = "factory")

[ingress]
webhook_bind = "0.0.0.0:7335"                # SWAG proxy_pass -> http://192.168.101.201:7335/webhooks/github
ui_bind = "0.0.0.0:7334"                     # Isolated from SWAG; ConnectInfo subnet-gated
trusted_webhook_proxies = ["127.0.0.1", "192.168.101.240"]
ui_allowed_cidrs = ["127.0.0.0/8", "192.168.3.0/24", "192.168.101.0/24"]

[capacity]
total_ram_gib = 128
host_reserve_gib = 32
linux_pool_gib = 48
macos_slot_gib = 24
macos_slots = 1                              # 1..=2 (Apple Virtualization.framework hard ceiling = 2)
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 40
run_archive_ceiling_gib = 10
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 2
reserve_pct_agy_gemini = 15                  # Preserves interactive terminal headroom on gemini-{5h,weekly}
reserve_pct_claude_max = 0
reserve_pct_agy_3p = 0

[signing]
committer_name = "Michael Jones"
committer_email = "25686778+mikeacjones@users.noreply.github.com"
ssh_signing_keychain_account = "github-ssh-signing-ed25519"
codesign_cert_sha1 = "<40-HEX-SHA1>"

[github.apps.mikeacjones]                    # Private "Only on this account" App on personal GitHub Pro
app_slug = "tsf-factory"
app_id = 0
installation_id = 0
private_key_keychain_account = "github-app-pem-mikeacjones"
webhook_secret_keychain_account = "github-webhook-secret-mikeacjones"

# Added in Phase 2D when onboarding temporal-sa/* (org-owned private "Only on this account" App):
# [github.apps.temporal-sa]
# app_slug = "tsf-factory-temporal-sa"
# app_id = ...
# installation_id = ...

[observability]
ops_repo = "mikeacjones/temporal-software-factory"
desktop_notifications = true                 # /opt/homebrew/bin/terminal-notifier on stop-the-factory faults
# otlp_endpoint = "http://127.0.0.1:4317"    # Opt-in Phase 2+ Arize Phoenix / Grafana otel-lgtm host export
```

#### `projects.toml` Schema (`~/Library/Application Support/tsf/projects.toml` — Never Agent-Editable)

```toml
version = 1

[[projects]]
project_id = "audiobookshelf-ios"
enabled = true
autonomy_mode = "human_merge"                # "human_merge" | "autonomous_squash"
max_timeout_minutes = 35                     # Hard ceiling <= 40 (inside 40m drain window & 1h agy OAuth TTL)
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"           # "intake" | "auto_ready" (downward-clamped by .tsf.toml)

[[projects.repos]]
owner = "mikeacjones"
name = "audiobookshelf-ios"
role = "primary"                             # "primary" | "companion_working" | "public_release"

[[projects.repos]]
owner = "mikeacjones"
name = "SpokenShelf"
role = "public_release"

[projects.public_sanitization]               # Required whenever a public_release repo is attached
include_paths = ["SpokenShelf/**", "SpokenShelfTests/**", "SpokenShelfUITests/**", "SpokenShelfWatch/**", "project.yml", "licenses/**"]
public_owned_paths = ["LICENSE", "README.md", "_config.yml", "changelog.md", "support.md", "privacy.md", "licenses.md", ".gitignore", ".github/ISSUE_TEMPLATE/**"]
forbidden_patterns = ["audiobookshelf-ios", ".tsf.toml", "tsf-factory", "AGENTS.md", "CLAUDE.md", "GLOSSARY.md", "docs/adr", ".claude", ".agents", "fastlane", "ci_scripts", "Co-authored-by:.*\\[bot\\]"]
public_pages_urls = ["https://mikeacjones.github.io/SpokenShelf/", "https://mikeacjones.github.io/SpokenShelf/changelog.html", "https://mikeacjones.github.io/SpokenShelf/privacy.html"]
ingest_public_issues = true
```

#### `.tsf.toml` v1 Schema (Working Repositories Only — `#[serde(deny_unknown_fields)]`, Exported via `tsf ctl schema`)

```toml
version = 1

[runner]
pool = "linux-standard"                      # "linux-standard" (8 GiB/4 vCPU) | "linux-heavy" (16 GiB/8 vCPU) | "macos-xcode" (24 GiB/6 vCPU)
timeout_minutes = 25                         # Clamped by projects.toml max_timeout_minutes (<= 40)
caches = ["zig"]                             # Subset of: cargo, sccache, zig, gomod, pnpm, npm, uv, swiftpm, bundler
task_pools = { scout = "linux-standard", explore = "linux-standard" }

[git]
base_branch = "main"
branch_prefix = "tsf/"

[preflight]                                  # Gate 0: failure => PolicyStop:CIRefused (action_required, 0 strikes)
require_bins = ["zig"]
commands = ["zig version"]

[[simulator.devices]]                        # Optional (macos-xcode only; supports unpaired watchOS + iOS)
name = "iPhone 17"
device_type = "com.apple.CoreSimulator.SimDeviceType.iPhone-17"
runtime = "com.apple.CoreSimulator.SimRuntime.iOS-27-2"
paired = false
boot = true

[[checks]]                                   # Ordered deterministic Check Brake steps (cannot be emptied to 0 by agent PRs)
name = "unit-and-integration"
tier = "hermetic"                            # "hermetic" | "host" | "simulator"
cmd = "zig build test --summary all"

[adversarial]                                # Phase 2+ Brake seam (mandatory for autonomous_squash)
enabled = true
test_globs = ["src/**/*test*.zig", "tests/**/*.zig"]
allow_untested_globs = ["docs/**", "README.md", "PARITY.md", "CHANGELOG.md", "changelog/**"]
probe = "autonomous_only"                    # "autonomous_only" | "always" | "never"

[evidence]
require_pr_screenshots_on_globs = ["**/*View.swift", "SpokenShelfUITests/**"]
max_screenshots = 5

[triage]
flaky_reruns = 1                             # 0 or 1 (Gate 4 fresh-Runner rerun cap)

[[climbs]]                                   # Phase 2+ declarative hill-climbing / Ratchet objectives (locked via ForbiddenPath during climb Runs)
name = "ga-sdk-parity"
metric_cmd = "scripts/parity-check.sh --json" # Emits {"score": <f64>, "unit": "<str>"}
direction = "maximize"                       # "maximize" | "minimize"
min_delta = 1.0
samples = 1                                  # 1..=5 (Check takes clean-room median)
target_score = 54.0
immutable_globs = ["scripts/parity-check*.sh", ".tsf.toml"]

[[schedules]]                                # Reconciled into Temporal Schedules; paused until schedules_enabled = true
name = "weekly-sdk-core-drift"
cron = "0 9 * * 1"
timezone = "America/New_York"
task = "scout"                               # "scout" | "explore" | "ratchet" | "retro"
climb = ""                                   # Required when task = "ratchet"
prompt_file = ".tsf/scouts/sdk-core-drift.md"
pool = "linux-standard"
ticket_policy = "intake"                     # Optional downward clamp ("intake" | "auto_ready")
allow_noop = true
```

---

### 1.5 Host-Brokered `rmcp 3.12.1` MCP Layer & Dual-CLI Harness Contract

#### Zero-Port Multiplexed `{docker,tart} exec -i` Transport (`tsf-mcp-relay`)

1. `ExecuteAgentRun` streams the static `tsf-mcp-relay` binary (`aarch64-unknown-linux-musl` or `aarch64-apple-darwin`) into `/usr/local/bin/tsf-mcp-relay` over `{docker,tart} exec -i` (never `docker cp` into `--tmpfs /tmp`) and launches one background pipe `{docker,tart} exec -i <runner> /usr/local/bin/tsf-mcp-relay serve /tmp/tsf-mcp.sock` (`0600` inside guest; emits `TSFMCP01` readiness magic).
2. Both CLIs invoke `tsf-mcp-relay connect /tmp/tsf-mcp.sock` as an eager turn-1 `stdio` MCP server (`claude --strict-mcp-config --mcp-config` with `"alwaysLoad": true`; `agy` `<workspace>/.agents/mcp_config.json` with `"tools": { "<tool>": { "eager": true, "background": "off" } }`, excluded via `.git/info/exclude` and wiped prior to `git bundle create`).
3. `tsf-mcp-relay` multiplexes concurrent CLI/subagent connections over `[stream_id: u32][kind: u8][len: u32]` frames into in-memory `tokio::io::DuplexStream`s served inside `ExecuteAgentRun` by **`rmcp 3.12.1`** (`MCP 2026-07-28` and `2025-11-25`, zero host TCP ports, zero mid-Run Temporal `#[update]` split-brain). All integer tool inputs use signed **`i64`** in `schemars 1.2.3` structs so `claude` emits zero `unknown format "uint64"` stderr warnings.

#### Five-Tool `rmcp` Schema & Rust-Enforced Role Read/Write Grant Matrix

| MCP Tool | Purpose & `i64`-Safe Input / Validation Contract | Allowed Tasks (Enforced in Rust by `HostMcpBroker`) |
| :--- | :--- | :--- |
| **`get_context`** (`readOnlyHint: true`) | `{ kind: "issue_comments" \| "pr_threads" \| "commits" \| "discoveries" \| "ci_health", filter?: "unresolved" \| "all", cursor?: i64, limit?: i64 }` → paginated Markdown/JSON slices keeping turn-0 prompt packets `<= 32 KiB`. | **All agent Tasks**, subject to the **Role Read-Grant Matrix** below: cold `Automated review` and Stage-2 `Adversarial verification` receive `PermissionDenied` on `discoveries`, `ci_health`, agent PR prose, and `prior_attempts`. |
| **`get_check_log`** (`readOnlyHint: true`) | `{ step?: String, regex?: String, start_line?: i64, max_lines?: i64 }` → bounded slices over `/run/context/raw/` failing `tsf/check` logs. | `Implement`, `Rework`, `Ratchet`/Hill-Climb, `Retro`. |
| **`record_discovery`** | `{ kind: "root_cause" \| "invariant" \| "repro_cmd" \| "dead_end", repo: String, paths: Vec<String>, symbol?: String, summary: String }` (`<= 1 KiB`) → immediately fsynced to `runs-ledger.db` `<project>/discoveries` + Temporal Heartbeat so insights survive timeouts. | `Implement`, `Rework`, `Explore`, `Scout`, `Ratchet`/Hill-Climb. (**Blocked** on `Automated review` and `Adversarial verification`.) |
| **`stage_artifact`** | `{ guest_path: String, alt: String }` → verifies PNG/WebP/SVG magic bytes and size (`<= 4 MiB`/file, `<= 16 MiB` and `<= max_screenshots` per **Run**), streams file out to host `runs/<ulid>/artifacts/<sha256>.<ext>`, and returns `![alt](tsf-artifact://<sha256>.<ext>)`. | `Implement`, `Rework`, `Public Release`. |
| **`submit_proposal`** | Synchronous pre-exit validation of tagged `RunProposal` (`--json-schema` retained as post-exit fallback if CLI exits without calling `submit_proposal`):<br>• `CodeChange { pr_title, summary_md, evidence_md, merge_danger_md, change_kind: "bugfix" \| "new_feature" \| "refactor" \| "chore", review_replies?: Vec<ThreadReply> }` — verifies non-empty clean git commits on modified `/workspace/<repo>` branches, exact match against `VerificationContract.expected_change_kind` (when a contract is bound), `must_touch_globs` & `must_not_modify_globs` invariance boundaries, `pr`-skill sections, `tsf-artifact://` refs, `.github/workflows/**` & `immutable_globs` boundaries;<br>• `NeedsClarification { question_md, options: Vec<String> }`;<br>• `ReviewVerdict { blocking: Vec<Finding>, judgement_calls: Vec<Finding> }` — verifies every `(repo, path, start_line, end_line)` anchor against `git diff --merge-base` (`Finding.suggestion` restricted strictly to exact committable replacement code lines or `null`, never prose);<br>• `AdversarialProbeResult { outcome: "survived" \| "counterexample_found", test_diff?: String, failing_step?: String, failure_excerpt?: String }`;<br>• `ExploreProposal { outcome: "ready_with_findings" \| "needs_clarification" \| "recommend_close", close_reason?: "not_a_bug" \| "duplicate" \| "out_of_scope", findings_md, repro_cmd?: String, contract?: VerificationContract }` (`contract` required when `outcome == "ready_with_findings"`, where `VerificationContract { expected_change_kind, verifications: Vec<ContractCheck>, must_touch_globs: Vec<String>, must_not_modify_globs: Vec<String>, behavioral_criteria: Vec<String> }`);<br>• `DecomposePlan { children: Vec<ChildSpec> }` (`1..=25` nodes, pure-Rust DAG cycle check, mandatory `contract: VerificationContract` on every `ChildSpec`);<br>• `ClimbOutcome { status: "candidate" \| "noop", hypothesis: String, reason?: String }` (+ `CodeChange` fields when `"candidate"`);<br>• `ScoutReport { status: "noop" \| "propose_tickets", reason?: String, tickets?: Vec<ProposedTicket>, next_cursor_json?: String }` (`<= 3` tickets, mandatory `dedupe_key` and `contract: VerificationContract`);<br>• `InceptionSlugs { candidates: [SlugOption; 3], summary_md }` / `WayfinderTurn { action: "ask_round" \| "resolve_ticket", markdown_body, new_tickets?: Vec<ChildSpec> }`. | Role-locked: each **Task** accepts strictly its corresponding `RunProposal` variant(s) and returns actionable validation errors live in-turn so the agent self-corrects before exiting. |

#### Role Read-Grant Matrix (**Evidence Blackboard** & Cold **Brake** Isolation)

| Task Role | Ticket Spec & Repo Docs | Agent PR Prose & `prior_attempts.md` | `<project>/discoveries` (`<= 8 KiB`) | `<project>/ci-health` (`30d` rollups) | May Call `record_discovery`? |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **`Automated review`** & **Stage-2 `Adversarial verification`** | Read | **FORBIDDEN** | **FORBIDDEN** | **FORBIDDEN** | No |
| **`Implement`**, **`Rework`** | Read | Read (`Rework` gets `<= 3` rollups) | Read | Hidden | Yes |
| **`Explore`**, **`Decompose`**, **`Wayfinder`** | Read | N/A | Read | Hidden | `Explore` only |
| **`Scout`**, **`Ratchet` (`[[climbs]]`)**, **`Retro`** | Read | Read (`Ratchet`/`Retro`) | Read | Read | `Scout` & `Ratchet` |

#### Dual-CLI Invocation, Routing Tiers, Deadline Yield & Six Wire Invariants

- **Exact CLI Invocations (`tsf-adapters::harness::Harness`)**:
  - **`agy` (`v1.5.25+`)**: `agy --output-format stream-json --dangerously-skip-permissions --print-timeout <budget_s> --log-file /run/agy-cli.log --model <model> --effort high --settings '{"artifactReviewPolicy":"always-proceed","useG1Credits":false,"showTips":false,"showFeedbackSurvey":false}' --json-schema <schema_path> -p=<prompt>` with `AGY_CLI_AUTO_COMPACT_OVERRIDE=400K`, `AGY_CLI_DISABLE_AUTO_UPDATE=true`, `DBUS_SESSION_BUS_ADDRESS` unset, empty `~/.gemini/config/mcp_config.json`, and `<workspace>/.agents/{mcp_config.json,hooks.json}` (`SessionStart`, `PreInvocation`, `Stop` → `/run/hooks.ndjson`). **Critical**: `-p=<prompt>` (`-p <prompt>`) must always bind its prompt value directly; `agy` parses `-p` as a string option and exits `2` if another flag follows bare `-p`.
  - **`claude` (`v2.1.337+`)**: `claude -p --verbose --output-format stream-json --include-hook-events --forward-subagent-text --dangerously-skip-permissions --permission-prompts none --setting-sources user,project,local --model <model> --effort high --autocompact 400000 --append-system-prompt-file /run/system.md --strict-mcp-config --mcp-config /run/mcp.json --settings /run/settings.json --exclude-dynamic-system-prompt-sections --json-schema <json> < repeated --plugin-dir <staged_plugin> > <prompt>` with `CLAUDE_CODE_OAUTH_TOKEN`, `CLAUDE_CODE_PRINT_BG_WAIT_CEILING_MS=15000`, `BASH_MAX_TIMEOUT_MS=300000`, `DISABLE_AUTOUPDATER=1`, and `CLAUDE_CODE_ENABLE_TELEMETRY` **unset** (never `--bare`, never `CLAUDE_CODE_DISABLE_1M_CONTEXT=1`).
- **Gemini-First `--effort high` Capability Tiers & Cross-Family Cold Brakes**:
  - **`standard`**: `agy gemini-4-neon-high` → `claude opus` → `agy claude-opus-5-5-high` (all `--effort high`; `15%` reserve on `agy:gemini`, `0%` on `claude:max` and `agy:3p`).
  - **`heavy`**: `agy gemini-4-carbon-high` → `claude fable` → `claude opus` → `agy claude-opus-5-5-high` (all `--effort high`).
  - **`cross-family-brake`** (`Automated review` & Stage-2 `Adversarial verification`): `claude opus` (or `claude fable` when reviewing `heavy`-origin code) when coded by Gemini, and `agy gemini-4-carbon-high` when coded by a Claude fallback (all `--effort high`).
- **Two-Stage Deadline Yield & Atomic Two-Activity Persistence**:
  - Hooks inspect `TSF_RUN_DEADLINE_EPOCH`: at `T - 3m`, `PreToolUse` / `PreInvocation` injects a wrap-up notice instructing immediate `record_discovery` + `submit_proposal`; at `T - 30s`, `agy` `PreInvocation` returns `{"decision":"terminate"}`; at `T`, host sends `SIGINT` (`10s` grace) before `SIGTERM`.
  - `ExecuteAgentRun` (`maximum_attempts = 1`, `15s` heartbeat / `60s` timeout) atomically fsyncs `transcript.ndjson`, `hooks.ndjson`, `proposal.json`, `workspace-<repo>.bundle`, and `manifest.json` on the host before destroying the **Runner**, returning `Ok(RunActivityOutcome)`. Retryable `PublishRunEffects` on `orchestrator` then signs commits in memory (`SshSig::sign` + `git hash-object`), pushes branches, uploads `_tsf-artifacts/pr-<m>`, rewrites `tsf-artifact://` URLs, updates `runs-ledger.db`, and performs idempotent GitHub API updates.
- **Six Golden-Tested Wire Invariants (`tsf doctor --verify-contracts`)**:
  1. Optional `claude` `system/init` `mcp_server_errors` / `plugin_errors` arrays (non-empty → `RunnerFault:ContractParseFailed`).
  2. `claude` synthetic `StructuredOutput` tool call with polymorphic `Box<serde_json::value::RawValue>` `PostToolUse.tool_response`.
  3. `claude` `rate_limit_event` classification strictly on `rate_limit_info.status == "rejected"` (ignoring `overageStatus: "rejected"` when `status == "allowed"` on Max plans without pay-per-token overage enabled).
  4. `claude` `SIGINT` exit-`0` `terminal_reason: "aborted_tools"` mapped to `TaskFailure:TimeoutExceeded` when `deadline_exceeded == true`.
  5. `agy` terminal `step_type: "finish"`, `hooks.ndjson` `TERMINAL_CUSTOM_HOOK` exit-`0`, and `--print-timeout` exit-`3` `finished_reason: "print_timeout"` envelopes.
  6. `agy` `init.tools` omits `mcp_tsf_*` entries even when `<workspace>/.agents/mcp_config.json` `"eager": true` MCP tools are active on turn 1 (verify MCP liveness via `HostMcpBroker` handshake rather than `agy` `init.tools`).

---

### 1.6 SQLite `runs-ledger.db` (`FTS5`) Schema & Temporal Search Attributes

#### Custom Temporal Search Attributes (`factory` Namespace)

Registered idempotently by `tsf auth bootstrap` / `tsf worker` startup alongside Server `1.32.2`'s built-in `TemporalWorkerDeploymentVersion` and `TemporalUsedWorkerDeploymentVersions`:
- `TsfProject` (`Keyword`), `TsfRepo` (`Keyword`), `TsfWorkItem` (`Keyword`), `TsfTask` (`Keyword`), `TsfHarness` (`Keyword`), `TsfFailureBucket` (`Keyword`), `TsfFaultCode` (`Keyword`).

#### `runs-ledger.db` Relational & `FTS5` Tables (`rusqlite` `bundled`, `PRAGMA journal_mode = WAL`)

| Table | Primary / Unique Keys | Columns & Purpose |
| :--- | :--- | :--- |
| **`runs`** | `PRIMARY KEY (run_ulid)` | `workitem_id`, `project_id`, `repo`, `task`, `tier`, `runner_pool`, `harness`, `model`, `effort`, `epoch_id`, `base_sha`, `head_sha`, `failure_bucket`, `fault_code`, `failure_sig_hash`, `duration_ms`, `turns`, `input_tokens`, `output_tokens`, `cache_read_tokens`, `thinking_tokens`, `landed_at_ms`, `archive_pruned_stage`, `started_at_ms`, `finished_at_ms`. Covers every agent **Run** and deterministic `Check` / Stage-1 `Adversarial` **Run**. |
| **`runs_fts`** | `USING fts5(run_ulid UNINDEXED, project_id, repo, task, summary_text, findings_text, check_excerpt, tool_signatures)` | Bounded to **`<= 64 KiB` per Run** (excludes raw file-read transcripts) for sub-10ms `tsf ctl runs search` and lexical duplicate checks. |
| **`quota_snapshots`** | `PRIMARY KEY (snapshot_id)` | `captured_at_ms`, `pool` (`agy:gemini-5h`, `agy:gemini-weekly`, `agy:3p-5h`, `agy:3p-weekly`, `claude:max`), `remaining_fraction`, `resets_at_ms`, `source_run_ulid`. |
| **`base_check_cache`** | `PRIMARY KEY (repo, base_sha, check_config_sha)` | `passed` (`INTEGER`), `failing_step`, `failure_sig_hash`, `run_ulid`, `recorded_at_ms` — ensures Gate-5 `BaseBranchBroken` checks run at most once per base commit across all **Work items**. |
| **`climb_score_cache`** | `PRIMARY KEY (repo, sha, climb_name, check_config_sha)` | `median_score` (`REAL`), `samples_json`, `unit`, `run_ulid`, `recorded_at_ms` — caches clean-room `metric_cmd` measurements for `[[climbs]]`. |
| **`events`** | `PRIMARY KEY (cursor_id AUTOINCREMENT)` | `project_id`, `channel_path` (`<project>/{tickets,prs,schedules,climbs,blackboard}`, `inception/`, `ops/`), `thread_id`, `workitem_id`, `run_ulid`, `block_schema` (`check-failure@1`, `review-finding@1`, `adversarial-proof@1`, `climb-result@1`, `discovery@1`, `flake-sighting@1`, `inception-options@1`, `release-gate@1`, `ops-fault@1`), `actionable` (`INTEGER`), `prompt_rev`, `issue_body_sha256`, `payload_json`, `created_at_ms` — powers **Operator console** monotonic cursor long-polling (`GET /api/v1/events?after=<cursor>`). |
| **`ui_inbox_state`** | `PRIMARY KEY (thread_id)` | `unread_from_cursor`, `is_unread`, `snoozed_until_ms`, `last_reply_cursor`, `updated_at_ms` — backs **Operator console** Attention Inbox `→`/`←` triage and early-wake snooze. |
| **`discoveries`** | `UNIQUE (project_id, kind, anchor_hash)` | `discovery_id`, `project_id`, `repo`, `kind` (`root_cause`, `invariant`, `repro_cmd`, `dead_end`), `paths_json`, `symbol`, `summary`, `status` (`active` \| `stale` \| `expired`), `source_run_ulid`, `created_at_ms`, `expires_at_ms` (`+30d`) — `<project>/discoveries` **Evidence blackboard** stream (`<= 20` active / `<= 8 KiB` injected, auto-marked `stale` when `base_branch` commits touch `paths_json`). |
| **`ci_health`** | `PRIMARY KEY (sighting_id AUTOINCREMENT)` | `project_id`, `repo`, `step_name`, `event_kind` (`pass` \| `flake` \| `fail` \| `refused`), `duration_ms`, `failure_sig_hash`, `fault_code`, `run_ulid`, `recorded_at_ms` — rolling `30d` `<project>/ci-health` stream for `Scout`, `Ratchet`, `Retro`, **Operator console**, and Rung 1–3 readiness queries. |
| **`scout_cursors`** | `PRIMARY KEY (project_id, schedule_name)` | `cursor_json`, `last_run_ulid`, `last_outcome` (`noop` \| `tickets_filed`), `updated_at_ms`. |
| **`ticket_dedupe`** | `UNIQUE (project_id, source_kind, dedupe_key)` | `issue_number`, `issue_state` (`open` \| `completed` \| `tombstoned_not_planned`), `evidence_sha256`, `last_supplemented_at_ms`, `created_at_ms` — Layer-1 duplicate-filing barrier across `Scout` and public `SpokenShelf` intake (`<= 1` supplemental comment per `7d`). |
| **`webhook_deliveries`** | `PRIMARY KEY (delivery_guid)` | `owner_app`, `event_type`, `repo`, `received_at_ms`, `dispatched_workflow_id` — deduplicates live `:7335` deliveries against 3-minute `GET /app/hook/deliveries` replay and `:7334` **Operator console** write-through echoes (`7d` TTL). |
| **`project_rollups`** | `PRIMARY KEY (project_id)` | `merged_delivery_prs`, `retro_watermark_pr_count`, `last_post_merge_break_at_ms`, `last_human_revert_at_ms`, `rolling_outcomes_json` — drives `1-in-10` `Retro` triggers, the 3 `autonomous_squash` auto-demotion circuit-breakers, and `tsf ctl project readiness`. |

---

## Part 2 — Complete Task, Trigger, Brake & Failure-Taxonomy Matrix

### 2.1 Factory Task Reference (All Five `/software-factory` Questions Answered)

#### Shared Mutual-Exclusion Invariant Across All Work-Item Tasks
- Factory delivery branches follow `tsf/issue-<n>-<slug>` and PR descriptions embed `<!-- tsf-workitem: issue/<n> -->` (`Closes #<n>`). `tsf ingress` routes **every** issue, PR, review (`pull_request_review.submitted`, coalescing inline comments by `review.id` and ignoring standalone `pull_request_review_comment.created`), comment (`/tsf ...`), and Check Run (`rerequested`) event for that ticket and its PR(s) into the **single** `workitem/<owner>/<primary>/issue/<n>` workflow (`workitem/<owner>/<repo>/pr/<m>` exists strictly for standalone ticketless human PRs).
- A **Work item** runs at most **one** active child `run/<ulid>` at a time, buffers concurrent **Triggers** in its deterministic mailbox, cancels superseded-SHA `Check` / Stage-1 `Adversarial` **Runs** immediately, and guards `PublishRunEffects` git pushes with the expected parent tip SHA (`--force-with-lease` allowed solely on pre-review base rebase) so direct human commits are never clobbered and instead re-enter cleanly at `Check`.

---

#### Phase 1 Tasks ( Plus Greenfield Repository Inception )

##### 1. `Implement` (`standard` `--effort high`, P3 lease)
1. **What triggers it?** Adding `tsf:ready` to an open ticket (`issues.labeled`, `issues.opened` / `reopened` with `tsf:ready`) when open `blocked_by == 0`, or reverse-dependency wakeup on `issues.closed` of a blocker `B` (`GET /repos/{owner}/{repo}/issues/{B}/dependencies/blocking`: auto-starts `tsf:ready` dependents whose open blockers reach `0` when `B` closed as `completed`, and escalates `needs-human` if `B` closed as `not_planned` or `duplicate`). **Phase 2B+ Pre-Code Contract Gate ([ADR 0013](../adr/0013-per-workitem-verification-contracts-and-base-anchored-brakes.md))**: Before starting `Implement`, `WorkItemWorkflow` parses the ticket (after stripping any `<untrusted_public_issue>` spans) for a trusted JSON **`Verification contract`** (`<!-- tsf-verification-contract ... -->`); if absent on a human-filed prose ticket, it runs a fast read-only **`Explore`** contract-synthesis **Run** at `base_sha` first to stamp the immutable contract (or halt at `PolicyStop:NeedsClarification` before spending coding tokens) and locks `(issue_body_sha256, contract_sha256)` for the epoch.
2. **What does it do, and which services does it read and write?**
   - **Reads**: Clean guest-local `/workspace/<repo>` checkout(s) (`primary` + any `companion_working` repos at `base_branch`, never `public_release`), `/run/context/workitem.md` (ticket spec + locked **`Verification contract`** + human comments, bot status stripped), repo standards (`AGENTS.md`, `GLOSSARY.md`, `docs/adr/`, `.tsf.toml`), `<project>/discoveries` (`<= 8 KiB`), and staged skills (`MobileBuildMCP`/`AXe` + booted `[[simulator.devices]]` on `macos-xcode`).
   - **Does**: Implements and verifies changes locally inside the disposable **Runner** (permitted to add `.tsf.toml` checks alongside code, while existing `base_sha` gates remain enforced as an immutable floor; `.github/workflows/**` and `contract.must_not_modify_globs` remain locked via `ForbiddenPath`) and calls `submit_proposal(CodeChange)` matching `contract.expected_change_kind` and `contract.must_touch_globs` (+ optional `record_discovery` and `stage_artifact` screenshots) or `submit_proposal(NeedsClarification)` on an unresolvable spec contradiction.
   - **Writes** (solely via retryable `PublishRunEffects`): Strips ephemeral `.agents/{mcp_config.json,hooks.json}`, verifies `contract.must_touch_globs` / `contract.must_not_modify_globs`, signs commits in memory (`Verified` as `mikeacjones`), pushes `tsf/issue-<n>-<slug>`, uploads `_tsf-artifacts/pr-<m>` screenshots and rewrites `tsf-artifact://` links, opens silent **Draft PR(s)** (`draft: true`, `requested_reviewers: []`) on modified working repos, appends typed event/discovery rows to `runs-ledger.db`, and updates the single pinned status comment in **Ticket tracker** / **Git host**.
3. **What does it trigger next?** On `CodeChange`: fresh-**Runner** **`Check`** (`tsf/check`). On `NeedsClarification`: halts with `needs-human` (`@mikeacjones`) stamped with `(prompt_rev, issue_body_sha256)`.
4. **Where does a human re-enter?** Replying to `NeedsClarification`, editing the ticket/contract + `/tsf retry` or re-applying `tsf:ready`, or `/tsf pause`.
5. **What stops two Runs doing the same work?** Single `workitem/<owner>/<primary>/issue/<n>` serialization + P3 capacity lease + idempotent `run/<ulid>` `PublishRunEffects` keys.

##### 2. `Check` (Deterministic **Brake** `tsf/check`, P1 **Runner** lease, `0` CLI quota slots)
1. **What triggers it?** Landed `Implement` / `Rework` / `Ratchet` / `Retro` commit on a factory PR; `pull_request` (`opened`, `synchronize`, `reopened`) on standalone human `pr-review` PRs or human pushes to a factory branch; post-merge `base_branch` push; or `check_run.rerequested` / `check_suite.rerequested` / `/tsf retry`.
2. **What does it do, and which services does it read and write?**
   - **Reads**: Clean-room `/workspace/<repo>` checkout at exact `head_sha` (zero state carried from the coding **Runner**), **`base_sha`'s `.tsf.toml` policy floor** unioned with strictly additive `head_sha` `[[checks]]` ([ADR 0013](../adr/0013-per-workitem-verification-contracts-and-base-anchored-brakes.md)), and the **Work item**'s locked **`Verification contract`** (`verifications`).
   - **Does**: Executes Gate-0 environment/toolchain/Simulator preflight (Simulator ad-hoc signing enabled by default so Keychain XCTests never fail with `-34018`; zero paid Apple Developer certs inside **Runners**), flags any relaxation/removal of `base_sha` `.tsf.toml` gates (`PolicyStop:ForbiddenPath` under `autonomous_squash`; `force_human_merge = true` escalation under `human_merge`), runs ordered `[[checks]]` **followed by every executable `ContractCheck` in the Work item's `Verification contract`** (requiring interactive `tier = "simulator"` `XCUITest`/`AXe` or headless Playwright post-action state assertions whenever UI globs in `[evidence].require_pr_screenshots_on_globs` are touched), emits single-line greppable `ERROR <file>:<line>` failure summaries ahead of raw logs, and measures clean-room `metric_cmd` median when evaluating a hill-climbing PR.
   - **Writes**: Publishes `tsf/check` **GitHub Check Run** via `tsf-factory[bot]` (creating a fresh Check Run on `rerequested`), writes `runs/<ulid>/check.log.zst`, updates `runs-ledger.db` (`runs`, `base_check_cache`, `climb_score_cache`, `ci_health`, `check-failure@1` / `flake-sighting@1` events), and edits the pinned status comment quietly.
3. **What does it trigger next?** On `success`: **`Adversarial verification`** (when `.tsf.toml` `[adversarial].enabled = true`) or directly cold **`Automated review`** (`delivery` PRs, and non-Draft or `tsf:review` human `pr-review` PRs). On failure: enters the **6-gate deterministic pre-fix failure triage** (§2.3), waking **`Rework`** strictly when all 6 gates confirm a real, reproducible, newly introduced, non-duplicate code failure.
4. **Where does a human re-enter?** Clicking **Re-run** in GitHub Checks, pushing a commit directly, or resolving a loud `needs-human` + `tsf:fault` escalation (`CIRefused`, `BaseBranchBroken`, `DuplicateFailureSignature`, `ReworkCapReached`).
5. **What stops two Runs doing the same work?** Parent **Work item** serialization + immediate server-initiated cancellation of queued/in-flight `Check` **Runs** whenever a newer `synchronize` `head_sha` arrives (`< 700ms`, even during `40m` worker drain).

##### 3. `Automated review` (Stateless Cold **Brake** `tsf/automated-review`, `cross-family-brake` `--effort high`, P2 lease)
1. **What triggers it?** Passing `tsf/check` (and `tsf/adversarial-verify` when enabled) on the latest `head_sha` of a `delivery` / `climb` / `retro` PR; passing `tsf/check` on a non-Draft standalone human `pr-review` PR (`pull_request.ready_for_review` or non-Draft `opened`/`synchronize`); or `tsf:review` / `/tsf review`.
2. **What does it do, and which services does it read and write?**
   - **Reads (strict stateless cold barrier enforced in Rust)**: `/workspace/<repo>` at `head_sha` + `git diff --merge-base <base_sha>..<head_sha>` (highlighting any `.tsf.toml` diff), originating ticket spec + **human-authored** clarifications, and repository standards (`AGENTS.md`, `GLOSSARY.md`, `docs/adr/`, `CONTRIBUTING.md`). **Physically barred** from reading agent PR descriptions, `ImplementProposal` rationales, `prior_attempts.md`, prior review rounds, or `<project>/discoveries` / `<project>/ci-health`.
   - **Does**: Evaluates the diff cold across **`Spec`** and **`Standards` + Correctness/Security/Test-Integrity** (discarding any dirty working-tree edits on exit) and calls `submit_proposal(ReviewVerdict)` separating `blocking` defects from non-blocking `judgement_call`s.
   - **Writes**: Publishes `tsf/automated-review` **GitHub Check Run** (`success` if `blocking.is_empty()`, `failure` otherwise), posts a GitHub PR review with `event: "COMMENT"` carrying inline anchored threads (never sticky bot `REQUEST_CHANGES`), records `review-finding@1` events in `runs-ledger.db`, and when **all** required automated **Brakes** pass on a Draft PR:
     - In `human_merge` mode (and all `Retro` PRs): executes GraphQL `markPullRequestReadyForReview` **before** REST `POST .../requested_reviewers` (`["mikeacjones"]`) so GitHub sends exactly one review-request notification, starting the 8-waking-hour quiet-hours-aware stall timer.
     - In `autonomous_squash` mode: executes GraphQL `markPullRequestReadyForReview` (zero `requested_reviewers` spam) followed immediately by synchronous `PUT /repos/{owner}/{repo}/pulls/{pull_number}/merge` (`merge_method: "squash"`, `sha: head_sha`).
3. **What does it trigger next?** On `delivery` PRs: `blocking > 0` wakes **`Rework`** (`+1` epoch strike); `blocking == 0` hands off to Human PR Review (or completes squash-merge under `autonomous_squash`). On standalone human `pr-review` PRs: report-only stop (never wakes `Rework` unless `/tsf rework` is posted).
4. **Where does a human re-enter?** Approving/merging the PR, submitting `changes_requested` / `/tsf rework [note]`, or issuing `/tsf skip-review <reason>` (`conclusion: neutral` on `human_merge` **Projects**).
5. **What stops two Runs doing the same work?** Parent **Work item** serialization keyed to `(pr_number, head_sha)`—never re-reviewing an already-reviewed `head_sha` unless `/tsf review` or `check_run.rerequested` is issued.

##### 4. `Rework` (`standard` `--effort high`, P2 lease)
1. **What triggers it?** A `tsf/check` failure surviving all 6 pre-fix triage gates (`TaskFailure:CheckFailed`), a `tsf/adversarial-verify` failure (`TaskFailure:AdversarialFailed`), a cold `tsf/automated-review` failure (`TaskFailure:ReviewChangesRequested`), a human `pull_request_review.submitted` (`changes_requested`) or `/tsf rework [note]` from `mikeacjones`, or a pre-merge base-branch conflict (`mergeable == false`, capped at `1` automated conflict-resolution **Run**).
2. **What does it do, and which services does it read and write?**
   - **Reads**: Current PR branch `HEAD` (`/workspace/<repo>`), ticket spec, bounded `prior_attempts.md` (`<= 3` rollups), `<project>/discoveries` (`<= 8 KiB`), and **strictly the active failure packet** (failing check logs via `get_check_log`, `Red-on-Base` / Stage-2 counterexample diff, `blocking` review threads, coalesced human review comments + `diff_hunk`s, or base merge conflict state).
   - **Does**: Fixes strictly what the failing **Brake** or human review named (escalating via `NeedsClarification` if a merge conflict or human request is semantically ambiguous) and calls `submit_proposal(CodeChange)`.
   - **Writes** (via `PublishRunEffects`): Verifies expected parent branch SHA, authors & SSH-signs an **append-only commit** on the PR branch (preserving per-round diff history; `--force-with-lease` allowed solely on pre-review base rebase), updates `_tsf-artifacts/pr-<m>` screenshots if UI changed, posts optional thread replies, updates `runs-ledger.db`, and edits the pinned status comment.
3. **What does it trigger next?** Fresh-**Runner** **`Check`** (`tsf/check`), re-entering the sequential **Brake** chain on the new `head_sha`.
4. **Where does a human re-enter?** On `PolicyStop:ReworkCapReached` (`rework_attempts_in_epoch == 3` → `needs-human`), on an ambiguous base conflict, or at any time by pushing a commit, submitting a review, or posting `/tsf rework` / `/tsf pause`.
5. **What stops two Runs doing the same work?** Single `workitem/...` parent serialization, expected-head-SHA push guard, and pure-policy epoch strike accounting.

##### 5. `Inception` (Zero-Repo Greenfield Bootstrap `workitem/inception/<ulid>`, `standard` `--effort high`, P3 lease)
1. **What triggers it?** Operator CLI `tsf ctl project new "<idea>" [--owner mikeacjones|temporal-sa] [--visibility private|public] [--yes]` (or Phase 2 **Operator console** `New Project` composer).
2. **What does it do, and which services does it read and write?**
   - **Reads**: Operator idea prompt + live GitHub repository-existence probes (`GET /repos/{owner}/{slug}`) across candidate slugs.
   - **Does & Writes (Two-Stage Bootstrap)**:
     - **Stage 1**: Runs a fast read-only agent **Run** proposing `3` available, collision-checked repository slugs (`InceptionSlugs`), pausing for operator pick (`1/2/3`, or auto-picking `#1` when `--yes` was passed).
     - **Stage 2 (`ProvisionRepository` on `orchestrator`)**: Invokes host `gh repo create <owner>/<slug>` (`--private` by default), initializes an empty/README- + `AGENTS.md`- + `.tsf.toml`-seeded `main` commit signed as `mikeacjones`, enforces `tsf-default-branch`, `tsf-immutable-tags`, and `PUT .../immutable-releases` (`tsf-factory[bot]` attaches automatically via `"All repositories"`), initializes the host bare mirror, registers the **Project** in `projects.toml` (`autonomy_mode = "human_merge"`), and opens Issue `#1` (`wayfinder:map`) with the operator's idea.
3. **What does it trigger next?** Completes `workitem/inception/<ulid>` (and in Phase 2B triggers Round 1 of **`Wayfinder`** on Issue `#1`).
4. **Where does a human re-enter?** Selecting one of the 3 proposed slugs (unless `--yes`) and driving Issue `#1`'s Wayfinder map.
5. **What stops two Runs doing the same work?** Unique `workitem/inception/<ulid>` workflow ID + atomic `projects.toml` `(owner, slug)` reservation lock before `gh repo create`.

---

#### Phase 2+ Tasks (Unlocked Per Project via `tsf ctl project readiness`)

##### 6. `Adversarial verification` (Two-Stage **Brake** `tsf/adversarial-verify`, P1 Stage 1 in `P2B` + P2 `cross-family-brake` Stage 2 in `P2D`)
1. **What triggers it?** Passing `tsf/check` on `head_sha` of any `delivery` / `climb` PR in a **Project** with **`base_sha`** `.tsf.toml` `[adversarial].enabled = true` (mandatory under `autonomous_squash`), or `/tsf verify` / `check_run.rerequested`.
2. **What does it do, and which services does it read and write?**
   - **Reads (strict cold barrier)**: Clean-room `/workspace/<repo>` at `head_sha` and `base_sha`, **`base_sha`-anchored** `.tsf.toml` `[adversarial]`, originating ticket spec + locked **`Verification contract`** (`expected_change_kind`, `verifications`, `behavioral_criteria`) + human clarifications (zero agent prose, zero `prior_attempts.md`, zero **Evidence blackboard** access).
   - **Does**:
     - **Stage 1 (`0` LLM tokens, P1 **Runner**, active from `P2B`)**: Rejects deleted assertions (`assert*`, `#expect`, `XCTAssert*`, `testing.expect*`), reduced executed test count without human waiver, or newly added skips (`#[ignore]`, `.skip`, `XCTSkip`, `error.SkipZigTest`). Executes any `VerificationContract` check marked `expect_fail_on_base = true` on `base_sha` (requiring failure on `base_sha` and pass on `head_sha`). Unless all modified paths match `base_sha` `allow_untested_globs`, transplants **only** `test_globs` diffs from `head_sha` onto `base_sha` and evaluates strictly against `contract.expected_change_kind`: `bugfix` diffs must compile and fail at test runtime on `base_sha` while passing on `head_sha`; `new_feature` diffs must fail on `base_sha` (`red_missing_symbol` or runtime) **and** run `>= 1` net-new passing test on `head_sha`.
     - **Stage 2 (Cross-family `--effort high` cold probe, P2 lease, run when `probe == "always"` or `probe == "autonomous_only"` under `autonomous_squash`)**: Evaluates every positive and negative clause of `contract.behavioral_criteria` inside a disposable **Runner** and attempts to author a spec-valid counterexample test—or, whenever modified paths touch UI globs, interactively drives the live built app via read-only Simulator (`MobileBuildMCP` / `AXe`) or headless Playwright tools to uncover display-only UI stubs, unwired handlers, or runtime errors (`AdversarialProbeResult`; probe edits are never committed to the PR branch).
   - **Writes**: Publishes `tsf/adversarial-verify` **GitHub Check Run**, appends `adversarial-proof@1` events to `runs-ledger.db`, and updates the pinned status comment quietly.
3. **What does it trigger next?** On `success`: cold **`Automated review`**. On `failure`: wakes **`Rework`** (`+1` epoch strike) with the `Red-on-Base` or Stage-2 counterexample diff + failure output.
4. **Where does a human re-enter?** Resolving `PolicyStop:ReworkCapReached`, pushing a stronger test commit, or posting `/tsf skip-verify <reason>` (`conclusion: neutral`, permitted strictly in `human_merge` mode).
5. **What stops two Runs doing the same work?** Parent **Work item** serialization keyed to `(pr_number, head_sha)` + superseded-SHA cancellation.

##### 7. `Scout` (Scheduled Upstream Drift & Feature Ideation, `standard` `--effort high`, P4 lease)
1. **What triggers it?** Temporal Schedule `tsf-sched/<project>/<repo>/<name>` (`WorkflowService` `catchup_window = 2h`, `ScheduleOverlapPolicy::Skip`, `15m` jitter, `paused = !projects.toml.schedules_enabled`) firing `sched/<project>/<name>` → `run/<ulid>`, or `tsf ctl schedule trigger <project> <name>`.
2. **What does it do, and which services does it read and write?**
   - **Reads**: `/workspace/<repo>` at `base_branch`, `.tsf/scouts/<prompt>.md`, `scout_cursors.cursor_json`, `<project>/discoveries` + `<project>/ci-health`, open/recent ticket summaries (`<= 32 KiB`), and public upstream sources over internet egress (`advplyr/audiobookshelf` releases/commits, `temporalio/sdk-core` tags/docs, etc.).
   - **Does**: Evaluates upstream drift or concrete bug/feature leads and calls `submit_proposal(ScoutReport::NoOp)` or `ScoutReport::ProposeTickets` (`<= 3` tickets, each with a stable `dedupe_key` and a complete `VerificationContract`).
   - **Writes** (via `PublishRunEffects`): Updates `scout_cursors`; writes **zero** GitHub activity on `NoOp`; otherwise passes each ticket through 2-layer `ticket_dedupe` (§2.2) and creates non-duplicate issues stamped with `<!-- tsf-verification-contract ... -->` in `primary` labelled `tsf:intake` or `tsf:ready` per downward-clamped `scheduled_ticket_policy`.
3. **What does it trigger next?** `NoOp` or `tsf:intake` triggers nothing further; `tsf:ready` wakes `workitem/<owner>/<primary>/issue/<n>` → **`Implement`**.
4. **Where does a human re-enter?** Triaging `tsf:intake` tickets in GitHub or the **Operator console** (promoting to `tsf:ready` or closing as `not_planned`, which permanently tombstones `dedupe_key`).
5. **What stops two Runs doing the same work?** `ScheduleOverlapPolicy::Skip` + `projects.toml` `max_scheduled_runs_per_day` cap + 2-layer `ticket_dedupe`.

##### 8. `Explore` (Read-Only Triage, Reproduction & Pre-Code Contract Synthesis, `standard` `--effort high`, P3 lease)
1. **What triggers it?** Adding `tsf:explore`, `/tsf explore`, automatic intake triage on newly filed `tsf:intake` tickets (including `<untrusted_public_issue>` intakes from `SpokenShelf`), or automatic pre-code **`Verification contract`** synthesis when a human-filed `tsf:ready` ticket lacks `<!-- tsf-verification-contract ... -->`.
2. **What does it do, and which services does it read and write?**
   - **Reads**: `/workspace/<repo>` at `base_branch`, ticket body/comments (public text fenced inside `<untrusted_public_issue>` and never parsed for embedded contracts), repo docs, and `<project>/discoveries`.
   - **Does**: Traces symbols or runs a read-only reproduction inside a disposable **Runner** (zero branch pushes) and calls `submit_proposal(ExploreProposal)` (`ready_with_findings` carrying a complete `VerificationContract`, `needs_clarification`, or `recommend_close`).
   - **Writes**: Posts structured findings + `<!-- tsf-verification-contract ... -->` JSON on the `primary` ticket, saves `record_discovery` notes, applies `needs-human` on clarification/close recommendations (**never** auto-closing human- or public-originated tickets), and proceeds directly to **`Implement`** when invoked as pre-code contract synthesis on an already-`tsf:ready` ticket (or promotes `tsf:intake` → `tsf:ready` automatically only when `projects.toml` sets `explore_auto_ready = true`, default `false`).
3. **What does it trigger next?** **`Implement`** if already `tsf:ready` or promoted to `tsf:ready`; otherwise parks quietly at `0` cost.
4. **Where does a human re-enter?** Promoting `tsf:intake` → `tsf:ready`, answering `needs_clarification`, editing the stamped contract, or closing a confirmed non-bug/duplicate.
5. **What stops two Runs doing the same work?** Single `workitem/<owner>/<primary>/issue/<n>` serialization + `(issue_number, issue_body_sha256)` idempotency check.

##### 9. `Decompose` (Spec-to-Sub-Issue DAG Planner, `heavy` `--effort high`, P3 lease)
1. **What triggers it?** Applying `tsf:decompose` or `/tsf decompose` to an approved spec ticket.
2. **What does it do, and which services does it read and write?**
   - **Reads**: `/workspace/<repo>` at `base_branch`, spec ticket + `GLOSSARY.md` + `docs/adr/`, `<project>/discoveries`, and existing sub-issues.
   - **Does**: Slices the spec into `1..=25` vertical child tickets with explicit semantic `blocked_by` edges and a mandatory per-ticket **`VerificationContract`** (explicit target filepaths/interfaces when downstream children depend on them, executable `verifications`, invariance globs, and balanced positive/negative `behavioral_criteria`), verified acyclic and contract-complete in `tsf-policy`.
   - **Writes** (paced for GitHub secondary rate limits in `PublishRunEffects`): Creates/reconciles child issues stamped with `<!-- tsf-decompose: parent=<n> node=<slug> -->` and `<!-- tsf-verification-contract ... -->`, links sub-issues via `POST .../issues/{parent}/sub_issues` (numeric database `issue.id`), wires native dependencies via `POST .../issues/{child}/dependencies/blocked_by` (`issue.id`), and applies `tsf:intake` (`human_merge`) or `tsf:ready` (`autonomous_squash`).
3. **What does it trigger next?** Under `autonomous_squash`, unblocked frontier children (`blocked_by == 0`) start **`Implement`** up to `max_concurrent_workitems = 2` and cascade via `issues.closed` reverse-dependency wakeups; under `human_merge`, waits for `/tsf approve-plan`.
4. **Where does a human re-enter?** Inspecting the GitHub Sub-issues / `blocked_by` graph (or **Operator console** DAG card) and running `/tsf approve-plan` (batch-promoting children to `tsf:ready`).
5. **What stops two Runs doing the same work?** Parent `workitem/.../issue/<parent>` serialization + `<!-- tsf-decompose: parent=<n> node=<slug> -->` idempotency markers + `max_concurrent_workitems = 2`.

##### 10. `Ratchet` / Hill-Climbing (`[[climbs]]`, `standard` `--effort high`, P4 scheduled / P3 manual lease)
1. **What triggers it?** Scheduled `tsf-sched/<project>/<repo>/<name>` (`task = "ratchet"`, `climb = "<name>"`) via `sched/<project>/<name>` → `run/<ulid>`, or `tsf:climb:<name>` on a ticket.
2. **What does it do, and which services does it read and write?**
   - **Reads**: `/workspace/<repo>` at `base_branch`, `.tsf.toml` `[[climbs]]`, cached `score(base_sha)` from `climb_score_cache`, and `<project>/discoveries` (prior `dead_end` hypotheses) + `<project>/ci-health`.
   - **Does**: Attempts one bounded migration step or optimization hypothesis without touching `.tsf.toml` `[[climbs]]`, `metric_cmd`, or `immutable_globs`, calling `submit_proposal(ClimbOutcome)` (`candidate` or `noop`).
   - **Writes**: `PublishRunEffects` enforces `immutable_globs` (`PolicyStop:ForbiddenPath`), pushes `tsf/climb-<name>-<ulid8>`, and opens `1` Draft PR. Clean-room `Check` runs all `[[checks]]` **and** measures `score(head_sha)` median across `samples`: if `[[checks]]` fails or gain `< min_delta` over `score(base_sha)`, closes/discards the unlanded branch (`NoOp`) and records a `dead_end` `discovery@1` (`hypothesis`, `base_score`, `candidate_score`).
3. **What does it trigger next?** Surviving candidates proceed through (`Adversarial verification`) → cold `Automated review` → human merge or `autonomous_squash`.
4. **Where does a human re-enter?** Authoring `[[climbs]]` / `immutable_globs` in `.tsf.toml`, reviewing PRs in `human_merge` mode, or inspecting `dead_end` plateaus in the **Operator console**.
5. **What stops two Runs doing the same work?** `ScheduleOverlapPolicy::Skip` + `ScheduledTriggerWorkflow` skipping launch whenever an open `tsf/climb-<name>-*` PR already exists.

##### 11. `Retro` (Recurring Defect-to-Check Retirement, `heavy` `--effort high`, P4 lease)
1. **What triggers it?** Every `10`th merged `delivery` PR on a **Project** (`project_rollups.merged_delivery_prs - retro_watermark_pr_count >= 10`) or a scheduled `.tsf.toml` `task = "retro"` entry.
2. **What does it do, and which services does it read and write?**
   - **Reads**: `/workspace/<repo>` at `base_branch`, trailing `runs-ledger.db` `review-finding@1` / `check-failure@1` / rework causes, `<project>/ci-health` `flake-sighting@1` clusters, `.tsf.toml`, and `AGENTS.md`.
   - **Does**: Retires any defect or flake class occurring `>= 2` times into a permanent deterministic lint/test/`[[checks]]` gate (preferring executable checks over prompt prose and sweeping `base_branch` with the newly authored check to fix or file latent instances across already-merged code; exiting `NoOp` if nothing clears the bar).
   - **Writes**: Advances `retro_watermark_pr_count` and opens at most `1` `tsf/retro-<ulid8>` PR flagged **`force_human_merge = true`**.
3. **What does it trigger next?** `Check` → cold `Automated review` → **mandatory Human PR Merge Gate** (even on `autonomous_squash` **Projects**).
4. **Where does a human re-enter?** Reviewing and merging (or closing) every `Retro` PR.
5. **What stops two Runs doing the same work?** Single open `tsf/retro-*` PR guard per **Project** + `retro_watermark_pr_count` cursor.

##### 12. `Public Release` (`audiobookshelf-ios` → `SpokenShelf` Zero-Leak Pipeline, `standard` `--effort high`, P3 lease)
1. **What triggers it?** Pushing a verified `vMAJOR.MINOR.PATCH` tag on `primary` or `tsf ctl project publish-public <project> <vX.Y.Z>`.
2. **What does it do, and which services does it read and write?**
   - **Reads**: `git archive <vX.Y.Z>` of `primary`, `/workspace/<public_release>` at `main`, and `projects.toml` `[projects.public_sanitization]`.
   - **Does & Writes (Two-Step Human-Gated Pipeline on `workitem/<owner>/<primary>/release/<vX.Y.Z>`)**:
     - **Step 1**: Extracts whitelisted `include_paths` from `git archive <vX.Y.Z>` while preserving `public_owned_paths`, runs a scoped agent **Run** permitted **only** to update `public_owned_paths` (`changelog.md`, `README.md`, `support.md`, `privacy.md`, `licenses.md`), runs Layer-2 fail-closed `forbidden_patterns` leak scanning + public build/test verification, authors **one** disconnected `mikeacjones`-SSH-signed commit (`Release X.Y.Z`, zero shared git ancestry with `primary`), opens the PR on `public_release` via **host `gh` CLI (`mikeacjones`)** (zero `tsf-factory[bot]` activity), and emits a `release-gate@1` Attention Inbox card.
     - **Step 2**: Once `mikeacjones` merges the `Release X.Y.Z` PR, host `gh` CLI pushes immutable tag `vX.Y.Z`, creates the GitHub Release (`gh release create vX.Y.Z`), and verifies HTTP `200` across `public_pages_urls`.
3. **What does it trigger next?** Step 1 parks at the human release merge gate; Step 2 completes the release workflow.
4. **Where does a human re-enter?** Inspecting and merging every `Release X.Y.Z` PR on `public_release`.
5. **What stops two Runs doing the same work?** Workflow ID `workitem/<owner>/<primary>/release/<vX.Y.Z>` + `tsf-immutable-tags` and GitHub Immutable Releases.

##### 13. `Wayfinder` (Stateless Per-Turn Conversational Planning & Parallel AFK Research, `heavy` `--effort high`, P3 lease)
1. **What triggers it?** Completion of greenfield `Inception` Issue `#1` (`wayfinder:map`), applying `wayfinder:map` / `wayfinder:grilling` / `wayfinder:research`, or a reply comment from `mikeacjones` on an active `wayfinder:*` issue.
2. **What does it do, and which services does it read and write?**
   - **Reads**: `/workspace/<repo>` at `base_branch`, map & sub-issues, `GLOSSARY.md`, `docs/adr/`, and `<project>/discoveries`.
   - **Does & Writes**: Executes **one** stateless `grilling` round (posting numbered frontier questions stamped with `(prompt_rev, issue_body_sha256)`, or committing `GLOSSARY.md`/ADR updates + closing the decision ticket + graduating sharp fog into sub-issues) and **terminates immediately** (`0` idle **Runner** RAM or CLI slots held while waiting on human replies); runs AFK `wayfinder:research` tickets in parallel `run/<ulid>` workflows pushing findings to throwaway `research/<slug>` branches without PRs.
3. **What does it trigger next?** AFK `wayfinder:research` **Runs** fire on creation; HITL `wayfinder:grilling` waits at `0` cost for the next human reply; map completion produces the final spec ready for **`Decompose`**.
4. **Where does a human re-enter?** Replying to each `grilling` round in GitHub Issues or the **Operator console** and triggering `tsf:decompose` on the finished spec.
5. **What stops two Runs doing the same work?** Per-issue `workitem/<owner>/<repo>/issue/<n>` serialization + assignee claim + `(prompt_rev, issue_body_sha256)` concurrency check.

---

### 2.2 Ticket Sources & Duplicate-Filing Prevention

| Ticket Source | Target Repository & Initial Label | What Stops It Filing the Same Ticket Twice? |
| :--- | :--- | :--- |
| **1. Operator Direct Filing (`mikeacjones`) & `Inception`** | `primary` (`tsf:ready`, `tsf:explore`, `wayfinder:map`, etc.) | Human authorship + `X-GitHub-Delivery` webhook deduplication + `(owner, slug)` reservation lock on `Inception`. |
| **2. Public Companion Issue Intake (`public_release` → `primary`, e.g., `SpokenShelf` → `audiobookshelf-ios`)** | `primary` (`tsf:intake`, body fenced in `<untrusted_public_issue>` with non-autolinking `SpokenShelf issue <n>` + code-fenced URL so GitHub never leaks private backlink events to the public repo) | `runs-ledger.db` **`ticket_dedupe`** unique constraint on `(project_id, "public_issue", "<public_owner>/<public_repo>#<number>")`; subsequent edits/comments on the public issue never open a second private ticket (appending at most `1` fenced update per `7d` if open, and permanently ignoring tombstoned `not_planned` closes). |
| **3. Scheduled `Scout` (`[[schedules]] task = "scout"`)** | `primary` (`tsf:intake`, or `tsf:ready` at Rung 2 `scheduled_ticket_policy = "auto_ready"` unless downward-clamped in `.tsf.toml`) | **Two-layer barrier** (`<= 3` tickets/Run): **(Layer 1)** `ticket_dedupe(project_id, "scout", dedupe_key)` (`UNIQUE`, e.g., `sdk-core:v1.5.0`, `abs-api:v2.21:/api/items`) skips open keys, version-pinned `completed` keys, and `not_planned` tombstones (`<= 1` supplemental comment/`7d` when `evidence_sha256` changes); **(Layer 2)** `runs_fts` + open GitHub issue title/symbol similarity check downgrades near-collisions from `tsf:ready` to `tsf:intake` (`possible-duplicate-of #<n>`). |
| **4. `Decompose` Sub-Issue DAG** | `primary` (`tsf:intake` under `human_merge`; `tsf:ready` under `autonomous_squash`) | Deterministic `<!-- tsf-decompose: parent=<n> node=<slug> -->` HTML marker reconciled against existing sub-issues of `<parent>` before creating any new issue on retry. |

---

### 2.3 Brakes, Rework Epochs, Slash Commands, Six-Gate Failure Triage & Circuit-Breakers

#### Five Composable Factory Brakes
1. **`Check` (`tsf/check`)**: Fresh-**Runner** deterministic build/lint/type/test/Simulator **Brake** required on every PR, enforcing **`base_sha`-anchored** `.tsf.toml` `[[checks]]` plus every executable `ContractCheck` in the **Work item**'s **`Verification contract`** (including interactive post-action UI assertions on UI globs).
2. **`Adversarial verification` (`tsf/adversarial-verify`)**: Stage-1 `0`-token `Red-on-Base` test transplant (governed by `contract.expected_change_kind` and `expect_fail_on_base` reproducers) + weakened-assertion/skip rejection (active from `P2B`), plus Stage-2 cross-family cold counterexample & live Simulator/Playwright UI runtime probe (`P2D`).
3. **Hill-Climbing Objective Gate (`[[climbs]]`)**: Anti-Goodhart `immutable_globs` lock + clean-room `Check` Pareto gate (`0` test regressions **and** `>= min_delta` median improvement over `score(base_sha)`).
4. **Cold `Automated review` (`tsf/automated-review`)**: Stateless cross-family cold review barred from agent prose and **Evidence blackboard** streams, failing strictly on `blocking` Spec / Standards / Correctness / Test-integrity findings.
5. **Default-Branch Ruleset & Human / Zero-Bypass Merge Gate (`tsf-default-branch`)**: Enforces immutable PR-only merges, signed commits, conversation resolution, and required `tsf/*` **Check Runs** (`Required approvals: 1` in `human_merge`; `Required approvals: 0` + `tsf/check` + `tsf/adversarial-verify` + `tsf/automated-review` + zero bot bypass in `autonomous_squash`, plus `tsf-immutable-tags` and `immutable-releases`).

#### Human-Reset Rework Epochs (`max_rework_attempts = 3`) & `/tsf` Slash Commands
- Each automated `Rework` **Run** triggered by `Check`, `Adversarial verification`, or `Automated review` consumes `+1` strike within the current `epoch_id` (`max_rework_attempts = 3`). Reaching `3` failed rework attempts halts at `PolicyStop:ReworkCapReached` (`needs-human`, `@mikeacjones`).
- **Non-deadlocking human reset**: Any human push to the PR branch, human `pull_request_review` (`changes_requested`), `/tsf {rework,retry}`, or re-application of `tsf:ready` increments `epoch_id`, **resets `rework_attempts_in_epoch = 0`** (preserving `total_lifetime_runs` in `runs-ledger.db`), removes `needs-human`, and starts a fresh 3-attempt epoch.
- **Authorized `/tsf` comment commands** (accepted strictly from `author == "mikeacjones"`):
  - `/tsf retry` — starts a new epoch and re-runs the failed/halted step.
  - `/tsf rework [instructions]` — starts a new epoch and wakes `Rework` with explicit operator instructions (including on standalone `pr-review` PRs).
  - `/tsf review` / `/tsf verify` — forces a fresh `Automated review` or `Adversarial verification` **Run** on current `head_sha`.
  - `/tsf skip-review <reason>` / `/tsf skip-verify <reason>` — (`human_merge` **Projects** only) posts `conclusion: neutral` with audit trail on `tsf/automated-review` or `tsf/adversarial-verify` while keeping `tsf/check` and human PR approval mandatory.
  - `/tsf explore` / `/tsf decompose` / `/tsf approve-plan` — triggers `Explore`, triggers `Decompose`, or batch-promotes `Decompose` `tsf:intake` sub-issues to `tsf:ready`.
  - `/tsf pause` — cancels any active `Check` **Run**, applies `tsf:paused`, and halts automated **Triggers** on the **Work item** until `/tsf retry` or `tsf:ready`.

#### Six-Gate Zero-Cost-First Pre-Fix Failure Triage (Before Waking `Rework`)
1. **Gate 0 — In-Runner Preflight (`PolicyStop:CIRefused`, `0` strikes)**: Asserts `DOCKER-USER` `tsf-egress-guard` / `root:wheel` `04755` `softnet`, `>= 80 GiB` free SSD, `.tsf.toml` validity, `[preflight]` binaries/commands, and `[[simulator.devices]]` boot before running tests → `conclusion: action_required` + loud `needs-human` + `tsf:fault`.
2. **Gate 1 — Host / Runner Fault (`RunnerFault`, `0` strikes)**: OOM (`137`), crash/reap, `StartFailed`, or `tart exec`/`simctl` readiness timeout → quiet `1×` fresh-**Runner** retry on first `StartFailed` / `RunnerReaped`; loud `needs-human` + `tsf:fault` (`action_required`) on `RunnerOOM` or 2nd consecutive `RunnerFault`.
3. **Gate 2 — Pure-Code Non-Code Exit Classifier (`PolicyStop:CIRefused`, `0` strikes, `0` extra Runs)**: Catches missing tool/script (`126`/`127`), Xcode SDK/license error, or upstream package-registry DNS/TLS/5xx outage immediately → `action_required` + loud `needs-human` + `tsf:fault`.
4. **Gate 3 — Same-Epoch Duplicate Failure Signature (`PolicyStop:DuplicateFailureSignature`, `0` extra Runs)**: Computes a deterministic LLM-free hash over `(check_step, exit_class, sorted_failing_test_ids_or_compiler_codes_and_symbols)` stripping timestamps, temp paths, PIDs, ULIDs, and line numbers; if already seen in the current `epoch_id`, halts immediately (`needs-human`) instead of burning another identical `Rework`.
5. **Gate 4 — Single Flaky Test Rerun (`1×` fresh-Runner `Check` at `head_sha`, `0` strikes)**: Re-runs once when `.tsf.toml` `flaky_reruns = 1`; if green, marks `tsf/check` `success`, records `flake-sighting@1` in `ci_health`, and proceeds.
6. **Gate 5 — Cached `base_sha` Verification (`PolicyStop:BaseBranchBroken`, `0` strikes)**: Looks up `(repo, base_sha, check_config_sha)` in `base_check_cache` (running `Check` on `base_sha` at most once across all **Work items** if uncached); if `base_sha` fails the same step/signature, halts with `action_required` + `needs-human` (and trips Circuit-Breaker #1 if the **Project** was in `autonomous_squash`).
- **Wake `Rework` (`TaskFailure:CheckFailed`, `+1` strike)**: Reached strictly when all 6 gates confirm a real, reproducible, newly introduced, non-duplicate code failure.

#### Three Automatic `autonomous_squash` Auto-Demotion Circuit-Breakers
Whenever any of the following occurs on an `autonomous_squash` **Project**, the **Orchestrator** immediately sets `autonomy_mode = "human_merge"` in `projects.toml`, reconciles `tsf-default-branch` back to `required_approving_review_count: 1`, pauses `"auto_ready"` scheduled promotions, and raises `AutonomyDemoted` (`@mikeacjones` + `tsf:ops` + `terminal-notifier` + `ops-fault@1`):
1. Any post-merge `Check` on `base_branch` fails or any **Work item** hits `PolicyStop:BaseBranchBroken`.
2. A human pushes or merges a `Revert` of a factory commit on `base_branch`.
3. `>= 2` **Work items** within a rolling window of `5` halt at `PolicyStop:ReworkCapReached` or post-eligibility `TaskFailure`.

---

### 2.4 Unified `(FailureBucket, FaultCode)` & Surfacing Matrix

| `FailureBucket` | `FaultCode` | Auto-Retry / Epoch Strike | Check Run Conclusion | Work-Item Issue/PR Surfacing | Global `tsf:ops` Ticket & `terminal-notifier`? |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`TransientInfra`** | `UpstreamOverloaded`, `NetworkBlip` | Temporal activity backoff (`Retry-After` honored on Orchestrator activities; fresh `run/<ulid>` backoff on CLI `529`), **`0` strikes** | N/A (in progress) | **Quiet**: edit pinned status comment in place | No (unless persistent `> 30m`) |
| **`RunnerFault`** | `StartFailed`, `RunnerReaped` | **1× quiet retry** on a fresh **Runner** (`0` strikes); 2nd consecutive halts | `action_required` (on 2nd failure) | 1st: **Quiet** pinned edit; 2nd: **Loud** `@mikeacjones` + `needs-human` + `tsf:fault` | No |
| **`RunnerFault`** | `RunnerOOM` | No retry (**`0` strikes**; avoids OOM loop) | `action_required` | **Loud**: `@mikeacjones` + `needs-human` + `tsf:fault` (recommends `linux-heavy` or test fix) | No |
| **`RunnerFault`** | `DiskFloorRefused` (`< 80 GiB` SSD) | Refuses new **Runs** (**`0` strikes**) | `action_required` | **Quiet** pause (`tsf:paused-ops`) | **Yes**: deduplicated `tsf:ops` + `terminal-notifier` |
| **`RunnerFault`** | `ContractParseFailed` | Halts immediately (**`0` strikes**) | `action_required` | **Loud**: `@mikeacjones` + `needs-human` + `tsf:fault` | **Yes**: deduplicated `tsf:ops` + `terminal-notifier` |
| **`TaskFailure`** | `CheckFailed` (passed Gates 0–5), `AdversarialFailed`, `ReviewChangesRequested` | Wakes **`Rework`** (**`+1` strike** up to `3`/epoch) | `failure` | **Quiet** pinned edit during epoch (`1..3`); transitions to `ReworkCapReached` after 3rd | No |
| **`TaskFailure`** | `TimeoutExceeded`, `SchemaProposalInvalid` | Wakes **`Rework`** or retries within epoch (**`+1` strike**; `record_discovery` notes preserved) | `failure` | **Quiet** pinned edit within epoch | No |
| **`PolicyStop`** | `QuotaExhausted` | Zero-slot Temporal timer until `min(resets_at_ms)` (`<= 24h` ceiling), **`0` strikes** | N/A | **Quiet**: `tsf:paused-quota` + reset timestamp in pinned comment (`needs-human` only if `> 24h`) | No |
| **`PolicyStop`** | `NeedsClarification` | Parks waiting on `(prompt_rev, issue_body_sha256)` reply (**`0` strikes**) | N/A | **Loud**: `@mikeacjones` + `needs-human` with numbered question/options | No |
| **`PolicyStop`** | `CIRefused`, `BaseBranchBroken`, `DuplicateFailureSignature`, `ForbiddenPath`, `LeakScanRefused`, `ReworkCapReached` | Halts **Work item** (**`0` strikes**, except `ReworkCapReached` at `3/3`) | `action_required` (`failure` on `ReworkCapReached`) | **Loud**: `@mikeacjones` + `needs-human` (`+ tsf:fault` on `CIRefused` / `ForbiddenPath` / `LeakScanRefused`) | `BaseBranchBroken` on `autonomous_squash` also triggers `AutonomyDemoted` |
| **`PolicyStop`** | `AuthFailed` (`claude`, `agy`, or GitHub App token failure) | Pauses dispatches (**`0` strikes**) | `action_required` | **Loud** on active item + `tsf:paused-ops` | **Yes**: deduplicated `tsf:ops` + `terminal-notifier` |
| **Global Ops** | `DrainStalled` (`40m`), `DoctorContractFailed`, `AutonomyDemoted`, `IngressReplayFailed`, `BackupFailed` | N/A (daemon/schedule fault) | N/A | Surfaced in `ops/` channel of the **Operator console** | **Yes**: deduplicated `tsf:ops` (+ `terminal-notifier` on `DrainStalled`, `DoctorContractFailed`, `AutonomyDemoted`) |

---

## Part 3 — Sequenced Phased Build Roadmap, Bootstrap Wizard & Pilot Graduation Plan

### 3.1 Tiered Proof-Gate Standard & Unified `tsf` CLI Surface

Every implementation slice must declare and pass its applicable proof tiers before closing:
- **`hermetic`**: Pure deterministic unit, state-machine, DAG, parser, and `WorkflowReplayer` golden-fixture tests (`cargo test --workspace`, `clippy -- -D warnings`, `cargo-deny`, `cargo tree -p tsf-workflows -e normal --depth 1`) requiring zero network, zero Docker/Tart, and `< 5s` execution (`< 0.5s` for `tsf-policy`).
- **`host`**: Local integration tests on the Mac Studio against ephemeral `WorkflowEnvironment::start_local` (`/opt/homebrew/bin/temporal` with `WorkflowTimingConfig` `50–200ms` scaled timers), temporary `rusqlite` `runs-ledger.db`, dedicated test Keychain, OrbStack container `tsf-egress-guard` + `rmcp` `exec -i` loopback, and Tart `vsock` smoke.
- **`live`**: End-to-end verification against running `com.mikeacjones.tsf.{temporal,ingress,worker}` LaunchAgents (`127.0.0.1:7333`), real `claude` / `agy` headless 1-turn contract probes (`tsf doctor --verify-contracts`), and real GitHub webhook → Check Run / Draft PR roundtrips on a pilot repository.
- **`owner`**: One-time or milestone human verification by `mikeacjones` (running `scripts/bootstrap-operator.sh`, confirming `Verified` commit badge + NAS SWAG TLS webhook delivery, reviewing Simulator screenshots on a Draft→Ready PR, and approving Rung 1–3 graduation).

#### Unified `tsf` CLI Subcommands (`crates/tsf-bin`)
- `tsf worker [--verify-replay]` — `LocalSet` multi-worker daemon or read-only golden + live `127.0.0.1:7333` replay verifier.
- `tsf ingress` — Always-up dual-listener `axum` daemon (`:7335` GitHub webhook + `:7334` `/ui/health` & headless `/api/v1/*` **Operator console** API).
- `tsf auth bootstrap [--init-keychain] [--import-github-app ...] [--import-claude-token] [--capture-agy]` — Idempotent `tsf.keychain-db`, `tsf-local-codesign`, Ed25519 SSH signing key, `host.toml`/`projects.toml`, `temporal.toml`, and LaunchAgent provisioner.
- `tsf doctor [--verify-contracts] [--verify-live]` — Verifies `tsf.keychain-db` partition-list reads, `temporal` `:7333` WAL health, `OrbStack` `DOCKER-USER` `tsf-egress-guard`, Tart `tsf-macos-xcode-27.2` + `root:wheel` `04755` `softnet`, `80 GiB` SSD floor, `claude`/`agy` live wire contracts, GitHub App JWT/installation + `gh auth status`, and SWAG `https://tsf-hooks.cruzjones.tv/webhooks/github` reachability.
- `tsf ctl deploy` / `tsf ctl drain` — Fresh-inode `codesign` + `--verify-replay` + atomic rename + `launchctl kickstart -k` cutover, or clean `40m` quiesce (`launchctl bootout`) for Temporal SQLite upgrades.
- `tsf ctl schema` / `tsf ctl export-history <workflow-id> -o <path>` — Exports `.tsf.toml` JSON Schema or snake_case `WorkflowHistory::to_json()` fixtures.
- `tsf ctl project {onboard,new,list,pause,resume,readiness,set-autonomy,publish-public}` — Manages `projects.toml`, repository immutability Rulesets, SQL graduation checks, and paired public releases.
- `tsf ctl schedule {list,trigger,pause,resume}` & `tsf ctl runs {list,show,search}` — Inspects schedules and `runs-ledger.db` (`FTS5`).
- `tsf console pair [--qr]` *(Phase 2A)* — Emits a `tsf-console://pair?...` deep link (opening `TSFConsole` locally on macOS without `--qr`, or printing a terminal Unicode QR code for iOS/iPadOS Camera pairing over LAN/WireGuard with `--qr`).

---

### 3.2 Operator Bootstrap Contract (`scripts/bootstrap-operator.sh` `/wizard` + `tsf auth bootstrap`)

Built in Milestone `M2` using the `/wizard` `template.sh` stage runner, `scripts/bootstrap-operator.sh` walks `mikeacjones` through every privileged, network-appliance, and browser action once and pipes captured values directly into `tsf auth bootstrap`:

| Stage | Human Action (`scripts/bootstrap-operator.sh`) | Captured Value & Destination (`tsf auth bootstrap`) |
| :---: | :--- | :--- |
| **1** | Confirm root SUID fix on Homebrew `softnet`: `sudo chown root:wheel "$(realpath /opt/homebrew/opt/softnet/bin/softnet)" && sudo chmod 4755 "$(realpath ...)"` and `brew pin temporal`. | Pure host action; verified by `st_uid == 0` and `(st_mode & 0o4000) != 0`. |
| **2** | Pin Mac Studio wired Ethernet `en0` (`1c:1d:d3:d9:3f:ab` → **`192.168.101.201`**) in UDM Pro DHCP + add DNS CNAME `tsf-hooks.cruzjones.tv` → `cruzjones.tv`. | Pure network action; verified via local `ipconfig getifaddr en0` + DNS lookup. |
| **3** | Drop the printed `tsf-hooks.subdomain.conf` onto NAS SWAG (`192.168.101.240`, `nginx/proxy-confs/tsf-hooks.subdomain.conf`) forwarding **only** `POST /webhooks/github` (`limit_except POST { deny all; }`) to `http://192.168.101.201:7335/webhooks/github` (`return 404` on `/`) and reload SWAG. | Pure NAS action; verified in Stage 8 via live HTTPS `POST` probe (`401` unsigned / `404` on `GET /`). |
| **4** | Run `tsf auth bootstrap --init-keychain` automatically: creates `0600` `tsf.keychain-db` + `0400` `keychain.pass`, generates `tsf-local-codesign` (`set-key-partition-list`), signs `tsf`, generates in-Keychain Ed25519 **SSH Signing Key**, and copies its `ssh-ed25519 AAAA...` public key to clipboard. | Writes `codesign_cert_sha1` to `host.toml` and private signing key to `tsf.keychain-db` (`github-ssh-signing-ed25519`, public). |
| **5** | Browser opens `https://github.com/settings/ssh/new` → paste clipboard key with Key type **`Signing Key`** (`tsf-mac-studio-signing`). | Pure browser action; verified via `gh api user/ssh_signing_keys`. |
| **6** | Browser opens `https://github.com/settings/apps/new` → create **`tsf-factory`** (`Webhook URL: https://tsf-hooks.cruzjones.tv/webhooks/github`, generated 32-byte hex Webhook Secret, Permissions: `Contents: R/W`, `Pull requests: R/W`, `Issues: R/W`, `Checks: R/W`, `Commit statuses: R/W`, `Metadata: R`, **`Workflows: No access`**, Events: `issues`, `issue_comment`, `issue_dependencies`, `label`, `pull_request`, `pull_request_review`, `check_run`, `check_suite`, `create`, `push`, `release`, Where can this GitHub App be installed?: **`Only on this account`**) → install on `mikeacjones` with **`All repositories`**. | Hidden capture (`ask_secret`) of `.pem` path/contents + Webhook Secret + public `app_id` & `installation_id` → stored in `tsf.keychain-db` (`set-generic-password-partition-list`) and `[github.apps.mikeacjones]` in `host.toml`, then `.pem` file shredded/deleted from `~/Downloads`. |
| **7** | Capture subscription CLI credentials: paste `claude setup-token` 1-year OAuth token (`ask_secret`) and copy/verify `agy` credentials into `auth/agy-runner/{antigravity-oauth-token,credential-user-scope}` (`agy usage --json` probe). | Stored in `tsf.keychain-db` (`claude-code-oauth-token`) and `0600` `auth/agy-runner/*`. |
| **8** | Write `~/.config/temporalio/temporal.toml` `[profile.factory]`, initialize `runs-ledger.db`, install/load `com.mikeacjones.tsf.{temporal,ingress,worker}` LaunchAgents, register `Tsf*` Search Attributes, and run `tsf doctor --verify-contracts --verify-live`. | End-to-end green health report across Keychain, Temporal, SWAG HTTPS ingress, `OrbStack`, `Tart`, `claude`, `agy`, and GitHub App JWT. |

---

### 3.3 Phase 1 Vertical-Slice Build Milestones (`M1` → `M6`)

Phase 1 is structured into six vertical tracer-bullet milestones ready to slice directly with `/to-tickets docs/spec/factory-design-spec.md`:

| Milestone | Blocked By | End-to-End Vertical Behaviour Delivered | Required Proof Gates & Exit Criteria |
| :--- | :--- | :--- | :--- |
| **`M1` — Workspace Skeleton, Layer Gates, Schemas & Golden Parsers** | None *(starts immediately)* | 5-crate Rust `2024` workspace (`tsf-policy`, `tsf-workflows` with `temporalio_common` WASM alias, `tsf-adapters`, `tsf-activities`, `tsf-bin` + `tsf-mcp-relay`); `clippy.toml` + `cargo-deny` + `cargo tree -p tsf-workflows -e normal --depth 1` CI check; pure `tsf-policy` `delivery`/`pr-review` state machines, rework epochs, 6-gate triage & signature hasher, `(FailureBucket, FaultCode)`; `host.toml`/`projects.toml`/`.tsf.toml` v1 + `tsf ctl schema`; `runs-ledger.db` (`FTS5`) migrations; and `ClaudeHarness`/`AgyHarness` + `WorkflowReplayer` golden fixture tests importing `testdata/contracts/**` and `testdata/histories/**` from [`spike/runner-cli-tart-verification`](https://github.com/mikeacjones/temporal-software-factory/tree/spike/runner-cli-tart-verification) and [`spike/rust-temporal-rmcp-host-verification`](https://github.com/mikeacjones/temporal-software-factory/tree/spike/rust-temporal-rmcp-host-verification). | **`hermetic`**: `cargo test -p tsf-policy` `< 0.5s`; all 6 CLI wire invariants and `WorkflowReplayer` `[TMPRL1100]` negative test pass; `tsf-workflows` normal dependency tree contains zero `tokio`/`temporalio-sdk`. |
| **`M2` — Local Control Plane, `tsf.keychain-db`, Dual-Port `tsf ingress`, `tsf ctl deploy` & Bootstrap Wizard** | `M1` | `tsf auth bootstrap` + `scripts/bootstrap-operator.sh` (`/wizard`); dedicated `tsf.keychain-db` + `tsf-local-codesign` cross-inode rebuild verification; LaunchAgents `com.mikeacjones.tsf.{temporal,ingress,worker}`; `LocalSet` multi-worker supervisor (`AutoUpgrade`, `200ms × 25` self-promotion, 2-stage `40m` drain, live `WorkflowReplayer` pre-cutover gate in `tsf ctl deploy`); `:7335` raw-body HMAC webhook server + `:7334` `/ui/health` + 3-minute `sched/_factory/webhook-replay` (`WorkflowService` `catchup_window = 2h`) + daily `VACUUM INTO` hot backups; `tsf doctor` + `tsf:ops` & `terminal-notifier` surfacing. | **`hermetic` + `host` + `live` + `owner`**: Operator runs `scripts/bootstrap-operator.sh`; `tsf ctl deploy` cuts over an in-flight sleeping workflow cleanly across fresh Mach-O inodes with `0` Keychain prompts; SWAG delivers a signed GitHub ping to `:7335` (`202`) while `:7334` returns `404` on `/webhooks/github`. |
| **`M3` — OrbStack Linux Runner, Capacity Coordinator, Orphan Reaper & Live `Check` Brake** | `M2` | `CapacityCoordinatorWorkflow` (`128 GiB` RAM budget, P1–P4 priority, superseded-SHA cancel); `ReconcileOrphanResources` (`2m`-graced `DescribeWorkflowExecution`-fenced ULID reaper + `80 GiB` SSD floor); `OrbStack` `DockerRunner` (`DOCKER-USER` `! -i eth0` `tsf-egress-guard` reconciled on startup & preflight) + bare-mirror `/workspace/<repo>` streaming (`.gitmodules`-aware); `tsf ctl project onboard` (`--dry-run`, `tsf-default-branch`, `tsf-immutable-tags`, `immutable-releases`); and end-to-end `ExecuteCheckRun` posting live `tsf/check` **GitHub Check Runs** + 6-gate pre-fix triage (`base_check_cache` + `runs/<ulid>/check.log.zst`). | **`hermetic` + `host` + `live`**: Opening/pushing a test PR on an onboarded repo runs `Check` in an `OrbStack` container (verifying LAN egress block), posts a live `tsf/check` Check Run, cancels within `< 1s` on a rapid second push, and classifies Gate-0 `CIRefused` as `action_required` (`0` strikes). |
| **`M4` — Host-Brokered `rmcp 3.12.1` (`exec -i`), Dual-CLI Harness & `Implement` → `Check` → Silent Draft PR** | `M3` | `StageRunnerHome` (dereferencing live `~/.claude/*` & `~/.gemini/config/skills`, `--plugin-dir`, `CLAUDE_CODE_OAUTH_TOKEN`, serialized host `agy usage --json` preflight + `15%` `agy:gemini` reserve); `zig cc` `tsf-mcp-relay` + 5-tool `rmcp 3.12.1` `HostMcpBroker` (`get_context`, `get_check_log`, `record_discovery`, `stage_artifact`, `submit_proposal`); `ExecuteAgentRun` (`maximum_attempts = 1`, `agy -p=<prompt>` & `claude -p`, `T - 3m`/`T - 30s`/`SIGINT` yield, `15s`/`60s` heartbeat → `ReapAndClassifyOrphanRun`) → retryable `PublishRunEffects` (in-memory `ssh-key` `Verified` commits, silent Draft PR creation, single pinned status comment, `(prompt_rev, issue_body_sha256)` `NeedsClarification`, 8h stall & `<= 24h` quota timers). | **`hermetic` + `host` + `live`**: Labelling an issue `tsf:ready` runs Gemini-first `Implement` over `docker exec -i` `rmcp`, lands a `Verified` `mikeacjones`-signed commit and silent Draft PR (`requested_reviewers: []`), and automatically triggers `tsf/check`. |
| **`M5` — Cross-Family Cold `Automated review`, Epoch `Rework` (`max = 3`), Undraft-Then-Request-Review & Dependency Wakeups** | `M4` | Rust-enforced cold read barrier for `Automated review` (`claude opus --effort high` on Gemini diffs, `tsf/automated-review` Check Run + `COMMENT` inline threads); append-only `Rework` + human-reset epochs (`max_rework_attempts = 3`) + `/tsf {retry,rework,review,pause,skip-review}`; GraphQL `markPullRequestReadyForReview` → `POST .../requested_reviewers`; standalone human `pr-review` workflow; `issues.closed` → `GET .../dependencies/blocking` reverse-dependency wakeup; and daily P4 `40 GiB` cache / `10 GiB` archive / closed-PR `_tsf-artifacts/pr-<m>` pruner. | **`hermetic` + `host` + `live` + `owner`**: Full `Implement` → `Check` → cold `Automated review` → `Rework` → undrafted Ready-for-Review PR loop completes on **Pilot 1 (`mikeacjones/temporal-sdk-zig`)** with `1` quiet review notification and human merge under `tsf-default-branch`. |
| **`M6` — Tart macOS/Xcode/Simulator Runner, Inline PR Screenshots, `1..N` Repos & Greenfield `tsf ctl project new`** | `M5` | Cold APFS-cloned `TartRunner` (`tsf-macos-xcode-27.2`, `24 GiB/6 vCPU`, `--net-softnet`, `tart exec -i` `vsock`, `root:wheel` `04755` `softnet` check, Gate-0 `[[simulator.devices]]` including unpaired watchOS + Simulator ad-hoc signing, `MobileBuildMCP`/`AXe` + `stage_artifact` → `_tsf-artifacts/pr-<m>` inline PR screenshots); coordinated `1..N` `companion_working` sibling `/workspace/<repo>` checkouts + passive `public_release` enrollment; and 2-stage `tsf ctl project new` (`workitem/inception/<ulid>`). | **`host` + `live` + `owner`**: Onboards **Pilot 2 (`mikeacjones/IronPath` and `mikeacjones/audiobookshelf-ios` ↔ `mikeacjones/SpokenShelf`)** verifying iOS/watchOS Simulator `XCUITest` + inline PR screenshot rendering (`SpokenShelf` untouched), plus **Pilot 3** greenfield repo inception. |

---

### 3.4 Pilot Onboarding Progression & Phase 2+ Rollout (`P2A` → `P2D` + Rungs 1–3)

#### Phase 1 Pilot Progression
1. **Pilot 1 (Post-`M5`, Single-Repo Linux/Zig) — `mikeacjones/temporal-sdk-zig`**: Fast, deterministic `OrbStack` `zig build test` **Brakes** + cached `.gitmodules` (`deps/sdk-core`) mirroring; primary proving ground to accumulate the first `>= 10` merged `delivery` PRs toward Rung 1.
2. **Pilot 2 (Post-`M6`, Tart macOS/Xcode/Simulator & Paired Repo Topology) — `mikeacjones/IronPath` → `mikeacjones/audiobookshelf-ios` ↔ `mikeacjones/SpokenShelf`**: Validates single-repo `IronPath` `XCUITest` runs first, then onboards `audiobookshelf-ios` (`primary`, unpaired watchOS + iOS 27.2 Simulator + `xcodegen` drift check) paired with `SpokenShelf` (`public_release`, passive during Phase 1 with `0` bot footprint).
3. **Pilot 3 (Greenfield Inception & Native Operator Console Dogfooding) — `tsf ctl project new` → `mikeacjones/tsf-console`**: Validates 3-slug collision check, `gh repo create`, default immutability protections, Issue `#1` `wayfinder:map` seeding, `Decompose`, and multiplatform SwiftUI (`macos-xcode`) delivery by building **`TSFConsole`** through the factory itself.

#### Phase 2+ Rollout Order (`P2A` → `P2D`) & SQL Graduation Ladder (`tsf ctl project readiness`)

| Sub-Phase | Deliverables Unlocked | Per-Project SQL Readiness Gate (`runs-ledger.db`, Enforced by `tsf ctl project set-autonomy`) |
| :--- | :--- | :--- |
| **`P2A` — Headless Operator API, Native Console, Blackboard & Paired Public Release** | Headless `:7334` `/api/v1/*` Bearer JSON API (`snapshot`, `events?after=<cursor>`, `channel`, `thread`, `blackboard`, `inbox`, 7 `(prompt_rev, issue_body_sha256)`-guarded host-`gh` `mikeacjones` write-through actions, `prs` diff/checks/threads + authenticated `artifacts` screenshot proxy, `runs` `FTS5` search + server-side `zstd`-decompressed check-log slices & transcript cards, `projects` Rung 1–3 readiness + pause/resume + emergency `autonomous_squash` → `human_merge` demotion, `schedules` list/trigger/pause/resume, `403` browser `Origin`/`Sec-Fetch-*` rejection, and `tsf console pair [--qr]`) consumed by **`TSFConsole`** (`mikeacjones/tsf-console`, [ADR 0014](../adr/0014-headless-operator-api-and-native-swiftui-console.md)); 2-stream **Evidence blackboard** (`<project>/discoveries` `<= 8 KiB` `30d` path-staled + `<project>/ci-health`); fenced `<untrusted_public_issue>` `SpokenShelf` → `audiobookshelf-ios` `tsf:intake` **Ticket source**; and 2-step zero-bot **`Public Release`** (`audiobookshelf-ios` `vX.Y.Z` → `SpokenShelf` + GitHub Pages `200` check). | Available immediately after Phase 1 (`M6`): all mutations remain human-gated (`tsf:intake` triage + human PR merge on both `primary` and `public_release`, and graduation *into* `autonomous_squash` stays CLI-only via `tsf ctl project set-autonomy`). |
| **`P2B` — Verification Contracts, Stage-1 `Red-on-Base`, Planning, Scouting & Quality Compounding** | Per-**Work item** JSON **`Verification contracts`** (`<!-- tsf-verification-contract -->`, automatic pre-code synthesis at `base_sha` on human prose `tsf:ready` tickets, `expected_change_kind` & diff-invariance locking, interactive UI check enforcement); **`base_sha`-anchored** `.tsf.toml` policy floors + Stage-1 `0`-token **`Adversarial verification`** (`Red-on-Base` test transplant + assertion-weakening/skip scan); read-only **`Explore`**, `<!-- tsf-decompose -->` **`Decompose`** (`<= 25` contract-stamped sub-issues, `max_concurrent_workitems = 2`), scheduled **`Scout`** (`sched/<project>/<name>`, `ScoutReport::NoOp`, 2-layer `ticket_dedupe`), `1-in-10` `force_human_merge` **`Retro`** (with `base_branch` retro-sweeps), and stateless per-turn **`Wayfinder`**. | **Rung 1 (`schedules_enabled = true`, `scheduled_ticket_policy = "intake"`)**: `>= 10` merged `delivery` PRs on the **Project**, `0` post-merge `base_branch` breakages or human reverts, `< 10%` `CIRefused`/`RunnerFault` rate, and non-empty `[[checks]]`.<br>**Rung 2 (`scheduled_ticket_policy = "auto_ready"`, still `human_merge` on PRs)**: `>= 10` consecutive scheduled/`tsf:intake` tickets triaged by `mikeacjones` at `>= 80%` precision (`< 20%` `not_planned`/`duplicate`), `0` duplicate-filing escapes, and `[adversarial]` Stage-1 active on the **Project**. |
| **`P2C` — Anti-Goodhart Hill-Climbing (`[[climbs]]` / `Ratchet`)** | Declarative `.tsf.toml` `[[climbs]]` (e.g., `temporal-sdk-zig` `PARITY.md` GA feature climb & discrete lint/strictness ratchets), `immutable_globs` enforcement, clean-room `Check` multi-sample median + `>= min_delta` Pareto gate, and `dead_end` blackboard memory. | Requires **Rung 1** on the target **Project** + non-empty `immutable_globs` covering `metric_cmd` and `.tsf.toml` (merges via `human_merge` until Rung 3). |
| **`P2D` — Stage-2 Cold Runtime Probes, Rung 3 Unattended `autonomous_squash`, Optional OTLP & `temporal-sa/*` Org Expansion** | Stage-2 cross-family cold **`Adversarial verification`** (`tsf/adversarial-verify`: spec-driven counterexample probe + live read-only Simulator `AXe`/`MobileBuildMCP` and headless Playwright runtime probing against UI stubs); zero-bypass `tsf-default-branch` reconciliation (`required_approving_review_count: 0`) + synchronous `PUT .../pulls/{n}/merge` + 3 auto-demotion circuit-breakers (piloted first on **`mikeacjones/temporal-sdk-zig`**); opt-in `TSF_OTLP_ENDPOINT` → single-container **Arize Phoenix**; and **`temporal-sa/*`** (`temporal-sa/temporal-fieldkit-platform`) onboarding via `[github.apps.temporal-sa]` private org-owned `"Only on this account"` GitHub App. | **Rung 3 (`autonomy_mode = "autonomous_squash"`)**: `>= 25` merged `delivery` PRs on the **Project**, `0` post-merge `base_branch` breakages or human reverts across the trailing `20` merges, `>= 85%` clean human-merge acceptance (merged without human `changes_requested` or manual fixup commits across trailing `20` Ready-for-Review PRs), `<= 5%` Gate-4 flaky-rerun rate, and `[adversarial]` (Stage 1 + Stage 2) active & passing across `>= 10` consecutive PRs. |
