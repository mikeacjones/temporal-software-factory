# Phase 4 Specification — Portable Git Hosts, Ticket Trackers, Host-Owned Execution Platforms, and Verified CI Migration

> **Status**: Converged Architecture Specification (Gemini Neon High × Codex `gpt-6.3-astra` High)  
> **ADRs**: [ADR 0020](../adr/0020-independent-git-host-and-ticket-tracker-adapters.md), [ADR 0021](../adr/0021-host-owned-runner-platforms-and-execution-admission.md), [ADR 0022](../adr/0022-platform-aware-repository-onboarding-and-ci-migration.md)  
> **Amends**: ADRs 0003, 0004, 0005, 0007, 0008, 0009, 0011, 0012, 0013, 0014, 0015, 0016, 0017, 0019  
> **Preserves Without Reopening**: ADRs 0002, 0006, 0010, 0018  
> **Primary Research**: [ci-and-git-forge-alternatives.md](../research/ci-and-git-forge-alternatives.md)  
> **Primary Acceptance Target**: `mikeacjones/shelfarr` (CI migration & partial/full verification) + disposable Forgejo integration environment (independent **Git host** / **Ticket tracker** conformance)

---

## 0. Executive Summary & Architectural Principles

Phase 4 deepens three core architectural seams so adding a new **Git host**, **Ticket tracker**, or **Execution platform** becomes a bounded **Adapter** addition rather than a multi-week cross-workspace rewrite, while upgrading repository onboarding (`repo_onboarding`) to migrate private-repository CI onto the host's configured **Execution platforms** cleanly and safely.

### Non-Negotiable Principles
1. **Deep Modules & Two-Adapter Proof**: Keep callers (`tsf-policy`, `tsf-workflows`, `tsf-activities`, `TSFConsole`) free of provider protocol details and vendor execution commands. Prove every new seam with at least two real Adapters (`GitHub` + `Forgejo` for **Git host** and **Ticket tracker**; `Docker/OrbStack` + `Tart macOS` + `Tart Linux` for **Execution platforms**).
2. **Deletion Test**:
   - Delete the GitHub Adapter → GitHub JSON payloads, Ruleset payloads, `refs/pull/<n>/head`, and `gh` CLI calls disappear with it.
   - Delete the Docker Adapter → Docker command construction, `DOCKER-USER` egress scripts, and container cleanup disappear with it.
   - Delete the CI migration planner → diff/coverage/evidence complexity reappears in both the **Interactive Agent Session** and the deterministic **Operator console** wizard.
3. **Preserve Authority & Security Invariants**:
   - `tsf-factory[bot]` **never** receives `workflows: write` (ADR 0004).
   - Generic `extra_files` **never** admits `.github/workflows/**`.
   - Untrusted **Runners** **never** mount the Mac Studio Docker socket, hold factory credentials, or choose arbitrary container/VM images.
   - `autonomous_squash` **always** requires verified native **Git host** protections; software-only checks never unlock autonomous merge (ADR 0011, ADR 0019).
   - Temporal replay compatibility for all pre-Phase-4 production histories is strictly preserved (`replay_golden` + live `WorkflowReplayer`, ADR 0010).

---

## 1. Crate Layering & Module Placement (ADR 0010)

The existing five-layer Rust architecture (plus the standalone `tsf-mcp-relay` crate) remains unchanged; Phase 4 moves leaked provider/runner details down into the proper layer:

```mermaid
flowchart TD
    P["tsf-policy (Pure, zero tokio/I/O)<br/>Typed Identities, Normalized Triggers, ProtectionIntent,<br/>Runner Requirements, Check Groups, CI Migration Planner"]
    W["tsf-workflows (Deterministic Temporal)<br/>WorkItem, CapacityCoordinator, Scheduled,<br/>Recorded ExecutionPlan & Durable Brake Publication"]
    A["tsf-adapters (Host I/O & Adapters)<br/>GitHost (GitHub, Forgejo) | TicketTracker (GitHub, Forgejo)<br/>RunnerBackend (Docker/OrbStack, Tart macOS, Tart Linux)<br/>Webhook Decoders | CI Inventory Reader"]
    ACT["tsf-activities (Activity Bridges)<br/>Execution Plan Resolution | Admitted Runner Execution<br/>Durable Publication & Reconciliation | Onboarding Execution"]
    BIN["tsf-bin (Host Composition)<br/>host.toml / projects.toml | Registry & Worker Setup<br/>Ingress | Local Bootstrap Helper | Console v1 + v2 API"]
    UI["tsf-console (macOS + iOS SwiftUI)<br/>v2 Client with v1 Fallback | Provider-Generated URLs<br/>Platform Readiness | CI Coverage & Retirement Approval Card"]

    P --> W
    P --> A
    W --> ACT
    A --> ACT
    ACT --> BIN
    BIN --> UI
```

---

## 2. Seam A — Independent `GitHost` and `TicketTracker` Adapters (ADR 0020)

### 2.1 Provider-Qualified Typed Identities

Replace bare `(owner, repo, u64)` assumptions with typed references in `tsf-policy::identity`:

```rust
pub struct GitHostId(pub String);        // e.g. "github", "forgejo-local"
pub struct TicketTrackerId(pub String);  // e.g. "github", "forgejo-local"

pub struct RepositoryRef {
    pub git_host: GitHostId,
    pub repository: String,              // provider-canonical repo key, e.g. "mikeacjones/shelfarr"
    pub web_url: Option<String>,         // provider-generated canonical URL for TSFConsole
}

pub struct TicketRef {
    pub tracker: TicketTrackerId,
    pub ticket_id: String,               // opaque stable ID (e.g. "42" or provider key)
    pub display_key: String,             // human display label, e.g. "#42"
    pub web_url: Option<String>,
}

pub struct PullRequestRef {
    pub repository: RepositoryRef,
    pub pull_request_id: String,
    pub display_key: String,
    pub web_url: Option<String>,
}
```

- **Legacy Workflow ID Preservation**: Existing Temporal `WorkItemWorkflow` IDs (`workitem/<owner>/<repo>/issue/<n>`, `workitem/<owner>/<repo>/pr/<n>`) remain valid via an explicit backward-compatible identity mapping; newly configured non-default provider **Work items** use provider-qualified IDs.
- **Zero Hardcoded URLs in `TSFConsole`**: Console v2 DTOs always carry provider-generated `web_url` fields (`RepositoryRef`, `TicketRef`, `PullRequestRef`) so `TSFConsoleMac` and `TSFConsoleiOS` never construct `https://github.com/...` strings.

### 2.2 Intent-Oriented Interfaces

Split the 46-method `HumanSurface` into narrow, intent-oriented traits in `tsf-adapters` with explicit separation between **factory authority** and **operator authority**:

```rust
pub trait GitHost: Send + Sync {
    async fn inspect(&self, target: &RepositoryRef) -> Result<RepositorySnapshot, GitHostError>;
    async fn prepare_checkout(&self, target: &CheckoutTarget) -> Result<CheckoutSource, GitHostError>;
    async fn resolve_verification_target(
        &self,
        target: &PullRequestRef,
        mode: VerificationTarget,
    ) -> Result<ResolvedVerificationRevision, GitHostError>;
    async fn publish_brake(&self, req: &BrakePublicationRequest) -> Result<PublicationReceipt, GitHostError>;
    async fn reconcile_protections(
        &self,
        target: &RepositoryRef,
        intent: &ProtectionIntent,
        authority: AuthorityContext,
    ) -> Result<ProtectionReport, GitHostError>;
    async fn open_or_update_pr(&self, req: &PullRequestMutation, authority: AuthorityContext) -> Result<PullRequestSnapshot, GitHostError>;
    async fn merge_pr(&self, req: &ConditionalMergeRequest) -> Result<MergeReceipt, GitHostError>;
}

pub trait TicketTracker: Send + Sync {
    async fn read(&self, ticket: &TicketRef) -> Result<TicketSnapshot, TicketTrackerError>;
    async fn reconcile_plan(&self, plan: &AuthorizedTicketPlan) -> Result<PlanReceipt, TicketTrackerError>;
    async fn reconcile_dependencies(&self, parent: &TicketRef) -> Result<DependencySnapshot, TicketTrackerError>;
    async fn publish_update(&self, update: &TicketUpdate) -> Result<PublicationReceipt, TicketTrackerError>;
}
```

- **Zero Scattered `gh` Calls**: All host `gh` subprocesses (`gh_rulesets.rs`, `gh_operator.rs`, `inception.rs`, `public_release.rs`, `decompose.rs`, `mcp_session.rs`, `host_checks.rs`) consolidate behind the GitHub `GitHost` / `TicketTracker` Adapters under `AuthorityContext::{Factory, Operator}` — never collapsing operator and factory credentials into one token source.
- **No Provider Refspecs in Workflows**: `refs/pull/<n>/head` moves strictly inside `GitHubGitHost::prepare_checkout`; `tsf-workflows` requests `CheckoutTarget::{PullRequestHead, ProposedMerge, BaseBranch, CommitSha}`.

### 2.3 Configuration Authority (`host.toml` & `projects.toml`)

```toml
# host.toml
[git_hosts.github]
adapter = "github"
# Existing [github.apps.<owner>] stays backward-compatible and maps into git_hosts.github + ticket_trackers.github

[ticket_trackers.github]
adapter = "github"

[git_hosts.forgejo_local]
adapter = "forgejo"
base_url = "https://forgejo.local"
credential_account = "tsf-forgejo-factory-token"

[ticket_trackers.forgejo_local]
adapter = "forgejo"
base_url = "https://forgejo.local"
credential_account = "tsf-forgejo-factory-token"
```

```toml
# projects.toml
[[projects]]
project_id = "shelfarr"
ticket_tracker = "github"

[projects.ci]
publish_base_checks = true

[[projects.repos]]
git_host = "github"
repository = "mikeacjones/shelfarr"
role = "primary"
```

### 2.4 Capability Negotiation & Protection Floor

A centralized protection evaluator in `tsf-policy::protection` compares `ProtectionIntent` against the Adapter's reported `ProtectionReport`:

| Capability | Preferred Native Guarantee | Software Fallback | `autonomous_squash` Eligibility | `human_merge` Eligibility |
|---|---|---|---|---|
| **Branch protection** | Native PR-only default branch rules | TSF refuses its own direct pushes | **Required (Native)** | Allowed with explicit acknowledgement |
| **Brake provenance** | Source-pinned Check Runs (`integration_id`) | Commit status / informational check | **Required (Native)** — missing `integration_id` rejected | Allowed with explicit acknowledgement |
| **Expected-SHA merge** | Atomic conditional merge (`expected_head_sha`) | Human merge | **Required (Native)** | Allowed (human merges) |
| **Immutable tags / releases** | Native tag & release immutability | Drift detection & alert | **Required (Native)** (unconditional per ADR 0020) | Allowed with explicit acknowledgement |
| **Ticket dependencies** | Native `blocked_by` edges | `Orchestrator` + `RunsLedger` DAG with reconciliation | Allowed (durable Orchestrator evidence) | Allowed |
| **Webhook recovery** | Native delivery replay (`GET /app/hook/deliveries`) | Authenticated polling + durable cursors + dedupe | Allowed with polling cursor enabled | Allowed |

### 2.5 Webhook Normalization

Provider-specific ingress (`tsf-adapters`) authenticates signatures, deduplicates provider delivery IDs, and decodes payloads into a single `NormalizedTrigger` enum consumed by `tsf-policy` and `tsf-workflows`:
- `TicketChanged`, `DependencyResolved`, `PullRequestHeadChanged`, `ReviewSubmitted`, `BrakeRerunRequested`, `BaseBranchAdvanced`.

### 2.6 Durable, Independently Retryable Brake Publication

```mermaid
flowchart LR
    T["BaseBranchAdvanced / PullRequestHeadChanged"] --> E["ExecuteCheckRun (Runner)"]
    E --> L["Persist Brake Result & Publication Intent<br/>(runs-ledger.db)"]
    L --> P["PublishBrake Activity (GitHost)"]
    P -->|"Ok"| R["Record PublicationReceipt<br/>(external_check_id, published_sha)"]
    P -->|"Transient Error"| P
    P -->|"Retries Exhausted"| I["Surface in Attention Inbox<br/>(Local Brake Result Preserved)"]
```

- `BrakePublicationPolicy`: `LedgerOnly`, `PullRequest`, `BaseBranch`.
- **Atomic Aggregate Publication**: Persist the aggregate **Brake** result and publication intent atomically in `runs-ledger.db` before any external publication call, and publish **one aggregate `tsf/check` verdict** after all required **Check groups** complete (recording per-group detail inside the check summary).
- Host-owned `[projects.ci] publish_base_checks` defaults `true` for newly CI-migrated private **Projects** and preserves existing behavior (`false`) for already-enrolled **Projects** until opted in.
- `public_release` companion repos stay strictly `LedgerOnly` (zero bot footprint). Internal base-comparison **Brakes** stay `LedgerOnly`.
- Retrying publication **never** re-executes the **Runner**. Uncertain publication reconciles by stable deterministic `external_id` (`tsf/<project>/<workitem>/<run_id>`) before posting a new check.

### 2.7 Second Real Adapter: Forgejo (`P4H`)

`ForgejoGitHost` + `ForgejoTicketTracker` tested against a real disposable OrbStack Forgejo container across three live configurations:
1. `GitHub` (**Git host**) + `GitHub` (**Ticket tracker**) — zero regression.
2. `GitHub` (**Git host**) + `Forgejo` (**Ticket tracker**) — proves Work item identity & ticket DAG independence.
3. `Forgejo` (**Git host**) + `Forgejo` (**Ticket tracker**) — proves checkout, PR publication, webhook normalization, commit-status publication, and explicit `autonomous_squash` refusal when native protection guarantees are absent.

---

## 3. Seam B — Host-Owned `Runner` Execution Platforms & Immutable Admission (ADR 0021)

### 3.1 Host-Owned Execution Platform Registry (`host.toml`)

```toml
# host.toml
[[capacity_groups]]
id = "studio-linux"
memory_mib = 49152
max_concurrent_runs = 6

[[capacity_groups]]
id = "studio-linux-vm"
memory_mib = 12288
max_concurrent_runs = 1

[[capacity_groups]]
id = "studio-macos"
memory_mib = 49152
max_concurrent_runs = 2 # Apple macOS guest EULA hard cap

[[runner_platforms]]
id = "studio-linux-base"
adapter = "docker"
runtime = "orbstack"
image = "tsf-linux-runner@sha256:<pinned>"
capacity_group = "studio-linux"
os = "linux"
arch = "arm64"
isolation = "container_egress_guarded"
capabilities = ["linux", "arm64", "rust", "zig", "python3"]

[[runner_platforms]]
id = "studio-linux-web"
adapter = "docker"
runtime = "orbstack"
image = "tsf-linux-web-runner@sha256:<pinned>"
capacity_group = "studio-linux"
os = "linux"
arch = "arm64"
isolation = "container_egress_guarded"
capabilities = ["linux", "arm64", "rust", "zig", "python3", "node22", "playwright-chromium"]

[[runner_platforms]]
id = "studio-linux-container-vm"
adapter = "tart_linux"
base_image = "tsf-linux-docker-arm64@sha256:<pinned>"
capacity_group = "studio-linux-vm"
os = "linux"
arch = "arm64"
isolation = "disposable_vm_softnet"
capabilities = ["linux", "arm64", "docker-build", "docker-run", "container-verify"]

[[runner_platforms]]
id = "studio-macos-xcode"
adapter = "tart_macos"
base_image = "tsf-macos-xcode-27.2"
capacity_group = "studio-macos"
os = "macos"
arch = "arm64"
isolation = "disposable_vm_softnet"
capabilities = ["macos", "arm64", "xcode", "ios-simulator"]
```

- **Curated Images Only**: Repositories **never** specify arbitrary Docker/VM image names in `.tsf.toml`. All images are host-owned, digest-pinned, and verified by `RunnerBackend::inspect()` host probes (verifying tool presence, egress guard, or guest agent readiness).
- **Unified 128 GiB Capacity Coordinator**: All local capacity groups share the single **128 GiB total** M4 Max memory budget (`32 GiB` host reserve, so **all active allocations—including `studio-linux`, `studio-linux-vm`, `studio-macos`, and trusted release memory—must fit within `96 GiB`**), keeping P1–P4 priorities and CLI quota accounting intact. `studio-linux-vm` (initially `12288` MiB, `max_concurrent_runs = 1`) is decoupled from Apple's 2-VM macOS guest SLA cap (which applies only to macOS guests).

### 3.2 `.tsf.toml` Version 2 & Check Groups (100% v1 Backwards-Compatible)

```toml
version = 2

[runner]
os = "linux"
resources = "heavy"
requires = ["rust", "python3", "node22"]
timeout_minutes = 35
caches = ["cargo", "npm"]

[[check_groups]]
name = "rust-and-web"
os = "linux"
resources = "heavy"
requires = ["rust", "python3", "node22"]
checks = [
  { name = "web-build", tier = "hermetic", cmd = "cd web && npm ci && npm run typecheck && npm run build" },
  { name = "web-unit", tier = "hermetic", cmd = "node --test web/tests/downloads.test.ts" },
  { name = "py-unit", tier = "hermetic", cmd = "python3 -m unittest discover -s scripts/abs_audible_match -v" },
  { name = "rust-checks", tier = "hermetic", cmd = "cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --locked" },
  { name = "openapi-drift", tier = "hermetic", cmd = "./scripts/check-openapi-drift.sh" }
]

[[check_groups]]
name = "playwright-e2e"
os = "linux"
resources = "heavy"
requires = ["rust", "node22", "playwright-chromium"]
checks = [
  { name = "e2e", tier = "host", cmd = "cd web && npm ci && npm run build && cd .. && cargo build --locked --bin shelfarr && cd web && npm run test:e2e" }
]
artifacts_on_failure = ["web/test-results/**", "web/playwright-report/**"]

[[check_groups]]
name = "container-verify"
os = "linux"
resources = "heavy"
requires = ["docker-build", "docker-run", "container-verify"]
checks = [
  { name = "docker-verify", tier = "host", cmd = "docker buildx build --load -t shelfarr:ci . && ./scripts/verify-container.sh shelfarr:ci" }
]
```

- **Execution Semantics**: Each **Check group** runs as one atomic **Run** on one admitted **Runner** (executed sequentially across groups initially; deterministic aggregation into a single **Brake** verdict).
- **Version 1 Compatibility**: Existing `version = 1` `.tsf.toml` files (`linux-standard`, `linux-heavy`, `macos-xcode`, flat `[[checks]]`) map losslessly in `tsf-policy` to a single default **Check group** with equivalent portable requirements.

### 3.3 Deep `RunnerBackend` Interface & Immutable `ResolvedExecutionPlan`

```rust
pub trait RunnerBackend: Send + Sync {
    async fn inspect(&self) -> Result<RunnerCapabilities, RunnerError>;
    async fn execute(
        &self,
        plan: &AdmittedExecutionPlan,
        workload: RunnerWorkload,
        cancel: CancellationToken,
    ) -> Result<ExecutionOutcome, RunnerError>;
    async fn reconcile(&self, ownership: &ResourceOwnership) -> Result<CleanupOutcome, RunnerError>;
}
```

- **Shared Across All Workloads**: `ExecuteCheckRun`, `ExecuteAgentRun`, `InteractiveTurnWorkflow` (**Agent turns**), and onboarding dry-runs (`OnboardingDryRunCheckReceiptV2`) ALL execute through `RunnerBackend` — deleting the duplicated Docker/Tart runner logic currently in `onboarding_routes.rs`.
- **Resolve Once, Execute Exactly What Was Admitted**:
  1. `ResolveExecutionPlan` activity matches pinned repository requirements + verified host capabilities + **Project** limits → immutable `ResolvedExecutionPlan` (`platform_id`, `platform_revision`, `image_revision`, `capabilities`, `allocation`, `capacity_group`, `task_queue`, `isolation`, zero credentials).
  2. Plan is recorded in Temporal workflow history (behind `ctx.patched(...)`) **before** requesting capacity from `CapacityCoordinatorWorkflow`.
  3. `RunnerBackend::execute` verifies live `platform_revision` & `image_revision` still match the admitted plan; on drift, fails closed (`StaleExecutionPlan`) for fresh admission rather than silently launching on a different environment.
- **Controlled Cold-Cache Preparation**: Onboarding dry-runs and first-time check runs separate an explicit credential-free dependency preparation phase (under verified LAN/host-loopback egress blocking, never exposing host secrets or LAN IPs) from hermetic verification, avoiding silent dry-run failures on cold `npm` / `cargo` caches.

### 3.4 Disposable ARM64 Tart Linux VM (`TartLinuxRunner`) Lifecycle (`P4D`)

For `docker-build` / `docker-run` / `container-verify` capabilities:
1. Verify pinned ARM64 Linux base VM digest and SUID `softnet` (`root:wheel`, `04755`) preflight.
2. `tart clone` disposable VM → register durable ownership in `RunsLedger` for `ReconcileOrphanResources`.
3. Boot with `--no-graphics --net-softnet` paired with **explicit, externally enforced and tested gateway, host, and LAN isolation** (never relying on Softnet's default rule set, which permits gateway and incoming traffic — enforce explicit egress/ingress deny policy outside the guest kernel and verify via preflight negative probes that gateway IP, host loopback/LAN, and RFC1918 targets are unreachable).
4. Connect via `tart exec` over `vsock` (zero guest IP/SSH required), verify guest-local `dockerd` + `buildx` healthy, verify zero factory credentials / registry push tokens / Apple signing identities exist in guest.
5. Stream pinned checkout tar over `vsock` (zero VirtioFS host mounts, zero host Docker socket).
6. Execute container build + unmodified `./scripts/verify-container.sh`, capture bounded logs/artifacts, `tart stop --timeout 1` + `tart delete`, release capacity lease.

---

## 4. Seam C — Platform-Aware Onboarding & Verified CI Migration (ADR 0022)

### 4.1 Pure Deterministic CI Migration Planner (`tsf-policy::ci_migration`)

Both the `repo_onboarding` **Interactive Agent Session** and the deterministic **Operator console** wizard invoke the exact same pure planner:
1. **Pinned Workflow Inventory**: Reads CI files at pinned `base_sha` (`.github/workflows/*.{yml,yaml}` initially; pluggable CI parsers for `.forgejo/workflows/*.{yml,yaml}`, `.gitlab-ci.yml`), recording exact `(path, blob_sha256, triggers, jobs, needs_edges, runs_on_arch, checkout_target, artifact_steps, permissions, secrets_referenced)`.
2. **Responsibility Classification & Coverage Matrix (`CiCoverageEntry`)**:
   - **`Migrated`**: Every step/check covered by a verified `.tsf.toml` **Check group** on an available host **Execution platform**, with explicit **Architecture Parity** (`x86_64` vs `arm64`, explicitly acknowledged if changing), **Revision Target Parity** (`VerificationTarget::ProposedMerge` vs `PullRequestHead`), **Trigger Parity** (`pull_request`, `push:main`, `workflow_dispatch`), and **Artifact Parity** (e.g., Playwright failure traces/screenshots staged via TSF evidence).
   - **`Retained`**: Release/deployment workflows (e.g., `release.yml`), public multi-OS matrices, or external CD dispatches — explicitly preserved and **rejected** by automatic CI retirement.
   - **`Blocked`**: CI jobs requiring a **Runner capability** not yet available on the host (e.g., `shelfarr` `container` job before `P4D` `TartLinuxRunner` is provisioned) — explicitly retained until capability + dry-run parity pass.
3. **Advisory-Only Release Cost Inspection**: Detects high-cost release workflows on default-branch pushes (e.g., `shelfarr/release.yml` burning ~86 hosted minutes/merge via QEMU multi-arch) and emits an advisory card with observed cost, downstream references (`nas-management`), and recommended delivery-policy change — **never** editing `release.yml` automatically.

### 4.2 Two-PR Safe Reversible Migration Protocol

1. **PR #1 — Configuration & Enrollment (`onboarding.open_config_pr` + `onboarding.enroll`)**:
   - Proposes `.tsf.toml` (v2), runs dry-run verification across all migrated **Check groups** via `RunnerBackend`, produces `OnboardingDryRunCheckReceiptV2` preserving **every P3F v1 binding** (`attempt_generation`, `base_sha`, `tsf_toml_sha256`, `extra_files_sha256`, dry-run check evidence) plus `(platform_revisions, image_revisions, coverage_matrix_sha256)`.
   - Preserves all P3F authorization invariants: 15-minute single-use **Approval cards**, durable `operation_id` committed to `approved_executing` before external side effects, crash-safe reconciliation of uncertain outcomes, fresh post-merge `HEAD` verification, `projects.toml` raw-byte compare-and-set under strict lock ordering (`HostConfigFlockGuard` → `RegistryFlockGuard` → `DryRunReceiptFlockGuard`), and 365-day independent audit retention.
   - Opens signed operator-attributed config PR (Approval Card #1), enrolls repository in `projects.toml` with `[projects.ci] publish_base_checks = true` (Approval Card #2), and waits until live `tsf/check` passes on a real PR + `main` push.
2. **PR #2 (and optional follow-up PRs) — Narrowly-Typed CI Retirement (`onboarding.open_ci_migration_pr`)**:
   - Local-only **Approval card** (requires Local UDS `console-local.sock` + operator credentials with verified GitHub `workflow` scope; fails closed with a reviewed local `.patch` fallback if scope is absent), bound to 15-minute TTL, durable `operation_id`, and 365-day audit retention.
   - Accepts **only** `CiWorkflowEdit` operations over pinned discovered workflow blobs:
     ```rust
     pub enum CiWorkflowEdit {
         RemoveTrigger { path: String, expected_blob_sha256: String, trigger: TriggerSelector },
         RetireJob     { path: String, expected_blob_sha256: String, job_id: String },
         RetireWorkflow { path: String, expected_blob_sha256: String },
     }
     ```
   - **Hard Safety Rules**:
     - Source-preserving YAML transformation (preserves comments/formatting on surviving jobs); **fail closed on ambiguous YAML, duplicate keys, unsupported YAML aliases/anchors, or unresolved dependencies**.
     - **Semantic Narrowing Proof**: Verifier proves trigger edits strictly narrow execution and surviving jobs remain semantically identical (zero added `permissions:`, `secrets.`, `uses:`, `run:`, or `runs-on:` lines).
     - **Fail-closed on `needs:` chains**: `RetireJob` rejects retiring any job referenced by `needs:` in any surviving job (never silently rewires dependencies).
     - **Explicit Pre-Approval Conversion Only**: Execution **never** auto-converts `RetireJob` into `RetireWorkflow` (never expanding approved authority); if retiring the remaining job(s) would empty a workflow, the planner must propose `RetireWorkflow` (with explicit `workflow_dispatch` disposition) **before Approval card creation**.
     - **Protection Reconciliation Before Retirement**: Removing retired GitHub Actions job names from required status checks is **separately authorized, recoverable, and verified before** retiring the corresponding CI jobs so PRs never deadlock.

### 4.3 `shelfarr` Concrete Acceptance Plan

| `shelfarr` Workflow / Job | Phase 4 Early Enrollment (`P4F`) | Phase 4 Complete Migration (`P4G` + `P4D`) |
|---|---|---|
| `ci.yml` → `rust-and-openapi` | **Migrated** (`studio-linux-web`) → verified live `tsf/check` | **Retired** via `RetireJob` PR #2 |
| `ci.yml` → `playwright-e2e` | **Migrated** (`studio-linux-web` + failure artifacts) → verified live `tsf/check` | **Retired** via `RetireJob` PR #2 |
| `ci.yml` → `container` | **Blocked / Retained** (awaits `P4D` `TartLinuxRunner`) | **Migrated** (`studio-linux-container-vm`) → **Retired** via follow-up PR |
| `release.yml` (`push:main`, `v*`, `workflow_dispatch`) | **Retained + Advisory** (recommends restricting multi-arch GHCR publish to `v*` tags + `workflow_dispatch` via separate operator decision) | **Retained** (never mutated automatically by CI onboarding) |

---

## 5. `TSFConsole` & Contract Versioning Strategy

- **Side-by-Side Contract v2**: Freeze `testdata/console-contracts/v1/` and `tsf-console/Contracts/v1/` (all 29 existing golden fixtures untouched!). Add `/api/v2/*`, `/local/v2/*`, `testdata/console-contracts/v2/`, and `tsf-console/Contracts/v2/` with deterministic `schema_sha256` verification.
- **Session Event Protocol Unchanged**: Keep `schema_version = 1` and all 17 canonical event kinds untouched; new onboarding coverage/platform payloads travel in versioned v2 proposal/evidence/read-model DTOs.
- **Negotiation & Fail-Closed Authority**: Updated `TSFConsoleMac` and `TSFConsoleiOS` negotiate v2 first with graceful read-compatible v1 fallback (disabling Phase 4 mutations on v1 servers), enforce **read-only mode on any unknown contract schema digest**, and preserve **Local-Mac-UDS-only authority** for all pre-enrollment operations (`host_onboarding`, `repo_onboarding`, `onboarding.open_config_pr`, `onboarding.enroll`, `onboarding.open_ci_migration_pr`, device pairing/revocation).
- **UI Scope**:
  - **macOS (`TSFConsoleMac`)**: `MacBootstrapWizardView` displays verified **Execution platforms** & curated image readiness; `MacRepoOnboardingWizardView` displays CI inventory, **CI coverage** matrix (architecture & revision parity badges), advisory release-cost warnings, and the dedicated local-only `onboarding.open_ci_migration_pr` **Approval card**; all PR/issue links use provider-generated `web_url`.
  - **iOS/iPadOS (`TSFConsoleiOS`)**: Equal remote read visibility into **Execution platforms**, **CI coverage**, and **Brake publication** receipts; local-only `onboarding.open_ci_migration_pr` stays strictly Local-Mac-UDS-only (`403` remote), zero UDS code in Core/iOS.

---

## 6. Temporal Replay Safety & Upgrade Gates

- Keep existing `RunnerPool` deserialization and historical workflow ID resolution intact indefinitely.
- Gate every new workflow command (`ResolveExecutionPlan`, durable `PublishBrake` activity separation, `ProposedMerge` revision resolution, grouped check execution, coordinator resource-group admission) behind explicit `ctx.patched(...)` markers across all five Temporal workflow types: **`WorkItemWorkflow`**, **`RunWorkflow`**, **`CapacityCoordinatorWorkflow`**, **`ScheduledTriggerWorkflow`**, and **`InteractiveTurnWorkflow`**.
- Capture pre-Phase-4 production histories in `testdata/histories/` during `P4A` covering active/pending legacy leases, grouped-check cancellation, publication recovery, and coordinator admission migration, and require all three gates green on every slice:
  - `cargo test -p tsf-workflows --test replay_golden`
  - `tsf worker --verify-replay`
  - `tsf worker --verify-replay --live`

---

## 7. Phase 4 Delivery Slicing (`P4A`–`P4H`)

```mermaid
flowchart TD
    P4A["P4A: Contracts, Characterization & Replay Baselines"]
    P4B["P4B: GitHost + TicketTracker Seams & Durable Brake Publication"]
    P4C["P4C: RunnerBackend Registry, Curated Images, .tsf.toml v2 & Admission"]
    P4D["P4D: Disposable Tart Linux VM Container-Build Runner"]
    P4E["P4E: Deterministic CI Migration Planner & Coverage Evidence"]
    P4F["P4F: Console v2, Platform Onboarding & Early shelfarr Enrollment"]
    P4G["P4G: Operator-Authorized CI Retirement & Complete shelfarr Migration"]
    P4H["P4H: Forgejo GitHost + TicketTracker Adapter Pair & Conformance"]

    P4A --> P4B
    P4A --> P4C
    P4C --> P4D
    P4C --> P4E
    P4B --> P4F
    P4E --> P4F
    P4D --> P4G
    P4F --> P4G
    P4B --> P4H
```

| Slice | Title | Blocked By | Exit Criterion |
|---|---|---|---|
| **P4A** | Architecture contracts, characterization tests & replay baselines | — | Frozen v1 contracts, pre-Phase-4 replay fixtures, baseline characterization tests for GitHub & Runner behavior. |
| **P4B** | `GitHost` + `TicketTracker` Interfaces, GitHub extraction & durable **Brake publication** | `P4A` | All GitHub production **Projects** run behind `GitHost`/`TicketTracker`; publication outage retries cleanly without rerunning **Brakes**; `[projects.ci] publish_base_checks` live. |
| **P4C** | `RunnerBackend` registry, curated images, `.tsf.toml` v2 & immutable admission | `P4A` | Docker & Tart pass shared conformance suite; every launched **Runner** matches its admitted `ResolvedExecutionPlan`; cold-cache Rust + Node 22 + Playwright work via `RunnerBackend`. |
| **P4D** | Disposable ARM64 Tart Linux VM container-build & verify **Runner** | `P4C` | `shelfarr` `docker buildx` + unmodified `verify-container.sh` passes inside a disposable guest VM with zero host Docker socket, verified `--net-softnet` isolation, and orphan reaping. |
| **P4E** | Deterministic CI inspection, **CI coverage** matrix & shared onboarding verification | `P4C` | Pure planner classifies all 3 `shelfarr` CI jobs + `release.yml` advisory; agent & wizard produce identical evidence; refuses retiring unproven jobs. |
| **P4F** | Console v2, platform-aware onboarding & early `shelfarr` enrollment | `P4B`, `P4E` | `TSFConsole` v2 live alongside frozen v1; `shelfarr` enrolled in `human_merge` with verified PR + `main` `tsf/check` **Brake publication** (unblocked by `P4D` & `P4H`). |
| **P4G** | Local-only `onboarding.open_ci_migration_pr` & complete `shelfarr` CI retirement | `P4D`, `P4F` | Validated `RemoveTrigger` / `RetireJob` / `RetireWorkflow` retires proven `shelfarr` CI jobs with zero bot `workflows: write` escalation and zero implicit `release.yml` edits. |
| **P4H** | Second real Adapter pair (`ForgejoGitHost` + `ForgejoTicketTracker`) | `P4B` | Same `tsf-policy` & `tsf-workflows` run end-to-end across `GitHub+GitHub`, `GitHub+Forgejo`, and `Forgejo+Forgejo`, refusing `autonomous_squash` when native protections are absent. |

---

## 8. Phase 4 Exit Criteria

1. **Zero Provider Leakage Above `tsf-adapters`**: `tsf-policy` and `tsf-workflows` contain zero GitHub event strings, zero `refs/pull/<n>/head` refspecs, zero `GitHubRulesetSpec` payload builders, and zero `gh` CLI calls; `TSFConsole` contains zero hardcoded `github.com` URLs.
2. **Two-Adapter Portability Proven Live**: `GitHub+GitHub`, `GitHub+Forgejo`, and `Forgejo+Forgejo` pass the cross-provider Work item lifecycle conformance suite, with `autonomous_squash` refused fail-closed when native protections cannot be guaranteed.
3. **Unified `RunnerBackend` & Immutable Admission**: `ExecuteCheckRun`, `ExecuteAgentRun`, `InteractiveTurnWorkflow`, and onboarding dry-runs execute exclusively through `RunnerBackend` using recorded `ResolvedExecutionPlan`s under the unified 128 GiB capacity coordinator.
4. **Isolated Container Verification Proven**: `shelfarr`'s `docker buildx` + unmodified `./scripts/verify-container.sh` passes inside `TartLinuxRunner` with zero host Docker socket mount, zero guest factory credentials, and verified `--net-softnet` egress isolation.
5. **Verified Two-PR CI Migration on `shelfarr`**: `shelfarr` runs PR + post-merge `main` **Brakes** locally via `tsf/check` with durable retryable **Brake publication** (0 GitHub Actions minutes for migrated CI), redundant CI jobs retired via local-only operator **Approval card** (`workflows: write` permanently withheld from `tsf-factory[bot]`), and `release.yml` preserved as advisory-only.
6. **Zero Replay & Contract Regressions**: Frozen Console v1 + new Console v2 golden fixtures match byte-for-byte across both repos; `replay_golden` and `tsf worker --verify-replay --live` pass 100%; `cargo clippy --workspace --all-targets -- -D warnings` and all `tsf-console` Brakes pass with 0 warnings.
