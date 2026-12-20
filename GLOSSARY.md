# Temporal Software Factory

A local-first software factory for a solo operator that turns greenfield ideas, tickets, PRs, and schedules into verified, human-reviewed merged code across multiple **Projects**.

## Language

### Tasks and runs

**Project**:
A software effort managed by the factory, spanning one or more repositories on independently configured **Git hosts** paired with an independently selected **Ticket tracker** (for example, a private working repository paired with a clean public release repository), or beginning at greenfield inception before any repository exists.
_Avoid_: workspace, product

**Task**:
A kind of work the factory performs, defined once and executed many times across a ticket, a PR, or a **Project** (for example: implement, check, automated review, rework, explore, ratchet).
_Avoid_: job, workflow, action (as names for a factory **Task**)

**Work item**:
A single tracked unit of work within a **Project**—such as a ticket together with its resulting pull request (each carrying its own provider-qualified identity), a standalone pull request, a planning ticket, or a greenfield **Project** inception—whose active lifecycle is serialized by the **Orchestrator**.
_Avoid_: issue, story, case

**Verification contract**:
The immutable, **Work item**-scoped criteria—expected change kind, verifiable outcome checks, and invariance boundaries—fixed before coding begins and evaluated by clean-room **Brakes** rather than by the coding **Run**.
_Avoid_: acceptance checklist, definition of done, self-check

**Trigger**:
A normalized domain event that starts or advances a **Run**—originating from a **Ticket tracker**, a **Git host**, a clock in the **Orchestrator**, or the completion of another **Run**—independent of provider-specific delivery mechanisms.
_Avoid_: webhook, payload

**Run**:
One execution of a **Task** on one **Runner**, from its **Trigger** to its finish, treated as a black box. A **Run** never waits for a human; it ends, and a human's later change to the **Ticket tracker** or **Git host** starts a new **Run**.
_Avoid_: session

**Interactive Agent Session**:
A durable, multi-turn, operator-steered conversation scoped to one of four trust profiles (`host_onboarding`, `repo_onboarding`, `project_assist`, `pipeline_authoring`) that executes strictly inside isolated disposable containers or **Runners** (zero bare-host model execution), streams structured events (`schema_version = 1`, 17 canonical kinds), proposes schema-validated host or configuration changes behind immutable 15-minute **Approval cards**, and executes each active **Agent turn** under capacity control while holding zero CLI slots or **Runner** leases when idle (see [ADR 0017](./docs/adr/0017-interactive-agent-sessions-typed-host-ops-and-local-bootstrap.md)).
_Avoid_: run, chat, terminal, PTY

**Agent turn**:
One operator-initiated step inside an **Interactive Agent Session** executed as an atomic `InteractiveTurnWorkflow` (`session-turn/<session_id>/<turn_id>`) inside a disposable container or **Runner** under `CapacityCoordinatorWorkflow` (`P3`, `maximum_attempts = 1`, owning-workflow-ID fenced against orphan reaping), persisting sanitized continuation artifacts across turns and releasing all leases immediately on completion, interruption, or yield (see [ADR 0017](./docs/adr/0017-interactive-agent-sessions-typed-host-ops-and-local-bootstrap.md)).
_Avoid_: message, chat turn, prompt step

**Approval card**:
The native `TSFConsole` / CLI review unit backed by an immutable, single-use authorization manifest created identically by **Agent turns** or deterministic wizards for privileged host operations, configuration changes, **CI migration plans**, or consolidated feature checkpoints, consumed atomically before external side effects execute (see [ADR 0017](./docs/adr/0017-interactive-agent-sessions-typed-host-ops-and-local-bootstrap.md), [ADR 0022](./docs/adr/0022-platform-aware-repository-onboarding-and-ci-migration.md)).
_Avoid_: confirmation dialog, popup, prompt

**Feature Request**:
An operator-authorized description of a desired capability tracked through a parent **Work item** whose **Feature Involvement** level governs how planning decisions, specification approval, and ticket-DAG promotion (`PlanAuthorization`) are handled, strictly independent of Project merge autonomy (see [ADR 0019](./docs/adr/0019-feature-involvement-cross-model-decision-arbitration-and-merge-independence.md)).
_Avoid_: epic, initiative, autonomous goal

**Feature Involvement**:
The operator-selected degree of human participation required during **Feature Request** planning and delivery preparation—`hands_on`, `checkpoint` (default), or `autonomous`—clamped by host-owned `projects.toml` limits and completely independent of Project `AutonomyMode` (`human_merge` vs. `autonomous_squash`) (see [ADR 0019](./docs/adr/0019-feature-involvement-cross-model-decision-arbitration-and-merge-independence.md)).
_Avoid_: merge autonomy, auto-merge mode, autopilot

**DecisionArbiter**:
The cross-model planning role (`AgentTaskRole::DecisionArbiter`, distinct from PR-oriented `JudgementCallArbiter`) in which Gemini Neon High proposes an evidence-backed planning decision and Codex Astra 6.3 High independently cross-examines it across separate atomic **Runs** (capped at 3 rounds, returning `Accept`, `Revise`, or `HumanOnlyBlocker`, with zero self-approval and zero consensus override of ADRs, security boundaries, or merge policy) (see [ADR 0019](./docs/adr/0019-feature-involvement-cross-model-decision-arbitration-and-merge-independence.md), [ADR 0006](./docs/adr/0006-dual-cli-harness-gemini-first-routing-and-atomic-run-boundary.md)).
_Avoid_: self-review, auto-approver, PR arbiter

**HumanOnlyBlocker**:
A typed, durable exception (one of 11 explicit `HumanOnlyBlockerKind` variants covering missing credentials, interactive auth, privileged host ops, Keychain/external dashboard/billing/hardware prerequisites, or exceeded planning caps) surfaced in the Attention Inbox with a concrete operator action and verifiable completion condition that parks only the affected dependency branch at zero Runner/CLI leases and never solicits secrets in chat (see [ADR 0019](./docs/adr/0019-feature-involvement-cross-model-decision-arbitration-and-merge-independence.md)).
_Avoid_: generic error, stall, chat question

**Engineering Skills Pack**:
The compile-time embedded, checksum-verified collection of 22 portable engineering and protected TSF operational `SKILL.md` skills (including protected TSF-native `pr` and 4 `tsf-*` skills) resolved with embedded-only isolation in cold **Brakes** (zero host/repo overrides, `base_sha`-pinned repo instructions, inert candidate diffs) and deterministic three-tier precedence (`embedded < host overrides < base_sha-pinned repo`) in non-cold **Runs** and **Interactive Agent Sessions**, projected uniformly across CLIs without scraping personal host dotfiles (see [ADR 0018](./docs/adr/0018-embedded-engineering-skills-pack-and-cold-review-isolation.md)).
_Avoid_: plugin cache, dotfiles, prompt bundle

**Execution platform**:
A host-configured means of providing disposable **Runners** with verified **Runner capabilities**, resource limits, and isolation guarantees (see [ADR 0021](./docs/adr/0021-host-owned-runner-platforms-and-execution-admission.md)).
_Avoid_: runner pool, backend driver, cloud provider

**Runner capability**:
A host-verified property of a **Runner** (such as operating system, toolchain, simulator access, or isolated container execution) that qualifies it to execute a **Task** or **Brake** (see [ADR 0021](./docs/adr/0021-host-owned-runner-platforms-and-execution-admission.md)).
_Avoid_: label, tag, runner feature

**Runner**:
The disposable execution environment provided by an **Execution platform** on which a **Run** executes, leaving no durable state behind once the **Run** finishes. A **Run**'s only durable memory of earlier **Runs** lives in the **Ticket tracker**, the **Git host**, and the **Orchestrator**.
_Avoid_: server, host, box, compute, sandbox

**Check group**:
An ordered collection of automated checks declared by a **Project** and executed together on one **Runner** as a single **Run** (see [ADR 0021](./docs/adr/0021-host-owned-runner-platforms-and-execution-admission.md)).
_Avoid_: workflow job, stage, matrix leg

**Brake**:
A quality gate—an automated deterministic check comprising one or more **Check groups** (each executed as a separate **Run**), a **Performance guard**, an adversarial verification **Run**, a monotonic hill-climbing objective gate, a cold automated review **Run**, or human PR review—that enforces **Project**-wide checks and the **Work item**'s **Verification contract** to bound the throughput and quality of automated **Triggers**.

**Brake publication**:
A durable, independently retryable report of a **Brake** outcome made visible against a specific revision on the **Git host** (see [ADR 0020](./docs/adr/0020-independent-git-host-and-ticket-tracker-adapters.md)).
_Avoid_: check upload, status post

**CI migration plan**:
A reviewable proposal produced during repository onboarding describing which existing repository CI responsibilities will become factory **Brakes**, which will remain externally executed, and which require additional **Runner capabilities** (see [ADR 0022](./docs/adr/0022-platform-aware-repository-onboarding-and-ci-migration.md)).
_Avoid_: workflow rewrite, actions converter

**CI coverage**:
The explicitly verified extent to which a repository's required verification responsibilities are satisfied across its target revisions, execution architectures, and **Execution platforms** (see [ADR 0022](./docs/adr/0022-platform-aware-repository-onboarding-and-ci-migration.md)).
_Avoid_: test coverage, parity guess

**Performance guard**:
A **Project**-configured, base-anchored regression **Brake** that verifies a pull request does not regress key metrics against the target branch without requiring a speedup.
_Avoid_: benchmark climb, perf ratchet, speedup gate

**Release staging**:
An explicitly operator-triggered pre-tag **Project** preparation flow that drafts release metadata and a QA test plan, builds and signs an internal beta on the trusted host, and opens a paired sanitized public draft pull request—never merging, tagging, or submitting publicly on its own.
_Avoid_: auto-release, CD pipeline, release automation

**Evidence blackboard**:
Bounded, role-gated notes and check-health facts recorded in the **Orchestrator** across **Runs** of a **Project**, hidden from cold automated review and adversarial verification **Brakes**.
_Avoid_: shared memory, scratchpad, agent journal

### Services

**Ticket tracker**:
The service where tickets live and the factory's primary human interface, where the operator schedules work, converses with agents in comments, and triggers **Runs** through ticket changes.
_Avoid_: issue tracker, ticket manager, project board

**Ticket source**:
Anything outside the factory that creates tickets in the **Ticket tracker** (for example: an **Upstream watch**, a monitor, an error tracker, or a scheduled scan).
_Avoid_: data source, trigger source, intake

**Upstream watch**:
A scheduled host-side **Ticket source** that polls an external dependency or toolchain release feed with zero model tokens and wakes an assessment **Run** only when an eligible new release appears.
_Avoid_: poller, release scraper, feed monitor

**Git host**:
The service where branches, pull requests, and code reviews live.
_Avoid_: code host, forge, repo

**Orchestrator**:
The durable execution component that receives **Triggers**, starts **Runs** on **Runners**, and serves as the sole authoritative record of which **Runs** are queued, in flight, or finished.
_Avoid_: dispatcher, scheduler, control plane

**Operator console**:
A stateless client over the **Orchestrator**, **Ticket tracker**, and **Git host** where the operator triages **Work items** awaiting human input, inspects **Runs**, **Execution platforms**, **CI coverage**, **Brake publication** outcomes, and the **Evidence blackboard**, and executes human decisions without owning authoritative state of its own.
_Avoid_: dashboard, web UI, portal, control panel

**Local Bootstrap Helper**:
The local-only `tsf console helper` process bound to a `0600` Unix domain socket (`console-local.sock`, authenticated via kernel `LOCAL_PEERCRED` and a per-launch capability token, never TCP or root) that drives clean-host setup Stages B0–B5 (100% deterministic agent-free fallback plus optional isolated Codex Astra High bootstrap container with zero bare-host model execution), typed host operations, and privileged local approvals before `:7334` ingress or Temporal are running and hands off seamlessly via `ingress-control.sock` to the **Operator console** (see [ADR 0017](./docs/adr/0017-interactive-agent-sessions-typed-host-ops-and-local-bootstrap.md), [ADR 0014](./docs/adr/0014-headless-operator-api-and-native-swiftui-console.md)).
_Avoid_: daemon, root agent, setup script, local proxy

**Observability platform**:
The optional service where logs, agent traces, and status from **Runs** are sent so the operator can inspect what happened inside each **Run**.
_Avoid_: observability, logs, monitoring, dashboard
