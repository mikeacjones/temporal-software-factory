# Temporal Software Factory

A local-first software factory for a solo operator that turns greenfield ideas, tickets, PRs, and schedules into verified, human-reviewed merged code across multiple **Projects**.

## Language

### Tasks and runs

**Project**:
A software effort managed by the factory, spanning one or more repositories on the **Git host** (for example, a private working repository paired with a clean public release repository), or beginning at greenfield inception before any repository exists.
_Avoid_: workspace, product

**Task**:
A kind of work the factory performs, defined once and executed many times across a ticket, a PR, or a **Project** (for example: implement, check, automated review, rework, explore, ratchet).
_Avoid_: job, workflow, action (as names for a factory **Task**)

**Work item**:
A single tracked unit of work within a **Project**—such as a ticket together with its resulting pull request, a standalone pull request, a planning ticket, or a greenfield **Project** inception—whose active lifecycle is serialized by the **Orchestrator**.
_Avoid_: issue, story, case

**Verification contract**:
The immutable, **Work item**-scoped criteria—expected change kind, verifiable outcome checks, and invariance boundaries—fixed before coding begins and evaluated by clean-room **Brakes** rather than by the coding **Run**.
_Avoid_: acceptance checklist, definition of done, self-check

**Trigger**:
The event that starts a **Run**: a change in the **Ticket tracker** or **Git host**, a clock in the **Orchestrator**, or the completion of another **Run**.

**Run**:
One execution of a **Task** on one **Runner**, from its **Trigger** to its finish, treated as a black box. A **Run** never waits for a human; it ends, and a human's later change to the **Ticket tracker** or **Git host** starts a new **Run**.
_Avoid_: session

**Runner**:
The disposable execution environment on which a **Run** executes, leaving no durable state behind once the **Run** finishes. A **Run**'s only durable memory of earlier **Runs** lives in the **Ticket tracker**, the **Git host**, and the **Orchestrator**.
_Avoid_: server, host, box, compute, sandbox

**Brake**:
A quality gate—an automated deterministic check **Run**, a **Performance guard**, an adversarial verification **Run**, a monotonic hill-climbing objective gate, a cold automated review **Run**, or human PR review—that enforces **Project**-wide checks and the **Work item**'s **Verification contract** to bound the throughput and quality of automated **Triggers**.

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
A stateless client over the **Orchestrator**, **Ticket tracker**, and **Git host** where the operator triages **Work items** awaiting human input, inspects **Runs** and the **Evidence blackboard**, and executes human decisions without owning authoritative state of its own.
_Avoid_: dashboard, web UI, portal, control panel

**Observability platform**:
The optional service where logs, agent traces, and status from **Runs** are sent so the operator can inspect what happened inside each **Run**.
_Avoid_: observability, logs, monitoring, dashboard
