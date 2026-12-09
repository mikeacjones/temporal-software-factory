# Three-Part Temporal Topology, ULID Run IDs, and Paid-Run Retry Boundary

The **Orchestrator** uses Temporal as the sole authoritative execution-state engine (no local-file shadow supervisor or sidecar state DB) structured into three workflow roles: (1) a kind-polymorphic parent **Work item** workflow (`workitem/<owner>/<repo>/issue/<n>` or `.../pr/<n>`) that serializes **Triggers**, owns bounded rework/triage policy and HITL revision tokens, proactively calls `Continue-As-New`, and completes on close/merge; (2) an ephemeral child **Run** workflow (`run/<ulid>`) that acquires capacity, runs one **Task** on one disposable **Runner**, and always terminates without waiting for humans; and (3) a lightweight capacity-coordinator workflow enforcing cross-item Mac Studio and CLI quota budgets. Paid agent-invocation activities run with `maximum_attempts = 1` (never silently auto-retried by Temporal) and return classified `Ok(RunActivityOutcome)` results across a four-bucket failure taxonomy (`TransientInfra`, `RunnerFault`, `TaskFailure`, `PolicyStop`) to the pure-Rust `tsf-policy` crate, while workflow/control-plane work runs on an isolated `orchestrator` Task Queue and `tsf ingress` runs as a separate LaunchAgent from `tsf worker`.

## Considered Options

- **Stateless per-Run workflows (no parent Work item workflow)**: Forces retry caps, failure-signature history, per-ticket mutual exclusion, and HITL revision tokens back into scraped **Ticket tracker** comments or a shadow local database, re-introducing split-brain state and race conditions.
- **Ticket-only, code-PR-hardcoded parent workflow**: Breaks on standalone PRs without tickets and prevents supporting multi-turn conversational planning **Work items** (such as factory-driven Wayfinder) without rewriting the **Orchestrator** core.
- **Mutable attempt-counter Run IDs and default Temporal Activity retries on CLI Runs**: Previously caused ID/branch/worktree collisions on reopen or retry and duplicate paid LLM runs on transient timeouts.

## Consequences

- Every **Run** has a globally unique, chronologically sortable ULID/UUIDv7 identity independent of retry counters, so reopens and retries never collide.
- Repo-wide and factory maintenance scheduled **Tasks** bypass **Work item** workflows via a thin scheduled-trigger workflow (`sched/<project>/<name>` or `sched/_factory/<name>` on `orchestrator`) that allocates a true ULID and launches ephemeral `run/<ulid>` workflows, preserving ULID resource fencing despite Temporal's RFC3339-suffixed scheduled workflow IDs.
- Making **Work item** workflows kind-polymorphic and surface-agnostic lets Phase 1 focus strictly on `delivery` and `pr-review` while supporting conversational planning **Tasks** and alternate human interfaces cleanly in later phases.
- Running `tsf ingress` separately from `tsf worker` ensures worker drains and upgrades never drop incoming **Triggers**.
