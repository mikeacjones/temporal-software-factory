# Cross-Ticket Failure-Cluster Quarantine and Automatic Self-Healing (`[self_healing]`)

Extending the autonomy circuit breakers (ADR-0014), host-owned configuration, and policy-gated autonomous CI workflow automation (ADR-0023), we introduce an opt-in `[self_healing]` immune system in `tsf.toml` that prevents a fully autonomous dark factory from burning tokens repeatedly against systemic environmental or CI failures.

## Considered Options

- **Let each WorkItem retry independently until `ReworkCapReached`**: When a shared runner cache, upstream dependency, or CI workflow breaks, 4 concurrent WorkItems all hit the identical failure in parallel, waste LLM quota, and trip the autonomy circuit breaker into manual `human_merge`.
- **Immediately pause the entire project for human intervention on every failure**: Stops token burn but sacrifices unattended recovery when the failure is a repairable CI or base-branch regression that the factory can fix under ADR-0023.
- **Cross-ticket failure-cluster quarantine + scoped self-healing repair loop**: Groups recent project failures by `(fault_code, failure_sig_hash)` across distinct WorkItems, parks unrelated feature dispatch with zero container launches, runs deterministic host self-checks or dispatches ONE deduplicated `tsf:self-heal` repair ticket, and automatically resolves the quarantine and wakes parked WorkItems once the repair merges.

## Consequences

- Opt-in via `[self_healing] enabled = true` in trusted host-owned or base-anchored `tsf.toml` (disabled by default so existing circuit-breaker behavior is unchanged).
- Active quarantines are persisted durably in `runs-ledger.db` (`project_quarantines` table) with an automatic TTL ceiling (`quarantine_ttl_minutes`, default `120`) so a missed signal can never deadlock a project permanently.
- While a project quarantine is active with `repair_issue_number = Some(N)`, `FetchWorkItemContext` parks all other tickets cleanly in `BlockedOnDependencies` (zero container startup, zero LLM tokens) while admitting repair ticket `#N` immediately.
- When repair ticket `#N` merges or closes as `completed`, `RunsLedger` marks the quarantine resolved and the webhook/automerge handler wakes every parked WorkItem so normal delivery resumes automatically.
- Base-anchored policy evaluation prevents PR `.tsf.toml` edits from altering `[self_healing]`.
