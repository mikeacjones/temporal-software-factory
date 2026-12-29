# ADR-0029: Post-Adversarial Design Step-Back, Structural Drift Telemetry, and In-Context Pre-Commit Simplify

- **Status**: Accepted
- **Date**: 2026-12-29
- **Context**: Live autonomous dogfooding of `temporal-sdk-blood` (`#19` / PR `#37`)

## Context

Under ADR-0027, escalating repeated Stage-2 failures to frontier models with an `AccumulatedInvariantLedger` improved convergence, yet live telemetry on PR `#37` exposed two deeper structural weaknesses in the delivery loop:

1. **Patching forward into epicycles without stepping back**: When an initial PR exposes a shallow or leaky seam, repeated Stage-2 `AdversarialVerify` / `AutomatedReview` failures push the rework agent to pile on new internal state and special-case workarounds instead of questioning the architecture. On `#19`, `pkg/temporal/runtime.blood` grew from `1,397` lines (initial `Implement`) to `3,588` lines (`2.57×`), accumulating `+18` internal speculative-rollback structs and `~4,600` lines of rework churn (`3.3×` churn ratio), while `runtime_tests.blood` grew `4.9×` (`1,828 → 8,995` lines).
2. **Redundant standalone `Simplify` container round-trip**: Running a cold `Simplify` container *after* `tsf/check` on every PR added an extra container boot, redundant `tsf/check`, and redundant Stage-1 cycle (~3–5 minutes per PR) *after* bloated code had already been committed — while still failing to prevent rework epicycles.

Raw LOC ceilings alone are a poor signal (generated codecs, parser tables, and fixtures are legitimately large). The real signals of structural decay are **git-derived drift metrics** computed deterministically from initial `Implement` commit `1` to `head_sha`:
- **Rework churn ratio** (`cumulative_rework_lines_touched / initial_implement_lines`)
- **Per-file growth factor** (`current_lines / initial_lines`)
- **State-surface proliferation** (net new `struct`/`enum`/`trait`/`service`/`class` declarations added *during rework*)
- **Repeat-subsystem thrash** (distinct failing Stage-2 runs hitting overlapping paths)

## Decision

### 1. Deterministic Git-Derived Structural Drift Telemetry (`tsf-policy` + `tsf-activities`)
`FetchReworkContext` computes `StructuralDriftTelemetry` directly from the bare git mirror (0 LLM tokens, ~20 ms) comparing the branch's first commit (`Implement`) against `head_sha` and all subsequent rework commits, and injects a concise **Structural Drift & Complexity Telemetry** section into both `DesignStepBack` and `Rework` packets.

### 2. Fast Read-Only Post-Adversarial `DesignStepBack` Gate (`AgentTaskRole::DesignStepBack`)
Behind Temporal patch `"adr-0029-design-step-back-v1"`, before launching a heavy coding `Rework` container on `AdversarialFailed` (or on `ReviewChangesRequested` when `thrash_detected || structural_drift.drift_warning`), `WorkItemWorkflow` runs a fast read-only architectural step-back (`AgentTaskRole::DesignStepBack`, `[models].design_step_back` falling back to `rework_escalation` / `RoutingTier::Heavy`, capped at `<= 8m`, no git writes).

Fed with the failing Stage-2 findings, `StructuralDriftTelemetry`, `AccumulatedInvariantLedger`, and `codebase-design`, it emits a structured `DesignStepBackVerdict` with one of four actions:

| Action | When used | Host / Workflow Effect |
| --- | --- | --- |
| `targeted_patch` | Architecture is sound; failure is a localized real bug | Injects `root_cause_brief` into normal `Rework` (forbidding unnecessary state proliferation) |
| `structural_pivot` | Failure stems from a shallow seam, epicycle state machine, or high structural drift | Forces `ReworkMode::ArchitecturalEscalation`, injects `rip_out_targets` and `replacement_architecture`, forbidding incremental bandaids |
| `defer_as_follow_up` | **Strict guardrail**: ONLY honored when `trigger == AdversarialFailed` AND `AutomatedReview` has `0` blocking defects (no security/safety/panic/contract breach) and the probe is an unrealistic internal-state permutation | Publishes `tsf/adversarial-verify` as `Success` with transparent rationale on the PR, optionally opens a deduplicated `tsf:intake` follow-up issue, and unblocks merge |
| `re_slice_ticket` | Ticket itself is fundamentally over-scoped for a single PR | Posts structured slicing brief (`reslice_guidance`), halts rework cleanly, and flags for re-decomposition instead of burning more epochs |

Rust policy deterministically downgrades `defer_as_follow_up` to `targeted_patch` whenever `AutomatedReview` is failing or the trigger is not `AdversarialFailed`, ensuring the agent cannot bypass failing code reviews.

### 3. In-Context Pre-Commit Deepen & Simplify (Replacing Default Standalone `Simplify`)
- Both `Implement` and `Rework` system prompts include a mandatory **Pre-Commit Deepen & Simplify Pass** before `git commit` / `submit_proposal`: while full design context is warm, self-audit the diff against `codebase-design` (collapse shallow wrappers, remove dead bookkeeping, keep module seams deep and cohesive, re-run targeted checks).
- Behind Temporal patch `"adr-0029-in-context-simplify-v1"`, standalone pre-brake `Simplify` (`PendingSimplify`) and post-review `Simplify` containers are skipped for routine PRs, eliminating a redundant container boot + `tsf/check` + Stage-1 round-trip on every PR while keeping all pre-patch Temporal histories 100% replay-deterministic.

## Consequences

- **Higher throughput**: Saves 3–5 minutes per PR by doing simplification in-context before commit.
- **Early architectural divergence**: Structural bloat and shallow seams are caught in ~45s after the first or second Stage-2 failure instead of after 20+ patch rounds.
- **Proportional Stage-2 adversarial gating**: Contrived internal-state probes cannot infinitely block an otherwise clean PR once verified by the frontier `DesignStepBack` architect.
- **Zero replay breakage**: All workflow behavioral changes are strictly guarded by `ctx.patched("adr-0029-design-step-back-v1")` and `ctx.patched("adr-0029-in-context-simplify-v1")`.
