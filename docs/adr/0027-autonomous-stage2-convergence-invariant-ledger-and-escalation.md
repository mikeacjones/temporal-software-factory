# ADR-0027: Autonomous Stage-2 Convergence, Accumulated Invariant Ledger, and Frontier Escalation

- **Status**: Accepted
- **Date**: 2026-12-29

## Context

Dogfooding `temporal-software-factory` in fully autonomous mode (`autonomous_squash`) on `temporal-sdk-blood` revealed a control-loop failure mode on complex stateful runtime PRs (notably issue `#19` / PR `#37`):

1. Cold Stage-2 Brakes (`adversarial_verify` + `automated_review`) correctly caught four distinct, real replay-deadlock bugs in `pkg/temporal/runtime.blood` across consecutive runs.
2. Each `Rework` attempt ran with the exact same incremental-patch prompt and standard coding model (`gemini-4-neon-high`), receiving only the *latest* Stage-2 failure packet and stub `PriorAttemptRollup` lines (`task=... epoch=... fault=... head=...`) with zero memory of prior counterexamples or blocking findings.
3. Fixing counterexample N silently re-broke earlier invariants (1..N-1) by layering ad-hoc heuristics onto a flawed state model.
4. Pre-brake `Simplify` ran mid-rework before Stage-2 converged, mutating fragile code and adding churn.
5. After `3/3` identical incremental patches failed to converge, the workflow halted with `PolicyStop:ReworkCapReached` + `needs-human`, stalling the entire downstream dependency graph until a human commented `/tsf rework`.

## Decision

1. **Accumulated Stage-2 Invariant Ledger (`tsf-policy::rework`, `tsf-activities::rework`)**:
   - `FetchReworkContext` reads persisted `runs/<run_ulid>/proposal.json` artifacts for prior `adversarial_verify` (`AdversarialProbeResult`) and `automated_review` (`ReviewVerdict`) runs on the Work item (including across prior epochs), extracts bounded `AccumulatedInvariantEntry` records (up to `8` distinct counterexamples/findings), enriches `PriorAttemptRollup` summaries, and injects a dedicated `## Accumulated Stage-2 Invariants (Do Not Regress)` section into `/run/context/workitem.md`.
2. **Subsystem-Thrash Detection & Pre-Brake `Simplify` Suppression**:
   - `detect_subsystem_thrash` flags thrashing whenever `>= 2` distinct prior Stage-2 runs failed on the PR (highlighting overlapping modified/reviewed paths).
   - Under `ctx.patched("fix-rework-escalation-convergence-v1")`, pre-brake `Simplify` is suppressed whenever the PR is actively in rework (`rework_attempts_in_epoch > 0`) or recovering from a Stage-2 failure (`last_adversarial_conclusion == Failure || last_review_conclusion == Failure`), so cosmetic simplification never perturbs an unconverged PR.
3. **Autonomous Escalation Ladder & Dedicated `[models].rework_escalation` Route**:
   - Add `"rework_escalation"` to `StageModelsConfig` (`VALID_STAGE_MODEL_KEYS`), resolving `rework_escalation -> rework -> default`. Projects can pin frontier escalation models (for example, `rework_escalation = ["gemini-4-carbon-high", "gemini-4-carbon-medium"]`) strictly for thrashing / final-arbiter rework runs while keeping routine `implement`/`rework` runs fast and cheap.
   - Introduce `ReworkMode::{Incremental, ArchitecturalEscalation, FinalArbiter}`:
     - When thrash is detected (`>= 2` distinct Stage-2 failures) or the epoch reaches attempt `3`, `Rework` promotes to `ArchitecturalEscalation` (`RoutingTier::Heavy`, `task_name = "rework_escalation"`), switching the prompt from incremental patching to root-cause architectural redesign across all accumulated invariants simultaneously.
     - Under `AutonomyMode::AutonomousSquash`, the epoch gains a dedicated `4th` **Final Autonomous Arbiter** slot (`MAX_AUTONOMOUS_REWORK_ATTEMPTS_PER_EPOCH = 4`, `ReworkMode::FinalArbiter`, `RoutingTier::Heavy` / `rework_escalation`) before `PolicyStop:ReworkCapReached` halts to `needs-human`. Under `HumanMerge`, the `3`-attempt cap is preserved and attempt `3/3` runs as `FinalArbiter`.
4. **Tighter Vertical-Slice Scoping in `Decompose`**:
   - `build_decompose_system_prompt` explicitly forbids bundling more than 2–3 tightly coupled stateful runtime/engine subsystems into one `ChildSpec`, ensuring core state machines are verified independently before layering additional features.

## Consequences

- Deterministic cold Brakes remain untouched and unweakened.
- Normal PRs incur zero extra model cost; frontier models (`gemini-4-carbon-high` / `gemini-4-carbon-medium`) fire only on PRs that actually thrash or reach the final arbiter slot.
- All workflow behavior changes are gated behind `ctx.patched("fix-rework-escalation-convergence-v1")` with `#[serde(default)]` DTO fields, preserving 100% Temporal history replay compatibility.
