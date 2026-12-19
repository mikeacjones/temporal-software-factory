---
name: tsf-troubleshooting
description: Diagnose halted, paused, or failing Temporal Software Factory WorkItems, Runs, quota pauses, Runner/MCP relay faults, and host health issues using read-only get_run_evidence, get_project_config, and get_host_facts tools.
---

# TSF Troubleshooting (`tsf-troubleshooting`)

Diagnose factory failures using read-only evidence first. Never speculate before reading actual `runs-ledger.db` records, check logs, and host diagnostics.

## Diagnostic Triage Order

1. **Gather Evidence**:
   - Call `get_session_context` and `get_project_config` to identify the project, repo, pool, and active `autonomy_mode` / schedules.
   - Call `get_run_evidence` to inspect recent Run outcomes, `failure_bucket`, `fault_code`, bounded check-log slices (`<= 64 KiB`), transcript summaries, `hooks.ndjson`, and Evidence blackboard discoveries.
   - Call `get_host_facts` for LaunchAgent status, Temporal `:7333`, OrbStack/Tart health, disk headroom (`>= 80 GiB`), and CLI auth/quota presence.

2. **Classify by `FailureBucket` & `FaultCode`**:
   - **`PolicyStop`**:
     - `QuotaExhausted`: Check `agy:gemini` (15% reserve) and `codex:chatgpt` (0% reserve) under `NeonAstraHighV2`; note Claude is retired from active routing and missing Claude auth is informational only.
     - `AuthFailed`: Check `agy` file token (`<state_dir>/auth/agy-runner/`, `DBUS_SESSION_BUS_ADDRESS` unset) or `codex` refreshless auth staging.
     - `CiRefused`: Check Gate-0 OrbStack `DOCKER-USER` `tsf-egress-guard`, macOS `softnet` root SUID (`04755`), or zero-Apple-cert Tart invariant.
     - `ContractViolation` / `ImmutablePathModified`: Inspect `VerificationContract` checks and `must_not_modify_globs`.
   - **`RunnerFault`**:
     - `DiskFloorRefused`: Free SSD below `80 GiB` floor; inspect cache/archive pruning ceilings.
     - `StartFailed` / `ExecReadinessTimeout`: Check OrbStack daemon, Tart VM clone/boot health, or `tsf-mcp-relay` socket connection.
   - **`TransientInfra`**: Upstream overload, GitHub API rate limits, or transient network errors; check Temporal retry/backoff state.
   - **`CheckFailure` / `ReviewBlocking`**: Read the exact failing check step output via `get_run_evidence` rather than re-guessing from symptoms.

3. **Safe Escalation**:
   - Report exact root cause, cited evidence (Run ULID, `FaultCode`, log excerpt), and minimal remediation.
   - If a configuration or host change is warranted, escalate only via `propose_configuration_change`, `propose_host_operation`, or `request_operator_input`—never bypass Approval cards or merge autonomy gates.
