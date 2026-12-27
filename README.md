# Temporal Software Factory (`tsf`)

A local-first, [Temporal](https://temporal.io)-orchestrated autonomous coding factory for Apple Silicon macOS. `tsf` turns GitHub (or Forgejo) issues into verified, reviewed, green-CI pull requests using disposable Linux and macOS Runners, multi-stage verification brakes, and human-authored SSH-signed commits.

## How It Works

Every issue or PR runs as a durable Temporal `WorkItemWorkflow` coordinated by a singleton `CapacityCoordinatorWorkflow` (`coordinator/mac-studio`). Each execution step runs in an isolated `RunWorkflow` inside a disposable container or VM with zero access to host secrets.

```mermaid
flowchart LR
    GH["GitHub / Forgejo\nWebhooks & API"] -->|"POST /webhooks/github"| ING["tsf ingress\n(:7335 / :7334)"]
    ING -->|"Temporal Signals"| WI["WorkItemWorkflow\n(Durable State Machine)"]
    WI <-->|"Priority Leases (P1-P4)"| COORD["CapacityCoordinatorWorkflow\n(RAM & CLI Slot Admission)"]
    WI -->|"Child Workflow"| RUN["RunWorkflow\n(Atomic Execution Boundary)"]
    RUN -->|"Disposable Container / VM"| EXEC["Linux / macOS Runner\n(No Host Secrets)"]
    RUN -->|"Host-Side Publish & Sign"| GH

    classDef temporal fill:#1e1b4b,stroke:#818cf8,color:#f8fafc,stroke-width:2px
    classDef service fill:#0f172a,stroke:#38bdf8,color:#f8fafc,stroke-width:1.5px
    classDef external fill:#1e293b,stroke:#94a3b8,color:#f8fafc,stroke-width:1.5px

    class WI,COORD,RUN temporal
    class ING,EXEC service
    class GH external
```

### Delivery Pipeline

A PR stays in **Draft** until every deterministic brake, adversarial probe, code review, and external CI check is green:

```mermaid
flowchart LR
    T(["Issue: tsf:ready"]) --> IMP["Implement\n(Draft PR)"]
    IMP --> CHK["tsf/check\n(Repo Checks)"]
    CHK --> S1["Adversarial Stage 1\n(0-Token Anti-Tamper)"]
    S1 --> S2["Adversarial Stage 2\n(Cold Probe)"]
    S2 --> REV["Automated Review\n& Arbiter"]
    REV --> SIMP["Simplify Pass"]
    SIMP --> CI["External CI Gate\n(All Checks Green)"]
    CI --> READY(["Ready for Human Review"])

    CHK -. "Check Failed" .-> RW["Automated Rework\n(Up to 3 / Epoch)"]
    S1 -. "Counterexample" .-> RW
    S2 -. "Counterexample" .-> RW
    REV -. "Blocking Findings" .-> RW
    CI -. "Red CI" .-> RW
    RW --> CHK

    classDef temporal fill:#1e1b4b,stroke:#818cf8,color:#f8fafc,stroke-width:2px
    classDef gate fill:#172554,stroke:#60a5fa,color:#f8fafc,stroke-width:1.5px
    classDef rework fill:#3b0764,stroke:#c084fc,color:#f8fafc,stroke-width:1.5px
    classDef terminal fill:#064e3b,stroke:#34d399,color:#ecfdf5,stroke-width:2px

    class IMP,SIMP temporal
    class CHK,S1,S2,REV,CI gate
    class RW rework
    class T,READY terminal
```

- **Human commit authorship**: Host-side git publishing signs commits with your Ed25519 SSH signing key and your configured Git identity—no bot commit authorship leaks into history.
- **Strict config boundary**: Repositories own `.tsf.toml` (build/test commands and caches); the host owns `host.toml` and `projects.toml` (budgets, credentials, autonomy mode). Agents inside Runners cannot modify host policy.
- **Durable & replay-safe**: Every workflow survives daemon restarts and binary upgrades via Temporal replay verification (`tsf ctl deploy`).

## Setup Guides

Pick the path that fits you best:

| Guide | Best For |
| --- | --- |
| **[Setup via an AI Agent](docs/setup/agent-setup.md)** | Fastest path — copy-paste a prompt into Claude Code, Codex, or Antigravity to automate host setup and repo onboarding safely. |
| **[Manual Host Setup](docs/setup/host-setup.md)** | Step-by-step macOS Apple Silicon host bootstrap (build, Keychain, GitHub App, CLI auth, LaunchAgents, `tsf doctor`). |
| **[Repository Onboarding](docs/setup/repo-onboarding.md)** | Author `.tsf.toml`, validate it, enroll a repository in `projects.toml`, and run your first ticket. |

## Day-to-Day Operations

```bash
# Check host health, Temporal, GitHub App, and CLI contracts
tsf doctor --verify-contracts --verify-live

# Manage enrolled projects
tsf ctl project list
tsf ctl project pause <project-id>
tsf ctl project resume <project-id>

# Inspect and full-text search run history (runs-ledger.db)
tsf ctl runs list
tsf ctl runs show <run-ulid>
tsf ctl runs search "panic"

# Safely build, replay-verify, codesign, and deploy a new tsf binary
tsf ctl deploy
```

### Issue & PR Slash Commands

Comment on any tracked issue or PR to steer its `WorkItemWorkflow`:

- `/tsf rework [instructions]` — Start a fresh rework epoch and address feedback or merge conflicts.
- `/tsf retry` — Reset strikes and re-run from the current state.
- `/tsf pause` — Pause automated runs for this work item.
- `/tsf approve-plan` — Approve a decomposed multi-PR feature plan on a parent epic.

## Workspace Layout

| Crate | Purpose |
| --- | --- |
| `crates/tsf-policy` | Pure deterministic state machines, config schemas (`host.toml`, `projects.toml`, `.tsf.toml`), capacity admission, and fault taxonomy (zero I/O). |
| `crates/tsf-workflows` | Temporal workflows (`WorkItemWorkflow`, `CapacityCoordinatorWorkflow`, `RunWorkflow`, `ScheduledTriggerWorkflow`, `InteractiveTurnWorkflow`). |
| `crates/tsf-adapters` | External I/O adapters: GitHub/Forgejo APIs, bare git mirrors, macOS Keychain, SQLite `runs-ledger.db`, MCP broker. |
| `crates/tsf-activities` | Temporal activity implementations: disposable Docker/Tart runners, checks, adversarial verification, review, git publish. |
| `crates/tsf-bin` | Single `tsf` CLI & daemons (`worker`, `ingress`, `ctl`, `auth`, `doctor`, `console`, `mcp-session`). |
| `crates/tsf-mcp-relay` | Lightweight stdio MCP relay run inside isolated Runners. |

## Further Reading

- [GLOSSARY.md](GLOSSARY.md) — Canonical domain terms and definitions.
- [docs/adr/](docs/adr/) — Architecture Decision Records (`ADR-0002` through `ADR-0022`).
- [docs/spec/](docs/spec/) — Detailed design specifications.
- [skills/operations/](skills/operations/) — Built-in operational skills for host setup, repo onboarding, pipeline authoring, and troubleshooting.

## License

Licensed under the [GNU Affero General Public License v3.0](LICENSE) (`AGPL-3.0-or-later`).

