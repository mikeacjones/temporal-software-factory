# Setup via an AI Agent

The fastest way to set up Temporal Software Factory (`tsf`)—or onboard a new repository—is to let your coding agent (Claude Code, Codex, Antigravity, etc.) drive the commands while pausing strictly for human-only steps.

## How the Human / Agent Split Works

Never paste tokens, `.pem` private keys, or passwords into agent chat. Let the agent run all deterministic build, config, and validation steps, and run secret/browser steps yourself in your own terminal or browser.

```mermaid
flowchart TD
    START(["Start Agent Session\nin temporal-software-factory"]) --> CHECK["Agent: Probe Host Prerequisites\n(Rust, Homebrew, OrbStack, Temporal, gh)"]
    CHECK --> BUILD["Agent: Build tsf Binary\n& Linux Runner Docker Image"]
    BUILD --> SUDO{"Human Checkpoint 1:\nsudo softnet SUID &\nbrew pin temporal"}
    SUDO --> INIT["Agent: tsf auth bootstrap --init-keychain\n& Validate host.toml"]
    INIT --> GHAPP{"Human Checkpoint 2:\nRegister SSH Signing Key,\nCreate GitHub App & Import .pem"}
    GHAPP --> CLIS{"Human Checkpoint 3:\nAuthenticate Agent CLIs\n(agy / codex / claude)"}
    CLIS --> STARTD["Agent: Init Ledger, Install LaunchAgents,\nReconcile Temporal & Run tsf doctor"]
    STARTD --> READY(["Host Ready — Proceed to Repo Onboarding"])

    classDef agent fill:#1e1b4b,stroke:#818cf8,color:#f8fafc,stroke-width:2px
    classDef human fill:#3b0764,stroke:#f472b6,color:#fdf2f8,stroke-width:2px
    classDef done fill:#064e3b,stroke:#34d399,color:#ecfdf5,stroke-width:2px

    class CHECK,BUILD,INIT,STARTD agent
    class SUDO,GHAPP,CLIS human
    class START,READY done
```

---

## 1. Host Setup Prompt

Open your coding agent inside a clone of `temporal-software-factory` and paste:

> Set up Temporal Software Factory on this Mac by following `docs/setup/host-setup.md`.
>
> Rules:
> 1. Inspect what is already installed first (`rustc`, `brew`, `temporal`, `gh`, OrbStack/Docker, `tart`, `softnet`, `agy`/`codex`/`claude`, free disk space).
> 2. Handle all non-secret steps yourself: build and install `tsf` to `~/.local/bin/tsf`, build `tsf-linux-runner:spike`, initialize Keychain/signing (`tsf auth bootstrap --init-keychain`), validate `host.toml` with `tsf ctl validate-config`, install LaunchAgents, reconcile Temporal, and verify with `tsf doctor --verify-contracts --verify-live`.
> 3. **Pause and ask me** whenever a step requires `sudo`, browser actions (registering the SSH signing key or creating/installing the GitHub App), interactive OAuth login, or secret import. Give me the exact copy-paste command to run in my own terminal—never ask me to paste tokens, private keys, or secrets into chat.
> 4. Ask me for my GitHub username, commit name/email, and webhook URL before editing `host.toml`.

### What to expect

- **Minutes 1–5**: The agent checks prerequisites, builds `tsf`, and builds the Linux Runner Docker image.
- **Human checkpoints**: You'll be prompted at most 3 times (one-time `sudo` if using Tart, GitHub App + SSH signing key setup, and optional CLI OAuth capture).
- **Verification**: The agent finishes by running `tsf doctor --verify-contracts --verify-live` and reporting green health across Temporal (`:7333`), Ingress (`:7334`/`7335`), Keychain, and GitHub App auth.

---

## 2. Repository Onboarding Prompt

Once the host is running, paste this prompt into your agent (inside `temporal-software-factory` or the target repository):

> Onboard `<owner>/<repo>` into Temporal Software Factory by following `docs/setup/repo-onboarding.md`.
>
> Steps:
> 1. Inspect the repository's build system, test commands, and existing CI workflows.
> 2. Draft a minimal, deterministic `.tsf.toml` (`version = 1`) with the right `runner.pool`, `caches`, `[[checks]]`, and `[adversarial]` globs.
> 3. Validate `.tsf.toml` with `tsf ctl validate-config --repo <path-to-.tsf.toml>` until it passes with zero errors.
> 4. Open a PR adding `.tsf.toml` to the default branch (or commit it if I approve) and wait for it to merge.
> 5. Run `tsf ctl project onboard --primary <owner>/<repo> --dry-run` and show me the plan before running the live enrollment.
> 6. Keep `autonomy_mode = "human_merge"` and `schedules_enabled = false` until we verify the first ticket end to end.

---

## 3. Built-in TSF Interactive Onboarding (TSFConsole)

If you pair the native **TSFConsole** app (`tsf console pair`), TSF can also run onboarding inside its own isolated `InteractiveTurnWorkflow` containers using the bundled operations skills:

- **Host onboarding (`B0–B5`)**: [skills/operations/tsf-host-onboarding/SKILL.md](../../skills/operations/tsf-host-onboarding/SKILL.md) — reads sanitized host facts and submits typed approval cards instead of touching the host filesystem directly.
- **Repository onboarding**: [skills/operations/tsf-repo-onboarding/SKILL.md](../../skills/operations/tsf-repo-onboarding/SKILL.md) — inspects a pinned commit in a disposable Runner, validates `.tsf.toml` with a live dry-run, and proposes two approval cards (PR creation, then `projects.toml` enrollment).

See [Host Setup](host-setup.md) or [Repository Onboarding](repo-onboarding.md) for the exact underlying commands.
