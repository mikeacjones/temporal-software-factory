# Manual Host Setup (macOS Apple Silicon)

This guide walks through setting up a Temporal Software Factory host from scratch on Apple Silicon macOS. For an agent-driven setup, see [Setup via an AI Agent](agent-setup.md).

## Host Runtime Architecture

```mermaid
flowchart LR
    PROXY["HTTPS Reverse Proxy\n(e.g. SWAG / Caddy / Tunnel)"] -->|":7335 POST /webhooks/github"| ING["tsf ingress\n(LaunchAgent)"]
    CONSOLE["TSFConsole / CLI"] -->|":7334 Bearer API"| ING
    ING <-->|"gRPC :7333"| TEMP["Temporal Server\n(Local SQLite, LaunchAgent)"]
    TEMP <-->|"Task Queues"| WORK["tsf worker\n(LaunchAgent)"]
    WORK -->|"Linux Runs"| ORB["OrbStack / Docker\n(tsf-linux-runner:spike)"]
    WORK -->|"macOS / VM Runs"| TART["Tart VMs + softnet\n(Optional)"]
    WORK <--> STATE["~/Library/Application Support/tsf\n(tsf.keychain-db, runs-ledger.db,\nhost.toml, projects.toml)"]

    classDef temporal fill:#1e1b4b,stroke:#818cf8,color:#f8fafc,stroke-width:2px
    classDef service fill:#0f172a,stroke:#38bdf8,color:#f8fafc,stroke-width:1.5px
    classDef store fill:#1e293b,stroke:#94a3b8,color:#f8fafc,stroke-width:1.5px

    class TEMP temporal
    class ING,WORK,ORB,TART service
    class PROXY,CONSOLE,STATE store
```

---

## 1. Prerequisites

- **Hardware**: Apple Silicon Mac (Mac Studio recommended) with at least **80 GiB free SSD**.
- **Toolchain**: Rust `1.100+` (`rustup`).
- **Core tools**:
  ```bash
  brew install temporal gh
  brew pin temporal          # Prevent Homebrew upgrades from breaking local Temporal SQLite schemas
  brew install --cask orbstack
  gh auth login
  ```
- **Optional (for macOS Xcode or Linux-in-VM Runners)**:
  ```bash
  brew install cirruslabs/cli/tart cirruslabs/cli/softnet
  ```
  Tart's egress firewall (`--net-softnet`) requires root SUID on `softnet`:
  ```bash
  SOFTNET_REAL="$(realpath /opt/homebrew/opt/softnet/bin/softnet)"
  sudo chown root:wheel "$SOFTNET_REAL" && sudo chmod 4755 "$SOFTNET_REAL"
  ```
- **Agent CLIs** (install whichever you plan to route to; 0-CLI deterministic check-only mode is also supported):
  - `agy` (Antigravity CLI)
  - `codex` (OpenAI Codex CLI)
  - `claude` (Claude Code CLI)

---

## 2. Build & Install `tsf`

```bash
cargo build --release -p tsf-bin --bin tsf
mkdir -p ~/.local/bin
cp target/release/tsf ~/.local/bin/tsf
tsf --version
```

Ensure `~/.local/bin` is on your `PATH`.

---

## 3. Build the Linux Runner Image

Build the base container image used by disposable OrbStack Linux Runners:

```bash
docker build -t tsf-linux-runner:spike -f docker/tsf-linux-runner.Dockerfile .
```

*(Optional)* If you need Docker-inside-Linux-VM isolation via Tart, run:

```bash
scripts/provision-tart-linux-docker-vm.sh
```

---

## 4. Initialize Keychain, Signing Key, and `host.toml`

This creates an isolated `0600` Keychain (`tsf.keychain-db`), a local codesign identity, an Ed25519 SSH signing key, and a baseline `host.toml` under `~/Library/Application Support/tsf`:

```bash
tsf auth bootstrap --init-keychain --bin-path ~/.local/bin/tsf
```

Register the generated public signing key on GitHub so factory commits display the **Verified** badge:

1. Copy `~/Library/Application Support/tsf/ssh-signing.pub`.
2. Open [github.com/settings/ssh/new](https://github.com/settings/ssh/new).
3. Choose **Key type: Signing Key** (not Authentication Key) and save.

Edit `~/Library/Application Support/tsf/host.toml` to set your Git identity (`[signing].committer_name` / `committer_email`), webhook bind/proxy CIDRs (`[ingress]`), and capacity limits (`[capacity]`), then validate:

```bash
tsf ctl validate-config --host ~/Library/Application\ Support/tsf/host.toml
```

---

## 5. Create and Import a Private GitHub App

1. Generate a 32-byte webhook secret:
   ```bash
   openssl rand -hex 32
   ```
2. Create a private GitHub App at [github.com/settings/apps/new](https://github.com/settings/apps/new):
   - **Where can this GitHub App be installed?**: `Only on this account`
   - **Webhook URL**: `https://<your-webhook-host>/webhooks/github` (reverse-proxied to `http://<mac-lan-ip>:7335/webhooks/github`; allow `POST` only on `/webhooks/github` and return `404` elsewhere)
   - **Repository permissions**:
     - Contents: Read & write
     - Pull requests: Read & write
     - Issues: Read & write
     - Checks: Read & write
     - Commit statuses: Read & write
     - Metadata: Read-only
     - Workflows: **No access**
   - **Subscribe to events**: `issues`, `issue_comment`, `issue_dependencies`, `label`, `pull_request`, `pull_request_review`, `check_run`, `check_suite`, `create`, `push`, `release`
3. Generate and download the `.pem` private key, install the App on your account, and note the **App ID** and **Installation ID** (from the `/settings/installations/<ID>` URL).
4. Import the credentials into `tsf.keychain-db` and securely shred the `.pem` file:
   ```bash
   printf '%s' '<YOUR_WEBHOOK_SECRET>' | tsf auth bootstrap \
     --import-github-app \
     --owner <your-github-user> \
     --app-slug <your-app-slug> \
     --app-id <APP_ID> \
     --installation-id <INSTALLATION_ID> \
     --pem-file ~/Downloads/<your-app>.private-key.pem \
     --webhook-secret-stdin \
     --delete-pem
   ```

---

## 6. Connect Agent CLI Credentials

Run only the providers you intend to use:

```bash
# Antigravity (agy) — captures isolated 0600 credentials into auth/agy-runner/
env -u DBUS_SESSION_BUS_ADDRESS tsf auth bootstrap --capture-agy

# Codex — provisions an isolated factory session in auth/codex-runner/
tsf auth bootstrap --login-codex

# Claude Code (optional) — generate token via `claude setup-token` first
printf '%s' '<CLAUDE_CODE_OAUTH_TOKEN>' | tsf auth bootstrap \
  --import-claude-token \
  --claude-token-stdin
```

---

## 7. Install Services, Reconcile Temporal, and Verify

Write the Temporal CLI profile (`~/.config/temporalio/temporal.toml`), initialize `runs-ledger.db`, and install the 3 macOS LaunchAgents:

```bash
tsf auth bootstrap \
  --write-temporal-profile \
  --init-ledger \
  --install-launch-agents
```

Start Temporal first, reconcile the `factory` namespace (30-day retention + `Tsf*` Search Attributes), then start `ingress` and `worker`:

```bash
GUI="gui/$(id -u)"
launchctl bootstrap "$GUI" ~/Library/LaunchAgents/com.mikeacjones.tsf.temporal.plist
tsf auth bootstrap --reconcile-temporal
launchctl bootstrap "$GUI" ~/Library/LaunchAgents/com.mikeacjones.tsf.ingress.plist
launchctl bootstrap "$GUI" ~/Library/LaunchAgents/com.mikeacjones.tsf.worker.plist
```

Run a full end-to-end health check:

```bash
tsf doctor --verify-contracts --verify-live
```

> **Interactive wizard reference**: [`scripts/bootstrap-operator.sh`](../../scripts/bootstrap-operator.sh) automates these stages interactively if you prefer a step-by-step terminal walkthrough (review the LAN IP and reverse-proxy defaults in Stages 2–3 before running).

---

## Key Paths

| Path | Contents |
| --- | --- |
| `~/Library/Application Support/tsf/host.toml` | Machine-level daemon, ingress, capacity, and signing config |
| `~/Library/Application Support/tsf/projects.toml` | Enrolled project registry |
| `~/Library/Application Support/tsf/tsf.keychain-db` | Isolated factory Keychain (`0600`) |
| `~/Library/Application Support/tsf/runs-ledger.db` | SQLite WAL + FTS5 run ledger |
| `~/Library/Logs/tsf/{temporal,ingress,worker}.{out,err}.log` | Service logs |

Next: [Onboard your first repository](repo-onboarding.md).
