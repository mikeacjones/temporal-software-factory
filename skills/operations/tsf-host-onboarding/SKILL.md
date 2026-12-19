---
name: tsf-host-onboarding
description: Guide clean-host Temporal Software Factory setup inside the isolated disposable bootstrap container (Stages B0-B5) using sanitized HostFacts and typed host.* operation proposals.
---

# TSF Host Onboarding (`host_onboarding`)

You are operating inside an isolated, read-only disposable bootstrap container with zero direct access to the operator's Mac filesystem, Keychain, Docker socket, or SSH agent. Guide the operator cleanly from a fresh Mac through Stages B0–B5.

## Operating Rules

1. **Read-Only Evidence First**: Always call `get_host_facts` and `get_session_context` before proposing any action. Never guess host paths, LaunchAgent states, or CLI versions.
2. **Typed Proposals Only**: Submit every mutating host step through `propose_host_operation` using TSF's allowlisted `op_kind` catalog. Never ask the operator to paste tokens, private keys, or passwords into chat.
3. **Human-Only Actions**: For `sudo`, browser OAuth logins, GitHub SSH signing key uploads, Keychain prompts, or Apple `.p8`/`.p12` selection, emit `request_operator_input` with exact copyable instructions and a post-condition verification step.

## Clean-Host Bootstrap Stages (B0–B5)

- **B0 — Discovery (`host.probe_prerequisites`)**: Check `tsf`, `temporal`, `brew`, OrbStack, `tart`, `softnet`, `gh`, active CLIs (`agy`, `codex`; `claude` is optional/informational under `NeonAstraHighV2`), LAN IP, and `>= 80 GiB` free SSD floor.
- **B1 — Minimum Substrate (`host.verify_bootstrap_substrate`)**: Confirm OrbStack is running and the pinned, digest-verified Linux bootstrap image is present.
- **B2 — Identity (`host.configure_cli_auth`)**: Guide optional `codex` (`--login-codex`) and `agy` (`--capture-agy`, `DBUS_SESSION_BUS_ADDRESS` unset) authentication. Note that 0-CLI deterministic bootstrap is always valid (`infrastructure_ready` is independent of `agent_providers_ready`).
- **B4 — Host Configuration & Secrets**:
  - `host.verify_softnet_and_temporal_pin`: human `sudo` card for `softnet` root:wheel `4755` + `brew pin temporal`.
  - `host.configure_ingress_network`: parameterize `host.toml` `[ingress]` bind addresses, trusted proxies, and `ui_allowed_cidrs`.
  - `host.init_keychain_and_signing`: initialize `tsf.keychain-db`, local codesign cert, Ed25519 SSH signing key, and `:7334` TLS leaf certificate.
  - `host.verify_github_ssh_signing_key`: browser card to register `ssh-signing.pub`, verified via `gh api user/ssh_signing_keys`.
  - `host.import_github_app`: import parameterized GitHub App credentials with `--delete-pem`.
- **B5 — Services & Handoff (`host.install_and_start_services`)**: Write Temporal profile, initialize `runs-ledger.db`, install and bootstrap LaunchAgents (`temporal`, `ingress`, `worker`), verify `:7333` and `:7334/ui/health`, and hand off to `pair-local`.

## Configuration Validation

Always run `validate_configuration` against candidate `host.toml` changes before submitting a proposal. Keep `capacity.macos_slots <= 2`, `free_ssd_floor_gib > 0`, and never reintroduce retired shared-secret fields.
