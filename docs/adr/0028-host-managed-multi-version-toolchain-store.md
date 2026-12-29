# ADR-0028: Host-Managed Multi-Version Toolchain Store and Autonomous Compiler Upgrades

- **Status**: Accepted
- **Date**: 2026-12-29

## Context

`temporal-software-factory` previously baked single compiler versions (`ARG BLOOD_VERSION=0.0.25`, `ARG ZIG_VERSION=0.17.1`) directly into `docker/tsf-linux-runner.Dockerfile`. While simple for initial bootstrap, baking compiler versions into the single host runner image creates three dark-factory bottlenecks whenever an upstream compiler ships a breaking release (such as Blood `v0.0.26`):

1. **Manual host intervention**: Upgrading a project to a new compiler requires rebuilding and re-pinning the host Docker runner image by hand.
2. **Cross-PR coupling**: All concurrent PRs and repositories sharing the runner image are forced onto the same compiler version simultaneously, so a compiler-upgrade PR cannot be tested in parallel with feature PRs still targeting the previous version.
3. **Broken `upstream_watch` closure**: `task = "upstream_watch"` (ADR-0016) can detect a new `anomalyco/blood` release and assess breaking changes, but cannot autonomously execute, verify, and merge the upgrade PR if the runner container does not yet have the new compiler binary available.

## Decision

1. **Trusted-Host, SHA-256-Verified Multi-Version Toolchain Store (`tsf-adapters::toolchain_store`)**:
   - The host manages a content-verified toolchain store under `<state_dir>/toolchains/<tool>/v<version>/` (e.g., `blood/v0.0.25`, `blood/v0.0.26`).
   - All downloads happen strictly on the trusted host over HTTPS (never inside egress-restricted containers), verified against official `SHA256SUMS.txt` digests before atomic staging-directory rename and `.verified.sha256` marker creation.
   - Linux runner containers mount `<state_dir>/toolchains` strictly **read-only** at `/opt/tsf-toolchains:ro`.
2. **Deterministic Per-Branch Toolchain Resolution (`tsf-policy::toolchain`)**:
   - Before launching any `Check`, `Agent`, `AdversarialVerify`, or `ReleasePipeline` container for a target commit SHA, the host resolves pinned toolchains for that exact commit with strict precedence:
     1. Explicit repo version pin file in the commit (`.blood-version`, `.zig-version`),
     2. Declarative `[runner.toolchains]` map in host-owned/repo `tsf.toml`,
     3. Compiler version pin parsed from `.github/workflows/ci.yml` (`BLOOD_VERSION`) in that commit.
   - The host ensures each resolved `(tool, version)` is provisioned in `<state_dir>/toolchains/` and prepends `/opt/tsf-toolchains/<tool>/v<version>` to the container’s `PATH` environment variable.
   - Two concurrent PRs targeting `0.0.25` and `0.0.26` compile and verify side-by-side in parallel containers with zero image rebuilds and zero cross-branch interference.
3. **Closed-Loop `upstream_watch` Pre-Provisioning (`tsf-activities::upstream_watch`)**:
   - When an `upstream_watch` schedule targeting `anomalyco/blood` observes a new release (e.g., `v0.0.26`), the host automatically pre-fetches and SHA-256-verifies that toolchain into `<state_dir>/toolchains/blood/v0.0.26` prior to `UpstreamAssess`, informing the assessment and resulting upgrade ticket that the new compiler is already live in `/opt/tsf-toolchains/blood/v0.0.26`.

## Consequences

- Compiler upgrades become ordinary PRs: the agent updates `.blood-version` / `.github/workflows/ci.yml` (via ADR-0023 `[ci_automation]`), runs compiler codemods (`blood rewrite`), fixes breaking changes, updates `COMPATIBILITY.md`, passes all Brakes under the new compiler, and merges autonomously.
- Zero changes to Temporal workflow determinism or history replay.
- Existing baked-in runner binaries (`/usr/local/bin/blood`, `/usr/local/bin/zig`) remain as seamless fallback whenever a repository declares no explicit toolchain pin.
