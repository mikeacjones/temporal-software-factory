# Project Constitution and Governance Policy (`[governance]`)

Extending host-owned and base-anchored `tsf.toml` configuration (ADR-0013, ADR-0023), we introduce an explicit declarative `[governance]` section—the **Project Constitution**—that separates immutable human legal/policy choices from automated SDLC compliance enforcement. Human operators declare repository license protection, allowed third-party SPDX dependency licenses, attribution notice-file requirements (e.g., `THIRD_PARTY_NOTICES.md`), and local-vs-CI check parity once in trusted configuration; the factory then enforces compliance deterministically inside host-side Brakes (`tsf/check`, `HostMcpBroker`, and `git_publish`) with zero LLM token overhead.

## Considered Options

- **Rely solely on reviewer prompts and `AGENTS.md` prose**: Non-deterministic, easy for coding or review agents to overlook when lockfiles (`Package.resolved`, `Cargo.lock`, `package.lock`, `build.zig.zon`) change, and permits subtle license or CI drift.
- **Let agents freely decide project licenses or edit `LICENSE` files**: Violates legal accountability; choosing a repository's own license or granting a copyleft/proprietary dependency exception must remain a human constitution decision.
- **Declarative `[governance]` policy enforced deterministically in `tsf-policy` + host Brakes**: Keeps human intent explicit in `tsf.toml` while automating license allowlist checks, attribution notice updates, and CI-vs-`tsf.toml` parity enforcement on every PR.

## Consequences

- Protected license files (`LICENSE`, `LICENSE.md`, `LICENSE.txt`, `COPYING`, or custom `protected_license_files`) are fail-closed immutable (`ForbiddenPath`) whenever `[governance]` declares a `project_license` or protected license file list.
- Whenever a PR adds new external packages to tracked lockfiles (`Package.resolved`, `Cargo.lock`, `package.lock`, `build.zig.zon`, `package-lock.json`, `pnpm-lock.yaml`) and `notices_file` is configured, `tsf/check` deterministically verifies that `notices_file` exists and lists every newly introduced dependency.
- Whenever `allowed_dependency_licenses` is non-empty, `tsf/check` evaluates declared SPDX expressions (`OR`, `AND`, `/`, parentheses) in `notices_file` and modified manifests against the allowlist (honoring explicit operator `allowed_dependency_exceptions`).
- Whenever `enforce_ci_parity = true`, `tsf/check` deterministically verifies that every non-exempt non-simulator `[[checks]]` command is represented in `.github/workflows/ci.yml` (or `ci_parity_workflow_path`), preventing silent drift between local `tsf/check` and GitHub Actions.
- Base-anchored policy floor evaluation (`evaluate_base_anchored_repo_config`) prevents PRs from weakening `[governance]` or `[ci_automation]` in `.tsf.toml`.
