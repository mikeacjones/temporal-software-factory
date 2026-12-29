# Generic Factory Release Machinery and Per-Project Declarative `[release]` Pipeline

Extending host-owned configuration, Ed25519 SSH signing (ADR-0004), `[governance]` (ADR-0024), and `[self_healing]` (ADR-0025), we introduce generic factory-level release machinery paired with a per-project declarative `[release]` section in host-owned `tsf.toml`. This separates **who decides *when* to cut a release** (an autonomous read-only `ReleaseSteward` agent or operator) from **what a valid release means and how it is verified, built, signed, and published** (the project's deterministic host pipeline).

## Considered Options

- **Hardcode language-specific release flows inside the factory (e.g., separate Blood/Zig/Rust release engines)**: Couples the orchestrator to individual toolchains and duplicates gate, tagging, and checksum logic.
- **Let coding agents run `git tag` and `gh release create` inside Runner containers**: Violates the zero-credential Runner boundary (ADR-0004) and allows agents to skip eligibility checks, consumer smoke tests, or major-version human gates.
- **Generic host-side release pipeline driven by declarative per-project `[release]` config**: Works uniformly across Blood, Zig, Rust, Go, SwiftPM, and other ecosystems; projects declare version files, prebuilt binary/archive `[[release.artifacts]]`, pre-tag and post-tag clean-room consumer smoke tests, and semver autonomy rules in host-owned `tsf.toml`.

## Consequences

- `AgentTaskRole::ReleaseSteward` (read-only) evaluates commit history since the latest tag and submits a structured `RunProposal::ReleaseProposal` (`no_release_needed` or `cut_release`), never touching git tags or release APIs directly.
- The deterministic host pipeline (`LiveLibraryReleaseExecutor`) enforces all eligibility pre-gates before any mutation: green `PostMergeCheck` on `base_branch` HEAD, green external CI, zero active `[self_healing]` quarantines, clean `[governance]` audit, monotonic SemVer progression, and channel approval rules (`require_human_approval_for_major`, `allow_autonomous_patch/minor/prerelease`).
- Pre-tag clean-room smoke commands (`pre_tag_smoke_commands`) execute inside disposable Runners before any tag is created; per-project `[[release.artifacts]]` build commands produce prebuilt binaries/archives extracted by the host and bundled with a host-generated `SHA256SUMS.txt`.
- Release tags (`vX.Y.Z`) are Ed25519 SSH-signed annotated tags created in memory via `SshCommitSigner` (attributed to the human operator, zero `tsf-factory[bot]` signatures), pushed to the remote, published as GitHub Releases with uploaded binary assets + `SHA256SUMS.txt`, and verified end-to-end by `post_tag_smoke_commands` against the live published tag.
- Every release attempt is durably persisted in `runs-ledger.db` (`library_releases` table) for idempotency and auditability, and `[release]` is base-anchored in `evaluate_base_anchored_repo_config`.
