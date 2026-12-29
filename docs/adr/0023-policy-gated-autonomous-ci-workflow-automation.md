# Policy-Gated Autonomous CI Workflow Automation

Amending [ADR-0004](./0004-github-tracker-app-identity-and-lan-ingress.md) and [ADR-0022](./0022-platform-aware-repository-onboarding-and-ci-migration.md), we allow opted-in repositories (`[ci_automation] enabled = true` in trusted host-owned or base-anchored `tsf.toml`) to autonomously author, verify, and merge safe edits to CI workflow files (such as `.github/workflows/ci.yml`) through strict separation of duties and a deterministic pure-Rust YAML policy floor enforced on the host before any remote push or merge. Because runner containers hold zero GitHub write credentials and all Git/GitHub mutations execute on the host after deterministic validation, this lets the factory own full SDLC evolution (new test lanes, native FFI builds, sample runners) without allowing arbitrary feature PRs to weaken CI or inject unsafe GitHub Actions triggers, privileges, or secrets.

## Considered Options

- **Keep `.github/workflows/**` unconditionally forbidden for all agent runs**: Prevents legitimate CI evolution in dark-factory mode and repeatedly forces human intervention whenever new native/integration/sample test tiers are introduced.
- **Unconditionally allow any agent PR to edit `.github/workflows/**`**: Allows a feature agent to weaken CI checks inside its own PR to bypass failing tests or inject `pull_request_target` / unpinned actions / write permissions.
- **Always force human merge (`force_human_merge = true`) on every CI PR**: Preserves human sign-off but breaks unattended end-to-end SDLC delivery even for strictly additive, read-only, SHA-pinned CI jobs verified live by GitHub Actions and cold Brakes.

## Consequences

- Feature PRs whose locked `VerificationContract.must_touch_globs` does not explicitly authorize a CI workflow file remain unconditionally blocked by `ForbiddenPath` (separation of duties: only planning roles or operators authorize CI scope, never the implementer).
- Every authorized `.github/workflows/**` diff must pass `tsf_policy::ci_workflow_policy::validate_ci_workflow_policy_diff` on the host before push and again before autonomous merge: release/deploy workflows are permanently excluded, `pull_request_target`/`workflow_run` triggers are forbidden, `permissions:` cannot escalate to `write`, no new `${{ secrets.* }}` references may be introduced, all third-party `uses:` must be 40-char SHA-pinned, and existing jobs/steps cannot be deleted or weakened (`if: false`, added `continue-on-error: true`, or appended `|| true`).
- GitHub App installation tokens continue to withhold `workflows: write` on all normal PR pushes/merges and request `workflows: write` strictly when a policy-verified CI workflow diff is pushed or fast-forwarded onto `base_branch` (requiring `Workflows: Read and write` enabled on the repository's enrolled GitHub App).
