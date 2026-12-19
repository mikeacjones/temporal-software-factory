---
name: pr
description: Author structured pull request proposals aligned to TSF's CodeChangeProposal contract (pr_title, summary_md, evidence_md, merge_danger_md, change_kind, and review_replies). Use when preparing a PR body or submitting a code_change proposal via submit_proposal.
---

# Pull Request Proposal Contract (`CodeChangeProposal`)

Every coding Run in Temporal Software Factory submits its pull request metadata through `mcp__tsf__submit_proposal` using the `code_change` (`tsf_policy::mcp::CodeChangeProposal`) schema. Never leave any required field generic or speculative.

## Required Fields

1. **`pr_title`**
   - Concise imperative title (`<= 72` chars) naming the concrete behavior or fix, e.g. `feat(policy): add FeatureInvolvement and DecisionArbiter schemas`.
   - Do not include ticket-only boilerplate without describing the change.

2. **`summary_md`**
   - State *what* changed and *why* in scannable bullets grounded in actual committed files and symbols.
   - Reference the originating issue/spec requirement and call out any deliberate scope boundaries or non-goals.
   - Never narrate intermediate dead-ends or tool invocations.

3. **`evidence_md`**
   - List exact verification commands executed inside the disposable Runner and their concrete observed results (pass counts, targeted regression tests, lint/clippy status).
   - For UI-touching changes where `require_pr_screenshots_on_globs` applies, embed staged screenshots via `![alt](tsf-artifact://<artifact_id>)` returned by `stage_artifact`.
   - Never claim a check passed unless you actually ran it against your final commit.

4. **`merge_danger_md`**
   - Provide an honest, concise assessment of merge and rollout risk:
     - **Low / Safe**: pure additive or well-isolated change with deterministic tests and zero schema/replay/auth impact.
     - **Medium / Elevated**: state migrations, Temporal workflow history/patch markers, security boundaries, config schema changes, or cross-repo contracts—explain exact rollback and verification mitigations.
   - Call out any `.tsf.toml`, workflow, auth, or dependency changes explicitly so cold reviewers and human operators can audit them immediately.

5. **`change_kind`**
   - Choose one canonical value: `bugfix`, `new_feature`, `refactor`, or `chore`.

6. **`review_replies`** *(for `Rework` Runs)*
   - Include one `{ thread_id, body_md }` entry per addressed inline review thread explaining the exact fix commit/behavior without dismissing valid objections.

## Hygiene Rules

- Ensure `git status` is clean before calling `submit_proposal`; all intended changes must be committed cleanly on the branch.
- Do not fabricate metrics, test outputs, or `tsf-artifact://` links.
- Do not include secrets, tokens, or personal host paths in any PR field.
