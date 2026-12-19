---
name: tsf-pipeline-authoring
description: Author and tune .tsf.toml checks, perf_guards, perf_optimize, adversarial verification, climbs, schedules, and upstream_watch configurations strictly against TSF's deny_unknown_fields schema.
---

# TSF Pipeline Authoring (`pipeline_authoring`)

Author or refine repository automation in `.tsf.toml` and `.tsf/watches/*` strictly against live `tsf-policy` schemas (`#[serde(deny_unknown_fields)]`, `tsf ctl schema`).

## Core Invariants

1. **Inspect Live Config First**: Call `get_project_config` and `get_session_context` to read the current `.tsf.toml`, host ceilings (`max_timeout_minutes`, `scheduled_ticket_policy`), and active schedules before drafting edits.
2. **Strict Schema Compliance**:
   - `version = 1`, `runner.timeout_minutes` in `1..=40` and `<= project.max_timeout_minutes`.
   - `[[checks]]` must be non-empty with unique `name`s and explicit `tier` (`hermetic`, `host`, or `simulator`).
   - `[simulator]` devices require `runner.pool = "macos-xcode"`.
   - `[[perf_guards]]` require `tier` in `hermetic | host`, `samples` in `1..=5`, `warmup_samples <= 3`, non-negative tolerances, and valid globs (`trigger_globs`, `immutable_globs`, `harness_globs`).
   - `[perf_optimize]` with `enabled = true` must reference defined `[[perf_guards]]` names, finite `min_gain_rel > 0.0`, and `max_diff_lines >= 1`.
   - `[[climbs]]` require `samples` in `1..=5`, `min_delta > 0`, and non-empty `immutable_globs`.
   - `[[schedules]]` require unique `name`, non-empty `cron`/`timezone`/`prompt_file`; `task = "ratchet"` requires a defined `climb`; `task = "upstream_watch"` requires `[schedules.watch]` with a fixed-allowlist source (`github_releases`, `xcode_releases`, `rubygems`, or `runner_toolchain`) and must not set `climb`.
   - `[runner.lsp_plugins]` may only list manifest-verified `lspServers`-only plugin IDs.
3. **Never Weaken Safety Brakes**: Do not drop existing `[[checks]]`, widen `allow_untested_globs` recklessly, or add `skills`/`hooks`/`mcpServers` plugins.
4. **Validate & Dry-Run Before Proposing**: Always run `validate_configuration` on the complete candidate `.tsf.toml` and submit changes solely via `propose_configuration_change` (which creates an immutable 15-minute Approval card; opening the PR requires Local Mac UDS approval).
