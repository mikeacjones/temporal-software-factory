---
name: tsf-repo-onboarding
description: Drive the safe 6-step pre-enrollment repository onboarding flow (inspect pinned_sha, draft and schema-validate .tsf.toml and projects.toml, run disposable dry-run, and propose Approval Cards #1 and #2).
---

# TSF Repository Onboarding (`repo_onboarding`)

Onboard an unenrolled GitHub repository into Temporal Software Factory without executing untrusted repo code on the host or mutating `projects.toml` before `.tsf.toml` is merged onto the default branch.

## Configuration Ownership Boundary (ADR-0011)

- **Repository-owned (`.tsf.toml`)**: `version = 1`, `[runner]` (`pool`, `timeout_minutes <= 40`, `caches`, optional `[runner.lsp_plugins]`), `[git]` (`base_branch`, `branch_prefix`, `merge_method`), optional `[preflight]`, `[simulator]`, non-empty `[[checks]]` (`hermetic` / `host` / `simulator`), optional `[adversarial]`, `[evidence]`, `[triage]`, `[[climbs]]`, `[[perf_guards]]`, `[perf_optimize]`, `[[schedules]]`.
- **Host-owned (`projects.toml`)**: `enabled`, `autonomy_mode` (always start at `"human_merge"`), `max_timeout_minutes`, `max_concurrent_workitems`, `explore_auto_ready`, `schedules_enabled` (`false` initially), `max_scheduled_runs_per_day`, `scheduled_ticket_policy` (`"intake"` initially), `repos`, optional `[projects.public_sanitization]` and `[projects.testflight]` (profiles keyed strictly by quoted reverse-DNS `CFBundleIdentifier`).

## 6-Step Onboarding Workflow

1. **Inspect at `pinned_sha`**: Read build manifests, CI workflows, test commands, and `AGENTS.md` inside the disposable Runner checkout pinned to `pinned_sha`. Never run repo scripts on the host.
2. **Draft `.tsf.toml` & `ProjectEntry`**: Select the right `runner.pool` (`linux-standard`, `linux-heavy`, or `macos-xcode`), minimal deterministic `[[checks]]`, and appropriate `runner.caches` (`cargo`, `sccache`, `zig`, `gomod`, `pnpm`, `npm`, `uv`, `swiftpm`, `bundler`).
3. **Validate Strictly**: Call `validate_configuration` to verify `RepoConfig::from_toml_str` (`#[serde(deny_unknown_fields)]`) and `validate_against_project`. Fix every field error before proposing.
4. **Disposable Dry-Run**: Request a bounded disposable check dry-run against `pinned_sha` overlaid with the candidate `.tsf.toml` so `validation_evidence_sha256` reflects real passing Brakes.
5. **Approval Card #1 (`.tsf.toml` PR)**: Call `propose_configuration_change` (`target_kind: "repo_tsf_toml"`) bound to `base_sha = pinned_sha`. Wait for the human operator to approve, review, and merge the PR on GitHub.
6. **Approval Card #2 (`projects.toml` Enrollment)**: After `.tsf.toml` lands on the default branch (`enrolled_base_sha`), call `propose_configuration_change` (`target_kind: "host_projects_toml"`) bound to `enrolled_base_sha` for atomic `flock` CAS enrollment.
