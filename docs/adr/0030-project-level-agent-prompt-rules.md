# ADR-0030: Project-Level Agent Prompt Rules (`[prompts]`)

- **Status**: Accepted
- **Date**: 2026-12-30

## Context

Repositories enrolled in the factory carry project-specific engineering invariants that cannot always be expressed purely as compiler checks or linters — for example, idiomatic SDK API naming conventions (banning `_json` / `_proto` method explosions), module size and deepening discipline, pure-package capability boundaries, and architectural design constraints.

Previously, operators had to rely on repository `AGENTS.md` files (which are passive workspace files agents may overlook, or which are quarantined into `/run/context/base-instructions/` during cold reviews without explicit `[HARD]` blocking enforcement semantics) or manually duplicate guidance into per-stage workflow prompts. Scattered per-role prompt edits are brittle across 20 `AgentTaskRole` variants and three CLI harnesses (Claude, Codex, Agy).

## Decision

### 1. Declarative `[prompts]` Section on `RepoConfig` (`tsf.toml`)
Extend `RepoConfig` (`crates/tsf-policy/src/config/repo.rs`) with an optional `#[serde(default)] pub prompts: PromptsConfig` section supporting:
- `global_rules: Vec<String>` — concise one-liner `[HARD]` rules applied to every role.
- `[[prompts.rules]]` — structured inline rules with unique lowercase slug `id`, optional `title`, `text`, optional `applies_to` (defaults to `["all"]`; accepts `"all"`, group aliases `"coding"`, `"review"`, `"planning"`, `"maintenance"`, or any `AgentTaskRole` `snake_case` name), and `severity` (`"hard"` default or `"advisory"`).
- `[[prompts.rule_files]]` — external Markdown rule files resolved strictly from trusted origins (`source = "auto"` checks host-owned `<repo_configs_dir>/repos/<git_host>/<owner>/<repo>/<path>` first then falls back to bare-mirror `base_sha:<path>`; `"host"` and `"repo_base"` restrict to one origin). Symlinks, `..` traversal, leading `/`, binary/non-UTF-8 files, and files exceeding `64 KiB` are rejected fail-closed; missing files fail Run startup unless `optional = true`.

### 2. Single Deepest Injection Choke Point (`execute_inside_container`)
Inject project rules **once** inside `RunnerAgentRunExecutor::execute_inside_container` (`crates/tsf-activities/src/agent.rs`), right alongside `[ci_automation]` (ADR-0023) and `[governance]` (ADR-0024), so **all 20 `AgentTaskRole` variants** (including cold brakes `AutomatedReview`, `JudgementCallArbiter`, `AdversarialVerify`) and **all 3 CLI harnesses** (Claude `/run/system.md`, Codex `$CODEX_HOME/config.toml` `developer_instructions`, Agy `.agents/hooks.json` `SessionStart`) receive them automatically across Linux Docker and macOS Tart runners:
- Stage the complete untruncated Markdown document read-only at `{guest_run_dir}/context/project-rules.md` (`0444`).
- Append a bounded inline section (`MAX_INLINE_PROJECT_RULES_BYTES = 16 KiB`, safely below Linux `MAX_ARG_STRLEN` for Agy's `SessionStart` hook) directly into `effective_system_prompt`, prioritizing inline rules ahead of large external files and linking to `{guest_run_dir}/context/project-rules.md` if truncated.
- Prepend a **role-tailored enforcement mandate** (`tsf_policy::prompts::role_enforcement_directive`) instructing:
  - `AutomatedReview` / `JudgementCallArbiter` to flag `[HARD]` violations as `blocking` / `rework` citing `[rule:<id>]` (never downgrading to style nits);
  - `AdversarialVerify` to probe/falsify `[HARD]` invariants and emit `counterexample_found` citing `[rule:<id>]`;
  - `Decompose` / `Wayfinder` / `Explore` / `DecisionArbiter` to enforce `[HARD]` rules across all specs, maps, proposals, and `ChildSpec` contracts;
  - `DesignStepBack` to issue `structural_pivot` or `re_slice_ticket` (never `defer_as_follow_up`) on `[HARD]` violations;
  - Coding and maintenance roles to strictly obey every `[HARD]` rule.

### 3. Base-Anchored & Host-Owned Trust Boundary
- Rules are always sourced from trusted `base_repo_cfg` (host-owned `tsf.toml` first, else `base_sha:.tsf.toml`), and `rule_files` are never read from candidate PR `head_sha` checkouts — preventing untrusted PR prompt injection even during cold reviews.
- `evaluate_base_anchored_repo_config` (`crates/tsf-policy/src/contract.rs`) treats any PR modification to `[prompts]` in in-repo `.tsf.toml` as a constitution violation (`ForbiddenPath` under `autonomous_squash`, `force_human_merge = true` under `human_merge`).

## Consequences

- **Zero missed roles**: New `AgentTaskRole` variants inherit `[prompts]` automatically at the single `execute_inside_container` choke point.
- **Zero Temporal workflow replay risk**: No workflow structs, signals, queries, or history events change (`crates/tsf-workflows/` is untouched); no `patched(...)` markers are required.
- **Clean target repositories**: Host-owned `tsf.toml` + sibling `rules/*.md` files in `tsf-config` keep target repos free of factory metadata while still supporting `base_sha`-pinned repo docs like `AGENTS.md`.
