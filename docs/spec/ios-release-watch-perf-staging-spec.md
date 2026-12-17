# Upstream Release Watchers, Per-PR Performance Guards, and Trusted Host-Side iOS / `SpokenShelf` Release Staging — Design Spec

- **Wayfinder Map**: [Wayfinder: Upstream Release Watchers, Per-PR Perf Stage, and iOS/SpokenShelf Release Staging](https://github.com/mikeacjones/temporal-software-factory/issues/101)
- **Research & Decision Inputs**:
  - [Research: Upstream release watchers & assessment pipeline](https://github.com/mikeacjones/temporal-software-factory/issues/102)
  - [Research: Per-PR performance optimization stage in WorkItemWorkflow](https://github.com/mikeacjones/temporal-software-factory/issues/103)
  - [Research: Host-side TestFlight deploy, Fastlane prep, and pre-tag SpokenShelf Draft PR](https://github.com/mikeacjones/temporal-software-factory/issues/104)
  - [Decision: Final architecture cross-check with Codex (`gpt-6.3-astra` `medium`) and Spec](https://github.com/mikeacjones/temporal-software-factory/issues/105)
- **Architecture Decisions**:
  - Introduces [ADR-0015](../adr/0015-trusted-host-release-signing-and-human-release-authority.md) (Trusted Host-Side Release Signing & Human Release Authority)
  - Introduces [ADR-0016](../adr/0016-upstream-watchers-durable-publication-and-intake-authority.md) (Upstream Watchers, Durable Publication & Intake Authority)
  - Amends [ADR-0013](../adr/0013-per-workitem-verification-contracts-and-base-anchored-brakes.md) (Base-Anchored `[[perf_guards]]` & `AgentTaskRole::Optimize`)
- **Primary Rollout Target**: `mikeacjones/audiobookshelf-ios` (`primary`) + `mikeacjones/SpokenShelf` (`public_release`) on macOS Xcode 27.2 (`27B52`)

---

## 1. Goals, Non-Goals & Human Authority Invariants

### 1.1 Goals
1. **Track 1 — Upstream Release Watchers**: Poll external upstream release feeds (GitHub Releases, Xcode/SDK releases, RubyGems, Runner toolchain fingerprints) from zero-token host activities under `[[schedules]]`, waking an isolated read-only LLM assessment **Run** (`AgentTaskRole::UpstreamAssess`) only when an eligible new release drops, with transactional cursor+outbox durability and strict `ticket_policy` enforcement.
2. **Track 2 — Per-PR Performance Guards & Shared Polish Slot**: Add declarative, base-anchored `[[perf_guards]]` evaluated inside clean-room `Check` ahead of slow simulator steps, paired with an optional single post-review polish slot per epoch (`AgentTaskRole::Optimize` **or** `AgentTaskRole::Simplify` — never both) under Temporal replay-safe patch markers.
3. **Track 3 — Trusted Host-Side Release Staging & Pre-Tag `SpokenShelf` Draft PR**: Harden existing `public_release.rs` sanitization/push/finalization hazards, and introduce an explicit operator-triggered `ReleaseStagingWorkflow` that produces three staged outputs in one coordinated pass:
   - Private `audiobookshelf-ios` Fastlane metadata + diff-driven Manual QA Test Plan **Draft PR** (zero Apple certs in Tart VM).
   - Trusted host-side archive, manual distribution signing, TestFlight Internal Testing upload, durable Temporal-timer ASC processing poll, and `"What to Test"` localization.
   - Paired sanitized `SpokenShelf` pre-tag **Draft PR** (`--draft`, CAS `--force-with-lease`, Layer-1 `asset_copies`, Layer-2 post-copy leak scan).

### 1.2 Non-Goals
- Automatic release staging on every merge to `main` (release staging is strictly operator-invoked).
- Automated App Store Review submission, external TestFlight beta review submission, or automatic App Store Connect metadata push.
- Putting Apple Distribution certificates, provisioning profiles, or App Store Connect API keys inside disposable Tart VMs or Linux Docker **Runners** (Gate-0 `verify_macos_zero_apple_certs` remains inviolate).
- Replacing `[[climbs]]` (`Ratchet`) with `[[perf_guards]]` (strict Pareto hill-climbing and per-PR regression guarding serve distinct lifecycles).
- Adding new Cargo third-party dependencies (all HTTP, JWT ES256, SQLite, Keychain, and zeroization primitives already exist in the workspace: `reqwest 0.13.5`, `jsonwebtoken 12.0.0`, `rusqlite 0.43`, `security-framework 3.7.0`, `zeroize 1.9`).

### 1.3 Human Authority Invariants (Non-Negotiable)
1. **Never auto-release publicly**: `ReleaseStagingWorkflow` never merges either Draft PR, never creates or pushes a `vX.Y.Z` tag, and never calls `finalize_public_release`. Public release finalization occurs **only** after the human explicitly merges the Draft PR and tags `vX.Y.Z` on `primary`.
2. **Never auto-submit to App Store Review or External TestFlight**: `AppStoreConnectClient` implements zero App Store submission, App Store Version creation/attachment, or external beta group assignment endpoints. Pre-tag builds attach exclusively to the host-configured `internal_group_ids` allowlist.
3. **Never auto-route parked upstream recommendations**: When `effective_ticket_policy == Intake` (or `explore_auto_ready == false`), upstream `decompose` and `wayfinder` recommendations park in a non-executing state awaiting explicit human promotion—never bypassing `tsf:intake` into `Wayfinder` or `Decompose`.
4. **Never trust PR-branch policy relaxations**: `[[perf_guards]]` floors, harnesses, fixtures, and `immutable_globs` anchor strictly to `base_sha` per ADR-0013.

---

## 2. Track 1 — Upstream Release Watchers & Assessment Pipeline

### 2.1 `.tsf.toml` Schema (`crates/tsf-policy/src/config/repo.rs`)

Extend `ScheduleTask` and `ScheduleConfig` under the existing `[[schedules]]` array rather than adding a parallel `[[watches]]` mechanism. This preserves a single reconciliation path (`reconcile_project_schedules` → `tsf-sched/<project>/<repo>/<name>`), collision detection, pause/resume, 15m jitter, 2h catch-up window, `schedules_enabled` gating, and downward `effective_ticket_policy` clamping.

```toml
[[schedules]]
name = "audiobookshelf-releases"
task = "upstream_watch"
cron = "0 7 * * *"
timezone = "America/New_York"
prompt_file = ".tsf/watches/audiobookshelf.md"
pool = "linux-standard"        # or "macos-xcode" when Xcode/Simulator probing is needed
ticket_policy = "intake"       # downward-clamped against projects.toml

[schedules.watch]
bootstrap_mode = "record_latest"   # "record_latest" (default) | "assess_latest"

[schedules.watch.source]
kind = "github_releases"           # github_releases | xcode_releases | rubygems | runner_toolchain
repo = "advplyr/audiobookshelf"
# tag_prefix = "v"                 # optional; stripped before SemVer parse
include_prereleases = false        # default: false
min_bump = "patch"                 # "patch" (default) | "minor" | "major"
```

**Rust types (`tsf-policy`, all `#[serde(deny_unknown_fields)]`)**:
- `ScheduleTask::UpstreamWatch` (`"upstream_watch"`).
- `ScheduleConfig.watch: Option<UpstreamWatchConfig>` (`#[serde(default)]`).
- `UpstreamWatchConfig`:
  - `bootstrap_mode: WatchBootstrapMode` (`RecordLatest` default | `AssessLatest`).
  - `source: UpstreamSourceConfig` (internally tagged `#[serde(tag = "kind", rename_all = "snake_case")]`):
    - `GithubReleases { repo: String, tag_prefix: Option<String>, include_prereleases: bool, min_bump: VersionBumpKind }`
    - `XcodeReleases { include_betas: bool, min_bump: VersionBumpKind }`
    - `Rubygems { gem: String, include_prereleases: bool, min_bump: VersionBumpKind }`
    - `RunnerToolchain { pool: RunnerPool }` (inspects the target Runner pool environment—e.g. Tart VM Xcode/Swift/SDK/SimRuntime fingerprint—rather than host binaries).

**Validation invariants (`RepoConfig::validate`)**:
1. `task == ScheduleTask::UpstreamWatch` **requires** `watch.is_some()` and **forbids** non-empty `climb`.
2. `task != ScheduleTask::UpstreamWatch` **forbids** `watch.is_some()`.
3. `GithubReleases.repo` must pass strict `<owner>/<repo>` segment validation; `Rubygems.gem` must match `^[A-Za-z0-9._-]+$`.
4. `.tsf.toml` can **never** supply arbitrary URLs, headers, or credential selectors; network destinations are hardcoded in `UpstreamSourceClient`.

### 2.2 SQLite Ledger Schema v2 (`crates/tsf-adapters/src/ledger.rs`)

Bump `LEDGER_SCHEMA_VERSION` from `1` to `2` with an atomic v1→v2 migration adding three upstream-watch tables plus an atomic daily-budget reservation table (alongside Track 3's two release tables in §4.5):

```sql
CREATE TABLE IF NOT EXISTS upstream_watch_cursors (
    project_id           TEXT NOT NULL,
    repo                 TEXT NOT NULL,
    schedule_name        TEXT NOT NULL,
    source_fingerprint   TEXT NOT NULL,
    baseline_release_id  TEXT,
    last_seen_version    TEXT,
    last_assessed_version TEXT,
    etag                 TEXT,
    last_modified        TEXT,
    last_checked_at_ms   INTEGER,
    last_success_at_ms   INTEGER,
    consecutive_errors   INTEGER NOT NULL DEFAULT 0,
    backoff_until_ms     INTEGER,
    updated_at_ms        INTEGER NOT NULL,
    PRIMARY KEY (project_id, repo, schedule_name)
);

CREATE TABLE IF NOT EXISTS upstream_watch_assessments (
    assessment_id        TEXT PRIMARY KEY,
    project_id           TEXT NOT NULL,
    repo                 TEXT NOT NULL,
    schedule_name        TEXT NOT NULL,
    source_fingerprint   TEXT NOT NULL,
    release_identity     TEXT NOT NULL,
    observed_version     TEXT NOT NULL,
    covered_releases_json TEXT NOT NULL,
    evidence_sha256      TEXT NOT NULL,
    evidence_path        TEXT,
    base_sha             TEXT,
    status               TEXT NOT NULL CHECK (status IN (
                             'pending','assessing','retryable',
                             'assessed','publishing','complete','failed'
                         )),
    run_ulid             TEXT,
    verdict_json         TEXT,
    issue_number         INTEGER,
    attempts             INTEGER NOT NULL DEFAULT 0,
    updated_at_ms        INTEGER NOT NULL,
    UNIQUE (project_id, repo, schedule_name, source_fingerprint, release_identity)
);

CREATE INDEX IF NOT EXISTS idx_upstream_assessments_drain
    ON upstream_watch_assessments (project_id, repo, schedule_name, status, updated_at_ms);

CREATE TABLE IF NOT EXISTS upstream_provider_rate_limits (
    provider             TEXT NOT NULL,
    auth_scope           TEXT NOT NULL,
    blocked_until_ms     INTEGER NOT NULL,
    last_status          INTEGER,
    reason               TEXT,
    updated_at_ms        INTEGER NOT NULL,
    PRIMARY KEY (provider, auth_scope)
);

CREATE TABLE IF NOT EXISTS scheduled_run_reservations (
    run_id               TEXT PRIMARY KEY,
    project_id           TEXT NOT NULL,
    schedule_name        TEXT NOT NULL,
    day_utc              TEXT NOT NULL,
    created_at_ms        INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scheduled_reservations_day
    ON scheduled_run_reservations (project_id, day_utc);
```

**Design invariants**:
- **Source generation reset**: `source_fingerprint` is `sha256` of the canonical serialized `UpstreamSourceConfig`. Changing `repo`, `tag_prefix`, or `kind` resets cursor observation cleanly without mutating historical assessments.
- **Transactional observation + 304 drain**: Updating `upstream_watch_cursors` (`etag`, `last_modified`, `last_seen_version`) and inserting/coalescing a `pending` row in `upstream_watch_assessments` happen in the **same** SQLite transaction. Even when a subsequent poll returns HTTP `304 Not Modified`, `PollUpstreamWatch` still checks for `pending`, `retryable`, or unpublished `assessed` rows so failed assessments or daily-budget exhaustion never lose releases permanently.
- **Atomic daily-cap reservation**: `PrepareUpstreamAssessment` reserves 1 slot against `project.max_scheduled_runs_per_day` inside an `IMMEDIATE` transaction in `scheduled_run_reservations` (idempotent by `run_id`), closing the concurrent-watch race in `count_scheduled_runs_since`.
- **Triage metrics**: Add `'upstream_watch'` to `source_kind` in `ticket_dedupe` and include `'upstream_watch'` in `query_scheduled_ticket_triage_stats` (`crates/tsf-adapters/src/ledger_readiness.rs`).

### 2.3 `UpstreamSourceClient` Security & Protocol (`crates/tsf-adapters/src/upstream_source.rs`)

- **Fixed host allowlist**:
  - `github_releases` → `https://api.github.com/repos/{owner}/{repo}/releases?per_page=100` (never `/releases/latest`, so backports, tag-ordering quirks, and multi-release jumps are filtered deterministically).
  - `xcode_releases` → `https://xcodereleases.com/data.json`.
  - `rubygems` → `https://rubygems.org/api/v1/versions/{gem}.json`.
  - `runner_toolchain` → local host probe of the configured Runner pool environment (e.g., Tart VM image toolchain manifest/probe returning a typed `ToolchainFingerprint { xcode_version, xcode_build, swift_version, ios_sdk, watchos_sdk, sim_runtimes }`).
- **No cross-host redirects**: Configure `reqwest::redirect::Policy::custom` to reject any redirect changing scheme (`!= https`) or host (`!= allowlisted_host`), and cap response body size (`<= 4 MiB`).
- **Credential boundary**: Default to **anonymous** requests (`If-None-Match` / `If-Modified-Since`). Support an optional host-only read-only PAT stored in `tsf.keychain-db` (`tsf-upstream-github-pat`) solely when volume exceeds 60 req/hr/IP. **Never** use `GitHubAppClient` installation tokens (scoped to enrolled owners) or ambient `gh` operator tokens.
- **Shared provider rate-limit backoff**: On HTTP `403`/`429` with `X-RateLimit-Remaining: 0` or `Retry-After`, record `blocked_until_ms` in `upstream_provider_rate_limits` so parallel watches do not stampede an exhausted quota.
- **Deterministic filtering**: Drop drafts, prereleases (unless opted in), malformed tags, older-branch backports (`version <= baseline_version`, e.g., `2.37.9` published after `2.38.0`), and bumps below `min_bump`. When multiple eligible versions arrive between polls, coalesce them into one assessment ordered oldest→newest in `covered_releases_json` targeting the newest eligible version.
- **Untrusted release notes fencing**: Freeze bounded evidence (`<= 32 KiB`) to `<state_dir>/upstream-evidence/<assessment_id>.md`, strip control markers and any `</untrusted_upstream_release>` / `<!-- tsf-*` delimiters, wrap strictly inside `<untrusted_upstream_release>...</untrusted_upstream_release>`, and **never** auto-fetch URLs embedded in upstream release notes.

### 2.4 Dedicated `AgentTaskRole::UpstreamAssess` & `RunProposal::UpstreamAssessment`

Do **not** overload `ScoutReportProposal` (which permits multiple tickets, requires a `VerificationContract` on every ticket, and allows external cursor control). Add:

- `AgentTaskRole::UpstreamAssess` (`"upstream_assess"`):
  - Read-only `base_sha` checkout inside egress-blocked disposable Runner (`requires_git_commits() == false`, `extracts_git_bundle() == false`).
  - Prompt packet: repo `prompt_file` + pinned version audit + fenced `<untrusted_upstream_release>` evidence.
  - Strict Codex `--output-schema` supported via `codex_output_schema_for_role(AgentTaskRole::UpstreamAssess)`.
- `RunProposal::UpstreamAssessment(UpstreamAssessmentProposal)` (0 or 1 parent ticket; model **never** controls cursors or GitHub labels):
  - `Noop { rationale: String, evidence: Vec<String> }` → 0 GitHub issues; ledger/console audit record only.
  - `SinglePr { title: String, summary: String, affected_paths: Vec<String>, contract: VerificationContract }` → narrow pin/API update with validated `VerificationContract` and repo-local file evidence.
  - `Decompose { title: String, summary: String, migration_scope: Vec<String>, affected_paths: Vec<String> }` → multi-PR migration (no premature single `VerificationContract`).
  - `Wayfinder { title: String, summary: String, open_decisions: Vec<String>, affected_paths: Vec<String> }` → breaking API/SDK migration with architectural trade-offs.
  - `NeedsHuman { title: String, reason: String, affected_paths: Vec<String> }` → ambiguous or high-risk release needing operator judgment.

### 2.5 Workflow Pipeline & Workflow-Admission `tsf:intake` Boundary Fix

Inside `ScheduledTriggerWorkflow` (`ScheduledTaskKind::UpstreamWatch`):

1. **`PollUpstreamWatch`** (host activity, 0 tokens):
   - Checks `project.enabled`, `project.schedules_enabled`, `upstream_provider_rate_limits`, and watch `backoff_until_ms`.
   - Polls via `UpstreamSourceClient`, updates cursor + pending assessment transactionally, and checks for existing unpublished `assessed` or `pending`/`retryable` assessments (even on HTTP 304).
   - Outcomes:
     - `NoChange` → workflow exits `skipped: true` (0 child `RunWorkflow`, 0 `runs` row, 0 tokens, 0 daily budget consumed).
     - `PublishPending { assessment_id }` (an `assessed` row whose previous GitHub publication crashed) → jump directly to Step 5 without a second LLM **Run**.
     - `AssessPending { assessment_id }` → proceed to Step 2.
2. **`PrepareUpstreamAssessment`** (host activity, 0 tokens):
   - Atomically reserves 1 daily scheduled-run slot (`scheduled_run_reservations`, idempotent by `run_id`). If budget exhausted, leaves row `pending` (for next tick) and exits `skipped: true`.
   - Resolves `base_sha`, verifies frozen evidence artifact, marks assessment `assessing`.
3. **Child `RunWorkflow`** (P4 priority, `AgentTaskRole::UpstreamAssess`, read-only Runner).
4. **`PersistUpstreamAssessment`** (host activity):
   - Records `runs` + `runs_fts` (accounting decoupled from GitHub publication) and persists validated `verdict_json` with `status = 'assessed'` **before** any GitHub write.
5. **`PublishUpstreamWatchEffects`** (host activity, retry-safe):
   - Computes host-controlled canonical dedupe key: `upstream:<provider>:<canonical_source>:<normalized_version>` (e.g. `upstream:github:advplyr/audiobookshelf:v2.39.0`).
   - Embeds `<!-- tsf-upstream-watch: assessment=<assessment_id> -->` in the host-rendered issue template (publishing bounded assessment summary + canonical release links only; raw release notes stay segregated from the GitHub issue body to mitigate second-order prompt injection into downstream `Implement`/`Explore` runs).
   - Reconciles any existing GitHub issue carrying the `assessment=<assessment_id>` marker before calling `create_issue` (crash-safe against ambiguous GitHub writes).
   - Enforces Layer-1 `ticket_dedupe` (permanent `not_planned`/`duplicate` tombstones + 7-day supplement cooldown), Layer-2 similarity downgrade (suppressing all automatic routes including `Decompose` and `Wayfinder`), and **cross-version open-issue deduplication**: if an earlier open upstream watch issue for the same `(project_id, repo, schedule_name)` is still open when a newer version drops, supplement the open issue (respecting cooldown and never mutating an in-flight `Implement` **Verification contract**) instead of piling up duplicate issues.
   - Applies policy-clamped label/routing matrix:

| Verdict | `effective_ticket_policy = intake` (or `explore_auto_ready = false`) | `effective_ticket_policy = auto_ready` (and `explore_auto_ready = true`) |
|---|---|---|
| `noop` | Ledger audit only (0 issues) | Ledger audit only (0 issues) |
| `single_pr` | `tsf:intake` + stamped `VerificationContract` (parked; human promotes to `tsf:ready`) | `tsf:ready` + stamped `VerificationContract` (uses trusted-contract shortcut) |
| `decompose` | `tsf:intake` + `tsf:needs-human` (parked recommendation; **no** auto-`Explore`/`Decompose`) | `tsf:decompose` → `Decompose` |
| `wayfinder` | `tsf:intake` + `tsf:needs-human` (parked recommendation; **no** auto-`Explore`/`Wayfinder`) | `wayfinder:map` → `Wayfinder` |
| `needs_human` | `tsf:needs-human` (parked) | `tsf:needs-human` (parked) |

- **Workflow-admission `tsf:intake` boundary fix**: In `crates/tsf-workflows/src/workitem/mailbox.rs` and `crates/tsf-workflows/src/workitem/explore.rs` (backed by `crates/tsf-policy/src/explore.rs`):
  1. Tickets carrying `tsf:needs-human` or stamped with `<!-- tsf-upstream-watch: ... -->` under `tsf:intake` must **not** trigger automatic `Explore` execution on admission while parked.
  2. Even when `Explore` does run on a general `tsf:intake` ticket, `NeedsWayfinderSpec` and `NeedsDecompose` verdicts must check `explore_auto_ready` before launching `Wayfinder` or `Decompose`; when `explore_auto_ready == false`, they park with a recommendation comment + `tsf:needs-human` instead of executing automatically.
- Updates `ticket_dedupe`, marks assessment `complete`, and advances `last_assessed_version` in one SQLite transaction.

### 2.6 Schedule CLI Commands (`crates/tsf-bin/src/schedule.rs`)

Because Temporal's `trigger_schedule` fires the stored schedule action with `manual_trigger: false`, split operator commands explicitly:
- `tsf schedule trigger <project> <name>` — triggers the Temporal Schedule immediately to run a normal poll (`PollUpstreamWatch` → assess only if new release or pending row).
- `tsf schedule reassess <project> <name> [--version <ver>]` — starts a one-shot `ScheduledTriggerWorkflow` with `manual_trigger: true` and `force_reassess: true` to re-run `UpstreamAssess` against the current or specified release version (still honoring dedupe/marker reconciliation).
- `tsf schedule retry <project> <name>` — starts a one-shot workflow to drain/resume any `retryable` or unpublished `assessed` row without re-polling upstream.

---

## 3. Track 2 — Per-PR Performance Guards & Shared Polish Slot

### 3.1 Declarative `[[perf_guards]]` in `.tsf.toml` (`crates/tsf-policy/src/config/repo.rs`)

Feature and bugfix PRs need **regression gating** (unchanged = Pass; regression beyond tolerance = Check failure → existing `Rework` loop), not `[[climbs]]`'s mandatory speedup + PR-discard semantics.

```toml
[[perf_guards]]
name = "shelfcore-search-queries"
tier = "host"                        # "hermetic" | "host" (evaluated BEFORE simulator [[checks]])
cmd = "swift test --package-path ShelfCore -c release --filter PerfBudgetTests -- --json"
direction = "lower_is_better"        # "lower_is_better" | "higher_is_better"
mode = "blocking"                    # "blocking" | "advisory" (default: "blocking")
max_regression_abs = 0.0             # finite float >= 0.0 (e.g., 0 extra SQLite queries)
max_regression_rel = 0.0             # finite float >= 0.0 (fraction, e.g., 0.05 = 5%)
samples = 3                          # 1..=5 (default: 1 for deterministic counters, 3..5 for timing)
paired = true                        # default: true when samples > 1 (interleaved base/head on same Runner)
trigger_globs = ["ShelfCore/**"]     # empty = always run on every PR
immutable_globs = ["ShelfCore/Tests/PerfBudgetTests/**", ".tsf.toml"]
harness_globs = ["ShelfCore/Tests/PerfBudgetTests/**"]  # hashed into retry/cache fingerprint

[perf_optimize]
enabled = false                      # opt-in per repo (default: false)
guards = ["shelfcore-search-queries"] # subset of [[perf_guards]] eligible to trigger Optimize
min_gain_rel = 0.10                  # finite float > 0.0 materiality threshold vs PR head_sha
max_diff_lines = 250                 # bounded optimization diff ceiling
```

**Validation & Math Invariants (`crates/tsf-policy/src/perf_guard.rs`)**:
1. **Finite floats strictly enforced**: `max_regression_abs`, `max_regression_rel`, `min_gain_rel`, and every parsed JSON `score` must satisfy `v.is_finite()`; tolerances must be `>= 0.0`; `min_gain_rel > 0.0`. Reject `NaN`/`inf`/`-inf` as a hard parse/validation error (`TaskFailure:ContractParseFailed` on metric output; config rejection at parse time).
2. **Direction-aware regression inequality** (comparing PR `candidate` against `base_sha` `baseline`):
   - Define `tol = f64::max(max_regression_abs, baseline.abs() * max_regression_rel)`.
   - `PerfDirection::LowerIsBetter`:
     - **Regression** iff `candidate - baseline > tol`.
     - **Pass** when `candidate - baseline <= tol` (including unchanged `candidate == baseline`).
   - `PerfDirection::HigherIsBetter`:
     - **Regression** iff `baseline - candidate > tol`.
     - **Pass** when `baseline - candidate <= tol` (including unchanged `candidate == baseline`).
3. **Paired sampling**: When `paired == true`, clean-room `Check` executes interleaved `(base_sha, head_sha)` sample pairs on the **same** disposable Runner instance (e.g., `B1, H1, B2, H2, B3, H3`), comparing paired medians rather than cross-runner cached numbers. Deterministic counter guards (`samples = 1`, `paired = false`) may cache `base_sha` medians keyed by `(repo, base_sha, guard_name, guard_config_sha, harness_tree_sha, runner_pool)`.
4. **JSON metric output contract**: `cmd` emits a final JSON object `{"score": <f64>, "unit": "<str>", "metrics": { ... }}` (compatible with existing `[[climbs]]` metric parser).
5. **Advisory vs blocking**: `mode = "advisory"` records deltas into structured check output and PR summary without failing `Check`; `mode = "blocking"` fails `Check` on regression and enters the standard `Rework` loop (`MAX_REWORK_ATTEMPTS_PER_EPOCH = 3`).
6. **Fail-fast ordering**: Clean-room `Check` runs fast `hermetic`/`host` `[[perf_guards]]` **before** slow `simulator` `[[checks]]` steps so perf regressions fail in seconds instead of burning 20–30 minutes of `macos-xcode` simulator time.

### 3.2 Base-Anchored Harnesses & Floor Enforcement (Amends ADR-0013)

Per ADR-0013:
- Clean-room `Check` loads `[[perf_guards]]` and `[perf_optimize]` strictly from **`base_sha` `.tsf.toml`** (unioning strictly additive `head_sha` guards, never allowing a PR to remove a guard, flip `blocking` → `advisory`, widen tolerances, narrow `trigger_globs`, or shrink `immutable_globs`).
- Any PR modifying a path matched by a guard's `immutable_globs` fails under `autonomous_squash` (`PolicyStop:ForbiddenPath`) and sets `force_human_merge = true` under `human_merge`.
- When executing a `base_sha`-anchored guard, harness files matched by `harness_globs` are transplanted/verified against `base_sha` so a PR cannot silently alter benchmark fixtures or weaken assertions to hide a regression.

### 3.3 Retry-Skip Replay Safety (`p2-skip-green-check-on-retry-v2`)

Existing `crates/tsf-workflows/src/workitem/check.rs:264-272` gates green-check skipping on `ctx.patched("p2-skip-green-check-on-retry-v1")` using only `(head_sha, contract_sha256)`. Mutating the `v1` condition in place would break Temporal replay for already-open workflows.

**Required Temporal patch discipline**:
- Keep `p2-skip-green-check-on-retry-v1` untouched for legacy histories.
- Introduce **`ctx.patched("p2-skip-green-check-on-retry-v2")`**:
  - Computes `perf_fingerprint = sha256(base_sha || perf_config_sha || harness_tree_sha)` whenever `[[perf_guards]]` are active (or `None` when no `[[perf_guards]]` exist).
  - Under `v2`, `skip_redundant_check` requires `last_green_check_sha == head_sha && last_green_check_contract_sha256 == contract_sha256 && last_green_perf_fingerprint == current_perf_fingerprint` (and returns `false` if `base_sha` or any perf harness changed).

### 3.4 Single Shared Post-Review Polish Slot (`p2-per-pr-perf-optimize-v1`)

Running both `Simplify` and `Optimize` sequentially would add two 15–30m `macos-xcode` re-verification loops per PR. Instead, share **one** post-review polish slot per epoch in `crates/tsf-workflows/src/workitem/review.rs`:

```text
Implement
  -> Check (fast host [[perf_guards]] FIRST, then simulator [[checks]])
       └── Blocking regression -> Rework (MAX_REWORK_ATTEMPTS_PER_EPOCH = 3)
  -> AdversarialVerify (Stage 1 / Stage 2)
  -> AutomatedReview -> JudgementCallArbiter
  -> Optional Polish (<= 1 shared slot/epoch via p2-per-pr-perf-optimize-v1:
                      Optimize OR Simplify — NEVER both)
       ├── Published commit -> full Check -> AdversarialVerify -> AutomatedReview
       └── No change / rejected / unpublished error -> preserve green head -> Handoff / AutonomousMerge
```

**Invariants**:
1. **Patch guard**: Guard selection behind `ctx.patched("p2-per-pr-perf-optimize-v1")` alongside `p2-judgement-call-arbiter` and `p2-post-review-simplify-loop`. Gate `initial_handoff_to_human_review` on `!can_polish_now`.
2. **Pre-dispatch slot consumption**: Add `#[serde(default)]` carry-over fields to `WorkItemWorkflow` and `WorkItemCarryOverState` (`polish_attempted_this_epoch: bool`, `optimized_keys: BTreeSet<String>`, `perf_evidence: Option<PerfEvidenceSummary>`, `last_green_perf_fingerprint: Option<String>`), cleared in `reset_epoch()`. Set `polish_attempted_this_epoch = true` **before** dispatching either `Optimize` or `Simplify` so failed or no-op polish runs can never loop within the same epoch.
3. **Selection rule**: Exclude standalone climbs (`active_climb_name.is_some()`), companion repos, retro PRs, and paused workitems. Choose `AgentTaskRole::Optimize` **only** when `[perf_optimize].enabled == true` **and** `perf_evidence` shows a triggered guard with measurable headroom/opportunity (e.g., an advisory regression, near-budget counter, or explicitly flagged hot-path guard not yet in `optimized_keys`); otherwise fall back to `AgentTaskRole::Simplify` (existing behavior).
4. **`Optimize` acceptance gate (vs PR `head_sha`, NOT `base_sha`)**:
   - Do **not** apply `Simplify`'s `deletions > additions` rule (caches/indexes legitimately add lines).
   - Compare candidate against current PR **`head_sha`** (preventing an optimizer from regressing a PR that was already faster than `main`).
   - Require: primary target metric gain `>= min_gain_rel` (direction-aware) vs `head_sha`, zero regressions on any other `[[perf_guards]]`, zero edits to `immutable_globs`, diff lines `<= max_diff_lines`, and prompt/review enforcement prohibiting weakening Swift 6 actor isolation, adding `@unchecked Sendable`, breaking `@Observable` invalidation correctness, or dropping task cancellation checks.
5. **Failure isolation**:
   - If `Optimize` fails or is rejected **before** publishing a commit, degrade gracefully, preserve the green `head_sha`, and proceed to Handoff / `AutonomousMerge`.
   - If `Optimize` **publishes** a commit that subsequently fails re-verification (`Check` / `AdversarialVerify` / `AutomatedReview`), enter normal failure handling / revert—never merge on stale pre-polish evidence.

---

## 4. Track 3 — Trusted Host-Side Release Staging, TestFlight Deploy & Paired Pre-Tag `SpokenShelf` Draft PR

### 4.1 Hardening Existing `public_release.rs` (3 Verified Hazards)

Before wiring pre-tag staging, fix all three verified hazards in `crates/tsf-activities/src/public_release.rs` and `crates/tsf-workflows/src/workitem/public_release.rs`:

1. **Sanitization drift & symlink escape**:
   - Extend `PublicSanitizationConfig` (`projects.toml`) with declarative `[[projects.public_sanitization.asset_copies]]` (`src`, `dst`, `strip_png_metadata: bool`) so `screenshots/` and `licenses/` copies are executed in **Layer-1 extraction** rather than drifting from `scripts/publish_public_release.sh`.
   - Reject any symlink whose resolved canonical target escapes the extraction root (`PolicyStop:ForbiddenPath`).
   - Run the full Layer-2 `forbidden_patterns` + binary/path sanitization scan **after** `asset_copies` completes (closing any leak introduced by copied assets).
2. **Unsafe force-push (`+HEAD:refs/heads/release/vX.Y.Z`)**:
   - Replace unconditional `+{signed_head_sha}:{target_ref}` (`public_release.rs:1139`) with CAS push `--force-with-lease=<target_ref>:<expected_remote_sha>` (or `<target_ref>:` expecting ref non-existence on initial staging). If a human edited the remote release branch, abort fail-closed instead of overwriting human commits.
3. **Fail-closed `merge_commit_sha` & `--verify-tag`**:
   - Remove the silent `refs/heads/{public_base_branch}` fallback at `public_release.rs:1269-1290`. Finalization **must** require an explicit `merge_commit_sha` from the merged public PR, verify that `merge_commit_sha`'s tree SHA matches the recorded `public_tree_sha` (or human-approved re-verified head), verify that `primary` `refs/tags/vX.Y.Z` peels to exact `source_sha`, push the immutable signed tag on `public_release`, and invoke `gh release create <tag> --verify-tag ...` so GitHub never silently tags an unexpected `main` tip.

### 4.2 Explicit Trigger & `ReleaseStagingWorkflow` Lifecycle

Release staging is **strictly operator-triggered** (never automatic on PR merge):
- **GitHub comment trigger**: `/tsf stage-release [patch|minor|major|X.Y.Z]` on `primary` (authorized operator only, checked via existing operator identity allowlist).
- **CLI trigger**: `tsf ctl release stage <project> (--bump patch|minor|major | --version X.Y.Z)` (and `TSFConsole` `/api/v1/projects/{id}/release/stage` endpoint).

**Preconditions (checked fail-closed before launching)**:
1. Authorized operator; project `enabled == true`; host `[projects.testflight].enabled == true` (when TestFlight staging is requested).
2. `primary` `base_branch` (`main`) is protected, green on all required checks at pinned `source_sha`, and target `vX.Y.Z` tag does not already exist on `primary` or `public_release`.

**Workflow topology**:
- Dedicated workflow **`ReleaseStagingWorkflow`** with workflow ID `release-stage/<owner>/<primary>/<version>` (completely separate from tag-triggered `PublicRelease` finalization `workitem/<owner>/<primary>/release/<vX.Y.Z>`).
- Tracks a durable `ReleaseCandidateRecord` in `runs-ledger.db` (`version`, `generation`, `source_sha`, `private_pr_number`, `private_pr_head_sha`, `public_pr_number`, `public_head_sha`, `public_tree_sha`, `build_number`, `asc_build_id`, `state`).

**Three Staged Outputs**:
1. **Private `audiobookshelf-ios` Draft PR (`tsf/stage-release-vX.Y.Z`, `--draft`)**:
   - Runs `AgentTaskRole::ReleasePrep` inside a disposable Tart VM / Linux Runner (**zero Apple credentials**).
   - Updates `fastlane/metadata/en-US/release_notes.txt` (and App Store listing copy only if changed), validates `fastlane ios check_metadata` inside the Tart VM, and writes a structured **Manual QA Test Plan** (diff-driven scenarios since the previous `v*` tag plus `docs/RELEASING.md` iPadOS multitasking, CarPlay, Watch, and audio hardware checks) into the Draft PR body.
   - On restage after the private metadata PR has already merged, skips opening a redundant private PR when the metadata diff is empty.
2. **Trusted Host-Side TestFlight Beta Upload**:
   - Runs strictly on dedicated host worker task queue **`trusted-macos-release`** (isolated from `tsf-runner` Tart/Linux queues).
   - Checks out clean bare-mirror worktree at `source_sha`, allocates durable build number, applies trusted XcodeGen manual-signing overlay, archives, verifies entitlements/profiles, exports & uploads to TestFlight (`testFlightInternalTestingOnly: false`, **zero App Store submission calls**), releases capacity lease, polls ASC processing via bounded Temporal timers, sets `en-US` `betaBuildLocalizations` `"What to Test"` (sanitized tester-facing projection of the QA test plan), and attaches the build **only** to configured `internal_group_ids`.
3. **Paired Sanitized `SpokenShelf` Pre-Tag Draft PR (`release/vX.Y.Z`, `gh pr create --draft`)**:
   - Extracts from `source_sha` (pre-tag) applying `include_paths` + Layer-1 `asset_copies` (with PNG metadata strip + symlink escape rejection).
   - Runs scoped `AgentTaskRole::PublicRelease` on `public_owned_paths` (idempotent version-keyed `changelog.md` entry with provisional date until tagged).
   - Runs post-copy Layer-2 leak scan + clean-room Tart VM `Check`.
   - Pushes 1 disconnected SSH-signed commit via operator `gh` using `--force-with-lease=<ref>:<expected-sha>` and opens a **Draft PR** (`--draft`).

**SHA Drift & Fail-Closed Promotion**:
- Merging the private Fastlane Draft PR (or a QA bugfix) advances `primary` `main`, marking the `ReleaseCandidateRecord` `stale` and surfacing a one-click/CLI restage action (`generation += 1`).
- `ReleaseStagingWorkflow` **never** enters `finalize_public_release`. If the public Draft PR is merged prematurely before `vX.Y.Z` is tagged on `primary`, the candidate transitions to `PrematurePublicMerge` and halts for human intervention.
- Finalization runs **only** when the human pushes tag `vX.Y.Z` on `primary`, verifying: protected `refs/tags/vX.Y.Z` peels to exact `source_sha`, public PR merged with exact `merge_commit_sha` and `public_tree_sha`, and creating the GitHub Release via `gh release create --verify-tag`.

### 4.3 Three Trust Boundaries (Gate-0 Inviolate)

| Trust Boundary | Execution Surface | Credentials Present | Responsibilities |
|---|---|---|---|
| **1. Disposable Runners (Gate-0)** | Tart macOS VMs (`macos-xcode`) & OrbStack Linux containers | **Zero Apple certs, zero provisioning profiles, zero ASC `.p8` keys** (`verify_macos_zero_apple_certs` unchanged) | `AgentTaskRole::ReleasePrep` (Fastlane metadata + QA Test Plan), `fastlane ios check_metadata`, `AgentTaskRole::PublicRelease` docs update, clean-room `SpokenShelf` `Check` |
| **2. Isolated macOS Signing Account** | Dedicated non-admin macOS service user (`tsf-signer`) on Mac Studio | **1 Apple Distribution `.p12` + 4 manual provisioning profiles ONLY** in permanently isolated Keychain search list (zero operator `login.keychain-db`, zero `gh` token, zero SSH key, zero `tsf.keychain-db`) | Clean `source_sha` checkout, trusted XcodeGen manual-signing overlay, `xcodebuild archive` (`-jobs 4`, `CODE_SIGN_STYLE=Manual`, `CODE_SIGN_IDENTITY="Apple Distribution"`, explicit `PROVISIONING_PROFILE_SPECIFIER` per target), pre/post-archive `codesign -d --entitlements :-` & `security cms -D` verification |
| **3. Trusted Upload / ASC Worker** | Host `tsf worker` on `trusted-macos-release` queue | **ASC `App Manager` `.p8` key ONLY** in `tsf.keychain-db` (never permanent `Admin`) | `xcodebuild -exportArchive` (with `ExportOptions.plist`: `method=app-store-connect`, `destination=upload`, `signingStyle=manual`, `manageAppVersionAndBuildNumber=false`, `testFlightInternalTestingOnly=false`, omitting `-allowProvisioningUpdates`), native Rust `AppStoreConnectClient` polling + `"What to Test"` + internal beta group attachment |

**Pre/Post-Archive Entitlement & Profile Verification (`crates/tsf-adapters/src/apple_signing.rs`)**:
- Before archive: verify Distribution certificate expiry (`> 14d` warning, `> 0d` hard fail) and all 4 manual provisioning profiles (`SpokenShelf`, `SpokenShelfWatch`, `SpokenShelfWidgets`, `SpokenShelfWatchWidgets`) match expected `team_id`, `bundle_id`, and unexpired `ExpirationDate` via `security cms -D`.
- After archive: inspect all 4 signed bundles inside `.xcarchive` via `codesign -d --entitlements :-` verifying required App Groups, iCloud KVS, CarPlay Audio entitlement on main app, exact `application-identifier` prefix (`<team_id>.<bundle_id>`), and **absence of `get-task-allow`**.

### 4.4 Native Rust `AppStoreConnectClient` & Capacity Coordination

Implement `AppStoreConnectClient` in `crates/tsf-adapters/src/app_store_connect.rs` directly on `reqwest 0.13.5` + `jsonwebtoken 12.0.0` (ES256, `kid`, `iss`, `aud = "appstoreconnect-v1"`, `exp <= now + 15m`) instead of blocking a worker thread inside `fastlane pilot`:

1. **Decision A — Reusable QA'd Binary (Internal-Only Group Allowlist)**:
   - `ExportOptions.plist` sets `testFlightInternalTestingOnly = false` so the exact QA'd TestFlight binary can later be selected by the human for App Store submission without rebuilding.
   - `AppStoreConnectClient` **never** calls App Store Version submission, review submission, or external beta group endpoints. After `"What to Test"` localization (`betaBuildLocalizations` `en-US`) succeeds, it assigns the build **exclusively** to `config.testflight.internal_group_ids` (verified to have `isInternalGroup == true` via ASC API before attaching; fails closed if any configured group ID is external).
2. **Ambiguous Upload Reconciliation**:
   - Before invoking `xcodebuild -exportArchive`, persist the allocated `build_number` in `release_staging_builds` with `state = 'uploading'`.
   - If the upload subprocess times out or fails ambiguously (`UploadOutcomeUnknown`), **never** allocate a new build number on retry. Query `GET /v1/builds?filter[app]={asc_app_id}&filter[preReleaseVersion.version]={version}&filter[version]={build_number}` first: if Apple received the build, resume straight into polling; only re-upload the same build number if ASC confirms absence.
3. **Capacity Lease & Bounded Temporal Timer Polling**:
   - Add `trusted_macos_release` resource pool to `CoordinatorWorkflow` (`max_concurrent = 1`, charged against host RAM budget alongside Tart VMs, `0` CLI slots consumed).
   - Release the `trusted_macos_release` lease immediately after archive+upload completes—**before** entering the durable Temporal timer poll loop (`30s → 60s → 120s` backoff up to `processing_timeout_minutes`, default `45m`) watching `processingState` (`PROCESSING` → `VALID` | `FAILED` | `INVALID`).

### 4.5 Release Staging SQLite Tables (`runs-ledger.db` Schema v2)

```sql
CREATE TABLE IF NOT EXISTS release_staging_builds (
    project_id           TEXT NOT NULL,
    asc_app_id           TEXT NOT NULL,
    marketing_version    TEXT NOT NULL,
    build_number         INTEGER NOT NULL,
    source_sha           TEXT NOT NULL,
    candidate_id         TEXT NOT NULL,
    asc_build_id         TEXT,
    state                TEXT NOT NULL CHECK (state IN (
                             'allocated','archiving','uploading','upload_unknown',
                             'processing','valid','failed','invalid','superseded'
                         )),
    created_at_ms        INTEGER NOT NULL,
    updated_at_ms        INTEGER NOT NULL,
    PRIMARY KEY (project_id, asc_app_id, marketing_version, build_number)
);

CREATE TABLE IF NOT EXISTS release_staging_records (
    candidate_id         TEXT PRIMARY KEY,
    project_id           TEXT NOT NULL,
    version              TEXT NOT NULL,
    generation           INTEGER NOT NULL,
    source_sha           TEXT NOT NULL,
    private_pr_number    INTEGER,
    private_pr_head_sha  TEXT,
    public_pr_number     INTEGER,
    public_head_sha      TEXT,
    public_tree_sha      TEXT,
    build_number         INTEGER,
    asc_build_id         TEXT,
    state                TEXT NOT NULL CHECK (state IN (
                             'staging','staged','stale',
                             'premature_public_merge','finalized','failed','cancelled'
                         )),
    updated_at_ms        INTEGER NOT NULL,
    UNIQUE (project_id, version, generation)
);
```

**Single-writer build number allocator**: Disable Xcode Cloud's `Default` (`main`) TestFlight upload so TSF is the sole pre-tag writer. Allocate `next = max(ledger_high_watermark, asc_max_build_for_version, configured_floor) + 1` inside an `IMMEDIATE` SQLite transaction persisted before archiving.

### 4.6 Host Bootstrap, `tsf doctor`, and Interactive Setup Wizard

- **`tsf auth bootstrap --import-asc-key --project <id> --key-id <KID> --issuer-id <UUID> --p8-path <path>`**:
  - Validates PEM ECDSA P-256 key format, mints a test ES256 JWT and verifies `GET /v1/apps/{asc_app_id}` succeeds (and fails closed if the key has unexpected `ADMIN` role or cannot read the configured `asc_app_id`), stores the `.p8` key + metadata in `tsf.keychain-db` (`tsf-asc-key-<project_id>`), and overwrites/removes the source `.p8` file if `--shred-source` (default prompt in wizard) is selected.
- **`tsf doctor` checks (`crates/tsf-bin/src/doctor.rs` & `doctor_host.rs`)**:
  - Verifies ASC key readability & live ES256 token check for each project with `[projects.testflight].enabled = true`.
  - Verifies isolated signing user (`tsf-signer`) Keychain search list is independent of operator `login.keychain-db`, Distribution cert is valid and unexpired (`> 14d`), and all configured `profiles` exist and match expected `team_id`/`bundle_id`.
  - Confirms Gate-0 Tart VM zero-Apple-cert check still passes.
  - Verifies `UpstreamSourceClient` reachability and provider rate-limit table health.
- **Interactive Bash Wizard (`scripts/setup-ios-release-staging.sh`)**:
  - Walks the human operator step-by-step through human-only tasks: Apple Developer Program agreements, ASC app record & numeric `asc_app_id`, 4 explicit bundle IDs + App Group + CarPlay Audio entitlement verification, generating the 1 Apple Distribution `.p12` + 4 manual App Store Connect provisioning profiles, creating the isolated `tsf-signer` macOS account & importing `.p12`/profiles into its isolated Keychain, generating an `App Manager` ASC API `.p8` key and invoking `tsf auth bootstrap --import-asc-key`, creating/verifying the ASC Internal Testing group (with auto-distribute disabled so testers see `"What to Test"`), disabling Xcode Cloud's `Default` (`main`) TestFlight upload, verifying `SpokenShelf` branch/tag protection, and executing a standalone headless signing smoke test across all 4 targets (without GUI login) before enabling `[projects.testflight]`.

---

## 5. `audiobookshelf-ios` & `SpokenShelf` Concrete Config Rollout

### 5.1 Host-Owned `projects.toml` Additions (`~/Library/Application Support/tsf/projects.toml`)

Add `asset_copies`, expanded `public_pages_urls`, and `[projects.testflight]` under `project_id = "audiobookshelf-ios"` (keep `schedules_enabled = false` until initial watch dry-run succeeds, then flip to `true`; keep `autonomy_mode = "human_merge"`):

```toml
[projects.public_sanitization]
# ... existing include_paths, public_owned_paths, forbidden_patterns ...
public_pages_urls = [
    "https://mikeacjones.github.io/SpokenShelf/",
    "https://mikeacjones.github.io/SpokenShelf/changelog.html",
    "https://mikeacjones.github.io/SpokenShelf/privacy.html",
    "https://mikeacjones.github.io/SpokenShelf/support.html",
    "https://mikeacjones.github.io/SpokenShelf/licenses.html",
]
ingest_public_issues = true

[[projects.public_sanitization.asset_copies]]
src = "fastlane/screenshots/en-US"
dst = "screenshots"
strip_png_metadata = true

[[projects.public_sanitization.asset_copies]]
src = "docs/licenses"
dst = "licenses"
strip_png_metadata = false

[projects.testflight]
enabled = false                      # flip to true after scripts/setup-ios-release-staging.sh smoke test
trigger = "explicit"                 # only valid value (enforced by tsf-policy)
signing_user = "tsf-signer"
team_id = "TEAM123456"
asc_app_id = "<NUMERIC_ASC_APP_ID>"
bundle_id = "com.example.SpokenShelf"
scheme = "SpokenShelf"
signing_mode = "manual"
internal_only = false                # Decision A: testFlightInternalTestingOnly=false for reusable RC binary
internal_group_ids = ["<INTERNAL_GROUP_UUID>"]
processing_timeout_minutes = 45
build_number_floor = 1

[projects.testflight.profiles]
SpokenShelf = "SpokenShelf AppStore"
SpokenShelfWatch = "SpokenShelfWatch AppStore"
SpokenShelfWidgets = "SpokenShelfWidgets AppStore"
SpokenShelfWatchWidgets = "SpokenShelfWatchWidgets AppStore"
```

### 5.2 Recommended `audiobookshelf-ios/.tsf.toml` Additions

1. **Track 1 — Upstream Release Watchers**:
   ```toml
   [[schedules]]
   name = "audiobookshelf-server-releases"
   task = "upstream_watch"
   cron = "0 7 * * *"
   timezone = "America/New_York"
   prompt_file = ".tsf/watches/audiobookshelf-server.md"
   pool = "linux-standard"
   ticket_policy = "intake"

   [schedules.watch]
   bootstrap_mode = "record_latest"

   [schedules.watch.source]
   kind = "github_releases"
   repo = "advplyr/audiobookshelf"
   tag_prefix = "v"
   include_prereleases = false
   min_bump = "patch"

   [[schedules]]
   name = "xcode-sdk-releases"
   task = "upstream_watch"
   cron = "0 8 * * 1"
   timezone = "America/New_York"
   prompt_file = ".tsf/watches/xcode-sdk.md"
   pool = "linux-standard"
   ticket_policy = "intake"

   [schedules.watch]
   bootstrap_mode = "record_latest"

   [schedules.watch.source]
   kind = "xcode_releases"
   include_betas = false
   min_bump = "minor"

   [[schedules]]
   name = "fastlane-releases"
   task = "upstream_watch"
   cron = "0 8 * * 1"
   timezone = "America/New_York"
   prompt_file = ".tsf/watches/fastlane.md"
   pool = "linux-standard"
   ticket_policy = "intake"

   [schedules.watch]
   bootstrap_mode = "record_latest"

   [schedules.watch.source]
   kind = "rubygems"
   gem = "fastlane"
   include_prereleases = false
   min_bump = "minor"
   ```
2. **Track 2 — Fast Host `[[perf_guards]]`** (after isolating pure `ShelfCore` targets without `AVAudioSession` in `ShelfCore/Package.swift`):
   ```toml
   [[perf_guards]]
   name = "shelfcore-sqlite-queries"
   tier = "host"
   cmd = "swift test --package-path ShelfCore -c release --filter PerfBudgetTests/testQueryCounts -- --json"
   direction = "lower_is_better"
   mode = "blocking"
   max_regression_abs = 0.0
   max_regression_rel = 0.0
   samples = 1
   paired = false
   trigger_globs = ["ShelfCore/**"]
   immutable_globs = ["ShelfCore/Tests/PerfBudgetTests/**", ".tsf.toml"]
   harness_globs = ["ShelfCore/Tests/PerfBudgetTests/**"]

   [[perf_guards]]
   name = "shelfcore-search-2k-ms"
   tier = "host"
   cmd = "swift test --package-path ShelfCore -c release --filter PerfBudgetTests/testSearchIndex2k -- --json"
   direction = "lower_is_better"
   mode = "advisory"                # graduate to "blocking" once paired variance is calibrated
   max_regression_abs = 2.0
   max_regression_rel = 0.10
   samples = 3
   paired = true
   trigger_globs = ["ShelfCore/**"]
   immutable_globs = ["ShelfCore/Tests/PerfBudgetTests/**", ".tsf.toml"]
   harness_globs = ["ShelfCore/Tests/PerfBudgetTests/**"]

   [perf_optimize]
   enabled = false                  # enable in Phase 3 once blocking guards are calibrated
   guards = ["shelfcore-sqlite-queries", "shelfcore-search-2k-ms"]
   min_gain_rel = 0.10
   max_diff_lines = 250
   ```

---

## 6. 6-Ticket Implementation Slice Plan (Strictly Disjoint File Ownership)

**Execution topology**: **Ticket 1** lands first (establishing all shared config schemas, policy logic, `runs-ledger.db` v2 migrations, workflow/activity trait contracts, and compiling module stubs in `lib.rs` files). Once Ticket 1 merges, **Tickets 2, 3, 4, 5, and 6** have **zero overlapping files** and execute in parallel cleanly.

| Ticket | Scope | Strictly Owned Files | Dependencies |
|---|---|---|---|
| **Ticket 1** *(Foundation — lands first)* | Shared config schemas (`repo.rs`, `projects.rs`, `host.rs`), `AgentTaskRole` & `RunProposal` additions, pure policy modules (`upstream_watch.rs`, `perf_guard.rs`, `release_staging.rs`, `public_release.rs`, `explore.rs`, `capacity.rs`), `runs-ledger.db` Schema v2 DDL + migration, shared Temporal activity/workflow trait DTOs & `lib.rs` module stubs, role-driven `agent.rs` dispatch | `crates/tsf-policy/src/{config/repo.rs,config/projects.rs,config/host.rs,mcp.rs,capacity.rs,explore.rs,public_release.rs,upstream_watch.rs,perf_guard.rs,release_staging.rs,lib.rs}`<br>`crates/tsf-adapters/src/{ledger.rs,lib.rs}`<br>`crates/tsf-activities/src/{agent.rs,lib.rs}`<br>`crates/tsf-workflows/src/{activities.rs,lib.rs}`<br>`crates/tsf-bin/src/lib.rs` | None |
| **Ticket 2** *(Track 1 — parallel)* | `UpstreamSourceClient` (fixed allowlist, no cross-host redirects, 4 providers), ledger store + atomic daily-cap reservation, `UpstreamWatch` activities & workflow, `tsf:intake` workflow-admission boundary fix, `tsf schedule trigger/reassess/retry` | `crates/tsf-adapters/src/{upstream_source.rs,ledger_upstream.rs,ledger_readiness.rs}`<br>`crates/tsf-activities/src/upstream_watch.rs`<br>`crates/tsf-workflows/src/{scheduled.rs,workitem/upstream_watch.rs,workitem/mailbox.rs,workitem/explore.rs}`<br>`crates/tsf-bin/src/schedule.rs` | Ticket 1 |
| **Ticket 3** *(Track 2 — parallel)* | Clean-room `[[perf_guards]]` runner (fail-fast before simulators, paired sampling, base-anchored harness hashing), `p2-skip-green-check-on-retry-v2` (preserving `v1` replay), shared post-review polish slot (`p2-per-pr-perf-optimize-v1`, `Optimize` OR `Simplify`, pre-dispatch slot consumption, golden replay tests) | `crates/tsf-activities/src/{perf_guard.rs,check.rs}`<br>`crates/tsf-workflows/src/workitem/{check.rs,review.rs,mod.rs}` | Ticket 1 |
| **Ticket 4** *(Track 3A — parallel)* | Harden `public_release.rs` 3 hazards (Layer-1 `asset_copies` + PNG strip + symlink escape rejection + post-copy Layer-2 scan; CAS `--force-with-lease=<ref>:<expected-sha>`; fail-closed `merge_commit_sha` + `public_tree_sha` + `gh release create --verify-tag`), `--draft` PR support, `PrematurePublicMerge` detection | `crates/tsf-adapters/src/{gh_operator.rs,git_publish.rs}`<br>`crates/tsf-activities/src/public_release.rs`<br>`crates/tsf-workflows/src/workitem/public_release.rs` | Ticket 1 |
| **Ticket 5** *(Track 3B — parallel)* | Native Rust ES256 `AppStoreConnectClient` (zero submission endpoints, ambiguous-upload reconciliation, `"What to Test"`, internal group allowlist), isolated `tsf-signer` archive/signing/entitlement verification, durable build allocator & candidate records, `ReleaseStagingWorkflow` + `trusted_macos_release` coordinator pool | `crates/tsf-adapters/src/{app_store_connect.rs,apple_signing.rs,ledger_release.rs}`<br>`crates/tsf-activities/src/release_staging.rs`<br>`crates/tsf-workflows/src/{release_staging.rs,coordinator.rs}` | Ticket 1 |
| **Ticket 6** *(CLI, Webhook, Ops & Wizard — parallel)* | `/tsf stage-release` webhook handler, `tsf ctl release stage|status|restage`, `tsf auth bootstrap --import-asc-key`, `tsf doctor` ASC/signing/Gate-0 checks, `trusted-macos-release` worker registration, `TSFConsole` API routes, and interactive `scripts/setup-ios-release-staging.sh` wizard | `crates/tsf-activities/src/webhook.rs`<br>`crates/tsf-bin/src/{auth.rs,ctl_release.rs,cli.rs,worker.rs,doctor.rs,doctor_host.rs,ui/*}`<br>`scripts/setup-ios-release-staging.sh` | Ticket 1 (integration smoke test after Tickets 2–5 merge) |

### Verification Expectations Across Tickets
- **Ticket 1**: Unit tests for all `.tsf.toml` / `projects.toml` `deny_unknown_fields` + validation edge cases, direction-aware finite-float perf inequalities, untrusted release notes escaping, `runs-ledger.db` v1→v2 idempotent migration, and strict Codex `--output-schema` generation for `UpstreamAssess`, `Optimize`, and `ReleasePrep`.
- **Ticket 2**: Mock HTTP tests for 304 drain after failed assessment, cross-host redirect rejection, shared rate-limit backoff, atomic daily-cap concurrency, `assessment=<id>` marker crash reconciliation, cross-version supplement without mutating in-flight contracts, and `tsf:intake` parked-ticket admission tests.
- **Ticket 3**: Golden Temporal replay tests proving `p2-skip-green-check-on-retry-v1` histories replay identically alongside `v2`, `p2-per-pr-perf-optimize-v1` replay + Continue-As-New carry-over, pre-dispatch consumption preventing double polish, and base-anchored `immutable_globs` enforcement.
- **Ticket 4**: Sanitization parity tests against `scripts/publish_public_release.sh`, symlink-escape rejection test, CAS `--force-with-lease` conflict rejection test, fail-closed missing/mismatched `merge_commit_sha` & `public_tree_sha` tests, and `--draft` / `--verify-tag` CLI argument assertions.
- **Ticket 5**: Wire-mock `AppStoreConnectClient` tests (ES256 JWT claims, `UploadOutcomeUnknown` reconciliation without re-allocating build number, `PROCESSING` → `VALID` Temporal timer polling, rejecting non-internal beta group IDs, zero submission endpoints), `ExportOptions.plist` + entitlement verification unit tests, and `CoordinatorWorkflow` `trusted_macos_release` RAM/concurrency lease tests.
- **Ticket 6**: Webhook `/tsf stage-release` authorization tests, `tsf auth bootstrap --import-asc-key` PEM/keychain tests, `tsf doctor` diagnostic unit tests, and `bash -n` + `shellcheck` clean validation on `scripts/setup-ios-release-staging.sh`.
