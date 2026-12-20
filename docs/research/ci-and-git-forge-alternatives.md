# CI Runner & Git Forge Alternatives for Temporal Software Factory

**Date:** 2026-12-20
**Scope:** Primary-source technical and billing evaluation of CI runner strategies and self-hosted Git forge alternatives for the `mikeacjones` personal GitHub account and **Temporal Software Factory (TSF)** running on an M4 Max Mac Studio (128 GiB Unified Memory, OrbStack Linux containers + Tart macOS VMs, NAS SWAG webhook ingress).

---

## 1. Executive Summary & Bottom-Line Recommendation

### The Diagnosis (Why Minutes Are Running Out)
Empirical inspection of every active repository under `mikeacjones` on 2026-12-20 shows that **public repositories are not consuming any GitHub Actions quota** — standard GitHub-hosted runners (`ubuntu-latest`, `ubuntu-24.04-arm`, `macos-latest`, `macos-26-intel`) are free and unlimited on public repos (`temporal-sdk-zig`, `SpokenShelf`, `IronPath`, `example-site.dev`) [S1, S5].

Instead, the account's monthly GitHub Pro allowance (**`$18/mo` compute credit = 3,000 standard 2-core Linux minutes at `$0.006/min`**) [S1, S2] is being exhausted almost entirely by **one private repository: `mikeacjones/shelfarr`**:
- `shelfarr/.github/workflows/release.yml` builds a multi-arch `linux/amd64,linux/arm64` Rust + Node Docker image inside **QEMU emulation** (`docker/setup-qemu-action@v3`) on a 2-core x64 `ubuntu-latest` runner on **every push to `main`** — Run `#50522561551` (2026-12-19) burned **~86 Linux minutes for a single merge to `main` (`19:19:04Z → 20:44:43Z`)**.
- `shelfarr/.github/workflows/ci.yml` runs 3 parallel `ubuntu-latest` jobs (~20 billable Linux minutes per run, compiling Rust twice across `rust-and-openapi` and `playwright-e2e`) on **both** every PR push and every merge to `main`.
- Combined, a single merged PR in `shelfarr` burns **~126 minutes** (~24 merges exhaust the entire 3,000-minute monthly Pro allowance). On 2026-12-20 (`10:14:58Z`, Run `#50612123731`, and `10:17:28Z`, Run `#50612373145`), `shelfarr` CI jobs failed immediately with `0 steps` / `0 ms` duration — confirming quota exhaustion.
- Meanwhile, **`temporal-software-factory`** and **`tsf-console`** already have **zero `.github/workflows/` files** and burn **0 GitHub Actions minutes** because TSF's own OrbStack + Tart `ExecuteCheckRun` handles 100% of their CI locally.

### Bottom-Line Recommendation: **Option 5A — Stay on GitHub with a Hybrid Architecture**
**Do NOT move off GitHub.** TSF has ~12,939 LOC across its core GitHub adapter/check/webhook/ingress surface (453 direct crate references + `TSFConsole` SwiftUI/Core coupling) relying on GitHub-exclusive primitives that no self-hosted forge matches 1:1 (`POST /check-runs` with Ruleset `integration_id` spoofing protection, Repository Rulesets + `immutable-releases`, native `/sub_issues` + `/dependencies/blocked_by`, `GET /app/hook/deliveries` replay, and GitHub OSS discoverability for `temporal-sdk-zig` and `SpokenShelf`). Moving to Forgejo is a **3–6+ week cross-repo rewrite**; moving to GitLab CE is a **non-starter** (8–16 GiB RAM minimum + `blocks`/`is blocked by` is locked behind GitLab Premium [S26, S27]).

Instead, execute a **three-part Hybrid Architecture on GitHub**:
1. **Immediate relief (today, 30 minutes, `$0` extra):**
   - Stop `shelfarr/.github/workflows/release.yml` from running QEMU multi-arch Docker builds on every `push` to `main` (restrict to `v*` tags / `workflow_dispatch`, or build on the Mac Studio via OrbStack).
   - Onboard `shelfarr` into TSF (`.tsf.toml` on OrbStack) so `tsf/check` replaces `shelfarr/.github/workflows/ci.yml` (**drops `shelfarr` PR+merge CI from ~126 min to 0 min**).
   - Fix or disable `skills/.github/workflows/update-submodules.yml` (private repo failing daily on a cron schedule).
2. **Primary CI on private factory repos (`$0` extra, unified scheduler):**
   - Standardize on **TSF-native `ExecuteCheckRun` (`tsf/check` on OrbStack + Tart)** as primary CI for all TSF-enrolled private working repos (`temporal-software-factory`, `tsf-console`, `audiobookshelf-ios`, `shelfarr`, `audiobookshelf-rs`). TSF already runs `tsf/check` on factory PRs, human PRs (`WorkItemKind::PrReview`), and `push` to `main` (`PostMergeBaseCheck`), all under one 128 GiB Temporal capacity coordinator with **zero Actions minutes** and **zero exposure to GitHub's postponed `$0.002/min` self-hosted runner fee** [S9, ADR-0005].
   - Keep **public repos** (`temporal-sdk-zig`, `SpokenShelf`, `IronPath`, `example-site.dev`) on **free standard GitHub-hosted runners** — zero cost, full x86_64/ARM64/macOS matrices, and zero untrusted fork-PR exposure on your Mac Studio [S1, S5, S12].
3. **Shared local runners for remaining non-TSF private CD/release/homelab workflows (choose one):**
   - **Option 5A-1 — Personal GitHub Organization on GitHub Team (`$4/user/month` for 1 seat; `$0/mo` net if downgrading personal `mikeacjones` Pro → Free):** Gives org-level shared self-hosted runners + Custom Runner Groups (private-repos-only) + private-repo Rulesets + org-level Rulesets + 3,000 hosted minutes/mo [S2, S3, S7, S14]. *Warning:* **Do NOT use GitHub Free for Organizations for private TSF repos** — Free Orgs strip Repository Rulesets on private repos [S3].
   - **Option 5A-2 — Keep `mikeacjones` personal account (no repo transfers) + Buildkite Free (`$0/mo`, up to 10 concurrent self-hosted agents) or Woodpecker CI (`$0/mo`, Apache-2.0):** Shares one local Mac Studio / OrbStack agent pool across unlimited repos under your personal account with zero exposure to GitHub's postponed `$0.002/min` self-hosted Actions fee [S9, S17–S21]. **Buildkite Free** is stronger than Woodpecker if you want native GitHub App Check Runs + outbound-only polling (no extra inbound SWAG route).

---

## 2. Current State Audit

### 2.1 Empirical Audit of `mikeacjones` Repositories & Actions Burn (2026-12-20)

Per GitHub's official billing documentation, **standard GitHub-hosted runners are free and unlimited on public repositories** (including 4-vCPU `ubuntu-24.04-arm`, `ubuntu-latest`, `macos-latest`, and `macos-26-intel`), while **private repositories** draw from the account's monthly compute allowance (`$18 USD` on GitHub Pro = `3,000` standard 2-core Linux minutes at `$0.006/min`, or `~290` standard macOS minutes at `$0.062/min`, with each job rounded up to the nearest whole minute) [S1, S2, S5].

| Repository (`mikeacjones/*`) | Visibility | Active `.github/workflows/` | Runners Used | Consumes Pro Quota? | Observed Burn & Root Cause (as of 2026-12-20) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `shelfarr` | **PRIVATE** | `ci.yml`, `release.yml` | `ubuntu-latest` | **YES — #1 Culprit** | `ci.yml` runs 3 parallel jobs (`Rust Tests & OpenAPI Drift` ~5m, `Playwright E2E` rebuilding Rust + installing Chromium ~5m, `Container Build & Verification` ~10m = **~20 min/run**) on both `pull_request` and `push` to `main`. `release.yml` runs `docker/setup-qemu-action@v3` multi-arch `linux/amd64,linux/arm64` Rust+Node builds on **every `push` to `main`**: Run `#50522561551` took **85m 39s (~86 min)**. Runs `#50612123731` and `#50612373145` on 2026-12-20 failed in `0 steps` due to quota exhaustion. |
| `audiobookshelf-ios` | **PRIVATE** | `ci.yml`, `listing.yml`, `ui-full.yml`, `release.yml`, `pages-build-deployment` | `[self-hosted, xcode-27-local]` (CI/listing/UI); `ubuntu-latest` (`release.yml`) | Minimal (`release.yml` + Pages only) | CI already offloaded to a repo-scoped self-hosted Mac runner (0 min), though per-repo registration is a maintenance chore and duplicates `.tsf.toml`. |
| `skills` | **PRIVATE** | `update-submodules.yml` | `ubuntu-latest` | **YES** (daily leak) | Scheduled daily cron failing continuously (`2026-12-13` through `2026-12-19`). |
| `nas-management` | **PRIVATE** | `deploy.yml` | `ubuntu-latest` | Small | Weekly schedule + push/dispatch deploys (~1–2 min/run). |
| `software-factory` | **PRIVATE** | `ci.yml`, `release.yml` | `[self-hosted, macOS, ARM64]` | No (0 min) | Legacy repo-scoped self-hosted Mac runner. |
| `temporal-developer-skill`, `temporal-toolkit-demo-buildkit` | **PRIVATE** | `ci.yml`/`check.yml`, `notify-skills.yml` | `ubuntu-latest` | Small / infrequent | Occasional pushes (last ran 2026-12-07). |
| `temporal-software-factory`, `tsf-console`, `audiobookshelf-rs` | **PRIVATE** | **None** | TSF OrbStack + Tart (`tsf/check`) | **No (0 min)** | 100% local CI via TSF `ExecuteCheckRun`. |
| `temporal-sdk-zig` | **PUBLIC** | `ci.yml` (12-job matrix incl. `macos-latest`, `macos-26-intel`, `ubuntu-24.04-arm`), `samples.yml`, `core-bundles.yml`, `release.yml` | Standard GitHub-hosted | **No (FREE — Public repo)** | Heavy matrix (12 jobs in `ci.yml` + 2 in `samples.yml`), but 100% free on GitHub because repository is `PUBLIC` and uses standard runners [S1, S5]. |
| `SpokenShelf`, `IronPath`, `example-site.dev`, `reddit-trade-confirmation-bot-devvit` | **PUBLIC** | Various / none | Standard GitHub-hosted | **No (FREE — Public repo)** | Free on standard GitHub-hosted runners [S1]. |

*(Sources: Local workflow files `shelfarr/.github/workflows/{ci,release}.yml`, `audiobookshelf-ios/.github/workflows/{ci,release}.yml`, `temporal-sdk-zig/.github/workflows/{ci,samples,release}.yml`, `skills/.github/workflows/update-submodules.yml`, and live `gh repo list` / `gh api repos/mikeacjones/*/actions/runs` audit on 2026-12-20.)*

### 2.2 What TSF's Own Check Runner ALREADY Does vs. GitHub Actions

TSF was deliberately architected in **ADR-0005** (`docs/adr/0005-two-tier-local-runners-and-orchestrator-ci.md`, lines 3–16) to replace per-repo GitHub Actions CI fleets on private repos:

- **Unified 128 GiB Mac Studio scheduler:** A single Temporal capacity coordinator leases memory/slots across `32 GiB` host reserve + `48 GiB` OrbStack Linux pool (`runner-linux`) + `24 GiB × 1..2` cold APFS-cloned Tart macOS VM pool (`runner-macos`, honoring Apple's 2-VM kernel/SLA cap), with P1–P4 priority (`check` > `rework`/`automated-review` > `implement` > scheduled) (`docs/adr/0005-two-tier-local-runners-and-orchestrator-ci.md:3`).
- **Runs on BOTH factory PRs and human PRs:** `crates/tsf-policy/src/webhook.rs:703-818` routes `pull_request` webhooks for factory-linked PRs (`WorkItemKind::Delivery`) and standalone human-authored PRs (`WorkItemKind::PrReview`), automatically cancelling superseded-SHA `Check` runs (`crates/tsf-workflows/src/workitem/check.rs:251-270`).
- **Publishes GitHub App Check Runs (`integration_id`-pinned):** `crates/tsf-adapters/src/github.rs:390-418,2185` calls `POST /repos/{owner}/{repo}/check-runs` as `tsf-factory[bot]`, satisfying `tsf-default-branch` Rulesets (`tsf/check`, `tsf/automated-review`, `tsf/adversarial-verify`) pinned to `app_integration_id` (`crates/tsf-policy/src/rulesets.rs:21-29,180-203`).
- **Already runs post-merge `main` checks:** `crates/tsf-activities/src/webhook.rs:727-798` triggers `ScheduledTaskKind::PostMergeBaseCheck` on every `push` to `base_branch` (`crates/tsf-workflows/src/scheduled.rs:265-360`). Currently `publish_github_check: false` (line 358) caches the result in `runs-ledger.db` for six-gate triage; setting it to `true` would also publish a green/red `tsf/check` Check Run directly on `main` commits.
- **Zero-secret disposable sandboxes:** Linux runners enforce `DOCKER-USER` LAN/host egress blocking; macOS Tart VMs enforce Gate-0 `verify_macos_zero_apple_certs` (`crates/tsf-activities/src/check.rs:1286-1290`, ADR-0005, ADR-0015).

**What GitHub Actions is still doing that TSF does NOT yet do:**
1. **Container/binary release artifact publishing & CD** (`shelfarr/.github/workflows/release.yml` pushing multi-arch images to `ghcr.io` and dispatching `nas-management/deploy.yml`; `temporal-sdk-zig/.github/workflows/release.yml` building/uploading cross-OS tarballs & SHA256SUMS to GitHub Releases).
2. **Multi-OS/x86_64 native matrix testing** (`temporal-sdk-zig` tests native `x86_64-linux-gnu`, `aarch64-linux-gnu`, `aarch64-macos`, `x86_64-macos`, `x86_64-linux-musl`, `aarch64-linux-musl` — free on GitHub because `temporal-sdk-zig` is public).
3. **Lightweight cron / utility repos without `.tsf.toml`** (`nas-management`, `skills`).
4. **Ad-hoc manual `workflow_dispatch` jobs** with typed web UI inputs (`audiobookshelf-ios/.github/workflows/ui-full.yml`, `listing.yml`).

### 2.3 Exhaustive Audit of TSF's Concrete GitHub Dependencies

TSF's core GitHub surface totals **12,939 LOC** across the primary adapter/check/webhook/ingress modules (`gh_operator.rs`: 746, `gh_rulesets.rs`: 420, `github_automerge.rs`: 164, `github_inception.rs`: 1,039, `github_review.rs`: 614, `github_rework.rs`: 328, `github_subissues.rs`: 329, `github.rs`: 2,538, `check.rs`: 3,161, `webhook.rs`: 2,566, `ingress.rs`: 1,034), with **453 direct references** across `crates/` plus deep UI/DTO coupling in `tsf-console`:

| GitHub Dependency | Exact TSF Codebase Citations | Portable to Forgejo/GitLab? |
| :--- | :--- | :--- |
| **Per-owner private GitHub Apps** (RS256 JWT + downscoped installation tokens, `checks: write`, `workflows: write` withheld) | `crates/tsf-adapters/src/github.rs:1-131`, ADR-0004 | **No** — Forgejo/GitLab use OAuth/PAT/bot-user tokens without GitHub App downscoped installation tokens or `integration_id`. |
| **GitHub Checks API** (`POST /repos/{o}/{r}/check-runs`, `GET .../commits/{ref}/check-runs`) + **Ruleset `integration_id` pinning** | `crates/tsf-adapters/src/github.rs:390,418,2185`; `crates/tsf-adapters/src/pr_inspect.rs:64,349-357`; `crates/tsf-policy/src/rulesets.rs:180-203` | **Partial/Degraded** — Forgejo has Commit Statuses only (no `integration_id` anti-spoofing pin); GitLab uses Commit Statuses / pipelines. |
| **Repository Rulesets & Immutable Releases** (`tsf-default-branch` with `RepositoryRole: 5` `bypass_mode: "pull_request"`, `required_signatures`, `required_review_thread_resolution`, `tsf-immutable-tags`, `PUT .../immutable-releases`) | `crates/tsf-adapters/src/gh_rulesets.rs:224-371`; `crates/tsf-policy/src/rulesets.rs:12-252`; ADR-0011 | **No (different semantics/APIs)** — Forgejo has classic branch/tag protection but no Rulesets schema, no `immutable-releases` endpoint, and a documented unprotected-branch workflow caveat [S24]. |
| **Native Sub-issues & `blocked_by`/`blocking` REST APIs** (global numeric `issue.id`, `Decompose` DAG, `issues.closed` blocker wakeups) | `crates/tsf-adapters/src/github_subissues.rs:1-329`; `crates/tsf-adapters/src/github_rework.rs:135`; `crates/tsf-activities/src/webhook.rs:439-490` | **Forgejo: Partial** (issue dependencies exist via different v1 API, no identical sub-issue hierarchy); **GitLab CE: NO** (`blocks`/`is blocked by` requires **GitLab Premium** [S27]). |
| **GraphQL `markPullRequestReadyForReview`** & PR inline review comments/threads | `crates/tsf-adapters/src/github_review.rs:2-6,420`; `crates/tsf-adapters/src/github_rework.rs` | **Requires rewrite** — Forgejo/GitLab use different REST APIs for draft-to-ready and review threads. |
| **CAS PR Merge API** (`PUT /pulls/{n}/merge` with `sha: head_sha`, `409` head-SHA mismatch detection, `rebase`/`squash`/`merge`) | `crates/tsf-adapters/src/github_automerge.rs:17-163` | **Requires rewrite** — Different endpoints and conflict status semantics. |
| **Webhook Ingress + Missed-Delivery Replay** (`X-Hub-Signature-256`, `X-GitHub-Delivery`, `GET /app/hook/deliveries` 3-minute Temporal schedule) | `crates/tsf-adapters/src/github.rs:133-180,710,734`; `crates/tsf-policy/src/webhook.rs:500-1200`; `crates/tsf-bin/src/ingress.rs`; ADR-0004 | **Requires rewrite** — Forgejo sends `X-Forgejo-Signature` and lacks GitHub's `/app/hook/deliveries` app-level delivery replay API [S24]. |
| **Host `gh` CLI** across 7 production modules (`gh repo create`, `gh api`, `gh pr create --draft`, `gh release create --verify-tag`, `gh auth token/status`) | `gh_rulesets.rs`, `gh_operator.rs`, `inception.rs:245`, `public_release.rs:124-265`, `decompose.rs:309-1150`, `mcp_session.rs:418-522`, `host_checks.rs:1005` | **Requires full replacement** — Must rewrite against `tea`/`fj`/`glab` or pure HTTP clients. |
| **In-memory SSH commit signing (`Verified`)** via `gh api user/ssh_signing_keys` + `TSFConsole` hardcoded `github.com` URLs & onboarding wizards | ADR-0004; `tsf-console/Sources/TSFConsoleMac/MacBootstrapWizardView.swift:66,228-242`; `MacRepoOnboardingWizardView.swift:12-671`; `InboxTriageState.swift:425-432`; `ConsoleDTOs.swift:2975,2991` | **Requires SwiftUI/Core refactor** across bootstrap, onboarding, and PR URL parsing (`host == "github.com"`). |
| **Public OSS Ecosystem & Release Watchers** (`temporal-sdk-zig` `zig fetch` release URLs, `SpokenShelf` clean MIT companion repo, `api.github.com/releases` watcher) | `temporal-sdk-zig/.github/workflows/release.yml:196,218`; ADR-0011; ADR-0015; ADR-0016 | **Cannot leave GitHub** for public OSS discoverability, external issue intake, and existing release URLs. |

---

## 3. Detailed Primary-Source Findings by Option

### Option 1: TSF-Native Local CI on GitHub (Eliminate GitHub Actions via TSF's Own OrbStack + Tart Check Runs)

#### Primary-Source Mechanics
- **GitHub Checks API (`checks: write`):** Only GitHub Apps (not PATs or OAuth apps) can create/update Check Runs via `POST /repos/{owner}/{repo}/check-runs` (`status`: `queued`/`in_progress`/`completed`; `conclusion`: `success`/`failure`/`cancelled`/`timed_out`/`neutral`/`skipped`/`action_required`; structured `output` with title, summary, markdown text, and annotations) [S10]. Check Runs consume **zero GitHub Actions minutes** [S1, S10].
- **Spoof-proof Merge Gates via Rulesets:** GitHub Repository Rulesets' **"Require status checks to pass before merging"** rule accepts `{ "context": "tsf/check", "integration_id": <app_id> }` [S4]. Pinning `integration_id` ensures GitHub strictly requires the check to originate from `tsf-factory[bot]` — preventing any rogue workflow or other tool from spoofing the check context [S4]. TSF's `crates/tsf-policy/src/rulesets.rs:186-202` already emits this exact payload.
- **No Exposure to Self-Hosted Runner Billing Changes:** Because TSF uses GitHub Webhooks + Checks API rather than GitHub Actions self-hosted runner polling, it has **0% exposure** to GitHub's postponed `$0.002/min` Actions cloud platform charge for self-hosted runners [S9, ADR-0005].

#### Strengths for Mike's Setup
- **Already built and battle-tested:** Works today on `temporal-software-factory`, `tsf-console`, `audiobookshelf-ios`, and `temporal-sdk-zig` (`.tsf.toml`).
- **Single RAM/VM admission controller:** Eliminates split-brain scheduling between GitHub Actions runners and TSF's 128 GiB M4 Max Temporal capacity coordinator (especially critical for Apple's hard 2-VM Tart limit) (ADR-0005).
- **Zero per-repo runner registration:** Enrolling a repo via `tsf ctl project onboard` automatically shares the entire Mac Studio OrbStack + Tart runner pool (ADR-0011).

#### Concrete Gaps vs. GitHub Actions
1. **Release / CD artifact publishing:** `.tsf.toml` `[[checks]]` runs inside egress-blocked, zero-credential disposable sandboxes (`ADR-0005`) — by design it cannot push images to `ghcr.io`, create GitHub Releases with binary tarballs, or dispatch `nas-management` deploys. (TSF's `ADR-0015` solves this for iOS via a dedicated `trusted-macos-release` host worker; no equivalent generic Docker/GHCR release worker exists yet.)
2. **Post-merge `main` Check Run visibility:** `execute_post_merge_base_check` currently sets `publish_github_check: false` (`crates/tsf-workflows/src/scheduled.rs:358`). That is a trivial 1-line config/code toggle if you want green checkmarks on `main` commits.
3. **Non-TSF utility repos & manual `workflow_dispatch`:** Small repos without `.tsf.toml` (`skills`, `nas-management`) or ad-hoc web-triggered runs (`audiobookshelf-ios/ui-full.yml`) still need either GitHub Actions, Buildkite/Woodpecker, or a TSF CLI trigger.
4. **Public fork PRs:** TSF intentionally refuses to run untrusted public fork PR code on the Mac Studio (`PublicRelease` passive-repo routing in `crates/tsf-policy/src/webhook.rs:533-542`). Public repos should continue using **free** GitHub-hosted runners.

---

### Option 2: Personal GitHub Organization + Shared Org-Level Self-Hosted Runners

#### Primary-Source Plan, Feature & Billing Verification (2026)

| Feature / Limit | GitHub Pro (Personal, `$4/mo`) | GitHub Free for Organizations (`$0/mo`) | GitHub Team (`$4/user/mo` — 1 seat = `$4/mo`) |
| :--- | :--- | :--- | :--- |
| **Org-Level Shared Self-Hosted Runners** | **No** (repo-level only [S6]) | **Yes** — Default runner group only [S6, S7] | **Yes** — Default + **Custom Runner Groups** (restrict to private repos / specific repos) [S7] |
| **Repository Rulesets on Private Repos** | **Yes** [S3] | **NO** (public repos only!) [S3] | **Yes** (+ **Organization-level Rulesets** & push rulesets) [S3, S14] |
| **Included Hosted Actions Allowance** | `$18/mo` (`3,000` 2-core Linux min) [S1, S2] | `$12/mo` (`2,000` 2-core Linux min) [S1, S2] | `$18/mo` (`3,000` 2-core Linux min) [S1, S2, S14] |
| **Self-Hosted Runner Per-Minute Fee** | `$0/min` *(platform fee postponed)* [S1, S9] | `$0/min` *(platform fee postponed)* [S1, S9] | `$0/min` *(platform fee postponed)* [S1, S9] |
| **`projects_v2_item` Webhooks** | No (Org-only, ADR-0004) | Yes | Yes |

#### CRITICAL Billing Finding: Status of GitHub's `$0.002/min` Self-Hosted Runner Fee
- On **December 16, 2025**, GitHub published a changelog announcing up to a 39% price reduction on GitHub-hosted runners effective **January 1, 2026** (standard 2-core Linux `$0.006/min`, macOS `$0.062/min`) **alongside a new `$0.002/min` GitHub Actions cloud platform charge for self-hosted runners on private repositories** originally slated for March 1, 2026 [S1, S9].
- Following intense community pushback, GitHub updated the announcement to **indefinitely postpone** the `$0.002/min` self-hosted runner billing change to re-evaluate their approach [S9].
- **Current status (December 2026):** Self-hosted runners remain **$0/min** and do not draw down monthly included compute allowances [S1, S9]. However, because GitHub explicitly **postponed** (rather than permanently ruled out) the fee, betting 100% of high-volume CI on GitHub Actions self-hosted runners carries ongoing pricing-policy risk (already noted in `ADR-0005`).

#### CRITICAL Plan Trap: Free Org Breaks TSF Rulesets
- **GitHub Free for Organizations does NOT include Repository Rulesets or Branch Protection on private repositories** [S3]. Transferring private TSF repos into a Free Org breaks `gh_rulesets.rs` (`tsf-default-branch`, `tsf-immutable-tags`).
- **GitHub Team (`$4/user/month`)** for a 1-seat personal organization costs **`$4/mo`** — the exact same price as GitHub Pro (`$4/mo`) [S14]. If Mike moves private repos to a 1-seat GitHub Team org and downgrades `mikeacjones` personal Pro → Free, **net monthly cost increase is `$0/mo`** (or `+$4/mo` if keeping Pro on `mikeacjones` for any remaining personal private repos).

#### Repository Transfer Impacts (Verified Against GitHub Docs)
Per GitHub's *Transferring a repository* documentation [S11]:
- **Redirects:** GitHub automatically creates HTTP and Git redirects from `mikeacjones/<repo>` to `<org>/<repo>` (unless a new repo is later created at the old path) [S11].
- **History & Profile Graph:** All Git history, branches, tags, and user profile commit contributions are preserved [S11].
- **Repository Rulesets & Webhooks:** Repository-level Rulesets, webhooks, secrets, and deploy keys travel with the repository [S11].
- **GitHub App Installation (TSF impact):** Because `tsf-factory[bot]` is installed as a private `"Only on this account"` App on `mikeacjones` (ADR-0004), transferring repos into an org requires registering an org-owned private `"Only on this account"` GitHub App under `[github.apps.<org>]` in `host.toml` (which TSF already supports natively per ADR-0004 and `crates/tsf-bin/tests/multi_owner_and_otlp.rs`) and updating `projects.toml` slugs and bare mirrors.

#### Running Shared Self-Hosted Runners Safely on Mac Studio
- **Never attach self-hosted runners to public repos:** GitHub explicitly warns that even with *"Require approval for all external contributors"* enabled on fork PRs, malicious workflow code runs automatically once a PR is approved or from returning contributors [S8, S12]. Use GitHub Team Custom Runner Groups restricted strictly to **private repositories** [S7].
- **Ephemeral JIT runners (`generate-jitconfig`):** Use `POST /orgs/{org}/actions/runners/generate-jitconfig` + `./run.sh --jitconfig <encoded>` for single-job ephemeral runners inside OrbStack containers (Linux) or Tart VMs (macOS) [S13].
- **Scheduler contention caveat:** Running persistent/autoscaled GitHub Actions runners on the same Mac Studio as TSF splits 128 GiB RAM and Apple's 2-VM Tart limit across two independent schedulers unless capped tightly or used solely for low-frequency CD/release jobs (ADR-0005).

---

### Option 3: Stay on GitHub + External / Self-Hosted CI Platform

#### 3A. Woodpecker CI (Self-Hosted, Open Source — Apache-2.0)
- **Architecture & Cost:** Lightweight Go Server + Agent stack (`$0/mo`, Apache-2.0 open source) [S17]. One shared local agent pool serves unlimited GitHub repos — **including personal `mikeacjones` repos with zero GitHub Organization required**.
- **GitHub Integration & Merge-Gate Gap:** Connects via a **GitHub OAuth App** (`WOODPECKER_GITHUB=true`, `WOODPECKER_GITHUB_CLIENT`, `WOODPECKER_GITHUB_SECRET`) and reports **GitHub Commit Statuses** [S17]. Unlike GitHub App Check Runs, Commit Statuses **cannot be pinned to an `integration_id`** in Repository Rulesets [S4, S10], slightly weakening anti-spoofing guarantees compared to `tsf/check`.
- **OrbStack vs. macOS Backends:**
  - **Docker backend (recommended):** Spawns isolated containers per pipeline step via OrbStack's `/var/run/docker.sock` — great for Linux tests and `shelfarr` multi-arch Docker builds [S18].
  - **Local backend (macOS):** Runs commands directly in the host macOS shell **with zero container/VM isolation** — Woodpecker docs explicitly warn that any step can read `WOODPECKER_AGENT_SECRET` and host files [S19]. Using Tart requires custom wrapper steps.
- **Operational Overhead:** Requires running an additional Woodpecker server + SQLite/Postgres DB, exposing another SWAG webhook ingress route, and maintaining `.woodpecker.yml` pipelines alongside `.tsf.toml` and `.github/workflows/`.

#### 3B. Buildkite (Managed Control Plane + BYOC Local Agents)
- **Pricing & Free Plan (Official Buildkite Pricing) [S20]:**
  - **Free Plan (`$0/mo`):** Up to **5 active users**, up to **10 concurrent self-hosted jobs/agents**, **unlimited self-hosted minutes (`$0/min`)**, 2,000 hosted Linux vCPU minutes/month, 50 GB/mo artifact storage, 30-day retention [S20].
  - **Pro Plan (`$30/active user/month`):** Needed only if exceeding 5 users, 10 concurrent agents, or needing SSO/longer retention [S20].
- **GitHub Integration (Best-in-Class External CI):** Integrates via the **official Buildkite GitHub App**, supporting both **GitHub Check Runs** (compatible with Ruleset `integration_id` pinning!) and Commit Statuses, per-step status reporting, and **GitHub App token checkout** (short-lived read-only git clone credentials with zero long-lived SSH keys on agents) [S21].
- **Works Across Personal Account & Requires Zero Inbound Ports:** One Buildkite agent queue on your Mac Studio (using outbound HTTPS polling — no SWAG webhook port needed!) can build **all `mikeacjones` repos** without creating a GitHub Organization.
- **macOS + OrbStack Fit:** Native Apple Silicon `buildkite-agent` binary supports both OrbStack Docker plugins (Linux/multi-arch builds) and Cirrus Labs' Tart VM plugin (isolated macOS/Xcode runs).
- **Trade-offs:** External SaaS control plane dependency, `.buildkite/pipeline.yml` syntax (separate from GitHub Actions YAML & `.tsf.toml`), and separate scheduling from TSF's Temporal capacity coordinator if run simultaneously with heavy TSF workloads.

#### 3C. Brief Note on `act`, Dagger, and Cirrus CI
- **`nektos/act`:** Local CLI tool for testing `.github/workflows/` locally; has no webhook server, daemon queue, or GitHub Check Run reporting — not a CI platform.
- **Dagger:** Programmable container pipeline engine (runs identically locally and in CI), useful if you want to share build logic between TSF `.tsf.toml` and GitHub Actions/Buildkite, but still needs a trigger/runner host.
- **Cirrus CI:** Supports Tart macOS runners, but is primarily a hosted/commercial service for private repos rather than a zero-cost personal self-hosted runner platform.

---

### Option 4: Move Off GitHub Completely to a Self-Hosted Git Forge

#### 4A. Forgejo (GPLv3+, Community-Governed under Codeberg e.V.)
- **Shared Runners (Solves the Core Pain Point Cleanly):** `forgejo-runner` supports **Global/Instance-level** (`/admin/actions/runners`), **Organization-level**, **User-level**, and **Repository-level** registration [S22, S23]. Uses GitHub Actions-compatible workflow YAML, with Docker (OrbStack) and `host` (macOS bare-host shell — no VM isolation!) executors [S22, S24]. Zero billing limits, zero `$0.002/min` risk.
- **Footprint & Features:** Lightweight Go binary (~200–500 MiB RAM on Mac Studio or NAS), built-in OCI container registry (replaces GHCR), built-in **push mirroring** with branch filters to sync public repos to GitHub [S25], native issue dependencies (`blocks`/`blocked_by`), and HMAC-SHA256 webhooks (`X-Forgejo-Signature`) [S24].
- **Security & Parity Gaps vs. GitHub:**
  - **No GitHub App Check Runs / `integration_id`:** Uses Commit Statuses; lacks GitHub App downscoped installation tokens and `/app/hook/deliveries` webhook replay.
  - **No GitHub Rulesets / `immutable-releases`:** Classic branch protection differs in API and semantics; Forgejo's own security docs highlight an unprotected-branch workflow execution caveat if users can push new branches with custom `.forgejo/workflows/` files [S24].
  - **macOS `host` executor:** Like Woodpecker's `local` backend, `<label>:host` runs directly on the macOS host shell without container/VM isolation [S24].

#### 4B. Gitea (MIT Core, Gitea Limited For-Profit)
- Nearly identical technical profile to Forgejo (instance/org/repo `act_runner`, Actions-compatible YAML, built-in registry, lightweight footprint) [S28]. Forgejo is strictly preferable over Gitea for self-hosting because Forgejo's GPLv3+ non-profit governance prevents proprietary feature gating and adds user-level runner scoping [S22, S23]. Carries the exact same multi-week TSF rewrite cost.

#### 4C. Self-Hosted GitLab CE (MIT Core, Self-Managed)
- **Shared Runners:** Mature instance-level shared `gitlab-runner` supporting Docker (OrbStack) and macOS executors [S29].
- **Two Hard Dealbreakers for Mike's Setup:**
  1. **Massive RAM Footprint:** Official GitLab installation requirements specify **8 GiB RAM minimum / 16 GiB RAM recommended (8 vCPU)** for a single-node instance [S26] — consuming 25–50% of TSF's entire `32 GiB` Mac Studio host/control-plane memory reserve (ADR-0005).
  2. **Missing `blocks`/`is blocked by` on Free/CE Tier:** Official GitLab documentation confirms that **`blocks` and `is blocked by` issue dependency relationships are GitLab Premium/Ultimate ONLY**; GitLab Free/CE only supports generic `"relates to"` links [S27]. That directly breaks TSF's `Decompose` ticket DAG and `issues.closed` blocker wakeups (`crates/tsf-adapters/src/github_subissues.rs`, `crates/tsf-activities/src/webhook.rs:439-490`).

#### 4D. Concrete TSF Migration Effort Audit (Moving Off GitHub → Forgejo)
Despite ADR-0004's `HumanSurface` trait seam (`crates/tsf-adapters/src/github.rs:877`), migrating TSF off GitHub is a **3–6+ week cross-repo engineering project** (not a drop-in adapter):
1. **Forge client rewrite (~4,700 LOC):** Re-implement `HumanSurface`, `CheckPublishSurface`, `github_subissues.rs`, `github_review.rs`, `github_rework.rs`, `github_automerge.rs`, and `github_inception.rs` against Forgejo REST v1, replacing GitHub App JWT/downscoped tokens, GraphQL `markPullRequestReadyForReview`, and `POST /check-runs`.
2. **Rulesets & immutability redesign (~770 LOC):** Replace `gh_rulesets.rs` + `tsf-policy/src/rulesets.rs` (`tsf-default-branch`, `tsf-immutable-tags`, `immutable-releases`) with Forgejo branch/tag protection APIs, losing `integration_id` spoofing protection and native immutable releases.
3. **`gh` CLI eradication (7 production modules):** Replace every `gh` subprocess call in `gh_operator.rs`, `gh_rulesets.rs`, `inception.rs`, `public_release.rs`, `decompose.rs`, `mcp_session.rs`, and `host_checks.rs`.
4. **Webhook ingress & replay rewrite (~5,400 LOC):** Rewrite `tsf-policy/src/webhook.rs`, `tsf-activities/src/webhook.rs`, and `tsf-bin/src/ingress.rs` for Forgejo event payloads/headers and build a replacement for `GET /app/hook/deliveries` missed-webhook replay.
5. **`TSFConsole` SwiftUI & Core refactor:** Rewrite `MacBootstrapWizardView`, `MacRepoOnboardingWizardView`, `InboxTriageState.parseGitHubPRURL` (`host == "github.com"`), and hardcoded `https://github.com/...` URL builders in `ConsoleDTOs.swift`.
6. **Dual-forge public OSS tax:** `temporal-sdk-zig` (whose `zig fetch` release URLs point at `github.com/mikeacjones/temporal-sdk-zig/releases/download/...`), `SpokenShelf`, and `IronPath` still need GitHub for external users, discoverability, and issue intake — forcing ongoing push-mirroring and split workflows anyway.

---

### Option 5: Hybrid Architecture

Two fundamentally different hybrids exist:

- **Hybrid A (RECOMMENDED) — GitHub as Single Forge + TSF-Native CI for Private Enrolled Repos + Free GitHub-Hosted Runners for Public Repos + Shared Local Runner Layer for Remaining Private CD/Release Jobs:**
  - Keeps 100% of TSF's GitHub investment intact (0 weeks of forge migration).
  - Moves all private TSF repo CI (`shelfarr`, `audiobookshelf-ios`, `temporal-software-factory`, `tsf-console`, `audiobookshelf-rs`) onto TSF's unified 128 GiB OrbStack + Tart `ExecuteCheckRun` (`0` Actions minutes, `0%` `$0.002/min` fee exposure).
  - Keeps public repos (`temporal-sdk-zig`, `SpokenShelf`, `IronPath`, `example-site.dev`) on free standard GitHub-hosted runners (`0` cost, `0` fork-PR risk to Mac Studio).
  - Handles the small remaining set of private CD/release/homelab jobs (`shelfarr` multi-arch GHCR push, `nas-management` deploy, `skills` sync) via **either**:
    - **Sub-option 5A-1:** A 1-seat **GitHub Team Organization** (`$4/mo`, or `$0/mo` net replacing Pro) with one shared private-only self-hosted runner group, **OR**
    - **Sub-option 5A-2:** **Buildkite Free** (`$0/mo`, up to 10 concurrent agents, native GitHub App Check Runs, outbound polling, zero repo transfers, zero `$0.002/min` exposure) or **Woodpecker CI** (`$0/mo`, self-hosted OrbStack Docker), **OR**
    - **Sub-option 5A-3 (Long-Term):** A trusted-host Docker/GHCR release worker inside TSF (mirroring ADR-0015's `trusted-macos-release` pattern) so **zero** external CI runners exist at all.
- **Hybrid B (NOT RECOMMENDED) — Forgejo for Private Factory Repos + GitHub for Public OSS Repos:**
  - Because TSF's orchestrator, `TSFConsole`, Rulesets, `Decompose` sub-issues/`blocked_by`, and webhooks run primarily on the **private working repos** (`temporal-software-factory`, `audiobookshelf-ios`, `tsf-console`, `shelfarr`), moving private repos to Forgejo still triggers **nearly 100% of Option 4's 3–6+ week rewrite**, while adding permanent push-mirroring complexity to sync `audiobookshelf-ios` → `SpokenShelf` and private mirrors → GitHub.

---

## 4. Side-by-Side Comparison Matrix

| Dimension | Opt 1: TSF-Native CI Only (GitHub) | Opt 2: Personal GitHub Team Org + Shared Runners | Opt 3A: GitHub + Woodpecker CI | Opt 3B: GitHub + Buildkite Free | Opt 4A: Self-Hosted Forgejo | Opt 4C: Self-Hosted GitLab CE | **Opt 5A: Hybrid (GitHub + TSF CI + Team Org or Buildkite)** |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Monthly Cost** | `$4/mo` (existing Pro) | `$4/mo` net (Team 1-seat replacing Pro) or `$8/mo` (both) [S14] | `$4/mo` (existing Pro) + `$0` OSS [S17] | `$4/mo` (existing Pro) + `$0` Free tier [S20] | `$0/mo` (self-hosted) | `$0/mo` (CE) — **needs Paid Premium for `blocked_by`** [S27] | **`$4/mo` (net `$0` extra)** |
| **Runner Sharing Across Repos** | **Automatic** for all TSF-enrolled repos (single Temporal pool) | **Org-wide** via Custom Runner Groups [S7] | **Global** across all repos (incl. personal account) [S17] | **Global** across all repos via queues (incl. personal account) [S21] | **Global / Instance / Org / User** native [S22] | **Instance-wide** native [S29] | **Automatic for TSF CI + shared pool for CD/releases** |
| **Mac Studio OrbStack + Tart Fit** | **10/10** — One unified 128 GiB scheduler (ADR-0005) | **6/10** — Splits 128 GiB RAM & 2-VM Tart cap across 2 schedulers | **7/10** — Great OrbStack Docker; macOS `local` has **no VM isolation** [S19] | **8/10** — Native Mac Silicon agent + Docker/Tart plugins; separate scheduler | **7/10** — Great OrbStack Docker; macOS `host` has **no VM isolation** [S24] | **3/10** — Eats **8–16 GiB RAM** idle for GitLab server alone [S26] | **9.5/10** — TSF owns heavy CI; CD runner only handles light builds |
| **Rulesets & Spoof-Proof Merge Gates** | **Full** (`tsf-default-branch` + `integration_id` + `immutable-releases`) [S4] | **Full** (+ org-level Rulesets on Team; **broken on Free Org!**) [S3] | **Degraded** — OAuth Commit Status only (no `integration_id`) [S17] | **Full** — Native GitHub App Check Runs (`integration_id` capable) [S21] | **Partial** — Classic branch protection; no `integration_id` / `immutable-releases` [S24] | **Different API** — MR approvals & protected branches; no `blocked_by` in CE [S27] | **Full** (100% native GitHub Rulesets preserved) |
| **GitHub `$0.002/min` Fee Exposure** | **Zero** (Checks API, not Actions) [S9, S10] | **Medium** (currently `$0`, postponed indefinitely) [S9] | **Zero** | **Zero** | **Zero** | **Zero** | **Zero on CI** (Zero or tiny on CD) |
| **Public OSS Friction (`temporal-sdk-zig`, `SpokenShelf`)** | **Zero** (stays on GitHub; public repos use free hosted runners) [S1] | **Low** (keep public repos on `mikeacjones` to avoid URL churn) | **Zero** | **Zero** | **High** (dual-forge push mirrors, split issues/PRs, broken `zig fetch` canonical UX) | **High** (same dual-forge friction) | **Zero** |
| **Security / Fork-PR Isolation** | **Strong** — Public forks run on GitHub-hosted; local sandboxes egress-blocked | **Strong if strict** — Private-only Runner Groups + ephemeral JIT [S7, S13] | **Medium** — Must restrict public repos; `local` macOS unsafe for untrusted code [S19] | **Strong** — Outbound polling, short-lived GitHub App checkout tokens [S21] | **Medium** — Private LAN instance safe; unprotected-branch workflow caveat [S24] | **Medium** — Private LAN instance safe | **Strongest** — Public forks never touch Mac Studio |
| **TSF Migration Effort** | **~1–2 hours** (onboard `shelfarr`, optionally publish post-merge check) | **~1 day** (create Team org, register org GitHub App, transfer private repos, update `projects.toml`) | **~1–2 days** (deploy server + SWAG route + `.woodpecker.yml` for CD repos) | **~2–4 hours** (install Buildkite GitHub App + launch local agent + `.buildkite/pipeline.yml`) | **3–6+ weeks** (rewrite ~13k LOC Rust + `gh` CLI + `TSFConsole`) | **4–8+ weeks + feature regression** (no CE `blocked_by`) | **~2 hours today + optional ~3 hours for Buildkite/Team Org** |

---

## 5. Recommended Path & Concrete Next Steps

### Phase 1: Immediate Relief (Today — ~1 Hour, `$0` Extra Cost)
1. **Eliminate the 86-minute QEMU burn in `shelfarr/.github/workflows/release.yml`:**
   - Remove `branches: [main]` from `on.push` (keep `tags: ["v*"]` and `workflow_dispatch`), **or** switch `release.yml` to push single-arch `linux/amd64` on `main` (or native `linux/arm64` if the NAS is ARM64) and reserve QEMU multi-arch for `v*` release tags.
   - *Immediate impact:* Cuts `shelfarr`'s hosted Actions burn by **~70–85% immediately**.
2. **Onboard `shelfarr` into TSF (`.tsf.toml`) and retire `shelfarr/.github/workflows/ci.yml`:**
   - Move `cargo fmt --check`, `cargo clippy`, `cargo test`, `npm run typecheck && npm run build`, `node --test`, `python3 -m unittest`, Playwright E2E, and container verification into `shelfarr/.tsf.toml` running on OrbStack (`linux-heavy`).
   - Protect `shelfarr` `main` via `tsf ctl project onboard` (`tsf-default-branch` requiring `tsf/check` + `tsf/automated-review`), then disable `shelfarr/.github/workflows/ci.yml`.
   - *Immediate impact:* **0 GitHub Actions minutes** for `shelfarr` PRs and merges.
3. **Stop the daily failure leak in `skills/.github/workflows/update-submodules.yml`:**
   - Disable the failing daily cron schedule (or run it locally via a lightweight `launchd` timer / TSF schedule).

### Phase 2: Consolidate Private CI onto TSF-Native Checks (Next 1–2 Weeks, `$0` Extra Cost)
4. **Retire redundant per-repo self-hosted Actions CI on TSF-enrolled private repos:**
   - Audit `audiobookshelf-ios/.github/workflows/ci.yml` vs. `audiobookshelf-ios/.tsf.toml`: once `tsf/check` covers every check currently in `ci.yml` (adding iPad/Duo smoke tests to `.tsf.toml` if still desired), remove the per-repo `[self-hosted, xcode-27-local]` Actions runner dependency for PR CI so all Mac Studio Tart VM slots are scheduled solely by TSF's Temporal capacity coordinator.
   - *(Optional tiny TSF enhancement)* Add a per-project flag or flip `publish_github_check: true` in `crates/tsf-workflows/src/scheduled.rs:358` so `PostMergeBaseCheck` also publishes a visible `tsf/check` Check Run on `main` commits.
5. **Keep public repos untouched on free GitHub-hosted runners:**
   - Leave `temporal-sdk-zig`, `SpokenShelf`, `IronPath`, and `example-site.dev` on standard GitHub-hosted runners (`$0`, unlimited, zero fork-PR security risk).

### Phase 3: Pick One Shared Local Runner Layer for Non-TSF CD / Release Pipelines (Optional — Only If Needed)
Once `shelfarr` CI and QEMU-on-every-push are fixed, your remaining private Actions usage (`nas-management` deploys, `audiobookshelf-ios/release.yml`, occasional `shelfarr` tag releases) will easily fit well under Pro's 3,000 free monthly minutes (~<150 min/month). If you later add more private homelab/CD repos and want **one shared local runner across all repos without per-repo registration**:
- **Best zero-migration choice (keep `mikeacjones` personal account):** Install **Buildkite Free** (`$0/mo`, up to 10 concurrent self-hosted agents on Mac Studio, native GitHub App Check Runs, outbound HTTPS polling, zero repo transfers, zero `$0.002/min` fee exposure) for Docker/GHCR CD & homelab release pipelines.
- **Best native GitHub Actions YAML choice:** Create a 1-seat **GitHub Team Organization** (`$4/user/month`; swap personal Pro → Free for `$0` net increase), transfer private factory/homelab repos into it, register an org-scoped `[github.apps.<org>]` App in `host.toml`, and attach one private-only Custom Runner Group running ephemeral JIT OrbStack runners.
- **Best long-term zero-third-party choice:** Extend TSF's trusted-host release pattern (`ADR-0015`) with a small `trusted-docker-release` activity that runs native Apple Silicon + Rosetta 2 `docker buildx build --push` to `ghcr.io` on tag/operator approval — keeping 100% of CI and CD inside TSF.

---

## 6. Sources Index

### Primary External Documentation (All Verified HTTP 200 on 2026-12-20)

| ID | Publisher | Canonical Primary-Source URL | Access Date | Key Facts Verified |
| :--- | :--- | :--- | :--- | :--- |
| **[S1]** | GitHub Docs | `https://docs.github.com/en/billing/concepts/product-billing/github-actions` | 2026-12-20 | Plan compute credits (`$12` Free / `$18` Pro & Team / `$300` Enterprise), standard hosted runner per-minute rates (`$0.006/min` 2-core Linux, `$0.062/min` macOS), free public repos, whole-minute rounding, `$0` self-hosted runners. |
| **[S2]** | GitHub Docs | `https://docs.github.com/en/get-started/learning-about-github/githubs-plans` | 2026-12-20 | GitHub Free, Pro, Free for Organizations, Team, and Enterprise plan comparison and included Actions allowances. |
| **[S3]** | GitHub Docs | `https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets` | 2026-12-20 | Rulesets availability: public repos only on Free / Free for Organizations; public + private repos require Pro, Team, or Enterprise; org-level rulesets & push rulesets require Team/Enterprise. |
| **[S4]** | GitHub Docs | `https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets` | 2026-12-20 | `required_status_checks` parameters (`context` + optional `integration_id` pinning checks to a specific GitHub App to prevent spoofing). |
| **[S5]** | GitHub Docs | `https://docs.github.com/en/actions/reference/runners/github-hosted-runners` | 2026-12-20 | Standard GitHub-hosted runners including 4-vCPU `ubuntu-24.04-arm` are free for public repositories. |
| **[S6]** | GitHub Docs | `https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/add-runners` | 2026-12-20 | Self-hosted runner registration scopes (repository-level on personal accounts; organization-level on orgs). |
| **[S7]** | GitHub Docs | `https://docs.github.com/en/actions/how-tos/manage-runners/self-hosted-runners/manage-access` | 2026-12-20 | Default runner group on Free Orgs vs. Custom Runner Groups (private-repo-only restrictions, per-repo allowlists) on Team & Enterprise. |
| **[S8]** | GitHub Docs | `https://docs.github.com/en/actions/concepts/runners/self-hosted-runners` | 2026-12-20 | Self-hosted runner security warning against public repositories and fork pull requests; `$0` compute fee. |
| **[S9]** | GitHub Changelog / Resources | `https://blog.github.com/changelog/2025-12-16-coming-soon-simpler-pricing-and-a-better-experience-for-github-actions/`<br>`https://github.com/resources/insights/2026-pricing-changes-for-github-actions` | 2026-12-20 | Dec 16, 2025 announcement of Jan 1, 2026 hosted-runner price cuts and planned `$0.002/min` self-hosted platform fee, followed by GitHub's official postponement of the self-hosted runner billing change. |
| **[S10]** | GitHub REST API Docs | `https://docs.github.com/en/rest/checks/runs` | 2026-12-20 | `POST /repos/{owner}/{repo}/check-runs` requires a GitHub App with `checks: write` (unavailable to OAuth apps/PATs). |
| **[S11]** | GitHub Docs | `https://docs.github.com/en/repositories/creating-and-managing-repositories/transferring-a-repository` | 2026-12-20 | Repo transfer behavior: automatic HTTP/Git redirects, preserved commit/contribution history, repo webhooks/rulesets move, org-level rulesets & org-scoped Apps do not transfer automatically. |
| **[S12]** | GitHub Docs | `https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/enabling-features-for-your-repository/managing-github-actions-settings-for-a-repository` | 2026-12-20 | Fork PR workflow approval settings and explicit security warning for self-hosted runners. |
| **[S13]** | GitHub REST API Docs | `https://docs.github.com/en/rest/actions/self-hosted-runners` | 2026-12-20 | Ephemeral Just-In-Time runner configuration endpoints (`POST /orgs/{org}/actions/runners/generate-jitconfig` and repo-level equivalent). |
| **[S14]** | GitHub Pricing | `https://github.com/pricing` | 2026-12-20 | GitHub Team `$4/user/month`, 3,000 Actions minutes/month, Repository Rulesets. |
| **[S15]** | GitHub REST API Docs | `https://docs.github.com/en/rest/issues/sub-issues`<br>`https://docs.github.com/en/rest/issues/issue-dependencies` | 2026-12-20 | Native GitHub Sub-issues and `blocked_by`/`blocking` issue dependency endpoints used by TSF. |
| **[S16]** | GitHub REST API Docs | `https://docs.github.com/en/rest/repos/rules` | 2026-12-20 | Repository Rulesets REST API used by `gh_rulesets.rs`. |
| **[S17]** | Woodpecker CI Docs | `https://woodpecker-ci.org/docs/administration/configuration/forges/github` | 2026-12-20 | Woodpecker CI GitHub OAuth App integration, Commit Status API reporting, Apache-2.0 open-source architecture. |
| **[S18]** | Woodpecker CI Docs | `https://woodpecker-ci.org/docs/administration/configuration/backends/docker` | 2026-12-20 | Woodpecker Docker backend via `/var/run/docker.sock` (OrbStack-compatible). |
| **[S19]** | Woodpecker CI Docs | `https://woodpecker-ci.org/docs/administration/configuration/backends/local` | 2026-12-20 | Woodpecker macOS `local` backend executes directly in host shell with zero container isolation (explicit security warning). |
| **[S20]** | Buildkite Pricing | `https://buildkite.com/pricing/` | 2026-12-20 | Free Plan (`$0/mo`, up to 5 users, 10 concurrent self-hosted agents/jobs, unlimited self-hosted minutes, 2,000 hosted Linux vCPU-min/mo, 30-day retention); Pro Plan (`$30/active user/mo`). |
| **[S21]** | Buildkite Docs | `https://buildkite.com/docs/pipelines/source-control/github` | 2026-12-20 | Buildkite GitHub App integration, Check Runs & Commit Statuses, GitHub App short-lived token checkout, self-hosted agent queues. |
| **[S22]** | Forgejo Docs | `https://forgejo.org/docs/latest/admin/actions/` | 2026-12-20 | Forgejo Actions administration and global/instance, org, user, and repo runner scopes. |
| **[S23]** | Forgejo Docs | `https://forgejo.org/docs/latest/user/actions/overview/` | 2026-12-20 | Forgejo Actions user overview and GitHub Actions workflow compatibility. |
| **[S24]** | Forgejo Docs | `https://forgejo.org/docs/latest/user/actions/security/` | 2026-12-20 | Forgejo Actions security model, `host` executor non-isolation warning, unprotected-branch workflow execution caveat, global runner risks. |
| **[S25]** | Forgejo Docs | `https://forgejo.org/docs/latest/user/repo-mirror/` | 2026-12-20 | Forgejo push mirroring with branch filters to external forges (e.g., GitHub). |
| **[S26]** | GitLab Docs | `https://docs.gitlab.com/install/requirements/` | 2026-12-20 | Self-managed GitLab hardware requirements: 8 GiB RAM minimum, 16 GiB RAM / 8 vCPU recommended for single-node installations. |
| **[S27]** | GitLab Docs | `https://docs.gitlab.com/user/project/issues/related_issues/` | 2026-12-20 | GitLab Free/CE only supports `"relates to"` issue links; `"blocks"` and `"is blocked by"` dependency links require GitLab Premium/Ultimate. |
| **[S28]** | Gitea Docs | `https://docs.gitea.com/runner/` | 2026-12-20 | Gitea Actions `act_runner` documentation and runner scopes (instance, organization, repository). |
| **[S29]** | GitLab Docs | `https://docs.gitlab.com/runner/executors/` | 2026-12-20 | GitLab Runner executors (Docker, macOS/shell/instance). |

### Local Repository Primary Sources Audited
- `docs/adr/0004-github-tracker-app-identity-and-lan-ingress.md`
- `docs/adr/0005-two-tier-local-runners-and-orchestrator-ci.md`
- `docs/adr/0011-project-registry-host-mcp-broker-and-immutable-repo-onboarding.md`
- `docs/adr/0013-per-workitem-verification-contracts-and-base-anchored-brakes.md`
- `docs/adr/0015-trusted-host-release-signing-and-human-release-authority.md`
- `docs/adr/0016-upstream-watchers-durable-publication-and-intake-authority.md`
- `docs/adr/0019-feature-involvement-cross-model-decision-arbitration-and-merge-independence.md`
- `crates/tsf-policy/src/rulesets.rs` (lines 12–252)
- `crates/tsf-policy/src/webhook.rs` (lines 500–1200)
- `crates/tsf-adapters/src/github.rs` (lines 1–180, 390–418, 710–734, 877, 2185)
- `crates/tsf-adapters/src/gh_rulesets.rs` (lines 1–420)
- `crates/tsf-adapters/src/github_subissues.rs` (lines 1–329)
- `crates/tsf-adapters/src/github_automerge.rs` (lines 1–164)
- `crates/tsf-adapters/src/github_review.rs` (lines 1–6, 420)
- `crates/tsf-adapters/src/github_rework.rs` (lines 1–14, 135)
- `crates/tsf-adapters/src/gh_operator.rs` (lines 202–710)
- `crates/tsf-adapters/src/pr_inspect.rs` (lines 64, 349–357)
- `crates/tsf-activities/src/check.rs` (lines 1–1965)
- `crates/tsf-activities/src/webhook.rs` (lines 439–490, 727–820)
- `crates/tsf-activities/src/{inception,public_release,decompose}.rs`
- `crates/tsf-workflows/src/workitem/check.rs` (lines 157–273)
- `crates/tsf-workflows/src/scheduled.rs` (lines 221–360)
- Sibling repos inspected read-only: `/Users/operator/Source/shelfarr/.github/workflows/{ci,release}.yml`, `/Users/operator/Source/audiobookshelf-ios/{.tsf.toml,.github/workflows/{ci,release}.yml}`, `/Users/operator/Source/temporal-sdk-zig/.github/workflows/{ci,samples,release}.yml`, `/Users/operator/Source/temporal-sdk-zig-main/.tsf.toml`, `/Users/operator/Source/tsf-console/Sources/TSFConsole{Mac,Core}/`
