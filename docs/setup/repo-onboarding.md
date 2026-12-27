# Repository Onboarding

Onboarding connects a GitHub (or Forgejo) repository to your running `tsf` host. Configuration is split across two strict ownership boundaries:

- **Repository-owned (`.tsf.toml`)**: What commands to run (`[[checks]]`), which runner pool and caches to use, git branch/merge settings, and adversarial test globs.
- **Host-owned (`projects.toml`)**: Whether the project is enabled, concurrency caps, autonomy mode (`human_merge` vs. `autonomous_squash`), and schedule limits.

```mermaid
flowchart LR
    INS["1. Inspect Repo\n(Build & Test Cmds)"] --> CFG["2. Author .tsf.toml"]
    CFG --> VAL["3. Validate Schema\n(tsf ctl validate-config)"]
    VAL --> MERGE["4. Merge .tsf.toml\nto Default Branch"]
    MERGE --> DRY["5. Dry-Run Onboard\n(--dry-run)"]
    DRY --> ENROLL["6. Enroll in projects.toml\n(human_merge)"]
    ENROLL --> FIRST(["7. Label First Issue\ntsf:ready"])

    classDef temporal fill:#1e1b4b,stroke:#818cf8,color:#f8fafc,stroke-width:2px
    classDef gate fill:#172554,stroke:#60a5fa,color:#f8fafc,stroke-width:1.5px
    classDef done fill:#064e3b,stroke:#34d399,color:#ecfdf5,stroke-width:2px

    class INS,CFG,MERGE,ENROLL temporal
    class VAL,DRY gate
    class FIRST done
```

---

## 1. Add `.tsf.toml` to the Repository

Create `.tsf.toml` at the root of the target repository. Here is a minimal, schema-valid example (adjust `pool`, `caches`, and `[[checks]]` for your stack):

```toml
version = 1

[runner]
pool = "linux-standard"          # linux-standard | linux-heavy | macos-xcode
timeout_minutes = 30             # host hard ceiling: 40
caches = ["cargo"]               # cargo | sccache | zig | gomod | pnpm | npm | uv | swiftpm | bundler

[git]
base_branch = "main"
branch_prefix = ""               # "" for clean descriptive branches (e.g. fix-foo-bar)
merge_method = "merge"           # merge | squash

[[checks]]
name = "format"
tier = "hermetic"
cmd = "cargo fmt --check"

[[checks]]
name = "test"
tier = "host"
cmd = "cargo test --workspace"

[triage]
flaky_reruns = 1

[adversarial]
enabled = true
test_globs = ["**/tests/**", "**/*_test.*"]
allow_untested_globs = ["README.md", "docs/**", ".github/**", ".tsf.toml"]
probe = "always"
```

You can inspect the full JSON Schema at any time:

```bash
tsf ctl schema --target repo-config
```

Validate your `.tsf.toml` locally (`deny_unknown_fields` catches typos immediately):

```bash
tsf ctl validate-config --repo /path/to/repo/.tsf.toml
```

Commit and merge `.tsf.toml` onto the repository's default branch before enrolling.

---

## 2. Dry-Run and Enroll the Project

Always preview onboarding with `--dry-run` first:

```bash
tsf ctl project onboard --primary <owner>/<repo> --dry-run
```

When the plan looks right, run live onboarding (warms the bare git mirror, reconciles repository rulesets, and registers the project in `projects.toml` starting safely in `human_merge` mode):

```bash
tsf ctl project onboard --primary <owner>/<repo>
```

Verify the project is registered and enabled:

```bash
tsf ctl project list
```

---

## 3. Run Your First Ticket

1. Open (or pick) a well-scoped issue in `<owner>/<repo>` with clear acceptance criteria.
2. Apply the `tsf:ready` label.
3. Watch progress from your terminal:
   ```bash
   tsf ctl runs list
   temporal workflow list --address 127.0.0.1:7333 --namespace factory --query 'ExecutionStatus="Running"'
   ```

TSF will:
- Open a **Draft PR** with SSH-signed commits under your Git identity,
- Run `tsf/check`, Stage-1 & Stage-2 `tsf/adversarial-verify`, `tsf/automated-review`, and a simplify pass,
- Wait for all external GitHub Actions CI checks to turn green, and
- Convert the PR from **Draft** to **Ready for review** and request your review.

---

## 4. Pausing, Resuming, and Graduating Autonomy

```bash
# Pause a project (holds queued leases in CapacityCoordinatorWorkflow and pauses schedules)
tsf ctl project pause <project-id>

# Resume work
tsf ctl project resume <project-id>

# Check readiness criteria before enabling autonomous merging
tsf ctl project readiness <project-id>
```

For multi-repository projects (`--companion`, `--public-release`) or advanced flags, run `tsf ctl project onboard --help`.
