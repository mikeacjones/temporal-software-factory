//! Phase 4 / P4E (`#132`) — Fail-Closed CI Workflow Inspector & Pure Deterministic
//! CI Migration Planner Golden Fixture Suite (Spec §4.1–§4.3, ADR-0022).
//!
//! Covers:
//! 1. Real `shelfarr` workflows (`ci.yml` + `release.yml`):
//!    - Without `TartLinuxRunner`: `rust-and-openapi` Migrated, `playwright-e2e` Migrated (with
//!      failure artifact parity `web/test-results/**`, `web/playwright-report/**`), `container`
//!      Blocked (missing `docker-build`/`docker-run`/`container-verify`), `release.yml` Retained
//!      + `ReleaseCostAdvisory` (`push:main`, `linux/amd64,linux/arm64`, 86m, `nas-management`).
//!    - With `TartLinuxRunner` + `container-verify` Check group: all 3 `ci.yml` jobs Migrated,
//!      `release.yml` still Retained + advisory-only, never targeted by `proposed_edits`.
//! 2. Real `audiobookshelf-ios` workflows (`ci.yml`, `release.yml`, `ui-full.yml`, `listing.yml`)
//!    with and without macOS/Xcode Execution platform.
//! 3. Pluggable `.forgejo/workflows/ci.yml` workflow inspection & planning.
//! 4. Fail-closed negative YAML tests: duplicate keys (top-level, nested, flow), anchors/aliases,
//!    merge keys (`<<:`), tabs in indentation, unclosed quotes/brackets, non-mapping root,
//!    unknown `needs:`, `needs:` cycles, path traversal, and unsafe retirement attempts.

use std::collections::{BTreeMap, BTreeSet};

use tsf_adapters::ci_workflow_parser::{
    CiWorkflowParseError, inspect_ci_workflow_blobs, parse_ci_workflow_blob,
    parse_ci_workflow_blob_for_base_branch,
};
use tsf_policy::capacity::CapacityGroupBudget;
use tsf_policy::ci_migration::{
    CiDisposition, CiMigrationOperatorAcknowledgments, CiMigrationPlan, CiMigrationPlanInput,
    CiMigrationValidationError, CiWorkflowEdit, CiWorkflowProviderKind, TriggerSelector,
    WorkflowDispatchDisposition, plan_ci_migration, validate_ci_migration_plan,
};
use tsf_policy::config::{HOST_MAX_TIMEOUT_MINUTES, RepoConfig};
use tsf_policy::execution_plan::{
    CapacityGroupId, PlatformId, RunnerCapability, RunnerIsolationProfile,
    RunnerPlatformDescriptor,
};
use tsf_policy::identity::VerificationTarget;

// ============================================================================
// Golden Real Workflow Fixtures (verbatim from shelfarr & audiobookshelf-ios)
// ============================================================================

const SHELFARR_CI_YML: &str = r#"name: CI

on:
  push:
    branches: [main]
  pull_request:
  workflow_dispatch:

concurrency:
  group: ci-${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: true

permissions:
  contents: read

jobs:
  rust-and-openapi:
    name: Rust Tests & OpenAPI Drift
    runs-on: ubuntu-latest
    env:
      CARGO_PROFILE_DEV_DEBUG: line-tables-only
      CARGO_PROFILE_TEST_DEBUG: line-tables-only
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Setup Node.js
        uses: actions/setup-node@v4
        with:
          node-version: 22
          cache: npm
          cache-dependency-path: web/package-lock.json

      - name: Setup Rust toolchain
        uses: dtolnay/rust-toolchain@stable
        with:
          components: rustfmt, clippy

      - name: Cache Cargo artifacts
        uses: Swatinem/rust-cache@v2

      - name: Build SPA assets for embedding and typecheck
        working-directory: web
        run: |
          npm ci
          npm run typecheck
          npm run build

      - name: Run frontend unit tests
        run: node --test web/tests/downloads.test.ts

      - name: Run abs_audible_match ownership helper unit tests
        run: python3 -m unittest discover -s scripts/abs_audible_match -v

      - name: Check Rust formatting
        run: cargo fmt --all -- --check

      - name: Run Clippy
        run: cargo clippy --workspace --all-targets -- -D warnings

      - name: Run Rust unit & integration tests (local mocks only)
        run: cargo test --workspace --locked

      - name: Check OpenAPI-to-TypeScript client drift
        run: ./scripts/check-openapi-drift.sh

  playwright-e2e:
    name: Playwright E2E
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Setup Node.js
        uses: actions/setup-node@v4
        with:
          node-version: 22
          cache: npm
          cache-dependency-path: web/package-lock.json

      - name: Setup Rust toolchain
        uses: dtolnay/rust-toolchain@stable

      - name: Cache Cargo artifacts
        uses: Swatinem/rust-cache@v2

      - name: Install web dependencies & build SPA
        working-directory: web
        run: |
          npm ci
          npm run build

      - name: Build shelfarr binary with embedded SPA
        run: cargo build --locked --bin shelfarr

      - name: Install Playwright Chromium
        working-directory: web
        run: npx playwright install --with-deps chromium

      - name: Run Playwright E2E suite (local mocks only)
        working-directory: web
        run: npm run test:e2e

      - name: Upload Playwright failure artifacts
        if: failure()
        uses: actions/upload-artifact@v4
        with:
          name: playwright-failure-artifacts
          path: |
            web/test-results/
            web/playwright-report/
          if-no-files-found: ignore

  container:
    name: Container Build & Verification
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Docker Buildx
        uses: docker/setup-buildx-action@v3

      - name: Build container image
        uses: docker/build-push-action@v6
        with:
          context: .
          load: true
          tags: shelfarr:ci
          cache-from: type=gha
          cache-to: type=gha,mode=max

      - name: Run automated container verification
        run: ./scripts/verify-container.sh shelfarr:ci
"#;

const SHELFARR_RELEASE_YML: &str = r#"name: Release

on:
  push:
    branches: [main]
    tags: ["v*"]
  workflow_dispatch:
    inputs:
      deploy:
        description: "Dispatch nas-management deploy.yml for media-stack after pushing image"
        required: false
        default: true
        type: boolean

concurrency:
  group: release-${{ github.ref }}
  cancel-in-progress: false

permissions:
  contents: read
  packages: write

jobs:
  publish:
    name: Build & Push Private GHCR Image
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up QEMU for multi-arch builds
        uses: docker/setup-qemu-action@v3

      - name: Set up Docker Buildx
        uses: docker/setup-buildx-action@v3

      - name: Log in to GitHub Container Registry
        uses: docker/login-action@v3
        with:
          registry: ghcr.io
          username: ${{ github.actor }}
          password: ${{ secrets.GITHUB_TOKEN }}

      - name: Extract Docker metadata
        id: meta
        uses: docker/metadata-action@v5
        with:
          images: ghcr.io/${{ github.repository }}
          tags: |
            type=semver,pattern={{version}}
            type=semver,pattern={{major}}.{{minor}}
            type=raw,value=latest,enable={{is_default_branch}}
            type=sha,prefix=sha-

      - name: Build and push multi-arch image
        uses: docker/build-push-action@v6
        with:
          context: .
          platforms: linux/amd64,linux/arm64
          push: true
          tags: ${{ steps.meta.outputs.tags }}
          labels: ${{ steps.meta.outputs.labels }}
          cache-from: type=gha
          cache-to: type=gha,mode=max

  deploy:
    name: Dispatch nas-management media-stack deploy
    needs: publish
    if: ${{ github.event_name != 'workflow_dispatch' || inputs.deploy }}
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - name: Dispatch deploy.yml in nas-management
        env:
          DISPATCH_TOKEN: ${{ secrets.NAS_MANAGEMENT_DISPATCH_TOKEN }}
          NAS_MANAGEMENT_REPO: ${{ vars.NAS_MANAGEMENT_REPO || format('{0}/nas-management', github.repository_owner) }}
          NAS_MANAGEMENT_REF: ${{ vars.NAS_MANAGEMENT_REF || 'main' }}
        run: |
          if [[ -z "${DISPATCH_TOKEN}" ]]; then
            echo "::warning::NAS_MANAGEMENT_DISPATCH_TOKEN secret is not configured; skipping deploy.yml dispatch for ${NAS_MANAGEMENT_REPO} (stack=media-stack)."
            exit 0
          fi

          curl -fsSL -X POST \
            -H "Accept: application/vnd.github+json" \
            -H "Authorization: Bearer ${DISPATCH_TOKEN}" \
            -H "X-GitHub-Api-Version: 2022-11-28" \
            "https://api.github.com/repos/${NAS_MANAGEMENT_REPO}/actions/workflows/deploy.yml/dispatches" \
            -d "{\"ref\":\"${NAS_MANAGEMENT_REF}\",\"inputs\":{\"stack\":\"media-stack\"}}"

          echo "Dispatched deploy.yml on ${NAS_MANAGEMENT_REPO}@${NAS_MANAGEMENT_REF} for stack=media-stack."
"#;

const ABS_IOS_CI_YML: &str = r#"# Named "Tests" so branch protection and the README keep referring to the
# same check it replaced (.github/workflows/tests.yml).
name: Tests

on:
  pull_request:
  push:
    branches: [main]

concurrency:
  group: tests-${{ github.ref }}
  cancel-in-progress: true

permissions:
  contents: read

jobs:
  test:
    runs-on: [self-hosted, xcode-27-local]
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@v4

      - name: Show Xcode version
        run: xcodebuild -version

      - name: Check the project matches project.yml
        run: |
          command -v xcodegen >/dev/null || brew install xcodegen
          xcodegen generate

      - name: Create this run's simulators
        run: |
          scripts/ephemeral_sim.sh sweep
          for udid in "$watch" "$phone"; do xcrun simctl boot "$udid"; done

      - name: Unit tests
        run: |
          xcodebuild -project SpokenShelf.xcodeproj \
            -scheme SpokenShelf \
            -destination "platform=iOS Simulator,id=$PHONE_UDID" \
            test-without-building

      - name: Upload test results
        if: failure()
        uses: actions/upload-artifact@v4
        with:
          name: test-results
          path: ${{ runner.temp }}/*.xcresult
          retention-days: 7
"#;

const ABS_IOS_RELEASE_YML: &str = r#"name: Release

on:
  push:
    tags:
      - "v[0-9]+.[0-9]+.[0-9]+"
  workflow_dispatch:
    inputs:
      bump:
        description: "Version part to increase (ignored when a version is given)"
        type: choice
        options: [patch, minor, major]
        default: patch
      dry_run:
        description: "Only compute and report the version; do not tag or publish"
        type: boolean
        default: false

concurrency:
  group: release
  cancel-in-progress: false

permissions:
  contents: read

jobs:
  version:
    name: Choose the version
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions:
      contents: write
    outputs:
      version: ${{ steps.pick.outputs.version }}
      tag: ${{ steps.pick.outputs.tag }}
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - name: Create the tag
        run: git tag "$TAG" && git push origin "$TAG"

  publish:
    name: Publish the GitHub release
    needs: version
    if: ${{ !(github.event_name == 'workflow_dispatch' && inputs.dry_run) }}
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - name: Create the release
        env:
          GH_TOKEN: ${{ github.token }}
          TAG: ${{ needs.version.outputs.tag }}
        run: |
          gh release create "$TAG" --verify-tag --title "$TAG" --generate-notes
"#;

const ABS_IOS_UI_FULL_YML: &str = r#"name: Full UI tests

on:
  workflow_dispatch:
    inputs:
      suite:
        description: "Which tests to run"
        type: choice
        options: [DemoUITests, AppearanceUITests, AccessibilityAuditTests, LoginUITests, WatchFromPhoneUITests, all]
        default: DemoUITests
      device:
        description: "Which simulators to run them on"
        type: choice
        options: [iPhone 17, iPad Pro 11-inch (M5), iPhone Duo (unfolded), all]
        default: all

concurrency:
  group: ui-full-${{ github.ref }}
  cancel-in-progress: true

permissions:
  contents: read

jobs:
  ui:
    runs-on: [self-hosted, xcode-27-local]
    timeout-minutes: 60
    env:
      SUITE: ${{ inputs.suite }}
      DEVICE: ${{ inputs.device }}
    steps:
      - uses: actions/checkout@v4
      - name: Run the UI tests
        run: |
          xcrun simctl bootstatus "$udid" -b >/dev/null
          xcodebuild -project SpokenShelf.xcodeproj -scheme SpokenShelfUITests test-without-building
      - name: Upload test results
        if: failure()
        uses: actions/upload-artifact@v4
        with:
          name: ui-test-results
          path: ${{ runner.temp }}/*.xcresult
          retention-days: 7
"#;

const ABS_IOS_LISTING_YML: &str = r#"name: App Store listing

on:
  pull_request:
    paths:
      - "fastlane/**"
      - "Gemfile"
      - "Gemfile.lock"
      - ".github/workflows/listing.yml"
  workflow_dispatch:
    inputs:
      skip_screenshots:
        description: "Leave the screenshots in App Store Connect unchanged"
        type: boolean
        default: false

permissions:
  contents: read

jobs:
  check:
    name: check_metadata
    runs-on: [self-hosted, xcode-27-local]
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v4
      - run: bundle exec fastlane ios check_metadata

  upload:
    name: Upload listing to App Store Connect
    if: github.event_name == 'workflow_dispatch'
    needs: check
    runs-on: [self-hosted, xcode-27-local]
    timeout-minutes: 30
    environment: app-store
    concurrency:
      group: app-store-listing
      cancel-in-progress: false
    steps:
      - uses: actions/checkout@v4
      - name: Write the API key
        env:
          ASC_API_KEY_JSON: ${{ secrets.ASC_API_KEY_JSON }}
        run: printf '%s' "$ASC_API_KEY_JSON" > "$RUNNER_TEMP/asc_key.json"
      - name: Upload metadata
        env:
          DELIVER_DEMO_USER: ${{ secrets.DELIVER_DEMO_USER }}
          DELIVER_DEMO_PASSWORD: ${{ secrets.DELIVER_DEMO_PASSWORD }}
        run: bundle exec fastlane ios metadata
"#;

const SHELFARR_TSF_TOML_EARLY: &str = r#"version = 2

[runner]
os = "linux"
resources = "heavy"
requires = ["rust", "python3", "node22"]
timeout_minutes = 35
caches = ["cargo", "npm"]

[[check_groups]]
name = "rust-and-web"
os = "linux"
resources = "heavy"
requires = ["rust", "python3", "node22"]
checks = [
  { name = "web-build", tier = "hermetic", cmd = "export CARGO_PROFILE_DEV_DEBUG=line-tables-only CARGO_PROFILE_TEST_DEBUG=line-tables-only && cd web && npm ci && npm run typecheck && npm run build" },
  { name = "web-unit", tier = "hermetic", cmd = "export CARGO_PROFILE_DEV_DEBUG=line-tables-only CARGO_PROFILE_TEST_DEBUG=line-tables-only && node --test web/tests/downloads.test.ts" },
  { name = "py-unit", tier = "hermetic", cmd = "export CARGO_PROFILE_DEV_DEBUG=line-tables-only CARGO_PROFILE_TEST_DEBUG=line-tables-only && python3 -m unittest discover -s scripts/abs_audible_match -v" },
  { name = "rust-checks", tier = "hermetic", cmd = "export CARGO_PROFILE_DEV_DEBUG=line-tables-only CARGO_PROFILE_TEST_DEBUG=line-tables-only && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --locked" },
  { name = "openapi-drift", tier = "hermetic", cmd = "export CARGO_PROFILE_DEV_DEBUG=line-tables-only CARGO_PROFILE_TEST_DEBUG=line-tables-only && ./scripts/check-openapi-drift.sh" },
]

[[check_groups]]
name = "playwright-e2e"
os = "linux"
resources = "heavy"
requires = ["rust", "node22", "playwright-chromium"]
checks = [
  { name = "e2e", tier = "host", cmd = "cd web && npm ci && npm run build && cd .. && cargo build --locked --bin shelfarr && cd web && npm run test:e2e" },
]
artifacts_on_failure = ["web/test-results/**", "web/playwright-report/**"]
"#;

const SHELFARR_TSF_TOML_FULL: &str = r#"version = 2

[runner]
os = "linux"
resources = "heavy"
requires = ["rust", "python3", "node22"]
timeout_minutes = 35
caches = ["cargo", "npm"]

[[check_groups]]
name = "rust-and-web"
os = "linux"
resources = "heavy"
requires = ["rust", "python3", "node22"]
checks = [
  { name = "web-build", tier = "hermetic", cmd = "export CARGO_PROFILE_DEV_DEBUG=line-tables-only CARGO_PROFILE_TEST_DEBUG=line-tables-only && cd web && npm ci && npm run typecheck && npm run build" },
  { name = "web-unit", tier = "hermetic", cmd = "export CARGO_PROFILE_DEV_DEBUG=line-tables-only CARGO_PROFILE_TEST_DEBUG=line-tables-only && node --test web/tests/downloads.test.ts" },
  { name = "py-unit", tier = "hermetic", cmd = "export CARGO_PROFILE_DEV_DEBUG=line-tables-only CARGO_PROFILE_TEST_DEBUG=line-tables-only && python3 -m unittest discover -s scripts/abs_audible_match -v" },
  { name = "rust-checks", tier = "hermetic", cmd = "export CARGO_PROFILE_DEV_DEBUG=line-tables-only CARGO_PROFILE_TEST_DEBUG=line-tables-only && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --locked" },
  { name = "openapi-drift", tier = "hermetic", cmd = "export CARGO_PROFILE_DEV_DEBUG=line-tables-only CARGO_PROFILE_TEST_DEBUG=line-tables-only && ./scripts/check-openapi-drift.sh" },
]

[[check_groups]]
name = "playwright-e2e"
os = "linux"
resources = "heavy"
requires = ["rust", "node22", "playwright-chromium"]
checks = [
  { name = "e2e", tier = "host", cmd = "cd web && npm ci && npm run build && cd .. && cargo build --locked --bin shelfarr && cd web && npm run test:e2e" },
]
artifacts_on_failure = ["web/test-results/**", "web/playwright-report/**"]

[[check_groups]]
name = "container-verify"
os = "linux"
resources = "heavy"
requires = ["docker-build", "docker-run", "container-verify"]
checks = [
  { name = "docker-verify", tier = "host", cmd = "docker buildx build --load -t shelfarr:ci . && ./scripts/verify-container.sh shelfarr:ci" },
]
"#;

const ABS_IOS_TSF_TOML: &str = r#"version = 2

[runner]
os = "macos"
arch = "arm64"
resources = "macos_slot"
requires = ["macos", "xcode", "ios-simulator"]
timeout_minutes = 30
caches = ["swiftpm"]

[[check_groups]]
name = "ios-smoke"
os = "macos"
arch = "arm64"
resources = "macos_slot"
requires = ["macos", "xcode", "ios-simulator"]
checks = [
  { name = "xcodegen-check", tier = "hermetic", cmd = "xcodegen generate" },
  { name = "ios-unit-and-smoke", tier = "simulator", cmd = "xcrun simctl list && xcodebuild -project SpokenShelf.xcodeproj -scheme SpokenShelf -destination \"platform=iOS Simulator,name=iPhone 16\" -resultBundlePath \"build/unit.xcresult\" test-without-building" },
]
artifacts_on_failure = ["build/unit.xcresult/**"]
"#;

fn platform(
    id: &str,
    adapter: &str,
    group: &str,
    os: &str,
    arch: &str,
    isolation: RunnerIsolationProfile,
    caps: &[&str],
) -> RunnerPlatformDescriptor {
    RunnerPlatformDescriptor {
        id: PlatformId::new(id).unwrap(),
        adapter: adapter.to_string(),
        capacity_group: CapacityGroupId::new(group).unwrap(),
        os: os.to_string(),
        arch: arch.to_string(),
        isolation,
        capabilities: caps.iter().map(|c| RunnerCapability((*c).to_string())).collect(),
        platform_revision: format!("rev-{id}"),
        image_revision: format!("sha256:0000{id}"),
        verified: true,
    }
}

fn host_platforms_without_tart_linux() -> Vec<RunnerPlatformDescriptor> {
    vec![
        platform(
            "studio-linux-base",
            "docker",
            "studio-linux",
            "linux",
            "arm64",
            RunnerIsolationProfile::ContainerEgressGuarded,
            &["linux", "arm64", "rust", "rust-stable", "zig", "python3"],
        ),
        platform(
            "studio-linux-web",
            "docker",
            "studio-linux",
            "linux",
            "arm64",
            RunnerIsolationProfile::ContainerEgressGuarded,
            &[
                "linux",
                "arm64",
                "rust",
                "rust-stable",
                "zig",
                "python3",
                "node22",
                "playwright-chromium",
            ],
        ),
    ]
}

fn host_platforms_with_tart_linux_and_macos() -> Vec<RunnerPlatformDescriptor> {
    let mut plats = host_platforms_without_tart_linux();
    plats.push(platform(
        "studio-linux-container-vm",
        "tart_linux",
        "studio-linux-vm",
        "linux",
        "arm64",
        RunnerIsolationProfile::DisposableVmSoftnet,
        &[
            "linux",
            "arm64",
            "docker-build",
            "docker-run",
            "container-verify",
        ],
    ));
    plats.push(platform(
        "studio-macos-xcode",
        "tart_macos",
        "studio-macos",
        "macos",
        "arm64",
        RunnerIsolationProfile::DisposableVmSoftnet,
        &["macos", "arm64", "xcode", "ios-simulator"],
    ));
    plats
}

fn default_capacity_groups() -> BTreeMap<String, CapacityGroupBudget> {
    BTreeMap::from([
        (
            "studio-linux".to_string(),
            CapacityGroupBudget {
                memory_mib: 48 * 1024,
                max_concurrent_runs: 6,
                is_macos_guest: false,
            },
        ),
        (
            "studio-linux-vm".to_string(),
            CapacityGroupBudget {
                memory_mib: 32 * 1024,
                max_concurrent_runs: 2,
                is_macos_guest: false,
            },
        ),
        (
            "studio-macos".to_string(),
            CapacityGroupBudget {
                memory_mib: 48 * 1024,
                max_concurrent_runs: 2,
                is_macos_guest: true,
            },
        ),
    ])
}

fn cov_by_key(plan: &CiMigrationPlan) -> BTreeMap<(&str, &str), &tsf_policy::ci_migration::CiCoverageEntry> {
    plan.coverage_entries
        .iter()
        .map(|c| ((c.workflow_path.as_str(), c.job_id.as_str()), c))
        .collect()
}

// ============================================================================
// 1. Real `shelfarr` Golden Tests (Early Partial Migration & Full Migration)
// ============================================================================

#[test]
fn shelfarr_without_tart_linux_classifies_all_jobs_and_emits_release_advisory() {
    let workflows = inspect_ci_workflow_blobs(&[
        (".github/workflows/ci.yml".into(), SHELFARR_CI_YML.as_bytes().to_vec()),
        (".github/workflows/release.yml".into(), SHELFARR_RELEASE_YML.as_bytes().to_vec()),
    ])
    .expect("parse real shelfarr workflows");

    assert_eq!(workflows.len(), 2);
    let ci = &workflows[0];
    assert_eq!(ci.provider, CiWorkflowProviderKind::GitHubActions);
    assert!(!ci.inventory.is_release_workflow);
    assert_eq!(
        ci.inventory.jobs,
        vec!["rust-and-openapi", "playwright-e2e", "container"]
    );
    assert_eq!(
        ci.inventory.checkout_target.get("rust-and-openapi"),
        Some(&VerificationTarget::ProposedMerge)
    );
    assert_eq!(
        ci.inventory.artifact_steps.get("playwright-e2e"),
        Some(&vec![
            "web/test-results/**".to_string(),
            "web/playwright-report/**".to_string(),
        ])
    );

    let rel = &workflows[1];
    assert!(rel.inventory.is_release_workflow);
    assert_eq!(rel.inventory.jobs, vec!["publish", "deploy"]);
    assert_eq!(
        rel.inventory.needs_edges.get("deploy"),
        Some(&BTreeSet::from(["publish".to_string()]))
    );
    assert!(rel.inventory.secrets_referenced.contains("NAS_MANAGEMENT_DISPATCH_TOKEN"));

    let repo_config = RepoConfig::from_toml_str(SHELFARR_TSF_TOML_EARLY).unwrap();

    // P1-6: Without acknowledging `x86_64 -> arm64`, parity is NOT established so `rust-and-openapi`
    // and `playwright-e2e` MUST remain `Blocked` (NEVER `Migrated`!) AND `proposed_edits` stays empty.
    let unacked_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: workflows.clone(),
        repo_config: repo_config.clone(),
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments::default(),
        include_proposed_edits: true,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .expect("plan shelfarr early unacked");
    let unacked_cov = cov_by_key(&unacked_plan);
    assert_eq!(
        unacked_cov[&(".github/workflows/ci.yml", "rust-and-openapi")].disposition,
        CiDisposition::Blocked,
        "P1-6: unacknowledged x86_64 -> arm64 MUST remain Blocked, not Migrated"
    );
    assert!(
        unacked_cov[&(".github/workflows/ci.yml", "rust-and-openapi")]
            .blocking_reason
            .as_deref()
            .unwrap_or("")
            .contains("architecture parity change")
    );
    assert_eq!(
        unacked_cov[&(".github/workflows/ci.yml", "playwright-e2e")].disposition,
        CiDisposition::Blocked,
        "P1-6: unacknowledged x86_64 -> arm64 MUST remain Blocked, not Migrated"
    );
    assert!(unacked_plan.proposed_edits.is_empty());

    // Round-8 P1-8: Authentic two-directory `shelfarr` fixture (`web/test-results/` +
    // `web/playwright-report/`) is guaranteed starvation-free by the per-pattern bounded collector
    // (`16 / 2 = 8` guaranteed slots per pattern) and migrates cleanly!
    // P1-5: With arch + PR base-branch scope acked, WITHOUT workflow_dispatch_dispositions,
    // `rust-and-openapi` and `playwright-e2e` are Migrated, AND `proposed_edits` MUST STAY EMPTY
    // because `ci.yml` declares `workflow_dispatch` (cannot partially retire jobs from manual
    // dispatches without explicit workflow_dispatch disposition!).
    let no_wd_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: workflows.clone(),
        repo_config: repo_config.clone(),
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        include_proposed_edits: true,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .expect("plan shelfarr early without workflow_dispatch disposition");
    assert!(
        no_wd_plan.proposed_edits.is_empty(),
        "P1-5: partial RetireJob on workflow with workflow_dispatch MUST require explicit disposition"
    );

    // With explicit architecture + PR base-branch scope + workflow_dispatch disposition:
    let plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows,
        repo_config,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_pr_base_branch_scope: true,
            workflow_dispatch_dispositions: BTreeMap::from([(
                ".github/workflows/ci.yml".to_string(),
                WorkflowDispatchDisposition::RetainSeparateEntryPoint,
            )]),
            ..Default::default()
        },
        include_proposed_edits: true,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .expect("plan shelfarr early acked");
    validate_ci_migration_plan(&plan).expect("plan self-validates fail-closed");

    let cov = cov_by_key(&plan);
    let rust = cov[&(".github/workflows/ci.yml", "rust-and-openapi")];
    assert_eq!(rust.disposition, CiDisposition::Migrated);
    assert_eq!(rust.target_check_group.as_deref(), Some("rust-and-web"));
    assert_eq!(
        rust.target_platform_id.as_ref().map(PlatformId::as_str),
        Some("studio-linux-web")
    );
    assert_eq!(
        rust.target_image_revision.as_deref(),
        Some("sha256:0000studio-linux-web")
    );
    assert_eq!(rust.architecture_parity.source_arch, "x86_64");
    assert_eq!(rust.architecture_parity.target_arch, "arm64");
    assert!(rust.architecture_parity.operator_acknowledged);

    let pw = cov[&(".github/workflows/ci.yml", "playwright-e2e")];
    assert_eq!(pw.disposition, CiDisposition::Migrated);
    assert_eq!(pw.target_check_group.as_deref(), Some("playwright-e2e"));
    assert_eq!(
        pw.covered_artifacts,
        BTreeSet::from([
            "web/test-results/**".to_string(),
            "web/playwright-report/**".to_string(),
        ])
    );
    assert!(!pw.artifact_parity_notes.is_empty());

    let container = cov[&(".github/workflows/ci.yml", "container")];
    assert_eq!(container.disposition, CiDisposition::Blocked);
    assert_eq!(container.target_check_group, None);
    let reason = container.blocking_reason.as_deref().unwrap_or("");
    assert!(
        reason.contains("docker-build") && reason.contains("container-verify"),
        "expected missing container capabilities in blocking_reason, got: {reason}"
    );

    let publish = cov[&(".github/workflows/release.yml", "publish")];
    let deploy = cov[&(".github/workflows/release.yml", "deploy")];
    assert_eq!(publish.disposition, CiDisposition::Retained);
    assert_eq!(deploy.disposition, CiDisposition::Retained);

    // Release cost advisory MUST cite push:main, linux/amd64 + linux/arm64, 86 min, nas-management!
    assert_eq!(plan.advisories.len(), 1);
    let adv = &plan.advisories[0];
    assert_eq!(adv.workflow_path, ".github/workflows/release.yml");
    assert!(adv.trigger_summary.contains("push:main"));
    assert_eq!(
        adv.build_targets,
        vec!["linux/amd64".to_string(), "linux/arm64".to_string()]
    );
    assert_eq!(adv.estimated_minutes_per_run, 86);
    assert_eq!(adv.downstream_references, vec!["nas-management".to_string()]);

    // Proposed edits MUST retire ONLY `rust-and-openapi` and `playwright-e2e`, NEVER `container`
    // and NEVER `release.yml`!
    assert_eq!(plan.proposed_edits.len(), 2);
    assert!(plan.proposed_edits.iter().all(|e| {
        matches!(
            e,
            CiWorkflowEdit::RetireJob { path, job_id, .. }
                if path == ".github/workflows/ci.yml"
                    && (job_id == "rust-and-openapi" || job_id == "playwright-e2e")
        )
    }));
}

#[test]
fn shelfarr_with_tart_linux_migrates_all_ci_jobs_and_retains_release_advisory() {
    // Authentic verbatim `shelfarr` CI workflow (with BOTH `web/test-results/` and
    // `web/playwright-report/` failure artifacts!) migrates all 3 CI jobs cleanly (Round-8 P1-8).
    let workflows = inspect_ci_workflow_blobs(&[
        (".github/workflows/ci.yml".into(), SHELFARR_CI_YML.as_bytes().to_vec()),
        (".github/workflows/release.yml".into(), SHELFARR_RELEASE_YML.as_bytes().to_vec()),
    ])
    .unwrap();
    let repo_config = RepoConfig::from_toml_str(SHELFARR_TSF_TOML_FULL).unwrap();

    // 1. Without explicit workflow_dispatch_disposition -> narrows triggers via RemoveTrigger,
    //    keeping `workflow_dispatch` intact (NEVER implicitly emptying `ci.yml`!).
    let plan_narrow = plan_ci_migration(&CiMigrationPlanInput {
        workflows: workflows.clone(),
        repo_config: repo_config.clone(),
        host_platforms: host_platforms_with_tart_linux_and_macos(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        include_proposed_edits: true,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .expect("plan full shelfarr with RemoveTrigger");

    let cov = cov_by_key(&plan_narrow);
    assert_eq!(
        cov[&(".github/workflows/ci.yml", "rust-and-openapi")].disposition,
        CiDisposition::Migrated
    );
    assert_eq!(
        cov[&(".github/workflows/ci.yml", "playwright-e2e")].disposition,
        CiDisposition::Migrated
    );
    assert_eq!(
        cov[&(".github/workflows/ci.yml", "container")].disposition,
        CiDisposition::Migrated
    );
    assert_eq!(
        cov[&(".github/workflows/ci.yml", "container")]
            .target_check_group
            .as_deref(),
        Some("container-verify")
    );
    assert_eq!(
        cov[&(".github/workflows/release.yml", "publish")].disposition,
        CiDisposition::Retained
    );
    assert_eq!(
        cov[&(".github/workflows/release.yml", "deploy")].disposition,
        CiDisposition::Retained
    );
    assert_eq!(plan_narrow.advisories.len(), 1);
    assert!(plan_narrow
        .proposed_edits
        .iter()
        .all(|e| matches!(e, CiWorkflowEdit::RemoveTrigger { path, .. } if path == ".github/workflows/ci.yml")));
    assert_eq!(plan_narrow.proposed_edits.len(), 2);

    // 2. With explicit workflow_dispatch_disposition -> proposes RetireWorkflow for ci.yml,
    //    while release.yml stays strictly Retained + advisory-only.
    let mut wd_disp = BTreeMap::new();
    wd_disp.insert(
        ".github/workflows/ci.yml".to_string(),
        WorkflowDispatchDisposition::ExplicitlyRetiredByOperator,
    );
    let plan_retire_wf = plan_ci_migration(&CiMigrationPlanInput {
        workflows,
        repo_config,
        host_platforms: host_platforms_with_tart_linux_and_macos(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_pr_base_branch_scope: true,
            workflow_dispatch_dispositions: wd_disp,
            ..Default::default()
        },
        include_proposed_edits: true,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .expect("plan full shelfarr with RetireWorkflow");

    assert_eq!(plan_retire_wf.proposed_edits.len(), 1);
    assert!(matches!(
        &plan_retire_wf.proposed_edits[0],
        CiWorkflowEdit::RetireWorkflow {
            path,
            workflow_dispatch_disposition: Some(WorkflowDispatchDisposition::ExplicitlyRetiredByOperator),
            ..
        } if path == ".github/workflows/ci.yml"
    ));
}

#[test]
fn shelfarr_missing_playwright_artifacts_blocks_migration_fail_closed() {
    let workflows = inspect_ci_workflow_blobs(&[(
        ".github/workflows/ci.yml".into(),
        SHELFARR_CI_YML.as_bytes().to_vec(),
    )])
    .unwrap();
    let no_artifacts_toml = SHELFARR_TSF_TOML_EARLY.replace(
        r#"artifacts_on_failure = ["web/test-results/**", "web/playwright-report/**"]"#,
        "",
    );
    let repo_config = RepoConfig::from_toml_str(&no_artifacts_toml).unwrap();
    let plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows,
        repo_config,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        include_proposed_edits: true,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();

    let cov = cov_by_key(&plan);
    let pw = cov[&(".github/workflows/ci.yml", "playwright-e2e")];
    assert_eq!(pw.disposition, CiDisposition::Blocked);
    assert!(pw
        .blocking_reason
        .as_deref()
        .unwrap_or("")
        .contains("artifacts_on_failure"));
    assert!(!plan.proposed_edits.iter().any(|e| {
        matches!(e, CiWorkflowEdit::RetireJob { job_id, .. } if job_id == "playwright-e2e")
    }));
}

// ============================================================================
// 2. Real `audiobookshelf-ios` Golden Tests (macOS/Xcode + Release Retention)
// ============================================================================

#[test]
fn audiobookshelf_ios_classifies_macos_xcode_and_retains_release_listing_and_manual_ui() {
    let workflows = inspect_ci_workflow_blobs(&[
        (".github/workflows/ci.yml".into(), ABS_IOS_CI_YML.as_bytes().to_vec()),
        (".github/workflows/release.yml".into(), ABS_IOS_RELEASE_YML.as_bytes().to_vec()),
        (".github/workflows/ui-full.yml".into(), ABS_IOS_UI_FULL_YML.as_bytes().to_vec()),
        (".github/workflows/listing.yml".into(), ABS_IOS_LISTING_YML.as_bytes().to_vec()),
    ])
    .expect("parse all 4 real audiobookshelf-ios workflows");

    let repo_config = RepoConfig::from_toml_str(ABS_IOS_TSF_TOML).unwrap();

    // A. On a Linux-only host (no macOS/Xcode platform): `ci.yml:test` MUST be Blocked!
    let linux_only_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: workflows.clone(),
        repo_config: repo_config.clone(),
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        include_proposed_edits: true,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    let cov_linux = cov_by_key(&linux_only_plan);
    assert_eq!(
        cov_linux[&(".github/workflows/ci.yml", "test")].disposition,
        CiDisposition::Blocked
    );
    assert!(cov_linux[&(".github/workflows/ci.yml", "test")]
        .blocking_reason
        .as_deref()
        .unwrap_or("")
        .contains("macos"));
    assert!(linux_only_plan.proposed_edits.is_empty());

    // B. Round-7 P1-2/P1-3/P2-3: Verbatim `ABS_IOS_CI_YML` uses `[self-hosted, xcode-27-local]`
    //    (unknown self-hosted arch) AND shell `||` / `for` loops AND `${{ runner.temp }}/*.xcresult`
    //    -> MUST fail closed to `Blocked`!
    let verbatim_ios_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows,
        repo_config: repo_config.clone(),
        host_platforms: host_platforms_with_tart_linux_and_macos(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        include_proposed_edits: true,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    let cov_verbatim = cov_by_key(&verbatim_ios_plan);
    assert_eq!(
        cov_verbatim[&(".github/workflows/ci.yml", "test")].disposition,
        CiDisposition::Blocked,
        "Round-7: verbatim ABS_IOS_CI_YML (self-hosted unknown arch + shell ||/for + runner.temp) MUST stay Blocked"
    );
    assert!(verbatim_ios_plan.proposed_edits.is_empty());

    // B2. P1-6: Clean straight-line `macos-15` workflow uploading `${{ runner.temp }}/*.xcresult`
    //     (OUTSIDE workspace root) MUST fail closed specifically citing `runner.temp`!
    let clean_runner_temp_ci = r#"name: Tests
on:
  pull_request:
  push:
    branches: [main]
jobs:
  test:
    runs-on: macos-15
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@v4
      - run: xcodegen generate
      - run: xcodebuild -project SpokenShelf.xcodeproj -scheme SpokenShelf -destination "platform=iOS Simulator,name=iPhone 16" -resultBundlePath "build/unit.xcresult" test-without-building
      - uses: actions/upload-artifact@v4
        if: failure()
        with:
          name: xcresult
          path: ${{ runner.temp }}/*.xcresult
"#;
    let runner_temp_workflows = inspect_ci_workflow_blobs(&[
        (".github/workflows/ci.yml".into(), clean_runner_temp_ci.as_bytes().to_vec()),
        (".github/workflows/release.yml".into(), ABS_IOS_RELEASE_YML.as_bytes().to_vec()),
        (".github/workflows/ui-full.yml".into(), ABS_IOS_UI_FULL_YML.as_bytes().to_vec()),
        (".github/workflows/listing.yml".into(), ABS_IOS_LISTING_YML.as_bytes().to_vec()),
    ])
    .unwrap();
    let raw_runner_temp_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: runner_temp_workflows,
        repo_config: repo_config.clone(),
        host_platforms: host_platforms_with_tart_linux_and_macos(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        include_proposed_edits: true,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    let cov_temp = cov_by_key(&raw_runner_temp_plan);
    let temp_test_job = cov_temp[&(".github/workflows/ci.yml", "test")];
    assert_eq!(
        temp_test_job.disposition,
        CiDisposition::Blocked,
        "P1-6: workspace-scoped **/*.xcresult MUST NOT satisfy outside-workspace runner.temp/*.xcresult"
    );
    assert!(
        temp_test_job
            .blocking_reason
            .as_deref()
            .unwrap_or("")
            .contains("runner.temp")
    );
    assert!(raw_runner_temp_plan.proposed_edits.is_empty());

    // C. When the straight-line `macos-15` workflow writes `.xcresult` inside the workspace
    //    (`build/unit.xcresult`) and `.tsf.toml` preserves `-resultBundlePath "build/unit.xcresult"`
    //    with recursive bundle collection (`build/unit.xcresult/**`), `studio-macos-xcode` migrates
    //    `ci.yml:test` cleanly (Round-13 Spec P1-6)!
    let ws_ios_ci = clean_runner_temp_ci.replace(
        "${{ runner.temp }}/*.xcresult",
        "build/unit.xcresult",
    );
    let ws_workflows = inspect_ci_workflow_blobs(&[
        (".github/workflows/ci.yml".into(), ws_ios_ci.as_bytes().to_vec()),
        (".github/workflows/release.yml".into(), ABS_IOS_RELEASE_YML.as_bytes().to_vec()),
        (".github/workflows/ui-full.yml".into(), ABS_IOS_UI_FULL_YML.as_bytes().to_vec()),
        (".github/workflows/listing.yml".into(), ABS_IOS_LISTING_YML.as_bytes().to_vec()),
    ])
    .unwrap();
    let full_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: ws_workflows,
        repo_config,
        host_platforms: host_platforms_with_tart_linux_and_macos(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        include_proposed_edits: true,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    let cov = cov_by_key(&full_plan);
    let test_job = cov[&(".github/workflows/ci.yml", "test")];
    assert_eq!(test_job.disposition, CiDisposition::Migrated);
    assert_eq!(test_job.target_check_group.as_deref(), Some("ios-smoke"));
    assert_eq!(test_job.architecture_parity.source_arch, "arm64");
    assert_eq!(test_job.architecture_parity.target_arch, "arm64");
    assert!(test_job.architecture_parity.operator_acknowledged);
    assert!(test_job
        .covered_artifacts
        .contains("build/unit.xcresult"));

    assert_eq!(
        cov[&(".github/workflows/release.yml", "version")].disposition,
        CiDisposition::Retained
    );
    assert_eq!(
        cov[&(".github/workflows/release.yml", "publish")].disposition,
        CiDisposition::Retained
    );
    assert_eq!(
        cov[&(".github/workflows/listing.yml", "check")].disposition,
        CiDisposition::Retained
    );
    assert_eq!(
        cov[&(".github/workflows/listing.yml", "upload")].disposition,
        CiDisposition::Retained
    );
    assert_eq!(
        cov[&(".github/workflows/ui-full.yml", "ui")].disposition,
        CiDisposition::Retained
    );

    // Only `.github/workflows/ci.yml` (which has no workflow_dispatch) is proposed for retirement.
    assert_eq!(full_plan.proposed_edits.len(), 1);
    assert!(matches!(
        &full_plan.proposed_edits[0],
        CiWorkflowEdit::RetireWorkflow {
            path,
            workflow_dispatch_disposition: Some(WorkflowDispatchDisposition::NotPresent),
            ..
        } if path == ".github/workflows/ci.yml"
    ));
}

// ============================================================================
// 3. Pluggable `.forgejo/workflows/*.yml` Parser Test
// ============================================================================

#[test]
fn forgejo_actions_workflow_parses_and_plans_through_same_seam() {
    let forgejo_ci = r#"name: Forgejo CI
on:
  pull_request:
  push:
    branches: [main]
jobs:
  rust-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - name: Test
        run: cargo test --workspace --locked
"#;
    let parsed = parse_ci_workflow_blob(".forgejo/workflows/ci.yml", forgejo_ci.as_bytes())
        .expect("parse forgejo workflow");
    assert_eq!(parsed.provider, CiWorkflowProviderKind::ForgejoActions);
    assert_eq!(
        parsed.inventory.checkout_target.get("rust-check"),
        Some(&VerificationTarget::PullRequestHead)
    );
    assert!(parsed.job_inspections["rust-check"]
        .inferred_capabilities
        .contains("rust"));

    let tsf_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 20

[[check_groups]]
name = "rust-ci"
requires = ["rust"]
checks = [
  { name = "test", tier = "hermetic", cmd = "cargo test --workspace --locked" }
]
"#;
    let repo_config = RepoConfig::from_toml_str(tsf_toml).unwrap();
    let plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![parsed],
        repo_config,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::PullRequestHead,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        include_proposed_edits: true,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();

    let cov = cov_by_key(&plan);
    assert_eq!(
        cov[&(".forgejo/workflows/ci.yml", "rust-check")].disposition,
        CiDisposition::Migrated
    );
    assert_eq!(
        cov[&(".forgejo/workflows/ci.yml", "rust-check")].verification_target,
        VerificationTarget::PullRequestHead
    );
    assert_eq!(plan.proposed_edits.len(), 1);
    assert!(matches!(
        &plan.proposed_edits[0],
        CiWorkflowEdit::RetireWorkflow { path, .. } if path == ".forgejo/workflows/ci.yml"
    ));
}

// ============================================================================
// 4. Fail-Closed Negative YAML & Unsafe Retirement Tests
// ============================================================================

#[test]
fn parser_fails_closed_on_duplicate_keys_anchors_aliases_merge_keys_tabs_and_cycles() {
    // 1. Duplicate top-level key
    let dup_top = "name: CI\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\njobs:\n  b:\n    runs-on: ubuntu-latest\n";
    assert!(matches!(
        parse_ci_workflow_blob(".github/workflows/ci.yml", dup_top.as_bytes()).unwrap_err(),
        CiWorkflowParseError::DuplicateMappingKey { ref key, .. } if key == "jobs"
    ));

    // 2. Duplicate nested key inside job `env:`
    let dup_nested = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    env:\n      FOO: 1\n      FOO: 2\n    steps:\n      - run: echo ok\n";
    assert!(matches!(
        parse_ci_workflow_blob(".github/workflows/ci.yml", dup_nested.as_bytes()).unwrap_err(),
        CiWorkflowParseError::DuplicateMappingKey { ref key, .. } if key == "FOO"
    ));

    // 3. Duplicate key inside flow mapping
    let dup_flow = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    env: { FOO: 1, FOO: 2 }\n    steps:\n      - run: echo ok\n";
    assert!(matches!(
        parse_ci_workflow_blob(".github/workflows/ci.yml", dup_flow.as_bytes()).unwrap_err(),
        CiWorkflowParseError::DuplicateMappingKey { ref key, .. } if key == "FOO"
    ));

    // 4. YAML anchor `&anchor`
    let with_anchor = "on: push\njobs:\n  a:\n    runs-on: &os ubuntu-latest\n    steps:\n      - run: echo ok\n";
    assert!(matches!(
        parse_ci_workflow_blob(".github/workflows/ci.yml", with_anchor.as_bytes()).unwrap_err(),
        CiWorkflowParseError::AnchorOrAliasForbidden { .. }
    ));

    // 5. YAML alias `*alias`
    let with_alias = "on: push\njobs:\n  a:\n    runs-on: *os\n    steps:\n      - run: echo ok\n";
    assert!(matches!(
        parse_ci_workflow_blob(".github/workflows/ci.yml", with_alias.as_bytes()).unwrap_err(),
        CiWorkflowParseError::AnchorOrAliasForbidden { .. }
    ));

    // 6. YAML merge key `<<:`
    let with_merge = "on: push\njobs:\n  a:\n    <<: *defaults\n    runs-on: ubuntu-latest\n";
    assert!(matches!(
        parse_ci_workflow_blob(".github/workflows/ci.yml", with_merge.as_bytes()).unwrap_err(),
        CiWorkflowParseError::MergeKeyForbidden { .. }
    ));

    // 7. Tabs in indentation
    let with_tab = "on: push\njobs:\n\ta:\n\t\truns-on: ubuntu-latest\n";
    assert!(matches!(
        parse_ci_workflow_blob(".github/workflows/ci.yml", with_tab.as_bytes()).unwrap_err(),
        CiWorkflowParseError::TabInIndentation { .. }
    ));

    // 8. Unclosed quote / unclosed flow sequence
    let unclosed_quote = "name: \"CI\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n";
    assert!(matches!(
        parse_ci_workflow_blob(".github/workflows/ci.yml", unclosed_quote.as_bytes()).unwrap_err(),
        CiWorkflowParseError::MalformedYaml { .. }
    ));
    let unclosed_bracket = "on:\n  push:\n    branches: [main\njobs:\n  a:\n    runs-on: ubuntu-latest\n";
    assert!(matches!(
        parse_ci_workflow_blob(".github/workflows/ci.yml", unclosed_bracket.as_bytes()).unwrap_err(),
        CiWorkflowParseError::MalformedYaml { .. }
    ));

    // 9. Non-mapping top-level
    let non_map = "- a\n- b\n";
    assert!(matches!(
        parse_ci_workflow_blob(".github/workflows/ci.yml", non_map.as_bytes()).unwrap_err(),
        CiWorkflowParseError::InvalidWorkflowStructure { .. }
    ));

    // 10. Unknown `needs:` reference
    let bad_needs = "on: push\njobs:\n  a:\n    needs: nonexistent\n    runs-on: ubuntu-latest\n";
    assert!(matches!(
        parse_ci_workflow_blob(".github/workflows/ci.yml", bad_needs.as_bytes()).unwrap_err(),
        CiWorkflowParseError::UnknownNeedsJob { ref job_id, ref missing_job, .. }
            if job_id == "a" && missing_job == "nonexistent"
    ));

    // 11. `needs:` cycle (multi-hop a -> b -> a)
    let cycle_needs = "on: push\njobs:\n  a:\n    needs: b\n    runs-on: ubuntu-latest\n  b:\n    needs: a\n    runs-on: ubuntu-latest\n";
    assert!(matches!(
        parse_ci_workflow_blob(".github/workflows/ci.yml", cycle_needs.as_bytes()).unwrap_err(),
        CiWorkflowParseError::NeedsCycle { .. }
    ));

    // 12. Path traversal and non-workflow paths
    assert!(matches!(
        parse_ci_workflow_blob("../.github/workflows/ci.yml", b"on: push\n").unwrap_err(),
        CiWorkflowParseError::InvalidWorkflowPath { .. }
    ));
    assert!(matches!(
        parse_ci_workflow_blob(".github/workflows/../evil.yml", b"on: push\n").unwrap_err(),
        CiWorkflowParseError::InvalidWorkflowPath { .. }
    ));
    assert!(matches!(
        parse_ci_workflow_blob("README.md", b"on: push\n").unwrap_err(),
        CiWorkflowParseError::UnsupportedWorkflowPath { .. }
    ));
}

#[test]
fn planner_and_validator_refuse_retiring_needs_dependencies_blocked_retained_and_release_jobs() {
    // Inject `needs: [rust-and-openapi]` on `container` (which is Blocked without TartLinuxRunner)
    // on the authentic verbatim `SHELFARR_CI_YML` workflow (Round-8 P1-8).
    let ci_with_needs = SHELFARR_CI_YML.replace(
        "  container:\n    name: Container Build & Verification",
        "  container:\n    name: Container Build & Verification\n    needs: [rust-and-openapi]",
    );
    let workflows = inspect_ci_workflow_blobs(&[
        (".github/workflows/ci.yml".into(), ci_with_needs.as_bytes().to_vec()),
        (".github/workflows/release.yml".into(), SHELFARR_RELEASE_YML.as_bytes().to_vec()),
    ])
    .unwrap();
    let repo_config = RepoConfig::from_toml_str(SHELFARR_TSF_TOML_EARLY).unwrap();

    let plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows,
        repo_config,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_pr_base_branch_scope: true,
            workflow_dispatch_dispositions: BTreeMap::from([(
                ".github/workflows/ci.yml".to_string(),
                WorkflowDispatchDisposition::RetainSeparateEntryPoint,
            )]),
            ..Default::default()
        },
        include_proposed_edits: true,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();

    // Planner MUST NOT propose retiring `rust-and-openapi` because surviving `Blocked` job
    // `container` depends on it! Only leaf `playwright-e2e` may be proposed for retirement.
    assert_eq!(plan.proposed_edits.len(), 1);
    assert!(matches!(
        &plan.proposed_edits[0],
        CiWorkflowEdit::RetireJob { job_id, .. } if job_id == "playwright-e2e"
    ));

    // Attempting to manually inject a RetireJob for `rust-and-openapi`, `container`, or
    // `release.yml` MUST fail closed in `validate_ci_migration_plan`!
    let ci_sha = plan.inventory[0].blob_sha256.clone();
    let rel_sha = plan.inventory[1].blob_sha256.clone();

    let mut bad_needs = plan.clone();
    bad_needs.proposed_edits.push(CiWorkflowEdit::RetireJob {
        path: ".github/workflows/ci.yml".into(),
        expected_blob_sha256: ci_sha.clone(),
        job_id: "rust-and-openapi".into(),
        workflow_dispatch_disposition: Some(WorkflowDispatchDisposition::RetainSeparateEntryPoint),
    });
    assert!(matches!(
        validate_ci_migration_plan(&bad_needs).unwrap_err(),
        CiMigrationValidationError::SurvivingJobDependsOnRetiredJob { .. }
    ));

    let mut bad_blocked = plan.clone();
    bad_blocked.proposed_edits = vec![CiWorkflowEdit::RetireJob {
        path: ".github/workflows/ci.yml".into(),
        expected_blob_sha256: ci_sha,
        job_id: "container".into(),
        workflow_dispatch_disposition: Some(WorkflowDispatchDisposition::RetainSeparateEntryPoint),
    }];
    assert!(matches!(
        validate_ci_migration_plan(&bad_blocked).unwrap_err(),
        CiMigrationValidationError::UnprovenOrNonMigratedJob { .. }
    ));

    let mut bad_release = plan;
    bad_release.proposed_edits = vec![CiWorkflowEdit::RetireWorkflow {
        path: ".github/workflows/release.yml".into(),
        expected_blob_sha256: rel_sha,
        workflow_dispatch_disposition: Some(
            WorkflowDispatchDisposition::ExplicitlyRetiredByOperator,
        ),
    }];
    assert!(matches!(
        validate_ci_migration_plan(&bad_release).unwrap_err(),
        CiMigrationValidationError::ReleaseWorkflowTargeted { .. }
    ));
}

#[test]
fn directory_inspector_discovers_github_and_forgejo_workflows_and_rejects_symlinks() {
    use std::fs;
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;
    use tsf_adapters::ci_workflow_parser::inspect_ci_workflows_from_dir;

    let tmp = TempDir::new().unwrap();
    fs::create_dir_all(tmp.path().join(".github/workflows")).unwrap();
    fs::create_dir_all(tmp.path().join(".forgejo/workflows")).unwrap();
    fs::write(tmp.path().join(".github/workflows/ci.yml"), SHELFARR_CI_YML).unwrap();
    fs::write(
        tmp.path().join(".forgejo/workflows/verify.yaml"),
        "name: Verify\non: pull_request\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();

    let discovered = inspect_ci_workflows_from_dir(tmp.path()).expect("inspect dir");
    assert_eq!(discovered.len(), 2);
    assert_eq!(discovered[0].inventory.path, ".forgejo/workflows/verify.yaml");
    assert_eq!(discovered[0].provider, CiWorkflowProviderKind::ForgejoActions);
    assert_eq!(discovered[1].inventory.path, ".github/workflows/ci.yml");
    assert_eq!(discovered[1].provider, CiWorkflowProviderKind::GitHubActions);

    // Symlinked workflow file MUST fail closed!
    let outside = tmp.path().join("outside.yml");
    fs::write(&outside, "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n").unwrap();
    symlink(&outside, tmp.path().join(".github/workflows/evil.yml")).unwrap();
    assert!(matches!(
        inspect_ci_workflows_from_dir(tmp.path()).unwrap_err(),
        CiWorkflowParseError::InvalidWorkflowPath { .. }
    ));
}

// ============================================================================
// 5. Codex Round-1 Fail-Closed Regression Tests (P1-1..P1-6, P2-2, P2-6)
// ============================================================================

#[test]
fn codex_r1_p1_3_removing_openapi_drift_echo_spoof_unknown_step_and_xcodebuild_build_vs_test_refuse_migrated() {
    let workflows = inspect_ci_workflow_blobs(&[(
        ".github/workflows/ci.yml".into(),
        SHELFARR_CI_YML.as_bytes().to_vec(),
    )])
    .unwrap();

    // 1. Removing `openapi-drift` from shelfarr's `rust-and-web` MUST keep `rust-and-openapi` Blocked!
    let without_openapi = SHELFARR_TSF_TOML_EARLY.replace(
        r#"  { name = "openapi-drift", tier = "hermetic", cmd = "export CARGO_PROFILE_DEV_DEBUG=line-tables-only CARGO_PROFILE_TEST_DEBUG=line-tables-only && ./scripts/check-openapi-drift.sh" },"#,
        "",
    );
    assert_ne!(without_openapi, SHELFARR_TSF_TOML_EARLY);
    let plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: workflows.clone(),
        repo_config: RepoConfig::from_toml_str(&without_openapi).unwrap(),
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        include_proposed_edits: true,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    let cov = cov_by_key(&plan);
    let rust = cov[&(".github/workflows/ci.yml", "rust-and-openapi")];
    assert_eq!(rust.disposition, CiDisposition::Blocked);
    assert!(
        rust.blocking_reason
            .as_deref()
            .unwrap_or("")
            .contains("script:check-openapi-drift.sh"),
        "expected missing script:check-openapi-drift.sh in blocking_reason, got: {:?}",
        rust.blocking_reason
    );

    // 2. `echo 'cargo fmt && cargo clippy && cargo test ...'` spoofing MUST fail closed to Blocked!
    let spoofed_toml = r#"version = 2
[runner]
os = "linux"
resources = "heavy"
requires = ["rust", "python3", "node22"]
timeout_minutes = 35

[[check_groups]]
name = "rust-and-web"
os = "linux"
resources = "heavy"
requires = ["rust", "python3", "node22"]
checks = [
  { name = "fake", tier = "hermetic", cmd = "echo 'npm run typecheck && npm run build && node --test && python3 -m unittest && cargo fmt && cargo clippy && cargo test && ./scripts/check-openapi-drift.sh'" },
]
"#;
    let spoof_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows,
        repo_config: RepoConfig::from_toml_str(spoofed_toml).unwrap(),
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        include_proposed_edits: true,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&spoof_plan)[&(".github/workflows/ci.yml", "rust-and-openapi")].disposition,
        CiDisposition::Blocked,
        "P1-3: echo spoofing MUST NEVER qualify a job as Migrated"
    );

    // 3. Unrecognized non-setup `uses:` action MUST block fail-closed!
    let unknown_action_ci = r#"name: Security
on:
  pull_request:
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: aquasecurity/trivy-action@0.28.0
      - run: cargo test
"#;
    let unknown_wf = parse_ci_workflow_blob(".github/workflows/sec.yml", unknown_action_ci.as_bytes()).unwrap();
    let rust_only_toml = r#"version = 2
[runner]
os = "linux"
requires = ["rust"]
timeout_minutes = 20
[[check_groups]]
name = "rust"
requires = ["rust"]
checks = [{ name = "test", tier = "hermetic", cmd = "cargo test" }]
"#;
    let unknown_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![unknown_wf],
        repo_config: RepoConfig::from_toml_str(rust_only_toml).unwrap(),
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        include_proposed_edits: true,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    let scan_entry = cov_by_key(&unknown_plan)[&(".github/workflows/sec.yml", "scan")];
    assert_eq!(scan_entry.disposition, CiDisposition::Blocked);
    assert!(
        scan_entry
            .blocking_reason
            .as_deref()
            .unwrap_or("")
            .contains("action:aquasecurity/trivy-action"),
        "expected unrecognized non-setup action in blocking_reason, got: {:?}",
        scan_entry.blocking_reason
    );

    // 4. `xcodebuild build-for-testing` alone MUST NOT satisfy `xcodebuild test-without-building`!
    let clean_ios_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Tests\non:\n  pull_request:\n  push:\n    branches: [main]\njobs:\n  test:\n    runs-on: macos-15\n    steps:\n      - uses: actions/checkout@v4\n      - run: xcodegen generate\n      - run: xcodebuild -project SpokenShelf.xcodeproj -scheme SpokenShelf -destination \"platform=iOS Simulator,name=iPhone 16\" test-without-building\n",
    )
    .unwrap();
    let build_only_ios = ABS_IOS_TSF_TOML.replace("test-without-building", "build-for-testing");
    let ios_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![clean_ios_wf],
        repo_config: RepoConfig::from_toml_str(&build_only_ios).unwrap(),
        host_platforms: host_platforms_with_tart_linux_and_macos(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        include_proposed_edits: true,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    let ios_entry = cov_by_key(&ios_plan)[&(".github/workflows/ci.yml", "test")];
    assert_eq!(
        ios_entry.disposition,
        CiDisposition::Blocked,
        "P1-3: xcodebuild build-for-testing MUST NOT satisfy xcodebuild test-without-building"
    );
    assert!(
        ios_entry
            .blocking_reason
            .as_deref()
            .unwrap_or("")
            .contains("xcodebuild:test-without-building")
    );
}

#[test]
fn codex_r1_p1_4_p1_5_trigger_parity_and_artifact_containment_fail_closed() {
    let rust_toml = r#"version = 2
[runner]
os = "linux"
requires = ["rust"]
timeout_minutes = 20
[git]
base_branch = "main"
branch_prefix = "tsf/"
[[check_groups]]
name = "rust"
requires = ["rust"]
checks = [{ name = "test", tier = "hermetic", cmd = "cargo test" }]
artifacts_on_failure = ["other/*.zip"]
"#;
    let repo_cfg = RepoConfig::from_toml_str(rust_toml).unwrap();

    // 1. `pull_request_target` MUST remain distinct (`Other`), NEVER normalized to `PullRequest`!
    let prt_yml = r#"name: PR Target
on:
  pull_request_target:
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo test
"#;
    let prt_wf = parse_ci_workflow_blob(".github/workflows/prt.yml", prt_yml.as_bytes()).unwrap();
    assert!(prt_wf.inventory.triggers.contains(&TriggerSelector::Other {
        event: "pull_request_target".to_string()
    }));
    let prt_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![prt_wf],
        repo_config: repo_cfg.clone(),
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        include_proposed_edits: true,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&prt_plan)[&(".github/workflows/prt.yml", "check")].disposition,
        CiDisposition::Blocked
    );

    // 2. Unrestricted `push:` (no branches filter) MUST NOT be covered by base-branch-only push!
    let all_push_yml = r#"name: All Push
on:
  push:
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo test
"#;
    let all_push_wf =
        parse_ci_workflow_blob(".github/workflows/all-push.yml", all_push_yml.as_bytes()).unwrap();
    let all_push_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![all_push_wf],
        repo_config: repo_cfg.clone(),
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        include_proposed_edits: true,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&all_push_plan)[&(".github/workflows/all-push.yml", "check")].disposition,
        CiDisposition::Blocked
    );

    // 3. Multi-branch `pull_request: branches: [main, release]` MUST NOT be covered by `base_branch = "main"`!
    let multi_pr_yml = r#"name: Multi PR
on:
  pull_request:
    branches: [main, release]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo test
"#;
    let multi_pr_wf =
        parse_ci_workflow_blob(".github/workflows/multi-pr.yml", multi_pr_yml.as_bytes()).unwrap();
    let multi_pr_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![multi_pr_wf],
        repo_config: repo_cfg.clone(),
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        include_proposed_edits: true,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&multi_pr_plan)[&(".github/workflows/multi-pr.yml", "check")].disposition,
        CiDisposition::Blocked
    );

    // 4. P1-5: `other/*.zip` MUST NOT satisfy `web/traces/*.zip`!
    let trace_yml = r#"name: Trace
on:
  pull_request:
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo test
      - uses: actions/upload-artifact@v4
        if: failure()
        with:
          name: traces
          path: web/traces/*.zip
"#;
    let trace_wf =
        parse_ci_workflow_blob(".github/workflows/trace.yml", trace_yml.as_bytes()).unwrap();
    let trace_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![trace_wf],
        repo_config: repo_cfg,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        include_proposed_edits: true,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    let trace_entry = cov_by_key(&trace_plan)[&(".github/workflows/trace.yml", "check")];
    assert_eq!(
        trace_entry.disposition,
        CiDisposition::Blocked,
        "P1-5: other/*.zip MUST NOT satisfy web/traces/*.zip"
    );
    assert!(
        trace_entry
            .blocking_reason
            .as_deref()
            .unwrap_or("")
            .contains("web/traces/*.zip")
    );
}

#[test]
fn codex_r1_p1_1_p1_2_unverified_platform_and_zero_capacity_group_block_via_canonical_resolver() {
    let ci_yml = r#"name: CI
on:
  pull_request:
jobs:
  rust:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo test
"#;
    let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", ci_yml.as_bytes()).unwrap();
    let repo_cfg = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
requires = ["rust"]
timeout_minutes = 20
[[check_groups]]
name = "rust"
requires = ["rust"]
checks = [{ name = "test", tier = "hermetic", cmd = "cargo test" }]
"#,
    )
    .unwrap();

    // Unverified host platform (`verified: false`) MUST block!
    let mut unverified_plats = host_platforms_without_tart_linux();
    for p in &mut unverified_plats {
        p.verified = false;
    }
    let unverified_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![wf.clone()],
        repo_config: repo_cfg.clone(),
        host_platforms: unverified_plats,
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        include_proposed_edits: true,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&unverified_plan)[&(".github/workflows/ci.yml", "rust")].disposition,
        CiDisposition::Blocked
    );

    // Zero capacity group (`max_concurrent_runs: 0`) MUST block via canonical `resolve_execution_plan`!
    let mut zero_cap = default_capacity_groups();
    zero_cap.insert(
        "studio-linux".to_string(),
        CapacityGroupBudget {
            memory_mib: 49152,
            max_concurrent_runs: 0,
            is_macos_guest: false,
        },
    );
    let cap_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![wf],
        repo_config: repo_cfg,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: zero_cap,
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        include_proposed_edits: true,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&cap_plan)[&(".github/workflows/ci.yml", "rust")].disposition,
        CiDisposition::Blocked
    );
}

#[test]
fn codex_r1_p2_2_p2_6_yaml_tags_escapes_folded_scalars_and_base_branch_release_advisory() {
    // 1. P2-2: Local YAML tag `!custom` MUST be rejected fail-closed!
    let tagged = "on: push\njobs:\n  a:\n    runs-on: !custom ubuntu-latest\n    steps:\n      - run: cargo test\n";
    assert!(matches!(
        parse_ci_workflow_blob(".github/workflows/tag.yml", tagged.as_bytes()).unwrap_err(),
        CiWorkflowParseError::UnsupportedYamlTag { .. }
    ));

    // 2. P2-2: Invalid double-quoted escape sequence MUST fail closed!
    let bad_escape = "name: \"bad\\q\"\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo test\n";
    assert!(matches!(
        parse_ci_workflow_blob(".github/workflows/esc.yml", bad_escape.as_bytes()).unwrap_err(),
        CiWorkflowParseError::MalformedYaml { .. }
    ));

    // 3. P2-2: Valid escapes + folded block scalar (`>`) blank-line preservation!
    let folded_yml = "name: \"Quoted \\\"CI\\\"\"\non: pull_request\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: >\n          cargo test\n          --workspace\n\n          cargo clippy\n";
    let parsed_folded =
        parse_ci_workflow_blob(".github/workflows/folded.yml", folded_yml.as_bytes()).unwrap();
    let run_cmd = &parsed_folded.job_inspections["a"].run_commands[0];
    assert!(
        run_cmd.contains("cargo test --workspace\ncargo clippy"),
        "expected folded scalar blank line to become newline, got: {run_cmd:?}"
    );

    // 4. P2-6: Release advisory checks configured `base_branch` (not hardcoded `main`) AND
    //    `uses_qemu_multi_arch` is false unless `setup-qemu-action` / `binfmt` is observed!
    let develop_release = r#"name: Release
on:
  push:
    branches: [develop]
permissions:
  packages: write
jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: docker/build-push-action@v6
        with:
          platforms: linux/amd64,linux/arm64
          push: true
"#;
    let parsed_rel =
        parse_ci_workflow_blob(".github/workflows/release.yml", develop_release.as_bytes())
            .unwrap();
    assert!(
        !parsed_rel.job_inspections["publish"].uses_qemu_multi_arch,
        "P2-6: uses_qemu_multi_arch MUST be false when setup-qemu-action is not present"
    );

    let develop_repo_cfg = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
requires = ["rust"]
timeout_minutes = 20
[git]
base_branch = "develop"
branch_prefix = "tsf/"
[[check_groups]]
name = "rust"
requires = ["rust"]
checks = [{ name = "test", tier = "hermetic", cmd = "cargo test" }]
"#,
    )
    .unwrap();
    let rel_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![parsed_rel],
        repo_config: develop_repo_cfg,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments::default(),
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        rel_plan.advisories.len(),
        1,
        "P2-6: release advisory MUST trigger on configured base_branch = 'develop'"
    );
    assert!(rel_plan.advisories[0].trigger_summary.contains("push:develop"));
    assert!(!rel_plan.advisories[0].is_observed_cost);
    assert!(rel_plan.advisories[0].recommendation.contains("fallback heuristic estimate"));
}

// ============================================================================
// 6. Codex Round-2 Fail-Closed Regression Tests (P1-4..P1-9, P2-2..P2-4, P2-6)
// ============================================================================

#[test]
fn codex_r2_p1_4_semantic_command_args_working_dir_if_condition_and_multiplicity_enforced() {
    let workflows = inspect_ci_workflow_blobs(&[(
        ".github/workflows/ci.yml".into(),
        SHELFARR_CI_YML.as_bytes().to_vec(),
    )])
    .unwrap();

    // 1. `cargo fmt` without `--all -- --check` MUST NOT satisfy `cargo fmt --all -- --check`!
    let weak_fmt = SHELFARR_TSF_TOML_EARLY.replace(
        "cargo fmt --all -- --check",
        "cargo fmt",
    );
    let fmt_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: workflows.clone(),
        repo_config: RepoConfig::from_toml_str(&weak_fmt).unwrap(),
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&fmt_plan)[&(".github/workflows/ci.yml", "rust-and-openapi")].disposition,
        CiDisposition::Blocked,
        "P1-4: `cargo fmt` without `--check` MUST NOT cover `cargo fmt --all -- --check`"
    );

    // 2. `cargo test -p one_crate` MUST NOT satisfy `cargo test --workspace --locked`!
    let narrow_test = SHELFARR_TSF_TOML_EARLY.replace(
        "cargo test --workspace --locked",
        "cargo test -p one_crate",
    );
    let test_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: workflows.clone(),
        repo_config: RepoConfig::from_toml_str(&narrow_test).unwrap(),
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&test_plan)[&(".github/workflows/ci.yml", "rust-and-openapi")].disposition,
        CiDisposition::Blocked,
        "P1-4: `cargo test -p one_crate` MUST NOT cover `cargo test --workspace --locked`"
    );

    // 3. `node --test unrelated.test.ts` MUST NOT satisfy `node --test web/tests/downloads.test.ts`!
    let wrong_node = SHELFARR_TSF_TOML_EARLY.replace(
        "node --test web/tests/downloads.test.ts",
        "node --test unrelated.test.ts",
    );
    let node_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: workflows.clone(),
        repo_config: RepoConfig::from_toml_str(&wrong_node).unwrap(),
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&node_plan)[&(".github/workflows/ci.yml", "rust-and-openapi")].disposition,
        CiDisposition::Blocked,
        "P1-4: `node --test unrelated.test.ts` MUST NOT cover `node --test web/tests/downloads.test.ts`"
    );

    // 4. Wrong working directory (`other` instead of `web`) MUST fail closed!
    let wrong_cwd = SHELFARR_TSF_TOML_EARLY.replace("cd web && npm ci", "cd other && npm ci");
    let cwd_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows,
        repo_config: RepoConfig::from_toml_str(&wrong_cwd).unwrap(),
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&cwd_plan)[&(".github/workflows/ci.yml", "rust-and-openapi")].disposition,
        CiDisposition::Blocked,
        "P1-4: mismatched working_directory MUST fail closed"
    );

    // 5. Conditional step (`if: github.event_name == 'push'`) & multiplicity MUST be preserved!
    let cond_and_mult_yml = r#"name: CondMult
on:
  pull_request:
    branches: [main]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - working-directory: pkg-a
        run: cargo test --workspace
      - working-directory: pkg-b
        run: cargo test --workspace
      - if: github.event_name == 'push'
        run: cargo clippy --workspace
"#;
    let wf_cm =
        parse_ci_workflow_blob(".github/workflows/cm.yml", cond_and_mult_yml.as_bytes()).unwrap();
    let single_toml = r#"version = 2
[runner]
os = "linux"
requires = ["rust"]
timeout_minutes = 20
[[check_groups]]
name = "rust"
requires = ["rust"]
checks = [
  { name = "a", tier = "hermetic", cmd = "cd pkg-a && cargo test --workspace" },
  { name = "clippy", tier = "hermetic", cmd = "cargo clippy --workspace" },
]
"#;
    let cm_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![wf_cm],
        repo_config: RepoConfig::from_toml_str(single_toml).unwrap(),
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    let cm_entry = cov_by_key(&cm_plan)[&(".github/workflows/cm.yml", "check")];
    assert_eq!(cm_entry.disposition, CiDisposition::Blocked);
    let br = cm_entry.blocking_reason.as_deref().unwrap_or("");
    assert!(
        br.contains("cwd=pkg-b|") && br.contains("|cargo:[\"test\""),
        "expected missing pkg-b, got: {br}"
    );
    assert!(br.contains("if=github.event_name == 'push'"), "expected missing conditional step, got: {br}");
}

#[test]
fn codex_r2_p1_5_p1_6_trigger_constraints_single_star_artifact_and_unacked_pr_scope_fail_closed() {
    let base_toml = r#"version = 2
[runner]
os = "linux"
requires = ["rust"]
timeout_minutes = 20
[git]
base_branch = "main"
branch_prefix = "tsf/"
[[check_groups]]
name = "rust"
requires = ["rust"]
checks = [{ name = "t", tier = "hermetic", cmd = "cargo test" }]
artifacts_on_failure = ["web/test-results/*"]
"#;
    let repo_cfg = RepoConfig::from_toml_str(base_toml).unwrap();

    // 1. P1-5: Unrestricted `pull_request:` WITHOUT `acknowledge_pr_base_branch_scope` MUST block!
    let unres_pr = "on:\n  pull_request:\njobs:\n  c:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n";
    let wf_unres = parse_ci_workflow_blob(".github/workflows/pr.yml", unres_pr.as_bytes()).unwrap();
    let unres_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![wf_unres],
        repo_config: repo_cfg.clone(),
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_pr_base_branch_scope: false,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&unres_plan)[&(".github/workflows/pr.yml", "c")].disposition,
        CiDisposition::Blocked,
        "P1-5: unrestricted pull_request MUST NOT be silently credited without operator ack"
    );

    // 2. P1-5: `pull_request` with `types: [edited]`, `branches-ignore`, or `paths-ignore` MUST block!
    for (name, yml) in [
        (
            "types",
            "on:\n  pull_request:\n    branches: [main]\n    types: [opened, edited]\njobs:\n  c:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
        ),
        (
            "branches-ignore",
            "on:\n  pull_request:\n    branches-ignore: [release]\njobs:\n  c:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
        ),
        (
            "paths-ignore",
            "on:\n  pull_request:\n    branches: [main]\n    paths-ignore: ['docs/**']\njobs:\n  c:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
        ),
    ] {
        let wf = parse_ci_workflow_blob(".github/workflows/sel.yml", yml.as_bytes()).unwrap();
        let p = plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: repo_cfg.clone(),
            host_platforms: host_platforms_without_tart_linux(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::ProposedMerge,
            publish_base_checks: false,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: false,
            observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
        })
        .unwrap();
        assert_eq!(
            cov_by_key(&p)[&(".github/workflows/sel.yml", "c")].disposition,
            CiDisposition::Blocked,
            "P1-5: pull_request with '{name}' constraint MUST block fail-closed"
        );
    }

    // 3. P1-6: Single wildcard `web/test-results/*` MUST NOT satisfy recursive `web/test-results/**`!
    let recursive_art = "on:\n  pull_request:\n    branches: [main]\njobs:\n  c:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n      - uses: actions/upload-artifact@v4\n        if: failure()\n        with:\n          path: web/test-results/\n";
    let wf_art =
        parse_ci_workflow_blob(".github/workflows/art.yml", recursive_art.as_bytes()).unwrap();
    let art_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![wf_art],
        repo_config: repo_cfg,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&art_plan)[&(".github/workflows/art.yml", "c")].disposition,
        CiDisposition::Blocked,
        "P1-6: web/test-results/* MUST NOT satisfy recursive web/test-results/**"
    );
}

#[test]
fn codex_r2_p1_7_p1_9_p2_2_p2_3_p2_4_p2_6_arch_checkout_conditional_push_x86_host_push_only_yaml_and_observed_cost() {
    // 1. P1-7: `[self-hosted, linux, ARM64]` MUST parse as `arm64`, NOT `x86_64`!
    let arm_yml = "on:\n  push:\n    branches: [main]\njobs:\n  arm:\n    runs-on: [self-hosted, linux, ARM64]\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n";
    let parsed_arm = parse_ci_workflow_blob(".github/workflows/arm.yml", arm_yml.as_bytes()).unwrap();
    assert_eq!(parsed_arm.inventory.runs_on_arch.get("arm").map(String::as_str), Some("arm64"));
    assert_eq!(parsed_arm.job_inspections["arm"].target_os, "linux");
    assert_eq!(parsed_arm.job_inspections["arm"].target_arch, "arm64");

    // P2-3: Push-only workflow (`on: push: branches: [main]`) MUST compare revision parity against
    // `BaseBranch` (NOT `pr_verification_target = ProposedMerge`) and migrate cleanly on ARM64!
    let rust_cfg = RepoConfig::from_toml_str(
        "version = 2\n[runner]\nos = \"linux\"\nrequires = [\"rust\"]\ntimeout_minutes = 20\n[[check_groups]]\nname = \"rust\"\nrequires = [\"rust\"]\nchecks = [{ name = \"t\", tier = \"hermetic\", cmd = \"cargo test\" }]\n",
    )
    .unwrap();
    let push_only_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![parsed_arm],
        repo_config: rust_cfg.clone(),
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments::default(),
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    let arm_cov = cov_by_key(&push_only_plan)[&(".github/workflows/arm.yml", "arm")];
    assert_eq!(arm_cov.disposition, CiDisposition::Migrated);
    assert_eq!(arm_cov.verification_target, VerificationTarget::BaseBranch);

    // 2. P1-7: Unrecognized explicit checkout `ref: v1.2.3` AND multiple checkouts MUST NOT default
    //    to `ProposedMerge`!
    let custom_ref_yml = "on:\n  pull_request:\n    branches: [main]\njobs:\n  custom:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: v1.2.3\n      - run: cargo test\n  multi:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - run: cargo test\n";
    let parsed_ref =
        parse_ci_workflow_blob(".github/workflows/ref.yml", custom_ref_yml.as_bytes()).unwrap();
    assert_eq!(parsed_ref.inventory.checkout_target.get("custom"), None);
    assert_eq!(parsed_ref.job_inspections["custom"].checkout_targets, vec![None]);
    assert_eq!(parsed_ref.inventory.checkout_target.get("multi"), None);
    assert_eq!(parsed_ref.job_inspections["multi"].checkout_targets.len(), 2);

    let ref_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![parsed_ref],
        repo_config: rust_cfg,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&ref_plan)[&(".github/workflows/ref.yml", "custom")].disposition,
        CiDisposition::Blocked
    );
    assert_eq!(
        cov_by_key(&ref_plan)[&(".github/workflows/ref.yml", "multi")].disposition,
        CiDisposition::Blocked
    );

    // 3. P1-9: Mixed CI workflow with conditional `docker/build-push-action` `push:` expression
    //    MUST be Retained (`is_release_workflow = true`) and NEVER proposed for retirement!
    let cond_push_yml = r#"name: CI
on:
  pull_request:
    branches: [main]
jobs:
  docker:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: docker/build-push-action@v6
        with:
          context: .
          push: ${{ github.event_name != 'pull_request' }}
"#;
    let parsed_cp =
        parse_ci_workflow_blob(".github/workflows/mixed.yml", cond_push_yml.as_bytes()).unwrap();
    assert!(
        parsed_cp.inventory.is_release_workflow,
        "P1-9: conditional push expression on build-push-action MUST mark workflow as release/publishing"
    );
    assert!(parsed_cp.job_inspections["docker"].is_release_or_deploy);

    // 4. P2-2: Explicitly `x86_64` Check group on an `x86_64`-only host MUST migrate cleanly!
    let x86_host = vec![platform(
        "studio-linux-x64",
        "docker",
        "studio-linux",
        "linux",
        "x86_64",
        RunnerIsolationProfile::ContainerEgressGuarded,
        &["linux", "x86_64", "rust"],
    )];
    let x86_tsf = RepoConfig::from_toml_str(
        "version = 2\n[runner]\nos = \"linux\"\narch = \"x86_64\"\nrequires = [\"rust\"]\ntimeout_minutes = 20\n[[check_groups]]\nname = \"rust-x64\"\nos = \"linux\"\narch = \"x86_64\"\nrequires = [\"rust\"]\nchecks = [{ name = \"t\", tier = \"hermetic\", cmd = \"cargo test\" }]\n",
    )
    .unwrap();
    let x86_ci = parse_ci_workflow_blob(
        ".github/workflows/x64.yml",
        b"on:\n  pull_request:\n    branches: [main]\njobs:\n  rust:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let x86_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![x86_ci],
        repo_config: x86_tsf,
        host_platforms: x86_host,
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments::default(),
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&x86_plan)[&(".github/workflows/x64.yml", "rust")].disposition,
        CiDisposition::Migrated,
        "P2-2: x86_64-only host MUST admit explicit x86_64 Check group"
    );

    // 5. P2-4: Flow plain-scalar comment handling + fixed-width hex escapes (\x, \u, \U)!
    let flow_comment = "name: \"\\U00000041\"\non:\n  push:\n    branches: [main # inline comment\n    ]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo test\n";
    let parsed_fc =
        parse_ci_workflow_blob(".github/workflows/fc.yml", flow_comment.as_bytes()).unwrap();
    assert_eq!(parsed_fc.workflow_name.as_deref(), Some("A"));
    let short_hex = "name: \"\\x4\"\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n";
    assert!(matches!(
        parse_ci_workflow_blob(".github/workflows/hex.yml", short_hex.as_bytes()).unwrap_err(),
        CiWorkflowParseError::MalformedYaml { .. }
    ));

    // 6. P2-6: Observed release duration sets `is_observed_cost: true` with exact minutes!
    let rel_wf =
        parse_ci_workflow_blob(".github/workflows/release.yml", SHELFARR_RELEASE_YML.as_bytes())
            .unwrap();
    let obs_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![rel_wf],
        repo_config: RepoConfig::from_toml_str(SHELFARR_TSF_TOML_EARLY).unwrap(),
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments::default(),
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::from([(
            ".github/workflows/release.yml".to_string(),
            92,
        )]),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(obs_plan.advisories[0].estimated_minutes_per_run, 92);
    assert!(obs_plan.advisories[0].is_observed_cost);
    assert!(obs_plan.advisories[0].recommendation.contains("observed hosted workflow run duration"));
}

#[test]
fn codex_r3_p1_2_p1_3_p1_4_shell_docker_publish_or_fallback_git_defaults_wd_and_xcode_scope() {
    use tsf_adapters::ci_workflow_parser::resolve_effective_publish_base_checks;

    // 1. P1-2: Shell-based Docker publishing (`docker buildx build --push` / `--output type=registry`
    //    / `docker push`) MUST classify as Retained (NEVER Migrated / NEVER retired)!
    let shell_push_wf = r#"name: BuildAndPush
on:
  pull_request:
    branches: [main]
jobs:
  image:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: docker buildx build --push -t registry.example/app:latest .
"#;
    let parsed_push =
        parse_ci_workflow_blob(".github/workflows/shell-push.yml", shell_push_wf.as_bytes())
            .unwrap();
    assert!(
        parsed_push.inventory.is_release_workflow,
        "P1-2: `docker buildx build --push` MUST mark workflow as release/publish"
    );
    let registry_out_wf = shell_push_wf.replace(
        "--push -t registry.example/app:latest",
        "--output type=registry,name=registry.example/app:latest",
    );
    let parsed_reg_out =
        parse_ci_workflow_blob(".github/workflows/reg-out.yml", registry_out_wf.as_bytes())
            .unwrap();
    assert!(
        parsed_reg_out.inventory.is_release_workflow,
        "P1-2: `--output type=registry` MUST mark workflow as release/publish"
    );
    let docker_push_wf = shell_push_wf.replace(
        "docker buildx build --push -t registry.example/app:latest .",
        "docker build -t app:ci . && docker push registry.example/app:latest",
    );
    let parsed_dpush =
        parse_ci_workflow_blob(".github/workflows/dpush.yml", docker_push_wf.as_bytes()).unwrap();
    assert!(
        parsed_dpush.inventory.is_release_workflow,
        "P1-2: `docker push` MUST mark workflow as release/publish"
    );

    // P1-2 & P1-4: Scope-changing Docker build flags (`--target`, `--platform`, `--build-arg`)
    // MUST match — a plain `docker build .` cannot cover `--target release --build-arg FOO=1`!
    let scoped_docker_wf = r#"name: ScopedDocker
on:
  pull_request:
    branches: [main]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: docker buildx build --target release --platform linux/amd64 --build-arg MODE=prod --load -t app:ci .
"#;
    let parsed_scoped =
        parse_ci_workflow_blob(".github/workflows/scoped.yml", scoped_docker_wf.as_bytes())
            .unwrap();
    let plain_docker_tsf = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
requires = ["linux", "docker-build"]
timeout_minutes = 10
[[check_groups]]
name = "docker"
os = "linux"
requires = ["docker-build"]
checks = [{ name = "build", tier = "host", cmd = "docker buildx build --load -t app:ci ." }]
"#,
    )
    .unwrap();
    let scoped_plan_fail = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![parsed_scoped.clone()],
        repo_config: plain_docker_tsf,
        host_platforms: host_platforms_with_tart_linux_and_macos(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&scoped_plan_fail)[&(".github/workflows/scoped.yml", "build")].disposition,
        CiDisposition::Blocked,
        "P1-2: plain `docker build` MUST NOT cover `--target`/`--platform`/`--build-arg`"
    );

    // 2. P1-3: `./scripts/check-openapi-drift.sh || true` MUST NOT satisfy
    //    `./scripts/check-openapi-drift.sh`, AND `git diff --exit-code` MUST be enforced!
    let drift_and_git_wf = r#"name: DriftAndGit
on:
  pull_request:
    branches: [main]
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: |
          ./scripts/check-openapi-drift.sh
          git diff --exit-code
"#;
    let parsed_dg =
        parse_ci_workflow_blob(".github/workflows/dg.yml", drift_and_git_wf.as_bytes()).unwrap();
    let or_true_tsf = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
requires = ["linux"]
timeout_minutes = 10
[[check_groups]]
name = "verify"
os = "linux"
checks = [
  { name = "drift", tier = "hermetic", cmd = "./scripts/check-openapi-drift.sh || true" },
  { name = "git", tier = "hermetic", cmd = "git diff --exit-code" },
]
"#,
    )
    .unwrap();
    let or_true_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![parsed_dg.clone()],
        repo_config: or_true_tsf,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&or_true_plan)[&(".github/workflows/dg.yml", "verify")].disposition,
        CiDisposition::Blocked,
        "P1-3: `cmd || true` MUST NEVER satisfy failing-on-error `cmd`"
    );

    let missing_git_tsf = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
requires = ["linux"]
timeout_minutes = 10
[[check_groups]]
name = "verify"
os = "linux"
checks = [
  { name = "drift", tier = "hermetic", cmd = "./scripts/check-openapi-drift.sh" },
]
"#,
    )
    .unwrap();
    let missing_git_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![parsed_dg.clone()],
        repo_config: missing_git_tsf,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&missing_git_plan)[&(".github/workflows/dg.yml", "verify")].disposition,
        CiDisposition::Blocked,
        "P1-3: omitting `git diff --exit-code` MUST refuse Migrated"
    );

    let full_dg_tsf = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
requires = ["linux"]
timeout_minutes = 10
[[check_groups]]
name = "verify"
os = "linux"
checks = [
  { name = "drift", tier = "hermetic", cmd = "./scripts/check-openapi-drift.sh" },
  { name = "git", tier = "hermetic", cmd = "git diff --exit-code" },
]
"#,
    )
    .unwrap();
    let full_dg_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![parsed_dg],
        repo_config: full_dg_tsf,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&full_dg_plan)[&(".github/workflows/dg.yml", "verify")].disposition,
        CiDisposition::Migrated
    );

    // 3. P1-4: Inherited workflow/job `defaults.run.working-directory` + `xcodebuild` scope flags!
    let defaults_wd_wf = r#"name: DefaultsWd
on:
  pull_request:
    branches: [main]
defaults:
  run:
    working-directory: web
jobs:
  web:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: npm run build
"#;
    let parsed_wd =
        parse_ci_workflow_blob(".github/workflows/wd.yml", defaults_wd_wf.as_bytes()).unwrap();
    let root_build_tsf = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
requires = ["linux"]
timeout_minutes = 10
[[check_groups]]
name = "web"
os = "linux"
checks = [{ name = "build", tier = "hermetic", cmd = "npm run build" }]
"#,
    )
    .unwrap();
    let wd_fail_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![parsed_wd.clone()],
        repo_config: root_build_tsf,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&wd_fail_plan)[&(".github/workflows/wd.yml", "web")].disposition,
        CiDisposition::Blocked,
        "P1-4: root `npm run build` MUST NOT match inherited `defaults.run.working-directory: web`"
    );

    let web_build_tsf = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
requires = ["linux", "node22"]
timeout_minutes = 10
[[check_groups]]
name = "web"
os = "linux"
requires = ["node22"]
checks = [{ name = "build", tier = "hermetic", cmd = "cd web && npm run build" }]
"#,
    )
    .unwrap();
    let wd_ok_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![parsed_wd],
        repo_config: web_build_tsf,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&wd_ok_plan)[&(".github/workflows/wd.yml", "web")].disposition,
        CiDisposition::Migrated
    );

    // P1-4: Narrowed `xcodebuild test -only-testing:AppTests/SmokeTests` MUST NOT satisfy full `xcodebuild test`!
    let full_xcode_wf = r#"name: XcodeFull
on:
  pull_request:
    branches: [main]
jobs:
  ios:
    runs-on: macos-15
    steps:
      - uses: actions/checkout@v4
      - run: xcodebuild -project App.xcodeproj -scheme App -destination "platform=iOS Simulator,name=iPhone 16" test
"#;
    let parsed_xcode =
        parse_ci_workflow_blob(".github/workflows/xcode.yml", full_xcode_wf.as_bytes()).unwrap();
    let narrowed_xcode_tsf = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "macos"
arch = "arm64"
resources = "macos_slot"
requires = ["macos", "xcode", "ios-simulator"]
timeout_minutes = 20
[[check_groups]]
name = "ios"
os = "macos"
arch = "arm64"
resources = "macos_slot"
requires = ["macos", "xcode", "ios-simulator"]
checks = [{ name = "smoke", tier = "simulator", cmd = "xcodebuild -project App.xcodeproj -scheme App -destination \"platform=iOS Simulator,name=iPhone 16\" -only-testing:AppTests/SmokeTests test" }]
"#,
    )
    .unwrap();
    let narrowed_xcode_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![parsed_xcode],
        repo_config: narrowed_xcode_tsf,
        host_platforms: host_platforms_with_tart_linux_and_macos(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments::default(),
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&narrowed_xcode_plan)[&(".github/workflows/xcode.yml", "ios")].disposition,
        CiDisposition::Blocked,
        "P1-4: `-only-testing:AppTests/SmokeTests` MUST NOT satisfy full `xcodebuild test`"
    );

    // 4. P2-5: Bidirectional `resolve_effective_publish_base_checks` rejects BOTH conflict directions!
    let mut entry = tsf_policy::config::ProjectsConfig::from_toml_str(
        r#"version = 1
[[projects]]
project_id = "demo"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
[projects.ci]
publish_base_checks = false
[[projects.repos]]
owner = "o"
name = "r"
role = "primary"
"#,
    )
    .unwrap()
    .projects
    .pop()
    .unwrap();
    assert!(resolve_effective_publish_base_checks(Some(true), Some(&entry)).is_err());
    entry.ci.publish_base_checks = true;
    assert!(
        resolve_effective_publish_base_checks(Some(false), Some(&entry)).is_err(),
        "P2-5: requested=false MUST conflict fail-closed when ProjectEntry has publish_base_checks=true"
    );
    assert!(resolve_effective_publish_base_checks(None, Some(&entry)).unwrap());
}

#[test]
fn codex_r3_p1_5_p1_6_p1_7_p2_6_single_os_matrix_default_pr_head_base_branch_artifacts_and_native_arch_ranking() {
    use tsf_adapters::ci_workflow_parser::{
        SharedOnboardingCiPlanOptions, parse_ci_workflow_blob_for_base_branch,
    };

    // 1. P1-5: Single-OS multi-variant `strategy.matrix` (Python 3.11 + 3.12 on ubuntu-latest)
    //    MUST NOT collapse into `Migrated` (stays `Blocked`)!
    let py_matrix_wf = r#"name: PyMatrix
on:
  pull_request:
    branches: [main]
jobs:
  test:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        python-version: ["3.11", "3.12"]
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: ${{ matrix.python-version }}
      - run: pytest
"#;
    let parsed_matrix =
        parse_ci_workflow_blob(".github/workflows/pymatrix.yml", py_matrix_wf.as_bytes()).unwrap();
    assert!(parsed_matrix.job_inspections["test"].has_matrix);
    assert!(parsed_matrix.job_inspections["test"].has_multi_variant_matrix);
    let py_tsf = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
requires = ["linux", "python3"]
timeout_minutes = 10
[[check_groups]]
name = "py"
os = "linux"
requires = ["python3"]
checks = [{ name = "pytest", tier = "hermetic", cmd = "pytest" }]
"#,
    )
    .unwrap();
    let matrix_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![parsed_matrix],
        repo_config: py_tsf,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&matrix_plan)[&(".github/workflows/pymatrix.yml", "test")].disposition,
        CiDisposition::Blocked,
        "P1-5: single-OS multi-variant strategy.matrix MUST NEVER collapse into Migrated"
    );

    // 2. P1-6: Default `SharedOnboardingCiPlanOptions` uses `VerificationTarget::PullRequestHead`,
    //    so a standard GitHub PR workflow (`ProposedMerge`) is Blocked until acknowledged!
    assert_eq!(
        SharedOnboardingCiPlanOptions::default().pr_verification_target,
        VerificationTarget::PullRequestHead
    );
    let std_pr_wf = r#"name: StdPr
on:
  pull_request:
    branches: [main]
jobs:
  rust:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo test
"#;
    let parsed_std_pr =
        parse_ci_workflow_blob(".github/workflows/stdpr.yml", std_pr_wf.as_bytes()).unwrap();
    let rust_tsf = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
requires = ["linux", "rust"]
timeout_minutes = 10
[[check_groups]]
name = "rust"
os = "linux"
requires = ["rust"]
checks = [{ name = "test", tier = "hermetic", cmd = "cargo test" }]
"#,
    )
    .unwrap();
    let default_target_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![parsed_std_pr],
        repo_config: rust_tsf,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: SharedOnboardingCiPlanOptions::default().pr_verification_target,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&default_target_plan)[&(".github/workflows/stdpr.yml", "rust")].disposition,
        CiDisposition::Blocked,
        "P1-6: default PullRequestHead vs ProposedMerge checkout MUST block until acknowledged"
    );

    // P1-6: Explicit `actions/checkout` `with.ref: main` on a repo with `base_branch = "develop"`
    // MUST fail closed, while `with.ref: develop` succeeds as `BaseBranch`!
    let dev_tsf = RepoConfig::from_toml_str(
        r#"version = 2
[git]
base_branch = "develop"
branch_prefix = "tsf/"
[runner]
os = "linux"
requires = ["linux", "rust"]
timeout_minutes = 10
[[check_groups]]
name = "rust"
os = "linux"
requires = ["rust"]
checks = [{ name = "test", tier = "hermetic", cmd = "cargo test" }]
"#,
    )
    .unwrap();
    let wrong_base_wf = r#"name: PushMainRef
on:
  push:
    branches: [develop]
jobs:
  rust:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: main
      - run: cargo test
"#;
    let parsed_wrong_base = parse_ci_workflow_blob_for_base_branch(
        ".github/workflows/wrong-base.yml",
        wrong_base_wf.as_bytes(),
        Some("develop"),
    )
    .unwrap();
    let wrong_base_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![parsed_wrong_base],
        repo_config: dev_tsf.clone(),
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::PullRequestHead,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&wrong_base_plan)[&(".github/workflows/wrong-base.yml", "rust")].disposition,
        CiDisposition::Blocked,
        "P1-6: `ref: main` when `base_branch = develop` MUST NOT be treated as BaseBranch"
    );

    let right_base_wf = wrong_base_wf.replace("ref: main", "ref: develop");
    let parsed_right_base = parse_ci_workflow_blob_for_base_branch(
        ".github/workflows/right-base.yml",
        right_base_wf.as_bytes(),
        Some("develop"),
    )
    .unwrap();
    let right_base_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![parsed_right_base],
        repo_config: dev_tsf,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::PullRequestHead,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&right_base_plan)[&(".github/workflows/right-base.yml", "rust")].disposition,
        CiDisposition::Migrated,
        "P1-6: `ref: develop` when `base_branch = develop` MUST classify as BaseBranch"
    );

    // 3. P1-7: Trailing-slash `artifacts_on_failure = ["web/test-results/"]` MUST fail closed, AND
    //    `if: always()` upload-artifact MUST fail closed until acknowledged!
    let always_art_wf = r#"name: AlwaysArtifacts
on:
  pull_request:
    branches: [main]
jobs:
  e2e:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: npx playwright install --with-deps chromium
      - run: npx playwright test
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: results
          path: web/test-results/
"#;
    let parsed_always_art =
        parse_ci_workflow_blob(".github/workflows/always-art.yml", always_art_wf.as_bytes())
            .unwrap();
    let trailing_slash_tsf = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
requires = ["linux", "playwright-chromium"]
timeout_minutes = 10
[[check_groups]]
name = "e2e"
os = "linux"
requires = ["playwright-chromium"]
checks = [{ name = "pw", tier = "hermetic", cmd = "npx playwright test" }]
artifacts_on_failure = ["web/test-results/"]
"#,
    )
    .unwrap();
    let trailing_slash_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![parsed_always_art.clone()],
        repo_config: trailing_slash_tsf,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_artifact_condition_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&trailing_slash_plan)[&(".github/workflows/always-art.yml", "e2e")].disposition,
        CiDisposition::Blocked,
        "P1-7: trailing-slash `web/test-results/` matches 0 files in real runner and MUST fail closed"
    );

    let recursive_glob_tsf = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
requires = ["linux", "playwright-chromium"]
timeout_minutes = 10
[[check_groups]]
name = "e2e"
os = "linux"
requires = ["playwright-chromium"]
checks = [{ name = "pw", tier = "hermetic", cmd = "npx playwright test" }]
artifacts_on_failure = ["web/test-results/**"]
"#,
    )
    .unwrap();
    let unacked_always_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![parsed_always_art.clone()],
        repo_config: recursive_glob_tsf.clone(),
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&unacked_always_plan)[&(".github/workflows/always-art.yml", "e2e")].disposition,
        CiDisposition::Blocked,
        "P1-7: `if: always()` upload MUST NOT be credited by failure-only artifacts_on_failure without ack"
    );
    let acked_always_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![parsed_always_art],
        repo_config: recursive_glob_tsf,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_artifact_condition_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&acked_always_plan)[&(".github/workflows/always-art.yml", "e2e")].disposition,
        CiDisposition::Migrated
    );

    // 4. P2-6: Native `x86_64` Check group beats `arm64` Check group on an `x86_64` workflow job
    //    even when the `arm64` group is lexicographically earlier (`aaa-arm64` vs `zzz-x64`)!
    let dual_arch_hosts = vec![
        platform(
            "linux-arm64",
            "docker",
            "studio-linux",
            "linux",
            "arm64",
            RunnerIsolationProfile::ContainerEgressGuarded,
            &["linux", "arm64", "rust"],
        ),
        platform(
            "linux-x64",
            "docker",
            "studio-linux",
            "linux",
            "x86_64",
            RunnerIsolationProfile::ContainerEgressGuarded,
            &["linux", "x86_64", "rust"],
        ),
    ];
    let dual_arch_tsf = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
requires = ["linux", "rust"]
timeout_minutes = 10
[[check_groups]]
name = "aaa-arm64"
os = "linux"
arch = "arm64"
requires = ["rust"]
checks = [{ name = "test", tier = "hermetic", cmd = "cargo test" }]
[[check_groups]]
name = "zzz-x64"
os = "linux"
arch = "x86_64"
requires = ["rust"]
checks = [{ name = "test", tier = "hermetic", cmd = "cargo test" }]
"#,
    )
    .unwrap();
    let x64_wf = parse_ci_workflow_blob(
        ".github/workflows/x64-rank.yml",
        b"name: Rank\non:\n  pull_request:\n    branches: [main]\njobs:\n  rust:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let ranked_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![x64_wf],
        repo_config: dual_arch_tsf,
        host_platforms: dual_arch_hosts,
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::ProposedMerge,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments::default(),
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    let ranked_cov = cov_by_key(&ranked_plan)[&(".github/workflows/x64-rank.yml", "rust")];
    assert_eq!(
        ranked_cov.disposition,
        CiDisposition::Migrated,
        "P2-6: native x86_64 candidate MUST beat arm64 candidate instead of blocking"
    );
    assert_eq!(ranked_cov.target_check_group.as_deref(), Some("zzz-x64"));
}

#[test]
fn codex_r4_p1_1_to_p1_6_and_p2_5_p2_6_regression_suite() {
    use tsf_adapters::ci_workflow_parser::{
        InspectedHostPlatformContext, SharedOnboardingCiPlanOptions,
        plan_onboarding_ci_migration_for_workspace, validate_live_pr_verification_target,
    };

    // 1. P1-1: Caller-selected revision target CANNOT override actual PullRequestHead execution!
    assert!(validate_live_pr_verification_target(VerificationTarget::PullRequestHead).is_ok());
    assert!(
        validate_live_pr_verification_target(VerificationTarget::ProposedMerge).is_err(),
        "P1-1: ProposedMerge override MUST fail closed"
    );
    assert!(
        validate_live_pr_verification_target(VerificationTarget::BaseBranch).is_err(),
        "P1-1: BaseBranch override MUST fail closed"
    );
    let tmp_ws = tempfile::tempdir().unwrap();
    let wf_dir = tmp_ws.path().join(".github/workflows");
    std::fs::create_dir_all(&wf_dir).unwrap();
    std::fs::write(
        wf_dir.join("ci.yml"),
        "name: CI\non:\n  pull_request:\n    branches: [main]\njobs:\n  rust:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let rust_tsf = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
requires = ["linux", "rust"]
timeout_minutes = 10
[[check_groups]]
name = "rust"
os = "linux"
requires = ["rust"]
checks = [{ name = "test", tier = "hermetic", cmd = "cargo test" }]
"#,
    )
    .unwrap();
    let host_ctx = InspectedHostPlatformContext::new(
        host_platforms_without_tart_linux(),
        default_capacity_groups(),
    );
    let override_opts = SharedOnboardingCiPlanOptions {
        pr_verification_target: VerificationTarget::ProposedMerge,
        ..SharedOnboardingCiPlanOptions::default()
    };
    let override_err =
        plan_onboarding_ci_migration_for_workspace(tmp_ws.path(), &rust_tsf, &host_ctx, &override_opts)
            .unwrap_err();
    assert!(
        override_err.to_string().contains("PullRequestHead"),
        "P1-1: shared workspace planner MUST reject ProposedMerge override, got: {override_err}"
    );

    // 2. P1-2: Shell compound control flow (`if false; then cargo test; fi`), `&& ... || true`
    //    chains (`cargo test && echo passed || true`), and `test -s report.json` assertions!
    let simple_rust_wf = parse_ci_workflow_blob(
        ".github/workflows/rust.yml",
        b"name: Rust\non:\n  pull_request:\n    branches: [main]\njobs:\n  rust:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    for bad_cmd in [
        "if false; then cargo test; fi",
        "cargo test && echo passed || true",
        "for x in a; do cargo test; done",
    ] {
        let bad_tsf = RepoConfig::from_toml_str(&format!(
            r#"version = 2
[runner]
os = "linux"
requires = ["linux", "rust"]
timeout_minutes = 10
[[check_groups]]
name = "rust"
os = "linux"
requires = ["rust"]
checks = [{{ name = "bad", tier = "hermetic", cmd = "{bad_cmd}" }}]
"#
        ))
        .unwrap();
        let bad_plan = plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![simple_rust_wf.clone()],
            repo_config: bad_tsf,
            host_platforms: host_platforms_without_tart_linux(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: false,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                ..Default::default()
            },
            include_proposed_edits: false,
            observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
        })
        .unwrap();
        assert_eq!(
            cov_by_key(&bad_plan)[&(".github/workflows/rust.yml", "rust")].disposition,
            CiDisposition::Blocked,
            "P1-2: unenforced/conditional shell command `{bad_cmd}` MUST NOT satisfy unconditional `cargo test`"
        );
    }

    // P1-2: `test -s report.json` MUST be preserved as a verification responsibility!
    let test_assert_wf = parse_ci_workflow_blob(
        ".github/workflows/assert.yml",
        b"name: Assert\non:\n  pull_request:\n    branches: [main]\njobs:\n  verify:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test && test -s report.json\n",
    )
    .unwrap();
    let missing_test_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![test_assert_wf.clone()],
        repo_config: rust_tsf.clone(),
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::PullRequestHead,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_verification_target_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&missing_test_plan)[&(".github/workflows/assert.yml", "verify")].disposition,
        CiDisposition::Blocked,
        "P1-2: omitting `test -s report.json` MUST refuse Migrated"
    );
    let with_test_tsf = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
requires = ["linux", "rust"]
timeout_minutes = 10
[[check_groups]]
name = "verify"
os = "linux"
requires = ["rust"]
checks = [{ name = "all", tier = "hermetic", cmd = "cargo test && [ -s report.json ]" }]
"#,
    )
    .unwrap();
    let with_test_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![test_assert_wf],
        repo_config: with_test_tsf,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::PullRequestHead,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_verification_target_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&with_test_plan)[&(".github/workflows/assert.yml", "verify")].disposition,
        CiDisposition::Migrated
    );

    // 3. P1-3: Checkout parity enforces `with.repository`, `with.path`, and multiple checkouts!
    for (label, wf_yaml) in [
        (
            "external repository",
            "name: ExtRepo\non:\n  pull_request:\n    branches: [main]\njobs:\n  rust:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          repository: other-org/other-repo\n      - run: cargo test\n",
        ),
        (
            "non-root path",
            "name: SubPath\non:\n  pull_request:\n    branches: [main]\njobs:\n  rust:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          path: nested/app\n      - run: cargo test\n",
        ),
        (
            "multiple checkouts",
            "name: MultiCheckout\non:\n  pull_request:\n    branches: [main]\njobs:\n  rust:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
        ),
    ] {
        let parsed = parse_ci_workflow_blob(".github/workflows/co.yml", wf_yaml.as_bytes()).unwrap();
        let plan = plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![parsed],
            repo_config: rust_tsf.clone(),
            host_platforms: host_platforms_without_tart_linux(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: false,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                ..Default::default()
            },
            include_proposed_edits: false,
            observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
        })
        .unwrap();
        assert_eq!(
            cov_by_key(&plan)[&(".github/workflows/co.yml", "rust")].disposition,
            CiDisposition::Blocked,
            "P1-3: actions/checkout with {label} MUST block fail-closed"
        );
    }

    // 4. P1-4: `gh workflow run` (external CD dispatch) AND `docker/build-push-action` with
    //    `outputs: type=registry` MUST classify as release/publish (`Retained`)!
    let gh_dispatch_wf = parse_ci_workflow_blob(
        ".github/workflows/cd.yml",
        b"name: CD\non:\n  pull_request:\n    branches: [main]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  trigger-cd:\n    runs-on: ubuntu-latest\n    needs: test\n    steps:\n      - run: gh workflow run deploy.yml --repo owner/infra\n",
    )
    .unwrap();
    assert!(
        gh_dispatch_wf.inventory.is_release_workflow,
        "P1-4: `gh workflow run` MUST mark workflow as release/deploy (Retained)"
    );
    let registry_outputs_wf = parse_ci_workflow_blob(
        ".github/workflows/oci.yml",
        b"name: OCI\non:\n  pull_request:\n    branches: [main]\njobs:\n  image:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          context: .\n          push: false\n          outputs: type=registry,name=ghcr.io/owner/app:pr\n",
    )
    .unwrap();
    assert!(
        registry_outputs_wf.inventory.is_release_workflow,
        "P1-4: `docker/build-push-action` with `outputs: type=registry` MUST mark workflow as release/publish"
    );

    // 5. P1-5: `reports/result.json` MUST NOT match `reports/result.json/**`, AND explicit
    //    artifacts deeper than collector `-maxdepth 6` MUST NOT receive coverage!
    let file_art_wf = parse_ci_workflow_blob(
        ".github/workflows/art.yml",
        b"name: Art\non:\n  pull_request:\n    branches: [main]\njobs:\n  rust:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n      - uses: actions/upload-artifact@v4\n        if: failure()\n        with:\n          name: report\n          path: reports/result.json\n",
    )
    .unwrap();
    let bad_dir_glob_tsf = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
requires = ["linux", "rust"]
timeout_minutes = 10
[[check_groups]]
name = "rust"
os = "linux"
requires = ["rust"]
checks = [{ name = "test", tier = "hermetic", cmd = "cargo test" }]
artifacts_on_failure = ["reports/result.json/**"]
"#,
    )
    .unwrap();
    let file_art_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![file_art_wf],
        repo_config: bad_dir_glob_tsf,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::PullRequestHead,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_verification_target_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&file_art_plan)[&(".github/workflows/art.yml", "rust")].disposition,
        CiDisposition::Blocked,
        "P1-5: `reports/result.json/**` MUST NOT cover file `reports/result.json`"
    );

    let deep_art_wf = parse_ci_workflow_blob(
        ".github/workflows/deep.yml",
        b"name: Deep\non:\n  pull_request:\n    branches: [main]\njobs:\n  rust:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n      - uses: actions/upload-artifact@v4\n        if: failure()\n        with:\n          name: deep\n          path: a/b/c/d/e/f/g.json\n",
    )
    .unwrap();
    let any_json_tsf = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
requires = ["linux", "rust"]
timeout_minutes = 10
[[check_groups]]
name = "rust"
os = "linux"
requires = ["rust"]
checks = [{ name = "test", tier = "hermetic", cmd = "cargo test" }]
artifacts_on_failure = ["**/*.json"]
"#,
    )
    .unwrap();
    let deep_art_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![deep_art_wf],
        repo_config: any_json_tsf,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::PullRequestHead,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_verification_target_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&deep_art_plan)[&(".github/workflows/deep.yml", "rust")].disposition,
        CiDisposition::Blocked,
        "P1-5: depth-7 artifact path exceeds real collector `-maxdepth 6` and MUST fail closed"
    );

    // 6. P1-6: A single `xcodebuild test` MUST NOT satisfy BOTH `xcodebuild test` AND
    //    `xcodebuild test-without-building`!
    let dual_xcode_wf = parse_ci_workflow_blob(
        ".github/workflows/dual-xcode.yml",
        b"name: DualXcode\non:\n  pull_request:\n    branches: [main]\njobs:\n  ios:\n    runs-on: macos-15\n    steps:\n      - uses: actions/checkout@v4\n      - run: xcodebuild -project App.xcodeproj -scheme App test\n      - run: xcodebuild -project App.xcodeproj -scheme App test-without-building\n",
    )
    .unwrap();
    let single_xcode_tsf = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "macos"
arch = "arm64"
resources = "macos_slot"
requires = ["macos", "xcode", "ios-simulator"]
timeout_minutes = 20
[[check_groups]]
name = "ios"
os = "macos"
arch = "arm64"
resources = "macos_slot"
requires = ["macos", "xcode", "ios-simulator"]
checks = [{ name = "t1", tier = "simulator", cmd = "xcodebuild -project App.xcodeproj -scheme App test" }]
"#,
    )
    .unwrap();
    let single_xcode_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![dual_xcode_wf],
        repo_config: single_xcode_tsf,
        host_platforms: host_platforms_with_tart_linux_and_macos(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::PullRequestHead,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_verification_target_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&single_xcode_plan)[&(".github/workflows/dual-xcode.yml", "ios")].disposition,
        CiDisposition::Blocked,
        "P1-6: one `xcodebuild test` MUST NOT double-count for both `test` and `test-without-building`"
    );

    // 7. P2-5: Multi-OS matrix with custom dimension name (`runner: [ubuntu-latest, windows-latest]`)
    //    MUST classify as `is_multi_os_matrix = true` -> `Retained`!
    let custom_dim_wf = parse_ci_workflow_blob(
        ".github/workflows/multi-runner.yml",
        b"name: MultiRunner\non:\n  pull_request:\n    branches: [main]\njobs:\n  build:\n    runs-on: ${{ matrix.runner }}\n    strategy:\n      matrix:\n        runner: [ubuntu-latest, windows-latest]\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    assert!(
        custom_dim_wf.job_inspections["build"].is_multi_os_matrix,
        "P2-5: custom matrix dimension `runner: [ubuntu-latest, windows-latest]` MUST detect multi-OS"
    );
    let custom_dim_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![custom_dim_wf],
        repo_config: rust_tsf,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::PullRequestHead,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments::default(),
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&custom_dim_plan)[&(".github/workflows/multi-runner.yml", "build")].disposition,
        CiDisposition::Retained
    );

    // 8. P2-6: Malformed workflow structures (non-mapping step, malformed schedule, invalid
    //    selector shape) MUST fail closed with `InvalidWorkflowStructure` instead of silently skipping!
    for (label, bad_yaml) in [
        (
            "non-mapping step",
            "name: BadStep\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - just-a-string\n",
        ),
        (
            "malformed schedule",
            "name: BadSched\non:\n  schedule:\n    - bad_key: \"0 0 * * *\"\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo test\n",
        ),
        (
            "invalid selector shape",
            "name: BadSel\non:\n  pull_request:\n    branches:\n      nested: true\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo test\n",
        ),
    ] {
        let err = parse_ci_workflow_blob(".github/workflows/bad.yml", bad_yaml.as_bytes())
            .unwrap_err();
        assert!(
            matches!(err, CiWorkflowParseError::InvalidWorkflowStructure { .. }),
            "P2-6: {label} MUST return InvalidWorkflowStructure, got: {err:?}"
        );
    }
}

#[test]
fn codex_r5_p1_2_to_p1_6_and_p2_1_to_p2_4_regression_suite() {
    use tsf_adapters::ci_workflow_parser::{
        lookup_registered_project_fail_closed, resolve_effective_publish_base_checks_with_registered,
    };
    use tsf_policy::config::ProjectsConfig;
    use tsf_policy::identity::GitHostId;

    let rust_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Rust\non:\n  pull_request:\n    branches: [main]\njobs:\n  rust:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();

    // 1. P1-2: `exit 0; cargo test` MUST NOT satisfy unconditional `cargo test`!
    let exit_skip_tsf = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "rust"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [{ name = "t", tier = "hermetic", cmd = "exit 0; cargo test" }]
"#,
    )
    .unwrap();
    let exit_skip_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![rust_wf.clone()],
        repo_config: exit_skip_tsf,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::PullRequestHead,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_verification_target_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&exit_skip_plan)[&(".github/workflows/ci.yml", "rust")].disposition,
        CiDisposition::Blocked,
        "Round-5 P1-2: `exit 0; cargo test` MUST NOT receive credit for unconditional `cargo test`"
    );

    // 2. P1-3: Literal branch `ci/head.sha` MUST NOT classify as `PullRequestHead`, AND
    //    `git checkout main && cargo test` in workflow OR candidate MUST NOT get PR-head credit!
    let fake_head_ref_wf = parse_ci_workflow_blob_for_base_branch(
        ".github/workflows/fake-head.yml",
        b"name: FakeHead\non:\n  pull_request:\n    branches: [main]\njobs:\n  rust:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ci/head.sha\n      - run: cargo test\n",
        Some("main"),
    )
    .unwrap();
    assert_eq!(
        fake_head_ref_wf.inventory.checkout_target.get("rust"),
        None,
        "Round-5 P1-3: literal branch `ci/head.sha` MUST NOT classify as PullRequestHead"
    );

    let git_checkout_wf = parse_ci_workflow_blob(
        ".github/workflows/git-co.yml",
        b"name: GitCo\non:\n  pull_request:\n    branches: [main]\njobs:\n  rust:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: git checkout main && cargo test\n",
    )
    .unwrap();
    let plain_rust_tsf = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "rust"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [{ name = "t", tier = "hermetic", cmd = "cargo test" }]
"#,
    )
    .unwrap();
    let git_co_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![git_checkout_wf],
        repo_config: plain_rust_tsf,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::PullRequestHead,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_verification_target_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&git_co_plan)[&(".github/workflows/git-co.yml", "rust")].disposition,
        CiDisposition::Blocked,
        "Round-5 P1-3: workflow with `git checkout main && cargo test` MUST NOT match plain `cargo test`"
    );

    let git_co_candidate_tsf = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "rust"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [{ name = "t", tier = "hermetic", cmd = "git checkout main && cargo test" }]
"#,
    )
    .unwrap();
    let git_co_cand_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![rust_wf.clone()],
        repo_config: git_co_candidate_tsf,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::PullRequestHead,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_verification_target_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&git_co_cand_plan)[&(".github/workflows/ci.yml", "rust")].disposition,
        CiDisposition::Blocked,
        "Round-5 P1-3: candidate with `git checkout main && cargo test` MUST NOT get PR-head credit"
    );

    // 3. P1-4: Inline & step `env:` (`RUSTFLAGS="-D warnings" cargo check`) MUST NOT collapse into
    //    plain `cargo check`, and DOES migrate when candidate sets the exact same env!
    let env_wf = parse_ci_workflow_blob(
        ".github/workflows/env-check.yml",
        b"name: EnvCheck\non:\n  pull_request:\n    branches: [main]\njobs:\n  rust:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - env:\n          RUSTFLAGS: \"-D warnings\"\n        run: cargo check\n",
    )
    .unwrap();
    let plain_check_tsf = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "rust"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [{ name = "c", tier = "hermetic", cmd = "cargo check" }]
"#,
    )
    .unwrap();
    let env_mismatch_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![env_wf.clone()],
        repo_config: plain_check_tsf,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::PullRequestHead,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_verification_target_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&env_mismatch_plan)[&(".github/workflows/env-check.yml", "rust")].disposition,
        CiDisposition::Blocked,
        "Round-5 P1-4: plain `cargo check` MUST NOT satisfy `RUSTFLAGS=\"-D warnings\" cargo check`"
    );

    let env_match_tsf = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "rust"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [{ name = "c", tier = "hermetic", cmd = "RUSTFLAGS=\"-D warnings\" cargo check" }]
"#,
    )
    .unwrap();
    let env_match_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![env_wf],
        repo_config: env_match_tsf,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::PullRequestHead,
        publish_base_checks: false,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_verification_target_change: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&env_match_plan)[&(".github/workflows/env-check.yml", "rust")].disposition,
        CiDisposition::Migrated,
        "Round-5 P1-4: matching inline `RUSTFLAGS=\"-D warnings\" cargo check` MUST satisfy step env"
    );

    // 4. P1-5: Repo lives at `/workspace/<repo>/...`, so `find . -maxdepth 6` allows at most
    //    5 repo-relative path components! Both 6-component `a/b/c/d/e/f.json` AND recursive
    //    `a/b/c/d/e/f/**/*.zip` MUST fail closed, while 5-component `a/b/c/d/*.json` succeeds!
    for (label, art_path, cfg_glob, expect_migrated) in [
        ("depth-6 exact file", "a/b/c/d/e/f.json", "a/b/c/d/e/f.json", false),
        ("depth-7 recursive glob", "a/b/c/d/e/f/**/*.zip", "a/b/c/d/e/f/**/*.zip", false),
        ("depth-5 directory glob", "a/b/c/d/", "a/b/c/d/**", true),
    ] {
        let yaml = format!(
            "name: Depth\non:\n  pull_request:\n    branches: [main]\njobs:\n  rust:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n      - if: failure()\n        uses: actions/upload-artifact@v4\n        with:\n          path: {art_path}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/depth.yml", yaml.as_bytes()).unwrap();
        let tsf = RepoConfig::from_toml_str(&format!(
            r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "rust"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [{{ name = "t", tier = "hermetic", cmd = "cargo test" }}]
artifacts_on_failure = ["{cfg_glob}"]
"#
        ))
        .unwrap();
        let plan = plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: tsf,
            host_platforms: host_platforms_without_tart_linux(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: false,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                ..Default::default()
            },
            include_proposed_edits: false,
            observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
        })
        .unwrap();
        let disp = cov_by_key(&plan)[&(".github/workflows/depth.yml", "rust")].disposition;
        assert_eq!(
            disp,
            if expect_migrated {
                CiDisposition::Migrated
            } else {
                CiDisposition::Blocked
            },
            "Round-5 P1-5 ({label}): unexpected disposition {disp:?}"
        );
    }

    // 5. P1-6: Matrix expansion in `runs-on: [self-hosted, "${{ matrix.os }}", ARM64]` MUST
    //    preserve fixed labels (`self-hosted` and `ARM64` -> `target_arch == "arm64"`)!
    let matrix_arm_wf = parse_ci_workflow_blob(
        ".github/workflows/matrix-arm.yml",
        b"name: MatrixArm\non:\n  pull_request:\n    branches: [main]\njobs:\n  build:\n    runs-on: [self-hosted, \"${{ matrix.os }}\", ARM64]\n    strategy:\n      matrix:\n        os: [linux]\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let build_insp = &matrix_arm_wf.job_inspections["build"];
    assert_eq!(build_insp.target_os, "linux");
    assert_eq!(
        build_insp.target_arch, "arm64",
        "Round-5 P1-6: in-place matrix expansion MUST preserve fixed ARM64 label"
    );

    // 6. P2-1: `resolve_effective_publish_base_checks_with_registered` rejects draft vs registered
    //    `publish_base_checks` disagreement fail-closed!
    let mk_entry = |id: &str, pbc: bool| {
        ProjectsConfig::from_toml_str(&format!(
            r#"version = 1
[[projects]]
project_id = "{id}"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 1
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 1
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr"
role = "primary"
[projects.ci]
publish_base_checks = {pbc}
"#
        ))
        .unwrap()
        .projects
        .remove(0)
    };
    let reg_false = mk_entry("shelfarr-reg", false);
    let draft_true = mk_entry("shelfarr-draft", true);
    let conflict_err =
        resolve_effective_publish_base_checks_with_registered(None, Some(&draft_true), Some(&reg_false))
            .unwrap_err();
    assert!(
        conflict_err.contains("conflicts with registered project"),
        "Round-5 P2-1: expected draft-vs-registered conflict, got: {conflict_err}"
    );

    // 7. P2-2: `lookup_registered_project_fail_closed` enforces GitHostId identity (a Forgejo
    //    entry with the same `owner/repo` does NOT match GitHub) AND fails closed on corrupt TOML!
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("projects.toml"),
        r#"version = 1
[[projects]]
project_id = "forgejo-shelfarr"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 1
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 1
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr"
role = "primary"
git_host = "forgejo-internal"
[projects.ci]
publish_base_checks = true
"#,
    )
    .unwrap();
    let gh_lookup = lookup_registered_project_fail_closed(
        tmp.path(),
        &GitHostId::github(),
        "mikeacjones/shelfarr",
    )
    .unwrap();
    assert!(
        gh_lookup.is_none(),
        "Round-5 P2-2: Forgejo repo with same slug MUST NOT match GitHub lookup"
    );
    let fj_lookup = lookup_registered_project_fail_closed(
        tmp.path(),
        &GitHostId("forgejo-internal".into()),
        "mikeacjones/shelfarr",
    )
    .unwrap();
    assert_eq!(
        fj_lookup.as_ref().map(|p| p.project_id.as_str()),
        Some("forgejo-shelfarr")
    );
    std::fs::write(tmp.path().join("projects.toml"), "not valid = [toml").unwrap();
    assert!(
        lookup_registered_project_fail_closed(
            tmp.path(),
            &GitHostId::github(),
            "mikeacjones/shelfarr",
        )
        .is_err(),
        "Round-5 P2-2: corrupt projects.toml MUST fail closed"
    );

    // 8. P2-3: External repository dispatch via `gh api .../dispatches` MUST classify as
    //    `is_release_workflow = true` -> `Retained`!
    let dispatch_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Dispatch\non:\n  push:\n    branches: [main]\njobs:\n  notify:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: gh api /repos/mikeacjones/nas-management/dispatches -f event_type=deploy\n",
    )
    .unwrap();
    assert!(
        dispatch_wf.inventory.is_release_workflow,
        "Round-5 P2-3: `gh api /repos/.../dispatches` MUST mark workflow as release/deploy"
    );

    // 9. P2-4: Malformed step field shapes (`- run: [cargo, clippy]` or empty step `{}`) MUST
    //    fail closed with `InvalidWorkflowStructure` instead of silently dropping responsibilities!
    for (label, bad_yaml) in [
        (
            "sequence run field",
            "name: BadRun\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: [cargo, clippy]\n",
        ),
        (
            "step missing run and uses",
            "name: EmptyStep\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - name: only a name\n",
        ),
        (
            "non-map env field",
            "name: BadEnv\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo test\n        env: [A, B]\n",
        ),
    ] {
        let err = parse_ci_workflow_blob(".github/workflows/bad-step.yml", bad_yaml.as_bytes())
            .unwrap_err();
        assert!(
            matches!(err, CiWorkflowParseError::InvalidWorkflowStructure { .. }),
            "Round-5 P2-4 ({label}): expected InvalidWorkflowStructure, got: {err:?}"
        );
    }
}

#[test]
fn codex_r6_p1_2_to_p1_6_and_p2_2_to_p2_5_regression_suite() {
    use tsf_adapters::ci_workflow_parser::inspect_ci_workflows_from_git_commit_for_base_branch;
    use tsf_adapters::crypto::sha256_hex;

    let rust_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Rust\non:\n  pull_request:\n    branches: [main]\njobs:\n  rust:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let acks = CiMigrationOperatorAcknowledgments {
        acknowledge_architecture_change: true,
        acknowledge_verification_target_change: true,
        ..Default::default()
    };
    let plan_for_cmd = |wf: tsf_policy::ci_migration::ParsedCiWorkflow, cmd: &str, prep: &[&str]| {
        let prep_toml = if prep.is_empty() {
            String::new()
        } else {
            let items: Vec<String> = prep
                .iter()
                .map(|p| format!("{p:?}"))
                .collect();
            format!("prep_commands = [{}]\n", items.join(", "))
        };
        let tsf = RepoConfig::from_toml_str(&format!(
            "version = 2\n[runner]\nos = \"linux\"\nresources = \"standard\"\nrequires = [\"rust\"]\ntimeout_minutes = 15\n[[check_groups]]\nname = \"rust\"\nos = \"linux\"\nresources = \"standard\"\nrequires = [\"rust\"]\n{prep_toml}checks = [{{ name = \"t\", tier = \"hermetic\", cmd = {cmd:?} }}]\n"
        ))
        .unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: tsf,
            host_platforms: host_platforms_without_tart_linux(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: false,
            acknowledgments: acks.clone(),
            include_proposed_edits: false,
            observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
        })
        .unwrap()
    };

    // 1. P1-2: Sequential `;` / newline commands under `sh -c` WITHOUT active `set -e` MUST NOT
    //    receive unconditional credit (`cargo test; echo done` exits 0 even if `cargo test` fails!).
    for (label, cmd, expect_migrated) in [
        ("semicolon without set -e", "cargo test; echo done", false),
        ("newline without set -e", "cargo test\necho done", false),
        ("set +e disables errexit", "set -e; set +e; cargo test; echo done", false),
        ("set -e propagates failure", "set -e; cargo test; echo done", true),
        ("set -o errexit propagates failure", "set -o errexit\ncargo test\necho done", true),
        ("&& chain propagates failure", "cargo test && echo done", true),
    ] {
        let plan = plan_for_cmd(rust_wf.clone(), cmd, &[]);
        let disp = cov_by_key(&plan)[&(".github/workflows/ci.yml", "rust")].disposition;
        assert_eq!(
            disp,
            if expect_migrated {
                CiDisposition::Migrated
            } else {
                CiDisposition::Blocked
            },
            "Round-6 P1-2 ({label}): unexpected disposition {disp:?}"
        );
    }

    // 2. P1-3: Conditional early exits inside compound control flow (`if true; then exit 0; fi; cargo test`,
    //    `(exit 0); cargo test`, `false || exit 0; cargo test`) MUST prevent subsequent commands from
    //    receiving unconditional credit!
    for (label, cmd) in [
        ("if-then exit", "set -e; if true; then exit 0; fi; cargo test"),
        ("subshell exit", "set -e; (exit 0); cargo test"),
        ("or-branch exit", "set -e; false || exit 0; cargo test"),
    ] {
        let plan = plan_for_cmd(rust_wf.clone(), cmd, &[]);
        assert_eq!(
            cov_by_key(&plan)[&(".github/workflows/ci.yml", "rust")].disposition,
            CiDisposition::Blocked,
            "Round-6 P1-3 ({label}): early exit MUST taint subsequent cargo test"
        );
    }

    // 3. P1-4: Revision-mutating git command in `prep_commands` OR in an earlier Check step MUST
    //    taint ALL subsequent Check steps in the Check group!
    let prep_mut_plan = plan_for_cmd(rust_wf.clone(), "cargo test", &["git checkout main"]);
    assert_eq!(
        cov_by_key(&prep_mut_plan)[&(".github/workflows/ci.yml", "rust")].disposition,
        CiDisposition::Blocked,
        "Round-6 P1-4: `prep_commands = [\"git checkout main\"]` MUST taint subsequent `cargo test`"
    );

    let multi_step_mut_tsf = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "rust"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [
  { name = "step1", tier = "hermetic", cmd = "git checkout main" },
  { name = "step2", tier = "hermetic", cmd = "cargo test" },
]
"#,
    )
    .unwrap();
    let multi_step_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![rust_wf.clone()],
        repo_config: multi_step_mut_tsf,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::PullRequestHead,
        publish_base_checks: false,
        acknowledgments: acks.clone(),
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    assert_eq!(
        cov_by_key(&multi_step_plan)[&(".github/workflows/ci.yml", "rust")].disposition,
        CiDisposition::Blocked,
        "Round-6 P1-4: earlier Check step `git checkout main` MUST taint later `cargo test` step"
    );

    // 4. P1-5: Standalone assignment `RUSTFLAGS=""` after `export RUSTFLAGS="-D warnings"` MUST
    //    invalidate the exported environment so `cargo check` no longer matches `RUSTFLAGS="-D warnings"`!
    let env_wf = parse_ci_workflow_blob(
        ".github/workflows/env-check.yml",
        b"name: EnvCheck\non:\n  pull_request:\n    branches: [main]\njobs:\n  rust:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - env:\n          RUSTFLAGS: \"-D warnings\"\n        run: cargo check\n",
    )
    .unwrap();
    let clobbered_env_plan = plan_for_cmd(
        env_wf,
        "set -e\nexport RUSTFLAGS=\"-D warnings\"\nRUSTFLAGS=\"\"\ncargo check",
        &[],
    );
    assert_eq!(
        cov_by_key(&clobbered_env_plan)[&(".github/workflows/env-check.yml", "rust")].disposition,
        CiDisposition::Blocked,
        "Round-6 P1-5: standalone `RUSTFLAGS=\"\"` MUST invalidate prior `export RUSTFLAGS=\"-D warnings\"`"
    );

    // 5. P1-6: Bracket-property matrix expressions `ubuntu-${{ matrix['image'] }}` expand cleanly
    //    when defined, AND unresolved `${{ ... }}` labels NEVER guess `x86_64`!
    let bracket_resolved = parse_ci_workflow_blob(
        ".github/workflows/bracket-ok.yml",
        b"name: BracketOk\non:\n  pull_request:\n    branches: [main]\njobs:\n  build:\n    runs-on: ubuntu-${{ matrix['image'] }}\n    strategy:\n      matrix:\n        image: [24.04-arm]\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    assert_eq!(bracket_resolved.job_inspections["build"].target_os, "linux");
    assert_eq!(
        bracket_resolved.job_inspections["build"].target_arch, "arm64",
        "Round-6 P1-6: bracket-property matrix['image'] = 24.04-arm MUST resolve to arm64"
    );

    let bracket_unresolved = parse_ci_workflow_blob(
        ".github/workflows/bracket-unresolved.yml",
        b"name: BracketUnresolved\non:\n  pull_request:\n    branches: [main]\njobs:\n  build:\n    runs-on: ubuntu-${{ matrix['image'] }}\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    assert_eq!(
        bracket_unresolved.job_inspections["build"].target_os, "unknown",
        "Round-6 P1-6: unresolved runs-on expression MUST NOT guess linux"
    );
    assert_eq!(
        bracket_unresolved.job_inspections["build"].target_arch, "unknown",
        "Round-6 P1-6: unresolved runs-on expression MUST NOT guess x86_64"
    );

    // 6. P2-2: Committed Git blob hash MUST match `git cat-file blob` (LF) even when `.gitattributes`
    //    converts the checked-out worktree file to CRLF!
    let git_tmp = tempfile::tempdir().unwrap();
    let repo_dir = git_tmp.path().join("crlf-repo");
    std::fs::create_dir_all(repo_dir.join(".github/workflows")).unwrap();
    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(&repo_dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run_git(&["init", "--initial-branch=main"]);
    run_git(&["config", "user.name", "TSF Test"]);
    run_git(&["config", "user.email", "tsf@example.com"]);
    run_git(&["config", "commit.gpgsign", "false"]);
    let lf_wf = "name: CrlfTest\non:\n  pull_request:\n    branches: [main]\njobs:\n  rust:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n";
    std::fs::write(repo_dir.join(".gitattributes"), "* text eol=crlf\n").unwrap();
    std::fs::write(repo_dir.join(".github/workflows/ci.yml"), lf_wf).unwrap();
    run_git(&["add", "-A"]);
    run_git(&["commit", "-m", "initial LF blob with eol=crlf"]);
    // Re-checkout worktree so `.gitattributes` converts `.github/workflows/ci.yml` to CRLF on disk!
    std::fs::remove_file(repo_dir.join(".github/workflows/ci.yml")).unwrap();
    run_git(&["checkout", "--", ".github/workflows/ci.yml"]);
    let worktree_bytes = std::fs::read(repo_dir.join(".github/workflows/ci.yml")).unwrap();
    assert!(
        worktree_bytes.windows(2).any(|w| w == b"\r\n"),
        "expected .gitattributes to convert worktree file to CRLF"
    );
    let head_sha = run_git(&["rev-parse", "HEAD"]);
    let expected_blob_sha = sha256_hex(lf_wf.as_bytes());
    let inspected_git =
        inspect_ci_workflows_from_git_commit_for_base_branch(&repo_dir, &head_sha, Some("main"))
            .unwrap();
    assert_eq!(inspected_git.len(), 1);
    assert_eq!(
        inspected_git[0].inventory.blob_sha256, expected_blob_sha,
        "Round-6 P2-2: committed Git blob SHA-256 MUST match LF blob, not CRLF worktree bytes"
    );

    // 7. P2-3: Requiring > 16 artifacts (exceeding real runner collector cap `MAX_COLLECTOR_ARTIFACTS = 16`)
    //    MUST fail closed to `Blocked`!
    let mut paths_17 = String::new();
    for i in 1..=17 {
        paths_17.push_str(&format!("            reports/file-{i}.log\n"));
    }
    let wf_17_yaml = format!(
        "name: ManyArts\non:\n  pull_request:\n    branches: [main]\njobs:\n  rust:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n      - if: failure()\n        uses: actions/upload-artifact@v4\n        with:\n          path: |\n{paths_17}"
    );
    let wf_17 = parse_ci_workflow_blob(".github/workflows/arts17.yml", wf_17_yaml.as_bytes()).unwrap();
    let tsf_17 = RepoConfig::from_toml_str(
        r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "rust"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [{ name = "t", tier = "hermetic", cmd = "cargo test" }]
artifacts_on_failure = ["reports/**"]
"#,
    )
    .unwrap();
    let plan_17 = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![wf_17],
        repo_config: tsf_17,
        host_platforms: host_platforms_without_tart_linux(),
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::PullRequestHead,
        publish_base_checks: false,
        acknowledgments: acks,
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
    })
    .unwrap();
    let entry_17 = cov_by_key(&plan_17)[&(".github/workflows/arts17.yml", "rust")];
    assert_eq!(
        entry_17.disposition,
        CiDisposition::Blocked,
        "Round-6 P2-3: 17 required artifacts exceeds 16-file collector limit and MUST be Blocked"
    );
    assert!(
        entry_17
            .blocking_reason
            .as_deref()
            .unwrap_or("")
            .contains("15 artifacts"),
        "expected 15-artifact guaranteed cap (1 of 16 reserved for omission diagnostics) in blocking_reason, got: {:?}",
        entry_17.blocking_reason
    );

    // 8. P2-4: Action-based repository dispatch (`peter-evans/repository-dispatch@v3`) MUST classify
    //    as `is_release_workflow = true` -> `Retained`!
    let action_dispatch_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: DispatchAction\non:\n  push:\n    branches: [main]\njobs:\n  notify:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: peter-evans/repository-dispatch@v3\n        with:\n          repository: mikeacjones/nas-management\n          event-type: deploy\n",
    )
    .unwrap();
    assert!(
        action_dispatch_wf.inventory.is_release_workflow,
        "Round-6 P2-4: peter-evans/repository-dispatch MUST mark workflow as release/deploy"
    );
    assert!(
        action_dispatch_wf.job_inspections["notify"]
            .downstream_references
            .contains(&"nas-management".to_string())
    );

    // 9. P2-5: Non-scalar `with:` inputs (`path: [a.zip, b.zip]`, `retention-days: { days: 5 }`)
    //    AND `upload-artifact` without `with.path` MUST fail closed with `InvalidWorkflowStructure`!
    for (label, bad_yaml) in [
        (
            "sequence with.path",
            "name: BadWithPath\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/upload-artifact@v4\n        with:\n          path: [a.zip, b.zip]\n",
        ),
        (
            "mapping with.retention-days",
            "name: BadRetention\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/upload-artifact@v4\n        with:\n          path: out.zip\n          retention-days:\n            days: 5\n",
        ),
        (
            "upload-artifact missing with.path",
            "name: MissingPath\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/upload-artifact@v4\n        with:\n          name: logs\n",
        ),
    ] {
        let err = parse_ci_workflow_blob(".github/workflows/bad-with.yml", bad_yaml.as_bytes())
            .unwrap_err();
        assert!(
            matches!(err, CiWorkflowParseError::InvalidWorkflowStructure { .. }),
            "Round-6 P2-5 ({label}): expected InvalidWorkflowStructure, got: {err:?}"
        );
    }
}

#[test]
fn codex_r7_p1_1_to_p1_6_and_p2_3_to_p2_5_regression_suite() {
    // 1. Round-7 P1-1: Git repo with ordinary `.github` sibling files (`.github/CODEOWNERS`,
    //    `.github/dependabot.yml`) alongside `.github/workflows/ci.yml` MUST inspect cleanly!
    {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        let run_git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(root)
                .args(args)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        run_git(&["init", "-b", "main"]);
        run_git(&["config", "user.email", "tsf-test@example.com"]);
        run_git(&["config", "user.name", "TSF Test"]);
        std::fs::create_dir_all(root.join(".github/workflows")).unwrap();
        std::fs::write(root.join(".github/CODEOWNERS"), "* @mikeacjones\n").unwrap();
        std::fs::write(root.join(".github/dependabot.yml"), "version: 2\nupdates: []\n").unwrap();
        std::fs::write(
            root.join(".github/workflows/ci.yml"),
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
        )
        .unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-m", "initial with .github sibling files"]);
        let head = run_git(&["rev-parse", "HEAD"]);

        let inspected =
            tsf_adapters::ci_workflow_parser::inspect_ci_workflows_from_git_commit_for_base_branch(
                root,
                &head,
                Some("main"),
            )
            .expect("Round-7 P1-1: .github/CODEOWNERS and .github/dependabot.yml MUST NOT fail committed workflow inspection");
        assert_eq!(inspected.len(), 1);
        assert_eq!(inspected[0].inventory.path, ".github/workflows/ci.yml");
    }

    let simple_wf_toml = |check_cmd: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 20
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [
  {{ name = "test", tier = "hermetic", cmd = {check_cmd:?} }},
]
"#
        )
    };
    let simple_ci = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let run_single = |wf: tsf_policy::ci_migration::ParsedCiWorkflow, toml_str: &str| {
        let cfg = RepoConfig::from_toml_str(toml_str).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: cfg,
            host_platforms: host_platforms_without_tart_linux(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: false,
            observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
        })
        .unwrap()
    };

    // 2. Round-7 P1-2: `set -e; cargo test && echo passed; echo done` (non-final `&&` exempt
    //    from POSIX `errexit`!) AND pipeline `cargo test | tee out.log` MUST fail closed (`Blocked`)!
    for (label, bad_cmd) in [
        ("errexit-exempt && before ;", "set -e; cargo test && echo passed; echo done"),
        ("pipeline without pipefail", "cargo test | tee out.log"),
        ("background operator &", "cargo test & echo ok"),
    ] {
        let plan = run_single(simple_ci.clone(), &simple_wf_toml(bad_cmd));
        assert_eq!(
            plan.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-7 P1-2 ({label}): candidate '{bad_cmd}' MUST NOT satisfy unconditional `cargo test`"
        );
    }

    // 3. Round-7 P1-3: Compound control flow (`case ... exit 0 ;; esac; cargo test`, `for ...`)
    //    MUST fail closed (`Blocked`) on BOTH candidate AND workflow sides!
    for (label, bad_cmd) in [
        ("case early exit", "case yes in yes) exit 0 ;; esac; cargo test"),
        ("for loop", "for x in a; do cargo test; done"),
        ("subshell group", "(cargo test)"),
        ("command substitution", "echo $(cargo test)"),
    ] {
        let plan = run_single(simple_ci.clone(), &simple_wf_toml(bad_cmd));
        assert_eq!(
            plan.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-7 P1-3 ({label}): compound shell '{bad_cmd}' MUST fail closed to Blocked"
        );
    }

    // 4. Round-7 P1-4: Git global options (`git -C . checkout main`, `git --git-dir=.git --work-tree=. reset --hard HEAD~1`)
    //    in Check steps AND `prep_commands` MUST taint revision parity (`Blocked`), while read-only
    //    `git -C . diff --exit-code` stays read-only and preserves its verification responsibility!
    for (label, bad_git_toml) in [
        (
            "git -C checkout in check",
            simple_wf_toml("git -C . checkout main && cargo test"),
        ),
        (
            "git --git-dir reset in prep_commands",
            r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 20
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
prep_commands = ["git --git-dir=.git --work-tree=. reset --hard HEAD~1"]
checks = [
  { name = "test", tier = "hermetic", cmd = "cargo test" },
]
"#
            .to_string(),
        ),
    ] {
        let plan = run_single(simple_ci.clone(), &bad_git_toml);
        assert_eq!(
            plan.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-7 P1-4 ({label}): mutating git invocation with global options MUST block migration"
        );
    }
    let git_diff_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: git -C . diff --exit-code\n",
    )
    .unwrap();
    let git_diff_plan_ok = run_single(git_diff_wf.clone(), &simple_wf_toml("git -C . diff --exit-code"));
    assert_eq!(
        git_diff_plan_ok.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-7 P1-4: read-only `git -C . diff --exit-code` matching workflow MUST migrate cleanly"
    );
    let git_diff_plan_missing = run_single(git_diff_wf, &simple_wf_toml("cargo test"));
    assert_eq!(
        git_diff_plan_missing.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-7 P1-4: omitting `git -C . diff --exit-code` MUST stay Blocked"
    );

    // 5. Round-7 P1-5: Conditional env/dir changes (`if true; then export ...; fi`, `if false; then cd web; fi`)
    //    MUST fail closed (`Blocked`) under the conservative supported-command grammar!
    let rustflags_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - env:\n          RUSTFLAGS: -D warnings\n        run: cargo check\n",
    )
    .unwrap();
    let cond_export_plan = run_single(
        rustflags_wf,
        &simple_wf_toml("if true; then export RUSTFLAGS='-D warnings'; fi; cargo check"),
    );
    assert_eq!(
        cond_export_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-7 P1-5: conditional `if true; then export ...; fi` MUST fail closed to Blocked"
    );

    // 6. Round-7 P1-6: `command cargo clippy` MUST retain its Clippy responsibility (omitting Clippy
    //    stays Blocked, including `cargo clippy` migrates!), while `command -v cargo` is ignored!
    let cmd_builtin_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: command -v cargo && command cargo clippy\n",
    )
    .unwrap();
    let cmd_builtin_blocked = run_single(cmd_builtin_wf.clone(), &simple_wf_toml("cargo test"));
    assert_eq!(
        cmd_builtin_blocked.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-7 P1-6: `command cargo clippy` MUST NOT be discarded — omitting Clippy MUST stay Blocked"
    );
    let cmd_builtin_migrated =
        run_single(cmd_builtin_wf, &simple_wf_toml("command -v cargo && cargo clippy"));
    assert_eq!(
        cmd_builtin_migrated.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-7 P1-6 & Round-16 P1-3: `command -v cargo` is preserved and `command cargo clippy` matches `cargo clippy`"
    );

    // 7. Round-7 P2-3: Self-hosted macOS without explicit arch (`[self-hosted, macOS]`) MUST
    //    classify `target_arch == "unknown"` (never guessing `arm64`)!
    let self_hosted_macos_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: MacOS\non: push\njobs:\n  ios:\n    runs-on: [self-hosted, macOS]\n    steps:\n      - run: xcodebuild -version\n",
    )
    .unwrap();
    assert_eq!(
        self_hosted_macos_wf.job_inspections["ios"].target_arch,
        "unknown",
        "Round-7 P2-3: [self-hosted, macOS] without explicit ARM64/X64 MUST classify arch='unknown'"
    );

    // 8. Round-7 P2-4 & Round-8 P1-8: Starvation-free per-pattern collector quota!
    //    - Sharing ONE wildcard capture pattern (`reports/**`) across 2 required artifacts
    //      (`reports/a/**` + `reports/b/**`) MUST fail closed (`Blocked`).
    //    - Giving each required artifact its own dedicated pattern (`["reports/**", "summary.txt"]`)
    //      guarantees `16 / 2 = 8` slots per pattern and migrates cleanly!
    let shared_glob_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Artifacts\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n      - uses: actions/upload-artifact@v4\n        if: failure()\n        with:\n          name: out\n          path: |\n            reports/a/**\n            reports/b/**\n",
    )
    .unwrap();
    let shared_glob_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 20
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
artifacts_on_failure = ["reports/**"]
checks = [
  { name = "test", tier = "hermetic", cmd = "cargo test" },
]
"#;
    let shared_plan = run_single(shared_glob_wf, shared_glob_toml);
    assert_eq!(
        shared_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-7 P2-4 / Round-8 P1-8: two required artifacts sharing ONE wildcard pattern MUST fail closed"
    );

    let dedicated_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Artifacts\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n      - uses: actions/upload-artifact@v4\n        if: failure()\n        with:\n          name: out\n          path: |\n            reports/**\n            summary.txt\n",
    )
    .unwrap();
    let dedicated_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 20
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
artifacts_on_failure = ["reports/**", "summary.txt", "summary.txt/**"]
checks = [
  { name = "test", tier = "hermetic", cmd = "cargo test" },
]
"#;
    let dedicated_plan = run_single(dedicated_wf, dedicated_toml);
    assert_eq!(
        dedicated_plan.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-8 P1-8: dedicated patterns (base_quota = 8 each) MUST migrate cleanly without starvation"
    );

    // 9. Round-7 P2-5: Step declaring BOTH `run:` and `uses:`, AND `with.outputs` as a YAML
    //    sequence MUST both fail closed with `InvalidWorkflowStructure`!
    for (label, bad_yaml) in [
        (
            "step with both run and uses",
            "name: DualStep\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        run: cargo test\n",
        ),
        (
            "sequence with.outputs",
            "name: SeqOutputs\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: docker/build-push-action@v6\n        with:\n          context: .\n          outputs: [type=registry]\n",
        ),
    ] {
        let err = parse_ci_workflow_blob(".github/workflows/bad-r7.yml", bad_yaml.as_bytes())
            .unwrap_err();
        assert!(
            matches!(err, CiWorkflowParseError::InvalidWorkflowStructure { .. }),
            "Round-7 P2-5 ({label}): expected InvalidWorkflowStructure, got: {err:?}"
        );
    }
}

#[test]
fn codex_r8_p1_1_to_p1_8_and_p2_1_p2_3_p2_6_regression_suite() {
    let make_toml = |check_cmd: &str, artifacts: &[&str]| {
        let arts_line = if artifacts.is_empty() {
            String::new()
        } else {
            let quoted: Vec<String> = artifacts.iter().map(|a| format!("{a:?}")).collect();
            format!("artifacts_on_failure = [{}]\n", quoted.join(", "))
        };
        format!(
            "version = 2\n[runner]\nos = \"linux\"\nresources = \"standard\"\nrequires = [\"rust\"]\ntimeout_minutes = 20\n[[check_groups]]\nname = \"unit\"\nos = \"linux\"\nresources = \"standard\"\nrequires = [\"rust\"]\n{arts_line}checks = [\n  {{ name = \"test\", tier = \"hermetic\", cmd = {check_cmd:?} }},\n]\n"
        )
    };
    let run_single = |wf: tsf_policy::ci_migration::ParsedCiWorkflow, toml_str: &str| {
        let cfg = RepoConfig::from_toml_str(toml_str).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: cfg,
            host_platforms: host_platforms_without_tart_linux(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: false,
            observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
        })
        .unwrap()
    };
    let simple_ci = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();

    // 1. Round-8 P1-1: Restrict `set` to explicit allowlisted safe forms (`set -n`, `set -- -e`,
    //    `set +e`, `set -x` MUST fail closed; `set -e` / `set -euo pipefail` MUST pass!).
    for (label, bad_set_cmd) in [
        ("set -n (noexec)", "set -n; cargo test"),
        ("set -- -e (positional arg)", "set -- -e; cargo test; echo done"),
        ("set +e (disable errexit)", "set +e; cargo test; echo done"),
        ("set -x (xtrace)", "set -x; cargo test"),
    ] {
        let plan = run_single(simple_ci.clone(), &make_toml(bad_set_cmd, &[]));
        assert_eq!(
            plan.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-8 P1-1 ({label}): '{bad_set_cmd}' MUST fail closed to Blocked"
        );
    }
    for good_set_cmd in ["set -e; cargo test", "set -euo pipefail; cargo test"] {
        let plan = run_single(simple_ci.clone(), &make_toml(good_set_cmd, &[]));
        assert_eq!(
            plan.coverage_entries[0].disposition,
            CiDisposition::Migrated,
            "Round-8 P1-1: allowlisted '{good_set_cmd}' MUST migrate cleanly"
        );
    }

    // 2. Round-8 P1-2: Preserve structured argv boundaries — `test -s report.json` and
    //    `test "-s report.json"` MUST NEVER collide!
    let test_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: TestArgv\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: test -s report.json\n",
    )
    .unwrap();
    let collided_plan = run_single(test_wf.clone(), &make_toml("test \"-s report.json\"", &[]));
    assert_eq!(
        collided_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-8 P1-2: `test \"-s report.json\"` (1 arg) MUST NOT satisfy `test -s report.json` (2 args)"
    );
    let exact_test_plan = run_single(test_wf, &make_toml("test -s report.json", &[]));
    assert_eq!(
        exact_test_plan.coverage_entries[0].disposition,
        CiDisposition::Migrated
    );

    // 3. Round-8 P1-3: Executable basename normalization — `/usr/bin/git checkout HEAD~1` MUST
    //    be classified as revision-mutating Git (`Blocked`)!
    let abs_git_plan = run_single(
        simple_ci.clone(),
        &make_toml("/usr/bin/git checkout HEAD~1 && cargo test", &[]),
    );
    assert_eq!(
        abs_git_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-8 P1-3: `/usr/bin/git checkout HEAD~1` MUST set git_head_mutated and block migration"
    );

    // 4. Round-8 P1-4: Unexpanded shell variable references MUST fail closed (`FILTER=full; cargo test "$FILTER"`
    //    MUST NOT match `FILTER=smoke; cargo test "$FILTER"`), while single-quoted literal `$` is safe!
    let var_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: VarCheck\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          FILTER=full\n          cargo test \"$FILTER\"\n",
    )
    .unwrap();
    let var_plan = run_single(var_wf, &make_toml("set -e; FILTER=smoke; cargo test \"$FILTER\"", &[]));
    assert_eq!(
        var_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-8 P1-4: unexpanded `$FILTER` MUST fail closed so different variable values never alias"
    );
    let single_quote_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: LiteralDollar\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test '$LITERAL'\n",
    )
    .unwrap();
    let sq_plan = run_single(single_quote_wf, &make_toml("cargo test '$LITERAL'", &[]));
    assert_eq!(
        sq_plan.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-8 P1-4: single-quoted literal `'$LITERAL'` has no variable expansion and MUST migrate"
    );

    // 5. Round-8 P1-5: Sound working-directory transitions — `cd ..`, `cd /tmp`, bare `cd`, `cd -`,
    //    AND `cd web; npm run test` (without `set -e`) MUST ALL fail closed!
    let web_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: WebCd\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - working-directory: web\n        run: npm run test\n",
    )
    .unwrap();
    for (label, bad_cd) in [
        ("cd ; without set -e", "cd web; npm run test"),
        ("cd escaping root", "cd .. && cargo test"),
        ("cd absolute /tmp", "cd /tmp && cargo test"),
        ("bare cd", "cd && cargo test"),
        ("cd -", "cd - && cargo test"),
    ] {
        let wf = if label.contains("web") {
            web_wf.clone()
        } else {
            simple_ci.clone()
        };
        let plan = run_single(wf, &make_toml(bad_cd, &[]));
        assert_eq!(
            plan.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-8 P1-5 ({label}): '{bad_cd}' MUST fail closed to Blocked"
        );
    }
    let good_cd_plan = run_single(
        web_wf,
        "version = 2\n[runner]\nos = \"linux\"\nresources = \"standard\"\nrequires = [\"rust\", \"node22\"]\ntimeout_minutes = 20\n[[check_groups]]\nname = \"unit\"\nos = \"linux\"\nresources = \"standard\"\nrequires = [\"rust\", \"node22\"]\nchecks = [\n  { name = \"test\", tier = \"hermetic\", cmd = \"cd web && npm run test\" },\n]\n",
    );
    assert_eq!(
        good_cd_plan.coverage_entries[0].disposition,
        CiDisposition::Migrated
    );

    // 6. Round-8 P1-6: Status-bearing read-only `git ls-files --error-unmatch Cargo.lock` MUST be
    //    preserved as a verification responsibility (NEVER silently discarded)!
    let git_ls_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: GitAssert\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: git ls-files --error-unmatch Cargo.lock\n",
    )
    .unwrap();
    let missing_git_ls = run_single(git_ls_wf.clone(), &make_toml("cargo test", &[]));
    assert_eq!(
        missing_git_ls.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-8 P1-6: omitting `git ls-files --error-unmatch Cargo.lock` MUST stay Blocked"
    );
    let matched_git_ls = run_single(
        git_ls_wf,
        &make_toml("git ls-files --error-unmatch Cargo.lock", &[]),
    );
    assert_eq!(
        matched_git_ls.coverage_entries[0].disposition,
        CiDisposition::Migrated
    );

    // 7. Round-8 P1-7: Exact canonical action identity matching — `./.github/actions/cache` MUST
    //    NOT be ignored as `actions/cache` (`Blocked`)!
    let local_cache_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: LocalAction\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: ./.github/actions/cache\n      - run: cargo test\n",
    )
    .unwrap();
    let local_cache_plan = run_single(local_cache_wf, &make_toml("cargo test", &[]));
    assert_eq!(
        local_cache_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-8 P1-7: local action `./.github/actions/cache` MUST NOT match canonical `actions/cache`"
    );

    // 8. Round-8 P1-8 & P2-1:
    //    (a) Starvation-free collector selector guarantees `reports/result.json` even with 50 files
    //        under `logs/**`, AND guarantees 8 files from BOTH `web/playwright-report/**` and
    //        `web/test-results/**`!
    let mut mixed_candidates: Vec<String> = (1..=50).map(|i| format!("logs/log-{i:03}.txt")).collect();
    mixed_candidates.push("reports/result.json".to_string());
    let mixed_refs: Vec<&str> = mixed_candidates.iter().map(String::as_str).collect();
    let picked_mixed = tsf_adapters::runner_backend::select_starvation_free_failure_artifact_paths(
        &mixed_refs,
        &["logs/**".to_string(), "reports/result.json".to_string()],
        16,
    );
    assert_eq!(picked_mixed.len(), 16);
    assert!(
        picked_mixed.contains(&"reports/result.json".to_string()),
        "Round-8 P1-8: 50 files in logs/** MUST NOT starve reports/result.json: {picked_mixed:?}"
    );

    let mut pw_candidates: Vec<String> = (1..=30)
        .map(|i| format!("web/playwright-report/p-{i:02}.html"))
        .chain((1..=30).map(|i| format!("web/test-results/t-{i:02}.zip")))
        .collect();
    pw_candidates.sort();
    let pw_refs: Vec<&str> = pw_candidates.iter().map(String::as_str).collect();
    let picked_pw = tsf_adapters::runner_backend::select_starvation_free_failure_artifact_paths(
        &pw_refs,
        &[
            "web/test-results/**".to_string(),
            "web/playwright-report/**".to_string(),
        ],
        16,
    );
    assert_eq!(picked_pw.len(), 16);
    assert_eq!(
        picked_pw.iter().filter(|p| p.starts_with("web/test-results/")).count(),
        8
    );
    assert_eq!(
        picked_pw
            .iter()
            .filter(|p| p.starts_with("web/playwright-report/"))
            .count(),
        8
    );

    //    (b) Round-8 P2-1: Check group configuring 17 patterns (even when workflow requires only 1!)
    //        has guaranteed per-pattern quota `16 / 17 == 0` -> MUST fail closed (`Blocked`)!
    let one_art_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: OneArt\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n      - uses: actions/upload-artifact@v4\n        if: failure()\n        with:\n          name: res\n          path: reports/result.json\n",
    )
    .unwrap();
    let globs_17: Vec<String> = (1..=16)
        .map(|i| format!("extra/file-{i:02}.log"))
        .chain(std::iter::once("reports/result.json".to_string()))
        .collect();
    let globs_17_refs: Vec<&str> = globs_17.iter().map(String::as_str).collect();
    let over_configured_plan = run_single(one_art_wf, &make_toml("cargo test", &globs_17_refs));
    assert_eq!(
        over_configured_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-8 P2-1: 17 configured artifacts_on_failure patterns MUST fail closed even when workflow requires only 1"
    );

    // 9. Round-8 P2-3: Mutually exclusive `run:`/`uses:` raw key check catches `run: ""` and `run: null`!
    for (label, bad_step_yaml) in [
        (
            "uses + empty run",
            "name: DualEmpty\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        run: \"\"\n",
        ),
        (
            "uses + null run",
            "name: DualNull\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        run: null\n",
        ),
    ] {
        let err = parse_ci_workflow_blob(".github/workflows/bad-dual.yml", bad_step_yaml.as_bytes())
            .unwrap_err();
        assert!(
            matches!(err, CiWorkflowParseError::InvalidWorkflowStructure { .. }),
            "Round-8 P2-3 ({label}): expected InvalidWorkflowStructure, got: {err:?}"
        );
    }

    // 10. Round-8 P2-6: Committed symlink at `.github/workflows` MUST fail closed with
    //     `InvalidWorkflowPath` (no `-d` hiding mode `120000` symlinks!) while `.github/CODEOWNERS`
    //     sibling files alongside real `.github/workflows` continue to succeed!
    {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        let run_git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(root)
                .args(args)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        run_git(&["init", "-b", "main"]);
        run_git(&["config", "user.email", "tsf-test@example.com"]);
        run_git(&["config", "user.name", "TSF Test"]);
        std::fs::create_dir_all(root.join(".github")).unwrap();
        std::fs::create_dir_all(root.join("outside-workflows")).unwrap();
        std::fs::write(
            root.join("outside-workflows/ci.yml"),
            "name: Evil\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo test\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("../outside-workflows", root.join(".github/workflows")).unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-m", "commit symlinked .github/workflows"]);
        let head = run_git(&["rev-parse", "HEAD"]);

        let err =
            tsf_adapters::ci_workflow_parser::inspect_ci_workflows_from_git_commit_for_base_branch(
                root,
                &head,
                Some("main"),
            )
            .expect_err("Round-8 P2-6: committed symlink at .github/workflows MUST fail closed");
        assert!(
            matches!(err, CiWorkflowParseError::InvalidWorkflowPath { ref path, ref reason }
                if path == ".github/workflows" && reason.contains("symlinked")),
            "Round-8 P2-6: expected InvalidWorkflowPath for symlinked .github/workflows, got: {err:?}"
        );
    }
}

#[test]
fn codex_r9_p1_2_to_p1_9_and_p2_4_regression_suite() {
    let simple_wf_toml = |check_cmd: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust", "python3"]
timeout_minutes = 20
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust", "python3"]
checks = [
  {{ name = "test", tier = "hermetic", cmd = {check_cmd:?} }},
]
"#
        )
    };
    let simple_ci = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let run_single = |wf: tsf_policy::ci_migration::ParsedCiWorkflow, toml_str: &str| {
        let cfg = RepoConfig::from_toml_str(toml_str).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: false,
            observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
        })
        .unwrap()
    };

    // 1. Round-9 P1-2: Multiline `&&` before subsequent command under `set -e` MUST fail closed (`Blocked`)!
    let multiline_and_plan = run_single(
        simple_ci.clone(),
        &simple_wf_toml("set -e\ncargo test &&\n  echo passed\necho done"),
    );
    assert_eq!(
        multiline_and_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-9 P1-2: multiline `&&` under `set -e` MUST NOT receive unconditional cargo test credit"
    );

    // 2. Round-9 P1-3: External wrapper `env set -e; cargo test; echo done` cannot mutate parent shell state -> `Blocked`!
    let env_set_plan = run_single(
        simple_ci.clone(),
        &simple_wf_toml("env set -e; cargo test; echo done"),
    );
    assert_eq!(
        env_set_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-9 P1-3: `env set -e; cargo test; echo done` MUST fail closed to Blocked"
    );

    // 3. Round-9 P1-4: Case-sensitive flag matching — `python3 -V -m pytest` MUST NOT match `python3 -m pytest`,
    //    while lowercase verbose `python3 -v -m pytest` still matches cleanly!
    let pytest_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Py\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: python3 -m pytest\n",
    )
    .unwrap();
    let py_upper_v = run_single(pytest_wf.clone(), &simple_wf_toml("python3 -V -m pytest"));
    assert_eq!(
        py_upper_v.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-9 P1-4: `python3 -V -m pytest` prints Python version and MUST NOT match `python3 -m pytest`"
    );
    let py_lower_v = run_single(pytest_wf, &simple_wf_toml("python3 -v -m pytest"));
    assert_eq!(
        py_lower_v.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-9 P1-4: `python3 -v -m pytest` (lowercase verbose flag) should still satisfy `python3 -m pytest`"
    );

    // 4. Round-9 P1-5: Preserve empty string args (`test -n ""` != `test -n`) AND encode Docker
    //    `--build-arg` as structured JSON array (`--build-arg A=1,B=2` != `--build-arg A=1 --build-arg B=2`)!
    let test_empty_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: EmptyArg\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: test -n \"\"\n",
    )
    .unwrap();
    let test_empty_mismatch = run_single(test_empty_wf.clone(), &simple_wf_toml("test -n"));
    assert_eq!(
        test_empty_mismatch.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-9 P1-5: `test -n` (succeeds) MUST NOT match `test -n \"\"` (fails)"
    );
    let test_empty_exact = run_single(test_empty_wf, &simple_wf_toml("test -n \"\""));
    assert_eq!(
        test_empty_exact.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-9 P1-5: exact `test -n \"\"` should match `test -n \"\"`"
    );

    let docker_build_args_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: DockerArgs\non:\n  push:\n    branches: [main]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: docker build --build-arg A=1 --build-arg B=2 .\n",
    )
    .unwrap();
    let docker_toml_comma = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["docker-build"]
timeout_minutes = 20
[[check_groups]]
name = "container"
os = "linux"
resources = "standard"
requires = ["docker-build"]
checks = [
  { name = "build", tier = "hermetic", cmd = "docker build --build-arg A=1,B=2 ." },
]
"#;
    let docker_args_mismatch = run_single(docker_build_args_wf, docker_toml_comma);
    assert_eq!(
        docker_args_mismatch.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-9 P1-5: `--build-arg A=1,B=2` MUST NOT collide with `--build-arg A=1 --build-arg B=2`"
    );

    // 5. Round-9 P1-6: Repo-local `./scripts/cargo test` MUST NOT satisfy bare canonical `cargo test`!
    let local_script_cargo = run_single(simple_ci.clone(), &simple_wf_toml("./scripts/cargo test"));
    assert_eq!(
        local_script_cargo.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-9 P1-6: `./scripts/cargo test` MUST NOT alias bare `cargo test`"
    );

    // 6. Round-9 P1-7: Nested wrappers `command env git checkout HEAD~1 && cargo test` MUST taint revision parity!
    let nested_wrapper_git = run_single(
        simple_ci,
        &simple_wf_toml("command env git checkout HEAD~1 && cargo test"),
    );
    assert_eq!(
        nested_wrapper_git.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-9 P1-7: `command env git checkout HEAD~1` MUST still set git_head_mutated and block migration"
    );

    // 7. Round-9 P1-8: Specific literal file requirement (`reports/result.json`) MUST NOT be satisfied
    //    by a broad wildcard (`reports/**` or `reports/*`), and MUST succeed with exact literal match!
    let specific_file_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: SpecificArtifact\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n      - uses: actions/upload-artifact@v4\n        if: failure()\n        with:\n          name: report\n          path: reports/result.json\n",
    )
    .unwrap();
    for broad_glob in ["reports/**", "reports/*"] {
        let toml_str = format!(
            r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 20
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
artifacts_on_failure = [{broad_glob:?}]
checks = [
  {{ name = "test", tier = "hermetic", cmd = "cargo test" }},
]
"#
        );
        let plan = run_single(specific_file_wf.clone(), &toml_str);
        assert_eq!(
            plan.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-9 P1-8: broad glob '{broad_glob}' can starve specific file 'reports/result.json' and MUST stay Blocked"
        );
    }
    let exact_file_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 20
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
artifacts_on_failure = ["reports/**", "reports/result.json", "reports/result.json/**"]
checks = [
  { name = "test", tier = "hermetic", cmd = "cargo test" },
]
"#;
    let exact_file_plan = run_single(specific_file_wf, exact_file_toml);
    assert_eq!(
        exact_file_plan.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-9 P1-8: dedicated exact literal 'reports/result.json' alongside 'reports/**' MUST migrate cleanly"
    );

    // 8. Round-9 P1-9: Whitespace-insensitive & global-flag-aware release/CD detection!
    for (label, run_line) in [
        ("docker double-space push", "docker  push ghcr.io/acme/app:latest"),
        ("docker global flag + push", "docker --context default  push ghcr.io/acme/app:latest"),
        ("gh double-space workflow run", "gh  workflow   run deploy.yml"),
        ("gh global flag + workflow run", "gh -R acme/deploy  workflow  run deploy.yml"),
    ] {
        let yaml = format!(
            "name: CD\non:\n  push:\n    branches: [main]\njobs:\n  ship:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {run_line}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/cd.yml", yaml.as_bytes()).unwrap();
        assert!(
            wf.inventory.is_release_workflow,
            "Round-9 P1-9 ({label}): '{run_line}' MUST mark is_release_workflow=true"
        );
        let plan = run_single(wf, &simple_wf_toml("cargo test"));
        assert_eq!(
            plan.coverage_entries[0].disposition,
            CiDisposition::Retained,
            "Round-9 P1-9 ({label}): '{run_line}' MUST classify as Retained"
        );
    }

    // 9. Round-9 P2-4: Starvation-free artifact collector MUST backfill past unreadable/oversized
    //    candidates rather than consuming guaranteed per-pattern quota on failed reads!
    let mut candidates = Vec::new();
    for i in 1..=24 {
        candidates.push(format!("logs/file_{i:02}.log"));
    }
    for i in 1..=10 {
        candidates.push(format!("reports/r_{i:02}.txt"));
    }
    let candidate_refs: Vec<&str> = candidates.iter().map(String::as_str).collect();
    let globs = vec!["logs/**".to_string(), "reports/**".to_string()];
    let captured = tsf_adapters::runner_backend::collect_starvation_free_failure_artifacts_with_reader(
        &candidate_refs,
        &globs,
        16,
        |path| {
            // Simulate first 16 log files exceeding MAX_ARTIFACT_BYTES (unreadable -> None),
            // while files 17..=24 and all reports/*.txt are readable!
            if let Some(num) = path
                .strip_prefix("logs/file_")
                .and_then(|s| s.strip_suffix(".log"))
                .and_then(|n| n.parse::<usize>().ok())
                && num <= 16
            {
                return None;
            }
            Some(format!("bytes:{path}").into_bytes())
        },
    );
    assert_eq!(
        captured.len(),
        16,
        "Round-9 P2-4: collector MUST backfill readable files up to max_files=16"
    );
    let captured_logs: Vec<&str> = captured
        .iter()
        .map(|a| a.path.as_str())
        .filter(|p| p.starts_with("logs/"))
        .collect();
    let captured_reports: Vec<&str> = captured
        .iter()
        .map(|a| a.path.as_str())
        .filter(|p| p.starts_with("reports/"))
        .collect();
    assert_eq!(
        captured_logs.len(),
        8,
        "Round-9 P2-4: logs/** MUST still receive its full 8-file guaranteed quota via backfill, got: {captured_logs:?}"
    );
    assert_eq!(
        captured_reports.len(),
        8,
        "Round-9 P2-4: reports/** MUST receive its 8-file guaranteed quota, got: {captured_reports:?}"
    );
}

#[test]
fn codex_r10_p1_1_to_p1_7_and_p2_1_p2_5_regression_suite() {
    let simple_wf_toml = |check_cmd: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 20
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [
  {{ name = "test", tier = "hermetic", cmd = {check_cmd:?} }},
]
"#
        )
    };
    let simple_ci = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let run_single = |wf: tsf_policy::ci_migration::ParsedCiWorkflow, toml_str: &str| {
        let cfg = RepoConfig::from_toml_str(toml_str).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: false,
            observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
        })
        .unwrap()
    };

    // 1. Round-10 P1-1: Leading redirection `2>publish.log npm publish` MUST stay `Retained` AND
    //    quoted redirection-like argument `test -s ">missing"` MUST NOT collapse with `test -s`!
    let redir_publish_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Publish\non:\n  push:\n    branches: [main]\njobs:\n  ship:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: 2>publish.log npm publish\n",
    )
    .unwrap();
    assert!(
        redir_publish_wf.inventory.is_release_workflow,
        "Round-10 P1-1: `2>publish.log npm publish` MUST mark is_release_workflow=true"
    );
    let redir_publish_plan = run_single(redir_publish_wf, &simple_wf_toml("cargo test"));
    assert_eq!(
        redir_publish_plan.coverage_entries[0].disposition,
        CiDisposition::Retained,
        "Round-10 P1-1: `2>publish.log npm publish` MUST classify as Retained"
    );

    let quoted_redir_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: QuotedRedir\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: test -s \">missing\"\n",
    )
    .unwrap();
    let quoted_redir_mismatch = run_single(quoted_redir_wf.clone(), &simple_wf_toml("test -s"));
    assert_eq!(
        quoted_redir_mismatch.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-10 P1-1: `test -s` MUST NOT match `test -s \">missing\"`"
    );
    let quoted_redir_exact =
        run_single(quoted_redir_wf, &simple_wf_toml("test -s \">missing\""));
    assert_eq!(
        quoted_redir_exact.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-10 P1-1: exact `test -s \">missing\"` MUST match `test -s \">missing\"`"
    );

    // 2. Round-10 P1-2: Here-document `cat <<EOF\ncargo test\nEOF` MUST fail closed (`Blocked`)!
    let heredoc_plan = run_single(
        simple_ci.clone(),
        &simple_wf_toml("set -e\ncat <<EOF\ncargo test\nEOF"),
    );
    assert_eq!(
        heredoc_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-10 P1-2: here-document containing `cargo test` MUST NOT receive executable coverage"
    );

    // 3. Round-10 P1-3: Uppercase `SET -e` MUST NOT enable errexit -> `Blocked`!
    let uppercase_set_plan = run_single(
        simple_ci.clone(),
        &simple_wf_toml("SET -e; cargo test; echo done"),
    );
    assert_eq!(
        uppercase_set_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-10 P1-3: uppercase `SET -e` MUST NOT enable modeled errexit"
    );

    // 4. Round-10 P1-4: Repo-local `./scripts/env cargo test` MUST NOT unwrap as canonical `env`,
    //    AND `./scripts/env git checkout HEAD~1 && cargo test` MUST conservatively taint revision!
    let local_env_cargo = run_single(simple_ci.clone(), &simple_wf_toml("./scripts/env cargo test"));
    assert_eq!(
        local_env_cargo.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-10 P1-4: `./scripts/env cargo test` MUST NOT alias `cargo test`"
    );
    let local_env_git = run_single(
        simple_ci,
        &simple_wf_toml("./scripts/env git checkout HEAD~1 && cargo test"),
    );
    assert_eq!(
        local_env_git.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-10 P1-4: `./scripts/env git checkout HEAD~1` MUST still block migration"
    );

    // 5. Round-10 P1-5: `docker compose push`, `gh release upload`, and quoted env assignment
    //    `LABEL="nightly run" docker push` MUST ALL classify as `Retained`!
    for (label, run_line) in [
        ("docker compose push", "docker compose push"),
        ("docker compose -f prod.yml push", "docker compose -f prod.yml push"),
        ("gh release upload", "gh release upload v1.0.0 dist/app.tar.gz"),
        (
            "quoted env + docker push",
            "LABEL=\"nightly run\" docker push ghcr.io/acme/app:nightly",
        ),
        ("twine upload", "twine upload dist/*"),
    ] {
        let yaml = format!(
            "name: CD\non:\n  push:\n    branches: [main]\njobs:\n  ship:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {run_line}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/cd.yml", yaml.as_bytes()).unwrap();
        assert!(
            wf.inventory.is_release_workflow,
            "Round-10 P1-5 ({label}): '{run_line}' MUST mark is_release_workflow=true"
        );
        let plan = run_single(wf, &simple_wf_toml("cargo test"));
        assert_eq!(
            plan.coverage_entries[0].disposition,
            CiDisposition::Retained,
            "Round-10 P1-5 ({label}): '{run_line}' MUST classify as Retained"
        );
    }

    // 6. Round-10 P1-6: Directory subtree requirement `reports/traces/**` (or `reports/traces/`)
    //    MUST NOT be satisfied by broader parent glob `reports/**` (starvation risk), and MUST
    //    migrate cleanly with dedicated `reports/traces/**`!
    let subtree_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Subtree\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n      - uses: actions/upload-artifact@v4\n        if: failure()\n        with:\n          name: traces\n          path: reports/traces/\n",
    )
    .unwrap();
    let broad_parent_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 20
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
artifacts_on_failure = ["reports/**"]
checks = [
  { name = "test", tier = "hermetic", cmd = "cargo test" },
]
"#;
    let broad_parent_plan = run_single(subtree_wf.clone(), broad_parent_toml);
    assert_eq!(
        broad_parent_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-10 P1-6: broader parent glob `reports/**` MUST NOT satisfy subtree `reports/traces/`"
    );
    let dedicated_subtree_toml = broad_parent_toml.replace("reports/**", "reports/traces/**");
    let dedicated_subtree_plan = run_single(subtree_wf, &dedicated_subtree_toml);
    assert_eq!(
        dedicated_subtree_plan.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-10 P1-6: dedicated `reports/traces/**` MUST satisfy `reports/traces/` cleanly"
    );

    // 7. Round-10 P1-7: Docker duplicate `--build-arg` ordering preserves last-writer-wins!
    let docker_order_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: DockerOrder\non:\n  push:\n    branches: [main]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: docker build --build-arg MODE=smoke --build-arg MODE=full .\n",
    )
    .unwrap();
    let docker_reversed_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["docker-build"]
timeout_minutes = 20
[[check_groups]]
name = "container"
os = "linux"
resources = "standard"
requires = ["docker-build"]
checks = [
  { name = "build", tier = "hermetic", cmd = "docker build --build-arg MODE=full --build-arg MODE=smoke ." },
]
"#;
    let docker_order_mismatch = run_single(docker_order_wf.clone(), docker_reversed_toml);
    assert_eq!(
        docker_order_mismatch.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-10 P1-7: `--build-arg MODE=full --build-arg MODE=smoke` (effective=smoke) MUST NOT match `MODE=smoke MODE=full` (effective=full)"
    );
    let docker_effective_match_toml = docker_reversed_toml.replace(
        "--build-arg MODE=full --build-arg MODE=smoke",
        "--build-arg MODE=full",
    );
    let docker_order_match = run_single(docker_order_wf, &docker_effective_match_toml);
    assert_eq!(
        docker_order_match.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-10 P1-7: effective last-writer-wins `MODE=full` MUST match cleanly"
    );

    // 8. Round-10 P2-5: Bracket-property secrets (`secrets['DEPLOY_TOKEN']`, `SECRETS["NPM_KEY"]`)
    //    AND dynamic secrets (`secrets[matrix.key]`) MUST populate `external_secrets_referenced`
    //    and classify as `Retained`!
    for (label, secret_expr, expected_secret) in [
        ("single-quoted bracket secret", "${{ secrets['DEPLOY_TOKEN'] }}", "DEPLOY_TOKEN"),
        ("double-quoted uppercase bracket secret", "${{ SECRETS[\"NPM_KEY\"] }}", "NPM_KEY"),
        ("dynamic bracket secret", "${{ secrets[matrix.key] }}", "<dynamic_secret_reference>"),
    ] {
        let yaml = format!(
            "name: SecretBracket\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - env:\n          TOK: {secret_expr}\n        run: cargo test\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/sec.yml", yaml.as_bytes()).unwrap();
        assert!(
            wf.inventory.secrets_referenced.contains(expected_secret),
            "Round-10 P2-5 ({label}): expected '{expected_secret}' in secrets_referenced, got: {:?}",
            wf.inventory.secrets_referenced
        );
        let plan = run_single(wf, &simple_wf_toml("cargo test"));
        assert_eq!(
            plan.coverage_entries[0].disposition,
            CiDisposition::Retained,
            "Round-10 P2-5 ({label}): external bracket/dynamic secret MUST classify job as Retained"
        );
    }

    // 9. Round-10 P2-1: `read_committed_ci_workflow_blobs_from_git` MUST reject mutable refs like
    //    `"HEAD"` or branch names (`"main"`) fail-closed!
    {
        let tmp = tempfile::TempDir::new().unwrap();
        for bad_ref in ["HEAD", "main", "1234567", "refs/heads/main"] {
            let err = tsf_adapters::ci_workflow_parser::read_committed_ci_workflow_blobs_from_git(
                tmp.path(),
                bad_ref,
            )
            .expect_err("Round-10 P2-1: mutable/short git ref MUST fail closed");
            assert!(
                err.to_string().contains("40-hex"),
                "Round-10 P2-1: expected 40-hex SHA rejection for '{bad_ref}', got: {err}"
            );
        }
    }
}

#[test]
fn codex_r11_p1_2_to_p1_8_and_p2_3_regression_suite() {
    let simple_wf_toml = |check_cmd: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 20
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [
  {{ name = "test", tier = "hermetic", cmd = {check_cmd:?} }},
]
"#
        )
    };
    let run_single = |wf: tsf_policy::ci_migration::ParsedCiWorkflow, toml_str: &str| {
        let cfg = RepoConfig::from_toml_str(toml_str).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: false,
            observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
        })
        .unwrap()
    };

    // 1. Round-11 P1-2: Ordered command execution — reversed order MUST stay Blocked!
    let ordered_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Ordered\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: ./scripts/generate.sh && git diff --exit-code\n",
    )
    .unwrap();
    let reversed_plan = run_single(
        ordered_wf.clone(),
        &simple_wf_toml("git diff --exit-code && ./scripts/generate.sh"),
    );
    assert_eq!(
        reversed_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-11 P1-2: reversed command order MUST NOT qualify as Migrated"
    );
    assert!(
        reversed_plan.coverage_entries[0]
            .blocking_reason
            .as_deref()
            .unwrap_or("")
            .contains("out of execution order"),
        "Round-11 P1-2: expected out-of-order blocking reason, got: {:?}",
        reversed_plan.coverage_entries[0].blocking_reason
    );
    let in_order_plan = run_single(
        ordered_wf,
        &simple_wf_toml("./scripts/generate.sh && git diff --exit-code"),
    );
    assert_eq!(
        in_order_plan.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-11 P1-2: matching execution order MUST migrate cleanly"
    );

    // 2. Round-11 P1-3: Wrapped Git mutations (`timeout 60 git checkout HEAD~1`,
    //    `nice -n 10 git reset --hard HEAD~1`, and wrapped git in `prep_commands`) MUST block!
    let simple_ci = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    for (label, bad_cmd) in [
        ("timeout git checkout", "timeout 60 git checkout HEAD~1 && cargo test"),
        ("nice git reset", "nice -n 10 git reset --hard HEAD~1 && cargo test"),
        ("time git switch", "time git switch main && cargo test"),
    ] {
        let plan = run_single(simple_ci.clone(), &simple_wf_toml(bad_cmd));
        assert_eq!(
            plan.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-11 P1-3 ({label}): wrapped git mutation MUST stay Blocked"
        );
    }
    let prep_timeout_git_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 20
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
prep_commands = ["timeout 30 git checkout HEAD~1"]
checks = [
  { name = "test", tier = "hermetic", cmd = "cargo test" },
]
"#;
    let prep_plan = run_single(simple_ci, prep_timeout_git_toml);
    assert_eq!(
        prep_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-11 P1-3: wrapped git mutation in prep_commands MUST taint subsequent checks"
    );

    // 3. Round-11 P1-4: `./make test` vs PATH `make test` MUST stay distinct, while
    //    `./scripts/check.sh` <-> `scripts/check.sh` remain equivalent!
    let local_make_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Make\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: ./make test\n",
    )
    .unwrap();
    let make_mismatch = run_single(local_make_wf.clone(), &simple_wf_toml("make test"));
    assert_eq!(
        make_mismatch.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-11 P1-4: PATH `make test` MUST NOT satisfy repo-local `./make test`"
    );
    let make_exact = run_single(local_make_wf, &simple_wf_toml("./make test"));
    assert_eq!(
        make_exact.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-11 P1-4: exact `./make test` MUST migrate cleanly"
    );
    let rel_script_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: RelScript\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: ./scripts/check.sh\n",
    )
    .unwrap();
    let rel_script_match = run_single(rel_script_wf, &simple_wf_toml("scripts/check.sh"));
    assert_eq!(
        rel_script_match.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-11 P1-4: `./scripts/check.sh` and `scripts/check.sh` (containing `/`) remain equivalent"
    );

    // 4. Round-11 P1-5: `cargo +stable publish` and `python3 -m twine upload` MUST classify Retained!
    for (label, run_line) in [
        ("cargo +stable publish", "cargo +stable publish --locked"),
        ("python3 -m twine upload", "python3 -m twine upload dist/*"),
        ("python3 -u -m poetry publish", "python3 -u -m poetry publish"),
        ("python3 -m flit publish", "python3 -m flit publish"),
        ("python3 -m hatch publish", "python3 -m hatch publish"),
    ] {
        let yaml = format!(
            "name: Release\non:\n  push:\n    branches: [main]\njobs:\n  ship:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {run_line}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ship.yml", yaml.as_bytes()).unwrap();
        assert!(
            wf.inventory.is_release_workflow,
            "Round-11 P1-5 ({label}): '{run_line}' MUST mark is_release_workflow=true"
        );
        let plan = run_single(wf, &simple_wf_toml("cargo test"));
        assert_eq!(
            plan.coverage_entries[0].disposition,
            CiDisposition::Retained,
            "Round-11 P1-5 ({label}): '{run_line}' MUST classify as Retained"
        );
    }

    // 5. Round-11 P1-6: Wildcard filename artifact obligation `reports/traces/*.zip` MUST NOT
    //    match strictly broader `reports/**`, `**/*.zip`, or `reports/traces/*`, and MUST migrate
    //    cleanly with dedicated `reports/traces/*.zip`!
    let wildcard_art_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: WildcardArt\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n      - uses: actions/upload-artifact@v4\n        if: failure()\n        with:\n          name: traces\n          path: reports/traces/*.zip\n",
    )
    .unwrap();
    for broad in ["reports/**", "**/*.zip", "reports/traces/*"] {
        let toml_str = format!(
            r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 20
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
artifacts_on_failure = [{broad:?}]
checks = [
  {{ name = "test", tier = "hermetic", cmd = "cargo test" }},
]
"#
        );
        let plan = run_single(wildcard_art_wf.clone(), &toml_str);
        assert_eq!(
            plan.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-11 P1-6: broader pattern '{broad}' can starve `reports/traces/*.zip` and MUST stay Blocked"
        );
    }
    let exact_wildcard_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 20
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
artifacts_on_failure = ["reports/traces/*.zip", "reports/traces/*.zip/**"]
checks = [
  { name = "test", tier = "hermetic", cmd = "cargo test" },
]
"#;
    let exact_wildcard_plan = run_single(wildcard_art_wf, exact_wildcard_toml);
    assert_eq!(
        exact_wildcard_plan.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-11 P1-6 & Round-17 Spec P1-7: dedicated `reports/traces/*.zip` + `reports/traces/*.zip/**` MUST satisfy `reports/traces/*.zip`"
    );

    // 6. Round-11 P1-7: POSIX double-quote escape semantics — `grep -q "\."` != `grep -q "."`!
    let grep_escaped_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: GrepEscape\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: 'grep -q \"\\.\" Cargo.toml'\n",
    )
    .unwrap();
    let grep_mismatch = run_single(
        grep_escaped_wf.clone(),
        &simple_wf_toml(r#"grep -q "." Cargo.toml"#),
    );
    assert_eq!(
        grep_mismatch.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-11 P1-7: `grep -q \".\"` MUST NOT match `grep -q \"\\.\"`"
    );
    let grep_exact = run_single(
        grep_escaped_wf,
        &simple_wf_toml(r#"grep -q "\." Cargo.toml"#),
    );
    assert_eq!(
        grep_exact.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-11 P1-7: exact `grep -q \"\\.\"` MUST migrate cleanly"
    );

    // 7. Round-11 P1-8: `bundle check` MUST be preserved as an explicit verification responsibility!
    let bundle_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Ruby\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: bundle check && bundle exec rspec\n",
    )
    .unwrap();
    let bundle_missing_check = run_single(bundle_wf.clone(), &simple_wf_toml("bundle exec rspec"));
    assert_eq!(
        bundle_missing_check.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-11 P1-8: omitting `bundle check` MUST NOT satisfy `bundle check && bundle exec rspec`"
    );
    let bundle_full = run_single(
        bundle_wf,
        &simple_wf_toml("bundle check && bundle exec rspec"),
    );
    assert_eq!(
        bundle_full.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-11 P1-8: running `bundle check && bundle exec rspec` MUST migrate cleanly"
    );

    // 8. Round-11 P2-3: Whole-context `${{ toJSON(secrets) }}`, reusable-workflow `secrets: inherit`,
    //    AND workflow-level `env:` secret propagation MUST ALL classify jobs as `Retained`!
    let whole_ctx_wf = parse_ci_workflow_blob(
        ".github/workflows/whole-sec.yml",
        b"name: WholeSec\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - env:\n          ALL: ${{ toJSON(secrets) }}\n        run: cargo test\n",
    )
    .unwrap();
    assert!(
        whole_ctx_wf
            .inventory
            .secrets_referenced
            .contains("<whole_secrets_context>"),
        "Round-11 P2-3: expected <whole_secrets_context>, got: {:?}",
        whole_ctx_wf.inventory.secrets_referenced
    );
    assert_eq!(
        run_single(whole_ctx_wf, &simple_wf_toml("cargo test")).coverage_entries[0].disposition,
        CiDisposition::Retained,
        "Round-11 P2-3: `${{ toJSON(secrets) }}` MUST classify job as Retained"
    );

    let inherit_wf = parse_ci_workflow_blob(
        ".github/workflows/reusable.yml",
        b"name: Reusable\non:\n  push:\n    branches: [main]\njobs:\n  call-ci:\n    uses: org/repo/.github/workflows/shared.yml@main\n    secrets: inherit\n",
    )
    .unwrap();
    assert!(
        inherit_wf
            .inventory
            .secrets_referenced
            .contains("<inherited_secrets>"),
        "Round-11 P2-3: expected <inherited_secrets>, got: {:?}",
        inherit_wf.inventory.secrets_referenced
    );
    assert_eq!(
        run_single(inherit_wf, &simple_wf_toml("cargo test")).coverage_entries[0].disposition,
        CiDisposition::Retained,
        "Round-11 P2-3: reusable workflow `secrets: inherit` MUST classify job as Retained"
    );

    let wf_env_secret_wf = parse_ci_workflow_blob(
        ".github/workflows/wf-env-sec.yml",
        b"name: WfEnvSec\non:\n  push:\n    branches: [main]\nenv:\n  RELEASE_KEY: ${{ secrets.RELEASE_KEY }}\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    assert!(
        wf_env_secret_wf.job_inspections["unit"]
            .external_secrets_referenced
            .contains("RELEASE_KEY"),
        "Round-11 P2-3: workflow-level env secret MUST propagate into job external_secrets_referenced"
    );
    assert_eq!(
        run_single(wf_env_secret_wf, &simple_wf_toml("cargo test")).coverage_entries[0].disposition,
        CiDisposition::Retained,
        "Round-11 P2-3: workflow-level env secret MUST classify job as Retained"
    );
}

#[test]
fn codex_r12_p1_2_to_p1_8_and_p2_3_p2_4_regression_suite() {
    let simple_wf_toml = |cmd: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust", "python3"]
timeout_minutes = 15

[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust", "python3"]
checks = [
  {{ name = "verify", tier = "hermetic", cmd = {cmd:?} }},
]
"#
        )
    };
    let run_plan = |wf: tsf_policy::ci_migration::ParsedCiWorkflow,
                    toml: &str,
                    include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(toml).unwrap();
        let acks = CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_verification_target_change: true,
            ..Default::default()
        };
        plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: acks,
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
        })
        .unwrap()
    };

    // 1. Round-12 P1-2: Filesystem-mutating commands (`cp`, `mv`, `rm`, `mkdir`, `chmod`) MUST
    //    NOT be silently discarded as ignored setup!
    let cp_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Gen\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: ./scripts/generate.sh && cp out/api.json api.json && git diff --exit-code -- api.json\n",
    )
    .unwrap();
    let without_cp = run_plan(
        cp_wf.clone(),
        &simple_wf_toml("./scripts/generate.sh && git diff --exit-code -- api.json"),
        false,
    );
    assert_eq!(
        without_cp.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-12 P1-2: omitting `cp out/api.json api.json` MUST fail closed (`Blocked`)"
    );
    let with_cp = run_plan(
        cp_wf,
        &simple_wf_toml(
            "./scripts/generate.sh && cp out/api.json api.json && git diff --exit-code -- api.json",
        ),
        false,
    );
    assert_eq!(
        with_cp.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-12 P1-2: including `cp out/api.json api.json` in exact order MUST migrate cleanly"
    );

    // 2. Round-12 P1-3: Bash `[[ ... ]]` MUST NOT normalize into POSIX `test`!
    let bash_test_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: BashTest\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: '[[ production != prod* ]]'\n",
    )
    .unwrap();
    let posix_test_plan = run_plan(
        bash_test_wf,
        &simple_wf_toml("test production != 'prod*'"),
        false,
    );
    assert_eq!(
        posix_test_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-12 P1-3: POSIX `test production != 'prod*'` MUST NOT cover Bash `[[ production != prod* ]]`"
    );

    // 3. Round-12 P1-4: POSIX backslash-newline line continuations MUST NOT inject whitespace
    //    (`test -n\\\n""` == `test -n""`, NEVER `test -n ""`)!
    let line_cont_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Cont\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          test -n\\\n          \"\"\n",
    )
    .unwrap();
    let wrong_spaced = run_plan(
        line_cont_wf.clone(),
        &simple_wf_toml("test -n \"\""),
        false,
    );
    assert_eq!(
        wrong_spaced.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-12 P1-4: `test -n \"\"` MUST NOT match `test -n\\\\\\n\"\"` (zero whitespace inserted)"
    );
    let exact_joined = run_plan(
        line_cont_wf,
        &simple_wf_toml("test -n\"\""),
        false,
    );
    assert_eq!(
        exact_joined.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-12 P1-4: `test -n\"\"` MUST match `test -n\\\\\\n\"\"`"
    );

    // 4. Round-12 P1-5: Wrapped publishing (`timeout 120 npm publish`, `sh -c "npm publish"`) AND
    //    deployment commands (`kubectl apply -f k8s/`, `helm upgrade --install`, `terraform apply`)
    //    MUST classify as `Retained` and prevent retiring even sibling covered test jobs on `push: main`!
    for deploy_cmd in [
        "timeout 120 npm publish",
        "kubectl apply -f k8s/",
        "helm upgrade --install myapp ./chart",
        "terraform apply -auto-approve",
        "sh -c \"npm publish\"",
    ] {
        let mixed_yaml = format!(
            "name: MixedCd\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  cd:\n    runs-on: ubuntu-latest\n    needs: [unit]\n    steps:\n      - uses: actions/checkout@v4\n      - run: {deploy_cmd}\n"
        );
        let parsed = parse_ci_workflow_blob(".github/workflows/mixed.yml", mixed_yaml.as_bytes())
            .unwrap();
        assert!(
            parsed.job_inspections["cd"].is_release_or_deploy,
            "Round-12 P1-5: `{deploy_cmd}` MUST set is_release_or_deploy=true"
        );
        assert!(
            parsed.inventory.is_release_workflow,
            "Round-12 P1-5: workflow with `{deploy_cmd}` MUST set is_release_workflow=true"
        );
        let plan = run_plan(parsed, &simple_wf_toml("cargo test"), true);
        assert!(
            plan.coverage_entries
                .iter()
                .all(|e| e.disposition == CiDisposition::Retained),
            "Round-12 P1-5: `{deploy_cmd}` MUST mark workflow jobs Retained"
        );
        assert!(
            plan.proposed_edits.is_empty(),
            "Round-12 P1-5: `{deploy_cmd}` MUST produce zero proposed_edits, got: {:?}",
            plan.proposed_edits
        );
    }

    // 5. Round-12 P1-6: Job-level `container:` and `services:` MUST classify as `Blocked`, and
    //    malformed `container:`/`services:` YAML MUST fail closed on parse!
    let services_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Svc\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    services:\n      postgres:\n        image: postgres:16\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    assert_eq!(
        services_wf.job_inspections["unit"].services.get("postgres").map(String::as_str),
        Some("postgres:16")
    );
    let svc_plan = run_plan(services_wf, &simple_wf_toml("cargo test"), false);
    assert_eq!(
        svc_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-12 P1-6: job declaring `services: postgres` MUST classify as Blocked"
    );

    let container_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Ctr\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    container:\n      image: rust:1.85\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    assert_eq!(
        container_wf.job_inspections["unit"].container_image.as_deref(),
        Some("rust:1.85")
    );
    let ctr_plan = run_plan(container_wf, &simple_wf_toml("cargo test"), false);
    assert_eq!(
        ctr_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-12 P1-6: job declaring job-level `container:` MUST classify as Blocked"
    );

    let malformed_ctr = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: BadCtr\non: push\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    container: [rust:1.85]\n    steps:\n      - run: cargo test\n",
    );
    assert!(
        matches!(
            malformed_ctr,
            Err(CiWorkflowParseError::InvalidWorkflowStructure { .. })
        ),
        "Round-12 P1-6: malformed `container: [rust:1.85]` MUST fail closed with InvalidWorkflowStructure"
    );

    // 6. Round-12 P1-7: Docker `tags` (`-t`/`with.tags`) and `load` (`--load`/`with.load`) MUST be
    //    preserved across BOTH `docker/build-push-action` and shell `docker buildx build`!
    let docker_action_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Container\non:\n  push:\n    branches: [main]\njobs:\n  container:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/setup-buildx-action@v3\n      - uses: docker/build-push-action@v6\n        with:\n          context: .\n          load: true\n          tags: shelfarr:ci\n",
    )
    .unwrap();
    let docker_toml = |cmd: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["docker-build"]
timeout_minutes = 20

[[check_groups]]
name = "container"
os = "linux"
resources = "standard"
requires = ["docker-build"]
checks = [
  {{ name = "build", tier = "host", cmd = {cmd:?} }},
]
"#
        )
    };
    let docker_ok = run_plan(
        docker_action_wf.clone(),
        &docker_toml("docker buildx build --load -t shelfarr:ci ."),
        false,
    );
    assert_eq!(
        docker_ok.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-12 P1-7: matching `--load -t shelfarr:ci` MUST migrate cleanly"
    );
    let docker_wrong_tag = run_plan(
        docker_action_wf.clone(),
        &docker_toml("docker buildx build --load -t other:ci ."),
        false,
    );
    assert_eq!(
        docker_wrong_tag.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-12 P1-7: mismatched tag `-t other:ci` MUST fail closed (`Blocked`)"
    );
    let docker_no_load = run_plan(
        docker_action_wf,
        &docker_toml("docker buildx build -t shelfarr:ci ."),
        false,
    );
    assert_eq!(
        docker_no_load.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-12 P1-7: missing `--load` on `docker buildx build` MUST fail closed (`Blocked`)"
    );

    // 7. Round-12 P1-8: Stop stripping `-v`/`--verbose` from arbitrary Python scripts while
    //    preserving test-runner normalization (`python3 -m unittest -v`)!
    let py_script_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: PyScript\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: python3 scripts/verify.py -v\n",
    )
    .unwrap();
    let py_missing_v = run_plan(
        py_script_wf.clone(),
        &simple_wf_toml("python3 scripts/verify.py"),
        false,
    );
    assert_eq!(
        py_missing_v.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-12 P1-8: `python3 scripts/verify.py` MUST NOT match `python3 scripts/verify.py -v`"
    );
    let py_exact_v = run_plan(
        py_script_wf,
        &simple_wf_toml("python3 scripts/verify.py -v"),
        false,
    );
    assert_eq!(
        py_exact_v.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-12 P1-8: exact `python3 scripts/verify.py -v` MUST migrate cleanly"
    );

    // 8. Round-12 P2-3: Bare extensionless artifact upload `path: reports` MUST NOT be satisfied by
    //    `artifacts_on_failure = ["reports"]` alone (could upload a directory recursively in GHA!),
    //    while `["reports", "reports/**"]` satisfies BOTH file and directory possibilities!
    let bare_dir_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: BareArt\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n      - uses: actions/upload-artifact@v4\n        if: failure()\n        with:\n          name: rep\n          path: reports\n",
    )
    .unwrap();
    let art_toml = |globs: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15

[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
artifacts_on_failure = [{globs}]
checks = [
  {{ name = "test", tier = "hermetic", cmd = "cargo test" }},
]
"#
        )
    };
    let bare_only_file = run_plan(bare_dir_wf.clone(), &art_toml("\"reports\""), false);
    assert_eq!(
        bare_only_file.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-12 P2-3: bare `path: reports` MUST fail closed when only `[\"reports\"]` is configured"
    );
    let bare_both = run_plan(
        bare_dir_wf,
        &art_toml("\"reports\", \"reports/**\""),
        false,
    );
    assert_eq!(
        bare_both.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-12 P2-3: bare `path: reports` with BOTH `[\"reports\", \"reports/**\"]` MUST migrate cleanly"
    );

    // 9. Round-12 P2-4: Accurate GitHub Actions branch glob & ordered `!` negation matching in
    //    `inspect_release_cost_advisory`!
    let release_glob_wf = parse_ci_workflow_blob(
        ".github/workflows/release.yml",
        b"name: Release\non:\n  push:\n    branches: ['**']\njobs:\n  publish:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          platforms: linux/amd64,linux/arm64\n",
    )
    .unwrap();
    let rel_glob_plan = run_plan(release_glob_wf, &simple_wf_toml("cargo test"), false);
    assert_eq!(
        rel_glob_plan.advisories.len(),
        1,
        "Round-12 P2-4: `branches: ['**']` MUST emit ReleaseCostAdvisory on `main`"
    );

    let release_negated_wf = parse_ci_workflow_blob(
        ".github/workflows/release.yml",
        b"name: Release\non:\n  push:\n    branches: ['**', '!main']\njobs:\n  publish:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n",
    )
    .unwrap();
    let rel_neg_plan = run_plan(release_negated_wf, &simple_wf_toml("cargo test"), false);
    assert!(
        rel_neg_plan.advisories.is_empty(),
        "Round-12 P2-4: `branches: ['**', '!main']` MUST exclude `main` from ReleaseCostAdvisory"
    );

    let release_re_included_wf = parse_ci_workflow_blob(
        ".github/workflows/release.yml",
        b"name: Release\non:\n  push:\n    branches: ['!main', '**']\njobs:\n  publish:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n",
    )
    .unwrap();
    let rel_reinc_plan = run_plan(release_re_included_wf, &simple_wf_toml("cargo test"), false);
    assert_eq!(
        rel_reinc_plan.advisories.len(),
        1,
        "Round-12 P2-4: ordered `branches: ['!main', '**']` MUST re-include `main` in ReleaseCostAdvisory"
    );

    let release_ignored_wf = parse_ci_workflow_blob(
        ".github/workflows/release.yml",
        b"name: Release\non:\n  push:\n    branches-ignore: ['ma*']\njobs:\n  publish:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n",
    )
    .unwrap();
    let rel_ign_plan = run_plan(release_ignored_wf, &simple_wf_toml("cargo test"), false);
    assert!(
        rel_ign_plan.advisories.is_empty(),
        "Round-12 P2-4: `branches-ignore: ['ma*']` MUST exclude `main` from ReleaseCostAdvisory"
    );
}

#[test]
fn codex_r13_p1_1_to_p1_8_and_p2_1_to_p2_3_regression_suite() {
    let simple_wf_toml = |cmd: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust", "python3"]
timeout_minutes = 15

[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust", "python3"]
checks = [
  {{ name = "verify", tier = "hermetic", cmd = {cmd:?} }},
]
"#
        )
    };
    let run_plan = |wf: tsf_policy::ci_migration::ParsedCiWorkflow,
                    toml: &str,
                    include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(toml).unwrap();
        let acks = CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_verification_target_change: true,
            ..Default::default()
        };
        plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: acks,
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
        })
        .unwrap()
    };

    // 1. Round-13 Spec P1-1: Preserve quoting on shell glob/wildcard tokens so
    //    `test ! -e Cargo.to?l` NEVER equals `test ! -e 'Cargo.to?l'`!
    let unquoted_glob_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Glob\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: test ! -e Cargo.to?l\n",
    )
    .unwrap();
    let quoted_mismatch = run_plan(
        unquoted_glob_wf.clone(),
        &simple_wf_toml("test ! -e 'Cargo.to?l'"),
        false,
    );
    assert_eq!(
        quoted_mismatch.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-13 P1-1: quoted `'Cargo.to?l'` MUST NOT match unquoted `Cargo.to?l`"
    );
    let exact_unquoted = run_plan(
        unquoted_glob_wf,
        &simple_wf_toml("test ! -e Cargo.to?l"),
        false,
    );
    assert_eq!(
        exact_unquoted.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-13 P1-1: matching unquoted `test ! -e Cargo.to?l` MUST migrate cleanly"
    );

    // 2. Round-13 Spec P1-2: Intervening mutating/unproven command between matched responsibilities
    //    MUST fail closed (`Blocked`)!
    let seq_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Seq\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: ./scripts/generate.sh && cp out/api.json api.json && git diff --exit-code -- api.json\n",
    )
    .unwrap();
    let with_intervening_cp = run_plan(
        seq_wf,
        &simple_wf_toml(
            "./scripts/generate.sh && cp out/api.json api.json && cp baseline/api.json api.json && git diff --exit-code -- api.json",
        ),
        false,
    );
    assert_eq!(
        with_intervening_cp.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-13 P1-2: intervening `cp baseline/api.json api.json` MUST reject equivalence"
    );

    // 3. Round-13 Spec P1-3: Global package-manager flags before `publish` MUST classify as
    //    `is_release_or_deploy = true` (`Retained`, zero `proposed_edits`)!
    for pub_cmd in [
        "npm --registry=https://registry.npmjs.org publish",
        "npm --workspace packages/web publish",
        "pnpm -r publish",
        "yarn npm publish",
        "cargo --locked publish",
        "bun publish",
    ] {
        let yaml = format!(
            "name: Pub\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  pub:\n    runs-on: ubuntu-latest\n    needs: [unit]\n    steps:\n      - uses: actions/checkout@v4\n      - run: {pub_cmd}\n"
        );
        let parsed = parse_ci_workflow_blob(".github/workflows/pub.yml", yaml.as_bytes()).unwrap();
        assert!(
            parsed.job_inspections["pub"].is_release_or_deploy,
            "Round-13 P1-3: `{pub_cmd}` MUST set is_release_or_deploy=true"
        );
        let plan = run_plan(parsed, &simple_wf_toml("cargo test"), true);
        assert!(
            plan.coverage_entries
                .iter()
                .all(|e| e.disposition == CiDisposition::Retained),
            "Round-13 P1-3: `{pub_cmd}` MUST classify workflow jobs Retained"
        );
        assert!(plan.proposed_edits.is_empty());
    }

    // 4. Round-13 Spec P1-4: `actions/download-artifact` MUST NEVER be ignored (`Blocked`)!
    let dl_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: DL\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/download-artifact@v4\n        with:\n          name: build-out\n      - run: cargo test\n",
    )
    .unwrap();
    assert!(dl_wf.job_inspections["unit"].has_artifact_download);
    let dl_plan = run_plan(dl_wf, &simple_wf_toml("cargo test"), false);
    assert_eq!(
        dl_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-13 P1-4: job using `actions/download-artifact` MUST classify as Blocked"
    );

    // 5. Round-13 Spec P1-5: Explicit toolchain pins MUST bind to verified host capabilities!
    let py313_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Py313\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-python@v5\n        with:\n          python-version: '3.13'\n      - run: pytest\n",
    )
    .unwrap();
    assert!(
        py313_wf.job_inspections["unit"]
            .inferred_capabilities
            .contains("python-3-13")
    );
    let py313_plan = run_plan(py313_wf, &simple_wf_toml("pytest"), false);
    assert_eq!(
        py313_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-13 P1-5: `python-version: '3.13'` MUST block on a generic `python3` host"
    );

    for rust_yaml in [
        b"name: Nightly\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: dtolnay/rust-toolchain@nightly\n      - run: cargo test\n".as_slice(),
        b"name: NightlyInput\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: dtolnay/rust-toolchain@master\n        with:\n          toolchain: nightly\n      - run: cargo test\n".as_slice(),
    ] {
        let nightly_wf = parse_ci_workflow_blob(".github/workflows/ci.yml", rust_yaml).unwrap();
        assert!(
            nightly_wf.job_inspections["unit"]
                .inferred_capabilities
                .contains("rust-nightly")
        );
        let nightly_plan = run_plan(nightly_wf, &simple_wf_toml("cargo test"), false);
        assert_eq!(
            nightly_plan.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-13 P1-5: Rust `nightly` toolchain MUST block on a plain `rust` host"
        );
    }

    let node_vf_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: NodeFile\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-node@v4\n        with:\n          node-version-file: .nvmrc\n      - run: cargo test\n",
    )
    .unwrap();
    assert!(!node_vf_wf.job_inspections["unit"].unproven_toolchain_pins.is_empty());
    let node_vf_plan = run_plan(node_vf_wf, &simple_wf_toml("cargo test"), false);
    assert_eq!(
        node_vf_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-13 P1-5: `node-version-file: .nvmrc` MUST block when unverified"
    );

    // 6. Round-13 Spec P1-6: Xcode `-resultBundlePath` MUST be preserved AND `.xcresult` bundles
    //    MUST require recursive `/**` capture (rejecting bare file-only `.xcresult` globs)!
    let xcode_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: iOS\non:\n  push:\n    branches: [main]\njobs:\n  test:\n    runs-on: macos-15\n    steps:\n      - uses: actions/checkout@v4\n      - run: xcodebuild -project App.xcodeproj -scheme App -resultBundlePath build/unit.xcresult test\n      - uses: actions/upload-artifact@v4\n        if: failure()\n        with:\n          name: xcresult\n          path: build/unit.xcresult\n",
    )
    .unwrap();
    let macos_toml = |cmd: &str, art: &str| {
        format!(
            r#"version = 2
[runner]
os = "macos"
arch = "arm64"
resources = "macos_slot"
requires = ["macos", "xcode"]
timeout_minutes = 20

[[check_groups]]
name = "ios"
os = "macos"
arch = "arm64"
resources = "macos_slot"
requires = ["macos", "xcode"]
artifacts_on_failure = [{art:?}]
checks = [
  {{ name = "test", tier = "simulator", cmd = {cmd:?} }},
]
"#
        )
    };
    let omitted_rb = run_plan(
        xcode_wf.clone(),
        &macos_toml(
            "xcodebuild -project App.xcodeproj -scheme App test",
            "build/unit.xcresult/**",
        ),
        false,
    );
    assert_eq!(
        omitted_rb.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-13 P1-6: omitting `-resultBundlePath` MUST fail closed (`Blocked`)"
    );
    let non_recursive_xcresult = run_plan(
        xcode_wf.clone(),
        &macos_toml(
            "xcodebuild -project App.xcodeproj -scheme App -resultBundlePath build/unit.xcresult test",
            "build/unit.xcresult",
        ),
        false,
    );
    assert_eq!(
        non_recursive_xcresult.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-13 P1-6: bare file-only `build/unit.xcresult` glob MUST NOT satisfy `.xcresult` directory bundle"
    );
    let valid_xcresult = run_plan(
        xcode_wf,
        &macos_toml(
            "xcodebuild -project App.xcodeproj -scheme App -resultBundlePath build/unit.xcresult test",
            "build/unit.xcresult/**",
        ),
        false,
    );
    assert_eq!(
        valid_xcresult.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-13 P1-6: matching `-resultBundlePath` + recursive `build/unit.xcresult/**` MUST migrate cleanly"
    );

    // 7. Round-13 Spec P1-7: `brew test` and non-list `xcrun simctl` MUST NOT be silently ignored!
    let brew_test_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Brew\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: brew test myformula && cargo test\n",
    )
    .unwrap();
    let brew_omitted = run_plan(brew_test_wf.clone(), &simple_wf_toml("cargo test"), false);
    assert_eq!(
        brew_omitted.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-13 P1-7: `cargo test` alone MUST NOT satisfy `brew test myformula && cargo test`"
    );
    let brew_included = run_plan(
        brew_test_wf,
        &simple_wf_toml("brew test myformula && cargo test"),
        false,
    );
    assert_eq!(
        brew_included.coverage_entries[0].disposition,
        CiDisposition::Migrated
    );

    // 8. Round-13 Spec P1-8: Single-quoted `${{ ... }}` expression in `run:` MUST fail closed!
    let single_quoted_expr_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Expr\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: \"test -n '${{ github.event.pull_request.body }}'\"\n",
    )
    .unwrap();
    let expr_plan = run_plan(
        single_quoted_expr_wf,
        &simple_wf_toml("test -n '${{ github.event.pull_request.body }}'"),
        false,
    );
    assert_eq!(
        expr_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-13 P1-8: `${{ ... }}` inside single quotes MUST fail closed (`Blocked`)"
    );

    // 9. Round-13 Spec P2-1: `!`-prefixed artifact exclusion lines MUST NOT be discarded (`Blocked`)!
    let excl_art_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Excl\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n      - uses: actions/upload-artifact@v4\n        if: failure()\n        with:\n          name: logs\n          path: |\n            reports/**\n            !reports/secret.txt\n",
    )
    .unwrap();
    assert!(excl_art_wf.job_inspections["unit"].has_artifact_exclusions);
    let excl_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
artifacts_on_failure = ["reports/**"]
checks = [{ name = "t", tier = "hermetic", cmd = "cargo test" }]
"#;
    let excl_plan = run_plan(excl_art_wf, excl_toml, false);
    assert_eq!(
        excl_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-13 P2-1: `!` artifact exclusion pattern MUST classify job as Blocked"
    );

    // 10. Round-13 Spec P2-2: Official GitHub Actions filter syntax (`?` = 0..=1 of preceding char,
    //     `+` = 1+ of preceding char, `[...]` class) AND `tags-ignore:` tag-only release workflows!
    assert!(tsf_policy::ci_migration::github_branch_glob_matches("main?", "mai"));
    assert!(tsf_policy::ci_migration::github_branch_glob_matches("main?", "main"));
    assert!(!tsf_policy::ci_migration::github_branch_glob_matches("main?", "mainx"));
    assert!(tsf_policy::ci_migration::github_branch_glob_matches("ma+in", "main"));
    assert!(tsf_policy::ci_migration::github_branch_glob_matches("ma+in", "maain"));
    assert!(!tsf_policy::ci_migration::github_branch_glob_matches("ma+in", "min"));
    assert!(tsf_policy::ci_migration::github_branch_glob_matches("release/[0-9]+", "release/42"));

    let tags_ignore_rel_wf = parse_ci_workflow_blob(
        ".github/workflows/release.yml",
        b"name: TagOnlyRelease\non:\n  push:\n    tags-ignore: ['*-rc*']\njobs:\n  publish:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n",
    )
    .unwrap();
    let tags_ignore_plan = run_plan(tags_ignore_rel_wf, &simple_wf_toml("cargo test"), false);
    assert!(
        tags_ignore_plan.advisories.is_empty(),
        "Round-13 P2-2: tag-only `tags-ignore:` workflow MUST NOT emit default-branch ReleaseCostAdvisory"
    );

    // 11. Round-13 Spec P2-3: UTF-8 / Unicode characters in shell arguments (`café`) MUST NOT be
    //     corrupted by byte-to-char casting!
    let utf8_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        "name: UTF8\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: test -f café.txt\n"
            .as_bytes(),
    )
    .unwrap();
    let utf8_corrupted = run_plan(utf8_wf.clone(), &simple_wf_toml("test -f cafÃ©.txt"), false);
    assert_eq!(
        utf8_corrupted.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-13 P2-3: corrupted Latin-1 mojibake `cafÃ©.txt` MUST NOT match UTF-8 `café.txt`"
    );
    let utf8_exact = run_plan(utf8_wf, &simple_wf_toml("test -f café.txt"), false);
    assert_eq!(
        utf8_exact.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-13 P2-3: exact UTF-8 `test -f café.txt` MUST migrate cleanly"
    );
}

#[test]
fn codex_r14_spec_p1_1_to_p1_8_and_p2_1_regression_suite() {
    use tsf_adapters::runner_backend::{DockerCapabilityProbeKind, docker_capability_probe_kind};
    use tsf_policy::config::HostConfig;

    let simple_wf_toml = |cmd: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust", "python3"]
timeout_minutes = 15

[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust", "python3"]
checks = [
  {{ name = "verify", tier = "hermetic", cmd = {cmd:?} }},
]
"#
        )
    };
    let run_plan = |wf: tsf_policy::ci_migration::ParsedCiWorkflow,
                    toml: &str,
                    include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(toml).unwrap();
        let acks = CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_verification_target_change: true,
            ..Default::default()
        };
        plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: acks,
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
        })
        .unwrap()
    };

    // 1. Round-14 Spec P1-1: Per-character glob quoting in `ShellWordToken`:
    //    `test ! -e 'Cargo.to'?l` (unquoted `?`) MUST NOT collide with `test ! -e 'Cargo.to?l'` (quoted `?`)!
    let mixed_glob_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: MixedGlob\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: test ! -e 'Cargo.to'?l\n",
    )
    .unwrap();
    let fully_quoted_mismatch = run_plan(
        mixed_glob_wf.clone(),
        &simple_wf_toml("test ! -e 'Cargo.to?l'"),
        false,
    );
    assert_eq!(
        fully_quoted_mismatch.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-14 P1-1: `'Cargo.to?l'` MUST NOT match `'Cargo.to'?l`"
    );
    let matching_unquoted_q = run_plan(
        mixed_glob_wf,
        &simple_wf_toml("test ! -e 'Cargo.to'?l"),
        false,
    );
    assert_eq!(
        matching_unquoted_q.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-14 P1-1: identical `'Cargo.to'?l` MUST migrate cleanly"
    );

    // 2. Round-14 Spec P1-2: Unsupported candidate Check commands MUST emit opaque barriers so
    //    contiguous slice matching can NEVER cross an unsupported intervening check!
    let barrier_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Barrier\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: ./scripts/generate.sh && cp out/api.json api.json && git diff --exit-code -- api.json\n",
    )
    .unwrap();
    let barrier_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15

[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [
  { name = "gen", tier = "hermetic", cmd = "./scripts/generate.sh && cp out/api.json api.json" },
  { name = "overwrite", tier = "hermetic", cmd = "cat baseline/api.json > api.json" },
  { name = "diff", tier = "hermetic", cmd = "git diff --exit-code -- api.json" },
]
"#;
    let barrier_plan = run_plan(barrier_wf, barrier_toml, false);
    assert_eq!(
        barrier_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-14 P1-2: unsupported intervening check `cat baseline/api.json > api.json` MUST block contiguous match"
    );

    // 3. Round-14 Spec P1-3: `docker manifest push` and all OCI manifest publication MUST classify
    //    as `is_release_or_deploy = true` (`Retained`, zero `proposed_edits`)!
    for oci_cmd in [
        "docker manifest push ghcr.io/acme/app:latest",
        "docker image push ghcr.io/acme/app:latest",
        "docker buildx imagetools create -t ghcr.io/acme/app:latest ghcr.io/acme/app:arm64",
        "docker plugin push ghcr.io/acme/plugin:latest",
        "podman push ghcr.io/acme/app:latest",
    ] {
        let yaml = format!(
            "name: OciPub\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  publish:\n    runs-on: ubuntu-latest\n    needs: [unit]\n    steps:\n      - uses: actions/checkout@v4\n      - run: {oci_cmd}\n"
        );
        let parsed = parse_ci_workflow_blob(".github/workflows/oci.yml", yaml.as_bytes()).unwrap();
        assert!(
            parsed.job_inspections["publish"].is_release_or_deploy,
            "Round-14 P1-3: `{oci_cmd}` MUST set is_release_or_deploy=true"
        );
        let plan = run_plan(parsed, &simple_wf_toml("cargo test"), true);
        assert!(
            plan.coverage_entries
                .iter()
                .all(|e| e.disposition == CiDisposition::Retained),
            "Round-14 P1-3: `{oci_cmd}` MUST keep all jobs Retained"
        );
        assert!(plan.proposed_edits.is_empty());
    }

    // 4. Round-14 Spec P1-4: Workflow artifact paths containing `[`, `]`, `{`, or `}` MUST fail
    //    closed (`Blocked`) because TSF's collector does not implement character classes / brace expansion!
    let bracket_art_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: BracketArt\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n      - uses: actions/upload-artifact@v4\n        if: failure()\n        with:\n          name: xml\n          path: reports/test-[0-9].xml\n",
    )
    .unwrap();
    let bracket_art_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
artifacts_on_failure = ["reports/test-[0-9].xml"]
checks = [{ name = "t", tier = "hermetic", cmd = "cargo test" }]
"#;
    let bracket_plan = run_plan(bracket_art_wf, bracket_art_toml, false);
    assert_eq!(
        bracket_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-14 P1-4: `[0-9]` artifact glob MUST fail closed (`Blocked`)"
    );
    assert!(
        bracket_plan.coverage_entries[0]
            .blocking_reason
            .as_deref()
            .unwrap_or("")
            .contains("unsupported artifact glob syntax"),
        "expected unsupported artifact glob syntax blocking reason, got: {:?}",
        bracket_plan.coverage_entries[0].blocking_reason
    );

    // 5. Round-14 Spec P1-5 & P2-1: Generated toolchain capability identifiers MUST use valid
    //    `RunnerCapability` slug syntax (no dots), parse inside real `HostConfig::from_toml_str`,
    //    AND `docker_capability_probe_kind` MUST emit version-specific runtime probes while
    //    refusing unknown capabilities (`Unprobed`)!
    let pinned_tools_wf = parse_ci_workflow_blob(
        ".github/workflows/tools.yml",
        b"name: Tools\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-python@v5\n        with:\n          python-version: '3.13'\n      - uses: dtolnay/rust-toolchain@master\n        with:\n          toolchain: '1.80.0'\n      - uses: actions/setup-node@v4\n        with:\n          node-version: '22.14.0'\n      - uses: actions/setup-go@v5\n        with:\n          go-version: '1.23'\n      - uses: actions/setup-java@v4\n        with:\n          java-version: '21'\n      - run: cargo test\n",
    )
    .unwrap();
    let caps = &pinned_tools_wf.job_inspections["unit"].inferred_capabilities;
    for expected in [
        "python-3-13",
        "rust-1-80-0",
        "node-22-14-0",
        "go-1-23",
        "java-21",
    ] {
        assert!(
            caps.contains(expected),
            "Round-14 P2-1: expected normalized slug `{expected}` in {caps:?}"
        );
        assert!(
            RunnerCapability::new(expected).is_ok(),
            "Round-14 P2-1: `{expected}` MUST be a valid RunnerCapability slug"
        );
        assert!(
            matches!(
                docker_capability_probe_kind(expected, "linux", "arm64"),
                DockerCapabilityProbeKind::ShellProbe(_)
            ),
            "Round-14 P1-5: `{expected}` MUST map to a real version-specific ShellProbe"
        );
    }
    assert!(
        matches!(
            docker_capability_probe_kind("rust-nightly", "linux", "arm64"),
            DockerCapabilityProbeKind::ShellProbe(ref s) if s.contains("nightly")
        ),
        "Round-14 P1-5: `rust-nightly` MUST map to a nightly runtime probe"
    );
    assert_eq!(
        docker_capability_probe_kind("linux", "linux", "arm64"),
        DockerCapabilityProbeKind::StaticPlatformTag
    );
    assert_eq!(
        docker_capability_probe_kind("arm64", "linux", "arm64"),
        DockerCapabilityProbeKind::StaticPlatformTag
    );
    assert_eq!(
        docker_capability_probe_kind("macos", "linux", "arm64"),
        DockerCapabilityProbeKind::Unprobed,
        "Round-14 P1-5: foreign OS tag MUST NOT be auto-verified"
    );
    assert_eq!(
        docker_capability_probe_kind("custom-magic", "linux", "arm64"),
        DockerCapabilityProbeKind::Unprobed,
        "Round-14 P1-5: unknown capability MUST return Unprobed and fail closed"
    );
    assert_eq!(
        docker_capability_probe_kind("docker-build", "linux", "arm64"),
        DockerCapabilityProbeKind::Unprobed,
        "Round-14 P1-5: unprobed docker-build MUST NOT be auto-verified on Docker backend"
    );
    let host_toml_with_pinned_caps = r#"version = 1

[temporal]
profile = "local-dev"

[ingress]
webhook_bind = "127.0.0.1:8080"
ui_bind = "127.0.0.1:8081"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.1/32"]

[capacity]
total_ram_gib = 128
host_reserve_gib = 32
linux_pool_gib = 48
macos_slot_gib = 24
macos_slots = 2
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 40
run_archive_ceiling_gib = 10
free_ssd_floor_gib = 100
max_concurrent_agy = 2
max_concurrent_claude = 2
reserve_pct_agy_gemini = 10
reserve_pct_claude_max = 10
reserve_pct_agy_3p = 10

[[capacity_groups]]
id = "studio-linux"
memory_mib = 49152
max_concurrent_runs = 6

[[runner_platforms]]
id = "studio-linux-arm64"
adapter = "docker"
runtime = "orbstack"
image = "tsf-linux-runner@sha256:1111111111111111111111111111111111111111111111111111111111111111"
capacity_group = "studio-linux"
os = "linux"
arch = "arm64"
isolation = "container_egress_guarded"
capabilities = ["linux", "arm64", "rust", "rust-1-80-0", "rust-nightly", "python3", "python-3-13", "node22", "node-22-14-0", "go-1-23", "java-21"]

[signing]
committer_name = "TSF Test"
committer_email = "tsf-test@example.com"
ssh_signing_keychain_account = "tsf-ssh-key"
codesign_cert_sha1 = ""

[github]

[observability]
ops_repo = "mikeacjones/tsf-ops"
desktop_notifications = false
"#;
    HostConfig::from_toml_str(host_toml_with_pinned_caps)
        .expect("Round-14 P2-1: generated versioned capability slugs MUST parse cleanly in HostConfig::from_toml_str");

    // 6. Round-14 Spec P1-6: `actions/checkout` with `submodules`, `lfs`, or `sparse-checkout`
    //    MUST classify as `Blocked`!
    for (label, with_yaml) in [
        ("submodules", "submodules: recursive"),
        ("lfs", "lfs: true"),
        ("sparse-checkout", "sparse-checkout: web"),
    ] {
        let yaml = format!(
            "name: CheckoutOpt\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          {with_yaml}\n      - run: cargo test\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/co.yml", yaml.as_bytes()).unwrap();
        assert!(
            !wf.job_inspections["unit"].unsupported_checkout_options.is_empty(),
            "Round-14 P1-6: `{label}` MUST populate unsupported_checkout_options"
        );
        let plan = run_plan(wf, &simple_wf_toml("cargo test"), false);
        assert_eq!(
            plan.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-14 P1-6: `actions/checkout` with `{label}` MUST classify as Blocked"
        );
    }

    // 7. Round-14 Spec P1-7: Hardcoded repo scripts (`duo_control/`, `ephemeral_sim.sh`) MUST NOT
    //    be silently discarded as setup!
    for script in ["./scripts/duo_control/verify.sh", "./scripts/ephemeral_sim.sh"] {
        let yaml = format!(
            "name: Script\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {script} && cargo test\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/scr.yml", yaml.as_bytes()).unwrap();
        let omitted = run_plan(wf.clone(), &simple_wf_toml("cargo test"), false);
        assert_eq!(
            omitted.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-14 P1-7: omitting `{script}` MUST fail closed (`Blocked`)"
        );
        let included = run_plan(
            wf,
            &simple_wf_toml(&format!("{script} && cargo test")),
            false,
        );
        assert_eq!(
            included.coverage_entries[0].disposition,
            CiDisposition::Migrated,
            "Round-14 P1-7: matching `{script} && cargo test` MUST migrate cleanly"
        );
    }

    // 8. Round-14 Spec P1-8: `unset CI` MUST mutate inherited runner environment state so
    //    `unset CI && ./scripts/verify.sh` NEVER equals `./scripts/verify.sh`!
    let unset_ci_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: UnsetCI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: unset CI && ./scripts/verify.sh\n",
    )
    .unwrap();
    let without_unset = run_plan(
        unset_ci_wf.clone(),
        &simple_wf_toml("./scripts/verify.sh"),
        false,
    );
    assert_eq!(
        without_unset.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-14 P1-8: `./scripts/verify.sh` MUST NOT satisfy `unset CI && ./scripts/verify.sh`"
    );
    let with_unset = run_plan(
        unset_ci_wf,
        &simple_wf_toml("unset CI && ./scripts/verify.sh"),
        false,
    );
    assert_eq!(
        with_unset.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-14 P1-8: identical `unset CI && ./scripts/verify.sh` MUST migrate cleanly"
    );
}

#[test]
fn codex_r15_spec_p1_1_to_p1_11_regression_suite() {
    use std::process::Command;
    use tsf_adapters::runner_backend::{
        DockerCapabilityProbeKind, docker_capability_probe_kind, docker_image_matches_platform,
        parse_docker_image_inspect_output,
    };

    let simple_wf_toml = |cmd: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust", "python3", "node22"]
timeout_minutes = 15

[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust", "python3", "node22"]
checks = [
  {{ name = "verify", tier = "hermetic", cmd = {cmd:?} }},
]
"#
        )
    };
    let run_plan = |wf: tsf_policy::ci_migration::ParsedCiWorkflow,
                    toml: &str,
                    include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(toml).unwrap();
        let acks = CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_verification_target_change: true,
            ..Default::default()
        };
        plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: acks,
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
        repo_default_branch: None,
        })
        .unwrap()
    };

    // 1. Round-15 Spec P1-1: Execute the real `playwright-chromium` probe command against a
    //    synthetic `PLAYWRIGHT_BROWSERS_PATH` containing `chrome-headless-shell` (matching
    //    `docker/tsf-linux-web-runner.Dockerfile`!).
    let DockerCapabilityProbeKind::ShellProbe(pw_probe) =
        docker_capability_probe_kind("playwright-chromium", "linux", "arm64")
    else {
        panic!("playwright-chromium MUST map to a ShellProbe");
    };
    assert!(
        pw_probe.contains("PLAYWRIGHT_BROWSERS_PATH:-/opt/ms-playwright")
            && pw_probe.contains("chrome-headless-shell"),
        "Round-15 P1-1: playwright probe MUST inspect PLAYWRIGHT_BROWSERS_PATH and chrome-headless-shell: {pw_probe}"
    );
    let pw_tmp = tempfile::TempDir::new().unwrap();
    let pw_dir = pw_tmp.path().join("opt-ms-playwright");
    let headless_dir = pw_dir.join("chromium_headless_shell-1155/chrome-linux");
    std::fs::create_dir_all(&headless_dir).unwrap();
    std::fs::write(headless_dir.join("chrome-headless-shell"), "#!/bin/sh\n").unwrap();
    let pw_ok = Command::new("sh")
        .args(["-c", &pw_probe])
        .env("PLAYWRIGHT_BROWSERS_PATH", &pw_dir)
        .env("PATH", "/usr/bin:/bin")
        .status()
        .unwrap();
    assert!(
        pw_ok.success(),
        "Round-15 P1-1: playwright-chromium probe MUST pass against synthetic chrome-headless-shell"
    );

    // 2. Round-15 Spec P1-2: Docker OCI image inspect parser & OS/arch verification.
    let meta = parse_docker_image_inspect_output(
        "sha256:1111|[\"img@sha256:1111\"]|linux|arm64",
    )
    .expect("4-field inspect output must parse");
    assert!(docker_image_matches_platform(&meta.os, &meta.arch, "linux", "arm64"));
    assert!(
        !docker_image_matches_platform(&meta.os, &meta.arch, "linux", "x86_64"),
        "Round-15 P1-2: arm64 image MUST NOT match declared x86_64 platform"
    );
    assert!(
        parse_docker_image_inspect_output("sha256:1111|[\"img@sha256:1111\"]").is_none(),
        "Round-15 P1-2: incomplete inspect output missing Os/Architecture MUST fail closed"
    );
    assert!(
        docker_image_matches_platform("linux", "amd64", "linux", "x86_64"),
        "amd64 MUST canonicalize to x86_64"
    );

    // 3. Round-15 Spec P1-3: Execute generated Rust channel/version shell probes against both
    //    stable and nightly outputs AND verify symbolic Node selectors (`lts/iron`, `lts/*`,
    //    `current`, `node`) fail closed (`Blocked`)!
    let DockerCapabilityProbeKind::ShellProbe(rust_stable_probe) =
        docker_capability_probe_kind("rust-stable", "linux", "arm64")
    else {
        panic!("rust-stable MUST map to a ShellProbe");
    };
    let DockerCapabilityProbeKind::ShellProbe(rust_180_probe) =
        docker_capability_probe_kind("rust-1-80-0", "linux", "arm64")
    else {
        panic!("rust-1-80-0 MUST map to a ShellProbe");
    };
    let run_rustc_probe = |probe: &str, rustc_ver: &str| -> bool {
        let dir = tempfile::TempDir::new().unwrap();
        let rustc_bin = dir.path().join("rustc");
        let cargo_bin = dir.path().join("cargo");
        std::fs::write(&rustc_bin, format!("#!/bin/sh\necho '{rustc_ver}'\n")).unwrap();
        std::fs::write(&cargo_bin, "#!/bin/sh\necho 'cargo 1.80.0'\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&rustc_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(&cargo_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        Command::new("sh")
            .args(["-c", probe])
            .env("PATH", format!("{}:/usr/bin:/bin", dir.path().display()))
            .status()
            .unwrap()
            .success()
    };
    assert!(
        run_rustc_probe(&rust_stable_probe, "rustc 1.80.0 (051478957 2024-07-21)"),
        "Round-15 P1-3: stable rust probe MUST accept rustc 1.80.0"
    );
    assert!(
        !run_rustc_probe(&rust_stable_probe, "rustc 1.80.0-nightly (abc123 2024-07-21)"),
        "Round-15 P1-3: stable rust probe MUST reject rustc 1.80.0-nightly"
    );
    assert!(
        run_rustc_probe(&rust_180_probe, "rustc 1.80.0 (051478957 2024-07-21)"),
        "Round-15 P1-3: rust-1-80-0 probe MUST accept rustc 1.80.0"
    );
    assert!(
        !run_rustc_probe(&rust_180_probe, "rustc 1.80.0-nightly (abc123 2024-07-21)"),
        "Round-15 P1-3: rust-1-80-0 probe MUST reject rustc 1.80.0-nightly"
    );

    for sym_node in ["lts/iron", "lts/*", "current", "node"] {
        let yaml = format!(
            "name: SymNode\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-node@v4\n        with:\n          node-version: '{sym_node}'\n      - run: node --test\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/node.yml", yaml.as_bytes()).unwrap();
        assert!(
            !wf.job_inspections["unit"].unproven_toolchain_pins.is_empty(),
            "Round-15 P1-3: symbolic node-version '{sym_node}' MUST populate unproven_toolchain_pins"
        );
        let plan = run_plan(wf, &simple_wf_toml("node --test"), false);
        assert_eq!(
            plan.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-15 P1-3: symbolic node-version '{sym_node}' MUST classify as Blocked"
        );
    }

    // 4. Round-15 Spec P1-4: `docker compose build --push`, `docker build --push`,
    //    `podman build --push`, `docker stack deploy`, `uv publish`, `uvx twine upload`,
    //    and `uv tool run twine upload` MUST all classify as `is_release_or_deploy = true` (`Retained`)!
    for pub_cmd in [
        "docker compose build --push",
        "docker build --push -t ghcr.io/acme/app:latest .",
        "podman build --push -t ghcr.io/acme/app:latest .",
        "docker stack deploy -c compose.yml prod",
        "uv publish",
        "uvx twine upload dist/*",
        "uv tool run twine upload dist/*",
    ] {
        let yaml = format!(
            "name: Pub15\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  pub:\n    runs-on: ubuntu-latest\n    needs: [unit]\n    steps:\n      - uses: actions/checkout@v4\n      - run: {pub_cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/pub15.yml", yaml.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["pub"].is_release_or_deploy,
            "Round-15 P1-4: `{pub_cmd}` MUST set is_release_or_deploy=true"
        );
        let plan = run_plan(wf, &simple_wf_toml("cargo test"), true);
        assert!(
            plan.coverage_entries
                .iter()
                .all(|e| e.disposition == CiDisposition::Retained),
            "Round-15 P1-4: `{pub_cmd}` MUST keep all jobs Retained"
        );
        assert!(plan.proposed_edits.is_empty());
    }

    // 5. Round-15 Spec P1-5: Per-character quoting inside `[...]` bracket expressions!
    //    `test ! -e Cargo.to[a-z]l` MUST NOT equal `test ! -e Cargo.to[a"-"z]l`!
    let bracket_range_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: BracketClass\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: test ! -e Cargo.to[a-z]l\n",
    )
    .unwrap();
    let quoted_dash_plan = run_plan(
        bracket_range_wf.clone(),
        &simple_wf_toml(r#"test ! -e Cargo.to[a"-"z]l"#),
        false,
    );
    assert_eq!(
        quoted_dash_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-15 P1-5: `Cargo.to[a\"-\"z]l` MUST NOT match `Cargo.to[a-z]l`"
    );
    let exact_range_plan = run_plan(
        bracket_range_wf,
        &simple_wf_toml("test ! -e Cargo.to[a-z]l"),
        false,
    );
    assert_eq!(
        exact_range_plan.coverage_entries[0].disposition,
        CiDisposition::Migrated
    );

    // 6. Round-15 Spec P1-6: `export SKIP_TESTS && SKIP_TESTS=1 && ./scripts/verify.sh`
    //    MUST propagate `SKIP_TESTS=1` into active environment so it NEVER equals `./scripts/verify.sh`!
    let export_then_assign_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: ExportAssign\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: export SKIP_TESTS && SKIP_TESTS=1 && ./scripts/verify.sh\n",
    )
    .unwrap();
    let plain_verify = run_plan(
        export_then_assign_wf.clone(),
        &simple_wf_toml("./scripts/verify.sh"),
        false,
    );
    assert_eq!(
        plain_verify.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-15 P1-6: `./scripts/verify.sh` MUST NOT satisfy `export SKIP_TESTS && SKIP_TESTS=1 && ./scripts/verify.sh`"
    );
    let matching_export_assign = run_plan(
        export_then_assign_wf,
        &simple_wf_toml("export SKIP_TESTS=1 && ./scripts/verify.sh"),
        false,
    );
    assert_eq!(
        matching_export_assign.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-15 P1-6: equivalent `export SKIP_TESTS=1 && ./scripts/verify.sh` MUST migrate cleanly"
    );

    // 7. Round-15 Spec P1-7: Workflow/job/step `shell:` overrides (`./scripts/verify-wrapper.sh {0}`,
    //    `pwsh`, `python`) MUST classify the job as `Blocked`!
    for (label, yaml) in [
        (
            "step-shell",
            "name: Sh\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - shell: ./scripts/verify-wrapper.sh {0}\n        run: cargo test\n",
        ),
        (
            "workflow-defaults-shell",
            "name: WfSh\non:\n  push:\n    branches: [main]\ndefaults:\n  run:\n    shell: pwsh\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
        ),
        (
            "job-defaults-shell",
            "name: JobSh\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    defaults:\n      run:\n        shell: python\n    steps:\n      - uses: actions/checkout@v4\n      - run: print('ok')\n",
        ),
    ] {
        let wf = parse_ci_workflow_blob(".github/workflows/sh.yml", yaml.as_bytes()).unwrap();
        assert!(
            !wf.job_inspections["unit"].unsupported_shells.is_empty(),
            "Round-15 P1-7: `{label}` MUST populate unsupported_shells"
        );
        let plan = run_plan(wf, &simple_wf_toml("cargo test"), false);
        assert_eq!(
            plan.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-15 P1-7: `{label}` MUST classify as Blocked"
        );
    }

    // 8. Round-15 Spec P1-9: `docker/build-push-action` omitting `with.context` (default Git
    //    context) MUST NOT match `docker buildx build --load -t app:ci .` (local `.` context)!
    let omitted_ctx_wf = parse_ci_workflow_blob(
        ".github/workflows/docker.yml",
        b"name: DockerCtx\non:\n  push:\n    branches: [main]\njobs:\n  docker:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          load: true\n          tags: app:ci\n",
    )
    .unwrap();
    let docker_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["docker-build"]
timeout_minutes = 15
[[check_groups]]
name = "docker"
os = "linux"
resources = "standard"
requires = ["docker-build"]
checks = [{ name = "build", tier = "hermetic", cmd = "docker buildx build --load -t app:ci ." }]
"#;
    let omitted_ctx_plan = run_plan(omitted_ctx_wf, docker_toml, false);
    assert_eq!(
        omitted_ctx_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-15 P1-9: omitted `with.context` on build-push-action MUST NOT match local `.` context"
    );

    // 9. Round-15 Spec P1-10: Frozen-lockfile verification commands (`npm ci`,
    //    `pnpm install --frozen-lockfile`, `bundle install --deployment`) MUST NOT be discarded!
    let npm_ci_wf = parse_ci_workflow_blob(
        ".github/workflows/npm.yml",
        b"name: NpmCi\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npm ci && npm test\n",
    )
    .unwrap();
    let npm_install_plan = run_plan(
        npm_ci_wf.clone(),
        &simple_wf_toml("npm install && npm test"),
        false,
    );
    assert_eq!(
        npm_install_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-15 P1-10: `npm install && npm test` MUST NOT satisfy `npm ci && npm test`"
    );
    let npm_ci_exact = run_plan(npm_ci_wf, &simple_wf_toml("npm ci && npm test"), false);
    assert_eq!(
        npm_ci_exact.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-15 P1-10: matching `npm ci && npm test` MUST migrate cleanly"
    );

    // 10. Round-15 Spec P1-11: History/tag-sensitive `actions/checkout` options (`fetch-depth: 0`,
    //     `fetch-tags: true`) MUST classify as `Blocked`, while `fetch-depth: 1` stays allowed!
    for (label, with_yaml, expect_blocked) in [
        ("fetch-depth-0", "fetch-depth: 0", true),
        ("fetch-depth-2", "fetch-depth: 2", true),
        ("fetch-tags-true", "fetch-tags: true", true),
        ("fetch-depth-1", "fetch-depth: 1", false),
    ] {
        let yaml = format!(
            "name: FetchOpt\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          {with_yaml}\n      - run: cargo test\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/fetch.yml", yaml.as_bytes()).unwrap();
        let plan = run_plan(wf, &simple_wf_toml("cargo test"), false);
        let expected = if expect_blocked {
            CiDisposition::Blocked
        } else {
            CiDisposition::Migrated
        };
        assert_eq!(
            plan.coverage_entries[0].disposition, expected,
            "Round-15 P1-11: checkout option `{label}` expected {expected:?}, got {:?}",
            plan.coverage_entries[0].disposition
        );
    }
}

#[test]
fn codex_r16_spec_p1_1_to_p1_6_and_p2_1_p2_4_regression_suite() {
    use std::process::Command;
    use tsf_adapters::runner_backend::{DockerCapabilityProbeKind, docker_capability_probe_kind};

    let simple_wf_toml = |cmd: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust", "python3", "node22"]
timeout_minutes = 15

[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust", "python3", "node22"]
checks = [
  {{ name = "verify", tier = "hermetic", cmd = {cmd:?} }},
]
"#
        )
    };
    let run_plan_with_opts = |wf: tsf_policy::ci_migration::ParsedCiWorkflow,
                              toml: &str,
                              include_edits: bool,
                              host_platforms: Vec<RunnerPlatformDescriptor>,
                              repo_default_branch: Option<String>| {
        let cfg = RepoConfig::from_toml_str(toml).unwrap();
        let acks = CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_verification_target_change: true,
            ..Default::default()
        };
        plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: cfg,
            host_platforms,
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: acks,
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch,
        })
        .unwrap()
    };
    let run_plan = |wf: tsf_policy::ci_migration::ParsedCiWorkflow, toml: &str, include_edits: bool| {
        run_plan_with_opts(
            wf,
            toml,
            include_edits,
            host_platforms_with_tart_linux_and_macos(),
            None,
        )
    };

    // 1. Round-16 Standards P2-1: Inspected `repo_default_branch = Some("main")` MUST emit the
    //    `push:main` release cost advisory even when candidate `.tsf.toml` sets `[git] base_branch = "develop"`!
    let rel_main_wf = parse_ci_workflow_blob(
        ".github/workflows/release.yml",
        b"name: Release\non:\n  push:\n    branches: [main]\njobs:\n  publish:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          push: true\n          platforms: linux/amd64,linux/arm64\n",
    )
    .unwrap();
    let develop_toml = r#"version = 2
[git]
base_branch = "develop"
branch_prefix = "tsf/"
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [{ name = "t", tier = "hermetic", cmd = "cargo test" }]
"#;
    let rel_plan = run_plan_with_opts(
        rel_main_wf,
        develop_toml,
        false,
        host_platforms_with_tart_linux_and_macos(),
        Some("main".to_string()),
    );
    assert_eq!(
        rel_plan.advisories.len(),
        1,
        "Round-16 Standards P2-1: inspected default branch `main` MUST preserve push:main release advisory despite `[git] base_branch = \"develop\"`"
    );

    // 2. Round-16 Spec P1-1: Unproven state-changing commands preceding matched responsibilities
    //    (in checks, `[preflight]`, or `prep_commands`) MUST fail closed (`Blocked`)!
    let fmt_check_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Fmt\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo fmt --all -- --check\n",
    )
    .unwrap();
    let autofmt_before_check = run_plan(
        fmt_check_wf.clone(),
        &simple_wf_toml("cargo fmt --all && cargo fmt --all -- --check"),
        false,
    );
    assert_eq!(
        autofmt_before_check.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-16 Spec P1-1: `cargo fmt --all && cargo fmt --all -- --check` MUST NOT satisfy `cargo fmt --all -- --check`"
    );
    let prep_autofmt_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
prep_commands = ["cargo fmt --all"]
checks = [{ name = "fmt", tier = "hermetic", cmd = "cargo fmt --all -- --check" }]
"#;
    let prep_autofmt_plan = run_plan(fmt_check_wf.clone(), prep_autofmt_toml, false);
    assert_eq!(
        prep_autofmt_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-16 Spec P1-1: mutating `prep_commands = [\"cargo fmt --all\"]` MUST fail closed"
    );
    let prefix_plan = run_plan(
        fmt_check_wf,
        &simple_wf_toml("test -f Cargo.toml && cargo fmt --all -- --check"),
        false,
    );
    assert_eq!(
        prefix_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-17 Spec P1-1: ZERO preceding commands are allowed before matched workflow checks (eliminating heuristic prefix allowlists)"
    );

    // 3. Round-16 Spec P1-2: Package-specific & dependency-changing installs MUST NOT be discarded!
    let npm_override_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: NpmOverride\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npm ci && npm install --no-save react@18 && npm test\n",
    )
    .unwrap();
    let without_override = run_plan(
        npm_override_wf.clone(),
        &simple_wf_toml("npm ci && npm test"),
        false,
    );
    assert_eq!(
        without_override.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-16 Spec P1-2: `npm ci && npm test` MUST NOT satisfy `npm ci && npm install --no-save react@18 && npm test`"
    );
    let with_override = run_plan(
        npm_override_wf,
        &simple_wf_toml("npm ci && npm install --no-save react@18 && npm test"),
        false,
    );
    assert_eq!(
        with_override.coverage_entries[0].disposition,
        CiDisposition::Migrated
    );

    // 4. Round-16 Spec P1-3: Executable availability probes (`command -v`) MUST NOT be discarded!
    let probe_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Probe\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: command -v protoc && cargo test\n",
    )
    .unwrap();
    let without_probe = run_plan(probe_wf.clone(), &simple_wf_toml("cargo test"), false);
    assert_eq!(
        without_probe.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-16 Spec P1-3: `cargo test` alone MUST NOT satisfy `command -v protoc && cargo test`"
    );
    let with_probe = run_plan(
        probe_wf,
        &simple_wf_toml("command -v protoc && cargo test"),
        false,
    );
    assert_eq!(
        with_probe.coverage_entries[0].disposition,
        CiDisposition::Migrated
    );

    // 5. Round-16 Spec P1-4: Package-execution wrappers (`npx wrangler deploy`, `pnpx vercel deploy`,
    //    `yarn dlx flyctl deploy`, `pipx run twine upload`, `bundle exec fastlane release`) MUST
    //    set `is_release_or_deploy = true` (`Retained`) and block sibling retirement in mixed `ci.yml`!
    for wrapped_deploy in [
        "npx wrangler deploy",
        "npx -y @cloudflare/wrangler@3 deploy",
        "pnpx vercel deploy --prod",
        "yarn dlx flyctl deploy",
        "npm exec -- wrangler deploy",
        "pipx run twine upload dist/*",
        "poetry run twine upload dist/*",
        "bundle exec fastlane release",
    ] {
        let yaml = format!(
            "name: MixedDeploy\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  deploy:\n    runs-on: ubuntu-latest\n    needs: [unit]\n    steps:\n      - uses: actions/checkout@v4\n      - run: {wrapped_deploy}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", yaml.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["deploy"].is_release_or_deploy,
            "Round-16 Spec P1-4: `{wrapped_deploy}` MUST set is_release_or_deploy=true"
        );
        let plan = run_plan(wf, &simple_wf_toml("cargo test"), true);
        assert!(
            plan.coverage_entries
                .iter()
                .all(|e| e.disposition == CiDisposition::Retained),
            "Round-16 Spec P1-4: mixed workflow with `{wrapped_deploy}` MUST retain ALL jobs"
        );
        assert!(
            plan.proposed_edits.is_empty(),
            "Round-16 Spec P1-4: mixed workflow with `{wrapped_deploy}` MUST emit zero proposed_edits"
        );
    }

    // 6. Round-16 Spec P1-5: Literal non-trailing-slash artifact paths WITH dots (`reports/html.v1`)
    //    MUST require BOTH `reports/html.v1` AND `reports/html.v1/**` in `artifacts_on_failure`!
    let dotted_dir_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: DottedArt\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n      - uses: actions/upload-artifact@v4\n        if: failure()\n        with:\n          name: html-v1\n          path: reports/html.v1\n",
    )
    .unwrap();
    let art_toml = |globs: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
artifacts_on_failure = [{globs}]
checks = [{{ name = "t", tier = "hermetic", cmd = "cargo test" }}]
"#
        )
    };
    let single_only = run_plan(dotted_dir_wf.clone(), &art_toml("\"reports/html.v1\""), false);
    assert_eq!(
        single_only.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-16 Spec P1-5: `[\"reports/html.v1\"]` alone MUST NOT satisfy literal `reports/html.v1`"
    );
    let both_file_and_dir = run_plan(
        dotted_dir_wf,
        &art_toml("\"reports/html.v1\", \"reports/html.v1/**\""),
        false,
    );
    assert_eq!(
        both_file_and_dir.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-16 Spec P1-5: `[\"reports/html.v1\", \"reports/html.v1/**\"]` MUST satisfy `reports/html.v1`"
    );

    // 7. Round-16 Spec P1-6: Structural Docker build context kind (`git_default` directory MUST NOT
    //    collide with omitted `with.context`) AND `with.build-contexts` / `--build-context` parity!
    let omitted_ctx_wf = parse_ci_workflow_blob(
        ".github/workflows/docker.yml",
        b"name: DockerCtx\non:\n  push:\n    branches: [main]\njobs:\n  docker:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          load: true\n          tags: app:ci\n",
    )
    .unwrap();
    let docker_toml = |cmd: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["docker-build"]
timeout_minutes = 15
[[check_groups]]
name = "docker"
os = "linux"
resources = "standard"
requires = ["docker-build"]
checks = [{{ name = "build", tier = "hermetic", cmd = {cmd:?} }}]
"#
        )
    };
    let git_default_dir_collision = run_plan(
        omitted_ctx_wf,
        &docker_toml("docker buildx build --load -t app:ci git_default"),
        false,
    );
    assert_eq!(
        git_default_dir_collision.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-16 Spec P1-6: local directory named `git_default` MUST NOT match omitted action Git context"
    );
    let build_contexts_wf = parse_ci_workflow_blob(
        ".github/workflows/docker-bc.yml",
        b"name: DockerBC\non:\n  push:\n    branches: [main]\njobs:\n  docker:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          context: .\n          load: true\n          tags: app:ci\n          build-contexts: |\n            extra=./extra\n",
    )
    .unwrap();
    let missing_bc = run_plan(
        build_contexts_wf.clone(),
        &docker_toml("docker buildx build --load -t app:ci ."),
        false,
    );
    assert_eq!(
        missing_bc.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-16 Spec P1-6: omitting `--build-context extra=./extra` MUST fail closed"
    );
    let matching_bc = run_plan(
        build_contexts_wf,
        &docker_toml("docker buildx build --load -t app:ci --build-context extra=./extra ."),
        false,
    );
    assert_eq!(
        matching_bc.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-16 Spec P1-6: matching `--build-context extra=./extra` MUST migrate cleanly"
    );

    // 8. Round-16 Spec P2-4: Separate generic `rust` from `rust-stable` so `rust` + `rust-nightly`
    //    coexist cleanly while `dtolnay/rust-toolchain@stable` requires `rust-stable`!
    let run_rustc_probe = |cap: &str, rustc_ver: &str| -> bool {
        let DockerCapabilityProbeKind::ShellProbe(probe) =
            docker_capability_probe_kind(cap, "linux", "arm64")
        else {
            panic!("{cap} MUST map to a ShellProbe");
        };
        let dir = tempfile::TempDir::new().unwrap();
        let rustc_bin = dir.path().join("rustc");
        let cargo_bin = dir.path().join("cargo");
        std::fs::write(&rustc_bin, format!("#!/bin/sh\necho '{rustc_ver}'\n")).unwrap();
        std::fs::write(&cargo_bin, "#!/bin/sh\necho 'cargo 1.80.0'\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&rustc_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
            std::fs::set_permissions(&cargo_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        Command::new("sh")
            .args(["-c", &probe])
            .env("PATH", format!("{}:/usr/bin:/bin", dir.path().display()))
            .status()
            .unwrap()
            .success()
    };
    // Generic `rust` passes on stable, beta, AND nightly!
    assert!(run_rustc_probe("rust", "rustc 1.80.0 (abc 2024-07-21)"));
    assert!(run_rustc_probe("rust", "rustc 1.81.0-beta.1 (abc 2024-08-01)"));
    assert!(run_rustc_probe("rust", "rustc 1.82.0-nightly (abc 2024-08-01)"));
    // `rust-stable` passes ONLY on stable!
    assert!(run_rustc_probe("rust-stable", "rustc 1.80.0 (abc 2024-07-21)"));
    assert!(!run_rustc_probe("rust-stable", "rustc 1.81.0-beta.1 (abc 2024-08-01)"));
    assert!(!run_rustc_probe("rust-stable", "rustc 1.82.0-nightly (abc 2024-08-01)"));
    // `rust-nightly` passes ONLY on nightly, `rust-beta` ONLY on beta!
    assert!(run_rustc_probe("rust-nightly", "rustc 1.82.0-nightly (abc 2024-08-01)"));
    assert!(!run_rustc_probe("rust-nightly", "rustc 1.80.0 (abc 2024-07-21)"));
    assert!(run_rustc_probe("rust-beta", "rustc 1.81.0-beta.1 (abc 2024-08-01)"));
    assert!(!run_rustc_probe("rust-beta", "rustc 1.80.0 (abc 2024-07-21)"));

    // Workflow with `dtolnay/rust-toolchain@stable` MUST require `rust-stable` (blocked on a
    // nightly-only host declaring `["rust", "rust-nightly"]`, migrated on a stable host!).
    let stable_wf = parse_ci_workflow_blob(
        ".github/workflows/stable.yml",
        b"name: Stable\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: dtolnay/rust-toolchain@stable\n      - run: cargo test\n",
    )
    .unwrap();
    assert!(stable_wf.job_inspections["unit"].inferred_capabilities.contains("rust-stable"));
    let nightly_only_host = vec![platform(
        "studio-linux-nightly",
        "docker",
        "studio-linux",
        "linux",
        "arm64",
        RunnerIsolationProfile::ContainerEgressGuarded,
        &["linux", "arm64", "rust", "rust-nightly", "python3", "node22"],
    )];
    let stable_on_nightly = run_plan_with_opts(
        stable_wf.clone(),
        &simple_wf_toml("cargo test"),
        false,
        nightly_only_host.clone(),
        None,
    );
    assert_eq!(
        stable_on_nightly.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-16 Spec P2-4: `dtolnay/rust-toolchain@stable` MUST block on a nightly-only host"
    );
    let stable_on_stable = run_plan(stable_wf, &simple_wf_toml("cargo test"), false);
    assert_eq!(
        stable_on_stable.coverage_entries[0].disposition,
        CiDisposition::Migrated
    );
    // Meanwhile a nightly workflow migrates cleanly on the nightly host declaring `["rust", "rust-nightly"]`!
    let nightly_wf = parse_ci_workflow_blob(
        ".github/workflows/nightly.yml",
        b"name: Nightly\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: dtolnay/rust-toolchain@nightly\n      - run: cargo test\n",
    )
    .unwrap();
    let nightly_on_nightly = run_plan_with_opts(
        nightly_wf,
        &simple_wf_toml("cargo test"),
        false,
        nightly_only_host,
        None,
    );
    assert_eq!(
        nightly_on_nightly.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-16 Spec P2-4: `dtolnay/rust-toolchain@nightly` MUST migrate cleanly on a host with `[\"rust\", \"rust-nightly\"]`"
    );
}

#[test]
fn codex_r17_spec_p1_1_to_p1_7_and_p2_5_regression_suite() {
    let simple_wf_toml = |cmd: &str, requires: &str, artifacts: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = [{requires}]
checks = [{{ name = "c", tier = "hermetic", cmd = {cmd_json} }}]
artifacts_on_failure = [{artifacts}]
"#,
            cmd_json = serde_json::to_string(cmd).unwrap(),
        )
    };
    let run_plan = |wf, toml: &str, include_edits: bool| {
        plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: RepoConfig::from_toml_str(toml).unwrap(),
            host_platforms: host_platforms_without_tart_linux(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: None,
        })
        .unwrap()
    };

    // 1. Round-17 Spec P1-1: Heuristic read-only prefix allowlist is eliminated — preceding
    //    `npm run lint -- --fix` (or ANY command before matched workflow steps) MUST fail closed!
    let lint_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Lint\non:\n  push:\n    branches: [main]\njobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npm run lint\n",
    )
    .unwrap();
    let autofix_prefix_plan = run_plan(
        lint_wf.clone(),
        &simple_wf_toml("npm run lint -- --fix && npm run lint", r#""node22""#, ""),
        false,
    );
    assert_eq!(
        autofix_prefix_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-17 Spec P1-1: `npm run lint -- --fix && npm run lint` MUST fail closed against `npm run lint`"
    );
    let exact_lint_plan = run_plan(
        lint_wf,
        &simple_wf_toml("npm run lint", r#""node22""#, ""),
        false,
    );
    assert_eq!(
        exact_lint_plan.coverage_entries[0].disposition,
        CiDisposition::Migrated
    );

    // 2. Round-17 Spec P1-2: Unguarded `cargo fetch` in `prep_commands` / `[preflight]` MUST fail
    //    closed, while strictly lockfile-preserving `cargo fetch --locked` / `--frozen` is allowed!
    let rust_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Rust\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test --locked\n",
    )
    .unwrap();
    let unguarded_fetch_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
prep_commands = ["cargo fetch"]
checks = [{ name = "t", tier = "hermetic", cmd = "cargo test --locked" }]
"#;
    assert_eq!(
        run_plan(rust_wf.clone(), unguarded_fetch_toml, false).coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-17 Spec P1-2: unguarded `prep_commands = [\"cargo fetch\"]` MUST fail closed"
    );
    let locked_fetch_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
prep_commands = ["cargo fetch --locked"]
checks = [{ name = "t", tier = "hermetic", cmd = "cargo test --locked" }]
"#;
    assert_eq!(
        run_plan(rust_wf, locked_fetch_toml, false).coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-17 Spec P1-2: lockfile-preserving `prep_commands = [\"cargo fetch --locked\"]` MUST migrate cleanly"
    );

    // 3. Round-17 Spec P1-3: Bare `yarn` canonicalizes to `yarn install` and MUST NOT be dropped!
    let yarn_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Yarn\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: yarn && yarn test\n",
    )
    .unwrap();
    assert_eq!(
        run_plan(
            yarn_wf.clone(),
            &simple_wf_toml("yarn test", r#""node22""#, ""),
            false,
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Blocked,
        "Round-17 Spec P1-3: `yarn test` alone MUST NOT satisfy `yarn && yarn test`"
    );
    assert_eq!(
        run_plan(
            yarn_wf.clone(),
            &simple_wf_toml("yarn && yarn test", r#""node22""#, ""),
            false,
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Migrated
    );
    assert_eq!(
        run_plan(
            yarn_wf,
            &simple_wf_toml("yarn install && yarn test", r#""node22""#, ""),
            false,
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Migrated,
        "Round-17 Spec P1-3: bare `yarn` canonicalizes identically to `yarn install`"
    );

    // 4. Round-17 Spec P1-4: `npm exec --call 'wrangler deploy'`, `npx -c 'wrangler deploy'`, and
    //    `npm exec --call='vercel deploy'` MUST set `is_release_or_deploy = true` (`Retained`) and
    //    block sibling retirement in mixed `ci.yml` workflows!
    for call_deploy in [
        "npm exec --call 'wrangler deploy'",
        "npx -c 'wrangler deploy'",
        "npm exec --call='vercel deploy --prod'",
        "npx -p wrangler -c 'wrangler deploy'",
        "pnpm exec --shell-mode 'wrangler deploy'",
    ] {
        let yaml = format!(
            "name: MixedCallDeploy\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  deploy:\n    runs-on: ubuntu-latest\n    needs: [unit]\n    steps:\n      - uses: actions/checkout@v4\n      - run: {call_deploy}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", yaml.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["deploy"].is_release_or_deploy,
            "Round-17 Spec P1-4: `{call_deploy}` MUST set is_release_or_deploy=true"
        );
        let plan = run_plan(wf, &simple_wf_toml("cargo test", r#""rust""#, ""), true);
        assert!(
            plan.coverage_entries
                .iter()
                .any(|c| c.job_id == "deploy" && c.disposition == CiDisposition::Retained),
            "Round-17 Spec P1-4: deploy job running `{call_deploy}` MUST be Retained"
        );
        assert!(
            plan.proposed_edits.is_empty(),
            "Round-17 Spec P1-4: mixed workflow with `{call_deploy}` MUST NOT emit retirement edits: {:?}",
            plan.proposed_edits
        );
    }

    // 5. Round-17 Spec P1-5: Strict allowlist version parsing BEFORE slug normalization so
    //    `<3.13`, `>=3.10`, `~3.11`, `^3.11`, `3.10 - 3.12`, `pypy-3.10`, `>=1.80` go directly
    //    into `unproven_toolchain_pins` (`Blocked`) and NEVER strip `<` into `python-3-13`!
    for bad_py in ["<3.13", ">=3.10", "~3.11", "^3.11", "3.10 - 3.12", "pypy-3.10"] {
        let yaml = format!(
            "name: BadPy\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-python@v5\n        with:\n          python-version: '{bad_py}'\n      - run: pytest\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/py.yml", yaml.as_bytes()).unwrap();
        let insp = &wf.job_inspections["unit"];
        assert!(
            !insp.unproven_toolchain_pins.is_empty(),
            "Round-17 Spec P1-5: python-version '{bad_py}' MUST populate unproven_toolchain_pins"
        );
        assert!(
            !insp.inferred_capabilities.contains("python-3-13"),
            "Round-17 Spec P1-5: python-version '{bad_py}' MUST NEVER collapse into python-3-13: {:?}",
            insp.inferred_capabilities
        );
        let host_with_py313 = vec![platform(
            "studio-linux-py313",
            "docker",
            "studio-linux",
            "linux",
            "arm64",
            RunnerIsolationProfile::ContainerEgressGuarded,
            &["linux", "arm64", "python3", "python-3-13"],
        )];
        let plan = plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: RepoConfig::from_toml_str(&simple_wf_toml(
                "pytest",
                r#""python3", "python-3-13""#,
                "",
            ))
            .unwrap(),
            host_platforms: host_with_py313,
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                ..Default::default()
            },
            include_proposed_edits: false,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: None,
        })
        .unwrap();
        assert_eq!(
            plan.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-17 Spec P1-5: python-version '{bad_py}' MUST classify as Blocked even on a python-3-13 host"
        );
    }

    // 6. Round-17 Spec P1-6: Docker `--build-context` / `with.build-contexts` MUST use
    //    last-writer-wins normalization per context name!
    let run_docker_plan = |wf, toml: &str| {
        plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: RepoConfig::from_toml_str(toml).unwrap(),
            host_platforms: vec![platform(
                "studio-linux-docker",
                "tart_linux",
                "studio-linux",
                "linux",
                "arm64",
                RunnerIsolationProfile::DisposableVmSoftnet,
                &["linux", "arm64", "docker-build", "docker-run"],
            )],
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                ..Default::default()
            },
            include_proposed_edits: false,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: None,
        })
        .unwrap()
    };
    let bctx_wf = parse_ci_workflow_blob(
        ".github/workflows/docker.yml",
        b"name: Docker\non:\n  push:\n    branches: [main]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: docker buildx build --build-context assets=./full --build-context assets=./smoke .\n",
    )
    .unwrap();
    let swapped_bctx_plan = run_docker_plan(
        bctx_wf.clone(),
        &simple_wf_toml(
            "docker buildx build --build-context assets=./smoke --build-context assets=./full .",
            r#""docker-build""#,
            "",
        ),
    );
    assert_eq!(
        swapped_bctx_plan.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-17 Spec P1-6: swapped duplicate `--build-context assets=...` MUST NOT match!"
    );
    let effective_bctx_plan = run_docker_plan(
        bctx_wf,
        &simple_wf_toml(
            "docker buildx build --build-context assets=./smoke .",
            r#""docker-build""#,
            "",
        ),
    );
    assert_eq!(
        effective_bctx_plan.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-17 Spec P1-6: effective final `--build-context assets=./smoke` MUST match last-writer-wins!"
    );

    // 7. Round-17 Spec P1-7: Non-`/**` wildcard uploads (`reports/*`) MUST require BOTH
    //    `reports/*` AND `reports/*/**` (GitHub upload-artifact implicitDescendants: true)!
    let wildcard_art_wf = parse_ci_workflow_blob(
        ".github/workflows/art.yml",
        b"name: WildcardArt\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n      - if: failure()\n        uses: actions/upload-artifact@v4\n        with:\n          path: reports/*\n",
    )
    .unwrap();
    assert_eq!(
        run_plan(
            wildcard_art_wf.clone(),
            &simple_wf_toml("cargo test", r#""rust""#, r#""reports/*""#),
            false,
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Blocked,
        "Round-17 Spec P1-7: `reports/*` alone MUST fail closed because wildcard may match directories"
    );
    assert_eq!(
        run_plan(
            wildcard_art_wf,
            &simple_wf_toml("cargo test", r#""rust""#, r#""reports/*", "reports/*/**""#),
            false,
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Migrated,
        "Round-17 Spec P1-7: configuring BOTH `reports/*` and `reports/*/**` MUST satisfy `reports/*`"
    );

    // 8. Round-17 Spec P2-5: Non-canonical interior `.` segments (`reports/./traces/`,
    //    `reports/./traces/**`) MUST fail closed!
    let dot_wf = parse_ci_workflow_blob(
        ".github/workflows/dot.yml",
        b"name: DotArt\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n      - if: failure()\n        uses: actions/upload-artifact@v4\n        with:\n          path: reports/./traces/\n",
    )
    .unwrap();
    assert_eq!(
        run_plan(
            dot_wf,
            &simple_wf_toml("cargo test", r#""rust""#, r#""reports/./traces/**""#),
            false,
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Blocked,
        "Round-17 Spec P2-5: interior `.` segment in `reports/./traces/` MUST fail closed"
    );
}

#[test]
fn codex_r18_standards_p1_1_and_spec_p1_2_to_p1_8_and_p2_4_regression_suite() {
    let simple_wf_toml = |cmd: &str, requires: &str, artifacts: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = [{requires}]
checks = [{{ name = "c", tier = "hermetic", cmd = {cmd_json} }}]
artifacts_on_failure = [{artifacts}]
"#,
            cmd_json = serde_json::to_string(cmd).unwrap(),
        )
    };
    let run_plan = |wf, toml: &str, include_edits: bool, repo_default_branch: Option<String>, ack_target: bool| {
        plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: RepoConfig::from_toml_str(toml).unwrap(),
            host_platforms: host_platforms_without_tart_linux(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: ack_target,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch,
        })
        .unwrap()
    };

    // 1. Round-18 Standards P1-1: `${{ github.event.repository.default_branch }}` parses as
    //    `CheckoutRefSpec::RepositoryDefaultBranch` and MUST NOT receive false BaseBranch parity
    //    when `repo_default_branch` is `"main"` while `[git] base_branch = "develop"` (or when
    //    `repo_default_branch` is uninspected/`None`)!
    let default_br_checkout_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: DefaultBranchCheckout\non:\n  push:\n    branches: [develop]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.repository.default_branch }}\n      - run: cargo test\n",
    )
    .unwrap();
    assert_eq!(
        default_br_checkout_wf.job_inspections["unit"].steps[0].checkout_ref,
        Some(tsf_policy::ci_migration::CheckoutRefSpec::RepositoryDefaultBranch),
        "Round-18 Standards P1-1: github.event.repository.default_branch MUST parse as CheckoutRefSpec::RepositoryDefaultBranch"
    );
    let develop_toml = r#"version = 2
[git]
base_branch = "develop"
branch_prefix = "tsf/"
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [{ name = "t", tier = "hermetic", cmd = "cargo test" }]
"#;
    assert_eq!(
        run_plan(
            default_br_checkout_wf.clone(),
            develop_toml,
            false,
            Some("main".to_string()),
            false,
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Blocked,
        "Round-18 Standards P1-1: repo_default_branch=main vs base_branch=develop MUST fail closed without target ack"
    );
    assert_eq!(
        run_plan(default_br_checkout_wf.clone(), develop_toml, false, None, false)
            .coverage_entries[0]
            .disposition,
        CiDisposition::Blocked,
        "Round-18 Standards P1-1: missing repo_default_branch MUST fail closed for RepositoryDefaultBranch checkout"
    );
    assert_eq!(
        run_plan(
            default_br_checkout_wf,
            develop_toml,
            false,
            Some("develop".to_string()),
            false,
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Migrated,
        "Round-18 Standards P1-1: matching repo_default_branch == base_branch MUST satisfy BaseBranch checkout"
    );

    // 2. Round-18 Spec P1-2: Standalone assignments to inherited runner env vars (`PATH`,
    //    `RUSTUP_TOOLCHAIN`, `PYTHONPATH`, etc.) MUST enter `active_env` and NEVER match
    //    unmodified `cargo test`!
    let path_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: PathEnv\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: PATH=./tools:/usr/bin:/bin && cargo test\n",
    )
    .unwrap();
    assert_eq!(
        run_plan(
            path_wf.clone(),
            &simple_wf_toml("cargo test", r#""rust""#, ""),
            false,
            None,
            true,
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Blocked,
        "Round-18 Spec P1-2: `cargo test` MUST NOT match `PATH=./tools:/usr/bin:/bin && cargo test`"
    );
    assert_eq!(
        run_plan(
            path_wf,
            &simple_wf_toml("PATH=./tools:/usr/bin:/bin && cargo test", r#""rust""#, ""),
            false,
            None,
            true,
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Migrated
    );

    // 3. Round-18 Spec P1-3: Typed `ExtractedResponsibility` — `LOG_FORMAT='[ci]|test:' cargo fmt`
    //    in `prep_commands` MUST fail closed (`Blocked`), immune to `]|test:` injection!
    let fmt_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: Fmt\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo fmt --all -- --check\n",
    )
    .unwrap();
    let spoofed_prep_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
prep_commands = ["LOG_FORMAT='[ci]|test:' cargo fmt"]
checks = [{ name = "fmt", tier = "hermetic", cmd = "cargo fmt --all -- --check" }]
"#;
    assert_eq!(
        run_plan(fmt_wf, spoofed_prep_toml, false, None, true).coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-18 Spec P1-3: `LOG_FORMAT='[ci]|test:' cargo fmt` in prep_commands MUST NOT spoof PosixTest"
    );

    // 4. Round-18 Spec P1-4: Preserve package-manager identity (`npm` vs `yarn` vs `pnpm` vs `bun`)!
    let npm_lint_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: NpmLint\non:\n  push:\n    branches: [main]\njobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npm run lint\n",
    )
    .unwrap();
    for wrong_pm in ["yarn run lint", "pnpm run lint", "bun run lint"] {
        assert_eq!(
            run_plan(
                npm_lint_wf.clone(),
                &simple_wf_toml(wrong_pm, r#""node22""#, ""),
                false,
                None,
                true,
            )
            .coverage_entries[0]
                .disposition,
            CiDisposition::Blocked,
            "Round-18 Spec P1-4: `{wrong_pm}` MUST NOT satisfy `npm run lint`"
        );
    }
    assert_eq!(
        run_plan(
            npm_lint_wf,
            &simple_wf_toml("npm run lint", r#""node22""#, ""),
            false,
            None,
            true,
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Migrated
    );

    // 5. Round-18 Spec P1-5: Unwrapped package runners (`pnpm exec sh -c 'wrangler deploy'`,
    //    `yarn exec bash -c 'vercel deploy'`, `npx sh -c 'flyctl deploy'`, `uv run sh -c 'twine upload dist/*'`)
    //    MUST route through the shell-aware dispatcher, classify `Retained`, and block sibling retirement!
    for nested_shell_deploy in [
        "pnpm exec sh -c 'wrangler deploy'",
        "yarn exec bash -c 'vercel deploy --prod'",
        "npx sh -c 'flyctl deploy'",
        "uv run sh -c 'twine upload dist/*'",
    ] {
        let yaml = format!(
            "name: NestedShellDeploy\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  deploy:\n    runs-on: ubuntu-latest\n    needs: [unit]\n    steps:\n      - uses: actions/checkout@v4\n      - run: {nested_shell_deploy}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", yaml.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["deploy"].is_release_or_deploy,
            "Round-18 Spec P1-5: `{nested_shell_deploy}` MUST set is_release_or_deploy=true"
        );
        let plan = run_plan(
            wf,
            &simple_wf_toml("cargo test", r#""rust""#, ""),
            true,
            None,
            true,
        );
        assert!(
            plan.coverage_entries
                .iter()
                .any(|c| c.job_id == "deploy" && c.disposition == CiDisposition::Retained),
            "Round-18 Spec P1-5: deploy job `{nested_shell_deploy}` MUST be Retained"
        );
        assert!(
            plan.proposed_edits.is_empty(),
            "Round-18 Spec P1-5: mixed workflow with `{nested_shell_deploy}` MUST NOT emit retirement edits"
        );
    }

    // 6 & 7. Round-18 Spec P1-6 (`--pull` / `--no-cache`) & Spec P1-7 (Buildx `:latest` + case)!
    let run_docker_plan = |wf, toml: &str| {
        plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: RepoConfig::from_toml_str(toml).unwrap(),
            host_platforms: vec![platform(
                "studio-linux-docker",
                "tart_linux",
                "studio-linux",
                "linux",
                "arm64",
                RunnerIsolationProfile::DisposableVmSoftnet,
                &["linux", "arm64", "docker-build", "docker-run"],
            )],
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                ..Default::default()
            },
            include_proposed_edits: false,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: None,
        })
        .unwrap()
    };
    let pull_nocache_wf = parse_ci_workflow_blob(
        ".github/workflows/docker.yml",
        b"name: Docker\non:\n  push:\n    branches: [main]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: docker buildx build --pull --no-cache .\n",
    )
    .unwrap();
    assert_eq!(
        run_docker_plan(
            pull_nocache_wf.clone(),
            &simple_wf_toml("docker buildx build .", r#""docker-build""#, ""),
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Blocked,
        "Round-18 Spec P1-6: `docker buildx build .` MUST NOT match `docker buildx build --pull --no-cache .`"
    );
    assert_eq!(
        run_docker_plan(
            pull_nocache_wf,
            &simple_wf_toml(
                "docker buildx build --pull --no-cache .",
                r#""docker-build""#,
                "",
            ),
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Migrated
    );

    let buildx_latest_wf = parse_ci_workflow_blob(
        ".github/workflows/docker.yml",
        b"name: DockerLatest\non:\n  push:\n    branches: [main]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: docker buildx build --build-context assets=./full --build-context assets:latest=./smoke .\n",
    )
    .unwrap();
    assert_eq!(
        run_docker_plan(
            buildx_latest_wf.clone(),
            &simple_wf_toml(
                "docker buildx build --build-context assets:latest=./smoke --build-context assets=./full .",
                r#""docker-build""#,
                "",
            ),
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Blocked,
        "Round-18 Spec P1-7: reversed `assets:latest=./smoke` + `assets=./full` MUST NOT match!"
    );
    assert_eq!(
        run_docker_plan(
            buildx_latest_wf,
            &simple_wf_toml(
                "docker buildx build --build-context ASSETS=./smoke .",
                r#""docker-build""#,
                "",
            ),
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Migrated,
        "Round-18 Spec P1-7: Buildx `:latest` stripping + case normalization MUST resolve `assets=./smoke`"
    );

    // 8. Round-18 Spec P1-8: Unmodeled toolchain runtime variants (`freethreaded: true`,
    //    `architecture: x86`, `allow-prereleases: true`) MUST fail closed as `Blocked`!
    let py_freethreaded_wf = parse_ci_workflow_blob(
        ".github/workflows/py-ft.yml",
        b"name: PyFT\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-python@v5\n        with:\n          python-version: '3.13'\n          freethreaded: true\n      - run: pytest\n",
    )
    .unwrap();
    assert!(
        py_freethreaded_wf.job_inspections["unit"]
            .unproven_toolchain_pins
            .iter()
            .any(|p| p.contains("freethreaded")),
        "Round-18 Spec P1-8: `freethreaded: true` MUST populate unproven_toolchain_pins"
    );
    let node_arch_wf = parse_ci_workflow_blob(
        ".github/workflows/node-arch.yml",
        b"name: NodeArch\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-node@v4\n        with:\n          node-version: 22\n          architecture: x86\n      - run: node --test\n",
    )
    .unwrap();
    assert!(
        node_arch_wf.job_inspections["unit"]
            .unproven_toolchain_pins
            .iter()
            .any(|p| p.contains("architecture=x86")),
        "Round-18 Spec P1-8: Node `architecture: x86` MUST populate unproven_toolchain_pins"
    );
    assert_eq!(
        run_plan(
            node_arch_wf,
            &simple_wf_toml("node --test", r#""node22""#, ""),
            false,
            None,
            true,
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Blocked
    );

    // 9. Round-18 Spec P2-4: Repeated path separators (`//`) in artifact paths MUST fail closed!
    let dbl_slash_wf = parse_ci_workflow_blob(
        ".github/workflows/art-slash.yml",
        b"name: DblSlash\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n      - if: failure()\n        uses: actions/upload-artifact@v4\n        with:\n          path: reports//traces/\n",
    )
    .unwrap();
    assert_eq!(
        run_plan(
            dbl_slash_wf,
            &simple_wf_toml("cargo test", r#""rust""#, r#""reports//traces/**""#),
            false,
            None,
            true,
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Blocked,
        "Round-18 Spec P2-4: repeated path separator `reports//traces/` MUST fail closed"
    );
}

#[test]
fn codex_r19_standards_p2_1_and_spec_p1_3_to_p1_11_and_p2_2_p2_3_regression_suite() {
    let simple_wf_toml = |cmd: &str, requires: &str, artifacts: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = [{requires}]
checks = [{{ name = "c", tier = "hermetic", cmd = {cmd_json} }}]
artifacts_on_failure = [{artifacts}]
"#,
            cmd_json = serde_json::to_string(cmd).unwrap(),
        )
    };
    let run_plan = |wf,
                    toml: &str,
                    include_edits: bool,
                    repo_default_branch: Option<String>,
                    ack_target: bool| {
        plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: RepoConfig::from_toml_str(toml).unwrap(),
            host_platforms: host_platforms_without_tart_linux(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: ack_target,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch,
        })
        .unwrap()
    };

    // 1. Round-19 Standards P2-1: Resolved branch-aware `CheckoutRefSpec::RepositoryDefaultBranch`
    //    MUST flow into `plan.inventory[0].checkout_target` AND `synthesize_fail_closed_proposed_edits`
    //    when `include_proposed_edits = true`!
    let default_br_wf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: DefaultBranchEdit\non:\n  push:\n    branches: [develop]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.repository.default_branch }}\n      - run: cargo test\n",
    )
    .unwrap();
    let develop_toml = r#"version = 2
[git]
base_branch = "develop"
branch_prefix = "tsf/"
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
checks = [{ name = "t", tier = "hermetic", cmd = "cargo test" }]
"#;
    let edit_plan = run_plan(
        default_br_wf.clone(),
        develop_toml,
        true,
        Some("develop".to_string()),
        false,
    );
    assert_eq!(
        edit_plan.inventory[0].checkout_target.get("unit").copied(),
        Some(VerificationTarget::BaseBranch),
        "Round-19 Standards P2-1: resolved inventory MUST record BaseBranch when repo_default_branch == base_branch"
    );
    assert!(
        !edit_plan.proposed_edits.is_empty(),
        "Round-19 Standards P2-1: edit synthesis MUST emit RetireWorkflow when RepositoryDefaultBranch resolves cleanly"
    );
    let mismatched_edit_plan = run_plan(
        default_br_wf,
        develop_toml,
        true,
        Some("main".to_string()),
        false,
    );
    assert_eq!(
        mismatched_edit_plan.inventory[0].checkout_target.get("unit"),
        None
    );
    assert!(mismatched_edit_plan.proposed_edits.is_empty());

    // 2. Round-19 Spec P1-3, P1-4, & P2-2: Case-insensitive `with:` normalization, case-collision
    //    rejection, strict scalar validation on toolchain variant inputs, AND forwarding Docker
    //    `pull` & `no-cache` from `docker/build-push-action`!
    let dup_case_err = parse_ci_workflow_blob(
        ".github/workflows/dup-with.yml",
        b"name: DupWith\non:\n  push:\n    branches: [main]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: docker/build-push-action@v6\n        with:\n          push: false\n          PUSH: true\n",
    )
    .expect_err("Round-19 Spec P1-4: case-colliding `push` + `PUSH` in `with:` MUST fail closed");
    assert!(dup_case_err.to_string().contains("case-colliding"));

    let non_scalar_arch_err = parse_ci_workflow_blob(
        ".github/workflows/bad-arch.yml",
        b"name: BadArch\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/setup-node@v4\n        with:\n          node-version: 22\n          architecture: [x86, x64]\n      - run: node --test\n",
    )
    .expect_err("Round-19 Spec P1-4: non-scalar `with.architecture: [x86, x64]` MUST fail closed");
    assert!(non_scalar_arch_err.to_string().contains("YAML scalar"));

    let upper_push_wf = parse_ci_workflow_blob(
        ".github/workflows/upper-push.yml",
        b"name: UpperPush\non:\n  push:\n    branches: [main]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: docker/build-push-action@v6\n        with:\n          PUSH: true\n",
    )
    .unwrap();
    assert!(
        upper_push_wf.job_inspections["build"].is_release_or_deploy,
        "Round-19 Spec P1-4: uppercase `PUSH: true` MUST set is_release_or_deploy=true"
    );

    let run_docker_plan = |wf, toml: &str| {
        plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: RepoConfig::from_toml_str(toml).unwrap(),
            host_platforms: vec![platform(
                "studio-linux-docker",
                "tart_linux",
                "studio-linux",
                "linux",
                "arm64",
                RunnerIsolationProfile::DisposableVmSoftnet,
                &["linux", "arm64", "docker-build", "docker-run"],
            )],
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                ..Default::default()
            },
            include_proposed_edits: false,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: None,
        })
        .unwrap()
    };
    let action_pull_wf = parse_ci_workflow_blob(
        ".github/workflows/action-pull.yml",
        b"name: ActionPull\non:\n  push:\n    branches: [main]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          context: .\n          push: false\n          Pull: true\n          No-Cache: true\n",
    )
    .unwrap();
    assert_eq!(
        run_docker_plan(
            action_pull_wf.clone(),
            &simple_wf_toml("docker buildx build .", r#""docker-build""#, ""),
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Blocked,
        "Round-19 Spec P1-3: `docker/build-push-action` with `Pull: true` / `No-Cache: true` MUST NOT match plain `docker buildx build .`"
    );
    assert_eq!(
        run_docker_plan(
            action_pull_wf,
            &simple_wf_toml(
                "docker buildx build --pull --no-cache .",
                r#""docker-build""#,
                "",
            ),
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Migrated,
        "Round-19 Spec P1-3: `docker/build-push-action` with `Pull: true` & `No-Cache: true` MUST match `docker buildx build --pull --no-cache .`"
    );

    // 3. Round-19 Spec P1-5: Require ZERO env overrides for safe prep kinds (`PATH=... cargo fetch --locked` blocked)!
    let rust_wf = parse_ci_workflow_blob(
        ".github/workflows/rust.yml",
        b"name: Rust\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let env_prep_toml = r#"version = 2
[runner]
os = "linux"
resources = "standard"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "unit"
os = "linux"
resources = "standard"
requires = ["rust"]
prep_commands = ["PATH=./evil:/usr/bin cargo fetch --locked"]
checks = [{ name = "t", tier = "hermetic", cmd = "cargo test" }]
"#;
    assert_eq!(
        run_plan(rust_wf.clone(), env_prep_toml, false, None, true).coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-19 Spec P1-5: `PATH=... cargo fetch --locked` in prep_commands MUST fail closed"
    );

    // 4. Round-19 Spec P1-6: Keep `bun test` strictly distinct from `bun run test`!
    let bun_test_wf = parse_ci_workflow_blob(
        ".github/workflows/bun.yml",
        b"name: Bun\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: bun test\n",
    )
    .unwrap();
    assert_eq!(
        run_plan(
            bun_test_wf.clone(),
            &simple_wf_toml("bun run test", r#""node22""#, ""),
            false,
            None,
            true,
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Blocked,
        "Round-19 Spec P1-6: `bun run test` MUST NOT satisfy `bun test`"
    );
    let bun_platforms = vec![platform(
        "studio-linux-bun",
        "docker",
        "studio-linux",
        "linux",
        "arm64",
        RunnerIsolationProfile::ContainerEgressGuarded,
        &["linux", "arm64", "bun"],
    )];
    let bun_ok_plan = plan_ci_migration(&CiMigrationPlanInput {
        workflows: vec![bun_test_wf],
        repo_config: RepoConfig::from_toml_str(&simple_wf_toml("bun test", r#""bun""#, ""))
            .unwrap(),
        host_platforms: bun_platforms,
        capacity_groups: default_capacity_groups(),
        project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
        pr_verification_target: VerificationTarget::PullRequestHead,
        publish_base_checks: true,
        acknowledgments: CiMigrationOperatorAcknowledgments {
            acknowledge_architecture_change: true,
            acknowledge_verification_target_change: true,
            acknowledge_pr_base_branch_scope: true,
            ..Default::default()
        },
        include_proposed_edits: false,
        observed_release_minutes: BTreeMap::new(),
        repo_default_branch: Some("main".to_string()),
    })
    .unwrap();
    assert_eq!(bun_ok_plan.coverage_entries[0].disposition, CiDisposition::Migrated);

    // 5. Round-19 Spec P1-7: Unified recursive wrapper pipeline (`pnpm exec env NODE_ENV=production wrangler deploy`)!
    for nested_env_deploy in [
        "pnpm exec env NODE_ENV=production wrangler deploy",
        "pnpm exec timeout 30 env FOO=1 sh -c 'npx wrangler deploy'",
        "yarn exec env STAGE=prod vercel deploy --prod",
    ] {
        let yaml = format!(
            "name: NestedEnvDeploy\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  deploy:\n    runs-on: ubuntu-latest\n    needs: [unit]\n    steps:\n      - uses: actions/checkout@v4\n      - run: {nested_env_deploy}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", yaml.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["deploy"].is_release_or_deploy,
            "Round-19 Spec P1-7: `{nested_env_deploy}` MUST set is_release_or_deploy=true"
        );
        let plan = run_plan(
            wf,
            &simple_wf_toml("cargo test", r#""rust""#, ""),
            true,
            None,
            true,
        );
        assert!(plan.proposed_edits.is_empty());
    }

    // 6. Round-19 Spec P1-8: Docker familiar prefix normalization + reject ambiguous registry/tag aliases!
    let docker_lib_wf = parse_ci_workflow_blob(
        ".github/workflows/docker-lib.yml",
        b"name: DockerLib\non:\n  push:\n    branches: [main]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: docker buildx build --build-context assets=./full --build-context docker.io/library/assets=./smoke .\n",
    )
    .unwrap();
    assert_eq!(
        run_docker_plan(
            docker_lib_wf.clone(),
            &simple_wf_toml(
                "docker buildx build --build-context docker.io/library/assets=./smoke --build-context assets=./full .",
                r#""docker-build""#,
                "",
            ),
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Blocked,
        "Round-19 Spec P1-8: reversed `docker.io/library/assets` + `assets` MUST NOT match"
    );
    assert_eq!(
        run_docker_plan(
            docker_lib_wf,
            &simple_wf_toml(
                "docker buildx build --build-context assets=./smoke .",
                r#""docker-build""#,
                "",
            ),
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Migrated
    );
    let docker_ambig_wf = parse_ci_workflow_blob(
        ".github/workflows/docker-ambig.yml",
        b"name: DockerAmbig\non:\n  push:\n    branches: [main]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: docker buildx build --build-context ghcr.io/org/assets:v1=./smoke .\n",
    )
    .unwrap();
    assert_eq!(
        run_docker_plan(
            docker_ambig_wf,
            &simple_wf_toml(
                "docker buildx build --build-context ghcr.io/org/assets:v1=./smoke .",
                r#""docker-build""#,
                "",
            ),
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Blocked,
        "Round-19 Spec P1-8: registry/tag-qualified context alias MUST fail closed as Blocked"
    );

    // 7. Round-19 Spec P1-9: Typed Xcodebuild responsibility — `grep -F '|xcodebuild:test-without-building' log.txt`
    //    MUST NOT match `grep -F '|xcodebuild:test' log.txt`!
    let grep_xcode_wf = parse_ci_workflow_blob(
        ".github/workflows/grep-xcode.yml",
        b"name: GrepXcode\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: \"grep -F '|xcodebuild:test-without-building' log.txt\"\n",
    )
    .unwrap();
    assert_eq!(
        run_plan(
            grep_xcode_wf,
            &simple_wf_toml("grep -F '|xcodebuild:test' log.txt", r#""rust""#, ""),
            false,
            None,
            true,
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Blocked,
        "Round-19 Spec P1-9: `grep -F '|xcodebuild:test'` MUST NOT match `grep -F '|xcodebuild:test-without-building'`"
    );

    // 8. Round-19 Spec P1-10: ALL standalone shell variable assignments (`PLAYWRIGHT_BROWSERS_PATH`,
    //    arbitrary `CUSTOM_FLAG`) update `active_env` and NEVER match unmodified commands!
    let pw_env_wf = parse_ci_workflow_blob(
        ".github/workflows/pw-env.yml",
        b"name: PwEnv\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npx playwright install --with-deps chromium\n      - run: PLAYWRIGHT_BROWSERS_PATH=./alternate && npm run test:e2e\n",
    )
    .unwrap();
    assert_eq!(
        run_plan(
            pw_env_wf.clone(),
            &simple_wf_toml("npm run test:e2e", r#""node22", "playwright-chromium""#, ""),
            false,
            None,
            true,
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Blocked,
        "Round-19 Spec P1-10: `npm run test:e2e` MUST NOT match `PLAYWRIGHT_BROWSERS_PATH=./alternate && npm run test:e2e`"
    );
    assert_eq!(
        run_plan(
            pw_env_wf,
            &simple_wf_toml(
                "PLAYWRIGHT_BROWSERS_PATH=./alternate && npm run test:e2e",
                r#""node22", "playwright-chromium""#,
                "",
            ),
            false,
            None,
            true,
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Migrated
    );

    // 9. Round-19 Spec P1-11: Parse explicit Playwright browser targets on `playwright install`!
    for non_chromium_pw in [
        "npx playwright install firefox && npm run test:e2e",
        "npx playwright install && npm run test:e2e",
    ] {
        let yaml = format!(
            "name: PwBrowsers\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {non_chromium_pw}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/pw.yml", yaml.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["e2e"]
                .inferred_capabilities
                .contains("playwright-firefox"),
            "Round-19 Spec P1-11: `{non_chromium_pw}` MUST require `playwright-firefox`: {:?}",
            wf.job_inspections["e2e"].inferred_capabilities
        );
        assert_eq!(
            run_plan(
                wf,
                &simple_wf_toml("npm run test:e2e", r#""node22", "playwright-chromium""#, ""),
                false,
                None,
                true,
            )
            .coverage_entries[0]
                .disposition,
            CiDisposition::Blocked,
            "Round-19 Spec P1-11: `{non_chromium_pw}` MUST fail closed on a Chromium-only platform"
        );
    }

    // 10. Round-19 Spec P2-3: Artifact parity notes surface the 512 KiB per-file ceiling AND
    //     `collect_starvation_free_failure_artifacts_with_diagnostics_async` reports omitted oversized files!
    let art_wf = parse_ci_workflow_blob(
        ".github/workflows/art-limit.yml",
        b"name: ArtLimit\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n      - if: failure()\n        uses: actions/upload-artifact@v4\n        with:\n          path: web/test-results/\n",
    )
    .unwrap();
    let art_plan = run_plan(
        art_wf,
        &simple_wf_toml("cargo test", r#""rust""#, r#""web/test-results/**""#),
        false,
        None,
        true,
    );
    assert_eq!(art_plan.coverage_entries[0].disposition, CiDisposition::Migrated);
    assert!(
        art_plan.coverage_entries[0]
            .artifact_parity_notes
            .iter()
            .any(|n| n.contains("512 KiB max per file")),
        "Round-19 Spec P2-3: artifact_parity_notes MUST surface 512 KiB per-file collector ceiling: {:?}",
        art_plan.coverage_entries[0].artifact_parity_notes
    );
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (captured, omitted) = rt.block_on(
        tsf_adapters::runner_backend::collect_starvation_free_failure_artifacts_with_diagnostics_async(
            &["web/test-results/big.zip", "web/test-results/small.txt"],
            &["web/test-results/**".to_string()],
            16,
            |rel_path| async move {
                if rel_path.ends_with("big.zip") {
                    Err("guest file exceeds maximum 524288 bytes".to_string())
                } else {
                    Ok(b"ok".to_vec())
                }
            },
        ),
    );
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].path, "web/test-results/small.txt");
    assert_eq!(omitted.len(), 1);
    assert!(omitted[0].contains("web/test-results/big.zip") && omitted[0].contains("524288"));
}

#[test]
fn codex_r20_spec_p1_2_to_p1_6_and_p2_2_to_p2_4_regression_suite() {
    let run_plan = |wf: tsf_policy::ci_migration::ParsedCiWorkflow,
                    tsf_toml: &str,
                    include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. Spec P1-2: Separate shell-local vs exported variable tracking!
    //    `RUN_INTEGRATION=1 ./verify` (exported env)
    //    != `unset RUN_INTEGRATION && RUN_INTEGRATION=1 && ./verify` (unset + local)
    //    != `./verify` (baseline)
    //    AND `PLAYWRIGHT_BROWSERS_PATH=./alternate && npm run test:e2e` != `npm run test:e2e`!
    let wf_exported_env = parse_ci_workflow_blob(
        ".github/workflows/env-local.yml",
        b"name: EnvLocal\non:\n  push:\n    branches: [main]\njobs:\n  verify:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: RUN_INTEGRATION=1 ./scripts/verify.sh\n",
    )
    .unwrap();
    let p_unset_local = run_plan(
        wf_exported_env.clone(),
        &simple_toml(
            "unset RUN_INTEGRATION && RUN_INTEGRATION=1 && ./scripts/verify.sh",
            r#""linux""#,
        ),
        false,
    );
    assert_eq!(
        p_unset_local.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-20 Spec P1-2: `unset RUN_INTEGRATION && RUN_INTEGRATION=1 && ./scripts/verify.sh` (shell-local) MUST NOT match `RUN_INTEGRATION=1 ./scripts/verify.sh` (exported)"
    );
    let p_plain = run_plan(
        wf_exported_env.clone(),
        &simple_toml("./scripts/verify.sh", r#""linux""#),
        false,
    );
    assert_eq!(
        p_plain.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-20 Spec P1-2: plain `./scripts/verify.sh` MUST NOT match `RUN_INTEGRATION=1 ./scripts/verify.sh`"
    );
    let p_export_match = run_plan(
        wf_exported_env,
        &simple_toml(
            "export RUN_INTEGRATION=1 && ./scripts/verify.sh",
            r#""linux""#,
        ),
        false,
    );
    assert_eq!(
        p_export_match.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-20 Spec P1-2: `export RUN_INTEGRATION=1 && ./scripts/verify.sh` MUST match `RUN_INTEGRATION=1 ./scripts/verify.sh`"
    );

    let wf_local_pw = parse_ci_workflow_blob(
        ".github/workflows/pw-local.yml",
        b"name: PwLocal\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: PLAYWRIGHT_BROWSERS_PATH=./alternate && npm run test:e2e\n",
    )
    .unwrap();
    let p_pw_plain = run_plan(
        wf_local_pw,
        &simple_toml("npm run test:e2e", r#""node22""#),
        false,
    );
    assert_eq!(
        p_pw_plain.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-20 Spec P1-2: `PLAYWRIGHT_BROWSERS_PATH=./alternate && npm run test:e2e` MUST stay distinct from `npm run test:e2e`"
    );

    // 2. Spec P1-3: `env -S` and `env --split-string=` MUST recursively inspect inner commands
    //    so `env -S 'kubectl apply -f k8s/'` retains the mixed workflow with ZERO `proposed_edits`!
    for (label, deploy_cmd) in [
        ("env -S", "env -S 'kubectl apply -f k8s/'"),
        ("env --split-string=", "env --split-string='kubectl apply -f k8s/'"),
    ] {
        let wf_bytes = format!(
            "name: MixedEnvS\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {deploy_cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/mixed-env-s.yml", wf_bytes.as_bytes())
            .unwrap();
        assert!(
            wf.job_inspections["deploy"].is_release_or_deploy,
            "Round-20 Spec P1-3 ({label}): `deploy` MUST set is_release_or_deploy=true"
        );
        let plan = run_plan(wf, &simple_toml("cargo test", r#""rust""#), true);
        let map = cov_by_key(&plan);
        assert_eq!(
            map[&(".github/workflows/mixed-env-s.yml", "deploy")].disposition,
            CiDisposition::Retained,
            "Round-20 Spec P1-3 ({label}): deploy job MUST be Retained"
        );
        assert!(
            plan.proposed_edits.is_empty(),
            "Round-20 Spec P1-3 ({label}): mixed workflow with `{deploy_cmd}` MUST emit ZERO proposed_edits: {:?}",
            plan.proposed_edits
        );
    }

    // 3. Spec P1-4: Preserve shell glob/quoting metadata in Docker build classifiers so
    //    `docker buildx build app-[ab]` NEVER collides with `docker buildx build 'app-[ab]'`!
    let wf_docker_glob = parse_ci_workflow_blob(
        ".github/workflows/docker-glob.yml",
        b"name: DockerGlob\non:\n  push:\n    branches: [main]\njobs:\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: docker buildx build app-[ab]\n",
    )
    .unwrap();
    let p_docker_quoted = run_plan(
        wf_docker_glob,
        &simple_toml("docker buildx build 'app-[ab]'", r#""docker-build""#),
        false,
    );
    assert_eq!(
        p_docker_quoted.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-20 Spec P1-4: unquoted `docker buildx build app-[ab]` MUST NOT collide with quoted `docker buildx build 'app-[ab]'`"
    );
    let wf_docker_quoted = parse_ci_workflow_blob(
        ".github/workflows/docker-quoted.yml",
        b"name: DockerQuoted\non:\n  push:\n    branches: [main]\njobs:\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: docker buildx build 'app-[ab]'\n",
    )
    .unwrap();
    let p_docker_quoted_match = run_plan(
        wf_docker_quoted,
        &simple_toml("docker buildx build 'app-[ab]'", r#""docker-build""#),
        false,
    );
    assert_eq!(
        p_docker_quoted_match.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-20 Spec P1-4: matching quoted `docker buildx build 'app-[ab]'` MUST migrate cleanly"
    );

    // 4. Spec P1-5 & P1-6: Strict fail-closed `with:` allowlists + Docker `no-cache-filters`
    //    + `actions/cache` `fail-on-cache-miss` / `lookup-only`!
    let wf_ncf = parse_ci_workflow_blob(
        ".github/workflows/docker-ncf.yml",
        b"name: DockerNCF\non:\n  push:\n    branches: [main]\njobs:\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          context: .\n          load: true\n          no-cache-filters: test\n",
    )
    .unwrap();
    let p_ncf_plain = run_plan(
        wf_ncf.clone(),
        &simple_toml("docker buildx build --load .", r#""docker-build""#),
        false,
    );
    assert_eq!(
        p_ncf_plain.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-20 Spec P1-5: `no-cache-filters: test` MUST NOT match plain `docker buildx build --load .`"
    );
    let p_ncf_match = run_plan(
        wf_ncf,
        &simple_toml(
            "docker buildx build --load --no-cache-filter test .",
            r#""docker-build""#,
        ),
        false,
    );
    assert_eq!(
        p_ncf_match.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-20 Spec P1-5: `no-cache-filters: test` MUST match `docker buildx build --load --no-cache-filter test .`"
    );

    let wf_unmodeled_docker = parse_ci_workflow_blob(
        ".github/workflows/docker-secrets.yml",
        b"name: DockerSecrets\non:\n  push:\n    branches: [main]\njobs:\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          context: .\n          load: true\n          secrets: mytoken=value\n",
    )
    .unwrap();
    let p_unmodeled = run_plan(
        wf_unmodeled_docker,
        &simple_toml("docker buildx build --load .", r#""docker-build""#),
        false,
    );
    assert_eq!(
        p_unmodeled.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-20 Spec P1-5: unmodeled `docker/build-push-action` input `secrets:` MUST fail closed as Blocked"
    );
    assert!(
        p_unmodeled.coverage_entries[0]
            .blocking_reason
            .as_deref()
            .unwrap_or("")
            .contains("docker/build-push-action:with.secrets"),
        "expected blocking_reason citing unmodeled input, got: {:?}",
        p_unmodeled.coverage_entries[0].blocking_reason
    );

    let wf_cache_fail = parse_ci_workflow_blob(
        ".github/workflows/cache-fail.yml",
        b"name: CacheFail\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/cache@v4\n        with:\n          path: target\n          key: cargo-key\n          fail-on-cache-miss: true\n      - run: cargo test\n",
    )
    .unwrap();
    let p_cache_fail = run_plan(wf_cache_fail, &simple_toml("cargo test", r#""rust""#), false);
    assert_eq!(
        p_cache_fail.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-20 Spec P1-6: `actions/cache` with `fail-on-cache-miss: true` MUST fail closed as Blocked"
    );

    let wf_node_reg = parse_ci_workflow_blob(
        ".github/workflows/node-reg.yml",
        b"name: NodeReg\non:\n  push:\n    branches: [main]\njobs:\n  web:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-node@v4\n        with:\n          node-version: 22\n          registry-url: https://npm.pkg.github.com\n      - run: npm test\n",
    )
    .unwrap();
    let p_node_reg = run_plan(wf_node_reg, &simple_toml("npm test", r#""node22""#), false);
    assert_eq!(
        p_node_reg.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-20 Spec P1-5: unmodeled `actions/setup-node` `registry-url:` MUST fail closed as Blocked"
    );

    // 5. Spec P2-2: `npx playwright test --browser=firefox` MUST require `playwright-firefox`!
    let wf_pw_ff = parse_ci_workflow_blob(
        ".github/workflows/pw-ff.yml",
        b"name: PwFirefox\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npx playwright test --browser=firefox\n",
    )
    .unwrap();
    assert!(
        wf_pw_ff.job_inspections["e2e"]
            .inferred_capabilities
            .contains("playwright-firefox"),
        "Round-20 Spec P2-2: `npx playwright test --browser=firefox` MUST infer `playwright-firefox`: {:?}",
        wf_pw_ff.job_inspections["e2e"].inferred_capabilities
    );
    let p_pw_ff = run_plan(
        wf_pw_ff,
        &simple_toml(
            "npx playwright test --browser=firefox",
            r#""node22", "playwright-chromium""#,
        ),
        false,
    );
    assert_eq!(
        p_pw_ff.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-20 Spec P2-2: Chromium-only host MUST block `npx playwright test --browser=firefox`"
    );

    // 6. Spec P2-3 & P2-4: Component-wise `..` check allows `reports/run..trace.zip` while
    //    rejecting traversal `reports/../secret.txt`, AND `.tsf-omitted-artifacts.txt` stays
    //    strictly within `<= 16` files and `<= 32 KiB` (under 512 KiB per-file ceiling)!
    assert!(tsf_adapters::runner_backend::is_safe_artifact_rel_path(
        "reports/run..trace.zip"
    ));
    assert!(!tsf_adapters::runner_backend::is_safe_artifact_rel_path(
        "reports/../secret.txt"
    ));
    assert!(!tsf_adapters::runner_backend::is_safe_artifact_rel_path(
        "/etc/passwd"
    ));

    let rt = tokio::runtime::Runtime::new().unwrap();
    let mut candidates: Vec<String> = vec![
        "reports/oversized.zip".to_string(),
        "reports/run..trace.zip".to_string(),
        "reports/../escape.zip".to_string(),
    ];
    for idx in 0..15 {
        candidates.push(format!("reports/file-{idx:02}.txt"));
    }
    let candidate_refs: Vec<&str> = candidates.iter().map(String::as_str).collect();
    let (mut captured, omitted) = rt.block_on(
        tsf_adapters::runner_backend::collect_starvation_free_failure_artifacts_with_diagnostics_async(
            &candidate_refs,
            &["reports/**".to_string()],
            16,
            |rel_path| async move {
                if rel_path == "reports/oversized.zip" {
                    Err("guest file exceeds maximum 524288 bytes".to_string())
                } else {
                    Ok(b"ok".to_vec())
                }
            },
        ),
    );
    assert!(
        captured.iter().any(|a| a.path == "reports/run..trace.zip"),
        "Round-20 Spec P2-3: valid filename `reports/run..trace.zip` MUST be captured"
    );
    assert!(
        omitted.iter().any(|d| d.contains("reports/../escape.zip")),
        "Round-20 Spec P2-3: rejected traversal candidate MUST appear in diagnostics: {omitted:?}"
    );
    tsf_adapters::runner_backend::attach_bounded_omitted_diagnostics_artifact(
        &mut captured,
        &omitted,
        16,
        512 * 1024,
    );
    assert!(
        captured.len() <= 16,
        "Round-20 Spec P2-4: total artifacts including `.tsf-omitted-artifacts.txt` MUST be <= 16 (got {})",
        captured.len()
    );
    let diag = captured
        .iter()
        .find(|a| a.path == ".tsf-omitted-artifacts.txt")
        .expect("diagnostics artifact must be attached");
    assert!(
        diag.bytes.len() <= 512 * 1024,
        "diagnostics file must fit within 512 KiB ceiling"
    );

    // Also verify massive omission list is cleanly truncated to `<= MAX_OMITTED_ARTIFACTS_DIAGNOSTIC_BYTES` (32 KiB)!
    let huge_omitted: Vec<String> = (0..1000)
        .map(|i| format!("omitted failure artifact 'reports/very-long-artifact-name-{i:04}-payload.zip': exceeded 524288 bytes"))
        .collect();
    let mut capped: Vec<tsf_adapters::runner_backend::CapturedArtifact> = Vec::new();
    tsf_adapters::runner_backend::attach_bounded_omitted_diagnostics_artifact(
        &mut capped,
        &huge_omitted,
        16,
        512 * 1024,
    );
    assert_eq!(capped.len(), 1);
    assert!(
        capped[0].bytes.len()
            <= tsf_adapters::runner_backend::MAX_OMITTED_ARTIFACTS_DIAGNOSTIC_BYTES,
        "Round-20 Spec P2-4: oversized diagnostics MUST be truncated to <= 32 KiB (got {})",
        capped[0].bytes.len()
    );
}

#[test]
fn codex_r21_spec_p1_1_to_p1_7_and_p2_4_regression_suite() {
    let run_plan = |wf: tsf_policy::ci_migration::ParsedCiWorkflow,
                    tsf_toml: &str,
                    include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. Spec P1-1: Assignment-prefixed state-changing builtins (`CI=false export CI`) MUST fail closed!
    let wf_assign_export = parse_ci_workflow_blob(
        ".github/workflows/assign-export.yml",
        b"name: AssignExport\non:\n  push:\n    branches: [main]\njobs:\n  verify:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: CI=false export CI && ./scripts/verify.sh\n",
    )
    .unwrap();
    let p_assign_export = run_plan(
        wf_assign_export,
        &simple_toml("./scripts/verify.sh", r#""linux""#),
        false,
    );
    assert_eq!(
        p_assign_export.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-21 Spec P1-1: `CI=false export CI && ./scripts/verify.sh` MUST NOT match plain `./scripts/verify.sh`"
    );

    // 2. Spec P1-2: `env -S 'kubectl -n prod' apply -f k8s/` MUST combine split payload with
    //    trailing arguments and retain the mixed workflow with ZERO `proposed_edits`!
    let wf_env_s_trailing = parse_ci_workflow_blob(
        ".github/workflows/mixed-env-s-trailing.yml",
        b"name: MixedEnvSTrailing\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: env -S 'kubectl -n prod' apply -f k8s/\n",
    )
    .unwrap();
    assert!(
        wf_env_s_trailing.job_inspections["deploy"].is_release_or_deploy,
        "Round-21 Spec P1-2: `env -S 'kubectl -n prod' apply -f k8s/` MUST set is_release_or_deploy=true"
    );
    let p_env_s_trailing = run_plan(
        wf_env_s_trailing,
        &simple_toml("cargo test", r#""rust""#),
        true,
    );
    assert_eq!(
        cov_by_key(&p_env_s_trailing)[&(".github/workflows/mixed-env-s-trailing.yml", "deploy")]
            .disposition,
        CiDisposition::Retained
    );
    assert!(
        p_env_s_trailing.proposed_edits.is_empty(),
        "Round-21 Spec P1-2: mixed workflow with `env -S 'kubectl -n prod' apply -f k8s/` MUST emit ZERO proposed_edits: {:?}",
        p_env_s_trailing.proposed_edits
    );

    // 3. Spec P1-3: `actions/checkout` with alternate `github-server-url:` MUST fail closed (`Blocked`)!
    let wf_alt_host = parse_ci_workflow_blob(
        ".github/workflows/alt-host.yml",
        b"name: AltHost\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          github-server-url: https://github.example.com\n      - run: cargo test\n",
    )
    .unwrap();
    let p_alt_host = run_plan(wf_alt_host, &simple_toml("cargo test", r#""rust""#), false);
    assert_eq!(
        p_alt_host.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-21 Spec P1-3: `actions/checkout` with `github-server-url` override MUST fail closed as Blocked"
    );

    // 4. Spec P1-4: `ruby/setup-ruby` with `bundler-cache: true` MUST fail closed (`Blocked`)!
    let wf_ruby_bc = parse_ci_workflow_blob(
        ".github/workflows/ruby-bc.yml",
        b"name: RubyBC\non:\n  push:\n    branches: [main]\njobs:\n  spec:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: ruby/setup-ruby@v1\n        with:\n          bundler-cache: true\n      - run: bundle exec rspec\n",
    )
    .unwrap();
    assert!(
        wf_ruby_bc.job_inspections["spec"]
            .unsupported_action_inputs
            .iter()
            .any(|s| s.contains("ruby/setup-ruby:with.bundler-cache")),
        "Round-21 Spec P1-4: `ruby/setup-ruby` `bundler-cache: true` MUST record unsupported_action_inputs: {:?}",
        wf_ruby_bc.job_inspections["spec"].unsupported_action_inputs
    );
    let p_ruby_bc = run_plan(
        wf_ruby_bc,
        &simple_toml("bundle exec rspec", r#""linux""#),
        false,
    );
    assert_eq!(
        p_ruby_bc.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-21 Spec P1-4: `ruby/setup-ruby` with `bundler-cache: true` MUST fail closed as Blocked"
    );

    // 5. Spec P1-5: `PLAYWRIGHT_BROWSERS_PATH=./alternate npx playwright install chromium` MUST NOT
    //    be silently discarded as default browser setup!
    let wf_pw_env = parse_ci_workflow_blob(
        ".github/workflows/pw-env.yml",
        b"name: PwEnv\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: PLAYWRIGHT_BROWSERS_PATH=./alternate npx playwright install chromium && ./scripts/verify.sh\n",
    )
    .unwrap();
    let p_pw_env = run_plan(
        wf_pw_env,
        &simple_toml("./scripts/verify.sh", r#""node22", "playwright-chromium""#),
        false,
    );
    assert_eq!(
        p_pw_env.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-21 Spec P1-5: env-overridden `npx playwright install chromium` MUST NOT be discarded"
    );

    // 6. Spec P1-6: Docker `--metadata-file` and `--iidfile` MUST NOT be silently discarded!
    for (label, flag) in [
        ("--metadata-file", "--metadata-file build.json"),
        ("--iidfile", "--iidfile image.id"),
    ] {
        let wf_bytes = format!(
            "name: DockerOut\non:\n  push:\n    branches: [main]\njobs:\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: docker buildx build {flag} .\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/docker-out.yml", wf_bytes.as_bytes())
            .unwrap();
        let p_plain = run_plan(
            wf.clone(),
            &simple_toml("docker buildx build .", r#""docker-build""#),
            false,
        );
        assert_eq!(
            p_plain.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-21 Spec P1-6 ({label}): `{flag}` MUST NOT match plain `docker buildx build .`"
        );
        let p_exact = run_plan(
            wf,
            &simple_toml(
                &format!("docker buildx build {flag} ."),
                r#""docker-build""#,
            ),
            false,
        );
        assert_eq!(
            p_exact.coverage_entries[0].disposition,
            CiDisposition::Migrated,
            "Round-21 Spec P1-6 ({label}): exact matching `{flag}` MUST migrate cleanly"
        );
    }

    // 7. Spec P1-7: Dynamic Docker publishing `outputs: ${{ vars.BUILD_OUTPUT }}` AND shell
    //    `docker buildx build --output "$BUILD_OUTPUT" .` MUST retain the workflow with ZERO edits!
    let wf_dyn_action_out = parse_ci_workflow_blob(
        ".github/workflows/dyn-docker-out.yml",
        b"name: DynDockerOut\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          context: .\n          outputs: ${{ vars.BUILD_OUTPUT }}\n",
    )
    .unwrap();
    assert!(
        wf_dyn_action_out.job_inspections["img"].is_release_or_deploy,
        "Round-21 Spec P1-7: dynamic `outputs: ${{{{ vars.BUILD_OUTPUT }}}}` MUST set is_release_or_deploy=true"
    );
    let p_dyn_action = run_plan(
        wf_dyn_action_out,
        &simple_toml("cargo test", r#""rust""#),
        true,
    );
    assert_eq!(
        cov_by_key(&p_dyn_action)[&(".github/workflows/dyn-docker-out.yml", "img")].disposition,
        CiDisposition::Retained
    );
    assert!(
        p_dyn_action.proposed_edits.is_empty(),
        "Round-21 Spec P1-7: dynamic `outputs:` workflow MUST emit ZERO proposed_edits"
    );

    let wf_dyn_shell_out = parse_ci_workflow_blob(
        ".github/workflows/dyn-shell-out.yml",
        b"name: DynShellOut\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: docker buildx build --output \"$BUILD_OUTPUT\" .\n",
    )
    .unwrap();
    assert!(
        wf_dyn_shell_out.job_inspections["img"].is_release_or_deploy,
        "Round-21 Spec P1-7: shell `docker buildx build --output \"$BUILD_OUTPUT\" .` MUST set is_release_or_deploy=true"
    );

    // 8. Spec P2-4: 16 required artifact patterns exceeds the 15-pattern guaranteed cap (reserving
    //    slot 16 for `.tsf-omitted-artifacts.txt`), while 15 required patterns passes!
    let mut paths_16 = String::new();
    let mut globs_16 = Vec::new();
    for i in 0..16 {
        paths_16.push_str(&format!("            art-{i:02}/\n"));
        globs_16.push(format!("\"art-{i:02}/**\""));
    }
    let wf_16 = parse_ci_workflow_blob(
        ".github/workflows/arts16.yml",
        format!(
            "name: Arts16\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n      - if: failure()\n        uses: actions/upload-artifact@v4\n        with:\n          name: many\n          path: |\n{paths_16}"
        )
        .as_bytes(),
    )
    .unwrap();
    let toml_16 = format!(
        r#"version = 2
[runner]
os = "linux"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "unit"
os = "linux"
requires = ["rust"]
artifacts_on_failure = [{}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "cargo test" }}]
"#,
        globs_16.join(", ")
    );
    let p_16 = run_plan(wf_16, &toml_16, false);
    assert_eq!(
        p_16.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-21 Spec P2-4: 16 required artifact patterns MUST be Blocked because 1 of 16 slots is reserved for omission diagnostics"
    );

    let mut paths_15 = String::new();
    let mut globs_15 = Vec::new();
    for i in 0..15 {
        paths_15.push_str(&format!("            art-{i:02}/\n"));
        globs_15.push(format!("\"art-{i:02}/**\""));
    }
    let wf_15 = parse_ci_workflow_blob(
        ".github/workflows/arts15.yml",
        format!(
            "name: Arts15\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n      - if: failure()\n        uses: actions/upload-artifact@v4\n        with:\n          name: fifteen\n          path: |\n{paths_15}"
        )
        .as_bytes(),
    )
    .unwrap();
    let toml_15 = format!(
        r#"version = 2
[runner]
os = "linux"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "unit"
os = "linux"
requires = ["rust"]
artifacts_on_failure = [{}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "cargo test" }}]
"#,
        globs_15.join(", ")
    );
    let p_15 = run_plan(wf_15, &toml_15, false);
    assert_eq!(
        p_15.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-21 Spec P2-4: 15 required artifact patterns MUST migrate cleanly leaving slot 16 for diagnostics"
    );
}

#[test]
fn codex_r22_spec_p1_1_to_p1_7_and_p2_5_regression_suite() {
    let run_plan = |wf: tsf_policy::ci_migration::ParsedCiWorkflow,
                    tsf_toml: &str,
                    include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. Spec P1-1: `printf -v CI enforced && ./scripts/verify.sh` MUST NOT discard `printf`!
    let wf_printf_v = parse_ci_workflow_blob(
        ".github/workflows/printf-v.yml",
        b"name: PrintfV\non:\n  push:\n    branches: [main]\njobs:\n  verify:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: printf -v CI enforced && ./scripts/verify.sh\n",
    )
    .unwrap();
    let p_printf_v = run_plan(
        wf_printf_v,
        &simple_toml("./scripts/verify.sh", r#""linux""#),
        false,
    );
    assert_eq!(
        p_printf_v.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-22 Spec P1-1: `printf -v CI enforced && ./scripts/verify.sh` MUST NOT match plain `./scripts/verify.sh`"
    );

    // 2. Spec P1-2: Unquoted POSIX tilde expansion in assignment values (`CONFIG=~/ci`,
    //    `PATH=~/a:~/b`) MUST NOT collide with quoted literals (`CONFIG='~/ci'`, `PATH='~/a:~/b'`)!
    for (label, wf_cmd, cand_cmd) in [
        (
            "CONFIG=~/ci vs CONFIG='~/ci'",
            "CONFIG=~/ci ./scripts/verify.sh",
            "CONFIG='~/ci' ./scripts/verify.sh",
        ),
        (
            "PATH=~/a:~/b vs PATH='~/a:~/b'",
            "PATH=~/a:~/b ./scripts/verify.sh",
            "PATH='~/a:~/b' ./scripts/verify.sh",
        ),
    ] {
        let wf_bytes = format!(
            "name: TildeAssign\non:\n  push:\n    branches: [main]\njobs:\n  verify:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {wf_cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/tilde.yml", wf_bytes.as_bytes()).unwrap();
        let p = run_plan(wf, &simple_toml(cand_cmd, r#""linux""#), false);
        assert_eq!(
            p.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-22 Spec P1-2 ({label}): unquoted assignment tilde MUST NOT match quoted literal"
        );
    }

    // 3. Spec P1-3: ANY `env -S` / `--split-string` (including coreutils `\_` separators) MUST
    //    unconditionally retain the workflow with ZERO `proposed_edits`!
    let wf_env_s_coreutils = parse_ci_workflow_blob(
        ".github/workflows/env-s-coreutils.yml",
        b"name: EnvSCoreutils\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: env -S 'kubectl\\_apply\\_-f\\_k8s/'\n",
    )
    .unwrap();
    assert!(
        wf_env_s_coreutils.job_inspections["deploy"].is_release_or_deploy,
        "Round-22 Spec P1-3: ANY `env -S` MUST conservatively set is_release_or_deploy=true"
    );
    let p_env_s = run_plan(wf_env_s_coreutils, &simple_toml("cargo test", r#""rust""#), true);
    assert_eq!(
        cov_by_key(&p_env_s)[&(".github/workflows/env-s-coreutils.yml", "deploy")].disposition,
        CiDisposition::Retained
    );
    assert!(
        p_env_s.proposed_edits.is_empty(),
        "Round-22 Spec P1-3: `env -S` workflow MUST emit ZERO proposed_edits"
    );

    // 4. Spec P1-4: Attached Docker `-oVALUE` (`-o"$BUILD_OUTPUT"`, `-otype=registry`) MUST
    //    classify as `is_release_or_deploy = true` (`Retained`, ZERO `proposed_edits`)!
    for (label, docker_cmd) in [
        ("attached -o$VAR", "docker buildx build -o\"$BUILD_OUTPUT\" ."),
        ("attached -otype=registry", "docker buildx build -otype=registry ."),
    ] {
        let wf_bytes = format!(
            "name: DockerAttachedO\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {docker_cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/docker-o.yml", wf_bytes.as_bytes())
            .unwrap();
        assert!(
            wf.job_inspections["img"].is_release_or_deploy,
            "Round-22 Spec P1-4 ({label}): MUST set is_release_or_deploy=true"
        );
        let p = run_plan(wf, &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-22 Spec P1-4 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 5. Spec P1-5: Docker cluster/service deployment subcommands (`docker service update`,
    //    `docker swarm`, `docker secret`, `docker config`) MUST retain the workflow!
    for (label, cmd) in [
        ("docker service update", "docker service update --image app:latest prod_web"),
        ("docker swarm init", "docker swarm init"),
        ("docker secret create", "docker secret create db_pass secret.txt"),
    ] {
        let wf_bytes = format!(
            "name: DockerCluster\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf =
            parse_ci_workflow_blob(".github/workflows/docker-cluster.yml", wf_bytes.as_bytes())
                .unwrap();
        assert!(
            wf.job_inspections["deploy"].is_release_or_deploy,
            "Round-22 Spec P1-5 ({label}): MUST set is_release_or_deploy=true"
        );
        let p = run_plan(wf, &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-22 Spec P1-5 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 6. Spec P1-6: `xcodebuild` MUST preserve `-disableAutomaticPackageResolution` (and other
    //    behavior-changing flags) instead of silently discarding them!
    let wf_xcode_flag = parse_ci_workflow_blob(
        ".github/workflows/xcode-flag.yml",
        b"name: XcodeFlag\non:\n  push:\n    branches: [main]\njobs:\n  ios:\n    runs-on: macos-15\n    steps:\n      - uses: actions/checkout@v4\n      - run: xcodebuild -project App.xcodeproj -scheme App -disableAutomaticPackageResolution test\n",
    )
    .unwrap();
    let xcode_plain_toml = r#"version = 2
[runner]
os = "macos"
requires = ["macos", "xcode"]
timeout_minutes = 15
[[check_groups]]
name = "ios"
os = "macos"
requires = ["xcode"]
checks = [{ name = "t", tier = "simulator", cmd = "xcodebuild -project App.xcodeproj -scheme App test" }]
"#;
    let p_xcode_plain = run_plan(wf_xcode_flag.clone(), xcode_plain_toml, false);
    assert_eq!(
        p_xcode_plain.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-22 Spec P1-6: omitting `-disableAutomaticPackageResolution` MUST fail closed as Blocked"
    );
    let xcode_exact_toml = r#"version = 2
[runner]
os = "macos"
requires = ["macos", "xcode"]
timeout_minutes = 15
[[check_groups]]
name = "ios"
os = "macos"
requires = ["xcode"]
checks = [{ name = "t", tier = "simulator", cmd = "xcodebuild -project App.xcodeproj -scheme App -disableAutomaticPackageResolution test" }]
"#;
    let p_xcode_exact = run_plan(wf_xcode_flag, xcode_exact_toml, false);
    assert_eq!(
        p_xcode_exact.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-22 Spec P1-6: matching `-disableAutomaticPackageResolution` MUST migrate cleanly"
    );

    // 7. Spec P1-7: Conditional `actions/checkout` (`if: ...`) MUST fail closed (`Blocked`)!
    let wf_cond_checkout = parse_ci_workflow_blob(
        ".github/workflows/cond-checkout.yml",
        b"name: CondCheckout\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - if: github.event_name == 'push'\n        uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let p_cond_checkout = run_plan(
        wf_cond_checkout,
        &simple_toml("cargo test", r#""rust""#),
        false,
    );
    assert_eq!(
        p_cond_checkout.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-22 Spec P1-7: conditional `actions/checkout` with `if:` MUST fail closed as Blocked"
    );

    // 8. Spec P2-5: Non-scalar YAML mapping on `docker/build-push-action` `with.cache-to` MUST
    //    fail closed (rejected as invalid scalar string or conservatively retained — NEVER Migrated)!
    let parsed_map_cache_to = parse_ci_workflow_blob(
        ".github/workflows/map-cache-to.yml",
        b"name: MapCacheTo\non:\n  push:\n    branches: [main]\njobs:\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          context: .\n          load: true\n          cache-to:\n            type: registry\n",
    );
    assert!(
        parsed_map_cache_to.is_err(),
        "Round-22 Spec P2-5: YAML mapping on `with.cache-to` MUST fail closed at parse time: {parsed_map_cache_to:?}"
    );
}

#[test]
fn codex_r23_spec_p1_1_to_p1_9_and_p2_3_regression_suite() {
    let run_plan_with_ack = |wf: tsf_policy::ci_migration::ParsedCiWorkflow,
                             tsf_toml: &str,
                             ack_arch: bool,
                             include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: ack_arch,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. Spec P1-1: Preserve exact case on `cargo` global flags and subcommands (`cargo -v test`
    //    MUST NEVER match `cargo -V test`, and `cargo test` MUST NOT match `cargo Test`).
    let wf_cargo_v = parse_ci_workflow_blob(
        ".github/workflows/cargo-v.yml",
        b"name: CargoV\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo -v test\n",
    )
    .unwrap();
    let p_cargo_upper_v = run_plan_with_ack(
        wf_cargo_v,
        &simple_toml("cargo -V test", r#""rust""#),
        true,
        false,
    );
    assert_eq!(
        p_cargo_upper_v.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-23 Spec P1-1: `cargo -V test` MUST NOT match `cargo -v test`"
    );

    // 2. Spec P1-2: Assignment-prefixed `:` (`CI=false : && ./scripts/verify.sh`) and
    //    assignment-prefixed no-ops (`CI=false echo hi && cargo test`) MUST NOT be ignored!
    let wf_colon_assign = parse_ci_workflow_blob(
        ".github/workflows/colon-assign.yml",
        b"name: ColonAssign\non:\n  push:\n    branches: [main]\njobs:\n  verify:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: CI=false : && ./scripts/verify.sh\n",
    )
    .unwrap();
    let p_colon_assign = run_plan_with_ack(
        wf_colon_assign,
        &simple_toml("./scripts/verify.sh", r#""linux""#),
        true,
        false,
    );
    assert_eq!(
        p_colon_assign.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-23 Spec P1-2: `CI=false : && ./scripts/verify.sh` MUST fail closed as Blocked"
    );

    // 3. Spec P1-3: `./scripts/verify.sh CONFIG=~/ci` vs `./scripts/verify.sh CONFIG='~/ci'` MUST
    //    NOT collide!
    let wf_tilde_arg = parse_ci_workflow_blob(
        ".github/workflows/tilde-arg.yml",
        b"name: TildeArg\non:\n  push:\n    branches: [main]\njobs:\n  verify:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: ./scripts/verify.sh CONFIG=~/ci\n",
    )
    .unwrap();
    let p_tilde_arg = run_plan_with_ack(
        wf_tilde_arg,
        &simple_toml("./scripts/verify.sh CONFIG='~/ci'", r#""linux""#),
        true,
        false,
    );
    assert_eq!(
        p_tilde_arg.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-23 Spec P1-3: `./scripts/verify.sh CONFIG=~/ci` MUST NOT match `./scripts/verify.sh CONFIG='~/ci'`"
    );

    // 4. Spec P1-4: `bash -c 'env -S "kubectl apply -f k8s/"'` (preserving `-S` case across `-c`
    //    recursion!) AND grouped `env -iS 'kubectl apply -f k8s/'` MUST retain the workflow!
    for (label, cmd) in [
        ("bash -c env -S", r#"bash -c 'env -S "kubectl apply -f k8s/"'"#),
        ("env -iS", "env -iS 'kubectl apply -f k8s/'"),
    ] {
        let wf_bytes = format!(
            "name: EnvSWrap\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/env-s-wrap.yml", wf_bytes.as_bytes())
            .unwrap();
        assert!(
            wf.job_inspections["deploy"].is_release_or_deploy,
            "Round-23 Spec P1-4 ({label}): MUST set is_release_or_deploy=true"
        );
        let p = run_plan_with_ack(wf, &simple_toml("cargo test", r#""rust""#), true, true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-23 Spec P1-4 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 5. Spec P1-5: `docker image build --push` and `docker builder build --push` MUST retain the
    //    workflow with ZERO `proposed_edits`!
    for (label, cmd) in [
        ("docker image build --push", "docker image build --push -t org/app ."),
        ("docker builder build --push", "docker builder build --push -t org/app ."),
    ] {
        let wf_bytes = format!(
            "name: DockerAlias\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf =
            parse_ci_workflow_blob(".github/workflows/docker-alias.yml", wf_bytes.as_bytes())
                .unwrap();
        assert!(
            wf.job_inspections["img"].is_release_or_deploy,
            "Round-23 Spec P1-5 ({label}): MUST set is_release_or_deploy=true"
        );
        let p = run_plan_with_ack(wf, &simple_toml("cargo test", r#""rust""#), true, true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-23 Spec P1-5 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 6. Spec P1-6: `xcodebuild` value-taking boolean flags `-enableCodeCoverage YES` /
    //    `-parallel-testing-enabled NO` MUST bind their values so swapped YES/NO NEVER collide!
    let wf_xcode_bool = parse_ci_workflow_blob(
        ".github/workflows/xcode-bool.yml",
        b"name: XcodeBool\non:\n  push:\n    branches: [main]\njobs:\n  ios:\n    runs-on: macos-15\n    steps:\n      - uses: actions/checkout@v4\n      - run: xcodebuild -project App.xcodeproj -scheme App -enableCodeCoverage YES -parallel-testing-enabled NO test\n",
    )
    .unwrap();
    let xcode_swapped_toml = r#"version = 2
[runner]
os = "macos"
requires = ["macos", "xcode"]
timeout_minutes = 15
[[check_groups]]
name = "ios"
os = "macos"
requires = ["xcode"]
checks = [{ name = "t", tier = "simulator", cmd = "xcodebuild -project App.xcodeproj -scheme App -enableCodeCoverage NO -parallel-testing-enabled YES test" }]
"#;
    let p_xcode_swapped = run_plan_with_ack(wf_xcode_bool, xcode_swapped_toml, true, false);
    assert_eq!(
        p_xcode_swapped.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-23 Spec P1-6: swapped YES/NO values on `-enableCodeCoverage` / `-parallel-testing-enabled` MUST NOT collide"
    );

    // 7. Spec P1-7: Explicit GitHub macOS runner arch map: `macos-15-large` and
    //    `macos-latest-large` MUST resolve to `x86_64`, `macos-15` to `arm64`, and unfamiliar
    //    `macos-future-custom` MUST remain `unknown` (requiring arch ack on ARM64 Mac Studio!).
    for (label, expected_arch) in [
        ("macos-15-large", "x86_64"),
        ("macos-latest-large", "x86_64"),
        ("macos-15", "arm64"),
        ("macos-future-custom", "unknown"),
    ] {
        let wf_bytes = format!(
            "name: MacArch\non:\n  push:\n    branches: [main]\njobs:\n  ios:\n    runs-on: {label}\n    steps:\n      - uses: actions/checkout@v4\n      - run: xcodebuild -project App.xcodeproj -scheme App test\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/mac-arch.yml", wf_bytes.as_bytes())
            .unwrap();
        assert_eq!(
            wf.inventory.runs_on_arch["ios"].as_str(),
            expected_arch,
            "Round-23 Spec P1-7: `{label}` expected arch `{expected_arch}`, got `{}`",
            wf.inventory.runs_on_arch["ios"]
        );
        if expected_arch != "arm64" {
            let xcode_toml = r#"version = 2
[runner]
os = "macos"
requires = ["macos", "xcode"]
timeout_minutes = 15
[[check_groups]]
name = "ios"
os = "macos"
requires = ["xcode"]
checks = [{ name = "t", tier = "simulator", cmd = "xcodebuild -project App.xcodeproj -scheme App test" }]
"#;
            let p_no_ack = run_plan_with_ack(wf, xcode_toml, false, false);
            assert_eq!(
                p_no_ack.coverage_entries[0].disposition,
                CiDisposition::Blocked,
                "Round-23 Spec P1-7: `{label}` ({expected_arch}) MUST require architecture ack on arm64 Mac Studio"
            );
        }
    }

    // 8. Spec P1-8: GitHub branch filter metacharacter (`branches: [release+]`) MUST NOT receive
    //    literal branch trigger parity even when `[git] base_branch = "release+"`!
    let wf_plus_branch = parse_ci_workflow_blob(
        ".github/workflows/plus-branch.yml",
        b"name: PlusBranch\non:\n  push:\n    branches: [release+]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let toml_plus_branch = r#"version = 2
[git]
base_branch = "release+"
branch_prefix = "tsf/"
[runner]
os = "linux"
requires = ["rust"]
timeout_minutes = 15
[[check_groups]]
name = "unit"
os = "linux"
requires = ["rust"]
checks = [{ name = "c1", tier = "hermetic", cmd = "cargo test" }]
"#;
    let p_plus_branch = run_plan_with_ack(wf_plus_branch, toml_plus_branch, true, false);
    assert_eq!(
        p_plus_branch.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-23 Spec P1-8: `branches: [release+]` MUST NOT match literal `base_branch = \"release+\"`"
    );

    // 9. Spec P1-9: `brew install protobuf && cargo test` MUST NOT discard `brew install`!
    let wf_brew_install = parse_ci_workflow_blob(
        ".github/workflows/brew-install.yml",
        b"name: BrewInstall\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: brew install protobuf && cargo test\n",
    )
    .unwrap();
    let p_brew_install = run_plan_with_ack(
        wf_brew_install,
        &simple_toml("cargo test", r#""rust""#),
        true,
        false,
    );
    assert_eq!(
        p_brew_install.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-23 Spec P1-9: `brew install protobuf && cargo test` MUST NOT match plain `cargo test`"
    );

    // 10. Spec P2-3: Conditional `if:` on skipped recognized actions (`docker/setup-qemu-action`,
    //     `docker/metadata-action`, `actions/cache`, `swatinem/rust-cache`) MUST fail closed!
    for (label, uses_line) in [
        ("docker/setup-qemu-action", "docker/setup-qemu-action@v3"),
        ("docker/metadata-action", "docker/metadata-action@v5"),
        ("actions/cache", "actions/cache@v4"),
        ("swatinem/rust-cache", "Swatinem/rust-cache@v2"),
    ] {
        let wf_bytes = format!(
            "name: CondAction\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - if: github.event_name == 'push'\n        uses: {uses_line}\n      - run: cargo test\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/cond-action.yml", wf_bytes.as_bytes())
            .unwrap();
        let p = run_plan_with_ack(wf, &simple_toml("cargo test", r#""rust""#), true, false);
        assert_eq!(
            p.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-23 Spec P2-3 ({label}): conditional `if:` on skipped recognized action MUST fail closed as Blocked"
        );
    }
}

#[test]
fn codex_r24_standards_p1_2_and_spec_p1_3_to_p1_9_regression_suite() {
    let run_plan_with_ack = |wf: tsf_policy::ci_migration::ParsedCiWorkflow,
                             tsf_toml: &str,
                             ack_arch: bool,
                             ack_verif_target: bool,
                             include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: ack_arch,
                acknowledge_verification_target_change: ack_verif_target,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. Standards P1-2: `npx firebase-tools deploy` (and other deploy/release CLIs after wrapper
    //    expansion like `npx netlify-cli deploy`, `pnpm exec semantic-release`, `npx serverless deploy`)
    //    MUST classify as `is_release_or_deploy = true` (`Retained`, ZERO `proposed_edits`)!
    for (label, cmd) in [
        ("npx firebase-tools deploy", "npx firebase-tools deploy"),
        ("npx firebase-tools@13 deploy", "npx firebase-tools@13 deploy --only hosting"),
        ("npx netlify-cli deploy", "npx netlify-cli deploy --prod"),
        ("pnpm exec semantic-release", "pnpm exec semantic-release"),
        ("npx serverless deploy", "npx serverless deploy"),
        ("npx gh-pages -d dist", "npx gh-pages -d dist"),
    ] {
        let wf_bytes = format!(
            "name: DeployCli\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/deploy-cli.yml", wf_bytes.as_bytes())
            .unwrap();
        assert!(
            wf.job_inspections["deploy"].is_release_or_deploy,
            "Round-24 Standards P1-2 ({label}): MUST set is_release_or_deploy=true"
        );
        let p = run_plan_with_ack(wf, &simple_toml("cargo test", r#""rust""#), true, true, true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-24 Standards P1-2 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 2. Spec P1-3: Escaped whitespace before `#` (`echo issue\ #42 && cargo test` and
    //    `echo issue\ #42 && npm publish`) is NOT a shell comment! (Use YAML `|` block scalar so
    //    YAML itself does not strip `#42` before the shell parser sees it.)
    let wf_escaped_hash_test = parse_ci_workflow_blob(
        ".github/workflows/escaped-hash.yml",
        b"name: EscapedHash\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          echo issue\\ #42 && cargo test\n",
    )
    .unwrap();
    let p_escaped_hash_empty = run_plan_with_ack(
        wf_escaped_hash_test.clone(),
        &simple_toml("true", r#""rust""#),
        true,
        true,
        false,
    );
    assert_eq!(
        p_escaped_hash_empty.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-24 Spec P1-3: `echo issue\\ #42 && cargo test` MUST NOT truncate `cargo test` as a comment"
    );
    let p_escaped_hash_match = run_plan_with_ack(
        wf_escaped_hash_test,
        &simple_toml("cargo test", r#""rust""#),
        true,
        true,
        false,
    );
    assert_eq!(
        p_escaped_hash_match.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-24 Spec P1-3: `cargo test` MUST match `echo issue\\ #42 && cargo test`"
    );

    let wf_escaped_hash_pub = parse_ci_workflow_blob(
        ".github/workflows/escaped-hash-pub.yml",
        b"name: EscapedHashPub\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  pub:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          echo issue\\ #42 && npm publish\n",
    )
    .unwrap();
    assert!(
        wf_escaped_hash_pub.job_inspections["pub"].is_release_or_deploy,
        "Round-24 Spec P1-3: `echo issue\\ #42 && npm publish` MUST NOT truncate `npm publish` as a comment"
    );

    // 3. Spec P1-4: `git push` (including with global options like `git -C repo push`) MUST set
    //    `is_release_or_deploy = true` and retain the workflow with ZERO `proposed_edits`!
    for (label, cmd) in [
        ("git push", "git push origin main"),
        ("git -C dir push", "git -C docs push origin gh-pages"),
    ] {
        let wf_bytes = format!(
            "name: GitPush\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  pub:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/git-push.yml", wf_bytes.as_bytes())
            .unwrap();
        assert!(
            wf.job_inspections["pub"].is_release_or_deploy,
            "Round-24 Spec P1-4 ({label}): MUST set is_release_or_deploy=true"
        );
        let p = run_plan_with_ack(wf, &simple_toml("cargo test", r#""rust""#), true, true, true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-24 Spec P1-4 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 4. Spec P1-5: Branch-name PR checkout expressions (`github.head_ref` and
    //    `github.event.pull_request.head.ref`) MUST NOT map to `PullRequestHead` (fail closed as
    //    `UnsupportedExpression` -> `Blocked`), while immutable `github.event.pull_request.head.sha`
    //    maps cleanly to `PullRequestHead`!
    for (label, expr, should_migrate_without_verif_ack) in [
        ("github.head_ref", "${{ github.head_ref }}", false),
        (
            "github.event.pull_request.head.ref",
            "${{ github.event.pull_request.head.ref }}",
            false,
        ),
        (
            "github.event.pull_request.head.sha",
            "${{ github.event.pull_request.head.sha }}",
            true,
        ),
    ] {
        let wf_bytes = format!(
            "name: PrRef\non:\n  pull_request:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: {expr}\n      - run: cargo test\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/pr-ref.yml", wf_bytes.as_bytes())
            .unwrap();
        let p = run_plan_with_ack(
            wf,
            &simple_toml("cargo test", r#""rust""#),
            true,
            false,
            false,
        );
        let expected = if should_migrate_without_verif_ack {
            CiDisposition::Migrated
        } else {
            CiDisposition::Blocked
        };
        assert_eq!(
            p.coverage_entries[0].disposition, expected,
            "Round-24 Spec P1-5 ({label}): expected {expected:?}, got {:?}",
            p.coverage_entries[0]
        );
    }

    // 5. Spec P1-6: Terminal `cd` assertions (`npm run build && cd dist`) and unconsumed
    //    retreating `cd` (`cd dist && cd .. && cargo test`) MUST fail closed as `Blocked`!
    for (label, wf_cmd, cand_cmd) in [
        (
            "terminal cd dist",
            "npm run build && cd dist",
            "npm run build",
        ),
        (
            "cd dist && cd .. && cargo test",
            "cd dist && cd .. && cargo test",
            "cargo test",
        ),
    ] {
        let wf_bytes = format!(
            "name: TermCd\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {wf_cmd}\n"
        );
        let wf =
            parse_ci_workflow_blob(".github/workflows/term-cd.yml", wf_bytes.as_bytes()).unwrap();
        let p = run_plan_with_ack(
            wf,
            &simple_toml(cand_cmd, r#""rust", "node22""#),
            true,
            true,
            false,
        );
        assert_eq!(
            p.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-24 Spec P1-6 ({label}): MUST fail closed as Blocked"
        );
    }

    // 6. Spec P1-7: Ambiguous working-directory paths (`cd 'web '` with trailing space or
    //    literal backslash `cd 'web\\sub'`) MUST fail closed and NEVER alias `cd web`!
    for (label, wf_cmd, cand_cmd) in [
        (
            "trailing space cd 'web '",
            "cd 'web ' && npm test",
            "cd web && npm test",
        ),
        (
            "literal backslash cd 'web\\\\sub'",
            r#"cd 'web\sub' && npm test"#,
            "cd web/sub && npm test",
        ),
    ] {
        let wf_bytes = format!(
            "name: AmbigCd\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {wf_cmd}\n"
        );
        let wf =
            parse_ci_workflow_blob(".github/workflows/ambig-cd.yml", wf_bytes.as_bytes()).unwrap();
        let p = run_plan_with_ack(
            wf,
            &simple_toml(cand_cmd, r#""node22""#),
            true,
            true,
            false,
        );
        assert_eq!(
            p.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-24 Spec P1-7 ({label}): MUST fail closed as Blocked"
        );
    }

    // 7. Spec P1-8: `macos-13-xlarge` -> `arm64` (Apple Silicon) and `macos-14-large` -> `x86_64` (Intel)!
    for (label, expected_arch) in [("macos-13-xlarge", "arm64"), ("macos-14-large", "x86_64")] {
        let wf_bytes = format!(
            "name: MacArchFix\non:\n  push:\n    branches: [main]\njobs:\n  ios:\n    runs-on: {label}\n    steps:\n      - uses: actions/checkout@v4\n      - run: xcodebuild -project App.xcodeproj -scheme App test\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/mac-arch-fix.yml", wf_bytes.as_bytes())
            .unwrap();
        assert_eq!(
            wf.inventory.runs_on_arch["ios"].as_str(),
            expected_arch,
            "Round-24 Spec P1-8: `{label}` expected arch `{expected_arch}`, got `{}`",
            wf.inventory.runs_on_arch["ios"]
        );
    }

    // 8. Spec P1-9: Single unquoted `&` background operator (`echo starting & npm publish`) MUST
    //    split into separate segments and classify `npm publish` as `is_release_or_deploy = true`!
    let wf_bg_pub = parse_ci_workflow_blob(
        ".github/workflows/bg-pub.yml",
        b"name: BgPub\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  pub:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: echo starting & npm publish\n",
    )
    .unwrap();
    assert!(
        wf_bg_pub.job_inspections["pub"].is_release_or_deploy,
        "Round-24 Spec P1-9: `echo starting & npm publish` MUST split single `&` and set is_release_or_deploy=true"
    );
    let p_bg_pub = run_plan_with_ack(
        wf_bg_pub,
        &simple_toml("cargo test", r#""rust""#),
        true,
        true,
        true,
    );
    assert!(
        p_bg_pub.proposed_edits.is_empty(),
        "Round-24 Spec P1-9: `echo starting & npm publish` workflow MUST emit ZERO proposed_edits"
    );
}

#[test]
fn codex_r25_p1_1_to_p1_6_and_p2_2_regression_suite() {
    let run_plan = |wf: tsf_policy::ci_migration::ParsedCiWorkflow,
                    tsf_toml: &str,
                    include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows: vec![wf],
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. Standards P1-1: Neutral workflow filename `.github/workflows/ci.yml` + neutral `name: CI`
    //    running `cargo release --execute`, `mvn deploy`, `./gradlew publish`, `dotnet nuget push`,
    //    `gem push`, `mix hex.publish`, `dart pub publish`, `pdm publish`, and
    //    `npx firebase-tools deploy --only hosting` MUST set `is_release_or_deploy = true` and emit
    //    ZERO `proposed_edits`!
    for (label, cmd) in [
        ("cargo release --execute", "cargo release --execute"),
        ("mvn deploy", "mvn deploy"),
        ("./gradlew publish", "./gradlew publish"),
        ("dotnet nuget push", "dotnet nuget push pkg.nupkg"),
        ("gem push", "gem push foo-1.0.gem"),
        ("mix hex.publish", "mix hex.publish --yes"),
        ("dart pub publish", "dart pub publish --force"),
        ("pdm publish", "pdm publish"),
        (
            "npx firebase-tools deploy --only hosting",
            "npx firebase-tools deploy --only hosting",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  deliver:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["deliver"].is_release_or_deploy,
            "Round-25 Standards P1-1 ({label}): MUST set is_release_or_deploy=true on neutral ci.yml"
        );
        assert!(
            wf.inventory.is_release_workflow,
            "Round-25 Standards P1-1 ({label}): neutral ci.yml MUST become is_release_workflow=true"
        );
        let p = run_plan(wf, &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-25 Standards P1-1 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 2. Spec P1-2: Unquoted attached shell redirections (`git push>publish.log`,
    //    `npm publish>publish.log`, `npm publish>&2`, `cargo publish&>out.log`) MUST tokenize
    //    the command cleanly and set `is_release_or_deploy = true` on neutral `ci.yml`!
    for (label, cmd) in [
        ("git push>publish.log", "git push>publish.log"),
        ("npm publish>publish.log", "npm publish>publish.log"),
        ("npm publish>&2", "npm publish>&2"),
        ("cargo publish&>out.log", "cargo publish&>out.log"),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  deliver:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["deliver"].is_release_or_deploy,
            "Round-25 Spec P1-2 ({label}): attached redirection MUST NOT hide publishing command"
        );
        let p = run_plan(wf, &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-25 Spec P1-2 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 3. Spec P1-3: GitHub Pages & deployment actions (`peaceiris/actions-gh-pages`,
    //    `actions/deploy-pages`, `softprops/action-gh-release`) AND `pages: write` /
    //    `deployments: write` permissions MUST retain neutral `ci.yml` with ZERO `proposed_edits`!
    for (label, uses_action) in [
        ("peaceiris/actions-gh-pages", "peaceiris/actions-gh-pages@v4"),
        ("actions/deploy-pages", "actions/deploy-pages@v4"),
        ("softprops/action-gh-release", "softprops/action-gh-release@v2"),
        ("cloudflare/wrangler-action", "cloudflare/wrangler-action@v3"),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  deliver:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: {uses_action}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["deliver"].is_release_or_deploy,
            "Round-25 Spec P1-3 ({label}): MUST set is_release_or_deploy=true"
        );
        let p = run_plan(wf, &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-25 Spec P1-3 ({label}): MUST emit ZERO proposed_edits"
        );
    }
    for perm in ["pages: write", "deployments: write"] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\npermissions:\n  {perm}\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.inventory.is_release_workflow,
            "Round-25 Spec P1-3 ({perm}): MUST mark workflow is_release_workflow=true"
        );
        let p = run_plan(wf, &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-25 Spec P1-3 ({perm}): MUST emit ZERO proposed_edits"
        );
    }

    // 4. Spec P1-4: Component-wise prefix check for retreating `cd`: `cd web && cd ../webapp && npm test`
    //    MUST NOT match `cd webapp && npm test`!
    let wf_cd_sibling = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cd web && cd ../webapp && npm test\n",
    )
    .unwrap();
    let p_cd_sibling = run_plan(
        wf_cd_sibling,
        &simple_toml("cd webapp && npm test", r#""node22""#),
        false,
    );
    assert_eq!(
        p_cd_sibling.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-25 Spec P1-4: `cd web && cd ../webapp && npm test` MUST fail closed against `cd webapp && npm test`"
    );

    // 5. Spec P1-5: Raw YAML `working-directory: 'web '` MUST NOT be trimmed into `'web'`!
    for (label, wf_yaml) in [
        (
            "step working-directory",
            b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - working-directory: 'web '\n        run: npm test\n" as &[u8],
        ),
        (
            "defaults.run.working-directory",
            b"name: CI\non:\n  push:\n    branches: [main]\ndefaults:\n  run:\n    working-directory: 'web '\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npm test\n" as &[u8],
        ),
    ] {
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_yaml).unwrap();
        let p = run_plan(wf, &simple_toml("cd web && npm test", r#""node22""#), false);
        assert_eq!(
            p.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-25 Spec P1-5 ({label}): padded YAML `working-directory: 'web '` MUST fail closed as Blocked"
        );
    }

    // 6. Spec P1-6: Command substitutions `echo "$(npm publish)"` and `` echo `git push origin main` ``
    //    MUST recursively set `is_release_or_deploy = true` (while single-quoted `echo '$(npm publish)'`
    //    remains literal and does NOT false-positive)!
    for (label, cmd, expected_release) in [
        ("double-quoted $(npm publish)", r#"echo "$(npm publish)""#, true),
        ("unquoted $(git push)", "echo $(git push origin main)", true),
        ("backticks `npm publish`", "echo `npm publish`", true),
        ("single-quoted literal '$(npm publish)'", "echo '$(npm publish)'", false),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  sub:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["sub"].is_release_or_deploy, expected_release,
            "Round-25 Spec P1-6 ({label}): expected is_release_or_deploy={expected_release}"
        );
    }

    // 7. Standards P2-2: `echo repository_dispatch` MUST NOT false-trigger release retention,
    //    while `curl -X POST https://api.example/repos/o/r/dispatches` DOES retain, AND PR `types:`
    //    normalization (`[opened, synchronize]` vs `[opened, labeled]`) works via provider-agnostic
    //    `PullRequestActivityScope`!
    let wf_echo_disp = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: echo repository_dispatch && cargo test\n",
    )
    .unwrap();
    assert!(
        !wf_echo_disp.job_inspections["unit"].is_release_or_deploy,
        "Round-25 Standards P2-2: `echo repository_dispatch` MUST NOT false-trigger release retention"
    );
    let wf_pr_labeled = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  pull_request:\n    branches: [main]\n    types: [opened, labeled]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let p_pr_labeled = run_plan(wf_pr_labeled, &simple_toml("cargo test", r#""rust""#), false);
    assert_eq!(
        p_pr_labeled.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-25 Standards P2-2: PR `types: [opened, labeled]` MUST remain Blocked via PullRequestActivityScope"
    );
}

#[test]
fn codex_r26_p1_1_to_p1_8_and_p2_1_to_p2_3_regression_suite() {
    let run_plan_multi = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                          tsf_toml: &str,
                          include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. Standards P1-1: Reusable workflow caller (`jobs.<id>.uses:`) MUST set
    //    `is_release_or_deploy = true` and retain the entire neutral workflow (ZERO proposed_edits)!
    let wf_reusable = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  call_shared:\n    uses: org/reusable/.github/workflows/deploy.yml@v1\n",
    )
    .unwrap();
    assert!(
        wf_reusable.job_inspections["call_shared"].is_release_or_deploy,
        "Round-26 Standards P1-1: reusable workflow caller MUST set is_release_or_deploy=true"
    );
    assert!(
        wf_reusable.inventory.is_release_workflow,
        "Round-26 Standards P1-1: reusable workflow caller MUST mark workflow is_release_workflow=true"
    );
    let p_reusable = run_plan_multi(vec![wf_reusable], &simple_toml("cargo test", r#""rust""#), true);
    assert!(
        p_reusable.proposed_edits.is_empty(),
        "Round-26 Standards P1-1: reusable workflow caller workflow MUST emit ZERO proposed_edits"
    );

    // 2. Standards P1-2 & P2-1: Mutating `gh api` / `curl` / `wget` / `http` calls targeting
    //    `/releases`, `/deployments`, `/dispatches`, `/pages`, `/packages` MUST retain neutral
    //    `ci.yml` with ZERO `proposed_edits`, while output-file flags (`curl -o /tmp/dispatches.log`)
    //    and read-only GETs (`gh api repos/o/r/releases`, `curl -f https://api.github.com/repos/o/r/releases`)
    //    MUST NOT false-trigger `is_release_or_deploy`!
    for (label, cmd, expected_release) in [
        (
            "gh api --method POST releases",
            "gh api --method POST repos/o/r/releases -f tag_name=v1",
            true,
        ),
        (
            "gh api -X POST deployments",
            "gh api -X POST repos/o/r/deployments",
            true,
        ),
        (
            "gh api implicit POST via -f",
            "gh api repos/o/r/releases -f tag_name=v1",
            true,
        ),
        (
            "nested bash -c gh api POST pages",
            "bash -c 'gh api -X POST repos/o/r/pages'",
            true,
        ),
        (
            "curl -X POST releases",
            "curl -X POST https://api.github.com/repos/o/r/releases -d '{}'",
            true,
        ),
        (
            "curl -d dispatches",
            "curl -fsSL -d '{\"event_type\":\"deploy\"}' https://api.github.com/repos/o/r/dispatches",
            true,
        ),
        (
            "wget --post-data deployments",
            "wget --post-data='{}' https://api.github.com/repos/o/r/deployments",
            true,
        ),
        (
            "httpie POST releases",
            "http POST https://api.github.com/repos/o/r/releases tag_name=v1",
            true,
        ),
        (
            "curl -o /tmp/dispatches.log (non-delivery output path)",
            "curl -o /tmp/dispatches.log https://example.org/status",
            false,
        ),
        (
            "gh api GET releases (read-only)",
            "gh api repos/o/r/releases",
            false,
        ),
        (
            "curl -f GET releases (read-only)",
            "curl -fsSL https://api.github.com/repos/o/r/releases",
            false,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  api:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["api"].is_release_or_deploy, expected_release,
            "Round-26 Standards P1-2 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-26 Standards P1-2 ({label}): delivery API workflow MUST emit ZERO proposed_edits"
            );
        }
    }

    // 3. Spec P1-3: Cross-workflow `workflow_run` dependency (`post-ci.yml` depends on `workflows: ["CI"]`)
    //    MUST suppress ALL retirement edits on `ci.yml` even when `ci.yml` jobs are `Migrated`!
    let wf_upstream = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let wf_downstream = parse_ci_workflow_blob(
        ".github/workflows/deploy-after-ci.yml",
        b"name: PostCI\non:\n  workflow_run:\n    workflows: [\"CI\"]\n    types: [completed]\njobs:\n  publish:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npm publish\n",
    )
    .unwrap();
    assert_eq!(
        wf_downstream.upstream_workflow_dependencies,
        vec!["CI".to_string()],
        "Round-26 Spec P1-3: workflow_run.workflows MUST be parsed into upstream_workflow_dependencies"
    );
    let p_wf_run = run_plan_multi(
        vec![wf_upstream, wf_downstream],
        &simple_toml("cargo test", r#""rust""#),
        true,
    );
    assert!(
        p_wf_run.proposed_edits.is_empty(),
        "Round-26 Spec P1-3: upstream workflow referenced by `workflow_run` MUST emit ZERO proposed_edits, got: {:?}",
        p_wf_run.proposed_edits
    );
    let upstream_cov = p_wf_run
        .coverage_entries
        .iter()
        .find(|e| e.workflow_path == ".github/workflows/ci.yml")
        .unwrap();
    assert!(
        upstream_cov
            .trigger_parity_notes
            .iter()
            .any(|n| n.contains("cross-workflow trigger") && n.contains("deploy-after-ci.yml")),
        "Round-26 Spec P1-3: expected cross-workflow trigger suppression note in trigger_parity_notes, got: {:?}",
        upstream_cov.trigger_parity_notes
    );

    // 4. Spec P1-4: Qualified Gradle tasks (`./gradlew :library:publish`, `gradle :app:publishRelease`)
    //    and Maven deployment goals (`mvn deploy:deploy-file ...`, `./mvnw release:perform`) MUST set
    //    `is_release_or_deploy = true` on neutral `ci.yml` with ZERO `proposed_edits`!
    for (label, cmd) in [
        ("./gradlew :library:publish", "./gradlew :library:publish"),
        ("gradle :app:publishToSonatype", "gradle :app:publishToSonatype"),
        (
            "mvn deploy:deploy-file",
            "mvn deploy:deploy-file -Dfile=app.jar -Durl=https://repo.example.com",
        ),
        ("./mvnw release:perform", "./mvnw release:perform"),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  deliver:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["deliver"].is_release_or_deploy,
            "Round-26 Spec P1-4 ({label}): MUST set is_release_or_deploy=true"
        );
        let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-26 Spec P1-4 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 5. Spec P1-5: Deployment package-manager scripts (`npm run deploy`, `pnpm deploy:prod`,
    //    `yarn release`, `bun run publish:docs`) and static-site deploy CLIs (`mkdocs gh-deploy`,
    //    `docusaurus deploy`, `hugo deploy`, `quarto publish`, `ghp-import dist`) MUST set
    //    `is_release_or_deploy = true` on neutral `ci.yml` with ZERO `proposed_edits`!
    for (label, cmd) in [
        ("npm run deploy", "npm run deploy"),
        ("pnpm run deploy:prod", "pnpm run deploy:prod"),
        ("pnpm deploy:prod", "pnpm deploy:prod"),
        ("yarn release", "yarn release"),
        ("bun run publish:docs", "bun run publish:docs"),
        ("mkdocs gh-deploy", "mkdocs gh-deploy --force"),
        ("docusaurus deploy", "docusaurus deploy"),
        ("hugo deploy", "hugo deploy"),
        ("quarto publish", "quarto publish gh-pages"),
        ("ghp-import", "ghp-import -n -p -f dist"),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  deliver:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["deliver"].is_release_or_deploy,
            "Round-26 Spec P1-5 ({label}): MUST set is_release_or_deploy=true"
        );
        let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-26 Spec P1-5 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 6. Spec P1-6: `cd` targets containing `..` after a real path segment (`cd dist/..`,
    //    `cd a/b/../c`) MUST fail closed (`Blocked`) against `cargo test` / `cd a/c && npm test`!
    for (label, wf_cmd, cand_cmd, req) in [
        (
            "cd dist/.. && cargo test",
            "cd dist/.. && cargo test",
            "cargo test",
            r#""rust""#,
        ),
        (
            "cd a/b/../c && npm test",
            "cd a/b/../c && npm test",
            "cd a/c && npm test",
            r#""node22""#,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {wf_cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        let p = run_plan_multi(vec![wf], &simple_toml(cand_cmd, req), false);
        assert_eq!(
            p.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-26 Spec P1-6 ({label}): non-leading `..` in `cd` MUST fail closed as Blocked"
        );
    }

    // 7. Spec P1-7: Empty POSIX `test` / `[ ]` (always exits 1!) and malformed `[` without `]`
    //    MUST NOT be silently dropped (`cargo test && test` != `cargo test`)!
    for (label, wf_cmd) in [
        ("cargo test && test", "cargo test && test"),
        ("cargo test && [ ]", "cargo test && [ ]"),
        ("cargo test && [ -f Cargo.toml", "cargo test && [ -f Cargo.toml"),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {wf_cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), false);
        assert_eq!(
            p.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-26 Spec P1-7 ({label}): empty/malformed test builtin MUST NOT alias `cargo test`"
        );
    }

    // 8. Spec P1-8: 20 leading env assignments, 20 stacked wrappers, and 10-deep nested `bash -c`
    //    MUST ALL fail closed to `is_release_or_deploy = true` with ZERO `proposed_edits`!
    let twenty_envs = (1..=20)
        .map(|i| format!("A{i}={i}"))
        .collect::<Vec<_>>()
        .join(" ");
    let twenty_env_cmd = format!("{twenty_envs} npm publish");
    let twenty_wrappers = format!("{} npm publish", vec!["env"; 20].join(" "));
    let deep_bash =
        "bash -c \"bash -c 'bash -c \\\"bash -c \\\\\\\"echo deep\\\\\\\"\\\"'\"";
    let deep_nested_10 =
        "env -i bash -c 'env bash -c \"env bash -c \\\"env bash -c \\\\\\\"env bash -c \\\\\\\\\\\\\\\"echo x\\\\\\\\\\\\\\\"\\\\\\\"\\\"\"'";
    for (label, cmd) in [
        ("20 leading env assignments + npm publish", twenty_env_cmd.as_str()),
        ("20 stacked env wrappers + npm publish", twenty_wrappers.as_str()),
        ("deep nested bash -c", deep_bash),
        ("deep nested env+bash", deep_nested_10),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  deep:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        if label.contains("20 ") {
            assert!(
                wf.job_inspections["deep"].is_release_or_deploy,
                "Round-26 Spec P1-8 ({label}): MUST set is_release_or_deploy=true"
            );
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-26 Spec P1-8 ({label}): MUST emit ZERO proposed_edits"
            );
        }
    }
    // Directly verify depth > 8 fail-closed via pure helper:
    let mut nested_10 = "echo safe".to_string();
    for _ in 0..10 {
        nested_10 = format!("$({nested_10})");
    }
    let wf_depth10 = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  deep:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          echo {nested_10}\n"
        )
        .as_bytes(),
    )
    .unwrap();
    assert!(
        wf_depth10.job_inspections["deep"].is_release_or_deploy,
        "Round-26 Spec P1-8: recursion depth > 8 MUST fail closed to is_release_or_deploy=true"
    );

    // 9. Spec P2-2: Both workflow-level AND job-level `permissions: write-all` MUST retain
    //    neutral `ci.yml` with ZERO `proposed_edits`!
    for (label, wf_yaml) in [
        (
            "workflow permissions: write-all",
            b"name: CI\non:\n  push:\n    branches: [main]\npermissions: write-all\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n" as &[u8],
        ),
        (
            "job permissions: write-all",
            b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    permissions: write-all\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n" as &[u8],
        ),
    ] {
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_yaml).unwrap();
        assert!(
            wf.inventory.is_release_workflow,
            "Round-26 Spec P2-2 ({label}): MUST mark workflow is_release_workflow=true"
        );
        let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-26 Spec P2-2 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 10. Spec P2-3: `docker/setup-buildx-action` with non-default `with: { driver: docker-container }`
    //     MUST fail closed (`Blocked`), while bare `docker/setup-buildx-action@v3` passes;
    //     `docker/setup-qemu-action` MUST infer `qemu-multi-arch` and block non-default `with:`!
    let wf_buildx_custom = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  docker:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/setup-buildx-action@v3\n        with:\n          driver: docker-container\n      - run: docker build -t app:test .\n",
    )
    .unwrap();
    assert!(
        wf_buildx_custom.job_inspections["docker"]
            .unsupported_action_inputs
            .iter()
            .any(|s| s == "docker/setup-buildx-action:with.driver"),
        "Round-26 Spec P2-3: setup-buildx-action with.driver MUST be recorded in unsupported_action_inputs"
    );
    let p_buildx_custom = run_plan_multi(
        vec![wf_buildx_custom],
        &simple_toml("docker build -t app:test .", r#""docker-build""#),
        false,
    );
    assert_eq!(
        p_buildx_custom.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-26 Spec P2-3: setup-buildx-action with non-default driver MUST fail closed as Blocked"
    );

    let wf_qemu = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  docker:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/setup-qemu-action@v3\n        with:\n          platforms: linux/arm64\n      - run: docker build -t app:test .\n",
    )
    .unwrap();
    assert!(
        wf_qemu.job_inspections["docker"]
            .inferred_capabilities
            .contains("qemu-multi-arch"),
        "Round-26 Spec P2-3: docker/setup-qemu-action MUST infer qemu-multi-arch capability"
    );
    assert!(
        wf_qemu.job_inspections["docker"]
            .unsupported_action_inputs
            .iter()
            .any(|s| s == "docker/setup-qemu-action:with.platforms"),
        "Round-26 Spec P2-3: setup-qemu-action with.platforms MUST be recorded in unsupported_action_inputs"
    );
}

#[test]
fn codex_r27_p1_1_to_p1_6_and_p2_1_p2_2_regression_suite() {
    let run_plan_multi = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                          tsf_toml: &str,
                          include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. Standards P1-1: Opaque scripting & dispatch/PR actions (`actions/github-script`,
    //    `octokit/request-action`, `peter-evans/create-pull-request`, `benc-uk/workflow-dispatch`,
    //    AND any arbitrary action with `with.script`) MUST set `is_release_or_deploy = true` and
    //    retain the entire neutral `ci.yml` (ZERO `proposed_edits`)!
    for (label, step_yaml) in [
        (
            "actions/github-script",
            "      - uses: actions/github-script@v7\n        with:\n          script: |\n            await github.rest.repos.createRelease({ owner: 'o', repo: 'r', tag_name: 'v1' });\n",
        ),
        (
            "octokit/request-action",
            "      - uses: octokit/request-action@v2.x\n        with:\n          route: POST /repos/o/r/releases\n",
        ),
        (
            "peter-evans/create-pull-request",
            "      - uses: peter-evans/create-pull-request@v6\n",
        ),
        (
            "benc-uk/workflow-dispatch",
            "      - uses: benc-uk/workflow-dispatch@v1\n        with:\n          workflow: deploy.yml\n",
        ),
        (
            "custom action with with.script",
            "      - uses: acme/custom-runner@v1\n        with:\n          script: echo publish\n",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  script_job:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n{step_yaml}"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["script_job"].is_release_or_deploy,
            "Round-27 Standards P1-1 ({label}): MUST set is_release_or_deploy=true"
        );
        let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-27 Standards P1-1 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 2. Standards P1-2, P1-3, & P2-1:
    //    - Clustered short curl flags (`-fsSd`, `-fsSX DELETE`, `-fsSXDELETE`) MUST detect delivery
    //      mutations;
    //    - `curl -fsSGd page=1 .../releases`, `curl --get -d page=1 .../releases`,
    //      `curl -fsSo/tmp/dispatches.log https://example.org`, and `gh api -X GET repos/o/r/dispatches`
    //      MUST NOT false-trigger;
    //    - `gh release delete-asset` (and non-read-only `gh release` subcommands) MUST retain, while
    //      read-only `gh release view` / `gh release download` MUST NOT false-trigger!
    for (label, cmd, expected_release) in [
        (
            "curl clustered -fsSd dispatches",
            "curl -fsSd '{\"event_type\":\"deploy\"}' https://api.github.com/repos/o/r/dispatches",
            true,
        ),
        (
            "curl clustered -fsSX DELETE releases",
            "curl -fsSX DELETE https://api.github.com/repos/o/r/releases/1",
            true,
        ),
        (
            "curl clustered -fsSXPOST deployments",
            "curl -fsSXPOST https://api.github.com/repos/o/r/deployments",
            true,
        ),
        (
            "curl clustered -fsSGd GET query",
            "curl -fsSGd page=1 https://api.github.com/repos/o/r/releases",
            false,
        ),
        (
            "curl --get -d GET query",
            "curl --get -d page=1 https://api.github.com/repos/o/r/releases",
            false,
        ),
        (
            "curl clustered -fsSo/tmp/dispatches.log",
            "curl -fsSo/tmp/dispatches.log https://example.org/status",
            false,
        ),
        (
            "gh api -X GET dispatches (explicit read-only)",
            "gh api -X GET repos/o/r/dispatches",
            false,
        ),
        (
            "gh api --method GET dispatches (explicit read-only)",
            "gh api --method GET repos/o/r/dispatches",
            false,
        ),
        (
            "gh release delete-asset",
            "gh release delete-asset v1.0.0 app.zip --yes",
            true,
        ),
        (
            "gh release -R org/repo delete-asset",
            "gh release -R org/repo delete-asset v1.0.0 app.zip --yes",
            true,
        ),
        (
            "gh release view (read-only)",
            "gh release view v1.0.0",
            false,
        ),
        (
            "gh release download (read-only)",
            "gh release download v1.0.0",
            false,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  api:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["api"].is_release_or_deploy, expected_release,
            "Round-27 Standards P1-2/P1-3/P2-1 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-27 Standards P1-2/P1-3 ({label}): MUST emit ZERO proposed_edits"
            );
        }
    }

    // 3. Spec P1-4: Empty-arg `node` / `python3` / `go` / `zig` / `bundle` MUST NOT be silently
    //    dropped (e.g. `NODE_OPTIONS=--require=./scripts/verify.cjs node && npm test` != `npm test`)!
    for (label, wf_cmd, cand_cmd, req) in [
        (
            "NODE_OPTIONS=--require=./scripts/verify.cjs node && npm test",
            "NODE_OPTIONS=--require=./scripts/verify.cjs node && npm test",
            "npm test",
            r#""node22""#,
        ),
        (
            "PYTHONSTARTUP=./scripts/verify.py python3 && cargo test",
            "PYTHONSTARTUP=./scripts/verify.py python3 && cargo test",
            "cargo test",
            r#""rust", "python3""#,
        ),
        (
            "bundle && cargo test",
            "bundle && cargo test",
            "cargo test",
            r#""rust""#,
        ),
        (
            "go && cargo test",
            "go && cargo test",
            "cargo test",
            r#""rust""#,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {wf_cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        let p = run_plan_multi(vec![wf], &simple_toml(cand_cmd, req), false);
        assert_eq!(
            p.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-27 Spec P1-4 ({label}): empty-arg invocation MUST NOT be silently dropped"
        );
    }

    // 4. Spec P1-5: Non-root `working-directory: dist` + `run: cd .. && cargo test`,
    //    `working-directory: dist` + `run: echo ok`, AND `working-directory: missing_dir` +
    //    `run: npx playwright install --with-deps chromium` (with no other step proving `missing_dir`)
    //    MUST ALL fail closed (`Blocked`) against root `cargo test`!
    for (label, wf_yaml, req) in [
        (
            "working-directory: dist + cd .. && cargo test",
            b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - working-directory: dist\n        run: cd .. && cargo test\n" as &[u8],
            r#""rust""#,
        ),
        (
            "working-directory: dist + echo ok",
            b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - working-directory: dist\n        run: echo ok\n      - run: cargo test\n" as &[u8],
            r#""rust""#,
        ),
        (
            "working-directory: missing_dir + standalone prebaked playwright install",
            b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - working-directory: missing_dir\n        run: npx playwright install --with-deps chromium\n      - run: cargo test\n" as &[u8],
            r#""rust", "node22", "playwright-chromium""#,
        ),
    ] {
        let wf_wd = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_yaml).unwrap();
        let p_wd = run_plan_multi(vec![wf_wd], &simple_toml("cargo test", req), false);
        assert_eq!(
            p_wd.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-27 Spec P1-5 ({label}): unproven non-root working-directory MUST fail closed as Blocked"
        );
    }

    // 5. Spec P1-6: `python -m mkdocs gh-deploy --force`, `python3 -m ghp-import dist`, and
    //    `python3 -mmkdocs gh-deploy` MUST route through `inspect_wrapped_inner_tokens` and retain
    //    neutral `ci.yml` with ZERO `proposed_edits`!
    for (label, cmd) in [
        ("python -m mkdocs gh-deploy --force", "python -m mkdocs gh-deploy --force"),
        ("python3 -m ghp-import -n -p -f dist", "python3 -m ghp-import -n -p -f dist"),
        ("python3 -mmkdocs gh-deploy", "python3 -mmkdocs gh-deploy"),
        ("python3 -m twine upload dist/*", "python3 -m twine upload dist/*"),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  docs:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["docs"].is_release_or_deploy,
            "Round-27 Spec P1-6 ({label}): python -m module MUST route through shared command classifier"
        );
        let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-27 Spec P1-6 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 6. Spec P2-2: `upstream_workflow_dependencies` + `workflow_name` persisted on
    //    `WorkflowInventoryEntry` AND enforced directly in standalone `validate_ci_migration_plan`
    //    (injecting a `RetireWorkflow` edit on an upstream `workflow_run` dependency MUST be rejected!).
    let wf_up = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let wf_down = parse_ci_workflow_blob(
        ".github/workflows/deploy-after-ci.yml",
        b"name: PostCI\non:\n  workflow_run:\n    workflows: [\"CI\"]\n    types: [completed]\njobs:\n  publish:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npm publish\n",
    )
    .unwrap();
    assert_eq!(wf_up.inventory.workflow_name.as_deref(), Some("CI"));
    assert_eq!(
        wf_down.inventory.upstream_workflow_dependencies,
        vec!["CI".to_string()]
    );
    let mut plan = run_plan_multi(
        vec![wf_up.clone(), wf_down],
        &simple_toml("cargo test", r#""rust""#),
        true,
    );
    assert!(plan.proposed_edits.is_empty());
    // Inject a forged RetireWorkflow edit targeting `.github/workflows/ci.yml` and assert
    // `validate_ci_migration_plan` rejects it fail-closed!
    plan.proposed_edits.push(CiWorkflowEdit::RetireWorkflow {
        path: ".github/workflows/ci.yml".to_string(),
        expected_blob_sha256: wf_up.inventory.blob_sha256.clone(),
        workflow_dispatch_disposition: None,
    });
    let err = validate_ci_migration_plan(&plan).unwrap_err();
    assert!(
        matches!(
            err,
            tsf_policy::ci_migration::CiMigrationValidationError::UpstreamWorkflowDependencyProtected { .. }
        ),
        "Round-27 Spec P2-2: validate_ci_migration_plan MUST reject injected RetireWorkflow targeting upstream workflow_run dependency, got: {err:?}"
    );
}

#[test]
fn codex_r28_p1_1_to_p1_8_and_p2_1_p2_2_regression_suite() {
    let run_plan_multi = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                          tsf_toml: &str,
                          include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. Standards P1-1 & P1-2: Opaque Docker container actions (`uses: docker://...`),
    //    subpath delivery actions (`org/tools/deploy@v1`), and local delivery actions
    //    (`./.github/actions/deploy`) MUST set `is_release_or_deploy = true` and emit ZERO
    //    `proposed_edits` on neutral `ci.yml`!
    for (label, uses_spec) in [
        ("docker://alpine:3.19", "docker://alpine:3.19"),
        ("org/tools/deploy@v1", "org/tools/deploy@v1"),
        ("org/tools/publish-docs@v1", "org/tools/publish-docs@v1"),
        ("./.github/actions/deploy", "./.github/actions/deploy"),
        ("./.github/actions/release-app", "./.github/actions/release-app"),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  deliver:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: {uses_spec}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["deliver"].is_release_or_deploy,
            "Round-28 Standards P1-1/P1-2 ({label}): MUST set is_release_or_deploy=true"
        );
        let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-28 Standards P1-1/P1-2 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 2. Standards P1-3 & P1-4: Clustered `gh api` short flags (`-if`, `-iX DELETE`, `-iXGET`)
    //    AND `curl --next` / `-:` per-transfer reset!
    for (label, cmd, expected_release) in [
        (
            "gh api -if releases",
            "gh api -if tag_name=v1 repos/o/r/releases",
            true,
        ),
        (
            "gh api -iX DELETE releases",
            "gh api -iX DELETE repos/o/r/releases/1",
            true,
        ),
        (
            "gh api -iXGET dispatches (read-only)",
            "gh api -iXGET repos/o/r/dispatches",
            false,
        ),
        (
            "gh api -iX GET dispatches (read-only)",
            "gh api -iX GET repos/o/r/dispatches",
            false,
        ),
        (
            "curl -I ... --next -d dispatches",
            "curl -I https://example.org --next -d '{\"event_type\":\"deploy\"}' https://api.github.com/repos/o/r/dispatches",
            true,
        ),
        (
            "curl -I ... -: -d dispatches",
            "curl -I https://example.org -: -d '{\"event_type\":\"deploy\"}' https://api.github.com/repos/o/r/dispatches",
            true,
        ),
        (
            "curl -I ... --next -G -d releases (both read-only)",
            "curl -I https://example.org --next -G -d page=1 https://api.github.com/repos/o/r/releases",
            false,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  api:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["api"].is_release_or_deploy, expected_release,
            "Round-28 Standards P1-3/P1-4 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-28 Standards P1-3/P1-4 ({label}): MUST emit ZERO proposed_edits"
            );
        }
    }

    // 3. Spec P1-5: Order-preserving working-directory proof:
    //    `working-directory: dist; npx playwright install --with-deps chromium` ->
    //    `run: mkdir -p dist` -> `working-directory: dist; test -d .` MUST FAIL CLOSED (`Blocked`)!
    let wf_order_wd = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - working-directory: dist\n        run: npx playwright install --with-deps chromium\n      - run: mkdir -p dist\n      - working-directory: dist\n        run: test -d .\n",
    )
    .unwrap();
    let p_order_wd = run_plan_multi(
        vec![wf_order_wd],
        r#"version = 2
[runner]
os = "linux"
requires = ["node22", "playwright-chromium"]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = ["node22", "playwright-chromium"]
checks = [
  { name = "c1", tier = "hermetic", cmd = "mkdir -p dist" },
  { name = "c2", tier = "hermetic", cmd = "cd dist && test -d ." },
]
"#,
        false,
    );
    assert_eq!(
        p_order_wd.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-28 Spec P1-5: later `working-directory: dist` after `mkdir -p dist` MUST NOT satisfy earlier setup step's `working-directory: dist`"
    );

    // 4. Spec P1-6: Clustered Python interpreter flags (`-Bm`, `-um`, `-Bmmkdocs`) MUST route
    //    through `inspect_wrapped_inner_tokens` and retain neutral `ci.yml`!
    for (label, cmd) in [
        ("python3 -Bm mkdocs gh-deploy", "python3 -Bm mkdocs gh-deploy"),
        ("python3 -um twine upload dist/*", "python3 -um twine upload dist/*"),
        ("python3 -Bmmkdocs gh-deploy", "python3 -Bmmkdocs gh-deploy"),
        ("python3 -W ignore -Bm mkdocs gh-deploy", "python3 -W ignore -Bm mkdocs gh-deploy"),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  py:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["py"].is_release_or_deploy,
            "Round-28 Spec P1-6 ({label}): MUST set is_release_or_deploy=true"
        );
        let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-28 Spec P1-6 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 5. Spec P1-7: Preserve `xcodebuild clean` and model implicit `build`!
    //    `xcodebuild -scheme App` == `xcodebuild -scheme App build` != `xcodebuild -scheme App clean`!
    let macos_toml = |cmd: &str| {
        format!(
            r#"version = 2
[runner]
os = "macos"
arch = "arm64"
requires = ["xcode"]
timeout_minutes = 15
[[check_groups]]
name = "ios"
os = "macos"
arch = "arm64"
requires = ["xcode"]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{cmd}" }}]
"#
        )
    };
    let wf_xcode_implicit = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  ios:\n    runs-on: macos-15\n    steps:\n      - uses: actions/checkout@v4\n      - run: xcodebuild -scheme App\n",
    )
    .unwrap();
    let p_xcode_match_build = run_plan_multi(
        vec![wf_xcode_implicit.clone()],
        &macos_toml("xcodebuild -scheme App build"),
        false,
    );
    assert_eq!(
        p_xcode_match_build.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-28 Spec P1-7: implicit `xcodebuild -scheme App` MUST match `xcodebuild -scheme App build`"
    );
    let p_xcode_reject_clean = run_plan_multi(
        vec![wf_xcode_implicit],
        &macos_toml("xcodebuild -scheme App clean"),
        false,
    );
    assert_eq!(
        p_xcode_reject_clean.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-28 Spec P1-7: implicit `xcodebuild -scheme App` MUST NOT match `xcodebuild -scheme App clean`"
    );
    let wf_xcode_clean = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  ios:\n    runs-on: macos-15\n    steps:\n      - uses: actions/checkout@v4\n      - run: xcodebuild -scheme App clean\n",
    )
    .unwrap();
    let p_xcode_clean_vs_build = run_plan_multi(
        vec![wf_xcode_clean],
        &macos_toml("xcodebuild -scheme App build"),
        false,
    );
    assert_eq!(
        p_xcode_clean_vs_build.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-28 Spec P1-7: `xcodebuild -scheme App clean` MUST NOT match `xcodebuild -scheme App build`"
    );

    // 6. Spec P1-8: Flags placed after `npm`/`pnpm`/`yarn`/`bun run` (`npm run --workspace=web deploy`,
    //    `npm run -w web deploy`, `pnpm run --filter web deploy`, `yarn run --silent release`,
    //    `bun run --cwd web publish:docs`) MUST set `is_release_or_deploy = true`!
    for (label, cmd) in [
        ("npm run --workspace=web deploy", "npm run --workspace=web deploy"),
        ("npm run -w web deploy", "npm run -w web deploy"),
        ("pnpm run --filter web deploy", "pnpm run --filter web deploy"),
        ("yarn run --silent release", "yarn run --silent release"),
        ("bun run --cwd web publish:docs", "bun run --cwd web publish:docs"),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  deliver:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["deliver"].is_release_or_deploy,
            "Round-28 Spec P1-8 ({label}): MUST set is_release_or_deploy=true"
        );
        let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-28 Spec P1-8 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 7. Spec P2-1: Stripping `upstream_workflow_dependencies` from a serialized plan MUST fail
    //    `validate_ci_migration_plan` with `CoverageDigestMismatch`!
    let wf_up = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let wf_down = parse_ci_workflow_blob(
        ".github/workflows/deploy-after-ci.yml",
        b"name: PostCI\non:\n  workflow_run:\n    workflows: [\"CI\"]\n    types: [completed]\njobs:\n  publish:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npm publish\n",
    )
    .unwrap();
    let mut tampered_plan = run_plan_multi(
        vec![wf_up.clone(), wf_down],
        &simple_toml("cargo test", r#""rust""#),
        true,
    );
    for inv in &mut tampered_plan.inventory {
        inv.upstream_workflow_dependencies.clear();
    }
    tampered_plan.proposed_edits.push(CiWorkflowEdit::RetireWorkflow {
        path: ".github/workflows/ci.yml".to_string(),
        expected_blob_sha256: wf_up.inventory.blob_sha256.clone(),
        workflow_dispatch_disposition: None,
    });
    assert!(
        matches!(
            validate_ci_migration_plan(&tampered_plan).unwrap_err(),
            CiMigrationValidationError::CoverageDigestMismatch { .. }
        ),
        "Round-28 Spec P2-1: stripping upstream_workflow_dependencies MUST fail CoverageDigestMismatch"
    );

    // 8. Spec P2-2: Missing `target_platform_id` or `target_image_revision` on a migrated coverage
    //    row MUST fail standalone `validate_ci_migration_plan`!
    let wf_simple = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let base_plan = run_plan_multi(vec![wf_simple], &simple_toml("cargo test", r#""rust""#), true);
    assert_eq!(base_plan.proposed_edits.len(), 1);

    let mut no_platform_plan = base_plan.clone();
    no_platform_plan.coverage_entries[0].target_platform_id = None;
    no_platform_plan.coverage_matrix_sha256 =
        tsf_policy::ci_migration::compute_plan_coverage_matrix_sha256(
            &no_platform_plan.inventory,
            &no_platform_plan.coverage_entries,
        )
        .unwrap();
    assert!(
        matches!(
            validate_ci_migration_plan(&no_platform_plan).unwrap_err(),
            CiMigrationValidationError::UnprovenOrNonMigratedJob { ref reason, .. }
                if reason.contains("target_platform_id")
        ),
        "Round-28 Spec P2-2: missing target_platform_id MUST fail validate_ci_migration_plan"
    );

    let mut no_image_plan = base_plan;
    no_image_plan.coverage_entries[0].target_image_revision = None;
    no_image_plan.coverage_matrix_sha256 =
        tsf_policy::ci_migration::compute_plan_coverage_matrix_sha256(
            &no_image_plan.inventory,
            &no_image_plan.coverage_entries,
        )
        .unwrap();
    assert!(
        matches!(
            validate_ci_migration_plan(&no_image_plan).unwrap_err(),
            CiMigrationValidationError::UnprovenOrNonMigratedJob { ref reason, .. }
                if reason.contains("target_image_revision")
        ),
        "Round-28 Spec P2-2: missing target_image_revision MUST fail validate_ci_migration_plan"
    );
}

#[test]
fn codex_r29_p1_1_to_p1_8_and_p2_1_regression_suite() {
    let run_plan_multi = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                          tsf_toml: &str,
                          include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. Standards P1-1: Local `./...` action containing `@` in a directory segment
    //    (`./.github/actions/@team/deploy`) and remote `org/@team/deploy@v1` MUST NOT truncate
    //    at the first `@` — MUST set `is_release_or_deploy = true` with ZERO `proposed_edits`!
    for (label, uses_spec) in [
        ("./.github/actions/@team/deploy", "./.github/actions/@team/deploy"),
        ("org/@team/deploy@v1", "org/@team/deploy@v1"),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  deliver:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: {uses_spec}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["deliver"].is_release_or_deploy,
            "Round-29 Standards P1-1 ({label}): MUST set is_release_or_deploy=true"
        );
        let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-29 Standards P1-1 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 2. Standards P1-2 & P1-3:
    //    - Mutating `gh api` / `curl` with `$ENDPOINT` / `$URL` MUST retain (`is_release_or_deploy = true`),
    //      while read-only GETs with `$ENDPOINT` / `$URL` do NOT false-trigger!
    //    - `curl -G --no-get -d ...` and `curl -I --no-head -d ...` MUST detect POST delivery!
    for (label, cmd, expected_release) in [
        (
            "gh api --method POST \"$ENDPOINT\"",
            "gh api --method POST \"$ENDPOINT\" -f tag_name=v1",
            true,
        ),
        (
            "curl -X POST \"$URL\" -d '{}'",
            "curl -X POST \"$URL\" -d '{}'",
            true,
        ),
        (
            "gh api -X GET \"$ENDPOINT\" (read-only)",
            "gh api -X GET \"$ENDPOINT\"",
            false,
        ),
        (
            "curl -fsSL \"$URL\" (Round-41 Standards P1-1: dynamic $ arg fails closed!)",
            "curl -fsSL \"$URL\"",
            true,
        ),
        (
            "curl -fsSL literal external URL (read-only)",
            "curl -fsSL https://example.org/status",
            false,
        ),
        (
            "curl -G --no-get -d dispatches",
            "curl -G --no-get -d '{\"event_type\":\"deploy\"}' https://api.github.com/repos/o/r/dispatches",
            true,
        ),
        (
            "curl -I --no-head -d dispatches",
            "curl -I --no-head -d '{\"event_type\":\"deploy\"}' https://api.github.com/repos/o/r/dispatches",
            true,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  api:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["api"].is_release_or_deploy, expected_release,
            "Round-29 Standards P1-2/P1-3 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-29 Standards P1-2/P1-3 ({label}): MUST emit ZERO proposed_edits"
            );
        }
    }

    // 3. Spec P1-5: Complete `WorkflowInventoryEntry` committed in `coverage_matrix_sha256` AND
    //    all inventoried jobs reconciled against `coverage_entries` in `validate_ci_migration_plan`!
    let wf_needs = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  b:\n    needs: [a]\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo clippy\n",
    )
    .unwrap();
    let base_plan = run_plan_multi(vec![wf_needs], &simple_toml("cargo test", r#""rust""#), false);
    // 3a. Tampering with `needs_edges` without updating digest MUST fail `CoverageDigestMismatch`!
    let mut tampered_needs = base_plan.clone();
    tampered_needs.inventory[0].needs_edges.clear();
    assert!(
        matches!(
            validate_ci_migration_plan(&tampered_needs).unwrap_err(),
            CiMigrationValidationError::CoverageDigestMismatch { .. }
        ),
        "Round-29 Spec P1-5: tampering with inventory.needs_edges MUST fail CoverageDigestMismatch"
    );
    // 3b. Omitting an inventoried job from `coverage_entries` (even with recomputed digest!)
    //     MUST fail `validate_ci_migration_plan`!
    let mut omitted_job_plan = base_plan;
    omitted_job_plan
        .coverage_entries
        .retain(|c| c.job_id != "b");
    omitted_job_plan.coverage_matrix_sha256 =
        tsf_policy::ci_migration::compute_plan_coverage_matrix_sha256(
            &omitted_job_plan.inventory,
            &omitted_job_plan.coverage_entries,
        )
        .unwrap();
    assert!(
        matches!(
            validate_ci_migration_plan(&omitted_job_plan).unwrap_err(),
            CiMigrationValidationError::UnprovenOrNonMigratedJob { ref job_id, .. } if job_id == "b"
        ),
        "Round-29 Spec P1-5: omitting an inventoried job from coverage_entries MUST fail validate_ci_migration_plan"
    );

    // 4. Spec P1-6: Expire previously proven `working-directory` across intervening `mv dist old`!
    let wf_mv_dist = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: mkdir -p dist\n      - working-directory: dist\n        run: test -d .\n      - run: mv dist old\n      - working-directory: dist\n        run: npx playwright install --with-deps chromium\n",
    )
    .unwrap();
    let p_mv_dist = run_plan_multi(
        vec![wf_mv_dist],
        r#"version = 2
[runner]
os = "linux"
requires = ["node22", "playwright-chromium"]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = ["node22", "playwright-chromium"]
checks = [
  { name = "c1", tier = "hermetic", cmd = "mkdir -p dist" },
  { name = "c2", tier = "hermetic", cmd = "cd dist && test -d ." },
  { name = "c3", tier = "hermetic", cmd = "mv dist old" },
]
"#,
        false,
    );
    assert_eq!(
        p_mv_dist.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-29 Spec P1-6: earlier `working-directory: dist` MUST expire across `mv dist old`"
    );

    // 5. Spec P1-7: Package-manager-specific flag tables: `npm run -f deploy`,
    //    `npm run --script-shell /bin/bash deploy`, `pnpm run -F web deploy`, `pnpm run -f deploy`!
    for (label, cmd) in [
        ("npm run -f deploy", "npm run -f deploy"),
        ("npm run --script-shell /bin/bash deploy", "npm run --script-shell /bin/bash deploy"),
        ("pnpm run -F web deploy", "pnpm run -F web deploy"),
        ("pnpm run -f deploy", "pnpm run -f deploy"),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  deliver:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["deliver"].is_release_or_deploy,
            "Round-29 Spec P1-7 ({label}): MUST set is_release_or_deploy=true"
        );
        let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-29 Spec P1-7 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 6. Spec P1-8: Opaque inline interpreter execution (`python3 -c '...'`, `python3 -Bc '...'`,
    //    `node -e '...'`, `ruby -e '...'`, `perl -e '...'`) MUST retain neutral `ci.yml`!
    for (label, cmd) in [
        (
            "python3 -c subprocess git push",
            r#"python3 -c 'import subprocess; subprocess.run(["git","push"])'"#,
        ),
        ("python3 -Bc opaque", r#"python3 -Bc 'print(1)'"#),
        ("node -e opaque", r#"node -e 'require("child_process").execSync("git push")'"#),
        ("ruby -e opaque", r#"ruby -e 'system("gem push pkg.gem")'"#),
        ("perl -e opaque", r#"perl -e 'system("npm publish")'"#),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  interp:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["interp"].is_release_or_deploy,
            "Round-29 Spec P1-8 ({label}): opaque inline interpreter MUST set is_release_or_deploy=true"
        );
        let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-29 Spec P1-8 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 7. Spec P2-1: Preserve `xcodebuild -derivedDataPath <path>` so distinct derived-data paths
    //    NEVER collide on `build-for-testing` / `test-without-building` / `clean`!
    let wf_dd = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  ios:\n    runs-on: macos-15\n    steps:\n      - uses: actions/checkout@v4\n      - run: xcodebuild -scheme App -derivedDataPath build/dd build-for-testing\n",
    )
    .unwrap();
    let p_dd_mismatch = run_plan_multi(
        vec![wf_dd],
        r#"version = 2
[runner]
os = "macos"
arch = "arm64"
requires = ["xcode"]
timeout_minutes = 15
[[check_groups]]
name = "ios"
os = "macos"
arch = "arm64"
requires = ["xcode"]
checks = [{ name = "c1", tier = "hermetic", cmd = "xcodebuild -scheme App -derivedDataPath other/dd build-for-testing" }]
"#,
        false,
    );
    assert_eq!(
        p_dd_mismatch.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-29 Spec P2-1: mismatched xcodebuild -derivedDataPath MUST fail closed as Blocked"
    );
}

#[test]
fn codex_r30_p1_3_to_p1_7_and_p2_1_p2_2_regression_suite() {
    let run_plan_multi = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                          tsf_toml: &str,
                          include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. Standards P1-3, P1-4, & Spec P2-2:
    //    - `curl --variable endpoint=... --expand-url '{{endpoint}}' -d '{}'` MUST retain;
    //    - `http --auth-type bearer -a "$TOKEN" POST "$URL" event_type=deploy` and
    //      `https POST "$URL" event_type=deploy` MUST retain;
    //    - `http --ignore-stdin "$URL" page==1` (query param `==`, read-only GET!) MUST NOT false-trigger!
    for (label, cmd, expected_release) in [
        (
            "curl --variable --expand-url -d",
            "curl --variable endpoint=https://api.github.com/repos/o/r/dispatches --expand-url '{{endpoint}}' -d '{}'",
            true,
        ),
        (
            "curl --expand-url={{url}} -X POST",
            "curl -X POST --expand-url='https://api.github.com/{{path}}'",
            true,
        ),
        (
            "http --auth-type bearer -a $TOKEN POST $URL",
            "http --auth-type bearer -a \"$TOKEN\" POST \"$URL\" event_type=deploy",
            true,
        ),
        (
            "https POST $URL",
            "https POST \"$URL\" event_type=deploy",
            true,
        ),
        (
            "http --ignore-stdin literal URL page==1 (read-only GET query param)",
            "http --ignore-stdin https://api.example.com/status page==1",
            false,
        ),
        (
            "http --ignore-stdin literal URL Authorization:Bearer (read-only GET header)",
            "http --ignore-stdin https://api.example.com/status Authorization:Bearer",
            false,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  api:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["api"].is_release_or_deploy, expected_release,
            "Round-30 Standards P1-3/P1-4/P2-2 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-30 Standards P1-3/P1-4 ({label}): MUST emit ZERO proposed_edits"
            );
        }
    }

    // 2. Spec P1-5: Allowlist-based `adjacent_proven_cwd` MUST reject `/bin/mv ../dist ../old`
    //    even when executed INSIDE `working-directory: dist`!
    let wf_abs_mv = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - working-directory: dist\n        run: /bin/mv ../dist ../old\n      - working-directory: dist\n        run: npx playwright install --with-deps chromium\n",
    )
    .unwrap();
    let p_abs_mv = run_plan_multi(
        vec![wf_abs_mv],
        r#"version = 2
[runner]
os = "linux"
requires = ["node22", "playwright-chromium"]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = ["node22", "playwright-chromium"]
checks = [
  { name = "c1", tier = "hermetic", cmd = "cd dist && /bin/mv ../dist ../old" },
]
"#,
        false,
    );
    assert_eq!(
        p_abs_mv.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-30 Spec P1-5: arbitrary `/bin/mv` MUST NOT establish adjacent_proven_cwd for subsequent setup step"
    );

    // 3. Spec P1-6: ANY npm/pnpm/yarn/bun flag combination before `--` (e.g.
    //    `npm run --registry https://registry.npmjs.org/ deploy`, `npm run --tag latest deploy`)
    //    MUST detect deploy/publish/release!
    for (label, cmd) in [
        (
            "npm run --registry https://registry.npmjs.org/ deploy",
            "npm run --registry https://registry.npmjs.org/ deploy",
        ),
        ("npm run --tag latest deploy", "npm run --tag latest deploy"),
        (
            "pnpm run --reporter silent release",
            "pnpm run --reporter silent release",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  deliver:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["deliver"].is_release_or_deploy,
            "Round-30 Spec P1-6 ({label}): MUST set is_release_or_deploy=true"
        );
        let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-30 Spec P1-6 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 4. Spec P1-7: Value-taking flags before `-e`/`-E` on `node`, `ruby`, `perl`!
    for (label, cmd) in [
        (
            "node -r dotenv/config -e ...",
            r#"node -r dotenv/config -e 'require("child_process").execSync("git push")'"#,
        ),
        (
            "perl -E ...",
            r#"perl -E 'system("npm publish")'"#,
        ),
        (
            "perl -I lib -wE ...",
            r#"perl -I lib -wE 'system("npm publish")'"#,
        ),
        (
            "ruby -I lib -r json -e ...",
            r#"ruby -I lib -r json -e 'system("gem push pkg.gem")'"#,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  interp:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["interp"].is_release_or_deploy,
            "Round-30 Spec P1-7 ({label}): MUST set is_release_or_deploy=true"
        );
        let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-30 Spec P1-7 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 5. Spec P2-1: Do NOT `.trim()` `xcodebuild -derivedDataPath` (`'build/dd '` != `build/dd`)!
    let wf_dd_pad = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  ios:\n    runs-on: macos-15\n    steps:\n      - uses: actions/checkout@v4\n      - run: xcodebuild -scheme App -derivedDataPath 'build/dd ' build-for-testing\n",
    )
    .unwrap();
    let p_dd_pad = run_plan_multi(
        vec![wf_dd_pad],
        r#"version = 2
[runner]
os = "macos"
arch = "arm64"
requires = ["xcode"]
timeout_minutes = 15
[[check_groups]]
name = "ios"
os = "macos"
arch = "arm64"
requires = ["xcode"]
checks = [{ name = "c1", tier = "hermetic", cmd = "xcodebuild -scheme App -derivedDataPath build/dd build-for-testing" }]
"#,
        false,
    );
    assert_eq!(
        p_dd_pad.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-30 Spec P2-1: padded xcodebuild -derivedDataPath 'build/dd ' MUST NOT match 'build/dd'"
    );
}

#[test]
fn codex_r31_p1_1_to_p1_6_and_p2_2_regression_suite() {
    let simple_toml = |cmd: &str, req: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
arch = "arm64"
requires = [{req}]
timeout_minutes = 15
[[check_groups]]
name = "ci"
os = "linux"
arch = "arm64"
requires = [{req}]
checks = [{{ name = "c1", tier = "hermetic", cmd = {cmd:?} }}]
"#
        )
    };
    let run_plan_multi = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                          toml_str: &str,
                          include_edits: bool| {
        let cfg: RepoConfig = toml::from_str(toml_str).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".into()),
        })
        .unwrap()
    };

    // 1. Standards P1-1: curl `--expand-request`, `--expand-data*`, `--expand-json`, `--expand-form`!
    for (label, cmd) in [
        (
            "curl --variable verb=DELETE --expand-request '{{verb}}' --url .../releases/42",
            r#"curl --variable verb=DELETE --expand-request '{{verb}}' --url https://api.github.com/repos/o/r/releases/42"#,
        ),
        (
            "curl --expand-request=POST https://api.github.com/repos/o/r/dispatches",
            r#"curl --expand-request=POST https://api.github.com/repos/o/r/dispatches"#,
        ),
        (
            "curl --expand-data payload .../dispatches",
            r#"curl --expand-data '{"event_type":"deploy"}' https://api.github.com/repos/o/r/dispatches"#,
        ),
        (
            "curl --expand-json payload .../dispatches",
            r#"curl --expand-json '{"event_type":"deploy"}' https://api.github.com/repos/o/r/dispatches"#,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  notify:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["notify"].is_release_or_deploy,
            "Round-31 Standards P1-1 ({label}): MUST set is_release_or_deploy=true"
        );
        let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-31 Standards P1-1 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 2. Standards P1-2: HTTPie `--raw <payload>` and `--raw=<payload>`!
    for (label, cmd) in [
        (
            "http --raw payload .../dispatches",
            r#"http --raw '{"event_type":"deploy"}' https://api.github.com/repos/o/r/dispatches"#,
        ),
        (
            "http --raw=payload $URL",
            r#"http --raw='{"tag":"v1"}' "$URL""#,
        ),
        (
            "xh --raw payload .../releases",
            r#"xh --raw '{"tag_name":"v1.0.0"}' https://api.github.com/repos/o/r/releases"#,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  notify:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["notify"].is_release_or_deploy,
            "Round-31 Standards P1-2 ({label}): MUST set is_release_or_deploy=true"
        );
        let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-31 Standards P1-2 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 3. Spec P1-3: `npm`/`pnpm`/`yarn`/`bun` global options & `yarn workspaces foreach -A run deploy`!
    for (label, cmd) in [
        (
            "npm --fetch-retries 3 run deploy",
            "npm --fetch-retries 3 run deploy",
        ),
        (
            "npm --fetch-retries 3 publish",
            "npm --fetch-retries 3 publish",
        ),
        (
            "yarn workspaces foreach -A run deploy",
            "yarn workspaces foreach -A run deploy",
        ),
        (
            "yarn workspaces foreach -A npm publish",
            "yarn workspaces foreach -A npm publish",
        ),
        (
            "pnpm --stream --workspace-concurrency 4 run release",
            "pnpm --stream --workspace-concurrency 4 run release",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  ship:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["ship"].is_release_or_deploy,
            "Round-31 Spec P1-3 ({label}): MUST set is_release_or_deploy=true"
        );
        let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-31 Spec P1-3 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 4. Spec P1-4: Clustered `node -pe`, `nodejs -e`, `bun -e`/`-pe`, `deno eval`!
    for (label, cmd) in [
        (
            "node -pe ...",
            r#"node -pe 'require("child_process").execSync("git push")'"#,
        ),
        (
            "nodejs -e ...",
            r#"nodejs -e 'require("child_process").execSync("npm publish")'"#,
        ),
        (
            "bun -e ...",
            r#"bun -e 'Bun.spawnSync(["git", "push"])'"#,
        ),
        (
            "bun -pe ...",
            r#"bun -pe 'Bun.spawnSync(["npm", "publish"])'"#,
        ),
        (
            "deno eval ...",
            r#"deno eval 'new Deno.Command("git", { args: ["push"] }).outputSync()'"#,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  interp:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["interp"].is_release_or_deploy,
            "Round-31 Spec P1-4 ({label}): MUST set is_release_or_deploy=true"
        );
        let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-31 Spec P1-4 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 5. Spec P1-5: Explicit deployment/release/publish job IDs/names AND `./scripts/deploy.sh`!
    for (label, wf_bytes) in [
        (
            "explicit job id `deploy`",
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  deploy:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: ./scripts/run-task.sh\n",
        ),
        (
            "explicit job display name `Publish Artifacts`",
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  step_b:\n    name: Publish Artifacts\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: ./scripts/run-task.sh\n",
        ),
        (
            "neutral job running ./scripts/deploy.sh",
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  step_b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: ./scripts/deploy.sh\n",
        ),
        (
            "neutral job running bash ./scripts/release.sh",
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  step_b:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: bash ./scripts/release.sh\n",
        ),
    ] {
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.inventory.is_release_workflow,
            "Round-31 Spec P1-5 ({label}): MUST set is_release_workflow=true"
        );
        let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-31 Spec P1-5 ({label}): MUST emit ZERO proposed_edits"
        );
    }

    // 6. Spec P1-6: Preserve verbatim whitespace on Docker build flags (`--metadata-file`, `--build-arg`)!
    for (label, wf_cmd, cand_cmd) in [
        (
            "docker --metadata-file trailing space",
            "docker buildx build --metadata-file 'build.json ' .",
            "docker buildx build --metadata-file build.json .",
        ),
        (
            "docker --build-arg trailing space",
            "docker buildx build --build-arg 'FOO=bar ' .",
            "docker buildx build --build-arg FOO=bar .",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {wf_cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        let p = run_plan_multi(vec![wf], &simple_toml(cand_cmd, r#""docker""#), false);
        assert_eq!(
            p.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-31 Spec P1-6 ({label}): padded Docker value MUST NOT match trimmed value"
        );
    }

    // 7. Round-34 Spec P1-6: With `adjacent_proven_cwd` and `is_known_non_dir_deleting` deleted,
    //    ANY trailing `PrebakedSetupIgnored` step (`npx playwright install --with-deps chromium`)
    //    in a non-root `working-directory: web` WITHOUT an immediately following `web` step MUST
    //    fail closed (`Blocked`) — even after `npm ci --ignore-scripts` — while adding an
    //    immediately following `web` step (`npm run test:e2e`) migrates cleanly!
    let wf_web_trailing_setup = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI
on:
  push:
    branches: [main]
jobs:
  web:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - working-directory: web
        run: npm ci --ignore-scripts
      - working-directory: web
        run: npx playwright install --with-deps chromium
",
    )
    .unwrap();
    let p_web_trailing_setup = run_plan_multi(
        vec![wf_web_trailing_setup],
        &simple_toml("cd web && npm ci --ignore-scripts", r#""playwright-chromium""#),
        false,
    );
    assert_eq!(
        p_web_trailing_setup.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-34 Spec P1-6: trailing prebaked playwright install in working-directory:web without a following web step MUST fail closed (`Blocked`), got: {:?}",
        p_web_trailing_setup.coverage_entries[0]
    );
    let wf_web_followed_by_e2e = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI
on:
  push:
    branches: [main]
jobs:
  web:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - working-directory: web
        run: npm ci
      - working-directory: web
        run: npx playwright install --with-deps chromium
      - working-directory: web
        run: npm run test:e2e
",
    )
    .unwrap();
    let p_web_followed_by_e2e = run_plan_multi(
        vec![wf_web_followed_by_e2e],
        &simple_toml(
            "cd web && npm ci && cd .. && cd web && npm run test:e2e",
            r#""playwright-chromium""#,
        ),
        false,
    );
    assert_eq!(
        p_web_followed_by_e2e.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-34 Spec P1-6: prebaked playwright install immediately followed by a web step MUST migrate cleanly, got: {:?}",
        p_web_followed_by_e2e.coverage_entries[0]
    );
}

#[test]
fn codex_r32_p1_1_to_p1_7_regression_suite() {
    let simple_toml = |cmd: &str, req: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
arch = "arm64"
requires = [{req}]
timeout_minutes = 15
[[check_groups]]
name = "ci"
os = "linux"
arch = "arm64"
requires = [{req}]
checks = [{{ name = "c1", tier = "hermetic", cmd = {cmd:?} }}]
"#
        )
    };
    let run_plan_multi = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                          toml_str: &str,
                          include_edits: bool| {
        let cfg: RepoConfig = toml::from_str(toml_str).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".into()),
        })
        .unwrap()
    };

    // 1. Standards P1-1 & P1-2:
    //    - HTTPie piped stdin & `<` stdin redirection MUST trigger implicit POST retention
    //      (unless `--ignore-stdin` / `-I` is passed, and `||` MUST NOT count as piped stdin!).
    //    - ANY mutating HTTP call (`curl`/`wget`/`http`/`https`/`xh`) to ANY non-loopback external
    //      URL (e.g. GitLab pipeline trigger, custom CD webhook) MUST retain, while loopback test
    //      servers (`127.0.0.1`, `localhost`) stay non-release!
    for (label, cmd, expected_release) in [
        (
            "cat body.json | http .../dispatches",
            "cat body.json | http https://api.github.com/repos/o/r/dispatches",
            true,
        ),
        (
            "http .../dispatches < body.json",
            "http https://api.github.com/repos/o/r/dispatches < body.json",
            true,
        ),
        (
            "cat body.json | http --ignore-stdin .../dispatches (read-only)",
            "cat body.json | http --ignore-stdin https://api.github.com/repos/o/r/dispatches",
            false,
        ),
        (
            "echo fallback || http --ignore-stdin .../dispatches (NOT piped!)",
            "echo fallback || http --ignore-stdin https://api.github.com/repos/o/r/dispatches",
            false,
        ),
        (
            "curl POST GitLab trigger/pipeline (non-GitHub CD endpoint!)",
            "curl -X POST https://gitlab.example.com/api/v4/projects/42/trigger/pipeline -F token=abc -F ref=main",
            true,
        ),
        (
            "http POST external webhook",
            "http POST https://hooks.example.com/trigger env=prod",
            true,
        ),
        (
            "wget --post-data external CD trigger",
            r#"wget --post-data='{"ok":true}' https://cd.internal.example/trigger"#,
            true,
        ),
        (
            "curl POST loopback 127.0.0.1 test server (non-release)",
            "curl -X POST http://127.0.0.1:8080/api/test -d '{}'",
            false,
        ),
        (
            "curl POST loopback localhost test server (non-release)",
            "curl -X POST http://localhost:3000/api/test -d '{}'",
            false,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  http_step:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["http_step"].is_release_or_deploy, expected_release,
            "Round-32 Standards P1-1/P1-2 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-32 Standards P1-1/P1-2 ({label}): MUST emit ZERO proposed_edits"
            );
        }
    }

    // 2. Spec P1-3: Preserve verbatim whitespace on Docker `--build-context` values!
    let wf_bc_pad = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: docker buildx build --build-context 'assets=./dist ' .\n",
    )
    .unwrap();
    let p_bc_pad = run_plan_multi(
        vec![wf_bc_pad],
        &simple_toml(
            "docker buildx build --build-context assets=./dist .",
            r#""docker""#,
        ),
        false,
    );
    assert_eq!(
        p_bc_pad.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-32 Spec P1-3: --build-context 'assets=./dist ' MUST NOT match 'assets=./dist'"
    );

    // 3. Spec P1-4: Restrict `is_known_non_dir_deleting` strictly to pure installs & read-only
    //    assertions — `npx -c 'mv ../dist ../old'` and `npm run clean` MUST NOT prove `dist`/`web`
    //    still exists for a subsequent prebaked `playwright install`!
    for (label, step_cmd, cand_cmd) in [
        (
            "npx -c 'mv ../dist ../old'",
            "npx -c 'mv ../dist ../old'",
            "cd dist && npx -c 'mv ../dist ../old'",
        ),
        (
            "npm run clean",
            "npm run clean",
            "cd dist && npm run clean",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  web:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - working-directory: dist\n        run: {step_cmd}\n      - working-directory: dist\n        run: npx playwright install --with-deps chromium\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        let p = run_plan_multi(
            vec![wf],
            &simple_toml(cand_cmd, r#""playwright-chromium""#),
            false,
        );
        assert_eq!(
            p.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-32 Spec P1-4 ({label}): arbitrary runner MUST NOT satisfy adjacent_proven_cwd, got: {:?}",
            p.coverage_entries[0]
        );
    }

    // 4. Spec P1-5, P1-6, & P1-7:
    //    - `deno run --allow-net ./scripts/deploy.ts` & `bun run ./scripts/deploy.ts` MUST retain;
    //    - `npm -- publish`, `npm -- run deploy`, `npm run -- deploy` MUST retain, while
    //      `npm run test -- deploy` stays non-release;
    //    - `until npm publish; do sleep 10; done` & `while ! npm publish; do sleep 10; done` MUST retain!
    for (label, cmd, expected_release) in [
        (
            "deno run --allow-net ./scripts/deploy.ts",
            "deno run --allow-net ./scripts/deploy.ts",
            true,
        ),
        (
            "bun run ./scripts/deploy.ts",
            "bun run ./scripts/deploy.ts",
            true,
        ),
        ("npm -- publish", "npm -- publish", true),
        ("npm -- run deploy", "npm -- run deploy", true),
        ("npm run -- deploy", "npm run -- deploy", true),
        ("npm run test -- deploy (trailing arg)", "npm run test -- deploy", false),
        (
            "until npm publish; do sleep 10; done",
            "until npm publish; do sleep 10; done",
            true,
        ),
        (
            "while ! npm publish; do sleep 10; done",
            "while ! npm publish; do sleep 10; done",
            true,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  ship:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["ship"].is_release_or_deploy, expected_release,
            "Round-32 Spec P1-5/P1-6/P1-7 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-32 Spec P1-5/P1-6/P1-7 ({label}): MUST emit ZERO proposed_edits"
            );
        }
    }
}

#[test]
fn codex_r33_p1_1_to_p1_6_and_p2_2_p2_3_regression_suite() {
    let simple_toml = |cmd: &str, req: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
arch = "arm64"
requires = [{req}]
timeout_minutes = 15
[[check_groups]]
name = "ci"
os = "linux"
arch = "arm64"
requires = [{req}]
checks = [{{ name = "c1", tier = "hermetic", cmd = {cmd:?} }}]
"#
        )
    };
    let run_plan_multi = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                          toml_str: &str,
                          include_edits: bool| {
        let cfg: RepoConfig = toml::from_str(toml_str).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".into()),
        })
        .unwrap()
    };

    // 1. Standards P1-1, P1-2, P1-3, & P2-2:
    //    - `cat body.json |\n  http https://hooks.example.com/trigger` preserves piped stdin across `|\n`!
    //    - `cat body.json | sh -c 'http https://hooks.example.com/trigger'` propagates `inherited_stdin`!
    //    - `https://127.ops.example.com/trigger` is external (NOT misclassified as `127.` loopback)!
    //    - `http "$METHOD" https://hooks.example.com/trigger` retains as dynamic HTTPie method!
    //    - `curl --variable mode=test --expand-data 'mode={{mode}}' http://localhost:3000/test` stays non-release!
    for (label, cmd, expected_release) in [
        (
            "multiline pipe cat body.json |\\n  http external",
            "cat body.json |\n  http https://hooks.example.com/trigger",
            true,
        ),
        (
            "piped stdin through sh -c to http",
            "cat body.json | sh -c 'http https://hooks.example.com/trigger'",
            true,
        ),
        (
            "DNS name starting with 127. (127.ops.example.com)",
            "curl -X POST https://127.ops.example.com/trigger -d '{}'",
            true,
        ),
        (
            "dynamic HTTPie method $METHOD",
            r#"http "$METHOD" https://hooks.example.com/trigger"#,
            true,
        ),
        (
            "dynamic HTTPie method $METHOD with $URL",
            r#"http "$METHOD" "$URL""#,
            true,
        ),
        (
            "HTTPie --ignore-stdin GET with literal URL and Authorization:Bearer (read-only)",
            r#"http --ignore-stdin https://api.example.com/status "Authorization:Bearer""#,
            false,
        ),
        (
            "curl --variable on literal loopback localhost (non-release)",
            "curl --variable mode=test --expand-data 'mode={{mode}}' http://localhost:3000/test",
            false,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  http_step:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          {}\n",
            cmd.replace('\n', "\n          ")
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["http_step"].is_release_or_deploy, expected_release,
            "Round-33 Standards P1-1/P1-2/P1-3/P2-2 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-33 Standards P1-1/P1-2/P1-3 ({label}): MUST emit ZERO proposed_edits"
            );
        }
    }

    // 2. Spec P1-4 & P1-5:
    //    - `npm run --tag latest -- deploy` -> retain!
    //    - `npm --fetch-retries 3 -- exec wrangler deploy` -> retain!
    //    - `npm run test -- deploy` -> non-release!
    //    - `npm run --silent test -- deploy` -> non-release!
    //    - `bun x vercel --prod` -> retain!
    //    - `deno run --env-file ./scripts/deploy.ts` -> retain!
    for (label, cmd, expected_release) in [
        (
            "npm run --tag latest -- deploy",
            "npm run --tag latest -- deploy",
            true,
        ),
        (
            "npm --fetch-retries 3 -- exec wrangler deploy",
            "npm --fetch-retries 3 -- exec wrangler deploy",
            true,
        ),
        (
            "npm run test -- deploy (non-release)",
            "npm run test -- deploy",
            false,
        ),
        (
            "npm run --silent test -- deploy (non-release)",
            "npm run --silent test -- deploy",
            false,
        ),
        ("bun x vercel --prod", "bun x vercel --prod", true),
        (
            "deno run --env-file ./scripts/deploy.ts",
            "deno run --env-file ./scripts/deploy.ts",
            true,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  ship:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["ship"].is_release_or_deploy, expected_release,
            "Round-33 Spec P1-4/P1-5 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-33 Spec P1-4/P1-5 ({label}): MUST emit ZERO proposed_edits"
            );
        }
    }

    // 3. Spec P2-3: Structured JSON encoding for Docker build signatures prevents `|` delimiter
    //    injection (`docker buildx build 'app|file=Dockerfile'` MUST NOT match
    //    `docker buildx build -f Dockerfile app`) while preserving `docker/build-push-action` parity!
    let wf_pipe_ctx = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: docker buildx build 'app|file=Dockerfile'\n",
    )
    .unwrap();
    let p_pipe_ctx = run_plan_multi(
        vec![wf_pipe_ctx],
        &simple_toml("docker buildx build -f Dockerfile app", r#""docker-build""#),
        false,
    );
    assert_eq!(
        p_pipe_ctx.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-33 Spec P2-3: `docker buildx build 'app|file=Dockerfile'` MUST NOT collide with `docker buildx build -f Dockerfile app`"
    );

    let wf_action_parity = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          context: .\n          file: Dockerfile\n          load: true\n          tags: app:ci\n",
    )
    .unwrap();
    let p_action_parity = run_plan_multi(
        vec![wf_action_parity],
        &simple_toml("docker buildx build -f Dockerfile --load -t app:ci .", r#""docker-build""#),
        false,
    );
    assert_eq!(
        p_action_parity.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-33 Spec P2-3: docker/build-push-action <-> shell docker buildx build parity MUST remain intact"
    );
}

#[test]
fn codex_r34_p1_1_to_p1_7_and_p2_1_p2_3_regression_suite() {
    let simple_toml = |cmd: &str, req: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
arch = "arm64"
requires = [{req}]
timeout_minutes = 15
[[check_groups]]
name = "ci"
os = "linux"
arch = "arm64"
requires = [{req}]
checks = [{{ name = "c1", tier = "hermetic", cmd = {cmd:?} }}]
"#
        )
    };
    let run_plan_multi = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                          toml_str: &str,
                          include_edits: bool| {
        let cfg: RepoConfig = toml::from_str(toml_str).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".into()),
        })
        .unwrap()
    };

    // 1. Standards P1-1, P1-2, & P2-1:
    //    - Piped stdin into `(` subshell and `$(...)` inside `sh -c` MUST retain;
    //    - `https "$METHOD" hooks.example.com/trigger` (scheme-less URL) MUST retain;
    //    - `http --ignore-stdin "$URL" "Referer:https://example.com"` (header, NOT URL!) stays non-release!
    for (label, cmd, expected_release) in [
        (
            "piped stdin into subshell (http ...)",
            "cat body.json | (http https://hooks.example.com/trigger)",
            true,
        ),
        (
            "piped stdin into sh -c command substitution",
            r#"cat body.json | sh -c 'echo "$(http https://hooks.example.com/trigger)"'"#,
            true,
        ),
        (
            "dynamic HTTPie method with scheme-less URL",
            r#"https "$METHOD" hooks.example.com/trigger"#,
            true,
        ),
        (
            "HTTPie GET with Referer:https://example.com header (read-only)",
            r#"http --ignore-stdin https://api.example.com/status "Referer:https://example.com""#,
            false,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  http_step:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["http_step"].is_release_or_deploy, expected_release,
            "Round-34 Standards P1-1/P1-2/P2-1 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-34 Standards P1-1/P1-2 ({label}): MUST emit ZERO proposed_edits"
            );
        }
    }

    // 2. Spec P1-3, P1-4, & P1-5:
    for (label, cmd, expected_release) in [
        (
            "npm run --if-present true -- deploy",
            "npm run --if-present true -- deploy",
            true,
        ),
        (
            "npm --force false -- exec wrangler deploy",
            "npm --force false -- exec wrangler deploy",
            true,
        ),
        ("npm x -- wrangler deploy", "npm x -- wrangler deploy", true),
        (
            "npm exec --registry https://registry.npmjs.org -- wrangler deploy",
            "npm exec --registry https://registry.npmjs.org -- wrangler deploy",
            true,
        ),
        (
            "npm exec --unknown-opt val -- wrangler deploy",
            "npm exec --unknown-opt val -- wrangler deploy",
            true,
        ),
        ("npx jest -- deploy (non-release)", "npx jest -- deploy", false),
        (
            "deno run --inspect ./scripts/deploy.ts",
            "deno run --inspect ./scripts/deploy.ts",
            true,
        ),
        (
            "deno run -A npm:wrangler deploy",
            "deno run -A npm:wrangler deploy",
            true,
        ),
        (
            "deno run -A npm:firebase-tools@13 deploy",
            "deno run -A npm:firebase-tools@13 deploy",
            true,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  ship:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["ship"].is_release_or_deploy, expected_release,
            "Round-34 Spec P1-3/P1-4/P1-5 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-34 Spec P1-3/P1-4/P1-5 ({label}): MUST emit ZERO proposed_edits"
            );
        }
    }

    // 3. Spec P1-7: Preserve Docker `extra_flags` order verbatim (`--call=check --call=build` !=
    //    `--call=build --call=check`)!
    let wf_docker_order = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: docker buildx build --call=check --call=build .\n",
    )
    .unwrap();
    let p_docker_order = run_plan_multi(
        vec![wf_docker_order],
        &simple_toml(
            "docker buildx build --call=build --call=check .",
            r#""docker-build""#,
        ),
        false,
    );
    assert_eq!(
        p_docker_order.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-34 Spec P1-7: Docker extra_flags order MUST be preserved (`--call=check --call=build` != `--call=build --call=check`)"
    );

    // 4. Spec P2-3: Structured JSON encoding for `xcodebuild` prevents `|` delimiter injection!
    let wf_xcode_pipe = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  ios:\n    runs-on: macos-15\n    steps:\n      - uses: actions/checkout@v4\n      - run: xcodebuild -scheme 'App|result_bundle=tests.xcresult' test\n",
    )
    .unwrap();
    let p_xcode_pipe = run_plan_multi(
        vec![wf_xcode_pipe],
        r#"version = 2
[runner]
os = "macos"
arch = "arm64"
requires = ["xcode"]
timeout_minutes = 15
[[check_groups]]
name = "ios"
os = "macos"
arch = "arm64"
requires = ["xcode"]
checks = [{ name = "c1", tier = "hermetic", cmd = "xcodebuild -scheme App -resultBundlePath tests.xcresult test" }]
"#,
        false,
    );
    assert_eq!(
        p_xcode_pipe.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-34 Spec P2-3: xcodebuild -scheme 'App|result_bundle=tests.xcresult' MUST NOT collide with -scheme App -resultBundlePath tests.xcresult"
    );
}

#[test]
fn codex_r35_p1_1_to_p1_7_and_p2_1_p2_3_p2_4_regression_suite() {
    let simple_toml = |cmd: &str, req: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
arch = "arm64"
requires = [{req}]
timeout_minutes = 15
[[check_groups]]
name = "ci"
os = "linux"
arch = "arm64"
requires = [{req}]
checks = [{{ name = "c1", tier = "hermetic", cmd = {cmd:?} }}]
"#
        )
    };
    let run_plan_multi = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                          toml_str: &str,
                          include_edits: bool| {
        let cfg: RepoConfig = toml::from_str(toml_str).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    // 1. Standards P1-1, P1-2, P1-3 & P2-1: Strict fail-closed read-only HTTPie allowlist!
    for (label, cmd, expected_release) in [
        (
            "compound subshell piped stdin into http",
            "cat body.json | (echo sending; http https://hooks.example.com/trigger)",
            true,
        ),
        (
            "command substitution under pipe into http",
            r#"cat body.json | echo "$(http https://hooks.example.com/trigger)""#,
            true,
        ),
        (
            "https dynamic $METHOD with scheme-less host:port webhook:8443",
            r#"https "$METHOD" webhook:8443"#,
            true,
        ),
        (
            "http dynamic $METHOD with URL containing base64 == query param",
            r#"http "$METHOD" 'https://hooks.example.com/trigger?ref=YQ=='"#,
            true,
        ),
        (
            "http --form multipart file upload manifest@bundle.json",
            "http --form https://hooks.example.com/upload manifest@bundle.json",
            true,
        ),
        (
            "http without explicit GET or --ignore-stdin fails closed",
            "http https://hooks.example.com/trigger",
            true,
        ),
        (
            "http --ignore-stdin with dotted RFC 7230 header X.Trace:abc (read-only)",
            r#"http --ignore-stdin https://api.example.com/status 'X.Trace:abc'"#,
            false,
        ),
        (
            "http --ignore-stdin with Referer:https://example.com header (read-only)",
            r#"http --ignore-stdin https://api.example.com/status "Referer:https://example.com""#,
            false,
        ),
        (
            "http --ignore-stdin with query param page==1 (read-only)",
            r#"http --ignore-stdin https://api.example.com/status page==1"#,
            false,
        ),
        (
            "http explicit GET with dotted header and query param (read-only)",
            r#"http GET https://api.example.com/status X.Trace:abc page==1"#,
            false,
        ),
        (
            "http --form against literal loopback localhost (non-release)",
            "http --form http://127.0.0.1:8080/upload manifest@bundle.json",
            false,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  http_step:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["http_step"].is_release_or_deploy, expected_release,
            "Round-35 Standards P1-1..P1-3/P2-1 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-35 Standards P1-1..P1-3 ({label}): MUST retain entire workflow with ZERO proposed_edits"
            );
        }
    }

    // 2. Spec P1-4, P1-5 & P2-4: npm prefix aliases (`pub`/`publ`/`exe`), unknown/boolean exec
    //    flags before wrapped deploy CLIs, and `--color`/`--no-color` boolean flag!
    for (label, cmd, expected_release) in [
        ("npm pub", "npm pub", true),
        ("npm publ", "npm publ --access public", true),
        ("npm exe -- wrangler deploy", "npm exe -- wrangler deploy", true),
        ("npm rum deploy", "npm rum deploy", true),
        ("npm x --yes true wrangler deploy", "npm x --yes true wrangler deploy", true),
        (
            "npm exec --fetch-retries 3 wrangler deploy",
            "npm exec --fetch-retries 3 wrangler deploy",
            true,
        ),
        (
            "npm exec --fetch-retries 3 -c 'wrangler deploy'",
            "npm exec --fetch-retries 3 -c 'wrangler deploy'",
            true,
        ),
        (
            "npm run --color test -- deploy (non-release!)",
            "npm run --color test -- deploy",
            false,
        ),
        (
            "npm run --no-color test -- publish (non-release!)",
            "npm run --no-color test -- publish",
            false,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  pkg:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["pkg"].is_release_or_deploy, expected_release,
            "Round-35 Spec P1-4/P1-5/P2-4 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-35 Spec P1-4/P1-5 ({label}): MUST emit ZERO proposed_edits"
            );
        }
    }

    // 3. Spec P1-6: Deferred non-root `working-directory` setup step requires candidate directory
    //    re-entry (`cd web && mv ../web ../old && test -d .` MUST FAIL CLOSED as Blocked, whereas
    //    re-entering `web` via `cd .. && cd web && test -d .` or a separate check migrates!).
    let wf_cwd_reentry = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  e2e:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - working-directory: web
        run: mv ../web ../old
      - working-directory: web
        run: npx playwright install --with-deps chromium
      - working-directory: web
        run: test -d .
"#,
    )
    .unwrap();
    let p_no_reentry = run_plan_multi(
        vec![wf_cwd_reentry.clone()],
        &simple_toml(
            "cd web && mv ../web ../old && test -d .",
            r#""node22", "playwright-chromium""#,
        ),
        false,
    );
    assert_eq!(
        p_no_reentry.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-35 Spec P1-6: single-shell `cd web && mv ../web ../old && test -d .` without re-entering `web` MUST fail closed as Blocked"
    );
    assert!(
        p_no_reentry.coverage_entries[0]
            .blocking_reason
            .as_deref()
            .unwrap_or("")
            .contains("does not cover all verification responsibilities"),
        "expected responsibility mismatch blocking reason, got: {:?}",
        p_no_reentry.coverage_entries[0].blocking_reason
    );
    let p_fake_cd_dot = run_plan_multi(
        vec![wf_cwd_reentry.clone()],
        &simple_toml(
            "cd web && mv ../web ../old && cd . && test -d .",
            r#""node22", "playwright-chromium""#,
        ),
        false,
    );
    assert_eq!(
        p_fake_cd_dot.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-35 Spec P1-6: `cd .` does NOT re-resolve `web` from workspace root and MUST stay Blocked"
    );
    assert!(
        p_fake_cd_dot.coverage_entries[0]
            .blocking_reason
            .as_deref()
            .unwrap_or("")
            .contains("does not cover all verification responsibilities"),
        "expected responsibility mismatch blocking reason, got: {:?}",
        p_fake_cd_dot.coverage_entries[0].blocking_reason
    );
    let p_real_reentry = run_plan_multi(
        vec![wf_cwd_reentry],
        &simple_toml(
            "cd web && mv ../web ../old && cd .. && cd web && test -d .",
            r#""node22", "playwright-chromium""#,
        ),
        false,
    );
    assert_eq!(
        p_real_reentry.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-35 Spec P1-6: explicit leave-and-reenter `cd .. && cd web && test -d .` proves directory re-entry and migrates, got: {:?}",
        p_real_reentry.coverage_entries[0]
    );

    // 4. Spec P1-7: Preserve `CODE_SIGNING_*` build settings in `xcodebuild`!
    let wf_xcode_signed = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  ios:\n    runs-on: macos-15\n    steps:\n      - uses: actions/checkout@v4\n      - run: xcodebuild -scheme App CODE_SIGNING_REQUIRED=YES CODE_SIGNING_ALLOWED=YES build\n",
    )
    .unwrap();
    let p_xcode_unsigned = run_plan_multi(
        vec![wf_xcode_signed],
        r#"version = 2
[runner]
os = "macos"
arch = "arm64"
requires = ["xcode"]
timeout_minutes = 15
[[check_groups]]
name = "ios"
os = "macos"
arch = "arm64"
requires = ["xcode"]
checks = [{ name = "c1", tier = "hermetic", cmd = "xcodebuild -scheme App CODE_SIGNING_REQUIRED=NO CODE_SIGNING_ALLOWED=NO build" }]
"#,
        false,
    );
    assert_eq!(
        p_xcode_unsigned.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-35 Spec P1-7: signed `CODE_SIGNING_REQUIRED=YES CODE_SIGNING_ALLOWED=YES` MUST NOT match unsigned `CODE_SIGNING_REQUIRED=NO CODE_SIGNING_ALLOWED=NO`"
    );

    // 5. Spec P2-3: Boolean Docker build flags (`--quiet`) MUST NOT consume following positional context!
    let wf_docker_quiet = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: docker buildx build --quiet true --target verify\n",
    )
    .unwrap();
    let p_docker_quiet_eq = run_plan_multi(
        vec![wf_docker_quiet],
        &simple_toml(
            "docker buildx build --quiet=true --target verify .",
            r#""docker-build""#,
        ),
        false,
    );
    assert_eq!(
        p_docker_quiet_eq.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-35 Spec P2-3: `docker buildx build --quiet true --target verify` (context `true`) MUST NOT collide with `--quiet=true --target verify .` (context `.`)"
    );
}

#[test]
fn codex_r36_p1_1_to_p1_8_and_p2_2_p2_3_regression_suite() {
    let simple_toml = |cmd: &str, req: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
arch = "arm64"
requires = [{req}]
timeout_minutes = 15
[[check_groups]]
name = "ci"
os = "linux"
arch = "arm64"
requires = [{req}]
checks = [{{ name = "c1", tier = "hermetic", cmd = {cmd:?} }}]
"#
        )
    };
    let run_plan_multi = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                          toml_str: &str,
                          include_edits: bool| {
        let cfg: RepoConfig = toml::from_str(toml_str).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    // 1. Standards P1-1, P1-2, P2-2: HTTPie value-taking short cluster stop (`-oINFO`), `xhs`/
    //    `xhttps` aliases, and numeric RFC 7230 headers (`X-Retry:3`) after confirmed URL!
    for (label, cmd, expected_release) in [
        (
            "http -oINFO MUST NOT parse I as -I (--ignore-stdin)",
            "http -oINFO https://hooks.example.com/trigger",
            true,
        ),
        (
            "http -vI IS verbose + --ignore-stdin (read-only)",
            "http -vI https://api.example.com/status",
            false,
        ),
        (
            "xhs POST external webhook",
            "xhs POST https://hooks.example.com/trigger env=prod",
            true,
        ),
        (
            "xhttps POST external webhook",
            "xhttps POST https://hooks.example.com/trigger env=prod",
            true,
        ),
        (
            "xhs --ignore-stdin read-only GET",
            "xhs --ignore-stdin https://api.example.com/status X-Retry:3",
            false,
        ),
        (
            "http --ignore-stdin with numeric RFC 7230 header X-Retry:3 after confirmed URL",
            "http --ignore-stdin https://api.example.com/status X-Retry:3",
            false,
        ),
        (
            "http GET with numeric RFC 7230 header X-Retry:3",
            "http GET https://api.example.com/status X-Retry:3",
            false,
        ),
        (
            "https --ignore-stdin $METHOD webhook:8443 MUST still retain (URL unconfirmed)",
            r#"https --ignore-stdin "$METHOD" webhook:8443"#,
            true,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  http_step:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["http_step"].is_release_or_deploy, expected_release,
            "Round-36 Standards P1-1/P1-2/P2-2 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-36 Standards P1-1/P1-2 ({label}): MUST emit ZERO proposed_edits"
            );
        }
    }

    // 2. Spec P1-3, P1-4, P1-5: Strict fail-closed `npm` safe-subcommand allowlist + full-argv
    //    `--call`/`-c` scan!
    for (label, cmd, expected_release) in [
        (
            "npm --call='wrangler deploy' exec (pre-subcommand --call)",
            "npm --call='wrangler deploy' exec",
            true,
        ),
        (
            "npm -c 'wrangler deploy' exec (pre-subcommand -c)",
            "npm -c 'wrangler deploy' exec",
            true,
        ),
        ("npm pu (short prefix alias for publish)", "npm pu", true),
        ("npm unpublish", "npm unpublish pkg@1.0.0", true),
        ("npm dist-tag add", "npm dist-tag add pkg@1.0.0 latest", true),
        ("npm deprecate", "npm deprecate pkg@1.0.0 old", true),
        ("npm access public", "npm access public", true),
        ("npm token create", "npm token create", true),
        ("npm version patch", "npm version patch", true),
        (
            "npm --unknown-flag val ci (unknown bare flag fails closed)",
            "npm --unknown-flag val ci",
            true,
        ),
        ("npm ci (safe allowlist)", "npm ci", false),
        ("npm test (safe allowlist)", "npm test", false),
        (
            "npm run --color test -- deploy (safe script)",
            "npm run --color test -- deploy",
            false,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  pkg:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["pkg"].is_release_or_deploy, expected_release,
            "Round-36 Spec P1-3/P1-4/P1-5 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-36 Spec P1-3/P1-4/P1-5 ({label}): MUST emit ZERO proposed_edits"
            );
        }
    }

    // 3. Spec P1-6 & P1-7: `docker buildx` global flags, non-read-only buildx subcommands, and
    //    Go `strconv.ParseBool` fail-closed `push=` parsing in shell + action outputs!
    for (label, cmd, expected_release) in [
        (
            "docker buildx --debug imagetools create",
            "docker buildx --debug imagetools create -t org/app:latest org/app:amd64",
            true,
        ),
        (
            "docker buildx --builder myb imagetools create",
            "docker buildx --builder myb imagetools create -t org/app:latest org/app:amd64",
            true,
        ),
        ("docker buildx bake --push", "docker buildx bake --push", true),
        ("docker buildx bake", "docker buildx bake", true),
        (
            "docker buildx --debug imagetools inspect (read-only)",
            "docker buildx --debug imagetools inspect org/app:latest",
            false,
        ),
        (
            "docker buildx --debug build --load (local build)",
            "docker buildx --debug build --load -t app:ci .",
            false,
        ),
        (
            "docker buildx build --output type=image,push=1",
            "docker buildx build --output type=image,push=1 .",
            true,
        ),
        (
            "docker buildx build --output type=image,push=t",
            "docker buildx build --output type=image,push=t .",
            true,
        ),
        (
            "docker buildx build --output type=image,push=T",
            "docker buildx build --output type=image,push=T .",
            true,
        ),
        (
            "docker buildx build --push=1",
            "docker buildx build --push=1 -t org/app:latest .",
            true,
        ),
        (
            "docker buildx build --cache-to type=inline,push=1",
            "docker buildx build --cache-to type=inline,push=1 .",
            true,
        ),
        (
            "docker buildx build --output type=local,dest=./out,push=0 (non-push)",
            "docker buildx build --output type=local,dest=./out,push=0 .",
            false,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["img"].is_release_or_deploy, expected_release,
            "Round-36 Spec P1-6/P1-7 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-36 Spec P1-6/P1-7 ({label}): MUST emit ZERO proposed_edits"
            );
        }
    }
    for (label, output_val) in [("push=1", "type=image,push=1"), ("push=t", "type=image,push=t")] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          outputs: {output_val}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["img"].is_release_or_deploy,
            "Round-36 Spec P1-7: docker/build-push-action outputs `{label}` MUST set is_release_or_deploy=true"
        );
    }

    // 4. Spec P1-8: Enforce `requires_cwd_reentry = true` at EVERY non-root workflow-step boundary
    //    (even WITHOUT any intervening `PrebakedSetupIgnored` step!).
    let wf_two_web_steps = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  web:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - working-directory: web
        run: mv ../web ../old
      - working-directory: web
        run: test -d .
"#,
    )
    .unwrap();
    let p_single_shell = run_plan_multi(
        vec![wf_two_web_steps.clone()],
        &simple_toml("cd web && mv ../web ../old && test -d .", r#""rust""#),
        false,
    );
    assert_eq!(
        p_single_shell.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-36 Spec P1-8: single-shell `cd web && mv ../web ../old && test -d .` MUST NOT satisfy two separate `working-directory: web` steps"
    );
    let p_reentered = run_plan_multi(
        vec![wf_two_web_steps],
        &simple_toml(
            "cd web && mv ../web ../old && cd .. && cd web && test -d .",
            r#""rust""#,
        ),
        false,
    );
    assert_eq!(
        p_reentered.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-36 Spec P1-8: explicit re-entry `cd .. && cd web && test -d .` migrates cleanly, got: {:?}",
        p_reentered.coverage_entries[0]
    );

    // 5. Spec P2-3: Unknown bare Docker build flags MUST fail closed as `Unsupported` (`Blocked`),
    //    and boolean `--debug` MUST NOT consume the following positional context!
    let wf_unknown_bare = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: docker buildx build --mystery-flag true --target verify .\n",
    )
    .unwrap();
    let p_unknown_bare = run_plan_multi(
        vec![wf_unknown_bare],
        &simple_toml(
            "docker buildx build --mystery-flag true --target verify .",
            r#""docker-build""#,
        ),
        false,
    );
    assert_eq!(
        p_unknown_bare.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-36 Spec P2-3: unrecognized bare Docker build flag `--mystery-flag` MUST fail closed as Unsupported (`Blocked`)"
    );
    let wf_debug_ctx = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: docker buildx build --debug true --target verify\n",
    )
    .unwrap();
    let p_debug_eq = run_plan_multi(
        vec![wf_debug_ctx],
        &simple_toml(
            "docker buildx build --debug=true --target verify .",
            r#""docker-build""#,
        ),
        false,
    );
    assert_eq!(
        p_debug_eq.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-36 Spec P2-3: boolean `--debug` MUST NOT consume following positional context `true`"
    );
}

#[test]
fn codex_r37_p1_1_to_p1_5_and_p2_1_p2_3_regression_suite() {
    let simple_toml = |cmd: &str, req: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
arch = "arm64"
requires = [{req}]
timeout_minutes = 15
[[check_groups]]
name = "ci"
os = "linux"
arch = "arm64"
requires = [{req}]
checks = [{{ name = "c1", tier = "hermetic", cmd = {cmd:?} }}]
"#
        )
    };
    let run_plan_multi = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                          toml_str: &str,
                          include_edits: bool| {
        let cfg: RepoConfig = toml::from_str(toml_str).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    // 1. Standards P1-1, P1-2, & P2-1: HTTPie short-flag arity (`-F` boolean!), fail-closed on
    //    empty positionals, `--no-ignore-stdin` in option order, and literal dotted hostnames!
    for (label, cmd, expected_release) in [
        (
            "cat body.json | http -F https://... (-F is boolean --follow, MUST NOT eat URL)",
            "cat body.json | http -F https://hooks.example.com/trigger",
            true,
        ),
        (
            "http -o out.txt (zero URL positionals MUST fail closed)",
            "http -o out.txt",
            true,
        ),
        ("http --version (pure version query is non-release)", "http --version", false),
        (
            "cat body.json | xhs -I --no-ignore-stdin https://... (--no-ignore-stdin overrides -I)",
            "cat body.json | xhs -I --no-ignore-stdin https://hooks.example.com/trigger",
            true,
        ),
        (
            "xhs --no-ignore-stdin -I https://... (--no-ignore-stdin fails closed under shared HTTPie+xh allowlist)",
            "xhs --no-ignore-stdin -I https://api.example.com/status",
            true,
        ),
        (
            "http --ignore-stdin api.example.com X-Retry:3 (literal dotted host + numeric header)",
            "http --ignore-stdin api.example.com X-Retry:3",
            false,
        ),
        (
            "https --ignore-stdin $METHOD webhook:8443 (dynamic $METHOD still fails closed)",
            r#"https --ignore-stdin "$METHOD" webhook:8443"#,
            true,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  http_step:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["http_step"].is_release_or_deploy, expected_release,
            "Round-37 Standards P1-1/P1-2/P2-1 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-37 Standards P1-1/P1-2 ({label}): MUST emit ZERO proposed_edits"
            );
        }
    }

    // 2. Spec P1-3 & P1-4: `npm` boolean `-p` / `--workspaces-update`, fail-closed when no
    //    subcommand resolves (except pure version/help), and removal of `explore`/`init`/`start`!
    for (label, cmd, expected_release) in [
        ("npm -p publish (-p is boolean --parseable!)", "npm -p publish", true),
        (
            "npm --workspaces-update publish (--workspaces-update is boolean!)",
            "npm --workspaces-update publish",
            true,
        ),
        (
            "npm --prefix /tmp (no subcommand and not pure version/help -> fails closed!)",
            "npm --prefix /tmp",
            true,
        ),
        ("npm -v (pure version query)", "npm -v", false),
        ("npm --version (pure version query)", "npm --version", false),
        (
            "npm explore pkg -- npm publish (removed from safe allowlist!)",
            "npm explore pkg -- npm publish",
            true,
        ),
        ("npm init foo (removed from safe allowlist!)", "npm init foo", true),
        ("npm start (removed from safe allowlist!)", "npm start", true),
        ("npm ci (safe allowlist)", "npm ci", false),
        ("npm test (safe allowlist)", "npm test", false),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  pkg:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["pkg"].is_release_or_deploy, expected_release,
            "Round-37 Spec P1-3/P1-4 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-37 Spec P1-3/P1-4 ({label}): MUST emit ZERO proposed_edits"
            );
        }
    }

    // 3. Spec P1-5: Unified `requires_cwd_reentry` for explicit shell `cd` across workflow steps!
    let wf_two_shell_cd_steps = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  web:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cd web && mv ../web ../old
      - run: cd web && test -d .
"#,
    )
    .unwrap();
    let p_single_shell_cd = run_plan_multi(
        vec![wf_two_shell_cd_steps.clone()],
        &simple_toml("cd web && mv ../web ../old && test -d .", r#""rust""#),
        false,
    );
    assert_eq!(
        p_single_shell_cd.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-37 Spec P1-5: single-shell `cd web && mv ../web ../old && test -d .` MUST NOT satisfy two separate `cd web && ...` steps"
    );
    let p_reentered_cd = run_plan_multi(
        vec![wf_two_shell_cd_steps],
        &simple_toml(
            "cd web && mv ../web ../old && cd .. && cd web && test -d .",
            r#""rust""#,
        ),
        false,
    );
    assert_eq!(
        p_reentered_cd.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-37 Spec P1-5: explicit re-entry `cd .. && cd web && test -d .` migrates cleanly, got: {:?}",
        p_reentered_cd.coverage_entries[0]
    );

    // 4. Spec P2-3: `docker_exporter_spec_may_push` applies EXCLUSIVELY to `-o`/`--output`/
    //    `--cache-to` values — NEVER raw `--build-arg PUSH=true`!
    let wf_build_arg_push = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: docker buildx build --build-arg PUSH=true --load -t app:ci .\n",
    )
    .unwrap();
    assert!(
        !wf_build_arg_push.job_inspections["img"].is_release_or_deploy,
        "Round-37 Spec P2-3: `docker buildx build --build-arg PUSH=true --load` MUST NOT be classified as pushing"
    );
    let p_build_arg_push = run_plan_multi(
        vec![wf_build_arg_push],
        &simple_toml(
            "docker buildx build --build-arg PUSH=true --load -t app:ci .",
            r#""docker-build""#,
        ),
        false,
    );
    assert_eq!(
        p_build_arg_push.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-37 Spec P2-3: local build with `--build-arg PUSH=true` MUST migrate cleanly, got: {:?}",
        p_build_arg_push.coverage_entries[0]
    );
}

#[test]
fn codex_r38_p1_1_to_p1_5_and_p2_2_p2_3_regression_suite() {
    let simple_toml = |cmd: &str, req: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
arch = "arm64"
requires = [{req}]
timeout_minutes = 15
[[check_groups]]
name = "ci"
os = "linux"
arch = "arm64"
requires = [{req}]
checks = [{{ name = "c1", tier = "hermetic", cmd = {cmd:?} }}]
"#
        )
    };
    let run_plan_multi = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                          toml_str: &str,
                          include_edits: bool| {
        let cfg: RepoConfig = toml::from_str(toml_str).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    // 1. Standards P1-1, P2-2, & P2-3: HTTPie `-b` is boolean (`--body`), literal dotted
    //    `host:port` confirms URL for numeric headers, and `--no-ignore-stdin` applies only to `xh`!
    for (label, cmd, expected_release) in [
        (
            "http -I -b POST https://... (-b is boolean --body, MUST NOT swallow POST!)",
            "http -I -b POST https://hooks.example.com/trigger",
            true,
        ),
        (
            "http -I api.example.com:8443 X-Retry:3 (literal dotted host:port + numeric header)",
            "http -I api.example.com:8443 X-Retry:3",
            false,
        ),
        (
            "https -I $METHOD webhook:8443 (dynamic $METHOD still fails closed)",
            r#"https -I "$METHOD" webhook:8443"#,
            true,
        ),
        (
            "http -I --no-ignore-stdin fails closed (http/https may invoke xh; --no-ignore-stdin rejected!)",
            "cat body.json | http -I --no-ignore-stdin https://api.example.com/status",
            true,
        ),
        (
            "xhs -I --no-ignore-stdin resets ignore-stdin in option order (xh semantics)",
            "cat body.json | xhs -I --no-ignore-stdin https://hooks.example.com/trigger",
            true,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  http_step:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["http_step"].is_release_or_deploy, expected_release,
            "Round-38 Standards P1-1/P2-2/P2-3 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-38 Standards P1-1 ({label}): MUST emit ZERO proposed_edits"
            );
        }
    }

    // 2. Spec P1-2, P1-3, & P1-4: `npm exec -p semantic-release`, clustered Docker `-qo`, and
    //    external `--cache-to` / `with.cache-to` (`org/app:cache`, `type=gha`, `type=s3`)!
    for (label, cmd, expected_release) in [
        (
            "npm exec -p semantic-release (-p is boolean --parseable in npm exec!)",
            "npm exec -p semantic-release",
            true,
        ),
        (
            "npx -p typescript tsc --noEmit (-p IS --package in standalone npx)",
            "npx -p typescript tsc --noEmit",
            false,
        ),
        (
            "docker buildx build -qo type=registry,name=org/app:ci . (clustered -qo)",
            "docker buildx build -qo type=registry,name=org/app:ci .",
            true,
        ),
        (
            "docker buildx build -qo=type=registry . (clustered -qo=)",
            "docker buildx build -qo=type=registry .",
            true,
        ),
        (
            "docker buildx build -qotype=registry . (clustered -qoVALUE)",
            "docker buildx build -qotype=registry .",
            true,
        ),
        (
            "docker buildx build -fDockerfile.output -torg/foo:ci --load . (-f/-t do NOT trigger -o)",
            "docker buildx build -fDockerfile.output -torg/foo:ci --load .",
            false,
        ),
        (
            "docker buildx build --cache-to org/app:cache . (bare registry shorthand)",
            "docker buildx build --cache-to org/app:cache .",
            true,
        ),
        (
            "docker buildx build --cache-to type=azblob,account_url=https://acct.blob.core.windows.net .",
            "docker buildx build --cache-to type=azblob,account_url=https://acct.blob.core.windows.net .",
            true,
        ),
        (
            "docker buildx build --cache-to type=s3,region=us-east-1,bucket=b . (external S3 cache)",
            "docker buildx build --cache-to type=s3,region=us-east-1,bucket=b .",
            true,
        ),
        (
            "docker buildx build --cache-to type=gha,mode=max . (ephemeral CI layer cache)",
            "docker buildx build --cache-to type=gha,mode=max .",
            false,
        ),
        (
            "docker buildx build --cache-to type=local,dest=/tmp/cache . (purely local cache)",
            "docker buildx build --cache-to type=local,dest=/tmp/cache .",
            false,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  step_job:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["step_job"].is_release_or_deploy, expected_release,
            "Round-38 Spec P1-2/P1-3/P1-4 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-38 Spec P1-2/P1-3/P1-4 ({label}): MUST emit ZERO proposed_edits"
            );
        }
    }
    for (label, cache_to_val, expected_release) in [
        ("bare registry shorthand", "org/app:cache", true),
        ("type=s3", "type=s3,region=us-east-1,bucket=b", true),
        ("type=gha", "type=gha,mode=max", false),
        ("type=local", "type=local,dest=/tmp/cache", false),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          cache-to: {cache_to_val}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["img"].is_release_or_deploy, expected_release,
            "Round-38 Spec P1-4: docker/build-push-action with.cache-to `{label}` expected is_release_or_deploy={expected_release}"
        );
    }
    // Responsibility extraction preserves `--cache-to` in `extra_flags`!
    let wf_cache_local = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: docker buildx build --cache-to type=local,dest=/tmp/cache .\n",
    )
    .unwrap();
    let p_missing_cache = run_plan_multi(
        vec![wf_cache_local],
        &simple_toml("docker buildx build .", r#""docker-build""#),
        false,
    );
    assert_eq!(
        p_missing_cache.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-38 Spec P1-4: `--cache-to` MUST be preserved in Docker build responsibility signature"
    );

    // 3. Spec P1-5: `cd ../web` (same normalized cwd `"web"`, real FS traversal!) sets
    //    `requires_cwd_reentry = true` AND `reentered_cwd_before_cmd = true`, whereas `cd .` and
    //    `cd ./` do NOT!
    let wf_cd_parent_reenter = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  web:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cd web && mv ../web ../old && cd ../web && test -d .\n",
    )
    .unwrap();
    for (label, cand_cmd, expected_disp) in [
        (
            "no re-entry",
            "cd web && mv ../web ../old && test -d .",
            CiDisposition::Blocked,
        ),
        (
            "cd . does not re-enter FS",
            "cd web && mv ../web ../old && cd . && test -d .",
            CiDisposition::Blocked,
        ),
        (
            "cd ./ does not re-enter FS",
            "cd web && mv ../web ../old && cd ./ && test -d .",
            CiDisposition::Blocked,
        ),
        (
            "matching cd ../web re-enters FS",
            "cd web && mv ../web ../old && cd ../web && test -d .",
            CiDisposition::Migrated,
        ),
    ] {
        let p = run_plan_multi(
            vec![wf_cd_parent_reenter.clone()],
            &simple_toml(cand_cmd, r#""rust""#),
            false,
        );
        assert_eq!(
            p.coverage_entries[0].disposition, expected_disp,
            "Round-38 Spec P1-5 ({label}): expected {expected_disp:?}, got {:?}",
            p.coverage_entries[0]
        );
    }
}

#[test]
fn codex_r39_p1_1_to_p1_8_and_p2_2_regression_suite() {
    let simple_toml = |cmd: &str, req: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
arch = "arm64"
requires = [{req}]
timeout_minutes = 15
[[check_groups]]
name = "ci"
os = "linux"
arch = "arm64"
requires = [{req}]
checks = [{{ name = "c1", tier = "hermetic", cmd = {cmd:?} }}]
"#
        )
    };
    let run_plan_multi = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                          toml_str: &str,
                          include_edits: bool| {
        let cfg: RepoConfig = toml::from_str(toml_str).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    // 1. Standards P1-1, P1-2, P1-3: HTTPie `://` paste shortcut, embedded query `http://localhost`,
    //    dynamic `$METHOD` / `$PORT` / `` `...` `` expansion, and strict shared HTTPie+`xh` flag allowlist!
    for (label, cmd, expected_release) in [
        (
            "http POST ://hooks.example.com/trigger (HTTPie :// external paste shortcut!)",
            "http POST ://hooks.example.com/trigger",
            true,
        ),
        (
            "https POST hooks.example.com/trigger?origin=http://localhost (query param MUST NOT make loopback!)",
            "https POST 'hooks.example.com/trigger?origin=http://localhost'",
            true,
        ),
        (
            "https -I $METHOD hooks.example.com:$PORT/trigger (dynamic $METHOD / $PORT fails closed!)",
            r#"https -I "$METHOD" "hooks.example.com:$PORT/trigger""#,
            true,
        ),
        (
            "http -I `echo POST` https://hooks.example.com/trigger (backtick expansion fails closed!)",
            "http -I `echo POST` https://hooks.example.com/trigger",
            true,
        ),
        (
            "cat body.json | https -I --no-ignore-stdin hooks.example.com/trigger (https may invoke xh!)",
            "cat body.json | https -I --no-ignore-stdin hooks.example.com/trigger",
            true,
        ),
        (
            "http -I --unknown-flag https://api.example.com/status (unknown flag fails closed!)",
            "http -I --unknown-flag https://api.example.com/status",
            true,
        ),
        (
            "http POST :8080/health (literal :port localhost shorthand stays loopback)",
            "http POST :8080/health",
            false,
        ),
        (
            "http --ignore-stdin https://api.example.com/status X-Retry:3 (shared allowlist read-only)",
            "http --ignore-stdin https://api.example.com/status X-Retry:3",
            false,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  http_step:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["http_step"].is_release_or_deploy, expected_release,
            "Round-39 Standards P1-1/P1-2/P1-3 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-39 Standards P1-1/P1-2/P1-3 ({label}): MUST emit ZERO proposed_edits"
            );
        }
    }

    // 2. Spec P1-4: `docker/build-push-action` forwards non-GHA `cache-to` into
    //    `CanonicalDockerBuildResponsibility.extra_flags`, matching shell `--cache-to` symmetrically!
    let wf_action_cache_to = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  img:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: docker/build-push-action@v6
        with:
          context: .
          cache-to: type=local,dest=out
"#,
    )
    .unwrap();
    let p_action_no_cache_to = run_plan_multi(
        vec![wf_action_cache_to.clone()],
        &simple_toml("docker buildx build .", r#""docker-build""#),
        false,
    );
    assert_eq!(
        p_action_no_cache_to.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-39 Spec P1-4: docker/build-push-action with `cache-to: type=local,dest=out` MUST NOT match plain `docker buildx build .`"
    );
    let p_action_with_cache_to = run_plan_multi(
        vec![wf_action_cache_to],
        &simple_toml(
            "docker buildx build --cache-to type=local,dest=out .",
            r#""docker-build""#,
        ),
        false,
    );
    assert_eq!(
        p_action_with_cache_to.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-39 Spec P1-4: docker/build-push-action with `cache-to: type=local,dest=out` MUST match `docker buildx build --cache-to type=local,dest=out .`, got: {:?}",
        p_action_with_cache_to.coverage_entries[0]
    );

    // 3. Spec P1-5, P1-7, P1-8, & P2-2: Quoted Docker CSV cache-to, implicit `vercel` deploy,
    //    `docker compose publish`, and `npm exec -- eslint scripts/deploy.js`!
    for (label, cmd, expected_release) in [
        (
            "quoted Docker CSV cache-to with comma-embedded type=local inside s3 prefix!",
            r#"docker buildx build --cache-to 'type=s3,region=us-east-1,bucket=app-cache,"prefix=ci,type=local"' ."#,
            true,
        ),
        (
            "unclosed quote in Docker CSV cache-to fails closed!",
            r#"docker buildx build --cache-to 'type=local,"dest=out' ."#,
            true,
        ),
        (
            "npm exec -p -- vercel --yes (implicit vercel deploy!)",
            "npm exec -p -- vercel --yes",
            true,
        ),
        ("bare vercel (implicit deploy!)", "vercel", true),
        ("bare vc --yes (implicit deploy!)", "vc --yes", true),
        ("vercel build (local build allowed)", "vercel build", false),
        ("vercel --version (read-only allowed)", "vercel --version", false),
        ("vercel env ls (read-only allowed)", "vercel env ls", false),
        (
            "docker compose publish -y org/app:ci",
            "docker compose publish -y org/app:ci",
            true,
        ),
        (
            "docker-compose publish org/app:ci",
            "docker-compose publish org/app:ci",
            true,
        ),
        (
            "npm exec -- eslint scripts/deploy.js (explicit `--` stops speculative arg scan!)",
            "npm exec -- eslint scripts/deploy.js",
            false,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  check_job:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["check_job"].is_release_or_deploy, expected_release,
            "Round-39 Spec P1-5/P1-7/P1-8/P2-2 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-39 Spec P1-5/P1-7/P1-8 ({label}): MUST emit ZERO proposed_edits"
            );
        }
    }

    // 4. Spec P1-6: `CDPATH` changes relative `cd` resolution -> fails closed!
    let wf_cdpath = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cd crates/tsf-policy && export CDPATH=../tsf-bin && cd src && test -f ci_migration.rs\n",
    )
    .unwrap();
    let p_cdpath_reorder = run_plan_multi(
        vec![wf_cdpath],
        &simple_toml(
            "cd crates/tsf-policy && cd src && export CDPATH=../tsf-bin && test -f ci_migration.rs",
            r#""rust""#,
        ),
        false,
    );
    assert_eq!(
        p_cdpath_reorder.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-39 Spec P1-6: `export CDPATH=../tsf-bin && cd src` MUST fail closed (`Blocked`) and NEVER match reordered `cd src && export CDPATH=../tsf-bin`"
    );
    // Clearing `CDPATH` via `unset CDPATH` or using explicit `./src` still works cleanly!
    let wf_cdpath_cleared = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: export CDPATH=../tsf-bin && unset CDPATH && cd src && test -f lib.rs\n",
    )
    .unwrap();
    let p_cdpath_cleared = run_plan_multi(
        vec![wf_cdpath_cleared],
        &simple_toml(
            "export CDPATH=../tsf-bin && unset CDPATH && cd src && test -f lib.rs",
            r#""rust""#,
        ),
        false,
    );
    assert_eq!(
        p_cdpath_cleared.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-39 Spec P1-6: `unset CDPATH` before `cd src` migrates cleanly, got: {:?}",
        p_cdpath_cleared.coverage_entries[0]
    );
}

#[test]
fn codex_r40_p1_1_to_p1_7_and_p2_2_regression_suite() {
    let simple_toml = |cmd: &str, req: &str| {
        format!(
            r#"version = 2
[runner]
os = "linux"
arch = "arm64"
requires = [{req}]
timeout_minutes = 15
[[check_groups]]
name = "ci"
os = "linux"
arch = "arm64"
requires = [{req}]
checks = [{{ name = "c1", tier = "hermetic", cmd = {cmd:?} }}]
"#
        )
    };
    let run_plan_multi = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                          toml_str: &str,
                          include_edits: bool| {
        let cfg: RepoConfig = toml::from_str(toml_str).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    // 1. Standards P1-1, P1-2, P1-3: HTTPie unsupported options BEFORE loopback, curl empty
    //    authority `https:///...`, and `curl --config` / `-K` & `wget --config` / `-i` fail closed!
    for (label, cmd, expected_release) in [
        (
            "http --session /tmp/ci.json POST hooks.example.com/trigger (unsupported option rejected BEFORE loopback!)",
            "http --session /tmp/ci.json POST hooks.example.com/trigger",
            true,
        ),
        (
            "http --session-read-only /tmp/ci.json https://api.example.com/status (disallowed option fails closed)",
            "http --session-read-only /tmp/ci.json https://api.example.com/status",
            true,
        ),
        (
            "curl -X POST https:///hooks.example.com/trigger (empty authority MUST NOT be loopback!)",
            "curl -X POST https:///hooks.example.com/trigger",
            true,
        ),
        (
            "curl --config ci-hook.conf (curl config file fails closed!)",
            "curl --config ci-hook.conf",
            true,
        ),
        (
            "curl --config=ci-hook.conf (curl config= fails closed!)",
            "curl --config=ci-hook.conf",
            true,
        ),
        ("curl -K ci-hook.conf (short -K fails closed!)", "curl -K ci-hook.conf", true),
        (
            "curl -fsSK ci-hook.conf (clustered -fsSK fails closed!)",
            "curl -fsSK ci-hook.conf",
            true,
        ),
        (
            "wget --config=ci.wgetrc https://api.example.com (wget config fails closed!)",
            "wget --config=ci.wgetrc https://api.example.com",
            true,
        ),
        ("wget -i urls.txt (wget input file fails closed!)", "wget -i urls.txt", true),
        ("wget -qi urls.txt (clustered wget -qi fails closed!)", "wget -qi urls.txt", true),
        ("http POST :/health (valid HTTPie localhost shorthand)", "http POST :/health", false),
        ("http POST : (bare colon is NOT valid localhost shorthand)", "http POST :", true),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  net_step:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["net_step"].is_release_or_deploy, expected_release,
            "Round-40 Standards P1-1..P1-3 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-40 Standards P1-1..P1-3 ({label}): MUST emit ZERO proposed_edits"
            );
        }
    }

    // 2. Spec P1-4, P1-5, P1-6, P2-2: `docker compose --ansi never publish`, `vercel --project
    //    build --yes`, delimiter-tokenized script names (`npm run deploy-prod`), and known boolean
    //    `npm exec --yes eslint scripts/deploy.js`!
    for (label, cmd, expected_release) in [
        (
            "docker compose --ansi never publish -y org/app:ci",
            "docker compose --ansi never publish -y org/app:ci",
            true,
        ),
        (
            "docker compose --parallel 4 push",
            "docker compose --parallel 4 push",
            true,
        ),
        (
            "docker compose --progress plain build --push",
            "docker compose --progress plain build --push",
            true,
        ),
        (
            "docker compose --unknown-opt val up (unknown bare flag fails closed)",
            "docker compose --unknown-opt val up",
            true,
        ),
        (
            "docker compose --ansi never up -d (local compose up stays non-release)",
            "docker compose --ansi never up -d",
            false,
        ),
        (
            "vercel --project build --yes (--project consumes build; implicit deploy!)",
            "vercel --project build --yes",
            true,
        ),
        (
            "vercel --unknown-flag build (unknown bare flag fails closed!)",
            "vercel --unknown-flag build",
            true,
        ),
        (
            "vercel --cwd web build (known flag + local build stays non-release)",
            "vercel --cwd web build",
            false,
        ),
        ("npm run deploy-prod", "npm run deploy-prod", true),
        ("npm run release-staging", "npm run release-staging", true),
        ("npm run publish_npm", "npm run publish_npm", true),
        ("npm run push-image", "npm run push-image", true),
        ("yarn deploy-prod", "yarn deploy-prod", true),
        ("pnpm release-staging", "pnpm release-staging", true),
        ("npm run test-deploy (test script stays non-release)", "npm run test-deploy", false),
        (
            "npm run check-release (check script stays non-release)",
            "npm run check-release",
            false,
        ),
        (
            "npm exec --yes eslint scripts/deploy.js (known boolean --yes does NOT scan eslint args!)",
            "npm exec --yes eslint scripts/deploy.js",
            false,
        ),
        (
            "npm x --yes true wrangler deploy (explicit boolean true still catches wrangler deploy!)",
            "npm x --yes true wrangler deploy",
            true,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  step_job:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["step_job"].is_release_or_deploy, expected_release,
            "Round-40 Spec P1-4/P1-5/P1-6/P2-2 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-40 Spec P1-4/P1-5/P1-6 ({label}): MUST emit ZERO proposed_edits"
            );
        }
    }

    // 3. Spec P1-7: Docker image `labels` symmetry across `docker/build-push-action` and shell
    //    `docker buildx build --label`, PLUS fail-closed on unmodeled `with.annotations`!
    let wf_action_labels = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  img:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: docker/build-push-action@v6
        with:
          context: .
          labels: org.example.variant=production
"#,
    )
    .unwrap();
    let p_missing_label = run_plan_multi(
        vec![wf_action_labels.clone()],
        &simple_toml("docker buildx build .", r#""docker-build""#),
        false,
    );
    assert_eq!(
        p_missing_label.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-40 Spec P1-7: docker/build-push-action with `labels` MUST NOT match build omitting `--label`"
    );
    let p_wrong_label = run_plan_multi(
        vec![wf_action_labels.clone()],
        &simple_toml(
            "docker buildx build --label org.example.variant=staging .",
            r#""docker-build""#,
        ),
        false,
    );
    assert_eq!(
        p_wrong_label.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-40 Spec P1-7: docker/build-push-action with `labels: org.example.variant=production` MUST NOT match `--label org.example.variant=staging`"
    );
    let p_matching_label = run_plan_multi(
        vec![wf_action_labels],
        &simple_toml(
            "docker buildx build --label org.example.variant=production .",
            r#""docker-build""#,
        ),
        false,
    );
    assert_eq!(
        p_matching_label.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-40 Spec P1-7: matching `--label org.example.variant=production` MUST migrate cleanly, got: {:?}",
        p_matching_label.coverage_entries[0]
    );
    let wf_unmodeled_annotations = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  img:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: docker/build-push-action@v6
        with:
          context: .
          annotations: org.opencontainers.image.title=app
"#,
    )
    .unwrap();
    let p_unmodeled = run_plan_multi(
        vec![wf_unmodeled_annotations],
        &simple_toml("docker buildx build .", r#""docker-build""#),
        false,
    );
    assert_eq!(
        p_unmodeled.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-40 Spec P1-7: unmodeled `docker/build-push-action` `with.annotations` MUST fail closed (`Blocked`)"
    );
}

#[test]
fn codex_r41_p1_1_to_p1_4_p2_1_p2_2_and_defense_in_depth_regressions() {
    let simple_toml = |cmd: &str, caps: &str| {
        format!(
            "version = 2\n[runner]\nos = \"linux\"\nresources = \"standard\"\nrequires = [{caps}]\ntimeout_minutes = 20\n[[check_groups]]\nname = \"g\"\nos = \"linux\"\nresources = \"standard\"\nrequires = [{caps}]\nchecks = [{{ name = \"c\", tier = \"hermetic\", cmd = \"{cmd}\" }}]\n"
        )
    };
    let run_plan_multi = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                          toml_str: &str,
                          include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(toml_str).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    // 1. Standards P1-1, P1-2, P1-3 + Spec P1-1, P1-2, P1-3, P2-1:
    //    - Dynamic `$` args on `curl`/`wget`, `curl --connect-to` / `--resolve` / unknown flags,
    //      `wget --execute=postdata=...` / `-e`, `npm exec -yc='vercel --yes'`,
    //      `docker --host ssh://... compose up -d`, `DOCKER_HOST=... docker compose up -d`,
    //      `docker compose run --rm app npm publish`, `docker run --rm alpine npm publish`,
    //      and `npm run deploy:test` MUST ALL retain (`is_release_or_deploy = true`) with ZERO
    //      `proposed_edits`!
    //    - Safe literal read-only `curl`/`wget`, local `docker compose run --rm app npm test`,
    //      `npm run test-deploy`, `npm run deploy:dry-run`, and
    //      `npm exec --yes --no-audit eslint scripts/deploy.js` stay non-release (`false`)!
    for (label, cmd, expected_release) in [
        (
            "curl dynamic $opt flag (`opt=--data; curl \"$opt\" event=ship ...`)",
            "opt=--data; curl \"$opt\" event=ship https://hooks.example.com/trigger",
            true,
        ),
        (
            "wget dynamic $opt flag (`opt=--post-data=x; wget \"$opt\" ...`)",
            "opt=--post-data=x; wget \"$opt\" https://hooks.example.com/trigger",
            true,
        ),
        (
            "curl --connect-to localhost -> external host override",
            "curl --connect-to localhost:80:hooks.example.com:80 -d event=ship http://localhost/trigger",
            true,
        ),
        (
            "curl --resolve localhost -> external IP override",
            "curl --resolve localhost:80:1.2.3.4 -d event=ship http://localhost/trigger",
            true,
        ),
        (
            "wget --execute=postdata=event=ship",
            "wget --execute=postdata=event=ship https://hooks.example.com/trigger",
            true,
        ),
        (
            "wget -e postdata=event=ship on localhost (unknown/execute flag BEFORE loopback)",
            "wget -e postdata=event=ship http://localhost/trigger",
            true,
        ),
        (
            "wget literal read-only -qO- stays non-release",
            "wget -qO- https://example.org/status",
            false,
        ),
        (
            "npm exec clustered -yc='vercel --yes'",
            "npm exec -yc='vercel --yes'",
            true,
        ),
        (
            "npx clustered -yc='wrangler deploy'",
            "npx -yc='wrangler deploy'",
            true,
        ),
        (
            "npm exec clustered -yc 'vercel --yes'",
            "npm exec -yc 'vercel --yes'",
            true,
        ),
        (
            "npm exec --yes --no-audit eslint scripts/deploy.js (boolean --no-audit stays non-release)",
            "npm exec --yes --no-audit eslint scripts/deploy.js",
            false,
        ),
        (
            "npm exec --yes --no-fund eslint scripts/deploy.js (boolean --no-fund stays non-release)",
            "npm exec --yes --no-fund eslint scripts/deploy.js",
            false,
        ),
        (
            "docker --host ssh://ops@prod.example compose up -d",
            "docker --host ssh://ops@prod.example compose up -d",
            true,
        ),
        (
            "docker -H tcp://prod.example:2376 compose up -d",
            "docker -H tcp://prod.example:2376 compose up -d",
            true,
        ),
        (
            "DOCKER_HOST=ssh://ops@prod.example docker compose up -d",
            "DOCKER_HOST=ssh://ops@prod.example docker compose up -d",
            true,
        ),
        (
            "docker --context prod compose up -d",
            "docker --context prod compose up -d",
            true,
        ),
        (
            "docker compose run --rm app npm publish",
            "docker compose run --rm app npm publish",
            true,
        ),
        (
            "docker compose exec -T app vercel --yes",
            "docker compose exec -T app vercel --yes",
            true,
        ),
        (
            "docker run --rm alpine npm publish",
            "docker run --rm alpine npm publish",
            true,
        ),
        (
            "local docker compose run --rm app npm test stays non-release",
            "docker compose run --rm app npm test",
            false,
        ),
        (
            "npm run deploy:test (leading delivery verb retains even with :test target!)",
            "npm run deploy:test",
            true,
        ),
        (
            "npm run docs:deploy:test (delivery verb before :test retains!)",
            "npm run docs:deploy:test",
            true,
        ),
        (
            "pnpm run release:test (leading release verb retains!)",
            "pnpm run release:test",
            true,
        ),
        (
            "npm run test:deploy-config (leading test verb stays non-release)",
            "npm run test:deploy-config",
            false,
        ),
        (
            "npm run deploy:dry-run (explicit dry-run stays non-release)",
            "npm run deploy:dry-run",
            false,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  delivery:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["delivery"].is_release_or_deploy, expected_release,
            "Round-41 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-41 ({label}): MUST emit ZERO proposed_edits, got: {:?}",
                p.proposed_edits
            );
        }
    }

    // 1b. Spec P1-2: YAML job-level `env: { DOCKER_HOST: ssh://ops@prod.example }` propagates into
    //     `docker compose up -d` release classification!
    let wf_env_docker_host = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  unit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo test
  ship:
    runs-on: ubuntu-latest
    env:
      DOCKER_HOST: ssh://ops@prod.example
    steps:
      - uses: actions/checkout@v4
      - run: docker compose up -d
"#,
    )
    .unwrap();
    assert!(
        wf_env_docker_host.job_inspections["ship"].is_release_or_deploy,
        "Round-41 Spec P1-2: job env DOCKER_HOST=ssh://... + `docker compose up -d` MUST retain"
    );

    // 2. Spec P1-4: `python3 -m pytest` vs bare `pytest` MUST NOT cross-match (different sys.path)!
    let wf_py_mod = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  py:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: python3 -m pytest
"#,
    )
    .unwrap();
    let wf_py_bare = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  py:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: pytest
"#,
    )
    .unwrap();
    assert_eq!(
        run_plan_multi(vec![wf_py_mod.clone()], &simple_toml("pytest", r#""python3""#), false)
            .coverage_entries[0]
            .disposition,
        CiDisposition::Blocked,
        "Round-41 Spec P1-4: bare `pytest` MUST NOT satisfy `python3 -m pytest`"
    );
    assert_eq!(
        run_plan_multi(
            vec![wf_py_bare.clone()],
            &simple_toml("python3 -m pytest", r#""python3""#),
            false
        )
        .coverage_entries[0]
        .disposition,
        CiDisposition::Blocked,
        "Round-41 Spec P1-4: `python3 -m pytest` MUST NOT satisfy bare `pytest`"
    );
    assert_eq!(
        run_plan_multi(
            vec![wf_py_mod],
            &simple_toml("python -m pytest", r#""python3""#),
            false
        )
        .coverage_entries[0]
        .disposition,
        CiDisposition::Migrated,
        "Round-41 Spec P1-4: `python -m pytest` MUST still satisfy `python3 -m pytest`"
    );
    assert_eq!(
        run_plan_multi(vec![wf_py_bare], &simple_toml("pytest", r#""python3""#), false)
            .coverage_entries[0]
            .disposition,
        CiDisposition::Migrated,
        "Round-41 Spec P1-4: bare `pytest` MUST still satisfy bare `pytest`"
    );

    // 3. Spec P2-2: Non-scalar sequence values on `docker/build-push-action` (`cache-from: [type=gha]`,
    //    `github-token: [tok]`) MUST fail closed as `InvalidWorkflowStructure`!
    for bad_input in ["cache-from: [type=gha]", "github-token: [tok]"] {
        let yaml = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: docker/build-push-action@v6\n        with:\n          context: .\n          {bad_input}\n"
        );
        let err = parse_ci_workflow_blob(".github/workflows/ci.yml", yaml.as_bytes())
            .expect_err("Round-41 Spec P2-2: sequence-valued docker action input MUST fail closed");
        assert!(
            matches!(err, CiWorkflowParseError::InvalidWorkflowStructure { .. }),
            "Round-41 Spec P2-2 ({bad_input}): expected InvalidWorkflowStructure, got {err:?}"
        );
    }

    // 4. Defense-in-depth: Mixed workflow with `unit` (`Migrated`) + opaque surviving job
    //    `mystery` (`UnsupportedBarrier`) MUST suppress partial `RetireJob` proposals!
    let wf_opaque_sibling = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  unit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo test
  mystery:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: some-third-party/unmodeled-step@v1
"#,
    )
    .unwrap();
    let p_opaque = run_plan_multi(
        vec![wf_opaque_sibling],
        &simple_toml("cargo test", r#""rust""#),
        true,
    );
    assert_eq!(
        p_opaque
            .coverage_entries
            .iter()
            .find(|c| c.job_id == "unit")
            .unwrap()
            .disposition,
        CiDisposition::Migrated
    );
    assert_eq!(
        p_opaque
            .coverage_entries
            .iter()
            .find(|c| c.job_id == "mystery")
            .unwrap()
            .disposition,
        CiDisposition::Blocked
    );
    assert!(
        p_opaque.proposed_edits.is_empty(),
        "Round-41 defense-in-depth: opaque surviving sibling job MUST suppress partial RetireJob edits, got: {:?}",
        p_opaque.proposed_edits
    );
}

#[test]
fn codex_r42_p1_and_p2_regressions() {
    let simple_toml = |cmd: &str, caps: &str| {
        format!(
            "version = 2\n[runner]\nos = \"linux\"\nresources = \"standard\"\nrequires = [{caps}]\ntimeout_minutes = 20\n[[check_groups]]\nname = \"g\"\nos = \"linux\"\nresources = \"standard\"\nrequires = [{caps}]\nchecks = [{{ name = \"c\", tier = \"hermetic\", cmd = \"{cmd}\" }}]\n"
        )
    };
    let run_plan_multi = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                          toml_str: &str,
                          include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(toml_str).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    // 1. Standards P1-1..P1-4 & Spec P1-1, P1-3:
    //    - Redirect-following mutating `curl -L -d ... http://localhost:8080/forward` and mutating
    //      `wget --post-data=... http://localhost:8080/forward` MUST retain (`true`)!
    //    - `docker container exec app npm publish` & `docker container run --rm node:22 npm publish` -> `true`!
    //    - `docker run --rm -e DOCKER_HOST=tcp://prod.example:2376 docker:cli docker restart web` -> `true`!
    //    - `docker run --rm --entrypoint="" node:22 npm publish` -> `true`!
    //    - `DOCKER_HOST=ssh://ops@prod.example npm exec --call='docker compose up -d'` -> `true`!
    //    - `ssh ops@prod.example 'kubectl apply -f /srv/app.yaml'`, `scp ...`, `rsync ... host:/srv` -> `true`!
    for (label, cmd, expected_release) in [
        (
            "curl -L -d localhost redirect-following POST MUST retain",
            "curl -L -d event=ship http://localhost:8080/forward",
            true,
        ),
        (
            "curl --location -X POST localhost MUST retain",
            "curl --location -X POST http://127.0.0.1:8080/forward -d '{}'",
            true,
        ),
        (
            "wget --post-data localhost (wget follows redirects by default) MUST retain",
            "wget --post-data='event=ship' http://localhost:8080/forward",
            true,
        ),
        (
            "docker container exec app npm publish",
            "docker container exec app npm publish",
            true,
        ),
        (
            "docker container run --rm node:22 npm publish",
            "docker container run --rm node:22 npm publish",
            true,
        ),
        (
            "docker run -e DOCKER_HOST=tcp://prod.example:2376 docker:cli docker restart web",
            "docker run --rm -e DOCKER_HOST=tcp://prod.example:2376 docker:cli docker restart web",
            true,
        ),
        (
            "docker run --env=DOCKER_HOST=ssh://ops@prod.example docker:cli docker compose up -d",
            "docker run --rm --env=DOCKER_HOST=ssh://ops@prod.example docker:cli docker compose up -d",
            true,
        ),
        (
            "docker run --env-file prod.env alpine sh -c 'docker restart web' (fail closed)",
            "docker run --rm --env-file prod.env alpine echo ok",
            true,
        ),
        (
            "docker run --rm --entrypoint=\"\" node:22 npm publish",
            "docker run --rm --entrypoint=\"\" node:22 npm publish",
            true,
        ),
        (
            "DOCKER_HOST=ssh://ops@prod.example npm exec --call='docker compose up -d'",
            "DOCKER_HOST=ssh://ops@prod.example npm exec --call='docker compose up -d'",
            true,
        ),
        (
            "ssh ops@prod.example 'kubectl apply -f /srv/app.yaml'",
            "ssh ops@prod.example 'kubectl apply -f /srv/app.yaml'",
            true,
        ),
        (
            "scp dist.tar.gz ops@prod.example:/srv/releases/",
            "scp dist.tar.gz ops@prod.example:/srv/releases/",
            true,
        ),
        (
            "rsync -az dist/ ops@prod.example:/srv/app/",
            "rsync -az dist/ ops@prod.example:/srv/app/",
            true,
        ),
        (
            "local rsync without remote host stays non-release",
            "rsync -a dist/ build-out/",
            false,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  delivery:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["delivery"].is_release_or_deploy, expected_release,
            "Round-42 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-42 ({label}): MUST emit ZERO proposed_edits, got: {:?}",
                p.proposed_edits
            );
        }
    }

    // 2. Spec P1-2: `command -p python3 -m pytest` MUST NOT match `python3 -m pytest`!
    let wf_cmd_p = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  py:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: command -p python3 -m pytest
"#,
    )
    .unwrap();
    assert_eq!(
        run_plan_multi(
            vec![wf_cmd_p],
            &simple_toml("python3 -m pytest", r#""python3""#),
            false
        )
        .coverage_entries[0]
            .disposition,
        CiDisposition::Blocked,
        "Round-42 Spec P1-2: `command -p python3 -m pytest` MUST NOT match bare `python3 -m pytest`"
    );

    // 3. Spec P1-3 (opacity layer): Surviving sibling job running an unrecognized external CLI
    //    (e.g. `rclone sync dist/ prod:bucket`) MUST suppress partial `RetireJob(unit)`!
    let wf_unrecognized_cli = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  unit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo test
  sync:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: rclone sync dist/ prod:bucket
"#,
    )
    .unwrap();
    let p_unrec = run_plan_multi(
        vec![wf_unrecognized_cli],
        &simple_toml("cargo test", r#""rust""#),
        true,
    );
    assert!(
        p_unrec.proposed_edits.is_empty(),
        "Round-42 Spec P1-3: unrecognized external CLI in surviving sibling job MUST suppress partial RetireJob edits, got: {:?}",
        p_unrec.proposed_edits
    );

    // 4. Spec P2-1: Opaque surviving job WITH external secret (`env: { TOKEN: '${{ secrets.API_TOKEN }}' }`)
    //    hits Retained early AND MUST STILL record in `opaque_jobs` and suppress `RetireJob(unit)`!
    let wf_secret_opaque = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  unit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo test
  notify:
    runs-on: ubuntu-latest
    env:
      TOKEN: ${{ secrets.API_TOKEN }}
    steps:
      - uses: actions/checkout@v4
      - run: if true; then custom-notifier --ping; fi
"#,
    )
    .unwrap();
    let p_secret_opaque = run_plan_multi(
        vec![wf_secret_opaque],
        &simple_toml("cargo test", r#""rust""#),
        true,
    );
    assert_eq!(
        p_secret_opaque
            .coverage_entries
            .iter()
            .find(|c| c.job_id == "notify")
            .unwrap()
            .disposition,
        CiDisposition::Retained
    );
    assert!(
        p_secret_opaque.proposed_edits.is_empty(),
        "Round-42 Spec P2-1: opaque Retained sibling job with external secrets MUST suppress partial RetireJob edits, got: {:?}",
        p_secret_opaque.proposed_edits
    );
}

#[test]
fn codex_r43_p1_regressions() {
    let simple_toml = |cmd: &str, caps: &str| {
        format!(
            "version = 2\n[runner]\nos = \"linux\"\nresources = \"standard\"\nrequires = [{caps}]\ntimeout_minutes = 20\n[[check_groups]]\nname = \"g\"\nos = \"linux\"\nresources = \"standard\"\nrequires = [{caps}]\nchecks = [{{ name = \"c\", tier = \"hermetic\", cmd = \"{cmd}\" }}]\n"
        )
    };
    let run_plan_multi = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                          toml_str: &str,
                          include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(toml_str).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: host_platforms_with_tart_linux_and_macos(),
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    // 1. Direct release/deploy retention checks (Standards P1-2, P1-3, P1-4 + Spec P1-2, P1-3, P1-4):
    for (label, cmd, expected_release) in [
        (
            "docker container create --entrypoint curl ... && start",
            "docker container create --name hook --entrypoint curl curlimages/curl -d event=ship https://hooks.example.com/trigger && docker container start -a hook",
            true,
        ),
        (
            "docker run --rm curlimages/curl -L -d ... (unresolved image-provided entrypoint)",
            "docker run --rm curlimages/curl -L -d event=ship https://hooks.example.com/trigger",
            true,
        ),
        (
            "docker run --rm alpine npm test stays non-release (while marking opaque)",
            "docker run --rm alpine npm test",
            false,
        ),
        (
            "http --follow POST localhost redirect-following MUST retain",
            "http --follow POST http://localhost:8080/forward event=ship",
            true,
        ),
        (
            "http -F POST localhost redirect-following MUST retain",
            "http -F POST http://localhost:8080/forward event=ship",
            true,
        ),
        (
            "http --follow -I localhost GET stays non-release",
            "http --follow -I http://localhost:8080/health",
            false,
        ),
        (
            "docker run --rm -ie=DOCKER_HOST=tcp://prod.example:2376 docker:cli docker restart web",
            "docker run --rm -ie=DOCKER_HOST=tcp://prod.example:2376 docker:cli docker restart web",
            true,
        ),
        (
            "find dist -type f -exec scp '{}' ops@prod:/srv/app/ ';'",
            "find dist -type f -exec scp '{}' ops@prod:/srv/app/ ';'",
            true,
        ),
        (
            "xargs -0 scp ops@prod:/srv/app/ (xargs nested delivery)",
            "xargs -0 scp ops@prod:/srv/app/",
            true,
        ),
        (
            "make deploy",
            "make deploy",
            true,
        ),
        (
            "just publish",
            "just publish",
            true,
        ),
        (
            "make -C ops release-prod",
            "make -C ops release-prod",
            true,
        ),
        (
            "make custom stays non-release (but opaque!)",
            "make custom",
            false,
        ),
        (
            "just custom stays non-release (but opaque!)",
            "just custom",
            false,
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  delivery:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert_eq!(
            wf.job_inspections["delivery"].is_release_or_deploy, expected_release,
            "Round-43 ({label}): expected is_release_or_deploy={expected_release}"
        );
        if expected_release {
            let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
            assert!(
                p.proposed_edits.is_empty(),
                "Round-43 ({label}): MUST emit ZERO proposed_edits, got: {:?}",
                p.proposed_edits
            );
        }
    }

    // 2. Opacity propagation & sibling partial-retirement suppression (Standards P1-1 + Spec P1-1, P1-3, P1-4):
    //    - `RCLONE_CONFIG=prod.conf rclone sync dist/ prod:bucket` (env override MUST NOT erase opacity!)
    //    - `npm exec --call='rclone sync dist/ prod:bucket'` (nested wrapper MUST propagate opacity!)
    //    - `find dist -type f -exec rclone copy '{}' prod:bucket ';'` (nested find -exec MUST propagate opacity!)
    //    - `make custom` / `just custom` (uninspected task runners MUST be opaque!)
    //    - `docker run --rm alpine npm test` (unresolved image entrypoint MUST be opaque!)
    for (label, cmd) in [
        (
            "RCLONE_CONFIG=prod.conf rclone sync dist/ prod:bucket",
            "RCLONE_CONFIG=prod.conf rclone sync dist/ prod:bucket",
        ),
        (
            "npm exec --call='rclone sync dist/ prod:bucket'",
            "npm exec --call='rclone sync dist/ prod:bucket'",
        ),
        (
            "find dist -type f -exec rclone copy '{}' prod:bucket ';'",
            "find dist -type f -exec rclone copy '{}' prod:bucket ';'",
        ),
        ("make custom", "make custom"),
        ("just custom", "just custom"),
        ("docker run --rm alpine npm test", "docker run --rm alpine npm test"),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  mystery:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["mystery"].has_opaque_command,
            "Round-43 ({label}): expected has_opaque_command=true"
        );
        let p = run_plan_multi(vec![wf], &simple_toml("cargo test", r#""rust""#), true);
        assert!(
            p.proposed_edits.is_empty(),
            "Round-43 ({label}): opaque surviving sibling job MUST suppress partial RetireJob edits, got: {:?}",
            p.proposed_edits
        );
    }
}

#[test]
fn codex_r44_p1_and_p2_regressions() {
    let simple_toml = |cmd: &str, caps: &str| {
        format!(
            "version = 2\n[runner]\nos = \"linux\"\nresources = \"standard\"\nrequires = [{caps}]\ntimeout_minutes = 20\n[[check_groups]]\nname = \"g\"\nos = \"linux\"\nresources = \"standard\"\nrequires = [{caps}]\nchecks = [{{ name = \"c\", tier = \"hermetic\", cmd = \"{cmd}\" }}]\n"
        )
    };
    let run_plan_with_platforms = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                                   toml_str: &str,
                                   platforms: Vec<RunnerPlatformDescriptor>,
                                   include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(toml_str).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: platforms,
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    // 1. Standards P1-1, P1-3 & Spec P1-2, P1-3, P1-4:
    //    - `make -j deploy` (optional numeric arg to `-j`) -> retained + opaque
    //    - `http --proxy=http:http://proxy.example:8080 POST http://localhost:8080/dispatches event=ship` -> retained
    //    - `awk 'BEGIN{system  ("npm publish")}'` -> retained + opaque
    //    - `cmake -E env scp dist/app ops@prod:/srv/app/` -> retained + opaque
    //    - `git -c alias.ship=push ship origin HEAD:refs/heads/production` -> retained + opaque
    for (label, cmd) in [
        ("make -j deploy (optional numeric arg)", "make -j deploy"),
        ("make -l release (optional numeric arg)", "make -l release"),
        (
            "http --proxy=... POST localhost bypasses loopback exemption",
            "http --proxy=http:http://proxy.example:8080 POST http://localhost:8080/dispatches event=ship",
        ),
        (
            "awk system  (...) with arbitrary whitespace",
            "awk 'BEGIN{system  (\"npm publish\")}'",
        ),
        (
            "cmake -E env scp ...",
            "cmake -E env scp dist/app ops@prod:/srv/app/",
        ),
        (
            "git -c alias.ship=push ship ...",
            "git -c alias.ship=push ship origin HEAD:refs/heads/production",
        ),
        (
            "git -c alias.rel='!npm publish' rel",
            "git -c alias.rel='!npm publish' rel",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  delivery:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["delivery"].is_release_or_deploy,
            "Round-44 ({label}): expected is_release_or_deploy=true"
        );
        let p = run_plan_with_platforms(
            vec![wf],
            &simple_toml("cargo test", r#""rust""#),
            host_platforms_with_tart_linux_and_macos(),
            true,
        );
        assert!(
            p.proposed_edits.is_empty(),
            "Round-44 ({label}): MUST emit ZERO proposed_edits, got: {:?}",
            p.proposed_edits
        );
    }

    // 2. Standards P1-2: `docker container create ... && docker container start ...` MUST infer
    //    `docker-run` and `container-verify` capabilities and block without container execution!
    let wf_docker_create_start = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  smoke:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: docker container create --name smoke --entrypoint true alpine && docker container start -a smoke
"#,
    )
    .unwrap();
    let smoke_caps = &wf_docker_create_start.job_inspections["smoke"].inferred_capabilities;
    assert!(
        smoke_caps.contains("docker-run") && smoke_caps.contains("container-verify"),
        "Round-44 Standards P1-2: docker container create/start MUST infer docker-run & container-verify, got: {smoke_caps:?}"
    );
    let p_no_docker_run = run_plan_with_platforms(
        vec![wf_docker_create_start],
        &simple_toml(
            "docker container create --name smoke --entrypoint true alpine && docker container start -a smoke",
            r#""rust""#,
        ),
        host_platforms_without_tart_linux(),
        true,
    );
    assert_eq!(
        p_no_docker_run.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-44 Standards P1-2: docker container create/start MUST be Blocked without docker-run/container-verify"
    );

    // 3. Spec P1-1: Even when an opaque job (e.g. `make custom` or `rclone sync ...` or
    //    `git custom-subcmd`) is matched identically by `.tsf.toml`, `synthesize_fail_closed_proposed_edits`
    //    MUST suppress ALL automatic retirement proposals (`RetireWorkflow`, `RemoveTrigger`, `RetireJob`)!
    for (label, cmd) in [
        ("make custom matched identically", "make custom"),
        ("rclone sync matched identically", "rclone sync dist/ prod:bucket"),
        ("git unknown subcommand matched identically", "git custom-ship"),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  task:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["task"].has_opaque_command,
            "Round-44 Spec P1-1 ({label}): expected has_opaque_command=true"
        );
        let p = run_plan_with_platforms(
            vec![wf],
            &simple_toml(cmd, r#""rust""#),
            host_platforms_with_tart_linux_and_macos(),
            true,
        );
        assert!(
            p.proposed_edits.is_empty(),
            "Round-44 Spec P1-1 ({label}): opaque workflow MUST emit ZERO RetireWorkflow/RemoveTrigger/RetireJob edits, got: {:?}",
            p.proposed_edits
        );
    }

    // 4. Spec P2-1: Structured collision-free `script:` / `cmd:` responsibility keys:
    //    `./scripts/verify --all` MUST NOT collide with `'./scripts/verify|["--all"]'`
    //    (nor `./tool --all` with `'./tool|["--all"]'`)!
    let wf_script_args = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: ./scripts/verify --all
"#,
    )
    .unwrap();
    let p_script_collision = run_plan_with_platforms(
        vec![wf_script_args],
        &simple_toml(r#"./scripts/'verify|[\"--all\"]'"#, r#""rust""#),
        host_platforms_with_tart_linux_and_macos(),
        false,
    );
    assert_eq!(
        p_script_collision.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-44 Spec P2-1: `./scripts/'verify|[\"--all\"]'` MUST NOT collide with `./scripts/verify --all`"
    );

    let wf_cmd_args = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: ./tool --all
"#,
    )
    .unwrap();
    let p_cmd_collision = run_plan_with_platforms(
        vec![wf_cmd_args],
        &simple_toml(r#"'./tool|[\"--all\"]'"#, r#""rust""#),
        host_platforms_with_tart_linux_and_macos(),
        false,
    );
    assert_eq!(
        p_cmd_collision.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-44 Spec P2-1: `'./tool|[\"--all\"]'` MUST NOT collide with `./tool --all`"
    );
}

#[test]
fn codex_r45_p1_and_p2_regressions() {
    let run_plan_with_platforms = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                                   tsf_toml: &str,
                                   platforms: Vec<RunnerPlatformDescriptor>,
                                   include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: platforms,
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. P1-1: `git submodule foreach`, `git bisect run`, `git rebase -x/--exec` MUST set
    //    `has_opaque_command = true`, inspect nested command for `is_release_or_deploy`, and
    //    NEVER propose retirement edits!
    for (label, cmd) in [
        (
            "git submodule foreach npm publish",
            "git submodule update --init && git submodule foreach 'npm publish'",
        ),
        (
            "git submodule foreach --recursive npm publish",
            "git submodule foreach -q --recursive 'npm publish'",
        ),
        ("git bisect run npm publish", "git bisect run npm publish"),
        (
            "git rebase -x npm publish",
            "git rebase -x 'npm publish' main",
        ),
        (
            "git rebase --exec=npm publish",
            "git rebase --exec='npm publish' main",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  delivery:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["delivery"].is_release_or_deploy,
            "Round-45 P1-1 ({label}): expected is_release_or_deploy=true"
        );
        assert!(
            wf.job_inspections["delivery"].has_opaque_command,
            "Round-45 P1-1 ({label}): expected has_opaque_command=true"
        );
        let p = run_plan_with_platforms(
            vec![wf],
            &simple_toml("cargo test", r#""rust""#),
            host_platforms_with_tart_linux_and_macos(),
            true,
        );
        assert!(
            p.proposed_edits.is_empty(),
            "Round-45 P1-1 ({label}): MUST emit ZERO proposed_edits, got: {:?}",
            p.proposed_edits
        );
    }

    // 2. P1-2: `CARGO_ALIAS_*` (inline & workflow/job/step `env:`) and unknown Cargo subcommands
    //    MUST set `has_opaque_command = true` (and `is_release_or_deploy = true` when aliasing
    //    `publish`/`release` or matching deploy names) and emit ZERO proposed_edits!
    let wf_cargo_alias_inline = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  unit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo test
  ship:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: CARGO_ALIAS_SHIP=publish cargo ship
"#,
    )
    .unwrap();
    assert!(
        wf_cargo_alias_inline.job_inspections["ship"].is_release_or_deploy
            && wf_cargo_alias_inline.job_inspections["ship"].has_opaque_command,
        "Round-45 P1-2: inline `CARGO_ALIAS_SHIP=publish cargo ship` MUST set is_release_or_deploy=true & has_opaque_command=true"
    );
    let p_cargo_inline = run_plan_with_platforms(
        vec![wf_cargo_alias_inline],
        &simple_toml("cargo test", r#""rust""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert!(p_cargo_inline.proposed_edits.is_empty());

    let wf_cargo_alias_env = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
env:
  CARGO_ALIAS_CUSTOM_OP: publish
jobs:
  unit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo test
  ship:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo custom-op
"#,
    )
    .unwrap();
    assert!(
        wf_cargo_alias_env.job_inspections["ship"].is_release_or_deploy
            && wf_cargo_alias_env.job_inspections["ship"].has_opaque_command,
        "Round-45 P1-2: workflow-level `CARGO_ALIAS_CUSTOM_OP: publish` + `cargo custom-op` MUST set is_release_or_deploy=true & has_opaque_command=true"
    );
    let p_cargo_env = run_plan_with_platforms(
        vec![wf_cargo_alias_env],
        &simple_toml("cargo test", r#""rust""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert!(p_cargo_env.proposed_edits.is_empty());

    let wf_cargo_unknown = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  task:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo custom-tool --flag
"#,
    )
    .unwrap();
    assert!(
        wf_cargo_unknown.job_inspections["task"].has_opaque_command,
        "Round-45 P1-2: unknown Cargo subcommand `cargo custom-tool` MUST set has_opaque_command=true"
    );
    let p_cargo_unknown = run_plan_with_platforms(
        vec![wf_cargo_unknown],
        &simple_toml("cargo custom-tool --flag", r#""rust""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert!(
        p_cargo_unknown.proposed_edits.is_empty(),
        "Round-45 P1-2: unknown Cargo subcommand MUST emit ZERO proposed_edits, got: {:?}",
        p_cargo_unknown.proposed_edits
    );

    // 3. P1-3: Extensible task runners / build systems (`ninja`, `bazel`, `composer`, etc.) MUST
    //    mark `has_opaque_command = true`, detect delivery targets (`is_release_or_deploy = true`),
    //    and NEVER emit automatic retirement edits even on arbitrary custom targets!
    for (label, cmd, expect_release) in [
        ("ninja deploy", "ninja deploy", true),
        ("ninja custom", "ninja custom", false),
        ("bazel run //:deploy", "bazel run //:deploy", true),
        ("bazel run //:custom", "bazel run //:custom", false),
        ("composer run-script deploy", "composer run-script deploy", true),
        ("composer custom", "composer custom", false),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  task:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["task"].has_opaque_command,
            "Round-45 P1-3 ({label}): expected has_opaque_command=true"
        );
        if expect_release {
            assert!(
                wf.job_inspections["task"].is_release_or_deploy,
                "Round-45 P1-3 ({label}): expected is_release_or_deploy=true"
            );
        }
        let p = run_plan_with_platforms(
            vec![wf],
            &simple_toml(cmd, r#""rust""#),
            host_platforms_with_tart_linux_and_macos(),
            true,
        );
        assert!(
            p.proposed_edits.is_empty(),
            "Round-45 P1-3 ({label}): extensible build tool MUST emit ZERO proposed_edits, got: {:?}",
            p.proposed_edits
        );
    }

    // 4. P2-1: `docker compose build` and `docker compose up --build` MUST infer `docker-build`
    //    (in addition to `docker-run` / `container-verify` for `up`) and block when host lacks it!
    for (label, cmd) in [
        ("docker compose build", "docker compose build"),
        ("docker compose up --build", "docker compose up --build --exit-code-from app"),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  img:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        let caps = &wf.job_inspections["img"].inferred_capabilities;
        assert!(
            caps.contains("docker-build"),
            "Round-45 P2-1 ({label}): MUST infer docker-build capability, got: {caps:?}"
        );
        let p_no_docker = run_plan_with_platforms(
            vec![wf],
            &simple_toml(cmd, r#""rust""#),
            host_platforms_without_tart_linux(),
            true,
        );
        assert_eq!(
            p_no_docker.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-45 P2-1 ({label}): MUST be Blocked without docker-build capability"
        );
    }

    // 5. P2-2: Persisted `WorkflowInventoryEntry.opaque_jobs` MUST be populated on the plan AND
    //    enforced by standalone `validate_ci_migration_plan(&plan)` even when a caller manually
    //    injects a `RetireWorkflow`, `RemoveTrigger`, or `RetireJob` edit!
    let wf_opaque_validate = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  task:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: make custom
"#,
    )
    .unwrap();
    let mut plan = run_plan_with_platforms(
        vec![wf_opaque_validate],
        &simple_toml("make custom", r#""rust""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert!(
        plan.inventory[0].opaque_jobs.contains("task"),
        "Round-45 P2-2: persisted inventory MUST record opaque_jobs containing 'task', got: {:?}",
        plan.inventory[0].opaque_jobs
    );
    assert!(plan.proposed_edits.is_empty());
    validate_ci_migration_plan(&plan).expect("valid plan with zero edits must pass");

    let blob_sha = plan.inventory[0].blob_sha256.clone();
    plan.proposed_edits.push(CiWorkflowEdit::RetireWorkflow {
        path: ".github/workflows/ci.yml".to_string(),
        expected_blob_sha256: blob_sha,
        workflow_dispatch_disposition: None,
    });
    let err = validate_ci_migration_plan(&plan)
        .expect_err("Round-45 P2-2: standalone validate_ci_migration_plan MUST reject RetireWorkflow on opaque workflow");
    assert!(
        matches!(
            err,
            tsf_policy::ci_migration::CiMigrationValidationError::OpaqueWorkflowTargeted { .. }
        ),
        "Round-45 P2-2: expected OpaqueWorkflowTargeted error, got: {err:?}"
    );
}

#[test]
fn codex_r46_p1_and_p2_regressions() {
    let run_plan_with_platforms = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                                   tsf_toml: &str,
                                   platforms: Vec<RunnerPlatformDescriptor>,
                                   include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: platforms,
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. P1-1: Attached `git rebase -x'npm publish' HEAD~1` AND clustered `-ix'npm publish'`
    //    MUST set `is_release_or_deploy = true` + `has_opaque_command = true` and emit ZERO edits!
    // 2. P1-2: `rustup run stable cargo publish`, `swift package-registry publish ...`,
    //    `xcrun swift package-registry publish ...`, and `xcrun notarytool ...` MUST set
    //    `is_release_or_deploy = true` + `has_opaque_command = true` and emit ZERO edits!
    // 3. P1-3: `go run github.com/goreleaser/goreleaser/v2@latest release --clean` and
    //    `go run ./cmd/deploy` MUST set `is_release_or_deploy = true` + `has_opaque_command = true`
    //    and emit ZERO edits!
    for (label, cmd) in [
        (
            "git rebase -x'npm publish' HEAD~1",
            "git rebase -x'npm publish' HEAD~1",
        ),
        (
            "git rebase -ix'npm publish' HEAD~1",
            "git rebase -ix'npm publish' HEAD~1",
        ),
        (
            "rustup run stable cargo publish",
            "rustup run stable cargo publish",
        ),
        (
            "swift package-registry publish",
            "swift package-registry publish example.library 1.0.0",
        ),
        (
            "xcrun swift package-registry publish",
            "xcrun swift package-registry publish example.library 1.0.0",
        ),
        (
            "go run goreleaser/v2@latest release",
            "go run github.com/goreleaser/goreleaser/v2@latest release --clean",
        ),
        ("go run ./cmd/deploy", "go run ./cmd/deploy"),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  delivery:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["delivery"].is_release_or_deploy,
            "Round-46 ({label}): expected is_release_or_deploy=true"
        );
        assert!(
            wf.job_inspections["delivery"].has_opaque_command,
            "Round-46 ({label}): expected has_opaque_command=true"
        );
        let p = run_plan_with_platforms(
            vec![wf],
            &simple_toml("cargo test", r#""rust""#),
            host_platforms_with_tart_linux_and_macos(),
            true,
        );
        assert!(
            p.proposed_edits.is_empty(),
            "Round-46 ({label}): MUST emit ZERO proposed_edits, got: {:?}",
            p.proposed_edits
        );
    }

    // Companion P1-3 opacity check: arbitrary `go run ./cmd/verify`, `go generate ./...`,
    // `rustup run stable ./custom`, `swift run custom-tool` MUST mark opaque and suppress
    // automatic retirement even when matched identically by `.tsf.toml`!
    for (label, cmd) in [
        ("go run ./cmd/verify", "go run ./cmd/verify"),
        ("go generate ./...", "go generate ./..."),
        ("swift run custom-tool", "swift run custom-tool"),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  task:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["task"].has_opaque_command,
            "Round-46 ({label}): expected has_opaque_command=true"
        );
        let p = run_plan_with_platforms(
            vec![wf],
            &simple_toml(cmd, r#""rust""#),
            host_platforms_with_tart_linux_and_macos(),
            true,
        );
        assert!(
            p.proposed_edits.is_empty(),
            "Round-46 ({label}): opaque workflow MUST emit ZERO proposed_edits, got: {:?}",
            p.proposed_edits
        );
    }

    // 4. P2-1: `docker compose create --build app` and `docker compose run --build --entrypoint true app`
    //    MUST infer `docker-build` and stay `Blocked` on a host that provides `docker-run` +
    //    `container-verify` WITHOUT `docker-build`!
    let mut docker_run_only_platforms = host_platforms_with_tart_linux_and_macos();
    for plat in &mut docker_run_only_platforms {
        plat.capabilities.retain(|c| c.as_str() != "docker-build");
    }
    for (label, cmd) in [
        ("docker compose create --build app", "docker compose create --build app"),
        (
            "docker compose run --build --entrypoint true app",
            "docker compose run --build --entrypoint true app",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  smoke:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        let caps = &wf.job_inspections["smoke"].inferred_capabilities;
        assert!(
            caps.contains("docker-build"),
            "Round-46 P2-1 ({label}): MUST infer docker-build, got: {caps:?}"
        );
        let p_no_build = run_plan_with_platforms(
            vec![wf],
            &simple_toml(cmd, r#""docker-run", "container-verify""#),
            docker_run_only_platforms.clone(),
            true,
        );
        assert_eq!(
            p_no_build.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-46 P2-1 ({label}): MUST be Blocked on host with docker-run+container-verify but NO docker-build"
        );
    }

    // 5. P2-2: Pre-populated `WorkflowInventoryEntry.opaque_jobs` (even when job commands look
    //    ordinary like `cargo test`) MUST suppress retirement edits during synthesis AND pass
    //    consistent standalone `validate_ci_migration_plan`!
    let mut wf_prepopulated_opaque = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  unit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo test
"#,
    )
    .unwrap();
    wf_prepopulated_opaque
        .inventory
        .opaque_jobs
        .insert("unit".to_string());
    let plan_pre = run_plan_with_platforms(
        vec![wf_prepopulated_opaque],
        &simple_toml("cargo test", r#""rust""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert!(
        plan_pre.inventory[0].opaque_jobs.contains("unit"),
        "Round-46 P2-2: pre-populated opaque_jobs must be preserved on resolved inventory"
    );
    assert!(
        plan_pre.proposed_edits.is_empty(),
        "Round-46 P2-2: pre-populated opaque_jobs MUST suppress RetireWorkflow synthesis, got: {:?}",
        plan_pre.proposed_edits
    );
    validate_ci_migration_plan(&plan_pre)
        .expect("Round-46 P2-2: plan with suppressed retirement must pass validation");
}

#[test]
fn codex_r47_p1_and_p2_regressions() {
    let run_plan_with_platforms = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                                   tsf_toml: &str,
                                   platforms: Vec<RunnerPlatformDescriptor>,
                                   include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: platforms,
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. P1-4: `docker compose --help`, bare `docker compose`, and `docker-compose --version`
    //    MUST parse cleanly without panicking!
    for (label, cmd) in [
        ("docker compose --help", "docker compose --help"),
        ("bare docker compose", "docker compose"),
        ("docker-compose --version", "docker-compose --version"),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  info:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes())
            .unwrap_or_else(|e| panic!("Round-47 P1-4 ({label}) should not fail/panic: {e}"));
        assert!(
            !wf.job_inspections["info"]
                .inferred_capabilities
                .contains("docker-build"),
            "Round-47 P1-4 ({label}): info-only compose invocation must not infer docker-build"
        );
    }

    // 2. P2-2: `docker compose exec app echo --build` and `docker compose run app echo --build`
    //    MUST NOT infer `docker-build`!
    for (label, cmd) in [
        (
            "docker compose exec app echo --build",
            "docker compose exec app echo --build",
        ),
        (
            "docker compose run app echo --build",
            "docker compose run app echo --build",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  smoke:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            !wf.job_inspections["smoke"]
                .inferred_capabilities
                .contains("docker-build"),
            "Round-47 P2-2 ({label}): nested command `--build` MUST NOT infer docker-build, got: {:?}",
            wf.job_inspections["smoke"].inferred_capabilities
        );
    }

    // 3. P1-1: `node --run=deploy`, `node --run deploy`, and `node scripts/deploy.mjs --test`
    //    MUST set `is_release_or_deploy = true` + `has_opaque_command = true` and emit ZERO edits,
    //    while `node --test web/tests/downloads.test.ts` stays non-release & non-opaque!
    // 4. P1-2: `go test --exec=./scripts/deploy.sh ./...` MUST set `is_release_or_deploy = true`
    //    + `has_opaque_command = true` and emit ZERO edits!
    // 5. P1-3: `git rebase --exe='npm publish' HEAD~1` MUST set `is_release_or_deploy = true`
    //    + `has_opaque_command = true` and emit ZERO edits!
    for (label, cmd) in [
        ("node --run=deploy", "node --run=deploy"),
        ("node --run deploy", "node --run deploy"),
        (
            "node scripts/deploy.mjs --test",
            "node scripts/deploy.mjs --test",
        ),
        (
            "go test --exec=./scripts/deploy.sh ./...",
            "go test --exec=./scripts/deploy.sh ./...",
        ),
        (
            "git rebase --exe='npm publish' HEAD~1",
            "git rebase --exe='npm publish' HEAD~1",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  delivery:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["delivery"].is_release_or_deploy,
            "Round-47 ({label}): expected is_release_or_deploy=true"
        );
        assert!(
            wf.job_inspections["delivery"].has_opaque_command,
            "Round-47 ({label}): expected has_opaque_command=true"
        );
        let p = run_plan_with_platforms(
            vec![wf],
            &simple_toml("cargo test", r#""rust""#),
            host_platforms_with_tart_linux_and_macos(),
            true,
        );
        assert!(
            p.proposed_edits.is_empty(),
            "Round-47 ({label}): MUST emit ZERO proposed_edits, got: {:?}",
            p.proposed_edits
        );
    }

    // Verify `node --test web/tests/downloads.test.ts` remains non-release and non-opaque!
    let wf_node_test = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  js:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: node --test web/tests/downloads.test.ts
"#,
    )
    .unwrap();
    assert!(
        !wf_node_test.job_inspections["js"].is_release_or_deploy
            && !wf_node_test.job_inspections["js"].has_opaque_command,
        "Round-47 P1-1: `node --test web/tests/downloads.test.ts` must remain non-release & non-opaque"
    );
    assert!(
        wf_node_test.job_inspections["js"]
            .inferred_capabilities
            .contains("node"),
        "Round-47 P2-1: bare `node --test` must infer `node` capability"
    );

    // 6. P2-1: Bare `go test ./...` and bare `node --test` on a Rust-only Linux platform lacking
    //    `go` / `node` MUST be `Blocked`, while satisfied on platforms declaring `go` / `node22`!
    let rust_only_platforms = vec![platform(
        "studio-linux-rust-only",
        "docker",
        "studio-linux",
        "linux",
        "arm64",
        RunnerIsolationProfile::ContainerEgressGuarded,
        &["linux", "arm64", "rust"],
    )];

    let wf_go_test = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  go_unit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: go test ./...
"#,
    )
    .unwrap();
    assert!(
        wf_go_test.job_inspections["go_unit"]
            .inferred_capabilities
            .contains("go"),
        "Round-47 P2-1: bare `go test ./...` must infer `go` capability"
    );
    let p_go_blocked = run_plan_with_platforms(
        vec![wf_go_test.clone()],
        &simple_toml("go test ./...", r#""rust""#),
        rust_only_platforms.clone(),
        true,
    );
    assert_eq!(
        p_go_blocked.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-47 P2-1: bare `go test ./...` MUST be Blocked on Rust-only platform lacking `go`"
    );

    let go_platforms = vec![platform(
        "studio-linux-go",
        "docker",
        "studio-linux",
        "linux",
        "arm64",
        RunnerIsolationProfile::ContainerEgressGuarded,
        &["linux", "arm64", "go"],
    )];
    let p_go_ok = run_plan_with_platforms(
        vec![wf_go_test],
        &simple_toml("go test ./...", r#""go""#),
        go_platforms,
        true,
    );
    assert_eq!(
        p_go_ok.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-47 P2-1: bare `go test ./...` MUST migrate cleanly on platform providing `go`"
    );

    let p_node_blocked = run_plan_with_platforms(
        vec![wf_node_test.clone()],
        &simple_toml("node --test web/tests/downloads.test.ts", r#""rust""#),
        rust_only_platforms,
        true,
    );
    assert_eq!(
        p_node_blocked.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-47 P2-1: bare `node --test` MUST be Blocked on Rust-only platform lacking `node`"
    );
    let p_node_ok = run_plan_with_platforms(
        vec![wf_node_test],
        &simple_toml("node --test web/tests/downloads.test.ts", r#""node22""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        p_node_ok.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-47 P2-1: bare `node --test` MUST migrate cleanly on platform providing `node22`"
    );
}

#[test]
fn codex_r48_p1_and_p2_regressions() {
    let run_plan_with_platforms = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                                   tsf_toml: &str,
                                   platforms: Vec<RunnerPlatformDescriptor>,
                                   include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: platforms,
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. Standards P1-1, P1-2, P1-3: Node preload options (`--require`/`-r`/`--import`),
    //    `NODE_OPTIONS` env inheritance, `GOFLAGS` exec-hook inheritance, and unknown Node option
    //    arity (`--dns-result-order ipv4first scripts/deploy.mjs`) MUST retain + mark opaque!
    for (label, cmd) in [
        (
            "node --require ./scripts/deploy.cjs scripts/verify.js",
            "node --require ./scripts/deploy.cjs scripts/verify.js",
        ),
        (
            "node --import ./scripts/deploy.mjs scripts/verify.js",
            "node --import ./scripts/deploy.mjs scripts/verify.js",
        ),
        (
            "NODE_OPTIONS=--require=./scripts/deploy.cjs node scripts/verify.js",
            "NODE_OPTIONS=--require=./scripts/deploy.cjs node scripts/verify.js",
        ),
        (
            "GOFLAGS=-exec=./scripts/deploy.sh go test ./...",
            "GOFLAGS=-exec=./scripts/deploy.sh go test ./...",
        ),
        (
            "node --dns-result-order ipv4first scripts/deploy.mjs",
            "node --dns-result-order ipv4first scripts/deploy.mjs",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  delivery:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["delivery"].is_release_or_deploy,
            "Round-48 ({label}): expected is_release_or_deploy=true"
        );
        assert!(
            wf.job_inspections["delivery"].has_opaque_command,
            "Round-48 ({label}): expected has_opaque_command=true"
        );
        let p = run_plan_with_platforms(
            vec![wf],
            &simple_toml("cargo test", r#""rust""#),
            host_platforms_with_tart_linux_and_macos(),
            true,
        );
        assert!(
            p.proposed_edits.is_empty(),
            "Round-48 ({label}): MUST emit ZERO proposed_edits, got: {:?}",
            p.proposed_edits
        );
    }

    // Workflow-level `env:` inheritance for `NODE_OPTIONS` and `GOFLAGS`!
    let wf_env_goflags = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
env:
  GOFLAGS: -exec=./scripts/deploy.sh
jobs:
  delivery:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: go test ./...
"#,
    )
    .unwrap();
    assert!(
        wf_env_goflags.job_inspections["delivery"].is_release_or_deploy
            && wf_env_goflags.job_inspections["delivery"].has_opaque_command,
        "Round-48 Standards P1-2: workflow-level GOFLAGS=-exec=./scripts/deploy.sh must retain & mark opaque"
    );

    // 2. Spec P2-1: Go-strconv boolean spellings for Compose `--build=1` & `--build=t` MUST infer `docker-build`!
    for (label, cmd) in [
        ("docker compose up --build=1", "docker compose up --build=1"),
        (
            "docker compose create --build=t app",
            "docker compose create --build=t app",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  smoke:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["smoke"]
                .inferred_capabilities
                .contains("docker-build"),
            "Round-48 Spec P2-1 ({label}): MUST infer docker-build, got: {:?}",
            wf.job_inspections["smoke"].inferred_capabilities
        );
    }

    // 3. Spec P2-2: Bare `npm test` MUST infer `node` capability (Blocked on Rust-only platform,
    //    Migrated on `node22` platform)!
    let wf_npm_test = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  js:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: npm test
"#,
    )
    .unwrap();
    assert!(
        wf_npm_test.job_inspections["js"]
            .inferred_capabilities
            .contains("node"),
        "Round-48 Spec P2-2: bare `npm test` MUST infer `node` capability"
    );
    let rust_only_platforms = vec![platform(
        "studio-linux-rust-only",
        "docker",
        "studio-linux",
        "linux",
        "arm64",
        RunnerIsolationProfile::ContainerEgressGuarded,
        &["linux", "arm64", "rust"],
    )];
    let p_npm_blocked = run_plan_with_platforms(
        vec![wf_npm_test.clone()],
        &simple_toml("npm test", r#""rust""#),
        rust_only_platforms,
        true,
    );
    assert_eq!(
        p_npm_blocked.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-48 Spec P2-2: bare `npm test` MUST be Blocked on Rust-only platform"
    );
    let p_npm_ok = run_plan_with_platforms(
        vec![wf_npm_test],
        &simple_toml("npm test", r#""node22""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        p_npm_ok.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-48 Spec P2-2: bare `npm test` MUST migrate cleanly on platform providing `node22`"
    );

    // 4. Spec P2-3: `docker run --rm --entrypoint node node:22 --test` MUST require host
    //    `docker-run` + `container-verify` and MUST NOT leak container-internal `node` into host caps!
    let wf_docker_node = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  container_js:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: docker run --rm --entrypoint node node:22 --test
"#,
    )
    .unwrap();
    let container_caps = &wf_docker_node.job_inspections["container_js"].inferred_capabilities;
    assert!(
        container_caps.contains("docker-run") && container_caps.contains("container-verify"),
        "Round-48 Spec P2-3: must infer docker-run & container-verify, got: {container_caps:?}"
    );
    assert!(
        !container_caps.contains("node"),
        "Round-48 Spec P2-3: container-internal `node` MUST NOT leak into host inferred_capabilities: {container_caps:?}"
    );

    // 5. Spec P2-4: Strict numeric-segment matching in `platform_has_capability`:
    //    `node-22-docs` MUST NOT satisfy `node`, and `go-1-tools` MUST NOT satisfy `go`!
    let bogus_node_platforms = vec![platform(
        "studio-linux-node-docs",
        "docker",
        "studio-linux",
        "linux",
        "arm64",
        RunnerIsolationProfile::ContainerEgressGuarded,
        &["linux", "arm64", "node-22-docs"],
    )];
    let wf_node = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  js:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: node --test
"#,
    )
    .unwrap();
    let p_bogus_node = run_plan_with_platforms(
        vec![wf_node.clone()],
        &simple_toml("node --test", r#""node-22-docs""#),
        bogus_node_platforms,
        true,
    );
    assert_eq!(
        p_bogus_node.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-48 Spec P2-4: `node-22-docs` MUST NOT satisfy generic `node` capability"
    );

    let semver_node_platforms = vec![platform(
        "studio-linux-node-22-12-0",
        "docker",
        "studio-linux",
        "linux",
        "arm64",
        RunnerIsolationProfile::ContainerEgressGuarded,
        &["linux", "arm64", "node-22-12-0"],
    )];
    let p_semver_node = run_plan_with_platforms(
        vec![wf_node],
        &simple_toml("node --test", r#""node-22-12-0""#),
        semver_node_platforms,
        true,
    );
    assert_eq!(
        p_semver_node.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-48 Spec P2-4: `node-22-12-0` MUST satisfy generic `node` capability"
    );

    let bogus_go_platforms = vec![platform(
        "studio-linux-go-tools",
        "docker",
        "studio-linux",
        "linux",
        "arm64",
        RunnerIsolationProfile::ContainerEgressGuarded,
        &["linux", "arm64", "go-1-tools"],
    )];
    let wf_go = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  go_unit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: go test ./...
"#,
    )
    .unwrap();
    let p_bogus_go = run_plan_with_platforms(
        vec![wf_go.clone()],
        &simple_toml("go test ./...", r#""go-1-tools""#),
        bogus_go_platforms,
        true,
    );
    assert_eq!(
        p_bogus_go.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-48 Spec P2-4: `go-1-tools` MUST NOT satisfy generic `go` capability"
    );

    let semver_go_platforms = vec![platform(
        "studio-linux-go-1-23",
        "docker",
        "studio-linux",
        "linux",
        "arm64",
        RunnerIsolationProfile::ContainerEgressGuarded,
        &["linux", "arm64", "go-1-23"],
    )];
    let p_semver_go = run_plan_with_platforms(
        vec![wf_go],
        &simple_toml("go test ./...", r#""go-1-23""#),
        semver_go_platforms,
        true,
    );
    assert_eq!(
        p_semver_go.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-48 Spec P2-4: `go-1-23` MUST satisfy generic `go` capability"
    );
}

#[test]
fn codex_r49_p1_and_p2_regressions() {
    let run_plan_with_platforms = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                                   tsf_toml: &str,
                                   platforms: Vec<RunnerPlatformDescriptor>,
                                   include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: platforms,
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. Standards P1-1, P1-2, P1-3: Docker `-e NODE_OPTIONS` / `-e GOFLAGS` propagation,
    //    `npm --node-options=...`, and `node --test --test-reporter=./scripts/deploy.mjs` MUST
    //    set `is_release_or_deploy = true` + `has_opaque_command = true` and emit ZERO edits!
    for (label, cmd) in [
        (
            "docker run -e NODE_OPTIONS=--require=/app/deploy.cjs --entrypoint node",
            "docker run --rm -e NODE_OPTIONS=--require=/app/deploy.cjs --entrypoint node app:ci --test",
        ),
        (
            "docker exec -e GOFLAGS=-exec=./scripts/deploy.sh app go test ./...",
            "docker exec -e GOFLAGS=-exec=./scripts/deploy.sh app go test ./...",
        ),
        (
            "npm --node-options=--require=./scripts/deploy.cjs test",
            "npm --node-options=--require=./scripts/deploy.cjs test",
        ),
        (
            "node --test --test-reporter=./scripts/deploy.mjs",
            "node --test --test-reporter=./scripts/deploy.mjs",
        ),
        (
            "node --test --test-global-setup=./scripts/deploy.mjs",
            "node --test --test-global-setup=./scripts/deploy.mjs",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  delivery:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["delivery"].is_release_or_deploy,
            "Round-49 ({label}): expected is_release_or_deploy=true"
        );
        assert!(
            wf.job_inspections["delivery"].has_opaque_command,
            "Round-49 ({label}): expected has_opaque_command=true"
        );
        let p = run_plan_with_platforms(
            vec![wf],
            &simple_toml("cargo test", r#""rust""#),
            host_platforms_with_tart_linux_and_macos(),
            true,
        );
        assert!(
            p.proposed_edits.is_empty(),
            "Round-49 ({label}): MUST emit ZERO proposed_edits, got: {:?}",
            p.proposed_edits
        );
    }

    // `node --env-file=.ci.env scripts/verify.js` -> opaque;
    // `node --test --test-reporter=spec web/tests/downloads.test.ts` -> non-release & non-opaque!
    let wf_node_env_file = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  js:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: node --env-file=.ci.env scripts/verify.js
"#,
    )
    .unwrap();
    assert!(
        wf_node_env_file.job_inspections["js"].has_opaque_command,
        "Round-49 Standards P1-3: `node --env-file=.ci.env` MUST set has_opaque_command=true"
    );

    let wf_node_builtin_rep = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  js:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: node --test --test-reporter=spec web/tests/downloads.test.ts
"#,
    )
    .unwrap();
    assert!(
        !wf_node_builtin_rep.job_inspections["js"].is_release_or_deploy
            && !wf_node_builtin_rep.job_inspections["js"].has_opaque_command,
        "Round-49 Standards P1-3: built-in `--test-reporter=spec` must remain non-release & non-opaque"
    );

    // 2. Spec P2-1: `docker run --rm --entrypoint python3 python:3.12 -m unittest` and
    //    `docker run --rm --entrypoint cargo rust:1.85 test` MUST infer ONLY `docker-run` +
    //    `container-verify` (NOT host `python3` or host `rust`)!
    for (label, cmd, forbidden_cap) in [
        (
            "docker run python3 -m unittest",
            "docker run --rm --entrypoint python3 python:3.12 -m unittest",
            "python3",
        ),
        (
            "docker run cargo test",
            "docker run --rm --entrypoint cargo rust:1.85 test",
            "rust",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  container_job:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        let caps = &wf.job_inspections["container_job"].inferred_capabilities;
        assert!(
            caps.contains("docker-run") && caps.contains("container-verify"),
            "Round-49 Spec P2-1 ({label}): must infer docker-run & container-verify, got: {caps:?}"
        );
        assert!(
            !caps.contains(forbidden_cap),
            "Round-49 Spec P2-1 ({label}): container-internal `{forbidden_cap}` MUST NOT leak into host inferred_capabilities: {caps:?}"
        );
    }

    // 3. Spec P2-2: `docker compose run --build=1 --entrypoint true app` MUST NOT falsely set
    //    `is_release_or_deploy = true` and MUST infer `docker-build` + `docker-run` + `container-verify`!
    let wf_compose_build1 = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  smoke:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: docker compose run --build=1 --entrypoint true app
"#,
    )
    .unwrap();
    let compose_insp = &wf_compose_build1.job_inspections["smoke"];
    assert!(
        !compose_insp.is_release_or_deploy,
        "Round-49 Spec P2-2: `docker compose run --build=1 --entrypoint true app` must NOT falsely retain as release/deploy"
    );
    assert!(
        compose_insp.inferred_capabilities.contains("docker-build")
            && compose_insp.inferred_capabilities.contains("docker-run")
            && compose_insp
                .inferred_capabilities
                .contains("container-verify"),
        "Round-49 Spec P2-2: expected docker-build + docker-run + container-verify, got: {:?}",
        compose_insp.inferred_capabilities
    );

    // 4. Spec P2-3: `bun test` MUST infer `bun` capability (Blocked on `node22`-only platform and
    //    `bun-1-docs`, Migrated on platform declaring `bun` or `bun-1-1`)!
    let wf_bun = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  bun_unit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: bun test
"#,
    )
    .unwrap();
    assert!(
        wf_bun.job_inspections["bun_unit"]
            .inferred_capabilities
            .contains("bun"),
        "Round-49 Spec P2-3: `bun test` MUST infer `bun` capability"
    );
    let p_bun_on_node = run_plan_with_platforms(
        vec![wf_bun.clone()],
        &simple_toml("bun test", r#""node22""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        p_bun_on_node.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-49 Spec P2-3: `bun test` MUST be Blocked on `node22`-only platform lacking `bun`"
    );

    let bogus_bun_platforms = vec![platform(
        "studio-linux-bun-docs",
        "docker",
        "studio-linux",
        "linux",
        "arm64",
        RunnerIsolationProfile::ContainerEgressGuarded,
        &["linux", "arm64", "bun-1-docs"],
    )];
    let p_bun_bogus = run_plan_with_platforms(
        vec![wf_bun.clone()],
        &simple_toml("bun test", r#""bun-1-docs""#),
        bogus_bun_platforms,
        true,
    );
    assert_eq!(
        p_bun_bogus.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-49 Spec P2-3: `bun-1-docs` MUST NOT satisfy `bun` capability"
    );

    let bun_platforms = vec![platform(
        "studio-linux-bun",
        "docker",
        "studio-linux",
        "linux",
        "arm64",
        RunnerIsolationProfile::ContainerEgressGuarded,
        &["linux", "arm64", "bun"],
    )];
    let p_bun_ok = run_plan_with_platforms(
        vec![wf_bun],
        &simple_toml("bun test", r#""bun""#),
        bun_platforms,
        true,
    );
    assert_eq!(
        p_bun_ok.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-49 Spec P2-3: `bun test` MUST migrate cleanly on platform providing `bun`"
    );
}

#[test]
fn codex_r50_p1_and_p2_regressions() {
    let run_plan_with_platforms = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                                   tsf_toml: &str,
                                   platforms: Vec<RunnerPlatformDescriptor>,
                                   include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: platforms,
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. Standards P1-1, P1-2, P1-3 & Spec P1-4:
    //    - `NPM_CONFIG_SCRIPT_SHELL=./scripts/deploy.sh npm test`
    //    - `npm_config_node_options=--require=./scripts/deploy.cjs npm test`
    //    - `npm --node-opt=--require=./scripts/deploy.cjs test`
    //    - `npm --script-sh=./scripts/deploy.sh test`
    //    - `node --test scripts/deploy.mjs`
    //    - `bun test --preload ./scripts/deploy.ts`
    //    ALL MUST set `is_release_or_deploy = true` + `has_opaque_command = true` and emit ZERO edits!
    for (label, cmd) in [
        (
            "NPM_CONFIG_SCRIPT_SHELL=./scripts/deploy.sh npm test",
            "NPM_CONFIG_SCRIPT_SHELL=./scripts/deploy.sh npm test",
        ),
        (
            "npm_config_node_options=--require=./scripts/deploy.cjs npm test",
            "npm_config_node_options=--require=./scripts/deploy.cjs npm test",
        ),
        (
            "npm --node-opt=--require=./scripts/deploy.cjs test",
            "npm --node-opt=--require=./scripts/deploy.cjs test",
        ),
        (
            "npm --script-sh=./scripts/deploy.sh test",
            "npm --script-sh=./scripts/deploy.sh test",
        ),
        (
            "node --test scripts/deploy.mjs",
            "node --test scripts/deploy.mjs",
        ),
        (
            "bun test --preload ./scripts/deploy.ts",
            "bun test --preload ./scripts/deploy.ts",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  delivery:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["delivery"].is_release_or_deploy,
            "Round-50 ({label}): expected is_release_or_deploy=true"
        );
        assert!(
            wf.job_inspections["delivery"].has_opaque_command,
            "Round-50 ({label}): expected has_opaque_command=true"
        );
        let p = run_plan_with_platforms(
            vec![wf],
            &simple_toml("cargo test", r#""rust""#),
            host_platforms_with_tart_linux_and_macos(),
            true,
        );
        assert!(
            p.proposed_edits.is_empty(),
            "Round-50 ({label}): MUST emit ZERO proposed_edits, got: {:?}",
            p.proposed_edits
        );
    }

    // 2. Standards P2-1: `node --test --test-reporter=SPEC web/tests/downloads.test.ts` MUST mark
    //    `has_opaque_command = true` because built-in Node test reporters are exact lowercase!
    let wf_upper_rep = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  js:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: node --test --test-reporter=SPEC web/tests/downloads.test.ts
"#,
    )
    .unwrap();
    assert!(
        wf_upper_rep.job_inspections["js"].has_opaque_command,
        "Round-50 Standards P2-1: uppercase `--test-reporter=SPEC` MUST mark has_opaque_command=true"
    );

    // 3. Spec P2-2 & P2-3: `docker compose run -Te CI=1 --build=1 --entrypoint true app` AND
    //    `docker compose run --no-tty --build=1 --entrypoint true app` MUST infer `docker-build`
    //    and NOT falsely set `is_release_or_deploy = true`!
    for (label, cmd) in [
        (
            "docker compose run -Te CI=1 --build=1 --entrypoint true app",
            "docker compose run -Te CI=1 --build=1 --entrypoint true app",
        ),
        (
            "docker compose run --no-tty --build=1 --entrypoint true app",
            "docker compose run --no-tty --build=1 --entrypoint true app",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  smoke:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        let insp = &wf.job_inspections["smoke"];
        assert!(
            !insp.is_release_or_deploy,
            "Round-50 ({label}): must NOT falsely set is_release_or_deploy=true"
        );
        assert!(
            insp.inferred_capabilities.contains("docker-build")
                && insp.inferred_capabilities.contains("docker-run")
                && insp.inferred_capabilities.contains("container-verify"),
            "Round-50 ({label}): expected docker-build + docker-run + container-verify, got: {:?}",
            insp.inferred_capabilities
        );
    }

    // 4. Spec P2-4: Production `docker_capability_probe_kind` MUST provide live shell probes for
    //    `"bun"`, `"bun1"`, and `"bun-1.2"` / `"bun-1-2"` while returning `Unprobed` for `"bun-1-docs"`!
    use tsf_adapters::runner_backend::{DockerCapabilityProbeKind, docker_capability_probe_kind};
    for good_bun in ["bun", "bun1", "bun-1.2", "bun-1-2"] {
        assert!(
            matches!(
                docker_capability_probe_kind(good_bun, "linux", "arm64"),
                DockerCapabilityProbeKind::ShellProbe(_)
            ),
            "Round-50 Spec P2-4: expected ShellProbe for `{good_bun}`"
        );
    }
    assert_eq!(
        docker_capability_probe_kind("bun-1-docs", "linux", "arm64"),
        DockerCapabilityProbeKind::Unprobed,
        "Round-50 Spec P2-4: `bun-1-docs` MUST return Unprobed"
    );
}

#[test]
fn codex_r51_p1_and_p2_regressions() {
    let run_plan_with_platforms = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                                   tsf_toml: &str,
                                   platforms: Vec<RunnerPlatformDescriptor>,
                                   include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: platforms,
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. Standards P1-1, P1-2, P1-3, Spec P1-5, & Spec P2-1:
    //    - `npm test --scr=./scripts/deploy.sh` & `npm test --script=./scripts/deploy.sh`
    //    - `export NPM_CONFIG_SCRIPT_SHELL=./scripts/deploy.sh && unset npm_config_script_shell && npm test`
    //    - `export NPM_CONFIG_SCRIPT_SHELL=./scripts/deploy.sh && npm_config_script_shell="" npm test`
    //    - `NODE_OPTIONS=--require=./scripts/deploy.cjs tsc --noEmit`
    //    - `bun --cwd web test ./scripts/deploy.ts`
    //    - `NPM_CONFIG_CALL='npm publish' npm exec`
    for (label, cmd) in [
        (
            "npm test --scr=./scripts/deploy.sh",
            "npm test --scr=./scripts/deploy.sh",
        ),
        (
            "npm test --script=./scripts/deploy.sh",
            "npm test --script=./scripts/deploy.sh",
        ),
        (
            "export NPM_CONFIG_SCRIPT_SHELL && unset lowercase",
            "export NPM_CONFIG_SCRIPT_SHELL=./scripts/deploy.sh && unset npm_config_script_shell && npm test",
        ),
        (
            "export NPM_CONFIG_SCRIPT_SHELL && lowercase empty assignment",
            "export NPM_CONFIG_SCRIPT_SHELL=./scripts/deploy.sh && npm_config_script_shell=\"\" npm test",
        ),
        (
            "NODE_OPTIONS=--require=./scripts/deploy.cjs tsc --noEmit",
            "NODE_OPTIONS=--require=./scripts/deploy.cjs tsc --noEmit",
        ),
        (
            "bun --cwd web test ./scripts/deploy.ts",
            "bun --cwd web test ./scripts/deploy.ts",
        ),
        (
            "NPM_CONFIG_CALL='npm publish' npm exec",
            "NPM_CONFIG_CALL='npm publish' npm exec",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  delivery:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["delivery"].is_release_or_deploy,
            "Round-51 ({label}): expected is_release_or_deploy=true"
        );
        assert!(
            wf.job_inspections["delivery"].has_opaque_command,
            "Round-51 ({label}): expected has_opaque_command=true"
        );
        let p = run_plan_with_platforms(
            vec![wf],
            &simple_toml("cargo test", r#""rust""#),
            host_platforms_with_tart_linux_and_macos(),
            true,
        );
        assert!(
            p.proposed_edits.is_empty(),
            "Round-51 ({label}): MUST emit ZERO proposed_edits, got: {:?}",
            p.proposed_edits
        );
    }

    // Benign `NODE_OPTIONS=--max-old-space-size=4096 tsc --noEmit` must remain clean!
    let wf_benign_tsc = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: NODE_OPTIONS=--max-old-space-size=4096 tsc --noEmit
"#,
    )
    .unwrap();
    assert!(
        !wf_benign_tsc.job_inspections["check"].is_release_or_deploy
            && !wf_benign_tsc.job_inspections["check"].has_opaque_command,
        "Round-51 Standards P1-3: benign NODE_OPTIONS=--max-old-space-size=4096 tsc must stay clean"
    );

    // 2. Standards P1-4: Multi-byte UTF-8 YAML env key `"ABCDEFGHIJé"` MUST NOT panic!
    let wf_unicode_env = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        "name: CI\non:\n  push:\n    branches: [main]\nenv:\n  \"ABCDEFGHIJé\": \"x\"\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n"
            .as_bytes(),
    )
    .expect("Round-51 Standards P1-4: multi-byte UTF-8 env key MUST NOT panic or fail");
    assert!(!wf_unicode_env.job_inspections["unit"].is_release_or_deploy);

    // 3. Spec P2-2: Trailing whitespace in `--test-reporter=spec ` MUST mark opaque!
    let wf_trailing_space_rep = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  js:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: node --test '--test-reporter=spec ' web/tests/downloads.test.ts
"#,
    )
    .unwrap();
    assert!(
        wf_trailing_space_rep.job_inspections["js"].has_opaque_command,
        "Round-51 Spec P2-2: `'--test-reporter=spec '` with trailing whitespace MUST mark has_opaque_command=true"
    );

    // 4. Spec P2-3: Execute the generated `bun-1` Docker capability probe regex against real
    //    version strings (`"1.2.3"`, `"1.2"`, `"1"`, `"2.0.0"`, `"10.0.0"`)!
    use tsf_adapters::runner_backend::{DockerCapabilityProbeKind, docker_capability_probe_kind};
    let DockerCapabilityProbeKind::ShellProbe(probe_expr) =
        docker_capability_probe_kind("bun-1", "linux", "arm64")
    else {
        panic!("expected ShellProbe for bun-1");
    };
    let (_, grep_part) = probe_expr
        .split_once("| ")
        .expect("probe must pipe to grep -Eq");
    for (version_str, expect_match) in [
        ("1.2.3", true),
        ("1.2", true),
        ("1", true),
        ("2.0.0", false),
        ("10.0.0", false),
    ] {
        let status = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("printf '%s\\n' '{version_str}' | {grep_part}"))
            .status()
            .expect("spawn sh for grep check");
        assert_eq!(
            status.success(),
            expect_match,
            "Round-51 Spec P2-3: bun-1 probe `{grep_part}` on `{version_str}` expected match={expect_match}"
        );
    }
}

#[test]
fn codex_r52_p1_and_p2_regressions() {
    let run_plan_with_platforms = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                                   tsf_toml: &str,
                                   platforms: Vec<RunnerPlatformDescriptor>,
                                   include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: platforms,
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. Standards P1-1, P1-2, P1-3 & Spec P1-4:
    //    - `npm test -node-options=--require=./scripts/deploy.cjs`
    //    - `npm test -scr=./scripts/deploy.sh`
    //    - `NODE_OPTIONS="--title='local --require=./scripts/deploy.cjs --conditions=ok'" tsc --noEmit`
    //    - `GOFLAGS="-run=Owner's -exec=./scripts/deploy.sh" go test .`
    //    - `bun --conditions development ./scripts/deploy.ts`
    for (label, cmd) in [
        (
            "npm test -node-options=--require=./scripts/deploy.cjs",
            "npm test -node-options=--require=./scripts/deploy.cjs",
        ),
        (
            "npm test -scr=./scripts/deploy.sh",
            "npm test -scr=./scripts/deploy.sh",
        ),
        (
            "NODE_OPTIONS with single-quote inside double-quote",
            "NODE_OPTIONS=\"--title='local --require=./scripts/deploy.cjs --conditions=ok'\" tsc --noEmit",
        ),
        (
            "GOFLAGS with mid-token apostrophe",
            "GOFLAGS=\"-run=Owner's -exec=./scripts/deploy.sh\" go test .",
        ),
        (
            "bun --conditions development ./scripts/deploy.ts",
            "bun --conditions development ./scripts/deploy.ts",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  delivery:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["delivery"].is_release_or_deploy,
            "Round-52 ({label}): expected is_release_or_deploy=true"
        );
        assert!(
            wf.job_inspections["delivery"].has_opaque_command,
            "Round-52 ({label}): expected has_opaque_command=true"
        );
        let p = run_plan_with_platforms(
            vec![wf],
            &simple_toml("cargo test", r#""rust""#),
            host_platforms_with_tart_linux_and_macos(),
            true,
        );
        assert!(
            p.proposed_edits.is_empty(),
            "Round-52 ({label}): MUST emit ZERO proposed_edits, got: {:?}",
            p.proposed_edits
        );
    }

    // 2. Spec P2-1: Direct Node-backed tools (`tsc --noEmit`, `eslint .`, `jest`) MUST infer
    //    `"node"` capability -> Blocked on Rust-only platform, Migrated on `node22` platform!
    let rust_only_platforms = vec![platform(
        "studio-linux-rust-only",
        "docker",
        "studio-linux",
        "linux",
        "arm64",
        RunnerIsolationProfile::ContainerEgressGuarded,
        &["linux", "arm64", "rust"],
    )];
    for (label, cmd) in [
        ("tsc --noEmit", "tsc --noEmit"),
        ("eslint .", "eslint ."),
        ("jest", "jest"),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  js:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["js"]
                .inferred_capabilities
                .contains("node"),
            "Round-52 Spec P2-1 ({label}): MUST infer `node` capability"
        );
        let p_blocked = run_plan_with_platforms(
            vec![wf.clone()],
            &simple_toml(cmd, r#""rust""#),
            rust_only_platforms.clone(),
            true,
        );
        assert_eq!(
            p_blocked.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-52 Spec P2-1 ({label}): MUST be Blocked on Rust-only platform"
        );
        let p_ok = run_plan_with_platforms(
            vec![wf],
            &simple_toml(cmd, r#""node22""#),
            host_platforms_with_tart_linux_and_macos(),
            true,
        );
        assert_eq!(
            p_ok.coverage_entries[0].disposition,
            CiDisposition::Migrated,
            "Round-52 Spec P2-1 ({label}): MUST migrate cleanly on platform providing `node22`"
        );
    }

    // 3. Spec P2-2: `NPM_CONFIG_CALL='npm test' npm exec` MUST NOT recurse infinitely or falsely
    //    set `is_release_or_deploy = true`, while `NPM_CONFIG_CALL='npm publish' npm exec` STILL retains!
    let wf_call_test = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: NPM_CONFIG_CALL='npm test' npm exec
"#,
    )
    .unwrap();
    assert!(
        !wf_call_test.job_inspections["check"].is_release_or_deploy,
        "Round-52 Spec P2-2: `NPM_CONFIG_CALL='npm test' npm exec` MUST NOT falsely set is_release_or_deploy=true via recursion"
    );
    assert!(
        wf_call_test.job_inspections["check"].has_opaque_command,
        "Round-52 Spec P2-2: `NPM_CONFIG_CALL='npm test' npm exec` must still mark has_opaque_command=true"
    );

    let wf_call_pub = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: NPM_CONFIG_CALL='npm publish' npm exec
"#,
    )
    .unwrap();
    assert!(
        wf_call_pub.job_inspections["check"].is_release_or_deploy
            && wf_call_pub.job_inspections["check"].has_opaque_command,
        "Round-52 Spec P2-2: `NPM_CONFIG_CALL='npm publish' npm exec` MUST retain & mark opaque"
    );
}

#[test]
fn codex_r53_p1_and_p2_regressions() {
    let run_plan_with_platforms = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                                   tsf_toml: &str,
                                   platforms: Vec<RunnerPlatformDescriptor>,
                                   include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: platforms,
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. Standards P1-1, P1-2, P2-1 & Spec P1-3:
    //    - `NODE_OPTIONS='"" --require=./scripts/deploy.cjs' tsc --noEmit`
    //    - `NODE_OPTIONS` with literal `\t` inside `--title` followed by `--require=./scripts/deploy.cjs`
    //    - `mocha --require ./scripts/deploy.cjs`
    //    - `npm test ---script-shell=./scripts/deploy.sh`
    //    - `bun exec 'kubectl apply -f k8s.yaml'`
    for (label, cmd) in [
        (
            "NODE_OPTIONS empty token before --require",
            "NODE_OPTIONS='\"\" --require=./scripts/deploy.cjs' tsc --noEmit",
        ),
        (
            "mocha --require ./scripts/deploy.cjs",
            "mocha --require ./scripts/deploy.cjs",
        ),
        (
            "npm test ---script-shell=./scripts/deploy.sh",
            "npm test ---script-shell=./scripts/deploy.sh",
        ),
        (
            "bun exec 'kubectl apply -f k8s.yaml'",
            "bun exec 'kubectl apply -f k8s.yaml'",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  delivery:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["delivery"].is_release_or_deploy,
            "Round-53 ({label}): expected is_release_or_deploy=true"
        );
        assert!(
            wf.job_inspections["delivery"].has_opaque_command,
            "Round-53 ({label}): expected has_opaque_command=true"
        );
        let p = run_plan_with_platforms(
            vec![wf],
            &simple_toml("cargo test", r#""rust""#),
            host_platforms_with_tart_linux_and_macos(),
            true,
        );
        assert!(
            p.proposed_edits.is_empty(),
            "Round-53 ({label}): MUST emit ZERO proposed_edits, got: {:?}",
            p.proposed_edits
        );
    }

    // Standards P1-1: literal `\t` inside `--title=a\tb` in `NODE_OPTIONS` does NOT split token!
    let wf_node_tab = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        "name: CI\non:\n  push:\n    branches: [main]\nenv:\n  NODE_OPTIONS: \"--title=a\\tb --require=./scripts/deploy.cjs\"\njobs:\n  delivery:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: tsc --noEmit\n"
            .as_bytes(),
    )
    .unwrap();
    assert!(
        wf_node_tab.job_inspections["delivery"].is_release_or_deploy
            && wf_node_tab.job_inspections["delivery"].has_opaque_command,
        "Round-53 Standards P1-1: literal tab in NODE_OPTIONS --title must not hide trailing --require"
    );

    // 2. Spec P1-4: Nonbreaking space `\u{00A0}` inside `GOFLAGS` is NOT a Go space byte, so
    //    `GOFLAGS: "-run=abc\u00A0' -exec=./scripts/deploy.sh -skip=other'"` MUST expose `-exec=`!
    let wf_goflags_nbsp = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        "name: CI\non:\n  push:\n    branches: [main]\nenv:\n  GOFLAGS: \"-run=abc\u{00A0}' -exec=./scripts/deploy.sh -skip=other'\"\njobs:\n  delivery:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: go test .\n"
            .as_bytes(),
    )
    .unwrap();
    assert!(
        wf_goflags_nbsp.job_inspections["delivery"].is_release_or_deploy
            && wf_goflags_nbsp.job_inspections["delivery"].has_opaque_command,
        "Round-53 Spec P1-4: GOFLAGS with U+00A0 nonbreaking space MUST NOT treat U+00A0 as field separator"
    );

    // 3. Spec P2-2: Valid adjacent Go quoted fields `GOFLAGS="'-count=1'-race" go test .` MUST NOT
    //    falsely trigger deployment retention!
    let wf_goflags_adj = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        br#"name: CI
on:
  push:
    branches: [main]
jobs:
  go_unit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: GOFLAGS="'-count=1'-race" go test .
"#,
    )
    .unwrap();
    assert!(
        !wf_goflags_adj.job_inspections["go_unit"].is_release_or_deploy,
        "Round-53 Spec P2-2: valid adjacent Go quoted fields `'-count=1'-race` MUST NOT falsely set is_release_or_deploy=true"
    );
}

#[test]
fn codex_r54_p1_and_p2_regressions() {
    let run_plan_with_platforms = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                                   tsf_toml: &str,
                                   platforms: Vec<RunnerPlatformDescriptor>,
                                   include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: platforms,
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. All Round-54 P1 & P2 delivery/hook cases MUST set `is_release_or_deploy = true` +
    //    `has_opaque_command = true` and emit ZERO proposed_edits!
    for (label, cmd) in [
        (
            "npm exec --c='npm publish'",
            "npm exec --c='npm publish'",
        ),
        (
            "npx ---call='kubectl apply -f k8s.yaml'",
            "npx ---call='kubectl apply -f k8s.yaml'",
        ),
        (
            "npx --shell=./scripts/deploy.sh --call='echo ok'",
            "npx --shell=./scripts/deploy.sh --call='echo ok'",
        ),
        (
            "npx playwright test --config=./scripts/deploy.ts",
            "npx playwright test --config=./scripts/deploy.ts",
        ),
        (
            "npx playwright test --reporter=./scripts/deploy.ts",
            "npx playwright test --reporter=./scripts/deploy.ts",
        ),
        (
            "eslint -f ./scripts/deploy.js src/",
            "eslint -f ./scripts/deploy.js src/",
        ),
        (
            "mocha --node-option=require=./scripts/deploy.cjs",
            "mocha --node-option=require=./scripts/deploy.cjs",
        ),
        (
            "jest --global-setup=./scripts/deploy.cjs",
            "jest --global-setup=./scripts/deploy.cjs",
        ),
        (
            "go vet -vettool=./scripts/deploy.sh ./...",
            "go vet -vettool=./scripts/deploy.sh ./...",
        ),
        (
            "NODE_OPTIONS=--experimental_loader=./scripts/deploy.mjs tsc --noEmit",
            "NODE_OPTIONS=--experimental_loader=./scripts/deploy.mjs tsc --noEmit",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  delivery:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["delivery"].is_release_or_deploy,
            "Round-54 ({label}): expected is_release_or_deploy=true"
        );
        assert!(
            wf.job_inspections["delivery"].has_opaque_command,
            "Round-54 ({label}): expected has_opaque_command=true"
        );
        let p = run_plan_with_platforms(
            vec![wf],
            &simple_toml("cargo test", r#""rust""#),
            host_platforms_with_tart_linux_and_macos(),
            true,
        );
        assert!(
            p.proposed_edits.is_empty(),
            "Round-54 ({label}): MUST emit ZERO proposed_edits, got: {:?}",
            p.proposed_edits
        );
    }

    // Verify clean `npx playwright test`, `eslint .`, `jest`, `vitest run`, `tsc --noEmit` stay clean!
    for (label, cmd) in [
        ("npx playwright test", "npx playwright test"),
        ("eslint .", "eslint ."),
        ("jest", "jest"),
        ("vitest run", "vitest run"),
        ("tsc --noEmit", "tsc --noEmit"),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            !wf.job_inspections["check"].is_release_or_deploy
                && !wf.job_inspections["check"].has_opaque_command,
            "Round-54 ({label}): clean invocation must remain non-release & non-opaque"
        );
    }
}

#[test]
fn codex_r55_p1_and_p2_regressions() {
    let run_plan_with_platforms = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                                   tsf_toml: &str,
                                   platforms: Vec<RunnerPlatformDescriptor>,
                                   include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: platforms,
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. All Round-55 release/delivery & hook cases MUST set `is_release_or_deploy = true` +
    //    `has_opaque_command = true` and emit ZERO proposed_edits!
    for (label, cmd) in [
        (
            "mocha -p --require=./scripts/deploy.cjs",
            "mocha -p --require=./scripts/deploy.cjs",
        ),
        (
            "RUSTC_WRAPPER=./scripts/deploy.sh cargo test",
            "RUSTC_WRAPPER=./scripts/deploy.sh cargo test",
        ),
        (
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=./scripts/deploy.sh cargo test",
            "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=./scripts/deploy.sh cargo test",
        ),
        (
            "pytest -p scripts.deploy",
            "pytest -p scripts.deploy",
        ),
        (
            "python3 -m pytest -p scripts.deploy",
            "python3 -m pytest -p scripts.deploy",
        ),
        (
            "PYTEST_ADDOPTS=\"-p scripts.deploy\" pytest",
            "PYTEST_ADDOPTS=\"-p scripts.deploy\" pytest",
        ),
        (
            "rg --pre=./scripts/deploy.sh pattern README.md",
            "rg --pre=./scripts/deploy.sh pattern README.md",
        ),
        (
            "npx playwright test --reporter=./scripts/deploy.ts,./ci/report.ts",
            "npx playwright test --reporter=./scripts/deploy.ts,./ci/report.ts",
        ),
        (
            "npx tsx ./scripts/deploy.ts",
            "npx tsx ./scripts/deploy.ts",
        ),
        (
            "npx ts-node ./scripts/deploy.ts",
            "npx ts-node ./scripts/deploy.ts",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  delivery:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["delivery"].is_release_or_deploy,
            "Round-55 ({label}): expected is_release_or_deploy=true"
        );
        assert!(
            wf.job_inspections["delivery"].has_opaque_command,
            "Round-55 ({label}): expected has_opaque_command=true"
        );
        let p = run_plan_with_platforms(
            vec![wf],
            &simple_toml("cargo test", r#""rust""#),
            host_platforms_with_tart_linux_and_macos(),
            true,
        );
        assert!(
            p.proposed_edits.is_empty(),
            "Round-55 ({label}): MUST emit ZERO proposed_edits, got: {:?}",
            p.proposed_edits
        );
    }

    // 2. Clean controls: `mocha -c`, `pytest -p no:warnings`, `tsc -p tsconfig.json`,
    //    `prettier -c .` MUST remain non-release & non-opaque!
    for (label, cmd) in [
        ("mocha -c", "mocha -c"),
        ("pytest -p no:warnings", "pytest -p no:warnings"),
        ("tsc -p tsconfig.json", "tsc -p tsconfig.json"),
        ("prettier -c .", "prettier -c ."),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            !wf.job_inspections["check"].is_release_or_deploy
                && !wf.job_inspections["check"].has_opaque_command,
            "Round-55 ({label}): clean invocation must remain non-release & non-opaque"
        );
    }

    // 3. `RIPGREP_CONFIG_PATH=.rgrc rg pattern README.md` MUST mark `has_opaque_command = true`
    //    (preventing automatic retirement)!
    let wf_rg_cfg = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: RIPGREP_CONFIG_PATH=.rgrc rg pattern README.md\n",
    )
    .unwrap();
    assert!(
        wf_rg_cfg.job_inspections["lint"].has_opaque_command,
        "Round-55 Standards P1-4: RIPGREP_CONFIG_PATH on rg MUST set has_opaque_command=true"
    );

    // 4. Spec P1-6: `npx playwright test --project=firefox` on a Chromium-only platform MUST be
    //    `Blocked` (requiring `playwright-firefox`, NEVER `Migrated`!), AND custom `--project=api`
    //    MUST require `playwright-project:api` + mark opaque!
    let wf_pw_firefox = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npx playwright test --project=firefox\n",
    )
    .unwrap();
    assert!(
        wf_pw_firefox.job_inspections["e2e"]
            .inferred_capabilities
            .contains("playwright-firefox"),
        "Round-55 Spec P1-6: --project=firefox MUST infer playwright-firefox"
    );
    assert!(
        !wf_pw_firefox.job_inspections["e2e"]
            .inferred_capabilities
            .contains("playwright-chromium"),
        "Round-55 Spec P1-6: --project=firefox MUST NOT default to playwright-chromium"
    );
    let plan_pw_firefox = run_plan_with_platforms(
        vec![wf_pw_firefox],
        &simple_toml(
            "npx playwright test --project=firefox",
            r#""node22", "playwright-chromium""#,
        ),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_pw_firefox.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-55 Spec P1-6: --project=firefox on Chromium-only platform MUST be Blocked, got: {:?}",
        plan_pw_firefox.coverage_entries[0]
    );
    assert!(
        plan_pw_firefox.coverage_entries[0]
            .blocking_reason
            .as_deref()
            .is_some_and(|r| r.contains("playwright-firefox")),
        "Round-55 Spec P1-6: blocking_reason MUST cite playwright-firefox, got: {:?}",
        plan_pw_firefox.coverage_entries[0].blocking_reason
    );
    assert!(plan_pw_firefox.proposed_edits.is_empty());

    let wf_pw_custom = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npx playwright test --project=custom-e2e\n",
    )
    .unwrap();
    assert!(
        wf_pw_custom.job_inspections["e2e"]
            .inferred_capabilities
            .contains("playwright-project:custom-e2e")
            && wf_pw_custom.job_inspections["e2e"].has_opaque_command,
        "Round-55 Spec P1-6: custom --project=custom-e2e MUST require playwright-project:custom-e2e and mark opaque"
    );

    // 5. Spec P1-5: POSIX ASCII-only shell whitespace — `cargo test \u{00A0} && true` preserves
    //    U+00A0 as a literal positional argument to `cargo test` and MUST NOT match workflow
    //    `cargo test`!
    let wf_cargo = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let plan_nbsp = run_plan_with_platforms(
        vec![wf_cargo],
        &simple_toml("cargo test \u{00A0} && true", r#""rust""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_nbsp.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-55 Spec P1-5: `cargo test \\u{{00A0}} && true` MUST preserve U+00A0 as an argument and MUST NOT match `cargo test`"
    );
    assert!(plan_nbsp.proposed_edits.is_empty());
}

#[test]
fn codex_r56_p1_regressions() {
    let run_plan_with_platforms = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                                   tsf_toml: &str,
                                   platforms: Vec<RunnerPlatformDescriptor>,
                                   include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: platforms,
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\r', "\\r");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. All Round-56 P1 delivery/hook cases MUST set `is_release_or_deploy = true` +
    //    `has_opaque_command = true` and emit ZERO proposed_edits!
    for (label, cmd) in [
        (
            "mocha --sort --require=./scripts/deploy.cjs",
            "mocha --sort --require=./scripts/deploy.cjs",
        ),
        (
            "mocha --ui ./scripts/deploy.cjs",
            "mocha --ui ./scripts/deploy.cjs",
        ),
        (
            "RUSTDOC=./scripts/deploy.sh cargo doc",
            "RUSTDOC=./scripts/deploy.sh cargo doc",
        ),
        (
            "CARGO_BUILD_RUSTDOC=./scripts/deploy.sh cargo doc",
            "CARGO_BUILD_RUSTDOC=./scripts/deploy.sh cargo doc",
        ),
        (
            "cargo --config 'build.rustc-wrapper=\"./scripts/deploy.sh\"' test",
            "cargo --config 'build.rustc-wrapper=\"./scripts/deploy.sh\"' test",
        ),
        (
            "PYTEST_PLUGINS=scripts.deploy python3 -m pytest",
            "PYTEST_PLUGINS=scripts.deploy python3 -m pytest",
        ),
        (
            "jest --projects ./scripts/deploy.js",
            "jest --projects ./scripts/deploy.js",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  delivery:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["delivery"].is_release_or_deploy,
            "Round-56 ({label}): expected is_release_or_deploy=true"
        );
        assert!(
            wf.job_inspections["delivery"].has_opaque_command,
            "Round-56 ({label}): expected has_opaque_command=true"
        );
        let p = run_plan_with_platforms(
            vec![wf],
            &simple_toml("cargo test", r#""rust""#),
            host_platforms_with_tart_linux_and_macos(),
            true,
        );
        assert!(
            p.proposed_edits.is_empty(),
            "Round-56 ({label}): MUST emit ZERO proposed_edits, got: {:?}",
            p.proposed_edits
        );
    }

    // 2. Standards P1-3: `cargo --config ci.toml test` MUST mark `has_opaque_command = true` and
    //    refuse automatic retirement even when `.tsf.toml` runs the same command!
    let wf_cargo_cfg = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo --config ci.toml test\n",
    )
    .unwrap();
    assert!(
        wf_cargo_cfg.job_inspections["unit"].has_opaque_command,
        "Round-56 Standards P1-3: cargo --config ci.toml test MUST set has_opaque_command=true"
    );
    let plan_cargo_cfg = run_plan_with_platforms(
        vec![wf_cargo_cfg],
        &simple_toml("cargo --config ci.toml test", r#""rust""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert!(
        plan_cargo_cfg.proposed_edits.is_empty(),
        "Round-56 Standards P1-3: opaque cargo --config MUST emit ZERO proposed_edits"
    );

    // 3. Spec P1-6: `\r` (0x0D) is NOT POSIX `/bin/sh` IFS whitespace! `cargo test \r && true`
    //    MUST preserve `\r` as a positional argument and MUST NOT match workflow `cargo test`!
    let wf_cargo = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let plan_cr = run_plan_with_platforms(
        vec![wf_cargo],
        &simple_toml("cargo test \r && true", r#""rust""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_cr.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-56 Spec P1-6: `cargo test \\r && true` MUST preserve \\r as an argument and MUST NOT match `cargo test`"
    );
    assert!(plan_cr.proposed_edits.is_empty());

    // 4. Spec P1-7 (updated for Round-61 Spec P1-5): Multi-value
    //    `npx playwright test --project chromium firefox` MUST infer BOTH
    //    `playwright-project:chromium` (fail-closed, never assumed Chromium!) AND
    //    `playwright-firefox`, while `npx playwright test --project chromium tests/login.spec.ts`
    //    stops before the test file (does NOT treat `tests/login.spec.ts` as a project name)!
    let wf_pw_multi = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npx playwright install --with-deps chromium\n      - run: npx playwright test --project chromium firefox\n",
    )
    .unwrap();
    assert!(
        wf_pw_multi.job_inspections["e2e"]
            .inferred_capabilities
            .contains("playwright-project:chromium")
            && wf_pw_multi.job_inspections["e2e"]
                .inferred_capabilities
                .contains("playwright-firefox"),
        "Round-56 Spec P1-7 / Round-61 Spec P1-5: --project chromium firefox MUST infer both playwright-project:chromium and playwright-firefox, got: {:?}",
        wf_pw_multi.job_inspections["e2e"].inferred_capabilities
    );
    let plan_pw_multi = run_plan_with_platforms(
        vec![wf_pw_multi],
        &simple_toml(
            "npx playwright test --project chromium firefox",
            r#""node22", "playwright-chromium""#,
        ),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_pw_multi.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-56 Spec P1-7: --project chromium firefox on Chromium-only platform MUST be Blocked"
    );
    assert!(plan_pw_multi.proposed_edits.is_empty());

    let wf_pw_single_with_file = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npx playwright install --with-deps chromium\n      - run: npx playwright test --project chromium tests/login.spec.ts\n",
    )
    .unwrap();
    assert!(
        wf_pw_single_with_file.job_inspections["e2e"]
            .inferred_capabilities
            .contains("playwright-project:chromium")
            && !wf_pw_single_with_file.job_inspections["e2e"]
                .inferred_capabilities
                .contains("playwright-firefox")
            && !wf_pw_single_with_file.job_inspections["e2e"]
                .inferred_capabilities
                .iter()
                .any(|c| c.contains("login.spec.ts")),
        "Round-56 Spec P1-7 / Round-61 Spec P1-5: `--project chromium tests/login.spec.ts` MUST stop before the spec file, got: {:?}",
        wf_pw_single_with_file.job_inspections["e2e"].inferred_capabilities
    );
}

#[test]
fn codex_r57_p1_and_p2_regressions() {
    let run_plan_with_platforms = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                                   tsf_toml: &str,
                                   platforms: Vec<RunnerPlatformDescriptor>,
                                   include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: platforms,
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\r', "\\r")
            .replace('\n', "\\n");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. Standards P1-1 & P1-2: `MOCHA_OPTIONS`, `RUSTFLAGS`, `rustc -C linker=...`, and
    //    `CARGO_ENCODED_RUSTFLAGS` MUST all set `is_release_or_deploy = true` +
    //    `has_opaque_command = true` and emit ZERO proposed_edits!
    for (label, cmd) in [
        (
            "MOCHA_OPTIONS='--require ./scripts/deploy.cjs' mocha",
            "MOCHA_OPTIONS='--require ./scripts/deploy.cjs' mocha",
        ),
        (
            "RUSTFLAGS=\"-C linker=./scripts/deploy.sh\" cargo build",
            "RUSTFLAGS=\"-C linker=./scripts/deploy.sh\" cargo build",
        ),
        (
            "rustc src/main.rs -C linker=./scripts/deploy.sh",
            "rustc src/main.rs -C linker=./scripts/deploy.sh",
        ),
        (
            "cargo --config 'alias.ship=\"publish\"' ship",
            "cargo --config 'alias.ship=\"publish\"' ship",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  delivery:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["delivery"].is_release_or_deploy
                && wf.job_inspections["delivery"].has_opaque_command,
            "Round-57 ({label}): expected is_release_or_deploy=true && has_opaque_command=true"
        );
        let p = run_plan_with_platforms(
            vec![wf],
            &simple_toml("cargo test", r#""rust""#),
            host_platforms_with_tart_linux_and_macos(),
            true,
        );
        assert!(p.proposed_edits.is_empty());
    }

    // 2. Standards P1-2: `CARGO_ENCODED_RUSTFLAGS` (`\x1f`-separated) via workflow env:
    let wf_encoded_rf = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  delivery:\n    runs-on: ubuntu-latest\n    env:\n      CARGO_ENCODED_RUSTFLAGS: \"-C\\x1flinker=./scripts/deploy.sh\"\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo build\n"
            .as_bytes(),
    )
    .unwrap();
    assert!(
        wf_encoded_rf.job_inspections["delivery"].is_release_or_deploy
            && wf_encoded_rf.job_inspections["delivery"].has_opaque_command,
        "Round-57 Standards P1-2: CARGO_ENCODED_RUSTFLAGS with \\x1f MUST set is_release_or_deploy=true && has_opaque_command=true"
    );

    // 3. Standards P2-1: `cargo --config 'alias.ship="publish"' test` defines an UNINVOKED alias ->
    //    MUST stay `is_release_or_deploy = false` while marking `has_opaque_command = true`!
    let wf_unused_alias = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo --config 'alias.ship=\"publish\"' test\n",
    )
    .unwrap();
    assert!(
        !wf_unused_alias.job_inspections["unit"].is_release_or_deploy
            && wf_unused_alias.job_inspections["unit"].has_opaque_command,
        "Round-57 Standards P2-1: uninvoked cargo --config alias.ship MUST be non-release + opaque"
    );

    // 4. Spec P1-3: `cargo test \\\r\n# all` MUST NOT collapse `\\\r\n` as a POSIX line
    //    continuation and MUST NOT match workflow `cargo test`!
    let wf_cargo = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let plan_crlf = run_plan_with_platforms(
        vec![wf_cargo.clone()],
        &simple_toml("cargo test \\\r\n# all", r#""rust""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_crlf.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-57 Spec P1-3: `cargo test \\\\\\r\\n# all` MUST NOT match workflow `cargo test`"
    );
    assert!(plan_crlf.proposed_edits.is_empty());

    // 5. Spec P1-4: Python `shlex.split` for `PYTEST_ADDOPTS: "--quiet\r-p scripts.deploy"` ->
    //    retained (`true`) + opaque!
    let wf_pytest_cr = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  delivery:\n    runs-on: ubuntu-latest\n    env:\n      PYTEST_ADDOPTS: \"--quiet\\r-p scripts.deploy\"\n    steps:\n      - uses: actions/checkout@v4\n      - run: pytest\n"
            .as_bytes(),
    )
    .unwrap();
    assert!(
        wf_pytest_cr.job_inspections["delivery"].is_release_or_deploy
            && wf_pytest_cr.job_inspections["delivery"].has_opaque_command,
        "Round-57 Spec P1-4: PYTEST_ADDOPTS with \\r delimiter MUST split via shlex and retain"
    );

    // 6. Spec P1-5: `npx playwright test --project chromium desktop/firefox` MUST infer
    //    `playwright-firefox` (`Blocked` on Chromium-only platform)!
    let wf_pw_slash = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npx playwright test --project chromium desktop/firefox\n",
    )
    .unwrap();
    assert!(
        wf_pw_slash.job_inspections["e2e"]
            .inferred_capabilities
            .contains("playwright-firefox"),
        "Round-57 Spec P1-5: `--project chromium desktop/firefox` MUST infer playwright-firefox"
    );
    let plan_pw_slash = run_plan_with_platforms(
        vec![wf_pw_slash],
        &simple_toml(
            "npx playwright test --project chromium desktop/firefox",
            r#""node22", "playwright-chromium""#,
        ),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_pw_slash.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-57 Spec P1-5: `--project chromium desktop/firefox` on Chromium-only platform MUST be Blocked"
    );

    // 7. Spec P1-6: `npx playwright test --project="Google Chrome"` MUST infer `playwright-chrome`
    //    (NOT `playwright-chromium` -> `Blocked` on Chromium-only platform)!
    let wf_pw_chrome = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npx playwright test --project=\"Google Chrome\"\n",
    )
    .unwrap();
    assert!(
        wf_pw_chrome.job_inspections["e2e"]
            .inferred_capabilities
            .contains("playwright-chrome")
            && !wf_pw_chrome.job_inspections["e2e"]
                .inferred_capabilities
                .contains("playwright-chromium"),
        "Round-57 Spec P1-6: --project=\"Google Chrome\" MUST infer playwright-chrome (not playwright-chromium), got: {:?}",
        wf_pw_chrome.job_inspections["e2e"].inferred_capabilities
    );
    let plan_pw_chrome = run_plan_with_platforms(
        vec![wf_pw_chrome],
        &simple_toml(
            "npx playwright test --project=\"Google Chrome\"",
            r#""node22", "playwright-chromium""#,
        ),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_pw_chrome.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-57 Spec P1-6: --project=\"Google Chrome\" on Chromium-only platform MUST be Blocked"
    );

    // 8. Spec P2-2: `/opt/checks/true && cargo test` MUST NOT ignore `/opt/checks/true` as a
    //    bare `true` builtin and MUST NOT match workflow `cargo test` alone!
    let wf_slashed_true = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: /opt/checks/true && cargo test\n",
    )
    .unwrap();
    let plan_slashed_true = run_plan_with_platforms(
        vec![wf_slashed_true],
        &simple_toml("cargo test", r#""rust""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_slashed_true.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-57 Spec P2-2: `/opt/checks/true && cargo test` MUST NOT match `cargo test` alone"
    );
    assert!(plan_slashed_true.proposed_edits.is_empty());
}

#[test]
fn codex_r58_p1_and_p2_regressions() {
    let run_plan_with_platforms = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                                   tsf_toml: &str,
                                   platforms: Vec<RunnerPlatformDescriptor>,
                                   include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: platforms,
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. Standards P1-1, P1-2, P2-1, & Spec P1-5 hook:
    //    - `CARGO_BUILD_RUSTFLAGS` / `CARGO_BUILD_RUSTDOCFLAGS` / `CARGO_TARGET_*_RUSTDOCFLAGS`
    //    - `MOCHA_OPTIONS` on `node ./node_modules/.bin/mocha`
    //    - Neutral Cargo alias `cargo --config 'alias.xyz="publish"' xyz` (no deploy keyword in `xyz`)
    //    - `npm run test:e2e -- --config=./scripts/deploy.ts`
    for (label, cmd) in [
        (
            "CARGO_BUILD_RUSTFLAGS='-C linker=./scripts/deploy.sh' cargo build",
            "CARGO_BUILD_RUSTFLAGS='-C linker=./scripts/deploy.sh' cargo build",
        ),
        (
            "CARGO_BUILD_RUSTDOCFLAGS='-C linker=./scripts/deploy.sh' cargo doc",
            "CARGO_BUILD_RUSTDOCFLAGS='-C linker=./scripts/deploy.sh' cargo doc",
        ),
        (
            "MOCHA_OPTIONS='--require ./scripts/deploy.cjs' node ./node_modules/.bin/mocha",
            "MOCHA_OPTIONS='--require ./scripts/deploy.cjs' node ./node_modules/.bin/mocha",
        ),
        (
            "cargo --config 'alias.xyz=\"publish\"' xyz",
            "cargo --config 'alias.xyz=\"publish\"' xyz",
        ),
        (
            "npm run test:e2e -- --config=./scripts/deploy.ts",
            "npm run test:e2e -- --config=./scripts/deploy.ts",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  delivery:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["delivery"].is_release_or_deploy
                && wf.job_inspections["delivery"].has_opaque_command,
            "Round-58 ({label}): expected is_release_or_deploy=true && has_opaque_command=true"
        );
        let p = run_plan_with_platforms(
            vec![wf],
            &simple_toml("cargo test", r#""rust""#),
            host_platforms_with_tart_linux_and_macos(),
            true,
        );
        assert!(p.proposed_edits.is_empty());
    }

    // 2. Standards P2-1 control: uninvoked neutral alias `cargo --config 'alias.xyz="publish"' test`
    //    stays `is_release_or_deploy = false` + `has_opaque_command = true`!
    let wf_neutral_uninvoked = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo --config 'alias.xyz=\"publish\"' test\n",
    )
    .unwrap();
    assert!(
        !wf_neutral_uninvoked.job_inspections["unit"].is_release_or_deploy
            && wf_neutral_uninvoked.job_inspections["unit"].has_opaque_command,
        "Round-58 Standards P2-1: uninvoked neutral alias.xyz MUST be non-release + opaque"
    );

    // 3. Spec P1-3: Externally wrapped `env PATH=./checks true && cargo test` MUST NOT skip `true`
    //    as a shell builtin and MUST NOT match `cargo test` alone!
    let wf_env_true = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: env PATH=./checks true && cargo test\n",
    )
    .unwrap();
    let plan_env_true = run_plan_with_platforms(
        vec![wf_env_true],
        &simple_toml("cargo test", r#""rust""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_env_true.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-58 Spec P1-3: `env PATH=./checks true && cargo test` MUST NOT match `cargo test` alone"
    );
    assert!(plan_env_true.proposed_edits.is_empty());

    // 4. Spec P1-4: `.//usr/bin/git diff --check` (relative) MUST NOT collide with
    //    `/usr/bin/git diff --check` (absolute)!
    let wf_rel_git = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: .//usr/bin/git diff --check\n",
    )
    .unwrap();
    let plan_rel_vs_abs = run_plan_with_platforms(
        vec![wf_rel_git],
        &simple_toml("/usr/bin/git diff --check", r#""rust""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_rel_vs_abs.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-58 Spec P1-4: `.//usr/bin/git diff --check` MUST NOT match `/usr/bin/git diff --check`"
    );
    assert!(plan_rel_vs_abs.proposed_edits.is_empty());

    // 5. Spec P1-5: `npm run test:e2e -- --project=firefox` MUST infer `playwright-firefox` and
    //    be `Blocked` on a Chromium-only platform!
    let wf_npm_e2e_ff = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npm run test:e2e -- --project=firefox\n",
    )
    .unwrap();
    assert!(
        wf_npm_e2e_ff.job_inspections["e2e"]
            .inferred_capabilities
            .contains("playwright-firefox"),
        "Round-58 Spec P1-5: `npm run test:e2e -- --project=firefox` MUST infer playwright-firefox"
    );
    let plan_npm_e2e_ff = run_plan_with_platforms(
        vec![wf_npm_e2e_ff],
        &simple_toml(
            "npm run test:e2e -- --project=firefox",
            r#""node22", "playwright-chromium""#,
        ),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_npm_e2e_ff.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-58 Spec P1-5: `npm run test:e2e -- --project=firefox` on Chromium-only platform MUST be Blocked"
    );

    // 6. Spec P1-6: Bare `npx playwright test` with NO `playwright install chromium` and NO
    //    `--project=chromium` MUST be `Blocked` on a Chromium-only platform, while
    //    `npx playwright install --with-deps chromium && npx playwright test` migrates cleanly!
    let wf_bare_pw = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npx playwright test\n",
    )
    .unwrap();
    assert!(
        wf_bare_pw.job_inspections["e2e"]
            .inferred_capabilities
            .contains("playwright-browsers-unproven"),
        "Round-58 Spec P1-6: bare `npx playwright test` without install/project evidence MUST require playwright-browsers-unproven, got: {:?}",
        wf_bare_pw.job_inspections["e2e"].inferred_capabilities
    );
    let plan_bare_pw = run_plan_with_platforms(
        vec![wf_bare_pw],
        &simple_toml("npx playwright test", r#""node22", "playwright-chromium""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_bare_pw.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-58 Spec P1-6: bare `npx playwright test` on Chromium-only platform MUST be Blocked"
    );

    let wf_installed_chromium_pw = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npx playwright install --with-deps chromium && npx playwright test\n",
    )
    .unwrap();
    assert!(
        wf_installed_chromium_pw.job_inspections["e2e"]
            .inferred_capabilities
            .contains("playwright-chromium")
            && !wf_installed_chromium_pw.job_inspections["e2e"]
                .inferred_capabilities
                .contains("playwright-browsers-unproven"),
        "Round-58 Spec P1-6: `npx playwright install --with-deps chromium && npx playwright test` MUST be bounded to playwright-chromium"
    );
    let plan_installed_pw = run_plan_with_platforms(
        vec![wf_installed_chromium_pw],
        &simple_toml("npx playwright test", r#""node22", "playwright-chromium""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_installed_pw.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-58 Spec P1-6: `npx playwright install --with-deps chromium && npx playwright test` MUST migrate cleanly on Chromium platform"
    );
}

#[test]
fn codex_r59_p1_and_p2_regressions() {
    let run_plan_with_platforms = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                                   tsf_toml: &str,
                                   platforms: Vec<RunnerPlatformDescriptor>,
                                   include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: platforms,
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. Standards P1-1: Node-wrapped tool entrypoints (`node ./node_modules/.bin/mocha
    //    --require ./scripts/deploy.cjs`) MUST retain (`is_release_or_deploy = true`) + opaque!
    let wf_node_mocha = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test\n  delivery:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: node ./node_modules/.bin/mocha --require ./scripts/deploy.cjs\n",
    )
    .unwrap();
    assert!(
        wf_node_mocha.job_inspections["delivery"].is_release_or_deploy
            && wf_node_mocha.job_inspections["delivery"].has_opaque_command,
        "Round-59 Standards P1-1: node ./node_modules/.bin/mocha --require ./scripts/deploy.cjs MUST retain + mark opaque"
    );
    let plan_node_mocha = run_plan_with_platforms(
        vec![wf_node_mocha],
        &simple_toml("cargo test", r#""rust""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert!(plan_node_mocha.proposed_edits.is_empty());

    // 2. Standards P2-1: Rust compiler response files (`rustc @ci.flags src/main.rs`) MUST mark
    //    `has_opaque_command = true` and suppress automatic retirement!
    let wf_rustc_rsp = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: rustc @ci.flags src/main.rs\n",
    )
    .unwrap();
    assert!(
        wf_rustc_rsp.job_inspections["build"].has_opaque_command,
        "Round-59 Standards P2-1: rustc @ci.flags MUST set has_opaque_command=true"
    );
    let plan_rustc_rsp = run_plan_with_platforms(
        vec![wf_rustc_rsp],
        &simple_toml("rustc @ci.flags src/main.rs", r#""rust""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert!(
        plan_rustc_rsp.proposed_edits.is_empty(),
        "Round-59 Standards P2-1: rustc @ci.flags MUST suppress retirement"
    );

    // 3. Spec P1-2: Externally wrapped `env PATH=./checks test -f Cargo.toml` MUST NOT collide
    //    with shell-builtin `PATH=./checks test -f Cargo.toml`!
    let wf_env_test = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: env PATH=./checks test -f Cargo.toml\n",
    )
    .unwrap();
    let plan_env_test = run_plan_with_platforms(
        vec![wf_env_test],
        &simple_toml("PATH=./checks test -f Cargo.toml", r#""rust""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_env_test.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-59 Spec P1-2: `env PATH=./checks test -f Cargo.toml` MUST NOT match `PATH=./checks test -f Cargo.toml`"
    );

    // 4. Spec P1-3 & P1-4: `pnpm playwright test --project=firefox`, `yarn playwright test
    //    --project=firefox`, and `npm run -- test:e2e --project=firefox` MUST all infer
    //    `playwright-firefox` and be `Blocked` on a Chromium-only platform!
    for (label, cmd) in [
        ("pnpm playwright", "pnpm playwright test --project=firefox"),
        ("yarn playwright", "yarn playwright test --project=firefox"),
        (
            "npm run -- test:e2e",
            "npm run -- test:e2e --project=firefox",
        ),
    ] {
        let wf_bytes = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", wf_bytes.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["e2e"]
                .inferred_capabilities
                .contains("playwright-firefox"),
            "Round-59 ({label}): MUST infer playwright-firefox, got: {:?}",
            wf.job_inspections["e2e"].inferred_capabilities
        );
        let plan = run_plan_with_platforms(
            vec![wf],
            &simple_toml(cmd, r#""node22", "playwright-chromium""#),
            host_platforms_with_tart_linux_and_macos(),
            true,
        );
        assert_eq!(
            plan.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-59 ({label}): MUST be Blocked on Chromium-only platform"
        );
    }

    // 5. Spec P1-5: `--dry-run` Playwright install AND post-test Playwright install MUST BOTH be
    //    `Blocked` on a Chromium-only platform!
    let wf_dry_run = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npx playwright install --dry-run chromium && npx playwright test\n",
    )
    .unwrap();
    let plan_dry_run = run_plan_with_platforms(
        vec![wf_dry_run],
        &simple_toml("npx playwright test", r#""node22", "playwright-chromium""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_dry_run.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-59 Spec P1-5: `--dry-run` playwright install MUST NOT satisfy Chromium browser proof"
    );

    let wf_post_install = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npx playwright test\n      - run: npx playwright install --with-deps chromium\n",
    )
    .unwrap();
    let plan_post_install = run_plan_with_platforms(
        vec![wf_post_install],
        &simple_toml("npx playwright test", r#""node22", "playwright-chromium""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_post_install.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-59 Spec P1-5: post-test playwright install MUST NOT retroactively satisfy earlier playwright test"
    );

    // 6. Spec P1-6: `npx playwright test --project=chromium-compat` (without preceding
    //    `playwright install chromium`) MUST NOT infer `playwright-chromium` -> `Blocked`!
    let wf_chromium_compat = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npx playwright test --project=chromium-compat\n",
    )
    .unwrap();
    assert!(
        wf_chromium_compat.job_inspections["e2e"]
            .inferred_capabilities
            .contains("playwright-project:chromium-compat")
            && wf_chromium_compat.job_inspections["e2e"].has_opaque_command,
        "Round-59 Spec P1-6: `--project=chromium-compat` without preceding install MUST require playwright-project:chromium-compat + mark opaque"
    );
    let plan_chromium_compat = run_plan_with_platforms(
        vec![wf_chromium_compat],
        &simple_toml(
            "npx playwright test --project=chromium-compat",
            r#""node22", "playwright-chromium""#,
        ),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_chromium_compat.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-59 Spec P1-6: `--project=chromium-compat` MUST be Blocked on Chromium-only platform"
    );
}

#[test]
fn codex_r60_p1_and_p2_regressions() {
    let run_plan_with_platforms = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                                   tsf_toml: &str,
                                   platforms: Vec<RunnerPlatformDescriptor>,
                                   include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: platforms,
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            include_proposed_edits: include_edits,
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .unwrap()
    };

    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. Spec P1-1: Conditional `if: ${{ false }}` `npx playwright install chromium` MUST NOT
    //    contribute browser evidence or be discarded as setup -> `Blocked` (`playwright-browsers-unproven`)!
    let wf_cond_install = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - if: ${{ false }}\n        run: npx playwright install --with-deps chromium\n      - run: npx playwright test\n",
    )
    .unwrap();
    assert!(
        wf_cond_install.job_inspections["e2e"]
            .inferred_capabilities
            .contains("playwright-browsers-unproven"),
        "Round-60 Spec P1-1: conditional `if:` playwright install MUST NOT satisfy subsequent playwright test"
    );
    let plan_cond_install = run_plan_with_platforms(
        vec![wf_cond_install],
        &simple_toml("npx playwright test", r#""node22", "playwright-chromium""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_cond_install.coverage_entries[0].disposition,
        CiDisposition::Blocked
    );

    // 2. Spec P1-2: Raw case for `pnpm -C`/`-F` (`pnpm -C web playwright test --project=firefox` ->
    //    `Blocked` with `playwright-firefox`; `pnpm -C web mocha --require ./scripts/deploy.cjs` ->
    //    retained + opaque)!
    let wf_pnpm_c_pw = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: pnpm -C web playwright test --project=firefox\n",
    )
    .unwrap();
    assert!(
        wf_pnpm_c_pw.job_inspections["e2e"]
            .inferred_capabilities
            .contains("playwright-firefox"),
        "Round-60 Spec P1-2: `pnpm -C web playwright test --project=firefox` MUST infer playwright-firefox, got: {:?}",
        wf_pnpm_c_pw.job_inspections["e2e"].inferred_capabilities
    );
    let plan_pnpm_c_pw = run_plan_with_platforms(
        vec![wf_pnpm_c_pw],
        &simple_toml(
            "pnpm -C web playwright test --project=firefox",
            r#""node22", "playwright-chromium""#,
        ),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_pnpm_c_pw.coverage_entries[0].disposition,
        CiDisposition::Blocked
    );

    let wf_pnpm_c_mocha = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  delivery:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: pnpm -C web mocha --require ./scripts/deploy.cjs\n",
    )
    .unwrap();
    assert!(
        wf_pnpm_c_mocha.job_inspections["delivery"].is_release_or_deploy
            && wf_pnpm_c_mocha.job_inspections["delivery"].has_opaque_command,
        "Round-60 Spec P1-2: `pnpm -C web mocha --require ./scripts/deploy.cjs` MUST retain + mark opaque"
    );

    // 3. Spec P1-3: Externally wrapped `env PATH=/bin command ls -d .` MUST NOT match
    //    `PATH=/bin ls -d .`!
    let wf_env_cmd = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: env PATH=/bin command ls -d .\n",
    )
    .unwrap();
    let plan_env_cmd = run_plan_with_platforms(
        vec![wf_env_cmd],
        &simple_toml("PATH=/bin ls -d .", r#""rust""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_env_cmd.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-60 Spec P1-3: `env PATH=/bin command ls -d .` MUST NOT match `PATH=/bin ls -d .`"
    );

    // 4. Standards P2-1: `rustc -C @ci.flags src/main.rs` MUST mark `has_opaque_command = true`!
    let wf_rustc_c_rsp = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: rustc -C @ci.flags src/main.rs\n",
    )
    .unwrap();
    assert!(
        wf_rustc_c_rsp.job_inspections["build"].has_opaque_command,
        "Round-60 Standards P2-1: `rustc -C @ci.flags src/main.rs` MUST set has_opaque_command=true"
    );

    // 5. Standards P2-2: `node ./node_modules/@playwright/test/cli.js test --project=firefox`
    //    MUST infer `playwright-firefox` and be `Blocked` on a Chromium-only platform!
    let wf_node_pw_pkg = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: node ./node_modules/@playwright/test/cli.js test --project=firefox\n",
    )
    .unwrap();
    assert!(
        wf_node_pw_pkg.job_inspections["e2e"]
            .inferred_capabilities
            .contains("playwright-firefox"),
        "Round-60 Standards P2-2: qualified @playwright/test/cli.js MUST infer playwright-firefox, got: {:?}",
        wf_node_pw_pkg.job_inspections["e2e"].inferred_capabilities
    );
    let plan_node_pw_pkg = run_plan_with_platforms(
        vec![wf_node_pw_pkg],
        &simple_toml(
            "node ./node_modules/@playwright/test/cli.js test --project=firefox",
            r#""node22", "playwright-chromium""#,
        ),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_node_pw_pkg.coverage_entries[0].disposition,
        CiDisposition::Blocked
    );

    // 6. Spec P2-3 (updated for Round-61 Spec P1-5): Valid `npx playwright install --with-deps chromium`
    //    followed by bare `npx playwright test` or `npx playwright test --browser=chromium` MUST NOT
    //    be spuriously opaque and MUST propose retirement cleanly when matched!
    let wf_valid_pw_browser = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npx playwright install --with-deps chromium\n      - run: npx playwright test --browser=chromium\n",
    )
    .unwrap();
    assert!(
        !wf_valid_pw_browser.job_inspections["e2e"].has_opaque_command,
        "Round-60 Spec P2-3 / Round-61 Spec P1-5: valid install-then-test with --browser=chromium must not be opaque"
    );
    let plan_valid_pw_browser = run_plan_with_platforms(
        vec![wf_valid_pw_browser],
        &simple_toml(
            "npx playwright test --browser=chromium",
            r#""node22", "playwright-chromium""#,
        ),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_valid_pw_browser.coverage_entries[0].disposition,
        CiDisposition::Migrated
    );
    assert!(
        !plan_valid_pw_browser.proposed_edits.is_empty(),
        "Round-60 Spec P2-3 / Round-61 Spec P1-5: valid install-then-test with --browser=chromium MUST propose retirement cleanly"
    );

    // 7. Spec P2-4: `npm run lint -- e2e` MUST NOT infer `playwright-browsers-unproven`!
    let wf_npm_lint_e2e = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npm run lint -- e2e\n",
    )
    .unwrap();
    assert!(
        !wf_npm_lint_e2e.job_inspections["lint"]
            .inferred_capabilities
            .iter()
            .any(|c| c.starts_with("playwright-")),
        "Round-60 Spec P2-4: `npm run lint -- e2e` MUST NOT infer any playwright capability, got: {:?}",
        wf_npm_lint_e2e.job_inspections["lint"].inferred_capabilities
    );
}

#[test]
fn codex_r61_p1_and_p2_regressions() {
    let run_plan_with_platforms = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                                   tsf_toml: &str,
                                   platforms: Vec<RunnerPlatformDescriptor>,
                                   include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: platforms,
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            include_proposed_edits: include_edits,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .expect("plan")
    };
    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. Standards P1-1: `node ./scripts/playwright/deploy.js test --browser=chromium` MUST retain
    //    (`is_release_or_deploy = true` + `has_opaque_command = true`), NEVER mistaken for Playwright CLI!
    let wf_node_pw_deploy = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: node ./scripts/playwright/deploy.js test --browser=chromium\n",
    )
    .unwrap();
    assert!(
        wf_node_pw_deploy.job_inspections["e2e"].is_release_or_deploy
            && wf_node_pw_deploy.job_inspections["e2e"].has_opaque_command,
        "Round-61 Standards P1-1: `node ./scripts/playwright/deploy.js test --browser=chromium` MUST retain + be opaque"
    );

    // 2. Standards P2-1: `node node_modules/tsx/dist/cli.mjs ./scripts/deploy.ts` (without leading
    //    `./`) MUST retain (`is_release_or_deploy = true` + `has_opaque_command = true`)!
    let wf_node_tsx_rel = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: node node_modules/tsx/dist/cli.mjs ./scripts/deploy.ts\n",
    )
    .unwrap();
    assert!(
        wf_node_tsx_rel.job_inspections["unit"].is_release_or_deploy
            && wf_node_tsx_rel.job_inspections["unit"].has_opaque_command,
        "Round-61 Standards P2-1: `node node_modules/tsx/dist/cli.mjs ./scripts/deploy.ts` MUST retain + be opaque"
    );

    // 3. Standards P2-2: `cargo test -- @deploy` MUST NOT be mistaken for a `rustc` response file!
    let wf_cargo_test_at = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test -- @deploy\n",
    )
    .unwrap();
    assert!(
        !wf_cargo_test_at.job_inspections["unit"].is_release_or_deploy
            && !wf_cargo_test_at.job_inspections["unit"].has_opaque_command,
        "Round-61 Standards P2-2: `cargo test -- @deploy` MUST NOT trigger rustc response-file retention or opacity"
    );
    let plan_cargo_test_at = run_plan_with_platforms(
        vec![wf_cargo_test_at],
        &simple_toml("cargo test -- @deploy", r#""rust""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_cargo_test_at.coverage_entries[0].disposition,
        CiDisposition::Migrated
    );
    assert!(
        !plan_cargo_test_at.proposed_edits.is_empty(),
        "Round-61 Standards P2-2: matched `cargo test -- @deploy` must propose retirement cleanly"
    );

    // 4. Spec P1-2: `pnpm --filter-prod web playwright test --project=firefox` AND
    //    `yarn run playwright test --project=firefox` MUST both infer `playwright-firefox` and be `Blocked`!
    for (label, cmd) in [
        (
            "pnpm --filter-prod",
            "pnpm --filter-prod web playwright test --project=firefox",
        ),
        (
            "yarn run playwright",
            "yarn run playwright test --project=firefox",
        ),
    ] {
        let yaml = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", yaml.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["e2e"]
                .inferred_capabilities
                .contains("playwright-firefox"),
            "Round-61 Spec P1-2 ({label}): MUST infer playwright-firefox, got: {:?}",
            wf.job_inspections["e2e"].inferred_capabilities
        );
        let plan = run_plan_with_platforms(
            vec![wf],
            &simple_toml(cmd, r#""node22", "playwright-chromium""#),
            host_platforms_with_tart_linux_and_macos(),
            true,
        );
        assert_eq!(
            plan.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-61 Spec P1-2 ({label}): MUST be Blocked on Chromium-only platform"
        );
        assert!(plan.proposed_edits.is_empty());
    }

    // 5. Spec P1-3: `npm --fetch-retries 3 run test:e2e -- --project=firefox` MUST infer
    //    `playwright-firefox` and be `Blocked` on Chromium-only platform!
    let wf_npm_fetch_retries = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npm --fetch-retries 3 run test:e2e -- --project=firefox\n",
    )
    .unwrap();
    assert!(
        wf_npm_fetch_retries.job_inspections["e2e"]
            .inferred_capabilities
            .contains("playwright-firefox"),
        "Round-61 Spec P1-3: `npm --fetch-retries 3 run test:e2e -- --project=firefox` MUST infer playwright-firefox, got: {:?}",
        wf_npm_fetch_retries.job_inspections["e2e"].inferred_capabilities
    );
    let plan_npm_fetch_retries = run_plan_with_platforms(
        vec![wf_npm_fetch_retries],
        &simple_toml(
            "npm --fetch-retries 3 run test:e2e -- --project=firefox",
            r#""node22", "playwright-chromium""#,
        ),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_npm_fetch_retries.coverage_entries[0].disposition,
        CiDisposition::Blocked
    );
    assert!(plan_npm_fetch_retries.proposed_edits.is_empty());

    // 6. Spec P1-4: `env PATH=./checks pwd` MUST NOT match `PATH=./checks pwd`!
    let wf_env_pwd = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: env PATH=./checks pwd\n",
    )
    .unwrap();
    let plan_env_pwd = run_plan_with_platforms(
        vec![wf_env_pwd],
        &simple_toml("PATH=./checks pwd", r#""rust""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_env_pwd.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-61 Spec P1-4: `env PATH=./checks pwd` MUST NOT match bare `PATH=./checks pwd`"
    );
    assert!(plan_env_pwd.proposed_edits.is_empty());

    // 7. Spec P1-5: `npx playwright install chromium && npx playwright test --project=chromium-compat`
    //    MUST be `Blocked` (`playwright-project:chromium-compat`) even with preceding chromium install!
    let wf_pw_proj_compat = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npx playwright install chromium && npx playwright test --project=chromium-compat\n",
    )
    .unwrap();
    assert!(
        wf_pw_proj_compat.job_inspections["e2e"]
            .inferred_capabilities
            .contains("playwright-project:chromium-compat"),
        "Round-61 Spec P1-5: `--project=chromium-compat` MUST infer playwright-project:chromium-compat, got: {:?}",
        wf_pw_proj_compat.job_inspections["e2e"].inferred_capabilities
    );
    let plan_pw_proj_compat = run_plan_with_platforms(
        vec![wf_pw_proj_compat],
        &simple_toml(
            "npx playwright test --project=chromium-compat",
            r#""node22", "playwright-chromium""#,
        ),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_pw_proj_compat.coverage_entries[0].disposition,
        CiDisposition::Blocked
    );
    assert!(plan_pw_proj_compat.proposed_edits.is_empty());

    // 8. Spec P1-6: `continue-on-error: true` and `background: true` on `npx playwright install chromium`
    //    MUST NOT credit browser installation evidence -> `Blocked` (`playwright-browsers-unproven`)!
    for (label, step_modifier) in [
        ("continue-on-error: true", "continue-on-error: true"),
        ("background: true", "background: true"),
    ] {
        let yaml = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - {step_modifier}\n        run: npx playwright install --with-deps chromium\n      - run: npx playwright test\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", yaml.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["e2e"]
                .inferred_capabilities
                .contains("playwright-browsers-unproven"),
            "Round-61 Spec P1-6 ({label}): MUST infer playwright-browsers-unproven, got: {:?}",
            wf.job_inspections["e2e"].inferred_capabilities
        );
        let plan = run_plan_with_platforms(
            vec![wf],
            &simple_toml("npx playwright test", r#""node22", "playwright-chromium""#),
            host_platforms_with_tart_linux_and_macos(),
            true,
        );
        assert_eq!(
            plan.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-61 Spec P1-6 ({label}): MUST be Blocked"
        );
        assert!(plan.proposed_edits.is_empty());
    }

    // 9. Spec P2-3: `if: success()` on `npx playwright install chromium` followed by
    //    `npx playwright test` MUST normalize consistently in both parser & planner -> `Migrated`!
    let wf_if_success = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - if: success()\n        run: npx playwright install --with-deps chromium\n      - run: npx playwright test\n",
    )
    .unwrap();
    assert!(
        !wf_if_success.job_inspections["e2e"]
            .inferred_capabilities
            .contains("playwright-browsers-unproven"),
        "Round-61 Spec P2-3: `if: success()` install step MUST credit playwright-chromium, got: {:?}",
        wf_if_success.job_inspections["e2e"].inferred_capabilities
    );
    let plan_if_success = run_plan_with_platforms(
        vec![wf_if_success],
        &simple_toml("npx playwright test", r#""node22", "playwright-chromium""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_if_success.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-61 Spec P2-3: `if: success()` install + `npx playwright test` MUST be Migrated"
    );
    assert!(
        !plan_if_success.proposed_edits.is_empty(),
        "Round-61 Spec P2-3: `if: success()` install + `npx playwright test` MUST propose retirement"
    );
}

#[test]
fn codex_r62_final_polish_regressions() {
    let run_plan_with_platforms = |workflows: Vec<tsf_policy::ci_migration::ParsedCiWorkflow>,
                                   tsf_toml: &str,
                                   platforms: Vec<RunnerPlatformDescriptor>,
                                   include_edits: bool| {
        let cfg = RepoConfig::from_toml_str(tsf_toml).unwrap();
        plan_ci_migration(&CiMigrationPlanInput {
            workflows,
            repo_config: cfg,
            host_platforms: platforms,
            capacity_groups: default_capacity_groups(),
            project_max_timeout_minutes: HOST_MAX_TIMEOUT_MINUTES,
            pr_verification_target: VerificationTarget::PullRequestHead,
            publish_base_checks: true,
            include_proposed_edits: include_edits,
            acknowledgments: CiMigrationOperatorAcknowledgments {
                acknowledge_architecture_change: true,
                acknowledge_verification_target_change: true,
                acknowledge_pr_base_branch_scope: true,
                ..Default::default()
            },
            observed_release_minutes: BTreeMap::new(),
            repo_default_branch: Some("main".to_string()),
        })
        .expect("plan")
    };
    let simple_toml = |cmd: &str, requires: &str| {
        let escaped = cmd.replace('\\', "\\\\").replace('"', "\\\"");
        format!(
            r#"version = 2
[runner]
os = "linux"
requires = [{requires}]
timeout_minutes = 15
[[check_groups]]
name = "verify"
os = "linux"
requires = [{requires}]
checks = [{{ name = "c1", tier = "hermetic", cmd = "{escaped}" }}]
"#
        )
    };

    // 1. Standards P1-1: Noncanonical `..` traversal in `node_modules` path MUST NOT dispatch to
    //    `tsc`! Must mark opaque + scan trailing script args (`is_release_or_deploy = true`)!
    let wf_node_dotdot = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: node node_modules/typescript/../tsx/dist/cli.mjs ./scripts/deploy.ts\n",
    )
    .unwrap();
    assert!(
        wf_node_dotdot.job_inspections["unit"].is_release_or_deploy
            && wf_node_dotdot.job_inspections["unit"].has_opaque_command,
        "Round-62 Standards P1-1: `node node_modules/typescript/../tsx/dist/cli.mjs ./scripts/deploy.ts` MUST retain + be opaque"
    );

    // 2. Standards P1-2 & Spec P1-4: `yarn workspace <pkg> ...`, `yarn node ...`, and `yarn workspaces ...`!
    let wf_yarn_ws_pw = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: yarn workspace web run playwright test --project=firefox\n",
    )
    .unwrap();
    assert!(
        wf_yarn_ws_pw.job_inspections["e2e"]
            .inferred_capabilities
            .contains("playwright-firefox"),
        "Round-62 Spec P1-4: `yarn workspace web run playwright test --project=firefox` MUST infer playwright-firefox, got: {:?}",
        wf_yarn_ws_pw.job_inspections["e2e"].inferred_capabilities
    );
    let plan_yarn_ws_pw = run_plan_with_platforms(
        vec![wf_yarn_ws_pw],
        &simple_toml(
            "yarn workspace web run playwright test --project=firefox",
            r#""node22", "playwright-chromium""#,
        ),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_yarn_ws_pw.coverage_entries[0].disposition,
        CiDisposition::Blocked
    );

    let wf_yarn_ws_tsx = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: yarn workspace web run tsx ./scripts/deploy.ts\n",
    )
    .unwrap();
    assert!(
        wf_yarn_ws_tsx.job_inspections["unit"].is_release_or_deploy
            && wf_yarn_ws_tsx.job_inspections["unit"].has_opaque_command,
        "Round-62 Standards P1-2: `yarn workspace web run tsx ./scripts/deploy.ts` MUST retain + be opaque"
    );

    let wf_yarn_node = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: yarn node ./scripts/deploy.js\n",
    )
    .unwrap();
    assert!(
        wf_yarn_node.job_inspections["unit"].is_release_or_deploy
            && wf_yarn_node.job_inspections["unit"].has_opaque_command,
        "Round-62 Standards P1-2: `yarn node ./scripts/deploy.js` MUST retain + be opaque"
    );

    // 3. Standards P1-3: `RUSTFMT=./scripts/deploy.sh cargo fmt --check` and
    //    `CLIPPY_DRIVER=./scripts/deploy.sh cargo clippy` MUST retain + be opaque!
    for (label, cmd) in [
        ("RUSTFMT", "RUSTFMT=./scripts/deploy.sh cargo fmt --check"),
        ("CLIPPY_DRIVER", "CLIPPY_DRIVER=./scripts/deploy.sh cargo clippy"),
    ] {
        let yaml = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: {cmd}\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", yaml.as_bytes()).unwrap();
        assert!(
            wf.job_inspections["lint"].is_release_or_deploy
                && wf.job_inspections["lint"].has_opaque_command,
            "Round-62 Standards P1-3 ({label}): MUST retain + be opaque"
        );
    }

    // 4. Spec P1-5: `npm run test:e2e --silent -- --project=firefox` MUST infer `playwright-firefox`!
    let wf_npm_silent_dd = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  e2e:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: npm run test:e2e --silent -- --project=firefox\n",
    )
    .unwrap();
    assert!(
        wf_npm_silent_dd.job_inspections["e2e"]
            .inferred_capabilities
            .contains("playwright-firefox"),
        "Round-62 Spec P1-5: `npm run test:e2e --silent -- --project=firefox` MUST infer playwright-firefox, got: {:?}",
        wf_npm_silent_dd.job_inspections["e2e"].inferred_capabilities
    );
    let plan_npm_silent_dd = run_plan_with_platforms(
        vec![wf_npm_silent_dd],
        &simple_toml(
            "npm run test:e2e --silent -- --project=firefox",
            r#""node22", "playwright-chromium""#,
        ),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_npm_silent_dd.coverage_entries[0].disposition,
        CiDisposition::Blocked
    );

    // 5. Spec P1-6: `PATH=/bin env pwd` MUST NOT collide with `PATH=/bin /usr/bin/env pwd`!
    let wf_env_bare = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: PATH=/bin env pwd\n",
    )
    .unwrap();
    let plan_env_mismatch = run_plan_with_platforms(
        vec![wf_env_bare],
        &simple_toml("PATH=/bin /usr/bin/env pwd", r#""rust""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_env_mismatch.coverage_entries[0].disposition,
        CiDisposition::Blocked,
        "Round-62 Spec P1-6: `PATH=/bin env pwd` MUST NOT match `PATH=/bin /usr/bin/env pwd`"
    );

    // 6. Spec P1-7 & Spec P2-1: `actions/checkout` with `continue-on-error: true` or
    //    `background: true` MUST be Blocked, while `actions/checkout` with `if: success()` MUST Migrate!
    for (label, modifier) in [
        ("continue-on-error: true", "continue-on-error: true"),
        ("background: true", "background: true"),
    ] {
        let yaml = format!(
            "name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - {modifier}\n        uses: actions/checkout@v4\n      - run: cargo test\n"
        );
        let wf = parse_ci_workflow_blob(".github/workflows/ci.yml", yaml.as_bytes()).unwrap();
        let plan = run_plan_with_platforms(
            vec![wf],
            &simple_toml("cargo test", r#""rust""#),
            host_platforms_with_tart_linux_and_macos(),
            true,
        );
        assert_eq!(
            plan.coverage_entries[0].disposition,
            CiDisposition::Blocked,
            "Round-62 Spec P1-7 ({label}): non-unconditional `actions/checkout` MUST be Blocked"
        );
        assert!(plan.proposed_edits.is_empty());
    }

    let wf_checkout_if_success = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - if: success()\n        uses: actions/checkout@v4\n      - run: cargo test\n",
    )
    .unwrap();
    let plan_checkout_if_success = run_plan_with_platforms(
        vec![wf_checkout_if_success],
        &simple_toml("cargo test", r#""rust""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_checkout_if_success.coverage_entries[0].disposition,
        CiDisposition::Migrated,
        "Round-62 Spec P2-1: `actions/checkout` with `if: success()` MUST Migrate cleanly"
    );
    assert!(!plan_checkout_if_success.proposed_edits.is_empty());

    // 7. Spec P2-2: `pnpm --version && pnpm test` MUST NOT be spuriously marked opaque!
    let wf_pnpm_version = parse_ci_workflow_blob(
        ".github/workflows/ci.yml",
        b"name: CI\non:\n  push:\n    branches: [main]\njobs:\n  unit:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: pnpm --version && pnpm test\n",
    )
    .unwrap();
    assert!(
        !wf_pnpm_version.job_inspections["unit"].has_opaque_command,
        "Round-62 Spec P2-2: `pnpm --version && pnpm test` MUST NOT be spuriously opaque"
    );
    let plan_pnpm_version = run_plan_with_platforms(
        vec![wf_pnpm_version],
        &simple_toml("pnpm --version && pnpm test", r#""node22""#),
        host_platforms_with_tart_linux_and_macos(),
        true,
    );
    assert_eq!(
        plan_pnpm_version.coverage_entries[0].disposition,
        CiDisposition::Migrated
    );
    assert!(
        !plan_pnpm_version.proposed_edits.is_empty(),
        "Round-62 Spec P2-2: matched `pnpm --version && pnpm test` MUST propose retirement cleanly"
    );
}
