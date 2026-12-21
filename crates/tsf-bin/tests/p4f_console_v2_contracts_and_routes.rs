//! Phase 4F (`#133`) integration tests for Console API v2 side-by-side wire contracts,
//! golden v2 fixtures (with frozen v1 byte-for-byte preservation), transport-derived
//! `CallerAuthority`, provider-generated GitHub + Forgejo `web_url`s, live Execution platform
//! readiness (including degraded handling), persisted CI coverage & release advisories,
//! durable Brake publication receipts, and Local-Mac-UDS-only enforcement.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::oneshot;
use tower::ServiceExt as _;
use tsf_activities::webhook::StaticProjectsProvider;
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::keychain::InMemorySecretStore;
use tsf_adapters::ledger::{EventInsert, RunRecord, RunsLedger};
use tsf_adapters::onboarding_receipt::{
    OnboardingDryRunCheckReceipt, begin_onboarding_dry_run_attempt,
    empty_onboarding_extra_files_sha256, onboarding_dry_run_generation_path,
    onboarding_dry_run_receipt_path, publish_onboarding_dry_run_receipts_atomic_if_current,
    read_verified_onboarding_receipt_and_plan_v2,
};
use tsf_adapters::runner::RunnerError;
use tsf_adapters::runner_backend::{
    AdmittedExecutionPlan, BoxRunnerBackendFuture, CancellationToken, CleanupOutcome,
    ExecutionOutcome, ResourceOwnership, RunnerBackend, RunnerBackendRegistry, RunnerWorkload,
};
use tsf_bin::ctl_contract::{SchemaTarget, render_schema_json};
use tsf_bin::ui::auth::LOCAL_CAPABILITY_HEADER;
use tsf_bin::ui::console_routes::compute_console_schema_sha256;
use tsf_bin::ui::contract_fixtures::{
    build_golden_console_fixtures, build_golden_console_v2_fixtures,
};
use tsf_bin::ui::helper_uds::{send_http1_over_uds, spawn_console_helper_uds_server};
use tsf_bin::ui::{UiConsoleConfig, UiConsoleState, build_console_router};
use tsf_policy::ci_migration::{
    CiDisposition, CiMigrationPlan, DryRunGroupExecutionEvidence, OnboardingDryRunCheckReceiptV2,
    validate_ci_migration_plan,
};
use tsf_policy::config::{
    HostConfig, ProjectsConfig, RunnerAdapterKind, RunnerArch, RunnerOs, RunnerPlatformConfig,
};
use tsf_policy::console_contracts::{
    CallerAuthority, ConsoleContractManifest, ConsoleDevicePlatform, ConsoleMetaResponse,
    ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY, ERROR_CODE_LOCAL_UDS_REQUIRED,
    SESSION_EVENT_SCHEMA_VERSION,
};
use tsf_policy::console_contracts_v2::{
    BrakePublicationState, BrakePublicationsV2Response, CONSOLE_CONTRACT_VERSION_V2,
    ConsoleContractManifestV2, ConsoleMetaV2Response, OnboardingCiMigrationPreviewV2Response,
    PrV2ReferenceBundle, ProjectCiCoverageV2Response, ProjectsV2Response,
    RunnerPlatformsV2Response, WorkItemsV2Response, compute_console_schema_v2_sha256,
};
use tsf_policy::execution_plan::{
    PlatformId, RunnerCapabilities, RunnerCapability, RunnerIsolationProfile,
};
use tsf_policy::fault::CheckRunConclusion;
use tsf_policy::harness::QuotaReserves;
use tsf_policy::identity::{GitHostId, RepositoryRef, VerificationTarget};
use tsf_policy::trigger::{
    BrakePublicationIntent, BrakePublicationPolicy, PublicationReceipt,
    deterministic_brake_external_id,
};
use tsf_policy::webhook::CidrAllowlist;
use zeroize::Zeroizing;

const FROZEN_V1_SCHEMA_SHA256: &str =
    "3339b69e4e0f8c53a2faf9ee10c589740daccddfd1ef72e2d26be4f580db1301";

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn req_with_peer(
    method: Method,
    uri: &str,
    peer_ip: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let mut req = builder.body(Body::from(body)).unwrap();
    let ip: IpAddr = peer_ip.parse().unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(ip, 54321)));
    req
}

async fn read_json_body(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

struct StubRunnerBackend {
    cfg: RunnerPlatformConfig,
    inspect_result: Result<RunnerCapabilities, String>,
}

impl RunnerBackend for StubRunnerBackend {
    fn platform_id(&self) -> &PlatformId {
        &self.cfg.id
    }

    fn platform_config(&self) -> &RunnerPlatformConfig {
        &self.cfg
    }

    fn inspect(&self) -> BoxRunnerBackendFuture<'_, RunnerCapabilities> {
        let res = self
            .inspect_result
            .clone()
            .map_err(|msg| RunnerError::TartCommandFailed {
                args: "inspect".to_string(),
                stderr: msg,
            });
        Box::pin(async move { res })
    }

    fn execute(
        &self,
        _plan: &AdmittedExecutionPlan,
        _workload: RunnerWorkload,
        _cancel: CancellationToken,
    ) -> BoxRunnerBackendFuture<'_, ExecutionOutcome> {
        Box::pin(async {
            Err(RunnerError::TartCommandFailed {
                args: "execute".to_string(),
                stderr: "stub backend does not execute".to_string(),
            })
        })
    }

    fn reconcile(
        &self,
        _ownership: &ResourceOwnership,
    ) -> BoxRunnerBackendFuture<'_, CleanupOutcome> {
        Box::pin(async {
            Ok(CleanupOutcome {
                removed_resources: Vec::new(),
                skipped_active_resources: Vec::new(),
                errors: Vec::new(),
            })
        })
    }
}

fn test_host_config() -> HostConfig {
    HostConfig::from_toml_str(
        r#"
version = 1

[temporal]
profile = "tsf"

[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:7334"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.0/8", "192.168.3.0/24"]

[capacity]
total_ram_gib = 128
host_reserve_gib = 32
linux_pool_gib = 48
macos_slot_gib = 24
macos_slots = 2
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 60
run_archive_ceiling_gib = 40
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 1
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 15
reserve_pct_agy_3p = 15
reserve_pct_codex_chatgpt = 15

[signing]
committer_name = "tsf-factory[bot]"
committer_email = "tsf-factory@example.com"
ssh_signing_keychain_account = "tsf-ssh-sign"
codesign_cert_sha1 = "0123456789abcdef0123456789abcdef01234567"

[github]

[git_hosts.github]
adapter = "github"

[ticket_trackers.github]
adapter = "github"

[git_hosts.forgejo-local]
adapter = "forgejo"
base_url = "https://forgejo.local"
credential_account = "tsf-forgejo-factory-token"

[ticket_trackers.forgejo-local]
adapter = "forgejo"
base_url = "https://forgejo.local"
credential_account = "tsf-forgejo-factory-token"

[observability]
ops_repo = "mikeacjones/tsf-ops"
desktop_notifications = false
"#,
    )
    .expect("valid host.toml")
}

fn test_projects_config() -> ProjectsConfig {
    ProjectsConfig::from_toml_str(
        r#"
version = 1

[[projects]]
project_id = "shelfarr"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "github"

[projects.ci]
publish_base_checks = true

[[projects.repos]]
git_host = "github"
repository = "mikeacjones/shelfarr"
role = "primary"

[[projects]]
project_id = "demo-app"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "forgejo-local"
operator_acknowledged_protection_limitations = true

[[projects.repos]]
git_host = "forgejo-local"
repository = "operator/demo-app"
role = "primary"
"#,
    )
    .expect("valid projects.toml")
}

fn test_runner_registry() -> Arc<RunnerBackendRegistry> {
    let web_cfg = RunnerPlatformConfig {
        id: PlatformId::new("studio-linux-web").unwrap(),
        adapter: RunnerAdapterKind::Docker,
        runtime: Some("orbstack".into()),
        image: Some(
            "tsf-linux-web-runner@sha256:1111111111111111111111111111111111111111111111111111111111111111"
                .into(),
        ),
        allow_mutable_tag: false,
        base_image: None,
        capacity_group: "studio-linux".into(),
        os: RunnerOs::Linux,
        arch: RunnerArch::Arm64,
        isolation: RunnerIsolationProfile::ContainerEgressGuarded,
        capabilities: BTreeSet::from([
            "arm64".into(),
            "linux".into(),
            "node22".into(),
            "playwright-chromium".into(),
            "rust".into(),
        ]),
    };
    let vm_cfg = RunnerPlatformConfig {
        id: PlatformId::new("studio-linux-container-vm").unwrap(),
        adapter: RunnerAdapterKind::TartLinux,
        runtime: None,
        image: None,
        allow_mutable_tag: false,
        base_image: Some(
            "tsf-linux-docker-arm64@sha256:2222222222222222222222222222222222222222222222222222222222222222"
                .into(),
        ),
        capacity_group: "studio-linux-vm".into(),
        os: RunnerOs::Linux,
        arch: RunnerArch::Arm64,
        isolation: RunnerIsolationProfile::DisposableVmSoftnet,
        capabilities: BTreeSet::from([
            "arm64".into(),
            "container-verify".into(),
            "docker-build".into(),
            "docker-run".into(),
            "linux".into(),
        ]),
    };
    let degraded_cfg = RunnerPlatformConfig {
        id: PlatformId::new("studio-macos-xcode").unwrap(),
        adapter: RunnerAdapterKind::TartMacos,
        runtime: None,
        image: None,
        allow_mutable_tag: false,
        base_image: Some("tsf-macos-xcode-27.2".into()),
        capacity_group: "studio-macos".into(),
        os: RunnerOs::Macos,
        arch: RunnerArch::Arm64,
        isolation: RunnerIsolationProfile::DisposableVmSoftnet,
        capabilities: BTreeSet::from(["arm64".into(), "macos".into(), "xcode".into()]),
    };

    let mut reg = RunnerBackendRegistry::new();
    reg.register(Arc::new(StubRunnerBackend {
        cfg: web_cfg.clone(),
        inspect_result: Ok(RunnerCapabilities {
            platform_id: web_cfg.id.clone(),
            platform_revision: "docker:studio-linux-web:v2".into(),
            image_revision: web_cfg.image.clone().unwrap(),
            os: "linux".into(),
            arch: "arm64".into(),
            isolation: RunnerIsolationProfile::ContainerEgressGuarded,
            capabilities: BTreeSet::from([
                RunnerCapability::new("arm64").unwrap(),
                RunnerCapability::new("linux").unwrap(),
                RunnerCapability::new("node22").unwrap(),
                RunnerCapability::new("playwright-chromium").unwrap(),
                RunnerCapability::new("rust").unwrap(),
            ]),
            verified: true,
            diagnostics: Vec::new(),
        }),
    }));
    reg.register(Arc::new(StubRunnerBackend {
        cfg: vm_cfg.clone(),
        inspect_result: Ok(RunnerCapabilities {
            platform_id: vm_cfg.id.clone(),
            platform_revision: "tart-linux:studio-linux-container-vm:v1".into(),
            image_revision: vm_cfg.base_image.clone().unwrap(),
            os: "linux".into(),
            arch: "arm64".into(),
            isolation: RunnerIsolationProfile::DisposableVmSoftnet,
            capabilities: BTreeSet::from([
                RunnerCapability::new("arm64").unwrap(),
                RunnerCapability::new("container-verify").unwrap(),
                RunnerCapability::new("docker-build").unwrap(),
                RunnerCapability::new("docker-run").unwrap(),
                RunnerCapability::new("linux").unwrap(),
            ]),
            verified: true,
            diagnostics: Vec::new(),
        }),
    }));
    reg.register(Arc::new(StubRunnerBackend {
        cfg: degraded_cfg,
        inspect_result: Err("tart binary unavailable in test sandbox".into()),
    }));
    Arc::new(reg)
}

#[test]
fn golden_v2_fixtures_match_byte_for_byte_and_frozen_v1_is_untouched() {
    let root = workspace_root();

    // 1. Frozen v1 schema_sha256 and all 29 golden fixtures MUST remain 100% untouched byte-for-byte.
    let v1_sha = compute_console_schema_sha256();
    assert_eq!(v1_sha, FROZEN_V1_SCHEMA_SHA256);
    let v1_dir = root.join("testdata/console-contracts/v1");
    let v1_manifest_raw = fs::read_to_string(v1_dir.join("manifest.json")).expect("v1 manifest");
    let v1_manifest: ConsoleContractManifest =
        serde_json::from_str(&v1_manifest_raw).expect("parse v1 manifest");
    assert_eq!(v1_manifest.contract_version, 1);
    assert_eq!(v1_manifest.schema_sha256, FROZEN_V1_SCHEMA_SHA256);
    let live_v1 = build_golden_console_fixtures();
    assert_eq!(live_v1.len(), 29);
    assert_eq!(v1_manifest.fixtures.len(), 29);
    for (name, val) in &live_v1 {
        let filename = format!("{name}.json");
        let mut expected = serde_json::to_string_pretty(val).unwrap();
        expected.push('\n');
        let on_disk = fs::read_to_string(v1_dir.join(&filename)).expect(&filename);
        assert_eq!(
            on_disk, expected,
            "frozen Console v1 fixture '{filename}' drifted"
        );
        assert_eq!(
            v1_manifest.fixtures.get(&filename).map(String::as_str),
            Some(sha256_hex(on_disk.as_bytes()).as_str())
        );
    }

    // 2. Console v2 CLI schema output matches `compute_console_schema_v2_sha256()`.
    let v2_sha = compute_console_schema_v2_sha256();
    assert_ne!(v2_sha, FROZEN_V1_SCHEMA_SHA256);
    let rendered_v2_schema = render_schema_json(SchemaTarget::ConsoleApiV2);
    assert_eq!(sha256_hex(rendered_v2_schema.as_bytes()), v2_sha);

    // 3. Every Console v2 golden fixture in `testdata/console-contracts/v2/` matches live serializers byte-for-byte.
    let v2_dir = root.join("testdata/console-contracts/v2");
    let v2_manifest_raw = fs::read_to_string(v2_dir.join("manifest.json")).expect("v2 manifest");
    let v2_manifest: ConsoleContractManifestV2 =
        serde_json::from_str(&v2_manifest_raw).expect("parse v2 manifest");
    assert_eq!(v2_manifest.contract_version, CONSOLE_CONTRACT_VERSION_V2);
    assert_eq!(v2_manifest.schema_sha256, v2_sha);
    assert_eq!(
        v2_manifest.session_event_schema_version,
        SESSION_EVENT_SCHEMA_VERSION
    );

    let live_v2 = build_golden_console_v2_fixtures();
    assert_eq!(v2_manifest.fixtures.len(), live_v2.len());
    for (name, val) in &live_v2 {
        let filename = format!("{name}.json");
        let mut expected = serde_json::to_string_pretty(val).unwrap();
        expected.push('\n');
        let on_disk = fs::read_to_string(v2_dir.join(&filename))
            .unwrap_or_else(|e| panic!("missing v2 fixture {filename}: {e}"));
        assert_eq!(
            on_disk, expected,
            "Console v2 fixture '{filename}' drifted from live serializer"
        );
        assert_eq!(
            v2_manifest.fixtures.get(&filename).map(String::as_str),
            Some(sha256_hex(on_disk.as_bytes()).as_str())
        );
    }

    // 4. Deserialize every v2 fixture into its strongly-typed DTO and validate invariants.
    let meta_v2: ConsoleMetaV2Response =
        serde_json::from_str(&fs::read_to_string(v2_dir.join("meta_v2.json")).unwrap()).unwrap();
    assert_eq!(meta_v2.contract_version, 2);
    assert_eq!(meta_v2.schema_sha256, v2_sha);
    assert!(meta_v2.git_hosts.iter().any(|h| h.adapter == "github"));
    assert!(meta_v2.git_hosts.iter().any(|h| h.adapter == "forgejo"));

    let platforms_v2: RunnerPlatformsV2Response =
        serde_json::from_str(&fs::read_to_string(v2_dir.join("platforms_v2.json")).unwrap())
            .unwrap();
    assert!(
        platforms_v2
            .platforms
            .iter()
            .any(|p| p.platform_id.as_str() == "studio-linux-web" && p.verified)
    );
    assert!(
        platforms_v2
            .platforms
            .iter()
            .any(|p| p.platform_id.as_str() == "studio-linux-container-vm" && p.verified)
    );

    let projects_v2: ProjectsV2Response =
        serde_json::from_str(&fs::read_to_string(v2_dir.join("projects_v2.json")).unwrap())
            .unwrap();
    assert_eq!(projects_v2.projects.len(), 2);

    let coverage_v2: ProjectCiCoverageV2Response = serde_json::from_str(
        &fs::read_to_string(v2_dir.join("project_ci_coverage_v2.json")).unwrap(),
    )
    .unwrap();
    let plan = coverage_v2
        .latest_plan
        .as_ref()
        .expect("shelfarr golden plan");
    validate_ci_migration_plan(plan).expect("golden CiMigrationPlan must pass fail-closed validation");
    assert!(
        coverage_v2
            .coverage
            .iter()
            .any(|c| c.disposition == CiDisposition::Migrated)
    );
    assert!(
        coverage_v2
            .coverage
            .iter()
            .any(|c| c.disposition == CiDisposition::Blocked)
    );
    assert!(
        coverage_v2
            .coverage
            .iter()
            .any(|c| c.disposition == CiDisposition::Retained)
    );
    assert_eq!(coverage_v2.advisories.len(), 1);

    let brakes_v2: BrakePublicationsV2Response = serde_json::from_str(
        &fs::read_to_string(v2_dir.join("brake_publications_v2.json")).unwrap(),
    )
    .unwrap();
    assert!(brakes_v2.publications.len() >= 4);
    assert!(
        brakes_v2
            .publications
            .iter()
            .any(|b| b.state == BrakePublicationState::NotRequired
                && b.receipt.is_none()
                && b.published_sha.is_empty()
                && b.conclusion == Some(CheckRunConclusion::Success))
    );
    assert!(
        brakes_v2
            .publications
            .iter()
            .any(|b| b.conclusion == Some(CheckRunConclusion::Failure))
    );

    // Spec P2-4: `shelfarr` `release.yml` golden fixture includes `v*` tag trigger.
    let release_inv = plan
        .inventory
        .iter()
        .find(|w| w.path == ".github/workflows/release.yml")
        .expect("release.yml inventory entry");
    assert!(
        release_inv.triggers.iter().any(|t| matches!(
            t,
            tsf_policy::ci_migration::TriggerSelector::Push { tags, .. } if tags.contains("v*")
        )),
        "shelfarr release.yml golden fixture must include tags: ['v*']"
    );

    // Spec P1-2: pre-enrollment onboarding preview fixture deserializes cleanly and uses
    // domain-separated `empty_onboarding_extra_files_sha256()` (Spec P2).
    let preview_v2: OnboardingCiMigrationPreviewV2Response = serde_json::from_str(
        &fs::read_to_string(v2_dir.join("onboarding_ci_migration_preview_v2.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(preview_v2.repository.repository, "mikeacjones/shelfarr");
    let preview_receipt = preview_v2
        .verified_receipt_v2
        .as_ref()
        .expect("golden preview receipt");
    assert_eq!(
        preview_receipt.extra_files_sha256,
        empty_onboarding_extra_files_sha256()
    );
    assert!(!preview_v2.platforms.is_empty());

    // Spec P2: standalone workitems golden fixture deserializes cleanly with provider-generated URLs
    // and production `"succeeded"` status (Standards P2-3).
    let workitems_v2: WorkItemsV2Response = serde_json::from_str(
        &fs::read_to_string(v2_dir.join("workitems_v2.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(workitems_v2.project_id, "shelfarr");
    assert!(workitems_v2.workitems.iter().any(|w| {
        w.ticket
            .as_ref()
            .and_then(|t| t.web_url.as_deref())
            == Some("https://github.com/mikeacjones/shelfarr/issues/17")
    }));
    assert!(workitems_v2.workitems.iter().any(|w| w.status == "succeeded"));

    // Spec P1-1 & P2-1: ConsoleApiSchemaBundleV2 commits to shared_v1, preview request, and workitems DTOs.
    assert!(
        rendered_v2_schema.contains("\"shared_v1\""),
        "ConsoleApiSchemaBundleV2 schema must commit to shared_v1 wire DTOs"
    );
    assert!(
        rendered_v2_schema.contains("\"onboarding_ci_migration_preview_request_v2\""),
        "ConsoleApiSchemaBundleV2 schema must commit to OnboardingCiMigrationPreviewRequestV2"
    );
    assert!(
        rendered_v2_schema.contains("\"work_items_v2\""),
        "ConsoleApiSchemaBundleV2 schema must commit to WorkItemsV2Response"
    );
    // Standards P1-2 & Spec P1-2: ConsoleApiSchemaBundleV2 commits to ALL mounted onboarding and
    // mutation request/response wire DTOs!
    for key in [
        "\"onboarding_inspect_request\"",
        "\"onboarding_inspect_response\"",
        "\"onboarding_dry_run_request\"",
        "\"onboarding_dry_run_response\"",
        "\"onboarding_open_config_pr_request\"",
        "\"onboarding_proposal_response\"",
        "\"onboarding_pr_status_request\"",
        "\"onboarding_pr_status_result\"",
        "\"onboarding_enroll_request\"",
        "\"approve_feature_stage_request\"",
        "\"authorize_inception_enroll_request\"",
        "\"patch_project_settings_request\"",
        "\"publish_public_request\"",
        "\"reconcile_schedules_request\"",
        "\"ui_inbox_triage_request\"",
        "\"clarification_reply_request\"",
        "\"promote_intake_request\"",
        "\"slash_command_action_request\"",
        "\"pr_review_action_request\"",
        "\"pr_merge_action_request\"",
        "\"new_project_composer_request\"",
        "\"pick_inception_slug_action_request\"",
        "\"bootstrap_step_skip_request\"",
        "\"bootstrap_step_skip_response\"",
        "\"bootstrap_status_response\"",
        "\"bootstrap_probe_request\"",
        "\"bootstrap_probe_response\"",
        "\"create_bootstrap_proposal_request\"",
        "\"create_bootstrap_proposal_response\"",
        "\"demote_autonomy_request\"",
        "\"reassess_schedule_request\"",
        "\"ui_project_status_entry\"",
        "\"ui_projects_list_response\"",
        "\"ui_runs_list_response\"",
        "\"ui_run_detail_response\"",
        "\"ui_schedules_list_response\"",
        "\"schedule_mutation_report\"",
        "\"ui_console_snapshot\"",
        "\"ui_events_poll_response\"",
        "\"ui_event_block\"",
        "\"ui_attention_item\"",
        "\"ui_work_item_snapshot\"",
        "\"ui_quota_gauge\"",
        "\"ui_project_blackboard_view\"",
        "\"discovery_row\"",
        "\"ci_health_row\"",
        "\"events_poll_query\"",
        "\"channel_events_query\"",
        "\"thread_events_query\"",
        "\"blackboard_query\"",
        "\"inbox_list_query\"",
        "\"runs_list_query\"",
        "\"run_log_query\"",
        "\"run_transcript_query\"",
        "\"schedules_list_query\"",
        "\"pr_inspection_detail\"",
        "\"check_log_slice\"",
        "\"transcript_slice\"",
        "\"ui_inbox_state_row\"",
        "\"project_filter_query\"",
        "\"releases_query\"",
        "\"list_sessions_query\"",
        "\"session_events_query\"",
    ] {
        assert!(
            rendered_v2_schema.contains(key),
            "ConsoleApiSchemaBundleV2 schema must commit to {key}"
        );
    }

    let gh_pr: PrV2ReferenceBundle =
        serde_json::from_str(&fs::read_to_string(v2_dir.join("pr_refs_github_v2.json")).unwrap())
            .unwrap();
    assert_eq!(
        gh_pr.pull_request.web_url.as_deref(),
        Some("https://github.com/mikeacjones/shelfarr/pull/42")
    );

    let fg_pr_raw = fs::read_to_string(v2_dir.join("pr_refs_forgejo_v2.json")).unwrap();
    assert!(
        !fg_pr_raw.contains("github.com"),
        "Forgejo PR fixture must never contain hardcoded github.com URLs"
    );
    let fg_pr: PrV2ReferenceBundle = serde_json::from_str(&fg_pr_raw).unwrap();
    assert_eq!(
        fg_pr.pull_request.web_url.as_deref(),
        Some("https://forgejo.local/operator/demo-app/pulls/7")
    );
    assert_eq!(
        fg_pr.linked_tickets[0].web_url.as_deref(),
        Some("https://forgejo.local/operator/demo-app/issues/3")
    );
}

#[tokio::test]
async fn side_by_side_v1_v2_routers_enforce_authority_provider_urls_brakes_and_coverage() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().to_path_buf();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let projects = Arc::new(StaticProjectsProvider::new(test_projects_config()));
    let secrets = Arc::new(InMemorySecretStore::new());
    let allowlist = CidrAllowlist::from_strings(&[
        "127.0.0.0/8".to_string(),
        "192.168.3.0/24".to_string(),
    ])
    .unwrap();

    // Provision a remote paired LAN Mac and a remote paired iPhone (identical RemotePairedDevice authority).
    let (lan_mac_token, ios_token, ios_device_id) = {
        let guard = ledger.lock().unwrap();
        let mac = guard
            .provision_console_device(
                "MacBook Pro LAN",
                ConsoleDevicePlatform::MacosLan,
                CallerAuthority::RemotePairedDevice,
                Some("spkipin-v2"),
                1_797_695_000_000,
            )
            .unwrap();
        let ios = guard
            .provision_console_device(
                "Operator iPhone",
                ConsoleDevicePlatform::Ios,
                CallerAuthority::RemotePairedDevice,
                Some("spkipin-v2"),
                1_797_695_001_000,
            )
            .unwrap();
        (mac.raw_token, ios.raw_token, ios.device.device_id)
    };

    // Persist a real v2 CI migration plan artifact on disk for `mikeacjones/shelfarr`.
    let golden_v2 = build_golden_console_v2_fixtures();
    let golden_cov: ProjectCiCoverageV2Response =
        serde_json::from_value(golden_v2["project_ci_coverage_v2"].clone()).unwrap();
    let shelfarr_plan: CiMigrationPlan = golden_cov.latest_plan.unwrap();
    let base_sha = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b";
    let tsf_toml_sha = sha256_hex(b"version = 2\n");
    let attempt_gen = begin_onboarding_dry_run_attempt(
        &state_dir,
        "mikeacjones",
        "shelfarr",
        base_sha,
        &tsf_toml_sha,
    )
    .unwrap();
    let v1_receipt = OnboardingDryRunCheckReceipt {
        repo: "mikeacjones/shelfarr".into(),
        base_sha: base_sha.into(),
        repo_toml_sha256: tsf_toml_sha.clone(),
        pool: "linux-heavy".into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["rust-checks".into()],
        completed_at_ms: 1_797_695_100_000,
        attempt_generation: attempt_gen,
        requires_v2_receipt: true,
    };
    let web_platform_id = PlatformId::new("studio-linux-web").unwrap();
    let web_platform_rev = "docker:studio-linux-web:v2".to_string();
    let web_image_rev = "tsf-linux-web-runner@sha256:1111111111111111111111111111111111111111111111111111111111111111".to_string();
    let v2_receipt = OnboardingDryRunCheckReceiptV2 {
        repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None).unwrap(),
        attempt_generation: attempt_gen,
        base_sha: base_sha.into(),
        tsf_toml_sha256: tsf_toml_sha,
        extra_files_sha256: empty_onboarding_extra_files_sha256(),
        dry_run_checks_sha256: v1_receipt.canonical_sha256().unwrap(),
        verified_at_ms: 1_797_695_100_000,
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["rust-checks".into()],
        platform_revisions: BTreeMap::from([(web_platform_id.clone(), web_platform_rev.clone())]),
        image_revisions: BTreeMap::from([(web_platform_id.clone(), web_image_rev.clone())]),
        group_executions: BTreeMap::from([
            (
                "rust-and-web".to_string(),
                DryRunGroupExecutionEvidence {
                    group_name: "rust-and-web".to_string(),
                    platform_id: web_platform_id.clone(),
                    platform_revision: web_platform_rev.clone(),
                    image_revision: web_image_rev.clone(),
                    runner_isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                    legacy_pool: None,
                },
            ),
            (
                "playwright-e2e".to_string(),
                DryRunGroupExecutionEvidence {
                    group_name: "playwright-e2e".to_string(),
                    platform_id: web_platform_id,
                    platform_revision: web_platform_rev,
                    image_revision: web_image_rev,
                    runner_isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                    legacy_pool: None,
                },
            ),
        ]),
        coverage_matrix_sha256: shelfarr_plan.coverage_matrix_sha256.clone(),
    };
    publish_onboarding_dry_run_receipts_atomic_if_current(
        &state_dir,
        &v1_receipt,
        Some((&v2_receipt, &shelfarr_plan, true)),
        attempt_gen,
    )
    .expect("persist v2 CI plan artifact");

    // Populate real durable Brake publications and PR->Ticket channel events in RunsLedger.
    {
        let guard = ledger.lock().unwrap();

        // 1. GitHub shelfarr PR #42 brake (Published)
        let gh_pr_ext_id = deterministic_brake_external_id(
            "shelfarr",
            "workitem/mikeacjones/shelfarr/issue/17",
            "01JP4F00000000000000000001",
        );
        guard
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: gh_pr_ext_id.clone(),
                project_id: "shelfarr".into(),
                workitem_id: "workitem/mikeacjones/shelfarr/issue/17".into(),
                run_id: "01JP4F00000000000000000001".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                    .unwrap(),
                head_sha: "4b227777d4dd1fc61c6f884f48641d02b4d121d3".into(),
                policy: BrakePublicationPolicy::PullRequest,
                conclusion: CheckRunConclusion::Success,
                summary_title: "tsf/check passed".into(),
                summary_markdown: "All groups passed".into(),
                created_at_ms: 1_797_695_200_000,
                pr_number: Some(42),
                verification_target: Some(VerificationTarget::PullRequestHead),
                context_name: Some("tsf/check".into()),
            })
            .unwrap();
        guard
            .record_brake_publication_attempt_result(
                &gh_pr_ext_id,
                Ok(&PublicationReceipt {
                    external_id: gh_pr_ext_id.clone(),
                    external_check_id: Some("chk-9042".into()),
                    published_sha: "4b227777d4dd1fc61c6f884f48641d02b4d121d3".into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: 1_797_695_201_000,
                }),
                1_797_695_201_000,
                false,
            )
            .unwrap();

        // 2. GitHub shelfarr BaseBranch brake (Exhausted -> FailedLocalPreserved)
        let gh_base_ext_id = deterministic_brake_external_id(
            "shelfarr",
            "workitem/mikeacjones/shelfarr/base/main",
            "01JP4F00000000000000000002",
        );
        guard
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: gh_base_ext_id.clone(),
                project_id: "shelfarr".into(),
                workitem_id: "workitem/mikeacjones/shelfarr/base/main".into(),
                run_id: "01JP4F00000000000000000002".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                    .unwrap(),
                head_sha: base_sha.into(),
                policy: BrakePublicationPolicy::BaseBranch,
                conclusion: CheckRunConclusion::Success,
                summary_title: "base main green".into(),
                summary_markdown: "Local brake preserved".into(),
                created_at_ms: 1_797_695_250_000,
                pr_number: None,
                verification_target: Some(VerificationTarget::BaseBranch),
                context_name: Some("tsf/check".into()),
            })
            .unwrap();
        guard
            .record_brake_publication_attempt_result(
                &gh_base_ext_id,
                Err("GitHub API 503 after retries"),
                1_797_695_260_000,
                true,
            )
            .unwrap();

        // 3. GitHub shelfarr LedgerOnly / NotRequired brake (must NOT fabricate Published!)
        let gh_ledger_only_id = deterministic_brake_external_id(
            "shelfarr",
            "workitem/mikeacjones/shelfarr/base/compare",
            "01JP4F00000000000000000004",
        );
        guard
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: gh_ledger_only_id,
                project_id: "shelfarr".into(),
                workitem_id: "workitem/mikeacjones/shelfarr/base/compare".into(),
                run_id: "01JP4F00000000000000000004".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                    .unwrap(),
                head_sha: base_sha.into(),
                policy: BrakePublicationPolicy::LedgerOnly,
                conclusion: CheckRunConclusion::Failure,
                summary_title: "base comparison failed".into(),
                summary_markdown: "Internal ledger-only comparison".into(),
                created_at_ms: 1_797_695_270_000,
                pr_number: None,
                verification_target: Some(VerificationTarget::BaseBranch),
                context_name: None,
            })
            .unwrap();

        // 4. Companion repository PR #42 brake in the SAME project — MUST NOT bleed into primary PR #42!
        let companion_pr_ext_id = deterministic_brake_external_id(
            "shelfarr",
            "workitem/mikeacjones/shelfarr-companion/pr/42",
            "01JP4F00000000000000000005",
        );
        guard
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: companion_pr_ext_id.clone(),
                project_id: "shelfarr".into(),
                workitem_id: "workitem/mikeacjones/shelfarr-companion/pr/42".into(),
                run_id: "01JP4F00000000000000000005".into(),
                repository: RepositoryRef::new(
                    GitHostId::github(),
                    "mikeacjones/shelfarr-companion",
                    None,
                )
                .unwrap(),
                head_sha: "dddddddddddddddddddddddddddddddddddddddd".into(),
                policy: BrakePublicationPolicy::PullRequest,
                conclusion: CheckRunConclusion::Failure,
                summary_title: "companion PR #42 failed".into(),
                summary_markdown: "Companion repo check".into(),
                created_at_ms: 1_797_695_290_000,
                pr_number: Some(42),
                verification_target: Some(VerificationTarget::PullRequestHead),
                context_name: Some("tsf/check".into()),
            })
            .unwrap();

        // 5. Flood 110 newer PR brake rows so naive `LIMIT 100` scanning would truncate PR #42!
        for idx in 100..210u64 {
            let ext_id = deterministic_brake_external_id(
                "shelfarr",
                &format!("workitem/mikeacjones/shelfarr/pr/{idx}"),
                &format!("01JP4FNOISE00000000000{idx:04}"),
            );
            guard
                .upsert_brake_publication_intent(&BrakePublicationIntent {
                    external_id: ext_id,
                    project_id: "shelfarr".into(),
                    workitem_id: format!("workitem/mikeacjones/shelfarr/pr/{idx}"),
                    run_id: format!("01JP4FNOISE00000000000{idx:04}"),
                    repository: RepositoryRef::new(
                        GitHostId::github(),
                        "mikeacjones/shelfarr",
                        None,
                    )
                    .unwrap(),
                    head_sha: format!("{idx:040x}"),
                    policy: BrakePublicationPolicy::PullRequest,
                    conclusion: CheckRunConclusion::Success,
                    summary_title: "newer PR".into(),
                    summary_markdown: "ok".into(),
                    created_at_ms: 1_797_695_400_000 + (idx as i64) * 100,
                    pr_number: Some(idx),
                    verification_target: Some(VerificationTarget::PullRequestHead),
                    context_name: Some("tsf/check".into()),
                })
                .unwrap();
        }

        // 6. Forgejo demo-app PR #7 brake (Published)
        let fg_wi = "workitem/v2/ticket/forgejo-local/forgejo-local/operator%2Fdemo-app/3";
        let fg_pr_ext_id = deterministic_brake_external_id(
            "demo-app",
            fg_wi,
            "01JP4F00000000000000000003",
        );
        guard
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: fg_pr_ext_id.clone(),
                project_id: "demo-app".into(),
                workitem_id: fg_wi.into(),
                run_id: "01JP4F00000000000000000003".into(),
                repository: RepositoryRef::new(
                    GitHostId::new("forgejo-local").unwrap(),
                    "operator/demo-app",
                    None,
                )
                .unwrap(),
                head_sha: "cccccccccccccccccccccccccccccccccccccccc".into(),
                policy: BrakePublicationPolicy::PullRequest,
                conclusion: CheckRunConclusion::Success,
                summary_title: "Forgejo PR check green".into(),
                summary_markdown: "All checks passed".into(),
                created_at_ms: 1_797_695_300_000,
                pr_number: Some(7),
                verification_target: Some(VerificationTarget::PullRequestHead),
                context_name: Some("tsf/check".into()),
            })
            .unwrap();
        guard
            .record_brake_publication_attempt_result(
                &fg_pr_ext_id,
                Ok(&PublicationReceipt {
                    external_id: fg_pr_ext_id.clone(),
                    external_check_id: Some("fg-status-7".into()),
                    published_sha: "cccccccccccccccccccccccccccccccccccccccc".into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: 1_797_695_301_000,
                }),
                1_797_695_301_000,
                false,
            )
            .unwrap();

        // Link PRs to Ticket workitems using PRODUCTION `{project}/prs` channel (Standards P1-1)
        // plus a companion-repo event on `{project}/prs` with the same PR #42 that MUST be ignored!
        guard
            .append_event(&EventInsert {
                project_id: "shelfarr".into(),
                channel_path: "shelfarr/prs".into(),
                thread_id: "workitem/mikeacjones/shelfarr/issue/17".into(),
                workitem_id: Some("workitem/mikeacjones/shelfarr/issue/17".into()),
                run_ulid: Some("01JP4F00000000000000000001".into()),
                block_schema: "review-finding@1".into(),
                actionable: false,
                prompt_rev: None,
                issue_body_sha256: None,
                payload_json: json!({
                    "pr_number": 42,
                    "repo": "mikeacjones/shelfarr",
                    "severity": "judgement_call"
                })
                .to_string(),
                created_at_ms: 1_797_695_202_000,
            })
            .unwrap();
        guard
            .append_event(&EventInsert {
                project_id: "shelfarr".into(),
                channel_path: "shelfarr/prs".into(),
                thread_id: "workitem/mikeacjones/shelfarr-companion/issue/99".into(),
                workitem_id: Some("workitem/mikeacjones/shelfarr-companion/issue/99".into()),
                run_ulid: None,
                block_schema: "review-finding@1".into(),
                actionable: false,
                prompt_rev: None,
                issue_body_sha256: None,
                payload_json: json!({
                    "pr_number": 42,
                    "repo": "mikeacjones/shelfarr-companion",
                    "severity": "blocking"
                })
                .to_string(),
                created_at_ms: 1_797_695_203_000,
            })
            .unwrap();
        guard
            .append_event(&EventInsert {
                project_id: "demo-app".into(),
                channel_path: "demo-app/prs".into(),
                thread_id: fg_wi.into(),
                workitem_id: Some(fg_wi.into()),
                run_ulid: Some("01JP4F00000000000000000003".into()),
                block_schema: "review-finding@1".into(),
                actionable: false,
                prompt_rev: None,
                issue_body_sha256: None,
                payload_json: json!({
                    "pr_number": 7,
                    "git_host": "forgejo-local",
                    "repo": "operator/demo-app"
                })
                .to_string(),
                created_at_ms: 1_797_695_302_000,
            })
            .unwrap();
    }

    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects,
            secret_store: secrets,
            ui_allowed_cidrs: allowlist,
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(state_dir.clone())
        .with_tls_spki_pin("spkipin-v2".into())
        .with_host_config(test_host_config())
        .with_runner_registry(test_runner_registry()),
    );

    let remote_router = build_console_router(Arc::clone(&state));
    let mac_auth = format!("Bearer {}", lan_mac_token.as_str());
    let ios_auth = format!("Bearer {}", ios_token.as_str());

    // --- A. Frozen /api/v1/meta remains untouched alongside /api/v2/meta ---
    let v1_meta_resp = remote_router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v1/meta",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &mac_auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(v1_meta_resp.status(), StatusCode::OK);
    let v1_meta: ConsoleMetaResponse =
        serde_json::from_value(read_json_body(v1_meta_resp).await).unwrap();
    assert_eq!(v1_meta.contract_version, 1);
    assert_eq!(v1_meta.schema_sha256, FROZEN_V1_SCHEMA_SHA256);
    assert_eq!(v1_meta.caller_authority, CallerAuthority::RemotePairedDevice);

    // --- B. /api/v2/meta derives RemotePairedDevice authority and returns live hosts + platforms ---
    let v2_meta_resp = remote_router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v2/meta",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &ios_auth),
                // Attempt to spoof local authority via header — MUST be ignored!
                ("x-tsf-caller-authority", "local_uds"),
            ],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(v2_meta_resp.status(), StatusCode::OK);
    let v2_meta: ConsoleMetaV2Response =
        serde_json::from_value(read_json_body(v2_meta_resp).await).unwrap();
    assert_eq!(v2_meta.contract_version, CONSOLE_CONTRACT_VERSION_V2);
    assert_eq!(v2_meta.schema_sha256, compute_console_schema_v2_sha256());
    assert_eq!(v2_meta.tls_spki_pin.as_deref(), Some("spkipin-v2"));
    assert_eq!(v2_meta.caller_authority, CallerAuthority::RemotePairedDevice);
    assert!(!v2_meta.capabilities.iter().any(|c| c == "local_uds_privileged"));
    assert_eq!(v2_meta.git_hosts.len(), 2);
    assert_eq!(v2_meta.ticket_trackers.len(), 2);
    assert_eq!(v2_meta.runner_platforms.len(), 3);

    // --- C. /api/v2/platforms exposes verified + degraded Execution platforms & GitHub/Forgejo ---
    let platforms_resp = remote_router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v2/platforms",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &mac_auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(platforms_resp.status(), StatusCode::OK);
    let platforms: RunnerPlatformsV2Response =
        serde_json::from_value(read_json_body(platforms_resp).await).unwrap();
    let web = platforms
        .platforms
        .iter()
        .find(|p| p.platform_id.as_str() == "studio-linux-web")
        .expect("studio-linux-web");
    assert!(web.verified);
    let vm = platforms
        .platforms
        .iter()
        .find(|p| p.platform_id.as_str() == "studio-linux-container-vm")
        .expect("studio-linux-container-vm");
    assert!(vm.verified);
    let degraded = platforms
        .platforms
        .iter()
        .find(|p| p.platform_id.as_str() == "studio-macos-xcode")
        .expect("degraded platform surfaced gracefully");
    assert!(!degraded.verified);
    assert!(!degraded.diagnostics.is_empty());

    let fg_host = platforms
        .git_hosts
        .iter()
        .find(|h| h.id.as_str() == "forgejo-local")
        .expect("forgejo-local git host");
    assert_eq!(fg_host.adapter, "forgejo");
    assert_eq!(fg_host.web_base_url.as_deref(), Some("https://forgejo.local"));
    assert!(!fg_host.supports_source_pinned_checks);
    let gh_host = platforms
        .git_hosts
        .iter()
        .find(|h| h.id.as_str() == "github")
        .expect("github git host");
    assert!(gh_host.supports_source_pinned_checks);

    // --- D. /api/v2/projects returns provider-generated web_urls, CI summary, and live brakes ---
    let projects_resp = remote_router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v2/projects",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &mac_auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(projects_resp.status(), StatusCode::OK);
    let projects_v2: ProjectsV2Response =
        serde_json::from_value(read_json_body(projects_resp).await).unwrap();
    assert_eq!(projects_v2.projects.len(), 2);

    let shelfarr = projects_v2
        .projects
        .iter()
        .find(|p| p.project_id == "shelfarr")
        .unwrap();
    assert!(shelfarr.publish_base_checks);
    assert_eq!(
        shelfarr.primary_repository.web_url.as_deref(),
        Some("https://github.com/mikeacjones/shelfarr")
    );
    let cov_counts = shelfarr.ci_coverage_summary.as_ref().expect("ci counts");
    assert_eq!(cov_counts.migrated, 2);
    assert_eq!(cov_counts.blocked, 1);
    assert_eq!(cov_counts.retained, 1);
    assert_eq!(cov_counts.advisories, 1);
    assert_eq!(shelfarr.latest_brake_publications.len(), 10);

    let demo = projects_v2
        .projects
        .iter()
        .find(|p| p.project_id == "demo-app")
        .unwrap();
    assert!(!demo.publish_base_checks);
    assert_eq!(demo.ticket_tracker_id.as_str(), "forgejo-local");
    assert_eq!(
        demo.primary_repository.web_url.as_deref(),
        Some("https://forgejo.local/operator/demo-app")
    );
    let demo_json = serde_json::to_string(demo).unwrap();
    assert!(
        !demo_json.contains("github.com"),
        "Forgejo project summary must never leak github.com: {demo_json}"
    );

    // --- E. /api/v2/projects/shelfarr/ci-coverage & /brakes ---
    let cov_resp = remote_router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v2/projects/shelfarr/ci-coverage",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &ios_auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(cov_resp.status(), StatusCode::OK);
    let cov: ProjectCiCoverageV2Response =
        serde_json::from_value(read_json_body(cov_resp).await).unwrap();
    assert_eq!(cov.project_id, "shelfarr");
    assert!(cov.publish_base_checks);
    assert_eq!(cov.latest_plan.as_ref(), Some(&shelfarr_plan));
    assert_eq!(cov.coverage.len(), 4);
    assert_eq!(cov.advisories.len(), 1);
    assert_eq!(cov.brake_publications.len(), 50);

    let brakes_resp = remote_router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v2/projects/shelfarr/brakes",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &ios_auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(brakes_resp.status(), StatusCode::OK);
    let brakes: BrakePublicationsV2Response =
        serde_json::from_value(read_json_body(brakes_resp).await).unwrap();
    assert_eq!(brakes.publications.len(), 50);

    // --- F. /api/v2/projects/{project_id}/prs/{pr_number}/refs (GitHub AND Forgejo) ---
    // Even after 110 newer PRs AND a companion-repo PR #42, primary PR #42 MUST return ONLY
    // its own repository's Brake publication and linked ticket #17 (zero cross-repo bleed, zero truncation)!
    let gh_pr_resp = remote_router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v2/projects/shelfarr/prs/42/refs",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &ios_auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(gh_pr_resp.status(), StatusCode::OK);
    let gh_bundle: PrV2ReferenceBundle =
        serde_json::from_value(read_json_body(gh_pr_resp).await).unwrap();
    assert_eq!(
        gh_bundle.repository.web_url.as_deref(),
        Some("https://github.com/mikeacjones/shelfarr")
    );
    assert_eq!(
        gh_bundle.pull_request.web_url.as_deref(),
        Some("https://github.com/mikeacjones/shelfarr/pull/42")
    );
    assert_eq!(gh_bundle.linked_tickets.len(), 1);
    assert_eq!(gh_bundle.linked_tickets[0].ticket_id, "17");
    assert_eq!(
        gh_bundle.linked_tickets[0].web_url.as_deref(),
        Some("https://github.com/mikeacjones/shelfarr/issues/17")
    );
    assert_eq!(gh_bundle.brake_publications.len(), 1);
    assert_eq!(
        gh_bundle.brake_publications[0].repository.repository,
        "mikeacjones/shelfarr"
    );
    assert_eq!(
        gh_bundle.brake_publications[0].conclusion,
        Some(CheckRunConclusion::Success)
    );

    let fg_pr_resp = remote_router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v2/projects/demo-app/prs/7/refs",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &mac_auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(fg_pr_resp.status(), StatusCode::OK);
    let fg_body = read_json_body(fg_pr_resp).await;
    let fg_body_str = serde_json::to_string(&fg_body).unwrap();
    assert!(
        !fg_body_str.contains("github.com"),
        "Forgejo PR ref bundle MUST contain zero github.com URLs: {fg_body_str}"
    );
    let fg_bundle: PrV2ReferenceBundle = serde_json::from_value(fg_body).unwrap();
    assert_eq!(
        fg_bundle.repository.web_url.as_deref(),
        Some("https://forgejo.local/operator/demo-app")
    );
    assert_eq!(
        fg_bundle.pull_request.web_url.as_deref(),
        Some("https://forgejo.local/operator/demo-app/pulls/7")
    );
    assert_eq!(fg_bundle.linked_tickets.len(), 1);
    assert_eq!(
        fg_bundle.linked_tickets[0].web_url.as_deref(),
        Some("https://forgejo.local/operator/demo-app/issues/3")
    );
    assert_eq!(fg_bundle.brake_publications.len(), 1);
    assert_eq!(
        fg_bundle.brake_publications[0].repository.web_url.as_deref(),
        Some("https://forgejo.local/operator/demo-app")
    );

    // --- G. Remote `:7334` TLS requests to local-only `/api/v2/*` routes MUST return `403 local_uds_required` ---
    let revoke_path = format!("/api/v2/devices/{ios_device_id}/revoke");
    let local_only_remote_cases: Vec<(Method, &str)> = vec![
        (Method::POST, "/api/v2/onboarding/inspect"),
        (Method::POST, "/api/v2/onboarding/validate"),
        (Method::POST, "/api/v2/onboarding/ci-migration-plan"),
        (Method::POST, "/api/v2/onboarding/dry-run"),
        (Method::POST, "/api/v2/onboarding/open-config-pr"),
        (Method::POST, "/api/v2/onboarding/pr-status"),
        (Method::POST, "/api/v2/onboarding/enroll"),
        (Method::POST, "/api/v2/onboarding/approvals/apr_01"),
        (Method::POST, "/api/v2/devices/pair-challenge"),
        (Method::POST, revoke_path.as_str()),
        (Method::GET, "/api/v2/bootstrap/status"),
        (Method::POST, "/api/v2/bootstrap/probe"),
        (Method::POST, "/api/v2/bootstrap/steps/skip"),
        (Method::POST, "/api/v2/bootstrap/proposals"),
        (Method::POST, "/api/v2/bootstrap/approvals/apr_01"),
        (Method::POST, "/api/v2/bootstrap/pair-local"),
        (Method::POST, "/api/v2/inception/inc_01/authorize-enroll"),
    ];
    for (method, path) in local_only_remote_cases {
        for auth_header in [&mac_auth, &ios_auth] {
            let resp = remote_router
                .clone()
                .oneshot(req_with_peer(
                    method.clone(),
                    path,
                    "127.0.0.1",
                    &[
                        ("host", "127.0.0.1:7334"),
                        ("authorization", auth_header),
                        ("content-type", "application/json"),
                    ],
                    b"{}".to_vec(),
                ))
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::FORBIDDEN,
                "expected 403 on remote {method} {path}"
            );
            let body = read_json_body(resp).await;
            assert_eq!(
                body["code"].as_str(),
                Some(ERROR_CODE_LOCAL_UDS_REQUIRED),
                "expected local_uds_required on remote {method} {path}"
            );
        }
    }

    // Shared v1-compatible endpoints remain accessible under `/api/v2/*` for remote paired clients.
    for path in [
        "/api/v2/snapshot",
        "/api/v2/sessions",
        "/api/v2/features",
        "/api/v2/devices",
        "/api/v2/ops/status",
    ] {
        let resp = remote_router
            .clone()
            .oneshot(req_with_peer(
                Method::GET,
                path,
                "127.0.0.1",
                &[("host", "127.0.0.1:7334"), ("authorization", &ios_auth)],
                Vec::new(),
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "expected 200 on shared remote route {path}"
        );
    }

    // --- H. Unknown project IDs return 404; path traversal / malformed IDs fail closed ---
    for unknown_path in [
        "/api/v2/projects/does-not-exist/ci-coverage",
        "/api/v2/projects/does-not-exist/brakes",
        "/api/v2/projects/does-not-exist/prs/1/refs",
    ] {
        let resp = remote_router
            .clone()
            .oneshot(req_with_peer(
                Method::GET,
                unknown_path,
                "127.0.0.1",
                &[("host", "127.0.0.1:7334"), ("authorization", &mac_auth)],
                Vec::new(),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{unknown_path}");
    }

    for malformed_path in [
        "/api/v2/projects/..%2Fetc/ci-coverage",
        "/api/v2/projects/..%2Fetc/brakes",
        "/api/v2/projects/bad%20id/brakes",
        "/api/v2/projects/shelfarr/prs/0/refs",
    ] {
        let resp = remote_router
            .clone()
            .oneshot(req_with_peer(
                Method::GET,
                malformed_path,
                "127.0.0.1",
                &[("host", "127.0.0.1:7334"), ("authorization", &mac_auth)],
                Vec::new(),
            ))
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "expected fail-closed 400 for {malformed_path}"
        );
    }

    // --- I. Real Local Mac UDS (`console-local.sock`) serves `/local/v1/*` AND `/local/v2/*` ---
    let uds_dir = TempDir::new().unwrap();
    let sock_path = uds_dir.path().join("console-local.sock");
    let lock_path = uds_dir.path().join("console-local.lock");
    let capability = Zeroizing::new("a".repeat(64));
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let bound = spawn_console_helper_uds_server(
        sock_path.clone(),
        lock_path,
        Arc::clone(&state),
        capability.clone(),
        shutdown_rx,
    )
    .expect("spawn console helper UDS");

    let mut uds_headers = BTreeMap::new();
    uds_headers.insert(LOCAL_CAPABILITY_HEADER.to_string(), capability.to_string());

    // `/local/v2/meta` derives LocalMacUds authority
    let (status, bytes) =
        send_http1_over_uds(&sock_path, "GET", "/local/v2/meta", &uds_headers, None)
            .await
            .unwrap();
    assert_eq!(status, 200);
    let local_meta_v2: ConsoleMetaV2Response = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(local_meta_v2.contract_version, 2);
    assert_eq!(local_meta_v2.caller_authority, CallerAuthority::LocalMacUds);
    assert!(
        local_meta_v2
            .capabilities
            .iter()
            .any(|c| c == "local_uds_privileged")
    );

    // `/local/v1/meta` still returns frozen v1 contract
    let (status_v1, bytes_v1) =
        send_http1_over_uds(&sock_path, "GET", "/local/v1/meta", &uds_headers, None)
            .await
            .unwrap();
    assert_eq!(status_v1, 200);
    let local_meta_v1: ConsoleMetaResponse = serde_json::from_slice(&bytes_v1).unwrap();
    assert_eq!(local_meta_v1.contract_version, 1);
    assert_eq!(local_meta_v1.schema_sha256, FROZEN_V1_SCHEMA_SHA256);

    // `/local/v2/onboarding/validate` succeeds over Local Mac UDS!
    let validate_body = serde_json::to_vec(&json!({
        "repo_toml": "version = 1\n[runner]\npool = \"linux-standard\"\ntimeout_minutes = 15\n[git]\nbase_branch = \"main\"\nbranch_prefix = \"tsf/\"\n[[checks]]\nname = \"unit\"\ntier = \"hermetic\"\ncmd = \"cargo test\"\n"
    }))
    .unwrap();
    let (val_status, val_bytes) = send_http1_over_uds(
        &sock_path,
        "POST",
        "/local/v2/onboarding/validate",
        &uds_headers,
        Some(&validate_body),
    )
    .await
    .unwrap();
    assert_eq!(val_status, 200);
    let val_json: Value = serde_json::from_slice(&val_bytes).unwrap();
    assert_eq!(val_json["valid"], Value::Bool(true));

    // `autonomous_squash` graduation via `/local/v2/projects/shelfarr/settings` remains CLI-only (403)!
    let grad_body = serde_json::to_vec(&json!({
        "autonomy_mode": "autonomous_squash"
    }))
    .unwrap();
    let (grad_status, grad_bytes) = send_http1_over_uds(
        &sock_path,
        "PATCH",
        "/local/v2/projects/shelfarr/settings",
        &uds_headers,
        Some(&grad_body),
    )
    .await
    .unwrap();
    assert_eq!(grad_status, 403);
    let grad_json: Value = serde_json::from_slice(&grad_bytes).unwrap();
    assert_eq!(
        grad_json["code"].as_str(),
        Some(ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY)
    );

    // `/local/v2/projects/demo-app/prs/7/refs` works over UDS with Forgejo URLs
    let (fg_uds_status, fg_uds_bytes) = send_http1_over_uds(
        &sock_path,
        "GET",
        "/local/v2/projects/demo-app/prs/7/refs",
        &uds_headers,
        None,
    )
    .await
    .unwrap();
    assert_eq!(fg_uds_status, 200);
    let fg_uds_bundle: PrV2ReferenceBundle = serde_json::from_slice(&fg_uds_bytes).unwrap();
    assert_eq!(
        fg_uds_bundle.pull_request.web_url.as_deref(),
        Some("https://forgejo.local/operator/demo-app/pulls/7")
    );

    let _ = shutdown_tx.send(());
    let _ = bound.server_task.await;
}

#[tokio::test]
async fn round2_regressions_clean_pr_ticket_link_slot_gen_ranking_and_forgejo_same_slug_isolation()
{
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().to_path_buf();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));

    // Register a GitHub project for `mikeacjones/same-slug` with `publish_base_checks = true`
    // in BOTH StaticProjectsProvider and `<state_dir>/projects.toml` so we prove a `forgejo-local`
    // onboarding preview for the EXACT SAME `mikeacjones/same-slug` NEVER inherits GitHub's policy!
    let projects_toml = r#"
version = 1

[[projects]]
project_id = "same-slug-gh"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "github"

[projects.ci]
publish_base_checks = true

[[projects.repos]]
git_host = "github"
repository = "mikeacjones/same-slug"
role = "primary"

[[projects]]
project_id = "same-slug-fg"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "forgejo-local"
operator_acknowledged_protection_limitations = true

[[projects.repos]]
git_host = "forgejo-local"
repository = "mikeacjones/same-slug"
role = "primary"
"#;
    fs::write(state_dir.join("projects.toml"), projects_toml).unwrap();
    let projects_cfg = ProjectsConfig::from_toml_str(projects_toml).unwrap();
    let projects = Arc::new(StaticProjectsProvider::new(projects_cfg));
    let secrets = Arc::new(InMemorySecretStore::new());
    let allowlist = CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()]).unwrap();

    let token = {
        let guard = ledger.lock().unwrap();
        let dev = guard
            .provision_console_device(
                "Operator Mac",
                ConsoleDevicePlatform::MacosLan,
                CallerAuthority::RemotePairedDevice,
                Some("pin-r2"),
                1_797_695_000_000,
            )
            .unwrap();

        // 1. Clean passing ticket-backed PR #88 with ZERO rows in `events` table!
        //    Persisting `pr_number: Some(88)` on `brake_publications` MUST resolve ticket #55 AND PR #88!
        let ext_clean_pr = deterministic_brake_external_id(
            "same-slug-gh",
            "workitem/mikeacjones/same-slug/issue/55",
            "01JP4FR2000000000000000001",
        );
        guard
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: ext_clean_pr.clone(),
                project_id: "same-slug-gh".into(),
                workitem_id: "workitem/mikeacjones/same-slug/issue/55".into(),
                run_id: "01JP4FR2000000000000000001".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/same-slug", None)
                    .unwrap(),
                head_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                policy: BrakePublicationPolicy::PullRequest,
                conclusion: CheckRunConclusion::Success,
                summary_title: "clean passing PR".into(),
                summary_markdown: "all checks green".into(),
                created_at_ms: 1_797_695_100_000,
                pr_number: Some(88),
                verification_target: Some(VerificationTarget::PullRequestHead),
                context_name: Some("tsf/check".into()),
            })
            .unwrap();
        guard
            .record_brake_publication_attempt_result(
                &ext_clean_pr,
                Ok(&PublicationReceipt {
                    external_id: ext_clean_pr.clone(),
                    external_check_id: Some("chk-88".into()),
                    published_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: 1_797_695_101_000,
                }),
                1_797_695_101_000,
                false,
            )
            .unwrap();

        // 2. Gate-5 `LedgerOnly` base comparison carrying a PR workitem_id MUST report
        //    `VerificationTarget::BaseBranch` from persisted `verification_target`, NOT guess from ID!
        let ext_gate5 = deterministic_brake_external_id(
            "same-slug-gh",
            "workitem/mikeacjones/same-slug/pr/88",
            "01JP4FR2000000000000000002",
        );
        guard
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: ext_gate5,
                project_id: "same-slug-gh".into(),
                workitem_id: "workitem/mikeacjones/same-slug/pr/88".into(),
                run_id: "01JP4FR2000000000000000002".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/same-slug", None)
                    .unwrap(),
                head_sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
                policy: BrakePublicationPolicy::LedgerOnly,
                conclusion: CheckRunConclusion::Success,
                summary_title: "Gate-5 base comparison".into(),
                summary_markdown: "base comparison green".into(),
                created_at_ms: 1_797_695_150_000,
                pr_number: None,
                verification_target: Some(VerificationTarget::BaseBranch),
                context_name: None,
            })
            .unwrap();

        dev.raw_token
    };

    // 3. Verified CI plan ranking & `.slot.gen` supersession test:
    //    - Older commit `old_sha`: attempt_generation = 2, verified_at_ms = 1_797_695_100_000
    //    - Newer commit `new_sha`: attempt_generation = 1, verified_at_ms = 1_797_695_900_000
    //    - Superseded commit `stale_sha`: attempt_generation = 1, verified_at_ms = 1_797_699_999_000,
    //      then `begin_onboarding_dry_run_attempt` bumps `.slot.gen` to 2 -> MUST BE REJECTED!
    let golden_v2 = build_golden_console_v2_fixtures();
    let golden_cov: ProjectCiCoverageV2Response =
        serde_json::from_value(golden_v2["project_ci_coverage_v2"].clone()).unwrap();
    let plan_base = golden_cov.latest_plan.unwrap();
    let mut plan_newer = plan_base.clone();
    plan_newer.advisories[0].estimated_minutes_per_run = 99;

    let web_pid = PlatformId::new("studio-linux-web").unwrap();
    let web_rev = "docker:studio-linux-web:v2".to_string();
    let web_img = "tsf-linux-web-runner@sha256:1111111111111111111111111111111111111111111111111111111111111111".to_string();
    let toml_sha = sha256_hex(b"version = 2\n");

    let persist_verified = |sha: &str, verified_at_ms: i64, plan: &CiMigrationPlan, bumps: u32| {
        let mut attempt_gen = 0;
        for _ in 0..bumps {
            attempt_gen = begin_onboarding_dry_run_attempt(
                &state_dir,
                "mikeacjones",
                "same-slug",
                sha,
                &toml_sha,
            )
            .unwrap();
        }
        let v1 = OnboardingDryRunCheckReceipt {
            repo: "mikeacjones/same-slug".into(),
            base_sha: sha.into(),
            repo_toml_sha256: toml_sha.clone(),
            pool: "linux-heavy".into(),
            runner_isolation: "disposable_runner".into(),
            preflight_passed: true,
            checks_passed: true,
            passed_checks: vec!["rust-checks".into()],
            completed_at_ms: verified_at_ms,
            attempt_generation: attempt_gen,
            requires_v2_receipt: true,
        };
        let v2 = OnboardingDryRunCheckReceiptV2 {
            repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/same-slug", None)
                .unwrap(),
            attempt_generation: attempt_gen,
            base_sha: sha.into(),
            tsf_toml_sha256: toml_sha.clone(),
            extra_files_sha256: empty_onboarding_extra_files_sha256(),
            dry_run_checks_sha256: v1.canonical_sha256().unwrap(),
            verified_at_ms,
            preflight_passed: true,
            checks_passed: true,
            passed_checks: vec!["rust-checks".into()],
            platform_revisions: BTreeMap::from([(web_pid.clone(), web_rev.clone())]),
            image_revisions: BTreeMap::from([(web_pid.clone(), web_img.clone())]),
            group_executions: BTreeMap::from([
                (
                    "rust-and-web".into(),
                    DryRunGroupExecutionEvidence {
                        group_name: "rust-and-web".into(),
                        platform_id: web_pid.clone(),
                        platform_revision: web_rev.clone(),
                        image_revision: web_img.clone(),
                        runner_isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                        legacy_pool: None,
                    },
                ),
                (
                    "playwright-e2e".into(),
                    DryRunGroupExecutionEvidence {
                        group_name: "playwright-e2e".into(),
                        platform_id: web_pid.clone(),
                        platform_revision: web_rev.clone(),
                        image_revision: web_img.clone(),
                        runner_isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                        legacy_pool: None,
                    },
                ),
            ]),
            coverage_matrix_sha256: plan.coverage_matrix_sha256.clone(),
        };
        publish_onboarding_dry_run_receipts_atomic_if_current(
            &state_dir,
            &v1,
            Some((&v2, plan, true)),
            attempt_gen,
        )
        .unwrap();
    };

    let old_sha = "1111111111111111111111111111111111111111";
    let new_sha = "2222222222222222222222222222222222222222";
    let stale_sha = "3333333333333333333333333333333333333333";
    // Older commit has attempt_generation = 2; newer commit has attempt_generation = 1!
    persist_verified(old_sha, 1_797_695_100_000, &plan_base, 2);
    persist_verified(new_sha, 1_797_695_900_000, &plan_newer, 1);
    // Stale commit has highest timestamp, then `.slot.gen` is bumped WITHOUT republishing -> MUST BE REJECTED!
    persist_verified(stale_sha, 1_797_699_999_000, &plan_base, 1);
    let _superseded_gen = begin_onboarding_dry_run_attempt(
        &state_dir,
        "mikeacjones",
        "same-slug",
        stale_sha,
        &toml_sha,
    )
    .unwrap();

    // 4. Stage pinned workspaces for `mikeacjones/same-slug` on BOTH `github` AND `forgejo-local`!
    //    Also write a GitHub-scoped `<sha>.meta.json` (`"default_branch": "gh-main"`) to verify
    //    that `forgejo-local` NEVER consumes GitHub's workspace or metadata (Spec P1-1).
    let preview_sha = "6666666666666666666666666666666666666666";
    let ci_yaml = r#"
name: CI
on:
  pull_request:
    branches: [main]
  push:
    branches: [main]
jobs:
  rust-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo test --workspace --locked
"#;
    let gh_pinned_ws = tsf_adapters::mcp_session::onboarding_pinned_workspace_dir(
        &state_dir,
        "mikeacjones",
        "same-slug",
        preview_sha,
    )
    .unwrap();
    fs::create_dir_all(gh_pinned_ws.join(".github/workflows")).unwrap();
    fs::write(gh_pinned_ws.join(".github/workflows/ci.yml"), ci_yaml).unwrap();
    let gh_meta_path = tsf_adapters::mcp_session::onboarding_pinned_workspace_meta_path(
        &state_dir,
        "mikeacjones",
        "same-slug",
        preview_sha,
    )
    .unwrap();
    fs::write(
        &gh_meta_path,
        serde_json::to_vec(&json!({
            "repo": "mikeacjones/same-slug",
            "default_branch": "gh-only-default",
            "pinned_sha": preview_sha
        }))
        .unwrap(),
    )
    .unwrap();

    // Separate Forgejo provider-scoped workspace (with its own `"default_branch": "main"`).
    let fg_host_id = GitHostId::new("forgejo-local").unwrap();
    let fg_pinned_ws = tsf_adapters::mcp_session::onboarding_pinned_workspace_dir_for_host(
        &state_dir,
        &fg_host_id,
        "mikeacjones",
        "same-slug",
        preview_sha,
    )
    .unwrap();
    fs::create_dir_all(fg_pinned_ws.join(".github/workflows")).unwrap();
    fs::write(fg_pinned_ws.join(".github/workflows/ci.yml"), ci_yaml).unwrap();
    let fg_meta_path = tsf_adapters::mcp_session::onboarding_pinned_workspace_meta_path_for_host(
        &state_dir,
        &fg_host_id,
        "mikeacjones",
        "same-slug",
        preview_sha,
    )
    .unwrap();
    fs::write(
        &fg_meta_path,
        serde_json::to_vec(&json!({
            "git_host": "forgejo-local",
            "repo": "mikeacjones/same-slug",
            "default_branch": "main",
            "pinned_sha": preview_sha
        }))
        .unwrap(),
    )
    .unwrap();

    // GitHub-only SHA with NO Forgejo workspace -> Forgejo preview MUST return 404 (Spec P1-1)!
    let gh_only_sha = "6777777777777777777777777777777777777777";
    let gh_only_ws = tsf_adapters::mcp_session::onboarding_pinned_workspace_dir(
        &state_dir,
        "mikeacjones",
        "same-slug",
        gh_only_sha,
    )
    .unwrap();
    fs::create_dir_all(gh_only_ws.join(".github/workflows")).unwrap();
    fs::write(gh_only_ws.join(".github/workflows/ci.yml"), ci_yaml).unwrap();

    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects,
            secret_store: secrets,
            ui_allowed_cidrs: allowlist,
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(state_dir.clone())
        .with_host_config(test_host_config())
        .with_runner_registry(test_runner_registry()),
    );

    let router = build_console_router(Arc::clone(&state));
    let auth = format!("Bearer {}", token.as_str());

    // Verify clean passing ticket-backed PR #88 resolves BOTH ticket #55 AND brake publication!
    let pr_resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v2/projects/same-slug-gh/prs/88/refs",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(pr_resp.status(), StatusCode::OK);
    let pr_bundle: PrV2ReferenceBundle =
        serde_json::from_value(read_json_body(pr_resp).await).unwrap();
    assert_eq!(pr_bundle.linked_tickets.len(), 1);
    assert_eq!(pr_bundle.linked_tickets[0].ticket_id, "55");
    assert_eq!(
        pr_bundle.linked_tickets[0].web_url.as_deref(),
        Some("https://github.com/mikeacjones/same-slug/issues/55")
    );
    assert_eq!(pr_bundle.brake_publications.len(), 1);
    assert_eq!(
        pr_bundle.brake_publications[0].target,
        VerificationTarget::PullRequestHead
    );

    // Verify Gate-5 LedgerOnly row with PR workitem_id reports `BaseBranch` from persisted column!
    let brakes_resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v2/projects/same-slug-gh/brakes",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(brakes_resp.status(), StatusCode::OK);
    let brakes: BrakePublicationsV2Response =
        serde_json::from_value(read_json_body(brakes_resp).await).unwrap();
    let gate5 = brakes
        .publications
        .iter()
        .find(|b| b.policy == BrakePublicationPolicy::LedgerOnly)
        .expect("Gate-5 LedgerOnly brake");
    assert_eq!(gate5.state, BrakePublicationState::NotRequired);
    assert_eq!(gate5.target, VerificationTarget::BaseBranch);

    // Verify newer commit (`verified_at_ms` newer, gen=1) beats older commit (gen=2) AND superseded `.slot.gen` is rejected!
    let cov_resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v2/projects/same-slug-gh/ci-coverage",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(cov_resp.status(), StatusCode::OK);
    let cov: ProjectCiCoverageV2Response =
        serde_json::from_value(read_json_body(cov_resp).await).unwrap();
    let winner = cov.latest_plan.expect("verified newer plan must win");
    assert_eq!(
        winner.advisories[0].estimated_minutes_per_run, 99,
        "newer verified_at_ms (gen=1) must beat older commit (gen=2) and superseded slot.gen must be rejected"
    );

    // Verify Forgejo preview for `mikeacjones/same-slug` does NOT inherit GitHub's `publish_base_checks = true`!
    let uds_dir = TempDir::new().unwrap();
    let sock_path = uds_dir.path().join("console-local.sock");
    let lock_path = uds_dir.path().join("console-local.lock");
    let capability = Zeroizing::new("c".repeat(64));
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let bound = spawn_console_helper_uds_server(
        sock_path.clone(),
        lock_path,
        Arc::clone(&state),
        capability.clone(),
        shutdown_rx,
    )
    .expect("spawn helper UDS");

    let mut uds_headers = BTreeMap::new();
    uds_headers.insert(LOCAL_CAPABILITY_HEADER.to_string(), capability.to_string());
    let candidate_toml = "version = 2\n[git]\nbase_branch = \"main\"\nbranch_prefix = \"tsf/\"\n[runner]\nos = \"linux\"\nresources = \"heavy\"\nrequires = [\"rust\"]\ntimeout_minutes = 30\n[[check_groups]]\nname = \"rust-checks\"\nos = \"linux\"\nresources = \"heavy\"\nrequires = [\"rust\"]\nchecks = [\n  { name = \"rust-test\", tier = \"hermetic\", cmd = \"cargo test --workspace --locked\" }\n]\n";

    // Preview on `forgejo-local` (not registered in projects.toml -> publish_base_checks defaults false -> Push trigger NOT covered!)
    let fg_preview_req = serde_json::to_vec(&json!({
        "repo": "mikeacjones/same-slug",
        "base_sha": preview_sha,
        "git_host": "forgejo-local",
        "tsf_toml": candidate_toml,
        "ci_plan_options": {
            "acknowledgments": {
                "acknowledge_architecture_change": true
            }
        }
    }))
    .unwrap();
    let (fg_st, fg_bytes) = send_http1_over_uds(
        &sock_path,
        "POST",
        "/local/v2/onboarding/ci-migration-plan",
        &uds_headers,
        Some(&fg_preview_req),
    )
    .await
    .unwrap();
    assert_eq!(fg_st, 200, "{}", String::from_utf8_lossy(&fg_bytes));
    let fg_preview: OnboardingCiMigrationPreviewV2Response =
        serde_json::from_slice(&fg_bytes).unwrap();
    assert_eq!(fg_preview.repository.git_host.as_str(), "forgejo-local");
    assert_eq!(
        fg_preview.repository.web_url.as_deref(),
        Some("https://forgejo.local/mikeacjones/same-slug")
    );
    let fg_push_covered = fg_preview.coverage.iter().any(|c| {
        c.covered_triggers
            .iter()
            .any(|t| matches!(t, tsf_policy::ci_migration::TriggerSelector::Push { .. }))
    });
    assert!(
        !fg_push_covered,
        "Forgejo preview must NOT inherit same-slug GitHub project's publish_base_checks=true"
    );

    // Forgejo preview for a GitHub-only SHA MUST NOT consume GitHub's workspace (404, Spec P1-1)!
    let fg_gh_only_req = serde_json::to_vec(&json!({
        "repo": "mikeacjones/same-slug",
        "base_sha": gh_only_sha,
        "git_host": "forgejo-local",
        "tsf_toml": candidate_toml
    }))
    .unwrap();
    let (fg_404, _) = send_http1_over_uds(
        &sock_path,
        "POST",
        "/local/v2/onboarding/ci-migration-plan",
        &uds_headers,
        Some(&fg_gh_only_req),
    )
    .await
    .unwrap();
    assert_eq!(
        fg_404, 404,
        "Forgejo preview must refuse to consume a GitHub/unlabelled pinned workspace"
    );

    // Same repo preview on `github` DOES inherit registered GitHub project's `publish_base_checks = true`!
    let gh_preview_req = serde_json::to_vec(&json!({
        "repo": "mikeacjones/same-slug",
        "base_sha": preview_sha,
        "git_host": "github",
        "tsf_toml": candidate_toml,
        "ci_plan_options": {
            "acknowledgments": {
                "acknowledge_architecture_change": true
            }
        }
    }))
    .unwrap();
    let (gh_st, gh_bytes) = send_http1_over_uds(
        &sock_path,
        "POST",
        "/local/v2/onboarding/ci-migration-plan",
        &uds_headers,
        Some(&gh_preview_req),
    )
    .await
    .unwrap();
    assert_eq!(gh_st, 200, "{}", String::from_utf8_lossy(&gh_bytes));
    let gh_preview: OnboardingCiMigrationPreviewV2Response =
        serde_json::from_slice(&gh_bytes).unwrap();
    let gh_push_covered = gh_preview.coverage.iter().any(|c| {
        c.covered_triggers
            .iter()
            .any(|t| matches!(t, tsf_policy::ci_migration::TriggerSelector::Push { .. }))
    });
    assert!(
        gh_push_covered,
        "GitHub preview should inherit registered GitHub project's publish_base_checks=true"
    );

    let _ = shutdown_tx.send(());
    let _ = bound.server_task.await;
}

#[tokio::test]
async fn v2_not_required_brake_state_verified_ci_plan_rejection_pre_enrollment_preview_and_fast_meta()
{
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().to_path_buf();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let projects = Arc::new(StaticProjectsProvider::new(test_projects_config()));
    let secrets = Arc::new(InMemorySecretStore::new());
    let allowlist = CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()]).unwrap();

    let token = {
        let guard = ledger.lock().unwrap();
        let dev = guard
            .provision_console_device(
                "Operator Mac",
                ConsoleDevicePlatform::MacosLan,
                CallerAuthority::RemotePairedDevice,
                Some("pin-2"),
                1_797_695_000_000,
            )
            .unwrap();

        // Insert a LedgerOnly (NotRequired) Failure brake AND a Published Failure brake.
        let ext_ledger = deterministic_brake_external_id(
            "shelfarr",
            "workitem/mikeacjones/shelfarr/base/compare",
            "01JP4FNR000000000000000001",
        );
        guard
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: ext_ledger,
                project_id: "shelfarr".into(),
                workitem_id: "workitem/mikeacjones/shelfarr/base/compare".into(),
                run_id: "01JP4FNR000000000000000001".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                    .unwrap(),
                head_sha: "1111111111111111111111111111111111111111".into(),
                policy: BrakePublicationPolicy::LedgerOnly,
                conclusion: CheckRunConclusion::Failure,
                summary_title: "internal compare failed".into(),
                summary_markdown: "ledger only".into(),
                created_at_ms: 1_797_695_100_000,
                pr_number: None,
                verification_target: Some(VerificationTarget::BaseBranch),
                context_name: None,
            })
            .unwrap();

        let ext_pub_fail = deterministic_brake_external_id(
            "shelfarr",
            "workitem/mikeacjones/shelfarr/base/main",
            "01JP4FNR000000000000000002",
        );
        guard
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: ext_pub_fail.clone(),
                project_id: "shelfarr".into(),
                workitem_id: "workitem/mikeacjones/shelfarr/base/main".into(),
                run_id: "01JP4FNR000000000000000002".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                    .unwrap(),
                head_sha: "2222222222222222222222222222222222222222".into(),
                policy: BrakePublicationPolicy::BaseBranch,
                conclusion: CheckRunConclusion::Failure,
                summary_title: "base branch brake failed".into(),
                summary_markdown: "failed".into(),
                created_at_ms: 1_797_695_200_000,
                pr_number: None,
                verification_target: Some(VerificationTarget::BaseBranch),
                context_name: Some("tsf/check".into()),
            })
            .unwrap();
        guard
            .record_brake_publication_attempt_result(
                &ext_pub_fail,
                Ok(&PublicationReceipt {
                    external_id: ext_pub_fail.clone(),
                    external_check_id: Some("chk-fail-1".into()),
                    published_sha: "2222222222222222222222222222222222222222".into(),
                    context_name: "tsf/check".into(),
                    published_at_ms: 1_797_695_201_000,
                }),
                1_797_695_201_000,
                false,
            )
            .unwrap();
        dev.raw_token
    };

    // 1. Write an UNVERIFIED plan file (no matching `.v2.json` receipt) for `shelfarr`
    //    AND a provider-mismatched verified receipt (`git_host = "github"` on `demo-app` which is `forgejo-local`)!
    //    BOTH MUST be rejected fail-closed!
    let golden_v2 = build_golden_console_v2_fixtures();
    let golden_cov: ProjectCiCoverageV2Response =
        serde_json::from_value(golden_v2["project_ci_coverage_v2"].clone()).unwrap();
    let shelfarr_plan = golden_cov.latest_plan.unwrap();
    let unverified_sha = "3333333333333333333333333333333333333333";
    let dry_run_dir = state_dir.join("onboarding-dry-run");
    fs::create_dir_all(&dry_run_dir).unwrap();
    let orphan_plan = tsf_adapters::onboarding_receipt::PersistedOnboardingCiPlanArtifact {
        attempt_generation: 99,
        base_sha: unverified_sha.into(),
        tsf_toml_sha256: sha256_hex(b"version = 2\n"),
        publish_base_checks: true,
        repo_default_branch: Some("main".into()),
        plan: shelfarr_plan.clone(),
    };
    fs::write(
        dry_run_dir.join(format!("mikeacjones__shelfarr__{unverified_sha}.v2.plan.json")),
        serde_json::to_vec_pretty(&orphan_plan).unwrap(),
    )
    .unwrap();

    // Provider-mismatched verified receipt for `operator/demo-app`: receipt claims `github`,
    // whereas `demo-app` is configured on `forgejo-local` -> MUST be rejected!
    let mismatch_sha = "4444444444444444444444444444444444444444";
    let mismatch_toml_sha = sha256_hex(b"version = 2\n");
    let gen_m = begin_onboarding_dry_run_attempt(
        &state_dir,
        "operator",
        "demo-app",
        mismatch_sha,
        &mismatch_toml_sha,
    )
    .unwrap();
    let v1_m = OnboardingDryRunCheckReceipt {
        repo: "operator/demo-app".into(),
        base_sha: mismatch_sha.into(),
        repo_toml_sha256: mismatch_toml_sha.clone(),
        pool: "linux-standard".into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["unit".into()],
        completed_at_ms: 1_797_695_050_000,
        attempt_generation: gen_m,
        requires_v2_receipt: true,
    };
    let web_pid = PlatformId::new("studio-linux-web").unwrap();
    let web_rev = "docker:studio-linux-web:v2".to_string();
    let web_img = "tsf-linux-web-runner@sha256:1111111111111111111111111111111111111111111111111111111111111111".to_string();
    let v2_m = OnboardingDryRunCheckReceiptV2 {
        repository: RepositoryRef::new(GitHostId::github(), "operator/demo-app", None).unwrap(),
        attempt_generation: gen_m,
        base_sha: mismatch_sha.into(),
        tsf_toml_sha256: mismatch_toml_sha,
        extra_files_sha256: empty_onboarding_extra_files_sha256(),
        dry_run_checks_sha256: v1_m.canonical_sha256().unwrap(),
        verified_at_ms: 1_797_695_050_000,
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["unit".into()],
        platform_revisions: BTreeMap::from([(web_pid.clone(), web_rev.clone())]),
        image_revisions: BTreeMap::from([(web_pid.clone(), web_img.clone())]),
        group_executions: BTreeMap::from([
            (
                "rust-and-web".into(),
                DryRunGroupExecutionEvidence {
                    group_name: "rust-and-web".into(),
                    platform_id: web_pid.clone(),
                    platform_revision: web_rev.clone(),
                    image_revision: web_img.clone(),
                    runner_isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                    legacy_pool: None,
                },
            ),
            (
                "playwright-e2e".into(),
                DryRunGroupExecutionEvidence {
                    group_name: "playwright-e2e".into(),
                    platform_id: web_pid,
                    platform_revision: web_rev,
                    image_revision: web_img,
                    runner_isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                    legacy_pool: None,
                },
            ),
        ]),
        coverage_matrix_sha256: shelfarr_plan.coverage_matrix_sha256.clone(),
    };
    publish_onboarding_dry_run_receipts_atomic_if_current(
        &state_dir,
        &v1_m,
        Some((&v2_m, &shelfarr_plan, false)),
        gen_m,
    )
    .unwrap();

    // 2. Also stage a real pinned onboarding workspace for `POST /local/v2/onboarding/ci-migration-plan`!
    let preview_sha = "5555555555555555555555555555555555555555";
    let pinned_ws = tsf_adapters::mcp_session::onboarding_pinned_workspace_dir(
        &state_dir,
        "mikeacjones",
        "new-repo",
        preview_sha,
    )
    .expect("canonical pinned onboarding workspace dir");
    fs::create_dir_all(pinned_ws.join(".github/workflows")).unwrap();
    fs::write(
        pinned_ws.join(".github/workflows/ci.yml"),
        r#"
name: CI
on:
  pull_request:
    branches: [main]
  push:
    branches: [main]
jobs:
  rust-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo test --workspace --locked
"#,
    )
    .unwrap();
    fs::write(
        pinned_ws.join(".github/workflows/release.yml"),
        r#"
name: Release
on:
  push:
    branches: [main]
    tags: ["v*"]
  workflow_dispatch:
jobs:
  docker-release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: docker/build-push-action@v6
        with:
          platforms: linux/amd64,linux/arm64
          push: true
"#,
    )
    .unwrap();

    // 3. Attach a custom GitHub Enterprise GitHost adapter (`github-enterprise`) to prove
    //    adapter-supplied `descriptor()` is used (never misclassified as Forgejo!).
    struct StubEnterpriseGitHub {
        id: GitHostId,
    }
    impl tsf_adapters::git_host::GitHost for StubEnterpriseGitHub {
        fn host_id(&self) -> &GitHostId {
            &self.id
        }
        fn adapter_kind(&self) -> tsf_policy::config::GitHostAdapterKind {
            tsf_policy::config::GitHostAdapterKind::Github
        }
        fn descriptor(&self) -> tsf_policy::console_contracts_v2::GitHostDescriptor {
            tsf_adapters::git_host::git_host_descriptor_from_config(
                &self.id,
                &tsf_policy::config::GitHostConfig {
                    adapter: tsf_policy::config::GitHostAdapterKind::Github,
                    base_url: Some("https://github.enterprise.internal".into()),
                    credential_account: None,
                },
            )
        }
        fn repository_web_url(&self, repository: &str) -> String {
            format!("https://github.enterprise.internal/{repository}")
        }
        fn pull_request_web_url(&self, repository: &str, pull_request_id: &str) -> String {
            format!("https://github.enterprise.internal/{repository}/pull/{pull_request_id}")
        }
        fn commit_web_url(&self, repository: &str, sha: &str) -> String {
            format!("https://github.enterprise.internal/{repository}/commit/{sha}")
        }
        fn inspect<'a>(
            &'a self,
            _target: &'a RepositoryRef,
        ) -> tsf_adapters::git_host::BoxGitHostFuture<'a, tsf_adapters::git_host::RepositorySnapshot>
        {
            Box::pin(async { Err(tsf_adapters::git_host::GitHostError::Provider("stub".into())) })
        }
        fn prepare_checkout<'a>(
            &'a self,
            _target: &'a tsf_policy::trigger::CheckoutTarget,
        ) -> tsf_adapters::git_host::BoxGitHostFuture<'a, tsf_adapters::git_host::CheckoutSource>
        {
            Box::pin(async { Err(tsf_adapters::git_host::GitHostError::Provider("stub".into())) })
        }
        fn resolve_verification_target<'a>(
            &'a self,
            _target: &'a tsf_policy::identity::PullRequestRef,
            _mode: tsf_policy::identity::VerificationTarget,
        ) -> tsf_adapters::git_host::BoxGitHostFuture<
            'a,
            tsf_adapters::git_host::ResolvedVerificationRevision,
        > {
            Box::pin(async { Err(tsf_adapters::git_host::GitHostError::Provider("stub".into())) })
        }
        fn publish_brake<'a>(
            &'a self,
            _req: &'a tsf_adapters::git_host::BrakePublicationRequest,
        ) -> tsf_adapters::git_host::BoxGitHostFuture<'a, PublicationReceipt> {
            Box::pin(async { Err(tsf_adapters::git_host::GitHostError::Provider("stub".into())) })
        }
        fn reconcile_protections<'a>(
            &'a self,
            _target: &'a RepositoryRef,
            _intent: &'a tsf_policy::protection::ProtectionIntent,
            _authority: tsf_policy::trigger::AuthorityContext,
        ) -> tsf_adapters::git_host::BoxGitHostFuture<'a, tsf_policy::protection::ProtectionReport>
        {
            Box::pin(async { Err(tsf_adapters::git_host::GitHostError::Provider("stub".into())) })
        }
        fn open_or_update_pr<'a>(
            &'a self,
            _req: &'a tsf_adapters::git_host::PullRequestMutation,
            _authority: tsf_policy::trigger::AuthorityContext,
        ) -> tsf_adapters::git_host::BoxGitHostFuture<'a, tsf_adapters::git_host::PullRequestSnapshot>
        {
            Box::pin(async { Err(tsf_adapters::git_host::GitHostError::Provider("stub".into())) })
        }
        fn merge_pr<'a>(
            &'a self,
            _req: &'a tsf_adapters::git_host::ConditionalMergeRequest,
        ) -> tsf_adapters::git_host::BoxGitHostFuture<'a, tsf_adapters::git_host::MergeReceipt>
        {
            Box::pin(async { Err(tsf_adapters::git_host::GitHostError::Provider("stub".into())) })
        }
    }

    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects,
            secret_store: secrets,
            ui_allowed_cidrs: allowlist,
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(state_dir.clone())
        .with_host_config(test_host_config())
        .with_runner_registry(test_runner_registry())
        .with_git_host(
            GitHostId::new("github-enterprise").unwrap(),
            Arc::new(StubEnterpriseGitHub {
                id: GitHostId::new("github-enterprise").unwrap(),
            }),
        ),
    );

    let router = build_console_router(Arc::clone(&state));
    let auth = format!("Bearer {}", token.as_str());

    // A. `NotRequired` state and `conclusion` preserved cleanly on `/api/v2/projects/shelfarr/brakes`
    let brakes_resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v2/projects/shelfarr/brakes",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(brakes_resp.status(), StatusCode::OK);
    let brakes: BrakePublicationsV2Response =
        serde_json::from_value(read_json_body(brakes_resp).await).unwrap();
    let ledger_only = brakes
        .publications
        .iter()
        .find(|b| b.policy == BrakePublicationPolicy::LedgerOnly)
        .expect("ledger-only brake");
    assert_eq!(ledger_only.state, BrakePublicationState::NotRequired);
    assert_eq!(ledger_only.conclusion, Some(CheckRunConclusion::Failure));
    assert!(ledger_only.receipt.is_none());
    assert!(ledger_only.published_sha.is_empty());
    assert!(ledger_only.context_name.is_empty());

    let pub_fail = brakes
        .publications
        .iter()
        .find(|b| b.policy == BrakePublicationPolicy::BaseBranch)
        .expect("published failing brake");
    assert_eq!(pub_fail.state, BrakePublicationState::Published);
    assert_eq!(pub_fail.conclusion, Some(CheckRunConclusion::Failure));

    // B. Unverified plan on `shelfarr` AND provider-mismatched plan on `demo-app` MUST both be rejected!
    for pid in ["shelfarr", "demo-app"] {
        let cov_resp = router
            .clone()
            .oneshot(req_with_peer(
                Method::GET,
                &format!("/api/v2/projects/{pid}/ci-coverage"),
                "127.0.0.1",
                &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
                Vec::new(),
            ))
            .await
            .unwrap();
        assert_eq!(cov_resp.status(), StatusCode::OK);
        let cov: ProjectCiCoverageV2Response =
            serde_json::from_value(read_json_body(cov_resp).await).unwrap();
        assert!(
            cov.latest_plan.is_none(),
            "unverified or host-mismatched plan for '{pid}' must be rejected fail-closed"
        );
    }

    // C. Adapter-supplied descriptor for `github-enterprise` is classified as `github` (never Forgejo!)
    let plat_resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v2/platforms",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(plat_resp.status(), StatusCode::OK);
    let plat: RunnerPlatformsV2Response =
        serde_json::from_value(read_json_body(plat_resp).await).unwrap();
    let ghe = plat
        .git_hosts
        .iter()
        .find(|h| h.id.as_str() == "github-enterprise")
        .expect("github-enterprise host descriptor");
    assert_eq!(ghe.adapter, "github");
    assert!(ghe.supports_source_pinned_checks);
    assert_eq!(
        ghe.web_base_url.as_deref(),
        Some("https://github.enterprise.internal")
    );

    // D. Pre-enrollment `POST /local/v2/onboarding/ci-migration-plan` succeeds over Local Mac UDS!
    let uds_dir = TempDir::new().unwrap();
    let sock_path = uds_dir.path().join("console-local.sock");
    let lock_path = uds_dir.path().join("console-local.lock");
    let capability = Zeroizing::new("b".repeat(64));
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let bound = spawn_console_helper_uds_server(
        sock_path.clone(),
        lock_path,
        Arc::clone(&state),
        capability.clone(),
        shutdown_rx,
    )
    .expect("spawn helper UDS");

    let mut uds_headers = BTreeMap::new();
    uds_headers.insert(LOCAL_CAPABILITY_HEADER.to_string(), capability.to_string());
    let preview_req = serde_json::to_vec(&json!({
        "repo": "mikeacjones/new-repo",
        "base_sha": preview_sha,
        "tsf_toml": "version = 2\n[git]\nbase_branch = \"main\"\nbranch_prefix = \"tsf/\"\n[runner]\nos = \"linux\"\nresources = \"heavy\"\nrequires = [\"rust\"]\ntimeout_minutes = 30\n[[check_groups]]\nname = \"rust-checks\"\nos = \"linux\"\nresources = \"heavy\"\nrequires = [\"rust\"]\nchecks = [\n  { name = \"rust-test\", tier = \"hermetic\", cmd = \"cargo test --workspace --locked\" }\n]\n"
    }))
    .unwrap();
    let (st, body) = send_http1_over_uds(
        &sock_path,
        "POST",
        "/local/v2/onboarding/ci-migration-plan",
        &uds_headers,
        Some(&preview_req),
    )
    .await
    .unwrap();
    assert_eq!(
        st,
        200,
        "pre-enrollment preview body: {}",
        String::from_utf8_lossy(&body)
    );
    let preview: OnboardingCiMigrationPreviewV2Response = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        preview.repository.web_url.as_deref(),
        Some("https://github.com/mikeacjones/new-repo")
    );
    assert!(!preview.coverage.is_empty());
    assert!(!preview.advisories.is_empty());
    assert!(preview.verified_receipt_v2.is_none());
    assert_eq!(preview.platforms.len(), 3);

    let _ = shutdown_tx.send(());
    let _ = bound.server_task.await;
}

#[tokio::test]
async fn round3_regressions_bundle_consistency_preview_binding_context_and_standalone_workitems() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().to_path_buf();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let projects = Arc::new(StaticProjectsProvider::new(test_projects_config()));
    let secrets = Arc::new(InMemorySecretStore::new());
    let allowlist = CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()]).unwrap();

    let token = {
        let guard = ledger.lock().unwrap();
        let dev = guard
            .provision_console_device(
                "Operator Mac",
                ConsoleDevicePlatform::MacosLan,
                CallerAuthority::RemotePairedDevice,
                Some("pin-r3"),
                1_797_695_000_000,
            )
            .unwrap();

        // 1. Pending adversarial-verify Brake publication MUST preserve `tsf/adversarial-verify`
        //    context_name BEFORE receipt is recorded (Standards P2).
        let ext_adv = deterministic_brake_external_id(
            "shelfarr",
            "workitem/mikeacjones/shelfarr/pr/91",
            "01JP4FR3000000000000000001",
        );
        guard
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: ext_adv,
                project_id: "shelfarr".into(),
                workitem_id: "workitem/mikeacjones/shelfarr/pr/91".into(),
                run_id: "01JP4FR3000000000000000001".into(),
                repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None)
                    .unwrap(),
                head_sha: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".into(),
                policy: BrakePublicationPolicy::PullRequest,
                conclusion: CheckRunConclusion::Success,
                summary_title: "adversarial verify pending".into(),
                summary_markdown: "pending publish".into(),
                created_at_ms: 1_797_695_500_000,
                pr_number: Some(91),
                verification_target: Some(VerificationTarget::PullRequestHead),
                context_name: Some("tsf/adversarial-verify".into()),
            })
            .unwrap();

        // 2. Seed standalone ticket workitems for BOTH GitHub (`shelfarr`) and Forgejo (`demo-app`)
        //    so `GET /api/v2/projects/{project_id}/workitems` returns provider-generated TicketRef.web_url!
        guard
            .upsert_run(
                &RunRecord {
                    run_ulid: "01JP4FR3000000000000000017".into(),
                    workitem_id: "workitem/mikeacjones/shelfarr/issue/17".into(),
                    project_id: "shelfarr".into(),
                    repo: "mikeacjones/shelfarr".into(),
                    task: "implement".into(),
                    tier: "standard".into(),
                    runner_pool: "linux-standard".into(),
                    harness: Some("codex".into()),
                    model: Some("gpt-5".into()),
                    effort: Some("medium".into()),
                    epoch_id: 1,
                    base_sha: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into()),
                    head_sha: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into()),
                    failure_bucket: None,
                    fault_code: None,
                    failure_sig_hash: None,
                    duration_ms: Some(12_000),
                    turns: Some(3),
                    input_tokens: Some(1000),
                    output_tokens: Some(500),
                    cache_read_tokens: Some(0),
                    thinking_tokens: Some(0),
                    landed_at_ms: None,
                    archive_pruned_stage: 0,
                    started_at_ms: 1_797_695_600_000,
                    finished_at_ms: Some(1_797_695_612_000),
                },
                None,
            )
            .unwrap();
        guard
            .upsert_run(
                &RunRecord {
                    run_ulid: "01JP4FR3000000000000000003".into(),
                    workitem_id: "workitem/v2/ticket/forgejo-local/forgejo-local/operator%2Fdemo-app/3"
                        .into(),
                    project_id: "demo-app".into(),
                    repo: "operator/demo-app".into(),
                    task: "implement".into(),
                    tier: "standard".into(),
                    runner_pool: "linux-standard".into(),
                    harness: Some("codex".into()),
                    model: Some("gpt-5".into()),
                    effort: Some("medium".into()),
                    epoch_id: 1,
                    base_sha: Some("cccccccccccccccccccccccccccccccccccccccc".into()),
                    head_sha: Some("dddddddddddddddddddddddddddddddddddddddd".into()),
                    failure_bucket: None,
                    fault_code: None,
                    failure_sig_hash: None,
                    duration_ms: Some(9_000),
                    turns: Some(2),
                    input_tokens: Some(800),
                    output_tokens: Some(400),
                    cache_read_tokens: Some(0),
                    thinking_tokens: Some(0),
                    landed_at_ms: None,
                    archive_pruned_stage: 0,
                    started_at_ms: 1_797_695_700_000,
                    finished_at_ms: Some(1_797_695_709_000),
                },
                None,
            )
            .unwrap();

        dev.raw_token
    };

    // 3. Stage pinned workspace for `mikeacjones/new-repo` to test:
    //    (a) Exact match returns `verified_receipt_v2: Some(...)`
    //    (b) Toggling `include_proposed_edits` OR adding `extra_files` yields `verified_receipt_v2: None` (Spec P1-1)
    //    (c) Interrupted bundle missing `<sha>.json` OR with mismatched `.toml.gen` is strictly rejected (Standards P1-2)
    let preview_sha = "7777777777777777777777777777777777777777";
    let pinned_ws = tsf_adapters::mcp_session::onboarding_pinned_workspace_dir(
        &state_dir,
        "mikeacjones",
        "new-repo",
        preview_sha,
    )
    .unwrap();
    fs::create_dir_all(pinned_ws.join(".github/workflows")).unwrap();
    fs::write(
        pinned_ws.join(".github/workflows/ci.yml"),
        r#"
name: CI
on:
  pull_request:
    branches: [main]
jobs:
  rust-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo test --workspace --locked
"#,
    )
    .unwrap();

    let pinned_ws_meta = tsf_adapters::mcp_session::onboarding_pinned_workspace_meta_path(
        &state_dir,
        "mikeacjones",
        "new-repo",
        preview_sha,
    )
    .unwrap();
    fs::write(
        &pinned_ws_meta,
        serde_json::to_vec(&json!({
            "git_host": "github",
            "repo": "mikeacjones/new-repo",
            "default_branch": "main",
            "pinned_sha": preview_sha
        }))
        .unwrap(),
    )
    .unwrap();

    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects,
            secret_store: secrets,
            ui_allowed_cidrs: allowlist,
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(state_dir.clone())
        .with_host_config(test_host_config())
        .with_runner_registry(test_runner_registry()),
    );

    let router = build_console_router(Arc::clone(&state));
    let auth = format!("Bearer {}", token.as_str());

    // A. Pending `tsf/adversarial-verify` context is preserved before receipt!
    let brakes_resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v2/projects/shelfarr/brakes",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(brakes_resp.status(), StatusCode::OK);
    let brakes: BrakePublicationsV2Response =
        serde_json::from_value(read_json_body(brakes_resp).await).unwrap();
    assert_eq!(brakes.publications.len(), 1);
    assert_eq!(brakes.publications[0].state, BrakePublicationState::Pending);
    assert_eq!(brakes.publications[0].context_name, "tsf/adversarial-verify");

    // B. Standalone workitems endpoint returns provider-generated TicketRef.web_url for GitHub AND Forgejo!
    let gh_wi_resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v2/projects/shelfarr/workitems",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(gh_wi_resp.status(), StatusCode::OK);
    let gh_wi: WorkItemsV2Response =
        serde_json::from_value(read_json_body(gh_wi_resp).await).unwrap();
    assert_eq!(gh_wi.workitems.len(), 1);
    assert_eq!(
        gh_wi.workitems[0]
            .ticket
            .as_ref()
            .and_then(|t| t.web_url.as_deref()),
        Some("https://github.com/mikeacjones/shelfarr/issues/17")
    );

    let fg_wi_resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v2/projects/demo-app/workitems",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(fg_wi_resp.status(), StatusCode::OK);
    let fg_wi_val = read_json_body(fg_wi_resp).await;
    let fg_wi_raw = serde_json::to_string(&fg_wi_val).unwrap();
    assert!(
        !fg_wi_raw.contains("github.com"),
        "Forgejo standalone workitems MUST contain zero github.com URLs: {fg_wi_raw}"
    );
    let fg_wi: WorkItemsV2Response = serde_json::from_value(fg_wi_val).unwrap();
    assert_eq!(fg_wi.workitems.len(), 1);
    assert_eq!(
        fg_wi.workitems[0]
            .ticket
            .as_ref()
            .and_then(|t| t.web_url.as_deref()),
        Some("https://forgejo.local/operator/demo-app/issues/3")
    );

    // C. Pre-enrollment preview full plan + `extra_files_sha256` verification & v1/v2 bundle rejection
    let uds_dir = TempDir::new().unwrap();
    let sock_path = uds_dir.path().join("console-local.sock");
    let lock_path = uds_dir.path().join("console-local.lock");
    let capability = Zeroizing::new("d".repeat(64));
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let bound = spawn_console_helper_uds_server(
        sock_path.clone(),
        lock_path,
        Arc::clone(&state),
        capability.clone(),
        shutdown_rx,
    )
    .expect("spawn helper UDS");

    let mut uds_headers = BTreeMap::new();
    uds_headers.insert(LOCAL_CAPABILITY_HEADER.to_string(), capability.to_string());
    let candidate_toml = "version = 2\n[git]\nbase_branch = \"main\"\nbranch_prefix = \"tsf/\"\n[runner]\nos = \"linux\"\nresources = \"heavy\"\nrequires = [\"rust\"]\ntimeout_minutes = 30\n[[check_groups]]\nname = \"rust-checks\"\nos = \"linux\"\nresources = \"heavy\"\nrequires = [\"rust\"]\nchecks = [\n  { name = \"rust-test\", tier = \"hermetic\", cmd = \"cargo test --workspace --locked\" }\n]\n";

    // First compute the canonical preview plan with `include_proposed_edits: false` and empty `extra_files`.
    let base_req = serde_json::to_vec(&json!({
        "repo": "mikeacjones/new-repo",
        "base_sha": preview_sha,
        "tsf_toml": candidate_toml,
        "ci_plan_options": {
            "include_proposed_edits": false,
            "acknowledgments": {
                "acknowledge_architecture_change": true,
                "acknowledge_verification_target_change": true
            }
        }
    }))
    .unwrap();
    let (st0, body0) = send_http1_over_uds(
        &sock_path,
        "POST",
        "/local/v2/onboarding/ci-migration-plan",
        &uds_headers,
        Some(&base_req),
    )
    .await
    .unwrap();
    assert_eq!(st0, 200, "{}", String::from_utf8_lossy(&body0));
    let preview0: OnboardingCiMigrationPreviewV2Response = serde_json::from_slice(&body0).unwrap();
    assert!(preview0.verified_receipt_v2.is_none());

    // Now publish a real verified v1 + v2 receipt bundle matching `preview0.plan` and empty `extra_files`.
    let toml_sha = sha256_hex(candidate_toml.as_bytes());
    let attempt_gen = begin_onboarding_dry_run_attempt(
        &state_dir,
        "mikeacjones",
        "new-repo",
        preview_sha,
        &toml_sha,
    )
    .unwrap();
    let candidate_cfg = tsf_policy::config::RepoConfig::from_toml_str(candidate_toml).unwrap();
    let v1_rec = OnboardingDryRunCheckReceipt {
        repo: "mikeacjones/new-repo".into(),
        base_sha: preview_sha.into(),
        repo_toml_sha256: toml_sha.clone(),
        pool: candidate_cfg.runner.pool.as_str().into(),
        runner_isolation: "disposable_runner".into(),
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["rust-checks/rust-test".into()],
        completed_at_ms: 1_797_695_800_000,
        attempt_generation: attempt_gen,
        requires_v2_receipt: true,
    };
    let web_pid = PlatformId::new("studio-linux-web").unwrap();
    let web_rev = "docker:studio-linux-web:v2".to_string();
    let web_img = "tsf-linux-web-runner@sha256:1111111111111111111111111111111111111111111111111111111111111111".to_string();
    let v2_rec = OnboardingDryRunCheckReceiptV2 {
        repository: RepositoryRef::new(GitHostId::github(), "mikeacjones/new-repo", None).unwrap(),
        attempt_generation: attempt_gen,
        base_sha: preview_sha.into(),
        tsf_toml_sha256: toml_sha.clone(),
        extra_files_sha256: empty_onboarding_extra_files_sha256(),
        dry_run_checks_sha256: v1_rec.canonical_sha256().unwrap(),
        verified_at_ms: 1_797_695_800_000,
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec!["rust-checks/rust-test".into()],
        platform_revisions: BTreeMap::from([(web_pid.clone(), web_rev.clone())]),
        image_revisions: BTreeMap::from([(web_pid.clone(), web_img.clone())]),
        group_executions: BTreeMap::from([(
            "rust-checks".into(),
            DryRunGroupExecutionEvidence {
                group_name: "rust-checks".into(),
                platform_id: web_pid,
                platform_revision: web_rev,
                image_revision: web_img,
                runner_isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                legacy_pool: None,
            },
        )]),
        coverage_matrix_sha256: preview0.plan.coverage_matrix_sha256.clone(),
    };
    publish_onboarding_dry_run_receipts_atomic_if_current(
        &state_dir,
        &v1_rec,
        Some((&v2_rec, &preview0.plan, true)),
        attempt_gen,
    )
    .unwrap();

    // Exact match -> `verified_receipt_v2` MUST be `Some(...)`!
    let (st_match, body_match) = send_http1_over_uds(
        &sock_path,
        "POST",
        "/local/v2/onboarding/ci-migration-plan",
        &uds_headers,
        Some(&base_req),
    )
    .await
    .unwrap();
    assert_eq!(st_match, 200);
    let preview_match: OnboardingCiMigrationPreviewV2Response =
        serde_json::from_slice(&body_match).unwrap();
    assert!(
        preview_match.verified_receipt_v2.is_some(),
        "exact matching plan + empty extra_files MUST return verified_receipt_v2"
    );

    // Changing `include_proposed_edits` to `true` alters `proposed_edits` while keeping the same
    // `coverage_matrix_sha256` -> `verified_receipt_v2` MUST become `None` (Spec P1-1)!
    let edits_req = serde_json::to_vec(&json!({
        "repo": "mikeacjones/new-repo",
        "base_sha": preview_sha,
        "tsf_toml": candidate_toml,
        "ci_plan_options": {
            "include_proposed_edits": true,
            "acknowledgments": {
                "acknowledge_architecture_change": true,
                "acknowledge_verification_target_change": true
            }
        }
    }))
    .unwrap();
    let (st_edits, body_edits) = send_http1_over_uds(
        &sock_path,
        "POST",
        "/local/v2/onboarding/ci-migration-plan",
        &uds_headers,
        Some(&edits_req),
    )
    .await
    .unwrap();
    assert_eq!(st_edits, 200);
    let preview_edits: OnboardingCiMigrationPreviewV2Response =
        serde_json::from_slice(&body_edits).unwrap();
    assert_eq!(
        preview_edits.plan.coverage_matrix_sha256,
        preview0.plan.coverage_matrix_sha256,
        "coverage_matrix_sha256 stays identical when only proposed_edits changes"
    );
    assert!(
        !preview_edits.plan.proposed_edits.is_empty(),
        "include_proposed_edits=true must synthesize proposed_edits"
    );
    assert!(
        preview_edits.verified_receipt_v2.is_none(),
        "changing include_proposed_edits MUST clear verified_receipt_v2"
    );

    // Adding non-empty `extra_files` -> `extra_files_sha256` differs -> `verified_receipt_v2` MUST be `None`!
    let extra_req = serde_json::to_vec(&json!({
        "repo": "mikeacjones/new-repo",
        "base_sha": preview_sha,
        "tsf_toml": candidate_toml,
        "extra_files": {
            ".github/workflows/ci.yml": "# modified overlay\n"
        },
        "ci_plan_options": {
            "include_proposed_edits": false,
            "acknowledgments": {
                "acknowledge_architecture_change": true,
                "acknowledge_verification_target_change": true
            }
        }
    }))
    .unwrap();
    let (st_extra, body_extra) = send_http1_over_uds(
        &sock_path,
        "POST",
        "/local/v2/onboarding/ci-migration-plan",
        &uds_headers,
        Some(&extra_req),
    )
    .await
    .unwrap();
    assert_eq!(st_extra, 200);
    let preview_extra: OnboardingCiMigrationPreviewV2Response =
        serde_json::from_slice(&body_extra).unwrap();
    assert!(
        preview_extra.verified_receipt_v2.is_none(),
        "changing extra_files MUST clear verified_receipt_v2"
    );

    // Spec P1-2: Unregistered CI-migrated repo defaults `publish_base_checks = true`, so toggling
    // `publish_base_checks: false` on a PR-only workflow leaves `plan` identical yet MUST clear
    // `verified_receipt_v2` because `art.publish_base_checks` was `true`!
    let base_checks_req = serde_json::to_vec(&json!({
        "repo": "mikeacjones/new-repo",
        "base_sha": preview_sha,
        "tsf_toml": candidate_toml,
        "ci_plan_options": {
            "include_proposed_edits": false,
            "publish_base_checks": false,
            "acknowledgments": {
                "acknowledge_architecture_change": true,
                "acknowledge_verification_target_change": true
            }
        }
    }))
    .unwrap();
    let (st_bc, body_bc) = send_http1_over_uds(
        &sock_path,
        "POST",
        "/local/v2/onboarding/ci-migration-plan",
        &uds_headers,
        Some(&base_checks_req),
    )
    .await
    .unwrap();
    assert_eq!(st_bc, 200);
    let preview_bc: OnboardingCiMigrationPreviewV2Response =
        serde_json::from_slice(&body_bc).unwrap();
    assert_eq!(
        preview_bc.plan, preview0.plan,
        "PR-only workflow yields identical CiMigrationPlan when publish_base_checks toggles"
    );
    assert!(
        preview_bc.verified_receipt_v2.is_none(),
        "toggling publish_base_checks MUST clear verified_receipt_v2 even when plan is identical"
    );

    // Standards P2-4: Legacy pending Brake row with `context_name: None` reports `""` (not fabricated `"tsf/check"`).
    {
        let guard = ledger.lock().unwrap();
        let ext_legacy_ctx = deterministic_brake_external_id(
            "demo-app",
            "workitem/v2/pr/forgejo-local/operator%2Fdemo-app/12",
            "01JP4FR4000000000000000001",
        );
        guard
            .upsert_brake_publication_intent(&BrakePublicationIntent {
                external_id: ext_legacy_ctx,
                project_id: "demo-app".into(),
                workitem_id: "workitem/v2/pr/forgejo-local/operator%2Fdemo-app/12".into(),
                run_id: "01JP4FR4000000000000000001".into(),
                repository: RepositoryRef::new(
                    GitHostId::new("forgejo-local").unwrap(),
                    "operator/demo-app",
                    None,
                )
                .unwrap(),
                head_sha: "ffffffffffffffffffffffffffffffffffffffff".into(),
                policy: BrakePublicationPolicy::PullRequest,
                conclusion: CheckRunConclusion::Success,
                summary_title: "legacy pending".into(),
                summary_markdown: "no context yet".into(),
                created_at_ms: 1_797_695_900_000,
                pr_number: Some(12),
                verification_target: Some(VerificationTarget::PullRequestHead),
                context_name: None,
            })
            .unwrap();
    }
    let fg_brakes_resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v2/projects/demo-app/brakes",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(fg_brakes_resp.status(), StatusCode::OK);
    let fg_brakes: BrakePublicationsV2Response =
        serde_json::from_value(read_json_body(fg_brakes_resp).await).unwrap();
    assert_eq!(fg_brakes.publications.len(), 1);
    assert_eq!(
        fg_brakes.publications[0].context_name, "",
        "legacy pending row without context_name must not fabricate 'tsf/check'"
    );

    // Standards P2-1: Flood 60 newer workitems in `demo-app` and verify `shelfarr`'s older workitem
    // is STILL returned by `GET /api/v2/projects/shelfarr/workitems`!
    {
        let guard = ledger.lock().unwrap();
        for idx in 100..160u64 {
            guard
                .upsert_run(
                    &RunRecord {
                        run_ulid: format!("01JP4FOTHER00000000000{idx:04}"),
                        workitem_id: format!(
                            "workitem/v2/ticket/forgejo-local/forgejo-local/operator%2Fdemo-app/{idx}"
                        ),
                        project_id: "demo-app".into(),
                        repo: "operator/demo-app".into(),
                        task: "implement".into(),
                        tier: "standard".into(),
                        runner_pool: "linux-standard".into(),
                        harness: None,
                        model: None,
                        effort: None,
                        epoch_id: 1,
                        base_sha: None,
                        head_sha: None,
                        failure_bucket: None,
                        fault_code: None,
                        failure_sig_hash: None,
                        duration_ms: None,
                        turns: None,
                        input_tokens: None,
                        output_tokens: None,
                        cache_read_tokens: None,
                        thinking_tokens: None,
                        landed_at_ms: None,
                        archive_pruned_stage: 0,
                        started_at_ms: 1_797_696_000_000 + (idx as i64) * 1000,
                        finished_at_ms: Some(1_797_696_000_500 + (idx as i64) * 1000),
                    },
                    None,
                )
                .unwrap();
        }
    }
    let gh_wi_after_flood = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v2/projects/shelfarr/workitems",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(gh_wi_after_flood.status(), StatusCode::OK);
    let gh_wi_flooded: WorkItemsV2Response =
        serde_json::from_value(read_json_body(gh_wi_after_flood).await).unwrap();
    assert_eq!(
        gh_wi_flooded.workitems.len(),
        1,
        "60 newer workitems in another project must NOT suppress shelfarr's workitem"
    );

    // Spec P2-3: Writing a live `$state_dir/host.toml` with a newly added git_host takes effect
    // immediately on `GET /api/v2/platforms` without restarting `UiConsoleState`!
    fs::write(
        state_dir.join("host.toml"),
        r#"
version = 1

[temporal]
profile = "tsf"

[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:7334"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.0/8"]

[capacity]
total_ram_gib = 128
host_reserve_gib = 32
linux_pool_gib = 48
macos_slot_gib = 24
macos_slots = 2
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 60
run_archive_ceiling_gib = 40
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 1
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 15
reserve_pct_agy_3p = 15
reserve_pct_codex_chatgpt = 15

[signing]
committer_name = "tsf-factory[bot]"
committer_email = "tsf-factory@example.com"
ssh_signing_keychain_account = "tsf-ssh-sign"
codesign_cert_sha1 = "0123456789abcdef0123456789abcdef01234567"

[github]

[git_hosts.github]
adapter = "github"

[git_hosts.forgejo-reloaded]
adapter = "forgejo"
base_url = "https://forgejo-reloaded.local"
credential_account = "tsf-forgejo-factory-token"

[ticket_trackers.github]
adapter = "github"

[observability]
ops_repo = "mikeacjones/tsf-ops"
desktop_notifications = false
"#,
    )
    .unwrap();
    let reloaded_plat_resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v2/platforms",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(reloaded_plat_resp.status(), StatusCode::OK);
    let reloaded_plat: RunnerPlatformsV2Response =
        serde_json::from_value(read_json_body(reloaded_plat_resp).await).unwrap();
    assert!(
        reloaded_plat
            .git_hosts
            .iter()
            .any(|h| h.id.as_str() == "forgejo-reloaded"),
        "live $state_dir/host.toml reload must reflect newly added git_host without restart"
    );

    // Spec P1-1: Omitting `repo_default_branch` on a non-empty CI inventory MUST clear
    // `verified_receipt_v2` via `verify_onboarding_dry_run_receipt_shared`!
    let orig_meta_bytes = fs::read(&pinned_ws_meta).unwrap();
    fs::remove_file(&pinned_ws_meta).unwrap();
    let dry_run_wf_meta = tsf_adapters::mcp_session::onboarding_dry_run_workflows_meta_path(
        &state_dir,
        "mikeacjones",
        "new-repo",
        preview_sha,
    )
    .unwrap();
    let orig_dry_run_wf_meta = fs::read(&dry_run_wf_meta).ok();
    let _ = fs::remove_file(&dry_run_wf_meta);
    let (st_no_branch, body_no_branch) = send_http1_over_uds(
        &sock_path,
        "POST",
        "/local/v2/onboarding/ci-migration-plan",
        &uds_headers,
        Some(&base_req),
    )
    .await
    .unwrap();
    assert_eq!(st_no_branch, 200);
    let preview_no_branch: OnboardingCiMigrationPreviewV2Response =
        serde_json::from_slice(&body_no_branch).unwrap();
    assert!(
        preview_no_branch.verified_receipt_v2.is_none(),
        "missing authoritative default_branch on non-empty CI inventory MUST clear verified_receipt_v2"
    );
    fs::write(&pinned_ws_meta, &orig_meta_bytes).unwrap();
    if let Some(bytes) = orig_dry_run_wf_meta {
        fs::write(&dry_run_wf_meta, bytes).unwrap();
    }

    // Spec P1-1: Shrinking `studio-linux` capacity budget below `rust-checks` (`heavy`) via live
    // `$state_dir/host.toml` MUST cause `verify_onboarding_dry_run_receipt_shared` to clear `verified_receipt_v2`!
    fs::write(
        state_dir.join("host.toml"),
        r#"
version = 1

[temporal]
profile = "tsf"

[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:7334"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.0/8"]

[capacity]
total_ram_gib = 128
host_reserve_gib = 32
linux_pool_gib = 8
macos_slot_gib = 24
macos_slots = 2
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 60
run_archive_ceiling_gib = 40
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 1
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 15
reserve_pct_agy_3p = 15
reserve_pct_codex_chatgpt = 15

[signing]
committer_name = "tsf-factory[bot]"
committer_email = "tsf-factory@example.com"
ssh_signing_keychain_account = "tsf-ssh-sign"
codesign_cert_sha1 = "0123456789abcdef0123456789abcdef01234567"

[github]

[git_hosts.github]
adapter = "github"

[ticket_trackers.github]
adapter = "github"

[observability]
ops_repo = "mikeacjones/tsf-ops"
desktop_notifications = false
"#,
    )
    .unwrap();
    let (st_cap, body_cap) = send_http1_over_uds(
        &sock_path,
        "POST",
        "/local/v2/onboarding/ci-migration-plan",
        &uds_headers,
        Some(&base_req),
    )
    .await
    .unwrap();
    assert_eq!(st_cap, 200);
    let preview_cap: OnboardingCiMigrationPreviewV2Response =
        serde_json::from_slice(&body_cap).unwrap();
    assert!(
        preview_cap.verified_receipt_v2.is_none(),
        "shrinking live capacity budget below group requirements MUST clear verified_receipt_v2"
    );
    fs::remove_file(state_dir.join("host.toml")).unwrap();

    // Standards P1-1: Legacy GitHub-only PR detail/merge/review routes under `/api/v2/*` MUST
    // fail closed (400) for Forgejo repos (never routing Forgejo to GitHub)!
    let fg_pr_detail = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v2/prs/operator/demo-app/7",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(fg_pr_detail.status(), StatusCode::BAD_REQUEST);
    let fg_detail_body = read_json_body(fg_pr_detail).await;
    assert_eq!(
        fg_detail_body["code"].as_str(),
        Some("git_host_not_supported_on_legacy_pr_route")
    );

    let fg_pr_merge = router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v2/actions/pr/merge",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&json!({
                "project_id": "demo-app",
                "owner": "operator",
                "repo": "demo-app",
                "pr_number": 7
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(fg_pr_merge.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        read_json_body(fg_pr_merge).await["code"].as_str(),
        Some("git_host_not_supported_on_legacy_pr_route")
    );

    let fg_pr_review = router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v2/actions/pr/review",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&json!({
                "project_id": "demo-app",
                "pr_number": 7,
                "decision": "approve"
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(fg_pr_review.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        read_json_body(fg_pr_review).await["code"].as_str(),
        Some("git_host_not_supported_on_legacy_pr_route")
    );

    // Standards P1-1 (ambiguous cross-host slug): when the exact same `owner/repo` is enrolled
    // across BOTH `github` and `forgejo-local`, legacy `/api/v2/prs/{owner}/{repo}/{n}` and
    // `/api/v2/actions/pr/{merge,review}` MUST fail closed (`400 ambiguous_repository_git_host`)!
    let ambig_projects = Arc::new(StaticProjectsProvider::new(
        ProjectsConfig::from_toml_str(
            r#"
version = 1

[[projects]]
project_id = "shared-gh"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "github"

[[projects.repos]]
git_host = "github"
repository = "mikeacjones/shared-slug"
role = "primary"

[[projects]]
project_id = "shared-fg"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "forgejo-local"
operator_acknowledged_protection_limitations = true

[[projects.repos]]
git_host = "forgejo-local"
repository = "mikeacjones/shared-slug"
role = "primary"
"#,
        )
        .unwrap(),
    ));
    let ambig_state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: ambig_projects,
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_host_config(test_host_config()),
    );
    let ambig_router = build_console_router(ambig_state);
    let ambig_detail = ambig_router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v2/prs/mikeacjones/shared-slug/12",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(ambig_detail.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        read_json_body(ambig_detail).await["code"].as_str(),
        Some("ambiguous_repository_git_host")
    );
    let ambig_merge = ambig_router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v2/actions/pr/merge",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&json!({
                "owner": "mikeacjones",
                "repo": "shared-slug",
                "pr_number": 12
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(ambig_merge.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        read_json_body(ambig_merge).await["code"].as_str(),
        Some("ambiguous_repository_git_host")
    );

    // Standards P1-1 & P1-2:
    // 1. Hybrid project (`GitHub` Git host + `forgejo-local` Ticket tracker) MUST fail closed
    //    (400 `ticket_tracker_not_supported_on_legacy_action_route`) on ticket actions!
    // 2. GitHub primary + Forgejo companion project submitting `{ "project_id": ..., "repo": "companion-fg" }`
    //    WITHOUT `owner` MUST resolve the canonical Forgejo companion and fail closed (400)!
    let hybrid_projects = Arc::new(StaticProjectsProvider::new(
        ProjectsConfig::from_toml_str(
            r#"
version = 1

[[projects]]
project_id = "hybrid-tickets"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "forgejo-local"

[[projects.repos]]
git_host = "github"
repository = "mikeacjones/hybrid-app"
role = "primary"

[[projects]]
project_id = "hybrid-comp"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "github"
operator_acknowledged_protection_limitations = true

[[projects.repos]]
git_host = "github"
repository = "mikeacjones/primary-gh"
role = "primary"

[[projects.repos]]
git_host = "forgejo-local"
repository = "operator/companion-fg"
role = "companion_working"
"#,
        )
        .unwrap(),
    ));
    let hybrid_state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: hybrid_projects,
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        // Intentionally NO host_config and NO runner_registry to also verify Spec P2 default platforms!
    );
    let hybrid_router = build_console_router(hybrid_state);

    // Spec P2: Absent `host.toml` and no custom `runner_registry` still reports default platforms!
    let default_plat_resp = hybrid_router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v2/platforms",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(default_plat_resp.status(), StatusCode::OK);
    let default_plat: RunnerPlatformsV2Response =
        serde_json::from_value(read_json_body(default_plat_resp).await).unwrap();
    assert!(
        default_plat
            .platforms
            .iter()
            .any(|p| p.platform_id.as_str() == "studio-linux-base"),
        "default host platforms must include studio-linux-base when host.toml is absent"
    );

    // Standards P1-1: Hybrid GitHub-repo + Forgejo-tickets project rejects all 3 ticket action routes!
    for (uri, payload) in [
        (
            "/api/v2/actions/promote-intake",
            json!({ "project_id": "hybrid-tickets", "issue_number": 5 }),
        ),
        (
            "/api/v2/actions/clarification",
            json!({
                "project_id": "hybrid-tickets",
                "issue_number": 5,
                "answer": "yes",
                "concurrency": { "prompt_rev": 1, "issue_body_sha256": "abc" }
            }),
        ),
        (
            "/api/v2/actions/slash-command",
            json!({
                "project_id": "hybrid-tickets",
                "target_number": 5,
                "is_pr": false,
                "command": "/retry"
            }),
        ),
    ] {
        let resp = hybrid_router
            .clone()
            .oneshot(req_with_peer(
                Method::POST,
                uri,
                "127.0.0.1",
                &[
                    ("host", "127.0.0.1:7334"),
                    ("authorization", &auth),
                    ("content-type", "application/json"),
                ],
                serde_json::to_vec(&payload).unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "expected 400 on {uri}");
        assert_eq!(
            read_json_body(resp).await["code"].as_str(),
            Some("ticket_tracker_not_supported_on_legacy_action_route"),
            "expected ticket_tracker_not_supported_on_legacy_action_route on {uri}"
        );
    }

    // Standards P1-2: GitHub primary + Forgejo companion selected by `{ project_id, repo }` WITHOUT `owner`!
    let comp_merge = hybrid_router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v2/actions/pr/merge",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&json!({
                "project_id": "hybrid-comp",
                "repo": "companion-fg",
                "pr_number": 9
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(comp_merge.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        read_json_body(comp_merge).await["code"].as_str(),
        Some("git_host_not_supported_on_legacy_pr_route")
    );

    // Standards P1-2 & P1-3:
    // 1. Separate `ticket_tracker_repository` (`org/tickets` vs working repo `org/code`) MUST fail
    //    closed (`400 separate_ticket_tracker_repository_not_supported_on_legacy_action_route`).
    // 2. Two repos in ONE project sharing the same short name (`org-a/shared-name` and
    //    `org-b/shared-name`) MUST fail closed (`400 ambiguous_repository_git_host`) when queried
    //    by `{ project_id, repo: "shared-name" }` without `owner`!
    let r7_projects = Arc::new(StaticProjectsProvider::new(
        ProjectsConfig::from_toml_str(
            r#"
version = 1

[[projects]]
project_id = "sep-tickets"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "github"
ticket_tracker_repository = "org/tickets"

[[projects.repos]]
git_host = "github"
repository = "org/code"
role = "primary"

[[projects]]
project_id = "dup-short"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "github"

[[projects.repos]]
git_host = "github"
repository = "org-a/shared-name"
role = "primary"

[[projects.repos]]
git_host = "github"
repository = "org-b/shared-name"
role = "companion_working"
"#,
        )
        .unwrap(),
    ));
    let r7_state = Arc::new(UiConsoleState::new(UiConsoleConfig {
        ledger: Arc::clone(&ledger),
        projects: r7_projects,
        secret_store: Arc::new(InMemorySecretStore::new()),
        ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()]).unwrap(),
        quota_reserves: QuotaReserves::default(),
        poll_interval_ms: 50,
        default_long_poll_timeout_ms: 500,
    }));
    let r7_router = build_console_router(r7_state);

    let sep_promote = r7_router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v2/actions/promote-intake",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&json!({
                "project_id": "sep-tickets",
                "issue_number": 5
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(sep_promote.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        read_json_body(sep_promote).await["code"].as_str(),
        Some("separate_ticket_tracker_repository_not_supported_on_legacy_action_route")
    );

    let dup_short_merge = r7_router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v2/actions/pr/merge",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&json!({
                "project_id": "dup-short",
                "repo": "shared-name",
                "pr_number": 4
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(dup_short_merge.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        read_json_body(dup_short_merge).await["code"].as_str(),
        Some("ambiguous_repository_git_host")
    );

    // Spec P1-2: Unregistered repo with `push: branches: [main]` CI workflow and omitted
    // `publish_base_checks` defaults `publish_base_checks = true` (covering Push trigger!).
    let unreg_push_sha = "8888888888888888888888888888888888888888";
    let unreg_push_ws = tsf_adapters::mcp_session::onboarding_pinned_workspace_dir(
        &state_dir,
        "mikeacjones",
        "brand-new-ci",
        unreg_push_sha,
    )
    .unwrap();
    fs::create_dir_all(unreg_push_ws.join(".github/workflows")).unwrap();
    fs::write(
        unreg_push_ws.join(".github/workflows/ci.yml"),
        r#"
name: CI
on:
  pull_request:
    branches: [main]
  push:
    branches: [main]
jobs:
  rust-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: cargo test --workspace --locked
"#,
    )
    .unwrap();
    let unreg_req = serde_json::to_vec(&json!({
        "repo": "mikeacjones/brand-new-ci",
        "base_sha": unreg_push_sha,
        "tsf_toml": candidate_toml,
        "ci_plan_options": {
            "acknowledgments": {
                "acknowledge_architecture_change": true,
                "acknowledge_verification_target_change": true
            }
        }
    }))
    .unwrap();
    let (st_unreg, body_unreg) = send_http1_over_uds(
        &sock_path,
        "POST",
        "/local/v2/onboarding/ci-migration-plan",
        &uds_headers,
        Some(&unreg_req),
    )
    .await
    .unwrap();
    assert_eq!(st_unreg, 200, "{}", String::from_utf8_lossy(&body_unreg));
    let unreg_preview: OnboardingCiMigrationPreviewV2Response =
        serde_json::from_slice(&body_unreg).unwrap();
    let unreg_push_covered = unreg_preview.coverage.iter().any(|c| {
        c.covered_triggers
            .iter()
            .any(|t| matches!(t, tsf_policy::ci_migration::TriggerSelector::Push { .. }))
    });
    assert!(
        unreg_push_covered,
        "unregistered CI-migrated project with omitted publish_base_checks MUST default publish_base_checks=true"
    );

    // Spec P2-3: Corrupt `$state_dir/host.toml` MUST fail closed (500 invalid_host_config)
    // instead of silently falling back to stale startup `state.host_config`!
    fs::write(state_dir.join("host.toml"), "this is = [not valid toml").unwrap();
    let corrupt_host_resp = router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v2/platforms",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(corrupt_host_resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        read_json_body(corrupt_host_resp).await["code"].as_str(),
        Some("invalid_host_config")
    );
    fs::remove_file(state_dir.join("host.toml")).unwrap();

    // Standards P1-2: Mismatched `.toml.gen` MUST reject the bundle!
    let toml_gen_path = onboarding_dry_run_generation_path(
        &state_dir,
        "mikeacjones",
        "new-repo",
        preview_sha,
        &toml_sha,
    )
    .unwrap();
    let orig_toml_gen = fs::read_to_string(&toml_gen_path).unwrap();
    fs::write(&toml_gen_path, "999\n").unwrap();
    assert!(
        read_verified_onboarding_receipt_and_plan_v2(
            &state_dir,
            &GitHostId::github(),
            "mikeacjones",
            "new-repo",
            preview_sha,
        )
        .unwrap()
        .is_none(),
        "mismatched .toml.gen MUST reject bundle"
    );
    fs::write(&toml_gen_path, orig_toml_gen).unwrap();

    // Standards P1-2: Missing v1 receipt (`<sha>.json`) MUST reject the interrupted bundle!
    let v1_path =
        onboarding_dry_run_receipt_path(&state_dir, "mikeacjones", "new-repo", preview_sha).unwrap();
    fs::remove_file(&v1_path).unwrap();
    assert!(
        read_verified_onboarding_receipt_and_plan_v2(
            &state_dir,
            &GitHostId::github(),
            "mikeacjones",
            "new-repo",
            preview_sha,
        )
        .unwrap()
        .is_none(),
        "interrupted bundle missing <sha>.json MUST be rejected"
    );

    // Standards P1-1 (Round 8): When a v2 caller sends `project_id` + full companion slug
    // `repo: "org/tools"` WITHOUT separate `owner`, Console v2 MUST forward the validated
    // canonical `(owner, repo)` so `actions.rs` dispatches to `org/tools` and NEVER falls back
    // to primary `org/main-app`!
    struct RecordingGhOperator {
        reviews: std::sync::Mutex<Vec<(String, String, u64)>>,
        merges: std::sync::Mutex<Vec<(String, String, u64)>>,
        comments: std::sync::Mutex<Vec<(String, String, u64)>>,
    }
    impl tsf_adapters::gh_operator::OperatorGitHubClient for RecordingGhOperator {
        fn verify_operator_identity(
            &self,
        ) -> Result<String, tsf_adapters::gh_operator::GhOperatorError> {
            Ok("mikeacjones".to_string())
        }
        fn fetch_issue_state(
            &self,
            _owner: &str,
            _repo: &str,
            _issue_number: u64,
        ) -> Result<
            tsf_adapters::gh_operator::OperatorIssueSnapshot,
            tsf_adapters::gh_operator::GhOperatorError,
        > {
            unreachable!("not used in PR test")
        }
        fn fetch_pull_request_state(
            &self,
            _owner: &str,
            _repo: &str,
            pr_number: u64,
        ) -> Result<
            tsf_adapters::gh_operator::OperatorPullRequestSnapshot,
            tsf_adapters::gh_operator::GhOperatorError,
        > {
            Ok(tsf_adapters::gh_operator::OperatorPullRequestSnapshot {
                number: pr_number,
                state: "open".to_string(),
                is_draft: false,
                merged: false,
                head_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                base_sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
                head_branch: "tsf/companion-fix".to_string(),
                body: String::new(),
                linked_issue: None,
            })
        }
        fn post_issue_comment(
            &self,
            owner: &str,
            repo: &str,
            issue_number: u64,
            body: &str,
        ) -> Result<
            tsf_adapters::gh_operator::OperatorCommentReceipt,
            tsf_adapters::gh_operator::GhOperatorError,
        > {
            self.comments
                .lock()
                .unwrap()
                .push((owner.to_string(), repo.to_string(), issue_number));
            Ok(tsf_adapters::gh_operator::OperatorCommentReceipt {
                comment_id: 902,
                html_url: format!(
                    "https://github.com/{owner}/{repo}/pull/{issue_number}#issuecomment-902"
                ),
                author: "mikeacjones".to_string(),
                body: body.to_string(),
            })
        }
        fn promote_intake_to_ready(
            &self,
            _owner: &str,
            _repo: &str,
            _issue_number: u64,
        ) -> Result<
            tsf_adapters::gh_operator::OperatorLabelPromotionReceipt,
            tsf_adapters::gh_operator::GhOperatorError,
        > {
            unreachable!("not used in PR test")
        }
        fn submit_pull_request_review(
            &self,
            req: &tsf_adapters::gh_operator::OperatorPrReviewRequest,
        ) -> Result<
            tsf_adapters::gh_operator::OperatorPrReviewReceipt,
            tsf_adapters::gh_operator::GhOperatorError,
        > {
            self.reviews
                .lock()
                .unwrap()
                .push((req.owner.clone(), req.repo.clone(), req.pr_number));
            Ok(tsf_adapters::gh_operator::OperatorPrReviewReceipt {
                review_id: 901,
                state: "APPROVED".to_string(),
                html_url: format!(
                    "https://github.com/{}/{}/pull/{}#pullrequestreview-901",
                    req.owner, req.repo, req.pr_number
                ),
                author: "mikeacjones".to_string(),
            })
        }
        fn merge_pull_request(
            &self,
            req: &tsf_adapters::gh_operator::OperatorPrMergeRequest,
        ) -> Result<
            tsf_adapters::gh_operator::OperatorPrMergeReceipt,
            tsf_adapters::gh_operator::GhOperatorError,
        > {
            self.merges
                .lock()
                .unwrap()
                .push((req.owner.clone(), req.repo.clone(), req.pr_number));
            Ok(tsf_adapters::gh_operator::OperatorPrMergeReceipt {
                pr_number: req.pr_number,
                merge_commit_sha: "cccccccccccccccccccccccccccccccccccccccc".to_string(),
                merged: true,
                message: "Pull Request successfully merged".to_string(),
                actor: "mikeacjones".to_string(),
            })
        }
    }

    let rec_gh = Arc::new(RecordingGhOperator {
        reviews: std::sync::Mutex::new(Vec::new()),
        merges: std::sync::Mutex::new(Vec::new()),
        comments: std::sync::Mutex::new(Vec::new()),
    });
    let comp_projects = Arc::new(StaticProjectsProvider::new(
        ProjectsConfig::from_toml_str(
            r#"
version = 1

[[projects]]
project_id = "multi-gh"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "github"

[[projects.repos]]
git_host = "github"
repository = "org/main-app"
role = "primary"

[[projects.repos]]
git_host = "github"
repository = "org/tools"
role = "companion_working"
"#,
        )
        .unwrap(),
    ));
    struct NoopTrigger;
    impl tsf_activities::webhook::WebhookTriggerClient for NoopTrigger {
        fn signal_with_start_workitem<'a>(
            &'a self,
            _input: tsf_workflows::workitem::WorkItemWorkflowInput,
            _signal: tsf_workflows::workitem::WorkItemSignal,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn signal_existing_workitem<'a>(
            &'a self,
            _workflow_id: String,
            _signal: tsf_workflows::workitem::WorkItemSignal,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, String>> + Send + 'a>>
        {
            Box::pin(async { Ok(true) })
        }
    }
    let comp_processor = Arc::new(tsf_activities::webhook::WebhookProcessor::new(
        Arc::clone(&ledger),
        Arc::clone(&comp_projects) as Arc<dyn tsf_activities::webhook::ProjectsProvider>,
        Arc::new(NoopTrigger),
    ));
    let comp_state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: comp_projects,
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_gh_operator(rec_gh.clone())
        .with_webhook_processor(comp_processor),
    );
    let comp_router = build_console_router(comp_state);

    let comp_review_resp = comp_router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v2/actions/pr/review",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&json!({
                "project_id": "multi-gh",
                "repo": "org/tools",
                "pr_number": 11,
                "decision": "approve"
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(comp_review_resp.status(), StatusCode::OK);

    let comp_merge_resp = comp_router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v2/actions/pr/merge",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&json!({
                "project_id": "multi-gh",
                "repo": "org/tools",
                "pr_number": 12
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(comp_merge_resp.status(), StatusCode::OK);

    assert_eq!(
        *rec_gh.reviews.lock().unwrap(),
        vec![("org".to_string(), "tools".to_string(), 11)],
        "PR review with project_id + full companion slug MUST dispatch to org/tools, never primary org/main-app"
    );
    assert_eq!(
        *rec_gh.merges.lock().unwrap(),
        vec![("org".to_string(), "tools".to_string(), 12)],
        "PR merge with project_id + full companion slug MUST dispatch to org/tools, never primary org/main-app"
    );

    // Standards P1-2 & P2-2 (Round 9):
    // 1. A disabled GitHub project sharing a slug with an enabled Forgejo project MUST reject
    //    with `400` and NEVER dispatch to GitHub (both by `project_id` and by `(owner, repo)`!).
    // 2. On `/api/v2/actions/slash-command` with `is_pr: true`, a hybrid GitHub-repo +
    //    Forgejo-tickets project MUST succeed against its GitHub PR (only `is_pr: false` checks
    //    `TicketTrackerId::github()`!).
    let r9_gh = Arc::new(RecordingGhOperator {
        reviews: std::sync::Mutex::new(Vec::new()),
        merges: std::sync::Mutex::new(Vec::new()),
        comments: std::sync::Mutex::new(Vec::new()),
    });
    let r9_projects = Arc::new(StaticProjectsProvider::new(
        ProjectsConfig::from_toml_str(
            r#"
version = 1

[[projects]]
project_id = "disabled-gh"
enabled = false
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "github"

[[projects.repos]]
git_host = "github"
repository = "org/shared-app"
role = "primary"

[[projects]]
project_id = "enabled-fg"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "forgejo-local"
operator_acknowledged_protection_limitations = true

[[projects.repos]]
git_host = "forgejo-local"
repository = "org/shared-app"
role = "primary"

[[projects]]
project_id = "hybrid-pr-slash"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "forgejo-local"

[[projects.repos]]
git_host = "github"
repository = "org/hybrid-repo"
role = "primary"
"#,
        )
        .unwrap(),
    ));
    let r9_processor = Arc::new(tsf_activities::webhook::WebhookProcessor::new(
        Arc::clone(&ledger),
        Arc::clone(&r9_projects) as Arc<dyn tsf_activities::webhook::ProjectsProvider>,
        Arc::new(NoopTrigger),
    ));
    let r9_state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: r9_projects,
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_gh_operator(r9_gh.clone())
        .with_webhook_processor(r9_processor),
    );
    let r9_router = build_console_router(r9_state);

    let dis_by_pid = r9_router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v2/actions/pr/merge",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&json!({
                "project_id": "disabled-gh",
                "pr_number": 5
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(dis_by_pid.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        read_json_body(dis_by_pid).await["code"].as_str(),
        Some("project_disabled")
    );

    let dis_by_slug = r9_router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v2/actions/pr/merge",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&json!({
                "owner": "org",
                "repo": "shared-app",
                "pr_number": 5
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(dis_by_slug.status(), StatusCode::BAD_REQUEST);
    assert!(
        r9_gh.merges.lock().unwrap().is_empty(),
        "disabled GitHub + enabled Forgejo shared slug MUST never dispatch to GitHub"
    );

    let hybrid_pr_slash = r9_router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v2/actions/slash-command",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&json!({
                "project_id": "hybrid-pr-slash",
                "target_number": 21,
                "is_pr": true,
                "command": "/tsf retry"
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(hybrid_pr_slash.status(), StatusCode::OK);
    assert_eq!(
        *r9_gh.comments.lock().unwrap(),
        vec![("org".to_string(), "hybrid-repo".to_string(), 21)],
        "PR slash command (`is_pr: true`) on hybrid GitHub-repo + Forgejo-tickets project MUST dispatch to GitHub PR"
    );

    // Standards P1-1 (Round 10): Custom non-`github.com` `base_url` on `[git_hosts.github]` or
    // `[ticket_trackers.github]` (e.g. GitHub Enterprise `https://ghe.internal.example`) MUST fail
    // closed with `400 custom_git_host_endpoint_not_supported_on_legacy_action_route` BEFORE
    // dispatching to the default host `OperatorGitHubClient`!
    let ghe_gh = Arc::new(RecordingGhOperator {
        reviews: std::sync::Mutex::new(Vec::new()),
        merges: std::sync::Mutex::new(Vec::new()),
        comments: std::sync::Mutex::new(Vec::new()),
    });
    let ghe_projects = Arc::new(StaticProjectsProvider::new(
        ProjectsConfig::from_toml_str(
            r#"
version = 1

[[projects]]
project_id = "ghe-app"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "github"

[[projects.repos]]
git_host = "github"
repository = "org/ghe-repo"
role = "primary"
"#,
        )
        .unwrap(),
    ));
    let mut ghe_host_cfg = test_host_config();
    ghe_host_cfg.git_hosts.insert(
        "github".to_string(),
        tsf_policy::config::GitHostConfig {
            adapter: tsf_policy::config::GitHostAdapterKind::Github,
            base_url: Some("https://ghe.internal.example".to_string()),
            credential_account: None,
        },
    );
    let ghe_processor = Arc::new(tsf_activities::webhook::WebhookProcessor::new(
        Arc::clone(&ledger),
        Arc::clone(&ghe_projects) as Arc<dyn tsf_activities::webhook::ProjectsProvider>,
        Arc::new(NoopTrigger),
    ));
    let ghe_state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::clone(&ghe_projects) as Arc<dyn tsf_activities::webhook::ProjectsProvider>,
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_host_config(ghe_host_cfg)
        .with_gh_operator(ghe_gh.clone())
        .with_webhook_processor(Arc::clone(&ghe_processor)),
    );
    let ghe_router = build_console_router(ghe_state);

    let ghe_review = ghe_router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v2/actions/pr/review",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&json!({
                "project_id": "ghe-app",
                "pr_number": 7,
                "decision": "approve"
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(ghe_review.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        read_json_body(ghe_review).await["code"].as_str(),
        Some("custom_git_host_endpoint_not_supported_on_legacy_action_route")
    );

    let ghe_merge = ghe_router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v2/actions/pr/merge",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&json!({
                "project_id": "ghe-app",
                "pr_number": 7
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(ghe_merge.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        read_json_body(ghe_merge).await["code"].as_str(),
        Some("custom_git_host_endpoint_not_supported_on_legacy_action_route")
    );

    let ghe_detail = ghe_router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v2/prs/org/ghe-repo/7",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(ghe_detail.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        read_json_body(ghe_detail).await["code"].as_str(),
        Some("custom_git_host_endpoint_not_supported_on_legacy_action_route")
    );

    // Custom `[ticket_trackers.github]` base_url also fails closed on ticket action routes!
    let mut ghe_tracker_cfg = test_host_config();
    ghe_tracker_cfg.ticket_trackers.insert(
        "github".to_string(),
        tsf_policy::config::TicketTrackerConfig {
            adapter: tsf_policy::config::TicketTrackerAdapterKind::Github,
            base_url: Some("https://ghe.internal.example".to_string()),
            credential_account: None,
        },
    );
    let ghe_tracker_state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: ghe_projects,
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_host_config(ghe_tracker_cfg)
        .with_gh_operator(ghe_gh.clone())
        .with_webhook_processor(ghe_processor),
    );
    let ghe_tracker_router = build_console_router(ghe_tracker_state);
    let ghe_promote = ghe_tracker_router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v2/actions/promote-intake",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&json!({
                "project_id": "ghe-app",
                "issue_number": 9
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(ghe_promote.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        read_json_body(ghe_promote).await["code"].as_str(),
        Some("custom_git_host_endpoint_not_supported_on_legacy_action_route")
    );

    assert!(
        ghe_gh.reviews.lock().unwrap().is_empty()
            && ghe_gh.merges.lock().unwrap().is_empty()
            && ghe_gh.comments.lock().unwrap().is_empty(),
        "custom GHE endpoint MUST fail closed with ZERO calls to default OperatorGitHubClient"
    );

    // Standards P1-2 (Round 11): A Forgejo-only `host.toml` (zero `[github.apps.*]`, zero
    // `[git_hosts.github]`, zero `[ticket_trackers.github]`) MUST fail closed with `400` on
    // legacy GitHub v2 actions and PR detail rather than passing through!
    let forgejo_only_host_cfg = HostConfig::from_toml_str(
        r#"
version = 1

[temporal]
profile = "tsf"

[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:7334"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.0/8"]

[capacity]
total_ram_gib = 128
host_reserve_gib = 32
linux_pool_gib = 48
macos_slot_gib = 24
macos_slots = 2
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 60
run_archive_ceiling_gib = 40
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 1
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 15
reserve_pct_agy_3p = 15
reserve_pct_codex_chatgpt = 15

[signing]
committer_name = "tsf-factory[bot]"
committer_email = "tsf-factory@example.com"
ssh_signing_keychain_account = "tsf-ssh-sign"
codesign_cert_sha1 = "0123456789abcdef0123456789abcdef01234567"

[github]

[git_hosts.forgejo-local]
adapter = "forgejo"
base_url = "https://forgejo.local"
credential_account = "tsf-forgejo-factory-token"

[ticket_trackers.forgejo-local]
adapter = "forgejo"
base_url = "https://forgejo.local"
credential_account = "tsf-forgejo-factory-token"

[observability]
ops_repo = "mikeacjones/tsf-ops"
desktop_notifications = false
"#,
    )
    .expect("valid forgejo-only host.toml");
    let fg_only_projects = Arc::new(StaticProjectsProvider::new(
        ProjectsConfig::from_toml_str(
            r#"
version = 1

[[projects]]
project_id = "unconfigured-gh"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "github"

[[projects.repos]]
git_host = "github"
repository = "org/unconfigured-repo"
role = "primary"
"#,
        )
        .unwrap(),
    ));
    let fg_only_processor = Arc::new(tsf_activities::webhook::WebhookProcessor::new(
        Arc::clone(&ledger),
        Arc::clone(&fg_only_projects) as Arc<dyn tsf_activities::webhook::ProjectsProvider>,
        Arc::new(NoopTrigger),
    ));
    let fg_only_state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: fg_only_projects,
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_host_config(forgejo_only_host_cfg)
        .with_gh_operator(ghe_gh.clone())
        .with_webhook_processor(fg_only_processor),
    );
    let fg_only_router = build_console_router(fg_only_state);

    let fg_only_merge = fg_only_router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v2/actions/pr/merge",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&json!({
                "project_id": "unconfigured-gh",
                "pr_number": 3
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(fg_only_merge.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        read_json_body(fg_only_merge).await["code"].as_str(),
        Some("git_host_not_configured_for_legacy_action_route")
    );

    let fg_only_detail = fg_only_router
        .clone()
        .oneshot(req_with_peer(
            Method::GET,
            "/api/v2/prs/org/unconfigured-repo/3",
            "127.0.0.1",
            &[("host", "127.0.0.1:7334"), ("authorization", &auth)],
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(fg_only_detail.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        read_json_body(fg_only_detail).await["code"].as_str(),
        Some("git_host_not_configured_for_legacy_action_route")
    );
    assert!(
        ghe_gh.merges.lock().unwrap().is_empty(),
        "Forgejo-only host.toml MUST fail closed with ZERO calls to OperatorGitHubClient"
    );

    let _ = shutdown_tx.send(());
    let _ = bound.server_task.await;
}

#[tokio::test]
async fn v2_gh_operator_pins_github_com_hostname_and_env_on_spawned_cli() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = TempDir::new().unwrap();
    let log_file = dir.path().join("gh-calls.log");
    let fake_gh = dir.path().join("fake-gh");
    let script = format!(
        r#"#!/bin/sh
set -eu
LOG_FILE="{log_file}"
ARGS="$*"
case "$ARGS" in
  *"--input -"*)
    cat >/dev/null
    ;;
esac
printf 'GH_HOST=%s | ARGS=%s\n' "${{GH_HOST:-}}" "$ARGS" >> "$LOG_FILE"
case "$ARGS" in
  "api --hostname github.com --method GET user")
    printf '{{"login":"mikeacjones"}}\n'
    ;;
  "api --hostname github.com --method GET repos/org/pinned-app/pulls/15")
    printf '{{"number":15,"state":"open","draft":false,"merged":false,"body":"","head":{{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","ref":"tsf/pin"}},"base":{{"sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}}}\n'
    ;;
  "api --hostname github.com --method POST repos/org/pinned-app/pulls/15/reviews --input -")
    printf '{{"id":501,"state":"APPROVED","html_url":"https://github.com/org/pinned-app/pull/15#pullrequestreview-501","user":{{"login":"mikeacjones"}}}}\n'
    ;;
  *)
    printf 'unexpected gh invocation (missing --hostname github.com?): GH_HOST=%s ARGS=%s\n' "${{GH_HOST:-}}" "$ARGS" >&2
    exit 1
    ;;
esac
"#,
        log_file = log_file.display(),
    );
    fs::write(&fake_gh, script).unwrap();
    let mut perms = fs::metadata(&fake_gh).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&fake_gh, perms).unwrap();

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(dir.path().join("runs-ledger.db")).unwrap(),
    ));
    let auth = format!(
        "Bearer {}",
        ledger
            .lock()
            .unwrap()
            .provision_console_device(
                "Pin Test Device",
                ConsoleDevicePlatform::MacosLan,
                CallerAuthority::RemotePairedDevice,
                None,
                tsf_adapters::time::current_unix_ms(),
            )
            .unwrap()
            .raw_token
            .as_str()
    );
    let projects = Arc::new(StaticProjectsProvider::new(
        ProjectsConfig::from_toml_str(
            r#"
version = 1

[[projects]]
project_id = "pinned-app"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "github"

[[projects.repos]]
git_host = "github"
repository = "org/pinned-app"
role = "primary"
"#,
        )
        .unwrap(),
    ));
    struct NoopPinTrigger;
    impl tsf_activities::webhook::WebhookTriggerClient for NoopPinTrigger {
        fn signal_with_start_workitem<'a>(
            &'a self,
            _input: tsf_workflows::workitem::WorkItemWorkflowInput,
            _signal: tsf_workflows::workitem::WorkItemSignal,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn signal_existing_workitem<'a>(
            &'a self,
            _workflow_id: String,
            _signal: tsf_workflows::workitem::WorkItemSignal,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, String>> + Send + 'a>>
        {
            Box::pin(async { Ok(true) })
        }
    }
    let processor = Arc::new(tsf_activities::webhook::WebhookProcessor::new(
        Arc::clone(&ledger),
        Arc::clone(&projects) as Arc<dyn tsf_activities::webhook::ProjectsProvider>,
        Arc::new(NoopPinTrigger),
    ));
    // Intentionally wire an unpinned `GhCliOperatorClient::new` (as production `resolve_default()`
    // does for shared v1/v2 `UiConsoleState`): v2 MUST upgrade it to pin `github.com`!
    let gh_cli = Arc::new(tsf_adapters::gh_operator::GhCliOperatorClient::new(
        &fake_gh,
        "mikeacjones",
    ));
    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects,
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_host_config(test_host_config())
        .with_gh_operator(gh_cli)
        .with_webhook_processor(processor),
    );
    let router = build_console_router(state);

    let resp = router
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v2/actions/pr/review",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&json!({
                "project_id": "pinned-app",
                "pr_number": 15,
                "decision": "approve"
            }))
            .unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let log = fs::read_to_string(&log_file).unwrap();
    let lines: Vec<&str> = log.lines().collect();
    assert!(
        lines.len() >= 3,
        "expected user identity check, PR read, and review mutation in log, got:\n{log}"
    );
    for line in &lines {
        assert!(
            line.starts_with("GH_HOST=github.com | ARGS=api --hostname github.com "),
            "every v2 gh CLI invocation MUST pin GH_HOST=github.com and --hostname github.com, got: {line}"
        );
    }
}

#[tokio::test]
async fn v2_autonomy_demotion_skips_forgejo_and_pins_github_com_rulesets() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let projects_toml = r#"
version = 1

[[projects]]
project_id = "demo-fg"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "forgejo-local"
operator_acknowledged_protection_limitations = true

[[projects.repos]]
git_host = "forgejo-local"
repository = "operator/demo-fg"
role = "primary"

[[projects]]
project_id = "gh-auto"
enabled = true
autonomy_mode = "autonomous_squash"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "github"

[[projects.repos]]
git_host = "github"
repository = "mikeacjones/gh-auto"
role = "primary"
"#;
    fs::write(state_dir.join("projects.toml"), projects_toml).unwrap();

    let log_file = dir.path().join("gh-rulesets.log");
    let fake_gh = dir.path().join("fake-gh-rulesets");
    let script = format!(
        r#"#!/bin/sh
set -eu
LOG_FILE="{log_file}"
ARGS="$*"
case "$ARGS" in
  *"--input -"*)
    cat >/dev/null
    ;;
esac
printf 'GH_HOST=%s | ARGS=%s\n' "${{GH_HOST:-}}" "$ARGS" >> "$LOG_FILE"
case "$ARGS" in
  "api --hostname github.com --method GET user")
    printf '{{"login":"mikeacjones"}}\n'
    ;;
  "api --hostname github.com --method GET repos/mikeacjones/gh-auto/rulesets")
    printf '[]\n'
    ;;
  "api --hostname github.com --method POST repos/mikeacjones/gh-auto/rulesets --input -")
    printf '{{"id":77}}\n'
    ;;
  "api --hostname github.com --method GET repos/mikeacjones/gh-auto/immutable-releases")
    printf '{{"enabled":true}}\n'
    ;;
  *)
    printf 'unexpected gh rulesets call: GH_HOST=%s ARGS=%s\n' "${{GH_HOST:-}}" "$ARGS" >&2
    exit 1
    ;;
esac
"#,
        log_file = log_file.display(),
    );
    fs::write(&fake_gh, script).unwrap();
    let mut perms = fs::metadata(&fake_gh).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&fake_gh, perms).unwrap();

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let auth = format!(
        "Bearer {}",
        ledger
            .lock()
            .unwrap()
            .provision_console_device(
                "Demote Test Device",
                ConsoleDevicePlatform::MacosLan,
                CallerAuthority::RemotePairedDevice,
                None,
                tsf_adapters::time::current_unix_ms(),
            )
            .unwrap()
            .raw_token
            .as_str()
    );
    let projects = Arc::new(StaticProjectsProvider::new(
        ProjectsConfig::from_toml_str(projects_toml).unwrap(),
    ));
    let live_reconciler = Arc::new(
        tsf_activities::automerge::LiveGhRulesetProtectionReconciler::new(
            tsf_adapters::gh_rulesets::GhCliRulesetClient::new(&fake_gh),
        ),
    );
    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::clone(&projects) as Arc<dyn tsf_activities::webhook::ProjectsProvider>,
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(state_dir.clone())
        .with_host_config(test_host_config())
        .with_ruleset_reconciler(live_reconciler.clone()),
    );
    let router = build_console_router(state);

    // 1. Demoting Forgejo project succeeds with 0 GitHub reconciliations and ZERO `gh` CLI calls!
    let fg_demote = router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v2/projects/demo-fg/demote-autonomy",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&json!({ "reason": "forgejo check" })).unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(fg_demote.status(), StatusCode::OK);
    let fg_body = read_json_body(fg_demote).await;
    assert_eq!(fg_body["repos_reconciled"].as_u64(), Some(0));
    assert!(
        !log_file.exists(),
        "demoting a Forgejo project MUST NEVER invoke GitHub rulesets CLI"
    );

    // 2. Demoting GitHub project invokes `gh` ruleset reconciler pinned strictly to `github.com`!
    let gh_demote = router
        .clone()
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v2/projects/gh-auto/demote-autonomy",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&json!({ "reason": "emergency demote" })).unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(gh_demote.status(), StatusCode::OK);
    let gh_body = read_json_body(gh_demote).await;
    assert_eq!(gh_body["repos_reconciled"].as_u64(), Some(1));
    let log = fs::read_to_string(&log_file).unwrap();
    assert!(!log.is_empty());
    for line in log.lines() {
        assert!(
            line.starts_with("GH_HOST=github.com | ARGS=api --hostname github.com "),
            "every v2 ruleset reconciliation gh call MUST pin github.com, got: {line}"
        );
    }

    // 3. Demoting GitHub project under Forgejo-only host.toml fails closed with `400`!
    let fg_only_host = HostConfig::from_toml_str(
        r#"
version = 1

[temporal]
profile = "tsf"

[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:7334"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.0/8"]

[capacity]
total_ram_gib = 128
host_reserve_gib = 32
linux_pool_gib = 48
macos_slot_gib = 24
macos_slots = 2
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 60
run_archive_ceiling_gib = 40
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 1
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 15
reserve_pct_agy_3p = 15
reserve_pct_codex_chatgpt = 15

[signing]
committer_name = "tsf-factory[bot]"
committer_email = "tsf-factory@example.com"
ssh_signing_keychain_account = "tsf-ssh-sign"
codesign_cert_sha1 = "0123456789abcdef0123456789abcdef01234567"

[github]

[git_hosts.forgejo-local]
adapter = "forgejo"
base_url = "https://forgejo.local"
credential_account = "tsf-forgejo-factory-token"

[ticket_trackers.forgejo-local]
adapter = "forgejo"
base_url = "https://forgejo.local"
credential_account = "tsf-forgejo-factory-token"

[observability]
ops_repo = "mikeacjones/tsf-ops"
desktop_notifications = false
"#,
    )
    .unwrap();
    let fg_host_state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: projects as Arc<dyn tsf_activities::webhook::ProjectsProvider>,
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(state_dir)
        .with_host_config(fg_only_host)
        .with_ruleset_reconciler(live_reconciler),
    );
    let fg_host_router = build_console_router(fg_host_state);
    let rejected = fg_host_router
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v2/projects/gh-auto/demote-autonomy",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&json!({ "reason": "should fail closed" })).unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        read_json_body(rejected).await["code"].as_str(),
        Some("git_host_not_configured_for_legacy_action_route")
    );
}

#[tokio::test]
async fn v2_inception_and_onboarding_pr_clients_pin_github_com_and_enforce_binding() {
    use std::os::unix::fs::PermissionsExt as _;
    use tsf_bin::ui::onboarding_routes::{
        LiveGhOnboardingPrOpener, LiveGhOnboardingPrStatusChecker, OnboardingPrOpener as _,
        OnboardingPrStatusChecker as _, OpenConfigPrExecutionRequest,
    };

    let dir = TempDir::new().unwrap();
    let log_file = dir.path().join("gh-inception-onboard.log");
    let fake_gh = dir.path().join("fake-gh-onboard");
    let script = format!(
        r#"#!/bin/sh
set -eu
LOG_FILE="{log_file}"
ARGS="$*"
SINGLE_LINE_ARGS="$(printf '%s' "$ARGS" | tr '\n' ' ')"
printf 'GH_HOST=%s | ARGS=%s\n' "${{GH_HOST:-}}" "$SINGLE_LINE_ARGS" >> "$LOG_FILE"
case "$ARGS" in
  "api --hostname github.com --method GET user")
    printf '{{"login":"mikeacjones"}}\n'
    ;;
  "api --hostname github.com repos/org/onboard-app")
    printf '{{"default_branch":"main"}}\n'
    ;;
  "api --hostname github.com repos/org/onboard-app/pulls/42")
    printf '{{"html_url":"https://github.com/org/onboard-app/pull/42","state":"open","merged":false,"base":{{"ref":"main"}},"head":{{"ref":"tsf/onboard-op1","sha":"1111111111111111111111111111111111111111"}}}}\n'
    ;;
  "pr create --repo org/onboard-app "*)
    if [ "${{GH_HOST:-}}" != "github.com" ]; then
      printf 'missing GH_HOST=github.com on pr create\n' >&2
      exit 1
    fi
    printf 'https://github.com/org/onboard-app/pull/42\n'
    ;;
  *)
    printf 'unexpected gh call: GH_HOST=%s ARGS=%s\n' "${{GH_HOST:-}}" "$ARGS" >&2
    exit 1
    ;;
esac
"#,
        log_file = log_file.display(),
    );
    fs::write(&fake_gh, script).unwrap();
    let mut perms = fs::metadata(&fake_gh).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&fake_gh, perms).unwrap();

    // 1. V2 inception action pins `github.com` on `verify_operator_identity`!
    struct RecordingInceptionOrch;
    impl tsf_activities::webhook::WebhookTriggerClient for RecordingInceptionOrch {
        fn signal_with_start_workitem<'a>(
            &'a self,
            _input: tsf_workflows::workitem::WorkItemWorkflowInput,
            _signal: tsf_workflows::workitem::WorkItemSignal,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
        fn signal_existing_workitem<'a>(
            &'a self,
            _workflow_id: String,
            _signal: tsf_workflows::workitem::WorkItemSignal,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, String>> + Send + 'a>>
        {
            Box::pin(async { Ok(true) })
        }
    }
    impl tsf_bin::ui::actions::UiOrchestratorClient for RecordingInceptionOrch {
        fn start_inception_workflow<'a>(
            &'a self,
            input: tsf_workflows::workitem::WorkItemWorkflowInput,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<String, String>> + Send + 'a>>
        {
            Box::pin(async move { Ok(input.workitem_id) })
        }
        fn pick_inception_slug<'a>(
            &'a self,
            _workflow_id: String,
            _choice: String,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }
    }

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(dir.path().join("runs-ledger.db")).unwrap(),
    ));
    let auth = format!(
        "Bearer {}",
        ledger
            .lock()
            .unwrap()
            .provision_console_device(
                "Inception Pin Device",
                ConsoleDevicePlatform::MacosLan,
                CallerAuthority::RemotePairedDevice,
                None,
                tsf_adapters::time::current_unix_ms(),
            )
            .unwrap()
            .raw_token
            .as_str()
    );
    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(test_projects_config())),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_host_config(test_host_config())
        .with_gh_operator(Arc::new(
            tsf_adapters::gh_operator::GhCliOperatorClient::new(&fake_gh, "mikeacjones"),
        ))
        .with_orchestrator(Arc::new(RecordingInceptionOrch)),
    );
    let router = build_console_router(state);
    let inception_resp = router
        .oneshot(req_with_peer(
            Method::POST,
            "/api/v2/actions/inception/new",
            "127.0.0.1",
            &[
                ("host", "127.0.0.1:7334"),
                ("authorization", &auth),
                ("content-type", "application/json"),
            ],
            serde_json::to_vec(&json!({ "idea": "A tiny CLI utility" })).unwrap(),
        ))
        .await
        .unwrap();
    assert_eq!(inception_resp.status(), StatusCode::ACCEPTED);

    // 2. Onboarding PR status checker pins `github.com` when upgraded via `pinned_to_hostname`!
    let status_checker = LiveGhOnboardingPrStatusChecker::new(&fake_gh)
        .pinned_to_hostname("github.com")
        .expect("LiveGhOnboardingPrStatusChecker must support github.com pinning");
    let st = status_checker
        .check_pr_status("org", "onboard-app", 42, None)
        .await
        .expect("pinned PR status check succeeds");
    assert_eq!(st.pr_number, 42);
    assert_eq!(st.default_branch, "main");

    // 3. Onboarding PR opener pins `github.com` on `gh api user` and `gh pr create`!
    let bare_remote = dir.path().join("origin.git");
    let seed = dir.path().join("seed");
    let run_git = |cwd: &std::path::Path, args: &[&str]| {
        let out = std::process::Command::new("git")
            .current_dir(cwd)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    fs::create_dir_all(&bare_remote).unwrap();
    fs::create_dir_all(&seed).unwrap();
    run_git(&bare_remote, &["init", "--bare", "--initial-branch=main"]);
    run_git(&seed, &["init", "--initial-branch=main"]);
    run_git(&seed, &["config", "user.name", "Test"]);
    run_git(&seed, &["config", "user.email", "test@example.com"]);
    fs::write(seed.join("README.md"), "# onboard\n").unwrap();
    run_git(&seed, &["add", "README.md"]);
    run_git(&seed, &["commit", "-m", "initial"]);
    run_git(
        &seed,
        &["remote", "add", "origin", bare_remote.to_str().unwrap()],
    );
    run_git(&seed, &["push", "-u", "origin", "main"]);
    let base_sha = run_git(&seed, &["rev-parse", "HEAD"]);

    let pr_opener = LiveGhOnboardingPrOpener::new(&fake_gh)
        .with_remote_url_override(bare_remote.to_str().unwrap())
        .pinned_to_hostname("github.com")
        .expect("LiveGhOnboardingPrOpener must support github.com pinning");
    let opened = pr_opener
        .open_config_pr(OpenConfigPrExecutionRequest {
            operation_id: "op-pin-test".to_string(),
            owner: "org".to_string(),
            repo: "onboard-app".to_string(),
            default_branch: "main".to_string(),
            base_sha,
            branch_name: "tsf/onboard-pin-test".to_string(),
            tsf_toml: Some("version = 1\n".to_string()),
            extra_files: BTreeMap::new(),
            expected_diff_sha256: None,
            title: "Add .tsf.toml".to_string(),
            body: "Configure TSF".to_string(),
            state_dir: None,
        })
        .await
        .expect("pinned config PR opener succeeds");
    assert_eq!(opened.pr_number, 42);

    let log = fs::read_to_string(&log_file).unwrap();
    let lines: Vec<&str> = log.lines().collect();
    assert!(
        lines.len() >= 5,
        "expected inception user check, PR status calls, and config PR creation calls, got:\n{log}"
    );
    for line in &lines {
        assert!(
            line.starts_with("GH_HOST=github.com | "),
            "every v2 inception/onboarding gh call MUST set GH_HOST=github.com, got: {line}"
        );
        if line.contains("ARGS=api ") {
            assert!(
                line.contains("ARGS=api --hostname github.com "),
                "every v2 gh api call MUST pass --hostname github.com, got: {line}"
            );
        }
    }
}

#[tokio::test]
async fn v2_round13_enrollment_validation_inception_auth_and_startup_recovery_regressions() {
    use std::os::unix::fs::PermissionsExt as _;
    use tsf_adapters::ledger_sessions::{CreateProposalAndApprovalParams, CreateSessionParams};
    use tsf_bin::ui::console_routes::DefaultApprovalOperationExecutor;
    use tsf_bin::ui::onboarding_routes::OpenConfigPrPayload;
    use tsf_policy::console_contracts::{
        ApprovalManifest, ApprovalStatus, ProposalKind, ProposalOrigin, RequiredAuthority,
        SessionExecutionMode, SessionProfile,
    };

    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let now_ms = tsf_adapters::time::current_unix_ms();
    let (session_id, enroll_approval_id, enroll_nonce, enroll_diff_sha) = {
        let g = ledger.lock().unwrap();
        let (sess, _) = g
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::RepoOnboarding,
                project_id: None,
                repo: Some("org/app".into()),
                workitem_id: None,
                pinned_sha: Some("1111111111111111111111111111111111111111".into()),
                harness: None,
                adapter_mode: "deterministic_wizard".into(),
                execution_mode: SessionExecutionMode::DisposableRunner,
                title: "Onboard org/app".into(),
                created_by_device: "local-mac-uds".into(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r13-enroll-sess".into()),
                now_ms,
            })
            .unwrap();
        let (_, apr) = g
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sess.session_id.clone(),
                turn_id: None,
                origin: ProposalOrigin::DeterministicWizard,
                proposal_kind: ProposalKind::ConfigChange,
                operation: "onboarding.enroll".into(),
                target: "org/app".into(),
                base_sha: Some("1111111111111111111111111111111111111111".into()),
                diff_text: Some("".into()),
                canonical_payload: "{}".into(),
                validation_evidence_sha256: None,
                registry_revision: None,
                policy_revision: None,
                summary: "Enroll org/app".into(),
                authorized_principal: "device:local-mac-uds".into(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms,
            })
            .unwrap();
        (sess.session_id, apr.approval_id, apr.nonce, apr.diff_sha256)
    };

    let forgejo_only_host = HostConfig::from_toml_str(
        r#"
version = 1

[temporal]
profile = "tsf"

[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:7334"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.0/8"]

[capacity]
total_ram_gib = 128
host_reserve_gib = 32
linux_pool_gib = 48
macos_slot_gib = 24
macos_slots = 2
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 60
run_archive_ceiling_gib = 40
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 1
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 15
reserve_pct_agy_3p = 15
reserve_pct_codex_chatgpt = 15

[signing]
committer_name = "tsf-factory[bot]"
committer_email = "tsf-factory@example.com"
ssh_signing_keychain_account = "tsf-ssh-sign"
codesign_cert_sha1 = "0123456789abcdef0123456789abcdef01234567"

[github]

[git_hosts.forgejo-local]
adapter = "forgejo"
base_url = "https://forgejo.local"
credential_account = "tsf-forgejo-factory-token"

[ticket_trackers.forgejo-local]
adapter = "forgejo"
base_url = "https://forgejo.local"
credential_account = "tsf-forgejo-factory-token"

[observability]
ops_repo = "mikeacjones/tsf-ops"
desktop_notifications = false
"#,
    )
    .unwrap();

    let mut ghe_host = test_host_config();
    ghe_host.git_hosts.insert(
        "github".to_string(),
        tsf_policy::config::GitHostConfig {
            adapter: tsf_policy::config::GitHostAdapterKind::Github,
            base_url: Some("https://ghe.internal.example".to_string()),
            credential_account: None,
        },
    );

    let enroll_payload = json!({
        "repo": "org/app",
        "enrolled_base_sha": "1111111111111111111111111111111111111111",
        "project_entry": {
            "project_id": "app",
            "enabled": true,
            "autonomy_mode": "human_merge",
            "max_timeout_minutes": 30,
            "max_concurrent_workitems": 2,
            "explore_auto_ready": false,
            "schedules_enabled": false,
            "max_scheduled_runs_per_day": 4,
            "scheduled_ticket_policy": "intake",
            "repos": [{
                "owner": "org",
                "name": "app",
                "role": "primary"
            }]
        }
    });
    let validate_payload = json!({
        "repo_toml": "version = 1\n",
        "project_entry_toml": "project_id = \"app\"\nenabled = true\nautonomy_mode = \"human_merge\"\nmax_timeout_minutes = 30\nmax_concurrent_workitems = 2\nexplore_auto_ready = false\nschedules_enabled = false\nmax_scheduled_runs_per_day = 4\nscheduled_ticket_policy = \"intake\"\n[[repos]]\nowner = \"org\"\nname = \"app\"\nrole = \"primary\"\n"
    });
    let approval_payload = json!({
        "decision": "approve",
        "expected_nonce": enroll_nonce,
        "expected_diff_sha256": enroll_diff_sha,
        "expected_base_sha": "1111111111111111111111111111111111111111",
        "writer_revision": 1
    });

    for (label, host_cfg, expected_code) in [
        (
            "forgejo-only",
            forgejo_only_host,
            "git_host_not_configured_for_legacy_action_route",
        ),
        (
            "ghe-custom",
            ghe_host,
            "custom_git_host_endpoint_not_supported_on_legacy_action_route",
        ),
    ] {
        let local_state = Arc::new(
            UiConsoleState::new(UiConsoleConfig {
                ledger: Arc::clone(&ledger),
                projects: Arc::new(StaticProjectsProvider::new(test_projects_config())),
                secret_store: Arc::new(InMemorySecretStore::new()),
                ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()])
                    .unwrap(),
                quota_reserves: QuotaReserves::default(),
                poll_interval_ms: 50,
                default_long_poll_timeout_ms: 500,
            })
            .with_state_dir(state_dir.clone())
            .with_host_config(host_cfg),
        );
        let sock_path = dir.path().join(format!("console-r13-{label}.sock"));
        let lock_path = dir.path().join(format!("console-r13-{label}.lock"));
        let capability = Zeroizing::new("e".repeat(64));
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let bound = spawn_console_helper_uds_server(
            sock_path.clone(),
            lock_path,
            local_state,
            capability.clone(),
            shutdown_rx,
        )
        .unwrap();
        let mut uds_headers = BTreeMap::new();
        uds_headers.insert(LOCAL_CAPABILITY_HEADER.to_string(), capability.to_string());
        uds_headers.insert("content-type".to_string(), "application/json".to_string());

        // P1-1: `/local/v2/onboarding/enroll` fails closed with 400!
        let (st, body) = send_http1_over_uds(
            &sock_path,
            "POST",
            "/local/v2/onboarding/enroll",
            &uds_headers,
            Some(&serde_json::to_vec(&enroll_payload).unwrap()),
        )
        .await
        .unwrap();
        assert_eq!(st, 400, "{label}: enroll must fail closed, got: {}", String::from_utf8_lossy(&body));
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["code"].as_str(), Some(expected_code));

        // P1-1: `/local/v2/onboarding/validate` fails closed with 400 (while autonomous_squash stays 403)!
        let (st_val, body_val) = send_http1_over_uds(
            &sock_path,
            "POST",
            "/local/v2/onboarding/validate",
            &uds_headers,
            Some(&serde_json::to_vec(&validate_payload).unwrap()),
        )
        .await
        .unwrap();
        assert_eq!(st_val, 400, "{label}: validate must fail closed");
        let v_val: Value = serde_json::from_slice(&body_val).unwrap();
        assert_eq!(v_val["code"].as_str(), Some(expected_code));

        let grad_payload = json!({
            "repo_toml": "version = 1\n",
            "project_entry_toml": "project_id = \"app\"\nenabled = true\nautonomy_mode = \"autonomous_squash\"\nmax_timeout_minutes = 30\nmax_concurrent_workitems = 2\nexplore_auto_ready = false\nschedules_enabled = false\nmax_scheduled_runs_per_day = 4\nscheduled_ticket_policy = \"intake\"\n[[repos]]\nowner = \"org\"\nname = \"app\"\nrole = \"primary\"\n"
        });
        let (st_grad, body_grad) = send_http1_over_uds(
            &sock_path,
            "POST",
            "/local/v2/onboarding/validate",
            &uds_headers,
            Some(&serde_json::to_vec(&grad_payload).unwrap()),
        )
        .await
        .unwrap();
        assert_eq!(st_grad, 403, "{label}: autonomous_squash graduation must stay 403");
        let v_grad: Value = serde_json::from_slice(&body_grad).unwrap();
        assert_eq!(v_grad["code"].as_str(), Some("autonomy_graduation_cli_only"));

        // P1-1: `/local/v2/onboarding/approvals/{id}` and `/local/v2/sessions/{sid}/approvals/{id}`
        // for `onboarding.enroll` MUST fail closed with 400!
        for path in [
            format!("/local/v2/onboarding/approvals/{enroll_approval_id}"),
            format!("/local/v2/sessions/{session_id}/approvals/{enroll_approval_id}"),
        ] {
            let (st_apr, body_apr) = send_http1_over_uds(
                &sock_path,
                "POST",
                &path,
                &uds_headers,
                Some(&serde_json::to_vec(&approval_payload).unwrap()),
            )
            .await
            .unwrap();
            assert_eq!(st_apr, 400, "{label}: {path} must fail closed");
            let v_apr: Value = serde_json::from_slice(&body_apr).unwrap();
            assert_eq!(v_apr["code"].as_str(), Some(expected_code));
        }

        // P1-2: `/local/v2/inception/{id}/authorize-enroll` MUST fail closed with 400!
        let (st_inc, body_inc) = send_http1_over_uds(
            &sock_path,
            "POST",
            "/local/v2/inception/01JR13TEST0000000000000001/authorize-enroll",
            &uds_headers,
            Some(&serde_json::to_vec(&json!({ "choice": "1" })).unwrap()),
        )
        .await
        .unwrap();
        assert_eq!(st_inc, 400, "{label}: authorize-enroll must fail closed");
        let v_inc: Value = serde_json::from_slice(&body_inc).unwrap();
        assert_eq!(v_inc["code"].as_str(), Some(expected_code));

        let _ = shutdown_tx.send(());
        let _ = bound.server_task.await;
    }

    // P1-4: Startup crash recovery preserves `github_hostname` for v2 approval records
    // (`Some("github.com")` -> pins `GH_HOST=github.com` + `--hostname github.com`), while
    // legacy v1 approval records (`github_hostname: None`, omitted from JSON) keep unpinned args!
    let recovery_log = dir.path().join("recovery-gh.log");
    let fake_recovery_gh = dir.path().join("fake-recovery-gh");
    let rec_script = format!(
        r#"#!/bin/sh
set -eu
printf 'GH_HOST=%s | ARGS=%s\n' "${{GH_HOST:-}}" "$*" >> "{log}"
printf '[]\n'
"#,
        log = recovery_log.display(),
    );
    fs::write(&fake_recovery_gh, rec_script).unwrap();
    let mut perms = fs::metadata(&fake_recovery_gh).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&fake_recovery_gh, perms).unwrap();

    let base_sha = "2222222222222222222222222222222222222222";
    let manifest = ApprovalManifest {
        approval_id: "apr-rec-v2".into(),
        proposal_id: "prop-rec-v2".into(),
        session_id: "sess-rec".into(),
        operation: "onboarding.open_config_pr".into(),
        target: "org/app@main".into(),
        nonce: "nonce-rec-v2".into(),
        payload_sha256: "a".repeat(64),
        diff_sha256: "b".repeat(64),
        base_sha: Some(base_sha.into()),
        validation_evidence_sha256: Some("c".repeat(64)),
        registry_revision: None,
        policy_revision: Some("sha256:pol".into()),
        authorized_principal: "device:local-mac-uds".into(),
        required_authority: RequiredAuthority::LocalUds,
        status: ApprovalStatus::UncertainReconciling,
        expires_at_ms: now_ms + 900_000,
    };

    // 1. V2 approval with server-controlled DB `execution_github_hostname = Some("github.com")`
    let v2_payload = OpenConfigPrPayload {
        repo: "org/app".into(),
        default_branch: "main".into(),
        base_sha: base_sha.into(),
        branch_name: "tsf/onboard-rec1".into(),
        tsf_toml: Some("version = 1\n".into()),
        tsf_toml_sha256: None,
        project_entry: None,
        title: None,
        body: None,
        extra_files: BTreeMap::new(),
    };
    let v2_json = serde_json::to_string(&v2_payload).unwrap();
    assert!(
        !v2_json.contains("github_hostname"),
        "OpenConfigPrPayload JSON must never carry routing github_hostname (DB column is sole source of truth)"
    );
    let _ = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin_and_host(
        "op-rec-v2",
        &manifest,
        &v2_json,
        Some(&state_dir),
        Some(&fake_recovery_gh),
        Some("github.com"),
    );
    let v2_log = fs::read_to_string(&recovery_log).unwrap();
    assert!(!v2_log.is_empty());
    for line in v2_log.lines() {
        assert!(
            line.starts_with("GH_HOST=github.com | "),
            "v2 startup recovery MUST pin GH_HOST=github.com, got: {line}"
        );
        if line.contains("ARGS=api ") {
            assert!(
                line.contains("ARGS=api --hostname github.com "),
                "v2 startup recovery gh api MUST pass --hostname github.com, got: {line}"
            );
        }
    }

    // 2. Legacy v1 approval without DB `execution_github_hostname` (`None`) keeps unpinned args!
    fs::write(&recovery_log, "").unwrap();
    let _ = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin_and_host(
        "op-rec-v1",
        &manifest,
        &v2_json,
        Some(&state_dir),
        Some(&fake_recovery_gh),
        None,
    );
    let v1_log = fs::read_to_string(&recovery_log).unwrap();
    assert!(!v1_log.is_empty());
    assert!(
        !v1_log.contains("--hostname github.com"),
        "legacy v1 startup recovery without execution_github_hostname must preserve unpinned behavior, got:\n{v1_log}"
    );
}

#[tokio::test]
async fn v2_round14_inspector_dryrun_approval_host_inception_tracker_and_toctou_regressions() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tsf_adapters::ledger_sessions::{
        CreateProposalAndApprovalParams, CreateSessionParams, SubmitTurnParams,
    };
    use tsf_bin::ui::console_routes::{
        ApprovalExecutionContext, ApprovalOperationExecutor as _, DefaultApprovalOperationExecutor,
    };
    use tsf_bin::ui::onboarding_routes::{
        InspectedRepoSnapshot, LiveDisposableOnboardingDryRunExecutor, LiveOnboardingInspector,
        OnboardingDryRunExecutor as _, OnboardingInspector, OnboardingPrOpener,
        OpenConfigPrError, OpenConfigPrExecutionRequest, OpenConfigPrPayload, OpenedConfigPrResult,
        PinnedRepoFilesSnapshot,
    };
    use tsf_policy::console_contracts::{
        ApprovalDecision, ApprovalDecisionRequest, ApprovalManifest, ApprovalStatus, ProposalKind,
        ProposalOrigin, RequiredAuthority, SessionExecutionMode, SessionProfile,
    };

    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let auth = format!(
        "Bearer {}",
        ledger
            .lock()
            .unwrap()
            .provision_console_device(
                "Round14 Device",
                ConsoleDevicePlatform::MacosLan,
                CallerAuthority::RemotePairedDevice,
                None,
                tsf_adapters::time::current_unix_ms(),
            )
            .unwrap()
            .raw_token
            .as_str()
    );

    let forgejo_only_toml = r#"
version = 1

[temporal]
profile = "tsf"

[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:7334"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.0/8"]

[capacity]
total_ram_gib = 128
host_reserve_gib = 32
linux_pool_gib = 48
macos_slot_gib = 24
macos_slots = 2
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 60
run_archive_ceiling_gib = 40
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 1
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 15
reserve_pct_agy_3p = 15
reserve_pct_codex_chatgpt = 15

[signing]
committer_name = "tsf-factory[bot]"
committer_email = "tsf-factory@example.com"
ssh_signing_keychain_account = "tsf-ssh-sign"
codesign_cert_sha1 = "0123456789abcdef0123456789abcdef01234567"

[github]

[git_hosts.forgejo-local]
adapter = "forgejo"
base_url = "https://forgejo.local"
credential_account = "tsf-forgejo-factory-token"

[ticket_trackers.forgejo-local]
adapter = "forgejo"
base_url = "https://forgejo.local"
credential_account = "tsf-forgejo-factory-token"

[observability]
ops_repo = "mikeacjones/tsf-ops"
desktop_notifications = false
"#;
    let forgejo_only_host = HostConfig::from_toml_str(forgejo_only_toml).unwrap();

    // P1-1: Verify `/local/v2/onboarding/inspect`, `/dry-run`, `/ci-migration-plan` (GitHub)
    // fail closed on Forgejo-only host.toml, and `/enroll` preserves 403 `autonomy_graduation_cli_only`!
    {
        let fg_state = Arc::new(
            UiConsoleState::new(UiConsoleConfig {
                ledger: Arc::clone(&ledger),
                projects: Arc::new(StaticProjectsProvider::new(test_projects_config())),
                secret_store: Arc::new(InMemorySecretStore::new()),
                ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()])
                    .unwrap(),
                quota_reserves: QuotaReserves::default(),
                poll_interval_ms: 50,
                default_long_poll_timeout_ms: 500,
            })
            .with_state_dir(state_dir.clone())
            .with_host_config(forgejo_only_host.clone()),
        );
        let sock_path = dir.path().join("r14-p1-1.sock");
        let lock_path = dir.path().join("r14-p1-1.lock");
        let cap = Zeroizing::new("f".repeat(64));
        let (tx, rx) = oneshot::channel();
        let bound =
            spawn_console_helper_uds_server(sock_path.clone(), lock_path, fg_state, cap.clone(), rx)
                .unwrap();
        let mut hdrs = BTreeMap::new();
        hdrs.insert(LOCAL_CAPABILITY_HEADER.to_string(), cap.to_string());
        hdrs.insert("content-type".to_string(), "application/json".to_string());

        let (st_insp, body_insp) = send_http1_over_uds(
            &sock_path,
            "POST",
            "/local/v2/onboarding/inspect",
            &hdrs,
            Some(&serde_json::to_vec(&json!({ "repo": "org/app" })).unwrap()),
        )
        .await
        .unwrap();
        assert_eq!(st_insp, 400);
        assert_eq!(
            serde_json::from_slice::<Value>(&body_insp).unwrap()["code"].as_str(),
            Some("git_host_not_configured_for_legacy_action_route")
        );

        let (st_dr, body_dr) = send_http1_over_uds(
            &sock_path,
            "POST",
            "/local/v2/onboarding/dry-run",
            &hdrs,
            Some(
                &serde_json::to_vec(&json!({
                    "repo": "org/app",
                    "base_sha": "1111111111111111111111111111111111111111",
                    "tsf_toml": "version = 1\n"
                }))
                .unwrap(),
            ),
        )
        .await
        .unwrap();
        assert_eq!(st_dr, 400);
        assert_eq!(
            serde_json::from_slice::<Value>(&body_dr).unwrap()["code"].as_str(),
            Some("git_host_not_configured_for_legacy_action_route")
        );

        let (st_plan, body_plan) = send_http1_over_uds(
            &sock_path,
            "POST",
            "/local/v2/onboarding/ci-migration-plan",
            &hdrs,
            Some(
                &serde_json::to_vec(&json!({
                    "repo": "org/app",
                    "base_sha": "1111111111111111111111111111111111111111",
                    "tsf_toml": "version = 1\n[git]\nbase_branch = \"main\"\nbranch_prefix = \"tsf/\"\n[runner]\npool = \"linux\"\ntimeout_minutes = 20\n[[checks]]\nname = \"test\"\ntier = \"hermetic\"\ncmd = \"true\"\n",
                    "git_host": "github"
                }))
                .unwrap(),
            ),
        )
        .await
        .unwrap();
        assert_eq!(st_plan, 400);
        assert_eq!(
            serde_json::from_slice::<Value>(&body_plan).unwrap()["code"].as_str(),
            Some("git_host_not_configured_for_legacy_action_route")
        );

        let (st_grad, body_grad) = send_http1_over_uds(
            &sock_path,
            "POST",
            "/local/v2/onboarding/enroll",
            &hdrs,
            Some(
                &serde_json::to_vec(&json!({
                    "repo": "org/app",
                    "enrolled_base_sha": "1111111111111111111111111111111111111111",
                    "project_entry": {
                        "project_id": "app",
                        "enabled": true,
                        "autonomy_mode": "autonomous_squash",
                        "max_timeout_minutes": 30,
                        "max_concurrent_workitems": 2,
                        "explore_auto_ready": false,
                        "schedules_enabled": false,
                        "max_scheduled_runs_per_day": 4,
                        "scheduled_ticket_policy": "intake",
                        "repos": [{ "owner": "org", "name": "app", "role": "primary" }]
                    }
                }))
                .unwrap(),
            ),
        )
        .await
        .unwrap();
        assert_eq!(st_grad, 403);
        assert_eq!(
            serde_json::from_slice::<Value>(&body_grad).unwrap()["code"].as_str(),
            Some("autonomy_graduation_cli_only")
        );

        let _ = tx.send(());
        let _ = bound.server_task.await;
    }

    // P1-1: Verify LiveOnboardingInspector and LiveDisposableOnboardingDryRunExecutor support
    // `pinned_to_hostname("github.com")`.
    assert!(
        LiveOnboardingInspector::default()
            .pinned_to_hostname("github.com")
            .is_some()
    );
    assert!(
        LiveDisposableOnboardingDryRunExecutor::default()
            .pinned_to_hostname("github.com")
            .is_some()
    );

    // P1-3: Implicit `github.com` Git host + explicit Enterprise `[ticket_trackers.github]`
    // MUST reject ALL 3 v2 inception routes (`inception/new`, `inception/pick`, `authorize-enroll`)!
    {
        let mut ghe_tracker_host = test_host_config();
        ghe_tracker_host.ticket_trackers.insert(
            "github".to_string(),
            tsf_policy::config::TicketTrackerConfig {
                adapter: tsf_policy::config::TicketTrackerAdapterKind::Github,
                base_url: Some("https://ghe.internal.example".to_string()),
                credential_account: None,
            },
        );
        let inc_state = Arc::new(
            UiConsoleState::new(UiConsoleConfig {
                ledger: Arc::clone(&ledger),
                projects: Arc::new(StaticProjectsProvider::new(test_projects_config())),
                secret_store: Arc::new(InMemorySecretStore::new()),
                ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()])
                    .unwrap(),
                quota_reserves: QuotaReserves::default(),
                poll_interval_ms: 50,
                default_long_poll_timeout_ms: 500,
            })
            .with_state_dir(state_dir.clone())
            .with_host_config(ghe_tracker_host),
        );
        let inc_router = build_console_router(Arc::clone(&inc_state));
        let resp_new = inc_router
            .oneshot(req_with_peer(
                Method::POST,
                "/api/v2/actions/inception/new",
                "127.0.0.1",
                &[
                    ("host", "127.0.0.1:7334"),
                    ("authorization", &auth),
                    ("content-type", "application/json"),
                ],
                serde_json::to_vec(&json!({ "idea": "test idea" })).unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(resp_new.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            read_json_body(resp_new).await["code"].as_str(),
            Some("custom_git_host_endpoint_not_supported_on_legacy_action_route")
        );

        let sock_path = dir.path().join("r14-p1-3.sock");
        let lock_path = dir.path().join("r14-p1-3.lock");
        let cap = Zeroizing::new("a".repeat(64));
        let (tx, rx) = oneshot::channel();
        let bound = spawn_console_helper_uds_server(
            sock_path.clone(),
            lock_path,
            inc_state,
            cap.clone(),
            rx,
        )
        .unwrap();
        let mut hdrs = BTreeMap::new();
        hdrs.insert(LOCAL_CAPABILITY_HEADER.to_string(), cap.to_string());
        hdrs.insert("content-type".to_string(), "application/json".to_string());

        let (st_pick, body_pick) = send_http1_over_uds(
            &sock_path,
            "POST",
            "/local/v2/actions/inception/pick",
            &hdrs,
            Some(
                &serde_json::to_vec(&json!({
                    "workflow_id": "workitem/inception/01JR14PICK0000000000000001",
                    "choice": "1"
                }))
                .unwrap(),
            ),
        )
        .await
        .unwrap();
        assert_eq!(st_pick, 400);
        assert_eq!(
            serde_json::from_slice::<Value>(&body_pick).unwrap()["code"].as_str(),
            Some("custom_git_host_endpoint_not_supported_on_legacy_action_route")
        );

        let (st_auth, body_auth) = send_http1_over_uds(
            &sock_path,
            "POST",
            "/local/v2/inception/01JR14AUTH0000000000000001/authorize-enroll",
            &hdrs,
            Some(&serde_json::to_vec(&json!({ "choice": "1" })).unwrap()),
        )
        .await
        .unwrap();
        assert_eq!(st_auth, 400);
        assert_eq!(
            serde_json::from_slice::<Value>(&body_auth).unwrap()["code"].as_str(),
            Some("custom_git_host_endpoint_not_supported_on_legacy_action_route")
        );

        let _ = tx.send(());
        let _ = bound.server_task.await;
    }

    // P1-2(a): Agent-generated `onboarding.open_config_pr` approval (with NO `github_hostname`
    // in `canonical_payload`) claimed via v2 persists `execution_github_hostname = "github.com"`,
    // so crash recovery probes strictly `github.com` under ambient `GH_HOST=ghe.example.test`!
    {
        let now_ms = tsf_adapters::time::current_unix_ms();
        let base_sha = "3333333333333333333333333333333333333333";
        let agent_payload = OpenConfigPrPayload {
            repo: "org/agent-app".into(),
            default_branch: "main".into(),
            base_sha: base_sha.into(),
            branch_name: "tsf/onboard-agent1".into(),
            tsf_toml: Some("version = 1\n".into()),
            tsf_toml_sha256: None,
            project_entry: None,
            title: None,
            body: None,
            extra_files: BTreeMap::new(),
        };
        let agent_payload_json = serde_json::to_string(&agent_payload).unwrap();
        let (sess_id, apr) = {
            let g = ledger.lock().unwrap();
            let (sess, _) = g
                .create_interactive_session(&CreateSessionParams {
                    profile: SessionProfile::RepoOnboarding,
                    project_id: None,
                    repo: Some("org/agent-app".into()),
                    workitem_id: None,
                    pinned_sha: Some(base_sha.into()),
                    harness: Some("codex".into()),
                    adapter_mode: "app_server".into(),
                    execution_mode: SessionExecutionMode::DisposableRunner,
                    title: "Agent onboard".into(),
                    created_by_device: "local-mac-uds".into(),
                    caller_authority: CallerAuthority::LocalMacUds,
                    idempotency_key: Some("r14-agent-sess".into()),
                    now_ms,
                })
                .unwrap();
            let turn = g
                .submit_interactive_turn(&SubmitTurnParams {
                    session_id: sess.session_id.clone(),
                    caller_device_id: "local-mac-uds".into(),
                    idempotency_key: "r14-agent-turn".into(),
                    prompt: "Open config PR".into(),
                    harness: "codex".into(),
                    model: None,
                    writer_revision: 1,
                    now_ms: now_ms + 50,
                })
                .unwrap();
            g.mark_turn_running(
                &sess.session_id,
                &turn.turn_id,
                "codex",
                None,
                "app_server",
                None,
                false,
                None,
                now_ms + 55,
            )
            .unwrap();
            let (_, apr) = g
                .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                    session_id: sess.session_id.clone(),
                    turn_id: Some(turn.turn_id),
                    origin: ProposalOrigin::AgentTurn,
                    proposal_kind: ProposalKind::ConfigChange,
                    operation: "onboarding.open_config_pr".into(),
                    target: "org/agent-app@main".into(),
                    base_sha: Some(base_sha.into()),
                    diff_text: Some("diff".into()),
                    canonical_payload: agent_payload_json.clone(),
                    validation_evidence_sha256: None,
                    registry_revision: None,
                    policy_revision: None,
                    summary: "Open config PR".into(),
                    authorized_principal: "device:local-mac-uds".into(),
                    required_authority: RequiredAuthority::LocalUds,
                    now_ms,
                })
                .unwrap();
            (sess.session_id, apr)
        };
            let claimed = ledger
            .lock()
            .unwrap()
            .claim_approval_for_execution_live_pinning_github_ops(
                &tsf_adapters::ledger_sessions::ClaimApprovalParams {
                    session_id: sess_id,
                    approval_id: apr.approval_id.clone(),
                    decision_idemp_key: "r14-idem-agent".into(),
                    caller_device_id: "local-mac-uds".into(),
                    caller_principal: "device:local-mac-uds".into(),
                    caller_authority: CallerAuthority::LocalMacUds,
                    request: ApprovalDecisionRequest {
                        decision: ApprovalDecision::Approve,
                        expected_nonce: apr.nonce.clone(),
                        expected_diff_sha256: apr.diff_sha256.clone(),
                        expected_base_sha: apr.base_sha.clone(),
                        expected_validation_evidence_sha256: None,
                        expected_registry_revision: None,
                        expected_policy_revision: None,
                        writer_revision: 1,
                    },
                    now_ms: 0,
                },
                true,
            )
            .unwrap();
        let rec = match claimed {
            tsf_adapters::ledger_sessions::ClaimedApproval::Executing { record, .. } => record,
            other => panic!("expected Executing, got {other:?}"),
        };
        assert_eq!(rec.execution_github_hostname.as_deref(), Some("github.com"));

        let rec_log = dir.path().join("r14-agent-rec.log");
        let fake_gh = dir.path().join("r14-fake-gh");
        fs::write(
            &fake_gh,
            format!(
                "#!/bin/sh\nprintf 'GH_HOST=%s | ARGS=%s\\n' \"${{GH_HOST:-}}\" \"$*\" >> \"{}\"\nprintf '[]\\n'\n",
                rec_log.display()
            ),
        )
        .unwrap();
        let mut perms = fs::metadata(&fake_gh).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&fake_gh, perms).unwrap();

        let _ = DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin_and_host(
            rec.operation_id.as_deref().unwrap(),
            &rec.manifest,
            &agent_payload_json,
            Some(&state_dir),
            Some(&fake_gh),
            rec.execution_github_hostname.as_deref(),
        );
        let log = fs::read_to_string(&rec_log).unwrap();
        assert!(!log.is_empty());
        for line in log.lines() {
            assert!(
                line.starts_with("GH_HOST=github.com | "),
                "agent proposal approved via v2 MUST crash-recover on github.com, got: {line}"
            );
        }
    }

    // P1-2(b): A v2 wizard approval (with `payload.github_hostname = Some("github.com")`)
    // executed via an unpinned v1 `UiConsoleState` MUST STILL pin BOTH `onboarding_inspector`
    // AND `onboarding_pr_opener` to `"github.com"`!
    {
        struct SpyPinnedInspector {
            pinned: Arc<AtomicBool>,
        }
        impl OnboardingInspector for SpyPinnedInspector {
            fn inspect_repo<'a>(
                &'a self,
                _state_dir: Option<&'a std::path::Path>,
                _owner: &'a str,
                _repo: &'a str,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<InspectedRepoSnapshot, String>> + Send + 'a>,
            > {
                Box::pin(async { Err("unused".into()) })
            }
            fn read_pinned_files<'a>(
                &'a self,
                _state_dir: Option<&'a std::path::Path>,
                _owner: &'a str,
                _repo: &'a str,
                base_sha: &'a str,
                _rel_paths: &'a [String],
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<PinnedRepoFilesSnapshot, String>> + Send + 'a>,
            > {
                let sha = base_sha.to_string();
                Box::pin(async move {
                    Ok(PinnedRepoFilesSnapshot {
                        default_branch: "main".into(),
                        base_sha: sha,
                        files: BTreeMap::from([("AGENTS.md".to_string(), None)]),
                    })
                })
            }
            fn pinned_to_hostname(&self, hostname: &str) -> Option<Arc<dyn OnboardingInspector>> {
                if hostname == "github.com" {
                    self.pinned.store(true, Ordering::SeqCst);
                }
                Some(Arc::new(SpyPinnedInspector {
                    pinned: Arc::clone(&self.pinned),
                }))
            }
        }
        struct SpyPinnedOpener {
            pinned: Arc<AtomicBool>,
        }
        impl OnboardingPrOpener for SpyPinnedOpener {
            fn open_config_pr<'a>(
                &'a self,
                _req: OpenConfigPrExecutionRequest,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Result<OpenedConfigPrResult, OpenConfigPrError>>
                        + Send
                        + 'a,
                >,
            > {
                Box::pin(async { Err(OpenConfigPrError::PreMutation("spy stop".into())) })
            }
            fn pinned_to_hostname(&self, hostname: &str) -> Option<Arc<dyn OnboardingPrOpener>> {
                if hostname == "github.com" {
                    self.pinned.store(true, Ordering::SeqCst);
                }
                Some(Arc::new(SpyPinnedOpener {
                    pinned: Arc::clone(&self.pinned),
                }))
            }
        }

        let insp_pinned = Arc::new(AtomicBool::new(false));
        let opener_pinned = Arc::new(AtomicBool::new(false));
        let v1_state = UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(test_projects_config())),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(state_dir.clone())
        .with_onboarding_inspector(Arc::new(SpyPinnedInspector {
            pinned: Arc::clone(&insp_pinned),
        }))
        .with_onboarding_pr_opener(Arc::new(SpyPinnedOpener {
            pinned: Arc::clone(&opener_pinned),
        }));
        let base_sha = "4444444444444444444444444444444444444444";
        let v2_wiz_payload = OpenConfigPrPayload {
            repo: "org/wiz-app".into(),
            default_branch: "main".into(),
            base_sha: base_sha.into(),
            branch_name: "tsf/onboard-wiz1".into(),
            tsf_toml: None,
            tsf_toml_sha256: None,
            project_entry: None,
            title: Some("Add README".into()),
            body: Some("Add README".into()),
            extra_files: BTreeMap::from([("AGENTS.md".to_string(), "# agents\n".to_string())]),
        };
        let canon = serde_json::to_string(&v2_wiz_payload).unwrap();
        let expected_policy_rev = tsf_bin::ui::onboarding_routes::compute_config_pr_policy_revision(
            "org/wiz-app",
            "main",
            None,
            &BTreeMap::new(),
        );
        let expected_ev = tsf_bin::ui::onboarding_routes::compute_config_pr_validation_evidence(
            &state_dir,
            None,
            &BTreeMap::new(),
            "org/wiz-app",
            base_sha,
            None,
            None,
            &v2_wiz_payload.extra_files,
            None,
        )
        .unwrap();
        let expected_diff = tsf_bin::ui::onboarding_routes::render_config_pr_canonical_diff(
            &BTreeMap::from([("AGENTS.md".to_string(), None)]),
            None,
            &v2_wiz_payload.extra_files,
        );
        let (manifest, stored_canon) = {
            let g = ledger.lock().unwrap();
            let now_ms = tsf_adapters::time::current_unix_ms();
            let (sess, _) = g
                .create_interactive_session(&CreateSessionParams {
                    profile: SessionProfile::RepoOnboarding,
                    project_id: None,
                    repo: Some("org/wiz-app".into()),
                    workitem_id: None,
                    pinned_sha: Some(base_sha.into()),
                    harness: Some("codex".into()),
                    adapter_mode: "app_server".into(),
                    execution_mode: SessionExecutionMode::DisposableRunner,
                    title: "V2 wizard".into(),
                    created_by_device: "local-mac-uds".into(),
                    caller_authority: CallerAuthority::LocalMacUds,
                    idempotency_key: Some("r14-wiz-v1-exec-sess".into()),
                    now_ms,
                })
                .unwrap();
            let (_, apr) = g
                .create_proposal_with_approval_and_hostname(
                    &CreateProposalAndApprovalParams {
                        session_id: sess.session_id,
                        turn_id: None,
                        origin: ProposalOrigin::DeterministicWizard,
                        proposal_kind: ProposalKind::ConfigChange,
                        operation: "config.open_pr".into(),
                        target: "org/wiz-app@main".into(),
                        base_sha: Some(base_sha.into()),
                        diff_text: Some(expected_diff),
                        canonical_payload: canon.clone(),
                        validation_evidence_sha256: Some(expected_ev),
                        registry_revision: None,
                        policy_revision: Some(expected_policy_rev),
                        summary: "V2 wizard config PR".into(),
                        authorized_principal: "device:local-mac-uds".into(),
                        required_authority: RequiredAuthority::LocalUds,
                        now_ms,
                    },
                    Some("github.com"),
                )
                .unwrap();
            let stored = g
                .get_proposal_canonical_payload(&apr.proposal_id)
                .unwrap()
                .unwrap();
            (apr, stored)
        };
        let caller = tsf_bin::ui::auth::AuthenticatedCaller {
            device_id: "local-mac-uds".into(),
            display_name: "Local Mac UDS".into(),
            platform: ConsoleDevicePlatform::MacosLocal,
            authority: CallerAuthority::LocalMacUds,
        };
        let _ = DefaultApprovalOperationExecutor
            .execute(ApprovalExecutionContext {
                operation_id: "op-wiz-v1-exec",
                manifest: &manifest,
                canonical_payload: &stored_canon,
                caller: &caller,
                state: &v1_state,
            })
            .await;
        assert!(
            insp_pinned.load(Ordering::SeqCst),
            "v2 wizard approval resolved via v1 MUST still pin onboarding_inspector to github.com"
        );
        assert!(
            opener_pinned.load(Ordering::SeqCst),
            "v2 wizard approval resolved via v1 MUST still pin onboarding_pr_opener to github.com"
        );
    }

    // P1-4: TOCTOU test — startup `state.host_config` has valid `github.com`, then live
    // `$state_dir/host.toml` is replaced with a Forgejo-only `host.toml`. Demotion under
    // `HostConfigFlockGuard` MUST fail closed with `400` and ZERO reconciler calls!
    {
        let projects_toml = r#"
version = 1

[[projects]]
project_id = "toctou-gh"
enabled = true
autonomy_mode = "autonomous_squash"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "github"

[[projects.repos]]
git_host = "github"
repository = "mikeacjones/toctou-gh"
role = "primary"
"#;
        fs::write(state_dir.join("projects.toml"), projects_toml).unwrap();
        // Write Forgejo-only live `host.toml` on disk while startup `host_config` still has GitHub!
        fs::write(state_dir.join("host.toml"), forgejo_only_toml).unwrap();

        struct PanicIfCalledReconciler;
        impl tsf_activities::automerge::RulesetProtectionReconciler for PanicIfCalledReconciler {
            fn reconcile_protections(
                &self,
                _req: &tsf_adapters::gh_rulesets::ReconcileRepoProtectionsRequest,
            ) -> Result<tsf_adapters::gh_rulesets::RepoProtectionReport, String> {
                panic!("reconciler must NOT be called when locked host.toml lacks github binding");
            }
        }
        let toctou_state = Arc::new(
            UiConsoleState::new(UiConsoleConfig {
                ledger: Arc::clone(&ledger),
                projects: Arc::new(StaticProjectsProvider::new(
                    ProjectsConfig::from_toml_str(projects_toml).unwrap(),
                )),
                secret_store: Arc::new(InMemorySecretStore::new()),
                ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()])
                    .unwrap(),
                quota_reserves: QuotaReserves::default(),
                poll_interval_ms: 50,
                default_long_poll_timeout_ms: 500,
            })
            .with_state_dir(state_dir.clone())
            .with_host_config(test_host_config())
            .with_ruleset_reconciler(Arc::new(PanicIfCalledReconciler)),
        );
        let toctou_router = build_console_router(toctou_state);
        let resp = toctou_router
            .oneshot(req_with_peer(
                Method::POST,
                "/api/v2/projects/toctou-gh/demote-autonomy",
                "127.0.0.1",
                &[
                    ("host", "127.0.0.1:7334"),
                    ("authorization", &auth),
                    ("content-type", "application/json"),
                ],
                serde_json::to_vec(&json!({ "reason": "toctou check" })).unwrap(),
            ))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            read_json_body(resp).await["code"].as_str(),
            Some("git_host_not_configured_for_legacy_action_route")
        );

        // P1-4(b): Enrollment TOCTOU under `HostConfigFlockGuard` — startup `state.host_config`
        // has GitHub, live `$state_dir/host.toml` is Forgejo-only. `DefaultApprovalOperationExecutor`
        // with `enforce_github_com_binding == true` MUST fail closed BEFORE calling
        // `repo_head_verifier` or `ruleset_reconciler`!
        struct PanicIfCalledHeadVerifier;
        impl tsf_bin::ui::console_routes::OnboardingRepoHeadVerifier for PanicIfCalledHeadVerifier {
            fn verify_live_head_and_tsf_toml<'a>(
                &'a self,
                _owner: &'a str,
                _repo: &'a str,
                _expected_base_sha: &'a str,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = Result<
                                tsf_bin::ui::console_routes::VerifiedRepoHead,
                                String,
                            >,
                        > + Send
                        + 'a,
                >,
            > {
                panic!("repo_head_verifier must NOT be called when locked host.toml lacks github binding");
            }
            fn verify_companion_repo_tsf_toml<'a>(
                &'a self,
                _owner: &'a str,
                _repo: &'a str,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<
                            Output = Result<
                                tsf_bin::ui::console_routes::VerifiedRepoHead,
                                String,
                            >,
                        > + Send
                        + 'a,
                >,
            > {
                panic!("repo_head_verifier must NOT be called when locked host.toml lacks github binding");
            }
        }
        let enroll_v2_state = UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(
                ProjectsConfig::from_toml_str(projects_toml).unwrap(),
            )),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(state_dir.clone())
        .with_host_config(test_host_config())
        .with_repo_head_verifier(Arc::new(PanicIfCalledHeadVerifier))
        .with_ruleset_reconciler(Arc::new(PanicIfCalledReconciler))
        .with_github_com_pinned_clients();

        let enroll_entry = json!({
            "project_id": "toctou-enroll-gh",
            "enabled": true,
            "autonomy_mode": "human_merge",
            "max_timeout_minutes": 30,
            "max_concurrent_workitems": 2,
            "explore_auto_ready": false,
            "schedules_enabled": false,
            "max_scheduled_runs_per_day": 4,
            "scheduled_ticket_policy": "intake",
            "repos": [{ "owner": "mikeacjones", "name": "toctou-enroll-gh", "role": "primary" }]
        });
        let enroll_canon = serde_json::to_string(&enroll_entry).unwrap();
        let enroll_sha = "5555555555555555555555555555555555555555";
        let enroll_manifest = ApprovalManifest {
            approval_id: "apr-toctou-enroll".into(),
            proposal_id: "prop-toctou-enroll".into(),
            session_id: "sess-toctou-enroll".into(),
            operation: "onboarding.enroll".into(),
            target: "project:toctou-enroll-gh:mikeacjones/toctou-enroll-gh".into(),
            nonce: "nonce-toctou-enroll".into(),
            payload_sha256: sha256_hex(enroll_canon.as_bytes()),
            diff_sha256: "e".repeat(64),
            base_sha: Some(enroll_sha.into()),
            validation_evidence_sha256: Some("f".repeat(64)),
            registry_revision: Some("0".repeat(64)),
            policy_revision: Some("1".repeat(64)),
            authorized_principal: "device:local-mac-uds".into(),
            required_authority: RequiredAuthority::LocalUds,
            status: ApprovalStatus::ApprovedExecuting,
            expires_at_ms: 9_999_999_999_999,
        };
        let enroll_caller = tsf_bin::ui::auth::AuthenticatedCaller {
            device_id: "local-mac-uds".into(),
            display_name: "Local Mac UDS".into(),
            platform: ConsoleDevicePlatform::MacosLocal,
            authority: CallerAuthority::LocalMacUds,
        };
        let enroll_outcome = DefaultApprovalOperationExecutor
            .execute(ApprovalExecutionContext {
                operation_id: "op-toctou-enroll",
                manifest: &enroll_manifest,
                canonical_payload: &enroll_canon,
                caller: &enroll_caller,
                state: &enroll_v2_state,
            })
            .await;
        match enroll_outcome {
            tsf_bin::ui::console_routes::ApprovalExecutionOutcome::Failed { reason } => {
                assert!(
                    reason.contains("HostConfigFlockGuard"),
                    "expected locked HostConfigFlockGuard binding failure, got: {reason}"
                );
            }
            other => panic!("expected Failed under HostConfigFlockGuard TOCTOU, got: {other:?}"),
        }
    }
}

#[tokio::test]
async fn v2_round15_db_execution_host_cross_version_and_async_recovery_regressions() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tsf_adapters::gh_rulesets::{ReconcileRepoProtectionsRequest, RepoProtectionReport};
    use tsf_adapters::ledger_sessions::{
        ClaimApprovalParams, CreateProposalAndApprovalParams, CreateSessionParams, SubmitTurnParams,
    };
    use tsf_bin::ui::console_routes::{
        ApprovalExecutionContext, ApprovalExecutionOutcome, ApprovalOperationExecutor,
        ApprovalReconciliationContext, ApprovalReconciliationOutcome,
        DefaultApprovalOperationExecutor, OnboardingDryRunCheckVerifier,
        OnboardingRepoHeadVerifier, VerifiedRepoHead,
    };
    use tsf_bin::ui::onboarding_routes::{
        InspectedRepoSnapshot, OnboardingInspector, OnboardingPrOpener, OpenConfigPrError,
        OpenConfigPrExecutionRequest, OpenConfigPrPayload, OpenedConfigPrResult,
        PinnedRepoFilesSnapshot,
    };
    use tsf_policy::config::RepoConfig;
    use tsf_policy::console_contracts::{
        ApprovalDecision, ApprovalDecisionRequest, ProposalKind, ProposalOrigin, RequiredAuthority,
        SessionExecutionMode, SessionProfile,
    };

    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
    ));
    let now_ms = tsf_adapters::time::current_unix_ms();
    let caller = tsf_bin::ui::auth::AuthenticatedCaller {
        device_id: "local-mac-uds".into(),
        display_name: "Local Mac UDS".into(),
        platform: ConsoleDevicePlatform::MacosLocal,
        authority: CallerAuthority::LocalMacUds,
    };

    let forgejo_only_toml = r#"
version = 1

[temporal]
profile = "tsf"

[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:7334"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.0/8"]

[capacity]
total_ram_gib = 128
host_reserve_gib = 32
linux_pool_gib = 48
macos_slot_gib = 24
macos_slots = 2
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 60
run_archive_ceiling_gib = 40
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 1
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 15
reserve_pct_agy_3p = 15
reserve_pct_codex_chatgpt = 15

[signing]
committer_name = "tsf-factory[bot]"
committer_email = "tsf-factory@example.com"
ssh_signing_keychain_account = "tsf-ssh-sign"
codesign_cert_sha1 = "0123456789abcdef0123456789abcdef01234567"

[github]

[git_hosts.forgejo-local]
adapter = "forgejo"
base_url = "https://forgejo.local"
credential_account = "tsf-forgejo-factory-token"

[ticket_trackers.forgejo-local]
adapter = "forgejo"
base_url = "https://forgejo.local"
credential_account = "tsf-forgejo-factory-token"

[observability]
ops_repo = "mikeacjones/tsf-ops"
desktop_notifications = false
"#;

    let valid_tsf_toml = r#"version = 1

[git]
base_branch = "main"
branch_prefix = "tsf/"

[runner]
pool = "linux-standard"
timeout_minutes = 15

[[checks]]
name = "unit"
tier = "hermetic"
cmd = "true"
"#;

    struct SpyReconciler {
        pinned_host: Arc<Mutex<Option<String>>>,
        called_on_pinned: Arc<AtomicBool>,
        is_pinned_instance: bool,
    }
    impl tsf_activities::automerge::RulesetProtectionReconciler for SpyReconciler {
        fn reconcile_protections(
            &self,
            req: &ReconcileRepoProtectionsRequest,
        ) -> Result<RepoProtectionReport, String> {
            if self.is_pinned_instance {
                self.called_on_pinned.store(true, Ordering::SeqCst);
            }
            Ok(RepoProtectionReport {
                repo: format!("{}/{}", req.owner, req.repo),
                role: req.role,
                dry_run: req.dry_run,
                default_branch: tsf_adapters::gh_rulesets::RulesetReconcileOutcome {
                    name: "tsf-default-branch".into(),
                    action: "unchanged".into(),
                    ruleset_id: Some(1),
                    applied: !req.dry_run,
                },
                immutable_tags: tsf_adapters::gh_rulesets::RulesetReconcileOutcome {
                    name: "tsf-immutable-tags".into(),
                    action: "unchanged".into(),
                    ruleset_id: Some(2),
                    applied: !req.dry_run,
                },
                immutable_releases: tsf_adapters::gh_rulesets::ImmutableReleasesOutcome {
                    action: "already_enabled".into(),
                    applied: false,
                },
            })
        }
        fn pinned_to_hostname(
            &self,
            hostname: &str,
        ) -> Option<Arc<dyn tsf_activities::automerge::RulesetProtectionReconciler>> {
            *self.pinned_host.lock().unwrap() = Some(hostname.to_string());
            Some(Arc::new(SpyReconciler {
                pinned_host: Arc::clone(&self.pinned_host),
                called_on_pinned: Arc::clone(&self.called_on_pinned),
                is_pinned_instance: true,
            }))
        }
    }

    struct SpyHeadVerifier {
        pinned_host: Arc<Mutex<Option<String>>>,
        called_on_pinned: Arc<AtomicBool>,
        is_pinned_instance: bool,
        head_sha: String,
        tsf_toml: String,
    }
    impl OnboardingRepoHeadVerifier for SpyHeadVerifier {
        fn verify_live_head_and_tsf_toml<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            _expected_base_sha: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<VerifiedRepoHead, String>> + Send + 'a>,
        > {
            if self.is_pinned_instance {
                self.called_on_pinned.store(true, Ordering::SeqCst);
            }
            let sha = self.head_sha.clone();
            let raw = self.tsf_toml.clone();
            let digest = sha256_hex(raw.as_bytes());
            Box::pin(async move {
                Ok(VerifiedRepoHead {
                    default_branch: "main".into(),
                    head_sha: sha,
                    tsf_toml_raw: raw,
                    tsf_toml_sha256: digest,
                })
            })
        }
        fn verify_companion_repo_tsf_toml<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<VerifiedRepoHead, String>> + Send + 'a>,
        > {
            Box::pin(async { Err("unused".into()) })
        }
        fn pinned_to_hostname(
            &self,
            hostname: &str,
        ) -> Option<Arc<dyn OnboardingRepoHeadVerifier>> {
            *self.pinned_host.lock().unwrap() = Some(hostname.to_string());
            Some(Arc::new(SpyHeadVerifier {
                pinned_host: Arc::clone(&self.pinned_host),
                called_on_pinned: Arc::clone(&self.called_on_pinned),
                is_pinned_instance: true,
                head_sha: self.head_sha.clone(),
                tsf_toml: self.tsf_toml.clone(),
            }))
        }
    }

    struct SpyInspector {
        pinned_host: Arc<Mutex<Option<String>>>,
        called_on_pinned: Arc<AtomicBool>,
        is_pinned_instance: bool,
    }
    impl OnboardingInspector for SpyInspector {
        fn inspect_repo<'a>(
            &'a self,
            _state_dir: Option<&'a std::path::Path>,
            _owner: &'a str,
            _repo: &'a str,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<InspectedRepoSnapshot, String>>
                    + Send
                    + 'a,
            >,
        > {
            Box::pin(async { Err("unused".into()) })
        }
        fn read_pinned_files<'a>(
            &'a self,
            _state_dir: Option<&'a std::path::Path>,
            _owner: &'a str,
            _repo: &'a str,
            base_sha: &'a str,
            rel_paths: &'a [String],
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<PinnedRepoFilesSnapshot, String>>
                    + Send
                    + 'a,
            >,
        > {
            if self.is_pinned_instance {
                self.called_on_pinned.store(true, Ordering::SeqCst);
            }
            let sha = base_sha.to_string();
            let mut files = BTreeMap::new();
            for p in rel_paths {
                files.insert(p.clone(), None);
            }
            Box::pin(async move {
                Ok(PinnedRepoFilesSnapshot {
                    default_branch: "main".into(),
                    base_sha: sha,
                    files,
                })
            })
        }
        fn pinned_to_hostname(&self, hostname: &str) -> Option<Arc<dyn OnboardingInspector>> {
            *self.pinned_host.lock().unwrap() = Some(hostname.to_string());
            Some(Arc::new(SpyInspector {
                pinned_host: Arc::clone(&self.pinned_host),
                called_on_pinned: Arc::clone(&self.called_on_pinned),
                is_pinned_instance: true,
            }))
        }
    }

    struct SpyOpener {
        pinned_host: Arc<Mutex<Option<String>>>,
        called_on_pinned: Arc<AtomicBool>,
        is_pinned_instance: bool,
    }
    impl OnboardingPrOpener for SpyOpener {
        fn open_config_pr<'a>(
            &'a self,
            _req: OpenConfigPrExecutionRequest,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<OpenedConfigPrResult, OpenConfigPrError>>
                    + Send
                    + 'a,
            >,
        > {
            if self.is_pinned_instance {
                self.called_on_pinned.store(true, Ordering::SeqCst);
            }
            Box::pin(async { Err(OpenConfigPrError::PreMutation("spy stop".into())) })
        }
        fn pinned_to_hostname(&self, hostname: &str) -> Option<Arc<dyn OnboardingPrOpener>> {
            *self.pinned_host.lock().unwrap() = Some(hostname.to_string());
            Some(Arc::new(SpyOpener {
                pinned_host: Arc::clone(&self.pinned_host),
                called_on_pinned: Arc::clone(&self.called_on_pinned),
                is_pinned_instance: true,
            }))
        }
    }

    struct OkDryRunVerifier;
    impl OnboardingDryRunCheckVerifier for OkDryRunVerifier {
        fn verify_dry_run_checks(
            &self,
            _state_dir: &std::path::Path,
            _owner: &str,
            _repo: &str,
            _expected_base_sha: &str,
            _expected_repo_toml_sha256: &str,
            _repo_cfg: &RepoConfig,
        ) -> Result<String, String> {
            Ok("a".repeat(64))
        }
    }

    // (a) V2 enrollment approval (`execution_github_hostname = Some("github.com")`) resolved
    // via an UNPINNED v1 `UiConsoleState`:
    //   1. On Forgejo-only `host.toml`: fails closed under `HostConfigFlockGuard` with ZERO calls
    //      to `repo_head_verifier` or `ruleset_reconciler`.
    //   2. On valid `github.com` `host.toml`: upgrades state via `with_github_com_pinned_clients()`
    //      and invokes pinned `repo_head_verifier` AND pinned `ruleset_reconciler`!
    {
        let enroll_sha = "6666666666666666666666666666666666666666";
        let enroll_entry: tsf_policy::config::ProjectEntry = serde_json::from_value(json!({
            "project_id": "r15-v2-enroll",
            "enabled": true,
            "autonomy_mode": "human_merge",
            "max_timeout_minutes": 30,
            "max_concurrent_workitems": 2,
            "explore_auto_ready": false,
            "schedules_enabled": false,
            "max_scheduled_runs_per_day": 4,
            "scheduled_ticket_policy": "intake",
            "repos": [{ "owner": "mikeacjones", "name": "r15-v2-enroll", "role": "primary" }]
        }))
        .unwrap();
        let enroll_canon = serde_json::to_string(&enroll_entry).unwrap();

        // Compute exact registry_revision, policy_revision, and canonical diff for empty projects.toml
        let reg_rev = tsf_adapters::github_inception::read_projects_registry_raw_and_revision(&state_dir)
            .unwrap()
            .revision;
        let after_cfg = ProjectsConfig {
            version: 1,
            projects: vec![enroll_entry.clone()],
        };
        let after_toml = after_cfg.to_toml_string().unwrap();
        let diff_text = tsf_bin::ui::console_routes::render_projects_toml_canonical_diff("", &after_toml);
        let enroll_policy_rev = tsf_bin::ui::console_routes::compute_enrollment_policy_revision(
            &enroll_entry,
            &BTreeMap::new(),
        );

        let (enroll_apr, enroll_stored_canon) = {
            let g = ledger.lock().unwrap();
            let (sess, _) = g
                .create_interactive_session(&CreateSessionParams {
                    profile: SessionProfile::RepoOnboarding,
                    project_id: None,
                    repo: Some("mikeacjones/r15-v2-enroll".into()),
                    workitem_id: None,
                    pinned_sha: Some(enroll_sha.into()),
                    harness: Some("codex".into()),
                    adapter_mode: "app_server".into(),
                    execution_mode: SessionExecutionMode::DisposableRunner,
                    title: "R15 v2 enroll".into(),
                    created_by_device: "local-mac-uds".into(),
                    caller_authority: CallerAuthority::LocalMacUds,
                    idempotency_key: Some("r15-enroll-sess".into()),
                    now_ms,
                })
                .unwrap();
            let (_, apr) = g
                .create_proposal_with_approval_and_hostname(
                    &CreateProposalAndApprovalParams {
                        session_id: sess.session_id,
                        turn_id: None,
                        origin: ProposalOrigin::DeterministicWizard,
                        proposal_kind: ProposalKind::ConfigChange,
                        operation: "onboarding.enroll".into(),
                        target: "project:r15-v2-enroll:mikeacjones/r15-v2-enroll".into(),
                        base_sha: Some(enroll_sha.into()),
                        diff_text: Some(diff_text),
                        canonical_payload: enroll_canon.clone(),
                        validation_evidence_sha256: Some("f".repeat(64)),
                        registry_revision: Some(reg_rev),
                        policy_revision: Some(enroll_policy_rev),
                        summary: "Enroll r15-v2-enroll".into(),
                        authorized_principal: "device:local-mac-uds".into(),
                        required_authority: RequiredAuthority::LocalUds,
                        now_ms,
                    },
                    Some("github.com"),
                )
                .unwrap();
            let stored = g
                .get_proposal_canonical_payload(&apr.proposal_id)
                .unwrap()
                .unwrap();
            (apr, stored)
        };

        // Case (a.1): Forgejo-only live `host.toml` -> fails closed under `HostConfigFlockGuard`
        fs::write(state_dir.join("host.toml"), forgejo_only_toml).unwrap();
        let rec_host = Arc::new(Mutex::new(None));
        let rec_called = Arc::new(AtomicBool::new(false));
        let head_host = Arc::new(Mutex::new(None));
        let head_called = Arc::new(AtomicBool::new(false));
        let v1_unpinned_state = UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(ProjectsConfig {
                version: 1,
                projects: vec![],
            })),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(state_dir.clone())
        .with_host_config(test_host_config())
        .with_repo_head_verifier(Arc::new(SpyHeadVerifier {
            pinned_host: Arc::clone(&head_host),
            called_on_pinned: Arc::clone(&head_called),
            is_pinned_instance: false,
            head_sha: enroll_sha.into(),
            tsf_toml: valid_tsf_toml.into(),
        }))
        .with_ruleset_reconciler(Arc::new(SpyReconciler {
            pinned_host: Arc::clone(&rec_host),
            called_on_pinned: Arc::clone(&rec_called),
            is_pinned_instance: false,
        }))
        .with_dry_run_check_verifier(Arc::new(OkDryRunVerifier));

        let outcome_fg = DefaultApprovalOperationExecutor
            .execute(ApprovalExecutionContext {
                operation_id: "op-r15-enroll-fg",
                manifest: &enroll_apr,
                canonical_payload: &enroll_stored_canon,
                caller: &caller,
                state: &v1_unpinned_state,
            })
            .await;
        match outcome_fg {
            ApprovalExecutionOutcome::Failed { reason } => {
                assert!(
                    reason.contains("HostConfigFlockGuard"),
                    "v2 enrollment resolved via v1 MUST enforce locked github.com binding, got: {reason}"
                );
            }
            other => panic!("expected Failed under HostConfigFlockGuard, got: {other:?}"),
        }
        assert_eq!(
            rec_host.lock().unwrap().as_deref(),
            Some("github.com"),
            "v2 enrollment resolved via v1 MUST pin ruleset_reconciler to github.com"
        );
        assert_eq!(
            head_host.lock().unwrap().as_deref(),
            Some("github.com"),
            "v2 enrollment resolved via v1 MUST pin repo_head_verifier to github.com"
        );
        assert!(
            !head_called.load(Ordering::SeqCst) && !rec_called.load(Ordering::SeqCst),
            "neither head verifier nor reconciler may be called when locked host.toml lacks github"
        );

        // Case (a.2): Remove Forgejo-only `host.toml` (leaving valid `test_host_config()`) ->
        // verify the pinned `repo_head_verifier` is actually invoked!
        fs::remove_file(state_dir.join("host.toml")).unwrap();
        let outcome_ok = DefaultApprovalOperationExecutor
            .execute(ApprovalExecutionContext {
                operation_id: "op-r15-enroll-ok",
                manifest: &enroll_apr,
                canonical_payload: &enroll_stored_canon,
                caller: &caller,
                state: &v1_unpinned_state,
            })
            .await;
        assert!(
            head_called.load(Ordering::SeqCst),
            "v2 enrollment resolved via v1 MUST execute on pinned github.com repo_head_verifier (outcome={outcome_ok:?})"
        );
        assert!(
            rec_called.load(Ordering::SeqCst),
            "v2 enrollment resolved via v1 MUST execute on pinned github.com ruleset_reconciler (outcome={outcome_ok:?})"
        );
    }

    // (b) V2 config PR approval WITH `.tsf.toml` + `project_entry` (so validation preview runs
    // `ruleset_reconciler`) resolved via an UNPINNED v1 `UiConsoleState` MUST pin ALL THREE:
    // `ruleset_reconciler` (used during preview!), `onboarding_inspector`, AND `onboarding_pr_opener`!
    {
        let pr_sha = "7777777777777777777777777777777777777777";
        let pr_entry: tsf_policy::config::ProjectEntry = serde_json::from_value(json!({
            "project_id": "r15-cfg-pr",
            "enabled": true,
            "autonomy_mode": "human_merge",
            "max_timeout_minutes": 30,
            "max_concurrent_workitems": 2,
            "explore_auto_ready": false,
            "schedules_enabled": false,
            "max_scheduled_runs_per_day": 4,
            "scheduled_ticket_policy": "intake",
            "repos": [{ "owner": "mikeacjones", "name": "r15-cfg-pr", "role": "primary" }]
        }))
        .unwrap();
        let pr_payload = OpenConfigPrPayload {
            repo: "mikeacjones/r15-cfg-pr".into(),
            default_branch: "main".into(),
            base_sha: pr_sha.into(),
            branch_name: "tsf/onboard-r15b".into(),
            tsf_toml: Some(valid_tsf_toml.into()),
            tsf_toml_sha256: Some(sha256_hex(valid_tsf_toml.as_bytes())),
            project_entry: Some(pr_entry.clone()),
            title: Some("Add .tsf.toml".into()),
            body: Some("Add .tsf.toml".into()),
            extra_files: BTreeMap::new(),
        };
        let pr_canon = serde_json::to_string(&pr_payload).unwrap();

        let rec_host = Arc::new(Mutex::new(None));
        let rec_called = Arc::new(AtomicBool::new(false));
        let insp_host = Arc::new(Mutex::new(None));
        let insp_called = Arc::new(AtomicBool::new(false));
        let opener_host = Arc::new(Mutex::new(None));
        let opener_called = Arc::new(AtomicBool::new(false));

        let spy_rec_for_ev = SpyReconciler {
            pinned_host: Arc::new(Mutex::new(None)),
            called_on_pinned: Arc::new(AtomicBool::new(false)),
            is_pinned_instance: false,
        };
        let checks_sha = "a".repeat(64);
        let expected_policy_rev = tsf_bin::ui::onboarding_routes::compute_config_pr_policy_revision(
            "mikeacjones/r15-cfg-pr",
            "main",
            Some(&pr_entry),
            &BTreeMap::new(),
        );
        let expected_ev = tsf_bin::ui::onboarding_routes::compute_config_pr_validation_evidence(
            &state_dir,
            Some(&spy_rec_for_ev),
            &BTreeMap::new(),
            "mikeacjones/r15-cfg-pr",
            pr_sha,
            Some(valid_tsf_toml),
            Some(&pr_entry),
            &BTreeMap::new(),
            Some(&checks_sha),
        )
        .unwrap();
        let expected_diff = tsf_bin::ui::onboarding_routes::render_config_pr_canonical_diff(
            &BTreeMap::from([(".tsf.toml".to_string(), None)]),
            Some(valid_tsf_toml),
            &BTreeMap::new(),
        );

        let (pr_apr, pr_stored_canon) = {
            let g = ledger.lock().unwrap();
            let (sess, _) = g
                .create_interactive_session(&CreateSessionParams {
                    profile: SessionProfile::RepoOnboarding,
                    project_id: None,
                    repo: Some("mikeacjones/r15-cfg-pr".into()),
                    workitem_id: None,
                    pinned_sha: Some(pr_sha.into()),
                    harness: Some("codex".into()),
                    adapter_mode: "app_server".into(),
                    execution_mode: SessionExecutionMode::DisposableRunner,
                    title: "R15 cfg pr".into(),
                    created_by_device: "local-mac-uds".into(),
                    caller_authority: CallerAuthority::LocalMacUds,
                    idempotency_key: Some("r15-cfgpr-sess".into()),
                    now_ms,
                })
                .unwrap();
            let (_, apr) = g
                .create_proposal_with_approval_and_hostname(
                    &CreateProposalAndApprovalParams {
                        session_id: sess.session_id,
                        turn_id: None,
                        origin: ProposalOrigin::DeterministicWizard,
                        proposal_kind: ProposalKind::ConfigChange,
                        operation: "onboarding.open_config_pr".into(),
                        target: "mikeacjones/r15-cfg-pr@main".into(),
                        base_sha: Some(pr_sha.into()),
                        diff_text: Some(expected_diff),
                        canonical_payload: pr_canon.clone(),
                        validation_evidence_sha256: Some(expected_ev),
                        registry_revision: None,
                        policy_revision: Some(expected_policy_rev),
                        summary: "Open config PR with preview".into(),
                        authorized_principal: "device:local-mac-uds".into(),
                        required_authority: RequiredAuthority::LocalUds,
                        now_ms,
                    },
                    Some("github.com"),
                )
                .unwrap();
            let stored = g
                .get_proposal_canonical_payload(&apr.proposal_id)
                .unwrap()
                .unwrap();
            (apr, stored)
        };

        let v1_state_b = UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(ProjectsConfig {
                version: 1,
                projects: vec![],
            })),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(state_dir.clone())
        .with_host_config(test_host_config())
        .with_ruleset_reconciler(Arc::new(SpyReconciler {
            pinned_host: Arc::clone(&rec_host),
            called_on_pinned: Arc::clone(&rec_called),
            is_pinned_instance: false,
        }))
        .with_dry_run_check_verifier(Arc::new(OkDryRunVerifier))
        .with_onboarding_inspector(Arc::new(SpyInspector {
            pinned_host: Arc::clone(&insp_host),
            called_on_pinned: Arc::clone(&insp_called),
            is_pinned_instance: false,
        }))
        .with_onboarding_pr_opener(Arc::new(SpyOpener {
            pinned_host: Arc::clone(&opener_host),
            called_on_pinned: Arc::clone(&opener_called),
            is_pinned_instance: false,
        }));

        let _ = DefaultApprovalOperationExecutor
            .execute(ApprovalExecutionContext {
                operation_id: "op-r15-cfgpr-v1-exec",
                manifest: &pr_apr,
                canonical_payload: &pr_stored_canon,
                caller: &caller,
                state: &v1_state_b,
            })
            .await;

        assert_eq!(rec_host.lock().unwrap().as_deref(), Some("github.com"));
        assert!(
            rec_called.load(Ordering::SeqCst),
            "v2 config PR preview resolved via v1 MUST invoke pinned github.com ruleset_reconciler"
        );
        assert_eq!(insp_host.lock().unwrap().as_deref(), Some("github.com"));
        assert!(
            insp_called.load(Ordering::SeqCst),
            "v2 config PR resolved via v1 MUST invoke pinned github.com onboarding_inspector"
        );
        assert_eq!(opener_host.lock().unwrap().as_deref(), Some("github.com"));
        assert!(
            opener_called.load(Ordering::SeqCst),
            "v2 config PR resolved via v1 MUST invoke pinned github.com onboarding_pr_opener"
        );
    }

    // (c) & (d): Migrated legacy agent approval whose `canonical_payload` JSON contains
    // `"github_hostname": "evil.example.test"` with DB `execution_github_hostname = NULL` MUST
    // ignore the JSON field completely in BOTH live execution AND production ASYNC startup
    // recovery (`UiConsoleState::reconcile_interrupted_approvals().await`), while a v2 approval
    // with DB `execution_github_hostname = Some("github.com")` MUST preserve `"github.com"`
    // through production ASYNC startup recovery under ambient `GH_HOST=ghe.example.test`!
    {
        let rec_log = dir.path().join("r15-async-rec.log");
        let fake_gh = dir.path().join("r15-fake-gh");
        fs::write(
            &fake_gh,
            format!(
                "#!/bin/sh\nprintf 'GH_HOST=%s | ARGS=%s\\n' \"${{GH_HOST:-}}\" \"$*\" >> \"{}\"\nprintf '[]\\n'\n",
                rec_log.display()
            ),
        )
        .unwrap();
        let mut perms = fs::metadata(&fake_gh).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&fake_gh, perms).unwrap();

        // Create TWO interrupted approvals in an isolated ledger:
        // 1. Legacy agent approval with `"github_hostname": "evil.example.test"` in JSON, NULL in DB.
        // 2. V2 approval with clean JSON, `"github.com"` in DB.
        let async_dir = TempDir::new().unwrap();
        let async_state_dir = async_dir.path().join("state");
        fs::create_dir_all(&async_state_dir).unwrap();
        let async_ledger = Arc::new(Mutex::new(
            RunsLedger::open(async_state_dir.join("runs-ledger.db")).unwrap(),
        ));

        let sha_legacy = "8888888888888888888888888888888888888888";
        let legacy_evil_json = serde_json::to_string(&json!({
            "repo": "org/legacy-evil",
            "default_branch": "main",
            "base_sha": sha_legacy,
            "branch_name": "tsf/onboard-legacy1",
            "extra_files": { "AGENTS.md": "# agents\n" },
            "github_hostname": "evil.example.test"
        }))
        .unwrap();
        let legacy_policy_rev = tsf_bin::ui::onboarding_routes::compute_config_pr_policy_revision(
            "org/legacy-evil",
            "main",
            None,
            &BTreeMap::new(),
        );
        let legacy_extra = BTreeMap::from([("AGENTS.md".to_string(), "# agents\n".to_string())]);
        let legacy_ev = tsf_bin::ui::onboarding_routes::compute_config_pr_validation_evidence(
            &async_state_dir,
            None,
            &BTreeMap::new(),
            "org/legacy-evil",
            sha_legacy,
            None,
            None,
            &legacy_extra,
            None,
        )
        .unwrap();
        let legacy_diff = tsf_bin::ui::onboarding_routes::render_config_pr_canonical_diff(
            &BTreeMap::from([("AGENTS.md".to_string(), None)]),
            None,
            &legacy_extra,
        );

        let sha_v2 = "9999999999999999999999999999999999999999";
        let v2_clean_json = serde_json::to_string(&OpenConfigPrPayload {
            repo: "org/v2-async-rec".into(),
            default_branch: "main".into(),
            base_sha: sha_v2.into(),
            branch_name: "tsf/onboard-v2async".into(),
            tsf_toml: Some(valid_tsf_toml.into()),
            tsf_toml_sha256: None,
            project_entry: None,
            title: None,
            body: None,
            extra_files: BTreeMap::new(),
        })
        .unwrap();

        let (legacy_apr, legacy_stored_canon, v2_apr) = {
            let g = async_ledger.lock().unwrap();
            let (s1, _) = g
                .create_interactive_session(&CreateSessionParams {
                    profile: SessionProfile::RepoOnboarding,
                    project_id: None,
                    repo: Some("org/legacy-evil".into()),
                    workitem_id: None,
                    pinned_sha: Some(sha_legacy.into()),
                    harness: Some("codex".into()),
                    adapter_mode: "app_server".into(),
                    execution_mode: SessionExecutionMode::DisposableRunner,
                    title: "Legacy evil JSON".into(),
                    created_by_device: "local-mac-uds".into(),
                    caller_authority: CallerAuthority::LocalMacUds,
                    idempotency_key: Some("r15-legacy-evil-sess".into()),
                    now_ms,
                })
                .unwrap();
            let t1 = g
                .submit_interactive_turn(&SubmitTurnParams {
                    session_id: s1.session_id.clone(),
                    caller_device_id: "local-mac-uds".into(),
                    idempotency_key: "r15-legacy-turn".into(),
                    prompt: "Open PR".into(),
                    harness: "codex".into(),
                    model: None,
                    writer_revision: 1,
                    now_ms: now_ms + 10,
                })
                .unwrap();
            g.mark_turn_running(
                &s1.session_id,
                &t1.turn_id,
                "codex",
                None,
                "app_server",
                None,
                false,
                None,
                now_ms + 15,
            )
            .unwrap();
            let (_, apr1) = g
                .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                    session_id: s1.session_id.clone(),
                    turn_id: Some(t1.turn_id),
                    origin: ProposalOrigin::AgentTurn,
                    proposal_kind: ProposalKind::ConfigChange,
                    operation: "config.open_pr".into(),
                    target: "org/legacy-evil@main".into(),
                    base_sha: Some(sha_legacy.into()),
                    diff_text: Some(legacy_diff),
                    canonical_payload: legacy_evil_json.clone(),
                    validation_evidence_sha256: Some(legacy_ev),
                    registry_revision: None,
                    policy_revision: Some(legacy_policy_rev),
                    summary: "Legacy evil JSON".into(),
                    authorized_principal: "device:local-mac-uds".into(),
                    required_authority: RequiredAuthority::LocalUds,
                    now_ms,
                })
                .unwrap();
            let _ = g
                .claim_approval_for_execution_live_with_hostname(
                    &ClaimApprovalParams {
                        session_id: s1.session_id,
                        approval_id: apr1.approval_id.clone(),
                        decision_idemp_key: "r15-claim-legacy".into(),
                        caller_device_id: "local-mac-uds".into(),
                        caller_principal: "device:local-mac-uds".into(),
                        caller_authority: CallerAuthority::LocalMacUds,
                        request: ApprovalDecisionRequest {
                            decision: ApprovalDecision::Approve,
                            expected_nonce: apr1.nonce.clone(),
                            expected_diff_sha256: apr1.diff_sha256.clone(),
                            expected_base_sha: apr1.base_sha.clone(),
                            expected_validation_evidence_sha256: apr1
                                .validation_evidence_sha256
                                .clone(),
                            expected_registry_revision: None,
                            expected_policy_revision: apr1.policy_revision.clone(),
                            writer_revision: 1,
                        },
                        now_ms: 0,
                    },
                    None,
                )
                .unwrap();

            let (s2, _) = g
                .create_interactive_session(&CreateSessionParams {
                    profile: SessionProfile::RepoOnboarding,
                    project_id: None,
                    repo: Some("org/v2-async-rec".into()),
                    workitem_id: None,
                    pinned_sha: Some(sha_v2.into()),
                    harness: Some("codex".into()),
                    adapter_mode: "app_server".into(),
                    execution_mode: SessionExecutionMode::DisposableRunner,
                    title: "V2 async rec".into(),
                    created_by_device: "local-mac-uds".into(),
                    caller_authority: CallerAuthority::LocalMacUds,
                    idempotency_key: Some("r15-v2-async-sess".into()),
                    now_ms,
                })
                .unwrap();
            let (_, apr2) = g
                .create_proposal_with_approval_and_hostname(
                    &CreateProposalAndApprovalParams {
                        session_id: s2.session_id.clone(),
                        turn_id: None,
                        origin: ProposalOrigin::DeterministicWizard,
                        proposal_kind: ProposalKind::ConfigChange,
                        operation: "onboarding.open_config_pr".into(),
                        target: "org/v2-async-rec@main".into(),
                        base_sha: Some(sha_v2.into()),
                        diff_text: Some("diff".into()),
                        canonical_payload: v2_clean_json,
                        validation_evidence_sha256: None,
                        registry_revision: None,
                        policy_revision: None,
                        summary: "V2 async rec".into(),
                        authorized_principal: "device:local-mac-uds".into(),
                        required_authority: RequiredAuthority::LocalUds,
                        now_ms,
                    },
                    Some("github.com"),
                )
                .unwrap();
            let _ = g
                .claim_approval_for_execution_live_with_hostname(
                    &ClaimApprovalParams {
                        session_id: s2.session_id,
                        approval_id: apr2.approval_id.clone(),
                        decision_idemp_key: "r15-claim-v2".into(),
                        caller_device_id: "local-mac-uds".into(),
                        caller_principal: "device:local-mac-uds".into(),
                        caller_authority: CallerAuthority::LocalMacUds,
                        request: ApprovalDecisionRequest {
                            decision: ApprovalDecision::Approve,
                            expected_nonce: apr2.nonce.clone(),
                            expected_diff_sha256: apr2.diff_sha256.clone(),
                            expected_base_sha: apr2.base_sha.clone(),
                            expected_validation_evidence_sha256: None,
                            expected_registry_revision: None,
                            expected_policy_revision: None,
                            writer_revision: 1,
                        },
                        now_ms: 0,
                    },
                    None,
                )
                .unwrap();
            let legacy_stored = g
                .get_proposal_canonical_payload(&apr1.proposal_id)
                .unwrap()
                .unwrap();
            (apr1, legacy_stored, apr2)
        };

        // First verify (c): live execution of legacy_apr ignores `"github_hostname": "evil.example.test"`
        let legacy_insp_host = Arc::new(Mutex::new(None));
        let legacy_opener_host = Arc::new(Mutex::new(None));
        let legacy_v1_state = UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&async_ledger),
            projects: Arc::new(StaticProjectsProvider::new(ProjectsConfig {
                version: 1,
                projects: vec![],
            })),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(async_state_dir.clone())
        .with_onboarding_inspector(Arc::new(SpyInspector {
            pinned_host: Arc::clone(&legacy_insp_host),
            called_on_pinned: Arc::new(AtomicBool::new(false)),
            is_pinned_instance: false,
        }))
        .with_onboarding_pr_opener(Arc::new(SpyOpener {
            pinned_host: Arc::clone(&legacy_opener_host),
            called_on_pinned: Arc::new(AtomicBool::new(false)),
            is_pinned_instance: false,
        }));
        let _ = DefaultApprovalOperationExecutor
            .execute(ApprovalExecutionContext {
                operation_id: "op-r15-legacy-exec",
                manifest: &legacy_apr,
                canonical_payload: &legacy_stored_canon,
                caller: &caller,
                state: &legacy_v1_state,
            })
            .await;
        assert_eq!(
            legacy_insp_host.lock().unwrap().as_deref(),
            None,
            "legacy approval with evil JSON github_hostname MUST NOT pin onboarding_inspector"
        );
        assert_eq!(
            legacy_opener_host.lock().unwrap().as_deref(),
            None,
            "legacy approval with evil JSON github_hostname MUST NOT pin onboarding_pr_opener"
        );

        // Now verify (d): production ASYNC startup recovery (`reconcile_interrupted_approvals().await`)
        // carries `ApprovalReconciliationContext.execution_github_hostname` for BOTH records!
        struct AsyncReconcileSpyExecutor {
            seen_hosts: Arc<Mutex<BTreeMap<String, Option<String>>>>,
            fake_gh: PathBuf,
        }
        impl ApprovalOperationExecutor for AsyncReconcileSpyExecutor {
            fn execute<'a>(
                &'a self,
                _ctx: ApprovalExecutionContext<'a>,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = ApprovalExecutionOutcome> + Send + 'a>,
            > {
                Box::pin(async {
                    ApprovalExecutionOutcome::Unsupported {
                        operation: "unused".into(),
                    }
                })
            }
            fn reconcile_uncertain<'a>(
                &'a self,
                ctx: ApprovalReconciliationContext<'a>,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = ApprovalReconciliationOutcome> + Send + 'a>,
            > {
                self.seen_hosts.lock().unwrap().insert(
                    ctx.manifest.approval_id.clone(),
                    ctx.execution_github_hostname.map(str::to_string),
                );
                let op_id = ctx.operation_id.to_string();
                let manifest = ctx.manifest.clone();
                let payload = ctx.canonical_payload.to_string();
                let sd = ctx.state_dir.map(std::path::Path::to_path_buf);
                let exec_host = ctx.execution_github_hostname.map(str::to_string);
                let gh = self.fake_gh.clone();
                Box::pin(async move {
                    DefaultApprovalOperationExecutor::reconcile_uncertain_blocking_with_gh_bin_and_host(
                        &op_id,
                        &manifest,
                        &payload,
                        sd.as_deref(),
                        Some(&gh),
                        exec_host.as_deref(),
                    )
                })
            }
        }

        let seen_hosts = Arc::new(Mutex::new(BTreeMap::new()));
        let async_ui = UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&async_ledger),
            projects: Arc::new(StaticProjectsProvider::new(ProjectsConfig {
                version: 1,
                projects: vec![],
            })),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.0/8".to_string()]).unwrap(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_approval_executor(Arc::new(AsyncReconcileSpyExecutor {
            seen_hosts: Arc::clone(&seen_hosts),
            fake_gh: fake_gh.clone(),
        }));
        // Attach `state_dir` without triggering blocking recovery before testing async recovery:
        let mut async_ui = async_ui;
        async_ui.state_dir = Some(async_state_dir.clone());
        let _report = async_ui.reconcile_interrupted_approvals().await;

        let seen = seen_hosts.lock().unwrap().clone();
        assert_eq!(
            seen.get(&legacy_apr.approval_id).cloned(),
            Some(None),
            "async startup recovery MUST pass execution_github_hostname=None for legacy approval (ignoring evil JSON)"
        );
        assert_eq!(
            seen.get(&v2_apr.approval_id).cloned(),
            Some(Some("github.com".to_string())),
            "async startup recovery MUST pass execution_github_hostname=Some(\"github.com\") for v2 approval"
        );

        let log = fs::read_to_string(&rec_log).unwrap();
        assert!(
            !log.contains("evil.example.test"),
            "startup recovery MUST NEVER target untrusted JSON github_hostname 'evil.example.test', got:\n{log}"
        );
        assert!(
            log.lines().any(|l| {
                l.starts_with("GH_HOST=github.com | ")
                    && l.contains("ARGS=api --hostname github.com ")
                    && l.contains("org/v2-async-rec")
            }),
            "async startup recovery for v2 approval MUST probe github.com with --hostname github.com and GH_HOST=github.com, got:\n{log}"
        );
    }
}
