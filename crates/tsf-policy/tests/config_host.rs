use tsf_policy::config::{ConfigError, HostConfig};

const VALID_HOST_TOML: &str = r#"
version = 1

[temporal]
profile = "factory"

[ingress]
webhook_bind = "0.0.0.0:7335"
ui_bind = "0.0.0.0:7334"
trusted_webhook_proxies = ["127.0.0.1", "192.168.1.240"]
ui_allowed_cidrs = ["127.0.0.0/8", "192.168.3.0/24", "192.168.1.0/24"]

[capacity]
total_ram_gib = 128
host_reserve_gib = 32
linux_pool_gib = 48
macos_slot_gib = 24
macos_slots = 1
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 40
run_archive_ceiling_gib = 10
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 0
reserve_pct_agy_3p = 0

[signing]
committer_name = "Michael Jones"
committer_email = "25686778+mikeacjones@users.noreply.github.com"
ssh_signing_keychain_account = "github-ssh-signing-ed25519"
codesign_cert_sha1 = "a0842f8d64a90604d6eb5ecf412c265bffca4d79"

[github.apps.mikeacjones]
app_slug = "tsf-factory"
app_id = 12345
installation_id = 67890
private_key_keychain_account = "github-app-pem-mikeacjones"
webhook_secret_keychain_account = "github-webhook-secret-mikeacjones"

[observability]
ops_repo = "mikeacjones/temporal-software-factory"
desktop_notifications = true
"#;

#[test]
fn valid_host_config_parses_all_sections() {
    let cfg = HostConfig::from_toml_str(VALID_HOST_TOML).expect("valid host.toml should parse");
    assert_eq!(cfg.version, 1);
    assert_eq!(cfg.temporal.profile, "factory");
    assert_eq!(cfg.ingress.webhook_bind, "0.0.0.0:7335");
    assert_eq!(cfg.ingress.ui_bind, "0.0.0.0:7334");
    assert_eq!(cfg.capacity.macos_slots, 1);
    assert_eq!(cfg.capacity.reserve_pct_agy_gemini, 15);
    assert!(cfg.github.apps.contains_key("mikeacjones"));
    assert_eq!(
        cfg.observability.ops_repo,
        "mikeacjones/temporal-software-factory"
    );
    assert!(cfg.observability.otlp_endpoint.is_none());
}

#[test]
fn host_config_rejects_unknown_fields() {
    let with_extra = format!("{VALID_HOST_TOML}\nunexpected_key = true\n");
    let err = HostConfig::from_toml_str(&with_extra).expect_err("unknown field must fail");
    assert!(matches!(err, ConfigError::Parse(_)));
}

#[test]
fn host_config_rejects_unsupported_version() {
    let wrong_version = VALID_HOST_TOML.replace("version = 1", "version = 2");
    let err = HostConfig::from_toml_str(&wrong_version).expect_err("version != 1 must fail");
    assert!(matches!(err, ConfigError::Validation(_)));
}

#[test]
fn host_config_rejects_macos_slots_above_virtualization_ceiling() {
    let too_many = VALID_HOST_TOML.replace("macos_slots = 1", "macos_slots = 3");
    let err = HostConfig::from_toml_str(&too_many).expect_err("macos_slots > 2 must fail");
    assert!(matches!(err, ConfigError::Validation(_)));
}

#[test]
fn host_config_rejects_ram_budget_overflow() {
    let overflow = VALID_HOST_TOML
        .replace("linux_pool_gib = 48", "linux_pool_gib = 80")
        .replace("macos_slots = 1", "macos_slots = 2");
    let err = HostConfig::from_toml_str(&overflow).expect_err("RAM overflow must fail");
    assert!(matches!(err, ConfigError::Validation(_)));
}

#[test]
fn host_config_rejects_reserve_pct_over_100() {
    let bad_pct = VALID_HOST_TOML.replace(
        "reserve_pct_agy_gemini = 15",
        "reserve_pct_agy_gemini = 101",
    );
    let err = HostConfig::from_toml_str(&bad_pct).expect_err("reserve_pct > 100 must fail");
    assert!(matches!(err, ConfigError::Validation(_)));
}

#[test]
fn host_config_rejects_invalid_codesign_sha1() {
    let bad_sha = VALID_HOST_TOML.replace(
        "a0842f8d64a90604d6eb5ecf412c265bffca4d79",
        "not-a-40-char-hex-sha1",
    );
    let err = HostConfig::from_toml_str(&bad_sha).expect_err("invalid SHA-1 must fail");
    assert!(matches!(err, ConfigError::Validation(_)));
}

#[test]
fn host_config_multi_owner_lookup_resolves_mikeacjones_and_temporal_sa_case_insensitively() {
    let multi_owner = format!(
        r#"{VALID_HOST_TOML}
[github.apps.temporal-sa]
app_slug = "tsf-factory-temporal-sa"
app_id = 54321
installation_id = 98765
private_key_keychain_account = "github-app-pem-temporal-sa"
webhook_secret_keychain_account = "github-webhook-secret-temporal-sa"
"#
    );
    let mut cfg = HostConfig::from_toml_str(&multi_owner).expect("multi-owner host.toml parses");
    cfg.observability.otlp_endpoint = Some("http://127.0.0.1:4318".into());
    cfg.validate().expect("valid otlp_endpoint passes");

    let personal = cfg
        .github
        .app_for_owner("MikeACJones")
        .expect("case-insensitive mikeacjones lookup");
    assert_eq!(personal.app_id, 12345);
    assert_eq!(personal.app_slug, "tsf-factory");

    let org = cfg
        .github
        .app_for_owner("Temporal-SA")
        .expect("case-insensitive temporal-sa lookup");
    assert_eq!(org.app_id, 54321);
    assert_eq!(org.installation_id, 98765);
    assert_eq!(org.app_slug, "tsf-factory-temporal-sa");

    assert!(cfg.github.app_for_owner("unknown-org").is_none());

    let ids = cfg.github.app_ids_by_owner();
    assert_eq!(ids.get("mikeacjones"), Some(&12345));
    assert_eq!(ids.get("temporal-sa"), Some(&54321));
}

#[test]
fn host_config_effective_git_hosts_and_ticket_trackers_preserve_legacy_github_and_support_forgejo() {
    use tsf_policy::config::{GitHostAdapterKind, TicketTrackerAdapterKind};
    use tsf_policy::identity::{GitHostId, TicketTrackerId};

    // 1. Legacy host.toml with only [github.apps.<owner>] auto-synthesizes default "github" entries.
    let legacy = HostConfig::from_toml_str(VALID_HOST_TOML).expect("legacy host.toml parses");
    assert!(legacy.git_hosts.is_empty());
    assert!(legacy.ticket_trackers.is_empty());
    let eff_hosts = legacy.effective_git_hosts();
    let eff_trackers = legacy.effective_ticket_trackers();
    assert_eq!(
        eff_hosts.get(&GitHostId::github()).map(|h| h.adapter),
        Some(GitHostAdapterKind::Github)
    );
    assert_eq!(
        eff_trackers.get(&TicketTrackerId::github()).map(|t| t.adapter),
        Some(TicketTrackerAdapterKind::Github)
    );

    // 2. Explicit [git_hosts.<id>] and [ticket_trackers.<id>] with Forgejo alongside legacy [github.apps.*].
    let with_forgejo = format!(
        r#"{VALID_HOST_TOML}
[git_hosts.forgejo_local]
adapter = "forgejo"
base_url = "https://forgejo.local"
credential_account = "tsf-forgejo-factory-token"

[ticket_trackers.forgejo_local]
adapter = "forgejo"
base_url = "https://forgejo.local"
credential_account = "tsf-forgejo-factory-token"
"#
    );
    let parsed = HostConfig::from_toml_str(&with_forgejo).expect("forgejo host.toml parses");
    let hosts = parsed.effective_git_hosts();
    let trackers = parsed.effective_ticket_trackers();
    assert!(hosts.contains_key(&GitHostId::github()));
    assert_eq!(
        hosts
            .get(&GitHostId::new("forgejo_local").unwrap())
            .map(|h| (h.adapter, h.base_url.as_deref(), h.credential_account.as_deref())),
        Some((
            GitHostAdapterKind::Forgejo,
            Some("https://forgejo.local"),
            Some("tsf-forgejo-factory-token")
        ))
    );
    assert!(trackers.contains_key(&TicketTrackerId::github()));
    assert_eq!(
        trackers
            .get(&TicketTrackerId::new("forgejo_local").unwrap())
            .map(|t| (t.adapter, t.base_url.as_deref())),
        Some((TicketTrackerAdapterKind::Forgejo, Some("https://forgejo.local")))
    );

    // 3. Forgejo without base_url or with invalid key/URL must fail validation.
    let missing_url = format!(
        r#"{VALID_HOST_TOML}
[git_hosts.forgejo_local]
adapter = "forgejo"
"#
    );
    assert!(matches!(
        HostConfig::from_toml_str(&missing_url),
        Err(ConfigError::Validation(_))
    ));

    let bad_url = format!(
        r#"{VALID_HOST_TOML}
[ticket_trackers.forgejo_local]
adapter = "forgejo"
base_url = "ftp://forgejo.local"
"#
    );
    assert!(matches!(
        HostConfig::from_toml_str(&bad_url),
        Err(ConfigError::Validation(_))
    ));
}

#[test]
fn host_config_capacity_groups_and_runner_platforms_parse_validate_and_synthesize_defaults() {
    use tsf_policy::config::{RunnerAdapterKind, RunnerArch, RunnerOs};
    use tsf_policy::execution_plan::RunnerIsolationProfile;

    // 1. Legacy host.toml without [[capacity_groups]] or [[runner_platforms]] synthesizes defaults.
    let legacy = HostConfig::from_toml_str(VALID_HOST_TOML).expect("legacy host.toml parses");
    assert!(legacy.capacity_groups.is_empty());
    assert!(legacy.runner_platforms.is_empty());
    let eff_groups = legacy.effective_capacity_groups();
    assert_eq!(eff_groups.len(), 2);
    assert_eq!(eff_groups[0].id, "studio-linux");
    assert_eq!(eff_groups[0].memory_mib, 48 * 1024);
    assert_eq!(eff_groups[0].max_concurrent_runs, 6);
    assert_eq!(eff_groups[1].id, "studio-macos");
    assert_eq!(eff_groups[1].memory_mib, 24 * 1024);
    assert_eq!(eff_groups[1].max_concurrent_runs, 1);

    let eff_platforms = legacy.effective_runner_platforms();
    assert_eq!(eff_platforms.len(), 2);
    assert_eq!(eff_platforms[0].id.as_str(), "studio-linux-base");
    assert_eq!(eff_platforms[0].adapter, RunnerAdapterKind::Docker);
    assert_eq!(eff_platforms[1].id.as_str(), "studio-macos-xcode");
    assert_eq!(eff_platforms[1].adapter, RunnerAdapterKind::TartMacos);

    // 2. Full Spec §3.1 host.toml with 3 capacity groups & 4 runner platforms parses cleanly.
    let spec_3_1 = format!(
        r#"{VALID_HOST_TOML}
[[capacity_groups]]
id = "studio-linux"
memory_mib = 49152
max_concurrent_runs = 6

[[capacity_groups]]
id = "studio-linux-vm"
memory_mib = 12288
max_concurrent_runs = 3

[[capacity_groups]]
id = "studio-macos"
memory_mib = 49152
max_concurrent_runs = 2

[[runner_platforms]]
id = "studio-linux-base"
adapter = "docker"
runtime = "orbstack"
image = "tsf-linux-runner@sha256:1111111111111111111111111111111111111111111111111111111111111111"
capacity_group = "studio-linux"
os = "linux"
arch = "arm64"
isolation = "container_egress_guarded"
capabilities = ["linux", "arm64", "rust", "zig", "python3"]

[[runner_platforms]]
id = "studio-linux-web"
adapter = "docker"
runtime = "orbstack"
image = "tsf-linux-web-runner@sha256:2222222222222222222222222222222222222222222222222222222222222222"
capacity_group = "studio-linux"
os = "linux"
arch = "arm64"
isolation = "container_egress_guarded"
capabilities = ["linux", "arm64", "rust", "zig", "python3", "node22", "playwright-chromium"]

[[runner_platforms]]
id = "studio-linux-container-vm"
adapter = "tart_linux"
base_image = "tsf-linux-docker-arm64@sha256:3333333333333333333333333333333333333333333333333333333333333333"
capacity_group = "studio-linux-vm"
os = "linux"
arch = "arm64"
isolation = "disposable_vm_softnet"
capabilities = ["linux", "arm64", "docker-build", "docker-run", "container-verify"]

[[runner_platforms]]
id = "studio-macos-xcode"
adapter = "tart_macos"
base_image = "tsf-macos-xcode-27.2"
capacity_group = "studio-macos"
os = "macos"
arch = "arm64"
isolation = "disposable_vm_softnet"
capabilities = ["macos", "arm64", "xcode", "ios-simulator"]
"#
    );
    let parsed = HostConfig::from_toml_str(&spec_3_1).expect("Spec §3.1 host.toml parses");
    assert_eq!(parsed.effective_capacity_groups().len(), 3);
    assert_eq!(parsed.effective_runner_platforms().len(), 4);
    assert_eq!(parsed.runner_platforms[1].os, RunnerOs::Linux);
    assert_eq!(parsed.runner_platforms[1].arch, RunnerArch::Arm64);
    assert!(!parsed.runner_platforms[0].allow_mutable_tag);
    assert_eq!(
        parsed.runner_platforms[2].isolation,
        RunnerIsolationProfile::DisposableVmSoftnet
    );

    // 3. Apple 2-VM EULA hard cap enforced for tart_macos group (while tart_linux allowed > 2 above!).
    let bad_macos_cap = spec_3_1.replace(
        "id = \"studio-macos\"\nmemory_mib = 49152\nmax_concurrent_runs = 2",
        "id = \"studio-macos\"\nmemory_mib = 49152\nmax_concurrent_runs = 3",
    );
    assert!(matches!(
        HostConfig::from_toml_str(&bad_macos_cap),
        Err(ConfigError::Validation(_))
    ));

    // 4. Unknown capacity_group, duplicate IDs, missing image/base_image, mutable tags without
    //    allow_mutable_tag, short/uppercase digests, and memory_mib overflow fail closed.
    let unknown_group = spec_3_1.replace(
        "capacity_group = \"studio-linux-vm\"",
        "capacity_group = \"missing-group\"",
    );
    assert!(matches!(
        HostConfig::from_toml_str(&unknown_group),
        Err(ConfigError::Validation(_))
    ));

    let missing_docker_image = spec_3_1.replace(
        "image = \"tsf-linux-runner@sha256:1111111111111111111111111111111111111111111111111111111111111111\"\n",
        "",
    );
    assert!(matches!(
        HostConfig::from_toml_str(&missing_docker_image),
        Err(ConfigError::Validation(_))
    ));

    let mutable_tag_rejected = spec_3_1.replace(
        "image = \"tsf-linux-runner@sha256:1111111111111111111111111111111111111111111111111111111111111111\"",
        "image = \"tsf-linux-runner:latest\"",
    );
    assert!(matches!(
        HostConfig::from_toml_str(&mutable_tag_rejected),
        Err(ConfigError::Validation(_))
    ));

    let short_digest_rejected = spec_3_1.replace(
        "image = \"tsf-linux-runner@sha256:1111111111111111111111111111111111111111111111111111111111111111\"",
        "image = \"tsf-linux-runner@sha256:1111\"",
    );
    assert!(matches!(
        HostConfig::from_toml_str(&short_digest_rejected),
        Err(ConfigError::Validation(_))
    ));

    let mutable_tag_allowed = spec_3_1.replace(
        "image = \"tsf-linux-runner@sha256:1111111111111111111111111111111111111111111111111111111111111111\"",
        "image = \"tsf-linux-runner:local\"\nallow_mutable_tag = true",
    );
    let parsed_mutable =
        HostConfig::from_toml_str(&mutable_tag_allowed).expect("explicit allow_mutable_tag parses");
    assert!(parsed_mutable.runner_platforms[0].allow_mutable_tag);

    let missing_tart_base =
        spec_3_1.replace("\nbase_image = \"tsf-macos-xcode-27.2\"\n", "\n");
    assert!(matches!(
        HostConfig::from_toml_str(&missing_tart_base),
        Err(ConfigError::Validation(_))
    ));

    let overflow_group_ram = spec_3_1.replace("memory_mib = 12288", "memory_mib = 100000");
    assert!(matches!(
        HostConfig::from_toml_str(&overflow_group_ram),
        Err(ConfigError::Validation(_))
    ));
}

#[test]
fn host_config_rejects_same_provider_id_with_conflicting_base_url_or_adapter() {
    let diff_urls = format!(
        r#"{VALID_HOST_TOML}
[git_hosts.shared_id]
adapter = "forgejo"
base_url = "https://git-a.example.test"

[ticket_trackers.shared_id]
adapter = "forgejo"
base_url = "https://git-b.example.test"
"#
    );
    assert!(matches!(
        HostConfig::from_toml_str(&diff_urls),
        Err(ConfigError::Validation(_))
    ));

    let diff_adapters = format!(
        r#"{VALID_HOST_TOML}
[git_hosts.mixed_id]
adapter = "github"

[ticket_trackers.mixed_id]
adapter = "forgejo"
base_url = "https://forgejo.example.test"
"#
    );
    assert!(matches!(
        HostConfig::from_toml_str(&diff_adapters),
        Err(ConfigError::Validation(_))
    ));
}

