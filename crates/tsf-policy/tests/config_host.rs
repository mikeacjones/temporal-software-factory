use tsf_policy::config::{ConfigError, HostConfig};

const VALID_HOST_TOML: &str = r#"
version = 1

[temporal]
profile = "factory"

[ingress]
webhook_bind = "0.0.0.0:7335"
ui_bind = "0.0.0.0:7334"
trusted_webhook_proxies = ["127.0.0.1", "192.168.101.240"]
ui_allowed_cidrs = ["127.0.0.0/8", "192.168.3.0/24", "192.168.101.0/24"]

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

