use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::ConfigError;
use crate::execution_plan::{
    CapacityGroupId, PlatformId, RunnerArch, RunnerCapability, RunnerIsolationProfile, RunnerOs,
};
use crate::identity::{DEFAULT_GIT_HOST_ID, DEFAULT_TICKET_TRACKER_ID, GitHostId, TicketTrackerId};
use crate::skills::LspPluginsConfig;

/// Host-wide hard ceiling for any single Run timeout (minutes) (ADR-0008, ADR-0011, Fix #74).
/// Paired with Fix #73's `+180s` `StartToClose` headroom so 60-minute runs finish graceful
/// deadline archival cleanly before Temporal fires `StartToClose`.
pub const HOST_MAX_TIMEOUT_MINUTES: u32 = 60;

/// Apple Virtualization.framework hard ceiling on concurrent macOS VMs (ADR-0005).
pub const MAX_MACOS_SLOTS: u32 = 2;

/// Machine-level daemon settings stored at `~/Library/Application Support/tsf/host.toml`.
///
/// Never editable by agents inside Runners (ADR-0011).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostConfig {
    pub version: u32,
    pub temporal: TemporalHostConfig,
    pub ingress: IngressHostConfig,
    pub capacity: CapacityHostConfig,
    pub signing: SigningHostConfig,
    pub github: GitHubHostConfig,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub git_hosts: BTreeMap<String, GitHostConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub ticket_trackers: BTreeMap<String, TicketTrackerConfig>,
    /// Host-owned capacity groups sharing the unified 128 GiB memory ceiling (Spec §3.1, ADR-0021).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capacity_groups: Vec<CapacityGroupConfig>,
    /// Host-owned Runner Execution platform registry (Spec §3.1, ADR-0021).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub runner_platforms: Vec<RunnerPlatformConfig>,
    pub observability: ObservabilityHostConfig,
    /// Host-owned allowlist of `lspServers`-only Claude plugins permitted inside
    /// non-cold Runners (Spec §4.5, ADR-0018). Exclusively sourced from `host.toml`
    /// so untrusted repository `.tsf.toml` files cannot authorize host plugins.
    #[serde(default)]
    pub lsp_plugins: Option<LspPluginsConfig>,
    /// Optional path to a host-owned, git-tracked factory config directory containing
    /// `repos/<git_host>/<owner>/<repo>/tsf.toml` and `skills/<id>/**` overlays (taking
    /// precedence over in-repo `.tsf.toml` / `.tsf/skills/` so target repos stay clean).
    /// Defaults to `<state_dir>/config`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_configs_dir: Option<String>,
}

/// Supported Git host adapter implementations configured under `[git_hosts.<id>]` (Spec §2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GitHostAdapterKind {
    Github,
    Forgejo,
}

impl GitHostAdapterKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Forgejo => "forgejo",
        }
    }
}

/// Host-owned Git host binding under `[git_hosts.<id>]` in `host.toml` (Spec §2.3, ADR-0020).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitHostConfig {
    pub adapter: GitHostAdapterKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_account: Option<String>,
}

/// Supported Ticket tracker adapter implementations configured under `[ticket_trackers.<id>]` (Spec §2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketTrackerAdapterKind {
    Github,
    Forgejo,
}

impl TicketTrackerAdapterKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Forgejo => "forgejo",
        }
    }
}

/// Host-owned Ticket tracker binding under `[ticket_trackers.<id>]` in `host.toml` (Spec §2.3, ADR-0020).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TicketTrackerConfig {
    pub adapter: TicketTrackerAdapterKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_account: Option<String>,
}

/// Default OrbStack Linux Runner image synthesized when `[[runner_platforms]]` is omitted
/// from a legacy Phase 1–3 `host.toml`.
pub const DEFAULT_LEGACY_LINUX_PLATFORM_IMAGE: &str = "tsf-linux-runner:spike";

/// Host-owned resource capacity group configured under `[[capacity_groups]]` in `host.toml`
/// (Spec §3.1, ADR-0021).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityGroupConfig {
    pub id: String,
    pub memory_mib: u32,
    pub max_concurrent_runs: u32,
}

/// Supported Runner Execution platform adapter kinds configured under `[[runner_platforms]]`
/// (Spec §3.1, ADR-0021).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunnerAdapterKind {
    Docker,
    TartMacos,
    TartLinux,
}

impl RunnerAdapterKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::TartMacos => "tart_macos",
            Self::TartLinux => "tart_linux",
        }
    }
}

/// Host-owned Execution platform entry configured under `[[runner_platforms]]` in `host.toml`
/// (Spec §3.1, ADR-0021). Repositories never specify arbitrary container/VM image names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunnerPlatformConfig {
    pub id: PlatformId,
    pub adapter: RunnerAdapterKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Explicit opt-in allowing mutable container tags (e.g. `tsf-linux-runner:local`) instead of
    /// `@sha256:<64 lowercase hex>` digest-pinned image references. Defaults to `false` (fail closed).
    #[serde(default)]
    pub allow_mutable_tag: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_image: Option<String>,
    pub capacity_group: String,
    pub os: RunnerOs,
    pub arch: RunnerArch,
    pub isolation: RunnerIsolationProfile,
    #[serde(default)]
    pub capabilities: BTreeSet<String>,
}

/// Return `true` when `image` is a digest-pinned OCI/Docker image reference
/// (`<non-empty-repo>@sha256:<64 lowercase hex>`).
pub fn is_digest_pinned_docker_image(image: &str) -> bool {
    let trimmed = image.trim();
    let Some((repo, digest)) = trimmed.split_once("@sha256:") else {
        return false;
    };
    !repo.trim().is_empty()
        && digest.len() == 64
        && digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemporalHostConfig {
    pub profile: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressHostConfig {
    pub webhook_bind: String,
    pub ui_bind: String,
    pub trusted_webhook_proxies: Vec<String>,
    pub ui_allowed_cidrs: Vec<String>,
    /// Parameterized host LAN IPv4/IPv6 address (persisted by B4 `host.configure_ingress_network`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_ip: Option<String>,
    /// Parameterized external GitHub webhook URL (e.g. `https://hooks.example.org/webhooks/github`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_url: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapacityHostConfig {
    pub total_ram_gib: u32,
    pub host_reserve_gib: u32,
    pub linux_pool_gib: u32,
    pub macos_slot_gib: u32,
    pub macos_slots: u32,
    pub tart_base_image: String,
    pub runner_cache_ceiling_gib: u32,
    pub run_archive_ceiling_gib: u32,
    pub free_ssd_floor_gib: u32,
    pub max_concurrent_agy: u32,
    pub max_concurrent_claude: u32,
    #[serde(default = "default_max_concurrent_codex_host")]
    pub max_concurrent_codex: u32,
    pub reserve_pct_agy_gemini: u8,
    pub reserve_pct_claude_max: u8,
    pub reserve_pct_agy_3p: u8,
    #[serde(default)]
    pub reserve_pct_codex_chatgpt: u8,
}

const fn default_max_concurrent_codex_host() -> u32 {
    2
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningHostConfig {
    pub committer_name: String,
    pub committer_email: String,
    pub ssh_signing_keychain_account: String,
    pub codesign_cert_sha1: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitHubHostConfig {
    #[serde(default)]
    pub apps: BTreeMap<String, GitHubAppConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitHubAppConfig {
    pub app_slug: String,
    pub app_id: u64,
    pub installation_id: u64,
    pub private_key_keychain_account: String,
    pub webhook_secret_keychain_account: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservabilityHostConfig {
    pub ops_repo: String,
    pub desktop_notifications: bool,
    #[serde(default)]
    pub otlp_endpoint: Option<String>,
}

impl HostConfig {
    /// Parse and validate `host.toml` content.
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(input)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate all semantic invariants of `HostConfig`.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.version != 1 {
            return Err(ConfigError::validation(format!(
                "unsupported host.toml version {}; expected 1",
                self.version
            )));
        }
        if self.temporal.profile.trim().is_empty() {
            return Err(ConfigError::validation(
                "temporal.profile must not be empty",
            ));
        }
        if self.ingress.webhook_bind.trim().is_empty() {
            return Err(ConfigError::validation(
                "ingress.webhook_bind must not be empty",
            ));
        }
        if self.ingress.ui_bind.trim().is_empty() {
            return Err(ConfigError::validation("ingress.ui_bind must not be empty"));
        }
        if self.ingress.trusted_webhook_proxies.is_empty() {
            return Err(ConfigError::validation(
                "ingress.trusted_webhook_proxies must contain at least one proxy IP",
            ));
        }
        if self.ingress.ui_allowed_cidrs.is_empty() {
            return Err(ConfigError::validation(
                "ingress.ui_allowed_cidrs must contain at least one CIDR",
            ));
        }
        if let Some(ref lan_ip) = self.ingress.lan_ip {
            let trimmed = lan_ip.trim();
            if trimmed.is_empty() || trimmed.parse::<std::net::IpAddr>().is_err() {
                return Err(ConfigError::validation(format!(
                    "ingress.lan_ip '{lan_ip}' must be a valid IPv4 or IPv6 address"
                )));
            }
        }
        if let Some(ref webhook_url) = self.ingress.webhook_url {
            let trimmed = webhook_url.trim();
            if trimmed.is_empty()
                || !(trimmed.starts_with("https://") || trimmed.starts_with("http://"))
            {
                return Err(ConfigError::validation(format!(
                    "ingress.webhook_url '{webhook_url}' must start with 'https://' or 'http://'"
                )));
            }
        }

        self.capacity.validate()?;
        self.signing.validate()?;
        self.github.validate()?;
        validate_git_hosts(&self.git_hosts)?;
        validate_ticket_trackers(&self.ticket_trackers)?;
        validate_provider_id_equivalence(&self.git_hosts, &self.ticket_trackers)?;
        validate_capacity_groups_and_platforms(
            &self.capacity,
            &self.capacity_groups,
            &self.runner_platforms,
            &self.effective_capacity_groups(),
        )?;
        self.observability.validate()?;
        if let Some(lsp) = &self.lsp_plugins {
            lsp.validate().map_err(ConfigError::validation)?;
        }
        if let Some(dir) = &self.repo_configs_dir
            && dir.trim().is_empty()
        {
            return Err(ConfigError::validation(
                "repo_configs_dir must not be empty when set",
            ));
        }
        Ok(())
    }

    /// Return effective Git host bindings, auto-synthesizing the default `"github"` binding
    /// whenever `[git_hosts]` is omitted or `[github.apps.<owner>]` entries exist without an
    /// explicit `[git_hosts.github]` block (100% backward-compatible with Phase 1–3 `host.toml`).
    pub fn effective_git_hosts(&self) -> BTreeMap<GitHostId, GitHostConfig> {
        let mut out = BTreeMap::new();
        for (id, cfg) in &self.git_hosts {
            if let Ok(parsed_id) = GitHostId::new(id.clone()) {
                out.insert(parsed_id, cfg.clone());
            }
        }
        let default_id = GitHostId::github();
        if (self.git_hosts.is_empty() || !self.github.apps.is_empty())
            && !out.contains_key(&default_id)
        {
            out.insert(
                default_id,
                GitHostConfig {
                    adapter: GitHostAdapterKind::Github,
                    base_url: None,
                    credential_account: None,
                },
            );
        }
        out
    }

    /// Return effective Ticket tracker bindings, auto-synthesizing the default `"github"` binding
    /// whenever `[ticket_trackers]` is omitted or `[github.apps.<owner>]` entries exist without an
    /// explicit `[ticket_trackers.github]` block (100% backward-compatible with Phase 1–3 `host.toml`).
    pub fn effective_ticket_trackers(&self) -> BTreeMap<TicketTrackerId, TicketTrackerConfig> {
        let mut out = BTreeMap::new();
        for (id, cfg) in &self.ticket_trackers {
            if let Ok(parsed_id) = TicketTrackerId::new(id.clone()) {
                out.insert(parsed_id, cfg.clone());
            }
        }
        let default_id = TicketTrackerId::github();
        if (self.ticket_trackers.is_empty() || !self.github.apps.is_empty())
            && !out.contains_key(&default_id)
        {
            out.insert(
                default_id,
                TicketTrackerConfig {
                    adapter: TicketTrackerAdapterKind::Github,
                    base_url: None,
                    credential_account: None,
                },
            );
        }
        out
    }

    /// Return effective host capacity groups, synthesizing backward-compatible default
    /// `"studio-linux"` and `"studio-macos"` groups when `[[capacity_groups]]` is omitted
    /// from a legacy Phase 1–3 `host.toml` (Spec §3.1, ADR-0021).
    pub fn effective_capacity_groups(&self) -> Vec<CapacityGroupConfig> {
        if !self.capacity_groups.is_empty() {
            return self.capacity_groups.clone();
        }
        let mut groups = vec![CapacityGroupConfig {
            id: "studio-linux".to_string(),
            memory_mib: self.capacity.linux_pool_gib.saturating_mul(1024),
            max_concurrent_runs: (self.capacity.linux_pool_gib / 8).max(1),
        }];
        if self.capacity.macos_slots > 0 {
            groups.push(CapacityGroupConfig {
                id: "studio-macos".to_string(),
                memory_mib: self
                    .capacity
                    .macos_slot_gib
                    .saturating_mul(self.capacity.macos_slots)
                    .saturating_mul(1024),
                max_concurrent_runs: self.capacity.macos_slots.min(MAX_MACOS_SLOTS),
            });
        }
        groups
    }

    /// Default host-owned Runner Execution platforms synthesized when neither `host.toml` nor
    /// explicit `[[runner_platforms]]` entries exist yet (Spec §3.1, §5, ADR-0021).
    pub fn default_runner_platforms(tart_base_image: Option<&str>) -> Vec<RunnerPlatformConfig> {
        let mut platforms = vec![RunnerPlatformConfig {
            id: PlatformId("studio-linux-base".to_string()),
            adapter: RunnerAdapterKind::Docker,
            runtime: Some("orbstack".to_string()),
            image: Some(DEFAULT_LEGACY_LINUX_PLATFORM_IMAGE.to_string()),
            allow_mutable_tag: true,
            base_image: None,
            capacity_group: "studio-linux".to_string(),
            os: RunnerOs::Linux,
            arch: RunnerArch::Arm64,
            isolation: RunnerIsolationProfile::ContainerEgressGuarded,
            capabilities: BTreeSet::from([
                "arm64".to_string(),
                "linux".to_string(),
                "python3".to_string(),
                "rust".to_string(),
                "zig".to_string(),
            ]),
        }];
        if let Some(base_img) = tart_base_image {
            platforms.push(RunnerPlatformConfig {
                id: PlatformId("studio-macos-xcode".to_string()),
                adapter: RunnerAdapterKind::TartMacos,
                runtime: None,
                image: None,
                allow_mutable_tag: false,
                base_image: Some(base_img.to_string()),
                capacity_group: "studio-macos".to_string(),
                os: RunnerOs::Macos,
                arch: RunnerArch::Arm64,
                isolation: RunnerIsolationProfile::DisposableVmSoftnet,
                capabilities: BTreeSet::from([
                    "arm64".to_string(),
                    "ios-simulator".to_string(),
                    "macos".to_string(),
                    "xcode".to_string(),
                ]),
            });
        }
        platforms
    }

    /// Return effective host-owned Runner Execution platforms, synthesizing backward-compatible
    /// `"studio-linux-base"` and `"studio-macos-xcode"` entries when `[[runner_platforms]]` is
    /// omitted from a legacy Phase 1–3 `host.toml` (Spec §3.1, ADR-0021).
    pub fn effective_runner_platforms(&self) -> Vec<RunnerPlatformConfig> {
        if !self.runner_platforms.is_empty() {
            return self.runner_platforms.clone();
        }
        Self::default_runner_platforms(
            (self.capacity.macos_slots > 0).then_some(self.capacity.tart_base_image.as_str()),
        )
    }
}

fn validate_capacity_groups_and_platforms(
    capacity: &CapacityHostConfig,
    capacity_groups: &[CapacityGroupConfig],
    runner_platforms: &[RunnerPlatformConfig],
    effective_groups: &[CapacityGroupConfig],
) -> Result<(), ConfigError> {
    let usable_ram_mib = capacity
        .total_ram_gib
        .saturating_sub(capacity.host_reserve_gib)
        .saturating_mul(1024);

    let mut seen_groups: BTreeMap<&str, &CapacityGroupConfig> = BTreeMap::new();
    for group in capacity_groups {
        CapacityGroupId::new(group.id.as_str()).map_err(|e| {
            ConfigError::validation(format!("invalid capacity_groups id '{}': {e}", group.id))
        })?;
        if seen_groups.insert(group.id.as_str(), group).is_some() {
            return Err(ConfigError::validation(format!(
                "duplicate [[capacity_groups]] id '{}'",
                group.id
            )));
        }
        if group.memory_mib == 0 {
            return Err(ConfigError::validation(format!(
                "capacity_groups '{}' memory_mib must be > 0",
                group.id
            )));
        }
        if group.memory_mib > usable_ram_mib {
            return Err(ConfigError::validation(format!(
                "capacity_groups '{}' memory_mib={} exceeds usable host RAM ceiling {} MiB ((total_ram_gib={} - host_reserve_gib={}) * 1024)",
                group.id,
                group.memory_mib,
                usable_ram_mib,
                capacity.total_ram_gib,
                capacity.host_reserve_gib
            )));
        }
        if group.max_concurrent_runs == 0 {
            return Err(ConfigError::validation(format!(
                "capacity_groups '{}' max_concurrent_runs must be >= 1",
                group.id
            )));
        }
    }

    let known_groups: BTreeMap<&str, &CapacityGroupConfig> = if capacity_groups.is_empty() {
        effective_groups
            .iter()
            .map(|g| (g.id.as_str(), g))
            .collect()
    } else {
        seen_groups
    };

    let mut seen_platforms = BTreeSet::new();
    for platform in runner_platforms {
        platform.id.validate().map_err(|e| {
            ConfigError::validation(format!(
                "invalid [[runner_platforms]] id '{}': {e}",
                platform.id
            ))
        })?;
        if !seen_platforms.insert(platform.id.as_str()) {
            return Err(ConfigError::validation(format!(
                "duplicate [[runner_platforms]] id '{}'",
                platform.id
            )));
        }

        let Some(group) = known_groups.get(platform.capacity_group.as_str()) else {
            return Err(ConfigError::validation(format!(
                "runner_platforms '{}' references unknown capacity_group '{}'",
                platform.id, platform.capacity_group
            )));
        };

        match platform.adapter {
            RunnerAdapterKind::Docker => {
                let image = platform.image.as_deref().map(str::trim).unwrap_or("");
                if image.is_empty() {
                    return Err(ConfigError::validation(format!(
                        "runner_platforms '{}' with adapter = \"docker\" requires a non-empty image",
                        platform.id
                    )));
                }
                if !platform.allow_mutable_tag && !is_digest_pinned_docker_image(image) {
                    return Err(ConfigError::validation(format!(
                        "runner_platforms '{}' image '{}' must be digest-pinned ('<repo>@sha256:<64 lowercase hex>') unless allow_mutable_tag = true",
                        platform.id, image
                    )));
                }
            }
            RunnerAdapterKind::TartMacos => {
                if platform
                    .base_image
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
                {
                    return Err(ConfigError::validation(format!(
                        "runner_platforms '{}' with adapter = \"tart_macos\" requires a non-empty base_image",
                        platform.id
                    )));
                }
                if group.max_concurrent_runs > MAX_MACOS_SLOTS {
                    return Err(ConfigError::validation(format!(
                        "runner_platforms '{}' (tart_macos) capacity_group '{}' max_concurrent_runs={} exceeds Apple macOS guest EULA hard ceiling {}",
                        platform.id, group.id, group.max_concurrent_runs, MAX_MACOS_SLOTS
                    )));
                }
            }
            RunnerAdapterKind::TartLinux => {
                if platform.os != RunnerOs::Linux {
                    return Err(ConfigError::validation(format!(
                        "runner_platforms '{}' with adapter = \"tart_linux\" requires os = \"linux\" (got \"{}\")",
                        platform.id,
                        platform.os.as_str()
                    )));
                }
                if platform.arch != RunnerArch::Arm64 {
                    return Err(ConfigError::validation(format!(
                        "runner_platforms '{}' with adapter = \"tart_linux\" requires arch = \"arm64\" per Spec §3.4 (got \"{}\")",
                        platform.id,
                        platform.arch.as_str()
                    )));
                }
                let base_image = platform.base_image.as_deref().map(str::trim).unwrap_or("");
                if base_image.is_empty() {
                    return Err(ConfigError::validation(format!(
                        "runner_platforms '{}' with adapter = \"tart_linux\" requires a non-empty base_image",
                        platform.id
                    )));
                }
                // Spec §3.4 unconditionally requires a digest-pinned ARM64 Linux base VM image
                // (`<vm>@sha256:<64 lowercase hex>`); `allow_mutable_tag` applies to Docker tags only.
                if !is_digest_pinned_docker_image(base_image) {
                    return Err(ConfigError::validation(format!(
                        "runner_platforms '{}' (tart_linux) base_image '{}' must be digest-pinned ('<vm>@sha256:<64 lowercase hex>') per Spec §3.4",
                        platform.id, base_image
                    )));
                }
            }
        }

        for cap in &platform.capabilities {
            RunnerCapability::new(cap.as_str()).map_err(|e| {
                ConfigError::validation(format!(
                    "runner_platforms '{}' has invalid capability '{cap}': {e}",
                    platform.id
                ))
            })?;
        }
    }

    Ok(())
}

fn validate_provider_url(section: &str, id: &str, url: &str) -> Result<(), ConfigError> {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed != url
        || !(trimmed.starts_with("https://") || trimmed.starts_with("http://"))
    {
        return Err(ConfigError::validation(format!(
            "{section}.{id}.base_url '{url}' must be a non-empty http:// or https:// URL without surrounding whitespace"
        )));
    }
    Ok(())
}

fn validate_git_hosts(hosts: &BTreeMap<String, GitHostConfig>) -> Result<(), ConfigError> {
    for (id, cfg) in hosts {
        GitHostId::new(id.clone()).map_err(|e| {
            ConfigError::validation(format!("invalid git_hosts key '{id}': {e}"))
        })?;
        if let Some(url) = &cfg.base_url {
            validate_provider_url("git_hosts", id, url)?;
        } else if cfg.adapter == GitHostAdapterKind::Forgejo {
            return Err(ConfigError::validation(format!(
                "git_hosts.{id} with adapter 'forgejo' requires a non-empty base_url"
            )));
        }
        if let Some(acct) = &cfg.credential_account
            && acct.trim().is_empty()
        {
            return Err(ConfigError::validation(format!(
                "git_hosts.{id}.credential_account must not be empty when specified"
            )));
        }
        if id == DEFAULT_GIT_HOST_ID && cfg.adapter != GitHostAdapterKind::Github {
            return Err(ConfigError::validation(
                "git_hosts.github must use adapter = \"github\"",
            ));
        }
    }
    Ok(())
}

fn validate_ticket_trackers(
    trackers: &BTreeMap<String, TicketTrackerConfig>,
) -> Result<(), ConfigError> {
    for (id, cfg) in trackers {
        TicketTrackerId::new(id.clone()).map_err(|e| {
            ConfigError::validation(format!("invalid ticket_trackers key '{id}': {e}"))
        })?;
        if let Some(url) = &cfg.base_url {
            validate_provider_url("ticket_trackers", id, url)?;
        } else if cfg.adapter == TicketTrackerAdapterKind::Forgejo {
            return Err(ConfigError::validation(format!(
                "ticket_trackers.{id} with adapter 'forgejo' requires a non-empty base_url"
            )));
        }
        if let Some(acct) = &cfg.credential_account
            && acct.trim().is_empty()
        {
            return Err(ConfigError::validation(format!(
                "ticket_trackers.{id}.credential_account must not be empty when specified"
            )));
        }
        if id == DEFAULT_TICKET_TRACKER_ID && cfg.adapter != TicketTrackerAdapterKind::Github {
            return Err(ConfigError::validation(
                "ticket_trackers.github must use adapter = \"github\"",
            ));
        }
    }
    Ok(())
}

fn validate_provider_id_equivalence(
    git_hosts: &BTreeMap<String, GitHostConfig>,
    ticket_trackers: &BTreeMap<String, TicketTrackerConfig>,
) -> Result<(), ConfigError> {
    for (id, gh_cfg) in git_hosts {
        let Some(tt_cfg) = ticket_trackers.get(id) else {
            continue;
        };
        let adapters_match = matches!(
            (gh_cfg.adapter, tt_cfg.adapter),
            (GitHostAdapterKind::Github, TicketTrackerAdapterKind::Github)
                | (
                    GitHostAdapterKind::Forgejo,
                    TicketTrackerAdapterKind::Forgejo
                )
        );
        if !adapters_match {
            return Err(ConfigError::validation(format!(
                "provider id '{id}' is defined in both [git_hosts.{id}] ({:?}) and [ticket_trackers.{id}] ({:?}) with incompatible adapters; assign distinct provider IDs for distinct services",
                gh_cfg.adapter, tt_cfg.adapter
            )));
        }
        let norm_url = |u: Option<&String>| -> Option<String> {
            u.map(|s| {
                let trimmed = s.trim().trim_end_matches('/');
                if let Some((scheme, rest)) = trimmed.split_once("://") {
                    match rest.find('/') {
                        Some(idx) => {
                            let (authority, path) = rest.split_at(idx);
                            format!(
                                "{}://{}{}",
                                scheme.to_ascii_lowercase(),
                                authority.to_ascii_lowercase(),
                                path
                            )
                        }
                        None => format!(
                            "{}://{}",
                            scheme.to_ascii_lowercase(),
                            rest.to_ascii_lowercase()
                        ),
                    }
                } else {
                    trimmed.to_string()
                }
            })
            .filter(|s| !s.is_empty())
        };
        let gh_url = norm_url(gh_cfg.base_url.as_ref());
        let tt_url = norm_url(tt_cfg.base_url.as_ref());
        if gh_url != tt_url {
            return Err(ConfigError::validation(format!(
                "provider id '{id}' is defined in both [git_hosts.{id}] (base_url={gh_url:?}) and [ticket_trackers.{id}] (base_url={tt_url:?}) with different endpoints; assign distinct provider IDs for separate provider instances"
            )));
        }
    }
    Ok(())
}

impl CapacityHostConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.macos_slots > MAX_MACOS_SLOTS {
            return Err(ConfigError::validation(format!(
                "capacity.macos_slots={} exceeds Apple Virtualization.framework ceiling {}",
                self.macos_slots, MAX_MACOS_SLOTS
            )));
        }
        let macos_total = self
            .macos_slot_gib
            .checked_mul(self.macos_slots)
            .ok_or_else(|| ConfigError::validation("capacity macOS RAM calculation overflowed"))?;
        let allocated_ram = self
            .host_reserve_gib
            .checked_add(self.linux_pool_gib)
            .and_then(|v| v.checked_add(macos_total))
            .ok_or_else(|| ConfigError::validation("capacity total RAM calculation overflowed"))?;
        if allocated_ram > self.total_ram_gib {
            return Err(ConfigError::validation(format!(
                "allocated RAM ({allocated_ram} GiB) exceeds capacity.total_ram_gib ({} GiB)",
                self.total_ram_gib
            )));
        }
        if self.free_ssd_floor_gib == 0 {
            return Err(ConfigError::validation(
                "capacity.free_ssd_floor_gib must be > 0",
            ));
        }
        if self.max_concurrent_agy == 0
            || self.max_concurrent_claude == 0
            || self.max_concurrent_codex == 0
        {
            return Err(ConfigError::validation(
                "capacity.max_concurrent_agy, max_concurrent_claude, and max_concurrent_codex must be >= 1",
            ));
        }
        for (name, pct) in [
            ("reserve_pct_agy_gemini", self.reserve_pct_agy_gemini),
            ("reserve_pct_claude_max", self.reserve_pct_claude_max),
            ("reserve_pct_agy_3p", self.reserve_pct_agy_3p),
            ("reserve_pct_codex_chatgpt", self.reserve_pct_codex_chatgpt),
        ] {
            if pct > 100 {
                return Err(ConfigError::validation(format!(
                    "capacity.{name}={pct} must be within 0..=100"
                )));
            }
        }
        if self.macos_slots > 0 && self.tart_base_image.trim().is_empty() {
            return Err(ConfigError::validation(
                "capacity.tart_base_image must not be empty when macos_slots > 0",
            ));
        }
        Ok(())
    }
}

impl SigningHostConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.committer_name.trim().is_empty() || self.committer_email.trim().is_empty() {
            return Err(ConfigError::validation(
                "signing.committer_name and signing.committer_email must not be empty",
            ));
        }
        if self.ssh_signing_keychain_account.trim().is_empty() {
            return Err(ConfigError::validation(
                "signing.ssh_signing_keychain_account must not be empty",
            ));
        }
        if !self.codesign_cert_sha1.is_empty()
            && (self.codesign_cert_sha1.len() != 40
                || !self
                    .codesign_cert_sha1
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit()))
        {
            return Err(ConfigError::validation(
                "signing.codesign_cert_sha1 must be empty or a 40-character hex SHA-1 fingerprint",
            ));
        }
        Ok(())
    }
}

impl GitHubHostConfig {
    /// Look up `[github.apps.<owner>]` case-insensitively (`mikeacjones`, `temporal-sa`).
    pub fn app_for_owner(&self, owner: &str) -> Option<&GitHubAppConfig> {
        let needle = owner.trim();
        if needle.is_empty() {
            return None;
        }
        if let Some(exact) = self.apps.get(needle) {
            return Some(exact);
        }
        self.apps
            .iter()
            .find(|(k, _)| k.trim().eq_ignore_ascii_case(needle))
            .map(|(_, v)| v)
    }

    /// Return lowercase `owner -> app_id` mappings for all configured Apps with `app_id > 0`.
    pub fn app_ids_by_owner(&self) -> BTreeMap<String, u64> {
        self.apps
            .iter()
            .filter(|(_, app)| app.app_id > 0)
            .map(|(owner, app)| (owner.trim().to_ascii_lowercase(), app.app_id))
            .collect()
    }

    fn validate(&self) -> Result<(), ConfigError> {
        for (owner, app) in &self.apps {
            if owner.trim().is_empty() {
                return Err(ConfigError::validation(
                    "github.apps owner key must not be empty",
                ));
            }
            if app.app_slug.trim().is_empty()
                || app.private_key_keychain_account.trim().is_empty()
                || app.webhook_secret_keychain_account.trim().is_empty()
            {
                return Err(ConfigError::validation(format!(
                    "github.apps.{owner} requires non-empty app_slug and keychain account names"
                )));
            }
        }
        Ok(())
    }
}

impl ObservabilityHostConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        let mut parts = self.ops_repo.split('/');
        let valid = match (parts.next(), parts.next(), parts.next()) {
            (Some(owner), Some(repo), None) => !owner.trim().is_empty() && !repo.trim().is_empty(),
            _ => false,
        };
        if !valid {
            return Err(ConfigError::validation(format!(
                "observability.ops_repo '{}' must be in '<owner>/<repo>' format",
                self.ops_repo
            )));
        }
        if let Some(ep) = &self.otlp_endpoint {
            let trimmed = ep.trim();
            if !trimmed.is_empty()
                && !(trimmed.starts_with("http://") || trimmed.starts_with("https://"))
            {
                return Err(ConfigError::validation(format!(
                    "observability.otlp_endpoint '{}' must start with 'http://' or 'https://'",
                    ep
                )));
            }
        }
        Ok(())
    }
}
