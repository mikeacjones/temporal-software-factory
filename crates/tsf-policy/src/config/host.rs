use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::ConfigError;
use crate::identity::{DEFAULT_GIT_HOST_ID, DEFAULT_TICKET_TRACKER_ID, GitHostId, TicketTrackerId};
use crate::skills::LspPluginsConfig;

/// Host-wide hard ceiling for any single Run timeout (minutes), bounded by the
/// 40-minute phased drain window and 1-hour `agy` OAuth TTL (ADR-0008, ADR-0011).
pub const HOST_MAX_TIMEOUT_MINUTES: u32 = 40;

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
    pub observability: ObservabilityHostConfig,
    /// Host-owned allowlist of `lspServers`-only Claude plugins permitted inside
    /// non-cold Runners (Spec §4.5, ADR-0018). Exclusively sourced from `host.toml`
    /// so untrusted repository `.tsf.toml` files cannot authorize host plugins.
    #[serde(default)]
    pub lsp_plugins: Option<LspPluginsConfig>,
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
        self.observability.validate()?;
        if let Some(lsp) = &self.lsp_plugins {
            lsp.validate().map_err(ConfigError::validation)?;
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
