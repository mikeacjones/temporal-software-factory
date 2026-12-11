//! Pure, deterministic Board UI policy for `:7334` **`tsf ui`** (`#43`, `#44`, Spec §1.2, §1.6, ADR-0012):
//! - typed `events.block_schema` constants & forward-compatible classifier,
//! - compacted per-**Project** channel tree (`tickets`, `prs`, `schedules`, `climbs`, `blackboard`)
//!   plus global `inception/` and `ops/` channels,
//! - DNS-rebinding `Host` and cross-site `Origin` request validation against `ui_allowed_cidrs`, and
//! - `(prompt_rev, issue_body_sha256)` optimistic HITL concurrency checks.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{AutonomyMode, ProjectsConfig};
use crate::webhook::CidrAllowlist;
use crate::workitem::{SlashCommand, SlashCommandParseError, parse_slash_command};

/// Typed `events.block_schema` for `Check` Brake failures (`Spec §1.6`).
pub const CHECK_FAILURE_BLOCK_SCHEMA: &str = "check-failure@1";
/// Typed `events.block_schema` for cold `Automated review` findings (`Spec §1.6`).
pub const REVIEW_FINDING_BLOCK_SCHEMA: &str = "review-finding@1";
/// Typed `events.block_schema` for Stage-1/Stage-2 `Adversarial verification` proofs (`Spec §1.6`).
pub const ADVERSARIAL_PROOF_BLOCK_SCHEMA: &str = "adversarial-proof@1";
/// Typed `events.block_schema` for `[[climbs]]` / `Ratchet` objective outcomes (`Spec §1.6`).
pub const CLIMB_RESULT_BLOCK_SCHEMA: &str = "climb-result@1";
/// Typed `events.block_schema` for `<project>/discoveries` blackboard entries (`Spec §1.6`).
pub const DISCOVERY_BLOCK_SCHEMA: &str = crate::evidence::DISCOVERY_BLOCK_SCHEMA;
/// Typed `events.block_schema` for Gate-4 flaky rerun sightings (`Spec §1.6`).
pub const FLAKE_SIGHTING_BLOCK_SCHEMA: &str = crate::evidence::FLAKE_SIGHTING_BLOCK_SCHEMA;
/// Typed `events.block_schema` for greenfield `Inception` candidate repository slugs (`Spec §1.6`).
pub const INCEPTION_OPTIONS_BLOCK_SCHEMA: &str = "inception-options@1";
/// Typed `events.block_schema` for paired `Public Release` human merge gates (`Spec §1.6`).
pub const RELEASE_GATE_BLOCK_SCHEMA: &str = "release-gate@1";
/// Typed `events.block_schema` for global `ops/` daemon and circuit-breaker faults (`Spec §1.6`).
pub const OPS_FAULT_BLOCK_SCHEMA: &str = "ops-fault@1";

/// Typed `events.block_schema` for HITL `NeedsClarification` prompts (`#44`).
pub const CLARIFICATION_REQUEST_BLOCK_SCHEMA: &str = "clarification-request@1";
/// Typed `events.block_schema` for read-only `Explore` findings & contract synthesis (`#47`).
pub const EXPLORE_REPORT_BLOCK_SCHEMA: &str = "explore-report@1";
/// Typed `events.block_schema` for `Decompose` sub-issue DAG plans (`#49`).
pub const DECOMPOSE_PLAN_BLOCK_SCHEMA: &str = "decompose-plan@1";
/// Typed `events.block_schema` for scheduled `Scout` digests (`#50`).
pub const SCOUT_DIGEST_BLOCK_SCHEMA: &str = "scout-digest@1";

/// Core 9 block schemas rendered as typed block cards in `tsf ui` (`#43`, Spec §1.6).
pub const CORE_UI_BLOCK_SCHEMAS: &[&str] = &[
    CHECK_FAILURE_BLOCK_SCHEMA,
    REVIEW_FINDING_BLOCK_SCHEMA,
    ADVERSARIAL_PROOF_BLOCK_SCHEMA,
    CLIMB_RESULT_BLOCK_SCHEMA,
    DISCOVERY_BLOCK_SCHEMA,
    FLAKE_SIGHTING_BLOCK_SCHEMA,
    INCEPTION_OPTIONS_BLOCK_SCHEMA,
    RELEASE_GATE_BLOCK_SCHEMA,
    OPS_FAULT_BLOCK_SCHEMA,
];

/// Complete set of known Phase 2 `events.block_schema` identifiers.
pub const ALL_KNOWN_UI_BLOCK_SCHEMAS: &[&str] = &[
    CHECK_FAILURE_BLOCK_SCHEMA,
    REVIEW_FINDING_BLOCK_SCHEMA,
    ADVERSARIAL_PROOF_BLOCK_SCHEMA,
    CLIMB_RESULT_BLOCK_SCHEMA,
    DISCOVERY_BLOCK_SCHEMA,
    FLAKE_SIGHTING_BLOCK_SCHEMA,
    INCEPTION_OPTIONS_BLOCK_SCHEMA,
    RELEASE_GATE_BLOCK_SCHEMA,
    OPS_FAULT_BLOCK_SCHEMA,
    CLARIFICATION_REQUEST_BLOCK_SCHEMA,
    EXPLORE_REPORT_BLOCK_SCHEMA,
    DECOMPOSE_PLAN_BLOCK_SCHEMA,
    SCOUT_DIGEST_BLOCK_SCHEMA,
];

/// Global channel path for greenfield `Inception` events (`Spec §1.6`).
pub const GLOBAL_INCEPTION_CHANNEL: &str = "inception/";
/// Global channel path for factory `ops/` alerts (`Spec §1.6`).
pub const GLOBAL_OPS_CHANNEL: &str = "ops/";

/// Forward-compatible parsed `events.block_schema` discriminator.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UiBlockSchema {
    CheckFailureV1,
    ReviewFindingV1,
    AdversarialProofV1,
    ClimbResultV1,
    DiscoveryV1,
    FlakeSightingV1,
    InceptionOptionsV1,
    ReleaseGateV1,
    OpsFaultV1,
    ClarificationRequestV1,
    ExploreReportV1,
    DecomposePlanV1,
    ScoutDigestV1,
    Unknown(String),
}

impl UiBlockSchema {
    /// Parse a wire `block_schema` string into a typed [`UiBlockSchema`].
    pub fn parse(raw: &str) -> Self {
        match raw.trim() {
            CHECK_FAILURE_BLOCK_SCHEMA => Self::CheckFailureV1,
            REVIEW_FINDING_BLOCK_SCHEMA => Self::ReviewFindingV1,
            ADVERSARIAL_PROOF_BLOCK_SCHEMA => Self::AdversarialProofV1,
            CLIMB_RESULT_BLOCK_SCHEMA => Self::ClimbResultV1,
            DISCOVERY_BLOCK_SCHEMA => Self::DiscoveryV1,
            FLAKE_SIGHTING_BLOCK_SCHEMA => Self::FlakeSightingV1,
            INCEPTION_OPTIONS_BLOCK_SCHEMA => Self::InceptionOptionsV1,
            RELEASE_GATE_BLOCK_SCHEMA => Self::ReleaseGateV1,
            OPS_FAULT_BLOCK_SCHEMA => Self::OpsFaultV1,
            CLARIFICATION_REQUEST_BLOCK_SCHEMA => Self::ClarificationRequestV1,
            EXPLORE_REPORT_BLOCK_SCHEMA => Self::ExploreReportV1,
            DECOMPOSE_PLAN_BLOCK_SCHEMA => Self::DecomposePlanV1,
            SCOUT_DIGEST_BLOCK_SCHEMA => Self::ScoutDigestV1,
            other => Self::Unknown(other.to_string()),
        }
    }

    /// Return the canonical `<name>@<version>` wire identifier.
    pub fn as_str(&self) -> &str {
        match self {
            Self::CheckFailureV1 => CHECK_FAILURE_BLOCK_SCHEMA,
            Self::ReviewFindingV1 => REVIEW_FINDING_BLOCK_SCHEMA,
            Self::AdversarialProofV1 => ADVERSARIAL_PROOF_BLOCK_SCHEMA,
            Self::ClimbResultV1 => CLIMB_RESULT_BLOCK_SCHEMA,
            Self::DiscoveryV1 => DISCOVERY_BLOCK_SCHEMA,
            Self::FlakeSightingV1 => FLAKE_SIGHTING_BLOCK_SCHEMA,
            Self::InceptionOptionsV1 => INCEPTION_OPTIONS_BLOCK_SCHEMA,
            Self::ReleaseGateV1 => RELEASE_GATE_BLOCK_SCHEMA,
            Self::OpsFaultV1 => OPS_FAULT_BLOCK_SCHEMA,
            Self::ClarificationRequestV1 => CLARIFICATION_REQUEST_BLOCK_SCHEMA,
            Self::ExploreReportV1 => EXPLORE_REPORT_BLOCK_SCHEMA,
            Self::DecomposePlanV1 => DECOMPOSE_PLAN_BLOCK_SCHEMA,
            Self::ScoutDigestV1 => SCOUT_DIGEST_BLOCK_SCHEMA,
            Self::Unknown(raw) => raw.as_str(),
        }
    }

    /// Return `true` if this schema matches one of the known factory schemas.
    pub const fn is_known(&self) -> bool {
        !matches!(self, Self::Unknown(_))
    }

    /// Human-readable card title for the UI header badge.
    pub fn display_title(&self) -> &str {
        match self {
            Self::CheckFailureV1 => "Check Failure",
            Self::ReviewFindingV1 => "Review Finding",
            Self::AdversarialProofV1 => "Adversarial Proof",
            Self::ClimbResultV1 => "Climb Result",
            Self::DiscoveryV1 => "Discovery",
            Self::FlakeSightingV1 => "Flake Sighting",
            Self::InceptionOptionsV1 => "Inception Options",
            Self::ReleaseGateV1 => "Release Gate",
            Self::OpsFaultV1 => "Ops Fault",
            Self::ClarificationRequestV1 => "Clarification Request",
            Self::ExploreReportV1 => "Explore Report",
            Self::DecomposePlanV1 => "Decompose Plan",
            Self::ScoutDigestV1 => "Scout Digest",
            Self::Unknown(raw) => raw.as_str(),
        }
    }
}

/// Canonical per-**Project** sub-channels inside `tsf ui` (`Spec §1.6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectChannelKind {
    Tickets,
    Prs,
    Schedules,
    Climbs,
    Blackboard,
}

impl ProjectChannelKind {
    pub const ALL: [Self; 5] = [
        Self::Tickets,
        Self::Prs,
        Self::Schedules,
        Self::Climbs,
        Self::Blackboard,
    ];

    pub const fn slug(self) -> &'static str {
        match self {
            Self::Tickets => "tickets",
            Self::Prs => "prs",
            Self::Schedules => "schedules",
            Self::Climbs => "climbs",
            Self::Blackboard => "blackboard",
        }
    }

    pub fn channel_path(self, project_id: &str) -> String {
        format!("{}/{}", project_id.trim(), self.slug())
    }
}

/// Normalized UI channel classification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ParsedUiChannel {
    Project {
        project_id: String,
        kind: ProjectChannelKind,
    },
    Inception,
    Ops,
    Custom(String),
}

/// Parse a raw `events.channel_path` into a structured [`ParsedUiChannel`].
pub fn parse_ui_channel_path(raw: &str) -> ParsedUiChannel {
    let trimmed = raw.trim().trim_matches('/');
    match trimmed {
        "inception" => ParsedUiChannel::Inception,
        "ops" => ParsedUiChannel::Ops,
        _ => {
            if let Some((proj, rest)) = trimmed.split_once('/')
                && !proj.is_empty()
            {
                let kind = match rest {
                    "tickets" => Some(ProjectChannelKind::Tickets),
                    "prs" => Some(ProjectChannelKind::Prs),
                    "schedules" => Some(ProjectChannelKind::Schedules),
                    "climbs" => Some(ProjectChannelKind::Climbs),
                    "blackboard" => Some(ProjectChannelKind::Blackboard),
                    _ => None,
                };
                if let Some(kind) = kind {
                    return ParsedUiChannel::Project {
                        project_id: proj.to_string(),
                        kind,
                    };
                }
            }
            ParsedUiChannel::Custom(raw.trim().to_string())
        }
    }
}

/// Normalize a channel path string to its canonical `events.channel_path` representation.
pub fn canonical_ui_channel_path(raw: &str) -> String {
    match parse_ui_channel_path(raw) {
        ParsedUiChannel::Project { project_id, kind } => kind.channel_path(&project_id),
        ParsedUiChannel::Inception => GLOBAL_INCEPTION_CHANNEL.to_string(),
        ParsedUiChannel::Ops => GLOBAL_OPS_CHANNEL.to_string(),
        ParsedUiChannel::Custom(other) => other,
    }
}

/// Aggregated event counts for a single canonical channel path.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiChannelMetric {
    pub event_count: u64,
    pub actionable_count: u64,
    pub latest_cursor_id: i64,
    pub latest_created_at_ms: Option<i64>,
}

/// Rendered channel node in the compacted `tsf ui` channel tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiChannelNode {
    pub channel_path: String,
    pub label: String,
    pub event_count: u64,
    pub actionable_count: u64,
    pub latest_cursor_id: i64,
    pub latest_created_at_ms: Option<i64>,
    pub compacted_idle: bool,
}

/// Compacted channel group for one enrolled (or historical ledger) **Project**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiProjectTreeGroup {
    pub project_id: String,
    pub enabled: bool,
    pub autonomy_mode: AutonomyMode,
    pub total_events: u64,
    pub actionable_count: u64,
    pub active_discoveries: u64,
    pub ci_health_steps: u64,
    pub channels: Vec<UiChannelNode>,
}

/// Complete compacted channel tree rendered in the `tsf ui` sidebar and mobile drawer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiCompactedChannelTree {
    pub projects: Vec<UiProjectTreeGroup>,
    pub global_channels: Vec<UiChannelNode>,
}

/// Build the deterministic compacted channel tree across enrolled `ProjectsConfig` entries,
/// additional ledger `project_id`s, per-channel event metrics, and per-project blackboard counts
/// `(active_discoveries, ci_health_steps)`.
pub fn build_compacted_channel_tree(
    projects_cfg: &ProjectsConfig,
    extra_project_ids: &BTreeSet<String>,
    metrics_by_channel: &BTreeMap<String, UiChannelMetric>,
    blackboard_counts: &BTreeMap<String, (u64, u64)>,
) -> UiCompactedChannelTree {
    let mut enrolled_by_id = BTreeMap::new();
    for entry in &projects_cfg.projects {
        enrolled_by_id.insert(
            entry.project_id.clone(),
            (entry.enabled, entry.autonomy_mode),
        );
    }
    for extra in extra_project_ids {
        let clean = extra.trim();
        if clean.is_empty() || clean == "_factory" || clean == "inception" || clean == "ops" {
            continue;
        }
        enrolled_by_id
            .entry(clean.to_string())
            .or_insert((true, AutonomyMode::HumanMerge));
    }

    let mut projects = Vec::with_capacity(enrolled_by_id.len());
    for (project_id, (enabled, autonomy_mode)) in enrolled_by_id {
        let (active_discoveries, ci_health_steps) = blackboard_counts
            .get(&project_id)
            .copied()
            .unwrap_or((0, 0));

        let mut total_events = 0u64;
        let mut total_actionable = 0u64;
        let mut channels = Vec::with_capacity(ProjectChannelKind::ALL.len());

        for kind in ProjectChannelKind::ALL {
            let path = kind.channel_path(&project_id);
            let m = metrics_by_channel.get(&path).cloned().unwrap_or_default();
            total_events = total_events.saturating_add(m.event_count);
            total_actionable = total_actionable.saturating_add(m.actionable_count);

            let has_blackboard_data = kind == ProjectChannelKind::Blackboard
                && (active_discoveries > 0 || ci_health_steps > 0);
            let compacted_idle =
                m.event_count == 0 && m.actionable_count == 0 && !has_blackboard_data;

            channels.push(UiChannelNode {
                channel_path: path,
                label: kind.slug().to_string(),
                event_count: m.event_count,
                actionable_count: m.actionable_count,
                latest_cursor_id: m.latest_cursor_id,
                latest_created_at_ms: m.latest_created_at_ms,
                compacted_idle,
            });
        }

        projects.push(UiProjectTreeGroup {
            project_id,
            enabled,
            autonomy_mode,
            total_events,
            actionable_count: total_actionable,
            active_discoveries,
            ci_health_steps,
            channels,
        });
    }

    let global_channels = [
        (GLOBAL_INCEPTION_CHANNEL, "inception"),
        (GLOBAL_OPS_CHANNEL, "ops"),
    ]
    .into_iter()
    .map(|(path, label)| {
        let m = metrics_by_channel.get(path).cloned().unwrap_or_default();
        UiChannelNode {
            channel_path: path.to_string(),
            label: label.to_string(),
            event_count: m.event_count,
            actionable_count: m.actionable_count,
            latest_cursor_id: m.latest_cursor_id,
            latest_created_at_ms: m.latest_created_at_ms,
            compacted_idle: m.event_count == 0 && m.actionable_count == 0,
        }
    })
    .collect();

    UiCompactedChannelTree {
        projects,
        global_channels,
    }
}

/// Errors returned when validating `:7334` HTTP `Host` and `Origin` security headers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UiSecurityError {
    #[error("missing Host header")]
    MissingHost,

    #[error("malformed Host header '{host}'")]
    MalformedHost { host: String },

    #[error("Host '{host}' is not permitted on :7334")]
    DisallowedHost { host: String },

    #[error("missing Origin header on state-changing request")]
    MissingOrigin,

    #[error("malformed Origin header '{origin}'")]
    MalformedOrigin { origin: String },

    #[error("Origin '{origin}' is not permitted on :7334")]
    DisallowedOrigin { origin: String },

    #[error("Origin '{origin}' does not match Host '{host}'")]
    OriginHostMismatch { origin: String, host: String },
}

/// Parsed and normalized HTTP authority (`host` + optional explicit `port`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedAuthority {
    pub host: String,
    pub port: Option<u16>,
}

/// Validate an incoming `:7334` `Host` header against `allowed_cidrs` to defeat DNS rebinding:
/// - permits IP literals contained in `allowed_cidrs` (plus `[::1]` and `localhost` whenever
///   loopback `127.0.0.1` or `::1` is permitted by `allowed_cidrs`),
/// - rejects arbitrary domain names (e.g. `evil.example:7334`), container bridge IPs, WAN IPs,
///   userinfo, paths, and invalid ports.
pub fn validate_ui_host_header(
    host_header: Option<&str>,
    allowed_cidrs: &CidrAllowlist,
) -> Result<ValidatedAuthority, UiSecurityError> {
    let Some(raw) = host_header else {
        return Err(UiSecurityError::MissingHost);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(UiSecurityError::MissingHost);
    }

    let authority = parse_authority(trimmed).ok_or_else(|| UiSecurityError::MalformedHost {
        host: trimmed.to_string(),
    })?;

    if !is_authority_host_allowed(&authority.host, allowed_cidrs) {
        return Err(UiSecurityError::DisallowedHost {
            host: trimmed.to_string(),
        });
    }

    Ok(authority)
}

/// Validate an incoming `:7334` `Origin` header against `Host` and `allowed_cidrs`:
/// - requires `Origin` on all state-changing methods (`POST`, `PUT`, `PATCH`, `DELETE`),
/// - validates `Origin` whenever present on read-only methods (`GET`, `HEAD`) as well,
/// - rejects `Origin: null`, non-`http(s)` schemes, paths/queries in `Origin`, disallowed hosts,
///   and any mismatch between `Origin` authority and `Host` authority.
pub fn validate_ui_origin_header(
    origin_header: Option<&str>,
    host_header: Option<&str>,
    is_state_changing: bool,
    allowed_cidrs: &CidrAllowlist,
) -> Result<(), UiSecurityError> {
    let host_auth = validate_ui_host_header(host_header, allowed_cidrs)?;

    let Some(raw_origin) = origin_header else {
        return if is_state_changing {
            Err(UiSecurityError::MissingOrigin)
        } else {
            Ok(())
        };
    };

    let trimmed = raw_origin.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return Err(UiSecurityError::MalformedOrigin {
            origin: trimmed.to_string(),
        });
    }

    let (default_port, authority_str) = if let Some(rest) = trimmed.strip_prefix("http://") {
        (80u16, rest)
    } else if let Some(rest) = trimmed.strip_prefix("https://") {
        (443u16, rest)
    } else {
        return Err(UiSecurityError::MalformedOrigin {
            origin: trimmed.to_string(),
        });
    };

    let origin_auth =
        parse_authority(authority_str).ok_or_else(|| UiSecurityError::MalformedOrigin {
            origin: trimmed.to_string(),
        })?;

    if !is_authority_host_allowed(&origin_auth.host, allowed_cidrs) {
        return Err(UiSecurityError::DisallowedOrigin {
            origin: trimmed.to_string(),
        });
    }

    let origin_port = origin_auth.port.unwrap_or(default_port);
    let host_port = host_auth.port.unwrap_or(default_port);
    if origin_auth.host != host_auth.host || origin_port != host_port {
        return Err(UiSecurityError::OriginHostMismatch {
            origin: trimmed.to_string(),
            host: host_header.unwrap_or_default().trim().to_string(),
        });
    }

    Ok(())
}

fn parse_authority(raw: &str) -> Option<ValidatedAuthority> {
    if raw.is_empty()
        || raw.contains('/')
        || raw.contains('?')
        || raw.contains('#')
        || raw.contains('@')
        || raw.chars().any(char::is_whitespace)
    {
        return None;
    }

    if let Some(after_open) = raw.strip_prefix('[') {
        let (v6_str, rest) = after_open.split_once(']')?;
        let v6 = Ipv6Addr::from_str(v6_str).ok()?;
        let port = if rest.is_empty() {
            None
        } else {
            let port_str = rest.strip_prefix(':')?;
            let p = port_str.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            Some(p)
        };
        return Some(ValidatedAuthority {
            host: format!("[{v6}]"),
            port,
        });
    }

    let (host_part, port) = match raw.rsplit_once(':') {
        Some((h, p)) => {
            if h.contains(':') {
                // Unbracketed IPv6 literal in Host/Origin authority is invalid per RFC 3986.
                return None;
            }
            let parsed_port = p.parse::<u16>().ok()?;
            if parsed_port == 0 {
                return None;
            }
            (h, Some(parsed_port))
        }
        None => (raw, None),
    };

    if host_part.is_empty() {
        return None;
    }

    let normalized_host = if let Ok(ip) = IpAddr::from_str(host_part) {
        ip.to_string()
    } else {
        host_part.to_ascii_lowercase()
    };

    Some(ValidatedAuthority {
        host: normalized_host,
        port,
    })
}

fn is_authority_host_allowed(normalized_host: &str, allowed_cidrs: &CidrAllowlist) -> bool {
    let loopback_allowed = allowed_cidrs.contains(IpAddr::V4(Ipv4Addr::LOCALHOST))
        || allowed_cidrs.contains(IpAddr::V6(Ipv6Addr::LOCALHOST));

    if normalized_host == "localhost" {
        return loopback_allowed;
    }

    if let Some(v6_inner) = normalized_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        && let Ok(v6) = Ipv6Addr::from_str(v6_inner)
    {
        if v6 == Ipv6Addr::LOCALHOST && loopback_allowed {
            return true;
        }
        return allowed_cidrs.contains(IpAddr::V6(v6));
    }

    if let Ok(ip) = IpAddr::from_str(normalized_host) {
        if ip.is_loopback() && loopback_allowed {
            return true;
        }
        return allowed_cidrs.contains(ip);
    }

    false
}

/// Optimistic concurrency token protecting HITL prompt mutations (`#43`, `#44`, Spec §1.1, §2.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptConcurrencyToken {
    pub prompt_rev: i64,
    pub issue_body_sha256: String,
}

/// Conflict returned when an operator attempts to submit a stale HITL action after the
/// underlying issue body or prompt revision advanced.
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
#[error(
    "stale HITL prompt token: expected (prompt_rev={expected_prompt_rev}, sha256={expected_issue_body_sha256}), current is (prompt_rev={actual_prompt_rev}, sha256={actual_issue_body_sha256})"
)]
pub struct PromptConcurrencyConflict {
    pub expected_prompt_rev: i64,
    pub actual_prompt_rev: i64,
    pub expected_issue_body_sha256: String,
    pub actual_issue_body_sha256: String,
}

/// Verify that `submitted` matches `current`, failing safely with [`PromptConcurrencyConflict`] on drift.
pub fn verify_prompt_concurrency(
    submitted: &PromptConcurrencyToken,
    current: &PromptConcurrencyToken,
) -> Result<(), PromptConcurrencyConflict> {
    if submitted.prompt_rev != current.prompt_rev
        || submitted.issue_body_sha256.trim() != current.issue_body_sha256.trim()
    {
        return Err(PromptConcurrencyConflict {
            expected_prompt_rev: submitted.prompt_rev,
            actual_prompt_rev: current.prompt_rev,
            expected_issue_body_sha256: submitted.issue_body_sha256.clone(),
            actual_issue_body_sha256: current.issue_body_sha256.clone(),
        });
    }
    Ok(())
}

/// Classification of a `tsf ui` write-through deduplication key in `webhook_deliveries` (`#44`, Spec §1.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UiWebhookEchoKey {
    /// Bound to a permanently unique GitHub artifact (`comment.id`, `review.id`, or merged `pr.number`);
    /// retained across the `7d` `webhook_deliveries` TTL so both live `:7335` echoes and 3-minute
    /// `GET /app/hook/deliveries` replays are deduplicated.
    Immutable(String),
    /// Bound to a repeatable label transition (`issues.labeled`); consumed once the matching
    /// inbound GitHub `X-GitHub-Delivery` GUID has been recorded so future re-labels on later
    /// epochs still trigger normally.
    Consumable(String),
}

impl UiWebhookEchoKey {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Immutable(k) | Self::Consumable(k) => k.as_str(),
        }
    }
}

fn lower_repo_slug(owner: &str, repo: &str) -> String {
    format!(
        "{}/{}",
        owner.trim().to_ascii_lowercase(),
        repo.trim().to_ascii_lowercase()
    )
}

/// Deterministic `webhook_deliveries` echo key for an operator comment posted via host `gh` CLI.
pub fn ui_echo_delivery_key_for_comment(owner: &str, repo: &str, comment_id: u64) -> String {
    format!(
        "ui-echo:issue_comment:{}:{comment_id}",
        lower_repo_slug(owner, repo)
    )
}

/// Deterministic `webhook_deliveries` echo key for an operator PR review submitted via host `gh` CLI.
pub fn ui_echo_delivery_key_for_pr_review(owner: &str, repo: &str, review_id: u64) -> String {
    format!(
        "ui-echo:pull_request_review:{}:{review_id}",
        lower_repo_slug(owner, repo)
    )
}

/// Deterministic `webhook_deliveries` echo key for an operator PR merge executed via host `gh` CLI.
pub fn ui_echo_delivery_key_for_pr_merge(owner: &str, repo: &str, pr_number: u64) -> String {
    format!(
        "ui-echo:pull_request_closed:{}:{pr_number}",
        lower_repo_slug(owner, repo)
    )
}

/// Deterministic `webhook_deliveries` echo key for an operator issue label addition via host `gh` CLI.
pub fn ui_echo_delivery_key_for_issue_label(
    owner: &str,
    repo: &str,
    issue_number: u64,
    label: &str,
) -> String {
    format!(
        "ui-echo:issue_labeled:{}:{issue_number}:{}",
        lower_repo_slug(owner, repo),
        label.trim().to_ascii_lowercase()
    )
}

/// Derive the canonical [`UiWebhookEchoKey`] for an inbound GitHub webhook payload so `:7335`
/// (`WebhookProcessor`) and 3-minute missed-delivery replay reconcile cleanly with `:7334`
/// **`tsf ui`** host-`gh` write-through signals (`#44`, Spec §1.6).
pub fn extract_ui_echo_key_from_webhook(
    event_type: &str,
    payload: &serde_json::Value,
) -> Option<UiWebhookEchoKey> {
    let owner = payload
        .get("repository")
        .and_then(|r| r.get("owner"))
        .and_then(|o| o.get("login"))
        .and_then(serde_json::Value::as_str)?;
    let repo = payload
        .get("repository")
        .and_then(|r| r.get("name"))
        .and_then(serde_json::Value::as_str)?;
    let action = payload
        .get("action")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");

    match (event_type.trim(), action) {
        ("issue_comment", "created") => {
            let comment_id = payload
                .get("comment")
                .and_then(|c| c.get("id"))
                .and_then(serde_json::Value::as_u64)?;
            Some(UiWebhookEchoKey::Immutable(
                ui_echo_delivery_key_for_comment(owner, repo, comment_id),
            ))
        }
        ("pull_request_review", "submitted") => {
            let review_id = payload
                .get("review")
                .and_then(|r| r.get("id"))
                .and_then(serde_json::Value::as_u64)?;
            Some(UiWebhookEchoKey::Immutable(
                ui_echo_delivery_key_for_pr_review(owner, repo, review_id),
            ))
        }
        ("pull_request", "closed") => {
            let pr = payload.get("pull_request")?;
            let merged = pr
                .get("merged")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            if !merged {
                return None;
            }
            let pr_number = pr.get("number").and_then(serde_json::Value::as_u64)?;
            Some(UiWebhookEchoKey::Immutable(
                ui_echo_delivery_key_for_pr_merge(owner, repo, pr_number),
            ))
        }
        ("issues", "labeled") => {
            let issue_number = payload
                .get("issue")
                .and_then(|i| i.get("number"))
                .and_then(serde_json::Value::as_u64)?;
            let label_name = payload
                .get("label")
                .and_then(|l| l.get("name"))
                .and_then(serde_json::Value::as_str)?;
            Some(UiWebhookEchoKey::Consumable(
                ui_echo_delivery_key_for_issue_label(owner, repo, issue_number, label_name),
            ))
        }
        _ => None,
    }
}

/// Format a validated [`SlashCommand`] into its canonical single-line `/tsf ...` comment text.
pub fn format_slash_command(cmd: &SlashCommand) -> String {
    match cmd {
        SlashCommand::Retry => "/tsf retry".into(),
        SlashCommand::Rework {
            instructions: Some(instr),
        } if !instr.trim().is_empty() => format!("/tsf rework {}", instr.trim()),
        SlashCommand::Rework { .. } => "/tsf rework".into(),
        SlashCommand::Review => "/tsf review".into(),
        SlashCommand::Verify => "/tsf verify".into(),
        SlashCommand::SkipReview { reason } => format!("/tsf skip-review {}", reason.trim()),
        SlashCommand::SkipVerify { reason } => format!("/tsf skip-verify {}", reason.trim()),
        SlashCommand::Explore => "/tsf explore".into(),
        SlashCommand::Decompose => "/tsf decompose".into(),
        SlashCommand::ApprovePlan => "/tsf approve-plan".into(),
        SlashCommand::Pause => "/tsf pause".into(),
    }
}

/// Validate and normalize a UI-submitted `/tsf` slash command (accepting either `"/tsf retry"`
/// or bare `"retry"`), returning the parsed [`SlashCommand`] and canonical comment body.
pub fn normalize_ui_slash_command(
    raw_command: &str,
) -> Result<(SlashCommand, String), SlashCommandParseError> {
    let first_line = raw_command
        .lines()
        .find(|l| !l.trim().is_empty())
        .map(str::trim)
        .ok_or(SlashCommandParseError::NotACommand)?;

    let candidate = if first_line.starts_with("/tsf") {
        first_line.to_string()
    } else if first_line.starts_with('/') {
        return Err(SlashCommandParseError::NotACommand);
    } else {
        format!("/tsf {first_line}")
    };

    let parsed = parse_slash_command(&candidate)?;
    let rendered = format_slash_command(&parsed);
    Ok((parsed, rendered))
}
