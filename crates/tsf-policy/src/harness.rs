//! Pure dual-CLI harness routing, quota reserve policy, headless command builders,
//! and normalized Run result / failure types (spec §1.5, ADR-0006).
//!
//! Strictly zero-I/O and deterministic (`BTreeMap`/`BTreeSet` only, ADR-0010).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::capacity::CliSlotKind;
use crate::config::{CapacityHostConfig, ConfigError};
use crate::fault::{FailureBucket, FailureClassification, FaultCode};

/// Default autocompact token threshold for native 1M-context `claude` runs (ADR-0006).
pub const CLAUDE_DEFAULT_AUTOCOMPACT_TOKENS: u32 = 400_000;

/// Built-in wakeup/cron tools disabled in headless `claude -p` Runs so stray timers cannot hold
/// a completed Runner open waiting for a scheduled wakeup (`#63`).
pub const CLAUDE_HEADLESS_DISALLOWED_TOOLS: &str = "ScheduleWakeup,CronCreate,CronDelete,CronList";

/// Default `AGY_CLI_AUTO_COMPACT_OVERRIDE` value for native 1M-context `agy` runs (ADR-0006).
pub const AGY_DEFAULT_AUTO_COMPACT_OVERRIDE: &str = "400K";

/// Canonical `agy --settings` JSON payload disabling interactive prompts & G1 credits (ADR-0006).
pub const AGY_HEADLESS_SETTINGS_JSON: &str = r#"{"artifactReviewPolicy":"always-proceed","useG1Credits":false,"showTips":false,"showFeedbackSurvey":false}"#;

/// Environment variables that MUST NEVER be set inside disposable Runners (ADR-0006, ADR-0007).
pub const FORBIDDEN_RUNNER_ENV_VARS: &[&str] = &[
    "CLAUDE_CODE_DISABLE_1M_CONTEXT",
    "CLAUDE_CODE_ENABLE_TELEMETRY",
    "OTEL_METRICS_EXPORTER",
    "OTEL_LOGS_EXPORTER",
    "OTEL_TRACES_EXPORTER",
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OTEL_EXPORTER_OTLP_HEADERS",
    "OTEL_EXPORTER_OTLP_PROTOCOL",
    "TSF_OTLP_ENDPOINT",
];

/// Supported headless subscription CLI harnesses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum HarnessKind {
    Agy,
    Claude,
    Codex,
}

impl HarnessKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Agy => "agy",
            Self::Claude => "claude",
            Self::Codex => "codex",
        }
    }

    pub const fn cli_slot(self) -> CliSlotKind {
        match self {
            Self::Agy => CliSlotKind::Agy,
            Self::Claude => CliSlotKind::Claude,
            Self::Codex => CliSlotKind::Codex,
        }
    }
}

impl fmt::Display for HarnessKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Model vendor family used to enforce cross-family cold Brakes (ADR-0006).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ModelFamily {
    Gemini,
    Claude,
    OpenAi,
}

/// Subscription quota pool tracked for routing and reserve enforcement (ADR-0006).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum QuotaPool {
    AgyGemini,
    ClaudeMax,
    Agy3p,
    CodexChatgpt,
}

impl QuotaPool {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AgyGemini => "agy:gemini",
            Self::ClaudeMax => "claude:max",
            Self::Agy3p => "agy:3p",
            Self::CodexChatgpt => "codex:chatgpt",
        }
    }
}

/// Versioned routing policy carried into activity inputs so replaying legacy workflows retains
/// their original candidate tables while patched workflows advance cleanly:
/// - `LegacyDualCli`: pre-upgrade dual-CLI (`agy` + `claude`).
/// - `CodexAstraMediumV1`: `ctx.patched("codex-astra-routing-v1")` (`gpt-6.3-astra` `medium` + Carbon Heavy).
/// - `NeonAstraHighV2`: `ctx.patched("codex-astra-high-routing-v2")` (Gemini 4 Neon High + Codex Astra 6.3 High, zero Claude).
/// - `NeonClaudeOpus56MediumV3`: `ctx.patched("neon-claude-opus-5-6-medium-routing-v3")` (Gemini 4 Neon High + Claude Opus 5.6 Medium, zero Codex).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingPolicyVersion {
    #[default]
    LegacyDualCli,
    CodexAstraMediumV1,
    NeonAstraHighV2,
    NeonClaudeOpus56MediumV3,
}

impl RoutingPolicyVersion {
    /// Returns true for Codex-backed routing policies (`CodexAstraMediumV1` and `NeonAstraHighV2`)
    /// that enforce coordinator-authoritative slot-aware rebind preflight and Gemini <-> OpenAI
    /// cross-family pairing.
    pub const fn uses_codex_slot_routing(self) -> bool {
        matches!(self, Self::CodexAstraMediumV1 | Self::NeonAstraHighV2)
    }

    /// Returns true for routing policies that enforce coordinator-authoritative slot-aware
    /// fallback rebind preflight (`CodexAstraMediumV1`, `NeonAstraHighV2`, and
    /// `NeonClaudeOpus56MediumV3`).
    pub const fn uses_slot_aware_rebind_routing(self) -> bool {
        matches!(
            self,
            Self::CodexAstraMediumV1 | Self::NeonAstraHighV2 | Self::NeonClaudeOpus56MediumV3
        )
    }
}

impl fmt::Display for QuotaPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reasoning effort passed via `--effort` (standardized on `High` across factory tiers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum ReasoningEffort {
    Low,
    Medium,
    #[default]
    High,
}

impl ReasoningEffort {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

impl fmt::Display for ReasoningEffort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Infer the reasoning effort label persisted in `runs.effort` from `(harness, model)`.
///
/// - `Claude` running `claude-opus-5-6` (or dated `claude-opus-5-6-*`) -> `"medium"`.
/// - `Codex` -> `"medium"`.
/// - All other candidates (`Agy` Gemini 4 Neon High, legacy Claude `opus`/`fable`) -> `"high"`.
pub fn infer_ledger_effort(harness: Option<HarnessKind>, model: Option<&str>) -> &'static str {
    match harness {
        Some(HarnessKind::Claude) => {
            let m = model.map(str::trim).unwrap_or("").to_ascii_lowercase();
            if m == "claude-opus-5-6" || m.starts_with("claude-opus-5-6-") {
                "medium"
            } else {
                "high"
            }
        }
        Some(HarnessKind::Codex) => "medium",
        _ => "high",
    }
}

/// Vendor-neutral capability tier declared by a factory Task (spec §1.5, ADR-0006).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoutingTier {
    Standard,
    Heavy,
    /// Dedicated non-reversible primary proposer tier for `DecisionArbiter` (Spec §8.4, ADR-0019):
    /// strictly pinned to Gemini Neon High (`agy` / `gemini-4-neon-high`, effort `high`,
    /// `ModelFamily::Gemini`) under `NeonAstraHighV2` with ZERO Codex/Claude fallback so
    /// proposer/challenger roles can never silently reverse on quota exhaustion.
    DecisionProposer,
    CrossFamilyBrake {
        coded_by: ModelFamily,
        heavy_origin: bool,
    },
}

/// Concrete CLI + model + effort candidate in a tier fallback chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HarnessCandidate {
    pub harness: HarnessKind,
    pub model: String,
    pub effort: ReasoningEffort,
    pub family: ModelFamily,
    pub pool: QuotaPool,
}

impl HarnessCandidate {
    pub fn new(
        harness: HarnessKind,
        model: &str,
        effort: ReasoningEffort,
        family: ModelFamily,
        pool: QuotaPool,
    ) -> Self {
        Self {
            harness,
            model: model.to_string(),
            effort,
            family,
            pool,
        }
    }
}

/// Supported TOML keys in `[models]` (`.tsf.toml`) and `[projects.models]` (`projects.toml`).
pub const VALID_STAGE_MODEL_KEYS: &[&str] = &[
    "default",
    "implement",
    "rework",
    "rework_escalation",
    "design_step_back",
    "automated_review",
    "judgement_call_arbiter",
    "simplify",
    "adversarial_verify",
    "explore",
    "decompose",
    "wayfinder",
    "scout",
    "ratchet",
    "retro",
    "public_release",
    "inception",
    "upstream_assess",
    "optimize",
    "release_prep",
    "decision_arbiter",
    "decision_proposer",
    "decision_challenger",
];

/// Declarative model specification for a single candidate inside `[models]` TOML config.
///
/// Supports either shorthand string (`"gemini-4-neon-high"`, `"agy/gemini-4-carbon-high"`,
/// `"claude/claude-opus-5-6"`, `"codex/gpt-6.3-astra"`) or explicit table
/// (`{ model = "gemini-4-carbon-high", harness = "agy", effort = "high" }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum ModelCandidateSpec {
    Shorthand(String),
    Detailed {
        model: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        harness: Option<HarnessKind>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        effort: Option<ReasoningEffort>,
    },
}

impl ModelCandidateSpec {
    /// Validate and resolve this declarative spec into a concrete [`HarnessCandidate`].
    pub fn to_candidate(&self) -> Result<HarnessCandidate, ConfigError> {
        let (raw_model, explicit_harness, explicit_effort) = match self {
            Self::Shorthand(raw) => (raw.trim(), None, None),
            Self::Detailed {
                model,
                harness,
                effort,
            } => (model.trim(), *harness, *effort),
        };
        if raw_model.is_empty() {
            return Err(ConfigError::validation(
                "model entry must not be empty",
            ));
        }

        let (prefix_harness, model_name) = if let Some((prefix, rest)) = raw_model.split_once('/') {
            let parsed_harness = match prefix.trim().to_ascii_lowercase().as_str() {
                "agy" => HarnessKind::Agy,
                "claude" => HarnessKind::Claude,
                "codex" => HarnessKind::Codex,
                other => {
                    return Err(ConfigError::validation(format!(
                        "unsupported harness prefix '{other}' in model '{raw_model}'; expected 'agy', 'claude', or 'codex'"
                    )));
                }
            };
            let rest_trimmed = rest.trim();
            if rest_trimmed.is_empty() {
                return Err(ConfigError::validation(format!(
                    "model name after '{prefix}/' must not be empty"
                )));
            }
            if let Some(h) = explicit_harness
                && h != parsed_harness
            {
                return Err(ConfigError::validation(format!(
                    "conflicting harness '{h}' and model prefix '{parsed_harness}' in '{raw_model}'"
                )));
            }
            (Some(parsed_harness), rest_trimmed)
        } else {
            (None, raw_model)
        };

        let lower = model_name.to_ascii_lowercase();
        let family = if lower.starts_with("gemini") {
            ModelFamily::Gemini
        } else if lower.starts_with("claude")
            || matches!(lower.as_str(), "opus" | "sonnet" | "haiku" | "fable")
        {
            ModelFamily::Claude
        } else if lower.starts_with("gpt")
            || lower.starts_with("codex")
            || lower.starts_with("o1")
            || lower.starts_with("o3")
            || lower.starts_with("o4")
        {
            ModelFamily::OpenAi
        } else {
            match explicit_harness.or(prefix_harness) {
                Some(HarnessKind::Agy) => ModelFamily::Gemini,
                Some(HarnessKind::Claude) => ModelFamily::Claude,
                Some(HarnessKind::Codex) => ModelFamily::OpenAi,
                None => {
                    return Err(ConfigError::validation(format!(
                        "cannot infer harness/model family for '{raw_model}'; prefix with 'agy/', 'claude/', or 'codex/' or set explicit `harness`"
                    )));
                }
            }
        };

        let harness = explicit_harness.or(prefix_harness).unwrap_or(match family {
            ModelFamily::Gemini => HarnessKind::Agy,
            ModelFamily::Claude => HarnessKind::Claude,
            ModelFamily::OpenAi => HarnessKind::Codex,
        });

        let pool = match (harness, family) {
            (HarnessKind::Agy, ModelFamily::Gemini) => QuotaPool::AgyGemini,
            (HarnessKind::Agy, ModelFamily::Claude | ModelFamily::OpenAi) => QuotaPool::Agy3p,
            (HarnessKind::Claude, _) => QuotaPool::ClaudeMax,
            (HarnessKind::Codex, _) => QuotaPool::CodexChatgpt,
        };

        let effort = explicit_effort.unwrap_or_else(|| {
            if lower.ends_with("-low") {
                ReasoningEffort::Low
            } else if lower.ends_with("-medium") {
                ReasoningEffort::Medium
            } else if lower.ends_with("-high") || lower.ends_with("-xhigh") {
                ReasoningEffort::High
            } else {
                match infer_ledger_effort(Some(harness), Some(model_name)) {
                    "low" => ReasoningEffort::Low,
                    "medium" => ReasoningEffort::Medium,
                    _ => ReasoningEffort::High,
                }
            }
        });

        Ok(HarnessCandidate::new(harness, model_name, effort, family, pool))
    }
}

/// One stage/role route entry in `[models]`: either a single candidate or an ordered fallback list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum ModelRouteSpec {
    Single(ModelCandidateSpec),
    FallbackList(Vec<ModelCandidateSpec>),
}

impl ModelRouteSpec {
    pub fn to_candidates(&self, key: &str) -> Result<Vec<HarnessCandidate>, ConfigError> {
        match self {
            Self::Single(spec) => Ok(vec![spec.to_candidate().map_err(|e| {
                ConfigError::validation(format!("models.{key}: {e}"))
            })?]),
            Self::FallbackList(list) => {
                if list.is_empty() {
                    return Err(ConfigError::validation(format!(
                        "models.{key} fallback list must not be empty"
                    )));
                }
                list.iter()
                    .enumerate()
                    .map(|(idx, spec)| {
                        spec.to_candidate().map_err(|e| {
                            ConfigError::validation(format!("models.{key}[{idx}]: {e}"))
                        })
                    })
                    .collect()
            }
        }
    }
}

/// Declarative per-stage/role model configuration (`[models]` in `.tsf.toml`, with optional
/// host-level override `[projects.models]` in `projects.toml`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct StageModelsConfig {
    pub roles: BTreeMap<String, ModelRouteSpec>,
}

impl StageModelsConfig {
    pub fn is_empty(&self) -> bool {
        self.roles.is_empty()
    }

    /// Normalize a role/task name (supporting both canonical `snake_case` like
    /// `"automated_review"` and legacy Rust `Debug` lowercase like `"automatedreview"`).
    pub fn canonical_role_key(raw: &str) -> Option<&'static str> {
        let norm = raw.trim().to_ascii_lowercase();
        if let Some(&exact) = VALID_STAGE_MODEL_KEYS.iter().find(|&&k| k == norm) {
            return Some(exact);
        }
        let compact: String = norm.chars().filter(|&c| c != '_' && c != '-').collect();
        VALID_STAGE_MODEL_KEYS
            .iter()
            .copied()
            .find(|&k| k.replace('_', "") == compact)
    }

    /// Validate all role keys and model candidate specs.
    pub fn validate(&self) -> Result<(), ConfigError> {
        for (key, route) in &self.roles {
            if !VALID_STAGE_MODEL_KEYS.contains(&key.as_str()) {
                return Err(ConfigError::validation(format!(
                    "unknown [models] stage/role key '{key}'; expected one of: {}",
                    VALID_STAGE_MODEL_KEYS.join(", ")
                )));
            }
            route.to_candidates(key)?;
        }
        Ok(())
    }

    /// Resolve candidates for an exact key (e.g. `"automated_review"`, `"default"`).
    pub fn candidates_for_key(&self, key: &str) -> Vec<HarnessCandidate> {
        self.roles
            .get(key)
            .and_then(|spec| spec.to_candidates(key).ok())
            .unwrap_or_default()
    }

    /// Resolve effective candidates for `task_name` with strict precedence:
    /// 1. `host_override[role]` (`projects.toml`)
    /// 2. `repo_models[role]` (`.tsf.toml` pinned at trusted `base_sha`)
    /// 3. For `decision_proposer`/`decision_challenger`, also check `decision_arbiter`
    /// 4. `host_override["default"]`
    /// 5. `repo_models["default"]`
    ///
    /// Returns an empty `Vec` when neither host nor repo configures a model for this stage,
    /// preserving TSF's default routing policy unchanged.
    pub fn resolve_layered(
        host_override: Option<&Self>,
        repo_models: Option<&Self>,
        task_name: Option<&str>,
    ) -> Vec<HarnessCandidate> {
        let mut lookup_keys: Vec<&str> = Vec::new();
        if let Some(raw) = task_name
            && let Some(canon) = Self::canonical_role_key(raw)
        {
            lookup_keys.push(canon);
            if matches!(canon, "decision_proposer" | "decision_challenger") {
                lookup_keys.push("decision_arbiter");
            } else if canon == "design_step_back" {
                lookup_keys.push("rework_escalation");
                lookup_keys.push("rework");
            } else if canon == "rework_escalation" {
                lookup_keys.push("rework");
            }
        }

        for key in &lookup_keys {
            if let Some(host) = host_override {
                let c = host.candidates_for_key(key);
                if !c.is_empty() {
                    return c;
                }
            }
            if let Some(repo) = repo_models {
                let c = repo.candidates_for_key(key);
                if !c.is_empty() {
                    return c;
                }
            }
        }

        if let Some(host) = host_override {
            let c = host.candidates_for_key("default");
            if !c.is_empty() {
                return c;
            }
        }
        if let Some(repo) = repo_models {
            let c = repo.candidates_for_key("default");
            if !c.is_empty() {
                return c;
            }
        }

        Vec::new()
    }
}

/// Per-window quota measurement from `agy usage --json` or Claude `rate_limit_event`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuotaWindowSnapshot {
    pub id: String,
    pub window: String,
    pub remaining_fraction: f64,
    pub resets_at_ms: Option<u64>,
}

/// Normalized quota state for one subscription pool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuotaSnapshot {
    pub pool: QuotaPool,
    /// Minimum remaining fraction `[0.0, 1.0]` across windows in this pool, if known.
    pub remaining_fraction: Option<f64>,
    #[serde(default)]
    pub windows: Vec<QuotaWindowSnapshot>,
    /// True when the CLI explicitly rejected requests (`rate_limit_info.status == "rejected"`)
    /// or remaining fraction has dropped to `<= 0.0`.
    pub rejected: bool,
    /// Earliest known quota reset timestamp in Unix epoch milliseconds.
    pub resets_at_ms: Option<u64>,
    /// Observation timestamp in Unix epoch milliseconds.
    pub observed_at_ms: u64,
}

impl QuotaSnapshot {
    /// Returns true if this pool has usable headroom at or above `reserve_pct` (`0..=100`).
    pub fn has_headroom(&self, reserve_pct: u8) -> bool {
        if self.rejected {
            return false;
        }
        match self.remaining_fraction {
            Some(frac) => {
                if !frac.is_finite() || frac <= 0.0 {
                    return false;
                }
                let threshold = f64::from(reserve_pct) / 100.0;
                frac + 1e-9 >= threshold
            }
            None => true,
        }
    }

    /// Time-aware headroom check: expires stale exhausted/rejected snapshots once wall-clock
    /// `now_ms` has advanced past a `resets_at_ms` that was strictly in the future when observed.
    pub fn has_headroom_at(&self, reserve_pct: u8, now_ms: u64) -> bool {
        if self.has_headroom(reserve_pct) {
            return true;
        }
        self.resets_at_ms
            .is_some_and(|reset| reset > self.observed_at_ms && now_ms >= reset)
    }
}

/// Configurable per-pool interactive quota reserves (ADR-0006 defaults: 15% / 0% / 0% / 0%).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaReserves {
    pub agy_gemini_pct: u8,
    pub claude_max_pct: u8,
    pub agy_3p_pct: u8,
    #[serde(default)]
    pub codex_chatgpt_pct: u8,
}

impl Default for QuotaReserves {
    fn default() -> Self {
        Self {
            agy_gemini_pct: 15,
            claude_max_pct: 0,
            agy_3p_pct: 0,
            codex_chatgpt_pct: 0,
        }
    }
}

impl From<&CapacityHostConfig> for QuotaReserves {
    fn from(cfg: &CapacityHostConfig) -> Self {
        Self {
            agy_gemini_pct: cfg.reserve_pct_agy_gemini,
            claude_max_pct: cfg.reserve_pct_claude_max,
            agy_3p_pct: cfg.reserve_pct_agy_3p,
            codex_chatgpt_pct: cfg.reserve_pct_codex_chatgpt,
        }
    }
}

impl QuotaReserves {
    pub const fn reserve_pct_for(&self, pool: QuotaPool) -> u8 {
        match pool {
            QuotaPool::AgyGemini => self.agy_gemini_pct,
            QuotaPool::ClaudeMax => self.claude_max_pct,
            QuotaPool::Agy3p => self.agy_3p_pct,
            QuotaPool::CodexChatgpt => self.codex_chatgpt_pct,
        }
    }
}

/// Current coordinator concurrency and quota snapshot state for deterministic routing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HarnessAvailability {
    pub agy_in_flight: u32,
    pub claude_in_flight: u32,
    #[serde(default)]
    pub codex_in_flight: u32,
    pub max_concurrent_agy: u32,
    pub max_concurrent_claude: u32,
    #[serde(default = "default_availability_max_concurrent_codex")]
    pub max_concurrent_codex: u32,
    pub quotas: BTreeMap<QuotaPool, QuotaSnapshot>,
    pub reserves: QuotaReserves,
}

const fn default_availability_max_concurrent_codex() -> u32 {
    crate::capacity::DEFAULT_MAX_CONCURRENT_CODEX
}

/// Reason why no candidate in a routing tier could be dispatched immediately.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RoutingError {
    #[error("all eligible harness quota pools are exhausted or below reserve")]
    QuotaExhausted { earliest_reset_ms: Option<u64> },

    #[error("all eligible harnesses are currently at concurrency capacity")]
    ConcurrencySaturated,
}

impl RoutingError {
    /// Map routing error into `(FailureBucket, FaultCode)` when it represents a PolicyStop.
    pub const fn classification(&self) -> Option<(FailureBucket, FaultCode)> {
        match self {
            Self::QuotaExhausted { .. } => {
                Some((FailureBucket::PolicyStop, FaultCode::QuotaExhausted))
            }
            Self::ConcurrencySaturated => None,
        }
    }
}

/// Enumerate the ordered fallback candidates for a capability tier under the legacy dual-CLI
/// policy (preserved for replay compatibility with pre-`codex-astra-routing-v1` histories).
pub fn tier_candidates(tier: RoutingTier) -> Vec<HarnessCandidate> {
    tier_candidates_for_policy(tier, RoutingPolicyVersion::LegacyDualCli)
}

/// Enumerate the ordered fallback candidates for a capability tier under `policy` (ADR-0006, `#91`).
pub fn tier_candidates_for_policy(
    tier: RoutingTier,
    policy: RoutingPolicyVersion,
) -> Vec<HarnessCandidate> {
    match policy {
        RoutingPolicyVersion::LegacyDualCli => match tier {
            RoutingTier::Standard => vec![
                HarnessCandidate::new(
                    HarnessKind::Agy,
                    "gemini-4-neon-high",
                    ReasoningEffort::High,
                    ModelFamily::Gemini,
                    QuotaPool::AgyGemini,
                ),
                HarnessCandidate::new(
                    HarnessKind::Claude,
                    "opus",
                    ReasoningEffort::High,
                    ModelFamily::Claude,
                    QuotaPool::ClaudeMax,
                ),
                HarnessCandidate::new(
                    HarnessKind::Agy,
                    "claude-opus-5-5-high",
                    ReasoningEffort::High,
                    ModelFamily::Claude,
                    QuotaPool::Agy3p,
                ),
            ],
            RoutingTier::Heavy => vec![
                HarnessCandidate::new(
                    HarnessKind::Agy,
                    "gemini-4-carbon-high",
                    ReasoningEffort::High,
                    ModelFamily::Gemini,
                    QuotaPool::AgyGemini,
                ),
                HarnessCandidate::new(
                    HarnessKind::Claude,
                    "fable",
                    ReasoningEffort::High,
                    ModelFamily::Claude,
                    QuotaPool::ClaudeMax,
                ),
                HarnessCandidate::new(
                    HarnessKind::Claude,
                    "opus",
                    ReasoningEffort::High,
                    ModelFamily::Claude,
                    QuotaPool::ClaudeMax,
                ),
                HarnessCandidate::new(
                    HarnessKind::Agy,
                    "claude-opus-5-5-high",
                    ReasoningEffort::High,
                    ModelFamily::Claude,
                    QuotaPool::Agy3p,
                ),
            ],
            RoutingTier::DecisionProposer => vec![HarnessCandidate::new(
                HarnessKind::Agy,
                "gemini-4-carbon-high",
                ReasoningEffort::High,
                ModelFamily::Gemini,
                QuotaPool::AgyGemini,
            )],
            RoutingTier::CrossFamilyBrake {
                coded_by: ModelFamily::Gemini,
                heavy_origin: false,
            } => vec![
                HarnessCandidate::new(
                    HarnessKind::Claude,
                    "opus",
                    ReasoningEffort::High,
                    ModelFamily::Claude,
                    QuotaPool::ClaudeMax,
                ),
                HarnessCandidate::new(
                    HarnessKind::Agy,
                    "claude-opus-5-5-high",
                    ReasoningEffort::High,
                    ModelFamily::Claude,
                    QuotaPool::Agy3p,
                ),
            ],
            RoutingTier::CrossFamilyBrake {
                coded_by: ModelFamily::Gemini,
                heavy_origin: true,
            } => vec![
                HarnessCandidate::new(
                    HarnessKind::Claude,
                    "fable",
                    ReasoningEffort::High,
                    ModelFamily::Claude,
                    QuotaPool::ClaudeMax,
                ),
                HarnessCandidate::new(
                    HarnessKind::Claude,
                    "opus",
                    ReasoningEffort::High,
                    ModelFamily::Claude,
                    QuotaPool::ClaudeMax,
                ),
                HarnessCandidate::new(
                    HarnessKind::Agy,
                    "claude-opus-5-5-high",
                    ReasoningEffort::High,
                    ModelFamily::Claude,
                    QuotaPool::Agy3p,
                ),
            ],
            RoutingTier::CrossFamilyBrake {
                coded_by: ModelFamily::Claude | ModelFamily::OpenAi,
                heavy_origin: _,
            } => vec![HarnessCandidate::new(
                HarnessKind::Agy,
                "gemini-4-carbon-high",
                ReasoningEffort::High,
                ModelFamily::Gemini,
                QuotaPool::AgyGemini,
            )],
        },
        RoutingPolicyVersion::CodexAstraMediumV1 => match tier {
            RoutingTier::Standard => vec![
                HarnessCandidate::new(
                    HarnessKind::Agy,
                    "gemini-4-neon-high",
                    ReasoningEffort::High,
                    ModelFamily::Gemini,
                    QuotaPool::AgyGemini,
                ),
                HarnessCandidate::new(
                    HarnessKind::Codex,
                    "gpt-6.3-astra",
                    ReasoningEffort::Medium,
                    ModelFamily::OpenAi,
                    QuotaPool::CodexChatgpt,
                ),
            ],
            RoutingTier::Heavy => vec![
                HarnessCandidate::new(
                    HarnessKind::Agy,
                    "gemini-4-carbon-high",
                    ReasoningEffort::High,
                    ModelFamily::Gemini,
                    QuotaPool::AgyGemini,
                ),
                HarnessCandidate::new(
                    HarnessKind::Codex,
                    "gpt-6.3-astra",
                    ReasoningEffort::Medium,
                    ModelFamily::OpenAi,
                    QuotaPool::CodexChatgpt,
                ),
            ],
            RoutingTier::DecisionProposer => vec![HarnessCandidate::new(
                HarnessKind::Agy,
                "gemini-4-carbon-high",
                ReasoningEffort::High,
                ModelFamily::Gemini,
                QuotaPool::AgyGemini,
            )],
            RoutingTier::CrossFamilyBrake {
                coded_by: ModelFamily::Gemini,
                heavy_origin: _,
            } => vec![HarnessCandidate::new(
                HarnessKind::Codex,
                "gpt-6.3-astra",
                ReasoningEffort::Medium,
                ModelFamily::OpenAi,
                QuotaPool::CodexChatgpt,
            )],
            RoutingTier::CrossFamilyBrake {
                coded_by: ModelFamily::OpenAi | ModelFamily::Claude,
                heavy_origin: _,
            } => vec![HarnessCandidate::new(
                HarnessKind::Agy,
                "gemini-4-carbon-high",
                ReasoningEffort::High,
                ModelFamily::Gemini,
                QuotaPool::AgyGemini,
            )],
        },
        RoutingPolicyVersion::NeonAstraHighV2 => match tier {
            RoutingTier::Standard | RoutingTier::Heavy => vec![
                HarnessCandidate::new(
                    HarnessKind::Agy,
                    "gemini-4-neon-high",
                    ReasoningEffort::High,
                    ModelFamily::Gemini,
                    QuotaPool::AgyGemini,
                ),
                HarnessCandidate::new(
                    HarnessKind::Codex,
                    "gpt-6.3-astra",
                    ReasoningEffort::High,
                    ModelFamily::OpenAi,
                    QuotaPool::CodexChatgpt,
                ),
            ],
            RoutingTier::DecisionProposer => vec![HarnessCandidate::new(
                HarnessKind::Agy,
                "gemini-4-neon-high",
                ReasoningEffort::High,
                ModelFamily::Gemini,
                QuotaPool::AgyGemini,
            )],
            RoutingTier::CrossFamilyBrake {
                coded_by: ModelFamily::Gemini,
                heavy_origin: _,
            } => vec![HarnessCandidate::new(
                HarnessKind::Codex,
                "gpt-6.3-astra",
                ReasoningEffort::High,
                ModelFamily::OpenAi,
                QuotaPool::CodexChatgpt,
            )],
            RoutingTier::CrossFamilyBrake {
                coded_by: ModelFamily::OpenAi | ModelFamily::Claude,
                heavy_origin: _,
            } => vec![HarnessCandidate::new(
                HarnessKind::Agy,
                "gemini-4-neon-high",
                ReasoningEffort::High,
                ModelFamily::Gemini,
                QuotaPool::AgyGemini,
            )],
        },
        RoutingPolicyVersion::NeonClaudeOpus56MediumV3 => match tier {
            RoutingTier::Standard | RoutingTier::Heavy => vec![
                HarnessCandidate::new(
                    HarnessKind::Agy,
                    "gemini-4-neon-high",
                    ReasoningEffort::High,
                    ModelFamily::Gemini,
                    QuotaPool::AgyGemini,
                ),
                HarnessCandidate::new(
                    HarnessKind::Claude,
                    "claude-opus-5-6",
                    ReasoningEffort::Medium,
                    ModelFamily::Claude,
                    QuotaPool::ClaudeMax,
                ),
            ],
            RoutingTier::DecisionProposer => vec![HarnessCandidate::new(
                HarnessKind::Agy,
                "gemini-4-neon-high",
                ReasoningEffort::High,
                ModelFamily::Gemini,
                QuotaPool::AgyGemini,
            )],
            RoutingTier::CrossFamilyBrake {
                coded_by: ModelFamily::Gemini,
                heavy_origin: _,
            } => vec![HarnessCandidate::new(
                HarnessKind::Claude,
                "claude-opus-5-6",
                ReasoningEffort::Medium,
                ModelFamily::Claude,
                QuotaPool::ClaudeMax,
            )],
            RoutingTier::CrossFamilyBrake {
                coded_by: ModelFamily::Claude | ModelFamily::OpenAi,
                heavy_origin: _,
            } => vec![HarnessCandidate::new(
                HarnessKind::Agy,
                "gemini-4-neon-high",
                ReasoningEffort::High,
                ModelFamily::Gemini,
                QuotaPool::AgyGemini,
            )],
        },
    }
}

/// Return the preferred coordinator [`CliSlotKind`] for a capability tier under the legacy policy.
pub fn preferred_cli_slot(tier: RoutingTier) -> CliSlotKind {
    preferred_cli_slot_for_policy(tier, RoutingPolicyVersion::LegacyDualCli)
}

/// Return the preferred coordinator [`CliSlotKind`] for a capability tier under `policy`.
pub fn preferred_cli_slot_for_policy(
    tier: RoutingTier,
    policy: RoutingPolicyVersion,
) -> CliSlotKind {
    tier_candidates_for_policy(tier, policy)
        .first()
        .map(|c| c.harness.cli_slot())
        .unwrap_or(CliSlotKind::Agy)
}

/// Return the first alternate coordinator [`CliSlotKind`] distinct from `preferred` under `policy`.
pub fn fallback_cli_slot_for_policy(
    tier: RoutingTier,
    policy: RoutingPolicyVersion,
    preferred: CliSlotKind,
) -> Option<CliSlotKind> {
    tier_candidates_for_policy(tier, policy)
        .into_iter()
        .map(|c| c.harness.cli_slot())
        .find(|&slot| slot != preferred)
}

/// Select the first eligible candidate in `tier` under the legacy policy.
pub fn select_harness(
    tier: RoutingTier,
    availability: &HarnessAvailability,
) -> Result<HarnessCandidate, RoutingError> {
    select_harness_for_policy(tier, availability, RoutingPolicyVersion::LegacyDualCli, None)
}

/// Select the first eligible candidate from an explicit ordered candidate list, honoring
/// concurrency caps and time-aware quota reserves.
pub fn select_harness_from_candidates(
    candidates: &[HarnessCandidate],
    availability: &HarnessAvailability,
    now_ms: Option<u64>,
) -> Result<HarnessCandidate, RoutingError> {
    let mut any_had_quota = false;
    let mut earliest_reset_ms: Option<u64> = None;

    for candidate in candidates {
        let reserve_pct = availability.reserves.reserve_pct_for(candidate.pool);
        let quota_ok = match availability.quotas.get(&candidate.pool) {
            Some(snapshot) => {
                let ok = match now_ms {
                    Some(now) => snapshot.has_headroom_at(reserve_pct, now),
                    None => snapshot.has_headroom(reserve_pct),
                };
                if !ok && let Some(reset) = snapshot.resets_at_ms {
                    earliest_reset_ms = Some(match earliest_reset_ms {
                        Some(current) => current.min(reset),
                        None => reset,
                    });
                }
                ok
            }
            None => true,
        };

        if !quota_ok {
            continue;
        }
        any_had_quota = true;

        let slot_ok = match candidate.harness {
            HarnessKind::Agy => availability.agy_in_flight < availability.max_concurrent_agy,
            HarnessKind::Claude => {
                availability.claude_in_flight < availability.max_concurrent_claude
            }
            HarnessKind::Codex => {
                availability.codex_in_flight < availability.max_concurrent_codex
            }
        };
        if slot_ok {
            return Ok(candidate.clone());
        }
    }

    if any_had_quota {
        Err(RoutingError::ConcurrencySaturated)
    } else {
        Err(RoutingError::QuotaExhausted { earliest_reset_ms })
    }
}

/// Select the first eligible candidate in `tier` under `policy` honoring concurrency caps and
/// time-aware quota reserves (when `now_ms` is `Some`, expired exhausted snapshots auto-recover).
pub fn select_harness_for_policy(
    tier: RoutingTier,
    availability: &HarnessAvailability,
    policy: RoutingPolicyVersion,
    now_ms: Option<u64>,
) -> Result<HarnessCandidate, RoutingError> {
    let candidates = tier_candidates_for_policy(tier, policy);
    select_harness_from_candidates(&candidates, availability, now_ms)
}

/// Outcome of authoritative slot-aware candidate selection (`#91`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlotSelectionOutcome {
    /// Selected candidate matches the coordinator's granted CLI slot; safe to execute immediately.
    Execute(HarnessCandidate),
    /// Granted CLI slot's pool lacks quota headroom, while `target_slot` has an eligible fallback
    /// candidate — caller must release/rebind its lease through `CoordinatorWorkflow` first!
    RebindSlot {
        target_slot: CliSlotKind,
        candidate: HarnessCandidate,
    },
}

/// Select an eligible candidate from an explicit ordered candidate list while strictly honoring
/// `granted_slot` so fallback transitions never bypass `CoordinatorWorkflow`'s per-CLI caps.
pub fn select_harness_for_granted_slot_from_candidates(
    candidates: &[HarnessCandidate],
    availability: &HarnessAvailability,
    granted_slot: Option<CliSlotKind>,
    now_ms: Option<u64>,
) -> Result<SlotSelectionOutcome, RoutingError> {
    let mut earliest_reset_ms: Option<u64> = None;
    let mut first_other_slot: Option<HarnessCandidate> = None;

    for candidate in candidates {
        let reserve_pct = availability.reserves.reserve_pct_for(candidate.pool);
        let quota_ok = match availability.quotas.get(&candidate.pool) {
            Some(snapshot) => {
                let ok = match now_ms {
                    Some(now) => snapshot.has_headroom_at(reserve_pct, now),
                    None => snapshot.has_headroom(reserve_pct),
                };
                if !ok && let Some(reset) = snapshot.resets_at_ms {
                    earliest_reset_ms = Some(match earliest_reset_ms {
                        Some(current) => current.min(reset),
                        None => reset,
                    });
                }
                ok
            }
            None => true,
        };
        if !quota_ok {
            continue;
        }
        match granted_slot {
            Some(slot) if candidate.harness.cli_slot() == slot => {
                return Ok(SlotSelectionOutcome::Execute(candidate.clone()));
            }
            Some(_) => {
                if first_other_slot.is_none() {
                    first_other_slot = Some(candidate.clone());
                }
            }
            None => {
                return Ok(SlotSelectionOutcome::Execute(candidate.clone()));
            }
        }
    }

    if let Some(candidate) = first_other_slot {
        return Ok(SlotSelectionOutcome::RebindSlot {
            target_slot: candidate.harness.cli_slot(),
            candidate,
        });
    }

    Err(RoutingError::QuotaExhausted { earliest_reset_ms })
}

/// Select an eligible candidate while strictly honoring `granted_slot` so fallback transitions can
/// never bypass `CoordinatorWorkflow`'s per-CLI concurrency caps (`#91`).
pub fn select_harness_for_granted_slot(
    tier: RoutingTier,
    availability: &HarnessAvailability,
    policy: RoutingPolicyVersion,
    granted_slot: Option<CliSlotKind>,
    now_ms: Option<u64>,
) -> Result<SlotSelectionOutcome, RoutingError> {
    let candidates = tier_candidates_for_policy(tier, policy);
    select_harness_for_granted_slot_from_candidates(&candidates, availability, granted_slot, now_ms)
}

/// Pure, deterministic description of a CLI subprocess invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub env_set: BTreeMap<String, String>,
    pub env_unset: BTreeSet<String>,
    /// Optional guest file path redirected to the CLI's stdin (`exec ... < '<stdin_file>'`)
    /// so `codex exec ... -` reads prompts of arbitrary size without extra wrapper shells (`#92`).
    #[serde(default)]
    pub stdin_file: Option<String>,
}

/// Parameters for building a headless `claude -p` invocation (spec §1.5, ADR-0006).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaudeInvocationSpec {
    /// Binary path/name (defaults to `"claude"`).
    pub program: Option<String>,
    pub model: String,
    pub effort: ReasoningEffort,
    pub autocompact_tokens: u32,
    pub append_system_prompt_file: Option<String>,
    pub mcp_config_path: Option<String>,
    pub strict_mcp_config: bool,
    pub settings_path: Option<String>,
    pub json_schema: Option<String>,
    pub plugin_dirs: Vec<String>,
    pub prompt: String,
    pub run_deadline_epoch: Option<u64>,
    pub extra_env: BTreeMap<String, String>,
}

impl ClaudeInvocationSpec {
    /// Construct a minimal headless `claude` spec with factory defaults (`--effort high`, `--autocompact 400000`).
    pub fn new(model: impl Into<String>, prompt: impl Into<String>) -> Self {
        Self {
            program: None,
            model: model.into(),
            effort: ReasoningEffort::High,
            autocompact_tokens: CLAUDE_DEFAULT_AUTOCOMPACT_TOKENS,
            append_system_prompt_file: None,
            mcp_config_path: None,
            strict_mcp_config: true,
            settings_path: None,
            json_schema: None,
            plugin_dirs: Vec::new(),
            prompt: prompt.into(),
            run_deadline_epoch: None,
            extra_env: BTreeMap::new(),
        }
    }
}

/// Parameters for building a headless `agy` invocation (spec §1.5, ADR-0006).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgyInvocationSpec {
    /// Binary path/name (defaults to `"agy"`).
    pub program: Option<String>,
    pub model: String,
    pub effort: ReasoningEffort,
    pub print_timeout_secs: u32,
    pub log_file: Option<String>,
    pub auto_compact_override: String,
    pub json_schema_path: Option<String>,
    pub prompt: String,
    pub run_deadline_epoch: Option<u64>,
    pub extra_env: BTreeMap<String, String>,
}

impl AgyInvocationSpec {
    /// Construct a minimal headless `agy` spec with factory defaults (`--effort high`, `400K` compaction).
    pub fn new(
        model: impl Into<String>,
        print_timeout_secs: u32,
        prompt: impl Into<String>,
    ) -> Self {
        Self {
            program: None,
            model: model.into(),
            effort: ReasoningEffort::High,
            print_timeout_secs,
            log_file: None,
            auto_compact_override: AGY_DEFAULT_AUTO_COMPACT_OVERRIDE.to_string(),
            json_schema_path: None,
            prompt: prompt.into(),
            run_deadline_epoch: None,
            extra_env: BTreeMap::new(),
        }
    }
}

fn is_forbidden_runner_env(key: &str) -> bool {
    FORBIDDEN_RUNNER_ENV_VARS.contains(&key)
}

/// Build the exact headless `claude -p` command specification (spec §1.5, ADR-0006).
///
/// Guarantees:
/// - Never passes `--bare` (preserves Max OAuth and lifecycle hooks).
/// - Passes `--autocompact` (default `400000`) and omits `CLAUDE_CODE_DISABLE_1M_CONTEXT`.
/// - Unsets `CLAUDE_CODE_ENABLE_TELEMETRY` and all in-Runner `OTEL_*` variables.
pub fn build_claude_command(spec: &ClaudeInvocationSpec) -> CommandSpec {
    let mut args = vec![
        "-p".to_string(),
        "--verbose".to_string(),
        "--output-format".to_string(),
        "stream-json".to_string(),
        "--include-hook-events".to_string(),
        "--forward-subagent-text".to_string(),
        "--dangerously-skip-permissions".to_string(),
        "--permission-prompts".to_string(),
        "none".to_string(),
        "--setting-sources".to_string(),
        "user,project,local".to_string(),
        "--disallowedTools".to_string(),
        CLAUDE_HEADLESS_DISALLOWED_TOOLS.to_string(),
        "--model".to_string(),
        spec.model.clone(),
        "--effort".to_string(),
        spec.effort.as_str().to_string(),
        "--autocompact".to_string(),
        spec.autocompact_tokens.to_string(),
        "--exclude-dynamic-system-prompt-sections".to_string(),
    ];

    if let Some(sys_prompt_file) = &spec.append_system_prompt_file {
        args.push("--append-system-prompt-file".to_string());
        args.push(sys_prompt_file.clone());
    }

    if let Some(mcp_config_path) = &spec.mcp_config_path {
        if spec.strict_mcp_config {
            args.push("--strict-mcp-config".to_string());
        }
        args.push("--mcp-config".to_string());
        args.push(mcp_config_path.clone());
    }

    if let Some(settings_path) = &spec.settings_path {
        args.push("--settings".to_string());
        args.push(settings_path.clone());
    }

    if let Some(json_schema) = &spec.json_schema {
        args.push("--json-schema".to_string());
        args.push(json_schema.clone());
    }

    for plugin_dir in &spec.plugin_dirs {
        args.push("--plugin-dir".to_string());
        args.push(plugin_dir.clone());
    }

    args.push(spec.prompt.clone());

    let mut env_set = BTreeMap::new();
    for (k, v) in &spec.extra_env {
        if !is_forbidden_runner_env(k) {
            env_set.insert(k.clone(), v.clone());
        }
    }
    env_set.insert(
        "CLAUDE_CODE_PRINT_BG_WAIT_CEILING_MS".to_string(),
        "15000".to_string(),
    );
    env_set.insert("BASH_MAX_TIMEOUT_MS".to_string(), "300000".to_string());
    env_set.insert("CLAUDE_CODE_DISABLE_CRON".to_string(), "1".to_string());
    env_set.insert("DISABLE_AUTOUPDATER".to_string(), "1".to_string());
    if let Some(deadline) = spec.run_deadline_epoch {
        env_set.insert("TSF_RUN_DEADLINE_EPOCH".to_string(), deadline.to_string());
    }

    let mut env_unset = BTreeSet::new();
    for forbidden in FORBIDDEN_RUNNER_ENV_VARS {
        env_unset.insert((*forbidden).to_string());
    }

    CommandSpec {
        program: spec.program.clone().unwrap_or_else(|| "claude".to_string()),
        args,
        env_set,
        env_unset,
        stdin_file: None,
    }
}

/// Build the exact headless `agy` command specification (spec §1.5, ADR-0006).
///
/// Guarantees:
/// - Always binds the prompt directly as `-p=<prompt>` (never bare `-p`, avoiding exit-`2`).
/// - Sets `AGY_CLI_AUTO_COMPACT_OVERRIDE` (default `400K`) and `AGY_CLI_DISABLE_AUTO_UPDATE=true`.
/// - Explicitly unsets `DBUS_SESSION_BUS_ADDRESS` and all in-Runner `OTEL_*` / forbidden env vars.
pub fn build_agy_command(spec: &AgyInvocationSpec) -> CommandSpec {
    let mut args = vec![
        "--output-format".to_string(),
        "stream-json".to_string(),
        "--dangerously-skip-permissions".to_string(),
        "--print-timeout".to_string(),
        format!("{}s", spec.print_timeout_secs),
    ];

    if let Some(log_file) = &spec.log_file {
        args.push("--log-file".to_string());
        args.push(log_file.clone());
    }

    args.push("--model".to_string());
    args.push(spec.model.clone());
    args.push("--effort".to_string());
    args.push(spec.effort.as_str().to_string());
    args.push("--settings".to_string());
    args.push(AGY_HEADLESS_SETTINGS_JSON.to_string());

    if let Some(json_schema_path) = &spec.json_schema_path {
        args.push("--json-schema".to_string());
        args.push(json_schema_path.clone());
    }

    // Critical wire invariant: `agy` parses `-p` as a string option; always attach `=<prompt>` directly.
    args.push(format!("-p={}", spec.prompt));

    let mut env_set = BTreeMap::new();
    for (k, v) in &spec.extra_env {
        if !is_forbidden_runner_env(k) && k != "DBUS_SESSION_BUS_ADDRESS" {
            env_set.insert(k.clone(), v.clone());
        }
    }
    env_set.insert(
        "AGY_CLI_AUTO_COMPACT_OVERRIDE".to_string(),
        spec.auto_compact_override.clone(),
    );
    env_set.insert(
        "AGY_CLI_DISABLE_AUTO_UPDATE".to_string(),
        "true".to_string(),
    );
    env_set.insert(
        "AGY_CLI_FORCE_FILE_TOKEN_STORAGE".to_string(),
        "true".to_string(),
    );
    if let Some(deadline) = spec.run_deadline_epoch {
        env_set.insert("TSF_RUN_DEADLINE_EPOCH".to_string(), deadline.to_string());
    }

    let mut env_unset = BTreeSet::new();
    env_unset.insert("DBUS_SESSION_BUS_ADDRESS".to_string());
    for forbidden in FORBIDDEN_RUNNER_ENV_VARS {
        env_unset.insert((*forbidden).to_string());
    }

    CommandSpec {
        program: spec.program.clone().unwrap_or_else(|| "agy".to_string()),
        args,
        env_set,
        env_unset,
        stdin_file: None,
    }
}

/// Parameters for building a headless `codex exec --json` invocation (ADR-0006 amendment, `#91`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodexInvocationSpec {
    /// Binary path/name (defaults to `"codex"`).
    pub program: Option<String>,
    pub model: String,
    pub effort: ReasoningEffort,
    pub codex_home: Option<String>,
    pub prompt_file: Option<String>,
    pub output_schema_path: Option<String>,
    pub output_last_message_path: Option<String>,
    pub run_deadline_epoch: Option<u64>,
    pub extra_env: BTreeMap<String, String>,
}

impl CodexInvocationSpec {
    /// Construct a minimal headless `codex exec` spec with Astra 6.3 Medium defaults.
    pub fn new(model: impl Into<String>) -> Self {
        Self {
            program: None,
            model: model.into(),
            effort: ReasoningEffort::Medium,
            codex_home: None,
            prompt_file: None,
            output_schema_path: None,
            output_last_message_path: None,
            run_deadline_epoch: None,
            extra_env: BTreeMap::new(),
        }
    }
}

/// Environment variables specifically forbidden for ChatGPT-OAuth `codex exec` Runners (`#91`).
pub const CODEX_FORBIDDEN_ENV_VARS: &[&str] = &[
    "OPENAI_API_KEY",
    "CODEX_API_KEY",
    "OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE",
];

/// Build the exact headless `codex exec --json` command specification (ADR-0006 amendment, `#91`).
///
/// Guarantees:
/// - Passes `-` so the prompt is piped via stdin and closed immediately (avoiding `ARG_MAX` and
///   non-TTY stdin hangs).
/// - Never passes `--trust` (untrusted repo `.codex/{config.toml,hooks.json}` stay blocked).
/// - Passes `--strict-config`, `--dangerously-bypass-approvals-and-sandbox`,
///   `--dangerously-bypass-hook-trust`, `--ephemeral`, `--color never`.
/// - Explicitly unsets `OPENAI_API_KEY`, `CODEX_API_KEY`, and all `FORBIDDEN_RUNNER_ENV_VARS`.
pub fn build_codex_command(spec: &CodexInvocationSpec) -> CommandSpec {
    let mut args = vec![
        "exec".to_string(),
        "--json".to_string(),
        "--strict-config".to_string(),
        "--dangerously-bypass-approvals-and-sandbox".to_string(),
        "--dangerously-bypass-hook-trust".to_string(),
        "--ephemeral".to_string(),
        "--color".to_string(),
        "never".to_string(),
        "--model".to_string(),
        spec.model.clone(),
    ];

    if let Some(schema_path) = &spec.output_schema_path {
        args.push("--output-schema".to_string());
        args.push(schema_path.clone());
    }
    if let Some(out_path) = &spec.output_last_message_path {
        args.push("-o".to_string());
        args.push(out_path.clone());
    }
    // Always read prompt from stdin and close EOF cleanly (`#92`).
    args.push("-".to_string());

    let mut env_set = BTreeMap::new();
    for (k, v) in &spec.extra_env {
        if !is_forbidden_runner_env(k) && !CODEX_FORBIDDEN_ENV_VARS.contains(&k.as_str()) {
            env_set.insert(k.clone(), v.clone());
        }
    }
    if let Some(codex_home) = &spec.codex_home {
        env_set.insert("CODEX_HOME".to_string(), codex_home.clone());
    }
    if let Some(deadline) = spec.run_deadline_epoch {
        env_set.insert("TSF_RUN_DEADLINE_EPOCH".to_string(), deadline.to_string());
    }

    let mut env_unset = BTreeSet::new();
    for forbidden in FORBIDDEN_RUNNER_ENV_VARS
        .iter()
        .chain(CODEX_FORBIDDEN_ENV_VARS.iter())
    {
        env_unset.insert((*forbidden).to_string());
    }

    CommandSpec {
        program: spec.program.clone().unwrap_or_else(|| "codex".to_string()),
        args,
        env_set,
        env_unset,
        stdin_file: spec.prompt_file.clone(),
    }
}

/// Token and cost accounting normalized across `claude`, `agy`, and `codex` runs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct UsageStats {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub thinking_tokens: u64,
    pub cache_read_tokens: u64,
    pub cache_creation_tokens: u64,
    pub total_tokens: u64,
    pub cost_usd: Option<f64>,
}

/// Typed failure normalized from a CLI stream, hooks log, stderr, or exit status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessFailure {
    pub bucket: FailureBucket,
    pub fault_code: FaultCode,
    pub message: String,
    pub resets_at_ms: Option<u64>,
    pub retry_after_secs: Option<u64>,
}

impl HarnessFailure {
    pub fn new(fault_code: FaultCode, message: impl Into<String>) -> Self {
        Self {
            bucket: fault_code.bucket(),
            fault_code,
            message: message.into(),
            resets_at_ms: None,
            retry_after_secs: None,
        }
    }

    pub fn with_bucket(
        bucket: FailureBucket,
        fault_code: FaultCode,
        message: impl Into<String>,
    ) -> Self {
        Self {
            bucket,
            fault_code,
            message: message.into(),
            resets_at_ms: None,
            retry_after_secs: None,
        }
    }

    pub fn with_resets_at_ms(mut self, resets_at_ms: Option<u64>) -> Self {
        self.resets_at_ms = resets_at_ms;
        self
    }

    pub fn with_retry_after_secs(mut self, retry_after_secs: Option<u64>) -> Self {
        self.retry_after_secs = retry_after_secs;
        self
    }

    pub const fn classification(&self) -> FailureClassification {
        FailureClassification::new(self.bucket, self.fault_code)
    }
}

/// Terminal outcome of a normalized headless CLI invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HarnessOutcome {
    Success,
    Failure(HarnessFailure),
}

/// Unified CLI-agnostic Run result returned by `ClaudeHarness` and `AgyHarness` (ADR-0006).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HarnessResult {
    pub harness: HarnessKind,
    pub model: Option<String>,
    pub session_id: Option<String>,
    pub cli_version: Option<String>,
    pub num_turns: u32,
    pub duration_ms: Option<u64>,
    pub response_text: String,
    pub structured_output: Option<serde_json::Value>,
    pub usage: UsageStats,
    pub quota_snapshots: Vec<QuotaSnapshot>,
    pub tool_calls: Vec<String>,
    pub terminal_reason: Option<String>,
    pub stop_termination_reason: Option<String>,
    pub outcome: HarnessOutcome,
}

impl HarnessResult {
    pub const fn is_success(&self) -> bool {
        matches!(self.outcome, HarnessOutcome::Success)
    }

    pub fn failure(&self) -> Option<&HarnessFailure> {
        match &self.outcome {
            HarnessOutcome::Success => None,
            HarnessOutcome::Failure(f) => Some(f),
        }
    }
}

#[cfg(test)]
mod decision_proposer_routing_tests {
    use super::*;

    #[test]
    fn decision_proposer_under_neon_astra_v2_pins_gemini_neon_high_without_codex_fallback() {
        let cands = tier_candidates_for_policy(
            RoutingTier::DecisionProposer,
            RoutingPolicyVersion::NeonAstraHighV2,
        );
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].harness, HarnessKind::Agy);
        assert_eq!(cands[0].model, "gemini-4-neon-high");
        assert_eq!(cands[0].effort, ReasoningEffort::High);
        assert_eq!(cands[0].family, ModelFamily::Gemini);
        assert_eq!(cands[0].pool, QuotaPool::AgyGemini);

        assert_eq!(
            preferred_cli_slot_for_policy(
                RoutingTier::DecisionProposer,
                RoutingPolicyVersion::NeonAstraHighV2
            ),
            CliSlotKind::Agy
        );
        assert_eq!(
            fallback_cli_slot_for_policy(
                RoutingTier::DecisionProposer,
                RoutingPolicyVersion::NeonAstraHighV2,
                CliSlotKind::Agy
            ),
            None
        );

        // When AgyGemini quota is exhausted and Codex has full quota, DecisionProposer MUST
        // return QuotaExhausted (NEVER silently fall back to Codex!).
        let mut quotas = BTreeMap::new();
        quotas.insert(
            QuotaPool::AgyGemini,
            QuotaSnapshot {
                pool: QuotaPool::AgyGemini,
                remaining_fraction: Some(0.0),
                windows: vec![],
                rejected: true,
                resets_at_ms: Some(9_000),
                observed_at_ms: 1_000,
            },
        );
        quotas.insert(
            QuotaPool::CodexChatgpt,
            QuotaSnapshot {
                pool: QuotaPool::CodexChatgpt,
                remaining_fraction: Some(1.0),
                windows: vec![],
                rejected: false,
                resets_at_ms: None,
                observed_at_ms: 1_000,
            },
        );
        let avail = HarnessAvailability {
            agy_in_flight: 0,
            claude_in_flight: 0,
            codex_in_flight: 0,
            max_concurrent_agy: 2,
            max_concurrent_claude: 2,
            max_concurrent_codex: 2,
            quotas,
            reserves: QuotaReserves::default(),
        };
        let err = select_harness_for_granted_slot(
            RoutingTier::DecisionProposer,
            &avail,
            RoutingPolicyVersion::NeonAstraHighV2,
            Some(CliSlotKind::Agy),
            Some(2_000),
        )
        .expect_err("Gemini exhaustion must pause/fail closed rather than falling back to Codex");
        assert_eq!(
            err,
            RoutingError::QuotaExhausted {
                earliest_reset_ms: Some(9_000)
            }
        );
    }
}
