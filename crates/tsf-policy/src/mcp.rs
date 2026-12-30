//! Pure, deterministic Role Read/Write Grant Matrix, five-tool MCP `i64`-safe parameter
//! schemas, tagged `RunProposal` variants, DAG cycle verification, path-boundary guards,
//! and artifact magic-byte detection (Spec §1.5, ADR-0006, ADR-0011).
//!
//! Strictly zero-I/O and deterministic (`BTreeMap`/`BTreeSet` only, ADR-0010).
//! Every integer field exposed via `schemars::JsonSchema` uses signed `i64` so `claude`
//! emits zero `unknown format "uint64"` stderr warnings.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::config::RepoConfig;
use crate::contract::VerificationContract;
use crate::feature::{DecisionVerdict, DecisionVerdictProposal};
use crate::wayfinder::WayfinderChildKind;

/// Maximum UTF-8 byte length of a `record_discovery` summary (`1 KiB`, Spec §1.5).
pub const MAX_DISCOVERY_SUMMARY_BYTES: usize = 1024;

/// Maximum per-file artifact size (`4 MiB`, Spec §1.5).
pub const MAX_ARTIFACT_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum aggregate artifact size per Run (`16 MiB`, Spec §1.5).
pub const MAX_ARTIFACT_RUN_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of child tickets in a `DecomposePlan` (`1..=25`, Spec §1.5).
pub const MAX_DECOMPOSE_CHILDREN: usize = 25;

/// Maximum number of proposed tickets in a `ScoutReport` (`<= 3`, Spec §1.5).
pub const MAX_SCOUT_TICKETS: usize = 3;

/// Default maximum screenshot artifacts per Run when `.tsf.toml` does not override it.
pub const DEFAULT_MAX_SCREENSHOTS: usize = 5;

/// Agent Task roles subject to the Rust-enforced Role Read/Write Grant Matrix (Spec §1.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentTaskRole {
    Implement,
    Rework,
    AutomatedReview,
    JudgementCallArbiter,
    Simplify,
    AdversarialVerify,
    Explore,
    Decompose,
    Wayfinder,
    Scout,
    Ratchet,
    Retro,
    PublicRelease,
    Inception,
    UpstreamAssess,
    Optimize,
    ReleasePrep,
    DecisionArbiter,
    ReleaseSteward,
    DesignStepBack,
}

impl AgentTaskRole {
    /// Complete ordered list of all `AgentTaskRole` variants.
    pub const ALL: [Self; 20] = [
        Self::Implement,
        Self::Rework,
        Self::AutomatedReview,
        Self::JudgementCallArbiter,
        Self::Simplify,
        Self::AdversarialVerify,
        Self::Explore,
        Self::Decompose,
        Self::Wayfinder,
        Self::Scout,
        Self::Ratchet,
        Self::Retro,
        Self::PublicRelease,
        Self::Inception,
        Self::UpstreamAssess,
        Self::Optimize,
        Self::ReleasePrep,
        Self::DecisionArbiter,
        Self::ReleaseSteward,
        Self::DesignStepBack,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Implement => "implement",
            Self::Rework => "rework",
            Self::AutomatedReview => "automated_review",
            Self::JudgementCallArbiter => "judgement_call_arbiter",
            Self::Simplify => "simplify",
            Self::AdversarialVerify => "adversarial_verify",
            Self::Explore => "explore",
            Self::Decompose => "decompose",
            Self::Wayfinder => "wayfinder",
            Self::Scout => "scout",
            Self::Ratchet => "ratchet",
            Self::Retro => "retro",
            Self::PublicRelease => "public_release",
            Self::Inception => "inception",
            Self::UpstreamAssess => "upstream_assess",
            Self::Optimize => "optimize",
            Self::ReleasePrep => "release_prep",
            Self::DecisionArbiter => "decision_arbiter",
            Self::ReleaseSteward => "release_steward",
            Self::DesignStepBack => "design_step_back",
        }
    }

    /// Parse a canonical `snake_case` role string into an [`AgentTaskRole`].
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "implement" => Some(Self::Implement),
            "rework" => Some(Self::Rework),
            "automated_review" => Some(Self::AutomatedReview),
            "judgement_call_arbiter" => Some(Self::JudgementCallArbiter),
            "simplify" => Some(Self::Simplify),
            "adversarial_verify" => Some(Self::AdversarialVerify),
            "explore" => Some(Self::Explore),
            "decompose" => Some(Self::Decompose),
            "wayfinder" => Some(Self::Wayfinder),
            "scout" => Some(Self::Scout),
            "ratchet" => Some(Self::Ratchet),
            "retro" => Some(Self::Retro),
            "public_release" => Some(Self::PublicRelease),
            "inception" => Some(Self::Inception),
            "upstream_assess" => Some(Self::UpstreamAssess),
            "optimize" => Some(Self::Optimize),
            "release_prep" => Some(Self::ReleasePrep),
            "decision_arbiter" => Some(Self::DecisionArbiter),
            "release_steward" => Some(Self::ReleaseSteward),
            "design_step_back" => Some(Self::DesignStepBack),
            _ => None,
        }
    }

    /// Return `true` for cold Brakes whose prompt & MCP surface must stay isolated from
    /// agent PR prose, `prior_attempts`, `<project>/discoveries`, and `<project>/ci-health`.
    pub const fn is_cold_brake(self) -> bool {
        matches!(
            self,
            Self::AutomatedReview | Self::JudgementCallArbiter | Self::AdversarialVerify
        )
    }

    /// Return `true` for coding Tasks whose committed git output is mandatory on `CodeChange`
    /// (read-only / cold-Brake Tasks discard any dirty edits on exit).
    pub const fn requires_git_commits(self) -> bool {
        matches!(
            self,
            Self::Implement
                | Self::Rework
                | Self::Ratchet
                | Self::Retro
                | Self::PublicRelease
        )
    }

    /// Return `true` for Tasks whose committed git output (mandatory or optional) must be extracted
    /// as `workspace-<repo>.bundle` before disposable Runner teardown (`Wayfinder` may optionally
    /// commit `GLOSSARY.md`/ADR/spec updates or `research/<slug>` reports on `resolve_ticket`, `#48`;
    /// `Simplify` conditionally commits net-less-code edits when `changed == true`, `#86`;
    /// `Optimize` conditionally commits targeted perf improvements when `status == Optimized`;
    /// `ReleasePrep` conditionally commits Fastlane metadata updates when diff is non-empty).
    pub const fn extracts_git_bundle(self) -> bool {
        self.requires_git_commits()
            || matches!(
                self,
                Self::Wayfinder | Self::Simplify | Self::Optimize | Self::ReleasePrep
            )
    }
}

impl fmt::Display for AgentTaskRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The five Host-Brokered MCP tools exposed by `HostMcpBroker` (Spec §1.5, ADR-0011).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpToolKind {
    GetContext,
    GetCheckLog,
    RecordDiscovery,
    StageArtifact,
    SubmitProposal,
}

impl McpToolKind {
    pub const ALL: [Self; 5] = [
        Self::GetContext,
        Self::GetCheckLog,
        Self::RecordDiscovery,
        Self::StageArtifact,
        Self::SubmitProposal,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GetContext => "get_context",
            Self::GetCheckLog => "get_check_log",
            Self::RecordDiscovery => "record_discovery",
            Self::StageArtifact => "stage_artifact",
            Self::SubmitProposal => "submit_proposal",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "get_context" => Some(Self::GetContext),
            "get_check_log" => Some(Self::GetCheckLog),
            "record_discovery" => Some(Self::RecordDiscovery),
            "stage_artifact" => Some(Self::StageArtifact),
            "submit_proposal" => Some(Self::SubmitProposal),
            _ => None,
        }
    }
}

/// Logical context streams queryable via `get_context` (strictly the 5 Spec §1.5 streams).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ContextStreamKind {
    IssueComments,
    PrThreads,
    Commits,
    Discoveries,
    CiHealth,
}

impl ContextStreamKind {
    pub const ALL: [Self; 5] = [
        Self::IssueComments,
        Self::PrThreads,
        Self::Commits,
        Self::Discoveries,
        Self::CiHealth,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IssueComments => "issue_comments",
            Self::PrThreads => "pr_threads",
            Self::Commits => "commits",
            Self::Discoveries => "discoveries",
            Self::CiHealth => "ci_health",
        }
    }
}

/// Optional thread filter for `get_context`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ContextFilter {
    Unresolved,
    All,
}

/// Rust-enforced Role Read-Grant Matrix for `get_context` (Spec §1.5).
pub const fn can_read_context_stream(role: AgentTaskRole, stream: ContextStreamKind) -> bool {
    match stream {
        ContextStreamKind::IssueComments | ContextStreamKind::Commits => true,

        ContextStreamKind::PrThreads => !role.is_cold_brake(),

        ContextStreamKind::Discoveries => matches!(
            role,
            AgentTaskRole::Implement
                | AgentTaskRole::Rework
                | AgentTaskRole::Simplify
                | AgentTaskRole::Optimize
                | AgentTaskRole::Explore
                | AgentTaskRole::Decompose
                | AgentTaskRole::Wayfinder
                | AgentTaskRole::Scout
                | AgentTaskRole::UpstreamAssess
                | AgentTaskRole::Ratchet
                | AgentTaskRole::Retro
                | AgentTaskRole::ReleasePrep
                | AgentTaskRole::DecisionArbiter
                | AgentTaskRole::ReleaseSteward
                | AgentTaskRole::DesignStepBack
        ),

        ContextStreamKind::CiHealth => matches!(
            role,
            AgentTaskRole::Scout
                | AgentTaskRole::Ratchet
                | AgentTaskRole::Retro
                | AgentTaskRole::ReleaseSteward
        ),
    }
}

/// Internal Role Read-Grant check for agent-authored PR prose injection (Spec §1.5 Role Read-Grant Matrix;
/// never exposed on the MCP `get_context` wire surface).
pub const fn can_read_agent_pr_prose(role: AgentTaskRole) -> bool {
    !role.is_cold_brake()
}

/// Internal Role Read-Grant check for `prior_attempts.md` prompt-packet injection (Spec §1.5 Role Read-Grant Matrix;
/// never exposed on the MCP `get_context` wire surface).
pub const fn can_read_prior_attempts(role: AgentTaskRole) -> bool {
    matches!(
        role,
        AgentTaskRole::Implement
            | AgentTaskRole::Rework
            | AgentTaskRole::DesignStepBack
            | AgentTaskRole::Ratchet
            | AgentTaskRole::Retro
    )
}

/// Rust-enforced Role Tool-Grant Matrix for the five `HostMcpBroker` tools (Spec §1.5).
pub const fn can_call_tool(role: AgentTaskRole, tool: McpToolKind) -> bool {
    match tool {
        McpToolKind::GetContext | McpToolKind::SubmitProposal => true,
        McpToolKind::GetCheckLog => matches!(
            role,
            AgentTaskRole::Implement
                | AgentTaskRole::Rework
                | AgentTaskRole::DesignStepBack
                | AgentTaskRole::Optimize
                | AgentTaskRole::Ratchet
                | AgentTaskRole::Retro
        ),
        McpToolKind::RecordDiscovery => matches!(
            role,
            AgentTaskRole::Implement
                | AgentTaskRole::Rework
                | AgentTaskRole::Optimize
                | AgentTaskRole::Explore
                | AgentTaskRole::Scout
                | AgentTaskRole::UpstreamAssess
                | AgentTaskRole::Ratchet
        ),
        McpToolKind::StageArtifact => matches!(
            role,
            AgentTaskRole::Implement
                | AgentTaskRole::Rework
                | AgentTaskRole::PublicRelease
                | AgentTaskRole::ReleasePrep
        ),
    }
}

/// Ordered list of Host-Brokered MCP tools permitted for `role`.
pub fn allowed_tools_for_role(role: AgentTaskRole) -> Vec<McpToolKind> {
    McpToolKind::ALL
        .into_iter()
        .filter(|tool| can_call_tool(role, *tool))
        .collect()
}

/// Ordered list of `get_context` streams permitted for `role`.
pub fn allowed_context_streams_for_role(role: AgentTaskRole) -> Vec<ContextStreamKind> {
    ContextStreamKind::ALL
        .into_iter()
        .filter(|stream| can_read_context_stream(role, *stream))
        .collect()
}

/// Role-scoped MCP instruction string listing strictly the tools and `get_context` streams
/// permitted for `role` (never advertising denied tools or cold-barrier streams).
pub fn format_role_mcp_instructions(role: AgentTaskRole, codex_prefix: bool) -> String {
    let tools = allowed_tools_for_role(role)
        .into_iter()
        .map(|tool| {
            if codex_prefix {
                format!("`mcp__tsf__{}`", tool.as_str())
            } else {
                tool.as_str().to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    let streams = allowed_context_streams_for_role(role)
        .into_iter()
        .map(|stream| {
            if codex_prefix {
                format!("`{}`", stream.as_str())
            } else {
                stream.as_str().to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(", ");
    if codex_prefix {
        format!(
            "Permitted `tsf` MCP tools for role `{}`: {tools}. Permitted `get_context` streams: {streams}.",
            role.as_str()
        )
    } else {
        format!(
            "Temporal Software Factory Host-Brokered MCP server for role '{}'. Permitted tools: {tools}. Permitted get_context streams: {streams}.",
            role.as_str()
        )
    }
}

/// `get_context` MCP tool parameters (signed `i64` pagination fields only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GetContextParams {
    pub kind: ContextStreamKind,
    #[serde(default)]
    pub filter: Option<ContextFilter>,
    #[serde(default)]
    pub cursor: Option<i64>,
    #[serde(default)]
    pub limit: Option<i64>,
}

/// `get_check_log` MCP tool parameters (signed `i64` line offsets only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GetCheckLogParams {
    #[serde(default)]
    pub step: Option<String>,
    #[serde(default)]
    pub regex: Option<String>,
    #[serde(default)]
    pub start_line: Option<i64>,
    #[serde(default)]
    pub max_lines: Option<i64>,
}

/// Classification of an Evidence blackboard discovery note (Spec §1.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryKind {
    RootCause,
    Invariant,
    ReproCmd,
    DeadEnd,
}

impl DiscoveryKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RootCause => "root_cause",
            Self::Invariant => "invariant",
            Self::ReproCmd => "repro_cmd",
            Self::DeadEnd => "dead_end",
        }
    }
}

/// `record_discovery` MCP tool parameters (`summary <= 1 KiB`, Spec §1.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RecordDiscoveryParams {
    pub kind: DiscoveryKind,
    pub repo: String,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub symbol: Option<String>,
    pub summary: String,
}

/// `stage_artifact` MCP tool parameters (Spec §1.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StageArtifactParams {
    pub guest_path: String,
    pub alt: String,
}

/// `submit_proposal` MCP tool parameters wrapping the tagged `RunProposal` enum.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SubmitProposalParams {
    pub proposal: RunProposal,
}

/// Generate a JSON Schema Draft-07 string for [`SubmitProposalParams`] compatible with both
/// `claude --json-schema` (Ajv Draft-07, which rejects Draft 2020-12 `$schema`) and
/// `agy --json-schema`.
pub fn submit_proposal_json_schema() -> String {
    let schema = schemars::generate::SchemaSettings::draft07()
        .into_generator()
        .into_root_schema_for::<SubmitProposalParams>();
    serde_json::to_string(&schema).unwrap_or_else(|_| r#"{"type":"object"}"#.into())
}

/// Allowed `RunProposal` `kind` discriminator values for `role` (`codex_output_schema_for_role`).
fn allowed_proposal_kinds_for_role(role: AgentTaskRole) -> &'static [&'static str] {
    match role {
        AgentTaskRole::Implement
        | AgentTaskRole::Rework
        | AgentTaskRole::PublicRelease
        | AgentTaskRole::ReleasePrep => &["code_change", "needs_clarification"],
        AgentTaskRole::AutomatedReview => &["review_verdict"],
        AgentTaskRole::JudgementCallArbiter => &["judgement_call_dispositions"],
        AgentTaskRole::Simplify => &["simplify_outcome"],
        AgentTaskRole::Optimize => &["optimize_outcome"],
        AgentTaskRole::AdversarialVerify => &["adversarial_probe_result"],
        AgentTaskRole::Explore => &["explore_proposal"],
        AgentTaskRole::Decompose => &["decompose_plan"],
        AgentTaskRole::Ratchet => &["climb_outcome"],
        AgentTaskRole::Scout => &["scout_report"],
        AgentTaskRole::UpstreamAssess => &["upstream_assessment"],
        AgentTaskRole::Retro => &["code_change", "climb_outcome", "scout_report"],
        AgentTaskRole::Inception => &["inception_slugs"],
        AgentTaskRole::Wayfinder => &[],
        AgentTaskRole::DecisionArbiter => &["decision_verdict"],
        AgentTaskRole::ReleaseSteward => &["release_proposal"],
        AgentTaskRole::DesignStepBack => &["design_step_back_verdict"],
    }
}

/// Sanitize a JSON Schema tree in-place to satisfy OpenAI Responses API `strict: true` rules
/// verified against `codex-cli 0.178.0` (`#92`):
/// 1. Unwrap single-element `"allOf": [inner]` wrappers emitted by `schemars` for documented `$ref`s
///    (OpenAI strict schema rejects `allOf`).
/// 2. Every object schema with `properties` sets `"additionalProperties": false` and lists every
///    property key in `"required"`.
/// 3. `"oneOf"` is rewritten to `"anyOf"`.
/// 4. Any object containing `"$ref"` strips sibling keywords (`description`, `default`, `title`, etc.).
fn sanitize_schema_for_openai_strict(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::Object(map) => {
            if let Some(serde_json::Value::Array(mut all_of)) = map.remove("allOf") {
                if all_of.len() == 1 {
                    *val = all_of.remove(0);
                    sanitize_schema_for_openai_strict(val);
                    return;
                } else if !all_of.is_empty() {
                    // Merge object sub-schemas when multi-element allOf ever appears.
                    for sub in all_of {
                        if let serde_json::Value::Object(sub_map) = sub {
                            for (k, v) in sub_map {
                                map.entry(k).or_insert(v);
                            }
                        }
                    }
                }
            }
            if let Some(ref_val) = map.get("$ref").cloned() {
                map.clear();
                map.insert("$ref".to_string(), ref_val);
                return;
            }
            if let Some(one_of) = map.remove("oneOf") {
                map.insert("anyOf".to_string(), one_of);
            }
            if let Some(serde_json::Value::Object(props)) = map.get("properties") {
                let mut keys: Vec<serde_json::Value> = props
                    .keys()
                    .map(|k| serde_json::Value::String(k.clone()))
                    .collect();
                keys.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
                map.insert("required".to_string(), serde_json::Value::Array(keys));
                map.insert(
                    "additionalProperties".to_string(),
                    serde_json::Value::Bool(false),
                );
            }
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                if let Some(child) = map.get_mut(&key) {
                    sanitize_schema_for_openai_strict(child);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                sanitize_schema_for_openai_strict(item);
            }
        }
        _ => {}
    }
}

fn collect_refs(val: &serde_json::Value, out: &mut BTreeSet<String>) {
    match val {
        serde_json::Value::Object(map) => {
            if let Some(serde_json::Value::String(r)) = map.get("$ref")
                && let Some(name) = r.strip_prefix("#/definitions/")
            {
                out.insert(name.to_string());
            }
            for (k, v) in map {
                if k != "definitions" {
                    collect_refs(v, out);
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for v in arr {
                collect_refs(v, out);
            }
        }
        _ => {}
    }
}

fn prune_unreachable_definitions(root: &mut serde_json::Value) {
    let mut reachable = BTreeSet::new();
    collect_refs(root, &mut reachable);
    let mut frontier: Vec<String> = reachable.iter().cloned().collect();
    while let Some(name) = frontier.pop() {
        let mut next = BTreeSet::new();
        if let Some(def_val) = root.get("definitions").and_then(|d| d.get(&name)) {
            collect_refs(def_val, &mut next);
        }
        for n in next {
            if reachable.insert(n.clone()) {
                frontier.push(n);
            }
        }
    }
    if let Some(defs) = root
        .get_mut("definitions")
        .and_then(serde_json::Value::as_object_mut)
    {
        defs.retain(|k, _| reachable.contains(k));
    }
}

/// Build an OpenAI strict-schema-compatible `--output-schema` JSON document scoped to the
/// `RunProposal` variant(s) permitted for `role` (`#92`, ADR-0006 amendment).
///
/// Returns `None` for `AgentTaskRole::Wayfinder` (whose `child_modes` free-form map cannot be
/// expressed under OpenAI `strict: true`; Wayfinder relies on `mcp__tsf__submit_proposal`).
pub fn codex_output_schema_for_role(role: AgentTaskRole) -> Option<String> {
    let allowed = allowed_proposal_kinds_for_role(role);
    if allowed.is_empty() {
        return None;
    }
    let root = schemars::generate::SchemaSettings::draft07()
        .into_generator()
        .into_root_schema_for::<SubmitProposalParams>();
    let mut val = serde_json::to_value(&root).ok()?;

    // Filter `definitions.RunProposal.oneOf` to strictly the variant(s) permitted for `role`.
    if let Some(run_prop) = val
        .get_mut("definitions")
        .and_then(|d| d.get_mut("RunProposal"))
        .and_then(serde_json::Value::as_object_mut)
        && let Some(serde_json::Value::Array(variants)) = run_prop.get_mut("oneOf")
    {
        variants.retain(|v| {
            v.get("properties")
                .and_then(|p| p.get("kind"))
                .and_then(|k| {
                    k.get("const")
                        .and_then(serde_json::Value::as_str)
                        .or_else(|| {
                            k.get("enum")
                                .and_then(serde_json::Value::as_array)
                                .and_then(|a| a.first())
                                .and_then(serde_json::Value::as_str)
                        })
                })
                .is_some_and(|kind| allowed.contains(&kind))
        });
        if variants.len() == 1 {
            let single = variants.remove(0);
            *run_prop = single.as_object().cloned().unwrap_or_default();
        }
    }

    // Remove unused WayfinderTurnProposal definition (contains free-form BTreeMap `child_modes`).
    if let Some(defs) = val
        .get_mut("definitions")
        .and_then(serde_json::Value::as_object_mut)
    {
        defs.remove("WayfinderTurnProposal");
        defs.remove("WayfinderChildKind");
        defs.remove("WayfinderTurnAction");
    }

    sanitize_schema_for_openai_strict(&mut val);
    prune_unreachable_definitions(&mut val);
    serde_json::to_string(&val).ok()
}

/// Categorization of a `CodeChange` PR (Spec §1.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    Bugfix,
    NewFeature,
    Refactor,
    Chore,
}

/// Inline review thread reply proposed during `Rework` (Spec §1.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ThreadReply {
    pub thread_id: String,
    pub body_md: String,
}

/// Structured PR body authored in `pr` skill format for `Implement` / `Rework` / `PublicRelease`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CodeChangeProposal {
    pub pr_title: String,
    pub summary_md: String,
    pub evidence_md: String,
    pub merge_danger_md: String,
    pub change_kind: ChangeKind,
    #[serde(default)]
    pub review_replies: Vec<ThreadReply>,
}

/// Structured clarification request parking a Work item with `needs-human`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct NeedsClarificationProposal {
    pub question_md: String,
    #[serde(default)]
    pub options: Vec<String>,
}

/// Diff-anchored code review finding emitted by cold `AutomatedReview` (`i64` line numbers!).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReviewFinding {
    /// Repository slug or name owning `path`.
    pub repo: String,
    /// Repository-relative path of the changed file in `git diff --merge-base`.
    pub path: String,
    /// 1-based inclusive start line on the RIGHT (new) side of the diff (`start_line <= end_line`).
    pub start_line: i64,
    /// 1-based inclusive end line on the RIGHT (new) side of the diff.
    pub end_line: i64,
    /// Markdown explanation of the defect (`blocking`) or trade-off (`judgement_calls`).
    pub message: String,
    /// Optional exact drop-in replacement source code lines for `start_line..=end_line`, rendered
    /// verbatim inside a GitHub committable `suggestion` fenced block. Must ONLY contain valid
    /// replacement source code (never English prose, commentary, or multiple alternatives); set to
    /// `null` whenever no single exact replacement snippet applies and explain in `message` instead.
    #[serde(default)]
    pub suggestion: Option<String>,
}

/// Cold `AutomatedReview` structured verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReviewVerdictProposal {
    #[serde(default)]
    pub blocking: Vec<ReviewFinding>,
    #[serde(default)]
    pub judgement_calls: Vec<ReviewFinding>,
}

/// Per-thread disposition action chosen by the cross-model `JudgementCallArbiter` (`#83`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum JudgementCallAction {
    Accept,
    Rework,
    EscalateHuman,
}

/// One per-thread disposition emitted by the cross-model `JudgementCallArbiter` (`#83`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JudgementCallDisposition {
    pub thread_id: String,
    pub action: JudgementCallAction,
    pub reply: String,
    #[serde(default)]
    pub rework_instruction: Option<String>,
}

/// Structured proposal submitted by `AgentTaskRole::JudgementCallArbiter` covering every open
/// bot `**[Judgement call]**` inline review thread on the PR (`#83`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JudgementCallDispositionsProposal {
    pub summary: String,
    pub dispositions: Vec<JudgementCallDisposition>,
}

/// Structured outcome submitted by the post-review `AgentTaskRole::Simplify` pass (`#86`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SimplifyOutcomeProposal {
    pub changed: bool,
    pub summary: String,
    #[serde(default)]
    pub changes_made: Vec<String>,
}

/// Disposition status of a post-review `AgentTaskRole::Optimize` pass (Spec §3.4, ADR-0013).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OptimizeStatus {
    Optimized,
    Noop,
}

/// Structured outcome submitted by the post-review `AgentTaskRole::Optimize` pass (Spec §3.4).
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct OptimizeOutcomeProposal {
    pub status: OptimizeStatus,
    pub target_guard: String,
    pub summary: String,
    #[serde(default)]
    pub hypothesis: Option<String>,
    #[serde(default)]
    pub changes_made: Vec<String>,
    /// Measured PR-head baseline metric value for `target_guard` before optimization (Spec §3.4).
    #[serde(default)]
    pub before_value: Option<f64>,
    /// Measured post-optimization metric value for `target_guard` after optimization (Spec §3.4).
    #[serde(default)]
    pub after_value: Option<f64>,
}

fn opt_f64_canonical_bits(value: Option<f64>) -> Option<u64> {
    value.map(|v| {
        if v == 0.0 {
            0.0_f64.to_bits()
        } else {
            v.to_bits()
        }
    })
}

impl PartialEq for OptimizeOutcomeProposal {
    fn eq(&self, other: &Self) -> bool {
        self.status == other.status
            && self.target_guard == other.target_guard
            && self.summary == other.summary
            && self.hypothesis == other.hypothesis
            && self.changes_made == other.changes_made
            && opt_f64_canonical_bits(self.before_value)
                == opt_f64_canonical_bits(other.before_value)
            && opt_f64_canonical_bits(self.after_value)
                == opt_f64_canonical_bits(other.after_value)
    }
}

impl Eq for OptimizeOutcomeProposal {}

/// Action verdict emitted by read-only `AgentTaskRole::UpstreamAssess` (Spec §2.4, ADR-0016).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamAssessmentAction {
    Noop,
    SinglePr,
    Decompose,
    Wayfinder,
    NeedsHuman,
}

/// Structured assessment emitted by read-only `AgentTaskRole::UpstreamAssess` (0 or 1 parent ticket;
/// model never controls cursors or GitHub labels, Spec §2.4, ADR-0016).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct UpstreamAssessmentProposal {
    pub action: UpstreamAssessmentAction,
    pub summary: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub rationale: Option<String>,
    #[serde(default)]
    pub evidence: Vec<String>,
    #[serde(default)]
    pub affected_paths: Vec<String>,
    #[serde(default)]
    pub migration_scope: Vec<String>,
    #[serde(default)]
    pub open_decisions: Vec<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub contract: Option<VerificationContract>,
}

/// Outcome of a Stage-2 `AdversarialVerify` probe Run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AdversarialProbeOutcome {
    Survived,
    CounterexampleFound,
}

/// Structured result of Stage-2 `AdversarialVerify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AdversarialProbeProposal {
    pub outcome: AdversarialProbeOutcome,
    #[serde(default)]
    pub test_diff: Option<String>,
    #[serde(default)]
    pub failing_step: Option<String>,
    #[serde(default)]
    pub failure_excerpt: Option<String>,
}

/// Outcome of a read-only `Explore` Run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExploreOutcome {
    ReadyWithFindings,
    /// Work is large or has meaningful public API / architecture / domain trade-offs ->
    /// route to `Wayfinder` (`/to-spec`) -> `Decompose` (`/to-tickets`) -> parallel `Implement`.
    NeedsWayfinderSpec,
    /// Spec/requirements are clear and unambiguous, yet the work spans multiple independent or
    /// staged slices (>1 PR) -> route directly to `Decompose` (`/to-tickets`) -> parallel `Implement`.
    NeedsDecompose,
    NeedsClarification,
    RecommendClose,
}

/// Close rationale when `ExploreProposal::outcome == RecommendClose`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ExploreCloseReason {
    NotABug,
    Duplicate,
    OutOfScope,
}

/// Structured proposal from read-only `Explore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExploreProposal {
    pub outcome: ExploreOutcome,
    #[serde(default)]
    pub close_reason: Option<ExploreCloseReason>,
    pub findings_md: String,
    #[serde(default)]
    pub repro_cmd: Option<String>,
    #[serde(default)]
    pub contract: Option<crate::contract::VerificationContract>,
}

/// One node in a `DecomposePlan` sub-issue dependency DAG (`1..=25` nodes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ChildSpec {
    pub id: String,
    pub title: String,
    pub body_md: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
    /// Optional cross-epic GitHub issue numbers (`> 0`) outside this plan that must close before
    /// this child unblocks (`blocked_by` dependencies wired alongside `depends_on`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_blocked_by: Vec<i64>,
    /// Mandatory immutable `VerificationContract` stamped onto the child sub-issue (`#49`, ADR-0013).
    #[serde(default)]
    pub contract: Option<VerificationContract>,
}

/// Structured sub-issue DAG emitted by `Decompose`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DecomposePlanProposal {
    #[serde(default)]
    pub rationale_md: Option<String>,
    pub children: Vec<ChildSpec>,
}

/// Status of a hill-climbing `Ratchet` (`[[climbs]]`) Run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ClimbStatus {
    Candidate,
    Noop,
}

/// Structured outcome of a hill-climbing `Ratchet` Run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ClimbOutcomeProposal {
    pub status: ClimbStatus,
    pub hypothesis: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub code_change: Option<CodeChangeProposal>,
}

/// Status of a scheduled `Scout` Run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ScoutStatus {
    Noop,
    ProposeTickets,
}

/// Ticket proposed by a scheduled `Scout` Run (mandatory `dedupe_key` and `contract`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProposedTicket {
    pub dedupe_key: String,
    pub title: String,
    pub body_md: String,
    #[serde(default)]
    pub labels: Vec<String>,
    pub contract: VerificationContract,
}

/// Structured report emitted by scheduled `Scout` / `Retro`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScoutReportProposal {
    pub status: ScoutStatus,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub tickets: Vec<ProposedTicket>,
    #[serde(default)]
    pub next_cursor_json: Option<String>,
}

/// One repository slug option proposed during greenfield `Inception`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SlugOption {
    pub slug: String,
    pub rationale: String,
}

/// Structured 3-slug proposal for greenfield `Inception`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InceptionSlugsProposal {
    pub candidates: Vec<SlugOption>,
    pub summary_md: String,
}

/// Action returned by a stateless `Wayfinder` turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WayfinderAction {
    AskRound,
    ResolveTicket,
}

/// Structured turn output from `Wayfinder`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WayfinderTurnProposal {
    pub action: WayfinderAction,
    pub markdown_body: String,
    #[serde(default)]
    pub new_tickets: Vec<ChildSpec>,
    /// Optional explicit per-child classification (`child.id -> "grilling" | "research" | "implementation"`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub child_modes: BTreeMap<String, WayfinderChildKind>,
    /// True when a `wayfinder:map` `resolve_ticket` turn produces a complete, self-contained
    /// destination specification ready for `tsf:decompose` / `/tsf decompose` (`#48` AC 4).
    #[serde(default)]
    pub map_ready_for_decompose: bool,
}

/// Tagged union of all structured agent Run proposals accepted by `submit_proposal` (Spec §1.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RunProposal {
    CodeChange(CodeChangeProposal),
    NeedsClarification(NeedsClarificationProposal),
    ReviewVerdict(ReviewVerdictProposal),
    JudgementCallDispositions(JudgementCallDispositionsProposal),
    SimplifyOutcome(SimplifyOutcomeProposal),
    AdversarialProbeResult(AdversarialProbeProposal),
    ExploreProposal(ExploreProposal),
    DecomposePlan(DecomposePlanProposal),
    ClimbOutcome(ClimbOutcomeProposal),
    ScoutReport(ScoutReportProposal),
    InceptionSlugs(InceptionSlugsProposal),
    WayfinderTurn(WayfinderTurnProposal),
    UpstreamAssessment(UpstreamAssessmentProposal),
    OptimizeOutcome(OptimizeOutcomeProposal),
    DecisionVerdict(DecisionVerdictProposal),
    ReleaseProposal(crate::release_pipeline::ReleaseProposal),
    DesignStepBackVerdict(crate::rework::DesignStepBackVerdictProposal),
}

impl RunProposal {
    pub const fn variant_name(&self) -> &'static str {
        match self {
            Self::CodeChange(_) => "code_change",
            Self::NeedsClarification(_) => "needs_clarification",
            Self::ReviewVerdict(_) => "review_verdict",
            Self::JudgementCallDispositions(_) => "judgement_call_dispositions",
            Self::SimplifyOutcome(_) => "simplify_outcome",
            Self::AdversarialProbeResult(_) => "adversarial_probe_result",
            Self::ExploreProposal(_) => "explore_proposal",
            Self::DecomposePlan(_) => "decompose_plan",
            Self::ClimbOutcome(_) => "climb_outcome",
            Self::ScoutReport(_) => "scout_report",
            Self::InceptionSlugs(_) => "inception_slugs",
            Self::WayfinderTurn(_) => "wayfinder_turn",
            Self::UpstreamAssessment(_) => "upstream_assessment",
            Self::OptimizeOutcome(_) => "optimize_outcome",
            Self::DecisionVerdict(_) => "decision_verdict",
            Self::ReleaseProposal(_) => "release_proposal",
            Self::DesignStepBackVerdict(_) => "design_step_back_verdict",
        }
    }

    /// Return `true` when this proposal implies repository git commits must be present & validated.
    pub const fn requires_git_commits(&self) -> bool {
        match self {
            Self::CodeChange(_) => true,
            Self::ClimbOutcome(c) => matches!(c.status, ClimbStatus::Candidate),
            Self::OptimizeOutcome(o) => matches!(o.status, OptimizeStatus::Optimized),
            _ => false,
        }
    }
}

/// Role-lock check enforcing that each Task may only submit its permitted `RunProposal` variant(s).
pub const fn is_proposal_allowed_for_role(role: AgentTaskRole, proposal: &RunProposal) -> bool {
    match role {
        AgentTaskRole::Implement
        | AgentTaskRole::Rework
        | AgentTaskRole::PublicRelease
        | AgentTaskRole::ReleasePrep => {
            matches!(
                proposal,
                RunProposal::CodeChange(_) | RunProposal::NeedsClarification(_)
            )
        }
        AgentTaskRole::AutomatedReview => matches!(proposal, RunProposal::ReviewVerdict(_)),
        AgentTaskRole::JudgementCallArbiter => {
            matches!(proposal, RunProposal::JudgementCallDispositions(_))
        }
        AgentTaskRole::Simplify => matches!(proposal, RunProposal::SimplifyOutcome(_)),
        AgentTaskRole::Optimize => matches!(proposal, RunProposal::OptimizeOutcome(_)),
        AgentTaskRole::AdversarialVerify => {
            matches!(proposal, RunProposal::AdversarialProbeResult(_))
        }
        AgentTaskRole::Explore => matches!(proposal, RunProposal::ExploreProposal(_)),
        AgentTaskRole::Decompose => matches!(proposal, RunProposal::DecomposePlan(_)),
        AgentTaskRole::Ratchet => matches!(proposal, RunProposal::ClimbOutcome(_)),
        AgentTaskRole::Scout => matches!(proposal, RunProposal::ScoutReport(_)),
        AgentTaskRole::UpstreamAssess => matches!(proposal, RunProposal::UpstreamAssessment(_)),
        AgentTaskRole::Retro => matches!(
            proposal,
            RunProposal::CodeChange(_)
                | RunProposal::ClimbOutcome(ClimbOutcomeProposal {
                    status: ClimbStatus::Noop,
                    ..
                })
                | RunProposal::ScoutReport(ScoutReportProposal {
                    status: ScoutStatus::Noop,
                    ..
                })
        ),
        AgentTaskRole::Inception => matches!(proposal, RunProposal::InceptionSlugs(_)),
        AgentTaskRole::Wayfinder => matches!(proposal, RunProposal::WayfinderTurn(_)),
        AgentTaskRole::DecisionArbiter => matches!(proposal, RunProposal::DecisionVerdict(_)),
        AgentTaskRole::ReleaseSteward => matches!(proposal, RunProposal::ReleaseProposal(_)),
        AgentTaskRole::DesignStepBack => {
            matches!(proposal, RunProposal::DesignStepBackVerdict(_))
        }
    }
}

/// Supported image artifact formats validated by `stage_artifact` magic bytes (Spec §1.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArtifactFormat {
    Png,
    Webp,
    Svg,
}

impl ArtifactFormat {
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Webp => "webp",
            Self::Svg => "svg",
        }
    }
}

/// Inspect raw bytes for PNG (`\x89PNG\r\n\x1a\n`), WebP (`RIFF....WEBP`), or SVG (`<svg`) magic bytes.
pub fn detect_artifact_format(bytes: &[u8]) -> Option<ArtifactFormat> {
    if bytes.len() >= 8 && &bytes[0..8] == b"\x89PNG\r\n\x1a\n" {
        return Some(ArtifactFormat::Png);
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some(ArtifactFormat::Webp);
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        let trimmed = text.trim_start_matches('\u{feff}').trim_start();
        let lower_prefix: String = trimmed.chars().take(512).collect::<String>().to_ascii_lowercase();
        if lower_prefix.starts_with("<svg")
            || (lower_prefix.starts_with("<?xml") && lower_prefix.contains("<svg"))
        {
            return Some(ArtifactFormat::Svg);
        }
    }
    None
}

/// Extract all `tsf-artifact://<id>` artifact identifiers referenced in Markdown text.
pub fn extract_tsf_artifact_refs(markdown: &str) -> BTreeSet<String> {
    const PREFIX: &str = "tsf-artifact://";
    let mut refs = BTreeSet::new();
    let mut rest = markdown;
    while let Some(idx) = rest.find(PREFIX) {
        let after = &rest[idx + PREFIX.len()..];
        let end = after
            .find(|c: char| {
                c.is_whitespace() || matches!(c, ')' | ']' | '"' | '\'' | '<' | '>' | ',' | ';')
            })
            .unwrap_or(after.len());
        let id = after[..end].trim_end_matches('.');
        if !id.is_empty() {
            refs.insert(id.to_string());
        }
        rest = &after[end..];
    }
    refs
}

/// Pure structural validation of `RunProposal` against `role` and `staged_artifacts`.
///
/// Returns actionable error messages so the agent can self-correct in-turn via `submit_proposal`.
pub fn validate_proposal_structure(
    role: AgentTaskRole,
    proposal: &RunProposal,
    staged_artifacts: &BTreeSet<String>,
) -> Result<(), Vec<String>> {
    validate_proposal_structure_with_ci_config(role, proposal, staged_artifacts, None)
}

/// Validate a `submit_proposal` payload against structural & ForbiddenPath rules, optionally
/// permitting allowed CI workflow paths in `VerificationContract.must_touch_globs` when
/// `ci_automation` has `enabled = true` (ADR-0023, Fix #64).
pub fn validate_proposal_structure_with_ci_config(
    role: AgentTaskRole,
    proposal: &RunProposal,
    staged_artifacts: &BTreeSet<String>,
    ci_automation: Option<&crate::config::CiAutomationConfig>,
) -> Result<(), Vec<String>> {
    if !is_proposal_allowed_for_role(role, proposal) {
        return Err(vec![format!(
            "PermissionDenied: proposal variant '{}' is not allowed for role '{}'",
            proposal.variant_name(),
            role.as_str()
        )]);
    }

    let mut errors = Vec::new();
    match proposal {
        RunProposal::CodeChange(cc) => {
            validate_code_change_fields(cc, staged_artifacts, &mut errors);
        }
        RunProposal::NeedsClarification(nc) => {
            if nc.question_md.trim().is_empty() {
                errors.push("NeedsClarification.question_md must not be empty".into());
            }
        }
        RunProposal::ReviewVerdict(rv) => {
            for (group, list) in [
                ("blocking", &rv.blocking),
                ("judgement_calls", &rv.judgement_calls),
            ] {
                for (idx, finding) in list.iter().enumerate() {
                    if finding.repo.trim().is_empty() {
                        errors.push(format!("{group}[{idx}].repo must not be empty"));
                    }
                    if finding.path.trim().is_empty() {
                        errors.push(format!("{group}[{idx}].path must not be empty"));
                    }
                    if finding.start_line < 1 {
                        errors.push(format!(
                            "{group}[{idx}].start_line must be >= 1 (got {})",
                            finding.start_line
                        ));
                    }
                    if finding.end_line < finding.start_line {
                        errors.push(format!(
                            "{group}[{idx}].end_line ({}) must be >= start_line ({})",
                            finding.end_line, finding.start_line
                        ));
                    }
                    if finding.message.trim().is_empty() {
                        errors.push(format!("{group}[{idx}].message must not be empty"));
                    }
                }
            }
        }
        RunProposal::AdversarialProbeResult(probe) => {
            if probe.outcome == AdversarialProbeOutcome::CounterexampleFound
                && probe
                    .failure_excerpt
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .is_empty()
                && probe.test_diff.as_deref().unwrap_or("").trim().is_empty()
            {
                errors.push(
                    "AdversarialProbeResult counterexample_found requires test_diff or failure_excerpt"
                        .into(),
                );
            }
        }
        RunProposal::ExploreProposal(exp) => {
            if exp.findings_md.trim().is_empty() {
                errors.push("ExploreProposal.findings_md must not be empty".into());
            }
            match exp.outcome {
                ExploreOutcome::RecommendClose => {
                    if exp.close_reason.is_none() {
                        errors.push(
                            "ExploreProposal with outcome=recommend_close requires close_reason"
                                .into(),
                        );
                    }
                }
                ExploreOutcome::ReadyWithFindings => match &exp.contract {
                    None => errors.push(
                        "ExploreProposal with outcome=ready_with_findings requires contract (VerificationContract)"
                            .into(),
                    ),
                    Some(contract) => {
                        if let Err(c_errs) = contract.validate() {
                            errors.extend(c_errs);
                        }
                        if let Err(fp_errs) = validate_must_touch_globs_for_ci_config(
                            &contract.must_touch_globs,
                            ci_automation,
                        ) {
                            errors.extend(fp_errs);
                        }
                        if contract.verifications.is_empty() {
                            errors.push(
                                "ExploreProposal VerificationContract.verifications must contain at least 1 executable ContractCheck"
                                    .into(),
                            );
                        }
                        if contract.behavioral_criteria.is_empty()
                            || contract
                                .behavioral_criteria
                                .iter()
                                .all(|c| c.trim().is_empty())
                        {
                            errors.push(
                                "ExploreProposal VerificationContract.behavioral_criteria must contain at least 1 non-empty criterion"
                                    .into(),
                            );
                        }
                    }
                },
                ExploreOutcome::NeedsClarification => {
                    if let Some(contract) = &exp.contract {
                        if let Err(c_errs) = contract.validate() {
                            errors.extend(c_errs);
                        }
                        if let Err(fp_errs) = validate_must_touch_globs_for_ci_config(
                            &contract.must_touch_globs,
                            ci_automation,
                        ) {
                            errors.extend(fp_errs);
                        }
                    }
                }
                ExploreOutcome::NeedsWayfinderSpec | ExploreOutcome::NeedsDecompose => {
                    if exp.close_reason.is_some() {
                        errors.push(
                            "ExploreProposal.close_reason is only valid when outcome=recommend_close"
                                .into(),
                        );
                    }
                    if let Some(contract) = &exp.contract {
                        if let Err(c_errs) = contract.validate() {
                            errors.extend(c_errs);
                        }
                        if let Err(fp_errs) = validate_must_touch_globs_for_ci_config(
                            &contract.must_touch_globs,
                            ci_automation,
                        ) {
                            errors.extend(fp_errs);
                        }
                    }
                }
            }
        }
        RunProposal::DecomposePlan(plan) => {
            if let Err(dag_errs) =
                crate::decompose::topological_order_children_with_ci_config(plan, ci_automation)
            {
                errors.extend(dag_errs);
            }
        }
        RunProposal::ClimbOutcome(climb) => {
            if climb.hypothesis.trim().is_empty() {
                errors.push("ClimbOutcome.hypothesis must not be empty".into());
            }
            match climb.status {
                ClimbStatus::Candidate => match &climb.code_change {
                    Some(cc) => validate_code_change_fields(cc, staged_artifacts, &mut errors),
                    None => errors.push(
                        "ClimbOutcome with status=candidate requires code_change fields".into(),
                    ),
                },
                ClimbStatus::Noop => {
                    if climb.reason.as_deref().unwrap_or("").trim().is_empty() {
                        errors.push("ClimbOutcome with status=noop requires reason".into());
                    }
                }
            }
        }
        RunProposal::ScoutReport(report) => {
            if report.tickets.len() > MAX_SCOUT_TICKETS {
                errors.push(format!(
                    "ScoutReport may propose at most {MAX_SCOUT_TICKETS} tickets (got {})",
                    report.tickets.len()
                ));
            }
            match report.status {
                ScoutStatus::Noop => {
                    if report.reason.as_deref().unwrap_or("").trim().is_empty() {
                        errors.push("ScoutReport with status=noop requires reason".into());
                    }
                }
                ScoutStatus::ProposeTickets => {
                    if report.tickets.is_empty() {
                        errors.push(
                            "ScoutReport with status=propose_tickets requires at least 1 ticket"
                                .into(),
                        );
                    }
                    let mut seen_keys = BTreeSet::new();
                    for (idx, t) in report.tickets.iter().enumerate() {
                        let trimmed_key = t.dedupe_key.trim();
                        if trimmed_key.is_empty() {
                            errors.push(format!(
                                "ScoutReport.tickets[{idx}].dedupe_key must not be empty"
                            ));
                        } else if !seen_keys.insert(trimmed_key.to_string()) {
                            errors.push(format!(
                                "ScoutReport.tickets[{idx}] has duplicate dedupe_key '{trimmed_key}'"
                            ));
                        }
                        if t.title.trim().is_empty() {
                            errors.push(format!(
                                "ScoutReport.tickets[{idx}].title must not be empty"
                            ));
                        }
                        if t.body_md.trim().is_empty() {
                            errors.push(format!(
                                "ScoutReport.tickets[{idx}].body_md must not be empty"
                            ));
                        }
                        if let Err(contract_errs) = t.contract.validate() {
                            for ce in contract_errs {
                                errors.push(format!("ScoutReport.tickets[{idx}].contract: {ce}"));
                            }
                        }
                        if let Err(fp_errs) = validate_must_touch_globs_for_ci_config(
                            &t.contract.must_touch_globs,
                            ci_automation,
                        ) {
                            for fe in fp_errs {
                                errors.push(format!("ScoutReport.tickets[{idx}].contract: {fe}"));
                            }
                        }
                    }
                }
            }
        }
        RunProposal::InceptionSlugs(slugs) => {
            if slugs.candidates.len() != 3 {
                errors.push(format!(
                    "InceptionSlugs requires exactly 3 candidates (got {})",
                    slugs.candidates.len()
                ));
            }
            if slugs.summary_md.trim().is_empty() {
                errors.push("InceptionSlugs.summary_md must not be empty".into());
            }
            let mut seen = BTreeSet::new();
            for (idx, opt) in slugs.candidates.iter().enumerate() {
                let slug_trimmed = opt.slug.trim();
                if slug_trimmed.is_empty() {
                    errors.push(format!(
                        "InceptionSlugs.candidates[{idx}].slug must not be empty"
                    ));
                } else if opt.slug != slug_trimmed {
                    errors.push(format!(
                        "InceptionSlugs.candidates[{idx}].slug must not have leading/trailing whitespace"
                    ));
                } else if let Err(reason) = crate::inception::validate_inception_repo_slug(&opt.slug)
                {
                    errors.push(format!("InceptionSlugs.candidates[{idx}].slug: {reason}"));
                } else if !seen.insert(opt.slug.clone()) {
                    errors.push(format!("duplicate InceptionSlugs candidate '{}'", opt.slug));
                }

                if opt.rationale.trim().is_empty() {
                    errors.push(format!(
                        "InceptionSlugs.candidates[{idx}].rationale must not be empty"
                    ));
                }
            }
        }
        RunProposal::WayfinderTurn(turn) => {
            if let Err(wf_errs) = crate::wayfinder::order_wayfinder_children(turn) {
                errors.extend(wf_errs);
            }
        }
        RunProposal::JudgementCallDispositions(prop) => {
            if prop.summary.trim().is_empty() {
                errors.push("JudgementCallDispositions.summary must not be empty".into());
            }
            if prop.dispositions.is_empty() {
                errors.push(
                    "JudgementCallDispositions.dispositions must contain at least 1 disposition"
                        .into(),
                );
            }
            let mut seen_ids = BTreeSet::new();
            for (idx, disp) in prop.dispositions.iter().enumerate() {
                let tid = disp.thread_id.trim();
                if tid.is_empty() {
                    errors.push(format!(
                        "JudgementCallDispositions.dispositions[{idx}].thread_id must not be empty"
                    ));
                } else if !seen_ids.insert(tid.to_string()) {
                    errors.push(format!(
                        "JudgementCallDispositions.dispositions[{idx}] has duplicate thread_id '{tid}'"
                    ));
                }
                if disp.reply.trim().is_empty() {
                    errors.push(format!(
                        "JudgementCallDispositions.dispositions[{idx}].reply must not be empty"
                    ));
                }
            }
        }
        RunProposal::SimplifyOutcome(prop) => {
            if prop.summary.trim().is_empty() {
                errors.push("SimplifyOutcome.summary must not be empty".into());
            }
            if !prop.changed && !prop.changes_made.is_empty() {
                errors.push(
                    "SimplifyOutcome with changed=false must not include changes_made entries"
                        .into(),
                );
            }
        }
        RunProposal::UpstreamAssessment(prop) => {
            if prop.summary.trim().is_empty() {
                errors.push("UpstreamAssessment.summary must not be empty".into());
            }
            match prop.action {
                UpstreamAssessmentAction::Noop => {
                    if prop.contract.is_some() {
                        errors.push(
                            "UpstreamAssessment with action=noop must not include a VerificationContract"
                                .into(),
                        );
                    }
                }
                UpstreamAssessmentAction::SinglePr => {
                    if prop.title.as_deref().unwrap_or("").trim().is_empty() {
                        errors.push(
                            "UpstreamAssessment with action=single_pr requires non-empty title"
                                .into(),
                        );
                    }
                    if prop.affected_paths.is_empty()
                        || prop.affected_paths.iter().all(|p| p.trim().is_empty())
                    {
                        errors.push(
                            "UpstreamAssessment with action=single_pr requires non-empty affected_paths"
                                .into(),
                        );
                    }
                    match &prop.contract {
                        None => errors.push(
                            "UpstreamAssessment with action=single_pr requires contract (VerificationContract)"
                                .into(),
                        ),
                        Some(contract) => {
                            if let Err(c_errs) = contract.validate() {
                                errors.extend(c_errs);
                            }
                            if contract.verifications.is_empty() {
                                errors.push(
                                    "UpstreamAssessment single_pr contract.verifications must not be empty"
                                        .into(),
                                );
                            }
                            if contract.behavioral_criteria.is_empty()
                                || contract
                                    .behavioral_criteria
                                    .iter()
                                    .all(|c| c.trim().is_empty())
                            {
                                errors.push(
                                    "UpstreamAssessment single_pr contract.behavioral_criteria must not be empty"
                                        .into(),
                                );
                            }
                        }
                    }
                }
                UpstreamAssessmentAction::Decompose => {
                    if prop.title.as_deref().unwrap_or("").trim().is_empty() {
                        errors.push(
                            "UpstreamAssessment with action=decompose requires non-empty title"
                                .into(),
                        );
                    }
                    if prop.migration_scope.is_empty()
                        || prop.migration_scope.iter().all(|s| s.trim().is_empty())
                    {
                        errors.push(
                            "UpstreamAssessment with action=decompose requires non-empty migration_scope"
                                .into(),
                        );
                    }
                    if prop.contract.is_some() {
                        errors.push(
                            "UpstreamAssessment with action=decompose must not include a single VerificationContract"
                                .into(),
                        );
                    }
                }
                UpstreamAssessmentAction::Wayfinder => {
                    if prop.title.as_deref().unwrap_or("").trim().is_empty() {
                        errors.push(
                            "UpstreamAssessment with action=wayfinder requires non-empty title"
                                .into(),
                        );
                    }
                    if prop.open_decisions.is_empty()
                        || prop.open_decisions.iter().all(|d| d.trim().is_empty())
                    {
                        errors.push(
                            "UpstreamAssessment with action=wayfinder requires non-empty open_decisions"
                                .into(),
                        );
                    }
                    if prop.contract.is_some() {
                        errors.push(
                            "UpstreamAssessment with action=wayfinder must not include a single VerificationContract"
                                .into(),
                        );
                    }
                }
                UpstreamAssessmentAction::NeedsHuman => {
                    if prop.title.as_deref().unwrap_or("").trim().is_empty() {
                        errors.push(
                            "UpstreamAssessment with action=needs_human requires non-empty title"
                                .into(),
                        );
                    }
                    if prop.reason.as_deref().unwrap_or("").trim().is_empty() {
                        errors.push(
                            "UpstreamAssessment with action=needs_human requires non-empty reason"
                                .into(),
                        );
                    }
                }
            }
        }
        RunProposal::OptimizeOutcome(prop) => {
            if prop.target_guard.trim().is_empty() {
                errors.push("OptimizeOutcome.target_guard must not be empty".into());
            }
            if prop.summary.trim().is_empty() {
                errors.push("OptimizeOutcome.summary must not be empty".into());
            }
            if let Some(before) = prop.before_value
                && !before.is_finite()
            {
                errors.push("OptimizeOutcome.before_value must be finite".into());
            }
            if let Some(after) = prop.after_value
                && !after.is_finite()
            {
                errors.push("OptimizeOutcome.after_value must be finite".into());
            }
            match prop.status {
                OptimizeStatus::Noop => {
                    if !prop.changes_made.is_empty() {
                        errors.push(
                            "OptimizeOutcome with status=noop must not include changes_made entries"
                                .into(),
                        );
                    }
                }
                OptimizeStatus::Optimized => {
                    if prop.changes_made.is_empty()
                        || prop.changes_made.iter().all(|c| c.trim().is_empty())
                    {
                        errors.push(
                            "OptimizeOutcome with status=optimized requires non-empty changes_made"
                                .into(),
                        );
                    }
                    if prop.before_value.is_none() || prop.after_value.is_none() {
                        errors.push(
                            "OptimizeOutcome with status=optimized requires finite before_value and after_value measurements"
                                .into(),
                        );
                    }
                }
            }
        }
        RunProposal::DecisionVerdict(prop) => {
            if prop.summary.trim().is_empty() {
                errors.push("DecisionVerdict.summary must not be empty".into());
            }
            match &prop.verdict {
                DecisionVerdict::Accept => {}
                DecisionVerdict::Revise { objections } => {
                    if objections.is_empty() {
                        errors.push(
                            "DecisionVerdict with verdict=revise requires at least 1 objection"
                                .into(),
                        );
                    }
                    let mut seen_ids = BTreeSet::new();
                    for (idx, obj) in objections.iter().enumerate() {
                        let oid = obj.id.trim();
                        if oid.is_empty() {
                            errors.push(format!(
                                "DecisionVerdict.objections[{idx}].id must not be empty"
                            ));
                        } else if !seen_ids.insert(oid.to_string()) {
                            errors.push(format!(
                                "DecisionVerdict.objections[{idx}] has duplicate id '{oid}'"
                            ));
                        }
                        if obj.category.trim().is_empty() {
                            errors.push(format!(
                                "DecisionVerdict.objections[{idx}].category must not be empty"
                            ));
                        }
                        if obj.summary.trim().is_empty() {
                            errors.push(format!(
                                "DecisionVerdict.objections[{idx}].summary must not be empty"
                            ));
                        }
                        if obj.required_resolution.trim().is_empty() {
                            errors.push(format!(
                                "DecisionVerdict.objections[{idx}].required_resolution must not be empty"
                            ));
                        }
                    }
                }
                DecisionVerdict::HumanOnlyBlocker { blocker } => {
                    if let Err(b_errs) = blocker.validate() {
                        errors.extend(b_errs);
                    }
                }
            }
        }
        RunProposal::ReleaseProposal(prop) => {
            if let Err(r_errs) = prop.validate() {
                errors.extend(r_errs);
            }
        }
        RunProposal::DesignStepBackVerdict(verdict) => {
            if let Err(d_errs) = verdict.validate() {
                errors.extend(d_errs);
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn validate_code_change_fields(
    cc: &CodeChangeProposal,
    staged_artifacts: &BTreeSet<String>,
    errors: &mut Vec<String>,
) {
    if cc.pr_title.trim().is_empty() {
        errors.push("CodeChange.pr_title must not be empty".into());
    }
    if cc.summary_md.trim().is_empty() {
        errors.push("CodeChange.summary_md (## Summary) must not be empty".into());
    }
    if cc.evidence_md.trim().is_empty() {
        errors.push("CodeChange.evidence_md (## Evidence) must not be empty".into());
    }
    if cc.merge_danger_md.trim().is_empty() {
        errors.push("CodeChange.merge_danger_md (## Merge Danger) must not be empty".into());
    }

    for text in [&cc.summary_md, &cc.evidence_md, &cc.merge_danger_md] {
        for artifact_id in extract_tsf_artifact_refs(text) {
            if !staged_artifacts.contains(&artifact_id) {
                errors.push(format!(
                    "referenced artifact 'tsf-artifact://{artifact_id}' was not staged in this Run via stage_artifact"
                ));
            }
        }
    }
}

/// Pure-Rust DAG & contract validator for `DecomposePlan` (`1..=25` unique contract-stamped nodes,
/// valid deps, zero cycles, non-empty executable verifications, `#49` AC 1).
pub fn validate_decompose_dag(plan: &DecomposePlanProposal) -> Result<(), Vec<String>> {
    crate::decompose::topological_order_children(plan).map(|_| ())
}

/// Validate repository paths modified by an agent commit against ForbiddenPath rules
/// (`.github/workflows/**`, `.agents/**` hygiene, and climb `immutable_globs`).
pub fn validate_changed_paths(
    changed_paths: &[String],
    immutable_globs: &[String],
) -> Result<(), Vec<String>> {
    validate_changed_paths_with_ci_policy(changed_paths, immutable_globs, None, &[])
}

/// Validate repository paths modified by an agent commit against ForbiddenPath rules,
/// optionally authorizing specific `.github/workflows/*.yml` files when BOTH
/// `[ci_automation].enabled = true` AND the workitem's locked `VerificationContract.must_touch_globs`
/// explicitly includes the workflow path (ADR-0023, Fix #64).
pub fn validate_changed_paths_with_ci_policy(
    changed_paths: &[String],
    immutable_globs: &[String],
    ci_automation: Option<&crate::config::CiAutomationConfig>,
    contract_must_touch_globs: &[String],
) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();

    for raw_path in changed_paths {
        let path = raw_path.trim().trim_start_matches("./");
        if path.is_empty() {
            continue;
        }
        if crate::ci_workflow_policy::is_workflow_path(path) {
            let authorized = ci_automation.is_some_and(|cfg| {
                crate::ci_workflow_policy::is_workflow_path_authorized(
                    path,
                    cfg,
                    contract_must_touch_globs,
                )
            });
            if !authorized {
                errors.push(format!(
                    "ForbiddenPath: agent runs may not modify GitHub Actions workflow '{path}'"
                ));
            }
        }
        if path == ".agents" || path.starts_with(".agents/") {
            errors.push(format!(
                "ForbiddenPath: ephemeral harness directory '{path}' must not be committed"
            ));
        }
        for pattern in immutable_globs {
            if glob_match(pattern, path) {
                errors.push(format!(
                    "ForbiddenPath: '{path}' matches immutable glob '{pattern}'"
                ));
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Validate that a `VerificationContract.must_touch_globs` list authored by `Explore`, `Decompose`,
/// or `Scout` never mandates touching an agent-forbidden path (`.github/workflows/**` unless
/// permitted by `[ci_automation]`, or `.agents/**`) (Fix #56, ADR-0023 / Fix #64).
pub fn validate_must_touch_globs_not_forbidden(globs: &[String]) -> Result<(), Vec<String>> {
    validate_must_touch_globs_for_ci_config(globs, None)
}

/// Validate `VerificationContract.must_touch_globs` against ForbiddenPath rules, permitting
/// allowed CI workflow files when `ci_automation` has `enabled = true` (ADR-0023, Fix #64).
pub fn validate_must_touch_globs_for_ci_config(
    globs: &[String],
    ci_automation: Option<&crate::config::CiAutomationConfig>,
) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    for (idx, raw_glob) in globs.iter().enumerate() {
        let trimmed = raw_glob.trim();
        if trimmed.is_empty() {
            continue;
        }
        let branches = expand_glob_braces(trimmed).unwrap_or_else(|_| vec![trimmed.to_string()]);
        if branches.is_empty() {
            continue;
        }
        let all_workflows = branches.iter().all(|b| {
            let norm = b.trim().trim_start_matches("./");
            crate::ci_workflow_policy::is_workflow_path(norm)
        });
        if all_workflows {
            let allowed_by_ci_cfg = ci_automation.is_some_and(|cfg| {
                cfg.enabled
                    && branches.iter().all(|b| {
                        crate::ci_workflow_policy::is_workflow_path_allowed_by_config(b, cfg)
                    })
            });
            if !allowed_by_ci_cfg {
                errors.push(format!(
                    "VerificationContract.must_touch_globs[{idx}] ('{raw_glob}') targets ForbiddenPath '.github/workflows/**': agent runs may not modify GitHub Actions workflow files (unless explicitly enabled via [ci_automation] for non-release CI workflows). Remove workflow files from must_touch_globs (wire verification via repo scripts or additive .tsf.toml [[checks]], and note any manual CI workflow update for human maintainers in the ticket body)."
                ));
            }
            continue;
        }
        let all_agents = branches.iter().all(|b| {
            let norm = b.trim().trim_start_matches("./");
            norm == ".agents" || norm.starts_with(".agents/")
        });
        if all_agents {
            errors.push(format!(
                "VerificationContract.must_touch_globs[{idx}] ('{raw_glob}') targets ForbiddenPath '.agents/**': ephemeral harness directories must not be committed."
            ));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Validate that every `VerificationContract.must_touch_globs` entry inside a planning proposal
/// (`DecomposePlan`, `ExploreProposal`, `ScoutReport`, `WayfinderTurn`) does not target any
/// run-scoped `immutable_globs` pattern (including `.tsf.toml` and `.tsf/**` when the repository
/// uses host-owned `tsf-config`, Fix #60).
pub fn validate_proposal_must_touch_globs_against_immutable(
    proposal: &RunProposal,
    immutable_globs: &[String],
) -> Result<(), Vec<String>> {
    if immutable_globs.is_empty() {
        return Ok(());
    }
    let mut errors = Vec::new();
    let mut check_globs = |label: &str, globs: &[String]| {
        for (idx, raw_glob) in globs.iter().enumerate() {
            let trimmed = raw_glob.trim();
            if trimmed.is_empty() {
                continue;
            }
            let branches =
                expand_glob_braces(trimmed).unwrap_or_else(|_| vec![trimmed.to_string()]);
            if branches.is_empty() {
                continue;
            }
            if let Some(imm) = immutable_globs.iter().find(|imm_pat| {
                let imm_norm = imm_pat.trim().trim_start_matches("./");
                !imm_norm.is_empty()
                    && branches.iter().all(|b| {
                        let norm = b.trim().trim_start_matches("./");
                        norm == imm_norm || glob_match(imm_norm, norm)
                    })
            }) {
                errors.push(format!(
                    "{label}: VerificationContract.must_touch_globs[{idx}] ('{raw_glob}') targets ForbiddenPath / immutable glob '{imm}': coding agents cannot create or modify this path (host-owned factory config lives outside the target repo). Remove it from must_touch_globs."
                ));
            }
        }
    };

    match proposal {
        RunProposal::DecomposePlan(plan) => {
            for (idx, child) in plan.children.iter().enumerate() {
                if let Some(ref contract) = child.contract {
                    check_globs(
                        &format!("children[{idx}] ('{}')", child.id),
                        &contract.must_touch_globs,
                    );
                }
            }
        }
        RunProposal::ExploreProposal(exp) => {
            if let Some(ref contract) = exp.contract {
                check_globs("ExploreProposal", &contract.must_touch_globs);
            }
        }
        RunProposal::ScoutReport(report) => {
            for (idx, t) in report.tickets.iter().enumerate() {
                check_globs(
                    &format!("ScoutReport.tickets[{idx}]"),
                    &t.contract.must_touch_globs,
                );
            }
        }
        RunProposal::WayfinderTurn(turn) => {
            for (idx, child) in turn.new_tickets.iter().enumerate() {
                if let Some(ref contract) = child.contract {
                    check_globs(
                        &format!("WayfinderTurn.new_tickets[{idx}] ('{}')", child.id),
                        &contract.must_touch_globs,
                    );
                }
            }
        }
        _ => {}
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Validate `.tsf.toml` `[evidence].require_pr_screenshots_on_globs` against modified repository
/// paths, staged screenshot artifacts, and `tsf-artifact://<id>` Markdown embeds in `CodeChangeProposal`
/// (`#34` AC 2, Spec §1.4, §1.5).
pub fn validate_required_screenshots(
    changed_paths: &[String],
    require_pr_screenshots_on_globs: &[String],
    proposal: &CodeChangeProposal,
    staged_artifacts: &BTreeSet<String>,
) -> Result<(), Vec<String>> {
    if require_pr_screenshots_on_globs.is_empty() {
        return Ok(());
    }

    let mut matched_pairs: Vec<(String, String)> = Vec::new();
    for raw_path in changed_paths {
        let path = raw_path.trim().trim_start_matches("./");
        if path.is_empty() {
            continue;
        }
        for glob in require_pr_screenshots_on_globs {
            let pat = glob.trim();
            if pat.is_empty() {
                continue;
            }
            // Match either full `<path>` or repo-stripped `<subpath>` when multi-repo prefixes `<repo>/<path>`.
            let repo_stripped = path.split_once('/').map(|(_, rest)| rest);
            if glob_match(pat, path) || repo_stripped.is_some_and(|sub| glob_match(pat, sub)) {
                matched_pairs.push((path.to_string(), pat.to_string()));
                break;
            }
        }
    }

    if matched_pairs.is_empty() {
        return Ok(());
    }

    let mut embedded_staged = BTreeSet::new();
    for text in [&proposal.evidence_md, &proposal.summary_md] {
        for artifact_id in extract_tsf_artifact_refs(text) {
            if staged_artifacts.contains(&artifact_id) {
                embedded_staged.insert(artifact_id);
            }
        }
    }

    if !embedded_staged.is_empty() {
        return Ok(());
    }

    let triggers = matched_pairs
        .iter()
        .take(5)
        .map(|(p, g)| format!("'{p}' (matched '{g}')"))
        .collect::<Vec<_>>()
        .join(", ");

    Err(vec![format!(
        "changed path(s) {triggers} matched .tsf.toml require_pr_screenshots_on_globs, \
so you must capture at least one PNG/WebP/SVG screenshot, call `stage_artifact`, \
and embed the returned `![alt](tsf-artifact://<id>)` Markdown link in `CodeChange.evidence_md`"
    )])
}

/// Validate a modified `.tsf.toml` file (rejects invalid schema or emptied `[[checks]]`).
pub fn validate_tsf_toml_update(raw_tsf_toml: &str) -> Result<(), String> {
    let cfg = RepoConfig::from_toml_str(raw_tsf_toml).map_err(|e| e.to_string())?;
    if cfg.checks.is_empty() {
        return Err(".tsf.toml [[checks]] must not be empty".into());
    }
    Ok(())
}

/// Maximum number of expanded patterns produced by `{a,b}` brace alternation in a single glob.
pub const MAX_GLOB_BRACE_EXPANSIONS: usize = 256;

/// Maximum brace nesting depth permitted in a single glob pattern.
pub const MAX_GLOB_BRACE_DEPTH: usize = 8;

/// Validate a repository-relative glob pattern (`**`, `*`, `?`, and bounded `{a,b}` brace alternation).
pub fn validate_glob_pattern(pattern: &str) -> Result<(), String> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return Err("glob pattern must not be empty".into());
    }
    expand_glob_braces(trimmed).map(|_| ())
}

fn expand_glob_braces(pattern: &str) -> Result<Vec<String>, String> {
    expand_glob_braces_inner(pattern, 0, MAX_GLOB_BRACE_EXPANSIONS)
}

fn expand_glob_braces_inner(
    pattern: &str,
    depth: usize,
    max_expansions: usize,
) -> Result<Vec<String>, String> {
    if depth > MAX_GLOB_BRACE_DEPTH {
        return Err(format!(
            "glob brace nesting exceeds maximum depth of {MAX_GLOB_BRACE_DEPTH}"
        ));
    }

    let bytes = pattern.as_bytes();
    let mut open_idx = None;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'{' {
            open_idx = Some(idx);
            break;
        }
        if b == b'}' {
            return Err("unmatched closing '}' in glob pattern".into());
        }
    }

    let Some(start) = open_idx else {
        return Ok(vec![pattern.to_string()]);
    };

    if depth + 1 > MAX_GLOB_BRACE_DEPTH {
        return Err(format!(
            "glob brace nesting exceeds maximum depth of {MAX_GLOB_BRACE_DEPTH}"
        ));
    }

    let mut level = 0usize;
    let mut close_idx = None;
    let mut branch_start = start + 1;
    let mut branches: Vec<&str> = Vec::new();

    for (idx, &b) in bytes.iter().enumerate().skip(start + 1) {
        match b {
            b'{' => {
                level += 1;
            }
            b'}' => {
                if level == 0 {
                    branches.push(&pattern[branch_start..idx]);
                    close_idx = Some(idx);
                    break;
                }
                level -= 1;
            }
            b',' if level == 0 => {
                branches.push(&pattern[branch_start..idx]);
                branch_start = idx + 1;
            }
            _ => {}
        }
    }

    let Some(end) = close_idx else {
        return Err("unclosed '{' in glob pattern".into());
    };

    if start + 1 == end {
        return Err("empty brace group '{}' in glob pattern".into());
    }

    let prefix = &pattern[..start];
    let suffix = &pattern[end + 1..];

    let expanded_suffixes = expand_glob_braces_inner(suffix, depth, max_expansions)?;
    let suffix_count = expanded_suffixes.len().max(1);

    let mut expanded_branches: Vec<String> = Vec::new();
    for branch in branches {
        let remaining_branch_budget = max_expansions / suffix_count;
        if remaining_branch_budget == 0 || expanded_branches.len() >= remaining_branch_budget {
            return Err(format!(
                "glob brace expansion exceeds maximum of {MAX_GLOB_BRACE_EXPANSIONS} variants"
            ));
        }
        let sub = expand_glob_braces_inner(
            branch,
            depth + 1,
            remaining_branch_budget - expanded_branches.len(),
        )?;
        if expanded_branches
            .len()
            .saturating_add(sub.len())
            .saturating_mul(suffix_count)
            > max_expansions
        {
            return Err(format!(
                "glob brace expansion exceeds maximum of {MAX_GLOB_BRACE_EXPANSIONS} variants"
            ));
        }
        expanded_branches.extend(sub);
    }

    let total = expanded_branches.len().saturating_mul(expanded_suffixes.len());
    if total > max_expansions {
        return Err(format!(
            "glob brace expansion exceeds maximum of {MAX_GLOB_BRACE_EXPANSIONS} variants"
        ));
    }

    let mut out = Vec::with_capacity(total);
    for b in &expanded_branches {
        for s in &expanded_suffixes {
            let mut combined = String::with_capacity(prefix.len() + b.len() + s.len());
            combined.push_str(prefix);
            combined.push_str(b);
            combined.push_str(s);
            out.push(combined);
        }
    }
    Ok(out)
}

/// Simple deterministic glob matcher supporting `**`, `*`, `?`, and bounded `{a,b}` brace
/// alternation over POSIX `/` paths.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    if !pattern.contains('{') && !pattern.contains('}') {
        return glob_match_no_braces(pattern, path);
    }
    let Ok(expanded) = expand_glob_braces(pattern) else {
        return false;
    };
    expanded.iter().any(|p| glob_match_no_braces(p, path))
}

fn glob_match_no_braces(pattern: &str, path: &str) -> bool {
    let p_chars: Vec<char> = pattern.chars().collect();
    let s_chars: Vec<char> = path.chars().collect();
    glob_match_slice(&p_chars, &s_chars)
}

fn glob_match_slice(pat: &[char], text: &[char]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    while pi < pat.len() {
        if pat[pi] == '*' {
            // Check for `**` (matches across `/`)
            if pi + 1 < pat.len() && pat[pi + 1] == '*' {
                let mut next_pi = pi + 2;
                if next_pi < pat.len() && pat[next_pi] == '/' {
                    next_pi += 1;
                    // Match zero or more leading segments (including empty prefix)
                    if glob_match_slice(&pat[next_pi..], &text[ti..]) {
                        return true;
                    }
                    for k in ti..text.len() {
                        if text[k] == '/' && glob_match_slice(&pat[next_pi..], &text[k + 1..]) {
                            return true;
                        }
                    }
                    return false;
                }
                for k in ti..=text.len() {
                    if glob_match_slice(&pat[next_pi..], &text[k..]) {
                        return true;
                    }
                }
                return false;
            }
            // Single `*` matches zero or more non-`/` characters
            let next_pi = pi + 1;
            for k in ti..=text.len() {
                if glob_match_slice(&pat[next_pi..], &text[k..]) {
                    return true;
                }
                if k < text.len() && text[k] == '/' {
                    break;
                }
            }
            return false;
        }
        if ti >= text.len() {
            return false;
        }
        if pat[pi] == '?' {
            if text[ti] == '/' {
                return false;
            }
            pi += 1;
            ti += 1;
        } else if pat[pi] == text[ti] {
            pi += 1;
            ti += 1;
        } else {
            return false;
        }
    }
    ti == text.len()
}

/// Recursively inspect a serialized JSON Schema value and return `true` if any node
/// emits `"format": "uint64"` (or `"uint32"`/`"uint"`), which triggers `claude` stderr warnings.
pub fn has_uint64_format(schema: &serde_json::Value) -> bool {
    match schema {
        serde_json::Value::Object(map) => {
            if let Some(serde_json::Value::String(fmt)) = map.get("format")
                && fmt.starts_with("uint")
            {
                return true;
            }
            map.values().any(has_uint64_format)
        }
        serde_json::Value::Array(items) => items.iter().any(has_uint64_format),
        _ => false,
    }
}
