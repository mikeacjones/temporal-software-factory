//! Host-owned Runner execution platforms, portable requirements, check groups,
//! and immutable execution admission plans (ADR-0021, Phase 4 Spec §3.1–§3.3).
//!
//! Pure, deterministic, zero I/O, zero `HashMap`/`HashSet`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::capacity::CapacityGroupBudget;
use crate::config::{CheckStepConfig, HOST_MAX_TIMEOUT_MINUTES, RunnerCache, RunnerConfig, RunnerPool};
use crate::identity::validate_provider_slug;

/// Default timeout (minutes) applied when mapping v1 [`RunnerPool`] values standalone.
pub const DEFAULT_V1_RUNNER_TIMEOUT_MINUTES: u32 = 30;

/// Errors returned when validating platform identifiers, capabilities, or execution plans.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ExecutionPlanError {
    #[error("invalid {kind} '{value}': {reason}")]
    InvalidIdentifier {
        kind: &'static str,
        value: String,
        reason: &'static str,
    },

    #[error("stale execution plan for platform '{platform_id}': {reason}")]
    StaleExecutionPlan {
        platform_id: String,
        reason: String,
    },

    #[error("invalid check group '{name}': {reason}")]
    InvalidCheckGroup { name: String, reason: String },

    #[error("no matching execution platform: {reason}")]
    NoMatchingPlatform { reason: String },

    #[error("invalid execution timeout: {reason}")]
    InvalidTimeout { reason: String },
}

/// Portable Runner operating system target (Spec §3.1, §3.2, ADR-0021).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum RunnerOs {
    Linux,
    Macos,
}

impl RunnerOs {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Macos => "macos",
        }
    }
}

impl fmt::Display for RunnerOs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RunnerOs {
    type Err = ExecutionPlanError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "linux" => Ok(Self::Linux),
            "macos" => Ok(Self::Macos),
            _ => Err(ExecutionPlanError::InvalidIdentifier {
                kind: "runner_os",
                value: s.to_string(),
                reason: "expected 'linux' or 'macos'",
            }),
        }
    }
}

/// Portable Runner CPU architecture target (Spec §3.1, §3.2, ADR-0021).
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
pub enum RunnerArch {
    #[default]
    #[serde(rename = "arm64", alias = "aarch64")]
    Arm64,
    #[serde(rename = "x86_64", alias = "amd64")]
    X86_64,
}

impl RunnerArch {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Arm64 => "arm64",
            Self::X86_64 => "x86_64",
        }
    }
}

impl fmt::Display for RunnerArch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RunnerArch {
    type Err = ExecutionPlanError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "arm64" | "aarch64" => Ok(Self::Arm64),
            "x86_64" | "amd64" => Ok(Self::X86_64),
            _ => Err(ExecutionPlanError::InvalidIdentifier {
                kind: "runner_arch",
                value: s.to_string(),
                reason: "expected 'arm64' or 'x86_64'",
            }),
        }
    }
}

/// Host-owned capacity group identifier (e.g. `"studio-linux"`, `"studio-linux-vm"`, `"studio-macos"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct CapacityGroupId(pub String);

impl CapacityGroupId {
    pub fn new(id: impl Into<String>) -> Result<Self, ExecutionPlanError> {
        let value = id.into();
        validate_slug("capacity_group_id", &value)?;
        Ok(Self(value))
    }

    pub fn validate(&self) -> Result<(), ExecutionPlanError> {
        validate_slug("capacity_group_id", &self.0)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CapacityGroupId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for CapacityGroupId {
    type Err = ExecutionPlanError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

/// Host-owned Execution platform identifier (e.g. `"studio-linux-web"`, `"studio-linux-container-vm"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct PlatformId(pub String);

impl PlatformId {
    pub fn new(id: impl Into<String>) -> Result<Self, ExecutionPlanError> {
        let value = id.into();
        validate_slug("platform_id", &value)?;
        Ok(Self(value))
    }

    pub fn validate(&self) -> Result<(), ExecutionPlanError> {
        validate_slug("platform_id", &self.0)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PlatformId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for PlatformId {
    type Err = ExecutionPlanError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

/// Host-verified Runner capability tag (e.g. `"rust"`, `"node22"`, `"playwright-chromium"`, `"docker-build"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(transparent)]
pub struct RunnerCapability(pub String);

impl RunnerCapability {
    pub fn new(cap: impl Into<String>) -> Result<Self, ExecutionPlanError> {
        let value = cap.into();
        validate_slug("runner_capability", &value)?;
        Ok(Self(value))
    }

    pub fn validate(&self) -> Result<(), ExecutionPlanError> {
        validate_slug("runner_capability", &self.0)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RunnerCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for RunnerCapability {
    type Err = ExecutionPlanError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

fn validate_slug(kind: &'static str, raw: &str) -> Result<(), ExecutionPlanError> {
    validate_provider_slug(kind, raw).map_err(|err| ExecutionPlanError::InvalidIdentifier {
        kind,
        value: raw.to_string(),
        reason: match err {
            crate::identity::IdentityError::InvalidProviderId { reason, .. } => reason,
            _ => "invalid identifier",
        },
    })
}

/// Isolation boundary enforced for a Runner Execution platform (Spec §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RunnerIsolationProfile {
    ContainerEgressGuarded,
    DisposableVmSoftnet,
    ExternalRemote,
}

/// Concrete compute resource allocation admitted for a single Run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
pub struct ResourceAllocation {
    pub memory_mib: u64,
    pub vcpus: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_disk_gib: Option<u32>,
}

/// Portable resource tier declared in `.tsf.toml` v2 (Spec §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RunnerResourceTier {
    Standard,
    Heavy,
    MacosSlot,
}

/// Alias matching Spec §3.2 / ADR-0021 naming.
pub type ResourceTier = RunnerResourceTier;

impl RunnerResourceTier {
    /// Default concrete [`ResourceAllocation`] corresponding to each portable tier.
    pub const fn default_allocation(self) -> ResourceAllocation {
        match self {
            Self::Standard => ResourceAllocation {
                memory_mib: 8 * 1024,
                vcpus: 4,
                ephemeral_disk_gib: None,
            },
            Self::Heavy => ResourceAllocation {
                memory_mib: 16 * 1024,
                vcpus: 8,
                ephemeral_disk_gib: None,
            },
            Self::MacosSlot => ResourceAllocation {
                memory_mib: 24 * 1024,
                vcpus: 8,
                ephemeral_disk_gib: None,
            },
        }
    }
}

/// Host-owned Execution platform descriptor registered in `host.toml` (Spec §3.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunnerPlatformDescriptor {
    pub id: PlatformId,
    pub adapter: String,
    pub capacity_group: CapacityGroupId,
    pub os: String,
    pub arch: String,
    pub isolation: RunnerIsolationProfile,
    #[serde(default)]
    pub capabilities: BTreeSet<RunnerCapability>,
    pub platform_revision: String,
    pub image_revision: String,
    pub verified: bool,
}

/// Probed/verified capability inventory returned by `RunnerBackend::inspect()` (Spec §3.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RunnerCapabilities {
    pub platform_id: PlatformId,
    pub platform_revision: String,
    pub image_revision: String,
    pub os: String,
    pub arch: String,
    pub isolation: RunnerIsolationProfile,
    #[serde(default)]
    pub capabilities: BTreeSet<RunnerCapability>,
    pub verified: bool,
    #[serde(default)]
    pub diagnostics: Vec<String>,
}

/// Portable, vendor-free Runner requirements declared by a repository `.tsf.toml` (Spec §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PortableRunnerRequirements {
    pub os: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    pub resources: RunnerResourceTier,
    #[serde(default)]
    pub requires: BTreeSet<RunnerCapability>,
    pub timeout_minutes: u32,
    #[serde(default)]
    pub caches: BTreeSet<RunnerCache>,
}

/// Alias matching Spec §3.2 / ADR-0021 naming.
pub type RunnerRequirements = PortableRunnerRequirements;

/// Ordered group of checks executed atomically on one admitted Runner as a single Run (Spec §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CheckGroupSpec {
    pub name: String,
    pub requirements: PortableRunnerRequirements,
    pub checks: Vec<CheckStepConfig>,
    #[serde(default)]
    pub artifacts_on_failure: Vec<String>,
}

impl CheckGroupSpec {
    /// Validate non-empty name, non-empty checks, unique check names, and bounded timeout.
    pub fn validate(&self) -> Result<(), ExecutionPlanError> {
        if self.name.trim().is_empty() {
            return Err(ExecutionPlanError::InvalidCheckGroup {
                name: self.name.clone(),
                reason: "check group name must not be empty".into(),
            });
        }
        if self.checks.is_empty() {
            return Err(ExecutionPlanError::InvalidCheckGroup {
                name: self.name.clone(),
                reason: "check group must contain at least one check".into(),
            });
        }
        if self.requirements.timeout_minutes == 0
            || self.requirements.timeout_minutes > HOST_MAX_TIMEOUT_MINUTES
        {
            return Err(ExecutionPlanError::InvalidCheckGroup {
                name: self.name.clone(),
                reason: format!(
                    "timeout_minutes {} must be within 1..={HOST_MAX_TIMEOUT_MINUTES}",
                    self.requirements.timeout_minutes
                ),
            });
        }
        let mut seen = BTreeSet::new();
        for check in &self.checks {
            if check.name.trim().is_empty() || check.cmd.trim().is_empty() {
                return Err(ExecutionPlanError::InvalidCheckGroup {
                    name: self.name.clone(),
                    reason: "each check requires non-empty name and cmd".into(),
                });
            }
            if !seen.insert(check.name.as_str()) {
                return Err(ExecutionPlanError::InvalidCheckGroup {
                    name: self.name.clone(),
                    reason: format!("duplicate check name '{}'", check.name),
                });
            }
        }
        Ok(())
    }
}

/// Immutable execution plan resolved once and recorded in Temporal workflow history before
/// capacity admission (Spec §3.3). Contains zero credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResolvedExecutionPlan {
    pub platform_id: PlatformId,
    pub platform_revision: String,
    pub image_revision: String,
    #[serde(default)]
    pub capabilities: BTreeSet<RunnerCapability>,
    pub allocation: ResourceAllocation,
    pub capacity_group: CapacityGroupId,
    pub task_queue: String,
    pub isolation: RunnerIsolationProfile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_minutes: Option<u32>,
    /// Optional explicit ordered model candidates resolved from `[projects.models]` /
    /// trusted base `.tsf.toml` `[models]`. Empty when omitted (preserves default routing).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub model_candidates: Vec<crate::harness::HarnessCandidate>,
}

impl ResolvedExecutionPlan {
    /// Fail-closed check verifying that live inspected [`RunnerCapabilities`] still match this
    /// admitted plan without platform/image drift (Spec §3.3).
    pub fn verify_matches_live(&self, live: &RunnerCapabilities) -> Result<(), ExecutionPlanError> {
        if !live.verified {
            return Err(ExecutionPlanError::StaleExecutionPlan {
                platform_id: self.platform_id.0.clone(),
                reason: "live platform failed verification probe".into(),
            });
        }
        if live.platform_id != self.platform_id {
            return Err(ExecutionPlanError::StaleExecutionPlan {
                platform_id: self.platform_id.0.clone(),
                reason: format!("live platform_id '{}' does not match admitted plan", live.platform_id),
            });
        }
        if live.platform_revision != self.platform_revision {
            return Err(ExecutionPlanError::StaleExecutionPlan {
                platform_id: self.platform_id.0.clone(),
                reason: format!(
                    "platform_revision drifted from '{}' to '{}'",
                    self.platform_revision, live.platform_revision
                ),
            });
        }
        if live.image_revision != self.image_revision {
            return Err(ExecutionPlanError::StaleExecutionPlan {
                platform_id: self.platform_id.0.clone(),
                reason: format!(
                    "image_revision drifted from '{}' to '{}'",
                    self.image_revision, live.image_revision
                ),
            });
        }
        if live.isolation != self.isolation {
            return Err(ExecutionPlanError::StaleExecutionPlan {
                platform_id: self.platform_id.0.clone(),
                reason: "isolation profile drifted from admitted plan".into(),
            });
        }
        let missing: Vec<&str> = self
            .capabilities
            .difference(&live.capabilities)
            .map(RunnerCapability::as_str)
            .collect();
        if !missing.is_empty() {
            return Err(ExecutionPlanError::StaleExecutionPlan {
                platform_id: self.platform_id.0.clone(),
                reason: format!("missing required capabilities: {}", missing.join(", ")),
            });
        }
        Ok(())
    }
}

/// Host-verified container-runtime capabilities that justify selecting a scarce `tart_linux`
/// disposable VM platform (`studio-linux-container-vm`). General-purpose Linux workloads that do
/// not require one of these capabilities must run on container platforms (`docker`) and fail closed
/// if no container platform is verified rather than silently falling back to a `tart_linux` VM.
const TART_LINUX_VM_ONLY_CAPABILITIES: &[&str] =
    &["docker-build", "docker-run", "container-verify"];

/// Pure deterministic execution plan resolver (Spec §3.3, ADR-0021).
///
/// Matches portable repository [`RunnerRequirements`] against verified host-owned
/// [`RunnerPlatformDescriptor`]s and configured [`CapacityGroupBudget`] ceilings,
/// preferring container platforms over disposable VMs for general Linux workloads and
/// picking the narrowest matching platform (fewest extra capabilities first, tie-broken
/// lexicographically by [`PlatformId`]), clamping the run timeout to
/// `min(project_max_timeout_minutes, HOST_MAX_TIMEOUT_MINUTES)`.
pub fn resolve_execution_plan(
    req: &RunnerRequirements,
    available_platforms: &[RunnerPlatformDescriptor],
    groups: &BTreeMap<String, CapacityGroupBudget>,
    project_max_timeout_minutes: u32,
    requested_timeout_minutes: Option<u32>,
) -> Result<ResolvedExecutionPlan, ExecutionPlanError> {
    let target_os = RunnerOs::from_str(&req.os)?;
    let target_arch = match req.arch.as_deref() {
        Some(raw) => RunnerArch::from_str(raw)?,
        None => RunnerArch::Arm64,
    };

    if project_max_timeout_minutes == 0 {
        return Err(ExecutionPlanError::InvalidTimeout {
            reason: "project_max_timeout_minutes must be >= 1".into(),
        });
    }
    let raw_timeout = requested_timeout_minutes.unwrap_or(req.timeout_minutes);
    if raw_timeout == 0 {
        return Err(ExecutionPlanError::InvalidTimeout {
            reason: "requested timeout_minutes must be >= 1".into(),
        });
    }
    let timeout_ceiling = project_max_timeout_minutes.min(HOST_MAX_TIMEOUT_MINUTES);
    let clamped_timeout = raw_timeout.min(timeout_ceiling);

    let mut candidates: Vec<(&RunnerPlatformDescriptor, ResourceAllocation, usize)> = Vec::new();
    let mut rejection_notes: Vec<String> = Vec::new();

    for desc in available_platforms {
        if !desc.verified {
            rejection_notes.push(format!("{}: unverified", desc.id));
            continue;
        }
        if desc.platform_revision.trim().is_empty() || desc.image_revision.trim().is_empty() {
            rejection_notes.push(format!("{}: missing platform_revision or image_revision", desc.id));
            continue;
        }
        let Ok(desc_os) = RunnerOs::from_str(&desc.os) else {
            rejection_notes.push(format!("{}: unsupported os '{}'", desc.id, desc.os));
            continue;
        };
        if desc_os != target_os {
            continue;
        }
        let Ok(desc_arch) = RunnerArch::from_str(&desc.arch) else {
            rejection_notes.push(format!("{}: unsupported arch '{}'", desc.id, desc.arch));
            continue;
        };
        if desc_arch != target_arch {
            continue;
        }
        if desc.adapter == "tart_linux"
            && !req
                .requires
                .iter()
                .any(|c| TART_LINUX_VM_ONLY_CAPABILITIES.contains(&c.as_str()))
        {
            rejection_notes.push(format!(
                "{}: tart_linux VM requires an explicit container-runtime capability ({})",
                desc.id,
                TART_LINUX_VM_ONLY_CAPABILITIES.join(", ")
            ));
            continue;
        }
        if !req.requires.is_subset(&desc.capabilities) {
            let missing: Vec<&str> = req
                .requires
                .difference(&desc.capabilities)
                .map(RunnerCapability::as_str)
                .collect();
            rejection_notes.push(format!(
                "{}: missing capabilities [{}]",
                desc.id,
                missing.join(", ")
            ));
            continue;
        }
        let Some(group) = groups.get(desc.capacity_group.as_str()) else {
            rejection_notes.push(format!(
                "{}: unknown capacity_group '{}'",
                desc.id, desc.capacity_group
            ));
            continue;
        };
        if group.max_concurrent_runs == 0 {
            rejection_notes.push(format!(
                "{}: capacity_group '{}' has max_concurrent_runs = 0",
                desc.id, desc.capacity_group
            ));
            continue;
        }

        let allocation = allocation_for_requirement(target_os, req.resources, desc);
        if allocation.memory_mib > u64::from(group.memory_mib) {
            rejection_notes.push(format!(
                "{}: requires {} MiB exceeding capacity_group '{}' ceiling {} MiB",
                desc.id, allocation.memory_mib, desc.capacity_group, group.memory_mib
            ));
            continue;
        }

        let extra_caps = desc.capabilities.len().saturating_sub(req.requires.len());
        candidates.push((desc, allocation, extra_caps));
    }

    if candidates.is_empty() {
        let req_caps: Vec<&str> = req.requires.iter().map(RunnerCapability::as_str).collect();
        let detail = if rejection_notes.is_empty() {
            "no platforms match requested os/arch".to_string()
        } else {
            rejection_notes.join("; ")
        };
        return Err(ExecutionPlanError::NoMatchingPlatform {
            reason: format!(
                "os={}, arch={}, resources={:?}, requires=[{}]: {detail}",
                target_os,
                target_arch,
                req.resources,
                req_caps.join(", ")
            ),
        });
    }

    // Deterministic ranking: on Linux, prefer container platforms (`ContainerEgressGuarded`)
    // over disposable VMs (`DisposableVmSoftnet`) before comparing extra capabilities, then
    // fewest extra capabilities first (prefer narrower platforms such as `studio-linux-base`
    // over `studio-linux-web`), tie-broken lexicographically by `PlatformId`.
    let isolation_rank = |iso: RunnerIsolationProfile| -> u8 {
        match iso {
            RunnerIsolationProfile::ContainerEgressGuarded => 0,
            RunnerIsolationProfile::DisposableVmSoftnet => 1,
            RunnerIsolationProfile::ExternalRemote => 2,
        }
    };
    candidates.sort_by(|(a_desc, _, a_extra), (b_desc, _, b_extra)| {
        isolation_rank(a_desc.isolation)
            .cmp(&isolation_rank(b_desc.isolation))
            .then_with(|| a_extra.cmp(b_extra))
            .then_with(|| a_desc.id.as_str().cmp(b_desc.id.as_str()))
    });

    let (chosen, allocation, _) = candidates[0];
    let task_queue = match target_os {
        RunnerOs::Linux => "runner-linux".to_string(),
        RunnerOs::Macos => "runner-macos".to_string(),
    };

    Ok(ResolvedExecutionPlan {
        platform_id: chosen.id.clone(),
        platform_revision: chosen.platform_revision.clone(),
        image_revision: chosen.image_revision.clone(),
        capabilities: req.requires.clone(),
        allocation,
        capacity_group: chosen.capacity_group.clone(),
        task_queue,
        isolation: chosen.isolation,
        timeout_minutes: Some(clamped_timeout),
        model_candidates: Vec::new(),
    })
}

fn allocation_for_requirement(
    os: RunnerOs,
    resources: RunnerResourceTier,
    desc: &RunnerPlatformDescriptor,
) -> ResourceAllocation {
    if os == RunnerOs::Macos || resources == RunnerResourceTier::MacosSlot {
        return ResourceAllocation {
            memory_mib: 24 * 1024,
            vcpus: 6,
            ephemeral_disk_gib: None,
        };
    }
    let is_linux_vm =
        desc.adapter == "tart_linux" || desc.capacity_group.as_str() == "studio-linux-vm";
    match resources {
        RunnerResourceTier::Standard => ResourceAllocation {
            memory_mib: 8 * 1024,
            vcpus: 4,
            ephemeral_disk_gib: None,
        },
        RunnerResourceTier::Heavy if is_linux_vm => ResourceAllocation {
            memory_mib: 12 * 1024,
            vcpus: 6,
            ephemeral_disk_gib: None,
        },
        RunnerResourceTier::Heavy => ResourceAllocation {
            memory_mib: 16 * 1024,
            vcpus: 8,
            ephemeral_disk_gib: None,
        },
        RunnerResourceTier::MacosSlot => ResourceAllocation {
            memory_mib: 24 * 1024,
            vcpus: 6,
            ephemeral_disk_gib: None,
        },
    }
}

/// Lossless v1 compatibility mapper from [`RunnerPool`] to [`PortableRunnerRequirements`]
/// (Spec §3.2, §6).
pub fn portable_requirements_from_v1_pool(pool: RunnerPool) -> PortableRunnerRequirements {
    match pool {
        RunnerPool::LinuxStandard => PortableRunnerRequirements {
            os: "linux".to_string(),
            arch: None,
            resources: RunnerResourceTier::Standard,
            requires: BTreeSet::from([RunnerCapability("linux".to_string())]),
            timeout_minutes: DEFAULT_V1_RUNNER_TIMEOUT_MINUTES,
            caches: BTreeSet::new(),
        },
        RunnerPool::LinuxHeavy => PortableRunnerRequirements {
            os: "linux".to_string(),
            arch: None,
            resources: RunnerResourceTier::Heavy,
            requires: BTreeSet::from([RunnerCapability("linux".to_string())]),
            timeout_minutes: DEFAULT_V1_RUNNER_TIMEOUT_MINUTES,
            caches: BTreeSet::new(),
        },
        RunnerPool::MacosXcode => PortableRunnerRequirements {
            os: "macos".to_string(),
            arch: Some("arm64".to_string()),
            resources: RunnerResourceTier::MacosSlot,
            requires: BTreeSet::from([
                RunnerCapability("macos".to_string()),
                RunnerCapability("xcode".to_string()),
            ]),
            timeout_minutes: DEFAULT_V1_RUNNER_TIMEOUT_MINUTES,
            caches: BTreeSet::new(),
        },
    }
}

/// Lossless mapping of a v1 [`RunnerConfig`] preserving both its default pool and every
/// per-task pool override in `task_pools` (Spec §3.2, §6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PortableRunnerConfigMapping {
    pub default: PortableRunnerRequirements,
    #[serde(default)]
    pub task_overrides: BTreeMap<String, PortableRunnerRequirements>,
}

impl PortableRunnerConfigMapping {
    /// Resolve the portable requirements for `task`, falling back to `default`.
    pub fn for_task(&self, task: &str) -> &PortableRunnerRequirements {
        self.task_overrides.get(task).unwrap_or(&self.default)
    }
}

/// Lossless v1 compatibility mapper from a full v1 [`RunnerConfig`] to
/// [`PortableRunnerConfigMapping`], preserving every `task_pools` override.
pub fn portable_requirements_from_v1_runner(runner: &RunnerConfig) -> PortableRunnerConfigMapping {
    let caches: BTreeSet<RunnerCache> = runner.caches.iter().copied().collect();
    let map_pool = |pool: RunnerPool| {
        let mut req = portable_requirements_from_v1_pool(pool);
        req.timeout_minutes = runner.timeout_minutes;
        req.caches = caches.clone();
        req
    };
    let default = map_pool(runner.pool);
    let task_overrides = runner
        .task_pools
        .iter()
        .map(|(task, &pool)| (task.clone(), map_pool(pool)))
        .collect();
    PortableRunnerConfigMapping {
        default,
        task_overrides,
    }
}

/// Reverse mapper recovering canonical v1 [`RunnerPool`] from [`PortableRunnerRequirements`]
/// when the requirements represent one of the three v1 pool tiers with a compatible architecture.
pub fn v1_pool_from_portable_requirements(req: &PortableRunnerRequirements) -> Option<RunnerPool> {
    let arch_compatible = matches!(req.arch.as_deref(), None | Some("arm64") | Some("aarch64"));
    if !arch_compatible {
        return None;
    }
    match (req.os.as_str(), req.resources) {
        ("linux", RunnerResourceTier::Standard)
            if req.requires == BTreeSet::from([RunnerCapability("linux".to_string())]) =>
        {
            Some(RunnerPool::LinuxStandard)
        }
        ("linux", RunnerResourceTier::Heavy)
            if req.requires == BTreeSet::from([RunnerCapability("linux".to_string())]) =>
        {
            Some(RunnerPool::LinuxHeavy)
        }
        ("macos", RunnerResourceTier::MacosSlot)
            if req.requires
                == BTreeSet::from([
                    RunnerCapability("macos".to_string()),
                    RunnerCapability("xcode".to_string()),
                ]) =>
        {
            Some(RunnerPool::MacosXcode)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CheckTier;

    #[test]
    fn v1_runner_pool_maps_losslessly_and_round_trips() {
        for pool in [
            RunnerPool::LinuxStandard,
            RunnerPool::LinuxHeavy,
            RunnerPool::MacosXcode,
        ] {
            let portable = portable_requirements_from_v1_pool(pool);
            assert_eq!(v1_pool_from_portable_requirements(&portable), Some(pool));
            let json = serde_json::to_string(&portable).unwrap();
            let back: PortableRunnerRequirements = serde_json::from_str(&json).unwrap();
            assert_eq!(back, portable);
        }

        let cfg = RunnerConfig {
            pool: RunnerPool::LinuxHeavy,
            os: None,
            arch: None,
            resources: None,
            requires: Vec::new(),
            timeout_minutes: 35,
            caches: vec![RunnerCache::Cargo, RunnerCache::Npm],
            task_pools: BTreeMap::from([
                ("ios-build".into(), RunnerPool::MacosXcode),
                ("lint".into(), RunnerPool::LinuxStandard),
            ]),
            lsp_plugins: None,
            toolchains: BTreeMap::new(),
        };
        let mapped = portable_requirements_from_v1_runner(&cfg);
        assert_eq!(mapped.default.timeout_minutes, 35);
        assert_eq!(
            mapped.default.caches,
            BTreeSet::from([RunnerCache::Cargo, RunnerCache::Npm])
        );
        assert_eq!(
            v1_pool_from_portable_requirements(&mapped.default),
            Some(RunnerPool::LinuxHeavy)
        );
        assert_eq!(mapped.task_overrides.len(), 2);
        assert_eq!(
            v1_pool_from_portable_requirements(mapped.for_task("ios-build")),
            Some(RunnerPool::MacosXcode)
        );
        assert_eq!(mapped.for_task("ios-build").timeout_minutes, 35);
        assert_eq!(
            mapped.for_task("ios-build").caches,
            BTreeSet::from([RunnerCache::Cargo, RunnerCache::Npm])
        );
        assert_eq!(
            v1_pool_from_portable_requirements(mapped.for_task("lint")),
            Some(RunnerPool::LinuxStandard)
        );
        assert_eq!(mapped.for_task("unknown-task"), &mapped.default);
    }

    #[test]
    fn v1_pool_reverse_mapping_rejects_incompatible_architectures() {
        let mut macos_x86 = portable_requirements_from_v1_pool(RunnerPool::MacosXcode);
        macos_x86.arch = Some("x86_64".into());
        assert_eq!(v1_pool_from_portable_requirements(&macos_x86), None);

        let mut linux_x86 = portable_requirements_from_v1_pool(RunnerPool::LinuxStandard);
        linux_x86.arch = Some("x86_64".into());
        assert_eq!(v1_pool_from_portable_requirements(&linux_x86), None);

        let mut linux_arm64 = portable_requirements_from_v1_pool(RunnerPool::LinuxHeavy);
        linux_arm64.arch = Some("arm64".into());
        assert_eq!(
            v1_pool_from_portable_requirements(&linux_arm64),
            Some(RunnerPool::LinuxHeavy)
        );

        let mut macos_aarch64 = portable_requirements_from_v1_pool(RunnerPool::MacosXcode);
        macos_aarch64.arch = Some("aarch64".into());
        assert_eq!(
            v1_pool_from_portable_requirements(&macos_aarch64),
            Some(RunnerPool::MacosXcode)
        );
    }

    #[test]
    fn resolved_execution_plan_detects_revision_and_capability_drift() {
        let plan = ResolvedExecutionPlan {
            platform_id: PlatformId::new("studio-linux-web").unwrap(),
            platform_revision: "plat-rev-1".into(),
            image_revision: "sha256:aaaa".into(),
            capabilities: BTreeSet::from([
                RunnerCapability::new("rust").unwrap(),
                RunnerCapability::new("playwright-chromium").unwrap(),
            ]),
            allocation: RunnerResourceTier::Heavy.default_allocation(),
            capacity_group: CapacityGroupId::new("studio-linux").unwrap(),
            task_queue: "runner-linux".into(),
            isolation: RunnerIsolationProfile::ContainerEgressGuarded,
            timeout_minutes: Some(30),
            model_candidates: Vec::new(),
        };

        let mut live = RunnerCapabilities {
            platform_id: PlatformId::new("studio-linux-web").unwrap(),
            platform_revision: "plat-rev-1".into(),
            image_revision: "sha256:aaaa".into(),
            os: "linux".into(),
            arch: "arm64".into(),
            isolation: RunnerIsolationProfile::ContainerEgressGuarded,
            capabilities: BTreeSet::from([
                RunnerCapability::new("rust").unwrap(),
                RunnerCapability::new("playwright-chromium").unwrap(),
                RunnerCapability::new("node22").unwrap(),
            ]),
            verified: true,
            diagnostics: Vec::new(),
        };
        assert!(plan.verify_matches_live(&live).is_ok());

        live.image_revision = "sha256:bbbb".into();
        let err = plan.verify_matches_live(&live).unwrap_err();
        assert!(matches!(err, ExecutionPlanError::StaleExecutionPlan { .. }));

        live.image_revision = "sha256:aaaa".into();
        live.capabilities
            .remove(&RunnerCapability::new("playwright-chromium").unwrap());
        let err = plan.verify_matches_live(&live).unwrap_err();
        assert!(matches!(err, ExecutionPlanError::StaleExecutionPlan { .. }));
    }

    #[test]
    fn check_group_and_descriptor_validate_and_round_trip() {
        let group = CheckGroupSpec {
            name: "playwright-e2e".into(),
            requirements: portable_requirements_from_v1_pool(RunnerPool::LinuxHeavy),
            checks: vec![CheckStepConfig {
                name: "e2e".into(),
                tier: CheckTier::Host,
                cmd: "npm run test:e2e".into(),
            }],
            artifacts_on_failure: vec!["web/playwright-report/**".into()],
        };
        assert!(group.validate().is_ok());
        let json = serde_json::to_string(&group).unwrap();
        let back: CheckGroupSpec = serde_json::from_str(&json).unwrap();
        assert_eq!(back, group);

        let desc = RunnerPlatformDescriptor {
            id: PlatformId::new("studio-linux-container-vm").unwrap(),
            adapter: "tart_linux".into(),
            capacity_group: CapacityGroupId::new("studio-linux-vm").unwrap(),
            os: "linux".into(),
            arch: "arm64".into(),
            isolation: RunnerIsolationProfile::DisposableVmSoftnet,
            capabilities: BTreeSet::from([
                RunnerCapability::new("docker-build").unwrap(),
                RunnerCapability::new("docker-run").unwrap(),
                RunnerCapability::new("container-verify").unwrap(),
            ]),
            platform_revision: "v1".into(),
            image_revision: "sha256:1234".into(),
            verified: true,
        };
        let d_json = serde_json::to_string(&desc).unwrap();
        let d_back: RunnerPlatformDescriptor = serde_json::from_str(&d_json).unwrap();
        assert_eq!(d_back, desc);
    }

    #[test]
    fn resolve_execution_plan_selects_narrowest_platform_clamps_timeout_and_fails_closed() {
        let mut groups = BTreeMap::new();
        groups.insert(
            "studio-linux".into(),
            CapacityGroupBudget {
                memory_mib: 48 * 1024,
                max_concurrent_runs: 6,
                is_macos_guest: false,
            },
        );
        groups.insert(
            "studio-linux-vm".into(),
            CapacityGroupBudget {
                memory_mib: 12 * 1024,
                max_concurrent_runs: 1,
                is_macos_guest: false,
            },
        );
        groups.insert(
            "studio-macos".into(),
            CapacityGroupBudget {
                memory_mib: 48 * 1024,
                max_concurrent_runs: 2,
                is_macos_guest: true,
            },
        );

        let platforms = vec![
            RunnerPlatformDescriptor {
                id: PlatformId::new("studio-linux-web").unwrap(),
                adapter: "docker".into(),
                capacity_group: CapacityGroupId::new("studio-linux").unwrap(),
                os: "linux".into(),
                arch: "arm64".into(),
                isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                capabilities: BTreeSet::from([
                    RunnerCapability::new("linux").unwrap(),
                    RunnerCapability::new("arm64").unwrap(),
                    RunnerCapability::new("rust").unwrap(),
                    RunnerCapability::new("zig").unwrap(),
                    RunnerCapability::new("python3").unwrap(),
                    RunnerCapability::new("node22").unwrap(),
                    RunnerCapability::new("playwright-chromium").unwrap(),
                ]),
                platform_revision: "sha256:web-rev".into(),
                image_revision: "sha256:web-img".into(),
                verified: true,
            },
            RunnerPlatformDescriptor {
                id: PlatformId::new("studio-linux-base").unwrap(),
                adapter: "docker".into(),
                capacity_group: CapacityGroupId::new("studio-linux").unwrap(),
                os: "linux".into(),
                arch: "arm64".into(),
                isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                capabilities: BTreeSet::from([
                    RunnerCapability::new("linux").unwrap(),
                    RunnerCapability::new("arm64").unwrap(),
                    RunnerCapability::new("rust").unwrap(),
                    RunnerCapability::new("zig").unwrap(),
                    RunnerCapability::new("python3").unwrap(),
                ]),
                platform_revision: "sha256:base-rev".into(),
                image_revision: "sha256:base-img".into(),
                verified: true,
            },
            RunnerPlatformDescriptor {
                id: PlatformId::new("studio-linux-container-vm").unwrap(),
                adapter: "tart_linux".into(),
                capacity_group: CapacityGroupId::new("studio-linux-vm").unwrap(),
                os: "linux".into(),
                arch: "arm64".into(),
                isolation: RunnerIsolationProfile::DisposableVmSoftnet,
                capabilities: BTreeSet::from([
                    RunnerCapability::new("linux").unwrap(),
                    RunnerCapability::new("arm64").unwrap(),
                    RunnerCapability::new("docker-build").unwrap(),
                    RunnerCapability::new("docker-run").unwrap(),
                    RunnerCapability::new("container-verify").unwrap(),
                ]),
                platform_revision: "sha256:vm-rev".into(),
                image_revision: "sha256:vm-img".into(),
                verified: true,
            },
            RunnerPlatformDescriptor {
                id: PlatformId::new("studio-macos-xcode").unwrap(),
                adapter: "tart_macos".into(),
                capacity_group: CapacityGroupId::new("studio-macos").unwrap(),
                os: "macos".into(),
                arch: "arm64".into(),
                isolation: RunnerIsolationProfile::DisposableVmSoftnet,
                capabilities: BTreeSet::from([
                    RunnerCapability::new("macos").unwrap(),
                    RunnerCapability::new("arm64").unwrap(),
                    RunnerCapability::new("xcode").unwrap(),
                    RunnerCapability::new("ios-simulator").unwrap(),
                ]),
                platform_revision: "sha256:mac-rev".into(),
                image_revision: "sha256:mac-img".into(),
                verified: true,
            },
        ];

        // 1. Rust-only requirement prefers narrower `studio-linux-base` over `studio-linux-web`!
        let rust_req = RunnerRequirements {
            os: "linux".into(),
            arch: None, // defaults to host arm64
            resources: ResourceTier::Standard,
            requires: BTreeSet::from([RunnerCapability::new("rust").unwrap()]),
            timeout_minutes: 35,
            caches: BTreeSet::new(),
        };
        let plan_base =
            resolve_execution_plan(&rust_req, &platforms, &groups, 25, Some(40)).unwrap();
        assert_eq!(plan_base.platform_id.as_str(), "studio-linux-base");
        assert_eq!(plan_base.task_queue, "runner-linux");
        assert_eq!(plan_base.allocation.memory_mib, 8192);
        assert_eq!(plan_base.timeout_minutes, Some(25)); // clamped to project ceiling

        // 2. Playwright requirement selects `studio-linux-web` with 16384 MiB Heavy allocation.
        let web_req = RunnerRequirements {
            os: "linux".into(),
            arch: Some("arm64".into()),
            resources: ResourceTier::Heavy,
            requires: BTreeSet::from([
                RunnerCapability::new("rust").unwrap(),
                RunnerCapability::new("node22").unwrap(),
                RunnerCapability::new("playwright-chromium").unwrap(),
            ]),
            timeout_minutes: 35,
            caches: BTreeSet::new(),
        };
        let plan_web = resolve_execution_plan(&web_req, &platforms, &groups, 40, None).unwrap();
        assert_eq!(plan_web.platform_id.as_str(), "studio-linux-web");
        assert_eq!(plan_web.allocation.memory_mib, 16384);
        assert_eq!(plan_web.platform_revision, "sha256:web-rev");
        assert_eq!(plan_web.image_revision, "sha256:web-img");

        // 3. Container-verify requirement selects `studio-linux-container-vm` with 12288 MiB Heavy allocation.
        let vm_req = RunnerRequirements {
            os: "linux".into(),
            arch: None,
            resources: ResourceTier::Heavy,
            requires: BTreeSet::from([
                RunnerCapability::new("docker-build").unwrap(),
                RunnerCapability::new("container-verify").unwrap(),
            ]),
            timeout_minutes: 30,
            caches: BTreeSet::new(),
        };
        let plan_vm = resolve_execution_plan(&vm_req, &platforms, &groups, 40, None).unwrap();
        assert_eq!(plan_vm.platform_id.as_str(), "studio-linux-container-vm");
        assert_eq!(plan_vm.capacity_group.as_str(), "studio-linux-vm");
        assert_eq!(plan_vm.allocation.memory_mib, 12288);

        // 4. Fail closed if group memory_mib is too small for required allocation.
        let mut tiny_groups = groups.clone();
        tiny_groups.get_mut("studio-linux").unwrap().memory_mib = 8192;
        let err = resolve_execution_plan(&web_req, &platforms, &tiny_groups, 40, None)
            .expect_err("16384 MiB > 8192 MiB group ceiling must fail closed");
        assert!(matches!(err, ExecutionPlanError::NoMatchingPlatform { .. }));

        // 5. macOS requirement selects `studio-macos-xcode` on `runner-macos` queue with 24576 MiB.
        let mac_req = portable_requirements_from_v1_pool(RunnerPool::MacosXcode);
        let plan_mac = resolve_execution_plan(&mac_req, &platforms, &groups, 40, None).unwrap();
        assert_eq!(plan_mac.platform_id.as_str(), "studio-macos-xcode");
        assert_eq!(plan_mac.task_queue, "runner-macos");
        assert_eq!(plan_mac.allocation.memory_mib, 24576);
    }

    #[test]
    fn resolve_execution_plan_never_falls_back_to_tart_linux_for_general_linux_workloads() {
        let mut groups = BTreeMap::new();
        groups.insert(
            "studio-linux".into(),
            CapacityGroupBudget {
                memory_mib: 48 * 1024,
                max_concurrent_runs: 6,
                is_macos_guest: false,
            },
        );
        groups.insert(
            "studio-linux-vm".into(),
            CapacityGroupBudget {
                memory_mib: 12 * 1024,
                max_concurrent_runs: 1,
                is_macos_guest: false,
            },
        );

        let base_unverified = RunnerPlatformDescriptor {
            id: PlatformId::new("studio-linux-base").unwrap(),
            adapter: "docker".into(),
            capacity_group: CapacityGroupId::new("studio-linux").unwrap(),
            os: "linux".into(),
            arch: "arm64".into(),
            isolation: RunnerIsolationProfile::ContainerEgressGuarded,
            capabilities: BTreeSet::from([
                RunnerCapability::new("linux").unwrap(),
                RunnerCapability::new("arm64").unwrap(),
                RunnerCapability::new("rust").unwrap(),
                RunnerCapability::new("zig").unwrap(),
                RunnerCapability::new("python3").unwrap(),
                RunnerCapability::new("go").unwrap(),
            ]),
            platform_revision: String::new(),
            image_revision: String::new(),
            verified: false,
        };
        let tart_vm = RunnerPlatformDescriptor {
            id: PlatformId::new("studio-linux-container-vm").unwrap(),
            adapter: "tart_linux".into(),
            capacity_group: CapacityGroupId::new("studio-linux-vm").unwrap(),
            os: "linux".into(),
            arch: "arm64".into(),
            isolation: RunnerIsolationProfile::DisposableVmSoftnet,
            capabilities: BTreeSet::from([
                RunnerCapability::new("linux").unwrap(),
                RunnerCapability::new("arm64").unwrap(),
                RunnerCapability::new("docker-build").unwrap(),
                RunnerCapability::new("docker-run").unwrap(),
                RunnerCapability::new("container-verify").unwrap(),
            ]),
            platform_revision: "sha256:vm-rev".into(),
            image_revision: "sha256:vm-img".into(),
            verified: true,
        };

        // 1. When Docker is unverified, a plain `linux-heavy` workload MUST fail closed rather
        //    than silently routing to `studio-linux-container-vm` (which lacks zig/rust).
        let linux_heavy = portable_requirements_from_v1_pool(RunnerPool::LinuxHeavy);
        let err = resolve_execution_plan(
            &linux_heavy,
            &[base_unverified.clone(), tart_vm.clone()],
            &groups,
            40,
            None,
        )
        .expect_err("general linux workload must fail closed when Docker platforms are unverified");
        let msg = err.to_string();
        assert!(msg.contains("studio-linux-base: unverified"), "{msg}");
        assert!(msg.contains("tart_linux VM requires"), "{msg}");

        // 2. When Docker IS verified—even with MORE capabilities than `studio-linux-container-vm`—
        //    a plain `linux-heavy` workload selects `studio-linux-base`.
        let mut base_verified = base_unverified;
        base_verified.verified = true;
        base_verified.platform_revision = "sha256:base-rev".into();
        base_verified.image_revision = "sha256:base-img".into();
        let plan = resolve_execution_plan(
            &linux_heavy,
            &[base_verified, tart_vm],
            &groups,
            40,
            None,
        )
        .expect("verified docker platform should match linux-heavy");
        assert_eq!(plan.platform_id.as_str(), "studio-linux-base");
        assert_eq!(plan.capacity_group.as_str(), "studio-linux");
        assert_eq!(plan.allocation.memory_mib, 16 * 1024);
    }
}
