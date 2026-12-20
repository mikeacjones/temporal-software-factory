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
            timeout_minutes: 35,
            caches: vec![RunnerCache::Cargo, RunnerCache::Npm],
            task_pools: BTreeMap::from([
                ("ios-build".into(), RunnerPool::MacosXcode),
                ("lint".into(), RunnerPool::LinuxStandard),
            ]),
            lsp_plugins: None,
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
}
