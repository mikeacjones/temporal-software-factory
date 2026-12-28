//! Deep `RunnerBackend` execution seam, `DockerRunnerBackend`, `TartMacosRunnerBackend`,
//! and `RunnerBackendRegistry` (ADR-0021, Phase 4 Spec §3.1, §3.3).
//!
//! Unifies deterministic Brakes (Check groups), Agent Runs, Interactive Agent Session turns,
//! and onboarding dry-runs behind a single immutable `ResolvedExecutionPlan` admission &
//! live revision-verification boundary.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::future::Future;
use std::io::Read as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use aws_lc_rs::digest::{Context as DigestContext, SHA256};

use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt as _;
use tokio::process::Command as TokioCommand;
use tokio::sync::{Notify, mpsc};
use tsf_policy::capacity::CapacityGroupBudget;
use tsf_policy::config::{
    CheckStepConfig, HostConfig, RunnerAdapterKind, RunnerCache, RunnerPlatformConfig, RunnerPool,
};
use tsf_policy::execution_plan::{
    CapacityGroupId, ExecutionPlanError, PlatformId, ResolvedExecutionPlan, RunnerCapabilities,
    RunnerCapability, RunnerPlatformDescriptor, RunnerRequirements, resolve_execution_plan,
};
use tsf_policy::id::RunId;

use crate::crypto::sha256_hex;
use crate::ledger::RunsLedger;
use crate::runner::{
    DockerRunner, DockerRunnerConfig, EgressGuardStatus, Runner, RunnerError, TSF_MANAGED_LABEL,
    linux_cache_volume_mounts,
};
pub use crate::tart_linux_runner::TartLinuxRunnerBackend;
use crate::tart_runner::{
    TART_GUEST_WORKSPACE_ROOT, TartRunner, TartRunnerConfig,
};

/// Default bounded output capture cap per workload (`1 MiB`).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 1024 * 1024;

/// Default bounded failure artifact capture cap per file (`512 KiB`).
pub const DEFAULT_MAX_ARTIFACT_BYTES: usize = 512 * 1024;

/// Hard cap on number of failure artifact files extracted from a single Run.
pub const MAX_FAILURE_ARTIFACT_FILES: usize = 16;

/// Boxed `Send` future returned by object-safe [`RunnerBackend`] methods.
pub type BoxRunnerBackendFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, RunnerError>> + Send + 'a>>;

/// Lightweight cooperative cancellation token for [`RunnerBackend::execute`].
#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        if !self.cancelled.swap(true, Ordering::SeqCst) {
            self.notify.notify_waiters();
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub async fn cancelled(&self) {
        loop {
            let notified = self.notify.notified();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

/// Capacity-admitted execution plan passed into [`RunnerBackend::execute`].
///
/// Contains zero credentials (Spec §3.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmittedExecutionPlan {
    pub run_id: RunId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workitem_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_workflow_id: Option<String>,
    pub plan: ResolvedExecutionPlan,
}

/// Additional host->guest bind mount passed to a Docker Runner container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerMount {
    pub host_path: PathBuf,
    pub guest_path: String,
    pub read_only: bool,
}

/// File streamed into a disposable Runner guest before command execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestFileInjection {
    pub guest_path: String,
    pub bytes: Vec<u8>,
    pub mode: String,
    pub owner: Option<String>,
}

/// Tar archive streamed to a specific guest directory before command execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestTarInjection {
    pub guest_path: String,
    pub tar_bytes: Vec<u8>,
    pub owner: Option<String>,
}

/// Guest file extracted after execution and before disposable Runner teardown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestFileExtractRequest {
    pub guest_path: String,
    pub max_bytes: usize,
}

/// Live admitted Runner context passed to [`RunnerExecutionHook`] inside
/// [`RunnerBackend::execute`] AFTER live revision verification and container/VM launch,
/// and BEFORE unconditional teardown.
pub struct AdmittedRunnerContext {
    pub container_name: String,
    pub workspace_root: String,
    pub plan: AdmittedExecutionPlan,
    pub runner: Arc<dyn Runner>,
    pub output_tx: Option<mpsc::UnboundedSender<String>>,
}

/// Structured result returned by a [`RunnerExecutionHook`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookExecutionResult {
    pub passed: bool,
    pub exit_code: Option<i32>,
    pub combined_output: String,
    pub steps: Vec<StepExecutionRecord>,
    pub failure_artifacts: Vec<CapturedArtifact>,
    pub extracted_files: Vec<CapturedArtifact>,
}

/// Object-safe async hook signature invoked inside an admitted disposable Runner container/VM.
pub type RunnerExecutionHookFn = dyn for<'a> Fn(
        &'a AdmittedRunnerContext,
        CancellationToken,
    ) -> BoxRunnerBackendFuture<'a, HookExecutionResult>
    + Send
    + Sync;

/// Structured async execution hook invoked inside the admitted disposable Runner container/VM.
///
/// Enables Agent runs (MCP broker relay + two-stage CLI deadline yield), specialized Check runs
/// (companions, perf guards, climbs, simulators), and Interactive Session turns (workspace
/// continuation, provider setup, MCP broker, streaming) to execute strictly inside
/// [`RunnerBackend::execute`] with fail-closed revision verification, admitted cgroup/VM resource
/// limits, and guaranteed teardown on completion, error, or cancellation.
#[derive(Clone)]
pub struct RunnerExecutionHook(Arc<RunnerExecutionHookFn>);

impl RunnerExecutionHook {
    pub fn new<F>(f: F) -> Self
    where
        F: for<'a> Fn(
                &'a AdmittedRunnerContext,
                CancellationToken,
            ) -> BoxRunnerBackendFuture<'a, HookExecutionResult>
            + Send
            + Sync
            + 'static,
    {
        Self(Arc::new(f))
    }

    pub fn invoke<'a>(
        &'a self,
        ctx: &'a AdmittedRunnerContext,
        cancel: CancellationToken,
    ) -> BoxRunnerBackendFuture<'a, HookExecutionResult> {
        (self.0)(ctx, cancel)
    }
}

impl std::fmt::Debug for RunnerExecutionHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RunnerExecutionHook(..)")
    }
}

/// Shared execution primitives supported uniformly across [`CheckGroupWorkload`],
/// [`AgentWorkload`], [`InteractiveTurnWorkload`], and [`OnboardingDryRunWorkload`].
#[derive(Debug, Clone, Default)]
pub struct WorkloadExecutionOptions {
    /// Additional host->guest bind mounts (Docker containers only).
    pub extra_mounts: Vec<ContainerMount>,
    /// Optional Docker network override (e.g. `tsf-bootstrap-egress`).
    pub network: Option<String>,
    /// Optional container user override (e.g. `runner`).
    pub user: Option<String>,
    /// Optional working directory override inside the guest.
    pub workdir: Option<String>,
    /// Additional workspace tar archives streamed into the workspace root (e.g. companion repos).
    pub extra_workspace_tars: Vec<Vec<u8>>,
    /// Additional tar archives streamed into arbitrary guest paths (e.g. guest `$HOME`).
    pub extra_tars: Vec<GuestTarInjection>,
    /// Files streamed into the guest before pre-exec and main commands.
    pub injected_files: Vec<GuestFileInjection>,
    /// Shell commands executed after staging and before main workload / custom hook.
    pub pre_exec_commands: Vec<String>,
    /// Guest files extracted after execution and before disposable Runner destruction.
    pub post_exec_extract_files: Vec<GuestFileExtractRequest>,
    /// Optional real-time output stream channel receiving stdout/stderr chunks during execution.
    pub output_tx: Option<mpsc::UnboundedSender<String>>,
    /// Optional structured async lifecycle hook executed inside the admitted container/VM.
    pub custom_hook: Option<RunnerExecutionHook>,
}

/// Deterministic Check / Check group workload (Spec §3.2, §3.3).
#[derive(Debug, Clone)]
pub struct CheckGroupWorkload {
    pub group_name: String,
    pub workspace_tar: Option<Vec<u8>>,
    pub caches: Vec<RunnerCache>,
    pub env: Vec<(String, String)>,
    /// Optional credential-free cold-cache dependency preparation commands executed under
    /// verified LAN/host-loopback egress blocking before checks (Spec §3.3).
    pub prep_commands: Vec<String>,
    pub checks: Vec<CheckStepConfig>,
    pub artifacts_on_failure: Vec<String>,
    pub max_output_bytes: usize,
    pub max_artifact_bytes: usize,
    pub options: WorkloadExecutionOptions,
}

impl CheckGroupWorkload {
    pub fn new(group_name: impl Into<String>, checks: Vec<CheckStepConfig>) -> Self {
        Self {
            group_name: group_name.into(),
            workspace_tar: None,
            caches: Vec::new(),
            env: Vec::new(),
            prep_commands: Vec::new(),
            checks,
            artifacts_on_failure: Vec::new(),
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
            options: WorkloadExecutionOptions::default(),
        }
    }
}

/// Disposable agent Run workload executed through [`RunnerBackend`].
#[derive(Debug, Clone)]
pub struct AgentWorkload {
    pub workspace_tar: Option<Vec<u8>>,
    pub caches: Vec<RunnerCache>,
    pub env: Vec<(String, String)>,
    pub command: String,
    pub max_output_bytes: usize,
    pub options: WorkloadExecutionOptions,
}

impl AgentWorkload {
    pub fn new(command: impl Into<String>) -> Self {
        Self {
            workspace_tar: None,
            caches: Vec::new(),
            env: Vec::new(),
            command: command.into(),
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            options: WorkloadExecutionOptions::default(),
        }
    }
}

/// Disposable Interactive Agent Session turn workload executed through [`RunnerBackend`].
#[derive(Debug, Clone)]
pub struct InteractiveTurnWorkload {
    pub session_id: String,
    pub turn_id: String,
    pub workspace_tar: Option<Vec<u8>>,
    pub caches: Vec<RunnerCache>,
    pub env: Vec<(String, String)>,
    pub command: String,
    pub max_output_bytes: usize,
    pub options: WorkloadExecutionOptions,
}

/// Onboarding dry-run verification workload executed through [`RunnerBackend`] (Spec §3.3, §4.2).
#[derive(Debug, Clone)]
pub struct OnboardingDryRunWorkload {
    pub group_name: String,
    pub workspace_tar: Option<Vec<u8>>,
    pub caches: Vec<RunnerCache>,
    pub env: Vec<(String, String)>,
    pub prep_commands: Vec<String>,
    pub checks: Vec<CheckStepConfig>,
    pub artifacts_on_failure: Vec<String>,
    pub max_output_bytes: usize,
    pub max_artifact_bytes: usize,
    pub options: WorkloadExecutionOptions,
}

/// Unified workload enum executed across all Runner-backed factory flows (Spec §3.3).
#[derive(Debug, Clone)]
pub enum RunnerWorkload {
    CheckGroup(CheckGroupWorkload),
    Agent(AgentWorkload),
    InteractiveTurn(InteractiveTurnWorkload),
    OnboardingDryRun(OnboardingDryRunWorkload),
}

/// Per-step output record inside [`ExecutionOutcome`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepExecutionRecord {
    pub name: String,
    pub phase: String,
    pub exit_code: Option<i32>,
    pub passed: bool,
    pub output: String,
}

/// Bounded failure artifact or extracted guest file from a disposable Run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedArtifact {
    pub path: String,
    pub bytes: Vec<u8>,
}

/// Structured result of one disposable Run executed through [`RunnerBackend::execute`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionOutcome {
    pub platform_id: PlatformId,
    pub platform_revision: String,
    pub image_revision: String,
    pub run_id: RunId,
    pub passed: bool,
    pub exit_code: Option<i32>,
    pub oom_killed: bool,
    pub combined_output: String,
    #[serde(default)]
    pub steps: Vec<StepExecutionRecord>,
    #[serde(default)]
    pub failure_artifacts: Vec<CapturedArtifact>,
    #[serde(default)]
    pub extracted_files: Vec<CapturedArtifact>,
    pub duration_ms: u64,
}

/// Ownership filter passed to [`RunnerBackend::reconcile`] to reap orphaned disposable Runners
/// without touching active runs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceOwnership {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<RunId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workitem_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_workflow_id: Option<String>,
    /// Active Run IDs that MUST NOT be reaped during reconciliation.
    #[serde(default)]
    pub active_run_ids: BTreeSet<RunId>,
}

/// Summary of resources removed or preserved by [`RunnerBackend::reconcile`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupOutcome {
    pub removed_resources: Vec<String>,
    pub skipped_active_resources: Vec<String>,
    pub errors: Vec<String>,
}

/// Deep host-owned Runner Execution platform interface (ADR-0021, Phase 4 Spec §3.3).
pub trait RunnerBackend: Send + Sync {
    /// Host-configured unique platform identifier.
    fn platform_id(&self) -> &PlatformId;

    /// Host-owned platform configuration backing this backend.
    fn platform_config(&self) -> &RunnerPlatformConfig;

    /// Probe live image/base-VM digest, egress isolation, and declared tool capabilities.
    fn inspect(&self) -> BoxRunnerBackendFuture<'_, RunnerCapabilities>;

    /// Re-verify live platform/image revisions against `plan`, launch a disposable Runner,
    /// execute `workload` with cancellation support, and ALWAYS destroy the Runner on exit.
    fn execute(
        &self,
        plan: &AdmittedExecutionPlan,
        workload: RunnerWorkload,
        cancel: CancellationToken,
    ) -> BoxRunnerBackendFuture<'_, ExecutionOutcome>;

    /// Reap orphaned disposable Runners matching `ownership` while preserving active runs.
    fn reconcile(
        &self,
        ownership: &ResourceOwnership,
    ) -> BoxRunnerBackendFuture<'_, CleanupOutcome>;
}

// ---------------------------------------------------------------------------
// Docker / OrbStack RunnerBackend
// ---------------------------------------------------------------------------

/// Host-owned OrbStack / Docker Runner Execution platform backend (Spec §3.1, §3.3).
#[derive(Debug, Clone)]
pub struct DockerRunnerBackend {
    platform: RunnerPlatformConfig,
    runner: DockerRunner,
    probe_tools: bool,
    probe_timeout: Duration,
}

/// Classification of how a declared Docker Runner capability is verified during platform
/// inspection (Round-14 Spec P1-5).
///
/// Unrecognized capabilities MUST return [`DockerCapabilityProbeKind::Unprobed`] and fail closed
/// instead of being blindly auto-verified!
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DockerCapabilityProbeKind {
    /// Static platform OS or architecture tag matching the platform's own declared `os` / `arch`.
    StaticPlatformTag,
    /// Explicit POSIX shell probe executed inside the curated Docker image.
    ShellProbe(String),
    /// Unknown or unprovable capability — MUST NOT be auto-verified.
    Unprobed,
}

fn parse_dashed_version_segments(version_slug: &str) -> Option<Vec<&str>> {
    if version_slug.is_empty() {
        return None;
    }
    let parts: Vec<&str> = version_slug.split(['-', '.']).collect();
    if parts.is_empty()
        || parts
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    Some(parts)
}

/// Verified OCI image metadata parsed from
/// `docker image inspect --format '{{.Id}}|{{json .RepoDigests}}|{{.Os}}|{{.Architecture}}'`
/// (Round-15 Spec P1-2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerImageMetadata {
    pub image_revision: String,
    pub os: String,
    pub arch: String,
}

fn canonical_docker_arch(arch: &str) -> String {
    match arch.trim().to_ascii_lowercase().as_str() {
        "aarch64" | "arm64" => "arm64".to_string(),
        "x86_64" | "amd64" => "x86_64".to_string(),
        other => other.to_string(),
    }
}

/// Check whether a Docker image's OCI OS & architecture match the platform's declared `os`/`arch`
/// (Round-15 Spec P1-2).
pub fn docker_image_matches_platform(
    image_os: &str,
    image_arch: &str,
    declared_os: &str,
    declared_arch: &str,
) -> bool {
    let img_os = image_os.trim().to_ascii_lowercase();
    let decl_os = declared_os.trim().to_ascii_lowercase();
    let img_arch = canonical_docker_arch(image_arch);
    let decl_arch = canonical_docker_arch(declared_arch);
    !img_os.is_empty() && !img_arch.is_empty() && img_os == decl_os && img_arch == decl_arch
}

/// Parse `docker image inspect --format '{{.Id}}|{{json .RepoDigests}}|{{.Os}}|{{.Architecture}}'`
/// failing closed whenever the digest, OS, or architecture field is missing or empty
/// (Round-15 Spec P1-2).
pub fn parse_docker_image_inspect_output(raw: &str) -> Option<DockerImageMetadata> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<&str> = trimmed.splitn(4, '|').collect();
    if parts.len() < 4 {
        return None;
    }
    let image_revision = extract_docker_image_revision(&format!("{}|{}", parts[0], parts[1]))?;
    let os = parts[2].trim().to_ascii_lowercase();
    let arch = canonical_docker_arch(parts[3]);
    if os.is_empty() || arch.is_empty() {
        return None;
    }
    Some(DockerImageMetadata {
        image_revision,
        os,
        arch,
    })
}

/// Determine how a declared capability slug is verified on a curated Docker Runner platform
/// (Round-14 Spec P1-5 & P2-1, Round-15 Spec P1-1 & P1-3).
///
/// Supports static OS/arch tags (`linux`, `arm64`, `x86_64`/`amd64` ONLY when matching the
/// platform's own verified OS/arch) and real version/channel-specific runtime probes (`rust`
/// stable-only, `rust-nightly`, `rust-beta`, `rust-1-80-0`, `python3`, `python-3-13`, `node`,
/// `node22`, `node-22-14-0`, `go`, `go-1-23`, `java`, `java-21`, `ruby`, `ruby-3-3`, `zig`,
/// `blood`, `blood-0-0-25`, `playwright-chromium`). Any unfamiliar capability returns
/// [`DockerCapabilityProbeKind::Unprobed`] and fails closed.
pub fn docker_capability_probe_kind(
    cap: &str,
    platform_os: &str,
    platform_arch: &str,
) -> DockerCapabilityProbeKind {
    if cap.eq_ignore_ascii_case(platform_os)
        || cap.eq_ignore_ascii_case(platform_arch)
        || (platform_arch.eq_ignore_ascii_case("x86_64") && cap.eq_ignore_ascii_case("amd64"))
    {
        return DockerCapabilityProbeKind::StaticPlatformTag;
    }

    match cap {
        // Round-16 Spec P2-4: Separate generic `rust` (`rustc` + `cargo`, compatible with stable,
        // beta, AND nightly) from `rust-stable` (strictly stable `rustc X.Y.Z`) so `rust` +
        // `rust-nightly`/`rust-beta` coexist cleanly on the same host platform!
        "rust" => DockerCapabilityProbeKind::ShellProbe(
            "command -v rustc >/dev/null 2>&1 && command -v cargo >/dev/null 2>&1".into(),
        ),
        "rust-stable" => DockerCapabilityProbeKind::ShellProbe(
            "rustc --version 2>/dev/null | grep -Eq '^rustc [0-9]+\\.[0-9]+\\.[0-9]+( |$)' && command -v cargo >/dev/null 2>&1".into(),
        ),
        "rust-nightly" => DockerCapabilityProbeKind::ShellProbe(
            "rustc --version 2>/dev/null | grep -Eq '^rustc [0-9]+\\.[0-9]+\\.[0-9]+-nightly( |$)'".into(),
        ),
        "rust-beta" => DockerCapabilityProbeKind::ShellProbe(
            "rustc --version 2>/dev/null | grep -Eq '^rustc [0-9]+\\.[0-9]+\\.[0-9]+-beta(\\.[0-9]+)?( |$)'".into(),
        ),
        "zig" => DockerCapabilityProbeKind::ShellProbe("command -v zig >/dev/null 2>&1".into()),
        "blood" => {
            DockerCapabilityProbeKind::ShellProbe("command -v blood >/dev/null 2>&1".into())
        }
        "python3" => {
            DockerCapabilityProbeKind::ShellProbe("command -v python3 >/dev/null 2>&1".into())
        }
        "node" => DockerCapabilityProbeKind::ShellProbe("command -v node >/dev/null 2>&1".into()),
        "bun" => DockerCapabilityProbeKind::ShellProbe("command -v bun >/dev/null 2>&1".into()),
        "go" => DockerCapabilityProbeKind::ShellProbe("command -v go >/dev/null 2>&1".into()),
        "java" => DockerCapabilityProbeKind::ShellProbe("command -v java >/dev/null 2>&1".into()),
        "ruby" => DockerCapabilityProbeKind::ShellProbe("command -v ruby >/dev/null 2>&1".into()),
        // Round-15 Spec P1-1: Match the curated web runner's `${PLAYWRIGHT_BROWSERS_PATH:-/opt/ms-playwright}`
        // directory AND `chrome-headless-shell` executable (in addition to `chrome`/`headless_shell`).
        "playwright-chromium" => DockerCapabilityProbeKind::ShellProbe(
            "((test -d \"${PLAYWRIGHT_BROWSERS_PATH:-/opt/ms-playwright}\" && find \"${PLAYWRIGHT_BROWSERS_PATH:-/opt/ms-playwright}\" -maxdepth 4 -type f \\( -name 'chrome' -o -name 'headless_shell' -o -name 'chrome-headless-shell' \\) 2>/dev/null | grep -q .) || command -v chromium >/dev/null 2>&1 || command -v google-chrome >/dev/null 2>&1 || find /ms-playwright /root/.cache/ms-playwright /home -maxdepth 4 -type f \\( -name 'chrome' -o -name 'headless_shell' -o -name 'chrome-headless-shell' \\) 2>/dev/null | grep -q .)".into(),
        ),
        _ => {
            if let Some(ver_slug) = cap.strip_prefix("rust-")
                && let Some(parts) = parse_dashed_version_segments(ver_slug)
            {
                let escaped = parts.join("\\.");
                let regex = if parts.len() >= 3 {
                    format!("^rustc {escaped}( |$)")
                } else {
                    format!("^rustc {escaped}(\\.[0-9]+)*( |$)")
                };
                return DockerCapabilityProbeKind::ShellProbe(format!(
                    "rustc --version 2>/dev/null | grep -Eq '{regex}'"
                ));
            }
            if let Some(ver_slug) = cap.strip_prefix("python-")
                && let Some(parts) = parse_dashed_version_segments(ver_slug)
            {
                let escaped = parts.join("\\.");
                let regex = if parts.len() >= 3 {
                    format!("^Python {escaped}( |$)")
                } else {
                    format!("^Python {escaped}(\\.[0-9]+)*( |$)")
                };
                return DockerCapabilityProbeKind::ShellProbe(format!(
                    "python3 --version 2>/dev/null | grep -Eq '{regex}'"
                ));
            }
            if let Some(ver_slug) = cap.strip_prefix("node-")
                && let Some(parts) = parse_dashed_version_segments(ver_slug)
            {
                let escaped = parts.join("\\.");
                let regex = if parts.len() >= 3 {
                    format!("^v{escaped}( |$)")
                } else {
                    format!("^v{escaped}(\\.[0-9]+)*( |$)")
                };
                return DockerCapabilityProbeKind::ShellProbe(format!(
                    "node -v 2>/dev/null | grep -Eq '{regex}'"
                ));
            }
            if let Some(major) = cap.strip_prefix("node")
                && !major.is_empty()
                && major.bytes().all(|b| b.is_ascii_digit())
            {
                return DockerCapabilityProbeKind::ShellProbe(format!(
                    "node -v 2>/dev/null | grep -Eq '^v{major}\\.[0-9]+\\.[0-9]+( |$)'"
                ));
            }
            if let Some(ver_slug) = cap.strip_prefix("bun-")
                && let Some(parts) = parse_dashed_version_segments(ver_slug)
            {
                let escaped = parts.join("\\.");
                let regex = if parts.len() >= 3 {
                    format!("^{escaped}( |$)")
                } else {
                    format!("^{escaped}(\\.[0-9]+)*( |$)")
                };
                return DockerCapabilityProbeKind::ShellProbe(format!(
                    "bun --version 2>/dev/null | grep -Eq '{regex}'"
                ));
            }
            if let Some(major) = cap.strip_prefix("bun")
                && !major.is_empty()
                && major.bytes().all(|b| b.is_ascii_digit())
            {
                return DockerCapabilityProbeKind::ShellProbe(format!(
                    "bun --version 2>/dev/null | grep -Eq '^{major}\\.[0-9]+\\.[0-9]+( |$)'"
                ));
            }
            if let Some(ver_slug) = cap.strip_prefix("go-")
                && let Some(parts) = parse_dashed_version_segments(ver_slug)
            {
                let escaped = parts.join("\\.");
                let regex = if parts.len() >= 3 {
                    format!("go{escaped}( |$)")
                } else {
                    format!("go{escaped}(\\.[0-9]+)*( |$)")
                };
                return DockerCapabilityProbeKind::ShellProbe(format!(
                    "go version 2>/dev/null | grep -Eq '{regex}'"
                ));
            }
            if let Some(ver_slug) = cap.strip_prefix("java-")
                && let Some(parts) = parse_dashed_version_segments(ver_slug)
            {
                let escaped = parts.join("\\.");
                return DockerCapabilityProbeKind::ShellProbe(format!(
                    "java -version 2>&1 | grep -Eq '\"{escaped}([._+]|\")'"
                ));
            }
            if let Some(ver_slug) = cap.strip_prefix("ruby-")
                && let Some(parts) = parse_dashed_version_segments(ver_slug)
            {
                let escaped = parts.join("\\.");
                let regex = if parts.len() >= 3 {
                    format!("^ruby {escaped}(p[0-9]+)?( |$)")
                } else {
                    format!("^ruby {escaped}(\\.[0-9]+)*(p[0-9]+)?( |$)")
                };
                return DockerCapabilityProbeKind::ShellProbe(format!(
                    "ruby --version 2>/dev/null | grep -Eq '{regex}'"
                ));
            }
            if let Some(ver_slug) = cap.strip_prefix("blood-")
                && let Some(parts) = parse_dashed_version_segments(ver_slug)
            {
                let escaped = parts.join("\\.");
                let regex = if parts.len() >= 3 {
                    format!("^blood {escaped}( |$)")
                } else {
                    format!("^blood {escaped}(\\.[0-9]+)*( |$)")
                };
                return DockerCapabilityProbeKind::ShellProbe(format!(
                    "blood --version 2>/dev/null | grep -Eq '{regex}'"
                ));
            }
            DockerCapabilityProbeKind::Unprobed
        }
    }
}

impl DockerRunnerBackend {
    /// Construct a new [`DockerRunnerBackend`] from a validated [`RunnerPlatformConfig`].
    pub fn new(platform: RunnerPlatformConfig, docker_bin: Option<PathBuf>) -> Self {
        let image = platform
            .image
            .clone()
            .unwrap_or_else(|| DockerRunnerConfig::default().image);
        let config = DockerRunnerConfig {
            docker_bin: docker_bin.unwrap_or_else(crate::host_checks::resolve_docker_bin),
            image,
        };
        Self {
            platform,
            runner: DockerRunner::new(config),
            probe_tools: true,
            probe_timeout: Duration::from_secs(60),
        }
    }

    /// Construct from an explicit [`DockerRunner`] instance.
    pub fn with_runner(platform: RunnerPlatformConfig, runner: DockerRunner) -> Self {
        Self {
            platform,
            runner,
            probe_tools: true,
            probe_timeout: Duration::from_secs(60),
        }
    }

    /// Override whether `inspect()` executes an ephemeral container tool-verification probe.
    pub fn with_tool_probing(mut self, enabled: bool) -> Self {
        self.probe_tools = enabled;
        self
    }

    /// Override probe timeout for `inspect()`.
    pub fn with_probe_timeout(mut self, timeout: Duration) -> Self {
        self.probe_timeout = timeout;
        self
    }

    pub fn docker_runner(&self) -> &DockerRunner {
        &self.runner
    }

    async fn inspect_image_metadata(&self) -> Result<DockerImageMetadata, RunnerError> {
        let image = self.runner.config().image.as_str();
        // Round-15 Spec P1-2: Query OCI `.Os` and `.Architecture` alongside `.Id` and
        // `.RepoDigests` and verify they match the platform's declared `os`/`arch` fail-closed!
        let output = TokioCommand::new(&self.runner.config().docker_bin)
            .args([
                "image",
                "inspect",
                "--format",
                "{{.Id}}|{{json .RepoDigests}}|{{.Os}}|{{.Architecture}}",
                image,
            ])
            .stdin(Stdio::null())
            .output()
            .await?;

        if !output.status.success() {
            return Err(RunnerError::DockerCommandFailed {
                args: format!("image inspect {image}"),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }

        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let meta = parse_docker_image_inspect_output(&stdout).ok_or_else(|| {
            RunnerError::VerificationFailed {
                reason: format!(
                    "docker image inspect returned incomplete metadata (digest/os/arch) for '{image}'"
                ),
            }
        })?;
        if !docker_image_matches_platform(
            &meta.os,
            &meta.arch,
            self.platform.os.as_str(),
            self.platform.arch.as_str(),
        ) {
            return Err(RunnerError::VerificationFailed {
                reason: format!(
                    "docker image '{image}' OS/arch '{}/{}' does not match declared platform '{}' ({}/{})",
                    meta.os,
                    meta.arch,
                    self.platform.id,
                    self.platform.os.as_str(),
                    self.platform.arch.as_str(),
                ),
            });
        }
        Ok(meta)
    }

    async fn inspect_image_revision(&self) -> Result<String, RunnerError> {
        self.inspect_image_metadata()
            .await
            .map(|meta| meta.image_revision)
    }

    async fn probe_declared_capabilities(
        &self,
        image_ref: &str,
    ) -> Result<(BTreeSet<RunnerCapability>, Vec<String>), RunnerError> {
        let mut verified = BTreeSet::new();
        let mut diagnostics = Vec::new();

        // Round-14 Spec P1-5: NEVER blindly auto-verify unfamiliar/unprobed capabilities!
        // Only static OS/arch platform tags matching this platform's own OS/arch OR capabilities
        // backed by an explicit runtime shell probe may enter `verified`!
        let mut tool_probes: Vec<(String, String)> = Vec::new();
        let platform_os = self.platform.os.as_str();
        let platform_arch = self.platform.arch.as_str();
        for cap in &self.platform.capabilities {
            match docker_capability_probe_kind(cap.as_str(), platform_os, platform_arch) {
                DockerCapabilityProbeKind::StaticPlatformTag => {
                    if let Ok(parsed) = RunnerCapability::new(cap.as_str()) {
                        verified.insert(parsed);
                    }
                }
                DockerCapabilityProbeKind::ShellProbe(expr) => {
                    tool_probes.push((cap.as_str().to_string(), expr));
                }
                DockerCapabilityProbeKind::Unprobed => {
                    diagnostics.push(format!(
                        "capability '{}' has no verified runtime probe on Docker runner platform '{}' and cannot be auto-verified",
                        cap.as_str(),
                        self.platform.id
                    ));
                }
            }
        }

        // Round-16 Spec P2-4: Whenever a platform declares generic `"rust"` without explicitly
        // declaring `"rust-stable"`, also run an optional non-failing probe for `"rust-stable"` so
        // stable Rust images automatically earn `"rust-stable"` while nightly/beta images earn
        // `["rust", "rust-nightly"]` without any false probe failure!
        let declared_rust = self.platform.capabilities.iter().any(|c| c == "rust");
        let declared_rust_stable = self
            .platform
            .capabilities
            .iter()
            .any(|c| c == "rust-stable");
        let declared_rust_prerelease = self
            .platform
            .capabilities
            .iter()
            .any(|c| c == "rust-nightly" || c == "rust-beta");
        let probe_optional_rust_stable = declared_rust && !declared_rust_stable;

        // Round-16 Spec P1-7: NEVER skip container runtime `uname -s`/`uname -m` verification when
        // `tool_probes` is empty (e.g. a static-only platform declaring `["linux", "arm64"]`)!
        if !self.probe_tools {
            for (cap, _) in tool_probes {
                if let Ok(parsed) = RunnerCapability::new(&cap) {
                    verified.insert(parsed);
                }
            }
            if probe_optional_rust_stable
                && !declared_rust_prerelease
                && let Ok(parsed) = RunnerCapability::new("rust-stable")
            {
                verified.insert(parsed);
            }
            return Ok((verified, diagnostics));
        }

        // Round-15 Spec P1-2 & Round-16 Spec P1-7: Always execute runtime `uname -s`/`uname -m`
        // verification inside the container so any runtime OS/architecture mismatch fails closed!
        let expected_os_lower = platform_os.trim().to_ascii_lowercase();
        let expected_arch_canon = canonical_docker_arch(platform_arch);
        let mut script_lines = Vec::with_capacity(tool_probes.len() + 2);
        script_lines.push(format!(
            "OS_NOW=$(uname -s 2>/dev/null | tr '[:upper:]' '[:lower:]'); \
             ARCH_NOW=$(uname -m 2>/dev/null | tr '[:upper:]' '[:lower:]'); \
             case \"$ARCH_NOW\" in aarch64|arm64) ARCH_NOW=arm64 ;; x86_64|amd64) ARCH_NOW=x86_64 ;; esac; \
             if [ \"$OS_NOW\" != '{expected_os_lower}' ] || [ \"$ARCH_NOW\" != '{expected_arch_canon}' ]; then \
               echo \"PLATFORM_MISMATCH:$OS_NOW:$ARCH_NOW\"; \
             fi"
        ));
        for (cap, expr) in &tool_probes {
            script_lines.push(format!(
                "if {expr}; then echo 'CAP_OK:{cap}'; else echo 'CAP_FAIL:{cap}'; fi"
            ));
        }
        if probe_optional_rust_stable
            && let DockerCapabilityProbeKind::ShellProbe(stable_expr) =
                docker_capability_probe_kind("rust-stable", platform_os, platform_arch)
        {
            script_lines.push(format!(
                "if {stable_expr}; then echo 'OPT_CAP_OK:rust-stable'; fi"
            ));
        }
        let script = script_lines.join("; ");

        let mut cmd = TokioCommand::new(&self.runner.config().docker_bin);
        cmd.args(["run", "--rm", "--entrypoint", "sh", image_ref, "-c", &script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let output = match tokio::time::timeout(self.probe_timeout, cmd.output()).await {
            Ok(Ok(out)) => out,
            Ok(Err(err)) => return Err(RunnerError::Io(err)),
            Err(_) => {
                return Err(RunnerError::SetupIoTimeout {
                    operation: format!("docker capability probe for '{image_ref}'"),
                    timeout: self.probe_timeout,
                });
            }
        };

        if !output.status.success() {
            diagnostics.push(format!(
                "capability probe exited {:?}: {}",
                output.status.code(),
                String::from_utf8_lossy(&output.stderr).trim()
            ));
            return Ok((verified, diagnostics));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut passed_set = BTreeSet::new();
        let mut optional_passed_set = BTreeSet::new();
        let mut platform_mismatch_diag: Option<String> = None;
        for line in stdout.lines().map(str::trim) {
            if let Some(actual) = line.strip_prefix("PLATFORM_MISMATCH:") {
                platform_mismatch_diag = Some(format!(
                    "container runtime OS/arch '{actual}' does not match declared platform '{}' ({}/{})",
                    self.platform.id, platform_os, platform_arch
                ));
            } else if let Some(cap) = line.strip_prefix("CAP_OK:") {
                passed_set.insert(cap.trim().to_string());
            } else if let Some(cap) = line.strip_prefix("OPT_CAP_OK:") {
                optional_passed_set.insert(cap.trim().to_string());
            } else if let Some(cap) = line.strip_prefix("CAP_FAIL:") {
                diagnostics.push(format!(
                    "capability '{}' probe failed inside curated image '{}'",
                    cap.trim(),
                    image_ref
                ));
            }
        }
        if let Some(mismatch) = platform_mismatch_diag {
            verified.clear();
            diagnostics.push(mismatch);
            return Ok((verified, diagnostics));
        }

        for (cap, _) in tool_probes {
            if passed_set.contains(&cap) {
                if let Ok(parsed) = RunnerCapability::new(&cap) {
                    verified.insert(parsed);
                }
            } else if !diagnostics
                .iter()
                .any(|d| d.contains(&format!("capability '{cap}'")))
            {
                diagnostics.push(format!(
                    "capability '{cap}' probe did not report OK inside curated image '{image_ref}'"
                ));
            }
        }
        if probe_optional_rust_stable
            && optional_passed_set.contains("rust-stable")
            && let Ok(parsed) = RunnerCapability::new("rust-stable")
        {
            verified.insert(parsed);
        }

        Ok((verified, diagnostics))
    }

    async fn inspect_impl(&self) -> Result<RunnerCapabilities, RunnerError> {
        let mut diagnostics = Vec::new();
        let mut verified = true;

        let image_revision = match self.inspect_image_revision().await {
            Ok(rev) => rev,
            Err(err) => {
                verified = false;
                diagnostics.push(format!("image inspect failed: {err}"));
                String::new()
            }
        };

        let egress_verified = match self.runner.verify_egress_guard().await {
            Ok(EgressGuardStatus::Verified) => true,
            Ok(EgressGuardStatus::Missing { missing_rules }) => {
                verified = false;
                diagnostics.push(format!(
                    "DOCKER-USER tsf-egress-guard missing rules: {}",
                    missing_rules.join(", ")
                ));
                false
            }
            Ok(EgressGuardStatus::SoftnetPermissionsInvalid { detail }) => {
                verified = false;
                diagnostics.push(format!("egress guard invalid: {detail}"));
                false
            }
            Err(err) => {
                verified = false;
                diagnostics.push(format!("egress guard probe failed: {err}"));
                false
            }
        };

        let capabilities = if !image_revision.is_empty() {
            match self.probe_declared_capabilities(&image_revision).await {
                Ok((caps, tool_diags)) => {
                    if !tool_diags.is_empty() {
                        verified = false;
                        diagnostics.extend(tool_diags);
                    }
                    caps
                }
                Err(err) => {
                    verified = false;
                    diagnostics.push(format!("tool probe failed: {err}"));
                    BTreeSet::new()
                }
            }
        } else {
            BTreeSet::new()
        };

        let platform_revision = compute_platform_revision(
            &self.platform,
            &image_revision,
            egress_verified,
            &capabilities,
        );

        Ok(RunnerCapabilities {
            platform_id: self.platform.id.clone(),
            platform_revision,
            image_revision,
            os: self.platform.os.as_str().to_string(),
            arch: self.platform.arch.as_str().to_string(),
            isolation: self.platform.isolation,
            capabilities,
            verified,
            diagnostics,
        })
    }

    async fn start_admitted_container(
        &self,
        plan: &AdmittedExecutionPlan,
        caches: &[RunnerCache],
        env: &[(String, String)],
        options: &WorkloadExecutionOptions,
    ) -> Result<String, RunnerError> {
        let container_name = plan.run_id.runner_name();
        let memory_mib = plan.plan.allocation.memory_mib.max(256);
        let vcpus = plan.plan.allocation.vcpus.max(1);
        let memory_flag = format!("{memory_mib}m");
        let cpus_flag = vcpus.to_string();

        // Always launch by the verified immutable image digest from the admitted plan,
        // NEVER by a mutable tag string (Spec §3.3, ADR-0021).
        let image_ref = plan.plan.image_revision.trim();
        if image_ref.is_empty() {
            return Err(RunnerError::VerificationFailed {
                reason: "admitted execution plan has empty image_revision".into(),
            });
        }

        let mut args = vec![
            "run".to_string(),
            "-d".to_string(),
            "--init".to_string(),
            "--name".to_string(),
            container_name.clone(),
            "--label".to_string(),
            TSF_MANAGED_LABEL.to_string(),
            "--label".to_string(),
            format!("tsf.run_id={}", plan.run_id),
            "--label".to_string(),
            format!("tsf.platform_id={}", plan.plan.platform_id),
        ];

        if let Some(wi) = &plan.workitem_id {
            args.push("--label".to_string());
            args.push(format!("tsf.workitem={wi}"));
        }
        if let Some(wf) = &plan.owner_workflow_id {
            args.push("--label".to_string());
            args.push(format!("tsf.owner_workflow_id={wf}"));
        }

        if let Some(net) = options.network.as_deref().filter(|s| !s.trim().is_empty()) {
            args.push("--network".to_string());
            args.push(net.to_string());
        }
        if let Some(user) = options.user.as_deref().filter(|s| !s.trim().is_empty()) {
            args.push("-u".to_string());
            args.push(user.to_string());
        }

        args.extend([
            format!("--memory={memory_flag}"),
            format!("--memory-swap={memory_flag}"),
            format!("--cpus={cpus_flag}"),
            "--pids-limit=1024".to_string(),
            "--tmpfs".to_string(),
            "/tmp:rw,exec,size=2g".to_string(),
        ]);

        let mut mounted = BTreeSet::new();
        for cache in caches {
            for &(vol_name, guest_path) in linux_cache_volume_mounts(*cache) {
                if mounted.insert(vol_name) {
                    args.push("-v".to_string());
                    args.push(format!("{vol_name}:{guest_path}"));
                }
            }
        }

        for mount in &options.extra_mounts {
            let mode = if mount.read_only { ":ro" } else { "" };
            args.push("-v".to_string());
            args.push(format!(
                "{}:{}{}",
                mount.host_path.display(),
                mount.guest_path,
                mode
            ));
        }

        for (k, v) in env {
            args.push("-e".to_string());
            args.push(format!("{k}={v}"));
        }

        args.push(image_ref.to_string());
        args.push("sleep".to_string());
        args.push("infinity".to_string());

        let output = TokioCommand::new(&self.runner.config().docker_bin)
            .args(&args)
            .stdin(Stdio::null())
            .output()
            .await?;

        if !output.status.success() {
            return Err(RunnerError::DockerCommandFailed {
                args: format!("run {container_name}"),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(container_name)
    }

    async fn execute_impl(
        &self,
        plan: &AdmittedExecutionPlan,
        workload: RunnerWorkload,
        cancel: CancellationToken,
    ) -> Result<ExecutionOutcome, RunnerError> {
        let started = Instant::now();
        if cancel.is_cancelled() {
            return Err(RunnerError::Cancelled {
                reason: "cancelled before execution launch".into(),
            });
        }

        // Fail-closed live revision verification BEFORE launching any container (Spec §3.3).
        let live = self.inspect_impl().await?;
        verify_live_matches_admitted(&plan.plan, &live)?;

        let parts = decompose_workload(&workload);
        let container_name = plan.run_id.runner_name();
        let start_res = run_cancellable(
            &cancel,
            self.start_admitted_container(plan, parts.caches, parts.env, parts.options),
            "cancelled while starting Docker container",
        )
        .await;
        if let Err(err) = start_res {
            if let Err(rm_err) = self.runner.remove_container(&container_name).await {
                return Err(RunnerError::CleanupFailed {
                    runner_name: container_name,
                    reason: format!(
                        "container start failed ({err}) and container removal also failed: {rm_err}"
                    ),
                });
            }
            return Err(err);
        }

        let exec_result = self
            .run_workload_inside_container(&container_name, plan, &parts, &cancel)
            .await;

        let oom_killed = self
            .runner
            .inspect_oom(&container_name)
            .await
            .is_ok_and(|o| o.is_oom());

        // ALWAYS stop & delete the disposable container BEFORE returning (completion, error, or cancel).
        // Propagate removal failures so callers NEVER release capacity while a live container remains.
        let remove_res = self.runner.remove_container(&container_name).await;

        match (exec_result, remove_res) {
            (Ok(mut outcome), Ok(())) => {
                outcome.oom_killed = oom_killed;
                outcome.duration_ms = started.elapsed().as_millis() as u64;
                Ok(outcome)
            }
            (Ok(_), Err(rm_err)) => Err(RunnerError::CleanupFailed {
                runner_name: container_name,
                reason: format!("disposable container removal failed after execution: {rm_err}"),
            }),
            (Err(exec_err), Ok(())) => Err(exec_err),
            (Err(exec_err), Err(rm_err)) => Err(RunnerError::CleanupFailed {
                runner_name: container_name,
                reason: format!(
                    "execution failed ({exec_err}) and disposable container removal also failed: {rm_err}"
                ),
            }),
        }
    }

    async fn run_workload_inside_container(
        &self,
        container_name: &str,
        plan: &AdmittedExecutionPlan,
        parts: &WorkloadParts<'_>,
        cancel: &CancellationToken,
    ) -> Result<ExecutionOutcome, RunnerError> {
        let workdir = parts
            .options
            .workdir
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("/workspace");

        if let Some(tar_bytes) = parts.workspace_tar {
            run_cancellable(
                cancel,
                self.runner
                    .stream_tar_to_workspace(container_name, tar_bytes),
                "cancelled while streaming workspace tar",
            )
            .await?;
        }
        for extra_ws_tar in &parts.options.extra_workspace_tars {
            run_cancellable(
                cancel,
                self.runner
                    .stream_tar_to_workspace(container_name, extra_ws_tar),
                "cancelled while streaming extra workspace tar",
            )
            .await?;
        }
        for extra_tar in &parts.options.extra_tars {
            run_cancellable(
                cancel,
                self.runner.stream_tar_to_path(
                    container_name,
                    &extra_tar.guest_path,
                    &extra_tar.tar_bytes,
                    extra_tar.owner.as_deref(),
                ),
                "cancelled while streaming extra guest tar",
            )
            .await?;
        }
        for file in &parts.options.injected_files {
            run_cancellable(
                cancel,
                self.runner.stream_file_to_guest(
                    container_name,
                    &file.guest_path,
                    &file.bytes,
                    &file.mode,
                    file.owner.as_deref(),
                ),
                "cancelled while injecting guest file",
            )
            .await?;
        }

        let mut combined_output = String::new();
        let mut steps = Vec::new();
        let mut all_passed = true;
        let mut last_exit_code = Some(0);
        let mut failure_artifacts = Vec::new();
        let mut extracted_files = Vec::new();
        let stream_budget = OutputStreamBudget::new();

        for (idx, pre_cmd) in parts.options.pre_exec_commands.iter().enumerate() {
            let exec_out = exec_docker_shell_cancellable(
                &self.runner.config().docker_bin,
                container_name,
                Some(workdir),
                pre_cmd,
                parts.max_output_bytes,
                cancel,
                parts.options.output_tx.as_ref(),
                &stream_budget,
            )
            .await?;
            let step_passed = exec_out.exit_code == Some(0);
            last_exit_code = exec_out.exit_code;
            let bounded_step_out =
                truncate_utf8_owned(&exec_out.combined_output, parts.max_output_bytes);
            append_bounded_output(
                &mut combined_output,
                &format!(
                    "=== [pre_exec] pre_exec_{idx} (exit={:?}) ===\n{bounded_step_out}\n",
                    exec_out.exit_code
                ),
                parts.max_output_bytes,
            );
            steps.push(StepExecutionRecord {
                name: format!("pre_exec_{idx}"),
                phase: "pre_exec".to_string(),
                exit_code: exec_out.exit_code,
                passed: step_passed,
                output: bounded_step_out,
            });
            if !step_passed {
                all_passed = false;
                break;
            }
        }

        if all_passed {
            if let Some(hook) = &parts.options.custom_hook {
                let hook_ctx = AdmittedRunnerContext {
                    container_name: container_name.to_string(),
                    workspace_root: workdir.to_string(),
                    plan: plan.clone(),
                    runner: Arc::new(self.runner.clone()),
                    output_tx: parts.options.output_tx.clone(),
                };
                let hook_res = run_cancellable(
                    cancel,
                    hook.invoke(&hook_ctx, cancel.clone()),
                    "cancelled during Runner execution hook",
                )
                .await?;
                all_passed = hook_res.passed;
                last_exit_code = hook_res.exit_code;
                append_bounded_output(
                    &mut combined_output,
                    &hook_res.combined_output,
                    parts.max_output_bytes,
                );
                steps.extend(hook_res.steps);
                failure_artifacts.extend(hook_res.failure_artifacts);
                extracted_files.extend(hook_res.extracted_files);
            } else {
                for (phase, name, cmd) in &parts.commands {
                    let exec_out = exec_docker_shell_cancellable(
                        &self.runner.config().docker_bin,
                        container_name,
                        Some(workdir),
                        cmd,
                        parts.max_output_bytes,
                        cancel,
                        parts.options.output_tx.as_ref(),
                        &stream_budget,
                    )
                    .await?;

                    let step_passed = exec_out.exit_code == Some(0);
                    last_exit_code = exec_out.exit_code;
                    let bounded_step_out =
                        truncate_utf8_owned(&exec_out.combined_output, parts.max_output_bytes);
                    append_bounded_output(
                        &mut combined_output,
                        &format!(
                            "=== [{phase}] {name} (exit={:?}) ===\n{bounded_step_out}\n",
                            exec_out.exit_code
                        ),
                        parts.max_output_bytes,
                    );
                    steps.push(StepExecutionRecord {
                        name: (*name).to_string(),
                        phase: (*phase).to_string(),
                        exit_code: exec_out.exit_code,
                        passed: step_passed,
                        output: bounded_step_out,
                    });
                    if !step_passed {
                        all_passed = false;
                        break;
                    }
                }
            }
        }

        if !all_passed && !parts.artifacts_on_failure.is_empty() {
            failure_artifacts.extend(
                collect_docker_failure_artifacts(
                    &self.runner,
                    container_name,
                    workdir,
                    parts.artifacts_on_failure,
                    parts.max_artifact_bytes,
                )
                .await,
            );
        }

        for req in &parts.options.post_exec_extract_files {
            if let Ok(bytes) = self
                .runner
                .read_file_from_guest(container_name, &req.guest_path, req.max_bytes)
                .await
            {
                extracted_files.push(CapturedArtifact {
                    path: req.guest_path.clone(),
                    bytes,
                });
            }
        }

        Ok(ExecutionOutcome {
            platform_id: plan.plan.platform_id.clone(),
            platform_revision: plan.plan.platform_revision.clone(),
            image_revision: plan.plan.image_revision.clone(),
            run_id: plan.run_id,
            passed: all_passed,
            exit_code: last_exit_code,
            oom_killed: false,
            combined_output,
            steps,
            failure_artifacts,
            extracted_files,
            duration_ms: 0,
        })
    }

    async fn reconcile_impl(
        &self,
        ownership: &ResourceOwnership,
    ) -> Result<CleanupOutcome, RunnerError> {
        let output = TokioCommand::new(&self.runner.config().docker_bin)
            .args([
                "ps",
                "-a",
                "--filter",
                &format!("label={TSF_MANAGED_LABEL}"),
                "--format",
                "{{.Names}}\t{{.Label \"tsf.run_id\"}}\t{{.Label \"tsf.owner_workflow_id\"}}",
            ])
            .stdin(Stdio::null())
            .output()
            .await?;

        if !output.status.success() {
            return Err(RunnerError::DockerCommandFailed {
                args: "ps -a --filter label=tsf.managed=true".into(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }

        let mut outcome = CleanupOutcome::default();
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let mut cols = line.split('\t');
            let name = cols.next().unwrap_or("").trim();
            if name.is_empty() {
                continue;
            }
            let label_run_id = cols.next().map(str::trim).filter(|s| !s.is_empty());
            let label_owner_wf = cols.next().map(str::trim).filter(|s| !s.is_empty());
            let parsed_run_id = label_run_id
                .and_then(|s| s.parse::<RunId>().ok())
                .or_else(|| parse_run_id_from_runner_name(name));

            if let Some(target_run) = ownership.run_id {
                let matches_run = parsed_run_id == Some(target_run)
                    || name == target_run.runner_name();
                if !matches_run {
                    continue;
                }
            }
            if let Some(target_wf) = ownership.owner_workflow_id.as_deref()
                && label_owner_wf != Some(target_wf)
            {
                continue;
            }
            if let Some(rid) = parsed_run_id
                && ownership.active_run_ids.contains(&rid)
            {
                outcome.skipped_active_resources.push(name.to_string());
                continue;
            }

            match self.runner.remove_container(name).await {
                Ok(()) => outcome.removed_resources.push(name.to_string()),
                Err(err) => outcome.errors.push(format!("{name}: {err}")),
            }
        }

        Ok(outcome)
    }
}

impl RunnerBackend for DockerRunnerBackend {
    fn platform_id(&self) -> &PlatformId {
        &self.platform.id
    }

    fn platform_config(&self) -> &RunnerPlatformConfig {
        &self.platform
    }

    fn inspect(&self) -> BoxRunnerBackendFuture<'_, RunnerCapabilities> {
        Box::pin(async move { self.inspect_impl().await })
    }

    fn execute(
        &self,
        plan: &AdmittedExecutionPlan,
        workload: RunnerWorkload,
        cancel: CancellationToken,
    ) -> BoxRunnerBackendFuture<'_, ExecutionOutcome> {
        let plan = plan.clone();
        Box::pin(async move { self.execute_impl(&plan, workload, cancel).await })
    }

    fn reconcile(
        &self,
        ownership: &ResourceOwnership,
    ) -> BoxRunnerBackendFuture<'_, CleanupOutcome> {
        let ownership = ownership.clone();
        Box::pin(async move { self.reconcile_impl(&ownership).await })
    }
}

// ---------------------------------------------------------------------------
// Tart macOS RunnerBackend
// ---------------------------------------------------------------------------

/// Host-owned Tart macOS VM Runner Execution platform backend (Spec §3.1, §3.3).
#[derive(Debug, Clone)]
pub struct TartMacosRunnerBackend {
    platform: RunnerPlatformConfig,
    runner: TartRunner,
    /// Optional explicit directory containing Tart VM bundles (`<vms_dir>/<base_image>/`),
    /// overriding `$TART_HOME/vms` and `$HOME/.tart/vms` for deterministic inspection & tests.
    vms_dir: Option<PathBuf>,
    /// Optional explicit verified capability set (test seam when no VM bundle exists on disk).
    verified_capabilities_override: Option<BTreeSet<String>>,
}

impl TartMacosRunnerBackend {
    /// Construct a new [`TartMacosRunnerBackend`] from a validated [`RunnerPlatformConfig`].
    pub fn new(
        platform: RunnerPlatformConfig,
        tart_bin: Option<PathBuf>,
        softnet_bin: Option<PathBuf>,
    ) -> Self {
        let mut cfg = TartRunnerConfig::default();
        if let Some(bin) = tart_bin {
            cfg.tart_bin = bin;
        }
        if let Some(base) = &platform.base_image {
            cfg.base_image = base.clone();
        }
        if let Some(softnet) = softnet_bin {
            cfg.softnet_bin = softnet;
        }
        Self {
            platform,
            runner: TartRunner::new(cfg),
            vms_dir: None,
            verified_capabilities_override: None,
        }
    }

    /// Construct from an explicit [`TartRunner`] instance.
    pub fn with_runner(platform: RunnerPlatformConfig, runner: TartRunner) -> Self {
        Self {
            platform,
            runner,
            vms_dir: None,
            verified_capabilities_override: None,
        }
    }

    /// Override the directory scanned for Tart VM bundles (`<vms_dir>/<base_image>/`).
    pub fn with_vms_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.vms_dir = Some(dir.into());
        self
    }

    /// Attach an explicit verified capability probe set (for deterministic tests when no
    /// `tsf-capabilities.json` sidecar or `tart get` capability metadata is present).
    pub fn with_verified_capabilities_override(mut self, caps: BTreeSet<String>) -> Self {
        self.verified_capabilities_override = Some(
            caps.into_iter()
                .map(|c| c.trim().to_ascii_lowercase())
                .filter(|c| !c.is_empty())
                .collect(),
        );
        self
    }

    pub fn tart_runner(&self) -> &TartRunner {
        &self.runner
    }

    fn resolve_vm_bundle_dir(&self) -> Option<PathBuf> {
        let base_image = self.runner.config().base_image.as_str();
        let root = self
            .vms_dir
            .clone()
            .or_else(|| {
                std::env::var_os("TART_HOME")
                    .filter(|v| !v.is_empty())
                    .map(|h| PathBuf::from(h).join("vms"))
            })
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|h| PathBuf::from(h).join(".tart").join("vms"))
            })?;
        let candidate = root.join(base_image);
        candidate.is_dir().then_some(candidate)
    }

    async fn probe_base_image_metadata(&self) -> Result<TartBaseImageMetadata, RunnerError> {
        let base_image = self.runner.config().base_image.as_str();
        let output = TokioCommand::new(&self.runner.config().tart_bin)
            .args(["get", base_image, "--format", "json"])
            .stdin(Stdio::null())
            .output()
            .await?;

        if !output.status.success() {
            return Err(RunnerError::TartCommandFailed {
                args: format!("get {base_image} --format json"),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_tart_get_json_metadata(&stdout, base_image)
    }

    async fn inspect_impl(&self) -> Result<RunnerCapabilities, RunnerError> {
        let mut diagnostics = Vec::new();
        let mut verified = true;

        let metadata = match self.probe_base_image_metadata().await {
            Ok(meta) => Some(meta),
            Err(err) => {
                verified = false;
                diagnostics.push(format!(
                    "`tart get {} --format json` failed: {err}",
                    self.runner.config().base_image
                ));
                None
            }
        };

        let bundle_inspection = match self.resolve_vm_bundle_dir() {
            Some(dir) => match tokio::task::spawn_blocking(move || inspect_tart_vm_bundle(&dir))
                .await
            {
                Ok(res) => Ok(res),
                Err(err) => Err(format!("Tart VM bundle inspection task failed: {err}")),
            },
            None => Err(format!(
                "Tart VM bundle directory for '{}' not found on disk (checked vms_dir / $TART_HOME/vms / $HOME/.tart/vms)",
                self.runner.config().base_image
            )),
        };

        let image_revision = match (metadata.as_ref(), &bundle_inspection) {
            (Some(meta), Ok(Ok(bundle))) => {
                if let Some(ref bundle_fp) = bundle.bundle_fingerprint {
                    format!(
                        "sha256:{}",
                        sha256_hex(
                            format!(
                                "tart-vm-image-v2:{}:{}:bundle:{bundle_fp}",
                                self.runner.config().base_image,
                                meta.image_revision
                            )
                            .as_bytes()
                        )
                    )
                } else {
                    verified = false;
                    diagnostics.push(format!(
                        "Tart VM bundle for '{}' produced no content fingerprint",
                        self.runner.config().base_image
                    ));
                    String::new()
                }
            }
            (Some(_meta), Ok(Err(err))) => {
                verified = false;
                diagnostics.push(format!(
                    "failed inspecting Tart VM bundle for '{}': {err}",
                    self.runner.config().base_image
                ));
                String::new()
            }
            (Some(_meta), Err(err)) => {
                verified = false;
                diagnostics.push(err.clone());
                String::new()
            }
            (None, _) => String::new(),
        };

        let mut sidecar_caps: Option<BTreeSet<String>> = None;
        if let Ok(Ok(bundle)) = bundle_inspection.as_ref() {
            match &bundle.sidecar_capabilities {
                Some(Ok(caps)) => {
                    sidecar_caps = Some(caps.clone());
                }
                Some(Err(err)) => {
                    verified = false;
                    diagnostics.push(format!(
                        "invalid tsf-capabilities.json in Tart VM bundle '{}': {err}",
                        self.runner.config().base_image
                    ));
                }
                None => {}
            }
        }

        let softnet_verified = match self.runner.verify_egress_guard().await {
            Ok(EgressGuardStatus::Verified) => true,
            Ok(EgressGuardStatus::SoftnetPermissionsInvalid { detail }) => {
                verified = false;
                diagnostics.push(format!("softnet SUID preflight failed: {detail}"));
                false
            }
            Ok(EgressGuardStatus::Missing { missing_rules }) => {
                verified = false;
                diagnostics.push(format!(
                    "egress guard missing rules: {}",
                    missing_rules.join(", ")
                ));
                false
            }
            Err(err) => {
                verified = false;
                diagnostics.push(format!("softnet preflight error: {err}"));
                false
            }
        };

        let mut capabilities = BTreeSet::new();
        if let Some(meta) = metadata.as_ref() {
            let (verified_caps, cap_diags) = verify_tart_macos_capabilities(
                &self.platform.capabilities,
                &self.runner.config().base_image,
                meta,
                softnet_verified,
                sidecar_caps.as_ref(),
                self.verified_capabilities_override.as_ref(),
            );
            capabilities = verified_caps;
            if !cap_diags.is_empty() {
                verified = false;
                diagnostics.extend(cap_diags);
            }
        }

        let platform_revision = compute_platform_revision(
            &self.platform,
            &image_revision,
            softnet_verified,
            &capabilities,
        );

        Ok(RunnerCapabilities {
            platform_id: self.platform.id.clone(),
            platform_revision,
            image_revision,
            os: self.platform.os.as_str().to_string(),
            arch: self.platform.arch.as_str().to_string(),
            isolation: self.platform.isolation,
            capabilities,
            verified,
            diagnostics,
        })
    }

    async fn execute_impl(
        &self,
        plan: &AdmittedExecutionPlan,
        workload: RunnerWorkload,
        cancel: CancellationToken,
    ) -> Result<ExecutionOutcome, RunnerError> {
        let started = Instant::now();
        if cancel.is_cancelled() {
            return Err(RunnerError::Cancelled {
                reason: "cancelled before Tart VM launch".into(),
            });
        }

        // Fail-closed live revision verification BEFORE cloning/booting any VM (Spec §3.3).
        let live = self.inspect_impl().await?;
        verify_live_matches_admitted(&plan.plan, &live)?;

        let parts = decompose_workload(&workload);
        let vm_name = plan.run_id.runner_name();
        let spec = crate::runner::RunnerContainerSpec {
            run_id: plan.run_id,
            workitem_id: plan.workitem_id.clone(),
            pool: RunnerPool::MacosXcode,
            image: self.runner.config().base_image.clone(),
            caches: parts.caches.to_vec(),
            env: parts.env.to_vec(),
        };

        // Pin exact vCPU count and Unified Memory from the admitted ResolvedExecutionPlan
        // (NEVER from legacy RunnerPool defaults).
        let admitted_cpus = plan.plan.allocation.vcpus.max(1);
        let admitted_memory_mib =
            (plan.plan.allocation.memory_mib.min(u64::from(u32::MAX)) as u32).max(1024);

        let start_res = run_cancellable(
            &cancel,
            self.runner
                .start_container_with_resources(&spec, admitted_cpus, admitted_memory_mib),
            "cancelled while starting Tart macOS VM",
        )
        .await;
        if let Err(err) = start_res {
            if let Err(rm_err) = self.runner.remove_container(&vm_name).await {
                return Err(RunnerError::CleanupFailed {
                    runner_name: vm_name,
                    reason: format!(
                        "Tart VM start failed ({err}) and VM removal also failed: {rm_err}"
                    ),
                });
            }
            return Err(err);
        }

        let exec_result = self
            .run_workload_inside_vm(&vm_name, plan, &parts, &cancel)
            .await;

        // ALWAYS stop & delete the disposable Tart VM BEFORE returning (completion, error, or cancel).
        // Propagate removal failures so callers NEVER release capacity while a live VM remains.
        let remove_res = self.runner.remove_container(&vm_name).await;

        match (exec_result, remove_res) {
            (Ok(mut outcome), Ok(())) => {
                outcome.duration_ms = started.elapsed().as_millis() as u64;
                Ok(outcome)
            }
            (Ok(_), Err(rm_err)) => Err(RunnerError::CleanupFailed {
                runner_name: vm_name,
                reason: format!("disposable Tart VM removal failed after execution: {rm_err}"),
            }),
            (Err(exec_err), Ok(())) => Err(exec_err),
            (Err(exec_err), Err(rm_err)) => Err(RunnerError::CleanupFailed {
                runner_name: vm_name,
                reason: format!(
                    "execution failed ({exec_err}) and disposable Tart VM removal also failed: {rm_err}"
                ),
            }),
        }
    }

    async fn run_workload_inside_vm(
        &self,
        vm_name: &str,
        plan: &AdmittedExecutionPlan,
        parts: &WorkloadParts<'_>,
        cancel: &CancellationToken,
    ) -> Result<ExecutionOutcome, RunnerError> {
        let workdir = parts
            .options
            .workdir
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|w| self.runner.translate_guest_path(w))
            .unwrap_or_else(|| TART_GUEST_WORKSPACE_ROOT.to_string());

        if let Some(tar_bytes) = parts.workspace_tar {
            run_cancellable(
                cancel,
                self.runner.stream_tar_to_workspace(vm_name, tar_bytes),
                "cancelled while streaming workspace tar to Tart VM",
            )
            .await?;
        } else {
            let _ = self
                .runner
                .exec_shell(
                    vm_name,
                    None,
                    &format!("mkdir -p {TART_GUEST_WORKSPACE_ROOT}"),
                )
                .await;
        }
        for extra_ws_tar in &parts.options.extra_workspace_tars {
            run_cancellable(
                cancel,
                self.runner.stream_tar_to_workspace(vm_name, extra_ws_tar),
                "cancelled while streaming extra workspace tar to Tart VM",
            )
            .await?;
        }
        for extra_tar in &parts.options.extra_tars {
            run_cancellable(
                cancel,
                self.runner.stream_tar_to_path(
                    vm_name,
                    &extra_tar.guest_path,
                    &extra_tar.tar_bytes,
                    extra_tar.owner.as_deref(),
                ),
                "cancelled while streaming extra guest tar to Tart VM",
            )
            .await?;
        }
        for file in &parts.options.injected_files {
            run_cancellable(
                cancel,
                self.runner.stream_file_to_guest(
                    vm_name,
                    &file.guest_path,
                    &file.bytes,
                    &file.mode,
                    file.owner.as_deref(),
                ),
                "cancelled while injecting guest file into Tart VM",
            )
            .await?;
        }

        let mut combined_output = String::new();
        let mut steps = Vec::new();
        let mut all_passed = true;
        let mut last_exit_code = Some(0);
        let mut failure_artifacts = Vec::new();
        let mut extracted_files = Vec::new();
        let stream_budget = OutputStreamBudget::new();

        for (idx, pre_cmd) in parts.options.pre_exec_commands.iter().enumerate() {
            let exec_out = exec_tart_shell_cancellable(
                &self.runner.config().tart_bin,
                vm_name,
                &workdir,
                pre_cmd,
                parts.max_output_bytes,
                cancel,
                parts.options.output_tx.as_ref(),
                &stream_budget,
            )
            .await?;
            let step_passed = exec_out.exit_code == Some(0);
            last_exit_code = exec_out.exit_code;
            let bounded_step_out =
                truncate_utf8_owned(&exec_out.combined_output, parts.max_output_bytes);
            append_bounded_output(
                &mut combined_output,
                &format!(
                    "=== [pre_exec] pre_exec_{idx} (exit={:?}) ===\n{bounded_step_out}\n",
                    exec_out.exit_code
                ),
                parts.max_output_bytes,
            );
            steps.push(StepExecutionRecord {
                name: format!("pre_exec_{idx}"),
                phase: "pre_exec".to_string(),
                exit_code: exec_out.exit_code,
                passed: step_passed,
                output: bounded_step_out,
            });
            if !step_passed {
                all_passed = false;
                break;
            }
        }

        if all_passed {
            if let Some(hook) = &parts.options.custom_hook {
                let hook_ctx = AdmittedRunnerContext {
                    container_name: vm_name.to_string(),
                    workspace_root: workdir.clone(),
                    plan: plan.clone(),
                    runner: Arc::new(self.runner.clone()),
                    output_tx: parts.options.output_tx.clone(),
                };
                let hook_res = run_cancellable(
                    cancel,
                    hook.invoke(&hook_ctx, cancel.clone()),
                    "cancelled during Tart VM execution hook",
                )
                .await?;
                all_passed = hook_res.passed;
                last_exit_code = hook_res.exit_code;
                append_bounded_output(
                    &mut combined_output,
                    &hook_res.combined_output,
                    parts.max_output_bytes,
                );
                steps.extend(hook_res.steps);
                failure_artifacts.extend(hook_res.failure_artifacts);
                extracted_files.extend(hook_res.extracted_files);
            } else {
                for (phase, name, cmd) in &parts.commands {
                    let exec_out = exec_tart_shell_cancellable(
                        &self.runner.config().tart_bin,
                        vm_name,
                        &workdir,
                        cmd,
                        parts.max_output_bytes,
                        cancel,
                        parts.options.output_tx.as_ref(),
                        &stream_budget,
                    )
                    .await?;

                    let step_passed = exec_out.exit_code == Some(0);
                    last_exit_code = exec_out.exit_code;
                    let bounded_step_out =
                        truncate_utf8_owned(&exec_out.combined_output, parts.max_output_bytes);
                    append_bounded_output(
                        &mut combined_output,
                        &format!(
                            "=== [{phase}] {name} (exit={:?}) ===\n{bounded_step_out}\n",
                            exec_out.exit_code
                        ),
                        parts.max_output_bytes,
                    );
                    steps.push(StepExecutionRecord {
                        name: (*name).to_string(),
                        phase: (*phase).to_string(),
                        exit_code: exec_out.exit_code,
                        passed: step_passed,
                        output: bounded_step_out,
                    });
                    if !step_passed {
                        all_passed = false;
                        break;
                    }
                }
            }
        }

        if !all_passed && !parts.artifacts_on_failure.is_empty() {
            failure_artifacts.extend(
                collect_tart_failure_artifacts(
                    &self.runner,
                    vm_name,
                    &workdir,
                    parts.artifacts_on_failure,
                    parts.max_artifact_bytes,
                )
                .await,
            );
        }

        for req in &parts.options.post_exec_extract_files {
            if let Ok(bytes) = self
                .runner
                .read_file_from_guest(vm_name, &req.guest_path, req.max_bytes)
                .await
            {
                extracted_files.push(CapturedArtifact {
                    path: req.guest_path.clone(),
                    bytes,
                });
            }
        }

        Ok(ExecutionOutcome {
            platform_id: plan.plan.platform_id.clone(),
            platform_revision: plan.plan.platform_revision.clone(),
            image_revision: plan.plan.image_revision.clone(),
            run_id: plan.run_id,
            passed: all_passed,
            exit_code: last_exit_code,
            oom_killed: false,
            combined_output,
            steps,
            failure_artifacts,
            extracted_files,
            duration_ms: 0,
        })
    }

    async fn reconcile_impl(
        &self,
        ownership: &ResourceOwnership,
    ) -> Result<CleanupOutcome, RunnerError> {
        let output = TokioCommand::new(&self.runner.config().tart_bin)
            .args(["list"])
            .stdin(Stdio::null())
            .output()
            .await?;

        if !output.status.success() {
            return Err(RunnerError::TartCommandFailed {
                args: "list".into(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }

        let mut outcome = CleanupOutcome::default();
        let stdout = String::from_utf8_lossy(&output.stdout);
        for vm_name in parse_tart_vm_names(&stdout) {
            let Some(rid) = parse_run_id_from_runner_name(&vm_name) else {
                continue;
            };
            if let Some(target_run) = ownership.run_id
                && rid != target_run
            {
                continue;
            }
            if ownership.active_run_ids.contains(&rid) {
                outcome.skipped_active_resources.push(vm_name);
                continue;
            }
            match self.runner.remove_container(&vm_name).await {
                Ok(()) => outcome.removed_resources.push(vm_name),
                Err(err) => outcome.errors.push(format!("{vm_name}: {err}")),
            }
        }

        Ok(outcome)
    }
}

impl RunnerBackend for TartMacosRunnerBackend {
    fn platform_id(&self) -> &PlatformId {
        &self.platform.id
    }

    fn platform_config(&self) -> &RunnerPlatformConfig {
        &self.platform
    }

    fn inspect(&self) -> BoxRunnerBackendFuture<'_, RunnerCapabilities> {
        Box::pin(async move { self.inspect_impl().await })
    }

    fn execute(
        &self,
        plan: &AdmittedExecutionPlan,
        workload: RunnerWorkload,
        cancel: CancellationToken,
    ) -> BoxRunnerBackendFuture<'_, ExecutionOutcome> {
        let plan = plan.clone();
        Box::pin(async move { self.execute_impl(&plan, workload, cancel).await })
    }

    fn reconcile(
        &self,
        ownership: &ResourceOwnership,
    ) -> BoxRunnerBackendFuture<'_, CleanupOutcome> {
        let ownership = ownership.clone();
        Box::pin(async move { self.reconcile_impl(&ownership).await })
    }
}

// ---------------------------------------------------------------------------
// RunnerBackendRegistry
// ---------------------------------------------------------------------------

/// Registry of host-owned [`RunnerBackend`] instances keyed deterministically by [`PlatformId`]
/// (Spec §3.1, §3.3, ADR-0021).
#[derive(Default)]
pub struct RunnerBackendRegistry {
    backends: BTreeMap<PlatformId, Arc<dyn RunnerBackend>>,
}

impl RunnerBackendRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Construct a [`RunnerBackendRegistry`] from a validated [`HostConfig`]'s effective platforms.
    pub fn from_host_config(
        host: &HostConfig,
        docker_bin: Option<PathBuf>,
        tart_bin: Option<PathBuf>,
        softnet_bin: Option<PathBuf>,
    ) -> Self {
        Self::from_host_config_with_ledger(host, docker_bin, tart_bin, softnet_bin, None)
    }

    /// Construct a [`RunnerBackendRegistry`] from an explicit slice of [`RunnerPlatformConfig`]
    /// entries, optionally wiring `RunsLedger` for durable disposable VM ownership registration.
    pub fn from_platform_configs(
        platforms: Vec<RunnerPlatformConfig>,
        docker_bin: Option<PathBuf>,
        tart_bin: Option<PathBuf>,
        softnet_bin: Option<PathBuf>,
        ledger: Option<Arc<Mutex<RunsLedger>>>,
    ) -> Self {
        let mut reg = Self::new();
        for platform in platforms {
            match platform.adapter {
                RunnerAdapterKind::Docker => {
                    reg.register(Arc::new(DockerRunnerBackend::new(
                        platform,
                        docker_bin.clone(),
                    )));
                }
                RunnerAdapterKind::TartMacos => {
                    reg.register(Arc::new(TartMacosRunnerBackend::new(
                        platform,
                        tart_bin.clone(),
                        softnet_bin.clone(),
                    )));
                }
                RunnerAdapterKind::TartLinux => {
                    let mut backend = TartLinuxRunnerBackend::new(
                        platform,
                        tart_bin.clone(),
                        softnet_bin.clone(),
                    );
                    if let Some(ref l) = ledger {
                        backend = backend.with_ledger(Arc::clone(l));
                    }
                    reg.register(Arc::new(backend));
                }
            }
        }
        reg
    }

    /// Construct a [`RunnerBackendRegistry`] from a validated [`HostConfig`]'s effective platforms,
    /// optionally wiring `RunsLedger` for durable disposable VM ownership registration (Spec §3.4).
    pub fn from_host_config_with_ledger(
        host: &HostConfig,
        docker_bin: Option<PathBuf>,
        tart_bin: Option<PathBuf>,
        softnet_bin: Option<PathBuf>,
        ledger: Option<Arc<Mutex<RunsLedger>>>,
    ) -> Self {
        Self::from_platform_configs(
            host.effective_runner_platforms(),
            docker_bin,
            tart_bin,
            softnet_bin,
            ledger,
        )
    }

    pub fn register(
        &mut self,
        backend: Arc<dyn RunnerBackend>,
    ) -> Option<Arc<dyn RunnerBackend>> {
        self.backends.insert(backend.platform_id().clone(), backend)
    }

    pub fn get(&self, id: &PlatformId) -> Option<&Arc<dyn RunnerBackend>> {
        self.backends.get(id)
    }

    pub fn platform_ids(&self) -> Vec<PlatformId> {
        self.backends.keys().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.backends.len()
    }

    /// Spawn background cache-warming tasks for ALL configured Tart platforms (`tart_linux` AND
    /// `tart_macos`) whose local VM bundle `disk.img` exists on disk, so cold first-time full-file
    /// SHA-256 verification of multi-GiB VM images completes asynchronously without delaying HTTP
    /// `/platforms` while preserving full ADR-0021 content-integrity verification!
    pub fn warm_tart_linux_disk_caches(&self) {
        Self::warm_tart_disk_caches_for_platforms(
            self.backends.values().map(|b| b.platform_config()),
        );
    }

    /// Spawn background cache-warming tasks directly from a parsed `host.toml` [`HostConfig`]
    /// on daemon startup (`tsf-ingress` and `tsf console helper`, Round 7 P2-1), warming both
    /// `tart_linux` and `tart_macos` local `disk.img` SHA-256 caches asynchronously.
    pub fn warm_tart_disk_caches_for_host_config(host_config: &HostConfig) {
        let effective = host_config.effective_runner_platforms();
        Self::warm_tart_disk_caches_for_platforms(effective.iter());
    }

    fn warm_tart_disk_caches_for_platforms<'a>(
        platforms: impl IntoIterator<Item = &'a RunnerPlatformConfig>,
    ) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let home_vms = std::env::var_os("TART_HOME")
            .filter(|v| !v.is_empty())
            .map(|h| PathBuf::from(h).join("vms"))
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|h| PathBuf::from(h).join(".tart").join("vms"))
            });
        let Some(vms_root) = home_vms else {
            return;
        };
        for cfg in platforms {
            if !matches!(
                cfg.adapter,
                RunnerAdapterKind::TartLinux | RunnerAdapterKind::TartMacos
            ) {
                continue;
            }
            let Some(raw_base) = cfg.base_image.as_deref() else {
                continue;
            };
            let (base_vm_name, _) = crate::tart_linux_runner::parse_tart_base_image_ref(raw_base);
            if base_vm_name.is_empty() {
                continue;
            }
            let disk_path = vms_root.join(base_vm_name).join("disk.img");
            if disk_path.is_file() {
                handle.spawn_blocking(move || {
                    let _ = hash_tart_disk_image_cached(&disk_path);
                });
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.backends.is_empty()
    }

    /// Probe all registered [`RunnerBackend`]s and return per-platform inspection outcomes.
    pub async fn inspect_all(&self) -> BTreeMap<PlatformId, Result<RunnerCapabilities, RunnerError>> {
        let mut results = BTreeMap::new();
        for (id, backend) in &self.backends {
            results.insert(id.clone(), backend.inspect().await);
        }
        results
    }

    /// Inspect all registered backends and synthesize [`RunnerPlatformDescriptor`] snapshots for
    /// pure execution plan resolution.
    pub async fn inspect_descriptors(&self) -> Vec<RunnerPlatformDescriptor> {
        let mut descriptors = Vec::with_capacity(self.backends.len());
        for backend in self.backends.values() {
            let cfg = backend.platform_config();
            let cap_group = CapacityGroupId(cfg.capacity_group.clone());
            match backend.inspect().await {
                Ok(caps) => {
                    if !caps.verified {
                        tracing::warn!(
                            platform_id = %caps.platform_id,
                            adapter = %cfg.adapter.as_str(),
                            diagnostics = ?caps.diagnostics,
                            "runner platform inspected as unverified; excluded from execution admission"
                        );
                    }
                    descriptors.push(RunnerPlatformDescriptor {
                        id: caps.platform_id,
                        adapter: cfg.adapter.as_str().to_string(),
                        capacity_group: cap_group,
                        os: caps.os,
                        arch: caps.arch,
                        isolation: caps.isolation,
                        capabilities: caps.capabilities,
                        platform_revision: caps.platform_revision,
                        image_revision: caps.image_revision,
                        verified: caps.verified,
                    });
                }
                Err(err) => {
                    tracing::warn!(
                        platform_id = %cfg.id,
                        adapter = %cfg.adapter.as_str(),
                        error = %err,
                        "runner platform inspection failed; marking unverified"
                    );
                    descriptors.push(RunnerPlatformDescriptor {
                        id: cfg.id.clone(),
                        adapter: cfg.adapter.as_str().to_string(),
                        capacity_group: cap_group,
                        os: cfg.os.as_str().to_string(),
                        arch: cfg.arch.as_str().to_string(),
                        isolation: cfg.isolation,
                        capabilities: BTreeSet::new(),
                        platform_revision: String::new(),
                        image_revision: String::new(),
                        verified: false,
                    });
                }
            }
        }
        descriptors
    }

    /// Inspect live platforms and invoke pure [`resolve_execution_plan`].
    pub async fn resolve_plan(
        &self,
        req: &RunnerRequirements,
        groups: &BTreeMap<String, CapacityGroupBudget>,
        project_max_timeout_minutes: u32,
        requested_timeout_minutes: Option<u32>,
    ) -> Result<ResolvedExecutionPlan, ExecutionPlanError> {
        let descriptors = self.inspect_descriptors().await;
        resolve_execution_plan(
            req,
            &descriptors,
            groups,
            project_max_timeout_minutes,
            requested_timeout_minutes,
        )
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

pub(crate) struct WorkloadParts<'a> {
    pub(crate) workspace_tar: Option<&'a [u8]>,
    pub(crate) caches: &'a [RunnerCache],
    pub(crate) env: &'a [(String, String)],
    pub(crate) commands: Vec<(&'static str, &'a str, &'a str)>,
    pub(crate) artifacts_on_failure: &'a [String],
    pub(crate) max_output_bytes: usize,
    pub(crate) max_artifact_bytes: usize,
    pub(crate) options: &'a WorkloadExecutionOptions,
}

pub(crate) fn decompose_workload(workload: &RunnerWorkload) -> WorkloadParts<'_> {
    match workload {
        RunnerWorkload::CheckGroup(w) => {
            let mut commands: Vec<(&'static str, &str, &str)> = Vec::new();
            for prep in &w.prep_commands {
                commands.push(("prep", "prep", prep.as_str()));
            }
            for step in &w.checks {
                commands.push(("check", step.name.as_str(), step.cmd.as_str()));
            }
            WorkloadParts {
                workspace_tar: w.workspace_tar.as_deref(),
                caches: &w.caches,
                env: &w.env,
                commands,
                artifacts_on_failure: &w.artifacts_on_failure,
                max_output_bytes: w.max_output_bytes.max(1024),
                max_artifact_bytes: w.max_artifact_bytes.max(1024),
                options: &w.options,
            }
        }
        RunnerWorkload::OnboardingDryRun(w) => {
            let mut commands: Vec<(&'static str, &str, &str)> = Vec::new();
            for prep in &w.prep_commands {
                commands.push(("prep", "prep", prep.as_str()));
            }
            for step in &w.checks {
                commands.push(("check", step.name.as_str(), step.cmd.as_str()));
            }
            WorkloadParts {
                workspace_tar: w.workspace_tar.as_deref(),
                caches: &w.caches,
                env: &w.env,
                commands,
                artifacts_on_failure: &w.artifacts_on_failure,
                max_output_bytes: w.max_output_bytes.max(1024),
                max_artifact_bytes: w.max_artifact_bytes.max(1024),
                options: &w.options,
            }
        }
        RunnerWorkload::Agent(w) => WorkloadParts {
            workspace_tar: w.workspace_tar.as_deref(),
            caches: &w.caches,
            env: &w.env,
            commands: vec![("agent", "agent", w.command.as_str())],
            artifacts_on_failure: &[],
            max_output_bytes: w.max_output_bytes.max(1024),
            max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
            options: &w.options,
        },
        RunnerWorkload::InteractiveTurn(w) => WorkloadParts {
            workspace_tar: w.workspace_tar.as_deref(),
            caches: &w.caches,
            env: &w.env,
            commands: vec![("interactive_turn", w.turn_id.as_str(), w.command.as_str())],
            artifacts_on_failure: &[],
            max_output_bytes: w.max_output_bytes.max(1024),
            max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
            options: &w.options,
        },
    }
}

pub(crate) fn verify_live_matches_admitted(
    admitted: &ResolvedExecutionPlan,
    live: &RunnerCapabilities,
) -> Result<(), RunnerError> {
    admitted.verify_matches_live(live).map_err(|_| {
        RunnerError::StaleExecutionPlan {
            expected_platform_rev: admitted.platform_revision.clone(),
            live_platform_rev: live.platform_revision.clone(),
            expected_image_rev: admitted.image_revision.clone(),
            live_image_rev: live.image_revision.clone(),
        }
    })
}

pub(crate) async fn run_cancellable<T, F>(
    cancel: &CancellationToken,
    fut: F,
    reason: &str,
) -> Result<T, RunnerError>
where
    F: Future<Output = Result<T, RunnerError>>,
{
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(RunnerError::Cancelled { reason: reason.to_string() }),
        res = fut => res,
    }
}

/// Shared workload-wide byte counter + truncation flag bounding all chunks forwarded to
/// `output_tx` across every `pre_exec` and check-step command in one workload (P2-4).
#[derive(Debug, Clone)]
pub(crate) struct OutputStreamBudget {
    forwarded_bytes: Arc<AtomicUsize>,
    truncated_notified: Arc<AtomicBool>,
}

impl OutputStreamBudget {
    pub(crate) fn new() -> Self {
        Self {
            forwarded_bytes: Arc::new(AtomicUsize::new(0)),
            truncated_notified: Arc::new(AtomicBool::new(false)),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn exec_docker_shell_cancellable(
    docker_bin: &std::path::Path,
    container_name: &str,
    workdir: Option<&str>,
    script: &str,
    max_output_bytes: usize,
    cancel: &CancellationToken,
    output_tx: Option<&mpsc::UnboundedSender<String>>,
    stream_budget: &OutputStreamBudget,
) -> Result<crate::runner::ContainerExecOutput, RunnerError> {
    let mut cmd = TokioCommand::new(docker_bin);
    cmd.kill_on_drop(true).arg("exec");
    if let Some(wd) = workdir {
        cmd.arg("-w").arg(wd);
    }
    cmd.arg(container_name)
        .args(["sh", "-c", script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    run_output_cancellable_with_budget(
        cmd,
        max_output_bytes,
        cancel,
        "cancelled during Docker command execution",
        output_tx,
        Some(stream_budget),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn exec_tart_shell_cancellable(
    tart_bin: &std::path::Path,
    vm_name: &str,
    workdir: &str,
    script: &str,
    max_output_bytes: usize,
    cancel: &CancellationToken,
    output_tx: Option<&mpsc::UnboundedSender<String>>,
    stream_budget: &OutputStreamBudget,
) -> Result<crate::runner::ContainerExecOutput, RunnerError> {
    let wrapped = format!(
        "export HOME='/Users/admin'; export PATH='/Users/admin/.local/bin:/opt/homebrew/bin:/usr/local/bin:'\"$PATH\"; cd '{}' && {{ {script}\n}}",
        workdir.replace('\'', "'\\''")
    );
    let mut cmd = TokioCommand::new(tart_bin);
    cmd.kill_on_drop(true)
        .args(["exec", vm_name, "bash", "-c", &wrapped])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    run_output_cancellable_with_budget(
        cmd,
        max_output_bytes,
        cancel,
        "cancelled during Tart VM command execution",
        output_tx,
        Some(stream_budget),
    )
    .await
}

pub(crate) async fn run_output_cancellable_with_budget(
    mut cmd: TokioCommand,
    max_output_bytes: usize,
    cancel: &CancellationToken,
    cancel_reason: &str,
    output_tx: Option<&mpsc::UnboundedSender<String>>,
    stream_budget: Option<&OutputStreamBudget>,
) -> Result<crate::runner::ContainerExecOutput, RunnerError> {
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled {
            reason: cancel_reason.to_string(),
        });
    }
    let cap = max_output_bytes.max(1024);
    crate::process::configure_isolated_process_group(&mut cmd);
    cmd.kill_on_drop(true);
    let mut child = cmd.spawn()?;
    let child_pid = child.id().and_then(|p| i32::try_from(p).ok());
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    // Drain both stdout and stderr completely to EOF so the child never stalls on a full pipe
    // or receives SIGPIPE, while strictly bounding BOTH in-memory accumulation AND chunks
    // forwarded to `output_tx` across the entire workload to `cap` bytes total!
    let (forwarded_bytes, tx_trunc_notified) = match stream_budget {
        Some(b) => (
            Arc::clone(&b.forwarded_bytes),
            Arc::clone(&b.truncated_notified),
        ),
        None => (
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicBool::new(false)),
        ),
    };

    let tx_out = output_tx.cloned();
    let fwd_out = Arc::clone(&forwarded_bytes);
    let trunc_out = Arc::clone(&tx_trunc_notified);
    let stdout_task = tokio::spawn(async move {
        let mut collected = Vec::new();
        let mut truncated = false;
        if let Some(mut reader) = stdout_pipe {
            let mut buf = [0u8; 4096];
            loop {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                if let Some(ref tx) = tx_out {
                    forward_bounded_stream_chunk(tx, &buf[..n], cap, &fwd_out, &trunc_out);
                }
                if collected.len() < cap {
                    let rem = cap - collected.len();
                    let take = n.min(rem);
                    collected.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
        }
        Ok::<(Vec<u8>, bool), std::io::Error>((collected, truncated))
    });

    let tx_err = output_tx.cloned();
    let fwd_err = Arc::clone(&forwarded_bytes);
    let trunc_err = Arc::clone(&tx_trunc_notified);
    let stderr_task = tokio::spawn(async move {
        let mut collected = Vec::new();
        let mut truncated = false;
        if let Some(mut reader) = stderr_pipe {
            let mut buf = [0u8; 4096];
            loop {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                if let Some(ref tx) = tx_err {
                    forward_bounded_stream_chunk(tx, &buf[..n], cap, &fwd_err, &trunc_err);
                }
                if collected.len() < cap {
                    let rem = cap - collected.len();
                    let take = n.min(rem);
                    collected.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
        }
        Ok::<(Vec<u8>, bool), std::io::Error>((collected, truncated))
    });

    let mut cleanup_guard = crate::tart_linux_runner::ChildPgidAndReadersGuard::new(
        child_pid,
        vec![stdout_task.abort_handle(), stderr_task.abort_handle()],
    );

    let status = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            cleanup_guard.kill_now();
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            cleanup_guard.disarm();
            return Err(RunnerError::Cancelled {
                reason: cancel_reason.to_string(),
            });
        }
        res = child.wait() => res?,
    };

    // Bound pipe draining against BOTH cancellation and a 2s post-exit grace period, propagating
    // pipe read / reader-task join errors fail-closed (R5 P2-1, R7 P2-2, R8 P2-2).
    let ((stdout_bytes, stdout_trunc), (stderr_bytes, stderr_trunc)) = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            cleanup_guard.kill_now();
            cleanup_guard.disarm();
            return Err(RunnerError::Cancelled {
                reason: cancel_reason.to_string(),
            });
        }
        drained = tokio::time::timeout(Duration::from_secs(2), async {
            let stdout_fut = async {
                stdout_task
                    .await
                    .map_err(|e| std::io::Error::other(format!("stdout reader task failed: {e}")))?
            };
            let stderr_fut = async {
                stderr_task
                    .await
                    .map_err(|e| std::io::Error::other(format!("stderr reader task failed: {e}")))?
            };
            tokio::try_join!(stdout_fut, stderr_fut)
        }) => {
            match drained {
                Ok(Ok(pair)) => pair,
                Ok(Err(io_err)) => {
                    cleanup_guard.kill_now();
                    cleanup_guard.disarm();
                    return Err(RunnerError::Io(io_err));
                }
                Err(_) => {
                    cleanup_guard.kill_now();
                    ((Vec::new(), true), (Vec::new(), true))
                }
            }
        }
    };
    cleanup_guard.disarm();
    let mut combined = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_bytes);
    if !stderr.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        append_bounded_output(&mut combined, &stderr, cap);
    }
    if (stdout_trunc || stderr_trunc) && !combined.ends_with("\n...[truncated]") {
        combined.push_str("\n...[truncated]");
    }
    Ok(crate::runner::ContainerExecOutput {
        exit_code: status.code(),
        combined_output: combined,
    })
}

fn forward_bounded_stream_chunk(
    tx: &mpsc::UnboundedSender<String>,
    chunk: &[u8],
    cap: usize,
    forwarded_bytes: &AtomicUsize,
    trunc_notified: &AtomicBool,
) {
    // Convert lossy UTF-8 FIRST so byte accounting charges the exact UTF-8 bytes forwarded
    // (preventing invalid UTF-8 sequences from expanding 3x past `cap` via U+FFFD, R6 P2-3).
    let text = String::from_utf8_lossy(chunk);
    let text_len = text.len();
    let prev = forwarded_bytes.fetch_add(text_len, Ordering::SeqCst);
    if prev >= cap {
        if !trunc_notified.swap(true, Ordering::SeqCst) {
            let _ = tx.send("\n...[output truncated]\n".to_string());
        }
        return;
    }
    let rem = cap - prev;
    if text_len <= rem {
        let _ = tx.send(text.into_owned());
    } else {
        let mut end = rem;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        if end > 0 {
            let _ = tx.send(text[..end].to_string());
        }
        if !trunc_notified.swap(true, Ordering::SeqCst) {
            let _ = tx.send("\n...[output truncated]\n".to_string());
        }
    }
}

pub(crate) fn compute_platform_revision(
    platform: &RunnerPlatformConfig,
    image_revision: &str,
    egress_verified: bool,
    capabilities: &BTreeSet<RunnerCapability>,
) -> String {
    let caps: Vec<&str> = capabilities.iter().map(RunnerCapability::as_str).collect();
    let canonical = format!(
        "v1|id={}|adapter={}|runtime={}|image={}|base_image={}|image_rev={}|group={}|os={}|arch={}|iso={:?}|egress={}|caps={}",
        platform.id.as_str(),
        platform.adapter.as_str(),
        platform.runtime.as_deref().unwrap_or(""),
        platform.image.as_deref().unwrap_or(""),
        platform.base_image.as_deref().unwrap_or(""),
        image_revision,
        platform.capacity_group,
        platform.os.as_str(),
        platform.arch.as_str(),
        platform.isolation,
        egress_verified,
        caps.join(",")
    );
    format!("sha256:{}", sha256_hex(canonical.as_bytes()))
}

fn extract_docker_image_revision(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (id_part, repo_digests_json) = trimmed.split_once('|').unwrap_or((trimmed, "[]"));
    let id = id_part.trim();
    // Prefer the immutable content-addressed local image ID (`sha256:<64 hex>`) because it is
    // ALWAYS directly runnable via `docker run <id>` regardless of tag mutation or local build.
    if id.starts_with("sha256:") && id.len() > "sha256:".len() {
        return Some(id.to_string());
    }
    if let Ok(digests) = serde_json::from_str::<Vec<String>>(repo_digests_json.trim()) {
        for entry in digests {
            if let Some((_, digest)) = entry.split_once('@')
                && !digest.trim().is_empty()
            {
                return Some(digest.trim().to_string());
            }
        }
    }
    if id.is_empty() {
        None
    } else {
        Some(id.to_string())
    }
}

#[derive(Debug, Clone)]
pub(crate) struct TartBaseImageMetadata {
    pub(crate) image_revision: String,
    pub(crate) vm_os: Option<String>,
    pub(crate) vm_arch: Option<String>,
    pub(crate) vm_disk_gb: Option<u64>,
    pub(crate) declared_vm_capabilities: Option<BTreeSet<String>>,
    pub(crate) xcode_present: Option<bool>,
}

fn canonicalize_json_value(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut sorted: BTreeMap<String, serde_json::Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json_value(v));
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize_json_value).collect())
        }
        other => other.clone(),
    }
}

pub(crate) fn parse_tart_get_json_metadata(
    raw_json: &str,
    base_image: &str,
) -> Result<TartBaseImageMetadata, RunnerError> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Err(RunnerError::VerificationFailed {
            reason: format!("`tart get {base_image} --format json` returned empty output"),
        });
    }
    let parsed: serde_json::Value =
        serde_json::from_str(trimmed).map_err(|err| RunnerError::VerificationFailed {
            reason: format!(
                "`tart get {base_image} --format json` returned invalid JSON: {err}"
            ),
        })?;
    let Some(obj) = parsed.as_object() else {
        return Err(RunnerError::VerificationFailed {
            reason: format!(
                "`tart get {base_image} --format json` returned non-object JSON payload"
            ),
        });
    };

    let explicit_digest = obj
        .get("Digest")
        .or_else(|| obj.get("digest"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let image_revision = match explicit_digest {
        Some(digest) => digest,
        None => {
            // Hash deterministic canonicalized VM config JSON excluding transient runtime keys.
            let mut static_map = serde_json::Map::new();
            for (k, v) in obj {
                if matches!(k.as_str(), "Running" | "running" | "State" | "state" | "Accessed" | "accessed") {
                    continue;
                }
                static_map.insert(k.clone(), v.clone());
            }
            let canonical = canonicalize_json_value(&serde_json::Value::Object(static_map));
            let canonical_str = serde_json::to_string(&canonical)?;
            format!(
                "sha256:{}",
                sha256_hex(format!("tart-vm-config-v1:{base_image}:{canonical_str}").as_bytes())
            )
        }
    };

    let vm_os = obj
        .get("OS")
        .or_else(|| obj.get("os"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let vm_arch = obj
        .get("Arch")
        .or_else(|| obj.get("arch"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let vm_disk_gb = obj
        .get("Disk")
        .or_else(|| obj.get("disk"))
        .and_then(|v| v.as_u64());

    let declared_vm_capabilities = obj
        .get("Capabilities")
        .or_else(|| obj.get("capabilities"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect::<BTreeSet<String>>()
        });

    let xcode_present = obj
        .get("Xcode")
        .or_else(|| obj.get("xcode"))
        .and_then(|v| v.as_bool())
        .or_else(|| {
            obj.get("XcodeVersion")
                .or_else(|| obj.get("xcode_version"))
                .and_then(|v| v.as_str())
                .map(|s| !s.trim().is_empty())
        });

    Ok(TartBaseImageMetadata {
        image_revision,
        vm_os,
        vm_arch,
        vm_disk_gb,
        declared_vm_capabilities,
        xcode_present,
    })
}

#[derive(Debug, Clone)]
pub(crate) struct TartVmBundleInspection {
    pub(crate) bundle_fingerprint: Option<String>,
    pub(crate) disk_sha256: Option<String>,
    pub(crate) sidecar_capabilities: Option<Result<BTreeSet<String>, String>>,
}

/// Process-wide cache key for Tart VM `disk.img` full-file SHA-256 digests.
///
/// Keyed by `(canonical_path, dev, ino, len, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec)`
/// so unchanged VM disks verify in `< 1ms` while ANY modification, resize, rename/replacement,
/// or preserved-mtime edit invalidates the entry immediately.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DiskHashCacheKey {
    pub canonical_path: PathBuf,
    pub dev: u64,
    pub ino: u64,
    pub len: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
}

static TART_DISK_SHA256_CACHE: OnceLock<Mutex<HashMap<DiskHashCacheKey, String>>> = OnceLock::new();

fn build_disk_hash_cache_key(disk_path: &Path) -> Result<(DiskHashCacheKey, PathBuf), String> {
    let canonical = fs::canonicalize(disk_path).unwrap_or_else(|_| disk_path.to_path_buf());
    let meta = fs::metadata(&canonical)
        .map_err(|e| format!("failed statting {}: {e}", canonical.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "Tart VM disk image '{}' is not a regular file",
            canonical.display()
        ));
    }
    let key = DiskHashCacheKey {
        canonical_path: canonical.clone(),
        dev: meta.dev(),
        ino: meta.ino(),
        len: meta.len(),
        mtime_sec: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
        ctime_sec: meta.ctime(),
        ctime_nsec: meta.ctime_nsec(),
    };
    Ok((key, canonical))
}

/// Compute the FULL streaming SHA-256 of a Tart VM `disk.img` (1 MiB chunks, zero sampling),
/// cached process-wide by [`DiskHashCacheKey`] (`canonical_path, dev, ino, len, mtime, ctime`)
/// so unchanged repeated inspections complete in `< 1ms` while ANY byte modification anywhere
/// in `disk.img` invalidates the cache and recomputes cleanly.
pub fn hash_tart_disk_image_cached(disk_path: &Path) -> Result<(u64, String), String> {
    const CHUNK_BYTES: usize = 1024 * 1024;
    const MAX_CACHE_ENTRIES: usize = 64;

    let (key, canonical) = build_disk_hash_cache_key(disk_path)?;
    let len = key.len;

    let cache = TART_DISK_SHA256_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(cached) = guard.get(&key)
    {
        return Ok((len, cached.clone()));
    }

    let mut f = fs::File::open(&canonical)
        .map_err(|e| format!("failed opening {}: {e}", canonical.display()))?;
    let mut ctx = DigestContext::new(&SHA256);
    let mut buf = vec![0u8; CHUNK_BYTES];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| format!("failed reading {}: {e}", canonical.display()))?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    let digest = ctx.finish();
    let mut hex = String::with_capacity(digest.as_ref().len() * 2);
    for byte in digest.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }

    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= MAX_CACHE_ENTRIES {
            guard.clear();
        }
        guard.insert(key, hex.clone());
    }

    Ok((len, hex))
}

/// Inspect on-disk Tart VM bundle files (`config.json`, `disk.img`, `nvram.bin`,
/// `manifest.json`, and optional `tsf-capabilities.json`) into a deterministic full-content
/// cached SHA-256 fingerprint for BOTH `tart_linux` AND `tart_macos` so ANY modification
/// anywhere in `disk.img` or `config.json` always changes `image_revision` and triggers
/// `StaleExecutionPlan` (ADR-0021).
///
/// Fails closed if either `config.json` or `disk.img` is missing from `vm_dir`.
pub(crate) fn inspect_tart_vm_bundle(vm_dir: &Path) -> Result<TartVmBundleInspection, String> {
    let mut hash_parts: Vec<String> = Vec::new();
    let mut sidecar_capabilities: Option<Result<BTreeSet<String>, String>> = None;

    let config_path = vm_dir.join("config.json");
    if !config_path.is_file() {
        return Err(format!(
            "missing required Tart VM bundle file '{}'",
            config_path.display()
        ));
    }
    let raw_cfg = fs::read(&config_path)
        .map_err(|e| format!("failed reading {}: {e}", config_path.display()))?;
    let canonical_cfg = serde_json::from_slice::<serde_json::Value>(&raw_cfg)
        .ok()
        .and_then(|v| serde_json::to_vec(&canonicalize_json_value(&v)).ok())
        .unwrap_or(raw_cfg);
    hash_parts.push(format!("config.json:{}", sha256_hex(&canonical_cfg)));

    let disk_path = vm_dir.join("disk.img");
    if !disk_path.is_file() {
        return Err(format!(
            "missing required Tart VM bundle file '{}'",
            disk_path.display()
        ));
    }
    let (len, hex) = hash_tart_disk_image_cached(&disk_path)?;
    hash_parts.push(format!("disk.img:len={len}:sha256={hex}"));
    let disk_sha256 = Some(hex);

    for extra_file in ["nvram.bin", "manifest.json"] {
        let path = vm_dir.join(extra_file);
        if path.is_file() {
            let raw = fs::read(&path)
                .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
            hash_parts.push(format!("{extra_file}:{}", sha256_hex(&raw)));
        }
    }

    let caps_path = vm_dir.join("tsf-capabilities.json");
    if caps_path.is_file() {
        let raw = fs::read(&caps_path)
            .map_err(|e| format!("failed reading {}: {e}", caps_path.display()))?;
        hash_parts.push(format!("tsf-capabilities.json:{}", sha256_hex(&raw)));
        sidecar_capabilities = Some(parse_tart_capabilities_sidecar(&raw));
    }

    let bundle_fingerprint = if hash_parts.is_empty() {
        None
    } else {
        Some(sha256_hex(hash_parts.join("\n").as_bytes()))
    };

    Ok(TartVmBundleInspection {
        bundle_fingerprint,
        disk_sha256,
        sidecar_capabilities,
    })
}

fn parse_tart_capabilities_sidecar(raw: &[u8]) -> Result<BTreeSet<String>, String> {
    let val: serde_json::Value =
        serde_json::from_slice(raw).map_err(|e| format!("invalid JSON: {e}"))?;
    let arr = if let Some(list) = val.as_array() {
        list
    } else if let Some(list) = val
        .as_object()
        .and_then(|o| o.get("capabilities").or_else(|| o.get("Capabilities")))
        .and_then(|v| v.as_array())
    {
        list
    } else {
        return Err(
            "expected JSON array of capability strings or object with 'capabilities' array".into(),
        );
    };

    let mut caps = BTreeSet::new();
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(format!("non-string capability entry: {item}"));
        };
        let norm = s.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            caps.insert(norm);
        }
    }
    Ok(caps)
}

fn verify_tart_macos_capabilities(
    declared: &BTreeSet<String>,
    base_image: &str,
    meta: &TartBaseImageMetadata,
    softnet_verified: bool,
    sidecar_caps: Option<&BTreeSet<String>>,
    override_caps: Option<&BTreeSet<String>>,
) -> (BTreeSet<RunnerCapability>, Vec<String>) {
    let mut verified = BTreeSet::new();
    let mut diagnostics = Vec::new();

    let is_darwin_vm = matches!(meta.vm_os.as_deref(), Some("darwin" | "macos"));
    let effective_arch = meta.vm_arch.as_deref().unwrap_or(if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x86_64"
    });
    let disk_ok = meta.vm_disk_gb.is_none_or(|d| d > 0);

    // Build strict verified capability evidence from explicit inspected sources ONLY
    // (`tsf-capabilities.json` sidecar, `tart get` metadata, or test override).
    // NEVER infer `xcode`/`ios-simulator` from the VM image name string or silently accept
    // unknown capabilities when verified metadata is absent!
    let mut verified_evidence: BTreeSet<String> = BTreeSet::new();
    if let Some(caps) = sidecar_caps {
        verified_evidence.extend(caps.iter().cloned());
    }
    if let Some(caps) = &meta.declared_vm_capabilities {
        verified_evidence.extend(caps.iter().cloned());
    }
    if let Some(caps) = override_caps {
        verified_evidence.extend(caps.iter().cloned());
    }
    if meta.xcode_present == Some(true) {
        verified_evidence.insert("xcode".to_string());
    }
    if meta.xcode_present == Some(false) {
        verified_evidence.remove("xcode");
        verified_evidence.remove("ios-simulator");
    }

    for cap in declared {
        let cap_lc = cap.to_ascii_lowercase();
        let ok = match cap_lc.as_str() {
            "macos" => {
                if !is_darwin_vm {
                    diagnostics.push(format!(
                        "capability 'macos' failed verification for Tart VM '{base_image}': expected OS 'darwin'/'macos', got {:?}",
                        meta.vm_os
                    ));
                    false
                } else {
                    true
                }
            }
            "arm64" => {
                if matches!(effective_arch, "arm64" | "aarch64") {
                    true
                } else {
                    diagnostics.push(format!(
                        "capability 'arm64' failed verification for Tart VM '{base_image}': detected arch '{effective_arch}'"
                    ));
                    false
                }
            }
            "x86_64" => {
                if matches!(effective_arch, "x86_64" | "amd64") {
                    true
                } else {
                    diagnostics.push(format!(
                        "capability 'x86_64' failed verification for Tart VM '{base_image}': detected arch '{effective_arch}'"
                    ));
                    false
                }
            }
            "softnet" => {
                if softnet_verified {
                    true
                } else {
                    diagnostics.push(format!(
                        "capability 'softnet' failed verification for Tart VM '{base_image}': softnet SUID 04755 root:wheel preflight failed"
                    ));
                    false
                }
            }
            "xcode" | "ios-simulator" => {
                if !is_darwin_vm {
                    diagnostics.push(format!(
                        "capability '{cap}' failed verification for Tart VM '{base_image}': VM OS is not darwin/macos ({:?})",
                        meta.vm_os
                    ));
                    false
                } else if !softnet_verified {
                    diagnostics.push(format!(
                        "capability '{cap}' failed verification for Tart VM '{base_image}': softnet SUID preflight not verified"
                    ));
                    false
                } else if !disk_ok {
                    diagnostics.push(format!(
                        "capability '{cap}' failed verification for Tart VM '{base_image}': invalid VM disk size {:?}",
                        meta.vm_disk_gb
                    ));
                    false
                } else if meta.xcode_present == Some(false) {
                    diagnostics.push(format!(
                        "capability '{cap}' rejected: Tart VM '{base_image}' metadata explicitly reports xcode=false"
                    ));
                    false
                } else if verified_evidence.contains(&cap_lc) {
                    true
                } else {
                    diagnostics.push(format!(
                        "capability '{cap}' failed verification for Tart VM '{base_image}': no verified capability evidence in tsf-capabilities.json or tart metadata (image name alone is never accepted)"
                    ));
                    false
                }
            }
            _ => {
                if verified_evidence.contains(&cap_lc) {
                    true
                } else {
                    diagnostics.push(format!(
                        "capability '{cap}' failed verification for Tart VM '{base_image}': unverified/unknown capability absent from tsf-capabilities.json and tart metadata"
                    ));
                    false
                }
            }
        };

        if ok && let Ok(parsed) = RunnerCapability::new(cap.as_str()) {
            verified.insert(parsed);
        }
    }

    (verified, diagnostics)
}

pub(crate) fn parse_tart_vm_names(tart_list_stdout: &str) -> Vec<String> {
    let trimmed = tart_list_stdout.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if trimmed.starts_with('[')
        && let Ok(entries) = serde_json::from_str::<Vec<serde_json::Value>>(trimmed)
    {
        return entries
            .into_iter()
            .filter_map(|e| {
                e.get("Name")
                    .or_else(|| e.get("name"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            })
            .collect();
    }

    let mut names = Vec::new();
    for line in trimmed.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 2 {
            continue;
        }
        if cols[0].eq_ignore_ascii_case("source") && cols[1].eq_ignore_ascii_case("name") {
            continue;
        }
        names.push(cols[1].to_string());
    }
    names
}

pub(crate) fn parse_run_id_from_runner_name(name: &str) -> Option<RunId> {
    let suffix = name.strip_prefix("tsf-run-")?;
    suffix.parse::<RunId>().ok()
}

pub(crate) fn truncate_utf8_owned(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = s[..end].to_string();
    out.push_str("\n...[truncated]");
    out
}

pub(crate) fn append_bounded_output(dst: &mut String, chunk: &str, max_bytes: usize) {
    if dst.len() >= max_bytes {
        return;
    }
    let remaining = max_bytes.saturating_sub(dst.len());
    if chunk.len() <= remaining {
        dst.push_str(chunk);
    } else {
        let mut end = remaining;
        while end > 0 && !chunk.is_char_boundary(end) {
            end -= 1;
        }
        dst.push_str(&chunk[..end]);
        dst.push_str("\n...[truncated]");
    }
}

/// Starvation-free bounded per-pattern failure-artifact collector with failed/oversized read
/// backfill (Round-8 P1-8, Round-9 P2-4):
///
/// Pass 1 guarantees `base_quota = max_files / unique_globs.len()` SUCCESSFUL captures per
/// configured pattern (skipping unreadable or oversized files and backfilling from the next
/// matching candidate for that pattern!). Pass 2 redistributes remaining slots up to `max_files`
/// across unattempted matching candidates in sorted order.
pub fn collect_starvation_free_failure_artifacts_with_reader<F>(
    sorted_candidate_paths: &[&str],
    globs: &[String],
    max_files: usize,
    mut read_file: F,
) -> Vec<CapturedArtifact>
where
    F: FnMut(&str) -> Option<Vec<u8>>,
{
    if max_files == 0 || globs.is_empty() {
        return Vec::new();
    }
    let mut unique_globs: Vec<&str> = Vec::new();
    for g in globs {
        let trimmed = g.trim();
        if !trimmed.is_empty() && !unique_globs.contains(&trimmed) {
            unique_globs.push(trimmed);
        }
    }
    if unique_globs.is_empty() {
        return Vec::new();
    }

    let safe_candidates: Vec<&str> = sorted_candidate_paths
        .iter()
        .copied()
        .map(str::trim)
        .filter(|p| !p.is_empty() && !p.contains(".."))
        .collect();

    let mut artifacts: Vec<CapturedArtifact> = Vec::new();
    let mut attempted: BTreeSet<String> = BTreeSet::new();

    // Pass 1: Guaranteed per-pattern quota counted by SUCCESSFUL captures (failed/oversized reads
    // backfill from the next matching candidate instead of burning guaranteed quota!).
    let base_quota = max_files / unique_globs.len();
    if base_quota > 0 {
        for glob in &unique_globs {
            let mut captured_for_glob = 0usize;
            for rel_path in &safe_candidates {
                if captured_for_glob >= base_quota || artifacts.len() >= max_files {
                    break;
                }
                if tsf_policy::mcp::glob_match(glob, rel_path)
                    && attempted.insert((*rel_path).to_string())
                    && let Some(bytes) = read_file(rel_path)
                {
                    artifacts.push(CapturedArtifact {
                        path: (*rel_path).to_string(),
                        bytes,
                    });
                    captured_for_glob += 1;
                }
            }
        }
    }

    // Pass 2: Redistribute unused slots up to `max_files` across remaining unattempted candidates.
    if artifacts.len() < max_files {
        for rel_path in &safe_candidates {
            if artifacts.len() >= max_files {
                break;
            }
            if unique_globs
                .iter()
                .any(|g| tsf_policy::mcp::glob_match(g, rel_path))
                && attempted.insert((*rel_path).to_string())
                && let Some(bytes) = read_file(rel_path)
            {
                artifacts.push(CapturedArtifact {
                    path: (*rel_path).to_string(),
                    bytes,
                });
            }
        }
    }

    artifacts
}

/// Starvation-free bounded per-pattern failure-artifact path selector assuming all matching
/// candidates are readable (Round-8 P1-8).
pub fn select_starvation_free_failure_artifact_paths(
    sorted_candidate_paths: &[&str],
    globs: &[String],
    max_files: usize,
) -> Vec<String> {
    collect_starvation_free_failure_artifacts_with_reader(
        sorted_candidate_paths,
        globs,
        max_files,
        |_| Some(Vec::new()),
    )
    .into_iter()
    .map(|a| a.path)
    .collect()
}

/// Component-wise relative path safety check for failure artifact collection (Round-20 Spec P2-3):
/// permits valid filenames containing `..` inside a path component (such as `reports/run..trace.zip`),
/// while strictly rejecting absolute paths, empty segments, `.` segments, and `..` traversal segments!
pub fn is_safe_artifact_rel_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

/// Hard cap for `.tsf-omitted-artifacts.txt` diagnostic payload (32 KiB, well below the 512 KiB
/// per-artifact ceiling) (Round-20 Spec P2-4).
pub const MAX_OMITTED_ARTIFACTS_DIAGNOSTIC_BYTES: usize = 32 * 1024;

/// Attach a strictly bounded `.tsf-omitted-artifacts.txt` diagnostics artifact when any failure
/// artifacts were omitted, guaranteeing BOTH:
/// 1. `artifacts.len() <= max_files` (reserving/evicting 1 slot within `max_files` when needed), AND
/// 2. diagnostic payload byte length `<= max_artifact_bytes.min(MAX_OMITTED_ARTIFACTS_DIAGNOSTIC_BYTES)`.
///
/// (Round-20 Spec P2-4)
pub fn attach_bounded_omitted_diagnostics_artifact(
    artifacts: &mut Vec<CapturedArtifact>,
    omitted: &[String],
    max_files: usize,
    max_artifact_bytes: usize,
) {
    if omitted.is_empty() || max_files == 0 || max_artifact_bytes == 0 {
        return;
    }
    let mut lines: Vec<String> = Vec::with_capacity(omitted.len() + 1);
    let max_captured_with_diag = max_files.saturating_sub(1);
    if artifacts.len() > max_captured_with_diag {
        let evicted = artifacts.len() - max_captured_with_diag;
        artifacts.truncate(max_captured_with_diag);
        lines.push(format!(
            "evicted {evicted} captured failure artifact(s) to preserve diagnostic summary within max_files={max_files}"
        ));
    }
    lines.extend(omitted.iter().cloned());

    let budget = max_artifact_bytes.min(MAX_OMITTED_ARTIFACTS_DIAGNOSTIC_BYTES);
    let full = format!("{}\n", lines.join("\n"));
    let payload_bytes = if full.len() <= budget {
        full.into_bytes()
    } else {
        const SUFFIX: &str = "\n... (omitted-artifacts diagnostics truncated to budget)\n";
        if budget <= SUFFIX.len() {
            let mut end = budget;
            while end > 0 && !full.is_char_boundary(end) {
                end -= 1;
            }
            full.as_bytes()[..end].to_vec()
        } else {
            let mut end = budget - SUFFIX.len();
            while end > 0 && !full.is_char_boundary(end) {
                end -= 1;
            }
            let mut truncated = full[..end].to_string();
            truncated.push_str(SUFFIX);
            truncated.into_bytes()
        }
    };
    artifacts.push(CapturedArtifact {
        path: ".tsf-omitted-artifacts.txt".to_string(),
        bytes: payload_bytes,
    });
}

/// Starvation-free bounded failure-artifact selector with explicit diagnostics for skipped/oversized
/// files so operators can always see when a matched artifact exceeded the per-file ceiling
/// (Round-19 Spec P2-3, Round-20 Spec P2-3 & P2-4).
pub async fn collect_starvation_free_failure_artifacts_with_diagnostics_async<F, Fut>(
    sorted_candidate_paths: &[&str],
    globs: &[String],
    max_files: usize,
    mut read_file: F,
) -> (Vec<CapturedArtifact>, Vec<String>)
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, String>>,
{
    if globs.is_empty() || max_files == 0 || sorted_candidate_paths.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let mut unique_globs: Vec<&str> = Vec::new();
    for raw in globs {
        let g = raw.trim();
        if !g.is_empty() && !unique_globs.contains(&g) {
            unique_globs.push(g);
        }
    }
    if unique_globs.is_empty() {
        return (Vec::new(), Vec::new());
    }

    let mut safe_candidates: Vec<&str> = Vec::new();
    let mut omitted_diagnostics: Vec<String> = Vec::new();
    for raw_path in sorted_candidate_paths {
        let p = raw_path.trim();
        if p.is_empty() {
            continue;
        }
        if is_safe_artifact_rel_path(p) {
            safe_candidates.push(p);
        } else if unique_globs.iter().any(|g| tsf_policy::mcp::glob_match(g, p)) {
            omitted_diagnostics.push(format!(
                "omitted unsafe failure artifact path '{p}': rejected by component-wise path safety check"
            ));
        }
    }

    let mut artifacts: Vec<CapturedArtifact> = Vec::new();
    let mut attempted: BTreeSet<String> = BTreeSet::new();

    // Pass 1: Guaranteed per-pattern quota counted by SUCCESSFUL reads (Round-9 P2-4 backfill).
    let base_quota = max_files / unique_globs.len();
    if base_quota > 0 {
        for glob in &unique_globs {
            let mut captured_for_glob = 0usize;
            for rel_path in &safe_candidates {
                if captured_for_glob >= base_quota || artifacts.len() >= max_files {
                    break;
                }
                if tsf_policy::mcp::glob_match(glob, rel_path)
                    && attempted.insert((*rel_path).to_string())
                {
                    match read_file((*rel_path).to_string()).await {
                        Ok(bytes) => {
                            artifacts.push(CapturedArtifact {
                                path: (*rel_path).to_string(),
                                bytes,
                            });
                            captured_for_glob += 1;
                        }
                        Err(reason) => {
                            omitted_diagnostics.push(format!(
                                "omitted failure artifact '{rel_path}': {reason}"
                            ));
                        }
                    }
                }
            }
        }
    }

    // Pass 2: Redistribute unused slots up to `max_files` across remaining unattempted candidates.
    if artifacts.len() < max_files {
        for rel_path in &safe_candidates {
            if artifacts.len() >= max_files {
                break;
            }
            if unique_globs
                .iter()
                .any(|g| tsf_policy::mcp::glob_match(g, rel_path))
                && attempted.insert((*rel_path).to_string())
            {
                match read_file((*rel_path).to_string()).await {
                    Ok(bytes) => {
                        artifacts.push(CapturedArtifact {
                            path: (*rel_path).to_string(),
                            bytes,
                        });
                    }
                    Err(reason) => {
                        omitted_diagnostics.push(format!(
                            "omitted failure artifact '{rel_path}': {reason}"
                        ));
                    }
                }
            }
        }
    }

    (artifacts, omitted_diagnostics)
}

async fn collect_docker_failure_artifacts(
    runner: &DockerRunner,
    container_name: &str,
    workspace_root: &str,
    globs: &[String],
    max_artifact_bytes: usize,
) -> Vec<CapturedArtifact> {
    let Ok(list_out) = runner
        .exec_shell(
            container_name,
            Some(workspace_root),
            "find . -maxdepth 6 -type f 2>/dev/null | sed 's|^\\./||' | sort",
        )
        .await
    else {
        return Vec::new();
    };
    if list_out.exit_code != Some(0) {
        return Vec::new();
    }

    let candidates: Vec<&str> = list_out.combined_output.lines().collect();
    let (mut artifacts, omitted) = collect_starvation_free_failure_artifacts_with_diagnostics_async(
        &candidates,
        globs,
        MAX_FAILURE_ARTIFACT_FILES,
        |rel_path| async move {
            let guest_path = format!("{workspace_root}/{rel_path}");
            runner
                .read_file_from_guest(container_name, &guest_path, max_artifact_bytes)
                .await
                .map_err(|err| err.to_string())
        },
    )
    .await;
    if !omitted.is_empty() {
        for diag in &omitted {
            tracing::warn!(container = container_name, max_artifact_bytes, "{diag}");
        }
        attach_bounded_omitted_diagnostics_artifact(
            &mut artifacts,
            &omitted,
            MAX_FAILURE_ARTIFACT_FILES,
            max_artifact_bytes,
        );
    }
    artifacts
}

async fn collect_tart_failure_artifacts(
    runner: &TartRunner,
    vm_name: &str,
    workspace_root: &str,
    globs: &[String],
    max_artifact_bytes: usize,
) -> Vec<CapturedArtifact> {
    let Ok(list_out) = runner
        .exec_shell(
            vm_name,
            Some(workspace_root),
            "find . -maxdepth 6 -type f 2>/dev/null | sed 's|^\\./||' | sort",
        )
        .await
    else {
        return Vec::new();
    };
    if list_out.exit_code != Some(0) {
        return Vec::new();
    }

    let candidates: Vec<&str> = list_out.combined_output.lines().collect();
    let (mut artifacts, omitted) = collect_starvation_free_failure_artifacts_with_diagnostics_async(
        &candidates,
        globs,
        MAX_FAILURE_ARTIFACT_FILES,
        |rel_path| async move {
            let guest_path = format!("{workspace_root}/{rel_path}");
            runner
                .read_file_from_guest(vm_name, &guest_path, max_artifact_bytes)
                .await
                .map_err(|err| err.to_string())
        },
    )
    .await;
    if !omitted.is_empty() {
        for diag in &omitted {
            tracing::warn!(vm = vm_name, max_artifact_bytes, "{diag}");
        }
        attach_bounded_omitted_diagnostics_artifact(
            &mut artifacts,
            &omitted,
            MAX_FAILURE_ARTIFACT_FILES,
            max_artifact_bytes,
        );
    }
    artifacts
}
