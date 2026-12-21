//! Deep `RunnerBackend` execution seam, `DockerRunnerBackend`, `TartMacosRunnerBackend`,
//! and `RunnerBackendRegistry` (ADR-0021, Phase 4 Spec §3.1, §3.3).
//!
//! Unifies deterministic Brakes (Check groups), Agent Runs, Interactive Agent Session turns,
//! and onboarding dry-runs behind a single immutable `ResolvedExecutionPlan` admission &
//! live revision-verification boundary.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::process::Command as TokioCommand;
use tokio::sync::Notify;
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
use crate::runner::{
    DockerRunner, DockerRunnerConfig, EgressGuardStatus, RunnerError, TSF_MANAGED_LABEL,
    linux_cache_volume_mounts,
};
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

/// Deterministic Check / Check group workload (Spec §3.2, §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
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
        }
    }
}

/// Disposable agent Run workload executed through [`RunnerBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentWorkload {
    pub workspace_tar: Option<Vec<u8>>,
    pub caches: Vec<RunnerCache>,
    pub env: Vec<(String, String)>,
    pub command: String,
    pub max_output_bytes: usize,
}

/// Disposable Interactive Agent Session turn workload executed through [`RunnerBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InteractiveTurnWorkload {
    pub session_id: String,
    pub turn_id: String,
    pub workspace_tar: Option<Vec<u8>>,
    pub caches: Vec<RunnerCache>,
    pub env: Vec<(String, String)>,
    pub command: String,
    pub max_output_bytes: usize,
}

/// Onboarding dry-run verification workload executed through [`RunnerBackend`] (Spec §3.3, §4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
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
}

/// Unified workload enum executed across all Runner-backed factory flows (Spec §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// Bounded failure artifact extracted from a failing Check group / dry-run.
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

impl DockerRunnerBackend {
    /// Construct a new [`DockerRunnerBackend`] from a validated [`RunnerPlatformConfig`].
    pub fn new(platform: RunnerPlatformConfig, docker_bin: Option<PathBuf>) -> Self {
        let image = platform
            .image
            .clone()
            .unwrap_or_else(|| DockerRunnerConfig::default().image);
        let config = DockerRunnerConfig {
            docker_bin: docker_bin.unwrap_or_else(|| PathBuf::from("docker")),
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

    async fn inspect_image_revision(&self) -> Result<String, RunnerError> {
        let image = self.runner.config().image.as_str();
        let output = TokioCommand::new(&self.runner.config().docker_bin)
            .args([
                "image",
                "inspect",
                "--format",
                "{{.Id}}|{{json .RepoDigests}}",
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
        extract_docker_image_revision(&stdout).ok_or_else(|| RunnerError::VerificationFailed {
            reason: format!("docker image inspect returned empty digest for '{image}'"),
        })
    }

    async fn probe_declared_capabilities(
        &self,
    ) -> Result<(BTreeSet<RunnerCapability>, Vec<String>), RunnerError> {
        let mut verified = BTreeSet::new();
        let mut diagnostics = Vec::new();

        // Always collect non-tool platform metadata tags first (checked against host/guest below).
        let mut tool_probes: Vec<(&str, &str)> = Vec::new();
        for cap in &self.platform.capabilities {
            match cap.as_str() {
                "rust" => tool_probes.push((
                    "rust",
                    "command -v rustc >/dev/null 2>&1 && command -v cargo >/dev/null 2>&1",
                )),
                "zig" => tool_probes.push(("zig", "command -v zig >/dev/null 2>&1")),
                "python3" => tool_probes.push(("python3", "command -v python3 >/dev/null 2>&1")),
                "node22" => {
                    tool_probes.push(("node22", "node -v 2>/dev/null | grep -q '^v22\\.'"))
                }
                "playwright-chromium" => tool_probes.push((
                    "playwright-chromium",
                    "test -d \"${PLAYWRIGHT_BROWSERS_PATH:-/opt/ms-playwright}\" && find \"${PLAYWRIGHT_BROWSERS_PATH:-/opt/ms-playwright}\" -maxdepth 4 -type f \\( -name 'chrome' -o -name 'headless_shell' -o -name 'chrome-headless-shell' \\) 2>/dev/null | grep -q .",
                )),
                other => {
                    if let Ok(parsed) = RunnerCapability::new(other) {
                        verified.insert(parsed);
                    }
                }
            }
        }

        if !self.probe_tools || tool_probes.is_empty() {
            for (cap, _) in tool_probes {
                if let Ok(parsed) = RunnerCapability::new(cap) {
                    verified.insert(parsed);
                }
            }
            return Ok((verified, diagnostics));
        }

        let mut script_lines = Vec::with_capacity(tool_probes.len());
        for (cap, expr) in &tool_probes {
            script_lines.push(format!(
                "if {expr}; then echo 'CAP_OK:{cap}'; else echo 'CAP_FAIL:{cap}'; fi"
            ));
        }
        let script = script_lines.join("; ");

        let image = self.runner.config().image.as_str();
        let mut cmd = TokioCommand::new(&self.runner.config().docker_bin);
        cmd.args(["run", "--rm", "--entrypoint", "sh", image, "-c", &script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let output = match tokio::time::timeout(self.probe_timeout, cmd.output()).await {
            Ok(Ok(out)) => out,
            Ok(Err(err)) => return Err(RunnerError::Io(err)),
            Err(_) => {
                return Err(RunnerError::SetupIoTimeout {
                    operation: format!("docker capability probe for '{image}'"),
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
        for line in stdout.lines().map(str::trim) {
            if let Some(cap) = line.strip_prefix("CAP_OK:") {
                passed_set.insert(cap.trim().to_string());
            } else if let Some(cap) = line.strip_prefix("CAP_FAIL:") {
                diagnostics.push(format!(
                    "capability '{}' probe failed inside curated image '{}'",
                    cap.trim(),
                    image
                ));
            }
        }

        for (cap, _) in tool_probes {
            if passed_set.contains(cap) {
                if let Ok(parsed) = RunnerCapability::new(cap) {
                    verified.insert(parsed);
                }
            } else if !diagnostics
                .iter()
                .any(|d| d.contains(&format!("capability '{cap}'")))
            {
                diagnostics.push(format!(
                    "capability '{cap}' probe did not report OK inside curated image '{image}'"
                ));
            }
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
            match self.probe_declared_capabilities().await {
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
    ) -> Result<String, RunnerError> {
        let container_name = plan.run_id.runner_name();
        let memory_mib = plan.plan.allocation.memory_mib.max(256);
        let vcpus = plan.plan.allocation.vcpus.max(1);
        let memory_flag = format!("{memory_mib}m");
        let cpus_flag = vcpus.to_string();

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

        for (k, v) in env {
            args.push("-e".to_string());
            args.push(format!("{k}={v}"));
        }

        args.push(self.runner.config().image.clone());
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
        let container_name = self
            .start_admitted_container(plan, parts.caches, parts.env)
            .await?;

        let exec_result = self
            .run_workload_inside_container(&container_name, plan, &parts, &cancel)
            .await;

        let oom_killed = self
            .runner
            .inspect_oom(&container_name)
            .await
            .is_ok_and(|o| o.is_oom());

        // ALWAYS remove the disposable container before returning (completion, error, or cancel).
        let _ = self.runner.remove_container(&container_name).await;

        let mut outcome = exec_result?;
        outcome.oom_killed = oom_killed;
        outcome.duration_ms = started.elapsed().as_millis() as u64;
        Ok(outcome)
    }

    async fn run_workload_inside_container(
        &self,
        container_name: &str,
        plan: &AdmittedExecutionPlan,
        parts: &WorkloadParts<'_>,
        cancel: &CancellationToken,
    ) -> Result<ExecutionOutcome, RunnerError> {
        if let Some(tar_bytes) = parts.workspace_tar {
            run_cancellable(
                cancel,
                self.runner
                    .stream_tar_to_workspace(container_name, tar_bytes),
                "cancelled while streaming workspace tar",
            )
            .await?;
        }

        let mut combined_output = String::new();
        let mut steps = Vec::new();
        let mut all_passed = true;
        let mut last_exit_code = Some(0);

        for (phase, name, cmd) in &parts.commands {
            let exec_out = exec_docker_shell_cancellable(
                &self.runner.config().docker_bin,
                container_name,
                Some("/workspace"),
                cmd,
                cancel,
            )
            .await?;

            let step_passed = exec_out.exit_code == Some(0);
            last_exit_code = exec_out.exit_code;
            let bounded_step_out = truncate_utf8_owned(&exec_out.combined_output, parts.max_output_bytes);
            append_bounded_output(
                &mut combined_output,
                &format!("=== [{phase}] {name} (exit={:?}) ===\n{bounded_step_out}\n", exec_out.exit_code),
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

        let failure_artifacts = if !all_passed && !parts.artifacts_on_failure.is_empty() {
            collect_docker_failure_artifacts(
                &self.runner,
                container_name,
                "/workspace",
                parts.artifacts_on_failure,
                parts.max_artifact_bytes,
            )
            .await
        } else {
            Vec::new()
        };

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
        }
    }

    /// Construct from an explicit [`TartRunner`] instance.
    pub fn with_runner(platform: RunnerPlatformConfig, runner: TartRunner) -> Self {
        Self { platform, runner }
    }

    pub fn tart_runner(&self) -> &TartRunner {
        &self.runner
    }

    async fn probe_base_image_revision(&self) -> Result<Option<String>, RunnerError> {
        let base_image = self.runner.config().base_image.as_str();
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

        let stdout = String::from_utf8_lossy(&output.stdout);
        Ok(extract_tart_image_revision(&stdout, base_image))
    }

    async fn inspect_impl(&self) -> Result<RunnerCapabilities, RunnerError> {
        let mut diagnostics = Vec::new();
        let mut verified = true;

        let image_revision = match self.probe_base_image_revision().await {
            Ok(Some(rev)) => rev,
            Ok(None) => {
                verified = false;
                diagnostics.push(format!(
                    "tart base_image '{}' not found in `tart list`",
                    self.runner.config().base_image
                ));
                String::new()
            }
            Err(err) => {
                verified = false;
                diagnostics.push(format!("`tart list` failed: {err}"));
                String::new()
            }
        };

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

        let capabilities: BTreeSet<RunnerCapability> = self
            .platform
            .capabilities
            .iter()
            .filter_map(|c| RunnerCapability::new(c.as_str()).ok())
            .collect();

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

        let start_res = run_cancellable(
            &cancel,
            self.runner.start_container(&spec),
            "cancelled while starting Tart macOS VM",
        )
        .await;
        if let Err(err) = start_res {
            let _ = self.runner.remove_container(&vm_name).await;
            return Err(err);
        }

        let exec_result = self
            .run_workload_inside_vm(&vm_name, plan, &parts, &cancel)
            .await;

        // ALWAYS destroy disposable Tart VM on completion, error, or cancellation.
        let _ = self.runner.remove_container(&vm_name).await;

        let mut outcome = exec_result?;
        outcome.duration_ms = started.elapsed().as_millis() as u64;
        Ok(outcome)
    }

    async fn run_workload_inside_vm(
        &self,
        vm_name: &str,
        plan: &AdmittedExecutionPlan,
        parts: &WorkloadParts<'_>,
        cancel: &CancellationToken,
    ) -> Result<ExecutionOutcome, RunnerError> {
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

        let mut combined_output = String::new();
        let mut steps = Vec::new();
        let mut all_passed = true;
        let mut last_exit_code = Some(0);

        for (phase, name, cmd) in &parts.commands {
            let exec_out = exec_tart_shell_cancellable(
                &self.runner.config().tart_bin,
                vm_name,
                TART_GUEST_WORKSPACE_ROOT,
                cmd,
                cancel,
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

        let failure_artifacts = if !all_passed && !parts.artifacts_on_failure.is_empty() {
            collect_tart_failure_artifacts(
                &self.runner,
                vm_name,
                TART_GUEST_WORKSPACE_ROOT,
                parts.artifacts_on_failure,
                parts.max_artifact_bytes,
            )
            .await
        } else {
            Vec::new()
        };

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
    ///
    /// Note: `TartLinux` platforms (`P4D`) will be registered once `TartLinuxRunnerBackend` lands.
    pub fn from_host_config(
        host: &HostConfig,
        docker_bin: Option<PathBuf>,
        tart_bin: Option<PathBuf>,
        softnet_bin: Option<PathBuf>,
    ) -> Self {
        let mut reg = Self::new();
        for platform in host.effective_runner_platforms() {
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
                    // Provisioned in P4D (`TartLinuxRunnerBackend`).
                }
            }
        }
        reg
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
                Ok(caps) => descriptors.push(RunnerPlatformDescriptor {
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
                }),
                Err(_) => descriptors.push(RunnerPlatformDescriptor {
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
                }),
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

struct WorkloadParts<'a> {
    workspace_tar: Option<&'a [u8]>,
    caches: &'a [RunnerCache],
    env: &'a [(String, String)],
    commands: Vec<(&'static str, &'a str, &'a str)>,
    artifacts_on_failure: &'a [String],
    max_output_bytes: usize,
    max_artifact_bytes: usize,
}

fn decompose_workload(workload: &RunnerWorkload) -> WorkloadParts<'_> {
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
        },
        RunnerWorkload::InteractiveTurn(w) => WorkloadParts {
            workspace_tar: w.workspace_tar.as_deref(),
            caches: &w.caches,
            env: &w.env,
            commands: vec![("interactive_turn", w.turn_id.as_str(), w.command.as_str())],
            artifacts_on_failure: &[],
            max_output_bytes: w.max_output_bytes.max(1024),
            max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
        },
    }
}

fn verify_live_matches_admitted(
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

async fn run_cancellable<T, F>(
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

async fn exec_docker_shell_cancellable(
    docker_bin: &std::path::Path,
    container_name: &str,
    workdir: Option<&str>,
    script: &str,
    cancel: &CancellationToken,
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

    run_output_cancellable(cmd, cancel, "cancelled during Docker command execution").await
}

async fn exec_tart_shell_cancellable(
    tart_bin: &std::path::Path,
    vm_name: &str,
    workdir: &str,
    script: &str,
    cancel: &CancellationToken,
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

    run_output_cancellable(cmd, cancel, "cancelled during Tart VM command execution").await
}

async fn run_output_cancellable(
    mut cmd: TokioCommand,
    cancel: &CancellationToken,
    cancel_reason: &str,
) -> Result<crate::runner::ContainerExecOutput, RunnerError> {
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled {
            reason: cancel_reason.to_string(),
        });
    }
    let child = cmd.spawn()?;
    let output = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            return Err(RunnerError::Cancelled {
                reason: cancel_reason.to_string(),
            });
        }
        res = child.wait_with_output() => res?,
    };
    let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stderr.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&stderr);
    }
    Ok(crate::runner::ContainerExecOutput {
        exit_code: output.status.code(),
        combined_output: combined,
    })
}

fn compute_platform_revision(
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
    if let Ok(digests) = serde_json::from_str::<Vec<String>>(repo_digests_json.trim()) {
        for entry in digests {
            if let Some((_, digest)) = entry.split_once('@')
                && !digest.trim().is_empty()
            {
                return Some(digest.trim().to_string());
            }
        }
    }
    let id = id_part.trim();
    if id.is_empty() {
        None
    } else {
        Some(id.to_string())
    }
}

fn extract_tart_image_revision(tart_list_stdout: &str, base_image: &str) -> Option<String> {
    let trimmed = tart_list_stdout.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Support JSON array output (`tart list --format json`) if returned.
    if trimmed.starts_with('[')
        && let Ok(entries) = serde_json::from_str::<Vec<serde_json::Value>>(trimmed)
    {
        for entry in entries {
            let name = entry
                .get("Name")
                .or_else(|| entry.get("name"))
                .and_then(|v| v.as_str());
            if name == Some(base_image) {
                if let Some(digest) = entry
                    .get("Digest")
                    .or_else(|| entry.get("digest"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                {
                    return Some(digest.trim().to_string());
                }
                let fingerprint = format!("tart:{base_image}:{entry}");
                return Some(format!("sha256:{}", sha256_hex(fingerprint.as_bytes())));
            }
        }
        return None;
    }

    // Standard tabular `tart list` output:
    // Source  Name                    Disk  Size  State
    // local   tsf-macos-xcode-27.2    50    48    stopped
    for line in trimmed.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 2 {
            continue;
        }
        if cols[0].eq_ignore_ascii_case("source") && cols[1].eq_ignore_ascii_case("name") {
            continue;
        }
        let matches_name = cols[1] == base_image || cols[0] == base_image;
        if matches_name {
            if let Some(digest_col) = cols.iter().find(|c| c.starts_with("sha256:")) {
                return Some((*digest_col).to_string());
            }
            let normalized = cols.join("|");
            return Some(format!(
                "sha256:{}",
                sha256_hex(format!("tart:{normalized}").as_bytes())
            ));
        }
    }
    None
}

fn parse_tart_vm_names(tart_list_stdout: &str) -> Vec<String> {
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

fn parse_run_id_from_runner_name(name: &str) -> Option<RunId> {
    let suffix = name.strip_prefix("tsf-run-")?;
    suffix.parse::<RunId>().ok()
}

fn truncate_utf8_owned(s: &str, max_bytes: usize) -> String {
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

fn append_bounded_output(dst: &mut String, chunk: &str, max_bytes: usize) {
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

    let mut artifacts = Vec::new();
    for rel_path in list_out.combined_output.lines().map(str::trim) {
        if rel_path.is_empty() || rel_path.contains("..") {
            continue;
        }
        if !globs
            .iter()
            .any(|g| tsf_policy::mcp::glob_match(g, rel_path))
        {
            continue;
        }
        let guest_path = format!("{workspace_root}/{rel_path}");
        if let Ok(bytes) = runner
            .read_file_from_guest(container_name, &guest_path, max_artifact_bytes)
            .await
        {
            artifacts.push(CapturedArtifact {
                path: rel_path.to_string(),
                bytes,
            });
            if artifacts.len() >= MAX_FAILURE_ARTIFACT_FILES {
                break;
            }
        }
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

    let mut artifacts = Vec::new();
    for rel_path in list_out.combined_output.lines().map(str::trim) {
        if rel_path.is_empty() || rel_path.contains("..") {
            continue;
        }
        if !globs
            .iter()
            .any(|g| tsf_policy::mcp::glob_match(g, rel_path))
        {
            continue;
        }
        let guest_path = format!("{workspace_root}/{rel_path}");
        if let Ok(bytes) = runner
            .read_file_from_guest(vm_name, &guest_path, max_artifact_bytes)
            .await
        {
            artifacts.push(CapturedArtifact {
                path: rel_path.to_string(),
                bytes,
            });
            if artifacts.len() >= MAX_FAILURE_ARTIFACT_FILES {
                break;
            }
        }
    }
    artifacts
}
