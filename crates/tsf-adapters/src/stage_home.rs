//! `StageRunnerHome` — symlink-dereferencing operator asset staging, repeatable
//! `claude --plugin-dir` discovery, clean synthesized settings/MCP/hook configs,
//! Keychain `claude` OAuth + host-mutex-serialized `agy usage --json` quota preflight,
//! and immediate ephemeral credential wipe (Spec §1.4, §1.5, ADR-0006, ADR-0011).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::future::Future;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command as StdCommand, Stdio};
use std::sync::{Arc, Mutex, OnceLock};

use serde_json::json;
use thiserror::Error;
use tokio::process::Command as TokioCommand;
use tokio::sync::Mutex as AsyncMutex;
use tsf_policy::adversarial::{
    READ_ONLY_PLAYWRIGHT_MCP_TOOLS, READ_ONLY_SIMULATOR_MCP_TOOLS, Stage2UiRuntimeToolGrant,
};
use tsf_policy::config::RunnerPool;
use tsf_policy::harness::{CommandSpec, HarnessKind, QuotaPool, QuotaSnapshot};
use tsf_policy::id::RunId;
use tsf_policy::macos::mobilebuildmcp_telemetry_disabled_env;
use tsf_policy::skills::{
    LspPluginsConfig, ResolvedSkillPack, SkillBundle, SkillCliTarget, SkillFile,
    SkillManifestEntry, SkillOrigin, SkillResolutionProfile, SkillTier, is_valid_skill_id,
    validate_skill_rel_path,
};
use zeroize::Zeroizing;

use crate::git_mirror::BareMirrorStore;
use crate::harness::parse_agy_usage_json;
use crate::keychain::{KeychainError, SecretStore};
use crate::ledger::{LedgerError, QuotaSnapshotRow, RunsLedger};
use crate::mcp_broker::{GUEST_RELAY_BIN_PATH, GUEST_RELAY_SOCK_PATH};
use crate::skills_pack::{
    SkillPackError, SkillPackResolver, canonical_skill_files_sha256,
    project_skills_to_isolated_home, stage_allowlisted_lsp_plugins,
    stage_capability_safe_plugins_legacy,
};

/// Canonical Keychain account name storing the 1-year `claude setup-token` OAuth token.
pub const CLAUDE_OAUTH_KEYCHAIN_ACCOUNT: &str = "claude-code-oauth-token";

/// Default guest home directory inside disposable OrbStack Linux Runners.
pub const GUEST_RUNNER_HOME: &str = "/home/runner";

/// Guest `/run` directory holding synthesized `settings.json`, `mcp.json`, `system.md`, `hooks.ndjson`.
pub const GUEST_RUN_DIR: &str = "/run";

/// Guest path for `claude` synthesized settings (`--settings /run/settings.json`).
pub const GUEST_CLAUDE_SETTINGS_PATH: &str = "/run/settings.json";

/// Guest path for `claude` strict MCP config (`--strict-mcp-config --mcp-config /run/mcp.json`).
pub const GUEST_CLAUDE_MCP_PATH: &str = "/run/mcp.json";

/// Guest path for task system prompt (`--append-system-prompt-file /run/system.md`).
pub const GUEST_SYSTEM_PROMPT_PATH: &str = "/run/system.md";

/// Guest path for hook telemetry NDJSON (`/run/hooks.ndjson`).
pub const GUEST_HOOKS_NDJSON_PATH: &str = "/run/hooks.ndjson";

/// Guest path for `agy` diagnostic log (`--log-file /run/agy-cli.log`).
pub const GUEST_AGY_LOG_PATH: &str = "/run/agy-cli.log";

/// Excluded directory names when dereferencing host operator skills/rules/plugins.
const DEREF_EXCLUDED_NAMES: &[&str] = &[".git", "node_modules", ".DS_Store"];

/// Process-wide host mutex serializing `agy usage --json` OAuth preflight & refresh (Spec §1.4, ADR-0006).
static AGY_PREFLIGHT_MUTEX: OnceLock<AsyncMutex<()>> = OnceLock::new();

fn agy_preflight_mutex() -> &'static AsyncMutex<()> {
    AGY_PREFLIGHT_MUTEX.get_or_init(|| AsyncMutex::new(()))
}

#[derive(Debug, Error)]
pub enum StageHomeError {
    #[error("keychain secret read error: {0}")]
    Keychain(#[from] KeychainError),

    #[error("ledger error recording quota snapshot: {0}")]
    Ledger(#[from] LedgerError),

    #[error("missing factory agy credentials in '{0}' (run `tsf auth bootstrap --capture-agy`)")]
    MissingAgyCredentials(PathBuf),

    #[error("missing factory codex credentials in '{0}' (run `tsf auth bootstrap --login-codex`)")]
    MissingCodexCredentials(PathBuf),

    #[error("codex credential staging failed: {0}")]
    CodexAuthFailed(String),

    #[error("agy usage --json preflight failed: {0}")]
    AgyUsageFailed(String),

    #[error("tar archive creation failed: {0}")]
    TarFailed(String),

    #[error("skills pack projection failed: {0}")]
    SkillsPack(#[from] SkillPackError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Pluggable host `agy usage --json` runner seam (real `HostAgyUsageRunner` in production,
/// mockable in hermetic unit tests).
pub trait AgyUsageRunner: Send + Sync {
    fn run_usage_json<'a>(
        &'a self,
        auth_dir: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>>;
}

/// Production `AgyUsageRunner` executing `agy usage --json` against factory-owned
/// `<state_dir>/auth/agy-runner/` with `DBUS_SESSION_BUS_ADDRESS` unset.
#[derive(Debug, Clone)]
pub struct HostAgyUsageRunner {
    agy_bin: PathBuf,
}

impl Default for HostAgyUsageRunner {
    fn default() -> Self {
        Self {
            agy_bin: PathBuf::from("agy"),
        }
    }
}

impl HostAgyUsageRunner {
    pub fn new(agy_bin: impl Into<PathBuf>) -> Self {
        Self {
            agy_bin: agy_bin.into(),
        }
    }
}

impl AgyUsageRunner for HostAgyUsageRunner {
    fn run_usage_json<'a>(
        &'a self,
        auth_dir: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
        Box::pin(async move {
            let token_src = auth_dir.join("antigravity-oauth-token");
            let scope_src = auth_dir.join("credential-user-scope");
            if !token_src.is_file() || !scope_src.is_file() {
                return Err(format!(
                    "factory agy credentials missing in '{}'",
                    auth_dir.display()
                ));
            }

            // Stage temporary isolated HOME with copied `0600` factory auth files (NOT symlinks,
            // because Go's `os.Rename` atomically unlinks symlinks inside `tmp_home` on OAuth refresh!)
            // and `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=true` so macOS `Security.framework` NEVER prompts
            // for `$HOME/Library/Keychains/login.keychain-db` and refreshed tokens persist back to `auth_dir`.
            let orig_tok = Zeroizing::new(fs::read(&token_src).map_err(|e| e.to_string())?);
            let orig_scope = Zeroizing::new(fs::read(&scope_src).map_err(|e| e.to_string())?);

            let tmp_home = tempfile::TempDir::new().map_err(|e| e.to_string())?;
            let agy_cli_dir = tmp_home.path().join(".gemini").join("antigravity-cli");
            let agy_xdg_dir = tmp_home.path().join(".config").join("antigravity");
            let agy_macos_dir = tmp_home
                .path()
                .join("Library")
                .join("Application Support")
                .join("antigravity");
            fs::create_dir_all(&agy_cli_dir).map_err(|e| e.to_string())?;
            fs::create_dir_all(&agy_xdg_dir).map_err(|e| e.to_string())?;
            fs::create_dir_all(&agy_macos_dir).map_err(|e| e.to_string())?;

            let tmp_tok_path = agy_cli_dir.join("antigravity-oauth-token");
            write_file_mode(&tmp_tok_path, &orig_tok, 0o600).map_err(|e| e.to_string())?;
            write_file_mode(
                &agy_xdg_dir.join("credential-user-scope"),
                &orig_scope,
                0o600,
            )
            .map_err(|e| e.to_string())?;
            write_file_mode(
                &agy_macos_dir.join("credential-user-scope"),
                &orig_scope,
                0o600,
            )
            .map_err(|e| e.to_string())?;

            let out = TokioCommand::new(&self.agy_bin)
                .args(["usage", "--json"])
                .env("HOME", tmp_home.path())
                .env("XDG_CONFIG_HOME", tmp_home.path().join(".config"))
                .env("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "true")
                .env("AGY_CLI_DISABLE_AUTO_UPDATE", "true")
                .env_remove("DBUS_SESSION_BUS_ADDRESS")
                .stdin(Stdio::null())
                .output()
                .await
                .map_err(|e| format!("failed to spawn agy usage --json: {e}"))?;

            if !out.status.success() {
                return Err(format!(
                    "agy usage --json exited {:?}: {}",
                    out.status.code(),
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }

            if let Ok(refreshed_tok) = fs::read(&tmp_tok_path) {
                let refreshed_tok = Zeroizing::new(refreshed_tok);
                if !refreshed_tok.is_empty() && refreshed_tok.as_slice() != orig_tok.as_slice() {
                    let pid = std::process::id();
                    let tmp_persist = auth_dir.join(format!(".antigravity-oauth-token.tmp.{pid}"));
                    if write_file_mode(&tmp_persist, &refreshed_tok, 0o600).is_ok() {
                        let _ = fs::rename(&tmp_persist, &token_src);
                    }
                }
            }
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        })
    }
}

/// Acquire the host-wide `agy` preflight mutex, execute `agy usage --json` against
/// `<state_dir>/auth/agy-runner/`, parse quota pools, and immediately persist rows into
/// `runs-ledger.db` (`quota_snapshots`).
pub async fn preflight_agy_quota(
    state_dir: &Path,
    source_run_id: Option<RunId>,
    runner: &dyn AgyUsageRunner,
    ledger: &Arc<Mutex<RunsLedger>>,
    now_ms: u64,
) -> Result<BTreeMap<QuotaPool, QuotaSnapshot>, StageHomeError> {
    let _lock = agy_preflight_mutex().lock().await;
    let auth_dir = state_dir.join("auth").join("agy-runner");
    let raw_json = runner
        .run_usage_json(&auth_dir)
        .await
        .map_err(StageHomeError::AgyUsageFailed)?;

    let snapshots = parse_agy_usage_json(&raw_json, now_ms)
        .map_err(|e| StageHomeError::AgyUsageFailed(e.message))?;

    let mut by_pool = BTreeMap::new();
    let run_str = source_run_id.map(|r| r.to_string());
    {
        let guard = ledger.lock().expect("poisoned ledger lock");
        for (idx, snap) in snapshots.into_iter().enumerate() {
            if let Some(frac) = snap.remaining_fraction {
                let row = QuotaSnapshotRow {
                    snapshot_id: format!(
                        "qs-{}-{}-{}",
                        now_ms,
                        snap.pool.as_str().replace(':', "_"),
                        idx
                    ),
                    captured_at_ms: now_ms as i64,
                    pool: snap.pool.as_str().to_string(),
                    remaining_fraction: frac,
                    resets_at_ms: snap.resets_at_ms.map(|v| v as i64),
                    source_run_ulid: run_str.clone(),
                };
                guard.insert_quota_snapshot(&row)?;
            }
            by_pool.insert(snap.pool, snap);
        }
    }

    Ok(by_pool)
}

/// Request parameters for [`stage_runner_home`] and [`stage_runner_home_with_options`].
pub struct StageRunnerHomeRequest<'a> {
    pub run_id: RunId,
    pub harness: HarnessKind,
    pub host_home_dir: PathBuf,
    pub state_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub secret_store: Option<&'a dyn SecretStore>,
    pub system_prompt: String,
}

/// Phase 3 skill resolution, cold-review isolation, and `[runner.lsp_plugins]` staging options
/// (Spec §4.3–§4.5, ADR-0018).
#[derive(Debug, Clone)]
pub struct StageRunnerHomeOptions {
    pub profile: SkillResolutionProfile,
    /// Repository-local `.tsf/skills/` bundles read strictly from `base_sha` (ignored in `ColdBrake`).
    pub repo_base_skills: Vec<SkillBundle>,
    /// Explicit `[runner.lsp_plugins]` `lspServers`-only allowlist (empty by default; ignored in `ColdBrake`).
    pub lsp_plugins: LspPluginsConfig,
    /// Authoritative `base_sha`-pinned repo instructions staged into `$CODEX_HOME/AGENTS.override.md`
    /// during cold Brakes instead of ambient host rules.
    pub base_instructions_md: Option<String>,
    /// Whether to mirror host `~/.claude/rules` / `~/.gemini/config/rules` (always forced `false` in `ColdBrake`).
    pub mirror_host_rules: bool,
}

impl Default for StageRunnerHomeOptions {
    fn default() -> Self {
        Self {
            profile: SkillResolutionProfile::AutonomousRun,
            repo_base_skills: Vec::new(),
            lsp_plugins: LspPluginsConfig::default(),
            base_instructions_md: None,
            mirror_host_rules: false,
        }
    }
}

impl StageRunnerHomeOptions {
    /// Build strict embedded-only options for cold Brakes (`AutomatedReview`, `AdversarialVerify`,
    /// `JudgementCallArbiter`) with zero host overrides, zero repo overrides, zero host rules,
    /// and zero host plugins (Spec §4.3–§4.4).
    pub fn cold_brake(base_instructions_md: Option<String>) -> Self {
        Self {
            profile: SkillResolutionProfile::ColdBrake,
            repo_base_skills: Vec::new(),
            lsp_plugins: LspPluginsConfig::default(),
            base_instructions_md,
            mirror_host_rules: false,
        }
    }
}

/// Ephemeral staged home & credentials under `<cache_dir>/active-runs/<ulid>/home/`.
///
/// Automatically wipes its staging directory on `Drop` (or explicit [`StagedRunnerHome::wipe`])
/// so staged credentials never linger on disk after Run exit or failure.
pub struct StagedRunnerHome {
    staging_root: PathBuf,
    home_dir: PathBuf,
    claude_plugin_dirs: Vec<String>,
    rejected_plugins: Vec<String>,
    resolved_skills: ResolvedSkillPack,
    claude_oauth_token: Option<Zeroizing<String>>,
    system_prompt: String,
    wiped: bool,
}

impl StagedRunnerHome {
    pub fn staging_root(&self) -> &Path {
        &self.staging_root
    }

    pub fn home_dir(&self) -> &Path {
        &self.home_dir
    }

    /// Resolved embedded/layered skill pack projected into this staged isolated home.
    pub fn resolved_skills(&self) -> &ResolvedSkillPack {
        &self.resolved_skills
    }

    /// Diagnostics for any host plugins rejected by `[runner.lsp_plugins]` capability checks.
    pub fn rejected_plugins(&self) -> &[String] {
        &self.rejected_plugins
    }

    /// Guest plugin directories (`/home/runner/.claude/plugins/cache/...`) to pass via
    /// repeatable `claude --plugin-dir` flags (Spike #16).
    pub fn claude_plugin_dirs(&self) -> &[String] {
        &self.claude_plugin_dirs
    }

    /// Guest plugin directories remapped to an explicit `guest_home` (e.g. `"/Users/admin"` on `TartRunner`).
    pub fn claude_plugin_dirs_for_home(&self, guest_home: &str) -> Vec<String> {
        let trimmed_home = guest_home.trim_end_matches('/');
        if trimmed_home == GUEST_RUNNER_HOME {
            return self.claude_plugin_dirs.clone();
        }
        let prefix = format!("{GUEST_RUNNER_HOME}/");
        self.claude_plugin_dirs
            .iter()
            .map(|p| match p.strip_prefix(&prefix) {
                Some(rest) => format!("{trimmed_home}/{rest}"),
                None => p.clone(),
            })
            .collect()
    }

    /// Keychain-backed `CLAUDE_CODE_OAUTH_TOKEN` held strictly in zeroized memory.
    pub fn claude_oauth_token(&self) -> Option<&Zeroizing<String>> {
        self.claude_oauth_token.as_ref()
    }

    pub fn system_prompt(&self) -> &str {
        &self.system_prompt
    }

    /// Package the staged `home/` directory into a POSIX tar byte stream ready to be piped
    /// directly into `/home/runner` via `docker exec -i` (never VirtioFS, never `docker cp`).
    pub fn create_home_tar_bytes(&self) -> Result<Vec<u8>, StageHomeError> {
        let mut cmd = StdCommand::new("tar");
        cmd.env("COPYFILE_DISABLE", "1");
        if cfg!(target_os = "macos") {
            cmd.args(["--no-xattrs", "--no-mac-metadata"]);
        }
        cmd.args(["-cf", "-", "-C"])
            .arg(&self.home_dir)
            .arg(".")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let out = cmd.output()?;
        if !out.status.success() {
            return Err(StageHomeError::TarFailed(
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ));
        }
        Ok(out.stdout)
    }

    /// Immediately shred/remove the staged home directory under `active-runs/<ulid>/`.
    pub fn wipe(&mut self) -> Result<(), std::io::Error> {
        if !self.wiped {
            self.wiped = true;
            if self.staging_root.exists() {
                fs::remove_dir_all(&self.staging_root)?;
            }
        }
        Ok(())
    }
}

impl Drop for StagedRunnerHome {
    fn drop(&mut self) {
        let _ = self.wipe();
    }
}

/// Stage an isolated Runner home from the compile-time embedded Engineering Skills Pack
/// (`SkillResolutionProfile::AutonomousRun`) and subscription CLI credentials under
/// `<cache_dir>/active-runs/<ulid>/staged-home/` (`0700`).
///
/// Retires implicit wholesale copying of `~/.gemini/config/skills`, `~/.claude/skills`,
/// `~/.agents/skills`, and capability-bearing `~/.claude/plugins/cache` plugins (ADR-0018).
pub fn stage_runner_home(
    req: &StageRunnerHomeRequest<'_>,
) -> Result<StagedRunnerHome, StageHomeError> {
    stage_runner_home_inner(
        req,
        &StageRunnerHomeOptions {
            profile: SkillResolutionProfile::AutonomousRun,
            repo_base_skills: Vec::new(),
            lsp_plugins: LspPluginsConfig::default(),
            base_instructions_md: None,
            mirror_host_rules: true,
        },
        true,
    )
}

/// Stage an isolated Runner home with explicit Phase 3 [`StageRunnerHomeOptions`]
/// (`SkillResolutionProfile`, base-pinned repo skills, `[runner.lsp_plugins]` allowlist,
/// and embedded-only cold-Brake isolation — Spec §4.3–§4.5, ADR-0018).
pub fn stage_runner_home_with_options(
    req: &StageRunnerHomeRequest<'_>,
    opts: &StageRunnerHomeOptions,
) -> Result<StagedRunnerHome, StageHomeError> {
    stage_runner_home_inner(req, opts, false)
}

fn stage_runner_home_inner(
    req: &StageRunnerHomeRequest<'_>,
    opts: &StageRunnerHomeOptions,
    legacy_plugin_compat: bool,
) -> Result<StagedRunnerHome, StageHomeError> {
    let staging_root = req
        .cache_dir
        .join("active-runs")
        .join(req.run_id.to_string())
        .join("staged-home");
    if staging_root.exists() {
        fs::remove_dir_all(&staging_root)?;
    }
    let home_dir = staging_root.join("home");
    fs::create_dir_all(&home_dir)?;
    let _ = fs::set_permissions(&staging_root, fs::Permissions::from_mode(0o700));
    let _ = fs::set_permissions(&home_dir, fs::Permissions::from_mode(0o700));

    let resolver = SkillPackResolver::new(&req.state_dir);
    let resolved_skills = resolver.resolve(opts.profile, &opts.repo_base_skills);
    let is_cold = opts.profile.is_embedded_only();
    let allow_host_rules = !is_cold && opts.mirror_host_rules;

    let mut claude_plugin_dirs = Vec::new();
    let mut rejected_plugins = Vec::new();
    let mut claude_oauth_token: Option<Zeroizing<String>> = None;

    match req.harness {
        HarnessKind::Claude => {
            let host_claude = req.host_home_dir.join(".claude");
            let staged_claude = home_dir.join(".claude");
            fs::create_dir_all(&staged_claude)?;

            // Project skills strictly from the resolved Engineering Skills Pack (ZERO host ~/.claude/skills scraping!).
            project_skills_to_isolated_home(&resolved_skills, SkillCliTarget::Claude, &home_dir)?;

            // Stage ONLY manifest-verified `lspServers`-only plugins (zero plugins in ColdBrake!).
            if !is_cold {
                let host_plugin_cache = host_claude.join("plugins").join("cache");
                let staged_plugin_cache = staged_claude.join("plugins").join("cache");
                let (dirs, rej) = if legacy_plugin_compat {
                    stage_capability_safe_plugins_legacy(
                        &host_plugin_cache,
                        &staged_plugin_cache,
                        GUEST_RUNNER_HOME,
                    )?
                } else {
                    stage_allowlisted_lsp_plugins(
                        &host_plugin_cache,
                        &staged_plugin_cache,
                        GUEST_RUNNER_HOME,
                        &opts.lsp_plugins,
                    )?
                };
                claude_plugin_dirs = dirs;
                rejected_plugins = rej;
            }

            // Synthesize onboarding completion flag so headless `claude -p` never stalls on prompts.
            write_file_mode(
                &home_dir.join(".claude.json"),
                br#"{"hasCompletedOnboarding":true}"#,
                0o600,
            )?;

            // Read Keychain-backed `claude` OAuth token strictly into Zeroizing memory.
            if let Some(store) = req.secret_store {
                let raw = store.read_secret(CLAUDE_OAUTH_KEYCHAIN_ACCOUNT)?;
                let trimmed = String::from_utf8_lossy(&raw).trim().to_string();
                if !trimmed.is_empty() {
                    claude_oauth_token = Some(Zeroizing::new(trimmed));
                }
            }
        }

        HarnessKind::Agy => {
            let staged_gemini_cfg = home_dir.join(".gemini").join("config");
            fs::create_dir_all(&staged_gemini_cfg)?;

            // Project skills strictly from the resolved Engineering Skills Pack (ZERO host ~/.gemini/config/skills scraping!).
            project_skills_to_isolated_home(&resolved_skills, SkillCliTarget::Agy, &home_dir)?;

            // Only mirror host rules when explicitly requested in non-cold compatibility mode;
            // cold Brakes NEVER inherit ambient host rules.
            if allow_host_rules {
                let staged_rules = staged_gemini_cfg.join("rules");
                let host_claude_rules = req.host_home_dir.join(".claude").join("rules");
                if host_claude_rules.exists() {
                    deref_copy_dir(&host_claude_rules, &staged_rules)?;
                }
                let host_gemini_rules = req
                    .host_home_dir
                    .join(".gemini")
                    .join("config")
                    .join("rules");
                if host_gemini_rules.exists() {
                    deref_copy_dir(&host_gemini_rules, &staged_rules)?;
                }
            }

            // Write empty global mcp_config.json so host MCP servers never leak into Runners.
            write_file_mode(
                &staged_gemini_cfg.join("mcp_config.json"),
                br#"{"mcpServers":{}}"#,
                0o600,
            )?;

            // Stage factory-owned agy OAuth credentials (`0600`).
            let auth_src = req.state_dir.join("auth").join("agy-runner");
            let tok_src = auth_src.join("antigravity-oauth-token");
            let scope_src = auth_src.join("credential-user-scope");
            if !tok_src.is_file() || !scope_src.is_file() {
                let _ = fs::remove_dir_all(&staging_root);
                return Err(StageHomeError::MissingAgyCredentials(auth_src));
            }
            let tok_bytes = Zeroizing::new(fs::read(&tok_src)?);
            let scope_bytes = Zeroizing::new(fs::read(&scope_src)?);

            let agy_cli_dir = home_dir.join(".gemini").join("antigravity-cli");
            let agy_cfg_dir = home_dir.join(".config").join("antigravity");
            let agy_macos_cfg_dir = home_dir
                .join("Library")
                .join("Application Support")
                .join("antigravity");
            fs::create_dir_all(&agy_cli_dir)?;
            fs::create_dir_all(&agy_cfg_dir)?;
            fs::create_dir_all(&agy_macos_cfg_dir)?;
            let _ = fs::set_permissions(&agy_cli_dir, fs::Permissions::from_mode(0o700));
            let _ = fs::set_permissions(&agy_cfg_dir, fs::Permissions::from_mode(0o700));
            let _ = fs::set_permissions(&agy_macos_cfg_dir, fs::Permissions::from_mode(0o700));

            write_file_mode(
                &agy_cli_dir.join("antigravity-oauth-token"),
                &tok_bytes,
                0o600,
            )?;
            write_file_mode(
                &agy_cfg_dir.join("credential-user-scope"),
                &scope_bytes,
                0o600,
            )?;
            write_file_mode(
                &agy_macos_cfg_dir.join("credential-user-scope"),
                &scope_bytes,
                0o600,
            )?;
        }

        HarnessKind::Codex => {
            // Project skills strictly from the resolved Engineering Skills Pack into
            // `$ISOLATED_HOME/.agents/skills/<id>/` (explicitly `$HOME`, NOT `$CODEX_HOME`, Spec §4.3).
            project_skills_to_isolated_home(&resolved_skills, SkillCliTarget::Codex, &home_dir)?;

            let staged_codex = home_dir.join(".codex");
            fs::create_dir_all(&staged_codex)?;
            let _ = fs::set_permissions(&staged_codex, fs::Permissions::from_mode(0o700));

            // In ColdBrake, stage ONLY `base_sha`-pinned authoritative repo instructions into
            // `$CODEX_HOME/AGENTS.override.md` (NEVER ambient host rules, Spec §4.4).
            if is_cold {
                if let Some(base_md) = opts.base_instructions_md.as_deref()
                    && !base_md.trim().is_empty()
                {
                    write_file_mode(
                        &staged_codex.join("AGENTS.override.md"),
                        base_md.as_bytes(),
                        0o600,
                    )?;
                }
            } else if allow_host_rules {
                let combined_rules = collect_host_rules_markdown(&req.host_home_dir);
                if !combined_rules.trim().is_empty() {
                    write_file_mode(
                        &staged_codex.join("AGENTS.override.md"),
                        combined_rules.as_bytes(),
                        0o600,
                    )?;
                }
            }

            // Stage refreshless `auth_mode: "chatgptAuthTokens"` (`"refresh_token": ""`) so
            // the factory OAuth refresh_token NEVER enters disposable Runners (`#93`).
            let refreshless_json =
                crate::codex_auth::synthesize_refreshless_codex_auth_json(&req.state_dir)
                    .map_err(|err| match err {
                        crate::codex_auth::CodexAuthError::MissingCredentials(p) => {
                            let _ = fs::remove_dir_all(&staging_root);
                            StageHomeError::MissingCodexCredentials(p)
                        }
                        other => {
                            let _ = fs::remove_dir_all(&staging_root);
                            StageHomeError::CodexAuthFailed(other.to_string())
                        }
                    })?;
            write_file_mode(
                &staged_codex.join("auth.json"),
                refreshless_json.as_bytes(),
                0o600,
            )?;
        }
    }

    Ok(StagedRunnerHome {
        staging_root,
        home_dir,
        claude_plugin_dirs,
        rejected_plugins,
        resolved_skills,
        claude_oauth_token,
        system_prompt: req.system_prompt.clone(),
        wiped: false,
    })
}

/// Build clean synthesized `/run/settings.json` for headless `claude -p` (empty commit/PR
/// attribution + `PreToolUse`/`PostToolUse`/`StopFailure` logging to `/run/hooks.ndjson` +
/// `T - 3m` `TSF_RUN_DEADLINE_EPOCH` wrap-up reminder, Spec §1.5 / ADR-0006).
pub fn build_claude_settings_json() -> String {
    build_claude_settings_json_for_hooks_path(GUEST_HOOKS_NDJSON_PATH)
}

/// Build clean synthesized `settings.json` for headless `claude -p` writing hook telemetry
/// to `hooks_path` (e.g. `/run/hooks.ndjson` on Linux or `/Users/admin/.tsf-run/hooks.ndjson` on macOS Tart).
pub fn build_claude_settings_json_for_hooks_path(hooks_path: &str) -> String {
    let pre_tool_cmd = format!(
        r#"bash -c 'payload=$(cat); printf "%s\n" "$payload" >> {hooks}; if [ -n "${{TSF_RUN_DEADLINE_EPOCH:-}}" ]; then now=$(date +%s); rem=$((TSF_RUN_DEADLINE_EPOCH - now)); if [ "$rem" -le 180 ]; then printf "{{\"systemMessage\":\"DEADLINE WARNING: %ss remaining. Immediately wrap up any pending work cleanly and call submit_proposal now.\"}}\n" "$rem"; fi; fi'"#,
        hooks = hooks_path
    );
    let structured_output_guard_cmd = format!(
        r#"bash -c 'cat >/dev/null; if [ "${{TSF_REQUIRE_SUBMIT_PROPOSAL:-0}}" != "1" ]; then exit 0; fi; if [ -n "${{TSF_RUN_DEADLINE_EPOCH:-}}" ]; then now=$(date +%s); rem=$((TSF_RUN_DEADLINE_EPOCH - now)); if [ "$rem" -le 45 ]; then exit 0; fi; fi; if [ -f "{hooks}" ] && grep -Fq "\"mcp__tsf__submit_proposal\"" "{hooks}" 2>/dev/null; then exit 0; fi; dirty=$(git status --porcelain --untracked-files=all -- . ":!.agents/mcp_config.json" ":!.agents/hooks.json" 2>/dev/null | head -n 5 | tr "\n" ";" | tr -d "\"\015\134" | sed "s/;*$//"); extra=""; if [ -n "$dirty" ]; then extra=" Uncommitted files detected (commit cleanly before calling submit_proposal): $dirty"; fi; printf "{{\"hookSpecificOutput\":{{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":\"Call mcp__tsf__submit_proposal first so the factory validates your git commits and VerificationContract live in-turn before finalizing.%s\"}}}}\n" "$extra"'"#,
        hooks = hooks_path
    );
    let post_tool_cmd = format!(
        r#"bash -c 'cat >> {hooks}; printf "\n" >> {hooks}'"#,
        hooks = hooks_path
    );
    let stop_failure_cmd = format!(
        r#"bash -c 'cat >> {hooks}; printf "\n" >> {hooks}'"#,
        hooks = hooks_path
    );

    serde_json::to_string_pretty(&json!({
        "attribution": {
            "commit": "",
            "pr": ""
        },
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "*",
                    "hooks": [
                        { "type": "command", "command": pre_tool_cmd }
                    ]
                },
                {
                    "matcher": "StructuredOutput",
                    "hooks": [
                        { "type": "command", "command": structured_output_guard_cmd }
                    ]
                }
            ],
            "PostToolUse": [
                {
                    "matcher": "*",
                    "hooks": [
                        { "type": "command", "command": post_tool_cmd }
                    ]
                }
            ],
            "StopFailure": [
                {
                    "matcher": "*",
                    "hooks": [
                        { "type": "command", "command": stop_failure_cmd }
                    ]
                }
            ]
        }
    }))
    .expect("claude settings JSON serialization cannot fail")
}

fn mobilebuildmcp_env_json() -> serde_json::Value {
    let mut map = serde_json::Map::new();
    for (k, v) in mobilebuildmcp_telemetry_disabled_env() {
        map.insert(k.to_string(), serde_json::Value::String(v.to_string()));
    }
    serde_json::Value::Object(map)
}

/// Build `/run/mcp.json` for `claude --strict-mcp-config --mcp-config /run/mcp.json`
/// with `"alwaysLoad": true` on `tsf` (Spec §1.5, ADR-0011).
pub fn build_claude_mcp_json() -> String {
    build_claude_mcp_json_for_pool(RunnerPool::LinuxStandard)
}

/// Build `mcp.json` for `claude` tailored to `pool` (adding Sentry-disabled `MobileBuildMCP`
/// on `RunnerPool::MacosXcode`, `#34` AC 1).
pub fn build_claude_mcp_json_for_pool(pool: RunnerPool) -> String {
    let mut servers = serde_json::Map::new();
    servers.insert(
        "tsf".into(),
        json!({
            "type": "stdio",
            "command": GUEST_RELAY_BIN_PATH,
            "args": ["connect", GUEST_RELAY_SOCK_PATH],
            "alwaysLoad": true
        }),
    );
    if pool == RunnerPool::MacosXcode {
        servers.insert(
            "mobilebuildmcp".into(),
            json!({
                "type": "stdio",
                "command": "mobilebuildmcp",
                "args": ["mcp"],
                "env": mobilebuildmcp_env_json()
            }),
        );
    }
    serde_json::to_string_pretty(&json!({ "mcpServers": servers }))
        .expect("claude mcp JSON serialization cannot fail")
}

/// Build `<workspace>/<repo>/.agents/mcp_config.json` for `agy` with `"eager": true`
/// and `"background": "off"` on all 5 Host-Brokered MCP tools (Spec §1.5, ADR-0011).
pub fn build_agy_workspace_mcp_json() -> String {
    build_agy_workspace_mcp_json_for_pool(RunnerPool::LinuxStandard)
}

/// Build `<workspace>/<repo>/.agents/mcp_config.json` for `agy` tailored to `pool`
/// (adding Sentry-disabled `MobileBuildMCP` on `RunnerPool::MacosXcode`, `#34` AC 1).
pub fn build_agy_workspace_mcp_json_for_pool(pool: RunnerPool) -> String {
    let mut servers = serde_json::Map::new();
    servers.insert(
        "tsf".into(),
        json!({
            "command": GUEST_RELAY_BIN_PATH,
            "args": ["connect", GUEST_RELAY_SOCK_PATH],
            "tools": {
                "get_context": { "eager": true, "background": "off" },
                "get_check_log": { "eager": true, "background": "off" },
                "record_discovery": { "eager": true, "background": "off" },
                "stage_artifact": { "eager": true, "background": "off" },
                "submit_proposal": { "eager": true, "background": "off" }
            }
        }),
    );
    if pool == RunnerPool::MacosXcode {
        servers.insert(
            "mobilebuildmcp".into(),
            json!({
                "command": "mobilebuildmcp",
                "args": ["mcp"],
                "env": mobilebuildmcp_env_json()
            }),
        );
    }
    serde_json::to_string_pretty(&json!({ "mcpServers": servers }))
        .expect("agy mcp_config JSON serialization cannot fail")
}

fn mobilebuildmcp_read_only_env_json() -> serde_json::Value {
    let mut map = serde_json::Map::new();
    for (k, v) in mobilebuildmcp_telemetry_disabled_env() {
        map.insert(k.to_string(), serde_json::Value::String(v.to_string()));
    }
    map.insert(
        "MOBILEBUILDMCP_READ_ONLY".to_string(),
        serde_json::Value::String("1".to_string()),
    );
    serde_json::Value::Object(map)
}

/// Build `/run/mcp.json` for Stage-2 cold `AdversarialVerify` (`claude --strict-mcp-config`),
/// omitting UI runtime MCP servers on non-UI diffs and restricting UI-touching diffs strictly to
/// [`READ_ONLY_SIMULATOR_MCP_TOOLS`] or [`READ_ONLY_PLAYWRIGHT_MCP_TOOLS`] (`#52` AC 1).
///
/// Notice `playwright_mcp_installed` guards the `"playwright"` stdio entry so headless `claude -p`
/// never triggers `mcp_server_errors` (`ContractParseFailed`) when `playwright-mcp` is absent from `$PATH`.
pub fn build_claude_mcp_json_for_stage2(
    pool: RunnerPool,
    ui_grant: Stage2UiRuntimeToolGrant,
    playwright_mcp_installed: bool,
) -> String {
    let mut servers = serde_json::Map::new();
    servers.insert(
        "tsf".into(),
        json!({
            "type": "stdio",
            "command": GUEST_RELAY_BIN_PATH,
            "args": ["connect", GUEST_RELAY_SOCK_PATH],
            "alwaysLoad": true
        }),
    );
    match ui_grant {
        Stage2UiRuntimeToolGrant::SimulatorReadOnly if pool == RunnerPool::MacosXcode => {
            servers.insert(
                "mobilebuildmcp".into(),
                json!({
                    "type": "stdio",
                    "command": "mobilebuildmcp",
                    "args": ["mcp"],
                    "env": mobilebuildmcp_read_only_env_json(),
                    "allowedTools": READ_ONLY_SIMULATOR_MCP_TOOLS,
                }),
            );
        }
        Stage2UiRuntimeToolGrant::PlaywrightReadOnly if playwright_mcp_installed => {
            servers.insert(
                "playwright".into(),
                json!({
                    "type": "stdio",
                    "command": "playwright-mcp",
                    "args": ["--headless", "--isolated"],
                    "allowedTools": READ_ONLY_PLAYWRIGHT_MCP_TOOLS,
                }),
            );
        }
        _ => {}
    }
    serde_json::to_string_pretty(&json!({ "mcpServers": servers }))
        .expect("claude stage2 mcp JSON serialization cannot fail")
}

/// Build `<workspace>/<repo>/.agents/mcp_config.json` for Stage-2 cold `AdversarialVerify` (`agy`),
/// restricting UI-touching diffs strictly to read-only Simulator or headless Playwright tools (`#52` AC 1).
pub fn build_agy_workspace_mcp_json_for_stage2(
    pool: RunnerPool,
    ui_grant: Stage2UiRuntimeToolGrant,
    playwright_mcp_installed: bool,
) -> String {
    let mut servers = serde_json::Map::new();
    servers.insert(
        "tsf".into(),
        json!({
            "command": GUEST_RELAY_BIN_PATH,
            "args": ["connect", GUEST_RELAY_SOCK_PATH],
            "tools": {
                "get_context": { "eager": true, "background": "off" },
                "get_check_log": { "eager": true, "background": "off" },
                "record_discovery": { "eager": true, "background": "off" },
                "stage_artifact": { "eager": true, "background": "off" },
                "submit_proposal": { "eager": true, "background": "off" }
            }
        }),
    );
    match ui_grant {
        Stage2UiRuntimeToolGrant::SimulatorReadOnly if pool == RunnerPool::MacosXcode => {
            let mut tool_cfg = serde_json::Map::new();
            for tool in READ_ONLY_SIMULATOR_MCP_TOOLS {
                tool_cfg.insert(
                    (*tool).to_string(),
                    json!({ "eager": true, "background": "off" }),
                );
            }
            servers.insert(
                "mobilebuildmcp".into(),
                json!({
                    "command": "mobilebuildmcp",
                    "args": ["mcp"],
                    "env": mobilebuildmcp_read_only_env_json(),
                    "allowedTools": READ_ONLY_SIMULATOR_MCP_TOOLS,
                    "tools": serde_json::Value::Object(tool_cfg),
                }),
            );
        }
        Stage2UiRuntimeToolGrant::PlaywrightReadOnly if playwright_mcp_installed => {
            let mut tool_cfg = serde_json::Map::new();
            for tool in READ_ONLY_PLAYWRIGHT_MCP_TOOLS {
                tool_cfg.insert(
                    (*tool).to_string(),
                    json!({ "eager": true, "background": "off" }),
                );
            }
            servers.insert(
                "playwright".into(),
                json!({
                    "command": "playwright-mcp",
                    "args": ["--headless", "--isolated"],
                    "allowedTools": READ_ONLY_PLAYWRIGHT_MCP_TOOLS,
                    "tools": serde_json::Value::Object(tool_cfg),
                }),
            );
        }
        _ => {}
    }
    serde_json::to_string_pretty(&json!({ "mcpServers": servers }))
        .expect("agy stage2 mcp_config JSON serialization cannot fail")
}

/// Build `<workspace>/<repo>/.agents/hooks.json` for `agy` implementing:
/// - `SessionStart`: injects the task system prompt via `injectSteps[].systemMessage.systemMessage` + logs to `/run/hooks.ndjson`.
/// - `PreInvocation`: enforces `T - 3m` wrap-up reminder and `T - 30s` `{"injectSteps":[{"errorMessage":{"userMessage":"..."}}],"terminationBehavior":"terminate"}` yield.
/// - `Stop`: logs terminal hook payload to `/run/hooks.ndjson` and returns `{}`.
///
/// Uses `agy`'s flat handler list format for non-tool events (`SessionStart`, `PreInvocation`, `Stop`)
/// and strict camelCase protojson outputs per `agy-customizations/docs/hooks.md`.
pub fn build_agy_workspace_hooks_json(system_prompt: &str) -> String {
    build_agy_workspace_hooks_json_for_hooks_path(system_prompt, GUEST_HOOKS_NDJSON_PATH)
}

/// Build `<workspace>/<repo>/.agents/hooks.json` for `agy` writing hook telemetry to `hooks_path`.
pub fn build_agy_workspace_hooks_json_for_hooks_path(
    system_prompt: &str,
    hooks_path: &str,
) -> String {
    let encoded_prompt = serde_json::to_string(&json!({
        "injectSteps": [
            {
                "systemMessage": {
                    "systemMessage": system_prompt
                }
            }
        ]
    }))
    .expect("system prompt JSON");
    let escaped_prompt = encoded_prompt.replace('\'', "'\\''");

    let session_start_cmd = format!(
        r#"bash -c 'payload=$(cat); if [ -z "$payload" ]; then payload="{{}}"; fi; printf "{{\"event\":\"SessionStart\",\"payload\":%s}}\n" "$payload" >> {hooks}; printf "%s\n" '\''{msg}'\'''"#,
        hooks = hooks_path,
        msg = escaped_prompt,
    );

    let pre_invocation_cmd = format!(
        r#"bash -c 'payload=$(cat); if [ -z "$payload" ]; then payload="{{}}"; fi; printf "{{\"event\":\"PreInvocation\",\"payload\":%s}}\n" "$payload" >> {hooks}; if [ -n "${{TSF_RUN_DEADLINE_EPOCH:-}}" ]; then now=$(date +%s); rem=$((TSF_RUN_DEADLINE_EPOCH - now)); if [ "$rem" -le 30 ]; then printf "{{\"injectSteps\":[{{\"errorMessage\":{{\"userMessage\":\"Run deadline reached (T-30s); terminating cleanly.\"}}}}],\"terminationBehavior\":\"terminate\"}}\n"; exit 0; elif [ "$rem" -le 180 ]; then printf "{{\"injectSteps\":[{{\"systemMessage\":{{\"systemMessage\":\"DEADLINE WARNING: %ss remaining. Immediately wrap up any pending work cleanly and call submit_proposal now.\"}}}}]}}\n" "$rem"; exit 0; fi; fi; printf "{{}}\n"'"#,
        hooks = hooks_path,
    );

    let stop_cmd = format!(
        r#"bash -c 'payload=$(cat); if [ -z "$payload" ]; then payload="{{}}"; fi; printf "{{\"event\":\"Stop\",\"payload\":%s}}\n" "$payload" >> {hooks}; printf "{{}}\n"'"#,
        hooks = hooks_path,
    );

    serde_json::to_string_pretty(&json!({
        "hooks": {
            "SessionStart": [
                { "type": "command", "command": session_start_cmd }
            ],
            "PreInvocation": [
                { "type": "command", "command": pre_invocation_cmd }
            ],
            "Stop": [
                { "type": "command", "command": stop_cmd }
            ]
        }
    }))
    .expect("agy hooks JSON serialization cannot fail")
}

/// Build synthesized `$CODEX_HOME/config.toml` verified against `codex exec --strict-config`
/// (`#92`, `#93`, `#94`).
///
/// Uses `developer_instructions` (NEVER `model_instructions_file`) so Codex keeps its built-in
/// `gpt-6.3-astra` system prompt, disables all telemetry/analytics/updates/plugins/apps/memories/
/// web_search, and wires `[mcp_servers.tsf]` with `required = true` and
/// `default_tools_approval_mode = "approve"`.
pub fn build_codex_config_toml(
    model: &str,
    effort: tsf_policy::harness::ReasoningEffort,
    developer_instructions: &str,
    pool: RunnerPool,
    stage2_ui: Option<(Stage2UiRuntimeToolGrant, bool)>,
) -> String {
    build_codex_config_toml_for_profile(
        model,
        effort,
        developer_instructions,
        pool,
        stage2_ui,
        false,
    )
}

/// Build synthesized `$CODEX_HOME/config.toml` with optional cold-Brake discovery lock
/// (`project_root_markers = []` and `[skills.bundled] enabled = false`, Spec §4.4, ADR-0018).
pub fn build_codex_config_toml_for_profile(
    model: &str,
    effort: tsf_policy::harness::ReasoningEffort,
    developer_instructions: &str,
    pool: RunnerPool,
    stage2_ui: Option<(Stage2UiRuntimeToolGrant, bool)>,
    cold_brake: bool,
) -> String {
    fn toml_quote(s: &str) -> String {
        serde_json::to_string(s).expect("TOML basic string escaping")
    }
    fn toml_str_array(items: &[&str]) -> String {
        let joined = items
            .iter()
            .map(|s| toml_quote(s))
            .collect::<Vec<_>>()
            .join(", ");
        format!("[{joined}]")
    }

    let mut out = String::new();
    out.push_str(&format!("model = {}\n", toml_quote(model)));
    out.push_str(&format!(
        "model_reasoning_effort = {}\n",
        toml_quote(effort.as_str())
    ));
    out.push_str("cli_auth_credentials_store = \"file\"\n");
    out.push_str("approval_policy = \"never\"\n");
    out.push_str("check_for_update_on_startup = false\n");
    out.push_str("suppress_unstable_features_warning = true\n");
    out.push_str("web_search = \"disabled\"\n");
    if cold_brake {
        out.push_str("project_root_markers = []\n");
    }
    if !developer_instructions.trim().is_empty() {
        out.push_str(&format!(
            "developer_instructions = {}\n",
            toml_quote(developer_instructions)
        ));
    }
    if cold_brake {
        out.push_str(
            r#"
[skills.bundled]
enabled = false
"#,
        );
    }
    out.push_str(
        r#"
[analytics]
enabled = false

[feedback]
enabled = false

[history]
persistence = "none"

[otel]
exporter = "none"
metrics_exporter = "none"
trace_exporter = "none"
log_user_prompt = false

[features]
hooks = true
plugins = false
apps = false
memories = false
daemon_auto_start = false
in_app_updates = false
statsig_gates = false
"#,
    );

    out.push_str(&format!(
        r#"
[mcp_servers.tsf]
command = {cmd}
args = ["connect", {sock}]
enabled = true
required = true
startup_timeout_sec = 15
tool_timeout_sec = 120
default_tools_approval_mode = "approve"
"#,
        cmd = toml_quote(GUEST_RELAY_BIN_PATH),
        sock = toml_quote(GUEST_RELAY_SOCK_PATH),
    ));

    match stage2_ui {
        Some((Stage2UiRuntimeToolGrant::SimulatorReadOnly, _))
            if pool == RunnerPool::MacosXcode =>
        {
            out.push_str(&format!(
                r#"
[mcp_servers.mobilebuildmcp]
command = "mobilebuildmcp"
args = ["mcp"]
enabled = true
startup_timeout_sec = 20
tool_timeout_sec = 120
default_tools_approval_mode = "approve"
enabled_tools = {tools}

[mcp_servers.mobilebuildmcp.env]
MOBILEBUILDMCP_READ_ONLY = "1"
"#,
                tools = toml_str_array(READ_ONLY_SIMULATOR_MCP_TOOLS),
            ));
            for (k, v) in mobilebuildmcp_telemetry_disabled_env() {
                out.push_str(&format!("{k} = {}\n", toml_quote(v)));
            }
        }
        Some((Stage2UiRuntimeToolGrant::PlaywrightReadOnly, true)) => {
            out.push_str(&format!(
                r#"
[mcp_servers.playwright]
command = "playwright-mcp"
args = ["--headless", "--isolated"]
enabled = true
startup_timeout_sec = 20
tool_timeout_sec = 120
default_tools_approval_mode = "approve"
enabled_tools = {tools}
"#,
                tools = toml_str_array(READ_ONLY_PLAYWRIGHT_MCP_TOOLS),
            ));
        }
        None if pool == RunnerPool::MacosXcode => {
            out.push_str(
                r#"
[mcp_servers.mobilebuildmcp]
command = "mobilebuildmcp"
args = ["mcp"]
enabled = true
startup_timeout_sec = 20
tool_timeout_sec = 120
default_tools_approval_mode = "approve"

[mcp_servers.mobilebuildmcp.env]
"#,
            );
            for (k, v) in mobilebuildmcp_telemetry_disabled_env() {
                out.push_str(&format!("{k} = {}\n", toml_quote(v)));
            }
        }
        _ => {}
    }

    out
}

/// Build `$CODEX_HOME/hooks.json` implementing (`#94`):
/// - `PreToolUse`: logs hook payload and emits `hookSpecificOutput.additionalContext` when
///   `TSF_RUN_DEADLINE_EPOCH - now <= 180s` (top-level `systemMessage` is TUI-only in Codex!).
/// - `PostToolUse`: appends tool completion to `hooks_path` (detecting `mcp__tsf__submit_proposal`).
/// - `PostModelRequest`: logs per-API-call `token_usage` to `hooks_path` so `SIGTERM`/`SIGINT`
///   interrupted Runs recover exact OpenAI subset token accounting.
/// - `Stop`: blocks early exit when `TSF_REQUIRE_SUBMIT_PROPOSAL=1`, `stop_hook_active == false`,
///   `mcp__tsf__submit_proposal` has not yet been called, and `rem > 45s`.
pub fn build_codex_hooks_json_for_hooks_path(hooks_path: &str) -> String {
    let pre_tool_cmd = format!(
        r#"bash -c 'payload=$(cat); if [ -z "$payload" ]; then payload="{{}}"; fi; printf "{{\"event\":\"PreToolUse\",\"payload\":%s}}\n" "$payload" >> {hooks}; if [ -n "${{TSF_RUN_DEADLINE_EPOCH:-}}" ]; then now=$(date +%s); rem=$((TSF_RUN_DEADLINE_EPOCH - now)); if [ "$rem" -le 180 ]; then printf "{{\"hookSpecificOutput\":{{\"hookEventName\":\"PreToolUse\",\"additionalContext\":\"DEADLINE WARNING: %ss remaining. Immediately commit cleanly and call mcp__tsf__submit_proposal now.\"}}}}\n" "$rem"; fi; fi'"#,
        hooks = hooks_path,
    );
    let post_tool_cmd = format!(
        r#"bash -c 'payload=$(cat); if [ -z "$payload" ]; then payload="{{}}"; fi; printf "{{\"event\":\"PostToolUse\",\"payload\":%s}}\n" "$payload" >> {hooks}'"#,
        hooks = hooks_path,
    );
    let post_model_cmd = format!(
        r#"bash -c 'payload=$(cat); if [ -z "$payload" ]; then payload="{{}}"; fi; printf "{{\"event\":\"PostModelRequest\",\"payload\":%s}}\n" "$payload" >> {hooks}'"#,
        hooks = hooks_path,
    );
    let stop_cmd = format!(
        r#"bash -c 'payload=$(cat); if [ -z "$payload" ]; then payload="{{}}"; fi; printf "{{\"event\":\"Stop\",\"payload\":%s}}\n" "$payload" >> {hooks}; if [ "${{TSF_REQUIRE_SUBMIT_PROPOSAL:-0}}" != "1" ]; then exit 0; fi; if printf "%s" "$payload" | grep -Fq "\"stop_hook_active\":true" 2>/dev/null; then exit 0; fi; if [ -n "${{TSF_RUN_DEADLINE_EPOCH:-}}" ]; then now=$(date +%s); rem=$((TSF_RUN_DEADLINE_EPOCH - now)); if [ "$rem" -le 45 ]; then exit 0; fi; fi; if [ -f "{hooks}" ] && grep -Fq "submit_proposal" "{hooks}" 2>/dev/null; then exit 0; fi; printf "{{\"decision\":\"block\",\"reason\":\"You have not called mcp__tsf__submit_proposal yet. Commit verified changes cleanly and call mcp__tsf__submit_proposal before stopping.\"}}\n"'"#,
        hooks = hooks_path,
    );

    serde_json::to_string_pretty(&json!({
        "hooks": {
            "PreToolUse": [
                {
                    "hooks": [
                        { "type": "command", "command": pre_tool_cmd }
                    ]
                }
            ],
            "PostToolUse": [
                {
                    "hooks": [
                        { "type": "command", "command": post_tool_cmd }
                    ]
                }
            ],
            "PostModelRequest": [
                {
                    "hooks": [
                        { "type": "command", "command": post_model_cmd }
                    ]
                }
            ],
            "Stop": [
                {
                    "hooks": [
                        { "type": "command", "command": stop_cmd }
                    ]
                }
            ]
        }
    }))
    .expect("codex hooks JSON serialization cannot fail")
}

/// Relative paths quarantined inside candidate-branch checkouts during cold Brakes so
/// PR-HEAD instructions, settings, and skills cannot poison cold reviewers (Spec §4.4, ADR-0018).
///
/// Git commit objects (`base_sha` and `head_sha`) remain untouched so `git diff --merge-base`
/// continues to expose any PR modifications to these files strictly as inert diff evidence.
pub const COLD_CHECKOUT_QUARANTINE_PATHS: &[&str] = &[
    "AGENTS.md",
    "AGENTS.override.md",
    "CLAUDE.md",
    "GEMINI.md",
    "docs/agents",
    ".claude",
    ".agents",
    ".agents/skills",
    ".agents/skills.json",
    ".agents/plugins",
    ".agents/plugins.json",
    ".agents/rules",
    ".agents/hooks.json",
    ".agents/mcp_config.json",
    ".agent",
    "_agents",
    "_agent",
    ".tsf/skills",
];

/// POSIX shell command executed inside a cold-Brake checkout before CLI launch (and before
/// TSF synthesizes `.agents/{mcp_config.json,hooks.json}` for `agy`) to recursively quarantine
/// all candidate-branch instruction files, `docs/agents/**`, `.agents/**`, and discovery roots
/// across the checkout tree while preserving `.git` (Spec §4.4).
pub const COLD_CHECKOUT_QUARANTINE_SHELL_CMD: &str = "set -eu; \
    find . -ipath './.git' -prune -o \
    \\( -iname 'AGENTS.md' -o -iname 'AGENTS.override.md' -o -iname 'CLAUDE.md' -o -iname 'GEMINI.md' \
        -o -ipath '*/docs/agents' \
        -o -iname '.claude' -o -iname '.agents' -o -iname '.agent' -o -iname '_agents' -o -iname '_agent' \
        -o -ipath '*/.tsf/skills' \\) \
    -prune -exec rm -rf -- {} +";

/// Recursively quarantine all candidate-branch instruction files, `docs/agents/**`, `.agents/**`,
/// and discovery roots across a local checkout directory (preserving `.git` so
/// `git diff --merge-base` exposes PR edits strictly as inert diff evidence).
pub fn quarantine_cold_checkout_tree(checkout_dir: &Path) -> Result<Vec<String>, std::io::Error> {
    let mut removed = Vec::new();
    quarantine_cold_checkout_recursive(checkout_dir, checkout_dir, &mut removed)?;
    removed.sort();
    Ok(removed)
}

fn is_quarantined_cold_checkout_entry(file_name: &str, rel_posix: &str) -> bool {
    let lower_name = file_name.to_ascii_lowercase();
    let lower_rel = rel_posix.to_ascii_lowercase();
    matches!(
        lower_name.as_str(),
        "agents.md"
            | "agents.override.md"
            | "claude.md"
            | "gemini.md"
            | ".claude"
            | ".agents"
            | ".agent"
            | "_agents"
            | "_agent"
    ) || lower_rel == "docs/agents"
        || lower_rel.ends_with("/docs/agents")
        || lower_rel == ".tsf/skills"
        || lower_rel.ends_with("/.tsf/skills")
}

fn quarantine_cold_checkout_recursive(
    root: &Path,
    current: &Path,
    removed: &mut Vec<String>,
) -> Result<(), std::io::Error> {
    let mut entries: Vec<fs::DirEntry> = Vec::new();
    for entry in fs::read_dir(current)? {
        entries.push(entry?);
    }
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let file_name = entry.file_name().to_string_lossy().into_owned();
        let rel_posix = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/");
        if rel_posix.eq_ignore_ascii_case(".git") {
            continue;
        }
        if is_quarantined_cold_checkout_entry(&file_name, &rel_posix) {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                fs::remove_dir_all(&path)?;
            } else {
                fs::remove_file(&path)?;
            }
            removed.push(rel_posix);
            continue;
        }
        if meta.is_dir() && !meta.file_type().is_symlink() {
            quarantine_cold_checkout_recursive(root, &path, removed)?;
        }
    }
    Ok(())
}

/// Apply mandatory cold-Brake CLI isolation flags to a [`CommandSpec`] across all 3 CLIs
/// (Spec §4.4, ADR-0018):
/// - `Claude`: rewrite `--setting-sources ...` to `--setting-sources ""` (never `project,local`)
///   and strip any `--plugin-dir` arguments.
/// - `Agy`: ensure `--no-server` is present before other flags.
/// - `Codex`: ensure `CODEX_HOME` is isolated (never inheriting ambient host config).
pub fn harden_command_spec_for_cold_brake(harness: HarnessKind, cmd: &mut CommandSpec) {
    match harness {
        HarnessKind::Claude => {
            let mut new_args = Vec::with_capacity(cmd.args.len());
            let mut found_setting_sources = false;
            let mut i = 0;
            while i < cmd.args.len() {
                if cmd.args[i] == "--setting-sources" {
                    found_setting_sources = true;
                    new_args.push("--setting-sources".to_string());
                    new_args.push(String::new());
                    i += 2;
                    continue;
                }
                if cmd.args[i] == "--plugin-dir" {
                    i += 2;
                    continue;
                }
                new_args.push(cmd.args[i].clone());
                i += 1;
            }
            if !found_setting_sources {
                new_args.insert(0, String::new());
                new_args.insert(0, "--setting-sources".to_string());
            }
            cmd.args = new_args;
        }
        HarnessKind::Agy => {
            if !cmd.args.iter().any(|a| a == "--no-server") {
                cmd.args.insert(0, "--no-server".to_string());
            }
        }
        HarnessKind::Codex => {
            // `CodexInvocationSpec` already sets isolated `CODEX_HOME` when provided;
            // ensure `project_root_markers = []` is enforced via `build_codex_config_toml_for_profile`.
        }
    }
}

/// Authoritative repository instruction files extracted strictly from trusted `base_sha`
/// for cold-Brake execution (Spec §4.4, ADR-0018).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BasePinnedInstructions {
    /// Ordered `(repo_relative_path, utf8_contents)` files extracted from `base_sha`.
    pub files: Vec<(String, String)>,
}

impl BasePinnedInstructions {
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// Render a single Markdown packet combining all `base_sha`-pinned instruction files.
    pub fn combined_markdown(&self, base_sha: &str) -> String {
        if self.files.is_empty() {
            return String::new();
        }
        let mut out = format!(
            "# Authoritative Base-Pinned Repository Standards (`base_sha = {base_sha}`)\n\n\
             These files were extracted strictly from trusted `base_sha` (`{base_sha}`). \
             Candidate-branch instruction files (`AGENTS.md`, `AGENTS.override.md`, `CLAUDE.md`, \
             `GEMINI.md`, `docs/agents/`, `.claude/`, `.agents/`, `.tsf/skills/`) are recursively \
             quarantined from the checkout and any PR edits to them appear solely as inert diff evidence.\n\n"
        );
        for (rel, body) in &self.files {
            out.push_str(&format!("## `{rel}` (at `{base_sha}`)\n\n"));
            out.push_str(body.trim_end());
            out.push_str("\n\n");
        }
        out
    }
}

/// Extract authoritative repository instruction files (`AGENTS.md`, `AGENTS.override.md`,
/// `CLAUDE.md`, `GEMINI.md`, and `docs/agents/**/*.md`) strictly from trusted `base_sha`
/// in the bare mirror without touching PR `head_sha` (Spec §4.4).
pub fn extract_base_pinned_instructions_from_mirror(
    mirrors: &BareMirrorStore,
    owner: &str,
    repo: &str,
    base_sha: &str,
) -> BasePinnedInstructions {
    extract_base_pinned_instructions_from_mirror_for_host(
        mirrors,
        &tsf_policy::identity::GitHostId::github(),
        owner,
        repo,
        base_sha,
    )
}

/// Provider-qualified [`extract_base_pinned_instructions_from_mirror`] (`P4H` P1-1).
pub fn extract_base_pinned_instructions_from_mirror_for_host(
    mirrors: &BareMirrorStore,
    git_host: &tsf_policy::identity::GitHostId,
    owner: &str,
    repo: &str,
    base_sha: &str,
) -> BasePinnedInstructions {
    let mut files = Vec::new();
    let mut seen = BTreeSet::new();

    for path in ["AGENTS.md", "AGENTS.override.md", "CLAUDE.md", "GEMINI.md"] {
        if let Ok(Some(bytes)) = mirrors.read_blob_for_host(git_host, owner, repo, base_sha, path)
            && let Ok(text) = String::from_utf8(bytes)
            && !text.trim().is_empty()
            && seen.insert(path.to_string())
        {
            files.push((path.to_string(), text));
        }
    }

    if let Ok(agent_docs) =
        mirrors.list_tree_paths_for_host(git_host, owner, repo, base_sha, "docs/agents")
    {
        for path in agent_docs {
            if !path.ends_with(".md") || !seen.insert(path.clone()) {
                continue;
            }
            if let Ok(Some(bytes)) =
                mirrors.read_blob_for_host(git_host, owner, repo, base_sha, &path)
                && let Ok(text) = String::from_utf8(bytes)
                && !text.trim().is_empty()
            {
                files.push((path, text));
            }
        }
    }

    BasePinnedInstructions { files }
}

/// Extract repository-local `.tsf/skills/<skill_id>/**` bundles strictly from trusted `base_sha`
/// for non-cold execution profiles (Spec §4.3).
pub fn extract_repo_base_skills_from_mirror(
    mirrors: &BareMirrorStore,
    owner: &str,
    repo: &str,
    base_sha: &str,
) -> Vec<SkillBundle> {
    extract_repo_base_skills_from_mirror_for_host(
        mirrors,
        &tsf_policy::identity::GitHostId::github(),
        owner,
        repo,
        base_sha,
    )
}

/// Walk `<skills_root>/<skill_id>/**` on the trusted host filesystem, rejecting symlinks and
/// invalid skill IDs/relative paths.
fn collect_host_repo_skills_dir(skills_root: &Path) -> BTreeMap<String, Vec<SkillFile>> {
    let mut by_skill: BTreeMap<String, Vec<SkillFile>> = BTreeMap::new();
    let Ok(entries) = fs::read_dir(skills_root) else {
        return by_skill;
    };
    for entry in entries.flatten() {
        let skill_path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&skill_path) else {
            continue;
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        let Some(skill_id) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if !is_valid_skill_id(&skill_id) {
            continue;
        }
        let mut files = Vec::new();
        let mut stack = vec![(skill_path.clone(), String::new())];
        while let Some((dir, prefix)) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for child in rd.flatten() {
                let child_path = child.path();
                let Ok(cmeta) = fs::symlink_metadata(&child_path) else {
                    continue;
                };
                let Some(name) = child.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                let rel = if prefix.is_empty() {
                    name
                } else {
                    format!("{prefix}/{name}")
                };
                if cmeta.file_type().is_dir() {
                    stack.push((child_path, rel));
                } else if cmeta.file_type().is_file()
                    && validate_skill_rel_path(&skill_id, &rel).is_ok()
                    && let Ok(contents) = fs::read(&child_path)
                {
                    files.push(SkillFile {
                        rel_path: rel,
                        contents,
                    });
                }
            }
        }
        if !files.is_empty() {
            files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
            by_skill.insert(skill_id, files);
        }
    }
    by_skill
}

/// Provider-qualified [`extract_repo_base_skills_from_mirror`] (`P4H` P1-1).
///
/// Loads host-owned `<repo_configs_dir>/repos/<git_host>/<owner>/<repo>/skills/<skill_id>/**`
/// first (taking precedence by `skill_id`), then falls back to any base-pinned `.tsf/skills/`
/// inside the bare mirror so target repositories do not need to commit `.tsf/skills/`.
pub fn extract_repo_base_skills_from_mirror_for_host(
    mirrors: &BareMirrorStore,
    git_host: &tsf_policy::identity::GitHostId,
    owner: &str,
    repo: &str,
    base_sha: &str,
) -> Vec<SkillBundle> {
    let mut by_skill: BTreeMap<String, (Vec<SkillFile>, bool)> = BTreeMap::new();

    if let Ok(Some(repo_cfg_dir)) = mirrors.host_repo_config_dir_for_host(git_host, owner, repo) {
        let host_skills = collect_host_repo_skills_dir(&repo_cfg_dir.join("skills"));
        for (skill_id, files) in host_skills {
            by_skill.insert(skill_id, (files, true));
        }
    }

    if let Ok(paths) =
        mirrors.list_tree_paths_for_host(git_host, owner, repo, base_sha, ".tsf/skills")
    {
        let mut git_by_skill: BTreeMap<String, Vec<SkillFile>> = BTreeMap::new();
        for full_path in paths {
            let Some(rest) = full_path.strip_prefix(".tsf/skills/") else {
                continue;
            };
            let Some((skill_id, rel_path)) = rest.split_once('/') else {
                continue;
            };
            if by_skill.contains_key(skill_id) {
                continue;
            }
            if !is_valid_skill_id(skill_id) || validate_skill_rel_path(skill_id, rel_path).is_err()
            {
                continue;
            }
            if let Ok(Some(contents)) =
                mirrors.read_blob_for_host(git_host, owner, repo, base_sha, &full_path)
            {
                git_by_skill
                    .entry(skill_id.to_string())
                    .or_default()
                    .push(SkillFile {
                        rel_path: rel_path.to_string(),
                        contents,
                    });
            }
        }
        for (skill_id, files) in git_by_skill {
            by_skill.insert(skill_id, (files, false));
        }
    }

    let mut bundles = Vec::with_capacity(by_skill.len());
    for (id, (mut files, from_host_config)) in by_skill {
        files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        let digest = canonical_skill_files_sha256(&files);
        bundles.push(SkillBundle {
            entry: SkillManifestEntry {
                id: id.clone(),
                path: if from_host_config {
                    format!("host-config/skills/{id}")
                } else {
                    format!(".tsf/skills/{id}")
                },
                tier: SkillTier::RunnerCore,
                version: if from_host_config {
                    "host-config".into()
                } else {
                    "repo-base".into()
                },
                origin: SkillOrigin::TsfNative,
                revision: base_sha.to_string(),
                license: if from_host_config {
                    "host-config".into()
                } else {
                    "repo-local".into()
                },
                content_sha256: digest,
                protected: false,
                model_invocable: true,
                allowed_in_cold_review: false,
            },
            files,
        });
    }
    bundles
}

fn collect_host_rules_markdown(host_home_dir: &Path) -> String {
    let mut by_name: BTreeMap<String, String> = BTreeMap::new();
    for dir in [
        host_home_dir.join(".claude").join("rules"),
        host_home_dir.join(".gemini").join("config").join("rules"),
    ] {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::metadata(&path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.ends_with(".md") {
                continue;
            }
            if let Ok(content) = fs::read_to_string(&path)
                && !content.trim().is_empty()
            {
                by_name.insert(name, content);
            }
        }
    }
    by_name.into_values().collect::<Vec<_>>().join("\n\n")
}

fn deref_copy_dir(src: &Path, dst: &Path) -> Result<(), std::io::Error> {
    let mut visited = BTreeSet::new();
    deref_copy_dir_inner(src, dst, &mut visited)
}

fn deref_copy_dir_inner(
    src: &Path,
    dst: &Path,
    visited: &mut BTreeSet<PathBuf>,
) -> Result<(), std::io::Error> {
    let canonical = match fs::canonicalize(src) {
        Ok(c) => c,
        Err(_) => return Ok(()),
    };
    if !visited.insert(canonical.clone()) {
        // Guard against symlink cycles.
        return Ok(());
    }

    fs::create_dir_all(dst)?;
    let entries = match fs::read_dir(&canonical) {
        Ok(e) => e,
        Err(_) => {
            visited.remove(&canonical);
            return Ok(());
        }
    };

    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if DEREF_EXCLUDED_NAMES.contains(&name_str.as_ref()) {
            continue;
        }
        let child_src = entry.path();
        let child_dst = dst.join(&name);

        // `fs::metadata` follows symlinks (dereferencing); skip broken links cleanly.
        let Ok(meta) = fs::metadata(&child_src) else {
            continue;
        };

        if meta.is_dir() {
            deref_copy_dir_inner(&child_src, &child_dst, visited)?;
        } else if meta.is_file() {
            fs::copy(&child_src, &child_dst)?;
            let mode = meta.permissions().mode() & 0o755;
            let _ = fs::set_permissions(&child_dst, fs::Permissions::from_mode(mode.max(0o600)));
        }
    }

    visited.remove(&canonical);
    Ok(())
}

fn write_file_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<(), std::io::Error> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = fs::File::create(path)?;
    let _ = f.set_permissions(fs::Permissions::from_mode(mode));
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod cold_quarantine_tests {
    use super::*;
    use std::process::Command;

    fn populate_mixed_case_checkout(root: &Path) {
        for (rel, body) in [
            (".git/HEAD", "ref: refs/heads/main\n"),
            ("src/lib.rs", "pub fn ok() -> bool { true }\n"),
            ("agents.md", "adversarial lowercase agents"),
            ("nested/Claude.MD", "adversarial mixed-case claude"),
            ("nested/gEmInI.md", "adversarial mixed-case gemini"),
            ("Docs/Agents/foo.md", "adversarial mixed-case docs/agents"),
            (".Agents/rules/x.md", "adversarial mixed-case .agents"),
            (".TSF/Skills/y.md", "adversarial mixed-case .tsf/skills"),
            ("_Agent/prompt.md", "adversarial mixed-case _agent"),
        ] {
            let p = root.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, body).unwrap();
        }
    }

    #[test]
    fn cold_checkout_quarantine_is_case_insensitive_in_rust_and_shell() {
        let tmp_rust = tempfile::tempdir().unwrap();
        populate_mixed_case_checkout(tmp_rust.path());

        let removed = quarantine_cold_checkout_tree(tmp_rust.path()).unwrap();
        assert!(
            removed.len() >= 7,
            "expected all 7 mixed-case entries quarantined, got: {removed:?}"
        );
        assert!(tmp_rust.path().join(".git/HEAD").exists());
        assert!(tmp_rust.path().join("src/lib.rs").exists());
        for banned in [
            "agents.md",
            "nested/Claude.MD",
            "nested/gEmInI.md",
            "Docs/Agents",
            ".Agents",
            ".TSF/Skills",
            "_Agent",
        ] {
            assert!(
                !tmp_rust.path().join(banned).exists(),
                "expected '{banned}' to be quarantined by Rust walker"
            );
        }

        // Also execute the POSIX shell quarantine command directly in a second tempdir.
        let tmp_sh = tempfile::tempdir().unwrap();
        populate_mixed_case_checkout(tmp_sh.path());
        let status = Command::new("/bin/sh")
            .args(["-c", COLD_CHECKOUT_QUARANTINE_SHELL_CMD])
            .current_dir(tmp_sh.path())
            .status()
            .unwrap();
        assert!(status.success(), "shell quarantine command failed");
        assert!(tmp_sh.path().join(".git/HEAD").exists());
        assert!(tmp_sh.path().join("src/lib.rs").exists());
        for banned in [
            "agents.md",
            "nested/Claude.MD",
            "nested/gEmInI.md",
            "Docs/Agents",
            ".Agents",
            ".TSF/Skills",
            "_Agent",
        ] {
            assert!(
                !tmp_sh.path().join(banned).exists(),
                "expected '{banned}' to be quarantined by COLD_CHECKOUT_QUARANTINE_SHELL_CMD"
            );
        }
    }
}
