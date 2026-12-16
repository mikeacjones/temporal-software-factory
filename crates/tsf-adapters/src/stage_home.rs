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
use tsf_policy::harness::{HarnessKind, QuotaPool, QuotaSnapshot};
use tsf_policy::id::RunId;
use tsf_policy::macos::mobilebuildmcp_telemetry_disabled_env;
use zeroize::Zeroizing;

use crate::harness::parse_agy_usage_json;
use crate::keychain::{KeychainError, SecretStore};
use crate::ledger::{LedgerError, QuotaSnapshotRow, RunsLedger};
use crate::mcp_broker::{GUEST_RELAY_BIN_PATH, GUEST_RELAY_SOCK_PATH};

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

/// Request parameters for [`stage_runner_home`].
pub struct StageRunnerHomeRequest<'a> {
    pub run_id: RunId,
    pub harness: HarnessKind,
    pub host_home_dir: PathBuf,
    pub state_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub secret_store: Option<&'a dyn SecretStore>,
    pub system_prompt: String,
}

/// Ephemeral staged home & credentials under `<cache_dir>/active-runs/<ulid>/home/`.
///
/// Automatically wipes its staging directory on `Drop` (or explicit [`StagedRunnerHome::wipe`])
/// so staged credentials never linger on disk after Run exit or failure.
pub struct StagedRunnerHome {
    staging_root: PathBuf,
    home_dir: PathBuf,
    claude_plugin_dirs: Vec<String>,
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

/// Stage dereferenced operator skills, rules, agents, commands, plugins, synthesized configs,
/// and subscription CLI credentials under `<cache_dir>/active-runs/<ulid>/staged-home/` (`0700`).
pub fn stage_runner_home(
    req: &StageRunnerHomeRequest<'_>,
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

    let mut claude_plugin_dirs = Vec::new();
    let mut claude_oauth_token: Option<Zeroizing<String>> = None;

    match req.harness {
        HarnessKind::Claude => {
            let host_claude = req.host_home_dir.join(".claude");
            let staged_claude = home_dir.join(".claude");
            fs::create_dir_all(&staged_claude)?;

            for subdir in ["skills", "rules", "agents", "commands"] {
                let src = host_claude.join(subdir);
                if src.exists() {
                    deref_copy_dir(&src, &staged_claude.join(subdir))?;
                }
            }

            // Copy ONLY `plugins/cache` (NEVER host-path-hardcoded `installed_plugins.json`,
            // `known_marketplaces.json`, or huge `plugins/marketplaces` clones!).
            let host_plugin_cache = host_claude.join("plugins").join("cache");
            let staged_plugin_cache = staged_claude.join("plugins").join("cache");
            if host_plugin_cache.exists() {
                deref_copy_dir(&host_plugin_cache, &staged_plugin_cache)?;
                claude_plugin_dirs = discover_guest_plugin_dirs(&staged_plugin_cache);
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
            let host_skills = req
                .host_home_dir
                .join(".gemini")
                .join("config")
                .join("skills");
            let staged_gemini_cfg = home_dir.join(".gemini").join("config");
            fs::create_dir_all(&staged_gemini_cfg)?;
            if host_skills.exists() {
                deref_copy_dir(&host_skills, &staged_gemini_cfg.join("skills"))?;
            }

            // Mirror host `~/.claude/rules` (such as `commit-pr-style.md`) and any host
            // `~/.gemini/config/rules` into `agy`'s staged `~/.gemini/config/rules` (#87).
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
            // Stage dereferenced user skills into `<guest_home>/.agents/skills/` (`#94`),
            // preferring host `~/.agents/skills/` with fallback to `~/.claude/skills/`.
            let host_agents_skills = req.host_home_dir.join(".agents").join("skills");
            let host_claude_skills = req.host_home_dir.join(".claude").join("skills");
            let staged_skills = home_dir.join(".agents").join("skills");
            if host_agents_skills.exists() {
                deref_copy_dir(&host_agents_skills, &staged_skills)?;
            } else if host_claude_skills.exists() {
                deref_copy_dir(&host_claude_skills, &staged_skills)?;
            }

            let staged_codex = home_dir.join(".codex");
            fs::create_dir_all(&staged_codex)?;
            let _ = fs::set_permissions(&staged_codex, fs::Permissions::from_mode(0o700));

            // Concatenate host `~/.claude/rules/*.md` and `~/.gemini/config/rules/*.md`
            // (deduplicated by filename) into `$CODEX_HOME/AGENTS.override.md` so repo-level
            // `AGENTS.md` still loads cleanly right after host rules with zero workspace leakage (`#94`).
            let combined_rules = collect_host_rules_markdown(&req.host_home_dir);
            if !combined_rules.trim().is_empty() {
                write_file_mode(
                    &staged_codex.join("AGENTS.override.md"),
                    combined_rules.as_bytes(),
                    0o600,
                )?;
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
        r#"bash -c 'payload=$(cat); printf "%s\n" "$payload" >> {hooks}; if [ -n "${{TSF_RUN_DEADLINE_EPOCH:-}}" ]; then now=$(date +%s); rem=$((TSF_RUN_DEADLINE_EPOCH - now)); if [ "$rem" -le 180 ]; then printf "{{\"systemMessage\":\"DEADLINE WARNING: %ss remaining. Immediately call record_discovery, commit cleanly, and call submit_proposal now.\"}}\n" "$rem"; fi; fi'"#,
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
/// - `SessionStart`: injects the task system prompt via `systemMessage` + logs to `/run/hooks.ndjson`.
/// - `PreInvocation`: enforces `T - 3m` wrap-up reminder and `T - 30s` `{"decision":"terminate","terminationBehavior":"terminate"}` yield.
/// - `Stop`: logs terminal hook payload to `/run/hooks.ndjson`.
pub fn build_agy_workspace_hooks_json(system_prompt: &str) -> String {
    build_agy_workspace_hooks_json_for_hooks_path(system_prompt, GUEST_HOOKS_NDJSON_PATH)
}

/// Build `<workspace>/<repo>/.agents/hooks.json` for `agy` writing hook telemetry to `hooks_path`.
pub fn build_agy_workspace_hooks_json_for_hooks_path(
    system_prompt: &str,
    hooks_path: &str,
) -> String {
    let encoded_prompt = serde_json::to_string(&json!({
        "systemMessage": system_prompt
    }))
    .expect("system prompt JSON");
    let escaped_prompt = encoded_prompt.replace('\'', "'\\''");

    let session_start_cmd = format!(
        "bash -c 'payload=$(cat); printf \"{{\"event\":\"SessionStart\",\"payload\":%s}}\\n\" \"${{payload:-{{}}}}\" >> {hooks}; printf \"%s\\n\" '\\''{msg}'\\'''",
        hooks = hooks_path,
        msg = escaped_prompt,
    );

    let pre_invocation_cmd = format!(
        r#"bash -c 'payload=$(cat); printf "{{\"event\":\"PreInvocation\",\"payload\":%s}}\n" "${{payload:-{{}}}}" >> {hooks}; if [ -n "${{TSF_RUN_DEADLINE_EPOCH:-}}" ]; then now=$(date +%s); rem=$((TSF_RUN_DEADLINE_EPOCH - now)); if [ "$rem" -le 30 ]; then printf "{{\"decision\":\"terminate\",\"terminationBehavior\":\"terminate\",\"errorMessage\":\"Run deadline reached (T-30s); terminating cleanly.\"}}\n"; elif [ "$rem" -le 180 ]; then printf "{{\"systemMessage\":\"DEADLINE WARNING: %ss remaining. Immediately call record_discovery, commit cleanly, and call submit_proposal now.\"}}\n" "$rem"; fi; fi'"#,
        hooks = hooks_path,
    );

    let stop_cmd = format!(
        r#"bash -c 'payload=$(cat); printf "{{\"event\":\"Stop\",\"payload\":%s}}\n" "${{payload:-{{}}}}" >> {hooks}'"#,
        hooks = hooks_path,
    );

    serde_json::to_string_pretty(&json!({
        "hooks": {
            "SessionStart": [
                {
                    "hooks": [
                        { "type": "command", "command": session_start_cmd }
                    ]
                }
            ],
            "PreInvocation": [
                {
                    "hooks": [
                        { "type": "command", "command": pre_invocation_cmd }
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
    if !developer_instructions.trim().is_empty() {
        out.push_str(&format!(
            "developer_instructions = {}\n",
            toml_quote(developer_instructions)
        ));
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
        r#"bash -c 'payload=$(cat); printf "{{\"event\":\"PreToolUse\",\"payload\":%s}}\n" "${{payload:-{{}}}}" >> {hooks}; if [ -n "${{TSF_RUN_DEADLINE_EPOCH:-}}" ]; then now=$(date +%s); rem=$((TSF_RUN_DEADLINE_EPOCH - now)); if [ "$rem" -le 180 ]; then printf "{{\"hookSpecificOutput\":{{\"hookEventName\":\"PreToolUse\",\"additionalContext\":\"DEADLINE WARNING: %ss remaining. Immediately commit cleanly and call mcp__tsf__submit_proposal now.\"}}}}\n" "$rem"; fi; fi'"#,
        hooks = hooks_path,
    );
    let post_tool_cmd = format!(
        r#"bash -c 'payload=$(cat); printf "{{\"event\":\"PostToolUse\",\"payload\":%s}}\n" "${{payload:-{{}}}}" >> {hooks}'"#,
        hooks = hooks_path,
    );
    let post_model_cmd = format!(
        r#"bash -c 'payload=$(cat); printf "{{\"event\":\"PostModelRequest\",\"payload\":%s}}\n" "${{payload:-{{}}}}" >> {hooks}'"#,
        hooks = hooks_path,
    );
    let stop_cmd = format!(
        r#"bash -c 'payload=$(cat); printf "{{\"event\":\"Stop\",\"payload\":%s}}\n" "${{payload:-{{}}}}" >> {hooks}; if [ "${{TSF_REQUIRE_SUBMIT_PROPOSAL:-0}}" != "1" ]; then exit 0; fi; if printf "%s" "$payload" | grep -Fq "\"stop_hook_active\":true" 2>/dev/null; then exit 0; fi; if [ -n "${{TSF_RUN_DEADLINE_EPOCH:-}}" ]; then now=$(date +%s); rem=$((TSF_RUN_DEADLINE_EPOCH - now)); if [ "$rem" -le 45 ]; then exit 0; fi; fi; if [ -f "{hooks}" ] && grep -Fq "submit_proposal" "{hooks}" 2>/dev/null; then exit 0; fi; printf "{{\"decision\":\"block\",\"reason\":\"You have not called mcp__tsf__submit_proposal yet. Commit verified changes cleanly and call mcp__tsf__submit_proposal before stopping.\"}}\n"'"#,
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

/// Discover staged plugin leaf directories under `staged_plugin_cache` and map them to
/// guest `/home/runner/.claude/plugins/cache/...` paths for repeatable `--plugin-dir`.
fn discover_guest_plugin_dirs(staged_plugin_cache: &Path) -> Vec<String> {
    let mut found = BTreeSet::new();
    collect_plugin_dirs_recursive(staged_plugin_cache, staged_plugin_cache, &mut found);
    found.into_iter().collect()
}

fn collect_plugin_dirs_recursive(root: &Path, current: &Path, out: &mut BTreeSet<String>) {
    let Ok(entries) = fs::read_dir(current) else {
        return;
    };
    let has_plugin_manifest = current.join(".claude-plugin").join("plugin.json").is_file()
        || current.join("plugin.json").is_file();
    if has_plugin_manifest {
        if let Ok(rel) = current.strip_prefix(root) {
            let rel_posix = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            if !rel_posix.is_empty() {
                out.insert(format!(
                    "{GUEST_RUNNER_HOME}/.claude/plugins/cache/{rel_posix}"
                ));
            }
        }
        return;
    }
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_plugin_dirs_recursive(root, &p, out);
        }
    }
}

/// Recursively copy `src` to `dst`, dereferencing all symlinks while skipping `.git`,
/// `node_modules`, `.DS_Store`, broken symlinks, and cyclic directory symlinks.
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
