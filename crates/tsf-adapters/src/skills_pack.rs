//! Runtime loader, 3-tier resolver, 3-CLI isolated-home projector, and `[runner.lsp_plugins]`
//! capability filter for the compile-time embedded TSF Engineering Skills Pack
//! (Spec §4.1–§4.5, ADR-0018).

use std::collections::BTreeSet;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use thiserror::Error;
use tsf_policy::skills::{
    LspPluginsConfig, ResolvedSkillPack, SkillBundle, SkillCliTarget, SkillFile, SkillManifest,
    SkillManifestEntry, SkillOrigin, SkillResolutionProfile, SkillResolutionWarning,
    SkillSourceLayer, SkillTier, is_valid_skill_id, resolve_skills_for_profile,
    validate_allowlisted_lsp_plugin, validate_lsp_plugin_manifest_json, validate_skill_rel_path,
};

use crate::crypto::sha256_hex;

mod embedded_catalog {
    include!(concat!(env!("OUT_DIR"), "/embedded_skills_catalog.rs"));
}

pub use embedded_catalog::{
    EMBEDDED_SKILLS_CATALOG, EMBEDDED_SKILLS_PACK_VERSION, EmbeddedSkillFileSpec,
    EmbeddedSkillSpec,
};

#[derive(Debug, Error)]
pub enum SkillPackError {
    #[error("I/O error while reading or projecting skills: {0}")]
    Io(#[from] std::io::Error),
}

/// Materialized compile-time embedded Engineering Skills Pack (`skills/manifest.toml`).
#[derive(Debug, Clone)]
pub struct EmbeddedSkillsPack {
    pub pack_version: String,
    pub bundles: Vec<SkillBundle>,
}

impl EmbeddedSkillsPack {
    pub fn manifest(&self) -> SkillManifest {
        SkillManifest {
            pack_version: self.pack_version.clone(),
            skills: self.bundles.iter().map(|b| b.entry.clone()).collect(),
        }
    }

    pub fn len(&self) -> usize {
        self.bundles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bundles.is_empty()
    }

    pub fn get(&self, id: &str) -> Option<&SkillBundle> {
        self.bundles.iter().find(|b| b.entry.id == id)
    }

    /// Total uncompressed byte payload across all embedded skill files.
    pub fn total_bytes(&self) -> usize {
        self.bundles
            .iter()
            .flat_map(|b| b.files.iter())
            .map(|f| f.contents.len())
            .sum()
    }
}

/// Materialize the compile-time embedded 22-skill pack verified by `build.rs`.
pub fn embedded_skills_pack() -> EmbeddedSkillsPack {
    let bundles = EMBEDDED_SKILLS_CATALOG
        .iter()
        .map(spec_to_bundle)
        .collect();
    EmbeddedSkillsPack {
        pack_version: EMBEDDED_SKILLS_PACK_VERSION.to_string(),
        bundles,
    }
}

fn spec_to_bundle(spec: &EmbeddedSkillSpec) -> SkillBundle {
    let tier = match spec.tier {
        "runner_core" => SkillTier::RunnerCore,
        "interactive_engineering" => SkillTier::InteractiveEngineering,
        "protected_ops" => SkillTier::ProtectedOps,
        other => unreachable!("build.rs verified tier '{other}'"),
    };
    let origin = match spec.origin {
        "tsf-native" => SkillOrigin::TsfNative,
        "vendored-upstream" => SkillOrigin::VendoredUpstream,
        other => unreachable!("build.rs verified origin '{other}'"),
    };
    let files = spec
        .files
        .iter()
        .map(|f| SkillFile {
            rel_path: f.rel_path.to_string(),
            contents: f.bytes.to_vec(),
        })
        .collect();
    SkillBundle {
        entry: SkillManifestEntry {
            id: spec.id.to_string(),
            path: spec.path.to_string(),
            tier,
            version: spec.version.to_string(),
            origin,
            revision: spec.revision.to_string(),
            license: spec.license.to_string(),
            content_sha256: spec.content_sha256.to_string(),
            protected: spec.protected,
            model_invocable: spec.model_invocable,
            allowed_in_cold_review: spec.allowed_in_cold_review,
        },
        files,
    }
}

/// Compute the deterministic canonical tree SHA-256 for a list of [`SkillFile`]s,
/// matching `build.rs`'s compile-time digest format.
pub fn canonical_skill_files_sha256(files: &[SkillFile]) -> String {
    let mut sorted: Vec<&SkillFile> = files.iter().collect();
    sorted.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let mut payload = Vec::new();
    for f in sorted {
        payload.extend_from_slice(f.rel_path.as_bytes());
        payload.push(0u8);
        payload.extend_from_slice(&(f.contents.len() as u64).to_be_bytes());
        payload.push(0u8);
        payload.extend_from_slice(&f.contents);
        payload.push(b'\n');
    }
    sha256_hex(&payload)
}

/// Load override skill directories from `override_root` (e.g. `<state_dir>/skills/overrides/` or
/// a trusted base-pinned `.tsf/skills/` checkout), strictly rejecting symlinks, executable files,
/// and forbidden manifest files while recording non-fatal [`SkillResolutionWarning`]s.
pub fn load_override_skills_from_dir(
    override_root: &Path,
    layer: SkillSourceLayer,
) -> (Vec<SkillBundle>, Vec<SkillResolutionWarning>) {
    let mut bundles = Vec::new();
    let mut warnings = Vec::new();
    let Ok(entries) = fs::read_dir(override_root) else {
        return (bundles, warnings);
    };
    let mut child_dirs: Vec<(String, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            warnings.push(SkillResolutionWarning {
                skill_id: name,
                layer,
                reason: "rejected symlink skill override directory".into(),
            });
            continue;
        }
        if meta.is_dir() {
            child_dirs.push((name, path));
        }
    }
    child_dirs.sort_by(|a, b| a.0.cmp(&b.0));

    for (id, skill_dir) in child_dirs {
        if !is_valid_skill_id(&id) {
            warnings.push(SkillResolutionWarning {
                skill_id: id,
                layer,
                reason: "invalid skill override directory name (must be lowercase kebab-case)"
                    .into(),
            });
            continue;
        }
        let mut files = Vec::new();
        if let Err(reason) = read_pure_skill_dir_recursive(&id, &skill_dir, &skill_dir, &mut files)
        {
            warnings.push(SkillResolutionWarning {
                skill_id: id,
                layer,
                reason,
            });
            continue;
        }
        files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
        let digest = canonical_skill_files_sha256(&files);
        bundles.push(SkillBundle {
            entry: SkillManifestEntry {
                id: id.clone(),
                path: skill_dir.display().to_string(),
                tier: SkillTier::RunnerCore,
                version: "override".into(),
                origin: SkillOrigin::TsfNative,
                revision: layer.as_str().into(),
                license: "local-override".into(),
                content_sha256: digest,
                protected: false,
                model_invocable: true,
                allowed_in_cold_review: false,
            },
            files,
        });
    }

    (bundles, warnings)
}

fn read_pure_skill_dir_recursive(
    skill_id: &str,
    root: &Path,
    current: &Path,
    out: &mut Vec<SkillFile>,
) -> Result<(), String> {
    let entries = fs::read_dir(current)
        .map_err(|e| format!("failed to read override dir '{}': {e}", current.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("symlink_metadata failed on '{}': {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "symlink '{}' is forbidden inside skill override",
                path.display()
            ));
        }
        if meta.is_dir() {
            if entry.file_name() == ".claude-plugin" {
                return Err(".claude-plugin directory is forbidden inside skill override".into());
            }
            read_pure_skill_dir_recursive(skill_id, root, &path, out)?;
        } else if meta.is_file() {
            let mode = meta.permissions().mode();
            if (mode & 0o111) != 0 {
                return Err(format!(
                    "executable file '{}' is forbidden inside skill override",
                    path.display()
                ));
            }
            let rel = path
                .strip_prefix(root)
                .map_err(|e| e.to_string())?
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            validate_skill_rel_path(skill_id, &rel).map_err(|e| e.to_string())?;
            let contents = fs::read(&path)
                .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
            out.push(SkillFile {
                rel_path: rel,
                contents,
            });
        }
    }
    Ok(())
}

/// Deterministic 3-tier resolver wrapping the embedded pack, `<state_dir>/skills/overrides/`,
/// and optional `base_sha`-pinned repository `.tsf/skills/` bundles (Spec §4.3, ADR-0018).
#[derive(Debug, Clone)]
pub struct SkillPackResolver {
    embedded: EmbeddedSkillsPack,
    state_dir: PathBuf,
}

impl SkillPackResolver {
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            embedded: embedded_skills_pack(),
            state_dir: state_dir.into(),
        }
    }

    pub fn embedded(&self) -> &EmbeddedSkillsPack {
        &self.embedded
    }

    pub fn host_overrides_dir(&self) -> PathBuf {
        self.state_dir.join("skills").join("overrides")
    }

    /// Resolve effective skills for `profile` with optional `base_sha`-pinned repository skills.
    ///
    /// For `SkillResolutionProfile::ColdBrake`, host overrides and repo overrides are **never**
    /// admitted into the resolved pack (embedded-only).
    pub fn resolve(
        &self,
        profile: SkillResolutionProfile,
        repo_base_skills: &[SkillBundle],
    ) -> ResolvedSkillPack {
        let (host_overrides, mut pre_warnings) =
            load_override_skills_from_dir(&self.host_overrides_dir(), SkillSourceLayer::HostOverride);

        let mut resolved = resolve_skills_for_profile(
            profile,
            &self.embedded.bundles,
            &host_overrides,
            repo_base_skills,
        );
        if !pre_warnings.is_empty() {
            pre_warnings.extend(resolved.warnings);
            resolved.warnings = pre_warnings;
        }
        resolved
    }
}

/// Project a [`ResolvedSkillPack`] cleanly into `$ISOLATED_HOME` for `target`:
/// - `Agy` -> `$ISOLATED_HOME/.gemini/config/skills/<id>/...`
/// - `Claude` -> `$ISOLATED_HOME/.claude/skills/<id>/...`
/// - `Codex` -> `$ISOLATED_HOME/.agents/skills/<id>/...`
///
/// Always removes any pre-existing target skills directory first and writes regular `0644`
/// files (never symlinks, never executable bits).
pub fn project_skills_to_isolated_home(
    resolved: &ResolvedSkillPack,
    target: SkillCliTarget,
    isolated_home: &Path,
) -> Result<Vec<PathBuf>, SkillPackError> {
    let dest_root = isolated_home.join(target.relative_skills_dir());
    if dest_root.exists() {
        fs::remove_dir_all(&dest_root)?;
    }
    fs::create_dir_all(&dest_root)?;

    let mut written_dirs = Vec::with_capacity(resolved.skills.len());
    for skill in &resolved.skills {
        let skill_dir = dest_root.join(&skill.id);
        fs::create_dir_all(&skill_dir)?;
        for file in &skill.files {
            let file_path = skill_dir.join(&file.rel_path);
            if let Some(parent) = file_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut f = fs::File::create(&file_path)?;
            f.write_all(&file.contents)?;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o644));
        }
        written_dirs.push(skill_dir);
    }
    Ok(written_dirs)
}

/// Directory names representing undeclared Claude plugin capabilities that MUST NEVER
/// appear inside an allowlisted `lspServers`-only plugin directory (Spec §4.5, ADR-0018).
const FORBIDDEN_PLUGIN_CAPABILITY_DIRS: &[&str] = &[
    "skills", "hooks", "agents", "commands", "rules", ".claude",
];

/// File names representing undeclared Claude plugin capabilities that MUST NEVER
/// appear inside an allowlisted `lspServers`-only plugin directory (Spec §4.5, ADR-0018).
const FORBIDDEN_PLUGIN_CAPABILITY_FILES: &[&str] = &[
    "hooks.json",
    "mcp_config.json",
    ".mcp.json",
    "settings.json",
    "settings.local.json",
    "skill.md",
];

/// Stage ONLY explicitly allowlisted, manifest-verified `lspServers`-only plugins from
/// `host_plugin_cache` into `staged_plugin_cache` (Spec §4.5, ADR-0018).
///
/// Returns `(guest_plugin_dirs, rejected_diagnostics)`. Any plugin not listed in
/// `allowlist.allowed`, containing symlinks, containing undeclared capability files/directories
/// (`skills/`, `hooks/`, `agents/`, `commands/`, `rules/`, `.mcp.json`, `hooks.json`, etc.),
/// or declaring `skills`, `hooks`, `agents`, `commands`, or `mcpServers` in `plugin.json`
/// is strictly rejected. Only the verified manifest and verified `lspServers` assets are staged.
pub fn stage_allowlisted_lsp_plugins(
    host_plugin_cache: &Path,
    staged_plugin_cache: &Path,
    guest_runner_home: &str,
    allowlist: &LspPluginsConfig,
) -> Result<(Vec<String>, Vec<String>), SkillPackError> {
    if allowlist.allowed.is_empty() || !host_plugin_cache.exists() {
        return Ok((Vec::new(), Vec::new()));
    }
    stage_filtered_plugins_inner(
        host_plugin_cache,
        staged_plugin_cache,
        guest_runner_home,
        Some(allowlist),
    )
}

/// Legacy-compat helper used solely by the backwards-compatible `stage_runner_home` shim:
/// still strictly rejects symlinks, undeclared capability directories/files, and any plugin
/// declaring `skills`, `hooks`, `agents`, `commands`, or `mcpServers`, while staging only
/// verified manifest/LSP files.
pub(crate) fn stage_capability_safe_plugins_legacy(
    host_plugin_cache: &Path,
    staged_plugin_cache: &Path,
    guest_runner_home: &str,
) -> Result<(Vec<String>, Vec<String>), SkillPackError> {
    if !host_plugin_cache.exists() {
        return Ok((Vec::new(), Vec::new()));
    }
    stage_filtered_plugins_inner(host_plugin_cache, staged_plugin_cache, guest_runner_home, None)
}

struct DiscoveredPluginLeaf {
    rel_posix: String,
    leaf_dir: PathBuf,
    manifest_rel: &'static str,
    manifest_path: PathBuf,
}

fn stage_filtered_plugins_inner(
    host_plugin_cache: &Path,
    staged_plugin_cache: &Path,
    guest_runner_home: &str,
    allowlist: Option<&LspPluginsConfig>,
) -> Result<(Vec<String>, Vec<String>), SkillPackError> {
    let mut rejected = Vec::new();
    let Ok(cache_meta) = fs::symlink_metadata(host_plugin_cache) else {
        return Ok((Vec::new(), rejected));
    };
    if cache_meta.file_type().is_symlink() || !cache_meta.is_dir() {
        rejected.push(format!(
            "plugin cache '{}': rejected symlink or non-directory cache root",
            host_plugin_cache.display()
        ));
        return Ok((Vec::new(), rejected));
    }

    let mut leaves = Vec::new();
    discover_plugin_leaves(
        host_plugin_cache,
        host_plugin_cache,
        &mut leaves,
        &mut rejected,
    );
    leaves.sort_by(|a, b| a.rel_posix.cmp(&b.rel_posix));

    let mut guest_dirs = BTreeSet::new();
    let trimmed_guest_home = guest_runner_home.trim_end_matches('/');

    for leaf in leaves {
        // 1. Audit the entire plugin directory via `symlink_metadata` (NEVER following symlinks!)
        //    and reject any symlinks, special files, or undeclared capability dirs/files.
        if let Err(reason) = audit_plugin_leaf_tree(&leaf.rel_posix, &leaf.leaf_dir, &leaf.leaf_dir)
        {
            rejected.push(reason);
            continue;
        }

        let raw_manifest = match fs::read_to_string(&leaf.manifest_path) {
            Ok(s) => s,
            Err(err) => {
                rejected.push(format!(
                    "plugin '{}': unreadable manifest: {err}",
                    leaf.rel_posix
                ));
                continue;
            }
        };
        let manifest_val = match serde_json::from_str::<serde_json::Value>(&raw_manifest) {
            Ok(v) => v,
            Err(err) => {
                rejected.push(format!(
                    "plugin '{}': invalid manifest JSON: {err}",
                    leaf.rel_posix
                ));
                continue;
            }
        };
        let parsed_name = manifest_val
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| {
                leaf.leaf_dir
                    .parent()
                    .and_then(Path::file_name)
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| leaf.rel_posix.clone())
            });

        let check_res = match allowlist {
            Some(list) => validate_allowlisted_lsp_plugin(list, &parsed_name, &raw_manifest),
            None => validate_lsp_plugin_manifest_json(&parsed_name, &raw_manifest),
        };
        if let Err(err) = check_res {
            rejected.push(err.to_string());
            continue;
        }

        // 2. Collect ONLY the verified manifest and verified `lspServers` assets (never copying
        //    arbitrary files or directories wholesale!).
        let verified_files = match collect_verified_lsp_assets(
            &leaf.rel_posix,
            &leaf.leaf_dir,
            leaf.manifest_rel,
            &manifest_val,
            allowlist.is_some(),
        ) {
            Ok(files) => files,
            Err(reason) => {
                rejected.push(reason);
                continue;
            }
        };

        let dst_leaf = staged_plugin_cache.join(&leaf.rel_posix);
        stage_verified_plugin_files(&leaf.leaf_dir, &dst_leaf, &verified_files)?;
        guest_dirs.insert(format!(
            "{trimmed_guest_home}/.claude/plugins/cache/{}",
            leaf.rel_posix
        ));
    }

    Ok((guest_dirs.into_iter().collect(), rejected))
}

fn rel_posix_from_root(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

fn discover_plugin_leaves(
    root: &Path,
    current: &Path,
    out: &mut Vec<DiscoveredPluginLeaf>,
    rejected: &mut Vec<String>,
) {
    let rel_posix = rel_posix_from_root(root, current);

    // Check `.claude-plugin/plugin.json` strictly via `symlink_metadata` (never follow symlinks!).
    let dot_claude_plugin = current.join(".claude-plugin");
    if let Ok(dcp_meta) = fs::symlink_metadata(&dot_claude_plugin) {
        if dcp_meta.file_type().is_symlink() {
            rejected.push(format!(
                "plugin '{}': rejected symlink '.claude-plugin'",
                rel_posix
            ));
            return;
        }
        if dcp_meta.is_dir() {
            let manifest_a = dot_claude_plugin.join("plugin.json");
            if let Ok(ma_meta) = fs::symlink_metadata(&manifest_a) {
                if ma_meta.file_type().is_symlink() {
                    rejected.push(format!(
                        "plugin '{}': rejected symlink '.claude-plugin/plugin.json'",
                        rel_posix
                    ));
                    return;
                }
                if ma_meta.is_file() && !rel_posix.is_empty() {
                    out.push(DiscoveredPluginLeaf {
                        rel_posix,
                        leaf_dir: current.to_path_buf(),
                        manifest_rel: ".claude-plugin/plugin.json",
                        manifest_path: manifest_a,
                    });
                    return;
                }
            }
        }
    }

    // Check top-level `plugin.json` strictly via `symlink_metadata`.
    let manifest_b = current.join("plugin.json");
    if let Ok(mb_meta) = fs::symlink_metadata(&manifest_b) {
        if mb_meta.file_type().is_symlink() {
            rejected.push(format!(
                "plugin '{}': rejected symlink 'plugin.json'",
                rel_posix
            ));
            return;
        }
        if mb_meta.is_file() && !rel_posix.is_empty() {
            out.push(DiscoveredPluginLeaf {
                rel_posix,
                leaf_dir: current.to_path_buf(),
                manifest_rel: "plugin.json",
                manifest_path: manifest_b,
            });
            return;
        }
    }

    let Ok(entries) = fs::read_dir(current) else {
        return;
    };
    let mut child_entries: Vec<fs::DirEntry> = entries.flatten().collect();
    child_entries.sort_by_key(|e| e.file_name());

    for entry in child_entries {
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            rejected.push(format!(
                "plugin '{}': rejected symlink entry",
                rel_posix_from_root(root, &p)
            ));
            continue;
        }
        if meta.is_dir() {
            discover_plugin_leaves(root, &p, out, rejected);
        }
    }
}

fn audit_plugin_leaf_tree(
    plugin_rel: &str,
    leaf_root: &Path,
    current: &Path,
) -> Result<(), String> {
    let entries = fs::read_dir(current).map_err(|e| {
        format!(
            "plugin '{plugin_rel}': failed to read dir '{}': {e}",
            current.display()
        )
    })?;
    let mut sorted_entries: Vec<fs::DirEntry> = entries.flatten().collect();
    sorted_entries.sort_by_key(|e| e.file_name());

    for entry in sorted_entries {
        let path = entry.path();
        let entry_rel = rel_posix_from_root(leaf_root, &path);
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("plugin '{plugin_rel}': symlink_metadata failed on '{entry_rel}': {e}"))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "plugin '{plugin_rel}': rejected symlink '{entry_rel}'"
            ));
        }
        let name_lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
        if meta.is_dir() {
            if FORBIDDEN_PLUGIN_CAPABILITY_DIRS.contains(&name_lower.as_str()) {
                return Err(format!(
                    "plugin '{plugin_rel}': rejected undeclared capability directory '{entry_rel}'"
                ));
            }
            audit_plugin_leaf_tree(plugin_rel, leaf_root, &path)?;
        } else if meta.is_file() {
            if FORBIDDEN_PLUGIN_CAPABILITY_FILES.contains(&name_lower.as_str()) {
                return Err(format!(
                    "plugin '{plugin_rel}': rejected undeclared capability file '{entry_rel}'"
                ));
            }
        } else {
            return Err(format!(
                "plugin '{plugin_rel}': rejected special file '{entry_rel}'"
            ));
        }
    }
    Ok(())
}

fn collect_verified_lsp_assets(
    plugin_rel: &str,
    leaf_dir: &Path,
    manifest_rel: &str,
    manifest_val: &serde_json::Value,
    require_lsp_declaration: bool,
) -> Result<BTreeSet<String>, String> {
    let mut files = BTreeSet::new();
    files.insert(manifest_rel.to_string());

    let mut has_lsp_config = false;

    // Optional conventional `.lsp.json` at plugin root.
    let dot_lsp_path = leaf_dir.join(".lsp.json");
    if let Ok(meta) = fs::symlink_metadata(&dot_lsp_path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!(
                "plugin '{plugin_rel}': rejected non-regular or symlink '.lsp.json'"
            ));
        }
        has_lsp_config = true;
        files.insert(".lsp.json".to_string());
        collect_assets_from_lsp_config_file(plugin_rel, leaf_dir, ".lsp.json", &mut files)?;
    }

    if let Some(lsp_val) = manifest_val.get("lspServers") {
        has_lsp_config = true;
        match lsp_val {
            serde_json::Value::String(rel) => {
                let clean = resolve_required_plugin_rel_file(plugin_rel, leaf_dir, rel)?;
                files.insert(clean.clone());
                collect_assets_from_lsp_config_file(plugin_rel, leaf_dir, &clean, &mut files)?;
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    let Some(rel) = item.as_str() else {
                        return Err(format!(
                            "plugin '{plugin_rel}': lspServers array entries must be relative file path strings"
                        ));
                    };
                    let clean = resolve_required_plugin_rel_file(plugin_rel, leaf_dir, rel)?;
                    files.insert(clean.clone());
                    collect_assets_from_lsp_config_file(plugin_rel, leaf_dir, &clean, &mut files)?;
                }
            }
            serde_json::Value::Object(servers) => {
                collect_assets_from_lsp_servers_map(plugin_rel, leaf_dir, servers, &mut files)?;
            }
            _ => {
                return Err(format!(
                    "plugin '{plugin_rel}': lspServers must be an object, relative path string, or array of paths"
                ));
            }
        }
    }

    if require_lsp_declaration && !has_lsp_config {
        return Err(format!(
            "plugin '{plugin_rel}': manifest declares no lspServers or .lsp.json"
        ));
    }

    Ok(files)
}

fn collect_assets_from_lsp_config_file(
    plugin_rel: &str,
    leaf_dir: &Path,
    rel_file: &str,
    files: &mut BTreeSet<String>,
) -> Result<(), String> {
    let raw = fs::read_to_string(leaf_dir.join(rel_file)).map_err(|e| {
        format!("plugin '{plugin_rel}': failed to read lspServers config '{rel_file}': {e}")
    })?;
    let val: serde_json::Value = serde_json::from_str(&raw).map_err(|e| {
        format!("plugin '{plugin_rel}': invalid JSON in lspServers config '{rel_file}': {e}")
    })?;
    let Some(obj) = val.as_object() else {
        return Err(format!(
            "plugin '{plugin_rel}': lspServers config '{rel_file}' must be a JSON object"
        ));
    };
    collect_assets_from_lsp_servers_map(plugin_rel, leaf_dir, obj, files)
}

fn collect_assets_from_lsp_servers_map(
    plugin_rel: &str,
    leaf_dir: &Path,
    servers: &serde_json::Map<String, serde_json::Value>,
    files: &mut BTreeSet<String>,
) -> Result<(), String> {
    for (server_name, spec) in servers {
        let Some(spec_obj) = spec.as_object() else {
            continue;
        };
        if let Some(cmd) = spec_obj.get("command").and_then(serde_json::Value::as_str)
            && let Some(rel) = resolve_optional_plugin_local_asset(plugin_rel, leaf_dir, cmd)?
        {
            files.insert(rel);
        }
        if let Some(args) = spec_obj.get("args").and_then(serde_json::Value::as_array) {
            for arg in args {
                if let Some(arg_str) = arg.as_str()
                    && let Some(rel) =
                        resolve_optional_plugin_local_asset(plugin_rel, leaf_dir, arg_str)?
                {
                    files.insert(rel);
                }
            }
        }
        let _ = server_name;
    }
    Ok(())
}

fn resolve_optional_plugin_local_asset(
    plugin_rel: &str,
    leaf_dir: &Path,
    token: &str,
) -> Result<Option<String>, String> {
    let trimmed = token.trim();
    if let Some(rest) = trimmed
        .strip_prefix("${CLAUDE_PLUGIN_ROOT}/")
        .or_else(|| trimmed.strip_prefix("$CLAUDE_PLUGIN_ROOT/"))
    {
        return resolve_required_plugin_rel_file(plugin_rel, leaf_dir, rest).map(Some);
    }
    if let Some(rest) = trimmed.strip_prefix("./") {
        return resolve_required_plugin_rel_file(plugin_rel, leaf_dir, rest).map(Some);
    }
    if trimmed.contains("..") && (trimmed.contains('/') || trimmed.contains('\\')) {
        return Err(format!(
            "plugin '{plugin_rel}': rejected traversal path '{trimmed}' in lspServers"
        ));
    }
    Ok(None)
}

fn resolve_required_plugin_rel_file(
    plugin_rel: &str,
    leaf_dir: &Path,
    raw_rel: &str,
) -> Result<String, String> {
    let trimmed = raw_rel.trim().trim_start_matches("./");
    if trimmed.is_empty()
        || trimmed.starts_with('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(format!(
            "plugin '{plugin_rel}': invalid lspServers relative path '{raw_rel}'"
        ));
    }
    let mut parts = Vec::new();
    let mut cur = leaf_dir.to_path_buf();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!(
                "plugin '{plugin_rel}': rejected invalid path segment in '{raw_rel}'"
            ));
        }
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur).map_err(|e| {
            format!("plugin '{plugin_rel}': referenced lspServers asset '{raw_rel}' missing: {e}")
        })?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "plugin '{plugin_rel}': referenced lspServers asset '{raw_rel}' traverses a symlink"
            ));
        }
        parts.push(seg);
    }
    let final_meta = fs::symlink_metadata(&cur).map_err(|e| {
        format!("plugin '{plugin_rel}': referenced lspServers asset '{raw_rel}' missing: {e}")
    })?;
    if !final_meta.is_file() {
        return Err(format!(
            "plugin '{plugin_rel}': referenced lspServers asset '{raw_rel}' must be a regular file"
        ));
    }
    Ok(parts.join("/"))
}

fn stage_verified_plugin_files(
    leaf_dir: &Path,
    dst_leaf: &Path,
    verified_rel_files: &BTreeSet<String>,
) -> Result<(), std::io::Error> {
    if dst_leaf.exists() {
        fs::remove_dir_all(dst_leaf)?;
    }
    fs::create_dir_all(dst_leaf)?;
    for rel in verified_rel_files {
        let mut src = leaf_dir.to_path_buf();
        for seg in rel.split('/') {
            src.push(seg);
            let meta = fs::symlink_metadata(&src)?;
            if meta.file_type().is_symlink() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing to stage symlinked plugin asset '{rel}'"),
                ));
            }
        }
        let meta = fs::symlink_metadata(&src)?;
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to stage non-regular plugin asset '{rel}'"),
            ));
        }
        let dst = dst_leaf.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        let bytes = fs::read(&src)?;
        let mut f = fs::File::create(&dst)?;
        f.write_all(&bytes)?;
        let mode = (meta.permissions().mode() & 0o755).max(0o600);
        let _ = f.set_permissions(fs::Permissions::from_mode(mode));
    }
    Ok(())
}
