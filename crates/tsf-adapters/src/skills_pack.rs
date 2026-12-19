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

/// Stage ONLY explicitly allowlisted, manifest-verified `lspServers`-only plugins from
/// `host_plugin_cache` into `staged_plugin_cache` (Spec §4.5, ADR-0018).
///
/// Returns `(guest_plugin_dirs, rejected_diagnostics)`. Any plugin not listed in
/// `allowlist.allowed` or declaring `skills`, `hooks`, `agents`, `commands`, or `mcpServers`
/// in its `plugin.json` is strictly excluded.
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
/// still strictly rejects any plugin declaring `skills`, `hooks`, `agents`, `commands`, or
/// `mcpServers`, while permitting manifest-verified capability-free / `lspServers`-only plugins.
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

fn stage_filtered_plugins_inner(
    host_plugin_cache: &Path,
    staged_plugin_cache: &Path,
    guest_runner_home: &str,
    allowlist: Option<&LspPluginsConfig>,
) -> Result<(Vec<String>, Vec<String>), SkillPackError> {
    let mut leaves = Vec::new();
    discover_plugin_leaves(host_plugin_cache, host_plugin_cache, &mut leaves);
    leaves.sort_by(|a, b| a.0.cmp(&b.0));

    let mut guest_dirs = BTreeSet::new();
    let mut rejected = Vec::new();
    let trimmed_guest_home = guest_runner_home.trim_end_matches('/');

    for (rel_posix, leaf_dir, manifest_path) in leaves {
        let raw_manifest = match fs::read_to_string(&manifest_path) {
            Ok(s) => s,
            Err(err) => {
                rejected.push(format!("plugin '{rel_posix}': unreadable manifest: {err}"));
                continue;
            }
        };
        let parsed_name = serde_json::from_str::<serde_json::Value>(&raw_manifest)
            .ok()
            .and_then(|v| v.get("name").and_then(serde_json::Value::as_str).map(str::to_string))
            .unwrap_or_else(|| {
                leaf_dir
                    .parent()
                    .and_then(Path::file_name)
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| rel_posix.clone())
            });

        let check_res = match allowlist {
            Some(list) => validate_allowlisted_lsp_plugin(list, &parsed_name, &raw_manifest),
            None => validate_lsp_plugin_manifest_json(&parsed_name, &raw_manifest),
        };
        if let Err(err) = check_res {
            rejected.push(err.to_string());
            continue;
        }

        let dst_leaf = staged_plugin_cache.join(&rel_posix);
        copy_plugin_leaf_deref(&leaf_dir, &dst_leaf)?;
        guest_dirs.insert(format!(
            "{trimmed_guest_home}/.claude/plugins/cache/{rel_posix}"
        ));
    }

    Ok((guest_dirs.into_iter().collect(), rejected))
}

fn discover_plugin_leaves(
    root: &Path,
    current: &Path,
    out: &mut Vec<(String, PathBuf, PathBuf)>,
) {
    let manifest_a = current.join(".claude-plugin").join("plugin.json");
    let manifest_b = current.join("plugin.json");
    let manifest = if manifest_a.is_file() {
        Some(manifest_a)
    } else if manifest_b.is_file() {
        Some(manifest_b)
    } else {
        None
    };

    if let Some(manifest_path) = manifest {
        if let Ok(rel) = current.strip_prefix(root) {
            let rel_posix = rel
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            if !rel_posix.is_empty() {
                out.push((rel_posix, current.to_path_buf(), manifest_path));
            }
        }
        return;
    }

    let Ok(entries) = fs::read_dir(current) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            discover_plugin_leaves(root, &p, out);
        }
    }
}

fn copy_plugin_leaf_deref(src: &Path, dst: &Path) -> Result<(), std::io::Error> {
    let mut visited = BTreeSet::new();
    copy_plugin_leaf_inner(src, dst, &mut visited)
}

fn copy_plugin_leaf_inner(
    src: &Path,
    dst: &Path,
    visited: &mut BTreeSet<PathBuf>,
) -> Result<(), std::io::Error> {
    let Ok(canonical) = fs::canonicalize(src) else {
        return Ok(());
    };
    if !visited.insert(canonical.clone()) {
        return Ok(());
    }
    fs::create_dir_all(dst)?;
    let Ok(entries) = fs::read_dir(&canonical) else {
        visited.remove(&canonical);
        return Ok(());
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(name_str.as_ref(), ".git" | "node_modules" | ".DS_Store") {
            continue;
        }
        let child_src = entry.path();
        let child_dst = dst.join(&name);
        let Ok(meta) = fs::metadata(&child_src) else {
            continue;
        };
        if meta.is_dir() {
            copy_plugin_leaf_inner(&child_src, &child_dst, visited)?;
        } else if meta.is_file() {
            fs::copy(&child_src, &child_dst)?;
            let mode = meta.permissions().mode() & 0o755;
            let _ = fs::set_permissions(&child_dst, fs::Permissions::from_mode(mode.max(0o600)));
        }
    }
    visited.remove(&canonical);
    Ok(())
}
