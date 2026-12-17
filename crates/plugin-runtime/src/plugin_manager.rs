use std::collections::{HashMap, HashSet};

use serde::Serialize;

use crate::config::RuntimeConfig;
use crate::manifest::{DiscoveredPlugin, ManifestError};

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PluginLifecycleState {
    Discovered,
    Validating,
    Loading,
    Enabled,
    Disabled,
    Updating,
    Incompatible,
    MissingDependency,
    Conflict,
    CircularDependency,
    Failed,
}

#[derive(Debug, Clone, Serialize)]
pub struct PluginHealth {
    pub id: String,
    pub name: String,
    pub version: String,
    pub enabled: bool,
    pub required: bool,
    pub state: PluginLifecycleState,
    pub issues: Vec<String>,
    pub dependencies: Vec<String>,
    pub conflicts: Vec<String>,
    pub category: String,
    pub tags: Vec<String>,
    pub permissions: Vec<String>,
}

fn version_parts(v: &str) -> Vec<u64> {
    v.trim_start_matches('v')
        .split('.')
        .map(|s| {
            s.chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse()
                .unwrap_or(0)
        })
        .collect()
}

/// Loose numeric semver comparison used by the catalog and compatibility gate.
pub fn version_at_least(version: &str, minimum: &str) -> bool {
    if minimum.trim().is_empty() {
        return true;
    }
    let a = version_parts(version);
    let b = version_parts(minimum);
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x > y;
        }
    }
    true
}

fn circular_dependencies(plugins: &[&DiscoveredPlugin]) -> HashSet<String> {
    let graph: HashMap<&str, Vec<&str>> = plugins
        .iter()
        .map(|p| {
            (
                p.manifest.id.as_str(),
                p.manifest.dependencies.iter().map(String::as_str).collect(),
            )
        })
        .collect();
    let mut cyclic = HashSet::new();
    for start in graph.keys() {
        let mut stack = vec![*start];
        let mut seen = HashSet::new();
        while let Some(id) = stack.pop() {
            if !seen.insert(id) {
                continue;
            }
            for dep in graph.get(id).cloned().unwrap_or_default() {
                if dep == *start {
                    cyclic.insert((*start).to_string());
                }
                if graph.contains_key(dep) {
                    stack.push(dep);
                }
            }
        }
    }
    cyclic
}

/// Evaluates every discovered plugin against the enabled set, declared dependencies,
/// conflicts and minimum patcher version. It does not load code: loading state is
/// reported by the runtime after validation passes.
pub fn analyze_plugins(
    discovered: &[Result<DiscoveredPlugin, ManifestError>],
    cfg: &RuntimeConfig,
    patcher_version: &str,
) -> Vec<PluginHealth> {
    let valid: Vec<&DiscoveredPlugin> = discovered.iter().filter_map(|r| r.as_ref().ok()).collect();
    let ids: HashSet<&str> = valid.iter().map(|p| p.manifest.id.as_str()).collect();
    let cyclic = circular_dependencies(&valid);
    let enabled_ids: HashSet<&str> = valid
        .iter()
        .filter(|p| {
            cfg.is_enabled_with_default(&p.manifest.id, p.manifest.default_enabled())
                || p.manifest.required
        })
        .map(|p| p.manifest.id.as_str())
        .collect();
    let mut out = Vec::new();
    for item in discovered {
        match item {
            Err(err) => out.push(PluginHealth {
                id: "<invalid>".into(),
                name: "<invalid>".into(),
                version: "0.0.0".into(),
                enabled: false,
                required: false,
                state: PluginLifecycleState::Failed,
                issues: vec![err.to_string()],
                dependencies: Vec::new(),
                conflicts: Vec::new(),
                category: String::new(),
                tags: Vec::new(),
                permissions: Vec::new(),
            }),
            Ok(plugin) => {
                let m = &plugin.manifest;
                let enabled = cfg.is_enabled_with_default(&m.id, m.default_enabled()) || m.required;
                let mut issues = Vec::new();
                let mut missing = Vec::new();
                for dep in &m.dependencies {
                    if !ids.contains(dep.as_str()) {
                        missing.push(format!("missing dependency {dep}"));
                    } else if !enabled_ids.contains(dep.as_str()) && enabled {
                        missing.push(format!("dependency {dep} is disabled"));
                    }
                }
                let conflicts: Vec<String> = m
                    .conflicts
                    .iter()
                    .filter(|id| enabled_ids.contains(id.as_str()) && *id != &m.id)
                    .map(|id| format!("conflicts with enabled plugin {id}"))
                    .collect();
                issues.extend(missing.clone());
                issues.extend(conflicts.clone());
                if cyclic.contains(&m.id) {
                    issues.push("circular dependency chain".into());
                }
                for minimum in [&m.min_patcher_version, &m.min_phoenix] {
                    if !version_at_least(patcher_version, minimum) {
                        issues.push(format!(
                            "requires Ashwing {} or newer",
                            minimum
                        ));
                    }
                }
                if !crate::manifest::platform_supported(&m.platforms) {
                    issues.push(format!(
                        "unsupported platform (declared: {})",
                        m.platforms.join(", ")
                    ));
                }
                let incompatible = !version_at_least(patcher_version, &m.min_patcher_version)
                    || !version_at_least(patcher_version, &m.min_phoenix)
                    || !crate::manifest::platform_supported(&m.platforms);
                let state = if !enabled && !m.required {
                    PluginLifecycleState::Disabled
                } else if incompatible {
                    PluginLifecycleState::Incompatible
                } else if cyclic.contains(&m.id) {
                    PluginLifecycleState::CircularDependency
                } else if !missing.is_empty() {
                    PluginLifecycleState::MissingDependency
                } else if !conflicts.is_empty() {
                    PluginLifecycleState::Conflict
                } else {
                    PluginLifecycleState::Enabled
                };
                out.push(PluginHealth {
                    id: m.id.clone(),
                    name: m.name.clone(),
                    version: m.version.clone(),
                    enabled,
                    required: m.required,
                    state,
                    issues,
                    dependencies: m.dependencies.clone(),
                    conflicts: m.conflicts.clone(),
                    category: m.category.clone(),
                    tags: m.tags.clone(),
                    permissions: m.permissions.clone(),
                });
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

pub fn can_enable(health: &PluginHealth) -> bool {
    matches!(
        health.state,
        PluginLifecycleState::Enabled
            | PluginLifecycleState::Disabled
            | PluginLifecycleState::Discovered
    ) && health
        .issues
        .iter()
        .all(|issue| !issue.starts_with("missing dependency") && !issue.starts_with("conflicts"))
}

/// Moves an installed plugin package into the hidden `.trash` directory and
/// removes its explicit enable/disable state. Plugin storage and settings are
/// user data and stay in place; they can be cleared separately.
pub fn uninstall_plugin(
    plugins_dir: &std::path::Path,
    cfg: &mut RuntimeConfig,
    plugin_id: &str,
) -> Result<std::path::PathBuf, String> {
    crate::manifest::validate_plugin_id(plugin_id).map_err(|e| e.to_string())?;
    let discovered = crate::manifest::discover_plugins(plugins_dir);
    let mut target = None;
    let mut dependents = Vec::new();
    for plugin in discovered.into_iter().flatten() {
        if plugin.manifest.id == plugin_id {
            target = Some(plugin);
        } else if plugin.manifest.dependencies.iter().any(|dep| dep == plugin_id) {
            dependents.push(plugin.manifest.id.clone());
        }
    }
    let Some(target) = target else {
        return Err(format!("plugin '{plugin_id}' is not installed"));
    };
    if target.manifest.required {
        return Err(format!("plugin '{plugin_id}' is required and cannot be uninstalled"));
    }
    if !dependents.is_empty() {
        return Err(format!(
            "plugin '{plugin_id}' is required by {}; uninstall those first",
            dependents.join(", ")
        ));
    }
    let trash = plugins_dir.join(".trash");
    std::fs::create_dir_all(&trash).map_err(|e| format!("create trash directory: {e}"))?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut destination = trash.join(format!("{plugin_id}-{stamp}"));
    for index in 1..100 {
        if !destination.exists() {
            break;
        }
        destination = trash.join(format!("{plugin_id}-{stamp}-{index}"));
    }
    std::fs::rename(&target.root_dir, &destination)
        .map_err(|e| format!("move plugin to trash: {e}"))?;
    cfg.disabled_plugins.retain(|id| id != plugin_id);
    cfg.enabled_plugins.retain(|id| id != plugin_id);
    Ok(destination)
}

/// Restores the newest quarantined copy of a plugin previously moved by
/// `uninstall_plugin`. Existing installed packages are never overwritten.
pub fn restore_uninstalled_plugin(
    plugins_dir: &std::path::Path,
    plugin_id: &str,
) -> Result<std::path::PathBuf, String> {
    crate::manifest::validate_plugin_id(plugin_id).map_err(|e| e.to_string())?;
    let destination = plugins_dir.join(plugin_id);
    if destination.exists() {
        return Err(format!("plugin '{plugin_id}' is already installed"));
    }
    let trash = plugins_dir.join(".trash");
    let mut candidates: Vec<std::path::PathBuf> = std::fs::read_dir(&trash)
        .map_err(|_| format!("no quarantined copy exists for plugin '{plugin_id}'"))?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_dir()
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name == plugin_id || name.starts_with(&format!("{plugin_id}-")))
                && path.join("plugin.json").is_file()
        })
        .collect();
    candidates.sort();
    let Some(source) = candidates.pop() else {
        return Err(format!("no quarantined copy exists for plugin '{plugin_id}'"));
    };
    std::fs::rename(&source, &destination)
        .map_err(|e| format!("restore plugin from trash: {e}"))?;
    Ok(destination)
}

/// Lists the newest quarantined package for each plugin id, newest-copy ordering
/// matching `restore_uninstalled_plugin`.
pub fn restorable_plugins(plugins_dir: &std::path::Path) -> Vec<DiscoveredPlugin> {
    let trash = plugins_dir.join(".trash");
    let mut candidates: Vec<std::path::PathBuf> = std::fs::read_dir(&trash)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| path.is_dir() && path.join("plugin.json").is_file())
                .collect()
        })
        .unwrap_or_default();
    candidates.sort();
    let mut newest = std::collections::BTreeMap::new();
    for path in candidates {
        if let Ok(plugin) = crate::manifest::load_manifest(&path) {
            newest.insert(plugin.manifest.id.clone(), plugin);
        }
    }
    let mut out: Vec<_> = newest.into_values().collect();
    out.sort_by(|a, b| a.manifest.name.cmp(&b.manifest.name));
    out
}

/// Applies a bulk enable/disable request while preserving required plugins and
/// skipping entries blocked by dependency/conflict validation. Returns skipped ids.
pub fn bulk_set_enabled(
    cfg: &mut RuntimeConfig,
    health: &[PluginHealth],
    enabled: bool,
) -> Vec<String> {
    let mut skipped = Vec::new();
    for plugin in health {
        if plugin.id == "<invalid>" {
            continue;
        }
        if enabled && !can_enable(plugin) {
            skipped.push(plugin.id.clone());
            continue;
        }
        if !enabled && plugin.required {
            skipped.push(plugin.id.clone());
            continue;
        }
        cfg.set_enabled(&plugin.id, enabled);
    }
    skipped
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{HookKind, PluginManifest};

    fn plugin(id: &str, deps: &[&str], conflicts: &[&str]) -> DiscoveredPlugin {
        DiscoveredPlugin {
            manifest: PluginManifest {
                id: id.into(),
                name: id.into(),
                version: "1.0.0".into(),
                description: String::new(),
                entry: "index.js".into(),
                hooks: Vec::<HookKind>::new(),
                tags: Vec::new(),
                permissions: Vec::new(),
                settings: Vec::new(),
                author: String::new(),
                category: String::new(),
                dependencies: deps.iter().map(|s| s.to_string()).collect(),
                conflicts: conflicts.iter().map(|s| s.to_string()).collect(),
                min_patcher_version: String::new(),
                required: false,
                ..Default::default()
            },
            root_dir: std::path::PathBuf::new(),
            entry_path: std::path::PathBuf::new(),
        }
    }

    #[test]
    fn detects_missing_dependency_conflict_and_cycle() {
        let a = plugin("a", &["b"], &[]);
        let b = plugin("b", &["a"], &[]);
        let c = plugin("c", &["missing"], &["a"]);
        let items = vec![Ok(a), Ok(b), Ok(c)];
        let cfg = RuntimeConfig::default();
        let health = analyze_plugins(&items, &cfg, "1.0.0");
        assert!(
            health
                .iter()
                .any(|p| p.state == PluginLifecycleState::CircularDependency)
        );
        assert!(
            health
                .iter()
                .any(|p| p.state == PluginLifecycleState::MissingDependency)
        );
        assert!(
            health
                .iter()
                .any(|p| p.issues.iter().any(|i| i.contains("conflicts")))
        );
    }

    #[test]
    fn version_gate_is_loose_numeric_semver() {
        assert!(version_at_least("1.2.0", "1.2"));
        assert!(version_at_least("2.0", "1.9"));
        assert!(!version_at_least("1.1", "1.2"));
    }

    fn write_test_plugin(plugins_dir: &std::path::Path, id: &str, required: bool, deps: &[&str]) {
        let dir = plugins_dir.join(id);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("index.js"), "phoenix.events.on('x', () => {});").unwrap();
        std::fs::write(
            dir.join("plugin.json"),
            serde_json::json!({
                "id": id,
                "name": id,
                "version": "1.0.0",
                "entry": "index.js",
                "required": required,
                "dependencies": deps,
            })
            .to_string(),
        )
        .unwrap();
    }

    #[test]
    fn uninstall_quarantines_package_and_preserves_user_data() {
        let root = std::env::temp_dir().join(format!("phoenix-uninstall-test-{}", std::process::id()));
        let plugins_dir = root.join("plugins");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&plugins_dir).unwrap();
        write_test_plugin(&plugins_dir, "target", false, &[]);
        write_test_plugin(&plugins_dir, "dependent", false, &["target"]);
        let mut cfg = RuntimeConfig::default();
        cfg.set_enabled("target", true);
        assert!(uninstall_plugin(&plugins_dir, &mut cfg, "target").unwrap_err().contains("required by"));
        std::fs::remove_dir_all(plugins_dir.join("dependent")).unwrap();
        let trashed = uninstall_plugin(&plugins_dir, &mut cfg, "target").unwrap();
        assert!(trashed.starts_with(plugins_dir.join(".trash")));
        assert!(trashed.join("plugin.json").is_file());
        assert!(!plugins_dir.join("target").exists());
        assert!(!cfg.enabled_plugins.iter().any(|id| id == "target"));
        assert!(crate::manifest::discover_plugins(&plugins_dir).is_empty());
        assert!(restorable_plugins(&plugins_dir).iter().any(|plugin| plugin.manifest.id == "target"));
        let restored = restore_uninstalled_plugin(&plugins_dir, "target").unwrap();
        assert_eq!(restored, plugins_dir.join("target"));
        assert!(restored.join("plugin.json").is_file());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn required_plugins_cannot_be_uninstalled() {
        let root = std::env::temp_dir().join(format!("phoenix-uninstall-required-{}", std::process::id()));
        let plugins_dir = root.join("plugins");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&plugins_dir).unwrap();
        write_test_plugin(&plugins_dir, "core", true, &[]);
        let mut cfg = RuntimeConfig::default();
        assert!(uninstall_plugin(&plugins_dir, &mut cfg, "core").unwrap_err().contains("required"));
        assert!(plugins_dir.join("core").join("plugin.json").is_file());
        let _ = std::fs::remove_dir_all(&root);
    }
}
