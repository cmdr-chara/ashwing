use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("failed to read manifest at {path}: {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid manifest JSON at {path}: {source}")]
    Parse {
        path: String,
        #[source]
        source: serde_json::Error,
    },
    #[error("invalid plugin id '{0}': must be non-empty alphanumeric/hyphen/underscore")]
    InvalidId(String),
    #[error("plugin entry escapes plugin directory: {0}")]
    InvalidEntry(String),
    #[error("invalid manifest: {0}")]
    Validation(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HookKind {
    Lifecycle,
    Gateway,
    Http,
    Ui,
}


/// Runtime capabilities currently recognized by Phoenix. Unknown entries are
/// treated as validation errors because a typo otherwise silently disables a
/// feature the plugin asked for.
pub const KNOWN_PERMISSIONS: &[&str] = &[
    "http",
    "storage",
    "gateway",
    "gateway-send",
    "hooks",
    "discord",
    "messages",
    "commands",
    "native",
    "notifications",
    "ui",
    "scheduler",
    "themes",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_entry")]
    pub entry: String,
    #[serde(default)]
    pub hooks: Vec<HookKind>,
    /// Free-form labels for the plugin list's tag filter.
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub author: String,
    /// Optional HTTPS project link shown in the plugin list.
    #[serde(default)]
    pub website: String,
    /// Optional Discord invite code or URL shown in the plugin list.
    #[serde(default)]
    pub invite: String,
    /// Extra warning shown with the plugin metadata.
    #[serde(default)]
    pub warning: String,
    /// Whether the plugin starts enabled after install. Only `false` is
    /// meaningful; omit the field for the normal enabled default.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Declares that changes to this plugin apply only after a client restart.
    #[serde(default)]
    pub restart: bool,
    /// Oldest Ashwing version able to load this package. `minSunbird`
    /// is accepted as a compatibility alias for packages ported from Sunbird.
    #[serde(default, rename = "minPhoenix", alias = "min_phoenix", alias = "minSunbird")]
    pub min_phoenix: String,
    /// Platform names (`desktop`, `macos`, `linux`, `windows`, optionally with
    /// a CPU suffix such as `macos-arm64`). Accepts one string or an array;
    /// empty means every supported desktop platform.
    #[serde(
        rename = "platform",
        default,
        deserialize_with = "deserialize_platforms",
        serialize_with = "serialize_platforms"
    )]
    pub platforms: Vec<String>,
    /// Capabilities the plugin needs: "http" (network access), "storage"
    /// (persistent key-value store), "gateway" (gateway event hooks),
    /// "messages" (read-only message cache), "native" (plugin-bundled
    /// native libraries) and "scheduler" (persistent delayed/repeating
    /// automation events). Capabilities not declared here are denied at runtime.
    #[serde(default)]
    pub permissions: Vec<String>,
    /// Settings the plugin reads with `phoenix.getConfig()`, shown in the settings UI.
    #[serde(default)]
    pub settings: Vec<SettingDef>,
    /// Coarse grouping used by the plugin manager filters.
    #[serde(default)]
    pub category: String,
    /// Plugin ids that must be installed and enabled before this plugin can load.
    #[serde(default)]
    pub dependencies: Vec<String>,
    /// Plugin ids that must not be enabled together with this plugin.
    #[serde(default)]
    pub conflicts: Vec<String>,
    /// Minimum Ashwing version required by the plugin (loose numeric semver).
    #[serde(default)]
    pub min_patcher_version: String,
    /// Required plugins cannot be disabled by bulk actions.
    #[serde(default)]
    pub required: bool,
}

impl Default for PluginManifest {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            version: String::new(),
            description: String::new(),
            entry: default_entry(),
            hooks: Vec::new(),
            tags: Vec::new(),
            author: String::new(),
            website: String::new(),
            invite: String::new(),
            warning: String::new(),
            enabled: None,
            restart: false,
            min_phoenix: String::new(),
            platforms: Vec::new(),
            permissions: Vec::new(),
            settings: Vec::new(),
            category: String::new(),
            dependencies: Vec::new(),
            conflicts: Vec::new(),
            min_patcher_version: String::new(),
            required: false,
        }
    }
}

impl PluginManifest {
    pub fn default_enabled(&self) -> bool {
        self.enabled != Some(false)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SettingKind {
    Boolean,
    String,
    Number,
    Integer,
    Select,
    MultiSelect,
    Slider,
    Color,
    Keybind,
    File,
    Directory,
    TextArea,
    Secret,
    Button,
    Section,
    Custom,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelectOption {
    pub label: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingDef {
    pub key: String,
    #[serde(rename = "type")]
    pub kind: SettingKind,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub default: serde_json::Value,
    /// Choices for `select`/`multi_select` settings; each value is a string the
    /// plugin reads back with `phoenix.getConfig()`.
    #[serde(default)]
    pub options: Vec<SelectOption>,
    #[serde(default)]
    pub min: Option<f64>,
    #[serde(default)]
    pub max: Option<f64>,
    #[serde(default)]
    pub step: Option<f64>,
    #[serde(default)]
    pub placeholder: String,
    /// Stable setting key of the same plugin that must be truthy for this row to be visible.
    #[serde(default)]
    pub visible_if: String,
    /// Whether changing this setting requires a client restart rather than a hot reload.
    #[serde(default)]
    pub requires_restart: bool,
}

fn deserialize_platforms<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_json::Value>::deserialize(deserializer)?.unwrap_or_default();
    match value {
        serde_json::Value::Null => Ok(Vec::new()),
        serde_json::Value::String(one) => Ok(vec![one]),
        serde_json::Value::Array(items) => items
            .into_iter()
            .map(|item| match item {
                serde_json::Value::String(item) => Ok(item),
                other => Err(serde::de::Error::custom(format!(
                    "platform entries must be strings, got {other}"
                ))),
            })
            .collect(),
        other => Err(serde::de::Error::custom(format!(
            "platform must be a string or string array, got {other}"
        ))),
    }
}

fn serialize_platforms<S>(platforms: &[String], serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    platforms.serialize(serializer)
}

fn normalized_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        arch => arch,
    }
}

fn current_os() -> &'static str {
    if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        std::env::consts::OS
    }
}

fn platform_token_matches(token: &str) -> bool {
    let token = token.trim().to_ascii_lowercase();
    if token.is_empty() {
        return false;
    }
    if token == "desktop" {
        return matches!(current_os(), "windows" | "linux" | "macos");
    }
    if token == "mobile" {
        return false;
    }
    if token == current_os() {
        return true;
    }
    let os_arch = format!("{}-{}", current_os(), normalized_arch());
    if token == os_arch {
        return true;
    }
    // Accept both common spellings for 64-bit ARM in suffixes.
    normalized_arch() == "arm64" && token == format!("{}-aarch64", current_os())
}

fn parse_dotted_version(version: &str) -> Option<Vec<u64>> {
    let version = version.trim().trim_start_matches('v').split('-').next()?;
    if version.is_empty() {
        return None;
    }
    version.split('.').map(str::parse).collect::<Result<Vec<_>, _>>().ok()
}

/// Compares two dotted numeric versions, treating missing components as zero.
pub fn version_at_least(current: &str, minimum: &str) -> bool {
    let Some(current) = parse_dotted_version(current) else {
        return false;
    };
    let Some(minimum) = parse_dotted_version(minimum) else {
        return false;
    };
    let len = current.len().max(minimum.len());
    for index in 0..len {
        let left = current.get(index).copied().unwrap_or(0);
        let right = minimum.get(index).copied().unwrap_or(0);
        if left != right {
            return left > right;
        }
    }
    true
}

/// Whether at least one manifest platform selector matches this client. Empty
/// selectors mean all platforms.
pub fn platform_supported(platforms: &[String]) -> bool {
    platforms.is_empty() || platforms.iter().any(|token| platform_token_matches(token))
}

fn default_entry() -> String {
    "index.js".to_string()
}

#[derive(Debug, Clone, Serialize)]
pub struct DiscoveredPlugin {
    pub manifest: PluginManifest,
    pub root_dir: PathBuf,
    pub entry_path: PathBuf,
}

pub fn validate_plugin_id(id: &str) -> Result<(), ManifestError> {
    let valid = !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !valid {
        return Err(ManifestError::InvalidId(id.to_string()));
    }
    Ok(())
}

pub fn validate_manifest(manifest: &PluginManifest) -> Result<(), ManifestError> {
    validate_plugin_id(&manifest.id)?;
    if manifest.name.trim().is_empty() {
        return Err(ManifestError::Validation("name must not be empty".into()));
    }
    if manifest.version.trim().is_empty() {
        return Err(ManifestError::Validation(
            "version must not be empty".into(),
        ));
    }
    for permission in &manifest.permissions {
        if !KNOWN_PERMISSIONS.contains(&permission.as_str()) {
            return Err(ManifestError::Validation(format!(
                "unknown permission '{permission}'"
            )));
        }
    }
    for dependency in manifest
        .dependencies
        .iter()
        .chain(manifest.conflicts.iter())
    {
        validate_plugin_id(dependency)?;
    }
    let mut keys = std::collections::HashSet::new();
    for setting in &manifest.settings {
        if setting.key.is_empty()
            || setting.key.len() > 80
            || !setting
                .key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(ManifestError::Validation(format!(
                "invalid setting key '{}'",
                setting.key
            )));
        }
        if !keys.insert(setting.key.clone()) {
            return Err(ManifestError::Validation(format!(
                "duplicate setting key '{}'",
                setting.key
            )));
        }
        if matches!(setting.kind, SettingKind::Select | SettingKind::MultiSelect)
            && setting.options.is_empty()
        {
            return Err(ManifestError::Validation(format!(
                "select setting '{}' has no options",
                setting.key
            )));
        }
        if let (Some(min), Some(max)) = (setting.min, setting.max)
            && min > max
        {
            return Err(ManifestError::Validation(format!(
                "setting '{}' has min greater than max",
                setting.key
            )));
        }
        if matches!(setting.kind, SettingKind::Slider)
            && (setting.min.is_none() || setting.max.is_none())
        {
            return Err(ManifestError::Validation(format!(
                "slider setting '{}' requires min and max",
                setting.key
            )));
        }
    }
    Ok(())
}

pub fn load_manifest(plugin_dir: &Path) -> Result<DiscoveredPlugin, ManifestError> {
    let manifest_path = plugin_dir.join("plugin.json");
    let raw = fs::read_to_string(&manifest_path).map_err(|source| ManifestError::Io {
        path: manifest_path.display().to_string(),
        source,
    })?;
    let manifest: PluginManifest =
        serde_json::from_str(&raw).map_err(|source| ManifestError::Parse {
            path: manifest_path.display().to_string(),
            source,
        })?;
    validate_manifest(&manifest)?;

    let entry_rel = Path::new(&manifest.entry);
    if entry_rel.is_absolute()
        || entry_rel
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(ManifestError::InvalidEntry(manifest.entry.clone()));
    }

    let entry_path = plugin_dir.join(entry_rel);
    Ok(DiscoveredPlugin {
        manifest,
        root_dir: plugin_dir.to_path_buf(),
        entry_path,
    })
}

/// Consistency checks beyond JSON/schema parsing. Returns human-readable
/// errors; an empty vector means the package is installable by this runtime.
pub fn validate_plugin_package(plugin: &DiscoveredPlugin) -> Vec<String> {
    let mut errors = Vec::new();
    if !plugin.entry_path.is_file() {
        errors.push(format!(
            "entry '{}' does not exist",
            plugin.manifest.entry
        ));
    }
    for permission in &plugin.manifest.permissions {
        if !KNOWN_PERMISSIONS.contains(&permission.as_str()) {
            errors.push(format!(
                "unknown permission '{permission}' (known: {})",
                KNOWN_PERMISSIONS.join(", ")
            ));
        }
    }
    let mut setting_keys = std::collections::HashSet::new();
    for setting in &plugin.manifest.settings {
        if setting.key.trim().is_empty() {
            errors.push("setting key must not be empty".into());
        }
        if !setting_keys.insert(setting.key.clone()) {
            errors.push(format!("duplicate setting key '{}'", setting.key));
        }
        match setting.kind {
            SettingKind::Boolean if !setting.default.is_boolean() => {
                errors.push(format!("setting '{}' default must be boolean", setting.key));
            }
            SettingKind::Number if !setting.default.is_number() => {
                errors.push(format!("setting '{}' default must be a number", setting.key));
            }
            SettingKind::String if !setting.default.is_string() => {
                errors.push(format!("setting '{}' default must be a string", setting.key));
            }
            SettingKind::Select => {
                if setting.options.is_empty() {
                    errors.push(format!("select setting '{}' has no options", setting.key));
                }
                if let Some(default) = setting.default.as_str()
                    && !setting.options.iter().any(|option| option.value == default)
                {
                    errors.push(format!(
                        "select setting '{}' default is not one of its option values",
                        setting.key
                    ));
                }
            }
            _ => {}
        }
    }
    if !plugin.manifest.min_phoenix.trim().is_empty()
        && parse_dotted_version(&plugin.manifest.min_phoenix).is_none()
    {
        errors.push(format!(
            "minPhoenix '{}' is not a dotted numeric version",
            plugin.manifest.min_phoenix
        ));
    }
    errors
}

pub fn discover_plugins(plugins_dir: &Path) -> Vec<Result<DiscoveredPlugin, ManifestError>> {
    let Ok(entries) = fs::read_dir(plugins_dir) else {
        return Vec::new();
    };
    let mut dirs: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.is_dir()
                && p.file_name().is_some_and(|name| !name.to_string_lossy().starts_with('.'))
                && p.join("plugin.json").is_file()
        })
        .collect();
    dirs.sort();
    dirs.into_iter().map(|dir| load_manifest(&dir)).collect()
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_field_accepts_string_or_array() {
        let one: PluginManifest = serde_json::from_str(
            r#"{"id":"x","name":"X","version":"1","platform":"desktop"}"#,
        )
        .unwrap();
        assert_eq!(one.platforms, vec!["desktop"]);
        let many: PluginManifest = serde_json::from_str(
            r#"{"id":"x","name":"X","version":"1","platform":["macos","linux"]}"#,
        )
        .unwrap();
        assert_eq!(many.platforms, vec!["macos", "linux"]);
    }

    #[test]
    fn minimum_loader_versions_parse_and_compare() {
        assert!(version_at_least("1.2.3", "1.2"));
        assert!(version_at_least("1.2.3", "v1.2.3-beta"));
        assert!(!version_at_least("1.2.3", "1.2.4"));
        assert!(!version_at_least("1.2.3", "2026.1"));
        assert!(!version_at_least("1.2.3", "bogus"));
        let compat: PluginManifest = serde_json::from_str(
            r#"{"id":"x","name":"X","version":"1","minSunbird":"2026.11.27"}"#,
        )
        .unwrap();
        assert_eq!(compat.min_phoenix, "2026.11.27");
    }

    #[test]
    fn package_validation_catches_unknown_permissions_and_bad_settings() {
        let root = std::env::temp_dir().join(format!("phoenix-manifest-validate-test-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join("plugin.json"),
            r#"{"id":"bad","name":"Bad","version":"1","entry":"index.js","permissions":["storage"],"settings":[{"key":"x","type":"boolean","default":"yes"}]}"#,
        )
        .unwrap();
        let mut plugin = load_manifest(&root).unwrap();
        plugin.manifest.permissions = vec!["gatewaay".into()];
        let errors = validate_plugin_package(&plugin);
        assert!(errors.iter().any(|error| error.contains("entry 'index.js'")));
        assert!(errors.iter().any(|error| error.contains("unknown permission")));
        assert!(errors.iter().any(|error| error.contains("default must be boolean")));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn platform_matching_includes_desktop_and_arch_aliases() {
        assert!(platform_supported(&[]));
        assert!(platform_supported(&["desktop".into()]));
        assert!(platform_supported(&[current_os().into()]));
        assert!(platform_supported(&[format!("{}-{}", current_os(), normalized_arch())]));
        assert!(!platform_supported(&["mobile".into()]));
        assert!(!platform_supported(&["definitely-not-this-os".into()]));
    }

    #[test]
    fn discovery_ignores_hidden_install_directories() {
        let root = std::env::temp_dir().join(format!("phoenix-manifest-hidden-test-{}", std::process::id()));
        let visible = root.join("visible");
        let hidden = root.join(".install-hidden");
        std::fs::create_dir_all(&visible).unwrap();
        std::fs::create_dir_all(&hidden).unwrap();
        for dir in [&visible, &hidden] {
            std::fs::write(
                dir.join("plugin.json"),
                r#"{"id":"x","name":"X","version":"1","entry":"index.js"}"#,
            )
            .unwrap();
            std::fs::write(dir.join("index.js"), "").unwrap();
        }
        let found = discover_plugins(&root);
        assert_eq!(found.len(), 1);
        assert!(found[0].as_ref().unwrap().root_dir.ends_with("visible"));
        let _ = std::fs::remove_dir_all(&root);
    }

}
