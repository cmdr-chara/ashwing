use serde::Serialize;

use crate::config::RuntimeConfig;
use crate::manifest::{PluginManifest, SettingDef, SettingKind};

#[derive(Debug, Clone, Serialize)]
pub struct SettingIssue {
    pub plugin: String,
    pub key: String,
    pub message: String,
}

fn type_valid(kind: SettingKind, value: &serde_json::Value) -> bool {
    match kind {
        SettingKind::Boolean => value.is_boolean(),
        SettingKind::String
        | SettingKind::Color
        | SettingKind::Keybind
        | SettingKind::File
        | SettingKind::Directory
        | SettingKind::TextArea
        | SettingKind::Secret
        | SettingKind::Custom => value.is_string() || value.is_null(),
        SettingKind::Number | SettingKind::Slider => value.is_number(),
        SettingKind::Integer => value.as_i64().is_some(),
        SettingKind::Select => value.is_string(),
        SettingKind::MultiSelect => value.is_array(),
        SettingKind::Button | SettingKind::Section => true,
    }
}

fn validate_one(plugin: &str, def: &SettingDef, value: &serde_json::Value) -> Option<SettingIssue> {
    let issue = |message: &str| SettingIssue {
        plugin: plugin.into(),
        key: def.key.clone(),
        message: message.into(),
    };
    if !type_valid(def.kind, value) {
        return Some(issue("value type does not match the manifest type"));
    }
    match def.kind {
        SettingKind::Select => {
            let Some(v) = value.as_str() else {
                return Some(issue("select value must be a string"));
            };
            if !def.options.iter().any(|o| o.value == v) {
                return Some(issue("select value is not one of the manifest options"));
            }
        }
        SettingKind::MultiSelect => {
            let Some(items) = value.as_array() else {
                return Some(issue("multi-select value must be an array"));
            };
            for item in items {
                let Some(v) = item.as_str() else {
                    return Some(issue("multi-select entries must be strings"));
                };
                if !def.options.iter().any(|o| o.value == v) {
                    return Some(issue(
                        "multi-select entry is not one of the manifest options",
                    ));
                }
            }
        }
        SettingKind::Number | SettingKind::Integer | SettingKind::Slider => {
            if let Some(n) = value.as_f64() {
                if def.min.is_some_and(|min| n < min) || def.max.is_some_and(|max| n > max) {
                    return Some(issue("numeric value is outside the manifest range"));
                }
            }
        }
        SettingKind::Color => {
            if let Some(s) = value.as_str()
                && !s.is_empty()
                && !(s.starts_with('#')
                    && matches!(s.len(), 4 | 5 | 7 | 9)
                    && s[1..].chars().all(|c| c.is_ascii_hexdigit()))
            {
                return Some(issue("color must be a hex color"));
            }
        }
        _ => {}
    }
    None
}

/// Validates one plugin settings object. Unknown keys are reported but preserved:
/// forward compatibility matters when an older build opens a newer config.
pub fn validate_plugin_settings(
    manifest: &PluginManifest,
    settings: &serde_json::Value,
) -> Vec<SettingIssue> {
    let mut out = Vec::new();
    let Some(obj) = settings.as_object() else {
        if !settings.is_null() {
            out.push(SettingIssue {
                plugin: manifest.id.clone(),
                key: String::new(),
                message: "settings root must be an object".into(),
            });
        }
        return out;
    };
    for def in &manifest.settings {
        if let Some(value) = obj.get(&def.key)
            && let Some(issue) = validate_one(&manifest.id, def, value)
        {
            out.push(issue);
        }
    }
    for key in obj.keys() {
        if !manifest.settings.iter().any(|d| d.key == *key) {
            out.push(SettingIssue {
                plugin: manifest.id.clone(),
                key: key.clone(),
                message: "unknown setting preserved for forward compatibility".into(),
            });
        }
    }
    out
}

/// Returns a copy with missing values populated from manifest defaults. Invalid
/// values are left untouched; callers decide whether to repair or report them.
pub fn normalize_plugin_settings(
    manifest: &PluginManifest,
    settings: &serde_json::Value,
) -> serde_json::Value {
    let mut obj = settings.as_object().cloned().unwrap_or_default();
    for def in &manifest.settings {
        obj.entry(def.key.clone())
            .or_insert_with(|| def.default.clone());
    }
    serde_json::Value::Object(obj)
}

pub fn set_plugin_setting(
    cfg: &mut RuntimeConfig,
    manifest: &PluginManifest,
    key: &str,
    value: serde_json::Value,
) -> Result<(), SettingIssue> {
    let Some(def) = manifest.settings.iter().find(|d| d.key == key) else {
        return Err(SettingIssue {
            plugin: manifest.id.clone(),
            key: key.into(),
            message: "setting is not declared in the manifest".into(),
        });
    };
    if let Some(issue) = validate_one(&manifest.id, def, &value) {
        return Err(issue);
    }
    let mut settings = cfg
        .plugin_settings
        .get(&manifest.id)
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    if !settings.is_object() {
        settings = serde_json::json!({});
    }
    settings[key] = value;
    cfg.plugin_settings.insert(manifest.id.clone(), settings);
    Ok(())
}

pub fn reset_plugin_settings(cfg: &mut RuntimeConfig, plugin_id: &str) {
    cfg.plugin_settings.remove(plugin_id);
}

pub fn validate_all(cfg: &RuntimeConfig, manifests: &[PluginManifest]) -> Vec<SettingIssue> {
    let mut out = Vec::new();
    for manifest in manifests {
        out.extend(validate_plugin_settings(
            manifest,
            &cfg.settings_for(&manifest.id),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{HookKind, PluginManifest, SelectOption};

    fn manifest() -> PluginManifest {
        PluginManifest {
            id: "x".into(),
            name: "x".into(),
            version: "1".into(),
            description: String::new(),
            entry: "index.js".into(),
            hooks: Vec::<HookKind>::new(),
            tags: Vec::new(),
            permissions: Vec::new(),
            settings: vec![
                SettingDef {
                    key: "mode".into(),
                    kind: SettingKind::Select,
                    name: String::new(),
                    description: String::new(),
                    default: serde_json::json!("a"),
                    options: vec![SelectOption {
                        label: "A".into(),
                        value: "a".into(),
                    }],
                    min: None,
                    max: None,
                    step: None,
                    placeholder: String::new(),
                    visible_if: String::new(),
                    requires_restart: false,
                },
                SettingDef {
                    key: "level".into(),
                    kind: SettingKind::Integer,
                    name: String::new(),
                    description: String::new(),
                    default: serde_json::json!(1),
                    options: Vec::new(),
                    min: Some(0.0),
                    max: Some(3.0),
                    step: Some(1.0),
                    placeholder: String::new(),
                    visible_if: String::new(),
                    requires_restart: false,
                },
            ],
            author: String::new(),
            category: String::new(),
            dependencies: Vec::new(),
            conflicts: Vec::new(),
            min_patcher_version: String::new(),
            required: false,
            ..Default::default()
        }
    }

    #[test]
    fn validates_select_and_numeric_range() {
        let m = manifest();
        let bad = serde_json::json!({"mode":"b","level":9});
        let issues = validate_plugin_settings(&m, &bad);
        assert_eq!(issues.len(), 2);
    }

    #[test]
    fn set_setting_rejects_undeclared_key() {
        let m = manifest();
        let mut cfg = RuntimeConfig::default();
        assert!(set_plugin_setting(&mut cfg, &m, "missing", serde_json::json!(1)).is_err());
        assert!(set_plugin_setting(&mut cfg, &m, "mode", serde_json::json!("a")).is_ok());
    }
}
