use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use crate::config::load_config;

pub type ThemeApplyHook = Arc<dyn Fn() -> bool + Send + Sync>;

static APPLY_HOOK: OnceLock<ThemeApplyHook> = OnceLock::new();

pub fn set_theme_apply_hook(hook: ThemeApplyHook) {
    let _ = APPLY_HOOK.set(hook);
}

fn apply_live() -> bool {
    APPLY_HOOK.get().map(|hook| hook()).unwrap_or(false)
}


pub(crate) fn reapply_live() -> bool {
    apply_live()
}

fn hash_watch_file(hasher: &mut std::collections::hash_map::DefaultHasher, path: &Path) {
    path.hash(hasher);
    match std::fs::metadata(path) {
        Ok(meta) => {
            meta.len().hash(hasher);
            meta.modified().ok().hash(hasher);
        }
        Err(_) => 0usize.hash(hasher),
    }
}

fn hash_watch_dir(hasher: &mut std::collections::hash_map::DefaultHasher, dir: &Path, depth: usize) {
    if depth > 4 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        0usize.hash(hasher);
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        if path.is_dir() {
            hash_watch_dir(hasher, &path, depth + 1);
        } else {
            hash_watch_file(hasher, &path);
        }
    }
}

/// Snapshot of user/plugin theme inputs that can be edited outside the patcher UI.
pub(crate) fn theme_watch_snapshot(root: &Path) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    hash_watch_file(&mut hasher, &root.join("quickcss.css"));
    hash_watch_file(&mut hasher, &root.join("plugin-themes.json"));
    hash_watch_dir(&mut hasher, &root.join("themes"), 0);
    hash_watch_dir(&mut hasher, &root.join("plugin-css"), 0);
    hasher.finish()
}

fn themes_dir(root: &Path) -> PathBuf {
    root.join("themes")
}

fn valid_theme_id(id: &str) -> bool {
    (id.ends_with(".css") || id.ends_with(".theme.json") || id.ends_with(".json"))
        && !id.starts_with('/')
        && !id.contains('\\')
        && !id.split('/').any(|part| part.is_empty() || part == "..")
}

fn theme_files(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![themes_dir(root)];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if !entry.file_name().to_string_lossy().starts_with('.') {
                    stack.push(path);
                }
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !(name.ends_with(".css") || name.ends_with(".theme.json") || name.ends_with(".json")) {
                continue;
            }
            if let Ok(rel) = path.strip_prefix(themes_dir(root))
                && let Some(rel) = rel.to_str()
            {
                out.push(rel.replace('\\', "/"));
            }
        }
    }
    out.sort();
    out
}

/// Theme ids installed under the user's themes directory, including nested
/// online themes and skipping hidden bookkeeping directories.
pub fn installed_theme_files(root: &Path) -> Vec<String> {
    theme_files(root)
}

fn enabled(root: &Path) -> Vec<String> {
    load_config(root)
        .unwrap_or_default()
        .plugin_settings
        .get("phoenix-themes")
        .and_then(|v| v.get("enabled"))
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default()
}

fn collect_theme_vars(value: &serde_json::Value, out: &mut BTreeMap<String, String>) {
    const KNOWN_BARE_TOKENS: &[&str] = &[
        "bg-primary",
        "bg-secondary",
        "bg-tertiary",
        "bg-elevated",
        "accent-color",
        "text-normal",
        "text-muted",
        "ui-border-color",
        "radius-scale",
    ];
    let Some(object) = value.as_object() else {
        return;
    };
    for (key, value) in object {
        if key.starts_with("--") || KNOWN_BARE_TOKENS.contains(&key.as_str()) {
            let scalar = value
                .as_str()
                .map(str::to_string)
                .or_else(|| value.as_number().map(ToString::to_string))
                .or_else(|| value.as_array().and_then(|items| items.first()).and_then(|v| v.as_str()).map(str::to_string));
            if let Some(scalar) = scalar {
                let name = key.strip_prefix("--").unwrap_or(key);
                out.insert(format!("--{name}"), scalar);
            }
        }
        if value.is_object() {
            collect_theme_vars(value, out);
        }
    }
}

/// Reads a theme file as renderer CSS. `.css` files are passed through;
/// `.theme.json`/`.json` files contribute variables named either with their
/// canonical `--token` keys or the bare Phoenix token names.
pub fn theme_css(root: &Path, id: &str) -> Option<String> {
    if !valid_theme_id(id) {
        return None;
    }
    let text = std::fs::read_to_string(themes_dir(root).join(id)).ok()?;
    if id.ends_with(".css") {
        return Some(text);
    }
    let json: serde_json::Value = serde_json::from_str(&text).ok()?;
    let mut vars = BTreeMap::new();
    collect_theme_vars(&json, &mut vars);
    if vars.is_empty() {
        return None;
    }
    let body = vars
        .into_iter()
        .map(|(key, value)| format!("{key}:{value};"))
        .collect::<String>();
    Some(format!(":root{{{body}}}"))
}

fn theme_display_name(id: &str) -> String {
    id.rsplit('/')
        .next()
        .unwrap_or(id)
        .strip_suffix(".theme.json")
        .or_else(|| id.rsplit('/').next().unwrap_or(id).strip_suffix(".json"))
        .or_else(|| id.rsplit('/').next().unwrap_or(id).strip_suffix(".css"))
        .unwrap_or(id)
        .to_string()
}

fn theme_metadata(root: &Path, id: &str) -> (Option<String>, Vec<String>) {
    if !id.ends_with(".json") {
        return (None, Vec::new());
    }
    let Ok(raw) = std::fs::read_to_string(themes_dir(root).join(id)) else {
        return (None, Vec::new());
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return (None, Vec::new());
    };
    let description = json.get("description").and_then(|v| v.as_str()).map(str::to_string);
    let authors = json
        .get("authors")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    item.as_str().map(str::to_string).or_else(|| {
                        item.get("name").and_then(|v| v.as_str()).map(str::to_string)
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    (description, authors)
}

fn write_text_atomic(path: &Path, content: &str) -> bool {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    if std::fs::write(&tmp, content).is_err() {
        return false;
    }
    if std::fs::rename(&tmp, path).is_ok() {
        return true;
    }
    let copied = std::fs::copy(&tmp, path).is_ok();
    let _ = std::fs::remove_file(&tmp);
    copied
}

fn plugin_themes_path(root: &Path) -> PathBuf {
    root.join("plugin-themes.json")
}

fn plugin_themes(root: &Path) -> BTreeMap<String, String> {
    std::fs::read_to_string(plugin_themes_path(root))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save_plugin_themes(root: &Path, themes: &BTreeMap<String, String>) -> bool {
    serde_json::to_string_pretty(themes)
        .ok()
        .is_some_and(|json| write_text_atomic(&plugin_themes_path(root), &json))
}

fn set_plugin_theme(root: &Path, plugin_id: &str, id: &str) -> bool {
    if !valid_theme_id(id) || !themes_dir(root).join(id).is_file() {
        return false;
    }
    let mut themes = plugin_themes(root);
    themes.insert(plugin_id.to_string(), id.to_string());
    let ok = save_plugin_themes(root, &themes);
    if ok {
        apply_live();
    }
    ok
}

/// Removes a plugin-owned theme when its owner unloads or calls `clear()`.
pub fn clear_plugin_theme(root: &Path, plugin_id: &str) -> bool {
    let mut themes = plugin_themes(root);
    if themes.remove(plugin_id).is_none() {
        return false;
    }
    let ok = save_plugin_themes(root, &themes);
    if ok {
        apply_live();
    }
    ok
}

/// Theme file contents currently owned by plugins, in deterministic owner order.
/// User-enabled themes are deliberately not part of this list: a plugin must
/// not erase the user's own theme selection, and unloading the plugin restores it.
pub fn plugin_theme_css(root: &Path) -> Vec<String> {
    plugin_themes(root)
        .values()
        .filter(|id| valid_theme_id(id))
        .filter_map(|id| theme_css(root, id))
        .collect()
}

fn plugin_css_dir(root: &Path) -> PathBuf {
    root.join("plugin-css")
}

fn plugin_css_path(root: &Path, plugin_id: &str) -> PathBuf {
    plugin_css_dir(root).join(format!("{plugin_id}.css"))
}

/// Stylesheet overlays contributed by plugins. These are separate from the
/// user's QuickCSS file so `setCss` cannot overwrite manual user CSS.
pub fn plugin_css_overlays(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(plugin_css_dir(root)) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("css") {
            continue;
        }
        if let Ok(css) = std::fs::read_to_string(path) {
            out.push(css);
        }
    }
    out
}

fn set_plugin_css(root: &Path, plugin_id: &str, css: &str) -> bool {
    if css.len() > 256 * 1024 {
        return false;
    }
    if std::fs::create_dir_all(plugin_css_dir(root)).is_err() {
        return false;
    }
    let path = plugin_css_path(root, plugin_id);
    let ok = write_text_atomic(&path, css);
    if ok {
        apply_live();
    }
    ok
}

/// Removes a plugin overlay when its owner unloads. Returns true when an
/// overlay existed and the live theme was reapplied.
pub fn clear_plugin_css(root: &Path, plugin_id: &str) -> bool {
    let path = plugin_css_path(root, plugin_id);
    if !path.is_file() {
        return false;
    }
    let removed = std::fs::remove_file(path).is_ok();
    if removed {
        apply_live();
    }
    removed
}

fn open_themes_dir(root: &Path) -> bool {
    if std::fs::create_dir_all(themes_dir(root)).is_err() {
        return false;
    }
    let path = themes_dir(root);
    #[cfg(target_os = "macos")]
    let mut command = {
        let mut command = std::process::Command::new("open");
        command.arg(&path);
        command
    };
    #[cfg(target_os = "windows")]
    let mut command = {
        let mut command = std::process::Command::new("explorer");
        command.arg(&path);
        command
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut command = {
        let mut command = std::process::Command::new("xdg-open");
        command.arg(&path);
        command
    };
    command.spawn().is_ok()
}

fn remove_enabled_theme(root: &Path, id: &str) {
    let Ok(mut cfg) = load_config(root) else {
        return;
    };
    let mut changed = false;
    if let Some(entry) = cfg.plugin_settings.get_mut("phoenix-themes")
        && let Some(enabled) = entry.get_mut("enabled").and_then(|v| v.as_array_mut())
    {
        let before = enabled.len();
        enabled.retain(|item| item.as_str() != Some(id));
        changed = enabled.len() != before;
    }
    if changed {
        let _ = crate::config::save_config(root, &cfg);
    }
}

fn trash_theme_component(id: &str) -> String {
    let mut out = String::new();
    for byte in id.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn trash_destination(root: &Path, prefix: &str, id: &str) -> PathBuf {
    let safe = trash_theme_component(id);
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let trash = root.join(".trash").join("themes");
    let mut destination = trash.join(format!("{prefix}-{stamp}-{safe}"));
    for index in 1..100 {
        if !destination.exists() {
            break;
        }
        destination = trash.join(format!("{prefix}-{stamp}-{index}-{safe}"));
    }
    destination
}

/// Moves a user theme into `.trash/themes` and removes it from the enabled set.
pub fn uninstall_theme(root: &Path, id: &str) -> Result<PathBuf, String> {
    if !valid_theme_id(id) {
        return Err("unsafe theme id".into());
    }
    let source = themes_dir(root).join(id);
    if !source.is_file() {
        return Err(format!("theme '{id}' is not installed"));
    }
    let destination = trash_destination(root, "theme", id);
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create theme trash: {e}"))?;
    }
    std::fs::rename(&source, &destination).map_err(|e| format!("move theme to trash: {e}"))?;
    remove_enabled_theme(root, id);
    let mut owned = plugin_themes(root);
    let before = owned.len();
    owned.retain(|_, theme| theme != id);
    if owned.len() != before {
        save_plugin_themes(root, &owned);
    }
    apply_live();
    Ok(destination)
}

/// Restores the newest quarantined copy of a theme. Existing files are never overwritten.
pub fn restore_theme(root: &Path, id: &str) -> Result<PathBuf, String> {
    if !valid_theme_id(id) {
        return Err("unsafe theme id".into());
    }
    let destination = themes_dir(root).join(id);
    if destination.exists() {
        return Err(format!("theme '{id}' is already installed"));
    }
    let safe = trash_theme_component(id);
    let trash = root.join(".trash").join("themes");
    let mut candidates: Vec<PathBuf> = std::fs::read_dir(&trash)
        .map_err(|_| format!("no quarantined copy exists for theme '{id}'"))?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_file()
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .and_then(|name| name.strip_prefix("theme-"))
                    .and_then(|name| name.split_once('-').map(|(_, encoded)| encoded))
                    == Some(safe.as_str())
        })
        .collect();
    candidates.sort();
    let Some(source) = candidates.pop() else {
        return Err(format!("no quarantined copy exists for theme '{id}'"));
    };
    if let Some(parent) = destination.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("restore theme directory: {e}"))?;
    }
    std::fs::rename(&source, &destination).map_err(|e| format!("restore theme: {e}"))?;
    apply_live();
    Ok(destination)
}

/// JSON request API used by the QuickJS bridge. Supported operations are
/// `supported`, `enabled`, `list`, `apply`, `clear`, `reload`, `quick_css`,
/// `set_css` and `open_dir`.
pub fn theme_request(root: &Path, plugin_id: &str, raw: &str) -> String {
    let request: serde_json::Value = serde_json::from_str(raw).unwrap_or_else(|_| serde_json::json!({}));
    let op = request.get("op").and_then(|v| v.as_str()).unwrap_or_default();
    match op {
        "supported" => serde_json::json!(APPLY_HOOK.get().is_some()).to_string(),
        "enabled" => serde_json::Value::Array(
            enabled(root).into_iter().map(serde_json::Value::String).collect(),
        )
        .to_string(),
        "list" => {
            let active = enabled(root);
            let owned = plugin_themes(root);
            let plugin_active: Vec<&String> = owned.values().collect();
            let rows: Vec<_> = theme_files(root)
                .into_iter()
                .map(|id| {
                    let (description, authors) = theme_metadata(root, &id);
                    serde_json::json!({
                        "id": id,
                        "name": theme_display_name(&id),
                        "description": description,
                        "authors": authors,
                        "active": active.iter().any(|enabled| enabled == &id) || plugin_active.iter().any(|owned| **owned == id),
                    })
                })
                .collect();
            serde_json::Value::Array(rows).to_string()
        }
        "apply" => {
            let id = request.get("id").and_then(|v| v.as_str()).unwrap_or_default();
            let ok = set_plugin_theme(root, plugin_id, id);
            serde_json::json!({ "ok": ok }).to_string()
        }
        "clear" => {
            let ok = clear_plugin_theme(root, plugin_id);
            serde_json::json!({ "ok": ok }).to_string()
        }
        "reload" => serde_json::json!({ "ok": apply_live() }).to_string(),
        "set_css" => {
            let css = request.get("css").and_then(|v| v.as_str()).unwrap_or_default();
            serde_json::json!({ "ok": set_plugin_css(root, plugin_id, css) }).to_string()
        }
        "quick_css" => {
            let css = std::fs::read_to_string(root.join("quickcss.css")).unwrap_or_default();
            serde_json::json!(css).to_string()
        }
        "open_dir" => serde_json::json!({ "ok": open_themes_dir(root) }).to_string(),
        _ => serde_json::json!({ "error": "unknown theme operation" }).to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applies_and_cares_only_for_safe_css_ids() {
        let root = std::env::temp_dir().join(format!("phoenix-themes-api-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(themes_dir(&root)).unwrap();
        std::fs::write(themes_dir(&root).join("test.css"), ":root{}\n").unwrap();
        assert!(theme_request(&root, "test-plugin", r#"{"op":"apply","id":"../x.css"}"#).contains("false"));
        assert!(theme_request(&root, "test-plugin", r#"{"op":"apply","id":"test.css"}"#).contains("true"));
        assert!(enabled(&root).is_empty());
        assert_eq!(plugin_themes(&root).get("test-plugin").map(String::as_str), Some("test.css"));
        assert_eq!(plugin_theme_css(&root), vec![":root{}
".to_string()]);
        assert!(theme_request(&root, "test-plugin", r#"{"op":"list"}"#).contains("test.css"));
        assert!(theme_request(&root, "test-plugin", r#"{"op":"clear"}"#).contains("true"));
        assert!(plugin_themes(&root).is_empty());
        assert!(plugin_theme_css(&root).is_empty());
        assert!(enabled(&root).is_empty());
        assert!(theme_request(&root, "test-plugin", r#"{"op":"set_css","css":":root{}"}"#).contains("true"));
        assert_eq!(plugin_css_overlays(&root), vec![":root{}".to_string()]);
        assert!(clear_plugin_css(&root, "test-plugin"));
        assert!(plugin_css_overlays(&root).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn json_themes_convert_known_variables_to_css() {
        let root = std::env::temp_dir().join(format!("phoenix-json-theme-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(themes_dir(&root)).unwrap();
        std::fs::write(
            themes_dir(&root).join("json.theme.json"),
            "{\"name\":\"Json\",\"description\":\"Token theme\",\"authors\":[\"Phoenix\"],\"colors\":{\"--accent-color\":\"#f00\",\"bg-primary\":[\"#111\"]},\"ignored\":\"x\"}",
        )
        .unwrap();
        let css = theme_css(&root, "json.theme.json").unwrap();
        assert!(css.contains("--accent-color:#f00;"));
        assert!(css.contains("--bg-primary:#111;"));
        assert!(!css.contains("ignored"));
        assert!(theme_request(&root, "test-plugin", r#"{"op":"apply","id":"json.theme.json"}"#).contains("true"));
        assert_eq!(plugin_theme_css(&root), vec![css]);
        assert_eq!(theme_request(&root, "test-plugin", r#"{"op":"enabled"}"#), "[]");
        let mut cfg = crate::config::load_config(&root).unwrap_or_default();
        cfg.plugin_settings.insert(
            "phoenix-themes".into(),
            serde_json::json!({"enabled":["json.theme.json"]}),
        );
        crate::config::save_config(&root, &cfg).unwrap();
        let enabled_json = theme_request(&root, "test-plugin", r#"{"op":"enabled"}"#);
        assert!(enabled_json.contains("json.theme.json"));
        let list = theme_request(&root, "test-plugin", r#"{"op":"list"}"#);
        assert!(list.contains("Token theme"));
        assert!(list.contains("Phoenix"));
        let _ = std::fs::remove_dir_all(&root);
    }
}

// Theme package validation and import/export helpers.
pub const MAX_THEME_BYTES: usize = 512 * 1024;
pub const MAX_IMPORTS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThemeMetadata {
    pub name: Option<String>,
    pub description: Option<String>,
    pub author: Option<String>,
    pub version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThemeValidation {
    pub bytes: usize,
    pub color_tokens: usize,
    pub imports: usize,
    pub palette: Vec<(String, String)>,
    pub issues: Vec<String>,
    pub metadata: ThemeMetadata,
}

impl ThemeValidation {
    pub fn valid(&self) -> bool {
        self.issues.is_empty()
    }
}

fn metadata_value(css: &str, key: &str) -> Option<String> {
    let needle = format!("@{key}");
    css.lines().find_map(|line| {
        let line = line
            .trim()
            .trim_start_matches("/*")
            .trim_start_matches('*')
            .trim();
        line.strip_prefix(&needle)
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(|v| v.trim_end_matches("*/").trim().to_string())
    })
}

fn palette_entries(css: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in css.lines() {
        for (start, _) in line.match_indices("--") {
            let declaration = &line[start..];
            let declaration = declaration.split(';').next().unwrap_or_default();
            let Some((name, value)) = declaration.split_once(':') else {
                continue;
            };
            let name = name.trim();
            if !(name.starts_with("--background")
                || name.starts_with("--text-")
                || name.starts_with("--brand")
                || name.starts_with("--accent"))
            {
                continue;
            }
            let value = value.trim().trim_end_matches('}').trim();
            if name.len() > 80
                || value.is_empty()
                || value.len() > 160
                || value.chars().any(|c| c.is_control() || matches!(c, '{' | '}'))
                || out.iter().any(|(existing, _)| existing == name)
            {
                continue;
            }
            out.push((name.to_string(), value.to_string()));
            if out.len() >= 64 {
                return out;
            }
        }
    }
    out
}

pub fn validate_css(css: &str) -> ThemeValidation {
    let mut issues = Vec::new();
    let bytes = css.len();
    if bytes > MAX_THEME_BYTES {
        issues.push(format!("theme exceeds {} bytes", MAX_THEME_BYTES));
    }
    if css.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t')) {
        issues.push("theme contains control characters".into());
    }

    let mut depth = 0i32;
    let mut in_comment = false;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut chars = css.chars().peekable();
    while let Some(c) = chars.next() {
        if in_comment {
            if c == '*' && chars.peek() == Some(&'/') {
                chars.next();
                in_comment = false;
            }
            continue;
        }
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        if c == '/' && chars.peek() == Some(&'*') {
            chars.next();
            in_comment = true;
            continue;
        }
        if matches!(c, '"' | '\'') {
            quote = Some(c);
            continue;
        }
        match c {
            '{' => depth += 1,
            '}' => depth -= 1,
            _ => {}
        }
        if depth < 0 {
            issues.push("theme closes more blocks than it opens".into());
            break;
        }
    }
    if depth > 0 {
        issues.push("theme has unclosed CSS blocks".into());
    }
    if quote.is_some() {
        issues.push("theme has an unterminated string".into());
    }
    if in_comment {
        issues.push("theme has an unterminated comment".into());
    }

    let imports = css.matches("@import").count();
    if imports > MAX_IMPORTS {
        issues.push(format!("theme uses more than {MAX_IMPORTS} imports"));
    }
    let palette = palette_entries(css);
    let color_tokens = palette.len();

    ThemeValidation {
        bytes,
        color_tokens,
        imports,
        palette,
        issues,
        metadata: ThemeMetadata {
            name: metadata_value(css, "name"),
            description: metadata_value(css, "description"),
            author: metadata_value(css, "author"),
            version: metadata_value(css, "version"),
        },
    }
}

fn validate_json_theme(text: &str) -> ThemeValidation {
    let bytes = text.len();
    let mut issues = Vec::new();
    if bytes > MAX_THEME_BYTES {
        issues.push(format!("theme exceeds {} bytes", MAX_THEME_BYTES));
    }
    let Ok(json) = serde_json::from_str::<serde_json::Value>(text) else {
        return ThemeValidation {
            bytes,
            color_tokens: 0,
            imports: 0,
            palette: Vec::new(),
            issues: vec!["theme is not valid JSON".into()],
            metadata: ThemeMetadata { name: None, description: None, author: None, version: None },
        };
    };
    let mut vars = BTreeMap::new();
    collect_theme_vars(&json, &mut vars);
    if vars.is_empty() {
        issues.push("theme declares no supported colour tokens".into());
    }
    let mut palette = Vec::new();
    for (name, value) in vars {
        if value.is_empty()
            || value.len() > 160
            || value.chars().any(|c| c.is_control() || matches!(c, '{' | '}'))
        {
            issues.push(format!("token {name} has an unsafe value"));
            continue;
        }
        if palette.len() < 64 {
            palette.push((name, value));
        }
    }
    let color_tokens = palette.len();
    let author = json
        .get("author")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or_else(|| {
            json.get("authors").and_then(|v| v.as_array()).map(|items| {
                items
                    .iter()
                    .filter_map(|item| {
                        item.as_str().map(str::to_string).or_else(|| {
                            item.get("name").and_then(|v| v.as_str()).map(str::to_string)
                        })
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            })
        })
        .filter(|v| !v.is_empty());
    ThemeValidation {
        bytes,
        color_tokens,
        imports: 0,
        palette,
        issues,
        metadata: ThemeMetadata {
            name: json.get("name").and_then(|v| v.as_str()).map(str::to_string),
            description: json.get("description").and_then(|v| v.as_str()).map(str::to_string),
            author,
            version: json.get("version").and_then(|v| v.as_str()).map(str::to_string),
        },
    }
}

pub fn validate_file(path: &Path) -> Result<ThemeValidation, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if path.extension().and_then(|e| e.to_str()) == Some("json") {
        return Ok(validate_json_theme(&text));
    }
    Ok(validate_css(&text))
}

pub fn safe_theme_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || !(trimmed.ends_with(".css") || trimmed.ends_with(".theme.json") || trimmed.ends_with(".json"))
    {
        return Err("theme file name must be a plain .css or .json file name".into());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' '))
    {
        return Err("theme file name contains unsupported characters".into());
    }
    Ok(trimmed.to_string())
}

pub fn import_theme(themes_dir: &Path, source: &Path, overwrite: bool) -> Result<PathBuf, String> {
    let validation = validate_file(source)?;
    if !validation.valid() {
        return Err(format!("invalid theme: {}", validation.issues.join("; ")));
    }
    let name = safe_theme_name(
        &source
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| "theme source has no valid file name".to_string())?,
    )?;
    let destination = themes_dir.join(&name);
    if destination.exists() && !overwrite {
        return Err(format!("theme already exists: {}", destination.display()));
    }
    std::fs::create_dir_all(themes_dir).map_err(|e| e.to_string())?;
    let tmp = themes_dir.join(format!(".{name}.tmp"));
    std::fs::copy(source, &tmp).map_err(|e| format!("theme import failed: {e}"))?;
    std::fs::rename(&tmp, &destination).map_err(|e| format!("theme activation failed: {e}"))?;
    Ok(destination)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ThemeImportSummary {
    pub imported: usize,
    pub errors: Vec<String>,
}

pub fn import_theme_directory(themes_dir: &Path, source_dir: &Path) -> Result<ThemeImportSummary, String> {
    let mut summary = ThemeImportSummary::default();
    let entries = std::fs::read_dir(source_dir).map_err(|e| format!("theme import folder unreadable: {e}"))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') || !(name.ends_with(".css") || name.ends_with(".json")) {
            continue;
        }
        match import_theme(themes_dir, &path, true) {
            Ok(_) => summary.imported += 1,
            Err(err) => summary.errors.push(format!("{name}: {err}")),
        }
    }
    Ok(summary)
}

pub fn export_theme(themes_dir: &Path, name: &str, destination_dir: &Path) -> Result<PathBuf, String> {
    if !valid_theme_id(name) {
        return Err("theme id must stay inside the themes directory".into());
    }
    let source = themes_dir.join(name);
    validate_file(&source).and_then(|validation| {
        if validation.valid() {
            Ok(())
        } else {
            Err(format!("invalid theme: {}", validation.issues.join("; ")))
        }
    })?;
    std::fs::create_dir_all(destination_dir).map_err(|e| e.to_string())?;
    let destination = destination_dir.join(name.replace('/', "__"));
    std::fs::copy(&source, &destination).map_err(|e| format!("theme export failed: {e}"))?;
    Ok(destination)
}

#[cfg(test)]
mod validation_tests {
    use super::*;

    #[test]
    fn validates_balanced_css() {
        let result = validate_css("/* @name Test */\n:root { --background-base-low: #000; }\n");
        assert!(result.valid());
        assert_eq!(result.metadata.name.as_deref(), Some("Test"));
        assert!(result.color_tokens > 0);
    }

    #[test]
    fn rejects_unbalanced_css() {
        let result = validate_css(":root { color: red;");
        assert!(!result.valid());
        assert!(result.issues.iter().any(|i| i.contains("unclosed")));
    }

    #[test]
    fn rejects_unsafe_names() {
        assert!(safe_theme_name("../x.css").is_err());
        assert!(safe_theme_name("x.txt").is_err());
        assert!(safe_theme_name("valid theme.css").is_ok());
        assert!(safe_theme_name("valid.theme.json").is_ok());
    }

    #[test]
    fn validates_json_theme_tokens_and_metadata() {
        let root = std::env::temp_dir().join(format!("phoenix-json-validation-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("json.theme.json");
        std::fs::write(
            &path,
            r##"{"name":"Json","authors":["Phoenix"],"colors":{"--accent-color":"#f00","bg-primary":"#111"}}"##,
        )
        .unwrap();
        let result = validate_file(&path).unwrap();
        assert!(result.valid(), "{:?}", result.issues);
        assert_eq!(result.metadata.name.as_deref(), Some("Json"));
        assert_eq!(result.metadata.author.as_deref(), Some("Phoenix"));
        assert_eq!(result.color_tokens, 2);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn theme_watch_snapshot_detects_external_edits() {
        let root = std::env::temp_dir().join(format!("phoenix-theme-watch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(themes_dir(&root)).unwrap();
        let before = theme_watch_snapshot(&root);
        std::fs::write(root.join("quickcss.css"), ":root{--accent-color:#f00}").unwrap();
        assert_ne!(before, theme_watch_snapshot(&root));
        let after_quickcss = theme_watch_snapshot(&root);
        std::fs::write(themes_dir(&root).join("watch.css"), ":root{--accent-color:#0f0}").unwrap();
        assert_ne!(after_quickcss, theme_watch_snapshot(&root));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn directory_import_validates_and_reports_bad_themes() {
        let root = std::env::temp_dir().join(format!("phoenix-theme-import-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let staging = root.join("staging");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::write(staging.join("good.css"), ":root{--accent-color:#f00}").unwrap();
        std::fs::write(staging.join("bad.css"), ":root{").unwrap();
        std::fs::write(staging.join("ignore.txt"), ":root{--accent-color:#f00}").unwrap();
        let summary = import_theme_directory(&themes_dir(&root), &staging).unwrap();
        assert_eq!(summary.imported, 1);
        assert_eq!(summary.errors.len(), 1);
        assert!(themes_dir(&root).join("good.css").is_file());
        assert!(!themes_dir(&root).join("bad.css").exists());
        assert!(!themes_dir(&root).join("ignore.txt").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn nested_online_theme_exports_with_flattened_name() {
        let root = std::env::temp_dir().join(format!("phoenix-theme-export-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(themes_dir(&root).join("online")).unwrap();
        std::fs::write(
            themes_dir(&root).join("online/example.css"),
            ":root{--accent-color:#f00}",
        )
        .unwrap();
        let out = export_theme(
            &themes_dir(&root),
            "online/example.css",
            &root.join("exports"),
        )
        .unwrap();
        assert_eq!(out, root.join("exports/online__example.css"));
        assert_eq!(std::fs::read_to_string(out).unwrap(), ":root{--accent-color:#f00}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn theme_uninstall_quarantines_and_restores_file() {
        let root = std::env::temp_dir().join(format!("phoenix-theme-uninstall-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(themes_dir(&root)).unwrap();
        std::fs::write(themes_dir(&root).join("test.css"), ":root{--accent-color:#f00}").unwrap();
        let mut cfg = crate::config::RuntimeConfig::default();
        cfg.plugin_settings.insert(
            "phoenix-themes".into(),
            serde_json::json!({"enabled":["test.css"]}),
        );
        crate::config::save_config(&root, &cfg).unwrap();
        let trashed = uninstall_theme(&root, "test.css").unwrap();
        assert!(trashed.is_file());
        assert!(!themes_dir(&root).join("test.css").exists());
        assert!(installed_theme_files(&root).is_empty());
        let cfg = load_config(&root).unwrap();
        assert!(enabled(&root).is_empty() && cfg.plugin_settings.contains_key("phoenix-themes"));
        let restored = restore_theme(&root, "test.css").unwrap();
        assert_eq!(restored, themes_dir(&root).join("test.css"));
        assert!(installed_theme_files(&root).iter().any(|id| id == "test.css"));
        let _ = std::fs::remove_dir_all(&root);
    }
}
