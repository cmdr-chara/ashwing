use std::path::{Path, PathBuf};

fn restart_needed_path(root: &Path) -> PathBuf {
    root.join("restart-needed.json")
}

pub fn restart_needed_plugins(root: &Path) -> Vec<String> {
    std::fs::read_to_string(restart_needed_path(root))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

fn save(root: &Path, plugins: &[String]) -> bool {
    if plugins.is_empty() {
        let _ = std::fs::remove_file(restart_needed_path(root));
        return true;
    }
    let Ok(raw) = serde_json::to_string_pretty(plugins) else {
        return false;
    };
    let path = restart_needed_path(root);
    let tmp = root.join(format!("restart-needed.json.tmp-{}", std::process::id()));
    if std::fs::write(&tmp, raw).is_err() {
        return false;
    }
    if std::fs::rename(&tmp, &path).is_ok() {
        return true;
    }
    let copied = std::fs::copy(&tmp, &path).is_ok();
    let _ = std::fs::remove_file(&tmp);
    copied
}

pub fn mark_restart_needed(root: &Path, plugin: &str) -> bool {
    let mut plugins = restart_needed_plugins(root);
    if plugins.iter().any(|id| id == plugin) {
        return true;
    }
    plugins.push(plugin.to_string());
    save(root, &plugins)
}

pub fn cancel_restart_needed(root: &Path, plugin: &str) -> bool {
    let mut plugins = restart_needed_plugins(root);
    let before = plugins.len();
    plugins.retain(|id| id != plugin);
    if plugins.len() == before {
        return false;
    }
    save(root, &plugins)
}

pub fn clear_restart_needed(root: &Path) {
    let _ = std::fs::remove_file(restart_needed_path(root));
}

pub fn restart_request(root: &Path, plugin: &str, raw: &str) -> String {
    let request: serde_json::Value = serde_json::from_str(raw).unwrap_or_else(|_| serde_json::json!({}));
    match request.get("op").and_then(|v| v.as_str()).unwrap_or_default() {
        "request" => serde_json::json!({ "ok": mark_restart_needed(root, plugin) }).to_string(),
        "cancel" => serde_json::json!({ "ok": cancel_restart_needed(root, plugin) }).to_string(),
        "list" => serde_json::to_string(&restart_needed_plugins(root)).unwrap_or_else(|_| "[]".into()),
        _ => serde_json::json!({ "error": "unknown restart operation" }).to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_requests_deduplicate_cancel_and_clear() {
        let root = std::env::temp_dir().join(format!("phoenix-restart-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        assert!(mark_restart_needed(&root, "one"));
        assert!(mark_restart_needed(&root, "one"));
        assert!(mark_restart_needed(&root, "two"));
        assert_eq!(restart_needed_plugins(&root), vec!["one".to_string(), "two".to_string()]);
        assert!(cancel_restart_needed(&root, "one"));
        assert_eq!(restart_needed_plugins(&root), vec!["two".to_string()]);
        clear_restart_needed(&root);
        assert!(restart_needed_plugins(&root).is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }
}
