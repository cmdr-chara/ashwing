use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::config::{ConfigError, atomic_write};

pub const NOTIFICATIONS_FILE: &str = "notifications.json";
pub const NOTIFICATION_LIMIT: usize = 200;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NotificationSeverity {
    Success,
    Info,
    Warning,
    Error,
    Progress,
    ActionRequired,
}

impl Default for NotificationSeverity {
    fn default() -> Self {
        Self::Info
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationAction {
    pub id: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Notification {
    pub id: String,
    pub created_at: u64,
    #[serde(default)]
    pub severity: NotificationSeverity,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub plugin_id: String,
    pub title: String,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub read: bool,
    #[serde(default)]
    pub progress: Option<f32>,
    #[serde(default)]
    pub actions: Vec<NotificationAction>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NotificationCenter {
    #[serde(default)]
    pub notifications: Vec<Notification>,
    #[serde(default)]
    pub do_not_disturb: bool,
}

pub fn notifications_path(config_root: &Path) -> PathBuf {
    config_root.join(NOTIFICATIONS_FILE)
}

pub fn load_center(config_root: &Path) -> NotificationCenter {
    std::fs::read_to_string(notifications_path(config_root))
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

pub fn save_center(config_root: &Path, center: &NotificationCenter) -> Result<(), ConfigError> {
    let raw = serde_json::to_string_pretty(center).map_err(|source| ConfigError::Json {
        path: notifications_path(config_root).display().to_string(),
        source,
    })?;
    atomic_write(&notifications_path(config_root), &raw)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn clean_text(input: &str, max: usize) -> String {
    input
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .take(max)
        .collect()
}

pub fn severity_from_name(name: &str) -> NotificationSeverity {
    match name {
        "success" => NotificationSeverity::Success,
        "warning" => NotificationSeverity::Warning,
        "error" => NotificationSeverity::Error,
        "progress" => NotificationSeverity::Progress,
        "action_required" => NotificationSeverity::ActionRequired,
        _ => NotificationSeverity::Info,
    }
}

pub fn plugin_notification_parts(
    def: &serde_json::Value,
) -> (NotificationSeverity, String, String, String, Option<f32>, Vec<NotificationAction>) {
    let severity = severity_from_name(def.get("severity").and_then(|v| v.as_str()).unwrap_or("info"));
    let category = def
        .get("category")
        .and_then(|v| v.as_str())
        .unwrap_or("plugin")
        .to_string();
    let title = def
        .get("title")
        .and_then(|v| v.as_str())
        .unwrap_or("Plugin notification")
        .to_string();
    let body = def
        .get("body")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();
    let progress = def
        .get("progress")
        .and_then(|v| v.as_f64())
        .map(|value| value as f32);
    let actions = def
        .get("actions")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    Some(NotificationAction {
                        id: item.get("id").and_then(|v| v.as_str())?.to_string(),
                        label: item.get("label").and_then(|v| v.as_str())?.to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    (severity, category, title, body, progress, actions)
}

pub fn add_notification_details(
    config_root: &Path,
    severity: NotificationSeverity,
    category: &str,
    plugin_id: &str,
    title: &str,
    body: &str,
    progress: Option<f32>,
    actions: Vec<NotificationAction>,
) -> Result<Notification, ConfigError> {
    add_notification_impl(config_root, severity, category, plugin_id, title, body, progress, actions)
}

pub fn add_notification_with_actions(
    config_root: &Path,
    severity: NotificationSeverity,
    category: &str,
    plugin_id: &str,
    title: &str,
    body: &str,
    actions: &[NotificationAction],
) -> Result<Notification, ConfigError> {
    add_notification_impl(config_root, severity, category, plugin_id, title, body, None, actions.to_vec())
}

fn add_notification_impl(
    config_root: &Path,
    severity: NotificationSeverity,
    category: &str,
    plugin_id: &str,
    title: &str,
    body: &str,
    progress: Option<f32>,
    actions: Vec<NotificationAction>,
) -> Result<Notification, ConfigError> {
    let mut center = load_center(config_root);
    let category = clean_text(category, 48);
    let plugin_id = clean_text(plugin_id, 64);
    let title = clean_text(title, 160);
    let body = clean_text(body, 2000);
    let progress = progress.filter(|value| value.is_finite()).map(|value| value.clamp(0.0, 100.0));
    let actions = actions
        .into_iter()
        .take(3)
        .filter_map(|action| {
            let id = clean_text(&action.id, 64);
            let label = clean_text(&action.label, 80);
            (!id.is_empty() && !label.is_empty()).then_some(NotificationAction { id, label })
        })
        .collect::<Vec<_>>();
    if let Some(existing) = center.notifications.iter_mut().find(|n| {
        !n.read && n.category == category && n.plugin_id == plugin_id && n.title == title && n.body == body
    }) {
        existing.severity = severity;
        existing.progress = progress;
        existing.actions = actions;
        let updated = existing.clone();
        save_center(config_root, &center)?;
        return Ok(updated);
    }
    let created = now_secs();
    let id = format!("{created}-{}", center.notifications.len() + 1);
    let notification = Notification {
        id,
        created_at: created,
        severity,
        category,
        plugin_id,
        title,
        body,
        read: false,
        progress,
        actions,
    };
    center.notifications.insert(0, notification.clone());
    center.notifications.truncate(NOTIFICATION_LIMIT);
    save_center(config_root, &center)?;
    Ok(notification)
}

pub fn add_notification(
    config_root: &Path,
    severity: NotificationSeverity,
    category: &str,
    plugin_id: &str,
    title: &str,
    body: &str,
) -> Result<Notification, ConfigError> {
    add_notification_details(config_root, severity, category, plugin_id, title, body, None, Vec::new())
}

pub fn mark_read(config_root: &Path, id: &str) -> Result<bool, ConfigError> {
    let mut center = load_center(config_root);
    let mut found = false;
    for notification in &mut center.notifications {
        if notification.id == id {
            notification.read = true;
            found = true;
        }
    }
    if found {
        save_center(config_root, &center)?;
    }
    Ok(found)
}

pub fn mark_all_read(config_root: &Path) -> Result<usize, ConfigError> {
    let mut center = load_center(config_root);
    let mut count = 0;
    for notification in &mut center.notifications {
        if !notification.read {
            notification.read = true;
            count += 1;
        }
    }
    save_center(config_root, &center)?;
    Ok(count)
}

pub fn clear(config_root: &Path) -> Result<(), ConfigError> {
    save_center(config_root, &NotificationCenter::default())
}

pub fn set_do_not_disturb(config_root: &Path, enabled: bool) -> Result<(), ConfigError> {
    let mut center = load_center(config_root);
    center.do_not_disturb = enabled;
    save_center(config_root, &center)
}

pub fn unread_count(center: &NotificationCenter) -> usize {
    center.notifications.iter().filter(|n| !n.read).count()
}

pub fn export_sanitized(config_root: &Path) -> serde_json::Value {
    let center = load_center(config_root);
    serde_json::json!({
        "do_not_disturb": center.do_not_disturb,
        "unread": unread_count(&center),
        "notifications": center.notifications.iter().map(|n| serde_json::json!({
            "id": n.id,
            "created_at": n.created_at,
            "severity": n.severity,
            "category": n.category,
            "plugin_id": n.plugin_id,
            "title": n.title,
            "body": n.body,
            "read": n.read,
        })).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_notification_details_are_sanitized_and_stored() {
        let root = std::env::temp_dir().join(format!(
            "phoenix-notifications-details-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let def = serde_json::json!({
            "severity": "progress",
            "title": "Download",
            "body": "Half done",
            "progress": 150.0,
            "actions": [
                { "id": "open", "label": "Open" },
                { "id": "", "label": "Invalid" }
            ]
        });
        let (severity, category, title, body, progress, actions) = plugin_notification_parts(&def);
        assert_eq!(severity, NotificationSeverity::Progress);
        let notification = add_notification_details(
            &root,
            severity,
            &category,
            "plugin",
            &title,
            &body,
            progress,
            actions,
        )
        .unwrap();
        assert_eq!(notification.progress, Some(100.0));
        assert_eq!(notification.actions.len(), 1);
        assert_eq!(notification.actions[0].id, "open");
        let loaded = load_center(&root).notifications.remove(0);
        assert_eq!(loaded.progress, Some(100.0));
        assert_eq!(loaded.actions.len(), 1);
        let updated = add_notification_details(
            &root,
            NotificationSeverity::Progress,
            &category,
            "plugin",
            &title,
            &body,
            Some(25.0),
            Vec::new(),
        )
        .unwrap();
        assert_eq!(updated.id, notification.id);
        assert_eq!(updated.progress, Some(25.0));
        assert_eq!(load_center(&root).notifications.len(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn add_mark_and_clear_notifications() {
        let root =
            std::env::temp_dir().join(format!("phoenix-notifications-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let n = add_notification(
            &root,
            NotificationSeverity::Warning,
            "test",
            "plugin",
            "Title",
            "Body",
        )
        .unwrap();
        let center = load_center(&root);
        assert_eq!(unread_count(&center), 1);
        assert!(mark_read(&root, &n.id).unwrap());
        assert_eq!(unread_count(&load_center(&root)), 0);
        clear(&root).unwrap();
        assert!(load_center(&root).notifications.is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn duplicate_unread_notifications_are_suppressed() {
        let root = std::env::temp_dir().join(format!(
            "phoenix-notifications-dedupe-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let first = add_notification(
            &root,
            NotificationSeverity::Info,
            "test",
            "plugin",
            "Title",
            "Body",
        )
        .unwrap();
        let second = add_notification(
            &root,
            NotificationSeverity::Info,
            "test",
            "plugin",
            "Title",
            "Body",
        )
        .unwrap();
        assert_eq!(first.id, second.id);
        assert_eq!(load_center(&root).notifications.len(), 1);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn notification_text_is_capped_and_control_chars_removed() {
        let root = std::env::temp_dir().join(format!(
            "phoenix-notifications-clean-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let long = "x".repeat(5000);
        let n = add_notification(
            &root,
            NotificationSeverity::Info,
            "test",
            "plugin",
            &long,
            "a\0b",
        )
        .unwrap();
        assert_eq!(n.title.len(), 160);
        assert_eq!(n.body, "ab");
        let _ = std::fs::remove_dir_all(&root);
    }
}
