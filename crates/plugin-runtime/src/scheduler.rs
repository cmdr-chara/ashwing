use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::config::atomic_write_private;

pub const MAX_TASKS_PER_PLUGIN: usize = 64;
pub const MAX_TOTAL_TASKS: usize = 512;
pub const MAX_TOPIC_LEN: usize = 80;
pub const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
pub const MAX_DELAY_MS: u64 = 31 * 24 * 60 * 60 * 1000;
pub const MIN_REPEAT_MS: u64 = 1_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScheduledEvent {
    pub id: String,
    pub plugin_id: String,
    pub topic: String,
    pub payload: serde_json::Value,
    pub run_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repeat_ms: Option<u64>,
    pub created_at_ms: u64,
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn schedule_path(config_root: &Path) -> PathBuf {
    config_root.join("scheduler.json")
}

pub fn load_tasks(config_root: &Path) -> Result<Vec<ScheduledEvent>, String> {
    let path = schedule_path(config_root);
    let raw = match std::fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("failed to read {}: {err}", path.display())),
    };
    serde_json::from_str(&raw).map_err(|err| format!("invalid {}: {err}", path.display()))
}

pub fn save_tasks(config_root: &Path, tasks: &[ScheduledEvent]) -> Result<(), String> {
    let raw = serde_json::to_string_pretty(tasks).map_err(|err| err.to_string())?;
    atomic_write_private(&schedule_path(config_root), &raw).map_err(|err| err.to_string())
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn valid_topic(topic: &str) -> bool {
    !topic.is_empty()
        && topic.len() <= MAX_TOPIC_LEN
        && topic
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub fn validate_task(task: &ScheduledEvent) -> Result<(), String> {
    if !valid_id(&task.id) {
        return Err("invalid schedule id".into());
    }
    if !valid_id(&task.plugin_id) {
        return Err("invalid plugin id in schedule".into());
    }
    if !valid_topic(&task.topic) {
        return Err("invalid schedule topic".into());
    }
    if serde_json::to_string(&task.payload)
        .map_err(|err| err.to_string())?
        .len()
        > MAX_PAYLOAD_BYTES
    {
        return Err("scheduled payload is too large".into());
    }
    if let Some(repeat) = task.repeat_ms
        && repeat < MIN_REPEAT_MS
    {
        return Err("repeat interval is below one second".into());
    }
    Ok(())
}

fn generated_id(plugin_id: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{nanos}-{}", plugin_id, std::process::id())
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .take(64)
        .collect()
}

/// Builds and persists a task from a plugin-supplied JSON object:
/// `{id?, topic, payload?, delay_ms?|at_ms?, repeat_ms?}`.
pub fn schedule_from_json(
    config_root: &Path,
    plugin_id: &str,
    raw: &str,
) -> Result<serde_json::Value, String> {
    if !valid_id(plugin_id) {
        return Err("invalid plugin id".into());
    }
    let req: serde_json::Value =
        serde_json::from_str(raw).map_err(|_| "invalid schedule request json".to_string())?;
    let topic = req
        .get("topic")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing schedule topic".to_string())?;
    let now = now_ms();
    let delay = req.get("delay_ms").and_then(|v| v.as_u64());
    let at = req.get("at_ms").and_then(|v| v.as_u64());
    let run_at_ms = match (delay, at) {
        (Some(_), Some(_)) => return Err("use either delay_ms or at_ms, not both".into()),
        (Some(delay), None) => {
            if delay > MAX_DELAY_MS {
                return Err("schedule delay exceeds 31 days".into());
            }
            now.saturating_add(delay)
        }
        (None, Some(at)) => at,
        (None, None) => return Err("missing delay_ms or at_ms".into()),
    };
    if run_at_ms > now.saturating_add(MAX_DELAY_MS) {
        return Err("schedule time is more than 31 days in the future".into());
    }
    let repeat_ms = match req.get("repeat_ms").and_then(|v| v.as_u64()) {
        Some(repeat) if repeat < MIN_REPEAT_MS => {
            return Err("repeat interval is below one second".into());
        }
        other => other,
    };
    let id = req
        .get("id")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .unwrap_or_else(|| generated_id(plugin_id));
    let task = ScheduledEvent {
        id,
        plugin_id: plugin_id.to_string(),
        topic: topic.to_string(),
        payload: req.get("payload").cloned().unwrap_or(serde_json::Value::Null),
        run_at_ms,
        repeat_ms,
        created_at_ms: now,
    };
    validate_task(&task)?;

    let mut tasks = load_tasks(config_root)?;
    tasks.retain(|existing| !(existing.plugin_id == plugin_id && existing.id == task.id));
    let plugin_count = tasks
        .iter()
        .filter(|existing| existing.plugin_id == plugin_id)
        .count();
    if plugin_count >= MAX_TASKS_PER_PLUGIN {
        return Err(format!("too many scheduled tasks for {plugin_id}"));
    }
    if tasks.len() >= MAX_TOTAL_TASKS {
        return Err("too many scheduled tasks".into());
    }
    tasks.push(task.clone());
    tasks.sort_by_key(|task| task.run_at_ms);
    save_tasks(config_root, &tasks)?;
    Ok(serde_json::json!({ "ok": true, "task": task }))
}

pub fn cancel_task(config_root: &Path, plugin_id: &str, id: &str) -> Result<bool, String> {
    let mut tasks = load_tasks(config_root)?;
    let before = tasks.len();
    tasks.retain(|task| !(task.plugin_id == plugin_id && task.id == id));
    if tasks.len() != before {
        save_tasks(config_root, &tasks)?;
        return Ok(true);
    }
    Ok(false)
}

pub fn list_tasks(config_root: &Path, plugin_id: &str) -> Result<Vec<ScheduledEvent>, String> {
    Ok(load_tasks(config_root)?
        .into_iter()
        .filter(|task| task.plugin_id == plugin_id)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_root(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "phoenix-scheduler-test-{name}-{}",
            std::process::id()
        ))
    }

    #[test]
    fn schedule_roundtrip_and_cancel() {
        let root = test_root("roundtrip");
        let _ = std::fs::remove_dir_all(&root);
        let value = schedule_from_json(
            &root,
            "reminder",
            r#"{"id":"one","topic":"wake","delay_ms":1000,"payload":{"text":"hi"}}"#,
        )
        .unwrap();
        assert_eq!(value["ok"], true);
        let tasks = list_tasks(&root, "reminder").unwrap();
        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].topic, "wake");
        assert!(cancel_task(&root, "reminder", "one").unwrap());
        assert!(list_tasks(&root, "reminder").unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_large_or_forgeable_topics_and_fast_repeats() {
        let root = test_root("invalid");
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            schedule_from_json(
                &root,
                "reminder",
                r#"{"topic":"gateway:message","delay_ms":1000}"#
            )
            .is_err()
        );
        assert!(
            schedule_from_json(
                &root,
                "reminder",
                r#"{"topic":"wake","delay_ms":1000,"repeat_ms":999}"#
            )
            .is_err()
        );
        let long = "a".repeat(MAX_PAYLOAD_BYTES + 1);
        let raw = format!(
            r#"{{"topic":"wake","delay_ms":1000,"payload":"{long}"}}"#
        );
        assert!(schedule_from_json(&root, "reminder", &raw).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}
