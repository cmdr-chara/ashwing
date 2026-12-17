use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use serde_json::{Map, Value};

use crate::RuntimeHandle;

const SENSITIVE_KEYS: &[&str] = &[
    "authorization",
    "token",
    "cookie",
    "secret",
    "password",
    "email",
    "mfa",
];

pub fn default_phoenix_log_path() -> PathBuf {
    if let Ok(path) = std::env::var("PHOENIX_MOD_LOG_FILE")
        && !path.is_empty()
    {
        return PathBuf::from(path);
    }
    if let Ok(state) = std::env::var("XDG_STATE_HOME")
        && !state.is_empty()
    {
        return PathBuf::from(state).join("discord-phoenix/logs/discord-desktop.log");
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    if cfg!(target_os = "macos") {
        PathBuf::from(home).join("Library/Application Support/libdiscord/logs/discord-desktop.log")
    } else {
        PathBuf::from(home).join(".local/state/discord-phoenix/logs/discord-desktop.log")
    }
}

pub fn classify_target(target: &str) -> Option<&'static str> {
    if target.starts_with("discord_desktop_workspace::session") {
        Some("phoenix:session")
    } else if target.starts_with("discord_desktop_workspace::window_visibility")
        || target.starts_with("discord_desktop_workspace::lifecycle")
    {
        Some("phoenix:window")
    } else if target.starts_with("discord_desktop_workspace::game_mode") {
        Some("phoenix:game_mode")
    } else if target.starts_with("discord_desktop_platform::appearance") {
        Some("phoenix:appearance")
    } else if target.starts_with("libdiscord::presence") {
        Some("phoenix:presence")
    } else if target.starts_with("discord_desktop_voice::") || target.starts_with("media::video") {
        Some("phoenix:voice")
    } else if target.starts_with("net::")
        || target.starts_with("discord_desktop_platform::lifecycle::network")
    {
        Some("phoenix:network")
    } else if target == "startup" {
        Some("phoenix:startup")
    } else {
        None
    }
}

pub fn scrub_value(val: &mut Value) {
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let lower = k.to_ascii_lowercase();
                if SENSITIVE_KEYS.iter().any(|s| lower.contains(s)) {
                    *v = Value::String("[redacted]".to_string());
                } else {
                    scrub_value(v);
                }
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                scrub_value(item);
            }
        }
        _ => {}
    }
}

pub fn parse_log_line(line: &str) -> Option<(String, Value)> {
    let mut obj: Map<String, Value> = serde_json::from_str(line).ok()?;
    let target = obj.get("target")?.as_str()?.to_string();
    let topic = classify_target(&target)?;
    let mut fields = obj
        .remove("fields")
        .unwrap_or_else(|| Value::Object(Map::new()));
    scrub_value(&mut fields);
    let payload = serde_json::json!({
        "timestamp": obj.get("timestamp").cloned().unwrap_or(Value::Null),
        "level": obj.get("level").cloned().unwrap_or(Value::Null),
        "target": target,
        "message": obj.get("message").cloned().unwrap_or(Value::Null),
        "fields": fields,
    });
    Some((topic.to_string(), payload))
}

pub fn spawn_log_tap(log_path: PathBuf, handle: RuntimeHandle) -> std::io::Result<()> {
    thread::Builder::new()
        .name("phoenix-mod-tap".to_string())
        .spawn(move || run_tap_loop(&log_path, &handle))?;
    Ok(())
}

fn run_tap_loop(log_path: &Path, handle: &RuntimeHandle) {
    let mut offset: u64 = std::fs::metadata(log_path).map(|m| m.len()).unwrap_or(0);
    // Start slightly before EOF on boot so we catch the current launch's startup/session lines.
    offset = offset.saturating_sub(16 * 1024);

    loop {
        if let Ok(meta) = std::fs::metadata(log_path) {
            let len = meta.len();
            if len < offset {
                // File rotated or truncated.
                offset = 0;
            }
            if len > offset
                && let Ok(mut file) = File::open(log_path)
                && file.seek(SeekFrom::Start(offset)).is_ok()
            {
                let mut reader = BufReader::new(file);
                let mut line = String::new();
                while let Ok(read) = reader.read_line(&mut line) {
                    if read == 0 {
                        break;
                    }
                    if !line.ends_with('\n') {
                        // Incomplete trailing line; retry on next poll.
                        break;
                    }
                    offset += read as u64;
                    if let Some((topic, payload)) = parse_log_line(line.trim()) {
                        let _ = handle.dispatch(topic, payload);
                    }
                    line.clear();
                }
            }
        }
        thread::sleep(Duration::from_millis(250));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_scrubs_structured_log_event() {
        let raw = r#"{"v":1,"timestamp":"2026-12-10T20:00:00Z","level":"INFO","target":"discord_desktop_workspace::session","message":"ready","fields":{"token":"secret123","account":1}}"#;
        let (topic, payload) = parse_log_line(raw).expect("should parse");
        assert_eq!(topic, "phoenix:session");
        assert_eq!(payload["fields"]["token"], "[redacted]");
        assert_eq!(payload["fields"]["account"], 1);
    }

    #[test]
    fn ignores_unmapped_noisy_targets() {
        let raw = r#"{"v":1,"timestamp":"2026-12-10T20:00:00Z","level":"INFO","target":"gpui::damage","message":"frame","fields":{}}"#;
        assert!(parse_log_line(raw).is_none());
    }
}
