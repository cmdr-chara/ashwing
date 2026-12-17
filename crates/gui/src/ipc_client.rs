use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Clone, Default, Deserialize)]
#[allow(dead_code)]
pub struct LiveStatus {
    pub pid: u32,
    pub exe: String,
    pub config_root: String,
    pub uptime_secs: u64,
    pub total_plugins: usize,
    pub loaded_plugins: usize,
    pub ipc_addr: String,
    #[serde(default)]
    pub event_counts: BTreeMap<String, u64>,
    #[serde(default)]
    pub active_panel: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[allow(dead_code)]
pub struct LivePlugin {
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    pub enabled: bool,
    pub loaded: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct DashboardSnapshot {
    pub connected: bool,
    pub status: Option<LiveStatus>,
    pub plugins: Vec<LivePlugin>,
    pub logs: Vec<String>,
    pub plugin_storage: BTreeMap<String, Value>,
    pub seen_hosts: BTreeMap<String, u64>,
    pub last_error: Option<String>,
}

fn ipc_call(addr: &str, cmd: &str) -> Result<Value, String> {
    let mut stream = TcpStream::connect(addr).map_err(|e| format!("IPC offline ({addr}): {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));
    let req = serde_json::json!({ "cmd": cmd });
    stream
        .write_all(format!("{req}\n").as_bytes())
        .map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).map_err(|e| e.to_string())?;
    let v: Value = serde_json::from_str(&line).map_err(|e| e.to_string())?;
    if v.get("ok").and_then(|b| b.as_bool()) == Some(true) {
        Ok(v.get("data").cloned().unwrap_or(Value::Null))
    } else {
        Err(v
            .get("error")
            .and_then(|s| s.as_str())
            .unwrap_or("IPC error")
            .to_string())
    }
}

pub fn trigger_reload(addr: &str) -> Result<LiveStatus, String> {
    let data = ipc_call(addr, "reload")?;
    serde_json::from_value(data).map_err(|e| e.to_string())
}

pub fn fetch_snapshot(addr: &str, config_root: &Path) -> DashboardSnapshot {
    let mut snap = DashboardSnapshot::default();

    let storage_dir = config_root.join("storage");
    if let Ok(entries) = fs::read_dir(&storage_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("json")
                && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                && let Ok(raw) = fs::read_to_string(&path)
                && let Ok(val) = serde_json::from_str::<Value>(&raw)
            {
                if let Some(hosts) = val.get("seen_hosts").and_then(|h| h.as_object()) {
                    for (host, count) in hosts {
                        if let Some(n) = count.as_u64() {
                            *snap.seen_hosts.entry(host.clone()).or_insert(0) += n;
                        }
                    }
                }
                snap.plugin_storage.insert(stem.to_string(), val);
            }
        }
    }

    match ipc_call(addr, "status") {
        Ok(data) => {
            snap.connected = true;
            snap.status = serde_json::from_value(data).ok();
        }
        Err(err) => {
            snap.last_error = Some(err);
            return snap;
        }
    }

    if let Ok(data) = ipc_call(addr, "plugins")
        && let Ok(list) = serde_json::from_value::<Vec<LivePlugin>>(data)
    {
        snap.plugins = list;
    }

    if let Ok(data) = ipc_call(addr, "logs")
        && let Ok(lines) = serde_json::from_value::<Vec<String>>(data)
    {
        snap.logs = lines;
    }

    snap
}
