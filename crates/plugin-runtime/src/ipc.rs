use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

use serde::{Deserialize, Serialize};

use crate::RuntimeHandle;

/// Loader-side composer tap registers its enter handler here: given nothing,
/// returns the dispatch verdict json `{action, had_draft}` or None when the
/// tap is inactive.
pub static COMPOSER_TAP_ENTER: std::sync::OnceLock<fn() -> Option<serde_json::Value>> =
    std::sync::OnceLock::new();
/// Loader-side composer tap state provider: `{draft_len, pid}` for the
/// resident hook companion's pre-filter cache.
pub static COMPOSER_TAP_STATE: std::sync::OnceLock<fn() -> Option<serde_json::Value>> =
    std::sync::OnceLock::new();
/// Loader-side element-rules status provider (`{enabled, id_hooked, into_any_hooked, rules_count, hits, writes, rules, seen_elements}`).
pub static ELEMENT_RULES_STATUS: std::sync::OnceLock<fn() -> serde_json::Value> =
    std::sync::OnceLock::new();
/// Loader-side element-rules live reload handler: accepts optional ad-hoc CSS override and returns updated status JSON.
pub static ELEMENT_RULES_RELOAD: std::sync::OnceLock<fn(Option<&str>) -> serde_json::Value> =
    std::sync::OnceLock::new();

#[derive(Debug, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum IpcRequest {
    Status,
    Plugins,
    Commands,
    Reload,
    Logs,
    Emit {
        topic: String,
        #[serde(default)]
        payload: serde_json::Value,
    },
    ComposerTapEnter,
    ComposerTapState,
    ElementRules,
    ElementRulesReload {
        #[serde(default)]
        css: Option<String>,
    },
}

#[derive(Debug, Serialize)]
struct IpcResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

pub fn spawn_ipc_server(addr: String, handle: RuntimeHandle) -> std::io::Result<()> {
    let listener = TcpListener::bind(&addr)?;
    thread::Builder::new()
        .name("phoenix-mod-ipc".to_string())
        .spawn(move || {
            for stream in listener.incoming().flatten() {
                let handle = handle.clone();
                let _ = thread::Builder::new()
                    .name("phoenix-mod-ipc-conn".to_string())
                    .spawn(move || handle_client(stream, handle));
            }
        })?;
    Ok(())
}

fn handle_client(mut stream: TcpStream, handle: RuntimeHandle) {
    let Ok(reader_stream) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(reader_stream);
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
        return;
    }

    let response = match serde_json::from_str::<IpcRequest>(line.trim()) {
        Err(err) => IpcResponse {
            ok: false,
            data: None,
            error: Some(format!("invalid request: {err}")),
        },
        Ok(req) => match req {
            IpcRequest::Status => to_resp(handle.status().map(|v| serde_json::to_value(v).unwrap_or_default())),
            IpcRequest::Plugins => to_resp(handle.plugins_summary().map(|v| serde_json::to_value(v).unwrap_or_default())),
            IpcRequest::Commands => to_resp(handle.commands().map(|v| serde_json::to_value(v).unwrap_or_default())),
            IpcRequest::Reload => to_resp(handle.reload_all().map(|v| serde_json::to_value(v).unwrap_or_default())),
            IpcRequest::Logs => to_resp(handle.recent_logs().map(|v| serde_json::to_value(v).unwrap_or_default())),
            IpcRequest::Emit { topic, payload } => {
                to_resp(handle.dispatch(topic, payload).map(|v| serde_json::to_value(v).unwrap_or_default()))
            }
            IpcRequest::ComposerTapEnter => {
                let v = COMPOSER_TAP_ENTER.get().and_then(|f| f());
                IpcResponse { ok: true, data: Some(v.unwrap_or(serde_json::json!({"action":"pass","had_draft":false}))), error: None }
            }
            IpcRequest::ComposerTapState => {
                let v = COMPOSER_TAP_STATE.get().and_then(|f| f());
                IpcResponse { ok: true, data: Some(v.unwrap_or(serde_json::json!({"draft_len":0}))), error: None }
            }
            IpcRequest::ElementRules => {
                let v = ELEMENT_RULES_STATUS.get().map(|f| f()).unwrap_or_else(|| {
                    serde_json::json!({
                        "enabled": false,
                        "id_hooked": false,
                        "into_any_hooked": false,
                        "rules_count": 0,
                        "hits": 0,
                        "writes": 0,
                        "rules": [],
                        "seen_elements": [],
                    })
                });
                IpcResponse { ok: true, data: Some(v), error: None }
            }
            IpcRequest::ElementRulesReload { css } => {
                let v = ELEMENT_RULES_RELOAD
                    .get()
                    .map(|f| f(css.as_deref()))
                    .unwrap_or_else(|| serde_json::json!({"reloaded": false}));
                IpcResponse { ok: true, data: Some(v), error: None }
            }
        },
    };

    if let Ok(raw) = serde_json::to_string(&response) {
        let _ = writeln!(stream, "{raw}");
    }
}

fn to_resp(res: Result<serde_json::Value, String>) -> IpcResponse {
    match res {
        Ok(data) => IpcResponse {
            ok: true,
            data: Some(data),
            error: None,
        },
        Err(err) => IpcResponse {
            ok: false,
            data: None,
            error: Some(err),
        },
    }
}
