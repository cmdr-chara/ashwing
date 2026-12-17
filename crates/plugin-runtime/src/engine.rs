use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, mpsc};

use rquickjs::{Context, Function, Object, Runtime};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::manifest::DiscoveredPlugin;
use crate::messages::{MessageStore, query_messages};
use crate::native::unload_owner;
use crate::themes::{clear_plugin_css, clear_plugin_theme, theme_request};

fn live_config_language(
    root: &Path,
    fallback: &str,
    cache: &Arc<Mutex<Option<(std::time::Instant, String)>>>,
) -> String {
    if let Ok(cache) = cache.lock() {
        if let Some((at, language)) = cache.as_ref() {
            if at.elapsed() < std::time::Duration::from_secs(1) {
                return language.clone();
            }
        }
    }
    let language = crate::config::load_config(root)
        .map(|cfg| cfg.language)
        .unwrap_or_else(|_| fallback.to_string());
    if let Ok(mut cache) = cache.lock() {
        *cache = Some((std::time::Instant::now(), language.clone()));
    }
    language
}

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("failed to create QuickJS runtime: {0}")]
    Runtime(String),
    #[error("failed to read plugin entry {path}: {source}")]
    ReadEntry {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("plugin JS error: {0}")]
    Js(String),
    #[error("plugin wasm error: {0}")]
    Wasm(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum HookAction {
    Pass,
    Drop,
    Modify { payload: serde_json::Value },
}

pub type LogSink = Arc<Mutex<Vec<String>>>;
pub type SubscriptionSink = Arc<RwLock<Vec<String>>>;

const JS_INTERRUPT_BUDGET: u64 = 1_000;

fn reset_js_interrupt_budget(counter: &Arc<AtomicU64>) {
    counter.store(0, Ordering::Relaxed);
}

pub(crate) struct SubscriptionRollbackGuard {
    sink: SubscriptionSink,
    len: usize,
    armed: bool,
}

impl SubscriptionRollbackGuard {
    pub(crate) fn new(sink: &SubscriptionSink) -> Self {
        let len = sink.read().map(|topics| topics.len()).unwrap_or(0);
        Self { sink: sink.clone(), len, armed: true }
    }

    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for SubscriptionRollbackGuard {
    fn drop(&mut self) {
        if self.armed
            && let Ok(mut topics) = self.sink.write()
        {
            topics.truncate(self.len);
        }
    }
}

pub(crate) fn topic_matches(subscription: &str, topic: &str) -> bool {
    if let Some(filter_json) = subscription.strip_prefix("discord-request-filter:") {
        let Some(request) = topic.strip_prefix("discord-request:") else {
            return false;
        };
        let Some((method, path)) = request.split_once(':') else {
            return false;
        };
        let Ok(filter) = serde_json::from_str::<serde_json::Value>(filter_json) else {
            return false;
        };
        let field = |name: &str| filter.get(name).and_then(|value| value.as_str()).unwrap_or_default();
        if filter.get("messageEdit").and_then(|value| value.as_bool()).unwrap_or(false) {
            let mut segments = path.split('/');
            return method.eq_ignore_ascii_case("patch")
                && segments.next() == Some("")
                && segments.next() == Some("channels")
                && segments.next().is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
                && segments.next() == Some("messages")
                && segments.next().is_some_and(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
                && segments.next().is_none();
        }
        let wanted_method = field("method").to_ascii_lowercase();
        return (wanted_method.is_empty() || method.eq_ignore_ascii_case(&wanted_method))
            && path.starts_with(field("pathPrefix"))
            && path.ends_with(field("pathSuffix"))
            && (field("pathIncludes").is_empty() || path.contains(field("pathIncludes")));
    }
    if let Some(filter_json) = subscription.strip_prefix("discord-response-filter:") {
        let Some(response) = topic.strip_prefix("discord-response:") else {
            return false;
        };
        let Some((method, path)) = response.split_once(':') else {
            return false;
        };
        let Ok(filter) = serde_json::from_str::<serde_json::Value>(filter_json) else {
            return false;
        };
        let field = |name: &str| filter.get(name).and_then(|value| value.as_str()).unwrap_or_default();
        let wanted_method = field("method").to_ascii_lowercase();
        return (wanted_method.is_empty() || method.eq_ignore_ascii_case(&wanted_method))
            && path.starts_with(field("pathPrefix"))
            && path.ends_with(field("pathSuffix"))
            && (field("pathIncludes").is_empty() || path.contains(field("pathIncludes")));
    }
    if let Some(filter_json) = subscription.strip_prefix("discord-response-edit-filter:") {
        let Some(response) = topic.strip_prefix("discord-response-edit:") else {
            return false;
        };
        let Some((method, path)) = response.split_once(':') else {
            return false;
        };
        let Ok(filter) = serde_json::from_str::<serde_json::Value>(filter_json) else {
            return false;
        };
        let field = |name: &str| filter.get(name).and_then(|value| value.as_str()).unwrap_or_default();
        let wanted_method = field("method").to_ascii_lowercase();
        return (wanted_method.is_empty() || method.eq_ignore_ascii_case(&wanted_method))
            && path.starts_with(field("pathPrefix"))
            && path.ends_with(field("pathSuffix"))
            && (field("pathIncludes").is_empty() || path.contains(field("pathIncludes")));
    }
    if let Some(prefix) = subscription.strip_suffix('*') {
        topic.starts_with(prefix)
    } else {
        subscription == topic
    }
}

pub(crate) fn is_message_send_filter_topic(topic: &str) -> bool {
    let Some(filter_json) = topic.strip_prefix("discord-request-filter:") else {
        return false;
    };
    let Ok(filter) = serde_json::from_str::<serde_json::Value>(filter_json) else {
        return false;
    };
    filter.get("method").and_then(|v| v.as_str()).unwrap_or_default().eq_ignore_ascii_case("post")
        && filter.get("pathPrefix").and_then(|v| v.as_str()).unwrap_or_default().is_empty()
        && filter.get("pathSuffix").and_then(|v| v.as_str()).unwrap_or_default() == "/messages"
        && filter.get("pathIncludes").and_then(|v| v.as_str()).unwrap_or_default().is_empty()
}

pub(crate) fn is_message_edit_filter_topic(topic: &str) -> bool {
    let Some(filter_json) = topic.strip_prefix("discord-request-filter:") else {
        return false;
    };
    let Ok(filter) = serde_json::from_str::<serde_json::Value>(filter_json) else {
        return false;
    };
    filter.get("messageEdit").and_then(|value| value.as_bool()).unwrap_or(false)
        && filter.get("method").and_then(|v| v.as_str()).unwrap_or_default().eq_ignore_ascii_case("patch")
}

pub struct JsPluginInstance {
    pub id: String,
    permissions: Vec<String>,
    config_root: PathBuf,
    command_registry: crate::commands::CommandRegistry,
    owned_topics: Arc<Mutex<std::collections::HashMap<String, usize>>>,
    interrupt_budget: Arc<AtomicU64>,
    _runtime: Runtime,
    context: Context,
}

fn read_storage_json(path: &Path) -> String {
    let raw = fs::read_to_string(path).unwrap_or_else(|_| "{}".to_string());
    if serde_json::from_str::<serde_json::Value>(&raw)
        .map(|value| value.is_object())
        .unwrap_or(false)
    {
        raw
    } else {
        "{}".to_string()
    }
}

pub(crate) fn write_storage_json(path: &Path, json_str: &str) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    static WRITE_COUNTER: AtomicU64 = AtomicU64::new(1);
    let tmp = path.with_extension(format!(
        "json.tmp-{}-{}",
        std::process::id(),
        WRITE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    if fs::write(&tmp, json_str).is_ok() {
        if fs::rename(&tmp, path).is_err() {
            let _ = fs::remove_file(&tmp);
        }
    }
}

fn valid_open_url(url: &str, grant_http: bool) -> bool {
    if url.len() > 2048 || url.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return false;
    }
    if url.starts_with("discord://") {
        return true;
    }
    grant_http && (url.starts_with("https://") || url.starts_with("http://"))
}

pub(crate) fn open_url(url: &str, grant_http: bool) -> bool {
    if !valid_open_url(url, grant_http) {
        return false;
    }
    #[cfg(target_os = "macos")]
    let mut command = {
        let mut command = std::process::Command::new("open");
        command.arg(url);
        command
    };
    #[cfg(target_os = "windows")]
    let mut command = {
        let mut command = std::process::Command::new("explorer");
        command.arg(url);
        command
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut command = {
        let mut command = std::process::Command::new("xdg-open");
        command.arg(url);
        command
    };
    command.spawn().is_ok()
}

/// Synchronous plugin HTTP request through the system `curl` binary, matching
/// the workspace convention. Input is a JSON object `{url, method?, headers?,
/// body?, timeout?}`; the reply JSON is `{status, body}` or `{error}`.
pub(crate) fn http_request_json(raw: &str) -> String {
    let fail = |msg: &str| serde_json::json!({ "error": msg }).to_string();
    let req: serde_json::Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(_) => return fail("invalid request json"),
    };
    let Some(url) = req.get("url").and_then(|u| u.as_str()) else {
        return fail("missing url");
    };
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return fail("only http(s) urls");
    }
    let method = req
        .get("method")
        .and_then(|m| m.as_str())
        .unwrap_or("GET")
        .to_ascii_uppercase();
    if !method.chars().all(|c| c.is_ascii_alphabetic()) || method.len() > 16 {
        return fail("invalid method");
    }
    let timeout = req
        .get("timeout")
        .and_then(|t| t.as_u64())
        .unwrap_or(20)
        .min(60);

    const MAX_HTTP_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;
    static HTTP_OUTPUT_COUNTER: AtomicU64 = AtomicU64::new(1);
    let output_path = std::env::temp_dir().join(format!(
        "phoenix-plugin-http-{}-{}.body",
        std::process::id(),
        HTTP_OUTPUT_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let mut cmd = std::process::Command::new("curl");
    cmd.arg("-sS")
        .arg("-X")
        .arg(&method)
        .arg("-m")
        .arg(timeout.to_string())
        .arg("--proto")
        .arg("=http,https")
        .arg("--proto-redir")
        .arg("=http,https")
        .arg("--max-filesize")
        .arg(MAX_HTTP_RESPONSE_BYTES.to_string())
        .arg("--output")
        .arg(&output_path)
        .arg("-w")
        .arg("%{http_code}");
    if let Some(headers) = req.get("headers").and_then(|h| h.as_object()) {
        for (k, v) in headers {
            if k.chars().any(|c| c == '\n' || c == '\r' || c == ':') {
                continue;
            }
            if let Some(val) = v.as_str() {
                if val.chars().any(|c| c == '\n' || c == '\r') {
                    continue;
                }
                cmd.arg("-H").arg(format!("{k}: {val}"));
            }
        }
    }
    if let Some(body) = req.get("body") {
        let data = if let Some(s) = body.as_str() {
            s.to_string()
        } else {
            body.to_string()
        };
        cmd.arg("--data-binary").arg(data);
    }
    cmd.arg(url);
    cmd.stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped());

    let out = match cmd.output() {
        Ok(o) => o,
        Err(e) => {
            let _ = std::fs::remove_file(&output_path);
            return fail(&format!("curl spawn: {e}"));
        }
    };
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let _ = std::fs::remove_file(&output_path);
        return fail(&format!("curl: {}", err.trim()));
    }
    let status = String::from_utf8_lossy(&out.stdout).trim().parse::<u32>().unwrap_or(0);
    let file = match std::fs::File::open(&output_path) {
        Ok(file) => file,
        Err(e) => {
            let _ = std::fs::remove_file(&output_path);
            return fail(&format!("response read: {e}"));
        }
    };
    let mut limited = file.take(MAX_HTTP_RESPONSE_BYTES + 1);
    let mut bytes = Vec::new();
    use std::io::Read;
    if let Err(e) = limited.read_to_end(&mut bytes) {
        let _ = std::fs::remove_file(&output_path);
        return fail(&format!("response read: {e}"));
    }
    let _ = std::fs::remove_file(&output_path);
    if bytes.len() as u64 > MAX_HTTP_RESPONSE_BYTES {
        return fail("response exceeds 4 MiB plugin limit");
    }
    let body = String::from_utf8_lossy(&bytes);
    serde_json::json!({
        "status": status,
        "body": body,
    })
    .to_string()
}

static ASYNC_CALLBACK_ID: AtomicU64 = AtomicU64::new(1);

fn current_runtime_tx() -> Option<mpsc::Sender<crate::RuntimeCmd>> {
    crate::CURRENT_RUNTIME_TX.with(|slot| slot.borrow().clone())
}

fn queue_plugin_async_result(
    tx: &mpsc::Sender<crate::RuntimeCmd>,
    plugin_id: &str,
    id: u64,
    result: serde_json::Value,
) -> bool {
    let (reply, _rx) = mpsc::channel();
    tx.send(crate::RuntimeCmd::Dispatch {
        topic: format!("phoenix-async:{plugin_id}"),
        payload: serde_json::json!({ "id": id, "result": result }),
        reply,
        sync_hook: None,
    })
    .is_ok()
}

struct PendingHookCompletion {
    plugin_id: String,
    reply: mpsc::Sender<HookAction>,
    created: std::time::Instant,
    fallback: Option<HookAction>,
}

static PENDING_HOOK_COMPLETIONS: std::sync::LazyLock<Mutex<HashMap<u64, PendingHookCompletion>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

thread_local! {
    static ACTIVE_HOOK: std::cell::RefCell<Option<(String, Vec<u64>, mpsc::Sender<HookAction>, Option<crate::SyncHookSender>)>> =
        const { std::cell::RefCell::new(None) };
}

pub(crate) fn begin_hook_dispatch(
    topic: &str,
    reply: &mpsc::Sender<HookAction>,
    sync_hook: Option<crate::SyncHookSender>,
) {
    ACTIVE_HOOK.with(|slot| {
        *slot.borrow_mut() = Some((topic.to_string(), Vec::new(), reply.clone(), sync_hook));
    });
}

pub(crate) fn end_hook_dispatch() -> Vec<u64> {
    ACTIVE_HOOK.with(|slot| slot.borrow_mut().take().map(|(_, deferred, _, _)| deferred).unwrap_or_default())
}

pub(crate) fn arm_deferred_hooks(ids: &[u64], fallback: HookAction) {
    if let Ok(mut pending) = PENDING_HOOK_COMPLETIONS.lock() {
        for id in ids {
            if let Some(item) = pending.get_mut(id) {
                item.fallback = Some(fallback.clone());
            }
        }
    }
}

fn defer_active_hook(plugin_id: &str) -> u64 {
    ACTIVE_HOOK.with(|slot| {
        let mut slot = slot.borrow_mut();
        let Some((topic, deferred, reply, _)) = slot.as_mut() else {
            return 0;
        };
        if !topic.starts_with("discord-request:")
            && !topic.starts_with("discord-response-edit:")
            && !topic.starts_with("gateway-send:")
            && !topic.starts_with("gateway:")
        {
            return 0;
        }
        let id = ASYNC_CALLBACK_ID.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut pending) = PENDING_HOOK_COMPLETIONS.lock() {
            let cutoff = std::time::Instant::now() - std::time::Duration::from_secs(60);
            pending.retain(|_, item| item.created > cutoff);
            pending.insert(
                id,
                PendingHookCompletion {
                    plugin_id: plugin_id.to_string(),
                    reply: reply.clone(),
                    created: std::time::Instant::now(),
                    fallback: None,
                },
            );
            deferred.push(id);
            return id;
        }
        0
    })
}

fn complete_deferred_hook(plugin_id: &str, id: u64, raw: &str) -> bool {
    let completion = PENDING_HOOK_COMPLETIONS
        .lock()
        .ok()
        .and_then(|mut pending| pending.remove(&id))
        .filter(|item| item.plugin_id == plugin_id);
    let Some(completion) = completion else {
        return false;
    };
    let result = serde_json::from_str::<serde_json::Value>(raw).unwrap_or_else(|_| serde_json::json!({}));
    let action = match result.get("action").and_then(|v| v.as_str()) {
        Some("drop") => HookAction::Drop,
        Some("modify") if result.get("payload").is_some() => HookAction::Modify {
            payload: result.get("payload").cloned().unwrap_or(serde_json::Value::Null),
        },
        _ => completion.fallback.clone().unwrap_or(HookAction::Pass),
    };
    completion.reply.send(action).is_ok()
}

pub(crate) fn request_sync_gateway_dispatch(event: &str, payload: &serde_json::Value) -> bool {
    if event.is_empty()
        || event.len() > 128
        || !event.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        || !payload.is_object()
    {
        return false;
    }
    let sender = ACTIVE_HOOK.with(|slot| {
        slot.borrow()
            .as_ref()
            .and_then(|(_, _, _, sync_hook)| sync_hook.clone())
    });
    let Some(sender) = sender else {
        return false;
    };
    let (reply, rx) = mpsc::channel();
    if sender
        .send(crate::SyncHookRequest::GatewayDispatch {
            event: event.to_string(),
            payload: payload.clone(),
            reply,
        })
        .is_err()
    {
        return false;
    }
    rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap_or(false)
}

pub(crate) fn copy_text_to_clipboard(text: &str) -> bool {
    if text.len() > 1024 * 1024 {
        return false;
    }
    fn pipe(command: &mut std::process::Command, text: &str) -> bool {
        use std::io::Write;
        let Ok(mut child) = command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        else {
            return false;
        };
        let written = child
            .stdin
            .as_mut()
            .and_then(|stdin| stdin.write_all(text.as_bytes()).ok())
            .is_some();
        drop(child.stdin.take());
        written && child.wait().map(|status| status.success()).unwrap_or(false)
    }
    #[cfg(target_os = "macos")]
    {
        let mut command = std::process::Command::new("pbcopy");
        return pipe(&mut command, text);
    }
    #[cfg(target_os = "windows")]
    {
        let mut command = std::process::Command::new("powershell");
        command.args(["-NoProfile", "-Command", "[Console]::In.ReadToEnd() | Set-Clipboard"]);
        return pipe(&mut command, text);
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for (program, args) in [
            ("wl-copy", Vec::<&str>::new()),
            ("xclip", vec!["-selection", "clipboard"]),
            ("xsel", vec!["--clipboard", "--input"]),
        ] {
            let mut command = std::process::Command::new(program);
            command.args(args);
            if pipe(&mut command, text) {
                return true;
            }
        }
        return false;
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", unix)))]
    false
}

impl JsPluginInstance {
    pub fn load(
        plugin: &DiscoveredPlugin,
        settings: &serde_json::Value,
        storage_path: PathBuf,
        ui_path: PathBuf,
        logs: LogSink,
        subscriptions: SubscriptionSink,
        message_store: MessageStore,
        command_registry: crate::commands::CommandRegistry,
        host_info_json: &str,
    ) -> Result<Self, EngineError> {
        let mut subscription_guard = SubscriptionRollbackGuard::new(&subscriptions);
        let source = fs::read_to_string(&plugin.entry_path).map_err(|source| {
            EngineError::ReadEntry {
                path: plugin.entry_path.display().to_string(),
                source,
            }
        })?;

        let runtime = Runtime::new().map_err(|e| EngineError::Runtime(e.to_string()))?;
        runtime.set_memory_limit(16 * 1024 * 1024);
        runtime.set_max_stack_size(512 * 1024);
        let interrupt_budget = Arc::new(AtomicU64::new(0));
        let interrupt_handler_budget = interrupt_budget.clone();
        runtime.set_interrupt_handler(Some(Box::new(move || {
            interrupt_handler_budget.fetch_add(1, Ordering::Relaxed) >= JS_INTERRUPT_BUDGET
        })));
        let context = Context::full(&runtime).map_err(|e| EngineError::Runtime(e.to_string()))?;

        let plugin_id = plugin.manifest.id.clone();
        let permissions = plugin.manifest.permissions.clone();
        let grant_ui = permissions.iter().any(|p| p == "ui");
        let mut effective_settings = serde_json::Map::new();
        for setting in &plugin.manifest.settings {
            effective_settings.insert(setting.key.clone(), setting.default.clone());
        }
        if let Some(configured) = settings.as_object() {
            for (key, value) in configured {
                effective_settings.insert(key.clone(), value.clone());
            }
        }
        let settings_json = serde_json::Value::Object(effective_settings).to_string();
        let initial_storage = read_storage_json(&storage_path);
        let config_root = storage_path
            .parent()
            .and_then(|path| path.parent())
            .unwrap_or_else(|| std::path::Path::new("."))
            .to_path_buf();
        let settings_dir = config_root.join("plugin-settings");
        let settings_values_path = settings_dir.join(format!("{plugin_id}.json"));
        let settings_schema_path = settings_dir.join(format!("{plugin_id}.schema.json"));
        let legacy_settings_values_path = ui_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("settings-values.json");
        if !settings_values_path.exists() && legacy_settings_values_path.is_file() {
            if let Some(parent) = settings_values_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::copy(&legacy_settings_values_path, &settings_values_path);
        }
        let initial_settings_values = read_storage_json(&settings_values_path);
        let owned_topic_counts =
            Arc::new(Mutex::new(std::collections::HashMap::<String, usize>::new()));

        let _ = std::fs::remove_file(&settings_schema_path);
        let load_result = context.with(|ctx| -> Result<(), EngineError> {
            let globals = ctx.globals();
            let api = Object::new(ctx.clone()).map_err(|e| EngineError::Js(e.to_string()))?;

            let log_id = plugin_id.clone();
            let log_sink = logs.clone();
            let log_fn = Function::new(ctx.clone(), move |msg: String| {
                if let Ok(mut buf) = log_sink.lock() {
                    if buf.len() >= 256 {
                        buf.remove(0);
                    }
                    buf.push(format!("[{log_id}] {msg}"));
                }
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;

            let grant_storage = permissions.iter().any(|p| p == "storage");
            let persist_path = storage_path.clone();
            let deny_log_id = plugin_id.clone();
            let deny_sink = logs.clone();
            let save_storage_fn = Function::new(ctx.clone(), move |raw: String| {
                if grant_storage {
                    write_storage_json(&persist_path, &raw);
                } else if let Ok(mut buf) = deny_sink.lock() {
                    buf.push(format!(
                        "[{deny_log_id}] storage write denied: add \"storage\" to permissions in plugin.json"
                    ));
                }
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;

            let persist_ui_path = ui_path.clone();
            let save_ui_fn = Function::new(ctx.clone(), move |raw: String| -> bool {
                if !grant_ui {
                    return false;
                }
                write_storage_json(&persist_ui_path, &raw);
                true
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;

            let persist_settings_values_path = settings_values_path.clone();
            let save_settings_values_fn = Function::new(ctx.clone(), move |raw: String| {
                if grant_ui {
                    write_storage_json(&persist_settings_values_path, &raw);
                }
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;

            let persist_settings_schema_path = settings_schema_path.clone();
            let save_settings_schema_fn = Function::new(ctx.clone(), move |raw: String| {
                if grant_ui {
                    write_storage_json(&persist_settings_schema_path, &raw);
                }
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;

            let grant_messages = permissions.iter().any(|p| p == "messages");
            let query_store = message_store.clone();
            let messages_fn = Function::new(ctx.clone(), move |raw: String| {
                if grant_messages {
                    query_messages(&query_store, &raw)
                } else {
                    "null".to_string()
                }
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;

            let command_owner = plugin_id.clone();
            let command_registry = command_registry.clone();
            let grant_command_registration = permissions.iter().any(|p| p == "messages" || p == "commands");
            let commands_fn = Function::new(ctx.clone(), move |raw: String| {
                let request: serde_json::Value = serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({}));
                if request.get("op").and_then(|v| v.as_str()) == Some("register") && !grant_command_registration {
                    return serde_json::json!({ "error": "permission denied: add \"commands\" or \"messages\" to permissions in plugin.json" }).to_string();
                }
                crate::commands::request(&command_registry, &command_owner, &raw)
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;

            let theme_root = config_root.clone();
            let theme_owner = plugin_id.clone();
            let grant_themes = permissions.iter().any(|p| p == "themes");
            let themes_fn = Function::new(ctx.clone(), move |raw: String| {
                if !grant_themes {
                    return serde_json::json!({ "error": "permission denied: add \"themes\" to permissions in plugin.json" }).to_string();
                }
                theme_request(&theme_root, &theme_owner, &raw)
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;

            let restart_root = config_root.clone();
            let restart_owner = plugin_id.clone();
            let restart_fn = Function::new(ctx.clone(), move |raw: String| {
                crate::restart::restart_request(&restart_root, &restart_owner, &raw)
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;

            let grant_native = permissions.iter().any(|p| p == "native");
            let native_owner = plugin_id.clone();
            let native_root = plugin.root_dir.clone();
            let native_fn = Function::new(ctx.clone(), move |raw: String| {
                if !grant_native {
                    return serde_json::json!({ "error": "permission denied: add \"native\" to permissions in plugin.json" }).to_string();
                }
                crate::native::request(&native_owner, &native_root, &raw)
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;

            let grant_open_http = permissions.iter().any(|p| p == "http");
            let open_url_fn = Function::new(ctx.clone(), move |url: String| {
                open_url(&url, grant_open_http)
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;
            let grant_ui_copy = permissions.iter().any(|p| p == "ui");
            let copy_text_fn = Function::new(ctx.clone(), move |text: String| {
                grant_ui_copy && copy_text_to_clipboard(&text)
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;
            let grant_ui_toast = permissions.iter().any(|p| p == "ui");
            let toast_fn = Function::new(ctx.clone(), move |text: String| {
                grant_ui_toast && crate::messages::emit_toast(&text)
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;

            api.set("pluginId", plugin_id.as_str())
                .map_err(|e| EngineError::Js(e.to_string()))?;
            let platform = if cfg!(windows) {
                "windows"
            } else if cfg!(target_os = "macos") {
                "macos"
            } else {
                "linux"
            };
            api.set("platform", platform)
                .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("log", log_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_settingsJson", settings_json.as_str())
                .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_hostJson", host_info_json)
                .map_err(|e| EngineError::Js(e.to_string()))?;
            let fallback_language = serde_json::from_str::<serde_json::Value>(host_info_json)
                .ok()
                .and_then(|v| v.get("language").and_then(|l| l.as_str()).map(str::to_string))
                .unwrap_or_else(|| "en".into());
            let language_cache = Arc::new(Mutex::new(None));
            let localization_root = config_root.clone();
            let translate_fallback = fallback_language.clone();
            let translate_cache = language_cache.clone();
            let translate_fn = Function::new(ctx.clone(), move |key: String| {
                let language = live_config_language(&localization_root, &translate_fallback, &translate_cache);
                crate::localization::translate(&language, &key).into_owned()
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_translate", translate_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;
            let language_root = config_root.clone();
            let language_fn = Function::new(ctx.clone(), move || {
                live_config_language(&language_root, &fallback_language, &language_cache)
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_language", language_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;
            let visible_storage = if grant_storage { initial_storage.as_str() } else { "{}" };
            api.set("_storageJson", visible_storage)
                .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_saveStorage", save_storage_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_saveUi", save_ui_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;
            let ui_allowed_fn = Function::new(ctx.clone(), move || grant_ui)
                .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_uiAllowed", ui_allowed_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;
            let page_icon = Function::new(ctx.clone(), move |value: String, svg: bool| {
                if !grant_ui {
                    return None;
                }
                let id = crate::ui_icons::page_icon_id(&value)?;
                if svg { crate::ui_icons::svg(id) } else { Some(id) }
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_pageIcon", page_icon)
                .map_err(|e| EngineError::Js(e.to_string()))?;
            let visible_settings_values = if grant_ui { initial_settings_values.as_str() } else { "{}" };
            api.set("_settingsValuesJson", visible_settings_values)
                .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_saveSettingsValues", save_settings_values_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_saveSettingsSchema", save_settings_schema_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_messages", messages_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_commands", commands_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_themes", themes_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_native", native_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_restart", restart_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_openUrl", open_url_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_copyText", copy_text_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_toast", toast_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;

            let grant_gateway = permissions.iter().any(|p| p == "gateway" || p == "hooks");
            let grant_gateway_send = permissions.iter().any(|p| p == "gateway-send" || p == "hooks");
            let grant_discord = permissions.iter().any(|p| p == "discord" || p == "hooks");
            let grant_messages = permissions.iter().any(|p| p == "messages");
            let grant_commands = permissions.iter().any(|p| p == "commands");
            let grant_scheduler_events = permissions.iter().any(|p| p == "scheduler");
            let grant_notifications_events = permissions.iter().any(|p| p == "notifications");
            let subscription_plugin_id = plugin_id.clone();
            let subscribe_owned = owned_topic_counts.clone();
            let subscribe_sink = subscriptions.clone();
            let subscribe_fn = Function::new(ctx.clone(), move |topic: String| {
                if (topic.starts_with("gateway:") || topic.starts_with("gateway-after:")) && !grant_gateway {
                    return false;
                }
                if topic.starts_with("gateway-send:") && !grant_gateway_send {
                    return false;
                }
                if topic.starts_with("scheduler:") && !grant_scheduler_events {
                    return false;
                }
                if topic.starts_with("commands:") && !grant_commands {
                    return false;
                }
                if topic.starts_with("ui:") {
                    let own_prefix = format!("ui:{subscription_plugin_id}:");
                    if !grant_ui || !topic.starts_with(&own_prefix) {
                        return false;
                    }
                }
                if topic.starts_with("notification-action:") {
                    let own_prefix = format!("notification-action:{subscription_plugin_id}:");
                    if !grant_notifications_events || !topic.starts_with(&own_prefix) {
                        return false;
                    }
                }
                if topic.starts_with("phoenix-async:") && topic != format!("phoenix-async:{subscription_plugin_id}") {
                    return false;
                }
                if (topic.starts_with("discord-request:") || topic.starts_with("discord-request-filter:") || topic.starts_with("discord-response:") || topic.starts_with("discord-response-filter:") || topic.starts_with("discord-response-edit:") || topic.starts_with("discord-response-edit-filter:"))
                    && !grant_discord
                    && !(grant_messages && (is_message_send_filter_topic(&topic) || is_message_edit_filter_topic(&topic)))
                {
                    return false;
                }
                let Ok(mut topics) = subscribe_sink.write() else {
                    return false;
                };
                let Ok(mut owned) = subscribe_owned.lock() else {
                    return false;
                };
                topics.push(topic.clone());
                *owned.entry(topic).or_insert(0) += 1;
                true
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_subscribe", subscribe_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;

            let unsubscribe_owned = owned_topic_counts.clone();
            let unsubscribe_sink = subscriptions.clone();
            let unsubscribe_fn = Function::new(ctx.clone(), move |topic: String| -> bool {
                let Ok(mut topics) = unsubscribe_sink.write() else {
                    return false;
                };
                let Ok(mut owned) = unsubscribe_owned.lock() else {
                    return false;
                };
                let Some(count) = owned.get_mut(&topic) else {
                    return false;
                };
                if *count > 1 {
                    *count -= 1;
                } else {
                    owned.remove(&topic);
                }
                if let Some(pos) = topics.iter().position(|t| t == &topic) {
                    topics.remove(pos);
                }
                true
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_unsubscribe", unsubscribe_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;

            let gateway_inject_fn = Function::new(ctx.clone(), move |raw: String| {
                if !grant_gateway {
                    return serde_json::json!({ "queued": false, "error": "permission denied: add \"gateway\" to permissions in plugin.json" }).to_string();
                }
                let request: serde_json::Value = serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({}));
                let event = request.get("event").and_then(|v| v.as_str()).unwrap_or_default();
                let payload = request.get("payload").cloned().unwrap_or(serde_json::Value::Null);
                if !payload.is_object() {
                    return serde_json::json!({ "queued": false, "error": "gateway payload must be an object" }).to_string();
                }
                let queued = crate::messages::inject_gateway_event(event, &payload);
                serde_json::json!({ "queued": queued }).to_string()
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_gateway", gateway_inject_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;

            let gateway_dispatch_fn = Function::new(ctx.clone(), move |raw: String| {
                if !grant_gateway {
                    return false;
                }
                let request: serde_json::Value = serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({}));
                let event = request.get("event").and_then(|v| v.as_str()).unwrap_or_default();
                let payload = request.get("payload").cloned().unwrap_or(serde_json::Value::Null);
                request_sync_gateway_dispatch(event, &payload)
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_gatewayDispatch", gateway_dispatch_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;

            let stores_fn = Function::new(ctx.clone(), move |raw: String| {
                if !grant_gateway {
                    return serde_json::json!({ "error": "permission denied: add \"gateway\" to permissions in plugin.json" }).to_string();
                }
                crate::stores::stores_request(&raw)
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_stores", stores_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;


            let grant_gateway_emit = permissions.iter().any(|p| p == "gateway" || p == "hooks");
            let emit_fn = Function::new(ctx.clone(), move |name: String, payload: String| -> bool {
                grant_gateway_emit && crate::inject_event(&name, &payload)
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_emitGateway", emit_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;
            let grant_notifications = permissions.iter().any(|p| p == "notifications");
            let notify_root = storage_path
                .parent()
                .and_then(|p| p.parent())
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| crate::config::default_config_root());
            let notify_plugin_id = plugin_id.clone();
            let notify_config_root = notify_root.clone();
            let notify_fn = Function::new(ctx.clone(), move |raw: String| -> bool {
                if !grant_notifications {
                    return false;
                }
                let Ok(def) = serde_json::from_str::<serde_json::Value>(&raw) else {
                    return false;
                };
                let (severity, category, title, body, progress, actions) =
                    crate::notifications::plugin_notification_parts(&def);
                crate::notifications::add_notification_details(
                    &notify_config_root,
                    severity,
                    &category,
                    &notify_plugin_id,
                    &title,
                    &body,
                    progress,
                    actions,
                )
                .is_ok()
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_notify", notify_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;

            let grant_http = permissions.iter().any(|p| p == "http");
            let http_fn = Function::new(ctx.clone(), move |raw: String| {
                if grant_http {
                    http_request_json(&raw)
                } else {
                    serde_json::json!({ "error": "permission denied: add \"http\" to permissions in plugin.json" }).to_string()
                }
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_http", http_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;

            let sleep_plugin_id = plugin_id.clone();
            let sleep_fn = Function::new(ctx.clone(), move |ms: f64| -> u64 {
                let Some(tx) = current_runtime_tx() else {
                    return 0;
                };
                let ms = if ms.is_finite() { ms.clamp(0.0, 3_600_000.0) } else { 0.0 };
                let id = ASYNC_CALLBACK_ID.fetch_add(1, Ordering::Relaxed);
                let plugin_id = sleep_plugin_id.clone();
                std::thread::spawn(move || {
                    if ms > 0.0 {
                        std::thread::sleep(std::time::Duration::from_millis(ms as u64));
                    }
                    let _ = queue_plugin_async_result(&tx, &plugin_id, id, serde_json::json!({ "ok": true }));
                });
                id
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_sleepAsync", sleep_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;

            let fetch_plugin_id = plugin_id.clone();
            let fetch_fn = Function::new(ctx.clone(), move |raw: String| -> u64 {
                let Some(tx) = current_runtime_tx() else {
                    return 0;
                };
                let id = ASYNC_CALLBACK_ID.fetch_add(1, Ordering::Relaxed);
                let plugin_id = fetch_plugin_id.clone();
                if !grant_http {
                    let _ = queue_plugin_async_result(
                        &tx,
                        &plugin_id,
                        id,
                        serde_json::json!({ "error": "permission denied: add \"http\" to permissions in plugin.json" }),
                    );
                    return id;
                }
                std::thread::spawn(move || {
                    let response = http_request_json(&raw);
                    let result = serde_json::from_str::<serde_json::Value>(&response)
                        .unwrap_or_else(|_| serde_json::json!({ "error": "bad reply" }));
                    let _ = queue_plugin_async_result(&tx, &plugin_id, id, result);
                });
                id
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_fetchAsync", fetch_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;

            let defer_plugin_id = plugin_id.clone();
            let defer_hook_fn = Function::new(ctx.clone(), move || -> u64 {
                defer_active_hook(&defer_plugin_id)
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_deferHook", defer_hook_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;

            let complete_plugin_id = plugin_id.clone();
            let complete_hook_fn = Function::new(ctx.clone(), move |id: f64, raw: String| -> bool {
                if !id.is_finite() || id < 0.0 {
                    return false;
                }
                complete_deferred_hook(&complete_plugin_id, id as u64, &raw)
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_completeHook", complete_hook_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;

            let grant_scheduler = permissions.iter().any(|p| p == "scheduler");
            let schedule_root = notify_root.clone();
            let schedule_plugin = plugin_id.clone();
            let schedule_fn = Function::new(ctx.clone(), move |raw: String| -> String {
                if !grant_scheduler {
                    return serde_json::json!({
                        "error": "permission denied: add \"scheduler\" to permissions in plugin.json"
                    })
                    .to_string();
                }
                match crate::scheduler::schedule_from_json(&schedule_root, &schedule_plugin, &raw)
                {
                    Ok(value) => value.to_string(),
                    Err(error) => serde_json::json!({ "error": error }).to_string(),
                }
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_schedule", schedule_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;

            let cancel_root = notify_root.clone();
            let cancel_plugin = plugin_id.clone();
            let cancel_schedule_fn = Function::new(ctx.clone(), move |raw: String| -> String {
                if !grant_scheduler {
                    return serde_json::json!({
                        "error": "permission denied: add \"scheduler\" to permissions in plugin.json"
                    })
                    .to_string();
                }
                match crate::scheduler::cancel_task(&cancel_root, &cancel_plugin, raw.trim()) {
                    Ok(cancelled) => serde_json::json!({ "ok": true, "cancelled": cancelled })
                        .to_string(),
                    Err(error) => serde_json::json!({ "error": error }).to_string(),
                }
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_cancelSchedule", cancel_schedule_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;

            let list_root = notify_root.clone();
            let list_plugin = plugin_id.clone();
            let list_schedules_fn = Function::new(ctx.clone(), move |_unused: String| -> String {
                if !grant_scheduler {
                    return serde_json::json!({
                        "error": "permission denied: add \"scheduler\" to permissions in plugin.json"
                    })
                    .to_string();
                }
                match crate::scheduler::list_tasks(&list_root, &list_plugin) {
                    Ok(tasks) => serde_json::json!({ "ok": true, "tasks": tasks }).to_string(),
                    Err(error) => serde_json::json!({ "error": error }).to_string(),
                }
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_listSchedules", list_schedules_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;

            let set_config_root = notify_root.clone();
            let set_manifest = plugin.manifest.clone();
            let set_sink = logs.clone();
            let set_plugin_id = plugin_id.clone();
            let set_setting_fn = Function::new(ctx.clone(), move |raw: String| -> String {
                let reply = |value: serde_json::Value| value.to_string();
                let Ok(req) = serde_json::from_str::<serde_json::Value>(&raw) else {
                    return reply(serde_json::json!({ "error": "invalid request json" }));
                };
                let Some(key) = req.get("key").and_then(|k| k.as_str()) else {
                    return reply(serde_json::json!({ "error": "missing key" }));
                };
                let value = req.get("value").cloned().unwrap_or(serde_json::Value::Null);
                let mut cfg = match crate::config::load_config(&set_config_root) {
                    Ok(cfg) => cfg,
                    Err(error) => {
                        return reply(serde_json::json!({ "error": format!("config load: {error}") }))
                    }
                };
                if let Err(issue) = crate::settings_engine::set_plugin_setting(
                    &mut cfg,
                    &set_manifest,
                    key,
                    value.clone(),
                ) {
                    return reply(serde_json::json!({ "error": issue.message }));
                }
                match crate::config::save_config(&set_config_root, &cfg) {
                    Ok(()) => {
                        if let Ok(mut buf) = set_sink.lock() {
                            buf.push(format!("[{set_plugin_id}] setting {key} updated by plugin"));
                        }
                        reply(serde_json::json!({ "ok": true }))
                    }
                    Err(error) => {
                        reply(serde_json::json!({ "error": format!("config save: {error}") }))
                    }
                }
            })
            .map_err(|e| EngineError::Js(e.to_string()))?;
            api.set("_setSetting", set_setting_fn)
                .map_err(|e| EngineError::Js(e.to_string()))?;

            globals
                .set("phoenix", api)
                .map_err(|e| EngineError::Js(e.to_string()))?;

            let bootstrap = r#"
                (function() {
                    const handlers = Object.create(null);
                    const afterHandlers = Object.create(null);
                    const unloaders = [];
                    const emptyStore = function() { return Object.create(null); };
                    let store = emptyStore();
                    try {
                        const stored = JSON.parse(phoenix._storageJson || "{}");
                        if (stored && typeof stored === "object" && !Array.isArray(stored)) {
                            for (const key of Object.keys(stored)) store[key] = stored[key];
                        }
                    } catch (_) { store = emptyStore(); }
                    const copyStore = function() {
                        return Object.assign(emptyStore(), store);
                    };
                    let cfgCache = emptyStore();
                    try {
                        const storedCfg = JSON.parse(phoenix._settingsJson || "{}");
                        if (storedCfg && typeof storedCfg === "object" && !Array.isArray(storedCfg)) {
                            for (const key of Object.keys(storedCfg)) cfgCache[key] = storedCfg[key];
                        }
                    } catch (_) { cfgCache = emptyStore(); }
                    const saveStore = function(next) {
                        const raw = JSON.stringify(next, null, 2);
                        if (raw.length > 1024 * 1024) throw new Error("plugin storage exceeds 1 MiB");
                        phoenix._saveStorage(raw);
                        store = next;
                    };

                    const writeLog = phoenix.log;
                    const secretLogValues = [];
                    const redactSecrets = function(text) {
                        let out = String(text);
                        for (const secret of secretLogValues) {
                            if (typeof secret === "string" && secret.length >= 4) {
                                out = out.split(secret).join("[redacted]");
                            }
                        }
                        return out;
                    };
                    const logLine = function(args) {
                        return redactSecrets(Array.from(args).map((v) => {
                            if (typeof v === "string") return v;
                            try { return JSON.stringify(v); } catch (_) { return String(v); }
                        }).join(" "));
                    };
                    const logCallable = function() {
                        writeLog(logLine(arguments));
                    };
                    for (const level of ["debug", "info", "warn", "error"]) {
                        logCallable[level] = function() {
                            writeLog(level.toUpperCase() + ": " + logLine(arguments));
                        };
                    }
                    phoenix.log = logCallable;
                    phoenix.getConfig = function() {
                        return JSON.parse(JSON.stringify(cfgCache));
                    };
                    phoenix.storage = {
                        get(key, fallback) {
                            return Object.prototype.hasOwnProperty.call(store, key) ? store[key] : fallback;
                        },
                        set(key, value) {
                            const next = copyStore();
                            next[key] = value;
                            saveStore(next);
                        },
                        remove(key) {
                            if (!Object.prototype.hasOwnProperty.call(store, key)) return false;
                            const next = copyStore();
                            delete next[key];
                            saveStore(next);
                            return true;
                        },
                        delete(key) {
                            return this.remove(key);
                        },
                        keys() {
                            return Object.keys(store);
                        },
                        clear() {
                            saveStore(emptyStore());
                        },
                        all() {
                            return Object.assign(Object.create(null), store);
                        }
                    };
                    phoenix.http = function(url, opts) {
                        const req = Object.assign({}, opts || {}, { url });
                        const raw = phoenix._http(JSON.stringify(req));
                        let res = {};
                        try { res = JSON.parse(raw); } catch (_) { res = { error: "bad reply" }; }
                        return res;
                    };
                    phoenix.httpJson = function(url, opts) {
                        const res = phoenix.http(url, opts);
                        if (typeof res.body === "string") {
                            try { res.json = JSON.parse(res.body); } catch (_) { res.json = null; }
                        }
                        return res;
                    };
                    const fetchResponse = function(res) {
                        const status = res && typeof res.status === "number" ? res.status : 0;
                        const body = res && typeof res.body === "string" ? res.body : "";
                        return {
                            status,
                            ok: status >= 200 && status < 300,
                            text() { return body; },
                            json() { return JSON.parse(body); }
                        };
                    };
                    phoenix.fetch = function(url, init) {
                        return new Promise(function(resolve, reject) {
                            const opts = Object.assign({}, init || {});
                            if (opts.body !== undefined && typeof opts.body !== "string") {
                                opts.body = JSON.stringify(opts.body);
                                opts.headers = Object.assign({ "content-type": "application/json" }, opts.headers || {});
                            }
                            const req = Object.assign({}, opts, { url: String(url) });
                            const id = phoenix._fetchAsync(JSON.stringify(req));
                            if (!id) {
                                // Unit tests and embedded hosts can use the
                                // runtime without the outer dispatcher thread.
                                // Preserve API compatibility there with the
                                // legacy synchronous bridge.
                                const res = phoenix.http(String(url), opts);
                                if (res && res.error) reject(new Error(res.error));
                                else resolve(fetchResponse(res));
                                return;
                            }
                            asyncResolvers[id] = { kind: "fetch", resolve, reject };
                        });
                    };
                    phoenix.sleep = function(ms) {
                        return new Promise(function(resolve, reject) {
                            const id = phoenix._sleepAsync(Number(ms) || 0);
                            if (!id) {
                                reject(new Error("async runtime unavailable"));
                                return;
                            }
                            asyncResolvers[id] = { kind: "sleep", resolve, reject };
                        });
                    };
                    const queryMessages = function(request) {
                        try { return JSON.parse(phoenix._messages(JSON.stringify(request))); } catch (_) { return null; }
                    };
                    const cachedCurrentUser = function() {
                        return queryMessages({ op: "current_user" });
                    };
                    const messageTextAction = function(result, body) {
                        if (result === false) return { action: "drop" };
                        if (typeof result === "string" && result !== body.content) {
                            const next = Object.assign({}, body, { content: result });
                            return { action: "modify", payload: { body: JSON.stringify(next) } };
                        }
                        return { action: "pass" };
                    };
                    const completeMessageTextResult = function(result, body) {
                        if (result && typeof result.then === "function") {
                            const token = phoenix._deferHook();
                            if (token) {
                                result.then(
                                    (value) => phoenix._completeHook(token, JSON.stringify(messageTextAction(value, body))),
                                    () => phoenix._completeHook(token, JSON.stringify({ action: "drop" }))
                                );
                            }
                            return null;
                        }
                        return messageTextAction(result, body);
                    };
                    phoenix.messages = {
                        beforeCreate(fn) { return phoenix.hook(phoenix.gateway.messageCreate, { before: fn }); },
                        afterCreate(fn) { return phoenix.hook(phoenix.gateway.messageCreate, { after: fn }); },
                        beforeUpdate(fn) { return phoenix.hook(phoenix.gateway.messageUpdate, { before: fn }); },
                        afterUpdate(fn) { return phoenix.hook(phoenix.gateway.messageUpdate, { after: fn }); },
                        list(channelId, limit) {
                            return queryMessages({ op: "list", channel_id: String(channelId), limit: limit || 50 }) || [];
                        },
                        get(channelId, messageId) {
                            return queryMessages({ op: "get", channel_id: String(channelId), message_id: String(messageId) });
                        },
                        channels() {
                            return queryMessages({ op: "channels" }) || [];
                        },
                        addLocal(channelId, content, options) {
                            const result = queryMessages({
                                op: "add_local",
                                channel_id: String(channelId),
                                content: String(content),
                                options: options && typeof options === "object" ? options : {}
                            });
                            return result && result.queued ? result.id : "";
                        },
                        addAccessory(channelId, messageId, content, options) {
                            const merged = options && typeof options === "object" ? options : {};
                            merged.replyTo = String(messageId);
                            const result = queryMessages({
                                op: "add_local",
                                channel_id: String(channelId),
                                content: String(content),
                                options: merged
                            });
                            return result && result.queued ? result.id : "";
                        },
                        updateAccessory(channelId, accessoryId, content) {
                            const result = queryMessages({
                                op: "update_local",
                                message: {
                                    id: String(accessoryId),
                                    channel_id: String(channelId),
                                    content: String(content)
                                }
                            });
                            return result && result.queued === true;
                        },
                        removeAccessory(channelId, accessoryId) {
                            const result = queryMessages({
                                op: "delete_local",
                                channel_id: String(channelId),
                                id: String(accessoryId)
                            });
                            return result && result.queued === true;
                        },
                        onSend(interceptor) {
                            if (typeof interceptor !== "function") return function() { return false; };
                            const topic = "discord-request-filter:" + JSON.stringify({
                                method: "post",
                                pathPrefix: "",
                                pathSuffix: "/messages",
                                pathIncludes: ""
                            });
                            const wrapped = function(request) {
                                if (!request || typeof request.body !== "string") return;
                                let body = null;
                                try { body = JSON.parse(request.body); } catch (_) { return; }
                                if (!body || typeof body.content !== "string") return;
                                const match = typeof request.path === "string" ? request.path.match(/^\/channels\/(\d+)\/messages$/) : null;
                                const channelId = match ? match[1] : null;
                                const ctx = {
                                    channelId,
                                    currentUserId: cachedCurrentUser() && cachedCurrentUser().id || null,
                                    reply(text) {
                                        return channelId ? phoenix.messages.addLocal(channelId, String(text), {}) : "";
                                    }
                                };
                                const action = completeMessageTextResult(interceptor(body.content, ctx), body);
                                if (action && action.action !== "pass") return action;
                            };
                            subscribeBefore(topic, wrapped);
                            return function() { return phoenix.off(topic, wrapped); };
                        },
                        onSubmit(fn) {
                            if (typeof fn !== "function") return false;
                            return phoenix.on("messages:send", function(event) {
                                const info = event || {};
                                const cands = Array.isArray(info.candidates) ? info.candidates : [];
                                const result = fn({
                                    kind: info.kind,
                                    kindByte: info.kindByte,
                                    content: typeof info.content === "string" ? info.content : (cands[0] || ""),
                                    candidates: cands,
                                    op: info.op
                                });
                                if (result && result.action === "drop") return { action: "drop" };
                                return { action: "pass" };
                            });
                        },
                        onEdit(interceptor) {
                            if (typeof interceptor !== "function") return function() { return false; };
                            const topic = "discord-request-filter:" + JSON.stringify({
                                method: "patch",
                                pathPrefix: "",
                                pathSuffix: "",
                                pathIncludes: "",
                                messageEdit: true
                            });
                            const wrapped = function(request) {
                                if (!request || typeof request.body !== "string") return;
                                let body = null;
                                try { body = JSON.parse(request.body); } catch (_) { return; }
                                if (!body || typeof body.content !== "string") return;
                                const match = typeof request.path === "string" ? request.path.match(/^\/channels\/(\d+)\/messages\/(\d+)$/) : null;
                                const channelId = match ? match[1] : null;
                                const messageId = match ? match[2] : null;
                                const ctx = {
                                    channelId,
                                    messageId,
                                    message: channelId && messageId ? queryMessages({ op: "get", channel_id: channelId, message_id: messageId }) : null,
                                    currentUserId: cachedCurrentUser() && cachedCurrentUser().id || null,
                                    reply(text) {
                                        return channelId ? phoenix.messages.addLocal(channelId, String(text), {}) : "";
                                    }
                                };
                                const action = completeMessageTextResult(interceptor(body.content, ctx), body);
                                if (action && action.action !== "pass") return action;
                            };
                            subscribeBefore(topic, wrapped);
                            return function() { return phoenix.off(topic, wrapped); };
                        },
                        onStickerPick(handler) {
                            if (typeof handler !== "function") return function() { return false; };
                            const topic = "discord-request-filter:" + JSON.stringify({
                                method: "post",
                                pathPrefix: "",
                                pathSuffix: "/messages",
                                pathIncludes: ""
                            });
                            const wrapped = function(request) {
                                if (!request || typeof request.body !== "string") return;
                                let body = null;
                                try { body = JSON.parse(request.body); } catch (_) { return; }
                                if (!body || !Array.isArray(body.sticker_ids) || !body.sticker_ids.length) return;
                                const match = typeof request.path === "string" ? request.path.match(/^\/channels\/(\d+)\/messages$/) : null;
                                const channelId = match ? match[1] : null;
                                const user = cachedCurrentUser();
                                const ctx = {
                                    channelId,
                                    currentUserId: user && user.id || null,
                                    reply(text) {
                                        return channelId ? phoenix.messages.addLocal(channelId, String(text), {}) : "";
                                    }
                                };
                                const blocks = function(value) { return value === true; };
                                for (const id of body.sticker_ids) {
                                    const result = handler(String(id), ctx);
                                    if (result && typeof result.then === "function") {
                                        const token = phoenix._deferHook();
                                        if (token) {
                                            result.then(
                                                (value) => phoenix._completeHook(token, JSON.stringify(blocks(value) ? { action: "drop" } : { action: "pass" })),
                                                () => phoenix._completeHook(token, JSON.stringify({ action: "drop" }))
                                            );
                                        }
                                        return;
                                    }
                                    if (blocks(result)) return { action: "drop" };
                                }
                            };
                            subscribeBefore(topic, wrapped);
                            return function() { return phoenix.off(topic, wrapped); };
                        },
                        updateLocal(message) {
                            const result = queryMessages({ op: "update_local", message });
                            return !!(result && result.queued);
                        },
                        deleteLocal(channelId, id) {
                            const result = queryMessages({ op: "delete_local", channel_id: String(channelId), id: String(id) });
                            return !!(result && result.queued);
                        }
                    };
                    const commandRegistry = [];
                    let commandSendHook = null;
                    let commandOpsHook = null;
                    const splitCommandWords = function(line) {
                        const words = [];
                        const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
                        let match;
                        while ((match = re.exec(line)) !== null) {
                            words.push(match[1] !== undefined ? match[1] : match[2] !== undefined ? match[2] : match[3]);
                        }
                        return words;
                    };
                    const mentionId = function(value) {
                        const text = String(value);
                        const mention = text.match(/^<[@#&!]+(\d+)>$/) || text.match(/^(\d+)$/);
                        return mention ? mention[1] : null;
                    };
                    const parseCommandOptions = function(command, words, ctx) {
                        let optionDefs = Array.isArray(command.options) ? command.options : [];
                        let subcommandPath = [];
                        if (Array.isArray(command.subcommands) && command.subcommands.length) {
                            let groups = command.subcommands;
                            let first = words.shift() || "";
                            let selected = null;
                            for (const item of groups) {
                                if (item && item.name === first) selected = item;
                            }
                            if (!selected) throw new Error("missing or unknown subcommand");
                            subcommandPath.push(selected.name);
                            if (Array.isArray(selected.subcommands)) {
                                const second = words.shift() || "";
                                selected = null;
                                for (const item of command.subcommands) {
                                    if (item && item.name === first && Array.isArray(item.subcommands)) {
                                        for (const child of item.subcommands) {
                                            if (child && child.name === second) selected = child;
                                        }
                                    }
                                }
                                if (!selected) throw new Error("missing or unknown subcommand");
                                subcommandPath.push(selected.name);
                            }
                            optionDefs = Array.isArray(selected.options) ? selected.options : [];
                        }
                        const values = {};
                        for (let index = 0; index < optionDefs.length; index += 1) {
                            const option = optionDefs[index];
                            if (!option || typeof option.name !== "string") continue;
                            const type = option.type || "text";
                            if (type === "attachment") throw new Error("attachment options are not supported on desktop transport commands");
                            let raw = words.shift();
                            if (raw === undefined && type === "text" && index === optionDefs.length - 1 && words.length) {
                                raw = words.join(" ");
                                words.length = 0;
                            } else if (raw !== undefined && type === "text" && index === optionDefs.length - 1 && words.length) {
                                raw = [raw].concat(words).join(" ");
                                words.length = 0;
                            }
                            if (raw === undefined) {
                                if (option.required === true) throw new Error("missing required option " + option.name);
                                continue;
                            }
                            let value = raw;
                            if (type === "integer") {
                                value = Number(raw);
                                if (!Number.isInteger(value)) throw new Error(option.name + " must be an integer");
                            } else if (type === "number") {
                                value = Number(raw);
                                if (!Number.isFinite(value)) throw new Error(option.name + " must be a number");
                            } else if (type === "boolean") {
                                if (!/^(true|false)$/i.test(raw)) throw new Error(option.name + " must be true or false");
                                value = raw.toLowerCase() === "true";
                            } else if (type === "user" || type === "channel" || type === "role" || type === "mentionable") {
                                value = mentionId(raw);
                                if (!value) throw new Error(option.name + " must be a mention or snowflake");
                            }
                            if ((type === "integer" || type === "number") && typeof value === "number") {
                                if (typeof option.minValue === "number" && value < option.minValue) throw new Error(option.name + " is too small");
                                if (typeof option.maxValue === "number" && value > option.maxValue) throw new Error(option.name + " is too large");
                            }
                            if ((type === "text" || type === "string") && typeof value === "string") {
                                if (typeof option.minLength === "number" && value.length < option.minLength) throw new Error(option.name + " is too short");
                                if (typeof option.maxLength === "number" && value.length > option.maxLength) throw new Error(option.name + " is too long");
                            }
                            if (Array.isArray(option.choices) && option.choices.length) {
                                let matched = false;
                                for (const choice of option.choices) {
                                    if (choice && (choice.value === value || choice.name === value)) {
                                        value = choice.value;
                                        matched = true;
                                        break;
                                    }
                                }
                                if (!matched) throw new Error(option.name + " is not an allowed choice");
                            }
                            values[option.name] = value;
                        }
                        if (words.length && (optionDefs.length || (Array.isArray(command.subcommands) && command.subcommands.length))) throw new Error("too many command arguments");
                        ctx.options = values;
                        ctx.subcommand = subcommandPath;
                    };
                    const dispatchCommand = function(text, sendCtx) {
                        if (typeof text !== "string" || !text.startsWith("/")) return;
                        const match = text.match(/^\/([^\s]+)(?:\s+([\s\S]*))?$/);
                        if (!match) return;
                        const name = match[1].toLowerCase();
                        const args = match[2] || "";
                        let command = null;
                        for (const item of commandRegistry) {
                            if (item.name === name) command = item;
                        }
                        if (!command) return;
                        const ctx = Object.assign({}, sendCtx);
                        try {
                            parseCommandOptions(command, splitCommandWords(args), ctx);
                        } catch (error) {
                            ctx.reply("Command error: " + (error && error.message || error));
                            return false;
                        }
                        let result;
                        try {
                            result = command.execute(args, ctx);
                        } catch (error) {
                            ctx.reply("Command failed: " + (error && error.message || error));
                            return false;
                        }
                        const normalize = function(value) {
                            if (typeof value === "string") return value;
                            if (value && typeof value === "object" && typeof value.content === "string") return value.content;
                            return false;
                        };
                        if (result && typeof result.then === "function") {
                            return result.then(
                                normalize,
                                (error) => {
                                    ctx.reply("Command failed: " + (error && error.message || error));
                                    return false;
                                }
                            );
                        }
                        return normalize(result);
                    };
                    const validCommandName = function(name) {
                        return typeof name === "string" && /^[a-z0-9_-]{1,32}$/.test(name);
                    };
                    const validateCommandOptions = function(options, where) {
                        if (!Array.isArray(options)) throw new Error(where + " options must be an array");
                        if (options.length > 25) throw new Error(where + " has too many options");
                        const names = [];
                        const types = ["text", "string", "integer", "number", "boolean", "user", "channel", "role", "mentionable", "attachment"];
                        for (const option of options) {
                            if (!option || typeof option !== "object") throw new Error(where + " contains an invalid option");
                            if (!validCommandName(option.name)) throw new Error(where + " has an invalid option name");
                            if (names.includes(option.name)) throw new Error(where + " has duplicate option " + option.name);
                            names.push(option.name);
                            const type = option.type || "text";
                            if (!types.includes(type)) throw new Error(where + " option " + option.name + " has an unknown type");
                            if (option.choices !== undefined) {
                                if (!Array.isArray(option.choices) || !option.choices.length || option.choices.length > 25) {
                                    throw new Error(where + " option " + option.name + " needs 1-25 choices");
                                }
                                for (const choice of option.choices) {
                                    if (!choice || typeof choice.name !== "string" || !["string", "number"].includes(typeof choice.value)) {
                                        throw new Error(where + " option " + option.name + " has an invalid choice");
                                    }
                                }
                            }
                            if (typeof option.minValue === "number" && typeof option.maxValue === "number" && option.minValue > option.maxValue) {
                                throw new Error(where + " option " + option.name + " has an inverted numeric range");
                            }
                            if (typeof option.minLength === "number" && typeof option.maxLength === "number" && option.minLength > option.maxLength) {
                                throw new Error(where + " option " + option.name + " has an inverted length range");
                            }
                        }
                    };
                    const validateSubcommands = function(subcommands, where) {
                        if (!Array.isArray(subcommands)) throw new Error(where + " subcommands must be an array");
                        if (!subcommands.length || subcommands.length > 25) throw new Error(where + " needs 1-25 subcommands");
                        const names = [];
                        for (const item of subcommands) {
                            if (!item || typeof item !== "object") throw new Error(where + " contains an invalid subcommand");
                            if (!validCommandName(item.name)) throw new Error(where + " has an invalid subcommand name");
                            if (names.includes(item.name)) throw new Error(where + " has duplicate subcommand " + item.name);
                            names.push(item.name);
                            if (item.options !== undefined && item.subcommands !== undefined) {
                                throw new Error(where + " subcommand " + item.name + " takes options or subcommands, not both");
                            }
                            if (item.options !== undefined) validateCommandOptions(item.options, where + " subcommand " + item.name);
                            if (item.subcommands !== undefined) {
                                for (const child of Array.isArray(item.subcommands) ? item.subcommands : []) {
                                    if (child && child.subcommands !== undefined) throw new Error(where + " subcommand groups cannot contain groups");
                                }
                                validateSubcommands(item.subcommands, where + " group " + item.name);
                            }
                        }
                    };
                    const commandBridge = function(request) {
                        try { return JSON.parse(phoenix._commands(JSON.stringify(request))); } catch (_) { return null; }
                    };
                    phoenix.commands = {
                        register(definition) {
                            if (!definition || typeof definition !== "object") throw new Error("command definition must be an object");
                            if (typeof definition.name !== "string" || !/^[a-z0-9_-]{1,32}$/.test(definition.name)) {
                                throw new Error("command names must be lowercase alphanumeric/underscore/hyphen, at most 32 characters");
                            }
                            if (typeof definition.execute !== "function") throw new Error("command execute must be a function");
                            if (definition.options && definition.subcommands) throw new Error("a command takes options or subcommands, not both");
                            if (definition.options !== undefined) validateCommandOptions(definition.options, "command " + definition.name);
                            if (definition.subcommands !== undefined) validateSubcommands(definition.subcommands, "command " + definition.name);
                            const name = definition.name.toLowerCase();
                            for (const existing of commandRegistry) {
                                if (existing.name === name) throw new Error("command already registered: " + name);
                            }
                            const command = {
                                name,
                                description: typeof definition.description === "string" ? definition.description : "",
                                options: Array.isArray(definition.options) ? definition.options : [],
                                subcommands: Array.isArray(definition.subcommands) ? definition.subcommands : [],
                                execute: definition.execute
                            };
                            const registration = commandBridge({
                                op: "register",
                                name,
                                description: command.description,
                                options: command.options.length ? command.options : null,
                                subcommands: command.subcommands.length ? command.subcommands : null
                            });
                            if (!registration || registration.error) {
                                throw new Error(registration && registration.error || "command registry unavailable");
                            }
                            commandRegistry.push(command);
                            if (!commandSendHook) {
                                commandSendHook = phoenix.messages.onSend(dispatchCommand);
                            }
                            if (!commandOpsHook) {
                                // Native-client path: the ops layer intercepts message submits and
                                // dispatches messages:send with extracted text candidates. Slash
                                // commands typed in the composer arrive here as plain message ops —
                                // the discord-request seam does not exist in native clients.
                                commandOpsHook = phoenix.on("messages:send", function(event) {
                                    const info = event || {};
                                    const cands = Array.isArray(info.candidates) ? info.candidates : [];
                                    // candidates is an unordered memory scan: pick the slash-prefixed
                                    // string as the command text, and a 17-20 digit numeric string as
                                    // the likely channel snowflake for the local echo.
                                    let text = typeof info.content === "string" ? info.content : "";
                                    let channelId = info.channelId || null;
                                    for (const cand of cands) {
                                        if (!text && typeof cand === "string" && cand.startsWith("/")) text = cand;
                                        if (!channelId && typeof cand === "string" && /^\d{17,20}$/.test(cand)) channelId = cand;
                                    }
                                    if (!text) return;
                                    const match = text.match(/^\/([^\s]+)(?:\s+([\s\S]*))?$/);
                                    if (!match) return;
                                    const name = match[1].toLowerCase();
                                    let found = null;
                                    for (const item of commandRegistry) { if (item.name === name) found = item; }
                                    if (!found) return;
                                    const opsCtx = {
                                        channelId,
                                        reply(text) {
                                            return opsCtx.channelId ? phoenix.messages.addLocal(opsCtx.channelId, String(text), {}) : "";
                                        }
                                    };
                                    dispatchCommand(text, opsCtx);
                                    return { action: "drop" };
                                });
                            }
                            let active = true;
                            return function() {
                                if (active) {
                                    commandBridge({ op: "unregister", name });
                                    active = false;
                                }
                                const index = commandRegistry.indexOf(command);
                                if (index >= 0) commandRegistry.splice(index, 1);
                                if (!commandRegistry.length && commandSendHook) {
                                    commandSendHook();
                                    commandSendHook = null;
                                }
                            };
                        },
                        list() {
                            const listed = commandBridge({ op: "list" });
                            return Array.isArray(listed) ? listed : [];
                        },
                        // Raw observation of ops-chat slash-command submissions.
                        // This is separate from transport-level command registration.
                        onInvoke(fn) {
                            if (typeof fn !== "function") return false;
                            return phoenix.on("commands:invoke", function(event) {
                                const info = event || {};
                                const cands = Array.isArray(info.candidates) ? info.candidates : [];
                                const result = fn({
                                    kind: info.kind,
                                    kindByte: info.kindByte,
                                    command: typeof info.content === "string" ? info.content : (cands[0] || ""),
                                    candidates: cands,
                                    op: info.op,
                                    source: typeof info.source === "string" ? info.source : undefined,
                                    interaction: info.interaction && typeof info.interaction === "object" ? info.interaction : undefined
                                });
                                if (result && result.action === "drop") return { action: "drop" };
                                return { action: "pass" };
                            });
                        }
                    };
                    phoenix.notifications = {
                        notify(def) {
                            if (!def || typeof def !== "object") return false;
                            return phoenix._notify(JSON.stringify(def)) === true;
                        },
                        info(title, body) { return this.notify({ title, body, severity: "info" }); },
                        success(title, body) { return this.notify({ title, body, severity: "success" }); },
                        warning(title, body) { return this.notify({ title, body, severity: "warning" }); },
                        error(title, body) { return this.notify({ title, body, severity: "error" }); },
                        progress(title, body, progress) { return this.notify({ title, body, severity: "progress", progress }); },
                        actionRequired(title, body) { return this.notify({ title, body, severity: "action_required" }); },
                        onAction(actionId, listener) {
                            if (typeof actionId !== "string" || !actionId.length || typeof listener !== "function") return function() { return false; };
                            const topic = "notification-action:" + phoenix.pluginId + ":" + actionId;
                            phoenix.on(topic, listener);
                            return function() { return phoenix.off(topic, listener); };
                        }
                    };
                    let hostInfo = {};
                    try { hostInfo = JSON.parse(phoenix._hostJson || "{}"); } catch (_) { hostInfo = {}; }
                    phoenix.host = {
                        os() { return typeof hostInfo.os === "string" ? hostInfo.os : "unknown"; },
                        arch() { return typeof hostInfo.arch === "string" ? hostInfo.arch : "unknown"; },
                        version() { return typeof hostInfo.runtimeVersion === "string" ? hostInfo.runtimeVersion : "0.0.0"; },
                        language() { return phoenix.localization ? phoenix.localization.language() : (typeof hostInfo.language === "string" ? hostInfo.language : "en"); }
                    };
                    phoenix.logger = {
                        debug(msg) { phoenix.log("[debug] " + String(msg)); },
                        info(msg) { phoenix.log("[info] " + String(msg)); },
                        warning(msg) { phoenix.log("[warning] " + String(msg)); },
                        error(msg) { phoenix.log("[error] " + String(msg)); }
                    };
                    phoenix.localization = {
                        language() {
                            const live = phoenix._language();
                            return typeof live === "string" && live ? live : (typeof hostInfo.language === "string" ? hostInfo.language : "en");
                        },
                        translate(key) { return phoenix._translate(String(key)); }
                    };
                    phoenix.plugins = {
                        self() {
                            return (hostInfo.plugins || []).find((p) => p && p.id === phoenix.pluginId) || null;
                        },
                        list() { return JSON.parse(JSON.stringify(hostInfo.plugins || [])); }
                    };
                    const queryThemes = function(request) {
                        try { return JSON.parse(phoenix._themes(JSON.stringify(request))); } catch (_) { return null; }
                    };
                    phoenix.themes = {
                        enabled() {
                            const result = queryThemes({ op: "enabled" });
                            return Array.isArray(result) ? result : [];
                        },
                        supported() {
                            return queryThemes({ op: "supported" }) === true;
                        },
                        list() {
                            const result = queryThemes({ op: "list" });
                            return Array.isArray(result) ? result : [];
                        },
                        apply(id) {
                            const result = queryThemes({ op: "apply", id: String(id) });
                            return !!(result && result.ok);
                        },
                        setCss(css) {
                            const result = queryThemes({ op: "set_css", css: String(css) });
                            return !!(result && result.ok);
                        },
                        clear() {
                            const result = queryThemes({ op: "clear" });
                            return !!(result && result.ok);
                        },
                        reload() {
                            const result = queryThemes({ op: "reload" });
                            return !!(result && result.ok);
                        },
                        quickCss() {
                            const result = queryThemes({ op: "quick_css" });
                            return typeof result === "string" ? result : "";
                        },
                        openThemesDir() {
                            const result = queryThemes({ op: "open_dir" });
                            return !!(result && result.ok);
                        }
                    };
                    const nativeRequest = function(request) {
                        try { return JSON.parse(phoenix._native(JSON.stringify(request))); } catch (_) { return null; }
                    };
                    const nativeChecked = function(request) {
                        const result = nativeRequest(request);
                        if (!result) throw new Error("native bridge unavailable");
                        if (result.error) throw new Error(result.error);
                        return result;
                    };
                    phoenix.native = {
                        load(path, sha256) {
                            return nativeChecked({ op: "load", path: String(path), sha256: String(sha256) }).id;
                        },
                        call(library, name, argument) {
                            const result = nativeChecked({
                                op: "call",
                                id: Number(library),
                                name: String(name),
                                argument: argument == null ? "" : String(argument)
                            });
                            return result.value == null ? undefined : result.value;
                        }
                    };
                    const parseJsonReply = function(raw) {
                        try { return JSON.parse(raw); } catch (_) { return { error: "bad host reply" }; }
                    };
                    phoenix.scheduler = {
                        schedule(def) {
                            if (!def || typeof def !== "object") return { error: "schedule definition required" };
                            return parseJsonReply(phoenix._schedule(JSON.stringify(def)));
                        },
                        after(delayMs, topic, payload) {
                            return phoenix.scheduler.schedule({ delay_ms: delayMs, topic, payload });
                        },
                        every(repeatMs, topic, payload) {
                            return phoenix.scheduler.schedule({ delay_ms: repeatMs, repeat_ms: repeatMs, topic, payload });
                        },
                        cancel(id) {
                            return parseJsonReply(phoenix._cancelSchedule(String(id || "")));
                        },
                        list() {
                            return parseJsonReply(phoenix._listSchedules(""));
                        },
                        on(topic, fn) {
                            if (typeof topic !== "string" || typeof fn !== "function") return false;
                            return phoenix.on("scheduler:" + topic, fn);
                        }
                    };
                    const gatewayName = function(event) {
                        return String(event || "").trim().toLowerCase();
                    };
                    const uiRows = Object.create(null);
                    const uiAllowed = phoenix._uiAllowed() === true;
                    const uiMaxRows = 256;
                    const validUiKey = function(key) {
                        return typeof key === "string" && key.length > 0 && key.length <= 128 && !/[\u0000-\u001f]/.test(key);
                    };
                    const validUiText = function(value, max) {
                        return typeof value === "string" && value.length <= max;
                    };
                    const pageIcon = function(value, svg = false) {
                        return uiAllowed && validUiText(value, 2048)
                            ? phoenix._pageIcon(value, svg) ?? null : null;
                    };
                    const saveUiRows = function() {
                        const list = Object.keys(uiRows).map((k) => uiRows[k]);
                        const raw = JSON.stringify(list);
                        if (raw.length > 512 * 1024) return false;
                        return phoenix._saveUi(raw) === true;
                    };
                    phoenix.ui = {
                        iconSvg(name) {
                            return pageIcon(name, true);
                        },
                        addRow(def) {
                            if (!uiAllowed) return false;
                            if (!def || !validUiKey(def.key)) return false;
                            if (!(def.key in uiRows) && Object.keys(uiRows).length >= uiMaxRows) return false;
                            if ("label" in def && typeof def.label !== "undefined" && !validUiText(def.label, 256)) return false;
                            if ("description" in def && typeof def.description !== "undefined" && !validUiText(def.description, 2048)) return false;
                            const type = def.type === "button" || def.type === "text" || def.type === "select" || def.type === "input" ? def.type : "switch";
                            uiRows[def.key] = {
                                key: def.key,
                                label: validUiText(def.label, 256) ? def.label : def.key,
                                description: validUiText(def.description, 2048) ? def.description : "",
                                type,
                                checked: def.checked === true
                            };
                            if (type === "select") {
                                uiRows[def.key].options = Array.isArray(def.options)
                                    ? def.options.filter((o) => o && validUiText(o.value, 256)).slice(0, 100).map((o) => ({
                                        value: o.value,
                                        label: validUiText(o.label, 256) ? o.label : o.value
                                    }))
                                    : [];
                                uiRows[def.key].value = typeof def.value === "string"
                                    ? def.value
                                    : (uiRows[def.key].options[0] ? uiRows[def.key].options[0].value : "");
                            }
                            if (type === "input") {
                                uiRows[def.key].inputType = def.inputType === "number" || def.inputType === "secret"
                                    ? def.inputType
                                    : "text";
                                uiRows[def.key].multiline = def.multiline === true;
                                uiRows[def.key].value = validUiText(def.value, 4096) || typeof def.value === "number"
                                    ? def.value
                                    : (uiRows[def.key].inputType === "number" ? 0 : "");
                            }
                            if (typeof def.visibleIf === "string" && validUiKey(def.visibleIf)) {
                                uiRows[def.key].visibleIf = def.visibleIf;
                            }
                            if (typeof def.hidden === "boolean") uiRows[def.key].hidden = def.hidden;
                            for (const field of ["min", "max", "step"]) {
                                if (typeof def[field] === "number" && Number.isFinite(def[field])) uiRows[def.key][field] = def[field];
                            }
                            saveUiRows();
                            return true;
                        },
                        updateRow(key, patch) {
                            if (!uiAllowed) return false;
                            const row = uiRows[key];
                            if (!row || !patch) return false;
                            if (row.type === "header" && patch.icon !== undefined) {
                                if (patch.icon === null) {
                                    delete row.icon;
                                } else {
                                    const icon = pageIcon(patch.icon);
                                    if (!icon) return false;
                                    row.icon = icon;
                                }
                            }
                            if (validUiText(patch.label, 256)) row.label = patch.label;
                            if (validUiText(patch.description, 2048)) row.description = patch.description;
                            if (typeof patch.checked === "boolean") row.checked = patch.checked;
                            if (validUiText(patch.value, 4096) || typeof patch.value === "number") row.value = patch.value;
                            if (Array.isArray(patch.options)) {
                                row.options = patch.options.filter((o) => o && validUiText(o.value, 256)).slice(0, 100).map((o) => ({
                                    value: o.value,
                                    label: validUiText(o.label, 256) ? o.label : o.value
                                }));
                            }
                            if (patch.inputType === "text" || patch.inputType === "number" || patch.inputType === "secret") row.inputType = patch.inputType;
                            if (typeof patch.multiline === "boolean") row.multiline = patch.multiline;
                            if (typeof patch.visibleIf === "string" && validUiKey(patch.visibleIf)) row.visibleIf = patch.visibleIf;
                            if (patch.visibleIf === null) delete row.visibleIf;
                            if (typeof patch.hidden === "boolean") row.hidden = patch.hidden;
                            if (patch.hidden === null) delete row.hidden;
                            for (const field of ["min", "max", "step"]) {
                                if (typeof patch[field] === "number" && Number.isFinite(patch[field])) row[field] = patch[field];
                                if (patch[field] === null) delete row[field];
                            }
                            saveUiRows();
                            return true;
                        },
                        removeRow(key) {
                            if (!uiAllowed) return false;
                            if (!(key in uiRows)) return false;
                            delete uiRows[key];
                            return saveUiRows();
                        },
                        addPage(def) {
                            if (!uiAllowed) return false;
                            if (!def || !validUiKey(def.key)) return false;
                            if (!(def.key in uiRows) && Object.keys(uiRows).length >= uiMaxRows) return false;
                            const icon = pageIcon(def.icon);
                            uiRows[def.key] = {
                                key: def.key,
                                label: typeof def.title === "string" ? def.title : def.key,
                                description: typeof def.description === "string" ? def.description : "",
                                type: "header",
                                checked: false
                            };
                            if (icon) uiRows[def.key].icon = icon;
                            return saveUiRows();
                        },
                        openUrl(url) {
                            return phoenix._openUrl(String(url)) === true;
                        },
                        copy(text) {
                            return phoenix._copyText(String(text)) === true;
                        },
                        toast(text) {
                            return phoenix._toast(String(text)) === true;
                        }
                    };
                    const gatewayEventName = function(name) {
                        return String(name).replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase();
                    };
                    const gatewaySignals = Object.create(null);
                    const makeGatewaySig = function(name) {
                        const event = gatewayEventName(name);
                        if (!gatewaySignals[event]) {
                            gatewaySignals[event] = Object.freeze({
                                event,
                                topic: "gateway:" + event,
                                afterTopic: "gateway-after:" + event
                            });
                        }
                        return gatewaySignals[event];
                    };
                    const gatewayTarget = {
                        event: makeGatewaySig
                    };
                    phoenix.gateway = new Proxy(gatewayTarget, {
                        get(target, property) {
                            if (property in target) return target[property];
                            if (typeof property === "string" && /^[a-z][A-Za-z0-9]*$/.test(property)) {
                                const sig = makeGatewaySig(property);
                                target[property] = sig;
                                return sig;
                            }
                            return undefined;
                        }
                    });
                    for (const key of [
                        "ready",
                        "userUpdate",
                        "messageCreate",
                        "messageUpdate",
                        "messageDelete",
                        "messageDeleteBulk",
                        "guildCreate",
                        "guildEmojisUpdate"
                    ]) {
                        gatewayTarget[key] = makeGatewaySig(key);
                    }
                    const subscribeBefore = function(topic, fn) {
                        if (!(topic in handlers)) {
                            handlers[topic] = [];
                            if (!phoenix._subscribe(topic)) {
                                delete handlers[topic];
                                return false;
                            }
                        }
                        handlers[topic].push(fn);
                        return true;
                    };
                    const subscribeAfter = function(topic, fn) {
                        if (!(topic in afterHandlers)) {
                            afterHandlers[topic] = [];
                            if (!phoenix._subscribe(topic)) {
                                delete afterHandlers[topic];
                                return false;
                            }
                        }
                        afterHandlers[topic].push(fn);
                        return true;
                    };
                    const asyncResolvers = Object.create(null);
                    subscribeBefore("phoenix-async:" + phoenix.pluginId, function(payload) {
                        if (!payload || typeof payload !== "object") return null;
                        const id = payload.id;
                        const pending = asyncResolvers[id];
                        if (!pending) return null;
                        delete asyncResolvers[id];
                        const result = payload.result && typeof payload.result === "object" ? payload.result : {};
                        if (result.error) {
                            pending.reject(new Error(result.error));
                        } else if (pending.kind === "fetch") {
                            pending.resolve(fetchResponse(result));
                        } else {
                            pending.resolve();
                        }
                        return null;
                    });
                    const accountSwitchHandlers = [];
                    subscribeBefore("phoenix-account-switch", function(payload) {
                        const userId = payload && typeof payload.userId === "string" ? payload.userId : null;
                        if (!userId) return null;
                        for (const handler of accountSwitchHandlers.slice()) {
                            try { handler(userId); } catch (err) { phoenix.logger.error(err); }
                        }
                        return null;
                    });
                    phoenix.onAccountSwitch = function(handler) {
                        if (typeof handler !== "function") return function() { return false; };
                        accountSwitchHandlers.push(handler);
                        return function() {
                            const index = accountSwitchHandlers.indexOf(handler);
                            if (index >= 0) accountSwitchHandlers.splice(index, 1);
                            return index >= 0;
                        };
                    };
                    phoenix.hook = function(sig, hooks) {
                        if (!sig || typeof sig.topic !== "string" || !hooks) return false;
                        let registered = false;
                        if (typeof hooks.before === "function") {
                            let beforeRegistered = false;
                            const beforeAction = function(result, before, current) {
                                if (result === false) return { action: "drop" };
                                if (result !== undefined) return { action: "modify", payload: result };
                                if (JSON.stringify(current) !== before) {
                                    return { action: "modify", payload: current };
                                }
                                return { action: "pass" };
                            };
                            beforeRegistered = subscribeBefore(sig.topic, function(payload) {
                                const before = JSON.stringify(payload);
                                const result = hooks.before(payload);
                                if (result && typeof result.then === "function") {
                                    const token = phoenix._deferHook();
                                    if (token) {
                                        result.then(
                                            (value) => phoenix._completeHook(token, JSON.stringify(beforeAction(value, before, payload))),
                                            () => phoenix._completeHook(token, JSON.stringify({ action: "drop" }))
                                        );
                                    }
                                    return;
                                }
                                const action = beforeAction(result, before, payload);
                                if (action.action !== "pass") return action;
                            });
                            registered = beforeRegistered;
                        }
                        if (typeof hooks.after === "function" && typeof sig.afterTopic === "string") {
                            registered = subscribeAfter(sig.afterTopic, hooks.after) || registered;
                        }
                        return registered;
                    };
                    phoenix.gateway.onSend = function(op, fn) {
                        if (typeof fn !== "function" || !Number.isInteger(Number(op))) return function() { return false; };
                        const topic = "gateway-send:" + Number(op);
                        const sendAction = function(result, before, current) {
                            if (result === false) return { action: "drop" };
                            if (result !== undefined) return { action: "modify", payload: result };
                            if (JSON.stringify(current) !== before) {
                                return { action: "modify", payload: current };
                            }
                            return { action: "pass" };
                        };
                        const wrapped = function(payload) {
                            const before = JSON.stringify(payload);
                            const result = fn(payload);
                            if (result && typeof result.then === "function") {
                                const token = phoenix._deferHook();
                                if (token) {
                                    result.then(
                                        (value) => phoenix._completeHook(token, JSON.stringify(sendAction(value, before, payload))),
                                        () => phoenix._completeHook(token, JSON.stringify({ action: "drop" }))
                                    );
                                }
                                return;
                            }
                            const action = sendAction(result, before, payload);
                            if (action.action !== "pass") return action;
                        };
                        subscribeBefore(topic, wrapped);
                        return function() { return phoenix.off(topic, wrapped); };
                    };
                    phoenix.gateway.emit = function(name, payload) {
                        // Injects a fabricated inbound event through the platform seam when one exists.
                        if (typeof name !== "string" || !name) return false;
                        return phoenix._emitGateway(name, JSON.stringify(payload ?? {})) === true;
                    };
                    phoenix.gatewaySend = {
                        // Raw serialized outbound frames from the native serializer seam.
                        // Distinct from phoenix.gateway.onSend(op, fn), which exposes parsed payloads.
                        onSend(fn) {
                            if (typeof fn !== "function") return false;
                            return phoenix.on("gateway-send:frame", function(event) {
                                const info = event || {};
                                const result = fn({
                                    frame: typeof info.frame === "string" ? info.frame : "",
                                    ctx: info.ctx
                                });
                                if (result && result.action === "drop") return { action: "drop" };
                                if (result && result.action === "modify" && typeof result.frame === "string") {
                                    return { action: "modify", payload: { frame: result.frame, ctx: info.ctx } };
                                }
                                return { action: "pass" };
                            });
                        }
                    };
                    const gatewaySignal = function(event) {
                        if (event && typeof event === "object" && typeof event.topic === "string") return event;
                        return makeGatewaySig(event);
                    };
                    gatewayTarget.before = function(event, fn) {
                        if (typeof fn !== "function") return false;
                        return phoenix.hook(gatewaySignal(event), { before: fn });
                    };
                    gatewayTarget.after = function(event, fn) {
                        if (typeof fn !== "function") return false;
                        return phoenix.hook(gatewaySignal(event), { after: fn });
                    };
                    gatewayTarget.on = gatewayTarget.after;
                    phoenix.discord = {
                        me() {
                            return Promise.resolve(cachedCurrentUser());
                        },
                        onRequest(filter, handler) {
                            if (typeof handler !== "function") return function() { return false; };
                            filter = filter || {};
                            const encoded = {
                                method: typeof filter.method === "string" ? filter.method.toLowerCase() : "",
                                pathPrefix: typeof filter.pathPrefix === "string" ? filter.pathPrefix : "",
                                pathSuffix: typeof filter.pathSuffix === "string" ? filter.pathSuffix : "",
                                pathIncludes: typeof filter.pathIncludes === "string" ? filter.pathIncludes : ""
                            };
                            const topic = "discord-request-filter:" + JSON.stringify(encoded);
                            const normalizeResponseHeaders = function(input) {
                                if (!input || typeof input !== "object" || Array.isArray(input)) return undefined;
                                const headers = {};
                                for (const name of Object.keys(input).slice(0, 64)) {
                                    if (!/^[A-Za-z0-9-]{1,64}$/.test(name)) continue;
                                    const value = input[name];
                                    if (value === null) {
                                        headers[name] = null;
                                    } else if (typeof value === "string") {
                                        headers[name] = value.slice(0, 8192);
                                    } else if (Array.isArray(value)) {
                                        headers[name] = value.filter((item) => typeof item === "string").slice(0, 8).map((item) => item.slice(0, 8192));
                                    }
                                }
                                return headers;
                            };
                            const normalizeSyntheticResponse = function(input) {
                                if (!input || typeof input !== "object" || Array.isArray(input)) return null;
                                const response = {};
                                if (typeof input.status === "number" && Number.isFinite(input.status)) {
                                    response.status = Math.max(100, Math.min(999, Math.floor(input.status)));
                                }
                                if (typeof input.statusText === "string") response.statusText = input.statusText.slice(0, 128);
                                if (typeof input.bodyBase64 === "string") {
                                    response.bodyBase64 = input.bodyBase64.slice(0, 8 * 1024 * 1024);
                                }
                                if (typeof input.body === "string") {
                                    response.body = input.body;
                                } else if (input.body !== undefined && input.body !== null) {
                                    try { response.body = JSON.stringify(input.body); } catch (_) {}
                                }
                                const headers = normalizeResponseHeaders(input.headers);
                                if (headers) response.headers = headers;
                                return response;
                            };
                            const requestHookAction = function(result, request) {
                                if (result === false) return { action: "drop" };
                                if (result && typeof result === "object" && result.response) {
                                    const response = normalizeSyntheticResponse(result.response);
                                    if (response) {
                                        return {
                                            action: "modify",
                                            payload: Object.assign({}, request, { response })
                                        };
                                    }
                                }
                                if (result && typeof result === "object" && ["body", "bodyBase64", "method", "path", "query", "headers"].some((key) => Object.prototype.hasOwnProperty.call(result, key))) {
                                    const replacement = {};
                                    if (typeof result.bodyBase64 === "string") {
                                        replacement.bodyBase64 = result.bodyBase64.slice(0, 4 * 1024 * 1024);
                                    }
                                    if (Object.prototype.hasOwnProperty.call(result, "body")) {
                                        replacement.body = typeof result.body === "string" ? result.body : JSON.stringify(result.body);
                                    }
                                    if (typeof result.method === "string") replacement.method = result.method.slice(0, 16).toUpperCase();
                                    if (typeof result.path === "string") replacement.path = result.path.slice(0, 2048);
                                    if (typeof result.query === "string") replacement.query = result.query.slice(0, 2048);
                                    const headers = normalizeResponseHeaders(result.headers);
                                    if (headers) replacement.headers = headers;
                                    const merged = Object.assign({}, request, replacement);
                                    if (Object.prototype.hasOwnProperty.call(result, "body") && typeof result.bodyBase64 !== "string") {
                                        delete merged.bodyBase64;
                                    }
                                    return {
                                        action: "modify",
                                        payload: merged
                                    };
                                }
                                return { action: "pass" };
                            };
                            const wrapped = function(request) {
                                const body = request && typeof request.body === "string" ? request.body : "";
                                const apiRequest = {
                                    method: request && request.method || "",
                                    path: request && request.path || "",
                                    target: request && request.target || "",
                                    query: request && request.query || "",
                                    multipart: request && request.multipart === true,
                                    body,
                                    bodyBase64: request && typeof request.bodyBase64 === "string" ? request.bodyBase64 : undefined,
                                    json() {
                                        if (!body) return null;
                                        try { return JSON.parse(body); } catch (_) { return null; }
                                    }
                                };
                                Object.freeze(apiRequest);
                                const result = handler(apiRequest);
                                if (result && typeof result.then === "function") {
                                    const token = phoenix._deferHook();
                                    if (token) {
                                        result.then(
                                            (value) => phoenix._completeHook(token, JSON.stringify(requestHookAction(value, request))),
                                            () => phoenix._completeHook(token, JSON.stringify({ action: "drop" }))
                                        );
                                    }
                                    return;
                                }
                                const action = requestHookAction(result, request);
                                if (action.action !== "pass") return action;
                            };
                            subscribeBefore(topic, wrapped);
                            return function() { return phoenix.off(topic, wrapped); };
                        },
                        onResponse(filter, handler) {
                            if (typeof handler !== "function") return function() { return false; };
                            filter = filter || {};
                            const encoded = {
                                method: typeof filter.method === "string" ? filter.method.toLowerCase() : "",
                                pathPrefix: typeof filter.pathPrefix === "string" ? filter.pathPrefix : "",
                                pathSuffix: typeof filter.pathSuffix === "string" ? filter.pathSuffix : "",
                                pathIncludes: typeof filter.pathIncludes === "string" ? filter.pathIncludes : ""
                            };
                            const topic = "discord-response-filter:" + JSON.stringify(encoded);
                            const wrapped = function(response) {
                                const body = response && typeof response.body === "string" ? response.body : "";
                                const apiResponse = {
                                    method: response && response.method || "",
                                    path: response && response.path || "",
                                    target: response && response.target || "",
                                    query: response && response.query || "",
                                    status: response && typeof response.status === "number" ? response.status : 0,
                                    statusText: response && response.statusText || "",
                                    headers: response && response.headers && typeof response.headers === "object" ? response.headers : {},
                                    body,
                                    bodyBase64: response && typeof response.bodyBase64 === "string" ? response.bodyBase64 : undefined,
                                    json() {
                                        if (!body) return null;
                                        try { return JSON.parse(body); } catch (_) { return null; }
                                    }
                                };
                                Object.freeze(apiResponse);
                                handler(apiResponse);
                            };
                            subscribeBefore(topic, wrapped);
                            return function() { return phoenix.off(topic, wrapped); };
                        },
                        interceptResponse(filter, handler) {
                            if (typeof handler !== "function") return function() { return false; };
                            filter = filter || {};
                            const encoded = {
                                method: typeof filter.method === "string" ? filter.method.toLowerCase() : "",
                                pathPrefix: typeof filter.pathPrefix === "string" ? filter.pathPrefix : "",
                                pathSuffix: typeof filter.pathSuffix === "string" ? filter.pathSuffix : "",
                                pathIncludes: typeof filter.pathIncludes === "string" ? filter.pathIncludes : ""
                            };
                            const topic = "discord-response-edit-filter:" + JSON.stringify(encoded);
                            const responseHookAction = function(result, response) {
                                if (result === false) return { action: "drop" };
                                if (result === undefined || result === null) return { action: "pass" };
                                if (typeof result === "string") {
                                    const merged = Object.assign({}, response, { body: result });
                                    delete merged.bodyBase64;
                                    return { action: "modify", payload: merged };
                                }
                                if (!result || typeof result !== "object" || Array.isArray(result)) return { action: "pass" };
                                const payload = {};
                                if (typeof result.status === "number" && Number.isFinite(result.status)) {
                                    payload.status = Math.max(100, Math.min(999, Math.floor(result.status)));
                                }
                                if (typeof result.statusText === "string") payload.statusText = result.statusText.slice(0, 128);
                                if (typeof result.bodyBase64 === "string") {
                                    payload.bodyBase64 = result.bodyBase64.slice(0, 8 * 1024 * 1024);
                                }
                                if (typeof result.body === "string") {
                                    payload.body = result.body;
                                } else if (result.body && typeof result.body === "object") {
                                    try { payload.body = JSON.stringify(result.body); } catch (_) {}
                                }
                                if (result.headers && typeof result.headers === "object" && !Array.isArray(result.headers)) {
                                    const headers = {};
                                    for (const name of Object.keys(result.headers).slice(0, 64)) {
                                        if (!/^[A-Za-z0-9-]{1,64}$/.test(name)) continue;
                                        const value = result.headers[name];
                                        if (value === null) {
                                            headers[name] = null;
                                        } else if (typeof value === "string") {
                                            headers[name] = value.slice(0, 8192);
                                        } else if (Array.isArray(value)) {
                                            headers[name] = value.filter((item) => typeof item === "string").slice(0, 8).map((item) => item.slice(0, 8192));
                                        }
                                    }
                                    payload.headers = headers;
                                }
                                if (!("status" in payload) && !("statusText" in payload) && !("headers" in payload) && !("body" in payload) && !("bodyBase64" in payload)) return { action: "pass" };
                                const merged = Object.assign({}, response, payload);
                                if (Object.prototype.hasOwnProperty.call(result, "body") && typeof result.bodyBase64 !== "string") {
                                    delete merged.bodyBase64;
                                }
                                return { action: "modify", payload: merged };
                            };
                            const wrapped = function(response) {
                                const body = response && typeof response.body === "string" ? response.body : "";
                                const apiResponse = {
                                    method: response && response.method || "",
                                    path: response && response.path || "",
                                    target: response && response.target || "",
                                    query: response && response.query || "",
                                    status: response && typeof response.status === "number" ? response.status : 0,
                                    statusText: response && response.statusText || "",
                                    headers: response && response.headers && typeof response.headers === "object" ? response.headers : {},
                                    body,
                                    bodyBase64: response && typeof response.bodyBase64 === "string" ? response.bodyBase64 : undefined,
                                    json() {
                                        if (!body) return null;
                                        try { return JSON.parse(body); } catch (_) { return null; }
                                    }
                                };
                                Object.freeze(apiResponse);
                                const result = handler(apiResponse);
                                if (result && typeof result.then === "function") {
                                    const token = phoenix._deferHook();
                                    if (token) {
                                        result.then(
                                            (value) => phoenix._completeHook(token, JSON.stringify(responseHookAction(value, response))),
                                            () => phoenix._completeHook(token, JSON.stringify({ action: "pass" }))
                                        );
                                    }
                                    return;
                                }
                                const action = responseHookAction(result, response);
                                if (action.action !== "pass") return action;
                            };
                            subscribeBefore(topic, wrapped);
                            return function() { return phoenix.off(topic, wrapped); };
                        }
                    };
                    phoenix.stores = {
                        sql(query, ...args) {
                            const result = JSON.parse(phoenix._stores(JSON.stringify({
                                op: "sql",
                                query: String(query),
                                args
                            })));
                            if (result && result.error) throw new Error(result.error);
                            return Promise.resolve(result && Array.isArray(result.rows) ? result.rows : []);
                        }
                    };
                    phoenix.enqueue = function(sig, payload) {
                        if (!sig || typeof sig.event !== "string") return false;
                        const event = sig.event.toUpperCase();
                        try {
                            const result = JSON.parse(phoenix._gateway(JSON.stringify({ event, payload })));
                            return !!(result && result.queued);
                        } catch (_) { return false; }
                    };
                    phoenix.dispatch = function(sig, payload) {
                        if (!sig || typeof sig.event !== "string" || !payload || typeof payload !== "object" || Array.isArray(payload)) return false;
                        try {
                            return phoenix._gatewayDispatch(JSON.stringify({
                                event: sig.event.toUpperCase(),
                                payload
                            })) === true;
                        } catch (_) { return false; }
                    };
                    const settingValues = JSON.parse(phoenix._settingsValuesJson || "{}");
                    const settingSchema = Object.create(null);
                    const settingSpecs = Object.create(null);
                    const saveSettingValues = function() {
                        phoenix._saveSettingsValues(JSON.stringify(settingValues));
                    };
                    const saveSettingSchema = function() {
                        phoenix._saveSettingsSchema(JSON.stringify(settingSchema));
                    };
                    const normalizeOptions = function(options) {
                        return Array.isArray(options)
                            ? options.filter((o) => o && typeof o.value === "string").map((o) => ({
                                value: o.value,
                                label: typeof o.label === "string" ? o.label : o.value
                            }))
                            : [];
                    };
                    const numberConstraints = function(spec) {
                        const valid = function(value) { return typeof value === "number" && Number.isFinite(value); };
                        const min = valid(spec.min) ? spec.min : undefined;
                        const max = valid(spec.max) ? spec.max : undefined;
                        const step = valid(spec.step) ? spec.step : undefined;
                        if (typeof spec.min !== "undefined" && min === undefined) return null;
                        if (typeof spec.max !== "undefined" && max === undefined) return null;
                        if (typeof spec.step !== "undefined" && (step === undefined || step <= 0)) return null;
                        if (min !== undefined && max !== undefined && min > max) return null;
                        return { min, max, step };
                    };
                    const clampNumber = function(value, constraints) {
                        let next = Number(value);
                        if (!Number.isFinite(next)) next = 0;
                        if (constraints && constraints.min !== undefined) next = Math.max(constraints.min, next);
                        if (constraints && constraints.max !== undefined) next = Math.min(constraints.max, next);
                        return next;
                    };
                    const syncSettingRow = function(rowKey, type, value) {
                        if (type === "switch") {
                            phoenix.ui.updateRow(rowKey, { checked: value === true });
                        } else if (type === "select") {
                            phoenix.ui.updateRow(rowKey, { value: String(value) });
                        } else if (type === "text" || type === "secret" || type === "number") {
                            phoenix.ui.updateRow(rowKey, { value });
                        }
                    };
                    const visibilityRules = Object.create(null);
                    const refreshSettingVisibility = function() {
                        for (const key of Object.keys(visibilityRules)) {
                            const rule = visibilityRules[key];
                            let visible = false;
                            try {
                                const snapshot = {};
                                for (const name of Object.keys(rule.values)) snapshot[name] = rule.values[name];
                                visible = !!rule.fn(snapshot);
                            } catch (_) {
                                visible = false;
                            }
                            for (const rowKey of rule.rowKeys) {
                                phoenix.ui.updateRow(rowKey, { hidden: !visible });
                            }
                        }
                    };
                    phoenix.settings = {
                        get(key, fallback) {
                            if (Object.prototype.hasOwnProperty.call(settingValues, key)) return settingValues[key];
                            return Object.prototype.hasOwnProperty.call(cfgCache, key) ? cfgCache[key] : fallback;
                        },
                        set(key, value) {
                            key = String(key);
                            if (Object.prototype.hasOwnProperty.call(settingSchema, key)) {
                                const type = settingSchema[key];
                                const spec = settingSpecs[key] || {};
                                if (type === "button" || type === "notice") return { error: "setting is not writable" };
                                let next = value;
                                if (type === "switch") next = value === true;
                                else if (type === "select") {
                                    next = String(value);
                                    const options = normalizeOptions(spec.options);
                                    if (!options.some((option) => option.value === next)) return { error: "unknown option" };
                                } else if (type === "multiselect") {
                                    const allowed = normalizeOptions(spec.options).map((option) => option.value);
                                    const list = Array.isArray(value) ? value.map(String) : [];
                                    next = allowed.filter((option) => list.includes(option));
                                } else if (type === "text" || type === "secret") {
                                    next = String(value ?? "");
                                    if (next.length > 4096) return { error: "value is too long" };
                                } else if (type === "number") {
                                    next = clampNumber(value, numberConstraints(spec));
                                }
                                settingValues[key] = next;
                                if (type === "secret" && next && !secretLogValues.includes(next)) secretLogValues.push(next);
                                saveSettingValues();
                                if (type === "multiselect") {
                                    for (const option of normalizeOptions(spec.options)) {
                                        phoenix.ui.updateRow("settings:" + key + ":" + option.value, { checked: next.includes(option.value) });
                                    }
                                } else {
                                    syncSettingRow("settings:" + key, type, next);
                                }
                                refreshSettingVisibility();
                                return { ok: true };
                            }
                            let res;
                            try {
                                res = JSON.parse(phoenix._setSetting(JSON.stringify({ key, value })));
                            } catch (_) {
                                return { error: "bad host reply" };
                            }
                            if (res && res.ok === true) {
                                cfgCache[key] = value;
                                if (Object.prototype.hasOwnProperty.call(settingSchema, key)) {
                                    settingValues[key] = value;
                                    syncSettingRow("settings:" + key, settingSchema[key], value);
                                }
                            }
                            return res;
                        },
                        all() { return phoenix.getConfig(); },
                        define(schema) {
                            if (!uiAllowed) throw new Error("permission denied: add \"ui\" to permissions in plugin.json");
                            const values = Object.create(null);
                            if (!schema || typeof schema !== "object") return values;
                            for (const key of Object.keys(schema)) {
                                const spec = schema[key];
                                if (!spec || typeof spec !== "object" || typeof spec.title !== "string") continue;
                                const type = spec.type;
                                if (!["switch", "select", "multiselect", "button", "notice", "text", "secret", "number"].includes(type)) continue;
                                const numeric = type === "number" ? numberConstraints(spec) : null;
                                if (type === "number" && !numeric) continue;
                                settingSchema[key] = type;
                                settingSpecs[key] = spec;
                                const rowKey = "settings:" + key;
                                const options = normalizeOptions(spec.options);
                                const visibleIf = typeof spec.visibleIf === "string"
                                    && validUiKey(spec.visibleIf)
                                    && spec.visibleIf !== key
                                    && Object.prototype.hasOwnProperty.call(schema, spec.visibleIf)
                                    ? spec.visibleIf
                                    : undefined;
                                const visibleIfFn = typeof spec.visibleIf === "function" ? spec.visibleIf : null;
                                let value;
                                if (type === "switch") {
                                    value = key in settingValues ? settingValues[key] === true : spec.default === true;
                                    settingValues[key] = value;
                                } else if (type === "select") {
                                    const fallback = options.some((o) => o.value === spec.default)
                                        ? spec.default
                                        : (options[0] ? options[0].value : "");
                                    value = key in settingValues ? String(settingValues[key]) : fallback;
                                    if (!options.some((o) => o.value === value)) value = fallback;
                                    settingValues[key] = value;
                                } else if (type === "multiselect") {
                                    const allowed = options.map((o) => o.value);
                                    const defaults = Array.isArray(spec.default) ? spec.default : [];
                                    const stored = key in settingValues && Array.isArray(settingValues[key])
                                        ? settingValues[key]
                                        : defaults;
                                    value = allowed.filter((option) => stored.includes(option));
                                    settingValues[key] = value;
                                } else if (type === "text" || type === "secret") {
                                    value = key in settingValues ? String(settingValues[key]) : String(spec.default || "");
                                    settingValues[key] = value;
                                    if (type === "secret" && value && !secretLogValues.includes(value)) secretLogValues.push(value);
                                } else if (type === "number") {
                                    value = key in settingValues && typeof settingValues[key] === "number"
                                        ? settingValues[key]
                                        : (typeof spec.default === "number" ? spec.default : 0);
                                    value = clampNumber(value, numeric);
                                    settingValues[key] = value;
                                }
                                if (type !== "button" && type !== "notice") {
                                    Object.defineProperty(values, key, {
                                        enumerable: true,
                                        get() {
                                            return settingValues[key];
                                        },
                                        set(next) {
                                            if (type === "switch") settingValues[key] = next === true;
                                            else if (type === "number") settingValues[key] = clampNumber(next, numeric);
                                            else if (type === "multiselect") {
                                                const allowed = normalizeOptions(spec.options).map((o) => o.value);
                                                const list = Array.isArray(next) ? next : [];
                                                settingValues[key] = allowed.filter((option) => list.includes(option));
                                            } else settingValues[key] = String(next);
                                            if (type === "secret" && settingValues[key] && !secretLogValues.includes(settingValues[key])) secretLogValues.push(settingValues[key]);
                                            saveSettingValues();
                                            if (type === "multiselect") {
                                                for (const option of normalizeOptions(spec.options)) {
                                                    phoenix.ui.updateRow(rowKey + ":" + option.value, {
                                                        checked: settingValues[key].includes(option.value)
                                                    });
                                                }
                                            } else {
                                                syncSettingRow(rowKey, type, settingValues[key]);
                                            }
                                            refreshSettingVisibility();
                                        }
                                    });
                                }
                                if (type === "multiselect") {
                                    if (visibleIfFn) {
                                        visibilityRules[rowKey] = {
                                            fn: visibleIfFn,
                                            values,
                                            rowKeys: [rowKey].concat(options.map((option) => rowKey + ":" + option.value))
                                        };
                                    }
                                    phoenix.ui.addRow({
                                        key: rowKey,
                                        label: spec.title,
                                        description: typeof spec.description === "string" ? spec.description : "",
                                        type: "text",
                                        visibleIf
                                    });
                                    for (const option of options) {
                                        const optionRowKey = rowKey + ":" + option.value;
                                        phoenix.ui.addRow({
                                            key: optionRowKey,
                                            label: option.label,
                                            description: "",
                                            type: "switch",
                                            checked: settingValues[key].includes(option.value),
                                            visibleIf
                                        });
                                        phoenix.on("ui:" + phoenix.pluginId + ":" + optionRowKey, function(event) {
                                            const current = Array.isArray(settingValues[key]) ? settingValues[key].slice() : [];
                                            const index = current.indexOf(option.value);
                                            if (event.checked === true && index < 0) current.push(option.value);
                                            if (event.checked !== true && index >= 0) current.splice(index, 1);
                                            const next = options.map((o) => o.value).filter((choice) => current.includes(choice));
                                            const changed = JSON.stringify(settingValues[key]) !== JSON.stringify(next);
                                            settingValues[key] = next;
                                            saveSettingValues();
                                            refreshSettingVisibility();
                                            if (changed && typeof spec.onChange === "function") spec.onChange(next.slice());
                                        });
                                    }
                                    continue;
                                }
                                if (visibleIfFn) {
                                    visibilityRules[rowKey] = {
                                        fn: visibleIfFn,
                                        values,
                                        rowKeys: [rowKey]
                                    };
                                }
                                phoenix.ui.addRow({
                                    key: rowKey,
                                    label: spec.title,
                                    description: typeof spec.description === "string" ? spec.description : "",
                                    type: type === "notice" ? "text" : (type === "text" || type === "secret" || type === "number" ? "input" : type),
                                    checked: type === "switch" ? value === true : false,
                                    options,
                                    value: type === "select" || type === "text" || type === "secret" || type === "number" ? value : undefined,
                                    inputType: type === "text" || type === "secret" || type === "number" ? type : undefined,
                                    multiline: spec.multiline === true,
                                    min: type === "number" ? numeric.min : undefined,
                                    max: type === "number" ? numeric.max : undefined,
                                    step: type === "number" ? numeric.step : undefined,
                                    visibleIf
                                });
                                phoenix.on("ui:" + phoenix.pluginId + ":" + rowKey, function(event) {
                                    if (type === "button") {
                                        if (typeof spec.onPress === "function") spec.onPress();
                                        return;
                                    }
                                    if (type !== "switch" && type !== "select" && type !== "text" && type !== "secret" && type !== "number") return;
                                    if (type === "select" && !options.some((option) => option.value === String(event.value))) return;
                                    if ((type === "text" || type === "secret") && String(event.value).length > 4096) return;
                                    const next = type === "switch"
                                        ? event.checked === true
                                        : (type === "number" ? clampNumber(event.value, numeric) : String(event.value));
                                    const changed = settingValues[key] !== next;
                                    settingValues[key] = next;
                                    if (type === "secret" && next && !secretLogValues.includes(next)) secretLogValues.push(next);
                                    saveSettingValues();
                                    syncSettingRow(rowKey, type, next);
                                    refreshSettingVisibility();
                                    if (changed && typeof spec.onChange === "function") spec.onChange(next);
                                });
                            }
                            refreshSettingVisibility();
                            saveSettingSchema();
                            saveSettingValues();
                            return values;
                        },
                        requestRestart() {
                            try {
                                const result = JSON.parse(phoenix._restart(JSON.stringify({ op: "request" })));
                                return !!(result && result.ok);
                            } catch (_) { return false; }
                        },
                        cancelRestart() {
                            try {
                                const result = JSON.parse(phoenix._restart(JSON.stringify({ op: "cancel" })));
                                return !!(result && result.ok);
                            } catch (_) { return false; }
                        }
                    };
                    phoenix.onUnload = function(fn) {
                        if (typeof fn !== "function") return false;
                        unloaders.push(fn);
                        return true;
                    };
                    phoenix._unload = function() {
                        let ran = 0;
                        for (let i = unloaders.length - 1; i >= 0; i--) {
                            try { unloaders[i](); ran++; } catch (err) { phoenix.log("unload error: " + String(err)); }
                        }
                        unloaders.length = 0;
                        return ran;
                    };
                    phoenix.on = function(topic, fn) {
                        if (typeof fn !== "function") return false;
                        if (topic && typeof topic === "object" && typeof topic.afterTopic === "string") {
                            return subscribeAfter(topic.afterTopic, fn);
                        }
                        if (typeof topic !== "string") return false;
                        return subscribeBefore(topic, fn);
                    };
                    phoenix.off = function(topic, fn) {
                        const list = handlers[topic];
                        if (!list || typeof fn !== "function") return false;
                        const index = list.indexOf(fn);
                        if (index < 0) return false;
                        list.splice(index, 1);
                        if (list.length === 0) {
                            delete handlers[topic];
                            phoenix._unsubscribe(topic);
                        }
                        return true;
                    };
                    phoenix.once = function(topic, fn) {
                        if (typeof fn !== "function") return false;
                        const wrapped = function(payload) {
                            phoenix.off(topic, wrapped);
                            return fn(payload);
                        };
                        return phoenix.on(topic, wrapped);
                    };
                    phoenix.events = {
                        on(topic, fn) { return phoenix.on(topic, fn); },
                        off(topic, fn) { return phoenix.off(topic, fn); },
                        emit(topic, payload) {
                            return JSON.parse(phoenix._dispatch(String(topic), JSON.stringify(payload ?? null)));
                        }
                    };
                    let dispatchDepth = 0;
                    phoenix._dispatch = function(topic, payloadJson) {
                        if (dispatchDepth >= 8) {
                            return JSON.stringify({ action: "pass" });
                        }
                        dispatchDepth++;
                        try {
                            return phoenix._dispatchInner(topic, payloadJson);
                        } finally {
                            dispatchDepth--;
                        }
                    };
                    phoenix._dispatchInner = function(topic, payloadJson) {
                        const isAfter = topic.startsWith("gateway-after:");
                        const table = isAfter ? afterHandlers : handlers;
                        const list = [];
                        const matchesTopic = function(key, actual) {
                            if (key.startsWith("discord-request-filter:")) {
                                if (!actual.startsWith("discord-request:")) return false;
                                const rest = actual.slice("discord-request:".length);
                                const split = rest.indexOf(":");
                                if (split < 0) return false;
                                const method = rest.slice(0, split);
                                const path = rest.slice(split + 1);
                                let filter = {};
                                try { filter = JSON.parse(key.slice("discord-request-filter:".length)); } catch (_) { return false; }
                                if (filter.messageEdit === true) {
                                    return method.toLowerCase() === "patch" && /^\/channels\/\d+\/messages\/\d+$/.test(path);
                                }
                                const wanted = typeof filter.method === "string" ? filter.method.toLowerCase() : "";
                                return (!wanted || method.toLowerCase() === wanted)
                                    && path.startsWith(filter.pathPrefix || "")
                                    && path.endsWith(filter.pathSuffix || "")
                                    && (!filter.pathIncludes || path.indexOf(filter.pathIncludes) >= 0);
                            }
                            if (key.startsWith("discord-response-filter:")) {
                                if (!actual.startsWith("discord-response:")) return false;
                                const rest = actual.slice("discord-response:".length);
                                const split = rest.indexOf(":");
                                if (split < 0) return false;
                                const method = rest.slice(0, split);
                                const path = rest.slice(split + 1);
                                let filter = {};
                                try { filter = JSON.parse(key.slice("discord-response-filter:".length)); } catch (_) { return false; }
                                const wanted = typeof filter.method === "string" ? filter.method.toLowerCase() : "";
                                return (!wanted || method.toLowerCase() === wanted)
                                    && path.startsWith(filter.pathPrefix || "")
                                    && path.endsWith(filter.pathSuffix || "")
                                    && (!filter.pathIncludes || path.indexOf(filter.pathIncludes) >= 0);
                            }
                            if (key.startsWith("discord-response-edit-filter:")) {
                                if (!actual.startsWith("discord-response-edit:")) return false;
                                const rest = actual.slice("discord-response-edit:".length);
                                const split = rest.indexOf(":");
                                if (split < 0) return false;
                                const method = rest.slice(0, split);
                                const path = rest.slice(split + 1);
                                let filter = {};
                                try { filter = JSON.parse(key.slice("discord-response-edit-filter:".length)); } catch (_) { return false; }
                                const wanted = typeof filter.method === "string" ? filter.method.toLowerCase() : "";
                                return (!wanted || method.toLowerCase() === wanted)
                                    && path.startsWith(filter.pathPrefix || "")
                                    && path.endsWith(filter.pathSuffix || "")
                                    && (!filter.pathIncludes || path.indexOf(filter.pathIncludes) >= 0);
                            }
                            return key.endsWith("*") ? actual.startsWith(key.slice(0, -1)) : key === actual;
                        };
                        for (const key of Object.keys(table)) {
                            if (matchesTopic(key, topic)) list.push(...table[key]);
                        }
                        if (list.length === 0) return JSON.stringify({ action: "pass" });
                        let payload = JSON.parse(payloadJson);
                        if (isAfter) {
                            const eventPayload = payload && typeof payload === "object" && "payload" in payload
                                ? payload.payload
                                : payload;
                            const ok = !!(payload && typeof payload === "object" && payload.ok);
                            for (const fn of list) fn(eventPayload, ok);
                            return JSON.stringify({ action: "pass" });
                        }
                        let modified = false;
                        for (const fn of list) {
                            const res = fn(payload);
                            if (res && res.action === "drop") {
                                return JSON.stringify({ action: "drop" });
                            }
                            if (res && res.action === "modify" && "payload" in res) {
                                payload = res.payload;
                                modified = true;
                            }
                        }
                        return JSON.stringify(modified ? { action: "modify", payload } : { action: "pass" });
                    };
                })();
            "#;

            reset_js_interrupt_budget(&interrupt_budget);
            ctx.eval::<(), _>(bootstrap)
                .map_err(|e| EngineError::Js(e.to_string()))?;
            ctx.eval::<(), _>(source.as_str())
                .map_err(|e| EngineError::Js(e.to_string()))?;
            for _ in 0..1024 {
                if !ctx.execute_pending_job() {
                    break;
                }
            }
            Ok(())
        });

        if let Err(err) = load_result {
            crate::commands::unregister_owner(&command_registry, &plugin_id);
            unload_owner(&plugin_id);
            clear_plugin_css(&config_root, &plugin_id);
            clear_plugin_theme(&config_root, &plugin_id);
            let _ = std::fs::remove_file(&ui_path);
            return Err(err);
        }

        subscription_guard.disarm();
        Ok(Self {
            id: plugin_id,
            permissions,
            config_root,
            command_registry,
            owned_topics: owned_topic_counts,
            interrupt_budget,
            _runtime: runtime,
            context,
        })
    }

    pub fn dispatch(&self, topic: &str, payload: &serde_json::Value) -> Result<HookAction, EngineError> {
        if (topic.starts_with("gateway:") || topic.starts_with("gateway-after:"))
            && !self.permissions.iter().any(|p| p == "gateway" || p == "hooks")
        {
            return Ok(HookAction::Pass);
        }
        if topic.starts_with("scheduler:") && !self.permissions.iter().any(|p| p == "scheduler") {
            return Ok(HookAction::Pass);
        }
        if topic.starts_with("messages:") && !self.permissions.iter().any(|p| p == "messages") {
            return Ok(HookAction::Pass);
        }
        if topic.starts_with("commands:") && !self.permissions.iter().any(|p| p == "commands") {
            return Ok(HookAction::Pass);
        }
        if topic.starts_with("gateway-send:") && !self.permissions.iter().any(|p| p == "gateway-send" || p == "hooks") {
            return Ok(HookAction::Pass);
        }
        let subscribed = self
            .owned_topics
            .lock()
            .map(|owned| {
                owned
                    .keys()
                    .any(|subscription| topic_matches(subscription, topic))
            })
            .unwrap_or(false);
        if !subscribed {
            return Ok(HookAction::Pass);
        }
        if topic.starts_with("notifications:") && !self.permissions.iter().any(|p| p == "notifications") {
            return Ok(HookAction::Pass);
        }
        let payload_json = payload.to_string();
        let topic_owned = topic.to_string();
        reset_js_interrupt_budget(&self.interrupt_budget);
        self.context.with(|ctx| {
            let api: Object = ctx
                .globals()
                .get("phoenix")
                .map_err(|e| EngineError::Js(e.to_string()))?;
            let dispatch_fn: Function = api
                .get("_dispatch")
                .map_err(|e| EngineError::Js(e.to_string()))?;
            let result_json: String = dispatch_fn
                .call((topic_owned, payload_json))
                .map_err(|e| EngineError::Js(e.to_string()))?;
            for _ in 0..1024 {
                if !ctx.execute_pending_job() {
                    break;
                }
            }
            serde_json::from_str(&result_json).map_err(|e| EngineError::Js(e.to_string()))
        })
    }

    pub fn run_unload(&self) {
        reset_js_interrupt_budget(&self.interrupt_budget);
        let _ = self.context.with(|ctx| -> Result<(), EngineError> {
            let api: Object = ctx
                .globals()
                .get("phoenix")
                .map_err(|e| EngineError::Js(e.to_string()))?;
            let unload_fn: Function = api
                .get("_unload")
                .map_err(|e| EngineError::Js(e.to_string()))?;
            let _: i32 = unload_fn.call(()).map_err(|e| EngineError::Js(e.to_string()))?;
            Ok(())
        });
    }

    /// Evaluates arbitrary JavaScript in this instance's context (the console/REPL).
    /// Returns the completion value JSON-stringified, or the thrown error text.
    /// Globals persist across calls, so the context behaves like a REPL.
    pub fn eval_source(&self, source: &str) -> String {
        reset_js_interrupt_budget(&self.interrupt_budget);
        self.context.with(|ctx| {
            let drain = |ctx: &rquickjs::Ctx| {
                for _ in 0..1024 {
                    if !ctx.execute_pending_job() {
                        break;
                    }
                }
            };
            match ctx.eval::<rquickjs::Value, _>(source) {
                Ok(value) => {
                    drain(&ctx);
                    match ctx.json_stringify(&value) {
                        Ok(Some(s)) => s.to_string().unwrap_or_else(|_| "undefined".to_string()),
                        Ok(None) => "undefined".to_string(),
                        Err(err) => format!("<unprintable result: {err}>"),
                    }
                }
                Err(err) => {
                    drain(&ctx);
                    let thrown = ctx.catch();
                    if let Ok(text) = ctx.json_stringify(&thrown) {
                        if let Some(s) = text {
                            if let Ok(s) = s.to_string() {
                                if s != "null" && !s.is_empty() {
                                    return format!("Error: {s}");
                                }
                            }
                        }
                    }
                    format!("Error: {err}")
                }
            }
        })
    }

    pub fn unload(&mut self) {
        self.run_unload();
        crate::commands::unregister_owner(&self.command_registry, &self.id);
        unload_owner(&self.id);
        clear_plugin_css(&self.config_root, &self.id);
        clear_plugin_theme(&self.config_root, &self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::{http_request_json, valid_open_url};

    fn serve_once(body_size: usize) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            use std::io::{Read, Write};
            let mut request = [0u8; 1024];
            let _ = stream.read(&mut request);
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {body_size}\r\nConnection: close\r\n\r\n"
            )
            .unwrap();
            let chunk = [b'x'; 8192];
            let mut remaining = body_size;
            while remaining > 0 {
                let n = remaining.min(chunk.len());
                stream.write_all(&chunk[..n]).unwrap();
                remaining -= n;
            }
        });
        format!("http://{addr}/")
    }

    #[test]
    fn plugin_http_responses_are_capped() {
        let url = serve_once(4 * 1024 * 1024 + 1);
        let result = http_request_json(&serde_json::json!({ "url": url, "timeout": 5 }).to_string());
        assert!(result.contains("error"), "{result}");
    }

    #[test]
    fn plugin_http_accepts_small_responses() {
        let url = serve_once(128);
        let result = http_request_json(&serde_json::json!({ "url": url, "timeout": 5 }).to_string());
        let json: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert_eq!(json["status"], 200);
        assert_eq!(json["body"].as_str().unwrap().len(), 128);
    }

    #[test]
    fn open_url_validation_schemes_and_permissions() {
        assert!(valid_open_url("discord://channels/@me", false));
        assert!(!valid_open_url("https://example.com", false));
        assert!(valid_open_url("https://example.com", true));
        assert!(valid_open_url("http://example.com", true));
        assert!(!valid_open_url("file:///etc/passwd", true));
        assert!(!valid_open_url("https://example.com/a b", true));
    }
}
