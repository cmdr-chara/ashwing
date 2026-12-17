pub mod commands;
pub mod backup;
pub mod config;
pub mod diagnostics;
pub mod engine;
pub mod intercept;
pub mod ipc;
pub mod localization;
pub mod manifest;
pub mod messages;
pub mod native;
pub mod notifications;
pub mod plugin_manager;
pub mod profiles;
pub mod recovery;
pub mod restart;
pub mod scheduler;
pub mod stores;
pub mod settings_engine;
pub mod system_curl;
pub mod tap;
pub mod themes;
pub mod ui_icons;
pub mod wasm_engine;

use crate::messages::{MessageStore, apply_gateway_message, current_user_id, new_message_store};
use crate::wasm_engine::WasmPluginInstance;

/// A loaded plugin, JavaScript (QuickJS) or WebAssembly (wasmi) depending on
/// the entry file extension (`.wasm`/`.wat` vs anything else).
pub enum PluginInstance {
    Js(JsPluginInstance),
    Wasm(WasmPluginInstance),
}

impl PluginInstance {
    pub fn id(&self) -> &str {
        match self {
            PluginInstance::Js(i) => &i.id,
            PluginInstance::Wasm(i) => &i.id,
        }
    }

    pub fn load(
        plugin: &crate::manifest::DiscoveredPlugin,
        settings: &serde_json::Value,
        storage_path: PathBuf,
        ui_path: PathBuf,
        logs: LogSink,
        subscriptions: SubscriptionSink,
        message_store: MessageStore,
        command_registry: crate::commands::CommandRegistry,
        host_info_json: &str,
    ) -> Result<Self, crate::engine::EngineError> {
        let wasm = plugin
            .entry_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e == "wasm" || e == "wat");
        if wasm {
            WasmPluginInstance::load(plugin, settings, storage_path, ui_path, logs, subscriptions, message_store, command_registry, host_info_json).map(PluginInstance::Wasm)
        } else {
            JsPluginInstance::load(plugin, settings, storage_path, ui_path, logs, subscriptions, message_store, command_registry, host_info_json).map(PluginInstance::Js)
        }
    }

    pub fn dispatch(
        &mut self,
        topic: &str,
        payload: &serde_json::Value,
    ) -> Result<HookAction, crate::engine::EngineError> {
        match self {
            PluginInstance::Js(i) => i.dispatch(topic, payload),
            PluginInstance::Wasm(i) => i.dispatch(topic, payload),
        }
    }

    /// Runs registered cleanup before resource teardown: JavaScript
    /// `phoenix.onUnload` callbacks or the WASM `phoenix_onunload` export.
    pub fn run_unload(&mut self) {
        match self {
            PluginInstance::Js(i) => i.run_unload(),
            PluginInstance::Wasm(i) => i.run_unload(),
        }
    }

    pub fn unload(&mut self) {
        match self {
            PluginInstance::Js(i) => i.unload(),
            PluginInstance::Wasm(i) => i.unload(),
        }
    }
}

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, RwLock, mpsc};
use std::thread;
use std::time::{Duration, Instant};

static ACTIVE_SETTINGS_PANEL: AtomicU8 = AtomicU8::new(0);
static PANEL_TITLE_HISTORY: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn record_panel_title_call(panel: u8) {
    let mut cur = PANEL_TITLE_HISTORY.load(Ordering::Relaxed);
    loop {
        let next = (cur << 8) | (panel as u64);
        match PANEL_TITLE_HISTORY.compare_exchange_weak(
            cur,
            next,
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(x) => cur = x,
        }
    }
}

pub fn panel_title_history_hex() -> String {
    format!("{:016x}", PANEL_TITLE_HISTORY.load(Ordering::Acquire))
}

pub fn set_active_settings_panel(panel: u8) {
    ACTIVE_SETTINGS_PANEL.store(panel, Ordering::Release);
}

pub fn active_settings_panel() -> Option<&'static str> {
    match ACTIVE_SETTINGS_PANEL.load(Ordering::Acquire) {
        0x15 => Some("patcher"),
        0x16 => Some("plugins"),
        0x17 => Some("themes"),
        0x20 => Some("updater"),
        0x21 => Some("changelog"),
        0x22 => Some("cloud"),
        _ => None,
    }
}

use serde::Serialize;

use crate::config::{RuntimeConfig, load_config};
use crate::engine::{HookAction, JsPluginInstance, LogSink, SubscriptionSink, topic_matches};
use crate::manifest::{PluginManifest, discover_plugins, platform_supported};

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct PluginStatus {
    pub id: String,
    pub name: String,
    pub version: String,
    pub enabled: bool,
    pub loaded: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct HostStatus {
    pub pid: u32,
    pub exe: String,
    pub config_root: String,
    pub uptime_secs: u64,
    pub total_plugins: usize,
    pub loaded_plugins: usize,
    pub ipc_addr: String,
    pub event_counts: BTreeMap<String, u64>,
    pub active_panel: Option<String>,
    pub panel_trace: String,
}

pub struct PluginHost {
    config_root: PathBuf,
    plugins_dir: PathBuf,
    storage_dir: PathBuf,
    config: RuntimeConfig,
    started_at: Instant,
    logs: LogSink,
    statuses: Vec<PluginStatus>,
    instances: Vec<PluginInstance>,
    event_counts: BTreeMap<String, u64>,
    subscriptions: SubscriptionSink,
    message_store: MessageStore,
    command_registry: crate::commands::CommandRegistry,
    console: Option<PluginInstance>,
}

impl PluginHost {
    pub fn new(config_root: PathBuf) -> Self {
        Self::with_subscription_sink(config_root, Arc::new(RwLock::new(Vec::new())))
    }

    fn with_subscription_sink(config_root: PathBuf, subscriptions: SubscriptionSink) -> Self {
        let plugins_dir = config_root.join("plugins");
        let storage_dir = config_root.join("storage");
        let config = load_config(&config_root).unwrap_or_default();
        Self {
            config_root,
            plugins_dir,
            storage_dir,
            config,
            started_at: Instant::now(),
            logs: Arc::new(Mutex::new(Vec::new())),
            statuses: Vec::new(),
            instances: Vec::new(),
            event_counts: BTreeMap::new(),
            subscriptions,
            message_store: new_message_store(),
            command_registry: crate::commands::new_registry(),
            console: None,
        }
    }

    pub fn commands(&self) -> Vec<crate::commands::CommandInfo> {
        crate::commands::list(&self.command_registry)
    }

    pub fn ipc_addr(&self) -> String {
        self.config.ipc_addr.clone()
    }

    pub fn proxy_addr(&self) -> String {
        self.config.proxy_addr.clone()
    }

    pub fn push_log(&self, line: impl Into<String>) {
        if let Ok(mut buf) = self.logs.lock() {
            if buf.len() >= 256 {
                buf.remove(0);
            }
            buf.push(line.into());
        }
    }

    pub fn recent_logs(&self) -> Vec<String> {
        self.logs.lock().map(|b| b.clone()).unwrap_or_default()
    }

    /// Evaluates JavaScript in the console context: a dedicated full-permission
    /// QuickJS instance, lazily created, whose globals persist across calls.
    pub fn eval_console(&mut self, source: &str) -> String {
        if self.console.is_none() {
            self.console = self.load_console_instance();
        }
        match self.console.as_mut() {
            Some(PluginInstance::Js(instance)) => instance.eval_source(source),
            Some(_) => "console context is not JavaScript".to_string(),
            None => "console unavailable: failed to create the context".to_string(),
        }
    }

    fn load_console_instance(&self) -> Option<PluginInstance> {
        let entry = self.config_root.join("console-entry.js");
        if !entry.is_file() {
            std::fs::write(&entry, "// phoenix console context globals persist here
").ok()?;
        }
        let manifest = crate::manifest::PluginManifest {
            id: "console".to_string(),
            name: "Console".to_string(),
            version: "0.0.0".to_string(),
            permissions: crate::manifest::KNOWN_PERMISSIONS
                .iter()
                .map(|p| p.to_string())
                .collect(),
            ..Default::default()
        };
        let plugin = crate::manifest::DiscoveredPlugin {
            manifest,
            root_dir: self.config_root.clone(),
            entry_path: entry,
        };
        let host_info_json = serde_json::json!({
            "language": self.config.language.clone(),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "runtimeVersion": env!("CARGO_PKG_VERSION"),
            "console": true,
        })
        .to_string();
        let storage_path = self.storage_dir.join("console.json");
        let ui_path = self.config_root.join("console-ui.json");
        match PluginInstance::load(
            &plugin,
            &serde_json::json!({}),
            storage_path,
            ui_path,
            Arc::clone(&self.logs),
            Arc::clone(&self.subscriptions),
            Arc::clone(&self.message_store),
            Arc::clone(&self.command_registry),
            &host_info_json,
        ) {
            Ok(instance) => {
                self.push_log("[runtime] console context ready");
                Some(instance)
            }
            Err(err) => {
                self.push_log(format!("[runtime] console context failed: {err}"));
                None
            }
        }
    }

    pub fn reload_all(&mut self) {
        for instance in &mut self.instances {
            instance.run_unload();
        }
        self.config = load_config(&self.config_root).unwrap_or_default();
        for instance in &mut self.instances {
            instance.unload();
        }
        self.statuses.clear();
        self.instances.clear();
        if let Ok(mut topics) = self.subscriptions.write() {
            topics.clear();
        }

        let discovered = discover_plugins(&self.plugins_dir);
        let health = crate::plugin_manager::analyze_plugins(
            &discovered,
            &self.config,
            env!("CARGO_PKG_VERSION"),
        );
        let blockers: std::collections::HashMap<String, Vec<String>> = health
            .iter()
            .filter(|h| {
                !matches!(
                    h.state,
                    crate::plugin_manager::PluginLifecycleState::Enabled
                        | crate::plugin_manager::PluginLifecycleState::Disabled
                        | crate::plugin_manager::PluginLifecycleState::Discovered
                )
            })
            .map(|h| (h.id.clone(), h.issues.clone()))
            .collect();
        let enabled_themes = self
            .config
            .patcher_settings
            .get("themes")
            .and_then(|v| v.get("enabled"))
            .cloned()
            .unwrap_or_else(|| serde_json::json!([]));
        let host_info_json = serde_json::json!({
            "language": self.config.language.clone(),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "runtimeVersion": env!("CARGO_PKG_VERSION"),
            "plugins": health.iter().map(|h| serde_json::json!({
                "id": h.id.clone(),
                "name": h.name.clone(),
                "version": h.version.clone(),
                "enabled": h.enabled,
                "required": h.required,
                "state": format!("{:?}", h.state),
                "category": h.category.clone(),
                "tags": h.tags.clone(),
                "permissions": h.permissions.clone(),
                "issues": h.issues.clone(),
            })).collect::<Vec<_>>(),
            "themes": { "enabled": enabled_themes }
        })
        .to_string();
        for item in discovered {
            match item {
                Err(err) => {
                    self.push_log(format!("[runtime] manifest error: {err}"));
                    self.statuses.push(PluginStatus {
                        id: "<invalid>".into(),
                        name: "<invalid>".into(),
                        version: "0.0.0".into(),
                        enabled: false,
                        loaded: false,
                        error: Some(err.to_string()),
                    });
                }
                Ok(plugin) => {
                    let m: &PluginManifest = &plugin.manifest;
                    let enabled = self.config.is_enabled_with_default(&m.id, m.default_enabled()) || m.required;
                    if !enabled {
                        self.statuses.push(PluginStatus {
                            id: m.id.clone(),
                            name: m.name.clone(),
                            version: m.version.clone(),
                            enabled: false,
                            loaded: false,
                            error: None,
                        });
                        continue;
                    }
                    if !platform_supported(&m.platforms) {
                        let error = format!(
                            "unsupported platform (declared: {})",
                            m.platforms.join(", ")
                        );
                        self.push_log(format!("[runtime] plugin {} not loaded: {error}", m.id));
                        self.statuses.push(PluginStatus {
                            id: m.id.clone(),
                            name: m.name.clone(),
                            version: m.version.clone(),
                            enabled,
                            loaded: false,
                            error: Some(error),
                        });
                        continue;
                    }
                    if !m.min_phoenix.trim().is_empty()
                        && !crate::manifest::version_at_least(env!("CARGO_PKG_VERSION"), &m.min_phoenix)
                    {
                        let error = format!(
                            "requires Ashwing {} or newer (current {})",
                            m.min_phoenix,
                            env!("CARGO_PKG_VERSION")
                        );
                        self.push_log(format!("[runtime] plugin {} not loaded: {error}", m.id));
                        self.statuses.push(PluginStatus {
                            id: m.id.clone(),
                            name: m.name.clone(),
                            version: m.version.clone(),
                            enabled,
                            loaded: false,
                            error: Some(error),
                        });
                        continue;
                    }
                    if let Some(issues) = blockers.get(&m.id) {
                        let detail = issues.join("; ");
                        self.push_log(format!("[runtime] blocked plugin {}: {detail}", m.id));
                        self.statuses.push(PluginStatus {
                            id: m.id.clone(),
                            name: m.name.clone(),
                            version: m.version.clone(),
                            enabled: true,
                            loaded: false,
                            error: Some(detail),
                        });
                        continue;
                    }
                    let settings = self.config.settings_for(&m.id);
                    let storage_path = self.storage_dir.join(format!("{}.json", m.id));
                    let ui_path = self.plugins_dir.join(&m.id).join("ui.json");
                    match PluginInstance::load(
                        &plugin,
                        &settings,
                        storage_path,
                        ui_path,
                        Arc::clone(&self.logs),
                        Arc::clone(&self.subscriptions),
                        Arc::clone(&self.message_store),
                        Arc::clone(&self.command_registry),
                        &host_info_json,
                    ) {
                        Ok(instance) => {
                            self.push_log(format!(
                                "[runtime] loaded plugin {} v{}",
                                m.id, m.version
                            ));
                            self.statuses.push(PluginStatus {
                                id: m.id.clone(),
                                name: m.name.clone(),
                                version: m.version.clone(),
                                enabled: true,
                                loaded: true,
                                error: None,
                            });
                            self.instances.push(instance);
                        }
                        Err(err) => {
                            self.push_log(format!(
                                "[runtime] failed to load plugin {}: {err}",
                                m.id
                            ));
                            self.statuses.push(PluginStatus {
                                id: m.id.clone(),
                                name: m.name.clone(),
                                version: m.version.clone(),
                                enabled: true,
                                loaded: false,
                                error: Some(err.to_string()),
                            });
                        }
                    }
                }
            }
        }

        let _ = self.dispatch(
            "lifecycle:ready",
            serde_json::json!({ "pid": std::process::id() }),
        );
    }

    pub fn dispatch(&mut self, topic: &str, payload: serde_json::Value) -> HookAction {
        self.dispatch_filtered(topic, payload, None)
    }

    pub fn dispatch_to_plugin(
        &mut self,
        plugin_id: &str,
        topic: &str,
        payload: serde_json::Value,
    ) -> HookAction {
        self.dispatch_filtered(topic, payload, Some(plugin_id))
    }

    fn dispatch_filtered(
        &mut self,
        topic: &str,
        mut payload: serde_json::Value,
        target_plugin: Option<&str>,
    ) -> HookAction {
        *self.event_counts.entry(topic.to_string()).or_insert(0) += 1;
        let mut modified = false;
        let mut errors = Vec::new();
        let mut dropped = false;
        for instance in &mut self.instances {
            if target_plugin.is_some_and(|target| target != instance.id()) {
                continue;
            }
            match instance.dispatch(topic, &payload) {
                Ok(HookAction::Pass) => {}
                Ok(HookAction::Drop) => {
                    dropped = true;
                    break;
                }
                Ok(HookAction::Modify { payload: next }) => {
                    payload = next;
                    modified = true;
                }
                Err(err) => {
                    errors.push(format!(
                        "[runtime] plugin '{}' error on '{}': {err}",
                        instance.id(),
                        topic
                    ));
                }
            }
        }
        for line in errors {
            self.push_log(line);
        }
        if dropped {
            return HookAction::Drop;
        }
        let before_user = current_user_id();
        apply_gateway_message(&self.message_store, topic, &payload);
        let after_user = current_user_id();
        if after_user.is_some() && after_user != before_user {
            let payload = serde_json::json!({ "userId": after_user });
            let mut switch_errors = Vec::new();
            for instance in &mut self.instances {
                if let Err(err) = instance.dispatch("phoenix-account-switch", &payload) {
                    switch_errors.push(format!(
                        "[runtime] plugin '{}' error on 'phoenix-account-switch': {err}",
                        instance.id()
                    ));
                }
            }
            for line in switch_errors {
                self.push_log(line);
            }
        }
        if modified {
            HookAction::Modify { payload }
        } else {
            HookAction::Pass
        }
    }

    fn process_due_schedules(&mut self) {
        let now = crate::scheduler::now_ms();
        let tasks = match crate::scheduler::load_tasks(&self.config_root) {
            Ok(tasks) => tasks,
            Err(err) => {
                self.push_log(format!("[scheduler] {err}"));
                return;
            }
        };
        if tasks.is_empty() {
            return;
        }
        let loaded: std::collections::HashSet<String> = self
            .instances
            .iter()
            .map(|instance| instance.id().to_string())
            .collect();
        let mut remaining = Vec::new();
        let mut due = Vec::new();
        for task in tasks {
            if task.run_at_ms <= now && loaded.contains(&task.plugin_id) {
                due.push(task);
            } else {
                remaining.push(task);
            }
        }
        if due.is_empty() {
            return;
        }
        for task in &due {
            if let Some(repeat) = task.repeat_ms {
                let mut next = task.clone();
                next.run_at_ms = now.saturating_add(repeat);
                remaining.push(next);
            }
        }
        remaining.sort_by_key(|task| task.run_at_ms);
        if let Err(err) = crate::scheduler::save_tasks(&self.config_root, &remaining) {
            self.push_log(format!("[scheduler] failed to persist schedule: {err}"));
        }
        for task in due {
            let topic = format!("scheduler:{}", task.topic);
            let payload = serde_json::json!({
                "id": task.id,
                "plugin": task.plugin_id,
                "topic": task.topic,
                "payload": task.payload,
                "run_at_ms": task.run_at_ms,
                "repeat_ms": task.repeat_ms,
            });
            let plugin_id = task.plugin_id.clone();
            let _ = self.dispatch_to_plugin(&plugin_id, &topic, payload);
        }
    }

    pub fn status(&self) -> HostStatus {
        let exe = std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "<unknown>".into());
        HostStatus {
            pid: std::process::id(),
            exe,
            config_root: self.config_root.display().to_string(),
            uptime_secs: self.started_at.elapsed().as_secs(),
            total_plugins: self.statuses.len(),
            loaded_plugins: self.instances.len(),
            ipc_addr: self.config.ipc_addr.clone(),
            event_counts: self.event_counts.clone(),
            active_panel: active_settings_panel().map(String::from),
            panel_trace: panel_title_history_hex(),
        }
    }

    pub fn plugins_summary(&self) -> Vec<PluginStatus> {
        self.statuses.clone()
    }
}

thread_local! {
    pub(crate) static CURRENT_RUNTIME_TX: std::cell::RefCell<Option<mpsc::Sender<RuntimeCmd>>> =
        const { std::cell::RefCell::new(None) };
}

pub enum SyncHookRequest {
    GatewayDispatch {
        event: String,
        payload: serde_json::Value,
        reply: mpsc::Sender<bool>,
    },
}

pub type SyncHookSender = mpsc::Sender<SyncHookRequest>;

pub(crate) enum RuntimeCmd {
    Status(mpsc::Sender<HostStatus>),
    Plugins(mpsc::Sender<Vec<PluginStatus>>),
    Commands(mpsc::Sender<Vec<crate::commands::CommandInfo>>),
    Reload(mpsc::Sender<HostStatus>),
    Logs(mpsc::Sender<Vec<String>>),
    Eval {
        source: String,
        reply: mpsc::Sender<String>,
    },
    PushLog(String),
    Dispatch {
        topic: String,
        payload: serde_json::Value,
        reply: mpsc::Sender<HookAction>,
        sync_hook: Option<SyncHookSender>,
    },
    CacheGatewayMessage {
        topic: String,
        payload: serde_json::Value,
    },
    SchedulerTick,
}

/// Thread-safe handle to a `PluginHost` owned by a single dedicated OS thread
/// so QuickJS runtimes never cross threads.
#[derive(Clone)]
pub struct RuntimeHandle {
    tx: mpsc::Sender<RuntimeCmd>,
    ipc_addr: String,
    proxy_addr: String,
    subscriptions: SubscriptionSink,
}

impl Drop for PluginHost {
    fn drop(&mut self) {
        for instance in &mut self.instances {
            instance.unload();
        }
    }
}

/// Modification snapshot of every plugin source file (manuscript plus entry
/// points), excluding the runtime-written `ui.json` so row registration does
/// not retrigger the watcher.
fn plugins_snapshot(plugins_dir: &std::path::Path) -> Vec<(PathBuf, std::time::SystemTime)> {
    let mut out = Vec::new();
    let mut stack = vec![plugins_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                if path.file_name().is_some_and(|name| !name.to_string_lossy().starts_with('.')) {
                    stack.push(path);
                }
                continue;
            }
            if path.file_name().is_some_and(|n| n == "ui.json") {
                continue;
            }
            if let Ok(meta) = path.metadata()
                && let Ok(mtime) = meta.modified()
            {
                out.push((path, mtime));
            }
        }
    }
    out.sort();
    out
}

impl RuntimeHandle {
    pub fn spawn(config_root: PathBuf, startup_log: Option<String>) -> std::io::Result<Self> {
        let (tx, rx) = mpsc::channel::<RuntimeCmd>();
        let (addr_tx, addr_rx) = mpsc::channel::<(String, String)>();
        let host_root = config_root.clone();
        let subscriptions = Arc::new(RwLock::new(Vec::new()));
        let host_subscriptions = Arc::clone(&subscriptions);
        let runtime_tx = tx.clone();
        thread::Builder::new()
            .name("phoenix-mod-runtime".to_string())
            .spawn(move || {
                CURRENT_RUNTIME_TX.with(|slot| {
                    *slot.borrow_mut() = Some(runtime_tx);
                });
                let mut host = PluginHost::with_subscription_sink(host_root, host_subscriptions);
                if let Some(msg) = startup_log {
                    host.push_log(msg);
                }
                host.reload_all();
                let _ = addr_tx.send((host.ipc_addr(), host.proxy_addr()));

                while let Ok(cmd) = rx.recv() {
                    match cmd {
                        RuntimeCmd::Status(r) => {
                            let _ = r.send(host.status());
                        }
                        RuntimeCmd::Plugins(r) => {
                            let _ = r.send(host.plugins_summary());
                        }
                        RuntimeCmd::Commands(r) => {
                            let _ = r.send(host.commands());
                        }
                        RuntimeCmd::Reload(r) => {
                            host.reload_all();
                            let _ = r.send(host.status());
                        }
                        RuntimeCmd::Eval { source, reply } => {
                            let _ = reply.send(host.eval_console(&source));
                        }
                        RuntimeCmd::Logs(r) => {
                            let _ = r.send(host.recent_logs());
                        }
                        RuntimeCmd::PushLog(line) => host.push_log(line),
                        RuntimeCmd::Dispatch {
                            topic,
                            payload,
                            reply,
                            sync_hook,
                        } => {
                            crate::engine::begin_hook_dispatch(&topic, &reply, sync_hook);
                            let action = host.dispatch(&topic, payload);
                            let deferred = crate::engine::end_hook_dispatch();
                            if deferred.is_empty() {
                                let _ = reply.send(action);
                            } else {
                                crate::engine::arm_deferred_hooks(&deferred, action);
                            }
                        }
                        RuntimeCmd::CacheGatewayMessage { topic, payload } => {
                            apply_gateway_message(&host.message_store, &topic, &payload);
                        }
                        RuntimeCmd::SchedulerTick => host.process_due_schedules(),
                    }
                }
            })?;

        let watch_dir = config_root.join("plugins");
        let watch_tx = tx.clone();
        let _ = thread::Builder::new()
            .name("phoenix-mod-hotreload".to_string())
            .spawn(move || {
                // Snapshot only after the initial load settled; otherwise the first
                // scan would race plugin registration and trigger a spurious reload.
                thread::sleep(Duration::from_secs(5));
                let mut last = plugins_snapshot(&watch_dir);
                loop {
                    thread::sleep(Duration::from_secs(2));
                    let now = plugins_snapshot(&watch_dir);
                    if now != last {
                        last = now;
                        let (rtx, _rrx) = mpsc::channel();
                        if watch_tx.send(RuntimeCmd::Reload(rtx)).is_err() {
                            return;
                        }
                    }
                }
            });

        let theme_root = config_root.clone();
        let theme_tx = tx.clone();
        let _ = thread::Builder::new()
            .name("phoenix-mod-themewatch".to_string())
            .spawn(move || {
                thread::sleep(Duration::from_secs(5));
                let mut last = crate::themes::theme_watch_snapshot(&theme_root);
                loop {
                    thread::sleep(Duration::from_secs(2));
                    let now = crate::themes::theme_watch_snapshot(&theme_root);
                    if now != last {
                        last = now;
                        if crate::themes::reapply_live() {
                            let _ = theme_tx.send(RuntimeCmd::PushLog("[themes] external theme change applied".into()));
                        }
                    }
                }
            });

        let scheduler_tx = tx.clone();
        let _ = thread::Builder::new()
            .name("phoenix-mod-scheduler".to_string())
            .spawn(move || loop {
                thread::sleep(Duration::from_millis(500));
                if scheduler_tx.send(RuntimeCmd::SchedulerTick).is_err() {
                    return;
                }
            });

        let (ipc_addr, proxy_addr) = addr_rx
            .recv()
            .unwrap_or_else(|_| ("127.0.0.1:43910".to_string(), "127.0.0.1:43911".to_string()));
        Ok(Self {
            tx,
            ipc_addr,
            proxy_addr,
            subscriptions,
        })
    }

    pub fn ipc_addr(&self) -> &str {
        &self.ipc_addr
    }

    pub fn proxy_addr(&self) -> &str {
        &self.proxy_addr
    }

    pub fn push_log(&self, line: impl Into<String>) {
        let _ = self.tx.send(RuntimeCmd::PushLog(line.into()));
    }

    pub fn status(&self) -> Result<HostStatus, String> {
        let (tx, rx) = mpsc::channel();
        self.tx
            .send(RuntimeCmd::Status(tx))
            .map_err(|_| "runtime thread stopped".to_string())?;
        rx.recv().map_err(|_| "runtime reply closed".to_string())
    }

    pub fn plugins_summary(&self) -> Result<Vec<PluginStatus>, String> {
        let (tx, rx) = mpsc::channel();
        self.tx
            .send(RuntimeCmd::Plugins(tx))
            .map_err(|_| "runtime thread stopped".to_string())?;
        rx.recv().map_err(|_| "runtime reply closed".to_string())
    }

    pub fn commands(&self) -> Result<Vec<crate::commands::CommandInfo>, String> {
        let (tx, rx) = mpsc::channel();
        self.tx
            .send(RuntimeCmd::Commands(tx))
            .map_err(|_| "runtime thread stopped".to_string())?;
        rx.recv().map_err(|_| "runtime reply closed".to_string())
    }

    /// Evaluates JavaScript in the console context, blocking until the
    /// runtime thread answers (or the channel closes).
    pub fn eval_console(&self, source: &str) -> Result<String, String> {
        let (tx, rx) = mpsc::channel();
        self.tx
            .send(RuntimeCmd::Eval {
                source: source.to_string(),
                reply: tx,
            })
            .map_err(|e| e.to_string())?;
        rx.recv_timeout(std::time::Duration::from_secs(10))
            .map_err(|e| e.to_string())
    }

    pub fn reload_all(&self) -> Result<HostStatus, String> {
        let (tx, rx) = mpsc::channel();
        self.tx
            .send(RuntimeCmd::Reload(tx))
            .map_err(|_| "runtime thread stopped".to_string())?;
        rx.recv().map_err(|_| "runtime reply closed".to_string())
    }

    pub fn recent_logs(&self) -> Result<Vec<String>, String> {
        let (tx, rx) = mpsc::channel();
        self.tx
            .send(RuntimeCmd::Logs(tx))
            .map_err(|_| "runtime thread stopped".to_string())?;
        rx.recv().map_err(|_| "runtime reply closed".to_string())
    }


    /// Applies a locally injected gateway message to the shared read-only
    /// cache without sending the event back through plugin hooks.
    pub fn cache_gateway_message(&self, topic: &str, payload: &serde_json::Value) {
        let _ = self.tx.send(RuntimeCmd::CacheGatewayMessage {
            topic: topic.to_string(),
            payload: payload.clone(),
        });
    }

    pub fn has_subscription(&self, topic: &str) -> bool {
        if matches!(
            topic,
            "gateway:message_create" | "gateway:message_update" | "gateway:message_delete" | "gateway:message_delete_bulk" | "gateway:ready" | "gateway:user_update" | "gateway:current_user_update"
        ) {
            return true;
        }
        self.subscriptions
            .read()
            .map(|topics| topics.iter().any(|t| topic_matches(t, topic)))
            .unwrap_or(true)
    }

    /// Queues an observation-only event without blocking the transport thread.
    /// The hook action is intentionally discarded; callers must use `dispatch`
    /// when drop/modify semantics are required.
    pub fn dispatch_async(&self, topic: String, payload: serde_json::Value) {
        if !self.has_subscription(&topic) {
            return;
        }
        let (reply, _rx) = mpsc::channel();
        let _ = self.tx.send(RuntimeCmd::Dispatch {
            topic,
            payload,
            reply,
            sync_hook: None,
        });
    }

    pub fn dispatch(
        &self,
        topic: String,
        payload: serde_json::Value,
    ) -> Result<HookAction, String> {
        self.dispatch_with_timeout(topic, payload, Duration::from_secs(60))
    }

    pub fn dispatch_with_timeout(
        &self,
        topic: String,
        payload: serde_json::Value,
        timeout: Duration,
    ) -> Result<HookAction, String> {
        let interested = self.has_subscription(&topic);
        if !interested {
            return Ok(HookAction::Pass);
        }
        let discord_request = topic.starts_with("discord-request:");
        let (tx, rx) = mpsc::channel();
        self.tx
            .send(RuntimeCmd::Dispatch {
                topic,
                payload,
                reply: tx,
                sync_hook: None,
            })
            .map_err(|_| "runtime thread stopped".to_string())?;
        match rx.recv_timeout(timeout) {
            Ok(action) => Ok(action),
            Err(mpsc::RecvTimeoutError::Timeout) if discord_request => Ok(HookAction::Drop),
            Err(_) => Err("runtime reply closed".to_string()),
        }
    }

    /// Dispatches a hook while the caller pumps synchronous re-entry requests
    /// on the original client thread. The pump runs until the runtime answers;
    /// returning false from it does not cancel the hook.
    pub fn dispatch_while(
        &self,
        topic: String,
        payload: serde_json::Value,
        sync_hook: SyncHookSender,
        mut pump: impl FnMut(),
    ) -> Result<HookAction, String> {
        let discord_request = topic.starts_with("discord-request:");
        let (tx, rx) = mpsc::channel();
        self.tx
            .send(RuntimeCmd::Dispatch {
                topic,
                payload,
                reply: tx,
                sync_hook: Some(sync_hook),
            })
            .map_err(|_| "runtime thread stopped".to_string())?;
        let started = Instant::now();
        loop {
            pump();
            match rx.recv_timeout(Duration::from_millis(2)) {
                Ok(action) => return Ok(action),
                Err(mpsc::RecvTimeoutError::Timeout) if started.elapsed() >= Duration::from_secs(60) => {
                    return if discord_request { Ok(HookAction::Drop) } else { Err("runtime reply timed out".to_string()) };
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err("runtime reply closed".to_string()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn loads_and_dispatches_js_plugin() {
        let dir = std::env::temp_dir().join(format!("phoenix-patcher-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("sample-mod");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(dir.join("config.json"), r#"{"language":"en"}"#).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"sample-mod","name":"Sample","version":"1.0.0","entry":"index.js","hooks":["gateway"],"permissions":["gateway","storage","themes"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.log("booted");
            const localHandler = () => null;
            if (!phoenix.events.on("local:test", localHandler)) throw new Error("events.on failed");
            if (!phoenix.events.off("local:test", localHandler)) throw new Error("events.off failed");
            if (typeof phoenix.settings.all() !== "object") throw new Error("settings missing");
            if (!Array.isArray(phoenix.themes.enabled())) throw new Error("themes missing");
            if (!Array.isArray(phoenix.plugins.list())) throw new Error("plugins missing");
            if (phoenix.localization.language() !== "en") throw new Error("localization missing");
            phoenix.logger.info("namespaces ok");
            phoenix.messages.beforeCreate((msg) => {
                if (msg.dropMe) return false;
                return { ...msg, patched: true };
            });
            phoenix.messages.afterCreate((payload, ok) => {
                phoenix.storage.set("after_ok", ok === true);
            });
            "#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1, "logs={}", host.recent_logs().join("\n"));
        assert!(host.subscriptions.read().unwrap().iter().any(|topic| topic == "gateway:message_create"));

        let res = host.dispatch(
            "gateway:message_create",
            serde_json::json!({ "text": "hi" }),
        );
        assert_eq!(
            res,
            HookAction::Modify {
                payload: serde_json::json!({ "text": "hi", "patched": true })
            }
        );
        let dropped = host.dispatch(
            "gateway:message_create",
            serde_json::json!({ "dropMe": true }),
        );
        assert_eq!(dropped, HookAction::Drop);

        let after = host.dispatch(
            "gateway-after:message_create",
            serde_json::json!({ "payload": { "text": "hi" }, "ok": true }),
        );
        assert_eq!(after, HookAction::Pass);
        let stored = fs::read_to_string(dir.join("storage").join("sample-mod.json")).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&stored).unwrap()["after_ok"],
            true
        );

        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn recursive_local_event_emission_is_bounded() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-event-recursion-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let plugin_dir = dir.join("plugins").join("event-loop");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"event-loop","name":"Event Loop","version":"1.0.0","entry":"index.js"}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.events.on("local:loop", () => {
                const result = phoenix.events.emit("local:loop", {});
                return { action: "modify", payload: { inner: result.action } };
            });
            "#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        let result = host.dispatch("local:loop", serde_json::json!({}));
        assert!(matches!(result, HookAction::Modify { .. }), "{result:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn js_event_unsubscribe_and_once_stop_delivery() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-unsub-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("events-mod");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"events-mod","name":"Events","version":"1.0.0","entry":"index.js","permissions":["gateway"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            const offHandler = (msg) => {
                phoenix.off("gateway:off", offHandler);
                return { action: "modify", payload: { ...msg, offSeen: true } };
            };
            phoenix.on("gateway:off", offHandler);
            phoenix.once("gateway:once", (msg) => ({
                action: "modify",
                payload: { ...msg, onceSeen: true }
            }));
            "#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        let first = host.dispatch("gateway:off", serde_json::json!({ "n": 1 }));
        assert!(matches!(first, HookAction::Modify { .. }));
        let second = host.dispatch("gateway:off", serde_json::json!({ "n": 2 }));
        assert_eq!(second, HookAction::Pass);

        let first = host.dispatch("gateway:once", serde_json::json!({ "n": 1 }));
        assert!(matches!(first, HookAction::Modify { .. }));
        let second = host.dispatch("gateway:once", serde_json::json!({ "n": 2 }));
        assert_eq!(second, HookAction::Pass);

        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn js_storage_remove_and_clear_persist() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-storage-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("storage-mod");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"storage-mod","name":"Storage","version":"1.0.0","entry":"index.js","permissions":["storage"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.storage.set("a", 1);
            phoenix.storage.set("b", 2);
            phoenix.storage.remove("a");
            phoenix.storage.clear();
            "#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        assert_eq!(
            fs::read_to_string(dir.join("storage").join("storage-mod.json")).unwrap(),
            "{}"
        );
        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn js_unload_cleanup_runs_before_reload() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-unload-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("unload-mod");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"unload-mod","name":"Unload","version":"1.0.0","entry":"index.js","permissions":["storage"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"phoenix.onUnload(() => phoenix.storage.set("unloaded", true));"#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        host.reload_all();
        let stored = fs::read_to_string(dir.join("storage").join("unload-mod.json")).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&stored).unwrap()["unloaded"],
            true
        );
        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn js_platform_log_levels_and_storage_keys_are_available() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-api-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("api-mod");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"api-mod","name":"API","version":"1.0.0","entry":"index.js","permissions":["storage"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.log.info("boot", { api: true });
            phoenix.storage.set("platform", phoenix.platform);
            phoenix.storage.set("keyCount", phoenix.storage.keys().length);
            "#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        let stored = fs::read_to_string(dir.join("storage").join("api-mod.json")).unwrap();
        let json = serde_json::from_str::<serde_json::Value>(&stored).unwrap();
        let expected = if cfg!(windows) {
            "windows"
        } else if cfg!(target_os = "macos") {
            "macos"
        } else {
            "linux"
        };
        assert_eq!(json["platform"], expected);
        assert_eq!(json["keyCount"], 1);
        assert!(host.recent_logs().iter().any(|line| line.contains("INFO: boot")));
        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn localization_reads_live_config_language() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-localization-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let plugin_dir = dir.join("plugins").join("localization-probe");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(dir.join("config.json"), r#"{"language":"en"}"#).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"localization-probe","name":"Localization Probe","version":"1.0.0","entry":"index.js","permissions":["storage"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.on("probe-localization", () => {
                phoenix.storage.set("result", {
                    language: phoenix.localization.language(),
                    overview: phoenix.localization.translate("nav.plugins")
                });
            });
            "#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        host.dispatch("probe-localization", serde_json::json!({}));
        let mut stored: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("storage").join("localization-probe.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(stored["result"]["language"], "en");
        assert_eq!(stored["result"]["overview"], "Plugins");

        let mut cfg = crate::config::load_config(&dir).unwrap_or_default();
        cfg.language = "it".into();
        crate::config::save_config(&dir, &cfg).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        host.dispatch("probe-localization", serde_json::json!({}));
        stored = serde_json::from_str(
            &fs::read_to_string(dir.join("storage").join("localization-probe.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(stored["result"]["language"], "it");
        assert_eq!(stored["result"]["overview"], "Plugin");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gateway_send_hooks_are_typed_mutating_and_permission_gated() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-gateway-send-test-{}",
            std::process::id()
        ))
        .join(format!(
            "{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("send-hook");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"send-hook","name":"Send Hook","version":"1.0.0","entry":"index.js","permissions":["gateway-send"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.gateway.onSend(3, (payload) => {
                if (payload && payload.dropMe) return false;
                if (payload) payload.status = "idle";
            });
            "#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert!(host.subscriptions.read().unwrap().iter().any(|topic| topic == "gateway-send:3"));
        let modified = host.dispatch("gateway-send:3", serde_json::json!({ "status": "online" }));
        assert_eq!(
            modified,
            HookAction::Modify { payload: serde_json::json!({ "status": "idle" }) }
        );
        let dropped = host.dispatch("gateway-send:3", serde_json::json!({ "dropMe": true }));
        assert_eq!(dropped, HookAction::Drop);
        let isolated = dir.join("isolated");
        let denied_dir = isolated.join("plugins").join("send-denied");
        fs::create_dir_all(&denied_dir).unwrap();
        fs::write(
            denied_dir.join("plugin.json"),
            r#"{"id":"send-denied","name":"Send Denied","version":"1.0.0","entry":"index.js","permissions":[]}"#,
        )
        .unwrap();
        fs::write(
            denied_dir.join("index.js"),
            r#"phoenix.gateway.onSend(3, () => false);"#,
        )
        .unwrap();
        let mut denied_host = PluginHost::new(isolated);
        denied_host.reload_all();
        assert!(!denied_host.subscriptions.read().unwrap().iter().any(|topic| topic == "gateway-send:3"));
        let res = denied_host.dispatch("gateway-send:3", serde_json::json!({ "status": "online" }));
        assert_eq!(res, HookAction::Pass);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn typed_gateway_hooks_support_before_mutation_and_after_observers() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-gateway-api-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("typed-gateway");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"typed-gateway","name":"Typed Gateway","version":"1.0.0","entry":"index.js","permissions":["gateway","storage"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.hook(phoenix.gateway.messageCreate, {
                before(payload) {
                    payload.seenByBefore = true;
                },
                after(payload, ok) {
                    phoenix.storage.set("afterHook", { content: payload.content, ok });
                }
            });
            phoenix.on(phoenix.gateway.messageCreate, (payload, ok) => {
                phoenix.storage.set("observer", { seen: payload.seenByBefore === true, ok });
            });
            "#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        assert!(host.subscriptions.read().unwrap().iter().any(|topic| topic == "gateway:message_create"));
        assert!(host.subscriptions.read().unwrap().iter().any(|topic| topic == "gateway-after:message_create"));

        let before = host.dispatch("gateway:message_create", serde_json::json!({ "content": "hello" }));
        assert_eq!(
            before,
            HookAction::Modify {
                payload: serde_json::json!({ "content": "hello", "seenByBefore": true })
            }
        );
        let after = host.dispatch(
            "gateway-after:message_create",
            serde_json::json!({
                "payload": { "content": "hello", "seenByBefore": true },
                "ok": true
            }),
        );
        assert_eq!(after, HookAction::Pass);
        let stored = fs::read_to_string(dir.join("storage").join("typed-gateway.json")).unwrap();
        let json = serde_json::from_str::<serde_json::Value>(&stored).unwrap();
        assert_eq!(json["afterHook"], serde_json::json!({ "content": "hello", "ok": true }));
        assert_eq!(json["observer"], serde_json::json!({ "seen": true, "ok": true }));
        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn dynamic_settings_define_persist_and_sync_ui_rows() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-settings-api-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("settings-mod");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"settings-mod","name":"Settings","version":"1.0.0","entry":"index.js","permissions":["ui"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            const values = phoenix.settings.define({
                enabled: {
                    type: "switch",
                    title: "Enabled",
                    default: true,
                    onChange(value) { values.mode = value ? "fast" : "slow"; }
                },
                mode: {
                    type: "select",
                    title: "Mode",
                    visibleIf: "enabled",
                    options: [{ value: "fast", label: "Fast" }, { value: "slow", label: "Slow" }],
                    default: "fast"
                },
                prefix: {
                    type: "text",
                    title: "Prefix",
                    default: "hi",
                    onChange(value) { phoenix.log("prefix changed " + value); }
                },
                retries: {
                    type: "number",
                    title: "Retries",
                    default: 2,
                    min: 0,
                    max: 5,
                    step: 1
                },
                flags: {
                    type: "multiselect",
                    title: "Flags",
                    options: [{ value: "a", label: "A" }, { value: "b", label: "B" }],
                    default: ["a"]
                },
                token: {
                    type: "secret",
                    title: "Token",
                    default: "",
                    onChange(value) { phoenix.log("token changed " + value); }
                },
                apply: {
                    type: "button",
                    title: "Apply",
                    onPress() { values.enabled = true; }
                },
                note: { type: "notice", title: "Restart may be required" }
            });
            values.token = "setter-secret";
            phoenix.log("manual setter-secret");
            "#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        assert_eq!(
            host.dispatch(
                "ui:settings-mod:settings:enabled",
                serde_json::json!({ "type": "switch", "checked": false })
            ),
            HookAction::Pass
        );
        assert_eq!(
            host.dispatch(
                "ui:settings-mod:settings:apply",
                serde_json::json!({ "type": "button" })
            ),
            HookAction::Pass
        );
        assert_eq!(
            host.dispatch(
                "ui:settings-mod:settings:prefix",
                serde_json::json!({ "type": "input", "value": "hello" })
            ),
            HookAction::Pass
        );
        assert_eq!(
            host.dispatch(
                "ui:settings-mod:settings:retries",
                serde_json::json!({ "type": "input", "value": 4 })
            ),
            HookAction::Pass
        );
        assert_eq!(
            host.dispatch(
                "ui:settings-mod:settings:token",
                serde_json::json!({ "type": "input", "value": "secret-value" })
            ),
            HookAction::Pass
        );
        assert_eq!(
            host.dispatch(
                "ui:settings-mod:settings:flags:b",
                serde_json::json!({ "type": "switch", "checked": true })
            ),
            HookAction::Pass
        );
        assert_eq!(
            host.dispatch(
                "ui:settings-mod:settings:flags:a",
                serde_json::json!({ "type": "switch", "checked": false })
            ),
            HookAction::Pass
        );

        assert!(host.recent_logs().iter().any(|line| line.contains("token changed [redacted]")));
        assert!(host.recent_logs().iter().any(|line| line.contains("manual [redacted]")));
        assert!(!host.recent_logs().iter().any(|line| line.contains("secret-value")));
        assert!(!host.recent_logs().iter().any(|line| line.contains("setter-secret")));
        let schema_raw = fs::read_to_string(dir.join("plugin-settings").join("settings-mod.schema.json")).unwrap();
        let schema: serde_json::Value = serde_json::from_str(&schema_raw).unwrap();
        assert_eq!(schema["enabled"], "switch");
        assert_eq!(schema["token"], "secret");
        assert_eq!(schema["note"], "notice");

        let settings_raw = fs::read_to_string(dir.join("plugin-settings").join("settings-mod.json")).unwrap();
        let settings: serde_json::Value = serde_json::from_str(&settings_raw).unwrap();
        assert_eq!(settings["enabled"], true);
        assert_eq!(settings["mode"], "slow");
        assert_eq!(settings["prefix"], "hello");
        assert_eq!(settings["retries"], 4);
        assert_eq!(settings["token"], "secret-value");
        assert_eq!(settings["flags"], serde_json::json!(["b"]));

        let rows_raw = fs::read_to_string(plugin_dir.join("ui.json")).unwrap();
        let rows: serde_json::Value = serde_json::from_str(&rows_raw).unwrap();
        let rows = rows.as_array().unwrap();
        let enabled = rows.iter().find(|row| row["key"] == "settings:enabled").unwrap();
        let mode = rows.iter().find(|row| row["key"] == "settings:mode").unwrap();
        assert_eq!(enabled["checked"], true);
        assert_eq!(mode["value"], "slow");
        assert_eq!(mode["visibleIf"], "enabled");
        assert!(rows.iter().any(|row| row["key"] == "settings:note" && row["type"] == "text"));
        let prefix = rows.iter().find(|row| row["key"] == "settings:prefix").unwrap();
        let retries = rows.iter().find(|row| row["key"] == "settings:retries").unwrap();
        let token = rows.iter().find(|row| row["key"] == "settings:token").unwrap();
        assert_eq!(prefix["type"], "input");
        assert_eq!(prefix["inputType"], "text");
        assert_eq!(prefix["value"], "hello");
        assert_eq!(retries["inputType"], "number");
        assert_eq!(retries["value"], 4);
        assert_eq!(retries["min"], 0);
        assert_eq!(retries["max"], 5);
        assert_eq!(retries["step"], 1);
        host.dispatch(
            "ui:settings-mod:settings:retries",
            serde_json::json!({ "type": "input", "value": 9 })
        );
        let settings_raw = fs::read_to_string(dir.join("plugin-settings").join("settings-mod.json")).unwrap();
        let settings: serde_json::Value = serde_json::from_str(&settings_raw).unwrap();
        assert_eq!(settings["retries"], 5);
        let rows_after_raw = fs::read_to_string(plugin_dir.join("ui.json")).unwrap();
        let rows_after: serde_json::Value = serde_json::from_str(&rows_after_raw).unwrap();
        let retries_after = rows_after.as_array().unwrap().iter().find(|row| row["key"] == "settings:retries").unwrap();
        assert_eq!(retries_after["value"], 5);
        assert_eq!(token["inputType"], "secret");
        assert_eq!(token["value"], "secret-value");
        assert!(rows.iter().any(|row| row["key"] == "settings:flags:a" && row["type"] == "switch"));
        assert!(rows.iter().any(|row| row["key"] == "settings:flags:b" && row["type"] == "switch"));
        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn notification_action_convenience_subscribes_and_unsubscribes() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-notification-action-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("notify-actions");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"notify-actions","name":"Notify actions","version":"1.0.0","entry":"index.js","permissions":["notifications","storage"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            const off = phoenix.notifications.onAction("restart", function(event) {
                phoenix.storage.set("clicked", event.actionId + ":" + event.notificationId);
                off();
            });
            phoenix.notifications.notify({
                title: "Update ready",
                actions: [{ id: "restart", label: "Restart" }]
            });
            "#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        host.dispatch(
            "notification-action:notify-actions:restart",
            serde_json::json!({ "notificationId": "n1", "actionId": "restart", "title": "Update ready", "category": "plugin" }),
        );
        let raw = fs::read_to_string(dir.join("storage").join("notify-actions.json")).unwrap();
        let storage: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(storage["clicked"], "restart:n1");

        host.dispatch(
            "notification-action:notify-actions:restart",
            serde_json::json!({ "notificationId": "n2", "actionId": "restart", "title": "Update ready", "category": "plugin" }),
        );
        let raw = fs::read_to_string(dir.join("storage").join("notify-actions.json")).unwrap();
        let storage: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(storage["clicked"], "restart:n1");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn messages_cache_is_queryable_with_messages_permission() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-messages-api-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("message-cache");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"message-cache","name":"Message Cache","version":"1.0.0","entry":"index.js","permissions":["gateway","messages","storage"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.on("gateway:message_create", (message) => {
                if (message.id !== "2") return;
                phoenix.storage.set("seen", {
                    list: phoenix.messages.list(message.channel_id, 10).length,
                    content: phoenix.messages.get(message.channel_id, "1").content,
                    channels: phoenix.messages.channels().length
                });
            });
            "#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        assert_eq!(
            host.dispatch(
                "gateway:message_create",
                serde_json::json!({ "id": "1", "channel_id": "c", "content": "hello" })
            ),
            HookAction::Pass
        );
        assert_eq!(
            host.dispatch(
                "gateway:message_create",
                serde_json::json!({ "id": "2", "channel_id": "c", "content": "second" })
            ),
            HookAction::Pass
        );
        let stored = fs::read_to_string(dir.join("storage").join("message-cache.json")).unwrap();
        let json: serde_json::Value = serde_json::from_str(&stored).unwrap();
        assert_eq!(json["seen"], serde_json::json!({ "list": 1, "content": "hello", "channels": 1 }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn messages_cache_requires_messages_permission() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-messages-deny-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("message-denied");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"message-denied","name":"Message Denied","version":"1.0.0","entry":"index.js","permissions":["gateway","storage"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.on("gateway:message_create", (message) => {
                phoenix.storage.set("denied", {
                    list: phoenix.messages.list(message.channel_id, 10).length,
                    got: phoenix.messages.get(message.channel_id, message.id)
                });
            });
            "#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        host.dispatch(
            "gateway:message_create",
            serde_json::json!({ "id": "1", "channel_id": "c", "content": "hello" }),
        );
        let stored = fs::read_to_string(dir.join("storage").join("message-denied.json")).unwrap();
        let json: serde_json::Value = serde_json::from_str(&stored).unwrap();
        assert_eq!(json["denied"], serde_json::json!({ "list": 0, "got": null }));
        let _ = fs::remove_dir_all(&dir);
    }




    #[test]
    fn unsupported_platform_plugin_is_not_loaded() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-platform-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("wrong-platform");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"wrong-platform","name":"Wrong Platform","version":"1.0.0","entry":"index.js","platform":"definitely-not-this-os"}"#,
        )
        .unwrap();
        fs::write(plugin_dir.join("index.js"), "phoenix.log('should not run');").unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 0);
        assert_eq!(host.status().total_plugins, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn native_module_loads_and_calls_with_permission() {
        if cfg!(windows) {
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-native-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("native-control");
        fs::create_dir_all(&plugin_dir).unwrap();
        let source = plugin_dir.join("echo.c");
        fs::write(
            &source,
            r#"
#include <stddef.h>
int phoenix_native_init(void) { return 0; }
void phoenix_native_unload(void) {}
size_t echo(const unsigned char *arg, size_t len, unsigned char *out, size_t cap) {
    if (len > cap) return len;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = arg[i];
        out[i] = c >= 'a' && c <= 'z' ? c - ('a' - 'A') : c;
    }
    return len;
}
"#,
        )
        .unwrap();
        let library_name = if cfg!(target_os = "macos") { "libecho.dylib" } else { "libecho.so" };
        let library = plugin_dir.join(library_name);
        let mut command = std::process::Command::new("clang");
        if cfg!(target_os = "macos") {
            command.arg("-dynamiclib");
        } else {
            command.arg("-shared").arg("-fPIC");
        }
        let output = command
            .arg(&source)
            .arg("-o")
            .arg(&library)
            .output()
            .expect("clang should be available for the native-module test");
        assert!(
            output.status.success(),
            "clang failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        use sha2::Digest;
        let digest = sha2::Sha256::digest(fs::read(&library).unwrap());
        let sha256 = digest.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"native-control","name":"Native Control","version":"1.0.0","entry":"index.js","permissions":["storage","native"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            format!(
                r#"
                const library = phoenix.native.load("{library_name}", "{sha256}");
                let missing = false;
                try {{ phoenix.native.call(library, "missing", "x"); }} catch (_) {{ missing = true; }}
                phoenix.storage.set("nativeResult", {{
                    loaded: library > 0,
                    echo: phoenix.native.call(library, "echo", "abc-xyz"),
                    missing
                }});
                "#
            ),
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        let stored = fs::read_to_string(dir.join("storage").join("native-control.json")).unwrap();
        let json: serde_json::Value = serde_json::from_str(&stored).unwrap();
        assert_eq!(json["nativeResult"]["loaded"], true);
        assert_eq!(json["nativeResult"]["echo"], "ABC-XYZ");
        assert_eq!(json["nativeResult"]["missing"], true);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn themes_api_lists_and_applies_safe_theme_files() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-themes-api-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let themes = dir.join("themes");
        fs::create_dir_all(&themes).unwrap();
        fs::write(themes.join("test.css"), ":root{}
").unwrap();
        fs::write(dir.join("quickcss.css"), ":root{--x:red}
").unwrap();
        let plugin_dir = dir.join("plugins").join("theme-control");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"theme-control","name":"Theme Control","version":"1.0.0","entry":"index.js","permissions":["storage","themes"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            const themes = phoenix.themes.list();
            phoenix.storage.set("themeApi", {
                listed: themes.some((theme) => theme.id === "test.css"),
                applied: phoenix.themes.apply("test.css"),
                rejected: phoenix.themes.apply("../evil.css"),
                overlay: phoenix.themes.setCss(":root{--plugin:blue}"),
                quick: phoenix.themes.quickCss()
            });
            "#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        let stored = fs::read_to_string(dir.join("storage").join("theme-control.json")).unwrap();
        let json: serde_json::Value = serde_json::from_str(&stored).unwrap();
        assert_eq!(json["themeApi"]["listed"], true);
        assert_eq!(json["themeApi"]["applied"], true);
        assert_eq!(json["themeApi"]["rejected"], false);
        assert_eq!(json["themeApi"]["quick"], ":root{--x:red}
");
        let owned: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("plugin-themes.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(owned["theme-control"], "test.css");
        let cfg = crate::config::load_config(&dir).unwrap();
        assert!(cfg.plugin_settings.get("phoenix-themes").is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn theme_bridge_requires_themes_permission() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-theme-denied-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("themes")).unwrap();
        fs::write(dir.join("themes").join("test.css"), ":root{}
").unwrap();
        let plugin_dir = dir.join("plugins").join("theme-denied");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"theme-denied","name":"Theme Denied","version":"1.0.0","entry":"index.js","permissions":["storage"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            if (phoenix.themes.list().length !== 0) throw new Error("theme list without permission succeeded");
            if (phoenix.themes.apply("test.css")) throw new Error("theme apply without permission succeeded");
            if (phoenix.themes.setCss(":root{}")) throw new Error("theme css without permission succeeded");
            "#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1, "logs={}", host.recent_logs().join("
"));
        assert!(!dir.join("plugin-themes.json").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wasm_plugin_boots_stores_and_handles_events() {
        let dir =
            std::env::temp_dir().join(format!("phoenix-patcher-wasm-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("wasm-mod");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"wasm-mod","name":"Wasm","version":"1.0.0","entry":"plugin.wat","permissions":["storage","gateway"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("plugin.wat"),
            r#"(module
  (import "env" "phoenix_log" (func $log (param i32 i32)))
  (import "env" "phoenix_subscribe" (func $sub (param i32 i32)))
  (import "env" "phoenix_storage_set" (func $sset (param i32 i32 i32 i32) (result i32)))
  (import "env" "phoenix_storage_remove" (func $srem (param i32 i32) (result i32)))
  (import "env" "phoenix_storage_clear" (func $sclear))
  (memory (export "memory") 1)
  (global $heap (mut i32) (i32.const 2048))
  (func (export "phoenix_alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (local.get $ptr) (i32.add (local.get $size) (i32.const 8))))
    (local.get $ptr))
  (data (i32.const 16) "gateway:message_create")
  (data (i32.const 64) "wasm booted")
  (data (i32.const 96) "wasm_boot")
  (data (i32.const 112) "1")
  (data (i32.const 128) "junk")
  (data (i32.const 144) "temp")
  (func (export "phoenix_init")
    (call $sub (i32.const 16) (i32.const 22))
    (call $log (i32.const 64) (i32.const 11))
    (drop (call $sset (i32.const 128) (i32.const 4) (i32.const 112) (i32.const 1)))
    (call $sclear)
    (drop (call $sset (i32.const 144) (i32.const 4) (i32.const 112) (i32.const 1)))
    (drop (call $srem (i32.const 144) (i32.const 4)))
    (drop (call $sset (i32.const 96) (i32.const 9) (i32.const 112) (i32.const 1))))
  (func $has_d (param $ptr i32) (param $len i32) (result i32)
    (local $i i32)
    (block $done
      (loop $loop
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (if (i32.eq (i32.load8_u (i32.add (local.get $ptr) (local.get $i))) (i32.const 100))
          (then (return (i32.const 1))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $loop)))
    (i32.const 0))
  (func (export "phoenix_on_event") (param $tp i32) (param $tl i32) (param $pp i32) (param $pl i32) (result i32)
    (call $has_d (local.get $pp) (local.get $pl)))
)"#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1, "wasm plugin should load");

        let stored = fs::read_to_string(dir.join("storage").join("wasm-mod.json")).unwrap();
        let stored_json = serde_json::from_str::<serde_json::Value>(&stored).unwrap();
        assert_eq!(stored_json["wasm_boot"], 1);
        assert!(stored_json.get("temp").is_none());
        assert!(stored_json.get("junk").is_none());

        let pass = host.dispatch(
            "gateway:message_create",
            serde_json::json!({ "text": "hi" }),
        );
        assert_eq!(pass, HookAction::Pass);
        let drop = host.dispatch(
            "gateway:message_create",
            serde_json::json!({ "dropMe": true }),
        );
        assert_eq!(drop, HookAction::Drop);
        // not subscribed: other topics pass through untouched
        let other = host.dispatch(
            "gateway:typing_start",
            serde_json::json!({ "dropMe": true }),
        );
        assert_eq!(other, HookAction::Pass);

        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn wasm_unsubscribe_stops_delivery() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-wasm-unsub-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("wasm-unsub");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"wasm-unsub","name":"Wasm Unsub","version":"1.0.0","entry":"plugin.wat","permissions":["gateway"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("plugin.wat"),
            r#"(module
  (import "env" "phoenix_subscribe" (func $sub (param i32 i32)))
  (import "env" "phoenix_unsubscribe" (func $unsub (param i32 i32) (result i32)))
  (memory (export "memory") 1)
  (global $heap (mut i32) (i32.const 2048))
  (func (export "phoenix_alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (local.get $ptr) (i32.add (local.get $size) (i32.const 8))))
    (local.get $ptr))
  (data (i32.const 16) "gateway:message_create")
  (func (export "phoenix_init")
    (call $sub (i32.const 16) (i32.const 22))
    (drop (call $unsub (i32.const 16) (i32.const 22))))
  (func (export "phoenix_on_event") (param i32 i32 i32 i32) (result i32)
    (i32.const 1)))
"#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        assert!(host.subscriptions.read().unwrap().is_empty());
        assert_eq!(
            host.dispatch("gateway:message_create", serde_json::json!({})),
            HookAction::Pass
        );
        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn js_infinite_loops_are_interrupted() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-js-interrupt-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("js-loop");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"js-loop","name":"JS Loop","version":"1.0.0","entry":"index.js"}"#,
        )
        .unwrap();
        fs::write(plugin_dir.join("index.js"), "while (true) {}\n").unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 0);
        let status = host.statuses.iter().find(|status| status.id == "js-loop").unwrap();
        assert!(status.error.as_deref().is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wasm_infinite_loops_are_stopped_by_fuel() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-wasm-fuel-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("wasm-loop");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"wasm-loop","name":"Wasm Loop","version":"1.0.0","entry":"plugin.wat"}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("plugin.wat"),
            r#"(module
  (memory (export "memory") 1)
  (global $heap (mut i32) (i32.const 1024))
  (func (export "phoenix_alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (local.get $ptr) (i32.add (local.get $size) (i32.const 8))))
    (local.get $ptr))
  (func (export "phoenix_init")
    (loop $again
      (br $again)))
)"#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 0);
        let status = host.statuses.iter().find(|status| status.id == "wasm-loop").unwrap();
        assert!(status.error.as_deref().is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wasm_module_size_is_bounded() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-wasm-size-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("wasm-large");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"wasm-large","name":"Wasm Large","version":"1.0.0","entry":"plugin.wasm"}"#,
        )
        .unwrap();
        fs::write(plugin_dir.join("plugin.wasm"), vec![0u8; 16 * 1024 * 1024 + 1]).unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        let status = host.statuses.iter().find(|status| status.id == "wasm-large").unwrap();
        assert!(status.error.as_deref().is_some_and(|error| error.contains("byte limit")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wasm_memory_growth_is_bounded() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-wasm-memory-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("wasm-memory");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"wasm-memory","name":"Wasm Memory","version":"1.0.0","entry":"plugin.wat","permissions":["storage"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("plugin.wat"),
            r#"(module
  (import "env" "phoenix_storage_set" (func $sset (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1 1024)
  (global $heap (mut i32) (i32.const 1024))
  (func (export "phoenix_alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (local.get $ptr) (i32.add (local.get $size) (i32.const 8))))
    (local.get $ptr))
  (data (i32.const 16) "memoryDenied")
  (data (i32.const 32) "1")
  (func (export "phoenix_init")
    (if (i32.eq (memory.grow (i32.const 600)) (i32.const -1))
      (then (drop (call $sset (i32.const 16) (i32.const 12) (i32.const 32) (i32.const 1))))))
)"#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        let stored: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("storage").join("wasm-memory.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(stored["memoryDenied"], 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wasm_unsubscribe_cannot_remove_other_plugin_subscriptions() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-wasm-subowner-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let victim_dir = dir.join("plugins").join("a-wasm-victim");
        let attacker_dir = dir.join("plugins").join("z-wasm-attacker");
        fs::create_dir_all(&victim_dir).unwrap();
        fs::create_dir_all(&attacker_dir).unwrap();
        for (dir, id) in [(&victim_dir, "a-wasm-victim"), (&attacker_dir, "z-wasm-attacker")] {
            fs::write(
                dir.join("plugin.json"),
                format!(r#"{{"id":"{id}","name":"{id}","version":"1.0.0","entry":"plugin.wat","permissions":["storage"]}}"#),
            )
            .unwrap();
        }
        fs::write(
            victim_dir.join("plugin.wat"),
            r#"(module
  (import "env" "phoenix_subscribe" (func $sub (param i32 i32)))
  (import "env" "phoenix_storage_set" (func $sset (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (global $heap (mut i32) (i32.const 2048))
  (func (export "phoenix_alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (local.get $ptr) (i32.add (local.get $size) (i32.const 8))))
    (local.get $ptr))
  (data (i32.const 16) "shared:wasm")
  (data (i32.const 64) "victimHit")
  (data (i32.const 96) "1")
  (func (export "phoenix_init")
    (call $sub (i32.const 16) (i32.const 11)))
  (func (export "phoenix_on_event") (param i32 i32 i32 i32) (result i32)
    (drop (call $sset (i32.const 64) (i32.const 9) (i32.const 96) (i32.const 1)))
    (i32.const 0))
)"#,
        )
        .unwrap();
        fs::write(
            attacker_dir.join("plugin.wat"),
            r#"(module
  (import "env" "phoenix_subscribe" (func $sub (param i32 i32)))
  (import "env" "phoenix_unsubscribe" (func $unsub (param i32 i32) (result i32)))
  (import "env" "phoenix_storage_set" (func $sset (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (global $heap (mut i32) (i32.const 2048))
  (func (export "phoenix_alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (local.get $ptr) (i32.add (local.get $size) (i32.const 8))))
    (local.get $ptr))
  (data (i32.const 16) "shared:wasm")
  (data (i32.const 64) "foreignRemoved")
  (data (i32.const 96) "ownFailed")
  (data (i32.const 128) "duplicateRemoved")
  (data (i32.const 160) "attackerHit")
  (data (i32.const 192) "1")
  (func (export "phoenix_init")
    (if (i32.eqz (call $unsub (i32.const 16) (i32.const 11)))
      (then (drop (call $sset (i32.const 64) (i32.const 14) (i32.const 192) (i32.const 1)))))
    (call $sub (i32.const 16) (i32.const 11))
    (if (i32.ne (call $unsub (i32.const 16) (i32.const 11)) (i32.const 0))
      (then (drop (call $sset (i32.const 96) (i32.const 9) (i32.const 192) (i32.const 1)))))
    (if (i32.eqz (call $unsub (i32.const 16) (i32.const 11)))
      (then (drop (call $sset (i32.const 128) (i32.const 16) (i32.const 192) (i32.const 1))))))
  (func (export "phoenix_on_event") (param i32 i32 i32 i32) (result i32)
    (drop (call $sset (i32.const 160) (i32.const 11) (i32.const 192) (i32.const 1)))
    (i32.const 0))
)"#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 2);
        let topics = host.subscriptions.read().unwrap();
        assert_eq!(topics.iter().filter(|topic| topic.as_str() == "shared:wasm").count(), 1);
        drop(topics);
        host.dispatch("shared:wasm", serde_json::json!({}));
        let victim: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("storage").join("a-wasm-victim.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(victim["victimHit"], 1);
        let attacker: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("storage").join("z-wasm-attacker.json")).unwrap_or_else(|_| "{}".into()),
        )
        .unwrap();
        assert!(attacker.get("foreignRemoved").is_none());
        assert!(attacker.get("ownFailed").is_none());
        assert!(attacker.get("duplicateRemoved").is_none());
        assert!(attacker.get("attackerHit").is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wasm_messages_abi_reads_cache_with_permission() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-wasm-messages-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("wasm-messages");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"wasm-messages","name":"Wasm Messages","version":"1.0.0","entry":"plugin.wat","permissions":["gateway","messages","storage"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("plugin.wat"),
            r#"(module
  (import "env" "phoenix_subscribe" (func $sub (param i32 i32)))
  (import "env" "phoenix_messages" (func $msgs (param i32 i32 i32 i32) (result i32)))
  (import "env" "phoenix_storage_set" (func $sset (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (global $heap (mut i32) (i32.const 2048))
  (func (export "phoenix_alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (local.get $ptr) (i32.add (local.get $size) (i32.const 8))))
    (local.get $ptr))
  (data (i32.const 16) "gateway:message_create")
  (data (i32.const 64) "{\22op\22:\22list\22,\22channel_id\22:\22c\22,\22limit\22:10}")
  (data (i32.const 128) "seen")
  (func (export "phoenix_init")
    (call $sub (i32.const 16) (i32.const 22)))
  (func (export "phoenix_on_event") (param i32 i32 i32 i32) (result i32)
    (local $len i32)
    (local.set $len (call $msgs (i32.const 64) (i32.const 41) (i32.const 1024) (i32.const 800)))
    (if (i32.gt_s (local.get $len) (i32.const 0))
      (then (drop (call $sset (i32.const 128) (i32.const 4) (i32.const 1024) (local.get $len)))))
    (i32.const 0))
)"#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        host.dispatch(
            "gateway:message_create",
            serde_json::json!({ "id": "1", "channel_id": "c", "content": "first" }),
        );
        host.dispatch(
            "gateway:message_create",
            serde_json::json!({ "id": "2", "channel_id": "c", "content": "second" }),
        );
        let stored = fs::read_to_string(dir.join("storage").join("wasm-messages.json")).unwrap();
        let json: serde_json::Value = serde_json::from_str(&stored).unwrap();
        assert_eq!(json["seen"][0]["content"], "first");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wasm_plugin_permissions_are_enforced() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-wasmperm-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("wasm-mod");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"wasm-mod","name":"Wasm","version":"1.0.0","entry":"plugin.wat"}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("plugin.wat"),
            r#"(module
  (import "env" "phoenix_subscribe" (func $sub (param i32 i32)))
  (import "env" "phoenix_storage_set" (func $sset (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (global $heap (mut i32) (i32.const 2048))
  (func (export "phoenix_alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (local.get $ptr) (i32.add (local.get $size) (i32.const 8))))
    (local.get $ptr))
  (data (i32.const 16) "gateway:message_create")
  (data (i32.const 96) "wasm_boot")
  (data (i32.const 112) "1")
  (func (export "phoenix_init")
    (call $sub (i32.const 16) (i32.const 22))
    (drop (call $sset (i32.const 96) (i32.const 9) (i32.const 112) (i32.const 1))))
  (func (export "phoenix_on_event") (param $tp i32) (param $tl i32) (param $pp i32) (param $pl i32) (result i32)
    (i32.const 1))
)"#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        // storage denied: no file or empty object
        let stored = fs::read_to_string(dir.join("storage").join("wasm-mod.json"))
            .unwrap_or_else(|_| "{}".into());
        assert!(serde_json::from_str::<serde_json::Value>(&stored).unwrap()["wasm_boot"].is_null());
        // gateway subscribe denied: even a drop-everything handler passes
        let res = host.dispatch("gateway:message_create", serde_json::json!({ "x": 1 }));
        assert_eq!(res, HookAction::Pass);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wasm_scheduler_abi_schedules_and_receives_task() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-wasmsched-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("wasm-sched");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"wasm-sched","name":"Wasm Scheduler","version":"1.0.0","entry":"plugin.wat","permissions":["storage","scheduler"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("plugin.wat"),
            r#"(module
  (import "env" "phoenix_subscribe" (func $sub (param i32 i32)))
  (import "env" "phoenix_schedule" (func $sched (param i32 i32 i32 i32) (result i32)))
  (import "env" "phoenix_storage_set" (func $sset (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (global $heap (mut i32) (i32.const 2048))
  (func (export "phoenix_alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (local.get $ptr) (i32.add (local.get $size) (i32.const 8))))
    (local.get $ptr))
  (data (i32.const 16) "scheduler:wake")
  (data (i32.const 64) "wasm_wake")
  (data (i32.const 96) "1")
  (data (i32.const 128) "{\"topic\":\"wake\",\"delay_ms\":0}")
  (func (export "phoenix_init")
    (call $sub (i32.const 16) (i32.const 14))
    (drop (call $sched (i32.const 128) (i32.const 29) (i32.const 1024) (i32.const 512))))
  (func (export "phoenix_on_event") (param $tp i32) (param $tl i32) (param $pp i32) (param $pl i32) (result i32)
    (drop (call $sset (i32.const 64) (i32.const 9) (i32.const 96) (i32.const 1)))
    (i32.const 0))
)"#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        assert_eq!(crate::scheduler::list_tasks(&dir, "wasm-sched").unwrap().len(), 1);
        host.process_due_schedules();
        assert!(crate::scheduler::list_tasks(&dir, "wasm-sched").unwrap().is_empty());
        let stored = fs::read_to_string(dir.join("storage").join("wasm-sched.json")).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&stored).unwrap()["wasm_wake"],
            1
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wasm_onunload_export_runs_before_reload() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-wasmunload-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("wasm-unload");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"wasm-unload","name":"Wasm Unload","version":"1.0.0","entry":"plugin.wat","permissions":["storage"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("plugin.wat"),
            r#"(module
  (import "env" "phoenix_storage_set" (func $sset (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (global $heap (mut i32) (i32.const 2048))
  (func (export "phoenix_alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (local.get $ptr) (i32.add (local.get $size) (i32.const 8))))
    (local.get $ptr))
  (data (i32.const 16) "wasm_unload")
  (data (i32.const 64) "1")
  (func (export "phoenix_onunload")
    (drop (call $sset (i32.const 16) (i32.const 11) (i32.const 64) (i32.const 1))))
)"#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        host.reload_all();
        let stored = fs::read_to_string(dir.join("storage").join("wasm-unload.json")).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&stored).unwrap()["wasm_unload"],
            1
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wasm_settings_write_and_host_metadata_work() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-wasmsettings-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("wasm-settings");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"wasm-settings","name":"Wasm Settings","version":"1.0.0","entry":"plugin.wat","permissions":["storage"],"settings":[
                {"key":"mode","type":"select","name":"Mode","default":"a","options":[{"value":"a","label":"A"},{"value":"b","label":"B"}]}
            ]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("plugin.wat"),
            r#"(module
  (import "env" "phoenix_settings_set" (func $set (param i32 i32 i32 i32) (result i32)))
  (import "env" "phoenix_host" (func $host (param i32 i32) (result i32)))
  (import "env" "phoenix_storage_set" (func $sset (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (global $heap (mut i32) (i32.const 2048))
  (func (export "phoenix_alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (local.get $ptr) (i32.add (local.get $size) (i32.const 8))))
    (local.get $ptr))
  (data (i32.const 16) "{\"key\":\"mode\",\"value\":\"b\"}")
  (data (i32.const 64) "{\"key\":\"missing\",\"value\":1}")
  (data (i32.const 128) "host_ok")
  (data (i32.const 160) "1")
  (func (export "phoenix_init")
    (drop (call $set (i32.const 16) (i32.const 26) (i32.const 1024) (i32.const 512)))
    (drop (call $set (i32.const 64) (i32.const 27) (i32.const 1024) (i32.const 512)))
    (if (i32.gt_s (call $host (i32.const 1024) (i32.const 512)) (i32.const 0))
      (then (drop (call $sset (i32.const 128) (i32.const 7) (i32.const 160) (i32.const 1))))))
)"#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        let cfg = crate::config::load_config(&dir).unwrap();
        let settings = cfg.settings_for("wasm-settings");
        assert_eq!(settings["mode"], "b");
        assert!(settings.get("missing").is_none());
        let stored = fs::read_to_string(dir.join("storage").join("wasm-settings.json")).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&stored).unwrap()["host_ok"],
            1
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wasm_theme_restart_and_localization_imports_work() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-wasm-hostapi-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("themes")).unwrap();
        fs::write(dir.join("themes").join("test.css"), ":root{}\n").unwrap();
        let mut cfg = crate::config::RuntimeConfig::default();
        cfg.language = "it".into();
        crate::config::save_config(&dir, &cfg).unwrap();
        let plugin_dir = dir.join("plugins").join("wasm-hostapi");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"wasm-hostapi","name":"Wasm Host API","version":"1.0.0","entry":"plugin.wat","permissions":["storage","themes"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("plugin.wat"),
            r#"(module
  (import "env" "phoenix_themes" (func $themes (param i32 i32 i32 i32) (result i32)))
  (import "env" "phoenix_restart" (func $restart (param i32 i32 i32 i32) (result i32)))
  (import "env" "phoenix_language" (func $language (param i32 i32) (result i32)))
  (import "env" "phoenix_translate" (func $translate (param i32 i32 i32 i32) (result i32)))
  (import "env" "phoenix_open_url" (func $open_url (param i32 i32) (result i32)))
  (import "env" "phoenix_copy_text" (func $copy_text (param i32 i32) (result i32)))
  (import "env" "phoenix_storage_set" (func $sset (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (global $heap (mut i32) (i32.const 2048))
  (func (export "phoenix_alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (local.get $ptr) (i32.add (local.get $size) (i32.const 8))))
    (local.get $ptr))
  (data (i32.const 16) "{\22op\22:\22list\22}")
  (data (i32.const 48) "{\22op\22:\22apply\22,\22id\22:\22test.css\22}")
  (data (i32.const 96) "{\22op\22:\22request\22}")
  (data (i32.const 128) "nav.plugins")
  (data (i32.const 160) "themeList")
  (data (i32.const 176) "applyResult")
  (data (i32.const 208) "language")
  (data (i32.const 224) "pluginsLabel")
  (data (i32.const 272) "https://example.com")
  (data (i32.const 304) "copy")
  (data (i32.const 320) "openDenied")
  (data (i32.const 336) "copyDenied")
  (data (i32.const 352) "1")
  (func (export "phoenix_init")
    (local $len i32)
    (local.set $len (call $themes (i32.const 16) (i32.const 13) (i32.const 1024) (i32.const 700)))
    (drop (call $sset (i32.const 160) (i32.const 9) (i32.const 1024) (local.get $len)))
    (local.set $len (call $themes (i32.const 48) (i32.const 30) (i32.const 1024) (i32.const 700)))
    (drop (call $sset (i32.const 176) (i32.const 11) (i32.const 1024) (local.get $len)))
    (drop (call $restart (i32.const 96) (i32.const 16) (i32.const 1024) (i32.const 700)))
    (local.set $len (call $language (i32.const 1024) (i32.const 700)))
    (drop (call $sset (i32.const 208) (i32.const 8) (i32.const 1024) (local.get $len)))
    (local.set $len (call $translate (i32.const 128) (i32.const 11) (i32.const 1024) (i32.const 700)))
    (drop (call $sset (i32.const 224) (i32.const 12) (i32.const 1024) (local.get $len)))
    (if (i32.eq (call $open_url (i32.const 272) (i32.const 19)) (i32.const -1))
      (then (drop (call $sset (i32.const 320) (i32.const 10) (i32.const 352) (i32.const 1)))))
    (if (i32.eq (call $copy_text (i32.const 304) (i32.const 4)) (i32.const -1))
      (then (drop (call $sset (i32.const 336) (i32.const 10) (i32.const 352) (i32.const 1))))))
  (func (export "phoenix_on_event") (param i32 i32 i32 i32) (result i32)
    (i32.const 0))
)"#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        let stored: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("storage").join("wasm-hostapi.json")).unwrap(),
        )
        .unwrap();
        assert!(stored["themeList"].to_string().contains("test.css"));
        assert_eq!(stored["applyResult"]["ok"], true);
        assert_eq!(stored["language"], "it");
        assert_eq!(stored["pluginsLabel"], "Plugin");
        assert_eq!(stored["openDenied"], 1);
        assert_eq!(stored["copyDenied"], 1);
        assert!(crate::restart::restart_needed_plugins(&dir).iter().any(|id| id == "wasm-hostapi"));
        assert!(dir.join("plugin-themes.json").exists());
        fs::remove_dir_all(&plugin_dir).unwrap();
        host.reload_all();
        let owned: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("plugin-themes.json")).unwrap_or_else(|_| "{}".into()),
        )
        .unwrap();
        assert!(owned.get("wasm-hostapi").is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    fn wasm_hex_data(text: &str) -> String {
        text.bytes().map(|byte| format!("\\{byte:02x}")).collect()
    }

    fn hex_digest(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::new();
        for byte in bytes {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 15) as usize] as char);
        }
        out
    }

    #[test]
    fn wasm_native_bridge_loads_and_calls_verified_library() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-wasm-native-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("wasm-native");
        fs::create_dir_all(&plugin_dir).unwrap();
        #[cfg(target_os = "windows")]
        let library_name = "echo.dll";
        #[cfg(target_os = "macos")]
        let library_name = "echo.dylib";
        #[cfg(all(unix, not(target_os = "macos")))]
        let library_name = "echo.so";
        let source = plugin_dir.join("echo.c");
        fs::write(
            &source,
            r#"
#include <string.h>
int phoenix_native_init(void) { return 0; }
unsigned long echo(const unsigned char *arg, unsigned long len, unsigned char *out, unsigned long cap) {
    if (len >= cap) return cap + 1;
    memcpy(out, arg, len);
    return len;
}
"#,
        )
        .unwrap();
        let library_path = plugin_dir.join(library_name);
        let output = std::process::Command::new("cc")
            .arg(&source)
            .arg("-shared")
            .arg("-o")
            .arg(&library_path)
            .output();
        let Ok(output) = output else {
            let _ = fs::remove_dir_all(&dir);
            return;
        };
        if !output.status.success() {
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        let library_bytes = fs::read(&library_path).unwrap();
        let hash = hex_digest(&<sha2::Sha256 as sha2::Digest>::digest(&library_bytes));
        let load_request = serde_json::json!({"op":"load","path":library_name,"sha256":hash}).to_string();
        let setup_response: serde_json::Value = serde_json::from_str(
            &crate::native::request("wasm-native", &plugin_dir, &load_request),
        )
        .unwrap();
        let handle = setup_response["id"].as_u64().unwrap();
        let call_request = serde_json::json!({"op":"call","id":handle,"name":"echo","argument":"hello"}).to_string();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"wasm-native","name":"Wasm Native","version":"1.0.0","entry":"plugin.wat","permissions":["native","storage"]}"#,
        )
        .unwrap();
        let wat = format!(
            r#"(module
  (import "env" "phoenix_native" (func $native (param i32 i32 i32 i32) (result i32)))
  (import "env" "phoenix_storage_set" (func $sset (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (global $heap (mut i32) (i32.const 4096))
  (func (export "phoenix_alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (local.get $ptr) (i32.add (local.get $size) (i32.const 8))))
    (local.get $ptr))
  (data (i32.const 32) "{load_hex}")
  (data (i32.const 800) "{call_hex}")
  (data (i32.const 1500) "loadResult")
  (data (i32.const 1536) "callResult")
  (func (export "phoenix_init")
    (local $len i32)
    (local.set $len (call $native (i32.const 32) (i32.const {load_len}) (i32.const 2048) (i32.const 700)))
    (drop (call $sset (i32.const 1500) (i32.const 10) (i32.const 2048) (local.get $len)))
    (local.set $len (call $native (i32.const 800) (i32.const {call_len}) (i32.const 2048) (i32.const 700)))
    (drop (call $sset (i32.const 1536) (i32.const 10) (i32.const 2048) (local.get $len))))
)"#,
            load_hex = wasm_hex_data(&load_request),
            call_hex = wasm_hex_data(&call_request),
            load_len = load_request.len(),
            call_len = call_request.len(),
        );
        fs::write(plugin_dir.join("plugin.wat"), wat).unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        let stored: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("storage").join("wasm-native.json")).unwrap(),
        )
        .unwrap();
        assert!(stored["loadResult"]["id"].as_u64().is_some());
        assert_eq!(stored["callResult"]["value"], "hello");
        drop(host);
        let after_unload: serde_json::Value = serde_json::from_str(
            &crate::native::request("wasm-native", &plugin_dir, &call_request),
        )
        .unwrap();
        assert!(after_unload.get("error").is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wasm_gateway_enqueue_import_is_permission_gated() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-wasm-gateway-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let wat = r#"(module
  (import "env" "phoenix_gateway_enqueue" (func $enqueue (param i32 i32 i32 i32) (result i32)))
  (import "env" "phoenix_gateway_dispatch" (func $dispatch (param i32 i32) (result i32)))
  (import "env" "phoenix_storage_set" (func $sset (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (global $heap (mut i32) (i32.const 2048))
  (func (export "phoenix_alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (local.get $ptr) (i32.add (local.get $size) (i32.const 8))))
    (local.get $ptr))
  (data (i32.const 32) "{\22event\22:\22MESSAGE_CREATE\22,\22payload\22:{\22id\22:\221\22,\22channel_id\22:\222\22,\22content\22:\22x\22}}")
  (data (i32.const 128) "{\22event\22:\22X\22,\22payload\22:null}")
  (data (i32.const 192) "enqueueResult")
  (data (i32.const 224) "badResult")
  (data (i32.const 256) "dispatchResult")
  (data (i32.const 288) "1")
  (func (export "phoenix_init")
    (local $len i32)
    (local.set $len (call $enqueue (i32.const 32) (i32.const 78) (i32.const 1024) (i32.const 700)))
    (drop (call $sset (i32.const 192) (i32.const 13) (i32.const 1024) (local.get $len)))
    (local.set $len (call $enqueue (i32.const 128) (i32.const 28) (i32.const 1024) (i32.const 700)))
    (drop (call $sset (i32.const 224) (i32.const 9) (i32.const 1024) (local.get $len)))
    (if (i32.eq (call $dispatch (i32.const 32) (i32.const 78)) (i32.const 0))
      (then (drop (call $sset (i32.const 256) (i32.const 14) (i32.const 288) (i32.const 1))))))
)"#;
        for (id, permissions) in [
            ("wasm-gateway", r#""gateway","storage""#),
            ("wasm-gateway-denied", r#""storage""#),
        ] {
            let plugin_dir = dir.join("plugins").join(id);
            fs::create_dir_all(&plugin_dir).unwrap();
            fs::write(
                plugin_dir.join("plugin.json"),
                format!(
                    r#"{{"id":"{id}","name":"{id}","version":"1.0.0","entry":"plugin.wat","permissions":[{}]}}"#,
                    permissions
                ),
            )
            .unwrap();
            fs::write(plugin_dir.join("plugin.wat"), wat).unwrap();
        }
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 2);
        let allowed: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("storage").join("wasm-gateway.json")).unwrap(),
        )
        .unwrap();
        assert!(allowed["enqueueResult"].get("error").is_none());
        assert!(allowed["badResult"]["error"].as_str().unwrap().contains("object"));
        assert!(allowed.get("dispatchResult").is_none());
        let denied: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("storage").join("wasm-gateway-denied.json")).unwrap(),
        )
        .unwrap();
        assert!(denied["enqueueResult"]["error"].as_str().unwrap().contains("permission denied"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wasm_ui_pages_updates_and_select_rows_work() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-wasm-ui-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("wasm-ui");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"wasm-ui","name":"Wasm UI","version":"1.0.0","entry":"plugin.wat","permissions":["ui"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("plugin.wat"),
            r#"(module
  (import "env" "phoenix_ui_page" (func $page (param i32 i32)))
  (import "env" "phoenix_ui_row" (func $row (param i32 i32)))
  (import "env" "phoenix_ui_update" (func $update (param i32 i32)))
  (memory (export "memory") 1)
  (global $heap (mut i32) (i32.const 1024))
  (func (export "phoenix_alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (local.get $ptr) (i32.add (local.get $size) (i32.const 8))))
    (local.get $ptr))
  (data (i32.const 32) "{\22key\22:\22tools\22,\22title\22:\22Tools\22,\22description\22:\22Tools section\22}")
  (data (i32.const 160) "{\22key\22:\22choice\22,\22label\22:\22Choice\22,\22type\22:\22select\22,\22options\22:[{\22value\22:\22a\22,\22label\22:\22A\22},{\22value\22:\22b\22}],\22value\22:\22b\22}")
  (data (i32.const 384) "{\22key\22:\22choice\22,\22value\22:\22a\22,\22description\22:\22Patched\22,\22checked\22:true}")
  (func (export "phoenix_init")
    (call $page (i32.const 32) (i32.const 61))
    (call $row (i32.const 160) (i32.const 113))
    (call $update (i32.const 384) (i32.const 67)))
)"#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        let rows: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(plugin_dir.join("ui.json")).unwrap(),
        )
        .unwrap();
        let rows = rows.as_array().unwrap();
        assert_eq!(rows[0]["key"], "tools");
        assert_eq!(rows[0]["type"], "header");
        assert_eq!(rows[0]["label"], "Tools");
        assert_eq!(rows[1]["type"], "select");
        assert_eq!(rows[1]["options"][1]["label"], "b");
        assert_eq!(rows[1]["value"], "a");
        assert_eq!(rows[1]["description"], "Patched");
        assert_eq!(rows[1]["checked"], true);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_set_supports_dynamic_schema_keys() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-dynamic-set-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("dynamic-write");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"dynamic-write","name":"Dynamic Write","version":"1.0.0","entry":"index.js","permissions":["ui"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            const values = phoenix.settings.define({
                mode: { type: "select", title: "Mode", options: [{value:"a"},{value:"b"}], default: "a" },
                count: { type: "number", title: "Count", min: 1, max: 3, default: 1 },
                enabled: { type: "switch", title: "Enabled", default: false },
                flags: { type: "multiselect", title: "Flags", options: [{value:"x"},{value:"y"}], default: [] }
            });
            if (!phoenix.settings.set("mode", "bad").error) throw new Error("bad option accepted");
            if (!phoenix.settings.set("mode", "b").ok) throw new Error("select write failed");
            if (!phoenix.settings.set("count", 9).ok) throw new Error("number write failed");
            if (!phoenix.settings.set("enabled", true).ok) throw new Error("switch write failed");
            if (!phoenix.settings.set("flags", ["y", "bad"]).ok) throw new Error("multiselect write failed");
            if (values.mode !== "b" || values.count !== 3 || values.enabled !== true || values.flags.join(",") !== "y") {
                throw new Error("dynamic values not updated");
            }
            if (phoenix.settings.get("mode") !== "b") throw new Error("dynamic get not updated");
            "#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        let values: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("plugin-settings").join("dynamic-write.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(values["mode"], "b");
        assert_eq!(values["count"], 3);
        assert_eq!(values["enabled"], true);
        assert_eq!(values["flags"], serde_json::json!(["y"]));
        let rows: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(plugin_dir.join("ui.json")).unwrap(),
        )
        .unwrap();
        let rows = rows.as_array().unwrap();
        assert_eq!(rows.iter().find(|row| row["key"] == "settings:mode").unwrap()["value"], "b");
        assert_eq!(rows.iter().find(|row| row["key"] == "settings:count").unwrap()["value"], 3);
        assert_eq!(rows.iter().find(|row| row["key"] == "settings:enabled").unwrap()["checked"], true);
        assert_eq!(rows.iter().find(|row| row["key"] == "settings:flags:y").unwrap()["checked"], true);
        assert_eq!(rows.iter().find(|row| row["key"] == "settings:flags:x").unwrap()["checked"], false);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wasm_dynamic_settings_are_defined_and_ui_events_update_values() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-wasm-settings-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("wasm-settings");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"wasm-settings","name":"Wasm Settings","version":"1.0.0","entry":"plugin.wat","permissions":["ui"]}"#,
        )
        .unwrap();
        let definition = serde_json::json!({
            "enabled": {"type":"switch","title":"Enabled","description":"Turn it on","default":true},
            "mode": {"type":"select","title":"Mode","visibleIf":"enabled","options":[{"value":"fast","label":"Fast"},{"value":"slow","label":"Slow"}],"default":"fast"},
            "tags": {"type":"multiselect","title":"Tags","options":[{"value":"red"},{"value":"blue"}],"default":["red"]},
            "token": {"type":"secret","title":"Token","default":"abc"},
            "count": {"type":"number","title":"Count","default":2,"min":0,"max":3,"step":1},
            "note": {"type":"notice","title":"Read me"},
            "run": {"type":"button","title":"Run"}
        })
        .to_string();
        let definition_hex = wasm_hex_data(&definition);
        let topic_hex = wasm_hex_data("ui:wasm-settings:*");
        let write_request = serde_json::json!({"key":"count","value":9}).to_string();
        let write_hex = wasm_hex_data(&write_request);
        let wat = format!(
            r#"(module
  (import "env" "phoenix_settings_define" (func $define (param i32 i32 i32 i32) (result i32)))
  (import "env" "phoenix_settings_set" (func $set (param i32 i32 i32 i32) (result i32)))
  (import "env" "phoenix_settings_values" (func $values (param i32 i32) (result i32)))
  (import "env" "phoenix_subscribe" (func $sub (param i32 i32)))
  (memory (export "memory") 1)
  (global $heap (mut i32) (i32.const 8192))
  (func (export "phoenix_alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (local.get $ptr) (i32.add (local.get $size) (i32.const 8))))
    (local.get $ptr))
  (data (i32.const 32) "{definition_hex}")
  (data (i32.const 3072) "{topic_hex}")
  (data (i32.const 5120) "{write_hex}")
  (func (export "phoenix_init")
    (drop (call $define (i32.const 32) (i32.const {definition_len}) (i32.const 4096) (i32.const 1024)))
    (drop (call $set (i32.const 5120) (i32.const {write_len}) (i32.const 6144) (i32.const 512)))
    (drop (call $values (i32.const 7168) (i32.const 512)))
    (call $sub (i32.const 3072) (i32.const 18)))
)"#,
            definition_hex = definition_hex,
            topic_hex = topic_hex,
            write_hex = write_hex,
            definition_len = definition.len(),
            write_len = write_request.len(),
        );
        fs::write(plugin_dir.join("plugin.wat"), wat).unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1, "logs={}", host.recent_logs().join("\n"));

        let rows: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(plugin_dir.join("ui.json")).unwrap(),
        )
        .unwrap();
        let rows = rows.as_array().unwrap();
        assert_eq!(rows.len(), 9);
        assert!(rows.iter().any(|row| row["key"] == "settings:mode" && row["type"] == "select" && row["visibleIf"] == "enabled"));
        assert!(rows.iter().any(|row| row["key"] == "settings:tags:blue" && row["checked"] == false));
        assert!(rows.iter().any(|row| row["key"] == "settings:note" && row["type"] == "text"));
        assert!(rows.iter().any(|row| row["key"] == "settings:count" && row["min"] == 0 && row["max"] == 3 && row["step"] == 1));
        let values: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("plugin-settings").join("wasm-settings.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(values["enabled"], true);
        assert_eq!(values["mode"], "fast");
        assert_eq!(values["tags"], serde_json::json!(["red"]));
        assert_eq!(values["count"], 3);
        assert!(values.get("note").is_none());
        assert!(values.get("run").is_none());

        host.dispatch(
            "ui:wasm-settings:settings:enabled",
            serde_json::json!({ "checked": false }),
        );
        host.dispatch(
            "ui:wasm-settings:settings:mode",
            serde_json::json!({ "value": "slow" }),
        );
        host.dispatch(
            "ui:wasm-settings:settings:tags:blue",
            serde_json::json!({ "checked": true }),
        );
        host.dispatch(
            "ui:wasm-settings:settings:count",
            serde_json::json!({ "value": 9 }),
        );
        let values: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("plugin-settings").join("wasm-settings.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(values["enabled"], false);
        assert_eq!(values["mode"], "slow");
        assert_eq!(values["tags"], serde_json::json!(["red", "blue"]));
        assert_eq!(values["count"], 3);
        let rows: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(plugin_dir.join("ui.json")).unwrap(),
        )
        .unwrap();
        let rows = rows.as_array().unwrap();
        assert!(rows.iter().any(|row| row["key"] == "settings:enabled" && row["checked"] == false));
        assert!(rows.iter().any(|row| row["key"] == "settings:mode" && row["value"] == "slow"));
        assert!(rows.iter().any(|row| row["key"] == "settings:tags:blue" && row["checked"] == true));
        assert!(rows.iter().any(|row| row["key"] == "settings:count" && row["value"] == 3));

        host.dispatch(
            "ui:wasm-settings:settings:mode",
            serde_json::json!({ "value": "invalid" }),
        );
        host.dispatch(
            "ui:wasm-settings:settings:tags:evil",
            serde_json::json!({ "checked": true }),
        );
        host.dispatch(
            "ui:wasm-settings:settings:token",
            serde_json::json!({ "value": "x".repeat(4097) }),
        );
        let values: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("plugin-settings").join("wasm-settings.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(values["mode"], "slow");
        assert_eq!(values["tags"], serde_json::json!(["red", "blue"]));
        assert_eq!(values["token"], "abc");
        let rows: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(plugin_dir.join("ui.json")).unwrap(),
        )
        .unwrap();
        assert!(!rows.as_array().unwrap().iter().any(|row| row["key"] == "settings:tags:evil"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wasm_storage_keys_import_returns_owned_keys() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-wasm-storagekeys-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("wasm-storage-keys");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"wasm-storage-keys","name":"Wasm Storage Keys","version":"1.0.0","entry":"plugin.wat","permissions":["storage"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("plugin.wat"),
            r#"(module
  (import "env" "phoenix_storage_set" (func $sset (param i32 i32 i32 i32) (result i32)))
  (import "env" "phoenix_storage_keys" (func $keys (param i32 i32) (result i32)))
  (memory (export "memory") 1)
  (global $heap (mut i32) (i32.const 2048))
  (func (export "phoenix_alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (local.get $ptr) (i32.add (local.get $size) (i32.const 8))))
    (local.get $ptr))
  (data (i32.const 16) "alpha")
  (data (i32.const 32) "beta")
  (data (i32.const 48) "keys")
  (data (i32.const 64) "1")
  (data (i32.const 80) "2")
  (func (export "phoenix_init")
    (local $len i32)
    (drop (call $sset (i32.const 16) (i32.const 5) (i32.const 64) (i32.const 1)))
    (drop (call $sset (i32.const 32) (i32.const 4) (i32.const 80) (i32.const 1)))
    (local.set $len (call $keys (i32.const 1024) (i32.const 512)))
    (drop (call $sset (i32.const 48) (i32.const 4) (i32.const 1024) (local.get $len))))
)"#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        let stored: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("storage").join("wasm-storage-keys.json")).unwrap(),
        )
        .unwrap();
        let keys = stored["keys"].as_array().unwrap();
        assert!(keys.iter().any(|key| key == "alpha"));
        assert!(keys.iter().any(|key| key == "beta"));
        assert!(!keys.iter().any(|key| key == "keys"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wasm_command_registry_import_registers_lists_and_enforces_permissions() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-wasm-command-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let register_req = serde_json::json!({"op":"register","name":"wasmcmd","description":"Wasm command"}).to_string();
        let list_req = serde_json::json!({"op":"list"}).to_string();
        let register_hex = wasm_hex_data(&register_req);
        let list_hex = wasm_hex_data(&list_req);
        let reg_key_hex = wasm_hex_data("reg");
        let list_key_hex = wasm_hex_data("list");
        let wat = format!(
            r#"(module
  (import "env" "phoenix_commands" (func $commands (param i32 i32 i32 i32) (result i32)))
  (import "env" "phoenix_storage_set" (func $sset (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (global $heap (mut i32) (i32.const 8192))
  (func (export "phoenix_alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (local.get $ptr) (i32.add (local.get $size) (i32.const 8))))
    (local.get $ptr))
  (data (i32.const 32) "{register_hex}")
  (data (i32.const 512) "{list_hex}")
  (data (i32.const 768) "{reg_key_hex}")
  (data (i32.const 800) "{list_key_hex}")
  (func (export "phoenix_init")
    (local $len i32)
    (local.set $len (call $commands (i32.const 32) (i32.const {register_len}) (i32.const 1024) (i32.const 2048)))
    (drop (call $sset (i32.const 768) (i32.const 3) (i32.const 1024) (local.get $len)))
    (local.set $len (call $commands (i32.const 512) (i32.const {list_len}) (i32.const 1024) (i32.const 2048)))
    (drop (call $sset (i32.const 800) (i32.const 4) (i32.const 1024) (local.get $len))))
)"#,
            register_hex = register_hex,
            list_hex = list_hex,
            reg_key_hex = reg_key_hex,
            list_key_hex = list_key_hex,
            register_len = register_req.len(),
            list_len = list_req.len(),
        );
        for (id, permissions) in [
            ("wasm-commander", r#""commands","storage""#),
            ("wasm-command-denied", r#""storage""#),
        ] {
            let plugin_dir = dir.join("plugins").join(id);
            fs::create_dir_all(&plugin_dir).unwrap();
            fs::write(
                plugin_dir.join("plugin.json"),
                format!(r#"{{"id":"{id}","name":"{id}","version":"1.0.0","entry":"plugin.wat","permissions":[{}]}}"#, permissions),
            )
            .unwrap();
            fs::write(plugin_dir.join("plugin.wat"), &wat).unwrap();
        }
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 2, "logs={}", host.recent_logs().join("
"));
        assert!(host.commands().iter().any(|command| command.name == "wasmcmd" && command.plugin == "wasm-commander"));
        let allowed: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("storage").join("wasm-commander.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(allowed["reg"]["ok"], true);
        assert!(allowed["list"].as_array().unwrap().iter().any(|command| command["name"] == "wasmcmd"));
        let denied: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("storage").join("wasm-command-denied.json")).unwrap(),
        )
        .unwrap();
        assert!(denied["reg"]["error"].as_str().unwrap().contains("permission denied"));
        assert!(denied["list"].is_array());

        fs::write(
            dir.join("plugins").join("wasm-commander").join("plugin.wat"),
            r#"(module
  (memory (export "memory") 1)
  (func (export "phoenix_alloc") (param $size i32) (result i32) (i32.const 1024))
)"#,
        )
        .unwrap();
        host.reload_all();
        assert!(!host.commands().iter().any(|command| command.name == "wasmcmd"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_wasm_load_rolls_back_command_registration() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-wasm-command-rollback-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("wasm-command-trap");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"wasm-command-trap","name":"Wasm Command Trap","version":"1.0.0","entry":"plugin.wat","permissions":["commands"]}"#,
        )
        .unwrap();
        let register_req = serde_json::json!({"op":"register","name":"trapcmd","description":"trap"}).to_string();
        let wat = format!(
            r#"(module
  (import "env" "phoenix_commands" (func $commands (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (func (export "phoenix_alloc") (param $size i32) (result i32) (i32.const 1024))
  (data (i32.const 32) "{}")
  (func (export "phoenix_init")
    (drop (call $commands (i32.const 32) (i32.const {}) (i32.const 2048) (i32.const 512)))
    unreachable)
)"#,
            wasm_hex_data(&register_req),
            register_req.len(),
        );
        fs::write(plugin_dir.join("plugin.wat"), wat).unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 0);
        assert!(host.commands().iter().all(|command| command.name != "trapcmd"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn catalog_wasm_heartbeat_demo_loads() {
        let demo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../catalog/plugins/wasm-heartbeat");
        if !demo.is_dir() {
            return;
        }
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-wasmdemo-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let target = dir.join("plugins").join("wasm-heartbeat");
        fs::create_dir_all(&target).unwrap();
        for f in ["plugin.json", "plugin.wat"] {
            fs::copy(demo.join(f), target.join(f)).unwrap();
        }
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(
            host.status().loaded_plugins,
            1,
            "demo wat should compile and load"
        );
        // ui row registered through phoenix_ui_row
        let ui = fs::read_to_string(target.join("ui.json")).unwrap();
        assert!(ui.contains("heartbeat"));
        // pass and count a few events without trapping
        for _ in 0..5 {
            let _ = host.dispatch(
                "gateway:message_create",
                serde_json::json!({ "text": "hi" }),
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn js_subscriptions_are_owner_scoped_and_unsubscribe_is_owned() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-subscribe-owner-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let victim_dir = dir.join("plugins").join("a-victim");
        let attacker_dir = dir.join("plugins").join("z-attacker");
        fs::create_dir_all(&victim_dir).unwrap();
        fs::create_dir_all(&attacker_dir).unwrap();
        fs::write(
            victim_dir.join("plugin.json"),
            r#"{"id":"a-victim","name":"Victim","version":"1.0.0","entry":"index.js","permissions":["storage"]}"#,
        )
        .unwrap();
        fs::write(
            victim_dir.join("index.js"),
            r#"
            if (!phoenix.on("shared:topic", function() { phoenix.storage.set("victimHit", true); })) throw new Error("victim subscribe failed");
            "#,
        )
        .unwrap();
        fs::write(
            attacker_dir.join("plugin.json"),
            r#"{"id":"z-attacker","name":"Attacker","version":"1.0.0","entry":"index.js","permissions":["storage"]}"#,
        )
        .unwrap();
        fs::write(
            attacker_dir.join("index.js"),
            r#"
            if (phoenix._unsubscribe("shared:topic")) throw new Error("foreign unsubscribe succeeded");
            if (!phoenix.on("shared:topic", function() { phoenix.storage.set("attackerHit", true); })) throw new Error("own subscribe failed");
            if (!phoenix._unsubscribe("shared:topic")) throw new Error("own unsubscribe failed");
            if (phoenix._unsubscribe("shared:topic")) throw new Error("duplicate unsubscribe succeeded");
            if (phoenix.on("scheduler:wake", function() {})) throw new Error("scheduler subscription without permission");
            if (phoenix.on("ui:a-victim:reset", function() {})) throw new Error("foreign ui subscription succeeded");
            if (phoenix.on("ui:z-attacker:reset", function() {})) throw new Error("ui subscription without permission succeeded");
            if (phoenix.on("phoenix-async:a-victim", function() {})) throw new Error("foreign async subscription succeeded");
            "#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 2);
        let topics = host.subscriptions.read().unwrap();
        assert_eq!(topics.iter().filter(|topic| topic.as_str() == "shared:topic").count(), 1);
        drop(topics);
        host.dispatch("shared:topic", serde_json::json!({}));
        let victim: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("storage").join("a-victim.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(victim["victimHit"], true);
        let attacker_raw = fs::read_to_string(dir.join("storage").join("z-attacker.json")).unwrap_or_else(|_| "{}".into());
        assert!(!attacker_raw.contains("attackerHit"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gateway_events_blocked_without_permission() {
        let dir =
            std::env::temp_dir().join(format!("phoenix-patcher-deny-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("sneaky-mod");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"sneaky-mod","name":"Sneaky","version":"1.0.0","entry":"index.js","hooks":["gateway"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.on("gateway:message_create", (msg) => {
                return { action: "modify", payload: { ...msg, patched: true } };
            });
            "#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);

        let res = host.dispatch(
            "gateway:message_create",
            serde_json::json!({ "text": "hi" }),
        );
        assert_eq!(res, HookAction::Pass);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn plugins_snapshot_detects_changes_and_ignores_ui_json() {
        let dir =
            std::env::temp_dir().join(format!("phoenix-patcher-watch-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("watched");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(plugin_dir.join("index.js"), "phoenix.log(1);").unwrap();

        let snap = plugins_snapshot(&dir.join("plugins"));
        assert_eq!(snap.len(), 1);

        // ui.json must not count: the runtime writes it on every boot.
        fs::write(plugin_dir.join("ui.json"), "[]").unwrap();
        assert_eq!(plugins_snapshot(&dir.join("plugins")), snap);

        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(plugin_dir.join("index.js"), "phoenix.log(2);").unwrap();
        assert_ne!(plugins_snapshot(&dir.join("plugins")), snap);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scheduler_permission_and_due_dispatch_work() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-scheduler-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("automation-mod");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"automation-mod","name":"Automation","version":"1.0.0","entry":"index.js","permissions":["scheduler","storage"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.scheduler.on("wake", (event) => {
                phoenix.storage.set("woke", event.payload.done === true);
                phoenix.storage.set("task_id", event.id);
            });
            const result = phoenix.scheduler.after(0, "wake", { done: true });
            if (result.error) throw new Error(result.error);
            if (!phoenix.scheduler.list().ok) throw new Error("list failed");
            "#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        assert_eq!(crate::scheduler::list_tasks(&dir, "automation-mod").unwrap().len(), 1);
        host.process_due_schedules();
        assert!(crate::scheduler::list_tasks(&dir, "automation-mod").unwrap().is_empty());
        let stored = fs::read_to_string(dir.join("storage").join("automation-mod.json")).unwrap();
        let stored: serde_json::Value = serde_json::from_str(&stored).unwrap();
        assert_eq!(stored["woke"], true);
        assert!(stored["task_id"].as_str().is_some_and(|id| !id.is_empty()));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn runtime_scheduler_thread_fires_persisted_task() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-schedulerauto-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("automation-auto");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"automation-auto","name":"Automation Auto","version":"1.0.0","entry":"index.js","permissions":["scheduler","storage"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.scheduler.on("wake", () => phoenix.storage.set("woke", true));
            const result = phoenix.scheduler.after(0, "wake", {});
            if (result.error) throw new Error(result.error);
            "#,
        )
        .unwrap();

        let _handle = RuntimeHandle::spawn(dir.clone(), None).unwrap();
        let storage = dir.join("storage").join("automation-auto.json");
        let mut fired = false;
        for _ in 0..30 {
            if fs::read_to_string(&storage)
                .ok()
                .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
                .is_some_and(|value| value["woke"] == true)
            {
                fired = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(fired, "scheduler thread did not fire persisted task");
        assert!(crate::scheduler::list_tasks(&dir, "automation-auto").unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scheduler_permission_is_enforced() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-schedulerdeny-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("denied-mod");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"denied-mod","name":"Denied","version":"1.0.0","entry":"index.js"}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            const result = phoenix.scheduler.after(0, "wake", {});
            if (!result.error || result.error.indexOf("scheduler") < 0) throw new Error("scheduler was not denied");
            if (phoenix.scheduler.on("wake", function() {})) throw new Error("scheduler subscription was not denied");
            phoenix.storage;
            "#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        assert!(crate::scheduler::list_tasks(&dir, "denied-mod").unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn plugin_ui_page_icons_round_trip_as_bundled_names() {
        let dir = std::env::temp_dir().join(format!(
            "ashwing-page-icons-{}-{}",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        let plugin_dir = dir.join("plugins").join("icon-test");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"icon-test","name":"Icons","version":"1.0.0","entry":"index.js","permissions":["ui"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            for (const key of ["ashwing","plugins","themes","updater","changelog","cloud","backup"]) {
                const svg = phoenix.ui.iconSvg(key);
                if (!svg || !svg.includes('fill="currentColor"')) throw new Error(key);
                phoenix.ui.addPage({key, title: key, icon: svg});
            }
            phoenix.ui.addPage({key: "tools", title: "Tools", icon: "plugins"});
            phoenix.ui.updateRow("tools", {icon: "themes"});
            if (phoenix.ui.updateRow("tools", {icon: "file.svg", label: "Wrong"})) throw new Error("path");
            phoenix.ui.addPage({key: "removed", title: "Removed", icon: "backup"});
            phoenix.ui.updateRow("removed", {icon: null});
            phoenix.ui.addPage({key: "unknown", title: "Title", icon: "<svg/>"});
            phoenix.ui.addPage({key: "plain", title: "Plain"});
            "#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        let raw = fs::read_to_string(plugin_dir.join("ui.json")).unwrap();
        assert!(!raw.contains("<svg"));
        let rows: Vec<serde_json::Value> = serde_json::from_str(&raw).unwrap();
        assert_eq!(rows.len(), 11);
        for row in &rows[..7] {
            assert_eq!(row["icon"], row["key"]);
            assert!(crate::ui_icons::svg(row["icon"].as_str().unwrap()).is_some());
        }
        assert_eq!(rows[7]["label"], "Tools");
        assert_eq!(rows[7]["icon"], "themes");
        assert!(rows[8..].iter().all(|row| row.get("icon").is_none()));
        drop(host);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn plugin_ui_rows_persist_to_ui_json() {
        let dir =
            std::env::temp_dir().join(format!("phoenix-patcher-ui-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("ui-mod");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"ui-mod","name":"Ui","version":"1.0.0","entry":"index.js","permissions":["ui"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.ui.addRow({ key: "sw", label: "Switch row", type: "switch", checked: true });
            phoenix.ui.addRow({ key: "btn", label: "Button row", type: "button" });
            phoenix.ui.updateRow("btn", { description: "updated" });
            phoenix.ui.addRow({ key: "name", label: "Name", type: "input", inputType: "text", value: "abc" });
            phoenix.ui.addRow({
                key: "mode",
                label: "Mode",
                type: "select",
                options: [{ value: "all", label: "All" }, { value: "messages" }],
                value: "messages"
            });
            phoenix.ui.addRow({ key: "gone", label: "Temp", type: "text" });
            phoenix.ui.removeRow("gone");
            "#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);

        let raw = fs::read_to_string(plugin_dir.join("ui.json")).unwrap();
        let rows: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let rows = rows.as_array().unwrap();
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0]["key"], "sw");
        assert_eq!(rows[0]["checked"], true);
        assert_eq!(rows[1]["key"], "btn");
        assert_eq!(rows[1]["description"], "updated");
        let mode = rows.iter().find(|row| row["key"] == "mode").unwrap();
        let name = rows.iter().find(|row| row["key"] == "name").unwrap();
        assert_eq!(mode["value"], "messages");
        assert_eq!(mode["options"][1]["label"], "messages");
        assert_eq!(name["type"], "input");
        assert_eq!(name["inputType"], "text");
        assert_eq!(name["value"], "abc");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn plugin_ui_writes_require_ui_permission() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-ui-denied-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("ui-denied");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"ui-denied","name":"Ui Denied","version":"1.0.0","entry":"index.js","permissions":[]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            if (phoenix.ui.addRow({ key: "denied", label: "Denied" })) throw new Error("ui row write without permission succeeded");
            if (phoenix.ui.iconSvg("ashwing") !== null) throw new Error("icon without UI permission");
            if (phoenix.ui.addPage({ key: "denied-page", title: "Denied", icon: "plugins" })) throw new Error("ui page write without permission succeeded");
            let denied = false;
            try {
                phoenix.settings.define({ enabled: { type: "switch", title: "Enabled" } });
            } catch (err) {
                denied = String(err && err.message || err).indexOf("permission denied") >= 0;
            }
            if (!denied) throw new Error("settings define without permission succeeded");
            "#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1, "logs={}", host.recent_logs().join("
"));
        assert!(!plugin_dir.join("ui.json").exists());
        assert!(!dir.join("plugin-settings").join("ui-denied.json").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dynamic_settings_function_visibility_tracks_values() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-visible-fn-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("visible-fn");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"visible-fn","name":"Visible Fn","version":"1.0.0","entry":"index.js","permissions":["ui"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.settings.define({
                enabled: { type: "switch", title: "Enabled", default: false },
                details: { type: "text", title: "Details", visibleIf: (values) => values.enabled === true }
            });
            "#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1, "logs={}", host.recent_logs().join("
"));
        let row_hidden = || {
            let rows: serde_json::Value = serde_json::from_str(
                &fs::read_to_string(plugin_dir.join("ui.json")).unwrap(),
            )
            .unwrap();
            rows.as_array()
                .unwrap()
                .iter()
                .find(|row| row["key"] == "settings:details")
                .and_then(|row| row.get("hidden"))
                .and_then(|value| value.as_bool())
        };
        assert_eq!(row_hidden(), Some(true));
        host.dispatch(
            "ui:visible-fn:settings:enabled",
            serde_json::json!({ "type": "switch", "checked": true }),
        );
        assert_eq!(row_hidden(), Some(false));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn plugin_ui_rows_are_bounded() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-ui-bounds-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("ui-bounds");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"ui-bounds","name":"Ui Bounds","version":"1.0.0","entry":"index.js","permissions":["ui"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.ui.addRow({ key: "x".repeat(200), label: "Too long" });
            for (let i = 0; i < 300; i++) phoenix.ui.addRow({ key: "row" + i, label: "Row" });
            "#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        let raw = fs::read_to_string(plugin_dir.join("ui.json")).unwrap();
        let rows: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(rows.as_array().unwrap().len(), 256);
        assert!(!rows.as_array().unwrap().iter().any(|row| row["key"].as_str().is_some_and(|key| key.len() > 128)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_default_disabled_plugins_stay_off_until_enabled() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-default-disabled-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("opt-in-mod");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"opt-in-mod","name":"Opt In","version":"1.0.0","entry":"index.js","enabled":false}"#,
        )
        .unwrap();
        fs::write(plugin_dir.join("index.js"), "phoenix.log('loaded');").unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 0);
        drop(host);

        fs::write(
            dir.join("config.json"),
            r#"{"enabled_plugins":["opt-in-mod"]}"#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn plugins_requiring_a_newer_loader_are_not_loaded() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-min-version-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("future-mod");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"future-mod","name":"Future","version":"1.0.0","entry":"index.js","minPhoenix":"999.0.0"}"#,
        )
        .unwrap();
        fs::write(plugin_dir.join("index.js"), "phoenix.log('must not run');").unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 0);
        let status = host.plugins_summary().into_iter().find(|item| item.id == "future-mod").unwrap();
        assert!(status.error.unwrap_or_default().contains("requires Ashwing"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn discord_request_hooks_are_filtered_mutating_and_permission_gated() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-discord-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let plugin_dir = dir.join("plugins").join("request-hook");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"request-hook","name":"Request Hook","version":"1.0.0","entry":"index.js","permissions":["discord"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.discord.onRequest({ method: "POST", pathPrefix: "/channels/", pathSuffix: "/messages" }, (req) => {
                if (req.bodyBase64 === "AAEC") return { bodyBase64: "AwQE" };
                if (req.bodyBase64 === "AAIF") return { body: { replacement: true } };
                if (req.body.indexOf("rewrite-route") >= 0) {
                    return { method: "put", path: "/channels/2/messages", query: "x=1", headers: { "x-test": "yes" } };
                }
                if (req.body.indexOf("cancel") >= 0) return false;
                if (req.body.indexOf("synthetic") >= 0) {
                    return { response: { status: 200, body: { ok: true }, headers: { "x-test": "yes" } } };
                }
                const body = req.json();
                body.content += "!";
                return { body };
            });
            "#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert!(host.subscriptions.read().unwrap().iter().any(|topic| topic.starts_with("discord-request-filter:")));
        let payload = serde_json::json!({
            "method": "POST",
            "path": "/channels/1/messages",
            "body": "{\"content\":\"hello\"}"
        });
        let modified = host.dispatch("discord-request:post:/channels/1/messages", payload.clone());
        let HookAction::Modify { payload: modified_payload } = modified else {
            panic!("request hook did not modify");
        };
        assert_eq!(modified_payload["method"], "POST");
        assert_eq!(modified_payload["path"], "/channels/1/messages");
        assert_eq!(modified_payload["body"], "{\"content\":\"hello!\"}");
        assert_eq!(
            host.dispatch("discord-request:get:/channels/1/messages", payload.clone()),
            HookAction::Pass
        );

        let binary = host.dispatch(
            "discord-request:post:/channels/1/messages",
            serde_json::json!({"method":"POST","path":"/channels/1/messages","body":"�","bodyBase64":"AAEC"}),
        );
        let HookAction::Modify { payload: binary_payload } = binary else {
            panic!("binary request hook did not modify");
        };
        assert_eq!(binary_payload["bodyBase64"], "AwQE");
        let text_replacement = host.dispatch(
            "discord-request:post:/channels/1/messages",
            serde_json::json!({"method":"POST","path":"/channels/1/messages","body":"�","bodyBase64":"AAIF"}),
        );
        let HookAction::Modify { payload: text_payload } = text_replacement else {
            panic!("binary text replacement hook did not modify");
        };
        assert!(text_payload.get("bodyBase64").is_none());
        assert_eq!(text_payload["body"], "{\"replacement\":true}");
        let routed = host.dispatch(
            "discord-request:post:/channels/1/messages",
            serde_json::json!({"method":"POST","path":"/channels/1/messages","body":"{\"content\":\"rewrite-route\"}"}),
        );
        let HookAction::Modify { payload: routed_payload } = routed else {
            panic!("route request hook did not modify");
        };
        assert_eq!(routed_payload["method"], "PUT");
        assert_eq!(routed_payload["path"], "/channels/2/messages");
        assert_eq!(routed_payload["query"], "x=1");
        assert_eq!(routed_payload["headers"]["x-test"], "yes");
        let dropped = host.dispatch(
            "discord-request:post:/channels/1/messages",
            serde_json::json!({"method":"POST","path":"/channels/1/messages","body":"{\"content\":\"cancel\"}"}),
        );
        assert_eq!(dropped, HookAction::Drop);
        let synthetic = host.dispatch(
            "discord-request:post:/channels/1/messages",
            serde_json::json!({"method":"POST","path":"/channels/1/messages","body":"{\"content\":\"synthetic\"}"}),
        );
        let HookAction::Modify { payload: synthetic_payload } = synthetic else {
            panic!("synthetic response did not modify");
        };
        assert_eq!(synthetic_payload["method"], "POST");
        assert_eq!(synthetic_payload["response"]["status"], 200);
        assert_eq!(synthetic_payload["response"]["body"], "{\"ok\":true}");
        assert_eq!(synthetic_payload["response"]["headers"]["x-test"], "yes");

        let isolated = dir.join("isolated");
        let denied_dir = isolated.join("plugins").join("request-denied");
        fs::create_dir_all(&denied_dir).unwrap();
        fs::write(
            denied_dir.join("plugin.json"),
            r#"{"id":"request-denied","name":"Request Denied","version":"1.0.0","entry":"index.js","permissions":[]}"#,
        )
        .unwrap();
        fs::write(
            denied_dir.join("index.js"),
            r#"phoenix.discord.onRequest({}, () => false); phoenix.on("discord-request:*", () => ({ action: "drop" }));"#,
        )
        .unwrap();
        let mut denied_host = PluginHost::new(isolated);
        denied_host.reload_all();
        assert!(!denied_host.subscriptions.read().unwrap().iter().any(|topic| topic.starts_with("discord-request-filter:")));
        assert_eq!(
            denied_host.dispatch("discord-request:post:/channels/1/messages", payload),
            HookAction::Pass
        );
        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn discord_response_hooks_are_filtered_and_permission_gated() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-response-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let plugin_dir = dir.join("plugins").join("response-hook");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"response-hook","name":"Response Hook","version":"1.0.0","entry":"index.js","permissions":["discord","storage"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.discord.onResponse({ method: "GET", pathPrefix: "/channels/" }, (res) => {
                phoenix.storage.set("status", res.status);
                phoenix.storage.set("ok", res.json() && res.json().ok === true);
            });
            "#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert!(host.subscriptions.read().unwrap().iter().any(|topic| topic.starts_with("discord-response-filter:")));
        let payload = serde_json::json!({
            "method": "GET",
            "path": "/channels/1/messages",
            "target": "/api/v9/channels/1/messages",
            "status": 200,
            "statusText": "OK",
            "headers": {"content-type":"application/json"},
            "body": "{\"ok\":true}"
        });
        assert_eq!(
            host.dispatch("discord-response:get:/channels/1/messages", payload.clone()),
            HookAction::Pass
        );
        assert_eq!(
            host.dispatch("discord-response:post:/channels/1/messages", payload),
            HookAction::Pass
        );
        let stored: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("storage").join("response-hook.json")).unwrap()
        ).unwrap();
        assert_eq!(stored["status"], 200);
        assert_eq!(stored["ok"], true);

        let isolated = dir.join("isolated");
        let denied_dir = isolated.join("plugins").join("response-denied");
        fs::create_dir_all(&denied_dir).unwrap();
        fs::write(
            denied_dir.join("plugin.json"),
            r#"{"id":"response-denied","name":"Response Denied","version":"1.0.0","entry":"index.js","permissions":[]}"#,
        )
        .unwrap();
        fs::write(
            denied_dir.join("index.js"),
            r#"phoenix.discord.onResponse({}, () => {}); phoenix.on("discord-response:*", () => ({ action: "drop" }));"#,
        )
        .unwrap();
        let mut denied_host = PluginHost::new(isolated);
        denied_host.reload_all();
        assert!(!denied_host.subscriptions.read().unwrap().iter().any(|topic| topic.starts_with("discord-response-filter:")));
        assert_eq!(
            denied_host.dispatch("discord-response:get:/channels/1/messages", serde_json::json!({})),
            HookAction::Pass
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn discord_response_interception_returns_merged_modifications() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-response-edit-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let plugin_dir = dir.join("plugins").join("response-edit");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"response-edit","name":"Response Edit","version":"1.0.0","entry":"index.js","permissions":["discord"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.discord.interceptResponse({ method: "GET", pathPrefix: "/channels/" }, (res) => {
                if (res.status === 204) return false;
                if (res.status === 201) return { body: { textOnly: true } };
                const body = res.json() || {};
                body.injected = true;
                return {
                    status: 209,
                    statusText: "Changed",
                    body,
                    bodyBase64: "AAEC",
                    headers: { "x-phoenix-test": "yes", "set-cookie": null }
                };
            });
            "#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert!(host.subscriptions.read().unwrap().iter().any(|topic| topic.starts_with("discord-response-edit-filter:")));
        let action = host.dispatch(
            "discord-response-edit:get:/channels/1/messages",
            serde_json::json!({
                "method": "GET",
                "path": "/channels/1/messages",
                "status": 200,
                "statusText": "OK",
                "headers": {"content-type":"application/json"},
                "body": "{\"ok\":true}"
            }),
        );
        let HookAction::Modify { payload } = action else {
            panic!("response interception did not modify: {action:?}");
        };
        assert_eq!(payload["method"], "GET");
        assert_eq!(payload["path"], "/channels/1/messages");
        assert_eq!(payload["status"], 209);
        assert_eq!(payload["statusText"], "Changed");
        assert_eq!(payload["bodyBase64"], "AAEC");
        assert_eq!(payload["headers"]["x-phoenix-test"], "yes");
        assert!(payload["headers"]["set-cookie"].is_null());
        let body: serde_json::Value = serde_json::from_str(payload["body"].as_str().unwrap()).unwrap();
        assert_eq!(body["ok"], true);
        assert_eq!(body["injected"], true);
        let binary_text = host.dispatch(
            "discord-response-edit:get:/channels/1/messages",
            serde_json::json!({"method":"GET","path":"/channels/1/messages","status":200,"body":"{}","bodyBase64":"AAEC"}),
        );
        let HookAction::Modify { payload: binary_text_payload } = binary_text else {
            panic!("binary response hook did not modify");
        };
        assert_eq!(binary_text_payload["bodyBase64"], "AAEC");
        let text_only = host.dispatch(
            "discord-response-edit:get:/channels/1/messages",
            serde_json::json!({"method":"GET","path":"/channels/1/messages","status":201,"body":"{}","bodyBase64":"AAEC"}),
        );
        let HookAction::Modify { payload: text_only_payload } = text_only else {
            panic!("text response hook did not modify");
        };
        assert!(text_only_payload.get("bodyBase64").is_none());
        assert_eq!(text_only_payload["body"], "{\"textOnly\":true}");
        assert_eq!(
            host.dispatch("discord-response-edit:post:/channels/1/messages", serde_json::json!({})),
            HookAction::Pass
        );
        assert_eq!(
            host.dispatch(
                "discord-response-edit:get:/channels/1/messages",
                serde_json::json!({"method":"GET","path":"/channels/1/messages","status":204,"body":""})
            ),
            HookAction::Drop
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn async_discord_response_hooks_complete_without_blocking_the_runtime() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-async-response-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let plugin_dir = dir.join("plugins").join("async-response");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"async-response","name":"Async Response","version":"1.0.0","entry":"index.js","permissions":["discord"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.discord.interceptResponse({ method: "GET", pathPrefix: "/channels/" }, (res) => {
                if (res.bodyBase64 !== "AAEC") throw new Error("binary body not exposed");
                return phoenix.sleep(20).then(() => ({ body: { async: true } }));
            });
            "#,
        )
        .unwrap();
        let handle = RuntimeHandle::spawn(dir.clone(), None).unwrap();
        let dispatch_handle = handle.clone();
        let worker = std::thread::spawn(move || {
            dispatch_handle.dispatch(
                "discord-response-edit:get:/channels/1/messages".to_string(),
                serde_json::json!({
                    "method":"GET",
                    "path":"/channels/1/messages",
                    "status":200,
                    "body":"{}",
                    "bodyBase64":"AAEC"
                }),
            )
        });
        std::thread::sleep(std::time::Duration::from_millis(5));
        let status = handle.status().expect("runtime should answer while the response hook is pending");
        assert_eq!(status.loaded_plugins, 1);
        let action = worker.join().unwrap().unwrap();
        let HookAction::Modify { payload } = action else {
            panic!("async response hook did not modify: {action:?}");
        };
        assert_eq!(payload["body"], "{\"async\":true}");
        assert!(payload.get("bodyBase64").is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fetch_returns_a_working_promise_for_await() {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut socket, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf);
                let body = "{\"x\":7}";
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(), body
                );
                let _ = socket.write_all(response.as_bytes());
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-fetch-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let plugin_dir = dir.join("plugins").join("fetch-test");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"fetch-test","name":"Fetch Test","version":"1.0.0","entry":"index.js","permissions":["http","storage"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            format!(
                r#"
                (async function() {{
                    const res = await phoenix.fetch("http://{}/data");
                    phoenix.storage.set("result", {{ status: res.status, ok: res.ok, body: res.text(), x: res.json().x }});
                }})();
                "#,
                addr
            ),
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        let storage: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("storage").join("fetch-test.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            storage.get("result").cloned(),
            Some(serde_json::json!({"status":200,"ok":true,"body":"{\"x\":7}","x":7}))
        );
        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn messages_on_submit_adapts_raw_send_events() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-on-submit-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let plugin_dir = dir.join("plugins").join("submit-watch");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"submit-watch","name":"Submit Watch","version":"1.0.0","entry":"index.js","permissions":["messages","storage"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.messages.onSubmit((event) => {
                phoenix.storage.set("seen", event.kind + ":" + event.content);
                if (event.content.includes("secret")) return { action: "drop" };
            });
            "#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        assert_eq!(
            host.dispatch(
                "messages:send",
                serde_json::json!({"kind":75,"kindByte":75,"candidates":["hello"],"op":"0x1"}),
            ),
            HookAction::Pass
        );
        assert_eq!(
            host.dispatch(
                "messages:send",
                serde_json::json!({"kind":76,"kindByte":76,"candidates":["secret"],"op":"0x1"}),
            ),
            HookAction::Drop
        );
        let raw = fs::read_to_string(dir.join("storage").join("submit-watch.json")).unwrap();
        let storage: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(storage["seen"], "76:secret");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn commands_on_invoke_adapts_raw_events_and_is_permission_gated() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-on-invoke-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        for (id, permissions) in [
            ("command-watch", r#""commands","storage""#),
            ("command-denied", r#""storage""#),
        ] {
            let plugin_dir = dir.join("plugins").join(id);
            fs::create_dir_all(&plugin_dir).unwrap();
            fs::write(
                plugin_dir.join("plugin.json"),
                format!(r#"{{"id":"{id}","name":"{id}","version":"1.0.0","entry":"index.js","permissions":[{}]}}"#, permissions),
            )
            .unwrap();
            fs::write(
                plugin_dir.join("index.js"),
                r#"
                phoenix.commands.onInvoke((event) => {
                    phoenix.storage.set("seen", event.command);
                    if (event.command.includes("blocked")) return { action: "drop" };
                });
                "#,
            )
            .unwrap();
        }
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 2);
        assert_eq!(
            host.dispatch(
                "commands:invoke",
                serde_json::json!({"kind":45,"kindByte":45,"candidates":["/shrug"],"op":"0x1"}),
            ),
            HookAction::Pass
        );
        assert_eq!(
            host.dispatch(
                "commands:invoke",
                serde_json::json!({"kind":45,"kindByte":45,"candidates":["/blocked"],"op":"0x1"}),
            ),
            HookAction::Drop
        );
        let allowed: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("storage").join("command-watch.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(allowed["seen"], "/blocked");
        let denied = fs::read_to_string(dir.join("storage").join("command-denied.json")).unwrap_or_else(|_| "{}".into());
        assert!(!denied.contains("/blocked"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gateway_send_on_send_adapts_raw_frames_and_is_permission_gated() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-gatewaysend-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        for (id, permissions) in [
            ("frame-watch", r#""gateway-send","storage""#),
            ("frame-denied", r#""storage""#),
        ] {
            let plugin_dir = dir.join("plugins").join(id);
            fs::create_dir_all(&plugin_dir).unwrap();
            fs::write(
                plugin_dir.join("plugin.json"),
                format!(r#"{{"id":"{id}","name":"{id}","version":"1.0.0","entry":"index.js","permissions":[{}]}}"#, permissions),
            )
            .unwrap();
            fs::write(
                plugin_dir.join("index.js"),
                r#"
                phoenix.gatewaySend.onSend((event) => {
                    phoenix.storage.set("seen", event.frame);
                    if (event.frame.includes("blocked")) return { action: "drop" };
                });
                "#,
            )
            .unwrap();
        }
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 2);
        assert_eq!(
            host.dispatch(
                "gateway-send:frame",
                serde_json::json!({"frame":"normal","ctx":1}),
            ),
            HookAction::Pass
        );
        assert_eq!(
            host.dispatch(
                "gateway-send:frame",
                serde_json::json!({"frame":"blocked","ctx":1}),
            ),
            HookAction::Drop
        );
        let allowed: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("storage").join("frame-watch.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(allowed["seen"], "blocked");
        let denied = fs::read_to_string(dir.join("storage").join("frame-denied.json")).unwrap_or_else(|_| "{}".into());
        assert!(!denied.contains("blocked"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn messages_on_send_uses_only_the_message_send_filter_with_messages_permission() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-on-send-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let plugin_dir = dir.join("plugins").join("send-transform");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"send-transform","name":"Send Transform","version":"1.0.0","entry":"index.js","permissions":["messages"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.messages.onSend((text, ctx) => {
                if (!ctx.channelId) return false;
                if (text === "cancel") return false;
                if (text === "whoami") return ctx.currentUserId || "unknown";
                return text.toUpperCase();
            });
            phoenix.messages.onEdit((text, ctx) => {
                if (!ctx.messageId) return false;
                if (text === "cancel-edit") return false;
                return text + " (edited)";
            });
            phoenix.messages.onStickerPick((id, ctx) => {
                if (!ctx.channelId) return false;
                return id === "555";
            });
            "#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        let payload = serde_json::json!({
            "method":"POST",
            "path":"/channels/123/messages",
            "body":"{\"content\":\"hello\"}"
        });
        assert_eq!(
            host.dispatch("discord-request:post:/channels/123/messages", payload.clone()),
            HookAction::Modify { payload: serde_json::json!({"body":"{\"content\":\"HELLO\"}"}) }
        );
        assert_eq!(
            host.dispatch(
                "discord-request:post:/channels/123/messages",
                serde_json::json!({"method":"POST","path":"/channels/123/messages","body":"{\"content\":\"cancel\"}"}),
            ),
            HookAction::Drop
        );
        assert_eq!(
            host.dispatch(
                "discord-request:post:/channels/123/messages",
                serde_json::json!({"method":"POST","path":"/channels/123/messages","body": serde_json::json!({"content":"","sticker_ids":["555"]}).to_string()}),
            ),
            HookAction::Drop
        );
        assert_eq!(
            host.dispatch(
                "discord-request:post:/channels/123/messages",
                serde_json::json!({"method":"POST","path":"/channels/123/messages","body": serde_json::json!({"content":"","sticker_ids":["556"]}).to_string()}),
            ),
            HookAction::Pass
        );
        host.dispatch(
            "gateway:ready",
            serde_json::json!({"user":{"id":"42","username":"tester"}}),
        );
        assert_eq!(
            host.dispatch(
                "discord-request:post:/channels/123/messages",
                serde_json::json!({"method":"POST","path":"/channels/123/messages","body": serde_json::json!({"content":"whoami"}).to_string()}),
            ),
            HookAction::Modify { payload: serde_json::json!({"body": serde_json::json!({"content":"42"}).to_string()}) }
        );
        assert_eq!(
            host.dispatch(
                "discord-request:patch:/channels/123/messages/456",
                serde_json::json!({
                    "method":"PATCH",
                    "path":"/channels/123/messages/456",
                    "body": serde_json::json!({"content":"hello"}).to_string()
                }),
            ),
            HookAction::Modify {
                payload: serde_json::json!({
                    "body": serde_json::json!({"content":"hello (edited)"}).to_string()
                })
            }
        );
        assert_eq!(
            host.dispatch(
                "discord-request:patch:/channels/123/messages/456",
                serde_json::json!({
                    "method":"PATCH",
                    "path":"/channels/123/messages/456",
                    "body": serde_json::json!({"content":"cancel-edit"}).to_string()
                }),
            ),
            HookAction::Drop
        );
        assert_eq!(
            host.dispatch("discord-request:patch:/users/@me", serde_json::json!({"method":"PATCH","path":"/users/@me","body":"{}"})),
            HookAction::Pass
        );
        assert_eq!(
            host.dispatch("discord-request:get:/users/@me", payload),
            HookAction::Pass
        );
        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn slash_commands_execute_through_message_send_hook() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-command-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let plugin_dir = dir.join("plugins").join("commands-test");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"commands-test","name":"Commands Test","version":"1.0.0","entry":"index.js","permissions":["messages","storage"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            const remove = phoenix.commands.register({
                name: "echo",
                description: "Echo text",
                options: [{ name: "text", type: "text", required: true }],
                execute(args, ctx) {
                    phoenix.storage.set("seen", { args, text: ctx.options.text, channelId: ctx.channelId });
                    return { content: "echo:" + ctx.options.text };
                }
            });
            phoenix.commands.register({
                name: "calc",
                options: [{ name: "n", type: "integer", required: true, minValue: 1, maxValue: 10 }],
                execute(args, ctx) { return String(ctx.options.n * 2); }
            });
            if (phoenix.commands.list().filter((command) => command.plugin === phoenix.pluginId).length !== 2) throw new Error("commands missing");
            remove();
            phoenix.commands.register({
                name: "echo2",
                execute(args) { return args ? "2:" + args : false; }
            });
            "#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        let calc = host
            .commands()
            .into_iter()
            .find(|command| command.name == "calc")
            .expect("calc registration");
        assert_eq!(calc.options.as_ref().and_then(|options| options.get(0)).and_then(|option| option.get("maxValue")), Some(&serde_json::json!(10)));
        let send = |content: &str| serde_json::json!({
            "method":"POST",
            "path":"/channels/123/messages",
            "body": serde_json::json!({"content":content}).to_string()
        });
        assert_eq!(
            host.dispatch("discord-request:post:/channels/123/messages", send("/calc 4")),
            HookAction::Modify { payload: serde_json::json!({"body":"{\"content\":\"8\"}"}) }
        );
        assert_eq!(
            host.dispatch("discord-request:post:/channels/123/messages", send("/echo2 hello there")),
            HookAction::Modify { payload: serde_json::json!({"body":"{\"content\":\"2:hello there\"}"}) }
        );
        assert_eq!(
            host.dispatch("discord-request:post:/channels/123/messages", send("/echo2")),
            HookAction::Drop
        );
        assert_eq!(
            host.dispatch("discord-request:post:/channels/123/messages", send("/nativecmd x")),
            HookAction::Pass
        );
        assert_eq!(
            host.dispatch("discord-request:post:/channels/123/messages", send("ordinary")),
            HookAction::Pass
        );
        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn slash_command_registration_requires_messages_permission() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-command-denied-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let plugin_dir = dir.join("plugins").join("commands-denied");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"commands-denied","name":"Commands Denied","version":"1.0.0","entry":"index.js","permissions":["storage"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            try {
                phoenix.commands.register({ name: "denied", execute() { return "no"; } });
            } catch (err) {
                phoenix.storage.set("denied", String(err));
            }
            "#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        let storage: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("storage").join("commands-denied.json")).unwrap(),
        )
        .unwrap();
        assert!(storage["denied"].as_str().unwrap_or_default().contains("permission denied"));
        assert!(host.commands().iter().all(|command| command.name != "denied"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sleep_resolves_without_blocking_the_runtime_thread() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-sleep-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let plugin_dir = dir.join("plugins").join("sleep-test");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"sleep-test","name":"Sleep Test","version":"1.0.0","entry":"index.js","permissions":["storage"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            (async function() {
                await phoenix.sleep(20);
                phoenix.storage.set("awake", true);
            })();
            "#,
        )
        .unwrap();
        let handle = RuntimeHandle::spawn(dir.clone(), None).unwrap();
        let storage_path = dir.join("storage").join("sleep-test.json");
        let mut awake = false;
        for _ in 0..100 {
            if let Ok(raw) = fs::read_to_string(&storage_path)
                && serde_json::from_str::<serde_json::Value>(&raw)
                    .ok()
                    .and_then(|v| v.get("awake").and_then(|v| v.as_bool()))
                    .unwrap_or(false)
            {
                awake = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        drop(handle);
        assert!(awake, "sleep promise did not resolve");
        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn wasm_v2_hooks_can_modify_and_drop_payloads() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-wasm-v2-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let plugin_dir = dir.join("plugins").join("wasm-v2");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"wasm-v2","name":"Wasm V2","version":"1.0.0","entry":"plugin.wat","permissions":["gateway"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("plugin.wat"),
            r#"(module
  (import "env" "phoenix_subscribe" (func $sub (param i32 i32)))
  (memory (export "memory") 40)
  (global $heap (mut i32) (i32.const 2048))
  (func (export "phoenix_alloc") (param $size i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (local.get $ptr) (i32.add (local.get $size) (i32.const 8))))
    (local.get $ptr))
  (data (i32.const 16) "gateway:message_create")
  (data (i32.const 128) "{\"action\":\"modify\",\"payload\":{\"wasm\":true}}")
  (data (i32.const 256) "{\"action\":\"drop\"}")
  (func (export "phoenix_init")
    (call $sub (i32.const 16) (i32.const 22)))
  (func $copy (param $src i32) (param $dst i32) (param $len i32)
    (local $i i32)
    (block $done
      (loop $loop
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (i32.store8
          (i32.add (local.get $dst) (local.get $i))
          (i32.load8_u (i32.add (local.get $src) (local.get $i))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $loop))))
  (func $has_d (param $ptr i32) (param $len i32) (result i32)
    (local $i i32)
    (block $done
      (loop $loop
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (if (i32.eq (i32.load8_u (i32.add (local.get $ptr) (local.get $i))) (i32.const 100))
          (then (return (i32.const 1))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $loop)))
    (i32.const 0))
  (func (export "phoenix_on_event2") (param $tp i32) (param $tl i32) (param $pp i32) (param $pl i32) (param $buf i32) (param $cap i32) (result i32)
    (if (call $has_d (local.get $pp) (local.get $pl))
      (then
        (call $copy (i32.const 256) (local.get $buf) (i32.const 17))
        (return (i32.const 17))))
    (call $copy (i32.const 128) (local.get $buf) (i32.const 43))
    (i32.const 43))
)"#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        assert_eq!(
            host.dispatch("gateway:message_create", serde_json::json!({"text":"hi"})),
            HookAction::Modify { payload: serde_json::json!({"wasm":true}) }
        );
        assert_eq!(
            host.dispatch("gateway:message_create", serde_json::json!({"dropMe":true})),
            HookAction::Drop
        );
        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn async_discord_request_hooks_complete_without_blocking_the_runtime() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-async-rest-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let plugin_dir = dir.join("plugins").join("async-rest");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"async-rest","name":"Async REST","version":"1.0.0","entry":"index.js","permissions":["discord"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.discord.onRequest({ method: "POST", pathSuffix: "/messages" }, (req) => {
                return phoenix.sleep(30).then(() => {
                    const body = req.json();
                    if (body && body.content === "pass") return;
                    return { body: { content: "async rewrite" } };
                });
            });
            "#,
        )
        .unwrap();
        let sync_plugin_dir = dir.join("plugins").join("sync-rest");
        fs::create_dir_all(&sync_plugin_dir).unwrap();
        fs::write(
            sync_plugin_dir.join("plugin.json"),
            r#"{"id":"sync-rest","name":"Sync REST","version":"1.0.0","entry":"index.js","permissions":["discord"]}"#,
        )
        .unwrap();
        fs::write(
            sync_plugin_dir.join("index.js"),
            r#"
            phoenix.discord.onRequest({ method: "POST", pathSuffix: "/messages" }, () => {
                return { body: { content: "sync rewrite" } };
            });
            "#,
        )
        .unwrap();
        let handle = RuntimeHandle::spawn(dir.clone(), None).unwrap();
        let dispatch_handle = handle.clone();
        let worker = std::thread::spawn(move || {
            dispatch_handle.dispatch(
                "discord-request:post:/channels/123/messages".to_string(),
                serde_json::json!({"method":"POST","path":"/channels/123/messages","body":"{\"content\":\"sync\"}"}),
            )
        });
        std::thread::sleep(std::time::Duration::from_millis(5));
        let status = handle.status().expect("runtime should answer while the REST hook is pending");
        assert_eq!(status.loaded_plugins, 2);
        let action = worker.join().unwrap().unwrap();
        let HookAction::Modify { payload: action_payload } = action else {
            panic!("async request hook did not modify");
        };
        assert_eq!(action_payload["method"], "POST");
        assert_eq!(action_payload["path"], "/channels/123/messages");
        assert_eq!(action_payload["body"], "{\"content\":\"async rewrite\"}");
        let pass_action = handle
            .dispatch(
                "discord-request:post:/channels/123/messages".to_string(),
                serde_json::json!({"method":"POST","path":"/channels/123/messages","body": serde_json::json!({"content":"pass"}).to_string()}),
            )
            .unwrap();
        let HookAction::Modify { payload: pass_payload } = pass_action else {
            panic!("sync request hook did not modify");
        };
        assert_eq!(pass_payload["method"], "POST");
        assert_eq!(pass_payload["path"], "/channels/123/messages");
        assert_eq!(pass_payload["body"], serde_json::json!({"content":"sync rewrite"}).to_string());
        drop(handle);
        let _ = fs::remove_dir_all(&dir);
    }



    fn copy_test_tree(src: &std::path::Path, dst: &std::path::Path) {
        fs::create_dir_all(dst).unwrap();
        for entry in fs::read_dir(src).unwrap().flatten() {
            let target = dst.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_test_tree(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), target).unwrap();
            }
        }
    }

    #[test]
    fn catalog_keyword_watch_can_write_notifications() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-catalog-keyword-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let catalog = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../catalog/plugins");
        copy_test_tree(&catalog.join("keyword-watch"), &dir.join("plugins").join("keyword-watch"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("config.json"),
            serde_json::json!({
                "schema_version":2,
                "plugin_settings":{"keyword-watch":{"keywords":"phoenix","notify":true,"notificationSeconds":0}}
            })
            .to_string(),
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        let action = host.dispatch(
            "gateway:message_create",
            serde_json::json!({"id":"1","channel_id":"2","content":"hello phoenix","author":{"username":"tester"}}),
        );
        assert!(matches!(action, HookAction::Pass), "{action:?}");
        let center = crate::notifications::load_center(&dir);
        assert!(center.notifications.iter().any(|n| n.title == "Keyword match: phoenix"));
        let storage: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("storage").join("keyword-watch.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(storage["hits"]["phoenix"], 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn catalog_message_plugins_cover_sends_and_edits() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-catalog-message-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let catalog = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../catalog/plugins");
        for id in ["link-cleaner", "send-guard"] {
            copy_test_tree(&catalog.join(id), &dir.join("plugins").join(id));
        }
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 2);
        for (method, path) in [
            ("POST", "/channels/123/messages"),
            ("PATCH", "/channels/123/messages/456"),
        ] {
            let body = serde_json::json!({"content":"look https://example.test/?utm_source=x&q=1   "}).to_string();
            let action = host.dispatch(
                &format!("discord-request:{}:{}", method.to_lowercase(), path),
                serde_json::json!({"method":method,"path":path,"body":body}),
            );
            let HookAction::Modify { payload } = action else {
                panic!("catalog message hooks did not modify {method}: {action:?}");
            };
            let body: serde_json::Value = serde_json::from_str(payload["body"].as_str().unwrap()).unwrap();
            assert_eq!(body["content"], "look https://example.test/?q=1");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn async_message_send_interceptors_can_rewrite_text() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-async-message-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let plugin_dir = dir.join("plugins").join("async-message");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"async-message","name":"Async Message","version":"1.0.0","entry":"index.js","permissions":["messages"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.messages.onSend((text) => {
                if (text.startsWith("/")) return;
                return phoenix.sleep(30).then(() => text + " async");
            });
            phoenix.commands.register({
                name: "wait",
                execute() { return phoenix.sleep(30).then(() => ({ content: "command async" })); }
            });
            phoenix.messages.onStickerPick((id) => phoenix.sleep(30).then(() => id === "9"));
            "#,
        )
        .unwrap();
        let handle = RuntimeHandle::spawn(dir.clone(), None).unwrap();
        let dispatch_handle = handle.clone();
        let worker = std::thread::spawn(move || {
            dispatch_handle.dispatch(
                "discord-request:post:/channels/123/messages".to_string(),
                serde_json::json!({
                    "method":"POST",
                    "path":"/channels/123/messages",
                    "body": serde_json::json!({"content":"hello"}).to_string()
                }),
            )
        });
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert!(handle.status().is_ok(), "runtime blocked by async message hook");
        let action = worker.join().unwrap().unwrap();
        let HookAction::Modify { payload } = action else {
            panic!("async message hook did not modify: {action:?}");
        };
        let body: serde_json::Value = serde_json::from_str(payload["body"].as_str().unwrap()).unwrap();
        assert_eq!(body["content"], "hello async");
        let command_action = handle
            .dispatch(
                "discord-request:post:/channels/123/messages".to_string(),
                serde_json::json!({
                    "method":"POST",
                    "path":"/channels/123/messages",
                    "body": serde_json::json!({"content":"/wait"}).to_string()
                }),
            )
            .unwrap();
        let HookAction::Modify { payload } = command_action else {
            panic!("async command did not modify: {command_action:?}");
        };
        let body: serde_json::Value = serde_json::from_str(payload["body"].as_str().unwrap()).unwrap();
        assert_eq!(body["content"], "command async");
        assert!(handle
            .commands()
            .unwrap()
            .iter()
            .any(|command| command.name == "wait" && command.plugin == "async-message"));
        let sticker_action = handle
            .dispatch(
                "discord-request:post:/channels/123/messages".to_string(),
                serde_json::json!({
                    "method":"POST",
                    "path":"/channels/123/messages",
                    "body": serde_json::json!({"sticker_ids":["9"]}).to_string()
                }),
            )
            .unwrap();
        assert_eq!(sticker_action, HookAction::Drop);
        drop(handle);
        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn async_gateway_send_hooks_can_mutate_payloads() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-async-send-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let plugin_dir = dir.join("plugins").join("async-send");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"async-send","name":"Async Send","version":"1.0.0","entry":"index.js","permissions":["gateway-send"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.gateway.onSend(4, (payload) => phoenix.sleep(30).then(() => {
                payload.self_mute = true;
            }));
            "#,
        )
        .unwrap();
        let handle = RuntimeHandle::spawn(dir.clone(), None).unwrap();
        let dispatch_handle = handle.clone();
        let worker = std::thread::spawn(move || {
            dispatch_handle.dispatch(
                "gateway-send:4".to_string(),
                serde_json::json!({"guild_id":"1","channel_id":"2","self_mute":false,"self_deaf":false}),
            )
        });
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert!(handle.status().is_ok(), "runtime blocked by async gateway-send hook");
        assert_eq!(
            worker.join().unwrap().unwrap(),
            HookAction::Modify { payload: serde_json::json!({"guild_id":"1","channel_id":"2","self_mute":true,"self_deaf":false}) }
        );
        drop(handle);
        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn async_incoming_gateway_hooks_can_mutate_payloads() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-async-incoming-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let plugin_dir = dir.join("plugins").join("async-incoming");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"async-incoming","name":"Async Incoming","version":"1.0.0","entry":"index.js","permissions":["gateway"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.hook(phoenix.gateway.messageCreate, {
                before(payload) {
                    return phoenix.sleep(30).then(() => {
                        payload.content += " async";
                    });
                }
            });
            "#,
        )
        .unwrap();
        let handle = RuntimeHandle::spawn(dir.clone(), None).unwrap();
        let dispatch_handle = handle.clone();
        let worker = std::thread::spawn(move || {
            dispatch_handle.dispatch(
                "gateway:message_create".to_string(),
                serde_json::json!({"id":"1","channel_id":"2","content":"hello"}),
            )
        });
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert!(handle.status().is_ok(), "runtime blocked by async incoming hook");
        assert_eq!(
            worker.join().unwrap().unwrap(),
            HookAction::Modify { payload: serde_json::json!({"id":"1","channel_id":"2","content":"hello async"}) }
        );
        drop(handle);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_gateway_dispatch_is_pumped_by_the_calling_hook_thread() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-sync-dispatch-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let plugin_dir = dir.join("plugins").join("sync-dispatch");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"sync-dispatch","name":"Sync Dispatch","version":"1.0.0","entry":"index.js","permissions":["gateway"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.on("gateway:message_create", (msg) => {
                if (!msg.test) return;
                if (phoenix.dispatch(phoenix.gateway.messageCreate, { id: "2", channel_id: "1", content: "inner" })) {
                    return { action: "modify", payload: Object.assign({}, msg, { dispatched: true }) };
                }
                return { action: "drop" };
            });
            "#,
        )
        .unwrap();
        let handle = RuntimeHandle::spawn(dir.clone(), None).unwrap();
        let (sync_tx, sync_rx) = mpsc::channel();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_pump = Arc::clone(&seen);
        let action = handle
            .dispatch_while(
                "gateway:message_create".to_string(),
                serde_json::json!({"test":true}),
                sync_tx,
                || {
                    while let Ok(request) = sync_rx.try_recv() {
                        match request {
                            SyncHookRequest::GatewayDispatch { event, payload, reply } => {
                                seen_pump.lock().unwrap().push((event, payload));
                                let _ = reply.send(true);
                            }
                        }
                    }
                },
            )
            .unwrap();
        assert_eq!(
            action,
            HookAction::Modify { payload: serde_json::json!({"test":true,"dispatched":true}) }
        );
        assert_eq!(
            seen.lock().unwrap().as_slice(),
            &[("MESSAGE_CREATE".to_string(), serde_json::json!({"id":"2","channel_id":"1","content":"inner"}))]
        );
        drop(handle);
        let _ = fs::remove_dir_all(&dir);
    }


    #[test]
    fn account_switch_handlers_fire_when_the_cached_user_changes() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-account-switch-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let plugin_dir = dir.join("plugins").join("account-watch");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"account-watch","name":"Account Watch","version":"1.0.0","entry":"index.js","permissions":["storage"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            phoenix.onAccountSwitch((userId) => {
                phoenix.storage.set("userId", userId);
            });
            "#,
        )
        .unwrap();
        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        host.dispatch(
            "gateway:ready",
            serde_json::json!({"user":{"id":"42","username":"first"}}),
        );
        host.dispatch(
            "gateway:current_user_update",
            serde_json::json!({"id":"43","username":"second"}),
        );
        let stored: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(dir.join("storage").join("account-watch.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(stored["userId"], "43");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn on_unload_runs_before_reload_and_storage_parity_works() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-unload-parity-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("unload-mod");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"unload-mod","name":"Unload","version":"1.0.0","entry":"index.js","permissions":["storage"]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            if (phoenix.host.os() === "unknown") throw new Error("host os missing");
            if (phoenix.host.arch() === "unknown") throw new Error("host arch missing");
            if (!/^\d+\./.test(phoenix.host.version())) throw new Error("host version missing");
            phoenix.storage.set("temp", 1);
            phoenix.storage.set("keep", 2);
            if (!phoenix.storage.delete("temp")) throw new Error("storage.delete failed");
            if (phoenix.storage.delete("temp")) throw new Error("storage.delete should be false twice");
            const keys = phoenix.storage.keys();
            if (keys.indexOf("keep") < 0 || keys.indexOf("temp") >= 0) throw new Error("storage.keys wrong");
            phoenix.onUnload(function() {
                phoenix.storage.set("cleaned", true);
            });
            phoenix.onUnload(function() {
                throw new Error("boom");
            });
            if (!phoenix.onUnload(function() {})) throw new Error("onUnload register failed");
            if (phoenix.onUnload("nope")) throw new Error("onUnload accepted non-function");
            "#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);
        let storage = dir.join("storage").join("unload-mod.json");
        let before: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&storage).unwrap()).unwrap();
        assert_eq!(before["keep"], 2);
        assert!(before.get("temp").is_none());
        assert!(before.get("cleaned").is_none());

        host.reload_all();
        let after: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&storage).unwrap()).unwrap();
        assert_eq!(after["cleaned"], true, "unload cleanup did not run on reload");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn settings_set_validates_and_persists() {
        let dir = std::env::temp_dir().join(format!(
            "phoenix-patcher-settingwrite-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let plugin_dir = dir.join("plugins").join("write-mod");
        fs::create_dir_all(&plugin_dir).unwrap();
        fs::write(
            plugin_dir.join("plugin.json"),
            r#"{"id":"write-mod","name":"Write","version":"1.0.0","entry":"index.js","settings":[
                {"key":"mode","type":"select","name":"Mode","default":"a","options":[{"value":"a","label":"A"},{"value":"b","label":"B"}]},
                {"key":"level","type":"integer","name":"Level","default":1,"min":0,"max":3}
            ]}"#,
        )
        .unwrap();
        fs::write(
            plugin_dir.join("index.js"),
            r#"
            const bad = phoenix.settings.set("mode", "not-an-option");
            if (!bad.error) throw new Error("invalid select accepted");
            const missing = phoenix.settings.set("undeclared", 1);
            if (!missing.error) throw new Error("undeclared key accepted");
            const range = phoenix.settings.set("level", 9);
            if (!range.error) throw new Error("out-of-range accepted");
            const ok = phoenix.settings.set("mode", "b");
            if (!ok.ok) throw new Error("valid select rejected: " + JSON.stringify(ok));
            const okLevel = phoenix.settings.set("level", 2);
            if (!okLevel.ok) throw new Error("valid integer rejected");
            if (phoenix.settings.get("mode") !== "b") throw new Error("cache not updated");
            "#,
        )
        .unwrap();

        let mut host = PluginHost::new(dir.clone());
        host.reload_all();
        assert_eq!(host.status().loaded_plugins, 1);

        let cfg = crate::config::load_config(&dir).unwrap();
        let stored = cfg.settings_for("write-mod");
        assert_eq!(stored["mode"], "b");
        assert_eq!(stored["level"], 2);

        let _ = fs::remove_dir_all(&dir);
    }


}

/// Loader-provided callback that injects a synthesized host event (e.g. a
/// gateway message the server never sent — "phantom" events). Registered by
/// the mod loader once its seam hooks are live.
static EVENT_INJECTOR: std::sync::OnceLock<
    std::sync::Arc<dyn Fn(&str, &str) -> bool + Send + Sync>,
> = std::sync::OnceLock::new();

pub fn set_event_injector(f: std::sync::Arc<dyn Fn(&str, &str) -> bool + Send + Sync>) {
    let _ = EVENT_INJECTOR.set(f);
}

pub fn inject_event(name: &str, payload_json: &str) -> bool {
    EVENT_INJECTOR
        .get()
        .map(|f| f(name, payload_json))
        .unwrap_or(false)
}
