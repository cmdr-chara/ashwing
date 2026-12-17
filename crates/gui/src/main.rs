mod ipc_client;

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use gpui_kit::component::{
    IconName, Theme, ThemeMode,
    button::Button,
    switch::Switch,
};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use phoenix_elf_scanner::{default_phoenix_anchors, inspect_elf_path};
use phoenix_plugin_runtime::config::{RuntimeConfig, default_config_root, load_config, save_config};
use phoenix_plugin_runtime::localization::APP_NAME;

use crate::ipc_client::{DashboardSnapshot, fetch_snapshot, trigger_reload};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavTab {
    Overview,
    Plugins,
    Themes,
    Network,
    Logs,
    Backup,
}

impl NavTab {
    const ALL: [Self; 6] = [
        Self::Overview,
        Self::Plugins,
        Self::Themes,
        Self::Network,
        Self::Logs,
        Self::Backup,
    ];

    const PATCHER_SUBTABS: [Self; 5] = [
        Self::Themes,
        Self::Overview,
        Self::Network,
        Self::Logs,
        Self::Backup,
    ];

    fn id(self) -> &'static str {
        match self {
            Self::Overview => "nav-overview",
            Self::Plugins => "nav-plugins",
            Self::Themes => "nav-themes",
            Self::Network => "nav-network",
            Self::Logs => "nav-logs",
            Self::Backup => "nav-backup",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Overview => APP_NAME,
            Self::Plugins => "Plugins",
            Self::Themes => "Themes",
            Self::Network => "Network Intercept",
            Self::Logs => "Live Logs",
            Self::Backup => "Backup & Restore",
        }
    }
}

struct PatcherApp {
    embed_mode: bool,
    last_active_panel: Option<String>,
    tab: NavTab,
    config_root: PathBuf,
    config: RuntimeConfig,
    snapshot: DashboardSnapshot,
    banner_msg: Option<String>,
    binary_check_summary: Option<String>,
}

impl PatcherApp {
    fn new(embed_mode: bool, _window: &mut Window, cx: &mut Context<Self>) -> Self {
        let config_root = default_config_root();
        let _ = fs::create_dir_all(config_root.join("themes"));
        let config = load_config(&config_root).unwrap_or_default();
        let snapshot = fetch_snapshot(&config.ipc_addr, &config_root);

        if embed_mode {
            cx.spawn(async move |this, cx| {
                let mut prev_visible = true;
                loop {
                    cx.background_executor()
                        .timer(Duration::from_millis(200))
                        .await;
                    let Ok(keep_going) = this.update(cx, |app, cx| {
                        let snap = fetch_snapshot(&app.config.ipc_addr, &app.config_root);
                        let active = snap
                            .status
                            .as_ref()
                            .and_then(|s| s.active_panel.clone());
                        let should_show = active.is_some();

                        if active != app.last_active_panel {
                            match active.as_deref() {
                                Some("plugins") => app.tab = NavTab::Plugins,
                                Some("themes") => {
                                    if app.tab == NavTab::Plugins {
                                        app.tab = NavTab::Themes;
                                    }
                                }
                                _ => {}
                            }
                            app.last_active_panel = active.clone();
                        }

                        app.snapshot = snap;
                        cx.notify();

                        if should_show != prev_visible {
                            prev_visible = should_show;
                            sync_embedded_window(should_show);
                        }
                        true
                    }) else {
                        break;
                    };
                    if !keep_going {
                        break;
                    }
                }
            })
            .detach();
        }

        Self {
            embed_mode,
            last_active_panel: None,
            tab: if embed_mode {
                NavTab::Plugins
            } else {
                NavTab::Overview
            },
            config_root,
            config,
            snapshot,
            banner_msg: None,
            binary_check_summary: None,
        }
    }

    fn refresh(&mut self, cx: &mut Context<Self>) {
        self.config = load_config(&self.config_root).unwrap_or_default();
        self.snapshot = fetch_snapshot(&self.config.ipc_addr, &self.config_root);
        cx.notify();
    }

    fn reload_plugins(&mut self, cx: &mut Context<Self>) {
        match trigger_reload(&self.config.ipc_addr) {
            Ok(st) => {
                self.banner_msg = Some(format!(
                    "Reloaded {} plugins on PID {}",
                    st.loaded_plugins, st.pid
                ));
            }
            Err(err) => {
                self.banner_msg = Some(format!("Reload failed: {err}"));
            }
        }
        self.refresh(cx);
    }

    fn toggle_plugin(&mut self, id: String, enable: bool, cx: &mut Context<Self>) {
        self.config.set_enabled(&id, enable);
        if let Err(err) = save_config(&self.config_root, &self.config) {
            self.banner_msg = Some(format!("Save config failed: {err}"));
            cx.notify();
            return;
        }
        let _ = trigger_reload(&self.config.ipc_addr);
        self.banner_msg = Some(format!(
            "Plugin `{id}` {}",
            if enable { "enabled" } else { "disabled" }
        ));
        self.refresh(cx);
    }

    fn run_binary_check(&mut self, cx: &mut Context<Self>) {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/home/ubuntu".into());
        let bin = PathBuf::from(home).join("discord-phoenix/bin/discord-phoenix");
        let anchors = default_phoenix_anchors();
        match inspect_elf_path(&bin, &anchors) {
            Ok(report) => {
                let matched = report.anchors.iter().filter(|a| a.found).count();
                self.binary_check_summary = Some(format!(
                    "{} · {}/{} anchors · {} sections",
                    if report.passed { "PASS" } else { "FAIL" },
                    matched,
                    report.anchors.len(),
                    report.sections.len()
                ));
                self.banner_msg = Some("ELF anchor check completed.".into());
            }
            Err(err) => {
                self.binary_check_summary = Some(format!("ERROR: {err}"));
            }
        }
        cx.notify();
    }

    fn backup_config(&mut self, cx: &mut Context<Self>) {
        let src = self.config_root.join("config.json");
        let dst = self.config_root.join("config.backup.json");
        let res = if src.exists() {
            fs::copy(&src, &dst).map(|_| ())
        } else {
            save_config(&self.config_root, &self.config)
                .map_err(std::io::Error::other)
                .and_then(|_| fs::copy(&src, &dst).map(|_| ()))
        };
        match res {
            Ok(()) => self.banner_msg = Some(format!("Saved backup to {}", dst.display())),
            Err(err) => self.banner_msg = Some(format!("Backup failed: {err}")),
        }
        cx.notify();
    }

    fn restore_config(&mut self, cx: &mut Context<Self>) {
        let backup = self.config_root.join("config.backup.json");
        let dst = self.config_root.join("config.json");
        match fs::copy(&backup, &dst) {
            Ok(_) => {
                self.banner_msg = Some("Config restored from backup.json".into());
                self.reload_plugins(cx);
            }
            Err(err) => {
                self.banner_msg = Some(format!("Restore failed: {err}"));
                cx.notify();
            }
        }
    }

    fn render_sidebar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let connected = self.snapshot.connected;
        let pid_label = self
            .snapshot
            .status
            .as_ref()
            .map(|s| format!("Connected · PID {}", s.pid))
            .unwrap_or_else(|| "IPC Offline".into());

        div()
            .w(px(236.))
            .h_full()
            .flex()
            .flex_col()
            .bg(rgb(0x121214))
            .border_r_1()
            .border_color(rgb(0x26272b))
            .p_3()
            .gap_2()
            .child(
                div()
                    .px_2()
                    .py_2()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(0xf2f3f5))
                            .child("ASHWING SETTINGS"),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(
                                div()
                                    .w(px(8.))
                                    .h(px(8.))
                                    .rounded_full()
                                    .bg(if connected { rgb(0x23a55a) } else { rgb(0x80848e) }),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(0xb5bac1))
                                    .child(pid_label),
                            ),
                    ),
            )
            .child(div().h(px(1.)).bg(rgb(0x26272b)).my_1())
            .children(NavTab::ALL.into_iter().map(|tab| {
                let active = self.tab == tab;
                div()
                    .id(tab.id())
                    .px_3()
                    .py_2()
                    .rounded_md()
                    .cursor_pointer()
                    .bg(if active { rgb(0x2b2d31) } else { rgb(0x121214) })
                    .hover(|s| s.bg(rgb(0x232428)))
                    .text_sm()
                    .font_weight(if active {
                        FontWeight::SEMIBOLD
                    } else {
                        FontWeight::NORMAL
                    })
                    .text_color(if active { rgb(0xffffff) } else { rgb(0xb5bac1) })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.tab = tab;
                        this.refresh(cx);
                    }))
                    .child(tab.label())
            }))
            .child(div().flex_1())
            .child(
                div()
                    .px_2()
                    .py_1()
                    .text_xs()
                    .text_color(rgb(0x6d6f78))
                    .child(format!("IPC {}", self.config.ipc_addr)),
            )
            .child(
                div()
                    .px_2()
                    .text_xs()
                    .text_color(rgb(0x6d6f78))
                    .child(format!("Proxy {}", self.config.proxy_addr)),
            )
    }

    fn render_overview(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let total_events: u64 = self
            .snapshot
            .status
            .as_ref()
            .map(|s| s.event_counts.values().sum())
            .unwrap_or(0);
        let hosts_count = self.snapshot.seen_hosts.len();
        let loaded_plugins = self
            .snapshot
            .status
            .as_ref()
            .map(|s| s.loaded_plugins)
            .unwrap_or(0);

        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .text_xl()
                    .font_weight(FontWeight::BOLD)
                    .text_color(rgb(0xf2f3f5))
                    .child("Ashwing Settings"),
            )
            .child(
                div()
                    .p_4()
                    .rounded_lg()
                    .bg(rgb(0x232428))
                    .border_1()
                    .border_color(rgb(0x313338))
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .text_base()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(0xf2f3f5))
                            .child("Clean-Room Native Mod Loader for Discord Phoenix"),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(0xb5bac1))
                            .child(format!(
                                "Loaded plugins: {loaded_plugins} · Live events tapped: {total_events} · Intercepted hosts: {hosts_count}"
                            )),
                    ),
            )
            .child(
                div()
                    .text_sm()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(0xdbdee1))
                    .child("Quick Actions"),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        Button::new("qa-refresh")
                            .label("Refresh Status")
                            .icon(IconName::Undo)
                            .on_click(cx.listener(|this, _, _, cx| this.refresh(cx))),
                    )
                    .child(
                        Button::new("qa-reload")
                            .label("Reload Plugins")
                            .icon(IconName::Play)
                            .on_click(cx.listener(|this, _, _, cx| this.reload_plugins(cx))),
                    )
                    .child(
                        Button::new("qa-check")
                            .label("Check ELF Binary")
                            .icon(IconName::Search)
                            .on_click(cx.listener(|this, _, _, cx| this.run_binary_check(cx))),
                    )
                    .child(
                        Button::new("qa-folder")
                            .label("Open Config Folder")
                            .icon(IconName::Folder)
                            .on_click(cx.listener(|this, _, _, _| {
                                let _ = Command::new("xdg-open").arg(&this.config_root).spawn();
                            })),
                    )
                    .child(
                        Button::new("qa-backup")
                            .label("Backup Config")
                            .icon(IconName::Copy)
                            .on_click(cx.listener(|this, _, _, cx| this.backup_config(cx))),
                    ),
            )
            .when_some(self.binary_check_summary.clone(), |el, summary| {
                el.child(
                    div()
                        .p_3()
                        .rounded_md()
                        .bg(rgb(0x1e293b))
                        .border_1()
                        .border_color(rgb(0x3b82f6))
                        .text_sm()
                        .text_color(rgb(0xdbeafe))
                        .child(format!("ELF Scanner: {summary}")),
                )
            })
            .child(
                div()
                    .text_sm()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(rgb(0xdbdee1))
                    .child("Live Event Counters"),
            )
            .child(
                div()
                    .p_3()
                    .rounded_lg()
                    .bg(rgb(0x232428))
                    .border_1()
                    .border_color(rgb(0x2e3035))
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .children(
                        self.snapshot
                            .status
                            .as_ref()
                            .map(|s| s.event_counts.clone())
                            .unwrap_or_default()
                            .into_iter()
                            .map(|(topic, count)| {
                                div()
                                    .px_2()
                                    .py_1()
                                    .rounded_md()
                                    .bg(rgb(0x2b2d31))
                                    .text_xs()
                                    .text_color(rgb(0xdbdee1))
                                    .child(format!("{topic}: {count}"))
                            }),
                    ),
            )
    }

    fn render_plugins(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let total = self.snapshot.plugins.len();
        let active = self.snapshot.plugins.iter().filter(|p| p.loaded).count();

        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .flex()
                    .justify_between()
                    .items_center()
                    .child(
                        div()
                            .text_xl()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(0xf2f3f5))
                            .child("Plugins"),
                    )
                    .child(
                        Button::new("plugins-reload-btn")
                            .label("Hot Reload")
                            .on_click(cx.listener(|this, _, _, cx| this.reload_plugins(cx))),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap_3()
                    .child(stat_card("Total Plugins", total.to_string()))
                    .child(stat_card("Active", active.to_string())),
            )
            .children(self.snapshot.plugins.iter().cloned().map(|plugin| {
                let id = plugin.id.clone();
                let storage_preview = self
                    .snapshot
                    .plugin_storage
                    .get(&plugin.id)
                    .map(|v| {
                        let s = v.to_string();
                        if s.len() > 110 {
                            format!("{}…", &s[..110])
                        } else {
                            s
                        }
                    })
                    .unwrap_or_else(|| "{}".into());
                div()
                    .p_4()
                    .rounded_lg()
                    .bg(rgb(0x232428))
                    .border_1()
                    .border_color(rgb(0x313338))
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .justify_between()
                            .items_center()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_base()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(rgb(0xf2f3f5))
                                            .child(format!("{} v{}", plugin.name, plugin.version)),
                                    )
                                    .child(
                                        div()
                                            .px_2()
                                            .py_0p5()
                                            .rounded_sm()
                                            .bg(if plugin.loaded {
                                                rgb(0x1f3a2e)
                                            } else {
                                                rgb(0x313338)
                                            })
                                            .text_xs()
                                            .text_color(if plugin.loaded {
                                                rgb(0x4ade80)
                                            } else {
                                                rgb(0x949ba4)
                                            })
                                            .child(if plugin.loaded { "loaded" } else { "disabled" }),
                                    ),
                            )
                            .child(
                                Switch::new(SharedString::from(format!("plugin-sw-{}", plugin.id)))
                                    .checked(plugin.enabled)
                                    .on_change(cx.listener(move |this, checked, _, cx| {
                                        this.toggle_plugin(id.clone(), *checked, cx);
                                    })),
                            ),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(0xb5bac1))
                            .child(plugin.description),
                    )
                    .child(
                        div()
                            .p_2()
                            .rounded_md()
                            .bg(rgb(0x18191c))
                            .text_xs()
                            .text_color(rgb(0x949ba4))
                            .child(format!("storage: {storage_preview}")),
                    )
            }))
    }

    fn render_themes(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let themes_dir = self.config_root.join("themes");
        let theme_files: Vec<String> = fs::read_dir(&themes_dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        let dir_for_btn = themes_dir.clone();
        let dir_for_create = themes_dir.clone();

        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .flex()
                    .justify_between()
                    .items_center()
                    .child(
                        div()
                            .text_xl()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(0xf2f3f5))
                            .child("Themes"),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(
                                Button::new("themes-create-starter")
                                    .label("Create Starter Theme")
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let _ = fs::create_dir_all(&dir_for_create);
                                        let target = dir_for_create.join("phoenix-dark.json");
                                        let sample = serde_json::json!({
                                            "name": "Phoenix Dark",
                                            "accent": "#5865F2",
                                            "background": "#1a1a1e"
                                        });
                                        let _ = fs::write(
                                            &target,
                                            serde_json::to_string_pretty(&sample).unwrap_or_default(),
                                        );
                                        this.banner_msg =
                                            Some(format!("Theme salvato in {}", target.display()));
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new("themes-open-dir")
                                    .label("Open Themes Folder")
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let _ = fs::create_dir_all(&dir_for_btn);
                                        let _ = Command::new("xdg-open").arg(&dir_for_btn).spawn();
                                        this.banner_msg =
                                            Some(format!("Aperta cartella {}", dir_for_btn.display()));
                                        cx.notify();
                                    })),
                            ),
                    ),
            )
            .child(
                div()
                    .p_3()
                    .rounded_md()
                    .bg(rgb(0x232428))
                    .border_1()
                    .border_color(rgb(0x313338))
                    .text_sm()
                    .text_color(rgb(0xb5bac1))
                    .child(format!("Cartella temi locali: {}", themes_dir.display())),
            )
            .child(if theme_files.is_empty() {
                div()
                    .p_4()
                    .rounded_lg()
                    .bg(rgb(0x232428))
                    .border_1()
                    .border_color(rgb(0x313338))
                    .text_sm()
                    .text_color(rgb(0x949ba4))
                    .child("Nessun tema locale trovato. Clicca 'Create Starter Theme' o aggiungi file .json/.css nella cartella temi.")
                    .into_any_element()
            } else {
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .children(theme_files.into_iter().map(|name| {
                        div()
                            .p_3()
                            .rounded_md()
                            .bg(rgb(0x232428))
                            .border_1()
                            .border_color(rgb(0x313338))
                            .flex()
                            .justify_between()
                            .items_center()
                            .child(div().text_sm().text_color(rgb(0xf2f3f5)).child(name))
                            .child(
                                div()
                                    .px_2()
                                    .py_0p5()
                                    .rounded_sm()
                                    .bg(rgb(0x1f3a2e))
                                    .text_xs()
                                    .text_color(rgb(0x4ade80))
                                    .child("ready"),
                            )
                    }))
                    .into_any_element()
            })
    }

    fn render_network(&self, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .flex()
                    .justify_between()
                    .items_center()
                    .child(
                        div()
                            .text_xl()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(0xf2f3f5))
                            .child("Network Intercept"),
                    )
                    .child(
                        Button::new("net-refresh")
                            .label("Refresh")
                            .on_click(cx.listener(|this, _, _, cx| this.refresh(cx))),
                    ),
            )
            .child(
                div()
                    .p_3()
                    .rounded_md()
                    .bg(rgb(0x232428))
                    .border_1()
                    .border_color(rgb(0x313338))
                    .text_sm()
                    .text_color(rgb(0xb5bac1))
                    .child(format!(
                        "In-process HTTP/CONNECT proxy on {} · headers autorizzazione/cookie sempre redatti",
                        self.config.proxy_addr
                    )),
            )
            .children(self.snapshot.seen_hosts.iter().map(|(host, count)| {
                div()
                    .px_3()
                    .py_2()
                    .rounded_md()
                    .bg(rgb(0x232428))
                    .border_1()
                    .border_color(rgb(0x2e3035))
                    .flex()
                    .justify_between()
                    .items_center()
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(0xf2f3f5))
                            .child(host.clone()),
                    )
                    .child(
                        div()
                            .px_2()
                            .py_0p5()
                            .rounded_sm()
                            .bg(rgb(0x5865f2))
                            .text_xs()
                            .text_color(rgb(0xffffff))
                            .child(format!("{count} conn")),
                    )
            }))
    }

    fn render_logs(&self, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .flex()
                    .justify_between()
                    .items_center()
                    .child(
                        div()
                            .text_xl()
                            .font_weight(FontWeight::BOLD)
                            .text_color(rgb(0xf2f3f5))
                            .child("Live Logs"),
                    )
                    .child(
                        Button::new("logs-refresh")
                            .label("Refresh Logs")
                            .on_click(cx.listener(|this, _, _, cx| this.refresh(cx))),
                    ),
            )
            .child(
                div()
                    .p_3()
                    .rounded_lg()
                    .bg(rgb(0x111214))
                    .border_1()
                    .border_color(rgb(0x26272b))
                    .flex()
                    .flex_col()
                    .gap_1()
                    .children(self.snapshot.logs.iter().cloned().map(|line| {
                        div()
                            .text_xs()
                            .text_color(rgb(0xc8ccd4))
                            .child(line)
                    })),
            )
    }

    fn render_backup(&self, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .text_xl()
                    .font_weight(FontWeight::BOLD)
                    .text_color(rgb(0xf2f3f5))
                    .child("Backup & Restore"),
            )
            .child(
                div()
                    .p_4()
                    .rounded_lg()
                    .bg(rgb(0x232428))
                    .border_1()
                    .border_color(rgb(0x313338))
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(0xb5bac1))
                            .child(format!(
                                "Config directory: {}",
                                self.config_root.display()
                            )),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .child(
                                Button::new("btn-backup")
                                    .label("Export config.backup.json")
                                    .on_click(cx.listener(|this, _, _, cx| this.backup_config(cx))),
                            )
                            .child(
                                Button::new("btn-restore")
                                    .label("Restore from backup")
                                    .on_click(
                                        cx.listener(|this, _, _, cx| this.restore_config(cx)),
                                    ),
                            ),
                    ),
            )
    }
}

fn stat_card(label: &'static str, value: String) -> impl IntoElement {
    div()
        .flex_1()
        .p_3()
        .rounded_lg()
        .bg(rgb(0x232428))
        .border_1()
        .border_color(rgb(0x313338))
        .flex()
        .flex_col()
        .gap_1()
        .child(div().text_xs().text_color(rgb(0x949ba4)).child(label))
        .child(
            div()
                .text_lg()
                .font_weight(FontWeight::BOLD)
                .text_color(rgb(0xf2f3f5))
                .child(value),
        )
}

impl Render for PatcherApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let show_subtabs = self.embed_mode && self.tab != NavTab::Plugins;
        div()
            .size_full()
            .flex()
            .bg(rgb(0x1a1a1e))
            .text_color(rgb(0xf2f3f5))
            .when(!self.embed_mode, |el| el.child(self.render_sidebar(cx)))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .overflow_hidden()
                    .p_6()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .when(show_subtabs, |el| {
                        el.child(
                            div()
                                .flex()
                                .gap_2()
                                .pb_2()
                                .border_b_1()
                                .border_color(rgb(0x2b2d31))
                                .children(NavTab::PATCHER_SUBTABS.into_iter().map(|t| {
                                    let active = self.tab == t;
                                    div()
                                        .id(SharedString::from(format!("sub-{}", t.id())))
                                        .px_3()
                                        .py_1()
                                        .rounded_md()
                                        .cursor_pointer()
                                        .bg(if active { rgb(0x5865f2) } else { rgb(0x232428) })
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(if active { rgb(0xffffff) } else { rgb(0xb5bac1) })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.tab = t;
                                            cx.notify();
                                        }))
                                        .child(t.label())
                                })),
                        )
                    })
                    .when_some(self.banner_msg.clone(), |el, msg| {
                        el.child(
                            div()
                                .px_3()
                                .py_2()
                                .rounded_md()
                                .bg(rgb(0x2b2d31))
                                .border_1()
                                .border_color(rgb(0x5865f2))
                                .text_xs()
                                .text_color(rgb(0xf2f3f5))
                                .child(msg),
                        )
                    })
                    .child(match self.tab {
                        NavTab::Overview => self.render_overview(cx).into_any_element(),
                        NavTab::Plugins => self.render_plugins(cx).into_any_element(),
                        NavTab::Themes => self.render_themes(cx).into_any_element(),
                        NavTab::Network => self.render_network(cx).into_any_element(),
                        NavTab::Logs => self.render_logs(cx).into_any_element(),
                        NavTab::Backup => self.render_backup(cx).into_any_element(),
                    }),
            )
    }
}

fn sync_embedded_window(show: bool) {
    std::thread::spawn(move || {
        let Ok(out) = Command::new("xdotool")
            .args(["search", "--name", "^PhoenixPatcherEmbeddedPane$"])
            .output()
        else {
            return;
        };
        let win_ids: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect();
        if win_ids.is_empty() {
            return;
        }
        if !show {
            for wid in &win_ids {
                let _ = Command::new("xdotool")
                    .args(["windowunmap", wid])
                    .status();
            }
            return;
        }
        let win_id = &win_ids[win_ids.len() - 1];
        // Dock borderless PopUp pane flush over Discord's right-hand Settings content area
        let _ = Command::new("xdotool")
            .args([
                "windowmap",
                win_id,
                "windowmove",
                win_id,
                "576",
                "136",
                "windowsize",
                win_id,
                "1144",
                "1262",
                "windowraise",
                win_id,
            ])
            .status();
    });
}

fn main() {
    let embed_mode = std::env::args().any(|a| a == "--embed");
    gpui_kit::application()
        .with_assets(gpui_kit::assets::Assets)
        .run(move |cx| {
            gpui_kit::init(cx);
            Theme::change(ThemeMode::Dark, None, cx);
            let options = if embed_mode {
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                        point(px(578.), px(138.)),
                        size(px(1140.), px(1245.)),
                    ))),
                    titlebar: Some(TitlebarOptions {
                        title: Some("PhoenixPatcherEmbeddedPane".into()),
                        appears_transparent: true,
                        ..Default::default()
                    }),
                    window_decorations: Some(WindowDecorations::Client),
                    kind: WindowKind::PopUp,
                    ..Default::default()
                }
            } else {
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                        None,
                        size(px(980.), px(660.)),
                        cx,
                    ))),
                    titlebar: Some(TitlebarOptions {
                        title: Some(APP_NAME.into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                }
            };
            gpui_kit::open_window(options, cx, move |window, cx| {
                cx.new(|cx| PatcherApp::new(embed_mode, window, cx))
            })
            .detach_and_log_err(cx);
            if embed_mode {
                sync_embedded_window(false);
            }
        });
}
