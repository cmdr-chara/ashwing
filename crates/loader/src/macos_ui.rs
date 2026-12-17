#![cfg(target_os = "macos")]

use std::ffi::c_void;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};

use phoenix_elf_scanner::MacOSPageHookSeam;
use phoenix_plugin_runtime::config::{default_config_root, load_config};

use crate::native_ui::{
    HANDLER_MAGIC, PLUGIN_ACTIONS, THEME_ACTIONS, ToggleKind, apply_toggle,
    quickcss_enabled, rows, target, editing_status, intern_bounded, localized,
};
use crate::page_hook::{PATCHER_PAGE, PLUGINS_PAGE, THEMES_PAGE};

core::arch::global_asm!(
    r"
.globl _macos_call_sret4
.p2align 2
_macos_call_sret4:
    mov x8, x0
    mov x9, x1
    mov x0, x2
    mov x1, x3
    mov x2, x4
    mov x3, x5
    br x9

.globl _macos_patcher_render_hook
.p2align 2
_macos_patcher_render_hook:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    mov x3, x2
    mov x2, x1
    mov x1, x0
    mov x0, x8
    mov x4, #21
    bl _macos_concrete_render_impl
    ldp x29, x30, [sp], #16
    ret

"
);

unsafe extern "C" {
    fn macos_call_sret4(
        out: *mut u8,
        function: usize,
        arg0: usize,
        arg1: usize,
        arg2: usize,
        arg3: usize,
    );
    fn macos_patcher_render_hook();
}

#[repr(C, align(16))]
struct Slot([u8; 0x800]);

impl Slot {
    fn new() -> Box<Self> {
        Box::new(Slot([0; 0x800]))
    }
    fn p(&mut self) -> *mut u8 {
        self.0.as_mut_ptr()
    }
}

struct MacosBuilders {
    loc: usize,
    div_new: usize,
    div_flex: usize,
    div_flex_col: usize,
    text_new: usize,
    div_child_text: usize,
    button_new: Option<usize>,
    button_on_click: Option<usize>,
    button_on_click_capture_size: usize,
    button_handler_offset: usize,
    div_child_button: Option<usize>,
    element_append: Option<usize>,
    switch_new: Option<usize>,
    switch_label: Option<usize>,
    switch_on_change: Option<usize>,
    switch_handler_offset: usize,
    switch_into_element: Option<usize>,
    shared_string: usize,
}

static BUILDERS: OnceLock<Option<MacosBuilders>> = OnceLock::new();
static ORIGINAL_RENDER: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn init(base: usize, seam: &MacOSPageHookSeam) -> bool {
    if let Some(render) = seam.registered_games_render_fn_vaddr {
        ORIGINAL_RENDER.store(base.wrapping_add(render as usize), Ordering::Relaxed);
    }
    BUILDERS
        .set(Some(MacosBuilders {
            loc: base.wrapping_add(seam.caller_loc_vaddr as usize),
            div_new: base.wrapping_add(seam.div_new_vaddr as usize),
            div_flex: base.wrapping_add(seam.div_flex_vaddr as usize),
            div_flex_col: base.wrapping_add(seam.div_flex_col_vaddr as usize),
            text_new: base.wrapping_add(seam.text_new_vaddr as usize),
            div_child_text: base.wrapping_add(seam.div_child_text_vaddr as usize),
            button_new: seam
                .button_new_vaddr
                .map(|vaddr| base.wrapping_add(vaddr as usize)),
            button_on_click: seam
                .button_on_click_vaddr
                .map(|vaddr| base.wrapping_add(vaddr as usize)),
            button_on_click_capture_size: seam.button_on_click_capture_size,
            button_handler_offset: seam.button_handler_offset,
            div_child_button: seam
                .div_child_button_vaddr
                .map(|vaddr| base.wrapping_add(vaddr as usize)),
            element_append: seam
                .element_append_vaddr
                .map(|vaddr| base.wrapping_add(vaddr as usize)),
            switch_new: seam
                .switch_new_vaddr
                .map(|vaddr| base.wrapping_add(vaddr as usize)),
            switch_label: seam
                .switch_label_vaddr
                .map(|vaddr| base.wrapping_add(vaddr as usize)),
            switch_on_change: seam
                .switch_on_change_vaddr
                .map(|vaddr| base.wrapping_add(vaddr as usize)),
            switch_handler_offset: seam.switch_handler_offset,
            switch_into_element: seam
                .switch_into_element_vaddr
                .map(|vaddr| base.wrapping_add(vaddr as usize)),
            shared_string: base.wrapping_add(seam.shared_string_from_static_vaddr as usize),
        }))
        .is_ok()
}

pub(crate) fn patcher_hook_addr() -> usize {
    macos_patcher_render_hook as *const () as usize
}

enum PageItem {
    Text(String, usize),
    Button {
        id: &'static str,
        label: String,
        target: &'static crate::native_ui::ToggleTarget,
    },
    Switch {
        id: &'static str,
        label: String,
        checked: bool,
        target: &'static crate::native_ui::ToggleTarget,
    },
}

const TAB_OVERVIEW: usize = 0;
const TAB_PLUGINS: usize = 1;
const TAB_THEMES: usize = 2;
const TAB_BACKUP: usize = 3;
const TAB_UPDATER: usize = 4;
const TAB_CHANGELOG: usize = 5;
const TAB_CLOUD: usize = 6;
const TAB_NOTIFICATIONS: usize = 7;
const TAB_DIAGNOSTICS: usize = 8;
static MACOS_TAB: AtomicUsize = AtomicUsize::new(TAB_OVERVIEW);

pub(crate) fn handle_action(action: &str) -> bool {
    let tab = match action {
        "macos-tab-overview" => TAB_OVERVIEW,
        "macos-tab-plugins" => TAB_PLUGINS,
        "macos-tab-themes" => TAB_THEMES,
        "macos-tab-backup" => TAB_BACKUP,
        "macos-tab-updater" => TAB_UPDATER,
        "macos-tab-changelog" => TAB_CHANGELOG,
        "macos-tab-cloud" => TAB_CLOUD,
        "macos-tab-notifications" => TAB_NOTIFICATIONS,
        "macos-tab-diagnostics" => TAB_DIAGNOSTICS,
        _ => return false,
    };
    MACOS_TAB.store(tab, Ordering::Release);
    true
}


fn macos_token_status_line(root: &std::path::Path) -> String {
    let cfg = load_config(root).unwrap_or_default();
    if cfg.github_token.is_empty() {
        "GitHub token: not set. Copy a classic PAT, then use Paste GitHub Token below.".to_string()
    } else {
        let tail: String = cfg
            .github_token
            .chars()
            .rev()
            .take(4)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        format!("GitHub token: configured, ending in {tail}")
    }
}

fn push_action(
    items: &mut Vec<PageItem>,
    id: &'static str,
    label: impl Into<String>,
    action: &'static str,
) {
    items.push(PageItem::Button {
        id,
        label: label.into(),
        target: target(ToggleKind::Action, action),
    });
}

fn bounded_text(text: &str) -> &'static str {
    intern_bounded(text).unwrap_or("…")
}

fn push_dynamic_action(
    items: &mut Vec<PageItem>,
    id: String,
    label: impl Into<String>,
    action: String,
) {
    let (Some(id), Some(action)) = (intern_bounded(&id), intern_bounded(&action)) else {
        return;
    };
    items.push(PageItem::Button {
        id,
        label: label.into(),
        target: target(ToggleKind::Action, action),
    });
}

fn push_native_action(items: &mut Vec<PageItem>, button: &'static crate::native_ui::Button) {
    push_action(items, button.id, button.label, button.action);
}

fn push_row(items: &mut Vec<PageItem>, row: crate::native_ui::Row) {
    let label = row.label.to_string();
    items.push(PageItem::Text(label.clone(), 15));
    match row.target.kind() {
        ToggleKind::Action => {
            if row.target.id() != "noop" {
                items.push(PageItem::Button {
                    id: row.id,
                    label,
                    target: row.target,
                });
            }
        }
        _ => items.push(PageItem::Switch {
            id: row.id,
            label,
            checked: row.checked,
            target: row.target,
        }),
    }
    if !row.description.is_empty() {
        items.push(PageItem::Text(format!("  {}", row.description), 12));
    }
    if let Some(author) = row.author {
        items.push(PageItem::Text(format!("  Author: {author}"), 12));
    }
    if !row.tags.is_empty() {
        items.push(PageItem::Text(
            format!("  Tags: {}", row.tags.join(", ")),
            12,
        ));
    }
    for link in row.links {
        push_action(items, link.id, format!("  {}", link.label), link.action);
    }
}

fn push_navigation(items: &mut Vec<PageItem>, current: usize) {
    let lang = load_config(&default_config_root())
        .map(|cfg| cfg.language)
        .unwrap_or_else(|_| "en".into());
    for (tab, label_key, action, id) in [
        (TAB_OVERVIEW, "nav.overview", "macos-tab-overview", "phoenix-tab-overview"),
        (TAB_PLUGINS, "nav.plugins", "macos-tab-plugins", "phoenix-tab-plugins"),
        (TAB_THEMES, "nav.themes", "macos-tab-themes", "phoenix-tab-themes"),
        (TAB_BACKUP, "nav.backup", "macos-tab-backup", "phoenix-tab-backup"),
        (TAB_UPDATER, "nav.updater", "macos-tab-updater", "phoenix-tab-updater"),
        (TAB_CHANGELOG, "nav.changelog", "macos-tab-changelog", "phoenix-tab-changelog"),
        (TAB_CLOUD, "nav.cloud", "macos-tab-cloud", "phoenix-tab-cloud"),
        (TAB_NOTIFICATIONS, "nav.notifications", "macos-tab-notifications", "phoenix-tab-notifications"),
        (TAB_DIAGNOSTICS, "nav.diagnostics", "macos-tab-diagnostics", "phoenix-tab-diagnostics"),
    ] {
        let label = localized(&lang, label_key);
        push_action(
            items,
            id,
            if tab == current {
                format!("[{label}]")
            } else {
                label.to_string()
            },
            action,
        );
    }
}

fn page_items(page: u8) -> Vec<PageItem> {
    let root = default_config_root();
    let cfg = load_config(&root).unwrap_or_default();
    let mut items = Vec::new();
    macro_rules! text {
        ($text:expr, $style:expr $(,)?) => {
            items.push(PageItem::Text($text, $style))
        };
    }
    if page != PATCHER_PAGE {
        text!(localized(&cfg.language, "app.title").into(), 5);
        return items;
    }

    let tab = MACOS_TAB.load(Ordering::Acquire);
    text!(localized(&cfg.language, "app.title").into(), 5);
    push_navigation(&mut items, tab);

    match tab {
        TAB_PLUGINS => {
            text!(localized(&cfg.language, "nav.plugins").to_string(), 12);
            if let Some(line) = editing_status() {
                text!(line, 12);
                push_action(&mut items, "phoenix-edit-paste-plugins", "Paste Into Field", "edit-paste");
                push_action(&mut items, "phoenix-edit-save-plugins", "Save Field", "edit-save");
                push_action(&mut items, "phoenix-edit-cancel-plugins", "Cancel Edit", "edit-cancel");
            }
            for action in PLUGIN_ACTIONS {
                push_native_action(&mut items, action);
            }
            for row in rows(PLUGINS_PAGE) {
                push_row(&mut items, row);
            }
        }
        TAB_THEMES => {
            text!(localized(&cfg.language, "nav.themes").to_string(), 12);
            if let Some(line) = editing_status() {
                text!(line, 12);
                push_action(&mut items, "phoenix-edit-paste-themes", "Paste Into Field", "edit-paste");
                push_action(&mut items, "phoenix-edit-save-themes", "Save Field", "edit-save");
                push_action(&mut items, "phoenix-edit-cancel-themes", "Cancel Edit", "edit-cancel");
            }
            for action in THEME_ACTIONS {
                push_native_action(&mut items, action);
            }
            items.push(PageItem::Text("QuickCSS".into(), 15));
            items.push(PageItem::Switch {
                id: "phoenix-quickcss-toggle",
                label: format!(
                    "QuickCSS{}",
                    if root.join("quickcss.css").exists() {
                        ""
                    } else {
                        " (no quickcss.css)"
                    }
                ),
                checked: quickcss_enabled(&cfg),
                target: target(ToggleKind::PatcherSetting, "quickcss"),
            });
            push_action(
                &mut items,
                "phoenix-act-open-quickcss",
                "Open QuickCSS",
                "quickcss",
            );
            for row in rows(THEMES_PAGE) {
                push_row(&mut items, row);
            }
        }
        TAB_UPDATER => {
            crate::native_ui::maybe_auto_update_check();
            let state = phoenix_updater::load_state(&root);
            text!(localized(&cfg.language, "nav.updater").to_string(), 12);
            text!(
                format!("Current version: {}.", phoenix_updater::current_version()),
                15,
            );
            match &state.status {
                Some(status) => {
                    text!(
                        format!("Latest release: {} ({}).", status.latest, status.published_at),
                        15,
                    );
                    text!(
                        if status.update_available {
                            "An update is available.".into()
                        } else {
                            localized(&cfg.language, "updater.up_to_date").into()
                        },
                        12,
                    );
                }
                None => text!(
                    "No update check yet. Use Check for Updates below.".into(),
                    12,
                ),
            }
            if !state.phase.is_empty() {
                let detail = if state.detail.is_empty() {
                    state.phase.clone()
                } else {
                    format!("{}: {}", state.phase, state.detail)
                };
                text!(format!("Updater status: {detail}"), 12);
            }
            text!(macos_token_status_line(&root), 12);
            text!(
                "Updates come from GitHub Releases on cmdr-chara/phoenix-patcher.".into(),
                12,
            );
            push_action(
                &mut items,
                "phoenix-update-check-macos",
                "Check for Updates",
                "update-check",
            );
            let update_ready = state
                .status
                .as_ref()
                .is_some_and(|status| status.update_available);
            push_action(
                &mut items,
                "phoenix-update-run-macos",
                if update_ready {
                    "Download & Install Update"
                } else {
                    "Download & Install (check first)"
                },
                "update-run",
            );
            push_action(
                &mut items,
                "phoenix-update-rollback-macos",
                "Rollback Last Update",
                "update-rollback",
            );
            push_row(
                &mut items,
                crate::native_ui::Row {
                    id: "phoenix-update-auto-check-macos",
                    label: "Automatic Update Check",
                    description: "Check GitHub Releases once when Phoenix starts and write a notification when an update is available.",
                    checked: crate::native_ui::updater_auto_check_enabled(&cfg),
                    target: target(ToggleKind::PatcherSetting, "updater.auto_check"),
                    tags: Vec::new(),
                    has_settings: false,
                    author: None,
                    links: Vec::new(),
                },
            );
            push_action(
                &mut items,
                "phoenix-token-paste-updater-macos",
                "Paste GitHub Token",
                "token-paste",
            );
        }
        TAB_CHANGELOG => {
            crate::native_ui::maybe_auto_changelog_fetch();
            let releases = phoenix_updater::load_changelog_cache(&root);
            text!(localized(&cfg.language, "nav.changelog").to_string(), 12);
            if releases.is_empty() {
                text!(
                    "No release notes cached yet. Use Refresh Changelog below.".into(),
                    15,
                );
                text!(
                    "Local highlights: Updater, Changelog and Cloud pages, donor subnav removal.".into(),
                    12,
                );
            } else {
                for release in releases.iter().take(4) {
                    text!(
                        format!(
                            "{} — {}",
                            release.tag_name,
                            release.published_at.chars().take(10).collect::<String>(),
                        ),
                        15,
                    );
                    for note in release.body.lines().filter(|line| !line.trim().is_empty()).take(3)
                    {
                        text!(
                            format!("  {}", note.chars().take(96).collect::<String>()),
                            12,
                        );
                    }
                }
            }
            text!(
                "Release notes come from GitHub Releases on cmdr-chara/phoenix-patcher.".into(),
                12,
            );
            push_action(
                &mut items,
                "phoenix-changelog-refresh-macos",
                "Refresh Changelog",
                "changelog-refresh",
            );
        }
        TAB_CLOUD => {
            let state = phoenix_cloud::load_state(&root);
            text!(localized(&cfg.language, "nav.cloud").to_string(), 12);
            text!(
                "Syncs settings, themes and plugin storage as an AES-256-GCM encrypted payload in a secret GitHub Gist.".into(),
                15,
            );
            text!(macos_token_status_line(&root), 12);
            if !state.phase.is_empty() {
                let mut line = format!("Last sync: {}", state.phase);
                if !state.detail.is_empty() {
                    line.push_str(&format!(" — {}", state.detail));
                }
                text!(line, 12);
            }
            if !state.updated_at.is_empty() {
                text!(format!("Gist updated at {}.", state.updated_at), 12);
            }
            text!(
                "Free tier: the gist is a private file in the user's own GitHub account.".into(),
                12,
            );
            push_action(
                &mut items,
                "phoenix-cloud-push-macos",
                "Upload to Cloud",
                "cloud-push",
            );
            push_action(
                &mut items,
                "phoenix-cloud-pull-macos",
                "Download from Cloud",
                "cloud-pull",
            );
            push_action(
                &mut items,
                "phoenix-cloud-merge-macos",
                "Merge with Cloud",
                "cloud-merge",
            );
            let cfg = load_config(&root).unwrap_or_default();
            push_row(
                &mut items,
                crate::native_ui::Row {
                    id: "phoenix-cloud-auto-sync-macos",
                    label: "Automatic Cloud Sync",
                    description: "Merge local and cloud settings every 15 minutes while Phoenix is running.",
                    checked: crate::native_ui::cloud_auto_sync_enabled(&cfg),
                    target: target(ToggleKind::PatcherSetting, "cloud.auto_sync"),
                    tags: Vec::new(),
                    has_settings: false,
                    author: None,
                    links: Vec::new(),
                },
            );
            push_action(
                &mut items,
                "phoenix-cloud-key-export-macos",
                "Export Cloud Key",
                "cloud-key-export",
            );
            push_action(
                &mut items,
                "phoenix-cloud-key-import-macos",
                "Import Cloud Key",
                "cloud-key-import",
            );
            text!(
                format!("Key transfer file: {}", root.join("cloud-key-export.hex").display()),
                12,
            );
            push_action(
                &mut items,
                "phoenix-token-paste-cloud-macos",
                "Paste GitHub Token",
                "token-paste",
            );
        }
        TAB_NOTIFICATIONS => {
            text!(localized(&cfg.language, "nav.notifications").to_string(), 12);
            let center = phoenix_plugin_runtime::notifications::load_center(&root);
            let unread = phoenix_plugin_runtime::notifications::unread_count(&center);
            text!(
                format!("{} notifications · {} unread", center.notifications.len(), unread),
                15,
            );
            if center.notifications.is_empty() {
                text!(localized(&cfg.language, "overview.notifications.empty").to_string(), 12);
            } else {
                for notification in center.notifications.iter().rev().take(12).rev() {
                    let state = if notification.read { "read" } else { "unread" };
                    let progress = notification
                        .progress
                        .map(|value| format!(" · {:.0}%", value))
                        .unwrap_or_default();
                    text!(
                        format!("[{state}] {} — {}{}", notification.title, notification.body, progress),
                        12,
                    );
                    if !notification.read {
                        push_dynamic_action(
                            &mut items,
                            format!("phx-notification-read-{}", notification.id),
                            format!("Mark '{}' read", notification.title.chars().take(32).collect::<String>()),
                            format!("notification-read:{}", notification.id),
                        );
                    }
                    for action in notification.actions.iter().take(3) {
                        push_dynamic_action(
                            &mut items,
                            format!("phx-notification-action-{}-{}", notification.id, action.id),
                            action.label.clone(),
                            format!("notification-action:{}:{}", notification.id, action.id),
                        );
                    }
                }
            }
            push_action(&mut items, "phx-notifications-read-macos", "Mark All Read", "notifications-mark-read");
            push_action(&mut items, "phx-notifications-clear-macos", "Clear Notifications", "notifications-clear");
            push_action(
                &mut items,
                "phx-notifications-dnd-macos",
                if center.do_not_disturb { "Do Not Disturb: On" } else { "Do Not Disturb: Off" },
                "notifications-dnd",
            );
        }
        TAB_DIAGNOSTICS => {
            text!(localized(&cfg.language, "nav.diagnostics").to_string(), 12);
            text!("Exports a sanitized report; tokens, cookies, secrets and private paths are redacted.".into(), 15);
            push_action(&mut items, "phx-diagnostics-export-macos", "Export Diagnostics", "diagnostics-export");
            text!("Full diagnostics can also be printed or exported with phoenix-patcher diagnostics.".into(), 12);
        }
        TAB_BACKUP => {
            text!(localized(&cfg.language, "nav.backup").to_string(), 12);
            push_action(
                &mut items,
                "phoenix-backup-export-all",
                "Export full backup",
                "export-all",
            );
            push_action(
                &mut items,
                "phoenix-backup-export-settings",
                "Export settings only",
                "backup-export-settings",
            );
            push_action(
                &mut items,
                "phoenix-backup-export-themes",
                "Export themes",
                "backup-export-themes",
            );
            push_action(
                &mut items,
                "phoenix-backup-export-data",
                "Export plugin data",
                "backup-export-data",
            );
            push_row(
                &mut items,
                crate::native_ui::Row {
                    id: "phoenix-backup-auto-macos",
                    label: "Automatic Daily Backups",
                    description: "At startup, write a full backup when the newest one is over 24 hours old; the newest 10 archives are kept.",
                    checked: crate::native_ui::backup_auto_export_enabled(&cfg),
                    target: target(ToggleKind::PatcherSetting, "backup.auto_export"),
                    tags: Vec::new(),
                    has_settings: false,
                    author: None,
                    links: Vec::new(),
                },
            );
            push_action(
                &mut items,
                "phoenix-backup-validate",
                "Validate latest backup",
                "backup-validate",
            );
            push_action(
                &mut items,
                "phoenix-backup-open",
                "Open backup folder",
                "open-backups",
            );
            push_action(
                &mut items,
                "phoenix-backup-import-all",
                "Import latest backup (merge)",
                "import-all",
            );
            push_action(
                &mut items,
                "phoenix-backup-import-replace",
                "Replace from latest backup",
                "import-replace",
            );
            text!(
                "Archives are versioned and SHA-256 verified; import restores the latest archive and writes a pre-restore safety backup first.".into(),
                12,
            );
            if let Some(latest) = phoenix_plugin_runtime::backup::latest_backup(&root) {
                text!(format!("Latest archive: {}", latest.display()), 12);
            }
            push_action(
                &mut items,
                "phoenix-act-config-dir-backup",
                "Open Settings Folder",
                "open-config",
            );
            text!(format!("Config: {}", root.display()), 12);
        }
        _ => {
            if let Some(status) = crate::native_ui::host_status_snapshot() {
                text!(
                    format!(
                        "Runtime: {} / {} plugins loaded · IPC {}",
                        status.loaded_plugins, status.total_plugins, status.ipc_addr
                    ),
                    15,
                );
            } else {
                text!("Runtime: starting".into(), 15);
            }
            let mut plugins = crate::native_ui::plugin_status_snapshot();
            plugins.sort_by(|a, b| a.name.cmp(&b.name));
            text!(format!("Plugins: {} installed", plugins.len()), 12);
            for plugin in plugins.into_iter().take(4) {
                let state = if plugin.loaded {
                    "loaded"
                } else if plugin.enabled {
                    "enabled"
                } else {
                    "disabled"
                };
                text!(
                    format!("  {} v{} · {state}", plugin.name, plugin.version),
                    12
                );
            }
            text!(format!("Themes: {} installed", rows(THEMES_PAGE).len()), 12);
            text!(localized(&cfg.language, "nav.profiles").to_string(), 15);
            if let Some(line) = editing_status() {
                text!(line, 12);
                push_action(&mut items, "phoenix-edit-paste-overview", "Paste Into Field", "edit-paste");
                push_action(&mut items, "phoenix-edit-save-overview", "Save Field", "edit-save");
                push_action(&mut items, "phoenix-edit-cancel-overview", "Cancel Edit", "edit-cancel");
            }
            let profiles = phoenix_plugin_runtime::profiles::list_profiles(&root);
            if profiles.is_empty() {
                text!("Only the implicit Default profile exists.".into(), 12);
            } else {
                for profile in profiles.iter().take(4) {
                    text!(
                        format!(
                            "{} {} · {} plugins · {} themes",
                            if profile.active { "●" } else { "○" },
                            profile.name,
                            profile.plugin_count,
                            profile.theme_count,
                        ),
                        12,
                    );
                    push_dynamic_action(
                        &mut items,
                        format!("phx-profile-activate-{}", profile.name),
                        format!("Activate {}", profile.name),
                        format!("profile-activate:{}", profile.name),
                    );
                    push_dynamic_action(
                        &mut items,
                        format!("phx-profile-duplicate-{}", profile.name),
                        format!("Duplicate {}", profile.name),
                        format!("profile-duplicate:{}", profile.name),
                    );
                    if profile.name != phoenix_plugin_runtime::profiles::DEFAULT_PROFILE {
                        push_dynamic_action(
                            &mut items,
                            format!("phx-profile-rename-{}", profile.name),
                            format!("Rename {}", profile.name),
                            format!("profile-rename:{}", profile.name),
                        );
                    }
                    push_dynamic_action(
                        &mut items,
                        format!("phx-profile-export-{}", profile.name),
                        format!("Export {}", profile.name),
                        format!("profile-export:{}", profile.name),
                    );
                    if profile.name != phoenix_plugin_runtime::profiles::DEFAULT_PROFILE {
                        push_dynamic_action(
                            &mut items,
                            format!("phx-profile-delete-{}", profile.name),
                            format!("Delete {}", profile.name),
                            format!("profile-delete:{}", profile.name),
                        );
                    }
                }
                if profiles.len() > 4 {
                    text!(format!("and {} more profiles", profiles.len() - 4), 12);
                }
            }
            push_action(&mut items, "phx-profile-capture-macos", "Capture Current Profile", "profile-capture");
            push_action(&mut items, "phx-profile-default-macos", "Activate Default Profile", "profile-default");
            push_action(&mut items, "phx-profile-import-open-macos", "Open Profile Import Folder", "profile-import-open");
            push_action(&mut items, "phx-profile-import-scan-macos", "Import Profile Folder", "profile-import-scan");
            text!("Use Rename, then paste a new name and Save Field. Import reads exported .json profiles from the profile import folder.".into(), 12);

            text!(localized(&cfg.language, "nav.advanced").to_string(), 15);
            let boot = phoenix_plugin_runtime::recovery::load_state(&root);
            text!(
                format!(
                    "Mode: {} · recovery latch: {} · incomplete boots: {}",
                    if std::env::var_os("PHOENIX_MOD_SAFE_MODE").is_some() { "safe" } else { "normal" },
                    if boot.latched { "active" } else { "clear" },
                    boot.attempts,
                ),
                12,
            );
            text!("Safe mode starts the stock client after repeated boot failures.".into(), 12);
            push_action(&mut items, "phx-recovery-clear-macos", "Clear Recovery Latch", "recovery-clear");

            items.push(PageItem::Text("QuickCSS".into(), 15));
            items.push(PageItem::Switch {
                id: "phoenix-quickcss-toggle-overview",
                label: format!(
                    "QuickCSS{}",
                    if root.join("quickcss.css").exists() {
                        ""
                    } else {
                        " (no quickcss.css)"
                    }
                ),
                checked: quickcss_enabled(&cfg),
                target: target(ToggleKind::PatcherSetting, "quickcss"),
            });
            push_action(
                &mut items,
                "phx-language-cycle-macos",
                if cfg.language == "it" { "Language: Italiano" } else { "Language: English" },
                "language-cycle",
            );
            push_action(
                &mut items,
                "phoenix-act-config-dir-overview",
                "Open Settings Folder",
                "open-config",
            );
            push_action(
                &mut items,
                "phoenix-act-view-source",
                "View Source",
                "view-source",
            );
            push_action(
                &mut items,
                "phoenix-act-relaunch",
                "Relaunch Phoenix",
                "relaunch",
            );
            text!(format!("Config: {}", root.display()), 12);
        }
    }
    items
}

unsafe extern "C" fn macos_button_handler_drop(_data: *mut usize) {}

unsafe extern "C" fn macos_button_handler_call(
    data: *const usize,
    _event: usize,
    _window: usize,
    _element: usize,
    cx: usize,
) {
    if data.is_null() {
        return;
    }
    for i in 0..6 {
        let magic = unsafe { data.add(i).read() };
        let target_ptr = unsafe { data.add(i + 1).read() };
        if magic == HANDLER_MAGIC && target_ptr != 0 {
            let target = unsafe { &*(target_ptr as *const crate::native_ui::ToggleTarget) };
            let _ = std::panic::catch_unwind(|| apply_toggle(target, cx));
            return;
        }
    }
}

#[repr(C)]
struct MacosButtonHandlerVTable {
    drop: unsafe extern "C" fn(*mut usize),
    size: usize,
    align: usize,
    call_once: unsafe extern "C" fn(*const usize, usize, usize, usize, usize),
    call_mut: unsafe extern "C" fn(*const usize, usize, usize, usize, usize),
    call: unsafe extern "C" fn(*const usize, usize, usize, usize, usize),
}

static BUTTON_HANDLER_VTABLE_20: MacosButtonHandlerVTable = MacosButtonHandlerVTable {
    drop: macos_button_handler_drop,
    size: 0x20,
    align: 8,
    call_once: macos_button_handler_call,
    call_mut: macos_button_handler_call,
    call: macos_button_handler_call,
};

static BUTTON_HANDLER_VTABLE_10: MacosButtonHandlerVTable = MacosButtonHandlerVTable {
    drop: macos_button_handler_drop,
    size: 0x10,
    align: 8,
    call_once: macos_button_handler_call,
    call_mut: macos_button_handler_call,
    call: macos_button_handler_call,
};

unsafe extern "C" fn macos_switch_handler_call(
    data: *const usize,
    _checked: usize,
    _window: usize,
    cx: usize,
) {
    if data.is_null() {
        return;
    }
    for i in 0..6 {
        let magic = unsafe { data.add(i).read() };
        let target_ptr = unsafe { data.add(i + 1).read() };
        if magic == HANDLER_MAGIC && target_ptr != 0 {
            let target = unsafe { &*(target_ptr as *const crate::native_ui::ToggleTarget) };
            let _ = std::panic::catch_unwind(|| apply_toggle(target, cx));
            return;
        }
    }
}

#[repr(C)]
struct MacosSwitchHandlerVTable {
    drop: unsafe extern "C" fn(*mut usize),
    size: usize,
    align: usize,
    call_once: unsafe extern "C" fn(*const usize, usize, usize, usize),
    call_mut: unsafe extern "C" fn(*const usize, usize, usize, usize),
    call: unsafe extern "C" fn(*const usize, usize, usize, usize),
}

static SWITCH_HANDLER_VTABLE: MacosSwitchHandlerVTable = MacosSwitchHandlerVTable {
    drop: macos_button_handler_drop,
    size: 0x10,
    align: 8,
    call_once: macos_switch_handler_call,
    call_mut: macos_switch_handler_call,
    call: macos_switch_handler_call,
};

unsafe fn append_button(
    builders: &MacosBuilders,
    cur: &mut Slot,
    next: &mut Slot,
    id: &str,
    label: &str,
    target: &'static crate::native_ui::ToggleTarget,
) -> bool {
    let (Some(button_new), Some(on_click), Some(div_child_button)) = (
        builders.button_new,
        builders.button_on_click,
        builders.div_child_button,
    ) else {
        return false;
    };
    unsafe {
        let mut shared = Slot::new();
        let mut raw = Slot::new();
        let mut button = Slot::new();
        let label = bounded_text(label);
        macos_call_sret4(
            shared.p(),
            builders.shared_string,
            label.as_ptr() as usize,
            label.len(),
            0,
            0,
        );
        macos_call_sret4(
            raw.p(),
            button_new,
            id.as_ptr() as usize,
            id.len(),
            shared.p() as usize,
            0,
        );
        let target_ptr = target as *const _ as usize;
        let capture = [HANDLER_MAGIC, target_ptr, 0, 0];
        macos_call_sret4(
            button.p(),
            on_click,
            raw.p() as usize,
            capture.as_ptr() as usize,
            0,
            0,
        );
        let handler_offset = builders.button_handler_offset;
        if handler_offset == 0 {
            return false;
        }
        let rc = *(button.p().add(handler_offset) as *const *mut usize);
        if rc.is_null() {
            return false;
        }
        let words = rc as *const usize;
        let mut ours = false;
        for i in 0..6 {
            if words.add(i).read() == HANDLER_MAGIC && words.add(i + 1).read() == target_ptr {
                ours = true;
                break;
            }
        }
        if !ours {
            return false;
        }
        let vtable = if builders.button_on_click_capture_size == 0x10 {
            &BUTTON_HANDLER_VTABLE_10 as *const _ as usize
        } else {
            &BUTTON_HANDLER_VTABLE_20 as *const _ as usize
        };
        *(button.p().add(handler_offset + 8) as *mut usize) = vtable;
        macos_call_sret4(
            next.p(),
            div_child_button,
            cur.p() as usize,
            button.p() as usize,
            0,
            0,
        );
        std::mem::swap(cur, next);
    }
    true
}

unsafe fn append_switch(
    builders: &MacosBuilders,
    cur: &mut Slot,
    id: &str,
    label: &str,
    checked: bool,
    target: &'static crate::native_ui::ToggleTarget,
) -> bool {
    let (Some(switch_new), Some(on_change), Some(into_element), Some(append)) = (
        builders.switch_new,
        builders.switch_on_change,
        builders.switch_into_element,
        builders.element_append,
    ) else {
        return false;
    };
    unsafe {
        let mut id_shared = Slot::new();
        macos_call_sret4(
            id_shared.p(),
            builders.shared_string,
            id.as_ptr() as usize,
            id.len(),
            0,
            0,
        );
        let mut element_id = Slot::new();
        *element_id.p() = 2;
        std::ptr::copy_nonoverlapping(id_shared.p(), element_id.p().add(8), 0x18);

        let mut sw0 = Slot::new();
        macos_call_sret4(
            sw0.p(),
            switch_new,
            element_id.p() as usize,
            checked as usize,
            0,
            0,
        );

        if let Some(switch_label) = builders.switch_label {
            let label = bounded_text(label);
            let mut label_shared = Slot::new();
            let mut sw1 = Slot::new();
            macos_call_sret4(
                label_shared.p(),
                builders.shared_string,
                label.as_ptr() as usize,
                label.len(),
                0,
                0,
            );
            macos_call_sret4(
                sw1.p(),
                switch_label,
                sw0.p() as usize,
                label_shared.p() as usize,
                0,
                0,
            );
            std::mem::swap(&mut sw0, &mut sw1);
        }

        let target_ptr = target as *const _ as usize;
        let mut sw1 = Slot::new();
        macos_call_sret4(
            sw1.p(),
            on_change,
            sw0.p() as usize,
            HANDLER_MAGIC,
            target_ptr,
            0,
        );
        let handler_offset = builders.switch_handler_offset;
        if handler_offset == 0 {
            return false;
        }
        let rc = *(sw1.p().add(handler_offset) as *const *mut usize);
        if rc.is_null() {
            return false;
        }
        let words = rc as *const usize;
        let mut ours = false;
        for i in 0..6 {
            if words.add(i).read() == HANDLER_MAGIC && words.add(i + 1).read() == target_ptr {
                ours = true;
                break;
            }
        }
        if !ours {
            return false;
        }
        *(sw1.p().add(handler_offset + 8) as *mut usize) =
            &SWITCH_HANDLER_VTABLE as *const _ as usize;

        let mut element = Slot::new();
        macos_call_sret4(element.p(), into_element, sw1.p() as usize, 0, 0, 0);
        macos_call_sret4(
            std::ptr::null_mut(),
            append,
            cur.p() as usize,
            element.p() as usize,
            0,
            0,
        );
    }
    true
}

unsafe fn render_concrete_page(
    out: *mut u8,
    _state: usize,
    _window: usize,
    _cx_wrapper: usize,
    page: u8,
) -> bool {
    let Some(builders) = BUILDERS.get().and_then(Option::as_ref) else {
        return false;
    };
    unsafe {
        let mut cur = Slot::new();
        let mut next = Slot::new();
        macos_call_sret4(cur.p(), builders.div_new, builders.loc, 0, 0, 0);
        macos_call_sret4(next.p(), builders.div_flex, cur.p() as usize, 0, 0, 0);
        macos_call_sret4(cur.p(), builders.div_flex_col, next.p() as usize, 0, 0, 0);

        for item in page_items(page) {
            match item {
                PageItem::Text(text, style) => {
                    let text = bounded_text(&text);
                    let mut shared = Slot::new();
                    let mut element = Slot::new();
                    macos_call_sret4(
                        shared.p(),
                        builders.shared_string,
                        text.as_ptr() as usize,
                        text.len(),
                        0,
                        0,
                    );
                    macos_call_sret4(
                        element.p(),
                        builders.text_new,
                        style,
                        shared.p() as usize,
                        builders.loc,
                        0,
                    );
                    macos_call_sret4(
                        next.p(),
                        builders.div_child_text,
                        cur.p() as usize,
                        element.p() as usize,
                        0,
                        0,
                    );
                    std::mem::swap(&mut cur, &mut next);
                }
                PageItem::Button { id, label, target } => {
                    append_button(builders, &mut cur, &mut next, id, &label, target);
                }
                PageItem::Switch {
                    id,
                    label,
                    checked,
                    target,
                } => {
                    append_switch(builders, &mut cur, id, &label, checked, target);
                }
            }
        }

        std::ptr::copy_nonoverlapping(cur.p(), out, 0x88);
    }
    true
}

#[unsafe(no_mangle)]
unsafe extern "C" fn macos_concrete_render_impl(
    out: *mut u8,
    state: usize,
    _arg1: usize,
    _cx: usize,
    page: usize,
) -> *mut c_void {
    phoenix_plugin_runtime::set_active_settings_panel(page as u8);
    let ok = std::panic::catch_unwind(|| unsafe {
        render_concrete_page(out, state, _arg1, _cx, page as u8)
    })
    .unwrap_or(false);
    if ok {
        return out.cast();
    }
    let original = ORIGINAL_RENDER.load(Ordering::Relaxed);
    if original != 0 {
        unsafe { macos_call_sret4(out, original, state, _arg1, _cx, 0) };
        return out.cast();
    }
    std::ptr::null_mut()
}
