//! Shared Ashwing settings for the overview and the individual settings pages.

#[cfg(windows)]
pub(super) mod windows;

use phoenix_plugin_runtime::config::RuntimeConfig;
use phoenix_plugin_runtime::localization::{Language, format_key};
use phoenix_plugin_runtime::notifications::{
    NotificationCenter, NotificationSeverity, unread_count,
};

use phoenix_plugin_runtime::profiles::DEFAULT_PROFILE;

use super::{
    Button,
    PATCHER_PAGE, Row, SPLIT_STYLE_BODY, SPLIT_STYLE_SMALL, SPLIT_STYLE_TITLE, SplitColumn,
    ToggleKind, action_row, backup_auto_export_enabled, catalog_auto_refresh_enabled,
    catalog_auto_update_enabled, cloud_auto_sync_enabled, enabled_themes, intern, localized,
    quickcss_enabled, rows, snapshot, target, updater_auto_check_enabled,
};

// Passed through the host's spacing scale, not physical pixels.
pub(super) const SECTION_GAP: u8 = 24;
const ROW_GAP: u8 = 16;
const LABEL_GAP: u8 = 4;
pub(super) const ACTION_COLUMNS: usize = 3;

/// The six overview quick actions, in preview order (two rows of three).
pub(super) const QUICK_ACTIONS: &[Button] = &[
    Button {
        id: "phx-qa-quickcss",
        label: "Edit QuickCSS",
        action: "quickcss",
    },
    Button {
        id: "phx-qa-reload",
        label: "Reload Plugins",
        action: "reload",
    },
    Button {
        id: "phx-qa-relaunch",
        label: "Relaunch Discord",
        action: "relaunch",
    },
    Button {
        id: "phx-qa-config",
        label: "Open Settings Folder",
        action: "open-config",
    },
    Button {
        id: "phx-qa-starter",
        label: "Create Starter Theme",
        action: "starter-theme",
    },
    Button {
        id: "phx-qa-source",
        label: "View Source Code",
        action: "view-source",
    },
];

#[derive(Clone, Copy)]
pub(super) enum Preference {
    Italian,
    QuickCss,
    UpdateCheck,
    CatalogRefresh,
    PluginUpdates,
    Backup,
    CloudSync,
}

impl Preference {
    pub(super) fn row(self, config: &RuntimeConfig) -> Row {
        let (id, key, label, hint, checked) = match self {
            Self::Italian => {
                return Row {
                    checked: Language::parse(&config.language) == Language::Italian,
                    ..action_row(
                        "phoenix-overview-italian",
                        localized(&config.language, "overview.italian"),
                        localized(&config.language, "overview.language_hint"),
                        "language-cycle",
                    )
                };
            }
            Self::QuickCss => (
                "phoenix-setting-quickcss",
                "quickcss",
                "quickcss.enable.label",
                "quickcss.enable.description",
                quickcss_enabled(config),
            ),
            Self::UpdateCheck => (
                "phoenix-update-auto-check",
                "updater.auto_check",
                "overview.check_updates",
                "overview.check_updates_hint",
                updater_auto_check_enabled(config),
            ),
            Self::CatalogRefresh => (
                "phoenix-catalog-auto-refresh",
                "catalog.auto_refresh",
                "overview.refresh_catalog",
                "overview.refresh_catalog_hint",
                catalog_auto_refresh_enabled(config),
            ),
            Self::PluginUpdates => (
                "phoenix-catalog-auto-update",
                "catalog.auto_update",
                "overview.update_plugins",
                "overview.update_plugins_hint",
                catalog_auto_update_enabled(config),
            ),
            Self::Backup => (
                "phoenix-backup-auto",
                "backup.auto_export",
                "overview.backup_daily",
                "overview.backup_daily_hint",
                backup_auto_export_enabled(config),
            ),
            Self::CloudSync => (
                "phoenix-cloud-auto-sync",
                "cloud.auto_sync",
                "overview.cloud_sync",
                "overview.cloud_sync_hint",
                cloud_auto_sync_enabled(config),
            ),
        };
        Row {
            id,
            label: localized(&config.language, label),
            description: localized(&config.language, hint),
            checked,
            target: target(ToggleKind::PatcherSetting, key),
            tags: Vec::new(),
            has_settings: false,
            author: None,
            links: Vec::new(),
        }
    }
}

pub(super) fn notifications(center: &NotificationCenter, lang: &str) -> Row {
    let unread = unread_count(center);
    let attention = center
        .notifications
        .iter()
        .filter(|n| {
            !n.read
                && matches!(
                    n.severity,
                    NotificationSeverity::Error | NotificationSeverity::ActionRequired
                )
        })
        .count();
    let hint = if center.do_not_disturb {
        intern(format_key(
            lang,
            "overview.muted",
            &[("count", &unread.to_string())],
        ))
    } else if unread == 0 {
        localized(lang, "overview.caught_up")
    } else {
        let key = if attention == 0 {
            "overview.unread_count"
        } else {
            "overview.attention"
        };
        intern(format_key(
            lang,
            key,
            &[
                ("count", &unread.to_string()),
                ("attention", &attention.to_string()),
            ],
        ))
    };
    Row {
        checked: center.do_not_disturb,
        ..action_row(
            "phoenix-overview-dnd",
            localized(lang, "overview.dnd"),
            hint,
            "notifications-dnd",
        )
    }
}

pub(super) struct Summary {
    plugins: Option<(usize, usize)>,
    errors: usize,
    themes: usize,
}

impl Summary {
    pub(super) fn current(config: &RuntimeConfig) -> Self {
        let themes = enabled_themes(config).len();
        let current = snapshot().try_lock().ok();
        let plugins = current
            .as_ref()
            .and_then(|s| s.status.as_ref())
            .map(|s| (s.loaded_plugins, s.total_plugins));
        let errors = current.as_ref().map_or(0, |s| {
            s.plugins.iter().filter(|p| p.error.is_some()).count()
        });
        Self {
            plugins,
            errors,
            themes,
        }
    }

    pub(super) fn error_notice(&self, lang: &str) -> Option<String> {
        (self.errors > 0).then(|| {
            format_key(
                lang,
                "overview.plugin_errors",
                &[("count", &self.errors.to_string())],
            )
        })
    }

    pub(super) fn activity(&self, lang: &str) -> String {
        let (key, plugins) = match self.plugins {
            Some((loaded, total)) => ("overview.activity", format!("{loaded}/{total}")),
            None => ("overview.activity_unknown", String::new()),
        };
        format_key(
            lang,
            key,
            &[("plugins", &plugins), ("themes", &self.themes.to_string())],
        )
    }
}

pub(super) const GENERAL: &[Preference] = &[Preference::QuickCss, Preference::Italian];

pub(super) fn profile_line(config: &RuntimeConfig) -> String {
    let name = match config.active_profile.as_str() {
        DEFAULT_PROFILE => "Default",
        name => name,
    };
    format_key(
        &config.language,
        "overview.active_profile",
        &[("name", name)],
    )
}

pub(super) fn version_line() -> String {
    format!(
        "{} {}",
        phoenix_plugin_runtime::localization::APP_NAME,
        phoenix_updater::current_version()
    )
}

pub(super) const SECTIONS: &[(&str, &[Preference])] = &[
    (
        "overview.updates",
        &[
            Preference::UpdateCheck,
            Preference::CatalogRefresh,
            Preference::PluginUpdates,
        ],
    ),
    (
        "overview.data",
        &[Preference::Backup, Preference::CloudSync],
    ),
];

fn split_action_label(lang: &str, button: &Button) -> &'static str {
    let key = if button.action == "open-config" {
        "overview.settings_folder"
    } else {
        super::legacy_text_key(button.label)
    };
    localized(lang, key)
}

impl SplitColumn<'_> {
    unsafe fn append_quick_actions(&mut self, buttons: &[Button]) -> bool {
        let mut added = false;
        for button in buttons {
            let label = if cfg!(windows) {
                split_action_label(super::ui_language(), button)
            } else {
                button.label
            };
            let row = action_row(button.id, label, "", button.action);
            added |= unsafe { self.switch_row(&row) };
        }
        added
    }

    unsafe fn preference(&mut self, row: &Row) {
        unsafe {
            let mut item = Self::layout(self.b, false, LABEL_GAP);
            if !item.switch_row(row) {
                let state = if row.checked {
                    "overview.on"
                } else {
                    "overview.off"
                };
                item.text(
                    &format!("{}: {}", row.label, super::localized_current(state)),
                    SPLIT_STYLE_BODY,
                );
            }
            if !row.description.is_empty() {
                item.text(row.description, SPLIT_STYLE_SMALL);
            }
            self.group(item);
        }
    }

    pub(super) unsafe fn overview(&mut self, config: &RuntimeConfig) {
        let lang = &config.language;
        let summary = Summary::current(config);
        unsafe {
            let header_gap = if cfg!(windows) { SECTION_GAP } else { LABEL_GAP };
            let mut header = Self::layout(self.b, false, header_gap);
            header.text(localized(lang, "app.title"), SPLIT_STYLE_TITLE);
            header.text(&profile_line(config), SPLIT_STYLE_BODY);
            header.text(&summary.activity(lang), SPLIT_STYLE_SMALL);
            #[cfg(windows)]
            let mut header = {
                // Reserve top and bottom insets with ordinary flex gaps. The text
                // remains readable and accessible even without the illustration.
                let mut frame = Self::layout(self.b, false, SECTION_GAP);
                frame.group(Self::new(self.b));
                frame.group(header);
                frame.group(Self::new(self.b));
                windows::attach(config, &summary);
                frame
            };
            if let Some(message) = summary.error_notice(lang) {
                header.text(&message, SPLIT_STYLE_SMALL);
            }
            self.group(header);

            // Only show the section when the host can attach action handlers.
            let mut actions = Self::layout(self.b, false, 8);
            // Full-width switch rows share the space of a horizontal flex
            // container. Keep the single column on hosts without that layout.
            let has_actions = if cfg!(windows)
                && self.b.switch_row_width.is_some()
                && self.b.switch_row_justify.is_some()
            {
                let mut added = false;
                for buttons in QUICK_ACTIONS.chunks(ACTION_COLUMNS) {
                    let mut line = Self::layout(self.b, true, 8);
                    if line.append_quick_actions(buttons) {
                        actions.group(line);
                        added = true;
                    }
                }
                added
            } else {
                actions.append_quick_actions(QUICK_ACTIONS)
            };
            if has_actions {
                let mut section = Self::layout(self.b, false, ROW_GAP);
                section.text(localized(lang, "overview.quick_actions"), SPLIT_STYLE_TITLE);
                section.group(actions);
                self.group(section);
            }

            let mut general = Self::layout(self.b, false, ROW_GAP);
            general.text(localized(lang, "overview.general"), SPLIT_STYLE_TITLE);
            for setting in GENERAL {
                general.preference(&setting.row(config));
            }
            self.group(general);

            for &(title, settings) in SECTIONS {
                let mut section = Self::layout(self.b, false, ROW_GAP);
                section.text(localized(lang, title), SPLIT_STYLE_TITLE);
                for setting in settings {
                    section.preference(&setting.row(config));
                }
                self.group(section);
            }
            let mut notifications = Self::layout(self.b, false, ROW_GAP);
            notifications.text(localized(lang, "nav.notifications"), SPLIT_STYLE_TITLE);
            for row in rows(PATCHER_PAGE) {
                notifications.preference(&row);
            }
            self.group(notifications);
            self.text(&version_line(), SPLIT_STYLE_SMALL);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn overview_actions_keep_their_targets_in_both_languages() {
        let expected = [
            "quickcss", "reload", "relaunch", "open-config", "starter-theme", "view-source",
        ];
        assert_eq!(QUICK_ACTIONS.len(), expected.len());
        for (button, action) in QUICK_ACTIONS.iter().zip(expected) {
            assert_eq!(button.action, action);
            let key = super::super::legacy_text_key(button.label);
            assert_eq!(localized("en", key), button.label);
            assert_ne!(localized("it", key), button.label);
        }
    }

    #[test]
    fn profile_label_preserves_custom_names() {
        let mut config = RuntimeConfig::default();
        config.language = "it".into();
        assert_eq!(profile_line(&config), "Profilo attivo: Default");
        config.active_profile = "studio".into();
        assert_eq!(profile_line(&config), "Profilo attivo: studio");
    }

    #[test]
    fn missing_runtime_is_not_reported_as_zero_plugins() {
        let mut summary = Summary {
            plugins: None,
            errors: 0,
            themes: 2,
        };
        assert_eq!(
            summary.activity("it"),
            "Plugin non disponibili · Temi attivi: 2"
        );
        assert!(summary.error_notice("it").is_none());
        summary.plugins = Some((0, 0));
        assert_eq!(
            summary.activity("it"),
            "Plugin caricati: 0/0 · Temi attivi: 2"
        );
        summary.plugins = Some((3, 5));
        summary.errors = 1;
        assert_eq!(
            summary.activity("en"),
            "Plugins loaded: 3/5 · Enabled themes: 2"
        );
        assert!(summary.error_notice("it").unwrap().contains("1"));
    }

    #[test]
    fn update_preferences_are_independent_and_follow_saved_values() {
        let mut config = RuntimeConfig::default();
        assert!(Preference::CatalogRefresh.row(&config).checked);
        assert!(!Preference::PluginUpdates.row(&config).checked);
        config.set_patcher_value("catalog.auto_refresh", json!(false));
        config.set_patcher_value("catalog.auto_update", json!(true));
        config.language = "it".into();
        assert!(!Preference::CatalogRefresh.row(&config).checked);
        assert!(Preference::PluginUpdates.row(&config).checked);
        assert!(Preference::UpdateCheck.row(&config).checked);
        assert!(!Preference::CloudSync.row(&config).checked);
        let italian = Preference::Backup.row(&config);
        config.language = "en".into();
        let english = Preference::Backup.row(&config);
        assert_eq!(italian.target.id, english.target.id);
        assert_ne!(italian.label, english.label);
        config.set_patcher_value(english.target.id, json!(true));
        assert!(Preference::Backup.row(&config).checked);
    }

    #[test]
    fn notification_summary_only_counts_unread_items_and_never_shows_bodies() {
        let mut center: NotificationCenter = serde_json::from_value(json!({
            "notifications": [
                {"id":"old", "created_at":1, "title":"Old", "read":true, "severity":"error"},
                {"id":"new", "created_at":2, "title":"New", "severity":"action_required", "body":"private"},
                {"id":"info", "created_at":3, "title":"Info"}
            ]
        })).unwrap();
        assert_eq!(
            notifications(&center, "en").description,
            "Unread: 2 · Needs attention: 1"
        );
        center.do_not_disturb = true;
        let muted = notifications(&center, "it");
        assert!(muted.checked);
        assert!(muted.description.ends_with("Da leggere: 2"));
        assert!(!muted.description.contains("private"));
    }
}
