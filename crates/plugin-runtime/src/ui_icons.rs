//! Ashwing page icons. Persist stable names, never plugin-provided markup or paths.

use crate::localization::Language;

/// Navigation identity stays independent of both localised text and host panel IDs.
#[derive(Clone, Copy)]
pub struct SidebarEntry {
    id: &'static str,
    title_key: &'static str,
    svg: &'static str,
}

impl SidebarEntry {
    const fn new(id: &'static str, title_key: &'static str, svg: &'static str) -> Self {
        Self { id, title_key, svg }
    }

    pub fn title(self, language: Language) -> &'static str {
        language.lookup(self.title_key).unwrap_or(self.title_key)
    }

    pub fn icon(self) -> &'static str {
        self.svg
    }
}

pub const OVERVIEW: SidebarEntry = SidebarEntry::new(
    "ashwing",
    "nav.overview",
    include_str!("../../../docs/icons/ashwing.svg"),
);
pub const PLUGINS: SidebarEntry = SidebarEntry::new(
    "plugins",
    "nav.plugins",
    include_str!("../../../docs/icons/plugins.svg"),
);
pub const THEMES: SidebarEntry = SidebarEntry::new(
    "themes",
    "nav.themes",
    include_str!("../../../docs/icons/themes.svg"),
);
pub const UPDATER: SidebarEntry = SidebarEntry::new(
    "updater",
    "nav.updater",
    include_str!("../../../docs/icons/updater.svg"),
);
pub const CHANGELOG: SidebarEntry = SidebarEntry::new(
    "changelog",
    "nav.changelog",
    include_str!("../../../docs/icons/changelog.svg"),
);
pub const CLOUD: SidebarEntry = SidebarEntry::new(
    "cloud",
    "nav.cloud",
    include_str!("../../../docs/icons/cloud.svg"),
);
pub const BACKUP: SidebarEntry = SidebarEntry::new(
    "backup",
    "nav.backup",
    include_str!("../../../docs/icons/backup.svg"),
);

pub const SIDEBAR: &[SidebarEntry] =
    &[OVERVIEW, PLUGINS, THEMES, UPDATER, CHANGELOG, CLOUD, BACKUP];

/// Resolve a stored page icon name to its bundled, theme-relative SVG.
pub fn svg(name: &str) -> Option<&'static str> {
    SIDEBAR
        .iter()
        .find(|entry| entry.id == name)
        .map(|entry| entry.icon())
}

pub(crate) fn page_icon_id(value: &str) -> Option<&'static str> {
    let value = value.trim();
    SIDEBAR
        .iter()
        .find(|entry| value == entry.id || value == entry.icon().trim())
        .map(|entry| entry.id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sidebar_keeps_the_same_icons_when_switching_language() {
        for (entry, english, italian) in [
            (OVERVIEW, "Ashwing", "Ashwing"),
            (PLUGINS, "Plugins", "Plugin"),
            (THEMES, "Themes", "Temi"),
            (UPDATER, "Updater", "Aggiornamenti"),
            (CHANGELOG, "Changelog", "Novit\u{e0}"),
            (CLOUD, "Cloud", "Cloud"),
            (BACKUP, "Backup & Restore", "Backup e ripristino"),
        ] {
            assert_eq!(entry.title(Language::English), english);
            assert_eq!(entry.title(Language::Italian), italian);
            assert_eq!(page_icon_id(entry.icon()), Some(entry.id));
        }
    }
}

/// Original 2880 × 600 artwork, without text or example profile data.
pub const FIRST_LIGHT_PNG: &[u8] = include_bytes!("../../../docs/design/ashwing-first-light.png");

/// Resolve only built-in overview actions. Never load paths supplied by plugins.
pub fn action_svg(action: &str) -> Option<&'static str> {
    match action {
        "quickcss" => Some(include_str!("../../../docs/icons/quickcss.svg")),
        "reload" => Some(include_str!("../../../docs/icons/reload.svg")),
        "relaunch" => Some(include_str!("../../../docs/icons/relaunch.svg")),
        "open-config" => Some(include_str!("../../../docs/icons/open-config.svg")),
        "starter-theme" => Some(include_str!("../../../docs/icons/starter-theme.svg")),
        "view-source" => Some(include_str!("../../../docs/icons/view-source.svg")),
        _ => None,
    }
}

#[cfg(test)]
mod overview_tests {
    use super::*;

    #[test]
    fn bundled_overview_artwork() {
        for action in [
            "quickcss",
            "reload",
            "relaunch",
            "open-config",
            "starter-theme",
            "view-source",
        ] {
            let svg = action_svg(action).unwrap_or_else(|| panic!("missing {action}"));
            assert!(svg.contains("viewBox="));
            assert!(svg.contains("currentColor"));
            assert!(!svg.contains("<script"));
        }
        assert!(action_svg("unknown").is_none());
        assert_eq!(&FIRST_LIGHT_PNG[1..4], b"PNG");
        assert_eq!(&FIRST_LIGHT_PNG[16..20], &2880u32.to_be_bytes());
        assert_eq!(&FIRST_LIGHT_PNG[20..24], &600u32.to_be_bytes());
    }
}
