//! Presentation state for the native split panels. Filters are session-only:
//! changing a view must not write plugin settings or reload the theme.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use phoenix_plugin_runtime::config::RuntimeConfig;
use phoenix_plugin_runtime::manifest::{PluginManifest, SettingDef, SettingKind};
use phoenix_plugin_runtime::settings_engine::set_plugin_setting;
use serde_json::Value;

use super::search::{Search, compact};
use super::{
    Row, ToggleKind, action_row, intern, localized_current,
    localized_format, setting_truthy,
};

const OPTIONS: &[(&str, &str)] = &[
    ("view:plugins:enabled", "filters.enabled_only"),
    ("view:plugins:settings", "filters.with_settings"),
    ("view:plugins:tags", "tags.filter"),
    ("view:plugins:keywords", "plugins.keywords"),
    ("view:plugins:all", "filters.all_plugins"),
    ("view:catalog:all", "filters.all_catalog"),
    ("view:themes:enabled", "filters.enabled_only"),
    ("view:themes:online", "filters.online_only"),
    ("view:themes:all", "filters.all_themes"),
];
static SELECTED: Mutex<BTreeSet<&'static str>> = Mutex::new(BTreeSet::new());
const DETAILS: &str = "view:details:";
const TAG: &str = "view:tag:";
const KEYWORD: &str = "view:keyword:";

pub(super) fn toggle(action: &str) -> bool {
    let key = if let Some(&(key, _)) = OPTIONS.iter().find(|(key, _)| *key == action) {
        key
    } else if [DETAILS, TAG, KEYWORD]
        .iter()
        .any(|prefix| action.strip_prefix(prefix).is_some_and(|id| !id.is_empty()))
    {
        intern(action.to_owned())
    } else {
        return false;
    };
    if let Ok(mut state) = SELECTED.lock()
        && !state.remove(key)
    {
        state.insert(key);
    }
    true
}

pub(super) fn details(plugin: &Row) -> Row {
    let key = intern(format!("{DETAILS}{}", plugin.target.id));
    let label = intern(localized_format(
        "plugins.show_details",
        &[("name", plugin.label)],
    ));
    Row {
        checked: SELECTED.lock().is_ok_and(|state| state.contains(key)),
        ..action_row(key, label, "", key)
    }
}

fn option(key: &'static str) -> Row {
    let label = OPTIONS
        .iter()
        .find(|(id, _)| *id == key)
        .map_or(key, |(_, label)| *label);
    Row {
        checked: SELECTED.lock().is_ok_and(|state| state.contains(key)),
        ..action_row(key, localized_current(label), "", key)
    }
}

pub(super) fn visible(def: &SettingDef, all: &[SettingDef], saved: &serde_json::Value) -> bool {
    def.visible_if.is_empty()
        || all
            .iter()
            .find(|other| other.key == def.visible_if)
            .is_some_and(|other| setting_truthy(saved.get(&other.key).unwrap_or(&other.default)))
}

pub(super) fn value_hint(value: &str, secret: bool) -> String {
    let key = if !cfg!(windows) || !secret {
        "settings.editable_value"
    } else {
        "settings.read_only_value"
    };
    localized_format(key, &[("value", value)])
}

pub(super) fn choices(manifest: &PluginManifest, def: &SettingDef, saved: &Value) -> Vec<Row> {
    let selected = saved.get(&def.key).unwrap_or(&def.default).as_array();
    let name = if def.name.is_empty() {
        &def.key
    } else {
        &def.name
    };
    def.options
        .iter()
        .map(|opt| {
            // Values may contain separators, and the manifest can reorder options between clicks.
            let identity = serde_json::json!([manifest.id, def.key, opt.value]);
            let key = intern(format!("choice:{identity}"));
            let label = if opt.label.is_empty() {
                &opt.value
            } else {
                &opt.label
            };
            Row {
                checked: selected.is_some_and(|values| values.iter().any(|v| v == &opt.value)),
                ..action_row(key, intern(format!("{name} · {label}")), "", key)
            }
        })
        .collect()
}

pub(super) fn change_choice(
    cfg: &mut RuntimeConfig,
    manifest: &PluginManifest,
    key: &str,
    value: &str,
) -> Option<bool> {
    let def = manifest.settings.iter().find(|d| d.key == key)?;
    let saved = cfg.settings_for(&manifest.id);
    if def.kind != SettingKind::MultiSelect
        || !def.options.iter().any(|o| o.value == value)
        || !visible(def, &manifest.settings, &saved)
    {
        return None;
    }
    let mut values = match saved.get(key).unwrap_or(&def.default) {
        Value::Null => Vec::new(),
        Value::Array(items) => items.clone(),
        _ => return None,
    };
    let before = values.len();
    values.retain(|v| v != value);
    if before == values.len() {
        values.push(Value::String(value.into()));
    }
    set_plugin_setting(cfg, manifest, key, Value::Array(values)).ok()?;
    Some(def.requires_restart || manifest.restart)
}

pub(super) fn read_only(row: &Row) -> bool {
    !super::row_supported(row) || (row.target.kind == ToggleKind::Action && row.target.id == "noop")
}

fn plugin_child(row: &Row) -> bool {
    match row.target.kind {
        ToggleKind::Setting | ToggleKind::PluginUi => true,
        ToggleKind::Action => {
            row.target.id == "noop"
                || ["edit:", "sel:", "choice:", "pui:", "puisel:", "puitext:"]
                    .iter()
                    .any(|prefix| row.target.id.starts_with(prefix))
        }
        _ => false,
    }
}

fn tag_controls(input: &[Row], controls: &mut Vec<Row>) -> BTreeSet<String> {
    let mut tags = BTreeMap::new();
    for plugin in input.iter().filter(|r| r.target.kind == ToggleKind::Plugin) {
        for tag in &plugin.tags {
            let key = compact(tag);
            if !key.is_empty() {
                tags.entry(key).or_insert(tag.trim());
            }
        }
    }
    let mut selected = BTreeSet::new();
    if !tags.is_empty() {
        let filter = option("view:plugins:tags");
        let enabled = filter.checked;
        controls.push(filter);
        if enabled {
            for (tag, label) in tags {
                let id = intern(format!("{TAG}{tag}"));
                let checked = SELECTED.lock().is_ok_and(|state| state.contains(id));
                if checked {
                    selected.insert(tag);
                }
                controls.push(Row {
                    checked,
                    ..action_row(id, label, "", id)
                });
            }
        }
    }
    selected
}

// Offer common terms from package names/IDs when free typing isn't available.
// Never build suggestions from saved settings, descriptions or action labels.
fn keyword_query(input: &[Row], controls: &mut Vec<Row>) -> String {
    let mut counts = BTreeMap::<String, BTreeSet<&str>>::new();
    for row in input {
        let (id, name) = if row.target.kind == ToggleKind::Plugin {
            (row.target.id, row.label)
        } else if let Some(id) = row.target.id.strip_prefix("catalog-install:") {
            (id, id)
        } else {
            continue;
        };
        for word in name.split(|c: char| !c.is_alphanumeric()) {
            if word.chars().count() >= 3 {
                counts.entry(compact(word)).or_default().insert(id);
            }
        }
    }
    let mut common: Vec<_> = counts
        .into_iter()
        .filter(|(_, ids)| ids.len() > 1)
        .collect();
    if common.is_empty() {
        return String::new();
    }
    let filter = option("view:plugins:keywords");
    let active = filter.checked;
    controls.push(filter);
    if !active {
        return String::new();
    }
    common.sort_by_key(|(_, ids)| std::cmp::Reverse(ids.len()));
    let mut words = Vec::new();
    for (word, _) in common.into_iter().take(8) {
        let id = intern(format!("{KEYWORD}{word}"));
        let checked = SELECTED.lock().is_ok_and(|state| state.contains(id));
        let label = intern(word);
        if checked {
            words.push(label);
        }
        controls.push(Row {
            checked,
            ..action_row(id, label, "", id)
        });
    }
    words.join(" ")
}

#[derive(Default)]
pub(super) struct Plugins<'a> {
    pub(super) installed: Vec<&'a [Row]>,
    pub(super) catalog: Vec<&'a Row>,
    pub(super) total: usize,
    pub(super) enabled: usize,
    pub(super) matched: usize,
    pub(super) catalog_matches: usize,
}

impl<'a> Plugins<'a> {
    // load_rows emits each plugin followed by its own settings and contributed UI.
    // Filter and limit whole groups, never individual children.
    fn collect(
        mut input: &'a [Row],
        query: &str,
        enabled: bool,
        settings: bool,
        tags: &BTreeSet<String>,
    ) -> Self {
        let mut result = Self::default();
        let search = Search::new(query);
        let mut packages = Vec::new();
        while let Some((row, rest)) = input.split_first() {
            if row.target.kind != ToggleKind::Plugin {
                if row.target.id.starts_with("catalog-install:") {
                    packages.push(row);
                } else {
                    result.catalog.push(row);
                }
                input = rest;
                continue;
            }
            let len = 1 + rest.iter().take_while(|child| plugin_child(child)).count();
            let (group, next) = input.split_at(len);
            input = next;
            result.total += 1;
            result.enabled += usize::from(row.checked);
            if enabled && !row.checked || settings && len == 1 {
                continue;
            }
            if tags.is_empty() || row.tags.iter().any(|tag| tags.contains(&compact(tag))) {
                result.installed.push(group);
            }
        }
        result.installed = search.ranked(result.installed, |group| *group);
        result.matched = result.installed.len();
        let packages = search.ranked(packages, |r| std::slice::from_ref(*r));
        result.catalog_matches = packages.len();
        result.catalog.extend(packages);
        result
    }
}

fn limit_results<T>(items: &mut Vec<T>, limit: usize, key: &'static str, controls: &mut Vec<Row>) {
    if items.len() > limit {
        let all = option(key);
        if !all.checked {
            items.truncate(limit);
        }
        controls.push(all);
    }
}

pub(super) fn plugins<'a>(input: &'a [Row], query: &str) -> (Vec<Row>, Plugins<'a>) {
    let enabled = option("view:plugins:enabled");
    let settings = option("view:plugins:settings");
    let (only_enabled, with_settings) = (enabled.checked, settings.checked);
    let mut controls = vec![enabled, settings];
    let keywords = if cfg!(windows) && query.trim().is_empty() {
        keyword_query(input, &mut controls)
    } else {
        String::new()
    };
    let query = if keywords.is_empty() {
        query
    } else {
        &keywords
    };
    let tags = tag_controls(input, &mut controls);
    let mut data = Plugins::collect(input, query, only_enabled, with_settings, &tags);
    limit_results(&mut data.installed, 24, "view:plugins:all", &mut controls);
    limit_results(&mut data.catalog, 24, "view:catalog:all", &mut controls);
    (controls, data)
}

pub(super) fn themes<'a>(input: &'a [Row], query: &str, limit: usize) -> (Vec<Row>, Vec<&'a Row>) {
    let enabled = option("view:themes:enabled");
    let online = option("view:themes:online");
    let search = Search::new(query);
    let candidates = input.iter().filter(|row| {
        (!enabled.checked || row.checked)
            && (!online.checked || row.target.id.starts_with("online/"))
    });
    let mut found = search.ranked(candidates, |r| std::slice::from_ref(*r));
    let mut controls = vec![enabled, online];
    limit_results(&mut found, limit, "view:themes:all", &mut controls);
    (controls, found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_ui::target;
    use serde_json::json;

    fn row(kind: ToggleKind, key: &'static str, label: &'static str, checked: bool) -> Row {
        Row {
            checked,
            target: target(kind, key),
            ..action_row(key, label, "", "noop")
        }
    }

    #[test]
    fn settings_visibility_follows_plugin_identity_not_label_or_enabled_state() {
        let first = row(ToggleKind::Plugin, "calendar", "Calendar", false);
        let other = row(ToggleKind::Plugin, "other-calendar", "Calendar", true);
        let control = details(&first);
        assert!(!control.checked);
        super::super::run_action(control.target.id);
        assert!(details(&first).checked);
        assert!(!details(&other).checked);
        assert!(!first.checked);
        let renamed = row(ToggleKind::Plugin, "calendar", "Agenda", true);
        assert!(details(&renamed).checked);
        super::super::run_action(details(&renamed).target.id);
        assert!(!details(&first).checked);
    }

    #[test]
    fn search_combines_metadata_and_setting_words_but_not_different_plugins() {
        let mut parent = row(ToggleKind::Plugin, "night-clock", "Night Clock", true);
        parent.author = Some("Ada");
        parent.tags = vec!["Time_Zone"];
        let input = [
            parent,
            row(
                ToggleKind::Setting,
                "night-clock/show",
                "Show Seconds",
                false,
            ),
            row(ToggleKind::Plugin, "calendar", "Calendar", true),
        ];
        for query in [
            "nightclock",
            "CLOCK night",
            "Ada time-zone",
            "seconds NIGHT_clock",
        ] {
            let result = Plugins::collect(&input, query, false, false, &BTreeSet::new());
            assert_eq!(result.installed.len(), 1, "{query}");
            assert_eq!(result.installed[0].len(), 2);
        }
        assert!(
            Plugins::collect(&input, "Calendar seconds", false, false, &BTreeSet::new())
                .installed
                .is_empty()
        );
    }

    #[test]
    fn relevance_beats_list_order_and_typos_are_bounded() {
        let mut description = row(ToggleKind::Plugin, "tools", "Tools", true);
        description.description = "Includes an agenda";
        let mut exact = row(ToggleKind::Plugin, "planner", "Agenda", true);
        exact.author = Some("Niccolò");
        let input = [
            row(ToggleKind::Plugin, "ag", "Aganda", true),
            description,
            row(ToggleKind::Plugin, "today", "Agenda Today", true),
            exact,
        ];
        let names = |query: &str| {
            Plugins::collect(&input, query, false, false, &BTreeSet::new())
                .installed
                .iter()
                .map(|group| group[0].label)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            names("agenda"),
            ["Agenda", "Agenda Today", "Tools", "Aganda"]
        );
        for query in [
            "niccolo agneda",
            "niccolo agnda",
            "niccolo agendaa",
            "niccolo agenta",
        ] {
            assert_eq!(names(query), ["Agenda"], "{query}");
        }
        assert_eq!(names("NICCOLO\u{300}"), ["Agenda"]);
        assert!(names("niccolo agxxda").is_empty());
        assert!(names("tol").is_empty());
        assert_eq!(names("  "), ["Aganda", "Tools", "Agenda Today", "Agenda"]);
    }

    #[test]
    fn tag_switches_combine_with_queries_and_cannot_leave_a_stale_filter() {
        let mut clock = row(ToggleKind::Plugin, "clock", "Clock", true);
        clock.tags = vec!["Time_zone"];
        let mut timer = row(ToggleKind::Plugin, "timer", "Timer", false);
        timer.tags = vec!["Time-Zone", "alerts"];
        let third = row(ToggleKind::Plugin, "other", "Other", true);
        let input = [clock, timer, third];
        toggle("view:plugins:tags");
        let (options, _) = plugins(&input, "");
        assert_eq!(
            options
                .iter()
                .filter(|r| r.target.id.starts_with(TAG))
                .count(),
            2
        );
        toggle("view:tag:alerts");
        assert_eq!(plugins(&input, "").1.matched, 1);
        assert_eq!(plugins(&input, "clock").1.matched, 0);
        assert_eq!(plugins(&input[..1], "").1.matched, 1);
        toggle("view:tag:timezone");
        assert_eq!(plugins(&input, "").1.matched, 2);
        toggle("view:plugins:tags");
        assert_eq!(plugins(&input, "").1.matched, 3);
        toggle("view:tag:alerts");
        toggle("view:tag:timezone");
    }

    #[test]
    #[cfg(windows)]
    fn windows_keyword_switches_search_installed_and_catalog_without_tags() {
        let input = [
            row(ToggleKind::Plugin, "send-guard", "Send Guard", true),
            row(ToggleKind::Plugin, "text-tools", "Text Tools", true),
            row(ToggleKind::Action, "catalog-refresh", "Refresh", false),
            row(
                ToggleKind::Action,
                "catalog-install:send-delay",
                "Install Delay",
                false,
            ),
            row(
                ToggleKind::Action,
                "catalog-install:link-guard",
                "Install Shield",
                false,
            ),
        ];
        assert!(toggle("view:plugins:keywords"));
        let (controls, _) = plugins(&input, "");
        let words: Vec<_> = controls
            .iter()
            .filter(|r| r.id.starts_with(KEYWORD))
            .collect();
        assert_eq!(words.len(), 2);
        assert!(toggle("view:keyword:guard"));
        let (_, filtered) = plugins(&input, "");
        assert_eq!((filtered.matched, filtered.catalog_matches), (1, 1));
        assert_eq!(filtered.catalog[0].label, "Refresh");
        assert_eq!(filtered.catalog[1].label, "Install Shield");
        assert!(toggle("view:keyword:send"));
        let (_, both) = plugins(&input, "");
        assert_eq!((both.matched, both.catalog_matches), (1, 0));
        assert!(toggle("view:plugins:keywords"));
        let (_, all) = plugins(&input, "");
        assert_eq!((all.matched, all.catalog_matches), (2, 2));
        toggle("view:keyword:guard");
        toggle("view:keyword:send");
    }

    #[test]
    fn search_ignores_saved_setting_values() {
        let mut setting = row(ToggleKind::Action, "edit:clock/label", "Label", false);
        setting.description = "Custom label (value: example)";
        let input = [row(ToggleKind::Plugin, "clock", "Clock", true), setting];
        assert_eq!(plugins(&input, "label").1.matched, 1);
        assert_eq!(plugins(&input, "example").1.matched, 0);
    }

    #[test]
    fn settings_follow_parent_through_filters_and_catalog_is_separate() {
        let data = [
            row(ToggleKind::Plugin, "clock", "Clock", true),
            row(ToggleKind::Setting, "clock/seconds", "Seconds", false),
            row(ToggleKind::Action, "puitext:clock/zone", "Time zone", false),
            row(ToggleKind::Plugin, "other", "Other", false),
            row(ToggleKind::Action, "catalog-refresh", "Refresh", false),
            row(
                ToggleKind::Action,
                "catalog-install:calendar",
                "Calendar",
                false,
            ),
        ];
        let filtered = Plugins::collect(&data, " zone ", true, true, &BTreeSet::new());
        assert_eq!((filtered.total, filtered.enabled), (2, 1));
        assert_eq!(filtered.installed.len(), 1);
        assert_eq!(filtered.installed[0].len(), 3);
        assert_eq!(filtered.installed[0][0].label, "Clock");
        assert_eq!(filtered.catalog.len(), 1);
        let all = Plugins::collect(&data, "", false, false, &BTreeSet::new());
        assert_eq!(all.installed[1].len(), 1);
        assert_eq!(all.catalog.len(), 2);
    }

    #[test]
    fn plugin_limit_never_orphans_the_last_plugins_settings() {
        let mut input = vec![row(ToggleKind::Plugin, "a", "A", true); 24];
        input.push(row(ToggleKind::Setting, "a/x", "X", false));
        input.push(row(ToggleKind::Plugin, "b", "B", false));
        let (filters, list) = plugins(&input, "");
        assert_eq!(list.total, 25);
        assert_eq!(list.installed.len(), 24);
        assert_eq!(list.installed[23].len(), 2);
        assert!(filters.iter().any(|r| r.target.id == "view:plugins:all"));
    }

    #[test]
    fn conditional_settings_respect_defaults_overrides_and_missing_controllers() {
        let defs: Vec<SettingDef> = serde_json::from_value(json!([
            {"key":"enabled", "type":"boolean", "default":true},
            {"key":"detail", "type":"string", "visible_if":"enabled"},
            {"key":"unknown", "type":"boolean", "visible_if":"missing"}
        ]))
        .unwrap();
        assert!(visible(&defs[1], &defs, &json!({})));
        assert!(!visible(&defs[1], &defs, &json!({"enabled":false})));
        assert!(!visible(&defs[2], &defs, &json!({"missing":true})));
    }

    #[test]
    fn choice_changes_preserve_other_values_and_reject_stale_controls() {
        let mut manifest: PluginManifest = serde_json::from_value(json!({
            "id":"test", "name":"Test", "version":"1",
            "settings":[{"key":"places","type":"multi_select","default":["a"],
                "requires_restart":true,
                "options":[{"label":"First","value":"a"},{"label":"Second","value":"b:/"}]}]
        }))
        .unwrap();
        let mut config = RuntimeConfig::default();
        let initial = choices(&manifest, &manifest.settings[0], &json!({}));
        assert!(initial[0].checked);
        assert!(!initial[1].checked);
        manifest.settings[0].options.reverse();
        let reordered = choices(&manifest, &manifest.settings[0], &json!({}));
        assert_eq!(initial[1].id, reordered[0].id);
        assert_eq!(
            change_choice(&mut config, &manifest, "places", "b:/"),
            Some(true)
        );
        assert_eq!(config.settings_for("test")["places"], json!(["a", "b:/"]));
        assert_eq!(
            change_choice(&mut config, &manifest, "places", "a"),
            Some(true)
        );
        assert_eq!(
            change_choice(&mut config, &manifest, "places", "removed"),
            None
        );
        assert_eq!(config.settings_for("test")["places"], json!(["b:/"]));
    }

    #[test]
    fn themes_match_authors_and_filters_do_not_change_plugin_preferences() {
        let mut online = row(ToggleKind::Theme, "online/a.css", "Dawn", true);
        online.author = Some("Artist");
        let data = [
            online,
            row(ToggleKind::Theme, "online/b.css", "B", false),
            row(ToggleKind::Theme, "local.json", "Local", true),
        ];
        assert_eq!(themes(&data, "artist", 12).1.len(), 1);
        assert!(toggle("view:themes:online"));
        assert!(toggle("view:themes:enabled"));
        let (_, matches) = themes(&data, "", 12);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].label, "Dawn");
        assert!(!option("view:plugins:enabled").checked);
        toggle("view:themes:enabled");
        toggle("view:themes:online");
        assert!(!toggle("view:unknown"));
    }

    #[cfg(windows)]
    #[test]
    fn windows_supports_local_edits_and_keeps_credentials_read_only() {
        assert!(super::super::action_supported("search-focus"));
        assert!(super::super::action_supported("theme-url-focus"));
        assert!(!super::super::action_supported("token-edit"));
        for id in ["edit:p/key", "puitext:p/key"] {
            let field = action_row("field", "Field", "", id);
            assert!(!read_only(&field));
            assert!(super::super::row_supported(&field));
        }
        assert!(!read_only(&row(
            ToggleKind::Setting,
            "p/flag",
            "Flag",
            true
        )));
    }
}
