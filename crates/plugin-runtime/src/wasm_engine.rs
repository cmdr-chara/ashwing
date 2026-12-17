//! WebAssembly plugin engine (wasmi).
//!
//! Modules are limited to 16 MiB of bytecode/text, 32 MiB of linear memory and
//! bounded per-call fuel. ABI v1 — modules may be binary `.wasm` or text `.wat`
//! (wasmi parses both).
//!
//! Required exports: `memory`, `phoenix_alloc(size: i32) -> i32`.
//! Optional exports: `phoenix_init()`, `phoenix_free(ptr,len)`,
//! `phoenix_onunload()` (cleanup before the instance is dropped),
//! `phoenix_on_event(topic_ptr, topic_len, payload_ptr, payload_len) -> i32`
//! (return 0 = pass, 1 = drop; modify is not part of v1).
//! Optional ABI v2:
//! `phoenix_on_event2(topic_ptr, topic_len, payload_ptr, payload_len, buf, cap) -> i32`
//! writes a JSON hook result into `buf` and returns its length (`{"action":"drop"}`
//! or `{"action":"modify","payload":...}`); 0/negative means pass.
//!
//! Imports in namespace `env`, all pointer/length pairs into guest memory:
//! - `phoenix_log(ptr, len)` — append a line to the plugin log.
//! - `phoenix_subscribe(ptr, len)` — subscribe to an event topic; a trailing
//!   `*` makes it a prefix filter (e.g. `gateway:*`). `gateway:*` topics
//!   require the `gateway` permission.
//! - `phoenix_unsubscribe(ptr, len) -> i32` — remove one subscription; 0 when
//!   one existed, -1 otherwise.
//! - `phoenix_config(buf, cap) -> i32` — write the settings JSON into buf,
//!   returning the length needed (nothing is written when it exceeds cap).
//! - `phoenix_settings_set(req_ptr, req_len, buf, cap) -> i32` — validate and
//!   persist one manifest or dynamic setting, with the same JSON reply shape as
//!   `phoenix.settings.set` for JS plugins.
//! - `phoenix_settings_values(buf, cap) -> i32` — write current dynamic values
//!   JSON into buf.
//! - `phoenix_settings_define(req_ptr, req_len, buf, cap) -> i32` — define
//!   dynamic settings rows and values with the canonical JavaScript schema;
//!   returns `{ok:true,values}` or `{error}`. Requires `ui`.
//! - `phoenix_host(buf, cap) -> i32` — write host metadata JSON (`os`, `arch`,
//!   `runtimeVersion`, `language`, plugins and themes) into buf.
//! - `phoenix_storage_get(key_ptr, key_len, buf, cap) -> i32` — same buffer
//!   convention; -1 when the `storage` permission is missing or the key is
//!   absent.
//! - `phoenix_storage_set(key_ptr, key_len, val_ptr, val_len) -> i32` — 0 on
//!   success, -1 when denied.
//! - `phoenix_storage_remove(key_ptr, key_len) -> i32` — 0 when a key was
//!   removed, -1 when absent or denied.
//! - `phoenix_storage_clear()` — erase the module's whole store when the
//!   storage permission is granted.
//! - `phoenix_storage_keys(buf, cap) -> i32` — write the JSON key array using
//!   the usual buffer convention; requires `storage`.
//! - `phoenix_http(req_ptr, req_len, buf, cap) -> i32` — same JSON request
//!   shape as `phoenix.http` for JS plugins; requires the `http` permission.
//! - `phoenix_messages(req_ptr, req_len, buf, cap) -> i32` — read the bounded
//!   message cache with the same query JSON as `phoenix.messages`; requires
//!   the `messages` permission.
//! - `phoenix_commands(req_ptr, req_len, buf, cap) -> i32` — shared command
//!   registry JSON bridge (`register`, `unregister`, `list`). Registration
//!   requires `commands` or `messages`; execution remains guest-owned.
//! - `phoenix_gateway_enqueue(req_ptr, req_len, buf, cap) -> i32` — queue a
//!   synthetic gateway event using the same JSON reply as JavaScript
//!   `phoenix.enqueue`; requires `gateway` or `hooks`.
//! - `phoenix_gateway_dispatch(req_ptr, req_len) -> i32` — synchronously feed a
//!   client-local gateway event from inside a gateway hook; 0 success, -1
//!   unavailable/denied. Requires `gateway` or `hooks`.
//! - `phoenix_stores(req_ptr, req_len, buf, cap) -> i32` — read-only local cache
//!   SQL; requires `gateway` or `hooks`.
//! - `phoenix_themes(req_ptr, req_len, buf, cap) -> i32` — theme operations
//!   matching the JavaScript theme bridge; requires the `themes` permission.
//! - `phoenix_restart(req_ptr, req_len, buf, cap) -> i32` — restart-needed
//!   request, cancel and list operations.
//! - `phoenix_language(buf, cap) -> i32` / `phoenix_translate(key_ptr, key_len,
//!   buf, cap) -> i32` — live host localization lookup.
//! - `phoenix_native(req_ptr, req_len, buf, cap) -> i32` — native-module JSON
//!   bridge matching `phoenix.native`; requires `native` and SHA-256-verified
//!   plugin-bundled libraries.
//! - `phoenix_open_url(ptr, len) -> i32` — validated URL open; http(s) requires
//!   `http`.
//! - `phoenix_copy_text(ptr, len) -> i32` — clipboard write; requires `ui`.
//! - `phoenix_schedule(req_ptr, req_len, buf, cap) -> i32` — same JSON request
//!   and response as `phoenix.scheduler.schedule`; requires `scheduler`.
//! - `phoenix_schedule_cancel(ptr, len) -> i32` — cancel a task owned by this
//!   plugin: 0 cancelled, 1 not found, -1 denied/error; requires `scheduler`.
//! - `phoenix_schedule_list(buf, cap) -> i32` — JSON list response; requires
//!   `scheduler`. Scheduler events arrive as `scheduler:<topic>` subscriptions.
//! - `phoenix_notify(ptr, len)` — write a notification-center JSON object;
//!   returns 0 on success, -1 when denied/malformed; requires `notifications`.
//! - `phoenix_ui_row(ptr, len)` — upsert a validated settings row (JSON object
//!   with `key`, `label`, `description`, `type`, `checked`) into the plugin's
//!   ui.json, same as `phoenix.ui.addRow` for JS plugins; requires `ui`.
//! - `phoenix_ui_page(ptr, len)` — add a validated header row, matching
//!   `phoenix.ui.addPage`; requires `ui`.
//! - `phoenix_ui_update(ptr, len)` — apply a JSON patch containing `key` plus
//!   row fields, matching `phoenix.ui.updateRow`; requires `ui`.
//! - `phoenix_ui_remove(ptr, len)` — remove the row with the given key; requires `ui`.

use std::path::PathBuf;

use wasmi::{Caller, Config, Engine, Extern, Linker, Memory, Module, Store, StoreLimits, StoreLimitsBuilder, TypedFunc};

use crate::engine::{EngineError, HookAction, LogSink, SubscriptionSink, http_request_json, write_storage_json};
use crate::manifest::DiscoveredPlugin;
use crate::messages::{MessageStore, query_messages};

const WASM_MODULE_MAX_BYTES: usize = 16 * 1024 * 1024;
const WASM_MEMORY_LIMIT_BYTES: usize = 32 * 1024 * 1024;
const WASM_INSTANTIATE_FUEL: u64 = 50_000_000;
const WASM_CALL_FUEL: u64 = 5_000_000;

fn werr(e: impl std::fmt::Display) -> EngineError {
    EngineError::Wasm(e.to_string())
}

fn valid_ui_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 128
        && !key.bytes().any(|byte| byte <= 0x1f)
}

fn valid_ui_text(value: &serde_json::Value, max: usize) -> bool {
    value.as_str().is_some_and(|text| text.chars().count() <= max)
}

fn ui_text(value: Option<&serde_json::Value>, max: usize, fallback: &str) -> Option<String> {
    match value {
        None | Some(serde_json::Value::Null) => Some(fallback.to_string()),
        Some(value) if valid_ui_text(value, max) => value.as_str().map(str::to_string),
        Some(_) => None,
    }
}

fn normalize_ui_options(row: &serde_json::Value) -> Vec<serde_json::Value> {
    row.get("options")
        .and_then(|value| value.as_array())
        .map(|options| {
            options
                .iter()
                .filter_map(|option| {
                    let value = option.get("value").and_then(|value| value.as_str())?;
                    if value.chars().count() > 256 {
                        return None;
                    }
                    let label = option
                        .get("label")
                        .and_then(|label| label.as_str())
                        .filter(|label| label.chars().count() <= 256)
                        .unwrap_or(value);
                    Some(serde_json::json!({ "value": value, "label": label }))
                })
                .take(100)
                .collect()
        })
        .unwrap_or_default()
}

fn normalize_ui_row(row: &serde_json::Value, allow_header: bool) -> Option<serde_json::Value> {
    let key = row.get("key").and_then(|value| value.as_str())?;
    if !valid_ui_key(key) {
        return None;
    }
    if row.get("label").is_some_and(|value| !value.is_null() && !valid_ui_text(value, 256))
        || row
            .get("description")
            .is_some_and(|value| !value.is_null() && !valid_ui_text(value, 2048))
    {
        return None;
    }
    let declared_type = row.get("type").and_then(|value| value.as_str()).unwrap_or("switch");
    let row_type = match declared_type {
        "button" | "text" | "select" | "input" | "switch" => declared_type,
        "header" if allow_header => "header",
        _ => "switch",
    };
    let label = ui_text(row.get("label"), 256, key)?;
    let description = ui_text(row.get("description"), 2048, "")?;
    let mut normalized = serde_json::json!({
        "key": key,
        "label": label,
        "description": description,
        "type": row_type,
        "checked": row.get("checked").and_then(|value| value.as_bool()).unwrap_or(false),
    });
    if row_type == "header"
        && let Some(icon) = row.get("icon").and_then(|v| v.as_str()).and_then(crate::ui_icons::page_icon_id)
    {
        normalized["icon"] = serde_json::json!(icon);
    }
    if row_type == "select" {
        let options = normalize_ui_options(row);
        let first = options
            .first()
            .and_then(|option| option.get("value"))
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string();
        let value = row
            .get("value")
            .and_then(|value| value.as_str())
            .filter(|value| value.chars().count() <= 4096)
            .unwrap_or(&first);
        normalized["options"] = serde_json::Value::Array(options);
        normalized["value"] = serde_json::Value::String(value.to_string());
    }
    if row_type == "input" {
        let input_type = match row.get("inputType").and_then(|value| value.as_str()) {
            Some("number") => "number",
            Some("secret") => "secret",
            _ => "text",
        };
        let value = match row.get("value") {
            Some(serde_json::Value::Number(number)) => serde_json::Value::Number(number.clone()),
            Some(value) if valid_ui_text(value, 4096) => {
                serde_json::Value::String(value.as_str().unwrap_or_default().to_string())
            }
            _ if input_type == "number" => serde_json::json!(0),
            _ => serde_json::Value::String(String::new()),
        };
        normalized["inputType"] = serde_json::Value::String(input_type.to_string());
        normalized["multiline"] = serde_json::Value::Bool(
            row.get("multiline").and_then(|value| value.as_bool()).unwrap_or(false),
        );
        normalized["value"] = value;
        for field in ["min", "max", "step"] {
            if let Some(number) = row.get(field).filter(|value| value.is_number()) {
                normalized[field] = number.clone();
            }
        }
    }
    if let Some(visible_if) = row.get("visibleIf").and_then(|value| value.as_str()) {
        if valid_ui_key(visible_if) {
            normalized["visibleIf"] = serde_json::Value::String(visible_if.to_string());
        }
    }
    if let Some(hidden) = row.get("hidden").and_then(|value| value.as_bool()) {
        normalized["hidden"] = serde_json::Value::Bool(hidden);
    }
    Some(normalized)
}

fn apply_ui_patch(row: &mut serde_json::Value, patch: &serde_json::Value) {
    if row.get("type").and_then(|v| v.as_str()) == Some("header")
        && let Some(value) = patch.get("icon")
    {
        if value.is_null() {
            if let Some(object) = row.as_object_mut() {
                object.remove("icon");
            }
        } else if let Some(id) = value.as_str().and_then(crate::ui_icons::page_icon_id) {
            row["icon"] = serde_json::json!(id);
        } else {
            return;
        }
    }
    if patch.get("label").is_some_and(|value| valid_ui_text(value, 256)) {
        row["label"] = patch.get("label").cloned().unwrap_or(serde_json::Value::Null);
    }
    if patch
        .get("description")
        .is_some_and(|value| valid_ui_text(value, 2048))
    {
        row["description"] = patch.get("description").cloned().unwrap_or(serde_json::Value::Null);
    }
    if let Some(checked) = patch.get("checked").and_then(|value| value.as_bool()) {
        row["checked"] = serde_json::Value::Bool(checked);
    }
    match patch.get("value") {
        Some(value) if valid_ui_text(value, 4096) => {
            row["value"] = value.clone();
        }
        Some(serde_json::Value::Number(number)) => {
            row["value"] = serde_json::Value::Number(number.clone());
        }
        _ => {}
    }
    if patch.get("options").and_then(|value| value.as_array()).is_some() {
        row["options"] = serde_json::Value::Array(normalize_ui_options(patch));
    }
    if let Some(visible_if) = patch.get("visibleIf").and_then(|value| value.as_str()) {
        if valid_ui_key(visible_if) {
            row["visibleIf"] = serde_json::Value::String(visible_if.to_string());
        }
    } else if patch.get("visibleIf") == Some(&serde_json::Value::Null) {
        row.as_object_mut().map(|object| object.remove("visibleIf"));
    }
    if let Some(hidden) = patch.get("hidden").and_then(|value| value.as_bool()) {
        row["hidden"] = serde_json::Value::Bool(hidden);
    } else if patch.get("hidden") == Some(&serde_json::Value::Null) {
        row.as_object_mut().map(|object| object.remove("hidden"));
    }
    for field in ["min", "max", "step"] {
        if let Some(number) = patch.get(field).filter(|value| value.is_number()) {
            row[field] = number.clone();
        } else if patch.get(field) == Some(&serde_json::Value::Null) {
            row.as_object_mut().map(|object| object.remove(field));
        }
    }
    if let Some(input_type) = patch
        .get("inputType")
        .and_then(|value| value.as_str())
        .filter(|value| matches!(*value, "text" | "number" | "secret"))
    {
        row["inputType"] = serde_json::Value::String(input_type.to_string());
    }
    if let Some(multiline) = patch.get("multiline").and_then(|value| value.as_bool()) {
        row["multiline"] = serde_json::Value::Bool(multiline);
    }
}

fn read_ui_rows(path: &std::path::Path) -> Vec<serde_json::Value> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .and_then(|value| value.as_array().cloned())
        .unwrap_or_default()
}

fn write_ui_rows(path: &std::path::Path, rows: &[serde_json::Value]) -> bool {
    if rows.len() > 256 {
        return false;
    }
    let raw = serde_json::Value::Array(rows.to_vec()).to_string();
    if raw.len() > 512 * 1024 {
        return false;
    }
    write_storage_json(path, &raw);
    true
}

fn dynamic_settings_paths(root: &std::path::Path, plugin_id: &str) -> (PathBuf, PathBuf) {
    let dir = root.join("plugin-settings");
    (
        dir.join(format!("{plugin_id}.json")),
        dir.join(format!("{plugin_id}.schema.json")),
    )
}

fn read_json_object(path: &std::path::Path) -> serde_json::Map<String, serde_json::Value> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .and_then(|value| value.as_object().cloned())
        .unwrap_or_default()
}

fn dynamic_text(spec: &serde_json::Value, field: &str, max: usize, fallback: &str) -> Result<String, String> {
    match spec.get(field) {
        None | Some(serde_json::Value::Null) => Ok(fallback.to_string()),
        Some(value) => ui_text(Some(value), max, fallback).ok_or_else(|| format!("{field} is too long")),
    }
}

fn dynamic_number_constraints(spec: &serde_json::Value) -> Result<(Option<f64>, Option<f64>, Option<f64>), String> {
    let number = |field: &str| -> Result<Option<f64>, String> {
        match spec.get(field) {
            None | Some(serde_json::Value::Null) => Ok(None),
            Some(value) => value
                .as_f64()
                .filter(|number| number.is_finite())
                .map(Some)
                .ok_or_else(|| format!("{field} must be a finite number")),
        }
    };
    let min = number("min")?;
    let max = number("max")?;
    let step = number("step")?;
    if min.zip(max).is_some_and(|(min, max)| min > max) {
        return Err("min is greater than max".into());
    }
    if step.is_some_and(|step| step <= 0.0) {
        return Err("step must be positive".into());
    }
    Ok((min, max, step))
}

fn clamp_dynamic_number(value: f64, min: Option<f64>, max: Option<f64>) -> f64 {
    let mut value = value;
    if let Some(min) = min {
        value = value.max(min);
    }
    if let Some(max) = max {
        value = value.min(max);
    }
    value
}

fn dynamic_number_json(value: f64) -> serde_json::Value {
    if value.fract() == 0.0 && value >= i64::MIN as f64 && value <= i64::MAX as f64 {
        return serde_json::json!(value as i64);
    }
    serde_json::Number::from_f64(value).map(serde_json::Value::Number).unwrap_or_else(|| serde_json::json!(0))
}

fn normalized_dynamic_value(
    kind: &str,
    spec: &serde_json::Value,
    options: &[serde_json::Value],
    existing: Option<&serde_json::Value>,
) -> Result<serde_json::Value, String> {
    let default = spec.get("default").unwrap_or(&serde_json::Value::Null);
    match kind {
        "switch" => Ok(serde_json::Value::Bool(
            existing.and_then(|value| value.as_bool()).unwrap_or_else(|| default.as_bool().unwrap_or(false)),
        )),
        "number" => {
            let (min, max, _step) = dynamic_number_constraints(spec)?;
            let value = existing
                .and_then(|value| value.as_f64())
                .or_else(|| default.as_f64())
                .unwrap_or(0.0);
            Ok(dynamic_number_json(clamp_dynamic_number(value, min, max)))
        },
        "text" | "secret" => {
            let text = existing
                .and_then(|value| value.as_str())
                .map(str::to_string)
                .or_else(|| default.as_str().map(str::to_string))
                .unwrap_or_default();
            if text.chars().count() > 4096 {
                return Err("text value is too long".into());
            }
            Ok(serde_json::Value::String(text))
        }
        "select" => {
            let first = options
                .first()
                .and_then(|option| option.get("value"))
                .and_then(|value| value.as_str())
                .unwrap_or_default()
                .to_string();
            let valid = |value: &serde_json::Value| {
                value.as_str().is_some_and(|text| {
                    options.iter().any(|option| option.get("value").and_then(|v| v.as_str()) == Some(text))
                })
            };
            if let Some(value) = existing.filter(|value| valid(value)) {
                return Ok(value.clone());
            }
            if valid(default) {
                return Ok(default.clone());
            }
            Ok(serde_json::Value::String(first))
        }
        "multiselect" => {
            let allowed: Vec<String> = options
                .iter()
                .filter_map(|option| option.get("value").and_then(|value| value.as_str()).map(str::to_string))
                .collect();
            let source = existing
                .and_then(|value| value.as_array())
                .or_else(|| default.as_array());
            let values = source
                .map(|items| {
                    allowed
                        .iter()
                        .filter(|choice| items.iter().any(|item| item.as_str() == Some(choice.as_str())))
                        .cloned()
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            Ok(serde_json::json!(values))
        }
        _ => Ok(serde_json::Value::Null),
    }
}

fn normalize_dynamic_row(row: &serde_json::Value, visible_if: &str) -> Option<serde_json::Value> {
    let mut normalized = normalize_ui_row(row, false)?;
    if !visible_if.is_empty() {
        normalized["visibleIf"] = serde_json::Value::String(visible_if.to_string());
    }
    Some(normalized)
}

fn normalized_dynamic_settings(
    input: &serde_json::Value,
    existing_values: &serde_json::Map<String, serde_json::Value>,
) -> Result<(serde_json::Map<String, serde_json::Value>, serde_json::Map<String, serde_json::Value>, Vec<serde_json::Value>), String> {
    let object = input.as_object().ok_or_else(|| "settings definition must be an object".to_string())?;
    if object.is_empty() || object.len() > 128 {
        return Err("settings definition must contain 1..128 entries".into());
    }
    let setting_keys: std::collections::HashSet<&str> = object.keys().map(String::as_str).collect();
    let mut schema = serde_json::Map::new();
    let mut values = serde_json::Map::new();
    let mut rows = Vec::new();
    for (key, spec) in object {
        if !valid_ui_key(key) || format!("settings:{key}").len() > 128 {
            return Err(format!("invalid setting key '{key}'"));
        }
        let Some(spec_map) = spec.as_object() else {
            return Err(format!("setting '{key}' must be an object"));
        };
        let spec_value = serde_json::Value::Object(spec_map.clone());
        let kind = spec_value.get("type").and_then(|value| value.as_str()).unwrap_or("switch");
        if !matches!(kind, "switch" | "select" | "multiselect" | "text" | "secret" | "number" | "button" | "notice") {
            return Err(format!("setting '{key}' has unsupported type '{kind}'"));
        }
        let title = dynamic_text(&spec_value, "title", 256, key)?;
        let description = dynamic_text(&spec_value, "description", 2048, "")?;
        let visible_if = match spec_value.get("visibleIf") {
            None | Some(serde_json::Value::Null) => String::new(),
            Some(value) => {
                let controller = value
                    .as_str()
                    .ok_or_else(|| format!("setting '{key}' visibleIf must be a setting key string"))?;
                if controller == key || !valid_ui_key(controller) || !setting_keys.contains(controller) {
                    return Err(format!("setting '{key}' has invalid visibleIf target"));
                }
                controller.to_string()
            }
        };
        let number_constraints = if kind == "number" {
            Some(dynamic_number_constraints(&spec_value).map_err(|error| format!("setting '{key}' {error}"))?)
        } else {
            None
        };
        let options = normalize_ui_options(&spec_value);
        if matches!(kind, "select" | "multiselect") && options.is_empty() {
            return Err(format!("setting '{key}' needs options"));
        }
        schema.insert(key.clone(), serde_json::Value::String(kind.to_string()));
        let row_key = format!("settings:{key}");
        let value = normalized_dynamic_value(kind, &spec_value, &options, existing_values.get(key))?;
        if !matches!(kind, "button" | "notice") {
            values.insert(key.clone(), value.clone());
        }
        match kind {
            "switch" | "select" | "text" | "secret" | "number" => {
                let row_type = if kind == "switch" { "switch" } else if kind == "select" { "select" } else { "input" };
                let mut row = serde_json::json!({
                    "key": row_key,
                    "label": title,
                    "description": description,
                    "type": row_type,
                    "checked": kind == "switch" && value.as_bool().unwrap_or(false),
                });
                if kind == "select" {
                    row["options"] = serde_json::Value::Array(options.clone());
                    row["value"] = value;
                } else if matches!(kind, "text" | "secret" | "number") {
                    row["inputType"] = serde_json::Value::String(kind.to_string());
                    row["multiline"] = serde_json::Value::Bool(spec_value.get("multiline").and_then(|value| value.as_bool()).unwrap_or(false));
                    row["value"] = value;
                    if kind == "number" && let Some((min, max, step)) = number_constraints {
                        if let Some(min) = min { row["min"] = dynamic_number_json(min); }
                        if let Some(max) = max { row["max"] = dynamic_number_json(max); }
                        if let Some(step) = step { row["step"] = dynamic_number_json(step); }
                    }
                }
                rows.push(normalize_dynamic_row(&row, &visible_if).ok_or_else(|| format!("setting '{key}' produced an invalid row"))?);
            }
            "multiselect" => {
                rows.push(normalize_dynamic_row(&serde_json::json!({
                    "key": row_key,
                    "label": title,
                    "description": description,
                    "type": "text"
                }), &visible_if).ok_or_else(|| format!("setting '{key}' produced an invalid row"))?);
                let selected: Vec<&str> = value.as_array().map(|items| items.iter().filter_map(|item| item.as_str()).collect()).unwrap_or_default();
                for option in options {
                    let option_value = option.get("value").and_then(|value| value.as_str()).unwrap_or_default();
                    let option_label = option.get("label").and_then(|value| value.as_str()).unwrap_or(option_value);
                    rows.push(normalize_dynamic_row(&serde_json::json!({
                        "key": format!("{row_key}:{option_value}"),
                        "label": option_label,
                        "description": "",
                        "type": "switch",
                        "checked": selected.contains(&option_value),
                    }), &visible_if).ok_or_else(|| format!("setting '{key}' produced an invalid option row"))?);
                }
            }
            "button" | "notice" => {
                rows.push(normalize_dynamic_row(&serde_json::json!({
                    "key": row_key,
                    "label": title,
                    "description": description,
                    "type": if kind == "button" { "button" } else { "text" }
                }), &visible_if).ok_or_else(|| format!("setting '{key}' produced an invalid row"))?);
            }
            _ => {}
        }
    }
    if rows.len() > 256 {
        return Err("settings definition creates more than 256 rows".into());
    }
    Ok((schema, values, rows))
}

fn define_dynamic_settings(
    root: &std::path::Path,
    plugin_id: &str,
    ui_path: &std::path::Path,
    input: &serde_json::Value,
) -> serde_json::Value {
    let (values_path, schema_path) = dynamic_settings_paths(root, plugin_id);
    let existing = read_json_object(&values_path);
    let (schema, values, new_rows) = match normalized_dynamic_settings(input, &existing) {
        Ok(parts) => parts,
        Err(error) => return serde_json::json!({ "error": error }),
    };
    let previous_schema = read_json_object(&schema_path);
    let owned: std::collections::HashSet<String> = new_rows
        .iter()
        .filter_map(|row| row.get("key").and_then(|value| value.as_str()).map(str::to_string))
        .collect();
    let previous_row = |row_key: &str| {
        previous_schema.keys().any(|setting| {
            let base = format!("settings:{setting}");
            row_key == base || row_key.starts_with(&format!("{base}:"))
        })
    };
    let mut rows: Vec<serde_json::Value> = read_ui_rows(ui_path)
        .into_iter()
        .filter(|row| {
            row.get("key")
                .and_then(|value| value.as_str())
                .is_none_or(|key| !owned.contains(key) && !previous_row(key))
        })
        .collect();
    rows.extend(new_rows);
    if !write_ui_rows(ui_path, &rows) {
        return serde_json::json!({ "error": "failed to write settings rows" });
    }
    write_storage_json(&schema_path, &serde_json::Value::Object(schema).to_string());
    write_storage_json(&values_path, &serde_json::Value::Object(values.clone()).to_string());
    serde_json::json!({ "ok": true, "values": values })
}

fn patch_dynamic_row(ui_path: &std::path::Path, key: &str, checked: Option<bool>, value: Option<&serde_json::Value>) {
    let mut rows = read_ui_rows(ui_path);
    let mut changed = false;
    for row in rows.iter_mut() {
        if row.get("key").and_then(|item| item.as_str()) != Some(key) {
            continue;
        }
        if let Some(checked) = checked {
            row["checked"] = serde_json::Value::Bool(checked);
            changed = true;
        }
        if let Some(value) = value {
            row["value"] = value.clone();
            changed = true;
        }
    }
    if changed {
        let _ = write_ui_rows(ui_path, &rows);
    }
}

fn dynamic_setting_write(
    root: &std::path::Path,
    plugin_id: &str,
    ui_path: &std::path::Path,
    key: &str,
    value: &serde_json::Value,
) -> Option<Result<serde_json::Value, String>> {
    let (values_path, schema_path) = dynamic_settings_paths(root, plugin_id);
    let schema = read_json_object(&schema_path);
    let Some(kind) = schema.get(key).and_then(|item| item.as_str()) else {
        return None;
    };
    let rows = read_ui_rows(ui_path);
    let base_row_key = format!("settings:{key}");
    let base_row = rows
        .iter()
        .find(|row| row.get("key").and_then(|item| item.as_str()) == Some(base_row_key.as_str()));
    let option_values = |prefix: &str| {
        rows.iter()
            .filter_map(|row| row.get("key").and_then(|item| item.as_str()))
            .filter_map(|row_key| row_key.strip_prefix(&format!("{prefix}:")).map(str::to_string))
            .collect::<Vec<_>>()
    };
    let next = match kind {
        "switch" => value
            .as_bool()
            .map(serde_json::Value::Bool)
            .ok_or_else(|| "expected boolean".to_string()),
        "number" => value
            .as_f64()
            .filter(|number| number.is_finite())
            .map(|number| {
                let min = base_row.and_then(|row| row.get("min")).and_then(|item| item.as_f64());
                let max = base_row.and_then(|row| row.get("max")).and_then(|item| item.as_f64());
                dynamic_number_json(clamp_dynamic_number(number, min, max))
            })
            .ok_or_else(|| "expected finite number".to_string()),
        "select" => {
            let Some(text) = value.as_str() else {
                return Some(Err("expected string".into()));
            };
            let valid = base_row
                .and_then(|row| row.get("options"))
                .and_then(|options| options.as_array())
                .is_some_and(|options| {
                    options.iter().any(|option| option.get("value").and_then(|item| item.as_str()) == Some(text))
                });
            if valid {
                Ok(serde_json::Value::String(text.to_string()))
            } else {
                Err("unknown option".into())
            }
        }
        "text" | "secret" => {
            let Some(text) = value.as_str() else {
                return Some(Err("expected string".into()));
            };
            if text.chars().count() > 4096 {
                Err("value is too long".into())
            } else {
                Ok(serde_json::Value::String(text.to_string()))
            }
        }
        "multiselect" => {
            let Some(items) = value.as_array() else {
                return Some(Err("expected array".into()));
            };
            let allowed = option_values(&base_row_key);
            let mut selected = Vec::new();
            for item in items {
                let Some(text) = item.as_str() else {
                    return Some(Err("expected string array".into()));
                };
                if !allowed.iter().any(|option| option == text) {
                    return Some(Err("unknown option".into()));
                }
                if !selected.iter().any(|option| option == text) {
                    selected.push(text.to_string());
                }
            }
            let ordered = allowed
                .iter()
                .filter(|option| selected.iter().any(|item| item == *option))
                .cloned()
                .collect::<Vec<_>>();
            Ok(serde_json::Value::Array(ordered.into_iter().map(serde_json::Value::String).collect()))
        }
        "button" | "notice" => return Some(Err("setting is not writable".into())),
        _ => return Some(Err("unsupported setting type".into())),
    };
    Some(next.map(|next| {
        if kind == "multiselect" {
            let selected = next.as_array().cloned().unwrap_or_default();
            for option in option_values(&base_row_key) {
                let checked = selected.iter().any(|item| item.as_str() == Some(option.as_str()));
                patch_dynamic_row(ui_path, &format!("{base_row_key}:{option}"), Some(checked), None);
            }
        } else {
            match kind {
                "switch" => patch_dynamic_row(ui_path, &base_row_key, next.as_bool(), None),
                "number" | "select" | "text" | "secret" => {
                    patch_dynamic_row(ui_path, &base_row_key, None, Some(&next));
                }
                _ => {}
            }
        }
        let mut values = read_json_object(&values_path);
        values.insert(key.to_string(), next.clone());
        write_storage_json(&values_path, &serde_json::Value::Object(values).to_string());
        next
    }))
}

fn apply_dynamic_setting_event(
    root: &std::path::Path,
    plugin_id: &str,
    ui_path: &std::path::Path,
    topic: &str,
    payload: &serde_json::Value,
) {
    let prefix = format!("ui:{plugin_id}:settings:");
    let Some(row_key) = topic.strip_prefix(&prefix) else {
        return;
    };
    let (_, schema_path) = dynamic_settings_paths(root, plugin_id);
    let schema = read_json_object(&schema_path);
    if schema.is_empty() {
        return;
    }
    let (values_path, _) = dynamic_settings_paths(root, plugin_id);
    let mut values = read_json_object(&values_path);
    let rows = read_ui_rows(ui_path);
    if let Some(kind) = schema.get(row_key).and_then(|value| value.as_str()) {
        let base_row_key = format!("settings:{row_key}");
        let base_row = rows
            .iter()
            .find(|row| row.get("key").and_then(|value| value.as_str()) == Some(base_row_key.as_str()));
        let row_constraints = base_row.map(|row| {
            (
                row.get("min").and_then(|value| value.as_f64()),
                row.get("max").and_then(|value| value.as_f64()),
            )
        });
        let next = match kind {
            "switch" => payload.get("checked").and_then(|value| value.as_bool()).map(serde_json::Value::Bool),
            "number" => payload
                .get("value")
                .and_then(|value| value.as_f64())
                .map(|value| {
                    let (min, max) = row_constraints.unwrap_or((None, None));
                    dynamic_number_json(clamp_dynamic_number(value, min, max))
                }),
            "select" => payload
                .get("value")
                .and_then(|value| value.as_str())
                .filter(|value| {
                    base_row
                        .and_then(|row| row.get("options"))
                        .and_then(|options| options.as_array())
                        .is_some_and(|options| {
                            options.iter().any(|option| option.get("value").and_then(|item| item.as_str()) == Some(*value))
                        })
                })
                .map(|value| serde_json::Value::String(value.to_string())),
            "text" | "secret" => payload
                .get("value")
                .and_then(|value| value.as_str())
                .filter(|value| value.chars().count() <= 4096)
                .map(|value| serde_json::Value::String(value.to_string())),
            _ => None,
        };
        if let Some(next) = next {
            match kind {
                "switch" => patch_dynamic_row(ui_path, &base_row_key, next.as_bool(), None),
                "number" | "select" | "text" | "secret" => patch_dynamic_row(ui_path, &base_row_key, None, Some(&next)),
                _ => {}
            }
            values.insert(row_key.to_string(), next);
            write_storage_json(&values_path, &serde_json::Value::Object(values).to_string());
        }
        return;
    }

    let mut matches: Vec<(&String, &serde_json::Value)> = schema
        .iter()
        .filter_map(|(key, kind)| {
            (kind.as_str() == Some("multiselect") && row_key.starts_with(&format!("{key}:")))
                .then_some((key, kind))
        })
        .collect();
    matches.sort_by_key(|(key, _)| std::cmp::Reverse(key.len()));
    let Some((key, _)) = matches.first() else {
        return;
    };
    let option = &row_key[key.len() + 1..];
    let option_row_key = format!("settings:{key}:{option}");
    if !rows.iter().any(|row| {
        row.get("key").and_then(|value| value.as_str()) == Some(option_row_key.as_str())
            && row.get("type").and_then(|value| value.as_str()) == Some("switch")
    }) {
        return;
    }
    let checked = payload.get("checked").and_then(|value| value.as_bool()).unwrap_or(false);
    let mut selected: Vec<String> = values
        .get(*key)
        .and_then(|value| value.as_array())
        .map(|items| items.iter().filter_map(|item| item.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    if checked && !selected.iter().any(|item| item == option) {
        selected.push(option.to_string());
    }
    if !checked {
        selected.retain(|item| item != option);
    }
    patch_dynamic_row(
        ui_path,
        &option_row_key,
        Some(checked),
        None,
    );
    let row_prefix = format!("settings:{key}:");
    let mut ordered_options: Vec<String> = read_ui_rows(ui_path)
        .iter()
        .filter_map(|row| row.get("key").and_then(|value| value.as_str()))
        .filter_map(|row_key| row_key.strip_prefix(&row_prefix).map(str::to_string))
        .collect();
    if ordered_options.is_empty() {
        ordered_options.push(option.to_string());
    }
    selected.sort_by_key(|item| {
        ordered_options
            .iter()
            .position(|choice| choice == item)
            .unwrap_or(usize::MAX)
    });
    values.insert((*key).clone(), serde_json::json!(selected));
    write_storage_json(&values_path, &serde_json::Value::Object(values).to_string());
}

struct WasmLoadRollbackGuard {
    registry: crate::commands::CommandRegistry,
    owner: String,
    config_root: PathBuf,
    ui_path: PathBuf,
    armed: bool,
}

impl WasmLoadRollbackGuard {
    fn new(
        registry: &crate::commands::CommandRegistry,
        owner: &str,
        config_root: PathBuf,
        ui_path: PathBuf,
    ) -> Self {
        Self {
            registry: registry.clone(),
            owner: owner.to_string(),
            config_root,
            ui_path,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for WasmLoadRollbackGuard {
    fn drop(&mut self) {
        if self.armed {
            crate::commands::unregister_owner(&self.registry, &self.owner);
            crate::native::unload_owner(&self.owner);
            crate::themes::clear_plugin_css(&self.config_root, &self.owner);
            crate::themes::clear_plugin_theme(&self.config_root, &self.owner);
            let _ = std::fs::remove_file(&self.ui_path);
        }
    }
}

struct WasmHostState {
    plugin_id: String,
    manifest: crate::manifest::PluginManifest,
    plugin_root: PathBuf,
    subscriptions: SubscriptionSink,
    permissions: Vec<String>,
    storage_path: PathBuf,
    ui_path: PathBuf,
    store_map: serde_json::Value,
    config_json: String,
    host_info_json: String,
    message_store: MessageStore,
    command_registry: crate::commands::CommandRegistry,
    topics: Vec<String>,
    logs: LogSink,
    limits: StoreLimits,
}

impl WasmHostState {
    fn log(&self, line: &str) {
        if let Ok(mut buf) = self.logs.lock() {
            if buf.len() >= 256 {
                buf.remove(0);
            }
            buf.push(format!("[{}] {line}", self.plugin_id));
        }
    }

    fn permitted(&self, perm: &str) -> bool {
        self.permissions.iter().any(|p| {
            p == perm
                || (p == "hooks" && matches!(perm, "gateway" | "gateway-send" | "discord"))
        })
    }

    fn config_root(&self) -> PathBuf {
        self.storage_path
            .parent()
            .and_then(|p| p.parent())
            .map(|p| p.to_path_buf())
            .unwrap_or_else(crate::config::default_config_root)
    }

    fn persist(&self) {
        write_storage_json(&self.storage_path, &self.store_map.to_string());
    }
}

fn guest_memory(caller: &Caller<'_, WasmHostState>) -> Option<Memory> {
    match caller.get_export("memory") {
        Some(Extern::Memory(mem)) => Some(mem),
        _ => None,
    }
}

fn read_guest(caller: &Caller<'_, WasmHostState>, ptr: i32, len: i32) -> Option<Vec<u8>> {
    if ptr < 0 || len < 0 || len > 1_000_000 {
        return None;
    }
    let mem = guest_memory(caller)?;
    let data = mem.data(caller);
    let (ptr, len) = (ptr as usize, len as usize);
    if ptr.checked_add(len)? > data.len() {
        return None;
    }
    Some(data[ptr..ptr + len].to_vec())
}

fn write_guest(caller: &mut Caller<'_, WasmHostState>, buf: i32, cap: i32, bytes: &[u8]) -> i32 {
    let needed = bytes.len() as i32;
    if buf < 0 || cap < needed {
        return needed;
    }
    let Some(mem) = guest_memory(caller) else {
        return -1;
    };
    let data = mem.data_mut(&mut *caller);
    let (buf, len) = (buf as usize, bytes.len());
    if buf + len > data.len() {
        return -1;
    }
    data[buf..buf + len].copy_from_slice(bytes);
    needed
}

pub struct WasmPluginInstance {
    pub id: String,
    store: Store<WasmHostState>,
    memory: Memory,
    alloc: TypedFunc<i32, i32>,
    free: Option<TypedFunc<(i32, i32), ()>>,
    on_event: Option<TypedFunc<(i32, i32, i32, i32), i32>>,
    on_event2: Option<TypedFunc<(i32, i32, i32, i32, i32, i32), i32>>,
    on_unload: Option<TypedFunc<(), ()>>,
}

impl WasmPluginInstance {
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
        let mut subscription_guard = crate::engine::SubscriptionRollbackGuard::new(&subscriptions);
        let bytes = std::fs::read(&plugin.entry_path).map_err(|source| EngineError::ReadEntry {
            path: plugin.entry_path.display().to_string(),
            source,
        })?;

        if bytes.len() > WASM_MODULE_MAX_BYTES {
            return Err(EngineError::Wasm(format!(
                "wasm module exceeds {} byte limit",
                WASM_MODULE_MAX_BYTES
            )));
        }
        let mut config = Config::default();
        config.consume_fuel(true);
        let engine = Engine::new(&config);
        let module = Module::new(&engine, &bytes[..]).map_err(werr)?;

        let store_map = std::fs::read_to_string(&storage_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
            .filter(|v| v.is_object())
            .unwrap_or_else(|| serde_json::json!({}));

        let state = WasmHostState {
            plugin_id: plugin.manifest.id.clone(),
            manifest: plugin.manifest.clone(),
            plugin_root: plugin.root_dir.clone(),
            subscriptions,
            permissions: plugin.manifest.permissions.clone(),
            storage_path,
            ui_path,
            store_map,
            config_json: settings.to_string(),
            host_info_json: host_info_json.to_string(),
            message_store,
            command_registry,
            topics: Vec::new(),
            logs,
            limits: StoreLimitsBuilder::new()
                .memory_size(WASM_MEMORY_LIMIT_BYTES)
                .table_elements(1024)
                .instances(1)
                .memories(1)
                .tables(4)
                .build(),
        };
        let mut store = Store::new(&engine, state);
        let mut load_guard = WasmLoadRollbackGuard::new(
            &store.data().command_registry,
            &plugin.manifest.id,
            store.data().config_root(),
            store.data().ui_path.clone(),
        );
        store.limiter(|state| &mut state.limits);
        store.set_fuel(WASM_INSTANTIATE_FUEL).map_err(werr)?;
        let mut linker = Linker::new(&engine);

        linker
            .func_wrap("env", "phoenix_log", |caller: Caller<'_, WasmHostState>, ptr: i32, len: i32| {
                if let Some(bytes) = read_guest(&caller, ptr, len) {
                    let line = String::from_utf8_lossy(&bytes).to_string();
                    caller.data().log(&line);
                }
            })
            .map_err(werr)?;

        linker
            .func_wrap("env", "phoenix_subscribe", |mut caller: Caller<'_, WasmHostState>, ptr: i32, len: i32| {
                if let Some(bytes) = read_guest(&caller, ptr, len) {
                    let topic = String::from_utf8_lossy(&bytes).to_string();
                    if (topic.starts_with("gateway:") || topic.starts_with("gateway-after:")) && !(caller.data().permitted("gateway") || caller.data().permitted("hooks")) {
                        caller.data().log("subscribe denied: add \"gateway\" to permissions in plugin.json");
                        return;
                    }
                    if topic.starts_with("scheduler:") && !caller.data().permitted("scheduler") {
                        caller.data().log("subscribe denied: add \"scheduler\" to permissions in plugin.json");
                        return;
                    }
                    if topic.starts_with("messages:") && !caller.data().permitted("messages") {
                        caller.data().log("subscribe denied: add \"messages\" to permissions in plugin.json");
                        return;
                    }
                    if topic.starts_with("commands:") && !caller.data().permitted("commands") {
                        caller.data().log("subscribe denied: add \"commands\" to permissions in plugin.json");
                        return;
                    }
                    if topic.starts_with("ui:") {
                        let own_prefix = format!("ui:{}:", caller.data().plugin_id);
                        if !caller.data().permitted("ui") || !topic.starts_with(&own_prefix) {
                            caller.data().log("subscribe denied: ui events are limited to the owning plugin with the ui permission");
                            return;
                        }
                    }
                    if topic.starts_with("notification-action:") {
                        let own_prefix = format!("notification-action:{}:", caller.data().plugin_id);
                        if !caller.data().permitted("notifications") || !topic.starts_with(&own_prefix) {
                            caller.data().log("subscribe denied: notification actions are limited to the owning plugin with the notifications permission");
                            return;
                        }
                    }
                    if topic.starts_with("phoenix-async:") && topic != format!("phoenix-async:{}", caller.data().plugin_id) {
                        caller.data().log("subscribe denied: async replies are limited to the owning plugin");
                        return;
                    }
                    if topic.starts_with("gateway-send:") && !(caller.data().permitted("gateway-send") || caller.data().permitted("hooks")) {
                        caller.data().log("subscribe denied: add \"gateway-send\" to permissions in plugin.json");
                        return;
                    }
                    if (topic.starts_with("discord-request:") || topic.starts_with("discord-request-filter:") || topic.starts_with("discord-response:") || topic.starts_with("discord-response-filter:") || topic.starts_with("discord-response-edit:") || topic.starts_with("discord-response-edit-filter:"))
                        && !(caller.data().permitted("discord") || caller.data().permitted("hooks"))
                        && !(caller.data().permitted("messages") && (crate::engine::is_message_send_filter_topic(&topic) || crate::engine::is_message_edit_filter_topic(&topic)))
                    {
                        caller.data().log("subscribe denied: add \"discord\" to permissions in plugin.json");
                        return;
                    }
                    if let Ok(mut topics) = caller.data().subscriptions.write() {
                        topics.push(topic.clone());
                    }
                    caller.data_mut().topics.push(topic);
                }
            })
            .map_err(werr)?;

        linker
            .func_wrap("env", "phoenix_unsubscribe", |mut caller: Caller<'_, WasmHostState>, ptr: i32, len: i32| -> i32 {
                let Some(bytes) = read_guest(&caller, ptr, len) else {
                    return -1;
                };
                let topic = String::from_utf8_lossy(&bytes).to_string();
                let mut removed_local = false;
                if let Some(pos) = caller.data().topics.iter().position(|t| t == &topic) {
                    caller.data_mut().topics.remove(pos);
                    removed_local = true;
                }
                if !removed_local {
                    return -1;
                }
                if let Ok(mut topics) = caller.data().subscriptions.write()
                    && let Some(pos) = topics.iter().position(|t| t == &topic)
                {
                    topics.remove(pos);
                    return 0;
                }
                -1
            })
            .map_err(werr)?;

        linker
            .func_wrap("env", "phoenix_config", |mut caller: Caller<'_, WasmHostState>, buf: i32, cap: i32| -> i32 {
                let json = caller.data().config_json.clone();
                write_guest(&mut caller, buf, cap, json.as_bytes())
            })
            .map_err(werr)?;

        linker
            .func_wrap("env", "phoenix_settings_values", |mut caller: Caller<'_, WasmHostState>, buf: i32, cap: i32| -> i32 {
                let json = if caller.data().permitted("ui") {
                    let root = caller.data().config_root();
                    let plugin_id = caller.data().plugin_id.clone();
                    let (values_path, _) = dynamic_settings_paths(&root, &plugin_id);
                    serde_json::Value::Object(read_json_object(&values_path)).to_string()
                } else {
                    "{}".to_string()
                };
                write_guest(&mut caller, buf, cap, json.as_bytes())
            })
            .map_err(werr)?;

        linker
            .func_wrap(
                "env",
                "phoenix_settings_set",
                |mut caller: Caller<'_, WasmHostState>, rptr: i32, rlen: i32, buf: i32, cap: i32| -> i32 {
                    let response = (|| {
                        let Some(req_bytes) = read_guest(&caller, rptr, rlen) else {
                            return serde_json::json!({ "error": "invalid request bytes" });
                        };
                        let raw = String::from_utf8_lossy(&req_bytes);
                        let Ok(req) = serde_json::from_str::<serde_json::Value>(&raw) else {
                            return serde_json::json!({ "error": "invalid request json" });
                        };
                        let Some(key) = req.get("key").and_then(|k| k.as_str()) else {
                            return serde_json::json!({ "error": "missing key" });
                        };
                        let key = key.to_string();
                        let value = req.get("value").cloned().unwrap_or(serde_json::Value::Null);
                        let root = caller.data().config_root();
                        let plugin_id = caller.data().plugin_id.clone();
                        let ui_path = caller.data().ui_path.clone();
                        if let Some(dynamic) = dynamic_setting_write(&root, &plugin_id, &ui_path, &key, &value) {
                            return match dynamic {
                                Ok(_) => {
                                    caller.data().log(&format!("dynamic setting {key} updated by plugin"));
                                    serde_json::json!({ "ok": true })
                                }
                                Err(error) => serde_json::json!({ "error": error }),
                            };
                        }
                        let mut cfg = match crate::config::load_config(&root) {
                            Ok(cfg) => cfg,
                            Err(error) => {
                                return serde_json::json!({ "error": format!("config load: {error}") });
                            }
                        };
                        let manifest = caller.data().manifest.clone();
                        if let Err(issue) = crate::settings_engine::set_plugin_setting(
                            &mut cfg,
                            &manifest,
                            &key,
                            value.clone(),
                        ) {
                            return serde_json::json!({ "error": issue.message });
                        }
                        if let Err(error) = crate::config::save_config(&root, &cfg) {
                            return serde_json::json!({ "error": format!("config save: {error}") });
                        }
                        let mut cached = serde_json::from_str::<serde_json::Value>(&caller.data().config_json)
                            .ok()
                            .filter(|v| v.is_object())
                            .unwrap_or_else(|| serde_json::json!({}));
                        cached[key.clone()] = value;
                        caller.data_mut().config_json = cached.to_string();
                        caller.data().log(&format!("setting {key} updated by plugin"));
                        serde_json::json!({ "ok": true })
                    })();
                    let raw = response.to_string();
                    write_guest(&mut caller, buf, cap, raw.as_bytes())
                },
            )
            .map_err(werr)?;

        linker
            .func_wrap(
                "env",
                "phoenix_settings_define",
                |mut caller: Caller<'_, WasmHostState>, rptr: i32, rlen: i32, buf: i32, cap: i32| -> i32 {
                    let response = if !caller.data().permitted("ui") {
                        serde_json::json!({ "error": "permission denied: add \"ui\" to permissions in plugin.json" })
                    } else {
                        let Some(req_bytes) = read_guest(&caller, rptr, rlen) else {
                            return -1;
                        };
                        let raw = String::from_utf8_lossy(&req_bytes);
                        let Ok(req) = serde_json::from_str::<serde_json::Value>(&raw) else {
                            return write_guest(&mut caller, buf, cap, br#"{"error":"invalid request json"}"#);
                        };
                        let root = caller.data().config_root();
                        let plugin_id = caller.data().plugin_id.clone();
                        let ui_path = caller.data().ui_path.clone();
                        define_dynamic_settings(&root, &plugin_id, &ui_path, &req)
                    };
                    let raw = response.to_string();
                    write_guest(&mut caller, buf, cap, raw.as_bytes())
                },
            )
            .map_err(werr)?;

        linker
            .func_wrap("env", "phoenix_host", |mut caller: Caller<'_, WasmHostState>, buf: i32, cap: i32| -> i32 {
                let json = caller.data().host_info_json.clone();
                write_guest(&mut caller, buf, cap, json.as_bytes())
            })
            .map_err(werr)?;

        linker
            .func_wrap(
                "env",
                "phoenix_native",
                |mut caller: Caller<'_, WasmHostState>, rptr: i32, rlen: i32, buf: i32, cap: i32| -> i32 {
                    if !caller.data().permitted("native") {
                        let deny = serde_json::json!({ "error": "permission denied: add \"native\" to permissions in plugin.json" }).to_string();
                        return write_guest(&mut caller, buf, cap, deny.as_bytes());
                    }
                    let Some(req_bytes) = read_guest(&caller, rptr, rlen) else {
                        return -1;
                    };
                    let raw = String::from_utf8_lossy(&req_bytes).to_string();
                    let root = caller.data().plugin_root.clone();
                    let plugin_id = caller.data().plugin_id.clone();
                    let response = crate::native::request(&plugin_id, &root, &raw);
                    write_guest(&mut caller, buf, cap, response.as_bytes())
                },
            )
            .map_err(werr)?;

        linker
            .func_wrap(
                "env",
                "phoenix_themes",
                |mut caller: Caller<'_, WasmHostState>, rptr: i32, rlen: i32, buf: i32, cap: i32| -> i32 {
                    let Some(req_bytes) = read_guest(&caller, rptr, rlen) else {
                        return -1;
                    };
                    let req = String::from_utf8_lossy(&req_bytes).to_string();
                    let root = caller.data().config_root();
                    let plugin_id = caller.data().plugin_id.clone();
                    let res = if caller.data().permitted("themes") {
                        crate::themes::theme_request(&root, &plugin_id, &req)
                    } else {
                        serde_json::json!({ "error": "permission denied: add \"themes\" to permissions in plugin.json" }).to_string()
                    };
                    write_guest(&mut caller, buf, cap, res.as_bytes())
                },
            )
            .map_err(werr)?;

        linker
            .func_wrap(
                "env",
                "phoenix_restart",
                |mut caller: Caller<'_, WasmHostState>, rptr: i32, rlen: i32, buf: i32, cap: i32| -> i32 {
                    let Some(req_bytes) = read_guest(&caller, rptr, rlen) else {
                        return -1;
                    };
                    let req = String::from_utf8_lossy(&req_bytes).to_string();
                    let root = caller.data().config_root();
                    let plugin_id = caller.data().plugin_id.clone();
                    let res = crate::restart::restart_request(&root, &plugin_id, &req);
                    write_guest(&mut caller, buf, cap, res.as_bytes())
                },
            )
            .map_err(werr)?;

        linker
            .func_wrap("env", "phoenix_language", |mut caller: Caller<'_, WasmHostState>, buf: i32, cap: i32| -> i32 {
                let root = caller.data().config_root();
                let fallback = serde_json::from_str::<serde_json::Value>(&caller.data().host_info_json)
                    .ok()
                    .and_then(|v| v.get("language").and_then(|l| l.as_str()).map(str::to_string))
                    .unwrap_or_else(|| "en".into());
                let language = crate::config::load_config(&root)
                    .map(|cfg| cfg.language)
                    .unwrap_or(fallback);
                write_guest(&mut caller, buf, cap, language.as_bytes())
            })
            .map_err(werr)?;

        linker
            .func_wrap(
                "env",
                "phoenix_translate",
                |mut caller: Caller<'_, WasmHostState>, kptr: i32, klen: i32, buf: i32, cap: i32| -> i32 {
                    let Some(key_bytes) = read_guest(&caller, kptr, klen) else {
                        return -1;
                    };
                    let key = String::from_utf8_lossy(&key_bytes).to_string();
                    let root = caller.data().config_root();
                    let fallback = serde_json::from_str::<serde_json::Value>(&caller.data().host_info_json)
                        .ok()
                        .and_then(|v| v.get("language").and_then(|l| l.as_str()).map(str::to_string))
                        .unwrap_or_else(|| "en".into());
                    let language = crate::config::load_config(&root)
                        .map(|cfg| cfg.language)
                        .unwrap_or(fallback);
                    let translated = crate::localization::translate(&language, &key).into_owned();
                    write_guest(&mut caller, buf, cap, translated.as_bytes())
                },
            )
            .map_err(werr)?;

        linker
            .func_wrap(
                "env",
                "phoenix_storage_get",
                |mut caller: Caller<'_, WasmHostState>,
                 kptr: i32,
                 klen: i32,
                 buf: i32,
                 cap: i32|
                 -> i32 {
                    if !caller.data().permitted("storage") {
                        return -1;
                    }
                    let Some(key_bytes) = read_guest(&caller, kptr, klen) else {
                        return -1;
                    };
                    let key = String::from_utf8_lossy(&key_bytes).to_string();
                    let value = caller
                        .data()
                        .store_map
                        .get(&key)
                        .cloned()
                        .unwrap_or(serde_json::Value::Null);
                    if value.is_null() {
                        return -1;
                    }
                    let raw = value.to_string();
                    write_guest(&mut caller, buf, cap, raw.as_bytes())
                },
            )
            .map_err(werr)?;

        linker
            .func_wrap(
                "env",
                "phoenix_storage_set",
                |mut caller: Caller<'_, WasmHostState>,
                 kptr: i32,
                 klen: i32,
                 vptr: i32,
                 vlen: i32|
                 -> i32 {
                    if !caller.data().permitted("storage") {
                        caller.data().log(
                            "storage write denied: add \"storage\" to permissions in plugin.json",
                        );
                        return -1;
                    }
                    let (Some(key_bytes), Some(val_bytes)) = (
                        read_guest(&caller, kptr, klen),
                        read_guest(&caller, vptr, vlen),
                    ) else {
                        return -1;
                    };
                    let key = String::from_utf8_lossy(&key_bytes).to_string();
                    let val_raw = String::from_utf8_lossy(&val_bytes).to_string();
                    let value = serde_json::from_str::<serde_json::Value>(&val_raw)
                        .unwrap_or(serde_json::Value::String(val_raw));
                    let mut next = caller.data().store_map.clone();
                    next[key] = value;
                    if next.to_string().len() > 1024 * 1024 {
                        return -1;
                    }
                    caller.data_mut().store_map = next;
                    caller.data().persist();
                    0
                },
            )
            .map_err(werr)?;

        linker
            .func_wrap(
                "env",
                "phoenix_storage_remove",
                |mut caller: Caller<'_, WasmHostState>, kptr: i32, klen: i32| -> i32 {
                    if !caller.data().permitted("storage") {
                        return -1;
                    }
                    let Some(key_bytes) = read_guest(&caller, kptr, klen) else {
                        return -1;
                    };
                    let key = String::from_utf8_lossy(&key_bytes).to_string();
                    if caller.data_mut().store_map.as_object_mut().and_then(|obj| obj.remove(&key)).is_some() {
                        caller.data().persist();
                        0
                    } else {
                        -1
                    }
                },
            )
            .map_err(werr)?;

        linker
            .func_wrap("env", "phoenix_storage_clear", |mut caller: Caller<'_, WasmHostState>| {
                if caller.data().permitted("storage") {
                    caller.data_mut().store_map = serde_json::json!({});
                    caller.data().persist();
                }
            })
            .map_err(werr)?;

        linker
            .func_wrap(
                "env",
                "phoenix_storage_keys",
                |mut caller: Caller<'_, WasmHostState>, buf: i32, cap: i32| -> i32 {
                    if !caller.data().permitted("storage") {
                        return -1;
                    }
                    let keys: Vec<&str> = caller
                        .data()
                        .store_map
                        .as_object()
                        .map(|obj| obj.keys().map(String::as_str).collect())
                        .unwrap_or_default();
                    let raw = serde_json::json!(keys).to_string();
                    write_guest(&mut caller, buf, cap, raw.as_bytes())
                },
            )
            .map_err(werr)?;

        linker
            .func_wrap("env", "phoenix_open_url", |caller: Caller<'_, WasmHostState>, ptr: i32, len: i32| -> i32 {
                let Some(bytes) = read_guest(&caller, ptr, len) else {
                    return -1;
                };
                let url = String::from_utf8_lossy(&bytes).to_string();
                if crate::engine::open_url(&url, caller.data().permitted("http")) { 0 } else { -1 }
            })
            .map_err(werr)?;

        linker
            .func_wrap("env", "phoenix_copy_text", |caller: Caller<'_, WasmHostState>, ptr: i32, len: i32| -> i32 {
                if !caller.data().permitted("ui") {
                    return -1;
                }
                let Some(bytes) = read_guest(&caller, ptr, len) else {
                    return -1;
                };
                let text = String::from_utf8_lossy(&bytes).to_string();
                if crate::engine::copy_text_to_clipboard(&text) { 0 } else { -1 }
            })
            .map_err(werr)?;

        linker
            .func_wrap(
                "env",
                "phoenix_http",
                |mut caller: Caller<'_, WasmHostState>, rptr: i32, rlen: i32, buf: i32, cap: i32| -> i32 {
                    if !caller.data().permitted("http") {
                        let deny = serde_json::json!({ "error": "permission denied: add \"http\" to permissions in plugin.json" }).to_string();
                        return write_guest(&mut caller, buf, cap, deny.as_bytes());
                    }
                    let Some(req_bytes) = read_guest(&caller, rptr, rlen) else {
                        return -1;
                    };
                    let req = String::from_utf8_lossy(&req_bytes).to_string();
                    let res = http_request_json(&req);
                    write_guest(&mut caller, buf, cap, res.as_bytes())
                },
            )
            .map_err(werr)?;

        linker
            .func_wrap(
                "env",
                "phoenix_messages",
                |mut caller: Caller<'_, WasmHostState>, rptr: i32, rlen: i32, buf: i32, cap: i32| -> i32 {
                    if !caller.data().permitted("messages") {
                        return -1;
                    }
                    let Some(req_bytes) = read_guest(&caller, rptr, rlen) else {
                        return -1;
                    };
                    let req = String::from_utf8_lossy(&req_bytes).to_string();
                    let raw = query_messages(&caller.data().message_store, &req);
                    write_guest(&mut caller, buf, cap, raw.as_bytes())
                },
            )
            .map_err(werr)?;

        linker
            .func_wrap(
                "env",
                "phoenix_commands",
                |mut caller: Caller<'_, WasmHostState>, rptr: i32, rlen: i32, buf: i32, cap: i32| -> i32 {
                    let Some(req_bytes) = read_guest(&caller, rptr, rlen) else {
                        return -1;
                    };
                    let raw = String::from_utf8_lossy(&req_bytes).to_string();
                    let request: serde_json::Value = serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({}));
                    let response = if request.get("op").and_then(|value| value.as_str()) == Some("register")
                        && !caller.data().permitted("commands")
                        && !caller.data().permitted("messages")
                    {
                        serde_json::json!({ "error": "permission denied: add \"commands\" or \"messages\" to permissions in plugin.json" }).to_string()
                    } else {
                        let registry = caller.data().command_registry.clone();
                        let plugin_id = caller.data().plugin_id.clone();
                        crate::commands::request(&registry, &plugin_id, &raw)
                    };
                    write_guest(&mut caller, buf, cap, response.as_bytes())
                },
            )
            .map_err(werr)?;

        linker
            .func_wrap(
                "env",
                "phoenix_gateway_enqueue",
                |mut caller: Caller<'_, WasmHostState>, rptr: i32, rlen: i32, buf: i32, cap: i32| -> i32 {
                    if !caller.data().permitted("gateway") {
                        let deny = serde_json::json!({ "queued": false, "error": "permission denied: add \"gateway\" to permissions in plugin.json" }).to_string();
                        return write_guest(&mut caller, buf, cap, deny.as_bytes());
                    }
                    let Some(req_bytes) = read_guest(&caller, rptr, rlen) else {
                        return -1;
                    };
                    let raw = String::from_utf8_lossy(&req_bytes);
                    let request: serde_json::Value = serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({}));
                    let event = request.get("event").and_then(|v| v.as_str()).unwrap_or_default();
                    let payload = request.get("payload").cloned().unwrap_or(serde_json::Value::Null);
                    let response = if !payload.is_object() {
                        serde_json::json!({ "queued": false, "error": "gateway payload must be an object" })
                    } else {
                        serde_json::json!({ "queued": crate::messages::inject_gateway_event(event, &payload) })
                    };
                    write_guest(&mut caller, buf, cap, response.to_string().as_bytes())
                },
            )
            .map_err(werr)?;

        linker
            .func_wrap(
                "env",
                "phoenix_gateway_dispatch",
                |caller: Caller<'_, WasmHostState>, rptr: i32, rlen: i32| -> i32 {
                    if !caller.data().permitted("gateway") {
                        return -1;
                    }
                    let Some(req_bytes) = read_guest(&caller, rptr, rlen) else {
                        return -1;
                    };
                    let raw = String::from_utf8_lossy(&req_bytes);
                    let request: serde_json::Value = serde_json::from_str(&raw).unwrap_or_else(|_| serde_json::json!({}));
                    let event = request.get("event").and_then(|v| v.as_str()).unwrap_or_default();
                    let payload = request.get("payload").cloned().unwrap_or(serde_json::Value::Null);
                    if crate::engine::request_sync_gateway_dispatch(event, &payload) { 0 } else { -1 }
                },
            )
            .map_err(werr)?;

        linker
            .func_wrap(
                "env",
                "phoenix_stores",
                |mut caller: Caller<'_, WasmHostState>, rptr: i32, rlen: i32, buf: i32, cap: i32| -> i32 {
                    if !(caller.data().permitted("gateway") || caller.data().permitted("hooks")) {
                        let deny = serde_json::json!({ "error": "permission denied: add \"gateway\" to permissions in plugin.json" }).to_string();
                        return write_guest(&mut caller, buf, cap, deny.as_bytes());
                    }
                    let Some(req_bytes) = read_guest(&caller, rptr, rlen) else {
                        return -1;
                    };
                    let req = String::from_utf8_lossy(&req_bytes).to_string();
                    let res = crate::stores::stores_request(&req);
                    write_guest(&mut caller, buf, cap, res.as_bytes())
                },
            )
            .map_err(werr)?;

        linker
            .func_wrap("env", "phoenix_ui_row", |caller: Caller<'_, WasmHostState>, ptr: i32, len: i32| {
                if !caller.data().permitted("ui") {
                    return;
                }
                let Some(bytes) = read_guest(&caller, ptr, len) else {
                    return;
                };
                let raw = String::from_utf8_lossy(&bytes).to_string();
                let Ok(row) = serde_json::from_str::<serde_json::Value>(&raw) else {
                    return;
                };
                let Some(row) = normalize_ui_row(&row, false) else {
                    return;
                };
                let Some(key) = row.get("key").and_then(|k| k.as_str()).map(str::to_string) else {
                    return;
                };
                let path = caller.data().ui_path.clone();
                let mut rows = read_ui_rows(&path);
                rows.retain(|r| r.get("key").and_then(|k| k.as_str()) != Some(key.as_str()));
                rows.push(row);
                write_ui_rows(&path, &rows);
            })
            .map_err(werr)?;

        linker
            .func_wrap("env", "phoenix_ui_page", |caller: Caller<'_, WasmHostState>, ptr: i32, len: i32| {
                if !caller.data().permitted("ui") {
                    return;
                }
                let Some(bytes) = read_guest(&caller, ptr, len) else {
                    return;
                };
                let raw = String::from_utf8_lossy(&bytes).to_string();
                let Ok(row) = serde_json::from_str::<serde_json::Value>(&raw) else {
                    return;
                };
                if !row.is_object() {
                    return;
                }
                let mut row = row;
                if row.get("label").is_none()
                    && let Some(title) = row.get("title").cloned()
                {
                    row["label"] = title;
                }
                row["type"] = serde_json::Value::String("header".into());
                let Some(row) = normalize_ui_row(&row, true) else {
                    return;
                };
                let Some(key) = row.get("key").and_then(|k| k.as_str()).map(str::to_string) else {
                    return;
                };
                let path = caller.data().ui_path.clone();
                let mut rows = read_ui_rows(&path);
                rows.retain(|r| r.get("key").and_then(|k| k.as_str()) != Some(key.as_str()));
                rows.push(row);
                write_ui_rows(&path, &rows);
            })
            .map_err(werr)?;

        linker
            .func_wrap("env", "phoenix_ui_update", |caller: Caller<'_, WasmHostState>, ptr: i32, len: i32| {
                if !caller.data().permitted("ui") {
                    return;
                }
                let Some(bytes) = read_guest(&caller, ptr, len) else {
                    return;
                };
                let raw = String::from_utf8_lossy(&bytes).to_string();
                let Ok(patch) = serde_json::from_str::<serde_json::Value>(&raw) else {
                    return;
                };
                let Some(key) = patch.get("key").and_then(|k| k.as_str()).map(str::to_string) else {
                    return;
                };
                if !valid_ui_key(&key) {
                    return;
                }
                let path = caller.data().ui_path.clone();
                let mut rows = read_ui_rows(&path);
                let Some(row) = rows.iter_mut().find(|row| row.get("key").and_then(|k| k.as_str()) == Some(key.as_str())) else {
                    return;
                };
                apply_ui_patch(row, &patch);
                write_ui_rows(&path, &rows);
            })
            .map_err(werr)?;

        linker
            .func_wrap(
                "env",
                "phoenix_schedule",
                |mut caller: Caller<'_, WasmHostState>, rptr: i32, rlen: i32, buf: i32, cap: i32| -> i32 {
                    if !caller.data().permitted("scheduler") {
                        let deny = serde_json::json!({ "error": "permission denied: add \"scheduler\" to permissions in plugin.json" }).to_string();
                        return write_guest(&mut caller, buf, cap, deny.as_bytes());
                    }
                    let Some(req_bytes) = read_guest(&caller, rptr, rlen) else {
                        return -1;
                    };
                    let req = String::from_utf8_lossy(&req_bytes).to_string();
                    let root = caller.data().config_root();
                    let plugin_id = caller.data().plugin_id.clone();
                    let res = match crate::scheduler::schedule_from_json(&root, &plugin_id, &req) {
                        Ok(value) => value.to_string(),
                        Err(error) => serde_json::json!({ "error": error }).to_string(),
                    };
                    write_guest(&mut caller, buf, cap, res.as_bytes())
                },
            )
            .map_err(werr)?;

        linker
            .func_wrap(
                "env",
                "phoenix_schedule_cancel",
                |caller: Caller<'_, WasmHostState>, ptr: i32, len: i32| -> i32 {
                    if !caller.data().permitted("scheduler") {
                        return -1;
                    }
                    let Some(bytes) = read_guest(&caller, ptr, len) else {
                        return -1;
                    };
                    let id = String::from_utf8_lossy(&bytes).trim().to_string();
                    let root = caller.data().config_root();
                    let plugin_id = caller.data().plugin_id.clone();
                    match crate::scheduler::cancel_task(&root, &plugin_id, &id) {
                        Ok(true) => 0,
                        Ok(false) => 1,
                        Err(_) => -1,
                    }
                },
            )
            .map_err(werr)?;

        linker
            .func_wrap(
                "env",
                "phoenix_schedule_list",
                |mut caller: Caller<'_, WasmHostState>, buf: i32, cap: i32| -> i32 {
                    if !caller.data().permitted("scheduler") {
                        let deny = serde_json::json!({ "error": "permission denied: add \"scheduler\" to permissions in plugin.json" }).to_string();
                        return write_guest(&mut caller, buf, cap, deny.as_bytes());
                    }
                    let root = caller.data().config_root();
                    let plugin_id = caller.data().plugin_id.clone();
                    let res = match crate::scheduler::list_tasks(&root, &plugin_id) {
                        Ok(tasks) => serde_json::json!({ "ok": true, "tasks": tasks }).to_string(),
                        Err(error) => serde_json::json!({ "error": error }).to_string(),
                    };
                    write_guest(&mut caller, buf, cap, res.as_bytes())
                },
            )
            .map_err(werr)?;

        linker
            .func_wrap(
                "env",
                "phoenix_notify",
                |caller: Caller<'_, WasmHostState>, ptr: i32, len: i32| -> i32 {
                    if !caller.data().permitted("notifications") {
                        return -1;
                    }
                    let Some(bytes) = read_guest(&caller, ptr, len) else {
                        return -1;
                    };
                    let raw = String::from_utf8_lossy(&bytes).to_string();
                    let Ok(def) = serde_json::from_str::<serde_json::Value>(&raw) else {
                        return -1;
                    };
                    let (severity, category, title, body, progress, actions) =
                        crate::notifications::plugin_notification_parts(&def);
                    let root = caller
                        .data()
                        .storage_path
                        .parent()
                        .and_then(|p| p.parent())
                        .map(|p| p.to_path_buf())
                        .unwrap_or_else(crate::config::default_config_root);
                    let plugin_id = caller.data().plugin_id.clone();
                    crate::notifications::add_notification_details(
                        &root,
                        severity,
                        &category,
                        &plugin_id,
                        &title,
                        &body,
                        progress,
                        actions,
                    )
                    .map(|_| 0)
                    .unwrap_or(-1)
                },
            )
            .map_err(werr)?;

        linker
            .func_wrap("env", "phoenix_ui_remove", |caller: Caller<'_, WasmHostState>, ptr: i32, len: i32| {
                if !caller.data().permitted("ui") {
                    return;
                }
                let Some(bytes) = read_guest(&caller, ptr, len) else {
                    return;
                };
                let key = String::from_utf8_lossy(&bytes).to_string();
                if !valid_ui_key(&key) {
                    return;
                }
                let path = caller.data().ui_path.clone();
                let mut rows = read_ui_rows(&path);
                rows.retain(|r| r.get("key").and_then(|k| k.as_str()) != Some(key.as_str()));
                write_ui_rows(&path, &rows);
            })
            .map_err(werr)?;

        let instance = linker
            .instantiate_and_start(&mut store, &module)
            .map_err(werr)?;

        let memory = match instance.get_memory(&store, "memory") {
            Some(m) => m,
            None => return Err(EngineError::Wasm("missing memory export".into())),
        };
        let alloc = instance
            .get_typed_func::<i32, i32>(&store, "phoenix_alloc")
            .map_err(|_| EngineError::Wasm("missing phoenix_alloc export".into()))?;
        let free = instance
            .get_typed_func::<(i32, i32), ()>(&store, "phoenix_free")
            .ok();
        let on_event = instance
            .get_typed_func::<(i32, i32, i32, i32), i32>(&store, "phoenix_on_event")
            .ok();
        let on_event2 = instance
            .get_typed_func::<(i32, i32, i32, i32, i32, i32), i32>(&store, "phoenix_on_event2")
            .ok();
        let on_unload = instance
            .get_typed_func::<(), ()>(&store, "phoenix_onunload")
            .ok();

        let mut this = Self {
            id: plugin.manifest.id.clone(),
            store,
            memory,
            alloc,
            free,
            on_event,
            on_event2,
            on_unload,
        };
        if let Ok(init) = instance.get_typed_func::<(), ()>(&this.store, "phoenix_init") {
            let _ = this.store.set_fuel(WASM_CALL_FUEL);
            init.call(&mut this.store, ()).map_err(werr)?;
        }
        load_guard.disarm();
        subscription_guard.disarm();
        Ok(this)
    }

    pub fn dispatch(&mut self, topic: &str, payload: &serde_json::Value) -> Result<HookAction, EngineError> {
        if self.store.data().permitted("ui") {
            let root = self.store.data().config_root();
            let plugin_id = self.store.data().plugin_id.clone();
            let ui_path = self.store.data().ui_path.clone();
            apply_dynamic_setting_event(&root, &plugin_id, &ui_path, topic, payload);
        }
        let subscribed = self.store.data().topics.iter().any(|t| crate::engine::topic_matches(t, topic));
        if !subscribed {
            return Ok(HookAction::Pass);
        }
        // Delivery-side permission gates mirror subscription-time checks and
        // prevent manually seeded broad subscriptions from bypassing topic permissions.
        let permissions = &self.store.data().permissions;
        let permitted = |name: &str| permissions.iter().any(|permission| permission == name);
        if (topic.starts_with("gateway:") || topic.starts_with("gateway-after:"))
            && !(permitted("gateway") || permitted("hooks"))
        {
            return Ok(HookAction::Pass);
        }
        if topic.starts_with("gateway-send:") && !(permitted("gateway-send") || permitted("hooks")) {
            return Ok(HookAction::Pass);
        }
        if topic.starts_with("messages:") && !permitted("messages") {
            return Ok(HookAction::Pass);
        }
        if topic.starts_with("commands:") && !permitted("commands") {
            return Ok(HookAction::Pass);
        }
        if topic.starts_with("scheduler:") && !permitted("scheduler") {
            return Ok(HookAction::Pass);
        }
        let payload_json = payload.to_string();
        let _ = self.store.set_fuel(WASM_CALL_FUEL);
        let (tb, pb) = (topic.as_bytes(), payload_json.as_bytes());
        if tb.len() > i32::MAX as usize || pb.len() > i32::MAX as usize {
            return Ok(HookAction::Pass);
        }
        let tptr = self.alloc.call(&mut self.store, tb.len() as i32).map_err(werr)?;
        let pptr = self.alloc.call(&mut self.store, pb.len() as i32).map_err(werr)?;
        let use_v2 = self.on_event2.is_some();
        let out_cap = if use_v2 { 1_048_576usize } else { 0usize };
        let optr = if use_v2 {
            self.alloc.call(&mut self.store, out_cap as i32).map_err(werr)?
        } else {
            0
        };
        {
            let data = self.memory.data_mut(&mut self.store);
            let (t, p) = (tptr as usize, pptr as usize);
            if t + tb.len() > data.len() || p + pb.len() > data.len() {
                return Err(EngineError::Wasm(
                    "phoenix_alloc returned out-of-bounds pointer".into(),
                ));
            }
            data[t..t + tb.len()].copy_from_slice(tb);
            data[p..p + pb.len()].copy_from_slice(pb);
            if use_v2 {
                let o = optr as usize;
                if o.checked_add(out_cap).is_none_or(|end| end > data.len()) {
                    return Err(EngineError::Wasm("phoenix_alloc returned out-of-bounds output pointer".into()));
                }
            }
        }

        let action = if let Some(on_event2) = self.on_event2 {
            let len = on_event2
                .call(&mut self.store, (tptr, tb.len() as i32, pptr, pb.len() as i32, optr, out_cap as i32))
                .map_err(werr)?;
            if len > 0 && len as usize <= out_cap {
                let bytes = {
                    let data = self.memory.data(&self.store);
                    let start = optr as usize;
                    data[start..start + len as usize].to_vec()
                };
                match serde_json::from_slice::<serde_json::Value>(&bytes) {
                    Ok(result) => match result.get("action").and_then(|v| v.as_str()) {
                        Some("drop") => HookAction::Drop,
                        Some("modify") if result.get("payload").is_some() => HookAction::Modify {
                            payload: result.get("payload").cloned().unwrap_or(serde_json::Value::Null),
                        },
                        _ => HookAction::Pass,
                    },
                    Err(_) => HookAction::Pass,
                }
            } else {
                HookAction::Pass
            }
        } else if let Some(on_event) = self.on_event {
            let code = on_event
                .call(&mut self.store, (tptr, tb.len() as i32, pptr, pb.len() as i32))
                .map_err(werr)?;
            if code == 1 { HookAction::Drop } else { HookAction::Pass }
        } else {
            HookAction::Pass
        };
        if let Some(free) = self.free {
            let _ = free.call(&mut self.store, (tptr, tb.len() as i32));
            let _ = free.call(&mut self.store, (pptr, pb.len() as i32));
            if use_v2 {
                let _ = free.call(&mut self.store, (optr, out_cap as i32));
            }
        }
        Ok(action)
    }

    /// Runs the optional `phoenix_onunload` export before the instance is
    /// dropped. Cleanup failures are not fatal.
    pub fn run_unload(&mut self) {
        if let Some(on_unload) = self.on_unload.take() {
            let _ = self.store.set_fuel(WASM_CALL_FUEL);
            let _ = on_unload.call(&mut self.store, ());
        }
    }

    pub fn unload(&mut self) {
        self.run_unload();
        let (root, plugin_id) = {
            let data = self.store.data();
            (data.config_root(), data.plugin_id.clone())
        };
        crate::themes::clear_plugin_css(&root, &plugin_id);
        crate::themes::clear_plugin_theme(&root, &plugin_id);
        crate::commands::unregister_owner(&self.store.data().command_registry, &plugin_id);
        crate::native::unload_owner(&plugin_id);
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_ui_page_icons_are_normalized_and_removable() {
        let mut page = normalize_ui_row(
            &serde_json::json!({"key":"tools","type":"header","icon":"plugins"}),
            true,
        ).unwrap();
        assert_eq!(page["icon"], "plugins");
        apply_ui_patch(&mut page, &serde_json::json!({"icon":"cloud"}));
        assert_eq!(page["icon"], "cloud");
        apply_ui_patch(&mut page, &serde_json::json!({"icon":"<svg/>","label":"invalid"}));
        assert_eq!(page["icon"], "cloud");
        assert_eq!(page["label"], "tools");
        apply_ui_patch(&mut page, &serde_json::json!({"icon":null}));
        assert!(page.get("icon").is_none());
    }

    #[test]
    fn wasm_ui_rows_follow_the_same_bounds_as_js_rows() {
        let root = std::env::temp_dir().join(format!(
            "phoenix-wasm-ui-bounds-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("ui.json");
        let rows = (0..256)
            .map(|index| serde_json::json!({"key": format!("row{index}")}))
            .collect::<Vec<_>>();
        assert!(write_ui_rows(&path, &rows));
        let mut too_many = rows.clone();
        too_many.push(serde_json::json!({"key":"extra"}));
        assert!(!write_ui_rows(&path, &too_many));
        assert!(valid_ui_key("row"));
        assert!(!valid_ui_key(&"x".repeat(200)));
        assert!(!valid_ui_key("bad\u{1}"));

        let overlong = serde_json::json!({"key":"bad","label":"x".repeat(257)});
        assert!(normalize_ui_row(&overlong, false).is_none());
        let input = normalize_ui_row(
            &serde_json::json!({"key":"secret","type":"input","inputType":"secret","value":"abc"}),
            false,
        )
        .unwrap();
        assert_eq!(input["inputType"], "secret");
        assert_eq!(input["value"], "abc");
        let conditional = normalize_ui_row(
            &serde_json::json!({"key":"conditional","visibleIf":"enabled"}),
            false,
        )
        .unwrap();
        assert_eq!(conditional["visibleIf"], "enabled");
        let hidden = normalize_ui_row(
            &serde_json::json!({"key":"conditional","hidden":true}),
            false,
        )
        .unwrap();
        assert_eq!(hidden["hidden"], true);
        let invalid = normalize_ui_row(
            &serde_json::json!({"key":"conditional","visibleIf":"bad\u{1}"}),
            false,
        )
        .unwrap();
        assert!(invalid.get("visibleIf").is_none());
        let mut row = normalize_ui_row(&serde_json::json!({"key":"row","type":"switch"}), false).unwrap();
        apply_ui_patch(
            &mut row,
            &serde_json::json!({"checked":true,"description":"updated","inputType":"bogus"}),
        );
        assert_eq!(row["checked"], true);
        assert_eq!(row["description"], "updated");
        assert!(row.get("inputType").is_none());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn dynamic_setting_write_validates_persists_and_syncs_rows() {
        let root = std::env::temp_dir().join(format!(
            "phoenix-wasm-dynamic-write-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let (values_path, schema_path) = dynamic_settings_paths(&root, "wasm-mod");
        std::fs::create_dir_all(values_path.parent().unwrap()).unwrap();
        std::fs::write(
            &schema_path,
            serde_json::json!({"mode":"select","count":"number","flags":"multiselect"}).to_string(),
        )
        .unwrap();
        let ui_path = root.join("ui.json");
        let rows = vec![
            serde_json::json!({"key":"settings:mode","type":"select","options":[{"value":"a"},{"value":"b"}],"value":"a"}),
            serde_json::json!({"key":"settings:count","type":"input","min":1,"max":3,"value":1}),
            serde_json::json!({"key":"settings:flags:x","type":"switch","checked":false}),
            serde_json::json!({"key":"settings:flags:y","type":"switch","checked":false}),
        ];
        assert!(write_ui_rows(&ui_path, &rows));
        assert!(dynamic_setting_write(&root, "wasm-mod", &ui_path, "mode", &serde_json::json!("bad")).unwrap().is_err());
        assert!(dynamic_setting_write(&root, "wasm-mod", &ui_path, "mode", &serde_json::json!("b")).unwrap().is_ok());
        assert!(dynamic_setting_write(&root, "wasm-mod", &ui_path, "count", &serde_json::json!(9)).unwrap().is_ok());
        assert!(dynamic_setting_write(&root, "wasm-mod", &ui_path, "flags", &serde_json::json!(["y", "bad"])).unwrap().is_err());
        assert!(dynamic_setting_write(&root, "wasm-mod", &ui_path, "flags", &serde_json::json!(["y"])).unwrap().is_ok());
        assert!(dynamic_setting_write(&root, "wasm-mod", &ui_path, "missing", &serde_json::json!(1)).is_none());
        let values: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(values_path).unwrap()).unwrap();
        assert_eq!(values["mode"], "b");
        assert_eq!(values["count"], 3);
        assert_eq!(values["flags"], serde_json::json!(["y"]));
        let rows = read_ui_rows(&ui_path);
        assert_eq!(rows[0]["value"], "b");
        assert_eq!(rows[1]["value"], 3);
        assert_eq!(rows[2]["checked"], false);
        assert_eq!(rows[3]["checked"], true);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn dynamic_visible_if_must_reference_another_setting() {
        let input = serde_json::json!({
            "enabled": {"type":"switch","title":"Enabled","default":true},
            "mode": {"type":"select","title":"Mode","visibleIf":"enabled","options":[{"value":"fast"}]}
        });
        let (_schema, _values, rows) = normalized_dynamic_settings(&input, &serde_json::Map::new()).unwrap();
        assert!(rows.iter().any(|row| row["key"] == "settings:mode" && row["visibleIf"] == "enabled"));
        for target in ["mode", "missing"] {
            let input = serde_json::json!({
                "mode": {"type":"switch","title":"Mode","visibleIf":target}
            });
            assert!(normalized_dynamic_settings(&input, &serde_json::Map::new()).is_err());
        }
    }
}
