//! Slash-command metadata shared by the plugin instances of one host.
//! Execution stays inside the owning plugin; the registry only prevents
//! cross-plugin name collisions and makes `commands.list()` global within that
//! host. Separate hosts get separate registries, which also keeps tests and
//! embedded runtimes isolated.

use std::sync::{Arc, RwLock};

use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct CommandInfo {
    pub name: String,
    pub description: String,
    pub plugin: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub options: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subcommands: Option<Value>,
}

pub type CommandRegistry = Arc<RwLock<Vec<CommandInfo>>>;

pub fn new_registry() -> CommandRegistry {
    Arc::new(RwLock::new(Vec::new()))
}

pub fn register(registry: &CommandRegistry, owner: &str, name: &str, description: &str) -> Result<(), String> {
    register_with_metadata(registry, owner, name, description, None, None)
}

pub fn register_with_metadata(
    registry: &CommandRegistry,
    owner: &str,
    name: &str,
    description: &str,
    options: Option<Value>,
    subcommands: Option<Value>,
) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 32
        || !name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err("invalid command name".into());
    }
    let options = normalize_metadata(options, "options")?;
    let subcommands = normalize_metadata(subcommands, "subcommands")?;
    let mut registry = registry.write().map_err(|_| "command registry poisoned".to_string())?;
    if registry.iter().any(|command| command.name == name) {
        return Err(format!("command already registered: {name}"));
    }
    registry.push(CommandInfo {
        name: name.to_string(),
        description: description.to_string(),
        plugin: owner.to_string(),
        options,
        subcommands,
    });
    Ok(())
}

fn normalize_metadata(value: Option<Value>, field: &str) -> Result<Option<Value>, String> {
    let Some(value) = value else {
        return Ok(None);
    };
    if value.is_null() {
        return Ok(None);
    }
    if !value.is_array() {
        return Err(format!("command {field} metadata must be an array"));
    }
    if serde_json::to_string(&value).map(|raw| raw.len()).unwrap_or(usize::MAX) > 8192 {
        return Err(format!("command {field} metadata is too large"));
    }
    if value.as_array().is_some_and(|items| items.is_empty()) {
        return Ok(None);
    }
    Ok(Some(value))
}

pub fn unregister(registry: &CommandRegistry, owner: &str, name: &str) -> bool {
    let Ok(mut registry) = registry.write() else {
        return false;
    };
    let Some(index) = registry.iter().position(|command| command.name == name && command.plugin == owner) else {
        return false;
    };
    registry.remove(index);
    true
}

pub fn unregister_owner(registry: &CommandRegistry, owner: &str) {
    if let Ok(mut registry) = registry.write() {
        registry.retain(|command| command.plugin != owner);
    }
}

pub fn list(registry: &CommandRegistry) -> Vec<CommandInfo> {
    registry.read().map(|registry| registry.clone()).unwrap_or_default()
}

pub fn request(registry: &CommandRegistry, owner: &str, raw: &str) -> String {
    let request: serde_json::Value = serde_json::from_str(raw).unwrap_or_else(|_| serde_json::json!({}));
    match request.get("op").and_then(|v| v.as_str()).unwrap_or_default() {
        "register" => {
            let name = request.get("name").and_then(|v| v.as_str()).unwrap_or_default();
            let description = request.get("description").and_then(|v| v.as_str()).unwrap_or_default();
            let options = request.get("options").cloned();
            let subcommands = request.get("subcommands").cloned();
            match register_with_metadata(registry, owner, name, description, options, subcommands) {
                Ok(()) => serde_json::json!({ "ok": true }).to_string(),
                Err(error) => serde_json::json!({ "error": error }).to_string(),
            }
        }
        "unregister" => {
            let name = request.get("name").and_then(|v| v.as_str()).unwrap_or_default();
            serde_json::json!({ "ok": unregister(registry, owner, name) }).to_string()
        }
        "list" => serde_json::json!(list(registry)).to_string(),
        _ => serde_json::json!({ "error": "unknown command registry operation" }).to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_rejects_cross_plugin_duplicates() {
        let registry = new_registry();
        register(&registry, "one", "collision-test", "one").unwrap();
        assert!(register(&registry, "two", "collision-test", "two").is_err());
        assert!(register(&registry, "one", "collision-test", "again").is_err());
        assert!(!unregister(&registry, "two", "collision-test"));
        assert!(unregister(&registry, "one", "collision-test"));
        assert!(register(&registry, "two", "collision-test", "two").is_ok());
        unregister_owner(&registry, "two");
        assert!(list(&registry).iter().all(|command| command.name != "collision-test"));
    }

    #[test]
    fn metadata_is_array_shaped_and_bounded() {
        let registry = new_registry();
        assert!(register_with_metadata(
            &registry,
            "one",
            "bad-shape",
            "",
            Some(serde_json::json!({"name":"not-an-array"})),
            None,
        )
        .is_err());
        assert!(register_with_metadata(
            &registry,
            "one",
            "too-large",
            "",
            Some(serde_json::json!(vec![serde_json::json!({"name":"x","description":"y".repeat(9000)})])),
            None,
        )
        .is_err());
        register_with_metadata(
            &registry,
            "one",
            "with-meta",
            "",
            Some(serde_json::json!([{"name":"text","required":true}])),
            None,
        )
        .unwrap();
        let command = list(&registry).into_iter().find(|command| command.name == "with-meta").unwrap();
        assert_eq!(command.options.as_ref().and_then(|items| items.get(0)).and_then(|item| item.get("name")), Some(&serde_json::json!("text")));
    }

    #[test]
    fn separate_registries_are_isolated() {
        let first = new_registry();
        let second = new_registry();
        register(&first, "one", "same-name", "").unwrap();
        assert!(register(&second, "two", "same-name", "").is_ok());
    }
}
