use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

pub const MESSAGE_CACHE_PER_CHANNEL: usize = 100;
pub const MESSAGE_CACHE_CHANNELS: usize = 256;

pub type MessageStore = Arc<RwLock<BTreeMap<String, VecDeque<serde_json::Value>>>>;

pub fn new_message_store() -> MessageStore {
    Arc::new(RwLock::new(BTreeMap::new()))
}

fn id_string(value: &serde_json::Value) -> Option<String> {
    value.as_str().map(str::to_string).or_else(|| value.as_u64().map(|n| n.to_string()))
}

fn merge_message(base: &mut serde_json::Value, patch: &serde_json::Value) {
    let (Some(base), Some(patch)) = (base.as_object_mut(), patch.as_object()) else {
        return;
    };
    for (key, value) in patch {
        base.insert(key.clone(), value.clone());
    }
}


pub type MessageInjectionHook = Arc<dyn Fn(&str, &serde_json::Value) -> bool + Send + Sync>;

static INJECTION_HOOK: OnceLock<MessageInjectionHook> = OnceLock::new();
/// Deferred local-injection queue: client handler invocation is only safe on
/// the gateway dispatch thread, so add/update/delete operations enqueue here
/// and the loader drains them inside the next real inbound dispatch. Injecting
/// inline from foreign threads (console eval, scheduler tick) corrupted client
/// state and killed the process silently within a minute — verified twice live.
static PENDING_INJECTIONS: std::sync::Mutex<Vec<(String, serde_json::Value)>> = std::sync::Mutex::new(Vec::new());

fn queue_injection(event: &str, payload: serde_json::Value) -> bool {
    PENDING_INJECTIONS
        .lock()
        .map(|mut q| {
            q.push((event.to_string(), payload));
            true
        })
        .unwrap_or(false)
}

/// Pushes a failed injection back for the next dispatch (event type not yet
/// observed in the hooked registry).
pub fn requeue_injection(event: String, payload: serde_json::Value) {
    if let Ok(mut q) = PENDING_INJECTIONS.lock() {
        q.push((event, payload));
    }
}

/// Drains queued local injections; called by the loader on the gateway
/// dispatch thread inside real inbound dispatches.
pub fn drain_pending_injections() -> Vec<(String, serde_json::Value)> {
    PENDING_INJECTIONS
        .lock()
        .map(|mut q| std::mem::take(&mut *q))
        .unwrap_or_default()
}
static LOCAL_MESSAGE_COUNTER: AtomicU64 = AtomicU64::new(0);
static CURRENT_USER: RwLock<Option<serde_json::Value>> = RwLock::new(None);

pub fn current_user() -> Option<serde_json::Value> {
    CURRENT_USER.read().ok().and_then(|user| user.clone())
}

pub fn current_user_id() -> Option<String> {
    current_user()
        .and_then(|user| user.get("id").and_then(|v| v.as_str().map(str::to_string).or_else(|| v.as_u64().map(|n| n.to_string()))))
}

fn record_current_user(topic: &str, payload: &serde_json::Value) {
    let user = if topic == "gateway:ready" {
        payload.get("user").filter(|user| user.is_object())
    } else if topic == "gateway:current_user_update" {
        payload
            .get("user")
            .filter(|user| user.is_object())
            .or(if payload.is_object() { Some(payload) } else { None })
    } else if topic == "gateway:user_update" && payload.is_object() {
        Some(payload)
    } else {
        None
    };
    let Some(user) = user else {
        return;
    };
    if let Ok(mut current) = CURRENT_USER.write() {
        *current = Some(user.clone());
    }
}

/// Registers the platform-specific local-message injector. The loader wires
/// this to its gateway observer-dispatch queue; tests and unsupported platforms
/// leave it absent, in which case local mutation operations report false.
pub fn set_message_injection_hook(hook: MessageInjectionHook) {
    let _ = INJECTION_HOOK.set(hook);
}

pub(crate) fn inject_gateway_event(event: &str, payload: &serde_json::Value) -> bool {
    if INJECTION_HOOK
        .get()
        .map(|hook| hook(event, payload))
        .unwrap_or(false)
    {
        return true;
    }
    crate::inject_event(event, &payload.to_string())
}

fn valid_snowflake(value: &str) -> bool {
    !value.is_empty() && value.len() <= 20 && value.bytes().all(|b| b.is_ascii_digit())
}

fn discord_timestamp() -> String {
    use time::format_description::well_known::Rfc3339;
    time::OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00.000000+00:00".to_string())
}

fn local_message_id() -> String {
    const DISCORD_EPOCH_MS: u64 = 1_420_070_400_000;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(DISCORD_EPOCH_MS);
    let elapsed = now.saturating_sub(DISCORD_EPOCH_MS);
    let sequence = LOCAL_MESSAGE_COUNTER.fetch_add(1, Ordering::Relaxed) & 0xfff;
    ((elapsed << 22) | sequence).to_string()
}

fn add_local_payload(request: &serde_json::Value) -> Option<(String, serde_json::Value)> {
    let channel_id = request.get("channel_id").and_then(|v| v.as_str())?;
    let content = request.get("content").and_then(|v| v.as_str())?;
    if !valid_snowflake(channel_id) || content.len() > 4000 {
        return None;
    }
    let options = request.get("options").cloned().unwrap_or_else(|| serde_json::json!({}));
    let author_name = options
        .get("author")
        .and_then(|v| v.as_str())
        .filter(|name| !name.is_empty() && name.len() <= 80)
        .unwrap_or("Phoenix");
    // options.id overrides the generated snowflake: passing a value between two
    // existing message ids positions the note mid-history where the client
    // sorts by id, instead of appending at the end.
    // options.afterId positions the note right after the given message: snowflakes
    // are ordered, so target+1 inserts between it and the next message. Computed
    // here because u64 snowflake arithmetic overflows JS number precision.
    let id = options
        .get("id")
        .and_then(|v| v.as_str())
        .filter(|v| valid_snowflake(v) && v.len() >= 15)
        .map(str::to_string)
        .or_else(|| {
            options
                .get("afterId")
                .and_then(|v| v.as_str())
                .filter(|v| valid_snowflake(v))
                .and_then(|v| v.parse::<u64>().ok())
                .and_then(|n| n.checked_add(1))
                .map(|n| n.to_string())
        })
        .unwrap_or_else(local_message_id);
    let mut payload = serde_json::json!({
        "id": id,
        "channel_id": channel_id,
        "content": content,
        "timestamp": discord_timestamp(),
        "edited_timestamp": null,
        "type": 0,
        "flags": 0,
        "pinned": false,
        "tts": false,
        "mention_everyone": false,
        "mentions": [],
        "mention_roles": [],
        "attachments": [],
        "embeds": options.get("embeds").cloned().unwrap_or_else(|| serde_json::json!([])),
        "author": {
            "id": "1",
            "username": author_name,
            "global_name": author_name,
            "discriminator": "0000",
            "avatar": null,
            "bot": true,
            "public_flags": 0
        }
    });
    if let Some(guild_id) = options.get("guildId").and_then(|v| v.as_str()).filter(|v| valid_snowflake(v)) {
        payload["guild_id"] = serde_json::Value::String(guild_id.to_string());
    }
    Some((id, payload))
}

fn valid_message_patch(message: &serde_json::Value) -> bool {
    message.is_object()
        && message.get("id").and_then(|v| v.as_str()).is_some_and(valid_snowflake)
        && message.get("channel_id").and_then(|v| v.as_str()).is_some_and(valid_snowflake)
}

/// Applies a post-hook gateway payload to the bounded client-visible message cache.
pub fn apply_gateway_message(
    store: &MessageStore,
    topic: &str,
    payload: &serde_json::Value,
) {
    record_current_user(topic, payload);
    if !matches!(topic, "gateway:message_create" | "gateway:message_update" | "gateway:message_delete" | "gateway:message_delete_bulk") {
        return;
    }
    let Ok(mut store) = store.write() else {
        return;
    };
    if topic == "gateway:message_delete_bulk" {
        let Some(channel_id) = payload.get("channel_id").and_then(id_string) else {
            return;
        };
        let ids: Vec<String> = payload
            .get("ids")
            .and_then(|v| v.as_array())
            .map(|ids| ids.iter().filter_map(id_string).collect())
            .unwrap_or_default();
        if let Some(messages) = store.get_mut(&channel_id) {
            messages.retain(|message| {
                message
                    .get("id")
                    .and_then(id_string)
                    .is_none_or(|id| !ids.iter().any(|deleted| deleted == &id))
            });
        }
        return;
    }
    let (Some(channel_id), Some(message_id)) = (
        payload.get("channel_id").and_then(id_string),
        payload.get("id").and_then(id_string),
    ) else {
        return;
    };
    if topic == "gateway:message_delete" {
        if let Some(messages) = store.get_mut(&channel_id) {
            messages.retain(|message| message.get("id").and_then(id_string).as_deref() != Some(message_id.as_str()));
        }
        return;
    }
    if store.len() >= MESSAGE_CACHE_CHANNELS && !store.contains_key(&channel_id) {
        let first = store.keys().next().cloned();
        if let Some(first) = first {
            store.remove(&first);
        }
    }
    let messages = store.entry(channel_id).or_default();
    if let Some(existing) = messages
        .iter_mut()
        .find(|message| message.get("id").and_then(id_string).as_deref() == Some(message_id.as_str()))
    {
        merge_message(existing, payload);
    } else {
        messages.push_back(payload.clone());
    }
    while messages.len() > MESSAGE_CACHE_PER_CHANNEL {
        messages.pop_front();
    }
}

/// Native query API used by the QuickJS bridge. Input is JSON:
/// `{op:"list"|"get"|"channels"|"add_local"|"update_local"|"delete_local", ...}`.
pub fn query_messages(store: &MessageStore, raw: &str) -> String {
    let request: serde_json::Value = serde_json::from_str(raw).unwrap_or_else(|_| serde_json::json!({}));
    let op = request.get("op").and_then(|v| v.as_str()).unwrap_or("list");
    let Ok(store) = store.read() else {
        return "null".to_string();
    };
    match op {
        "add_local" => {
            let Some((id, mut payload)) = add_local_payload(&request) else {
                return serde_json::json!({ "queued": false }).to_string();
            };
            // reply-styled accessory: attaches the note visually to an existing
            // message the way a reply does, referencing the cached original
            let reply_to = request
                .get("options")
                .and_then(|o| o.get("replyTo"))
                .and_then(|v| v.as_str())
                .filter(|v| valid_snowflake(v))
                .map(str::to_string);
            if let Some(reply_to) = reply_to {
                let channel_id = request.get("channel_id").and_then(|v| v.as_str()).unwrap_or("");
                payload["type"] = serde_json::json!(19);
                payload["message_reference"] = serde_json::json!({
                    "type": 0,
                    "message_id": reply_to,
                    "channel_id": channel_id,
                });
                if let Some(original) = store
                    .get(channel_id)
                    .and_then(|messages| {
                        messages
                            .iter()
                            .find(|m| m.get("id").and_then(id_string).as_deref() == Some(reply_to.as_str()))
                    })
                {
                    payload["referenced_message"] = original.clone();
                }
            }
            let queued = queue_injection("MESSAGE_CREATE", payload.clone());
            return serde_json::json!({ "id": id, "queued": queued }).to_string();
        }
        "update_local" => {
            let Some(message) = request.get("message").filter(|message| valid_message_patch(message)) else {
                return serde_json::json!({ "queued": false }).to_string();
            };
            let queued = queue_injection("MESSAGE_UPDATE", message.clone());
            return serde_json::json!({ "queued": queued }).to_string();
        }
        "delete_local" => {
            let (Some(channel_id), Some(id)) = (
                request.get("channel_id").and_then(|v| v.as_str()),
                request.get("id").and_then(|v| v.as_str()),
            ) else {
                return serde_json::json!({ "queued": false }).to_string();
            };
            if !valid_snowflake(channel_id) || !valid_snowflake(id) {
                return serde_json::json!({ "queued": false }).to_string();
            }
            let mut payload = serde_json::json!({ "id": id, "channel_id": channel_id });
            if let Some(guild_id) = request.get("guild_id").and_then(|v| v.as_str()).filter(|v| valid_snowflake(v)) {
                payload["guild_id"] = serde_json::Value::String(guild_id.to_string());
            }
            let queued = queue_injection("MESSAGE_DELETE", payload.clone());
            return serde_json::json!({ "queued": queued }).to_string();
        }
        "current_user" => return current_user().map(|user| user.to_string()).unwrap_or_else(|| "null".to_string()),
        "channels" => serde_json::Value::Array(
            store.keys().cloned().map(serde_json::Value::String).collect(),
        )
        .to_string(),
        "get" => {
            let Some(channel_id) = request.get("channel_id").and_then(|v| v.as_str()) else {
                return "null".to_string();
            };
            let Some(message_id) = request.get("message_id").and_then(|v| v.as_str()) else {
                return "null".to_string();
            };
            store
                .get(channel_id)
                .and_then(|messages| {
                    messages.iter().find(|message| {
                        message.get("id").and_then(id_string).as_deref() == Some(message_id)
                    })
                })
                .map(serde_json::Value::to_string)
                .unwrap_or_else(|| "null".to_string())
        }
        _ => {
            let Some(channel_id) = request.get("channel_id").and_then(|v| v.as_str()) else {
                return "[]".to_string();
            };
            let limit = request.get("limit").and_then(|v| v.as_u64()).unwrap_or(50) as usize;
            let messages = store.get(channel_id).map(|messages| {
                messages
                    .iter()
                    .rev()
                    .take(limit)
                    .cloned()
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
            });
            serde_json::to_string(&messages.unwrap_or_default()).unwrap_or_else(|_| "[]".to_string())
        }
    }
}



pub type ToastHook = Arc<dyn Fn(&str) + Send + Sync>;

static TOAST_HOOK: OnceLock<ToastHook> = OnceLock::new();

/// Registers the platform toast renderer (the loader wires its overlay on
/// Windows). Without one, toasts are silently dropped.
pub fn set_toast_hook(hook: ToastHook) {
    let _ = TOAST_HOOK.set(hook);
}

pub fn emit_toast(text: &str) -> bool {
    TOAST_HOOK.get().map(|hook| {
        hook(text);
        true
    }).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caches_updates_and_deletes_messages() {
        let store = new_message_store();
        apply_gateway_message(
            &store,
            "gateway:message_create",
            &serde_json::json!({ "id": "1", "channel_id": "c", "content": "a" }),
        );
        apply_gateway_message(
            &store,
            "gateway:message_update",
            &serde_json::json!({ "id": "1", "channel_id": "c", "edited_timestamp": "now" }),
        );
        let got = query_messages(&store, r#"{"op":"get","channel_id":"c","message_id":"1"}"#);
        let message: serde_json::Value = serde_json::from_str(&got).unwrap();
        assert_eq!(message["content"], "a");
        assert_eq!(message["edited_timestamp"], "now");
        apply_gateway_message(
            &store,
            "gateway:message_delete",
            &serde_json::json!({ "id": "1", "channel_id": "c" }),
        );
        assert_eq!(query_messages(&store, r#"{"op":"get","channel_id":"c","message_id":"1"}"#), "null");
    }


    #[test]
    fn local_mutations_are_queued_through_injection_hook() {
        static CAPTURED: OnceLock<std::sync::Mutex<Vec<(String, serde_json::Value)>>> = OnceLock::new();
        let captured = CAPTURED.get_or_init(|| std::sync::Mutex::new(Vec::new()));
        set_message_injection_hook(Arc::new(|event, payload| {
            if let Some(captured) = CAPTURED.get()
                && let Ok(mut captured) = captured.lock()
            {
                captured.push((event.to_string(), payload.clone()));
            }
            true
        }));
        let store = new_message_store();
        let add: serde_json::Value = serde_json::from_str(&query_messages(
            &store,
            r#"{"op":"add_local","channel_id":"123","content":"note","options":{"author":"Phoenix"}}"#,
        ))
        .unwrap();
        assert_eq!(add["queued"], true);
        let id = add["id"].as_str().unwrap().to_string();
        assert!(valid_snowflake(&id));
        let update: serde_json::Value = serde_json::from_str(&query_messages(
            &store,
            &serde_json::json!({"op":"update_local","message":{"id":id,"channel_id":"123","content":"edited"}}).to_string(),
        ))
        .unwrap();
        assert_eq!(update["queued"], true);
        let delete: serde_json::Value = serde_json::from_str(&query_messages(
            &store,
            &serde_json::json!({"op":"delete_local","channel_id":"123","id":id}).to_string(),
        ))
        .unwrap();
        assert_eq!(delete["queued"], true);
        let events: Vec<_> = captured.lock().unwrap().iter().map(|(event, _)| event.clone()).collect();
        assert!(events.contains(&"MESSAGE_CREATE".to_string()));
        assert!(events.contains(&"MESSAGE_UPDATE".to_string()));
        assert!(events.contains(&"MESSAGE_DELETE".to_string()));
    }

    #[test]
    fn ready_event_populates_current_user() {
        let store = new_message_store();
        let ready = serde_json::json!({
            "user": {
                "id": "123456789012345678",
                "username": "phoenixamogus",
                "global_name": "Phoenix",
                "avatar": "abc123"
            }
        });
        apply_gateway_message(&store, "gateway:ready", &ready);
        let user = current_user().expect("current user recorded");
        assert_eq!(user["username"], "phoenixamogus");
        assert_eq!(current_user_id().as_deref(), Some("123456789012345678"));
        // a later current_user_update replaces the record
        apply_gateway_message(
            &store,
            "gateway:current_user_update",
            &serde_json::json!({"user": {"id": "999", "username": "other"}}),
        );
        assert_eq!(current_user_id().as_deref(), Some("999"));
    }

    #[test]
    fn local_message_payloads_are_shaped_and_validated() {
        let request = serde_json::json!({
            "channel_id": "123",
            "content": "local note",
            "options": { "author": "Note", "guildId": "456", "embeds": [] }
        });
        let (id, payload) = add_local_payload(&request).unwrap();
        assert!(valid_snowflake(&id));
        assert_eq!(payload["channel_id"], "123");
        assert_eq!(payload["guild_id"], "456");
        assert_eq!(payload["author"]["username"], "Note");
        assert_eq!(payload["tts"], false);
        assert!(add_local_payload(&serde_json::json!({"channel_id":"bad","content":"x"})).is_none());
        assert!(valid_message_patch(&serde_json::json!({"id":"1","channel_id":"2","content":"x"})));
        assert!(!valid_message_patch(&serde_json::json!({"id":"1"})));
    }
}
