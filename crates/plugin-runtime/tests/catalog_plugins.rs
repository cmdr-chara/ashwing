//! Catalog quality gate: every plugin shipped in catalog/plugins must load in
//! the QuickJS host and dispatch synthetic gateway events without errors —
//! no Discord client needed.

use std::fs;
use std::path::{Path, PathBuf};

use phoenix_plugin_runtime::engine::HookAction;
use phoenix_plugin_runtime::manifest::KNOWN_PERMISSIONS;
use phoenix_plugin_runtime::{PluginHost, RuntimeHandle};

fn catalog_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("catalog")
        .join("plugins")
}

fn stage(plugin: &Path, root: &Path) {
    let dest = root.join("plugins").join(plugin.file_name().unwrap());
    fs::create_dir_all(&dest).unwrap();
    for entry in fs::read_dir(plugin).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            fs::copy(entry.path(), dest.join(entry.file_name())).unwrap();
        }
    }
}

fn temp_root(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("phoenix-catalog-test-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_settings(root: &Path, plugin: &str, settings: serde_json::Value) {
    let config = serde_json::json!({
        "plugin_settings": { plugin: settings }
    });
    fs::write(root.join("config.json"), config.to_string()).unwrap();
}

#[test]
fn every_catalog_plugin_loads() {
    let catalog = catalog_dir();
    assert!(catalog.is_dir(), "catalog missing at {}", catalog.display());
    let mut count = 0;
    for entry in fs::read_dir(&catalog).unwrap() {
        let plugin = entry.unwrap().path();
        if !plugin.is_dir() {
            continue;
        }
        count += 1;
        let root = temp_root("load");
        stage(&plugin, &root);
        let mut host = PluginHost::new(root.clone());
        host.reload_all();
        let status = host.status();
        assert_eq!(
            status.loaded_plugins, 1,
            "catalog plugin {} failed to load: {:?}",
            plugin.display(),
            host.recent_logs()
        );
        // A malformed payload must never error the runtime: plugins see
        // untrusted wire data in production.
        host.dispatch("gateway:message_create", serde_json::json!(null));
        host.dispatch("gateway:message_create", serde_json::json!({}));
        host.dispatch("gateway:typing_start", serde_json::json!({}));
        let logs = host.recent_logs().join("\n");
        assert!(
            !logs.contains("error on '"),
            "catalog plugin {} errored on synthetic events: {logs}",
            plugin.display()
        );
        let _ = fs::remove_dir_all(&root);
    }
    assert!(count >= 2, "expected catalog plugins to test, found {count}");
}

#[test]
fn catalog_manifests_are_well_formed() {
    for entry in fs::read_dir(catalog_dir()).unwrap() {
        let plugin = entry.unwrap().path();
        if !plugin.is_dir() {
            continue;
        }
        let raw = fs::read_to_string(plugin.join("plugin.json")).unwrap();
        let manifest: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let id = manifest["id"].as_str().unwrap();
        assert_eq!(
            plugin.file_name().unwrap().to_str().unwrap(),
            id,
            "directory name must match the plugin id"
        );
        // Entry file must exist in the package.
        let entry_name = manifest["entry"].as_str().unwrap();
        assert!(
            plugin.join(entry_name).is_file(),
            "{id}: entry {entry_name} missing from package"
        );
        // Versions are semver-ish: three numeric components.
        let version = manifest["version"].as_str().unwrap();
        assert!(
            version.split('.').count() == 3
                && version.split('.').all(|part| part.parse::<u32>().is_ok()),
            "{id}: version {version} is not x.y.z"
        );
        // Permissions must come from the known capability set.
        if let Some(perms) = manifest["permissions"].as_array() {
            for perm in perms {
                let perm = perm.as_str().unwrap();
                assert!(
                    KNOWN_PERMISSIONS.contains(&perm),
                    "{id}: unknown permission {perm}"
                );
            }
        }
        // Select settings must declare at least two options.
        if let Some(settings) = manifest["settings"].as_array() {
            for setting in settings {
                if setting["type"].as_str() == Some("select") {
                    let options = setting["options"].as_array().map(|o| o.len()).unwrap_or(0);
                    assert!(options >= 2, "{id}: select setting needs options");
                }
            }
        }
    }
}

#[test]
fn mention_filter_drops_only_when_enabled() {
    let plugin = catalog_dir().join("mention-filter");
    if !plugin.is_dir() {
        return;
    }

    // Settings off: mass mentions pass through.
    let root = temp_root("mf-off");
    stage(&plugin, &root);
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    let res = host.dispatch(
        "gateway:message_create",
        serde_json::json!({ "content": "hi @everyone" }),
    );
    assert!(matches!(res, HookAction::Pass));
    let _ = fs::remove_dir_all(&root);

    // dropEveryone on: the event dies.
    let root = temp_root("mf-on");
    stage(&plugin, &root);
    write_settings(&root, "mention-filter", serde_json::json!({ "dropEveryone": true }));
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    let res = host.dispatch(
        "gateway:message_create",
        serde_json::json!({ "content": "hi @everyone" }),
    );
    assert!(matches!(res, HookAction::Drop));
    // @here is still passed while its own switch is off.
    let res = host.dispatch(
        "gateway:message_create",
        serde_json::json!({ "content": "hi @here" }),
    );
    assert!(matches!(res, HookAction::Pass));
    let _ = fs::remove_dir_all(&root);
}


#[test]
fn transport_hook_catalog_plugins_rewrite_and_drop() {
    let presence = catalog_dir().join("presence-controller");
    if presence.is_dir() {
        let root = temp_root("presence");
        stage(&presence, &root);
        write_settings(&root, "presence-controller", serde_json::json!({
            "mode": "idle",
            "stripActivities": true,
            "dropPresence": false
        }));
        let mut host = PluginHost::new(root.clone());
        host.reload_all();
        let action = host.dispatch(
            "gateway-send:3",
            serde_json::json!({"status":"online","activities":[{"name":"game"}]}),
        );
        assert_eq!(
            action,
            HookAction::Modify { payload: serde_json::json!({"status":"idle","activities":[]}) }
        );
        let _ = fs::remove_dir_all(&root);
    }

    let guard = catalog_dir().join("send-guard");
    if guard.is_dir() {
        let root = temp_root("send-guard");
        stage(&guard, &root);
        write_settings(&root, "send-guard", serde_json::json!({
            "trimMessages": true,
            "blockEmpty": true,
            "blockMassMentions": true,
            "hideTyping": true
        }));
        let mut host = PluginHost::new(root.clone());
        host.reload_all();
        let topic = "discord-request:post:/channels/1/messages";
        let action = host.dispatch(
            topic,
            serde_json::json!({"method":"POST","path":"/channels/1/messages","body":"{\"content\":\"  hello  \"}"}),
        );
        let HookAction::Modify { payload: action_payload } = action else {
            panic!("send-guard did not rewrite");
        };
        assert_eq!(action_payload["method"], "POST");
        assert_eq!(action_payload["path"], "/channels/1/messages");
        assert_eq!(action_payload["body"], "{\"content\":\"hello\"}");
        assert_eq!(
            host.dispatch(
                topic,
                serde_json::json!({"method":"POST","path":"/channels/1/messages","body":"{\"content\":\" @everyone \"}"}),
            ),
            HookAction::Drop
        );
        assert_eq!(
            host.dispatch(
                "discord-request:post:/channels/1/typing",
                serde_json::json!({"method":"POST","path":"/channels/1/typing","body":""}),
            ),
            HookAction::Drop
        );
        let _ = fs::remove_dir_all(&root);
    }
}


#[test]
fn command_guide_registers_local_commands_help() {
    let plugin = catalog_dir().join("command-guide");
    if !plugin.is_dir() {
        return;
    }
    let root = temp_root("command-guide");
    stage(&plugin, &root);
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    assert_eq!(host.status().loaded_plugins, 1, "logs={}", host.recent_logs().join("
"));
    let command = host
        .commands()
        .into_iter()
        .find(|command| command.name == "commands")
        .expect("commands registration");
    assert_eq!(command.plugin, "command-guide");
    assert!(command.options.as_ref().and_then(|options| options.get(0)).is_some());
    let payload = serde_json::json!({
        "method":"POST",
        "path":"/channels/7/messages",
        "body": serde_json::json!({"content":"/commands"}).to_string()
    });
    assert_eq!(
        host.dispatch("discord-request:post:/channels/7/messages", payload),
        HookAction::Drop
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn invite_control_filters_inbound_and_outbound_invites() {
    let plugin = catalog_dir().join("invite-control");
    if !plugin.is_dir() {
        return;
    }
    let root = temp_root("invite-control");
    stage(&plugin, &root);
    write_settings(&root, "invite-control", serde_json::json!({
        "blockInbound": true,
        "blockOutbound": true,
        "allowedInvites": "allowed"
    }));
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    assert_eq!(
        host.dispatch(
            "gateway:message_create",
            serde_json::json!({"id":"1","channel_id":"7","content":"join discord.gg/blocked"}),
        ),
        HookAction::Drop
    );
    assert!(matches!(
        host.dispatch(
            "gateway:message_create",
            serde_json::json!({"id":"2","channel_id":"7","content":"join discord.gg/allowed"}),
        ),
        HookAction::Pass
    ));
    assert_eq!(
        host.dispatch(
            "gateway:message_create",
            serde_json::json!({"id":"3","channel_id":"7","content":"join discord.gg/allowed or discord.gg/blocked"}),
        ),
        HookAction::Drop
    );
    let send = |content: &str| serde_json::json!({
        "method":"POST",
        "path":"/channels/7/messages",
        "body": serde_json::json!({"content":content}).to_string()
    });
    assert_eq!(
        host.dispatch("discord-request:post:/channels/7/messages", send("join discord.gg/blocked")),
        HookAction::Drop
    );
    assert!(matches!(
        host.dispatch("discord-request:post:/channels/7/messages", send("ordinary")),
        HookAction::Pass
    ));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn embed_control_strips_or_drops_inbound_media() {
    let plugin = catalog_dir().join("embed-control");
    if !plugin.is_dir() {
        return;
    }
    let root = temp_root("embed-control");
    stage(&plugin, &root);
    write_settings(&root, "embed-control", serde_json::json!({
        "stripEmbeds": true,
        "stripAttachments": true,
        "dropEmbedOnly": false
    }));
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    let action = host.dispatch(
        "gateway:message_create",
        serde_json::json!({
            "id":"1",
            "channel_id":"7",
            "content":"look",
            "embeds":[{"type":"rich"}],
            "attachments":[{"id":"a"}]
        }),
    );
    let HookAction::Modify { payload } = action else {
        panic!("expected media rewrite, got {action:?}");
    };
    assert_eq!(payload["embeds"], serde_json::json!([]));
    assert_eq!(payload["attachments"], serde_json::json!([]));
    assert_eq!(payload["content"], "look");
    assert_eq!(
        host.dispatch(
            "gateway:message_create",
            serde_json::json!({"id":"2","channel_id":"7","content":"","embeds":[{"type":"rich"}]}),
        ),
        HookAction::Modify { payload: serde_json::json!({"id":"2","channel_id":"7","content":"","embeds":[]}) }
    );
    let _ = fs::remove_dir_all(&root);

    let root = temp_root("embed-control-drop");
    stage(&plugin, &root);
    write_settings(&root, "embed-control", serde_json::json!({
        "stripEmbeds": true,
        "stripAttachments": false,
        "dropEmbedOnly": true
    }));
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    assert_eq!(
        host.dispatch(
            "gateway:message_create",
            serde_json::json!({"id":"3","channel_id":"7","content":"","embeds":[{"type":"rich"}]}),
        ),
        HookAction::Drop
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn attachment_guard_rewrites_and_blocks_multipart_uploads() {
    let plugin = catalog_dir().join("attachment-guard");
    if !plugin.is_dir() {
        return;
    }
    let root = temp_root("attachment-guard");
    stage(&plugin, &root);
    write_settings(&root, "attachment-guard", serde_json::json!({
        "blockAttachments": false,
        "blockedExtensions": ".exe,.scr",
        "stripFilenames": true
    }));
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    let topic = "discord-request:post:/channels/1/messages";
    let payload = serde_json::json!({
        "method":"POST",
        "path":"/channels/1/messages",
        "multipart":true,
        "body": serde_json::json!({"content":"","attachments":[{"id":"0","filename":"vacation.png"},{"id":"1","filename":"archive.tar.gz"}]}).to_string()
    });
    let action = host.dispatch(topic, payload);
    let HookAction::Modify { payload } = action else {
        panic!("expected multipart filename rewrite, got {action:?}");
    };
    let body: serde_json::Value = serde_json::from_str(payload["body"].as_str().unwrap()).unwrap();
    assert_eq!(body["attachments"][0]["filename"], "file-1.png");
    assert_eq!(body["attachments"][1]["filename"], "file-2.gz");
    assert_eq!(
        host.dispatch(
            topic,
            serde_json::json!({
                "method":"POST",
                "path":"/channels/1/messages",
                "multipart":true,
                "body": serde_json::json!({"content":"","attachments":[{"id":"0","filename":"installer.exe"}]}).to_string()
            }),
        ),
        HookAction::Drop
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn text_tools_command_transforms_message() {
    let plugin = catalog_dir().join("text-tools");
    if !plugin.is_dir() {
        return;
    }
    let root = temp_root("text-tools");
    stage(&plugin, &root);
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    assert_eq!(host.status().loaded_plugins, 1);
    let action = host.dispatch(
        "discord-request:post:/channels/123/messages",
        serde_json::json!({
            "method":"POST",
            "path":"/channels/123/messages",
            "body":"{\"content\":\"/upper hello world\"}"
        }),
    );
    assert_eq!(
        action,
        HookAction::Modify { payload: serde_json::json!({"body":"{\"content\":\"HELLO WORLD\"}"}) }
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn message_keeper_preserves_deletions_by_default() {
    let plugin = catalog_dir().join("message-keeper");
    if !plugin.is_dir() {
        return;
    }
    let root = temp_root("message-keeper");
    stage(&plugin, &root);
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    host.dispatch(
        "gateway:message_create",
        serde_json::json!({
            "id": "42",
            "channel_id": "7",
            "content": "remember me",
            "author": { "id": "9", "username": "tester" }
        }),
    );
    let action = host.dispatch(
        "gateway:message_delete",
        serde_json::json!({ "id": "42", "channel_id": "7" }),
    );
    assert!(matches!(action, HookAction::Drop), "action={action:?}; logs={}", host.recent_logs().join("\n"));
    let root = temp_root("message-keeper-off");
    stage(&plugin, &root);
    write_settings(&root, "message-keeper", serde_json::json!({
        "keepDeleted": false,
        "deletionNotices": false,
        "editHistory": false
    }));
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    let action = host.dispatch(
        "gateway:message_delete",
        serde_json::json!({ "id": "42", "channel_id": "7" }),
    );
    assert!(matches!(action, HookAction::Pass));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn analytics_blocker_drops_telemetry_requests() {
    let plugin = catalog_dir().join("analytics-blocker");
    if !plugin.is_dir() {
        return;
    }
    let root = temp_root("analytics-blocker");
    stage(&plugin, &root);
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    assert_eq!(
        host.dispatch(
            "discord-request:post:/science",
            serde_json::json!({"method":"POST","path":"/science","body":"{}"}),
        ),
        HookAction::Drop
    );
    assert_eq!(
        host.dispatch(
            "discord-request:post:/track",
            serde_json::json!({"method":"POST","path":"/track","body":"{}"}),
        ),
        HookAction::Drop
    );
    assert_eq!(
        host.dispatch(
            "discord-request:post:/metrics/guilds",
            serde_json::json!({"method":"POST","path":"/metrics/guilds","body":"{}"}),
        ),
        HookAction::Drop
    );
    assert_eq!(
        host.dispatch(
            "discord-request:post:/channels/1/messages",
            serde_json::json!({"method":"POST","path":"/channels/1/messages","body":"{\"content\":\"hello\"}"}),
        ),
        HookAction::Pass
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn read_receipt_control_only_drops_when_enabled() {
    let plugin = catalog_dir().join("read-receipt-control");
    if !plugin.is_dir() {
        return;
    }
    let root = temp_root("read-receipts-off");
    stage(&plugin, &root);
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    assert_eq!(
        host.dispatch(
            "discord-request:post:/channels/1/messages/2/ack",
            serde_json::json!({"method":"POST","path":"/channels/1/messages/2/ack","body":"{}"}),
        ),
        HookAction::Pass
    );
    let root = temp_root("read-receipts-on");
    stage(&plugin, &root);
    write_settings(&root, "read-receipt-control", serde_json::json!({
        "blockAcks": true,
        "includeBulkAcks": true
    }));
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    assert_eq!(
        host.dispatch(
            "discord-request:post:/channels/1/messages/2/ack",
            serde_json::json!({"method":"POST","path":"/channels/1/messages/2/ack","body":"{}"}),
        ),
        HookAction::Drop
    );
    assert_eq!(
        host.dispatch(
            "discord-request:post:/read-state/ack",
            serde_json::json!({"method":"POST","path":"/read-state/ack","body":"{}"}),
        ),
        HookAction::Drop
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn link_cleaner_rewrites_tracking_parameters() {
    let plugin = catalog_dir().join("link-cleaner");
    if !plugin.is_dir() {
        return;
    }
    let root = temp_root("link-cleaner");
    stage(&plugin, &root);
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    let action = host.dispatch(
        "discord-request:post:/channels/123/messages",
        serde_json::json!({
            "method":"POST",
            "path":"/channels/123/messages",
            "body":"{\"content\":\"look https://example.com/a?utm_source=x&id=1&fbclid=abc#part.\"}"
        }),
    );
    assert_eq!(
        action,
        HookAction::Modify { payload: serde_json::json!({"body":"{\"content\":\"look https://example.com/a?id=1#part.\"}"}) }
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn send_delay_guard_blocks_duplicate_messages() {
    let plugin = catalog_dir().join("send-delay-guard");
    if !plugin.is_dir() {
        return;
    }
    let root = temp_root("send-delay-guard");
    stage(&plugin, &root);
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    let topic = "discord-request:post:/channels/123/messages";
    let payload = || serde_json::json!({
        "method":"POST",
        "path":"/channels/123/messages",
        "body":"{\"content\":\"same text\"}"
    });
    assert_eq!(host.dispatch(topic, payload()), HookAction::Pass);
    assert_eq!(host.dispatch(topic, payload()), HookAction::Drop);
    let other = serde_json::json!({
        "method":"POST",
        "path":"/channels/123/messages",
        "body":"{\"content\":\"different text\"}"
    });
    assert_eq!(host.dispatch(topic, other), HookAction::Pass);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn content_filter_drops_configured_messages() {
    let plugin = catalog_dir().join("content-filter");
    if !plugin.is_dir() {
        return;
    }
    let root = temp_root("content-filter");
    stage(&plugin, &root);
    write_settings(&root, "content-filter", serde_json::json!({
        "blockedPhrases": "spam, scam",
        "blockedUserIds": "42",
        "blockedChannelIds": "99",
        "dropBots": true,
        "dropWebhooks": true
    }));
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    assert_eq!(
        host.dispatch(
            "gateway:message_create",
            serde_json::json!({"id":"1","channel_id":"2","content":"this is SPAM","author":{}}),
        ),
        HookAction::Drop
    );
    assert_eq!(
        host.dispatch(
            "gateway:message_create",
            serde_json::json!({"id":"1","channel_id":"99","content":"hello","author":{}}),
        ),
        HookAction::Drop
    );
    assert_eq!(
        host.dispatch(
            "gateway:message_create",
            serde_json::json!({"id":"1","channel_id":"2","content":"hello","author":{"id":"42"}}),
        ),
        HookAction::Drop
    );
    assert_eq!(
        host.dispatch(
            "gateway:message_create",
            serde_json::json!({"id":"1","channel_id":"2","content":"hello","author":{"bot":true}}),
        ),
        HookAction::Drop
    );
    assert_eq!(
        host.dispatch(
            "gateway:message_create",
            serde_json::json!({"id":"1","channel_id":"2","content":"hello","webhook_id":"3","author":{}}),
        ),
        HookAction::Drop
    );
    assert_eq!(
        host.dispatch(
            "gateway:message_create",
            serde_json::json!({"id":"1","channel_id":"2","content":"hello","author":{}}),
        ),
        HookAction::Pass
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn gateway_inspector_persists_ui_counter_rows() {
    let plugin = catalog_dir().join("gateway-inspector");
    if !plugin.is_dir() {
        return;
    }
    let root = temp_root("gateway-inspector-ui");
    stage(&plugin, &root);
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    host.dispatch(
        "gateway:message_create",
        serde_json::json!({"id":"1","channel_id":"2","content":"hello","author":{}}),
    );
    let ui = fs::read_to_string(root.join("plugins/gateway-inspector/ui.json")).unwrap();
    assert!(ui.contains("stats"));
    assert!(ui.contains("reset"));
    assert!(ui.contains("message_create: 1"));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn time_tools_timestamp_command_transforms_message() {
    let plugin = catalog_dir().join("time-tools");
    if !plugin.is_dir() {
        return;
    }
    let root = temp_root("time-tools");
    stage(&plugin, &root);
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    let action = host.dispatch(
        "discord-request:post:/channels/123/messages",
        serde_json::json!({
            "method":"POST",
            "path":"/channels/123/messages",
            "body":"{\"content\":\"/timestamp 1700000000\"}"
        }),
    );
    assert_eq!(
        action,
        HookAction::Modify { payload: serde_json::json!({"body":"{\"content\":\"<t:1700000000:f>\"}"}) }
    );
    assert_eq!(
        host.dispatch(
            "discord-request:post:/channels/123/messages",
            serde_json::json!({
                "method":"POST",
                "path":"/channels/123/messages",
                "body":"{\"content\":\"/snowflake 1369256263181230080\"}"
            }),
        ),
        HookAction::Drop
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn command_registry_rejects_cross_plugin_duplicates_and_cleans_up() {
    let root = temp_root("command-registry");
    for (id, source) in [
        ("command-a", "phoenix.commands.register({name:\"globalcollisionx\",execute(){return \"a\";}});"),
        ("command-b", "phoenix.commands.register({name:\"globalcollisionx\",execute(){return \"b\";}});"),
    ] {
        let dir = root.join("plugins").join(id);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("plugin.json"),
            format!(r#"{{"id":"{id}","name":"{id}","version":"1.0.0","entry":"index.js","permissions":["messages"]}}"#),
        )
        .unwrap();
        fs::write(dir.join("index.js"), source).unwrap();
    }
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    assert_eq!(host.status().loaded_plugins, 1);
    assert!(
        host.commands()
            .iter()
            .any(|command| command.name == "globalcollisionx" && command.plugin == "command-a")
    );
    fs::remove_dir_all(root.join("plugins")).unwrap();
    host.reload_all();
    assert!(
        host.commands()
            .iter()
            .all(|command| command.name != "globalcollisionx")
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn failed_plugin_load_rolls_back_command_registration() {
    let root = temp_root("failed-command-rollback");
    let dir = root.join("plugins").join("failing-command");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("plugin.json"),
        r#"{"id":"failing-command","name":"Failing Command","version":"1.0.0","entry":"index.js","permissions":["messages"]}"#,
    )
    .unwrap();
    let manifest = || {
        fs::write(
            dir.join("plugin.json"),
            r#"{"id":"failing-command","name":"Failing Command","version":"1.0.0","entry":"index.js","permissions":["messages"]}"#,
        )
        .unwrap();
    };
    manifest();
    fs::write(
        dir.join("index.js"),
        r#"phoenix.commands.register({name:"rollbackcollision",execute(){return "ok";}}); throw new Error("broken");"#,
    )
    .unwrap();
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    assert_eq!(host.status().loaded_plugins, 0);
    assert!(host.commands().iter().all(|command| command.name != "rollbackcollision"));
    fs::write(
        dir.join("index.js"),
        r#"phoenix.commands.register({name:"rollbackcollision",execute(){return "ok";}});"#,
    )
    .unwrap();
    manifest();
    host.reload_all();
    assert_eq!(host.status().loaded_plugins, 1);
    assert!(host.commands().iter().any(|command| command.name == "rollbackcollision"));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn dynamic_settings_migrate_out_of_plugin_package_directory() {
    let root = temp_root("settings-migration");
    let dir = root.join("plugins").join("settings-migration");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("plugin.json"),
        r#"{"id":"settings-migration","name":"Settings Migration","version":"1.0.0","entry":"index.js","permissions":["ui"]}"#,
    )
    .unwrap();
    fs::write(
        dir.join("index.js"),
        r#"const values = phoenix.settings.define({ mode: { type: "text", title: "Mode", default: "new" } });"#,
    )
    .unwrap();
    fs::write(dir.join("settings-values.json"), r#"{"mode":"legacy"}"#).unwrap();
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    assert_eq!(host.status().loaded_plugins, 1);
    let migrated = fs::read_to_string(root.join("plugin-settings").join("settings-migration.json")).unwrap();
    assert!(migrated.contains("legacy"));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn gateway_hook_registration_reports_permission_denial() {
    let root = temp_root("gateway-permission-registration");
    let dir = root.join("plugins").join("gateway-denied");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("plugin.json"),
        r#"{"id":"gateway-denied","name":"Gateway Denied","version":"1.0.0","entry":"index.js"}"#,
    )
    .unwrap();
    fs::write(
        dir.join("index.js"),
        r#"
        if (phoenix.hook(phoenix.gateway.messageCreate, { before() {} }) !== false) throw new Error("hook denied incorrectly");
        if (phoenix.on(phoenix.gateway.messageCreate, function() {}) !== false) throw new Error("after denied incorrectly");
        "#,
    )
    .unwrap();
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    assert_eq!(host.status().loaded_plugins, 1);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn storage_is_transactional_and_proto_safe() {
    let root = temp_root("storage-hardening");
    let dir = root.join("plugins").join("storage-hardening");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("plugin.json"),
        r#"{"id":"storage-hardening","name":"Storage Hardening","version":"1.0.0","entry":"index.js","permissions":["storage"]}"#,
    )
    .unwrap();
    fs::write(
        dir.join("index.js"),
        r#"
        phoenix.storage.set("__proto__", { polluted: false });
        phoenix.storage.set("large", "x".repeat(1024 * 1024));
        "#,
    )
    .unwrap();
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    assert_eq!(host.status().loaded_plugins, 0);
    let raw = fs::read_to_string(root.join("storage").join("storage-hardening.json")).unwrap();
    assert!(raw.contains("polluted"));
    assert!(!raw.contains(&"x".repeat(1024)));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn stores_sql_returns_a_promise() {
    let root = temp_root("stores-promise-shape");
    let dir = root.join("plugins").join("stores-promise");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("plugin.json"),
        r#"{"id":"stores-promise","name":"Stores Promise","version":"1.0.0","entry":"index.js","permissions":["gateway","storage"]}"#,
    )
    .unwrap();
    fs::write(
        dir.join("index.js"),
        r#"
        phoenix._stores = function() { return JSON.stringify({ rows: [{ id: "1" }] }); };
        const result = phoenix.stores.sql("select 1");
        if (!result || typeof result.then !== "function") throw new Error("sql did not return a promise");
        result.then((rows) => phoenix.storage.set("rows", rows.length));
        "#,
    )
    .unwrap();
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    assert_eq!(host.status().loaded_plugins, 1);
    let raw = fs::read_to_string(root.join("storage").join("stores-promise.json")).unwrap();
    assert!(raw.contains("1"), "{raw}");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn gateway_signals_resolve_dynamically() {
    let root = temp_root("gateway-dynamic-signals");
    let dir = root.join("plugins").join("gateway-signals");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("plugin.json"),
        r#"{"id":"gateway-signals","name":"Gateway Signals","version":"1.0.0","entry":"index.js","permissions":["gateway"]}"#,
    )
    .unwrap();
    fs::write(
        dir.join("index.js"),
        r#"
        if (!phoenix.gateway.messageReactionAdd || phoenix.gateway.messageReactionAdd.topic !== "gateway:message_reaction_add") throw new Error("dynamic signal missing");
        if (phoenix.gateway.event("messageReactionAdd") !== phoenix.gateway.messageReactionAdd) throw new Error("uncached signal mismatch");
        if (phoenix.gateway.onSend === undefined) throw new Error("send hook missing");
        "#,
    )
    .unwrap();
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    assert_eq!(host.status().loaded_plugins, 1);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn command_definitions_are_validated_at_registration() {
    let root = temp_root("command-definition-validation");
    let dir = root.join("plugins").join("invalid-command");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("plugin.json"),
        r#"{"id":"invalid-command","name":"Invalid Command","version":"1.0.0","entry":"index.js","permissions":["messages"]}"#,
    )
    .unwrap();
    fs::write(
        dir.join("index.js"),
        r#"
        phoenix.commands.register({ name: "badoptions", options: [
            { name: "x" },
            { name: "x" }
        ], execute() {} });
        "#,
    )
    .unwrap();
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    assert_eq!(host.status().loaded_plugins, 0);
    fs::write(
        dir.join("index.js"),
        r#"
        phoenix.commands.register({ name: "grouped", subcommands: [
            { name: "outer", subcommands: [
                { name: "inner", subcommands: [{ name: "too-deep", execute() {} }] }
            ] }
        ], execute() {} });
        "#,
    )
    .unwrap();
    host.reload_all();
    assert_eq!(host.status().loaded_plugins, 0);
    fs::write(
        dir.join("index.js"),
        r#"phoenix.commands.register({ name: "validcmd", options: [{ name: "count", type: "integer", minValue: 1, maxValue: 3 }], execute() {} });"#,
    )
    .unwrap();
    host.reload_all();
    assert_eq!(host.status().loaded_plugins, 1);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn voice_controller_rewrites_and_drops_voice_state() {
    let plugin = catalog_dir().join("voice-controller");
    if !plugin.is_dir() {
        return;
    }
    let root = temp_root("voice-controller");
    stage(&plugin, &root);
    write_settings(&root, "voice-controller", serde_json::json!({
        "forceMute": true,
        "forceDeafen": true,
        "disableVideo": true,
        "dropUpdates": false
    }));
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    assert_eq!(host.status().loaded_plugins, 1);
    assert_eq!(
        host.dispatch(
            "gateway-send:4",
            serde_json::json!({"guild_id":"1","channel_id":"2","self_mute":false,"self_deaf":false,"self_video":true}),
        ),
        HookAction::Modify { payload: serde_json::json!({"guild_id":"1","channel_id":"2","self_mute":true,"self_deaf":true,"self_video":false}) }
    );
    write_settings(&root, "voice-controller", serde_json::json!({
        "forceMute": true,
        "forceDeafen": true,
        "disableVideo": true,
        "dropUpdates": true
    }));
    host.reload_all();
    assert_eq!(
        host.dispatch(
            "gateway-send:4",
            serde_json::json!({"guild_id":"1","channel_id":"2","self_mute":false,"self_deaf":false}),
        ),
        HookAction::Drop
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn reaction_controller_controls_incoming_and_outgoing_reactions() {
    let plugin = catalog_dir().join("reaction-controller");
    if !plugin.is_dir() {
        return;
    }
    let root = temp_root("reaction-controller");
    stage(&plugin, &root);
    write_settings(&root, "reaction-controller", serde_json::json!({
        "blockOutgoing": true,
        "hideIncoming": true
    }));
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    assert_eq!(host.status().loaded_plugins, 1);
    assert_eq!(
        host.dispatch(
            "gateway:message_reaction_add",
            serde_json::json!({"message_id":"1","channel_id":"2"}),
        ),
        HookAction::Drop
    );
    assert_eq!(
        host.dispatch(
            "discord-request:put:/channels/2/messages/1/reactions/%F0%9F%91%8D/@me",
            serde_json::json!({"method":"PUT","path":"/channels/2/messages/1/reactions/%F0%9F%91%8D/@me","body":""}),
        ),
        HookAction::Drop
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn rate_limit_guard_counts_429_without_storing_bodies() {
    let plugin = catalog_dir().join("rate-limit-guard");
    if !plugin.is_dir() {
        return;
    }
    let root = temp_root("rate-limit-guard");
    stage(&plugin, &root);
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    assert_eq!(host.status().loaded_plugins, 1);
    assert_eq!(
        host.dispatch(
            "discord-response:get:/channels/123456789/messages",
            serde_json::json!({
                "method":"GET",
                "path":"/channels/123456789/messages",
                "status":429,
                "statusText":"Too Many Requests",
                "headers":{"retry-after":"1.5","content-type":"application/json"},
                "body":"{\"message\":\"rate limited\",\"retry_after\":1.5,\"global\":false}"
            }),
        ),
        HookAction::Pass
    );
    let notifications = fs::read_to_string(root.join("notifications.json")).unwrap();
    assert!(notifications.contains("Discord rate limit"));
    assert!(notifications.contains("retry after 1.50s"));
    assert!(notifications.contains("mute-rate"));
    assert_eq!(
        host.dispatch(
            "notification-action:rate-limit-guard:mute-rate",
            serde_json::json!({"actionId":"mute-rate"}),
        ),
        HookAction::Pass
    );
    let values: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(root.join("plugin-settings").join("rate-limit-guard.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(values["notify"], false);
    let stored = fs::read_to_string(root.join("storage").join("rate-limit-guard.json")).unwrap();
    assert!(stored.contains("rateLimited"));
    assert!(!stored.contains("rate limited"));
    assert!(!stored.contains("123456789"));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn automation_reminder_end_to_end_schedule_and_notification() {
    let plugin = catalog_dir().join("automation-reminder");
    if !plugin.is_dir() {
        return;
    }
    let root = temp_root("automation-reminder");
    stage(&plugin, &root);
    write_settings(
        &root,
        "automation-reminder",
        serde_json::json!({ "delaySeconds": 1, "message": "test reminder fired" }),
    );

    let handle = RuntimeHandle::spawn(root.clone(), None).unwrap();
    handle
        .dispatch(
            "ui:automation-reminder:schedule".to_string(),
            serde_json::json!({ "type": "button" }),
        )
        .unwrap();
    assert_eq!(
        phoenix_plugin_runtime::scheduler::list_tasks(&root, "automation-reminder")
            .unwrap()
            .len(),
        1
    );

    let path = phoenix_plugin_runtime::notifications::notifications_path(&root);
    let mut fired = false;
    for _ in 0..50 {
        if fs::read_to_string(&path)
            .ok()
            .is_some_and(|raw| raw.contains("test reminder fired"))
        {
            fired = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(fired, "scheduled catalog reminder did not fire");
    assert!(
        phoenix_plugin_runtime::scheduler::list_tasks(&root, "automation-reminder")
            .unwrap()
            .is_empty()
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn destructive_action_guard_blocks_default_dangerous_deletes() {
    let plugin = catalog_dir().join("destructive-action-guard");
    if !plugin.is_dir() {
        return;
    }
    let root = temp_root("destructive-action-guard");
    stage(&plugin, &root);
    let mut host = PluginHost::new(root.clone());
    host.reload_all();
    assert_eq!(
        host.dispatch(
            "discord-request:delete:/channels/1/messages/2",
            serde_json::json!({"method":"DELETE","path":"/channels/1/messages/2","body":""}),
        ),
        HookAction::Drop
    );
    assert_eq!(
        host.dispatch(
            "discord-request:put:/guilds/1/roles/2",
            serde_json::json!({"method":"PUT","path":"/guilds/1/roles/2","body":"{}"}),
        ),
        HookAction::Pass
    );

    let allowed_root = temp_root("destructive-action-guard-allowlist");
    stage(&plugin, &allowed_root);
    fs::create_dir_all(allowed_root.join("plugin-settings")).unwrap();
    fs::write(
        allowed_root.join("plugin-settings").join("destructive-action-guard.json"),
        serde_json::json!({"allowlist":"1"}).to_string(),
    )
    .unwrap();
    let mut allowed_host = PluginHost::new(allowed_root.clone());
    allowed_host.reload_all();
    assert_eq!(
        allowed_host.dispatch(
            "discord-request:delete:/channels/1/messages/2",
            serde_json::json!({"method":"DELETE","path":"/channels/1/messages/2","body":""}),
        ),
        HookAction::Pass
    );
    let _ = fs::remove_dir_all(&allowed_root);
    let counts: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(root.join("storage").join("destructive-action-guard.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(counts["counts"]["message delete"], 1);

    let center: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(root.join("notifications.json")).unwrap(),
    )
    .unwrap();
    let actions = center["notifications"][0]["actions"].as_array().unwrap();
    assert!(actions.iter().any(|action| action["id"] == "allow:1"));
    assert!(actions.iter().any(|action| action["id"] == "disable:message delete"));

    assert_eq!(
        host.dispatch(
            "notification-action:destructive-action-guard:disable:message delete",
            serde_json::json!({"actionId":"disable:message delete"}),
        ),
        HookAction::Pass
    );
    let values: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(root.join("plugin-settings").join("destructive-action-guard.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(values["blockMessageDeletes"], false);
    assert_eq!(
        host.dispatch(
            "discord-request:delete:/channels/1/messages/2",
            serde_json::json!({"method":"DELETE","path":"/channels/1/messages/2","body":""}),
        ),
        HookAction::Pass
    );
    let _ = fs::remove_dir_all(&root);
}
