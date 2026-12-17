phoenix.log(String(phoenix.getConfig().greeting || "hello-phoenix initialized"));

phoenix.on("lifecycle:ready", (ev) => {
    const boots = (phoenix.storage.get("boots", 0) || 0) + 1;
    phoenix.storage.set("boots", boots);
    phoenix.log("host ready pid=" + ev.pid + " boots=" + boots);
    return { action: "pass" };
});

for (const topic of ["phoenix:session", "phoenix:window", "phoenix:appearance", "phoenix:presence", "phoenix:game_mode"]) {
    phoenix.on(topic, (ev) => {
        if (phoenix.getConfig().count_events === false) return { action: "pass" };
        const key = "count:" + topic;
        const next = (phoenix.storage.get(key, 0) || 0) + 1;
        phoenix.storage.set(key, next);
        if (next === 1) {
            phoenix.log("first live event on " + topic + " (" + ev.target + ")");
        }
        return { action: "pass" };
    });
}

phoenix.on("net:connect", (ev) => {
    const cfg = phoenix.getConfig();
    const hosts = phoenix.storage.get("seen_hosts", {}) || {};
    const max = Number(cfg.max_hosts) > 0 ? Number(cfg.max_hosts) : 50;
    if (ev.host in hosts || Object.keys(hosts).length < max) {
        hosts[ev.host] = (hosts[ev.host] || 0) + 1;
        phoenix.storage.set("seen_hosts", hosts);
    }
    if (hosts[ev.host] === 1 && cfg.log_connections !== false) {
        phoenix.log("net:connect -> " + ev.host + ":" + ev.port);
    }
    if (Array.isArray(cfg.blocked_hosts) && cfg.blocked_hosts.includes(ev.host)) {
        phoenix.log("blocked host: " + ev.host);
        return { action: "drop" };
    }
    return { action: "pass" };
});

phoenix.on("gateway:message_create", (msg) => {
    if (msg && typeof msg.content === "string" && msg.content.startsWith("!ping")) {
        return {
            action: "modify",
            payload: { ...msg, content: msg.content + " [phoenix-mod]" },
        };
    }
    return { action: "pass" };
});

// UI injection demo: rows contributed to the Plugins page.
phoenix.ui.addPage({ key: "tools", title: "Hello Phoenix Tools", description: "Rows below are contributed by the plugin itself." });
phoenix.ui.addRow({
    key: "verbose",
    label: "Verbose UI events",
    description: "Log every ui event this plugin receives.",
    type: "switch",
    checked: phoenix.storage.get("ui_verbose", false)
});
phoenix.ui.addRow({
    key: "reset-counters",
    label: "Reset event counters",
    description: "Clear the per-topic event counters in the DataStore.",
    type: "button"
});
phoenix.on("ui:" + phoenix.pluginId + ":verbose", (ev) => {
    phoenix.storage.set("ui_verbose", ev.checked === true);
    phoenix.log("ui verbose " + (ev.checked ? "on" : "off"));
    return { action: "pass" };
});
phoenix.on("ui:" + phoenix.pluginId + ":reset-counters", () => {
    const all = phoenix.storage.all();
    for (const k of Object.keys(all)) {
        if (k.startsWith("count:")) phoenix.storage.set(k, 0);
    }
    phoenix.log("counters reset");
    return { action: "pass" };
});
