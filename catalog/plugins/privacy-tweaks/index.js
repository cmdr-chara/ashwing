const cfg = phoenix.getConfig();

function dropWhen(topic, enabled, label) {
  phoenix.on(topic, () => {
    if (!enabled) return null;
    phoenix.log("dropped " + label);
    return { action: "drop" };
  });
}

dropWhen("gateway:typing_start", cfg.hideTyping === true, "typing_start");
dropWhen("gateway:presence_update", cfg.hidePresence === true, "presence_update");
dropWhen("gateway:sessions_replace", cfg.hideSessions === true, "sessions_replace");
phoenix.log("privacy tweaks ready");
