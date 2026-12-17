// Message Keeper: client-local deletion preservation and edit history.

function count(key) {
  const counts = phoenix.storage.get("counts", {});
  counts[key] = (counts[key] || 0) + 1;
  phoenix.storage.set("counts", counts);
  return counts[key];
}

function short(text, limit) {
  const value = String(text || "").replace(/\s+/g, " ").trim();
  return value.length > limit ? value.slice(0, limit - 1) + "…" : value;
}

function notice(channelId, enabled, text) {
  if (!enabled || !channelId) return;
  phoenix.messages.addLocal(String(channelId), text, { author: "Message Keeper" });
}

function deletionNotice(payload) {
  const cfg = phoenix.getConfig();
  const channelId = payload && payload.channel_id;
  const id = payload && payload.id;
  const old = channelId && id ? phoenix.messages.get(String(channelId), String(id)) : null;
  if (cfg.keepDeleted === true) {
    count("deleted-kept");
  }
  if (old && typeof old.content === "string" && old.content) {
    notice(channelId, cfg.deletionNotices !== false, "Deleted message hidden: " + short(old.content, 180));
  } else {
    notice(channelId, cfg.deletionNotices !== false, "A message deletion was hidden.");
  }
  return cfg.keepDeleted === true ? false : undefined;
}

phoenix.hook(phoenix.gateway.messageDelete, {
  before(payload) {
    if (!payload || typeof payload !== "object") return undefined;
    return deletionNotice(payload);
  }
});

phoenix.hook(phoenix.gateway.messageDeleteBulk, {
  before(payload) {
    if (!payload || typeof payload !== "object") return undefined;
    const cfg = phoenix.getConfig();
    const ids = Array.isArray(payload.ids) ? payload.ids.length : 0;
    if (cfg.keepDeleted === true && ids) {
      count("bulk-deleted-kept");
      notice(payload.channel_id, cfg.deletionNotices !== false, ids + " message deletions were hidden.");
    }
    return cfg.keepDeleted === true ? false : undefined;
  }
});

phoenix.hook(phoenix.gateway.messageUpdate, {
  before(payload) {
    if (!payload || typeof payload !== "object") return undefined;
    const cfg = phoenix.getConfig();
    if (cfg.editHistory === false) return undefined;
    const channelId = payload.channel_id;
    const id = payload.id;
    if (!channelId || !id || typeof payload.content !== "string") return undefined;
    const old = phoenix.messages.get(String(channelId), String(id));
    if (!old || typeof old.content !== "string" || old.content === payload.content) return undefined;
    count("edits-seen");
    notice(channelId, true, "Message edited. Previous text: " + short(old.content, 180));
    return undefined;
  }
});

phoenix.log("message keeper ready");
