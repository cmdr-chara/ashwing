// Destructive Action Guard: local confirmation for high-impact REST calls.

const settings = phoenix.settings.define({
  blockMessageDeletes: {
    type: "switch",
    title: "Block Message Deletes",
    description: "Prevent accidental message deletion requests.",
    default: true
  },
  blockChannelDeletes: {
    type: "switch",
    title: "Block Channel Deletes",
    description: "Prevent accidental channel deletion requests.",
    default: true
  },
  blockGuildDeletes: {
    type: "switch",
    title: "Block Guild Deletes",
    description: "Prevent guild deletion requests.",
    default: true
  },
  blockStructureDeletes: {
    type: "switch",
    title: "Block Role, Emoji, Sticker And Webhook Deletes",
    description: "Prevent deletion of server structure and integrations.",
    default: true
  },
  blockPermissionWrites: {
    type: "switch",
    title: "Block Permission Writes",
    description: "Prevent role and channel permission overwrite requests.",
    default: false
  },
  allowlist: {
    type: "text",
    title: "Allowed Guild, Channel Or Webhook IDs",
    description: "Comma-separated ids exempt from this guard.",
    default: ""
  },
  notify: {
    type: "switch",
    title: "Notify When Blocked",
    description: "Show a warning when a destructive request is blocked.",
    default: true
  }
});

function parts(path) {
  return String(path || "").split("/").filter(Boolean);
}

function allowed(ids) {
  const list = String(settings.allowlist || "").split(",").map((part) => part.trim()).filter(Boolean);
  return ids.some((id) => list.includes(id));
}

function deleteKind(path) {
  const p = parts(path);
  if (p[0] === "channels" && /^\d+$/.test(p[1] || "")) {
    if (p.length === 2) return settings.blockChannelDeletes ? { kind: "channel delete", ids: [p[1]] } : null;
    if (p[2] === "messages" && p.length === 4) return settings.blockMessageDeletes ? { kind: "message delete", ids: [p[1]] } : null;
    if (p[2] === "permissions" && p.length === 4) return settings.blockPermissionWrites ? { kind: "permission override delete", ids: [p[1]] } : null;
  }
  if (p[0] === "guilds" && /^\d+$/.test(p[1] || "")) {
    if (p.length === 2) return settings.blockGuildDeletes ? { kind: "guild delete", ids: [p[1]] } : null;
    if (["roles", "emojis", "stickers"].includes(p[2]) && p.length >= 4) {
      return settings.blockStructureDeletes ? { kind: p[2].slice(0, -1) + " delete", ids: [p[1]] } : null;
    }
  }
  if (p[0] === "webhooks" && /^\d+$/.test(p[1] || "") && p.length >= 2) {
    return settings.blockStructureDeletes ? { kind: "webhook delete", ids: [p[1]] } : null;
  }
  return null;
}

function writeKind(method, path) {
  if (method !== "PUT" && method !== "PATCH") return null;
  const p = parts(path);
  if (!settings.blockPermissionWrites) return null;
  if (p[0] === "guilds" && p[2] === "roles" && /^\d+$/.test(p[1] || "")) {
    return { kind: "role permission write", ids: [p[1]] };
  }
  if (p[0] === "channels" && p[2] === "permissions" && /^\d+$/.test(p[1] || "")) {
    return { kind: "channel permission write", ids: [p[1]] };
  }
  return null;
}

function counts() {
  return phoenix.storage.get("counts", {});
}

function refreshStats() {
  const all = counts();
  const keys = Object.keys(all).sort();
  phoenix.ui.updateRow("stats", {
    description: keys.length
      ? keys.map((key) => key + ": " + all[key]).join("\n")
      : "No destructive requests blocked yet."
  });
}

function blocked(hit, path) {
  if (!hit || allowed(hit.ids)) return undefined;
  const all = counts();
  all[hit.kind] = (all[hit.kind] || 0) + 1;
  phoenix.storage.set("counts", all);
  refreshStats();
  if (settings.notify) {
    const notices = phoenix.storage.get("notices", {});
    const now = Date.now();
    if ((notices[hit.kind] || 0) + 10000 <= now) {
      notices[hit.kind] = now;
      phoenix.storage.set("notices", notices);
      phoenix.notifications.notify({
        title: "Destructive action blocked",
        body: hit.kind + " was blocked for " + path + ". Disable the matching guard or allowlist the id if intentional.",
        severity: "warning",
        actions: [
          { id: "allow:" + hit.ids[0], label: "Allow This Id" },
          { id: "disable:" + hit.kind, label: "Disable This Guard" }
        ]
      });
    }
  }
  phoenix.log("blocked " + hit.kind + " for " + path);
  return false;
}

phoenix.ui.addRow({
  key: "stats",
  type: "text",
  label: "Blocked destructive requests",
  description: "No destructive requests blocked yet."
});
phoenix.ui.addRow({
  key: "reset",
  type: "button",
  label: "Reset Counters",
  description: "Clear local destructive-action counters."
});
phoenix.on("ui:destructive-action-guard:reset", () => {
  phoenix.storage.set("counts", {});
  phoenix.storage.set("notices", {});
  refreshStats();
  return null;
});


function addAllowlist(id) {
  const list = String(settings.allowlist || "").split(",").map((part) => part.trim()).filter(Boolean);
  if (!list.includes(id)) list.push(id);
  settings.allowlist = list.join(",");
}

function disableForKind(kind) {
  const keys = {
    "message delete": "blockMessageDeletes",
    "channel delete": "blockChannelDeletes",
    "guild delete": "blockGuildDeletes",
    "permission override delete": "blockPermissionWrites",
    "role permission write": "blockPermissionWrites",
    "channel permission write": "blockPermissionWrites",
    "webhook delete": "blockStructureDeletes",
    "role delete": "blockStructureDeletes",
    "emoji delete": "blockStructureDeletes",
    "sticker delete": "blockStructureDeletes"
  };
  const key = keys[kind];
  if (key) settings[key] = false;
  return key;
}

phoenix.on("notification-action:destructive-action-guard:*", (event) => {
  const action = event && typeof event.actionId === "string" ? event.actionId : "";
  if (action.startsWith("allow:")) {
    addAllowlist(action.slice("allow:".length));
    phoenix.notifications.success("Destructive Action Guard", "Id added to the allowlist.");
  } else if (action.startsWith("disable:")) {
    const key = disableForKind(action.slice("disable:".length));
    if (key) phoenix.notifications.success("Destructive Action Guard", "Matching guard disabled.");
  }
  return null;
});

phoenix.discord.onRequest({ method: "DELETE" }, (req) => blocked(deleteKind(req.path), req.path));
for (const method of ["PUT", "PATCH"]) {
  phoenix.discord.onRequest({ method }, (req) => blocked(writeKind(method, req.path), req.path));
}

refreshStats();
phoenix.log("destructive action guard ready");
