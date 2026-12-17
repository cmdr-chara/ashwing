// Gateway Inspector: live dynamic settings plus persistent counters.
// Values in the legacy manifest settings are used once as dynamic defaults.

const legacy = phoenix.getConfig();
const settings = phoenix.settings.define({
  messages: {
    type: "switch",
    title: "Log Messages",
    description: "Log message_create/message_update/message_delete events.",
    default: legacy.messages !== false
  },
  typing: {
    type: "switch",
    title: "Log Typing",
    description: "Log typing_start events.",
    default: legacy.typing === true
  },
  presence: {
    type: "switch",
    title: "Log Presence",
    description: "Log presence_update events.",
    default: legacy.presence === true
  }
});

function countsSummary() {
  const counts = phoenix.storage.get("counts", {});
  const keys = Object.keys(counts).sort();
  if (!keys.length) return "No events counted yet.";
  return keys.map((key) => key + ": " + counts[key]).join(" · ");
}

function refreshStatsRow() {
  phoenix.ui.updateRow("stats", { description: countsSummary() });
}

function bump(label) {
  const counts = phoenix.storage.get("counts", {});
  counts[label] = (counts[label] || 0) + 1;
  phoenix.storage.set("counts", counts);
  refreshStatsRow();
  return counts[label];
}

function watch(topic, label, enabled) {
  phoenix.on(topic, () => {
    if (!enabled()) return null;
    const n = bump(label);
    phoenix.log(label + " event #" + n);
    return null;
  });
}

phoenix.ui.addRow({
  key: "stats",
  type: "text",
  label: "Gateway event counters",
  description: countsSummary()
});
phoenix.ui.addRow({
  key: "reset",
  type: "button",
  label: "Reset Gateway Counters",
  description: "Clear the persistent event counters shown above."
});
phoenix.on("ui:gateway-inspector:reset", () => {
  phoenix.storage.set("counts", {});
  refreshStatsRow();
  return null;
});

watch("gateway:message_create", "message_create", () => settings.messages);
watch("gateway:message_update", "message_update", () => settings.messages);
watch("gateway:message_delete", "message_delete", () => settings.messages);
watch("gateway:typing_start", "typing_start", () => settings.typing);
watch("gateway:presence_update", "presence_update", () => settings.presence);

const seen = phoenix.storage.get("counts", {});
const total = Object.values(seen).reduce((a, b) => a + b, 0);
phoenix.log("gateway inspector ready, " + total + " events in history");
refreshStatsRow();
