// Remind Me: local reminders surfaced as local-only messages in the
// channel they were set in. /remind 10m stretch — units s/m/h/d. The
// Phoenix scheduler fires the event even if you move channels; the note
// is never sent to anyone else.

const UNIT_MS = { s: 1000, m: 60000, h: 3600000, d: 86400000 };

function parseWhen(spec) {
  const m = String(spec).trim().match(/^(\d+)\s*([smhd])$/i);
  if (!m) return null;
  return parseInt(m[1], 10) * UNIT_MS[m[2].toLowerCase()];
}

phoenix.scheduler.on("reminder", (event) => {
  const payload = event && event.payload;
  if (!payload || typeof payload.text !== "string") return;
  const channelId = typeof payload.channelId === "string" ? payload.channelId : null;
  if (channelId) {
    phoenix.messages.addLocal(channelId, "", {
    embeds: [{
      type: "rich",
      title: "Promemoria",
      description: payload.text.slice(0, 1900),
      color: 15844367,
      footer: { text: "remind-me" }
    }]
  });
  }
  phoenix.log("reminder fired: " + payload.text);
});

phoenix.commands.register({
  name: "remind",
  description: "Set a reminder: /remind 10m stretch your legs",
  options: [
    { name: "spec", type: "text", required: true, description: "<n><s|m|h|d> reminder text" },
  ],
  execute(args, ctx) {
    const input = String((ctx && ctx.options && ctx.options.spec) || args || "").trim();
    const m = input.match(/^(\S+)\s+([\s\S]+)$/);
    if (!m) return "Usage: /remind 10m stretch your legs — units: s, m, h, d";
    const ms = parseWhen(m[1]);
    if (ms === null) return "Bad time spec '" + m[1] + "' — use e.g. 30s 10m 2h 1d";
    if (ms > 7 * 86400000) return "Max 7 days.";
    const result = phoenix.scheduler.schedule({
      topic: "reminder",
      delay_ms: ms,
      payload: { text: m[2], channelId: (ctx && ctx.channelId) || null },
    });
    if (!result || !result.ok) {
      return "Could not schedule: " + (result && result.error ? result.error : "scheduler unavailable");
    }
    const seconds = Math.round(ms / 1000);
    const human =
      seconds >= 86400 ? (seconds / 86400).toFixed(1) + "d"
      : seconds >= 3600 ? (seconds / 3600).toFixed(1) + "h"
      : seconds >= 60 ? Math.round(seconds / 60) + "m"
      : seconds + "s";
    return "⏰ Reminder set for " + human + ": " + m[2] + (result.task && result.task.id ? "  (id " + result.task.id + ")" : "");
  },
});

phoenix.commands.register({
  name: "remindlist",
  description: "List pending reminders.",
  options: [],
  execute() {
    const result = phoenix.scheduler.list();
    if (!result || !result.tasks || result.tasks.length === 0) return "No pending reminders.";
    return result.tasks
      .filter((t) => t.topic === "reminder")
      .map((t) => {
        const inMs = t.run_at_ms - Date.now();
        return t.id + ": in " + Math.max(0, Math.round(inMs / 1000)) + "s — " + (t.payload && t.payload.text ? t.payload.text : "(no text)");
      })
      .join("\n") || "No pending reminders.";
  },
});

phoenix.commands.register({
  name: "remindcancel",
  description: "Cancel a reminder by id: /remindcancel <id>",
  options: [{ name: "id", type: "text", required: true, description: "Task id from /remindlist." }],
  execute(args, ctx) {
    const id = String((ctx && ctx.options && ctx.options.id) || args || "").trim();
    if (id.length === 0) return "Usage: /remindcancel <id>";
    const result = phoenix.scheduler.cancel(id);
    return result && result.cancelled ? "Cancelled " + id : "No reminder with id " + id;
  },
});

phoenix.log("remind-me ready");
