// Message Notes: private local notes keyed by message ID, stored in
// plugin storage only. Commands: /note add <id> <text>, /note show <id>,
// /note list, /note del <id>, /note clear.

const KEY = "notes";

function load() {
  return phoenix.storage.get(KEY, {}) || {};
}

function save(notes) {
  phoenix.storage.set(KEY, notes);
}

function cmdNote(args) {
  const parts = String(args || "").trim().split(/\s+/);
  const sub = (parts[0] || "").toLowerCase();
  const notes = load();

  if (sub === "add") {
    const id = parts[1];
    const text = parts.slice(2).join(" ").trim();
    if (!id || text.length === 0) {
      return "Usage: /note add <message_id> <text>";
    }
    notes[id] = { text, at: Date.now() };
    save(notes);
    return "📝 Note saved for " + id + ".";
  }
  if (sub === "show") {
    const id = parts[1];
    if (!id) return "Usage: /note show <message_id>";
    const n = notes[id];
    return n ? "📝 " + n.text : "No note for " + id + ".";
  }
  if (sub === "del") {
    const id = parts[1];
    if (!id) return "Usage: /note del <message_id>";
    if (delete notes[id]) {
      save(notes);
      return "🗑️ Note removed for " + id + ".";
    }
    return "No note for " + id + ".";
  }
  if (sub === "list") {
    const ids = Object.keys(notes);
    if (ids.length === 0) return "No notes saved.";
    const shown = ids.slice(0, 15).map((id) => "- " + id + ": " + notes[id].text);
    return (
      "📝 " +
      ids.length +
      " note(s)" +
      (ids.length > 15 ? " (showing 15)" : "") +
      ":\n" +
      shown.join("\n")
    );
  }
  if (sub === "clear") {
    save({});
    return "🗑️ All notes cleared.";
  }
  return "Usage: /note add|show|del|list|clear …";
}

phoenix.commands.register({
  name: "note",
  description: "Attach a private local note to a message ID.",
  options: [
    { name: "args", type: "text", required: true, description: "add|show|del|list|clear …" },
  ],
  execute(args, ctx) {
    return cmdNote((ctx && ctx.options && ctx.options.args) || args);
  },
});

phoenix.log("message-notes ready");
