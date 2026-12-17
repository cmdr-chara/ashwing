// Streaks: personal daily-habit streak tracking, fully local. Data is
// a map of habit name -> { count, lastDay, best }.

function load() {
  return phoenix.storage.get("streaks") || {};
}
function save(data) {
  phoenix.storage.set("streaks", data);
}
function today() {
  return new Date().toISOString().slice(0, 10);
}
function yesterday() {
  return new Date(Date.now() - 86400000).toISOString().slice(0, 10);
}

phoenix.commands.register({
  name: "streak",
  description: "Habit streaks: /streak, /streak did <habit>, /streak drop <habit>",
  options: [
    {
      name: "action",
      type: "text",
      required: false,
      description: "(empty) | did <habit> | drop <habit>",
    },
  ],
  execute(args, ctx) {
    const input = String((ctx && ctx.options && ctx.options.action) || args || "").trim();
    const data = load();
    const m = input.match(/^(did|drop)\s+(.+)$/i);

    if (!m) {
      const names = Object.keys(data);
      if (names.length === 0) return "No streaks yet — /streak did <habit> to start one.";
      return names.map((name) => {
        const s = data[name];
        const alive = s.lastDay === today() || s.lastDay === yesterday();
        const count = alive ? s.count : 0;
        return "🔥 " + name + ": " + count + " day" + (count === 1 ? "" : "s") +
          (s.best > count ? " (best " + s.best + ")" : "") +
          (alive ? "" : " — broken, mark it done to restart");
      }).join("\n");
    }

    const action = m[1].toLowerCase();
    const habit = m[2].trim().toLowerCase();
    if (action === "drop") {
      if (!data[habit]) return "No streak named '" + habit + "'.";
      delete data[habit];
      save(data);
      return "Dropped streak '" + habit + "'.";
    }

    const entry = data[habit] || { count: 0, lastDay: "", best: 0 };
    const t = today();
    if (entry.lastDay === t) {
      return "Already marked '" + habit + "' today — current streak " + entry.count + ".";
    }
    entry.count = entry.lastDay === yesterday() ? entry.count + 1 : 1;
    entry.lastDay = t;
    entry.best = Math.max(entry.best, entry.count);
    data[habit] = entry;
    save(data);
    return "🔥 " + habit + " day " + entry.count + (entry.count === entry.best && entry.count > 1 ? " — best ever!" : "");
  },
});

phoenix.log("streaks ready");
