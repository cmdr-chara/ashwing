// Export Chat: copy recent channel messages to the clipboard, reading
// only the client's local store. Nothing is fetched or uploaded — it is
// a local convenience for archiving what you can already see.

function authorName(msg) {
  const a = msg && msg.author;
  if (!a) return "unknown";
  return String(a.global_name || a.username || a.id || "unknown");
}

phoenix.commands.register({
  name: "export",
  description: "Copy recent messages to clipboard: /export [count] — default 25, max 500",
  options: [{ name: "count", type: "text", required: false, description: "Number of messages (default 25)" }],
  execute(args, ctx) {
    const input = String((ctx && ctx.options && ctx.options.count) || args || "").trim();
    const count = input.length > 0 ? parseInt(input, 10) : 25;
    if (Number.isNaN(count) || count <= 0) return "Usage: /export [count] — 1 to 500";
    const limit = Math.min(count, 500);
    const channelId = ctx && ctx.channelId;
    if (!channelId) return "No channel context.";
    let msgs;
    try {
      msgs = phoenix.messages.list(channelId, limit);
    } catch (err) {
      return "Message store unavailable: " + err;
    }
    if (!Array.isArray(msgs) || msgs.length === 0) return "No locally stored messages in this channel.";
    const format = String(phoenix.getConfig().format || "markdown");
    const ordered = [...msgs].reverse();
    const lines = ordered.map((m) => {
      const who = authorName(m);
      const ts = typeof m.timestamp === "string" ? m.timestamp.replace("T", " ").slice(0, 16) : "";
      const content = String(m.content || "").trim();
      if (format === "plain") return "[" + ts + "] " + who + ": " + content;
      return "**" + who + "** · `" + ts + "`\n" + content;
    });
    const body = lines.join(format === "plain" ? "\n" : "\n\n");
    const ok = phoenix.ui.copy(body);
    return ok
      ? "📋 copied " + ordered.length + " messages to clipboard (" + body.length + " chars, " + format + ")"
      : "Clipboard write failed.";
  },
});

phoenix.log("export-chat ready");
