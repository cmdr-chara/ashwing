function usage(command) {
  if (Array.isArray(command.subcommands) && command.subcommands.length) return "<subcommand>";
  if (!Array.isArray(command.options)) return "";
  return command.options.slice(0, 4).map((option) => {
    return option.required === true ? "<" + option.name + ">" : "[" + option.name + "]";
  }).join(" ");
}

function line(command) {
  const tail = usage(command);
  const invoke = "/" + command.name + (tail ? " " + tail : "");
  return invoke + " — " + (command.description || command.plugin || "plugin command");
}

phoenix.commands.register({
  name: "commands",
  description: "List Phoenix plugin commands",
  options: [{ name: "query", type: "text", required: false, description: "Command name or text to search" }],
  execute(args, ctx) {
    const query = String(ctx.options.query || "").trim().toLowerCase();
    let commands = phoenix.commands.list().slice().sort((a, b) => a.name.localeCompare(b.name));
    if (query) {
      commands = commands.filter((command) => {
        return command.name.indexOf(query) >= 0 || String(command.description || "").toLowerCase().indexOf(query) >= 0;
      });
    }
    if (!commands.length) {
      ctx.reply("Phoenix commands: no matches" + (query ? " for `" + query + "`" : "") + ".");
      return false;
    }
    const maximum = Math.max(1, Math.min(30, Number(phoenix.getConfig().maximumRows) || 12));
    const shown = commands.slice(0, maximum).map(line);
    const hidden = commands.length - shown.length;
    ctx.reply("Phoenix commands:\n" + shown.join("\n") + (hidden > 0 ? "\n…and " + hidden + " more" : ""));
    return false;
  }
});

phoenix.log("command guide ready");
