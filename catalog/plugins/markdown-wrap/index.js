// Markdown Wrap: wrap text in Discord markdown constructs via slash
// commands. Local formatting only.

function eachLine(text, fn) {
  return text.split(/\r?\n/).map(fn).join("\n");
}

function register(name, description, wrap) {
  phoenix.commands.register({
    name,
    description,
    options: [{ name: "text", type: "text", required: true, description: "Text to wrap." }],
    execute(args, ctx) {
      const input = String((ctx && ctx.options && ctx.options.text) || args || "");
      if (input.length === 0) return "Usage: /" + name + " <text>";
      return wrap(input);
    },
  });
}

register("spoiler", "Hide the whole text behind spoiler bars.", (t) => "||" + t + "||");
register("spoilereach", "Spoiler each line separately.", (t) => eachLine(t, (l) => "||" + l + "||"));
register("quote", "Format as a block quote.", (t) => eachLine(t, (l) => "> " + l));
register("code", "Wrap in a code block.", (t) => "```\n" + t + "\n```");
register("bold", "Bold text.", (t) => "**" + t + "**");
register("italic", "Italic text.", (t) => "*" + t + "*");
register("underline", "Underlined text.", (t) => "__" + t + "__");
register("strikemd", "Strikethrough via markdown.", (t) => "~~" + t + "~~");
register("subtext", "Subtext (small note line).", (t) => "-# " + t);
register("header", "Format as a markdown header.", (t) => "## " + t);
register("masked", "Masked link: /masked label | url", (t) => {
  const parts = t.split("|").map((s) => s.trim());
  if (parts.length !== 2 || !/^https?:\/\//.test(parts[1])) {
    return "Usage: /masked label | https://url";
  }
  return "[" + parts[0] + "](" + parts[1] + ")";
});

phoenix.log("markdown-wrap ready");
