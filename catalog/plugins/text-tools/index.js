phoenix.commands.register({
  name: "shrug",
  description: "Send a shrug",
  execute() {
    return "¯\\_(ツ)_/¯";
  }
});

phoenix.commands.register({
  name: "upper",
  description: "Uppercase text",
  options: [{ name: "text", type: "text", required: true, description: "Text to transform" }],
  execute(args, ctx) {
    return ctx.options.text.toUpperCase();
  }
});

phoenix.commands.register({
  name: "note",
  description: "Keep a local-only note in this channel",
  options: [{ name: "text", type: "text", required: true, description: "Note text" }],
  execute(args, ctx) {
    ctx.reply("Note: " + ctx.options.text);
  }
});

phoenix.log("text tools ready");
