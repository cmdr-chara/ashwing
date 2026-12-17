// @name Shout Test
// @description Single-file install test: /shout echoes text in caps
// @version 1.0.0
// @author PhoenixTest
// @permissions messages

phoenix.commands.register({
  name: "shout",
  description: "Echoes the argument in uppercase.",
  options: [{ name: "text", type: "text", required: true, description: "text to shout" }],
  execute(args, ctx) {
    return String((ctx && ctx.options && ctx.options.text) || args || "").toUpperCase();
  },
});
