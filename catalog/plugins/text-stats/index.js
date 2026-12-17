// Text Statistics: character/word/line/byte counting slash commands.

function stats(text) {
  const chars = [...text].length;
  const words = text.trim().length === 0 ? 0 : text.trim().split(/\s+/).length;
  const lines = text.length === 0 ? 0 : text.split(/\r?\n/).length;
  let bytes = 0;
  for (const ch of text) {
    const code = ch.codePointAt(0);
    bytes += code < 0x80 ? 1 : code < 0x800 ? 2 : code < 0x10000 ? 3 : 4;
  }
  const upper = (text.match(/[A-Z]/g) || []).length;
  const lower = (text.match(/[a-z]/g) || []).length;
  const digits = (text.match(/\d/g) || []).length;
  return (
    "📊 " + chars + " chars · " + words + " words · " + lines + " lines · " +
    bytes + " utf-8 bytes\n" +
    "a-z " + lower + " · A-Z " + upper + " · 0-9 " + digits
  );
}

function register(name) {
  phoenix.commands.register({
    name,
    description: "Character, word, line and byte statistics.",
    options: [{ name: "text", type: "text", required: true, description: "Text to measure." }],
    execute(args, ctx) {
      const input = String((ctx && ctx.options && ctx.options.text) || args || "");
      if (input.length === 0) return "Usage: /" + name + " <text>";
      return stats(input);
    },
  });
}

register("count");
register("wc");

phoenix.log("text-stats ready");
