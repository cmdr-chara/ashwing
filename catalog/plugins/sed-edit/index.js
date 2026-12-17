// Sed Edit: sed-style regex substitution as a slash command.
// /sed s/pattern/replacement/flags <text> — flags i and g supported.
// $1..$9 backreferences work in the replacement like JS regexes.

phoenix.commands.register({
  name: "sed",
  description: "sed-style substitution: /sed s/old/new/g <text>",
  options: [
    { name: "spec", type: "text", required: true, description: "s/pattern/replacement/flags followed by text" },
  ],
  execute(args, ctx) {
    const input = String((ctx && ctx.options && ctx.options.spec) || args || "").trim();
    const m = input.match(/^s(\S)(.+?)\1(.*?)\1([a-zA-Z]*)\s+([\s\S]*)$/);
    if (!m) {
      return "Usage: /sed s/pattern/replacement/flags <text> — flags: i, g";
    }
    const [, , pattern, replacement, flagsStr, text] = m;
    if (text.length === 0) return "Nothing to substitute on — put the text after the expression.";
    let flags = "";
    if (flagsStr.includes("i")) flags += "i";
    if (flagsStr.includes("g") || flagsStr === "") flags += "g";
    try {
      const re = new RegExp(pattern, flags);
      const out = text.replace(re, replacement);
      if (out === text) return "(no match) " + text;
      return out;
    } catch (err) {
      return "Bad regex: " + err;
    }
  },
});

phoenix.log("sed-edit ready");
