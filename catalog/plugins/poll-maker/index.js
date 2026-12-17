// Poll Maker: build a reaction-vote poll as plain formatted text.
// /poll Question | option a | option b — others vote with reactions.

const LETTERS = ["🇦", "🇧", "🇨", "🇩", "🇪", "🇫", "🇬", "🇭", "🇮", "🇯",
  "🇰", "🇱", "🇲", "🇳", "🇴", "🇵", "🇶", "🇷", "🇸", "🇹"];
const NUMBERS = ["1️⃣", "2️⃣", "3️⃣", "4️⃣", "5️⃣", "6️⃣", "7️⃣", "8️⃣", "9️⃣", "🔟"];

phoenix.commands.register({
  name: "poll",
  description: "Create a reaction poll: /poll question | option | option …",
  options: [
    { name: "spec", type: "text", required: true, description: "question | a | b | …" },
  ],
  execute(args, ctx) {
    const spec = String((ctx && ctx.options && ctx.options.spec) || args || "");
    const parts = spec.split("|").map((s) => s.trim()).filter((s) => s.length > 0);
    if (parts.length < 2) {
      return "Usage: /poll Question | option a | option b | …";
    }
    const question = parts[0];
    const options = parts.slice(1, 21);
    const emoji = options.length <= 10 ? NUMBERS : LETTERS;
    const lines = ["📊 **" + question + "**", ""];
    for (let i = 0; i < options.length; i++) {
      lines.push(emoji[i] + " " + options[i]);
    }
    lines.push("", "Vote with a reaction!");
    return lines.join("\n");
  },
});

phoenix.log("poll-maker ready");
