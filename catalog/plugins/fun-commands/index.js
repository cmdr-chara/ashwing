// Fun Commands: text-flair slash commands ported from Vencord's
// moreCommands. All transforms are pure local string operations.

function mock(text) {
  let out = "";
  let upper = false;
  for (const ch of text) {
    out += upper ? ch.toUpperCase() : ch.toLowerCase();
    if (/[a-zA-Z]/.test(ch)) upper = !upper;
  }
  return out;
}

function clap(text) {
  return text
    .split(/\s+/)
    .filter((word) => word.length > 0)
    .join(" 👏 ");
}

const UWU_FACES = ["(・`ω´・)", ";;w;;", "owo", "UwU", ">w<", "^w^"];
function uwu(text) {
  let out = text
    .replace(/[rl]/g, "w")
    .replace(/[RL]/g, "W")
    .replace(/n([aeiou])/g, "ny$1")
    .replace(/N([aeiou])/g, "Ny$1")
    .replace(/N([AEIOU])/g, "NY$1")
    .replace(/ove/g, "uv");
  if (!out.endsWith("!") && !out.endsWith("?")) {
    out += " " + UWU_FACES[Math.floor(Math.random() * UWU_FACES.length)];
  }
  return out;
}

function register(name, description, transform, emptyUsage) {
  phoenix.commands.register({
    name,
    description,
    options: [
      { name: "text", type: "text", required: true, description: "The text to transform." },
    ],
    execute(args, ctx) {
      const input = String((ctx && ctx.options && ctx.options.text) || args || "").trim();
      if (input.length === 0) return emptyUsage;
      return transform(input);
    },
  });
}

register("mock", "Alternating-case spongebob sarcasm.", mock, "Usage: /mock <text>");
register("clap", "Put claps between every word.", clap, "Usage: /clap <text>");
register("uwu", "uwuify your text.", uwu, "Usage: /uwu <text>");
register("lenny", "Append the lenny face, or send it alone.", (text) => text + " ( ͡° ͜ʖ ͡°)", "Usage: /lenny <text>");
register("tableflip", "Flip the table in anger.", (text) => "(╯°□°)╯︵ ┻━┻ " + text, "Usage: /tableflip <text>");
register("unflip", "Put the table back.", (text) => "┬─┬ノ( º _ ºノ) " + text, "Usage: /unflip <text>");

phoenix.log("fun commands ready");
