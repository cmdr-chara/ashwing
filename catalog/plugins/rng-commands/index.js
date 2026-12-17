// Random & Utility Commands: local randomness and small generators as
// slash commands. No network, no account actions.

function randInt(min, max) {
  return min + Math.floor(Math.random() * (max - min + 1));
}

function cmdRoll(args) {
  const spec = String(args || "").trim() || "1d6";
  const m = spec.match(/^(\d{1,3})?d(\d{1,5})([+-]\d{1,5})?$/i);
  if (!m) return "Usage: /roll [NdS+M] — e.g. /roll 2d20+3";
  const count = Math.min(100, parseInt(m[1] || "1", 10));
  const sides = parseInt(m[2], 10);
  const bonus = parseInt(m[3] || "0", 10);
  if (sides < 1) return "Dice need at least 1 side.";
  const rolls = [];
  let total = bonus;
  for (let i = 0; i < count; i++) {
    const r = randInt(1, sides);
    rolls.push(r);
    total += r;
  }
  const shown = rolls.length > 20 ? rolls.slice(0, 20).join(", ") + ", …" : rolls.join(", ");
  const mod = bonus !== 0 ? (bonus > 0 ? " + " + bonus : " - " + Math.abs(bonus)) : "";
  return "🎲 " + spec + ": [" + shown + "]" + mod + " = **" + total + "**";
}

function cmdCoinflip() {
  return Math.random() < 0.5 ? "🪙 **Heads**" : "🪙 **Tails**";
}

function cmdChoose(args) {
  const parts = String(args || "")
    .split(/[,|]/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  if (parts.length < 2) return "Usage: /choose option a, option b[, …]";
  return "🤔 I choose: **" + parts[Math.floor(Math.random() * parts.length)] + "**";
}

function cmdUuid() {
  const hex = (n) => {
    let out = "";
    for (let i = 0; i < n; i++) out += "0123456789abcdef"[randInt(0, 15)];
    return out;
  };
  const variant = "89ab"[randInt(0, 3)];
  return hex(8) + "-" + hex(4) + "-4" + hex(3) + "-" + variant + hex(3) + "-" + hex(12);
}

function cmdPassword(args) {
  const len = Math.max(4, Math.min(64, parseInt(String(args).trim(), 10) || 16));
  const lower = "abcdefghijkmnpqrstuvwxyz";
  const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const digits = "23456789";
  const symbols = "!@#$%^&*()-_=+[]{}";
  const all = lower + upper + digits + symbols;
  const pick = (pool) => pool[randInt(0, pool.length - 1)];
  const chars = [pick(lower), pick(upper), pick(digits), pick(symbols)];
  while (chars.length < len) chars.push(pick(all));
  for (let i = chars.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return "🔑 ||" + chars.join("") + "||";
}

function cmdRng(args) {
  const m = String(args || "").trim().match(/^(-?\d+)?\s*[-– ]\s*(-?\d+)?$/);
  let min = 1;
  let max = 100;
  if (m && (m[1] !== undefined || m[2] !== undefined)) {
    if (m[1] !== undefined) min = parseInt(m[1], 10);
    if (m[2] !== undefined) max = parseInt(m[2], 10);
  }
  if (min > max) [min, max] = [max, min];
  return "🎲 " + randInt(min, max) + "  (" + min + "–" + max + ")";
}

const KAOMOJI = {
  shrug: "¯\\_(ツ)_/¯",
  lenny: "( ͡° ͜ʖ ͡°)",
  tableflip: "(╯°□°)╯︵ ┻━┻",
  unflip: "┬─┬ノ( º _ ºノ)",
  disapprove: "ಠ_ಠ",
  happy: "(ﾉ◕ヮ◕)ﾉ*:･ﾟ✧",
  sad: "(╥﹏╥)",
  hug: "(っ◕‿◕)っ",
  fight: "(ง'̀-'́)ง",
  bear: "ʕ•ᴥ•ʔ",
  magic: "(ﾉ≧∇≦)ﾉ ﾐ ┸━┸",
  glasses: "(⌐■_■)",
  crying: "ಥ_ಥ",
  worried: "(´・ω・`)",
  dance: "┌(・。・)┘♪",
};

function cmdKaomoji(args) {
  const which = String(args || "").trim().toLowerCase();
  if (which.length === 0) {
    return "Available: " + Object.keys(KAOMOJI).join(", ") + " — usage /kaomoji <name>";
  }
  return KAOMOJI[which] || "Unknown kaomoji. Available: " + Object.keys(KAOMOJI).join(", ");
}

phoenix.commands.register({
  name: "roll",
  description: "Roll dice, e.g. /roll 2d20+3.",
  options: [{ name: "spec", type: "text", required: false, description: "NdS+M dice spec." }],
  execute(args, ctx) {
    return cmdRoll((ctx && ctx.options && ctx.options.spec) || args);
  },
});

phoenix.commands.register({
  name: "coinflip",
  description: "Flip a coin.",
  execute() {
    return cmdCoinflip();
  },
});

phoenix.commands.register({
  name: "choose",
  description: "Pick one of comma-separated options.",
  options: [{ name: "options", type: "text", required: true, description: "a, b, c…" }],
  execute(args, ctx) {
    return cmdChoose((ctx && ctx.options && ctx.options.options) || args);
  },
});

phoenix.commands.register({
  name: "uuid",
  description: "Generate a random UUID v4.",
  execute() {
    return cmdUuid();
  },
});

phoenix.commands.register({
  name: "password",
  description: "Generate a random password (default 16 chars).",
  options: [{ name: "length", type: "text", required: false, description: "4–64 chars." }],
  execute(args, ctx) {
    return cmdPassword((ctx && ctx.options && ctx.options.length) || args);
  },
});

phoenix.commands.register({
  name: "rng",
  description: "Random number in a range, e.g. /rng 1-20.",
  options: [{ name: "range", type: "text", required: false, description: "min-max (default 1-100)." }],
  execute(args, ctx) {
    return cmdRng((ctx && ctx.options && ctx.options.range) || args);
  },
});

phoenix.commands.register({
  name: "kaomoji",
  description: "Print a kaomoji by name (shrug, lenny, bear…).",
  options: [{ name: "name", type: "text", required: false, description: "Kaomoji name." }],
  execute(args, ctx) {
    return cmdKaomoji((ctx && ctx.options && ctx.options.name) || args);
  },
});

phoenix.log("rng commands ready");
