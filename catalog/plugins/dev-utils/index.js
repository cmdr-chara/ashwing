// Developer Utilities: snowflake decoding, unix time helpers, Discord
// timestamp markdown and JSON pretty-printing. All local computations.

const DISCORD_EPOCH = 1420070400000; // 2015-01-01T00:00:00Z

function snowflake(id) {
  if (!/^\d{15,22}$/.test(id)) return "Not a snowflake (15–22 digits).";
  // BigInt keeps full precision on 64-bit ids.
  const v = BigInt(id);
  const ms = Number(v >> 22n) + DISCORD_EPOCH;
  const worker = Number((v >> 17n) & 0x1fn);
  const proc = Number((v >> 12n) & 0x1fn);
  const incr = Number(v & 0xfffn);
  const d = new Date(ms);
  return (
    "❄️ " + id +
    "\ncreated: " + d.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC") +
    "\nworker " + worker + " · process " + proc + " · increment " + incr
  );
}

function timestamp(args) {
  const s = String(args || "").trim();
  const styles = { t: "t", T: "T", d: "d", D: "D", f: "f", F: "F", R: "R" };
  let m = s.match(/^(\d{9,12})\s*([tTdDfFR])?$/);
  if (m) {
    const style = styles[m[2] || "f"];
    return "<t:" + m[1] + ":" + style + ">";
  }
  // "in 10m", "in 2h", "in 3d" → relative timestamp
  m = s.match(/^in\s+(\d+)\s*([smhd])$/i);
  if (m) {
    const mult = { s: 1, m: 60, h: 3600, d: 86400 }[m[2].toLowerCase()];
    const when = Math.floor(Date.now() / 1000) + parseInt(m[1], 10) * mult;
    return "<t:" + when + ":R>";
  }
  const now = Math.floor(Date.now() / 1000);
  return (
    "Now: <t:" + now + ":R>\n" +
    "Usage: /timestamp <unix> [tTdDfFR] or /timestamp in <n>s|m|h|d"
  );
}

phoenix.commands.register({
  name: "snowflake",
  description: "Decode a Discord snowflake ID.",
  options: [{ name: "id", type: "text", required: true, description: "Snowflake ID." }],
  execute(args, ctx) {
    const id = String((ctx && ctx.options && ctx.options.id) || args || "").trim();
    return snowflake(id);
  },
});

phoenix.commands.register({
  name: "epoch",
  description: "Show the current unix timestamp.",
  execute() {
    const ms = Date.now();
    return "⏱️ " + Math.floor(ms / 1000) + " s  ·  " + ms + " ms";
  },
});

phoenix.commands.register({
  name: "timestamp",
  description: "Build a Discord timestamp tag, e.g. /timestamp in 10m.",
  options: [{ name: "spec", type: "text", required: false, description: "unix time or 'in <n>s|m|h|d'." }],
  execute(args, ctx) {
    return timestamp((ctx && ctx.options && ctx.options.spec) || args);
  },
});

phoenix.commands.register({
  name: "json",
  description: "Validate and pretty-print JSON.",
  options: [{ name: "data", type: "text", required: true, description: "JSON text." }],
  execute(args, ctx) {
    const raw = String((ctx && ctx.options && ctx.options.data) || args || "");
    try {
      const obj = JSON.parse(raw);
      return "```json\n" + JSON.stringify(obj, null, 2).slice(0, 1800) + "\n```";
    } catch (err) {
      return "Invalid JSON: " + String(err && err.message ? err.message : err);
    }
  },
});

phoenix.log("dev-utils ready");
