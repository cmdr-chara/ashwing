// Unit Converter: common unit conversions as a slash command.
// /convert <value> <from> <to> — e.g. /convert 100 km mi

// Families: each unit maps to a factor into the family base unit.
const LENGTH = { mm: 0.001, cm: 0.01, m: 1, km: 1000, in: 0.0254, ft: 0.3048, yd: 0.9144, mi: 1609.344 };
const MASS = { mg: 0.000001, g: 0.001, kg: 1, t: 1000, oz: 0.028349523125, lb: 0.45359237, st: 6.35029318 };
const DATA = { b: 1, kb: 1e3, mb: 1e6, gb: 1e9, tb: 1e12, kib: 1024, mib: 1024 ** 2, gib: 1024 ** 3, tib: 1024 ** 4 };
const SPEED = { ms: 1, kmh: 1 / 3.6, mph: 0.44704, kn: 0.514444, fts: 0.3048 };
const FAMILIES = { length: LENGTH, mass: MASS, data: DATA, speed: SPEED };

function toCelsius(v, unit) {
  if (unit === "c") return v;
  if (unit === "f") return ((v - 32) * 5) / 9;
  if (unit === "k") return v - 273.15;
  return null;
}
function fromCelsius(v, unit) {
  if (unit === "c") return v;
  if (unit === "f") return (v * 9) / 5 + 32;
  if (unit === "k") return v + 273.15;
  return null;
}

function fmt(v) {
  const abs = Math.abs(v);
  if (abs !== 0 && (abs >= 1e9 || abs < 1e-4)) return v.toExponential(4);
  return +v.toFixed(6) + "";
}

function convert(args) {
  const m = String(args || "").trim().match(/^(-?[\d.,eE+-]+)\s*([a-zA-Z°]+)\s+([a-zA-Z°]+)$/);
  if (!m) {
    return "Usage: /convert <value> <from> <to> — e.g. /convert 100 km mi, /convert 72 f c";
  }
  const value = parseFloat(m[1].replace(",", ""));
  const from = m[2].toLowerCase().replace("°", "");
  const to = m[3].toLowerCase().replace("°", "");
  if (Number.isNaN(value)) return "Not a number: " + m[1];

  if (["c", "f", "k"].includes(from) && ["c", "f", "k"].includes(to)) {
    const c = toCelsius(value, from);
    const out = fromCelsius(c, to);
    return fmt(value) + " " + from.toUpperCase() + " = " + fmt(out) + " " + to.toUpperCase();
  }

  for (const [family, units] of Object.entries(FAMILIES)) {
    if (units[from] !== undefined && units[to] !== undefined) {
      const out = (value * units[from]) / units[to];
      return fmt(value) + " " + from + " = " + fmt(out) + " " + to;
    }
  }
  return (
    "Unknown units. Families: length (" + Object.keys(LENGTH).join(" ") + "), mass (" +
    Object.keys(MASS).join(" ") + "), data (" + Object.keys(DATA).join(" ") + "), speed (" +
    Object.keys(SPEED).join(" ") + "), temp (c f k)"
  );
}

phoenix.commands.register({
  name: "convert",
  description: "Convert between units: /convert 100 km mi",
  options: [
    { name: "spec", type: "text", required: true, description: "<value> <from> <to>" },
  ],
  execute(args, ctx) {
    return convert((ctx && ctx.options && ctx.options.spec) || args);
  },
});

phoenix.log("unit-convert ready");
