// Color Utilities: local color conversion and analysis slash commands.

function parseColor(input) {
  const s = String(input || "").trim();
  let m = s.match(/^#?([0-9a-fA-F]{6})$/);
  if (m) {
    const n = parseInt(m[1], 16);
    return { r: (n >> 16) & 255, g: (n >> 8) & 255, b: n & 255 };
  }
  m = s.match(/^#?([0-9a-fA-F]{3})$/);
  if (m) {
    const n = parseInt(m[1], 16);
    return { r: ((n >> 8) & 15) * 17, g: ((n >> 4) & 15) * 17, b: (n & 15) * 17 };
  }
  m = s.match(/^rgb\(?\s*(\d{1,3})\s*[,\s]\s*(\d{1,3})\s*[,\s]\s*(\d{1,3})\s*\)?$/i);
  if (m) {
    const c = { r: +m[1], g: +m[2], b: +m[3] };
    if (c.r <= 255 && c.g <= 255 && c.b <= 255) return c;
  }
  return null;
}

function toHex(c) {
  const p = (v) => v.toString(16).padStart(2, "0");
  return "#" + p(c.r) + p(c.g) + p(c.b);
}

function toHsl(c) {
  const r = c.r / 255;
  const g = c.g / 255;
  const b = c.b / 255;
  const max = Math.max(r, g, b);
  const min = Math.min(r, g, b);
  const l = (max + min) / 2;
  if (max === min) return { h: 0, s: 0, l: Math.round(l * 100) };
  const d = max - min;
  const s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
  let h;
  if (max === r) h = ((g - b) / d + (g < b ? 6 : 0)) * 60;
  else if (max === g) h = ((b - r) / d + 2) * 60;
  else h = ((r - g) / d + 4) * 60;
  return { h: Math.round(h), s: Math.round(s * 100), l: Math.round(l * 100) };
}

function luminance(c) {
  const f = (v) => {
    const x = v / 255;
    return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * f(c.r) + 0.7152 * f(c.g) + 0.0722 * f(c.b);
}

function contrast(a, b) {
  const la = luminance(a);
  const lb = luminance(b);
  const hi = Math.max(la, lb);
  const lo = Math.min(la, lb);
  return (hi + 0.05) / (lo + 0.05);
}

function describe(c) {
  const hsl = toHsl(c);
  return (
    toHex(c) +
    "  ·  rgb(" + c.r + ", " + c.g + ", " + c.b + ")" +
    "  ·  hsl(" + hsl.h + "°, " + hsl.s + "%, " + hsl.l + "%)"
  );
}

phoenix.commands.register({
  name: "color",
  description: "Describe a color: hex ↔ rgb ↔ hsl.",
  options: [{ name: "value", type: "text", required: true, description: "#rrggbb or rgb(r,g,b)." }],
  execute(args, ctx) {
    const c = parseColor((ctx && ctx.options && ctx.options.value) || args);
    return c ? "🎨 " + describe(c) : "Usage: /color #rrggbb or /color rgb(r,g,b)";
  },
});

phoenix.commands.register({
  name: "randomcolor",
  description: "Pick a random color.",
  execute() {
    const c = {
      r: Math.floor(Math.random() * 256),
      g: Math.floor(Math.random() * 256),
      b: Math.floor(Math.random() * 256),
    };
    return "🎨 " + describe(c);
  },
});

phoenix.commands.register({
  name: "contrast",
  description: "WCAG contrast ratio between two colors.",
  options: [
    { name: "colors", type: "text", required: true, description: "two colors, e.g. #fff #000" },
  ],
  execute(args, ctx) {
    const raw = String((ctx && ctx.options && ctx.options.colors) || args || "").trim();
    const parts = raw.split(/[\s,]+/).filter((s) => s.length > 0);
    if (parts.length !== 2) return "Usage: /contrast <color1> <color2>";
    const a = parseColor(parts[0]);
    const b = parseColor(parts[1]);
    if (!a || !b) return "Colors must be #rrggbb or rgb(r,g,b).";
    const ratio = contrast(a, b);
    const rating = ratio >= 7 ? "AAA" : ratio >= 4.5 ? "AA" : ratio >= 3 ? "AA (large text)" : "fail";
    return "📏 contrast " + ratio.toFixed(2) + ":1 — " + rating;
  },
});

phoenix.log("color utils ready");
