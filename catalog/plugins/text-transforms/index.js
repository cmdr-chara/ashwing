// Text Transforms: local text-transformation slash commands in the spirit
// of Vencord/Equicord's moreCommands and text tools. Every transform is a
// pure local string operation; nothing leaves the client.

function reverse(text) {
  return [...text].reverse().join("");
}

function fullwidth(text) {
  return [...text]
    .map((ch) => {
      const code = ch.codePointAt(0);
      if (code >= 0x21 && code <= 0x7e) return String.fromCodePoint(code + 0xfee0);
      if (ch === " ") return "　";
      return ch;
    })
    .join("");
}

const SMALL_CAPS = {
  a: "ᴀ", b: "ʙ", c: "ᴄ", d: "ᴅ", e: "ᴇ", f: "ꜰ", g: "ɢ", h: "ʜ", i: "ɪ",
  j: "ᴊ", k: "ᴋ", l: "ʟ", m: "ᴍ", n: "ɴ", o: "ᴏ", p: "ᴘ", q: "ǫ", r: "ʀ",
  s: "ꜱ", t: "ᴛ", u: "ᴜ", v: "ᴠ", w: "ᴡ", x: "x", y: "ʏ", z: "ᴢ",
};
function smallCaps(text) {
  return [...text].map((ch) => SMALL_CAPS[ch.toLowerCase()] || ch).join("");
}

const UPSIDE = {
  a: "ɐ", b: "q", c: "ɔ", d: "p", e: "ǝ", f: "ɟ", g: "ƃ", h: "ɥ", i: "ᴉ",
  j: "ɾ", k: "ʞ", l: "l", m: "ɯ", n: "u", o: "o", p: "d", q: "b", r: "ɹ",
  s: "s", t: "ʇ", u: "n", v: "ʌ", w: "ʍ", x: "x", y: "ʎ", z: "z",
  "0": "0", "1": "Ɩ", "2": "ᄅ", "3": "Ɛ", "4": "ㄣ", "5": "ϛ", "6": "9",
  "7": "ㄥ", "8": "8", "9": "6", ".": "˙", ",": "'", "?": "¿", "!": "¡",
  "'": ",", "(": ")", ")": "(", "[": "]", "]": "[", "{": "}", "}": "{",
  "<": ">", ">": "<", "_": "‾",
};
function upsideDown(text) {
  return [...text]
    .reverse()
    .map((ch) => UPSIDE[ch.toLowerCase()] || ch)
    .join("");
}

const BUBBLES = {
  a: "ⓐ", b: "ⓑ", c: "ⓒ", d: "ⓓ", e: "ⓔ", f: "ⓕ", g: "ⓖ", h: "ⓗ", i: "ⓘ",
  j: "ⓙ", k: "ⓚ", l: "ⓛ", m: "ⓜ", n: "ⓝ", o: "ⓞ", p: "ⓟ", q: "ⓠ", r: "ⓡ",
  s: "ⓢ", t: "ⓣ", u: "ⓤ", v: "ⓥ", w: "ⓦ", x: "ⓧ", y: "ⓨ", z: "ⓩ",
  "0": "⓪", "1": "①", "2": "②", "3": "③", "4": "④", "5": "⑤", "6": "⑥",
  "7": "⑦", "8": "⑧", "9": "⑨",
};
function bubbles(text) {
  return [...text].map((ch) => BUBBLES[ch.toLowerCase()] || ch).join("");
}

function regional(text) {
  return [...text.toLowerCase()]
    .map((ch) => {
      if (ch >= "a" && ch <= "z") {
        return String.fromCodePoint(0x1f1e6 + ch.charCodeAt(0) - 97) + " ";
      }
      if (ch >= "0" && ch <= "9") return ch + "⃣ ";
      return ch === " " ? "  " : ch;
    })
    .join("")
    .trim();
}

const LEET = {
  a: "4", e: "3", i: "1", o: "0", s: "5", t: "7", l: "1", g: "9", b: "8",
};
function leet(text) {
  return [...text].map((ch) => LEET[ch.toLowerCase()] || ch).join("");
}

function zalgo(text) {
  const up = [0x030d, 0x030e, 0x0304, 0x0305, 0x033f, 0x0311, 0x0306, 0x0310, 0x0352, 0x0357];
  const mid = [0x0315, 0x031b, 0x0340, 0x0341, 0x0358, 0x0321, 0x0322, 0x0327, 0x0328];
  const down = [0x0316, 0x0317, 0x0318, 0x0319, 0x031c, 0x031d, 0x031e, 0x031f, 0x0320, 0x0324];
  const pick = (arr) => String.fromCodePoint(arr[Math.floor(Math.random() * arr.length)]);
  let out = "";
  for (const ch of text) {
    out += ch;
    if (ch.trim().length === 0) continue;
    const n = 1 + Math.floor(Math.random() * 3);
    for (let i = 0; i < n; i++) {
      const pool = [up, mid, down][Math.floor(Math.random() * 3)];
      out += pick(pool);
    }
  }
  return out;
}

function spaced(text) {
  return [...text].join(" ");
}

function scramble(text) {
  return text
    .split(/\b/)
    .map((word) => {
      if (word.length < 4 || !/^\w+$/.test(word)) return word;
      const mid = [...word.slice(1, -1)];
      for (let i = mid.length - 1; i > 0; i--) {
        const j = Math.floor(Math.random() * (i + 1));
        [mid[i], mid[j]] = [mid[j], mid[i]];
      }
      return word[0] + mid.join("") + word[word.length - 1];
    })
    .join("");
}

function strike(text) {
  return [...text].map((ch) => ch + "̶").join("");
}

const SUPERSCRIPT = {
  a: "ᵃ", b: "ᵇ", c: "ᶜ", d: "ᵈ", e: "ᵉ", f: "ᶠ", g: "ᵍ", h: "ʰ", i: "ⁱ",
  j: "ʲ", k: "ᵏ", l: "ˡ", m: "ᵐ", n: "ⁿ", o: "ᵒ", p: "ᵖ", q: "q", r: "ʳ",
  s: "ˢ", t: "ᵗ", u: "ᵘ", v: "ᵛ", w: "ʷ", x: "ˣ", y: "ʸ", z: "ᶻ",
  "0": "⁰", "1": "¹", "2": "²", "3": "³", "4": "⁴", "5": "⁵", "6": "⁶",
  "7": "⁷", "8": "⁸", "9": "⁹", "+": "⁺", "-": "⁻", "(": "⁽", ")": "⁾",
};
function superscript(text) {
  return [...text].map((ch) => SUPERSCRIPT[ch.toLowerCase()] || ch).join("");
}

function alternating(text) {
  let upper = true;
  return [...text]
    .map((ch) => {
      if (!/[a-zA-Z]/.test(ch)) return ch;
      const out = upper ? ch.toUpperCase() : ch.toLowerCase();
      upper = !upper;
      return out;
    })
    .join("");
}

function snakeCase(text) {
  return text.trim().split(/\s+/).join("_").toLowerCase();
}

function camelCase(text) {
  const parts = text.trim().split(/[\s_-]+/);
  return parts
    .map((part, i) =>
      i === 0 ? part.toLowerCase() : part.charAt(0).toUpperCase() + part.slice(1).toLowerCase()
    )
    .join("");
}

function register(name, description, transform) {
  phoenix.commands.register({
    name,
    description,
    options: [
      { name: "text", type: "text", required: true, description: "The text to transform." },
    ],
    execute(args, ctx) {
      const input = String((ctx && ctx.options && ctx.options.text) || args || "").trim();
      if (input.length === 0) return "Usage: /" + name + " <text>";
      return transform(input);
    },
  });
}

register("reverse", "Reverse the text.", reverse);
register("fullwidth", "Vaporwave fullwidth text.", fullwidth);
register("smallcaps", "Small caps text.", smallCaps);
register("upsidedown", "Flip text upside down.", upsideDown);
register("bubbles", "Circled bubble letters.", bubbles);
register("regional", "Regional indicator emoji letters.", regional);
register("leet", "l33t sp34k.", leet);
register("zalgo", "He comes. Zalgo corruption.", zalgo);
register("spaced", "S p a c e d   o u t   t e x t.", spaced);
register("scramble", "Scramble the middle of each word (still readable).", scramble);
register("strike", "S̶t̶r̶i̶k̶e̶t̶h̶r̶o̶u̶g̶h̶ text.", strike);
register("superscript", "ˢᵘᵖᵉʳˢᶜʳⁱᵖᵗ text.", superscript);
register("alternating", "AlTeRnAtInG caps.", alternating);
register("snakecase", "convert text to snake_case", snakeCase);
register("camelcase", "convertTextToCamelCase", camelCase);

phoenix.log("text transforms ready");
