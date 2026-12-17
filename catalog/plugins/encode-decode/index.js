// Encode & Decode Commands: local text encoding/decoding slash commands.
// Pure string operations on UTF-16 code units; binary-safe transformations
// note their limits where relevant.

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

function utf8Bytes(text) {
  const bytes = [];
  for (const ch of text) {
    let code = ch.codePointAt(0);
    if (code < 0x80) {
      bytes.push(code);
    } else if (code < 0x800) {
      bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    } else if (code < 0x10000) {
      bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    } else {
      bytes.push(
        0xf0 | (code >> 18),
        0x80 | ((code >> 12) & 0x3f),
        0x80 | ((code >> 6) & 0x3f),
        0x80 | (code & 0x3f)
      );
    }
  }
  return bytes;
}

function utf8FromBytes(bytes) {
  let out = "";
  let i = 0;
  while (i < bytes.length) {
    const b = bytes[i];
    let code;
    if (b < 0x80) {
      code = b;
      i += 1;
    } else if ((b & 0xe0) === 0xc0) {
      code = ((b & 0x1f) << 6) | (bytes[i + 1] & 0x3f);
      i += 2;
    } else if ((b & 0xf0) === 0xe0) {
      code = ((b & 0x0f) << 12) | ((bytes[i + 1] & 0x3f) << 6) | (bytes[i + 2] & 0x3f);
      i += 3;
    } else {
      code =
        ((b & 0x07) << 18) |
        ((bytes[i + 1] & 0x3f) << 12) |
        ((bytes[i + 2] & 0x3f) << 6) |
        (bytes[i + 3] & 0x3f);
      i += 4;
    }
    out += String.fromCodePoint(code);
  }
  return out;
}

function b64encode(text) {
  const bytes = utf8Bytes(text);
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i];
    const b = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const c = i + 2 < bytes.length ? bytes[i + 2] : 0;
    out += B64[a >> 2] + B64[((a & 3) << 4) | (b >> 4)];
    out += i + 1 < bytes.length ? B64[((b & 15) << 2) | (c >> 6)] : "=";
    out += i + 2 < bytes.length ? B64[c & 63] : "=";
  }
  return out;
}

function b64decode(input) {
  const clean = input.replace(/[^A-Za-z0-9+/=]/g, "");
  const bytes = [];
  for (let i = 0; i + 3 < clean.length + 1 && i < clean.length; i += 4) {
    const n = [0, 1, 2, 3].map((k) => {
      const ch = clean[i + k];
      if (ch === "=" || ch === undefined) return 0;
      const idx = B64.indexOf(ch);
      return idx < 0 ? 0 : idx;
    });
    bytes.push((n[0] << 2) | (n[1] >> 4));
    if (clean[i + 2] !== "=" && clean[i + 2] !== undefined) {
      bytes.push(((n[1] & 15) << 4) | (n[2] >> 2));
    }
    if (clean[i + 3] !== "=" && clean[i + 3] !== undefined) {
      bytes.push(((n[2] & 3) << 6) | n[3]);
    }
  }
  try {
    return utf8FromBytes(bytes);
  } catch (err) {
    return "(invalid utf-8 bytes: " + bytes.length + " bytes)";
  }
}

function hexEncode(text) {
  return utf8Bytes(text)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join(" ");
}

function hexDecode(input) {
  const clean = input.replace(/[^0-9a-fA-F]/g, "");
  if (clean.length % 2 !== 0) return "Hex needs an even number of digits.";
  const bytes = [];
  for (let i = 0; i < clean.length; i += 2) bytes.push(parseInt(clean.slice(i, i + 2), 16));
  try {
    return utf8FromBytes(bytes);
  } catch (err) {
    return "(invalid utf-8 bytes)";
  }
}

function binEncode(text) {
  return utf8Bytes(text)
    .map((b) => b.toString(2).padStart(8, "0"))
    .join(" ");
}

function binDecode(input) {
  const groups = input.trim().split(/\s+/);
  const bytes = [];
  for (const g of groups) {
    if (!/^[01]{8}$/.test(g)) return "Binary input must be space-separated 8-bit groups.";
    bytes.push(parseInt(g, 2));
  }
  try {
    return utf8FromBytes(bytes);
  } catch (err) {
    return "(invalid utf-8 bytes)";
  }
}

const MORSE = {
  a: ".-", b: "-...", c: "-.-.", d: "-..", e: ".", f: "..-.", g: "--.", h: "....",
  i: "..", j: ".---", k: "-.-", l: ".-..", m: "--", n: "-.", o: "---", p: ".--.",
  q: "--.-", r: ".-.", s: "...", t: "-", u: "..-", v: "...-", w: ".--", x: "-..-",
  y: "-.--", z: "--..", "0": "-----", "1": ".----", "2": "..---", "3": "...--",
  "4": "....-", "5": ".....", "6": "-....", "7": "--...", "8": "---..", "9": "----.",
  ".": ".-.-.-", ",": "--..--", "?": "..--..", "'": ".----.", "!": "-.-.--", "/": "-..-.",
  "(": "-.--.", ")": "-.--.-", "&": ".-...", ":": "---...", ";": "-.-.-.", "=": "-...-",
  "+": ".-.-.", "-": "-....-", _: "..--.-", '"': ".-..-.", $: "...-..-", "@": ".--.-.",
};
const MORSE_REV = {};
for (const key of Object.keys(MORSE)) MORSE_REV[MORSE[key]] = key;

function morseEncode(text) {
  return [...text.toLowerCase()]
    .map((ch) => (ch === " " ? "/" : MORSE[ch] || ""))
    .filter((s) => s.length > 0)
    .join(" ");
}

function morseDecode(input) {
  return input
    .trim()
    .split(/\s*\/\s*|\s{3,}/)
    .map((word) =>
      word
        .trim()
        .split(/\s+/)
        .map((code) => MORSE_REV[code] || "")
        .join("")
    )
    .join(" ");
}

function rot13(text) {
  return text.replace(/[a-zA-Z]/g, (ch) => {
    const base = ch <= "Z" ? 65 : 97;
    return String.fromCharCode(base + ((ch.charCodeAt(0) - base + 13) % 26));
  });
}

function atbash(text) {
  return text.replace(/[a-zA-Z]/g, (ch) => {
    if (ch >= "a" && ch <= "z") return String.fromCharCode(219 - ch.charCodeAt(0));
    return String.fromCharCode(155 - ch.charCodeAt(0));
  });
}

function numbase(args) {
  const m = String(args || "").trim().match(/^(\S+)\s+(\d{1,2})\s*[-–>]+\s*(\d{1,2})$/);
  if (!m) return "Usage: /base <number> <from> <to> — e.g. /base ff 16 10";
  const value = m[1];
  const from = parseInt(m[2], 10);
  const to = parseInt(m[3], 10);
  if (from < 2 || from > 36 || to < 2 || to > 36) return "Bases must be 2–36.";
  const n = parseInt(value, from);
  if (Number.isNaN(n)) return "'" + value + "' is not valid in base " + from + ".";
  return value + " (base " + from + ") = " + n.toString(to) + " (base " + to + ")";
}

function register(name, description, transform, usage) {
  phoenix.commands.register({
    name,
    description,
    options: [
      { name: "text", type: "text", required: true, description: "Input text." },
    ],
    execute(args, ctx) {
      const input = String((ctx && ctx.options && ctx.options.text) || args || "").trim();
      if (input.length === 0) return usage;
      return transform(input);
    },
  });
}

register("b64enc", "Base64-encode text (UTF-8).", b64encode, "Usage: /b64enc <text>");
register("b64dec", "Base64-decode text.", b64decode, "Usage: /b64dec <base64>");
register("hexenc", "Hex-encode text (UTF-8 bytes).", hexEncode, "Usage: /hexenc <text>");
register("hexdec", "Decode hex bytes to text.", hexDecode, "Usage: /hexdec <hex>");
register("binenc", "Binary-encode text (UTF-8 bytes).", binEncode, "Usage: /binenc <text>");
register("bindec", "Decode binary bytes to text.", binDecode, "Usage: /bindec <binary>");
register("morseenc", "Encode text as morse code.", morseEncode, "Usage: /morseenc <text>");
register("morsedec", "Decode morse code (letters split by spaces, words by /).", morseDecode, "Usage: /morsedec <morse>");
register("rot13", "ROT13 cipher (symmetric).", rot13, "Usage: /rot13 <text>");
register("atbash", "Atbash substitution cipher.", atbash, "Usage: /atbash <text>");
register("urlenc", "Percent-encode text for URLs.", (t) => encodeURIComponent(t), "Usage: /urlenc <text>");
register("urldec", "Decode percent-encoded text.", (t) => {
  try {
    return decodeURIComponent(t);
  } catch (err) {
    return "(invalid percent encoding)";
  }
}, "Usage: /urldec <encoded>");
register("base", "Convert a number between bases 2–36.", numbase, "Usage: /base <number> <from> <to>");

phoenix.log("encode/decode commands ready");
