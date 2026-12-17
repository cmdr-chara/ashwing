// Invisible Chat: zero-width steganography, the classic "hidden text in
// an innocent message" trick. /hide cover | secret produces a message
// whose visible text is the cover, with the secret embedded as
// zero-width characters (U+200B/U+200C bit pairs between U+2060
// delimiters). Incoming messages carrying a payload get a local note
// when auto-reveal is on. Obfuscation, not encryption.

const ZW_ZERO = "​"; // zero-width space
const ZW_ONE = "‌"; // zero-width non-joiner
const ZW_START = "⁠"; // word joiner
const ZW_END = "⁡"; // function application

function encode(secret) {
  const bytes = [];
  for (let i = 0; i < secret.length; i++) {
    const code = secret.charCodeAt(i);
    if (code < 0x80) {
      bytes.push(code);
    } else if (code < 0x800) {
      bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
    } else {
      bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f));
    }
  }
  let out = ZW_START;
  for (const byte of bytes) {
    for (let bit = 7; bit >= 0; bit--) {
      out += ((byte >> bit) & 1) === 1 ? ZW_ONE : ZW_ZERO;
    }
  }
  return out + ZW_END;
}

function decode(text) {
  const start = text.indexOf(ZW_START);
  if (start === -1) return null;
  const end = text.indexOf(ZW_END, start);
  if (end === -1) return null;
  const body = text.slice(start + 1, end);
  const bits = [];
  for (const ch of body) {
    if (ch === ZW_ZERO) bits.push(0);
    else if (ch === ZW_ONE) bits.push(1);
  }
  if (bits.length % 8 !== 0 || bits.length === 0) return null;
  const bytes = [];
  for (let i = 0; i < bits.length; i += 8) {
    let byte = 0;
    for (let b = 0; b < 8; b++) byte = (byte << 1) | bits[i + b];
    bytes.push(byte);
  }
  // UTF-8 decode.
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    const byte = bytes[i];
    if (byte < 0x80) {
      out += String.fromCharCode(byte);
    } else if ((byte & 0xe0) === 0xc0 && i + 1 < bytes.length) {
      out += String.fromCharCode(((byte & 0x1f) << 6) | (bytes[++i] & 0x3f));
    } else if ((byte & 0xf0) === 0xe0 && i + 2 < bytes.length) {
      out += String.fromCharCode(((byte & 0x0f) << 12) | ((bytes[++i] & 0x3f) << 6) | (bytes[++i] & 0x3f));
    }
  }
  return out.length > 0 ? out : null;
}

phoenix.commands.register({
  name: "hide",
  description: "Hide a secret message inside a cover message: /hide cover text | secret",
  options: [
    { name: "spec", type: "text", required: true, description: "cover text | secret" },
  ],
  execute(args, ctx) {
    const input = String((ctx && ctx.options && ctx.options.spec) || args || "");
    const parts = input.split("|").map((s) => s.trim());
    if (parts.length !== 2 || parts[0].length === 0 || parts[1].length === 0) {
      return "Usage: /hide cover text | secret message";
    }
    return parts[0] + encode(parts[1]);
  },
});

phoenix.commands.register({
  name: "reveal",
  description: "Decode a hidden zero-width payload from given text.",
  options: [{ name: "text", type: "text", required: true, description: "Text that may contain a payload." }],
  execute(args, ctx) {
    const input = String((ctx && ctx.options && ctx.options.text) || args || "");
    const secret = decode(input);
    return secret === null ? "No hidden payload found." : "Hidden payload: " + secret;
  },
});

phoenix.messages.beforeCreate((msg) => {
  if (!phoenix.getConfig().autoReveal) return undefined;
  if (!msg || typeof msg.content !== "string") return undefined;
  const secret = decode(msg.content);
  if (secret === null) return undefined;
  // Annotate locally without touching the visible content.
  msg.__invisible_payload = secret;
  return undefined;
});

phoenix.messages.afterCreate((msg) => {
  if (!phoenix.getConfig().autoReveal) return;
  if (!msg || typeof msg.__invisible_payload !== "string") return;
  if (typeof msg.channel_id === "string") {
    phoenix.messages.addLocal(msg.channel_id, "🔒 hidden payload: " + msg.__invisible_payload, { type: "system" });
  }
});

phoenix.log("invisible-chat ready");
