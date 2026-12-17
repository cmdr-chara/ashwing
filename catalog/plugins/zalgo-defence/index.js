// Zalgo Defence: inbound-only sanitizer. Unicode combining marks are
// legitimate in many scripts, but zalgo text stacks dozens of them on one
// base character to overflow the line box. This strips combining marks
// above a configurable per-character budget while leaving normal text —
// including ordinary accented characters — untouched.

// Combining Diacritical Marks (U+0300-U+036F), the supplement
// (U+1AB0-U+1AFF) and the symbols block (U+20D0-U+20FF) — the ranges
// zalgo generators draw from.
const COMBINING = /^[\u0300-\u036f\u1ab0-\u1aff\u20d0-\u20ff]$/u;

function budget() {
  const raw = parseInt(String(phoenix.getConfig().maxCombining || "3"), 10);
  return Number.isFinite(raw) && raw >= 0 ? raw : 3;
}

function clean(text) {
  let out = "";
  let run = 0;
  let changed = false;
  const max = budget();
  for (const ch of text) {
    if (COMBINING.test(ch)) {
      run += 1;
      if (run > max) {
        changed = true;
        continue;
      }
    } else {
      run = 0;
    }
    out += ch;
  }
  return changed ? out : null;
}

function handle(msg) {
  if (phoenix.getConfig().enabled === false) return undefined;
  if (!msg || typeof msg !== "object") return undefined;
  if (typeof msg.content !== "string" || msg.content.length === 0) return undefined;
  const cleaned = clean(msg.content);
  if (cleaned === null) return undefined;
  if (phoenix.getConfig().logCleaned === true) {
    phoenix.log("cleaned zalgo in a message from " + String(msg.author && msg.author.id));
  }
  msg.content = cleaned;
  return msg;
}

phoenix.messages.beforeCreate((msg) => handle(msg));
phoenix.messages.beforeUpdate((msg) => handle(msg));

phoenix.log("zalgo defence ready");
