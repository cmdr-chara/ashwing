// Emote Replacer: outbound-only rewrite of classic ASCII emoticons into
// Unicode emoji, applied as the message leaves the composer. Rewriting is
// word-boundary aware so emoticons inside words or code are left alone.

const BASE_MAP = {
  ":)": "🙂",
  ":-)": "🙂",
  ":(": "🙁",
  ":-(": "🙁",
  ":D": "😄",
  ":-D": "😄",
  ":P": "😛",
  ":-P": "😛",
  ";)": "😉",
  ";-)": "😉",
  ":O": "😮",
  ":-O": "😮",
  ":/": "😕",
  ":-/": "😕",
  xD: "😆",
  XD: "😆",
};

function buildMap() {
  const cfg = phoenix.getConfig();
  const map = Object.assign({}, BASE_MAP);
  if (cfg.replaceHearts !== false) {
    map["<3"] = "❤️";
  }
  const extra = String(cfg.extraEmotes || "").split(",");
  for (const pair of extra) {
    const idx = pair.indexOf("=");
    if (idx > 0) {
      const key = pair.slice(0, idx).trim();
      const value = pair.slice(idx + 1).trim();
      if (key.length > 0 && value.length > 0) {
        map[key] = value;
      }
    }
  }
  return map;
}

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function replace(text) {
  if (phoenix.getConfig().enabled === false) return undefined;
  const map = buildMap();
  let out = text;
  let changed = false;
  for (const key of Object.keys(map)) {
    // Emoticons count only at word boundaries: preceded by start/whitespace
    // and followed by whitespace, punctuation or end of line.
    const pattern = new RegExp(
      "(^|\\s)" + escapeRegExp(key) + "(?=\\s|[.,!?]|$)",
      "g",
    );
    const next = out.replace(pattern, (match, prefix) => {
      changed = true;
      return prefix + map[key];
    });
    out = next;
  }
  return changed ? out : undefined;
}

phoenix.messages.onSend((text) => {
  return replace(text);
});

phoenix.messages.onEdit((text) => {
  return replace(text);
});

phoenix.log("emote replacer ready");
