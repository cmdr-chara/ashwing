// Link Cleaner: rewrites only the user's outgoing message text.

const DEFAULT_PARAMS = {
  fbclid: true,
  gclid: true,
  dclid: true,
  igshid: true,
  mc_cid: true,
  mc_eid: true,
  ref_src: true,
  scm: true,
  si: true,
  spm: true,
  trk: true,
  ved: true
};

function blockedParams() {
  const blocked = Object.assign({}, DEFAULT_PARAMS);
  const extra = String(phoenix.getConfig().extraParams || "").split(",");
  for (const item of extra) {
    const key = item.trim().toLowerCase();
    if (key) blocked[key] = true;
  }
  return blocked;
}

function count() {
  const counts = phoenix.storage.get("counts", {});
  counts.links = (counts.links || 0) + 1;
  phoenix.storage.set("counts", counts);
}

function splitTrailing(url) {
  let trailing = "";
  while (/[.,!?;:]$/.test(url)) {
    trailing = url.slice(-1) + trailing;
    url = url.slice(0, -1);
  }
  while (url.endsWith(")") && (url.match(/\(/g) || []).length < (url.match(/\)/g) || []).length) {
    trailing = ")" + trailing;
    url = url.slice(0, -1);
  }
  return [url, trailing];
}

function cleanUrl(raw, blocked) {
  const hashSplit = raw.split("#");
  const hash = hashSplit.length > 1 ? "#" + hashSplit.slice(1).join("#") : "";
  const withoutHash = hashSplit[0];
  const queryStart = withoutHash.indexOf("?");
  if (queryStart < 0) return raw;
  const base = withoutHash.slice(0, queryStart);
  const query = withoutHash.slice(queryStart + 1);
  const kept = [];
  let removed = false;
  for (const part of query.split("&")) {
    if (!part) continue;
    const key = part.split("=", 1)[0].toLowerCase();
    if (key.indexOf("utm_") === 0 || blocked[key]) {
      removed = true;
    } else {
      kept.push(part);
    }
  }
  if (!removed) return raw;
  count();
  return base + (kept.length ? "?" + kept.join("&") : "") + hash;
}

function cleanText(text) {
  const blocked = blockedParams();
  return String(text).replace(/https?:\/\/[^\s<>()]+(?:\([^\s<>()]*\)[^\s<>()]*)?/g, (match) => {
    const parts = splitTrailing(match);
    return cleanUrl(parts[0], blocked) + parts[1];
  });
}

function cleanOutgoing(text) {
  if (phoenix.getConfig().enabled === false) return undefined;
  const cleaned = cleanText(text);
  return cleaned === text ? undefined : cleaned;
}

phoenix.messages.onSend(cleanOutgoing);
phoenix.messages.onEdit(cleanOutgoing);

phoenix.log("link cleaner ready");
