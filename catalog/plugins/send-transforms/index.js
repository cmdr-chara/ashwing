// Send Transforms: outgoing-message pipeline combining three classic
// text-only tweaks — a personal signature, tracking-param stripping in
// URLs (ClearURLs style), and case forcing. Everything is local; only
// the text you were already typing is rewritten before it leaves.

const TRACKING_PARAMS = [
  "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
  "utm_name", "utm_cid", "utm_reader", "utm_viz_id", "utm_publication",
  "utm_referrer", "utm_social", "utm_social-type", "utm_brand",
  "utm_team", "utm_feeditemid", "utm_targetid",
  "fbclid", "gclid", "gclsrc", "dclid", "gbraid", "wbraid",
  "msclkid", "yclid", "vero_id", "wickedid", "igshid", "mc_cid", "mc_eid",
  "si", "pp", "igsh", "ref", "ref_src", "spm", "scm",
  "_ga", "_gl", "_ke", "mkt_tok", "trk", "trkCampaign",
];

function stripTracking(text) {
  return text.replace(/https?:\/\/[^\s<>"')\]]+/g, (url) => {
    const qIndex = url.indexOf("?");
    if (qIndex === -1) return url;
    const base = url.slice(0, qIndex);
    let query = url.slice(qIndex + 1);
    // Trailing punctuation glued to the URL (chat prose) — keep it outside.
    let tail = "";
    const tailMatch = query.match(/[.,;:!?]+$/);
    if (tailMatch) {
      tail = tailMatch[0];
      query = query.slice(0, -tail.length);
    }
    const kept = [];
    let stripped = false;
    for (const part of query.split("&")) {
      const key = part.split("=")[0].toLowerCase();
      if (TRACKING_PARAMS.includes(key) || key.startsWith("utm_")) {
        stripped = true;
      } else if (part.length > 0) {
        kept.push(part);
      }
    }
    if (!stripped) return url;
    return base + (kept.length > 0 ? "?" + kept.join("&") : "") + tail;
  });
}

function forceCase(text, mode) {
  if (mode === "upper") return text.toUpperCase();
  if (mode === "lower") return text.toLowerCase();
  if (mode === "random") {
    let out = "";
    let up = false;
    for (const ch of text) {
      if (/[a-zA-Z]/.test(ch)) {
        up = !up || Math.random() < 0.3;
        out += up ? ch.toUpperCase() : ch.toLowerCase();
      } else {
        out += ch;
      }
    }
    return out;
  }
  return text;
}

function transform(text) {
  const cfg = phoenix.getConfig();
  let out = text;
  let changed = false;
  if (cfg.stripTracking) {
    const next = stripTracking(out);
    if (next !== out) changed = true;
    out = next;
  }
  if (cfg.forceCase && cfg.forceCase !== "off") {
    const next = forceCase(out, cfg.forceCase);
    if (next !== out) changed = true;
    out = next;
  }
  const sig = String(cfg.signature || "").trim();
  if (sig.length > 0 && !out.endsWith(sig)) {
    out = out + String(cfg.signatureSeparator || " ") + sig;
    changed = true;
  }
  return changed ? out : undefined;
}

phoenix.messages.onSend((text) => transform(text));

phoenix.log("send-transforms ready");
