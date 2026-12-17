// Translate Command: /translate [target:]text — uses Google Translate's
// public gtx endpoint (the same free endpoint Vencord's Translate uses by
// default). Datacenter IPs are sometimes rate-limited by Google; from
// residential connections the endpoint is reliable. Errors come back as a
// readable message instead of breaking the command.

function parseArgs(args) {
  // Forms:
  //   /translate hello world          → target = default, text = hello world
  //   /translate it:hello world       → target = it, text = hello world
  const input = String(args || "").trim();
  const colon = input.match(/^([a-zA-Z-]{2,7}):(\s*)(.+)$/s);
  if (colon) {
    return { target: colon[1].toLowerCase(), text: colon[3] };
  }
  return {
    target: String(phoenix.getConfig().defaultTarget || "en").trim().toLowerCase() || "en",
    text: input,
  };
}

async function translate(text, target, source) {
  const params =
    "client=gtx&sl=" + encodeURIComponent(source || "auto") +
    "&tl=" + encodeURIComponent(target) +
    "&dt=t&q=" + encodeURIComponent(text);
  const url = "https://translate.googleapis.com/translate_a/single?" + params;
  const res = await phoenix.fetch(url, { timeout: 10000 });
  if (!res.ok) {
    throw new Error("translation service returned status " + res.status);
  }
  const data = res.json();
  // gtx response: [[["translated","source",...],...],...]
  if (!Array.isArray(data) || !Array.isArray(data[0])) {
    throw new Error("unexpected response shape");
  }
  const parts = data[0]
    .filter((seg) => Array.isArray(seg) && typeof seg[0] === "string")
    .map((seg) => seg[0]);
  if (parts.length === 0) throw new Error("empty translation");
  const detected = typeof data[2] === "string" ? data[2] : null;
  return { text: parts.join(""), detected };
}

async function handle(args) {
  const parsed = parseArgs(args);
  if (parsed.text.length === 0) {
    return "Usage: /translate [target:]text — e.g. /translate it:hello world";
  }
  try {
    const result = await translate(parsed.text, parsed.target, null);
    const note = result.detected && result.detected !== parsed.target
      ? " (" + result.detected + " → " + parsed.target + ")"
      : "";
    return result.text + note;
  } catch (err) {
    return "translate error: " + (err && err.message ? err.message : String(err));
  }
}

async function executeTranslate(args, ctx) {
  return handle((ctx && ctx.options && ctx.options.text) || args);
}

phoenix.commands.register({
  name: "translate",
  description: "Translate text into a target language (default configurable, or lang: prefix).",
  options: [
    { name: "text", type: "text", required: true, description: "[target:]text to translate, e.g. it:hello world." },
  ],
  execute: executeTranslate,
});

phoenix.log("translate command ready");
