function extensionOf(name) {
  const clean = String(name || "").toLowerCase();
  const index = clean.lastIndexOf(".");
  return index >= 0 ? clean.slice(index) : "";
}

function blockedList() {
  return String(phoenix.getConfig().blockedExtensions || "")
    .split(",")
    .map((part) => part.trim().toLowerCase())
    .filter((part) => part.length > 0)
    .map((part) => part.startsWith(".") ? part : "." + part);
}

function count(key) {
  const counts = phoenix.storage.get("counts", {});
  counts[key] = (counts[key] || 0) + 1;
  phoenix.storage.set("counts", counts);
}

phoenix.discord.onRequest({ method: "POST", pathSuffix: "/messages" }, (req) => {
  if (req.multipart !== true) return undefined;
  const body = req.json();
  if (!body || !Array.isArray(body.attachments) || body.attachments.length === 0) return undefined;
  const cfg = phoenix.getConfig();
  if (cfg.blockAttachments === true) {
    count("blocked");
    phoenix.log("blocked attachment upload for " + req.path);
    return false;
  }
  const denied = blockedList();
  for (const attachment of body.attachments) {
    const ext = extensionOf(attachment && attachment.filename);
    if (ext && denied.includes(ext)) {
      count("blocked");
      phoenix.log("blocked " + ext + " attachment upload for " + req.path);
      return false;
    }
  }
  if (cfg.stripFilenames === true) {
    body.attachments = body.attachments.map((attachment, index) => {
      if (!attachment || typeof attachment !== "object") return attachment;
      const ext = extensionOf(attachment.filename);
      return Object.assign({}, attachment, { filename: "file-" + (index + 1) + ext });
    });
    count("renamed");
    return { body };
  }
});

phoenix.log("attachment guard ready");
