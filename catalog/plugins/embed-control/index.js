function count(key) {
  const counts = phoenix.storage.get("counts", {});
  counts[key] = (counts[key] || 0) + 1;
  phoenix.storage.set("counts", counts);
}

function rewriteMessage(msg) {
  if (!msg || typeof msg !== "object") return null;
  const cfg = phoenix.getConfig();
  const hasEmbeds = Array.isArray(msg.embeds) && msg.embeds.length > 0;
  const hasAttachments = Array.isArray(msg.attachments) && msg.attachments.length > 0;
  const removeEmbeds = cfg.stripEmbeds === true && hasEmbeds;
  const removeAttachments = cfg.stripAttachments === true && hasAttachments;
  if (!removeEmbeds && !removeAttachments) return null;
  const content = typeof msg.content === "string" ? msg.content.trim() : "";
  const hasContentField = Object.prototype.hasOwnProperty.call(msg, "content");
  if (cfg.dropEmbedOnly === true && hasContentField && content.length === 0) {
    count("dropped");
    return { action: "drop" };
  }
  const next = Object.assign({}, msg);
  if (removeEmbeds) next.embeds = [];
  if (removeAttachments) next.attachments = [];
  count("stripped");
  return { action: "modify", payload: next };
}

phoenix.on("gateway:message_create", rewriteMessage);
phoenix.on("gateway:message_update", rewriteMessage);
phoenix.log("embed control ready");
