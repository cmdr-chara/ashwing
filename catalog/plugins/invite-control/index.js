const INVITE_SOURCE = "(?:discord\\.gg\\/|discord(?:app)?\\.com\\/invite\\/)([a-z0-9-]+)";

function allowed() {
  return String(phoenix.getConfig().allowedInvites || "")
    .split(",")
    .map((part) => part.trim().toLowerCase())
    .filter((part) => part.length > 0);
}

function inviteBlocked(text) {
  const pattern = new RegExp(INVITE_SOURCE, "gi");
  const allowedCodes = allowed();
  let match;
  while ((match = pattern.exec(String(text || ""))) !== null) {
    if (!allowedCodes.includes(String(match[1] || "").toLowerCase())) return true;
  }
  return false;
}

function count(key) {
  const counts = phoenix.storage.get("counts", {});
  counts[key] = (counts[key] || 0) + 1;
  phoenix.storage.set("counts", counts);
}

function inbound(msg) {
  if (phoenix.getConfig().blockInbound !== true) return null;
  if (!inviteBlocked(msg && msg.content)) return null;
  count("inbound");
  return { action: "drop" };
}

phoenix.on("gateway:message_create", inbound);
phoenix.on("gateway:message_update", inbound);

phoenix.messages.onSend((text, ctx) => {
  if (phoenix.getConfig().blockOutbound !== true || !inviteBlocked(text)) return undefined;
  count("outbound");
  ctx.reply("Invite Control: outbound invite link blocked.");
  return false;
});

phoenix.log("invite control ready");
