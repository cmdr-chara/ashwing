// Content Filter: inbound-only message hiding. Dropped events never reach
// Phoenix's message stores on this client.

function phrases() {
  return String(phoenix.getConfig().blockedPhrases || "")
    .split(",")
    .map((part) => part.trim().toLowerCase())
    .filter((part) => part.length > 0);
}

function idList(key) {
  return String(phoenix.getConfig()[key] || "")
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
}

function count(key) {
  const counts = phoenix.storage.get("counts", {});
  counts[key] = (counts[key] || 0) + 1;
  phoenix.storage.set("counts", counts);
}

phoenix.on("gateway:message_create", (msg) => {
  if (!msg || typeof msg !== "object") return null;
  const cfg = phoenix.getConfig();
  if (idList("blockedChannelIds").includes(String(msg.channel_id || ""))) {
    count("channels");
    return { action: "drop" };
  }
  if (idList("blockedUserIds").includes(String(msg.author && msg.author.id || ""))) {
    count("users");
    return { action: "drop" };
  }
  if (cfg.dropBots === true && msg.author && msg.author.bot === true) {
    count("bots");
    return { action: "drop" };
  }
  if (cfg.dropWebhooks === true && msg.webhook_id) {
    count("webhooks");
    return { action: "drop" };
  }
  const content = typeof msg.content === "string" ? msg.content.toLowerCase() : "";
  if (content) {
    for (const phrase of phrases()) {
      if (content.indexOf(phrase) !== -1) {
        count("phrases");
        return { action: "drop" };
      }
    }
  }
  return null;
});

phoenix.log("content filter ready");
