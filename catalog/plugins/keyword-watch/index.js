// Keyword Watch: logs inbound messages matching configured keywords.
// Passes every event through untouched — observation only.

function hits() {
  return phoenix.storage.get("hits", {});
}

phoenix.on("gateway:message_create", (msg) => {
  if (!msg || typeof msg.content !== "string") return null;
  const cfg = phoenix.getConfig();
  if (typeof cfg.keywords !== "string" || cfg.keywords.trim() === "") return null;
  const needles = cfg.keywords.split(",").map((k) => k.trim().toLowerCase()).filter((k) => k.length > 0);
  if (needles.length === 0) return null;
  const content = msg.content.toLowerCase();
  for (const needle of needles) {
    if (content.indexOf(needle) !== -1) {
      const counts = hits();
      counts[needle] = (counts[needle] || 0) + 1;
      phoenix.storage.set("hits", counts);
      const author = msg.author && typeof msg.author.username === "string" ? msg.author.username : "someone";
      phoenix.log("keyword '" + needle + "' hit #" + counts[needle] + " from " + author);
      const seconds = Number(cfg.notificationSeconds);
      const cooldownMs = Math.max(0, Number.isFinite(seconds) ? seconds : 15) * 1000;
      if (cfg.notify === true) {
        const notices = phoenix.storage.get("notices", {});
        const last = notices[needle] || 0;
        const now = Date.now();
        if (now - last >= cooldownMs) {
          notices[needle] = now;
          phoenix.storage.set("notices", notices);
          phoenix.notifications.notify({
            title: "Keyword match: " + needle,
            body: author + " mentioned it in a message.",
            severity: "info",
            category: "keyword-watch"
          });
        }
      }
    }
  }
  return null;
});

const counts = hits();
const total = Object.keys(counts).reduce((acc, k) => acc + counts[k], 0);
phoenix.log("keyword watch ready, " + total + " hits in history");
