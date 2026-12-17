function guardMessage(req, kind) {
  const cfg = phoenix.getConfig();
  const body = req.json();
  if (!body || typeof body.content !== "string") return;
  if (cfg.trimMessages !== false) {
    body.content = body.content.trim();
  }
  if (cfg.blockEmpty !== false && body.content.length === 0) {
    phoenix.log("blocked an empty " + kind);
    return false;
  }
  if (cfg.blockMassMentions === true && (body.content.indexOf("@everyone") >= 0 || body.content.indexOf("@here") >= 0)) {
    phoenix.log("blocked a mass mention in a " + kind);
    return false;
  }
  return { body };
}

phoenix.discord.onRequest({ method: "POST", pathSuffix: "/messages" }, (req) => guardMessage(req, "message"));
phoenix.discord.onRequest({ method: "PATCH", pathIncludes: "/messages/" }, (req) => guardMessage(req, "edit"));

phoenix.discord.onRequest({ method: "POST", pathSuffix: "/typing" }, () => {
  if (phoenix.getConfig().hideTyping === true) return false;
});

phoenix.log("send guard ready");
