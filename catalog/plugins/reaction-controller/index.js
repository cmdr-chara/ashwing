const cfg = phoenix.getConfig();

if (cfg.blockOutgoing === true) {
  phoenix.discord.onRequest({ method: "PUT", pathIncludes: "/reactions/" }, () => false);
  phoenix.discord.onRequest({ method: "DELETE", pathIncludes: "/reactions/" }, () => false);
}

if (cfg.hideIncoming === true) {
  for (const topic of [
    "gateway:message_reaction_add",
    "gateway:message_reaction_remove",
    "gateway:message_reaction_remove_all"
  ]) {
    phoenix.on(topic, () => ({ action: "drop" }));
  }
}

phoenix.log("reaction controller ready");
